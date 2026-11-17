// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// The established connection: keepalive ping/pong, the subscribeReq_v1 the
// client sends after the handshake, how the manager reports the end of a
// connection, what an owner-initiated stop() closes, and what happens when a
// peer stops reading.

#include "test_connection_manager_common.h"

#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

using namespace dqvn_ocm_test;

namespace
{
    // Thrown by the fatal handler a test installs, so a fatal send can be
    // asserted without ending the test process (see ComponentState::
    // set_fatal_error_handler).
    struct FatalOutboundError
    {
    };
}

class OutboundSessionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundSessionSuite);
    CPPUNIT_TEST(testOutboundPingPong);
    CPPUNIT_TEST(testSubscribeReqSentAfterHandshake);
    CPPUNIT_TEST(testDisconnectHandlerOnPeerClose);
    CPPUNIT_TEST(testStopClosesEstablishedConnection);
    CPPUNIT_TEST(testSendMessageAfterDisconnectIsSafe);
    CPPUNIT_TEST(testStuffedQueueStillClosesOnPongTimeout);
    CPPUNIT_TEST(testSendMessageValidatesOutgoingFrame);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOutboundPingPong();
    void testSubscribeReqSentAfterHandshake();
    void testDisconnectHandlerOnPeerClose();
    void testStopClosesEstablishedConnection();
    void testSendMessageAfterDisconnectIsSafe();
    void testStuffedQueueStillClosesOnPongTimeout();
    void testSendMessageValidatesOutgoingFrame();
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundSessionSuite);

void
OutboundSessionSuite::testOutboundPingPong()
{
    using namespace dqvn;

    // A listener that accepts one connection, performs the hello exchange,
    // sends a ping_v1, and verifies the pong_v1 response.
    LoopbackListener listener;

    // Server keypair for signing both the hello and the ping.
    ComponentState server_state = make_state("N_pingserver1");

    // Shared flag to confirm pong was received with the correct id.
    std::atomic<bool> pong_ok(false);

    JoiningThread server_thread(
        [&listener, &server_state, &pong_ok]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;

            // --- Send nodeHello_v1 ---
            if (!send_hello(sock, server_state, "ping-pong-server", {listener.address()}))
                return;

            // --- Drain OBCM's hello response ---
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (ec) return;

            // Small pause to let OBCM enter established state.
            std::this_thread::sleep_for(std::chrono::milliseconds(200));

            // --- Send ping_v1 with id=42 ---
            {
                const int64_t now = dqvn::now();
                auto ping = std::make_unique<PingPayload>();
                ping->id = 42;
                Message msg(std::move(ping), server_state,
                            "*", now + 30);
                boost::asio::write(sock, boost::asio::buffer(msg.serialize()),
                                   ec);
                if (ec) return;
            }

            // --- Read pong_v1 response ---
            {
                boost::asio::streambuf resp_buf;
                boost::asio::read_until(sock, resp_buf, '\n', ec);
                if (ec) return;

                std::istream is(&resp_buf);
                std::string line;
                std::getline(is, line);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();

                try {
                    const Message pong = Message::deserialize(line);
                    if (pong.header().msgType == "pong_v1") {
                        const auto& p =
                            static_cast<const PongPayload&>(pong.payload());
                        pong_ok.store(p.id == 42);
                    }
                } catch (...) {
                    // pong_ok remains false
                }
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-ping-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    std::string handler_error;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-ping-test",
               nlohmann::json::object(),
               0,       // maxRetries (expect first-try success)
               1,       // tcpTimeout (1 second)
               60,      // maxClockSkew
               10,      // helloTimeout (10s, should never fire)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                   std::string /*remote_id*/,
                   std::string error) {
                   handler_called = true;
                   handler_error = std::move(error);
               });

    io.run();

    CPPUNIT_ASSERT_MESSAGE("handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("handler error should be empty",
                           handler_error.empty());
    CPPUNIT_ASSERT_MESSAGE(
        "pong_v1 was not received (or id did not match)",
        pong_ok.load());

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundSessionSuite::testSubscribeReqSentAfterHandshake()
{
    using namespace dqvn;

    // A listener / mock node that accepts one connection, sends a valid
    // nodeHello_v1, reads the client hello, and then verifies that a
    // subscribeReq_v1 arrives from the client after the handshake completes.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_testserver1");

    std::atomic<bool> subscribe_received(false);
    std::string subscribe_payload_json;
    std::string subscribe_dest;

    JoiningThread server_thread(
        [&listener, &server_state, &subscribe_received, &subscribe_payload_json,
         &subscribe_dest]()
    {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (ec)
            return;

        // --- Send nodeHello_v1 ---
        if (!send_hello(sock, server_state, "test-server", {listener.address()}))
            return;

        // --- Drain the client hello response ---
        {
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (ec)
                return;
        }

        // --- Read and verify subscribeReq_v1 ---
        {
            boost::asio::streambuf sub_buf;
            boost::asio::read_until(sock, sub_buf, '\n', ec);
            if (ec)
                return;

            std::istream is(&sub_buf);
            std::string line;
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();

            try {
                const Message msg = Message::deserialize(line);
                if (msg.header().msgType == "subscribeReq_v1") {
                    subscribe_dest = msg.header().dest;
                    subscribe_payload_json = [&]() {
                        const std::vector<uint8_t> bytes =
                            Base64::decode(msg.header().payload);
                        return Bytes::to_string(bytes);
                    }();
                    subscribe_received.store(true);
                }
            } catch (...) {
                // subscribe_received remains false
            }
        }
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-sub-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    std::string handler_error;

    const std::vector<std::string> expected_callsigns = {"K2CR"};

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-sub-test",
               nlohmann::json::object(),
               0,       // maxRetries (expect first-try success)
               1,       // tcpTimeout (1 second)
               60,      // maxClockSkew
               10,      // helloTimeout (10s, should never fire)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                   std::string remote_id,
                   std::string error) {
                   handler_called = true;
                   handler_error = std::move(error);

                   // Send subscribeReq_v1 synchronously after the handshake
                   // completes, just as the client application would after
                   // receiving a successful connection callback.  The request
                   // is one-hop, so it is addressed to the node we are
                   // connected to rather than to the broadcast wildcard.
                   auto payload =
                       std::make_unique<SubscribeReqPayload>();
                   payload->callsigns = expected_callsigns;
                   payload->after = 0;

                   const int64_t now = dqvn::now();
                   Message msg(std::move(payload), state,
                               remote_id, now + 30);
                   mgr->send_message(msg);
               });

    io.run();

    CPPUNIT_ASSERT_MESSAGE("handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("handler error should be empty",
                           handler_error.empty());
    CPPUNIT_ASSERT_MESSAGE(
        "subscribeReq_v1 was not received within timeout",
        subscribe_received.load());

    // Verify the payload content: expected callsigns and after=0.
    const nlohmann::json sub_payload =
        nlohmann::json::parse(subscribe_payload_json);
    CPPUNIT_ASSERT(sub_payload.contains("callsigns"));
    CPPUNIT_ASSERT(sub_payload["callsigns"].is_array());
    CPPUNIT_ASSERT_EQUAL(expected_callsigns.size(),
                          sub_payload["callsigns"].size());
    CPPUNIT_ASSERT_EQUAL(
        std::string("K2CR"),
        sub_payload["callsigns"][0].get<std::string>());
    CPPUNIT_ASSERT(sub_payload.contains("after"));
    CPPUNIT_ASSERT(sub_payload["after"].is_number_integer());
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int64_t>(0),
        sub_payload["after"].get<int64_t>());

    // subscribeReq_v1 is one-hop, so it is addressed to the node we are
    // connected to, not to the broadcast wildcard.
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "subscribeReq_v1 must be addressed to the connected node, got \""
            + subscribe_dest + "\"",
        std::string("N_testserver1"), subscribe_dest);
    CPPUNIT_ASSERT(subscribe_dest != "*");

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundSessionSuite::testDisconnectHandlerOnPeerClose()
{
    using namespace dqvn;

    // A listener that performs the handshake and then drops the connection.
    // The manager's established read loop sees EOF and must report the
    // disconnect to its owner exactly once, so the owner can free the
    // capacity the connection held.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_disconnectserver1");

    JoiningThread server_thread([&listener, &server_state]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (ec)
            return;
        if (!serve_hello(sock, server_state))
            return;
        // Let the manager reach its established read loop, then close.
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        sock.close(ec);
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-disconnect-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    int disconnect_calls = 0;
    std::string disconnect_reason;
    mgr->set_disconnect_handler([&](const std::string& reason) {
        ++disconnect_calls;
        disconnect_reason = reason;
    });

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-disconnect-test",
               nlohmann::json::object(),
               0,       // maxRetries
               1,       // tcpTimeout
               60,      // maxClockSkew
               10,      // helloTimeout (should never fire)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                   std::string /*remote_id*/,
                   std::string error) {
                   handler_called = true;
                   CPPUNIT_ASSERT(error.empty());
               });

    io.run();

    CPPUNIT_ASSERT_MESSAGE("connect handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "disconnect handler should have fired exactly once for the peer close",
        disconnect_calls == 1);
    CPPUNIT_ASSERT_MESSAGE(
        "disconnect reason should describe the close, got: " + disconnect_reason,
        disconnect_reason.find("closed") != std::string::npos);

    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundSessionSuite::testStopClosesEstablishedConnection()
{
    using namespace dqvn;

    // An owner that ends a connection itself calls stop() (or
    // close_with_goodbye()), and the connection must go with it: the goodbye is
    // written first, and then the socket is closed, which is what releases the
    // descriptor, the frames still queued for it and the manager's reference.
    // The owner here ends the connection from inside the connect handler, the
    // way a node drops one it has decided against, and the peer holds its own
    // end open throughout, so the manager's socket is closed by its own
    // teardown and by nothing else.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_stopserver1");

    std::atomic<bool> release_server(false);
    JoiningThread server_thread([&listener, &server_state, &release_server]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        if (!serve_hello(sock, server_state))
            return;
        // Hold the connection open: the manager's side is closed by stop(), not
        // by the peer's end going away.  Both waits are bounded, so a teardown
        // that fails to close the socket fails the test instead of hanging it.
        wait_for_flag(release_server, 10000);
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-stop-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    int disconnect_calls = 0;
    std::shared_ptr<boost::asio::ip::tcp::socket> handed_socket;
    mgr->set_disconnect_handler([&](const std::string& /*reason*/) {
        ++disconnect_calls;
    });

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-stop-test",
               nlohmann::json::object(),
               0,       // maxRetries
               1,       // tcpTimeout
               60,      // maxClockSkew
               10,      // helloTimeout (should never fire)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   handler_called = true;
                   CPPUNIT_ASSERT(error.empty());
                   handed_socket = std::move(socket);
                   // The owner has decided against this connection.
                   mgr->stop();
               });

    // Bounded rather than io.run(): a teardown that failed to close the socket
    // leaves the established read armed, and this test must report that as a
    // failure instead of hanging on it.
    io.run_for(std::chrono::seconds(5));

    CPPUNIT_ASSERT_MESSAGE("connect handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("the socket should have been handed over",
                           handed_socket != nullptr);
    CPPUNIT_ASSERT_MESSAGE(
        "stop() should have closed the connection's socket",
        !handed_socket->is_open());
    CPPUNIT_ASSERT_MESSAGE(
        "an owner-initiated stop is not a disconnect to report back to it",
        disconnect_calls == 0);

    // Clean up.
    listener.acceptor().close();
    release_server.store(true);
    server_thread.join();
}

void
OutboundSessionSuite::testSendMessageAfterDisconnectIsSafe()
{
    using namespace dqvn;

    // After the handshake the server sends goodbye_v1 and closes, which makes
    // the manager reset its socket.  A send issued after that -- as the node's
    // broadcast relay does at any time -- must not dereference the null
    // socket; it must report "not connected" through the write callback.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_goodbyeserver1");

    JoiningThread server_thread([&listener, &server_state]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (ec)
            return;
        if (!serve_hello(sock, server_state))
            return;

        // Send goodbye_v1, then close.
        auto payload = std::make_unique<GoodbyePayload>();
        payload->origin = server_state.id();
        payload->reason = "test: server going away";
        payload->shouldReconnect = false;
        const int64_t now = dqvn::now();
        Message msg(std::move(payload), server_state, "*", now + 30);
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        sock.close(ec);
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-send-after-close-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    int disconnect_calls = 0;
    mgr->set_disconnect_handler([&](const std::string&) {
        ++disconnect_calls;
    });

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-send-after-close-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    // Issue the send well after the goodbye has been processed.
    bool write_called = false;
    boost::system::error_code write_ec;
    boost::asio::steady_timer timer(io);
    timer.expires_after(std::chrono::milliseconds(400));
    timer.async_wait([&](const boost::system::error_code& ec) {
        if (ec)
            return;
        auto ping = std::make_unique<PingPayload>();
        ping->id = 99;
        Message msg(std::move(ping), state);
        mgr->send_message(
            msg,
            [&](const boost::system::error_code& wec, std::size_t /*n*/) {
                write_called = true;
                write_ec = wec;
            });
    });

    io.run();

    CPPUNIT_ASSERT_MESSAGE(
        "disconnect handler should have fired for the goodbye_v1",
        disconnect_calls == 1);
    CPPUNIT_ASSERT_MESSAGE("write callback should have been invoked",
                           write_called);
    CPPUNIT_ASSERT_MESSAGE(
        "send on a closed connection should report not_connected",
        write_ec == boost::asio::error::not_connected);

    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

// A peer that stops reading fills the write queue; frames that do not fit are
// discarded.  The connection must still be closed: the keepalive ping is never
// answered, the pong timeout fires, and the socket is torn down so the manager
// and its owner are not left holding a connection that is functionally dead
// (or TCP half-open).  No goodbye reaches such a peer, and that is deliberate.
void
OutboundSessionSuite::testStuffedQueueStillClosesOnPongTimeout()
{
    using namespace dqvn;

    LoopbackListener listener;

    ComponentState server_state = make_state("N_stalledserver1");

    std::atomic<bool> release_server(false);
    std::atomic<bool> saw_close(false);

    JoiningThread server_thread(
        [&listener, &server_state, &release_server, &saw_close]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, server_state))
                return;

            // The peer is wedged: it stops reading here.  It only looks for
            // the close once the manager has given up on it.
            while (!release_server.load())
                std::this_thread::sleep_for(std::chrono::milliseconds(20));

            char buf[4096];
            for (;;) {
                const std::size_t n =
                    sock.read_some(boost::asio::buffer(buf), ec);
                if (ec || n == 0) {
                    saw_close.store(true);
                    break;
                }
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-stuffed-queue-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    int disconnect_calls = 0;
    mgr->set_disconnect_handler([&](const std::string&) { ++disconnect_calls; });

    // Capture warnings: the discarded frames and the close are logged there.
    LogCapture log(Severity::warn);

    // idlePingTimeout and pongTimeout of 1s each: the keepalive pings a peer
    // that has gone quiet, and closes the connection a pong timeout later.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-stuffed-queue-test",
               nlohmann::json::object(),
               0,       // maxRetries
               1,       // tcpTimeout
               60,      // maxClockSkew
               10,      // helloTimeout
               0,       // peerDiscoveryInterval (disabled)
               1,       // idlePingTimeout (1s)
               1,       // pongTimeout (1s)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                   std::string remote_id,
                   std::string error) {
                   CPPUNIT_ASSERT(error.empty());

                   // Established, and the peer will read nothing more: stuff
                   // the queue past its bound.  The frames are queued in one
                   // go, so only the first is in flight and the rest are
                   // genuinely queued.
                   mgr->set_write_limits(16 * 1024, 4);
                   for (int i = 0; i < 20; ++i) {
                       auto payload = std::make_unique<ErrorPayload>();
                       payload->origin = state.id();
                       payload->errorNum = 1;
                       payload->errorMsg = std::string(4000, 'x');
                       Message msg(std::move(payload), state, remote_id);
                       mgr->send_message(msg);
                   }
               });

    io.run();

    // Let the peer look for the close, then check it saw one.
    release_server.store(true);
    server_thread.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the connection was closed",
                                 1, disconnect_calls);
    CPPUNIT_ASSERT_MESSAGE("the peer saw the connection close",
                           saw_close.load());

    // The frames that did not fit were discarded and counted.
    CPPUNIT_ASSERT_MESSAGE("discards logged: " + log.text(),
                           log.text().find("discarding a frame")
                               != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("discard total logged at close: " + log.text(),
                           log.text().find("frames discarded")
                               != std::string::npos);

    mgr->stop();
    listener.acceptor().close();
}

// send_message() is the outbound funnel: it validates the frame before it is
// serialized, traced, or queued, and a validation failure is fatal.  An invalid
// frame must therefore never reach the peer, while a valid frame still does.
void
OutboundSessionSuite::testSendMessageValidatesOutgoingFrame()
{
    using namespace dqvn;

    LoopbackListener listener;

    ComponentState server_state = make_state("N_validateserver1");

    // Frames the fake peer reads after the handshake.  Written by the server
    // thread, read after it is joined.
    std::vector<std::string> peer_frames;

    JoiningThread server_thread(
        [&listener, &server_state, &peer_frames]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, server_state))
                return;

            // Give the manager time to reach its established state and run the
            // connect handler that sends the frames under test.
            std::this_thread::sleep_for(std::chrono::milliseconds(300));

            // Collect whatever arrives during a bounded window.  The peer
            // never sends anything itself, so every frame read is one the
            // manager sent.
            sock.non_blocking(true, ec);
            if (ec)
                return;

            const auto deadline = std::chrono::steady_clock::now()
                + std::chrono::milliseconds(1000);
            std::string data;
            while (std::chrono::steady_clock::now() < deadline) {
                char buf[4096];
                const std::size_t n = sock.read_some(boost::asio::buffer(buf), ec);
                if (n > 0) {
                    data.append(buf, n);
                    ec.clear();
                    continue;
                }
                if (ec == boost::asio::error::would_block
                    || ec == boost::asio::error::try_again) {
                    ec.clear();
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    continue;
                }
                break;
            }

            std::istringstream is(data);
            std::string line;
            while (std::getline(is, line)) {
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                if (!line.empty())
                    peer_frames.push_back(line);
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-send-validation-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    std::string fatal_reason;
    bool fatal_thrown = false;
    bool valid_sent = false;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-send-validation-test",
               nlohmann::json::object(),
               0,       // maxRetries
               1,       // tcpTimeout
               60,      // maxClockSkew
               10,      // helloTimeout
               0,       // peerDiscoveryInterval (disabled)
               0,       // idlePingTimeout (disabled)
               0,       // pongTimeout (disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                   std::string /*remote_id*/,
                   std::string error) {
                   handler_called = true;
                   CPPUNIT_ASSERT(error.empty());

                   // Install the throwing fatal handler now that the
                   // connection is established.
                   state.set_fatal_error_handler(
                       [&](const std::string& reason) {
                           fatal_reason = reason;
                           throw FatalOutboundError{};
                       });

                   // Run the sends on the io thread, after the connect handler
                   // has returned, so the exception from the fatal handler is
                   // caught here rather than escaping io.run().
                   boost::asio::post(io, [&]() {
                       // ttl == 0 fails validation (ERR_TTL_INVALID).
                       auto bad_payload = std::make_unique<PingPayload>();
                       bad_payload->id = 7;
                       Message bad(std::move(bad_payload), state);
                       bad.header_mutable().ttl = 0;

                       try {
                           mgr->send_message(bad);
                           CPPUNIT_FAIL("invalid message was accepted");
                       } catch (const FatalOutboundError&) {
                           fatal_thrown = true;
                       }

                       // A valid message still goes out.
                       auto good_payload = std::make_unique<PingPayload>();
                       good_payload->id = 9;
                       const Message good(std::move(good_payload), state);
                       mgr->send_message(good);
                       valid_sent = true;
                   });
               });

    io.run();

    CPPUNIT_ASSERT_MESSAGE("connect handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("the fatal handler should have thrown",
                           fatal_thrown);
    CPPUNIT_ASSERT_MESSAGE(
        "fatal reason should name the message type and the defect, got: "
            + fatal_reason,
        fatal_reason.find("ping_v1") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "fatal reason should name the ttl defect, got: " + fatal_reason,
        fatal_reason.find("ttl") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the valid message should have been sent",
                           valid_sent);

    listener.acceptor().close();
    server_thread.join();

    // The invalid frame never reached the peer; only the valid ping arrived.
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "peer should receive exactly the valid frame", std::size_t(1),
        peer_frames.size());
    const Message received = Message::deserialize(peer_frames.front());
    CPPUNIT_ASSERT_EQUAL(std::string("ping_v1"), received.header().msgType);
    const auto& ping = static_cast<const PingPayload&>(received.payload());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(9), ping.id);

    mgr->stop();
}
