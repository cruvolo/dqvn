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
#include <functional>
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
    CPPUNIT_TEST(testRestartStartsFreshConnectionState);
    CPPUNIT_TEST(testStartWhileEstablishedIsRefused);
    CPPUNIT_TEST(testStartAfterStopDialsAgain);
    CPPUNIT_TEST(testSendMessageAfterDisconnectIsSafe);
    CPPUNIT_TEST(testStuffedQueueStillClosesOnPongTimeout);
    CPPUNIT_TEST(testSendMessageValidatesOutgoingFrame);
    CPPUNIT_TEST(testOverBudgetRouteIsNotSent);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOutboundPingPong();
    void testSubscribeReqSentAfterHandshake();
    void testDisconnectHandlerOnPeerClose();
    void testStopClosesEstablishedConnection();
    void testRestartStartsFreshConnectionState();
    void testStartWhileEstablishedIsRefused();
    void testStartAfterStopDialsAgain();
    void testSendMessageAfterDisconnectIsSafe();
    void testStuffedQueueStillClosesOnPongTimeout();
    void testSendMessageValidatesOutgoingFrame();
    void testOverBudgetRouteIsNotSent();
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
            std::string client_id;
            {
                std::istream is(&buf);
                std::string line;
                std::getline(is, line);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                client_id = Message::deserialize(line).header().src;
            }

            // --- Send ping_v1 with id=42 ---
            {
                const int64_t now = dqvn::now();
                auto ping = std::make_unique<PingPayload>();
                ping->id = 42;
                Message msg(std::move(ping), server_state,
                            client_id, now + 30);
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
        // Hang up at once: the manager's established read loop sees EOF either
        // way, and a closed socket that arrives before that loop is armed is
        // read as EOF when it is.
        sock.close(ec);
    });

    ScratchPeerCache scratch("dqvn-ocm-disconnect-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(*mgr);
    guard.add(listener.acceptor());

    bool handler_called = false;
    std::string handler_error;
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
                   handler_error = std::move(error);
               });

    io.run();

    CPPUNIT_ASSERT_MESSAGE("connect handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("connect handler reported: " + handler_error,
                           handler_error.empty());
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

    ScratchPeerCache scratch("dqvn-ocm-stop-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(release_server);
    guard.add(*mgr);
    guard.add(listener.acceptor());

    bool handler_called = false;
    std::string handler_error;
    int disconnect_calls = 0;
    std::shared_ptr<boost::asio::ip::tcp::socket> handed_socket;
    mgr->set_disconnect_handler([&](const std::string& /*reason*/) {
        ++disconnect_calls;
    });

    LogCapture log(Severity::info);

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
                   handler_error = std::move(error);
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
    CPPUNIT_ASSERT_MESSAGE("connect handler reported: " + handler_error,
                           handler_error.empty());
    CPPUNIT_ASSERT_MESSAGE("the socket should have been handed over",
                           handed_socket != nullptr);
    CPPUNIT_ASSERT_MESSAGE(
        "stop() should have closed the connection's socket",
        !handed_socket->is_open());
    CPPUNIT_ASSERT_MESSAGE(
        "an owner-initiated stop is not a disconnect to report back to it",
        disconnect_calls == 0);

    // The goodbye the owner's stop() sends must not invite the peer to dial
    // back: the owner stopped the connection because it does not want it, and
    // on shutdown the peer would be reaching a component that is going away.
    // (The mid-handshake branch of stop() and close_with_goodbye() already say
    // the same; this pins the branch that runs after a connection came up.)
    const std::string log_text = log.text();
    CPPUNIT_ASSERT_MESSAGE("stop() should have sent a goodbye_v1",
        log_text.find("sending goodbye_v1") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the goodbye should tell the peer not to reconnect",
        log_text.find("shouldReconnect=false") != std::string::npos);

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
        std::string client_id;
        if (!serve_hello(sock, server_state, &client_id))
            return;

        // Send goodbye_v1, then close.
        auto payload = std::make_unique<GoodbyePayload>();
        payload->origin = server_state.id();
        payload->reason = "test: server going away";
        payload->shouldReconnect = false;
        const int64_t now = dqvn::now();
        Message msg(std::move(payload), server_state, client_id, now + 30);
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        sock.close(ec);
    });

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
        Message msg(std::move(ping), state, "N_goodbyeserver1");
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
            // the close once the manager has given up on it.  The wait is
            // bounded so a failed assertion that unwinds past the release
            // cannot leave this thread, and the join at the end of the test,
            // waiting forever.
            wait_for_flag(release_server, 10000);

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

    ScratchPeerCache scratch("dqvn-ocm-stuffed-queue-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(release_server);
    guard.add(*mgr);
    guard.add(listener.acceptor());

    int disconnect_calls = 0;
    std::string handler_error;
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
                   handler_error = std::move(error);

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

    CPPUNIT_ASSERT_MESSAGE("connect handler reported: " + handler_error,
                           handler_error.empty());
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

            // Collect whatever arrives during a bounded window.  The peer
            // never sends anything itself, so every frame read is one the
            // manager sent.  The connect handler sends them immediately after
            // the handshake, and the window outlasts any scheduling delay.
            sock.non_blocking(true, ec);
            if (ec)
                return;

            const auto deadline = std::chrono::steady_clock::now()
                + std::chrono::milliseconds(300);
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

    ScratchPeerCache scratch("dqvn-ocm-send-validation-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(*mgr);
    guard.add(listener.acceptor());

    bool handler_called = false;
    std::string handler_error;
    bool invalid_accepted = false;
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
                   handler_error = std::move(error);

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
                       Message bad(std::move(bad_payload), state, "N_validateserver1");
                       bad.header_mutable().ttl = 0;

                       try {
                           mgr->send_message(bad);
                           invalid_accepted = true;
                       } catch (const FatalOutboundError&) {
                           fatal_thrown = true;
                       }

                       // A valid message still goes out.
                       auto good_payload = std::make_unique<PingPayload>();
                       good_payload->id = 9;
                       const Message good(std::move(good_payload), state, "N_validateserver1");
                       mgr->send_message(good);
                       valid_sent = true;
                   });
               });

    io.run();

    CPPUNIT_ASSERT_MESSAGE("connect handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("connect handler reported: " + handler_error,
                           handler_error.empty());
    CPPUNIT_ASSERT_MESSAGE("invalid message was accepted", !invalid_accepted);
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

// A source-routed frame whose route cannot be paid for within the multihop ttl
// budget is not sent.  Raising the ttl does not help: the next relay clamps it
// back to the budget and the frame dies partway.  The manager logs a warning
// and drops the frame instead of handing it to the fatal outbound validator, so
// the peer receives nothing and the node keeps running.
void
OutboundSessionSuite::testOverBudgetRouteIsNotSent()
{
    using namespace dqvn;

    LoopbackListener listener;
    ComponentState server_state = make_state("N_budgetserver1");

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

            // Collect whatever arrives during a bounded window.  The peer
            // sends nothing itself, so every frame read is one the manager
            // sent; the over-budget frame must leave it empty.
            sock.non_blocking(true, ec);
            if (ec)
                return;

            const auto deadline = std::chrono::steady_clock::now()
                + std::chrono::milliseconds(500);
            std::string data;
            while (std::chrono::steady_clock::now() < deadline) {
                char buf[4096];
                const std::size_t n =
                    sock.read_some(boost::asio::buffer(buf), ec);
                if (n > 0) {
                    data.append(buf, n);
                    ec.clear();
                    continue;
                }
                if (ec == boost::asio::error::would_block
                    || ec == boost::asio::error::try_again) {
                    ec.clear();
                    std::this_thread::sleep_for(
                        std::chrono::milliseconds(10));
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

    ScratchPeerCache scratch("dqvn-ocm-over-budget-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_budgetclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see
    // io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");

    ConnectionTestGuard guard;
    guard.add(*mgr);
    guard.add(listener.acceptor());

    bool handler_called = false;
    std::string handler_error;
    bool fatal_thrown = false;
    bool send_completed = false;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-over-budget-test",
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
                   handler_error = std::move(error);

                   state.set_fatal_error_handler(
                       [&](const std::string&) {
                           fatal_thrown = true;
                           throw FatalOutboundError{};
                       });

                   boost::asio::post(io, [&]() {
                       // One hop more than the budget, with the last entry
                       // naming dest so the shape is otherwise valid.
                       std::vector<std::string> route;
                       for (int i = 0; i < Message::kMultihopTtl; ++i)
                           route.push_back("N_hop" + std::to_string(i));
                       route.push_back("N_budgetfinal1");

                       auto err = std::make_unique<ErrorPayload>();
                       err->origin = state.id();
                       err->errorNum = 100;
                       err->errorMsg = "route longer than the ttl budget";
                       Message msg(std::move(err), state, "N_budgetfinal1", 0,
                                   route);

                       try {
                           mgr->send_message(msg);
                           send_completed = true;
                       } catch (const FatalOutboundError&) {
                           fatal_thrown = true;
                       }
                   });
               });

    io.run();
    listener.acceptor().close();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("connect handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("connect handler reported: " + handler_error,
                           handler_error.empty());
    CPPUNIT_ASSERT_MESSAGE(
        "send_message should return without a fatal error", send_completed);
    CPPUNIT_ASSERT_MESSAGE("an over-budget route was treated as fatal",
                           !fatal_thrown);
    CPPUNIT_ASSERT_MESSAGE(
        "a frame with an over-budget route reached the peer",
        peer_frames.empty());

    mgr->stop();
}

void
OutboundSessionSuite::testRestartStartsFreshConnectionState()
{
    using namespace dqvn;

    // An owner may start() a manager again once its connection has ended, and
    // the restart must dial like a fresh manager: the state of the connection
    // that has gone cannot be allowed to describe the one that follows.  Two
    // latches would otherwise carry over.  `disconnect_notified_` swallows the
    // new connection's disconnect, so the owner never learns it ended and never
    // frees the capacity it held.  `closing_` stops the new connection's
    // established read loop after its first frame, so the connection goes deaf
    // -- silently, since nothing reports an error either.
    //
    // The peer answers two connections.  On each it serves the hello and then
    // sends two frames the manager logs at warn, each with its own marker; on
    // the first it ends the connection with a goodbye_v1 of its own, which is
    // what leaves `closing_` set.  The manager is restarted from the disconnect
    // handler, so the second connection is the one the latches spoil.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_restartserver1");

    std::atomic<int> connects(0);
    std::atomic<int> disconnects(0);

    // `connection` counts from one: the marker says which connection and which
    // frame, so the log shows how far the manager read.
    const auto send_marked_error =
        [&server_state](boost::asio::ip::tcp::socket& sock,
                        const std::string& dest,
                        int connection, int frame) -> bool {
            auto payload = std::make_unique<ErrorPayload>();
            payload->origin = server_state.id();
            payload->errorNum = ERR_INTERNAL;
            payload->errorMsg = "restart-test-conn"
                                + std::to_string(connection)
                                + "-frame" + std::to_string(frame);
            boost::system::error_code ec;
            Message msg(std::move(payload), server_state, dest,
                        dqvn::now() + 30);
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
            return !ec;
        };

    JoiningThread server_thread([&]() {
        for (int connection = 1; connection <= 2; ++connection) {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            if (!accept_with_deadline(listener.acceptor(), sock, 10000))
                return;
            std::string client_id;
            if (!serve_hello(sock, server_state, &client_id))
                return;

            if (!send_marked_error(sock, client_id, connection, 1))
                return;
            if (!send_marked_error(sock, client_id, connection, 2))
                return;

            if (connection == 1) {
                // End this connection with a goodbye_v1: the manager's own
                // teardown for a received goodbye leaves `closing_` set.
                auto gb = std::make_unique<GoodbyePayload>();
                gb->origin = server_state.id();
                gb->reason = "restart test: first connection done";
                gb->shouldReconnect = false;
                Message msg(std::move(gb), server_state, client_id,
                            dqvn::now() + 30);
                boost::asio::write(sock,
                                   boost::asio::buffer(msg.serialize()), ec);
                if (ec)
                    return;
            }
            // The second connection's socket goes out of scope here, which is
            // the peer hanging up: the manager must notice and report it.
        }
    });

    ScratchPeerCache scratch("dqvn-ocm-restart-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(*mgr);
    guard.add(listener.acceptor());

    LogCapture log(Severity::warn);

    // One start per connection, the second from the disconnect handler, which
    // is where an owner that reuses the manager would do it.
    const auto start_manager = [&]() {
        mgr->start(state,
                   ConnectionType::client,
                   "dqvn-ocm-restart-test",
                   nlohmann::json::object(),
                   1,       // maxRetries
                   1,       // tcpTimeout
                   60,      // maxClockSkew
                   10,      // helloTimeout (should never fire)
                   0,       // peerDiscoveryInterval (0 = disabled)
                   0,       // idlePingTimeout (0 = disabled)
                   0,       // pongTimeout (0 = disabled)
                   [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                       std::string /*remote_id*/,
                       std::string error) {
                       if (socket && error.empty())
                           ++connects;
                   });
    };

    mgr->set_disconnect_handler([&](const std::string& /*reason*/) {
        const int count = ++disconnects;
        if (count == 1)
            start_manager();
    });

    start_manager();

    io.run_for(std::chrono::seconds(20));

    CPPUNIT_ASSERT_EQUAL_MESSAGE("both connections should have come up",
                                 2, connects.load());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "both connections should have reported their disconnect",
        2, disconnects.load());

    // The restarted connection kept reading: both of its frames were dispatched
    const std::string log_text = log.text();
    CPPUNIT_ASSERT_MESSAGE("the restarted connection's first frame was read",
        log_text.find("restart-test-conn2-frame1") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the restarted connection's second frame was read",
        log_text.find("restart-test-conn2-frame2") != std::string::npos);

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundSessionSuite::testStartWhileEstablishedIsRefused()
{
    using namespace dqvn;

    // start() dials, and a manager holds one connection at a time: a start()
    // while a connection is up is refused with a warning, and the live
    // connection is left as it is (the owner ends it with stop() or
    // close_with_goodbye(), which is also how it hears that the connection
    // went).  A refusal that instead reset the manager's state would leave the
    // owner holding a connection nothing would ever report the end of.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_refuseserver1");

    std::atomic<bool> release_server(false);
    JoiningThread server_thread([&]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        if (!serve_hello(sock, server_state))
            return;
        // Hold the connection open: the only connection this test allows.
        wait_for_flag(release_server, 10000);
    });

    ScratchPeerCache scratch("dqvn-ocm-start-while-established-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(release_server);
    guard.add(*mgr);
    guard.add(listener.acceptor());

    LogCapture log(Severity::warn);

    int handler_calls = 0;
    std::string handler_error;
    std::shared_ptr<boost::asio::ip::tcp::socket> handed_socket;

    // std::function, not auto: the connect handler below calls it again.
    std::function<void()> start_manager;
    start_manager = [&]() {
        mgr->start(state,
                   ConnectionType::client,
                   "dqvn-ocm-start-while-established-test",
                   nlohmann::json::object(),
                   1,       // maxRetries
                   1,       // tcpTimeout
                   60,      // maxClockSkew
                   10,      // helloTimeout (should never fire)
                   0,       // peerDiscoveryInterval (0 = disabled)
                   0,       // idlePingTimeout (0 = disabled)
                   0,       // pongTimeout (0 = disabled)
                   [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                       std::string /*remote_id*/,
                       std::string error) {
                       ++handler_calls;
                       handler_error = std::move(error);
                       handed_socket = std::move(socket);
                       // The owner changes its mind and dials again without
                       // ending the connection it already has.
                       start_manager();
                   });
    };

    start_manager();

    // Drive the loop until the connection is up (the handler refuses the
    // second start synchronously), bounded so a regression that never connects
    // fails the test rather than hanging it.
    const auto connect_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (handler_calls == 0
           && std::chrono::steady_clock::now() < connect_deadline) {
        io.run_for(std::chrono::milliseconds(10));
    }
    // Give the loop one more turn so every queued completion has run.
    io.restart();
    io.run_for(std::chrono::milliseconds(10));

    CPPUNIT_ASSERT_EQUAL_MESSAGE("only the first start should have connected",
                                 1, handler_calls);
    CPPUNIT_ASSERT_MESSAGE("connect handler reported: " + handler_error,
                           handler_error.empty());
    CPPUNIT_ASSERT_MESSAGE("the second start should be refused out loud",
        log.text().find("start() called with a connection established")
            != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the live connection should have been left alone",
                           handed_socket && handed_socket->is_open());

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    release_server.store(true);
    server_thread.join();
}

void
OutboundSessionSuite::testStartAfterStopDialsAgain()
{
    using namespace dqvn;

    // The header tells an owner that wants to re-dial to end the connection
    // with stop() (or close_with_goodbye()) and start() again, and an owner
    // does both in one callback.  The socket of the connection being stopped is
    // not closed until the goodbye written on it completes, so the new pass
    // begins with it still open: a new attempt must not be made on it -- open()
    // on an open socket fails, which would spend the attempt and, with a budget
    // of one, fail the whole restart.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_redialserver1");

    std::atomic<bool> release_server(false);
    // The first connection is held open for the whole test: the manager's
    // stop() is what ends it, and its goodbye is still being written when the
    // owner starts the next pass.  The second must then be accepted promptly --
    // it is the restart's dial.
    boost::asio::ip::tcp::socket first_connection(listener.io());
    JoiningThread server_thread([&]() {
        if (!accept_with_deadline(listener.acceptor(), first_connection, 10000))
            return;
        if (!serve_hello(first_connection, server_state))
            return;

        boost::asio::ip::tcp::socket second_connection(listener.io());
        if (!accept_with_deadline(listener.acceptor(), second_connection, 10000))
            return;
        if (!serve_hello(second_connection, server_state))
            return;

        // Hold both ends briefly, then hang up: the test's assertions are made
        // at handover, so all this has to cover is the restart connecting.  The
        // wait is bounded so a failure earlier in the test cannot leave the
        // join at the end of it blocked.
        wait_for_flag(release_server, 1000);
    });

    ScratchPeerCache scratch("dqvn-ocm-redial-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(release_server);
    guard.add(*mgr);
    guard.add(listener.acceptor());

    int handler_calls = 0;
    std::string handover_error;
    bool second_was_open = false;
    std::shared_ptr<boost::asio::ip::tcp::socket> first_socket;
    std::shared_ptr<boost::asio::ip::tcp::socket> second_socket;

    // std::function, not auto: the second call's handler starts the third.
    std::function<void()> start_manager;
    start_manager = [&]() {
        mgr->start(state,
                   ConnectionType::client,
                   "dqvn-ocm-redial-test",
                   nlohmann::json::object(),
                   1,       // maxRetries (one attempt per pass: none to waste)
                   1,       // tcpTimeout
                   60,      // maxClockSkew
                   10,      // helloTimeout (should never fire)
                   0,       // peerDiscoveryInterval (0 = disabled)
                   0,       // idlePingTimeout (0 = disabled)
                   0,       // pongTimeout (0 = disabled)
                   [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                       std::string /*remote_id*/,
                       std::string error) {
                       const int call = ++handler_calls;
                       if (!socket || !error.empty()) {
                           handover_error = "call " + std::to_string(call)
                                            + " should have connected: "
                                            + error;
                       }
                       if (call == 1) {
                           first_socket = std::move(socket);
                           // Stop it and dial again, in this callback: the
                           // restart the header documents.
                           mgr->stop();
                           start_manager();
                       } else {
                           second_socket = std::move(socket);
                           // Recorded here, at handover: the peer drops its end
                           // once the test's bounded hold on it expires, and
                           // the manager closes its side with it.
                           second_was_open = second_socket
                                             && second_socket->is_open();
                       }
                   });
    };

    start_manager();

    // Drive the loop until the restarted connection is up, bounded so a
    // regression that never connects fails the test rather than hanging it.
    const auto connect_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (handler_calls < 2
           && std::chrono::steady_clock::now() < connect_deadline) {
        io.run_for(std::chrono::milliseconds(10));
    }

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the restart should have connected too",
                                 2, handler_calls);
    CPPUNIT_ASSERT_MESSAGE("handover: " + handover_error,
                           handover_error.empty());
    CPPUNIT_ASSERT_MESSAGE("the stopped connection's socket should be closed",
                           first_socket && !first_socket->is_open());
    CPPUNIT_ASSERT_MESSAGE("the restarted connection should have been up",
                           second_socket && second_was_open);

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    release_server.store(true);
    server_thread.join();
}
