// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Dialing a peer: the connect and hello timers, and the connection state the
// manager records while the handshake is in progress.
//
// These tests exercise the outbound connection manager's timeout behavior by
// connecting to a local TCP listener that accepts but never sends a hello.
// The manager's hello timer fires, the attempt fails, and retries are
// exhausted.
//
// testTcpTimeoutCancelledOnConnect verifies that the TCP connect timer is
// cancelled once the TCP connection is established -- without the fix the
// timer remains armed and closes the connection before the hello arrives.

#include "test_connection_manager_common.h"

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_ocm_test;

class OutboundConnectSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundConnectSuite);
    CPPUNIT_TEST(testOutboundHelloTimeout);
    CPPUNIT_TEST(testTcpTimeoutCancelledOnConnect);
    CPPUNIT_TEST(testConnectionStateTransitions);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOutboundHelloTimeout();
    void testTcpTimeoutCancelledOnConnect();
    void testConnectionStateTransitions();
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundConnectSuite);

void
OutboundConnectSuite::testOutboundHelloTimeout()
{
    using namespace dqvn;

    // A listener on loopback that accepts one connection but never sends a
    // hello.  It runs in a separate thread so the test can drive the async
    // io_context.
    LoopbackListener listener;

    // Accept one connection and hold it open without sending anything.  The
    // OCM's hello timer should fire and close its side.
    std::atomic<bool> release_server(false);
    JoiningThread server_thread([&listener, &release_server]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (!ec) {
            // Keep the socket open to sustain the TCP connection until the
            // test is done with it, rather than for a fixed interval that
            // would also be the test's floor.
            while (!release_server.load())
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    });

    // Give the server thread a moment to start listening.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // The manager reads its candidates from a peer cache in a scratch
    // directory: the PeerCache constructor writes the default config when the
    // file does not exist, and that must not touch the real user config.
    ScratchPeerCache scratch("dqvn-ocm-hello-timeout-test");
    scratch.cache().add("test", listener.peer());

    // A keypair is needed for message signing, even though no message will
    // actually be signed in this test.
    ComponentState state = make_state("C_testclient1");

    // Create the io_context and OutboundConnectionManager.
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    std::string handler_error;
    bool handler_socket_null = false;

    // Start with a short hello timeout so the test completes quickly.
    // maxRetries=2 allows one retry after the first hello timeout; on the
    // third try_next() the cache is exhausted, which the manager reports
    // through the handler rather than throwing.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-hello-timeout-test",
               nlohmann::json::object(),
               2,       // maxRetries
               0,       // tcpTimeout (no TCP timeout -- the listener is ready)
               60,      // maxClockSkew
               1,       // helloTimeout (1 second)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   handler_called = true;
                   handler_socket_null = !socket;
                   handler_error = std::move(error);
               });

    // Run the io_context.  The hello timer fires after ~1s, fail_attempt
    // is called, try_next() retries, the second hello timer fires, and on
    // the third try the cache is exhausted: the handler is called with the
    // failure, exactly as it is for a single failed attempt.  Nothing is
    // thrown -- an exception here would escape the io_context and take the
    // process down.
    io.run();

    // The test should complete in about 2-3 seconds (2 * 1s hello timeout
    // plus some overhead).
    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "handler should report the exhausted cache, got: " + handler_error,
        handler_error.find("no peers to try") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("no socket should be handed over",
                           handler_socket_null);

    // Clean up: stop the manager and close the acceptor so the server
    // thread's accept path finishes promptly.
    mgr->stop();
    listener.acceptor().close();

    release_server.store(true);
    server_thread.join();
}

void
OutboundConnectSuite::testTcpTimeoutCancelledOnConnect()
{
    using namespace dqvn;

    // A listener that accepts a connection and sends a valid node hello.  The
    // OCM connects with a short TCP timeout and a long hello timeout.  Without
    // the bugfix the TCP timer remains armed after connect, fires, and closes
    // the socket before the hello arrives.
    LoopbackListener listener;

    // Server keypair and state for building a signed hello.
    ComponentState server_state = make_state("N_peernode1");

    // Run the accept in a background thread: accept, build a valid
    // NodeHello_v1, and send it over the socket.
    JoiningThread server_thread([&listener, &server_state]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (ec)
            return;

        send_hello(sock, server_state, "test-server", {listener.address()});
    });

    // Give the server thread a moment to start listening.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-tcp-timeout-test");
    scratch.cache().add("test", listener.peer());

    // Client identity.
    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    std::string handler_error;

    // Start with a short TCP timeout (1s) and a long hello timeout (10s).
    // If the TCP timer is not cancelled on connect, it fires at 1s and
    // kills the connection before the hello arrives.  With the fix the
    // connection should succeed promptly.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-tcp-timeout-test",
               nlohmann::json::object(),
               0,       // maxRetries (no retries -- expect first-try success)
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

    // Run the io_context.  The connection should succeed.
    io.run();

    // Verify the handler was called and reported success.
    CPPUNIT_ASSERT_MESSAGE("handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("handler error should be empty",
                           handler_error.empty());

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundConnectSuite::testConnectionStateTransitions()
{
    using namespace dqvn;

    // Set up a listener that accepts a connection and sends a valid node
    // hello, exactly like testTcpTimeoutCancelledOnConnect.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_peernode1");

    JoiningThread server_thread([&listener, &server_state]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (ec)
            return;

        send_hello(sock, server_state, "test-server", {listener.address()});
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-state-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    std::string handler_error;

    // Capture debug+ messages so we can verify the state transition log lines
    // written by set_current_state().
    LogCapture log(Severity::debug);

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-state-test",
               nlohmann::json::object(),
               0,       // maxRetries (no retries -- expect first-try success)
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

    // Verify the connection state machine reached the final state.
    CPPUNIT_ASSERT_EQUAL_MESSAGE("should have exactly 1 connection entry",
                                 std::size_t(1), state.connections().size());
    const Connection& conn = state.connections()[0];
    CPPUNIT_ASSERT_EQUAL_MESSAGE("final state should be established",
                                 ConnectionState::established, conn.state);

    // Verify the debug log shows all four state transitions in order.
    const std::string log_text = log.text();
    const std::string port_str = std::to_string(listener.port());

    CPPUNIT_ASSERT_MESSAGE("missing disconnected state transition",
        log_text.find("connection state: 127.0.0.1:" + port_str
                       + " -> 0 (new") != std::string::npos);

    CPPUNIT_ASSERT_MESSAGE("missing connecting state transition",
        log_text.find("connection state: 127.0.0.1:" + port_str
                       + " 0 -> 1") != std::string::npos);

    CPPUNIT_ASSERT_MESSAGE("missing hello_wait state transition",
        log_text.find("connection state: 127.0.0.1:" + port_str
                       + " 1 -> 2") != std::string::npos);

    CPPUNIT_ASSERT_MESSAGE("missing established state transition",
        log_text.find("connection state: 127.0.0.1:" + port_str
                       + " 2 -> 3") != std::string::npos);

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}
