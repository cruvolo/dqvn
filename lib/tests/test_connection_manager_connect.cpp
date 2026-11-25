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
//
// The last three tests cover the case where a completion the manager has
// stopped waiting for still runs.  An attempt that ends leaves completions
// behind: closing its socket delivers them (with operation_aborted, deferred
// until after the next attempt has started), and a timer expiry the reactor has
// already queued cannot be recalled by cancel(), so it is delivered with no
// error at all -- exactly like a genuine timeout.  Each of these tests puts the
// manager in the state that produces one of those completions and asserts that
// the peer on the wire is still reached:
//
//   testStaleHelloReadDoesNotFailNextAttempt  an abandoned read of the previous
//                                             attempt must not fail this one
//   testTcpTimeoutDoesNotKillConnectedSocket  an expiry queued with the connect
//                                             completion must not close a socket
//                                             that is already connected
//   testHelloTimeoutDoesNotDropArrivedHello   an expiry queued with the hello
//                                             read must not drop a hello that
//                                             has arrived

#include "test_connection_manager_common.h"

#include <cppunit/extensions/HelperMacros.h>

#include <chrono>
#include <optional>

using namespace dqvn_ocm_test;

class OutboundConnectSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundConnectSuite);
    CPPUNIT_TEST(testOutboundHelloTimeout);
    CPPUNIT_TEST(testTcpTimeoutCancelledOnConnect);
    CPPUNIT_TEST(testConnectionStateTransitions);
    CPPUNIT_TEST(testStaleHelloReadDoesNotFailNextAttempt);
    CPPUNIT_TEST(testTcpTimeoutDoesNotKillConnectedSocket);
    CPPUNIT_TEST(testHelloTimeoutDoesNotDropArrivedHello);
    CPPUNIT_TEST(testLeftoverFrameDoesNotFeedNextAttempt);
    CPPUNIT_TEST(testNegativeMaxRetriesIsOneAttempt);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOutboundHelloTimeout();
    void testTcpTimeoutCancelledOnConnect();
    void testConnectionStateTransitions();
    void testStaleHelloReadDoesNotFailNextAttempt();
    void testTcpTimeoutDoesNotKillConnectedSocket();
    void testHelloTimeoutDoesNotDropArrivedHello();
    void testLeftoverFrameDoesNotFeedNextAttempt();
    void testNegativeMaxRetriesIsOneAttempt();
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
            // test is done with it.  The wait is bounded so a regression that
            // keeps the manager from connecting cannot leave this thread --
            // and the join at the end of the test -- waiting forever.
            wait_for_flag(release_server, 10000);
        }
    });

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

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(release_server);
    guard.add(*mgr);
    guard.add(listener.acceptor());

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

void
OutboundConnectSuite::testStaleHelloReadDoesNotFailNextAttempt()
{
    using namespace dqvn;

    // Two peers are due.  The one dialed first accepts the connection and then
    // says nothing, so its attempt ends on the hello timeout while its hello
    // read is still outstanding; the manager then dials the second peer, which
    // completes the handshake.  Closing the first attempt's socket delivers the
    // abandoned read, and that completion runs after the second attempt has
    // started: without an attempt identity to check, it fails the second
    // attempt, records an attempt against the peer that never got a chance, and
    // ends the pass with "no peers to try".
    //
    // The silent peer is bound below the ephemeral range and the good peer
    // inside it, so the silent one is dialed first: PeerSelection takes the
    // lowest (address, port) candidate.
    LoopbackListener silent(LoopbackListener::LowPort{});

    // The good peer's listener is re-created if the kernel hands it a port
    // below the silent peer's, which would reverse the dial order and make this
    // test pass without exercising anything.
    std::optional<LoopbackListener> good;
    for (int attempt = 0; attempt < 10
         && (!good || good->port() <= silent.port()); ++attempt) {
        good.emplace();
    }
    CPPUNIT_ASSERT_MESSAGE("the silent peer must be dialed first",
                           good->port() > silent.port());

    ComponentState server_state = make_state("N_peernode1");

    // Accept the connection and hold it open without sending a hello: the
    // manager's hello timer is what ends this attempt.  Both accepts are
    // bounded, so a regression that keeps the manager away from either peer
    // fails the test rather than hanging it.
    std::atomic<bool> release_server(false);
    JoiningThread silent_thread([&silent, &release_server]() {
        boost::asio::ip::tcp::socket sock(silent.io());
        if (!accept_with_deadline(silent.acceptor(), sock, 10000))
            return;
        wait_for_flag(release_server, 10000);
    });

    JoiningThread good_thread([&good, &server_state]() {
        boost::asio::ip::tcp::socket sock(good->io());
        if (!accept_with_deadline(good->acceptor(), sock, 10000))
            return;
        serve_hello(sock, server_state);
    });

    ScratchPeerCache scratch("dqvn-ocm-stale-completion-test");
    scratch.cache().add("test", silent.peer());
    scratch.cache().add("test", good->peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    bool handler_socket_null = true;
    std::string handler_remote_id;
    std::string handler_error;

    LogCapture log(Severity::info);

    // maxRetries=3 leaves the second attempt a budget: the pass must reach the
    // good peer after losing the first.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-stale-completion-test",
               nlohmann::json::object(),
               3,       // maxRetries
               0,       // tcpTimeout (the silent peer accepts at once)
               60,      // maxClockSkew
               1,       // helloTimeout (1 second)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string remote_id,
                   std::string error) {
                   handler_called = true;
                   handler_socket_null = !socket;
                   handler_remote_id = std::move(remote_id);
                   handler_error = std::move(error);
               });

    // Bounded rather than io.run(): a regression that leaves the pass with work
    // outstanding and no progress must fail this test rather than hang it.
    io.run_for(std::chrono::seconds(20));

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);

    // The first attempt really did end on the hello timeout: without this the
    // test could pass because the silent peer was never tried.
    const std::string log_text = log.text();
    CPPUNIT_ASSERT_MESSAGE("the first attempt should have timed out on hello",
        log_text.find("attempt failed: hello timeout") != std::string::npos);

    CPPUNIT_ASSERT_MESSAGE(
        "the second peer should have been reached, got: " + handler_error,
        !handler_socket_null && handler_error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the second peer's id",
                                 std::string("N_peernode1"), handler_remote_id);

    // The abandoned read must not be reported at all, let alone against the
    // peer the second attempt dialed.
    CPPUNIT_ASSERT_MESSAGE("the abandoned read must not be reported",
        log_text.find("attempt failed: read hello failed")
            == std::string::npos);

    // The peer that was reached carries no attempt from the failed first
    // attempt, and the silent peer carries exactly its own.
    const std::optional<PeerInfo> silent_info =
        scratch.cache().peer_info("test", silent.peer());
    CPPUNIT_ASSERT_MESSAGE("the silent peer's attempt should be recorded",
        silent_info
            && silent_info->connectAttemptCount == 1);
    const std::optional<PeerInfo> good_info =
        scratch.cache().peer_info("test", good->peer());
    CPPUNIT_ASSERT_MESSAGE("the good peer should be recorded as connected",
        good_info && good_info->id == "N_peernode1");

    // Clean up.
    mgr->stop();
    silent.acceptor().close();
    good->acceptor().close();
    release_server.store(true);
    silent_thread.join();
    good_thread.join();
}

void
OutboundConnectSuite::testTcpTimeoutDoesNotKillConnectedSocket()
{
    using namespace dqvn;

    // The peer accepts at once, but the io_context is held un-run past the TCP
    // timeout, so the connect completion and the timeout expiry are ready in the
    // same reactor wakeup.  An expiry the reactor has already queued is
    // delivered with no error even though the timer was cancelled, so a handler
    // that acts on expiry alone closes a socket that is already connected and
    // fails the attempt with a timeout that never happened.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_peernode1");

    std::atomic<bool> accepted(false);
    JoiningThread server_thread([&listener, &server_state, &accepted]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        // The handshake is up: the manager's connect completion is ready, even
        // though its loop has not run yet.
        accepted.store(true);
        serve_hello(sock, server_state);
    });

    ScratchPeerCache scratch("dqvn-ocm-tcp-race-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(accepted);
    guard.add(*mgr);
    guard.add(listener.acceptor());

    bool handler_called = false;
    bool handler_socket_null = true;
    std::string handler_error;

    LogCapture log(Severity::warn);

    // Start the attempt, wait for the peer's accept, then hold the loop un-run
    // past the timeout.  The accept confirms the TCP handshake is complete, so
    // holding the loop (rather than sleeping inside a handler) leaves the
    // connect completion ready and the 1s expiry certainly elapsed when the
    // loop first runs; both are then delivered in the same reactor wakeup.
    const auto started = std::chrono::steady_clock::now();
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-tcp-race-test",
               nlohmann::json::object(),
               1,       // maxRetries
               1,       // tcpTimeout (1 second)
               60,      // maxClockSkew
               10,      // helloTimeout (10s: the expiry under test is the TCP one)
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

    CPPUNIT_ASSERT_MESSAGE("the peer should have accepted the connection",
                           wait_for_flag(accepted, 10000));
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));

    // Bounded rather than io.run(), for the reason given in the test above.
    io.run_for(std::chrono::seconds(20));
    const auto elapsed = std::chrono::steady_clock::now() - started;

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);

    // The loop really was held past the timeout: without this the completions
    // would not have been ready together and the test would exercise nothing.
    CPPUNIT_ASSERT_MESSAGE(
        "the loop should have been held past the TCP timeout",
        elapsed >= std::chrono::milliseconds(1000));

    CPPUNIT_ASSERT_MESSAGE(
        "the peer that connected should have been reached, got: " + handler_error,
        !handler_socket_null && handler_error.empty());
    CPPUNIT_ASSERT_MESSAGE("the timeout that never happened must not be logged",
                           log.text().find("TCP connect timeout")
                               == std::string::npos);

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundConnectSuite::testHelloTimeoutDoesNotDropArrivedHello()
{
    using namespace dqvn;

    // The peer accepts at once and sends its hello as soon as the test lets it.
    // The loop is then held un-run until after the hello timer expires, so the
    // hello (readable but not yet read) and the expiry are ready in the same
    // reactor wakeup when the loop returns.  A handler that fails the attempt
    // on expiry alone drops a peer that answered in time.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_peernode1");

    std::atomic<bool> send_hello_now(false);
    std::atomic<bool> hello_sent(false);
    JoiningThread server_thread(
        [&listener, &server_state, &send_hello_now, &hello_sent]() {
            boost::asio::ip::tcp::socket sock(listener.io());
            if (!accept_with_deadline(listener.acceptor(), sock, 10000))
                return;
            // Hold the hello until the manager's loop has processed the
            // connect and armed the hello timer, then send it so it is waiting
            // in the socket, unread, when that timer expires.
            wait_for_flag(send_hello_now, 10000);
            if (!send_hello(sock, server_state, "ocm-test-server",
                            {listener.address()}))
                return;
            hello_sent.store(true);

            // Read the manager's hello reply so the connection stays open for
            // the established handshake.
            boost::system::error_code ec;
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
        });

    ScratchPeerCache scratch("dqvn-ocm-hello-race-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(send_hello_now);
    guard.add(hello_sent);
    guard.add(*mgr);
    guard.add(listener.acceptor());

    bool handler_called = false;
    bool handler_socket_null = true;
    std::string handler_error;

    LogCapture log(Severity::warn);

    // Drive the loop until the connect completion is processed: that arms the
    // hello read and the 2s hello timer.  Then let the peer send its hello and
    // hold the loop un-run for longer than the timer, so the hello bytes and
    // the expiry are both ready when the loop next runs.  Holding from here
    // rather than sleeping inside a timer handler keeps the handler from
    // blocking for seconds and makes the overlap independent of load.
    const auto started = std::chrono::steady_clock::now();
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-hello-race-test",
               nlohmann::json::object(),
               1,       // maxRetries
               0,       // tcpTimeout (the peer accepts at once)
               60,      // maxClockSkew
               2,       // helloTimeout (2 seconds)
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

    io.run_for(std::chrono::milliseconds(100));

    const auto held_started = std::chrono::steady_clock::now();
    send_hello_now.store(true);
    CPPUNIT_ASSERT_MESSAGE("the peer should have sent its hello",
                           wait_for_flag(hello_sent, 10000));
    std::this_thread::sleep_for(std::chrono::milliseconds(2200));
    io.restart();

    // Bounded rather than io.run(), for the reason given in the test above.
    io.run_for(std::chrono::seconds(20));
    const auto elapsed = std::chrono::steady_clock::now() - started;
    const auto held = std::chrono::steady_clock::now() - held_started;

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);

    // The loop really was held past the hello timeout (see the test above for
    // why this is asserted).
    CPPUNIT_ASSERT_MESSAGE(
        "the loop should have been held past the hello timeout",
        held >= std::chrono::milliseconds(2000));
    CPPUNIT_ASSERT_MESSAGE(
        "the attempt should have taken at least the hold",
        elapsed >= std::chrono::milliseconds(2000));

    CPPUNIT_ASSERT_MESSAGE(
        "the peer that answered in time should have been reached, got: "
            + handler_error,
        !handler_socket_null && handler_error.empty());
    CPPUNIT_ASSERT_MESSAGE("the timeout that did not happen must not be logged",
        log.text().find("attempt failed: hello timeout") == std::string::npos);

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundConnectSuite::testLeftoverFrameDoesNotFeedNextAttempt()
{
    using namespace dqvn;

    // The peer dialed first sends two frames in one segment: the manager reads
    // the first (a hello it must refuse) and the second is left in the read
    // buffer when the attempt ends.  The manager then dials a second peer,
    // which serves a valid hello.  A buffer that survives the attempt boundary
    // hands the leftover to that second attempt: its hello read completes
    // immediately from bytes the first peer sent, the parse fails, and the peer
    // that would have answered properly is lost.
    LoopbackListener bad(LoopbackListener::LowPort{});

    // Re-created if the kernel hands it a port below the first peer's, which
    // would reverse the dial order (see the stale-read test above).
    std::optional<LoopbackListener> good;
    for (int attempt = 0; attempt < 10
         && (!good || good->port() <= bad.port()); ++attempt) {
        good.emplace();
    }
    CPPUNIT_ASSERT_MESSAGE("the peer with the leftover must be dialed first",
                           good->port() > bad.port());

    ComponentState server_state = make_state("N_peernode1");

    std::atomic<bool> release_server(false);
    JoiningThread bad_thread([&bad, &release_server]() {
        boost::asio::ip::tcp::socket sock(bad.io());
        if (!accept_with_deadline(bad.acceptor(), sock, 10000))
            return;
        // One write, two lines: the first is read as this peer's hello and
        // refused, the second stays in the manager's buffer.  Then hold the
        // connection open so the attempt ends on its own terms.
        const std::string two_frames = "not-a-hello-at-all\nleftover-frame\n";
        boost::system::error_code ec;
        boost::asio::write(sock, boost::asio::buffer(two_frames), ec);
        wait_for_flag(release_server, 10000);
    });

    JoiningThread good_thread([&good, &server_state]() {
        boost::asio::ip::tcp::socket sock(good->io());
        if (!accept_with_deadline(good->acceptor(), sock, 10000))
            return;
        serve_hello(sock, server_state);
    });

    ScratchPeerCache scratch("dqvn-ocm-leftover-test");
    scratch.cache().add("test", bad.peer());
    scratch.cache().add("test", good->peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    bool handler_socket_null = true;
    std::string handler_remote_id;
    std::string handler_error;

    LogCapture log(Severity::info);

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-leftover-test",
               nlohmann::json::object(),
               3,       // maxRetries
               0,       // tcpTimeout (the first peer accepts at once)
               60,      // maxClockSkew
               5,       // helloTimeout (5s: the timeouts are not what this tests)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string remote_id,
                   std::string error) {
                   handler_called = true;
                   handler_socket_null = !socket;
                   handler_remote_id = std::move(remote_id);
                   handler_error = std::move(error);
               });

    // Bounded rather than io.run(): a regression that leaves the pass with work
    // outstanding and no progress must fail this test rather than hang it.
    io.run_for(std::chrono::seconds(20));

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);

    // The first attempt really did refuse the first peer's frame.
    const std::string log_text = log.text();
    CPPUNIT_ASSERT_MESSAGE("the first peer's hello should have been refused",
        log_text.find("attempt failed: bad hello") != std::string::npos);

    CPPUNIT_ASSERT_MESSAGE(
        "the second peer should have been reached, got: " + handler_error,
        !handler_socket_null && handler_error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the second peer's id",
                                 std::string("N_peernode1"), handler_remote_id);

    // The second attempt must have read the second peer's hello, not the first
    // peer's leftover: the pass ends on the connection, not on an exhausted
    // cache, and the leftover never became a second failure.
    CPPUNIT_ASSERT_MESSAGE("the pass should not have ended exhausted",
        log_text.find("no peers left to try") == std::string::npos);

    // Clean up.
    mgr->stop();
    bad.acceptor().close();
    good->acceptor().close();
    release_server.store(true);
    bad_thread.join();
    good_thread.join();
}

void
OutboundConnectSuite::testNegativeMaxRetriesIsOneAttempt()
{
    using namespace dqvn;

    // maxRetries is an int and the budget it feeds is a uint32_t.  A negative
    // value is invalid input -- the configuration layer refuses one -- but
    // narrowed without a check it becomes 4294967295, so a manager built
    // directly would dial every due peer it can find in one pass instead of the
    // one attempt its contract promises.  The configuration never produces one;
    // the library can be handed one.
    //
    // One pass, one attempt: the peer dialed first accepts and never answers,
    // so the attempt ends on the hello timeout and the pass is over -- the
    // second peer is not dialed at all.
    LoopbackListener silent(LoopbackListener::LowPort{});

    std::optional<LoopbackListener> good;
    for (int attempt = 0; attempt < 10
         && (!good || good->port() <= silent.port()); ++attempt) {
        good.emplace();
    }
    CPPUNIT_ASSERT_MESSAGE("the silent peer must be dialed first",
                           good->port() > silent.port());

    std::atomic<bool> release_server(false);
    JoiningThread silent_thread([&silent, &release_server]() {
        boost::asio::ip::tcp::socket sock(silent.io());
        if (!accept_with_deadline(silent.acceptor(), sock, 10000))
            return;
        wait_for_flag(release_server, 10000);
    });

    JoiningThread good_thread([&good]() {
        boost::asio::ip::tcp::socket sock(good->io());
        if (!accept_with_deadline(good->acceptor(), sock, 10000))
            return;
        // A peer that answers, so a manager with a budget to spend would
        // connect here.
        ComponentState state = make_state("N_peernode1");
        serve_hello(sock, state);
    });

    ScratchPeerCache scratch("dqvn-ocm-negative-retries-test");
    scratch.cache().add("test", silent.peer());
    scratch.cache().add("test", good->peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    std::string handler_error;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-negative-retries-test",
               nlohmann::json::object(),
               -1,      // maxRetries (invalid: one attempt, not four billion)
               0,       // tcpTimeout (the silent peer accepts at once)
               60,      // maxClockSkew
               1,       // helloTimeout (1 second)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                   std::string /*remote_id*/,
                   std::string error) {
                   handler_called = true;
                   handler_error = std::move(error);
               });

    io.run_for(std::chrono::seconds(20));

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
    CPPUNIT_ASSERT_MESSAGE("the pass should have ended exhausted, got: "
                               + handler_error,
                           handler_error.find("no peers") != std::string::npos);

    // Exactly one attempt was made, and it was the first peer's.
    const std::optional<PeerInfo> silent_info =
        scratch.cache().peer_info("test", silent.peer());
    CPPUNIT_ASSERT_MESSAGE("the first peer's attempt should be recorded",
        silent_info && silent_info->connectAttemptCount == 1);
    const std::optional<PeerInfo> good_info =
        scratch.cache().peer_info("test", good->peer());
    CPPUNIT_ASSERT_MESSAGE("the second peer must not have been dialed",
        good_info && good_info->connectAttemptCount == 0);

    // Clean up.
    mgr->stop();
    silent.acceptor().close();
    good->acceptor().close();
    release_server.store(true);
    silent_thread.join();
    good_thread.join();
}
