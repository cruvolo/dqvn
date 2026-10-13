// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// Unit tests for dqvn::OutboundConnectionManager (lib/src/OutboundConnectionManager.cpp),
// folded into libdqvn.so, run via `make test` (cppunit).
//
// These tests exercise the outbound connection manager's timeout behavior by
// connecting to a local TCP listener that accepts but never sends a hello.
// The manager's hello timer fires, the attempt fails, and retries are exhausted.
//
// testTcpTimeoutCancelledOnConnect verifies that the TCP connect timer is
// cancelled once the TCP connection is established -- without the fix the
// timer remains armed and closes the connection before the hello arrives.

#include <atomic>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/core/null_deleter.hpp>
#include <boost/log/core/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>

#include <Base64.h>
#include <Bytes.h>
#include <Util.h>
#include <OutboundConnectionManager.h>
#include <Log.h>
#include <Message.h>
#include <ProtocolErrors.h>

#include <crypto/Ed25519KeyPair.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    namespace fs = std::filesystem;

    // Server side of the outbound handshake: send a nodeHello_v1 for
    // `server_state`'s identity, then read the connecting manager's hello
    // reply.  Returns true when the exchange completed.  The caller supplies
    // the state so that anything it sends afterwards (a goodbye_v1, say) is
    // signed by the same key the manager learned from this hello.
    bool
    serve_hello(boost::asio::ip::tcp::socket& sock, dqvn::ComponentState& server_state)
    {
        using namespace dqvn;

        auto nh = std::make_unique<NodeHelloPayload>();
        nh->id = server_state.id();
        nh->userAgent = "ocm-test-server";
        nh->publicKey = server_state.keypair()->public_key_pem();
        // nodeHello_v1 requires a non-empty listeningOn list.
        nh->listeningOn.push_back("127.0.0.1:16230");
        nh->networkParams = nlohmann::json::object();
        nh->networkParams["name"] = "test";

        boost::system::error_code ec;
        {
            const int64_t now = dqvn::now();
            Message msg(std::move(nh), server_state, "*", now + 30);
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
            if (ec)
                return false;
        }

        boost::asio::streambuf buf;
        boost::asio::read_until(sock, buf, '\n', ec);
        return !ec;
    }
}

// A thread that joins on destruction.
//
// Several tests drive a fake peer on a second thread and join it at the end.
// If an assertion fails first, the test body unwinds with that thread still
// joinable, and std::thread's destructor calls std::terminate -- which aborts
// the whole test binary and hides the failure that caused the unwind.  Joining
// in the destructor reports the failure instead.
class JoiningThread
{
public:
    template <typename F>
    explicit JoiningThread(F&& body)
        : thread_(std::forward<F>(body))
    {
    }

    ~JoiningThread()
    {
        if (thread_.joinable())
            thread_.join();
    }

    void join()
    {
        if (thread_.joinable())
            thread_.join();
    }

    JoiningThread(const JoiningThread&) = delete;
    JoiningThread& operator=(const JoiningThread&) = delete;

private:
    std::thread thread_;
};

class OutboundConnectionManagerSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundConnectionManagerSuite);
    CPPUNIT_TEST(testOutboundHelloTimeout);
    CPPUNIT_TEST(testTcpTimeoutCancelledOnConnect);
    CPPUNIT_TEST(testConnectionStateTransitions);
    CPPUNIT_TEST(testPeerDiscoveryTimer);
    CPPUNIT_TEST(testDiscoveryRespMergedIntoCache);
    CPPUNIT_TEST(testOutboundPingPong);
    CPPUNIT_TEST(testSubscribeReqSentAfterHandshake);
    CPPUNIT_TEST(testPubkeyMismatchSendsErrorV1);
    CPPUNIT_TEST(testDisconnectHandlerOnPeerClose);
    CPPUNIT_TEST(testSendMessageAfterDisconnectIsSafe);
    CPPUNIT_TEST(testSrcMismatchRejected);
    CPPUNIT_TEST(testRelayedMessageVerifiedAgainstOriginatorKey);
    CPPUNIT_TEST(testStuffedQueueStillClosesOnPongTimeout);
    CPPUNIT_TEST(testTargetPeerIsDialed);
    CPPUNIT_TEST(testTargetPeerOutOfRetriesIsNotDialed);
    CPPUNIT_TEST(testFailedAttemptClosesConnectionSlot);
    CPPUNIT_TEST(testNodeHelloAdvertisesNetworkAndListeningOn);
    CPPUNIT_TEST(testSelfHelloDroppedBeforeReply);
    CPPUNIT_TEST(testPeerSelectionSkipsSelf);
    CPPUNIT_TEST(testPeerSelectionTimeGate);
    CPPUNIT_TEST(testPeerSelectionPicksLeastRecentlyAttempted);
    CPPUNIT_TEST(testCachePeerInBackoffNotDialed);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOutboundHelloTimeout();
    void testTcpTimeoutCancelledOnConnect();
    void testConnectionStateTransitions();
    void testPeerDiscoveryTimer();
    void testDiscoveryRespMergedIntoCache();
    void testOutboundPingPong();
    void testSubscribeReqSentAfterHandshake();
    void testPubkeyMismatchSendsErrorV1();
    void testDisconnectHandlerOnPeerClose();
    void testSendMessageAfterDisconnectIsSafe();
    void testSrcMismatchRejected();
    void testRelayedMessageVerifiedAgainstOriginatorKey();
    void testStuffedQueueStillClosesOnPongTimeout();
    void testTargetPeerIsDialed();
    void testTargetPeerOutOfRetriesIsNotDialed();
    void testFailedAttemptClosesConnectionSlot();
    void testNodeHelloAdvertisesNetworkAndListeningOn();
    void testSelfHelloDroppedBeforeReply();
    void testPeerSelectionSkipsSelf();
    void testPeerSelectionTimeGate();
    void testPeerSelectionPicksLeastRecentlyAttempted();
    void testCachePeerInBackoffNotDialed();
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundConnectionManagerSuite);

void
OutboundConnectionManagerSuite::testOutboundHelloTimeout()
{
    using namespace dqvn;

    // Create a TCP listener on loopback that accepts one connection but
    // never sends a hello.  The listener runs in a separate thread so the
    // test can drive the async io_context.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    // Run the accept in a background thread: accept one connection and
    // hold it open without sending anything.  The OCM's hello timer
    // should fire and close its side.
    JoiningThread server_thread([&acceptor, &server_io]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(server_io);
        acceptor.accept(sock, ec);
        if (!ec) {
            // Keep the socket open to sustain the TCP connection.
            std::this_thread::sleep_for(std::chrono::seconds(5));
        }
    });

    // Give the server thread a moment to start listening.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Create a scratch PeerCache in a temp directory.
    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    const std::string cache_path = (tmp_dir / "peers.json").string();

    // PeerCache constructor writes the default config if the file does
    // not exist (via the implicit Platform dependency).  We give it an
    // explicit path in a temp directory so it never touches the real
    // user config.
    PeerCache cache(cache_path);

    // Add the local listener as a peer in the cache.
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"),
                    listen_port};
    cache.add("test", peer);

    // Create a ComponentState with a keypair (needed for message signing,
    // even though no message will actually be signed in this test).
    auto kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(kp)));

    // Create the io_context and OutboundConnectionManager.
    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    bool handler_called = false;
    std::string handler_error;
    bool handler_socket_null = false;

    // Start with a short hello timeout so the test completes quickly.
    // maxRetries=2 allows one retry after the first hello timeout; on the
    // third try_next() the cache is exhausted, which the manager reports
    // through the handler rather than throwing.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-test",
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
    // thread's accept-or-sleep path finishes promptly.
    mgr->stop();
    acceptor.close();

    server_thread.join();

    // Clean up the temp directory.
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testTcpTimeoutCancelledOnConnect()
{
    using namespace dqvn;

    // Create a TCP listener that accepts a connection and sends a valid
    // node hello.  The OCM connects with a short TCP timeout and a long
    // hello timeout.  Without the bugfix the TCP timer remains armed after
    // connect, fires, and closes the socket before the hello arrives.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    // Server keypair and state for building a signed hello.
    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("peer-node-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    // Run the accept in a background thread: accept, build a valid
    // NodeHello_v1, and send it over the socket.
    JoiningThread server_thread(
        [&acceptor, &server_state, listen_port, &server_io]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;

            auto payload = std::make_unique<NodeHelloPayload>();
            payload->id = server_state.id();
            payload->userAgent = "test-server";
            payload->listeningOn.push_back(
                "127.0.0.1:" + std::to_string(listen_port));
            if (server_state.keypair())
                payload->publicKey = server_state.keypair()->public_key_pem();
            payload->networkParams = nlohmann::json::object();
            payload->networkParams["name"] = "test";

            const int64_t now = dqvn::now();
            Message msg(std::move(payload), server_state, "*", now + 30);
            const std::string wire = msg.serialize();

            boost::asio::write(sock, boost::asio::buffer(wire), ec);
        });

    // Give the server thread a moment to start listening.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Scratch PeerCache in a temp directory.
    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-tcp-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    const std::string cache_path = (tmp_dir / "peers.json").string();

    PeerCache cache(cache_path);
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"),
                    listen_port};
    cache.add("test", peer);

    // Client keypair and state.
    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    bool handler_called = false;
    std::string handler_error;

    // Start with a short TCP timeout (1s) and a long hello timeout (10s).
    // If the TCP timer is not cancelled on connect, it fires at 1s and
    // kills the connection before the hello arrives.  With the fix the
    // connection should succeed promptly.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-tcp-test",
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
    acceptor.close();
    server_thread.join();
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testConnectionStateTransitions()
{
    using namespace dqvn;

    // Set up a TCP listener that accepts a connection and sends a valid
    // node hello, exactly like testTcpTimeoutCancelledOnConnect.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("peer-node-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    JoiningThread server_thread(
        [&acceptor, &server_state, listen_port, &server_io]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;

            auto payload = std::make_unique<NodeHelloPayload>();
            payload->id = server_state.id();
            payload->userAgent = "test-server";
            payload->listeningOn.push_back(
                "127.0.0.1:" + std::to_string(listen_port));
            if (server_state.keypair())
                payload->publicKey = server_state.keypair()->public_key_pem();
            payload->networkParams = nlohmann::json::object();
            payload->networkParams["name"] = "test";

            const int64_t now = dqvn::now();
            Message msg(std::move(payload), server_state, "*", now + 30);
            const std::string wire = msg.serialize();

            boost::asio::write(sock, boost::asio::buffer(wire), ec);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-state-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    const std::string cache_path = (tmp_dir / "peers.json").string();

    PeerCache cache(cache_path);
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"),
                    listen_port};
    cache.add("test", peer);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    bool handler_called = false;
    std::string handler_error;

    // Set up a log capture sink that accepts debug+ messages so we can
    // verify state transition log lines from set_current_state().
    std::ostringstream log_buf;
    auto capture_sink = boost::make_shared<
        boost::log::sinks::synchronous_sink<
            boost::log::sinks::text_ostream_backend>>();
    capture_sink->locked_backend()->add_stream(
        boost::shared_ptr<std::ostream>(&log_buf, boost::null_deleter()));
    capture_sink->set_filter(
        boost::log::expressions::attr<Severity>("Severity") >= Severity::debug);
    boost::log::core::get()->add_sink(capture_sink);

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

    boost::log::core::get()->remove_sink(capture_sink);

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
    const std::string log_text = log_buf.str();
    const std::string port_str = std::to_string(listen_port);

    CPPUNIT_ASSERT_MESSAGE("missing disconnected state transition",
        log_text.find("connection state: 127.0.0.1:" + port_str
                       + " -> 0 (new)") != std::string::npos);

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
    acceptor.close();
    server_thread.join();
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testPeerDiscoveryTimer()
{
    using namespace dqvn;

    // Set up a TCP listener that accepts a connection, sends a valid node
    // hello, reads the client hello, and then waits for a nodeDiscoveryReq.
    // The discovery request should arrive within the peerDiscoveryInterval.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("peer-node-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    std::atomic<bool> discovery_received(false);

    JoiningThread server_thread(
        [&acceptor, &server_state, listen_port, &server_io,
         &discovery_received]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;

            // Send a valid NodeHello.
            {
                auto payload = std::make_unique<NodeHelloPayload>();
                payload->id = server_state.id();
                payload->userAgent = "test-server";
                payload->listeningOn.push_back(
                    "127.0.0.1:" + std::to_string(listen_port));
                if (server_state.keypair())
                    payload->publicKey =
                        server_state.keypair()->public_key_pem();
                payload->networkParams = nlohmann::json::object();
                payload->networkParams["name"] = "test";

                const int64_t now = dqvn::now();
                Message msg(std::move(payload), server_state, "*", now + 30);
                const std::string wire = msg.serialize();
                boost::asio::write(sock, boost::asio::buffer(wire), ec);
            }

            // Read the client hello response (ignore it).
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (ec)
                return;

            // Spin-wait for the discovery request with short sleeps.
            // The discovery timer fires after peerDiscoveryInterval=1s,
            // so the request should arrive within ~2s (handshake + timer).
            boost::asio::streambuf disc_buf;
            for (int attempt = 0; attempt < 50; ++attempt) {
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(100));
                boost::system::error_code read_ec;
                boost::asio::read_until(
                    sock, disc_buf, '\n', read_ec);
                if (read_ec)
                    break;

                std::istream is(&disc_buf);
                std::string line;
                std::getline(is, line);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();

                try {
                    const Message msg = Message::deserialize(line);
                    if (msg.header().msgType == "nodeDiscoveryReq_v1") {
                        discovery_received.store(true);
                        return;
                    }
                } catch (...) {
                    // Not a valid message; keep waiting.
                }
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-disc-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    const std::string cache_path = (tmp_dir / "peers.json").string();

    PeerCache cache(cache_path);
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"),
                    listen_port};
    cache.add("test", peer);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    bool handler_called = false;
    std::string handler_error;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-disc-test",
               nlohmann::json::object(),
               0,       // maxRetries (expect first-try success)
               1,       // tcpTimeout (1 second)
               60,      // maxClockSkew
               10,      // helloTimeout (10s, should never fire)
               1,       // peerDiscoveryInterval (1 second)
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
        "peer discovery request was not received within timeout",
        discovery_received.load());

    // Verify discovery_req_sent_at was updated in the Connection entry.
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), state.connections().size());
    const Connection& conn = state.connections()[0];
    CPPUNIT_ASSERT_MESSAGE("discovery_req_sent_at should be non-zero",
                           conn.discovery_req_sent_at != 0);

    // Clean up.
    mgr->stop();
    acceptor.close();
    server_thread.join();
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testDiscoveryRespMergedIntoCache()
{
    using namespace dqvn;

    // Set up a TCP listener that accepts one connection, sends a valid node
    // hello, reads the client hello, and then sends a nodeDiscoveryResp_v1
    // containing test peers.  The OCM's established read loop processes the
    // response and merges the peers into the PeerCache.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("peer-node-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    JoiningThread server_thread(
        [&acceptor, &server_state, listen_port, &server_io]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;

            // Send a valid NodeHello.
            {
                auto payload = std::make_unique<NodeHelloPayload>();
                payload->id = server_state.id();
                payload->userAgent = "test-server";
                payload->listeningOn.push_back(
                    "127.0.0.1:" + std::to_string(listen_port));
                if (server_state.keypair())
                    payload->publicKey =
                        server_state.keypair()->public_key_pem();
                payload->networkParams = nlohmann::json::object();
                payload->networkParams["name"] = "test";

                const int64_t now = dqvn::now();
                Message msg(std::move(payload), server_state, "*", now + 30);
                const std::string wire = msg.serialize();
                boost::asio::write(sock, boost::asio::buffer(wire), ec);
            }

            // Read the client hello response (required before the OCM
            // transitions to established and starts the read loop).
            {
                boost::asio::streambuf buf;
                boost::asio::read_until(sock, buf, '\n', ec);
                if (ec)
                    return;
            }

            // Build and send a nodeDiscoveryResp_v1.
            {
                auto resp = std::make_unique<NodeDiscoveryRespPayload>();

                // Peer 1: addressable node with all identity fields.
                NodeInfo n1;
                n1.id = "peer-one-id";
                n1.userAgent = "peer-one-agent";
                n1.comment = "peer one comment";
                n1.publicKey =
                    crypto::Ed25519KeyPair::generate().public_key_pem();
                n1.listeningOn.push_back("127.0.0.1:9999");

                // Peer 2: node with identity + address.
                NodeInfo n2;
                n2.id = "peer-two-id";
                n2.userAgent = "peer-two-agent";
                n2.comment = "peer two comment";
                n2.publicKey =
                    crypto::Ed25519KeyPair::generate().public_key_pem();
                n2.listeningOn.push_back("127.0.0.1:9998");

                // Peer 3: duplicate of peer 1 (same address) -- should not
                // be added a second time.
                NodeInfo n3;
                n3.id = "peer-one-id";
                n3.userAgent = "peer-one-agent-v2";
                n3.comment = "peer one updated";
                n3.publicKey =
                    crypto::Ed25519KeyPair::generate().public_key_pem();
                n3.listeningOn.push_back("127.0.0.1:9999");

                resp->nodes.push_back(n1);
                resp->nodes.push_back(n2);
                resp->nodes.push_back(n3);

                const int64_t now = dqvn::now();
                Message msg(std::move(resp), server_state,
                            "test-client-id", now + 30);
                const std::string wire = msg.serialize();
                boost::asio::write(sock, boost::asio::buffer(wire), ec);
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-merge-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    const std::string cache_path = (tmp_dir / "peers.json").string();

    PeerCache cache(cache_path);
    const Peer server_peer{boost::asio::ip::make_address("127.0.0.1"),
                            listen_port};
    cache.add("test", server_peer);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    bool handler_called = false;
    std::string handler_error;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-merge-test",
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

    // Wait for the server thread to finish (socket close signals the OCM
    // read loop to stop, allowing io.run() to return).
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("handler error should be empty",
                           handler_error.empty());

    // Verify Peer 1 was added to the cache with all identity fields.
    const Peer peer1{boost::asio::ip::make_address("127.0.0.1"), 9999};
    auto info1 = cache.peer_info("test", peer1);
    CPPUNIT_ASSERT_MESSAGE("peer1 should be in address cache",
                           info1.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("peer-one-id"), info1->id);
    CPPUNIT_ASSERT_EQUAL(std::string("peer-one-agent"), info1->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("peer one comment"), info1->comment);
    CPPUNIT_ASSERT_MESSAGE("peer1 pubkey should be non-empty",
                           !info1->pubkey.empty());

    // Verify Peer 2 was added.
    CPPUNIT_ASSERT_MESSAGE("peer2 identity should be in cache",
                           cache.has_identity("test", "peer-two-id"));
    auto info2 = cache.identity_info("test", "peer-two-id");
    CPPUNIT_ASSERT_MESSAGE("peer2 identity info should exist",
                           info2.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("peer-two-agent"), info2->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("peer two comment"), info2->comment);
    CPPUNIT_ASSERT_MESSAGE("peer2 pubkey should be non-empty",
                           !info2->pubkey.empty());

    // Verify the server peer is still in the cache (not disturbed by the
    // merge of discovery response peers).
    const Peer server_peer_check{
        boost::asio::ip::make_address("127.0.0.1"), listen_port};
    CPPUNIT_ASSERT_MESSAGE("server peer should still be in cache",
                           cache.contains("test", server_peer_check));

    // Clean up.
    mgr->stop();
    acceptor.close();
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testOutboundPingPong()
{
    using namespace dqvn;

    // Set up a TCP listener that accepts one connection, performs the hello
    // exchange, sends a ping_v1, and verifies the pong_v1 response.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    // Server keypair for signing both the hello and the ping.
    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("ping-server-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    // Shared flag to confirm pong was received with the correct id.
    std::atomic<bool> pong_ok(false);

    JoiningThread server_thread(
        [&acceptor, &server_state, listen_port, &pong_ok, &server_io]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;

            // --- Send nodeHello_v1 ---
            auto nh_payload = std::make_unique<NodeHelloPayload>();
            nh_payload->id = server_state.id();
            nh_payload->userAgent = "ping-pong-server";
            nh_payload->listeningOn.push_back(
                "127.0.0.1:" + std::to_string(listen_port));
            if (server_state.keypair())
                nh_payload->publicKey =
                    server_state.keypair()->public_key_pem();
            nh_payload->networkParams = nlohmann::json::object();
            nh_payload->networkParams["name"] = "test";

            {
                const int64_t now = dqvn::now();
                Message msg(std::move(nh_payload), server_state,
                            "*", now + 30);
                boost::asio::write(sock, boost::asio::buffer(msg.serialize()),
                                   ec);
                if (ec) return;
            }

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

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-ping-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    const std::string cache_path = (tmp_dir / "peers.json").string();

    PeerCache cache(cache_path);
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"),
                    listen_port};
    cache.add("test", peer);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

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
    acceptor.close();
    server_thread.join();
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testSubscribeReqSentAfterHandshake()
{
    using namespace dqvn;

    // Set up a TCP listener / mock node that accepts one connection, sends a
    // valid nodeHello_v1, reads the client hello, and then verifies that a
    // subscribeReq_v1 arrives from the client after the handshake completes.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("test-server-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    std::atomic<bool> subscribe_received(false);
    std::string subscribe_payload_json;
    std::string subscribe_dest;

    JoiningThread server_thread(
        [&acceptor, &server_state, listen_port, &server_io,
         &subscribe_received, &subscribe_payload_json, &subscribe_dest]()
    {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(server_io);
        acceptor.accept(sock, ec);
        if (ec)
            return;

        // --- Send nodeHello_v1 ---
        {
            auto payload = std::make_unique<NodeHelloPayload>();
            payload->id = server_state.id();
            payload->userAgent = "test-server";
            payload->listeningOn.push_back(
                "127.0.0.1:" + std::to_string(listen_port));
            if (server_state.keypair())
                payload->publicKey =
                    server_state.keypair()->public_key_pem();
            payload->networkParams = nlohmann::json::object();
            payload->networkParams["name"] = "test";

            const int64_t now = dqvn::now();
            Message msg(std::move(payload), server_state, "*", now + 30);
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()),
                               ec);
            if (ec)
                return;
        }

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

    // --- OCM setup ---
    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-sub-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    const std::string cache_path = (tmp_dir / "peers.json").string();

    PeerCache cache(cache_path);
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"),
                    listen_port};
    cache.add("test", peer);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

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
        std::string("test-server-id"), subscribe_dest);
    CPPUNIT_ASSERT(subscribe_dest != "*");

    // Clean up.
    mgr->stop();
    acceptor.close();
    server_thread.join();
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testPubkeyMismatchSendsErrorV1()
{
    using namespace dqvn;

    // Create a TCP listener that accepts a connection, sends a valid
    // nodeHello_v1 with key A, then reads the response to verify the
    // peer sends an error_v1 with ERR_NODE_AUTH_FAIL because the cached
    // public key (key B) does not match.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    // Generate two keypairs:
    //   key A -- the server uses this to sign and publish the hello
    //   key B -- stored in the PeerCache as the previously-seen key (TOFU)
    auto server_kp = crypto::Ed25519KeyPair::generate();    // key A
    auto wrong_kp  = crypto::Ed25519KeyPair::generate();    // key B

    ComponentState server_state("test-peer-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    std::atomic<bool> error_ok(false);

    JoiningThread server_thread(
        [&acceptor, &server_state, listen_port, &error_ok, &server_io]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;

            // Build and send a valid nodeHello_v1 signed with key A.
            auto payload = std::make_unique<NodeHelloPayload>();
            payload->id = server_state.id();
            payload->userAgent = "tofu-test-server";
            payload->listeningOn.push_back(
                "127.0.0.1:" + std::to_string(listen_port));
            if (server_state.keypair())
                payload->publicKey =
                    server_state.keypair()->public_key_pem();
            payload->networkParams = nlohmann::json::object();
            payload->networkParams["name"] = "test";

            {
                const int64_t now = dqvn::now();
                Message msg(std::move(payload), server_state,
                            "*", now + 30);
                boost::asio::write(
                    sock, boost::asio::buffer(msg.serialize()), ec);
            }

            // Read the response.  The OCM should send an error_v1 with
            // errorNum=43 (ERR_NODE_AUTH_FAIL) before disconnecting.
            boost::asio::streambuf read_buf;
            {
                std::string line;
                boost::asio::read_until(sock, read_buf, '\n', ec);
                std::istream is(&read_buf);
                std::getline(is, line);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();

                if (!line.empty()) {
                    const Message resp = Message::deserialize(line);
                    const std::string& msg_type = resp.header().msgType;
                    if (msg_type == "error_v1") {
                        const std::string json_str = [&]() {
                            const std::vector<uint8_t> bytes =
                                Base64::decode(resp.header().payload);
                            return Bytes::to_string(bytes);
                        }();
                        const nlohmann::json j =
                            nlohmann::json::parse(json_str);
                        if (j.contains("errorNum")
                            && j["errorNum"].is_number_integer()
                            && j["errorNum"].get<int>()
                               == ERR_NODE_AUTH_FAIL) {
                            error_ok.store(true);
                        }
                    }
                }
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-tofu-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    const std::string cache_path = (tmp_dir / "peers.json").string();

    PeerCache cache(cache_path);
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"),
                    listen_port};
    cache.add("test", peer);

    // Pre-populate the cache with key B (different from the server's key A).
    // On receiving the hello the TOFU check fires and sends error_v1.
    cache.set_peer_pubkey("test", peer, wrong_kp.public_key_pem());

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    bool handler_called = false;
    std::string handler_error;

    // maxRetries=0: on first failure the manager calls fail_attempt(),
    // which calls try_next(), which finds no more peers and reports that
    // through the handler.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-tofu-test",
               nlohmann::json::object(),
               0,       // maxRetries (no retries -- fail immediately)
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

    // The TOFU mismatch failed the only attempt, so the handler is called
    // with the exhausted cache.
    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "handler should report the exhausted cache, got: " + handler_error,
        handler_error.find("no peers to try") != std::string::npos);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE(
        "error_v1 with ERR_NODE_AUTH_FAIL should have been received",
        error_ok.load());

    mgr->stop();
    acceptor.close();
    fs::remove_all(tmp_dir);
}
void
OutboundConnectionManagerSuite::testDisconnectHandlerOnPeerClose()
{
    using namespace dqvn;

    // A listener that performs the handshake and then drops the connection.
    // The manager's established read loop sees EOF and must report the
    // disconnect to its owner exactly once, so the owner can free the
    // capacity the connection held.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("disconnect-server-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    JoiningThread server_thread([&acceptor, &server_io, &server_state]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(server_io);
        acceptor.accept(sock, ec);
        if (ec)
            return;
        if (!serve_hello(sock, server_state))
            return;
        // Let the manager reach its established read loop, then close.
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        sock.close(ec);
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-disconnect-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    const Peer peer{boost::asio::ip::make_address("127.0.0.1"), listen_port};
    cache.add("test", peer);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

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
    acceptor.close();
    server_thread.join();
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testSendMessageAfterDisconnectIsSafe()
{
    using namespace dqvn;

    // After the handshake the server sends goodbye_v1 and closes, which makes
    // the manager reset its socket.  A send issued after that -- as the node's
    // broadcast relay does at any time -- must not dereference the null
    // socket; it must report "not connected" through the write callback.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("goodbye-server-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    JoiningThread server_thread([&acceptor, &server_state, &server_io]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(server_io);
        acceptor.accept(sock, ec);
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

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-send-after-close-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    const Peer peer{boost::asio::ip::make_address("127.0.0.1"), listen_port};
    cache.add("test", peer);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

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
    acceptor.close();
    server_thread.join();
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testSrcMismatchRejected()
{
    using namespace dqvn;

    // The connecting manager verifies an established message with the key the
    // peer presented in its hello, and the signature covers src, so a message
    // claiming another originator would otherwise be accepted as that
    // identity.  It must be refused with ERR_SRC_MISMATCH instead.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("mismatch-server-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    std::atomic<int> error_num(-1);

    JoiningThread server_thread(
        [&acceptor, &server_io, &server_state, &error_num]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, server_state))
                return;

            // A ping signed with this connection's key but claiming a
            // different originator.
            ComponentState impostor("some-other-id");
            impostor.set_keypair(server_state.keypair());
            auto ping = std::make_unique<PingPayload>();
            ping->id = 5;
            Message msg(std::move(ping), impostor);
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
            if (ec)
                return;

            // The manager must answer with error_v1 / ERR_SRC_MISMATCH
            // rather than a pong.
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (ec)
                return;
            std::istream is(&buf);
            std::string line;
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            try {
                const Message resp = Message::deserialize(line);
                if (resp.header().msgType == "error_v1") {
                    const auto& err =
                        static_cast<const ErrorPayload&>(resp.payload());
                    error_num.store(err.errorNum);
                }
            } catch (...) {
                // error_num stays -1
            }
            // Returning closes the socket, which lets the manager's read
            // loop end and io.run() return.
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-src-mismatch-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    const Peer peer{boost::asio::ip::make_address("127.0.0.1"), listen_port};
    cache.add("test", peer);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-src-mismatch-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();

    server_thread.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a message claiming another src must be refused with ERR_SRC_MISMATCH",
        29, error_num.load());

    mgr->stop();
    acceptor.close();
    fs::remove_all(tmp_dir);
}

void
OutboundConnectionManagerSuite::testRelayedMessageVerifiedAgainstOriginatorKey()
{
    using namespace dqvn;

    // A node-to-node link carries messages relayed from a third party, signed
    // by their originator rather than by the relaying peer.  Such a message is
    // verified with the originator's own key when it is known; when it is not,
    // it cannot be verified at all and is accepted on the strength of the
    // relaying peer, which is assumed to have verified it before forwarding.
    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    // The peer on the wire, and the originator of the relayed messages.
    auto relay_kp = crypto::Ed25519KeyPair::generate();
    ComponentState relay_state("relay-node");
    relay_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(relay_kp)));

    auto originator_kp = crypto::Ed25519KeyPair::generate();
    ComponentState originator_state("originator-node-id");
    originator_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(originator_kp)));

    auto impostor_kp = crypto::Ed25519KeyPair::generate();
    ComponentState impostor_state("impostor-node-id");
    impostor_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(impostor_kp)));

    // [0] unknown originator; [1] known originator, good signature; [2] known
    // originator, another key's signature.
    std::array<int, 3> reply_error_num{{-1, -1, -1}};

    JoiningThread server_thread(
        [&acceptor, &server_io, &relay_state, &originator_state,
         &impostor_state, &reply_error_num]()
        {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, relay_state))
                return;

            auto relay_and_read = [&](const std::string& src,
                                      const std::shared_ptr<crypto::KeyPair>& kp,
                                      std::size_t slot)
            {
                ComponentState origin(src);
                origin.set_keypair(kp);
                auto err = std::make_unique<ErrorPayload>();
                err->origin = src;
                err->errorNum = 1;
                err->errorMsg = "relayed";
                // error_v1 is source-routed, so it is relayable and not
                // one-hop, exactly like a broadcast message in that respect.
                Message msg(std::move(err), origin);
                boost::asio::write(sock, boost::asio::buffer(msg.serialize()),
                                   ec);
                if (ec)
                    return;

                boost::asio::streambuf buf;
                boost::asio::read_until(sock, buf, '\n', ec);
                if (ec)
                    return;
                std::istream is(&buf);
                std::string line;
                std::getline(is, line);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                try {
                    const Message resp = Message::deserialize(line);
                    if (resp.header().msgType == "error_v1") {
                        const auto& e =
                            static_cast<const ErrorPayload&>(resp.payload());
                        reply_error_num[slot] = e.errorNum;
                    }
                } catch (...) {
                    // slot keeps -1
                }
            };

            // A refused message closes the connection, so that case runs
            // last.
            relay_and_read("never-seen-node-id", impostor_state.keypair(), 0);
            relay_and_read(originator_state.id(), originator_state.keypair(),
                           1);
            relay_and_read(originator_state.id(), impostor_state.keypair(), 2);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-relay-verify-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    const Peer peer{boost::asio::ip::make_address("127.0.0.1"), listen_port};
    cache.add("test", peer);

    // The originator's key is in the peer cache (an identity-only record), so
    // the manager can verify a message relayed from it.
    CPPUNIT_ASSERT(cache.add_identity(
        "test", "originator-node-id",
        originator_state.keypair()->public_key_pem()));

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    // ConnectionType::node: this manager dials as a node, and the peer answers
    // with a nodeHello, so the link is node-to-node and relayable.
    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-relay-verify-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    // The relayed message reached the manager's dispatch, which answers an
    // unhandled type with ERR_UNKNOWN_MSG_TYPE: that is the proof it passed
    // validation.  ERR_SIGNATURE_MISMATCH means it was refused instead.
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message from an unknown originator cannot be verified and "
        "should be accepted",
        static_cast<int>(ERR_UNKNOWN_MSG_TYPE), reply_error_num[0]);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message signed by its known originator should verify",
        static_cast<int>(ERR_UNKNOWN_MSG_TYPE), reply_error_num[1]);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message signed by anyone but its originator must be refused",
        static_cast<int>(ERR_SIGNATURE_MISMATCH), reply_error_num[2]);

    mgr->stop();
    acceptor.close();
    fs::remove_all(tmp_dir);
}

// A peer that stops reading fills the write queue; frames that do not fit are
// discarded.  The connection must still be closed: the keepalive ping is never
// answered, the pong timeout fires, and the socket is torn down so the manager
// and its owner are not left holding a connection that is functionally dead
// (or TCP half-open).  No goodbye reaches such a peer, and that is deliberate.
void
OutboundConnectionManagerSuite::testStuffedQueueStillClosesOnPongTimeout()
{
    using namespace dqvn;

    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("stalled-server-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    std::atomic<bool> release_server(false);
    std::atomic<bool> saw_close(false);

    JoiningThread server_thread(
        [&acceptor, &server_io, &server_state, &release_server, &saw_close]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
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

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-stuffed-queue-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    const Peer peer{boost::asio::ip::make_address("127.0.0.1"), listen_port};
    cache.add("test", peer);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    int disconnect_calls = 0;
    mgr->set_disconnect_handler([&](const std::string&) { ++disconnect_calls; });

    std::ostringstream log_buf;
    auto capture_sink = boost::make_shared<
        boost::log::sinks::synchronous_sink<
            boost::log::sinks::text_ostream_backend>>();
    capture_sink->locked_backend()->add_stream(
        boost::shared_ptr<std::ostream>(&log_buf, boost::null_deleter()));
    capture_sink->set_filter(
        boost::log::expressions::attr<Severity>("Severity") >= Severity::warn);
    boost::log::core::get()->add_sink(capture_sink);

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

    boost::log::core::get()->remove_sink(capture_sink);

    // Let the peer look for the close, then check it saw one.
    release_server.store(true);
    server_thread.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the connection was closed",
                                 1, disconnect_calls);
    CPPUNIT_ASSERT_MESSAGE("the peer saw the connection close",
                           saw_close.load());

    // The frames that did not fit were discarded and counted.
    CPPUNIT_ASSERT_MESSAGE("discards logged: " + log_buf.str(),
                           log_buf.str().find("discarding a frame")
                               != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("discard total logged at close: " + log_buf.str(),
                           log_buf.str().find("frames discarded")
                               != std::string::npos);

    mgr->stop();
    acceptor.close();
    fs::remove_all(tmp_dir);
}

// A manager told to dial a particular peer dials that peer, even when its own
// selection over the cache would have chosen a different one.  The caller has
// already filtered the cache -- peers that are connected, or out of retries --
// and records the connection against the peer it named, so the attempt has to
// go to that peer and not to whatever selection would prefer.
//
// Which peer was dialed is read back from the cache: every attempt records
// itself there, so the counts say where the dial went without needing a peer
// to answer it.
void
OutboundConnectionManagerSuite::testTargetPeerIsDialed()
{
    using namespace dqvn;

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-target-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    // Both peers are ports nothing listens on: the attempt fails, but it still
    // records itself against the peer it was made to.
    const auto dead_port = [&tmp_dir](const char* name) {
        const fs::path marker = tmp_dir / name;
        boost::asio::io_context io;
        boost::asio::ip::tcp::acceptor acceptor(io);
        acceptor.open(boost::asio::ip::tcp::v4());
        acceptor.bind(boost::asio::ip::tcp::endpoint(
            boost::asio::ip::make_address("127.0.0.1"), 0));
        const uint16_t port = acceptor.local_endpoint().port();
        acceptor.close();
        return port;
    };

    const Peer target{boost::asio::ip::make_address("127.0.0.1"),
                      dead_port("target")};
    const Peer other{boost::asio::ip::make_address("127.0.0.1"),
                     dead_port("other")};
    cache.add("test", target);
    cache.add("test", other);

    // Give the target an attempt behind it: the cache-driven selection prefers
    // peers that have never been attempted, so left to itself it would pick
    // `other`.
    cache.record_attempt("test", target);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    int handler_calls = 0;
    mgr->set_target_peer(target);
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-target-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket>,
                   std::string,
                   std::string) {
                   ++handler_calls;
               });

    io.run();

    const std::optional<PeerInfo> target_info = cache.peer_info("test", target);
    const std::optional<PeerInfo> other_info = cache.peer_info("test", other);
    CPPUNIT_ASSERT(target_info && other_info);
    CPPUNIT_ASSERT_MESSAGE("the dial went to the chosen peer",
                           target_info->connectAttemptCount == 2);
    CPPUNIT_ASSERT_MESSAGE("the peer the selection would have preferred was "
                           "never dialed",
                           other_info->connectAttemptCount == 0);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the exhausted attempt is reported once",
                                 1, handler_calls);

    mgr->stop();
    fs::remove_all(tmp_dir);
}

// A target whose retries are used up is not dialed again: the manager reports
// the exhausted attempt through the handler, once, and stops -- the peer cache
// is not consulted for a replacement.
void
OutboundConnectionManagerSuite::testTargetPeerOutOfRetriesIsNotDialed()
{
    using namespace dqvn;

    // A port nothing listens on, so the one allowed attempt fails.
    boost::asio::io_context dead_io;
    boost::asio::ip::tcp::acceptor dead_acceptor(dead_io);
    boost::asio::ip::tcp::endpoint dead_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    dead_acceptor.open(dead_ep.protocol());
    dead_acceptor.bind(dead_ep);
    const uint16_t dead_port = dead_acceptor.local_endpoint().port();
    dead_acceptor.close();

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-target-retries-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    const Peer target{boost::asio::ip::make_address("127.0.0.1"), dead_port};
    cache.add("test", target);

    auto client_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(client_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    int handler_calls = 0;
    std::string handler_error;
    mgr->set_target_peer(target);
    // maxRetries = 0: one attempt, no retries.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-target-retries-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   ++handler_calls;
                   CPPUNIT_ASSERT(socket == nullptr);
                   handler_error = std::move(error);
               });

    io.run();

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the handler runs exactly once", 1, handler_calls);
    CPPUNIT_ASSERT_MESSAGE("the exhausted attempt is reported: " + handler_error,
                           handler_error.find("no peers to try") != std::string::npos);

    mgr->stop();
    fs::remove_all(tmp_dir);
}

// An outbound attempt that never establishes must not leave its tracked slot
// stuck in `connecting` (or `hello_wait`).  Nothing else drives an outbound
// slot out of a transient state on failure -- the disconnect callback only
// fires for a connection that came up -- so a refused peer used to stay
// `connecting` in the diagnostics forever.  The slot must end `closed`.
void
OutboundConnectionManagerSuite::testFailedAttemptClosesConnectionSlot()
{
    using namespace dqvn;

    // A port nothing listens on, so the one allowed attempt is refused.
    boost::asio::io_context dead_io;
    boost::asio::ip::tcp::acceptor dead_acceptor(dead_io);
    boost::asio::ip::tcp::endpoint dead_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    dead_acceptor.open(dead_ep.protocol());
    dead_acceptor.bind(dead_ep);
    const uint16_t dead_port = dead_acceptor.local_endpoint().port();
    dead_acceptor.close();

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-close-on-fail-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    const Peer peer{boost::asio::ip::make_address("127.0.0.1"), dead_port};
    cache.add("test", peer);

    auto kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(std::make_shared<crypto::Ed25519KeyPair>(std::move(kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    int handler_calls = 0;
    std::string handler_error;
    mgr->set_target_peer(peer);
    // maxRetries = 0: one attempt, no retries.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-close-on-fail-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   ++handler_calls;
                   CPPUNIT_ASSERT(socket == nullptr);
                   handler_error = std::move(error);
               });

    io.run();

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the handler runs exactly once", 1,
                                 handler_calls);
    CPPUNIT_ASSERT_MESSAGE("the failed attempt is reported: " + handler_error,
                           handler_error.find("no peers to try")
                               != std::string::npos);

    // The refused peer's slot is closed, not left mid-handshake.
    CPPUNIT_ASSERT_EQUAL_MESSAGE("exactly one tracked connection",
                                 std::size_t(1), state.connections().size());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("a failed attempt is closed, not connecting",
                                 ConnectionState::closed,
                                 state.connections()[0].state);

    mgr->stop();
    fs::remove_all(tmp_dir);
}

// A node that dials a peer must send a nodeHello_v1 that the peer will accept:
// the network parameters (so the peer can confirm the network matches) and a
// non-empty listeningOn list (so the peer can dial it back).  Without either,
// the listening node rejects the connection and node-to-node links never come
// up.
void
OutboundConnectionManagerSuite::testNodeHelloAdvertisesNetworkAndListeningOn()
{
    using namespace dqvn;

    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);

    const uint16_t listen_port = acceptor.local_endpoint().port();

    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state("peer-node-id");
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    // What the server observed in the manager's hello reply.
    std::atomic<bool> got_reply(false);
    std::atomic<bool> valid_reply(false);
    std::atomic<bool> has_network_params(false);
    std::atomic<bool> has_listening_on(false);
    std::string reply_error;

    JoiningThread server_thread(
        [&acceptor, &server_io, &server_state, &got_reply, &valid_reply,
         &has_network_params, &has_listening_on, &reply_error]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;

            // Send our own nodeHello_v1 first (the manager reads it before
            // replying), rather than reusing serve_hello(), which also reads
            // the manager's reply and would leave nothing for us to inspect.
            {
                auto nh = std::make_unique<NodeHelloPayload>();
                nh->id = server_state.id();
                nh->userAgent = "ocm-test-server";
                nh->publicKey = server_state.keypair()->public_key_pem();
                nh->listeningOn.push_back("127.0.0.1:16230");
                nh->networkParams = nlohmann::json::object();
                nh->networkParams["name"] = "test";
                Message msg(std::move(nh), server_state, "*", dqvn::now() + 30);
                boost::asio::write(
                    sock, boost::asio::buffer(msg.serialize()), ec);
                if (ec)
                    return;
            }

            // Read the manager's nodeHello_v1 reply and inspect it.
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (ec)
                return;
            std::istream is(&buf);
            std::string line;
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            got_reply.store(true);
            try {
                const Message resp = Message::deserialize(line);
                if (resp.header().msgType != "nodeHello_v1") {
                    reply_error = "expected nodeHello_v1, got "
                        + resp.header().msgType;
                    return;
                }
                const auto& hello =
                    static_cast<const NodeHelloPayload&>(resp.payload());
                has_network_params.store(
                    !hello.networkParams.is_null()
                    && hello.networkParams.is_object()
                    && !hello.networkParams.empty());
                has_listening_on.store(!hello.listeningOn.empty());
                valid_reply.store(hello.validate().empty());
            } catch (const std::exception& e) {
                reply_error = e.what();
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-node-hello-advertise-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    const Peer peer{boost::asio::ip::make_address("127.0.0.1"), listen_port};
    cache.add("test", peer);

    auto node_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-node-id");
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(node_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    nlohmann::json network_params = nlohmann::json::object();
    network_params["name"] = "test";

    mgr->set_target_peer(peer);
    mgr->set_listening_on({"127.0.0.1:16230"});
    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-node-hello-test",
               network_params,
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the manager sent a hello reply", got_reply.load());
    CPPUNIT_ASSERT_MESSAGE("the reply is a valid nodeHello_v1: " + reply_error,
                           valid_reply.load());
    CPPUNIT_ASSERT_MESSAGE("the outbound nodeHello_v1 carries networkParams",
                           has_network_params.load());
    CPPUNIT_ASSERT_MESSAGE("the outbound nodeHello_v1 carries listeningOn",
                           has_listening_on.load());

    mgr->stop();
    acceptor.close();
    fs::remove_all(tmp_dir);
}

// A node that dials a peer which turns out to present the node's own id is
// this node reaching itself: the manager must drop the connection before
// sending its own nodeHello_v1, mark the peer self in the cache, and report
// the refusal through the handler exactly once.
void
OutboundConnectionManagerSuite::testSelfHelloDroppedBeforeReply()
{
    using namespace dqvn;

    boost::asio::io_context server_io;
    boost::asio::ip::tcp::acceptor acceptor(server_io);
    boost::asio::ip::tcp::endpoint listen_ep(
        boost::asio::ip::make_address("127.0.0.1"), 0);
    acceptor.open(listen_ep.protocol());
    acceptor.bind(listen_ep);
    acceptor.listen(1);
    const uint16_t listen_port = acceptor.local_endpoint().port();

    // The fake peer presents the same id as the connecting manager: a
    // self-connection from the manager's point of view.
    const std::string shared_id = "self-node-id";
    auto server_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state(shared_id);
    server_state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(server_kp)));

    std::atomic<bool> got_reply(false);

    JoiningThread server_thread(
        [&acceptor, &server_io, &server_state, &got_reply]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(server_io);
            acceptor.accept(sock, ec);
            if (ec)
                return;

            {
                auto nh = std::make_unique<NodeHelloPayload>();
                nh->id = server_state.id();
                nh->userAgent = "ocm-test-server";
                nh->publicKey = server_state.keypair()->public_key_pem();
                nh->listeningOn.push_back("127.0.0.1:16230");
                nh->networkParams = nlohmann::json::object();
                nh->networkParams["name"] = "test";
                Message msg(std::move(nh), server_state, "*", dqvn::now() + 30);
                boost::asio::write(
                    sock, boost::asio::buffer(msg.serialize()), ec);
                if (ec)
                    return;
            }

            // The manager must NOT reply; any frame read here is the bug.
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (!ec && buf.size() > 0)
                got_reply.store(true);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-self-hello-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"), listen_port};
    cache.add("test", peer);

    auto node_kp = crypto::Ed25519KeyPair::generate();
    ComponentState state(shared_id);
    state.set_keypair(
        std::make_shared<crypto::Ed25519KeyPair>(std::move(node_kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    nlohmann::json network_params = nlohmann::json::object();
    network_params["name"] = "test";

    int handler_calls = 0;
    std::string handler_error;
    mgr->set_target_peer(peer);
    mgr->set_listening_on({"127.0.0.1:16230"});
    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-self-hello-test",
               network_params,
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   ++handler_calls;
                   CPPUNIT_ASSERT(socket == nullptr);
                   handler_error = std::move(error);
               });

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the manager did not reply to the self hello",
                           !got_reply.load());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the refusal is reported exactly once",
                                 1, handler_calls);
    CPPUNIT_ASSERT_MESSAGE("the report names the self connection: "
                               + handler_error,
                           handler_error.find("self") != std::string::npos);
    const std::optional<PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_MESSAGE("the peer is marked self", info->self);

    mgr->stop();
    acceptor.close();
    fs::remove_all(tmp_dir);
}

// PeerSelection never returns a peer marked self, whether it is the only
// candidate or competes with a real peer.
void
OutboundConnectionManagerSuite::testPeerSelectionSkipsSelf()
{
    using namespace dqvn;

    const Peer self_peer{boost::asio::ip::make_address("203.0.113.9"), 16230};
    const Peer real_peer{boost::asio::ip::make_address("203.0.113.10"), 16230};

    PeerInfo self_info;
    self_info.self = true;
    const PeerInfo real_info;

    std::map<Peer, PeerInfo> candidates;
    candidates[self_peer] = self_info;
    candidates[real_peer] = real_info;

    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    const auto pick = PeerSelection::select(candidates, now);
    CPPUNIT_ASSERT(pick.has_value());
    CPPUNIT_ASSERT_MESSAGE("the non-self peer is chosen",
                           pick->first == real_peer);

    // A cache holding only a self peer yields nothing to dial.
    std::map<Peer, PeerInfo> only_self;
    only_self[self_peer] = self_info;
    CPPUNIT_ASSERT(!PeerSelection::select(only_self, now).has_value());
}

// Eligibility is time-based: a peer that failed and is still serving its
// backoff is skipped, a peer whose nextRetryAt has elapsed is eligible again,
// and a never-attempted peer is always eligible and preferred.
void
OutboundConnectionManagerSuite::testPeerSelectionTimeGate()
{
    using namespace dqvn;

    const int64_t now = 1000000;
    const Peer never{boost::asio::ip::make_address("203.0.113.10"), 16230};
    const Peer backed{boost::asio::ip::make_address("203.0.113.11"), 16230};
    const Peer due{boost::asio::ip::make_address("203.0.113.12"), 16230};

    PeerInfo backed_info;
    backed_info.connectAttemptCount = 2;
    backed_info.lastAttempt = now - 5;
    backed_info.nextRetryAt = now + 100;

    PeerInfo due_info;
    due_info.connectAttemptCount = 1;
    due_info.lastAttempt = now - 50;
    due_info.nextRetryAt = now;

    std::map<Peer, PeerInfo> all;
    all[never] = PeerInfo{};
    all[backed] = backed_info;
    all[due] = due_info;

    // A never-attempted peer beats a due, previously-attempted one.
    const auto pick = PeerSelection::select(all, now);
    CPPUNIT_ASSERT(pick.has_value());
    CPPUNIT_ASSERT(pick->first == never);

    // Without it, the due peer is chosen and the backed-off one is skipped.
    std::map<Peer, PeerInfo> tried;
    tried[backed] = backed_info;
    tried[due] = due_info;
    const auto pick2 = PeerSelection::select(tried, now);
    CPPUNIT_ASSERT(pick2.has_value());
    CPPUNIT_ASSERT(pick2->first == due);

    // A moment earlier nothing is due, and earliest_retry_at reports when the
    // soonest one will be -- not "never".
    CPPUNIT_ASSERT(!PeerSelection::select(tried, now - 1).has_value());
    const std::optional<int64_t> earliest =
        PeerSelection::earliest_retry_at(tried, now - 1);
    CPPUNIT_ASSERT(earliest.has_value());
    CPPUNIT_ASSERT_EQUAL(now, *earliest);

    // A candidate that is already due contributes no future retry time.
    const std::optional<int64_t> earliest_all =
        PeerSelection::earliest_retry_at(all, now);
    CPPUNIT_ASSERT(earliest_all.has_value());
    CPPUNIT_ASSERT_EQUAL(now + 100, *earliest_all);

    // An empty candidate set has nothing due and no retry time.
    CPPUNIT_ASSERT(!PeerSelection::select({}, now).has_value());
    CPPUNIT_ASSERT(!PeerSelection::earliest_retry_at({}, now).has_value());
}

// Among peers whose backoff has elapsed, the least-recently-attempted is
// chosen, so attempts spread across the eligible set rather than hammering
// the most recent one.
void
OutboundConnectionManagerSuite::testPeerSelectionPicksLeastRecentlyAttempted()
{
    using namespace dqvn;

    const int64_t now = 2000000;
    const Peer older{boost::asio::ip::make_address("203.0.113.20"), 16230};
    const Peer newer{boost::asio::ip::make_address("203.0.113.21"), 16230};

    PeerInfo older_info;
    older_info.connectAttemptCount = 1;
    older_info.lastAttempt = now - 100;
    older_info.nextRetryAt = now - 90;
    PeerInfo newer_info;
    newer_info.connectAttemptCount = 1;
    newer_info.lastAttempt = now - 10;
    newer_info.nextRetryAt = now - 5;

    std::map<Peer, PeerInfo> candidates;
    candidates[newer] = newer_info;
    candidates[older] = older_info;

    const auto pick = PeerSelection::select(candidates, now);
    CPPUNIT_ASSERT(pick.has_value());
    CPPUNIT_ASSERT(pick->first == older);
}

// A cached peer that failed recently is in its backoff, so the manager does
// not dial it again immediately: with no other due peer it reports an
// exhausted pass through the handler and leaves the attempt count untouched.
// This is the "not yet due" behavior that replaced the old permanent
// per-peer retry limit.
void
OutboundConnectionManagerSuite::testCachePeerInBackoffNotDialed()
{
    using namespace dqvn;

    const fs::path tmp_dir =
        fs::temp_directory_path() / "dqvn-ocm-backoff-test";
    fs::remove_all(tmp_dir);
    fs::create_directories(tmp_dir);
    PeerCache cache((tmp_dir / "peers.json").string());

    // A port nothing listens on: were the peer dialed, the attempt would fail
    // and be recorded.
    const uint16_t dead_port = [] {
        boost::asio::io_context io;
        boost::asio::ip::tcp::acceptor acceptor(io);
        acceptor.open(boost::asio::ip::tcp::v4());
        acceptor.bind(boost::asio::ip::tcp::endpoint(
            boost::asio::ip::make_address("127.0.0.1"), 0));
        const uint16_t port = acceptor.local_endpoint().port();
        acceptor.close();
        return port;
    }();
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"), dead_port};
    cache.add("test", peer);

    // Put the peer behind a fresh failure backoff (count 1, nextRetryAt in the
    // future) so no never-tried peer remains.
    cache.record_attempt("test", peer);
    const std::optional<PeerInfo> before = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(before.has_value());
    CPPUNIT_ASSERT(before->connectAttemptCount == 1);

    auto kp = crypto::Ed25519KeyPair::generate();
    ComponentState state("test-client-id");
    state.set_keypair(std::make_shared<crypto::Ed25519KeyPair>(std::move(kp)));

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, cache, "test");

    int handler_calls = 0;
    std::string handler_error;
    // maxRetries = 0 -> one-attempt pass; the peer is skipped, so no dial.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-backoff-test",
               nlohmann::json::object(),
               0, 1, 60, 1, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   ++handler_calls;
                   CPPUNIT_ASSERT(socket == nullptr);
                   handler_error = std::move(error);
               });

    io.run();

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the handler runs exactly once", 1, handler_calls);
    CPPUNIT_ASSERT_MESSAGE("the pass reports nothing due: " + handler_error,
                           handler_error.find("no peers to try") != std::string::npos);

    // The peer was not dialed: its attempt count is unchanged and it is still
    // waiting out its backoff.
    const std::optional<PeerInfo> after = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(after.has_value());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the backed-off peer was not dialed",
                                 1, after->connectAttemptCount);
    CPPUNIT_ASSERT(after->nextRetryAt >= before->nextRetryAt);

    mgr->stop();
    fs::remove_all(tmp_dir);
}
