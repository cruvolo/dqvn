// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// Unit tests for dqvn::OutboundConnectionManager (lib/src/OutboundConnectionManager.cpp),
// folded into libdqvn.so, run via `make test` (cppunit).
//
// These tests exercise the outbound connection manager's timeout behavior by
// connecting to a local TCP listener that accepts but never sends a hello.
// The manager's hello timer fires, the attempt fails, and retries are exhausted.

#include <chrono>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <OutboundConnectionManager.h>
#include <Log.h>

#include <crypto/Ed25519KeyPair.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    namespace fs = std::filesystem;
}

class OutboundConnectionManagerSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundConnectionManagerSuite);
    CPPUNIT_TEST(testOutboundHelloTimeout);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOutboundHelloTimeout();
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
    std::thread server_thread([&acceptor, &server_io]() {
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

    // Start with a short hello timeout so the test completes quickly.
    // maxRetries=2 allows one retry after the first hello timeout; on
    // the third try_next() the cache is exhausted and the manager throws.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-test",
               2,       // maxRetries
               0,       // tcpTimeout (no TCP timeout -- the listener is ready)
               60,      // maxClockSkew
               1,       // helloTimeout (1 second)
               [&](boost::asio::ip::tcp::socket /*socket*/,
                   std::string /*remote_id*/,
                   std::string /*error*/) {
                   handler_called = true;
               });

    // Run the io_context.  The hello timer fires after ~1s, fail_attempt
    // is called, try_next() retries, the second hello timer fires, and
    // on the third try the cache is exhausted and the manager throws.
    try {
        io.run();
    } catch (const std::runtime_error& e) {
        // Expected: "no peers to try" when retries are exhausted.
        // The handler is never called because the exception prevents it.
        CPPUNIT_ASSERT(std::string(e.what()).find("no peers to try")
                       != std::string::npos);
    }

    // The test should complete in about 2-3 seconds (2 * 1s hello timeout
    // plus some overhead).  Verify the handler was not called (since the
    // manager threw on exhaustion).
    CPPUNIT_ASSERT_MESSAGE("handler should not have been called",
                           !handler_called);

    // Clean up: stop the manager and close the acceptor so the server
    // thread's accept-or-sleep path finishes promptly.
    mgr->stop();
    acceptor.close();

    server_thread.join();

    // Clean up the temp directory.
    fs::remove_all(tmp_dir);
}