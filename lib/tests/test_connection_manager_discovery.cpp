// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Peer discovery over an established connection: the periodic
// nodeDiscoveryReq_v1 the manager sends, and the nodeDiscoveryResp_v1 it
// merges into the cache when one arrives.

#include "test_connection_manager_common.h"

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_ocm_test;

class OutboundDiscoverySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundDiscoverySuite);
    CPPUNIT_TEST(testPeerDiscoveryTimer);
    CPPUNIT_TEST(testDiscoveryRespMergedIntoCache);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPeerDiscoveryTimer();
    void testDiscoveryRespMergedIntoCache();
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundDiscoverySuite);

void
OutboundDiscoverySuite::testPeerDiscoveryTimer()
{
    using namespace dqvn;

    // A listener that accepts a connection, sends a valid node hello, reads
    // the client hello, and then waits for a nodeDiscoveryReq.  The discovery
    // request should arrive within the peerDiscoveryInterval.
    LoopbackListener listener;

    ComponentState server_state = make_state("peer-node-id");

    std::atomic<bool> discovery_received(false);

    JoiningThread server_thread(
        [&listener, &server_state, &discovery_received]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;

            // Send a valid NodeHello.
            if (!send_hello(sock, server_state, "test-server", {listener.address()}))
                return;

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

    ScratchPeerCache scratch("dqvn-ocm-disc-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("test-client-id");

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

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
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundDiscoverySuite::testDiscoveryRespMergedIntoCache()
{
    using namespace dqvn;

    // A listener that accepts one connection, sends a valid node hello, reads
    // the client hello, and then sends a nodeDiscoveryResp_v1 containing test
    // peers.  The OCM's established read loop processes the response and
    // merges the peers into the PeerCache.
    LoopbackListener listener;

    ComponentState server_state = make_state("peer-node-id");

    JoiningThread server_thread(
        [&listener, &server_state]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;

            // Send a valid NodeHello.
            if (!send_hello(sock, server_state, "test-server", {listener.address()}))
                return;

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

    ScratchPeerCache scratch("dqvn-ocm-merge-test");
    const Peer server_peer = listener.peer();
    scratch.cache().add("test", server_peer);

    ComponentState state = make_state("test-client-id");

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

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
    auto info1 = scratch.cache().peer_info("test", peer1);
    CPPUNIT_ASSERT_MESSAGE("peer1 should be in address cache",
                           info1.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("peer-one-id"), info1->id);
    CPPUNIT_ASSERT_EQUAL(std::string("peer-one-agent"), info1->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("peer one comment"), info1->comment);
    CPPUNIT_ASSERT_MESSAGE("peer1 pubkey should be non-empty",
                           !info1->pubkey.empty());

    // Verify Peer 2 was added.
    CPPUNIT_ASSERT_MESSAGE("peer2 identity should be in cache",
                           scratch.cache().has_identity("test", "peer-two-id"));
    auto info2 = scratch.cache().identity_info("test", "peer-two-id");
    CPPUNIT_ASSERT_MESSAGE("peer2 identity info should exist",
                           info2.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("peer-two-agent"), info2->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("peer two comment"), info2->comment);
    CPPUNIT_ASSERT_MESSAGE("peer2 pubkey should be non-empty",
                           !info2->pubkey.empty());

    // Verify the server peer is still in the cache (not disturbed by the
    // merge of discovery response peers).
    CPPUNIT_ASSERT_MESSAGE("server peer should still be in cache",
                           scratch.cache().contains("test", server_peer));

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
}
