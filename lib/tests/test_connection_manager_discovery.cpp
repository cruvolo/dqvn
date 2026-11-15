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
    CPPUNIT_TEST(testDiscoveryRespIdentifiesBareAddress);
    CPPUNIT_TEST(testDiscoveryRespConflictingClaimNotApplied);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPeerDiscoveryTimer();
    void testDiscoveryRespMergedIntoCache();
    void testDiscoveryRespIdentifiesBareAddress();
    void testDiscoveryRespConflictingClaimNotApplied();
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

    ComponentState server_state = make_state("N_peernode1");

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

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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

    ComponentState server_state = make_state("N_peernode1");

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
                n1.id = "N_peerone1";
                n1.userAgent = "peer-one-agent";
                n1.comment = "peer one comment";
                n1.publicKey =
                    crypto::Ed25519KeyPair::generate().public_key_pem();
                n1.listeningOn.push_back("127.0.0.1:9999");

                // Peer 2: node with identity + address.
                NodeInfo n2;
                n2.id = "N_peertwo1";
                n2.userAgent = "peer-two-agent";
                n2.comment = "peer two comment";
                n2.publicKey =
                    crypto::Ed25519KeyPair::generate().public_key_pem();
                n2.listeningOn.push_back("127.0.0.1:9998");

                // Peer 3: duplicate of peer 1 (same address) -- should not
                // be added a second time.
                NodeInfo n3;
                n3.id = "N_peerone1";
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
                            "C_testclient1", now + 30);
                const std::string wire = msg.serialize();
                boost::asio::write(sock, boost::asio::buffer(wire), ec);
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-merge-test");
    const Peer server_peer = listener.peer();
    scratch.cache().add("test", server_peer);

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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
    CPPUNIT_ASSERT_EQUAL(std::string("N_peerone1"), info1->id);
    CPPUNIT_ASSERT_EQUAL(std::string("peer-one-agent"), info1->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("peer one comment"), info1->comment);
    CPPUNIT_ASSERT_MESSAGE("peer1 pubkey should be non-empty",
                           !info1->pubkey.empty());

    // Verify Peer 2 was added.
    CPPUNIT_ASSERT_MESSAGE("peer2 identity should be in cache",
                           scratch.cache().has_identity("test", "N_peertwo1"));
    auto info2 = scratch.cache().identity_info("test", "N_peertwo1");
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

void
OutboundDiscoverySuite::testDiscoveryRespIdentifiesBareAddress()
{
    using namespace dqvn;

    // A peer held only as an address -- learned from an IRC nick, a DNS seed
    // or a fallback seed -- is anonymous, so a dial to it has no identity to
    // hold it to.  A discovery response naming the node at that address must
    // attach the identity to the entry already cached for it; discarding the
    // fields because the address is already known leaves the peer anonymous
    // for good.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_peernode1");

    const Peer bare_peer{boost::asio::ip::make_address("127.0.0.1"), 9997};
    const auto bare_key = crypto::Ed25519KeyPair::generate();

    JoiningThread server_thread(
        [&listener, &server_state, &bare_key]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;

            if (!send_hello(sock, server_state, "test-server",
                            {listener.address()}))
                return;

            // Read the client hello response: the manager does not start the
            // established read loop until its own hello is written.
            {
                boost::asio::streambuf buf;
                boost::asio::read_until(sock, buf, '\n', ec);
                if (ec)
                    return;
            }

            auto resp = std::make_unique<NodeDiscoveryRespPayload>();
            NodeInfo named;
            named.id = "N_barepeer1";
            named.userAgent = "bare-peer-agent";
            named.comment = "bare peer comment";
            named.publicKey = bare_key.public_key_pem();
            named.listeningOn.push_back("127.0.0.1:9997");
            resp->nodes.push_back(named);

            const int64_t now = dqvn::now();
            Message msg(std::move(resp), server_state, "C_testclient1",
                        now + 30);
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-discovery-bare-address-test");
    const Peer server_peer = listener.peer();
    scratch.cache().add("test", server_peer);
    // The bare entry the response will identify.
    scratch.cache().add("test", bare_peer);

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");

    // Dial the listener, not whichever cached peer selection would pick.
    mgr->set_target_peer(server_peer);

    LogCapture log(Severity::warn);

    bool handler_called = false;
    std::string handler_error;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-discovery-bare-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket>,
                   std::string,
                   std::string error) {
                   handler_called = true;
                   handler_error = std::move(error);
               });

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
    CPPUNIT_ASSERT_MESSAGE("handler error should be empty: " + handler_error,
                           handler_error.empty());

    // The bare entry gained the identity the response names for its address.
    const std::optional<PeerInfo> info =
        scratch.cache().peer_info("test", bare_peer);
    CPPUNIT_ASSERT_MESSAGE("the bare address is still cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_barepeer1"), info->id);
    CPPUNIT_ASSERT_EQUAL(bare_key.public_key_pem(), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("bare-peer-agent"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("bare peer comment"), info->comment);

    // The id now resolves to it, so a dial to that address can hold the peer
    // to the node the network says is there.
    const std::optional<PeerInfo> by_id =
        scratch.cache().identity_info("test", "N_barepeer1");
    CPPUNIT_ASSERT_MESSAGE("the id resolves to the address entry",
                           by_id.has_value());
    CPPUNIT_ASSERT_EQUAL(bare_key.public_key_pem(), by_id->pubkey);

    CPPUNIT_ASSERT_MESSAGE(
        "identifying a bare address logged a conflict: " + log.text(),
        log.text().find("peer cache:") == std::string::npos);

    mgr->stop();
    listener.acceptor().close();
}

void
OutboundDiscoverySuite::testDiscoveryRespConflictingClaimNotApplied()
{
    using namespace dqvn;

    // A discovery response is a third party's account of who is at an address,
    // and it can contradict what the cache already holds.  Two contradictions
    // are possible, and neither may be applied: a claim that a bare address
    // hosts an id the cache has pinned elsewhere to a different key, and a
    // claim that an address already identified as one node hosts another.  In
    // both cases the conflicting claim is refused and logged.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_peernode1");

    const Peer claimed_known_peer{boost::asio::ip::make_address("127.0.0.1"),
                                  9996};
    const Peer claimed_other_peer{boost::asio::ip::make_address("127.0.0.1"),
                                  9995};
    const auto pinned_key = crypto::Ed25519KeyPair::generate();
    const auto claim_key = crypto::Ed25519KeyPair::generate();
    const auto first_key = crypto::Ed25519KeyPair::generate();
    const auto second_key = crypto::Ed25519KeyPair::generate();

    JoiningThread server_thread(
        [&listener, &server_state, &claim_key, &second_key]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;

            if (!send_hello(sock, server_state, "test-server",
                            {listener.address()}))
                return;

            {
                boost::asio::streambuf buf;
                boost::asio::read_until(sock, buf, '\n', ec);
                if (ec)
                    return;
            }

            auto resp = std::make_unique<NodeDiscoveryRespPayload>();

            // A bare address claimed as an id the cache pinned elsewhere.
            NodeInfo known;
            known.id = "N_knownpeer1";
            known.publicKey = claim_key.public_key_pem();
            known.listeningOn.push_back("127.0.0.1:9996");

            // An address already identified as "N_firstpeer1", claimed as
            // another node.
            NodeInfo other;
            other.id = "N_secondpeer1";
            other.publicKey = second_key.public_key_pem();
            other.listeningOn.push_back("127.0.0.1:9995");

            resp->nodes.push_back(known);
            resp->nodes.push_back(other);

            const int64_t now = dqvn::now();
            Message msg(std::move(resp), server_state, "C_testclient1",
                        now + 30);
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-discovery-conflict-test");
    const Peer server_peer = listener.peer();
    scratch.cache().add("test", server_peer);

    // The id the first claim names is already pinned to another key.
    scratch.cache().add_identity("test", "N_knownpeer1",
                                 pinned_key.public_key_pem());
    scratch.cache().add("test", claimed_known_peer);

    // The second claim's address is already identified as another node.
    scratch.cache().add("test", claimed_other_peer);
    scratch.cache().set_peer_id("test", claimed_other_peer, "N_firstpeer1");
    scratch.cache().set_peer_pubkey("test", claimed_other_peer,
                                    first_key.public_key_pem());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");

    mgr->set_target_peer(server_peer);

    LogCapture log(Severity::warn);

    bool handler_called = false;
    std::string handler_error;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-discovery-conflict-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket>,
                   std::string,
                   std::string error) {
                   handler_called = true;
                   handler_error = std::move(error);
               });

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
    CPPUNIT_ASSERT_MESSAGE("handler error should be empty: " + handler_error,
                           handler_error.empty());

    const std::string logged = log.text();

    // The bare address was not identified by a claim that contradicts the pin
    // held for that id, and it gained no key either.
    const std::optional<PeerInfo> conflicting =
        scratch.cache().peer_info("test", claimed_known_peer);
    CPPUNIT_ASSERT_MESSAGE("the claimed address is still cached",
                           conflicting.has_value());
    CPPUNIT_ASSERT_MESSAGE("a conflicting id claim was applied",
                           conflicting->id.empty());
    CPPUNIT_ASSERT_MESSAGE("a conflicting key claim was applied",
                           conflicting->pubkey.empty());
    CPPUNIT_ASSERT_MESSAGE(
        "the conflicting id claim was not logged: " + logged,
        logged.find("already pinned to a different public key")
            != std::string::npos);

    // The pinned identity keeps the key it had.
    const std::optional<PeerInfo> pinned =
        scratch.cache().identity_info("test", "N_knownpeer1");
    CPPUNIT_ASSERT_MESSAGE("the pinned identity is still cached",
                           pinned.has_value());
    CPPUNIT_ASSERT_EQUAL(pinned_key.public_key_pem(), pinned->pubkey);

    // The entry already identified as another node keeps its identity.
    const std::optional<PeerInfo> identified =
        scratch.cache().peer_info("test", claimed_other_peer);
    CPPUNIT_ASSERT_MESSAGE("the identified address is still cached",
                           identified.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_firstpeer1"), identified->id);
    CPPUNIT_ASSERT_EQUAL(first_key.public_key_pem(), identified->pubkey);
    CPPUNIT_ASSERT_MESSAGE(
        "the claim for an identified address was not logged: " + logged,
        logged.find("is already identified as") != std::string::npos);

    mgr->stop();
    listener.acceptor().close();
}
