// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Source-routed frame forwarding, delivery and return routing (T47c-T47f,
// gh issues #61-#64).
//
// These are black-box tests of the node over the wire.  The single-node suite
// drives one node with fake peers and clients to pin down each relay rule: a
// source-routed frame leaves on the connection of the new head of its route
// and on no other, carries the ttl, seenBy and remaining sourceRoute the next
// hop expects, is delivered locally only when dest names the node, reaches a
// client connection with the client hop intact, and answers an unreachable hop
// or a refused relayed frame with a routed error_v1 returned to the originator.
//
// The multi-node suite runs three real nodes as a chain N3 -> N2 -> N1 with a
// client behind each end, so the same rules are exercised over real
// node-to-node connections, including multi-hop return routing and ttl
// exhaustion at an intermediate node.
//
// Every test uses randomized ports and scratch configuration homes, so two
// users on one host can run the suite at the same time.

#include "test_node_common.h"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include <Base64.h>
#include <ComponentState.h>
#include <Message.h>
#include <ProtocolErrors.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    using KeyPair = dqvn::crypto::Ed25519KeyPair;

    // Connect `peer` to the node under test, drain the node's greeting and
    // answer it with a nodeHello_v1 presenting `id` and `kp`.  Returns the node
    // under test's own id from its greeting, which a route through the node
    // must name as its head.
    std::string
    join_as_node(TcpClient& peer, const std::string& id,
                 const std::shared_ptr<KeyPair>& kp)
    {
        const std::string hello = peer.recv_line();
        const nlohmann::json header = nlohmann::json::parse(hello);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             header.at("msgType").get<std::string>());
        const std::string node_id = header.at("src").get<std::string>();
        peer.send_line(make_node_hello_as(id, kp));
        return node_id;
    }

    // Start the node under test on the shared test port, with a private
    // configuration home and no discovery.
    NodeProcess
    start_node(const TempConfigHome& home)
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        return proc;
    }

    // A source-routed qsoSubmissionAck_v1 from `src_id` (signed with `kp`) to
    // `dest` along `route`.  When `relay_id` is non-empty the frame is stamped
    // as if relayed by that node: seenBy gains the relay and ttl is decremented.
    std::string
    make_routed_ack_frame(const std::string& src_id,
                          const std::shared_ptr<KeyPair>& kp,
                          const std::string& dest,
                          const std::vector<std::string>& route,
                          const std::string& relay_id = "")
    {
        dqvn::ComponentState origin(src_id);
        origin.set_keypair(kp);

        auto ack = std::make_unique<dqvn::QsoSubmissionAckPayload>();
        ack->inResponseTo = "submission-frame-1";
        ack->matchHash =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0));
        ack->state = "ACK";
        ack->status = "Success";
        ack->storedAt = dqvn::now();

        dqvn::Message msg(std::move(ack), origin, dest, 0, route);
        if (!relay_id.empty())
            msg.prepare_for_relay(relay_id);
        return msg.serialize();
    }

    // Connect `peer` to the node under test as a client, draining the node's
    // greeting and answering it with a clientHello_v1 presenting `id` and
    // `kp`.  Returns the node under test's own id.
    std::string
    join_as_client(TcpClient& peer, const std::string& id,
                   const std::shared_ptr<KeyPair>& kp)
    {
        const std::string hello = peer.recv_line();
        const nlohmann::json header = nlohmann::json::parse(hello);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             header.at("msgType").get<std::string>());
        const std::string node_id = header.at("src").get<std::string>();
        peer.send_line(make_client_hello_as(id, kp));
        return node_id;
    }

    // A source-routed error_v1 from `src_id` (signed with `kp`) to `dest`
    // along `route`.  Used for local delivery at the node itself.  `ttl`, when
    // positive, overrides the constructor's multihop budget.
    std::string
    make_routed_error_frame(const std::string& src_id,
                            const std::shared_ptr<KeyPair>& kp,
                            const std::string& dest,
                            const std::vector<std::string>& route = {},
                            int ttl = 0)
    {
        dqvn::ComponentState origin(src_id);
        origin.set_keypair(kp);

        auto err = std::make_unique<dqvn::ErrorPayload>();
        err->origin = src_id;
        err->inResponseTo = "some-msg-id";
        err->errorNum = 1;
        err->errorMsg = "test";

        dqvn::Message msg(std::move(err), origin, dest, 0, route);
        if (ttl > 0)
            msg.header_mutable().ttl = ttl;
        return msg.serialize();
    }

    // A source-routed qsoSubmissionAck_v1 with explicit seenBy and ttl, for
    // the malformed-route cases: the originator's route, seenBy and ttl are
    // what is under test, not the payload.  `seen_by` is left as the
    // constructor's one-entry list when empty.
    std::string
    make_custom_routed_ack_frame(const std::string& src_id,
                                 const std::shared_ptr<KeyPair>& kp,
                                 const std::string& dest,
                                 const std::vector<std::string>& route,
                                 const std::vector<std::string>& seen_by,
                                 int ttl)
    {
        dqvn::ComponentState origin(src_id);
        origin.set_keypair(kp);

        auto ack = std::make_unique<dqvn::QsoSubmissionAckPayload>();
        ack->inResponseTo = "submission-frame-1";
        ack->matchHash =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0));
        ack->state = "ACK";
        ack->status = "Success";
        ack->storedAt = dqvn::now();

        dqvn::Message msg(std::move(ack), origin, dest, 0, route);
        if (!seen_by.empty())
            msg.header_mutable().seenBy = seen_by;
        msg.header_mutable().ttl = ttl;
        return msg.serialize();
    }

    // The number of non-overlapping occurrences of `needle` in `text`.
    std::size_t
    count_occurrences(const std::string& text, const std::string& needle)
    {
        std::size_t count = 0;
        std::size_t pos = 0;
        while ((pos = text.find(needle, pos)) != std::string::npos) {
            ++count;
            pos += needle.size();
        }
        return count;
    }

    // A broadcast qsoSubmission_v1 relayed by `relay_id` from `origin_id`,
    // with the seenBy and ttl the receiving node sees.  Used to drive the
    // relayed-validation-failure return path (T47d): the frame fails validation
    // (ttl 0 here), so the node must answer its originator along the return
    // route rather than the relaying peer.
    std::string
    make_relayed_broadcast_frame(const std::string& origin_id,
                                 const std::shared_ptr<KeyPair>& origin_kp,
                                 const std::string& relay_id,
                                 const std::vector<std::string>& seen_by,
                                 int ttl)
    {
        dqvn::ComponentState origin(origin_id);
        origin.set_keypair(origin_kp);

        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash = "match-hash";
        qso->revision = 1;
        qso->payload = "payload";
        qso->keypart = "keypart";
        qso->signature = "callsign-signature";
        qso->publicKeyFingerprint = test_public_key_fingerprint();

        dqvn::Message msg(std::move(qso), origin);
        msg.prepare_for_relay(relay_id);
        msg.header_mutable().seenBy = seen_by;
        msg.header_mutable().ttl = ttl;
        return msg.serialize();
    }

    // A callsignSigningKey_v1 broadcast published by `client_id` (signed with
    // `kp`) carrying `signing_key`'s public key and fingerprint.
    std::string
    make_callsign_key_broadcast_frame(
        const std::string& client_id,
        const std::shared_ptr<KeyPair>& kp,
        const dqvn::crypto::Ed25519KeyPair& signing_key)
    {
        dqvn::ComponentState client(client_id);
        client.set_keypair(kp);

        auto payload = std::make_unique<dqvn::CallsignSigningKeyPayload>(
            dqvn::CallsignSigningKeyPayload::from_keypair(signing_key));
        dqvn::Message msg(std::move(payload), client);
        return msg.serialize();
    }

    // A structurally valid qsoSubmission_v1 broadcast from `client_id`
    // (signed with `kp`) naming `fingerprint` as its callsign signing key.
    // All buckets are served in M5, so every node receiving it stores it.
    std::string
    make_qso_submission_broadcast_frame(
        const std::string& client_id,
        const std::shared_ptr<KeyPair>& kp,
        const std::string& fingerprint)
    {
        dqvn::ComponentState client(client_id);
        client.set_keypair(kp);

        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x42));
        qso->revision = 0;
        qso->payload =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(12, 0x01)) + ":"
            + dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(8, 0xaa)) + ":"
            + dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x03));
        qso->keypart =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x04));
        qso->signature =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(64, 0x05));
        qso->publicKeyFingerprint = fingerprint;

        dqvn::Message msg(std::move(qso), client);
        return msg.serialize();
    }

    // Assert one hop's relayed broadcast frame: same type, id, origin and
    // broadcast dest, with the ttl and seenBy a chain of `hops` nodes leaves.
    void
    check_broadcast_hop(const std::string& line,
                        const std::string& msg_type,
                        const std::string& msg_id,
                        const std::string& origin_id,
                        int expected_ttl,
                        const std::vector<std::string>& expected_seen)
    {
        const nlohmann::json hdr = nlohmann::json::parse(line);
        CPPUNIT_ASSERT_EQUAL(msg_type, hdr.at("msgType").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(msg_id, hdr.at("msgId").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(origin_id, hdr.at("src").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("*"), hdr.at("dest").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(expected_ttl, hdr.at("ttl").get<int>());
        CPPUNIT_ASSERT(hdr.at("seenBy").get<std::vector<std::string>>()
                       == expected_seen);
    }

    // Decode the payload JSON of a wire frame.
    nlohmann::json
    decode_payload(const std::string& frame)
    {
        const nlohmann::json header = nlohmann::json::parse(frame);
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(header.at("payload").get<std::string>());
        return nlohmann::json::parse(std::string(raw.begin(), raw.end()));
    }

    // `count` distinct ports the kernel has just assigned and released.
    std::vector<uint16_t>
    pick_distinct_ports(std::size_t count)
    {
        std::vector<uint16_t> ports;
        while (ports.size() < count) {
            const uint16_t candidate = pick_free_port();
            if (std::find(ports.begin(), ports.end(), candidate) == ports.end())
                ports.push_back(candidate);
        }
        return ports;
    }

    // Write a node configuration with an explicit identity and listening port,
    // so a multi-node test knows each node's id without reading it back from
    // the node's output.  `max_ttl` is node.maxTtl when positive.  `max_nodes`
    // caps the node connections the node will hold, which is what pins the
    // chain topology even if peer discovery shares addresses across it:
    // endpoints allow only their one chain link (plus any test taps), and the
    // middle node its two.
    std::string
    write_cluster_config(const TempConfigHome& home,
                         const std::string& id,
                         const std::shared_ptr<KeyPair>& kp,
                         uint16_t port,
                         int max_ttl,
                         int max_nodes)
    {
        nlohmann::json node_cfg;
        node_cfg["nodeId"] = id;
        node_cfg["nodeKeyPair"] = kp->private_key_pem();
        node_cfg["advertiseAddr"] =
            nlohmann::json::array({"127.0.0.1:" + std::to_string(port)});
        node_cfg["listenPort"] = static_cast<int>(port);
        // Retry quickly if a dial races the far node's listener, so the chain
        // establishes without waiting the default 300s.  This also lets the
        // nodes exchange discovery requests during a test; the maxNodes cap
        // above is what keeps a shared peer address from adding a direct
        // N1-N3 link on top of the chain.
        node_cfg["peerDiscoveryInterval"] = 1;
        node_cfg["maxNodes"] = max_nodes;
        if (max_ttl > 0)
            node_cfg["maxTtl"] = max_ttl;

        nlohmann::json cfg;
        cfg["network"] = "test";
        cfg["node"] = node_cfg;
        cfg["networks"] = nlohmann::json::array({test_network_params()});

        const std::string path = home.path() + "/cluster-config.jsonc";
        write_file(path, cfg.dump(2) + "\n");
        return path;
    }

    // Seed a node's peer cache with one addressable, identity-less peer, so
    // the node dials it on startup and the hello exchange establishes the id.
    void
    write_peer_cache_address(const TempConfigHome& home, uint16_t port)
    {
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(port) + " } ] }\n");
    }

    // Three real nodes connected as a chain N3 -> N2 -> N1: N3 dials N2 and
    // N2 dials N1, so a frame sent by a client behind N3 crosses two
    // node-to-node links and reaches a client behind N1.  Each node has its own
    // configuration home and listening port, so the tests use the same harness
    // and isolation as the single-node cases.  `n2_max_ttl`, when positive,
    // sets node.maxTtl on N2 for the ttl-exhaustion test.
    //
    // The topology is held by node.maxNodes, not by withholding peer addresses:
    // peer discovery on the live links is free to share N1 and N3 with each
    // other, but N1 and N3 are at capacity with their one chain link (plus any
    // tap), and N2 with its two (plus any tap), so no direct N1-N3 connection
    // can be added.  `tap_allowance` adds that many node-connection slots to
    // each node for tests that attach a fake node connection as a wire tap.
    class ThreeNodeCluster
    {
    public:
        explicit ThreeNodeCluster(int n2_max_ttl = 0, int tap_allowance = 0)
        {
            ids_[0] = "N_routeN1";
            ids_[1] = "N_routeN2";
            ids_[2] = "N_routeN3";
            const std::vector<uint16_t> ports = pick_distinct_ports(3);

            std::string config_paths[3];
            for (std::size_t i = 0; i < 3; ++i) {
                nodes_[i].id = ids_[i];
                nodes_[i].key = std::make_shared<KeyPair>(KeyPair::generate());
                nodes_[i].port = ports[i];
                nodes_[i].home = std::make_unique<TempConfigHome>();
                const int chain_links = (i == 1) ? 2 : 1;
                config_paths[i] = write_cluster_config(
                    *nodes_[i].home, nodes_[i].id, nodes_[i].key,
                    nodes_[i].port, (i == 1) ? n2_max_ttl : 0,
                    chain_links + tap_allowance);
            }

            // N2 dials N1; N3 dials N2.  N1 has no peer cache.
            write_peer_cache_address(*nodes_[1].home, nodes_[0].port);
            write_peer_cache_address(*nodes_[2].home, nodes_[1].port);

            // Spawn in chain order so each dial's target is already listening;
            // peerDiscoveryInterval 1 also retries a raced dial.
            for (std::size_t i = 0; i < 3; ++i) {
                nodes_[i].proc = std::make_unique<NodeProcess>(
                    spawn_node_with_config_home(
                        {"--config", config_paths[i], "--foreground",
                         "--logstderr", "--debug", "--no-discovery",
                         "--listenPort", std::to_string(nodes_[i].port)},
                        nodes_[i].home->path()));
                CPPUNIT_ASSERT(nodes_[i].proc->wait_for_output(
                    " port " + std::to_string(nodes_[i].port), 3000));
            }

            // Both ends of each link index the other by the id its hello
            // established.  Waiting for all four entries makes the chain ready
            // before a test sends a frame through it.
            CPPUNIT_ASSERT(nodes_[2].proc->wait_for_output(
                "connection lookup: indexed " + nodes_[1].id, 10000));
            CPPUNIT_ASSERT(nodes_[1].proc->wait_for_output(
                "connection lookup: indexed " + nodes_[2].id, 10000));
            CPPUNIT_ASSERT(nodes_[1].proc->wait_for_output(
                "connection lookup: indexed " + nodes_[0].id, 10000));
            CPPUNIT_ASSERT(nodes_[0].proc->wait_for_output(
                "connection lookup: indexed " + nodes_[1].id, 10000));
        }

        NodeProcess& n1() { return *nodes_[0].proc; }
        NodeProcess& n2() { return *nodes_[1].proc; }
        NodeProcess& n3() { return *nodes_[2].proc; }
        const std::string& id_n1() const { return nodes_[0].id; }
        const std::string& id_n2() const { return nodes_[1].id; }
        const std::string& id_n3() const { return nodes_[2].id; }
        uint16_t port_n1() const { return nodes_[0].port; }
        uint16_t port_n2() const { return nodes_[1].port; }
        uint16_t port_n3() const { return nodes_[2].port; }

        void stop()
        {
            for (ClusterNode& node : nodes_) {
                if (node.proc && node.proc->running())
                    node.proc->stop(2000);
            }
        }

    private:
        struct ClusterNode
        {
            std::string id;
            std::shared_ptr<KeyPair> key;
            uint16_t port = 0;
            std::unique_ptr<TempConfigHome> home;
            std::unique_ptr<NodeProcess> proc;
        };

        std::string ids_[3];
        ClusterNode nodes_[3];
    };
} // namespace

// Key-query frames may legitimately arrive on a client connection when a
// forwarded source-route frame names an originator or seenBy hop whose key the
// node does not know.  Assert that nothing except keyReq_v1 arrives.
void
assert_no_non_key_req(TcpClient& client, int timeout_ms = 200)
{
    while (const std::optional<std::string> line =
               client.try_recv_line(timeout_ms)) {
        const nlohmann::json header = nlohmann::json::parse(*line);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "unexpected non-keyReq frame: " + *line,
            std::string("keyReq_v1"),
            header.at("msgType").get<std::string>());
    }
}

class SourceRouteSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SourceRouteSuite);
    CPPUNIT_TEST(testForwardsToNextHopOnly);
    CPPUNIT_TEST(testUnreachableHopReturnsRouteUnavail);
    CPPUNIT_TEST(testRefusedRelayedFrameAnswersOriginator);
    CPPUNIT_TEST(testNoReturnRouteLogsAndSendsNothing);
    CPPUNIT_TEST(testFrameAddressedToNodeIsDeliveredOnce);
    CPPUNIT_TEST(testFrameDeliveredToClientOnly);
    CPPUNIT_TEST(testFrameForUnknownClientReturnsRouteUnavail);
    CPPUNIT_TEST(testFrameNotNamingNodeRefusedWithRouteInvalid);
    CPPUNIT_TEST(testInvalidRouteShapesRefusedWithoutForwarding);
    CPPUNIT_TEST_SUITE_END();

public:
    void testForwardsToNextHopOnly();
    void testUnreachableHopReturnsRouteUnavail();
    void testRefusedRelayedFrameAnswersOriginator();
    void testNoReturnRouteLogsAndSendsNothing();
    void testFrameAddressedToNodeIsDeliveredOnce();
    void testFrameDeliveredToClientOnly();
    void testFrameForUnknownClientReturnsRouteUnavail();
    void testFrameNotNamingNodeRefusedWithRouteInvalid();
    void testInvalidRouteShapesRefusedWithoutForwarding();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SourceRouteSuite);

// An intermediate node forwards a source-routed frame to the connection of the
// new head of its route and on no other connection.  The next hop receives the
// frame with the node's hop consumed: ttl decremented, the node appended to
// seenBy, and the remaining route exactly the originator's minus that hop.
void
SourceRouteSuite::testForwardsToNextHopOnly()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);

    const auto sender_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto next_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto bystander_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient sender(AF_INET, kTestPort);
    const std::string node_id =
        join_as_node(sender, "N_sendernode1", sender_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_sendernode1", 3000));

    TcpClient next_hop(AF_INET, kTestPort);
    join_as_node(next_hop, "N_nextnode1", next_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_nextnode1", 3000));

    TcpClient bystander(AF_INET, kTestPort);
    join_as_node(bystander, "N_bystandernode1", bystander_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_bystandernode1", 3000));

    const std::string frame = make_routed_ack_frame(
        "N_sendernode1", sender_kp, "C_finalclient1",
        {node_id, "N_nextnode1", "C_finalclient1"});
    const nlohmann::json before = nlohmann::json::parse(frame);
    sender.send_all(frame);

    const std::string received = next_hop.recv_line(3000);
    const nlohmann::json forwarded = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"),
                         forwarded.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         forwarded.at("msgId").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("N_sendernode1"),
                         forwarded.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_finalclient1"),
                         forwarded.at("dest").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(before.at("ttl").get<int>() - 1,
                         forwarded.at("ttl").get<int>());
    const std::vector<std::string> expected_seen = {
        "N_sendernode1", node_id};
    CPPUNIT_ASSERT(forwarded.at("seenBy").get<std::vector<std::string>>()
                   == expected_seen);
    const std::vector<std::string> expected_route = {
        "N_nextnode1", "C_finalclient1"};
    CPPUNIT_ASSERT(forwarded.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);

    // No other connection receives the frame, and the sender gets no reply.
    const std::optional<std::string> bystander_frame =
        bystander.try_recv_line(200);
    CPPUNIT_ASSERT_MESSAGE(
        "the frame was flooded to another connection: "
            + (bystander_frame ? *bystander_frame : std::string("(none)")),
        !bystander_frame);
    const std::optional<std::string> sender_frame = sender.try_recv_line(200);
    CPPUNIT_ASSERT_MESSAGE(
        "the sender received a reply to a forwarded frame: "
            + (sender_frame ? *sender_frame : std::string("(none)")),
        !sender_frame);

    sender.close();
    next_hop.close();
    bystander.close();
    proc.stop(2000);
}

// A next hop with no connection answers the originator with ERR_ROUTE_UNAVAIL
// along the return route reversed from seenBy.  The originator here is a
// client behind the relaying node, so the return route has two hops and the
// node under test sends the error back to the relaying node as the first hop.
void
SourceRouteSuite::testUnreachableHopReturnsRouteUnavail()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);

    const auto sender_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto origin_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient sender(AF_INET, kTestPort);
    const std::string node_id =
        join_as_node(sender, "N_sendernode1", sender_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_sendernode1", 3000));

    const std::string frame = make_routed_ack_frame(
        "C_originclient1", origin_kp, "C_finalclient1",
        {node_id, "N_missingnode1", "C_finalclient1"}, "N_sendernode1");
    const nlohmann::json before = nlohmann::json::parse(frame);
    sender.send_all(frame);

    const std::string received = sender.recv_line(3000);
    const nlohmann::json reply = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         reply.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_id, reply.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_originclient1"),
                         reply.at("dest").get<std::string>());
    const std::vector<std::string> expected_route = {
        "N_sendernode1", "C_originclient1"};
    CPPUNIT_ASSERT(reply.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);
    const std::vector<std::string> expected_seen = {node_id};
    CPPUNIT_ASSERT(reply.at("seenBy").get<std::vector<std::string>>()
                   == expected_seen);

    const nlohmann::json payload = decode_payload(received);
    CPPUNIT_ASSERT_EQUAL(node_id, payload.at("origin").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_UNAVAIL),
                         payload.at("errorNum").get<int>());
    CPPUNIT_ASSERT(payload.at("errorMsg").get<std::string>().find(
                       "N_missingnode1") != std::string::npos);

    CPPUNIT_ASSERT(proc.wait_for_output(
        "cannot forward qsoSubmissionAck_v1", 3000));
    assert_no_non_key_req(sender, 200);

    sender.close();
    proc.stop(2000);
}

// A refused frame relayed two hops answers its originator with error_v1 and
// the right inResponseTo, along the return route reversed from seenBy.  The
// relaying peer is on that path as the first hop, but the error is addressed
// to the originator, not to the relaying peer (T47d).
void
SourceRouteSuite::testRefusedRelayedFrameAnswersOriginator()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);

    const auto relay_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto origin_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient relay(AF_INET, kTestPort);
    const std::string node_id =
        join_as_node(relay, "N_relaynode", relay_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_relaynode", 3000));

    // ttl 0 fails validation with ERR_TTL_INVALID.  The frame was relayed from
    // the originator client through N_relaynode, so seenBy names that path.
    const std::string frame = make_relayed_broadcast_frame(
        "C_originclient1", origin_kp, "N_relaynode",
        {"C_originclient1", "N_relaynode"}, 0);
    const nlohmann::json before = nlohmann::json::parse(frame);
    relay.send_all(frame);

    CPPUNIT_ASSERT(proc.wait_for_output(
        "dropping relayed qsoSubmission_v1", 3000));

    const std::string received = relay.recv_line(3000);
    const nlohmann::json reply = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         reply.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_id, reply.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_originclient1"),
                         reply.at("dest").get<std::string>());
    const std::vector<std::string> expected_route = {
        "N_relaynode", "C_originclient1"};
    CPPUNIT_ASSERT(reply.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);
    const std::vector<std::string> expected_seen = {node_id};
    CPPUNIT_ASSERT(reply.at("seenBy").get<std::vector<std::string>>()
                   == expected_seen);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::Message::kMultihopTtl),
                         reply.at("ttl").get<int>());

    const nlohmann::json payload = decode_payload(received);
    CPPUNIT_ASSERT_EQUAL(node_id, payload.at("origin").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_TTL_INVALID),
                         payload.at("errorNum").get<int>());
    CPPUNIT_ASSERT(!payload.at("errorMsg").get<std::string>().empty());

    // The relaying peer was not addressed with an error: the one frame it
    // received is the routed error for the originator.
    CPPUNIT_ASSERT_MESSAGE("the relaying peer received a second frame",
                           !relay.try_recv_line(200));

    relay.close();
    proc.stop(2000);
}

// A refused frame whose seenBy does not reverse into a usable route is logged
// at error level and nothing is sent: no error to the relaying peer and no
// error to the originator (T47d).
void
SourceRouteSuite::testNoReturnRouteLogsAndSendsNothing()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);

    const auto relay_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto origin_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient relay(AF_INET, kTestPort);
    join_as_node(relay, "N_relaynode", relay_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_relaynode", 3000));

    // A repeated hop in seenBy reverses into a route with a loop, so no return
    // route can be built.  ttl 0 still fails validation with ERR_TTL_INVALID.
    const std::string frame = make_relayed_broadcast_frame(
        "C_originclient1", origin_kp, "N_relaynode",
        {"C_originclient1", "N_relaynode", "C_originclient1", "N_relaynode"},
        0);
    relay.send_all(frame);

    CPPUNIT_ASSERT(proc.wait_for_output(
        "dropping relayed qsoSubmission_v1", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "no return route can be built from seenBy", 3000));
    CPPUNIT_ASSERT_MESSAGE(
        "a refused frame with no return route was answered",
        !relay.try_recv_line(200));

    relay.close();
    proc.stop(2000);
}

// A source-routed frame whose dest is this node is delivered locally, once:
// error handling sees it and the node does not forward it to any peer or
// answer it (an error_v1 is never answered with an error_v1).  T47e.
void
SourceRouteSuite::testFrameAddressedToNodeIsDeliveredOnce()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);

    const auto sender_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto bystander_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient sender(AF_INET, kTestPort);
    const std::string node_id =
        join_as_node(sender, "N_sendernode1", sender_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_sendernode1", 3000));

    TcpClient bystander(AF_INET, kTestPort);
    join_as_node(bystander, "N_bystandernode1", bystander_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_bystandernode1", 3000));

    const std::string frame = make_routed_error_frame(
        "N_sendernode1", sender_kp, node_id);
    sender.send_all(frame);

    CPPUNIT_ASSERT(proc.wait_for_output(
        "received error_v1 from N_sendernode1", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "application message error_v1", 3000));

    // The frame was delivered once to local handling, not forwarded to the
    // other node, and not answered.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         count_occurrences(proc.err(),
                                           "received error_v1 from N_sendernode1"));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         count_occurrences(proc.err(),
                                           "application message error_v1"));
    CPPUNIT_ASSERT_MESSAGE("the node answered an error_v1",
                           !sender.try_recv_line(200));
    CPPUNIT_ASSERT_MESSAGE("the node forwarded a frame addressed to itself",
                           !bystander.try_recv_line(200));

    sender.close();
    bystander.close();
    proc.stop(2000);
}

// A frame whose dest is a client on an accepted client connection is written
// to that client's connection with the same relay rule as a node hop (this
// node's hop consumed, the remaining route intact), and to no other node or
// client connection (T47e).
void
SourceRouteSuite::testFrameDeliveredToClientOnly()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);

    const auto sender_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto target_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto other_client_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto other_node_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient sender(AF_INET, kTestPort);
    const std::string node_id =
        join_as_node(sender, "N_sendernode1", sender_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_sendernode1", 3000));

    TcpClient target(AF_INET, kTestPort);
    join_as_client(target, "C_targetclient1", target_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed C_targetclient1", 3000));

    TcpClient other_client(AF_INET, kTestPort);
    join_as_client(other_client, "C_otherclient1", other_client_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed C_otherclient1", 3000));

    TcpClient other_node(AF_INET, kTestPort);
    join_as_node(other_node, "N_othernode1", other_node_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_othernode1", 3000));

    const std::string frame = make_routed_ack_frame(
        "N_sendernode1", sender_kp, "C_targetclient1",
        {node_id, "C_targetclient1"});
    const nlohmann::json before = nlohmann::json::parse(frame);
    sender.send_all(frame);

    const std::string received = target.recv_line(3000);
    const nlohmann::json forwarded = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"),
                         forwarded.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("N_sendernode1"),
                         forwarded.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_targetclient1"),
                         forwarded.at("dest").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(before.at("ttl").get<int>() - 1,
                         forwarded.at("ttl").get<int>());
    const std::vector<std::string> expected_seen = {
        "N_sendernode1", node_id};
    CPPUNIT_ASSERT(forwarded.at("seenBy").get<std::vector<std::string>>()
                   == expected_seen);
    // The relay rule is the same for a client next hop as for a node: the
    // final recipient receives the one remaining hop naming it, with dest
    // naming it.
    const std::vector<std::string> expected_route = {"C_targetclient1"};
    CPPUNIT_ASSERT(forwarded.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);

    CPPUNIT_ASSERT(proc.wait_for_output(
        "to C_targetclient1", 3000));
    CPPUNIT_ASSERT_MESSAGE("another client received the frame",
                           !other_client.try_recv_line(200));
    CPPUNIT_ASSERT_MESSAGE("a node received the frame",
                           !other_node.try_recv_line(200));
    CPPUNIT_ASSERT_MESSAGE("the sender received a reply",
                           !sender.try_recv_line(200));

    sender.close();
    target.close();
    other_client.close();
    other_node.close();
    proc.stop(2000);
}

// A frame addressed to a client this node does not hold is not delivered, and
// the originator is answered with ERR_ROUTE_UNAVAIL along the return route
// (T47e).
void
SourceRouteSuite::testFrameForUnknownClientReturnsRouteUnavail()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);

    const auto sender_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient sender(AF_INET, kTestPort);
    const std::string node_id =
        join_as_node(sender, "N_sendernode1", sender_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_sendernode1", 3000));

    const std::string frame = make_routed_ack_frame(
        "N_sendernode1", sender_kp, "C_unknownclient1",
        {node_id, "C_unknownclient1"});
    const nlohmann::json before = nlohmann::json::parse(frame);
    sender.send_all(frame);

    const std::string received = sender.recv_line(3000);
    const nlohmann::json reply = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         reply.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_id, reply.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("N_sendernode1"),
                         reply.at("dest").get<std::string>());
    const std::vector<std::string> expected_route = {"N_sendernode1"};
    CPPUNIT_ASSERT(reply.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);

    const nlohmann::json payload = decode_payload(received);
    CPPUNIT_ASSERT_EQUAL(node_id, payload.at("origin").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_UNAVAIL),
                         payload.at("errorNum").get<int>());
    CPPUNIT_ASSERT(payload.at("errorMsg").get<std::string>().find(
                       "C_unknownclient1") != std::string::npos);

    CPPUNIT_ASSERT(proc.wait_for_output(
        "cannot forward qsoSubmissionAck_v1", 3000));
    CPPUNIT_ASSERT_MESSAGE("the node sent more than the one error reply",
                           !sender.try_recv_line(200));

    sender.close();
    proc.stop(2000);
}

// A node that is neither named in the route nor dest receives a copy and does
// not deliver it: no connection of its own receives a forward and no client of
// its own sees it.  The frame came from a third-party originator through a
// relaying peer, so the refusal is returned to the originator using seenBy
// routing with ERR_ROUTE_INVALID (T47f, DQ19).
void
SourceRouteSuite::testFrameNotNamingNodeRefusedWithRouteInvalid()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);

    const auto relay_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto origin_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto local_client_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto observer_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient relay(AF_INET, kTestPort);
    const std::string node_id =
        join_as_node(relay, "N_relaynode", relay_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_relaynode", 3000));

    TcpClient local_client(AF_INET, kTestPort);
    join_as_client(local_client, "C_localclient1", local_client_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed C_localclient1", 3000));

    TcpClient observer(AF_INET, kTestPort);
    join_as_node(observer, "N_observernode1", observer_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_observernode1", 3000));

    // The route names another node as its head, not this one; dest is the
    // local client, which must not see it.  The frame is relayed from a third
    // party originator through N_relaynode.
    const std::string frame = make_custom_routed_ack_frame(
        "C_originclient1", origin_kp, "C_localclient1",
        {"N_othernode1", "C_localclient1"},
        {"C_originclient1", "N_relaynode"}, 30);
    const nlohmann::json before = nlohmann::json::parse(frame);
    relay.send_all(frame);

    const std::string received = relay.recv_line(3000);
    const nlohmann::json reply = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         reply.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_id, reply.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_originclient1"),
                         reply.at("dest").get<std::string>());
    const std::vector<std::string> expected_route = {
        "N_relaynode", "C_originclient1"};
    CPPUNIT_ASSERT(reply.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);

    const nlohmann::json payload = decode_payload(received);
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         payload.at("errorNum").get<int>());

    CPPUNIT_ASSERT(proc.wait_for_output(
        "dropping relayed qsoSubmissionAck_v1", 3000));
    CPPUNIT_ASSERT_MESSAGE("a client of the node received the frame",
                           !local_client.try_recv_line(200));
    CPPUNIT_ASSERT_MESSAGE("a connection of the node received a forward",
                           !observer.try_recv_line(200));
    CPPUNIT_ASSERT_MESSAGE("the relaying peer received more than the error",
                           !relay.try_recv_line(200));

    relay.close();
    local_client.close();
    observer.close();
    proc.stop(2000);
}

// A route with a repeated hop, a hop already in seenBy, a last entry that is
// not dest, or a length greater than ttl is refused and not forwarded or
// delivered; the node answers the direct originator with the lib suite's code
// and no other connection sees the frame (T47f).
void
SourceRouteSuite::testInvalidRouteShapesRefusedWithoutForwarding()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);

    const auto sender_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto target_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto observer_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient sender(AF_INET, kTestPort);
    const std::string node_id =
        join_as_node(sender, "N_sendernode1", sender_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_sendernode1", 3000));

    TcpClient target(AF_INET, kTestPort);
    join_as_client(target, "C_targetclient1", target_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed C_targetclient1", 3000));

    TcpClient observer(AF_INET, kTestPort);
    join_as_node(observer, "N_observernode1", observer_kp);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: indexed N_observernode1", 3000));

    struct InvalidCase
    {
        std::string label;
        std::string frame;
        int expected_error;
    };
    std::vector<InvalidCase> cases;

    cases.push_back(
        {"repeated hop",
         make_custom_routed_ack_frame(
             "N_sendernode1", sender_kp, "C_targetclient1",
             {node_id, "N_dupnode1", "N_dupnode1", "C_targetclient1"}, {}, 30),
         dqvn::ERR_ROUTE_INVALID});
    cases.push_back(
        {"hop already in seenBy",
         make_custom_routed_ack_frame(
             "N_sendernode1", sender_kp, "C_targetclient1",
             {node_id, "N_nextnode1", "C_targetclient1"},
             {"N_sendernode1", node_id, "N_sendernode1"}, 30),
         dqvn::ERR_ROUTE_INVALID});
    cases.push_back(
        {"last entry is not dest",
         make_custom_routed_ack_frame(
             "N_sendernode1", sender_kp, "C_targetclient1",
             {node_id, "N_nextnode1"}, {}, 30),
         dqvn::ERR_ROUTE_INVALID});
    cases.push_back(
        {"route longer than ttl",
         make_custom_routed_ack_frame(
             "N_sendernode1", sender_kp, "C_targetclient1",
             {node_id, "N_nextnode1", "C_targetclient1"}, {}, 2),
         dqvn::ERR_TTL_INVALID});
    cases.push_back(
        {"route head is not this node",
         make_custom_routed_ack_frame(
             "N_sendernode1", sender_kp, "C_targetclient1",
             {"N_othernode1", "C_targetclient1"}, {}, 30),
         dqvn::ERR_ROUTE_INVALID});

    for (const InvalidCase& c : cases) {
        const nlohmann::json before = nlohmann::json::parse(c.frame);
        sender.send_all(c.frame);

        const std::string received = sender.recv_line(3000);
        const nlohmann::json reply = nlohmann::json::parse(received);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(c.label + ": expected an error_v1",
                                     std::string("error_v1"),
                                     reply.at("msgType").get<std::string>());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(c.label + ": error addressed to sender",
                                     std::string("N_sendernode1"),
                                     reply.at("dest").get<std::string>());
        const nlohmann::json payload = decode_payload(received);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(c.label + ": wrong errorNum",
                                     static_cast<int>(c.expected_error),
                                     payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(c.label + ": wrong inResponseTo",
                                     before.at("msgId").get<std::string>(),
                                     payload.at("inResponseTo").get<std::string>());
    }

    CPPUNIT_ASSERT_MESSAGE("an invalid route was delivered to the client",
                           !target.try_recv_line(200));
    CPPUNIT_ASSERT_MESSAGE("an invalid route was forwarded to another node",
                           !observer.try_recv_line(200));

    sender.close();
    target.close();
    observer.close();
    proc.stop(2000);
}

// ---------------------------------------------------------------------------
// Multi-node source-route paths (T47f, gh issue #64)
// ---------------------------------------------------------------------------
// These tests run three real nodes as a chain N3 -> N2 -> N1 with a client
// behind N3 originating and a client behind N1 receiving.  They exercise the
// source-route data plane end to end over real node-to-node connections rather
// than against fake peers attached to one node.

class MultiNodeSourceRouteSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MultiNodeSourceRouteSuite);
    CPPUNIT_TEST(testThreeNodePathToClient);
    CPPUNIT_TEST(testUnreachableHopReturnsRouteUnavailAcrossNodes);
    CPPUNIT_TEST(testIntermediateTtlExhaustionAndLocalDest);
    CPPUNIT_TEST(testMalformedRouteRefusedBeforeLooping);
    CPPUNIT_TEST(testRouteWithExactTtlBudgetReachesClient);
    CPPUNIT_TEST(testBroadcastFloodAcrossThreeNodeChain);
    CPPUNIT_TEST_SUITE_END();

public:
    void testThreeNodePathToClient();
    void testUnreachableHopReturnsRouteUnavailAcrossNodes();
    void testIntermediateTtlExhaustionAndLocalDest();
    void testMalformedRouteRefusedBeforeLooping();
    void testRouteWithExactTtlBudgetReachesClient();
    void testBroadcastFloodAcrossThreeNodeChain();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MultiNodeSourceRouteSuite);

// An error_v1 and a qsoSubmissionAck_v1 from a client behind N3 to a client
// behind N1 travel N3 -> N2 -> N1 -> the client.  Each node pops itself from
// the route head, decrements ttl, appends itself to seenBy, and sends the
// frame on one connection; the client receives it with dest naming it and
// just itself left in the source route.
void
MultiNodeSourceRouteSuite::testThreeNodePathToClient()
{
    ThreeNodeCluster cluster;

    const auto origin_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto target_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto observer_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient origin(AF_INET, cluster.port_n3());
    join_as_client(origin, "C_originclient1", origin_kp);
    CPPUNIT_ASSERT(cluster.n3().wait_for_output(
        "connection lookup: indexed C_originclient1", 3000));

    TcpClient target(AF_INET, cluster.port_n1());
    join_as_client(target, "C_targetclient1", target_kp);
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "connection lookup: indexed C_targetclient1", 3000));

    TcpClient observer(AF_INET, cluster.port_n1());
    join_as_client(observer, "C_observerclient1", observer_kp);
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "connection lookup: indexed C_observerclient1", 3000));

    const std::vector<std::string> route = {
        cluster.id_n3(), cluster.id_n2(), cluster.id_n1(), "C_targetclient1"};

    // The ack first.
    const std::string ack_frame = make_routed_ack_frame(
        "C_originclient1", origin_kp, "C_targetclient1", route);
    const nlohmann::json ack_before = nlohmann::json::parse(ack_frame);
    origin.send_all(ack_frame);

    const std::string ack_received = target.recv_line(3000);
    const nlohmann::json ack_forwarded = nlohmann::json::parse(ack_received);
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"),
                         ack_forwarded.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(ack_before.at("msgId").get<std::string>(),
                         ack_forwarded.at("msgId").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_originclient1"),
                         ack_forwarded.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_targetclient1"),
                         ack_forwarded.at("dest").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(ack_before.at("ttl").get<int>() - 3,
                         ack_forwarded.at("ttl").get<int>());
    const std::vector<std::string> expected_seen = {
        "C_originclient1", cluster.id_n3(), cluster.id_n2(), cluster.id_n1()};
    CPPUNIT_ASSERT(ack_forwarded.at("seenBy").get<std::vector<std::string>>()
                   == expected_seen);
    const std::vector<std::string> expected_route = {"C_targetclient1"};
    CPPUNIT_ASSERT(ack_forwarded.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);

    CPPUNIT_ASSERT(cluster.n3().wait_for_output(
        "forwarding qsoSubmissionAck_v1", 3000));
    CPPUNIT_ASSERT(cluster.n2().wait_for_output(
        "forwarding qsoSubmissionAck_v1", 3000));
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "forwarding qsoSubmissionAck_v1", 3000));

    // Then an error_v1, the other source-routed type.
    const std::string error_frame = make_routed_error_frame(
        "C_originclient1", origin_kp, "C_targetclient1", route);
    const nlohmann::json error_before = nlohmann::json::parse(error_frame);
    origin.send_all(error_frame);

    const std::string error_received = target.recv_line(3000);
    const nlohmann::json error_forwarded = nlohmann::json::parse(error_received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         error_forwarded.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(error_before.at("msgId").get<std::string>(),
                         error_forwarded.at("msgId").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_targetclient1"),
                         error_forwarded.at("dest").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(error_before.at("ttl").get<int>() - 3,
                         error_forwarded.at("ttl").get<int>());
    CPPUNIT_ASSERT(error_forwarded.at("seenBy").get<std::vector<std::string>>()
                   == expected_seen);
    CPPUNIT_ASSERT(
        error_forwarded.at("sourceRoute").get<std::vector<std::string>>()
        == expected_route);

    CPPUNIT_ASSERT(cluster.n3().wait_for_output(
        "forwarding error_v1", 3000));
    CPPUNIT_ASSERT(cluster.n2().wait_for_output(
        "forwarding error_v1", 3000));
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "forwarding error_v1", 3000));

    // Only the addressed client saw either frame; any keyReq_v1 traffic on a
    // client connection is the node populating keys for the forwarded frame.
    assert_no_non_key_req(observer, 200);
    assert_no_non_key_req(origin, 200);
    assert_no_non_key_req(target, 300);

    origin.close();
    target.close();
    observer.close();
    cluster.stop();
}

// A route naming a hop with no connection answers the originator
// ERR_ROUTE_UNAVAIL (116), and the message is delivered nowhere.  The missing
// hop is after N2, so N2's error has to travel back through N3 to the
// originator client, exercising multi-hop return routing.
void
MultiNodeSourceRouteSuite::testUnreachableHopReturnsRouteUnavailAcrossNodes()
{
    ThreeNodeCluster cluster;

    const auto origin_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto target_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient origin(AF_INET, cluster.port_n3());
    join_as_client(origin, "C_originclient1", origin_kp);
    CPPUNIT_ASSERT(cluster.n3().wait_for_output(
        "connection lookup: indexed C_originclient1", 3000));

    TcpClient target(AF_INET, cluster.port_n1());
    join_as_client(target, "C_targetclient1", target_kp);
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "connection lookup: indexed C_targetclient1", 3000));

    const std::string frame = make_routed_ack_frame(
        "C_originclient1", origin_kp, "C_targetclient1",
        {cluster.id_n3(), cluster.id_n2(), "N_missingnode1",
         "C_targetclient1"});
    const nlohmann::json before = nlohmann::json::parse(frame);
    origin.send_all(frame);

    const std::string received = origin.recv_line(3000);
    const nlohmann::json reply = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         reply.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(cluster.id_n2(), reply.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_originclient1"),
                         reply.at("dest").get<std::string>());
    const std::vector<std::string> expected_route = {"C_originclient1"};
    CPPUNIT_ASSERT(reply.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);
    const std::vector<std::string> expected_seen = {
        cluster.id_n2(), cluster.id_n3()};
    CPPUNIT_ASSERT(reply.at("seenBy").get<std::vector<std::string>>()
                   == expected_seen);

    const nlohmann::json payload = decode_payload(received);
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_UNAVAIL),
                         payload.at("errorNum").get<int>());
    CPPUNIT_ASSERT(payload.at("errorMsg").get<std::string>().find(
                       "N_missingnode1") != std::string::npos);

    CPPUNIT_ASSERT(cluster.n2().wait_for_output(
        "cannot forward qsoSubmissionAck_v1", 3000));
    assert_no_non_key_req(target, 200);
    assert_no_non_key_req(origin, 300);

    origin.close();
    target.close();
    cluster.stop();
}

// An intermediate node whose ttl reaches zero does not forward the frame and
// answers the originator ERR_TTL_INVALID; it delivers a frame only when it is
// dest.  N2's node.maxTtl is 1, so its clamp leaves ttl 0 after the decrement.
void
MultiNodeSourceRouteSuite::testIntermediateTtlExhaustionAndLocalDest()
{
    ThreeNodeCluster cluster(/*n2_max_ttl=*/1);

    const auto origin_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto target_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient origin(AF_INET, cluster.port_n3());
    join_as_client(origin, "C_originclient1", origin_kp);
    CPPUNIT_ASSERT(cluster.n3().wait_for_output(
        "connection lookup: indexed C_originclient1", 3000));

    TcpClient target(AF_INET, cluster.port_n1());
    join_as_client(target, "C_targetclient1", target_kp);
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "connection lookup: indexed C_targetclient1", 3000));

    // Part 1: N2's ttl reaches zero with the dest beyond it.  The frame is not
    // forwarded and not delivered; the originator gets ERR_TTL_INVALID back
    // through N3.
    const std::string frame = make_routed_ack_frame(
        "C_originclient1", origin_kp, "C_targetclient1",
        {cluster.id_n3(), cluster.id_n2(), cluster.id_n1(),
         "C_targetclient1"});
    const nlohmann::json before = nlohmann::json::parse(frame);
    origin.send_all(frame);

    const std::string received = origin.recv_line(3000);
    const nlohmann::json reply = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         reply.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(cluster.id_n2(), reply.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_originclient1"),
                         reply.at("dest").get<std::string>());
    const std::vector<std::string> expected_route = {"C_originclient1"};
    CPPUNIT_ASSERT(reply.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);

    const nlohmann::json payload = decode_payload(received);
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_TTL_INVALID),
                         payload.at("errorNum").get<int>());

    CPPUNIT_ASSERT(cluster.n2().wait_for_output(
        "not forwarding qsoSubmissionAck_v1", 3000));
    CPPUNIT_ASSERT_MESSAGE("an exhausted-ttl frame reached the target client",
                           !target.try_recv_line(200));
    CPPUNIT_ASSERT_MESSAGE(
        "an exhausted-ttl frame was forwarded to N1",
        !cluster.n1().output_contains("forwarding qsoSubmissionAck_v1"));

    // Part 2: the same node is dest.  A frame with ttl 2 arrives at N2 with
    // route [N2] and ttl 1, and is delivered locally rather than forwarded.
    const std::string local_frame = make_routed_error_frame(
        "C_originclient1", origin_kp, cluster.id_n2(),
        {cluster.id_n3(), cluster.id_n2()}, /*ttl=*/2);
    origin.send_all(local_frame);

    CPPUNIT_ASSERT(cluster.n2().wait_for_output(
        "received error_v1 from C_originclient1", 3000));
    CPPUNIT_ASSERT(cluster.n2().wait_for_output(
        "application message error_v1", 3000));
    CPPUNIT_ASSERT_MESSAGE("the node forwarded a frame addressed to itself",
                           !cluster.n1().output_contains("forwarding error_v1"));
    assert_no_non_key_req(origin, 200);

    origin.close();
    target.close();
    cluster.stop();
}

// A frame whose route the originator built wrongly is caught at the first node
// rather than looping through the network: the originator gets
// ERR_ROUTE_INVALID, no node forwards it, and the target client sees nothing.
void
MultiNodeSourceRouteSuite::testMalformedRouteRefusedBeforeLooping()
{
    ThreeNodeCluster cluster;

    const auto origin_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto target_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient origin(AF_INET, cluster.port_n3());
    join_as_client(origin, "C_originclient1", origin_kp);
    CPPUNIT_ASSERT(cluster.n3().wait_for_output(
        "connection lookup: indexed C_originclient1", 3000));

    TcpClient target(AF_INET, cluster.port_n1());
    join_as_client(target, "C_targetclient1", target_kp);
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "connection lookup: indexed C_targetclient1", 3000));

    // A route that repeats N2 would loop if it were forwarded; N3 refuses it
    // as ERR_ROUTE_INVALID and answers the directly connected originator.
    const std::string frame = make_custom_routed_ack_frame(
        "C_originclient1", origin_kp, "C_targetclient1",
        {cluster.id_n3(), cluster.id_n2(), cluster.id_n2(), cluster.id_n1(),
         "C_targetclient1"},
        {}, 30);
    const nlohmann::json before = nlohmann::json::parse(frame);
    origin.send_all(frame);

    const std::string received = origin.recv_line(3000);
    const nlohmann::json reply = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         reply.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(cluster.id_n3(), reply.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("C_originclient1"),
                         reply.at("dest").get<std::string>());
    const nlohmann::json payload = decode_payload(received);
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         payload.at("errorNum").get<int>());

    CPPUNIT_ASSERT(cluster.n3().wait_for_output(
        "message validation failed", 3000));
    CPPUNIT_ASSERT_MESSAGE("the malformed route was forwarded to N2",
                           !cluster.n2().output_contains(
                               "forwarding qsoSubmissionAck_v1"));
    CPPUNIT_ASSERT_MESSAGE("the malformed route reached the target client",
                           !target.try_recv_line(200));

    origin.close();
    target.close();
    cluster.stop();
}

// A route whose ttl is exactly its hop count is valid at every node and still
// reaches the final client: each relay consumes one hop and one ttl, and the
// client receives the last hop with ttl 1.  A route one hop longer than its
// ttl is refused before it leaves the originator's node.
void
MultiNodeSourceRouteSuite::testRouteWithExactTtlBudgetReachesClient()
{
    ThreeNodeCluster cluster;

    const auto origin_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto target_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    TcpClient origin(AF_INET, cluster.port_n3());
    join_as_client(origin, "C_originclient1", origin_kp);
    CPPUNIT_ASSERT(cluster.n3().wait_for_output(
        "connection lookup: indexed C_originclient1", 3000));

    TcpClient target(AF_INET, cluster.port_n1());
    join_as_client(target, "C_targetclient1", target_kp);
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "connection lookup: indexed C_targetclient1", 3000));

    const std::vector<std::string> route = {
        cluster.id_n3(), cluster.id_n2(), cluster.id_n1(), "C_targetclient1"};
    const std::string frame = make_custom_routed_ack_frame(
        "C_originclient1", origin_kp, "C_targetclient1", route, {}, 4);
    origin.send_all(frame);

    const std::string received = target.recv_line(3000);
    const nlohmann::json forwarded = nlohmann::json::parse(received);
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"),
                         forwarded.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(1, forwarded.at("ttl").get<int>());
    const std::vector<std::string> expected_seen = {
        "C_originclient1", cluster.id_n3(), cluster.id_n2(), cluster.id_n1()};
    CPPUNIT_ASSERT(forwarded.at("seenBy").get<std::vector<std::string>>()
                   == expected_seen);
    const std::vector<std::string> expected_route = {"C_targetclient1"};
    CPPUNIT_ASSERT(forwarded.at("sourceRoute").get<std::vector<std::string>>()
                   == expected_route);

    origin.close();
    target.close();
    cluster.stop();
}

// Broadcasts flood across the whole three-node chain: a callsignSigningKey_v1
// and a qsoSubmission_v1 published by a client behind N1 reach N1, N2 and N3.
// Each node considers the frame valid and stores it; a tap node connection on
// each node observes the frame leaving that hop with the ttl decremented once
// and the node appended to seenBy, so the ttl and path are right at every hop.
void
MultiNodeSourceRouteSuite::testBroadcastFloodAcrossThreeNodeChain()
{
    ThreeNodeCluster cluster(/*n2_max_ttl=*/0, /*tap_allowance=*/1);

    const auto publisher_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto tap1_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto tap2_kp =
        std::make_shared<KeyPair>(KeyPair::generate());
    const auto tap3_kp =
        std::make_shared<KeyPair>(KeyPair::generate());

    // The publishing client behind N1.
    TcpClient publisher(AF_INET, cluster.port_n1());
    join_as_client(publisher, "C_publisherclient1", publisher_kp);
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "connection lookup: indexed C_publisherclient1", 3000));

    // One node-connection tap on each node, so each hop's outgoing frame is
    // visible on the wire.  A tap's id is not in seenBy, so the broadcast is
    // relayed to it as well as onward; the tap does not forward.
    TcpClient tap1(AF_INET, cluster.port_n1());
    join_as_node(tap1, "N_tapnode1", tap1_kp);
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(
        "connection lookup: indexed N_tapnode1", 3000));

    TcpClient tap2(AF_INET, cluster.port_n2());
    join_as_node(tap2, "N_tapnode2", tap2_kp);
    CPPUNIT_ASSERT(cluster.n2().wait_for_output(
        "connection lookup: indexed N_tapnode2", 3000));

    TcpClient tap3(AF_INET, cluster.port_n3());
    join_as_node(tap3, "N_tapnode3", tap3_kp);
    CPPUNIT_ASSERT(cluster.n3().wait_for_output(
        "connection lookup: indexed N_tapnode3", 3000));

    const std::string origin_id = "C_publisherclient1";
    const dqvn::crypto::Ed25519KeyPair signing_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();

    // --- callsignSigningKey_v1 ---
    const std::string key_frame = make_callsign_key_broadcast_frame(
        origin_id, publisher_kp, signing_key);
    const nlohmann::json key_before = nlohmann::json::parse(key_frame);
    const std::string key_msg_id = key_before.at("msgId").get<std::string>();
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::Message::kMultihopTtl),
                         key_before.at("ttl").get<int>());
    const std::vector<std::string> origin_seen = {origin_id};
    CPPUNIT_ASSERT(key_before.at("seenBy").get<std::vector<std::string>>()
                   == origin_seen);
    publisher.send_all(key_frame);

    check_broadcast_hop(
        tap1.recv_line(3000), "callsignSigningKey_v1", key_msg_id, origin_id,
        29, {origin_id, cluster.id_n1()});
    check_broadcast_hop(
        tap2.recv_line(3000), "callsignSigningKey_v1", key_msg_id, origin_id,
        28, {origin_id, cluster.id_n1(), cluster.id_n2()});
    check_broadcast_hop(
        tap3.recv_line(3000), "callsignSigningKey_v1", key_msg_id, origin_id,
        27, {origin_id, cluster.id_n1(), cluster.id_n2(), cluster.id_n3()});

    // Every node stores the key, so every node received and accepted it.
    const std::string key_stored =
        "callsign signing key " + fingerprint + " from " + origin_id + " stored";
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(key_stored, 3000));
    CPPUNIT_ASSERT(cluster.n2().wait_for_output(key_stored, 3000));
    CPPUNIT_ASSERT(cluster.n3().wait_for_output(key_stored, 3000));

    // --- qsoSubmission_v1 ---
    const std::string qso_frame = make_qso_submission_broadcast_frame(
        origin_id, publisher_kp, fingerprint);
    const nlohmann::json qso_before = nlohmann::json::parse(qso_frame);
    const std::string qso_msg_id = qso_before.at("msgId").get<std::string>();
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::Message::kMultihopTtl),
                         qso_before.at("ttl").get<int>());
    CPPUNIT_ASSERT(qso_before.at("seenBy").get<std::vector<std::string>>()
                   == origin_seen);
    publisher.send_all(qso_frame);

    check_broadcast_hop(
        tap1.recv_line(3000), "qsoSubmission_v1", qso_msg_id, origin_id,
        29, {origin_id, cluster.id_n1()});
    check_broadcast_hop(
        tap2.recv_line(3000), "qsoSubmission_v1", qso_msg_id, origin_id,
        28, {origin_id, cluster.id_n1(), cluster.id_n2()});
    check_broadcast_hop(
        tap3.recv_line(3000), "qsoSubmission_v1", qso_msg_id, origin_id,
        27, {origin_id, cluster.id_n1(), cluster.id_n2(), cluster.id_n3()});

    // Every node stores the submission and none refused or dropped it.
    const std::string qso_stored =
        "qsoSubmission_v1 " + qso_msg_id + " from " + origin_id;
    CPPUNIT_ASSERT(cluster.n1().wait_for_output(qso_stored, 3000));
    CPPUNIT_ASSERT(cluster.n2().wait_for_output(qso_stored, 3000));
    CPPUNIT_ASSERT(cluster.n3().wait_for_output(qso_stored, 3000));
    CPPUNIT_ASSERT(cluster.n1().wait_for_output("(revision 0) stored", 3000));
    CPPUNIT_ASSERT(cluster.n2().wait_for_output("(revision 0) stored", 3000));
    CPPUNIT_ASSERT(cluster.n3().wait_for_output("(revision 0) stored", 3000));

    // Each hop considered both broadcasts valid: no relayed drop or refusal
    // was logged anywhere.
    CPPUNIT_ASSERT_MESSAGE(
        "N1 dropped the callsign key broadcast",
        !cluster.n1().output_contains("dropping relayed callsignSigningKey_v1"));
    CPPUNIT_ASSERT_MESSAGE(
        "N2 dropped the callsign key broadcast",
        !cluster.n2().output_contains("dropping relayed callsignSigningKey_v1"));
    CPPUNIT_ASSERT_MESSAGE(
        "N3 dropped the callsign key broadcast",
        !cluster.n3().output_contains("dropping relayed callsignSigningKey_v1"));
    CPPUNIT_ASSERT_MESSAGE(
        "N1 dropped the submission broadcast",
        !cluster.n1().output_contains("dropping relayed qsoSubmission_v1"));
    CPPUNIT_ASSERT_MESSAGE(
        "N2 dropped the submission broadcast",
        !cluster.n2().output_contains("dropping relayed qsoSubmission_v1"));
    CPPUNIT_ASSERT_MESSAGE(
        "N3 dropped the submission broadcast",
        !cluster.n3().output_contains("dropping relayed qsoSubmission_v1"));

    // The chain topology held: even though the nodes share peer addresses, the
    // maxNodes cap kept N1 and N3 from establishing a direct connection, so the
    // broadcasts above took exactly the N1-N2-N3 path the taps observed.
    CPPUNIT_ASSERT_MESSAGE(
        "N1 indexed a direct connection to N3",
        !cluster.n1().output_contains(
            "connection lookup: indexed " + cluster.id_n3()));
    CPPUNIT_ASSERT_MESSAGE(
        "N3 indexed a direct connection to N1",
        !cluster.n3().output_contains(
            "connection lookup: indexed " + cluster.id_n1()));

    publisher.close();
    tap1.close();
    tap2.close();
    tap3.close();
    cluster.stop();
}
