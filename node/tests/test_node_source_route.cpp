// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Source-route forwarding at an intermediate node (T47c, gh issue #61).
//
// These are black-box tests of the node over the wire.  A node under test has
// several established node connections; a source-routed frame arrives on one
// of them and is addressed through the node under test to a later hop.  The
// tests assert that the frame leaves on the connection of the new head of its
// route and on no other connection, carrying the ttl, seenBy and remaining
// sourceRoute the next hop expects, and that a next hop with no connection
// answers the originator with error_v1 ERR_ROUTE_UNAVAIL along the return
// route.
//
// Every test uses a randomized port and a scratch configuration home, so two
// users on one host can run the suite at the same time.

#include "test_node_common.h"

#include <cstdint>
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
    // along `route`.  Used for local delivery at the node itself.
    std::string
    make_routed_error_frame(const std::string& src_id,
                            const std::shared_ptr<KeyPair>& kp,
                            const std::string& dest,
                            const std::vector<std::string>& route = {})
    {
        dqvn::ComponentState origin(src_id);
        origin.set_keypair(kp);

        auto err = std::make_unique<dqvn::ErrorPayload>();
        err->origin = src_id;
        err->inResponseTo = "some-msg-id";
        err->errorNum = 1;
        err->errorMsg = "test";

        dqvn::Message msg(std::move(err), origin, dest, 0, route);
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

    // Decode the payload JSON of a wire frame.
    nlohmann::json
    decode_payload(const std::string& frame)
    {
        const nlohmann::json header = nlohmann::json::parse(frame);
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(header.at("payload").get<std::string>());
        return nlohmann::json::parse(std::string(raw.begin(), raw.end()));
    }
} // namespace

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
    CPPUNIT_TEST_SUITE_END();

public:
    void testForwardsToNextHopOnly();
    void testUnreachableHopReturnsRouteUnavail();
    void testRefusedRelayedFrameAnswersOriginator();
    void testNoReturnRouteLogsAndSendsNothing();
    void testFrameAddressedToNodeIsDeliveredOnce();
    void testFrameDeliveredToClientOnly();
    void testFrameForUnknownClientReturnsRouteUnavail();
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
        bystander.try_recv_line(500);
    CPPUNIT_ASSERT_MESSAGE(
        "the frame was flooded to another connection: "
            + (bystander_frame ? *bystander_frame : std::string("(none)")),
        !bystander_frame);
    const std::optional<std::string> sender_frame = sender.try_recv_line(500);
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
    const std::optional<std::string> extra = sender.try_recv_line(500);
    CPPUNIT_ASSERT_MESSAGE(
        "the node sent more than the one error reply: "
            + (extra ? *extra : std::string("(none)")),
        !extra);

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
                           !relay.try_recv_line(500));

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
        !relay.try_recv_line(500));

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
                           !sender.try_recv_line(500));
    CPPUNIT_ASSERT_MESSAGE("the node forwarded a frame addressed to itself",
                           !bystander.try_recv_line(500));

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
                           !other_client.try_recv_line(500));
    CPPUNIT_ASSERT_MESSAGE("a node received the frame",
                           !other_node.try_recv_line(500));
    CPPUNIT_ASSERT_MESSAGE("the sender received a reply",
                           !sender.try_recv_line(500));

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
                           !sender.try_recv_line(500));

    sender.close();
    proc.stop(2000);
}
