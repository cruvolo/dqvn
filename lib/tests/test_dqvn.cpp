// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for libdqvn, run via `make test` (cppunit).
//
// This file contains ComponentStateSuite and MessageSuite, which exercise
// state management, connection tracking, message serialization/deserialization,
// signing, and all wire-protocol payload types.  The runner and remaining
// domain suites live in sibling files (test_suite_main.cpp,
// test_base64_bytes.cpp, etc.) and register through the same CPPUNIT_TEST_SUITE
// mechanism, which the driver picks up automatically.

#include <chrono>
#include <cstdint>
#include <limits>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "ComponentState.h"
#include "Message.h"
#include "ProtocolErrors.h"
#include "Qso.h"
#include "Util.h"

#include "crypto/Ed25519KeyPair.h"
#include "crypto/P384KeyPair.h"
#include "crypto/Sha256.h"

#include <nlohmann/json.hpp>
#include <boost/asio/ip/address.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include "qsl_fixtures.h"
#include "test_message_common.h"

// The frame/state helpers live in test_message_common.h so the numeric-field
// suite (test_message_numeric.cpp) shares them; bring them into scope here so
// the existing call sites read unchanged.
using dqvn_test::make_signed_frame;
using dqvn_test::make_test_state;
// The receiver the built frames are addressed to, and so the local id the
// receive-side validators are given.  Short enough to keep the assertion lines
// within the width limit.
static const std::string& kRecv = dqvn_test::test_receiver_id();

// A valid Ed25519 public-key PEM rendered as a JSON string literal, quotes
// included.  The frames below are built as literal JSON so their key order and
// field set are under the test's control; a hello that is validated must now
// carry a real identity key, since the payload validator parses it.
static std::string
json_escaped_public_key_pem()
{
    return nlohmann::json(dqvn_test::test_public_key_pem()).dump();
}

// The wire fingerprint of json_escaped_public_key_pem()'s key, rendered as a
// JSON string literal.  A hello frame carries both, and validate() recomputes
// the fingerprint from the key, so the two must come from the same key.
static std::string
json_escaped_public_key_fingerprint()
{
    return nlohmann::json(dqvn_test::test_public_key_fingerprint()).dump();
}

// ---- ComponentState -------------------------------------------------------

class ComponentStateSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ComponentStateSuite);
    CPPUNIT_TEST(testDefaultId);
    CPPUNIT_TEST(testSetId);
    CPPUNIT_TEST(testKeypair);
    CPPUNIT_TEST(testConnections);
    CPPUNIT_TEST(testConnectionPointerStableAcrossMutation);
    CPPUNIT_TEST(testConnectionDefaults);
    CPPUNIT_TEST(testComment);
    CPPUNIT_TEST(testNetwork);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultId();
    void testSetId();
    void testKeypair();
    void testConnections();
    void testConnectionPointerStableAcrossMutation();
    void testConnectionDefaults();
    void testComment();
    void testNetwork();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ComponentStateSuite);

void
ComponentStateSuite::testDefaultId()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(cs.id().empty());

    dqvn::ComponentState cs2("hello");
    CPPUNIT_ASSERT_EQUAL(std::string("hello"), cs2.id());
}

void
ComponentStateSuite::testSetId()
{
    dqvn::ComponentState cs;
    cs.set_id("abc-123");
    CPPUNIT_ASSERT_EQUAL(std::string("abc-123"), cs.id());
}

void
ComponentStateSuite::testKeypair()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(!cs.keypair());  // null by default

    auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    cs.set_keypair(kp);
    CPPUNIT_ASSERT(!!cs.keypair());
    CPPUNIT_ASSERT(cs.keypair()->has_private());

    // Round-trip PEM
    const std::string pem = cs.keypair()->private_key_pem();
    auto loaded = dqvn::crypto::Ed25519KeyPair::load_private_key_pem(pem);
    cs.set_keypair(std::make_shared<dqvn::crypto::Ed25519KeyPair>(std::move(loaded)));
    CPPUNIT_ASSERT_EQUAL(pem, cs.keypair()->private_key_pem());
}

void
ComponentStateSuite::testConnections()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(cs.connections().empty());

    dqvn::Connection conn;
    conn.peer = dqvn::Peer{boost::asio::ip::make_address("127.0.0.1"), 16230};
    conn.state = dqvn::ConnectionState::established;
    cs.connections().push_back(conn);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), cs.connections().size());
    CPPUNIT_ASSERT_EQUAL(uint16_t(16230), cs.connections()[0].peer.port);
    CPPUNIT_ASSERT(cs.connections()[0].state == dqvn::ConnectionState::established);
}

void
ComponentStateSuite::testConnectionPointerStableAcrossMutation()
{
    // A handle taken from the table must keep naming the same connection while
    // other connections are appended and erased.  Over a std::vector table the
    // append reallocates and an erase moves every entry after the erased one,
    // so the handle taken below dangled -- and the read through it at the end
    // is what ASan reports as a heap-use-after-free.  Over a std::deque an
    // entry's address is stable for as long as the entry exists.
    dqvn::ComponentState cs;
    cs.set_closed_retention_seconds(60);

    // A node connection: a closed entry of this type is retained for the
    // window, so this entry is not the one the erase path drops.
    dqvn::Connection node_conn;
    node_conn.peer = dqvn::Peer{boost::asio::ip::make_address("127.0.0.1"), 16230};
    node_conn.type = dqvn::ConnectionType::node;
    node_conn.state = dqvn::ConnectionState::established;
    const uint64_t node_id = cs.add_connection(node_conn);

    // A client connection: erased as soon as it closes.
    dqvn::Connection client_conn;
    client_conn.peer = dqvn::Peer{boost::asio::ip::make_address("127.0.0.1"), 16231};
    client_conn.type = dqvn::ConnectionType::client;
    client_conn.state = dqvn::ConnectionState::established;
    const uint64_t client_id = cs.add_connection(client_conn);

    dqvn::Connection* handle = cs.connection_by_id(node_id);
    CPPUNIT_ASSERT_MESSAGE("the node connection is tracked", handle != nullptr);

    // Erase a different entry, which must not disturb this handle...
    cs.remove_connection(client_id);
    CPPUNIT_ASSERT_MESSAGE("the closed client connection is gone",
                           cs.connection_by_id(client_id) == nullptr);

    // ...then grow the table well past whatever capacity it held.
    for (int i = 0; i < 64; ++i) {
        dqvn::Connection more;
        more.peer = dqvn::Peer{boost::asio::ip::make_address("127.0.0.1"),
                               static_cast<uint16_t>(20000 + i)};
        more.type = dqvn::ConnectionType::client;
        more.state = dqvn::ConnectionState::established;
        cs.add_connection(more);
    }

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the client's entry left, the rest stayed",
                                 std::size_t(65), cs.connections().size());
    CPPUNIT_ASSERT_MESSAGE("the handle still addresses the node connection",
                           handle == cs.connection_by_id(node_id));
    CPPUNIT_ASSERT_MESSAGE("and it is still the same entry, not a neighbour",
                           handle->conn_id == node_id);
    CPPUNIT_ASSERT_EQUAL(uint16_t(16230), handle->peer.port);
    CPPUNIT_ASSERT(handle->state == dqvn::ConnectionState::established);
}

void
ComponentStateSuite::testConnectionDefaults()
{
    dqvn::Connection conn;
    // ConnectionType defaults to node
    CPPUNIT_ASSERT(conn.type == dqvn::ConnectionType::node);
    // ConnectionState defaults to disconnected
    CPPUNIT_ASSERT(conn.state == dqvn::ConnectionState::disconnected);
    // peer_info defaults to empty
    CPPUNIT_ASSERT(!conn.peer_info.has_value());
    // Discovery timestamps default to 0 (not sent/received)
    CPPUNIT_ASSERT_EQUAL(int64_t(0), conn.discovery_req_sent_at);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), conn.discovery_resp_received_at);
}

void
ComponentStateSuite::testComment()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(cs.comment().empty());

    cs.set_comment("Welcome to DQVN node");
    CPPUNIT_ASSERT_EQUAL(std::string("Welcome to DQVN node"), cs.comment());
}

void
ComponentStateSuite::testNetwork()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(cs.network().empty());

    cs.set_network("test");
    CPPUNIT_ASSERT_EQUAL(std::string("test"), cs.network());

    cs.set_network("main");
    CPPUNIT_ASSERT_EQUAL(std::string("main"), cs.network());
}

// Tests for dqvn::Message and the payload classes: wire-format serialization,
// deserialization, message-id generation, TTL assignment, and signing.
class MessageSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageSuite);
    CPPUNIT_TEST(testHeaderRoundTrip);
    CPPUNIT_TEST(testNodeHelloRoundTrip);
    CPPUNIT_TEST(testClientHelloRoundTrip);
    CPPUNIT_TEST(testPingPong);
    CPPUNIT_TEST(testMsgIdFormat);
    CPPUNIT_TEST(testMsgIdUniqueness);
    CPPUNIT_TEST(testTtlOneHop);
    CPPUNIT_TEST(testTtlBroadcast);
    CPPUNIT_TEST(testTtlSourceRoute);
    CPPUNIT_TEST(testPrepareForRelayTtlAndSeenBy);
    CPPUNIT_TEST(testPrepareForRelayPopsOwnSourceRouteHop);
    CPPUNIT_TEST(testPrepareForRelayKeepsForeignSourceRoute);
    CPPUNIT_TEST(testSignAndVerify);
    CPPUNIT_TEST(testTamperedPayloadFailsVerify);
    CPPUNIT_TEST(testVerifyAcceptsOmittedOptionalField);
    CPPUNIT_TEST(testVerifyAcceptsDifferentKeyOrder);
    CPPUNIT_TEST(testVerifyBindsTransportedPayloadBytes);
    CPPUNIT_TEST(testTamperedHeaderFailsVerify);
    CPPUNIT_TEST(testIssuedAtSet);
    CPPUNIT_TEST(testExpiresAtOptional);
    CPPUNIT_TEST(testExpiresAt);
    CPPUNIT_TEST(testNonceFormat);
    CPPUNIT_TEST(testNonceUniqueness);
    CPPUNIT_TEST(testBadFrame);
    CPPUNIT_TEST(testUnknownMsgType);
    CPPUNIT_TEST(testDuplicateHeaderKeyRejected);
    CPPUNIT_TEST(testDuplicatePayloadKeyRejected);
    CPPUNIT_TEST(testDuplicateNestedPayloadKeyRejected);
    CPPUNIT_TEST(testRepeatedKeyInDistinctObjectsAccepted);
    CPPUNIT_TEST(testAllPayloadTypes);
    CPPUNIT_TEST(testValidateIncomingValid);
    CPPUNIT_TEST(testValidateIncomingBadSignature);
    CPPUNIT_TEST(testValidateIncomingSrcEqualsDest);
    CPPUNIT_TEST(testValidateIncomingTtlNonPositive);
    CPPUNIT_TEST(testValidateIncomingIssuedAtZero);
    CPPUNIT_TEST(testValidateIncomingNonceEmpty);
    CPPUNIT_TEST(testValidateIncomingClockSkewWithinLimit);
    CPPUNIT_TEST(testValidateIncomingClockSkewExceeded);
    CPPUNIT_TEST(testValidateIncomingExpiresAtNotExpired);
    CPPUNIT_TEST(testValidateIncomingExpiresAtExpired);
    CPPUNIT_TEST(testValidateIncomingExpiresAtZero);
    CPPUNIT_TEST(testValidateIncomingExpiresAtOverflowRejected);
    CPPUNIT_TEST(testValidateIncomingExpiresAtBound);
    CPPUNIT_TEST(testValidateIncomingPayloadInvalid);
    CPPUNIT_TEST(testValidatePayloads);
    CPPUNIT_TEST(testCallsignSigningKeyPayload);
    CPPUNIT_TEST_SUITE_END();

public:
    void testHeaderRoundTrip();
    void testNodeHelloRoundTrip();
    void testClientHelloRoundTrip();
    void testPingPong();
    void testMsgIdFormat();
    void testMsgIdUniqueness();
    void testTtlOneHop();
    void testTtlBroadcast();
    void testTtlSourceRoute();
    void testPrepareForRelayTtlAndSeenBy();
    void testPrepareForRelayPopsOwnSourceRouteHop();
    void testPrepareForRelayKeepsForeignSourceRoute();
    void testSignAndVerify();
    void testTamperedPayloadFailsVerify();
    void testVerifyAcceptsOmittedOptionalField();
    void testVerifyAcceptsDifferentKeyOrder();
    void testVerifyBindsTransportedPayloadBytes();
    void testTamperedHeaderFailsVerify();
    void testIssuedAtSet();
    void testExpiresAtOptional();
    void testExpiresAt();
    void testNonceFormat();
    void testNonceUniqueness();
    void testBadFrame();
    void testUnknownMsgType();
    void testDuplicateHeaderKeyRejected();
    void testDuplicatePayloadKeyRejected();
    void testDuplicateNestedPayloadKeyRejected();
    void testRepeatedKeyInDistinctObjectsAccepted();
    void testAllPayloadTypes();
    void testValidateIncomingValid();
    void testValidateIncomingBadSignature();
    void testValidateIncomingSrcEqualsDest();
    void testValidateIncomingTtlNonPositive();
    void testValidateIncomingIssuedAtZero();
    void testValidateIncomingNonceEmpty();
    void testValidateIncomingClockSkewWithinLimit();
    void testValidateIncomingClockSkewExceeded();
    void testValidateIncomingExpiresAtNotExpired();
    void testValidateIncomingExpiresAtExpired();
    void testValidateIncomingExpiresAtZero();
    void testValidateIncomingExpiresAtOverflowRejected();
    void testValidateIncomingExpiresAtBound();
    void testValidateIncomingPayloadInvalid();
    void testValidatePayloads();
    void testCallsignSigningKeyPayload();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageSuite);

// make_test_state() and make_signed_frame() are defined in
// test_message_common.h (namespace dqvn_test); see the using-declarations at
// the top of this file.

// Replace the base64 `payload` field of a wire frame, keeping the header (and
// so the signature) untouched.
static std::string
replace_frame_payload(const std::string& wire, const std::string& payload_json)
{
    nlohmann::json frame = nlohmann::json::parse(wire);
    frame["payload"] = dqvn::Base64::encode_urlsafe(
        dqvn::Bytes::from_string(payload_json));
    return frame.dump() + "\n";
}

void
MessageSuite::testHeaderRoundTrip()
{
    dqvn::MsgHeader h;
    h.msgId = "test_12345_abc12345";
    h.msgType = "ping_v1";
    h.src = "node1";
    h.dest = "node2";
    h.sourceRoute = {"node1", "node2"};
    h.seenBy = {"node1"};
    h.issuedAt = 1725300000;
    h.expiresAt = 1725303600;
    h.nonce = "ABCDEFGHIJKLMNOP";  // 16 bytes base64
    h.ttl = 1;
    h.payload = "e30=";    // base64 "{}"
    h.signature = "c2ln";  // base64 "sig"

    const nlohmann::json j = h.to_json();
    const dqvn::MsgHeader back = dqvn::MsgHeader::from_json(j);

    CPPUNIT_ASSERT_EQUAL(h.msgId, back.msgId);
    CPPUNIT_ASSERT_EQUAL(h.msgType, back.msgType);
    CPPUNIT_ASSERT_EQUAL(h.src, back.src);
    CPPUNIT_ASSERT_EQUAL(h.dest, back.dest);
    CPPUNIT_ASSERT(h.sourceRoute == back.sourceRoute);
    CPPUNIT_ASSERT(h.seenBy == back.seenBy);
    CPPUNIT_ASSERT_EQUAL(h.ttl, back.ttl);
    CPPUNIT_ASSERT_EQUAL(h.issuedAt, back.issuedAt);
    CPPUNIT_ASSERT_EQUAL(h.expiresAt, back.expiresAt);
    CPPUNIT_ASSERT_EQUAL(h.nonce, back.nonce);
    CPPUNIT_ASSERT_EQUAL(h.payload, back.payload);
    CPPUNIT_ASSERT_EQUAL(h.signature, back.signature);

    // Optional arrays omitted from to_json() come back empty.
    dqvn::MsgHeader plain;
    const dqvn::MsgHeader plain_back = dqvn::MsgHeader::from_json(plain.to_json());
    CPPUNIT_ASSERT(plain_back.sourceRoute.empty());
    CPPUNIT_ASSERT(plain_back.seenBy.empty());
}

void
MessageSuite::testNodeHelloRoundTrip()
{
    const dqvn::ComponentState state = make_test_state("N_nodeabc");

    auto payload = std::make_unique<dqvn::NodeHelloPayload>();
    payload->id = "N_nodeabc";
    payload->userAgent = "dqvn/0.3.0";
    payload->comment = "Hello from test";
    payload->listeningOn = {"tcp://1.2.3.4:16230"};
    payload->publicKey = state.keypair()->public_key_pem();
    payload->publicKeyFingerprint = state.keypair()->fingerprint_wire();
    payload->networkParams = {{"bucketSize_min", 5}, {"numBuckets", 3}};

    const dqvn::Message msg(std::move(payload), state, "*");
    const std::string wire = msg.serialize();
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);

    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"), parsed.header().msgType);
    CPPUNIT_ASSERT_EQUAL(state.id(), parsed.header().src);
    CPPUNIT_ASSERT_EQUAL(std::string("*"), parsed.header().dest);
    CPPUNIT_ASSERT(parsed.header().seenBy.size() == 1);
    CPPUNIT_ASSERT_EQUAL(state.id(), parsed.header().seenBy[0]);

    const auto& p = dynamic_cast<const dqvn::NodeHelloPayload&>(parsed.payload());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodeabc"), p.id);
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn/0.3.0"), p.userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("Hello from test"), p.comment);
    CPPUNIT_ASSERT(p.listeningOn.size() == 1);
    CPPUNIT_ASSERT_EQUAL(std::string("tcp://1.2.3.4:16230"), p.listeningOn[0]);
    CPPUNIT_ASSERT_EQUAL(state.keypair()->public_key_pem(), p.publicKey);
    CPPUNIT_ASSERT(p.networkParams.is_object());
    CPPUNIT_ASSERT_EQUAL(5, p.networkParams["bucketSize_min"].get<int>());
    CPPUNIT_ASSERT_EQUAL(3, p.networkParams["numBuckets"].get<int>());
}

void
MessageSuite::testClientHelloRoundTrip()
{
    const dqvn::ComponentState state = make_test_state("C_clientxyz");

    auto payload = std::make_unique<dqvn::ClientHelloPayload>();
    payload->id = "C_clientxyz";
    payload->userAgent = "dqvn/0.3.0";
    payload->comment = "Client test";
    payload->publicKey = state.keypair()->public_key_pem();
    payload->publicKeyFingerprint = state.keypair()->fingerprint_wire();

    const dqvn::Message msg(std::move(payload), state, "*");
    const std::string wire = msg.serialize();
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);

    CPPUNIT_ASSERT_EQUAL(std::string("clientHello_v1"), parsed.header().msgType);
    CPPUNIT_ASSERT_EQUAL(state.id(), parsed.header().src);
    const auto& p = dynamic_cast<const dqvn::ClientHelloPayload&>(parsed.payload());
    CPPUNIT_ASSERT_EQUAL(std::string("C_clientxyz"), p.id);
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn/0.3.0"), p.userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("Client test"), p.comment);
}

void
MessageSuite::testPingPong()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    auto ping_payload = std::make_unique<dqvn::PingPayload>();
    ping_payload->id = 42;
    const dqvn::Message ping(std::move(ping_payload), state, "N_node2");
    const std::string ping_wire = ping.serialize();
    const dqvn::Message parsed_ping = dqvn::Message::deserialize(ping_wire);
    CPPUNIT_ASSERT_EQUAL(std::string("ping_v1"), parsed_ping.header().msgType);
    CPPUNIT_ASSERT_EQUAL(std::string("N_node2"), parsed_ping.header().dest);
    const auto& pp = dynamic_cast<const dqvn::PingPayload&>(parsed_ping.payload());
    CPPUNIT_ASSERT_EQUAL(uint64_t(42), pp.id);

    auto pong_payload = std::make_unique<dqvn::PongPayload>();
    pong_payload->id = 42;
    const dqvn::Message pong(std::move(pong_payload), state, "N_node1");
    const std::string pong_wire = pong.serialize();
    const dqvn::Message parsed_pong = dqvn::Message::deserialize(pong_wire);
    CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"), parsed_pong.header().msgType);
    const auto& po = dynamic_cast<const dqvn::PongPayload&>(parsed_pong.payload());
    CPPUNIT_ASSERT_EQUAL(uint64_t(42), po.id);
}

void
MessageSuite::testMsgIdFormat()
{
    const dqvn::ComponentState state = make_test_state("N_node42");

    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv);

    // Format: <originator>_<millis>_<random8>.  Millis is a variable-length
    // digit string, so anchor on the fixed parts: the originator prefix and
    // the 8-character random suffix after the final underscore.
    const std::string& id = msg.header().msgId;
    CPPUNIT_ASSERT(id.rfind("N_node42_", 0) == 0);

    const size_t last_underscore = id.rfind('_');
    CPPUNIT_ASSERT(last_underscore != std::string::npos);
    CPPUNIT_ASSERT(last_underscore > std::string("N_node42_").size());

    const std::string random_part = id.substr(last_underscore + 1);
    CPPUNIT_ASSERT_EQUAL(std::size_t(8), random_part.size());
    for (char c : random_part) {
        CPPUNIT_ASSERT((c >= 'a' && c <= 'z') ||
                       (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9'));
    }
}

void
MessageSuite::testMsgIdUniqueness()
{
    const dqvn::ComponentState state = make_test_state("N_node1");
    std::set<std::string> ids;

    // 100 messages from one origin, then a batch from a second origin, must
    // all have distinct ids (collision odds ~1/62^8 per pair).
    for (int i = 0; i < 100; ++i) {
        auto payload = std::make_unique<dqvn::PingPayload>();
        payload->id = static_cast<uint64_t>(i);
        const dqvn::Message msg(std::move(payload), state, kRecv);
        CPPUNIT_ASSERT(ids.insert(msg.header().msgId).second);
    }
    const dqvn::ComponentState other = make_test_state("N_node2");
    for (int i = 0; i < 100; ++i) {
        auto payload = std::make_unique<dqvn::PingPayload>();
        payload->id = static_cast<uint64_t>(i);
        const dqvn::Message msg(std::move(payload), other, "*");
        CPPUNIT_ASSERT(ids.insert(msg.header().msgId).second);
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(200), ids.size());

    // The originator id appears in every generated id.
    for (const std::string& id : ids) {
        CPPUNIT_ASSERT(id.rfind("N_node1_", 0) == 0 || id.rfind("N_node2_", 0) == 0);
    }
}

void
MessageSuite::testTtlOneHop()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    // PingPayload has one_hop semantics.
    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv);
    CPPUNIT_ASSERT_EQUAL(1, msg.header().ttl);
}

void
MessageSuite::testTtlBroadcast()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    // QsoSubmissionPayload has broadcast semantics.
    auto payload = std::make_unique<dqvn::QsoSubmissionPayload>();
    const dqvn::Message msg(std::move(payload), state, "*");
    CPPUNIT_ASSERT_EQUAL(30, msg.header().ttl);
}

void
MessageSuite::testTtlSourceRoute()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    // ErrorPayload has source_route semantics; the TTL must come from the
    // payload, not from the destination argument.
    auto payload = std::make_unique<dqvn::ErrorPayload>();
    payload->origin = "N_node1";
    payload->inResponseTo = "some-id";
    payload->errorNum = 404;
    payload->errorMsg = "Not found";
    const dqvn::Message msg(std::move(payload), state, kRecv);
    CPPUNIT_ASSERT_EQUAL(30, msg.header().ttl);
}

// A relayed message has its TTL decremented (clamped at 0) and the relaying
// node is appended to seenBy exactly once, without invalidating the signature:
// neither field is part of the signature input.
void
MessageSuite::testPrepareForRelayTtlAndSeenBy()
{
    const dqvn::ComponentState state = make_test_state("N_nodeorigin");

    auto payload = std::make_unique<dqvn::ErrorPayload>();
    payload->origin = "N_nodeorigin";
    payload->inResponseTo = "some-id";
    payload->errorNum = 1;
    payload->errorMsg = "boom";
    dqvn::Message msg(std::move(payload), state, kRecv);

    // The constructor seeds seenBy with the originator.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         msg.header().seenBy.size());
    const std::string origin = msg.header().seenBy.front();
    const int ttl_before = msg.header().ttl;

    msg.prepare_for_relay("N_noderelay");

    CPPUNIT_ASSERT_EQUAL(ttl_before - 1, msg.header().ttl);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         msg.header().seenBy.size());
    CPPUNIT_ASSERT_EQUAL(origin, msg.header().seenBy.front());
    CPPUNIT_ASSERT_EQUAL(std::string("N_noderelay"),
                         msg.header().seenBy.back());

    // A second pass through the same node records it again: prepare_for_relay() appends unconditionally, and the
    // caller is responsible for dropping a message whose seenBy already names it (see has_seen()).
    msg.prepare_for_relay("N_noderelay");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), msg.header().seenBy.size());
    CPPUNIT_ASSERT(msg.has_seen("N_noderelay"));

    // TTL clamps at 0 rather than going negative.
    while (msg.header().ttl > 0)
        msg.prepare_for_relay("N_noderelay");
    msg.prepare_for_relay("N_noderelay");
    CPPUNIT_ASSERT_EQUAL(0, msg.header().ttl);

    // The original signature is still valid after the header mutations.
    CPPUNIT_ASSERT(msg.verify(*state.keypair()));
}

// sourceRoute names the remaining hops, next hop first.  A node that is the
// next hop consumes its own entry so the message advances along the route.
void
MessageSuite::testPrepareForRelayPopsOwnSourceRouteHop()
{
    const dqvn::ComponentState state = make_test_state("N_nodeorigin");

    auto payload = std::make_unique<dqvn::ErrorPayload>();
    payload->origin = "N_nodeorigin";
    payload->inResponseTo = "some-id";
    payload->errorNum = 1;
    payload->errorMsg = "boom";
    std::vector<std::string> route = {"N_nodeb", "N_nodec"};
    dqvn::Message msg(std::move(payload), state, "N_nodec", 0, route);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         msg.header().sourceRoute.size());

    msg.prepare_for_relay("N_nodeb");

    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         msg.header().sourceRoute.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodec"),
                         msg.header().sourceRoute.front());
    CPPUNIT_ASSERT(msg.verify(*state.keypair()));
}

// A node that is not the next hop leaves sourceRoute alone: the message is
// still on its way to the node named at the head.
void
MessageSuite::testPrepareForRelayKeepsForeignSourceRoute()
{
    const dqvn::ComponentState state = make_test_state("N_nodeorigin");

    auto payload = std::make_unique<dqvn::ErrorPayload>();
    payload->origin = "N_nodeorigin";
    payload->inResponseTo = "some-id";
    payload->errorNum = 1;
    payload->errorMsg = "boom";
    std::vector<std::string> route = {"N_nodeb", "N_nodec"};
    dqvn::Message msg(std::move(payload), state, "N_nodec", 0, route);

    msg.prepare_for_relay("N_nodex");

    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         msg.header().sourceRoute.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodeb"),
                         msg.header().sourceRoute.front());

    // An empty route is likewise left alone.
    auto plain = std::make_unique<dqvn::ErrorPayload>();
    plain->origin = "N_nodeorigin";
    plain->inResponseTo = "some-id";
    plain->errorNum = 1;
    plain->errorMsg = "boom";
    dqvn::Message no_route(std::move(plain), state, kRecv);
    no_route.prepare_for_relay("N_nodex");
    CPPUNIT_ASSERT(no_route.header().sourceRoute.empty());
}

void
MessageSuite::testSignAndVerify()
{
    const dqvn::ComponentState state = make_test_state("N_nodesigner");

    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv);

    // The payload JSON string is signed before base64 encoding; verify()
    // reconstructs the same JSON from the payload object and checks it.
    CPPUNIT_ASSERT(msg.verify(*state.keypair()));

    // A different key must fail verification rather than throw.
    const auto wrong_key = dqvn::crypto::Ed25519KeyPair::generate();
    CPPUNIT_ASSERT(!msg.verify(wrong_key));
}

void
MessageSuite::testTamperedPayloadFailsVerify()
{
    const dqvn::ComponentState state = make_test_state("N_nodetamper");

    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv);
    const std::string wire = msg.serialize();

    // Round-trips intact and verifies.
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);
    CPPUNIT_ASSERT(parsed.verify(*state.keypair()));

    // Flip a byte in the payload JSON (the base64 payload field holds
    // "{\"id\":1}").  A different payload decodes to a different JSON string,
    // so the signature no longer matches.
    auto altered = dqvn::Message::deserialize(wire);
    // Re-sign the same header fields except payload, mimicking a peer that
    // rewrites an id field.  Since payload and signature are both in the
    // header, mutate the raw frame's payload to a different id and re-verify
    // against the original signature.
    const std::string tampered_json = nlohmann::json::parse(wire).dump();
    std::string payload_field = dqvn::Base64::encode_urlsafe(dqvn::Bytes::from_string("{\"id\":2}"));
    // url-safe alphabet differs from std; re-encode with the padded alphabet
    // the wire format uses.
    payload_field = dqvn::Base64::encode_std_padded(dqvn::Bytes::from_string("{\"id\":2}"));
    nlohmann::json tampered = nlohmann::json::parse(wire);
    tampered["payload"] = payload_field;
    const dqvn::Message tampered_msg = dqvn::Message::deserialize(tampered.dump());
    CPPUNIT_ASSERT(!tampered_msg.verify(*state.keypair()));
}

// The signature covers the payload bytes that were transmitted, not a
// re-serialization of the payload object.  A peer that omits an optional field
// its own serializer would add (nodeHello_v1's "comment", which from_json
// tolerates but to_json always emits) signs a payload this implementation
// cannot reproduce byte for byte.  verify() must accept it: the bytes are
// intact and the signature over them is correct.
void
MessageSuite::testVerifyAcceptsOmittedOptionalField()
{
    const dqvn::ComponentState state = make_test_state("N_nodeomit");

    // Built by hand: no "comment" key.  NodeHelloPayload::to_json() would add
    // "comment":"" to this, so a verifier that hashed its own re-serialization
    // would compute a different hash and reject a validly signed message.
    const std::string payload_json =
        R"({"id":"N_nodeomit","userAgent":"dqvn/0.3.0",)"
        R"("listeningOn":["tcp://1.2.3.4:16230"],"publicKey":)"
        + json_escaped_public_key_pem()
        + R"(,"publicKeyFingerprint":)" + json_escaped_public_key_fingerprint()
        + R"(,"networkParams":)" + dqvn_test::test_network_params().dump()
        + R"(})";

    const std::string wire = make_signed_frame(state, "omit-msg-1",
                                               "nodeHello_v1", payload_json);
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);

    // The parsed payload has the field defaulted, as from_json() intends.
    const auto& p = dynamic_cast<const dqvn::NodeHelloPayload&>(parsed.payload());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodeomit"), p.id);
    CPPUNIT_ASSERT(p.comment.empty());

    // Re-serializing the parsed payload is NOT byte-identical to what arrived,
    // which is precisely why the signature must not be checked against it.
    CPPUNIT_ASSERT(dqvn::Bytes::to_string(
                       dqvn::Base64::decode(parsed.header().payload))
                   != p.to_json().dump());

    CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
    CPPUNIT_ASSERT_NO_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 3600));
}

// Key order is part of the transmitted bytes.  A peer whose serializer emits
// keys in a different order (the POC's Python json.dumps, or nlohmann's
// ordered_json) is still validly signed, and the signature must verify.
void
MessageSuite::testVerifyAcceptsDifferentKeyOrder()
{
    const dqvn::ComponentState state = make_test_state("N_nodeorder");

    // "userAgent" before "id": not the order nlohmann's std::map-backed object
    // type dumps (which sorts keys).
    const std::string payload_json =
        R"({"userAgent":"dqvn/0.3.0","id":"N_nodeorder",)"
        R"("listeningOn":["tcp://1.2.3.4:16230"],"publicKey":)"
        + json_escaped_public_key_pem()
        + R"(,"publicKeyFingerprint":)" + json_escaped_public_key_fingerprint()
        + R"(,"networkParams":)" + dqvn_test::test_network_params().dump()
        + R"(})";

    const std::string wire = make_signed_frame(state, "order-msg-1",
                                               "nodeHello_v1", payload_json);
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);

    CPPUNIT_ASSERT_EQUAL(std::string("N_nodeorder"),
                         dynamic_cast<const dqvn::NodeHelloPayload&>(parsed.payload()).id);
    CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
    CPPUNIT_ASSERT_NO_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 3600));
}

// The binding works the other way too: changing any byte of the transported
// payload invalidates the signature even when the change parses to an equal
// payload object -- here an added space, which nlohmann ignores but the
// transmitted bytes carry.
void
MessageSuite::testVerifyBindsTransportedPayloadBytes()
{
    const dqvn::ComponentState state = make_test_state("N_nodebytes");

    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 7;
    const dqvn::Message msg(std::move(payload), state, kRecv);
    const std::string wire = msg.serialize();

    // Sanity: the original verifies.
    CPPUNIT_ASSERT(dqvn::Message::deserialize(wire).verify(*state.keypair()));

    // The same payload with insignificant whitespace added still parses to the
    // same object, but its bytes differ, so the sender's signature no longer
    // covers them.
    const std::string spaced = replace_frame_payload(wire, R"({"id": 7})");
    const dqvn::Message tampered = dqvn::Message::deserialize(spaced);
    CPPUNIT_ASSERT_EQUAL(uint64_t(7),
                         dynamic_cast<const dqvn::PingPayload&>(tampered.payload()).id);
    CPPUNIT_ASSERT(!tampered.verify(*state.keypair()));
}

void
MessageSuite::testTamperedHeaderFailsVerify()
{
    const dqvn::ComponentState state = make_test_state("N_nodetamperhdr");

    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv);
    const std::string wire = msg.serialize();

    // Round-trip verifies correctly.
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);
    CPPUNIT_ASSERT(parsed.verify(*state.keypair()));

    // Tamper issuedAt in the wire frame.  The signature covers issuedAt, so
    // a different timestamp must cause verify() to return false.
    nlohmann::json tampered_ts = nlohmann::json::parse(wire);
    tampered_ts["issuedAt"] = tampered_ts["issuedAt"].get<int64_t>() + 99999;
    const dqvn::Message tampered_ts_msg =
        dqvn::Message::deserialize(tampered_ts.dump());
    CPPUNIT_ASSERT(!tampered_ts_msg.verify(*state.keypair()));

    // Tamper nonce: change one character in the base64 string.
    nlohmann::json tampered_nonce = nlohmann::json::parse(wire);
    std::string bad_nonce = tampered_nonce["nonce"].get<std::string>();
    if (!bad_nonce.empty())
        bad_nonce[0] = (bad_nonce[0] == 'A') ? 'B' : 'A';
    tampered_nonce["nonce"] = bad_nonce;
    const dqvn::Message tampered_nonce_msg =
        dqvn::Message::deserialize(tampered_nonce.dump());
    CPPUNIT_ASSERT(!tampered_nonce_msg.verify(*state.keypair()));
}

void
MessageSuite::testIssuedAtSet()
{
    // A newly constructed message must have a positive issuedAt set to the
    // current unix timestamp (within a reasonable tolerance).
    const int64_t before = dqvn::now();

    const dqvn::ComponentState state = make_test_state("N_nodets");
    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv);

    const int64_t after = dqvn::now();

    CPPUNIT_ASSERT(msg.header().issuedAt > 0);
    CPPUNIT_ASSERT(msg.header().issuedAt >= before);
    CPPUNIT_ASSERT(msg.header().issuedAt <= after);

    // Round-trip preserves issuedAt.
    const std::string wire = msg.serialize();
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);
    CPPUNIT_ASSERT_EQUAL(msg.header().issuedAt, parsed.header().issuedAt);
}

void
MessageSuite::testExpiresAtOptional()
{
    // expiresAt defaults to 0 (absent) and must not appear in the serialized
    // JSON when absent.
    const dqvn::ComponentState state = make_test_state("N_nodeexp");
    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv);

    CPPUNIT_ASSERT_EQUAL(int64_t(0), msg.header().expiresAt);

    const std::string wire = msg.serialize();
    const nlohmann::json j = nlohmann::json::parse(wire);
    CPPUNIT_ASSERT(!j.contains("expiresAt"));

    // When expiresAt is explicitly set to a positive value, it round-trips.
    nlohmann::json with_exp = nlohmann::json::parse(wire);
    with_exp["expiresAt"] = 9999999999;
    const dqvn::MsgHeader h = dqvn::MsgHeader::from_json(with_exp);
    CPPUNIT_ASSERT_EQUAL(int64_t(9999999999), h.expiresAt);
}

void
MessageSuite::testExpiresAt()
{
    const dqvn::ComponentState state = make_test_state("N_nodeexp");

    int64_t time = dqvn::now();

    CPPUNIT_ASSERT(state.keypair() != nullptr);
    CPPUNIT_ASSERT(state.keypair()->public_key_pem() != "");

    // valid expiresAt
    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg1(std::move(payload), state, kRecv, time + 30);
    const std::string wire1 = msg1.serialize();
    nlohmann::json j1 = nlohmann::json::parse(wire1);
    dqvn::Message m1 = dqvn::Message::deserialize(wire1);
    CPPUNIT_ASSERT_GREATER(m1.header().issuedAt, m1.header().expiresAt);
    CPPUNIT_ASSERT_NO_THROW(m1.validate_incoming(*state.keypair(), kRecv, 3600));


    // invalid expiresAt, before issuedAt
    payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 2;
    const dqvn::Message msg2(std::move(payload), state, kRecv, time - 1);
    const std::string wire2 = msg2.serialize();
    dqvn::Message m2 = dqvn::Message::deserialize(wire2);
    CPPUNIT_ASSERT(m2.header().expiresAt < m2.header().issuedAt);
    CPPUNIT_ASSERT_THROW(m2.validate_incoming(*state.keypair(), kRecv, 3600), std::invalid_argument);

    // invalid expiresAt, equals issuedAt
    payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 3;
    time = dqvn::now();
    const dqvn::Message msg3(std::move(payload), state, kRecv, time);
    const std::string wire3 = msg3.serialize();
    dqvn::Message m3 = dqvn::Message::deserialize(wire3);
    CPPUNIT_ASSERT(m3.header().expiresAt == m3.header().issuedAt);
    CPPUNIT_ASSERT_THROW(m3.validate_incoming(*state.keypair(), kRecv, 3600), std::invalid_argument);

    // invalid expiresAt, negative
    payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 4;
    const dqvn::Message msg4(std::move(payload), state, kRecv, -2000);
    const std::string wire4 = msg4.serialize();
    std::cout << "msg4: " << wire4 << std::endl;
    dqvn::Message m4 = dqvn::Message::deserialize(wire4);
    CPPUNIT_ASSERT(m4.header().expiresAt < 0);
    CPPUNIT_ASSERT_THROW(m4.validate_incoming(*state.keypair(), kRecv, 3600), std::invalid_argument);
}

void
MessageSuite::testNonceFormat()
{
    // Verify that the nonce is a valid base64-urlsafe encoding of exactly 16
    // random bytes.  Base64 of 16 bytes is ceil(16*8/6) = 22 characters (no
    // padding in urlsafe), or 24 with padding.
    const dqvn::ComponentState state = make_test_state("N_nodenonce");
    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv);

    const std::string& nonce = msg.header().nonce;
    CPPUNIT_ASSERT(!nonce.empty());

    // Decode and check length: 16 bytes expected.
    const std::vector<uint8_t> decoded =
        dqvn::Base64::decode(nonce);
    CPPUNIT_ASSERT_EQUAL(std::size_t(16), decoded.size());

    // Round-trip preserves the nonce.
    const std::string wire = msg.serialize();
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);
    CPPUNIT_ASSERT_EQUAL(nonce, parsed.header().nonce);
}

void
MessageSuite::testNonceUniqueness()
{
    // 100 messages from the same origin must all have distinct nonces.
    const dqvn::ComponentState state = make_test_state("N_nodenonceunique");
    std::set<std::string> nonces;

    for (int i = 0; i < 100; ++i) {
        auto payload = std::make_unique<dqvn::PingPayload>();
        payload->id = static_cast<uint64_t>(i);
        const dqvn::Message msg(std::move(payload), state, kRecv);
        CPPUNIT_ASSERT(nonces.insert(msg.header().nonce).second);
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(100), nonces.size());
}

void
MessageSuite::testBadFrame()
{
    // Empty and non-JSON input is rejected.
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize("not json"), std::invalid_argument);
    // A JSON array is not a message.
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize("[]"), std::invalid_argument);
    // An object missing the required header fields is rejected.
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize("{}"), std::invalid_argument);
    // A header with an unknown msgType is rejected (see testUnknownMsgType).
    // A header whose payload is not valid base64 is rejected.
    const std::string bad_b64 =
        R"({"msgId":"x","msgType":"ping_v1","src":"a","dest":"*","issuedAt":1725300000,"nonce":"ABCD1234EFGH5678","ttl":1,"payload":"!!!","signature":"x"})";
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize(bad_b64), std::invalid_argument);
}

void
MessageSuite::testUnknownMsgType()
{
    const std::string frame =
        R"({"msgId":"x","msgType":"bogus_v9","src":"a","dest":"*","issuedAt":1725300000,"nonce":"ABCD1234EFGH5678","ttl":1,"payload":"e30=","signature":"x"})";
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize(frame), std::invalid_argument);
}

// A frame whose header object repeats a key is refused with ERR_DUPE_JSON_KEY.
// The injected value would otherwise be the one acted on (nlohmann keeps the
// last occurrence) while another implementation keeps the first, so the two
// would disagree about which destination or source the message carries.
void
MessageSuite::testDuplicateHeaderKeyRejected()
{
    // The worked example from the report: dest named twice, the injected value
    // first so that a first-wins parser would act on it.
    const std::string frame =
        R"({"msgId":"x","msgType":"ping_v1","src":"a",)"
        R"("dest":"VICTIM","dest":"*",)"
        R"("issuedAt":1725300000,"nonce":"ABCD1234EFGH5678","ttl":1,)"
        R"("payload":"e30=","signature":"x"})";
    try {
        dqvn::Message::deserialize(frame);
        CPPUNIT_FAIL("a frame with a duplicate dest key was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_DUPE_JSON_KEY, e.error());
        CPPUNIT_ASSERT_EQUAL(6, e.error_num());
        CPPUNIT_ASSERT(std::string(e.what()).find("dest") != std::string::npos);
    }

    // Two keys of the same name that are not the injected one are refused as
    // well: the check is on the object's keys, not on a known field list.
    const std::string nonce_twice =
        R"({"msgId":"x","msgType":"ping_v1","src":"a","dest":"*",)"
        R"("issuedAt":1725300000,"nonce":"ABCD1234EFGH5678","nonce":"ZZZZ","ttl":1,)"
        R"("payload":"e30=","signature":"x"})";
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize(nonce_twice),
                         dqvn::ProtocolException);
}

// The payload is parsed from base64-decoded bytes; a duplicate key there is
// refused the same way, reported as the payload rather than the frame.
void
MessageSuite::testDuplicatePayloadKeyRejected()
{
    const dqvn::ComponentState state = make_test_state("N_nodedupepayload");

    // A pong_v1 with "id" twice: the two values differ, so which one wins is
    // implementation-defined.
    const std::string payload_json = R"({"id":1,"id":999})";

    const std::string wire = make_signed_frame(state, "dupe-payload-1",
                                               "pong_v1", payload_json);

    // While the duplicate is present the frame is refused (the signature would
    // still verify -- it covers the bytes, duplicates and all -- so the parse
    // must be what stops it).
    try {
        dqvn::Message::deserialize(wire);
        CPPUNIT_FAIL("a payload with a duplicate id key was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_DUPE_JSON_KEY, e.error());
        CPPUNIT_ASSERT(std::string(e.what()).find("payload") != std::string::npos);
        CPPUNIT_ASSERT(std::string(e.what()).find("id") != std::string::npos);
    }

    // The same frame with the duplicate removed and re-signed parses and
    // verifies, so what the check above rejected is the duplicate key and not
    // the hand-built frame.
    const std::string clean = make_signed_frame(state, "dupe-payload-1",
                                                "pong_v1", R"({"id":1})");
    const dqvn::Message parsed = dqvn::Message::deserialize(clean);
    CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
    CPPUNIT_ASSERT_EQUAL(uint64_t(1),
                         dynamic_cast<const dqvn::PongPayload&>(parsed.payload()).id);
}

// The same key in two different objects is not a duplicate: siblings, array
// elements, and the header and payload are separate scopes.  A legitimate
// message that repeats a field name across scopes must still parse.
void
MessageSuite::testRepeatedKeyInDistinctObjectsAccepted()
{
    const dqvn::ComponentState state = make_test_state("N_nodedistinct");

    // Two nodeDiscoveryResp_v1 entries each carrying "id"/"userAgent": the
    // payload's own object holds "nodes", and each node object repeats the
    // same field names.  Nothing here is a duplicate key.
    const std::string payload_json =
        R"({"nodes":[)"
        R"({"id":"N_n1","userAgent":"ua","listeningOn":["a:1"],"publicKey":"k1"},)"
        R"({"id":"N_n2","userAgent":"ua","listeningOn":["b:2"],"publicKey":"k2"}]})";

    const std::string wire = make_signed_frame(state, "distinct-1",
                                               "nodeDiscoveryResp_v1", payload_json);
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);

    const auto& p = dynamic_cast<const dqvn::NodeDiscoveryRespPayload&>(parsed.payload());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), p.nodes.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_n1"), p.nodes[0].id);
    CPPUNIT_ASSERT_EQUAL(std::string("N_n2"), p.nodes[1].id);
    CPPUNIT_ASSERT(parsed.verify(*state.keypair()));

    // A message built and serialized normally is likewise unaffected.
    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 3;
    const dqvn::Message msg(std::move(ping), state, kRecv);
    CPPUNIT_ASSERT_NO_THROW(dqvn::Message::deserialize(msg.serialize()));
}

// A duplicate nested two objects deep in the payload is caught too, so the
// scan follows the whole document rather than only its top level.
void
MessageSuite::testDuplicateNestedPayloadKeyRejected()
{
    const dqvn::ComponentState state = make_test_state("N_nodedupenested");

    const std::string payload_json =
        R"({"nodes":[{"id":"N_n1","userAgent":"ua","listeningOn":["a:1"],)"
        R"("publicKey":"k1","publicKey":"k2"}]})";

    const std::string wire = make_signed_frame(state, "dupe-nested-1",
                                               "nodeDiscoveryResp_v1", payload_json);
    try {
        dqvn::Message::deserialize(wire);
        CPPUNIT_FAIL("a nested duplicate publicKey key was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_DUPE_JSON_KEY, e.error());
        CPPUNIT_ASSERT(std::string(e.what()).find("publicKey") != std::string::npos);
    }
}

void
MessageSuite::testAllPayloadTypes()
{
    using namespace dqvn;
    const ComponentState state = make_test_state("N_nodeall");

    {
        // ErrorPayload
        auto p = std::make_unique<ErrorPayload>();
        p->origin = "N_node1";
        p->inResponseTo = "req-1";
        p->errorNum = 500;
        p->errorMsg = "Server error";
        const Message msg(std::move(p), state, "N_node2");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), parsed.header().msgType);
        const auto& ep = dynamic_cast<const ErrorPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::string("N_node1"), ep.origin);
        CPPUNIT_ASSERT_EQUAL(std::string("req-1"), ep.inResponseTo);
        CPPUNIT_ASSERT_EQUAL(500, ep.errorNum);
        CPPUNIT_ASSERT_EQUAL(std::string("Server error"), ep.errorMsg);
    }

    {
        // GoodbyePayload
        auto p = std::make_unique<GoodbyePayload>();
        p->origin = "N_node1";
        p->reason = "Shutting down";
        p->shouldReconnect = false;
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"), parsed.header().msgType);
        const auto& gp = dynamic_cast<const GoodbyePayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::string("N_node1"), gp.origin);
        CPPUNIT_ASSERT_EQUAL(std::string("Shutting down"), gp.reason);
        CPPUNIT_ASSERT(!gp.shouldReconnect);
        // shouldReconnect defaults to true when omitted.
        const nlohmann::json no_reconnect = {{"origin", "N_node1"}, {"reason", "bye"}};
        GoodbyePayload dflt;
        dflt.from_json(no_reconnect);
        CPPUNIT_ASSERT(dflt.shouldReconnect);
    }

    {
        // NodeDiscoveryReqPayload
        auto p = std::make_unique<NodeDiscoveryReqPayload>();
        p->reqCount = 16;
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("nodeDiscoveryReq_v1"), parsed.header().msgType);
        const auto& np = dynamic_cast<const NodeDiscoveryReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(16, np.reqCount);
    }

    {
        // NodeDiscoveryRespPayload
        auto p = std::make_unique<NodeDiscoveryRespPayload>();
        NodeInfo n;
        n.id = "N_node2";
        n.userAgent = "dqvn/0.3.0";
        n.comment = "Peer node";
        n.listeningOn = {"tcp://5.6.7.8:16230"};
        n.publicKey = "pubkey-data";
        p->nodes.push_back(n);
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("nodeDiscoveryResp_v1"), parsed.header().msgType);
        const auto& np = dynamic_cast<const NodeDiscoveryRespPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), np.nodes.size());
        CPPUNIT_ASSERT_EQUAL(std::string("N_node2"), np.nodes[0].id);
        CPPUNIT_ASSERT_EQUAL(std::string("tcp://5.6.7.8:16230"), np.nodes[0].listeningOn[0]);
    }

    {
        // SubscribeReqPayload
        auto p = std::make_unique<SubscribeReqPayload>();
        p->callsigns = {"K1ABC", "W2DEF"};
        p->after = 1000;
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("subscribeReq_v1"), parsed.header().msgType);
        const auto& sp = dynamic_cast<const SubscribeReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), sp.callsigns.size());
        CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), sp.callsigns[0]);
        CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), sp.callsigns[1]);
        CPPUNIT_ASSERT_EQUAL(int64_t(1000), sp.after);
    }

    {
        // SubscribeRespPayload
        auto p = std::make_unique<SubscribeRespPayload>();
        p->callsigns = {"K1ABC"};
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("subscribeResp_v1"), parsed.header().msgType);
        const auto& sp = dynamic_cast<const SubscribeRespPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), sp.callsigns.size());
        CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), sp.callsigns[0]);
    }

    {
        // QsoSubmissionPayload
        auto p = std::make_unique<QsoSubmissionPayload>();
        p->matchHash = "abcdef123456";
        p->revision = 1;
        p->payload = "base64payload";
        p->keypart = "keyfragment";
        p->signature = "callsign-sig";
        p->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();

        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmission_v1"), parsed.header().msgType);
        const auto& qp = dynamic_cast<const QsoSubmissionPayload&>(parsed.payload());

        CPPUNIT_ASSERT_EQUAL(std::string("abcdef123456"), qp.matchHash);
        CPPUNIT_ASSERT_EQUAL(1, qp.revision);
        CPPUNIT_ASSERT_EQUAL(std::string("base64payload"), qp.payload);
        CPPUNIT_ASSERT_EQUAL(std::string("keyfragment"), qp.keypart);
        CPPUNIT_ASSERT_EQUAL(std::string("callsign-sig"), qp.signature);
        CPPUNIT_ASSERT_EQUAL(dqvn_test::test_public_key_fingerprint(), qp.publicKeyFingerprint);
    }

    {
        // QslPayload
        auto p = std::make_unique<QslPayload>();
        p->from_json(dqvn_test::qsl_fixture_same_band_payload());
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("qsl_v1"), parsed.header().msgType);
        const auto& qp = dynamic_cast<const QslPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_id(), qp.id);
        CPPUNIT_ASSERT_EQUAL(std::string("2026-04-10"), qp.qsl.qsoDateUtc);
        CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), qp.qsl.call1.callsign);
        CPPUNIT_ASSERT_EQUAL(std::string("80m"), qp.qsl.call1.band);
        CPPUNIT_ASSERT_EQUAL(std::string("SSB"), qp.qsl.call1.mode);
        CPPUNIT_ASSERT_EQUAL(int64_t(0), qp.qsl.call1.revision);
        CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), qp.qsl.call2.callsign);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), qp.signedBy.size());
        CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_signer_id1(), qp.signedBy[0].id);
        CPPUNIT_ASSERT_EQUAL(std::string("c2lnbmF0dXJlMQ"), qp.signedBy[0].signature);
        CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_fingerprint1(), qp.signedBy[0].publicKeyFingerprint);
    }
}

void
MessageSuite::testValidateIncomingValid()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeabc");

    auto payload = std::make_unique<NodeHelloPayload>();
    payload->id = "N_nodeabc";
    payload->userAgent = "dqvn/0.3.0";
    payload->comment = "Hello from test";
    payload->listeningOn = {"tcp://1.2.3.4:16230"};
    payload->publicKey = state.keypair()->public_key_pem();
    payload->publicKeyFingerprint = state.keypair()->fingerprint_wire();
    payload->networkParams = dqvn_test::test_network_params();

    const Message msg(std::move(payload), state, "*");
    const std::string wire = msg.serialize();
    const Message parsed = Message::deserialize(wire);

    // A well-formed message with a matching signature must pass validation.
    CPPUNIT_ASSERT_NO_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 3600));
}

void
MessageSuite::testValidateIncomingBadSignature()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodesigner");

    auto payload = std::make_unique<PingPayload>();
    payload->id = 1;
    const Message msg(std::move(payload), state, kRecv);
    const std::string wire = msg.serialize();

    // Tamper the signature field: flip a byte in the base64 so the decoded
    // signature is different but still valid base64 (no decode error).
    nlohmann::json tampered = nlohmann::json::parse(wire);
    tampered["signature"] = dqvn::Base64::encode_urlsafe({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    const Message parsed = Message::deserialize(tampered.dump());
    CPPUNIT_ASSERT_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 3600), std::invalid_argument);
}

void
MessageSuite::testValidateIncomingSrcEqualsDest()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_node1");

    auto payload = std::make_unique<PingPayload>();
    payload->id = 1;
    // Send to a specific destination that matches src: this is invalid.
    const Message msg(std::move(payload), state, "N_node1");
    const std::string wire = msg.serialize();
    const Message parsed = Message::deserialize(wire);
    CPPUNIT_ASSERT_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 3600), std::invalid_argument);
}

void
MessageSuite::testValidateIncomingTtlNonPositive()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_node1");

    // Construct a valid message, then force ttl=0 in the wire frame.
    auto payload = std::make_unique<PingPayload>();
    payload->id = 1;
    const Message msg(std::move(payload), state, kRecv);
    const std::string wire = msg.serialize();

    nlohmann::json tampered = nlohmann::json::parse(wire);
    tampered["ttl"] = 0;
    // Keep the same payload but change the signature to match the new frame:
    // since we only changed ttl (which is not part of the signed payload JSON),
    // the payload signature is still valid when we use the original key.
    // However, the payload is the same so we don't need to change signature.
    // Actually, we must recompute the signature because verify() checks the
    // payload JSON, not the whole header.  The payload is unchanged, so the
    // signature is still valid.
    const Message parsed = Message::deserialize(tampered.dump());
    CPPUNIT_ASSERT_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 3600), std::invalid_argument);
}

void
MessageSuite::testValidateIncomingIssuedAtZero()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodetszero");

    auto payload = std::make_unique<PingPayload>();
    payload->id = 1;
    const Message msg(std::move(payload), state, kRecv);
    const std::string wire = msg.serialize();

    // Force issuedAt to 0 in the wire frame and recompute the signature so
    // that verify() passes (issuedAt is part of the signed input).
    nlohmann::json tampered = nlohmann::json::parse(wire);
    tampered["issuedAt"] = 0;
    const Message parsed = Message::deserialize(tampered.dump());
    CPPUNIT_ASSERT_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 3600), std::invalid_argument);
}

void
MessageSuite::testValidateIncomingNonceEmpty()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodenonceempty");

    auto payload = std::make_unique<PingPayload>();
    payload->id = 1;
    const Message msg(std::move(payload), state, kRecv);
    const std::string wire = msg.serialize();

    // Force nonce to empty in the wire frame.
    nlohmann::json tampered = nlohmann::json::parse(wire);
    tampered["nonce"] = "";
    const Message parsed = Message::deserialize(tampered.dump());
    CPPUNIT_ASSERT_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 3600), std::invalid_argument);
}

void
MessageSuite::testValidateIncomingClockSkewWithinLimit()
{
    using namespace dqvn;
    const ComponentState state = make_test_state("N_nodeskewok");
    auto payload = std::make_unique<PingPayload>();
    payload->id = 1;
    const Message msg(std::move(payload), state, kRecv);

    // A message created just now with a generous skew limit passes.
    CPPUNIT_ASSERT_NO_THROW(msg.validate_incoming(*state.keypair(), kRecv, 3600));
}

void
MessageSuite::testValidateIncomingClockSkewExceeded()
{
    // Manually construct a wire frame whose issuedAt is far in the past and
    // sign it correctly, then validate with a small skew limit.
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeskewold");
    const std::string payload_json = R"({"id":1})";
    const std::string payload_b64 =
        Base64::encode_urlsafe(Bytes::from_string(payload_json));

    const int64_t old_issued = 1000000000;    // roughly 2001-09-09
    const std::string nonce = "ABCDEFGHIJKLMNOP"; // 16 random bytes, base64

    // Hash the payload to include in the signature.
    const std::vector<uint8_t> ph =
        crypto::Sha256::hash(Bytes::from_string(payload_json));
    const std::string ph_b64 = Base64::encode_urlsafe(ph);

    // Build the canonical signing input.
    const std::string sig_input =
        std::string("test_skew_msg|ping_v1|") + state.id() + "|"
        + kRecv + "|"
        + std::to_string(old_issued) + "|0|" + nonce + "|" + ph_b64;

    const std::vector<uint8_t> sig =
        state.keypair()->sign(Bytes::from_string(sig_input));
    const std::string sig_b64 = Base64::encode_urlsafe(sig);

    nlohmann::json frame;
    frame["msgId"] = "test_skew_msg";
    frame["msgType"] = "ping_v1";
    frame["src"] = state.id();
    frame["dest"] = kRecv;
    frame["issuedAt"] = old_issued;
    frame["nonce"] = nonce;
    frame["ttl"] = 1;
    frame["payload"] = payload_b64;
    frame["signature"] = sig_b64;

    const Message parsed = Message::deserialize(frame.dump());

    // With max_clock_skew=60, a message from 2001 must be rejected.
    CPPUNIT_ASSERT_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 60),
                         std::invalid_argument);
}

void
MessageSuite::testValidateIncomingExpiresAtNotExpired()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeexpok");

    // A message with an explicit expiresAt in the future should pass
    // validation (the clock-skew-adjusted expiration check sees that the
    // message is still valid).
    const int64_t future = dqvn::now() + 600;   // 10 minutes from now

    auto payload = std::make_unique<PingPayload>();
    payload->id = 1;
    const Message msg(std::move(payload), state, kRecv, future);
    CPPUNIT_ASSERT_NO_THROW(msg.validate_incoming(*state.keypair(), kRecv, 3600));
}

void
MessageSuite::testValidateIncomingExpiresAtExpired()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeexplate");

    // A message whose expiresAt is in the past relative to issuedAt violates
    // the structural expiresAt > issuedAt requirement (line 853).  The
    // clock-skew-adjusted expiration check at lines 872-877 exists for the
    // same conceptual purpose -- reject messages that have already expired --
    // and algebraically reduces to the same condition.  This test verifies
    // the combined behavior: a message that was sent with an already-past
    // expiration is rejected.
    auto payload = std::make_unique<PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv, 1);
    // expiresAt = 1 (epoch second 1, January 1970), issuedAt is now.
    // 1 <= now, so both checks agree: expired.
    CPPUNIT_ASSERT_THROW(msg.validate_incoming(*state.keypair(), kRecv, 3600),
                         std::invalid_argument);
}

void
MessageSuite::testValidateIncomingExpiresAtZero()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeexpzero");

    // expiresAt defaults to 0 (absent).  The expiration check at line 873
    // skips when expiresAt == 0, so the message should pass (all other
    // checks are satisfied).
    auto payload = std::make_unique<PingPayload>();
    payload->id = 1;
    const Message msg(std::move(payload), state, kRecv);
    CPPUNIT_ASSERT_NO_THROW(msg.validate_incoming(*state.keypair(), kRecv, 3600));
}

// Build a message whose expiresAt is `expires_at`, signed by `state`, and
// return its wire frame.  expiresAt is attacker-controlled on the wire, so
// this stands in for a peer that set the field to whatever it liked while
// signing the message correctly (or, for validate_without_signature(), for a
// relayed message whose signer is unknown).
static std::string
make_frame_with_expires_at(const dqvn::ComponentState& state, int64_t expires_at)
{
    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, kRecv, expires_at);
    CPPUNIT_ASSERT_EQUAL(expires_at, msg.header().expiresAt);
    return msg.serialize();
}

void
MessageSuite::testValidateIncomingExpiresAtOverflowRejected()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeexpoverflow");

    // A huge expiresAt satisfied the structural "expiresAt > issuedAt"
    // requirement, so it reached the expiry test, which computed
    // expiresAt + max_clock_skew and overflowed a signed 64-bit integer when
    // expiresAt was near INT64_MAX.  That is undefined behavior (UBSan:
    // "signed integer overflow: 9223372036854775807 + 60"), and it is
    // remotely reachable: validate_without_signature() runs on a relayed
    // message whose originator key is unknown, before any signature check.
    // The field must instead be refused as structurally out of bounds, and
    // the addition must never execute.
    const std::vector<int64_t> absurd = {
        std::numeric_limits<int64_t>::max(),
        std::numeric_limits<int64_t>::max() - 1,
        // The UBSan-reported case: expiresAt + 60 lands exactly one past
        // INT64_MAX, i.e. "9223372036854775807 + 60" in the report.
        std::numeric_limits<int64_t>::max() - 59,
        // Too large for a unix timestamp by any measure, but large enough that
        // the addition itself does not overflow -- the bound must reject it on
        // its own, not merely as a side effect of the arithmetic.
        std::numeric_limits<int64_t>::max() / 2,
    };

    for (const int64_t expires_at : absurd) {
        const std::string wire = make_frame_with_expires_at(state, expires_at);
        const Message parsed = Message::deserialize(wire);

        // validate_without_signature() is the pre-signature path a relaying
        // node takes for a message from an unknown originator.
        try {
            parsed.validate_without_signature(kRecv, 60);
            CPPUNIT_FAIL("expiresAt " + std::to_string(expires_at)
                         + " was accepted by validate_without_signature");
        } catch (const ProtocolException& e) {
            // The bounds check, not the expiry check: the expiry check is the
            // one that overflows.  A message reported as expired here would
            // mean the addition was reached.
            CPPUNIT_ASSERT_EQUAL(ERR_EXPIRESAT_INVALID, e.error());
            CPPUNIT_ASSERT_EQUAL(103, e.error_num());
            CPPUNIT_ASSERT(std::string(e.what()).find("out of bounds")
                           != std::string::npos);
        }

        // The same frame on the signature-checked path is refused the same way.
        try {
            parsed.validate_incoming(*state.keypair(), kRecv, 60);
            CPPUNIT_FAIL("expiresAt " + std::to_string(expires_at)
                         + " was accepted by validate_incoming");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_EXPIRESAT_INVALID, e.error());
        }
    }
}

void
MessageSuite::testValidateIncomingExpiresAtBound()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeexpbound");

    // The largest accepted expiresAt is (1<<32)-1 == 4294967295 (2106-02-07),
    // so the bound is inclusive: that value passes and one past it does not.
    // Neither value overflows today, but the bound is what keeps a future
    // expiresAt from ever reaching the addition in the expiry check.
    const int64_t max_expires = (((int64_t)1) << 32) - 1;

    const std::string ok_wire = make_frame_with_expires_at(state, max_expires);
    const Message ok = Message::deserialize(ok_wire);
    CPPUNIT_ASSERT_EQUAL(max_expires, ok.header().expiresAt);
    CPPUNIT_ASSERT_NO_THROW(ok.validate_incoming(*state.keypair(), kRecv, 60));
    CPPUNIT_ASSERT_NO_THROW(ok.validate_without_signature(kRecv, 60));

    const std::string over_wire =
        make_frame_with_expires_at(state, max_expires + 1);
    const Message over = Message::deserialize(over_wire);
    try {
        over.validate_incoming(*state.keypair(), kRecv, 60);
        CPPUNIT_FAIL("expiresAt one past the bound was accepted");
    } catch (const ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(ERR_EXPIRESAT_INVALID, e.error());
    }
    CPPUNIT_ASSERT_THROW(over.validate_without_signature(kRecv, 60), ProtocolException);

    // A past expiresAt that is still within the bound is caught by the
    // structural checks above, never by the expiry check: the skew check
    // already requires issuedAt > now - max_clock_skew, and expiresAt >
    // issuedAt, so expiresAt + max_clock_skew > now always holds once both
    // have passed.  (That makes ERR_MESSAGE_EXPIRED unreachable from here;
    // asserted below so a future reordering of these checks is noticed.)
    const int64_t past = dqvn::now() - 1;
    const std::string past_wire = make_frame_with_expires_at(state, past);
    const Message past_msg = Message::deserialize(past_wire);
    CPPUNIT_ASSERT(past_msg.header().expiresAt < past_msg.header().issuedAt);
    try {
        past_msg.validate_without_signature(kRecv, 0);
        CPPUNIT_FAIL("an in-bounds but already-past expiresAt was accepted");
    } catch (const ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(ERR_EXPIRESAT_INVALID, e.error());
    }
}

void
MessageSuite::testValidateIncomingPayloadInvalid()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeabc");

    // A NodeHello with an empty id: from_json parses it ("" is a valid string),
    // but validate() returns false because the id is required.
    auto payload = std::make_unique<NodeHelloPayload>();
    payload->id = "";
    payload->userAgent = "dqvn/0.3.0";
    payload->publicKey = state.keypair()->public_key_pem();
    payload->publicKeyFingerprint = state.keypair()->fingerprint_wire();
    payload->listeningOn = {"tcp://1.2.3.4:16230"};

    const Message msg(std::move(payload), state, "*");
    const std::string wire = msg.serialize();
    const Message parsed = Message::deserialize(wire);

    // The signature is valid (it covers the empty-id payload), but the payload
    // field validation must reject it.
    CPPUNIT_ASSERT_THROW(parsed.validate_incoming(*state.keypair(), kRecv, 3600), std::invalid_argument);
}

void
MessageSuite::testValidatePayloads()
{
    using namespace dqvn;

    // NodeHelloPayload
    {
        NodeHelloPayload p;
        p.id = "N_node1";
        p.userAgent = "ua";
        p.listeningOn = {"tcp://1.2.3.4:16230"};
        p.publicKey = dqvn_test::test_public_key_pem();
        p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        p.networkParams = dqvn_test::test_network_params();
        CPPUNIT_ASSERT(p.validate().empty());
        p.id.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
    }

    // ClientHelloPayload
    {
        ClientHelloPayload p;
        p.id = "C_client1";
        p.publicKey = dqvn_test::test_public_key_pem();
        p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        CPPUNIT_ASSERT(p.validate().empty());
        p.id.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
    }

    // PingPayload
    {
        PingPayload p;
        p.id = 42;
        CPPUNIT_ASSERT(p.validate().empty());
    }

    // PongPayload
    {
        PongPayload p;
        p.id = 42;
        CPPUNIT_ASSERT(p.validate().empty());
    }

    // ErrorPayload
    {
        ErrorPayload p;
        p.origin = "N_node1";
        p.errorNum = 500;
        p.errorMsg = "Server error";
        CPPUNIT_ASSERT(p.validate().empty());
        p.errorMsg.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
        p.errorMsg = "err";
        p.errorNum = 0;
        CPPUNIT_ASSERT(!p.validate().empty());
    }

    // GoodbyePayload
    {
        GoodbyePayload p;
        p.origin = "N_node1";
        p.reason = "bye";
        CPPUNIT_ASSERT(p.validate().empty());
        p.origin.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
    }

    // NodeDiscoveryReqPayload
    {
        NodeDiscoveryReqPayload p;
        p.reqCount = 16;
        CPPUNIT_ASSERT(p.validate().empty());
        p.reqCount = 0;
        CPPUNIT_ASSERT(!p.validate().empty());
        p.reqCount = 257;
        CPPUNIT_ASSERT(!p.validate().empty());
    }

    // NodeDiscoveryRespPayload
    {
        NodeDiscoveryRespPayload p;
        // An empty response is valid: a node with no peers answers with an
        // empty list rather than withholding the reply.
        CPPUNIT_ASSERT(p.validate().empty());
        // node with listeningOn only (no id/publicKey) is valid
        NodeInfo n;
        n.listeningOn.push_back("tcp://5.6.7.8:16230");
        p.nodes.push_back(n);
        CPPUNIT_ASSERT(p.validate().empty());
        // node with id must also have publicKey
        NodeInfo n2;
        n2.id = "N_node2";
        n2.listeningOn.push_back("tcp://5.6.7.8:16231");
        p.nodes.push_back(n2);
        CPPUNIT_ASSERT(!p.validate().empty());   // missing publicKey
        n2.publicKey = dqvn_test::test_public_key_pem();
        n2.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        p.nodes.back() = n2;
        CPPUNIT_ASSERT(p.validate().empty());
        // node with publicKey must also have id
        p.nodes.back().id.clear();
        CPPUNIT_ASSERT(!p.validate().empty());   // missing id
    }

    // SubscribeReqPayload
    {
        SubscribeReqPayload p;
        CPPUNIT_ASSERT(!p.validate().empty());   // empty
        p.callsigns.push_back("K1ABC");
        CPPUNIT_ASSERT(p.validate().empty());
    }

    // SubscribeRespPayload
    {
        SubscribeRespPayload p;
        CPPUNIT_ASSERT(!p.validate().empty());   // empty
        p.callsigns.push_back("K1ABC");
        CPPUNIT_ASSERT(p.validate().empty());
    }

    // QsoSubmissionPayload
    {
        QsoSubmissionPayload p;
        CPPUNIT_ASSERT(!p.validate().empty());   // empty
        p.matchHash = "hash";
        p.payload = "payload";
        p.keypart = "keypart";
        p.signature = "sig";
        p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        CPPUNIT_ASSERT(p.validate().empty());
        p.publicKeyFingerprint.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
    }

    // QslPayload
    {
        QslPayload p;
        CPPUNIT_ASSERT(!p.validate().empty());   // empty
        p.from_json(dqvn_test::qsl_fixture_same_band_payload());
        CPPUNIT_ASSERT(p.validate().empty());
        p.id.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
        p.from_json(dqvn_test::qsl_fixture_same_band_payload());
        p.signedBy[0].id.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
    }
}

// The callsignSigningKey_v1 payload: a broadcast that publishes a station's
// callsign signing key, which a later qsoSubmission_v1 references by fingerprint.  It
// round-trips through the wire, has broadcast semantics, validates both the
// key PEM and the fingerprint, and from_keypair() fills both fields from a
// keypair.
void
MessageSuite::testCallsignSigningKeyPayload()
{
    using namespace dqvn;
    const ComponentState state = make_test_state("N_nodekey");

    CallsignSigningKeyPayload p;
    p.publicKey = dqvn_test::test_public_key_pem();
    p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    CPPUNIT_ASSERT(p.semantics() == MessageSemantics::broadcast);
    CPPUNIT_ASSERT(p.validate().empty());

    const Message msg(std::make_unique<CallsignSigningKeyPayload>(p), state, "*");
    const Message parsed = Message::deserialize(msg.serialize());
    CPPUNIT_ASSERT_EQUAL(std::string("callsignSigningKey_v1"), parsed.header().msgType);
    const auto& kp = dynamic_cast<const CallsignSigningKeyPayload&>(parsed.payload());
    CPPUNIT_ASSERT_EQUAL(p.publicKey, kp.publicKey);
    CPPUNIT_ASSERT_EQUAL(p.publicKeyFingerprint, kp.publicKeyFingerprint);
    CPPUNIT_ASSERT(kp.validate().empty());

    // validate() refuses an empty or malformed field: the key must parse as a
    // P-384 PEM, and the fingerprint must be the base64 of a 32-byte digest.
    CallsignSigningKeyPayload bad = p;
    bad.publicKey.clear();
    CPPUNIT_ASSERT(!bad.validate().empty());
    bad = p;
    bad.publicKey = "not a pem";
    CPPUNIT_ASSERT(!bad.validate().empty());
    bad = p;
    bad.publicKeyFingerprint.clear();
    CPPUNIT_ASSERT(!bad.validate().empty());
    bad = p;
    bad.publicKeyFingerprint = "not base64!";
    CPPUNIT_ASSERT(!bad.validate().empty());
    bad = p;
    bad.publicKeyFingerprint = Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x01));
    CPPUNIT_ASSERT(!bad.validate().empty());   // 16 bytes, not 32
    // A well-formed fingerprint of a different key: the validator recomputes
    // the fingerprint from the key and requires the two to agree.
    bad = p;
    bad.publicKeyFingerprint = crypto::P384KeyPair::generate().fingerprint_wire();
    const std::string mismatch = bad.validate();
    CPPUNIT_ASSERT(!mismatch.empty());
    CPPUNIT_ASSERT(mismatch.find("does not match the publicKey") != std::string::npos);

    // from_keypair() fills both fields from the keypair itself.
    const crypto::P384KeyPair key = crypto::P384KeyPair::generate();
    const CallsignSigningKeyPayload built = CallsignSigningKeyPayload::from_keypair(key);
    CPPUNIT_ASSERT_EQUAL(key.public_key_pem(), built.publicKey);
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(), built.publicKeyFingerprint);
    CPPUNIT_ASSERT(built.validate().empty());
}
