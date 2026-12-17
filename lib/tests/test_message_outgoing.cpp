// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::Message::validate_outgoing(), the check every outbound
// DQVN message passes through before it reaches a socket.  Run via `make test`.
//
// The validator splits the rules by role.  A locally originated message
// (src == local_id) is checked against this component's key and against the
// local wall clock; a relayed message (src != local_id) is checked only
// structurally, and its signature is verified only when the originator's key
// is known.  The clock exemption is deliberate: a message accepted just inside
// the inbound skew window must not become fatal on the relay path simply
// because time passed between dispatch and forwarding.

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "ComponentState.h"
#include "Message.h"
#include "ProtocolErrors.h"

#include "crypto/Ed25519KeyPair.h"
#include "crypto/Sha256.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include "test_message_common.h"

using dqvn_test::make_test_state;

namespace
{

// Build a valid one-hop ping message from `state`, used as the base for
// header mutations.  The constructor supplies a fresh message id and nonce.
dqvn::Message
make_ping_message(const dqvn::ComponentState& state)
{
    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    return dqvn::Message(std::move(payload), state, "N_node2");
}

// A valid broadcast payload (ttl 30), so a relayed copy still has hops left
// after prepare_for_relay() decrements the ttl.
std::unique_ptr<dqvn::MsgPayload>
make_valid_qso_payload()
{
    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = "match-hash";
    qso->revision = 1;
    qso->payload = "encrypted-payload";
    qso->keypart = "key-fragment";
    qso->signature = "callsign-signature";
    qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    return qso;
}

dqvn::Message
make_broadcast_message(const dqvn::ComponentState& state)
{
    return dqvn::Message(make_valid_qso_payload(), state, "*");
}

// A source-routed error_v1 from `state` addressed to `dest` along `route`.
// The route is the caller's, so validation sees exactly the shape it built;
// the payload itself is valid.
dqvn::Message
make_source_routed_error(const dqvn::ComponentState& state,
                         const std::string& dest,
                         const std::vector<std::string>& route)
{
    auto err = std::make_unique<dqvn::ErrorPayload>();
    err->origin = state.id();
    err->errorNum = 100;
    err->errorMsg = "routed test message";
    return dqvn::Message(std::move(err), state, dest, 0, route);
}

// A valid node hello from `state`, addressed the way a listening node's
// greeting is: to the wildcard, because the peer has not identified itself
// yet.  Used by the peer-dest tests.
dqvn::Message
make_greeting_hello(const dqvn::ComponentState& state)
{
    auto hello = std::make_unique<dqvn::NodeHelloPayload>();
    hello->id = state.id();
    hello->userAgent = "dqvn-test/1.0";
    hello->listeningOn = {"tcp://1.2.3.4:16230"};
    hello->publicKey = state.keypair()->public_key_pem();
    hello->publicKeyFingerprint = state.keypair()->fingerprint_wire();
    hello->networkParams = dqvn_test::test_network_params();
    return dqvn::Message(std::move(hello), state, "*");
}

// Re-sign `msg` with `key` over its current header fields and payload bytes.
// Used to produce a correctly shaped signature made by the wrong key.
void
resign_with(dqvn::Message& msg, const dqvn::crypto::KeyPair& key)
{
    const dqvn::MsgHeader& h = msg.header();
    const std::vector<uint8_t> payload_bytes = dqvn::Base64::decode(h.payload);
    const std::string payload_hash_b64 = dqvn::Base64::encode_urlsafe(
        dqvn::crypto::Sha256::hash(payload_bytes));
    const std::string sig_input =
        h.msgId + "|" + h.msgType + "|" + h.src + "|" + h.dest + "|"
        + std::to_string(h.issuedAt) + "|" + std::to_string(h.expiresAt) + "|"
        + h.nonce + "|" + payload_hash_b64;
    msg.header_mutable().signature = dqvn::Base64::encode_urlsafe(
        key.sign(dqvn::Bytes::from_string(sig_input)));
}

// Assert that validate_outgoing() throws `expected` for `msg`.
void
expect_outgoing_error(dqvn::ProtocolError expected,
                      const dqvn::Message& msg,
                      const std::string& local_id,
                      const dqvn::crypto::KeyPair* signing_key,
                      const std::string& what,
                      int max_clock_skew = 0)
{
    try {
        msg.validate_outgoing(local_id, signing_key, max_clock_skew);
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(expected, e.error());
        return;
    }
    CPPUNIT_FAIL(what + ": validate_outgoing() accepted an invalid message");
}

using PayloadFactory = std::function<std::unique_ptr<dqvn::MsgPayload>(const std::string&)>;

struct ValidCase
{
    const char* name;
    const char* state_id;
    const char* dest;   // the receiver; "*" for a broadcast, which allows no other
    PayloadFactory make;
};

// Every payload type, built with the fields its validate() requires.  The
// ping and pong payloads have no required fields and are valid as defaulted.
const std::vector<ValidCase>&
valid_cases()
{
    static const std::vector<ValidCase> cases = {
        {"nodeHello", "N_node1", "*", [](const std::string& id) {
             auto p = std::make_unique<dqvn::NodeHelloPayload>();
             p->id = id;
             p->userAgent = "dqvn-test/1.0";
             p->listeningOn = {"tcp://1.2.3.4:16230"};
             p->publicKey = dqvn_test::test_public_key_pem();
             p->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
             p->networkParams = dqvn_test::test_network_params();
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"clientHello", "C_client1", "N_node2", [](const std::string& id) {
             auto p = std::make_unique<dqvn::ClientHelloPayload>();
             p->id = id;
             p->userAgent = "dqvn-test/1.0";
             p->publicKey = dqvn_test::test_public_key_pem();
             p->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"ping", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::PingPayload>();
             p->id = 7;
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"pong", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::PongPayload>();
             p->id = 7;
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"error", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::ErrorPayload>();
             p->origin = "N_node1";
             p->errorNum = 21;
             p->errorMsg = "ttl must be positive";
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"goodbye", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::GoodbyePayload>();
             p->origin = "N_node1";
             p->reason = "shutting down";
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"nodeDiscoveryReq", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
             p->reqCount = 32;
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"nodeDiscoveryResp-empty", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::NodeDiscoveryRespPayload>();
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"nodeDiscoveryResp-node", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::NodeDiscoveryRespPayload>();
             dqvn::NodeInfo n;
             n.id = "N_node2";
             n.listeningOn = {"tcp://5.6.7.8:16230"};
             n.publicKey = dqvn_test::test_public_key_pem();
             n.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
             p->nodes.push_back(n);
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"subscribeReq", "C_client1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::SubscribeReqPayload>();
             p->callsigns = {"K2CR"};
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"subscribeResp", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::SubscribeRespPayload>();
             p->callsigns = {"K2CR"};
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"qso", "C_client1", "*", [](const std::string&) {
             return make_valid_qso_payload();
         }},
        {"qsl", "C_client1", "*", [](const std::string&) {
             auto p = std::make_unique<dqvn::QslPayload>();
             p->qsl = nlohmann::json{{"qsoDateUtc", "2026-01-01"}};
             p->signedBy.push_back({"N_node1", "qsl-signature", dqvn_test::test_public_key_fingerprint()});
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
    };
    return cases;
}

// Each payload type that has a required field, built with that field absent so
// payload_->validate() rejects it.  Ping and pong have no required fields and
// are deliberately not listed.
const std::vector<ValidCase>&
invalid_payload_cases()
{
    static const std::vector<ValidCase> cases = {
        {"nodeHello-no-publicKey", "N_node1", "*", [](const std::string& id) {
             auto p = std::make_unique<dqvn::NodeHelloPayload>();
             p->id = id;
             p->listeningOn = {"tcp://1.2.3.4:16230"};
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"clientHello-no-publicKey", "C_client1", "N_node2", [](const std::string& id) {
             auto p = std::make_unique<dqvn::ClientHelloPayload>();
             p->id = id;
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"error-zero-errorNum", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::ErrorPayload>();
             p->origin = "N_node1";
             p->errorMsg = "something went wrong";
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"goodbye-no-origin", "N_node1", "N_node2", [](const std::string&) {
             return std::unique_ptr<dqvn::MsgPayload>(
                 std::make_unique<dqvn::GoodbyePayload>());
         }},
        {"nodeDiscoveryReq-zero-reqCount", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
             p->reqCount = 0;
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"nodeDiscoveryResp-no-listeningOn", "N_node1", "N_node2", [](const std::string&) {
             auto p = std::make_unique<dqvn::NodeDiscoveryRespPayload>();
             dqvn::NodeInfo n;
             n.id = "N_node2";
             n.publicKey = "node2-public-key";
             p->nodes.push_back(n);
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"subscribeReq-no-callsigns", "C_client1", "N_node2", [](const std::string&) {
             return std::unique_ptr<dqvn::MsgPayload>(
                 std::make_unique<dqvn::SubscribeReqPayload>());
         }},
        {"subscribeResp-no-callsigns", "N_node1", "N_node2", [](const std::string&) {
             return std::unique_ptr<dqvn::MsgPayload>(
                 std::make_unique<dqvn::SubscribeRespPayload>());
         }},
        {"qso-no-matchHash", "C_client1", "*", [](const std::string&) {
             auto p = std::make_unique<dqvn::QsoSubmissionPayload>();
             p->payload = "encrypted-payload";
             p->keypart = "key-fragment";
             p->signature = "callsign-signature";
             p->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
        {"qsl-no-qsoDateUtc", "C_client1", "*", [](const std::string&) {
             auto p = std::make_unique<dqvn::QslPayload>();
             p->qsl = nlohmann::json::object();
             p->signedBy.push_back({"N_node1", "qsl-signature", "qsl-public-key"});
             return std::unique_ptr<dqvn::MsgPayload>(std::move(p));
         }},
    };
    return cases;
}

} // namespace

// ---------------------------------------------------------------------------
// MessageOutgoingSuite: validate_outgoing() by role and defect
// ---------------------------------------------------------------------------

class MessageOutgoingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageOutgoingSuite);
    CPPUNIT_TEST(testValidLocalMessageForEveryPayloadType);
    CPPUNIT_TEST(testMalformedHeaderIdsRefused);
    CPPUNIT_TEST(testZeroTtlRefused);
    CPPUNIT_TEST(testEmptyNonceRefused);
    CPPUNIT_TEST(testSignatureRules);
    CPPUNIT_TEST(testInvalidPayloadForEveryTypeRefused);
    CPPUNIT_TEST(testSeenByRules);
    CPPUNIT_TEST(testNullKeyForLocalMessageIsInternalError);
    CPPUNIT_TEST(testRelayedMessageSkipsClockChecks);
    CPPUNIT_TEST(testRelayedSignaturePresenceAndVerification);
    CPPUNIT_TEST(testOneHopMessageCannotBeRelayed);
    CPPUNIT_TEST(testOneHopDestMustBeThePeer);
    CPPUNIT_TEST(testSourceRouteOutgoingAccepted);
    CPPUNIT_TEST(testSourceRouteShapeRefused);
    CPPUNIT_TEST(testReturnRouteBuiltFromSeenBy);
    CPPUNIT_TEST(testReturnRouteUnavailable);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidLocalMessageForEveryPayloadType();
    void testMalformedHeaderIdsRefused();
    void testZeroTtlRefused();
    void testEmptyNonceRefused();
    void testSignatureRules();
    void testInvalidPayloadForEveryTypeRefused();
    void testSeenByRules();
    void testNullKeyForLocalMessageIsInternalError();
    void testRelayedMessageSkipsClockChecks();
    void testRelayedSignaturePresenceAndVerification();
    void testOneHopMessageCannotBeRelayed();
    void testOneHopDestMustBeThePeer();
    void testSourceRouteOutgoingAccepted();
    void testSourceRouteShapeRefused();
    void testReturnRouteBuiltFromSeenBy();
    void testReturnRouteUnavailable();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageOutgoingSuite);

// A locally originated message of every payload type passes when signed with
// this component's key and stamped with the current time.
void
MessageOutgoingSuite::testValidLocalMessageForEveryPayloadType()
{
    for (const ValidCase& c : valid_cases()) {
        const dqvn::ComponentState state = make_test_state(c.state_id);
        dqvn::Message msg(c.make(c.state_id), state, c.dest);
        try {
            msg.validate_outgoing(state.id(), state.keypair().get());
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_FAIL(std::string(c.name) + " was refused: " + e.what()
                         + " (error " + std::to_string(e.error_num()) + ")");
        }
    }
}

// src, dest, a sourceRoute entry, and a seenBy entry are each held to the id
// grammar, whichever side originated the message.
//
// one-hop messages are the exception in one respect: their src must be the
// sending component, and that is checked before the grammar, so a malformed
// src on a one-hop frame is reported as ERR_SRC_MISMATCH -- it is not this
// component either.  The receive side reports the same code for a one-hop
// frame whose src is not its peer.  A relayable message (broadcast,
// source-routed) still reports the malformed id itself.
void
MessageOutgoingSuite::testMalformedHeaderIdsRefused()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    {
        // One-hop: the src rule runs first and names the identity problem.
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().src = "bad-id";
        expect_outgoing_error(dqvn::ERR_SRC_MISMATCH, msg, state.id(),
                              state.keypair().get(), "malformed src (one-hop)");
    }
    {
        // Relayable: no src rule applies, so the grammar is what refuses it.
        const dqvn::ComponentState origin = make_test_state("N_origin");
        dqvn::Message msg = make_broadcast_message(origin);
        msg.header_mutable().src = "bad-id";
        expect_outgoing_error(dqvn::ERR_ID_INVALID, msg, state.id(), nullptr,
                              "malformed src (relayed)");
    }
    {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().dest = "bad-id";
        expect_outgoing_error(dqvn::ERR_ID_INVALID, msg, state.id(),
                              state.keypair().get(), "malformed dest");
    }
    {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().sourceRoute = {"N_nodeb", "bad-id"};
        expect_outgoing_error(dqvn::ERR_ID_INVALID, msg, state.id(),
                              state.keypair().get(), "malformed sourceRoute entry");
    }
    {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().seenBy = {state.id(), "bad-id"};
        expect_outgoing_error(dqvn::ERR_ID_INVALID, msg, state.id(),
                              state.keypair().get(), "malformed seenBy entry");
    }
}

// A message with no hops left must never be sent, whether this component
// originated it or is only relaying it.
void
MessageOutgoingSuite::testZeroTtlRefused()
{
    const dqvn::ComponentState state = make_test_state("N_node1");
    {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().ttl = 0;
        expect_outgoing_error(dqvn::ERR_TTL_INVALID, msg, state.id(),
                              state.keypair().get(), "local ttl 0");
    }

    const dqvn::ComponentState origin = make_test_state("N_origin");
    dqvn::Message relayed = make_broadcast_message(origin);
    relayed.prepare_for_relay("N_local");
    CPPUNIT_ASSERT(relayed.header().ttl > 0);
    relayed.header_mutable().ttl = 0;
    expect_outgoing_error(dqvn::ERR_TTL_INVALID, relayed, "N_local", nullptr,
                          "relayed ttl 0");
}

// Every message must carry a nonce, whatever its role.
void
MessageOutgoingSuite::testEmptyNonceRefused()
{
    const dqvn::ComponentState state = make_test_state("N_node1");
    dqvn::Message msg = make_ping_message(state);
    msg.header_mutable().nonce.clear();
    expect_outgoing_error(dqvn::ERR_NONCE_MISSING, msg, state.id(),
                          state.keypair().get(), "empty nonce");
}

// The signature must be present, and for a locally originated message it must
// verify against this component's key.
void
MessageOutgoingSuite::testSignatureRules()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().signature.clear();
        expect_outgoing_error(dqvn::ERR_SIGNATURE_MISMATCH, msg, state.id(),
                              state.keypair().get(), "empty signature");
    }
    {
        // A well-formed signature over the same bytes, but made with a key
        // that is not this component's, must be refused.
        dqvn::Message msg = make_ping_message(state);
        const dqvn::crypto::Ed25519KeyPair other =
            dqvn::crypto::Ed25519KeyPair::generate();
        resign_with(msg, other);
        expect_outgoing_error(dqvn::ERR_SIGNATURE_MISMATCH, msg, state.id(),
                              state.keypair().get(), "signature from another key");
    }
    {
        // The genuine local key is accepted.
        dqvn::Message msg = make_ping_message(state);
        CPPUNIT_ASSERT_NO_THROW(
            (msg.validate_outgoing(state.id(), state.keypair().get())));
    }
}

// A payload that fails its own validate() is refused for every type that has
// a required field.
void
MessageOutgoingSuite::testInvalidPayloadForEveryTypeRefused()
{
    for (const ValidCase& c : invalid_payload_cases()) {
        const dqvn::ComponentState state = make_test_state(c.state_id);
        dqvn::Message msg(c.make(c.state_id), state, c.dest);
        try {
            msg.validate_outgoing(state.id(), state.keypair().get());
            CPPUNIT_FAIL(std::string(c.name) + " was accepted");
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL_MESSAGE(c.name,
                                         dqvn::ERR_PAYLOAD_INVALID, e.error());
        }
    }
}

// seenBy must end with this component and name it exactly once; a locally
// originated message must also begin with its originator.
void
MessageOutgoingSuite::testSeenByRules()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().seenBy.clear();
        expect_outgoing_error(dqvn::ERR_SEENBY_INVALID, msg, state.id(),
                              state.keypair().get(), "empty seenBy");
    }
    {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().seenBy = {state.id(), "N_other"};
        expect_outgoing_error(dqvn::ERR_SEENBY_INVALID, msg, state.id(),
                              state.keypair().get(), "seenBy does not end with local id");
    }
    {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().seenBy = {state.id(), state.id()};
        expect_outgoing_error(dqvn::ERR_SEENBY_INVALID, msg, state.id(),
                              state.keypair().get(), "local id appears twice");
    }
    {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().seenBy = {"N_other", state.id()};
        expect_outgoing_error(dqvn::ERR_SEENBY_INVALID, msg, state.id(),
                              state.keypair().get(),
                              "local message does not start with src");
    }
}

// A locally originated message without its key is an internal mistake: the
// caller must supply the key it signed with.
void
MessageOutgoingSuite::testNullKeyForLocalMessageIsInternalError()
{
    const dqvn::ComponentState state = make_test_state("N_node1");
    dqvn::Message msg = make_ping_message(state);
    expect_outgoing_error(dqvn::ERR_INTERNAL, msg, state.id(), nullptr,
                          "local message with null key");
}

// The wall-clock checks apply to a locally originated message but not to one
// being relayed: its timestamps describe the originator's clock and were
// checked when it arrived.
void
MessageOutgoingSuite::testRelayedMessageSkipsClockChecks()
{
    const dqvn::ComponentState origin = make_test_state("N_origin");

    // A local message with the same stale timestamps is refused: the
    // exemption below is specific to the relay role.
    {
        dqvn::Message local = make_broadcast_message(origin);
        local.header_mutable().issuedAt = 1000;
        local.header_mutable().expiresAt = 2000;
        expect_outgoing_error(dqvn::ERR_CLOCK_SKEW_EXCEEDED, local, origin.id(),
                              origin.keypair().get(), "stale local message");
    }

    // Relay preparation keeps the signature valid (ttl and seenBy are not
    // signed), and the originator's key still verifies it.
    dqvn::Message relayed = make_broadcast_message(origin);
    relayed.prepare_for_relay("N_local");
    CPPUNIT_ASSERT_EQUAL(std::string("N_local"), relayed.header().seenBy.back());
    CPPUNIT_ASSERT_NO_THROW(
        (relayed.validate_outgoing("N_local", origin.keypair().get(), 0)));

    // Far in the past and already expired: still sendable by the relay.
    relayed.header_mutable().issuedAt = 1000;
    relayed.header_mutable().expiresAt = 2000;
    CPPUNIT_ASSERT_NO_THROW(
        (relayed.validate_outgoing("N_local", nullptr, 0)));

    // The clock exemption does not relax the structural checks.
    relayed.header_mutable().ttl = 0;
    expect_outgoing_error(dqvn::ERR_TTL_INVALID, relayed, "N_local", nullptr,
                          "stale relayed message with ttl 0");
}

// A relayed message's signature is verified when the originator's key is
// known, and its presence is checked when the key is not.
void
MessageOutgoingSuite::testRelayedSignaturePresenceAndVerification()
{
    const dqvn::ComponentState origin = make_test_state("N_origin");
    dqvn::Message relayed = make_broadcast_message(origin);
    relayed.prepare_for_relay("N_local");

    // Correct signature, originator's key known: accepted.
    CPPUNIT_ASSERT_NO_THROW(
        (relayed.validate_outgoing("N_local", origin.keypair().get())));

    // A non-empty but wrong signature fails when the key is known...
    relayed.header_mutable().signature = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(64, 0x00));
    expect_outgoing_error(dqvn::ERR_SIGNATURE_MISMATCH, relayed, "N_local",
                          origin.keypair().get(), "relayed bad signature");

    // ...but only its presence can be checked when the key is unknown.
    CPPUNIT_ASSERT_NO_THROW(
        (relayed.validate_outgoing("N_local", nullptr)));

    // An empty signature is refused even without the key.
    relayed.header_mutable().signature.clear();
    expect_outgoing_error(dqvn::ERR_SIGNATURE_MISMATCH, relayed, "N_local",
                          nullptr, "relayed empty signature");
}

// A one-hop message terminates at the peer it is addressed to, so nothing may
// relay it: it is always the sending component's own.  A one-hop frame offered
// for sending with another component's src is refused, whatever the message
// type and whether or not the originator's key is known.  (A relayed message
// whose key is unknown has only its signature's presence checked, which must
// never be enough for a one-hop frame.)
void
MessageOutgoingSuite::testOneHopMessageCannotBeRelayed()
{
    const dqvn::ComponentState origin = make_test_state("N_origin");
    const std::string relay_id = "N_relaynode1";

    // A ping is one-hop, not a hello: the rule is about the semantics, not the
    // handshake.  This is the frame a relay would forward: the originator's
    // ping stamped with the relaying hop (seenBy ends with it) and signed by
    // the originator.  It is built by hand rather than with prepare_for_relay(),
    // whose ttl decrement would hide the src rule behind a ttl error: apart
    // from the relaying hop the frame is well formed, signed, and has hops
    // left, so only the one-hop src rule refuses it.
    dqvn::Message relayed = make_ping_message(origin);
    relayed.header_mutable().seenBy.push_back(relay_id);
    resign_with(relayed, *origin.keypair());

    // Originator key known: the signature would verify, and the frame is still
    // refused because a one-hop message may not be relayed at all.
    expect_outgoing_error(dqvn::ERR_SRC_MISMATCH, relayed, relay_id,
                          origin.keypair().get(), "relayed ping");

    // Originator key unknown: the relay path would check only that a signature
    // is present, which must not be enough for a one-hop message.  Without the
    // rule this frame passes every other check.
    expect_outgoing_error(dqvn::ERR_SRC_MISMATCH, relayed, relay_id, nullptr,
                          "relayed ping with an unknown key");

    // The same frame sent by the component it names is accepted, so the refusal
    // is the no-relay rule and not a defect in the frame.
    dqvn::Message own = make_ping_message(origin);
    CPPUNIT_ASSERT_NO_THROW(
        (own.validate_outgoing(origin.id(), origin.keypair().get())));
}

// The connection layer knows which peer it is talking to; a one-hop message
// must be addressed to that peer.  The one exception is a listening node's
// greeting hello, sent on accept before the peer has identified itself: the
// peer id is empty then, and the frame must name the wildcard.
void
MessageOutgoingSuite::testOneHopDestMustBeThePeer()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    // A ping from N_node1 to N_node2, sent on the connection to N_node2.
    dqvn::Message ping = make_ping_message(state);
    CPPUNIT_ASSERT_EQUAL(std::string("N_node2"), ping.header().dest);
    CPPUNIT_ASSERT_NO_THROW(ping.validate_dest_to_peer("N_node2"));

    // The same frame on a connection to anyone else cannot be delivered to the
    // component it names.
    try {
        ping.validate_dest_to_peer("N_node3");
        CPPUNIT_FAIL("a one-hop message addressed to another peer was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID),
                             e.error_num());
    }

    // The peer is not yet known: only the greeting's wildcard is valid, so a
    // concrete dest here is refused too.
    try {
        ping.validate_dest_to_peer("");
        CPPUNIT_FAIL("a one-hop message with a concrete dest was accepted "
                     "before the peer was known");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID),
                             e.error_num());
    }

    // The listener's greeting: dest "*" and no peer known yet.
    dqvn::Message greeting = make_greeting_hello(state);
    CPPUNIT_ASSERT_NO_THROW(greeting.validate_dest_to_peer(""));

    // Once the peer is known, the wildcard is no longer a valid dest: the
    // greeting is the only frame that may use it, and only before the hello.
    try {
        greeting.validate_dest_to_peer("N_node2");
        CPPUNIT_FAIL("the greeting's wildcard dest was accepted on a "
                     "connection whose peer is known");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID),
                             e.error_num());
    }

    // Broadcast and source-routed messages are not addressed to the peer at the
    // other end, so the peer makes no demand on their dest.
    dqvn::Message broadcast = make_broadcast_message(state);
    CPPUNIT_ASSERT_NO_THROW(broadcast.validate_dest_to_peer("N_node2"));

    auto err = std::make_unique<dqvn::ErrorPayload>();
    err->origin = state.id();
    err->errorNum = 100;
    err->errorMsg = "somewhere down the route";
    dqvn::Message routed(std::move(err), state, "N_final", 0,
                         {"N_node2", "N_final"});
    CPPUNIT_ASSERT_NO_THROW(routed.validate_dest_to_peer("N_node2"));
    CPPUNIT_ASSERT_NO_THROW(routed.validate_dest_to_peer(""));
}

// A well-formed source-routed message is a legal outbound frame: dest names the
// final recipient, the route names the remaining hops next hop first and ends
// at dest, seenBy is seeded with the originator, and the ttl is the multihop
// budget.  A route that exactly fills the budget is sendable.  One hop more is
// not: the ttl is deliberately not raised, because a relay would clamp it back
// to the budget and the frame would die partway.  Such a frame is refused
// before it reaches the wire (the sending connection logs a warning and drops
// it), and validation reports the ttl defect.
void
MessageOutgoingSuite::testSourceRouteOutgoingAccepted()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    const dqvn::Message routed =
        make_source_routed_error(state, "N_final", {"N_hop1", "N_final"});
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         routed.header().seenBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string(state.id()),
                         routed.header().seenBy.front());
    CPPUNIT_ASSERT_EQUAL(dqvn::Message::kMultihopTtl, routed.header().ttl);
    CPPUNIT_ASSERT(routed.route_within_ttl_budget());
    CPPUNIT_ASSERT_NO_THROW(
        routed.validate_outgoing(state.id(), state.keypair().get()));

    // A route of exactly kMultihopTtl hops fits the budget.
    std::vector<std::string> budget_route;
    for (int i = 0; i < dqvn::Message::kMultihopTtl - 1; ++i)
        budget_route.push_back("N_hop" + std::to_string(i));
    budget_route.push_back("N_final");
    const dqvn::Message at_budget =
        make_source_routed_error(state, "N_final", budget_route);
    CPPUNIT_ASSERT_EQUAL(dqvn::Message::kMultihopTtl, at_budget.header().ttl);
    CPPUNIT_ASSERT(at_budget.route_within_ttl_budget());
    CPPUNIT_ASSERT_NO_THROW(
        at_budget.validate_outgoing(state.id(), state.keypair().get()));

    // One hop more cannot be paid for.  The constructor leaves the ttl at the
    // budget, and the frame is not sendable even if the ttl is raised by hand:
    // the first relay clamps it back and the frame dies partway.
    std::vector<std::string> over_budget = budget_route;
    over_budget.insert(over_budget.begin(), "N_extrahop");
    const dqvn::Message too_long =
        make_source_routed_error(state, "N_final", over_budget);
    CPPUNIT_ASSERT_EQUAL(dqvn::Message::kMultihopTtl, too_long.header().ttl);
    CPPUNIT_ASSERT(!too_long.route_within_ttl_budget());
    expect_outgoing_error(dqvn::ERR_TTL_INVALID, too_long, state.id(),
                          state.keypair().get(),
                          "route longer than the multihop ttl budget");

    dqvn::Message raised = too_long;
    raised.header_mutable().ttl = dqvn::Message::kMultihopTtl + 1;
    CPPUNIT_ASSERT(!raised.route_within_ttl_budget());
}

// Every malformed route shape is refused with the code protocol.md assigns:
// a route that does not end at dest, a repeated hop, or a hop already in
// seenBy is ERR_ROUTE_INVALID, and a route with more hops than the ttl left is
// ERR_TTL_INVALID.
void
MessageOutgoingSuite::testSourceRouteShapeRefused()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    {
        const dqvn::Message msg =
            make_source_routed_error(state, "N_final", {"N_hop1", "N_other"});
        expect_outgoing_error(dqvn::ERR_ROUTE_INVALID, msg, state.id(),
                              state.keypair().get(),
                              "last route entry is not dest");
    }
    {
        const dqvn::Message msg = make_source_routed_error(
            state, "N_final", {"N_hop1", "N_hop1", "N_final"});
        expect_outgoing_error(dqvn::ERR_ROUTE_INVALID, msg, state.id(),
                              state.keypair().get(), "repeated route hop");
    }
    {
        // The originator itself is already in seenBy, so routing through it
        // would be a loop.
        const dqvn::Message msg = make_source_routed_error(
            state, "N_final", {"N_node1", "N_final"});
        expect_outgoing_error(dqvn::ERR_ROUTE_INVALID, msg, state.id(),
                              state.keypair().get(), "route hop in seenBy");
    }
    {
        dqvn::Message msg =
            make_source_routed_error(state, "N_final", {"N_hop1", "N_final"});
        msg.header_mutable().ttl = 1;
        expect_outgoing_error(dqvn::ERR_TTL_INVALID, msg, state.id(),
                              state.keypair().get(), "route longer than ttl");
    }
}

// The return route is the triggering frame's seenBy reversed, with this
// component dropped from the head: the hop it arrived from is the next hop and
// the originator is the final destination.
void
MessageOutgoingSuite::testReturnRouteBuiltFromSeenBy()
{
    const dqvn::ComponentState origin = make_test_state("N_origin1");
    dqvn::Message trigger = make_broadcast_message(origin);
    trigger.header_mutable().seenBy = {"N_origin1", "N_mid1", "N_local1"};

    const dqvn::Message::ReturnRoute route =
        dqvn::Message::build_return_route(trigger, "N_local1");
    CPPUNIT_ASSERT(static_cast<bool>(route));
    CPPUNIT_ASSERT_EQUAL(std::string("N_origin1"), route.dest);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), route.hops.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_mid1"), route.hops[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("N_origin1"), route.hops[1]);

    // A frame that came straight from its originator yields a one-hop return
    // route: the originator is both the next hop and the destination.
    trigger.header_mutable().seenBy = {"N_origin1", "N_local1"};
    const dqvn::Message::ReturnRoute direct =
        dqvn::Message::build_return_route(trigger, "N_local1");
    CPPUNIT_ASSERT(static_cast<bool>(direct));
    CPPUNIT_ASSERT_EQUAL(std::string("N_origin1"), direct.dest);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), direct.hops.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_origin1"), direct.hops[0]);
}

// When the path back cannot be built the helper reports no route instead of
// throwing: the component is not the last handler, the originator is the
// component itself, or the reversed path is not a valid route.
void
MessageOutgoingSuite::testReturnRouteUnavailable()
{
    const dqvn::ComponentState origin = make_test_state("N_origin1");
    dqvn::Message trigger = make_broadcast_message(origin);

    // This component is not in seenBy, so the frame did not come through it
    // and its path back from here is unknown.
    trigger.header_mutable().seenBy = {"N_origin1", "N_mid1"};
    CPPUNIT_ASSERT(
        !dqvn::Message::build_return_route(trigger, "N_local1"));

    // This component appears, but not as the last handler.
    trigger.header_mutable().seenBy = {"N_local1", "N_origin1"};
    CPPUNIT_ASSERT(
        !dqvn::Message::build_return_route(trigger, "N_local1"));

    // This component is the originator: there is nobody to reply to.
    trigger.header_mutable().seenBy = {"N_local1"};
    CPPUNIT_ASSERT(
        !dqvn::Message::build_return_route(trigger, "N_local1"));

    // The reversed path repeats a hop, which is not a valid route.
    trigger.header_mutable().seenBy = {
        "N_origin1", "N_mid1", "N_origin1", "N_local1"};
    CPPUNIT_ASSERT(
        !dqvn::Message::build_return_route(trigger, "N_local1"));

    // The reversed path ends somewhere other than the frame's src.
    trigger.header_mutable().seenBy = {"N_other1", "N_local1"};
    CPPUNIT_ASSERT(
        !dqvn::Message::build_return_route(trigger, "N_local1"));

    // A hop that is not a valid component id cannot be routed through.
    trigger.header_mutable().seenBy = {"N_origin1", "bad-id", "N_local1"};
    CPPUNIT_ASSERT(
        !dqvn::Message::build_return_route(trigger, "N_local1"));

    // A return route longer than the multihop ttl budget is no route either:
    // the first relay would clamp the reply's ttl and it would die partway.
    std::vector<std::string> long_seen = {"N_origin1"};
    for (int i = 0; i < dqvn::Message::kMultihopTtl; ++i)
        long_seen.push_back("N_mid" + std::to_string(i));
    long_seen.push_back("N_local1");
    trigger.header_mutable().seenBy = long_seen;
    CPPUNIT_ASSERT(
        !dqvn::Message::build_return_route(trigger, "N_local1"));
}
