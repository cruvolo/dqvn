// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only
//
// The component-id checks on the wire: every id-bearing header field must be a
// valid id in one of the two namespaces, and each hello (and a discovery
// response's node entries) must name the kind of component it claims to be.
// These tests pin where the checks fire and which error they report, so a
// malformed or wrong-namespace id cannot reach an id-keyed lookup or a log.

#include <cppunit/extensions/HelperMacros.h>

#include <memory>
#include <string>
#include <vector>

#include "Message.h"
#include "ProtocolErrors.h"

#include "crypto/KeyPair.h"
#include "crypto/RsaKeyPair.h"

#include "test_message_common.h"

using dqvn_test::make_test_state;
using dqvn_test::test_receiver_id;

// A valid one-hop message from `state`, used as the base for header mutations.
// It is addressed to the test receiver, which the tests then pass as the local
// id: a one-hop message must name the component that handles it.
static dqvn::Message
make_ping_message(const dqvn::ComponentState& state)
{
    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    return dqvn::Message(std::move(payload), state, test_receiver_id());
}

// Deserialize a signed frame built from `payload_json` and require it to be
// refused with ERR_BAD_PAYLOAD_JSON because the payload omits a required field.
// Used to show that a field is required on the wire in its own right, not only
// by validate().
static void
expect_missing_field_refused(const dqvn::ComponentState& state,
                             const std::string& msg_type,
                             const nlohmann::json& payload_json)
{
    const std::string wire = dqvn_test::make_signed_frame(state, "missing-field",
                                                          msg_type, payload_json.dump());
    try {
        dqvn::Message::deserialize(wire);
        CPPUNIT_FAIL(msg_type + " payload missing a required field was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_PAYLOAD_JSON, e.error());
    }
}

// ---------------------------------------------------------------------------
// MessageIdentitySuite: id validation in the header and the hello payloads
// ---------------------------------------------------------------------------

class MessageIdentitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageIdentitySuite);
    CPPUNIT_TEST(testValidSrcAccepted);
    CPPUNIT_TEST(testMalformedSrcRefused);
    CPPUNIT_TEST(testDestWildcardAccepted);
    CPPUNIT_TEST(testMalformedDestRefused);
    CPPUNIT_TEST(testSourceRouteAcceptsEitherNamespace);
    CPPUNIT_TEST(testMalformedSourceRouteRefused);
    CPPUNIT_TEST(testSeenByAcceptsClientOriginator);
    CPPUNIT_TEST(testMalformedSeenByRefused);
    CPPUNIT_TEST(testNodeHelloRequiresNodeId);
    CPPUNIT_TEST(testNodeHelloPublicKeyMustBeEd25519);
    CPPUNIT_TEST(testHelloFingerprintMustMatchPublicKey);
    CPPUNIT_TEST(testFingerprintRequiredWhereverTheKeyIs);
    CPPUNIT_TEST(testHelloPublicKeyAlgorithmPolicyAgreesWithHandshake);
    CPPUNIT_TEST(testClientHelloRequiresClientId);
    CPPUNIT_TEST(testClientHelloPublicKeyMustBeEd25519);
    CPPUNIT_TEST(testDiscoveryRespRequiresNodeIds);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidSrcAccepted();
    void testMalformedSrcRefused();
    void testDestWildcardAccepted();
    void testMalformedDestRefused();
    void testSourceRouteAcceptsEitherNamespace();
    void testMalformedSourceRouteRefused();
    void testSeenByAcceptsClientOriginator();
    void testMalformedSeenByRefused();
    void testNodeHelloRequiresNodeId();
    void testNodeHelloPublicKeyMustBeEd25519();
    void testHelloFingerprintMustMatchPublicKey();
    void testFingerprintRequiredWhereverTheKeyIs();
    void testHelloPublicKeyAlgorithmPolicyAgreesWithHandshake();
    void testClientHelloRequiresClientId();
    void testClientHelloPublicKeyMustBeEd25519();
    void testDiscoveryRespRequiresNodeIds();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageIdentitySuite);

void
MessageIdentitySuite::testValidSrcAccepted()
{
    // Either namespace is a valid src: a node and a client both originate
    // messages.
    const dqvn::ComponentState node = make_test_state("N_node1");
    CPPUNIT_ASSERT_NO_THROW(make_ping_message(node).validate_without_signature(test_receiver_id(), 3600));

    const dqvn::ComponentState client = make_test_state("C_client1");
    CPPUNIT_ASSERT_NO_THROW(make_ping_message(client).validate_without_signature(test_receiver_id(), 3600));
}

void
MessageIdentitySuite::testMalformedSrcRefused()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    const std::vector<std::string> bad = {
        "",                                         // empty
        "test-node-id",                             // no prefix
        "n_abc",                                    // lowercase prefix
        "N_",                                       // bare prefix, empty body
        "N_" + std::string(33, 'a'),                // body one over the bound
        "N_a_b",                                    // underscore in the body
        "N_a-b",                                    // dash in the body
        "X_abc",                                    // unknown prefix
    };

    for (const std::string& id : bad) {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().src = id;
        try {
            msg.validate_without_signature(test_receiver_id(), 3600);
            CPPUNIT_FAIL("src \"" + id + "\" was accepted");
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(dqvn::ERR_ID_INVALID, e.error());
            CPPUNIT_ASSERT_EQUAL(113, e.error_num());
            CPPUNIT_ASSERT(std::string(e.what()).find("src") != std::string::npos);
        }
    }
}

void
MessageIdentitySuite::testDestWildcardAccepted()
{
    // The broadcast wildcard is not an id and stays accepted where the
    // protocol defines it: on a broadcast message.
    const dqvn::ComponentState state = make_test_state("N_node1");
    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = "match-hash";
    qso->payload = "encrypted-payload";
    qso->keypart = "key-fragment";
    qso->signature = "callsign-signature";
    qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    dqvn::Message msg(std::move(qso), state, "*");
    CPPUNIT_ASSERT_EQUAL(std::string("*"), msg.header().dest);
    CPPUNIT_ASSERT_NO_THROW(msg.validate_without_signature(test_receiver_id(), 3600));

    // A concrete destination in either namespace is accepted on a one-hop
    // message when it names the receiver.
    dqvn::Message to_client = make_ping_message(state);
    to_client.header_mutable().dest = "C_client1";
    CPPUNIT_ASSERT_NO_THROW(to_client.validate_without_signature("C_client1", 3600));
}

void
MessageIdentitySuite::testMalformedDestRefused()
{
    const dqvn::ComponentState state = make_test_state("N_node1");

    const std::vector<std::string> bad = {
        "",
        "test-node-id",
        "n_abc",
        "N_",
        "C_",
        "N_a_b",
        "N_" + std::string(33, 'a'),
    };

    for (const std::string& id : bad) {
        dqvn::Message msg = make_ping_message(state);
        msg.header_mutable().dest = id;
        try {
            msg.validate_without_signature(test_receiver_id(), 3600);
            CPPUNIT_FAIL("dest \"" + id + "\" was accepted");
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(dqvn::ERR_ID_INVALID, e.error());
            CPPUNIT_ASSERT_EQUAL(113, e.error_num());
            CPPUNIT_ASSERT(std::string(e.what()).find("dest") != std::string::npos);
        }
    }
}

void
MessageIdentitySuite::testSourceRouteAcceptsEitherNamespace()
{
    // The final hop of a source route may name a client, so a route entry is
    // held to the either-namespace check, not the node-only one.
    const dqvn::ComponentState state = make_test_state("N_nodeorigin");
    auto payload = std::make_unique<dqvn::ErrorPayload>();
    payload->origin = state.id();
    payload->errorNum = 28;
    payload->errorMsg = "test";
    const std::vector<std::string> route = {"N_nodeb", "C_clientc"};
    dqvn::Message msg(std::move(payload), state, "C_clientc", 0, route);

    // Received at the next hop, whose id heads the route.
    CPPUNIT_ASSERT_NO_THROW(msg.validate_without_signature("N_nodeb", 3600));
}

void
MessageIdentitySuite::testMalformedSourceRouteRefused()
{
    const dqvn::ComponentState state = make_test_state("N_nodeorigin");
    auto payload = std::make_unique<dqvn::ErrorPayload>();
    payload->origin = state.id();
    payload->errorNum = 28;
    payload->errorMsg = "test";
    const std::vector<std::string> route = {"N_nodeb", "bad-id"};
    dqvn::Message msg(std::move(payload), state, "N_nodec", 0, route);

    try {
        msg.validate_without_signature("N_nodeb", 3600);
        CPPUNIT_FAIL("a malformed sourceRoute entry was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_ID_INVALID, e.error());
        CPPUNIT_ASSERT_EQUAL(113, e.error_num());
        CPPUNIT_ASSERT(std::string(e.what()).find("sourceRoute[1]")
                       != std::string::npos);
    }
}

void
MessageIdentitySuite::testSeenByAcceptsClientOriginator()
{
    // seenBy's first entry is the originator, which may be a client; later
    // entries are the relaying nodes.  The frame's src names the same
    // originator, since seenBy must start with it.
    const dqvn::ComponentState state = make_test_state("N_nodehop");

    dqvn::Message msg = make_ping_message(state);
    msg.header_mutable().src = "C_clientorigin";
    msg.header_mutable().seenBy = {"C_clientorigin", "N_nodehop"};
    CPPUNIT_ASSERT_NO_THROW(msg.validate_without_signature(test_receiver_id(), 3600, "N_nodehop"));

    // A node originator is accepted the same way.
    dqvn::Message node_origin = make_ping_message(state);
    node_origin.header_mutable().src = "N_nodeorigin";
    node_origin.header_mutable().seenBy = {"N_nodeorigin", "N_nodehop"};
    CPPUNIT_ASSERT_NO_THROW(
        node_origin.validate_without_signature(test_receiver_id(), 3600, "N_nodehop"));
}

void
MessageIdentitySuite::testMalformedSeenByRefused()
{
    const dqvn::ComponentState state = make_test_state("N_nodehop");
    dqvn::Message msg = make_ping_message(state);
    msg.header_mutable().seenBy = {"N_nodeorigin", "bad-id"};

    // No received_from_id, so the seenBy-hop check is skipped and the id check
    // is what must fire.
    try {
        msg.validate_without_signature(test_receiver_id(), 3600);
        CPPUNIT_FAIL("a malformed seenBy entry was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_ID_INVALID, e.error());
        CPPUNIT_ASSERT_EQUAL(113, e.error_num());
        CPPUNIT_ASSERT(std::string(e.what()).find("seenBy[1]")
                       != std::string::npos);
    }
}

void
MessageIdentitySuite::testNodeHelloRequiresNodeId()
{
    dqvn::NodeHelloPayload p;
    p.userAgent = "dqvn/0.3.0";
    p.listeningOn = {"tcp://1.2.3.4:16230"};
    p.publicKey = dqvn_test::test_public_key_pem();
    p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    p.networkParams = dqvn_test::test_network_params();

    p.id = "N_node1";
    CPPUNIT_ASSERT(p.validate().empty());

    // A client id is a valid id but the wrong kind for a node hello.
    p.id = "C_client1";
    CPPUNIT_ASSERT(!p.validate().empty());

    // The same refusal on the message path, as ERR_PAYLOAD_INVALID.
    const dqvn::ComponentState state = make_test_state("N_node1");
    auto payload = std::make_unique<dqvn::NodeHelloPayload>(p);
    dqvn::Message msg(std::move(payload), state, "*");
    try {
        msg.validate_without_signature(test_receiver_id(), 3600);
        CPPUNIT_FAIL("a nodeHello_v1 claiming a client id was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_PAYLOAD_INVALID, e.error());
    }
}

void
MessageIdentitySuite::testClientHelloRequiresClientId()
{
    dqvn::ClientHelloPayload p;
    p.userAgent = "dqvn/0.3.0";
    p.publicKey = dqvn_test::test_public_key_pem();
    p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();

    p.id = "C_client1";
    CPPUNIT_ASSERT(p.validate().empty());

    // A node id is a valid id but the wrong kind for a client hello.
    p.id = "N_node1";
    CPPUNIT_ASSERT(!p.validate().empty());

    const dqvn::ComponentState state = make_test_state("C_client1");
    auto payload = std::make_unique<dqvn::ClientHelloPayload>(p);
    dqvn::Message msg(std::move(payload), state, "*");
    try {
        msg.validate_without_signature(test_receiver_id(), 3600);
        CPPUNIT_FAIL("a clientHello_v1 claiming a node id was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_PAYLOAD_INVALID, e.error());
    }
}

void
MessageIdentitySuite::testNodeHelloPublicKeyMustBeEd25519()
{
    const std::string valid_pem = dqvn_test::test_public_key_pem();

    dqvn::NodeHelloPayload p;
    p.id = "N_node1";
    p.userAgent = "dqvn/0.3.0";
    p.listeningOn = {"tcp://1.2.3.4:16230"};
    p.publicKey = valid_pem;
    p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    p.networkParams = dqvn_test::test_network_params();
    CPPUNIT_ASSERT(p.validate().empty());

    // A PEM cut off mid-body is not parseable.
    const std::string truncated = valid_pem.substr(0, valid_pem.size() / 2);
    // A PEM whose body has a character outside the base64 alphabet is not
    // parseable either.  The first body character follows the BEGIN line.
    std::string corrupted = valid_pem;
    const std::size_t body = corrupted.find('\n');
    CPPUNIT_ASSERT(body != std::string::npos);
    CPPUNIT_ASSERT(body + 5 < corrupted.size());
    corrupted[body + 5] = '@';

    // RSA is for LoTW certificates, never an identity key.  The key is
    // generated here so the PEM is a genuine RSA SubjectPublicKeyInfo block,
    // not a string that merely looks like one.
    static const std::string rsa_pem =
        dqvn::crypto::RsaKeyPair::generate().public_key_pem();

    struct Case
    {
        const char* name;
        std::string pem;
        const char* expect_detail;
    };
    const std::vector<Case> cases = {
        {"empty", "", "is empty"},
        {"whitespace", "  \n\t  ", "not a valid Ed25519 public key PEM"},
        {"garbage", "not a pem", "not a valid Ed25519 public key PEM"},
        {"truncated", truncated, "not a valid Ed25519 public key PEM"},
        {"corrupted body", corrupted, "not a valid Ed25519 public key PEM"},
        {"rsa", rsa_pem, "not a valid Ed25519 public key PEM"},
    };

    for (const Case& c : cases) {
        p.publicKey = c.pem;
        const std::string error = p.validate();
        CPPUNIT_ASSERT_MESSAGE(std::string("accepted publicKey: ") + c.name,
                               !error.empty());
        CPPUNIT_ASSERT_MESSAGE(std::string("wrong detail for ") + c.name + ": " + error,
                               error.find(c.expect_detail) != std::string::npos);
        CPPUNIT_ASSERT_MESSAGE(std::string("detail does not name the field for ") + c.name,
                               error.find("publicKey") != std::string::npos);
    }

    // The same refusal on the message path, as ERR_PAYLOAD_INVALID: every
    // consumer of the payload validator is protected, not just the node's
    // hello handler.
    p.publicKey = "not a pem";
    const dqvn::ComponentState state = make_test_state("N_node1");
    auto payload = std::make_unique<dqvn::NodeHelloPayload>(p);
    dqvn::Message msg(std::move(payload), state, "*");
    try {
        msg.validate_without_signature(test_receiver_id(), 3600);
        CPPUNIT_FAIL("a nodeHello_v1 with a malformed publicKey was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_PAYLOAD_INVALID, e.error());
    }
}

void
MessageIdentitySuite::testHelloFingerprintMustMatchPublicKey()
{
    // The fingerprint is recomputed from the key and must agree with the value
    // on the wire.  A receiver that trusted the wire fingerprint alone would
    // file a peer's key under a name the key does not have, so a mismatch is a
    // refused payload -- whatever the fingerprint looks like.
    dqvn::NodeHelloPayload p;
    p.id = "N_node1";
    p.userAgent = "dqvn/0.3.0";
    p.listeningOn = {"tcp://1.2.3.4:16230"};
    p.publicKey = dqvn_test::test_public_key_pem();
    p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    p.networkParams = dqvn_test::test_network_params();
    CPPUNIT_ASSERT(p.validate().empty());

    // A well-formed fingerprint that belongs to a different key.
    const dqvn::crypto::Ed25519KeyPair other =
        dqvn::crypto::Ed25519KeyPair::generate();
    p.publicKeyFingerprint = other.fingerprint_wire();
    const std::string mismatch = p.validate();
    CPPUNIT_ASSERT_MESSAGE("a hello naming another key's fingerprint was accepted",
                           !mismatch.empty());
    CPPUNIT_ASSERT_MESSAGE("the refusal does not say the two disagree: " + mismatch,
                           mismatch.find("does not match the publicKey")
                               != std::string::npos);

    // A fingerprint that is not even base64 is a mismatch too.
    p.publicKeyFingerprint = "not base64!";
    CPPUNIT_ASSERT(!p.validate().empty());

    // The same refusal reaches the message path as ERR_PAYLOAD_INVALID.
    p.publicKeyFingerprint = other.fingerprint_wire();
    auto payload = std::make_unique<dqvn::NodeHelloPayload>(p);
    dqvn::Message msg(std::move(payload), make_test_state("N_node1"), "*");
    try {
        msg.validate_without_signature(test_receiver_id(), 3600);
        CPPUNIT_FAIL("a nodeHello_v1 with a mismatched fingerprint was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_PAYLOAD_INVALID, e.error());
    }
}

// Every payload that carries a public key also carries that key's wire
// fingerprint, and the fingerprint is required wherever the key is: a payload
// naming a key without its fingerprint is invalid, and one naming a fingerprint
// with no key behind it is invalid too.  The fingerprint-only payloads (qsoSubmission_v1
// and a qsl_v1 signedBy entry) require the fingerprint the same way.  The
// scheme addresses a key by its fingerprint, so a message that names a key
// without one, or a fingerprint with nothing behind it, cannot be resolved.
void
MessageIdentitySuite::testFingerprintRequiredWhereverTheKeyIs()
{
    using namespace dqvn;
    const std::string pem = dqvn_test::test_public_key_pem();
    const std::string fp = dqvn_test::test_public_key_fingerprint();

    // --- payloads carrying a key and its fingerprint side by side -----------

    {
        NodeHelloPayload p;
        p.id = "N_node1";
        p.userAgent = "dqvn/0.3.0";
        p.listeningOn = {"tcp://1.2.3.4:16230"};
        p.publicKey = pem;
        p.publicKeyFingerprint = fp;
        p.networkParams = dqvn_test::test_network_params();
        CPPUNIT_ASSERT(p.validate().empty());
        p.publicKeyFingerprint.clear();
        const std::string error = p.validate();
        CPPUNIT_ASSERT_MESSAGE("a nodeHello_v1 with a key but no fingerprint was accepted",
                               !error.empty());
        CPPUNIT_ASSERT(error.find("publicKeyFingerprint") != std::string::npos);
    }
    {
        ClientHelloPayload p;
        p.id = "C_client1";
        p.userAgent = "dqvn/0.3.0";
        p.publicKey = pem;
        p.publicKeyFingerprint = fp;
        CPPUNIT_ASSERT(p.validate().empty());
        p.publicKeyFingerprint.clear();
        const std::string error = p.validate();
        CPPUNIT_ASSERT_MESSAGE("a clientHello_v1 with a key but no fingerprint was accepted",
                               !error.empty());
        CPPUNIT_ASSERT(error.find("publicKeyFingerprint") != std::string::npos);
    }
    {
        // A discovery entry's key is required exactly when the entry names an
        // id, so its fingerprint is required exactly then too.
        NodeDiscoveryRespPayload p;
        NodeInfo n;
        n.id = "N_node1";
        n.listeningOn = {"tcp://1.2.3.4:16230"};
        n.publicKey = pem;
        n.publicKeyFingerprint = fp;
        p.nodes.push_back(n);
        CPPUNIT_ASSERT(p.validate().empty());

        p.nodes[0].publicKeyFingerprint.clear();
        const std::string error = p.validate();
        CPPUNIT_ASSERT_MESSAGE("a discovery entry with a key but no fingerprint was accepted",
                               !error.empty());
        CPPUNIT_ASSERT(error.find("publicKeyFingerprint") != std::string::npos);

        // The other half: a fingerprint with no key behind it.
        p.nodes[0].publicKey.clear();
        p.nodes[0].publicKeyFingerprint = fp;
        CPPUNIT_ASSERT_MESSAGE("a discovery entry with a fingerprint but no key was accepted",
                               !p.validate().empty());
    }
    {
        CallsignSigningKeyPayload p;
        p.publicKey = pem;
        p.publicKeyFingerprint = fp;
        CPPUNIT_ASSERT(p.validate().empty());
        p.publicKeyFingerprint.clear();
        const std::string error = p.validate();
        CPPUNIT_ASSERT_MESSAGE("a callsignSigningKey_v1 with a key but no fingerprint was accepted",
                               !error.empty());
        CPPUNIT_ASSERT(error.find("publicKeyFingerprint") != std::string::npos);
    }

    // --- payloads carrying only a fingerprint -------------------------------

    {
        QsoSubmissionPayload p;
        p.matchHash = "match-hash";
        p.payload = "encrypted-payload";
        p.keypart = "key-fragment";
        p.signature = "callsign-signature";
        p.publicKeyFingerprint = fp;
        CPPUNIT_ASSERT(p.validate().empty());
        p.publicKeyFingerprint.clear();
        const std::string error = p.validate();
        CPPUNIT_ASSERT_MESSAGE("a qsoSubmission_v1 with no fingerprint was accepted", !error.empty());
        CPPUNIT_ASSERT(error.find("publicKeyFingerprint") != std::string::npos);
    }
    {
        QslPayload p;
        p.qsl = {{"qsoDateUtc", "2026-08-10"}};
        SignedByEntry e;
        e.id = "N_node1";
        e.signature = "node-signature";
        e.publicKeyFingerprint = fp;
        p.signedBy.push_back(e);
        CPPUNIT_ASSERT(p.validate().empty());
        p.signedBy[0].publicKeyFingerprint.clear();
        const std::string error = p.validate();
        CPPUNIT_ASSERT_MESSAGE("a qsl_v1 entry with no fingerprint was accepted",
                               !error.empty());
        CPPUNIT_ASSERT(error.find("publicKeyFingerprint") != std::string::npos);
    }

    // --- the wire form requires the field as well ---------------------------

    // A payload document that omits the field is refused while the frame is
    // decoded, so an implementation that checked the fingerprint only in
    // validate() would still be covered, and one that dropped the field
    // entirely is caught here.  A discovery entry is the exception: its key is
    // optional on the wire because an address-only entry carries no identity
    // at all, so for that type the requirement is validate()'s alone (above).
    const ComponentState state = make_test_state("N_node1");
    {
        NodeHelloPayload p;
        p.id = "N_node1";
        p.userAgent = "dqvn/0.3.0";
        p.listeningOn = {"tcp://1.2.3.4:16230"};
        p.publicKey = pem;
        p.publicKeyFingerprint = fp;
        p.networkParams = dqvn_test::test_network_params();
        nlohmann::json j = p.to_json();
        j.erase("publicKeyFingerprint");
        expect_missing_field_refused(state, "nodeHello_v1", j);
    }
    {
        ClientHelloPayload p;
        p.id = "C_client1";
        p.userAgent = "dqvn/0.3.0";
        p.publicKey = pem;
        p.publicKeyFingerprint = fp;
        nlohmann::json j = p.to_json();
        j.erase("publicKeyFingerprint");
        expect_missing_field_refused(state, "clientHello_v1", j);
    }
    {
        CallsignSigningKeyPayload p;
        p.publicKey = pem;
        p.publicKeyFingerprint = fp;
        nlohmann::json j = p.to_json();
        j.erase("publicKeyFingerprint");
        expect_missing_field_refused(state, "callsignSigningKey_v1", j);
    }
    {
        QsoSubmissionPayload p;
        p.matchHash = "match-hash";
        p.payload = "encrypted-payload";
        p.keypart = "key-fragment";
        p.signature = "callsign-signature";
        p.publicKeyFingerprint = fp;
        nlohmann::json j = p.to_json();
        j.erase("publicKeyFingerprint");
        expect_missing_field_refused(state, "qsoSubmission_v1", j);
    }
    {
        QslPayload p;
        p.qsl = {{"qsoDateUtc", "2026-08-10"}};
        SignedByEntry e;
        e.id = "N_node1";
        e.signature = "node-signature";
        e.publicKeyFingerprint = fp;
        p.signedBy.push_back(e);
        nlohmann::json j = p.to_json();
        j["signedBy"][0].erase("publicKeyFingerprint");
        expect_missing_field_refused(state, "qsl_v1", j);
    }
}

void
MessageIdentitySuite::testHelloPublicKeyAlgorithmPolicyAgreesWithHandshake()
{
    // The hello payload validator and the handshake's key loaders must accept
    // and refuse the same algorithms: a key the validator admits but the
    // signature check then refuses is a hello that dies after it was accepted,
    // and the reverse lets an identity in that the handshake cannot verify
    // against (task 33).  Both now test the parsed key's algorithm() against
    // crypto::kIdentityAlgorithm, so this pins the shared rule and fails if the
    // two ever drift apart.
    //
    // The instruction to change the algorithm is a protocol decision
    // (protocol.md "Identities"); this test does not imply one.
    dqvn::NodeHelloPayload n;
    n.id = "N_node1";
    n.userAgent = "dqvn/0.3.0";
    n.listeningOn = {"tcp://1.2.3.4:16230"};
    n.networkParams = dqvn_test::test_network_params();

    dqvn::ClientHelloPayload c;
    c.id = "C_client1";
    c.userAgent = "dqvn/0.3.0";

    // A valid Ed25519 SPKI PEM is an identity key: both hello types accept it.
    const std::string ed_pem = dqvn_test::test_public_key_pem();
    n.publicKey = ed_pem;
    n.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    c.publicKey = ed_pem;
    c.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    CPPUNIT_ASSERT_MESSAGE("node hello refused a valid Ed25519 key", n.validate().empty());
    CPPUNIT_ASSERT_MESSAGE("client hello refused a valid Ed25519 key", c.validate().empty());

    // A genuine RSA SubjectPublicKeyInfo PEM is well formed and loads, but RSA
    // is not an identity algorithm (it is for LoTW certificates).  Both hello
    // validators must refuse it for its algorithm, not for an unparseable body.
    const std::string rsa_pem =
        dqvn::crypto::RsaKeyPair::generate(2048).public_key_pem();
    n.publicKey = rsa_pem;
    c.publicKey = rsa_pem;
    const std::string n_error = n.validate();
    const std::string c_error = c.validate();
    CPPUNIT_ASSERT_MESSAGE("node hello accepted an RSA identity key", !n_error.empty());
    CPPUNIT_ASSERT_MESSAGE("client hello accepted an RSA identity key", !c_error.empty());
    CPPUNIT_ASSERT_MESSAGE("node hello did not refuse the RSA algorithm: " + n_error,
                           n_error.find("RSA is for LoTW certificates only")
                               != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("client hello did not refuse the RSA algorithm: " + c_error,
                           c_error.find("RSA is for LoTW certificates only")
                               != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("node hello did not say the key parsed: " + n_error,
                           n_error.find("the key is a rsa key") != std::string::npos);

    // The same two refusals reach the message path as ERR_PAYLOAD_INVALID, so
    // every consumer of the validator sees one outcome.
    auto payload = std::make_unique<dqvn::NodeHelloPayload>(n);
    dqvn::Message msg(std::move(payload), make_test_state("N_node1"), "*");
    try {
        msg.validate_without_signature(test_receiver_id(), 3600);
        CPPUNIT_FAIL("a nodeHello_v1 with an RSA publicKey was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_PAYLOAD_INVALID, e.error());
    }

    // And the dispatcher the handshake uses still loads RSA (for a LoTW
    // certificate, elsewhere) so the refusal above is the shared algorithm
    // value's doing, not the loader's inability to read the PEM.
    const std::unique_ptr<dqvn::crypto::KeyPair> loaded =
        dqvn::crypto::KeyPair::load_public_key_pem(rsa_pem);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), loaded->algorithm());
    CPPUNIT_ASSERT(loaded->algorithm() != dqvn::crypto::kIdentityAlgorithm);
}

void
MessageIdentitySuite::testClientHelloPublicKeyMustBeEd25519()
{
    dqvn::ClientHelloPayload p;
    p.id = "C_client1";
    p.userAgent = "dqvn/0.3.0";
    p.publicKey = dqvn_test::test_public_key_pem();
    p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    CPPUNIT_ASSERT(p.validate().empty());

    // The client hello carries an identity key too, so it obeys the same
    // algorithm rule as the node hello.
    p.publicKey.clear();
    CPPUNIT_ASSERT(!p.validate().empty());

    p.publicKey = "not a pem";
    const std::string error = p.validate();
    CPPUNIT_ASSERT(error.find("not a valid Ed25519 public key PEM")
                   != std::string::npos);

    const dqvn::ComponentState state = make_test_state("C_client1");
    auto payload = std::make_unique<dqvn::ClientHelloPayload>(p);
    dqvn::Message msg(std::move(payload), state, "*");
    try {
        msg.validate_without_signature(test_receiver_id(), 3600);
        CPPUNIT_FAIL("a clientHello_v1 with a malformed publicKey was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_PAYLOAD_INVALID, e.error());
    }
}

void
MessageIdentitySuite::testDiscoveryRespRequiresNodeIds()
{
    dqvn::NodeDiscoveryRespPayload p;
    dqvn::NodeInfo n;
    n.listeningOn = {"tcp://1.2.3.4:16230"};
    n.publicKey = dqvn_test::test_public_key_pem();
    n.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    n.id = "N_node1";
    p.nodes.push_back(n);
    CPPUNIT_ASSERT(p.validate().empty());

    // A discovery response advertises nodes, so a client id is refused.
    p.nodes[0].id = "C_client1";
    CPPUNIT_ASSERT(!p.validate().empty());

    // A malformed id is refused as well.
    p.nodes[0].id = "node-1";
    CPPUNIT_ASSERT(!p.validate().empty());
}
