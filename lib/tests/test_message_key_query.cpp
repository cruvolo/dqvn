// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Tests for the key query message codec and protocol rules (T57a1, #107):
// keyReq_v1 and keyResp_v1 validation and round trips, reply classification,
// and the non-empty source-route requirement.

#include <memory>
#include <string>

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include "Message.h"
#include "ProtocolErrors.h"
#include "crypto/P384KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "p384_key_fixtures.h"
#include "test_message_common.h"

using dqvn_test::make_signed_frame;
using dqvn_test::make_test_state;
using dqvn_test::test_public_key_fingerprint;
using dqvn_test::test_public_key_pem;

namespace
{

dqvn::KeyReqPayload
make_valid_node_req()
{
    dqvn::KeyReqPayload payload;
    payload.type = "node";
    payload.reqId = "N_node1";
    return payload;
}

dqvn::KeyRespPayload
make_valid_node_resp()
{
    dqvn::KeyRespPayload payload;
    payload.inResponseTo = "req-1";
    payload.type = "node";
    payload.fingerprint = test_public_key_fingerprint();
    payload.id = "N_node1";
    payload.publicKey = test_public_key_pem();
    return payload;
}

} // namespace

class KeyQueryMessageSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeyQueryMessageSuite);
    CPPUNIT_TEST(testKeyReqValidAndRoundTrip);
    CPPUNIT_TEST(testKeyReqValidationRejects);
    CPPUNIT_TEST(testKeyReqUnknownFieldRejected);
    CPPUNIT_TEST(testKeyRespValidAndRoundTrip);
    CPPUNIT_TEST(testKeyRespValidationRejects);
    CPPUNIT_TEST(testKeyRespUnknownFieldRejected);
    CPPUNIT_TEST(testKeyRespCompressedAndLegacyKeys);
    CPPUNIT_TEST(testReplyMessageTypes);
    CPPUNIT_TEST(testKeyQueryRequiresNonEmptySourceRoute);
    CPPUNIT_TEST_SUITE_END();

public:
    void testKeyReqValidAndRoundTrip();
    void testKeyReqValidationRejects();
    void testKeyReqUnknownFieldRejected();
    void testKeyRespValidAndRoundTrip();
    void testKeyRespValidationRejects();
    void testKeyRespUnknownFieldRejected();
    void testKeyRespCompressedAndLegacyKeys();
    void testReplyMessageTypes();
    void testKeyQueryRequiresNonEmptySourceRoute();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeyQueryMessageSuite);

void
KeyQueryMessageSuite::testKeyReqValidAndRoundTrip()
{
    const dqvn::KeyReqPayload node_id = make_valid_node_req();
    CPPUNIT_ASSERT_EQUAL(std::string(), node_id.validate());
    const nlohmann::json node_json = node_id.to_json();
    CPPUNIT_ASSERT_EQUAL(std::string("node"), node_json.at("type").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("N_node1"), node_json.at("reqId").get<std::string>());
    CPPUNIT_ASSERT(!node_json.contains("reqFingerprint"));

    dqvn::KeyReqPayload node_fp;
    node_fp.type = "node";
    node_fp.reqFingerprint = test_public_key_fingerprint();
    CPPUNIT_ASSERT_EQUAL(std::string(), node_fp.validate());

    dqvn::KeyReqPayload client_id;
    client_id.type = "client";
    client_id.reqId = "C_client1";
    CPPUNIT_ASSERT_EQUAL(std::string(), client_id.validate());

    dqvn::KeyReqPayload callsign_fp;
    callsign_fp.type = "callsign";
    callsign_fp.reqFingerprint = test_public_key_fingerprint();
    CPPUNIT_ASSERT_EQUAL(std::string(), callsign_fp.validate());

    dqvn::KeyReqPayload round_trip;
    round_trip.from_json(node_json);
    CPPUNIT_ASSERT_EQUAL(node_id.type, round_trip.type);
    CPPUNIT_ASSERT_EQUAL(node_id.reqId, round_trip.reqId);
    CPPUNIT_ASSERT_EQUAL(node_id.reqFingerprint, round_trip.reqFingerprint);
}

void
KeyQueryMessageSuite::testKeyReqValidationRejects()
{
    {
        dqvn::KeyReqPayload p;
        p.reqId = "N_node1";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyReqPayload p = make_valid_node_req();
        p.type = "bogus";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyReqPayload p = make_valid_node_req();
        p.reqFingerprint = test_public_key_fingerprint();
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyReqPayload p;
        p.type = "node";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyReqPayload p;
        p.type = "callsign";
        p.reqId = "N_node1";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyReqPayload p;
        p.type = "callsign";
        p.reqFingerprint = "not-a-fingerprint";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyReqPayload p = make_valid_node_req();
        p.reqId = "C_client1";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyReqPayload p;
        p.type = "client";
        p.reqId = "N_node1";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyReqPayload p = make_valid_node_req();
        p.reqId = "n_lower";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyReqPayload p;
        p.type = "node";
        p.reqFingerprint = "short";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
}

void
KeyQueryMessageSuite::testKeyReqUnknownFieldRejected()
{
    dqvn::KeyReqPayload payload = make_valid_node_req();
    nlohmann::json j = payload.to_json();
    j["extra"] = "value";
    try {
        dqvn::KeyReqPayload parsed;
        parsed.from_json(j);
        CPPUNIT_FAIL("keyReq_v1 unknown field was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_PAYLOAD_JSON, e.error());
        CPPUNIT_ASSERT(std::string(e.what()).find("unknown field") != std::string::npos);
    }

    const dqvn::ComponentState state = make_test_state("N_sender1");
    const std::string wire = make_signed_frame(
        state, "keyreq-unknown", "keyReq_v1", j.dump());
    try {
        dqvn::Message::deserialize(wire);
        CPPUNIT_FAIL("keyReq_v1 frame with an unknown field was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_PAYLOAD_JSON, e.error());
    }
}

void
KeyQueryMessageSuite::testKeyRespValidAndRoundTrip()
{
    const dqvn::KeyRespPayload node = make_valid_node_resp();
    CPPUNIT_ASSERT_EQUAL(std::string(), node.validate());

    dqvn::KeyRespPayload node_fp_only = node;
    node_fp_only.id.clear();
    CPPUNIT_ASSERT_EQUAL(std::string(), node_fp_only.validate());

    dqvn::KeyRespPayload callsign = node;
    callsign.type = "callsign";
    callsign.id.clear();
    CPPUNIT_ASSERT_EQUAL(std::string(), callsign.validate());

    dqvn::KeyRespPayload client = node;
    client.type = "client";
    client.id = "C_client1";
    CPPUNIT_ASSERT_EQUAL(std::string(), client.validate());

    const nlohmann::json j = node.to_json();
    dqvn::KeyRespPayload round_trip;
    round_trip.from_json(j);
    CPPUNIT_ASSERT_EQUAL(node.inResponseTo, round_trip.inResponseTo);
    CPPUNIT_ASSERT_EQUAL(node.type, round_trip.type);
    CPPUNIT_ASSERT_EQUAL(node.fingerprint, round_trip.fingerprint);
    CPPUNIT_ASSERT_EQUAL(node.id, round_trip.id);
    CPPUNIT_ASSERT_EQUAL(node.publicKey, round_trip.publicKey);

    const dqvn::ComponentState state = make_test_state("N_origin1");
    auto payload = std::make_unique<dqvn::KeyRespPayload>(node);
    dqvn::Message msg(std::move(payload), state, "N_requester1", 0, {"N_requester1"});
    const dqvn::Message parsed = dqvn::Message::deserialize(msg.serialize());
    CPPUNIT_ASSERT_EQUAL(std::string("keyResp_v1"), parsed.header().msgType);
    const auto& parsed_payload =
        static_cast<const dqvn::KeyRespPayload&>(parsed.payload());
    CPPUNIT_ASSERT_EQUAL(node.fingerprint, parsed_payload.fingerprint);
    CPPUNIT_ASSERT_EQUAL(node.id, parsed_payload.id);
}

void
KeyQueryMessageSuite::testKeyRespValidationRejects()
{
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.inResponseTo.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.inResponseTo = "bad|id";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.type = "bogus";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.type = "callsign";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.id = "C_client1";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.type = "client";
        p.id = "N_node1";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.fingerprint.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.fingerprint = dqvn::crypto::P384KeyPair::generate().fingerprint_wire();
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.publicKey.clear();
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.publicKey = "not a pem";
        CPPUNIT_ASSERT(!p.validate().empty());
    }
    {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        const dqvn::crypto::RsaKeyPair rsa = dqvn::crypto::RsaKeyPair::generate(2048);
        p.publicKey = rsa.public_key_pem();
        p.fingerprint = rsa.fingerprint_wire();
        CPPUNIT_ASSERT(!p.validate().empty());
    }
}

void
KeyQueryMessageSuite::testKeyRespUnknownFieldRejected()
{
    dqvn::KeyRespPayload payload = make_valid_node_resp();
    nlohmann::json j = payload.to_json();
    j["extra"] = "value";
    try {
        dqvn::KeyRespPayload parsed;
        parsed.from_json(j);
        CPPUNIT_FAIL("keyResp_v1 unknown field was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_PAYLOAD_JSON, e.error());
        CPPUNIT_ASSERT(std::string(e.what()).find("unknown field") != std::string::npos);
    }

    const dqvn::ComponentState state = make_test_state("N_origin1");
    const std::string wire = make_signed_frame(
        state, "keyresp-unknown", "keyResp_v1", j.dump());
    try {
        dqvn::Message::deserialize(wire);
        CPPUNIT_FAIL("keyResp_v1 frame with an unknown field was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_PAYLOAD_JSON, e.error());
    }

    nlohmann::json missing = payload.to_json();
    missing.erase("publicKey");
    const std::string missing_wire = make_signed_frame(
        state, "keyresp-missing", "keyResp_v1", missing.dump());
    try {
        dqvn::Message::deserialize(missing_wire);
        CPPUNIT_FAIL("keyResp_v1 frame missing publicKey was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_PAYLOAD_JSON, e.error());
    }
}

// A keyResp_v1 accepts either PEM point encoding of a P-384 key when its
// fingerprint is the normalized 49-byte compressed-point fingerprint, and
// refuses an unsupported X25519 PEM or an RSA key.
void
KeyQueryMessageSuite::testKeyRespCompressedAndLegacyKeys()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string uncompressed_pem = key.public_key_pem();
    const std::string compressed_pem =
        dqvn_test::p384_compressed_public_pem(key);
    const std::string fingerprint = key.fingerprint_wire();
    CPPUNIT_ASSERT(uncompressed_pem != compressed_pem);

    for (const std::string& pem : {uncompressed_pem, compressed_pem}) {
        dqvn::KeyRespPayload p = make_valid_node_resp();
        p.publicKey = pem;
        p.fingerprint = fingerprint;
        CPPUNIT_ASSERT(p.validate().empty());
    }

    dqvn::KeyRespPayload unsupported = make_valid_node_resp();
    unsupported.publicKey = dqvn_test::unsupported_x25519_public_pem();
    unsupported.fingerprint = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(32, 0x77));
    CPPUNIT_ASSERT(unsupported.validate().find("not a valid P-384 public key PEM")
                   != std::string::npos);

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::generate(2048);
    dqvn::KeyRespPayload rsa_resp = make_valid_node_resp();
    rsa_resp.publicKey = rsa.public_key_pem();
    rsa_resp.fingerprint = rsa.fingerprint_wire();
    CPPUNIT_ASSERT(rsa_resp.validate().find("RSA is for LoTW certificates only")
                   != std::string::npos);

    // keyReq_v1 carries only a fingerprint; it validates the P-384 normalized
    // fingerprint shape for every key type.
    for (const char* type : {"node", "client", "callsign"}) {
        dqvn::KeyReqPayload req;
        req.type = type;
        req.reqFingerprint = fingerprint;
        CPPUNIT_ASSERT(req.validate().empty());
    }
}

void
KeyQueryMessageSuite::testReplyMessageTypes()
{
    CPPUNIT_ASSERT(dqvn::is_reply_message_type("error_v1"));
    CPPUNIT_ASSERT(dqvn::is_reply_message_type("nodeDiscoveryResp_v1"));
    CPPUNIT_ASSERT(dqvn::is_reply_message_type("subscribeResp_v1"));
    CPPUNIT_ASSERT(dqvn::is_reply_message_type("submissionsSyncResp_v1"));
    CPPUNIT_ASSERT(dqvn::is_reply_message_type("keyResp_v1"));

    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("nodeHello_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("clientHello_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("ping_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("pong_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("goodbye_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("nodeDiscoveryReq_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("subscribeReq_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("submissionsSyncReq_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("callsignSigningKey_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("qsoSubmission_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("qsoSubmissionAck_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("qsl_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("keyReq_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("Resp_v1"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("keyResp_v"));
    CPPUNIT_ASSERT(!dqvn::is_reply_message_type("keyResp_v1x"));
}

void
KeyQueryMessageSuite::testKeyQueryRequiresNonEmptySourceRoute()
{
    const dqvn::ComponentState sender = make_test_state("N_sender1");

    for (const std::string type : {"keyReq_v1", "keyResp_v1"}) {
        std::unique_ptr<dqvn::MsgPayload> payload;
        if (type == "keyReq_v1")
            payload = std::make_unique<dqvn::KeyReqPayload>(make_valid_node_req());
        else
            payload = std::make_unique<dqvn::KeyRespPayload>(make_valid_node_resp());

        dqvn::Message empty_route(
            std::move(payload), sender, "N_origin1", 0, {});
        try {
            empty_route.validate_outgoing(sender.id(), sender.keypair().get(), 3600);
            CPPUNIT_FAIL(type + " with an empty sourceRoute was accepted");
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(dqvn::ERR_ROUTE_INVALID, e.error());
            CPPUNIT_ASSERT(std::string(e.what()).find("non-empty sourceRoute")
                           != std::string::npos);
        }
    }

    auto payload = std::make_unique<dqvn::KeyReqPayload>(make_valid_node_req());
    dqvn::Message routed(
        std::move(payload), sender, "N_origin1", 0, {"N_origin1"});
    CPPUNIT_ASSERT_NO_THROW(
        routed.validate_outgoing(sender.id(), sender.keypair().get(), 3600));
    CPPUNIT_ASSERT_NO_THROW(
        routed.validate_incoming(*sender.keypair(), "N_origin1", 3600, sender.id()));
}
