// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only
//
// The signature field is attacker-controlled: it arrives directly off the wire.
// These tests pin the *error taxonomy* of a message whose signature cannot be
// decoded or does not verify: it must be reported as a numbered protocol error
// (ERR_SIGNATURE_MISMATCH) by Message::verify()/validate_incoming(), never as a
// bare standard exception that a dispatching caller would classify as
// ERR_INTERNAL.  A malformed payload field, by contrast, keeps reporting
// ERR_BAD_PAYLOAD_ENCODING from deserialize().

#include <cppunit/extensions/HelperMacros.h>

#include <string>

#include "Message.h"
#include "ProtocolErrors.h"

#include "test_message_common.h"

// Classify how a dispatching caller would report a rejected message.  The real
// catch chain is node/src/PeerConnection.cpp and
// lib/src/OutboundConnectionManager.cpp: a ProtocolException is answered with
// its own error number, and any other standard exception as ERR_INTERNAL.
// Reproducing that chain here is what makes the regression visible -- before
// the fix a malformed signature escaped Message::verify() as a bare
// std::invalid_argument and landed in the ERR_INTERNAL branch.
static int
dispatch_error_num(const dqvn::Message& msg,
                   const dqvn::crypto::KeyPair& key,
                   const std::string& from_id)
{
    try {
        msg.validate_incoming(key, dqvn_test::test_receiver_id(), 3600, from_id);
    } catch (const dqvn::ProtocolException& e) {
        return e.error_num();
    } catch (const std::exception&) {
        return dqvn::ERR_INTERNAL;
    }
    return -1; // the message was accepted
}

// ---------------------------------------------------------------------------
// MessageSignatureSuite
// ---------------------------------------------------------------------------

class MessageSignatureSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageSignatureSuite);
    CPPUNIT_TEST(testMalformedSignatureReportsSignatureMismatch);
    CPPUNIT_TEST(testVerifyMalformedSignatureThrowsNumberedError);
    CPPUNIT_TEST(testValidBase64WrongKeyStillReportsMismatch);
    CPPUNIT_TEST(testMalformedPayloadReportsBadPayloadEncoding);
    CPPUNIT_TEST_SUITE_END();

public:
    void testMalformedSignatureReportsSignatureMismatch();
    void testVerifyMalformedSignatureThrowsNumberedError();
    void testValidBase64WrongKeyStillReportsMismatch();
    void testMalformedPayloadReportsBadPayloadEncoding();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageSignatureSuite);

void
MessageSignatureSuite::testMalformedSignatureReportsSignatureMismatch()
{
    // A frame whose signature is not valid base64 must be reported with the
    // signature error number, not as an internal error.
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_node1");
    dqvn::Message msg = dqvn::Message::deserialize(
        dqvn_test::make_signed_frame(state, "sig-bad", "ping_v1", R"({"id":1})"));
    msg.header_mutable().signature = "!!!!";

    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SIGNATURE_MISMATCH),
                         dispatch_error_num(msg, *state.keypair(), state.id()));
}

void
MessageSignatureSuite::testVerifyMalformedSignatureThrowsNumberedError()
{
    // verify() itself must throw a ProtocolException carrying
    // ERR_SIGNATURE_MISMATCH.  A bare std::invalid_argument would not be caught
    // as a ProtocolException, so this pins the numbered type, not merely the
    // fact that something was thrown.
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_node1");
    dqvn::Message msg = dqvn::Message::deserialize(
        dqvn_test::make_signed_frame(state, "sig-numbered", "ping_v1", R"({"id":1})"));
    msg.header_mutable().signature = "not base64!";

    try {
        msg.verify(*state.keypair());
        CPPUNIT_FAIL("verify() accepted a signature that is not valid base64");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_SIGNATURE_MISMATCH, e.error());
        // The detail must say why, so the failure is debuggable from the log.
        CPPUNIT_ASSERT(std::string(e.what()).find("not valid base64")
                       != std::string::npos);
    }
}

void
MessageSignatureSuite::testValidBase64WrongKeyStillReportsMismatch()
{
    // The unchanged path: a well-formed signature made with another key is a
    // plain mismatch, reported with the same number.  This guards against the
    // normalization accidentally turning a false return into something else.
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_node1");
    const dqvn::ComponentState other = dqvn_test::make_test_state("N_other1");
    const dqvn::Message msg = dqvn::Message::deserialize(
        dqvn_test::make_signed_frame(state, "sig-wrongkey", "ping_v1", R"({"id":1})"));

    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SIGNATURE_MISMATCH),
                         dispatch_error_num(msg, *other.keypair(), state.id()));
}

void
MessageSignatureSuite::testMalformedPayloadReportsBadPayloadEncoding()
{
    // The payload field keeps its own error number, and the detail now names
    // the underlying reason rather than only the field.
    const std::string frame =
        R"({"msgId":"p1","msgType":"ping_v1","src":"N_node1","dest":"*",)"
        R"("seenBy":["N_node1"],"issuedAt":1000,"nonce":"AAAA","ttl":1,)"
        R"("payload":"!!!!","signature":"AAAA"})";

    try {
        dqvn::Message::deserialize(frame);
        CPPUNIT_FAIL("deserialize() accepted a payload that is not valid base64");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_PAYLOAD_ENCODING, e.error());
        CPPUNIT_ASSERT(std::string(e.what()).find("invalid character")
                       != std::string::npos);
    }
}
