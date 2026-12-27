// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Frame-level decoding tests for dqvn::Message::deserialize().
//
// The outer frame and the decoded payload are two scopes with two errors:
// a frame that cannot be parsed as a single JSON object is ERR_BAD_FRAME (7),
// because the peer needs to know its frame was unusable, while a frame that
// parses but carries a bad payload document is ERR_BAD_PAYLOAD_JSON (3).  A
// repeated key has its own error (ERR_DUPE_JSON_KEY, 6) in either scope.
// These tests pin the boundary, which the audit item found blurred: every
// failure used to be reported as code 3.  protocol.md, "Framing", states the
// same rule.
//
// The shared frame/state helpers are in test_message_common.h.  The wire
// format and validation suites proper live in test_dqvn.cpp.

#include <cstdint>
#include <string>
#include <vector>

#include "ComponentState.h"
#include "Message.h"
#include "ProtocolErrors.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include "test_message_common.h"

using dqvn_test::make_signed_frame;
using dqvn_test::make_test_state;

namespace
{

// Assert that `frame` is refused with exactly `err`, including its wire
// number.  `what` names the input for the failure message.
void
expect_frame_error(const std::string& frame,
                   dqvn::ProtocolError err,
                   const std::string& what)
{
    try {
        dqvn::Message::deserialize(frame);
        CPPUNIT_FAIL("frame was accepted: " + what);
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL_MESSAGE(what, int(err), e.error_num());
    }
}

// A frame that is one valid JSON value, for the cases that test what the
// payload scope does after the frame scope has accepted it.  The caller gives
// the payload bytes verbatim; they are what the signature covers.
std::string
frame_with_payload(const dqvn::ComponentState& state,
                   const std::string& msg_id,
                   const std::string& payload_json,
                   const std::string& msg_type = "ping_v1")
{
    return make_signed_frame(state, msg_id, msg_type, payload_json);
}

} // namespace

class MessageFramingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageFramingSuite);
    CPPUNIT_TEST(testUnparseableFrames);
    CPPUNIT_TEST(testNonObjectDocuments);
    CPPUNIT_TEST(testTrailingAndLeadingData);
    CPPUNIT_TEST(testEmptyObjectIsNotAFramingError);
    CPPUNIT_TEST(testDuplicateHeaderKeyIsNotAFramingError);
    CPPUNIT_TEST(testDuplicatePayloadKey);
    CPPUNIT_TEST(testPayloadParseErrorStaysPayloadError);
    CPPUNIT_TEST(testNonObjectPayloadDocumentIsRecognized);
    CPPUNIT_TEST(testTypedPayloadFieldErrors);
    CPPUNIT_TEST(testOverlongCallsignPayloadRejected);
    CPPUNIT_TEST(testValidFrameIsAccepted);
    CPPUNIT_TEST_SUITE_END();

public:
    void testUnparseableFrames();
    void testNonObjectDocuments();
    void testTrailingAndLeadingData();
    void testEmptyObjectIsNotAFramingError();
    void testDuplicateHeaderKeyIsNotAFramingError();
    void testDuplicatePayloadKey();
    void testPayloadParseErrorStaysPayloadError();
    void testNonObjectPayloadDocumentIsRecognized();
    void testTypedPayloadFieldErrors();
    void testOverlongCallsignPayloadRejected();
    void testValidFrameIsAccepted();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageFramingSuite);

void
MessageFramingSuite::testUnparseableFrames()
{
    using namespace dqvn;

    // Inputs from which no JSON value can be read at all.  Each is a framing
    // violation: the connection cannot be resynchronized on a line the peer
    // did not intend as a frame, and the reply the peer needs is "your frame
    // did not parse", not "your payload is not valid JSON".
    const std::vector<std::string> cases = {
        "",                                       // an empty line (CR already stripped)
        "   \t  ",                                // whitespace only
        "not json",                               // a bare word
        "{\"msgId\":\"x\"",                       // truncated object
        "{\"msgId\":\"x\",}",                     // trailing comma
        std::string("{\"msgId\":\"\xFF\xFE\"}"),  // invalid UTF-8 inside a string
        std::string("\x01\x02\x03"),              // binary garbage
    };

    for (const std::string& frame : cases)
        expect_frame_error(frame, ERR_BAD_FRAME, "unparseable frame \"" + frame + "\"");
}

void
MessageFramingSuite::testNonObjectDocuments()
{
    using namespace dqvn;

    // A JSON document that parses but is not an object is still a framing
    // violation: the protocol defines a message as a single JSON object, and a
    // peer that sent an array or a number did not send a message.
    const std::vector<std::string> cases = {
        "[]",
        "[1,2]",
        "[\"msgId\"]",
        "\"x\"",
        "1",
        "-0.5",
        "null",
        "true",
        "false",
    };

    for (const std::string& frame : cases)
        expect_frame_error(frame, ERR_BAD_FRAME, "non-object frame \"" + frame + "\"");
}

void
MessageFramingSuite::testTrailingAndLeadingData()
{
    using namespace dqvn;

    // Exactly one JSON value is allowed in a frame.  Anything before or after
    // it is a framing violation, so the receiver cannot choose between two
    // documents or act on a value that another implementation would read
    // differently.
    const std::vector<std::string> cases = {
        "{\"msgId\":\"x\"}{\"msgId\":\"y\"}",     // two objects, no separator
        "{}\n{}",                                 // two lines worth of values
        "x{}",                                    // leading garbage
        "{}x",                                    // trailing garbage
    };

    for (const std::string& frame : cases)
        expect_frame_error(frame, ERR_BAD_FRAME, "extra data frame " + frame);

    // Whitespace around the single value is part of JSON, so a padded object
    // is not a framing error; it fails later as an object missing header
    // fields.
    expect_frame_error(" {} ", ERR_MISSING_HEADER_FIELD,
                       "whitespace-padded empty object");
}

void
MessageFramingSuite::testEmptyObjectIsNotAFramingError()
{
    using namespace dqvn;

    // An object with no header fields parses as a frame; what is wrong with it
    // is content, and code 4 says so.  This is the boundary the framing check
    // must not swallow.
    expect_frame_error("{}", ERR_MISSING_HEADER_FIELD, "empty object");
}

void
MessageFramingSuite::testDuplicateHeaderKeyIsNotAFramingError()
{
    using namespace dqvn;

    // A repeated key parses as JSON; the ambiguity it creates has its own
    // error (6) and is not a framing violation.  The check is on the object's
    // keys, not on a known field list.
    const std::string frame =
        R"({"msgId":"x","msgType":"ping_v1","src":"a",)"
        R"("dest":"VICTIM","dest":"*",)"
        R"("issuedAt":1725300000,"nonce":"ABCD1234EFGH5678","ttl":1,)"
        R"("payload":"eyJpZCI6MX0","signature":"x"})";
    expect_frame_error(frame, ERR_DUPE_JSON_KEY, "duplicate header key");
}

void
MessageFramingSuite::testDuplicatePayloadKey()
{
    using namespace dqvn;

    // The payload scope has the same duplicate-key rule and its own error; a
    // duplicate inside the decoded payload is not a frame failure and must not
    // become one.
    const ComponentState state = make_test_state("N_dupepayload");
    const std::string frame = frame_with_payload(
        state, "dupe-payload", R"({"id":1,"id":2})");
    expect_frame_error(frame, ERR_DUPE_JSON_KEY, "duplicate payload key");
}

void
MessageFramingSuite::testPayloadParseErrorStaysPayloadError()
{
    using namespace dqvn;

    // The frame parsed and its payload field decoded, so the payload scope
    // reports what is wrong with the decoded document: code 3, not code 7.
    // This is the distinction the framing code must preserve.
    const ComponentState state = make_test_state("N_badpayload");

    const std::vector<std::string> payload_docs = {
        "not json",   // not JSON at all
        "{\"id\":",   // truncated
        "[]",         // JSON, but not the object a payload must be
        "[1,2]",      // JSON array of other values
        "\"x\"",      // JSON string
        "1",          // JSON number
        "-0.5",       // JSON number
        "null",       // JSON null
        "true",       // JSON boolean
        "false",      // JSON boolean
        "{}",         // an object missing the required field
    };

    for (const std::string& doc : payload_docs) {
        const std::string frame = frame_with_payload(state, "bad-payload", doc);
        expect_frame_error(frame, ERR_BAD_PAYLOAD_JSON, "payload document \"" + doc + "\"");
    }
}

void
MessageFramingSuite::testNonObjectPayloadDocumentIsRecognized()
{
    using namespace dqvn;

    // The shape check runs in deserialize() before any payload class reads a
    // field, so it answers the same way for a typed payload as for ping_v1.
    // The detail names the rule, which distinguishes this refusal from a
    // field-level type error (5), and is what pins the check itself rather
    // than a downstream from_json() failure.
    const ComponentState state = make_test_state("N_payloadshape");

    const std::vector<std::string> docs = {
        "[]",
        "[1,2]",
        "\"x\"",
        "1",
        "-0.5",
        "null",
        "true",
        "false",
    };

    for (const std::string& doc : docs) {
        const std::string frame =
            frame_with_payload(state, "shape", doc, "nodeHello_v1");
        try {
            Message::deserialize(frame);
            CPPUNIT_FAIL("non-object nodeHello payload was accepted: " + doc);
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL_MESSAGE(doc, int(ERR_BAD_PAYLOAD_JSON), e.error_num());
            CPPUNIT_ASSERT_MESSAGE(
                doc,
                std::string(e.what()).find("payload document is not a JSON object") != std::string::npos);
        }
    }
}

void
MessageFramingSuite::testTypedPayloadFieldErrors()
{
    using namespace dqvn;

    // The shape check must not swallow the field-level distinction: an object
    // that is missing a required field is not a valid payload document (3),
    // while a required field present with the wrong JSON type is a bad field
    // (5).  nodeHello_v1 reads its fields with j.at(), which is the case the
    // audit named.
    const ComponentState state = make_test_state("N_typedhello");

    expect_frame_error(frame_with_payload(state, "hello-missing", R"({"userAgent":"x"})", "nodeHello_v1"),
                       ERR_BAD_PAYLOAD_JSON,
                       "nodeHello payload missing \"id\"");
    expect_frame_error(frame_with_payload(state,
                                          "hello-type",
                                          R"({"id":1,"userAgent":"x","listeningOn":[],"publicKey":"x"})",
                                          "nodeHello_v1"),
                       ERR_BAD_FIELD,
                       "nodeHello payload \"id\" is a number");
}

void
MessageFramingSuite::testOverlongCallsignPayloadRejected()
{
    using namespace dqvn;

    // The gh issue #119 reproduction: a qsl_v1 payload whose call1.callsign is
    // 12,000 repeated "A/" segments (about 32 KiB in the frame) must fail
    // with a normal payload error rather than crashing in std::regex_match().
    const ComponentState state = make_test_state("N_overlongcall");
    std::string overlong;
    overlong.reserve(24002);
    for (int i = 0; i < 12000; ++i)
        overlong += "A/";
    overlong += "1";
    const std::string id =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0));
    const std::string payload =
        "{\"id\":\"" + id + "\",\"qsl\":{\"qsoDateUtc\":\"2026-04-10\","
        "\"call1\":{\"callsign\":\"" + overlong + "\","
        "\"band\":\"40m\",\"mode\":\"FT8\",\"revision\":0,"
        "\"awards\":{}},\"call2\":{\"callsign\":\"K1ABC\","
        "\"band\":\"40m\",\"mode\":\"FT8\",\"revision\":0,"
        "\"awards\":{}}},\"signedBy\":[]}";
    const std::string frame =
        frame_with_payload(state, "overlong-call", payload, "qsl_v1");
    try {
        Message::deserialize(frame);
        CPPUNIT_FAIL("overlong callsign payload was accepted");
    } catch (const ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(int(ERR_BAD_PAYLOAD_JSON), e.error_num());
        CPPUNIT_ASSERT(std::string(e.what()).find("invalid_callsign") != std::string::npos);
        CPPUNIT_ASSERT(std::string(e.what()).find("qsl.call1.callsign") != std::string::npos);
    }
}

void
MessageFramingSuite::testValidFrameIsAccepted()
{
    using namespace dqvn;

    // The control case: a valid frame is accepted, and the trailing LF that
    // Message::serialize() appends is tolerated.  Without this, every refusal
    // above could be explained by the frame builders rather than by the rule
    // under test.
    const ComponentState state = make_test_state("N_validframe");
    const std::string frame =
        frame_with_payload(state, "valid-frame", R"({"id":7})");

    const Message parsed = Message::deserialize(frame);
    CPPUNIT_ASSERT_EQUAL(std::string("ping_v1"), parsed.header().msgType);
    CPPUNIT_ASSERT_EQUAL(std::string("valid-frame"), parsed.header().msgId);

    const Message round_trip = Message::deserialize(parsed.serialize());
    CPPUNIT_ASSERT_EQUAL(parsed.header().msgId, round_trip.header().msgId);
}
