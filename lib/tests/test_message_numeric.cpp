// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Numeric JSON field tests for dqvn::Message and its payload classes.
//
// Every numeric field on the wire is read through require_integer(), which
// insists on a JSON integer and a value that fits the C++ type.  nlohmann's
// get<T>() is not a checked conversion: for a number_float it performs a bare
// static_cast to T, truncating a fractional value, wrapping a negative value
// into an unsigned type, and invoking undefined behavior (UBSan
// float-cast-overflow) for a value outside T's range -- and it throws nothing,
// so the try/catch blocks around the callers never saw it.  These tests pin
// the replacement behavior: a float, an out-of-range integer, and a missing
// required field are each refused with the right protocol error.
//
// The wire-format and validation suites live in test_dqvn.cpp; the shared
// frame/state helpers are in test_message_common.h.

#include <cstdint>
#include <limits>
#include <memory>
#include <string>

#include "ComponentState.h"
#include "Message.h"
#include "ProtocolErrors.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include "test_message_common.h"

using dqvn_test::make_signed_frame;
using dqvn_test::make_test_state;

class MessageNumericSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageNumericSuite);
    CPPUNIT_TEST(testHeaderNumericFieldsRejectFloats);
    CPPUNIT_TEST(testHeaderNumericFieldsRangeChecked);
    CPPUNIT_TEST(testHeaderNumericFieldsMissing);
    CPPUNIT_TEST(testPayloadNumericFieldsRejectFloats);
    CPPUNIT_TEST(testPayloadIntegerFieldsRangeChecked);
    CPPUNIT_TEST(testSubscribeAfterKeepsFullWidth);
    CPPUNIT_TEST(testPayloadNumericFieldMissing);
    CPPUNIT_TEST_SUITE_END();

public:
    void testHeaderNumericFieldsRejectFloats();
    void testHeaderNumericFieldsRangeChecked();
    void testHeaderNumericFieldsMissing();
    void testPayloadNumericFieldsRejectFloats();
    void testPayloadIntegerFieldsRangeChecked();
    void testSubscribeAfterKeepsFullWidth();
    void testPayloadNumericFieldMissing();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageNumericSuite);

// A minimal well-formed ping_v1 frame, as a JSON object, for the numeric
// header tests: only the field under test is changed afterwards.  The payload
// is a valid ping_v1 (base64 of {"id":1}) so that payload validation cannot be
// what rejects a frame here.
static nlohmann::json
numeric_test_header()
{
    return nlohmann::json::parse(
        R"({"msgId":"x","msgType":"ping_v1","src":"a","dest":"*",)"
        R"("issuedAt":1725300000,"nonce":"ABCD1234EFGH5678","ttl":1,)"
        R"("payload":"eyJpZCI6MX0","signature":"x"})");
}

void
MessageNumericSuite::testHeaderNumericFieldsRejectFloats()
{
    using namespace dqvn;

    // One header field at a time, each replaced by a float.  The base frame is
    // otherwise well formed, so what rejects it is the field under test and
    // nothing else.
    struct FieldCase
    {
        const char* field;
        const char* value;
    };
    const FieldCase cases[] = {
        {"issuedAt", "1725300000.5"},   // fractional
        {"issuedAt", "1.7253e9"},       // whole, but still a float
        {"ttl", "1.0"},
        {"expiresAt", "1725303600.25"},
    };

    for (const FieldCase& c : cases) {
        nlohmann::json j = numeric_test_header();
        j[c.field] = nlohmann::json::parse(c.value);

        try {
            Message::deserialize(j.dump());
            CPPUNIT_FAIL(std::string("float value for header field \"")
                         + c.field + "\" was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
            CPPUNIT_ASSERT_EQUAL(5, e.error_num());
            CPPUNIT_ASSERT(std::string(e.what()).find(c.field) != std::string::npos);
        }
    }

    // The unchanged frame parses, so the cases above are rejected for the
    // value's type and not for the frame's construction.
    CPPUNIT_ASSERT_NO_THROW(Message::deserialize(numeric_test_header().dump()));
}

// A numeric header field whose integer value cannot be held by its C++ type is
// refused rather than silently narrowed or wrapped.  The reported cases:
// ttl 4294967297 narrowed to 1 (sneaking past the "ttl > 0" check), and a
// negative value read into the unsigned ping id became 18446744073709551611.
void
MessageNumericSuite::testHeaderNumericFieldsRangeChecked()
{
    using namespace dqvn;

    // ttl is an int: one past INT_MAX must not wrap to a small positive value.
    const char* ttl_cases[] = {
        "4294967297",                    // the reported value: narrowed to 1
        "2147483648",                    // INT_MAX + 1
        "9223372036854775807",           // INT64_MAX
        "18446744073709551615",          // UINT64_MAX
    };
    for (const char* value : ttl_cases) {
        nlohmann::json j = numeric_test_header();
        j["ttl"] = nlohmann::json::parse(value);
        try {
            Message::deserialize(j.dump());
            CPPUNIT_FAIL(std::string("ttl ") + value + " was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
        }
    }

    // issuedAt is an int64_t: its whole range is valid, so the maximum must
    // round-trip rather than be refused as out of range.
    {
        nlohmann::json j = numeric_test_header();
        j["issuedAt"] = std::numeric_limits<int64_t>::max();
        const Message parsed = Message::deserialize(j.dump());
        CPPUNIT_ASSERT_EQUAL(std::numeric_limits<int64_t>::max(),
                             parsed.header().issuedAt);
    }

    // A value beyond int64 is refused: UINT64_MAX cannot be an issuedAt.
    {
        nlohmann::json j = numeric_test_header();
        j["issuedAt"] = std::numeric_limits<uint64_t>::max();
        try {
            Message::deserialize(j.dump());
            CPPUNIT_FAIL("issuedAt UINT64_MAX was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
            CPPUNIT_ASSERT(std::string(e.what()).find("issuedAt")
                           != std::string::npos);
        }
    }

    // expiresAt is likewise an int64_t with the full range available.
    {
        nlohmann::json j = numeric_test_header();
        j["expiresAt"] = -1;
        const Message parsed = Message::deserialize(j.dump());
        CPPUNIT_ASSERT_EQUAL(int64_t(-1), parsed.header().expiresAt);
    }
}

// A required numeric header field that is absent is reported as a missing
// field, preserving the error number callers already rely on.
void
MessageNumericSuite::testHeaderNumericFieldsMissing()
{
    using namespace dqvn;

    // A required field absent, or explicitly null (which is absent too).
    struct MissingCase
    {
        const char* field;
        bool as_null;
    };
    const MissingCase cases[] = {
        {"ttl", false},
        {"issuedAt", false},
        {"issuedAt", true},
    };

    for (const MissingCase& c : cases) {
        nlohmann::json j = numeric_test_header();
        if (c.as_null)
            j[c.field] = nullptr;
        else
            j.erase(c.field);

        const std::string label = std::string(c.field)
            + (c.as_null ? " null" : " absent");
        try {
            Message::deserialize(j.dump());
            CPPUNIT_FAIL(label + " was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_MISSING_HEADER_FIELD, e.error());
            CPPUNIT_ASSERT_EQUAL(4, e.error_num());
            CPPUNIT_ASSERT_MESSAGE(label,
                std::string(e.what()).find(c.field) != std::string::npos);
        }
    }
}

// The payload numeric fields get the same treatment: a float is refused rather
// than truncated, so a ping id or errorNum cannot be silently reinterpreted.
void
MessageNumericSuite::testPayloadNumericFieldsRejectFloats()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("node-num-float");

    struct PayloadCase
    {
        const char* msg_type;
        const char* json;      // the payload with a float for `field`
        const char* integer;   // the same payload with an integer for `field`
        const char* field;     // named in the error detail
    };
    const PayloadCase cases[] = {
        {"ping_v1", R"({"id":1.5})", R"({"id":1})", "id"},
        {"pong_v1", R"({"id":2.0})", R"({"id":2})", "id"},
        // 1e30 is the UBSan float-cast-overflow case.
        {"ping_v1", R"({"id":1e30})", R"({"id":1})", "id"},
        {"error_v1",
         R"({"origin":"n","errorNum":5.5,"errorMsg":"x"})",
         R"({"origin":"n","errorNum":5,"errorMsg":"x"})", "errorNum"},
        {"subscribeReq_v1",
         R"({"callsigns":["K1ABC"],"after":1.5})",
         R"({"callsigns":["K1ABC"],"after":1})", "after"},
        {"qso_v1",
         R"({"hashedQsoVariants":[{"matchHash":"h","version":1.5,"payload":"p","keypart":"k"}],)"
         R"("signature":"s","publicKey":"k"})",
         R"({"hashedQsoVariants":[{"matchHash":"h","version":1,"payload":"p","keypart":"k"}],)"
         R"("signature":"s","publicKey":"k"})", "version"},
    };

    for (const PayloadCase& c : cases) {
        const std::string wire =
            make_signed_frame(state, "num-float", c.msg_type, c.json);
        try {
            Message::deserialize(wire);
            CPPUNIT_FAIL(std::string("float value for ") + c.msg_type
                         + " field \"" + c.field + "\" was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
            CPPUNIT_ASSERT(std::string(e.what()).find(c.field) != std::string::npos);
        }

        // The integer spelling of the same payload parses, so the rejection
        // above is about the value's type alone -- not the field's presence,
        // the frame's construction, or the signature.
        const std::string int_wire =
            make_signed_frame(state, "num-int", c.msg_type, c.integer);
        CPPUNIT_ASSERT_NO_THROW(Message::deserialize(int_wire));
    }
}

// An integer payload field whose value does not fit its C++ type is refused.
// The reported case: {"id":-5} on a ping became the unsigned
// 18446744073709551611, an id no legitimate pong could ever name.
void
MessageNumericSuite::testPayloadIntegerFieldsRangeChecked()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("node-num-range");

    // A negative ping/pong id can never match a generated one (a counter
    // starting at 1), so it must be refused rather than wrapped.
    const char* bad_ping_ids[] = {"-5", "-1", "18446744073709551616"};
    for (const char* value : bad_ping_ids) {
        const std::string json = std::string("{\"id\":") + value + "}";
        for (const char* msg_type : {"ping_v1", "pong_v1"}) {
            const std::string wire =
                make_signed_frame(state, "num-range", msg_type, json);
            try {
                Message::deserialize(wire);
                CPPUNIT_FAIL(std::string(msg_type) + " id " + value
                             + " was accepted");
            } catch (const ProtocolException& e) {
                CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
                CPPUNIT_ASSERT(std::string(e.what()).find("id")
                               != std::string::npos);
            }
        }
    }

    // The bounds of uint64_t itself are in range and must be accepted.
    const std::string max_json =
        "{\"id\":" + std::to_string(std::numeric_limits<uint64_t>::max()) + "}";
    const Message max_parsed = Message::deserialize(
        make_signed_frame(state, "num-range-max", "ping_v1", max_json));
    CPPUNIT_ASSERT_EQUAL(
        std::numeric_limits<uint64_t>::max(),
        dynamic_cast<const PingPayload&>(max_parsed.payload()).id);

    // Zero is a valid id on the wire (it means "no ping outstanding" locally),
    // so it must parse.
    const Message zero = Message::deserialize(
        make_signed_frame(state, "num-range-zero", "ping_v1", R"({"id":0})"));
    CPPUNIT_ASSERT_EQUAL(uint64_t(0),
                         dynamic_cast<const PingPayload&>(zero.payload()).id);

    // errorNum is an int: one past INT_MAX must not wrap negative, which the
    // "errorNum must be non-zero" check would not have caught on its own.
    const std::string big_errnum =
        R"({"origin":"n","errorNum":4294967297,"errorMsg":"x"})";
    try {
        Message::deserialize(
            make_signed_frame(state, "num-range-err", "error_v1", big_errnum));
        CPPUNIT_FAIL("errorNum 4294967297 was accepted");
    } catch (const ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
        CPPUNIT_ASSERT(std::string(e.what()).find("errorNum")
                       != std::string::npos);
    }
}

// subscribeReq_v1's "after" is a unix timestamp held in an int64_t.  It was
// read through an int, so a value past 2038 narrowed silently; the full width
// is now preserved in both directions.
void
MessageNumericSuite::testSubscribeAfterKeepsFullWidth()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("node-after-width");

    // A post-2038 timestamp that does not fit an int.
    const int64_t beyond_2038 = 3000000000LL;   // 2065-01-24
    const std::string json =
        std::string(R"({"callsigns":["K1ABC"],"after":)")
        + std::to_string(beyond_2038) + "}";

    const Message parsed = Message::deserialize(
        make_signed_frame(state, "after-width", "subscribeReq_v1", json));
    const auto& p = dynamic_cast<const SubscribeReqPayload&>(parsed.payload());
    CPPUNIT_ASSERT_EQUAL(beyond_2038, p.after);

    // A negative "after" is still representable and must survive unchanged
    // (validate() does not constrain the field).
    const std::string neg_json = R"({"callsigns":["K1ABC"],"after":-1})";
    const Message neg = Message::deserialize(
        make_signed_frame(state, "after-neg", "subscribeReq_v1", neg_json));
    CPPUNIT_ASSERT_EQUAL(int64_t(-1),
                         dynamic_cast<const SubscribeReqPayload&>(neg.payload()).after);

    // A float is refused, as for every other numeric field.
    const std::string float_json = R"({"callsigns":["K1ABC"],"after":1.5})";
    try {
        Message::deserialize(
            make_signed_frame(state, "after-float", "subscribeReq_v1", float_json));
        CPPUNIT_FAIL("a float \"after\" was accepted");
    } catch (const ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(ERR_BAD_FIELD, e.error());
    }
}

// A required numeric payload field that is absent is reported as a bad
// payload, matching the error the payload scope already used for a malformed
// payload object.
void
MessageNumericSuite::testPayloadNumericFieldMissing()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("node-num-missing");

    const std::string wire =
        make_signed_frame(state, "num-missing", "ping_v1", R"({})");
    try {
        Message::deserialize(wire);
        CPPUNIT_FAIL("a ping_v1 with no id was accepted");
    } catch (const ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(ERR_BAD_PAYLOAD_JSON, e.error());
        CPPUNIT_ASSERT_EQUAL(3, e.error_num());
        CPPUNIT_ASSERT(std::string(e.what()).find("id") != std::string::npos);
    }
}

