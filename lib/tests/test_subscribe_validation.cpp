// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Callsign pattern helpers and subscribeReq_v1 / subscribeResp_v1 payload
// validation (lib/include/Subscription.h, lib/src/Message.cpp).  The grammar
// and limits are documented in protocol.md "Client subscription request":
// 1 to 256 patterns of 1 to 64 characters, uppercase A-Z, digits 0-9, '*'
// wildcards and '/' between non-empty segments; a pattern without a '*' must
// be a valid callsign.  `after` is a signed 64-bit integer and may not be
// negative.  Invalid values are refused with ERR_PAYLOAD_INVALID (108).

#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "ComponentState.h"
#include "Message.h"
#include "ProtocolErrors.h"
#include "Qso.h"
#include "Subscription.h"

#include <cppunit/extensions/HelperMacros.h>

#include <nlohmann/json.hpp>

#include "test_message_common.h"

namespace
{

// Validate one subscribe frame end to end: deserialize the signed frame and
// run validate_incoming().  Returns the protocol error number, or 0 when the
// message is accepted.
int
subscribe_validation_error(const dqvn::ComponentState& state,
                           const std::string& msg_type,
                           const std::string& msg_id,
                           const nlohmann::json& payload)
{
    const std::string frame = dqvn_test::make_signed_frame(
        state, msg_id, msg_type, payload.dump());
    const dqvn::Message msg = dqvn::Message::deserialize(frame);
    try {
        msg.validate_incoming(*state.keypair(),
                              dqvn_test::test_receiver_id(), 3600);
    } catch (const dqvn::ProtocolException& e) {
        return e.error_num();
    }
    return 0;
}

// As subscribe_validation_error(), also returning the what() text for a
// failure so a test can check the diagnosis names the payload and field.
std::string
subscribe_validation_detail(const dqvn::ComponentState& state,
                            const std::string& msg_type,
                            const std::string& msg_id,
                            const nlohmann::json& payload)
{
    const std::string frame = dqvn_test::make_signed_frame(
        state, msg_id, msg_type, payload.dump());
    const dqvn::Message msg = dqvn::Message::deserialize(frame);
    try {
        msg.validate_incoming(*state.keypair(),
                              dqvn_test::test_receiver_id(), 3600);
    } catch (const dqvn::ProtocolException& e) {
        return e.what();
    }
    return "";
}

bool
contains(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

} // namespace

class SubscriptionPatternSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SubscriptionPatternSuite);
    CPPUNIT_TEST(testValidCallsignsAccepted);
    CPPUNIT_TEST(testInvalidCallsignsRefused);
    CPPUNIT_TEST(testValidPatternsAccepted);
    CPPUNIT_TEST(testInvalidPatternsRefused);
    CPPUNIT_TEST(testLengthAndCountBounds);
    CPPUNIT_TEST(testCallsignLengthBound);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidCallsignsAccepted();
    void testInvalidCallsignsRefused();
    void testValidPatternsAccepted();
    void testInvalidPatternsRefused();
    void testLengthAndCountBounds();
    void testCallsignLengthBound();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SubscriptionPatternSuite);

void
SubscriptionPatternSuite::testValidCallsignsAccepted()
{
    // Amateur callsigns of several shapes, including portable prefixes and
    // multiple qualifier suffixes, special-event calls, and non-US formats.
    const char* const callsigns[] = {
        "K2CR",
        "K1ABC",
        "W2DEF",
        "K2CR/7",
        "KH6/K1ABC",
        "W1AW/7/M",
        "3D2AG",
        "GB100ABC",
        "N2XYZ",
    };
    for (const char* const call : callsigns) {
        CPPUNIT_ASSERT_MESSAGE(std::string("callsign \"") + call + "\"",
                               dqvn::is_valid_callsign(call));
        CPPUNIT_ASSERT_MESSAGE(std::string("pattern \"") + call + "\"",
                               dqvn::is_valid_callsign_pattern(call));
    }
}

void
SubscriptionPatternSuite::testInvalidCallsignsRefused()
{
    const char* const callsigns[] = {
        "",
        " ",
        "k2cr",
        "K2 CR",
        "K2CR\t",
        "K2CR-7",
        "K2CR.",
        "HELLO",
        "/K2CR",
        "K2CR/",
        "K2CR//7",
        "K2*CR",
        "K2CR_7",
    };
    for (const char* const call : callsigns) {
        CPPUNIT_ASSERT_MESSAGE(std::string("callsign \"") + call + "\"",
                               !dqvn::is_valid_callsign(call));
    }
}

void
SubscriptionPatternSuite::testValidPatternsAccepted()
{
    // The four documented forms plus arbitrary wildcard forms: a wildcard
    // may appear anywhere in a segment, and a segment may be just '*'.
    const char* const patterns[] = {
        "K2CR",
        "K2CR/*",
        "*/K2CR",
        "*/K2CR/*",
        "*",
        "*/*",
        "A*B",
        "K*2*C*R",
        "K2CR*/*",
        "W1AW/*/M",
        "*/W1AW/7/M",
        "W1AW/7/M/*",
        "GB100*",
        "*/KH6/K1ABC",
    };
    for (const char* const pattern : patterns) {
        CPPUNIT_ASSERT_MESSAGE(std::string("pattern \"") + pattern + "\"",
                               dqvn::is_valid_callsign_pattern(pattern));
    }
}

void
SubscriptionPatternSuite::testInvalidPatternsRefused()
{
    const std::string with_nul("K2CR\0", 5);
    const std::vector<std::string> patterns = {
        "",
        "/",
        "/K2CR",
        "K2CR/",
        "K2CR//7",
        "k2cr",
        "K2cr/*",
        "K2 CR",
        "K2CR\t",
        "K2CR\n",
        with_nul,
        "K2CR-7",
        "K2CR.",
        "K2CR?",
        "K2CR\\",
        "HELLO",
    };
    for (const std::string& pattern : patterns) {
        CPPUNIT_ASSERT_MESSAGE("pattern \"" + pattern + "\"",
                               !dqvn::is_valid_callsign_pattern(pattern));
    }
}

void
SubscriptionPatternSuite::testCallsignLengthBound()
{
    // A callsign is at most kMaxCallsignLength characters.  The 64-character
    // form below is grammatically valid (K, digit 1, then suffix letters); the
    // 65-character form differs only by length and must be refused.  A long
    // repeated-segment input is also refused before std::regex_match() runs
    // (gh issue #119).
    CPPUNIT_ASSERT_EQUAL(std::size_t(64), dqvn::kMaxCallsignLength);
    const std::string at_limit = "K1" + std::string(62, 'A');
    const std::string over_limit = "K1" + std::string(63, 'A');
    CPPUNIT_ASSERT_EQUAL(std::size_t(64), at_limit.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(65), over_limit.size());
    CPPUNIT_ASSERT(dqvn::is_valid_canonical_callsign(at_limit));
    CPPUNIT_ASSERT(!dqvn::is_valid_canonical_callsign(over_limit));
    CPPUNIT_ASSERT(dqvn::is_valid_callsign(at_limit));
    CPPUNIT_ASSERT(!dqvn::is_valid_callsign(over_limit));
    CPPUNIT_ASSERT(dqvn::is_valid_callsign_pattern(at_limit));
    CPPUNIT_ASSERT(!dqvn::is_valid_callsign_pattern(over_limit));

    const std::string repeated = std::string(12000, 'A');
    std::string slashed;
    slashed.reserve(12000 * 2 + 1);
    for (int i = 0; i < 12000; ++i)
        slashed += "A/";
    slashed += "1";
    CPPUNIT_ASSERT(!dqvn::is_valid_canonical_callsign(std::string(64, 'A')));
    CPPUNIT_ASSERT(!dqvn::is_valid_canonical_callsign(repeated));
    CPPUNIT_ASSERT(!dqvn::is_valid_canonical_callsign(slashed));
}

void
SubscriptionPatternSuite::testLengthAndCountBounds()
{
    // 64 characters is accepted; 65 is refused.
    const std::string length_64 = std::string(63, 'A') + "*";
    const std::string length_65 = std::string(64, 'A') + "*";
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(64), length_64.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(65), length_65.size());
    CPPUNIT_ASSERT(dqvn::is_valid_callsign_pattern(length_64));
    CPPUNIT_ASSERT(!dqvn::is_valid_callsign_pattern(length_65));

    // 256 patterns is accepted; 257 is refused.
    std::vector<std::string> at_limit(256, "K2CR");
    std::vector<std::string> over_limit(257, "K2CR");
    CPPUNIT_ASSERT(dqvn::validate_callsign_patterns(at_limit).empty());
    const std::string over_error =
        dqvn::validate_callsign_patterns(over_limit);
    CPPUNIT_ASSERT(!over_error.empty());
    CPPUNIT_ASSERT(contains(over_error, "256"));

    // The first invalid entry is named by index.
    std::vector<std::string> mixed = {"K2CR", "W1AW/*", "bad pattern"};
    const std::string mixed_error = dqvn::validate_callsign_patterns(mixed);
    CPPUNIT_ASSERT(contains(mixed_error, "callsigns[2]"));
    CPPUNIT_ASSERT(contains(mixed_error, "character"));
}

class SubscribePayloadValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SubscribePayloadValidationSuite);
    CPPUNIT_TEST(testValidRequestAndResponseAccepted);
    CPPUNIT_TEST(testEmptyCallsignsRefused);
    CPPUNIT_TEST(testInvalidPatternRefusedInRequestAndResponse);
    CPPUNIT_TEST(testTooManyPatternsRefused);
    CPPUNIT_TEST(testPatternLimitsAccepted);
    CPPUNIT_TEST(testNegativeAfterRefused);
    CPPUNIT_TEST(testNonIntegerAfterIsBadField);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidRequestAndResponseAccepted();
    void testEmptyCallsignsRefused();
    void testInvalidPatternRefusedInRequestAndResponse();
    void testTooManyPatternsRefused();
    void testPatternLimitsAccepted();
    void testNegativeAfterRefused();
    void testNonIntegerAfterIsBadField();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SubscribePayloadValidationSuite);

void
SubscribePayloadValidationSuite::testValidRequestAndResponseAccepted()
{
    const dqvn::ComponentState client =
        dqvn_test::make_test_state("C_client1");
    const dqvn::ComponentState node =
        dqvn_test::make_test_state("N_nodesender");

    const nlohmann::json request = {
        {"callsigns", {"K2CR", "K2CR/*", "*/K2CR", "*/K2CR/*", "A*B", "*/*"}},
        {"after", 0},
    };
    CPPUNIT_ASSERT_EQUAL(0, subscribe_validation_error(
                                client, "subscribeReq_v1", "sub-req-valid", request));

    const nlohmann::json request_full_width = {
        {"callsigns", {"W1AW/7/M", "KH6/K1ABC"}},
        {"after", int64_t(3000000000LL)},
    };
    CPPUNIT_ASSERT_EQUAL(0, subscribe_validation_error(
                                client, "subscribeReq_v1", "sub-req-future",
                                request_full_width));

    const nlohmann::json response = {
        {"callsigns", {"K2CR", "K2CR/*", "*/K2CR", "*/K2CR/*", "A*B", "*/*"}},
    };
    CPPUNIT_ASSERT_EQUAL(0, subscribe_validation_error(
                                node, "subscribeResp_v1", "sub-resp-valid", response));
}

void
SubscribePayloadValidationSuite::testEmptyCallsignsRefused()
{
    const dqvn::ComponentState client =
        dqvn_test::make_test_state("C_client1");
    const dqvn::ComponentState node =
        dqvn_test::make_test_state("N_nodesender");

    const nlohmann::json request = {{"callsigns", nlohmann::json::array()}};
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
        subscribe_validation_error(client, "subscribeReq_v1",
                                   "sub-req-empty", request));

    const nlohmann::json response = {{"callsigns", nlohmann::json::array()}};
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
        subscribe_validation_error(node, "subscribeResp_v1",
                                   "sub-resp-empty", response));
}

void
SubscribePayloadValidationSuite::testInvalidPatternRefusedInRequestAndResponse()
{
    const dqvn::ComponentState client =
        dqvn_test::make_test_state("C_client1");
    const dqvn::ComponentState node =
        dqvn_test::make_test_state("N_nodesender");

    const std::string with_nul("K2CR\0", 5);
    const std::vector<std::string> bad_patterns = {
        "",
        "/K2CR",
        "K2CR/",
        "K2CR//7",
        "K2 CR",
        "K2CR\t",
        "K2CR\n",
        with_nul,
        "k2cr",
        "K2CR-7",
        "HELLO",
        std::string(64, 'A') + "*",
    };

    int index = 0;
    for (const std::string& pattern : bad_patterns) {
        const nlohmann::json request = {
            {"callsigns", {"K2CR", pattern}},
            {"after", 0},
        };
        const std::string request_id =
            "sub-req-bad-" + std::to_string(index);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "request pattern " + std::to_string(index),
            static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
            subscribe_validation_error(client, "subscribeReq_v1",
                                       request_id, request));
        const std::string request_detail =
            subscribe_validation_detail(client, "subscribeReq_v1",
                                        request_id, request);
        CPPUNIT_ASSERT(contains(request_detail, "subscribeReq_v1"));
        CPPUNIT_ASSERT(contains(request_detail, "callsigns[1]"));

        const nlohmann::json response = {
            {"callsigns", {pattern}},
        };
        const std::string response_id =
            "sub-resp-bad-" + std::to_string(index);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "response pattern " + std::to_string(index),
            static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
            subscribe_validation_error(node, "subscribeResp_v1",
                                       response_id, response));
        const std::string response_detail =
            subscribe_validation_detail(node, "subscribeResp_v1",
                                        response_id, response);
        CPPUNIT_ASSERT(contains(response_detail, "subscribeResp_v1"));
        CPPUNIT_ASSERT(contains(response_detail, "callsigns[0]"));
        ++index;
    }
}

void
SubscribePayloadValidationSuite::testTooManyPatternsRefused()
{
    const dqvn::ComponentState client =
        dqvn_test::make_test_state("C_client1");
    const dqvn::ComponentState node =
        dqvn_test::make_test_state("N_nodesender");

    const nlohmann::json too_many = {
        {"callsigns", std::vector<std::string>(257, "K2CR")},
        {"after", 0},
    };
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
        subscribe_validation_error(client, "subscribeReq_v1",
                                   "sub-req-257", too_many));

    const nlohmann::json too_many_resp = {
        {"callsigns", std::vector<std::string>(257, "K2CR")},
    };
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
        subscribe_validation_error(node, "subscribeResp_v1",
                                   "sub-resp-257", too_many_resp));
}

void
SubscribePayloadValidationSuite::testPatternLimitsAccepted()
{
    const dqvn::ComponentState client =
        dqvn_test::make_test_state("C_client1");
    const dqvn::ComponentState node =
        dqvn_test::make_test_state("N_nodesender");

    // Exactly 256 patterns of at most 64 characters each are accepted.
    std::vector<std::string> patterns(256, std::string(63, 'A') + "*");
    const nlohmann::json request = {
        {"callsigns", patterns},
        {"after", 0},
    };
    CPPUNIT_ASSERT_EQUAL(0, subscribe_validation_error(
                                client, "subscribeReq_v1", "sub-req-256",
                                request));

    const nlohmann::json response = {{"callsigns", patterns}};
    CPPUNIT_ASSERT_EQUAL(0, subscribe_validation_error(
                                node, "subscribeResp_v1", "sub-resp-256",
                                response));
}

void
SubscribePayloadValidationSuite::testNegativeAfterRefused()
{
    const dqvn::ComponentState client =
        dqvn_test::make_test_state("C_client1");

    const int64_t bad_values[] = {
        -1,
        std::numeric_limits<int64_t>::min(),
    };
    int index = 0;
    for (const int64_t after : bad_values) {
        const nlohmann::json request = {
            {"callsigns", {"K2CR"}},
            {"after", after},
        };
        const std::string msg_id = "sub-req-neg-" + std::to_string(index);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "after " + std::to_string(after),
            static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
            subscribe_validation_error(client, "subscribeReq_v1",
                                       msg_id, request));
        const std::string detail =
            subscribe_validation_detail(client, "subscribeReq_v1",
                                        msg_id, request);
        CPPUNIT_ASSERT(contains(detail, "after"));
        CPPUNIT_ASSERT(contains(detail, "non-negative"));
        ++index;
    }
}

void
SubscribePayloadValidationSuite::testNonIntegerAfterIsBadField()
{
    const dqvn::ComponentState client =
        dqvn_test::make_test_state("C_client1");

    const nlohmann::json payload = {
        {"callsigns", {"K2CR"}},
        {"after", 1.5},
    };
    const std::string frame = dqvn_test::make_signed_frame(
        client, "sub-req-float-after", "subscribeReq_v1", payload.dump());
    try {
        (void)dqvn::Message::deserialize(frame);
        CPPUNIT_FAIL("a non-integer \"after\" was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_BAD_FIELD),
                             e.error_num());
        CPPUNIT_ASSERT(contains(e.what(), "after"));
    }
}
