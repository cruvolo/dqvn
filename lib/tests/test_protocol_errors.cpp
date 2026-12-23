// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Tests for the protocol error lookup tables in ProtocolErrors.cpp: every
// error number in the ProtocolError enum must have a canonical message and a
// symbolic name, and ERR_BAD_FIELD must not fall through to the unknown-error
// fallback in either lookup.

#include <cstddef>
#include <string>
#include <vector>

#include "ProtocolErrors.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{

// Every constant in the ProtocolError enum.  Kept explicit because C++ has no
// reflection over enum values; adding a constant without an entry here is a
// reminder to extend the table, and the size assertion below catches an
// accidental duplicate or omission.
const std::vector<dqvn::ProtocolError>&
all_protocol_errors()
{
    static const std::vector<dqvn::ProtocolError> errors = {
        dqvn::ERR_UNKNOWN_MSG_TYPE,
        dqvn::ERR_BAD_PAYLOAD_ENCODING,
        dqvn::ERR_BAD_PAYLOAD_JSON,
        dqvn::ERR_MISSING_HEADER_FIELD,
        dqvn::ERR_BAD_FIELD,
        dqvn::ERR_DUPE_JSON_KEY,
        dqvn::ERR_BAD_FRAME,

        dqvn::ERR_SRC_DEST_LOOPBACK,
        dqvn::ERR_TTL_INVALID,
        dqvn::ERR_ISSUEDAT_INVALID,
        dqvn::ERR_EXPIRESAT_INVALID,
        dqvn::ERR_CLOCK_SKEW_EXCEEDED,
        dqvn::ERR_MESSAGE_EXPIRED,
        dqvn::ERR_NONCE_MISSING,
        dqvn::ERR_SIGNATURE_MISMATCH,
        dqvn::ERR_PAYLOAD_INVALID,
        dqvn::ERR_SRC_MISMATCH,
        dqvn::ERR_MESSAGEID_INVALID,
        dqvn::ERR_NONCE_INVALID,
        dqvn::ERR_SEENBY_INVALID,
        dqvn::ERR_ID_INVALID,
        dqvn::ERR_ID_TYPE_MISMATCH,
        dqvn::ERR_ROUTE_INVALID,
        dqvn::ERR_ROUTE_UNAVAIL,

        dqvn::ERR_NETWORK_MISMATCH,
        dqvn::ERR_HELLO_TIMEOUT,
        dqvn::ERR_CLIENT_AUTH_FAIL,
        dqvn::ERR_NODE_AUTH_FAIL,
        dqvn::ERR_TOO_MANY_NODES,
        dqvn::ERR_TOO_MANY_CLIENTS,
        dqvn::ERR_UNEXPECTED_MSG_TYPE,
        dqvn::ERR_SUBMISSION_BAD_FORMAT,
        dqvn::ERR_SUBMISSION_UNKNOWN_KEY,
        dqvn::ERR_SYNC_RANGE_INVALID,
        dqvn::ERR_SYNC_UNAVAILABLE,
        dqvn::ERR_KEY_UNAVAILABLE,

        dqvn::ERR_INTERNAL,
        dqvn::ERR_RATE_LIMITED,
        dqvn::ERR_SYNC_BUSY,
        dqvn::ERR_SYNC_DIVERGED,
        dqvn::ERR_BUCKET_FULL,
        dqvn::ERR_STORE_PAUSED,
    };
    return errors;
}

} // namespace

class ProtocolErrorsSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ProtocolErrorsSuite);
    CPPUNIT_TEST(testCanonicalMessagesForAllErrors);
    CPPUNIT_TEST(testNamesForAllErrors);
    CPPUNIT_TEST(testBadFieldMessageAndExceptionText);
    CPPUNIT_TEST(testUnknownErrorFallback);
    CPPUNIT_TEST_SUITE_END();

public:
    void testCanonicalMessagesForAllErrors();
    void testNamesForAllErrors();
    void testBadFieldMessageAndExceptionText();
    void testUnknownErrorFallback();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ProtocolErrorsSuite);

void
ProtocolErrorsSuite::testCanonicalMessagesForAllErrors()
{
    const std::vector<dqvn::ProtocolError>& errors = all_protocol_errors();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(42), errors.size());

    for (const dqvn::ProtocolError err : errors) {
        const int num = static_cast<int>(err);
        const std::string message = dqvn::protocol_error_message(num);
        const std::string label = "error " + std::to_string(num);
        CPPUNIT_ASSERT_MESSAGE(label + " has no canonical message", !message.empty());
        CPPUNIT_ASSERT_MESSAGE(label + " fell through to the unknown-error fallback: " +
                                   message,
                               message.find("unknown error:") == std::string::npos);
    }
}

void
ProtocolErrorsSuite::testNamesForAllErrors()
{
    for (const dqvn::ProtocolError err : all_protocol_errors()) {
        const int num = static_cast<int>(err);
        const std::string name = dqvn::protocol_error_name(num);
        const std::string label = "error " + std::to_string(num);
        CPPUNIT_ASSERT_MESSAGE(label + " has no symbolic name", !name.empty());
        CPPUNIT_ASSERT_MESSAGE(label + " fell through to ERR_UNKNOWN: " + name,
                               name != "ERR_UNKNOWN");
        CPPUNIT_ASSERT_MESSAGE(label + " is not an ERR_ token: " + name,
                               name.rfind("ERR_", 0) == 0);
    }
}

void
ProtocolErrorsSuite::testBadFieldMessageAndExceptionText()
{
    // issue #88: ERR_BAD_FIELD's message was missing from the canonical map.
    CPPUNIT_ASSERT_EQUAL(std::string("A field does not have the type expected"),
                         dqvn::protocol_error_message(dqvn::ERR_BAD_FIELD));
    CPPUNIT_ASSERT_EQUAL(std::string("ERR_BAD_FIELD"),
                         dqvn::protocol_error_name(dqvn::ERR_BAD_FIELD));

    const dqvn::ProtocolException e(dqvn::ERR_BAD_FIELD, "field \"ttl\" must be an integer");
    CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_FIELD, e.error());
    CPPUNIT_ASSERT_EQUAL(5, e.error_num());
    CPPUNIT_ASSERT_EQUAL(std::string("[5] A field does not have the type expected: "
                                     "field \"ttl\" must be an integer"),
                         std::string(e.what()));
}

void
ProtocolErrorsSuite::testUnknownErrorFallback()
{
    CPPUNIT_ASSERT_EQUAL(std::string("unknown error: 999"),
                         dqvn::protocol_error_message(999));
    CPPUNIT_ASSERT_EQUAL(std::string("ERR_UNKNOWN"),
                         dqvn::protocol_error_name(999));
}
