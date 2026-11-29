// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Header field validation tests for dqvn::Message (lib/src/Message.cpp), kept
// out of test_dqvn.cpp, which is at its size limit.  Run via `make test`.
//
// Today this covers the nonce: it must be present, valid base64, and decode
// to exactly 16 bytes.  A malformed nonce is a replay-key problem rather than
// a missing field, so it is refused with ERR_NONCE_INVALID (31), while an
// empty one remains ERR_NONCE_MISSING (26).  The base64 spelling is not
// canonicalized (url-safe or standard alphabet, optional padding, ignored
// ASCII whitespace); the history keys decoded bytes so every accepted
// spelling is one entry, which test_message_history.cpp covers.

#include <cstdint>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "ComponentState.h"
#include "Message.h"
#include "ProtocolErrors.h"
#include "Util.h"

#include "crypto/Ed25519KeyPair.h"
#include "crypto/Sha256.h"

#include "test_message_common.h"

#include <cppunit/extensions/HelperMacros.h>

#include <nlohmann/json.hpp>

namespace
{
    // Build a ping_v1 frame whose signature covers `nonce`, so the frame
    // passes signature verification and reaches the header's nonce check
    // rather than being refused earlier for a bad signature.
    std::string
    make_frame(const dqvn::ComponentState& state, const std::string& nonce)
    {
        const std::string payload_json = R"({"id":1})";
        const std::vector<uint8_t> payload_bytes = dqvn::Bytes::from_string(payload_json);
        const std::string payload_b64 = dqvn::Base64::encode_urlsafe(payload_bytes);
        const std::string payload_hash_b64 = dqvn::Base64::encode_urlsafe(
            dqvn::crypto::Sha256::hash(payload_bytes));
        const int64_t issued_at = dqvn::now();
        const std::string msg_id = "test_nonce_frame";

        // msgId|msgType|src|dest|issuedAt|expiresAt|nonce|hash(payload);
        // expiresAt is absent and so signs as 0.
        const std::string sig_input =
            msg_id + "|ping_v1|" + state.id() + "|*|" + std::to_string(issued_at) + "|0|" + nonce
            + "|" + payload_hash_b64;
        const std::vector<uint8_t> sig = state.keypair()->sign(dqvn::Bytes::from_string(sig_input));

        nlohmann::json frame;
        frame["msgId"] = msg_id;
        frame["msgType"] = "ping_v1";
        frame["src"] = state.id();
        frame["dest"] = "*";
        frame["issuedAt"] = issued_at;
        frame["nonce"] = nonce;
        frame["ttl"] = 1;
        frame["payload"] = payload_b64;
        frame["signature"] = dqvn::Base64::encode_urlsafe(sig);
        return frame.dump() + "\n";
    }

    // Deserialize and validate a frame carrying `nonce`; return the protocol
    // error number, or 0 when the message is accepted.
    int
    nonce_error(const dqvn::ComponentState& state, const std::string& nonce)
    {
        const dqvn::Message msg = dqvn::Message::deserialize(make_frame(state, nonce));
        try {
            msg.validate_incoming(*state.keypair(), 3600);
        } catch (const dqvn::ProtocolException& e) {
            return e.error_num();
        }
        return 0;
    }

    std::string
    urlsafe_nonce(std::size_t byte_count)
    {
        return dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(byte_count, 0x11));
    }
}

class MessageHeaderValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageHeaderValidationSuite);
    CPPUNIT_TEST(testEmptyNonceIsMissing);
    CPPUNIT_TEST(testInvalidTextNonceRejected);
    CPPUNIT_TEST(testWrongLengthNonceRejected);
    CPPUNIT_TEST(testValidUrlsafeNonceAccepted);
    CPPUNIT_TEST(testStandardAlphabetNonceAccepted);
    CPPUNIT_TEST(testWhitespaceSpellingAccepted);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEmptyNonceIsMissing();
    void testInvalidTextNonceRejected();
    void testWrongLengthNonceRejected();
    void testValidUrlsafeNonceAccepted();
    void testStandardAlphabetNonceAccepted();
    void testWhitespaceSpellingAccepted();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageHeaderValidationSuite);

// An empty nonce means the field is missing, not malformed: it keeps the
// specific ERR_NONCE_MISSING code so a peer knows to add one.
void
MessageHeaderValidationSuite::testEmptyNonceIsMissing()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_noncemissing");
    const int err = nonce_error(state, "");
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_NONCE_MISSING), err);
    CPPUNIT_ASSERT_EQUAL(26, err);
}

// Text that is not base64, or is too short to encode even a byte, is refused
// as ERR_NONCE_INVALID: the nonce is unusable as a replay key, which is a
// malformed value rather than an absent one.
void
MessageHeaderValidationSuite::testInvalidTextNonceRejected()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_noncebadtext");
    const char* const cases[] = {
        "x",              // one base64 character cannot encode a byte
        "!!!!",           // not in either alphabet
        "not base64!",    // space is ignored, but '!' is invalid
        " ",              // only whitespace: decodes to zero bytes
        "====",           // padding only
    };
    for (const char* const nonce : cases) {
        const int err = nonce_error(state, nonce);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(std::string("nonce \"") + nonce + "\"",
                                     static_cast<int>(dqvn::ERR_NONCE_INVALID), err);
        CPPUNIT_ASSERT_EQUAL(31, err);
    }
}

// A nonce that decodes cleanly but not to 16 bytes is refused: the protocol
// fixes the random sequence at 16 bytes so the replay-key space is uniform.
void
MessageHeaderValidationSuite::testWrongLengthNonceRejected()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_noncebadlen");
    const std::size_t bad_lengths[] = {3, 15, 17, 3072};
    for (const std::size_t length : bad_lengths) {
        const std::string nonce = urlsafe_nonce(length);
        CPPUNIT_ASSERT_EQUAL(dqvn::Base64::decode(nonce).size(), length);
        const int err = nonce_error(state, nonce);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("nonce decoding to " + std::to_string(length) + " bytes",
                                     static_cast<int>(dqvn::ERR_NONCE_INVALID), err);
    }
}

void
MessageHeaderValidationSuite::testValidUrlsafeNonceAccepted()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_nonceok");
    // 16 bytes of 0xff encode with the url-safe alphabet, exercising the
    // spelling the generator produces.
    const std::string nonce =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0xff));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(16), dqvn::Base64::decode(nonce).size());
    CPPUNIT_ASSERT_EQUAL(0, nonce_error(state, nonce));
}

// The standard alphabet, with '=' padding, is an accepted spelling of the
// same 16 bytes: validity is decided on the decoded value.
void
MessageHeaderValidationSuite::testStandardAlphabetNonceAccepted()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_noncenstd");
    const std::string nonce =
        dqvn::Base64::encode_std_padded(std::vector<uint8_t>(16, 0xff));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(16), dqvn::Base64::decode(nonce).size());
    CPPUNIT_ASSERT_EQUAL(0, nonce_error(state, nonce));
}

// base64 decoding ignores ASCII whitespace, so a whitespace-padded spelling
// is valid; the history keys the decoded bytes so it cannot be replayed.
void
MessageHeaderValidationSuite::testWhitespaceSpellingAccepted()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_noncews");
    const std::string canonical = urlsafe_nonce(16);
    const std::string spaced = canonical.substr(0, 4) + " \t\r\n" + canonical.substr(4);
    CPPUNIT_ASSERT(dqvn::Base64::decode(spaced) == dqvn::Base64::decode(canonical));
    CPPUNIT_ASSERT_EQUAL(0, nonce_error(state, spaced));
}