// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Header field and reply payload validation tests for dqvn::Message
// (lib/src/Message.cpp), kept out of test_dqvn.cpp, which is at its size
// limit.  Run via `make test`.
//
// The nonce must be present, valid base64, and decode to exactly 16 bytes.  A
// malformed nonce is a replay-key problem rather than a missing field, so it
// is refused with ERR_NONCE_INVALID (31), while an empty one remains
// ERR_NONCE_MISSING (26).  The base64 spelling is not canonicalized (url-safe
// or standard alphabet, optional padding, ignored ASCII whitespace); the
// history keys decoded bytes so every accepted spelling is one entry, which
// test_message_history.cpp covers.
//
// The msgId must be 1 to 128 printable ASCII characters other than '|'.  A
// value that fails that grammar is refused with ERR_MESSAGEID_INVALID (30),
// the same code a reused msgId gets.  error_v1 and goodbye_v1 hold their
// origin to a valid component id and, when present, their inResponseTo to the
// msgId grammar, since both are attacker-supplied fields echoed into logs.

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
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
    // Build a ping_v1 frame whose signature covers `msg_id` and `nonce`, so
    // the frame passes signature verification and reaches the header checks
    // rather than being refused earlier for a bad signature.
    std::string
    make_frame(const dqvn::ComponentState& state,
               const std::string& msg_id,
               const std::string& nonce)
    {
        const std::string payload_json = R"({"id":1})";
        const std::vector<uint8_t> payload_bytes = dqvn::Bytes::from_string(payload_json);
        const std::string payload_b64 = dqvn::Base64::encode_urlsafe(payload_bytes);
        const std::string payload_hash_b64 = dqvn::Base64::encode_urlsafe(
            dqvn::crypto::Sha256::hash(payload_bytes));
        const int64_t issued_at = dqvn::now();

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

    std::string
    urlsafe_nonce(std::size_t byte_count)
    {
        return dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(byte_count, 0x11));
    }

    // Deserialize and validate a frame carrying `nonce`; return the protocol
    // error number, or 0 when the message is accepted.
    int
    nonce_error(const dqvn::ComponentState& state, const std::string& nonce)
    {
        const dqvn::Message msg = dqvn::Message::deserialize(make_frame(state, "test_nonce_frame", nonce));
        try {
            msg.validate_incoming(*state.keypair(), 3600);
        } catch (const dqvn::ProtocolException& e) {
            return e.error_num();
        }
        return 0;
    }

    // As nonce_error(), for the msgId: a valid nonce and a signature over the
    // chosen msgId, so the msgId's grammar is the only thing under test.
    int
    msg_id_error(const dqvn::ComponentState& state, const std::string& msg_id)
    {
        const dqvn::Message msg = dqvn::Message::deserialize(make_frame(state, msg_id, urlsafe_nonce(16)));
        try {
            msg.validate_incoming(*state.keypair(), 3600);
        } catch (const dqvn::ProtocolException& e) {
            return e.error_num();
        }
        return 0;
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
    CPPUNIT_TEST(testEmptyMsgIdRejected);
    CPPUNIT_TEST(testMsgIdInvalidCharactersRejected);
    CPPUNIT_TEST(testMsgIdLengthBounds);
    CPPUNIT_TEST(testMsgIdPrintableSetAccepted);
    CPPUNIT_TEST(testGeneratedMsgIdAccepted);
    CPPUNIT_TEST(testOutgoingMsgIdRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEmptyNonceIsMissing();
    void testInvalidTextNonceRejected();
    void testWrongLengthNonceRejected();
    void testValidUrlsafeNonceAccepted();
    void testStandardAlphabetNonceAccepted();
    void testWhitespaceSpellingAccepted();
    void testEmptyMsgIdRejected();
    void testMsgIdInvalidCharactersRejected();
    void testMsgIdLengthBounds();
    void testMsgIdPrintableSetAccepted();
    void testGeneratedMsgIdAccepted();
    void testOutgoingMsgIdRejected();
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
// A frame with an empty msgId is refused with ERR_MESSAGEID_INVALID: the
// empty string is not a message id at all.
void
MessageHeaderValidationSuite::testEmptyMsgIdRejected()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_msgidempty");
    const int err = msg_id_error(state, "");
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_MESSAGEID_INVALID), err);
    CPPUNIT_ASSERT_EQUAL(30, err);
}

// Values that carry a byte outside the grammar: a space (whitespace is not
// printable-visible), CR and LF (log injection), NUL and other control bytes,
// DEL, a '|' (which would make the pipe-separated signature input
// ambiguous), and non-ASCII bytes.
void
MessageHeaderValidationSuite::testMsgIdInvalidCharactersRejected()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_msgidchars");
    const std::string with_nul("a\0b", 3);
    const std::vector<std::pair<std::string, std::string>> cases = {
        { " ",           "single space" },
        { "a b",         "embedded space" },
        { "a\tb",        "tab" },
        { "a\nb",        "LF" },
        { "a\rb",        "CR" },
        { with_nul,      "embedded NUL" },
        { std::string("a\x01" "b"), "control byte 0x01" },
        { std::string("a\x7f" "b"), "DEL" },
        { "a|b",         "embedded pipe" },
        { "|",           "single pipe" },
        { "\xc3\xa9",    "non-ASCII UTF-8" },
    };
    for (const auto& c : cases) {
        const int err = msg_id_error(state, c.first);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("msgId variant " + c.second,
                                     static_cast<int>(dqvn::ERR_MESSAGEID_INVALID), err);
    }
}

// The length bound: 1 character and kMsgIdMaxLength characters are accepted;
// one character over the bound is refused.  A generated id (which is
// "<originator>_<millis>_<random>") must fit well inside the bound.
void
MessageHeaderValidationSuite::testMsgIdLengthBounds()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_msgidlen");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(128), dqvn::kMsgIdMaxLength);

    CPPUNIT_ASSERT_EQUAL(0, msg_id_error(state, "x"));
    CPPUNIT_ASSERT_EQUAL(0, msg_id_error(state, std::string(dqvn::kMsgIdMaxLength, 'a')));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_MESSAGEID_INVALID),
                         msg_id_error(state, std::string(dqvn::kMsgIdMaxLength + 1, 'a')));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_MESSAGEID_INVALID),
                         msg_id_error(state, std::string(4096, 'a')));
}

// Every printable ASCII character other than '|' is accepted, in any mix.
// This is the full grammar, exercised in one value: the other implementations'
// unique-id schemes (which may use punctuation such as '-', '.', ':', or
// quotes) must interoperate.
void
MessageHeaderValidationSuite::testMsgIdPrintableSetAccepted()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_msgidprint");
    std::string printable;
    for (char c = '!'; c <= '~'; ++c) {
        if (c != '|')
            printable += c;
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(93), printable.size());
    CPPUNIT_ASSERT(dqvn::is_valid_msg_id(printable));
    CPPUNIT_ASSERT_EQUAL(0, msg_id_error(state, printable));
}

// The ids this implementation generates are valid: Message::generate_msg_id()
// builds "<originator>_<millis>_<8 random alphanumerics>", which must satisfy
// the wire rule, or every message this library sends would be refused.
void
MessageHeaderValidationSuite::testGeneratedMsgIdAccepted()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_msgidgen");
    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 7;
    const dqvn::Message msg(std::move(ping), state);

    const std::string generated = msg.header().msgId;
    CPPUNIT_ASSERT(generated.size() <= dqvn::kMsgIdMaxLength);
    CPPUNIT_ASSERT(generated.find('|') == std::string::npos);
    CPPUNIT_ASSERT(dqvn::is_valid_msg_id(generated));

    // The generated id also passes the full incoming check, signature and all.
    const dqvn::Message parsed = dqvn::Message::deserialize(msg.serialize());
    CPPUNIT_ASSERT(parsed.header().msgId == generated);
    CPPUNIT_ASSERT_NO_THROW(parsed.validate_incoming(*state.keypair(), 3600));
}

// The rule applies to messages this component sends, not only to ones it
// receives: validate_outgoing() refuses a malformed msgId, so a bad id can
// never be put on the wire by local code either.  The msgId check runs before
// the signature check, so the frame does not need to be re-signed here.
void
MessageHeaderValidationSuite::testOutgoingMsgIdRejected()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_msgidout");
    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 9;
    dqvn::Message msg(std::move(ping), state);
    msg.header_mutable().msgId = "bad|pipe";

    try {
        msg.validate_outgoing(state.id(), state.keypair().get(), 3600);
        CPPUNIT_FAIL("a msgId with a pipe was accepted for sending");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_MESSAGEID_INVALID, e.error());
    }
}

// ---------------------------------------------------------------------------
// Reply payloads (error_v1, goodbye_v1)
// ---------------------------------------------------------------------------
//
// origin and inResponseTo are attacker-supplied strings that this component
// reports in logs and echoes in replies, so they are held to the same grammar
// as the header fields: origin must be a valid component id, and inResponseTo
// (when present) a valid message id.  validate() returns a non-empty detail
// for a bad value, which the message validator reports as ERR_PAYLOAD_INVALID.

class ReplyPayloadValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ReplyPayloadValidationSuite);
    CPPUNIT_TEST(testErrorPayloadOriginValidated);
    CPPUNIT_TEST(testErrorPayloadInResponseToValidated);
    CPPUNIT_TEST(testGoodbyePayloadFieldsValidated);
    CPPUNIT_TEST(testBadValuesRenderedSafelyInDetail);
    CPPUNIT_TEST_SUITE_END();

public:
    void testErrorPayloadOriginValidated();
    void testErrorPayloadInResponseToValidated();
    void testGoodbyePayloadFieldsValidated();
    void testBadValuesRenderedSafelyInDetail();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ReplyPayloadValidationSuite);

namespace
{
    dqvn::ErrorPayload
    valid_error_payload()
    {
        dqvn::ErrorPayload p;
        p.origin = "N_node1";
        p.inResponseTo = "req-1";
        p.errorNum = 28;
        p.errorMsg = "bad field";
        return p;
    }
}

void
ReplyPayloadValidationSuite::testErrorPayloadOriginValidated()
{
    dqvn::ErrorPayload p = valid_error_payload();
    CPPUNIT_ASSERT(p.validate().empty());

    p.origin = "not-an-id";
    CPPUNIT_ASSERT(!p.validate().empty());
    p.origin = "N_";
    CPPUNIT_ASSERT(!p.validate().empty());
    p.origin = "N_node1|";
    CPPUNIT_ASSERT(!p.validate().empty());
    p.origin.clear();
    CPPUNIT_ASSERT(!p.validate().empty());
}

void
ReplyPayloadValidationSuite::testErrorPayloadInResponseToValidated()
{
    // Absent or empty is allowed: a framing or decode error has no msgId to
    // correlate.  A present value must satisfy the msgId grammar.
    dqvn::ErrorPayload p = valid_error_payload();
    p.inResponseTo.clear();
    CPPUNIT_ASSERT(p.validate().empty());
    p.inResponseTo = "specific_impl_id-1";
    CPPUNIT_ASSERT(p.validate().empty());
    p.inResponseTo = "bad|pipe";
    CPPUNIT_ASSERT(!p.validate().empty());
    p.inResponseTo = std::string(dqvn::kMsgIdMaxLength + 1, 'a');
    CPPUNIT_ASSERT(!p.validate().empty());
    p.inResponseTo = "bad\nid";
    CPPUNIT_ASSERT(!p.validate().empty());
}

void
ReplyPayloadValidationSuite::testGoodbyePayloadFieldsValidated()
{
    dqvn::GoodbyePayload g;
    g.origin = "N_node1";
    g.reason = "bye";
    CPPUNIT_ASSERT(g.validate().empty());

    g.inResponseTo = "bad|pipe";
    CPPUNIT_ASSERT(!g.validate().empty());
    g.inResponseTo = "req-1";
    CPPUNIT_ASSERT(g.validate().empty());

    g.origin = "not an id";
    CPPUNIT_ASSERT(!g.validate().empty());
    g.origin.clear();
    CPPUNIT_ASSERT(!g.validate().empty());
}

// The detail returned for a bad value is logged and sent to a peer, so it
// must not carry the raw control bytes: they are rendered as printable text.
void
ReplyPayloadValidationSuite::testBadValuesRenderedSafelyInDetail()
{
    dqvn::ErrorPayload p = valid_error_payload();
    p.origin = std::string("bad\rorigin\nwith\x01controls");
    const std::string origin_detail = p.validate();
    CPPUNIT_ASSERT(!origin_detail.empty());
    CPPUNIT_ASSERT(origin_detail.find('\r') == std::string::npos);
    CPPUNIT_ASSERT(origin_detail.find('\n') == std::string::npos);
    CPPUNIT_ASSERT(origin_detail.find('\x01') == std::string::npos);

    dqvn::GoodbyePayload g;
    g.origin = "N_node1";
    g.reason = "bye";
    g.inResponseTo = std::string("bad\rmsgId\n");
    const std::string response_detail = g.validate();
    CPPUNIT_ASSERT(!response_detail.empty());
    CPPUNIT_ASSERT(response_detail.find('\r') == std::string::npos);
    CPPUNIT_ASSERT(response_detail.find('\n') == std::string::npos);
}
