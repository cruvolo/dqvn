// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Header field and reply payload validation tests for dqvn::Message
// (lib/src/Message.cpp), kept out of test_dqvn.cpp, which is at its size
// limit.  Run via `make test`.
//
// The nonce must be present, valid base64, and decode to exactly 16 bytes.  A
// malformed nonce is a replay-key problem rather than a missing field, so it
// is refused with ERR_NONCE_INVALID (111), while an empty one remains
// ERR_NONCE_MISSING (106).  The base64 spelling is not canonicalized (url-safe
// or standard alphabet, optional padding, ignored ASCII whitespace); the
// history keys decoded bytes so every accepted spelling is one entry, which
// test_message_history.cpp covers.
//
// The msgId must be 1 to 128 printable ASCII characters other than '|'.  A
// value that fails that grammar is refused with ERR_MESSAGEID_INVALID (110),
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
            msg_id + "|ping_v1|" + state.id() + "|" + dqvn_test::test_receiver_id() + "|"
            + std::to_string(issued_at) + "|0|" + nonce
            + "|" + payload_hash_b64;
        const std::vector<uint8_t> sig = state.keypair()->sign(dqvn::Bytes::from_string(sig_input));

        nlohmann::json frame;
        frame["msgId"] = msg_id;
        frame["msgType"] = "ping_v1";
        frame["src"] = state.id();
        frame["dest"] = dqvn_test::test_receiver_id();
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
            msg.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600);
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
            msg.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600);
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
    CPPUNIT_ASSERT_EQUAL(106, err);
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
        CPPUNIT_ASSERT_EQUAL(111, err);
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
    CPPUNIT_ASSERT_EQUAL(110, err);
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
    const dqvn::Message msg(std::move(ping), state, dqvn_test::test_receiver_id());

    const std::string generated = msg.header().msgId;
    CPPUNIT_ASSERT(generated.size() <= dqvn::kMsgIdMaxLength);
    CPPUNIT_ASSERT(generated.find('|') == std::string::npos);
    CPPUNIT_ASSERT(dqvn::is_valid_msg_id(generated));

    // The generated id also passes the full incoming check, signature and all.
    const dqvn::Message parsed = dqvn::Message::deserialize(msg.serialize());
    CPPUNIT_ASSERT(parsed.header().msgId == generated);
    CPPUNIT_ASSERT_NO_THROW(parsed.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600));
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
    dqvn::Message msg(std::move(ping), state, dqvn_test::test_receiver_id());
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

// ---------------------------------------------------------------------------
// dest and sourceRoute against the message's semantics
// ---------------------------------------------------------------------------
//
// A message's routing semantics decide which dest values and which
// sourceRoute shapes are legal (protocol.md "Header"):
//
//   broadcast    dest == "*", no sourceRoute.
//   one_hop      dest == the receiver, except that a hello may use "*" because
//                the sending side may not know the peer's id yet.
//   source_route dest names the final recipient and its last sourceRoute entry;
//                no id repeats in the route; the route fits inside the ttl;
//                and a received message names this component as its next hop.
//
// The receiver-side half needs the local id, which validate_incoming() and
// validate_without_signature() take.  The sender-side half is enforced by
// validate_outgoing(), which also knows the local id.

namespace
{
    dqvn::Message
    make_ping(const dqvn::ComponentState& state, const std::string& dest)
    {
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 1;
        return dqvn::Message(std::move(ping), state, dest);
    }

    dqvn::Message
    make_broadcast(const dqvn::ComponentState& state, const std::string& dest)
    {
        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash = "match-hash";
        qso->revision = 1;
        qso->payload = "encrypted-payload";
        qso->keypart = "key-fragment";
        qso->signature = "callsign-signature";
        qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        return dqvn::Message(std::move(qso), state, dest);
    }

    // An error_v1 is the source-routed payload available today.  A ttl of 0
    // leaves the constructor's default (30) in place.
    dqvn::Message
    make_source_routed(const dqvn::ComponentState& state,
                       const std::string& dest,
                       const std::vector<std::string>& route,
                       int ttl = 0)
    {
        auto err = std::make_unique<dqvn::ErrorPayload>();
        err->origin = state.id();
        err->inResponseTo = "req-1";
        err->errorNum = 21;
        err->errorMsg = "ttl must be positive";
        dqvn::Message msg(std::move(err), state, dest, 0, route);
        if (ttl != 0)
            msg.header_mutable().ttl = ttl;
        return msg;
    }

    dqvn::Message
    make_node_hello(const dqvn::ComponentState& state, const std::string& dest)
    {
        auto hello = std::make_unique<dqvn::NodeHelloPayload>();
        hello->id = state.id();
        hello->userAgent = "dqvn-test/1.0";
        hello->listeningOn = {"tcp://1.2.3.4:16230"};
        hello->publicKey = dqvn_test::test_public_key_pem();
        hello->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        hello->networkParams = dqvn_test::test_network_params();
        return dqvn::Message(std::move(hello), state, dest);
    }

    // Reparse `msg` from the wire with `field` set to JSON null.  The
    // signature covers only the payload bytes (protocol.md "Header"), so a
    // rewritten sourceRoute or seenBy still verifies; these tests call the
    // validators directly and do not need it to.
    dqvn::Message
    with_null_header_field(const dqvn::Message& msg, const std::string& field)
    {
        nlohmann::json frame = nlohmann::json::parse(msg.serialize());
        frame[field] = nullptr;
        return dqvn::Message::deserialize(frame.dump());
    }

    // The protocol error number `msg` is refused with when received at
    // `local_id`, or 0 when it is accepted.
    int
    receive_error(const dqvn::Message& msg, const std::string& local_id)
    {
        try {
            msg.validate_without_signature(local_id, 3600);
        } catch (const dqvn::ProtocolException& e) {
            return e.error_num();
        }
        return 0;
    }

    // The protocol error number `msg` is refused with when sent by `state`, or
    // 0 when it is accepted.
    int
    send_error(const dqvn::Message& msg, const dqvn::ComponentState& state)
    {
        try {
            msg.validate_outgoing(state.id(), state.keypair().get(), 60);
        } catch (const dqvn::ProtocolException& e) {
            return e.error_num();
        }
        return 0;
    }
}

class MessageDestRouteSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageDestRouteSuite);
    CPPUNIT_TEST(testBroadcastDest);
    CPPUNIT_TEST(testOneHopDest);
    CPPUNIT_TEST(testHelloDest);
    CPPUNIT_TEST(testSourceRouteStructure);
    CPPUNIT_TEST(testSourceRouteReceiver);
    CPPUNIT_TEST(testSourceRouteTtl);
    CPPUNIT_TEST(testRouteOnOtherSemanticsRejected);
    CPPUNIT_TEST(testSourceRouteFieldParsing);
    CPPUNIT_TEST(testSourceRouteNullBySemantics);
    CPPUNIT_TEST(testSourceRouteSeenByLoopRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testBroadcastDest();
    void testOneHopDest();
    void testHelloDest();
    void testSourceRouteStructure();
    void testSourceRouteReceiver();
    void testSourceRouteTtl();
    void testRouteOnOtherSemanticsRejected();
    void testSourceRouteFieldParsing();
    void testSourceRouteNullBySemantics();
    void testSourceRouteSeenByLoopRejected();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageDestRouteSuite);

// A broadcast names the wildcard and nothing else, in either direction: a
// concrete dest would narrow it to one recipient the sender did not choose.
void
MessageDestRouteSuite::testBroadcastDest()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_destbc");

    const dqvn::Message same = make_broadcast(state, "*");
    CPPUNIT_ASSERT_EQUAL(0, receive_error(same, dqvn_test::test_receiver_id()));
    CPPUNIT_ASSERT_EQUAL(0, send_error(same, state));

    const dqvn::Message narrowed = make_broadcast(state, "N_node2");
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID),
                         receive_error(narrowed, dqvn_test::test_receiver_id()));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID), send_error(narrowed, state));
}

// A one-hop message is addressed to the component that handles it.  Only a
// hello may use the wildcard, so a ping to "*" has no recipient.
void
MessageDestRouteSuite::testOneHopDest()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_desthop");

    const dqvn::Message here = make_ping(state, dqvn_test::test_receiver_id());
    CPPUNIT_ASSERT_EQUAL(0, receive_error(here, dqvn_test::test_receiver_id()));
    CPPUNIT_ASSERT_EQUAL(0, send_error(here, state));

    // Received at a component it does not name.
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID),
                         receive_error(here, "N_anothernode"));

    // Never sent to the wildcard; received to the wildcard is equally invalid.
    const dqvn::Message wild = make_ping(state, "*");
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID),
                         receive_error(wild, dqvn_test::test_receiver_id()));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID), send_error(wild, state));

    // The sending side cannot know the receiver of a direct message, so any
    // valid concrete dest may go out.
    const dqvn::Message direct = make_ping(state, "C_client9");
    CPPUNIT_ASSERT_EQUAL(0, send_error(direct, state));
}

// A hello may use the wildcard because the listening side sends it on accept,
// before it has read the peer's hello.  Received at a third component it is
// still misaddressed.
void
MessageDestRouteSuite::testHelloDest()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_desthello");

    const dqvn::Message wild = make_node_hello(state, "*");
    CPPUNIT_ASSERT_EQUAL(0, receive_error(wild, dqvn_test::test_receiver_id()));
    CPPUNIT_ASSERT_EQUAL(0, send_error(wild, state));

    // The dialing side knows which peer it dialed and names it.
    const dqvn::Message here = make_node_hello(state, dqvn_test::test_receiver_id());
    CPPUNIT_ASSERT_EQUAL(0, receive_error(here, dqvn_test::test_receiver_id()));
    CPPUNIT_ASSERT_EQUAL(0, send_error(here, state));

    // A hello addressed to a third component is not this one's to answer.
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID),
                         receive_error(here, "N_anothernode"));

    const dqvn::Message elsewhere = make_node_hello(state, "N_node2");
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ID_INVALID),
                         receive_error(elsewhere, dqvn_test::test_receiver_id()));
}

// The structural sourceRoute rules: the route ends at dest, no id repeats, and
// dest is never the wildcard.
void
MessageDestRouteSuite::testSourceRouteStructure()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_destroute");

    const dqvn::Message ok =
        make_source_routed(state, "N_final", {"N_hop", "N_final"});
    CPPUNIT_ASSERT_EQUAL(0, receive_error(ok, "N_hop"));
    CPPUNIT_ASSERT_EQUAL(0, send_error(ok, state));

    // The last entry must name the final recipient.
    const dqvn::Message last_mismatch =
        make_source_routed(state, "N_final", {"N_hop", "N_other"});
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(last_mismatch, "N_hop"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID), send_error(last_mismatch, state));

    // A repeated hop is a loop.
    const dqvn::Message loop =
        make_source_routed(state, "N_final", {"N_hop", "N_a", "N_hop", "N_final"});
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(loop, "N_hop"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID), send_error(loop, state));

    // A source-routed message names its final recipient, never the wildcard.
    const dqvn::Message wild = make_source_routed(state, "*", {});
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(wild, dqvn_test::test_receiver_id()));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID), send_error(wild, state));
}

// The receiver-side rule: a source-routed message names this component as its
// next hop (the head of the route), or, with no hops left, as its dest.
void
MessageDestRouteSuite::testSourceRouteReceiver()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_destrecv");

    const dqvn::Message routed =
        make_source_routed(state, "N_final", {"N_hop", "N_final"});
    CPPUNIT_ASSERT_EQUAL(0, receive_error(routed, "N_hop"));

    // Not the next hop: neither the route head nor the destination.
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(routed, "N_bystander"));

    // The destination, but not yet reached: the route still names N_hop next.
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(routed, "N_final"));

    // An empty route is the end of the route, so it must be here.
    const dqvn::Message arrived = make_source_routed(state, "N_final", {});
    CPPUNIT_ASSERT_EQUAL(0, receive_error(arrived, "N_final"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(arrived, "N_other"));
}

// Every remaining hop consumes one unit of ttl, so a route longer than the ttl
// would be dropped partway and is refused up front.
void
MessageDestRouteSuite::testSourceRouteTtl()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_destttl");

    const std::vector<std::string> route = {"N_hop", "N_mid", "N_final"};

    const dqvn::Message exact = make_source_routed(state, "N_final", route, 3);
    CPPUNIT_ASSERT_EQUAL(0, receive_error(exact, "N_hop"));
    CPPUNIT_ASSERT_EQUAL(0, send_error(exact, state));

    const dqvn::Message short_ttl = make_source_routed(state, "N_final", route, 2);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_TTL_INVALID),
                         receive_error(short_ttl, "N_hop"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_TTL_INVALID), send_error(short_ttl, state));
}

// Only a source-routed message carries a route.  On any other semantics the
// field has no meaning, and a relay must not add one.
void
MessageDestRouteSuite::testRouteOnOtherSemanticsRejected()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_destnoroute");

    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 1;
    const dqvn::Message hop(std::move(ping), state, dqvn_test::test_receiver_id(), 0,
                            {"N_hop", dqvn_test::test_receiver_id()});
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(hop, "N_hop"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID), send_error(hop, state));

    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = "match-hash";
    qso->payload = "encrypted-payload";
    qso->keypart = "key-fragment";
    qso->signature = "callsign-signature";
    qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    const dqvn::Message broadcast(std::move(qso), state, "*", 0, {"N_hop"});
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(broadcast, dqvn_test::test_receiver_id()));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID), send_error(broadcast, state));
}

// sourceRoute is optional, but a present non-null value must be an array of
// strings.  A wrong-typed value used to be dropped in silence, which turned a
// source-routed frame into a route-less one -- and a route-less source-routed
// frame is treated as having reached its destination.  It is now refused at
// parse time with ERR_BAD_FIELD, naming the field.  A null value parses as
// "no route" (recorded in sourceRouteWasNull); whether that is acceptable is
// decided by the message's semantics, which testSourceRouteNullBySemantics()
// covers.
void
MessageDestRouteSuite::testSourceRouteFieldParsing()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_routeparse");
    const dqvn::Message routed =
        make_source_routed(state, "N_final", {"N_hop", "N_final"});
    const nlohmann::json base = nlohmann::json::parse(routed.serialize());

    struct BadValue
    {
        const char* what;
        nlohmann::json value;
    };
    const std::vector<BadValue> bad = {
        { "string",                  "N_hop" },
        { "object",                  nlohmann::json{{"hop", "N_hop"}} },
        { "number",                  7 },
        { "boolean",                 true },
        { "array with a number entry", nlohmann::json::array({"N_hop", 7}) },
    };
    for (const BadValue& c : bad) {
        nlohmann::json frame = base;
        frame["sourceRoute"] = c.value;
        try {
            dqvn::Message::deserialize(frame.dump());
            CPPUNIT_FAIL(std::string("sourceRoute as a ") + c.what + " was accepted");
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL_MESSAGE(c.what, dqvn::ERR_BAD_FIELD, e.error());
            CPPUNIT_ASSERT_EQUAL(5, e.error_num());
            CPPUNIT_ASSERT_MESSAGE(std::string("detail does not name the field for ") + c.what,
                                   std::string(e.what()).find("sourceRoute") != std::string::npos);
        }
    }

    // null is "no route", and an empty array is an empty route.
    nlohmann::json null_route = base;
    null_route["sourceRoute"] = nullptr;
    const dqvn::Message parsed_null = dqvn::Message::deserialize(null_route.dump());
    CPPUNIT_ASSERT(parsed_null.header().sourceRoute.empty());
    CPPUNIT_ASSERT(parsed_null.header().sourceRouteWasNull);

    nlohmann::json empty_route = base;
    empty_route["sourceRoute"] = nlohmann::json::array();
    const dqvn::Message parsed_empty = dqvn::Message::deserialize(empty_route.dump());
    CPPUNIT_ASSERT(parsed_empty.header().sourceRoute.empty());
    CPPUNIT_ASSERT(!parsed_empty.header().sourceRouteWasNull);

    // A valid array parses to the entries in order.
    const dqvn::Message parsed = dqvn::Message::deserialize(base.dump());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), parsed.header().sourceRoute.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_hop"), parsed.header().sourceRoute[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("N_final"), parsed.header().sourceRoute[1]);
}

// A null sourceRoute means "no route".  On a one-hop or broadcast message,
// which never carries a route, that is the same as an absent field and is
// accepted.  On a source-routed message the field must be an array: an empty
// array says the message has reached its final recipient, while a null is
// ERR_ROUTE_INVALID.  This is the distinction that makes a null worth
// recording at parse time.
void
MessageDestRouteSuite::testSourceRouteNullBySemantics()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_routenull");
    const std::string local = dqvn_test::test_receiver_id();

    // one_hop: accepted, with an empty route.
    const dqvn::Message hop = with_null_header_field(make_ping(state, local), "sourceRoute");
    CPPUNIT_ASSERT(hop.header().sourceRoute.empty());
    CPPUNIT_ASSERT(hop.header().sourceRouteWasNull);
    CPPUNIT_ASSERT_EQUAL(0, receive_error(hop, local));
    CPPUNIT_ASSERT_EQUAL(0, send_error(hop, state));

    // broadcast: accepted the same way.
    const dqvn::Message bcast =
        with_null_header_field(make_broadcast(state, "*"), "sourceRoute");
    CPPUNIT_ASSERT_EQUAL(0, receive_error(bcast, local));
    CPPUNIT_ASSERT_EQUAL(0, send_error(bcast, state));

    // source_route: the route is the header field that names the path, so it
    // must be an array.  The frame below would be accepted if the null were
    // read as an empty route and the message were at its final recipient, so
    // the refusal proves the null is what is being rejected.
    const dqvn::Message local_route = make_source_routed(state, local, {local});
    const dqvn::Message null_route = with_null_header_field(local_route, "sourceRoute");
    CPPUNIT_ASSERT(null_route.header().sourceRoute.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(null_route, local));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID), send_error(null_route, state));

    // An empty array on the same frame is legal: it says the message has
    // reached its final recipient, which is `local`.
    nlohmann::json frame = nlohmann::json::parse(local_route.serialize());
    frame["sourceRoute"] = nlohmann::json::array();
    const dqvn::Message empty_route = dqvn::Message::deserialize(frame.dump());
    CPPUNIT_ASSERT(!empty_route.header().sourceRouteWasNull);
    CPPUNIT_ASSERT_EQUAL(0, receive_error(empty_route, local));
    CPPUNIT_ASSERT_EQUAL(0, send_error(empty_route, state));
}

// A route may not lead back through a component the message has already
// traversed: sourceRoute names future hops and seenBy names past ones, so an id
// in both is a loop, exactly like a repeated route entry.
void
MessageDestRouteSuite::testSourceRouteSeenByLoopRejected()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_routeloop");

    // The originator is in seenBy from construction, so a route that passes
    // back through it is a loop.
    const dqvn::Message back_through_origin =
        make_source_routed(state, "N_final", {"N_hop", state.id(), "N_final"});
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(back_through_origin, "N_hop"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         send_error(back_through_origin, state));

    // The same rule for a hop already traversed on a relayed message: seenBy
    // carries the originator and the relaying node, and the route may not name
    // the relaying node again.
    dqvn::Message relay = make_source_routed(state, "N_final", {"N_hop", "N_relay", "N_final"});
    relay.header_mutable().seenBy = {state.id(), "N_relay"};
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_INVALID),
                         receive_error(relay, "N_hop"));

    // A route whose hops are all still ahead is accepted.
    const dqvn::Message ahead =
        make_source_routed(state, "N_final", {"N_hop", "N_mid", "N_final"});
    CPPUNIT_ASSERT_EQUAL(0, receive_error(ahead, "N_hop"));
    CPPUNIT_ASSERT_EQUAL(0, send_error(ahead, state));
}

// ---------------------------------------------------------------------------
// seenBy field parsing and the originator rule
// ---------------------------------------------------------------------------
//
// seenBy is an array of ids, never null, and it always starts with the
// message's originator: the sender seeds the list with its own id and each hop
// appends its own.  protocol.md "Header".  A wrong-typed value is a type error
// (ERR_BAD_FIELD), not an empty list that the receiver later reports as
// ERR_SEENBY_INVALID, which would name the wrong problem.

class MessageSeenBySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageSeenBySuite);
    CPPUNIT_TEST(testSeenByFieldParsing);
    CPPUNIT_TEST(testSeenByStartsWithSource);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSeenByFieldParsing();
    void testSeenByStartsWithSource();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageSeenBySuite);

void
MessageSeenBySuite::testSeenByFieldParsing()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_seenbyparse");
    const nlohmann::json base =
        nlohmann::json::parse(make_ping(state, dqvn_test::test_receiver_id()).serialize());

    struct BadValue
    {
        const char* what;
        nlohmann::json value;
    };
    const std::vector<BadValue> bad = {
        { "string",                   "N_origin" },
        { "object",                   nlohmann::json{{"hop", "N_origin"}} },
        { "number",                   7 },
        { "boolean",                  true },
        { "null",                     nullptr },
        { "array with a number entry", nlohmann::json::array({"N_origin", 7}) },
    };
    for (const BadValue& c : bad) {
        nlohmann::json frame = base;
        frame["seenBy"] = c.value;
        try {
            dqvn::Message::deserialize(frame.dump());
            CPPUNIT_FAIL(std::string("seenBy as a ") + c.what + " was accepted");
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL_MESSAGE(c.what, dqvn::ERR_BAD_FIELD, e.error());
            CPPUNIT_ASSERT_EQUAL(5, e.error_num());
            CPPUNIT_ASSERT_MESSAGE(std::string("detail does not name the field for ") + c.what,
                                   std::string(e.what()).find("seenBy") != std::string::npos);
        }
    }

    // An empty array is a list with no entries.  It parses, and the sender
    // side refuses it: a sent message must name its handler.
    nlohmann::json empty = base;
    empty["seenBy"] = nlohmann::json::array();
    const dqvn::Message empty_msg = dqvn::Message::deserialize(empty.dump());
    CPPUNIT_ASSERT(empty_msg.header().seenBy.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SEENBY_INVALID), send_error(empty_msg, state));

    // A valid array parses to the entries in order.
    nlohmann::json valid = base;
    valid["seenBy"] = nlohmann::json::array({state.id(), "N_relay"});
    const dqvn::Message parsed = dqvn::Message::deserialize(valid.dump());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), parsed.header().seenBy.size());
    CPPUNIT_ASSERT_EQUAL(state.id(), parsed.header().seenBy[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("N_relay"), parsed.header().seenBy[1]);
}

// The first seenBy entry is the originator, so it must equal src; a list that
// starts elsewhere contradicts the header.  The last-entry check against the
// peer on the connection is separate (validate_seenby()).
void
MessageSeenBySuite::testSeenByStartsWithSource()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("N_seenbyorigin");
    const std::string local = dqvn_test::test_receiver_id();

    // A locally built message seeds seenBy with its own id on both sides.
    const dqvn::Message good = make_ping(state, local);
    CPPUNIT_ASSERT_EQUAL(0, send_error(good, state));
    CPPUNIT_ASSERT_NO_THROW(good.validate_without_signature(local, 3600, state.id()));

    // A relayed message keeps the originator first and appends the hop that
    // passed it on.
    dqvn::Message relayed = make_ping(state, local);
    relayed.header_mutable().seenBy = {state.id(), "N_relay"};
    CPPUNIT_ASSERT_NO_THROW(relayed.validate_without_signature(local, 3600, "N_relay"));

    // A list that starts elsewhere is refused in both directions, even when
    // its last entry names the expected peer.
    dqvn::Message bad = make_ping(state, local);
    bad.header_mutable().seenBy = {"N_someoneelse", state.id()};
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SEENBY_INVALID), send_error(bad, state));
    try {
        bad.validate_without_signature(local, 3600, state.id());
        CPPUNIT_FAIL("a seenBy that does not start with src was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_SEENBY_INVALID, e.error());
        CPPUNIT_ASSERT_EQUAL(112, e.error_num());
        CPPUNIT_ASSERT(std::string(e.what()).find("seenBy") != std::string::npos);
        CPPUNIT_ASSERT(std::string(e.what()).find(state.id()) != std::string::npos);
    }
}
