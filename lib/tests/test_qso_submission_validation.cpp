// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Tests for dqvn::validate_qso_submission_payload() (Message.h), the library's
// structural validation of a decoded qsoSubmission_v1 payload: the check the
// node applies before storing a submission and the client applies before
// sending one.  It covers exactly the DQ8 list: matchHash length, keypart
// length, the "iv:ciphertext:tag" structure with its 12/16-byte IV and tag,
// the callsign key's fingerprint being known, signature length, and a
// non-negative revision (the QSO submission's version number).
//
// The rejection cases are table-driven so each row states one mutation of a
// valid payload and the reason it must produce; the accepting case is a test
// of its own, because a table of only rejections would pass for a validator
// that refused everything.

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "Message.h"
#include "crypto/AesGcm.h"

#include "test_message_common.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{

// The URL-safe base64 of `count` copies of `value`: a structurally well-formed
// field of any length the tests need.
std::string
b64_bytes(std::size_t count, uint8_t value)
{
    return dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(count, value));
}

// A structurally well-formed qsoSubmission_v1 payload: every field the
// validator accepts.  The encrypted payload comes from the real AES-GCM wire
// encoder, so the accepting case also pins that the producer's own format
// passes.  The callsign key is the shared test key, which the "known key"
// lookup below accepts.
dqvn::QsoSubmissionPayload
make_valid()
{
    dqvn::QsoSubmissionPayload p;
    p.matchHash = b64_bytes(32, 0x11);
    p.revision = 0;
    p.payload = dqvn::crypto::AesGcm::encrypt_b64(std::vector<uint8_t>(32, 0x22),
                                                  dqvn::Bytes::from_string("{}"));
    p.keypart = b64_bytes(32, 0x33);
    p.signature = b64_bytes(96, 0x44);
    p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    return p;
}

bool
known_key_lookup(const std::string& fingerprint)
{
    return fingerprint == dqvn_test::test_public_key_fingerprint();
}

bool
no_key_lookup(const std::string&)
{
    return false;
}

// The mutations below each break exactly one rule, leaving the rest of the
// payload valid so the reported reason is the one under test.
void
empty_match_hash(dqvn::QsoSubmissionPayload& p)
{
    p.matchHash.clear();
}

void
invalid_base64_match_hash(dqvn::QsoSubmissionPayload& p)
{
    p.matchHash = "!!!!";
}

void
short_match_hash(dqvn::QsoSubmissionPayload& p)
{
    p.matchHash = b64_bytes(31, 0x11);
}

void
long_match_hash(dqvn::QsoSubmissionPayload& p)
{
    p.matchHash = b64_bytes(33, 0x11);
}

void
empty_keypart(dqvn::QsoSubmissionPayload& p)
{
    p.keypart.clear();
}

void
invalid_base64_keypart(dqvn::QsoSubmissionPayload& p)
{
    p.keypart = "!!!!";
}

void
short_keypart(dqvn::QsoSubmissionPayload& p)
{
    p.keypart = b64_bytes(31, 0x33);
}

void
long_keypart(dqvn::QsoSubmissionPayload& p)
{
    p.keypart = b64_bytes(33, 0x33);
}

void
empty_encrypted_payload(dqvn::QsoSubmissionPayload& p)
{
    p.payload.clear();
}

void
payload_without_colons(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(12, 0x01);
}

void
payload_with_one_colon(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(12, 0x01) + ":" + b64_bytes(2, 0x02);
}

void
payload_with_four_fields(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(12, 0x01) + ":" + b64_bytes(2, 0x02) + ":" + b64_bytes(16, 0x03)
        + ":" + b64_bytes(1, 0x04);
}

void
short_iv(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(11, 0x01) + ":" + b64_bytes(2, 0x02) + ":" + b64_bytes(16, 0x03);
}

void
long_iv(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(13, 0x01) + ":" + b64_bytes(2, 0x02) + ":" + b64_bytes(16, 0x03);
}

void
invalid_base64_iv(dqvn::QsoSubmissionPayload& p)
{
    p.payload = "!!!!:" + b64_bytes(2, 0x02) + ":" + b64_bytes(16, 0x03);
}

void
empty_ciphertext(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(12, 0x01) + "::" + b64_bytes(16, 0x03);
}

void
invalid_base64_ciphertext(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(12, 0x01) + ":!!!!:" + b64_bytes(16, 0x03);
}

void
short_tag(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(12, 0x01) + ":" + b64_bytes(2, 0x02) + ":" + b64_bytes(15, 0x03);
}

void
long_tag(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(12, 0x01) + ":" + b64_bytes(2, 0x02) + ":" + b64_bytes(17, 0x03);
}

void
invalid_base64_tag(dqvn::QsoSubmissionPayload& p)
{
    p.payload = b64_bytes(12, 0x01) + ":" + b64_bytes(2, 0x02) + ":!!!!";
}

void
empty_fingerprint(dqvn::QsoSubmissionPayload& p)
{
    p.publicKeyFingerprint.clear();
}

void
invalid_base64_fingerprint(dqvn::QsoSubmissionPayload& p)
{
    p.publicKeyFingerprint = "!!!!";
}

void
short_fingerprint(dqvn::QsoSubmissionPayload& p)
{
    p.publicKeyFingerprint = b64_bytes(31, 0x55);
}

void
long_fingerprint(dqvn::QsoSubmissionPayload& p)
{
    p.publicKeyFingerprint = b64_bytes(33, 0x55);
}

void
unknown_fingerprint(dqvn::QsoSubmissionPayload& p)
{
    // A well-formed 32-byte fingerprint that is not the shared test key's.
    p.publicKeyFingerprint = b64_bytes(32, 0x55);
}

void
empty_signature(dqvn::QsoSubmissionPayload& p)
{
    p.signature.clear();
}

void
invalid_base64_signature(dqvn::QsoSubmissionPayload& p)
{
    p.signature = "!!!!";
}

void
old_ed25519_length_signature(dqvn::QsoSubmissionPayload& p)
{
    p.signature = b64_bytes(64, 0x44);
}

void
short_signature(dqvn::QsoSubmissionPayload& p)
{
    p.signature = b64_bytes(95, 0x44);
}

void
long_signature(dqvn::QsoSubmissionPayload& p)
{
    p.signature = b64_bytes(97, 0x44);
}

void
revision_negative(dqvn::QsoSubmissionPayload& p)
{
    p.revision = -1;
}

void
revision_too_large(dqvn::QsoSubmissionPayload& p)
{
    p.revision = std::numeric_limits<int>::max();
}

// One rejection case: a human-readable name for the assertion message, the
// single mutation of a valid payload, whether the key lookup knows the
// fingerprint, and the reason fragment the validator must return.
struct RejectCase
{
    const char* name;
    void (*mutate)(dqvn::QsoSubmissionPayload&);
    bool key_known;
    const char* expected;
};

} // namespace

class QsoSubmissionValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QsoSubmissionValidationSuite);
    CPPUNIT_TEST(testAcceptsGoodSubmission);
    CPPUNIT_TEST(testRejections);
    CPPUNIT_TEST_SUITE_END();

public:
    void testAcceptsGoodSubmission();
    void testRejections();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QsoSubmissionValidationSuite);

void
QsoSubmissionValidationSuite::testAcceptsGoodSubmission()
{
    // The accepting case: a payload built the way a client builds one passes.
    // The revision is the submission's version number, so 0 (the first
    // submission), positive resubmission numbers, and the shared protocol
    // maximum are all valid at this layer.
    const int revisions[] = {0, 1, 2, static_cast<int>(dqvn::kMaxRevision)};
    for (const int revision : revisions) {
        dqvn::QsoSubmissionPayload p = make_valid();
        p.revision = revision;
        const std::string reason =
            dqvn::validate_qso_submission_payload(p, known_key_lookup);
        CPPUNIT_ASSERT_MESSAGE("revision " + std::to_string(revision) + ": got \"" + reason
                                   + "\"",
                               reason.empty());
    }

    // The payload object's own validate() enforces the same bound.
    dqvn::QsoSubmissionPayload too_large = make_valid();
    too_large.revision = std::numeric_limits<int>::max();
    CPPUNIT_ASSERT_MESSAGE("QsoSubmissionPayload::validate accepted INT_MAX",
                           !too_large.validate().empty());
    CPPUNIT_ASSERT(too_large.validate().find("revision") != std::string::npos);
}

void
QsoSubmissionValidationSuite::testRejections()
{
    static const RejectCase cases[] = {
        {"empty matchHash", empty_match_hash, true, "matchHash is empty"},
        {"matchHash not base64", invalid_base64_match_hash, true,
         "matchHash is not valid base64"},
        {"matchHash too short", short_match_hash, true,
         "matchHash must decode to 32 bytes, got 31"},
        {"matchHash too long", long_match_hash, true,
         "matchHash must decode to 32 bytes, got 33"},

        {"empty keypart", empty_keypart, true, "keypart is empty"},
        {"keypart not base64", invalid_base64_keypart, true, "keypart is not valid base64"},
        {"keypart too short", short_keypart, true,
         "keypart must decode to 32 bytes, got 31"},
        {"keypart too long", long_keypart, true, "keypart must decode to 32 bytes, got 33"},

        {"empty payload", empty_encrypted_payload, true, "payload is empty"},
        {"payload without colons", payload_without_colons, true,
         "payload is not \"iv:ciphertext:tag\""},
        {"payload with one colon", payload_with_one_colon, true,
         "payload is not \"iv:ciphertext:tag\""},
        {"payload with four fields", payload_with_four_fields, true,
         "payload is not \"iv:ciphertext:tag\""},
        {"IV too short", short_iv, true, "payload IV must decode to 12 bytes, got 11"},
        {"IV too long", long_iv, true, "payload IV must decode to 12 bytes, got 13"},
        {"IV not base64", invalid_base64_iv, true, "payload IV is not valid base64"},
        {"empty ciphertext", empty_ciphertext, true, "payload ciphertext is empty"},
        {"ciphertext not base64", invalid_base64_ciphertext, true,
         "payload ciphertext is not valid base64"},
        {"tag too short", short_tag, true, "payload tag must decode to 16 bytes, got 15"},
        {"tag too long", long_tag, true, "payload tag must decode to 16 bytes, got 17"},
        {"tag not base64", invalid_base64_tag, true, "payload tag is not valid base64"},

        {"empty fingerprint", empty_fingerprint, true, "publicKeyFingerprint is empty"},
        {"fingerprint not base64", invalid_base64_fingerprint, true,
         "is not a valid key fingerprint"},
        {"fingerprint too short", short_fingerprint, true, "is not a valid key fingerprint"},
        {"fingerprint too long", long_fingerprint, true, "is not a valid key fingerprint"},
        {"unknown key", unknown_fingerprint, false,
         "names no callsign signing key known"},

        {"empty signature", empty_signature, true, "signature is empty"},
        {"signature not base64", invalid_base64_signature, true,
         "signature is not valid base64"},
        {"signature old 64-byte length", old_ed25519_length_signature, true,
         "signature must decode to 96 bytes, got 64"},
        {"signature too short", short_signature, true,
         "signature must decode to 96 bytes, got 95"},
        {"signature too long", long_signature, true,
         "signature must decode to 96 bytes, got 97"},

        {"negative revision", revision_negative, true,
         "is not a valid submission revision"},
        {"revision above maximum", revision_too_large, true,
         "is not a valid submission revision"},
    };

    for (const RejectCase& c : cases) {
        dqvn::QsoSubmissionPayload p = make_valid();
        c.mutate(p);
        // The unknown-key case is the one that stays structurally valid; every
        // other case leaves the shared test key in place.
        const std::string reason = dqvn::validate_qso_submission_payload(
            p, c.key_known ? known_key_lookup : no_key_lookup);
        CPPUNIT_ASSERT_MESSAGE(std::string(c.name) + ": expected a rejection, got none",
                               !reason.empty());
        CPPUNIT_ASSERT_MESSAGE(std::string(c.name) + ": got \"" + reason + "\"",
                               reason.find(c.expected) != std::string::npos);
    }
}