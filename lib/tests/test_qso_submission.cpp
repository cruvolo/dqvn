// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::Qso::create_submissions() (Qso.h), the library's port
// of the POC's submission builder: the eight-field match string, its Argon2id
// match hash, the two published key fragments, the encrypted payload and the
// signature, for every timestamp bucket.  The primitive tests for the
// cryptography it composes are in test_dqvn_crypto.cpp; this suite exercises
// the primitives end to end as the network sees them.  Split out of
// test_dqvn_crypto.cpp so both test files stay under 2000 lines.

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include <nlohmann/json.hpp>

#include "Base64.h"
#include "Bytes.h"
#include "Config.h"
#include "HashProfile.h"
#include "Message.h"
#include "Qso.h"
#include "Timestamp.h"
#include "crypto/AesGcm.h"
#include "crypto/Ed25519KeyPair.h"
#include "crypto/KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "test_support.h"

// The suites below use the class heavily, so bring just that one name into
// scope.
using dqvn::HashProfile;

#include <cppunit/extensions/HelperMacros.h>

// Test-only key-pair helper.  The library loads PEM but does not export it, so
// this builds a PEM string from a public key with libcrypto directly.  (The
// same helper lives in test_dqvn_crypto.cpp; each file keeps its own copy so
// neither depends on the other's internal helpers.)
static std::string
pem_from_pkey(EVP_PKEY* pkey, bool is_private)
{
    BIO* bio = BIO_new(BIO_s_mem());
    if (bio == nullptr)
        throw std::runtime_error("test pem_from_pkey: BIO_new failed");
    const int ok = is_private
        ? PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr)
        : PEM_write_bio_PUBKEY(bio, pkey);
    if (ok != 1) {
        BIO_free(bio);
        throw std::runtime_error("test pem_from_pkey: PEM_write_bio failed");
    }
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio, &data);
    std::string pem(data, static_cast<size_t>(len));
    BIO_free(bio);
    return pem;
}

// RSA keys are DER; decode then write PEM.
static std::string
rsa_public_pem(const std::vector<uint8_t>& public_der)
{
    const unsigned char* p = public_der.data();
    EVP_PKEY* pkey = d2i_PUBKEY(nullptr, &p, static_cast<long>(public_der.size()));
    if (pkey == nullptr)
        throw std::runtime_error("test rsa_public_pem: d2i_PUBKEY failed");
    std::string pem = pem_from_pkey(pkey, false);
    EVP_PKEY_free(pkey);
    return pem;
}
// Wire-format checks shared by the submission tests.  The POC renders every
// binary field as URL-safe base64 without '=' padding (RFC 4648 section 5),
// and the encrypted payload as three such fields joined by ':'.
static void
check_urlsafe(const std::string& s)
{
    const std::string alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    CPPUNIT_ASSERT(!s.empty());
    CPPUNIT_ASSERT(s.find('=') == std::string::npos);
    CPPUNIT_ASSERT(s.find_first_not_of(alphabet) == std::string::npos);
}

static void
check_wire_payload(const std::string& payload)
{
    const size_t first = payload.find(':');
    const size_t second = payload.find(':', first + 1);
    CPPUNIT_ASSERT(first != std::string::npos);
    CPPUNIT_ASSERT(second != std::string::npos);
    CPPUNIT_ASSERT(payload.find(':', second + 1) == std::string::npos);
    // The IV (12 bytes) and tag (16 bytes) are fixed-length fields; the
    // ciphertext of a QSO payload is never empty.
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(16), first);
    CPPUNIT_ASSERT(!payload.substr(first + 1, second - first - 1).empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(22), payload.size() - second - 1);
    check_urlsafe(payload.substr(0, first));
    check_urlsafe(payload.substr(second + 1));
}

// The JSON payload create_submissions() signs and encrypts for a QSO, exactly
// as built in Qso.cpp.  Recomputing it here lets a test verify a submission's
// signature without first recovering the AES key (which needs both fragments).
// The QSO must already be normalized, as it is after create_submissions() runs.
static nlohmann::json
expected_payload(const dqvn::Qso& q)
{
    nlohmann::json payload;
    payload["my_call"] = q.my_call();
    payload["their_call"] = q.their_call();
    payload["utc_date"] = dqvn::Timestamp::get_date_for_timestamp(q.timestamp());
    payload["band"] = q.band();
    payload["mode"] = q.mode();
    payload["sat"] = q.sat();
    payload["awards"] = q.awards();
    return payload;
}

// The default hashing context the submission tests use: the active network's
// hash profiles from the shipped default configuration (a Config is
// constructed from a throwaway path, never the operator's config home) and
// the default geometry of 3 buckets of 5 minutes.  Passing them explicitly
// (create_submissions takes no defaults) keeps the tests independent of any
// on-disk profile file.  The Argon2 costs are detuned the way the shipped dev
// network is detuned for speed: the tests exercise the algorithm and the
// submission protocol, while the golden-vector test in test_dqvn_crypto.cpp
// pins the exact production parameters.
static const std::vector<HashProfile>&
default_profiles()
{
    static const std::vector<HashProfile> profiles = []() {
        // A per-call TempDir: constructing a Config at a missing path writes
        // the default document there, so a fixed name would have two runs (or
        // two users) overwrite each other.  The directory is removed when the
        // lambda returns; the profiles are already loaded.
        const dqvn_test::TempDir dir("dqvn-crypto-profile-test-");
        const std::string path = (dir.path() / "config.jsonc").string();
        const dqvn::config::Config cfg(path);
        const std::optional<dqvn::config::Network> active =
            cfg.network_by_name(cfg.network());
        if (!active)
            throw std::runtime_error(
                "test: default configuration has no active network profile");
        std::vector<HashProfile> loaded = active->hash_profiles;
        for (HashProfile& profile : loaded) {
            profile.iterations = 1;
            profile.memory_mib = 32;
            profile.parallelism = 1;
        }
        return loaded;
    }();
    return profiles;
}

// Tests for dqvn::Qso::create_submissions(), the library port of the POC's
// create_submission() (dqvn-poc/dqvn_generator.cpp).  The submission-building
// tests pay real Argon2 cost -- each pays the 512 MiB of the 2026 profile
// three times, once per bucket -- and unwind the result the way the POC's
// validator does: find a shared match hash, XOR the two published key
// fragments to recover the AES key, decrypt the payload, and verify the
// signature against the published public key.  Each submission is a flat
// qsoSubmission_v1 payload (QsoSubmissionPayload), one per bucket.
class QsoSubmissionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QsoSubmissionSuite);
    CPPUNIT_TEST(testSubmissionStructure);
    CPPUNIT_TEST(testNormalizesBeforeSubmit);
    CPPUNIT_TEST(testMatchingPairCollidesAndDecrypts);
    CPPUNIT_TEST(testCrossbandCrossModeSatellitePair);
    CPPUNIT_TEST(testRsaSubmission);
    CPPUNIT_TEST(testNoPrivateKeyThrows);
    CPPUNIT_TEST(testInvalidQsoThrows);
    CPPUNIT_TEST(testBucketCountControlsVariants);
    CPPUNIT_TEST(testCustomProfileChangesHash);
    CPPUNIT_TEST(testEmptyProfilesThrows);
    CPPUNIT_TEST(testInvalidBucketCountThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubmissionStructure();
    void testNormalizesBeforeSubmit();
    void testMatchingPairCollidesAndDecrypts();
    void testCrossbandCrossModeSatellitePair();
    void testRsaSubmission();
    void testNoPrivateKeyThrows();
    void testInvalidQsoThrows();
    void testBucketCountControlsVariants();
    void testCustomProfileChangesHash();
    void testEmptyProfilesThrows();
    void testInvalidBucketCountThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QsoSubmissionSuite);

void
QsoSubmissionSuite::testSubmissionStructure()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::Qso q1("K1ABC", "W2DEF", "40m", "SSB", 1786372259);    // 2026-08-10T14:30:59Z
    q1.set_awards({{"state", "CT"}});
    const std::vector<nlohmann::json> subs1 = q1.create_submissions(kp, 3, 5, default_profiles());

    // One flat qsoSubmission_v1 payload per bucket, each carrying the per-bucket fields
    // alongside the submission's signature and public key.
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), subs1.size());
    for (const nlohmann::json& sub : subs1) {
        CPPUNIT_ASSERT(sub.is_object());
        CPPUNIT_ASSERT(!sub.contains("hashedQsoVariants"));
        CPPUNIT_ASSERT(sub.contains("matchHash"));
        CPPUNIT_ASSERT(sub.contains("revision"));
        CPPUNIT_ASSERT(sub.contains("payload"));
        CPPUNIT_ASSERT(sub.contains("keypart"));
        CPPUNIT_ASSERT(sub.contains("signature"));
        CPPUNIT_ASSERT(sub.contains("publicKeyFingerprint"));
        CPPUNIT_ASSERT_EQUAL(0, sub.at("revision").get<int>());
    }

    // The callsign key fingerprint and the signature are identical in every
    // submission: they cover the one payload all buckets encrypt.
    const std::string key_fp =
        subs1.at(0).at("publicKeyFingerprint").get<std::string>();
    const std::string sig_b64 = subs1.at(0).at("signature").get<std::string>();
    for (const nlohmann::json& sub : subs1) {
        CPPUNIT_ASSERT_EQUAL(key_fp,
                             sub.at("publicKeyFingerprint").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(sig_b64, sub.at("signature").get<std::string>());
    }

    // The fingerprint is the keypair's wire fingerprint -- the URL-safe base64
    // of the SHA-256 of its raw public key -- and it matches the key the
    // callsignSigningKey_v1 message publishes for the same keypair.
    CPPUNIT_ASSERT_EQUAL(kp.fingerprint_wire(), key_fp);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(43), key_fp.size());
    check_urlsafe(key_fp);
    const dqvn::CallsignSigningKeyPayload signing_key =
        dqvn::CallsignSigningKeyPayload::from_keypair(kp);
    CPPUNIT_ASSERT_EQUAL(signing_key.publicKeyFingerprint, key_fp);
    CPPUNIT_ASSERT_EQUAL(kp.public_key_pem(), signing_key.publicKey);

    // The Ed25519 signature of the payload is 64 bytes: 86 URL-safe base64
    // chars without padding.
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(86), sig_b64.size());
    check_urlsafe(sig_b64);

    // Each submission carries the match hash (32 bytes), the encrypted payload,
    // and one key fragment (32 bytes), all in the POC's wire format.
    for (const nlohmann::json& sub : subs1) {
        const std::string match_hash = sub.at("matchHash").get<std::string>();
        const std::string keypart = sub.at("keypart").get<std::string>();
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(43), match_hash.size());
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(43), keypart.size());
        check_urlsafe(match_hash);
        check_urlsafe(keypart);
        check_wire_payload(sub.at("payload").get<std::string>());
    }

    dqvn::crypto::Ed25519KeyPair kp2 = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::Qso q2("W2DEF", "K1ABC", "40m", "SSB", 1786372199);    // 2026-08-10T14:29:59Z -- 2 buckets overlap
    q2.set_awards({{"state", "NY"}});
    const std::vector<nlohmann::json> subs2 = q2.create_submissions(kp2, 3, 5, default_profiles());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), subs2.size());

    int matches = 0;
    for (const nlohmann::json& v1 : subs1) {
        for (const nlohmann::json& v2 : subs2) {
            if (v1.at("matchHash").get<std::string>() == v2.at("matchHash").get<std::string>()) {
                matches++;

                // test key recovery and decode
                const std::vector<uint8_t> keyfrag1 = dqvn::Base64::decode(v1.at("keypart").get<std::string>());
                const std::vector<uint8_t> keyfrag2 = dqvn::Base64::decode(v2.at("keypart").get<std::string>());
                const std::vector<uint8_t> key = dqvn::Bytes::xor_bytes(keyfrag1, keyfrag2);

                const std::vector<uint8_t> plaintext1 =
                    dqvn::crypto::AesGcm::decrypt_b64(key, v1.at("payload").get<std::string>());
                const nlohmann::json dec1 = nlohmann::json::parse(dqvn::Bytes::to_string(plaintext1));
                CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"),      dec1.at("my_call").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"),      dec1.at("their_call").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("2026-08-10"), dec1.at("utc_date").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("40m"),        dec1.at("band").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("SSB"),        dec1.at("mode").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string(""),           dec1.at("sat").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("CT"),         dec1.at("awards").at("state").get<std::string>());

                const std::vector<uint8_t> plaintext2 =
                    dqvn::crypto::AesGcm::decrypt_b64(key, v2.at("payload").get<std::string>());
                const nlohmann::json dec2 = nlohmann::json::parse(dqvn::Bytes::to_string(plaintext2));
                CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"),      dec2.at("my_call").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"),      dec2.at("their_call").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("2026-08-10"), dec2.at("utc_date").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("40m"),        dec2.at("band").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("SSB"),        dec2.at("mode").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string(""),           dec2.at("sat").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("NY"),         dec2.at("awards").at("state").get<std::string>());
            }
        }
    }
    CPPUNIT_ASSERT_EQUAL(2, matches);
}

void
QsoSubmissionSuite::testNormalizesBeforeSubmit()
{
    // An un-normalized QSO is normalized in place before the submission is
    // built, so the payload, the match strings, and the published signature
    // all use the normalized values.  normalize() uppercases each field in
    // place (it does not swap the callsigns; the lexicographic sort for the
    // match string happens inside match_strings()).
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::Qso q("w2def", "k1abc", "40M", "usb", 1786372259);
    const std::vector<nlohmann::json> subs = q.create_submissions(kp, 3, 5, default_profiles());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), subs.size());
    const nlohmann::json& sub = subs.at(0);

    CPPUNIT_ASSERT(q.is_normalized());
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), q.my_call());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), q.their_call());
    CPPUNIT_ASSERT_EQUAL(std::string("40m"), q.band());
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), q.mode());

    // The submission names the callsign key by fingerprint; the key itself
    // travels in a callsignSigningKey_v1 message.  Build that message from the
    // signing keypair and verify the signature against the key it publishes.
    const dqvn::CallsignSigningKeyPayload signing_key =
        dqvn::CallsignSigningKeyPayload::from_keypair(kp);
    CPPUNIT_ASSERT_EQUAL(signing_key.publicKeyFingerprint,
                         sub.at("publicKeyFingerprint").get<std::string>());
    const std::vector<uint8_t> payload_bytes =
        dqvn::Bytes::from_string(expected_payload(q).dump());
    const std::vector<uint8_t> sig =
        dqvn::Base64::decode(sub.at("signature").get<std::string>());
    dqvn::crypto::Ed25519KeyPair pub =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(signing_key.publicKey);
    CPPUNIT_ASSERT(pub.verify(sig, payload_bytes));

    // Every bucket's submission is signed by the same key over the same bytes,
    // so any of them verifies.
    for (const nlohmann::json& s : subs) {
        CPPUNIT_ASSERT(pub.verify(
            dqvn::Base64::decode(s.at("signature").get<std::string>()), payload_bytes));
    }
}

void
QsoSubmissionSuite::testMatchingPairCollidesAndDecrypts()
{
    // The POC's matching pair (dqvn-poc/dqvn_generator.cpp main()): the same
    // contact logged by both stations five minutes apart, within the clock
    // skew window, with the callsigns in the opposite order and sloppy casing
    // on one side.  Their shared buckets must produce identical match hashes,
    // and the two published key fragments must XOR back to the AES key.
    dqvn::crypto::Ed25519KeyPair key_a = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::crypto::Ed25519KeyPair key_b = dqvn::crypto::Ed25519KeyPair::generate();

    dqvn::Qso a("K1ABC", "W2DEF", "20M", "SSB", "2026-04-10T12:01:00Z");
    a.set_awards({{"state", "CT"}, {"dxcc", "USA"}});
    const std::vector<nlohmann::json> subs_a = a.create_submissions(key_a, 3, 5, default_profiles());

    dqvn::Qso b("W2DEF", "K1ABC", "20m", "ssb", "2026-04-10T12:06:00Z");
    b.set_awards({{"state", "NY"}, {"dxcc", "USA"}, {"pota", "US-2001"}});
    const std::vector<nlohmann::json> subs_b = b.create_submissions(key_b, 3, 5, default_profiles());

    // 12:01 floors to 12:00 and 12:06 to 12:05, so the three-bucket windows
    // share the 12:00 and 12:05 buckets.  Find one shared match hash.
    const nlohmann::json* shared_a = nullptr;
    const nlohmann::json* shared_b = nullptr;
    for (const nlohmann::json& x : subs_a) {
        for (const nlohmann::json& y : subs_b) {
            if (x.at("matchHash") == y.at("matchHash")) {
                shared_a = &x;
                shared_b = &y;
                break;
            }
        }
        if (shared_a != nullptr)
            break;
    }
    CPPUNIT_ASSERT(shared_a != nullptr);

    // Recover the AES key as the validator does: keyfrag1 XOR keyfrag2.
    // K1ABC < W2DEF, so side A published keyfrag1 and side B keyfrag2.
    const std::vector<uint8_t> frag_a =
        dqvn::Base64::decode(shared_a->at("keypart").get<std::string>());
    const std::vector<uint8_t> frag_b =
        dqvn::Base64::decode(shared_b->at("keypart").get<std::string>());
    const std::vector<uint8_t> key = dqvn::Bytes::xor_bytes(frag_a, frag_b);

    // Each side encrypted its own payload with that same key; both decrypt.
    const std::vector<uint8_t> payload_a =
        dqvn::crypto::AesGcm::decrypt_b64(key, shared_a->at("payload").get<std::string>());
    const std::vector<uint8_t> payload_b =
        dqvn::crypto::AesGcm::decrypt_b64(key, shared_b->at("payload").get<std::string>());

    // The decrypted payloads are the two stations' views of the same contact.
    const nlohmann::json j_a = nlohmann::json::parse(dqvn::Bytes::to_string(payload_a));
    const nlohmann::json j_b = nlohmann::json::parse(dqvn::Bytes::to_string(payload_b));
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), j_a.at("my_call").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), j_a.at("their_call").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), j_b.at("my_call").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), j_b.at("their_call").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("2026-04-10"), j_a.at("utc_date").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("20m"), j_a.at("band").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), j_a.at("mode").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string(""), j_a.at("sat").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string(""), j_b.at("sat").get<std::string>());
    // The two payloads differ in the awards, so they really are distinct.
    CPPUNIT_ASSERT_EQUAL(std::string("CT"),
                         j_a.at("awards").at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NY"),
                         j_b.at("awards").at("state").get<std::string>());

    // Each side's signature verifies against the callsign key it published (in
    // a callsignSigningKey_v1 message) over its own decrypted payload bytes.
    const dqvn::CallsignSigningKeyPayload signing_a =
        dqvn::CallsignSigningKeyPayload::from_keypair(key_a);
    const dqvn::CallsignSigningKeyPayload signing_b =
        dqvn::CallsignSigningKeyPayload::from_keypair(key_b);
    CPPUNIT_ASSERT_EQUAL(signing_a.publicKeyFingerprint,
                         subs_a.at(0).at("publicKeyFingerprint").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(signing_b.publicKeyFingerprint,
                         subs_b.at(0).at("publicKeyFingerprint").get<std::string>());
    dqvn::crypto::Ed25519KeyPair pub_a =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(signing_a.publicKey);
    CPPUNIT_ASSERT(pub_a.verify(
        dqvn::Base64::decode(subs_a.at(0).at("signature").get<std::string>()), payload_a));
    dqvn::crypto::Ed25519KeyPair pub_b =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(signing_b.publicKey);
    CPPUNIT_ASSERT(pub_b.verify(
        dqvn::Base64::decode(subs_b.at(0).at("signature").get<std::string>()), payload_b));
}

void
QsoSubmissionSuite::testCrossbandCrossModeSatellitePair()
{
    // A crossband, cross-mode satellite contact logged by both stations.  Each
    // side records its own transmit band and mode and the other station's, and
    // both record the satellite name with different spellings.  The DQ15
    // eight-field match string maps each side's values onto its sorted
    // callsign slot, so the two sides still hash identically and collide.
    dqvn::crypto::Ed25519KeyPair key_a = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::crypto::Ed25519KeyPair key_b = dqvn::crypto::Ed25519KeyPair::generate();

    // K1ABC < W2DEF.  K1ABC transmits on 2m SSB, W2DEF on 70cm FM.  One bucket
    // each keeps the Argon2 cost down; both times floor to the same bucket.
    dqvn::Qso a("K1ABC", "W2DEF", "2m", "SSB", "2026-04-10T12:02:00Z");
    a.set_their_band("70cm");
    a.set_their_mode("FM");
    a.set_sat("AO-91");
    a.set_awards({{"state", "CT"}});
    const std::vector<nlohmann::json> subs_a = a.create_submissions(key_a, 1, 5, default_profiles());

    dqvn::Qso b("W2DEF", "K1ABC", "70cm", "FM", "2026-04-10T12:04:00Z");
    b.set_their_band("2m");
    b.set_their_mode("SSB");
    b.set_sat("ao 91");
    b.set_awards({{"state", "NY"}});
    const std::vector<nlohmann::json> subs_b = b.create_submissions(key_b, 1, 5, default_profiles());

    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), subs_a.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), subs_b.size());

    // The satellite spelling normalized to the same name on both sides, and
    // the crossband/cross-mode fields are inputs only: they are not payload
    // fields.
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), a.sat());
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), b.sat());
    CPPUNIT_ASSERT_EQUAL(std::string("70cm"), a.their_band());
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), b.their_mode());

    // The one shared bucket produces the same match hash on both sides.
    const nlohmann::json& sub_a = subs_a.at(0);
    const nlohmann::json& sub_b = subs_b.at(0);
    CPPUNIT_ASSERT_EQUAL(sub_a.at("matchHash").get<std::string>(),
                         sub_b.at("matchHash").get<std::string>());

    // Recover the key from the complementary fragments and decrypt both
    // payloads.  K1ABC < W2DEF, so A published keyfrag1 and B keyfrag2.
    const std::vector<uint8_t> frag_a =
        dqvn::Base64::decode(sub_a.at("keypart").get<std::string>());
    const std::vector<uint8_t> frag_b =
        dqvn::Base64::decode(sub_b.at("keypart").get<std::string>());
    const std::vector<uint8_t> key = dqvn::Bytes::xor_bytes(frag_a, frag_b);
    const std::vector<uint8_t> plain_a =
        dqvn::crypto::AesGcm::decrypt_b64(key, sub_a.at("payload").get<std::string>());
    const std::vector<uint8_t> plain_b =
        dqvn::crypto::AesGcm::decrypt_b64(key, sub_b.at("payload").get<std::string>());
    const nlohmann::json dec_a = nlohmann::json::parse(dqvn::Bytes::to_string(plain_a));
    const nlohmann::json dec_b = nlohmann::json::parse(dqvn::Bytes::to_string(plain_b));

    // Each payload carries its submitter's own transmit band and mode, and both
    // carry the same satellite name, which is what M6 cross-checks.
    CPPUNIT_ASSERT_EQUAL(std::string("2m"), dec_a.at("band").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), dec_a.at("mode").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("70cm"), dec_b.at("band").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("FM"), dec_b.at("mode").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), dec_a.at("sat").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), dec_b.at("sat").get<std::string>());

    // The decrypted payload is byte for byte the one expected_payload()
    // rebuilds, which now includes the satellite name.
    CPPUNIT_ASSERT(plain_a == dqvn::Bytes::from_string(expected_payload(a).dump()));
    CPPUNIT_ASSERT(plain_b == dqvn::Bytes::from_string(expected_payload(b).dump()));
}

void
QsoSubmissionSuite::testRsaSubmission()
{
    // create_submissions is algorithm-agnostic: an RSA keypair produces the
    // same shape, with an RSA public-key PEM and an RSA (RSASSA-PKCS1-v1_5
    // with SHA-256) signature.
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "CW", 1786372259);
    const std::vector<nlohmann::json> subs = q.create_submissions(kp, 3, 5, default_profiles());

    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), subs.size());
    for (const nlohmann::json& sub : subs) {
        CPPUNIT_ASSERT(sub.contains("matchHash"));
        CPPUNIT_ASSERT(sub.contains("payload"));
        CPPUNIT_ASSERT(sub.contains("keypart"));
        check_wire_payload(sub.at("payload").get<std::string>());
    }
    const nlohmann::json& sub = subs.at(0);

    // The callsign key published in a callsignSigningKey_v1 message is the RSA
    // SPKI PEM, and the signature verifies over the exact payload bytes.
    const dqvn::CallsignSigningKeyPayload signing_key =
        dqvn::CallsignSigningKeyPayload::from_keypair(kp);
    CPPUNIT_ASSERT_EQUAL(rsa_public_pem(kp.public_key()), signing_key.publicKey);
    CPPUNIT_ASSERT_EQUAL(signing_key.publicKeyFingerprint,
                         sub.at("publicKeyFingerprint").get<std::string>());
    const std::vector<uint8_t> payload_bytes =
        dqvn::Bytes::from_string(expected_payload(q).dump());
    const std::vector<uint8_t> sig =
        dqvn::Base64::decode(sub.at("signature").get<std::string>());
    dqvn::crypto::RsaKeyPair pub =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(signing_key.publicKey);
    CPPUNIT_ASSERT(pub.verify(sig, payload_bytes));
}

void
QsoSubmissionSuite::testNoPrivateKeyThrows()
{
    // A verify-only keypair (public key but no private key) cannot sign: the
    // submission is rejected up front.
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::crypto::Ed25519KeyPair pub =
        dqvn::crypto::Ed25519KeyPair::from_public_key(kp.public_key());
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    CPPUNIT_ASSERT_THROW(q.create_submissions(pub, 3, 5, default_profiles()),
                         std::invalid_argument);
}

void
QsoSubmissionSuite::testInvalidQsoThrows()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const int64_t ts = 1786372259;

    // A callsign, band, or mode that is (or normalizes to) empty.
    CPPUNIT_ASSERT_THROW(dqvn::Qso("", "W2DEF", "40m", "SSB", ts)
                             .create_submissions(kp, 3, 5, default_profiles()),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Qso("K1ABC", "", "40m", "SSB", ts)
                             .create_submissions(kp, 3, 5, default_profiles()),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Qso("K1ABC", "W2DEF", "", "SSB", ts)
                             .create_submissions(kp, 3, 5, default_profiles()),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Qso("K1ABC", "W2DEF", "40m", "", ts)
                             .create_submissions(kp, 3, 5, default_profiles()),
                         std::invalid_argument);

    // Identical callsigns would make both sides publish the same key fragment,
    // so the key could never be recovered.
    CPPUNIT_ASSERT_THROW(dqvn::Qso("K1ABC", "K1ABC", "40m", "SSB", ts)
                             .create_submissions(kp, 3, 5, default_profiles()),
                         std::invalid_argument);

    // Awards must be a JSON object.
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", ts);
    q.set_awards(nlohmann::json::array({1, 2, 3}));
    CPPUNIT_ASSERT_THROW(q.create_submissions(kp, 3, 5, default_profiles()),
                         std::invalid_argument);
}

void
QsoSubmissionSuite::testBucketCountControlsVariants()
{
    // The caller-supplied bucket count drives the number of submissions: a
    // single bucket (no clock-skew tolerance) yields exactly one submission.
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);    // 2026-08-10T14:30:59Z
    const std::vector<nlohmann::json> subs = q.create_submissions(kp, 1, 5, default_profiles());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), subs.size());
}

void
QsoSubmissionSuite::testCustomProfileChangesHash()
{
    // The caller-supplied profile set is what actually hashes each bucket: a
    // different 2026 salt must produce a different match hash for the same
    // QSO.  A single bucket keeps the Argon2 cost of the two runs low.
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);

    std::vector<HashProfile> altered = default_profiles();
    for (HashProfile& p : altered) {
        if (p.first_year == 0 && p.last_year == 2026)
            p.salt = "SALT_LTE_2026_AAAAAAAAAAAAAAAAAA";
    }

    const std::vector<nlohmann::json> def = q.create_submissions(kp, 1, 5, default_profiles());
    const std::vector<nlohmann::json> custom = q.create_submissions(kp, 1, 5, altered);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), def.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), custom.size());
    CPPUNIT_ASSERT(def.at(0).at("matchHash") != custom.at(0).at("matchHash"));
}

void
QsoSubmissionSuite::testEmptyProfilesThrows()
{
    // An empty profile set is a configuration error (a network with no
    // hashProfiles), so create_submissions rejects it up front with a clear
    // message instead of failing later with an out_of_range from profile
    // selection.
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    const std::vector<HashProfile> empty;
    CPPUNIT_ASSERT_THROW(q.create_submissions(kp, 3, 5, empty), std::invalid_argument);
}

void
QsoSubmissionSuite::testInvalidBucketCountThrows()
{
    // An even bucket count is invalid (the buckets must center on the QSO
    // timestamp), so create_submissions propagates match_strings()'s
    // std::invalid_argument before any hashing happens.
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    CPPUNIT_ASSERT_THROW(q.create_submissions(kp, 4, 5, default_profiles()),
                         std::invalid_argument);
}
