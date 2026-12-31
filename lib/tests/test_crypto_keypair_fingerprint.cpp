// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the KeyPair fingerprint: KeyPair::fingerprint_bytes() (the
// full 256-bit digest, pure virtual and overridden by Ed25519KeyPair and
// RsaKeyPair), KeyPair::fingerprint_int() and fingerprint() (the first 64 bits,
// as a uint64_t and rendered), KeyPair::fingerprint_long() (the full digest
// rendered) and the parsers fingerprint_from_string() and
// fingerprint_bytes_from_string().
//
// The fingerprint is SHA-256 of the public key's raw bytes -- the raw 32-byte
// key for Ed25519, the raw modulus for RSA -- rendered as four-digit hex groups
// ("1837 43ef ca8b 1497", or the full sixteen groups).  These tests pin the
// primitive against known-answer fixtures computed outside this codebase (so a
// regression in the hashing, the byte order, or the parser fails a golden
// assertion rather than being checked against itself), that a private- and a
// public-only keypair with the same public half agree, that the fingerprint
// does not depend on the private key, and that the parsers accept the rendered
// forms and reject malformed ones.
//
// The fixtures are throwaway test keys, generated once with libcrypto for this
// file only and belonging to no network identity.  The expected fingerprints
// were computed independently with sha256sum of the key's raw bytes, which is
// what makes them known answers rather than a snapshot of this code's output.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include "Base64.h"
#include "Bytes.h"
#include "crypto/Ed25519KeyPair.h"
#include "crypto/KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "crypto/Sha256.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    // The Ed25519 public key whose raw 32 bytes are
    //   2fafbf4e f4aef91f c1433ac9 09a0c8e8 08acce38 86f8dcca 73db206a 1e427600
    // (the SPKI DER in the PEM wraps exactly those bytes).  sha256sum of them
    // begins 183743efca8b1497, so the fingerprint is "1837 43ef ca8b 1497".
    const char* const kKnownEd25519PublicPem =
        R"(-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAL6+/TvSu+R/BQzrJCaDI6AiszjiG+NzKc9sgah5CdgA=
-----END PUBLIC KEY-----
)";

    // The matching Ed25519 private key: the PEM body is a PKCS#8 block whose
    // last 32 bytes are the raw seed, and the derived public half is the one
    // above, so the private and public fixtures agree by construction.
    const char* const kKnownEd25519PrivatePem =
        R"(-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIFKuTF0B0SEcIzAep2nXCK4jttrWvZu4799NQZ+0v5fw
-----END PRIVATE KEY-----
)";

    // A 2048-bit RSA public key.  Its modulus (256 bytes, big-endian, no DER
    // or PEM wrapping) hashes to 680b7df7298b7c5c..., so the fingerprint is
    // "680b 7df7 298b 7c5c".
    const char* const kKnownRsaPublicPem =
        R"(-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsSHzmDO5MfesKdmkILAw
hIRX8CZ/c0f9ZUkY94D8buBeGNPPmgvHkfxTWmBoi5idWDX3EHC3wtjDDZgVYk7D
SIMBiX4uqZX1PRmUn3cPWcT2Sg6VrCPg59q8xO77f754YwJt8nKTMrPH+YORCHZC
7QF/WjaTNgnIwCRAj1y1ZPXW7go46pBZOoFW9FLZzsFTPmyI7d75RGNcVOQWlizX
uob8EW5fCm5WkvT3zYuln1hw2wXgD2HsT2a5rJnpZrgNngEnpMahGXihG/9mONUh
JFV36naw+EpRq5jRUmlnDJMlfui4/ysbD2iv4dHk/Cqk70iPOvRlU9Wr4kf3vD6g
qwIDAQAB
-----END PUBLIC KEY-----
)";

    // The matching 2048-bit RSA private key.  Its modulus is the same as the
    // public fixture's, so the two must fingerprint alike.
    const char* const kKnownRsaPrivatePem =
        R"(-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCxIfOYM7kx96wp
2aQgsDCEhFfwJn9zR/1lSRj3gPxu4F4Y08+aC8eR/FNaYGiLmJ1YNfcQcLfC2MMN
mBViTsNIgwGJfi6plfU9GZSfdw9ZxPZKDpWsI+Dn2rzE7vt/vnhjAm3ycpMys8f5
g5EIdkLtAX9aNpM2CcjAJECPXLVk9dbuCjjqkFk6gVb0UtnOwVM+bIjt3vlEY1xU
5BaWLNe6hvwRbl8KblaS9PfNi6WfWHDbBeAPYexPZrmsmelmuA2eASekxqEZeKEb
/2Y41SEkVXfqdrD4SlGrmNFSaWcMkyV+6Lj/KxsPaK/h0eT8KqTvSI869GVT1avi
R/e8PqCrAgMBAAECggEATF4F5sXN/2P3fueNYmZz1H42Z5xBcJNGBUf5kqOysZ7c
EronFBQmC6OM0Dcme6DlnWVOynC+WSwZFCBQf9zTRszsebnEJms3mwsPT50GKj7H
rHATSW8ChROCNSmPlqiowI8IlfGd0ss92S5G9i3+dq4hmORUnYSkX2qBxw1CS28U
juI/CJfvM+2mupmOqhaMTgZur07FFQ/QBnN1vd/jGrBlob7IDV5ei5XXjTwp6dNk
kzBdp3JIXb/+w1FldtFniES3ETEPYutSdOtKTLeU7pFNkI+CpzmLEsGvr5DiMVa5
mqFxmP6xFNk/GAdcOq6NcEHhgkLVWCws3RcOWPXHwQKBgQD2h4ExvtgUUeE0IPGp
7BCWn3qH0yLcRp/m49psxDg6jSifaxHvcFbF5w0mkp8Ur53BEER7QUMWcOynryCD
S0b97ll7QpWiW3Ks7wiAAHv0Hbk1VmNXmDs8jD+C3csz1SIVo+WW9Bq0uTrQkP2L
8Nvape/RnV1WAg4f5jAO+Vz6ywKBgQC37/beB3qNTVUjOyweRC/Smup1rVqvEEr5
OMu5oJ3C/7oj6aYETteSnF9iqoXdpoTWYkEE6YT+FBxdEgM3vAKfH5fgzruvgn/b
eZcOl8qD0EFY7nhOfLJmzHnf2DaR7m8kQ+dFNiS0CtSVSk1KwXDWfhWBiQB7Arko
nhfS3w7VoQKBgHtK+YnvcBF5ga+YakQZE5LA337eUSjpCT9n5O1QlO5zekWAPtAI
1tzS2PjZi0XFLphHkngyA2NNxo12QERpeW+1rHrAqiUwpwFl6lJZ66QC2YWbVsOQ
FtAJNBo24lFh3lIETeZY3qJToN5+JM+//bQ0GOQ0V2GUVYwOiypx+9ZRAoGAcA0r
Io8DxVi66L9/XODFEVN2SUHV4JfYVIKY+PgzozsONhp8HFu7T4EbSov/CMwMWF16
pndroSy3Kqtycl2Ca1VfvH+0LnMdWKJ1t1oY8LvJU1fSyl2EgMNH62lXtQa/hiQn
my4kpdmDL38YHtZA2ynsCAFh3Y4HJgtJEBj6fIECgYARJ0UFlr2iMHfV4Vpd06vi
RS/0QDd5HYJvsJjyjnvgCv/JT2G1sdcUJQk9QsiaTTj43/pGOqYdm6zx/eX2mSnS
TsPGo90Uuw/TaoJq16Pv4faf3qEC6fOY6xtRh4NpprraUeqOzCcEMXm+9ejrLMTw
5CxUlGGzl0F3C3EXJ3Mp3g==
-----END PRIVATE KEY-----
)";

    // The golden fingerprints, as fingerprint() renders them, as well as the full
    // SHA-256 digest and the way fingerprint_long() renders it.
    const char* const kKnownEd25519Fingerprint = "1837 43ef ca8b 1497";
    const char* const kKnownRsaFingerprint = "680b 7df7 298b 7c5c";

    const char* const kKnownEd25519FingerprintBytesHex =
        "183743efca8b1497535136d96fa5df92fee24ae02d6318f1f8e708bea322f844";
    const char* const kKnownRsaFingerprintBytesHex =
        "680b7df7298b7c5c12b0abf8fa1ce3447c912c81d828b50e3c6dc0053c10adf4";

    const char* const kKnownEd25519LongFingerprint =
        "1837 43ef ca8b 1497 5351 36d9 6fa5 df92 fee2 4ae0 2d63 18f1 f8e7 08be a322 f844";
    const char* const kKnownRsaLongFingerprint =
        "680b 7df7 298b 7c5c 12b0 abf8 fa1c e344 7c91 2c81 d828 b50e 3c6d c005 3c10 adf4";

    // The same digests in the wire form (fingerprint_wire()): URL-safe base64,
    // no padding, 43 characters.  Encoded independently from the digest hex
    // above, so a regression in the wire encoding fails a known-answer check.
    const char* const kKnownEd25519WireFingerprint =
        "GDdD78qLFJdTUTbZb6Xfkv7iSuAtYxjx-OcIvqMi-EQ";
    const char* const kKnownRsaWireFingerprint =
        "aAt99ymLfFwSsKv4-hzjRHyRLIHYKLUOPG3ABTwQrfQ";
}

// Tests for the fingerprint on both subclasses and the shared parser.
class KeyPairFingerprintSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeyPairFingerprintSuite);
    CPPUNIT_TEST(testKnownEd25519PublicKeyFingerprint);
    CPPUNIT_TEST(testKnownEd25519PrivateKeyFingerprint);
    CPPUNIT_TEST(testKnownRsaPublicKeyFingerprint);
    CPPUNIT_TEST(testKnownRsaPrivateKeyFingerprint);
    CPPUNIT_TEST(testPublicOnlyMatchesPrivateFetch);
    CPPUNIT_TEST(testFingerprintIsCached);
    CPPUNIT_TEST(testFingerprintIntMatchesRendered);
    CPPUNIT_TEST(testKnownEd25519FingerprintBytes);
    CPPUNIT_TEST(testKnownRsaFingerprintBytes);
    CPPUNIT_TEST(testFingerprintLongKnownVectors);
    CPPUNIT_TEST(testFingerprintLongGroupsFullDigest);
    CPPUNIT_TEST(testFingerprintIntIsFirstDigestBytes);
    CPPUNIT_TEST(testFingerprintBytesCachedAndCopied);
    CPPUNIT_TEST(testFingerprintBytesFromStringRoundTrip);
    CPPUNIT_TEST(testFingerprintBytesFromStringCaseAndWhitespace);
    CPPUNIT_TEST(testFingerprintBytesFromStringTooShortThrows);
    CPPUNIT_TEST(testFingerprintBytesFromStringTooLongThrows);
    CPPUNIT_TEST(testFingerprintBytesFromStringNotHexThrows);
    CPPUNIT_TEST(testFingerprintBytesFromStringEmptyThrows);
    CPPUNIT_TEST(testFingerprintFromStringRoundTrip);
    CPPUNIT_TEST(testFingerprintFromStringCaseAndWhitespace);
    CPPUNIT_TEST(testFingerprintFromStringTooShortThrows);
    CPPUNIT_TEST(testFingerprintFromStringTooLongThrows);
    CPPUNIT_TEST(testFingerprintFromStringNotHexThrows);
    CPPUNIT_TEST(testFingerprintFromStringEmptyThrows);
    CPPUNIT_TEST(testFingerprintFromStringLeadingZeros);
    CPPUNIT_TEST(testFingerprintFromStringValueMatchesKey);
    CPPUNIT_TEST(testFingerprintDiffersByAlgorithm);
    CPPUNIT_TEST(testFingerprintDiffersByKey);
    CPPUNIT_TEST(testGeneratedKeysFingerprintConsistently);
    CPPUNIT_TEST(testFingerprintWireKnownVectors);
    CPPUNIT_TEST(testFingerprintWireRoundTrip);
    CPPUNIT_TEST(testFingerprintWireRejectsMalformed);
    CPPUNIT_TEST_SUITE_END();

public:
    void testKnownEd25519PublicKeyFingerprint();
    void testKnownEd25519PrivateKeyFingerprint();
    void testKnownRsaPublicKeyFingerprint();
    void testKnownRsaPrivateKeyFingerprint();
    void testPublicOnlyMatchesPrivateFetch();
    void testFingerprintIsCached();
    void testFingerprintIntMatchesRendered();
    void testKnownEd25519FingerprintBytes();
    void testKnownRsaFingerprintBytes();
    void testFingerprintLongKnownVectors();
    void testFingerprintLongGroupsFullDigest();
    void testFingerprintIntIsFirstDigestBytes();
    void testFingerprintBytesCachedAndCopied();
    void testFingerprintBytesFromStringRoundTrip();
    void testFingerprintBytesFromStringCaseAndWhitespace();
    void testFingerprintBytesFromStringTooShortThrows();
    void testFingerprintBytesFromStringTooLongThrows();
    void testFingerprintBytesFromStringNotHexThrows();
    void testFingerprintBytesFromStringEmptyThrows();
    void testFingerprintFromStringRoundTrip();
    void testFingerprintFromStringCaseAndWhitespace();
    void testFingerprintFromStringTooShortThrows();
    void testFingerprintFromStringTooLongThrows();
    void testFingerprintFromStringNotHexThrows();
    void testFingerprintFromStringEmptyThrows();
    void testFingerprintFromStringLeadingZeros();
    void testFingerprintFromStringValueMatchesKey();
    void testFingerprintDiffersByAlgorithm();
    void testFingerprintDiffersByKey();
    void testGeneratedKeysFingerprintConsistently();
    void testFingerprintWireKnownVectors();
    void testFingerprintWireRoundTrip();
    void testFingerprintWireRejectsMalformed();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeyPairFingerprintSuite);

void
KeyPairFingerprintSuite::testKnownEd25519PublicKeyFingerprint()
{
    // A public-key-only keypair (loaded from the SPKI PEM, no private half)
    // must fingerprint from the raw public key it was built from.  This is the
    // case the key cache exercises: a peer's key arrives as a PEM and only its
    // public half is ever parsed.
    const dqvn::crypto::Ed25519KeyPair key =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    CPPUNIT_ASSERT(!key.has_private());
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownEd25519Fingerprint), key.fingerprint());
}

void
KeyPairFingerprintSuite::testKnownEd25519PrivateKeyFingerprint()
{
    const dqvn::crypto::Ed25519KeyPair key =
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem(kKnownEd25519PrivatePem);
    CPPUNIT_ASSERT(key.has_private());
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownEd25519Fingerprint), key.fingerprint());

    // The algorithm-agnostic loader now dispatches only P-384 and RSA, so the
    // Ed25519 fixture is rejected as an unsupported algorithm.
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::KeyPair::load_private_key_pem(kKnownEd25519PrivatePem),
        std::invalid_argument);
}

void
KeyPairFingerprintSuite::testKnownRsaPublicKeyFingerprint()
{
    const dqvn::crypto::RsaKeyPair key =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT(!key.has_private());
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownRsaFingerprint), key.fingerprint());
}

void
KeyPairFingerprintSuite::testKnownRsaPrivateKeyFingerprint()
{
    const dqvn::crypto::RsaKeyPair key =
        dqvn::crypto::RsaKeyPair::load_private_key_pem(kKnownRsaPrivatePem);
    CPPUNIT_ASSERT(key.has_private());
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownRsaFingerprint), key.fingerprint());

    const std::unique_ptr<dqvn::crypto::KeyPair> generic =
        dqvn::crypto::KeyPair::load_private_key_pem(kKnownRsaPrivatePem);
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownRsaFingerprint),
                         generic->fingerprint());
}

void
KeyPairFingerprintSuite::testPublicOnlyMatchesPrivateFetch()
{
    // Fingerprinting must not need the private key: a verify-only keypair built
    // from the public half alone agrees with the full keypair, for both
    // algorithms.  The RSA path is the one that matters most, because its
    // fingerprint is the raw modulus and only the public DER is present in a
    // verify-only object.
    const dqvn::crypto::Ed25519KeyPair ed_full =
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem(kKnownEd25519PrivatePem);
    const dqvn::crypto::Ed25519KeyPair ed_public =
        dqvn::crypto::Ed25519KeyPair::from_public_key(ed_full.public_key());
    CPPUNIT_ASSERT(!ed_public.has_private());
    CPPUNIT_ASSERT_EQUAL(ed_full.fingerprint(), ed_public.fingerprint());
    CPPUNIT_ASSERT_EQUAL(ed_full.fingerprint_long(), ed_public.fingerprint_long());
    CPPUNIT_ASSERT_EQUAL(ed_full.fingerprint_int(), ed_public.fingerprint_int());
    CPPUNIT_ASSERT(ed_full.fingerprint_bytes() == ed_public.fingerprint_bytes());

    const dqvn::crypto::RsaKeyPair rsa_full =
        dqvn::crypto::RsaKeyPair::load_private_key_pem(kKnownRsaPrivatePem);
    const dqvn::crypto::RsaKeyPair rsa_public =
        dqvn::crypto::RsaKeyPair::from_public_key(rsa_full.public_key());
    CPPUNIT_ASSERT(!rsa_public.has_private());
    CPPUNIT_ASSERT_EQUAL(rsa_full.fingerprint(), rsa_public.fingerprint());
    CPPUNIT_ASSERT_EQUAL(rsa_full.fingerprint_long(), rsa_public.fingerprint_long());
    CPPUNIT_ASSERT_EQUAL(rsa_full.fingerprint_int(), rsa_public.fingerprint_int());
    CPPUNIT_ASSERT(rsa_full.fingerprint_bytes() == rsa_public.fingerprint_bytes());
}

void
KeyPairFingerprintSuite::testFingerprintIsCached()
{
    // The fingerprint is a pure function of the public key, so computing it
    // twice must return the same value (the cache is internal; this also pins
    // that a const method may populate it).  A copy carries the value.
    const dqvn::crypto::Ed25519KeyPair key =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    const std::string first = key.fingerprint();
    const std::string second = key.fingerprint();
    CPPUNIT_ASSERT_EQUAL(first, second);

    dqvn::crypto::Ed25519KeyPair copy = key;
    CPPUNIT_ASSERT_EQUAL(first, copy.fingerprint());

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT_EQUAL(rsa.fingerprint(), rsa.fingerprint());
}

void
KeyPairFingerprintSuite::testKnownEd25519FingerprintBytes()
{
    // The full digest is SHA-256 of the raw 32-byte public key, a 32-byte value
    // whose bytes are pinned here independently of the code.
    const dqvn::crypto::Ed25519KeyPair key =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    const std::vector<uint8_t> expected =
        dqvn::Bytes::from_hex(kKnownEd25519FingerprintBytesHex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(32), expected.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(32), key.fingerprint_bytes().size());
    CPPUNIT_ASSERT(key.fingerprint_bytes() == expected);
}

void
KeyPairFingerprintSuite::testKnownRsaFingerprintBytes()
{
    // For RSA the hash is over the raw modulus, so the digest is not that of the
    // DER (which would be a different value); the fixture pins the modulus
    // interpretation.
    const dqvn::crypto::RsaKeyPair key =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    const std::vector<uint8_t> expected =
        dqvn::Bytes::from_hex(kKnownRsaFingerprintBytesHex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(32), key.fingerprint_bytes().size());
    CPPUNIT_ASSERT(key.fingerprint_bytes() == expected);

    // Not the digest of the key's DER public_key(), which is what a "hash the
    // key bytes" implementation would produce.
    CPPUNIT_ASSERT(dqvn::crypto::Sha256::hash(key.public_key()) != expected);
}

void
KeyPairFingerprintSuite::testFingerprintLongKnownVectors()
{
    // fingerprint_long() renders all 256 bits in the fingerprint() style:
    // sixteen groups of four lowercase hex digits.
    const dqvn::crypto::Ed25519KeyPair ed =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownEd25519LongFingerprint),
                         ed.fingerprint_long());

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownRsaLongFingerprint),
                         rsa.fingerprint_long());

    // The generic base renders the same string through the virtual for RSA;
    // Ed25519 is no longer dispatched by the generic loader.
    const std::unique_ptr<dqvn::crypto::KeyPair> rsa_base =
        dqvn::crypto::KeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownRsaLongFingerprint),
                         rsa_base->fingerprint_long());
}

void
KeyPairFingerprintSuite::testFingerprintLongGroupsFullDigest()
{
    // The long rendering is the full digest's hex with a space every four
    // digits, not the short rendering padded out or truncated.
    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    const std::string hex =
        dqvn::Bytes::to_hex(rsa.fingerprint_bytes());
    CPPUNIT_ASSERT_EQUAL(std::size_t(64), hex.size());

    std::string expected;
    for (std::size_t i = 0; i < hex.size(); i += 4) {
        if (i != 0)
            expected += ' ';
        expected.append(hex, i, 4);
    }
    // Hold the rendering once: two calls would be two temporaries, and a range
    // built from .begin() and .end() of different objects is not a range.
    const std::string long_fp = rsa.fingerprint_long();
    CPPUNIT_ASSERT_EQUAL(expected, long_fp);
    CPPUNIT_ASSERT_EQUAL(std::size_t(15),
                         static_cast<std::size_t>(
                             std::count(long_fp.begin(), long_fp.end(), ' ')));

    // The short fingerprint is exactly the first four groups of the long one.
    CPPUNIT_ASSERT_EQUAL(rsa.fingerprint(), long_fp.substr(0, 19));
}

void
KeyPairFingerprintSuite::testFingerprintIntIsFirstDigestBytes()
{
    // fingerprint_int() is the big-endian first 64 bits of fingerprint_bytes(),
    // for both algorithms: the integer is a view of the digest, not a separate
    // computation.
    const dqvn::crypto::Ed25519KeyPair ed =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    const std::vector<uint8_t> ed_bytes = ed.fingerprint_bytes();
    uint64_t expected = 0;
    for (std::size_t i = 0; i < 8; ++i)
        expected = (expected << 8) | ed_bytes[i];
    CPPUNIT_ASSERT_EQUAL(expected, ed.fingerprint_int());

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    const std::vector<uint8_t> rsa_bytes = rsa.fingerprint_bytes();
    expected = 0;
    for (std::size_t i = 0; i < 8; ++i)
        expected = (expected << 8) | rsa_bytes[i];
    CPPUNIT_ASSERT_EQUAL(expected, rsa.fingerprint_int());
}

void
KeyPairFingerprintSuite::testFingerprintBytesCachedAndCopied()
{
    // Both the full digest and the integer are cached, so repeated calls agree
    // and a copy carries the cache.  The cached value must equal the value the
    // same object computes from scratch: a fresh keypair from the same PEM is
    // compared against the one whose fingerprint was already taken.
    const dqvn::crypto::Ed25519KeyPair key =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    const std::vector<uint8_t> first = key.fingerprint_bytes();
    const uint64_t first_int = key.fingerprint_int();
    CPPUNIT_ASSERT(key.fingerprint_bytes() == first);
    CPPUNIT_ASSERT_EQUAL(first_int, key.fingerprint_int());

    const dqvn::crypto::Ed25519KeyPair copy = key;
    CPPUNIT_ASSERT(copy.fingerprint_bytes() == first);
    CPPUNIT_ASSERT_EQUAL(first_int, copy.fingerprint_int());

    const dqvn::crypto::Ed25519KeyPair fresh =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    CPPUNIT_ASSERT(fresh.fingerprint_bytes() == first);
    CPPUNIT_ASSERT_EQUAL(first_int, fresh.fingerprint_int());
}

void
KeyPairFingerprintSuite::testFingerprintBytesFromStringRoundTrip()
{
    // Parsing the long rendering gives the full digest back, for both fixtures
    // and for both keypairs.
    const dqvn::crypto::Ed25519KeyPair ed =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_string(
                       ed.fingerprint_long()) == ed.fingerprint_bytes());
    CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_string(
                       kKnownEd25519FingerprintBytesHex)
                   == dqvn::Bytes::from_hex(kKnownEd25519FingerprintBytesHex));

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_string(
                       rsa.fingerprint_long()) == rsa.fingerprint_bytes());
    CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_string(
                       kKnownRsaLongFingerprint)
                   == dqvn::Bytes::from_hex(kKnownRsaFingerprintBytesHex));
}

void
KeyPairFingerprintSuite::testFingerprintBytesFromStringCaseAndWhitespace()
{
    // The parser is case-insensitive and whitespace anywhere is optional, so
    // every spelling of the same digest parses equal.
    const std::vector<uint8_t> expected =
        dqvn::Bytes::from_hex(kKnownEd25519FingerprintBytesHex);
    const std::vector<std::string> spellings = {
        kKnownEd25519FingerprintBytesHex,
        "183743EFCA8B1497535136D96FA5DF92FEE24AE02D6318F1F8E708BEA322F844",
        kKnownEd25519LongFingerprint,
        " 183743ef ca8b1497 535136d9 6fa5df92 fee24ae0 2d6318f1 f8e708be a322f844 ",
        "\t183743efca8b1497\n535136d96fa5df92\rfee24ae02d6318f1f8e708bea322f844",
    };
    for (const std::string& s : spellings) {
        CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_string(s)
                       == expected);
    }
}

void
KeyPairFingerprintSuite::testFingerprintBytesFromStringTooShortThrows()
{
    // The full digest is 64 hex digits.  Anything shorter is refused rather
    // than zero-padded, including the 16-digit short form: a caller holding the
    // short fingerprint must use fingerprint_from_string() instead.
    const std::vector<std::string> too_short = {
        "183743efca8b1497535136d96fa5df92fee24ae02d6318f1f8e708bea322f84",
        kKnownEd25519Fingerprint,
        "183743ef",
    };
    for (const std::string& s : too_short) {
        bool threw = false;
        try {
            (void) dqvn::crypto::KeyPair::fingerprint_bytes_from_string(s);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CPPUNIT_ASSERT(threw);
    }
}

void
KeyPairFingerprintSuite::testFingerprintBytesFromStringTooLongThrows()
{
    // A longer string is refused too, including a valid digest with extra
    // digits appended: a parser that only checked the prefix would accept it
    // and silently return the wrong digest.
    const std::vector<std::string> too_long = {
        "183743efca8b1497535136d96fa5df92fee24ae02d6318f1f8e708bea322f8440",
        std::string(kKnownEd25519FingerprintBytesHex) + "deadbeef",
        std::string(kKnownEd25519LongFingerprint) + " 0",
    };
    for (const std::string& s : too_long) {
        bool threw = false;
        try {
            (void) dqvn::crypto::KeyPair::fingerprint_bytes_from_string(s);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CPPUNIT_ASSERT(threw);
    }
}

void
KeyPairFingerprintSuite::testFingerprintBytesFromStringNotHexThrows()
{
    // Every non-hex character is refused, not dropped: dropping would turn a
    // 64-digit string with a stray character into a 63-digit one and a
    // different digest.
    const std::string base = kKnownEd25519FingerprintBytesHex;
    const std::string long_base = kKnownEd25519LongFingerprint;
    const std::vector<std::string> not_hex = {
        base.substr(0, 63) + "g",
        base.substr(0, 62) + "-" + base.substr(63),
        "0x" + base,
        long_base.substr(0, 78) + "z",
    };
    for (const std::string& s : not_hex) {
        bool threw = false;
        try {
            (void) dqvn::crypto::KeyPair::fingerprint_bytes_from_string(s);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CPPUNIT_ASSERT(threw);
    }
}

void
KeyPairFingerprintSuite::testFingerprintBytesFromStringEmptyThrows()
{
    bool threw = false;
    try {
        (void) dqvn::crypto::KeyPair::fingerprint_bytes_from_string(std::string());
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    // Whitespace alone is an empty fingerprint after stripping.
    threw = false;
    try {
        (void) dqvn::crypto::KeyPair::fingerprint_bytes_from_string(" \t\n ");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);
}

void
KeyPairFingerprintSuite::testFingerprintIntMatchesRendered()
{
    // fingerprint() and fingerprint_int() are two views of one value, and the
    // RSA key agrees through both the concrete class and the generic base.
    const dqvn::crypto::Ed25519KeyPair ed =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownEd25519Fingerprint),
                         ed.fingerprint());

    // "1837 43ef ca8b 1497" is 0x183743efca8b1497.
    CPPUNIT_ASSERT_EQUAL(UINT64_C(0x183743efca8b1497), ed.fingerprint_int());

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT_EQUAL(UINT64_C(0x680b7df7298b7c5c), rsa.fingerprint_int());

    // The generic base agrees on the RSA key through the virtual.
    const std::unique_ptr<dqvn::crypto::KeyPair> rsa_base =
        dqvn::crypto::KeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT_EQUAL(rsa.fingerprint_int(), rsa_base->fingerprint_int());
    CPPUNIT_ASSERT_EQUAL(rsa.fingerprint(), rsa_base->fingerprint());
}

void
KeyPairFingerprintSuite::testFingerprintFromStringRoundTrip()
{
    // Parsing what fingerprint() renders gives the integer fingerprint_int()
    // returns; this is the round-trip a caller does when it has a fingerprint
    // string in hand and wants a cache key.
    const dqvn::crypto::Ed25519KeyPair ed =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    CPPUNIT_ASSERT_EQUAL(ed.fingerprint_int(),
        dqvn::crypto::KeyPair::fingerprint_from_string(ed.fingerprint()));

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT_EQUAL(rsa.fingerprint_int(),
        dqvn::crypto::KeyPair::fingerprint_from_string(rsa.fingerprint()));

    CPPUNIT_ASSERT_EQUAL(UINT64_C(0x183743efca8b1497),
        dqvn::crypto::KeyPair::fingerprint_from_string(kKnownEd25519Fingerprint));
    CPPUNIT_ASSERT_EQUAL(UINT64_C(0x680b7df7298b7c5c),
        dqvn::crypto::KeyPair::fingerprint_from_string(kKnownRsaFingerprint));
}

void
KeyPairFingerprintSuite::testFingerprintFromStringCaseAndWhitespace()
{
    // The parser is case-insensitive and whitespace anywhere is optional, so
    // every spelling of the same value parses equal.
    const uint64_t expected = UINT64_C(0x183743efca8b1497);
    const std::vector<std::string> spellings = {
        "1837 43ef ca8b 1497",
        "183743EF CA8B1497",
        "183743efca8b1497",
        "183743EFCA8B1497",
        "18374 3efca 8b1497",
        " 183743ef ca8b1497 ",
        "\t183743ef\nca8b1497\r",
    };
    for (const std::string& s : spellings) {
        CPPUNIT_ASSERT_EQUAL(expected,
                             dqvn::crypto::KeyPair::fingerprint_from_string(s));
    }
}

void
KeyPairFingerprintSuite::testFingerprintFromStringTooShortThrows()
{
    // The fingerprint is 64 bits: 16 hex digits.  Anything shorter is refused
    // outright rather than zero-padded, so a truncated key id fails loudly.
    const std::vector<std::string> too_short = {
        "183743efca8b149",
        "183743ef",
        "1837 43ef ca8b 149",
    };
    for (const std::string& s : too_short) {
        bool threw = false;
        try {
            (void) dqvn::crypto::KeyPair::fingerprint_from_string(s);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CPPUNIT_ASSERT(threw);
    }
}

void
KeyPairFingerprintSuite::testFingerprintFromStringTooLongThrows()
{
    // A longer string is refused too, including one that is a valid 16-digit
    // fingerprint with extra digits appended: a parser that only checked the
    // prefix would accept it and silently key on the wrong value.
    const std::vector<std::string> too_long = {
        "183743efca8b14970",
        "183743ef ca8b1497 0",
        "183743efca8b1497deadbeef",
    };
    for (const std::string& s : too_long) {
        bool threw = false;
        try {
            (void) dqvn::crypto::KeyPair::fingerprint_from_string(s);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CPPUNIT_ASSERT(threw);
    }
}

void
KeyPairFingerprintSuite::testFingerprintFromStringNotHexThrows()
{
    // Every non-hex character is refused, not interpreted loosely.  If it were
    // dropped, "183743efca8b149g" would parse as the 15-digit "183743efca8b149"
    // -- a different key's prefix.
    const std::vector<std::string> not_hex = {
        "183743efca8b149g",
        "183743efca8b149 ",
        "183743ef-ca8b1497",
        "183743ef:ca8b1497",
        "183743efca8b1497z",
        "1837-43efca8b1497",
    };
    for (const std::string& s : not_hex) {
        bool threw = false;
        try {
            (void) dqvn::crypto::KeyPair::fingerprint_from_string(s);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CPPUNIT_ASSERT(threw);
    }
}

void
KeyPairFingerprintSuite::testFingerprintFromStringEmptyThrows()
{
    bool threw = false;
    try {
        (void) dqvn::crypto::KeyPair::fingerprint_from_string(std::string());
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    // Whitespace alone is an empty fingerprint after stripping.
    threw = false;
    try {
        (void) dqvn::crypto::KeyPair::fingerprint_from_string("   \t \n");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);
}

void
KeyPairFingerprintSuite::testFingerprintFromStringLeadingZeros()
{
    // A fingerprint whose high bytes are zero must not lose them to an integer
    // round-trip: the parser works on the hex string, so "00000000 000000ff"
    // keeps all 16 digits.
    CPPUNIT_ASSERT_EQUAL(UINT64_C(0x00000000000000ff),
        dqvn::crypto::KeyPair::fingerprint_from_string("00000000000000ff"));
    CPPUNIT_ASSERT_EQUAL(UINT64_C(0x00000000000000ff),
        dqvn::crypto::KeyPair::fingerprint_from_string("0000 0000 0000 00ff"));
    CPPUNIT_ASSERT_EQUAL(UINT64_C(0),
        dqvn::crypto::KeyPair::fingerprint_from_string("0000000000000000"));
}

void
KeyPairFingerprintSuite::testFingerprintFromStringValueMatchesKey()
{
    // The parser is the inverse of fingerprint(): for a key whose private half
    // is at hand as well as one that is public-only, the parsed value equals
    // the key's own fingerprint_int().
    const dqvn::crypto::Ed25519KeyPair ed =
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem(kKnownEd25519PrivatePem);
    CPPUNIT_ASSERT_EQUAL(ed.fingerprint_int(),
        dqvn::crypto::KeyPair::fingerprint_from_string(ed.fingerprint()));

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_private_key_pem(kKnownRsaPrivatePem);
    CPPUNIT_ASSERT_EQUAL(rsa.fingerprint_int(),
        dqvn::crypto::KeyPair::fingerprint_from_string(rsa.fingerprint()));
}

void
KeyPairFingerprintSuite::testFingerprintDiffersByAlgorithm()
{
    // The two fixtures are different keys of different algorithms, so their
    // fingerprints differ; this also pins that the value is not a truncated raw
    // key (which would make an RSA fingerprint the first eight modulus bytes).
    const dqvn::crypto::Ed25519KeyPair ed =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT(ed.fingerprint_int() != rsa.fingerprint_int());

    // The RSA fingerprint is not the first eight bytes of the modulus
    // (B121F398 33B931F7), which a raw truncation would return.
    CPPUNIT_ASSERT(UINT64_C(0xb121f39833b931f7) != rsa.fingerprint_int());
    CPPUNIT_ASSERT_EQUAL(std::string("680b 7df7 298b 7c5c"), rsa.fingerprint());
}

void
KeyPairFingerprintSuite::testFingerprintDiffersByKey()
{
    // Two fresh keys of the same algorithm fingerprint differently.
    const dqvn::crypto::Ed25519KeyPair first = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::crypto::Ed25519KeyPair second = dqvn::crypto::Ed25519KeyPair::generate();
    CPPUNIT_ASSERT(first.public_key() != second.public_key());
    CPPUNIT_ASSERT(first.fingerprint_int() != second.fingerprint_int());
    CPPUNIT_ASSERT(first.fingerprint() != second.fingerprint());
}

void
KeyPairFingerprintSuite::testGeneratedKeysFingerprintConsistently()
{
    // A generated keypair, its public half reloaded from the PEM, and its
    // public half rebuilt from raw bytes all agree, for both algorithms.  This
    // drives the real construction paths rather than the fixtures.
    const dqvn::crypto::Ed25519KeyPair ed = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::crypto::Ed25519KeyPair ed_reloaded =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(ed.public_key_pem());
    CPPUNIT_ASSERT_EQUAL(ed.fingerprint(), ed_reloaded.fingerprint());
    CPPUNIT_ASSERT_EQUAL(ed.fingerprint_long(), ed_reloaded.fingerprint_long());
    CPPUNIT_ASSERT_EQUAL(ed.fingerprint_int(), ed_reloaded.fingerprint_int());
    CPPUNIT_ASSERT(ed.fingerprint_bytes() == ed_reloaded.fingerprint_bytes());
    CPPUNIT_ASSERT_EQUAL(std::size_t(32), ed.fingerprint_bytes().size());
    CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_string(
                       ed.fingerprint_long()) == ed.fingerprint_bytes());

    const dqvn::crypto::RsaKeyPair rsa = dqvn::crypto::RsaKeyPair::generate(2048);
    const dqvn::crypto::RsaKeyPair rsa_reloaded =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(rsa.public_key_pem());
    CPPUNIT_ASSERT_EQUAL(rsa.fingerprint(), rsa_reloaded.fingerprint());
    CPPUNIT_ASSERT_EQUAL(rsa.fingerprint_long(), rsa_reloaded.fingerprint_long());
    CPPUNIT_ASSERT_EQUAL(rsa.fingerprint_int(), rsa_reloaded.fingerprint_int());
    CPPUNIT_ASSERT(rsa.fingerprint_bytes() == rsa_reloaded.fingerprint_bytes());
    CPPUNIT_ASSERT_EQUAL(std::size_t(32), rsa.fingerprint_bytes().size());
    CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_string(
                       rsa.fingerprint_long()) == rsa.fingerprint_bytes());

    // A generated key and the fixture key must not share a digest.
    CPPUNIT_ASSERT(ed.fingerprint_bytes()
                   != dqvn::Bytes::from_hex(kKnownEd25519FingerprintBytesHex));
}
void
KeyPairFingerprintSuite::testFingerprintWireKnownVectors()
{
    // fingerprint_wire() is the URL-safe base64 (no padding) of the same
    // 32-byte digest fingerprint_bytes() returns: 43 characters, the form the
    // protocol's publicKeyFingerprint fields carry.  These are the known
    // fixtures' digests, encoded independently with a base64url encoder.
    const dqvn::crypto::Ed25519KeyPair ed =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownEd25519WireFingerprint),
                         ed.fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(std::size_t(43), ed.fingerprint_wire().size());
    CPPUNIT_ASSERT(dqvn::Base64::decode(ed.fingerprint_wire()) == ed.fingerprint_bytes());

    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(kKnownRsaPublicPem);
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownRsaWireFingerprint),
                         rsa.fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(std::size_t(43), rsa.fingerprint_wire().size());
    CPPUNIT_ASSERT(dqvn::Base64::decode(rsa.fingerprint_wire()) == rsa.fingerprint_bytes());
}

void
KeyPairFingerprintSuite::testFingerprintWireRoundTrip()
{
    // fingerprint_bytes_from_wire() is the inverse of fingerprint_wire(), for
    // both algorithms and for a freshly generated key.
    const dqvn::crypto::Ed25519KeyPair ed =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_wire(
                       ed.fingerprint_wire()) == ed.fingerprint_bytes());

    const dqvn::crypto::RsaKeyPair rsa = dqvn::crypto::RsaKeyPair::generate(2048);
    CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_wire(
                       rsa.fingerprint_wire()) == rsa.fingerprint_bytes());

    const dqvn::crypto::Ed25519KeyPair fresh =
        dqvn::crypto::Ed25519KeyPair::generate();
    CPPUNIT_ASSERT(dqvn::crypto::KeyPair::fingerprint_bytes_from_wire(
                       fresh.fingerprint_wire()) == fresh.fingerprint_bytes());
}

void
KeyPairFingerprintSuite::testFingerprintWireRejectsMalformed()
{
    // A wire fingerprint must be base64 that decodes to exactly 32 bytes: the
    // parser is the check a receiver applies to an attacker-controlled
    // publicKeyFingerprint field, so anything else is refused.
    const char* const not_base64[] = {"not base64!", "????", "****"};
    for (const char* const text : not_base64) {
        bool threw = false;
        try {
            dqvn::crypto::KeyPair::fingerprint_bytes_from_wire(text);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CPPUNIT_ASSERT_MESSAGE(std::string("accepted non-base64 \"") + text + "\"", threw);
    }

    // Well-formed base64 of the wrong length: 16 bytes and 64 bytes.
    const std::vector<uint8_t> short_digest(16, 0x5a);
    const std::vector<uint8_t> long_digest(64, 0x5a);
    bool short_threw = false;
    try {
        dqvn::crypto::KeyPair::fingerprint_bytes_from_wire(
            dqvn::Base64::encode_urlsafe(short_digest));
    } catch (const std::invalid_argument&) {
        short_threw = true;
    }
    CPPUNIT_ASSERT(short_threw);
    bool long_threw = false;
    try {
        dqvn::crypto::KeyPair::fingerprint_bytes_from_wire(
            dqvn::Base64::encode_urlsafe(long_digest));
    } catch (const std::invalid_argument&) {
        long_threw = true;
    }
    CPPUNIT_ASSERT(long_threw);

    // The empty string is too short.
    bool empty_threw = false;
    try {
        dqvn::crypto::KeyPair::fingerprint_bytes_from_wire("");
    } catch (const std::invalid_argument&) {
        empty_threw = true;
    }
    CPPUNIT_ASSERT(empty_threw);
}
