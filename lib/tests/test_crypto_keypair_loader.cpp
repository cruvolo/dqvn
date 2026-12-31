// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the algorithm-agnostic PEM loaders on the KeyPair base class
// (KeyPair::load_public_key_pem() and KeyPair::load_private_key_pem()), which
// read a key of an unspecified make from a PEM string and dispatch it to
// P384KeyPair or RsaKeyPair.  Ed25519 keys are no longer accepted by these
// dispatchers; P-384 is the only identity algorithm.  Split from
// test_dqvn_crypto.cpp to keep each test file within the 2000-line convention;
// the suite registers through the same CPPUNIT_TEST_SUITE mechanism, which the
// runner in test_suite_main.cpp picks up automatically.

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "Bytes.h"
#include "crypto/KeyPair.h"
#include "crypto/P384KeyPair.h"
#include "crypto/RsaKeyPair.h"

#include <cppunit/extensions/HelperMacros.h>

// Render `pkey` as a PEM string, private or public.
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
        throw std::runtime_error("test pem_from_pkey: PEM write failed");
    }
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio, &data);
    const std::string pem(data, static_cast<size_t>(len));
    BIO_free(bio);
    return pem;
}

// A well-formed key of an algorithm the library implements no KeyPair for.
// X25519 private keys are any 32 bytes, and libcrypto derives the public half
// when the raw private key is created.
static EVP_PKEY*
x25519_pkey()
{
    const std::vector<uint8_t> raw_private(32, 0x42);
    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                                  raw_private.data(), raw_private.size());
    if (pkey == nullptr)
        throw std::runtime_error("test x25519_pkey: EVP_PKEY_new_raw_private_key failed");
    return pkey;
}

// A valid EC key on the named curve, for testing that the generic loaders
// dispatch only secp384r1 and reject every other curve.
static EVP_PKEY*
ec_pkey(const char* group)
{
    EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", group);
    if (pkey == nullptr) {
        throw std::runtime_error(
            std::string("test ec_pkey: EVP_PKEY_Q_keygen failed for ") + group);
    }
    return pkey;
}

// Fixtures.  These are throwaway test keys, generated once with libcrypto
// outside this codebase and embedded so the loaders are exercised against PEM
// they did not produce.  They belong to no network identity.  The Ed25519 PEMs
// are now rejection fixtures, since the generic loaders dispatch only P-384
// and RSA.  kKnownMessage is signed by the RSA private key via
// `openssl dgst -sha256 -sign`, the same RSASSA-PKCS1-v1_5 + SHA-256 scheme
// RsaKeyPair::sign() uses; it is deterministic, so signing must reproduce
// these exact bytes.
static const char* const kKnownMessage = "DQVN known-answer test message";

static const char* const kKnownEd25519PublicPem =
    R"(-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAL6+/TvSu+R/BQzrJCaDI6AiszjiG+NzKc9sgah5CdgA=
-----END PUBLIC KEY-----
)";

static const char* const kKnownEd25519PrivatePem =
    R"(-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIFKuTF0B0SEcIzAep2nXCK4jttrWvZu4799NQZ+0v5fw
-----END PRIVATE KEY-----
)";

static const char* const kKnownRsaPublicPem =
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

static const char* const kKnownRsaPrivatePem =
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

static const char* const kKnownRsaSignatureHex =
    "653717d1b18cbb894bcdcb61e230eb83fa2cabcc4b9710287bdb9b82716497ac"
    "5e5acfc16f4d269cd84300afe3466da0f17dab461480e27f38c63be2eff7b35a"
    "0b2a1a47f1f3659523095cf7e90e6d7fd3ef4648d6c889f9a15ca989bd1aa64b"
    "e858e5c1e30c0195dcaf6847e2f02f46812e22b2116f6a5cf4ec1d6d1600cad9"
    "828bb70115230654e35381dc869279dae64cfac52e4ee1224cc654b82d77f4f7"
    "673cb86d60abe1c304ae691e86aea09d141419128e4522e29a904fb24e28e7b6"
    "f410ca30aaa547d093d49a5eb5e821f8d2dbae5a0fe27d04f8536c166b796c13"
    "ccedb9bc4d711924d0e016f66d6ebba7d9cf590269b7006d116334498a605479";

// Tests for KeyPair::load_public_key_pem() and
// KeyPair::load_private_key_pem(), the base class' algorithm-agnostic loaders.
// Each accepted algorithm must come back as the matching subclass carrying
// the same key its own loader would produce, and an algorithm the library
// does not implement (X25519) must be refused rather than guessed at.
class KeyPairGenericLoaderSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeyPairGenericLoaderSuite);
    CPPUNIT_TEST(testLoadP384PublicPem);
    CPPUNIT_TEST(testLoadP384PrivatePem);
    CPPUNIT_TEST(testLoadRsaPublicPem);
    CPPUNIT_TEST(testLoadRsaPrivatePem);
    CPPUNIT_TEST(testRoundTripPem);
    CPPUNIT_TEST(testRejectsEd25519Pem);
    CPPUNIT_TEST(testRejectsWrongCurveEcPem);
    CPPUNIT_TEST(testUnsupportedAlgorithmThrows);
    CPPUNIT_TEST(testWrongPemKindThrows);
    CPPUNIT_TEST(testMalformedPemThrows);
    CPPUNIT_TEST(testEmptyPemThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testLoadP384PublicPem();
    void testLoadP384PrivatePem();
    void testLoadRsaPublicPem();
    void testLoadRsaPrivatePem();
    void testRoundTripPem();
    void testRejectsEd25519Pem();
    void testRejectsWrongCurveEcPem();
    void testUnsupportedAlgorithmThrows();
    void testWrongPemKindThrows();
    void testMalformedPemThrows();
    void testEmptyPemThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeyPairGenericLoaderSuite);

void
KeyPairGenericLoaderSuite::testLoadP384PublicPem()
{
    const dqvn::crypto::P384KeyPair source =
        dqvn::crypto::P384KeyPair::generate();

    const std::unique_ptr<dqvn::crypto::KeyPair> loaded =
        dqvn::crypto::KeyPair::load_public_key_pem(source.public_key_pem());

    CPPUNIT_ASSERT(loaded != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), loaded->algorithm());
    CPPUNIT_ASSERT_EQUAL(384u, loaded->bits());
    CPPUNIT_ASSERT(!loaded->has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(source.public_key()),
                         dqvn::Bytes::to_hex(loaded->public_key()));
    CPPUNIT_ASSERT(dynamic_cast<const dqvn::crypto::P384KeyPair*>(loaded.get())
                   != nullptr);

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    const std::vector<uint8_t> sig = source.sign(msg);
    CPPUNIT_ASSERT(loaded->verify(sig, msg));
    CPPUNIT_ASSERT_THROW(loaded->sign(msg), std::runtime_error);
}

void
KeyPairGenericLoaderSuite::testLoadP384PrivatePem()
{
    const dqvn::crypto::P384KeyPair source =
        dqvn::crypto::P384KeyPair::generate();

    const std::unique_ptr<dqvn::crypto::KeyPair> loaded =
        dqvn::crypto::KeyPair::load_private_key_pem(source.private_key_pem());

    CPPUNIT_ASSERT(loaded != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), loaded->algorithm());
    CPPUNIT_ASSERT_EQUAL(384u, loaded->bits());
    CPPUNIT_ASSERT(loaded->has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(source.private_key()),
                         dqvn::Bytes::to_hex(loaded->private_key()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(source.public_key()),
                         dqvn::Bytes::to_hex(loaded->public_key()));
    CPPUNIT_ASSERT(dynamic_cast<const dqvn::crypto::P384KeyPair*>(loaded.get())
                   != nullptr);

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    const std::vector<uint8_t> loaded_sig = loaded->sign(msg);
    CPPUNIT_ASSERT(source.verify(loaded_sig, msg));
    const std::vector<uint8_t> source_sig = source.sign(msg);
    CPPUNIT_ASSERT(loaded->verify(source_sig, msg));
}

void
KeyPairGenericLoaderSuite::testLoadRsaPublicPem()
{
    const dqvn::crypto::RsaKeyPair source = dqvn::crypto::RsaKeyPair::generate(2048);

    const std::unique_ptr<dqvn::crypto::KeyPair> loaded =
        dqvn::crypto::KeyPair::load_public_key_pem(source.public_key_pem());

    CPPUNIT_ASSERT(loaded != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), loaded->algorithm());
    CPPUNIT_ASSERT_EQUAL(2048u, loaded->bits());
    CPPUNIT_ASSERT(!loaded->has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(source.public_key()),
                         dqvn::Bytes::to_hex(loaded->public_key()));
    CPPUNIT_ASSERT(dynamic_cast<const dqvn::crypto::RsaKeyPair*>(loaded.get()) != nullptr);

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    const std::vector<uint8_t> sig = source.sign(msg);
    CPPUNIT_ASSERT(loaded->verify(sig, msg));
    CPPUNIT_ASSERT_THROW(loaded->sign(msg), std::runtime_error);
}

void
KeyPairGenericLoaderSuite::testLoadRsaPrivatePem()
{
    const dqvn::crypto::RsaKeyPair source = dqvn::crypto::RsaKeyPair::generate(2048);

    const std::unique_ptr<dqvn::crypto::KeyPair> loaded =
        dqvn::crypto::KeyPair::load_private_key_pem(source.private_key_pem());

    CPPUNIT_ASSERT(loaded != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), loaded->algorithm());
    CPPUNIT_ASSERT_EQUAL(2048u, loaded->bits());
    CPPUNIT_ASSERT(loaded->has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(source.private_key()),
                         dqvn::Bytes::to_hex(loaded->private_key()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(source.public_key()),
                         dqvn::Bytes::to_hex(loaded->public_key()));
    CPPUNIT_ASSERT(dynamic_cast<const dqvn::crypto::RsaKeyPair*>(loaded.get()) != nullptr);

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    const std::vector<uint8_t> loaded_sig = loaded->sign(msg);
    CPPUNIT_ASSERT(source.verify(loaded_sig, msg));
    const std::vector<uint8_t> source_sig = source.sign(msg);
    CPPUNIT_ASSERT(loaded->verify(source_sig, msg));
}

void
KeyPairGenericLoaderSuite::testRoundTripPem()
{
    // A generically loaded key must export the same PEM the source did: the
    // dispatcher composes with the exporters, for both algorithms.
    const dqvn::crypto::P384KeyPair p384_source =
        dqvn::crypto::P384KeyPair::generate();
    const std::unique_ptr<dqvn::crypto::KeyPair> p384_loaded =
        dqvn::crypto::KeyPair::load_private_key_pem(p384_source.private_key_pem());
    CPPUNIT_ASSERT_EQUAL(p384_source.private_key_pem(),
                         p384_loaded->private_key_pem());
    CPPUNIT_ASSERT_EQUAL(p384_source.public_key_pem(),
                         p384_loaded->public_key_pem());

    const dqvn::crypto::RsaKeyPair rsa_source = dqvn::crypto::RsaKeyPair::generate(2048);
    const std::unique_ptr<dqvn::crypto::KeyPair> rsa_loaded =
        dqvn::crypto::KeyPair::load_private_key_pem(rsa_source.private_key_pem());
    CPPUNIT_ASSERT_EQUAL(rsa_source.private_key_pem(), rsa_loaded->private_key_pem());
    CPPUNIT_ASSERT_EQUAL(rsa_source.public_key_pem(), rsa_loaded->public_key_pem());
}

void
KeyPairGenericLoaderSuite::testRejectsEd25519Pem()
{
    // Ed25519 is no longer an identity algorithm and the generic loaders must
    // refuse its PEMs by name rather than dispatch to Ed25519KeyPair.
    bool public_rejected = false;
    try {
        dqvn::crypto::KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    } catch (const std::invalid_argument& e) {
        public_rejected = true;
        const std::string what = e.what();
        CPPUNIT_ASSERT(what.find("unsupported") != std::string::npos);
        CPPUNIT_ASSERT(what.find("ED25519") != std::string::npos);
        CPPUNIT_ASSERT(what.find("p384, rsa") != std::string::npos);
    }
    CPPUNIT_ASSERT(public_rejected);

    bool private_rejected = false;
    try {
        dqvn::crypto::KeyPair::load_private_key_pem(kKnownEd25519PrivatePem);
    } catch (const std::invalid_argument& e) {
        private_rejected = true;
        const std::string what = e.what();
        CPPUNIT_ASSERT(what.find("unsupported") != std::string::npos);
        CPPUNIT_ASSERT(what.find("ED25519") != std::string::npos);
        CPPUNIT_ASSERT(what.find("p384, rsa") != std::string::npos);
    }
    CPPUNIT_ASSERT(private_rejected);

    // The passphrase-aware generic loader rejects it the same way.
    bool passphrase_rejected = false;
    try {
        dqvn::crypto::KeyPair::load_private_key_pem(kKnownEd25519PrivatePem,
                                                     std::string("passphrase"));
    } catch (const std::invalid_argument& e) {
        passphrase_rejected = true;
        const std::string what = e.what();
        CPPUNIT_ASSERT(what.find("unsupported") != std::string::npos);
        CPPUNIT_ASSERT(what.find("ED25519") != std::string::npos);
    }
    CPPUNIT_ASSERT(passphrase_rejected);
}

void
KeyPairGenericLoaderSuite::testRejectsWrongCurveEcPem()
{
    // An EC key on another curve must be rejected when it reaches the P-384
    // dispatch, never accepted just because EVP_PKEY_id() is EVP_PKEY_EC.
    static const char* const kOtherCurves[] = {
        "prime256v1",
        "secp256k1",
        "brainpoolP256r1",
    };
    for (const char* const group : kOtherCurves) {
        EVP_PKEY* pkey = ec_pkey(group);
        const std::string public_pem = pem_from_pkey(pkey, false);
        const std::string private_pem = pem_from_pkey(pkey, true);
        EVP_PKEY_free(pkey);

        bool public_rejected = false;
        try {
            dqvn::crypto::KeyPair::load_public_key_pem(public_pem);
        } catch (const std::invalid_argument& e) {
            public_rejected = true;
            CPPUNIT_ASSERT(std::string(e.what()).find(group) != std::string::npos);
        }
        CPPUNIT_ASSERT(public_rejected);

        bool private_rejected = false;
        try {
            dqvn::crypto::KeyPair::load_private_key_pem(private_pem);
        } catch (const std::invalid_argument& e) {
            private_rejected = true;
            CPPUNIT_ASSERT(std::string(e.what()).find(group) != std::string::npos);
        }
        CPPUNIT_ASSERT(private_rejected);

        // The passphrase-aware generic loader reaches the same P-384 pin
        // through key_pair_from_private_pkey().
        bool passphrase_rejected = false;
        try {
            dqvn::crypto::KeyPair::load_private_key_pem(private_pem,
                                                         std::string("passphrase"));
        } catch (const std::invalid_argument& e) {
            passphrase_rejected = true;
            CPPUNIT_ASSERT(std::string(e.what()).find(group) != std::string::npos);
        }
        CPPUNIT_ASSERT(passphrase_rejected);
    }
}

void
KeyPairGenericLoaderSuite::testUnsupportedAlgorithmThrows()
{
    // X25519 keys are structurally ordinary PEM keys, but they are neither
    // P-384 nor RSA.  The loader must refuse them by name rather than hand
    // back a key of the wrong type.
    EVP_PKEY* pkey = x25519_pkey();
    const std::string public_pem = pem_from_pkey(pkey, false);
    const std::string private_pem = pem_from_pkey(pkey, true);
    EVP_PKEY_free(pkey);

    bool public_rejected = false;
    try {
        dqvn::crypto::KeyPair::load_public_key_pem(public_pem);
    } catch (const std::invalid_argument& e) {
        public_rejected = true;
        const std::string what = e.what();
        CPPUNIT_ASSERT(what.find("unsupported") != std::string::npos);
        CPPUNIT_ASSERT(what.find("X25519") != std::string::npos);
        CPPUNIT_ASSERT(what.find("p384, rsa") != std::string::npos);
    }
    CPPUNIT_ASSERT(public_rejected);

    bool private_rejected = false;
    try {
        dqvn::crypto::KeyPair::load_private_key_pem(private_pem);
    } catch (const std::invalid_argument& e) {
        private_rejected = true;
        const std::string what = e.what();
        CPPUNIT_ASSERT(what.find("unsupported") != std::string::npos);
        CPPUNIT_ASSERT(what.find("X25519") != std::string::npos);
        CPPUNIT_ASSERT(what.find("p384, rsa") != std::string::npos);
    }
    CPPUNIT_ASSERT(private_rejected);
}

void
KeyPairGenericLoaderSuite::testWrongPemKindThrows()
{
    // The PEM header selects the kind of key, so a private-key PEM given to
    // the public loader (and the reverse) is a parse failure, not a key.
    const dqvn::crypto::P384KeyPair source =
        dqvn::crypto::P384KeyPair::generate();
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::load_public_key_pem(source.private_key_pem()),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::load_private_key_pem(source.public_key_pem()),
                         std::runtime_error);

    // Same for RSA, whose PEM bodies have a different block size.
    const dqvn::crypto::RsaKeyPair rsa = dqvn::crypto::RsaKeyPair::generate(2048);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::load_public_key_pem(rsa.private_key_pem()),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::load_private_key_pem(rsa.public_key_pem()),
                         std::runtime_error);
}

void
KeyPairGenericLoaderSuite::testMalformedPemThrows()
{
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::load_public_key_pem("not a pem"),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::load_private_key_pem("not a pem"),
                         std::runtime_error);
}

void
KeyPairGenericLoaderSuite::testEmptyPemThrows()
{
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::load_public_key_pem(""), std::runtime_error);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::load_private_key_pem(""), std::runtime_error);
}
// Rejection and known-answer tests for the generic loaders: the fixed Ed25519
// PEMs above must be refused as unsupported algorithms, while the fixed RSA
// PEMs must load, carry the key they name, and agree with the pinned
// signature.  The RSA fixtures never call generate(), so a regression in
// serialization, parsing, or the algorithm dispatch shows up against keys this
// codebase did not produce.
class KeyPairKnownVectorSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeyPairKnownVectorSuite);
    CPPUNIT_TEST(testEd25519PublicKeyPemRejected);
    CPPUNIT_TEST(testEd25519PrivateKeyPemRejected);
    CPPUNIT_TEST(testKnownRsaPublicKeyPem);
    CPPUNIT_TEST(testKnownRsaPrivateKeyPem);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEd25519PublicKeyPemRejected();
    void testEd25519PrivateKeyPemRejected();
    void testKnownRsaPublicKeyPem();
    void testKnownRsaPrivateKeyPem();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeyPairKnownVectorSuite);

void
KeyPairKnownVectorSuite::testEd25519PublicKeyPemRejected()
{
    bool rejected = false;
    try {
        dqvn::crypto::KeyPair::load_public_key_pem(kKnownEd25519PublicPem);
    } catch (const std::invalid_argument& e) {
        rejected = true;
        const std::string what = e.what();
        CPPUNIT_ASSERT(what.find("ED25519") != std::string::npos);
        CPPUNIT_ASSERT(what.find("p384, rsa") != std::string::npos);
    }
    CPPUNIT_ASSERT(rejected);
}

void
KeyPairKnownVectorSuite::testEd25519PrivateKeyPemRejected()
{
    bool rejected = false;
    try {
        dqvn::crypto::KeyPair::load_private_key_pem(kKnownEd25519PrivatePem);
    } catch (const std::invalid_argument& e) {
        rejected = true;
        const std::string what = e.what();
        CPPUNIT_ASSERT(what.find("ED25519") != std::string::npos);
        CPPUNIT_ASSERT(what.find("p384, rsa") != std::string::npos);
    }
    CPPUNIT_ASSERT(rejected);
}

void
KeyPairKnownVectorSuite::testKnownRsaPublicKeyPem()
{
    const std::unique_ptr<dqvn::crypto::KeyPair> kp =
        dqvn::crypto::KeyPair::load_public_key_pem(kKnownRsaPublicPem);

    CPPUNIT_ASSERT(kp != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), kp->algorithm());
    CPPUNIT_ASSERT_EQUAL(2048u, kp->bits());
    CPPUNIT_ASSERT(!kp->has_private());
    CPPUNIT_ASSERT(dynamic_cast<const dqvn::crypto::RsaKeyPair*>(kp.get()) != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownRsaPublicPem), kp->public_key_pem());

    // The pinned RSASSA-PKCS1-v1_5 + SHA-256 signature over the fixed message
    // must verify; flipping one bit of it must not.
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string(kKnownMessage);
    const std::vector<uint8_t> sig = dqvn::Bytes::from_hex(kKnownRsaSignatureHex);
    CPPUNIT_ASSERT(kp->verify(sig, msg));
    std::vector<uint8_t> tampered = sig;
    tampered[0] ^= 0x01;
    CPPUNIT_ASSERT(!kp->verify(tampered, msg));

    CPPUNIT_ASSERT_THROW(kp->sign(msg), std::runtime_error);
}

void
KeyPairKnownVectorSuite::testKnownRsaPrivateKeyPem()
{
    const std::unique_ptr<dqvn::crypto::KeyPair> kp =
        dqvn::crypto::KeyPair::load_private_key_pem(kKnownRsaPrivatePem);

    CPPUNIT_ASSERT(kp != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), kp->algorithm());
    CPPUNIT_ASSERT_EQUAL(2048u, kp->bits());
    CPPUNIT_ASSERT(kp->has_private());
    CPPUNIT_ASSERT(dynamic_cast<const dqvn::crypto::RsaKeyPair*>(kp.get()) != nullptr);
    // The private key's derived public key is the pinned public key.
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownRsaPublicPem), kp->public_key_pem());

    // RSASSA-PKCS1-v1_5 is deterministic, so signing the fixed message must
    // reproduce the pinned signature exactly, and it must verify.
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string(kKnownMessage);
    const std::vector<uint8_t> sig = kp->sign(msg);
    CPPUNIT_ASSERT_EQUAL(std::string(kKnownRsaSignatureHex), dqvn::Bytes::to_hex(sig));
    CPPUNIT_ASSERT(kp->verify(sig, msg));
}
