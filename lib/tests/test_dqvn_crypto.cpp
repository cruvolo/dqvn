// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// Unit tests for the dqvn::crypto module (lib/src/crypto), run via `make test`
// (cppunit): Argon2id match hashing (crypto/Hash.h), SHA-256/HMAC-SHA256
// (crypto/Sha256.h), and the keypair classes (crypto/KeyPair.h with the
// Ed25519KeyPair and RsaKeyPair subclasses).  Split out of test_dqvn.cpp so
// the driver and the non-crypto suites stay small; the suites here register
// through the same CPPUNIT_TEST_SUITE mechanism, which the runner in
// test_dqvn.cpp picks up automatically.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "Bytes.h"
#include "HashProfile.h"
#include "crypto/Ed25519KeyPair.h"
#include "crypto/Hash.h"
#include "crypto/KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "crypto/Sha256.h"

// The suites below use the class heavily, so bring just that one name into
// scope.
using dqvn::HashProfile;

#include <cppunit/extensions/HelperMacros.h>

// Exercises dqvn::crypto::Hash, the Argon2id wrapper around libargon2.  The
// golden vector in testKnownVector was produced by argon2_hash_libargon2()
// from dqvn-poc/dqvn_generator.cpp with the POC's Argon2Params (salt
// "dqvn_system_salt_2026", t=2, m=512 MiB, p=4, 32-byte Argon2id v1.3
// output); the profile below carries exactly those parameters, so a match
// proves Hash and the POC agree on the same input.
static HashProfile
poc_profile()
{
    HashProfile p;
    p.algorithm = "argon2id";
    p.version = "1.3";
    p.salt = "dqvn_system_salt_2026";
    p.iterations = 2;
    p.memory_mib = 512;
    p.parallelism = 4;
    return p;
}

// Cheap costs for the differential and determinism tests, so they do not pay
// the POC's 512 MiB per hash.
static HashProfile
cheap_profile()
{
    HashProfile p = poc_profile();
    p.iterations = 1;
    p.memory_mib = 16;
    p.parallelism = 2;
    return p;
}

class CryptoHashSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CryptoHashSuite);
    CPPUNIT_TEST(testKnownVector);
    CPPUNIT_TEST(testSingleParameterChangesHash);
    CPPUNIT_TEST(testDeterministic);
    CPPUNIT_TEST(testEmptyInputThrows);
    CPPUNIT_TEST(testUnsupportedAlgorithmThrows);
    CPPUNIT_TEST(testUnsupportedVersionThrows);
    CPPUNIT_TEST(testNonPositiveParamsThrows);
    CPPUNIT_TEST(testShortSaltThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testKnownVector();
    void testSingleParameterChangesHash();
    void testDeterministic();
    void testEmptyInputThrows();
    void testUnsupportedAlgorithmThrows();
    void testUnsupportedVersionThrows();
    void testNonPositiveParamsThrows();
    void testShortSaltThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CryptoHashSuite);

void
CryptoHashSuite::testKnownVector()
{
    const std::vector<uint8_t> out =
        dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", poc_profile());
    CPPUNIT_ASSERT_EQUAL(
        std::string("55119a97e55c4db8cad589730086925941ff1ec0f6dc2b4ee3048ef2505abfbf"),
        dqvn::Bytes::to_hex(out));
}

void
CryptoHashSuite::testSingleParameterChangesHash()
{
    // Cheap costs keep the differential test fast (the POC's 512 MiB per hash
    // would dominate); each variant differs from the baseline profile in
    // exactly one parameter.  Changing any one of salt, iterations, memory, or
    // threads (parallelism) must yield a hash that no longer matches the
    // previously generated baseline hash.
    const std::string input = "K2CR|W1AW|20M|SSB|1767225600";
    const HashProfile base = cheap_profile();

    const std::string baseline = dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, base));

    HashProfile p = base;
    p.salt = "a_different_salt_constant";
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, p)) != baseline);

    p = base;
    p.iterations = 2;  // different time cost
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, p)) != baseline);

    p = base;
    p.memory_mib = 32;  // different memory cost
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, p)) != baseline);

    p = base;
    p.parallelism = 4;  // different thread/lane count
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, p)) != baseline);
}

void
CryptoHashSuite::testDeterministic()
{
    const std::string input = "K2CR|W1AW|20M|SSB|1767225600";
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, cheap_profile())),
                         dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, cheap_profile())));
}

void
CryptoHashSuite::testEmptyInputThrows()
{
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash("", poc_profile()), std::invalid_argument);
}

void
CryptoHashSuite::testUnsupportedAlgorithmThrows()
{
    HashProfile p = poc_profile();
    p.algorithm = "argon2i";
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", p),
                         std::invalid_argument);
}

void
CryptoHashSuite::testUnsupportedVersionThrows()
{
    HashProfile p = poc_profile();
    p.version = "1.2";
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", p),
                         std::invalid_argument);
}

void
CryptoHashSuite::testNonPositiveParamsThrows()
{
    // A hand-built profile can bypass HashProfile::from_json()'s checks, so
    // Hash enforces positive costs itself (and thereby never asks argon2 to
    // allocate absurd memory from a negative value).
    const std::string input = "K2CR|W1AW|20M|SSB|1767225600";
    HashProfile p = poc_profile();
    p.iterations = 0;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash(input, p), std::invalid_argument);
    p = poc_profile();
    p.memory_mib = 0;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash(input, p), std::invalid_argument);
    p = poc_profile();
    p.parallelism = 0;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash(input, p), std::invalid_argument);
}

void
CryptoHashSuite::testShortSaltThrows()
{
    // Argon2 rejects salts shorter than 8 bytes; the libargon2 failure must
    // surface as std::runtime_error with its message, not be swallowed.
    HashProfile p = cheap_profile();
    p.salt = "abc";
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", p),
                         std::runtime_error);
}

// SHA-256 and HMAC-SHA256, ported from the POC's sha256_hash()/hmac_sha256()
// (dqvn-poc/dqvn_generator.cpp).  Known vectors are NIST FIPS 180-4 and
// RFC 4231.
class CryptoSha256Suite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CryptoSha256Suite);
    CPPUNIT_TEST(testSha256KnownVectors);
    CPPUNIT_TEST(testHmacKnownVectors);
    CPPUNIT_TEST(testDeterministic);
    CPPUNIT_TEST(testPocKeySplitFlow);
    CPPUNIT_TEST(testHmacEmptyKeyThrows);
    CPPUNIT_TEST(testHmacEmptyMessageThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSha256KnownVectors();
    void testHmacKnownVectors();
    void testDeterministic();
    void testPocKeySplitFlow();
    void testHmacEmptyKeyThrows();
    void testHmacEmptyMessageThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CryptoSha256Suite);

void
CryptoSha256Suite::testSha256KnownVectors()
{
    // NIST FIPS 180-4: SHA-256("abc") and SHA-256("").  The empty input
    // mirrors the POC, which hashes any buffer rather than rejecting empty
    // ones.
    CPPUNIT_ASSERT_EQUAL(
        std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(dqvn::Bytes::from_string("abc"))));

    const std::vector<uint8_t> empty;
    CPPUNIT_ASSERT_EQUAL(
        std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(empty)));
}

void
CryptoSha256Suite::testHmacKnownVectors()
{
    // RFC 4231 test cases 1-3.
    // 1: key = 0x0b * 20, data = "Hi There".
    CPPUNIT_ASSERT_EQUAL(
        std::string("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(
            std::vector<uint8_t>(20, 0x0b), dqvn::Bytes::from_string("Hi There"))));
    // 2: key = "Jefe", data = "what do ya want for nothing?".
    CPPUNIT_ASSERT_EQUAL(
        std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(
            dqvn::Bytes::from_string("Jefe"),
            dqvn::Bytes::from_string("what do ya want for nothing?"))));
    // 3: key = 0xaa * 20, data = 0xdd * 50.
    CPPUNIT_ASSERT_EQUAL(
        std::string("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(
            std::vector<uint8_t>(20, 0xaa), std::vector<uint8_t>(50, 0xdd))));
}

void
CryptoSha256Suite::testDeterministic()
{
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");
    const std::vector<uint8_t> key = dqvn::Bytes::from_string("some test key");
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(msg)),
                         dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(msg)));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(key, msg)),
                         dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(key, msg)));
}

void
CryptoSha256Suite::testPocKeySplitFlow()
{
    // The POC key-splitting flow (dqvn-poc/dqvn_generator.cpp): the AES key is
    // SHA256(match_hash + "|" + match_string), then keyfrag1 =
    // HMAC-SHA256(key, "dqvn_keyfrag_v1|" + match_string).  Both steps must be
    // deterministic so both sides of a QSO derive the same key fragments.
    // match_hash here is the hex of the golden Argon2 match hash; its exact
    // encoding is irrelevant to the flow.
    const std::string match_hash = "55119a97e55c4db8cad589730086925941ff1ec0f6dc2b4ee3048ef2505abfbf";
    const std::string match_string = "K2CR|W1AW|20M|SSB|1767225600";

    const std::vector<uint8_t> key_material =
        dqvn::Bytes::from_string(match_hash + "|" + match_string);
    const std::vector<uint8_t> key = dqvn::crypto::Sha256::hash(key_material);

    // The key must be 32 bytes: it is the AES-256-GCM submission key.
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(32), key.size());

    const std::vector<uint8_t> keyfrag_material =
        dqvn::Bytes::from_string("dqvn_keyfrag_v1|" + match_string);
    const std::vector<uint8_t> keyfrag1 = dqvn::crypto::Sha256::hmac(key, keyfrag_material);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(32), keyfrag1.size());

    // Deterministic: recomputing yields the same key and the same fragment.
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key),
                         dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(key_material)));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(keyfrag1),
                         dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(key, keyfrag_material)));
}

void
CryptoSha256Suite::testHmacEmptyKeyThrows()
{
    const std::vector<uint8_t> empty;
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Sha256::hmac(empty, msg), std::invalid_argument);
}

void
CryptoSha256Suite::testHmacEmptyMessageThrows()
{
    const std::vector<uint8_t> key = dqvn::Bytes::from_string("key");
    const std::vector<uint8_t> empty;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Sha256::hmac(key, empty), std::invalid_argument);
}

// Test-only key-pair helpers.  The library loads PEM but does not export it,
// so the tests build PEM strings from key bytes with libcrypto directly, and
// exercise the file loaders via a throwaway file under the system temp
// directory.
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
    std::string pem(data, static_cast<size_t>(len));
    BIO_free(bio);
    return pem;
}

// Ed25519 keys are raw 32-byte strings; build the EVP_PKEY from raw bytes.
static std::string
ed25519_private_pem(const std::vector<uint8_t>& raw_private)
{
    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                  raw_private.data(), raw_private.size());
    if (pkey == nullptr)
        throw std::runtime_error("test ed25519_private_pem: EVP_PKEY_new_raw_private_key failed");
    std::string pem = pem_from_pkey(pkey, true);
    EVP_PKEY_free(pkey);
    return pem;
}

static std::string
ed25519_public_pem(const std::vector<uint8_t>& raw_public)
{
    EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                                 raw_public.data(), raw_public.size());
    if (pkey == nullptr)
        throw std::runtime_error("test ed25519_public_pem: EVP_PKEY_new_raw_public_key failed");
    std::string pem = pem_from_pkey(pkey, false);
    EVP_PKEY_free(pkey);
    return pem;
}

// RSA keys are DER; decode then write PEM.
static std::string
rsa_private_pem(const std::vector<uint8_t>& private_der)
{
    const unsigned char* p = private_der.data();
    EVP_PKEY* pkey = d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(private_der.size()));
    if (pkey == nullptr)
        throw std::runtime_error("test rsa_private_pem: d2i_AutoPrivateKey failed");
    std::string pem = pem_from_pkey(pkey, true);
    EVP_PKEY_free(pkey);
    return pem;
}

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

static std::string
temp_key_file(const std::string& name)
{
    return (std::filesystem::temp_directory_path() / name).string();
}

static void
write_text_file(const std::string& path, const std::string& contents)
{
    std::ofstream out(path);
    CPPUNIT_ASSERT(out.is_open());
    out << contents;
    CPPUNIT_ASSERT(out.good());
}

// Tests for dqvn::crypto::Ed25519KeyPair: generation, the raw-key and PEM
// constructors/loaders, and sign/verify.  The known-answer vector is RFC 8032
// test case 2 (Ed25519 signing is deterministic).
class KeyPairEd25519Suite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeyPairEd25519Suite);
    CPPUNIT_TEST(testGenerateRoundTrip);
    CPPUNIT_TEST(testBits);
    CPPUNIT_TEST(testRfc8032KnownVector);
    CPPUNIT_TEST(testRawPrivateConstructorDerivesPublic);
    CPPUNIT_TEST(testRawPrivateConstructorWrongSizeThrows);
    CPPUNIT_TEST(testFromPublicKeyVerifyOnly);
    CPPUNIT_TEST(testFromPublicKeyInvalidBytesVerifyFails);
    CPPUNIT_TEST(testSignEmptyThrows);
    CPPUNIT_TEST(testVerifyTamperedSignature);
    CPPUNIT_TEST(testVerifyWrongKey);
    CPPUNIT_TEST(testLoadPrivatePemString);
    CPPUNIT_TEST(testLoadPublicPemString);
    CPPUNIT_TEST(testLoadPrivatePemStream);
    CPPUNIT_TEST(testLoadPrivatePemFile);
    CPPUNIT_TEST(testLoadPublicPemFile);
    CPPUNIT_TEST(testLoadWrongAlgorithmPemThrows);
    CPPUNIT_TEST(testLoadBadPemThrows);
    CPPUNIT_TEST(testLoadMissingFileThrows);
    CPPUNIT_TEST(testPrivateKeyOnVerifyOnlyThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testGenerateRoundTrip();
    void testBits();
    void testRfc8032KnownVector();
    void testRawPrivateConstructorDerivesPublic();
    void testRawPrivateConstructorWrongSizeThrows();
    void testFromPublicKeyVerifyOnly();
    void testFromPublicKeyInvalidBytesVerifyFails();
    void testSignEmptyThrows();
    void testVerifyTamperedSignature();
    void testVerifyWrongKey();
    void testLoadPrivatePemString();
    void testLoadPublicPemString();
    void testLoadPrivatePemStream();
    void testLoadPrivatePemFile();
    void testLoadPublicPemFile();
    void testLoadWrongAlgorithmPemThrows();
    void testLoadBadPemThrows();
    void testLoadMissingFileThrows();
    void testPrivateKeyOnVerifyOnlyThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeyPairEd25519Suite);

void
KeyPairEd25519Suite::testGenerateRoundTrip()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    CPPUNIT_ASSERT_EQUAL(std::string("ed25519"), kp.algorithm());
    CPPUNIT_ASSERT(kp.has_private());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(32), kp.public_key().size());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(32), kp.private_key().size());

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");
    std::vector<uint8_t> sig = kp.sign(msg);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(64), sig.size());  // Ed25519 signatures are 64 bytes
    CPPUNIT_ASSERT(kp.verify(sig, msg));
}

void
KeyPairEd25519Suite::testBits()
{
    // Ed25519 keys are always 256 bits (32 bytes), matching libcrypto's
    // EVP_PKEY_bits() for the algorithm.
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    CPPUNIT_ASSERT_EQUAL(256u, kp.bits());

    dqvn::crypto::Ed25519KeyPair pub =
        dqvn::crypto::Ed25519KeyPair::from_public_key(kp.public_key());
    CPPUNIT_ASSERT_EQUAL(256u, pub.bits());
}

void
KeyPairEd25519Suite::testRfc8032KnownVector()
{
    // RFC 8032 test case 2 (ED25519): a fixed secret key signs the single byte
    // 0x72 to a fixed signature, and its public key derives to a fixed value.
    const std::vector<uint8_t> secret = dqvn::Bytes::from_hex(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    const std::vector<uint8_t> expected_pub = dqvn::Bytes::from_hex(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    const std::vector<uint8_t> expected_sig = dqvn::Bytes::from_hex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    const std::vector<uint8_t> msg = {0x72};

    dqvn::crypto::Ed25519KeyPair kp(secret);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(expected_pub),
                         dqvn::Bytes::to_hex(kp.public_key()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(expected_sig),
                         dqvn::Bytes::to_hex(kp.sign(msg)));
    CPPUNIT_ASSERT(kp.verify(expected_sig, msg));
}

void
KeyPairEd25519Suite::testRawPrivateConstructorDerivesPublic()
{
    dqvn::crypto::Ed25519KeyPair a = dqvn::crypto::Ed25519KeyPair::generate();
    const std::vector<uint8_t> priv = a.private_key();
    dqvn::crypto::Ed25519KeyPair b(priv);
    CPPUNIT_ASSERT(b.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(a.public_key()),
                         dqvn::Bytes::to_hex(b.public_key()));

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = b.sign(msg);
    CPPUNIT_ASSERT(b.verify(sig, msg));
    CPPUNIT_ASSERT(a.verify(sig, msg));
}

void
KeyPairEd25519Suite::testRawPrivateConstructorWrongSizeThrows()
{
    const std::vector<uint8_t> empty;
    const std::vector<uint8_t> too_short(31, 0x01);
    const std::vector<uint8_t> too_long(33, 0x01);
    CPPUNIT_ASSERT_THROW((dqvn::crypto::Ed25519KeyPair(empty)), std::invalid_argument);
    CPPUNIT_ASSERT_THROW((dqvn::crypto::Ed25519KeyPair(too_short)), std::invalid_argument);
    CPPUNIT_ASSERT_THROW((dqvn::crypto::Ed25519KeyPair(too_long)), std::invalid_argument);
}

void
KeyPairEd25519Suite::testFromPublicKeyVerifyOnly()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::crypto::Ed25519KeyPair pub =
        dqvn::crypto::Ed25519KeyPair::from_public_key(kp.public_key());
    CPPUNIT_ASSERT_EQUAL(std::string("ed25519"), pub.algorithm());
    CPPUNIT_ASSERT(!pub.has_private());

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = kp.sign(msg);
    CPPUNIT_ASSERT(pub.verify(sig, msg));
    CPPUNIT_ASSERT_THROW(pub.sign(msg), std::runtime_error);
    CPPUNIT_ASSERT_THROW(pub.private_key(), std::runtime_error);
}

void
KeyPairEd25519Suite::testFromPublicKeyInvalidBytesVerifyFails()
{
    // 32 bytes of 0xff decode to a y-coordinate (2^255-1) beyond the curve
    // prime, i.e. an off-curve point.  libcrypto does not validate raw Ed25519
    // public-key points at construction (EVP_PKEY_new_raw_public_key accepts
    // any 32 bytes), so from_public_key() accepts the bytes and the failure
    // surfaces at verification time: verify() returns false.
    const std::vector<uint8_t> invalid(32, 0xff);
    dqvn::crypto::Ed25519KeyPair kp =
        dqvn::crypto::Ed25519KeyPair::from_public_key(invalid);
    CPPUNIT_ASSERT(!kp.has_private());

    // A signature that verifies against a real key must fail against this one.
    dqvn::crypto::Ed25519KeyPair real = dqvn::crypto::Ed25519KeyPair::generate();
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = real.sign(msg);
    CPPUNIT_ASSERT(real.verify(sig, msg));
    CPPUNIT_ASSERT(!kp.verify(sig, msg));
}

void
KeyPairEd25519Suite::testSignEmptyThrows()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const std::vector<uint8_t> empty;
    CPPUNIT_ASSERT_THROW(kp.sign(empty), std::invalid_argument);
}

void
KeyPairEd25519Suite::testVerifyTamperedSignature()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = kp.sign(msg);
    sig[0] ^= 0x01;
    CPPUNIT_ASSERT(!kp.verify(sig, msg));
    CPPUNIT_ASSERT(!kp.verify(std::vector<uint8_t>(64, 0x00), msg));  // garbage signature
    const std::vector<uint8_t> empty;
    CPPUNIT_ASSERT(!kp.verify(empty, msg));  // empty signature
}

void
KeyPairEd25519Suite::testVerifyWrongKey()
{
    dqvn::crypto::Ed25519KeyPair a = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::crypto::Ed25519KeyPair b = dqvn::crypto::Ed25519KeyPair::generate();
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = a.sign(msg);
    CPPUNIT_ASSERT(!b.verify(sig, msg));
}

void
KeyPairEd25519Suite::testLoadPrivatePemString()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string pem = ed25519_private_pem(kp.private_key());

    dqvn::crypto::Ed25519KeyPair loaded =
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem(pem);
    CPPUNIT_ASSERT(loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.private_key()),
                         dqvn::Bytes::to_hex(loaded.private_key()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = loaded.sign(msg);
    CPPUNIT_ASSERT(kp.verify(sig, msg));
}

void
KeyPairEd25519Suite::testLoadPublicPemString()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string pem = ed25519_public_pem(kp.public_key());

    dqvn::crypto::Ed25519KeyPair loaded =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem(pem);
    CPPUNIT_ASSERT(!loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = kp.sign(msg);
    CPPUNIT_ASSERT(loaded.verify(sig, msg));
}

void
KeyPairEd25519Suite::testLoadPrivatePemStream()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string pem = ed25519_private_pem(kp.private_key());
    std::istringstream in(pem);

    dqvn::crypto::Ed25519KeyPair loaded =
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem(in);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.private_key()),
                         dqvn::Bytes::to_hex(loaded.private_key()));
}

void
KeyPairEd25519Suite::testLoadPrivatePemFile()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string path = temp_key_file("dqvn-ed25519-private.pem");
    write_text_file(path, ed25519_private_pem(kp.private_key()));

    dqvn::crypto::Ed25519KeyPair loaded =
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem_file(path);
    std::filesystem::remove(path);

    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.private_key()),
                         dqvn::Bytes::to_hex(loaded.private_key()));
}

void
KeyPairEd25519Suite::testLoadPublicPemFile()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string path = temp_key_file("dqvn-ed25519-public.pem");
    write_text_file(path, ed25519_public_pem(kp.public_key()));

    dqvn::crypto::Ed25519KeyPair loaded =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem_file(path);
    std::filesystem::remove(path);

    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));
}

void
KeyPairEd25519Suite::testLoadWrongAlgorithmPemThrows()
{
    // An RSA public PEM must be rejected by the Ed25519 loader.
    dqvn::crypto::RsaKeyPair rsa = dqvn::crypto::RsaKeyPair::generate(1024);
    const std::string rsa_pem = rsa_public_pem(rsa.public_key());
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Ed25519KeyPair::load_public_key_pem(rsa_pem),
                         std::invalid_argument);
}

void
KeyPairEd25519Suite::testLoadBadPemThrows()
{
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Ed25519KeyPair::load_private_key_pem("not a pem"),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Ed25519KeyPair::load_public_key_pem(""),
                         std::runtime_error);
}

void
KeyPairEd25519Suite::testLoadMissingFileThrows()
{
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem_file(
            (std::filesystem::temp_directory_path() / "dqvn-no-such-key.pem").string()),
        std::runtime_error);
}

void
KeyPairEd25519Suite::testPrivateKeyOnVerifyOnlyThrows()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::crypto::Ed25519KeyPair pub =
        dqvn::crypto::Ed25519KeyPair::from_public_key(kp.public_key());
    CPPUNIT_ASSERT_THROW(pub.private_key(), std::runtime_error);
}

// Tests for dqvn::crypto::RsaKeyPair: generation across the supported size
// range, the DER and PEM constructors/loaders, and sign/verify
// (RSASSA-PKCS1-v1_5 with SHA-256).
class KeyPairRsaSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeyPairRsaSuite);
    CPPUNIT_TEST(testGenerateRoundTrip);
    CPPUNIT_TEST(testBits);
    CPPUNIT_TEST(testGenerateAtSizeBoundaries);
    CPPUNIT_TEST(testGenerateInvalidSizeThrows);
    CPPUNIT_TEST(testRawPrivateConstructorDerivesPublic);
    CPPUNIT_TEST(testFromPublicKeyVerifyOnly);
    CPPUNIT_TEST(testLoadPrivatePemString);
    CPPUNIT_TEST(testLoadPublicPemString);
    CPPUNIT_TEST(testLoadPrivatePemFile);
    CPPUNIT_TEST(testLoadWrongAlgorithmPemThrows);
    CPPUNIT_TEST(testLoadBadPemThrows);
    CPPUNIT_TEST(testVerifyTamperedSignature);
    CPPUNIT_TEST(testVerifyWrongKey);
    CPPUNIT_TEST(testSignEmptyThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testGenerateRoundTrip();
    void testBits();
    void testGenerateAtSizeBoundaries();
    void testGenerateInvalidSizeThrows();
    void testRawPrivateConstructorDerivesPublic();
    void testFromPublicKeyVerifyOnly();
    void testLoadPrivatePemString();
    void testLoadPublicPemString();
    void testLoadPrivatePemFile();
    void testLoadWrongAlgorithmPemThrows();
    void testLoadBadPemThrows();
    void testVerifyTamperedSignature();
    void testVerifyWrongKey();
    void testSignEmptyThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeyPairRsaSuite);

void
KeyPairRsaSuite::testGenerateRoundTrip()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate();  // default 2048 bits
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), kp.algorithm());
    CPPUNIT_ASSERT(kp.has_private());
    CPPUNIT_ASSERT(!kp.private_key().empty());
    CPPUNIT_ASSERT(!kp.public_key().empty());

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");
    std::vector<uint8_t> sig = kp.sign(msg);
    CPPUNIT_ASSERT(!sig.empty());
    CPPUNIT_ASSERT(kp.verify(sig, msg));
}

void
KeyPairRsaSuite::testBits()
{
    // Generated keys report the requested modulus size...
    CPPUNIT_ASSERT_EQUAL(1024u, dqvn::crypto::RsaKeyPair::generate(1024).bits());
    CPPUNIT_ASSERT_EQUAL(2048u, dqvn::crypto::RsaKeyPair::generate(2048).bits());
    CPPUNIT_ASSERT_EQUAL(4096u, dqvn::crypto::RsaKeyPair::generate(4096).bits());

    // ...and keys reconstructed from DER/PEM report the actual size too.
    dqvn::crypto::RsaKeyPair a = dqvn::crypto::RsaKeyPair::generate(1024);
    dqvn::crypto::RsaKeyPair b(a.private_key());
    CPPUNIT_ASSERT_EQUAL(1024u, b.bits());

    dqvn::crypto::RsaKeyPair c = dqvn::crypto::RsaKeyPair::from_public_key(a.public_key());
    CPPUNIT_ASSERT_EQUAL(1024u, c.bits());
}

void
KeyPairRsaSuite::testGenerateAtSizeBoundaries()
{
    // Both ends of the supported range round-trip; 1024 also exercises a
    // modulus just large enough for SHA-256 PKCS#1 v1.5.
    for (int bits : {1024, 4096}) {
        dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(bits);
        const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
        std::vector<uint8_t> sig = kp.sign(msg);
        CPPUNIT_ASSERT(kp.verify(sig, msg));
    }
}

void
KeyPairRsaSuite::testGenerateInvalidSizeThrows()
{
    for (int bits : {0, 512, 1023, 4097, 8192})
        CPPUNIT_ASSERT_THROW(dqvn::crypto::RsaKeyPair::generate(bits), std::invalid_argument);
}

void
KeyPairRsaSuite::testRawPrivateConstructorDerivesPublic()
{
    dqvn::crypto::RsaKeyPair a = dqvn::crypto::RsaKeyPair::generate(1024);
    const std::vector<uint8_t> priv = a.private_key();
    dqvn::crypto::RsaKeyPair b(priv);
    CPPUNIT_ASSERT(b.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(a.public_key()),
                         dqvn::Bytes::to_hex(b.public_key()));

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = b.sign(msg);
    CPPUNIT_ASSERT(a.verify(sig, msg));
}

void
KeyPairRsaSuite::testFromPublicKeyVerifyOnly()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(1024);
    dqvn::crypto::RsaKeyPair pub =
        dqvn::crypto::RsaKeyPair::from_public_key(kp.public_key());
    CPPUNIT_ASSERT(!pub.has_private());

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = kp.sign(msg);
    CPPUNIT_ASSERT(pub.verify(sig, msg));
    CPPUNIT_ASSERT_THROW(pub.sign(msg), std::runtime_error);
    CPPUNIT_ASSERT_THROW(pub.private_key(), std::runtime_error);
}

void
KeyPairRsaSuite::testLoadPrivatePemString()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(1024);
    const std::string pem = rsa_private_pem(kp.private_key());

    dqvn::crypto::RsaKeyPair loaded = dqvn::crypto::RsaKeyPair::load_private_key_pem(pem);
    CPPUNIT_ASSERT(loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.private_key()),
                         dqvn::Bytes::to_hex(loaded.private_key()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = loaded.sign(msg);
    CPPUNIT_ASSERT(kp.verify(sig, msg));
}

void
KeyPairRsaSuite::testLoadPublicPemString()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(1024);
    const std::string pem = rsa_public_pem(kp.public_key());

    dqvn::crypto::RsaKeyPair loaded = dqvn::crypto::RsaKeyPair::load_public_key_pem(pem);
    CPPUNIT_ASSERT(!loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = kp.sign(msg);
    CPPUNIT_ASSERT(loaded.verify(sig, msg));
}

void
KeyPairRsaSuite::testLoadPrivatePemFile()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(1024);
    const std::string path = temp_key_file("dqvn-rsa-private.pem");
    write_text_file(path, rsa_private_pem(kp.private_key()));

    dqvn::crypto::RsaKeyPair loaded =
        dqvn::crypto::RsaKeyPair::load_private_key_pem_file(path);
    std::filesystem::remove(path);

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = loaded.sign(msg);
    CPPUNIT_ASSERT(kp.verify(sig, msg));
}

void
KeyPairRsaSuite::testLoadWrongAlgorithmPemThrows()
{
    // An Ed25519 public PEM must be rejected by the RSA loader.
    dqvn::crypto::Ed25519KeyPair ed = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string ed_pem = ed25519_public_pem(ed.public_key());
    CPPUNIT_ASSERT_THROW(dqvn::crypto::RsaKeyPair::load_public_key_pem(ed_pem),
                         std::invalid_argument);
}

void
KeyPairRsaSuite::testLoadBadPemThrows()
{
    CPPUNIT_ASSERT_THROW(dqvn::crypto::RsaKeyPair::load_private_key_pem("not a pem"),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::RsaKeyPair::load_public_key_pem(""),
                         std::runtime_error);
}

void
KeyPairRsaSuite::testVerifyTamperedSignature()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(1024);
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = kp.sign(msg);
    sig[0] ^= 0x01;
    CPPUNIT_ASSERT(!kp.verify(sig, msg));
    CPPUNIT_ASSERT(!kp.verify(std::vector<uint8_t>(128, 0x00), msg));  // garbage signature
}

void
KeyPairRsaSuite::testVerifyWrongKey()
{
    dqvn::crypto::RsaKeyPair a = dqvn::crypto::RsaKeyPair::generate(1024);
    dqvn::crypto::RsaKeyPair b = dqvn::crypto::RsaKeyPair::generate(1024);
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = a.sign(msg);
    CPPUNIT_ASSERT(!b.verify(sig, msg));
}

void
KeyPairRsaSuite::testSignEmptyThrows()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(1024);
    const std::vector<uint8_t> empty;
    CPPUNIT_ASSERT_THROW(kp.sign(empty), std::invalid_argument);
}
