// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the dqvn::crypto module (lib/src/crypto), run via `make test`
// (cppunit): Argon2id match hashing (crypto/Hash.h), SHA-256/HMAC-SHA256
// (crypto/Sha256.h), AES-256-GCM (crypto/AesGcm.h), and the keypair classes
// (crypto/KeyPair.h with the Ed25519KeyPair and RsaKeyPair subclasses).  Also
// covers dqvn::Qso::create_submissions() (Qso.h), the library's port of the
// POC's submission builder, which composes these primitives.  Split out of
// test_dqvn.cpp so the driver and the non-crypto suites stay small; the suites
// here register through the same CPPUNIT_TEST_SUITE mechanism, which the runner
// in test_dqvn.cpp picks up automatically.

#include <algorithm>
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
#include "crypto/Hash.h"
#include "crypto/KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "crypto/Sha256.h"
#include "test_support.h"

// The suites below use the class heavily, so bring just that one name into
// scope.
using dqvn::HashProfile;

#include <cppunit/extensions/HelperMacros.h>

// Exercises dqvn::crypto::Hash, the Argon2id wrapper around libargon2.  The
// golden vector in testKnownVector was produced by argon2_hash_libargon2()
// from dqvn-poc/dqvn_generator.cpp with the POC's Argon2Params (salt
// "SALT_LTE_2026_OsF28YVFuHHpraRI", t=2, m=512 MiB, p=4, 32-byte Argon2id v1.3
// output); the profile below carries exactly those parameters, so a match
// proves Hash and the POC agree on the same input.
static HashProfile
poc_profile()
{
    HashProfile p;
    p.algorithm = "argon2id";
    p.version = "1.3";
    p.salt = "SALT_LTE_2026_OsF28YVFuHHpraRI";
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
    CPPUNIT_TEST(testMemoryTooLargeThrows);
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
    void testMemoryTooLargeThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CryptoHashSuite);

void
CryptoHashSuite::testKnownVector()
{
    const std::vector<uint8_t> out =
        dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", poc_profile());
    CPPUNIT_ASSERT_EQUAL(
        std::string("1f2431418f7887a340c018dbae5af4332016c84f66be4af5aa6c0accce967deb25a1fdb015f4a1ab907b8495ac2c38f9849d5d7ca0622d10e4dbcfea6db1f1ee"),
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

void
CryptoHashSuite::testMemoryTooLargeThrows()
{
    // memory_mib * 1024 must fit argon2's uint32_t KiB memory cost; a profile
    // above 4 TiB (4194304 MiB) would silently wrap to a tiny cost.  The check
    // fires before argon2 runs, so this stays cheap despite the huge value.
    HashProfile p = cheap_profile();
    p.memory_mib = 4194304;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", p),
                         std::invalid_argument);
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

// Generate an RSA key of `bits` bits with libcrypto directly, bypassing the
// size policy RsaKeyPair applies to every key it generates or loads, so a
// caller can obtain a key of a size the class refuses.
static EVP_PKEY*
raw_rsa_pkey(int bits)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (ctx == nullptr)
        throw std::runtime_error("test raw_rsa_pkey: EVP_PKEY_CTX_new_id failed");
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) > 0)
        EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    if (pkey == nullptr)
        throw std::runtime_error("test raw_rsa_pkey: keygen failed");
    return pkey;
}

// DER-encode `pkey` in the encodings RsaKeyPair's constructors and loaders
// accept (i2d_PrivateKey() for the private key, i2d_PUBKEY() for the public).
static std::vector<uint8_t>
der_from_pkey(EVP_PKEY* pkey, bool is_private)
{
    unsigned char* der = nullptr;
    const int len = is_private ? i2d_PrivateKey(pkey, &der) : i2d_PUBKEY(pkey, &der);
    if (len <= 0) {
        if (der != nullptr)
            OPENSSL_free(der);
        throw std::runtime_error("test der_from_pkey: DER encode failed");
    }
    std::vector<uint8_t> out(der, der + len);
    OPENSSL_free(der);
    return out;
}

// A fresh, uniquely named key file inside `dir`, the portable mkstemps():
// two test runs on one host (or two users) never share one, and the file is
// removed with the directory.  `prefix` names what the file is for.
static std::string
unique_key_file(const dqvn_test::TempDir& dir, const std::string& prefix)
{
    std::filesystem::path path;
    CPPUNIT_ASSERT(dqvn_test::create_unique_file(dir.path(), prefix, ".pem", path));
    return path.string();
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
    CPPUNIT_TEST(testPublicKeyPem);
    CPPUNIT_TEST(testPrivateKeyPem);
    CPPUNIT_TEST(testPrivateKeyPemThrowsOnPublicOnly);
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
    void testPublicKeyPem();
    void testPrivateKeyPem();
    void testPrivateKeyPemThrowsOnPublicOnly();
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
    const dqvn_test::TempDir dir("dqvn-ed25519-private-");
    const std::string path = unique_key_file(dir, "private-");
    write_text_file(path, ed25519_private_pem(kp.private_key()));

    dqvn::crypto::Ed25519KeyPair loaded =
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem_file(path);

    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.private_key()),
                         dqvn::Bytes::to_hex(loaded.private_key()));
}

void
KeyPairEd25519Suite::testLoadPublicPemFile()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn_test::TempDir dir("dqvn-ed25519-public-");
    const std::string path = unique_key_file(dir, "public-");
    write_text_file(path, ed25519_public_pem(kp.public_key()));

    dqvn::crypto::Ed25519KeyPair loaded =
        dqvn::crypto::Ed25519KeyPair::load_public_key_pem_file(path);

    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));
}

void
KeyPairEd25519Suite::testLoadWrongAlgorithmPemThrows()
{
    // An RSA public PEM must be rejected by the Ed25519 loader.
    dqvn::crypto::RsaKeyPair rsa = dqvn::crypto::RsaKeyPair::generate(2048);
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
    // A fresh directory with nothing created in it, so the path is certainly
    // absent even if an earlier run left a same-named file in the temp root.
    const dqvn_test::TempDir dir("dqvn-no-such-key-");
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem_file(
            (dir.path() / "missing.pem").string()),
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

void
KeyPairEd25519Suite::testPublicKeyPem()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string pem = kp.public_key_pem();

    // The export must be a standard SPKI PEM public-key block, byte-identical
    // to libcrypto's own PEM writer for the same key (which is how the POC's
    // publicKey field is built, and what the loaders are the inverse of).
    CPPUNIT_ASSERT_EQUAL(ed25519_public_pem(kp.public_key()), pem);
    const std::string begin_marker = "-----BEGIN PUBLIC KEY-----";
    CPPUNIT_ASSERT(pem.compare(0, begin_marker.size(), begin_marker) == 0);
    CPPUNIT_ASSERT(pem.find("-----END PUBLIC KEY-----") != std::string::npos);

    // It must load back into a verify-only keypair carrying the same key, and
    // verify that keypair's signatures.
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
KeyPairEd25519Suite::testPrivateKeyPem()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string pem = kp.private_key_pem();

    // Must be a standard PKCS#8 PEM private-key block.
    const std::string begin_marker = "-----BEGIN PRIVATE KEY-----";
    CPPUNIT_ASSERT(pem.compare(0, begin_marker.size(), begin_marker) == 0);
    CPPUNIT_ASSERT(pem.find("-----END PRIVATE KEY-----") != std::string::npos);

    // It must load back into a full keypair carrying both keys, and the loaded
    // keypair must sign and verify the same way as the original.
    dqvn::crypto::Ed25519KeyPair loaded =
        dqvn::crypto::Ed25519KeyPair::load_private_key_pem(pem);
    CPPUNIT_ASSERT(loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    const std::vector<uint8_t> sig = kp.sign(msg);
    CPPUNIT_ASSERT(loaded.verify(sig, msg));
    // And the loaded keypair's signature must also verify under the original.
    const std::vector<uint8_t> loaded_sig = loaded.sign(msg);
    CPPUNIT_ASSERT(kp.verify(loaded_sig, msg));
}

void
KeyPairEd25519Suite::testPrivateKeyPemThrowsOnPublicOnly()
{
    dqvn::crypto::Ed25519KeyPair kp = dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::crypto::Ed25519KeyPair pub =
        dqvn::crypto::Ed25519KeyPair::from_public_key(kp.public_key());
    CPPUNIT_ASSERT_THROW(pub.private_key_pem(), std::runtime_error);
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
    CPPUNIT_TEST(testLoadRejectsOutOfRangeKey);
    CPPUNIT_TEST(testLoadAcceptsThirdParty1024BitKey);
    CPPUNIT_TEST(testVerifyTamperedSignature);
    CPPUNIT_TEST(testVerifyWrongKey);
    CPPUNIT_TEST(testSignEmptyThrows);
    CPPUNIT_TEST(testPublicKeyPem);
    CPPUNIT_TEST(testPrivateKeyPem);
    CPPUNIT_TEST(testPrivateKeyPemThrowsOnPublicOnly);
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
    void testLoadRejectsOutOfRangeKey();
    void testLoadAcceptsThirdParty1024BitKey();
    void testVerifyTamperedSignature();
    void testVerifyWrongKey();
    void testSignEmptyThrows();
    void testPublicKeyPem();
    void testPrivateKeyPem();
    void testPrivateKeyPemThrowsOnPublicOnly();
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
    CPPUNIT_ASSERT_EQUAL(2048u, dqvn::crypto::RsaKeyPair::generate(2048).bits());
    CPPUNIT_ASSERT_EQUAL(4096u, dqvn::crypto::RsaKeyPair::generate(4096).bits());

    // ...and keys reconstructed from DER/PEM report the actual size too.
    dqvn::crypto::RsaKeyPair a = dqvn::crypto::RsaKeyPair::generate(2048);
    dqvn::crypto::RsaKeyPair b(a.private_key());
    CPPUNIT_ASSERT_EQUAL(2048u, b.bits());

    dqvn::crypto::RsaKeyPair c = dqvn::crypto::RsaKeyPair::from_public_key(a.public_key());
    CPPUNIT_ASSERT_EQUAL(2048u, c.bits());
}

void
KeyPairRsaSuite::testGenerateAtSizeBoundaries()
{
    // Both ends of the supported range round-trip.
    for (int bits : {2048, 4096}) {
        dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(bits);
        const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
        std::vector<uint8_t> sig = kp.sign(msg);
        CPPUNIT_ASSERT(kp.verify(sig, msg));
    }
}

void
KeyPairRsaSuite::testGenerateInvalidSizeThrows()
{
    for (int bits : {0, 512, 1023, 1024, 2047, 4097, 8192})
        CPPUNIT_ASSERT_THROW(dqvn::crypto::RsaKeyPair::generate(bits), std::invalid_argument);
}

void
KeyPairRsaSuite::testRawPrivateConstructorDerivesPublic()
{
    dqvn::crypto::RsaKeyPair a = dqvn::crypto::RsaKeyPair::generate(2048);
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
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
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
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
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
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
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
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
    const dqvn_test::TempDir dir("dqvn-rsa-private-");
    const std::string path = unique_key_file(dir, "private-");
    write_text_file(path, rsa_private_pem(kp.private_key()));

    dqvn::crypto::RsaKeyPair loaded =
        dqvn::crypto::RsaKeyPair::load_private_key_pem_file(path);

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
KeyPairRsaSuite::testLoadRejectsOutOfRangeKey()
{
    // Ingest accepts 1024-bit keys (third-party interop; see
    // testLoadAcceptsThirdParty1024BitKey), but not the extremes: a 512-bit
    // modulus is forgeable and an oversized one is disproportionately
    // expensive to verify.  The keys are built with libcrypto directly because
    // generate() will not produce them.
    for (int bits : {512, 8192}) {
        EVP_PKEY* pkey = raw_rsa_pkey(bits);
        const std::string priv_pem = pem_from_pkey(pkey, true);
        const std::string pub_pem = pem_from_pkey(pkey, false);
        const std::vector<uint8_t> priv_der = der_from_pkey(pkey, true);
        const std::vector<uint8_t> pub_der = der_from_pkey(pkey, false);
        EVP_PKEY_free(pkey);

        CPPUNIT_ASSERT_THROW(dqvn::crypto::RsaKeyPair::load_public_key_pem(pub_pem),
                             std::invalid_argument);
        CPPUNIT_ASSERT_THROW(dqvn::crypto::RsaKeyPair::load_private_key_pem(priv_pem),
                             std::invalid_argument);
        CPPUNIT_ASSERT_THROW(dqvn::crypto::RsaKeyPair::from_public_key(pub_der),
                             std::invalid_argument);
        CPPUNIT_ASSERT_THROW((dqvn::crypto::RsaKeyPair(priv_der)), std::invalid_argument);
    }
}

void
KeyPairRsaSuite::testLoadAcceptsThirdParty1024BitKey()
{
    // A 1024-bit key generated elsewhere must import and work: generation
    // requires 2048 bits, but the ingest paths accept 1024 so third-party keys
    // stay usable.  Unlike the rejection cases this is a pin against a future
    // floor being raised on ingest by mistake -- pristine code already accepted
    // 1024-bit keys on every one of these paths, so this assertion does not
    // fail before the fix.
    EVP_PKEY* pkey = raw_rsa_pkey(1024);
    const std::string priv_pem = pem_from_pkey(pkey, true);
    const std::string pub_pem = pem_from_pkey(pkey, false);
    const std::vector<uint8_t> priv_der = der_from_pkey(pkey, true);
    const std::vector<uint8_t> pub_der = der_from_pkey(pkey, false);
    EVP_PKEY_free(pkey);

    const dqvn::crypto::RsaKeyPair priv =
        dqvn::crypto::RsaKeyPair::load_private_key_pem(priv_pem);
    const dqvn::crypto::RsaKeyPair ctor_priv(priv_der);
    const dqvn::crypto::RsaKeyPair pub =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(pub_pem);
    const dqvn::crypto::RsaKeyPair spki_pub =
        dqvn::crypto::RsaKeyPair::from_public_key(pub_der);
    CPPUNIT_ASSERT_EQUAL(1024u, priv.bits());
    CPPUNIT_ASSERT_EQUAL(1024u, ctor_priv.bits());
    CPPUNIT_ASSERT_EQUAL(1024u, pub.bits());
    CPPUNIT_ASSERT_EQUAL(1024u, spki_pub.bits());

    // A signature made with the imported private key verifies under both
    // public-key loadings (RSASSA-PKCS1-v1_5 + SHA-256 fits a 1024-bit modulus).
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    const std::vector<uint8_t> sig = priv.sign(msg);
    CPPUNIT_ASSERT(pub.verify(sig, msg));
    CPPUNIT_ASSERT(spki_pub.verify(sig, msg));
    CPPUNIT_ASSERT(ctor_priv.verify(sig, msg));
}

void
KeyPairRsaSuite::testVerifyTamperedSignature()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = kp.sign(msg);
    sig[0] ^= 0x01;
    CPPUNIT_ASSERT(!kp.verify(sig, msg));
    CPPUNIT_ASSERT(!kp.verify(std::vector<uint8_t>(256, 0x00), msg));  // garbage signature
}

void
KeyPairRsaSuite::testVerifyWrongKey()
{
    dqvn::crypto::RsaKeyPair a = dqvn::crypto::RsaKeyPair::generate(2048);
    dqvn::crypto::RsaKeyPair b = dqvn::crypto::RsaKeyPair::generate(2048);
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = a.sign(msg);
    CPPUNIT_ASSERT(!b.verify(sig, msg));
}

void
KeyPairRsaSuite::testSignEmptyThrows()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
    const std::vector<uint8_t> empty;
    CPPUNIT_ASSERT_THROW(kp.sign(empty), std::invalid_argument);
}

void
KeyPairRsaSuite::testPublicKeyPem()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
    const std::string pem = kp.public_key_pem();

    // Same format guarantee as the Ed25519 export: standard SPKI PEM,
    // byte-identical to libcrypto's own PEM writer for the same key.
    CPPUNIT_ASSERT_EQUAL(rsa_public_pem(kp.public_key()), pem);
    const std::string begin_marker = "-----BEGIN PUBLIC KEY-----";
    CPPUNIT_ASSERT(pem.compare(0, begin_marker.size(), begin_marker) == 0);
    CPPUNIT_ASSERT(pem.find("-----END PUBLIC KEY-----") != std::string::npos);

    // It must load back into a verify-only keypair carrying the same key, and
    // verify that keypair's signatures.
    dqvn::crypto::RsaKeyPair loaded =
        dqvn::crypto::RsaKeyPair::load_public_key_pem(pem);
    CPPUNIT_ASSERT(!loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    std::vector<uint8_t> sig = kp.sign(msg);
    CPPUNIT_ASSERT(loaded.verify(sig, msg));
}

void
KeyPairRsaSuite::testPrivateKeyPem()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
    const std::string pem = kp.private_key_pem();

    // Must be a standard PKCS#8 PEM private-key block.
    const std::string begin_marker = "-----BEGIN PRIVATE KEY-----";
    CPPUNIT_ASSERT(pem.compare(0, begin_marker.size(), begin_marker) == 0);
    CPPUNIT_ASSERT(pem.find("-----END PRIVATE KEY-----") != std::string::npos);

    // It must load back into a full keypair carrying both keys, and the loaded
    // keypair must sign and verify the same way as the original.
    dqvn::crypto::RsaKeyPair loaded =
        dqvn::crypto::RsaKeyPair::load_private_key_pem(pem);
    CPPUNIT_ASSERT(loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(kp.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));

    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    const std::vector<uint8_t> sig = kp.sign(msg);
    CPPUNIT_ASSERT(loaded.verify(sig, msg));
    // And the loaded keypair's signature must also verify under the original.
    const std::vector<uint8_t> loaded_sig = loaded.sign(msg);
    CPPUNIT_ASSERT(kp.verify(loaded_sig, msg));
}

void
KeyPairRsaSuite::testPrivateKeyPemThrowsOnPublicOnly()
{
    dqvn::crypto::RsaKeyPair kp = dqvn::crypto::RsaKeyPair::generate(2048);
    dqvn::crypto::RsaKeyPair pub =
        dqvn::crypto::RsaKeyPair::from_public_key(kp.public_key());
    CPPUNIT_ASSERT_THROW(pub.private_key_pem(), std::runtime_error);
}

// Exercises dqvn::crypto::AesGcm, the AES-256-GCM wrapper around libcrypto.
// The golden vectors in testGoldenVectors were produced independently with
// Python's cryptography package (AESGCM over the same key and IV), so the EVP
// call sequence is pinned to a reference implementation, not just to itself.
class CryptoAesGcmSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CryptoAesGcmSuite);
    CPPUNIT_TEST(testGoldenVectors);
    CPPUNIT_TEST(testRoundTrip);
    CPPUNIT_TEST(testRoundTripWithGeneratedIv);
    CPPUNIT_TEST(testDifferentIvChangesOutput);
    CPPUNIT_TEST(testDifferentKeyChangesOutput);
    CPPUNIT_TEST(testTamperedCiphertextThrows);
    CPPUNIT_TEST(testTamperedTagThrows);
    CPPUNIT_TEST(testWrongKeyThrows);
    CPPUNIT_TEST(testWrongIvThrows);
    CPPUNIT_TEST(testGenerateIv);
    CPPUNIT_TEST(testInvalidInputsThrow);
    CPPUNIT_TEST(testB64RoundTrip);
    CPPUNIT_TEST(testB64EmptyPlaintext);
    CPPUNIT_TEST(testB64MatchesByteApi);
    CPPUNIT_TEST(testB64Format);
    CPPUNIT_TEST(testB64EncryptionsDiffer);
    CPPUNIT_TEST(testB64MalformedThrows);
    CPPUNIT_TEST(testB64TamperThrows);
    CPPUNIT_TEST(testB64InvalidKeyThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testGoldenVectors();
    void testRoundTrip();
    void testRoundTripWithGeneratedIv();
    void testDifferentIvChangesOutput();
    void testDifferentKeyChangesOutput();
    void testTamperedCiphertextThrows();
    void testTamperedTagThrows();
    void testWrongKeyThrows();
    void testWrongIvThrows();
    void testGenerateIv();
    void testInvalidInputsThrow();
    void testB64RoundTrip();
    void testB64EmptyPlaintext();
    void testB64MatchesByteApi();
    void testB64Format();
    void testB64EncryptionsDiffer();
    void testB64MalformedThrows();
    void testB64TamperThrows();
    void testB64InvalidKeyThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CryptoAesGcmSuite);

// Fixed 32-byte key and 12-byte IV shared by the suite.
static const std::vector<uint8_t> AES_KEY =
    dqvn::Bytes::from_hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
static const std::vector<uint8_t> AES_IV =
    dqvn::Bytes::from_hex("000102030405060708090a0b");

// Assert that encrypting `plaintext` under `key`/`iv` reproduces the reference
// ciphertext and tag.  Named helper so the golden hex strings stay one per
// line.
static void
check_golden(const std::vector<uint8_t>& key,
             const std::vector<uint8_t>& iv,
             const std::vector<uint8_t>& plaintext,
             const std::string& expected_ct_hex,
             const std::string& expected_tag_hex)
{
    const auto result = dqvn::crypto::AesGcm::encrypt(key, iv, plaintext);
    CPPUNIT_ASSERT_EQUAL(expected_ct_hex, dqvn::Bytes::to_hex(result.first));
    CPPUNIT_ASSERT_EQUAL(expected_tag_hex, dqvn::Bytes::to_hex(result.second));
}

void
CryptoAesGcmSuite::testGoldenVectors()
{
    // GCM is a stream mode, so the ciphertext matches the plaintext length;
    // the empty plaintext authenticates an empty ciphertext with a valid tag.
    check_golden(AES_KEY, AES_IV, dqvn::Bytes::from_string("A"),
                 "57", "84021b854787f7b36ab244eae5529e3d");
    check_golden(AES_KEY, AES_IV, dqvn::Bytes::from_string("0123456789abcdef"),
                 "26298705747cfb81f1020e9e52b10149", "ebd7739f027ca41cfd46f8e092aba2b2");

    const std::string sentence = "The quick brown fox jumps over the lazy dog.";
    const std::string long_text = sentence + sentence + sentence;    // 132 bytes
    check_golden(
        AES_KEY, AES_IV, dqvn::Bytes::from_string(long_text),
        "4270d016313ca4d5a21b0d8e5ea20a0f085adf5e917116ef4a022eba41900a438aa195068395a807fe3981afb8d3c3e36e78dc6ff7c6b8414a58c8d7d3f8e0dbdc0008009093bbacd01ebee4477dbb0184eb0d59888185f2f43ceb1363ffb06764e3fe23dcbb98162c40bcc82cba5565b8e39cffcb5afa659be8fe901254a7c90ee0de2d",
        "d2e122f8c06e538aa940ec46991ac611");

    const std::vector<uint8_t> empty;
    check_golden(AES_KEY, AES_IV, empty,
                 "", "913b2ae7c43368164e7c710454b17ca3");
}

void
CryptoAesGcmSuite::testRoundTrip()
{
    // A range of plaintext lengths, including the AES block boundary and an
    // empty plaintext, must survive encrypt -> decrypt with the same key and
    // IV.
    const std::string filler(997, 'x');    // well off the 16-byte boundaries
    const std::vector<uint8_t> samples[] = {
        {},
        {0x00},
        {0x00, 0x01, 0x02, 0x03},
        dqvn::Bytes::from_string("0123456789abcdef"),
        dqvn::Bytes::from_string("0123456789abcdef0123456789abcdef"),
        dqvn::Bytes::from_string(filler),
    };
    for (const std::vector<uint8_t>& plaintext : samples) {
        const auto enc = dqvn::crypto::AesGcm::encrypt(AES_KEY, AES_IV, plaintext);
        const std::vector<uint8_t> dec =
            dqvn::crypto::AesGcm::decrypt(AES_KEY, AES_IV, enc.first, enc.second);
        CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(plaintext), dqvn::Bytes::to_hex(dec));
    }
}

void
CryptoAesGcmSuite::testRoundTripWithGeneratedIv()
{
    // A freshly generated IV participates in a working round trip.  The key is
    // derived with crypto::Sha256, so the test also shows the class composing
    // with the rest of the module.
    const std::vector<uint8_t> key =
        dqvn::crypto::Sha256::hash(dqvn::Bytes::from_string("dqvn aes test key"));
    const std::vector<uint8_t> plaintext =
        dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");
    const std::vector<uint8_t> iv = dqvn::crypto::AesGcm::generate_iv();
    const auto enc = dqvn::crypto::AesGcm::encrypt(key, iv, plaintext);
    const std::vector<uint8_t> dec =
        dqvn::crypto::AesGcm::decrypt(key, iv, enc.first, enc.second);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(plaintext), dqvn::Bytes::to_hex(dec));
}

void
CryptoAesGcmSuite::testDifferentIvChangesOutput()
{
    // A different IV must change both the ciphertext and the tag for the same
    // key and plaintext.
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("same plaintext");
    const std::vector<uint8_t> iv2 = dqvn::Bytes::from_hex("000102030405060708090a0c");
    const auto a = dqvn::crypto::AesGcm::encrypt(AES_KEY, AES_IV, plaintext);
    const auto b = dqvn::crypto::AesGcm::encrypt(AES_KEY, iv2, plaintext);
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(a.first) != dqvn::Bytes::to_hex(b.first));
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(a.second) != dqvn::Bytes::to_hex(b.second));
}

void
CryptoAesGcmSuite::testDifferentKeyChangesOutput()
{
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("same plaintext");
    std::vector<uint8_t> key2 = AES_KEY;
    key2[0] ^= 0x01;
    const auto a = dqvn::crypto::AesGcm::encrypt(AES_KEY, AES_IV, plaintext);
    const auto b = dqvn::crypto::AesGcm::encrypt(key2, AES_IV, plaintext);
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(a.first) != dqvn::Bytes::to_hex(b.first));
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(a.second) != dqvn::Bytes::to_hex(b.second));
}

void
CryptoAesGcmSuite::testTamperedCiphertextThrows()
{
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("attack at dawn");
    const auto enc = dqvn::crypto::AesGcm::encrypt(AES_KEY, AES_IV, plaintext);
    std::vector<uint8_t> tampered = enc.first;
    tampered[tampered.size() / 2] ^= 0x01;
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::AesGcm::decrypt(AES_KEY, AES_IV, tampered, enc.second),
        std::runtime_error);
}

void
CryptoAesGcmSuite::testTamperedTagThrows()
{
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("attack at dawn");
    const auto enc = dqvn::crypto::AesGcm::encrypt(AES_KEY, AES_IV, plaintext);
    std::vector<uint8_t> bad_tag = enc.second;
    bad_tag[0] ^= 0x01;
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::AesGcm::decrypt(AES_KEY, AES_IV, enc.first, bad_tag),
        std::runtime_error);
}

void
CryptoAesGcmSuite::testWrongKeyThrows()
{
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("attack at dawn");
    const auto enc = dqvn::crypto::AesGcm::encrypt(AES_KEY, AES_IV, plaintext);
    std::vector<uint8_t> wrong_key = AES_KEY;
    wrong_key[31] ^= 0x80;
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::AesGcm::decrypt(wrong_key, AES_IV, enc.first, enc.second),
        std::runtime_error);
}

void
CryptoAesGcmSuite::testWrongIvThrows()
{
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("attack at dawn");
    const auto enc = dqvn::crypto::AesGcm::encrypt(AES_KEY, AES_IV, plaintext);
    const std::vector<uint8_t> wrong_iv = dqvn::Bytes::from_hex("000102030405060708090a0c");
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::AesGcm::decrypt(AES_KEY, wrong_iv, enc.first, enc.second),
        std::runtime_error);
}

void
CryptoAesGcmSuite::testGenerateIv()
{
    const std::vector<uint8_t> iv = dqvn::crypto::AesGcm::generate_iv();
    const std::vector<uint8_t> iv2 = dqvn::crypto::AesGcm::generate_iv();
    // A 96-bit IV that encrypt() accepts.
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(12), iv.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(12), iv2.size());
    // The RNG must not hand back the same IV twice in a row (collision chance
    // 2^-96).
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(iv) != dqvn::Bytes::to_hex(iv2));
    // A generated IV round-trips a payload.
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("round trip with random iv");
    const auto enc = dqvn::crypto::AesGcm::encrypt(AES_KEY, iv, plaintext);
    const std::vector<uint8_t> dec = dqvn::crypto::AesGcm::decrypt(AES_KEY, iv, enc.first, enc.second);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(plaintext), dqvn::Bytes::to_hex(dec));
}

void
CryptoAesGcmSuite::testInvalidInputsThrow()
{
    // The key must be 32 bytes and the IV 12 bytes on both paths; the tag must
    // be 16 bytes on decrypt.  The contents are irrelevant: validation fails
    // on size alone.
    const std::vector<uint8_t> key31(31, 0x01);
    const std::vector<uint8_t> key33(33, 0x01);
    const std::vector<uint8_t> iv11(11, 0x02);
    const std::vector<uint8_t> iv13(13, 0x02);
    const std::vector<uint8_t> tag15(15, 0x03);
    const std::vector<uint8_t> tag16(16, 0x03);
    const std::vector<uint8_t> tag17(17, 0x03);
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("data");

    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::encrypt(key31, AES_IV, plaintext),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::encrypt(key33, AES_IV, plaintext),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::encrypt(AES_KEY, iv11, plaintext),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::encrypt(AES_KEY, iv13, plaintext),
                         std::invalid_argument);

    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt(key31, AES_IV, plaintext, tag16),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt(key33, AES_IV, plaintext, tag16),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt(AES_KEY, iv11, plaintext, tag16),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt(AES_KEY, iv13, plaintext, tag16),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt(AES_KEY, AES_IV, plaintext, tag15),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt(AES_KEY, AES_IV, plaintext, tag17),
                         std::invalid_argument);
}

// Split a concatenated base64 payload into its decoded components, as
// decrypt_b64() does internally.  The colons are asserted present so a
// malformed string fails the test rather than running off the end.
static void
split_b64_payload(const std::string& payload, std::vector<uint8_t>& iv,
                  std::vector<uint8_t>& ct, std::vector<uint8_t>& tag)
{
    const size_t first = payload.find(':');
    const size_t second = payload.find(':', first + 1);
    CPPUNIT_ASSERT(first != std::string::npos);
    CPPUNIT_ASSERT(second != std::string::npos);
    CPPUNIT_ASSERT(payload.find(':', second + 1) == std::string::npos);
    iv = dqvn::Base64::decode(payload.substr(0, first));
    ct = dqvn::Base64::decode(payload.substr(first + 1, second - first - 1));
    tag = dqvn::Base64::decode(payload.substr(second + 1));
}

void
CryptoAesGcmSuite::testB64RoundTrip()
{
    // The concatenated string round-trips for various plaintexts, including an
    // empty one, whose ciphertext field is empty in the wire format.
    const std::vector<uint8_t> samples[] = {
        {},
        {0x00},
        dqvn::Bytes::from_string("hello"),
        dqvn::Bytes::from_string("the quick brown fox"),
    };
    for (const std::vector<uint8_t>& plaintext : samples) {
        const std::string payload = dqvn::crypto::AesGcm::encrypt_b64(AES_KEY, plaintext);
        const std::vector<uint8_t> dec = dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, payload);
        CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(plaintext), dqvn::Bytes::to_hex(dec));
    }
}

void
CryptoAesGcmSuite::testB64EmptyPlaintext()
{
    // An empty plaintext yields an empty ciphertext, so the middle field of the
    // payload is empty.
    const std::vector<uint8_t> empty;
    const std::string payload = dqvn::crypto::AesGcm::encrypt_b64(AES_KEY, empty);
    const size_t first = payload.find(':');
    const size_t second = payload.find(':', first + 1);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), second - first - 1);
    CPPUNIT_ASSERT(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, payload).empty());
}

void
CryptoAesGcmSuite::testB64MatchesByteApi()
{
    // The concatenated string is exactly the byte-level API, base64-joined:
    // split it, and the components must match encrypt() run with the IV the
    // wrapper chose.
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("wire payload");
    const std::string payload = dqvn::crypto::AesGcm::encrypt_b64(AES_KEY, plaintext);
    std::vector<uint8_t> iv;
    std::vector<uint8_t> ct;
    std::vector<uint8_t> tag;
    split_b64_payload(payload, iv, ct, tag);
    const auto direct = dqvn::crypto::AesGcm::encrypt(AES_KEY, iv, plaintext);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(direct.first), dqvn::Bytes::to_hex(ct));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(direct.second), dqvn::Bytes::to_hex(tag));
    // And the decoded components decrypt through the byte API too.
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(plaintext),
                         dqvn::Bytes::to_hex(dqvn::crypto::AesGcm::decrypt(AES_KEY, iv, ct, tag)));
}

void
CryptoAesGcmSuite::testB64Format()
{
    // The POC wire format: URL-safe base64 without '=' padding, joined by ':'.
    // "format check!" is 13 bytes, so its ciphertext field is a partial group
    // (18 chars) and must not be padded.
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("format check!");
    const std::string payload = dqvn::crypto::AesGcm::encrypt_b64(AES_KEY, plaintext);

    CPPUNIT_ASSERT(std::count(payload.begin(), payload.end(), ':') == 2);
    CPPUNIT_ASSERT(payload.find('=') == std::string::npos);
    CPPUNIT_ASSERT(payload.find('+') == std::string::npos);
    CPPUNIT_ASSERT(payload.find('/') == std::string::npos);

    // Every field is drawn from the URL-safe alphabet.
    const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    CPPUNIT_ASSERT(payload.find_first_not_of(alphabet + ":") == std::string::npos);

    // Field lengths follow from the component sizes: 12 -> 16 chars, 13 -> 18,
    // 16 -> 22.
    const size_t first = payload.find(':');
    const size_t second = payload.find(':', first + 1);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(16), first);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(18), second - first - 1);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(22), payload.size() - second - 1);
}

void
CryptoAesGcmSuite::testB64EncryptionsDiffer()
{
    // Each call draws a fresh IV, so the strings differ; both still decrypt to
    // the same plaintext.
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("same plaintext");
    const std::string a = dqvn::crypto::AesGcm::encrypt_b64(AES_KEY, plaintext);
    const std::string b = dqvn::crypto::AesGcm::encrypt_b64(AES_KEY, plaintext);
    CPPUNIT_ASSERT(a != b);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(plaintext),
                         dqvn::Bytes::to_hex(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, a)));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(plaintext),
                         dqvn::Bytes::to_hex(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, b)));
}

void
CryptoAesGcmSuite::testB64MalformedThrows()
{
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("data");
    const std::string good = dqvn::crypto::AesGcm::encrypt_b64(AES_KEY, plaintext);

    // Not three colon-separated fields.
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, ""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, "no-colon"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, "a:b"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, "a:b:c:d"),
                         std::invalid_argument);

    // A field that is not valid base64.
    const size_t first = good.find(':');
    std::string bad_iv = good;
    bad_iv[first - 1] = '!';
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, bad_iv),
                         std::invalid_argument);

    // A field that decodes to the wrong length (the IV must be 12 bytes).
    const std::string short_iv =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(11, 0x01)) + ":" +
        good.substr(first + 1);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, short_iv),
                         std::invalid_argument);
}

void
CryptoAesGcmSuite::testB64TamperThrows()
{
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("attack at dawn");
    const std::string good = dqvn::crypto::AesGcm::encrypt_b64(AES_KEY, plaintext);
    const size_t first = good.find(':');
    const size_t second = good.find(':', first + 1);

    // Flip a base64 char in the ciphertext field: it still decodes to a byte
    // vector of the same length, but the tag no longer authenticates it.
    std::string tampered_ct = good;
    tampered_ct[first + 1] = (good[first + 1] == 'A') ? 'B' : 'A';
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, tampered_ct),
                         std::runtime_error);

    // Flip a char in the tag field.
    std::string tampered_tag = good;
    tampered_tag[second + 1] = (good[second + 1] == 'A') ? 'B' : 'A';
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(AES_KEY, tampered_tag),
                         std::runtime_error);

    // Wrong key.
    std::vector<uint8_t> wrong_key = AES_KEY;
    wrong_key[0] ^= 0x01;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(wrong_key, good),
                         std::runtime_error);
}

void
CryptoAesGcmSuite::testB64InvalidKeyThrows()
{
    const std::vector<uint8_t> plaintext = dqvn::Bytes::from_string("data");
    const std::vector<uint8_t> key31(31, 0x01);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::encrypt_b64(key31, plaintext),
                         std::invalid_argument);
    const std::string good = dqvn::crypto::AesGcm::encrypt_b64(AES_KEY, plaintext);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::AesGcm::decrypt_b64(key31, good),
                         std::invalid_argument);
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
    payload["awards"] = q.awards();
    return payload;
}

// The default hashing context the submission tests use: the active network's
// hash profiles from the shipped default configuration (a Config is
// constructed from a throwaway path, never the operator's config home) and
// the default geometry of 3 buckets of 5 minutes.  Passing them explicitly
// (create_submissions takes no defaults) keeps the tests independent of any
// on-disk profile file.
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
        return active->hash_profiles;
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
                CPPUNIT_ASSERT_EQUAL(std::string("CT"),         dec1.at("awards").at("state").get<std::string>());

                const std::vector<uint8_t> plaintext2 =
                    dqvn::crypto::AesGcm::decrypt_b64(key, v2.at("payload").get<std::string>());
                const nlohmann::json dec2 = nlohmann::json::parse(dqvn::Bytes::to_string(plaintext2));
                CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"),      dec2.at("my_call").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"),      dec2.at("their_call").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("2026-08-10"), dec2.at("utc_date").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("40m"),        dec2.at("band").get<std::string>());
                CPPUNIT_ASSERT_EQUAL(std::string("SSB"),        dec2.at("mode").get<std::string>());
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
