// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the #126 RsaKeyPair extensions: explicit-digest PKCS#1 v1.5
// sign/verify (SHA-256 default plus SHA-1 for LoTW), construction from an
// X.509 certificate's SPKI, and passphrase-aware loading of unencrypted,
// PBES2/PKCS#8-encrypted, and legacy DEK-Info encrypted private keys.  The
// test generates its own keys and encrypted PEM fixtures with libcrypto.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include "Bytes.h"
#include "crypto/KeyPair.h"
#include "crypto/P384KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "crypto/X509Certificate.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

using dqvn::crypto::RsaDigest;
using dqvn::crypto::RsaKeyPair;
using dqvn::crypto::X509Certificate;

namespace
{
    std::string
    openssl_detail(const char* what)
    {
        std::string detail;
        unsigned long err;
        while ((err = ERR_get_error()) != 0) {
            char buf[256];
            ERR_error_string_n(err, buf, sizeof(buf));
            if (!detail.empty())
                detail += "; ";
            detail += buf;
        }
        if (detail.empty())
            return std::string(what) + " failed";
        return std::string(what) + ": " + detail;
    }

    std::string
    bio_string(BIO* bio)
    {
        BUF_MEM* mem = nullptr;
        if (BIO_get_mem_ptr(bio, &mem) <= 0 || mem == nullptr)
            throw std::runtime_error(openssl_detail("test_rsa: BIO_get_mem_ptr"));
        return std::string(mem->data, mem->length);
    }

    EVP_PKEY*
    decode_private_pem(const std::string& pem)
    {
        BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        if (bio == nullptr)
            throw std::runtime_error(
                openssl_detail("test_rsa: BIO_new_mem_buf"));
        EVP_PKEY* pkey =
            PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        if (pkey == nullptr)
            throw std::runtime_error(
                openssl_detail("test_rsa: PEM_read_bio_PrivateKey"));
        return pkey;
    }

    bool
    load_test_legacy_provider()
    {
        static bool attempted = false;
        static bool loaded = false;
        if (!attempted) {
            attempted = true;
            OSSL_PROVIDER* const provider =
                OSSL_PROVIDER_load(nullptr, "legacy");
            loaded = provider != nullptr;
            if (provider != nullptr) {
                // Intentionally kept loaded for the test process; the
                // product loader likewise keeps its provider loaded.
            } else {
                ERR_clear_error();
            }
        }
        return loaded;
    }

    // Modern PKCS#8 PBES2 (AES-256-CBC) encrypted private key PEM.
    std::string
    encrypt_pkcs8_pem(EVP_PKEY* pkey, const std::string& passphrase)
    {
        BIO* bio = BIO_new(BIO_s_mem());
        if (bio == nullptr)
            throw std::runtime_error(
                openssl_detail("test_rsa: BIO_new for pkcs8"));
        const int ok = PEM_write_bio_PKCS8PrivateKey(
            bio,
            pkey,
            EVP_aes_256_cbc(),
            passphrase.data(),
            static_cast<int>(passphrase.size()),
            nullptr,
            nullptr);
        if (ok != 1) {
            BIO_free(bio);
            throw std::runtime_error(
                openssl_detail("test_rsa: PEM_write_bio_PKCS8PrivateKey"));
        }
        const std::string pem = bio_string(bio);
        BIO_free(bio);
        return pem;
    }

    // Legacy DEK-Info encrypted traditional RSA PEM (3DES-CBC).
    std::string
    encrypt_legacy_pem(EVP_PKEY* pkey, const std::string& passphrase)
    {
        if (!load_test_legacy_provider())
            throw std::runtime_error("test_rsa: legacy provider unavailable");
        BIO* bio = BIO_new(BIO_s_mem());
        if (bio == nullptr)
            throw std::runtime_error(
                openssl_detail("test_rsa: BIO_new for legacy pem"));
        const int ok = PEM_write_bio_PrivateKey_traditional(
            bio,
            pkey,
            EVP_des_ede3_cbc(),
            reinterpret_cast<const unsigned char*>(passphrase.data()),
            static_cast<int>(passphrase.size()),
            nullptr,
            nullptr);
        if (ok != 1) {
            BIO_free(bio);
            throw std::runtime_error(
                openssl_detail("test_rsa: PEM_write_bio_PrivateKey_traditional"));
        }
        const std::string pem = bio_string(bio);
        BIO_free(bio);
        return pem;
    }

    std::string
    unique_pem_file(const dqvn_test::TempDir& dir, const std::string& prefix)
    {
        std::filesystem::path path;
        CPPUNIT_ASSERT(dqvn_test::create_unique_file(
            dir.path(), prefix, ".pem", path));
        return path.string();
    }

    void
    write_text_file(const std::string& path, const std::string& contents)
    {
        std::ofstream out(path, std::ios::out | std::ios::binary | std::ios::trunc);
        CPPUNIT_ASSERT(out.is_open());
        out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
        CPPUNIT_ASSERT(out.good());
    }

    struct CountingPassphrase
    {
        std::string passphrase;
        int* calls = nullptr;

        std::string operator()() const
        {
            if (calls != nullptr)
                ++*calls;
            return passphrase;
        }
    };

    struct ThrowingPassphrase
    {
        std::string operator()() const
        {
            throw std::runtime_error("passphrase callback denied");
        }
    };

    std::string
    der_hex(const std::vector<uint8_t>& der)
    {
        return dqvn::Bytes::to_hex(der);
    }
}

class RsaKeyPairExtensionsSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(RsaKeyPairExtensionsSuite);
    CPPUNIT_TEST(testExplicitDigestSignVerify);
    CPPUNIT_TEST(testDigestMismatchFailsVerify);
    CPPUNIT_TEST(testInvalidDigestThrows);
    CPPUNIT_TEST(testFromCertificateAndSpki);
    CPPUNIT_TEST(testFromNonRsaCertificateThrows);
    CPPUNIT_TEST(testUnencryptedKeyWithPassphrase);
    CPPUNIT_TEST(testLoadEncryptedPkcs8);
    CPPUNIT_TEST(testLoadEncryptedPkcs8FromStreamAndFile);
    CPPUNIT_TEST(testLoadEncryptedPkcs8WithCallback);
    CPPUNIT_TEST(testWrongPassphraseThrows);
    CPPUNIT_TEST(testLegacyDekInfoKey);
    CPPUNIT_TEST(testCallbackExceptionPropagates);
    CPPUNIT_TEST(testNoPassphraseLoaderRejectsEncryptedKey);
    CPPUNIT_TEST(testMalformedInputsRejected);
    CPPUNIT_TEST(testKeyPairGenericEncryptedLoaders);
    CPPUNIT_TEST(testKeyPairSpkiAndCertificate);
    CPPUNIT_TEST_SUITE_END();

public:
    void testExplicitDigestSignVerify();
    void testDigestMismatchFailsVerify();
    void testInvalidDigestThrows();
    void testFromCertificateAndSpki();
    void testFromNonRsaCertificateThrows();
    void testUnencryptedKeyWithPassphrase();
    void testLoadEncryptedPkcs8();
    void testLoadEncryptedPkcs8FromStreamAndFile();
    void testLoadEncryptedPkcs8WithCallback();
    void testWrongPassphraseThrows();
    void testLegacyDekInfoKey();
    void testCallbackExceptionPropagates();
    void testNoPassphraseLoaderRejectsEncryptedKey();
    void testMalformedInputsRejected();
    void testKeyPairGenericEncryptedLoaders();
    void testKeyPairSpkiAndCertificate();
};

CPPUNIT_TEST_SUITE_REGISTRATION(RsaKeyPairExtensionsSuite);

void
RsaKeyPairExtensionsSuite::testExplicitDigestSignVerify()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");

    // The default sign()/verify() path is unchanged: SHA-256 and identical to
    // the explicit SHA-256 overload (RSASSA-PKCS1-v1_5 is deterministic).
    const std::vector<uint8_t> default_sig = kp.sign(message);
    const std::vector<uint8_t> sha256_sig =
        kp.sign(message, RsaDigest::sha256);
    CPPUNIT_ASSERT_EQUAL(der_hex(default_sig), der_hex(sha256_sig));
    CPPUNIT_ASSERT(kp.verify(default_sig, message));
    CPPUNIT_ASSERT(kp.verify(sha256_sig, message, RsaDigest::sha256));

    // SHA-1 produces a different signature and verifies only as SHA-1.
    const std::vector<uint8_t> sha1_sig = kp.sign(message, RsaDigest::sha1);
    CPPUNIT_ASSERT(der_hex(sha1_sig) != der_hex(sha256_sig));
    CPPUNIT_ASSERT(kp.verify(sha1_sig, message, RsaDigest::sha1));
    CPPUNIT_ASSERT(!kp.verify(sha1_sig, message));
    CPPUNIT_ASSERT(!kp.verify(sha1_sig, message, RsaDigest::sha256));

    // Verify-only public-key copies support both digest selections.
    const RsaKeyPair public_key =
        RsaKeyPair::from_public_key(kp.public_key());
    CPPUNIT_ASSERT(!public_key.has_private());
    CPPUNIT_ASSERT(public_key.verify(sha256_sig, message, RsaDigest::sha256));
    CPPUNIT_ASSERT(public_key.verify(sha1_sig, message, RsaDigest::sha1));
    CPPUNIT_ASSERT_THROW(public_key.sign(message, RsaDigest::sha1),
                         std::runtime_error);
}

void
RsaKeyPairExtensionsSuite::testDigestMismatchFailsVerify()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("digest mismatch");
    const std::vector<uint8_t> sha256_sig = kp.sign(message);
    const std::vector<uint8_t> sha1_sig =
        kp.sign(message, RsaDigest::sha1);

    CPPUNIT_ASSERT(!kp.verify(sha256_sig, message, RsaDigest::sha1));
    CPPUNIT_ASSERT(!kp.verify(sha1_sig, message, RsaDigest::sha256));

    // A tampered SHA-1 signature still fails.
    std::vector<uint8_t> tampered = sha1_sig;
    tampered[0] ^= 0x01;
    CPPUNIT_ASSERT(!kp.verify(tampered, message, RsaDigest::sha1));
}

void
RsaKeyPairExtensionsSuite::testInvalidDigestThrows()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    const std::vector<uint8_t> message = dqvn::Bytes::from_string("data");
    const RsaDigest invalid = static_cast<RsaDigest>(99);
    CPPUNIT_ASSERT_THROW(kp.sign(message, invalid), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(kp.verify(std::vector<uint8_t>(1, 0), message, invalid),
                         std::invalid_argument);
}

void
RsaKeyPairExtensionsSuite::testFromCertificateAndSpki()
{
    dqvn_test::TestCertOptions options;
    options.common_name = "RSA Certificate Key";
    options.key_bits = 1024;
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(options);
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);

    const RsaKeyPair private_key =
        RsaKeyPair::load_private_key_pem(cert.key_pem);
    const RsaKeyPair from_cert = RsaKeyPair::from_certificate(parsed);
    const RsaKeyPair from_spki =
        RsaKeyPair::from_public_key(parsed.public_key_der());

    CPPUNIT_ASSERT(!from_cert.has_private());
    CPPUNIT_ASSERT_EQUAL(1024u, from_cert.bits());
    CPPUNIT_ASSERT_EQUAL(der_hex(private_key.public_key()),
                         der_hex(from_cert.public_key()));
    CPPUNIT_ASSERT_EQUAL(der_hex(private_key.public_key()),
                         der_hex(from_spki.public_key()));
    CPPUNIT_ASSERT_EQUAL(der_hex(parsed.public_key_der()),
                         der_hex(from_cert.public_key()));

    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");
    const std::vector<uint8_t> signature = private_key.sign(message);
    CPPUNIT_ASSERT(from_cert.verify(signature, message));
    CPPUNIT_ASSERT(from_cert.verify(signature, message, RsaDigest::sha256));
}

void
RsaKeyPairExtensionsSuite::testFromNonRsaCertificateThrows()
{
    const dqvn_test::TestCert ec =
        dqvn_test::make_self_signed_cert("ec.test", {}, {});
    const X509Certificate parsed = X509Certificate::load_pem(ec.cert_pem);
    CPPUNIT_ASSERT(!parsed.public_key_der().empty());
    CPPUNIT_ASSERT_THROW(RsaKeyPair::from_certificate(parsed),
                         std::invalid_argument);
}

void
RsaKeyPairExtensionsSuite::testUnencryptedKeyWithPassphrase()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    const std::string pem = kp.private_key_pem();

    // A passphrase argument is accepted and ignored for an unencrypted key.
    const RsaKeyPair with_arg =
        RsaKeyPair::load_private_key_pem(pem, "unused passphrase");
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(with_arg.private_key()));
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.public_key()),
                         der_hex(with_arg.public_key()));

    // The callback is not invoked for an unencrypted key.
    int calls = 0;
    CountingPassphrase provider{"never called", &calls};
    const RsaKeyPair with_callback =
        RsaKeyPair::load_private_key_pem(pem, provider);
    CPPUNIT_ASSERT_EQUAL(0, calls);
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(with_callback.private_key()));
}

void
RsaKeyPairExtensionsSuite::testLoadEncryptedPkcs8()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    EVP_PKEY* const pkey = decode_private_pem(kp.private_key_pem());
    const std::string passphrase = "correct horse battery staple";
    const std::string encrypted = encrypt_pkcs8_pem(pkey, passphrase);
    EVP_PKEY_free(pkey);
    CPPUNIT_ASSERT(encrypted.find("-----BEGIN ENCRYPTED PRIVATE KEY-----")
                   != std::string::npos);

    const RsaKeyPair loaded =
        RsaKeyPair::load_private_key_pem(encrypted, passphrase);
    CPPUNIT_ASSERT(loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(loaded.private_key()));
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.public_key()),
                         der_hex(loaded.public_key()));

    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");
    const std::vector<uint8_t> signature = loaded.sign(message);
    CPPUNIT_ASSERT(kp.verify(signature, message));

    // The explicit SHA-1 path also works on a loaded encrypted key.
    const std::vector<uint8_t> sha1_sig =
        loaded.sign(message, RsaDigest::sha1);
    CPPUNIT_ASSERT(kp.verify(sha1_sig, message, RsaDigest::sha1));
}

void
RsaKeyPairExtensionsSuite::testLoadEncryptedPkcs8FromStreamAndFile()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    EVP_PKEY* const pkey = decode_private_pem(kp.private_key_pem());
    const std::string passphrase = "stream and file passphrase";
    const std::string encrypted = encrypt_pkcs8_pem(pkey, passphrase);
    EVP_PKEY_free(pkey);

    std::istringstream in(encrypted);
    const RsaKeyPair from_stream =
        RsaKeyPair::load_private_key_pem(in, passphrase);
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(from_stream.private_key()));

    const dqvn_test::TempDir dir("dqvn-rsa-encrypted-");
    const std::string path = unique_pem_file(dir, "key-");
    write_text_file(path, encrypted);
    const RsaKeyPair from_file =
        RsaKeyPair::load_private_key_pem_file(path, passphrase);
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(from_file.private_key()));
}

void
RsaKeyPairExtensionsSuite::testLoadEncryptedPkcs8WithCallback()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    EVP_PKEY* const pkey = decode_private_pem(kp.private_key_pem());
    const std::string passphrase = "callback passphrase";
    const std::string encrypted = encrypt_pkcs8_pem(pkey, passphrase);
    EVP_PKEY_free(pkey);

    int calls = 0;
    CountingPassphrase provider{passphrase, &calls};
    const RsaKeyPair loaded =
        RsaKeyPair::load_private_key_pem(encrypted, provider);
    CPPUNIT_ASSERT_EQUAL(1, calls);
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(loaded.private_key()));

    calls = 0;
    CountingPassphrase stream_provider{passphrase, &calls};
    std::istringstream in(encrypted);
    const RsaKeyPair from_stream =
        RsaKeyPair::load_private_key_pem(in, stream_provider);
    CPPUNIT_ASSERT_EQUAL(1, calls);
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(from_stream.private_key()));

    const dqvn_test::TempDir dir("dqvn-rsa-callback-");
    const std::string path = unique_pem_file(dir, "key-");
    write_text_file(path, encrypted);
    calls = 0;
    CountingPassphrase file_provider{passphrase, &calls};
    const RsaKeyPair from_file =
        RsaKeyPair::load_private_key_pem_file(path, file_provider);
    CPPUNIT_ASSERT_EQUAL(1, calls);
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(from_file.private_key()));
}

void
RsaKeyPairExtensionsSuite::testWrongPassphraseThrows()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    EVP_PKEY* const pkey = decode_private_pem(kp.private_key_pem());
    const std::string passphrase = "right passphrase";
    const std::string encrypted = encrypt_pkcs8_pem(pkey, passphrase);
    EVP_PKEY_free(pkey);

    CPPUNIT_ASSERT_THROW(
        RsaKeyPair::load_private_key_pem(encrypted, "wrong passphrase"),
        std::runtime_error);
    CPPUNIT_ASSERT_THROW(
        RsaKeyPair::load_private_key_pem(encrypted, ""),
        std::runtime_error);

    int calls = 0;
    CountingPassphrase wrong{"wrong callback passphrase", &calls};
    CPPUNIT_ASSERT_THROW(
        RsaKeyPair::load_private_key_pem(encrypted, wrong),
        std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(1, calls);
}

void
RsaKeyPairExtensionsSuite::testLegacyDekInfoKey()
{
    if (!load_test_legacy_provider()) {
        dqvn_test::skip("OpenSSL legacy provider not available");
        return;
    }
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    EVP_PKEY* const pkey = decode_private_pem(kp.private_key_pem());
    const std::string passphrase = "legacy 3des passphrase";
    const std::string encrypted = encrypt_legacy_pem(pkey, passphrase);
    EVP_PKEY_free(pkey);

    CPPUNIT_ASSERT(encrypted.find("-----BEGIN RSA PRIVATE KEY-----")
                   != std::string::npos);
    CPPUNIT_ASSERT(encrypted.find("Proc-Type: 4,ENCRYPTED")
                   != std::string::npos);
    CPPUNIT_ASSERT(encrypted.find("DEK-Info: DES-EDE3-CBC")
                   != std::string::npos);

    const RsaKeyPair loaded =
        RsaKeyPair::load_private_key_pem(encrypted, passphrase);
    CPPUNIT_ASSERT(loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(loaded.private_key()));
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.public_key()),
                         der_hex(loaded.public_key()));

    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("legacy encrypted message");
    const std::vector<uint8_t> signature = loaded.sign(message);
    CPPUNIT_ASSERT(kp.verify(signature, message));

    CPPUNIT_ASSERT_THROW(
        RsaKeyPair::load_private_key_pem(encrypted, "wrong legacy passphrase"),
        std::runtime_error);

    int calls = 0;
    CountingPassphrase provider{passphrase, &calls};
    const RsaKeyPair via_callback =
        RsaKeyPair::load_private_key_pem(encrypted, provider);
    CPPUNIT_ASSERT_EQUAL(1, calls);
    CPPUNIT_ASSERT_EQUAL(der_hex(kp.private_key()),
                         der_hex(via_callback.private_key()));
}

void
RsaKeyPairExtensionsSuite::testCallbackExceptionPropagates()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    EVP_PKEY* const pkey = decode_private_pem(kp.private_key_pem());
    const std::string encrypted =
        encrypt_pkcs8_pem(pkey, "some passphrase");
    EVP_PKEY_free(pkey);

    try {
        RsaKeyPair::load_private_key_pem(encrypted, ThrowingPassphrase{});
        CPPUNIT_FAIL("expected callback exception");
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT_EQUAL(std::string("passphrase callback denied"),
                             std::string(e.what()));
    }
}

void
RsaKeyPairExtensionsSuite::testNoPassphraseLoaderRejectsEncryptedKey()
{
    const RsaKeyPair kp = RsaKeyPair::generate(2048);
    EVP_PKEY* const pkey = decode_private_pem(kp.private_key_pem());
    const std::string encrypted =
        encrypt_pkcs8_pem(pkey, "encrypted passphrase");
    EVP_PKEY_free(pkey);

    // The no-passphrase loaders must fail instead of prompting on stdin.
    CPPUNIT_ASSERT_THROW(RsaKeyPair::load_private_key_pem(encrypted),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::load_private_key_pem(encrypted),
                         std::runtime_error);
    std::istringstream in(encrypted);
    CPPUNIT_ASSERT_THROW(RsaKeyPair::load_private_key_pem(in),
                         std::runtime_error);
}

void
RsaKeyPairExtensionsSuite::testMalformedInputsRejected()
{
    const std::vector<uint8_t> garbage = {0x00, 0x01, 0x02, 0x03};
    CPPUNIT_ASSERT_THROW((RsaKeyPair(garbage)), std::runtime_error);
    CPPUNIT_ASSERT_THROW(RsaKeyPair::from_public_key(garbage),
                         std::runtime_error);

    CPPUNIT_ASSERT_THROW(
        RsaKeyPair::load_private_key_pem("not a pem", "passphrase"),
        std::runtime_error);
    CPPUNIT_ASSERT_THROW(
        RsaKeyPair::load_private_key_pem(std::string(), "passphrase"),
        std::runtime_error);

    // A passphrase loader still enforces the RSA algorithm.
    const dqvn::crypto::P384KeyPair ed =
        dqvn::crypto::P384KeyPair::generate();
    CPPUNIT_ASSERT_THROW(
        RsaKeyPair::load_private_key_pem(ed.private_key_pem(), "passphrase"),
        std::invalid_argument);
}

void
RsaKeyPairExtensionsSuite::testKeyPairGenericEncryptedLoaders()
{
    const std::string passphrase = "generic passphrase";

    // RSA key through the algorithm-agnostic base loader.
    const RsaKeyPair rsa = RsaKeyPair::generate(2048);
    EVP_PKEY* rsa_pkey = decode_private_pem(rsa.private_key_pem());
    const std::string rsa_encrypted = encrypt_pkcs8_pem(rsa_pkey, passphrase);
    EVP_PKEY_free(rsa_pkey);

    std::unique_ptr<dqvn::crypto::KeyPair> loaded_rsa =
        dqvn::crypto::KeyPair::load_private_key_pem(rsa_encrypted, passphrase);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), loaded_rsa->algorithm());
    CPPUNIT_ASSERT(loaded_rsa->has_private());
    CPPUNIT_ASSERT_EQUAL(der_hex(rsa.private_key()),
                         der_hex(loaded_rsa->private_key()));
    CPPUNIT_ASSERT_EQUAL(der_hex(rsa.public_key()),
                         der_hex(loaded_rsa->public_key()));

    // Encrypted P-384 PKCS#8 through the same generic loader.
    const dqvn::crypto::P384KeyPair p384 =
        dqvn::crypto::P384KeyPair::generate();
    EVP_PKEY* p384_pkey = decode_private_pem(p384.private_key_pem());
    const std::string p384_encrypted =
        encrypt_pkcs8_pem(p384_pkey, passphrase);
    EVP_PKEY_free(p384_pkey);

    int calls = 0;
    CountingPassphrase provider{passphrase, &calls};
    std::unique_ptr<dqvn::crypto::KeyPair> loaded_p384 =
        dqvn::crypto::KeyPair::load_private_key_pem(p384_encrypted, provider);
    CPPUNIT_ASSERT_EQUAL(1, calls);
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), loaded_p384->algorithm());
    CPPUNIT_ASSERT(loaded_p384->has_private());
    CPPUNIT_ASSERT_EQUAL(der_hex(p384.private_key()),
                         der_hex(loaded_p384->private_key()));
    CPPUNIT_ASSERT_EQUAL(der_hex(p384.public_key()),
                         der_hex(loaded_p384->public_key()));
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("generic encrypted p384");
    const std::vector<uint8_t> signature = loaded_p384->sign(message);
    CPPUNIT_ASSERT(p384.verify(signature, message));

    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::KeyPair::load_private_key_pem(p384_encrypted, "wrong"),
        std::runtime_error);

    // An encrypted P-256 (wrong-curve EC) PKCS#8 key is rejected by the
    // generic loader's curve pin even when the passphrase is correct.
    EVP_PKEY* p256_pkey =
        EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1");
    if (p256_pkey == nullptr)
        throw std::runtime_error(
            openssl_detail("test_rsa: P-256 EVP_PKEY_Q_keygen"));
    const std::string p256_encrypted =
        encrypt_pkcs8_pem(p256_pkey, passphrase);
    EVP_PKEY_free(p256_pkey);
    bool p256_rejected = false;
    try {
        (void) dqvn::crypto::KeyPair::load_private_key_pem(p256_encrypted,
                                                           passphrase);
    } catch (const std::invalid_argument& e) {
        p256_rejected = true;
        CPPUNIT_ASSERT(std::string(e.what()).find("secp384r1")
                       != std::string::npos);
    }
    CPPUNIT_ASSERT_MESSAGE("an encrypted P-256 key was accepted",
                           p256_rejected);
}

void
RsaKeyPairExtensionsSuite::testKeyPairSpkiAndCertificate()
{
    dqvn_test::TestCertOptions options;
    options.common_name = "Generic SPKI Certificate";
    options.key_bits = 1024;
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(options);
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);
    const RsaKeyPair private_key =
        RsaKeyPair::load_private_key_pem(cert.key_pem);

    std::unique_ptr<dqvn::crypto::KeyPair> from_cert =
        dqvn::crypto::KeyPair::from_certificate(parsed);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), from_cert->algorithm());
    CPPUNIT_ASSERT(!from_cert->has_private());
    CPPUNIT_ASSERT_EQUAL(1024u, from_cert->bits());
    CPPUNIT_ASSERT_EQUAL(der_hex(parsed.public_key_der()),
                         der_hex(from_cert->public_key()));

    std::unique_ptr<dqvn::crypto::KeyPair> from_spki =
        dqvn::crypto::KeyPair::from_public_key_spki(parsed.public_key_der());
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), from_spki->algorithm());
    CPPUNIT_ASSERT_EQUAL(der_hex(parsed.public_key_der()),
                         der_hex(from_spki->public_key()));

    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");
    const std::vector<uint8_t> signature = private_key.sign(message);
    CPPUNIT_ASSERT(from_cert->verify(signature, message));

    // P-384 SPKI DER dispatches to P384KeyPair.
    const dqvn::crypto::P384KeyPair p384 =
        dqvn::crypto::P384KeyPair::generate();
    std::unique_ptr<dqvn::crypto::KeyPair> from_p384_spki =
        dqvn::crypto::KeyPair::from_public_key_spki(p384.public_key());
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), from_p384_spki->algorithm());
    CPPUNIT_ASSERT_EQUAL(384u, from_p384_spki->bits());
    CPPUNIT_ASSERT(!from_p384_spki->has_private());
    CPPUNIT_ASSERT_EQUAL(der_hex(p384.public_key()),
                         der_hex(from_p384_spki->public_key()));
    const std::vector<uint8_t> p384_message =
        dqvn::Bytes::from_string("generic spki p384");
    const std::vector<uint8_t> p384_sig = p384.sign(p384_message);
    CPPUNIT_ASSERT(from_p384_spki->verify(p384_sig, p384_message));

    // A legacy Ed25519 SPKI DER is rejected as unsupported by the generic
    // SPKI dispatch.  Its DER is SEQUENCE { AlgorithmIdentifier(id-Ed25519),
    // BIT STRING(0 unused bits, 32-byte raw key) }; the raw key is the known
    // old public key 2fafbf4e...1e427600.
    std::vector<uint8_t> ed_spki =
        dqvn::Bytes::from_hex("302a300506032b6570032100");
    const std::vector<uint8_t> ed_public = dqvn::Bytes::from_hex(
        "2fafbf4ef4aef91fc1433ac909a0c8e808acce3886f8dcca73db206a1e427600");
    ed_spki.insert(ed_spki.end(), ed_public.begin(), ed_public.end());
    bool ed_rejected = false;
    try {
        dqvn::crypto::KeyPair::from_public_key_spki(ed_spki);
    } catch (const std::invalid_argument& e) {
        ed_rejected = true;
        const std::string what = e.what();
        CPPUNIT_ASSERT(what.find("ED25519") != std::string::npos);
        CPPUNIT_ASSERT(what.find("p384, rsa") != std::string::npos);
    }
    CPPUNIT_ASSERT(ed_rejected);

    // A P-256 certificate's EC key is on the wrong curve for P-384 and is
    // still rejected, as is malformed SPKI.
    const dqvn_test::TestCert ec =
        dqvn_test::make_self_signed_cert("ec.test", {}, {});
    const X509Certificate ec_parsed = X509Certificate::load_pem(ec.cert_pem);
    CPPUNIT_ASSERT_THROW(dqvn::crypto::KeyPair::from_certificate(ec_parsed),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::KeyPair::from_public_key_spki(std::vector<uint8_t>()),
        std::invalid_argument);
    const std::vector<uint8_t> garbage = {0x00, 0x01, 0x02, 0x03};
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::KeyPair::from_public_key_spki(garbage),
        std::runtime_error);
    std::vector<uint8_t> trailing = parsed.public_key_der();
    trailing.push_back(0x00);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::KeyPair::from_public_key_spki(trailing),
        std::invalid_argument);
}