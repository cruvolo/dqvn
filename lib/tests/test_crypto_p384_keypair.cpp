// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::crypto::P384KeyPair key generation, DER and PEM
// round trips, passphrase-protected private keys, SPKI and X.509 certificate
// construction, explicit curve pinning on every loading path, and rejection
// of off-curve public points.
//
// The key material is generated in the test with libcrypto (a few throwaway
// keys, including other-curve keys used only as rejection fixtures); no real
// keys or external files are used.  File paths are randomized under the
// test support TempDir so two runs on one host do not collide.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "Base64.h"
#include "Bytes.h"
#include "crypto/KeyPair.h"
#include "crypto/P384KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "crypto/X509Certificate.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    // -- libcrypto helpers ---------------------------------------------------

    std::string
    openssl_detail(const std::string& what)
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
            return what + " failed";
        return what + ": " + detail;
    }

    struct PkeyDeleter
    {
        void operator()(EVP_PKEY* pkey) const noexcept
        {
            EVP_PKEY_free(pkey);
        }
    };
    using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

    struct Pkcs8Deleter
    {
        void operator()(PKCS8_PRIV_KEY_INFO* p8) const noexcept
        {
            PKCS8_PRIV_KEY_INFO_free(p8);
        }
    };
    using Pkcs8Ptr = std::unique_ptr<PKCS8_PRIV_KEY_INFO, Pkcs8Deleter>;

    std::string
    bio_contents(BIO* bio)
    {
        char* data = nullptr;
        const long len = BIO_get_mem_data(bio, &data);
        if (len < 0 || data == nullptr)
            throw std::runtime_error(
                openssl_detail("test p384 keypair: BIO_get_mem_data"));
        return std::string(data, static_cast<std::size_t>(len));
    }

    std::string
    pem_from_pkey(EVP_PKEY* pkey, bool is_private)
    {
        BIO* bio = BIO_new(BIO_s_mem());
        if (bio == nullptr)
            throw std::runtime_error(
                openssl_detail("test p384 keypair: BIO_new"));
        const int ok = is_private
            ? PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0,
                                       nullptr, nullptr)
            : PEM_write_bio_PUBKEY(bio, pkey);
        if (ok != 1) {
            BIO_free(bio);
            throw std::runtime_error(
                openssl_detail("test p384 keypair: PEM write"));
        }
        const std::string pem = bio_contents(bio);
        BIO_free(bio);
        return pem;
    }

    std::vector<uint8_t>
    der_from_pkey(EVP_PKEY* pkey, bool is_private)
    {
        unsigned char* der = nullptr;
        const int len = is_private
            ? i2d_PrivateKey(pkey, &der)
            : i2d_PUBKEY(pkey, &der);
        if (len <= 0 || der == nullptr) {
            if (der != nullptr)
                OPENSSL_free(der);
            throw std::runtime_error(
                openssl_detail("test p384 keypair: DER encode"));
        }
        std::vector<uint8_t> out(der, der + len);
        OPENSSL_free(der);
        return out;
    }

    std::vector<uint8_t>
    pkcs8_der_from_pkey(EVP_PKEY* pkey)
    {
        Pkcs8Ptr p8(EVP_PKEY2PKCS8(pkey));
        if (!p8)
            throw std::runtime_error(
                openssl_detail("test p384 keypair: EVP_PKEY2PKCS8"));
        unsigned char* der = nullptr;
        const int len = i2d_PKCS8_PRIV_KEY_INFO(p8.get(), &der);
        if (len <= 0 || der == nullptr) {
            if (der != nullptr)
                OPENSSL_free(der);
            throw std::runtime_error(
                openssl_detail("test p384 keypair: i2d_PKCS8_PRIV_KEY_INFO"));
        }
        std::vector<uint8_t> out(der, der + len);
        OPENSSL_free(der);
        return out;
    }

    PkeyPtr
    pkey_from_der(const std::vector<uint8_t>& der, bool is_private)
    {
        const unsigned char* p = der.data();
        EVP_PKEY* raw = is_private
            ? d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der.size()))
            : d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
        if (raw == nullptr)
            throw std::runtime_error(
                openssl_detail("test p384 keypair: DER decode"));
        return PkeyPtr(raw);
    }

    PkeyPtr
    pkey_from_keypair(const dqvn::crypto::P384KeyPair& key)
    {
        return pkey_from_der(key.private_key(), true);
    }

    PkeyPtr
    ec_pkey(const char* curve)
    {
        EVP_PKEY* raw =
            EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve);
        if (raw == nullptr)
            throw std::runtime_error(
                openssl_detail(std::string("test p384 keypair: keygen for ")
                               + curve));
        return PkeyPtr(raw);
    }

    std::string
    encrypt_pkcs8_pem(EVP_PKEY* pkey, const std::string& passphrase)
    {
        BIO* bio = BIO_new(BIO_s_mem());
        if (bio == nullptr)
            throw std::runtime_error(
                openssl_detail("test p384 keypair: BIO_new for encrypted PEM"));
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
                openssl_detail("test p384 keypair: encrypted PEM write"));
        }
        const std::string pem = bio_contents(bio);
        BIO_free(bio);
        return pem;
    }

    // -- SPKI point helpers --------------------------------------------------

    bool
    point_is_on_p384(const std::vector<uint8_t>& point)
    {
        EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp384r1);
        if (group == nullptr)
            throw std::runtime_error(
                openssl_detail("test p384 keypair: EC_GROUP_new_by_curve_name"));
        EC_POINT* ec_point = EC_POINT_new(group);
        if (ec_point == nullptr) {
            EC_GROUP_free(group);
            throw std::runtime_error(
                openssl_detail("test p384 keypair: EC_POINT_new"));
        }
        const int parsed = EC_POINT_oct2point(group,
                                               ec_point,
                                               point.data(),
                                               point.size(),
                                               nullptr);
        const int on_curve = parsed == 1
            ? EC_POINT_is_on_curve(group, ec_point, nullptr)
            : 0;
        EC_POINT_free(ec_point);
        EC_GROUP_free(group);
        if (on_curve < 0)
            throw std::runtime_error(
                openssl_detail("test p384 keypair: EC_POINT_is_on_curve"));
        return on_curve == 1;
    }

    std::vector<uint8_t>
    uncompressed_point(const dqvn::crypto::P384KeyPair& key)
    {
        const std::vector<uint8_t> spki = key.public_key();
        // Uncompressed P-384 SPKI DER is 120 bytes: 23 bytes of header plus
        // the 97-byte 0x04 || X || Y point.
        constexpr std::size_t kPointBytes = 97;
        if (spki.size() != 23 + kPointBytes)
            throw std::runtime_error(
                "test p384 keypair: public key DER is not 120 bytes");
        return std::vector<uint8_t>(spki.end() - kPointBytes, spki.end());
    }

    std::vector<uint8_t>
    compressed_point(const std::vector<uint8_t>& uncompressed)
    {
        if (uncompressed.size() != 97 || uncompressed[0] != 0x04)
            throw std::runtime_error(
                "test p384 keypair: point is not 97-byte uncompressed SEC1");
        std::vector<uint8_t> out;
        out.reserve(49);
        out.push_back((uncompressed[96] & 1) != 0 ? 0x03 : 0x02);
        out.insert(out.end(), uncompressed.begin() + 1, uncompressed.begin() + 49);
        return out;
    }

    std::vector<uint8_t>
    spki_der_from_point(const std::vector<uint8_t>& point)
    {
        static const uint8_t kAlgorithmIdentifier[] = {
            0x30, 0x10,
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
        };
        std::vector<uint8_t> der;
        der.reserve(2 + sizeof(kAlgorithmIdentifier) + 3 + point.size());
        der.push_back(0x30);
        der.push_back(static_cast<uint8_t>(
            sizeof(kAlgorithmIdentifier) + 3 + point.size()));
        der.insert(der.end(),
                   kAlgorithmIdentifier,
                   kAlgorithmIdentifier + sizeof(kAlgorithmIdentifier));
        der.push_back(0x03);
        der.push_back(static_cast<uint8_t>(point.size() + 1));
        der.push_back(0x00);
        der.insert(der.end(), point.begin(), point.end());
        return der;
    }

    std::string
    pem_from_spki_der(const std::vector<uint8_t>& der)
    {
        const std::string b64 = dqvn::Base64::encode_std_padded(der);
        std::string pem = "-----BEGIN PUBLIC KEY-----\n";
        for (std::size_t i = 0; i < b64.size(); i += 64)
            pem += b64.substr(i, 64) + "\n";
        pem += "-----END PUBLIC KEY-----\n";
        return pem;
    }

    // -- temporary files and passphrase callbacks ----------------------------

    std::string
    write_temp_file(const dqvn_test::TempDir& dir,
                    const std::string& prefix,
                    const std::string& contents)
    {
        std::filesystem::path path;
        if (!dqvn_test::create_unique_file(dir.path(), prefix, ".pem", path))
            throw std::runtime_error(
                "test p384 keypair: cannot create temporary file");
        std::ofstream out(path);
        if (!out.is_open())
            throw std::runtime_error(
                "test p384 keypair: cannot open temporary file");
        out << contents;
        if (!out.good())
            throw std::runtime_error(
                "test p384 keypair: cannot write temporary file");
        return path.string();
    }

    struct CountingPassphrase
    {
        const std::string* passphrase;
        int* calls;

        std::string operator()() const
        {
            ++(*calls);
            return *passphrase;
        }
    };

    struct CallbackFailure : std::runtime_error
    {
        CallbackFailure() : std::runtime_error("test passphrase callback failed")
        {
        }
    };

    struct FailingPassphrase
    {
        int* calls;

        std::string operator()() const
        {
            ++(*calls);
            throw CallbackFailure();
        }
    };

    bool
    mentions_p384_key_or_point(const std::string& what)
    {
        return what.find("P384KeyPair") != std::string::npos
            || what.find("secp384r1") != std::string::npos
            || what.find("d2i_PUBKEY failed") != std::string::npos
            || what.find("PEM_read_bio_PUBKEY failed") != std::string::npos;
    }

    // Assert that `expr` throws std::invalid_argument whose detail carries
    // `needle`.
    #define ASSERT_INVALID_ARGUMENT(expr, needle)                                \
        do {                                                                     \
            bool rejected_ = false;                                              \
            try {                                                                \
                (void)(expr);                                                    \
            } catch (const std::invalid_argument& e_) {                          \
                rejected_ = true;                                                \
                const std::string what_ = e_.what();                             \
                CPPUNIT_ASSERT_MESSAGE("error detail: " + what_,                 \
                                       what_.find(needle) != std::string::npos); \
            }                                                                    \
            CPPUNIT_ASSERT_MESSAGE("accepted: " #expr, rejected_);               \
        } while (0)

    // Assert that `expr` throws a std::exception whose detail names the key
    // or point failure.  Off-curve DER is sometimes rejected by libcrypto's
    // decoder (runtime_error) and sometimes by the explicit on-curve check
    // (invalid_argument), depending on the OpenSSL build, so either type is
    // accepted here; acceptance is never allowed.
    #define ASSERT_REJECTS_OFF_CURVE(expr)                                       \
        do {                                                                     \
            bool rejected_ = false;                                              \
            try {                                                                \
                (void)(expr);                                                    \
            } catch (const std::exception& e_) {                                 \
                rejected_ = true;                                                \
                const std::string what_ = e_.what();                             \
                CPPUNIT_ASSERT_MESSAGE(                                          \
                    "error detail is not descriptive: " + what_,                 \
                    mentions_p384_key_or_point(what_));                          \
            }                                                                    \
            CPPUNIT_ASSERT_MESSAGE("accepted: " #expr, rejected_);               \
        } while (0)
}

// Core keypair construction, DER/PEM round trips, and certificate loading.
class P384KeyPairCoreSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(P384KeyPairCoreSuite);
    CPPUNIT_TEST(testGeneratePropertiesAndRoundTrip);
    CPPUNIT_TEST(testAlgorithmAndBits);
    CPPUNIT_TEST(testPublicAndPrivateDerRoundTrips);
    CPPUNIT_TEST(testPemStringRoundTrips);
    CPPUNIT_TEST(testPemStreamAndFileLoaders);
    CPPUNIT_TEST(testCompressedAndUncompressedPublicKeys);
    CPPUNIT_TEST(testMalformedAndMissingInputs);
    CPPUNIT_TEST(testVerifyOnlyKeyBehaviour);
    CPPUNIT_TEST(testP384CertificateConstruction);
    CPPUNIT_TEST(testCertificateRejectsWrongKey);
    CPPUNIT_TEST_SUITE_END();

public:
    void testGeneratePropertiesAndRoundTrip();
    void testAlgorithmAndBits();
    void testPublicAndPrivateDerRoundTrips();
    void testPemStringRoundTrips();
    void testPemStreamAndFileLoaders();
    void testCompressedAndUncompressedPublicKeys();
    void testMalformedAndMissingInputs();
    void testVerifyOnlyKeyBehaviour();
    void testP384CertificateConstruction();
    void testCertificateRejectsWrongKey();
};

CPPUNIT_TEST_SUITE_REGISTRATION(P384KeyPairCoreSuite);

void
P384KeyPairCoreSuite::testGeneratePropertiesAndRoundTrip()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), key.algorithm());
    CPPUNIT_ASSERT(key.has_private());
    CPPUNIT_ASSERT_EQUAL(384u, key.bits());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(120), key.public_key().size());
    CPPUNIT_ASSERT(!key.private_key().empty());

    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("DQVN P-384 keypair test");
    const std::vector<uint8_t> signature = key.sign(message);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(96), signature.size());
    CPPUNIT_ASSERT(key.verify(signature, message));
    // Signing is deterministic: a second call and a reloaded copy must yield
    // the same 96 bytes.
    CPPUNIT_ASSERT(signature == key.sign(message));
    const dqvn::crypto::P384KeyPair from_der(key.private_key());
    CPPUNIT_ASSERT(signature == from_der.sign(message));
    const dqvn::crypto::P384KeyPair from_pem =
        dqvn::crypto::P384KeyPair::load_private_key_pem(key.private_key_pem());
    CPPUNIT_ASSERT(signature == from_pem.sign(message));
    CPPUNIT_ASSERT(key.verify(from_pem.sign(message), message));
}

void
P384KeyPairCoreSuite::testAlgorithmAndBits()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), key.algorithm());

    const dqvn::crypto::P384KeyPair public_only =
        dqvn::crypto::P384KeyPair::from_public_key(key.public_key());
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), public_only.algorithm());
    CPPUNIT_ASSERT_EQUAL(384u, public_only.bits());
    CPPUNIT_ASSERT(!public_only.has_private());

    const dqvn::crypto::P384KeyPair pem_public =
        dqvn::crypto::P384KeyPair::load_public_key_pem(key.public_key_pem());
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), pem_public.algorithm());
    CPPUNIT_ASSERT_EQUAL(384u, pem_public.bits());
}

void
P384KeyPairCoreSuite::testPublicAndPrivateDerRoundTrips()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();

    // Private key DER (traditional ECPrivateKey) constructor derives the same
    // public key and fingerprint.
    const dqvn::crypto::P384KeyPair from_private_der(key.private_key());
    CPPUNIT_ASSERT(from_private_der.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key.public_key()),
                         dqvn::Bytes::to_hex(from_private_der.public_key()));
    CPPUNIT_ASSERT(key.fingerprint_bytes()
                   == from_private_der.fingerprint_bytes());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key.private_key()),
                         dqvn::Bytes::to_hex(from_private_der.private_key()));

    // PKCS#8 private key DER is accepted by the same constructor.
    const PkeyPtr pkey = pkey_from_keypair(key);
    const std::vector<uint8_t> pkcs8 = pkcs8_der_from_pkey(pkey.get());
    CPPUNIT_ASSERT(pkcs8 != key.private_key());
    const dqvn::crypto::P384KeyPair from_pkcs8(pkcs8);
    CPPUNIT_ASSERT(from_pkcs8.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key.public_key()),
                         dqvn::Bytes::to_hex(from_pkcs8.public_key()));
    CPPUNIT_ASSERT(key.fingerprint_bytes()
                   == from_pkcs8.fingerprint_bytes());
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("pkcs8 DER round trip");
    CPPUNIT_ASSERT(from_pkcs8.sign(message) == key.sign(message));
    CPPUNIT_ASSERT(from_pkcs8.verify(key.sign(message), message));

    // Public key DER (SPKI) constructor is verify-only and agrees with the
    // private keypair's public half.
    const dqvn::crypto::P384KeyPair from_public_der =
        dqvn::crypto::P384KeyPair::from_public_key(key.public_key());
    CPPUNIT_ASSERT(!from_public_der.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key.public_key()),
                         dqvn::Bytes::to_hex(from_public_der.public_key()));
    CPPUNIT_ASSERT(key.fingerprint_bytes()
                   == from_public_der.fingerprint_bytes());
    CPPUNIT_ASSERT(from_public_der.verify(key.sign(message), message));
    CPPUNIT_ASSERT_THROW(from_public_der.sign(message), std::runtime_error);
    CPPUNIT_ASSERT_THROW(from_public_der.private_key(), std::runtime_error);
}

void
P384KeyPairCoreSuite::testPemStringRoundTrips()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("PEM round trip");

    const std::string public_pem = key.public_key_pem();
    CPPUNIT_ASSERT_EQUAL(pem_from_pkey(pkey_from_der(key.public_key(), false).get(),
                                       false),
                         public_pem);
    CPPUNIT_ASSERT(public_pem.compare(0, 26, "-----BEGIN PUBLIC KEY-----") == 0);
    CPPUNIT_ASSERT(public_pem.find("-----END PUBLIC KEY-----")
                   != std::string::npos);
    const dqvn::crypto::P384KeyPair loaded_public =
        dqvn::crypto::P384KeyPair::load_public_key_pem(public_pem);
    CPPUNIT_ASSERT(!loaded_public.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key.public_key()),
                         dqvn::Bytes::to_hex(loaded_public.public_key()));
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         loaded_public.fingerprint_wire());
    CPPUNIT_ASSERT(loaded_public.verify(key.sign(message), message));

    const std::string private_pem = key.private_key_pem();
    CPPUNIT_ASSERT(private_pem.compare(0, 27, "-----BEGIN PRIVATE KEY-----") == 0);
    CPPUNIT_ASSERT(private_pem.find("-----END PRIVATE KEY-----")
                   != std::string::npos);
    const dqvn::crypto::P384KeyPair loaded_private =
        dqvn::crypto::P384KeyPair::load_private_key_pem(private_pem);
    CPPUNIT_ASSERT(loaded_private.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key.public_key()),
                         dqvn::Bytes::to_hex(loaded_private.public_key()));
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         loaded_private.fingerprint_wire());
    CPPUNIT_ASSERT(loaded_private.sign(message) == key.sign(message));
}

void
P384KeyPairCoreSuite::testPemStreamAndFileLoaders()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string public_pem = key.public_key_pem();
    const std::string private_pem = key.private_key_pem();
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("stream and file loaders");

    std::istringstream public_in(public_pem);
    const dqvn::crypto::P384KeyPair from_stream_public =
        dqvn::crypto::P384KeyPair::load_public_key_pem(public_in);
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         from_stream_public.fingerprint_wire());
    CPPUNIT_ASSERT(!from_stream_public.has_private());

    std::istringstream private_in(private_pem);
    const dqvn::crypto::P384KeyPair from_stream_private =
        dqvn::crypto::P384KeyPair::load_private_key_pem(private_in);
    CPPUNIT_ASSERT(from_stream_private.has_private());
    CPPUNIT_ASSERT(from_stream_private.sign(message) == key.sign(message));

    const dqvn_test::TempDir dir("dqvn-p384-loaders-");
    const std::string public_path =
        write_temp_file(dir, "public-", public_pem);
    const std::string private_path =
        write_temp_file(dir, "private-", private_pem);

    const dqvn::crypto::P384KeyPair from_file_public =
        dqvn::crypto::P384KeyPair::load_public_key_pem_file(public_path);
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         from_file_public.fingerprint_wire());
    CPPUNIT_ASSERT(!from_file_public.has_private());

    const dqvn::crypto::P384KeyPair from_file_private =
        dqvn::crypto::P384KeyPair::load_private_key_pem_file(private_path);
    CPPUNIT_ASSERT(from_file_private.has_private());
    CPPUNIT_ASSERT(from_file_private.sign(message) == key.sign(message));
    CPPUNIT_ASSERT(from_file_private.verify(key.sign(message), message));
}

void
P384KeyPairCoreSuite::testCompressedAndUncompressedPublicKeys()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("compressed and uncompressed");
    const std::vector<uint8_t> signature = key.sign(message);

    const std::vector<uint8_t> uncompressed =
        uncompressed_point(key);
    const std::vector<uint8_t> compressed = compressed_point(uncompressed);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(49), compressed.size());

    const std::vector<uint8_t> uncompressed_der =
        spki_der_from_point(uncompressed);
    const std::vector<uint8_t> compressed_der =
        spki_der_from_point(compressed);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(120),
                         uncompressed_der.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(72), compressed_der.size());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key.public_key()),
                         dqvn::Bytes::to_hex(uncompressed_der));

    const dqvn::crypto::P384KeyPair from_uncompressed_der =
        dqvn::crypto::P384KeyPair::from_public_key(uncompressed_der);
    const dqvn::crypto::P384KeyPair from_compressed_der =
        dqvn::crypto::P384KeyPair::from_public_key(compressed_der);
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         from_uncompressed_der.fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         from_compressed_der.fingerprint_wire());
    CPPUNIT_ASSERT(from_compressed_der.verify(signature, message));
    CPPUNIT_ASSERT(from_uncompressed_der.verify(signature, message));

    const std::string uncompressed_pem = pem_from_spki_der(uncompressed_der);
    const std::string compressed_pem = pem_from_spki_der(compressed_der);
    CPPUNIT_ASSERT(uncompressed_pem != compressed_pem);
    const dqvn::crypto::P384KeyPair from_uncompressed_pem =
        dqvn::crypto::P384KeyPair::load_public_key_pem(uncompressed_pem);
    const dqvn::crypto::P384KeyPair from_compressed_pem =
        dqvn::crypto::P384KeyPair::load_public_key_pem(compressed_pem);
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         from_uncompressed_pem.fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         from_compressed_pem.fingerprint_wire());
    CPPUNIT_ASSERT(from_compressed_pem.verify(signature, message));
    CPPUNIT_ASSERT(from_uncompressed_pem.verify(signature, message));
}

void
P384KeyPairCoreSuite::testMalformedAndMissingInputs()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const dqvn_test::TempDir dir("dqvn-p384-bad-");
    const std::string missing =
        (dir.path() / "does-not-exist.pem").string();

    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::from_public_key(std::vector<uint8_t>()),
        std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::from_public_key(
            std::vector<uint8_t>(31, 0x01)),
        std::runtime_error);
    std::vector<uint8_t> trailing = key.public_key();
    trailing.push_back(0x00);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::from_public_key(trailing),
        std::invalid_argument);

    CPPUNIT_ASSERT_THROW(
        (dqvn::crypto::P384KeyPair(std::vector<uint8_t>())),
        std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        (dqvn::crypto::P384KeyPair(std::vector<uint8_t>(31, 0x01))),
        std::runtime_error);

    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_public_key_pem("not a pem"),
        std::runtime_error);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_private_key_pem("not a pem"),
        std::runtime_error);
    std::istringstream bad_in("not a pem");
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_public_key_pem(bad_in),
        std::runtime_error);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_public_key_pem_file(missing),
        std::runtime_error);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_private_key_pem_file(missing),
        std::runtime_error);
}

void
P384KeyPairCoreSuite::testVerifyOnlyKeyBehaviour()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const dqvn::crypto::P384KeyPair public_only =
        dqvn::crypto::P384KeyPair::from_public_key(key.public_key());
    CPPUNIT_ASSERT(!public_only.has_private());
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("verify only");
    CPPUNIT_ASSERT(public_only.verify(key.sign(message), message));
    CPPUNIT_ASSERT_THROW(public_only.sign(message), std::runtime_error);
    CPPUNIT_ASSERT_THROW(public_only.private_key(), std::runtime_error);
    CPPUNIT_ASSERT_THROW(public_only.private_key_pem(), std::runtime_error);

    // A verify-only key does not verify another key's signature.
    const dqvn::crypto::P384KeyPair other =
        dqvn::crypto::P384KeyPair::generate();
    CPPUNIT_ASSERT(!public_only.verify(other.sign(message), message));
}

void
P384KeyPairCoreSuite::testP384CertificateConstruction()
{
    dqvn_test::TestCertOptions options;
    options.common_name = "P384 Test";
    options.ec_curve = "secp384r1";
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(options);
    const dqvn::crypto::X509Certificate parsed =
        dqvn::crypto::X509Certificate::load_pem(cert.cert_pem);
    const dqvn::crypto::P384KeyPair private_key =
        dqvn::crypto::P384KeyPair::load_private_key_pem(cert.key_pem);

    const dqvn::crypto::P384KeyPair from_cert =
        dqvn::crypto::P384KeyPair::from_certificate(parsed);
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), from_cert.algorithm());
    CPPUNIT_ASSERT_EQUAL(384u, from_cert.bits());
    CPPUNIT_ASSERT(!from_cert.has_private());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(parsed.public_key_der()),
                         dqvn::Bytes::to_hex(from_cert.public_key()));
    CPPUNIT_ASSERT_EQUAL(private_key.fingerprint_wire(),
                         from_cert.fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(private_key.fingerprint_wire(),
                         dqvn::crypto::P384KeyPair::from_public_key(
                             parsed.public_key_der()).fingerprint_wire());

    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("certificate verify");
    const std::vector<uint8_t> signature = private_key.sign(message);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(96), signature.size());
    CPPUNIT_ASSERT(from_cert.verify(signature, message));
    CPPUNIT_ASSERT_THROW(from_cert.sign(message), std::runtime_error);

    const std::unique_ptr<dqvn::crypto::KeyPair> generic =
        dqvn::crypto::KeyPair::from_certificate(parsed);
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), generic->algorithm());
    CPPUNIT_ASSERT_EQUAL(384u, generic->bits());
    CPPUNIT_ASSERT(!generic->has_private());
    CPPUNIT_ASSERT(generic->verify(signature, message));
    CPPUNIT_ASSERT_EQUAL(private_key.fingerprint_wire(),
                         generic->fingerprint_wire());
}

void
P384KeyPairCoreSuite::testCertificateRejectsWrongKey()
{
    // A P-256 certificate is an EC key on the wrong curve.
    const dqvn_test::TestCert p256 =
        dqvn_test::make_self_signed_cert("p256.test", {}, {});
    const dqvn::crypto::X509Certificate p256_cert =
        dqvn::crypto::X509Certificate::load_pem(p256.cert_pem);
    ASSERT_INVALID_ARGUMENT(
        dqvn::crypto::P384KeyPair::from_certificate(p256_cert),
        "prime256v1");
    ASSERT_INVALID_ARGUMENT(
        dqvn::crypto::KeyPair::from_certificate(p256_cert),
        "prime256v1");

    // An RSA certificate is not an EC key at all.
    dqvn_test::TestCertOptions rsa_options;
    rsa_options.common_name = "RSA Test";
    rsa_options.key_bits = 1024;
    const dqvn_test::TestCert rsa =
        dqvn_test::make_test_certificate(rsa_options);
    const dqvn::crypto::X509Certificate rsa_cert =
        dqvn::crypto::X509Certificate::load_pem(rsa.cert_pem);
    ASSERT_INVALID_ARGUMENT(
        dqvn::crypto::P384KeyPair::from_certificate(rsa_cert),
        "secp384r1");
    ASSERT_INVALID_ARGUMENT(
        dqvn::crypto::P384KeyPair::from_certificate(rsa_cert),
        "rsaEncryption");
    // The generic dispatcher still accepts RSA for LoTW certificate use.
    const std::unique_ptr<dqvn::crypto::KeyPair> generic_rsa =
        dqvn::crypto::KeyPair::from_certificate(rsa_cert);
    CPPUNIT_ASSERT_EQUAL(std::string("rsa"), generic_rsa->algorithm());
}

// Passphrase-protected private keys: string, callback, stream, and file.
class P384KeyPairPassphraseSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(P384KeyPairPassphraseSuite);
    CPPUNIT_TEST(testStringPassphraseLoad);
    CPPUNIT_TEST(testWrongAndMissingPassphrase);
    CPPUNIT_TEST(testCallbackPassphraseLoad);
    CPPUNIT_TEST(testCallbackErrorsAndUnencryptedKey);
    CPPUNIT_TEST(testStreamAndFilePassphraseLoaders);
    CPPUNIT_TEST(testPassphraseLoaderRejectsOtherKeys);
    CPPUNIT_TEST_SUITE_END();

public:
    void testStringPassphraseLoad();
    void testWrongAndMissingPassphrase();
    void testCallbackPassphraseLoad();
    void testCallbackErrorsAndUnencryptedKey();
    void testStreamAndFilePassphraseLoaders();
    void testPassphraseLoaderRejectsOtherKeys();
};

CPPUNIT_TEST_SUITE_REGISTRATION(P384KeyPairPassphraseSuite);

void
P384KeyPairPassphraseSuite::testStringPassphraseLoad()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string passphrase = "correct horse battery staple";
    const PkeyPtr pkey = pkey_from_keypair(key);
    const std::string encrypted = encrypt_pkcs8_pem(pkey.get(), passphrase);
    CPPUNIT_ASSERT(encrypted.find("ENCRYPTED PRIVATE KEY")
                   != std::string::npos);

    std::string passphrase_copy = passphrase;
    const dqvn::crypto::P384KeyPair loaded =
        dqvn::crypto::P384KeyPair::load_private_key_pem(encrypted,
                                                        passphrase_copy);
    CPPUNIT_ASSERT_EQUAL(passphrase, passphrase_copy);
    CPPUNIT_ASSERT(loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(), loaded.fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key.public_key()),
                         dqvn::Bytes::to_hex(loaded.public_key()));
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("encrypted private key");
    CPPUNIT_ASSERT(loaded.sign(message) == key.sign(message));
    CPPUNIT_ASSERT(loaded.verify(key.sign(message), message));

    // The passphrase-aware generic loader accepts P-384 too.
    const std::unique_ptr<dqvn::crypto::KeyPair> generic =
        dqvn::crypto::KeyPair::load_private_key_pem(encrypted, passphrase);
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), generic->algorithm());
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(), generic->fingerprint_wire());
}

void
P384KeyPairPassphraseSuite::testWrongAndMissingPassphrase()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string passphrase = "right passphrase";
    const PkeyPtr pkey = pkey_from_keypair(key);
    const std::string encrypted = encrypt_pkcs8_pem(pkey.get(), passphrase);

    // The no-passphrase loader accepts unencrypted keys only and must not
    // prompt for an encrypted one.
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_private_key_pem(encrypted),
        std::runtime_error);

    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_private_key_pem(encrypted, "wrong"),
        std::runtime_error);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::KeyPair::load_private_key_pem(encrypted, "wrong"),
        std::runtime_error);

    // An empty passphrase does not unlock a key encrypted with a non-empty
    // one either.
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_private_key_pem(encrypted, ""),
        std::runtime_error);
}

void
P384KeyPairPassphraseSuite::testCallbackPassphraseLoad()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string passphrase = "callback passphrase";
    const PkeyPtr pkey = pkey_from_keypair(key);
    const std::string encrypted = encrypt_pkcs8_pem(pkey.get(), passphrase);

    int calls = 0;
    const dqvn::crypto::KeyPair::PassphraseCallback callback =
        CountingPassphrase{&passphrase, &calls};
    const dqvn::crypto::P384KeyPair loaded =
        dqvn::crypto::P384KeyPair::load_private_key_pem(encrypted, callback);
    CPPUNIT_ASSERT_EQUAL(1, calls);
    CPPUNIT_ASSERT(loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(), loaded.fingerprint_wire());
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("callback encrypted key");
    CPPUNIT_ASSERT(loaded.sign(message) == key.sign(message));

    // The generic loader uses the same callback path.
    int generic_calls = 0;
    const dqvn::crypto::KeyPair::PassphraseCallback generic_callback =
        CountingPassphrase{&passphrase, &generic_calls};
    const std::unique_ptr<dqvn::crypto::KeyPair> generic =
        dqvn::crypto::KeyPair::load_private_key_pem(encrypted,
                                                    generic_callback);
    CPPUNIT_ASSERT_EQUAL(1, generic_calls);
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), generic->algorithm());
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(), generic->fingerprint_wire());

    // A callback returning the wrong passphrase fails with runtime_error and
    // is still called only once.
    const std::string wrong = "wrong callback passphrase";
    int wrong_calls = 0;
    const dqvn::crypto::KeyPair::PassphraseCallback wrong_callback =
        CountingPassphrase{&wrong, &wrong_calls};
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_private_key_pem(encrypted,
                                                        wrong_callback),
        std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(1, wrong_calls);
}

void
P384KeyPairPassphraseSuite::testCallbackErrorsAndUnencryptedKey()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const PkeyPtr pkey = pkey_from_keypair(key);
    const std::string encrypted =
        encrypt_pkcs8_pem(pkey.get(), "passphrase");

    // An exception thrown by the callback propagates to the caller.
    int calls = 0;
    const dqvn::crypto::KeyPair::PassphraseCallback failing =
        FailingPassphrase{&calls};
    bool propagated = false;
    try {
        (void) dqvn::crypto::P384KeyPair::load_private_key_pem(encrypted,
                                                               failing);
    } catch (const CallbackFailure& e) {
        propagated = true;
        CPPUNIT_ASSERT_EQUAL(std::string("test passphrase callback failed"),
                             std::string(e.what()));
    }
    CPPUNIT_ASSERT(propagated);
    CPPUNIT_ASSERT_EQUAL(1, calls);

    // For an unencrypted key the callback is never invoked.
    const std::string unencrypted = key.private_key_pem();
    int unencrypted_calls = 0;
    const dqvn::crypto::KeyPair::PassphraseCallback callback =
        CountingPassphrase{&encrypted, &unencrypted_calls};
    const dqvn::crypto::P384KeyPair loaded =
        dqvn::crypto::P384KeyPair::load_private_key_pem(unencrypted, callback);
    CPPUNIT_ASSERT_EQUAL(0, unencrypted_calls);
    CPPUNIT_ASSERT(loaded.has_private());
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(), loaded.fingerprint_wire());

    // The string overload also accepts an unencrypted key.
    const dqvn::crypto::P384KeyPair loaded_string =
        dqvn::crypto::P384KeyPair::load_private_key_pem(unencrypted,
                                                        "unused");
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(), loaded_string.fingerprint_wire());
}

void
P384KeyPairPassphraseSuite::testStreamAndFilePassphraseLoaders()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string passphrase = "stream/file passphrase";
    const PkeyPtr pkey = pkey_from_keypair(key);
    const std::string encrypted = encrypt_pkcs8_pem(pkey.get(), passphrase);
    const dqvn_test::TempDir dir("dqvn-p384-passphrase-");
    const std::string path = write_temp_file(dir, "encrypted-", encrypted);
    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("passphrase stream/file");

    std::istringstream stream_in(encrypted);
    const dqvn::crypto::P384KeyPair from_stream_string =
        dqvn::crypto::P384KeyPair::load_private_key_pem(stream_in, passphrase);
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         from_stream_string.fingerprint_wire());
    CPPUNIT_ASSERT(from_stream_string.sign(message) == key.sign(message));

    int stream_calls = 0;
    const dqvn::crypto::KeyPair::PassphraseCallback stream_callback =
        CountingPassphrase{&passphrase, &stream_calls};
    std::istringstream stream_in_cb(encrypted);
    const dqvn::crypto::P384KeyPair from_stream_callback =
        dqvn::crypto::P384KeyPair::load_private_key_pem(stream_in_cb,
                                                        stream_callback);
    CPPUNIT_ASSERT_EQUAL(1, stream_calls);
    CPPUNIT_ASSERT(from_stream_callback.sign(message) == key.sign(message));

    const dqvn::crypto::P384KeyPair from_file_string =
        dqvn::crypto::P384KeyPair::load_private_key_pem_file(path, passphrase);
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         from_file_string.fingerprint_wire());
    CPPUNIT_ASSERT(from_file_string.sign(message) == key.sign(message));

    int file_calls = 0;
    const dqvn::crypto::KeyPair::PassphraseCallback file_callback =
        CountingPassphrase{&passphrase, &file_calls};
    const dqvn::crypto::P384KeyPair from_file_callback =
        dqvn::crypto::P384KeyPair::load_private_key_pem_file(path,
                                                              file_callback);
    CPPUNIT_ASSERT_EQUAL(1, file_calls);
    CPPUNIT_ASSERT(from_file_callback.sign(message) == key.sign(message));

    // A wrong passphrase through stream and file loaders fails too.
    std::istringstream bad_stream(encrypted);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_private_key_pem(bad_stream, "wrong"),
        std::runtime_error);
    CPPUNIT_ASSERT_THROW(
        dqvn::crypto::P384KeyPair::load_private_key_pem_file(path, "wrong"),
        std::runtime_error);
}

void
P384KeyPairPassphraseSuite::testPassphraseLoaderRejectsOtherKeys()
{
    // RSA keys are not P-384 identity keys, even through the passphrase
    // loaders (RSA remains LoTW-only).
    const dqvn::crypto::RsaKeyPair rsa =
        dqvn::crypto::RsaKeyPair::generate(2048);
    const std::string passphrase = "rsa passphrase";
    const PkeyPtr rsa_pkey =
        pkey_from_der(rsa.private_key(), true);
    const std::string rsa_encrypted =
        encrypt_pkcs8_pem(rsa_pkey.get(), passphrase);

    ASSERT_INVALID_ARGUMENT(
        dqvn::crypto::P384KeyPair::load_private_key_pem(rsa_encrypted,
                                                        passphrase),
        "not P-384");
    ASSERT_INVALID_ARGUMENT(
        dqvn::crypto::P384KeyPair::load_private_key_pem(rsa.private_key_pem()),
        "expected type");
    ASSERT_INVALID_ARGUMENT(
        dqvn::crypto::P384KeyPair::load_public_key_pem(rsa.public_key_pem()),
        "expected type");

    // A P-256 key encrypted with a passphrase is rejected by the curve pin.
    const PkeyPtr p256 = ec_pkey("prime256v1");
    const std::string p256_encrypted =
        encrypt_pkcs8_pem(p256.get(), passphrase);
    ASSERT_INVALID_ARGUMENT(
        dqvn::crypto::P384KeyPair::load_private_key_pem(p256_encrypted,
                                                        passphrase),
        "prime256v1");
    ASSERT_INVALID_ARGUMENT(
        dqvn::crypto::KeyPair::load_private_key_pem(p256_encrypted, passphrase),
        "prime256v1");
}

// Explicit curve pinning on every loader and constructor path.
class P384KeyPairCurvePinningSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(P384KeyPairCurvePinningSuite);
    CPPUNIT_TEST(testRejectsOtherCurvesEveryPath);
    CPPUNIT_TEST(testRejectsOffCurvePoints);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRejectsOtherCurvesEveryPath();
    void testRejectsOffCurvePoints();
};

CPPUNIT_TEST_SUITE_REGISTRATION(P384KeyPairCurvePinningSuite);

void
P384KeyPairCurvePinningSuite::testRejectsOtherCurvesEveryPath()
{
    static const char* const kOtherCurves[] = {
        "prime256v1",
        "secp256k1",
        "brainpoolP256r1",
        "brainpoolP384r1",
    };
    const dqvn_test::TempDir dir("dqvn-p384-curves-");
    const std::string passphrase = "curve pin passphrase";

    for (const char* const curve : kOtherCurves) {
        const PkeyPtr pkey = ec_pkey(curve);
        const std::string public_pem = pem_from_pkey(pkey.get(), false);
        const std::string private_pem = pem_from_pkey(pkey.get(), true);
        const std::string encrypted_pem =
            encrypt_pkcs8_pem(pkey.get(), passphrase);
        const std::vector<uint8_t> public_der = der_from_pkey(pkey.get(), false);
        const std::vector<uint8_t> private_der = der_from_pkey(pkey.get(), true);

        const std::string public_path = write_temp_file(
            dir, std::string("pub-") + curve + "-", public_pem);
        const std::string private_path = write_temp_file(
            dir, std::string("priv-") + curve + "-", private_pem);
        const std::string encrypted_path = write_temp_file(
            dir, std::string("enc-") + curve + "-", encrypted_pem);

        // Public-key loaders: string, stream, file.
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::P384KeyPair::load_public_key_pem(public_pem), curve);
        {
            std::istringstream in(public_pem);
            ASSERT_INVALID_ARGUMENT(
                dqvn::crypto::P384KeyPair::load_public_key_pem(in), curve);
        }
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::P384KeyPair::load_public_key_pem_file(public_path),
            curve);

        // Private-key loaders without a passphrase: string, stream, file.
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::P384KeyPair::load_private_key_pem(private_pem), curve);
        {
            std::istringstream in(private_pem);
            ASSERT_INVALID_ARGUMENT(
                dqvn::crypto::P384KeyPair::load_private_key_pem(in), curve);
        }
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::P384KeyPair::load_private_key_pem_file(private_path),
            curve);

        // Passphrase-aware loaders: string argument and callback, for string,
        // stream, and file input.
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::P384KeyPair::load_private_key_pem(encrypted_pem,
                                                            passphrase),
            curve);
        {
            std::istringstream in(encrypted_pem);
            ASSERT_INVALID_ARGUMENT(
                dqvn::crypto::P384KeyPair::load_private_key_pem(in, passphrase),
                curve);
        }
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::P384KeyPair::load_private_key_pem_file(encrypted_path,
                                                                 passphrase),
            curve);
        {
            int calls = 0;
            const dqvn::crypto::KeyPair::PassphraseCallback callback =
                CountingPassphrase{&passphrase, &calls};
            ASSERT_INVALID_ARGUMENT(
                dqvn::crypto::P384KeyPair::load_private_key_pem(encrypted_pem,
                                                                callback),
                curve);
            CPPUNIT_ASSERT_EQUAL(1, calls);
        }
        {
            int calls = 0;
            const dqvn::crypto::KeyPair::PassphraseCallback callback =
                CountingPassphrase{&passphrase, &calls};
            std::istringstream in(encrypted_pem);
            ASSERT_INVALID_ARGUMENT(
                dqvn::crypto::P384KeyPair::load_private_key_pem(in, callback),
                curve);
            CPPUNIT_ASSERT_EQUAL(1, calls);
        }
        {
            int calls = 0;
            const dqvn::crypto::KeyPair::PassphraseCallback callback =
                CountingPassphrase{&passphrase, &calls};
            ASSERT_INVALID_ARGUMENT(
                dqvn::crypto::P384KeyPair::load_private_key_pem_file(
                    encrypted_path, callback),
                curve);
            CPPUNIT_ASSERT_EQUAL(1, calls);
        }

        // DER constructors: public SPKI and private (traditional and PKCS#8).
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::P384KeyPair::from_public_key(public_der), curve);
        ASSERT_INVALID_ARGUMENT(
            (dqvn::crypto::P384KeyPair(private_der)), curve);
        ASSERT_INVALID_ARGUMENT(
            (dqvn::crypto::P384KeyPair(pkcs8_der_from_pkey(pkey.get()))), curve);

        // The algorithm-agnostic dispatchers pin the curve as well.
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::KeyPair::load_public_key_pem(public_pem), curve);
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::KeyPair::load_private_key_pem(private_pem), curve);
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::KeyPair::load_private_key_pem(private_pem,
                                                        passphrase),
            curve);
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::KeyPair::load_private_key_pem(encrypted_pem,
                                                        passphrase),
            curve);
        ASSERT_INVALID_ARGUMENT(
            dqvn::crypto::KeyPair::from_public_key_spki(public_der), curve);
    }
}

void
P384KeyPairCurvePinningSuite::testRejectsOffCurvePoints()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::vector<uint8_t> uncompressed = uncompressed_point(key);
    const std::vector<uint8_t> compressed = compressed_point(uncompressed);

    // Flipping the low byte of Y leaves an encoding that is not a point on
    // secp384r1.  A compressed point with an altered X is only off-curve for
    // about half of all X values (the other half have a square right-hand
    // side and are valid points of another key), so search for one that is
    // not on the curve rather than assuming the first flip is off-curve.
    std::vector<uint8_t> bad_uncompressed = uncompressed;
    bad_uncompressed.back() ^= 0x01;
    CPPUNIT_ASSERT(!point_is_on_p384(bad_uncompressed));

    std::vector<uint8_t> bad_compressed;
    bool found_off_curve = false;
    for (std::size_t index = 1;
         index < compressed.size() && !found_off_curve;
         ++index) {
        for (unsigned int delta = 1; delta < 256; ++delta) {
            std::vector<uint8_t> candidate = compressed;
            candidate[index] ^= static_cast<uint8_t>(delta);
            if (!point_is_on_p384(candidate)) {
                bad_compressed = candidate;
                found_off_curve = true;
                break;
            }
        }
    }
    CPPUNIT_ASSERT_MESSAGE("no off-curve compressed point found",
                           found_off_curve);
    CPPUNIT_ASSERT(bad_uncompressed != uncompressed);
    CPPUNIT_ASSERT(bad_compressed != compressed);

    const std::vector<uint8_t> bad_uncompressed_der =
        spki_der_from_point(bad_uncompressed);
    const std::vector<uint8_t> bad_compressed_der =
        spki_der_from_point(bad_compressed);
    const std::string bad_uncompressed_pem =
        pem_from_spki_der(bad_uncompressed_der);
    const std::string bad_compressed_pem =
        pem_from_spki_der(bad_compressed_der);

    const dqvn_test::TempDir dir("dqvn-p384-offcurve-");
    const std::string bad_uncompressed_path = write_temp_file(
        dir, "bad-uncompressed-", bad_uncompressed_pem);
    const std::string bad_compressed_path = write_temp_file(
        dir, "bad-compressed-", bad_compressed_pem);

    // DER constructors.
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::P384KeyPair::from_public_key(bad_uncompressed_der));
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::P384KeyPair::from_public_key(bad_compressed_der));

    // PEM loaders: string, stream, file.
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::P384KeyPair::load_public_key_pem(bad_uncompressed_pem));
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::P384KeyPair::load_public_key_pem(bad_compressed_pem));
    {
        std::istringstream in(bad_uncompressed_pem);
        ASSERT_REJECTS_OFF_CURVE(
            dqvn::crypto::P384KeyPair::load_public_key_pem(in));
    }
    {
        std::istringstream in(bad_compressed_pem);
        ASSERT_REJECTS_OFF_CURVE(
            dqvn::crypto::P384KeyPair::load_public_key_pem(in));
    }
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::P384KeyPair::load_public_key_pem_file(
            bad_uncompressed_path));
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::P384KeyPair::load_public_key_pem_file(
            bad_compressed_path));

    // The algorithm-agnostic dispatchers.
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::KeyPair::load_public_key_pem(bad_uncompressed_pem));
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::KeyPair::load_public_key_pem(bad_compressed_pem));
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::KeyPair::from_public_key_spki(bad_uncompressed_der));
    ASSERT_REJECTS_OFF_CURVE(
        dqvn::crypto::KeyPair::from_public_key_spki(bad_compressed_der));

    // A certificate carrying the same off-curve SPKI must not yield a key.
    dqvn_test::TestCertOptions options;
    options.common_name = "Off-curve Test";
    options.ec_curve = "secp384r1";
    const dqvn_test::TestCert good_cert =
        dqvn_test::make_test_certificate(options);
    const dqvn::crypto::X509Certificate parsed =
        dqvn::crypto::X509Certificate::load_pem(good_cert.cert_pem);
    const std::vector<uint8_t>& good_spki = parsed.public_key_der();
    CPPUNIT_ASSERT_EQUAL(good_spki.size(), bad_uncompressed_der.size());
    std::vector<uint8_t> mutated = good_cert.cert_der;
    const auto found = std::search(mutated.begin(),
                                   mutated.end(),
                                   good_spki.begin(),
                                   good_spki.end());
    CPPUNIT_ASSERT_MESSAGE("public key DER not found in certificate",
                           found != mutated.end());
    std::copy(bad_uncompressed_der.begin(),
              bad_uncompressed_der.end(),
              found);
    bool rejected = false;
    try {
        const dqvn::crypto::X509Certificate bad_cert =
            dqvn::crypto::X509Certificate::from_der(mutated);
        try {
            (void) dqvn::crypto::P384KeyPair::from_certificate(bad_cert);
        } catch (const std::exception& e) {
            rejected = true;
            const std::string what = e.what();
            CPPUNIT_ASSERT_MESSAGE(
                "error detail is not descriptive: " + what,
                mentions_p384_key_or_point(what)
                    || what.find("X509Certificate") != std::string::npos);
        }
    } catch (const std::exception& e) {
        // A libcrypto release that refuses to parse the certificate at all
        // still rejects the off-curve key; that is a refusal, not an accept.
        rejected = true;
        CPPUNIT_ASSERT(!std::string(e.what()).empty());
    }
    CPPUNIT_ASSERT_MESSAGE("an off-curve certificate was accepted", rejected);
}