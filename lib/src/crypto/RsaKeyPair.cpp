// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "crypto/RsaKeyPair.h"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <climits>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn::crypto
{
    namespace
    {
        constexpr int kMinRsaBits = 1024;
        constexpr int kMaxRsaBits = 4096;

        std::string
        openssl_error(const char* what)
        {
            return std::string(what) + ": " + ERR_error_string(ERR_get_error(), nullptr);
        }

        std::string
        read_file(const std::string& path)
        {
            std::ifstream in(path, std::ios::binary);
            if (!in)
                throw std::runtime_error("crypto::RsaKeyPair: cannot open key file: " + path);
            return std::string((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
        }

        // DER-encode an EVP_PKEY: the traditional (PKCS#1) RSAPrivateKey form
        // for a private key, as i2d_PrivateKey() emits, and a
        // SubjectPublicKeyInfo for a public key.
        std::vector<uint8_t>
        der_encode(EVP_PKEY* pkey, bool is_private)
        {
            unsigned char* der = nullptr;
            const int len = is_private ? i2d_PrivateKey(pkey, &der) : i2d_PUBKEY(pkey, &der);
            if (len <= 0) {
                if (der != nullptr)
                    OPENSSL_free(der);
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: DER encode failed"));
            }
            std::vector<uint8_t> out(der, der + len);
            OPENSSL_free(der);
            return out;
        }

        // Decode a PKCS#8 (or traditional) DER private key into an EVP_PKEY.
        EVP_PKEY*
        decode_private_der(const std::vector<uint8_t>& der)
        {
            const unsigned char* p = der.data();
            EVP_PKEY* pkey = d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der.size()));
            if (pkey == nullptr)
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: d2i_AutoPrivateKey failed"));
            return pkey;
        }

        // Decode an SPKI DER public key into an EVP_PKEY.
        EVP_PKEY*
        decode_public_der(const std::vector<uint8_t>& der)
        {
            const unsigned char* p = der.data();
            EVP_PKEY* pkey = d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
            if (pkey == nullptr)
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: d2i_PUBKEY failed"));
            return pkey;
        }
    }

    RsaKeyPair::RsaKeyPair(bool has_private,
                           std::vector<uint8_t> private_der,
                           std::vector<uint8_t> public_der,
                           unsigned int bits)
        : private_present_(has_private),
          private_der_(std::move(private_der)),
          public_der_(std::move(public_der)),
          bits_(bits)
    {
    }

    RsaKeyPair::RsaKeyPair(const std::vector<uint8_t>& private_key_der)
    {
        if (private_key_der.empty())
            throw std::invalid_argument("crypto::RsaKeyPair: private key DER is empty");

        EVP_PKEY* pkey = decode_private_der(private_key_der);
        try {
            if (EVP_PKEY_id(pkey) != EVP_PKEY_RSA)
                throw std::invalid_argument(
                    "crypto::RsaKeyPair: DER is not an RSA private key");

            private_der_ = private_key_der;
            public_der_ = der_encode(pkey, false);
            private_present_ = true;
            const int nbits = EVP_PKEY_bits(pkey);
            if (nbits <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_bits failed"));
            bits_ = static_cast<unsigned int>(nbits);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    RsaKeyPair
    RsaKeyPair::from_public_key(const std::vector<uint8_t>& public_key_der)
    {
        if (public_key_der.empty())
            throw std::invalid_argument("crypto::RsaKeyPair: public key DER is empty");

        EVP_PKEY* pkey = decode_public_der(public_key_der);
        unsigned int bits = 0;
        try {
            if (EVP_PKEY_id(pkey) != EVP_PKEY_RSA)
                throw std::invalid_argument(
                    "crypto::RsaKeyPair: DER is not an RSA public key");
            const int nbits = EVP_PKEY_bits(pkey);
            if (nbits <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_bits failed"));
            bits = static_cast<unsigned int>(nbits);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }

        return RsaKeyPair(false, std::vector<uint8_t>(), public_key_der, bits);
    }

    RsaKeyPair
    RsaKeyPair::generate(int bits)
    {
        if (bits < kMinRsaBits || bits > kMaxRsaBits)
            throw std::invalid_argument(
                "crypto::RsaKeyPair::generate: bits must be in the range 1024..4096");

        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        if (ctx == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::RsaKeyPair: EVP_PKEY_CTX_new_id failed"));

        EVP_PKEY* pkey = nullptr;
        try {
            if (EVP_PKEY_keygen_init(ctx) <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_keygen_init failed"));
            if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_CTX_set_rsa_keygen_bits failed"));
            if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_keygen failed"));

            std::vector<uint8_t> priv = der_encode(pkey, true);
            std::vector<uint8_t> pub = der_encode(pkey, false);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            EVP_PKEY_CTX_free(ctx);
            ctx = nullptr;
            return RsaKeyPair(true, std::move(priv), std::move(pub), bits);
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            if (ctx)
                EVP_PKEY_CTX_free(ctx);
            throw;
        }
    }

    std::string
    RsaKeyPair::algorithm() const
    {
        return "rsa";
    }

    bool
    RsaKeyPair::has_private() const
    {
        return private_present_;
    }

    unsigned int
    RsaKeyPair::bits() const
    {
        return bits_;
    }

    std::vector<uint8_t>
    RsaKeyPair::public_key() const
    {
        return public_der_;
    }

    std::vector<uint8_t>
    RsaKeyPair::private_key() const
    {
        if (!private_present_)
            throw std::runtime_error("crypto::RsaKeyPair::private_key: no private key");
        return private_der_;
    }

    std::string
    RsaKeyPair::public_key_pem() const
    {
        EVP_PKEY* pkey = decode_public_der(public_der_);
        try {
            std::string pem = KeyPair::pem_public_key(pkey);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return pem;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    std::string
    RsaKeyPair::private_key_pem() const
    {
        if (!private_present_)
            throw std::runtime_error(
                "crypto::RsaKeyPair::private_key_pem: no private key");

        EVP_PKEY* pkey = decode_private_der(private_der_);
        try {
            std::string pem = KeyPair::pem_private_key(pkey);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return pem;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    std::vector<uint8_t>
    RsaKeyPair::sign(const std::vector<uint8_t>& data) const
    {
        if (!private_present_)
            throw std::runtime_error("crypto::RsaKeyPair::sign: no private key");

        EVP_PKEY* pkey = decode_private_der(private_der_);
        try {
            // RSASSA-PKCS1-v1_5 with SHA-256 (OpenSSL's default padding for
            // EVP RSA signing when a digest is supplied).
            std::vector<uint8_t> signature = KeyPair::evp_sign(pkey, data, EVP_sha256());
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return signature;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    bool
    RsaKeyPair::verify(const std::vector<uint8_t>& signature,
                       const std::vector<uint8_t>& data) const
    {
        EVP_PKEY* pkey = decode_public_der(public_der_);
        try {
            bool ok = KeyPair::evp_verify(pkey, signature, data, EVP_sha256());
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return ok;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem(const std::string& pem)
    {
        // BIO_new_mem_buf() takes an int length: a PEM larger than INT_MAX
        // would truncate, or (once the cast goes negative) be treated as a
        // NUL-terminated string and read past the end.  PEM keys are a few
        // hundred bytes, so reject anything that large outright.
        if (pem.size() > static_cast<size_t>(INT_MAX))
            throw std::invalid_argument("crypto::RsaKeyPair: PEM is too large");
        BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        if (bio == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::RsaKeyPair: BIO_new_mem_buf failed"));

        EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        if (pkey == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::RsaKeyPair: PEM_read_bio_PrivateKey failed"));

        try {
            if (EVP_PKEY_id(pkey) != EVP_PKEY_RSA)
                throw std::invalid_argument(
                    "crypto::RsaKeyPair: PEM is not an RSA private key");

            std::vector<uint8_t> priv = der_encode(pkey, true);
            std::vector<uint8_t> pub = der_encode(pkey, false);
            const int nbits = EVP_PKEY_bits(pkey);
            if (nbits <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_bits failed"));
            const unsigned int bits = static_cast<unsigned int>(nbits);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return RsaKeyPair(true, std::move(priv), std::move(pub), bits);
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem(std::istream& in)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_private_key_pem(pem);
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem_file(const std::string& path)
    {
        return load_private_key_pem(read_file(path));
    }

    RsaKeyPair
    RsaKeyPair::load_public_key_pem(const std::string& pem)
    {
        // See load_private_key_pem(): BIO_new_mem_buf() takes an int length.
        if (pem.size() > static_cast<size_t>(INT_MAX))
            throw std::invalid_argument("crypto::RsaKeyPair: PEM is too large");
        BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        if (bio == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::RsaKeyPair: BIO_new_mem_buf failed"));

        EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        if (pkey == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::RsaKeyPair: PEM_read_bio_PUBKEY failed"));

        try {
            if (EVP_PKEY_id(pkey) != EVP_PKEY_RSA)
                throw std::invalid_argument(
                    "crypto::RsaKeyPair: PEM is not an RSA public key");

            std::vector<uint8_t> pub = der_encode(pkey, false);
            const int nbits = EVP_PKEY_bits(pkey);
            if (nbits <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_bits failed"));
            const unsigned int bits = static_cast<unsigned int>(nbits);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return RsaKeyPair(false, std::vector<uint8_t>(), std::move(pub), bits);
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    RsaKeyPair
    RsaKeyPair::load_public_key_pem(std::istream& in)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_public_key_pem(pem);
    }

    RsaKeyPair
    RsaKeyPair::load_public_key_pem_file(const std::string& path)
    {
        return load_public_key_pem(read_file(path));
    }
}
