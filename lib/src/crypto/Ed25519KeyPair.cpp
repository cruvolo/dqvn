// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "crypto/Ed25519KeyPair.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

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
        constexpr size_t kRawKeyBytes = 32;

        std::string
        openssl_error(const char* what)
        {
            return std::string(what) + ": " + ERR_error_string(ERR_get_error(), nullptr);
        }

        // Read a whole file into a string.  The POC writes raw key files; the
        // loaders here read PEM text.
        std::string
        read_file(const std::string& path)
        {
            std::ifstream in(path, std::ios::binary);
            if (!in)
                throw std::runtime_error("crypto::Ed25519KeyPair: cannot open key file: " + path);
            return std::string((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
        }

        // Extract the raw (32-byte) private or public key from an Ed25519
        // EVP_PKEY, as the POC's generate_keypair() does.
        std::vector<uint8_t>
        raw_key(EVP_PKEY* pkey, bool is_private)
        {
            size_t len = 0;
            int r = is_private ? EVP_PKEY_get_raw_private_key(pkey, nullptr, &len)
                               : EVP_PKEY_get_raw_public_key(pkey, nullptr, &len);
            if (r <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::Ed25519KeyPair: query raw key length failed"));

            std::vector<uint8_t> key(len);
            r = is_private ? EVP_PKEY_get_raw_private_key(pkey, key.data(), &len)
                           : EVP_PKEY_get_raw_public_key(pkey, key.data(), &len);
            if (r <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::Ed25519KeyPair: extract raw key failed"));
            key.resize(len);
            return key;
        }
    }

    Ed25519KeyPair::Ed25519KeyPair(bool has_private,
                                   std::vector<uint8_t> private_bytes,
                                   std::vector<uint8_t> public_bytes)
        : private_present_(has_private),
          private_bytes_(std::move(private_bytes)),
          public_bytes_(std::move(public_bytes))
    {
    }

    Ed25519KeyPair::Ed25519KeyPair(const std::vector<uint8_t>& private_key)
    {
        if (private_key.size() != kRawKeyBytes)
            throw std::invalid_argument(
                "crypto::Ed25519KeyPair: raw private key must be 32 bytes");

        // Port of the POC's get_public_key(): rebuild the key and derive the
        // public half.
        EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                      private_key.data(), private_key.size());
        if (pkey == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair: EVP_PKEY_new_raw_private_key failed"));

        try {
            private_bytes_ = private_key;
            public_bytes_ = raw_key(pkey, false);
            private_present_ = true;
            EVP_PKEY_free(pkey);
            pkey = nullptr;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    Ed25519KeyPair
    Ed25519KeyPair::from_public_key(const std::vector<uint8_t>& public_key)
    {
        if (public_key.size() != kRawKeyBytes)
            throw std::invalid_argument(
                "crypto::Ed25519KeyPair: raw public key must be 32 bytes");
        // libcrypto cannot validate the point here: EVP_PKEY_new_raw_public_key
        // accepts any 32 bytes and Ed25519's public checks are no-ops.  An
        // off-curve key is accepted and fails verification instead.
        return Ed25519KeyPair(false, std::vector<uint8_t>(), public_key);
    }

    Ed25519KeyPair
    Ed25519KeyPair::generate()
    {
        // Port of POC generate_keypair().
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
        if (ctx == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair: EVP_PKEY_CTX_new_id failed"));

        EVP_PKEY* pkey = nullptr;
        try {
            if (EVP_PKEY_keygen_init(ctx) <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::Ed25519KeyPair: EVP_PKEY_keygen_init failed"));
            if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
                throw std::runtime_error(openssl_error(
                    "crypto::Ed25519KeyPair: EVP_PKEY_keygen failed"));

            std::vector<uint8_t> priv = raw_key(pkey, true);
            std::vector<uint8_t> pub = raw_key(pkey, false);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            EVP_PKEY_CTX_free(ctx);
            ctx = nullptr;
            return Ed25519KeyPair(true, std::move(priv), std::move(pub));
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            if (ctx)
                EVP_PKEY_CTX_free(ctx);
            throw;
        }
    }

    std::string
    Ed25519KeyPair::algorithm() const
    {
        return "ed25519";
    }

    bool
    Ed25519KeyPair::has_private() const
    {
        return private_present_;
    }

    unsigned int
    Ed25519KeyPair::bits() const
    {
        // Ed25519 keys are fixed at 32 bytes / 256 bits; this matches
        // libcrypto's EVP_PKEY_bits() for Ed25519.
        return 256;
    }

    std::vector<uint8_t>
    Ed25519KeyPair::public_key() const
    {
        return public_bytes_;
    }

    std::vector<uint8_t>
    Ed25519KeyPair::private_key() const
    {
        if (!private_present_)
            throw std::runtime_error("crypto::Ed25519KeyPair::private_key: no private key");
        return private_bytes_;
    }

    std::string
    Ed25519KeyPair::public_key_pem() const
    {
        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                                     public_bytes_.data(), public_bytes_.size());
        if (pkey == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair::public_key_pem: EVP_PKEY_new_raw_public_key failed"));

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
    Ed25519KeyPair::private_key_pem() const
    {
        if (!private_present_)
            throw std::runtime_error(
                "crypto::Ed25519KeyPair::private_key_pem: no private key");

        EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                       private_bytes_.data(), private_bytes_.size());
        if (pkey == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair::private_key_pem: EVP_PKEY_new_raw_private_key failed"));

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
    Ed25519KeyPair::sign(const std::vector<uint8_t>& data) const
    {
        if (!private_present_)
            throw std::runtime_error("crypto::Ed25519KeyPair::sign: no private key");

        // Port of POC sign_data(): rebuild the raw Ed25519 key and sign.
        EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                      private_bytes_.data(), private_bytes_.size());
        if (pkey == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair::sign: EVP_PKEY_new_raw_private_key failed"));

        try {
            std::vector<uint8_t> signature = KeyPair::evp_sign(pkey, data, nullptr);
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
    Ed25519KeyPair::verify(const std::vector<uint8_t>& signature,
                           const std::vector<uint8_t>& data) const
    {
        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                                     public_bytes_.data(), public_bytes_.size());
        if (pkey == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair::verify: EVP_PKEY_new_raw_public_key failed"));

        try {
            bool ok = KeyPair::evp_verify(pkey, signature, data, nullptr);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return ok;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    Ed25519KeyPair
    Ed25519KeyPair::load_private_key_pem(const std::string& pem)
    {
        // BIO_new_mem_buf() takes an int length: a PEM larger than INT_MAX
        // would truncate, or (once the cast goes negative) be treated as a
        // NUL-terminated string and read past the end.  PEM keys are a few
        // hundred bytes, so reject anything that large outright.
        if (pem.size() > static_cast<size_t>(INT_MAX))
            throw std::invalid_argument("crypto::Ed25519KeyPair: PEM is too large");
        BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        if (bio == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair: BIO_new_mem_buf failed"));

        EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        if (pkey == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair: PEM_read_bio_PrivateKey failed"));

        try {
            if (EVP_PKEY_id(pkey) != EVP_PKEY_ED25519)
                throw std::invalid_argument(
                    "crypto::Ed25519KeyPair: PEM is not an Ed25519 private key");

            std::vector<uint8_t> priv = raw_key(pkey, true);
            std::vector<uint8_t> pub = raw_key(pkey, false);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return Ed25519KeyPair(true, std::move(priv), std::move(pub));
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    Ed25519KeyPair
    Ed25519KeyPair::load_private_key_pem(std::istream& in)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_private_key_pem(pem);
    }

    Ed25519KeyPair
    Ed25519KeyPair::load_private_key_pem_file(const std::string& path)
    {
        return load_private_key_pem(read_file(path));
    }

    Ed25519KeyPair
    Ed25519KeyPair::load_public_key_pem(const std::string& pem)
    {
        // See load_private_key_pem(): BIO_new_mem_buf() takes an int length.
        if (pem.size() > static_cast<size_t>(INT_MAX))
            throw std::invalid_argument("crypto::Ed25519KeyPair: PEM is too large");
        BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
        if (bio == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair: BIO_new_mem_buf failed"));

        EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        if (pkey == nullptr)
            throw std::runtime_error(openssl_error(
                "crypto::Ed25519KeyPair: PEM_read_bio_PUBKEY failed"));

        try {
            if (EVP_PKEY_id(pkey) != EVP_PKEY_ED25519)
                throw std::invalid_argument(
                    "crypto::Ed25519KeyPair: PEM is not an Ed25519 public key");

            std::vector<uint8_t> pub = raw_key(pkey, false);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return Ed25519KeyPair(false, std::vector<uint8_t>(), std::move(pub));
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    Ed25519KeyPair
    Ed25519KeyPair::load_public_key_pem(std::istream& in)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_public_key_pem(pem);
    }

    Ed25519KeyPair
    Ed25519KeyPair::load_public_key_pem_file(const std::string& path)
    {
        return load_public_key_pem(read_file(path));
    }
}
