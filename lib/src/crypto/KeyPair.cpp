// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/KeyPair.h"

#include "crypto/Ed25519KeyPair.h"
#include "crypto/RsaKeyPair.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>

#include <climits>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn::crypto
{
    namespace
    {
        // Parse a public- or private-key PEM into an EVP_PKEY without
        // constraining its algorithm.  The caller takes ownership and must
        // free the result with EVP_PKEY_free().  Shared by the
        // algorithm-checked pem_read_*() helpers and the algorithm-agnostic
        // load_*_key_pem() dispatchers.  Throws std::invalid_argument if the
        // PEM is too large for BIO_new_mem_buf() and std::runtime_error if
        // libcrypto cannot parse it.
        EVP_PKEY*
        parse_pem_key(const std::string& pem, bool is_private)
        {
            // BIO_new_mem_buf() takes an int length: a PEM larger than INT_MAX
            // would truncate, or (once the cast goes negative) be treated as a
            // NUL-terminated string and read past the end.  PEM keys are a few
            // hundred bytes, so reject anything that large outright.
            if (pem.size() > static_cast<size_t>(INT_MAX))
                throw std::invalid_argument(
                    "crypto::KeyPair: PEM is too large");
            BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
            if (bio == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::KeyPair: BIO_new_mem_buf failed"));

            EVP_PKEY* pkey = is_private
                ? PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr)
                : PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
            BIO_free(bio);
            if (pkey == nullptr) {
                throw std::runtime_error(KeyPair::openssl_error(
                    is_private
                        ? "crypto::KeyPair: PEM_read_bio_PrivateKey failed"
                        : "crypto::KeyPair: PEM_read_bio_PUBKEY failed"));
            }
            return pkey;
        }

        // The algorithm libcrypto reports for a parsed key, for error
        // messages: the short name ("ED25519", "RSA", "X25519"), or the
        // numeric type id when there is none (EVP_PKEY_id() returns -1 for a
        // type it does not know).
        std::string
        key_algorithm_name(int id)
        {
            const char* const sn = OBJ_nid2sn(id);
            return sn != nullptr ? std::string(sn) : "type id " + std::to_string(id);
        }
    }

    // -- shared helpers -------------------------------------------------------

    std::string
    KeyPair::openssl_error(const char* what)
    {
        return std::string(what) + ": " + ERR_error_string(ERR_get_error(), nullptr);
    }

    // -- PEM reading ----------------------------------------------------------

    EVP_PKEY*
    KeyPair::pem_read_private_key(const std::string& pem, int expected_pkey_id)
    {
        EVP_PKEY* pkey = parse_pem_key(pem, true);
        if (EVP_PKEY_id(pkey) != expected_pkey_id) {
            EVP_PKEY_free(pkey);
            throw std::invalid_argument(
                "crypto::KeyPair: PEM is not a private key of the expected type");
        }
        return pkey;
    }

    EVP_PKEY*
    KeyPair::pem_read_public_key(const std::string& pem, int expected_pkey_id)
    {
        EVP_PKEY* pkey = parse_pem_key(pem, false);
        if (EVP_PKEY_id(pkey) != expected_pkey_id) {
            EVP_PKEY_free(pkey);
            throw std::invalid_argument(
                "crypto::KeyPair: PEM is not a public key of the expected type");
        }
        return pkey;
    }

    // -- algorithm-agnostic PEM loading ---------------------------------------

    std::unique_ptr<KeyPair>
    KeyPair::load_public_key_pem(const std::string& pem)
    {
        // Read the type from the PEM, then delegate to the subclass loader
        // that owns that algorithm.  The intermediate EVP_PKEY is freed before
        // the dispatch, so a failure in either branch cannot leak it.
        EVP_PKEY* pkey = parse_pem_key(pem, false);
        const int id = EVP_PKEY_id(pkey);
        EVP_PKEY_free(pkey);

        switch (id) {
        case EVP_PKEY_ED25519:
            return std::make_unique<Ed25519KeyPair>(
                Ed25519KeyPair::load_public_key_pem(pem));
        case EVP_PKEY_RSA:
            return std::make_unique<RsaKeyPair>(
                RsaKeyPair::load_public_key_pem(pem));
        default:
            throw std::invalid_argument(
                "crypto::KeyPair::load_public_key_pem: unsupported key algorithm "
                + key_algorithm_name(id) + " (supported: ed25519, rsa)");
        }
    }

    std::unique_ptr<KeyPair>
    KeyPair::load_private_key_pem(const std::string& pem)
    {
        EVP_PKEY* pkey = parse_pem_key(pem, true);
        const int id = EVP_PKEY_id(pkey);
        EVP_PKEY_free(pkey);

        switch (id) {
        case EVP_PKEY_ED25519:
            return std::make_unique<Ed25519KeyPair>(
                Ed25519KeyPair::load_private_key_pem(pem));
        case EVP_PKEY_RSA:
            return std::make_unique<RsaKeyPair>(
                RsaKeyPair::load_private_key_pem(pem));
        default:
            throw std::invalid_argument(
                "crypto::KeyPair::load_private_key_pem: unsupported key algorithm "
                + key_algorithm_name(id) + " (supported: ed25519, rsa)");
        }
    }

    // -- EVP sign / verify ----------------------------------------------------

    std::vector<uint8_t>
    KeyPair::evp_sign(EVP_PKEY* pkey, const std::vector<uint8_t>& data, const EVP_MD* md)
    {
        if (data.empty())
            throw std::invalid_argument("crypto::KeyPair::evp_sign: data to sign is empty");

        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (ctx == nullptr)
            throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_MD_CTX_new failed"));

        try {
            // A null md selects a digest-free scheme (Ed25519); RSA passes
            // EVP_sha256().
            if (EVP_DigestSignInit(ctx, nullptr, md, nullptr, pkey) <= 0)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestSignInit failed"));

            // Two-pass call, as in the POC: query the signature length, then
            // produce the signature.
            size_t sig_len = 0;
            if (EVP_DigestSign(ctx, nullptr, &sig_len, data.data(), data.size()) <= 0)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestSign #1 failed"));

            std::vector<uint8_t> signature(sig_len);
            if (EVP_DigestSign(ctx, signature.data(), &sig_len, data.data(), data.size()) <= 0)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestSign #2 failed"));

            signature.resize(sig_len);
            EVP_MD_CTX_free(ctx);
            return signature;
        } catch (...) {
            EVP_MD_CTX_free(ctx);
            throw;
        }
    }

    bool
    KeyPair::evp_verify(EVP_PKEY* pkey, const std::vector<uint8_t>& signature,
                        const std::vector<uint8_t>& data, const EVP_MD* md)
    {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (ctx == nullptr)
            throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_MD_CTX_new failed"));

        try {
            if (EVP_DigestVerifyInit(ctx, nullptr, md, nullptr, pkey) != 1)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestVerifyInit failed"));

            // 1 = valid signature, 0 = does not match, -1 = error.  As in the
            // POC, a genuine failure throws; a non-matching signature is
            // simply a false result.
            int ret = EVP_DigestVerify(ctx, signature.data(), signature.size(),
                                       data.data(), data.size());
            if (ret < 0)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestVerify failed"));

            EVP_MD_CTX_free(ctx);
            return ret == 1;
        } catch (...) {
            EVP_MD_CTX_free(ctx);
            throw;
        }
    }

    std::string
    KeyPair::pem_public_key(EVP_PKEY* pkey)
    {
        // Render the public key as a PEM SubjectPublicKeyInfo block, the
        // inverse of the load_public_key_pem() loaders.  The PEM body is
        // captured from the memory BIO before it is freed.
        BIO* bio = BIO_new(BIO_s_mem());
        if (bio == nullptr)
            throw std::runtime_error(openssl_error("crypto::KeyPair: BIO_new failed"));

        if (PEM_write_bio_PUBKEY(bio, pkey) != 1) {
            BIO_free(bio);
            throw std::runtime_error(openssl_error("crypto::KeyPair: PEM_write_bio_PUBKEY failed"));
        }

        char* data = nullptr;
        const long len = BIO_get_mem_data(bio, &data);
        if (len < 0) {
            BIO_free(bio);
            throw std::runtime_error(openssl_error("crypto::KeyPair: BIO_get_mem_data failed"));
        }
        std::string pem(data, static_cast<size_t>(len));
        BIO_free(bio);
        return pem;
    }

    std::string
    KeyPair::pem_private_key(EVP_PKEY* pkey)
    {
        // Render the private key as a PKCS#8 PEM block, the inverse of the
        // load_private_key_pem() loaders.  The PEM body is captured from the
        // memory BIO before it is freed.
        BIO* bio = BIO_new(BIO_s_mem());
        if (bio == nullptr)
            throw std::runtime_error(openssl_error("crypto::KeyPair: BIO_new failed"));

        if (PEM_write_bio_PKCS8PrivateKey(bio, pkey, nullptr, nullptr, 0,
                                          nullptr, nullptr) != 1) {
            BIO_free(bio);
            throw std::runtime_error(openssl_error(
                "crypto::KeyPair: PEM_write_bio_PKCS8PrivateKey failed"));
        }

        char* data = nullptr;
        const long len = BIO_get_mem_data(bio, &data);
        if (len < 0) {
            BIO_free(bio);
            throw std::runtime_error(openssl_error("crypto::KeyPair: BIO_get_mem_data failed"));
        }
        std::string pem(data, static_cast<size_t>(len));
        BIO_free(bio);
        return pem;
    }
}
