// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/AesGcm.h"

#include "Base64.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <climits>
#include <cstddef>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn::crypto
{
    // Fixed sizes for the AES-256-GCM scheme, as in the POC.
    namespace
    {
        constexpr size_t kKeySize = 32;    // AES-256
        constexpr size_t kIvSize = 12;     // 96-bit GCM IV, the recommended length
        constexpr size_t kTagSize = 16;    // 128-bit GCM authentication tag

        // The POC's wire format joins the URL-safe base64 of the IV,
        // ciphertext, and tag with ':' (dqvn-poc/dqvn_generator.cpp,
        // "encrypted_payload").
        constexpr char kFieldSeparator = ':';

        // Split a payload string into its three ':'-separated base64 fields.
        // Returns false (and leaves the fields untouched) if the string does
        // not contain exactly two separators.
        bool
        split_payload(const std::string& payload,
                      std::string& iv_b64,
                      std::string& ct_b64,
                      std::string& tag_b64)
        {
            const size_t first = payload.find(kFieldSeparator);
            if (first == std::string::npos)
                return false;
            const size_t second = payload.find(kFieldSeparator, first + 1);
            if (second == std::string::npos)
                return false;
            if (payload.find(kFieldSeparator, second + 1) != std::string::npos)
                return false;
            iv_b64 = payload.substr(0, first);
            ct_b64 = payload.substr(first + 1, second - first - 1);
            tag_b64 = payload.substr(second + 1);
            return true;
        }

        std::runtime_error
        evp_failure(const char* method, const char* call)
        {
            return std::runtime_error(std::string("crypto::AesGcm::") + method + ": " + call +
                                      " failed: " + ERR_error_string(ERR_get_error(), nullptr));
        }

        std::invalid_argument
        bad_size(const char* method, const char* what, size_t got, size_t want)
        {
            return std::invalid_argument(std::string("crypto::AesGcm::") + method + ": " + what +
                                         " must be " + std::to_string(want) + " bytes, got " +
                                         std::to_string(got));
        }
    }

    std::vector<uint8_t>
    AesGcm::generate_iv()
    {
        // Port of generate_iv() from dqvn-poc/dqvn_generator.cpp: a fresh
        // 96-bit IV from the libcrypto RNG.
        std::vector<uint8_t> iv(kIvSize);
        if (RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1)
            throw evp_failure("generate_iv", "RAND_bytes");
        return iv;
    }

    std::pair<std::vector<uint8_t>, std::vector<uint8_t>>
    AesGcm::encrypt(const std::vector<uint8_t>& key,
                    const std::vector<uint8_t>& iv,
                    const std::vector<uint8_t>& plaintext)
    {
        // Port of aes_gcm_encrypt() from dqvn-poc/dqvn_generator.cpp.  Where
        // the POC threw std::runtime_error for a bad key/iv size, this throws
        // std::invalid_argument, matching the rest of the crypto module.
        if (key.size() != kKeySize)
            throw bad_size("encrypt", "key", key.size(), kKeySize);
        if (iv.size() != kIvSize)
            throw bad_size("encrypt", "iv", iv.size(), kIvSize);
        if (plaintext.size() > static_cast<size_t>(INT_MAX))
            throw std::overflow_error("crypto::AesGcm::encrypt: plaintext is too large");

        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (ctx == nullptr)
            throw evp_failure("encrypt", "EVP_CIPHER_CTX_new");
        try {
            if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
                throw evp_failure("encrypt", "EVP_EncryptInit_ex (cipher)");
            // The default GCM IV length is 96 bits, so no EVP_CTRL_GCM_SET_IVLEN
            // is needed for the validated 12-byte IV.
            if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1)
                throw evp_failure("encrypt", "EVP_EncryptInit_ex (key/iv)");

            // GCM is a stream mode: the ciphertext is the same length as the
            // plaintext, with one spare block for the final call.
            std::vector<uint8_t> ciphertext(plaintext.size() + EVP_CIPHER_CTX_block_size(ctx));
            int len = 0;
            if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(),
                                  static_cast<int>(plaintext.size())) != 1)
                throw evp_failure("encrypt", "EVP_EncryptUpdate");
            int ciphertext_len = len;
            if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len) != 1)
                throw evp_failure("encrypt", "EVP_EncryptFinal_ex");
            ciphertext_len += len;
            ciphertext.resize(ciphertext_len);

            std::vector<uint8_t> tag(kTagSize);
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagSize),
                                    tag.data()) != 1)
                throw evp_failure("encrypt", "EVP_CTRL_GCM_GET_TAG");

            EVP_CIPHER_CTX_free(ctx);
            return {ciphertext, tag};
        } catch (...) {
            EVP_CIPHER_CTX_free(ctx);
            throw;
        }
    }

    std::vector<uint8_t>
    AesGcm::decrypt(const std::vector<uint8_t>& key,
                    const std::vector<uint8_t>& iv,
                    const std::vector<uint8_t>& ciphertext,
                    const std::vector<uint8_t>& tag)
    {
        // Port of the core of decrypt() from dqvn-poc/dqvn_validator.cpp, with
        // the base64/string parsing and key-fragment XOR stripped out and the
        // key/iv/tag sizes validated up front.
        if (key.size() != kKeySize)
            throw bad_size("decrypt", "key", key.size(), kKeySize);
        if (iv.size() != kIvSize)
            throw bad_size("decrypt", "iv", iv.size(), kIvSize);
        if (tag.size() != kTagSize)
            throw bad_size("decrypt", "tag", tag.size(), kTagSize);
        if (ciphertext.size() > static_cast<size_t>(INT_MAX))
            throw std::overflow_error("crypto::AesGcm::decrypt: ciphertext is too large");

        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (ctx == nullptr)
            throw evp_failure("decrypt", "EVP_CIPHER_CTX_new");
        try {
            // GCM is a stream mode so the plaintext is never longer than the
            // ciphertext, but keep at least one byte of backing storage: an
            // empty vector's data() may be nullptr, and the output pointer
            // arithmetic below (data() + len) would then be nullptr + 0.  The
            // resize() after EVP_DecryptFinal_ex trims it back to the real
            // length (0 for an empty ciphertext).
            std::vector<uint8_t> plaintext(ciphertext.empty() ? 1 : ciphertext.size());
            if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
                throw evp_failure("decrypt", "EVP_DecryptInit_ex (cipher)");
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()),
                                    nullptr) != 1)
                throw evp_failure("decrypt", "EVP_CTRL_GCM_SET_IVLEN");
            if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1)
                throw evp_failure("decrypt", "EVP_DecryptInit_ex (key/iv)");

            int len = 0;
            if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(),
                                  static_cast<int>(ciphertext.size())) != 1)
                throw evp_failure("decrypt", "EVP_DecryptUpdate");
            int plaintext_len = len;
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagSize),
                                    const_cast<uint8_t*>(tag.data())) != 1)
                throw evp_failure("decrypt", "EVP_CTRL_GCM_SET_TAG");

            // GCM authentication (tag verification) happens in
            // EVP_DecryptFinal_ex; it returns 0 on a tag mismatch, not -1.
            int final_len = 0;
            if (EVP_DecryptFinal_ex(ctx, plaintext.data() + plaintext_len, &final_len) != 1)
                throw std::runtime_error("crypto::AesGcm::decrypt: GCM authentication failed (tag mismatch)");
            plaintext.resize(plaintext_len + final_len);

            EVP_CIPHER_CTX_free(ctx);
            return plaintext;
        } catch (...) {
            EVP_CIPHER_CTX_free(ctx);
            throw;
        }
    }

    std::string
    AesGcm::encrypt_b64(const std::vector<uint8_t>& key, const std::vector<uint8_t>& plaintext)
    {
        // The POC's encrypt-and-publish flow: generate an IV, encrypt, then
        // join the URL-safe base64 of the three components with ':'.
        const std::vector<uint8_t> iv = generate_iv();
        const auto result = encrypt(key, iv, plaintext);

        std::string payload = Base64::encode_urlsafe(iv);
        payload.push_back(kFieldSeparator);
        payload += Base64::encode_urlsafe(result.first);
        payload.push_back(kFieldSeparator);
        payload += Base64::encode_urlsafe(result.second);
        return payload;
    }

    std::vector<uint8_t>
    AesGcm::decrypt_b64(const std::vector<uint8_t>& key, const std::string& payload)
    {
        // The inverse of encrypt_b64(): split the three fields, decode them,
        // and hand the bytes to decrypt(), which validates the IV/tag sizes
        // (an empty IV or tag field decodes to the wrong length and is
        // rejected there) and verifies the tag.
        std::string iv_b64;
        std::string ct_b64;
        std::string tag_b64;
        if (!split_payload(payload, iv_b64, ct_b64, tag_b64))
            throw std::invalid_argument(
                "crypto::AesGcm::decrypt_b64: payload must be 'iv:ciphertext:tag' in URL-safe base64");
        const std::vector<uint8_t> iv = Base64::decode(iv_b64);
        const std::vector<uint8_t> ciphertext = Base64::decode(ct_b64);
        const std::vector<uint8_t> tag = Base64::decode(tag_b64);
        return decrypt(key, iv, ciphertext, tag);
    }
}
