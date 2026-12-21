// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/Sha256.h"

#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <climits>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn::crypto
{
    std::vector<uint8_t>
    Sha256::hash(const std::vector<uint8_t>& data)
    {
        // Port of sha256_hash() from dqvn-poc/dqvn_generator.cpp: the same
        // one-shot SHA256 call and the same libcrypto error reporting.  As in
        // the POC, an empty buffer is not rejected; it hashes the empty string.
        const std::array<uint8_t, 32> digest = hash(data.data(), data.size());
        return std::vector<uint8_t>(digest.begin(), digest.end());
    }

    std::array<uint8_t, 32>
    Sha256::hash(const uint8_t* data, std::size_t length)
    {
        std::array<uint8_t, 32> digest{};
        if (SHA256(data, length, digest.data()) == nullptr)
            throw std::runtime_error(std::string("crypto::Sha256::hash: SHA256 failed: ") +
                                     ERR_error_string(ERR_get_error(), nullptr));
        return digest;
    }

    std::vector<uint8_t>
    Sha256::hmac(const std::vector<uint8_t>& key, const std::vector<uint8_t>& msg)
    {
        // Port of hmac_sha256() from dqvn-poc/dqvn_generator.cpp: the same
        // empty-key/message checks, one-shot HMAC call, resize, and error
        // reporting.
        if (key.empty())
            throw std::invalid_argument("crypto::Sha256::hmac: key is empty");
        if (msg.empty())
            throw std::invalid_argument("crypto::Sha256::hmac: msg is empty");
        // HMAC()'s key length parameter is an int; a key larger than INT_MAX
        // would silently truncate.  Keys here are 32 bytes, so reject anything
        // that large outright.
        if (key.size() > static_cast<size_t>(INT_MAX))
            throw std::invalid_argument("crypto::Sha256::hmac: key is too large");

        std::vector<uint8_t> result(SHA256_DIGEST_LENGTH);
        unsigned int result_len = 0;

        unsigned char* r = HMAC(EVP_sha256(),
                                key.data(),
                                key.size(),
                                msg.data(),
                                msg.size(),
                                result.data(),
                                &result_len);
        if (r == nullptr)
            throw std::runtime_error(std::string("crypto::Sha256::hmac: HMAC failed: ") +
                                     ERR_error_string(ERR_get_error(), nullptr));

        result.resize(result_len);
        return result;
    }
}
