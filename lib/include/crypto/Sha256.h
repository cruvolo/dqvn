// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_SHA256_H
#define DQVN_CRYPTO_SHA256_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace dqvn::crypto
{
    // SHA-256 hashing and HMAC-SHA256 message authentication, wrapping
    // OpenSSL's libcrypto one-shot functions.  These are the library ports of
    // sha256_hash() and hmac_sha256() from the proof of concept
    // (dqvn-poc/dqvn_generator.cpp), where they are used to derive the
    // AES-256-GCM submission key and split it into the two published
    // fragments:
    //
    //     key     = SHA256(match_hash + "|" + match_string)
    //     keyfrag1 = HMAC-SHA256(key, "dqvn_keyfrag_v1|" + match_string)
    //
    // Both methods return a 32-byte (256-bit) digest.
    class Sha256
    {
    public:
        // SHA-256 of `data`.  Matches the POC: an empty buffer is hashed as
        // the SHA-256 of the empty string, not rejected.
        //
        // Throws std::runtime_error if libcrypto reports a failure.
        static std::vector<uint8_t> hash(const std::vector<uint8_t>& data);

        // As hash(), over a caller-owned byte range, returning a fixed-size
        // digest with no heap allocation.  Used by the hash tree's node hash,
        // which runs tens of thousands of times while building a checkpoint.
        //
        // Throws std::runtime_error if libcrypto reports a failure.
        static std::array<uint8_t, 32> hash(const uint8_t* data, std::size_t length);

        // HMAC-SHA256 of `msg` under `key`.
        //
        // Throws std::invalid_argument if `key` or `msg` is empty (as in the
        // POC), and std::runtime_error if libcrypto reports a failure.
        static std::vector<uint8_t> hmac(const std::vector<uint8_t>& key,
                                         const std::vector<uint8_t>& msg);
    };
}

#endif
