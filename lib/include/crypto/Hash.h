// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_HASH_H
#define DQVN_CRYPTO_HASH_H

#include <cstdint>
#include <string>
#include <vector>

namespace dqvn
{
    class HashProfile;
}

namespace dqvn::crypto
{
    // Argon2id QSO match hashing, wrapping libargon2's argon2_hash().  This is
    // the library port of argon2_hash_libargon2() from the proof of concept
    // (dqvn-poc/dqvn_generator.cpp): for a profile carrying the POC's
    // parameters it produces the same 32-byte output as the POC for the same
    // input string.
    //
    // The Argon2 parameters come entirely from the dqvn::HashProfile: the
    // profile's salt is the Argon2 salt, iterations is the time cost, memory_mib
    // is the memory cost in MiB, and parallelism is the lane count.  Only the
    // "argon2id" algorithm with version "1.3" is supported.
    class Hash
    {
    public:
        // Computes the 32-byte Argon2id hash of `input` under `profile`.
        //
        // Throws std::invalid_argument if `input` is empty, if the profile's
        // algorithm or version is unsupported, or if any of its cost parameters
        // (iterations, memory_mib, parallelism) is not positive.  Throws
        // std::runtime_error if libargon2 itself reports a failure (e.g. a salt
        // shorter than argon2's 8-byte minimum).
        static std::vector<uint8_t> hash(const std::string& input,
                                         const dqvn::HashProfile& profile);
    };
}

#endif
