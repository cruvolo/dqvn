// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/Hash.h"

#include "HashProfile.h"
#include "Log.h"

#include <argon2.h>

#include <chrono>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn::crypto
{
    std::vector<uint8_t>
    Hash::hash(const std::string& input, const dqvn::HashProfile& profile)
    {
        if (input.empty())
            throw std::invalid_argument("crypto::Hash::hash: input is empty");
        if (profile.algorithm != "argon2id")
            throw std::invalid_argument("crypto::Hash::hash: unsupported algorithm \"" +
                                        profile.algorithm + "\"");
        if (profile.version != "1.3")
            throw std::invalid_argument("crypto::Hash::hash: unsupported Argon2 version \"" +
                                        profile.version + "\"");
        if (profile.iterations <= 0 || profile.memory_mib <= 0 || profile.parallelism <= 0)
            throw std::invalid_argument("crypto::Hash::hash: iterations, memory_mib, and "
                                        "parallelism must be positive");

        // The Argon2 parameters are the profile's: time cost is iterations,
        // memory cost is memory_mib expressed in KiB, and the lane count is
        // parallelism.  The salt and the 64-byte (512-bit) output size match the
        // POC (dqvn-poc/dqvn_generator.cpp, Argon2Params).  The full raw hash
        // is returned from this function.
        const uint32_t hash_len = 64;
        // argon2's memory cost is a uint32_t count of KiB, so the profile's MiB
        // value must fit: memory_mib * 1024 silently wraps for a profile above
        // 4 TiB (memory_mib > 4194303), hashing with far less memory than
        // configured.  Reject such a profile instead.
        if (static_cast<int64_t>(profile.memory_mib) * 1024 > static_cast<int64_t>(UINT32_MAX))
            throw std::invalid_argument("crypto::Hash::hash: memory_mib is too large");
        const uint32_t memory_kib = static_cast<uint32_t>(profile.memory_mib) * 1024;

        std::vector<uint8_t> out(hash_len);

        // Time the argon2_hash call itself; the elapsed wall-clock is logged at
        // debug level so hash cost can be observed (e.g. tuning the difficulty
        // ratchet).  steady_clock is monotonic, so it is safe across clock
        // adjustments.
        const auto hashing_started = std::chrono::steady_clock::now();
        const int r = argon2_hash(
            static_cast<uint32_t>(profile.iterations),
            memory_kib,
            static_cast<uint32_t>(profile.parallelism),
            input.data(),
            input.size(),
            profile.salt.data(),
            profile.salt.size(),
            out.data(),
            out.size(),
            nullptr,
            -1,             // no encoded output, as in the POC
            Argon2_id,
            ARGON2_VERSION_13);

        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - hashing_started);

        if (r != ARGON2_OK)
            throw std::runtime_error(std::string("crypto::Hash::hash: argon2_hash failed: ") +
                                     argon2_error_message(r));
        Log::debug() << "argon2_hash took " << elapsed_ms.count() << " ms";
        return out;
    }
}
