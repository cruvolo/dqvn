// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// A unique scratch directory that is removed when it goes out of scope.
//
// mkdtemp() does not exist on mingw-w64, and its P_tmpdir is "\\" (the root of
// the current drive), so neither can be used.  std::filesystem gives the
// portable base (temp_directory_path()), and a random name tried with
// create_directory() in a retry loop gives the same atomic no-collision
// guarantee: create_directory() fails when the name is taken, so two runs (or
// two users) on one host never share a directory.

#include "test_support.h"
#include "temp_internal.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>

namespace dqvn_test
{
    namespace detail
    {
        // A random 12-character lowercase-hex token, from a per-call random
        // device seeded both from std::random_device and the clock so a
        // fork-heavy test loop does not repeat a name across processes.
        std::string
        random_token()
        {
            std::random_device rd;
            std::mt19937_64 engine(rd() ^
                                   static_cast<std::uint64_t>(
                                       std::chrono::steady_clock::now()
                                           .time_since_epoch().count()));
            std::uniform_int_distribution<int> nibble(0, 15);
            static const char kHex[] = "0123456789abcdef";
            std::string token;
            token.reserve(12);
            for (int i = 0; i < 12; ++i)
                token.push_back(kHex[nibble(engine)]);
            return token;
        }
    } // namespace detail

    TempDir::TempDir(const std::string& prefix)
    {
        const std::filesystem::path base = std::filesystem::temp_directory_path();
        for (int attempt = 0; attempt < 32; ++attempt) {
            const std::filesystem::path candidate =
                base / (prefix + detail::random_token());
            std::error_code ec;
            // create_directory() fails when the path exists, which is the
            // collision test; any other error is fatal.
            if (std::filesystem::create_directory(candidate, ec)) {
                path_ = candidate;
                return;
            }
            if (ec) {
                throw std::runtime_error("TempDir: cannot create " +
                                         candidate.string() + ": " + ec.message());
            }
            // The name was taken; try another.
        }
        throw std::runtime_error("TempDir: no unique directory name after 32 attempts");
    }

    TempDir::~TempDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    const std::filesystem::path&
    TempDir::path() const
    {
        return path_;
    }

} // namespace dqvn_test