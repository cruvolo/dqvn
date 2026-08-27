// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "Util.h"

#include <random>
#include <string>

namespace dqvn
{
    std::string
    random_alphanumeric(std::size_t length)
    {
        static constexpr char kLetters[] =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        static constexpr char kAlnum[] =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        static std::mt19937 rng(std::random_device{}());

        std::string s;
        s.reserve(length);
        if (length > 0) {
            const std::size_t letter_count = sizeof(kLetters) - 1;
            s.push_back(kLetters[std::uniform_int_distribution<std::size_t>(
                0, letter_count - 1)(rng)]);
        }
        for (std::size_t i = s.size(); i < length; ++i) {
            const std::size_t alnum_count = sizeof(kAlnum) - 1;
            s.push_back(kAlnum[std::uniform_int_distribution<std::size_t>(
                0, alnum_count - 1)(rng)]);
        }
        return s;
    }
}
