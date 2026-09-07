// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "Util.h"

#include <fstream>
#include <random>
#include <sstream>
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

    std::string
    format_address_port(const std::string& address, uint16_t port)
    {
        // IPv6 addresses contain colons and must be bracketed per RFC 3986 so
        // the "address:port" representation is unambiguous.
        if (address.find(':') != std::string::npos)
            return "[" + address + "]:" + std::to_string(port);
        return address + ":" + std::to_string(port);
    }

    std::string
    read_file(const std::string& path)
    {
        std::ifstream in(path, std::ios::binary);
        if (!in)
            throw std::runtime_error("Util::read_file: cannot open " + path + " for reading");
        std::ostringstream contents;
        contents << in.rdbuf();
        if (in.bad())
            throw std::runtime_error("Util::read_file: failed to read " + path);
        return contents.str();
    }
}
