// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Bytes.h"

#include <cstddef>
#include <stdexcept>
#include <string>

namespace dqvn
{

// Ported from the POC's string_to_bytes (dqvn-poc/dqvn_validator.cpp).
std::vector<uint8_t>
Bytes::from_string(const std::string& str)
{
    return std::vector<uint8_t>(str.begin(), str.end());
}

// Ported from the POC's bytes_to_string (dqvn-poc/dqvn_validator.cpp).
std::string
Bytes::to_string(const std::vector<uint8_t>& v)
{
    std::string result;
    for (uint8_t b : v) {
        result.push_back(static_cast<char>(b));
    }
    return result;
}

// Lowercase hexadecimal, two digits per byte.
std::string
Bytes::to_hex(const std::vector<uint8_t>& v)
{
    static const char kDigits[] = "0123456789abcdef";
    std::string result;
    result.reserve(v.size() * 2);
    for (uint8_t b : v) {
        result.push_back(kDigits[b >> 4]);
        result.push_back(kDigits[b & 0x0F]);
    }
    return result;
}

namespace {
uint8_t
hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f')
        return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F')
        return static_cast<uint8_t>(c - 'A' + 10);
    throw std::invalid_argument("Bytes::from_hex: invalid hex character");
}
} // namespace

// Accepts upper- or lowercase hex digits; rejects odd-length input and any
// non-hex character.  An empty string yields an empty buffer.
std::vector<uint8_t>
Bytes::from_hex(const std::string& hex)
{
    if (hex.size() % 2 != 0)
        throw std::invalid_argument("Bytes::from_hex: odd number of hex digits");
    std::vector<uint8_t> result;
    result.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        result.push_back(static_cast<uint8_t>((hex_nibble(hex[i]) << 4) | hex_nibble(hex[i + 1])));
    }
    return result;
}

std::vector<uint8_t>
Bytes::concat(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b)
{
    std::vector<uint8_t> result;
    result.reserve(a.size() + b.size());
    result.insert(result.end(), a.begin(), a.end());
    result.insert(result.end(), b.begin(), b.end());
    return result;
}

// Ported from the POC's key-fragment XOR in decrypt()
// (dqvn-poc/dqvn_validator.cpp): the two fragments are XORed element-wise to
// recover the original key.  Unlike the POC (which threw std::runtime_error),
// a size mismatch throws std::invalid_argument, matching the rest of Bytes.
std::vector<uint8_t>
Bytes::xor_bytes(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b)
{
    if (a.size() != b.size())
        throw std::invalid_argument(std::string("Bytes::xor_bytes: buffers must be the same size (") +
                                    std::to_string(a.size()) + " vs " +
                                    std::to_string(b.size()) + ")");
    std::vector<uint8_t> result;
    result.reserve(a.size());
    for (size_t i = 0; i < a.size(); ++i)
        result.push_back(static_cast<uint8_t>(a[i] ^ b[i]));
    return result;
}

} // namespace dqvn
