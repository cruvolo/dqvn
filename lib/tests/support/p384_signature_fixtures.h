// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// P-384 signature test helpers shared by the library, node, and client test
// suites.  Header-only and free of libcrypto calls so any test can include it
// without extra link or include-path requirements.

#ifndef DQVN_TEST_P384_SIGNATURE_FIXTURES_H
#define DQVN_TEST_P384_SIGNATURE_FIXTURES_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn_test
{

// The secp384r1 curve order n (FIPS 186-4/186-5, SEC 2 v2), big-endian.
inline std::array<uint8_t, 48>
p384_order_bytes()
{
    static const char* const kOrderHex =
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
        "581A0DB248B0A77AECEC196ACCC52973";
    std::array<uint8_t, 48> order{};
    for (std::size_t i = 0; i < order.size(); ++i) {
        const auto hex_value = [](char c) -> uint8_t {
            if (c >= '0' && c <= '9')
                return static_cast<uint8_t>(c - '0');
            if (c >= 'A' && c <= 'F')
                return static_cast<uint8_t>(c - 'A' + 10);
            if (c >= 'a' && c <= 'f')
                return static_cast<uint8_t>(c - 'a' + 10);
            throw std::runtime_error("test: invalid P-384 order hex digit");
        };
        order[i] = static_cast<uint8_t>(
            (hex_value(kOrderHex[2 * i]) << 4)
            | hex_value(kOrderHex[2 * i + 1]));
    }
    return order;
}

// Return the malleated high-S form (r, n - s) of a 96-byte P1363 P-384
// signature.  The input must be a valid low-S signature with 1 <= s < n, so
// the subtraction is exact in 48 big-endian bytes with no final borrow.
inline std::vector<uint8_t>
p384_high_s_variant(const std::vector<uint8_t>& signature)
{
    if (signature.size() != 96)
        throw std::invalid_argument("test: signature is not 96 bytes");
    const std::array<uint8_t, 48> order = p384_order_bytes();
    std::vector<uint8_t> out = signature;
    int borrow = 0;
    for (std::size_t i = 48; i-- > 0;) {
        const int diff = static_cast<int>(order[i])
            - static_cast<int>(signature[48 + i]) - borrow;
        if (diff < 0) {
            out[48 + i] = static_cast<uint8_t>(diff + 256);
            borrow = 1;
        } else {
            out[48 + i] = static_cast<uint8_t>(diff);
            borrow = 0;
        }
    }
    if (borrow != 0)
        throw std::invalid_argument(
            "test: s is not below the P-384 curve order");
    return out;
}

} // namespace dqvn_test

#endif // DQVN_TEST_P384_SIGNATURE_FIXTURES_H