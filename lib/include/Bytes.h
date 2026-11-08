// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_BYTES_H
#define DQVN_BYTES_H

#include <cstdint>
#include <string>
#include <vector>

namespace dqvn
{
    // Operations on byte buffers (std::vector<uint8_t>), the currency of the
    // wire protocol: hashes, keys, and payloads are all byte vectors.
    //
    // from_string()/to_string() are ported from the POC
    // (dqvn-poc/dqvn_validator.cpp) and are exact inverses.  to_hex()/from_hex()
    // render or parse a buffer as lowercase hex, as used to display hashes and
    // keys; concat() joins two buffers; xor_bytes() combines two equal-length
    // buffers element-wise.
    class Bytes
    {
    public:
        static std::vector<uint8_t> from_string(const std::string& str);
        static std::string to_string(const std::vector<uint8_t>& v);
        static std::string to_hex(const std::vector<uint8_t>& v);
        static std::vector<uint8_t> from_hex(const std::string& hex);
        static std::vector<uint8_t> concat(const std::vector<uint8_t>& a,
                                           const std::vector<uint8_t>& b);

        // XOR two equal-length buffers element-wise, as the POC recovers the
        // AES key from its two fragments by XORing them (dqvn-poc/
        // dqvn_validator.cpp decrypt()).  `a` and `b` must be the same size or
        // std::invalid_argument is thrown; the result has that same length.
        static std::vector<uint8_t> xor_bytes(const std::vector<uint8_t>& a,
                                              const std::vector<uint8_t>& b);
    };
}

#endif
