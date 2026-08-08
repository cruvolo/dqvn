// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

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
    // keys; concat() joins two buffers.
    class Bytes
    {
    public:
        static std::vector<uint8_t> from_string(const std::string& str);
        static std::string to_string(const std::vector<uint8_t>& v);
        static std::string to_hex(const std::vector<uint8_t>& v);
        static std::vector<uint8_t> from_hex(const std::string& hex);
        static std::vector<uint8_t> concat(const std::vector<uint8_t>& a,
                                           const std::vector<uint8_t>& b);
    };
}

#endif
