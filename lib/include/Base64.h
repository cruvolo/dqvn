// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_BASE64_H
#define DQVN_BASE64_H

#include <cstdint>
#include <string>
#include <vector>

namespace dqvn
{
    // Base64 encoding and decoding, ported from the POC
    // (dqvn-poc/dqvn_generator.cpp and dqvn-poc/dqvn_validator.cpp).
    //
    // Supports the standard RFC 4648 base64 alphabet with '=' padding, plus
    // the URL-safe variant (RFC 4648 section 5) that uses '-' and '_' in
    // place of '+' and '/' and omits padding.  decode() accepts either
    // variant and tolerates missing padding.
    class Base64
    {
    public:
        static std::string encode_std_padded(const std::vector<uint8_t>& data);
        static std::string encode_urlsafe(const std::vector<uint8_t>& data);
        static std::vector<uint8_t> decode(const std::string& input);
    };
}

#endif
