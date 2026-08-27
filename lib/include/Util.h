// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_UTIL_H
#define DQVN_UTIL_H

#include <cstddef>
#include <string>

namespace dqvn
{
    // A random alphanumeric string of `length` characters, seeded from
    // std::random_device.  The first character is always a letter (a-z, A-Z)
    // so the result is safe to use as an IRC nick prefix, a simple identifier,
    // or a channel handle.  The remaining characters are alphanumeric (letters
    // and digits).  The value is not a secret, only a non-colliding handle.
    std::string random_alphanumeric(std::size_t length);
}

#endif