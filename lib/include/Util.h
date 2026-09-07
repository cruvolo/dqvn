// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_UTIL_H
#define DQVN_UTIL_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace dqvn
{
    // A random alphanumeric string of `length` characters, seeded from
    // std::random_device.  The first character is always a letter (a-z, A-Z)
    // so the result is safe to use as an IRC nick prefix, a simple identifier,
    // or a channel handle.  The remaining characters are alphanumeric (letters
    // and digits).  The value is not a secret, only a non-colliding handle.
    std::string random_alphanumeric(std::size_t length);

    // Format an IP address string and port as "address:port".  When `address`
    // contains a colon (i.e. it is an IPv6 literal) the address is bracketed
    // per RFC 3986, producing "[address]:port", so the result is unambiguous
    // for any IP version.
    std::string format_address_port(const std::string& address, uint16_t port);

    // Read the complete contents of a file at `path` into a string.  Throws
    // std::runtime_error if the file cannot be opened or read.
    std::string read_file(const std::string& path);
}

#endif