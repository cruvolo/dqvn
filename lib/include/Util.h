// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_UTIL_H
#define DQVN_UTIL_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace dqvn
{
    // Current unix epoch time in seconds since 1970-01-01 00:00:00 UTC.
    int64_t now();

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
    // std::runtime_error if the path is not a regular file, or the file cannot
    // be opened or read.
    std::string read_file(const std::string& path);

    // Trace an incoming message from a peer.  Pretty-prints the message
    // header (without the base64 payload field) and the decoded payload
    // JSON at trace level.  `peer` is a human-readable peer identifier
    // such as "127.0.0.1:12345" or "[::1]:16230 (peer-id)".
    void trace_incoming(const std::string& peer, const class Message& msg);

    // Overload for when only the raw wire-format frame string is available
    // (e.g. before deserialization).  Parses the frame as JSON, base64-
    // decodes the payload field, and formats for trace-level logging.
    void trace_incoming(const std::string& peer, const std::string& raw_frame);

    // Trace an outgoing message to a peer.  Same formatting as
    // trace_incoming but labeled "Outgoing".
    void trace_outgoing(const std::string& peer, const Message& msg);

    // Replace any invalid UTF-8 byte sequence in `s` with '?' so the result
    // is safe for nlohmann::json::dump() (which throws on non-UTF-8 input).
    // Validity follows RFC 3629: overlong encodings (0xC0/0xC1 leads, 0xE0
    // followed by 0x80..0x9F, 0xF0 followed by 0x80..0x8F), UTF-16 surrogate
    // halves (0xED followed by 0xA0..0xBF), code points above U+10FFFF (0xF4
    // followed by 0x90.. and the 0xF5..0xF7 leads), truncated sequences and
    // stray continuation bytes are all invalid.  Replacement is per byte: a
    // byte that does not start a well-formed sequence becomes '?', so an ASCII
    // byte sitting where a continuation byte was expected is kept (C2 41
    // becomes "?A") and the output is exactly as long as the input.
    std::string sanitize_utf8(const std::string& s);
}

#endif
