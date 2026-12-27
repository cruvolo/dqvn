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
    //
    // All three trace helpers return immediately without parsing, copying, or
    // formatting when trace logging is not enabled (Log::is_enabled()); callers
    // on the receive and send paths therefore pay nothing at normal log levels.
    void trace_incoming(const std::string& peer, const class Message& msg);

    // Overload for when only the raw wire-format frame string is available
    // (e.g. a frame that failed deserialization).  Parses the frame as JSON,
    // base64-decodes the payload field, and formats for trace-level logging.
    // Prefer the Message overload whenever a Message has already been parsed.
    void trace_incoming(const std::string& peer, const std::string& raw_frame);

    // Trace an outgoing message to a peer.  Same formatting as
    // trace_incoming but labeled "Outgoing".
    void trace_outgoing(const std::string& peer, const class Message& msg);

    // TEST SEAM: counters for the trace helpers, used by the tests to prove
    // that no formatting (and no raw-frame parsing) happens while trace logging
    // is disabled, and that message paths use the already-parsed Message rather
    // than re-parsing the frame.  `formatted` counts each trace_incoming() or
    // trace_outgoing() call that passed the enabled check and produced output;
    // `raw_parsed` counts the raw-frame overload's parsing attempts.  The
    // counters are process-wide and relaxed atomics, for tests only.
    std::uint64_t trace_format_count_for_test();
    std::uint64_t trace_raw_parse_count_for_test();
    void reset_trace_counters_for_test();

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

    // Render untrusted text for a log record, a console line, or any other
    // human-readable sink.  Every byte outside printable ASCII (0x20..0x7e)
    // becomes '?', except for an LF when `keep_line_breaks` is set.  CR and LF
    // would split or forge log entries, C0 controls (ESC among them) would
    // drive terminal escape sequences, DEL is a control, and bytes >= 0x80
    // could carry C1 controls (a UTF-8-encoded U+009B is a CSI) or
    // bidirectional overrides that reorder the visible line.  The output is
    // therefore printable ASCII whatever the input.  A caller that keeps line
    // breaks lays its text out with LF only; the sink's stream translates
    // that to the platform's line ending (CRLF on Windows), so CR never needs
    // to appear in the composed record.
    //
    // `max_length` bounds the kept bytes; 0 means no bound.  A truncated result
    // ends with "..." (so the output is at most max_length + 3 bytes), which
    // keeps a peer from filling a log with a single megabyte-sized record.  The
    // replacement is one byte for one byte, so the output length before the
    // marker equals the number of bytes kept.
    //
    // Every record that passes through dqvn::Log is put in this form (see
    // Log::Stream), and the trace pretty-printer opts out of line-break
    // replacement only because its line breaks are the formatter's own and its
    // values are already JSON-escaped.
    std::string sanitize_log_text(const std::string& text,
                                  std::size_t max_length = 0,
                                  bool keep_line_breaks = false);

    // Maximum length kept for a peer-supplied descriptive string (a hello's or
    // discovery entry's userAgent or comment) after sanitize_log_text().
    constexpr std::size_t kMaxPeerTextLength = 256;
}

#endif
