// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Util.h"

#include <Base64.h>
#include <Bytes.h>
#include <JsonParse.h>
#include <Log.h>
#include <Message.h>
#include <Platform.h>

#include <nlohmann/json.hpp>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <limits>
#include <random>
#include <sstream>
#include <string>

namespace dqvn
{
    int64_t
    now()
    {
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now()
                       .time_since_epoch())
            .count();
    }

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
        // Platform::read_file_bounded() performs the regular-file check and
        // opens the file with share-delete on Windows, so a concurrent
        // write_file_atomic() can replace it while this read is open.
        return Platform::instance().read_file_bounded(
            path, std::numeric_limits<std::size_t>::max(), "Util::read_file");
    }

    // ---------------------------------------------------------------------------
    // Trace-level message logging
    // ---------------------------------------------------------------------------
    //
    // These records are laid out over several lines, so they use
    // Log::trace_multiline(), which keeps the line breaks.  That is safe
    // because every line break is one this function writes: the field values
    // are JSON serializations, and the serializer escapes CR, LF, and the
    // other control characters inside a string, so a value copied from the
    // peer cannot open a line of its own.  Everything else in the record is
    // still made log-safe by Log (see sanitize_log_text()).

    namespace
    {
        std::atomic<std::uint64_t> trace_format_count{0};
        std::atomic<std::uint64_t> trace_raw_parse_count{0};
    }

    std::uint64_t
    trace_format_count_for_test()
    {
        return trace_format_count.load(std::memory_order_relaxed);
    }

    std::uint64_t
    trace_raw_parse_count_for_test()
    {
        return trace_raw_parse_count.load(std::memory_order_relaxed);
    }

    void
    reset_trace_counters_for_test()
    {
        trace_format_count.store(0, std::memory_order_relaxed);
        trace_raw_parse_count.store(0, std::memory_order_relaxed);
    }

    void
    trace_incoming(const std::string& peer, const Message& msg)
    {
        if (!Log::is_enabled(Severity::trace))
            return;
        trace_format_count.fetch_add(1, std::memory_order_relaxed);
        nlohmann::json hdr = msg.header().to_json();
        hdr.erase("payload");
        Log::trace_multiline("Incoming message from " + peer + ":\n"
                             + hdr.dump(4) + "\nPayload:\n"
                             + msg.payload().to_json().dump(4));
    }

    void
    trace_incoming(const std::string& peer, const std::string& raw_frame)
    {
        if (!Log::is_enabled(Severity::trace))
            return;
        trace_format_count.fetch_add(1, std::memory_order_relaxed);
        trace_raw_parse_count.fetch_add(1, std::memory_order_relaxed);
        try {
            nlohmann::json frame = parse_json_bounded(raw_frame);
            std::string payload_pretty = "{}";
            const std::string b64 = frame.value("payload", "");
            frame.erase("payload");
            if (!b64.empty()) {
                const std::vector<uint8_t> raw =
                    Base64::decode(b64);
                payload_pretty =
                    parse_json_bounded(Bytes::to_string(raw))
                        .dump(4);
            }
            Log::trace_multiline("Incoming message from " + peer + ":\n"
                                 + frame.dump(4) + "\nPayload:\n"
                                 + payload_pretty);
        } catch (...) {
            Log::trace("Incoming message from " + peer
                       + ": <parse error on raw frame>");
        }
    }

    void
    trace_outgoing(const std::string& peer, const Message& msg)
    {
        if (!Log::is_enabled(Severity::trace))
            return;
        trace_format_count.fetch_add(1, std::memory_order_relaxed);
        nlohmann::json hdr = msg.header().to_json();
        hdr.erase("payload");
        Log::trace_multiline("Outgoing message to " + peer + ":\n"
                             + hdr.dump(4) + "\nPayload:\n"
                             + msg.payload().to_json().dump(4));
    }

    namespace
    {
        // True when the bytes at s[i] form one well-formed UTF-8 sequence as
        // defined by RFC 3629.  On success `length` is set to its byte count;
        // on failure it is left untouched.  The second byte is the one that
        // carries the special cases: 0xE0 and 0xF0 must not encode an overlong
        // form, 0xED must not encode a UTF-16 surrogate (U+D800..U+DFFF), and
        // 0xF4 must not exceed U+10FFFF.  Rejecting those is what keeps
        // nlohmann::json::dump() from throwing type_error.316 on the result.
        bool
        valid_utf8_sequence(const std::string& s, std::size_t i, std::size_t& length)
        {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (c <= 0x7F) {
                length = 1;
                return true;
            }

            std::size_t need = 0;
            unsigned char second_lo = 0x80;
            unsigned char second_hi = 0xBF;
            if ((c & 0xE0) == 0xC0) {
                // 2-byte form.  0xC0 and 0xC1 can only encode an overlong form
                // (U+0000..U+007F), so they are not valid lead bytes.
                if (c < 0xC2)
                    return false;
                need = 2;
            } else if ((c & 0xF0) == 0xE0) {
                // 3-byte form.  0xE0 0x80..0x9F is overlong; 0xED 0xA0..0xBF is
                // a surrogate half.
                need = 3;
                if (c == 0xE0)
                    second_lo = 0xA0;
                else if (c == 0xED)
                    second_hi = 0x9F;
            } else if ((c & 0xF8) == 0xF0) {
                // 4-byte form.  0xF0 0x80..0x8F is overlong; 0xF5..0xF7 encode
                // above U+10FFFF and 0xF4 0x90.. exceeds it.
                need = 4;
                if (c == 0xF0)
                    second_lo = 0x90;
                else if (c > 0xF4)
                    return false;
                else if (c == 0xF4)
                    second_hi = 0x8F;
            } else {
                // A stray continuation byte (0x80..0xBF) or an invalid lead
                // byte (0xF8..0xFF).
                return false;
            }

            if (i + need > s.size())
                return false;
            const unsigned char second = static_cast<unsigned char>(s[i + 1]);
            if (second < second_lo || second > second_hi)
                return false;
            for (std::size_t j = 2; j < need; ++j)
                if ((static_cast<unsigned char>(s[i + j]) & 0xC0) != 0x80)
                    return false;

            length = need;
            return true;
        }
    }

    std::string
    sanitize_utf8(const std::string& s)
    {
        // Each byte that does not begin a well-formed sequence becomes a single
        // '?', so the output length always equals the input length.  A byte is
        // judged only in its own position: if a lead byte's continuation bytes
        // are wrong, the lead is replaced and scanning resumes at the next
        // byte, so an ASCII byte sitting where a continuation byte was expected
        // survives as itself.  Valid sequences are copied through unchanged.
        std::string out;
        out.reserve(s.size());
        for (std::size_t i = 0; i < s.size(); ) {
            std::size_t length = 0;
            if (valid_utf8_sequence(s, i, length)) {
                out.append(s, i, length);
                i += length;
            } else {
                out += '?';
                ++i;
            }
        }
        return out;
    }

    std::string
    sanitize_log_text(const std::string& text, std::size_t max_length, bool keep_line_breaks)
    {
        // One byte in, one byte out, so the kept prefix has the same length as
        // the bytes kept; only the truncation marker is added.  Printable ASCII
        // is passed through.  LF may pass through for a record whose line
        // breaks the formatter wrote itself; everything else (CR, the other C0
        // controls, DEL, and all bytes >= 0x80) becomes '?'.
        const bool truncated = (max_length != 0 && text.size() > max_length);
        const std::size_t count = truncated ? max_length : text.size();
        std::string out;
        out.reserve(count + 3);
        for (std::size_t i = 0; i < count; ++i) {
            const unsigned char u = static_cast<unsigned char>(text[i]);
            if ((u >= 0x20 && u <= 0x7e) || (keep_line_breaks && u == '\n'))
                out += text[i];
            else
                out += '?';
        }
        if (truncated)
            out += "...";
        return out;
    }
}
