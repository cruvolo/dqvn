// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Util.h"

#include <Base64.h>
#include <Bytes.h>
#include <Log.h>
#include <Message.h>

#include <nlohmann/json.hpp>

#include <fstream>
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
        std::ifstream in(path, std::ios::binary);
        if (!in)
            throw std::runtime_error("Util::read_file: cannot open " + path + " for reading");

        // Copy with an explicit loop rather than `contents << in.rdbuf()`.  The
        // streambuf insertion reports a failure to read the source by setting a
        // bit on the *destination* stream and leaves `in` untouched, so the
        // `in.bad()` test used here before was dead code and a partial read came
        // back as a silently truncated string.  A destination check cannot
        // replace it either: the insertion also sets failbit when the source is
        // a legitimately empty file.  The source stream's own state does
        // distinguish them -- read() turns a streambuf exception (how
        // basic_filebuf reports an I/O error such as reading a directory) into
        // badbit, while a clean end of file leaves eofbit set with failbit.
        std::ostringstream contents;
        char buffer[4096];
        while (in.read(buffer, static_cast<std::streamsize>(sizeof(buffer))))
            contents.write(buffer, in.gcount());
        if (in.bad() || (in.fail() && !in.eof()))
            throw std::runtime_error("Util::read_file: failed to read " + path);
        contents.write(buffer, in.gcount()); // the final, short read
        return contents.str();
    }

    // ---------------------------------------------------------------------------
    // Trace-level message logging
    // ---------------------------------------------------------------------------

    void
    trace_incoming(const std::string& peer, const Message& msg)
    {
        nlohmann::json hdr = msg.header().to_json();
        hdr.erase("payload");
        Log::trace("Incoming message from " + peer + ":\n"
                   + hdr.dump(4) + "\nPayload:\n"
                   + msg.payload().to_json().dump(4));
    }

    void
    trace_incoming(const std::string& peer, const std::string& raw_frame)
    {
        try {
            nlohmann::json frame = nlohmann::json::parse(raw_frame);
            nlohmann::json hdr = frame;
            hdr.erase("payload");
            std::string payload_pretty = "{}";
            const std::string b64 = frame.value("payload", "");
            if (!b64.empty()) {
                const std::vector<uint8_t> raw =
                    Base64::decode(b64);
                payload_pretty =
                    nlohmann::json::parse(Bytes::to_string(raw))
                        .dump(4);
            }
            Log::trace("Incoming message from " + peer + ":\n"
                       + hdr.dump(4) + "\nPayload:\n"
                       + payload_pretty);
        } catch (...) {
            Log::trace("Incoming message from " + peer
                       + ": <parse error on raw frame>");
        }
    }

    void
    trace_outgoing(const std::string& peer, const Message& msg)
    {
        nlohmann::json hdr = msg.header().to_json();
        hdr.erase("payload");
        Log::trace("Outgoing message to " + peer + ":\n"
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
}
