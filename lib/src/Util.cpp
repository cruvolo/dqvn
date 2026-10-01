// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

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
        std::ostringstream contents;
        contents << in.rdbuf();
        if (in.bad())
            throw std::runtime_error("Util::read_file: failed to read " + path);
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

    std::string
    sanitize_utf8(const std::string& s)
    {
        std::string out;
        out.reserve(s.size());
        for (std::size_t i = 0; i < s.size(); ) {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (c <= 0x7F) { out += s[i]; ++i; continue; }
            std::size_t need;
            unsigned char min_val;
            if ((c & 0xE0) == 0xC0) { need = 2; min_val = 0xC2; }
            else if ((c & 0xF0) == 0xE0) { need = 3; min_val = 0xE0; }
            else if ((c & 0xF8) == 0xF0) { need = 4; min_val = 0xF0; }
            else { out += '?'; ++i; continue; }
            if (c < min_val || i + need > s.size()) {
                out += '?'; ++i; continue;
            }
            bool ok = true;
            for (std::size_t j = 1; j < need; ++j)
                if ((static_cast<unsigned char>(s[i + j]) & 0xC0) != 0x80)
                    { ok = false; break; }
            if (ok) { out.append(s, i, need); i += need; }
            else { out += '?'; ++i; }
        }
        return out;
    }
}
