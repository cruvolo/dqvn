// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "PublicIpAddress.h"

#include "Base64.h"
#include "Log.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <thread>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>

// Boost.Beast shorthand, conventional for all beast code.
namespace beast = boost::beast;
namespace http = beast::http;

namespace dqvn
{
    namespace
    {
        // IPv4 ranges that are private, link-local, multicast, reserved, or
        // otherwise by definition non-routable on the public internet.  Each
        // is checked with address_in_range() rather than hand-rolled byte
        // comparisons.
        const char* const kNonPublicIpv4[] = {
            "0.0.0.0/8",        // "this network"
            "10.0.0.0/8",       // private (RFC 1918)
            "100.64.0.0/10",    // carrier-grade NAT (RFC 6598)
            "127.0.0.0/8",      // loopback
            "169.254.0.0/16",   // link-local
            "172.16.0.0/12",    // private (RFC 1918)
            "192.0.0.0/24",     // IETF protocol assignments
            "192.0.2.0/24",     // TEST-NET-1 (RFC 5737)
            "192.88.99.0/24",   // deprecated 6to4 relay anycast
            "192.168.0.0/16",   // private (RFC 1918)
            "198.18.0.0/15",    // benchmarking (RFC 2544)
            "198.51.100.0/24",  // TEST-NET-2 (RFC 5737)
            "203.0.113.0/24",   // TEST-NET-3 (RFC 5737)
            "224.0.0.0/4",      // multicast
            "240.0.0.0/4",      // reserved, includes 255.255.255.255
        };

        // IPv6 ranges that are reserved, non-global, or otherwise by
        // definition non-routable on the public internet.
        const char* const kNonPublicIpv6[] = {
            "::/128",           // unspecified
            "::1/128",          // loopback
            "::/96",            // IPv4-compatible (deprecated, RFC 4291)
            "::ffff:0:0/96",    // IPv4-mapped
            "64:ff9b::/64",     // NAT64 prefix (RFC 6052); the wider /64 form
            "100::/64",         // discard-only (RFC 6666)
            "2001:10::/28",     // ORCHID (RFC 4843, RFC 7343)
            "2001:20::/28",     // ORCHID (RFC 7343)
            "2001:db8::/32",    // documentation (RFC 3849)
            "3fff::/20",        // documentation
            "fe80::/10",        // link-local
            "fec0::/10",        // site-local (deprecated)
            "fc00::/7",         // unique-local (RFC 4193)
            "ff00::/8",         // multicast
        };

        // Parse the decimal prefix length of a CIDR string and range-check it
        // against the address family (max_prefix is 32 for IPv4, 128 for
        // IPv6).  Throws std::invalid_argument if the text is empty, contains
        // a non-digit, or exceeds the family's limit.  `cidr` is used only to
        // make the error messages self-describing.
        unsigned short
        parse_cidr_prefix(const std::string& text, unsigned short max_prefix,
                          const std::string& cidr)
        {
            if (text.empty())
                throw std::invalid_argument(
                    "CIDR \"" + cidr + "\" has an empty prefix length");
            unsigned long value = 0;
            for (char c : text) {
                if (c < '0' || c > '9')
                    throw std::invalid_argument(
                        "CIDR \"" + cidr + "\" has an invalid prefix length");
                value = value * 10 + static_cast<unsigned long>(c - '0');
                if (value > max_prefix)
                    break;      // already out of range; reported below
            }
            if (value > max_prefix)
                throw std::invalid_argument(
                    "CIDR \"" + cidr + "\" has an invalid prefix length");
            return static_cast<unsigned short>(value);
        }

        // True if the first `prefix` bits of the byte arrays `a` and `b` are
        // equal.  This is the CIDR membership test: an address is in the
        // range "base/prefix" when its first `prefix` bits match the base's,
        // with any host bits in the base ignored.  Works for both the 4-byte
        // IPv4 and 16-byte IPv6 forms.
        template <typename Bytes>
        bool
        prefix_equal(const Bytes& a, const Bytes& b, unsigned int prefix)
        {
            const unsigned int whole = prefix / 8;
            const unsigned int part = prefix % 8;
            for (unsigned int i = 0; i < whole; ++i) {
                if (a[i] != b[i])
                    return false;
            }
            if (part == 0)
                return true;
            const unsigned char mask =
                static_cast<unsigned char>(0xffu << (8 - part));
            return (a[whole] & mask) == (b[whole] & mask);
        }
    }

    bool
    is_public_ipv4(const boost::asio::ip::address_v4& addr)
    {
        // Addresses in any of the private, link-local, multicast, reserved,
        // or otherwise non-routable ranges are not public; anything else is.
        const boost::asio::ip::address generic(addr);
        for (const char* cidr : kNonPublicIpv4) {
            if (address_in_range(generic, cidr))
                return false;
        }
        return true;
    }

    bool
    is_public_ipv6(const boost::asio::ip::address_v6& addr)
    {
        // Addresses in any of the reserved, non-global, or otherwise
        // non-routable ranges are not public; anything else is.
        const boost::asio::ip::address generic(addr);
        for (const char* cidr : kNonPublicIpv6) {
            if (address_in_range(generic, cidr))
                return false;
        }
        return true;
    }

    bool
    is_public_address(const boost::asio::ip::address& addr)
    {
        if (addr.is_v4())
            return is_public_ipv4(addr.to_v4());
        if (addr.is_v6())
            return is_public_ipv6(addr.to_v6());
        return false;   // not an IP address
    }

    bool
    address_in_range(const boost::asio::ip::address& address,
                     const std::string& cidr)
    {
        // A CIDR string is "<base address>/<prefix length>".  Split the two
        // parts so the base can be checked for a family mismatch with
        // `address` before the prefix length is range-checked against that
        // family.
        const std::string::size_type slash = cidr.find('/');
        if (slash == std::string::npos)
            throw std::invalid_argument(
                "CIDR \"" + cidr + "\" has no prefix length");
        const std::string base_text = cidr.substr(0, slash);
        const std::string prefix_text = cidr.substr(slash + 1);

        boost::system::error_code ec;
        const boost::asio::ip::address base =
            boost::asio::ip::make_address(base_text, ec);
        if (ec)
            throw std::invalid_argument(
                "CIDR \"" + cidr + "\" has an invalid base address");

        // An address and its range must be the same family: a v4 address
        // never matches a v6 range, or vice versa.
        if (base.is_v4() != address.is_v4())
            return false;

        if (address.is_v4()) {
            const unsigned short prefix = parse_cidr_prefix(prefix_text, 32, cidr);
            return prefix_equal(base.to_v4().to_bytes(), address.to_v4().to_bytes(),
                                prefix);
        }
        const unsigned short prefix = parse_cidr_prefix(prefix_text, 128, cidr);
        return prefix_equal(base.to_v6().to_bytes(), address.to_v6().to_bytes(),
                            prefix);
    }

    std::string
    parse_ipify_response(const std::string& body)
    {
        // The response body is a bare IPv4 address (plus a trailing newline);
        // trim surrounding whitespace.  Boost.Beast has already stripped the
        // HTTP header block before this sees the response.
        const std::string::size_type first = body.find_first_not_of(" \t\r\n");
        if (first == std::string::npos)
            throw std::invalid_argument("empty response body");
        const std::string::size_type last = body.find_last_not_of(" \t\r\n");
        const std::string ip_text = body.substr(first, last - first + 1);

        // The body must parse as a plain IPv4 address.
        boost::system::error_code ec;
        (void)boost::asio::ip::make_address_v4(ip_text, ec);
        if (ec)
            throw std::invalid_argument("response is not an IPv4 address: \"" + ip_text + "\"");
        return ip_text;
    }

    std::string
    fetch_public_ipv4()
    {
        static constexpr char kIpifyHost[] = "api.ipify.org";
        static constexpr char kIpifyService[] = "80";

        using boost::asio::io_context;
        using boost::asio::ip::tcp;

        // The HTTP exchange is driven by Boost.Beast.  HTTP/1.0 is used
        // deliberately: the service closes the connection after the response,
        // which needs no Content-Length or Transfer-Encoding handling and no
        // persistent-connection bookkeeping.
        http::request<http::string_body> request{http::verb::get, "/", 10};
        request.set(http::field::host, kIpifyHost);
        request.set(http::field::user_agent, BOOST_BEAST_VERSION_STRING);

        io_context io;
        tcp::resolver resolver(io);
        beast::tcp_stream stream(io);
        stream.expires_after(std::chrono::seconds(10));

        // ipify publishes no AAAA records; its entire purpose is to report the
        // external IPv4 address, so resolving over IPv4 is both sufficient and
        // correct (a v6 path would report a v6 address).
        boost::system::error_code ec;
        const tcp::resolver::results_type endpoints =
            resolver.resolve(tcp::v4(), kIpifyHost, kIpifyService, ec);
        if (ec) {
            throw std::runtime_error("PublicIpAddress: cannot resolve " +
                                     std::string(kIpifyHost) + ": " + ec.message());
        }
        stream.connect(endpoints, ec);
        if (ec) {
            throw std::runtime_error("PublicIpAddress: cannot connect to " +
                                     std::string(kIpifyHost) + ": " + ec.message());
        }

        http::write(stream, request, ec);
        if (ec) {
            throw std::runtime_error("PublicIpAddress: cannot send request to " +
                                     std::string(kIpifyHost) + ": " + ec.message());
        }

        // The HTTP/1.0 response body is delimited by the server closing the
        // connection; Beast treats that clean close as the end of the message,
        // so a well-formed response completes with no error.
        http::response<http::string_body> response;
        beast::flat_buffer buffer;
        http::read(stream, buffer, response, ec);
        if (ec) {
            throw std::runtime_error("PublicIpAddress: cannot read response from " +
                                     std::string(kIpifyHost) + ": " + ec.message());
        }

        std::string ip_text;
        try {
            ip_text = parse_ipify_response(response.body());
        } catch (const std::invalid_argument& e) {
            throw std::runtime_error("PublicIpAddress: malformed response from " +
                                     std::string(kIpifyHost) + ": " + e.what());
        }

        // The service reports the address it observed, which should be a
        // public one; reject anything that would fail the classification
        // contract of the caller.
        boost::system::error_code addr_ec;
        const boost::asio::ip::address_v4 addr =
            boost::asio::ip::make_address_v4(ip_text, addr_ec);
        if (addr_ec || !is_public_ipv4(addr)) {
            throw std::runtime_error("PublicIpAddress: " + std::string(kIpifyHost) +
                                     " reported a non-public address \"" + ip_text + "\"");
        }

        Log::debug() << "PublicIpAddress: public IPv4 from " << kIpifyHost << ": " << ip_text;
        return ip_text;
    }

    // Run `fetch` on a worker thread, waiting up to `deadline` for it.  The
    // lookup cannot be interrupted -- the resolver's getaddrinfo has no
    // cancellation -- so a lookup that overruns is left to finish on its own:
    // the worker is detached and its result is never read.  An exception from
    // the lookup is rethrown; one still running at the deadline is reported as
    // a timeout, which callers treat like any other failure.
    std::string
    fetch_with_deadline(IpifyFetch fetch, std::chrono::milliseconds deadline)
    {
        auto result = std::make_shared<std::promise<std::string>>();
        std::future<std::string> pending = result->get_future();

        // The worker owns its copy of the callable: it may outlive this call.
        std::thread worker([fetch = std::move(fetch), result]() {
            try {
                result->set_value(fetch());
            } catch (...) {
                result->set_exception(std::current_exception());
            }
        });

        if (pending.wait_for(deadline) != std::future_status::ready) {
            worker.detach();
            throw std::runtime_error(
                "PublicIpAddress: the public address lookup did not finish within "
                + std::to_string(deadline.count()) + "ms");
        }

        worker.join();
        return pending.get();
    }

    std::vector<std::string>
    public_addresses_from(const std::vector<std::string>& interface_addresses,
                          const IpifyFetch& fetch,
                          std::chrono::milliseconds ipify_deadline)
    {
        std::vector<std::string> public_addresses;
        bool has_ipv4 = false;
        std::set<std::string> seen;

        for (const std::string& text : interface_addresses) {
            boost::system::error_code ec;
            const boost::asio::ip::address addr = boost::asio::ip::make_address(text, ec);
            if (ec)
                continue;                   // not an IP address; ignore
            if (!is_public_address(addr))
                continue;
            if (!seen.insert(text).second)
                continue;                   // duplicate; keep the first occurrence
            public_addresses.push_back(text);
            if (addr.is_v4())
                has_ipv4 = true;
        }

        if (!has_ipv4)
            public_addresses.push_back(fetch_with_deadline(fetch, ipify_deadline));

        return public_addresses;
    }

    IrcIdentity
    irc_identity_from_address(const boost::asio::ip::address& address,
                              uint16_t port,
                              const std::string& prefix)
    {
        // The value base64url-encoded is the address bytes in network byte
        // order followed by the 16-bit port in network byte order: 6 bytes for
        // IPv4, 18 for IPv6.
        std::vector<uint8_t> bytes;
        const uint8_t port_hi = static_cast<uint8_t>(port >> 8);
        const uint8_t port_lo = static_cast<uint8_t>(port & 0xff);

        if (address.is_v4()) {
            const boost::asio::ip::address_v4::bytes_type ip = address.to_v4().to_bytes();
            bytes.assign(ip.begin(), ip.end());
        } else if (address.is_v6()) {
            const boost::asio::ip::address_v6::bytes_type ip = address.to_v6().to_bytes();
            bytes.assign(ip.begin(), ip.end());
        } else {
            throw std::invalid_argument(
                "irc_identity_from_address: address is neither IPv4 nor IPv6");
        }
        bytes.push_back(port_hi);
        bytes.push_back(port_lo);

        const std::string full = Base64::encode_urlsafe(bytes);

        IrcIdentity identity;
        identity.nick = prefix + full;
        if (address.is_v4()) {
            // The username is the same address+port value as the nick body.
            identity.username = full;
        } else {
            // IPv6: the username covers only the least-significant 32 bits of
            // the address plus the port: the last 4 address bytes, then the 2
            // port bytes.
            const std::vector<uint8_t> short_bytes(bytes.end() - 6, bytes.end());
            identity.username = Base64::encode_urlsafe(short_bytes);
        }
        return identity;
    }

    Peer
    irc_peer_from_nick(const std::string& nick,
                       const std::string& prefix)
    {
        if (prefix.empty() || nick.size() < prefix.size() ||
            nick.compare(0, prefix.size(), prefix) != 0) {
            throw std::invalid_argument(
                "irc_peer_from_nick: nick \"" + nick +
                "\" has no \"" + prefix + "\" discovery prefix");
        }

        // The body is the same base64url string irc_identity_from_address
        // encoded.
        std::vector<uint8_t> bytes;
        try {
            bytes = Base64::decode(nick.substr(prefix.size()));
        } catch (const std::invalid_argument& e) {
            throw std::invalid_argument("irc_peer_from_nick: nick \"" + nick +
                                        "\" is not valid base64url: " +
                                        e.what());
        }

        // The encoded value is the address bytes in network byte order followed
        // by the 16-bit port in network byte order: 6 bytes for IPv4, 18 for
        // IPv6.
        if (bytes.size() != 6 && bytes.size() != 18) {
            throw std::invalid_argument(
                "irc_peer_from_nick: nick \"" + nick + "\" decodes to " +
                std::to_string(bytes.size()) +
                " bytes; expected 6 (IPv4 + port) or 18 (IPv6 + port)");
        }

        const uint16_t port =
            (static_cast<uint16_t>(bytes[bytes.size() - 2]) << 8) |
            static_cast<uint16_t>(bytes[bytes.size() - 1]);

        // Port 0 is not a port anything can be reached on, so a nick that
        // advertises it does not name a peer: it is refused as malformed, the
        // same way parse_advertise_addr() rejects "address:0".  A peer cached
        // with it could never be connected to.
        if (port == 0) {
            throw std::invalid_argument(
                "irc_peer_from_nick: nick \"" + nick +
                "\" decodes to port 0; a peer port must be 1-65535");
        }

        Peer peer;
        peer.port = port;
        if (bytes.size() == 6) {
            boost::asio::ip::address_v4::bytes_type addr{};
            std::copy(bytes.begin(), bytes.begin() + 4, addr.begin());
            peer.address = boost::asio::ip::address_v4(addr);
        } else {
            boost::asio::ip::address_v6::bytes_type addr{};
            std::copy(bytes.begin(), bytes.begin() + 16, addr.begin());
            peer.address = boost::asio::ip::address_v6(addr);
        }
        return peer;
    }

    std::optional<Peer>
    parse_advertise_addr(const std::string& text)
    {
        // Split into host and port.  IPv6 literals must be bracketed,
        // "[host]:port"; anything else splits on the last ':'.
        std::string host;
        std::string port_text;
        if (!text.empty() && text[0] == '[') {
            const std::string::size_type close = text.find(']');
            if (close == std::string::npos || close + 1 >= text.size() ||
                text[close + 1] != ':')
                return std::nullopt;
            host = text.substr(1, close - 1);
            port_text = text.substr(close + 2);
        } else {
            const std::string::size_type colon = text.rfind(':');
            if (colon == std::string::npos)
                return std::nullopt;
            host = text.substr(0, colon);
            // A host containing ':' was an unbracketed IPv6 literal like
            // "2001:db8::1:16230"; its colons are ambiguous with the port
            // separator, so it is rejected outright.  (Bracketed IPv6 hosts
            // legitimately contain colons and are handled by the branch above.)
            if (host.find(':') != std::string::npos)
                return std::nullopt;
            port_text = text.substr(colon + 1);
        }

        if (host.empty())
            return std::nullopt;

        boost::system::error_code ec;
        const boost::asio::ip::address address =
            boost::asio::ip::make_address(host, ec);
        if (ec)
            return std::nullopt;

        // The port is a decimal number in 1..65535.  Accumulate into an
        // unsigned long so an intermediate cannot wrap, and bail the moment it
        // exceeds the range.  Any non-digit rejects the whole entry, so
        // trailing junk like "16230 " is rejected too.
        if (port_text.empty())
            return std::nullopt;
        unsigned long port = 0;
        for (char c : port_text) {
            if (c < '0' || c > '9')
                return std::nullopt;
            port = port * 10 + static_cast<unsigned long>(c - '0');
            if (port > 65535)
                return std::nullopt;
        }
        if (port == 0)
            return std::nullopt;

        Peer peer;
        peer.address = address;
        peer.port = static_cast<uint16_t>(port);
        return peer;
    }
}
