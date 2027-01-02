// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_PUBLICIPADDRESS_H
#define DQVN_PUBLICIPADDRESS_H

#include "Peer.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <boost/asio/ip/address.hpp>

namespace dqvn
{
    // The function used when a host has no public IPv4 address on any
    // interface: query the external service https://api.ipify.org/ for the
    // address the outside world sees and return it as a string.  Declared as
    // a type so public_addresses_from() can be tested with a stub, keeping
    // the network-dependent lookup out of the unit tests.
    using IpifyFetch = std::function<std::string()>;

    // True if the address is globally routable on the public internet: not
    // private (RFC 1918 or carrier-grade NAT), not link-local, not loopback,
    // not multicast, and not in a range that is by definition non-routable
    // (documentation, benchmarking, ORCHID, discard-only, and so on).  See
    // the implementations for the exact ranges excluded.
    bool is_public_ipv4(const boost::asio::ip::address_v4& addr);
    bool is_public_ipv6(const boost::asio::ip::address_v6& addr);
    bool is_public_address(const boost::asio::ip::address& addr);

    // True if `address` falls inside the IPv4 or IPv6 network described by
    // `cidr`, a CIDR string such as "10.0.0.0/8" or "fe80::/64".  The base
    // address of the range and `address` must be the same address family, or
    // the match is reported false.  Throws std::invalid_argument if `cidr` is
    // malformed: no "/prefix", an unparseable base address, or a prefix
    // length outside the family's range (0-32 for IPv4, 0-128 for IPv6).
    bool address_in_range(const boost::asio::ip::address& address,
                          const std::string& cidr);

    // Determine the host's public IPv4 address by querying the external
    // service https://api.ipify.org/ over HTTPS, and return it as a string.
    // Throws std::runtime_error if the query fails or returns something
    // that is not a public IPv4 address.
    std::string fetch_public_ipv4();

    // Deadline applied to the ipify lookup.  The lookup is a DNS resolution
    // followed by a TLS handshake and an HTTPS GET, and it runs on the
    // caller's thread -- the node's only thread -- so a host whose DNS is slow
    // or unreachable would otherwise hold startup up for as long as the
    // resolver takes, and a signal could not interrupt a thread blocked there.
    // Past the deadline the lookup is abandoned and reported as a failure,
    // exactly as a lookup error is.
    inline constexpr std::chrono::milliseconds kIpifyFetchDeadline{3000};

    // Select the publicly routable addresses from `interface_addresses` (the
    // addresses configured on the host's interfaces), preserving input order
    // and dropping duplicates.  If the result contains no IPv4 address, the
    // ipify lookup (`fetch`, defaulting to a live query of api.ipify.org)
    // runs and its result is appended, so on success the result always
    // contains a public IPv4 address.  The lookup is bounded by
    // `ipify_deadline`.  Throws std::runtime_error if the fallback is needed
    // and fails or does not finish in time.
    std::vector<std::string> public_addresses_from(
        const std::vector<std::string>& interface_addresses,
        const IpifyFetch& fetch = fetch_public_ipv4,
        std::chrono::milliseconds ipify_deadline = kIpifyFetchDeadline);

    // Extract the IPv4 address from the body of an api.ipify.org response.
    // Boost.Beast has already stripped the HTTP header block by the time this
    // is called.  Throws std::invalid_argument if the body is not a bare IPv4
    // address (surrounding whitespace is tolerated).  Exposed separately from
    // fetch_public_ipv4() so the parsing can be unit-tested without the
    // network.
    std::string parse_ipify_response(const std::string& body);

    // The IRC nick and username a node uses on the node-discovery IRC channel.
    // Both derive from the node's public IP address and TCP listening port so
    // a peer that sees the nick can reconstruct the address and connect; see
    // irc_identity_from_address for the exact derivation.
    struct IrcIdentity
    {
        std::string nick;       // "<prefix><base64url(address bytes | port)>"
        std::string username;   // address+port (IPv4) or low 32 bits + port (IPv6)
    };

    // The IRC nick and username for a node at `address` listening on `port`.
    // The nick is `prefix` followed by the base64url encoding (RFC 4648
    // section 5, no padding, as in Base64::encode_urlsafe) of the address
    // bytes in network byte order -- 4 for IPv4, 16 for IPv6 -- appended with
    // the 16-bit port in network byte order.  The username is that same
    // base64url string for IPv4; for IPv6 it is the base64url of only the
    // least-significant 32 bits of the address plus the port, so the username
    // stays short.  For example, with the default prefix "__", the loopback
    // addresses below (not public, but the encoding is the same) yield:
    //
    //     127.0.0.1:16230  -> nick "__fwAAAT9m", username "fwAAAT9m"
    //     [::1]:16230       -> nick "__AAAAAAAAAAAAAAAAAAAAAT9m", username "AAAAAT9m"
    //
    // The node listens on IP_ADDR_ANY by default, so it advertises one identity
    // per public address and starts one IRC client per such identity; call this
    // once per address from public_addresses_from().
    //
    // Throws std::invalid_argument if `address` is neither IPv4 nor IPv6.
    IrcIdentity irc_identity_from_address(const boost::asio::ip::address& address,
                                          uint16_t port,
                                          const std::string& prefix = "__");

    // Decode an IRC discovery nick (see irc_identity_from_address) back into
    // the address and port it advertises, as a dqvn::Peer.  `nick` must carry
    // `prefix`, the remainder must be valid base64url, the decoded bytes must be
    // 6 (IPv4 + port) or 18 (IPv6 + port) in length, and the port they carry
    // must be 1-65535 (port 0 names no reachable peer, and
    // parse_advertise_addr() rejects it for the same reason).  Throws
    // std::invalid_argument if any of those conditions fails.
    Peer irc_peer_from_nick(const std::string& nick,
                            const std::string& prefix = "__");

    // Parse an "address:port" pair as configured in node.advertiseAddr: a bare
    // IPv4 like "1.2.3.4:16230" or a bracketed IPv6 like "[2001::1]:16230".
    // Returns the pair as a dqvn::Peer, or nullopt when the text is not
    // well-formed.  An unbracketed IPv6 literal is rejected: its colons are
    // ambiguous with the port separator.
    std::optional<Peer> parse_advertise_addr(const std::string& text);
}

#endif
