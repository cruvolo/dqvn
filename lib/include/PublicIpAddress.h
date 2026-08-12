// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_PUBLICIPADDRESS_H
#define DQVN_PUBLICIPADDRESS_H

#include <functional>
#include <string>
#include <vector>

#include <boost/asio/ip/address.hpp>

namespace dqvn
{
    // The function used when a host has no public IPv4 address on any
    // interface: query the external service http://api.ipify.org/ for the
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
    // service http://api.ipify.org/ over IPv4, and return it as a string.
    // Throws std::runtime_error if the query fails or returns something
    // that is not a public IPv4 address.
    std::string fetch_public_ipv4();

    // Select the publicly routable addresses from `interface_addresses` (the
    // addresses configured on the host's interfaces), preserving input order
    // and dropping duplicates.  If the result contains no IPv4 address, the
    // ipify lookup (`fetch`, defaulting to a live query of api.ipify.org)
    // runs and its result is appended, so on success the result always
    // contains a public IPv4 address.  Throws std::runtime_error if the
    // fallback is needed and fails.
    std::vector<std::string> public_addresses_from(
        const std::vector<std::string>& interface_addresses,
        const IpifyFetch& fetch = fetch_public_ipv4);

    // Extract the IPv4 address from the body of an api.ipify.org response.
    // Boost.Beast has already stripped the HTTP header block by the time this
    // is called.  Throws std::invalid_argument if the body is not a bare IPv4
    // address (surrounding whitespace is tolerated).  Exposed separately from
    // fetch_public_ipv4() so the parsing can be unit-tested without the
    // network.
    std::string parse_ipify_response(const std::string& body);
}

#endif
