// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_PEER_H
#define DQVN_PEER_H

#include <cstdint>

#include <boost/asio/ip/address.hpp>

namespace dqvn
{
    // A node or client may connect to: an IP address (IPv4 or IPv6) and a TCP
    // port.  This is the shared address:port pair every peer source produces
    // and consumes: the peer cache keys its per-network sets on it, the IRC
    // discovery nick decoder (irc_peer_from_nick) returns it, and
    // parse_advertise_addr parses configured "address:port" entries into it.
    // Two Peers are equal when both the address and the port match; the strict
    // weak ordering (address, then port) makes a set of peers deterministic
    // and deduplicates automatically via std::set.
    struct Peer
    {
        boost::asio::ip::address address;
        uint16_t port = 0;
    };

    inline bool
    operator==(const Peer& a, const Peer& b)
    {
        return a.address == b.address && a.port == b.port;
    }

    inline bool
    operator!=(const Peer& a, const Peer& b)
    {
        return !(a == b);
    }

    inline bool
    operator<(const Peer& a, const Peer& b)
    {
        if (a.address != b.address)
            return a.address < b.address;
        return a.port < b.port;
    }
}

#endif
