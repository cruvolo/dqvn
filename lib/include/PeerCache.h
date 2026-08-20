// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_PEERCACHE_H
#define DQVN_PEERCACHE_H

#include <boost/asio/ip/address.hpp>

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>

namespace dqvn
{
    // A peer the node or client may connect to: an IP address (IPv4 or IPv6)
    // and a TCP port.  Two Peers are equal when both the address and the port
    // match; the strict weak ordering (address, then port) makes a set of
    // peers deterministic and deduplicates automatically via std::set.
    struct Peer
    {
        boost::asio::ip::address address;
        uint16_t port = 0;
    };

    bool operator==(const Peer& a, const Peer& b);
    bool operator!=(const Peer& a, const Peer& b);
    bool operator<(const Peer& a, const Peer& b);

    // A persisted cache of peers to connect to, keyed by network name so the
    // "main" and "test" networks carry independent peer sets.  The cache is
    // stored on disk as one JSON document:
    //
    //   {
    //     "main": [ { "address": "159.203.162.152", "port": 16240 }, ... ],
    //     "test": [ { "address": "2001:470:1f07:152c::2", "port": 16230 } ]
    //   }
    //
    // The document is rewritten on every change (an add()/remove() that
    // actually modifies a set) and read back at startup.  add() is the single
    // insertion API every population source feeds: IRC discovery, DNS seeding,
    // and peer exchange.  It deduplicates: adding a peer that is already
    // present returns false and does not touch the file.
    //
    // The cache is derived state, never operator-authored configuration, so a
    // missing file is an empty cache and a corrupt file is skipped with a
    // warning: loading must never prevent the node or client from starting.
    class PeerCache
    {
    public:
        // Filename of the peer cache, peer-cache.json in the platform
        // configuration directory (dqvn::Platform::config_directory()).
        static std::string cache_path();

        // Load the cache from `path`, or from cache_path() if omitted.
        explicit PeerCache(const std::string& path = cache_path());

        // The peers cached for `network`, or an empty set when the network has
        // none.
        std::set<Peer> peers(const std::string& network) const;

        // True when `peer` is cached for `network`.
        bool contains(const std::string& network, const Peer& peer) const;

        // The total number of cached peers across all networks.
        std::size_t size() const;

        // Add `peer` to `network`'s set.  Returns true and writes the cache to
        // disk when the peer is new; returns false and writes nothing when it
        // is already present (deduplicated).
        bool add(const std::string& network, const Peer& peer);

        // Parse `address` (a bracketed IPv6 literal such as "[::1]" is
        // accepted) and add it.  Throws std::invalid_argument for an
        // unparseable address.
        bool add(const std::string& network, const std::string& address,
                 uint16_t port);

        // Remove `peer` from `network`'s set.  Returns true and writes the
        // cache to disk when the peer was present; returns false and writes
        // nothing when it was not.  A network whose set empties is dropped.
        bool remove(const std::string& network, const Peer& peer);

        // Write the cache to disk.  Called automatically by add()/remove() on
        // change; public so callers can force a save (e.g. at shutdown).
        void save() const;

    private:
        void load();

        std::string path_;
        std::map<std::string, std::set<Peer>> peers_;
    };
}

#endif
