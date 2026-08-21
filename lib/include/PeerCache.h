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
#include <vector>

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

    // Add the peers encoded by a channel's IRC discovery nick list to `cache`
    // under `network`.  A nick without the "__" discovery prefix is ignored
    // (the channel holds ordinary users too) and a malformed discovery nick is
    // skipped with a warning.  When `ignore_self` is true, a peer whose
    // (address, port) matches one of `self_identities` -- the host's own
    // advertised identities, e.g. the node's advertiseAddr pairs or its public
    // addresses paired with its listening port -- is skipped: that is the
    // node's own advertised identity, and a node never caches itself.  A peer
    // on the same address but a different port, or on a different address, is
    // still a peer.  Callers that want every discovered peer pass `ignore_self`
    // false (the client, for which a co-located node is a valid connection
    // target) and an empty self-identity list.  Each peer kept is logged at
    // info and inserted through PeerCache::add(), so a peer already cached adds
    // nothing and writes nothing.  Returns the number of peers newly added.
    std::size_t add_irc_peers(PeerCache& cache,
                              const std::string& network,
                              const std::vector<std::string>& nicks,
                              bool ignore_self,
                              const std::vector<Peer>& self_identities);

    // Seed `cache` under `network` with every IP address in `hostname`'s DNS
    // A and AAAA records (resolved via Platform::resolve_dns), each paired
    // with `port` -- the network's default node port, so the seeded peers are
    // connectable as-is.  This is how a node or client bootstraps its peer
    // set from the configured network's peerDiscoveryDNS name on startup,
    // before IRC discovery adds peers.  A lookup failure (the seed name does
    // not exist yet, the resolver is unreachable, or the name has no A or
    // AAAA record) is handled gracefully: a warning is logged, the cache is
    // left untouched, and 0 is returned, so a not-yet-created seed host
    // cannot stop the node or client from starting.  Each peer kept is logged
    // at info and inserted through PeerCache::add(), so a peer already cached
    // adds nothing and writes nothing.  Returns the number of peers newly
    // added.
    std::size_t add_dns_peers(PeerCache& cache,
                              const std::string& network,
                              const std::string& hostname,
                              uint16_t port);

    // Seed `cache` under `network` with the configured network's fallbackSeeds
    // entries: each is an "address:port" pair carrying its own port (a bare
    // IPv4 like "159.203.162.152:16230" or a bracketed IPv6 like
    // "[2001:470:1f07:152c::2]:16240"), parsed with parse_advertise_addr.
    // These static seeds bootstrap the peer set alongside add_dns_peers() when
    // IRC discovery has not produced peers yet; unlike DNS seeding the port
    // comes from the seed entry itself, never the network's default node port.
    // A malformed entry (no port, an unbracketed IPv6 literal) is skipped with
    // a warning rather than failing, so a bad seed cannot stop the node or
    // client from starting.  Each peer kept is logged at info and inserted
    // through PeerCache::add(), so a peer already cached adds nothing and
    // writes nothing.  Returns the number of peers newly added.
    std::size_t add_fallback_seeds(PeerCache& cache,
                                   const std::string& network,
                                   const std::vector<std::string>& seeds);
}

#endif
