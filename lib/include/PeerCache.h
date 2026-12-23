// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_PEERCACHE_H
#define DQVN_PEERCACHE_H

#include "Peer.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace dqvn
{
    // Mutable metadata tracked alongside each cached peer: connectivity counters
    // (updated at runtime as the node attempts and establishes connections) and
    // identity fields (discovered and set during peer exchange).  Default values
    // represent "unknown" or "never", so every field is optional on disk and
    // omitted from serialization when empty/zero.
    struct PeerInfo {
        int64_t lastAttempt = 0;          // unix timestamp of most recent attempt
        int64_t lastConnect = 0;          // unix timestamp of most recent connect
        int64_t nextRetryAt = 0;          // unix time before which the peer is not retried
        int connectAttemptCount = 0;      // consecutive attempts since last successful connect
        int connectSuccessCount = 0;
        std::string id;                   // peer identity string
        std::string pubkey;               // PEM-encoded public key
        std::string userAgent;            // user agent string from hello
        std::string comment;              // freeform comment
        bool self = false;                // true when this peer is the local node itself
    };

    // Seconds to wait after `attempt_count` consecutive failed attempts before a
    // peer becomes connectable again.  Exponential, with the exponent capped so
    // the delay stays bounded (and the shift cannot overflow): the first retry
    // waits one base interval, and each further failure doubles it up to a fixed
    // ceiling.  Returns 0 for attempt_count <= 0 (due immediately), so a
    // never-attempted peer never waits.
    int64_t retry_backoff_seconds(int attempt_count);

    // A persisted cache of peers to connect to, keyed by network name so the
    // "main" and "test" networks carry independent peer sets.  The cache is
    // stored on disk as one JSON document:
    //
    //   {
    //     "main": [ { "address": "159.203.162.152", "port": 16240, ... }, ... ],
    //     "test": [ { "address": "2001:470:1f07:152c::2", "port": 16230 } ]
    //   }
    //
    // Each peer entry carries a fixed address+port identity (the set key) plus
    // optional connectivity and identity metadata (PeerInfo).  Old-format files
    // without the metadata fields load without error -- missing fields default
    // to zero/empty.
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

        // Load the cache from `path`, or from cache_path() if omitted.  With
        // `save_interval_seconds` 0 (the default) every change is written to
        // disk at once.  A caller that mutates the cache in bursts -- the node,
        // whose discovery-response and per-message paths touch many entries in
        // a row -- passes a positive interval instead: a change arriving sooner
        // than that after the previous write only marks the cache dirty, and
        // the next change past the interval, a save(), or destruction performs
        // the single write covering all of them.  A pending write is flushed by
        // the destructor, so a clean shutdown always persists the latest state.
        explicit PeerCache(const std::string& path = cache_path(),
                           int save_interval_seconds = 0);

        // Flush any pending coalesced write, then release the cache.
        ~PeerCache();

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

        // Add `peer` to `network` and merge the identity fields learned for it
        // from a peer exchange (a nodeDiscoveryResp_v1 entry, for example).  A
        // peer cached from a bare address -- an IRC nick, a DNS seed, a
        // fallback seed -- carries no identity at all, and this is how such an
        // entry acquires the id and key that a later dial holds the peer at
        // that address to.  An address already cached is updated in place, so
        // nothing already known is lost.
        //
        // The merge only ever fills fields in, never replaces them: the id and
        // the public key are pinned on first use (TOFU), and the descriptive
        // fields (userAgent, comment) are set only when the entry has none.
        // A value that contradicts what the cache already holds -- a different
        // id for an address already identified, or a key that disagrees with
        // the one pinned for the id -- is a conflicting claim rather than an
        // update: it is logged at warning level and left unapplied.
        //
        // Returns true when the cache changed.
        bool add_with_identity(const std::string& network,
                               const Peer& peer,
                               const std::string& id,
                               const std::string& pubkey,
                               const std::string& userAgent,
                               const std::string& comment);

        // Remove `peer` from `network`'s set.  Returns true and writes the
        // cache to disk when the peer was present; returns false and writes
        // nothing when it was not.  A network whose set empties is dropped.
        bool remove(const std::string& network, const Peer& peer);

        // Peers and their metadata cached for `network`, or an empty map when
        // the network has none.
        std::map<Peer, PeerInfo> peers_with_info(const std::string& network) const;

        // Return the PeerInfo for `peer` in `network`, or nullopt when the
        // peer is not cached.
        std::optional<PeerInfo> peer_info(const std::string& network,
                                          const Peer& peer) const;

        // Record a connection attempt: increments connectAttemptCount, updates
        // lastAttempt to now, and sets nextRetryAt to lastAttempt plus the
        // backoff for the new attempt count (see retry_backoff_seconds) so a
        // peer that keeps failing is retried less often but never permanently
        // excluded.  Creates the peer with default info if not already cached.
        // Persists the change on the save interval (see save()).
        void record_attempt(const std::string& network, const Peer& peer);

        // Record a successful connection: increments connectSuccessCount and
        // updates both lastAttempt and lastConnect to now.  A success resets
        // the failure counter (connectAttemptCount) and clears nextRetryAt, so
        // the next attempt starts from the shortest backoff again.  Creates the
        // peer with default info if not already cached.  Persists the change
        // on the save interval (see save()).
        void record_connect(const std::string& network, const Peer& peer);

        // Set identity fields for `peer` in `network`.  Creates the peer with
        // default info if not already cached.  Persists the change on the
        // save interval (see save()).
        void set_peer_id(const std::string& network, const Peer& peer,
                         const std::string& id);
        void set_peer_pubkey(const std::string& network, const Peer& peer,
                             const std::string& pubkey);
        void set_peer_userAgent(const std::string& network, const Peer& peer,
                                const std::string& userAgent);

        // Mark (or unmark) `peer` as the local node itself.  A self peer is
        // never dialed: PeerSelection skips it and the node's outbound filter
        // rejects it, while the entry (with its identity) stays in the cache
        // and is still shared in nodeDiscoveryResp.  Creates the peer with
        // default info if not already cached.  Persists the change on the
        // save interval (see save()); a call that does not change the flag
        // writes nothing.
        void set_peer_self(const std::string& network, const Peer& peer,
                           bool self);
        void set_peer_comment(const std::string& network, const Peer& peer,
                              const std::string& comment);

        // Write the cache to disk, immediately and regardless of the save
        // interval.  This is the forcing form of the coalescing described on
        // the constructor; the mutators above call it indirectly through
        // request_save().  Public so callers can force a save (e.g. at
        // shutdown), where "immediately" matters: an operator asking the node
        // to exit should not have to wait out the interval.
        //
        // Persistence is best-effort and never throws.  The in-memory cache is
        // authoritative: a write that fails (a full or read-only directory, a
        // rename that cannot complete) is logged as a warning, the change stays
        // pending so a later save retries it, and callers carry on with the
        // state they already hold.  Nothing here can stop the node or client.
        void save() const;

        // Add an identity-only record (no address/port known yet) to
        // `network`'s set.  `id` must not be empty.  Returns true and writes
        // the cache to disk when the identity is new; returns false and writes
        // nothing when it is already present (deduplicated by id).
        bool add_identity(const std::string& network, const std::string& id,
                          const std::string& pubkey = "",
                          const std::string& userAgent = "",
                          const std::string& comment = "");

        // True when an identity with `id` is cached for `network`.
        bool has_identity(const std::string& network,
                          const std::string& id) const;

        // Return the PeerInfo for identity `id` in `network`, or nullopt: the
        // identity-only record when there is one, otherwise an address-keyed
        // peer that carries the id.  An id reachable at several addresses
        // answers with its lowest address, so the result does not depend on the
        // order the addresses were cached in.
        std::optional<PeerInfo> identity_info(const std::string& network,
                                              const std::string& id) const;

        // Return the cached identity whose public key has `fingerprint` (the
        // wire fingerprint of the key), or nullopt.  Entries whose pubkey is
        // empty or cannot be parsed are skipped.
        std::optional<PeerInfo> identity_by_fingerprint(
            const std::string& network,
            const std::string& fingerprint) const;

        // All identities cached for `network`, keyed by id: the identity-only
        // records plus the address-keyed peers that carry an id.  Each id
        // appears once, reported at its lowest address when the node behind it
        // is reachable at several.
        std::map<std::string, PeerInfo>
        identities(const std::string& network) const;

        // Remove the identity `id` from `network`.  Every form the cache holds
        // the id in goes with it: the identity-only record is dropped, and each
        // address-keyed peer that carries the id keeps its address and port but
        // loses the identity (see demote_identity()).  Returns true and writes
        // the cache to disk when the id was present in either form; returns
        // false and writes nothing when it was not.  A network whose identity
        // set empties is dropped.
        bool remove_identity(const std::string& network,
                             const std::string& id);

        // Remove the identity `id` from `network` while keeping the address(es) it
        // was cached under: the peers stay dialable, but their id and public key
        // are forgotten.  Used when a cached key is present but cannot be
        // parsed -- the key is corrupt state, yet the address is still useful.
        // An id can be reachable at several addresses, so every one of them is
        // demoted together.  For an identity-only record (no address known)
        // this is the same as remove_identity().  Returns true and writes the
        // cache to disk when the identity was present; false and no write when
        // it was not.
        bool demote_identity(const std::string& network, const std::string& id);

        // Update the descriptive identity fields (userAgent and comment) on a
        // cached identity, either an identity-only record or an address-keyed
        // peer that carries this id.  These fields describe the component and
        // may change between connections, so unlike pubkey they are refreshed
        // on every hello.  An empty argument leaves the stored value alone.
        // Does nothing when the id is not cached.  Persists the change on the
        // save interval (see save()).
        void set_identity_userAgent(const std::string& network,
                                    const std::string& id,
                                    const std::string& userAgent);
        void set_identity_comment(const std::string& network,
                                  const std::string& id,
                                  const std::string& comment);

        // Pin the public key for a cached identity that does not have one yet.
        // TOFU: once a key is stored it is never replaced, so this returns
        // false and writes nothing when the identity already carries a key
        // (matching or not -- a mismatch is the caller's to reject), and false
        // when the id is not cached at all.  Returns true and persists the key
        // only when it was learned for the first time.  Used for a node
        // identity whose key was never learned, e.g. one cached from a
        // discovery response that carried no publicKey.
        bool set_identity_pubkey(const std::string& network,
                                 const std::string& id,
                                 const std::string& pubkey);

        // Clear the pinned public key for `id` while keeping its id and any
        // addresses, used when a key obtained from a response fails
        // validation (T57a3).  Returns true when a key was present and cleared.
        bool clear_identity_pubkey(const std::string& network,
                                   const std::string& id);

        // Invoked when a public key is newly stored for an identity, whether
        // from a keyResp_v1, a hello, or peer discovery.  `id` may be empty for
        // a key stored on an anonymous peer; `fingerprint` is always the wire
        // fingerprint of `pubkey`.  Used to wake key queries waiting on the
        // key.
        using KeyAddedCallback = std::function<void(const std::string& id,
                                                    const std::string& fingerprint)>;
        void set_key_added_callback(KeyAddedCallback cb);

    private:
        void load();

        // Persist the change a mutator just made, subject to the save interval:
        // an immediate write when the interval is 0 or enough time has passed,
        // otherwise a dirty mark that the next call past the interval, save(),
        // or the destructor turns into one write.  Never throws.
        void request_save() const;

        // Look up or create the PeerInfo for `peer` in `network`.  Returns a
        // mutable reference so callers can update fields inline.  Shared by
        // set_peer_id(), set_peer_pubkey(), set_peer_comment(),
        // record_attempt(), and record_connect() to eliminate duplicated
        // lookup-or-insert boilerplate.
        PeerInfo& peer_info_ref(const std::string& network, const Peer& peer);

        // The PeerInfo for `peer` in `network`, or nullptr when the peer is not
        // cached.  Unlike peer_info_ref() this never inserts, so a setter can
        // use it to tell "already holds this value" (nothing to do) from "not
        // cached yet" (the entry has to be created whatever the value), and
        // skip the write when the value is unchanged.
        PeerInfo* cached_peer_info(const std::string& network,
                                   const Peer& peer);

        // Reverse-index maintenance, shared by set_peer_id(), remove(),
        // remove_identity() and demote_identity().  index_peer_id() adds the
        // (id, peer) binding; unindex_peer_id() drops this peer's own binding
        // to the id, leaves another address that carries the same id alone, and
        // erases the id (and the network) key when nothing is left bound to it,
        // so the index never holds an empty entry.
        void index_peer_id(const std::string& network, const std::string& id,
                           const Peer& key);
        void unindex_peer_id(const std::string& network, const std::string& id,
                             const Peer& key);

        // The peer the reverse index holds for `id` in `network`, or nullptr
        // when the id is not indexed.  An id reachable at several addresses is
        // answered by its lowest address, so the answer does not depend on the
        // order the addresses were cached in.
        const Peer* indexed_peer(const std::string& network,
                                 const std::string& id) const;

        // Forget `id` at every address that carries it: clear the identity
        // fields of each address-keyed peer bound to the id (keeping the
        // address, as demote_identity() does) and drop all of the id's index
        // entries.  Returns the number of peers demoted.  Every address of an id
        // is demoted together, or one would be left carrying an id the index no
        // longer holds.
        std::size_t demote_indexed_peers(const std::string& network,
                                         const std::string& id);

        // Look up the PeerInfo for identity `id` without copying it: an
        // identity-only record first, then an address-keyed peer carrying the
        // id.  Returns nullptr when the id is not cached.  Shared by the
        // set_identity_*() updaters.
        PeerInfo* identity_info_ref(const std::string& network,
                                    const std::string& id);

        void notify_key_added(const std::string& id, const std::string& pubkey);

        std::string path_;
        // Minimum seconds between coalesced writes; 0 writes every change at
        // once.  Set once by the constructor and never changed afterwards.
        const int save_interval_seconds_ = 0;
        // Unix time one write is next allowed.  next_save_at_ <= 0 means "write
        // on the next change".
        mutable int64_t next_save_at_ = 0;
        // True when a change is waiting for the next allowed write.  Mutable
        // because request_save() is const, and it is the const save() that
        // clears the flag once the write lands.
        mutable bool dirty_ = false;
        // True once a save() has failed, so the failure is reported once rather
        // than on every mutation; cleared when a save() succeeds again.
        // Mutable because save() is const.
        mutable bool save_failed_ = false;
        std::map<std::string, std::map<Peer, PeerInfo>> peers_;
        // Identity-only records keyed by (network, node id).  These nodes are
        // known (id, pubkey, comment) but have no reachable address yet --
        // the NodeHello had an empty listeningOn field.  They serialize into
        // the same JSON array as peer entries (with "address": null,
        // "port": null).
        std::map<std::string, std::map<std::string, PeerInfo>> identities_;
        // Reverse index: (network, id) -> the address-keyed peers that carry
        // that id.  One id can be reachable at several addresses -- a node
        // advertises one listening address per public address it has, and
        // nodeDiscoveryResp names the same id for each -- so an id maps to a
        // set, never to a single peer.  Allows identity lookups (has_identity,
        // identity_info, identities) to find address-keyed peers by id as well.
        // Populated during load() and whenever set_peer_id() assigns a
        // non-empty id; a peer's own binding is dropped by remove() and
        // set_peer_id() without disturbing another address carrying the id.
        std::map<std::string, std::map<std::string, std::set<Peer>>> id_to_peer_;
        KeyAddedCallback key_added_callback_;
    };

    // Add the peers encoded by a channel's IRC discovery nick list to `cache`
    // under `network`.  A nick without the `node_prefix` discovery prefix is
    // ignored (the channel holds ordinary users too) and a malformed discovery
    // nick is skipped with a warning.  When `ignore_self` is true, a peer whose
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
                              const std::vector<Peer>& self_identities,
                              const std::string& node_prefix);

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
    // When `self_identities` is non-empty, a resolved address whose (address,
    // port) matches one of them is skipped: that is this node's own listening
    // identity, which it must not cache as a peer.  The client passes an empty
    // list (a co-located node is a valid target for it).
    std::size_t add_dns_peers(PeerCache& cache,
                              const std::string& network,
                              const std::string& hostname,
                              uint16_t port,
                              const std::vector<Peer>& self_identities = {});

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
    // As with add_dns_peers(), a seed whose (address, port) matches one of
    // `self_identities` is this node's own advertised identity and is skipped.
    std::size_t add_fallback_seeds(PeerCache& cache,
                                   const std::string& network,
                                   const std::vector<std::string>& seeds,
                                   const std::vector<Peer>& self_identities = {});

    // Convenience: run DNS seeding (when `dns_hostname` is non-empty) and
    // fallback seeding (when `fallback_seeds` is non-empty) in a single call,
    // both best-effort and error-safe.  Each underlying function handles its
    // own errors (unreachable resolver, malformed seed -- logged as a warning)
    // and peers are inserted through PeerCache::add(), whose write to disk is
    // best-effort and never throws (see save()).  No failure here is reported
    // by throwing, so a caller starting a node or client needs no try/catch and
    // no seeding problem can keep it from running.  Returns the total number of
    // peers newly added by both methods.
    std::size_t seed_peers(PeerCache& cache,
                           const std::string& network,
                           const std::string& dns_hostname,
                           uint16_t dns_port,
                           const std::vector<std::string>& fallback_seeds,
                           const std::vector<Peer>& self_identities = {});
}

#endif
