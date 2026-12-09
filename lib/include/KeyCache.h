// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_KEYCACHE_H
#define DQVN_KEYCACHE_H

#include "LruMap.h"

#include <crypto/KeyPair.h>

#include <cstddef>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace dqvn
{
    class ClientCache;
    class PeerCache;

    // A process-wide, in-memory cache of parsed identity keys: a node or
    // client id string maps to the crypto::KeyPair parsed from its public-key
    // PEM.  It is shared by every component and every connection in the
    // process (the node's inbound and outbound sides, its relay path, and the
    // client), so a key is parsed once and then reused wherever it is needed.
    // Nothing here is serialized; the cache is rebuilt at startup from the
    // persisted PeerCache and ClientCache (see prime()).
    //
    // The map is a dqvn::LruMap, so it holds a fixed number of entries chosen
    // by the lruIdCacheSize configuration option and evicts the least recently
    // used entry when it is full.  A successful get() or load() promotes its
    // entry.
    //
    // The cache is a cache, not a trust store.  It never decides that a key is
    // trustworthy: every caller has already established that by the time it
    // asks.  The persisted PeerCache and ClientCache are the trust store
    // (TOFU), and only a key that has passed their checks -- or this
    // component's own key -- is ever put here.  In particular a key presented
    // in an unaccepted hello is parsed by the caller with
    // crypto::KeyPair::load_public_key_pem() and must not be inserted under its
    // claimed id until the hello has been accepted, or a peer that sends a
    // rejected hello could poison the originator-key lookup.  Because callers
    // rely on the cache as their parsed copy, a load() for an id whose PEM
    // differs from the cached one replaces the entry; the caller has already
    // decided the PEM is the authoritative one for that id.
    //
    // The cache is thread-safe: every operation takes an internal mutex, and
    // values are returned as std::shared_ptr so a key stays alive even if its
    // entry is evicted immediately afterwards.  The LruMap itself is not
    // thread-safe, so all access goes through that mutex.
    class KeyCache
    {
    public:
        // The process-wide instance.  Constructed on first use with a capacity
        // of 0 (it caches nothing) until set_capacity() is called from the
        // component's configuration.
        static KeyCache& instance();

        // Set the maximum number of ids retained.  A lower bound evicts the
        // least recently used entries at once; 0 disables the cache.
        void set_capacity(std::size_t capacity);
        std::size_t capacity() const;

        // Entries held now, never more than capacity().
        std::size_t size() const;
        bool empty() const;

        // The parsed key cached for `id`, or nullptr when none is cached.
        // Promotes the entry to most recently used.
        std::shared_ptr<const crypto::KeyPair> get(const std::string& id);

        // Like get(), but does not promote the entry.
        std::shared_ptr<const crypto::KeyPair> peek(const std::string& id) const;

        // Parse `pem` and cache the result for `id`, replacing any entry cached
        // for that id.  The caller has already decided the PEM is the
        // authoritative one for this id.  Throws exactly as
        // crypto::KeyPair::load_public_key_pem() does for a PEM that cannot be
        // parsed.  Returns nullptr for an empty id or PEM.
        std::shared_ptr<const crypto::KeyPair> load(const std::string& id,
                                                    const std::string& pem);

        // Store an already-parsed key for `id`.  `pem` is the PEM this key was
        // parsed from, retained so a later load() can tell a different PEM from
        // the same one.  Does nothing when `id` is empty or `key` is null.
        void put(const std::string& id,
                 const std::string& pem,
                 std::shared_ptr<const crypto::KeyPair> key);

        // Cache the parse of `pem` under `id` only when it is a well-formed key
        // and the id is not already cached with that PEM.  A PEM that does not
        // parse is ignored: this is the best-effort form the persisted caches
        // use when they pin a key, and it must never throw or fail their
        // operation.  An id already cached with a different PEM is left alone;
        // the caller's later load()/put() is what replaces an entry.
        void add_if_valid(const std::string& id, const std::string& pem) noexcept;

        // Remove the entry for `id`, if any.  Used when a persisted cache
        // forgets or demotes an identity.
        void erase(const std::string& id);

        // Remove every entry, keeping the capacity.  Used by tests and by a
        // component that changes network.
        void clear();

        // Populate from the persisted peer cache: the identities cached for
        // `network` that carry a public key, oldest lastConnect first.  A PEM
        // that cannot be parsed is skipped.  The capacity is not changed here;
        // call set_capacity() first.
        void prime(const PeerCache& peers, const std::string& network);

        // Populate from the persisted client cache first, then the peer cache,
        // for `network`.  Loading the clients first makes them the older
        // entries, so when the bound is exceeded it is stale clients that are
        // evicted before stale nodes.  Each cache's entries are inserted oldest
        // recency first, so the most recently used keys are the ones that
        // survive.
        void prime(const ClientCache& clients,
                   const PeerCache& peers,
                   const std::string& network);

    private:
        struct Entry
        {
            std::string pem;
            std::shared_ptr<const crypto::KeyPair> key;
        };

        KeyCache() = default;
        KeyCache(const KeyCache&) = delete;
        KeyCache& operator=(const KeyCache&) = delete;

        // Insert one ordered (id, pem) list, oldest first.  Called with the
        // mutex held.
        void prime_entries(const std::vector<std::pair<std::string,
                                                       std::string>>& entries);

        mutable std::mutex mutex_;
        LruMap<std::string, Entry> map_{0};
    };

} // namespace dqvn

#endif // DQVN_KEYCACHE_H