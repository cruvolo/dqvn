// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CLIENTCACHE_H
#define DQVN_CLIENTCACHE_H

#include <cstdint>
#include <functional>
#include <optional>
#include <map>
#include <string>

namespace dqvn
{
    // Persisted fields for one known client.  Stored in client-info.json and
    // written on first contact (TOFU -- Trust On First Use).  Once pubkey is
    // stored it is never changed; a client reconnecting with a different pubkey
    // is a TOFU violation and the entry is left untouched.
    struct ClientInfo {
        std::string id;
        std::string pubkey;          // PEM-encoded public key
        std::string lastAddress;     // last seen IP address string
        int64_t lastMessage = 0;     // unix timestamp of last message
    };

    // A persisted cache of known clients, keyed by network name so the
    // "main" and "test" networks carry independent client sets.  The cache is
    // stored on disk as one JSON document:
    //
    //   {
    //     "main": [
    //       { "id": "c_abc123", "pubkey": "-----BEGIN PUBLIC KEY-----\n...",
    //         "lastAddress": "192.168.1.42", "lastMessage": 1700000000 }
    //     ],
    //     "test": [ ... ]
    //   }
    //
    // TOFU semantics: once a client's public key is stored, it is never
    // overwritten.  add() only inserts a *new* entry (first use) and returns
    // false when the id already exists.  update_last_seen() modifies the
    // address and timestamp on an existing entry after the caller has verified
    // the pubkey matches.  A missing or corrupt file is handled gracefully:
    // loading must never prevent the node from starting.
    class ClientCache
    {
    public:
        // Filename of the client cache, client-info.json in the platform
        // configuration directory (dqvn::Platform::config_directory()).
        static std::string cache_path();

        // Load the cache from `path`, or from cache_path() if omitted.  With
        // `save_interval_seconds` 0 (the default) every change is written to
        // disk at once.  A caller that mutates the cache in bursts -- the node,
        // whose update_last_message() runs for every message on a client
        // connection -- passes a positive interval instead: a change arriving
        // sooner than that after the previous write only marks the cache dirty,
        // and the next change past the interval, a save(), or destruction
        // performs the single write covering all of them.  A pending write is
        // flushed by the destructor, so a clean shutdown always persists the
        // latest state.
        explicit ClientCache(const std::string& path = cache_path(),
                             int save_interval_seconds = 0);

        // Flush any pending coalesced write, then release the cache.
        ~ClientCache();

        // Look up a client by id in `network`.  Returns the ClientInfo when
        // found, or nullopt when not known.
        std::optional<ClientInfo> client_info(const std::string& network,
                                              const std::string& id) const;

        // Return the cached client whose public key has `fingerprint` (the
        // wire fingerprint of the key), or nullopt.  Entries whose pubkey is
        // empty or cannot be parsed are skipped.
        std::optional<ClientInfo> client_by_fingerprint(
            const std::string& network,
            const std::string& fingerprint) const;

        // True when the client `id` is cached for `network`.
        bool has(const std::string& network, const std::string& id) const;

        // Every client cached for `network`, keyed by id, or an empty map when
        // the network has none.  This is the enumeration the startup key cache
        // priming walks; client_info() remains the single-id lookup.
        std::map<std::string, ClientInfo> clients(const std::string& network) const;

        // Insert a new client entry for `network`.  Returns true and writes
        // the cache to disk when the id is new; returns false and writes
        // nothing when the id already exists (never overwrites pubkey -- this
        // is the TOFU invariant).
        bool add(const std::string& network, const ClientInfo& info);

        // Pin the public key for a cached client that does not have one yet.
        // TOFU: once a key is stored it is never replaced, so this returns
        // false and writes nothing when the client already carries a key
        // (matching or not -- a mismatch is the caller's to reject), and false
        // when the id is not cached at all.  Returns true and persists the key
        // only when it was learned for the first time.  Used to repair an entry
        // cached before a key was known: an entry left empty by a hello that
        // was accepted without proving its key is filled in by the first
        // validated hello, so an already-poisoned cache can recover.
        bool set_pubkey(const std::string& network,
                        const std::string& id,
                        const std::string& pubkey);

        // Clear the pinned public key for `id` while keeping the client entry,
        // used when a key obtained from a response fails validation (T57a3).
        // Returns true when a key was present and cleared.
        bool clear_pubkey(const std::string& network, const std::string& id);

        // Invoked when a public key is newly stored for a client, from a
        // keyResp_v1, a client hello, or discovery.  Used to wake key queries
        // waiting on the key.
        using KeyAddedCallback = std::function<void(const std::string& id,
                                                    const std::string& fingerprint)>;
        void set_key_added_callback(KeyAddedCallback cb);

        // Update the lastAddress and lastMessage fields on an existing entry
        // for `network` and `id`.  The caller must already have verified that
        // the client's pubkey matches the stored value.  Does nothing when the
        // id is not cached (logs a warning).  Persists the change on the save
        // interval (see save()).
        void update_last_seen(const std::string& network,
                              const std::string& id,
                              const std::string& address,
                              int64_t ts);

        // Update only the lastMessage timestamp on an existing entry, without
        // rewriting the address.  Does nothing when the id is not cached (logs
        // a warning).  Persists the change on the save interval (see save()).
        void update_last_message(const std::string& network,
                                 const std::string& id,
                                 int64_t ts);

        // Remove the client `id` from `network`.  Returns true and writes the
        // cache to disk when the client was present; returns false and writes
        // nothing when it was not.
        bool remove(const std::string& network, const std::string& id);

        // The total number of cached clients across all networks.
        std::size_t size() const;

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

    private:
        void load();

        // Persist the change a mutator just made, subject to the save interval:
        // an immediate write when the interval is 0 or enough time has passed,
        // otherwise a dirty mark that the next call past the interval, save(),
        // or the destructor turns into one write.  Never throws.
        void request_save() const;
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
        // network -> id -> ClientInfo
        std::map<std::string, std::map<std::string, ClientInfo>> clients_;
        KeyAddedCallback key_added_callback_;
    };

} // namespace dqvn

#endif
