// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "KeyCache.h"

#include "ClientCache.h"
#include "PeerCache.h"

#include <algorithm>
#include <cstdint>
#include <exception>
#include <utility>
#include <vector>

namespace dqvn
{

namespace
{
    // Parse a public-key PEM into the shared ownership the cache stores.  The
    // algorithm-agnostic loader returns the concrete subclass behind the
    // abstract base; moving the unique_ptr into a shared_ptr lets the parsed
    // key outlive a cache eviction.  Throws exactly as
    // crypto::KeyPair::load_public_key_pem() does.
    std::shared_ptr<const crypto::KeyPair>
    parse_public_key(const std::string& pem)
    {
        std::unique_ptr<crypto::KeyPair> key =
            crypto::KeyPair::load_public_key_pem(pem);
        return std::shared_ptr<const crypto::KeyPair>(std::move(key));
    }
} // namespace

KeyCache&
KeyCache::instance()
{
    // A function-local static is constructed on first use and destroyed at
    // process exit.  It holds only the map, so its destruction order against
    // the rest of the process is immaterial.
    static KeyCache cache;
    return cache;
}

void
KeyCache::set_capacity(std::size_t capacity)
{
    std::lock_guard<std::mutex> lock(mutex_);
    map_.set_capacity(capacity);
}

std::size_t
KeyCache::capacity() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return map_.capacity();
}

std::size_t
KeyCache::size() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return map_.size();
}

bool
KeyCache::empty() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return map_.empty();
}

std::shared_ptr<const crypto::KeyPair>
KeyCache::get(const std::string& id)
{
    std::lock_guard<std::mutex> lock(mutex_);
    Entry* const entry = map_.find(id);
    return entry != nullptr ? entry->key : nullptr;
}

std::shared_ptr<const crypto::KeyPair>
KeyCache::peek(const std::string& id) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    const Entry* const entry = map_.peek(id);
    return entry != nullptr ? entry->key : nullptr;
}

std::shared_ptr<const crypto::KeyPair>
KeyCache::load(const std::string& id, const std::string& pem)
{
    if (id.empty() || pem.empty())
        return nullptr;

    // The parse runs under the lock.  It is the operation the cache exists to
    // avoid repeating, and keeping it inside the lock means two threads asking
    // for the same new id do not both parse it.
    std::lock_guard<std::mutex> lock(mutex_);

    const Entry* const found = map_.find(id);
    if (found != nullptr && found->pem == pem)
        return found->key;

    std::shared_ptr<const crypto::KeyPair> key = parse_public_key(pem);
    map_.insert_or_assign(id, Entry{pem, key});
    return key;
}

void
KeyCache::put(const std::string& id,
              const std::string& pem,
              std::shared_ptr<const crypto::KeyPair> key)
{
    if (id.empty() || !key)
        return;
    std::lock_guard<std::mutex> lock(mutex_);
    map_.insert_or_assign(id, Entry{pem, std::move(key)});
}

void
KeyCache::add_if_valid(const std::string& id, const std::string& pem) noexcept
{
    if (id.empty() || pem.empty())
        return;

    try {
        std::lock_guard<std::mutex> lock(mutex_);
        // A disabled cache has nowhere to file the parse, so do not pay for it.
        if (map_.capacity() == 0)
            return;
        // An entry already cached for the id is left alone whatever its PEM:
        // the persisted cache that pinned this key has no authority to replace
        // a parse an accepted connection already filed, and a differing PEM
        // here is the caller's to resolve.  A matching PEM needs no work.
        if (map_.peek(id) != nullptr)
            return;
        std::shared_ptr<const crypto::KeyPair> key = parse_public_key(pem);
        map_.insert_or_assign(id, Entry{pem, std::move(key)});
    } catch (const std::exception&) {
        // Best-effort: a key that cannot be parsed is simply not cached.  The
        // persisted cache stores the PEM as opaque text and remains usable.
    }
}

void
KeyCache::erase(const std::string& id)
{
    if (id.empty())
        return;
    std::lock_guard<std::mutex> lock(mutex_);
    map_.erase(id);
}

void
KeyCache::clear()
{
    std::lock_guard<std::mutex> lock(mutex_);
    map_.clear();
}

void
KeyCache::prime_entries(
    const std::vector<std::pair<std::string, std::string>>& entries)
{
    std::lock_guard<std::mutex> lock(mutex_);
    const std::size_t capacity = map_.capacity();
    if (capacity == 0)
        return;

    // Entries are ordered oldest first.  When there are more than the bound,
    // the earlier ones would be evicted as the later ones are inserted, so
    // parsing only the last `capacity` is the same final state at a fraction
    // of the cost.
    const std::size_t first =
        entries.size() > capacity ? entries.size() - capacity : 0;
    for (std::size_t i = first; i < entries.size(); ++i) {
        const std::pair<std::string, std::string>& entry = entries[i];
        if (entry.first.empty() || entry.second.empty())
            continue;
        try {
            std::shared_ptr<const crypto::KeyPair> key = parse_public_key(entry.second);
            map_.insert_or_assign(entry.first, Entry{entry.second, key});
        } catch (const std::exception&) {
            // A corrupt persisted key is skipped here; the connection or
            // message path that later needs it reports it at the point of use,
            // where the identity can be demoted.
        }
    }
}

void
KeyCache::prime(const PeerCache& peers, const std::string& network)
{
    struct Ordered
    {
        std::string id;
        std::string pem;
        int64_t recency = 0;
    };

    // identities() reports each id once, with the PeerInfo of one of its
    // addresses, so one node reachable at several addresses contributes one
    // key.
    std::vector<Ordered> ordered;
    for (const auto& entry : peers.identities(network)) {
        if (entry.first.empty() || entry.second.pubkey.empty())
            continue;
        ordered.push_back(Ordered{entry.first,
                                  entry.second.pubkey,
                                  entry.second.lastConnect});
    }

    // Oldest lastConnect first, so the most recently connected keys are the
    // last inserted and therefore the ones that survive a full cache.  A
    // stable sort keeps the map's id order for equal timestamps.
    std::stable_sort(ordered.begin(), ordered.end(),
                     [](const Ordered& a, const Ordered& b) {
                         return a.recency < b.recency;
                     });

    std::vector<std::pair<std::string, std::string>> entries;
    entries.reserve(ordered.size());
    for (const Ordered& entry : ordered)
        entries.emplace_back(entry.id, entry.pem);
    prime_entries(entries);
}

void
KeyCache::prime(const ClientCache& clients,
                const PeerCache& peers,
                const std::string& network)
{
    struct Ordered
    {
        std::string id;
        std::string pem;
        int64_t recency = 0;
    };

    // Clients first: they are the older entries in the LRU order, so a bound
    // exceeded by the node identities loaded afterwards evicts stale clients
    // before stale nodes.
    std::vector<Ordered> ordered;
    for (const auto& entry : clients.clients(network)) {
        if (entry.first.empty() || entry.second.pubkey.empty())
            continue;
        ordered.push_back(Ordered{entry.first,
                                  entry.second.pubkey,
                                  entry.second.lastMessage});
    }
    std::stable_sort(ordered.begin(), ordered.end(),
                     [](const Ordered& a, const Ordered& b) {
                         return a.recency < b.recency;
                     });

    std::vector<std::pair<std::string, std::string>> entries;
    entries.reserve(ordered.size());
    for (const Ordered& entry : ordered)
        entries.emplace_back(entry.id, entry.pem);

    // Then node identities, again oldest recency first.  A separate vector is
    // used so the clients stay ahead of every node in the insertion order even
    // when the clients were cached later.
    struct PeerOrdered
    {
        std::string id;
        std::string pem;
        int64_t recency = 0;
    };
    std::vector<PeerOrdered> peer_ordered;
    for (const auto& entry : peers.identities(network)) {
        if (entry.first.empty() || entry.second.pubkey.empty())
            continue;
        peer_ordered.push_back(PeerOrdered{entry.first,
                                           entry.second.pubkey,
                                           entry.second.lastConnect});
    }
    std::stable_sort(peer_ordered.begin(), peer_ordered.end(),
                     [](const PeerOrdered& a, const PeerOrdered& b) {
                         return a.recency < b.recency;
                     });
    for (const PeerOrdered& entry : peer_ordered)
        entries.emplace_back(entry.id, entry.pem);

    prime_entries(entries);
}

} // namespace dqvn