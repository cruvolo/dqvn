// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_LRUMAP_H
#define DQVN_LRUMAP_H

#include <cstddef>
#include <functional>
#include <list>
#include <type_traits>
#include <unordered_map>
#include <utility>

namespace dqvn
{
    // A bounded hash map that keeps its entries in least-recently-used order.
    //
    // The bound is set at construction and may be changed at any time with
    // set_capacity(); it is a hard bound, so inserting into a full map evicts
    // the least recently used entry.  A successful find() promotes its entry
    // to most recently used, which makes the eviction order "least recently
    // used" rather than "least recently inserted"; peek() looks up without
    // promoting.  An entry that is evicted, erased or cleared is removed from
    // both the order and the index before its storage is released, so its
    // value is destroyed exactly once and no reference to it survives inside
    // the map.
    //
    // The intended use is an in-memory cache whose keys are chosen by remote
    // peers -- a cache of parsed public keys keyed by key id, for one -- so
    // the bound is what keeps a peer that presents unbounded distinct keys
    // from growing the cache without limit.  An evicted value's destructor
    // runs at once, so a value type that owns a resource (a std::shared_ptr,
    // say) releases it on eviction rather than when the map dies.
    //
    // Storage is a std::list of (key, value) pairs in LRU order, most recently
    // used at the front, plus a std::unordered_map from each key to its list
    // node.  Reordering uses std::list::splice(), which relinks a node rather
    // than copying or moving it, so a pointer or reference to a value (as
    // returned by find() or peek()) stays valid while the entry remains in the
    // map: across promotions, and across insertion and eviction of other
    // entries.  The key is held twice, once in the list entry and once as the
    // index's key; the second copy is the price of O(1) lookup without a
    // custom index node type.
    //
    // Iteration (begin() to end()) walks the map in LRU order: the most
    // recently used entry first, the least recently used last.  The entry the
    // next insertion evicts is therefore *std::prev(map.end()).
    //
    // A std::list plus index is used rather than a boost::multi_index
    // container (a hashed unique index and a sequenced index over one set of
    // nodes) because that container exposes only const values: it cannot know
    // whether a value takes part in an index, so its iterators dereference
    // read-only, and returning a mutable T* would need a cast through const.
    //
    // The map is not thread-safe, and find() mutates the order even though it
    // reads, so the caller serializes access.
    //
    // Key must be hashable with Hash (default std::hash<Key>) and comparable
    // for equality with KeyEqual (default std::equal_to<Key>), exactly as a
    // std::unordered_map requires.  The default hash is a process-independent
    // function of the key, so a caller whose keys come from untrusted peers
    // should supply a Hash seeded per process: an unseeded hash lets a peer
    // that chooses keys grind collisions (hash flooding) and degrade every
    // operation on the map.
    template <typename Key,
              typename T,
              typename Hash = std::hash<Key>,
              typename KeyEqual = std::equal_to<Key>>
    class LruMap
    {
    public:
        using key_type = Key;
        using mapped_type = T;
        using value_type = std::pair<Key, T>;
        using size_type = std::size_t;
        using hasher = Hash;
        using key_equal = KeyEqual;

        using list_type = std::list<value_type>;
        using const_iterator = typename list_type::const_iterator;

        // Construct an empty map bound to `capacity` entries.  A capacity of
        // 0 is valid and holds nothing: insert() and insert_or_assign() refuse
        // a new entry until the capacity is raised.
        explicit LruMap(size_type capacity,
                        const Hash& hash = Hash(),
                        const KeyEqual& equal = KeyEqual());

        // A copy holds the same entries in the same order with the same bound,
        // and is independent of the original: erasing from one leaves the
        // other untouched.  The index is rebuilt rather than copied, because
        // it stores iterators into the list it belongs to, and it is rebuilt
        // with the original's hash and equality predicate so a stateful Hash
        // (a process-seeded one) still finds the original's keys.
        LruMap(const LruMap& other);
        LruMap& operator=(const LruMap& other);

        // A move takes the entries, their order and the bound in constant
        // time, leaving the source empty with a capacity of 0.  The standard
        // makes list and unordered_map moves transfer their nodes, so the
        // moved entries keep their addresses and a pointer obtained from the
        // source before the move remains valid in the destination.
        LruMap(LruMap&& other)
            noexcept(std::is_nothrow_move_constructible<list_type>::value
                     && std::is_nothrow_move_constructible<index_type>::value);
        LruMap& operator=(LruMap&& other)
            noexcept(std::is_nothrow_move_assignable<list_type>::value
                     && std::is_nothrow_move_assignable<index_type>::value);

        ~LruMap() = default;

        // Exchange contents and capacity with `other`.
        void swap(LruMap& other)
            noexcept(std::is_nothrow_swappable<list_type>::value
                     && std::is_nothrow_swappable<index_type>::value);

        // Change the bound.  Lowering it evicts the least recently used
        // entries at once, so the new bound holds from this call on rather
        // than from the next insertion.  Raising it admits more entries; the
        // entries present are unaffected.
        void set_capacity(size_type capacity);
        size_type capacity() const { return capacity_; }

        // Entries held now, which is never more than capacity().
        size_type size() const { return entries_.size(); }
        bool empty() const { return entries_.empty(); }

        // Look up `key` and promote the entry to most recently used.  Returns
        // a pointer to the value, or nullptr when the key is absent.  The
        // value is mutable because it takes no part in the index; mutating it
        // through this pointer does not disturb the order.
        //
        // The pointer stays valid until the entry is erased or evicted, or the
        // map is cleared, destroyed, moved from or assigned to.
        T* find(const Key& key);

        // Look up `key` without promoting the entry.  Returns a pointer to the
        // value, or nullptr when the key is absent.  This is the only lookup a
        // const map offers: a promotion would be a change.
        const T* peek(const Key& key) const;

        // True when `key` is present, without promoting it.
        bool contains(const Key& key) const
        {
            return index_.find(key) != index_.end();
        }

        // Insert a new entry as most recently used.  Returns true when the
        // entry was inserted.  Returns false, leaving the map unchanged, when
        // the key is already present (an existing entry is never overwritten
        // here; use insert_or_assign() to replace it) or when capacity() is 0.
        bool insert(const Key& key, const T& value);
        bool insert(const Key& key, T&& value);

        // Insert a new entry, or replace the value of an existing one.  Returns
        // true when a new entry was inserted and false when an existing
        // entry's value was replaced.  Either way the key ends up most
        // recently used, because an assignment is a use.  When the key is
        // absent and capacity() is 0, nothing is stored and false is returned.
        bool insert_or_assign(const Key& key, const T& value);
        bool insert_or_assign(const Key& key, T&& value);

        // Remove `key` if present.  Returns 1 when an entry was removed, else
        // 0.  The removed entry's value is destroyed at once.
        size_type erase(const Key& key);

        // Remove every entry, destroying each value, and keep the capacity.
        void clear() noexcept;

        // Most recently used first, least recently used last.
        const_iterator begin() const { return entries_.begin(); }
        const_iterator end() const { return entries_.end(); }

    private:
        using index_type = std::unordered_map<Key, typename list_type::iterator,
                                              Hash, KeyEqual>;

        // The largest bucket count reserved up front for a configured bound.
        // The bound may be far larger than the working set (a misconfigured or
        // hostile configuration value), and sizing the bucket array from it at
        // once would allocate in proportion to it; above this, the index grows
        // with what is actually stored.
        static constexpr size_type kReserveUpFront = 4096;

        static size_type reserve_hint(size_type capacity)
        {
            return capacity < kReserveUpFront ? capacity : kReserveUpFront;
        }

        // Move the entry `entry` to the front of the order.  splice() relinks
        // the node, so pointers to the value and the index's iterator to the
        // node stay valid.
        void touch(typename list_type::iterator entry)
        {
            entries_.splice(entries_.begin(), entries_, entry);
        }

        // Evict least recently used entries until size() <= capacity().
        void trim();

        // Point the index at this list's nodes after the list was copied.
        void rebuild_index();

        template <typename V>
        bool insert_entry(const Key& key, V&& value);

        template <typename V>
        bool assign_entry(const Key& key, V&& value);

        // LRU order: most recently used at the front.
        list_type entries_;

        // key -> the entry in entries_ that holds it.
        index_type index_;

        size_type capacity_ = 0;
    };

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    LruMap<Key, T, Hash, KeyEqual>::LruMap(size_type capacity,
                                           const Hash& hash,
                                           const KeyEqual& equal)
        : index_(size_type(0), hash, equal)
        , capacity_(capacity)
    {
        // Size the bucket array for the bound up front, so filling the map to
        // its bound does not rehash repeatedly along the way.  A rehash later
        // would invalidate the index's own iterators but not the list iterators
        // it stores as values.
        index_.reserve(reserve_hint(capacity_));
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    LruMap<Key, T, Hash, KeyEqual>::LruMap(const LruMap& other)
        : entries_(other.entries_)
        , index_(size_type(0), other.index_.hash_function(),
                 other.index_.key_eq())
        , capacity_(other.capacity_)
    {
        rebuild_index();
        index_.reserve(reserve_hint(capacity_));
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    LruMap<Key, T, Hash, KeyEqual>&
    LruMap<Key, T, Hash, KeyEqual>::operator=(const LruMap& other)
    {
        if (this != &other) {
            // Copy-and-swap: a failed copy leaves *this untouched.
            LruMap copy(other);
            swap(copy);
        }
        return *this;
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    LruMap<Key, T, Hash, KeyEqual>::LruMap(LruMap&& other)
        noexcept(std::is_nothrow_move_constructible<list_type>::value
                 && std::is_nothrow_move_constructible<index_type>::value)
        : entries_(std::move(other.entries_))
        , index_(std::move(other.index_))
        , capacity_(other.capacity_)
    {
        // The standard leaves a moved-from container valid but unspecified.
        // Make it empty explicitly so it is the same on every platform, and so
        // a later insert into the source cannot meet a stale index entry.
        other.entries_.clear();
        other.index_.clear();
        other.capacity_ = 0;
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    LruMap<Key, T, Hash, KeyEqual>&
    LruMap<Key, T, Hash, KeyEqual>::operator=(LruMap&& other)
        noexcept(std::is_nothrow_move_assignable<list_type>::value
                 && std::is_nothrow_move_assignable<index_type>::value)
    {
        if (this != &other) {
            entries_ = std::move(other.entries_);
            index_ = std::move(other.index_);
            capacity_ = other.capacity_;

            other.entries_.clear();
            other.index_.clear();
            other.capacity_ = 0;
        }
        return *this;
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    void
    LruMap<Key, T, Hash, KeyEqual>::swap(LruMap& other)
        noexcept(std::is_nothrow_swappable<list_type>::value
                 && std::is_nothrow_swappable<index_type>::value)
    {
        entries_.swap(other.entries_);
        index_.swap(other.index_);
        std::swap(capacity_, other.capacity_);
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    void
    LruMap<Key, T, Hash, KeyEqual>::set_capacity(size_type capacity)
    {
        capacity_ = capacity;

        // Trim first, so the index is sized to what remains.  Then size the
        // bucket array for a raised bound, or give up a bucket array left over
        // from a lowered one.  A rehash moves index nodes only; the list
        // iterators the index stores as values stay valid.
        trim();

        if (capacity_ > index_.bucket_count())
            index_.reserve(reserve_hint(capacity_));
        else if (capacity_ * 2 < index_.bucket_count())
            index_.rehash(capacity_);
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    T*
    LruMap<Key, T, Hash, KeyEqual>::find(const Key& key)
    {
        const auto it = index_.find(key);
        if (it == index_.end())
            return nullptr;
        touch(it->second);
        return &it->second->second;
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    const T*
    LruMap<Key, T, Hash, KeyEqual>::peek(const Key& key) const
    {
        const auto it = index_.find(key);
        if (it == index_.end())
            return nullptr;
        return &it->second->second;
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    bool
    LruMap<Key, T, Hash, KeyEqual>::insert(const Key& key, const T& value)
    {
        return insert_entry(key, value);
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    bool
    LruMap<Key, T, Hash, KeyEqual>::insert(const Key& key, T&& value)
    {
        return insert_entry(key, std::move(value));
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    bool
    LruMap<Key, T, Hash, KeyEqual>::insert_or_assign(const Key& key,
                                                     const T& value)
    {
        return assign_entry(key, value);
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    bool
    LruMap<Key, T, Hash, KeyEqual>::insert_or_assign(const Key& key, T&& value)
    {
        return assign_entry(key, std::move(value));
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    template <typename V>
    bool
    LruMap<Key, T, Hash, KeyEqual>::insert_entry(const Key& key, V&& value)
    {
        if (capacity_ == 0 || index_.find(key) != index_.end())
            return false;

        entries_.emplace_front(key, std::forward<V>(value));

        // If the index update throws, undo the list entry: a list entry the
        // index does not know about could never be found or evicted by key, and
        // when the list is at its bound trim() would then pop_back() that very
        // entry, leaving the index naming a node that is gone.  The key copied
        // into the index is the entry's own (this argument is a reference, so
        // the copy is made inside emplace, within this try), not the caller's,
        // which also keeps the two copies of the key identical by construction.
        try {
            const auto entry = entries_.begin();
            index_.emplace(entry->first, entry);
        } catch (...) {
            entries_.pop_front();
            throw;
        }

        trim();
        return true;
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    template <typename V>
    bool
    LruMap<Key, T, Hash, KeyEqual>::assign_entry(const Key& key, V&& value)
    {
        const auto it = index_.find(key);
        if (it == index_.end())
            return insert_entry(key, std::forward<V>(value));

        // An assignment is a use, so the replaced entry becomes most recently
        // used.  The index's iterator names the node and splice() relinks that
        // node, so it is valid both before and after the promotion.
        it->second->second = std::forward<V>(value);
        touch(it->second);
        return false;
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    typename LruMap<Key, T, Hash, KeyEqual>::size_type
    LruMap<Key, T, Hash, KeyEqual>::erase(const Key& key)
    {
        const auto it = index_.find(key);
        if (it == index_.end())
            return 0;

        // Take the list iterator out before removing the index entry, so a
        // throwing index erase leaves both structures intact rather than half
        // updated.
        const auto entry = it->second;
        index_.erase(it);
        entries_.erase(entry);
        return 1;
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    void
    LruMap<Key, T, Hash, KeyEqual>::clear() noexcept
    {
        entries_.clear();
        index_.clear();
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    void
    LruMap<Key, T, Hash, KeyEqual>::trim()
    {
        // Entries are most recently used first, so the least recently used are
        // at the back.  Remove each from the index before its list node, or the
        // index would be left naming a node that is gone.
        while (entries_.size() > capacity_) {
            index_.erase(entries_.back().first);
            entries_.pop_back();
        }
    }

    template <typename Key, typename T, typename Hash, typename KeyEqual>
    void
    LruMap<Key, T, Hash, KeyEqual>::rebuild_index()
    {
        index_.clear();
        for (auto it = entries_.begin(); it != entries_.end(); ++it)
            index_.emplace(it->first, it);
    }

    // The standard-library idiom for swapping two containers.
    template <typename Key, typename T, typename Hash, typename KeyEqual>
    void
    swap(LruMap<Key, T, Hash, KeyEqual>& a, LruMap<Key, T, Hash, KeyEqual>& b)
        noexcept(noexcept(a.swap(b)))
    {
        a.swap(b);
    }

} // namespace dqvn

#endif // DQVN_LRUMAP_H
