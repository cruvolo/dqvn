// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::LruMap (lib/include/LruMap.h), the bounded LRU hash map
// the key-id cache and other in-memory caches are built on.  The map is a
// header-only template over std::list plus std::unordered_map, so these tests
// drive it directly: no event loop, no timers, nothing that can be flaky.
//
// The tests pin the behaviors a cache depends on: the bound is hard and set
// both at construction and by set_capacity(), an evicted entry is gone from
// every path into the map and its value is destroyed at once, a successful
// lookup promotes and a peek does not, and a pointer to a value stays valid
// while its entry remains in the map.

#include "LruMap.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    // A value that counts its own live instances, so a test can assert that an
    // evicted entry's value was released at eviction rather than held until the
    // map died.
    struct Counted
    {
        static int live;

        explicit Counted(int value) : value(value) { ++live; }
        Counted(const Counted& other) : value(other.value) { ++live; }
        Counted(Counted&& other) noexcept : value(other.value) { ++live; }
        Counted& operator=(const Counted& other)
        {
            value = other.value;
            return *this;
        }
        ~Counted() { --live; }

        int value;
    };

    int Counted::live = 0;

    // A hasher with process-seeded state, standing in for a Hash a caller
    // supplies so that peer-chosen keys cannot be ground against a fixed
    // function.  Two instances with different seeds hash differently; a copy
    // of a map must carry the original's seed or its lookups miss.
    struct SeededHash
    {
        SeededHash() = default;
        explicit SeededHash(std::size_t seed) : seed(seed) {}

        std::size_t operator()(const std::string& key) const
        {
            return std::hash<std::string>()(key) ^ seed;
        }

        std::size_t seed = 0;
    };

    // A hasher that throws on the Nth call, so a test can make a chosen index
    // operation fail and check the map's own state is left consistent rather
    // than half updated.  The count is shared with the test through a pointer
    // because the index copies the hasher.
    struct ThrowingHash
    {
        explicit ThrowingHash(int* calls_left) : calls_left(calls_left) {}

        std::size_t operator()(const std::string& key) const
        {
            if (*calls_left <= 0)
                throw std::runtime_error("hash call budget exhausted");
            --*calls_left;
            return std::hash<std::string>()(key);
        }

        int* calls_left;
    };

    // Case-insensitive hashing and equality, standing in for a caller-supplied
    // Hash and KeyEqual.  The pair must agree: an unordered_map looks for a
    // key in the bucket its hash names, so two spellings that compare equal
    // but hash differently would be two entries no matter what equal() says.
    struct CaseInsensitiveHash
    {
        std::size_t operator()(const std::string& key) const
        {
            return std::hash<std::string>()(lower(key));
        }

        static std::string lower(const std::string& key)
        {
            std::string out(key);
            for (char& c : out)
                c = static_cast<char>(
                    std::tolower(static_cast<unsigned char>(c)));
            return out;
        }
    };

    struct CaseInsensitiveEqual
    {
        bool operator()(const std::string& a, const std::string& b) const
        {
            return CaseInsensitiveHash::lower(a)
                == CaseInsensitiveHash::lower(b);
        }
    };

    // The keys of a map in iteration order, space-separated, for asserting the
    // LRU order.  A vector could not be handed to CPPUNIT_ASSERT_EQUAL, whose
    // diagnostics format a scalar by streaming it; a string it can.
    template <typename Map>
    std::string
    keys(const Map& map)
    {
        std::string out;
        for (const auto& entry : map) {
            if (!out.empty())
                out += ' ';
            out += entry.first;
        }
        return out;
    }

    // Insert `key` as a value equal to its length, and return whether the map
    // took it.  A helper rather than a repeated call so a test's own logic is
    // the only thing it expresses.
    bool
    put(dqvn::LruMap<std::string, int>& map, const std::string& key)
    {
        return map.insert(key, static_cast<int>(key.size()));
    }
}

class LruMapSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(LruMapSuite);
    CPPUNIT_TEST(testEmptyMapBoundAndLookups);
    CPPUNIT_TEST(testInsertFindAndDuplicateInsert);
    CPPUNIT_TEST(testFindPromotesToMostRecent);
    CPPUNIT_TEST(testPeekDoesNotPromote);
    CPPUNIT_TEST(testContainsDoesNotPromote);
    CPPUNIT_TEST(testIterationIsMostRecentFirst);
    CPPUNIT_TEST(testLoweringCapacityEvictsAtOnce);
    CPPUNIT_TEST(testRaisingCapacityAdmitsMore);
    CPPUNIT_TEST(testZeroCapacityHoldsNothing);
    CPPUNIT_TEST(testEvictionDestroysValueAtOnce);
    CPPUNIT_TEST(testEvictedEntryIsGoneFromEveryPath);
    CPPUNIT_TEST(testEraseRemovesAndReturnsCount);
    CPPUNIT_TEST(testEraseLeavesOrderOfOthersIntact);
    CPPUNIT_TEST(testClearEmptiesButKeepsCapacity);
    CPPUNIT_TEST(testInsertOrAssign);
    CPPUNIT_TEST(testPointerStableAcrossPromotionAndOtherEvictions);
    CPPUNIT_TEST(testValueMutableThroughFind);
    CPPUNIT_TEST(testCopyIsIndependent);
    CPPUNIT_TEST(testCopyRetainsSeededHash);
    CPPUNIT_TEST(testMoveTransfersEntriesAndBound);
    CPPUNIT_TEST(testMoveAssignment);
    CPPUNIT_TEST(testSwap);
    CPPUNIT_TEST(testCustomEqualityIsUsed);
    CPPUNIT_TEST(testInsertExceptionLeavesMapConsistent);
    CPPUNIT_TEST(testLargeWorkingSetKeepsBound);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEmptyMapBoundAndLookups();
    void testInsertFindAndDuplicateInsert();
    void testFindPromotesToMostRecent();
    void testPeekDoesNotPromote();
    void testContainsDoesNotPromote();
    void testIterationIsMostRecentFirst();
    void testLoweringCapacityEvictsAtOnce();
    void testRaisingCapacityAdmitsMore();
    void testZeroCapacityHoldsNothing();
    void testEvictionDestroysValueAtOnce();
    void testEvictedEntryIsGoneFromEveryPath();
    void testEraseRemovesAndReturnsCount();
    void testEraseLeavesOrderOfOthersIntact();
    void testClearEmptiesButKeepsCapacity();
    void testInsertOrAssign();
    void testPointerStableAcrossPromotionAndOtherEvictions();
    void testValueMutableThroughFind();
    void testCopyIsIndependent();
    void testCopyRetainsSeededHash();
    void testMoveTransfersEntriesAndBound();
    void testMoveAssignment();
    void testSwap();
    void testCustomEqualityIsUsed();
    void testInsertExceptionLeavesMapConsistent();
    void testLargeWorkingSetKeepsBound();
};

CPPUNIT_TEST_SUITE_REGISTRATION(LruMapSuite);

void
LruMapSuite::testEmptyMapBoundAndLookups()
{
    dqvn::LruMap<std::string, int> map(4);

    CPPUNIT_ASSERT_EQUAL(std::size_t(4), map.capacity());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), map.size());
    CPPUNIT_ASSERT(map.empty());
    CPPUNIT_ASSERT(map.begin() == map.end());

    // An absent key returns no value rather than inserting a default one: a
    // lookup must not change what the map holds.
    CPPUNIT_ASSERT(map.find("absent") == nullptr);
    CPPUNIT_ASSERT(map.peek("absent") == nullptr);
    CPPUNIT_ASSERT(!map.contains("absent"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), map.size());
}

void
LruMapSuite::testInsertFindAndDuplicateInsert()
{
    dqvn::LruMap<std::string, int> map(4);

    CPPUNIT_ASSERT(put(map, "alpha"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.size());
    CPPUNIT_ASSERT_EQUAL(5, *map.find("alpha"));

    // A second insert of an existing key is refused and leaves the value
    // alone; only insert_or_assign() replaces a value.
    CPPUNIT_ASSERT(!map.insert("alpha", 99));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.size());
    CPPUNIT_ASSERT_EQUAL(5, *map.peek("alpha"));

    CPPUNIT_ASSERT(put(map, "beta"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), map.size());
    CPPUNIT_ASSERT_EQUAL(4, *map.peek("beta"));
}

void
LruMapSuite::testFindPromotesToMostRecent()
{
    dqvn::LruMap<std::string, int> map(3);
    put(map, "a");
    put(map, "b");
    put(map, "c");                    // order: c b a

    // Look up the least recently used entry; it becomes most recently used.
    CPPUNIT_ASSERT(map.find("a") != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string("a c b"), keys(map));

    // The next insert evicts b, now the least recently used, not a.
    put(map, "d");
    CPPUNIT_ASSERT(map.contains("a"));
    CPPUNIT_ASSERT(!map.contains("b"));
    CPPUNIT_ASSERT(map.contains("c"));
    CPPUNIT_ASSERT(map.contains("d"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), map.size());
}

void
LruMapSuite::testPeekDoesNotPromote()
{
    dqvn::LruMap<std::string, int> map(3);
    put(map, "a");
    put(map, "b");
    put(map, "c");                    // order: c b a

    CPPUNIT_ASSERT(map.peek("a") != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string("c b a"), keys(map));

    // Peeking a did not save it: a is still the least recently used entry.
    put(map, "d");
    CPPUNIT_ASSERT(!map.contains("a"));
    CPPUNIT_ASSERT(map.contains("d"));
}

void
LruMapSuite::testContainsDoesNotPromote()
{
    dqvn::LruMap<std::string, int> map(2);
    put(map, "a");
    put(map, "b");                    // order: b a

    CPPUNIT_ASSERT(map.contains("a"));
    put(map, "c");
    CPPUNIT_ASSERT(!map.contains("a"));
    CPPUNIT_ASSERT(map.contains("b"));
    CPPUNIT_ASSERT(map.contains("c"));
}

void
LruMapSuite::testIterationIsMostRecentFirst()
{
    dqvn::LruMap<std::string, int> map(8);
    put(map, "first");
    put(map, "second");
    put(map, "third");                // order: third second first

    CPPUNIT_ASSERT_EQUAL(std::string("third second first"), keys(map));

    map.find("first");                // order: first third second
    CPPUNIT_ASSERT_EQUAL(std::string("first third second"), keys(map));

    // The next entry evicted is the one at the back.
    CPPUNIT_ASSERT_EQUAL(std::string("second"),
                         std::prev(map.end())->first);
}

void
LruMapSuite::testLoweringCapacityEvictsAtOnce()
{
    dqvn::LruMap<std::string, int> map(4);
    put(map, "a");
    put(map, "b");
    put(map, "c");
    put(map, "d");                    // order: d c b a

    map.set_capacity(2);

    // The new bound holds from the call, not from the next insertion, and the
    // survivors are the most recently used two.  peek() rather than find()
    // checks them, because a find() would promote and reorder what is checked.
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), map.capacity());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), map.size());
    CPPUNIT_ASSERT_EQUAL(std::string("d c"), keys(map));
    CPPUNIT_ASSERT(map.peek("d") != nullptr);
    CPPUNIT_ASSERT(map.peek("c") != nullptr);
    CPPUNIT_ASSERT(map.peek("b") == nullptr);
    CPPUNIT_ASSERT(map.peek("a") == nullptr);

    // Inserting at the lowered bound still evicts the least recently used,
    // which is c since the peeks in the order stayed put.
    put(map, "e");
    CPPUNIT_ASSERT_EQUAL(std::string("e d"), keys(map));
    CPPUNIT_ASSERT(!map.contains("c"));
}

void
LruMapSuite::testRaisingCapacityAdmitsMore()
{
    dqvn::LruMap<std::string, int> map(2);
    put(map, "a");
    put(map, "b");
    put(map, "c");                    // a evicted; order: c b
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), map.size());
    CPPUNIT_ASSERT(!map.contains("a"));

    map.set_capacity(5);
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), map.capacity());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), map.size());

    CPPUNIT_ASSERT(put(map, "d"));
    CPPUNIT_ASSERT(put(map, "e"));
    CPPUNIT_ASSERT(put(map, "f"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), map.size());
    CPPUNIT_ASSERT_EQUAL(std::string("f e d c b"), keys(map));
}

void
LruMapSuite::testZeroCapacityHoldsNothing()
{
    dqvn::LruMap<std::string, int> map(0);

    CPPUNIT_ASSERT_EQUAL(std::size_t(0), map.capacity());
    CPPUNIT_ASSERT(!put(map, "a"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), map.size());
    CPPUNIT_ASSERT(map.find("a") == nullptr);

    // insert_or_assign on a full-zero map is the same refusal, including for a
    // key that is absent and therefore would be an insert.
    CPPUNIT_ASSERT(!map.insert_or_assign("b", 1));
    CPPUNIT_ASSERT(map.empty());

    // Raising the bound makes the map usable.
    map.set_capacity(1);
    CPPUNIT_ASSERT(put(map, "c"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.size());

    // Lowering it back to 0 empties the map at once.
    map.set_capacity(0);
    CPPUNIT_ASSERT(map.empty());
}

void
LruMapSuite::testEvictionDestroysValueAtOnce()
{
    // A value type that owns a resource is released when the entry is evicted,
    // not when the map dies: a cache of parsed keys must not pin an evicted
    // key's memory for the life of the process.
    CPPUNIT_ASSERT_EQUAL(0, Counted::live);
    {
        dqvn::LruMap<std::string, std::shared_ptr<Counted>> map(2);
        map.insert("a", std::make_shared<Counted>(1));
        const std::weak_ptr<Counted> evicted = *map.peek("a");
        CPPUNIT_ASSERT(!evicted.expired());
        CPPUNIT_ASSERT_EQUAL(1, Counted::live);

        map.insert("b", std::make_shared<Counted>(2));
        map.insert("c", std::make_shared<Counted>(3));
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), map.size());
        CPPUNIT_ASSERT(evicted.expired());
        CPPUNIT_ASSERT_EQUAL(2, Counted::live);

        // lower the bound and two more entries go
        map.set_capacity(1);
        CPPUNIT_ASSERT_EQUAL(1, Counted::live);
        map.clear();
        CPPUNIT_ASSERT_EQUAL(0, Counted::live);
    }
    CPPUNIT_ASSERT_EQUAL(0, Counted::live);
}

void
LruMapSuite::testEvictedEntryIsGoneFromEveryPath()
{
    dqvn::LruMap<std::string, int> map(2);
    put(map, "old");
    put(map, "new");
    put(map, "newer");                // "old" is evicted

    // No lookup path finds it...
    CPPUNIT_ASSERT(map.find("old") == nullptr);
    CPPUNIT_ASSERT(map.peek("old") == nullptr);
    CPPUNIT_ASSERT(!map.contains("old"));

    // ...no iteration yields it...
    for (const auto& entry : map)
        CPPUNIT_ASSERT(entry.first != "old");

    // ...and erasing it reports that it was not there.
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), map.erase("old"));

    // The key can be inserted again as a fresh entry, first in order.
    CPPUNIT_ASSERT(put(map, "old"));
    CPPUNIT_ASSERT_EQUAL(std::string("old"), map.begin()->first);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), map.size());
}

void
LruMapSuite::testEraseRemovesAndReturnsCount()
{
    dqvn::LruMap<std::string, int> map(4);
    put(map, "a");
    put(map, "b");

    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.erase("a"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.size());
    CPPUNIT_ASSERT(map.find("a") == nullptr);
    CPPUNIT_ASSERT(map.contains("b"));

    // A second erase of the same key removes nothing.
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), map.erase("a"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), map.erase("never"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.size());
}

void
LruMapSuite::testEraseLeavesOrderOfOthersIntact()
{
    dqvn::LruMap<std::string, int> map(3);
    put(map, "a");
    put(map, "b");
    put(map, "c");                    // order: c b a

    map.erase("c");
    CPPUNIT_ASSERT_EQUAL(std::string("b a"), keys(map));

    // Erasing the middle one leaves a and b in the same relative order.
    put(map, "d");                    // order: d b a
    map.erase("b");
    CPPUNIT_ASSERT_EQUAL(std::string("d a"), keys(map));

    // The order is what the next eviction reads: after another insert puts the
    // map at its bound, a is the least recently used and next to go.
    put(map, "e");                    // order: e d a
    CPPUNIT_ASSERT_EQUAL(std::string("e d a"), keys(map));
    map.set_capacity(2);
    CPPUNIT_ASSERT_EQUAL(std::string("e d"), keys(map));
    CPPUNIT_ASSERT(!map.contains("a"));
}

void
LruMapSuite::testClearEmptiesButKeepsCapacity()
{
    dqvn::LruMap<std::string, int> map(3);
    put(map, "a");
    put(map, "b");

    map.clear();
    CPPUNIT_ASSERT(map.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), map.capacity());
    CPPUNIT_ASSERT(map.begin() == map.end());

    // The map is usable again after a clear.
    CPPUNIT_ASSERT(put(map, "c"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.size());
    CPPUNIT_ASSERT_EQUAL(1, *map.find("c"));
}

void
LruMapSuite::testInsertOrAssign()
{
    dqvn::LruMap<std::string, int> map(2);

    // A new key is inserted and reports true.
    CPPUNIT_ASSERT(map.insert_or_assign("a", 1));
    CPPUNIT_ASSERT_EQUAL(1, *map.peek("a"));

    // An existing key has its value replaced and reports false.
    CPPUNIT_ASSERT(!map.insert_or_assign("a", 2));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.size());
    CPPUNIT_ASSERT_EQUAL(2, *map.peek("a"));

    // Assignment is a use: replacing the least recently used entry promotes it,
    // so the next insert evicts the other one.
    put(map, "b");                    // order: b a
    CPPUNIT_ASSERT(!map.insert_or_assign("a", 3));
    CPPUNIT_ASSERT_EQUAL(std::string("a b"), keys(map));

    map.insert_or_assign("c", 4);
    CPPUNIT_ASSERT(map.contains("a"));
    CPPUNIT_ASSERT(!map.contains("b"));
    CPPUNIT_ASSERT(map.contains("c"));

    // The move overload takes the value rather than copying it.
    std::string big(64, 'x');
    dqvn::LruMap<std::string, std::string> texts(2);
    CPPUNIT_ASSERT(texts.insert("k", std::move(big)));
    CPPUNIT_ASSERT_EQUAL(std::string(64, 'x'), *texts.peek("k"));
    CPPUNIT_ASSERT(!texts.insert_or_assign("k", std::string(64, 'y')));
    CPPUNIT_ASSERT_EQUAL(std::string(64, 'y'), *texts.peek("k"));
}

void
LruMapSuite::testPointerStableAcrossPromotionAndOtherEvictions()
{
    dqvn::LruMap<std::string, int> map(3);
    put(map, "a");
    put(map, "b");
    int* held = map.find("a");

    // Promoting a and inserting and evicting other entries relinks nodes and
    // may rehash the index, but never moves the held entry's storage.  b is the
    // entry evicted below; a stays in the map throughout.
    map.find("b");                    // order: b a
    map.find("a");                    // order: a b
    put(map, "c");                    // order: c a b
    put(map, "d");                    // b is evicted; order: d c a
    map.find("c");                    // order: c d a

    CPPUNIT_ASSERT(held != nullptr);
    CPPUNIT_ASSERT_EQUAL(1, *held);
    CPPUNIT_ASSERT(map.contains("a"));
    CPPUNIT_ASSERT(map.find("a") == held);
}

void
LruMapSuite::testValueMutableThroughFind()
{
    dqvn::LruMap<std::string, int> map(2);
    put(map, "a");

    *map.find("a") = 42;
    CPPUNIT_ASSERT_EQUAL(42, *map.peek("a"));

    // Mutating the value disturbs neither the key nor the order.
    put(map, "b");                    // order: b a
    CPPUNIT_ASSERT_EQUAL(std::string("b a"), keys(map));
    CPPUNIT_ASSERT(map.contains("a"));
}

void
LruMapSuite::testCopyIsIndependent()
{
    dqvn::LruMap<std::string, int> map(3);
    put(map, "a");
    put(map, "b");
    put(map, "c");                    // order: c b a

    dqvn::LruMap<std::string, int> copy(map);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), copy.capacity());
    CPPUNIT_ASSERT_EQUAL(std::string("c b a"), keys(copy));

    // Erasing or inserting in one leaves the other untouched.
    copy.erase("b");
    copy.find("a");
    CPPUNIT_ASSERT(!copy.contains("b"));
    CPPUNIT_ASSERT(map.contains("b"));

    put(map, "d");                    // a is evicted from the original
    CPPUNIT_ASSERT(!map.contains("a"));
    CPPUNIT_ASSERT(copy.contains("a"));

    // Assignment copies the entries, the order and the bound, including a
    // bound the target had lowered.
    copy.set_capacity(1);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), copy.size());
    copy = map;
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), copy.capacity());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), copy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("d c b"), keys(copy));

    // Self-assignment is a no-op, not a wipe.

#ifdef __clang__
# pragma clang diagnostic push
# pragma clang diagnostic ignored "-Wself-assign-overloaded"
#endif
    copy = copy;
#ifdef __clang__
# pragma clang diagnostic pop
#endif

    CPPUNIT_ASSERT_EQUAL(std::size_t(3), copy.size());
}

void
LruMapSuite::testCopyRetainsSeededHash()
{
    // A stateful Hash must survive a copy, or the copy's lookups hash with a
    // different seed than its keys were built with and miss every entry.
    dqvn::LruMap<std::string, int, SeededHash> map(4, SeededHash(0x5eed));
    CPPUNIT_ASSERT(map.insert("key", 7));

    dqvn::LruMap<std::string, int, SeededHash> copy(map);
    CPPUNIT_ASSERT(copy.find("key") != nullptr);
    CPPUNIT_ASSERT_EQUAL(7, *copy.peek("key"));

    // A fresh map with a different seed cannot see the entry through its own
    // hash, which shows the test is actually exercising the seed.
    dqvn::LruMap<std::string, int, SeededHash> different(4, SeededHash(1));
    CPPUNIT_ASSERT(different.find("key") == nullptr);
}

void
LruMapSuite::testMoveTransfersEntriesAndBound()
{
    dqvn::LruMap<std::string, int> map(3);
    put(map, "a");
    put(map, "b");
    int* held = map.find("a");

    dqvn::LruMap<std::string, int> moved(std::move(map));

    CPPUNIT_ASSERT_EQUAL(std::size_t(3), moved.capacity());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), moved.size());
    CPPUNIT_ASSERT_EQUAL(std::string("a b"), keys(moved));

    // The moved entries keep their addresses.
    CPPUNIT_ASSERT(held == moved.find("a"));
    CPPUNIT_ASSERT_EQUAL(1, *held);

    // The source is empty and unusable until it is given a bound.
    CPPUNIT_ASSERT(map.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), map.capacity());
    CPPUNIT_ASSERT(!map.insert("fresh", 1));
    map.set_capacity(1);
    CPPUNIT_ASSERT(map.insert("fresh", 1));
}

void
LruMapSuite::testMoveAssignment()
{
    dqvn::LruMap<std::string, int> map(2);
    put(map, "a");
    put(map, "b");

    dqvn::LruMap<std::string, int> other(5);
    other.insert("x", 9);
    other = std::move(map);

    CPPUNIT_ASSERT_EQUAL(std::size_t(2), other.capacity());
    CPPUNIT_ASSERT_EQUAL(std::string("b a"), keys(other));
    CPPUNIT_ASSERT(other.find("x") == nullptr);
    CPPUNIT_ASSERT(map.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), map.capacity());
}

void
LruMapSuite::testSwap()
{
    dqvn::LruMap<std::string, int> a(2);
    a.insert("a", 1);
    dqvn::LruMap<std::string, int> b(4);
    b.insert("b", 2);
    b.insert("c", 3);

    swap(a, b);

    CPPUNIT_ASSERT_EQUAL(std::size_t(4), a.capacity());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), a.size());
    CPPUNIT_ASSERT(a.contains("c"));
    CPPUNIT_ASSERT(!a.contains("a"));

    CPPUNIT_ASSERT_EQUAL(std::size_t(2), b.capacity());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), b.size());
    CPPUNIT_ASSERT(b.contains("a"));
    CPPUNIT_ASSERT_EQUAL(std::string("a"), keys(b));

    // The swapped maps still enforce their own (exchanged) bounds.
    b.insert("d", 4);
    b.insert("e", 5);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), b.size());
    CPPUNIT_ASSERT(!b.contains("a"));
}

void
LruMapSuite::testCustomEqualityIsUsed()
{
    // Key equality is the supplied predicate, so two spellings of one key are
    // one entry: a caller that normalizes keys through its predicate sees the
    // deduplication the template parameter promises.
    dqvn::LruMap<std::string, int, CaseInsensitiveHash, CaseInsensitiveEqual>
        map(2);
    CPPUNIT_ASSERT(map.insert("Alpha", 1));
    CPPUNIT_ASSERT(!map.insert("ALPHA", 2));     // same key by the predicate
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.size());
    CPPUNIT_ASSERT_EQUAL(1, *map.find("alpha"));
    CPPUNIT_ASSERT_EQUAL(1, *map.peek("aLpHa"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.erase("ALPHA"));
    CPPUNIT_ASSERT(map.empty());
}

void
LruMapSuite::testInsertExceptionLeavesMapConsistent()
{
    // A failed insert must not leave the map claiming to hold the key: the
    // list entry is rolled back if the index update throws.  The failure is
    // planted in the hasher, which throws once its call budget is spent.
    // insert_entry hashes once for the duplicate probe and once for the index
    // insert, so a budget of 1 lets the probe run and makes the insert throw.
    int calls_left = 1000000;
    dqvn::LruMap<std::string, int, ThrowingHash> map(2, ThrowingHash(&calls_left));
    CPPUNIT_ASSERT(map.insert("kept", 1));

    calls_left = 1;
    bool threw = false;
    try {
        map.insert("lost", 2);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);

    // Give the hasher a budget again before any further lookup.
    calls_left = 1000000;
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), map.size());
    CPPUNIT_ASSERT(map.contains("kept"));
    CPPUNIT_ASSERT(!map.contains("lost"));

    // The map is still usable: a rollback that left an orphaned node would
    // surface here as a size or lookup mismatch.
    CPPUNIT_ASSERT(map.insert("kept2", 3));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), map.size());
    CPPUNIT_ASSERT_EQUAL(1, *map.find("kept"));

    // At the bound, the rollback must not have left the map a node over its
    // bound, so this insert evicts exactly one entry, the least recently used.
    CPPUNIT_ASSERT(map.insert("kept3", 4));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), map.size());
    CPPUNIT_ASSERT_EQUAL(std::string("kept3 kept"), keys(map));
    CPPUNIT_ASSERT(!map.contains("kept2"));
}

void
LruMapSuite::testLargeWorkingSetKeepsBound()
{
    // A peer that presents many distinct keys cannot grow the map past its
    // bound, and the survivors are exactly the most recently used.
    const std::size_t capacity = 128;
    dqvn::LruMap<std::string, int> map(capacity);

    for (std::size_t i = 0; i < 1000; ++i)
        put(map, "k" + std::to_string(i));

    CPPUNIT_ASSERT_EQUAL(capacity, map.size());
    for (std::size_t i = 1000 - capacity; i < 1000; ++i)
        CPPUNIT_ASSERT(map.contains("k" + std::to_string(i)));
    for (std::size_t i = 0; i < 1000 - capacity; ++i)
        CPPUNIT_ASSERT(!map.contains("k" + std::to_string(i)));

    // Promoted keys from long ago come back and the evicted ones stay gone.
    CPPUNIT_ASSERT(map.find("k900") != nullptr);
    put(map, "new");
    CPPUNIT_ASSERT(map.contains("k900"));
    CPPUNIT_ASSERT(!map.contains("k871"));
}