// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::KeyCache (lib/src/KeyCache.cpp, folded into libdqvn.so),
// the process-wide in-memory map of node/client id strings to parsed
// crypto::KeyPair objects.  The cache exists so a PEM is parsed once and reused
// by every connection, frame, and relay instead of per frame (buglist task 34).
//
// These tests pin the properties the callers depend on: a repeated load returns
// the same parsed key, the map is bounded with LRU eviction, the best-effort
// mutator never throws, and priming loads the persisted caches clients-first in
// recency order.

#include <cstddef>
#include <filesystem>
#include <memory>
#include <string>

#include "ClientCache.h"
#include "KeyCache.h"
#include "PeerCache.h"
#include "crypto/P384KeyPair.h"
#include "p384_key_fixtures.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{
    // A newly generated keypair, plus its public-key PEM, which is what the
    // caches store and the KeyCache parses.
    struct TestKey
    {
        dqvn::crypto::P384KeyPair keypair =
            dqvn::crypto::P384KeyPair::generate();

        std::string pem() const { return keypair.public_key_pem(); }
        std::string fingerprint() const { return keypair.fingerprint_wire(); }
    };

    // A client entry pinned in a ClientCache with a real PEM and a chosen
    // recency timestamp.
    dqvn::ClientInfo
    make_client(const std::string& id, const std::string& pem, int64_t last_message)
    {
        dqvn::ClientInfo info;
        info.id = id;
        info.pubkey = pem;
        info.lastAddress = "192.0.2.1";
        info.lastMessage = last_message;
        return info;
    }

    dqvn::Peer
    make_peer(const std::string& address, uint16_t port)
    {
        return dqvn::Peer{boost::asio::ip::make_address(address), port};
    }
}

class KeyCacheSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeyCacheSuite);
    CPPUNIT_TEST(testLoadParsesOnceAndReuses);
    CPPUNIT_TEST(testLoadReplacesWhenPemDiffers);
    CPPUNIT_TEST(testLruEvictionAndPromotion);
    CPPUNIT_TEST(testAddIfValidIsBestEffort);
    CPPUNIT_TEST(testEraseAndClear);
    CPPUNIT_TEST(testPrimeLoadsClientsFirst);
    CPPUNIT_TEST(testPrimeOrdersClientsByRecency);
    CPPUNIT_TEST(testCapacityIsConfigurable);
    CPPUNIT_TEST(testP384CompressedAndLegacyKeys);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override
    {
        dqvn::KeyCache::instance().clear();
        dqvn::KeyCache::instance().set_capacity(0);
    }

    void tearDown() override
    {
        // The cache is a process-wide singleton in the test binary; leaving a
        // capacity or entries behind would leak into every later suite.
        dqvn::KeyCache::instance().clear();
        dqvn::KeyCache::instance().set_capacity(0);
    }

    void testLoadParsesOnceAndReuses();
    void testLoadReplacesWhenPemDiffers();
    void testLruEvictionAndPromotion();
    void testAddIfValidIsBestEffort();
    void testEraseAndClear();
    void testPrimeLoadsClientsFirst();
    void testPrimeOrdersClientsByRecency();
    void testCapacityIsConfigurable();
    void testP384CompressedAndLegacyKeys();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeyCacheSuite);

void
KeyCacheSuite::testLoadParsesOnceAndReuses()
{
    dqvn::KeyCache::instance().set_capacity(4);
    TestKey key;

    const std::shared_ptr<const dqvn::crypto::KeyPair> first =
        dqvn::KeyCache::instance().load("N_alpha", key.pem());
    CPPUNIT_ASSERT(first != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::KeyCache::instance().size());

    // A second load of the same id and PEM must return the very same parsed
    // object, not parse it again.  This is the regression the cache exists for.
    const std::shared_ptr<const dqvn::crypto::KeyPair> second =
        dqvn::KeyCache::instance().load("N_alpha", key.pem());
    CPPUNIT_ASSERT(first == second);

    const std::shared_ptr<const dqvn::crypto::KeyPair> got =
        dqvn::KeyCache::instance().get("N_alpha");
    CPPUNIT_ASSERT(first == got);
}

void
KeyCacheSuite::testLoadReplacesWhenPemDiffers()
{
    dqvn::KeyCache::instance().set_capacity(4);
    TestKey old_key;
    TestKey new_key;

    const std::shared_ptr<const dqvn::crypto::KeyPair> before =
        dqvn::KeyCache::instance().load("N_alpha", old_key.pem());
    const std::shared_ptr<const dqvn::crypto::KeyPair> after =
        dqvn::KeyCache::instance().load("N_alpha", new_key.pem());

    // A different PEM for the same id replaces the entry: the caller's source
    // is authoritative, and the cache never becomes a stale shadow of it.
    CPPUNIT_ASSERT(before != after);
    CPPUNIT_ASSERT_EQUAL(new_key.fingerprint(), after->fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::KeyCache::instance().size());
}

void
KeyCacheSuite::testLruEvictionAndPromotion()
{
    dqvn::KeyCache::instance().set_capacity(2);
    TestKey a;
    TestKey b;
    TestKey c;

    dqvn::KeyCache::instance().load("N_a", a.pem());
    dqvn::KeyCache::instance().load("N_b", b.pem());

    // Promote N_a, making N_b the least recently used entry.
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_a") != nullptr);

    // Inserting a third id into a bound of two evicts the least recently used.
    dqvn::KeyCache::instance().load("N_c", c.pem());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), dqvn::KeyCache::instance().size());
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_a") != nullptr);
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_b") == nullptr);
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_c") != nullptr);
}

void
KeyCacheSuite::testAddIfValidIsBestEffort()
{
    dqvn::KeyCache::instance().set_capacity(4);
    TestKey key;

    // A malformed PEM must not throw and must not enter the map.  The persisted
    // caches call this when they pin a key and must carry on regardless.
    dqvn::KeyCache::instance().add_if_valid("N_bad",
        "-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----\n");
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), dqvn::KeyCache::instance().size());

    dqvn::KeyCache::instance().add_if_valid("N_good", key.pem());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::KeyCache::instance().size());
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_good") != nullptr);

    // An empty id or PEM is ignored too.
    dqvn::KeyCache::instance().add_if_valid("", key.pem());
    dqvn::KeyCache::instance().add_if_valid("N_good", "");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::KeyCache::instance().size());
}

void
KeyCacheSuite::testEraseAndClear()
{
    dqvn::KeyCache::instance().set_capacity(4);
    TestKey key;
    dqvn::KeyCache::instance().load("N_a", key.pem());
    dqvn::KeyCache::instance().load("N_b", key.pem());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), dqvn::KeyCache::instance().size());

    dqvn::KeyCache::instance().erase("N_a");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::KeyCache::instance().size());
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_a") == nullptr);

    dqvn::KeyCache::instance().clear();
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().empty());
    // clear() keeps the capacity.
    CPPUNIT_ASSERT_EQUAL(std::size_t(4), dqvn::KeyCache::instance().capacity());
}

void
KeyCacheSuite::testPrimeLoadsClientsFirst()
{
    dqvn_test::TempDir scratch("dqvn-keycache-prime-");
    TestKey client_a;
    TestKey client_b;
    TestKey node_a;
    TestKey node_b;
    {
        dqvn::ClientCache clients((scratch.path() / "client-info.json").string());
        clients.add("test", make_client("C_alpha", client_a.pem(), 100));
        clients.add("test", make_client("C_beta", client_b.pem(), 200));
        dqvn::PeerCache peers((scratch.path() / "peer-cache.json").string());
        const dqvn::Peer addr_a = make_peer("192.0.2.11", 16230);
        const dqvn::Peer addr_b = make_peer("192.0.2.12", 16230);
        peers.add_with_identity("test", addr_a, "N_alpha", node_a.pem(), "", "");
        peers.add_with_identity("test", addr_b, "N_beta", node_b.pem(), "", "");

        // Two clients were loaded before two nodes into a bound of two, so the
        // clients are the older entries and are the ones evicted: the cache
        // ends up holding both nodes and neither client.
        dqvn::KeyCache::instance().set_capacity(2);
        dqvn::KeyCache::instance().prime(clients, peers, "test");
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), dqvn::KeyCache::instance().size());
        CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_alpha") != nullptr);
        CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_beta") != nullptr);
        CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("C_alpha") == nullptr);
        CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("C_beta") == nullptr);
    }
}

void
KeyCacheSuite::testPrimeOrdersClientsByRecency()
{
    dqvn_test::TempDir scratch("dqvn-keycache-recency-");
    TestKey old_key;
    TestKey new_key;
    dqvn::ClientCache clients((scratch.path() / "client-info.json").string());
    clients.add("test", make_client("C_old", old_key.pem(), 100));
    clients.add("test", make_client("C_new", new_key.pem(), 200));
    dqvn::PeerCache peers((scratch.path() / "peer-cache.json").string());

    // Oldest recency first means the newer client is inserted last and
    // survives when the bound admits only one.
    dqvn::KeyCache::instance().set_capacity(1);
    dqvn::KeyCache::instance().prime(clients, peers, "test");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::KeyCache::instance().size());
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("C_new") != nullptr);
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("C_old") == nullptr);
}

void
KeyCacheSuite::testCapacityIsConfigurable()
{
    dqvn::KeyCache::instance().set_capacity(3);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), dqvn::KeyCache::instance().capacity());

    // Lowering the bound evicts at once rather than on the next insertion.
    TestKey a;
    TestKey b;
    TestKey c;
    dqvn::KeyCache::instance().load("N_a", a.pem());
    dqvn::KeyCache::instance().load("N_b", b.pem());
    dqvn::KeyCache::instance().load("N_c", c.pem());
    dqvn::KeyCache::instance().set_capacity(1);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::KeyCache::instance().size());
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_c") != nullptr);
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_a") == nullptr);
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().get("N_b") == nullptr);
}

void
KeyCacheSuite::testP384CompressedAndLegacyKeys()
{
    dqvn::KeyCache::instance().set_capacity(4);
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string uncompressed_pem = key.public_key_pem();
    const std::string compressed_pem =
        dqvn_test::p384_compressed_public_pem(key);
    const std::string fingerprint = key.fingerprint_wire();

    const std::shared_ptr<const dqvn::crypto::KeyPair> first =
        dqvn::KeyCache::instance().load("N_p384", uncompressed_pem);
    CPPUNIT_ASSERT(first != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), first->algorithm());
    CPPUNIT_ASSERT_EQUAL(fingerprint, first->fingerprint_wire());

    // A different PEM spelling replaces the cached parse (load's contract)
    // but yields the same normalized P-384 fingerprint.
    const std::shared_ptr<const dqvn::crypto::KeyPair> second =
        dqvn::KeyCache::instance().load("N_p384", compressed_pem);
    CPPUNIT_ASSERT(second != first);
    CPPUNIT_ASSERT_EQUAL(fingerprint, second->fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::KeyCache::instance().size());

    // A PEM of an unsupported algorithm (X25519) is not parsed into the cache by
    // the best-effort path, and an explicit load refuses it.
    const std::string unsupported = dqvn_test::unsupported_x25519_public_pem();
    dqvn::KeyCache::instance().add_if_valid("N_unsupported1", unsupported);
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().peek("N_unsupported1") == nullptr);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::KeyCache::instance().size());
    bool threw = false;
    try {
        (void)dqvn::KeyCache::instance().load("N_unsupported1", unsupported);
    } catch (const std::exception&) {
        threw = true;
    }
    CPPUNIT_ASSERT_MESSAGE("an unsupported X25519 PEM was loaded", threw);
    CPPUNIT_ASSERT(dqvn::KeyCache::instance().peek("N_unsupported1") == nullptr);
}