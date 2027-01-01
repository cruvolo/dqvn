// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::ClientCache (lib/src/ClientCache.cpp, folded into
// libdqvn.so), the node's persisted TOFU record of known clients.  The node
// tests in node/tests/test_node_client_cache.cpp cover the protocol behavior;
// these tests cover the file it writes, which the daemon must be able to rely
// on: owner-only permissions (the cache holds pinned client public keys and
// addresses) and a whole-file, crash-safe replacement.
//
// Every test runs in a scratch directory made with dqvn_test::TempDir so two
// users on the same host, or two test runs at once, never clash.  Privacy is
// asserted with Platform::file_is_private() on both platforms.

#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include "ClientCache.h"
#include "Platform.h"
#include "crypto/P384KeyPair.h"
#include "p384_key_fixtures.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{
    dqvn::ClientInfo
    make_client(const std::string& id)
    {
        dqvn::ClientInfo info;
        info.id = id;
        info.pubkey = "-----BEGIN PUBLIC KEY-----\n" + id + "\n-----END PUBLIC KEY-----\n";
        info.lastAddress = "192.0.2.1";
        info.lastMessage = 1700000000;
        return info;
    }
}

class ClientCacheSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientCacheSuite);
    CPPUNIT_TEST(testAddPersistsAndReloads);
    CPPUNIT_TEST(testCacheFileIsOwnerOnly);
    CPPUNIT_TEST(testCacheWriteIsAtomic);
    CPPUNIT_TEST(testUpdateUnknownClientAddsNothing);
    CPPUNIT_TEST(testSetPubkeyPinsOnlyWhenEmpty);
    CPPUNIT_TEST(testClientByFingerprintP384Encodings);
    CPPUNIT_TEST_SUITE_END();

public:
    void testAddPersistsAndReloads();
    void testCacheFileIsOwnerOnly();
    void testCacheWriteIsAtomic();
    void testUpdateUnknownClientAddsNothing();
    void testSetPubkeyPinsOnlyWhenEmpty();
    void testClientByFingerprintP384Encodings();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientCacheSuite);

void
ClientCacheSuite::testAddPersistsAndReloads()
{
    dqvn_test::TempDir scratch("dqvn-clientcache-test-");
    const fs::path path = scratch.path() / "client-info.json";
    {
        dqvn::ClientCache cache(path.string());
        CPPUNIT_ASSERT(cache.add("test", make_client("c_alpha")));
    }

    dqvn::ClientCache reloaded(path.string());
    const std::optional<dqvn::ClientInfo> info =
        reloaded.client_info("test", "c_alpha");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("c_alpha"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("192.0.2.1"), info->lastAddress);
}

// The cache records pinned client public keys and addresses, so the file is
// owner-only (0600), and a file left world-readable by an earlier release is
// tightened on the next save.
void
ClientCacheSuite::testCacheFileIsOwnerOnly()
{
    dqvn::Platform& platform = dqvn::Platform::instance();
    dqvn_test::TempDir scratch("dqvn-clientcache-test-");
    const fs::path path = scratch.path() / "client-info.json";
    dqvn::ClientCache cache(path.string());
    CPPUNIT_ASSERT(cache.add("test", make_client("c_beta")));

    // The file is owner-only: mode 0600 on POSIX, an owner-only DACL on
    // Windows.
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));

    // A file left shared is tightened by the next save.
    CPPUNIT_ASSERT(dqvn_test::make_file_shared(path));
    CPPUNIT_ASSERT(!platform.file_is_private(path.string()));
    CPPUNIT_ASSERT(cache.add("test", make_client("c_gamma")));
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));
}

// A save replaces the file atomically: the JSON on disk is always complete and
// no mkstemp() temporary is left behind.
void
ClientCacheSuite::testCacheWriteIsAtomic()
{
    dqvn_test::TempDir scratch("dqvn-clientcache-test-");
    const fs::path path = scratch.path() / "client-info.json";
    {
        dqvn::ClientCache cache(path.string());
        CPPUNIT_ASSERT(cache.add("test", make_client("c_delta")));
    }

    std::size_t entries = 0;
    for (const auto& entry : fs::directory_iterator(scratch.path())) {
        (void)entry;
        ++entries;
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), entries);

    // The file is still complete, loadable JSON with the entry intact.
    dqvn::ClientCache reloaded(path.string());
    CPPUNIT_ASSERT(reloaded.has("test", "c_delta"));
}

// Updating an id the cache does not know must not create an entry.  A mutable
// reference obtained with std::map::operator[] would insert a bogus empty
// ClientInfo that save() then serializes and that add() can never correct,
// because the TOFU invariant refuses to overwrite an existing id.  The update
// is refused instead, leaving the id free for a genuine first contact.
void
ClientCacheSuite::testUpdateUnknownClientAddsNothing()
{
    dqvn_test::TempDir scratch("dqvn-clientcache-test-");
    const fs::path path = scratch.path() / "client-info.json";
    {
        dqvn::ClientCache cache(path.string());
        cache.update_last_seen("test", "c_ghost", "192.0.2.9", 1700000000);
        cache.update_last_message("test", "c_ghost", 1700000001);
        // An unknown network gets the same guarantee as an unknown id.
        cache.update_last_message("other", "c_ghost", 1700000001);

        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), cache.size());
        CPPUNIT_ASSERT(!cache.has("test", "c_ghost"));
        CPPUNIT_ASSERT(!cache.has("other", "c_ghost"));
        CPPUNIT_ASSERT(!cache.client_info("test", "c_ghost").has_value());

        // The refused updates leave the id free for a real first use, which
        // stores the full record rather than an empty one.
        CPPUNIT_ASSERT(cache.add("test", make_client("c_ghost")));
        const std::optional<dqvn::ClientInfo> added =
            cache.client_info("test", "c_ghost");
        CPPUNIT_ASSERT(added.has_value());
        CPPUNIT_ASSERT_EQUAL(std::string("192.0.2.1"), added->lastAddress);
    }

    dqvn::ClientCache reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), reloaded.size());
    const std::optional<dqvn::ClientInfo> info =
        reloaded.client_info("test", "c_ghost");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("-----BEGIN PUBLIC KEY-----\n"
                                     "c_ghost\n"
                                     "-----END PUBLIC KEY-----\n"),
                         info->pubkey);
}

// set_pubkey() repairs an entry whose key was never learned, and only that
// one: it refuses an entry that already carries a key (the TOFU invariant --
// the caller rejects a mismatch separately), an unknown id, and an unknown
// network, and it ignores an empty key.  The repair is persisted, so a restart
// keeps it.
void
ClientCacheSuite::testSetPubkeyPinsOnlyWhenEmpty()
{
    dqvn_test::TempDir scratch("dqvn-clientcache-test-");
    const fs::path path = scratch.path() / "client-info.json";
    {
        dqvn::ClientCache cache(path.string());

        // An entry with no key: what a hello accepted without validation left
        // behind.
        dqvn::ClientInfo keyless;
        keyless.id = "c_unpinned";
        keyless.lastAddress = "192.0.2.7";
        keyless.lastMessage = 1700000000;
        CPPUNIT_ASSERT(cache.add("test", keyless));

        // A key is pinned once.
        CPPUNIT_ASSERT(cache.set_pubkey("test", "c_unpinned", "pem-first"));
        // A second key never replaces it.
        CPPUNIT_ASSERT(!cache.set_pubkey("test", "c_unpinned", "pem-second"));
        // An unknown id, an unknown network, and an empty key change nothing.
        CPPUNIT_ASSERT(!cache.set_pubkey("test", "c_unknown", "pem-first"));
        CPPUNIT_ASSERT(!cache.set_pubkey("other", "c_unpinned", "pem-first"));
        CPPUNIT_ASSERT(!cache.set_pubkey("test", "c_unpinned", ""));

        const std::optional<dqvn::ClientInfo> info =
            cache.client_info("test", "c_unpinned");
        CPPUNIT_ASSERT(info.has_value());
        CPPUNIT_ASSERT_EQUAL(std::string("pem-first"), info->pubkey);
        CPPUNIT_ASSERT(!cache.has("test", "c_unknown"));
        CPPUNIT_ASSERT(!cache.has("other", "c_unpinned"));
    }

    dqvn::ClientCache reloaded(path.string());
    const std::optional<dqvn::ClientInfo> info =
        reloaded.client_info("test", "c_unpinned");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("pem-first"), info->pubkey);
}

// client_by_fingerprint() computes the normalized P-384 fingerprint from
// either PEM point encoding, and skips a key of an unsupported algorithm
// whose fingerprint the generic loader does not compute.
void
ClientCacheSuite::testClientByFingerprintP384Encodings()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string compressed = dqvn_test::p384_compressed_public_pem(key);
    const std::string uncompressed = key.public_key_pem();
    const std::string fingerprint = key.fingerprint_wire();
    CPPUNIT_ASSERT(compressed != uncompressed);

    dqvn_test::TempDir scratch("dqvn-clientcache-p384-");
    dqvn::ClientCache cache((scratch.path() / "client-info.json").string());
    dqvn::ClientInfo compressed_client;
    compressed_client.id = "C_comp1";
    compressed_client.pubkey = compressed;
    CPPUNIT_ASSERT(cache.add("test", compressed_client));
    const std::optional<dqvn::ClientInfo> found_compressed =
        cache.client_by_fingerprint("test", fingerprint);
    CPPUNIT_ASSERT(found_compressed.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("C_comp1"), found_compressed->id);

    dqvn::ClientCache uncompressed_cache(
        (scratch.path() / "client-info2.json").string());
    dqvn::ClientInfo uncompressed_client;
    uncompressed_client.id = "C_uncomp1";
    uncompressed_client.pubkey = uncompressed;
    CPPUNIT_ASSERT(uncompressed_cache.add("test", uncompressed_client));
    const std::optional<dqvn::ClientInfo> found_uncompressed =
        uncompressed_cache.client_by_fingerprint("test", fingerprint);
    CPPUNIT_ASSERT(found_uncompressed.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("C_uncomp1"), found_uncompressed->id);

    dqvn::ClientInfo unsupported_client;
    unsupported_client.id = "C_x255191";
    unsupported_client.pubkey = dqvn_test::unsupported_x25519_public_pem();
    CPPUNIT_ASSERT(cache.add("test", unsupported_client));
    CPPUNIT_ASSERT(!cache.client_by_fingerprint(
                        "test",
                        dqvn_test::unsupported_x25519_public_fingerprint())
                        .has_value());
}
