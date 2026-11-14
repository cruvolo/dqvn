// (c)2026 Chris Ruvolo K2CR. All rights reserved.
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
// users on the same host, or two test runs at once, never clash.  Permission
// assertions are made only where the platform has POSIX mode bits (Windows has
// no mode bits, only the read-only attribute).

#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include "ClientCache.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{
    // The permission bits of `path`.  The permission assertions are made only
    // where the platform has POSIX mode bits: Windows has no mode bits (only
    // the read-only attribute), so those tests skip there.
    unsigned
    permission_bits(const fs::path& path)
    {
        return static_cast<unsigned>(dqvn_test::file_mode_bits(path));
    }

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
    CPPUNIT_TEST_SUITE_END();

public:
    void testAddPersistsAndReloads();
    void testCacheFileIsOwnerOnly();
    void testCacheWriteIsAtomic();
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
    if (!dqvn_test::has_posix_file_modes())
        return;

    dqvn_test::TempDir scratch("dqvn-clientcache-test-");
    const fs::path path = scratch.path() / "client-info.json";
    dqvn::ClientCache cache(path.string());
    CPPUNIT_ASSERT(cache.add("test", make_client("c_beta")));
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));

    CPPUNIT_ASSERT(dqvn_test::set_file_mode(path, 0644));
    CPPUNIT_ASSERT(cache.add("test", make_client("c_gamma")));
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));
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
