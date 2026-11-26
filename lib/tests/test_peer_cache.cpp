// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::PeerCache (lib/src/PeerCache.cpp, folded into
// libdqvn.so), run via `make test` (cppunit).  The class keeps a per-network
// set of peers (address + port) persisted as one JSON file, written on change
// and read back at construction.  Every test uses an explicit path in a scratch
// directory made with dqvn_test::TempDir, so the tests never read or write the
// platform configuration directory and two users on one host (or two runs at
// once) never share a cache file.

#include <boost/asio/ip/address.hpp>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <ctime>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

#include "PeerCache.h"
#include "Platform.h"
#include "test_support.h"
#include "PublicIpAddress.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

void
write_text(const fs::path& path, const std::string& text)
{
    std::ofstream out(path);
    out << text;
}

std::string
read_text(const fs::path& path)
{
    std::ifstream in(path);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

#ifndef _WIN32
// The inode of `path`, or 0 when it cannot be examined.  A write to the cache
// goes through Platform::write_file_atomic(), which renames a fresh temporary
// over the destination, so a real write always changes the inode.  The
// modification time cannot be used for this: its resolution is coarse enough
// that two writes in quick succession carry the same timestamp, so an
// assertion that the file is untouched would pass even when it was rewritten.
// POSIX-only, like the permission assertions below.
unsigned long long
inode_of(const fs::path& path)
{
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0)
        return 0;
    return static_cast<unsigned long long>(st.st_ino);
}
#endif

// A peer at `address` on `port`, for constructing test expectations.
dqvn::Peer
make_peer(const std::string& address, uint16_t port)
{
    return dqvn::Peer{boost::asio::ip::make_address(address), port};
}

// The IRC discovery nick that advertises a node at `address` on `port`, as
// irc_identity_from_address derives it for the discovery channel.
std::string
discovery_nick(const std::string& address, uint16_t port)
{
    return dqvn::irc_identity_from_address(
        boost::asio::ip::make_address(address), port).nick;
}

} // namespace

class PeerCacheSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PeerCacheSuite);
    CPPUNIT_TEST(testEmptyWhenMissing);
    CPPUNIT_TEST(testAddPersistsAndReloads);
    CPPUNIT_TEST(testAddDuplicateNoStateChangeNoWrite);
    CPPUNIT_TEST(testPerNetworkIsolation);
    CPPUNIT_TEST(testRemove);
    CPPUNIT_TEST(testRemoveAbsentNoWrite);
    CPPUNIT_TEST(testIPv4AndIPv6);
    CPPUNIT_TEST(testV4MappedNormalized);
    CPPUNIT_TEST(testBracketedIPv6Accepted);
    CPPUNIT_TEST(testInvalidAddressThrows);
    CPPUNIT_TEST(testLoadMalformedFile);
    CPPUNIT_TEST(testLoadSkipsInvalidEntry);
    CPPUNIT_TEST(testJsonFormat);
    CPPUNIT_TEST(testCachePath);
    CPPUNIT_TEST(testAddIrcPeersDiscovers);
    CPPUNIT_TEST(testAddIrcPeersIgnoresPlainNicks);
    CPPUNIT_TEST(testAddIrcPeersSkipsMalformed);
    CPPUNIT_TEST(testAddIrcPeersSkipsSelf);
    CPPUNIT_TEST(testAddIrcPeersKeepsSelfWhenNotIgnoring);
    CPPUNIT_TEST(testAddIrcPeersSelfIdentitiesPerPort);
    CPPUNIT_TEST(testAddIrcPeersEmptyNicks);
    CPPUNIT_TEST(testAddIrcPeersDedups);
    CPPUNIT_TEST(testAddDnsPeersResolvesNumeric);
    CPPUNIT_TEST(testAddDnsPeersResolvesLocalhost);
    CPPUNIT_TEST(testAddDnsPeersWellKnownHosts);
    CPPUNIT_TEST(testAddDnsPeersUnknownHostWarns);
    CPPUNIT_TEST(testAddDnsPeersDedups);
    CPPUNIT_TEST(testAddFallbackSeedsAdds);
    CPPUNIT_TEST(testAddFallbackSeedsSkipsMalformed);
    CPPUNIT_TEST(testAddFallbackSeedsDedups);
    CPPUNIT_TEST(testAddFallbackSeedsEmpty);
    CPPUNIT_TEST(testPeerInfoDefaults);
    CPPUNIT_TEST(testRecordAttempt);
    CPPUNIT_TEST(testRecordConnect);
    CPPUNIT_TEST(testRecordAttemptSetsNextRetryAt);
    CPPUNIT_TEST(testRecordConnectResetsBackoff);
    CPPUNIT_TEST(testRetryBackoffCaps);
    CPPUNIT_TEST(testNextRetryAtPersists);
    CPPUNIT_TEST(testSetPeerIdentity);
    CPPUNIT_TEST(testNewFieldsPersistAndReload);
    CPPUNIT_TEST(testLoadOldFormatBackwardCompat);
    CPPUNIT_TEST(testRecordAttemptCreatesPeer);
    CPPUNIT_TEST(testPeersWithInfo);
    CPPUNIT_TEST(testAddIdentity);
    CPPUNIT_TEST(testAddIdentityEmptyId);
    CPPUNIT_TEST(testAddIdentityDuplicate);
    CPPUNIT_TEST(testIdentityPerNetworkIsolation);
    CPPUNIT_TEST(testIdentityPersistsAndReloads);
    CPPUNIT_TEST(testIdentityUserAgentPersists);
    CPPUNIT_TEST(testAddressPeerUserAgentPersists);
    CPPUNIT_TEST(testIdentityJsonFormat);
    CPPUNIT_TEST(testRemoveIdentity);
    CPPUNIT_TEST(testIdentityDoesNotAppearInPeers);
    CPPUNIT_TEST(testSizeIncludesIdentities);
    CPPUNIT_TEST(testLoadIdentityOnlyFile);
    CPPUNIT_TEST(testAddressPeerWithIdLookup);
    CPPUNIT_TEST(testAddressPeerWithIdInIdentities);
    CPPUNIT_TEST(testAddressPeerWithIdRemoveCleansIndex);
    CPPUNIT_TEST(testAddressPeerWithIdPersistsAndReloads);
    CPPUNIT_TEST(testPeerInfoSelfDefaultsFalse);
    CPPUNIT_TEST(testSetPeerSelfPersistsAndReloads);
    CPPUNIT_TEST(testSetPeerSelfUnchangedNoWrite);
    CPPUNIT_TEST(testAddDnsPeersSkipsSelf);
    CPPUNIT_TEST(testAddFallbackSeedsSkipsSelf);
    CPPUNIT_TEST(testSetIdentityUserAgentUpdatesIdentityOnly);
    CPPUNIT_TEST(testSetIdentityUserAgentUpdatesAddressPeer);
    CPPUNIT_TEST(testSetIdentityUserAgentAbsentIdNoWrite);
    CPPUNIT_TEST(testSetIdentityCommentUpdates);
    CPPUNIT_TEST(testSetIdentityPubkeyPinsEmptyKey);
    CPPUNIT_TEST(testSetIdentityPubkeyNeverReplaces);
    CPPUNIT_TEST(testSetIdentityPubkeyAbsentId);
    CPPUNIT_TEST(testSetIdentityPubkeyPersistsAndReloads);
    CPPUNIT_TEST(testDemoteAddressPeerKeepsAddress);
    CPPUNIT_TEST(testDemoteIdentityOnlyRemoves);
    CPPUNIT_TEST(testDemoteAbsentNoWrite);
    CPPUNIT_TEST(testCacheFileIsOwnerOnly);
    CPPUNIT_TEST(testCacheWriteIsAtomic);
    CPPUNIT_TEST(testSetPeerFieldsUnchangedNoWrite);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    // A unique scratch directory per test, so two test runs on one host (or
    // two users) never share a cache file.  Tests build their paths from it.
    std::unique_ptr<dqvn_test::TempDir> dir_;

    fs::path scratch_dir() const
    {
        return dir_->path();
    }

    void testEmptyWhenMissing();
    void testAddPersistsAndReloads();
    void testAddDuplicateNoStateChangeNoWrite();
    void testPerNetworkIsolation();
    void testRemove();
    void testRemoveAbsentNoWrite();
    void testIPv4AndIPv6();
    void testV4MappedNormalized();
    void testBracketedIPv6Accepted();
    void testInvalidAddressThrows();
    void testLoadMalformedFile();
    void testLoadSkipsInvalidEntry();
    void testJsonFormat();
    void testCachePath();
    void testAddIrcPeersDiscovers();
    void testAddIrcPeersIgnoresPlainNicks();
    void testAddIrcPeersSkipsMalformed();
    void testAddIrcPeersSkipsSelf();
    void testAddIrcPeersKeepsSelfWhenNotIgnoring();
    void testAddIrcPeersSelfIdentitiesPerPort();
    void testAddIrcPeersEmptyNicks();
    void testAddIrcPeersDedups();
    void testAddDnsPeersResolvesNumeric();
    void testAddDnsPeersResolvesLocalhost();
    void testAddDnsPeersWellKnownHosts();
    void testAddDnsPeersUnknownHostWarns();
    void testAddDnsPeersDedups();
    void testAddFallbackSeedsAdds();
    void testAddFallbackSeedsSkipsMalformed();
    void testAddFallbackSeedsDedups();
    void testAddFallbackSeedsEmpty();
    void testPeerInfoDefaults();
    void testRecordAttempt();
    void testRecordConnect();
    void testRecordAttemptSetsNextRetryAt();
    void testRecordConnectResetsBackoff();
    void testRetryBackoffCaps();
    void testNextRetryAtPersists();
    void testSetPeerIdentity();
    void testNewFieldsPersistAndReload();
    void testLoadOldFormatBackwardCompat();
    void testRecordAttemptCreatesPeer();
    void testPeersWithInfo();
    void testAddIdentity();
    void testAddIdentityEmptyId();
    void testAddIdentityDuplicate();
    void testIdentityPerNetworkIsolation();
    void testIdentityPersistsAndReloads();
    void testIdentityUserAgentPersists();
    void testAddressPeerUserAgentPersists();
    void testIdentityJsonFormat();
    void testRemoveIdentity();
    void testIdentityDoesNotAppearInPeers();
    void testSizeIncludesIdentities();
    void testLoadIdentityOnlyFile();
    void testAddressPeerWithIdLookup();
    void testAddressPeerWithIdInIdentities();
    void testAddressPeerWithIdRemoveCleansIndex();
    void testAddressPeerWithIdPersistsAndReloads();
    void testPeerInfoSelfDefaultsFalse();
    void testSetPeerSelfPersistsAndReloads();
    void testSetPeerSelfUnchangedNoWrite();
    void testAddDnsPeersSkipsSelf();
    void testAddFallbackSeedsSkipsSelf();
    void testSetIdentityUserAgentUpdatesIdentityOnly();
    void testSetIdentityUserAgentUpdatesAddressPeer();
    void testSetIdentityUserAgentAbsentIdNoWrite();
    void testSetIdentityCommentUpdates();
    void testSetIdentityPubkeyPinsEmptyKey();
    void testSetIdentityPubkeyNeverReplaces();
    void testSetIdentityPubkeyAbsentId();
    void testSetIdentityPubkeyPersistsAndReloads();
    void testDemoteAddressPeerKeepsAddress();
    void testDemoteIdentityOnlyRemoves();
    void testDemoteAbsentNoWrite();
    void testCacheFileIsOwnerOnly();
    void testCacheWriteIsAtomic();
    void testSetPeerFieldsUnchangedNoWrite();
};

CPPUNIT_TEST_SUITE_REGISTRATION(PeerCacheSuite);

void
PeerCacheSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-peercache-test-");
}

void
PeerCacheSuite::tearDown()
{
    dir_.reset();
}

// A missing cache file is an empty cache, and loading must not create it.
void
PeerCacheSuite::testEmptyWhenMissing()
{
    const fs::path path = scratch_dir() / "does-not-exist.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
    CPPUNIT_ASSERT(cache.peers("main").empty());
    CPPUNIT_ASSERT(!cache.contains("main", make_peer("127.0.0.1", 16230)));
    CPPUNIT_ASSERT(!fs::exists(path));
}

// Peers added to a cache are written to disk and read back by a fresh cache on
// the same path.
void
PeerCacheSuite::testAddPersistsAndReloads()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    {
        dqvn::PeerCache cache(path.string());
        CPPUNIT_ASSERT(cache.add("test", "10.1.1.1", 16230));
        CPPUNIT_ASSERT(cache.add("test", "10.1.1.2", 16230));
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
    }
    // The first cache is destroyed; the reloaded one reads the file back.
    dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), reloaded.size());
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("10.1.1.1", 16230)));
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("10.1.1.2", 16230)));
}

// The required dedup behavior: adding a peer already in the cache changes no
// state and writes nothing to disk (the file's mtime and contents are
// untouched).
void
PeerCacheSuite::testAddDuplicateNoStateChangeNoWrite()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("127.0.0.1", 16230);
    CPPUNIT_ASSERT(cache.add("test", peer));
    CPPUNIT_ASSERT(fs::exists(path));
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    const std::string contents = read_text(path);

    CPPUNIT_ASSERT(!cache.add("test", peer));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.size());
#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));
}

// The same peer in two networks is a separate entry in each; the JSON document
// carries both network keys.
void
PeerCacheSuite::testPerNetworkIsolation()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    CPPUNIT_ASSERT(cache.add("main", peer));
    CPPUNIT_ASSERT(cache.add("test", peer));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.peers("main").size());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.peers("test").size());
    CPPUNIT_ASSERT(cache.remove("main", peer));
    CPPUNIT_ASSERT(!cache.contains("main", peer));
    CPPUNIT_ASSERT(cache.contains("test", peer));

    const nlohmann::json doc = nlohmann::json::parse(read_text(path));
    // Removing the last "main" peer drops the empty network key entirely.
    CPPUNIT_ASSERT(!doc.contains("main"));
    CPPUNIT_ASSERT(doc.contains("test"));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), doc["test"].size());
}

// remove() drops the peer, persists the change, and removes the network key
// when its set empties.
void
PeerCacheSuite::testRemove()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("10.0.0.5", 16230);
    CPPUNIT_ASSERT(cache.add("test", peer));
    CPPUNIT_ASSERT(cache.contains("test", peer));

    CPPUNIT_ASSERT(cache.remove("test", peer));
    CPPUNIT_ASSERT(!cache.contains("test", peer));
    CPPUNIT_ASSERT(cache.peers("test").empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
    const nlohmann::json doc = nlohmann::json::parse(read_text(path));
    CPPUNIT_ASSERT(!doc.contains("test"));
}

// Removing a peer that is absent (wrong peer, or unknown network) changes
// nothing and writes nothing.
void
PeerCacheSuite::testRemoveAbsentNoWrite()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("10.0.0.5", 16230);
    CPPUNIT_ASSERT(cache.add("test", peer));
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    const std::string contents = read_text(path);

    CPPUNIT_ASSERT(!cache.remove("test", make_peer("10.0.0.6", 16230)));
    CPPUNIT_ASSERT(!cache.remove("nosuch", peer));
#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));
}

// IPv4 and IPv6 peers coexist in the same set and both survive a reload.
void
PeerCacheSuite::testIPv4AndIPv6()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer v4 = make_peer("192.168.0.1", 16230);
    const dqvn::Peer v6 = make_peer("2001:db8::1", 16230);
    CPPUNIT_ASSERT(cache.add("test", v4));
    CPPUNIT_ASSERT(cache.add("test", v6));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
    CPPUNIT_ASSERT(cache.contains("test", v4));
    CPPUNIT_ASSERT(cache.contains("test", v6));

    const dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), reloaded.size());
    CPPUNIT_ASSERT(reloaded.contains("test", v4));
    CPPUNIT_ASSERT(reloaded.contains("test", v6));
}

// A v4-mapped IPv6 spelling ("::ffff:127.0.0.1") and the bare IPv4 denote the
// same peer and deduplicate to one entry, stored in IPv4 form.
void
PeerCacheSuite::testV4MappedNormalized()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer v4 = make_peer("127.0.0.1", 16230);
    const dqvn::Peer v4_mapped = make_peer("::ffff:127.0.0.1", 16230);
    CPPUNIT_ASSERT(cache.add("test", v4_mapped));
    CPPUNIT_ASSERT(cache.contains("test", v4));
    CPPUNIT_ASSERT(!cache.add("test", v4));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.size());
    const nlohmann::json doc = nlohmann::json::parse(read_text(path));
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"),
                         doc["test"][0]["address"].get<std::string>());
}

// The string form of add() accepts a bracketed IPv6 literal.
void
PeerCacheSuite::testBracketedIPv6Accepted()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add("test", "[::1]", 16230));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("::1", 16230)));
}

// An unparseable address string is rejected, not silently ignored.
void
PeerCacheSuite::testInvalidAddressThrows()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_THROW(cache.add("test", "not an ip address", 16230),
                         std::invalid_argument);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
}

// A cache file that is not valid JSON is skipped with a warning and the cache
// starts empty; loading never throws.
void
PeerCacheSuite::testLoadMalformedFile()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    write_text(path, "this is not json {");
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
    CPPUNIT_ASSERT(cache.peers("main").empty());

    // A JSON document that is not an object is likewise treated as empty.
    write_text(path, "[ 1, 2, 3 ]");
    const dqvn::PeerCache not_object(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), not_object.size());
}

// A bad entry in an otherwise valid file is skipped; the good entries load.
void
PeerCacheSuite::testLoadSkipsInvalidEntry()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    write_text(path,
        "{\n"
        "  \"main\": [\n"
        "    { \"address\": \"10.0.0.1\", \"port\": 16240 },\n"
        "    { \"address\": \"not-an-ip\", \"port\": 16240 },\n"
        "    { \"address\": \"10.0.0.2\", \"port\": 0 }\n"
        "  ]\n"
        "}\n");
    dqvn::PeerCache cache(path.string());
    const std::set<dqvn::Peer> peers = cache.peers("main");
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), peers.size());
    CPPUNIT_ASSERT(cache.contains("main", make_peer("10.0.0.1", 16240)));
}

// The written document matches the {"network": [{"address","port"}]} schema:
// a JSON object of per-network arrays, indented, with a trailing newline.
void
PeerCacheSuite::testJsonFormat()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    cache.add("main", "159.203.162.152", 16240);
    cache.add("test", "2001:470:1f07:152c::2", 16230);

    const nlohmann::json doc = nlohmann::json::parse(read_text(path));
    CPPUNIT_ASSERT(doc.is_object());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), doc["main"].size());
    CPPUNIT_ASSERT_EQUAL(std::string("159.203.162.152"),
                         doc["main"][0]["address"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(16240, doc["main"][0]["port"].get<int>());
    // Identity and connectivity fields are always serialized, null when
    // unknown or zero.
    CPPUNIT_ASSERT(doc["main"][0]["id"].is_null());
    CPPUNIT_ASSERT(doc["main"][0]["pubkey"].is_null());
    CPPUNIT_ASSERT(doc["main"][0]["comment"].is_null());
    CPPUNIT_ASSERT(doc["main"][0]["lastAttempt"].is_null());
    CPPUNIT_ASSERT(doc["main"][0]["lastConnect"].is_null());
    CPPUNIT_ASSERT_EQUAL(0, doc["main"][0]["connectAttemptCount"].get<int>());
    CPPUNIT_ASSERT_EQUAL(0, doc["main"][0]["connectSuccessCount"].get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("2001:470:1f07:152c::2"),
                         doc["test"][0]["address"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(16230, doc["test"][0]["port"].get<int>());

    const std::string text = read_text(path);
    CPPUNIT_ASSERT(text.back() == '\n');
}

// cache_path() points at the peer-cache.json file in the platform config
// directory.
void
PeerCacheSuite::testCachePath()
{
    const std::string path = dqvn::PeerCache::cache_path();
    CPPUNIT_ASSERT(!path.empty());
    CPPUNIT_ASSERT_EQUAL(std::string("peer-cache.json"),
                         fs::path(path).filename().string());
}

// add_irc_peers decodes the "__"-prefixed discovery nicks into peers and adds
// them under the network; IPv4 and IPv6 peers alike, and the entry persists to
// a cache reloaded from the same path.
void
PeerCacheSuite::testAddIrcPeersDiscovers()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<std::string> nicks = {
        discovery_nick("203.0.113.9", 16230),
        discovery_nick("2001:db8::1", 16230),
    };
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2),
                         dqvn::add_irc_peers(cache, "test", nicks,
                                             false, {}, "__"));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.9", 16230)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("2001:db8::1", 16230)));

    const dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("203.0.113.9", 16230)));
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("2001:db8::1", 16230)));
}

// Ordinary channel users (no discovery prefix) are ignored; only discovery
// nicks count toward the added total.
void
PeerCacheSuite::testAddIrcPeersIgnoresPlainNicks()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<std::string> nicks = {
        discovery_nick("203.0.113.9", 16230),
        "alice",          // ordinary channel user
        "@bob",           // op-prefixed user
        "#channel",       // a channel name, not a nick
        discovery_nick("203.0.113.10", 16240),
    };
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2),
                         dqvn::add_irc_peers(cache, "test", nicks,
                                             false, {}, "__"));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.9", 16230)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.10", 16240)));
}

// A nick that carries the discovery prefix but does not decode is skipped with
// a warning; the peers that do decode are still added.
void
PeerCacheSuite::testAddIrcPeersSkipsMalformed()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<std::string> nicks = {
        discovery_nick("203.0.113.9", 16230),
        "__!!!!",         // not valid base64url
    };
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                         dqvn::add_irc_peers(cache, "test", nicks,
                                             false, {}, "__"));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.size());
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.9", 16230)));
}

// With ignore_self enabled (the node's behavior) a peer is skipped only when
// its address AND port match one of the host's own advertised identities: the
// node's own nick (own public address + listening port) is excluded, but a
// peer on the same address with a different port, or on a different address,
// is still cached.  The v4-mapped spelling of the own address still matches.
void
PeerCacheSuite::testAddIrcPeersSkipsSelf()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const uint16_t listen_port = 16230;
    const std::vector<dqvn::Peer> self = {make_peer("203.0.113.8", listen_port)};

    // The node's own identity (address + listening port) is excluded; a peer
    // on another address and a peer sharing the address but on a different
    // port are kept.
    const std::vector<std::string> nicks = {
        discovery_nick("203.0.113.8", listen_port),   // own identity: skip
        discovery_nick("203.0.113.9", listen_port),   // a real peer
        discovery_nick("203.0.113.8", 16231),         // same address, other port
    };
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2),
                         dqvn::add_irc_peers(cache, "test", nicks, true, self, "__"));
    CPPUNIT_ASSERT(!cache.contains("test", make_peer("203.0.113.8", listen_port)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.9", listen_port)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.8", 16231)));

    // The v4-mapped spelling of the own address still excludes the identity.
    const std::vector<std::string> mapped = {
        discovery_nick("203.0.113.8", 16232),
    };
    const std::vector<dqvn::Peer> mapped_self = {make_peer("::ffff:203.0.113.8", 16232)};
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0),
                         dqvn::add_irc_peers(cache, "test", mapped, true,
                                             mapped_self, "__"));
    CPPUNIT_ASSERT(!cache.contains("test", make_peer("203.0.113.8", 16232)));
}

// With ignore_self disabled (the client's behavior) every discovered peer is
// cached, including the local node's own identity: for the client a co-located
// node is a valid connection target, not itself.
void
PeerCacheSuite::testAddIrcPeersKeepsSelfWhenNotIgnoring()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    // A non-empty self identity list that is ignored outright.
    const std::vector<dqvn::Peer> self = {make_peer("203.0.113.8", 16230)};
    const std::vector<std::string> nicks = {
        discovery_nick("203.0.113.8", 16230),   // the local node's identity
        discovery_nick("203.0.113.9", 16230),
    };
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2),
                         dqvn::add_irc_peers(cache, "test", nicks, false, self, "__"));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.8", 16230)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.9", 16230)));
}

// Each self identity carries its own port (the advertiseAddr case): a peer is
// excluded only when both its address and port match a self identity, so two
// advertised identities on the same address but different ports each exclude
// only their own peer.
void
PeerCacheSuite::testAddIrcPeersSelfIdentitiesPerPort()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<dqvn::Peer> self = {
        make_peer("203.0.113.8", 16230),   // advertised port 16230
        make_peer("203.0.113.8", 16240),   // same address, advertised port 16240
    };
    const std::vector<std::string> nicks = {
        discovery_nick("203.0.113.8", 16230),   // matches first identity: skip
        discovery_nick("203.0.113.8", 16240),   // matches second identity: skip
        discovery_nick("203.0.113.8", 16231),   // same address, unadvertised port
        discovery_nick("203.0.113.9", 16230),   // different address
    };
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2),
                         dqvn::add_irc_peers(cache, "test", nicks, true, self, "__"));
    CPPUNIT_ASSERT(!cache.contains("test", make_peer("203.0.113.8", 16230)));
    CPPUNIT_ASSERT(!cache.contains("test", make_peer("203.0.113.8", 16240)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.8", 16231)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.9", 16230)));
}

// An empty nick list adds nothing and (no change to the cache) writes nothing.
void
PeerCacheSuite::testAddIrcPeersEmptyNicks()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0),
                         dqvn::add_irc_peers(cache, "test", {},
                                             false, {}, "__"));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
    CPPUNIT_ASSERT(!fs::exists(path));
}

// Re-running discovery for the same nick list finds nothing new: no state
// change and no write to disk (the file's mtime and contents are untouched).
void
PeerCacheSuite::testAddIrcPeersDedups()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<std::string> nicks = {discovery_nick("203.0.113.9", 16230)};
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                         dqvn::add_irc_peers(cache, "test", nicks,
                                             false, {}, "__"));
    CPPUNIT_ASSERT(fs::exists(path));
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    const std::string contents = read_text(path);

    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0),
                         dqvn::add_irc_peers(cache, "test", nicks,
                                             false, {}, "__"));
#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));
}

// A numeric address resolves without any DNS round trip (getaddrinfo parses
// the literal directly), so this deterministically exercises the v4 and v6
// getaddrinfo conversion paths offline.  The seeded peers carry the network's
// default node port and persist to a cache reloaded from the same path.
void
PeerCacheSuite::testAddDnsPeersResolvesNumeric()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                         dqvn::add_dns_peers(cache, "test", "127.0.0.1", 16230));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                         dqvn::add_dns_peers(cache, "test", "::1", 16230));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
    CPPUNIT_ASSERT(cache.contains("test", make_peer("127.0.0.1", 16230)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("::1", 16230)));

    const dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("127.0.0.1", 16230)));
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("::1", 16230)));
}

// "localhost" resolves through the hosts file with no network round trip, so
// this deterministically exercises a real (non-numeric) hostname offline: the
// well-known loopback peer is cached on the network's default port.
void
PeerCacheSuite::testAddDnsPeersResolvesLocalhost()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const size_t added = dqvn::add_dns_peers(cache, "test", "localhost", 16230);
    CPPUNIT_ASSERT(added >= 1);
    CPPUNIT_ASSERT(cache.contains("test", make_peer("127.0.0.1", 16230)));
    // Any AAAA record the host also lists resolves to ::1, but the IPv4
    // loopback above is the one every hosts file guarantees.
    const std::set<dqvn::Peer> peers = cache.peers("test");
    CPPUNIT_ASSERT_EQUAL(added, peers.size());
    for (const dqvn::Peer& peer : peers)
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(16230), peer.port);
}

// A real well-known host exercises live DNS when the resolver and network are
// available.  The test accepts either outcome: when the lookup succeeds, the
// cached peers must be well-formed (v4 or v6) on the network's default port;
// when the resolver is unreachable or the host has no A or AAAA record, the
// lookup fails gracefully (a warning, 0 added, cache untouched) rather than
// crashing, so the test is deterministic on an offline CI host.
void
PeerCacheSuite::testAddDnsPeersWellKnownHosts()
{
    const char* const hosts[] = {"example.com", "www.iana.org", "ns1.google.com"};
    for (size_t i = 0; i < sizeof(hosts) / sizeof(hosts[0]); ++i) {
        const fs::path path =
            scratch_dir() / ("dns-well-known-" + std::to_string(i) + ".json");
        dqvn::PeerCache cache(path.string());
        const size_t added = dqvn::add_dns_peers(cache, "test", hosts[i], 16230);
        if (added == 0) {
            CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
            continue;   // no resolver or no records: the graceful-failure path ran
        }
        const std::set<dqvn::Peer> peers = cache.peers("test");
        CPPUNIT_ASSERT_EQUAL(added, peers.size());
        for (const dqvn::Peer& peer : peers) {
            CPPUNIT_ASSERT(peer.address.is_v4() || peer.address.is_v6());
            CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(16230), peer.port);
        }
    }
}

// ".invalid" is reserved (RFC 2606) never to resolve, so the lookup fails
// deterministically on any host.  The failure is graceful: a warning is
// logged, the cache is left untouched, and no cache file is written, so a
// not-yet-created seed host cannot stop the node or client from starting.
void
PeerCacheSuite::testAddDnsPeersUnknownHostWarns()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0),
                         dqvn::add_dns_peers(cache, "test",
                                             "no-such-host.invalid", 16230));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
    CPPUNIT_ASSERT(!fs::exists(path));
}

// Re-seeding the same host finds nothing new: no state change and no write to
// disk (the file's mtime and contents are untouched), exactly as add_irc_peers
// deduplicates.  "127.0.0.1" resolves deterministically offline.
void
PeerCacheSuite::testAddDnsPeersDedups()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                         dqvn::add_dns_peers(cache, "test", "127.0.0.1", 16230));
    CPPUNIT_ASSERT(fs::exists(path));
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    const std::string contents = read_text(path);

    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0),
                         dqvn::add_dns_peers(cache, "test", "127.0.0.1", 16230));
#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));
}

// add_fallback_seeds parses each "address:port" seed carrying its own port
// (IPv4 bare, IPv6 bracketed) and adds the peers under the network; the
// entries persist to a cache reloaded from the same path.
void
PeerCacheSuite::testAddFallbackSeedsAdds()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<std::string> seeds = {
        "203.0.113.9:16231",
        "[2001:db8::1]:16241",
    };
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2),
                         dqvn::add_fallback_seeds(cache, "test", seeds));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.9", 16231)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("2001:db8::1", 16241)));

    const dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("203.0.113.9", 16231)));
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("2001:db8::1", 16241)));
}

// A malformed seed (no port, an unbracketed IPv6 literal, an empty string) is
// skipped; the seeds that parse are still added.
void
PeerCacheSuite::testAddFallbackSeedsSkipsMalformed()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<std::string> seeds = {
        "203.0.113.9:16231",
        "203.0.113.10",         // no port
        "2001:db8::1:16241",    // unbracketed IPv6: colons ambiguous with the port
        "",                     // empty
    };
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                         dqvn::add_fallback_seeds(cache, "test", seeds));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.size());
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.9", 16231)));
}

// Re-seeding the same entries finds nothing new: no state change and no write
// to disk (the file's mtime and contents are untouched), exactly as the DNS
// and IRC seeding deduplicate.
void
PeerCacheSuite::testAddFallbackSeedsDedups()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<std::string> seeds = {"203.0.113.9:16231"};
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                         dqvn::add_fallback_seeds(cache, "test", seeds));
    CPPUNIT_ASSERT(fs::exists(path));
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    const std::string contents = read_text(path);

    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0),
                         dqvn::add_fallback_seeds(cache, "test", seeds));
#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));
}

// An empty seed list adds nothing and (no change to the cache) writes nothing.
void
PeerCacheSuite::testAddFallbackSeedsEmpty()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0),
                         dqvn::add_fallback_seeds(cache, "test", {}));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
    CPPUNIT_ASSERT(!fs::exists(path));
}

// A newly added peer has default (zero/empty) PeerInfo values.
void
PeerCacheSuite::testPeerInfoDefaults()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    cache.add("test", peer);

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(0), info->lastAttempt);
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(0), info->lastConnect);
    CPPUNIT_ASSERT_EQUAL(0, info->connectAttemptCount);
    CPPUNIT_ASSERT_EQUAL(0, info->connectSuccessCount);
    CPPUNIT_ASSERT(info->id.empty());
    CPPUNIT_ASSERT(info->pubkey.empty());
    CPPUNIT_ASSERT(info->comment.empty());
}

// record_attempt increments the attempt count and sets lastAttempt to a
// recent timestamp.
void
PeerCacheSuite::testRecordAttempt()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    cache.add("test", peer);

    const int64_t before = static_cast<int64_t>(std::time(nullptr));
    cache.record_attempt("test", peer);
    const int64_t after = static_cast<int64_t>(std::time(nullptr));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT(info->lastAttempt >= before && info->lastAttempt <= after);
    CPPUNIT_ASSERT_EQUAL(1, info->connectAttemptCount);
    CPPUNIT_ASSERT_EQUAL(0, info->connectSuccessCount);

    // A second attempt increments again.
    cache.record_attempt("test", peer);
    const std::optional<dqvn::PeerInfo> info2 = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info2.has_value());
    CPPUNIT_ASSERT_EQUAL(2, info2->connectAttemptCount);
}

// record_connect increments the success count and sets both lastAttempt and
// lastConnect to a recent timestamp.
void
PeerCacheSuite::testRecordConnect()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    cache.add("test", peer);

    const int64_t before = static_cast<int64_t>(std::time(nullptr));
    cache.record_connect("test", peer);
    const int64_t after = static_cast<int64_t>(std::time(nullptr));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT(info->lastAttempt >= before && info->lastAttempt <= after);
    CPPUNIT_ASSERT(info->lastConnect >= before && info->lastConnect <= after);
    CPPUNIT_ASSERT_EQUAL(1, info->connectSuccessCount);
    // record_connect does not touch the attempt counter.
    CPPUNIT_ASSERT_EQUAL(0, info->connectAttemptCount);

    // A second connect increments again.
    cache.record_connect("test", peer);
    const std::optional<dqvn::PeerInfo> info2 = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info2.has_value());
    CPPUNIT_ASSERT_EQUAL(2, info2->connectSuccessCount);
}

// record_attempt arms the retry gate: nextRetryAt is lastAttempt plus the
// backoff for the new consecutive-attempt count, and it grows with each
// failure.
void
PeerCacheSuite::testRecordAttemptSetsNextRetryAt()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    cache.add("test", peer);

    cache.record_attempt("test", peer);
    const std::optional<dqvn::PeerInfo> first = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(first.has_value());
    CPPUNIT_ASSERT_EQUAL(first->lastAttempt + dqvn::retry_backoff_seconds(1),
                         first->nextRetryAt);
    CPPUNIT_ASSERT(first->nextRetryAt > first->lastAttempt);

    cache.record_attempt("test", peer);
    const std::optional<dqvn::PeerInfo> second = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(second.has_value());
    CPPUNIT_ASSERT_EQUAL(2, second->connectAttemptCount);
    // The second backoff is longer than the first (exponential growth).
    const int64_t first_delay = first->nextRetryAt - first->lastAttempt;
    const int64_t second_delay = second->nextRetryAt - second->lastAttempt;
    CPPUNIT_ASSERT(second_delay > first_delay);
}

// A successful connect resets the failure counter and clears the retry gate,
// so the next attempt starts from the shortest backoff again.
void
PeerCacheSuite::testRecordConnectResetsBackoff()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    cache.add("test", peer);

    cache.record_attempt("test", peer);
    cache.record_attempt("test", peer);
    CPPUNIT_ASSERT(cache.peer_info("test", peer)->connectAttemptCount == 2);

    cache.record_connect("test", peer);
    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(0, info->connectAttemptCount);
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(0), info->nextRetryAt);
}

// The backoff helper is exponential up to a ceiling, and returns 0 for a peer
// that has not failed (so a never-attempted peer is due immediately).
void
PeerCacheSuite::testRetryBackoffCaps()
{
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(0), dqvn::retry_backoff_seconds(0));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(0), dqvn::retry_backoff_seconds(-3));
    CPPUNIT_ASSERT(dqvn::retry_backoff_seconds(1) > 0);
    CPPUNIT_ASSERT(dqvn::retry_backoff_seconds(2) > dqvn::retry_backoff_seconds(1));

    // The exponent is capped: a very large attempt count still yields a
    // bounded delay, and the sequence never decreases.
    const int64_t huge = dqvn::retry_backoff_seconds(1000);
    CPPUNIT_ASSERT(huge > 0);
    CPPUNIT_ASSERT(huge == dqvn::retry_backoff_seconds(1001));
    CPPUNIT_ASSERT(huge >= dqvn::retry_backoff_seconds(10));
}

// The retry gate survives a save/reload, so a peer's backoff is honoured
// across process restarts rather than resetting to "due now".
void
PeerCacheSuite::testNextRetryAtPersists()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    int64_t recorded = 0;
    {
        dqvn::PeerCache cache(path.string());
        const dqvn::Peer peer = make_peer("10.0.0.9", 16230);
        cache.add("test", peer);
        cache.record_attempt("test", peer);
        recorded = cache.peer_info("test", peer)->nextRetryAt;
        CPPUNIT_ASSERT(recorded > 0);
    }

    const dqvn::PeerCache reloaded(path.string());
    const std::optional<dqvn::PeerInfo> info =
        reloaded.peer_info("test", make_peer("10.0.0.9", 16230));
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(recorded, info->nextRetryAt);
    CPPUNIT_ASSERT_EQUAL(1, info->connectAttemptCount);
}

// Setting identity fields updates the PeerInfo and persists them.
void
PeerCacheSuite::testSetPeerIdentity()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    cache.add("test", peer);

    cache.set_peer_id("test", peer, "abc-123");
    cache.set_peer_pubkey("test", peer, "-----BEGIN PUBLIC KEY-----\nABCD\n-----END PUBLIC KEY-----");
    cache.set_peer_comment("test", peer, "a reliable peer");
    cache.set_peer_userAgent("test", peer, "dqvn-client/1.0");

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("abc-123"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("-----BEGIN PUBLIC KEY-----\nABCD\n-----END PUBLIC KEY-----"),
                         info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("a reliable peer"), info->comment);
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn-client/1.0"), info->userAgent);
}

// All new PeerInfo fields survive a save and reload of the cache file, and the
// address+port membership is preserved alongside.
void
PeerCacheSuite::testNewFieldsPersistAndReload()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    {
        dqvn::PeerCache cache(path.string());
        const dqvn::Peer peer = make_peer("10.0.0.1", 16230);
        cache.add("test", peer);
        cache.set_peer_id("test", peer, "peer-uuid");
        cache.set_peer_pubkey("test", peer, "pem-data");
        cache.set_peer_comment("test", peer, "hello");
        cache.set_peer_userAgent("test", peer, "dqvn-node/1.0");
        cache.record_attempt("test", peer);
        cache.record_connect("test", peer);
    }

    const dqvn::PeerCache reloaded(path.string());
    const dqvn::Peer peer = make_peer("10.0.0.1", 16230);
    CPPUNIT_ASSERT(reloaded.contains("test", peer));

    const std::optional<dqvn::PeerInfo> info = reloaded.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT(info->lastAttempt > 0);
    CPPUNIT_ASSERT(info->lastConnect > 0);
    // The successful connect resets the failure counter and the retry gate, so
    // the recorded attempt is not left behind.
    CPPUNIT_ASSERT_EQUAL(0, info->connectAttemptCount);
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(0), info->nextRetryAt);
    CPPUNIT_ASSERT_EQUAL(1, info->connectSuccessCount);
    CPPUNIT_ASSERT_EQUAL(std::string("peer-uuid"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("pem-data"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("hello"), info->comment);
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn-node/1.0"), info->userAgent);
}

// An old-format cache file (address+port only) loads without error, and every
// peer carries default PeerInfo values.
void
PeerCacheSuite::testLoadOldFormatBackwardCompat()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    write_text(path,
        "{\n"
        "  \"main\": [\n"
        "    {\"address\": \"203.0.113.1\", \"port\": 16240},\n"
        "    {\"address\": \"2001:db8::1\", \"port\": 16240}\n"
        "  ]\n"
        "}\n");
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
    CPPUNIT_ASSERT(cache.contains("main", make_peer("203.0.113.1", 16240)));
    CPPUNIT_ASSERT(cache.contains("main", make_peer("2001:db8::1", 16240)));

    // Every peer from the old-format file has default info.
    const std::optional<dqvn::PeerInfo> info =
        cache.peer_info("main", make_peer("203.0.113.1", 16240));
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(0), info->lastAttempt);
    CPPUNIT_ASSERT(info->id.empty());
    CPPUNIT_ASSERT(info->pubkey.empty());
}

// record_attempt on a peer not yet cached creates the peer with default info
// and then records the attempt, so callers can use it without an explicit add.
void
PeerCacheSuite::testRecordAttemptCreatesPeer()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("10.0.0.2", 16230);
    CPPUNIT_ASSERT(!cache.contains("test", peer));

    cache.record_attempt("test", peer);
    CPPUNIT_ASSERT(cache.contains("test", peer));
    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(1, info->connectAttemptCount);
    CPPUNIT_ASSERT(info->lastAttempt > 0);
}

// peers_with_info returns the full map of peer-to-info, allowing callers to
// iterate over metadata alongside the peer identity.
void
PeerCacheSuite::testPeersWithInfo()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer p1 = make_peer("10.0.0.1", 16230);
    const dqvn::Peer p2 = make_peer("10.0.0.2", 16230);
    cache.add("test", p1);
    cache.add("test", p2);
    cache.set_peer_comment("test", p1, "first");
    cache.set_peer_userAgent("test", p1, "agent-one");

    const std::map<dqvn::Peer, dqvn::PeerInfo> with_info =
        cache.peers_with_info("test");
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), with_info.size());
    auto it = with_info.find(p1);
    CPPUNIT_ASSERT(it != with_info.end());
    CPPUNIT_ASSERT_EQUAL(std::string("first"), it->second.comment);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-one"), it->second.userAgent);

    it = with_info.find(p2);
    CPPUNIT_ASSERT(it != with_info.end());
    CPPUNIT_ASSERT(it->second.comment.empty());
    CPPUNIT_ASSERT(it->second.userAgent.empty());
}

// add_identity stores an id+pubkey+comment record with no address or port.
void
PeerCacheSuite::testAddIdentity()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add_identity("test", "node-uuid-1",
                                      "pem-data-here",
                                      "",
                                      "known via NodeHello"));
    CPPUNIT_ASSERT(cache.has_identity("test", "node-uuid-1"));
    const std::optional<dqvn::PeerInfo> info =
        cache.identity_info("test", "node-uuid-1");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("node-uuid-1"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("pem-data-here"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("known via NodeHello"), info->comment);
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(0), info->lastAttempt);
}

// An empty id is rejected (no insertion, no write).
void
PeerCacheSuite::testAddIdentityEmptyId()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(!cache.add_identity("test", ""));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
    CPPUNIT_ASSERT(!fs::exists(path));
}

// Adding the same identity twice is a no-op (no state change, no write).
void
PeerCacheSuite::testAddIdentityDuplicate()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add_identity("test", "dup-id"));
    CPPUNIT_ASSERT(fs::exists(path));
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    const std::string contents = read_text(path);

    CPPUNIT_ASSERT(!cache.add_identity("test", "dup-id"));
#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));
}

// Identities in different networks are isolated.
void
PeerCacheSuite::testIdentityPerNetworkIsolation()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add_identity("main", "id-a"));
    CPPUNIT_ASSERT(cache.add_identity("test", "id-a"));
    CPPUNIT_ASSERT(cache.has_identity("main", "id-a"));
    CPPUNIT_ASSERT(cache.has_identity("test", "id-a"));
    CPPUNIT_ASSERT(!cache.has_identity("nosuch", "id-a"));
}

// Identity entries carry userAgent through add_identity.
void
PeerCacheSuite::testIdentityUserAgentPersists()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add_identity("test", "agent-id",
                                      "pubkey-value",
                                      "agent-string",
                                      "comment-value"));
    const std::optional<dqvn::PeerInfo> info =
        cache.identity_info("test", "agent-id");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("agent-string"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-value"), info->comment);
}

// Address-keyed peers carry userAgent through save and reload.
void
PeerCacheSuite::testAddressPeerUserAgentPersists()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    {
        dqvn::PeerCache cache(path.string());
        const dqvn::Peer peer = make_peer("10.0.0.2", 16230);
        cache.add("test", peer);
        cache.set_peer_userAgent("test", peer, "dqvn-node/2.0");
        cache.set_peer_comment("test", peer, "my comment");
    }
    dqvn::PeerCache reloaded(path.string());
    const dqvn::Peer peer = make_peer("10.0.0.2", 16230);
    const std::optional<dqvn::PeerInfo> info =
        reloaded.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn-node/2.0"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("my comment"), info->comment);
}

// Identities survive a save and reload.
void
PeerCacheSuite::testIdentityPersistsAndReloads()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    {
        dqvn::PeerCache cache(path.string());
        CPPUNIT_ASSERT(cache.add_identity("test", "id-1", "key-abc", "agent-v1", "hello"));
    }
    dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT(reloaded.has_identity("test", "id-1"));
    const std::optional<dqvn::PeerInfo> info =
        reloaded.identity_info("test", "id-1");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("id-1"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("key-abc"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-v1"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("hello"), info->comment);
}

// Identity-only entries serialize with address:null and port:null.
void
PeerCacheSuite::testIdentityJsonFormat()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    cache.add_identity("main", "node-xyz", "pubkey-data");

    const nlohmann::json doc = nlohmann::json::parse(read_text(path));
    CPPUNIT_ASSERT(doc.is_object());
    CPPUNIT_ASSERT(doc.contains("main"));
    const auto& entry = doc["main"][0];
    CPPUNIT_ASSERT(entry["address"].is_null());
    CPPUNIT_ASSERT(entry["port"].is_null());
    CPPUNIT_ASSERT_EQUAL(std::string("node-xyz"),
                         entry["id"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("pubkey-data"),
                         entry["pubkey"].get<std::string>());
    CPPUNIT_ASSERT(entry["comment"].is_null());
    CPPUNIT_ASSERT(entry["userAgent"].is_null());
    CPPUNIT_ASSERT(entry["lastAttempt"].is_null());
    CPPUNIT_ASSERT_EQUAL(0, entry["connectAttemptCount"].get<int>());
    CPPUNIT_ASSERT_EQUAL(0, entry["connectSuccessCount"].get<int>());
}

// remove_identity drops the record and persists.
void
PeerCacheSuite::testRemoveIdentity()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add_identity("test", "to-go"));
    CPPUNIT_ASSERT(cache.has_identity("test", "to-go"));

    CPPUNIT_ASSERT(cache.remove_identity("test", "to-go"));
    CPPUNIT_ASSERT(!cache.has_identity("test", "to-go"));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());

    // Removing an absent identity changes nothing.
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    CPPUNIT_ASSERT(!cache.remove_identity("test", "no-such"));
    // Second remove writes nothing (size is 0, no state change): the file the
    // first remove wrote is still there and unchanged.
#ifndef _WIN32
    CPPUNIT_ASSERT(fs::exists(path));
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
}

// Identity-only records do not appear in peers() or peers_with_info().
void
PeerCacheSuite::testIdentityDoesNotAppearInPeers()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    cache.add_identity("test", "id-only");
    cache.add("test", "10.0.0.1", 16230);

    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.peers("test").size());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                          cache.peers_with_info("test").size());
}

// size() counts both peer and identity entries.
void
PeerCacheSuite::testSizeIncludesIdentities()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
    cache.add("test", "10.0.0.1", 16230);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.size());
    cache.add_identity("test", "id-only");
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
}

// A cache file with only identity entries loads correctly (no address/port
// on any entry).
void
PeerCacheSuite::testLoadIdentityOnlyFile()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    write_text(path,
        "{\n"
        "  \"main\": [\n"
        "    {\n"
        "      \"address\": null,\n"
        "      \"port\": null,\n"
        "      \"id\": \"id-a\",\n"
        "      \"pubkey\": \"key-a\",\n"
        "      \"comment\": \"no address yet\"\n"
        "    }\n"
        "  ]\n"
        "}\n");
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.size());
    CPPUNIT_ASSERT(cache.has_identity("main", "id-a"));
    CPPUNIT_ASSERT(!cache.has_identity("main", "no-such"));
    const std::optional<dqvn::PeerInfo> info =
        cache.identity_info("main", "id-a");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("id-a"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("key-a"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("no address yet"), info->comment);
    // No address-keyed peer exists.
    CPPUNIT_ASSERT(cache.peers("main").empty());
}

// An address-keyed peer whose id is set can be looked up by identity too.
void
PeerCacheSuite::testAddressPeerWithIdLookup()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("10.0.0.1", 16230);
    cache.add("test", peer);
    CPPUNIT_ASSERT(!cache.has_identity("test", "my-id"));
    CPPUNIT_ASSERT(!cache.identity_info("test", "my-id").has_value());

    cache.set_peer_id("test", peer, "my-id");
    CPPUNIT_ASSERT(cache.has_identity("test", "my-id"));
    const std::optional<dqvn::PeerInfo> info =
        cache.identity_info("test", "my-id");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("my-id"), info->id);
}

// identities() includes address-keyed peers that have non-empty ids.
void
PeerCacheSuite::testAddressPeerWithIdInIdentities()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer p1 = make_peer("10.0.0.1", 16230);
    const dqvn::Peer p2 = make_peer("10.0.0.2", 16230);
    cache.add("test", p1);
    cache.add("test", p2);
    cache.set_peer_id("test", p1, "id-a");
    // p2 has no id set, so only id-a appears.
    const std::map<std::string, dqvn::PeerInfo> ids =
        cache.identities("test");
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), ids.size());
    CPPUNIT_ASSERT(ids.find("id-a") != ids.end());
    CPPUNIT_ASSERT(ids.find("no-such") == ids.end());
}

// Removing a peer that had an id clears it from identity lookups too.
void
PeerCacheSuite::testAddressPeerWithIdRemoveCleansIndex()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("10.0.0.1", 16230);
    cache.add("test", peer);
    cache.set_peer_id("test", peer, "gone");
    CPPUNIT_ASSERT(cache.has_identity("test", "gone"));

    cache.remove("test", peer);
    CPPUNIT_ASSERT(!cache.has_identity("test", "gone"));
    CPPUNIT_ASSERT(!cache.identity_info("test", "gone").has_value());
    CPPUNIT_ASSERT(cache.identities("test").empty());
}

// Saving and reloading an address-keyed peer with an id preserves
// identity-by-id lookup.
void
PeerCacheSuite::testAddressPeerWithIdPersistsAndReloads()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    {
        dqvn::PeerCache cache(path.string());
        const dqvn::Peer peer = make_peer("10.0.0.1", 16230);
        cache.add("test", peer);
        cache.set_peer_id("test", peer, "persistent-id");
    }
    dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT(reloaded.has_identity("test", "persistent-id"));
    const std::optional<dqvn::PeerInfo> info =
        reloaded.identity_info("test", "persistent-id");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("persistent-id"), info->id);
    // The address-keyed entry is still there too.
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("10.0.0.1", 16230)));
}

// A newly added peer is not marked self.
void
PeerCacheSuite::testPeerInfoSelfDefaultsFalse()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    cache.add("test", peer);
    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT(!info->self);
}

// set_peer_self persists and survives a reload; the entry stays a peer (so it
// is still discoverable and shared in nodeDiscoveryResp) and keeps its id.
void
PeerCacheSuite::testSetPeerSelfPersistsAndReloads()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    {
        dqvn::PeerCache cache(path.string());
        const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
        cache.add("test", peer);
        cache.set_peer_id("test", peer, "my-node-id");
        cache.set_peer_self("test", peer, true);
        const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
        CPPUNIT_ASSERT(info.has_value());
        CPPUNIT_ASSERT(info->self);
    }
    dqvn::PeerCache reloaded(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    CPPUNIT_ASSERT(reloaded.contains("test", peer));
    const std::optional<dqvn::PeerInfo> info = reloaded.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT(info->self);
    CPPUNIT_ASSERT_EQUAL(std::string("my-node-id"), info->id);
}

// Setting the flag to its current value, or clearing it on an uncached peer,
// writes nothing to disk.
void
PeerCacheSuite::testSetPeerSelfUnchangedNoWrite()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    cache.add("test", peer);
    cache.set_peer_self("test", peer, true);

#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    const std::string contents = read_text(path);
    cache.set_peer_self("test", peer, true);   // unchanged
#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));

    // Clearing the flag on a peer that is not cached is a no-op.
    const dqvn::Peer other = make_peer("203.0.113.10", 16230);
    cache.set_peer_self("test", other, false);
    CPPUNIT_ASSERT(!cache.contains("test", other));
}

// A DNS seed that resolves to one of the node's own advertised identities is
// skipped; the same address on a different port is a different identity and is
// kept.
void
PeerCacheSuite::testAddDnsPeersSkipsSelf()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<dqvn::Peer> self = {make_peer("127.0.0.1", 16230)};
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0),
                         dqvn::add_dns_peers(cache, "test", "127.0.0.1",
                                             16230, self));
    CPPUNIT_ASSERT(!cache.contains("test", make_peer("127.0.0.1", 16230)));

    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                         dqvn::add_dns_peers(cache, "test", "127.0.0.1",
                                             16231, self));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("127.0.0.1", 16231)));
}

// A fallback seed matching one of the node's own identities is skipped; the
// other seeds are still added.
void
PeerCacheSuite::testAddFallbackSeedsSkipsSelf()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const std::vector<dqvn::Peer> self = {make_peer("203.0.113.9", 16230)};
    const std::vector<std::string> seeds = {
        "203.0.113.9:16230",   // own identity: skip
        "203.0.113.10:16230",  // a real peer
    };
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                         dqvn::add_fallback_seeds(cache, "test", seeds, self));
    CPPUNIT_ASSERT(!cache.contains("test", make_peer("203.0.113.9", 16230)));
    CPPUNIT_ASSERT(cache.contains("test", make_peer("203.0.113.10", 16230)));
}

// set_identity_userAgent() refreshes the userAgent on an identity-only record.
void
PeerCacheSuite::testSetIdentityUserAgentUpdatesIdentityOnly()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add_identity("test", "node-a", "key-a", "agent-v1",
                                      "comment-v1"));

    cache.set_identity_userAgent("test", "node-a", "agent-v2");
    const std::optional<dqvn::PeerInfo> info =
        cache.identity_info("test", "node-a");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("agent-v2"), info->userAgent);
    // The key and comment are untouched: only the named field changes.
    CPPUNIT_ASSERT_EQUAL(std::string("key-a"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-v1"), info->comment);
}

// set_identity_userAgent() reaches an address-keyed peer through its id.
void
PeerCacheSuite::testSetIdentityUserAgentUpdatesAddressPeer()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("10.0.0.1", 16230);
    cache.add("test", peer);
    cache.set_peer_id("test", peer, "node-a");
    cache.set_peer_userAgent("test", peer, "agent-v1");

    cache.set_identity_userAgent("test", "node-a", "agent-v2");

    const std::optional<dqvn::PeerInfo> by_id =
        cache.identity_info("test", "node-a");
    CPPUNIT_ASSERT(by_id.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("agent-v2"), by_id->userAgent);
    // The same entry is what the address lookup returns.
    const std::optional<dqvn::PeerInfo> by_addr =
        cache.peer_info("test", peer);
    CPPUNIT_ASSERT(by_addr.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("agent-v2"), by_addr->userAgent);
}

// An id that is not cached changes nothing and writes nothing.
void
PeerCacheSuite::testSetIdentityUserAgentAbsentIdNoWrite()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    cache.add_identity("test", "node-a", "key-a", "agent-v1");
    CPPUNIT_ASSERT(fs::exists(path));
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    const std::string contents = read_text(path);

    cache.set_identity_userAgent("test", "no-such-id", "agent-v2");
    cache.set_identity_userAgent("test", "", "agent-v2");
    cache.set_identity_userAgent("test", "node-a", "");   // empty: no change

#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));
}

// set_identity_comment() refreshes the comment without touching the key.
void
PeerCacheSuite::testSetIdentityCommentUpdates()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add_identity("test", "node-a", "key-a", "agent-v1",
                                      "old comment"));

    cache.set_identity_comment("test", "node-a", "new comment");

    const std::optional<dqvn::PeerInfo> info =
        cache.identity_info("test", "node-a");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("new comment"), info->comment);
    CPPUNIT_ASSERT_EQUAL(std::string("key-a"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-v1"), info->userAgent);
}

// A cached identity with no key (learned from a discovery response without a
// publicKey) has its key pinned on first use, and the change persists.
void
PeerCacheSuite::testSetIdentityPubkeyPinsEmptyKey()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add_identity("test", "node-a"));   // no pubkey

    CPPUNIT_ASSERT(cache.set_identity_pubkey("test", "node-a", "key-a"));
    const std::optional<dqvn::PeerInfo> info =
        cache.identity_info("test", "node-a");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("key-a"), info->pubkey);

    dqvn::PeerCache reloaded(path.string());
    const std::optional<dqvn::PeerInfo> rinfo =
        reloaded.identity_info("test", "node-a");
    CPPUNIT_ASSERT(rinfo.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("key-a"), rinfo->pubkey);
}

// TOFU invariant: a key already pinned for an id is never replaced, even by a
// different key.
void
PeerCacheSuite::testSetIdentityPubkeyNeverReplaces()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add_identity("test", "node-a", "key-a"));

    CPPUNIT_ASSERT(!cache.set_identity_pubkey("test", "node-a", "key-b"));
    const std::optional<dqvn::PeerInfo> info =
        cache.identity_info("test", "node-a");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("key-a"), info->pubkey);
}

// A key for an id that is not cached is not stored: pinning is for an existing
// record, never a way to create one.
void
PeerCacheSuite::testSetIdentityPubkeyAbsentId()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(!cache.set_identity_pubkey("test", "node-a", "key-a"));
    CPPUNIT_ASSERT(!cache.set_identity_pubkey("test", "", "key-a"));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
    CPPUNIT_ASSERT(!fs::exists(path));
}

// A key pinned on an address-keyed peer through its id is visible from both
// lookups.
void
PeerCacheSuite::testSetIdentityPubkeyPersistsAndReloads()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    const dqvn::Peer peer = make_peer("10.0.0.1", 16230);
    {
        dqvn::PeerCache cache(path.string());
        cache.add("test", peer);
        cache.set_peer_id("test", peer, "node-a");
        CPPUNIT_ASSERT(cache.set_identity_pubkey("test", "node-a", "key-a"));
        // A second call cannot replace it.
        CPPUNIT_ASSERT(!cache.set_identity_pubkey("test", "node-a", "key-b"));
    }
    dqvn::PeerCache reloaded(path.string());
    const std::optional<dqvn::PeerInfo> info =
        reloaded.identity_info("test", "node-a");
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("key-a"), info->pubkey);
    CPPUNIT_ASSERT(reloaded.contains("test", peer));
}

// The peer cache records pinned peer public keys and addresses, so the file is
// owner-only (0600), and a file left world-readable by an earlier release is
// tightened on the next save.
void
PeerCacheSuite::testCacheFileIsOwnerOnly()
{
    dqvn::Platform& platform = dqvn::Platform::instance();
    dqvn_test::TempDir scratch("dqvn-peercache-perm-");
    const fs::path path = scratch.path() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    CPPUNIT_ASSERT(cache.add("test", make_peer("10.9.9.9", 16230)));

    // The file is owner-only: mode 0600 on POSIX, an owner-only DACL on
    // Windows.
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));

    // A file left shared is tightened by the next save.
    CPPUNIT_ASSERT(dqvn_test::make_file_shared(path));
    CPPUNIT_ASSERT(!platform.file_is_private(path.string()));
    CPPUNIT_ASSERT(cache.add("test", make_peer("10.9.9.10", 16230)));
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));
}

// A save replaces the file atomically: the JSON on disk is always complete and
// no mkstemp() temporary is left behind.
void
PeerCacheSuite::testCacheWriteIsAtomic()
{
    dqvn_test::TempDir scratch("dqvn-peercache-atomic-");
    const fs::path path = scratch.path() / "peer-cache.json";
    {
        dqvn::PeerCache cache(path.string());
        CPPUNIT_ASSERT(cache.add("test", make_peer("10.9.9.11", 16230)));
    }

    // The directory holds only the cache file, and it parses as complete JSON.
    std::size_t entries = 0;
    for (const auto& entry : fs::directory_iterator(scratch.path())) {
        (void)entry;
        ++entries;
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), entries);

    dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT(reloaded.contains("test", make_peer("10.9.9.11", 16230)));
}

// Setting a peer's id, pubkey, comment or userAgent to the value it already
// holds writes nothing, so a repeated discovery response that reports the same
// peer does not rewrite the file once per field.  A field that actually changes
// still writes, and the value reaching disk is the changed one.
void
PeerCacheSuite::testSetPeerFieldsUnchangedNoWrite()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("203.0.113.9", 16230);
    CPPUNIT_ASSERT(cache.add("test", peer));
    cache.set_peer_id("test", peer, "node-a");
    cache.set_peer_pubkey("test", peer, "KEY-A");
    cache.set_peer_comment("test", peer, "comment-a");
    cache.set_peer_userAgent("test", peer, "agent-a");

    // Each setter is now given exactly the value already stored.
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif
    const std::string contents = read_text(path);
    cache.set_peer_id("test", peer, "node-a");
    cache.set_peer_pubkey("test", peer, "KEY-A");
    cache.set_peer_comment("test", peer, "comment-a");
    cache.set_peer_userAgent("test", peer, "agent-a");
#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));

    // A changed value is still persisted, so the no-write path above cannot be
    // hiding a dropped update.
    cache.set_peer_comment("test", peer, "comment-b");
    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("comment-b"), info->comment);
    CPPUNIT_ASSERT_EQUAL(std::string("node-a"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-A"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-a"), info->userAgent);
}

// Demoting an address-keyed peer forgets its identity fields but keeps the
// address-keyed entry, so the peer stays dialable.  The demoted state (and the
// cleared fields) survives a save and reload.
void
PeerCacheSuite::testDemoteAddressPeerKeepsAddress()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    const dqvn::Peer peer = make_peer("10.0.0.7", 16230);
    {
        dqvn::PeerCache cache(path.string());
        cache.add("test", peer);
        cache.set_peer_id("test", peer, "node-a");
        cache.set_peer_pubkey("test", peer, "key-a");
        cache.set_peer_userAgent("test", peer, "agent-a");
        cache.set_peer_comment("test", peer, "comment-a");
        CPPUNIT_ASSERT(cache.has_identity("test", "node-a"));

        CPPUNIT_ASSERT(cache.demote_identity("test", "node-a"));
        CPPUNIT_ASSERT(!cache.has_identity("test", "node-a"));
        CPPUNIT_ASSERT(!cache.identity_info("test", "node-a").has_value());
        // The address-keyed entry is still present...
        CPPUNIT_ASSERT(cache.contains("test", peer));
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.peers("test").size());
        // ...with every identity field cleared.
        const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
        CPPUNIT_ASSERT(info.has_value());
        CPPUNIT_ASSERT(info->id.empty());
        CPPUNIT_ASSERT(info->pubkey.empty());
        CPPUNIT_ASSERT(info->userAgent.empty());
        CPPUNIT_ASSERT(info->comment.empty());
    }

    dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT(reloaded.contains("test", peer));
    CPPUNIT_ASSERT(!reloaded.has_identity("test", "node-a"));
    const std::optional<dqvn::PeerInfo> info = reloaded.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT(info->id.empty());
    CPPUNIT_ASSERT(info->pubkey.empty());
    CPPUNIT_ASSERT(info->userAgent.empty());
    CPPUNIT_ASSERT(info->comment.empty());
}

// An identity-only record has no address to keep, so demoting it removes the
// record entirely.
void
PeerCacheSuite::testDemoteIdentityOnlyRemoves()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    {
        dqvn::PeerCache cache(path.string());
        CPPUNIT_ASSERT(cache.add_identity("test", "id-only", "key-a", "agent-a", "comment-a"));
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.size());

        CPPUNIT_ASSERT(cache.demote_identity("test", "id-only"));
        CPPUNIT_ASSERT(!cache.has_identity("test", "id-only"));
        CPPUNIT_ASSERT(!cache.identity_info("test", "id-only").has_value());
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), cache.size());
        CPPUNIT_ASSERT(cache.peers("test").empty());
    }

    dqvn::PeerCache reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), reloaded.size());
    CPPUNIT_ASSERT(!reloaded.has_identity("test", "id-only"));
}

// Demoting an identity the cache does not hold returns false and writes
// nothing.
void
PeerCacheSuite::testDemoteAbsentNoWrite()
{
    const fs::path path = scratch_dir() / "peer-cache.json";
    dqvn::PeerCache cache(path.string());
    const dqvn::Peer peer = make_peer("10.0.0.7", 16230);
    cache.add("test", peer);
    cache.set_peer_id("test", peer, "node-a");
    cache.set_peer_pubkey("test", peer, "key-a");

    const std::string contents = read_text(path);
#ifndef _WIN32
    const unsigned long long inode = inode_of(path);
#endif

    CPPUNIT_ASSERT(!cache.demote_identity("test", "no-such-id"));
    CPPUNIT_ASSERT(!cache.demote_identity("test", ""));
    CPPUNIT_ASSERT_EQUAL(contents, read_text(path));
#ifndef _WIN32
    CPPUNIT_ASSERT_EQUAL(inode, inode_of(path));
#endif

    // The cached identity and its address-keyed peer are untouched.
    CPPUNIT_ASSERT(cache.has_identity("test", "node-a"));
    CPPUNIT_ASSERT(cache.contains("test", peer));
    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("node-a"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("key-a"), info->pubkey);
}
