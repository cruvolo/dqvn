// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// Unit tests for dqvn::PeerCache (lib/src/PeerCache.cpp, folded into
// libdqvn.so), run via `make test` (cppunit).  The class keeps a per-network
// set of peers (address + port) persisted as one JSON file, written on change
// and read back at construction.  Every test uses an explicit path in a scratch
// directory under the system temp directory, so the tests never read or write
// the platform configuration directory.

#include <boost/asio/ip/address.hpp>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <set>
#include <string>

#include "PeerCache.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

// A fresh scratch directory for the cache file under test, shared by all
// tests in the suite (the driver runs them sequentially; setUp clears it).
fs::path
scratch_dir()
{
    return fs::temp_directory_path() / "dqvn-peercache-test";
}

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

// A peer at `address` on `port`, for constructing test expectations.
dqvn::Peer
make_peer(const std::string& address, uint16_t port)
{
    return dqvn::Peer{boost::asio::ip::make_address(address), port};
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
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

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
};

CPPUNIT_TEST_SUITE_REGISTRATION(PeerCacheSuite);

void
PeerCacheSuite::setUp()
{
    fs::remove_all(scratch_dir());
    fs::create_directories(scratch_dir());
}

void
PeerCacheSuite::tearDown()
{
    fs::remove_all(scratch_dir());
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
    const fs::file_time_type mtime = fs::last_write_time(path);
    const std::string contents = read_text(path);

    CPPUNIT_ASSERT(!cache.add("test", peer));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), cache.size());
    CPPUNIT_ASSERT(mtime == fs::last_write_time(path));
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
    const fs::file_time_type mtime = fs::last_write_time(path);
    const std::string contents = read_text(path);

    CPPUNIT_ASSERT(!cache.remove("test", make_peer("10.0.0.6", 16230)));
    CPPUNIT_ASSERT(!cache.remove("nosuch", peer));
    CPPUNIT_ASSERT(mtime == fs::last_write_time(path));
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
