// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for PeerCache::add_with_identity() and for the conflict warnings
// the cache logs when a claim contradicts what it already holds.
//
// A peer learned from a bare address -- an IRC nick, a DNS seed, a fallback
// seed -- has no identity at all, so a dial to it can hold the peer to nothing.
// A peer exchange that names the node at that address must attach the id and
// key to the entry already cached, and must never replace what the cache
// knows: the id and the public key are pinned on first use (TOFU), and a claim
// that disagrees with a pin is refused and logged rather than applied.

#include <boost/asio/ip/address.hpp>
#include <boost/core/null_deleter.hpp>
#include <boost/log/core/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>

#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>

#include "Log.h"
#include "PeerCache.h"
#include "p384_key_fixtures.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

// A peer at `address` on `port`, for constructing test expectations.
dqvn::Peer
make_peer(const std::string& address, uint16_t port)
{
    return dqvn::Peer{boost::asio::ip::make_address(address), port};
}

// Captures log records at warning level and above for the lifetime of the
// object, so a test can assert on the conflict the cache reported.  The sink
// is installed on construction and removed on destruction, which also covers
// the unwind from a failed assertion.
class LogCapture
{
public:
    LogCapture()
        : sink_(boost::make_shared<boost::log::sinks::synchronous_sink<
                    boost::log::sinks::text_ostream_backend>>())
    {
        sink_->locked_backend()->add_stream(
            boost::shared_ptr<std::ostream>(&buffer_, boost::null_deleter()));
        sink_->set_filter(
            boost::log::expressions::attr<dqvn::Severity>("Severity")
                >= dqvn::Severity::warn);
        boost::log::core::get()->add_sink(sink_);
    }

    ~LogCapture()
    {
        boost::log::core::get()->remove_sink(sink_);
    }

    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;

    // Everything captured so far, after flushing the core so the last records
    // are in the buffer.
    std::string text()
    {
        boost::log::core::get()->flush();
        return buffer_.str();
    }

private:
    // Declared first so it outlives the sink that writes to it.
    std::ostringstream buffer_;
    boost::shared_ptr<boost::log::sinks::synchronous_sink<
        boost::log::sinks::text_ostream_backend>> sink_;
};

} // namespace

class PeerCacheIdentitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PeerCacheIdentitySuite);
    CPPUNIT_TEST(testAddWithIdentityCreatesEntry);
    CPPUNIT_TEST(testAddWithIdentityIdentifiesBareAddress);
    CPPUNIT_TEST(testAddWithIdentityIsIdempotent);
    CPPUNIT_TEST(testAddWithIdentityKeepsExistingIdentity);
    CPPUNIT_TEST(testAddWithIdentityRefusesConflictingIdForAddress);
    CPPUNIT_TEST(testAddWithIdentityRefusesConflictingKeyForKnownId);
    CPPUNIT_TEST(testAddWithIdentityIdentifiesAddressForKnownIdWithoutKey);
    CPPUNIT_TEST(testAddWithIdentityFillsOnlyMissingDescriptiveFields);
    CPPUNIT_TEST(testAddWithIdentityWithoutIdStoresKey);
    CPPUNIT_TEST(testSetPeerIdReidentifyingWarns);
    CPPUNIT_TEST(testAddIdentityConflictingKeyWarns);
    CPPUNIT_TEST(testMergedIdentityPersistsAndReloads);
    CPPUNIT_TEST(testSharedIdIndexesEveryAddress);
    CPPUNIT_TEST(testLoadKeepsEveryAddressForSharedId);
    CPPUNIT_TEST(testReidentifyingOneAddressKeepsTheSharedId);
    CPPUNIT_TEST(testClearingPeerIdUnindexesIt);
    CPPUNIT_TEST(testRemoveIdentityClearsIndexedAddress);
    CPPUNIT_TEST(testIdentityByFingerprintP384EncodingsAndTofuText);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testAddWithIdentityCreatesEntry();
    void testAddWithIdentityIdentifiesBareAddress();
    void testAddWithIdentityIsIdempotent();
    void testAddWithIdentityKeepsExistingIdentity();
    void testAddWithIdentityRefusesConflictingIdForAddress();
    void testAddWithIdentityRefusesConflictingKeyForKnownId();
    void testAddWithIdentityIdentifiesAddressForKnownIdWithoutKey();
    void testAddWithIdentityFillsOnlyMissingDescriptiveFields();
    void testAddWithIdentityWithoutIdStoresKey();
    void testSetPeerIdReidentifyingWarns();
    void testAddIdentityConflictingKeyWarns();
    void testMergedIdentityPersistsAndReloads();
    void testSharedIdIndexesEveryAddress();
    void testLoadKeepsEveryAddressForSharedId();
    void testReidentifyingOneAddressKeepsTheSharedId();
    void testClearingPeerIdUnindexesIt();
    void testRemoveIdentityClearsIndexedAddress();
    void testIdentityByFingerprintP384EncodingsAndTofuText();

private:
    // A unique scratch directory per test, so two test runs on one host (or
    // two users) never share a cache file.
    std::unique_ptr<dqvn_test::TempDir> dir_;

    std::string path() const
    {
        return (dir_->path() / "peer-cache.json").string();
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(PeerCacheIdentitySuite);

void
PeerCacheIdentitySuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-peercache-identity-");
}

void
PeerCacheIdentitySuite::tearDown()
{
    dir_.reset();
}

void
PeerCacheIdentitySuite::testAddWithIdentityCreatesEntry()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.1", 16230);

    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_nodeone1",
                                           "KEY-A", "agent-a", "comment-a"));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodeone1"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-A"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-a"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-a"), info->comment);

    // The id resolves to the entry, so a dial to the address can be held to
    // the identity the exchange named for it.
    CPPUNIT_ASSERT(cache.has_identity("test", "N_nodeone1"));
    const std::optional<dqvn::PeerInfo> by_id =
        cache.identity_info("test", "N_nodeone1");
    CPPUNIT_ASSERT_MESSAGE("the id resolves to the entry", by_id.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-A"), by_id->pubkey);
}

void
PeerCacheIdentitySuite::testAddWithIdentityIdentifiesBareAddress()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.2", 16230);

    // The peer is known only as an address, as IRC, DNS and fallback-seed
    // discovery leave it.
    CPPUNIT_ASSERT(cache.add("test", peer));
    const std::optional<dqvn::PeerInfo> bare = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the bare peer is cached", bare.has_value());
    CPPUNIT_ASSERT_MESSAGE("the bare peer has no identity", bare->id.empty());
    CPPUNIT_ASSERT_MESSAGE("the bare peer has no key", bare->pubkey.empty());

    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_nodetwo1",
                                           "KEY-B", "agent-b", "comment-b"));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is still cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodetwo1"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-B"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-b"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-b"), info->comment);

    const std::optional<dqvn::PeerInfo> by_id =
        cache.identity_info("test", "N_nodetwo1");
    CPPUNIT_ASSERT_MESSAGE("the id resolves to the address entry",
                           by_id.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-B"), by_id->pubkey);
}

void
PeerCacheIdentitySuite::testAddWithIdentityIsIdempotent()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.3", 16230);

    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_nodethree1",
                                           "KEY-C", "agent-c", "comment-c"));

    // The same claim again changes nothing, and says so.
    CPPUNIT_ASSERT(!cache.add_with_identity("test", peer, "N_nodethree1",
                                            "KEY-C", "agent-c", "comment-c"));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodethree1"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-C"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-c"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-c"), info->comment);
}

void
PeerCacheIdentitySuite::testAddWithIdentityKeepsExistingIdentity()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.4", 16230);

    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_nodefour1",
                                           "KEY-D", "agent-d", "comment-d"));

    // A peer exchange is a third party's account of the descriptive fields, so
    // it does not refresh them: only a handshake does.
    CPPUNIT_ASSERT(!cache.add_with_identity("test", peer, "N_nodefour1",
                                            "KEY-D", "agent-other",
                                            "comment-other"));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodefour1"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-D"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-d"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-d"), info->comment);
}

void
PeerCacheIdentitySuite::testAddWithIdentityRefusesConflictingIdForAddress()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.5", 16230);

    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_nodefive1",
                                           "KEY-E", "agent-e", "comment-e"));

    LogCapture log;

    // The address is already identified as one node; a claim that it is
    // another is refused whole, so the key it carries is not stored either.
    CPPUNIT_ASSERT(!cache.add_with_identity("test", peer, "N_nodesix1",
                                            "KEY-F", "agent-f", "comment-f"));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodefive1"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-E"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-e"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-e"), info->comment);

    // The refused id was not indexed against the address.
    CPPUNIT_ASSERT(!cache.has_identity("test", "N_nodesix1"));

    const std::string logged = log.text();
    CPPUNIT_ASSERT_MESSAGE("the conflicting claim was not logged: " + logged,
                           logged.find("is already identified as")
                               != std::string::npos);
}

void
PeerCacheIdentitySuite::testAddWithIdentityRefusesConflictingKeyForKnownId()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.6", 16230);

    // The id is known from an earlier contact, pinned to a key.
    CPPUNIT_ASSERT(cache.add_identity("test", "N_nodeseven1", "KEY-G"));
    CPPUNIT_ASSERT(cache.add("test", peer));

    LogCapture log;

    // A claim naming that id with a different key is conflicting information
    // about a node the cache already knows: nothing from it is applied, so the
    // address stays anonymous rather than being bound to an id this peer has
    // not proved itself to be.
    CPPUNIT_ASSERT(!cache.add_with_identity("test", peer, "N_nodeseven1",
                                            "KEY-H", "agent-h", "comment-h"));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_MESSAGE("the conflicting id was applied", info->id.empty());
    CPPUNIT_ASSERT_MESSAGE("the conflicting key was applied",
                           info->pubkey.empty());
    CPPUNIT_ASSERT_MESSAGE("the conflicting userAgent was applied",
                           info->userAgent.empty());
    CPPUNIT_ASSERT_MESSAGE("the conflicting comment was applied",
                           info->comment.empty());

    // The pin is untouched.
    const std::optional<dqvn::PeerInfo> pinned =
        cache.identity_info("test", "N_nodeseven1");
    CPPUNIT_ASSERT_MESSAGE("the pinned identity is cached", pinned.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-G"), pinned->pubkey);

    const std::string logged = log.text();
    CPPUNIT_ASSERT_MESSAGE("the conflicting claim was not logged: " + logged,
                           logged.find("already pinned to a different public "
                                       "key") != std::string::npos);
}

void
PeerCacheIdentitySuite::testAddWithIdentityIdentifiesAddressForKnownIdWithoutKey()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.7", 16230);

    // The id is known without a key: a peer exchange named it but carried no
    // publicKey.
    CPPUNIT_ASSERT(cache.add_identity("test", "N_nodeeight1"));
    CPPUNIT_ASSERT(cache.add("test", peer));

    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_nodeeight1",
                                           "KEY-I", "agent-i", "comment-i"));

    // The address entry gains the id and the key, so a dial to it is held to
    // both.
    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodeeight1"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-I"), info->pubkey);

    // The identity record's own key is not filled from a third party's claim:
    // only a handshake with the node itself pins the key for an id.
    const std::optional<dqvn::PeerInfo> known =
        cache.identity_info("test", "N_nodeeight1");
    CPPUNIT_ASSERT_MESSAGE("the known identity is cached", known.has_value());
    CPPUNIT_ASSERT_MESSAGE("a peer exchange pinned the identity's key",
                           known->pubkey.empty());
}

void
PeerCacheIdentitySuite::testAddWithIdentityFillsOnlyMissingDescriptiveFields()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.8", 16230);

    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_nodenine1",
                                           "KEY-J", "agent-j", ""));

    // The comment is missing, so the claim fills it; the userAgent is already
    // known, so the claim's different one is not applied.
    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_nodenine1",
                                           "KEY-J", "agent-other",
                                           "comment-j"));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("agent-j"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-j"), info->comment);
}

void
PeerCacheIdentitySuite::testAddWithIdentityWithoutIdStoresKey()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.9", 16230);

    // A peer exchange entry that carries a key but no id still pins the key
    // for the address, which is what the dial path's address check uses.
    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "", "KEY-K",
                                           "agent-k", "comment-k"));

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_MESSAGE("an id was invented", info->id.empty());
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-K"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-k"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-k"), info->comment);
}

void
PeerCacheIdentitySuite::testSetPeerIdReidentifyingWarns()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.0.10", 16230);

    CPPUNIT_ASSERT(cache.add("test", peer));
    cache.set_peer_id("test", peer, "N_nodeten1");

    LogCapture log;

    // Re-identifying an address is a conflict the cache cannot resolve, so it
    // makes the change and reports it.
    cache.set_peer_id("test", peer, "N_nodeeleven1");

    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodeeleven1"), info->id);

    // The reverse index follows the change: the old id no longer resolves to
    // the address, the new one does.
    CPPUNIT_ASSERT(!cache.has_identity("test", "N_nodeten1"));
    CPPUNIT_ASSERT(cache.has_identity("test", "N_nodeeleven1"));

    const std::string logged = log.text();
    CPPUNIT_ASSERT_MESSAGE("the re-identification was not logged: " + logged,
                           logged.find("re-identifying") != std::string::npos);
}

void
PeerCacheIdentitySuite::testAddIdentityConflictingKeyWarns()
{
    dqvn::PeerCache cache(path());

    CPPUNIT_ASSERT(cache.add_identity("test", "N_nodetwelve1", "KEY-L"));

    LogCapture log;

    // A first-contact record for a known id that carries a different key is
    // refused: the pinned key is the trusted copy.
    CPPUNIT_ASSERT(!cache.add_identity("test", "N_nodetwelve1", "KEY-M"));

    const std::optional<dqvn::PeerInfo> info =
        cache.identity_info("test", "N_nodetwelve1");
    CPPUNIT_ASSERT_MESSAGE("the identity is cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-L"), info->pubkey);

    const std::string logged = log.text();
    CPPUNIT_ASSERT_MESSAGE("the conflicting key was not logged: " + logged,
                           logged.find("already pinned to a different public "
                                       "key") != std::string::npos);
}

void
PeerCacheIdentitySuite::testMergedIdentityPersistsAndReloads()
{
    const dqvn::Peer peer = make_peer("10.0.0.11", 16230);

    {
        dqvn::PeerCache cache(path());
        CPPUNIT_ASSERT(cache.add("test", peer));
        CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_nodethirteen1",
                                               "KEY-N", "agent-n",
                                               "comment-n"));
        cache.save();
    }

    // A fresh cache reads the merged entry back, including the reverse index
    // that makes the id resolve to the address.
    dqvn::PeerCache reloaded(path());

    const std::optional<dqvn::PeerInfo> info =
        reloaded.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the peer is cached", info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodethirteen1"), info->id);
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-N"), info->pubkey);
    CPPUNIT_ASSERT_EQUAL(std::string("agent-n"), info->userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("comment-n"), info->comment);

    const std::optional<dqvn::PeerInfo> by_id =
        reloaded.identity_info("test", "N_nodethirteen1");
    CPPUNIT_ASSERT_MESSAGE("the id resolves after reload", by_id.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("KEY-N"), by_id->pubkey);
}

// One id carried by two addresses -- a node advertising one listening address
// per public address it has, which is how nodeDiscoveryResp names it -- is
// indexed under both, so the id resolves while either address is cached and
// removing one address does not take the id with it.
void
PeerCacheIdentitySuite::testSharedIdIndexesEveryAddress()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer a1 = make_peer("10.0.1.1", 16230);
    const dqvn::Peer a2 = make_peer("10.0.1.2", 16230);

    CPPUNIT_ASSERT(cache.add_with_identity("test", a1, "N_nodemulti1",
                                           "KEY-O", "agent-o", "comment-o"));
    CPPUNIT_ASSERT(cache.add_with_identity("test", a2, "N_nodemulti1",
                                           "KEY-O", "agent-o", "comment-o"));

    CPPUNIT_ASSERT(cache.has_identity("test", "N_nodemulti1"));
    const std::optional<dqvn::PeerInfo> by_id =
        cache.identity_info("test", "N_nodemulti1");
    CPPUNIT_ASSERT_MESSAGE("the id resolves to one of its addresses",
                           by_id.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nodemulti1"), by_id->id);
    // The id is reported once, not once per address.
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                          cache.identities("test").size());

    // Removing one address leaves the id bound to the other: the index entry
    // that goes is the removed address's own.
    cache.remove("test", a1);
    CPPUNIT_ASSERT_MESSAGE("the id went with one of its addresses",
                           cache.has_identity("test", "N_nodemulti1"));
    const std::optional<dqvn::PeerInfo> left = cache.peer_info("test", a2);
    CPPUNIT_ASSERT_MESSAGE("the other address lost its id",
                           left.has_value() && left->id == "N_nodemulti1");

    // Removing the last address drops the id with it.
    cache.remove("test", a2);
    CPPUNIT_ASSERT(!cache.has_identity("test", "N_nodemulti1"));
    CPPUNIT_ASSERT(cache.identities("test").empty());
}

// A cache file written for a node reachable at two addresses -- two
// address-keyed entries carrying one id, as save() writes them -- loads with
// both entries indexed, so the id survives one of the addresses being removed.
void
PeerCacheIdentitySuite::testLoadKeepsEveryAddressForSharedId()
{
    {
        std::ofstream out(path());
        out << "{\n"
               "  \"test\": [\n"
               "    { \"address\": \"10.0.2.1\", \"port\": 16230,\n"
               "      \"id\": \"N_nodeload1\", \"pubkey\": \"KEY-P\" },\n"
               "    { \"address\": \"10.0.2.2\", \"port\": 16230,\n"
               "      \"id\": \"N_nodeload1\", \"pubkey\": \"KEY-P\" }\n"
               "  ]\n"
               "}\n";
    }

    dqvn::PeerCache cache(path());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cache.size());
    CPPUNIT_ASSERT(cache.has_identity("test", "N_nodeload1"));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1),
                          cache.identities("test").size());

    cache.remove("test", make_peer("10.0.2.1", 16230));
    CPPUNIT_ASSERT_MESSAGE("the id was unindexed with one of its addresses",
                           cache.has_identity("test", "N_nodeload1"));
}

// Re-identifying one address of a node does not unindex the id at its other
// addresses: only the address whose binding changed loses it.
void
PeerCacheIdentitySuite::testReidentifyingOneAddressKeepsTheSharedId()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer a1 = make_peer("10.0.3.1", 16230);
    const dqvn::Peer a2 = make_peer("10.0.3.2", 16230);
    cache.add_with_identity("test", a1, "N_nodeshared1", "KEY-Q", "", "");
    cache.add_with_identity("test", a2, "N_nodeshared1", "KEY-Q", "", "");

    LogCapture log;
    cache.set_peer_id("test", a2, "N_nodeshared2");

    CPPUNIT_ASSERT_MESSAGE("the shared id was unindexed at its other address",
                           cache.has_identity("test", "N_nodeshared1"));
    CPPUNIT_ASSERT(cache.has_identity("test", "N_nodeshared2"));
    const std::optional<dqvn::PeerInfo> a1_info = cache.peer_info("test", a1);
    CPPUNIT_ASSERT_MESSAGE("the other address lost its id",
                           a1_info.has_value()
                               && a1_info->id == "N_nodeshared1");
    const std::string logged = log.text();
    CPPUNIT_ASSERT_MESSAGE("the re-identification was not logged: " + logged,
                           logged.find("re-identifying") != std::string::npos);
}

// Clearing a peer's id takes only that peer's index entry out, and the id can
// be indexed again afterwards.
void
PeerCacheIdentitySuite::testClearingPeerIdUnindexesIt()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.4.1", 16230);
    cache.set_peer_id("test", peer, "N_nodeclear1");
    CPPUNIT_ASSERT(cache.has_identity("test", "N_nodeclear1"));

    cache.set_peer_id("test", peer, "");
    CPPUNIT_ASSERT(!cache.has_identity("test", "N_nodeclear1"));
    CPPUNIT_ASSERT(cache.identities("test").empty());

    cache.set_peer_id("test", peer, "N_nodeclear1");
    CPPUNIT_ASSERT_MESSAGE("the id could not be set again after clearing it",
                           cache.has_identity("test", "N_nodeclear1"));
}

// remove_identity() removes the id from the index too, so an id the cache has
// been told to forget no longer resolves through an address-keyed peer that
// carried it.  The address itself stays cached and dialable.
void
PeerCacheIdentitySuite::testRemoveIdentityClearsIndexedAddress()
{
    dqvn::PeerCache cache(path());
    const dqvn::Peer peer = make_peer("10.0.5.1", 16230);
    CPPUNIT_ASSERT(cache.add_with_identity("test", peer, "N_noderemove1",
                                           "KEY-R", "agent-r", "comment-r"));
    CPPUNIT_ASSERT(cache.has_identity("test", "N_noderemove1"));

    CPPUNIT_ASSERT(cache.remove_identity("test", "N_noderemove1"));
    CPPUNIT_ASSERT_MESSAGE("the id still resolves after its removal",
                           !cache.has_identity("test", "N_noderemove1"));
    CPPUNIT_ASSERT(!cache.identity_info("test", "N_noderemove1").has_value());
    CPPUNIT_ASSERT(cache.identities("test").empty());

    // The address entry stays, with its identity fields cleared.
    CPPUNIT_ASSERT(cache.contains("test", peer));
    const std::optional<dqvn::PeerInfo> info = cache.peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the address entry went with the identity",
                           info.has_value());
    CPPUNIT_ASSERT(info->id.empty());
    CPPUNIT_ASSERT(info->pubkey.empty());
}

// identity_by_fingerprint() recomputes the normalized P-384 fingerprint from
// either PEM spelling of a key.  A key of an unsupported algorithm cannot be
// found that way, and TOFU pinning compares the PEM text exactly (a different
// spelling of the same key is a deliberate mismatch, not a replacement).
void
PeerCacheIdentitySuite::testIdentityByFingerprintP384EncodingsAndTofuText()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string compressed = dqvn_test::p384_compressed_public_pem(key);
    const std::string uncompressed = key.public_key_pem();
    const std::string fingerprint = key.fingerprint_wire();
    CPPUNIT_ASSERT(compressed != uncompressed);

    {
        dqvn::PeerCache cache(path());
        CPPUNIT_ASSERT(cache.add_identity("test", "N_comp1", compressed));
        const std::optional<dqvn::PeerInfo> found =
            cache.identity_by_fingerprint("test", fingerprint);
        CPPUNIT_ASSERT(found.has_value());
        CPPUNIT_ASSERT_EQUAL(std::string("N_comp1"), found->id);
        CPPUNIT_ASSERT_EQUAL(compressed, found->pubkey);

        // An unsupported X25519 PEM is stored opaquely but the generic loader
        // cannot compute a fingerprint for it, so it is never found.
        const std::string unsupported =
            dqvn_test::unsupported_x25519_public_pem();
        const std::string unsupported_fp =
            dqvn_test::unsupported_x25519_public_fingerprint();
        CPPUNIT_ASSERT(cache.add_identity("test", "N_x255191", unsupported));
        CPPUNIT_ASSERT(!cache.identity_by_fingerprint("test", unsupported_fp)
                            .has_value());

        // TOFU exact-text comparison: reusing the identical PEM is a no-op,
        // while the other spelling of the same key is a conflict and never
        // replaces the pin.
        const dqvn::Peer peer = make_peer("10.0.9.1", 16230);
        dqvn::PeerCache tofu(path() + ".tofu");
        CPPUNIT_ASSERT(tofu.add_with_identity("test", peer, "N_tofu1",
                                              compressed, "", ""));
        {
            LogCapture log;
            CPPUNIT_ASSERT(!tofu.add_with_identity("test", peer, "N_tofu1",
                                                   compressed, "", ""));
            CPPUNIT_ASSERT(log.text().find("already has a public key")
                           == std::string::npos);
        }
        {
            LogCapture log;
            CPPUNIT_ASSERT(!tofu.add_with_identity("test", peer, "N_tofu1",
                                                   uncompressed, "", ""));
            CPPUNIT_ASSERT(log.text().find("already has a public key")
                           != std::string::npos);
        }
        const std::optional<dqvn::PeerInfo> pinned =
            tofu.identity_info("test", "N_tofu1");
        CPPUNIT_ASSERT(pinned.has_value());
        CPPUNIT_ASSERT_EQUAL(compressed, pinned->pubkey);
    }

    {
        dqvn::PeerCache cache(path() + ".uncompressed");
        CPPUNIT_ASSERT(cache.add_identity("test", "N_uncomp1", uncompressed));
        const std::optional<dqvn::PeerInfo> found =
            cache.identity_by_fingerprint("test", fingerprint);
        CPPUNIT_ASSERT(found.has_value());
        CPPUNIT_ASSERT_EQUAL(std::string("N_uncomp1"), found->id);
        CPPUNIT_ASSERT_EQUAL(uncompressed, found->pubkey);
    }
}
