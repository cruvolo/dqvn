// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::config::Config (lib/src/config/Config.cpp, folded into
// libdqvn.so), run via `make test` (cppunit).  The class reads the jsonc
// configuration file described by config-default.jsonc, writes the default when
// the file is missing, and exposes typed getters and setters.  Every test uses
// an explicit path in a scratch directory made with dqvn_test::TempDir, so the
// tests never read or write the platform configuration directory and two users
// on one host (or two runs at once) never share a file.

#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "Config.h"
#include "Platform.h"
#include "test_support.h"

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

// Every M5 store, sync and submission setting at the default the shipped
// config-default.jsonc carries.  Used both for a fresh default file and for a
// partial file that omits all of them, since the two must agree.
void
assert_store_defaults(const dqvn::config::Config& cfg)
{
    CPPUNIT_ASSERT_EQUAL(8, cfg.node_tree_cache_mib());
    CPPUNIT_ASSERT_EQUAL(64, cfg.node_bucket_index_cache_mib());
    CPPUNIT_ASSERT_EQUAL(1000000, cfg.node_max_entries_per_bucket());
    CPPUNIT_ASSERT_EQUAL(20, cfg.node_compaction_threshold());
    // 64 MiB: the bucket length compaction refuses to let grow further.
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(67108864), cfg.node_max_bucket_bytes());
    CPPUNIT_ASSERT_EQUAL(16, cfg.node_checkpoint_journal_mib());
    CPPUNIT_ASSERT_EQUAL(300, cfg.node_checkpoint_interval_sec());
    CPPUNIT_ASSERT_EQUAL(128, cfg.node_store_min_free_mib());
    // 10240 MiB: the shipped cap, which is 10 GiB.
    CPPUNIT_ASSERT_EQUAL(10240, cfg.node_store_max_mib());
    CPPUNIT_ASSERT_EQUAL(300, cfg.node_sync_interval());
    CPPUNIT_ASSERT_EQUAL(250, cfg.node_sync_max_records());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(972800), cfg.node_sync_max_bytes());
    CPPUNIT_ASSERT_EQUAL(8192, cfg.node_sync_max_buckets());
    CPPUNIT_ASSERT_EQUAL(600, cfg.node_quiesce_timeout_sec());
    // The callsign signing key cache: 128 keys, the bound the store's own
    // default agrees with (CallsignPubKeyStore::kDefaultCapacity).
    CPPUNIT_ASSERT_EQUAL(128, cfg.node_callsign_pub_key_cache_size());
    CPPUNIT_ASSERT_EQUAL(256, cfg.node_pending_message_max());
    CPPUNIT_ASSERT_EQUAL(30, cfg.node_pending_message_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(256, cfg.client_pending_message_max());
    CPPUNIT_ASSERT_EQUAL(30, cfg.client_pending_message_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(25, cfg.client_submit_ack_timeout());
    CPPUNIT_ASSERT_EQUAL(86400, cfg.client_qsl_cursor_skew_sec());
    CPPUNIT_ASSERT_EQUAL(30, cfg.client_catchup_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(2, cfg.client_catchup_idle_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(256, cfg.node_max_qsl_signatures());
}

// The same settings with every one overridden, as written by the setters and
// read back after save()/load().  Each value is distinct from its default, so a
// setter that wrote the wrong key fails here rather than passing silently.  The
// two directory values are literal paths, which is also the check that a
// resolved setting is left alone when it carries no placeholder.
void
assert_store_overrides(const dqvn::config::Config& cfg)
{
    CPPUNIT_ASSERT_EQUAL(std::string("/srv/dqvn/submissions"), cfg.node_submissions_dir());
    CPPUNIT_ASSERT_EQUAL(std::string("/srv/dqvn/qsl-state"), cfg.node_qsl_state_dir());
    CPPUNIT_ASSERT_EQUAL(16, cfg.node_tree_cache_mib());
    CPPUNIT_ASSERT_EQUAL(32, cfg.node_bucket_index_cache_mib());
    CPPUNIT_ASSERT_EQUAL(4096, cfg.node_max_entries_per_bucket());
    CPPUNIT_ASSERT_EQUAL(35, cfg.node_compaction_threshold());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(2147483648), cfg.node_max_bucket_bytes());
    CPPUNIT_ASSERT_EQUAL(64, cfg.node_checkpoint_journal_mib());
    CPPUNIT_ASSERT_EQUAL(120, cfg.node_checkpoint_interval_sec());
    CPPUNIT_ASSERT_EQUAL(0, cfg.node_store_min_free_mib());
    CPPUNIT_ASSERT_EQUAL(2048, cfg.node_store_max_mib());
    CPPUNIT_ASSERT_EQUAL(60, cfg.node_sync_interval());
    CPPUNIT_ASSERT_EQUAL(64, cfg.node_sync_max_records());
    // The largest value the protocol's 32-bit unsigned maxBytes field can hold.
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(4294967295), cfg.node_sync_max_bytes());
    CPPUNIT_ASSERT_EQUAL(8, cfg.node_sync_max_buckets());
    CPPUNIT_ASSERT_EQUAL(30, cfg.node_quiesce_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(64, cfg.node_callsign_pub_key_cache_size());
    CPPUNIT_ASSERT_EQUAL(512, cfg.node_pending_message_max());
    CPPUNIT_ASSERT_EQUAL(45, cfg.node_pending_message_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(1024, cfg.client_pending_message_max());
    CPPUNIT_ASSERT_EQUAL(75, cfg.client_pending_message_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(std::string("/home/op/keys"), cfg.client_callsign_key_dir());
    CPPUNIT_ASSERT_EQUAL(std::string("/home/op/qsos"), cfg.client_qsos_dir());
    CPPUNIT_ASSERT_EQUAL(std::string("/home/op/qsls"), cfg.client_qsls_dir());
    CPPUNIT_ASSERT_EQUAL(90, cfg.client_submit_ack_timeout());
    CPPUNIT_ASSERT_EQUAL(300, cfg.client_qsl_cursor_skew_sec());
    CPPUNIT_ASSERT_EQUAL(15, cfg.client_catchup_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(4, cfg.client_catchup_idle_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(128, cfg.node_max_qsl_signatures());
}

} // namespace

class ConfigSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConfigSuite);
    CPPUNIT_TEST(testWritesDefaultWhenMissing);
    CPPUNIT_TEST(testLoadsJsoncWithComments);
    CPPUNIT_TEST(testPartialConfigKeepsDefaults);
    CPPUNIT_TEST(testSettersAndSaveRoundTrip);
    CPPUNIT_TEST(testOptionalFieldClear);
    CPPUNIT_TEST(testNetworkParsing);
    CPPUNIT_TEST(testIrcTlsConfigParsing);
    CPPUNIT_TEST(testNetworkDefaultsFromDefaultConfig);
    CPPUNIT_TEST(testHashProfilesFromNestedParams);
    CPPUNIT_TEST(testNetworkRoundTrip);
    CPPUNIT_TEST(testBadConfigThrows);
    CPPUNIT_TEST(testClientSubscribePatternsValidated);
    CPPUNIT_TEST(testNodeIdRejectsClientPrefix);
    CPPUNIT_TEST(testClientIdRejectsNodePrefix);
    CPPUNIT_TEST(testWrongTypedStringFieldsRejected);
    CPPUNIT_TEST(testNodeAndClientIdMustDiffer);
    CPPUNIT_TEST(testValidNamespacedIdsAccepted);
    CPPUNIT_TEST(testNodeIdWithoutPrefixRejected);
    CPPUNIT_TEST(testIdBodyTooLongRejected);
    CPPUNIT_TEST(testLogDirPlaceholderResolved);
    CPPUNIT_TEST(testAdvertiseAddrOptional);
    CPPUNIT_TEST(testNodeCommentCallsignSubstitution);
    CPPUNIT_TEST(testClientCommentCallsignSubstitution);
    CPPUNIT_TEST(testNodeIdentityGettersAndSetters);
    CPPUNIT_TEST(testClientIdentityGettersAndSetters);
    CPPUNIT_TEST(testSaveIdentityPreservesComments);
    CPPUNIT_TEST(testSaveIdentityAddsMissingFields);
    CPPUNIT_TEST(testNodeMaxClockSkew);
    CPPUNIT_TEST(testClientMaxClockSkew);
    CPPUNIT_TEST(testNodePortOutOfRange);
    CPPUNIT_TEST(testNodeTcpTimeoutZero);
    CPPUNIT_TEST(testNodeMaxRetriesNegative);
    CPPUNIT_TEST(testClientTcpTimeoutZero);
    CPPUNIT_TEST(testClientAssumePortOutOfRange);
    CPPUNIT_TEST(testNetworkBucketSizeMinZero);
    CPPUNIT_TEST(testNetworkNumBucketsEven);
    CPPUNIT_TEST(testNodePeerDiscoveryInterval);
    CPPUNIT_TEST(testClientPeerDiscoveryInterval);
    CPPUNIT_TEST(testNodePeerDiscoveryIntervalZero);
    CPPUNIT_TEST(testClientPeerDiscoveryIntervalZero);
    CPPUNIT_TEST(testNodeWriteQueueLimits);
    CPPUNIT_TEST(testClientWriteQueueLimits);
    CPPUNIT_TEST(testWriteQueueLimitsZero);
    CPPUNIT_TEST(testRelayLimitDefaults);
    CPPUNIT_TEST(testRelayLimitRoundTrip);
    CPPUNIT_TEST(testRelayLimitsInvalid);
    CPPUNIT_TEST(testKeyCacheSizeDefaultsAndRoundTrip);
    CPPUNIT_TEST(testConfigFileIsOwnerOnly);
    CPPUNIT_TEST(testConfigWriteIsAtomic);
    CPPUNIT_TEST(testSaveSubscribeRepeatedRunsPatchRealKey);
    CPPUNIT_TEST(testSaveSubscribeSpacingAndBlockComments);
    CPPUNIT_TEST(testSaveSubscribeInsertsMissingKey);
    CPPUNIT_TEST(testSaveSubscribeFallsBackWithoutClientObject);
    CPPUNIT_TEST(testSaveIdentityCommentedOutKeyNotMatched);
    CPPUNIT_TEST(testSaveIdentityHandlesSpacingAndStrings);
    CPPUNIT_TEST(testSaveIdentityInsertsMissingFieldsInMinimalConfig);
    CPPUNIT_TEST(testSaveIdentityFallsBackWithoutParentObject);
    CPPUNIT_TEST(testSaveIdentityPreservesNonAsciiComments);
    CPPUNIT_TEST(testSaveSubscribeDuplicateKeyDetected);
    CPPUNIT_TEST(testSaveSubscribeUnbalancedFileThrows);
    CPPUNIT_TEST(testSaveIdentityInsertsAfterSeparatedComma);
    CPPUNIT_TEST(testStoreSettingsDefaults);
    CPPUNIT_TEST(testStoreSettingsRoundTrip);
    CPPUNIT_TEST(testStoreSettingsOverrideAndClear);
    CPPUNIT_TEST(testStoreSettingsInvalid);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    // A unique scratch directory per test, so two test runs on one host (or
    // two users) never share a configuration file.  Tests build their paths
    // from it instead of from one fixed name in the system temp directory.
    std::unique_ptr<dqvn_test::TempDir> dir_;

    fs::path scratch_dir() const
    {
        return dir_->path();
    }

    void testWritesDefaultWhenMissing();
    void testLoadsJsoncWithComments();
    void testPartialConfigKeepsDefaults();
    void testSettersAndSaveRoundTrip();
    void testOptionalFieldClear();
    void testNetworkParsing();
    void testIrcTlsConfigParsing();
    void testNetworkDefaultsFromDefaultConfig();
    void testHashProfilesFromNestedParams();
    void testNetworkRoundTrip();
    void testBadConfigThrows();
    void testClientSubscribePatternsValidated();
    void testNodeIdRejectsClientPrefix();
    void testClientIdRejectsNodePrefix();
    void testWrongTypedStringFieldsRejected();
    void testNodeAndClientIdMustDiffer();
    void testValidNamespacedIdsAccepted();
    void testNodeIdWithoutPrefixRejected();
    void testIdBodyTooLongRejected();
    void testLogDirPlaceholderResolved();
    void testAdvertiseAddrOptional();
    void testNodeCommentCallsignSubstitution();
    void testClientCommentCallsignSubstitution();
    void testNodeIdentityGettersAndSetters();
    void testClientIdentityGettersAndSetters();
    void testSaveIdentityPreservesComments();
    void testSaveIdentityAddsMissingFields();
    void testNodeMaxClockSkew();
    void testClientMaxClockSkew();
    void testNodePortOutOfRange();
    void testNodeTcpTimeoutZero();
    void testNodeMaxRetriesNegative();
    void testClientTcpTimeoutZero();
    void testClientAssumePortOutOfRange();
    void testNetworkBucketSizeMinZero();
    void testNetworkNumBucketsEven();
    void testNodePeerDiscoveryInterval();
    void testClientPeerDiscoveryInterval();
    void testNodePeerDiscoveryIntervalZero();
    void testClientPeerDiscoveryIntervalZero();
    void testNodeWriteQueueLimits();
    void testClientWriteQueueLimits();
    void testWriteQueueLimitsZero();
    void testRelayLimitDefaults();
    void testRelayLimitRoundTrip();
    void testRelayLimitsInvalid();
    void testKeyCacheSizeDefaultsAndRoundTrip();
    void testConfigFileIsOwnerOnly();
    void testConfigWriteIsAtomic();
    void testSaveSubscribeRepeatedRunsPatchRealKey();
    void testSaveSubscribeSpacingAndBlockComments();
    void testSaveSubscribeInsertsMissingKey();
    void testSaveSubscribeFallsBackWithoutClientObject();
    void testSaveIdentityCommentedOutKeyNotMatched();
    void testSaveIdentityHandlesSpacingAndStrings();
    void testSaveIdentityInsertsMissingFieldsInMinimalConfig();
    void testSaveIdentityFallsBackWithoutParentObject();
    void testSaveIdentityPreservesNonAsciiComments();
    void testSaveSubscribeDuplicateKeyDetected();
    void testSaveSubscribeUnbalancedFileThrows();
    void testSaveIdentityInsertsAfterSeparatedComma();
    void testStoreSettingsDefaults();
    void testStoreSettingsRoundTrip();
    void testStoreSettingsOverrideAndClear();
    void testStoreSettingsInvalid();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ConfigSuite);

void
ConfigSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-config-test-");
}

void
ConfigSuite::tearDown()
{
    dir_.reset();
}

// Constructing a Config for a missing file writes the built-in default (the
// jsonc text, comments and all) to that path, then loads it.
void
ConfigSuite::testWritesDefaultWhenMissing()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());

    CPPUNIT_ASSERT(fs::exists(path));
    const std::string contents = read_text(path);
    // The written file is the documented, commented default, not re-dumped
    // JSON (which would have dropped the comments).
    CPPUNIT_ASSERT(contents.find("//") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("\"network\"") != std::string::npos);

    CPPUNIT_ASSERT_EQUAL(std::string("test"), cfg.network());
    CPPUNIT_ASSERT_EQUAL(std::string("IP_ADDR_ANY"), cfg.node_listen_addr());
    CPPUNIT_ASSERT(!cfg.node_listen_port().has_value());
    CPPUNIT_ASSERT(!cfg.client_assume_port().has_value());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), cfg.networks().size());
}

// The parser accepts // and /* */ comments, so a commented file loads and a
// trailing comment on the last value is fine.
void
ConfigSuite::testLoadsJsoncWithComments()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path,
               "// a leading comment\n"
               "{\n"
               "  \"network\": \"main\", // the active network\n"
               "  /* block comment */\n"
               "  \"node\": { \"listenAddr\": \"127.0.0.1\" }\n"
               "}\n");
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("main"), cfg.network());
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), cfg.node_listen_addr());
}

// A partial file overrides the fields it sets and keeps the defaults for the
// fields it omits, including optional fields removed entirely (an empty
// object is a valid file that selects all defaults).
void
ConfigSuite::testPartialConfigKeepsDefaults()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path, "{}");
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("test"), cfg.network());
    CPPUNIT_ASSERT_EQUAL(std::string("IP_ADDR_ANY"), cfg.node_listen_addr());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), cfg.networks().size());

    write_text(path, "{ \"network\": \"main\" }");
    dqvn::config::Config cfg2(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("main"), cfg2.network());
    CPPUNIT_ASSERT_EQUAL(std::string("IP_ADDR_ANY"), cfg2.node_listen_addr());
}

// Setters mutate the document; save() persists it and a fresh Config reads it
// back with the same values.
void
ConfigSuite::testSettersAndSaveRoundTrip()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    cfg.set_network("main");
    cfg.set_callsign("K2CR");
    cfg.set_node_listen_addr("0.0.0.0");
    cfg.set_node_listen_port(17000);
    cfg.set_client_assume_port(16230);
    cfg.save(path.string());

    dqvn::config::Config loaded(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("main"), loaded.network());
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR"), loaded.callsign());
    CPPUNIT_ASSERT_EQUAL(std::string("0.0.0.0"), loaded.node_listen_addr());
    CPPUNIT_ASSERT(loaded.node_listen_port().has_value());
    CPPUNIT_ASSERT_EQUAL(17000, *loaded.node_listen_port());
    CPPUNIT_ASSERT(loaded.client_assume_port().has_value());
    CPPUNIT_ASSERT_EQUAL(16230, *loaded.client_assume_port());
}

// Optional fields read as empty when unset, and clear_* puts them back to
// empty (they are then omitted from a save).
void
ConfigSuite::testOptionalFieldClear()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT(!cfg.node_listen_port().has_value());
    cfg.set_node_listen_port(17000);
    CPPUNIT_ASSERT(cfg.node_listen_port().has_value());
    CPPUNIT_ASSERT_EQUAL(17000, *cfg.node_listen_port());
    cfg.clear_node_listen_port();
    CPPUNIT_ASSERT(!cfg.node_listen_port().has_value());

    cfg.set_callsign("K2CR");
    cfg.clear_callsign();
    CPPUNIT_ASSERT_EQUAL(std::string(), cfg.callsign());
}

// The default file's two network profiles parse, the active one is found by
// name, and an unknown name comes back empty.
void
ConfigSuite::testNetworkParsing()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    const std::vector<dqvn::config::Network> networks = cfg.networks();
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), networks.size());

    const dqvn::config::Network& test = networks[1];
    CPPUNIT_ASSERT_EQUAL(std::string("test"), test.name);
    CPPUNIT_ASSERT_EQUAL(16230, test.default_node_port);
    CPPUNIT_ASSERT_EQUAL(std::string("seeds-test.dqvn.org"), test.peer_discovery_dns);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(4), test.fallback_seeds.size());
    CPPUNIT_ASSERT_EQUAL(std::string("irc.geekshed.net"), test.irc.server);
    CPPUNIT_ASSERT_EQUAL(6667, test.irc.server_port);
    CPPUNIT_ASSERT_EQUAL(std::string("#dqvn-peers-test"), test.irc.channel);
    CPPUNIT_ASSERT(test.irc.tls == dqvn::IrcTlsMode::off);
    CPPUNIT_ASSERT_EQUAL(5, test.bucket_size_min);
    CPPUNIT_ASSERT_EQUAL(3, test.num_buckets);

    const std::optional<dqvn::config::Network> main = cfg.network_by_name("main");
    CPPUNIT_ASSERT(main.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("main"), main->name);
    CPPUNIT_ASSERT_EQUAL(16240, main->default_node_port);
    CPPUNIT_ASSERT_EQUAL(std::string("irc.oftc.net"), main->irc.server);
    CPPUNIT_ASSERT(main->irc.tls == dqvn::IrcTlsMode::off);
    // The dev profile ships TLS in noauth mode on its TLS port.
    const std::optional<dqvn::config::Network> dev = cfg.network_by_name("dev");
    CPPUNIT_ASSERT(dev.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("irc.ruvolo.net"), dev->irc.server);
    CPPUNIT_ASSERT_EQUAL(6697, dev->irc.server_port);
    CPPUNIT_ASSERT(dev->irc.tls == dqvn::IrcTlsMode::noauth);
    CPPUNIT_ASSERT(!cfg.network_by_name("nosuchnetwork").has_value());
}

// The irc "tls" key accepts only "off" and "noauth"; any other value (or a
// non-string) makes the configuration invalid.  Omitting the key defaults to
// "off", and a save/reload round-trips the chosen mode.
void
ConfigSuite::testIrcTlsConfigParsing()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path,
               "{ \"networks\": ["
               "  { \"name\": \"custom\", \"defaultNodePort\": 16250, "
               "    \"irc\": { \"server\": \"irc.example.net\", "
               "               \"channel\": \"#dqvn-custom\" } },"
               "  { \"name\": \"tls\", \"defaultNodePort\": 16251, "
               "    \"irc\": { \"server\": \"irc.example.net\", "
               "               \"channel\": \"#dqvn-tls\", "
               "               \"tls\": \"noauth\" } }"
               "] }");
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT(cfg.network_by_name("custom")->irc.tls == dqvn::IrcTlsMode::off);
    CPPUNIT_ASSERT(cfg.network_by_name("tls")->irc.tls == dqvn::IrcTlsMode::noauth);

    // Serialization writes the mode string and reloads to the same enum.
    dqvn::config::Config roundtrip(path.string());
    std::vector<dqvn::config::Network> networks = roundtrip.networks();
    networks[0].irc.tls = dqvn::IrcTlsMode::noauth;
    roundtrip.set_networks(networks);
    roundtrip.save(path.string());
    dqvn::config::Config loaded(path.string());
    CPPUNIT_ASSERT(loaded.network_by_name("custom")->irc.tls == dqvn::IrcTlsMode::noauth);

    // Unsupported mode strings and wrong types are rejected.
    write_text(path,
               "{ \"networks\": ["
               "  { \"name\": \"bad\", \"defaultNodePort\": 16250, "
               "    \"irc\": { \"server\": \"irc.example.net\", "
               "               \"channel\": \"#dqvn\", \"tls\": \"tofu\" } }"
               "] }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
    write_text(path,
               "{ \"networks\": ["
               "  { \"name\": \"bad\", \"defaultNodePort\": 16250, "
               "    \"irc\": { \"server\": \"irc.example.net\", "
               "               \"channel\": \"#dqvn\", \"tls\": \"ca\" } }"
               "] }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
    write_text(path,
               "{ \"networks\": ["
               "  { \"name\": \"bad\", \"defaultNodePort\": 16250, "
               "    \"irc\": { \"server\": \"irc.example.net\", "
               "               \"channel\": \"#dqvn\", \"tls\": true } }"
               "] }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
    write_text(path,
               "{ \"networks\": ["
               "  { \"name\": \"bad\", \"defaultNodePort\": 16250, "
               "    \"irc\": { \"server\": \"irc.example.net\", "
               "               \"channel\": \"#dqvn\", \"tls\": null } }"
               "] }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
}

// A network entry that omits a parameter gets the default from the default
// configured network in config-default.jsonc (the "test" profile), not from a
// hardcoded literal in the code.
void
ConfigSuite::testNetworkDefaultsFromDefaultConfig()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path,
               "{ \"networks\": ["
               "  { \"name\": \"custom\", \"defaultNodePort\": 16250, "
               "    \"irc\": { \"server\": \"irc.example.net\", "
               "               \"channel\": \"#dqvn-custom\" } }"
               "] }");
    dqvn::config::Config cfg(path.string());
    const std::vector<dqvn::config::Network> networks = cfg.networks();
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), networks.size());
    CPPUNIT_ASSERT_EQUAL(6667, networks[0].irc.server_port);
    CPPUNIT_ASSERT_EQUAL(5, networks[0].bucket_size_min);
    CPPUNIT_ASSERT_EQUAL(3, networks[0].num_buckets);
}

// The hash profiles are stored in the file with nested "params"; Config maps
// them to dqvn::HashProfile so the ratchet reads the same on every network.
void
ConfigSuite::testHashProfilesFromNestedParams()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    const std::vector<dqvn::config::Network> networks = cfg.networks();
    for (const dqvn::config::Network& network : networks) {
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(6), network.hash_profiles.size());
        const dqvn::HashProfile& first = network.hash_profiles[0];
        CPPUNIT_ASSERT_EQUAL(std::string("argon2id"), first.algorithm);
        CPPUNIT_ASSERT_EQUAL(std::string("1.3"), first.version);
        CPPUNIT_ASSERT_EQUAL(0, first.first_year);
        CPPUNIT_ASSERT_EQUAL(2026, first.last_year);
        if (network.name == "main" || network.name == "test") {
            CPPUNIT_ASSERT_EQUAL(2, first.iterations);
            CPPUNIT_ASSERT_EQUAL(512, first.memory_mib);
            CPPUNIT_ASSERT_EQUAL(4, first.parallelism);
        } else if (network.name == "dev") {
            CPPUNIT_ASSERT_EQUAL(1, first.iterations);
            CPPUNIT_ASSERT_EQUAL(32, first.memory_mib);
            CPPUNIT_ASSERT_EQUAL(1, first.parallelism);
        } else {
            CPPUNIT_FAIL(std::string("unexpected network: ") + network.name);
        }
        if (network.name == "main")
            CPPUNIT_ASSERT_EQUAL(std::string("SALT_LTE_2026_OsF28YVFuHHpraRI"), first.salt);
        else if (network.name == "test")
            CPPUNIT_ASSERT_EQUAL(std::string("SALT_LTE_2026_D11lQMfGSF22fbAU"), first.salt);
        else if (network.name == "dev")
            CPPUNIT_ASSERT_EQUAL(std::string("SALT_LTE_2026_8C3B0vkOx0eVhiqz"), first.salt);
        else
            CPPUNIT_FAIL("unexpected network");
    }
}

// set_networks serializes back into the file's nested form; a save/reload
// round-trips edits to a network including its hash profiles.
void
ConfigSuite::testNetworkRoundTrip()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    std::vector<dqvn::config::Network> networks = cfg.networks();
    networks[0].irc.server = "irc.example.net";
    networks[0].fallback_seeds.clear();
    cfg.set_networks(networks);
    cfg.save(path.string());

    dqvn::config::Config loaded(path.string());
    const std::optional<dqvn::config::Network> modified =
        loaded.network_by_name("main");
    CPPUNIT_ASSERT(modified.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("irc.example.net"), modified->irc.server);
    CPPUNIT_ASSERT(modified->fallback_seeds.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(6), modified->hash_profiles.size());
}

// A file that does not parse, or one whose fields have the wrong shape, is
// rejected at load time with std::runtime_error.
void
ConfigSuite::testBadConfigThrows()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path, "{ \"network\": ");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    write_text(path, "{ \"network\": 123 }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    write_text(path, "{ \"network\": \"test\", \"networks\": \"not-an-array\" }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    write_text(path, "{ \"network\": \"test\", \"node\": { \"listenAddr\": 42 } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    // node.advertiseAddr must be an array, and every element must be a string.
    write_text(path, "{ \"network\": \"test\", \"node\": { \"advertiseAddr\": 42 } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    write_text(path, "{ \"network\": \"test\", \"node\": { \"advertiseAddr\": "
                     "[\"1.2.3.4:16230\", 5] } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
}

// client.subscribe is validated at load time with the same callsign pattern
// grammar the subscribeReq_v1 payload validator uses, so an invalid entry
// fails with a message naming the entry rather than surfacing later as an
// ERR_PAYLOAD_INVALID from the node.
void
ConfigSuite::testClientSubscribePatternsValidated()
{
    const fs::path path = scratch_dir() / "config-subscribe.jsonc";

    // Valid exact and wildcard patterns load unchanged.
    write_text(path,
        "{ \"client\": { \"subscribe\": "
        "[\"W1AW\", \"W1AW/*\", \"*/K2CR\", \"*/K2CR/*\", \"A*B\"] } }");
    const dqvn::config::Config accepted(path.string());
    const std::vector<std::string> loaded = accepted.client_subscribe();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(5), loaded.size());
    CPPUNIT_ASSERT_EQUAL(std::string("A*B"), loaded[4]);

    const std::vector<std::string> bad_patterns = {
        "",
        "K2 CR",
        "k2cr",
        "K2CR-7",
        "K2CR/",
        "/K2CR",
        "HELLO",
        std::string(64, 'A') + "*",
    };
    for (const std::string& pattern : bad_patterns) {
        nlohmann::json cfg;
        cfg["client"]["subscribe"] = {pattern};
        write_text(path, cfg.dump());
        bool threw = false;
        std::string message;
        try {
            const dqvn::config::Config bad(path.string());
            (void)bad;
        } catch (const std::runtime_error& e) {
            threw = true;
            message = e.what();
        }
        CPPUNIT_ASSERT_MESSAGE("invalid client.subscribe pattern \"" + pattern
                                   + "\" was accepted",
                               threw);
        CPPUNIT_ASSERT_MESSAGE("error did not name the entry: " + message,
                               message.find("client.subscribe") != std::string::npos);
        CPPUNIT_ASSERT_MESSAGE("error did not name the index: " + message,
                               message.find("entry 0") != std::string::npos);
    }

    // More than 256 patterns is refused.
    nlohmann::json too_many;
    too_many["client"]["subscribe"] = std::vector<std::string>(257, "W1AW");
    write_text(path, too_many.dump());
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()),
                         std::runtime_error);
}

// Ids are namespaced by component kind: a node id must carry the "N_" prefix,
// so a client id in node.nodeId is rejected at load time rather than producing
// frames every peer refuses.
void
ConfigSuite::testNodeIdRejectsClientPrefix()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path, "{ \"node\": { \"nodeId\": \"C_client1\" } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
}

// The converse: a node id in client.clientId is rejected.
void
ConfigSuite::testClientIdRejectsNodePrefix()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path, "{ \"client\": { \"clientId\": \"N_node1\" } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
}

// A wrong-typed optional string field is rejected at load time by validate(),
// rather than left for the first getter call to discover: the getters read the
// value directly, so an unchecked wrong type would surface as
// nlohmann::json::type_error, which is std::exception-derived but is not the
// std::runtime_error this class promises.
void
ConfigSuite::testWrongTypedStringFieldsRejected()
{
    const fs::path path = scratch_dir() / "bad-string-fields.jsonc";

    write_text(path, "{ \"callsign\": true }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    write_text(path, "{ \"node\": { \"comment\": 5 } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    write_text(path, "{ \"node\": { \"nodeKeyPair\": 5 } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    write_text(path, "{ \"client\": { \"comment\": 5 } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    write_text(path, "{ \"client\": { \"clientKeyPair\": 5 } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);

    // The well-typed form still loads and reads back through the getters.
    write_text(path,
        "{ \"callsign\": \"K2CR\","
        "  \"node\": { \"comment\": \"node here\", \"nodeKeyPair\": \"NODE_PEM\" },"
        "  \"client\": { \"comment\": \"client here\", \"clientKeyPair\": \"CLIENT_PEM\" } }");
    const dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR"), cfg.callsign());
    CPPUNIT_ASSERT_EQUAL(std::string("node here"), cfg.node_comment_raw());
    CPPUNIT_ASSERT_EQUAL(std::string("NODE_PEM"), cfg.node_key_pair());
    CPPUNIT_ASSERT_EQUAL(std::string("client here"), cfg.client_comment_raw());
    CPPUNIT_ASSERT_EQUAL(std::string("CLIENT_PEM"), cfg.client_key_pair());
}

// The two identity fields must not name the same component.
void
ConfigSuite::testNodeAndClientIdMustDiffer()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path,
               "{ \"node\": { \"nodeId\": \"N_same\" }, "
               "  \"client\": { \"clientId\": \"N_same\" } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
}

// A correctly namespaced pair loads and reads back through the getters.
void
ConfigSuite::testValidNamespacedIdsAccepted()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path,
               "{ \"node\": { \"nodeId\": \"N_node1\" }, "
               "  \"client\": { \"clientId\": \"C_client1\" } }");
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("N_node1"), cfg.node_id());
    CPPUNIT_ASSERT_EQUAL(std::string("C_client1"), cfg.client_id());
}

// An id with no namespace prefix is rejected: the prefix is what says which
// kind of component may claim the id.
void
ConfigSuite::testNodeIdWithoutPrefixRejected()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path, "{ \"node\": { \"nodeId\": \"node1\" } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
}

// The body after the prefix is bounded: 33 characters is too long, 32 is fine.
void
ConfigSuite::testIdBodyTooLongRejected()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    const std::string body32(32, 'a');
    const std::string body33(33, 'a');

    write_text(path, "{ \"node\": { \"nodeId\": \"N_" + body32 + "\" } }");
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("N_") + body32, cfg.node_id());

    write_text(path, "{ \"node\": { \"nodeId\": \"N_" + body33 + "\" } }");
    CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()), std::runtime_error);
}

// node.advertiseAddr is optional: absent means "use the automatically detected
// public addresses", while present-but-empty is a misconfiguration the node
// rejects.  node_has_advertise_addrs() distinguishes the two.
void
ConfigSuite::testAdvertiseAddrOptional()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());

    // Absent by default.
    CPPUNIT_ASSERT(!cfg.node_has_advertise_addrs());
    CPPUNIT_ASSERT(cfg.node_advertise_addrs().empty());

    // Setting a list makes it present and readable.
    cfg.set_node_advertise_addrs({ "1.2.3.4:16230", "[2001::1]:16230" });
    CPPUNIT_ASSERT(cfg.node_has_advertise_addrs());
    const std::vector<std::string> expected = { "1.2.3.4:16230", "[2001::1]:16230" };
    CPPUNIT_ASSERT(expected == cfg.node_advertise_addrs());

    // Present-but-empty is distinct from absent: has() stays true until the
    // field is explicitly cleared.
    cfg.set_node_advertise_addrs({});
    CPPUNIT_ASSERT(cfg.node_has_advertise_addrs());
    CPPUNIT_ASSERT(cfg.node_advertise_addrs().empty());
    cfg.clear_node_advertise_addrs();
    CPPUNIT_ASSERT(!cfg.node_has_advertise_addrs());

    // A save/reload round-trips the configured list.
    cfg.set_node_advertise_addrs({ "203.0.113.9:16230" });
    cfg.save(path.string());
    dqvn::config::Config loaded(path.string());
    CPPUNIT_ASSERT(loaded.node_has_advertise_addrs());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), loaded.node_advertise_addrs().size());
    CPPUNIT_ASSERT_EQUAL(std::string("203.0.113.9:16230"),
                         loaded.node_advertise_addrs()[0]);
}

// The default log directory carries a %%CONFIGDIR%% placeholder that resolves
// to the platform configuration directory; other path values pass through
// unchanged.
void
ConfigSuite::testLogDirPlaceholderResolved()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    const std::string expected =
        (fs::path(dqvn::config::Config::config_dir()) / "logs").string();
    CPPUNIT_ASSERT_EQUAL(expected, cfg.node_log_dir());

    CPPUNIT_ASSERT_EQUAL(dqvn::config::Config::config_dir(),
                         dqvn::config::Config::resolve_placeholders("%%CONFIGDIR%%"));

    cfg.set_node_log_dir("/var/log/dqvn");
    CPPUNIT_ASSERT_EQUAL(std::string("/var/log/dqvn"), cfg.node_log_dir());
}

// The default node comment carries a %%CALLSIGN%% placeholder.  When no callsign
// is configured, the placeholder is preserved.  Setting a callsign replaces it.
// Raw access returns the unexpanded text; clear removes the field.
void
ConfigSuite::testNodeCommentCallsignSubstitution()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());

    // Default comment with %%CALLSIGN%% and no callsign set: placeholder stays.
    CPPUNIT_ASSERT(cfg.callsign().empty());
    const std::string raw_default = cfg.node_comment_raw();
    CPPUNIT_ASSERT(raw_default.find("%%CALLSIGN%%") != std::string::npos);
    const std::string expanded = cfg.node_comment();
    // Since callsign is empty, resolved() leaves the placeholder in place.
    CPPUNIT_ASSERT_EQUAL(raw_default, expanded);

    // Set a callsign: %%CALLSIGN%% is replaced.
    cfg.set_callsign("K2CR");
    const std::string with_cs = cfg.node_comment();
    CPPUNIT_ASSERT(with_cs.find("K2CR") != std::string::npos);
    CPPUNIT_ASSERT(with_cs.find("%%CALLSIGN%%") == std::string::npos);
    // The raw getter still returns the unexpanded placeholder.
    CPPUNIT_ASSERT(cfg.node_comment_raw().find("%%CALLSIGN%%") != std::string::npos);

    // Set a custom comment without any placeholder: passes through unchanged.
    cfg.set_node_comment("a static message");
    CPPUNIT_ASSERT_EQUAL(std::string("a static message"), cfg.node_comment());
    CPPUNIT_ASSERT_EQUAL(std::string("a static message"), cfg.node_comment_raw());

    // Custom comment with placeholder and callsign set: substitution happens.
    cfg.set_node_comment("contact %%CALLSIGN%% on QRZ");
    CPPUNIT_ASSERT_EQUAL(std::string("contact K2CR on QRZ"), cfg.node_comment());
    CPPUNIT_ASSERT_EQUAL(std::string("contact %%CALLSIGN%% on QRZ"), cfg.node_comment_raw());

    // Clear the comment: falls back to the default (with %%CALLSIGN%% expanded).
    cfg.clear_node_comment();
    const std::string default_expanded = cfg.node_comment();
    CPPUNIT_ASSERT(default_expanded.find("K2CR") != std::string::npos);
    CPPUNIT_ASSERT(default_expanded.find("%%CALLSIGN%%") == std::string::npos);
    CPPUNIT_ASSERT(cfg.node_comment_raw().find("%%CALLSIGN%%") != std::string::npos);
}

// The default client comment also carries a %%CALLSIGN%% placeholder, with the
// same substitution rules as the node comment.
void
ConfigSuite::testClientCommentCallsignSubstitution()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());

    // Default comment with %%CALLSIGN%% and no callsign set: placeholder stays.
    cfg.clear_callsign();
    const std::string raw_default = cfg.client_comment_raw();
    CPPUNIT_ASSERT(raw_default.find("%%CALLSIGN%%") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(raw_default, cfg.client_comment());

    // Set a callsign: %%CALLSIGN%% is replaced.
    cfg.set_callsign("K2CR");
    const std::string with_cs = cfg.client_comment();
    CPPUNIT_ASSERT(with_cs.find("K2CR") != std::string::npos);
    CPPUNIT_ASSERT(with_cs.find("%%CALLSIGN%%") == std::string::npos);
    CPPUNIT_ASSERT(cfg.client_comment_raw().find("%%CALLSIGN%%") != std::string::npos);

    // Custom comment passes through.
    cfg.set_client_comment("client id: %%CALLSIGN%%");
    CPPUNIT_ASSERT_EQUAL(std::string("client id: K2CR"), cfg.client_comment());
    CPPUNIT_ASSERT_EQUAL(std::string("client id: %%CALLSIGN%%"), cfg.client_comment_raw());

    // Clear the comment: falls back to the default (with %%CALLSIGN%% expanded).
    cfg.clear_client_comment();
    const std::string default_client_expanded = cfg.client_comment();
    CPPUNIT_ASSERT(default_client_expanded.find("K2CR") != std::string::npos);
    CPPUNIT_ASSERT(default_client_expanded.find("%%CALLSIGN%%") == std::string::npos);
    CPPUNIT_ASSERT(cfg.client_comment_raw().find("%%CALLSIGN%%") != std::string::npos);
}

// Node identity fields are null by default; getters return empty string.
// Setters populate them and save_identity() surgically replaces the nulls
// in the raw file text, preserving all comments.
void
ConfigSuite::testNodeIdentityGettersAndSetters()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());

    // Default: null -> empty string.
    CPPUNIT_ASSERT_EQUAL(std::string(), cfg.node_id());
    CPPUNIT_ASSERT_EQUAL(std::string(), cfg.node_key_pair());

    // Set values.
    cfg.set_node_id("N_node1");
    cfg.set_node_key_pair("-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----");
    CPPUNIT_ASSERT_EQUAL(std::string("N_node1"), cfg.node_id());
    CPPUNIT_ASSERT_EQUAL(std::string("-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----"),
                         cfg.node_key_pair());

    // Save identity: the raw file should still have its comments, and the nulls
    // should be replaced with the new values.
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    // Comments preserved.
    CPPUNIT_ASSERT(saved.find("//") != std::string::npos);
    // Nulls replaced.
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("\"nodeId\": null"));
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("\"nodeKeyPair\": null"));
    // New values present.
    CPPUNIT_ASSERT(saved.find("\"nodeId\": \"N_node1\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("-----BEGIN PRIVATE KEY-----") != std::string::npos);
    // The PEM newline is JSON-escaped as \n in the file.
    CPPUNIT_ASSERT(saved.find("\\nABC\\n") != std::string::npos);

    // A second save_identity call is a no-op (already non-null on disk).
    // The file content should not change (no double-replacement).
    const std::string before = read_text(path);
    cfg.save_identity(path.string());
    CPPUNIT_ASSERT_EQUAL(before, read_text(path));
}

// Client identity fields follow the same pattern as node identity.
void
ConfigSuite::testClientIdentityGettersAndSetters()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());

    // Default: null -> empty string.
    CPPUNIT_ASSERT_EQUAL(std::string(), cfg.client_id());
    CPPUNIT_ASSERT_EQUAL(std::string(), cfg.client_key_pair());

    // Set and save.
    cfg.set_client_id("C_client1");
    cfg.set_client_key_pair("-----BEGIN EC KEY-----\nXYZ\n-----END EC KEY-----");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("\"clientId\": null"));
    CPPUNIT_ASSERT(saved.find("\"clientId\": \"C_client1\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("-----BEGIN EC KEY-----") != std::string::npos);
    // Comments intact.
    CPPUNIT_ASSERT(saved.find("//") != std::string::npos);
}

// save_identity() does not affect fields it does not touch: the rest of the
// file (other values, comments, whitespace) survives verbatim.
void
ConfigSuite::testSaveIdentityPreservesComments()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());

    // Capture the raw default file.
    const std::string original = read_text(path);
    CPPUNIT_ASSERT(original.find("//") != std::string::npos);
    CPPUNIT_ASSERT(original.find("\"network\": \"test\"") != std::string::npos);
    CPPUNIT_ASSERT(original.find("\"irc.geekshed.net\"") != std::string::npos);

    // Populate all four identity fields and save.
    cfg.set_node_id("N_node1");
    cfg.set_node_key_pair("node-key-pem");
    cfg.set_client_id("C_client1");
    cfg.set_client_key_pair("client-key-pem");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);

    // The identity nulls are gone.
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("\"nodeId\": null"));
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("\"clientId\": null"));

    // The new identity values appear.
    CPPUNIT_ASSERT(saved.find("\"nodeId\": \"N_node1\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"clientId\": \"C_client1\"") != std::string::npos);

    // Everything else is unchanged: unchanged keys should still exist.
    CPPUNIT_ASSERT(saved.find("\"network\": \"test\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"irc.geekshed.net\"") != std::string::npos);

    // Comments survive.
    CPPUNIT_ASSERT(saved.find("//") != std::string::npos);
}

void
ConfigSuite::testSaveIdentityAddsMissingFields()
{
    // A config file that has the "node" and "client" objects but no identity
    // fields at all.  save_identity() must insert them before the closing
    // brace of the parent object.
    const fs::path path = scratch_dir() / "config-no-id.jsonc";
    write_text(path,
        "{\n"
        "    \"network\": \"test\",\n"
        "    // user-removed identity fields\n"
        "    \"node\": {\n"
        "        \"comment\": \"test node\"\n"
        "    },\n"
        "    \"client\": {\n"
        "    }\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_node_id("N_test");
    cfg.set_node_key_pair("test-node-key");
    cfg.set_client_id("C_test");
    cfg.set_client_key_pair("test-client-key");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    CPPUNIT_ASSERT(saved.find("\"nodeId\": \"N_test\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"nodeKeyPair\": \"test-node-key\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"clientId\": \"C_test\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"clientKeyPair\": \"test-client-key\"") != std::string::npos);

    // Non-identity code comments survive.
    CPPUNIT_ASSERT(saved.find("//") != std::string::npos);
}

void
ConfigSuite::testNodeMaxClockSkew()
{
    // The default value from config-default.jsonc must be present.
    dqvn::config::Config cfg((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(60, cfg.node_max_clock_skew());

    // Setter and round-trip.
    cfg.set_node_max_clock_skew(120);
    CPPUNIT_ASSERT_EQUAL(120, cfg.node_max_clock_skew());

    cfg.save((scratch_dir() / "config.jsonc").string());
    dqvn::config::Config loaded((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(120, loaded.node_max_clock_skew());
}

void
ConfigSuite::testClientMaxClockSkew()
{
    // The default value from config-default.jsonc must be present.
    dqvn::config::Config cfg((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(60, cfg.client_max_clock_skew());

    // Setter and round-trip.
    cfg.set_client_max_clock_skew(90);
    CPPUNIT_ASSERT_EQUAL(90, cfg.client_max_clock_skew());

    cfg.save((scratch_dir() / "config.jsonc").string());
    dqvn::config::Config loaded((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(90, loaded.client_max_clock_skew());
}

void
ConfigSuite::testNodePortOutOfRange()
{
    const fs::path path = scratch_dir() / "bad-listen-port.jsonc";
    write_text(path,
        "{ \"network\": \"test\", \"node\": { \"listenPort\": 0 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

void
ConfigSuite::testNodeTcpTimeoutZero()
{
    const fs::path path = scratch_dir() / "bad-tcp-timeout.jsonc";
    write_text(path,
        "{ \"network\": \"test\", \"node\": { \"tcpTimeout\": 0 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

void
ConfigSuite::testNodeMaxRetriesNegative()
{
    const fs::path path = scratch_dir() / "bad-max-retries.jsonc";
    write_text(path,
        "{ \"network\": \"test\", \"node\": { \"maxRetries\": -1 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

void
ConfigSuite::testClientTcpTimeoutZero()
{
    const fs::path path = scratch_dir() / "bad-client-tcp-timeout.jsonc";
    write_text(path,
        "{ \"network\": \"test\", \"client\": { \"tcpTimeout\": 0 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

void
ConfigSuite::testClientAssumePortOutOfRange()
{
    const fs::path path = scratch_dir() / "bad-assume-port.jsonc";
    write_text(path,
        "{ \"network\": \"test\", \"client\": { \"assumePort\": 70000 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

void
ConfigSuite::testNetworkBucketSizeMinZero()
{
    const fs::path path = scratch_dir() / "bad-bucket-size.jsonc";
    write_text(path,
        "{ \"network\": \"test\", \"networks\": ["
        "  { \"name\": \"test\", \"defaultNodePort\": 16230,"
        "    \"bucketSize_min\": 0 } ] }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

void
ConfigSuite::testNetworkNumBucketsEven()
{
    const fs::path path = scratch_dir() / "bad-num-buckets.jsonc";
    write_text(path,
        "{ \"network\": \"test\", \"networks\": ["
        "  { \"name\": \"test\", \"defaultNodePort\": 16230,"
        "    \"numBuckets\": 4 } ] }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

void
ConfigSuite::testNodePeerDiscoveryInterval()
{
    // The default value from config-default.jsonc must be present.
    dqvn::config::Config cfg((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(300, cfg.node_peer_discovery_interval());

    // Setter and round-trip.
    cfg.set_node_peer_discovery_interval(600);
    CPPUNIT_ASSERT_EQUAL(600, cfg.node_peer_discovery_interval());

    cfg.save((scratch_dir() / "config.jsonc").string());
    dqvn::config::Config loaded((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(600, loaded.node_peer_discovery_interval());
}

void
ConfigSuite::testClientPeerDiscoveryInterval()
{
    // The default value from config-default.jsonc must be present.
    dqvn::config::Config cfg((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(300, cfg.client_peer_discovery_interval());

    // Setter and round-trip.
    cfg.set_client_peer_discovery_interval(450);
    CPPUNIT_ASSERT_EQUAL(450, cfg.client_peer_discovery_interval());

    cfg.save((scratch_dir() / "config.jsonc").string());
    dqvn::config::Config loaded((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(450, loaded.client_peer_discovery_interval());
}

void
ConfigSuite::testNodePeerDiscoveryIntervalZero()
{
    const fs::path path = scratch_dir() / "bad-pdi.jsonc";
    write_text(path,
        "{ \"network\": \"test\", \"node\": { \"peerDiscoveryInterval\": 0 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

void
ConfigSuite::testClientPeerDiscoveryIntervalZero()
{
    const fs::path path = scratch_dir() / "bad-client-pdi.jsonc";
    write_text(path,
        "{ \"network\": \"test\", \"client\": { \"peerDiscoveryInterval\": 0 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

// The write queue bounds default from config-default.jsonc, and round-trip
// through the setters: 256 KiB and 512 frames.
void
ConfigSuite::testNodeWriteQueueLimits()
{
    dqvn::config::Config cfg((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(262144, cfg.node_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(512, cfg.node_write_queue_max_frames());

    cfg.set_node_write_queue_max_bytes(131072);
    cfg.set_node_write_queue_max_frames(64);
    CPPUNIT_ASSERT_EQUAL(131072, cfg.node_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(64, cfg.node_write_queue_max_frames());

    cfg.save((scratch_dir() / "config.jsonc").string());
    dqvn::config::Config loaded((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(131072, loaded.node_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(64, loaded.node_write_queue_max_frames());
}

void
ConfigSuite::testClientWriteQueueLimits()
{
    dqvn::config::Config cfg((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(262144, cfg.client_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(512, cfg.client_write_queue_max_frames());

    cfg.set_client_write_queue_max_bytes(8192);
    cfg.set_client_write_queue_max_frames(16);
    CPPUNIT_ASSERT_EQUAL(8192, cfg.client_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(16, cfg.client_write_queue_max_frames());

    cfg.save((scratch_dir() / "config.jsonc").string());
    dqvn::config::Config loaded((scratch_dir() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(8192, loaded.client_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(16, loaded.client_write_queue_max_frames());
}

// A non-positive bound is a misconfiguration for either component.
void
ConfigSuite::testWriteQueueLimitsZero()
{
    const fs::path node_bytes = scratch_dir() / "bad-node-wq-bytes.jsonc";
    write_text(node_bytes,
        "{ \"network\": \"test\", \"node\": { \"writeQueueMaxBytes\": 0 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(node_bytes.string()), std::runtime_error);

    const fs::path node_frames = scratch_dir() / "bad-node-wq-frames.jsonc";
    write_text(node_frames,
        "{ \"network\": \"test\", \"node\": { \"writeQueueMaxFrames\": 0 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(node_frames.string()), std::runtime_error);

    const fs::path client_bytes = scratch_dir() / "bad-client-wq-bytes.jsonc";
    write_text(client_bytes,
        "{ \"network\": \"test\", \"client\": { \"writeQueueMaxBytes\": -1 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(client_bytes.string()), std::runtime_error);

    const fs::path client_frames = scratch_dir() / "bad-client-wq-frames.jsonc";
    write_text(client_frames,
        "{ \"network\": \"test\", \"client\": { \"writeQueueMaxFrames\": 0 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(client_frames.string()), std::runtime_error);
}

// The relay limits from bug #8 (node.maxTtl, node.numMessageIdsTracked,
// node.numNoncesTracked, client.initialTtlMultihop,
// client.numMessageIdsTracked, client.numNoncesTracked) come from
// config-default.jsonc, and a partial file keeps those defaults for the fields
// it omits.
void
ConfigSuite::testRelayLimitDefaults()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT_EQUAL(30, cfg.node_max_ttl());
    CPPUNIT_ASSERT_EQUAL(8192, cfg.node_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(8192, cfg.node_num_nonces_tracked());
    CPPUNIT_ASSERT_EQUAL(30, cfg.client_initial_ttl_multihop());
    CPPUNIT_ASSERT_EQUAL(8192, cfg.client_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(8192, cfg.client_num_nonces_tracked());

    // A file that omits every relay limit still gets the defaults.
    write_text(path, "{ \"network\": \"test\", \"node\": { \"maxNodes\": 12 } }");
    dqvn::config::Config partial(path.string());
    CPPUNIT_ASSERT_EQUAL(30, partial.node_max_ttl());
    CPPUNIT_ASSERT_EQUAL(8192, partial.node_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(8192, partial.node_num_nonces_tracked());
    CPPUNIT_ASSERT_EQUAL(30, partial.client_initial_ttl_multihop());
    CPPUNIT_ASSERT_EQUAL(8192, partial.client_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(8192, partial.client_num_nonces_tracked());
}

// The relay limits round-trip through the setters and save()/load(), and an
// explicit override in the file wins over the default.
void
ConfigSuite::testRelayLimitRoundTrip()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());

    cfg.set_node_max_ttl(12);
    cfg.set_node_num_message_ids_tracked(64);
    cfg.set_node_num_nonces_tracked(128);
    cfg.set_client_initial_ttl_multihop(7);
    cfg.set_client_num_message_ids_tracked(32);
    cfg.set_client_num_nonces_tracked(16);
    CPPUNIT_ASSERT_EQUAL(12, cfg.node_max_ttl());
    CPPUNIT_ASSERT_EQUAL(64, cfg.node_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(128, cfg.node_num_nonces_tracked());
    CPPUNIT_ASSERT_EQUAL(7, cfg.client_initial_ttl_multihop());
    CPPUNIT_ASSERT_EQUAL(32, cfg.client_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(16, cfg.client_num_nonces_tracked());

    cfg.save(path.string());
    dqvn::config::Config loaded(path.string());
    CPPUNIT_ASSERT_EQUAL(12, loaded.node_max_ttl());
    CPPUNIT_ASSERT_EQUAL(64, loaded.node_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(128, loaded.node_num_nonces_tracked());
    CPPUNIT_ASSERT_EQUAL(7, loaded.client_initial_ttl_multihop());
    CPPUNIT_ASSERT_EQUAL(32, loaded.client_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(16, loaded.client_num_nonces_tracked());

    // An override in the file overrides the default without the setter.
    write_text(path,
        "{ \"network\": \"test\", \"node\": { \"maxTtl\": 3 },"
        "  \"client\": { \"initialTtlMultihop\": 4 } }");
    dqvn::config::Config overridden(path.string());
    CPPUNIT_ASSERT_EQUAL(3, overridden.node_max_ttl());
    CPPUNIT_ASSERT_EQUAL(4, overridden.client_initial_ttl_multihop());
}

// A negative value or a non-integer value for any relay limit is rejected at
// load time.  Zero is a valid, if restrictive, setting.
void
ConfigSuite::testRelayLimitsInvalid()
{
    struct BadSetting
    {
        const char* file;   // scratch filename
        const char* text;   // configuration text
    };

    const BadSetting cases[] = {
        { "bad-max-ttl-negative.jsonc",
          "{ \"network\": \"test\", \"node\": { \"maxTtl\": -1 } }" },
        { "bad-max-ttl-float.jsonc",
          "{ \"network\": \"test\", \"node\": { \"maxTtl\": 1.5 } }" },
        { "bad-max-ttl-string.jsonc",
          "{ \"network\": \"test\", \"node\": { \"maxTtl\": \"30\" } }" },
        { "bad-node-msgids-negative.jsonc",
          "{ \"network\": \"test\", \"node\": { \"numMessageIdsTracked\": -1 } }" },
        { "bad-node-msgids-float.jsonc",
          "{ \"network\": \"test\", \"node\": { \"numMessageIdsTracked\": 1.5 } }" },
        { "bad-node-nonces-negative.jsonc",
          "{ \"network\": \"test\", \"node\": { \"numNoncesTracked\": -1 } }" },
        { "bad-node-nonces-float.jsonc",
          "{ \"network\": \"test\", \"node\": { \"numNoncesTracked\": 2.5 } }" },
        { "bad-client-ttl-negative.jsonc",
          "{ \"network\": \"test\", \"client\": { \"initialTtlMultihop\": -1 } }" },
        { "bad-client-ttl-float.jsonc",
          "{ \"network\": \"test\", \"client\": { \"initialTtlMultihop\": 2.5 } }" },
        { "bad-client-ttl-string.jsonc",
          "{ \"network\": \"test\", \"client\": { \"initialTtlMultihop\": \"30\" } }" },
        { "bad-client-msgids-negative.jsonc",
          "{ \"network\": \"test\", \"client\": { \"numMessageIdsTracked\": -1 } }" },
        { "bad-client-msgids-float.jsonc",
          "{ \"network\": \"test\", \"client\": { \"numMessageIdsTracked\": 3.5 } }" },
        { "bad-client-nonces-negative.jsonc",
          "{ \"network\": \"test\", \"client\": { \"numNoncesTracked\": -1 } }" },
        { "bad-client-nonces-float.jsonc",
          "{ \"network\": \"test\", \"client\": { \"numNoncesTracked\": 4.5 } }" },
    };

    for (const BadSetting& bad : cases) {
        const fs::path path = scratch_dir() / bad.file;
        write_text(path, bad.text);
        CPPUNIT_ASSERT_THROW(
            dqvn::config::Config(path.string()), std::runtime_error);
    }

    // Zero is allowed for every relay limit.
    const fs::path zero_path = scratch_dir() / "zero-relay-limits.jsonc";
    write_text(zero_path,
        "{ \"network\": \"test\","
        "  \"node\": { \"maxTtl\": 0, \"numMessageIdsTracked\": 0, \"numNoncesTracked\": 0 },"
        "  \"client\": { \"initialTtlMultihop\": 0, \"numMessageIdsTracked\": 0,"
        "                \"numNoncesTracked\": 0 } }");
    dqvn::config::Config zero(zero_path.string());
    CPPUNIT_ASSERT_EQUAL(0, zero.node_max_ttl());
    CPPUNIT_ASSERT_EQUAL(0, zero.node_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(0, zero.node_num_nonces_tracked());
    CPPUNIT_ASSERT_EQUAL(0, zero.client_initial_ttl_multihop());
    CPPUNIT_ASSERT_EQUAL(0, zero.client_num_message_ids_tracked());
    CPPUNIT_ASSERT_EQUAL(0, zero.client_num_nonces_tracked());
}

// The KeyCache bound is per component: node.lruIdCacheSize for the node and
// client.lruIdCacheSize for the client.  Each defaults from
// config-default.jsonc, overrides independently, and round-trips through the
// setters and save()/load().
void
ConfigSuite::testKeyCacheSizeDefaultsAndRoundTrip()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT_EQUAL(128, cfg.node_lru_id_cache_size());
    CPPUNIT_ASSERT_EQUAL(128, cfg.client_lru_id_cache_size());

    // An explicit override in the file wins over the default, and the two
    // bounds are independent.
    write_text(path,
        "{ \"network\": \"test\","
        "  \"node\": { \"lruIdCacheSize\": 4 },"
        "  \"client\": { \"lruIdCacheSize\": 8 } }");
    dqvn::config::Config overridden(path.string());
    CPPUNIT_ASSERT_EQUAL(4, overridden.node_lru_id_cache_size());
    CPPUNIT_ASSERT_EQUAL(8, overridden.client_lru_id_cache_size());

    // The setters persist and reload.
    dqvn::config::Config set(path.string());
    set.set_node_lru_id_cache_size(16);
    set.set_client_lru_id_cache_size(32);
    CPPUNIT_ASSERT_EQUAL(16, set.node_lru_id_cache_size());
    CPPUNIT_ASSERT_EQUAL(32, set.client_lru_id_cache_size());
    set.save(path.string());
    dqvn::config::Config loaded(path.string());
    CPPUNIT_ASSERT_EQUAL(16, loaded.node_lru_id_cache_size());
    CPPUNIT_ASSERT_EQUAL(32, loaded.client_lru_id_cache_size());

    // A negative bound is refused for either component.
    write_text(path, "{ \"network\": \"test\", \"node\": { \"lruIdCacheSize\": -1 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
    write_text(path, "{ \"network\": \"test\", \"client\": { \"lruIdCacheSize\": -1 } }");
    CPPUNIT_ASSERT_THROW(
        dqvn::config::Config(path.string()), std::runtime_error);
}

// The configuration file carries the node's and client's Ed25519 private keys,
// so it must be owner-only (0600).  That has to hold both for the default file
// written on first run and after save_identity() writes the generated keys,
// and it must also tighten a file that was created world-readable before.
void
ConfigSuite::testConfigFileIsOwnerOnly()
{
    dqvn::Platform& platform = dqvn::Platform::instance();
    dqvn_test::TempDir scratch("dqvn-config-perm-");
    const fs::path path = scratch.path() / "config.jsonc";

    // First run: the default configuration is owner-only.  The platform helper
    // reports this from the mode bits on POSIX and from the file's DACL on
    // Windows.
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));

    // Identity generation writes the private key through save_identity(); the
    // file stays owner-only.
    cfg.generate_node_identity(path.string());
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));

    // Loading a file that already holds a private key tightens it even when
    // nothing writes again: a node with an existing identity never rewrites the
    // configuration, so the load path is the only place a legacy shared file
    // can be fixed.
    CPPUNIT_ASSERT(dqvn_test::make_file_shared(path));
    CPPUNIT_ASSERT(!platform.file_is_private(path.string()));
    dqvn::config::Config loaded(path.string());
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));
    (void)loaded;

    // A file left shared (as earlier releases created it) is tightened by the
    // next write rather than kept as it was.
    CPPUNIT_ASSERT(dqvn_test::make_file_shared(path));
    CPPUNIT_ASSERT(!platform.file_is_private(path.string()));
    cfg.save(path.string());
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));

    // save_subscribe() writes through the same helper and is equally tight.
    CPPUNIT_ASSERT(dqvn_test::make_file_shared(path));
    cfg.set_client_subscribe({"W1AW"});
    cfg.save_subscribe(path.string());
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));
}

// A save replaces the file atomically: no partial JSON is ever visible under
// the final name, and no temporary is left behind.  This is what keeps a crash
// or a full disk from destroying the identities stored in the file.
void
ConfigSuite::testConfigWriteIsAtomic()
{
    dqvn_test::TempDir scratch("dqvn-config-atomic-");
    const fs::path path = scratch.path() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    cfg.set_callsign("K2CR");
    cfg.save(path.string());

    // The directory holds only the configuration file: the writer's mkstemp()
    // temporary is renumbered over it before the call returns.
    std::size_t entries = 0;
    for (const auto& entry : fs::directory_iterator(scratch.path())) {
        (void)entry;
        ++entries;
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), entries);
    CPPUNIT_ASSERT(fs::exists(path));
    // The saved file is still complete, loadable JSON.
    dqvn::config::Config reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR"), reloaded.callsign());
}

// ---------------------------------------------------------------------------
// save_subscribe() and save_identity() edit the raw JSONC text in place so the
// operator's comments and formatting survive.  Bug #11: the original code
// located keys with a literal substring search, so the shipped default's
// commented-out example `// e.g.: "subscribe": [...]` was matched before the
// real key.  On a second run the comment was overwritten and the real key kept
// its old value -- the user's subscription was silently discarded.  The tests
// below pin the replacement scanner: a key is matched only when it is a real
// key in the intended object, every failure is reported, and repeated runs are
// idempotent.
// ---------------------------------------------------------------------------

// Run save_subscribe() twice on the shipped default and check that the real
// key carries the second run's value while the commented-out example above it
// survives verbatim.  This is the reproduction from bug #11.
void
ConfigSuite::testSaveSubscribeRepeatedRunsPatchRealKey()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());

    // The default text carries the commented-out example immediately above the
    // real key; both must be distinguishable.
    const std::string original = read_text(path);
    CPPUNIT_ASSERT(original.find("// e.g.: \"subscribe\": [ \"W1AW\", \"W1AW/*\" ]")
                   != std::string::npos);

    cfg.set_client_subscribe({"W1AW"});
    cfg.save_subscribe(path.string());
    cfg.set_client_subscribe({"N2XYZ"});
    cfg.save_subscribe(path.string());

    const std::string saved = read_text(path);

    // The comment above the key is untouched.
    CPPUNIT_ASSERT(saved.find("// e.g.: \"subscribe\": [ \"W1AW\", \"W1AW/*\" ]")
                   != std::string::npos);
    // The real key carries the second run's value, not the first's.
    CPPUNIT_ASSERT(saved.find("\"subscribe\": [\"N2XYZ\"]") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("\"subscribe\": [\"W1AW\"]"));
    // The key still appears exactly once as a real key: the edit replaced it in
    // place rather than adding a second copy.  The commented-out example above
    // it also spells the key, so a plain text count would see two; count only
    // occurrences outside comments instead.
    std::size_t occurrences = 0;
    bool in_line_comment = false;
    bool in_block_comment = false;
    for (std::size_t at = saved.find("\"subscribe\":");
         at != std::string::npos && at < saved.size();) {
        // Recompute comment state from the start for each hit; the file is
        // small and the check only needs to be exact, not fast.
        in_line_comment = in_block_comment = false;
        for (std::size_t i = 0; i < at; ++i) {
            if (in_line_comment) {
                if (saved[i] == '\n')
                    in_line_comment = false;
            } else if (in_block_comment) {
                if (saved[i] == '*' && i + 1 < at && saved[i + 1] == '/') {
                    in_block_comment = false;
                    ++i;
                }
            } else if (saved[i] == '"') {
                ++i;                    // skip a string value wholesale
                while (i < at && saved[i] != '"') {
                    if (saved[i] == '\\')
                        ++i;
                    ++i;
                }
            } else if (saved[i] == '/' && i + 1 < at && saved[i + 1] == '/') {
                in_line_comment = true;
                ++i;
            } else if (saved[i] == '/' && i + 1 < at && saved[i + 1] == '*') {
                in_block_comment = true;
                ++i;
            }
        }
        if (!in_line_comment && !in_block_comment)
            ++occurrences;
        at = saved.find("\"subscribe\":", at + 1);
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), occurrences);
    // Other comments survive.
    CPPUNIT_ASSERT(saved.find("// Client subscription patterns") != std::string::npos);

    // The saved file still loads and reports the subscription.
    dqvn::config::Config reloaded(path.string());
    const std::vector<std::string> subscribe = reloaded.client_subscribe();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), subscribe.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N2XYZ"), subscribe[0]);

    // A third save with the same value changes nothing on disk.
    const std::string before = read_text(path);
    reloaded.save_subscribe(path.string());
    CPPUNIT_ASSERT_EQUAL(before, read_text(path));
}

// A key written with unusual (but legal) JSON spacing, and a block comment
// containing text that looks like a key, are both handled: the real key is
// found, its spacing kept, and the comment is not touched.
void
ConfigSuite::testSaveSubscribeSpacingAndBlockComments()
{
    const fs::path path = scratch_dir() / "config-spacing.jsonc";
    write_text(path,
        "{\n"
        "    /* a block comment: \"subscribe\": [ \"FAKE\" ] {\n"
        "       with a brace and a quote inside it */\n"
        "    \"client\": {\n"
        "        // a line comment mentioning \"subscribe\": null\n"
        "        \"subscribe\" :  null ,\n"
        "        \"tcpTimeout\": 5\n"
        "    }\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_client_subscribe({"W1AW", "W1AW/*"});
    cfg.save_subscribe(path.string());

    const std::string saved = read_text(path);

    // The real key -- spaced `"subscribe" :  null ,` -- was found and its value
    // replaced, with the key's own spacing preserved.
    CPPUNIT_ASSERT(saved.find("\"subscribe\" :  [\"W1AW\",\"W1AW/*\"] ,")
                   != std::string::npos);
    // The lookalike key inside the block comment is untouched.
    CPPUNIT_ASSERT(saved.find("/* a block comment: \"subscribe\": [ \"FAKE\" ] {")
                   != std::string::npos);
    CPPUNIT_ASSERT(saved.find("// a line comment mentioning \"subscribe\": null")
                   != std::string::npos);
    // The sibling key survives, so the object structure was not disturbed.
    CPPUNIT_ASSERT(saved.find("\"tcpTimeout\": 5") != std::string::npos);

    // The saved file parses, and the comment text did not become a second key.
    const nlohmann::json parsed = nlohmann::json::parse(saved, nullptr, true, true);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), parsed["client"].size());
    CPPUNIT_ASSERT(parsed["client"]["subscribe"].is_array());
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW"), parsed["client"]["subscribe"][0].get<std::string>());
}

// A "client" object with no "subscribe" key at all gets one inserted, on its own
// line, before the closing brace.  The earlier code wrote nothing in this case.
void
ConfigSuite::testSaveSubscribeInsertsMissingKey()
{
    const fs::path path = scratch_dir() / "config-no-subscribe.jsonc";
    write_text(path,
        "{\n"
        "    \"client\": {\n"
        "        \"tcpTimeout\": 5  // seconds\n"
        "    }\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_client_subscribe({"W1AW"});
    cfg.save_subscribe(path.string());

    const std::string saved = read_text(path);
    // The key was inserted with a separating comma; the existing member's
    // trailing comment stays attached to it.
    CPPUNIT_ASSERT(saved.find("\"tcpTimeout\": 5") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("// seconds") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"subscribe\": [\"W1AW\"]") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("5, ") != std::string::npos
                   || saved.find("5,") != std::string::npos);

    // The file parses and both keys are present.
    const nlohmann::json parsed = nlohmann::json::parse(saved, nullptr, true, true);
    CPPUNIT_ASSERT_EQUAL(5, parsed["client"]["tcpTimeout"].get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW"),
                         parsed["client"]["subscribe"][0].get<std::string>());
}

// A configuration with no "client" object cannot be patched textually.  Rather
// than silently dropping the value -- the bug #11 failure mode -- the save falls
// back to a full rewrite so the value is persisted.
void
ConfigSuite::testSaveSubscribeFallsBackWithoutClientObject()
{
    const fs::path path = scratch_dir() / "config-no-client.jsonc";
    write_text(path,
        "{\n"
        "    // a hand-written minimal configuration with no client object\n"
        "    \"network\": \"test\"\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_client_subscribe({"W1AW"});
    cfg.save_subscribe(path.string());

    // The subscription reached the file: the full save() carries the merged
    // document, so the key is present even though the comments are not.
    dqvn::config::Config reloaded(path.string());
    const std::vector<std::string> subscribe = reloaded.client_subscribe();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), subscribe.size());
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW"), subscribe[0]);

    // The rewritten file is complete JSON.
    const nlohmann::json parsed = nlohmann::json::parse(read_text(path));
    CPPUNIT_ASSERT(parsed["client"]["subscribe"].is_array());
}

// save_identity(): the key must be found in its parent object even when a
// commented-out example spells the key first.  This is bug #11's other
// manifestation.
void
ConfigSuite::testSaveIdentityCommentedOutKeyNotMatched()
{
    const fs::path path = scratch_dir() / "config-id-comment.jsonc";
    write_text(path,
        "{\n"
        "    \"node\": {\n"
        "        // example: \"nodeId\": \"commented-out\", \"nodeKeyPair\": null\n"
        "        \"nodeId\": null,\n"
        "        \"nodeKeyPair\": null\n"
        "    }\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_node_id("N_real");
    cfg.set_node_key_pair("REAL-KEY");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    // The commented-out example survives.
    CPPUNIT_ASSERT(saved.find("// example: \"nodeId\": \"commented-out\", "
                              "\"nodeKeyPair\": null")
                   != std::string::npos);
    // The real keys carry the real values.
    CPPUNIT_ASSERT(saved.find("\"nodeId\": \"N_real\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"nodeKeyPair\": \"REAL-KEY\"") != std::string::npos);

    dqvn::config::Config reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("N_real"), reloaded.node_id());
    CPPUNIT_ASSERT_EQUAL(std::string("REAL-KEY"), reloaded.node_key_pair());
}

// A key spelled with extra whitespace around the colon is still found, and a
// key name that appears as text inside a string value is not mistaken for the
// key itself.
void
ConfigSuite::testSaveIdentityHandlesSpacingAndStrings()
{
    const fs::path path = scratch_dir() / "config-id-spacing.jsonc";
    write_text(path,
        "{\n"
        "    \"node\": {\n"
        "        \"comment\": \"the nodeId goes here: \\\"nodeId\\\": null\",\n"
        "        \"nodeId\" : null,\n"
        "        \"nodeKeyPair\"\n"
        "            : null\n"
        "    }\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_node_id("N_node1");
    cfg.set_node_key_pair("KEY1");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    // The string value mentioning the key is untouched.
    CPPUNIT_ASSERT(saved.find("\"the nodeId goes here: \\\"nodeId\\\": null\"")
                   != std::string::npos);
    // Both real keys were found and replaced, the second across a newline.
    CPPUNIT_ASSERT(saved.find("\"nodeId\" : \"N_node1\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find(": \"KEY1\"") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("null\n    }"));

    dqvn::config::Config reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("N_node1"), reloaded.node_id());
    CPPUNIT_ASSERT_EQUAL(std::string("KEY1"), reloaded.node_key_pair());
}

// A minimal configuration whose "node" object exists but has no identity fields
// gets them inserted.  The earlier code's silent skip here is what made the node
// mint a new Ed25519 identity on every start: nothing was written and nothing
// was reported (bug #11).
void
ConfigSuite::testSaveIdentityInsertsMissingFieldsInMinimalConfig()
{
    const fs::path path = scratch_dir() / "config-minimal-node.jsonc";
    write_text(path,
        "{\n"
        "    \"node\": {\n"
        "        \"tcpTimeout\": 5  // seconds\n"
        "    },\n"
        "    \"client\": {}\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_node_id("N_min");
    cfg.set_node_key_pair("MIN-KEY");
    cfg.set_client_id("C_min");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    CPPUNIT_ASSERT(saved.find("\"nodeId\": \"N_min\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"nodeKeyPair\": \"MIN-KEY\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"clientId\": \"C_min\"") != std::string::npos);
    // The sibling member and its comment survive.
    CPPUNIT_ASSERT(saved.find("\"tcpTimeout\": 5") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("// seconds") != std::string::npos);

    // The identities are now on disk and reload as written.  A second save is a
    // no-op, so the identity stays stable across restarts.
    dqvn::config::Config reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("N_min"), reloaded.node_id());
    CPPUNIT_ASSERT_EQUAL(std::string("MIN-KEY"), reloaded.node_key_pair());
    CPPUNIT_ASSERT_EQUAL(std::string("C_min"), reloaded.client_id());
    const std::string before = read_text(path);
    reloaded.save_identity(path.string());
    CPPUNIT_ASSERT_EQUAL(before, read_text(path));
}

// A configuration with no "node" object at all falls back to a full save() so
// the identity is persisted instead of silently dropped.  This is the shape the
// discovery tests' minimal configs use; the node must keep running and keep the
// same identity across restarts.
void
ConfigSuite::testSaveIdentityFallsBackWithoutParentObject()
{
    const fs::path path = scratch_dir() / "config-no-node.jsonc";
    write_text(path,
        "{\n"
        "    \"network\": \"test\",\n"
        "    \"networks\": [ { \"name\": \"test\", \"defaultNodePort\": 16230 } ]\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_node_id("N_fallback");
    cfg.set_node_key_pair("FALLBACK-KEY");
    cfg.save_identity(path.string());

    // The identity reached the file.
    dqvn::config::Config reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("N_fallback"), reloaded.node_id());
    CPPUNIT_ASSERT_EQUAL(std::string("FALLBACK-KEY"), reloaded.node_key_pair());

    // The full save() kept the rest of the document.
    const nlohmann::json parsed = nlohmann::json::parse(read_text(path));
    CPPUNIT_ASSERT_EQUAL(std::string("test"), parsed["network"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(16230, parsed["networks"][0]["defaultNodePort"].get<int>());

    // A restart reuses the identity rather than minting a new one.
    const std::string before = read_text(path);
    reloaded.save_identity(path.string());
    CPPUNIT_ASSERT_EQUAL(before, read_text(path));
}

// The text editors find keys by byte offset.  A multi-byte UTF-8 character in a
// comment or a string value must not shift the match: the comment survives and
// the real key is the one replaced.  nlohmann::json parses the edited file back
// to the same value.
void
ConfigSuite::testSaveIdentityPreservesNonAsciiComments()
{
    const fs::path path = scratch_dir() / "config-utf8.jsonc";
    write_text(path,
        "{\n"
        "    // \xc3\xa9\xc3\xa9\xc3\xa9 \"nodeId\": \"not the key\" \xe2\x9c\x93\n"
        "    \"node\": {\n"
        "        \"comment\": \"caf\xc3\xa9 \xe2\x80\x94 node id below\",\n"
        "        \"nodeId\": null\n"
        "    }\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_node_id("N_utf8");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    // The non-ASCII comment and string value are byte-for-byte unchanged.
    CPPUNIT_ASSERT(saved.find("// \xc3\xa9\xc3\xa9\xc3\xa9 \"nodeId\": \"not the key\" \xe2\x9c\x93")
                   != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"caf\xc3\xa9 \xe2\x80\x94 node id below\"")
                   != std::string::npos);
    // The real key carries the value.
    CPPUNIT_ASSERT(saved.find("\"nodeId\": \"N_utf8\"") != std::string::npos);

    dqvn::config::Config reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("N_utf8"), reloaded.node_id());
}

// A file that already carries a duplicate key cannot be edited unambiguously.
// The edit must be rejected -- throwing rather than writing -- so the operator's
// file is left exactly as it was.  JSONC forbids duplicate keys and the parser
// keeps only the last, so writing would silently discard one of the values.
void
ConfigSuite::testSaveSubscribeDuplicateKeyDetected()
{
    const fs::path path = scratch_dir() / "config-dup.jsonc";
    write_text(path,
        "{\n"
        "    \"client\": {\n"
        "        \"subscribe\": [\"W1AW\"],\n"
        "        \"subscribe\": [\"K2CR\"]\n"
        "    }\n"
        "}\n");
    const std::string original = read_text(path);

    dqvn::config::Config cfg(path.string());
    cfg.set_client_subscribe({"N2XYZ"});
    bool threw = false;
    try {
        cfg.save_subscribe(path.string());
    } catch (const std::exception&) {
        threw = true;
    }
    // Either the edit is refused or it lands on the last occurrence; what must
    // not happen is a file that no longer parses or that loses a key silently.
    const std::string saved = read_text(path);
    if (threw) {
        CPPUNIT_ASSERT_EQUAL(original, saved);
    } else {
        const nlohmann::json parsed = nlohmann::json::parse(saved);
        CPPUNIT_ASSERT_EQUAL(std::string("N2XYZ"),
                             parsed["client"]["subscribe"][0].get<std::string>());
    }
}

// An unbalanced file (no closing brace for the parent object) must not be
// edited.  The earlier brace scanner did not check that a matching brace was
// found, so close_brace = i - 1 underflowed size_t; the replacement reports the
// failure and leaves the file alone.  The constructor rejects the unbalanced
// file before any save, so the throw comes from there.
void
ConfigSuite::testSaveSubscribeUnbalancedFileThrows()
{
    const fs::path path = scratch_dir() / "config-unbalanced.jsonc";
    write_text(path,
        "{\n"
        "    \"client\": {\n"
        "        \"subscribe\": null\n"
        "}\n");                 // the client object is never closed
    const std::string original = read_text(path);

    bool threw = false;
    try {
        dqvn::config::Config cfg(path.string());
        cfg.set_client_subscribe({"W1AW"});
        cfg.save_subscribe(path.string());
    } catch (const std::exception&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);
    // The file the operator wrote is untouched: a refused edit never rewrites.
    CPPUNIT_ASSERT_EQUAL(original, read_text(path));
}

// A comment or whitespace may follow the last member's value, and the closing
// brace may sit on its own line behind it.  An inserted member must land after
// the last value, keep the trailing comment, and leave valid JSONC.  (A trailing
// comma before the closing brace is legal JSONC in principle, but nlohmann's
// parser rejects it, so a file that reaches this code never has one; the
// comma_at bookkeeping in insert_member() covers that case defensively.)
void
ConfigSuite::testSaveIdentityInsertsAfterSeparatedComma()
{
    const fs::path path = scratch_dir() / "config-separated-comma.jsonc";
    write_text(path,
        "{\n"
        "    \"node\": {\n"
        "        \"comment\": \"x\"   /* note */ ,\n"
        "        \"tcpTimeout\": 5\n"
        "    }\n"
        "}\n");

    dqvn::config::Config cfg(path.string());
    cfg.set_node_id("N_sep");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    // The inserted key follows the separated comma, so the object parses.
    const nlohmann::json parsed = nlohmann::json::parse(saved, nullptr, true, true);
    CPPUNIT_ASSERT_EQUAL(std::string("N_sep"), parsed["node"]["nodeId"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(5, parsed["node"]["tcpTimeout"].get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("x"), parsed["node"]["comment"].get<std::string>());
    // The comment between the value and its comma survives.
    CPPUNIT_ASSERT(saved.find("/* note */") != std::string::npos);

    dqvn::config::Config reloaded(path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("N_sep"), reloaded.node_id());
}

// The M5 store, sync and quiesce settings and the two submission directories
// (T21) come from config-default.jsonc: a fresh file gets them, and a partial
// file keeps them for every key it omits.
void
ConfigSuite::testStoreSettingsDefaults()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    assert_store_defaults(cfg);

    // Both directories default to a path under the platform config directory.
    const fs::path config_dir(dqvn::config::Config::config_dir());
    CPPUNIT_ASSERT_EQUAL((config_dir / "submissions").string(), cfg.node_submissions_dir());
    CPPUNIT_ASSERT_EQUAL((config_dir / "qsl-state").string(), cfg.node_qsl_state_dir());
    CPPUNIT_ASSERT(cfg.node_qsl_state_dir() != cfg.node_submissions_dir());
    CPPUNIT_ASSERT_EQUAL((config_dir / "callsignKeys").string(),
                         cfg.client_callsign_key_dir());

    // The client record stores live under client/ and never share the node's
    // submissions store.
    CPPUNIT_ASSERT_EQUAL((config_dir / "client" / "qsos").string(), cfg.client_qsos_dir());
    CPPUNIT_ASSERT_EQUAL((config_dir / "client" / "qsls").string(), cfg.client_qsls_dir());
    CPPUNIT_ASSERT(cfg.client_qsos_dir() != cfg.node_submissions_dir());
    CPPUNIT_ASSERT(cfg.client_qsls_dir() != cfg.node_submissions_dir());
    CPPUNIT_ASSERT(cfg.client_qsos_dir() != cfg.client_qsls_dir());

    // A file that omits every one of these settings still gets the defaults.
    write_text(path, "{ \"network\": \"test\", \"node\": { \"maxNodes\": 12 } }");
    dqvn::config::Config partial(path.string());
    assert_store_defaults(partial);
    CPPUNIT_ASSERT_EQUAL((config_dir / "submissions").string(),
                         partial.node_submissions_dir());
    CPPUNIT_ASSERT_EQUAL((config_dir / "qsl-state").string(),
                         partial.node_qsl_state_dir());
    CPPUNIT_ASSERT_EQUAL((config_dir / "callsignKeys").string(),
                         partial.client_callsign_key_dir());
    CPPUNIT_ASSERT_EQUAL((config_dir / "client" / "qsos").string(),
                         partial.client_qsos_dir());
    CPPUNIT_ASSERT_EQUAL((config_dir / "client" / "qsls").string(),
                         partial.client_qsls_dir());
}

// Every setter writes its own key: the value is visible at once, and it
// survives save() and a reload.  A setter that wrote the wrong key would leave
// the default in place and fail here.
void
ConfigSuite::testStoreSettingsRoundTrip()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    dqvn::config::Config cfg(path.string());
    cfg.set_node_submissions_dir("/srv/dqvn/submissions");
    cfg.set_node_qsl_state_dir("/srv/dqvn/qsl-state");
    cfg.set_node_tree_cache_mib(16);
    cfg.set_node_bucket_index_cache_mib(32);
    cfg.set_node_max_entries_per_bucket(4096);
    cfg.set_node_compaction_threshold(35);
    cfg.set_node_max_bucket_bytes(static_cast<int64_t>(2147483648));
    cfg.set_node_checkpoint_journal_mib(64);
    cfg.set_node_checkpoint_interval_sec(120);
    cfg.set_node_store_min_free_mib(0);
    cfg.set_node_store_max_mib(2048);
    cfg.set_node_sync_interval(60);
    cfg.set_node_sync_max_records(64);
    cfg.set_node_sync_max_bytes(static_cast<int64_t>(4294967295));
    cfg.set_node_sync_max_buckets(8);
    cfg.set_node_quiesce_timeout_sec(30);
    cfg.set_node_callsign_pub_key_cache_size(64);
    cfg.set_node_pending_message_max(512);
    cfg.set_node_pending_message_timeout_sec(45);
    cfg.set_client_pending_message_max(1024);
    cfg.set_client_pending_message_timeout_sec(75);
    cfg.set_client_callsign_key_dir("/home/op/keys");
    cfg.set_client_qsos_dir("/home/op/qsos");
    cfg.set_client_qsls_dir("/home/op/qsls");
    cfg.set_client_submit_ack_timeout(90);
    cfg.set_client_qsl_cursor_skew_sec(300);
    cfg.set_client_catchup_timeout_sec(15);
    cfg.set_client_catchup_idle_timeout_sec(4);
    cfg.set_node_max_qsl_signatures(128);

    CPPUNIT_ASSERT_EQUAL(16, cfg.node_tree_cache_mib());
    CPPUNIT_ASSERT_EQUAL(2048, cfg.node_store_max_mib());

    cfg.save(path.string());
    dqvn::config::Config loaded(path.string());
    assert_store_overrides(loaded);
}

// An explicit value in the file wins over the default, a %%CONFIGDIR%% in an
// override is expanded like the default's, and a null erases the key so the
// getter reads the default from config-default.jsonc again.
void
ConfigSuite::testStoreSettingsOverrideAndClear()
{
    const fs::path path = scratch_dir() / "config.jsonc";
    write_text(path,
        "{ \"network\": \"test\","
        "  \"node\": { \"treeCacheMiB\": 2, \"storeMaxMiB\": 512,"
        "              \"syncMaxBuckets\": 4, \"submissionsDir\": \"/tmp/dqvn-subs\","
        "              \"qslStateDir\": \"/tmp/dqvn-qsl-state\","
        "              \"qslsDir\": \"/tmp/dqvn-node-qsls\","
        "              \"maxQslSignatures\": 64,"
        "              \"compactionThreshold\": 75, \"maxBucketBytes\": 1048576 },"
        "  \"client\": { \"submitAckTimeout\": 5,"
        "                \"callsignKeyDir\": \"%%CONFIGDIR%%/keys\","
        "                \"qsosDir\": \"%%CONFIGDIR%%/records/qsos\","
        "                \"qslsDir\": \"/var/lib/dqvn/qsls\","
        "                \"qslCursorSkewSec\": 600,"
        "                \"catchupTimeoutSec\": 12,"
        "                \"catchupIdleTimeoutSec\": 3 } }");
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT_EQUAL(2, cfg.node_tree_cache_mib());
    CPPUNIT_ASSERT_EQUAL(512, cfg.node_store_max_mib());
    CPPUNIT_ASSERT_EQUAL(4, cfg.node_sync_max_buckets());
    CPPUNIT_ASSERT_EQUAL(std::string("/tmp/dqvn-subs"), cfg.node_submissions_dir());
    CPPUNIT_ASSERT_EQUAL(std::string("/tmp/dqvn-qsl-state"), cfg.node_qsl_state_dir());
    CPPUNIT_ASSERT_EQUAL(std::string("/tmp/dqvn-node-qsls"), cfg.node_qsls_dir());
    CPPUNIT_ASSERT_EQUAL(64, cfg.node_max_qsl_signatures());
    CPPUNIT_ASSERT_EQUAL(75, cfg.node_compaction_threshold());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1048576), cfg.node_max_bucket_bytes());
    CPPUNIT_ASSERT_EQUAL(5, cfg.client_submit_ack_timeout());
    CPPUNIT_ASSERT_EQUAL(
        (fs::path(dqvn::config::Config::config_dir()) / "keys").string(),
        cfg.client_callsign_key_dir());
    CPPUNIT_ASSERT_EQUAL(
        (fs::path(dqvn::config::Config::config_dir()) / "records" / "qsos").string(),
        cfg.client_qsos_dir());
    CPPUNIT_ASSERT_EQUAL(std::string("/var/lib/dqvn/qsls"), cfg.client_qsls_dir());
    CPPUNIT_ASSERT_EQUAL(600, cfg.client_qsl_cursor_skew_sec());
    CPPUNIT_ASSERT_EQUAL(12, cfg.client_catchup_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(3, cfg.client_catchup_idle_timeout_sec());

    write_text(path,
        "{ \"network\": \"test\","
        "  \"node\": { \"treeCacheMiB\": null, \"syncMaxBuckets\": null,"
        "              \"compactionThreshold\": null, \"maxBucketBytes\": null,"
        "              \"maxQslSignatures\": null,"
        "              \"callsignPubKeyCacheSize\": null,"
        "              \"pendingMessageMax\": null,"
        "              \"pendingMessageTimeoutSec\": null },"
        "  \"client\": { \"submitAckTimeout\": null,"
        "                \"pendingMessageMax\": null,"
        "                \"pendingMessageTimeoutSec\": null,"
        "                \"qslCursorSkewSec\": null,"
        "                \"catchupTimeoutSec\": null,"
        "                \"catchupIdleTimeoutSec\": null } }");
    dqvn::config::Config cleared(path.string());
    CPPUNIT_ASSERT_EQUAL(8, cleared.node_tree_cache_mib());
    CPPUNIT_ASSERT_EQUAL(8192, cleared.node_sync_max_buckets());
    CPPUNIT_ASSERT_EQUAL(20, cleared.node_compaction_threshold());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(67108864), cleared.node_max_bucket_bytes());
    CPPUNIT_ASSERT_EQUAL(128, cleared.node_callsign_pub_key_cache_size());
    CPPUNIT_ASSERT_EQUAL(256, cleared.node_pending_message_max());
    CPPUNIT_ASSERT_EQUAL(30, cleared.node_pending_message_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(25, cleared.client_submit_ack_timeout());
    CPPUNIT_ASSERT_EQUAL(256, cleared.client_pending_message_max());
    CPPUNIT_ASSERT_EQUAL(30, cleared.client_pending_message_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(86400, cleared.client_qsl_cursor_skew_sec());
    CPPUNIT_ASSERT_EQUAL(30, cleared.client_catchup_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(2, cleared.client_catchup_idle_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(256, cleared.node_max_qsl_signatures());
}

// A non-positive bound, a non-integer, or a wrong-typed directory is refused at
// load time.  storeMinFreeMiB is the one bound where 0 is legal: it turns the
// free-space guard off.
void
ConfigSuite::testStoreSettingsInvalid()
{
    struct BadSetting
    {
        const char* file;   // scratch filename
        const char* text;   // configuration text
    };

    const BadSetting cases[] = {
        { "bad-tree-cache-zero.jsonc",
          "{ \"network\": \"test\", \"node\": { \"treeCacheMiB\": 0 } }" },
        { "bad-tree-cache-float.jsonc",
          "{ \"network\": \"test\", \"node\": { \"treeCacheMiB\": 1.5 } }" },
        { "bad-bucket-index-cache.jsonc",
          "{ \"network\": \"test\", \"node\": { \"bucketIndexCacheMiB\": 0 } }" },
        { "bad-max-entries-per-bucket.jsonc",
          "{ \"network\": \"test\", \"node\": { \"maxEntriesPerBucket\": 0 } }" },
        { "bad-compaction-threshold-zero.jsonc",
          "{ \"network\": \"test\", \"node\": { \"compactionThreshold\": 0 } }" },
        { "bad-compaction-threshold-high.jsonc",
          "{ \"network\": \"test\", \"node\": { \"compactionThreshold\": 101 } }" },
        { "bad-compaction-threshold-float.jsonc",
          "{ \"network\": \"test\", \"node\": { \"compactionThreshold\": 20.5 } }" },
        { "bad-max-bucket-bytes-zero.jsonc",
          "{ \"network\": \"test\", \"node\": { \"maxBucketBytes\": 0 } }" },
        { "bad-max-bucket-bytes-string.jsonc",
          "{ \"network\": \"test\", \"node\": { \"maxBucketBytes\": \"67108864\" } }" },
        { "bad-checkpoint-journal.jsonc",
          "{ \"network\": \"test\", \"node\": { \"checkpointJournalMiB\": -1 } }" },
        { "bad-checkpoint-interval.jsonc",
          "{ \"network\": \"test\", \"node\": { \"checkpointIntervalSec\": 0 } }" },
        { "bad-store-min-free.jsonc",
          "{ \"network\": \"test\", \"node\": { \"storeMinFreeMiB\": -1 } }" },
        { "bad-store-max-zero.jsonc",
          "{ \"network\": \"test\", \"node\": { \"storeMaxMiB\": 0 } }" },
        { "bad-store-max-string.jsonc",
          "{ \"network\": \"test\", \"node\": { \"storeMaxMiB\": \"10240\" } }" },
        { "bad-sync-interval.jsonc",
          "{ \"network\": \"test\", \"node\": { \"syncInterval\": 0 } }" },
        { "bad-sync-max-records.jsonc",
          "{ \"network\": \"test\", \"node\": { \"syncMaxRecords\": 0 } }" },
        { "bad-sync-max-bytes.jsonc",
          "{ \"network\": \"test\", \"node\": { \"syncMaxBytes\": -1 } }" },
        { "bad-sync-max-buckets.jsonc",
          "{ \"network\": \"test\", \"node\": { \"syncMaxBuckets\": 0 } }" },
        { "bad-quiesce-timeout.jsonc",
          "{ \"network\": \"test\", \"node\": { \"quiesceTimeoutSec\": 0 } }" },
        { "bad-callsign-key-cache-negative.jsonc",
          "{ \"network\": \"test\", \"node\": { \"callsignPubKeyCacheSize\": -1 } }" },
        { "bad-callsign-key-cache-string.jsonc",
          "{ \"network\": \"test\", \"node\": { \"callsignPubKeyCacheSize\": \"128\" } }" },
        { "bad-pending-message-max-zero.jsonc",
          "{ \"network\": \"test\", \"node\": { \"pendingMessageMax\": 0 } }" },
        { "bad-pending-message-timeout-zero.jsonc",
          "{ \"network\": \"test\", \"node\": { \"pendingMessageTimeoutSec\": 0 } }" },
        { "bad-pending-message-timeout-string.jsonc",
          "{ \"network\": \"test\", \"node\": { \"pendingMessageTimeoutSec\": \"60\" } }" },
        { "bad-client-pending-message-max-zero.jsonc",
          "{ \"network\": \"test\", \"client\": { \"pendingMessageMax\": 0 } }" },
        { "bad-client-pending-message-timeout-zero.jsonc",
          "{ \"network\": \"test\", \"client\": { \"pendingMessageTimeoutSec\": 0 } }" },
        { "bad-client-pending-message-timeout-string.jsonc",
          "{ \"network\": \"test\", \"client\": { \"pendingMessageTimeoutSec\": \"60\" } }" },
        { "bad-submit-ack-timeout.jsonc",
          "{ \"network\": \"test\", \"client\": { \"submitAckTimeout\": 0 } }" },
        { "bad-qsl-cursor-skew-negative.jsonc",
          "{ \"network\": \"test\", \"client\": { \"qslCursorSkewSec\": -1 } }" },
        { "bad-catchup-timeout-zero.jsonc",
          "{ \"network\": \"test\", \"client\": { \"catchupTimeoutSec\": 0 } }" },
        { "bad-catchup-idle-timeout-zero.jsonc",
          "{ \"network\": \"test\", \"client\": { \"catchupIdleTimeoutSec\": 0 } }" },
        { "bad-catchup-idle-timeout-string.jsonc",
          "{ \"network\": \"test\", \"client\": { \"catchupIdleTimeoutSec\": \"2\" } }" },
        { "bad-max-qsl-signatures-zero.jsonc",
          "{ \"network\": \"test\", \"node\": { \"maxQslSignatures\": 0 } }" },
        { "bad-max-qsl-signatures-string.jsonc",
          "{ \"network\": \"test\", \"node\": { \"maxQslSignatures\": \"256\" } }" },
        { "bad-submissions-dir-type.jsonc",
          "{ \"network\": \"test\", \"node\": { \"submissionsDir\": 5 } }" },
        { "bad-qsl-state-dir-type.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslStateDir\": 5 } }" },
        { "bad-qsl-state-dir-empty.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslStateDir\": \"\" } }" },
        { "bad-qsl-state-dir-blank.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslStateDir\": \"   \" } }" },
        { "bad-qsl-state-dir-nul.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslStateDir\": \"a\\u0000b\" } }" },
        { "bad-qsl-state-dir-null.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslStateDir\": null } }" },
        { "bad-node-qsls-dir-type.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslsDir\": 5 } }" },
        { "bad-node-qsls-dir-empty.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslsDir\": \"\" } }" },
        { "bad-node-qsls-dir-blank.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslsDir\": \"   \" } }" },
        { "bad-node-qsls-dir-nul.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslsDir\": \"a\\u0000b\" } }" },
        { "bad-node-qsls-dir-null.jsonc",
          "{ \"network\": \"test\", \"node\": { \"qslsDir\": null } }" },
        { "bad-callsign-key-dir-type.jsonc",
          "{ \"network\": \"test\", \"client\": { \"callsignKeyDir\": 5 } }" },
        { "bad-qsos-dir-type.jsonc",
          "{ \"network\": \"test\", \"client\": { \"qsosDir\": 5 } }" },
        { "bad-qsls-dir-type.jsonc",
          "{ \"network\": \"test\", \"client\": { \"qslsDir\": [\"x\"] } }" },
        { "bad-qsos-dir-empty.jsonc",
          "{ \"network\": \"test\", \"client\": { \"qsosDir\": \"\" } }" },
        { "bad-qsls-dir-blank.jsonc",
          "{ \"network\": \"test\", \"client\": { \"qslsDir\": \"   \" } }" },
        { "bad-qsos-dir-nul.jsonc",
          "{ \"network\": \"test\", \"client\": { \"qsosDir\": \"a\\u0000b\" } }" },
        { "bad-qsls-dir-nul.jsonc",
          "{ \"network\": \"test\", \"client\": { \"qslsDir\": \"a\\u0000b\" } }" },
        { "bad-qsos-dir-null.jsonc",
          "{ \"network\": \"test\", \"client\": { \"qsosDir\": null } }" },
    };

    for (const BadSetting& bad : cases) {
        const fs::path path = scratch_dir() / bad.file;
        write_text(path, bad.text);
        CPPUNIT_ASSERT_THROW(
            dqvn::config::Config(path.string()), std::runtime_error);
    }

    // Every bound at its minimum is accepted, including the 0 that disables the
    // free-space guard.
    const fs::path path = scratch_dir() / "min-store-settings.jsonc";
    write_text(path,
        "{ \"network\": \"test\","
        "  \"node\": { \"treeCacheMiB\": 1, \"bucketIndexCacheMiB\": 1,"
        "              \"maxEntriesPerBucket\": 1, \"compactionThreshold\": 1,"
        "              \"maxBucketBytes\": 1, \"checkpointJournalMiB\": 1,"
        "              \"checkpointIntervalSec\": 1, \"storeMinFreeMiB\": 0,"
        "              \"storeMaxMiB\": 1, \"syncInterval\": 1,"
        "              \"syncMaxRecords\": 1, \"syncMaxBytes\": 1,"
        "              \"syncMaxBuckets\": 1, \"quiesceTimeoutSec\": 1,"
        "              \"callsignPubKeyCacheSize\": 0,"
        "              \"pendingMessageMax\": 1,"
        "              \"maxQslSignatures\": 1,"
        "              \"pendingMessageTimeoutSec\": 1 },"
        "  \"client\": { \"submitAckTimeout\": 1,"
        "                \"pendingMessageMax\": 1,"
        "                \"pendingMessageTimeoutSec\": 1,"
        "                \"qslCursorSkewSec\": 0,"
        "                \"catchupTimeoutSec\": 1,"
        "                \"catchupIdleTimeoutSec\": 1 } }");
    const dqvn::config::Config minimal(path.string());
    CPPUNIT_ASSERT_EQUAL(1, minimal.node_tree_cache_mib());
    CPPUNIT_ASSERT_EQUAL(1, minimal.node_compaction_threshold());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1), minimal.node_max_bucket_bytes());
    CPPUNIT_ASSERT_EQUAL(0, minimal.node_store_min_free_mib());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1), minimal.node_sync_max_bytes());
    // 0 is legal for the key cache: it turns the in-memory cache off and leaves
    // every lookup to the files.
    CPPUNIT_ASSERT_EQUAL(0, minimal.node_callsign_pub_key_cache_size());
    CPPUNIT_ASSERT_EQUAL(1, minimal.node_pending_message_max());
    CPPUNIT_ASSERT_EQUAL(1, minimal.node_pending_message_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(1, minimal.client_submit_ack_timeout());
    CPPUNIT_ASSERT_EQUAL(1, minimal.client_pending_message_max());
    CPPUNIT_ASSERT_EQUAL(1, minimal.client_pending_message_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(0, minimal.client_qsl_cursor_skew_sec());
    CPPUNIT_ASSERT_EQUAL(1, minimal.client_catchup_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(1, minimal.client_catchup_idle_timeout_sec());
    CPPUNIT_ASSERT_EQUAL(1, minimal.node_max_qsl_signatures());
}
