// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// Unit tests for dqvn::config::Config (lib/src/config/Config.cpp, folded into
// libdqvn.so), run via `make test` (cppunit).  The class reads the jsonc
// configuration file described by config-default.jsonc, writes the default when
// the file is missing, and exposes typed getters and setters.  Every test uses
// an explicit path in a scratch directory under the system temp directory, so
// the tests never read or write the platform configuration directory.

#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

#include "Config.h"
#include "test_temp_dir.h"

#include <cppunit/extensions/HelperMacros.h>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;

namespace
{

// A fresh scratch directory for the config file under test, shared by all
// tests in the suite (the driver runs them sequentially; setUp clears it).
fs::path
scratch_dir()
{
    return fs::temp_directory_path() / "dqvn-config-test";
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

#ifndef _WIN32
// The permission bits of `path`, or 07777 on failure.  Permission assertions
// are POSIX-only: Windows has no mode bits (only the read-only attribute).
unsigned
permission_bits(const fs::path& path)
{
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0)
        return 07777;
    return static_cast<unsigned>(st.st_mode & 07777);
}
#else
# error "This test needs to be ported to this platform."
#endif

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
    CPPUNIT_TEST(testNetworkDefaultsFromDefaultConfig);
    CPPUNIT_TEST(testHashProfilesFromNestedParams);
    CPPUNIT_TEST(testNetworkRoundTrip);
    CPPUNIT_TEST(testBadConfigThrows);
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
    CPPUNIT_TEST(testConfigFileIsOwnerOnly);
    CPPUNIT_TEST(testConfigWriteIsAtomic);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testWritesDefaultWhenMissing();
    void testLoadsJsoncWithComments();
    void testPartialConfigKeepsDefaults();
    void testSettersAndSaveRoundTrip();
    void testOptionalFieldClear();
    void testNetworkParsing();
    void testNetworkDefaultsFromDefaultConfig();
    void testHashProfilesFromNestedParams();
    void testNetworkRoundTrip();
    void testBadConfigThrows();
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
    void testConfigFileIsOwnerOnly();
    void testConfigWriteIsAtomic();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ConfigSuite);

void
ConfigSuite::setUp()
{
    fs::remove_all(scratch_dir());
    fs::create_directories(scratch_dir());
}

void
ConfigSuite::tearDown()
{
    fs::remove_all(scratch_dir());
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
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cfg.networks().size());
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
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), cfg.networks().size());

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
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), networks.size());

    const dqvn::config::Network& test = networks[1];
    CPPUNIT_ASSERT_EQUAL(std::string("test"), test.name);
    CPPUNIT_ASSERT_EQUAL(16230, test.default_node_port);
    CPPUNIT_ASSERT_EQUAL(std::string("seeds-test.dqvn.org"), test.peer_discovery_dns);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(4), test.fallback_seeds.size());
    CPPUNIT_ASSERT_EQUAL(std::string("irc.geekshed.net"), test.irc.server);
    CPPUNIT_ASSERT_EQUAL(6667, test.irc.server_port);
    CPPUNIT_ASSERT_EQUAL(std::string("#dqvn-peers-test"), test.irc.channel);
    CPPUNIT_ASSERT_EQUAL(5, test.bucket_size_min);
    CPPUNIT_ASSERT_EQUAL(3, test.num_buckets);

    const std::optional<dqvn::config::Network> main = cfg.network_by_name("main");
    CPPUNIT_ASSERT(main.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("main"), main->name);
    CPPUNIT_ASSERT_EQUAL(16240, main->default_node_port);
    CPPUNIT_ASSERT_EQUAL(std::string("irc.oftc.net"), main->irc.server);
    CPPUNIT_ASSERT(!cfg.network_by_name("nosuchnetwork").has_value());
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
        CPPUNIT_ASSERT_EQUAL(2, first.iterations);
        CPPUNIT_ASSERT_EQUAL(512, first.memory_mib);
        CPPUNIT_ASSERT_EQUAL(4, first.parallelism);
        CPPUNIT_ASSERT_EQUAL(std::string("SALT_LTE_2026_OsF28YVFuHHpraRI"), first.salt);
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
    cfg.set_node_id("abc-123");
    cfg.set_node_key_pair("-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----");
    CPPUNIT_ASSERT_EQUAL(std::string("abc-123"), cfg.node_id());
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
    CPPUNIT_ASSERT(saved.find("\"nodeId\": \"abc-123\"") != std::string::npos);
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
    cfg.set_client_id("client-uuid");
    cfg.set_client_key_pair("-----BEGIN EC KEY-----\nXYZ\n-----END EC KEY-----");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("\"clientId\": null"));
    CPPUNIT_ASSERT(saved.find("\"clientId\": \"client-uuid\"") != std::string::npos);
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
    cfg.set_node_id("n1");
    cfg.set_node_key_pair("node-key-pem");
    cfg.set_client_id("c1");
    cfg.set_client_key_pair("client-key-pem");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);

    // The identity nulls are gone.
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("\"nodeId\": null"));
    CPPUNIT_ASSERT_EQUAL(std::string::npos, saved.find("\"clientId\": null"));

    // The new identity values appear.
    CPPUNIT_ASSERT(saved.find("\"nodeId\": \"n1\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"clientId\": \"c1\"") != std::string::npos);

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
    cfg.set_node_id("n_test");
    cfg.set_node_key_pair("test-node-key");
    cfg.set_client_id("c_test");
    cfg.set_client_key_pair("test-client-key");
    cfg.save_identity(path.string());

    const std::string saved = read_text(path);
    CPPUNIT_ASSERT(saved.find("\"nodeId\": \"n_test\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"nodeKeyPair\": \"test-node-key\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"clientId\": \"c_test\"") != std::string::npos);
    CPPUNIT_ASSERT(saved.find("\"clientKeyPair\": \"test-client-key\"") != std::string::npos);

    // Non-identity code comments survive.
    CPPUNIT_ASSERT(saved.find("//") != std::string::npos);
}

void
ConfigSuite::testNodeMaxClockSkew()
{
    // The default value from config-default.jsonc must be present.
    dqvn::config::Config cfg(scratch_dir() / "config.jsonc");
    CPPUNIT_ASSERT_EQUAL(60, cfg.node_max_clock_skew());

    // Setter and round-trip.
    cfg.set_node_max_clock_skew(120);
    CPPUNIT_ASSERT_EQUAL(120, cfg.node_max_clock_skew());

    cfg.save(scratch_dir() / "config.jsonc");
    dqvn::config::Config loaded(scratch_dir() / "config.jsonc");
    CPPUNIT_ASSERT_EQUAL(120, loaded.node_max_clock_skew());
}

void
ConfigSuite::testClientMaxClockSkew()
{
    // The default value from config-default.jsonc must be present.
    dqvn::config::Config cfg(scratch_dir() / "config.jsonc");
    CPPUNIT_ASSERT_EQUAL(60, cfg.client_max_clock_skew());

    // Setter and round-trip.
    cfg.set_client_max_clock_skew(90);
    CPPUNIT_ASSERT_EQUAL(90, cfg.client_max_clock_skew());

    cfg.save(scratch_dir() / "config.jsonc");
    dqvn::config::Config loaded(scratch_dir() / "config.jsonc");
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
    dqvn::config::Config cfg(scratch_dir() / "config.jsonc");
    CPPUNIT_ASSERT_EQUAL(300, cfg.node_peer_discovery_interval());

    // Setter and round-trip.
    cfg.set_node_peer_discovery_interval(600);
    CPPUNIT_ASSERT_EQUAL(600, cfg.node_peer_discovery_interval());

    cfg.save(scratch_dir() / "config.jsonc");
    dqvn::config::Config loaded(scratch_dir() / "config.jsonc");
    CPPUNIT_ASSERT_EQUAL(600, loaded.node_peer_discovery_interval());
}

void
ConfigSuite::testClientPeerDiscoveryInterval()
{
    // The default value from config-default.jsonc must be present.
    dqvn::config::Config cfg(scratch_dir() / "config.jsonc");
    CPPUNIT_ASSERT_EQUAL(300, cfg.client_peer_discovery_interval());

    // Setter and round-trip.
    cfg.set_client_peer_discovery_interval(450);
    CPPUNIT_ASSERT_EQUAL(450, cfg.client_peer_discovery_interval());

    cfg.save(scratch_dir() / "config.jsonc");
    dqvn::config::Config loaded(scratch_dir() / "config.jsonc");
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
    dqvn::config::Config cfg(scratch_dir() / "config.jsonc");
    CPPUNIT_ASSERT_EQUAL(262144, cfg.node_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(512, cfg.node_write_queue_max_frames());

    cfg.set_node_write_queue_max_bytes(131072);
    cfg.set_node_write_queue_max_frames(64);
    CPPUNIT_ASSERT_EQUAL(131072, cfg.node_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(64, cfg.node_write_queue_max_frames());

    cfg.save(scratch_dir() / "config.jsonc");
    dqvn::config::Config loaded(scratch_dir() / "config.jsonc");
    CPPUNIT_ASSERT_EQUAL(131072, loaded.node_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(64, loaded.node_write_queue_max_frames());
}

void
ConfigSuite::testClientWriteQueueLimits()
{
    dqvn::config::Config cfg(scratch_dir() / "config.jsonc");
    CPPUNIT_ASSERT_EQUAL(262144, cfg.client_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(512, cfg.client_write_queue_max_frames());

    cfg.set_client_write_queue_max_bytes(8192);
    cfg.set_client_write_queue_max_frames(16);
    CPPUNIT_ASSERT_EQUAL(8192, cfg.client_write_queue_max_bytes());
    CPPUNIT_ASSERT_EQUAL(16, cfg.client_write_queue_max_frames());

    cfg.save(scratch_dir() / "config.jsonc");
    dqvn::config::Config loaded(scratch_dir() / "config.jsonc");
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

// The configuration file carries the node's and client's Ed25519 private keys,
// so it must be owner-only (0600).  That has to hold both for the default file
// written on first run and after save_identity() writes the generated keys,
// and it must also tighten a file that was created world-readable before.
void
ConfigSuite::testConfigFileIsOwnerOnly()
{
#ifndef _WIN32
    dqvn_test::TempDir scratch("dqvn-config-perm-");
    const fs::path path = scratch.path() / "config.jsonc";

    // First run: the default configuration is written 0600.
    dqvn::config::Config cfg(path.string());
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));

    // Identity generation writes the private key through save_identity(); the
    // file stays 0600.
    cfg.generate_node_identity(path.string());
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));

    // Loading a file that already holds a private key tightens it even when
    // nothing writes again: a node with an existing identity never rewrites
    // the configuration, so the load path is the only place a legacy 0644
    // file can be fixed.
    CPPUNIT_ASSERT_EQUAL(0, ::chmod(path.c_str(), 0644));
    CPPUNIT_ASSERT_EQUAL(0644u, permission_bits(path));
    dqvn::config::Config loaded(path.string());
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));
    (void)loaded;

    // A file left world-readable (as earlier releases created it) is tightened
    // by the next write rather than kept at 0644.
    CPPUNIT_ASSERT_EQUAL(0, ::chmod(path.c_str(), 0644));
    CPPUNIT_ASSERT_EQUAL(0644u, permission_bits(path));
    cfg.save(path.string());
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));

    // save_subscribe() writes through the same helper and is equally tight.
    CPPUNIT_ASSERT_EQUAL(0, ::chmod(path.c_str(), 0644));
    cfg.set_client_subscribe({"W1AW"});
    cfg.save_subscribe(path.string());
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));
#else
# error "This test needs to be ported to this platform."
#endif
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
