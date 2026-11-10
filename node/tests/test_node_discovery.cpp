// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Peer discovery: how the node seeds its peer cache (DNS seeds,
// fallback seeds, the IRC clients) and how --no-discovery and the
// configured advertiseAddr entries shape it.

#include "test_node_common.h"

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

// Suite for peer discovery: by default the node seeds its peer cache from the
// configured network's peerDiscoveryDNS name and fallbackSeeds entries and
// starts one IRC client per public address; --no-discovery suppresses all of
// it.  The IRC positive path depends on the host's public addresses (and, on
// an interfaceless host, the ipify lookup), so that test accepts either
// outcome: peer clients spawned, or a logged warning that discovery was
// skipped.  Either way the node keeps running its TCP listener.
class DiscoverySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DiscoverySuite);
    CPPUNIT_TEST(testNoDiscoverySuppressesPeers);
    CPPUNIT_TEST(testDiscoveryAttemptsPeers);
    CPPUNIT_TEST(testStartupDnsSeedsPeerCache);
    CPPUNIT_TEST(testFallbackSeedsSeedPeerCache);
    CPPUNIT_TEST(testFallbackSeedMalformedSkipped);
    CPPUNIT_TEST(testNoDiscoverySuppressesFallbackSeeds);
    CPPUNIT_TEST(testAdvertiseAddrOverridesPublicIps);
    CPPUNIT_TEST(testAdvertiseAddrV6WithOwnPort);
    CPPUNIT_TEST(testAdvertiseAddrInvalidFatal);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNoDiscoverySuppressesPeers();
    void testDiscoveryAttemptsPeers();
    void testStartupDnsSeedsPeerCache();
    void testFallbackSeedsSeedPeerCache();
    void testFallbackSeedMalformedSkipped();
    void testNoDiscoverySuppressesFallbackSeeds();
    void testAdvertiseAddrOverridesPublicIps();
    void testAdvertiseAddrV6WithOwnPort();
    void testAdvertiseAddrInvalidFatal();
};

CPPUNIT_TEST_SUITE_REGISTRATION(DiscoverySuite);

void
DiscoverySuite::testNoDiscoverySuppressesPeers()
{
    // With --no-discovery the node starts its TCP listener but no IRC peer
    // clients: no "irc peer client" line ever appears.  The node runs against
    // a private config home, so the default configuration it writes there (and
    // the public addresses it would otherwise advertise) never reach the
    // operator's real config directory.
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                        3000));
    CPPUNIT_ASSERT(!proc.wait_for_output("irc peer client", 500));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
DiscoverySuite::testDiscoveryAttemptsPeers()
{
    // The node's IRC peer discovery, exercised against an IRC server on
    // loopback instead of the network's real one.  The node was pointed at a
    // public server before, which made this test depend on the runner's
    // network: the public-address lookup behind it (api.ipify.org) is rate
    // limited, so the node could take up to its ten-second timeout to fall
    // back to "no advertised identity" -- past this test's wait -- and every
    // run joined a real channel with a test node's nick.  A local stub keeps
    // the whole path deterministic and offline.
    //
    // advertiseAddr stands in for the detected public address (and keeps the
    // lookup out of the test), and the network profile has neither
    // peerDiscoveryDNS nor fallbackSeeds, so the only thing the node talks to
    // is the stub.
    IrcStubServer irc;

    TempConfigHome home;
    const std::string config_path = home.path() + "/discovery-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\",\n"
               "  \"node\": { \"advertiseAddr\": [ \"203.0.113.9:16230\" ] },\n"
               "  \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"irc\": { \"server\": \"127.0.0.1\", \"serverPort\": "
                   + std::to_string(irc.port()) + ",\n"
               "                \"channel\": \"#dqvn-peers-test\" } }\n"
               "  ]\n"
               "}\n");

    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    // The node starts one IRC client per advertised address, registered under
    // the nick that encodes that address and port.
    const std::string nick = discovery_nick("203.0.113.9", 16230);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "irc peer client for 203.0.113.9:16230 as nick " + nick
            + " joining #dqvn-peers-test",
        3000));

    // And the client completes the registration against the server: NICK and
    // USER, then the JOIN its welcome releases.
    CPPUNIT_ASSERT(irc.accept_one(5000));
    CPPUNIT_ASSERT(irc.wait_for_line("NICK " + nick, 5000));
    CPPUNIT_ASSERT(irc.wait_for_line("USER ", 5000));
    irc.welcome(nick);
    CPPUNIT_ASSERT(irc.wait_for_line("JOIN #dqvn-peers-test", 5000));

    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
DiscoverySuite::testStartupDnsSeedsPeerCache()
{
    // A network whose peerDiscoveryDNS is a numeric literal resolves with no
    // network round trip, so this deterministically exercises the startup DNS
    // seeding offline: the node seeds its peer cache from the configured seed
    // name, writing the peer (on the network's default node port) to the
    // config-home peer-cache file, and keeps serving TCP.  The config's test
    // network has no IRC block, so only the DNS seeding runs.  The seed
    // address (198.51.100.1) is from TEST-NET-2 (RFC 5737), reserved for
    // documentation and unreachable, so no local process can interfere.
    TempConfigHome home;
    const std::string config_path = home.path() + "/dns-seed-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"peerDiscoveryDNS\": \"198.51.100.1\" }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovered: 198.51.100.1:16230 (dns 198.51.100.1)", 3000));
    CPPUNIT_ASSERT(wait_for_file_contains(home.path() + "/dqvn/peer-cache.json",
                                          "198.51.100.1", 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// A network whose fallbackSeeds entries are static "address:port" pairs seeds
// the peer cache directly (no DNS, no IRC): each entry keeps its own port, the
// peers are written to the config-home peer-cache file, and the node keeps
// serving TCP.  The config's test network has no peerDiscoveryDNS and no IRC
// block, so only the fallback seeding runs.
void
DiscoverySuite::testFallbackSeedsSeedPeerCache()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/fallback-seed-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"fallbackSeeds\": [ \"203.0.113.9:16231\",\n"
               "                          \"[2001:db8::1]:16241\" ] }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovered: 203.0.113.9:16231 (fallback seed)", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovered: [2001:db8::1]:16241 (fallback seed)", 3000));
    // The node coalesces cache writes on its save interval, so the seeds are
    // flushed to disk when it shuts down rather than the moment they are
    // discovered.  Terminate first, then check the file the shutdown wrote.
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    CPPUNIT_ASSERT(wait_for_file_contains(home.path() + "/dqvn/peer-cache.json",
                                          "203.0.113.9", 3000));
    CPPUNIT_ASSERT(wait_for_file_contains(home.path() + "/dqvn/peer-cache.json",
                                          "2001:db8::1", 3000));
}

// A malformed fallbackSeeds entry (no port, or an unbracketed IPv6 literal) is
// skipped with a warning, the well-formed entries still seed the cache, and
// the node keeps running: a bad seed cannot stop startup.
void
DiscoverySuite::testFallbackSeedMalformedSkipped()
{
    TempConfigHome home;
    const std::string config_path =
        home.path() + "/fallback-seed-bad-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"fallbackSeeds\": [ \"203.0.113.9:16231\",\n"
               "                          \"203.0.113.10\",\n"
               "                          \"2001:db8::1:16241\" ] }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovery fallback: skipping malformed seed \"203.0.113.10\"",
        3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovery fallback: skipping malformed seed \"2001:db8::1:16241\"",
        3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovered: 203.0.113.9:16231 (fallback seed)", 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// --no-discovery suppresses the fallbackSeeds seeding along with the DNS and
// IRC discovery: no seed is written to the peer cache, so the config-home
// peer-cache file is never created.
void
DiscoverySuite::testNoDiscoverySuppressesFallbackSeeds()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/fallback-seed-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"fallbackSeeds\": [ \"203.0.113.9:16231\" ] }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT(!proc.wait_for_output("peer discovered", 500));
    // No seeding ran, so no peer-cache file was written.
    CPPUNIT_ASSERT(!std::filesystem::exists(home.path() + "/dqvn/peer-cache.json"));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// A configured advertiseAddr list overrides the automatically detected public
// addresses: the node starts one IRC client per advertised pair (with the nick
// that encodes that address and port), never touching the public-IP path.  The
// network profile carries a numeric peerDiscoveryDNS (no DNS round trip) and a
// usable IRC block; the IRC server itself is a reserved address no service
// listens on, so the connection fails harmlessly and asynchronously while the
// "irc peer client" line is already on the pipe.
void
DiscoverySuite::testAdvertiseAddrOverridesPublicIps()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/advertise-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\",\n"
               "  \"node\": { \"advertiseAddr\": [ \"203.0.113.9:16230\" ] },\n"
               "  \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"peerDiscoveryDNS\": \"127.0.0.1\",\n"
               "      \"irc\": { \"server\": \"198.51.100.1\", \"serverPort\": 6667,\n"
               "                \"channel\": \"#dqvn-peers-test\" } }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    const std::string expected =
        "irc peer client for 203.0.113.9:16230 as nick " +
        discovery_nick("203.0.113.9", 16230) + " joining #dqvn-peers-test";
    CPPUNIT_ASSERT(proc.wait_for_output(expected, 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// Each advertiseAddr entry carries its own port: the node starts one IRC client
// per pair, IPv4 and IPv6 alike, and each nick encodes its own address and
// port.
void
DiscoverySuite::testAdvertiseAddrV6WithOwnPort()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/advertise-v6-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\",\n"
               "  \"node\": { \"advertiseAddr\": [ \"203.0.113.9:16230\",\n"
               "                                   \"[2001:db8::1]:16240\" ] },\n"
               "  \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"peerDiscoveryDNS\": \"127.0.0.1\",\n"
               "      \"irc\": { \"server\": \"198.51.100.1\", \"serverPort\": 6667,\n"
               "                \"channel\": \"#dqvn-peers-test\" } }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    const std::string expected_v4 =
        "irc peer client for 203.0.113.9:16230 as nick " +
        discovery_nick("203.0.113.9", 16230) + " joining #dqvn-peers-test";
    const std::string expected_v6 =
        "irc peer client for [2001:db8::1]:16240 as nick " +
        discovery_nick("2001:db8::1", 16240) + " joining #dqvn-peers-test";
    CPPUNIT_ASSERT(proc.wait_for_output(expected_v4, 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(expected_v6, 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// A configured advertiseAddr that is malformed (an entry with no port) or empty
// is a misconfiguration: the node fails on the terminal before daemonization
// with a nonzero exit and an error naming the setting.
void
DiscoverySuite::testAdvertiseAddrInvalidFatal()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/advertise-invalid-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"advertiseAddr\": "
               "[\"1.2.3.4\"] } }\n");
    const CommandResult r = run_node_with_config_home({"--config", config_path}, home.path());
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "advertiseAddr"));
    CPPUNIT_ASSERT(r.out.empty());

    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"advertiseAddr\": [] } }\n");
    const CommandResult r2 = run_node_with_config_home({"--config", config_path}, home.path());
    CPPUNIT_ASSERT_EQUAL(1, r2.exit_code);
    CPPUNIT_ASSERT(contains(r2.err, "advertiseAddr"));
    CPPUNIT_ASSERT(r2.out.empty());
}
