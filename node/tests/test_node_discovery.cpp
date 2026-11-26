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
// starts one IRC client per advertised address; --no-discovery suppresses all
// of it.  The IRC path runs against a stub server on loopback (IrcStubServer),
// so testDiscoveryAttemptsPeers does not depend on the host's public addresses
// or on the network.  Either way the node keeps running its TCP listener.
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
    CPPUNIT_TEST(testHalfIdentityNotAdvertised);
    CPPUNIT_TEST(testEmptyCacheAnswersEmptyDiscoveryResp);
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
    void testHalfIdentityNotAdvertised();
    void testEmptyCacheAnswersEmptyDiscoveryResp();

private:
    // Connect to the node under test, complete the client handshake, send one
    // nodeDiscoveryReq_v1 for `req_count` peers, and return the decoded nodes
    // array of the nodeDiscoveryResp_v1 it answers with.  `proc` is the live
    // node spawned by the caller.
    static nlohmann::json request_discovery(NodeProcess& proc,
                                            int req_count = 32);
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
    CPPUNIT_ASSERT(proc.wait_for_output(listener_line(kTestPort), 3000));
    // The IRC peer clients are started after the listener, so wait for a line
    // the node logs after them -- the outbound manager's startup line, which
    // follows the whole discovery setup -- and require the forbidden line to
    // be absent from everything written by then.  A bare wait for it not to
    // appear would also pass on a host where the node had not got that far.
    CPPUNIT_ASSERT(proc.wait_for_output("node-to-node connection manager: starting",
                                        3000));
    CPPUNIT_ASSERT(!proc.output_contains("irc peer client"));
    CPPUNIT_ASSERT(proc.running());
    proc.stop(2000);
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

    proc.stop(2000);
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
    CPPUNIT_ASSERT_MESSAGE(
        peer_cache_report(home.path(), proc),
        wait_for_file_contains(home.path() + "/dqvn/peer-cache.json",
                               "198.51.100.1", 3000));
    proc.stop(2000);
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
    proc.stop(2000);
    CPPUNIT_ASSERT_MESSAGE(
        peer_cache_report(home.path(), proc),
        wait_for_file_contains(home.path() + "/dqvn/peer-cache.json",
                               "203.0.113.9", 3000));
    CPPUNIT_ASSERT_MESSAGE(
        peer_cache_report(home.path(), proc),
        wait_for_file_contains(home.path() + "/dqvn/peer-cache.json",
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
    proc.stop(2000);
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
    CPPUNIT_ASSERT(proc.wait_for_output(listener_line(kTestPort), 3000));
    // The seeding runs before the listener starts, so the listener line is
    // logged after any seed would have been discovered; require the seeded
    // line to be absent from everything written by then, and the node to still
    // be running.
    CPPUNIT_ASSERT(!proc.output_contains("peer discovered"));
    CPPUNIT_ASSERT(proc.running());
    // No seeding ran, so no peer-cache file was written.
    CPPUNIT_ASSERT(!std::filesystem::exists(home.path() + "/dqvn/peer-cache.json"));
    proc.stop(2000);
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
    proc.stop(2000);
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
    proc.stop(2000);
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

nlohmann::json
DiscoverySuite::request_discovery(NodeProcess& proc, int req_count)
{
    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

    // Drain the node's greeting hello_v1: its src is the id a one-hop message
    // must name, though a discovery request may also be broadcast.
    const std::string hello = client.recv_line();
    CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
    const std::string node_id =
        nlohmann::json::parse(hello).at("src").get<std::string>();

    // Complete the handshake, then send one signed discovery request.
    client.send_line(make_hello_frame("clientHello_v1"));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

    dqvn::ComponentState state(kTestClientId);
    state.set_keypair(test_keypair());
    auto req = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
    req->reqCount = req_count;
    dqvn::Message msg(std::move(req), state, node_id);
    client.send_all(msg.serialize());

    // The node answers with nodeDiscoveryResp_v1.  Read frames until it
    // arrives so an unrelated keepalive cannot be mistaken for the answer.
    for (int i = 0; i < 10; ++i) {
        const std::string line = client.recv_line();
        const nlohmann::json hdr = nlohmann::json::parse(line);
        if (hdr.at("msgType").get<std::string>() != "nodeDiscoveryResp_v1")
            continue;
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(payload.contains("nodes"));
        CPPUNIT_ASSERT(payload.at("nodes").is_array());
        return payload.at("nodes");
    }
    CPPUNIT_FAIL("node did not answer the discovery request");
    return nlohmann::json();
}

// A cached peer can carry an id without a key: the node knows which node lives
// at that address but has not handshaken with it.  Advertising that half
// identity would produce a response its own validator rejects ("node has id
// but no publicKey"), so the response must downgrade the entry to address
// information only -- listeningOn kept, id and descriptive fields dropped.
void
DiscoverySuite::testHalfIdentityNotAdvertised()
{
    // 203.0.113.0/24 is TEST-NET-3 (RFC 5737), so the node's outbound dial to
    // the cached peer cannot reach anything local.
    const std::string half_addr = "203.0.113.9";
    const std::string half_port = "16231";

    TempConfigHome home;
    std::filesystem::create_directories(home.path() + "/dqvn");
    write_file(home.path() + "/dqvn/peer-cache.json",
               "{ \"test\": [\n"
               "  { \"address\": \"" + half_addr + "\", \"port\": " + half_port + ",\n"
               "    \"id\": \"N_halfidentity1\",\n"
               "    \"comment\": \"known by id only\" }\n"
               "] }\n");

    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    const nlohmann::json nodes = request_discovery(proc);

    // The seeded entry must be present, so the test cannot pass on an empty
    // response, and must carry the address without the identity.
    bool found = false;
    for (const nlohmann::json& node : nodes) {
        const std::string where = half_addr + ":" + half_port;
        bool advertises_where = false;
        for (const nlohmann::json& listen : node.at("listeningOn"))
            if (listen.get<std::string>() == where)
                advertises_where = true;
        if (!advertises_where)
            continue;
        found = true;
        CPPUNIT_ASSERT_MESSAGE("a half identity must not be advertised",
                               !node.contains("id"));
        CPPUNIT_ASSERT(!node.contains("publicKey"));
        CPPUNIT_ASSERT(!node.contains("userAgent"));
        CPPUNIT_ASSERT(!node.contains("comment"));
    }
    CPPUNIT_ASSERT_MESSAGE("the cached peer was not advertised at all", found);

    // Every entry in the response is still a valid NodeInfo: no id without a
    // key and no key without an id.
    for (const nlohmann::json& node : nodes) {
        const std::string id = node.value("id", std::string());
        const std::string key = node.value("publicKey", std::string());
        CPPUNIT_ASSERT_EQUAL(id.empty(), key.empty());
    }
    CPPUNIT_ASSERT(proc.running());
    proc.stop(2000);
}

// A node with no peers still answers a discovery request: an empty nodes array
// is the valid answer, and the requester is not left waiting for a reply it
// was promised.  The node stays up afterwards.
void
DiscoverySuite::testEmptyCacheAnswersEmptyDiscoveryResp()
{
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    const nlohmann::json nodes = request_discovery(proc);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), nodes.size());
    CPPUNIT_ASSERT(proc.wait_for_output(
        "no peers to return in nodeDiscoveryResp", 2000));
    CPPUNIT_ASSERT(proc.running());
    proc.stop(2000);
}
