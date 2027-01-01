// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Configuration loading, the --listenAddr/--listenPort overrides, and the
// node identity generated on first startup.

#include "test_node_common.h"

#include <Identity.h>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    // The port the node binds when a test does not pass --listenPort: the
    // built-in "test" network's defaultNodePort.  Bind tests that assert a port
    // was NOT used compare against this value.
    constexpr uint16_t kDefaultNodePort = 16230;

    // A port the kernel assigned and nothing held at this moment, so a second
    // test process or a running node cannot be sitting on it.  `excluded` is a
    // value the calling test compares against (the default port, or the port a
    // config file names), and the two must differ for those comparisons to
    // mean anything.
    uint16_t
    pick_port_excluding(uint16_t excluded)
    {
        for (int attempt = 0; attempt < 64; ++attempt) {
            const uint16_t port = pick_free_port();
            if (port != excluded)
                return port;
        }
        // The kernel kept handing back the excluded value: let the caller fail
        // on the assertion rather than spin here forever.
        return pick_free_port();
    }
}

// Suite for the node's configuration loading: on first run the node writes the
// built-in default to the platform config directory, a --config option selects
// an alternate file whose settings the node uses (the listen port here), and a
// bad configuration is rejected on stderr before the node starts.
//
// Every test here runs the node against a private config directory
// (TempConfigHome), so the default file it writes, the node identity it
// generates into that file, and any cache it fills land in the scratch
// directory instead of the operator's real ~/.config/dqvn.
class ConfigSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConfigSuite);
    CPPUNIT_TEST(testDefaultConfigCreated);
    CPPUNIT_TEST(testCustomConfigListenPort);
    CPPUNIT_TEST(testCustomConfigListenAddr);
    CPPUNIT_TEST(testBindAddressNotLocal);
    CPPUNIT_TEST(testMissingNetworkProfileFatal);
    CPPUNIT_TEST(testMissingNodeKeypairFatal);
    CPPUNIT_TEST(testBadConfigRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultConfigCreated();
    void testCustomConfigListenPort();
    void testCustomConfigListenAddr();
    void testBindAddressNotLocal();
    void testMissingNetworkProfileFatal();
    void testMissingNodeKeypairFatal();
    void testBadConfigRejected();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ConfigSuite);

void
ConfigSuite::testDefaultConfigCreated()
{
    // With no configuration file present, the node writes the built-in default
    // (config-default.jsonc) to the platform config directory on first run,
    // before it starts logging.
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output("dqvn-node starting", 3000));
    const std::string config_path = home.path() + "/config.jsonc";
    CPPUNIT_ASSERT_MESSAGE("node did not create its default configuration file",
                           wait_for_file_contains(config_path, "\"network\"", 2000));
    proc.stop(2000);
}

void
ConfigSuite::testCustomConfigListenPort()
{
    // A --config file overrides the node's settings: the node binds the
    // file's node.listenPort instead of the network profile's default.  The
    // port is taken from the kernel per test, so a concurrent test process or
    // a running node cannot be holding it.
    const uint16_t port = pick_port_excluding(kDefaultNodePort);
    TempConfigHome home;
    const std::string config_path = home.path() + "/custom-config.jsonc";
    write_file(config_path,
               "{ \"node\": { \"listenPort\": " + std::to_string(port) + " } }\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--no-discovery"},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(listener_line(port), 3000));
    proc.stop(2000);
}

void
ConfigSuite::testCustomConfigListenAddr()
{
    // A node.listenAddr of "127.0.0.1" binds only loopback: the listener log
    // reports the specific address (not the wildcard), and a loopback
    // connection is accepted.
    TempConfigHome home;
    const std::string config_path = home.path() + "/listen-addr-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"listenAddr\": \"127.0.0.1\" } }\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground",
         "--logstderr", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output("127.0.0.1 port " + std::to_string(kTestPort), 3000));
    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                        3000));
    client.close();
    CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
    proc.stop(2000);
}

void
ConfigSuite::testBindAddressNotLocal()
{
    // A bind address that no local interface owns (8.8.8.8, a well-known
    // public resolver) fails the bind with EADDRNOTAVAIL on every host, so
    // the node exits nonzero and the error names the address: a bind failure
    // is fatal, not a fallback to the wildcard.
    TempConfigHome home;
    const std::string config_path = home.path() + "/bind-fail-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"listenAddr\": \"8.8.8.8\" } }\n");
    const CommandResult r = run_node_with_config_home(
        {"--config", config_path, "--foreground",
         "--logstderr", "--no-discovery"},
        home.path());
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "8.8.8.8"));
}

void
ConfigSuite::testMissingNetworkProfileFatal()
{
    // A configured network name that matches no "networks" entry is a
    // configuration error: the node fails before starting (and before
    // daemonization, so the error reaches the terminal) instead of falling
    // back to the default port.
    TempConfigHome home;
    const std::string config_path = home.path() + "/missing-network-config.jsonc";
    write_file(config_path, "{ \"network\": \"nosuch\" }\n");
    const CommandResult r = run_node_with_config_home({"--config", config_path}, home.path());
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "network profile"));
    CPPUNIT_ASSERT(r.out.empty());
}

void
ConfigSuite::testMissingNodeKeypairFatal()
{
    // nodeHello_v1 requires a signing keypair and at least one advertised
    // listening address, and every node message is signed.  A configuration
    // that names a node id but carries no nodeKeyPair leaves the node with no
    // keypair for its hello, so startup must fail with a fatal log instead of
    // serving.  (The keypair load itself raises the error before the
    // listeningOn check that follows it; both are part of the same
    // hello-readiness requirement.)
    //
    // The listeningOn-empty half of that check cannot be forced
    // deterministically offline: listeningOn comes from node.advertiseAddr
    // (an empty list is already rejected while the configuration loads, so it
    // is never empty) or from the host's detected public addresses, which
    // depend on the machine's interfaces and the network-dependent ipify
    // fallback.  This test therefore covers the keypair-absent path.
    TempConfigHome home;
    const std::string config_path = home.path() + "/missing-keypair-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"nodeId\": \"N_testnode1\" } }\n");
    const CommandResult r = run_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--no-discovery"},
        home.path());
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "node failed to start"));
    CPPUNIT_ASSERT(contains(r.err, "PEM_read_bio_PrivateKey"));
    // The node never got as far as serving: no listener came up.
    CPPUNIT_ASSERT(!contains(r.err, "tcp listener listening on"));
}

void
ConfigSuite::testBadConfigRejected()
{
    // A malformed --config file is reported on stderr and the node exits
    // nonzero before starting.  The failure happens before daemonization, so
    // the invoking process carries the error out.
    TempConfigHome home;
    const std::string config_path = home.path() + "/bad-config.jsonc";
    write_file(config_path, "{ \"network\": ");
    const CommandResult r = run_node_with_config_home({"--config", config_path}, home.path());
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "Config"));
    CPPUNIT_ASSERT(contains(r.err, "cannot parse"));
    CPPUNIT_ASSERT(r.out.empty());
}

// Suite for the --listenAddr/--listenPort command-line overrides: each overrides
// the configuration file's node.listenAddr / node.listenPort, and the two
// compose.  The values are validated on the terminal before daemonization, so
// a malformed value exits nonzero on stderr instead of surfacing only in the
// daemon's log.
//
// The tests that reach configuration loading run the node against a private
// config home; those that reject a malformed value fail while parsing the
// command line, before configuration loading, and so need none.
class BindSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(BindSuite);
    CPPUNIT_TEST(testBindPortOverridesDefault);
    CPPUNIT_TEST(testBindPortOverridesConfig);
    CPPUNIT_TEST(testBindAddrOverridesConfig);
    CPPUNIT_TEST(testBindAddrAndPortTogether);
    CPPUNIT_TEST(testBindPortZeroRejected);
    CPPUNIT_TEST(testBindPortNonNumericRejected);
    CPPUNIT_TEST(testBindPortOutOfRangeRejected);
    CPPUNIT_TEST(testBindAddrInvalidRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testBindPortOverridesDefault();
    void testBindPortOverridesConfig();
    void testBindAddrOverridesConfig();
    void testBindAddrAndPortTogether();
    void testBindPortZeroRejected();
    void testBindPortNonNumericRejected();
    void testBindPortOutOfRangeRejected();
    void testBindAddrInvalidRejected();
};

CPPUNIT_TEST_SUITE_REGISTRATION(BindSuite);

void
BindSuite::testBindPortOverridesDefault()
{
    // --listenPort overrides the network profile's default node port (16230 for
    // the built-in "test" network): the listener log reports the overridden
    // port, and never the default.  The override is a port the kernel assigned
    // for this test, so another test process or a running node cannot be
    // holding it.
    const uint16_t port = pick_port_excluding(kDefaultNodePort);
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--no-discovery",
         "--listenPort", std::to_string(port)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(listener_line(port), 3000));
    // The listener line for this port is what the node logs once its
    // configuration took effect, so requiring the default port's line to be
    // absent from everything written by then is a fact about a point the node
    // has passed; a bare wait for it not to appear would also pass on a host
    // where the node had not started listening yet.  The node must still be
    // running: a node that failed to bind exits instead.
    CPPUNIT_ASSERT(!proc.output_contains(listener_line(kDefaultNodePort)));
    CPPUNIT_ASSERT(proc.running());
    proc.stop(2000);
}

void
BindSuite::testBindPortOverridesConfig()
{
    // A config file's node.listenPort is itself overridden by --listenPort.
    // Both are ports the kernel assigned for this test, so neither can be
    // held by another process; they differ so the absence check below is
    // meaningful.
    const uint16_t config_port = pick_free_port();
    const uint16_t cli_port = pick_port_excluding(config_port);
    TempConfigHome home;
    const std::string config_path = home.path() + "/bind-port-config.jsonc";
    write_file(config_path,
               "{ \"node\": { \"listenPort\": " + std::to_string(config_port) + " } }\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground",
         "--logstderr", "--no-discovery",
         "--listenPort", std::to_string(cli_port)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(listener_line(cli_port), 3000));
    // As in testBindPortOverridesDefault: the CLI port's listener line is
    // logged after the configuration was applied, so the configured port was
    // either bound and logged by now or never will be.
    CPPUNIT_ASSERT(!proc.output_contains(listener_line(config_port)));
    CPPUNIT_ASSERT(proc.running());
    proc.stop(2000);
}

void
BindSuite::testBindAddrOverridesConfig()
{
    // A config file's node.listenAddr is overridden by --listenAddr.  The
    // configured address (8.8.8.8, owned by no local interface) would fail
    // the bind; the CLI value wins and the node comes up on loopback.
    TempConfigHome home;
    const std::string config_path = home.path() + "/bind-addr-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"listenAddr\": \"8.8.8.8\" } }\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground",
         "--logstderr", "--no-discovery",
         "--listenAddr", "127.0.0.1",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output("127.0.0.1 port " + std::to_string(kTestPort), 3000));
    proc.stop(2000);
}

void
BindSuite::testBindAddrAndPortTogether()
{
    // The two options compose: the listener binds the given address and port.
    // The port is kernel-assigned for this test so no other process can hold
    // it.
    const uint16_t port = pick_free_port();
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--no-discovery",
         "--listenAddr", "127.0.0.1",
         "--listenPort", std::to_string(port)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(listener_line_on("127.0.0.1", port), 3000));
    proc.stop(2000);
}

void
BindSuite::testBindPortZeroRejected()
{
    // Port 0 is a valid uint16_t, so program_options accepts it; the node
    // rejects it explicitly, matching the configuration's 1-65535 rule (an
    // advertised port of 0 would make the node unreachable on IRC).
    const CommandResult r = run_node({"--listenPort", "0"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "listenPort"));
    CPPUNIT_ASSERT(contains(r.err, "1 to 65535"));
    CPPUNIT_ASSERT(r.out.empty());
}

void
BindSuite::testBindPortNonNumericRejected()
{
    // Program_options rejects a non-numeric port at parse time.
    const CommandResult r = run_node({"--listenPort", "abc"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "listenPort"));
    CPPUNIT_ASSERT(r.out.empty());
}

void
BindSuite::testBindPortOutOfRangeRejected()
{
    // A port above 65535 overflows uint16_t; program_options rejects it at
    // parse time rather than silently wrapping.
    const CommandResult r = run_node({"--listenPort", "70000"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "listenPort"));
    CPPUNIT_ASSERT(r.out.empty());
}

void
BindSuite::testBindAddrInvalidRejected()
{
    // An unparseable --listenAddr is rejected on the terminal before
    // daemonization, like a bad --config path.
    const CommandResult r = run_node({"--listenAddr", "not-an-ip"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "listenAddr"));
    CPPUNIT_ASSERT(contains(r.err, "not-an-ip"));
    CPPUNIT_ASSERT(r.out.empty());
}

// Suite for the node's automatic identity generation on first startup.
class IdentitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(IdentitySuite);
    CPPUNIT_TEST(testNodeIdentityAutoGenerated);
    CPPUNIT_TEST(testNodeIdentityPersistsAcrossRestarts);
    CPPUNIT_TEST(testNodeIdentityPrefix);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeIdentityAutoGenerated();
    void testNodeIdentityPersistsAcrossRestarts();
    void testNodeIdentityPrefix();
};

CPPUNIT_TEST_SUITE_REGISTRATION(IdentitySuite);

void
IdentitySuite::testNodeIdentityAutoGenerated()
{
    // On first run with a fresh config home, the node must generate a nodeId
    // and a P-384 keypair (nodeKeyPair) and persist them to the config file
    // via save_identity().
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output("generated new node identity", 3000));
    // The identity is generated before the node installs its shutdown trigger;
    // wait for the first line logged after that install so stop() below
    // requests a clean shutdown instead of racing it.
    CPPUNIT_ASSERT(proc.wait_for_output("dqvn-node starting (pid ", 3000));
    const std::string config_path = home.path() + "/config.jsonc";
    CPPUNIT_ASSERT(wait_for_file_contains(config_path, "\"nodeId\": \"", 2000));
    const std::string raw = read_file(config_path);
    const nlohmann::json cfg = nlohmann::json::parse(raw, nullptr, true, true);
    CPPUNIT_ASSERT(cfg.contains("node"));
    const nlohmann::json& node = cfg["node"];
    CPPUNIT_ASSERT(node.contains("nodeId"));
    CPPUNIT_ASSERT(!node["nodeId"].is_null());
    CPPUNIT_ASSERT(!node["nodeId"].get<std::string>().empty());
    CPPUNIT_ASSERT(node.contains("nodeKeyPair"));
    CPPUNIT_ASSERT(!node["nodeKeyPair"].is_null());
    CPPUNIT_ASSERT(contains(node["nodeKeyPair"].get<std::string>(),
                            "-----BEGIN PRIVATE KEY-----"));
    // The generated key is a P-384 identity key (the only identity algorithm).
    const dqvn::crypto::P384KeyPair generated =
        dqvn::crypto::P384KeyPair::load_private_key_pem(
            node["nodeKeyPair"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("p384"), generated.algorithm());
    CPPUNIT_ASSERT_EQUAL(384u, generated.bits());
    CPPUNIT_ASSERT(generated.has_private());
    proc.stop(2000);
}

void
IdentitySuite::testNodeIdentityPersistsAcrossRestarts()
{
    // After the first run generates and persists the identity, a second node
    // process started with the same config home must reuse it (no new identity
    // generated).
    TempConfigHome home;
    // First run: generates identity
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output("generated new node identity", 3000));
        // See testNodeIdentityAutoGenerated: the signal handler is installed
        // after identity generation, so wait for the startup line before
        // asking for a clean shutdown.
        CPPUNIT_ASSERT(proc.wait_for_output("dqvn-node starting (pid ", 3000));
        const std::string config_path = home.path() + "/config.jsonc";
        CPPUNIT_ASSERT(wait_for_file_contains(config_path, "\"nodeId\": \"", 2000));
        proc.stop(6000);
    }
    // Second run: identity already exists, no generation expected
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(listener_line(kTestPort), 3000));
        // With an existing identity the node must NOT regenerate one.  The
        // identity is generated before the listener starts, so the line is
        // either in the output by now or never will be; a bare wait for it not
        // to appear would also pass on a host where the node was still
        // starting.
        CPPUNIT_ASSERT(!proc.output_contains("generated new node identity"));
        CPPUNIT_ASSERT(proc.running());
        proc.stop(6000);
    }
}

void
IdentitySuite::testNodeIdentityPrefix()
{
    // The node ID must be namespaced as a node id: the "N_" prefix followed by
    // 15 alphanumeric characters (see Identity.h).
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output("generated new node identity", 3000));
    // See testNodeIdentityAutoGenerated: wait for a line logged after the
    // signal handler is installed so stop() shuts down cleanly.
    CPPUNIT_ASSERT(proc.wait_for_output("dqvn-node starting (pid ", 3000));
    const std::string config_path = home.path() + "/config.jsonc";
    CPPUNIT_ASSERT(wait_for_file_contains(config_path, "\"nodeId\": \"N_", 2000));
    proc.stop(6000);
    const std::string raw = read_file(config_path);
    const nlohmann::json cfg = nlohmann::json::parse(raw, nullptr, true, true);
    const std::string node_id = cfg["node"]["nodeId"].get<std::string>();
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2 + dqvn::kIdBodyGeneratedLength), node_id.size());
    CPPUNIT_ASSERT_EQUAL(std::string(dqvn::kNodeIdPrefix),
                         node_id.substr(0, std::string(dqvn::kNodeIdPrefix).size()));
    CPPUNIT_ASSERT(dqvn::is_valid_node_id(node_id));
    // The body after the prefix must be alphanumeric.
    for (std::size_t i = std::string(dqvn::kNodeIdPrefix).size(); i < node_id.size(); ++i)
        CPPUNIT_ASSERT(::isalnum(static_cast<unsigned char>(node_id[i])));
}
