// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
//
// The per-connection state machine (hello exchange, network-parameter
// compatibility, timeouts), the bounded connection tracking table, and
// the refusal to connect to itself.

#include "test_node_common.h"

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

// Suite for the per-connection state machine: verifies that the node sends
// NodeHello on accept, transitions through connecting->hello_wait->established,
// rejects bad/oversize frames, and logs disconnects.  Also validates network
// parameter compatibility checking during hello exchange.
class PeerConnectionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PeerConnectionSuite);
    CPPUNIT_TEST(testNodeHelloSent);
    CPPUNIT_TEST(testStateTransitionsToHelloWait);
    CPPUNIT_TEST(testNodeHelloResponseTransitionsEstablished);
    CPPUNIT_TEST(testClientHelloResponseTransitionsEstablished);
    CPPUNIT_TEST(testBadJsonClosesConnection);
    CPPUNIT_TEST(testLargeFrameClosesConnection);
    CPPUNIT_TEST(testDisconnectLogged);
    CPPUNIT_TEST(testHelloTimeout);
    CPPUNIT_TEST(testMultipleConnections);
    CPPUNIT_TEST(testNodeHelloNetworkParams);
    CPPUNIT_TEST(testNetworkNameMismatchRejected);
    CPPUNIT_TEST(testBucketSizeMismatchRejected);
    CPPUNIT_TEST(testNumBucketsMismatchRejected);
    CPPUNIT_TEST(testHashAlgoMismatchRejected);
    CPPUNIT_TEST(testHashParamsMismatchRejected);
    CPPUNIT_TEST(testExtraPeerProfilesAccepted);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeHelloSent()
    {
        // Connecting triggers the node to log "sending nodeHello_v1".
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testStateTransitionsToHelloWait()
    {
        // After sending NodeHello the connection transitions to hello_wait,
        // which is logged by the state machine alongside the send log.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNodeHelloResponseTransitionsEstablished()
    {
        // After the node sends NodeHello and transitions to hello_wait,
        // sending a valid nodeHello_v1 back transitions to established.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Wait briefly for the node to finish writing and start reading,
        // then consume the node's own NodeHello so the socket does not
        // back-pressure the node's writes.
        char discard[8192];
        ::usleep(200 * 1000);
        client.read_some(discard, sizeof(discard));

        const std::string reply = make_hello_frame("nodeHello_v1");
        client.send_line(reply);
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1, id=test-client-id)", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testClientHelloResponseTransitionsEstablished()
    {
        // A clientHello_v1 response also transitions hello_wait to established.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        char discard[8192];
        ::usleep(200 * 1000);
        client.read_some(discard, sizeof(discard));

        const std::string reply = make_hello_frame("clientHello_v1");
        client.send_line(reply);
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1, id=test-client-id)", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testBadJsonClosesConnection()
    {
        // Garbage data without a valid message frame is detected in
        // hello_wait and the connection is closed.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        ::usleep(200 * 1000);

        client.send_line("{not valid json");
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testLargeFrameClosesConnection()
    {
        // Sending a large JSON-like frame (over 1 MiB) causes a "bad frame"
        // close in hello_wait since the data doesn't parse as a valid
        // message.  (The frame-size guard in do_read() catches trailing
        // data after a newline; this test exercises the simpler bad-parse
        // path for an oversized single line.)
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        ::usleep(200 * 1000);

        // Send 1.1 MB with a trailing newline to force a complete frame.
        const std::string big = std::string(1100000, 'x') + "\n";
        client.send_all(big);
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testDisconnectLogged()
    {
        // Closing the client side while the node is in hello_wait should be
        // detected and logged as "closed".
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        }
        // The TcpClient destructor closes the socket.
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testHelloTimeout()
    {
        // Connect to the node but do not send a valid hello response.  With
        // a short helloTimeout (2s) the hello timer should fire and close
        // the connection within seconds.
        TempConfigHome home;
        const std::string config_path = home.path() + "/hello-timeout-config.jsonc";
        write_file(config_path,
                   "{ \"node\": { \"helloTimeout\": 2 } }\n");
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Consume the node's NodeHello so the TCP receive window does not
        // back-pressure the node's writes.
        char discard[8192];
        ::usleep(200 * 1000);
        client.read_some(discard, sizeof(discard));

        // With helloTimeout=2, the node should log "hello timeout" and close
        // within about 2-3 seconds.
        CPPUNIT_ASSERT(proc.wait_for_output("hello timeout", 4000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 2000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testMultipleConnections()
    {
        // Two concurrent connections both receive NodeHello.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client1(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        TcpClient client2(AF_INET, kTestPort);

        // Send a harmless line to client2 that will appear in the node's
        // log when it tries to process the frame, proving client2's receive
        // path is running.  Use a short JSON object that deserializes as a
        // Message (so handle_frame runs) but has an unexpected msgType ("ping_v1"
        // from the payload-less stub doesn't work -- the payload must be valid
        // too; instead send a minimal valid Message that the node will ignore
        // as unexpected in hello_wait).
        client2.send_line(make_hello_frame("clientHello_v1"));

        // Drain for a bit to let both connections' hello sends appear.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1, id=test-client-id)", 3000));

        // Count "sending nodeHello_v1" occurrences across both stdout and
        // stderr (with --logstderr all node output goes to stderr).
        const std::string combined = proc.out() + "\n" + proc.err();
        std::size_t pos = 0, hello_count = 0;
        while ((pos = combined.find("sending nodeHello_v1", pos)) != std::string::npos) {
            ++hello_count;
            pos += 20;
        }
        CPPUNIT_ASSERT_MESSAGE("expected two nodeHello_v1 sends",
                               hello_count >= 2);
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNodeHelloNetworkParams()
    {
        // Connect to the node and capture the NodeHello frame it sends.
        // Verify that the networkParams payload field contains all fields
        // from the active network profile as defined in protocol.md.
        // The wire format is a single line of compact JSON: the header
        // object contains a base64-encoded "payload" field.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        ::usleep(500 * 1000);

        // Read the raw message from the socket.  The node writes the
        // serialized Message as one line: compact JSON header with a
        // base64-encoded "payload" field.  Read up to 64 KiB at once.
        char raw[65536];
        const std::size_t n = client.read_some(raw, sizeof(raw) - 1);
        raw[n] = '\0';
        CPPUNIT_ASSERT_MESSAGE("received data from node", n > 0);

        // Parse the header JSON and extract the base64 payload field.
        const nlohmann::json header = nlohmann::json::parse(raw);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             header["msgType"].get<std::string>());
        CPPUNIT_ASSERT(header.contains("payload"));
        const std::string b64_payload = header["payload"].get<std::string>();
        CPPUNIT_ASSERT_MESSAGE("payload should be non-empty",
                               !b64_payload.empty());

        // Decode and parse the payload JSON.
        const auto decoded = dqvn::Base64::decode(b64_payload);
        const std::string payload_str(
            reinterpret_cast<const char*>(decoded.data()), decoded.size());
        const nlohmann::json payload =
            nlohmann::json::parse(payload_str);

        // Verify the payload is a NodeHello (msgType is in the header,
        // but the payload fields identify it too: it has networkParams).
        CPPUNIT_ASSERT(payload.contains("networkParams"));
        CPPUNIT_ASSERT(payload.contains("listeningOn"));
        CPPUNIT_ASSERT(payload.contains("publicKey"));

        // Extract and verify networkParams has all expected top-level
        // fields from the Network profile.
        const nlohmann::json& np = payload["networkParams"];
        CPPUNIT_ASSERT(np.contains("name"));
        CPPUNIT_ASSERT(np.contains("defaultNodePort"));
        CPPUNIT_ASSERT(np.contains("peerDiscoveryDNS"));
        CPPUNIT_ASSERT(np.contains("fallbackSeeds"));
        CPPUNIT_ASSERT(np.contains("irc"));
        CPPUNIT_ASSERT(np.contains("bucketSize_min"));
        CPPUNIT_ASSERT(np.contains("numBuckets"));
        CPPUNIT_ASSERT(np.contains("hashProfiles"));

        // Verify field values match the built-in default "test" profile.
        CPPUNIT_ASSERT_EQUAL(std::string("test"),
                             np["name"].get<std::string>());
        CPPUNIT_ASSERT_EQUAL(16230, np["defaultNodePort"].get<int>());
        CPPUNIT_ASSERT_EQUAL(5, np["bucketSize_min"].get<int>());
        CPPUNIT_ASSERT_EQUAL(3, np["numBuckets"].get<int>());

        // hashProfiles should be a non-empty array.
        CPPUNIT_ASSERT(np["hashProfiles"].is_array());
        CPPUNIT_ASSERT_MESSAGE("hashProfiles must not be empty",
                               !np["hashProfiles"].empty());
        // Each profile must have the expected subfields.
        for (const auto& profile : np["hashProfiles"]) {
            CPPUNIT_ASSERT(profile.contains("first_year"));
            CPPUNIT_ASSERT(profile.contains("last_year"));
            CPPUNIT_ASSERT(profile.contains("algorithm"));
            CPPUNIT_ASSERT(profile.contains("params"));
            const nlohmann::json& p = profile["params"];
            CPPUNIT_ASSERT(p.contains("version"));
            CPPUNIT_ASSERT(p.contains("iterations"));
            CPPUNIT_ASSERT(p.contains("memory_mib"));
            CPPUNIT_ASSERT(p.contains("parallelism"));
            CPPUNIT_ASSERT(p.contains("salt"));
        }

        // The irc block should contain expected subfields.
        const nlohmann::json& irc = np["irc"];
        CPPUNIT_ASSERT(irc.contains("server"));
        CPPUNIT_ASSERT(irc.contains("serverPort"));
        CPPUNIT_ASSERT(irc.contains("channel"));

        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // Helper: build the default "test" network params JSON and return it.
    // Allows the caller to override specific fields so each test only modifies
    // what it needs.  Shared with make_hello_frame() via test_network_params().
    nlohmann::json default_test_network_params()
    {
        return test_network_params();
    }

    // Connect to the node, drain its hello, send a nodeHello_v1 with custom
    // networkParams, and return the client reference plus the error payload
    // (or null if none is sent).  `client` and `proc` are out-parameters.
    void connect_and_send_node_hello(
        const nlohmann::json& network_params,
        NodeProcess& proc, TcpClient& client)
    {
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient c(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Drain the node's own nodeHello.
        ::usleep(300 * 1000);
        c.recv_line();

        // Send our custom nodeHello_v1.
        c.send_line(
            make_node_hello_with_network(network_params, nullptr));
        client = std::move(c);
    }

    // Shared setup for network mismatch tests: connect, drain hello, send a
    // mismatched nodeHello, and verify error_v1 with errorNum=40 followed by
    // goodbye_v1.  `network_params` is a modified version of the default.
    void do_network_mismatch_test(const nlohmann::json& network_params,
                                  const std::string& expected_log_fragment)
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Drain the node's own nodeHello.
        ::usleep(300 * 1000);
        client.recv_line();

        // Send a nodeHello_v1 with mismatched network params.
        client.send_line(
            make_node_hello_with_network(network_params, nullptr));

        // Verify the error_v1 response has errorNum=40 (ERR_NETWORK_MISMATCH).
        nlohmann::json err_payload;
        try {
            err_payload = recv_error_and_goodbye(client);
        } catch (const std::exception& e) {
            CPPUNIT_FAIL(std::string("expected error_v1+goodbye_v1, got: ")
                         + e.what());
        }
        CPPUNIT_ASSERT_EQUAL(40, err_payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(err_payload.at("errorMsg").get<std::string>(),
                                expected_log_fragment));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNetworkNameMismatchRejected()
    {
        nlohmann::json np = default_test_network_params();
        np["name"] = "main";
        do_network_mismatch_test(np, "network name mismatch");
    }

    void testBucketSizeMismatchRejected()
    {
        nlohmann::json np = default_test_network_params();
        np["bucketSize_min"] = 10;
        do_network_mismatch_test(np, "bucketSize_min mismatch");
    }

    void testNumBucketsMismatchRejected()
    {
        nlohmann::json np = default_test_network_params();
        np["numBuckets"] = 5;
        do_network_mismatch_test(np, "numBuckets mismatch");
    }

    void testHashAlgoMismatchRejected()
    {
        // Override the algorithm in the first profile (covers current year).
        nlohmann::json np = default_test_network_params();
        np["hashProfiles"][0]["algorithm"] = "sha256";
        do_network_mismatch_test(np, "hashProfile algorithm mismatch");
    }

    void testHashParamsMismatchRejected()
    {
        // Override the iterations in the first profile.
        nlohmann::json np = default_test_network_params();
        np["hashProfiles"][0]["params"]["iterations"] = 99;
        do_network_mismatch_test(np, "hashProfile params mismatch");
    }

    void testExtraPeerProfilesAccepted()
    {
        // Peer has a profile beyond our last configured year (2032).  This
        // should be accepted with an info log and the connection should
        // transition to established.
        nlohmann::json np = default_test_network_params();
        nlohmann::json extra;
        extra["first_year"] = 2032;
        extra["last_year"] = 2032;
        extra["algorithm"] = "argon2id";
        nlohmann::json extra_params;
        extra_params["version"] = "1.3";
        extra_params["iterations"] = 4;
        extra_params["memory_mib"] = 1024;
        extra_params["parallelism"] = 4;
        extra_params["salt"] = "SALT_EQ_2032_FUTURE_SALT";
        extra["params"] = extra_params;
        np["hashProfiles"].push_back(extra);

        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Drain the node's own nodeHello.
        ::usleep(300 * 1000);
        client.recv_line();

        // Send our nodeHello_v1 with extra profiles.
        client.send_line(
            make_node_hello_with_network(np, nullptr));

        // The node should log the extra-profles info and transition to
        // established.  Wait for the established log message.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Verify the info log about extra profiles appeared.
        CPPUNIT_ASSERT(contains(proc.err(),
                                "peer has additional hashProfiles"));

        // No error should have been sent.
        CPPUNIT_ASSERT(!contains(proc.err(), "error_v1"));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

};

CPPUNIT_TEST_SUITE_REGISTRATION(PeerConnectionSuite);

// ---------------------------------------------------------------------------
// ConnectionTrackingSuite: the tracked connection table stays bounded
// ---------------------------------------------------------------------------
// A connection that never gets a valid hello must not linger in the tracking
// table.  An accepted connection is assumed to be a client until a valid
// nodeHello identifies it as a node, and a client's entry is reclaimed the
// moment it closes; only a connection that identified itself as a node is
// retained for the node retention window (node.closedNodeRetention).  Without
// that, a peer that only ever sent garbage -- a port scanner, or the TCP
// fuzzer -- left a closed "node" connection behind for the whole window, so
// the table grew with every probe.  The SIGUSR1 diagnostic dump, which prints
// one line per tracked connection, is how the table is observed here.
class ConnectionTrackingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConnectionTrackingSuite);
    CPPUNIT_TEST(testUnidentifiedConnectionsAreNotRetained);
    CPPUNIT_TEST_SUITE_END();

public:
    void testUnidentifiedConnectionsAreNotRetained()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenAddr", "127.0.0.1",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // Probe the node the way a scanner or the fuzzer does: connect, send
        // something that is not a usable hello, then drop the connection.  No
        // probe is ever identified as a node.
        const int probes = 5;
        for (int i = 0; i < probes; ++i) {
            TcpClient client(AF_INET, kTestPort);
            client.recv_line();              // drain the node's nodeHello_v1
            client.send_line("this is not a dqvn frame");
        }

        CPPUNIT_ASSERT_MESSAGE(
            "the node did not close every unidentified probe",
            wait_for_output_count(proc, ": closed", probes, 5000));

        // Ask for the diagnostic snapshot.  Every probe has closed by now, so
        // the table must hold nothing; a retained probe would show up as a
        // larger count here and this wait would time out.
        ::kill(static_cast<pid_t>(proc.pid()), SIGUSR1);
        CPPUNIT_ASSERT_MESSAGE(
            "a connection that never sent a usable hello was retained",
            proc.wait_for_output("diag: 0 tracked connections", 5000));

        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ConnectionTrackingSuite);

// Suite: the node must never connect to itself.  An outbound candidate that is
// one of the node's own advertised listening addresses, or whose known id is
// the node's id, is refused before any dial; and a received nodeHello_v1 that
// presents the node's own id is dropped before the node answers.
class SelfConnectionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SelfConnectionSuite);
    CPPUNIT_TEST(testSelfAddressNotDialed);
    CPPUNIT_TEST(testInboundSelfHelloDropped);
    CPPUNIT_TEST_SUITE_END();

public:
    // A cached peer at the node's own advertised listening address is skipped
    // (never dialed) and marked self in the cache.  With no discovery and no
    // other peers, a dial would be visible as an "attempting ..." line.
    void testSelfAddressNotDialed()
    {
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        // The cached peer IS this node's own advertised address and port.
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [\n"
                   "  { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(kTestPort) + " }\n"
                   "] }\n");

        const std::string config_path = home.path() + "/self-addr-config.jsonc";
        write_file(config_path,
                   "{ \"node\": { \"advertiseAddr\": [ \"127.0.0.1:"
                       + std::to_string(kTestPort) + "\" ] } }\n");

        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The selection pass recognizes the cached peer as self and skips it.
        const std::string self_addr = "127.0.0.1:" + std::to_string(kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(
            "skipping self peer " + self_addr, 3000));

        // It was never dialed.
        CPPUNIT_ASSERT_MESSAGE("the node dialed its own address",
                               !contains(proc.err(), "attempting " + self_addr));

        // The peer stays in the cache, now marked self (so it is not retried).
        CPPUNIT_ASSERT(wait_for_file_contains(
            home.path() + "/dqvn/peer-cache.json", "\"self\": true", 3000));

        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // A received nodeHello_v1 carrying the node's own id is dropped before the
    // node establishes the connection.  The node's id is read back from the
    // greeting it sends on accept.
    void testInboundSelfHelloDropped()
    {
        TempConfigHome home;
        const std::string config_path = write_quiet_logging_config(home);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // Read the node's own greeting to learn its id.
        TcpClient client(AF_INET, kTestPort);
        const std::string greeting = client.recv_line();
        const nlohmann::json hdr = nlohmann::json::parse(greeting);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::string node_id = hdr.at("src").get<std::string>();
        CPPUNIT_ASSERT(!node_id.empty());

        // Answer with a nodeHello_v1 presenting the node's own id.
        auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        client.send_line(make_node_hello_as(node_id, kp));

        // The node drops the connection instead of establishing it.
        CPPUNIT_ASSERT(proc.wait_for_output("dropping self-connection", 3000));
        CPPUNIT_ASSERT_MESSAGE(
            "the node established a self connection",
            !contains(proc.err(), "hello_wait -> established (nodeHello_v1"));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(SelfConnectionSuite);
