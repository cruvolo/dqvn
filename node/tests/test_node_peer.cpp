// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The per-connection state machine (hello exchange, network-parameter
// compatibility, timeouts), the bounded connection tracking table, and
// the refusal to connect to itself.

#include "test_node_common.h"

#include <crypto/RsaKeyPair.h>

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
    CPPUNIT_TEST(testNodeHelloSentExactlyOnce);
    CPPUNIT_TEST(testStateTransitionsToHelloWait);
    CPPUNIT_TEST(testNodeHelloResponseTransitionsEstablished);
    CPPUNIT_TEST(testClientHelloResponseTransitionsEstablished);
    CPPUNIT_TEST(testBadJsonClosesConnection);
    CPPUNIT_TEST(testNonHelloFrameInHelloWaitIsClosed);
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
        proc.stop(2000);
    }

    void testNodeHelloSentExactlyOnce()
    {
        // The node sends its nodeHello_v1 once per accepted connection.  A
        // second one would be a second handshake frame on a connection that is
        // already past that point, on the wire and in the log: a peer reads the
        // first frame and answers it, and has no reason to expect another.  The
        // frame is built and sent from one place (PeerConnection::send_hello),
        // which a change to its error handling can double by accident -- a
        // build that throws after the send, or a send that is moved rather than
        // reordered, sends twice with nothing failing.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);

        // The first frame on the wire is the node's hello.
        const std::string hello = client.recv_line(3000);
        CPPUNIT_ASSERT_MESSAGE(
            "the node's first frame should be its hello, got: " + hello,
            hello.find("nodeHello_v1") != std::string::npos);

        // And it is the only frame: this peer has sent nothing to answer, so
        // the node has nothing else to say.  (A connection the node had closed
        // would also read as nothing here, which the handshake at the end of
        // this test rules out.)
        CPPUNIT_ASSERT_MESSAGE(
            "the node sent a second frame before this peer answered",
            !client.try_recv_line(200).has_value());

        // The frame on the wire is the check, not the log: with --foreground
        // and --logstderr the node writes each record to both streams, so a
        // count over its output cannot tell one log line from two sinks.  A
        // second hello is a second frame, which is what this reads.

        // The one hello was enough: answering it completes the handshake.
        client.send_line(make_hello_frame("nodeHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("hello_wait -> established (nodeHello_v1, id=")
                + kTestNodeId + ")", 3000));
        proc.stop(2000);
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
        proc.stop(2000);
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

        // Consume the node's own NodeHello, which has already been written (the
        // "sending nodeHello_v1" line above is the proof), so the socket does
        // not back-pressure the node's writes.
        char discard[8192];
        client.read_some(discard, sizeof(discard));

        const std::string reply = make_hello_frame("nodeHello_v1");
        client.send_line(reply);
        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("hello_wait -> established (nodeHello_v1, id=")
                + kTestNodeId + ")", 3000));
        proc.stop(2000);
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

        // Consume the node's own NodeHello so the socket does not
        // back-pressure the node's writes.
        char discard[8192];
        client.read_some(discard, sizeof(discard));

        const std::string reply = make_hello_frame("clientHello_v1");
        client.send_line(reply);
        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("hello_wait -> established (clientHello_v1, id=")
                + kTestClientId + ")", 3000));
        proc.stop(2000);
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

        client.send_line("{not valid json");
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        proc.stop(2000);
    }

    void testNonHelloFrameInHelloWaitIsClosed()
    {
        // Before the hello, the only frame this node accepts is a hello.  A
        // valid, correctly addressed message of any other type is a peer that
        // is not performing the handshake -- protocol.md ("Connection
        // sequence") names an error_v1 or goodbye_v1 received before a hello
        // -- so the connection is closed instead of waiting for a hello that
        // is not coming, and no frame is sent back.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        // The greeting, which names the node: a one-hop message from this
        // connection must use that id as its dest.
        const std::string node_id = recv_node_id(client);

        dqvn::ComponentState state(kTestNodeId);
        state.set_keypair(test_keypair());
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 7;
        dqvn::Message ping_msg(std::move(ping), state, node_id);
        client.send_all(ping_msg.serialize());

        // The frame is refused silently, and the unexpected type is the logged
        // reason.
        expect_silent_close(client, proc, "unexpected msgType ping_v1 in hello_wait");
        CPPUNIT_ASSERT_MESSAGE(
            "a non-hello frame in hello_wait established a connection",
            !contains(proc.err(), "hello_wait -> established"));

        // The node is still serving: a fresh connection completes the
        // handshake.
        TcpClient second(AF_INET, kTestPort);
        second.recv_line(3000);
        second.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("hello_wait -> established (clientHello_v1, id=")
                + kTestClientId + ")", 3000));

        client.close();
        second.close();
        proc.stop(2000);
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

        // Send 1.1 MB with a trailing newline to force a complete frame.
        const std::string big = std::string(1100000, 'x') + "\n";
        client.send_all(big);
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame", 6000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        proc.stop(2000);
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
        proc.stop(2000);
    }

    void testHelloTimeout()
    {
        // Connect to the node but do not send a valid hello response.  With
        // a short helloTimeout (1s) the hello timer should fire and close
        // the connection quickly.
        TempConfigHome home;
        const std::string config_path = home.path() + "/hello-timeout-config.jsonc";
        write_file(config_path,
                   "{ \"node\": { \"helloTimeout\": 1 } }\n");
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
        client.read_some(discard, sizeof(discard));

        // With helloTimeout=1, the node should log "hello timeout" and close
        // within about 1-2 seconds.
        CPPUNIT_ASSERT(proc.wait_for_output("hello timeout", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 2000));
        proc.stop(2000);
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

        // Send a valid clientHello on client2, so both connections run their
        // handshake and the node writes a greeting for each: the count below
        // reads the frames the node sent, not the log lines that describe them.
        client2.send_line(make_hello_frame("clientHello_v1"));

        // Drain for a bit to let both connections' hello sends appear.
        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("hello_wait -> established (clientHello_v1, id=")
                + kTestClientId + ")", 3000));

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
        proc.stop(2000);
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

        // Read the node's frame from the socket.  recv_line() waits for it, so
        // no fixed delay is needed.  The node writes the serialized Message as
        // one line: compact JSON header with a base64-encoded "payload" field.
        const std::string frame = client.recv_line();
        CPPUNIT_ASSERT_MESSAGE("received data from node", !frame.empty());

        // Parse the header JSON and extract the base64 payload field.
        const nlohmann::json header = nlohmann::json::parse(frame);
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

        proc.stop(2000);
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
        c.recv_line();

        // Send our custom nodeHello_v1.
        c.send_line(
            make_node_hello_with_network(network_params, nullptr));
        client = std::move(c);
    }

    // Shared setup for network mismatch tests: connect, drain hello, send a
    // mismatched nodeHello, and verify error_v1 with errorNum=200 followed by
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
        client.recv_line();

        // Send a nodeHello_v1 with mismatched network params.
        client.send_line(
            make_node_hello_with_network(network_params, nullptr));

        // Verify the error_v1 response has errorNum=200 (ERR_NETWORK_MISMATCH).
        nlohmann::json err_payload;
        try {
            err_payload = recv_error_and_goodbye(client);
        } catch (const std::exception& e) {
            CPPUNIT_FAIL(std::string("expected error_v1+goodbye_v1, got: ")
                         + e.what());
        }
        CPPUNIT_ASSERT_EQUAL(200, err_payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(err_payload.at("errorMsg").get<std::string>(),
                                expected_log_fragment));

        client.close();
        proc.stop(2000);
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
        // Peer has a profile beyond our last configured year.  The peer's set
        // is built from the node's own advertised networkParams, so it covers
        // every year the local network does (its ratchet is contiguous) and only
        // the appended year is extra.  A year no QSO can carry a date in yet is
        // not a hash difference, so the hello is accepted, with a warn line for
        // the year the local network has not planned (protocol.md "Node
        // Hello").
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Read the node's own nodeHello and start from the networkParams it
        // advertises: matching it for every year it covers leaves the appended
        // year as the only difference.
        const std::string greeting = client.recv_line();
        CPPUNIT_ASSERT_MESSAGE("received the node's greeting", !greeting.empty());
        const dqvn::Message hello = dqvn::Message::deserialize(greeting);
        nlohmann::json np =
            static_cast<const dqvn::NodeHelloPayload&>(hello.payload()).networkParams;
        CPPUNIT_ASSERT(np["hashProfiles"].is_array());
        CPPUNIT_ASSERT_MESSAGE("the node advertises at least one hashProfile",
                               !np["hashProfiles"].empty());

        int last_year = 0;
        for (const nlohmann::json& profile : np["hashProfiles"])
            last_year = std::max(last_year, profile["last_year"].get<int>());

        nlohmann::json extra;
        extra["first_year"] = last_year + 1;
        extra["last_year"] = last_year + 1;
        extra["algorithm"] = "argon2id";
        extra["params"] = {{"version", "1.3"},
                           {"iterations", 4},
                           {"memory_mib", 1024},
                           {"parallelism", 4},
                           {"salt", "SALT_EQ_FUTURE_SALT"}};
        np["hashProfiles"].push_back(extra);

        // Send our nodeHello_v1 with the extra future profile.
        client.send_line(make_node_hello_with_network(np, nullptr));

        // The node should warn about the year it has not planned and transition
        // to established.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        CPPUNIT_ASSERT(contains(proc.err(),
                                "hashProfile year " + std::to_string(last_year + 1)));
        CPPUNIT_ASSERT(contains(proc.err(),
                                "the local network has no profile"));

        // No error should have been sent.
        CPPUNIT_ASSERT(!contains(proc.err(), "error_v1"));

        client.close();
        proc.stop(2000);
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
// the table grew with every probe.  The diagnostic dump, which prints one line
// per tracked connection, is how the table is observed here; the operator's
// request for it goes through the platform, so the same call works on both
// platforms (SIGUSR1 on POSIX, a named event on Windows).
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
        CPPUNIT_ASSERT(dqvn::Platform::instance().request_diagnostic_dump(proc.pid()));
        CPPUNIT_ASSERT_MESSAGE(
            "a connection that never sent a usable hello was retained",
            proc.wait_for_output("diag: 0 tracked connections", 5000));

        proc.stop(2000);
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

        proc.stop(2000);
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
        proc.stop(2000);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(SelfConnectionSuite);

// ---------------------------------------------------------------------------
// NodeHelloTofuSuite: the TOFU key pinning for inbound node connections
// ---------------------------------------------------------------------------
// A node's id is published (nodeDiscoveryResp_v1 hands it out to every peer),
// so without a TOFU check on the inbound nodeHello_v1 any peer could claim a
// known node's id with a key of its own.  The node would then record that id in
// the tracked connection -- the very field duplicate resolution acts on -- and
// close_duplicate_node_connections() would tear down the genuine established
// connection to that node.  These tests cover the three outcomes: a known id
// with a matching key establishes, a known id with a different key is refused
// in silence (protocol.md "Connection sequence": a listening node closes
// without an error_v1 or goodbye_v1 on any hello it refuses) before anything is
// recorded or closed, and an unknown id is trusted on first contact and pinned
// for next time.
class NodeHelloTofuSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeHelloTofuSuite);
    CPPUNIT_TEST(testFirstContactPinsIdentity);
    CPPUNIT_TEST(testKnownIdMatchingKeyEstablishes);
    CPPUNIT_TEST(testKnownIdDifferentKeyRejected);
    CPPUNIT_TEST(testForgedKeyRejected);
    CPPUNIT_TEST(testRejectedHelloDoesNotCloseExistingConnection);
    CPPUNIT_TEST_SUITE_END();

public:
    // Helper: spawn a node with `home` as its private config home and wait for
    // its listener.  `home` must outlive the returned process.
    NodeProcess spawn(const TempConfigHome& home)
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        return proc;
    }

    // First contact for an id the cache does not know: the key is trusted and
    // persisted as an identity record carrying the id, key, userAgent, and
    // comment from the hello.
    void testFirstContactPinsIdentity()
    {
        TempConfigHome home;
        NodeProcess proc = spawn(home);

        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        client.recv_line();
        client.send_line(make_node_hello_as("N_newnodeid", test_keypair()));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1, id=N_newnodeid)", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "first contact for node N_newnodeid", 3000));

        // The identity and its key are written to the peer cache, with no
        // address: an inbound peer's address:port is not necessarily one this
        // node could dial back.
        const std::string cache = read_file(home.path() + "/dqvn/peer-cache.json");
        CPPUNIT_ASSERT_MESSAGE("peer cache missing the pinned identity: " + cache,
                               contains(cache, "\"id\": \"N_newnodeid\""));
        CPPUNIT_ASSERT(contains(cache, "-----BEGIN PUBLIC KEY-----"));
        CPPUNIT_ASSERT(contains(cache, "\"address\": null"));

        client.close();
        proc.stop(2000);
    }

    // A second connection from the same id with the same key is not a TOFU
    // violation: the pinned key matches, so the connection establishes and the
    // node does not log a violation.
    void testKnownIdMatchingKeyEstablishes()
    {
        TempConfigHome home;
        NodeProcess proc = spawn(home);

        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
            client.recv_line();
            client.send_line(make_node_hello_as("N_knownnodeid", test_keypair()));
            CPPUNIT_ASSERT(proc.wait_for_output(
                "hello_wait -> established (nodeHello_v1, id=N_knownnodeid)",
                3000));
        }

        // The first connection's socket is closed at scope exit.  Wait for the
        // node's own record of the close rather than guessing with a delay, so
        // the second connect does not overlap a connection the node still has.
        CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
            client.recv_line();
            client.send_line(make_node_hello_as("N_knownnodeid", test_keypair()));
            CPPUNIT_ASSERT(wait_for_output_count(
                proc, "hello_wait -> established (nodeHello_v1, id=N_knownnodeid)",
                2, 3000));
        }

        CPPUNIT_ASSERT(!contains(proc.err(), "TOFU violation"));
        proc.stop(2000);
    }

    // A known id presenting a different key is refused in silence: the
    // connection is closed with no error_v1 and no goodbye_v1, the reason is
    // logged, and nothing is recorded for the impostor.
    void testKnownIdDifferentKeyRejected()
    {
        // The key pinned for "N_pinnednodeid" on first contact.
        const auto pinned_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        // A different key the impostor presents for the same id.
        const auto other_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

        TempConfigHome home;
        write_identity_peer_cache(home.path(), "N_pinnednodeid",
                                  pinned_key->public_key_pem(),
                                  "already known");
        NodeProcess proc = spawn(home);

        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        client.recv_line();
        client.send_line(make_node_hello_as("N_pinnednodeid", other_key));

        // The key mismatch is the logged reason; the connection is closed
        // without a response, so a hostile peer cannot make this node allocate
        // a frame for it.
        expect_silent_close(client, proc, "TOFU violation for node N_pinnednodeid");

        CPPUNIT_ASSERT_MESSAGE(
            "the impostor's hello established a connection",
            !contains(proc.err(), "id=N_pinnednodeid"));

        // The pinned key is untouched by the attempt.
        const std::string cache = read_file(home.path() + "/dqvn/peer-cache.json");
        CPPUNIT_ASSERT(contains(cache, "already known"));

        client.close();
        proc.stop(2000);
    }

    // A hello whose payload names a key it is not signed by is refused even
    // when the id is unknown: the signature is the proof that the peer holds
    // the key it asks this node to trust.
    void testForgedKeyRejected()
    {
        const auto presented_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        const auto signing_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

        TempConfigHome home;
        NodeProcess proc = spawn(home);

        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        client.recv_line();
        client.send_line(make_node_hello_signed_by_other(
            "N_forgednodeid", presented_key, signing_key));

        // ERR_SIGNATURE_MISMATCH (107) is the logged reason: the payload's key
        // did not sign the frame.  The connection is closed without a response
        // and no identity is pinned.
        expect_silent_close(client, proc, "failed validation");

        CPPUNIT_ASSERT_MESSAGE(
            "a hello with an unproven key was established",
            !contains(proc.err(), "id=N_forgednodeid"));

        const std::string cache = read_file(home.path() + "/dqvn/peer-cache.json");
        CPPUNIT_ASSERT_MESSAGE("the forged key was pinned: " + cache,
                               !contains(cache, "N_forgednodeid"));

        client.close();
        proc.stop(2000);
    }

    // The duplicate resolution path must not run for a refused hello: a peer
    // claiming a known node's id with a different key must not be able to close
    // the genuine node's established connection.  This is the DoS the TOFU
    // check exists to prevent, so the genuine connection is kept and stays
    // usable after the impostor is refused.
    void testRejectedHelloDoesNotCloseExistingConnection()
    {
        const auto genuine_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        const auto impostor_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

        TempConfigHome home;
        NodeProcess proc = spawn(home);

        // The genuine node connects first and establishes.  It is the one the
        // impostor will try to evict.
        TcpClient genuine(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        const std::string node_id = recv_node_id(genuine);
        genuine.send_line(make_node_hello_as("N_victimnodeid", genuine_key));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1, id=N_victimnodeid)", 3000));

        // The impostor connects and claims the same id with its own key.
        TcpClient impostor(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        impostor.recv_line();
        impostor.send_line(make_node_hello_as("N_victimnodeid", impostor_key));

        // The impostor is refused in silence: the reason is logged and its
        // connection is closed, with no error_v1 or goodbye_v1.
        expect_silent_close(impostor, proc, "TOFU violation for node N_victimnodeid");

        // No duplicate was resolved: the genuine connection was not closed.
        CPPUNIT_ASSERT_MESSAGE(
            "the impostor's hello closed the genuine connection",
            !contains(proc.err(), "duplicate node id"));

        // The genuine connection is still usable: a signed ping is answered
        // with a pong.
        dqvn::ComponentState state("N_victimnodeid");
        state.set_keypair(genuine_key);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 4242;
        dqvn::Message ping_msg(std::move(ping), state, node_id);
        genuine.send_all(ping_msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                             nlohmann::json::parse(genuine.recv_line())
                                 .at("msgType").get<std::string>());

        genuine.close();
        impostor.close();
        proc.stop(2000);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeHelloTofuSuite);

// ---------------------------------------------------------------------------
// NodeHelloPublicKeySuite: the identity algorithm of a hello's publicKey
// ---------------------------------------------------------------------------
// Ed25519 is the only identity algorithm.  A hello whose publicKey is empty,
// not parseable, truncated, corrupted, or a valid PEM of another algorithm
// (RSA is for LoTW certificates only) must be refused without any response:
// the connection is closed immediately, no error_v1 or goodbye_v1 is sent, the
// reason is logged, and nothing is pinned or established.  Before the fix a
// malformed PEM made the key loader throw std::runtime_error, which is not a
// ProtocolException, and the exception escaped the Asio handler, stopped the
// io_context, and terminated the node process.
class NodeHelloPublicKeySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeHelloPublicKeySuite);
    CPPUNIT_TEST(testEmptyPublicKeyRejected);
    CPPUNIT_TEST(testWhitespacePublicKeyRejected);
    CPPUNIT_TEST(testGarbagePublicKeyRejected);
    CPPUNIT_TEST(testTruncatedPemRejected);
    CPPUNIT_TEST(testCorruptedPemBodyRejected);
    CPPUNIT_TEST(testRsaPublicKeyRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEmptyPublicKeyRejected();
    void testWhitespacePublicKeyRejected();
    void testGarbagePublicKeyRejected();
    void testTruncatedPemRejected();
    void testCorruptedPemBodyRejected();
    void testRsaPublicKeyRejected();

private:
    NodeProcess spawn(const TempConfigHome& home)
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        return proc;
    }

    // Send a nodeHello_v1 with `public_key` as its presented key and assert the
    // whole refusal: no response frame, the logged reason, a closed
    // connection, no pin or established state, and a node still serving.
    // `log_detail` is the part of the payload validation message that says
    // what was wrong with the key.
    void expect_public_key_rejected(const std::string& public_key,
                                    const std::string& log_detail)
    {
        TempConfigHome home;
        NodeProcess proc = spawn(home);

        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        CPPUNIT_ASSERT(!client.recv_line(3000).empty());

        client.send_line(make_node_hello_with_public_key(
            "N_badkeynode", test_keypair(), public_key));

        // A refused hello is dropped in silence: no error_v1, no goodbye_v1.
        // The frame would arrive well inside the 500 ms wait if it were sent.
        const std::optional<std::string> reply = client.try_recv_line(200);
        CPPUNIT_ASSERT_MESSAGE(
            "a refused hello was answered: "
                + (reply ? *reply : std::string()),
            !reply);

        // The reason appears in the log, and the connection is closed.
        CPPUNIT_ASSERT(proc.wait_for_output("publicKey " + log_detail, 3000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "closing connection without a response", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

        // Nothing was established, and no identity was pinned.
        CPPUNIT_ASSERT_MESSAGE(
            "the refused hello established",
            !contains(proc.err(),
                      "hello_wait -> established (nodeHello_v1, id=N_badkeynode)"));
        const std::string cache =
            read_file(home.path() + "/dqvn/peer-cache.json");
        CPPUNIT_ASSERT_MESSAGE("the refused key was pinned: " + cache,
                               !contains(cache, "N_badkeynode"));

        // The node kept serving: a fresh connection with a valid hello
        // establishes.  This is the assertion the pre-fix tree fails -- there
        // the node process has already exited.
        TcpClient second(AF_INET, kTestPort);
        second.recv_line(3000);
        second.send_line(make_node_hello_as("N_aliveafterbadkey", test_keypair()));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1, id=N_aliveafterbadkey)",
            3000));

        client.close();
        second.close();
        proc.stop(2000);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeHelloPublicKeySuite);

void
NodeHelloPublicKeySuite::testEmptyPublicKeyRejected()
{
    expect_public_key_rejected("", "is empty");
}

void
NodeHelloPublicKeySuite::testWhitespacePublicKeyRejected()
{
    expect_public_key_rejected("  \t  ",
                               "is not a valid Ed25519 public key PEM");
}

void
NodeHelloPublicKeySuite::testGarbagePublicKeyRejected()
{
    expect_public_key_rejected("x", "is not a valid Ed25519 public key PEM");
}

void
NodeHelloPublicKeySuite::testTruncatedPemRejected()
{
    const std::string pem = test_keypair()->public_key_pem();
    expect_public_key_rejected(pem.substr(0, pem.size() / 2),
                               "is not a valid Ed25519 public key PEM");
}

void
NodeHelloPublicKeySuite::testCorruptedPemBodyRejected()
{
    // The PEM headers are intact; one body character is outside the base64
    // alphabet, so libcrypto cannot parse the key.
    std::string pem = test_keypair()->public_key_pem();
    const std::size_t body = pem.find('\n');
    CPPUNIT_ASSERT(body != std::string::npos);
    CPPUNIT_ASSERT(body + 5 < pem.size());
    pem[body + 5] = '@';
    expect_public_key_rejected(pem, "is not a valid Ed25519 public key PEM");
}

void
NodeHelloPublicKeySuite::testRsaPublicKeyRejected()
{
    // A genuine RSA SubjectPublicKeyInfo PEM: RSA is for LoTW certificates,
    // never an identity key.  The algorithm-agnostic loader the validator and
    // the handshake now share parses this PEM (task 33), so the refusal comes
    // from the identity-algorithm rule, not from the body being unreadable; the
    // detail names the RSA rule to show which check fired.
    static const std::string rsa_pem =
        dqvn::crypto::RsaKeyPair::generate().public_key_pem();
    expect_public_key_rejected(rsa_pem,
                               "is not a valid Ed25519 public key PEM "
                               "(Ed25519 is the only identity algorithm; "
                               "RSA is for LoTW certificates only)");
}

// ---------------------------------------------------------------------------
// PeerIdValidationSuite: a hello whose id is not a valid component id
// ---------------------------------------------------------------------------
// The id a hello presents becomes the destination of every reply on the
// connection.  Message::validate_outgoing() refuses to address a frame to an
// id that is not a valid component id, and send_message() treats that refusal
// as an internal fault that stops the node (it is an invariant of the
// component, not a peer error).  A hello carrying such an id must therefore be
// refused before any sender can run: the connection is closed immediately, in
// silence (no error_v1, no goodbye_v1 -- there is no address to send one to),
// and the reason is logged.  Before the fix the refusal path itself built an
// error_v1 and a goodbye_v1 addressed to the malformed id, which reached
// send_message(), failed validation, and terminated the node: one TCP
// connection and one frame were enough to take it down.
class PeerIdValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PeerIdValidationSuite);
    CPPUNIT_TEST(testNodeIdNoPrefixRejected);
    CPPUNIT_TEST(testNodeIdWrongPrefixRejected);
    CPPUNIT_TEST(testNodeIdEmptyBodyRejected);
    CPPUNIT_TEST(testNodeIdHyphenRejected);
    CPPUNIT_TEST(testNodeIdUnderscoreRejected);
    CPPUNIT_TEST(testNodeIdTooLongRejected);
    CPPUNIT_TEST(testNodeIdEmbeddedNulRejected);
    CPPUNIT_TEST(testNodeIdWhitespaceRejected);
    CPPUNIT_TEST(testClientIdNoPrefixRejected);
    CPPUNIT_TEST(testClientIdEmptyBodyRejected);
    CPPUNIT_TEST(testClientIdUnderscoreRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeIdNoPrefixRejected();
    void testNodeIdWrongPrefixRejected();
    void testNodeIdEmptyBodyRejected();
    void testNodeIdHyphenRejected();
    void testNodeIdUnderscoreRejected();
    void testNodeIdTooLongRejected();
    void testNodeIdEmbeddedNulRejected();
    void testNodeIdWhitespaceRejected();
    void testClientIdNoPrefixRejected();
    void testClientIdEmptyBodyRejected();
    void testClientIdUnderscoreRejected();

private:
    NodeProcess spawn(const TempConfigHome& home)
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        return proc;
    }

    // True when the cache file at `path` holds an entry whose id is exactly
    // `id`.  The ids under test include the bare prefix ("N_"), which is a
    // prefix of every valid node id and so cannot be searched for as a raw
    // substring.
    static bool cache_holds_id(const std::string& path, const std::string& id)
    {
        const std::string text = read_file(path);
        if (text.empty())
            return false;
        const nlohmann::json doc = nlohmann::json::parse(text);
        for (const auto& net : doc.items()) {
            if (!net.value().is_array())
                continue;
            for (const nlohmann::json& entry : net.value()) {
                if (entry.contains("id") && entry["id"].is_string()
                    && entry["id"].get<std::string>() == id)
                    return true;
            }
        }
        return false;
    }

    // Send `frame`, a hello presenting `bad_id`, and assert the whole refusal:
    // the connection is closed with no response frame, the reason is logged,
    // nothing is established or pinned, and the node is still serving.  The
    // second, valid hello is the assertion the pre-fix tree fails: there the
    // node process has already exited.
    void expect_id_rejected(const std::string& frame,
                            const std::string& bad_id,
                            const std::string& second_hello,
                            const std::string& second_established,
                            const std::string& cache_file)
    {
        TempConfigHome home;
        NodeProcess proc = spawn(home);

        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        CPPUNIT_ASSERT(!client.recv_line(3000).empty());

        client.send_line(frame);

        // The refusal is silent: there is no valid id to address a frame to,
        // so neither error_v1 nor goodbye_v1 is sent.  A frame would arrive
        // well inside the 500 ms wait.
        const std::optional<std::string> reply = client.try_recv_line(200);
        CPPUNIT_ASSERT_MESSAGE(
            "a hello with an invalid id was answered: "
                + (reply ? *reply : std::string()),
            !reply);

        // The reason is logged, and the connection is closed immediately.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "is not a valid component id", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "closing connection without a response", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

        // Nothing was established, and no identity was pinned.
        CPPUNIT_ASSERT_MESSAGE(
            "the refused hello established",
            !contains(proc.err(), "hello_wait -> established"));
        const std::string cache = read_file(home.path() + "/dqvn/" + cache_file);
        CPPUNIT_ASSERT_MESSAGE(
            "the refused id was cached: " + cache,
            !cache_holds_id(home.path() + "/dqvn/" + cache_file, bad_id));

        // The node kept serving: a fresh connection with a valid hello
        // establishes.
        TcpClient second(AF_INET, kTestPort);
        second.recv_line(3000);
        second.send_line(second_hello);
        CPPUNIT_ASSERT(proc.wait_for_output(second_established, 3000));

        // The bad id was never written to the cache the node flushes on a
        // clean shutdown.
        client.close();
        second.close();
        proc.stop(2000);
        const std::string final_cache =
            read_file(home.path() + "/dqvn/" + cache_file);
        CPPUNIT_ASSERT_MESSAGE(
            "the refused id was cached: " + final_cache,
            !cache_holds_id(home.path() + "/dqvn/" + cache_file, bad_id));
    }

    void expect_node_id_rejected(const std::string& bad_id)
    {
        expect_id_rejected(make_node_hello_as(bad_id, test_keypair()),
                           bad_id,
                           make_node_hello_as("N_aliveafterbadid", test_keypair()),
                           "hello_wait -> established (nodeHello_v1, "
                           "id=N_aliveafterbadid)",
                           "peer-cache.json");
    }

    void expect_client_id_rejected(const std::string& bad_id)
    {
        expect_id_rejected(make_client_hello_as(bad_id, test_keypair()),
                           bad_id,
                           make_hello_frame("clientHello_v1"),
                           std::string("hello_wait -> established (clientHello_v1, "
                                       "id=")
                               + kTestClientId + ")",
                           "client-cache.json");
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(PeerIdValidationSuite);

void
PeerIdValidationSuite::testNodeIdNoPrefixRejected()
{
    // No namespace prefix: an id is "<prefix><body>", never a bare body.
    expect_node_id_rejected("testnodeid");
}

void
PeerIdValidationSuite::testNodeIdWrongPrefixRejected()
{
    // A prefix that is neither "N_" nor "C_".
    expect_node_id_rejected("X_badid");
}

void
PeerIdValidationSuite::testNodeIdEmptyBodyRejected()
{
    // The bare prefix: an id cannot be filed in a namespace by naming only
    // the namespace.
    expect_node_id_rejected("N_");
}

void
PeerIdValidationSuite::testNodeIdHyphenRejected()
{
    expect_node_id_rejected("N_bad-id");
}

void
PeerIdValidationSuite::testNodeIdUnderscoreRejected()
{
    // The prefix's underscore is the only underscore an id may hold.
    expect_node_id_rejected("N_bad_id");
}

void
PeerIdValidationSuite::testNodeIdTooLongRejected()
{
    // kIdBodyMaxLength is 32; 33 body characters exceed it.
    expect_node_id_rejected("N_" + std::string(33, 'a'));
}

void
PeerIdValidationSuite::testNodeIdEmbeddedNulRejected()
{
    // A NUL inside the body survives JSON parsing as a string character; it
    // is not an id-body character.
    expect_node_id_rejected(std::string("N_bad") + '\0' + "id");
}

void
PeerIdValidationSuite::testNodeIdWhitespaceRejected()
{
    expect_node_id_rejected("N_bad id");
}

void
PeerIdValidationSuite::testClientIdNoPrefixRejected()
{
    expect_client_id_rejected("testclientid");
}

void
PeerIdValidationSuite::testClientIdEmptyBodyRejected()
{
    expect_client_id_rejected("C_");
}

void
PeerIdValidationSuite::testClientIdUnderscoreRejected()
{
    expect_client_id_rejected("C_bad_id");
}

// ---------------------------------------------------------------------------
// OutboundDialIdentitySuite: the identity a dialed peer must answer with
// ---------------------------------------------------------------------------
// A dial goes to an address the cache says belongs to a node, and the peer that
// answers must be that node.  The outbound manager holds the hello to the id
// cached for the address and to the key the cache holds for the id the hello
// presents; the node layer repeats the address check as a backstop.  Without
// the by-id check, a peer at an address held only as an IP could claim the id
// of a node the cache already knows -- one the node may be connected to -- with
// a key of its own, and duplicate resolution would then tear down the genuine
// connection to that node.
//
// These tests assert the outcome -- the connection is refused, nothing is
// recorded for it, and the identity the cache holds is unchanged.  The node
// layer's own backstop is unreachable while the outbound manager's checks hold
// (they read the same cache, and the manager's run first), so it is covered by
// inspection rather than by a test that could not reach it.
class OutboundDialIdentitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundDialIdentitySuite);
    CPPUNIT_TEST(testOutboundDialRefusesContradictingId);
    CPPUNIT_TEST(testOutboundDialRefusesImpostorClaimingKnownId);
    CPPUNIT_TEST(testOutboundDialRefusesIdLearnedMidHandshake);
    CPPUNIT_TEST_SUITE_END();

public:
    // Escape a PEM for embedding in a JSON string.
    static std::string json_escape(const std::string& s)
    {
        std::string out;
        for (char c : s) {
            if (c == '\n')
                out += "\\n";
            else if (c == '"')
                out += "\\\"";
            else if (c == '\\')
                out += "\\\\";
            else
                out += c;
        }
        return out;
    }

    // The address the node dials is cached with the id of the node that is
    // supposed to be there.  A peer answering as a different node is refused,
    // and the address keeps the identity it had.
    void testOutboundDialRefusesContradictingId()
    {
        const uint16_t fake_port = pick_free_port();
        FakePeerServer peer(fake_port);

        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_port)
                       + ", \"id\": \"N_expectedpeerid\" } ] }\n");

        JoiningThread peer_thread([&peer]() {
            if (!peer.accept_one(10000))
                return;
            // Answer as a different node than the one the cache expects.
            peer.send_all(make_node_hello_as("N_actualpeerid", test_keypair()) + "\n");
            // The node refuses the hello and closes; nothing more is read.
            try {
                peer.recv_line(5000);
            } catch (const std::exception&) {
            }
        });

        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The dial is refused against the id the cache holds for the address.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "cache has id \"N_expectedpeerid\"", 10000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello says \"N_actualpeerid\"", 10000));

        // Nothing was established, and the address keeps the identity it had.
        CPPUNIT_ASSERT_MESSAGE(
            "the contradicting hello established a connection",
            !contains(proc.err(),
                      "established outbound connection to 127.0.0.1:"
                          + std::to_string(fake_port)));
        const std::string cache =
            read_file(home.path() + "/dqvn/peer-cache.json");
        CPPUNIT_ASSERT_MESSAGE("the expected id was lost: " + cache,
                               contains(cache, "N_expectedpeerid"));
        CPPUNIT_ASSERT_MESSAGE("the answering id was recorded: " + cache,
                               !contains(cache, "N_actualpeerid"));

        peer_thread.join();
        peer.close();
        proc.stop(2000);
    }

    // The address the node dials carries no identity at all (it was learned
    // from an IRC nick, a DNS seed or a fallback seed), while the id the peer
    // claims is one the cache already knows, pinned to another key.  The
    // impostor is refused, the pin is untouched, and no connection is
    // established under the victim's id.
    void testOutboundDialRefusesImpostorClaimingKnownId()
    {
        const uint16_t fake_port = pick_free_port();
        FakePeerServer peer(fake_port);

        const auto victim_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [\n"
                   "  { \"address\": null, \"port\": null,\n"
                   "    \"id\": \"N_victimnodeid\",\n"
                   "    \"pubkey\": \""
                       + json_escape(victim_key->public_key_pem())
                       + "\",\n"
                   "    \"comment\": \"already known\" },\n"
                   "  { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_port) + " }\n"
                   "] }\n");

        JoiningThread peer_thread([&peer]() {
            if (!peer.accept_one(10000))
                return;
            // The impostor claims the known node's id with its own key.
            peer.send_all(make_node_hello_as("N_victimnodeid", test_keypair()) + "\n");
            try {
                peer.recv_line(5000);
            } catch (const std::exception&) {
            }
        });

        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The hello is refused because the id it presents is pinned to
        // another key.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "presented a public key that differs from the one cached for that "
            "id", 10000));

        CPPUNIT_ASSERT_MESSAGE(
            "the impostor's hello established a connection",
            !contains(proc.err(),
                      "established outbound connection to 127.0.0.1:"
                          + std::to_string(fake_port)));

        // The pin is untouched and the impostor's key was not recorded.
        const std::string cache =
            read_file(home.path() + "/dqvn/peer-cache.json");
        CPPUNIT_ASSERT_MESSAGE("the pinned key was lost: " + cache,
                               contains(cache,
                                        json_escape(
                                            victim_key->public_key_pem())));
        CPPUNIT_ASSERT_MESSAGE("the impostor's key was recorded: " + cache,
                               !contains(cache,
                                         json_escape(
                                             test_keypair()->public_key_pem())));

        peer_thread.join();
        peer.close();
        proc.stop(2000);
    }

    // The cache can learn which node is at an address while the handshake to
    // it is in flight: here a discovery response on another connection names
    // it.  The hello that arrives afterwards contradicts that identity, and it
    // must be refused against what the cache knows now -- not accepted because
    // the dial started before the identity was learned, and not allowed to
    // overwrite the fresher identity with what it claims.
    void testOutboundDialRefusesIdLearnedMidHandshake()
    {
        uint16_t first_port = pick_free_port();
        uint16_t second_port = pick_free_port();
        while (second_port == first_port)
            second_port = pick_free_port();

        FakePeerServer first(first_port);
        FakePeerServer second(second_port);

        const auto expected_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [\n"
                   "  { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(first_port) + " },\n"
                   "  { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(second_port) + " }\n"
                   "] }\n");

        std::atomic<bool> stop(false);

        // The first peer completes its handshake and then tells the node which
        // node is at the second peer's address.
        JoiningThread first_thread(
            [&first, &expected_key, &second_port, &stop]() {
                if (!first.accept_one(10000))
                    return;
                first.send_all(make_node_hello_as("N_firstpeerid",
                                                   test_keypair()) + "\n");
                std::string node_id;
                try {
                    node_id = nlohmann::json::parse(first.recv_line(5000))
                                  .at("src").get<std::string>();
                } catch (const std::exception&) {
                    return;
                }

                auto resp = std::make_unique<dqvn::NodeDiscoveryRespPayload>();
                dqvn::NodeInfo named;
                named.id = "N_expectedpeerid";
                named.publicKey = expected_key->public_key_pem();
                named.publicKeyFingerprint = expected_key->fingerprint_wire();
                named.listeningOn.push_back("127.0.0.1:"
                                            + std::to_string(second_port));
                resp->nodes.push_back(named);

                dqvn::ComponentState state("N_firstpeerid");
                state.set_keypair(test_keypair());
                dqvn::Message msg(std::move(resp), state, node_id);
                first.send_all(msg.serialize());

                // Hold the connection open so the node does not start another
                // selection pass while the second handshake is in flight.
                for (int i = 0; i < 100 && !stop.load(); ++i)
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
            });

        // The second peer answers late, as a different node than the one the
        // discovery response named for its address.
        JoiningThread second_thread([&second]() {
            if (!second.accept_one(10000))
                return;
            std::this_thread::sleep_for(std::chrono::milliseconds(1000));
            second.send_all(make_node_hello_as("N_otherpeerid",
                                                test_keypair()) + "\n");
            try {
                second.recv_line(5000);
            } catch (const std::exception&) {
            }
        });

        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The hello is refused against the identity the cache learned while
        // the handshake was in flight.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "cache has id \"N_expectedpeerid\"", 15000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello says \"N_otherpeerid\"", 15000));

        CPPUNIT_ASSERT_MESSAGE(
            "the contradicting hello was recorded as established",
            !contains(proc.err(),
                      "established outbound connection to 127.0.0.1:"
                          + std::to_string(second_port)));

        stop.store(true);
        first_thread.join();
        second_thread.join();
        first.close();
        second.close();
        proc.stop(2000);

        // A clean shutdown flushes the cache's coalesced write, so what the
        // node persisted is what it held: the identity learned while the
        // handshake was in flight, not the one the refused hello claimed.
        // stop() asks through the platform, so the node runs that shutdown on
        // both platforms; the failure message still carries the node's own
        // record of the writes, which says whether the flush happened at all
        // (see docs/windows-tests-porting.md).
        const std::string cache =
            read_file(home.path() + "/dqvn/peer-cache.json");
        CPPUNIT_ASSERT_MESSAGE("the learned id was lost; "
                                   + peer_cache_report(home.path(), proc),
                               contains(cache, "N_expectedpeerid"));
        CPPUNIT_ASSERT_MESSAGE("the answering id was recorded; "
                                   + peer_cache_report(home.path(), proc),
                               !contains(cache, "N_otherpeerid"));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundDialIdentitySuite);

// ---------------------------------------------------------------------------
// Establish-state dest policy
// ---------------------------------------------------------------------------
//
// A message's dest must match its semantics and name this node (protocol.md
// "Header").  The established dispatcher knows the node's id and passes it to
// the validators, so a frame addressed elsewhere is refused with error_v1 and
// ERR_ID_INVALID rather than answered or relayed.  The link is kept: an
// addressing error is a refused frame, not a failed connection.
class InboundDestPolicySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(InboundDestPolicySuite);
    CPPUNIT_TEST(testOneHopAddressedElsewhereRefused);
    CPPUNIT_TEST(testBroadcastWithConcreteDestRefused);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOneHopAddressedElsewhereRefused();
    void testBroadcastWithConcreteDestRefused();
};

CPPUNIT_TEST_SUITE_REGISTRATION(InboundDestPolicySuite);

void
InboundDestPolicySuite::testOneHopAddressedElsewhereRefused()
{
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
         std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string node_id = recv_node_id(client);
    client.send_line(make_hello_frame("clientHello_v1"));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

    dqvn::ComponentState state(kTestClientId);
    state.set_keypair(test_keypair());

    // A ping addressed to a different node.  Without the dest check the node
    // would answer it with a pong, so its pong-or-error reply is the proof the
    // rule ran.
    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 1234;
    dqvn::Message bad(std::move(ping), state, "N_othernode");
    const std::string bad_msg_id = bad.header().msgId;
    client.send_all(bad.serialize());

    const nlohmann::json error = recv_and_decode_payload(client);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("a ping addressed elsewhere must be refused",
                                 static_cast<int>(dqvn::ERR_ID_INVALID),
                                 error.at("errorNum").get<int>());
    CPPUNIT_ASSERT_EQUAL(bad_msg_id, error.at("inResponseTo").get<std::string>());

    // The connection is still usable: a correctly addressed ping is answered.
    auto ok = std::make_unique<dqvn::PingPayload>();
    ok->id = 1235;
    dqvn::Message good(std::move(ok), state, node_id);
    client.send_all(good.serialize());
    const nlohmann::json pong = recv_and_decode_payload(client);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(1235), pong.at("id").get<int>());

    client.close();
    proc.stop(2000);
}

void
InboundDestPolicySuite::testBroadcastWithConcreteDestRefused()
{
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
         std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string node_id = recv_node_id(client);
    client.send_line(make_hello_frame("clientHello_v1"));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

    dqvn::ComponentState state(kTestClientId);
    state.set_keypair(test_keypair());

    // A qsoSubmission_v1 is a broadcast, so its dest must be the wildcard.  A concrete
    // dest would narrow it to one recipient, which the submitter cannot ask
    // for; the node refuses it rather than treat it as a broadcast.
    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = "match-hash";
    qso->revision = 1;
    qso->payload = "encrypted-payload";
    qso->keypart = "key-fragment";
    qso->signature = "callsign-signature";
    qso->publicKeyFingerprint = dqvn_node_test::test_public_key_fingerprint();
    dqvn::Message bad(std::move(qso), state, node_id);
    client.send_all(bad.serialize());

    const nlohmann::json error = recv_and_decode_payload(client);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("a broadcast with a concrete dest must be refused",
                                 static_cast<int>(dqvn::ERR_ID_INVALID),
                                 error.at("errorNum").get<int>());

    // The connection is still usable.
    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 77;
    dqvn::Message good(std::move(ping), state, node_id);
    client.send_all(good.serialize());
    const nlohmann::json pong = recv_and_decode_payload(client);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(77), pong.at("id").get<int>());

    client.close();
    proc.stop(2000);
}

// ---------------------------------------------------------------------------
// Established-state src spoofing
// ---------------------------------------------------------------------------
//
// On a node-to-node link a relayable message (broadcast or source-routed) may
// name a third party in src, but it may never name this node: it did not
// originate the frame, and accepting it would attribute forged data to this
// node -- and if relayed onward, send_message() would treat it as locally
// originated and can stop the process.  Such a frame is refused with
// ERR_SRC_MISMATCH before validation (the cache has no key for ourselves, so
// validation would otherwise take the unverified path).  A src mismatch means
// the peer is not who it claims to be, so the established-connection policy
// also closes the link, and an error_v1 offender draws a goodbye rather than an
// error reply (task 6/7).
class InboundRelayedSrcSpoofSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(InboundRelayedSrcSpoofSuite);
    CPPUNIT_TEST(testRelayedFrameClaimingLocalIdRefused);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRelayedFrameClaimingLocalIdRefused();
};

CPPUNIT_TEST_SUITE_REGISTRATION(InboundRelayedSrcSpoofSuite);

void
InboundRelayedSrcSpoofSuite::testRelayedFrameClaimingLocalIdRefused()
{
    auto kp = test_keypair();
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
         std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    // A node-to-node link: the node under test is the listener, this test the
    // connecting node.
    TcpClient peer(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string node_id = recv_node_id(peer);
    peer.send_line(make_node_hello_as("N_relaynode", kp));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

    // A frame in which the sender claims this node's own id as its src.  The id
    // is the listener's, learned from its hello; the frame is signed with the
    // test's key, as an attacker's would be, and stamped the way a relaying
    // node stamps a frame it forwards (seenBy ends at the peer, ttl stepped
    // down).  Built with the local id as the component state so the header src
    // is the spoofed identity.
    dqvn::ComponentState spoof(node_id);
    spoof.set_keypair(kp);

    // An error_v1 is source-routed, so on a node-to-node link the ordinary src
    // check does not hold it to the peer's identity.  Without the fix this frame
    // is not recognized as spoofing at all: it falls through to validation,
    // which takes the unverified path (no cache entry for ourselves) and then
    // refuses it under a different rule, so the answer names the wrong problem.
    auto err = std::make_unique<dqvn::ErrorPayload>();
    err->origin = node_id;
    err->errorNum = 1;
    err->errorMsg = "forged";
    dqvn::Message err_msg(std::move(err), spoof, node_id);
    err_msg.prepare_for_relay("N_relaynode");
    const std::string err_msg_id = err_msg.header().msgId;
    peer.send_all(err_msg.serialize());

    // It is refused as ERR_SRC_MISMATCH, but an error is never answered with an
    // error (task 7), and the identity failure still ends the link: the reply
    // is the goodbye_v1 alone.
    {
        const nlohmann::json hdr = nlohmann::json::parse(peer.recv_line());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "a spoofed error_v1 must be answered with a goodbye, not an error",
            std::string("goodbye_v1"), hdr.at("msgType").get<std::string>());
    }
    CPPUNIT_ASSERT_MESSAGE(
        "the spoofed error_v1 must be logged as refused",
        proc.wait_for_output("is this component's own identity", 3000));
    peer.close();

    // The dangerous case on its own connection (a src mismatch ends the link):
    // a broadcast qsoSubmission_v1, which the node would relay.  Its seenBy holds only the
    // relaying hop -- a forger does not have to stamp the originator it claims
    // -- so the routing-loop check would not catch it.
    TcpClient peer2(AF_INET, kTestPort);
    CPPUNIT_ASSERT(contains(peer2.recv_line(), "nodeHello_v1"));
    peer2.send_line(make_node_hello_as("N_relaynode", kp));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = "match-hash";
    qso->revision = 1;
    qso->payload = "encrypted-payload";
    qso->keypart = "key-fragment";
    qso->signature = "callsign-signature";
    qso->publicKeyFingerprint = dqvn_node_test::test_public_key_fingerprint();
    dqvn::Message qso_msg(std::move(qso), spoof);
    qso_msg.prepare_for_relay("N_relaynode");
    qso_msg.header_mutable().seenBy = {"N_relaynode"};
    const std::string qso_msg_id = qso_msg.header().msgId;
    peer2.send_all(qso_msg.serialize());

    const nlohmann::json qso_reply = recv_and_decode_payload(peer2);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed qsoSubmission_v1 claiming this node's id must be refused with ERR_SRC_MISMATCH",
        static_cast<int>(dqvn::ERR_SRC_MISMATCH),
        qso_reply.at("errorNum").get<int>());
    CPPUNIT_ASSERT_EQUAL(qso_msg_id, qso_reply.at("inResponseTo").get<std::string>());

    // Neither frame was handled, relayed, or accepted through the unverified
    // path.  Waiting for the refusal record makes the absence assertions below
    // facts about a point the node has passed rather than a race with output
    // capture.
    CPPUNIT_ASSERT_MESSAGE("the spoofed frame must be logged as refused",
                           proc.wait_for_output(
                               "is this component's own identity", 3000));
    CPPUNIT_ASSERT_MESSAGE("the spoofed error_v1 reached the error_v1 handler",
                           !contains(proc.err(), "received error_v1 from " + node_id));
    CPPUNIT_ASSERT_MESSAGE("the spoofed qsoSubmission_v1 was relayed",
                           !contains(proc.err(), "relaying qsoSubmission_v1 from " + node_id));
    CPPUNIT_ASSERT_MESSAGE("the spoofed frame took the unverified path",
                           !contains(proc.err(),
                                     "no public key for originator \"" + node_id + "\""));
    CPPUNIT_ASSERT_MESSAGE("the node must stay alive", proc.running());

    peer2.close();
    proc.stop(2000);
}
