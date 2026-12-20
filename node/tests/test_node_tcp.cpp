// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The node's TCP listener and wire protocol: the connections it accepts
// and logs, and the error_v1/goodbye_v1 it answers with when a frame
// fails parsing, validation, or routing.

#include "test_node_common.h"

#include <ProtocolErrors.h>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    // A well-formed qsoSubmission_v1 frame as a node-to-node hop carries it: a
    // broadcast message, so relayable rather than one-hop and not held to the
    // identity of the peer it arrives from, signed by its originator, and
    // stamped by the relaying node `relay_id` the way a node stamps a message
    // it forwards (TTL decremented, seenBy extended).
    std::string make_relayed_qso_frame(
        const std::string& relay_id,
        const std::string& originator_id,
        const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_kp,
        std::string* msg_id_out = nullptr)
    {
        dqvn::ComponentState origin(originator_id);
        origin.set_keypair(signing_kp);
        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash = "match-hash";
        qso->revision = 1;
        qso->payload = "payload";
        qso->keypart = "keypart";
        qso->signature = "callsign-signature";
        qso->publicKeyFingerprint = dqvn_node_test::test_public_key_fingerprint();
        dqvn::Message msg(std::move(qso), origin);
        msg.prepare_for_relay(relay_id);
        if (msg_id_out)
            *msg_id_out = msg.header().msgId;
        return msg.serialize();
    }

    // Read one frame from `peer`, assert it is the routed error_v1 T47d owes
    // the originator of a refused relayed frame, and return its decoded payload.
    nlohmann::json
    recv_routed_error(TcpClient& peer,
                      const std::string& originator_id,
                      const std::string& relay_id,
                      const std::string& expected_msg_id)
    {
        const std::string line = peer.recv_line(3000);
        const nlohmann::json hdr = nlohmann::json::parse(line);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(originator_id,
                             hdr.at("dest").get<std::string>());
        const std::vector<std::string> expected_route = {relay_id,
                                                         originator_id};
        CPPUNIT_ASSERT(hdr.at("sourceRoute").get<std::vector<std::string>>()
                       == expected_route);
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT_EQUAL(expected_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        return payload;
    }
}

// Suite for the node's TCP listener (on a dynamically selected port): the node
// accepts IPv4 and IPv6 connections, logs each connection and disconnection at
// info with the peer's origin, and discards all inbound data (logging the
// amount received at debug).  These tests connect to the live foreground node
// and check its console log.  The connection tests use the same port the node
// binds.
class TcpSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(TcpSuite);
    CPPUNIT_TEST(testIpv4ConnectionLogged);
    CPPUNIT_TEST(testIpv6ConnectionLogged);
    CPPUNIT_TEST(testDataDiscardedAndCounted);
    CPPUNIT_TEST(testDisconnectLogged);
    CPPUNIT_TEST(testSecondNodeCannotBindSamePort);
    CPPUNIT_TEST(testMalformedJsonSendsErrorV1);
    CPPUNIT_TEST(testMissingHeaderSendsErrorV1);
    CPPUNIT_TEST(testSubscribeReqResp);
    CPPUNIT_TEST(testSyncRequestIsAnsweredByNodeHandler);
    CPPUNIT_TEST(testBadPayloadEncodingSendsErrorV1);
    CPPUNIT_TEST(testUnknownMsgTypeInDeserializeSendsErrorV1);
    CPPUNIT_TEST(testSrcDestLoopbackSendsErrorV1);
    CPPUNIT_TEST(testSrcMismatchSendsErrorV1);
    CPPUNIT_TEST(testNodeToNodeSrcCheckAppliesToOneHopOnly);
    CPPUNIT_TEST(testRelayedMessageVerifiedAgainstOriginatorKey);
    CPPUNIT_TEST(testClientCannotClaimANodeIdOrShadowItsKey);
    CPPUNIT_TEST(testErrorV1IsNotAnsweredWithErrorV1);
    CPPUNIT_TEST(testStalledPeerIsClosedAfterQueueFills);
    CPPUNIT_TEST(testTtlNonPositiveSendsErrorV1);
    CPPUNIT_TEST(testIssuedAtNonPositiveSendsErrorV1);
    CPPUNIT_TEST(testExpiresAtInvalidSendsErrorV1);
    CPPUNIT_TEST(testClockSkewExceededSendsErrorV1);
    CPPUNIT_TEST(testNonceMissingSendsErrorV1);
    CPPUNIT_TEST(testNonUtf8FrameSendsErrorV1);
    CPPUNIT_TEST(testSignatureMismatchSendsErrorV1);
    CPPUNIT_TEST(testPayloadInvalidSendsErrorV1);
    CPPUNIT_TEST(testDuplicateMessageIdSendsErrorV1);
    CPPUNIT_TEST(testReplayedNonceSendsErrorV1);
    CPPUNIT_TEST(testSeenByMismatchSendsErrorV1);
    CPPUNIT_TEST(testFramingErrorSendsGoodbyeV1);
    CPPUNIT_TEST(testSignalShutdownSendsGoodbyeV1);
    CPPUNIT_TEST(testPingPong);
    CPPUNIT_TEST(testEmptyDiscoveryResponseIsValid);
    CPPUNIT_TEST_SUITE_END();

public:
    void testIpv4ConnectionLogged()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        proc.stop(2000);
    }

    void testIpv6ConnectionLogged()
    {
        if (!ipv6_loopback_available()) {
            // The host has no IPv6; the node (correctly) fell back to an
            // IPv4-only listener, so there is nothing to connect to.
            dqvn_test::skip("no IPv6 loopback on this host");
            return;
        }
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET6, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        proc.stop(2000);
    }

    void testDataDiscardedAndCounted()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        client.send_all(std::string(4096, 'x'));
        CPPUNIT_ASSERT(proc.running());
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        proc.stop(2000);
    }

    void testDisconnectLogged()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        proc.stop(2000);
    }

    void testSecondNodeCannotBindSamePort()
    {
        // A second node on the same port must fail to bind: the first node
        // owns the listener exclusively (SO_REUSEADDR on POSIX, which still
        // refuses two active listeners on the same address:port, and
        // SO_EXCLUSIVEADDRUSE on Windows).  Wait for the first listener to be
        // up before spawning the second, so the failure is deterministic.
        //
        // The second node is given a configuration directory of its own, which
        // is what keeps this a test of the port: a second node on the *same*
        // home would fail earlier, on the submission store's single-writer
        // `writer.lock` (docs/hash-storage.md 19.1), and that refusal is a case
        // of its own in test_node_store_cli.cpp.
        TempConfigHome home;
        NodeProcess first = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(first.wait_for_output(" port " + std::to_string(kTestPort),
                                             3000));
        TempConfigHome other_home;
        const CommandResult second = run_node_with_config_home(
            {"--foreground", "--logstderr", "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            other_home.path());
        CPPUNIT_ASSERT_EQUAL(1, second.exit_code);
        // The second node failed while binding, which its own message names.
        // What the kernel's text says about why is deliberately not asserted:
        // POSIX reports "Address already in use" while Windows reports
        // Winsock's own sentence for the same condition, in the OS's language,
        // so a test pinned to either wording fails on the other platform.  The
        // captured output is carried in the failure message instead.
        CPPUNIT_ASSERT_MESSAGE("second node said: " + second.err,
                               contains(second.err, "bind"));
        // What the failure means is that the port is still the first node's:
        // it kept its listener, and still accepts a connection.
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(first.wait_for_output(": accepted", 3000));
        client.close();
        first.stop(2000);
    }

    void testMalformedJsonSendsErrorV1()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Send a malformed JSON frame (not valid JSON).
        client.send_line("{invalid");

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));

        CPPUNIT_ASSERT(payload.at("inResponseTo").is_null());
        // The outer frame did not parse: ERR_BAD_FRAME (7), not a payload
        // error (task 22).
        CPPUNIT_ASSERT_EQUAL(7, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "cannot parse frame"));

        client.close();
        proc.stop(2000);
    }

    void testMissingHeaderSendsErrorV1()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Send a valid JSON object that is missing required header fields.
        client.send_line("{\"msgId\":\"t1\",\"msgType\":\"ping_v1\"}");

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));

        // inResponseTo must be "t1" because the msgId was present in the
        // JSON frame and is extractable even though header validation failed.
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(std::string("t1"),
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(4, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "Required header field is missing"));

        client.close();
        proc.stop(2000);
    }

    void testSubscribeReqResp()
    {
        // Send a valid, properly signed subscribeReq_v1 addressed to the node
        // (one-hop; the destination is the node's id from its greeting).
        // The node records the subscription and answers with a
        // subscribeResp_v1 echoing the confirmed callsign list.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.  Its src is the node's id,
        // which is the destination a one-hop subscribeReq_v1 must name.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        const ::std::string node_id =
            ::nlohmann::json::parse(hello).at("src").get<::std::string>();

        // Use the shared test keypair so the TOFU check succeeds and the
        // subsequent subscribeReq_v1 message is properly signed.
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> shared_kp
            = test_keypair();

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1", shared_kp));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Build a properly signed subscribeReq_v1 message and verify the
        // node handles it by returning subscribeResp_v1 with the confirmed
        // subscription list.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(shared_kp);

        auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
        sub->callsigns.push_back("K2CR");
        sub->after = 0;
        // One-hop: addressed to the node, not to the broadcast wildcard.
        dqvn::Message msg(std::move(sub), state, node_id);
        CPPUNIT_ASSERT(msg.header().dest != "*");
        const std::string wire = msg.serialize();

        // Send the subscribeReq_v1 frame (serialize already appends '\n').
        client.send_all(wire);

        // Read the subscribeResp_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("subscribeResp_v1"),
                             hdr.at("msgType").get<std::string>());

        // Verify the subscription list is echoed back.
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(payload.contains("callsigns"));
        CPPUNIT_ASSERT_EQUAL(static_cast<::std::size_t>(1),
                             payload.at("callsigns").size());
        CPPUNIT_ASSERT_EQUAL(std::string("K2CR"),
                             payload.at("callsigns").at(0).get<std::string>());

        client.close();
        proc.stop(2000);
    }

    void testSyncRequestIsAnsweredByNodeHandler()
    {
        // The node installs an application-message handler for the connections
        // it accepts (gh issue #36, T43), and the sync responder (T32) answers
        // a submissionsSyncReq_v1 probe from a node peer with a
        // submissionsSyncResp_v1 over the same connection.  The by-kind rules
        // (gh issue #48, T46) admit a sync frame on a node-to-node connection,
        // which is what this is; the client-connection refusal is
        // test_node_client_cache.cpp::testClientConnectionSyncRequestRefused.
        auto kp = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient node(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = node.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        const ::std::string node_id =
            ::nlohmann::json::parse(hello).at("src").get<::std::string>();

        // A node peer: the sync pair is valid on a node-to-node connection, so
        // the connection does not refuse it and it reaches the node's handler.
        node.send_line(make_node_hello_as("N_syncpeer", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // The node's sync driver (T33) sends its own probe on connect; drain
        // it so the frame read below is the answer to our request.
        const ::nlohmann::json initial =
            ::nlohmann::json::parse(node.recv_line_raw(3000));
        CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncReq_v1"),
                             initial.at("msgType").get<::std::string>());

        dqvn::ComponentState peer("N_syncpeer");
        peer.set_keypair(kp);

        // A probe for the all-nodes shard: an empty bitmask (depth 0), with a
        // 32-byte root hash.  The empty store's root is not the all-zero hash,
        // so the answer is a probe response reporting that the roots differ.
        auto req = std::make_unique<dqvn::SubmissionsSyncReqPayload>();
        req->syncType = "probe";
        req->shardBitmask = 0;
        req->shardValue = 0;
        req->rootEpoch = 1;
        req->rootHash = dqvn::Base64::encode_urlsafe(
            std::vector<uint8_t>(32, 0));
        req->treeSizeRecords = 0;

        // One hop, addressed to the node: a sync request is never relayed.
        dqvn::Message msg(std::move(req), peer, node_id);
        node.send_all(msg.serialize());

        const ::nlohmann::json hdr = ::nlohmann::json::parse(node.recv_line());
        CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"),
                             hdr.at("msgType").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(node_id, hdr.at("src").get<::std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("N_syncpeer"),
                             hdr.at("dest").get<::std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const ::nlohmann::json payload =
            ::nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT_EQUAL(std::string("probe"),
                             payload.at("syncType").get<::std::string>());
        CPPUNIT_ASSERT(!payload.at("inSync").get<bool>());
        CPPUNIT_ASSERT_EQUAL(0, payload.at("shardBitmask").get<int>());
        CPPUNIT_ASSERT_EQUAL(0, payload.at("shardValue").get<int>());
        CPPUNIT_ASSERT_EQUAL(std::size_t(32),
                             dqvn::Base64::decode(
                                 payload.at("rootHash").get<::std::string>()).size());

        node.close();
        proc.stop(2000);
    }

    void testBadPayloadEncodingSendsErrorV1()
    {
        // Send valid JSON with all required header fields but invalid
        // base64 in the "payload" field.  The deserializer catches the
        // Base64 decode failure and throws ERR_BAD_PAYLOAD_ENCODING (2).
        // Since no message was fully parsed, inResponseTo must be null.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Send a message with all required header fields but an invalid
        // base64 payload.  msgType must be one that payload_factory knows
        // so the error is caught at Base64 decode, not at payload_factory.
        client.send_line(
            "{\"msgId\":\"t1\",\"msgType\":\"ping_v1\",\"src\":\"x\","
            "\"dest\":\"*\",\"issuedAt\":1000,\"nonce\":\"AAAA\",\"ttl\":1,"
            "\"payload\":\"!!!bad-base64!!!\",\"signature\":\"AAAA\"}");

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));

        // inResponseTo must be "t1" because the msgId was present in the
        // JSON frame and the header was fully parsed before Base64 decode
        // failed, so it is extractable from the raw frame.
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(std::string("t1"),
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(2, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "Payload is not valid base64"));

        client.close();
        proc.stop(2000);
    }

    void testUnknownMsgTypeInDeserializeSendsErrorV1()
    {
        // Send a JSON frame whose msgType is not in the payload_factory
        // switch (bogus_v1).  Since the msgType is unknown, deserialize
        // throws ERR_UNKNOWN_MSG_TYPE before the payload is decoded, so
        // no msgId is available and inResponseTo must be null.  This is
        // distinct from testSubscribeReqResp, where a known
        // msgType (subscribeReq_v1) passes deserialize and the error is sent
        // from the established dispatch else branch WITH the parsed msgId.
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Send a message whose msgType is not in payload_factory.  All
        // required header fields are present so the header is parsed;
        // the failure occurs at payload_factory("bogus_v1").
        client.send_line(
            "{\"msgId\":\"t1\",\"msgType\":\"bogus_v1\",\"src\":\"x\","
            "\"dest\":\"*\",\"issuedAt\":1000,\"nonce\":\"AAAA\",\"ttl\":1,"
            "\"payload\":\"e30=\",\"signature\":\"AAAA\"}");

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));

        // inResponseTo must be "t1" because the msgId was present in the
        // JSON frame and the header parsed successfully before
        // payload_factory rejected the unknown msgType.
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(std::string("t1"),
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(1, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "Unknown message type"));

        client.close();
        proc.stop(2000);
    }

    void testSrcDestLoopbackSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, then modify the serialized JSON so
        // that dest equals src (the connection's own id, non-"*") for
        // ERR_SRC_DEST_LOOPBACK (100).  src has to stay the identity the
        // connection established, or ERR_SRC_MISMATCH would be reported
        // first.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["dest"] = kTestClientId;
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(100, payload.at("errorNum").get<int>());
        client.close();
        proc.stop(2000);
    }

    void testSrcMismatchSendsErrorV1()
    {
        // A peer signs with the key it presented in its hello, and the
        // signature covers the src field, so a message claiming to originate
        // from someone else would verify if it were not rejected outright.
        // A generic message and a subscribeReq_v1 claiming another client's
        // id are both refused: the subscription index is keyed by src, so
        // accepting the latter would let one peer subscribe on another's
        // behalf.
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // A ping_v1 signed with this connection's key, but claiming a
        // different originator.  A src mismatch (109) means the peer is not
        // who it claims to be, so the established-connection policy closes the
        // link: each case below needs its own connection.
        auto expect_src_mismatch =
            [&](const std::string& what, const dqvn::Message& m)
            {
                TcpClient client(AF_INET, kTestPort);
                const std::string h = client.recv_line();
                CPPUNIT_ASSERT(contains(h, "nodeHello_v1"));
                client.send_line(make_hello_frame("clientHello_v1", kp));
                // TCP ordering means the node reads the hello before the frame
                // sent behind it, so the reply below is the frame's.
                client.send_all(m.serialize());

                const nlohmann::json hdr =
                    nlohmann::json::parse(client.recv_line());
                CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                     hdr.at("msgType").get<std::string>());
                const std::vector<uint8_t> raw =
                    dqvn::Base64::decode(hdr.at("payload").get<std::string>());
                const nlohmann::json payload =
                    nlohmann::json::parse(std::string(raw.begin(), raw.end()));
                CPPUNIT_ASSERT_EQUAL_MESSAGE(what, 109,
                                             payload.at("errorNum").get<int>());
                CPPUNIT_ASSERT_EQUAL(m.header().msgId,
                                     payload.at("inResponseTo").get<std::string>());
                client.close();
            };

        {
            dqvn::ComponentState impostor("C_someotherclientid");
            impostor.set_keypair(kp);
            auto ping = std::make_unique<dqvn::PingPayload>();
            ping->id = 7;
            const dqvn::Message ping_msg(std::move(ping), impostor);
            expect_src_mismatch("a ping claiming another originator", ping_msg);
        }

        // The mismatch is logged, and the ping was not answered.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "is not the peer on this connection", 2000));

        // The same for a subscribeReq_v1 claiming another client's identity:
        // refused, and no subscription is registered for it.
        {
            dqvn::ComponentState victim("C_victimclientid");
            victim.set_keypair(kp);
            auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
            sub->callsigns.push_back("K2CR");
            sub->after = 0;
            const dqvn::Message sub_msg(std::move(sub), victim);
            expect_src_mismatch("a subscribeReq_v1 claiming another client",
                                sub_msg);
        }
        CPPUNIT_ASSERT(!contains(proc.err(), "subscribed to"));
        CPPUNIT_ASSERT(!contains(proc.err(), "is not the connected client"));

        // A connection with a client is never a relay path, so the check
        // holds for every message, not only one-hop ones: a source-routed
        // error_v1 (not one-hop) claiming another node is refused too.  It is
        // an error_v1, though, and an error is never answered with an error
        // (task 7): the identity failure still ends the link, so the peer gets
        // the goodbye_v1 and no error_v1.
        {
            dqvn::ComponentState foreign_node("N_someothernodeid");
            foreign_node.set_keypair(kp);
            auto err = std::make_unique<dqvn::ErrorPayload>();
            err->origin = "N_someothernodeid";
            err->errorNum = 1;
            err->errorMsg = "test";
            const dqvn::Message err_msg(std::move(err), foreign_node);

            TcpClient client(AF_INET, kTestPort);
            const std::string h = client.recv_line();
            CPPUNIT_ASSERT(contains(h, "nodeHello_v1"));
            client.send_line(make_hello_frame("clientHello_v1", kp));
            client.send_all(err_msg.serialize());

            const nlohmann::json hdr =
                nlohmann::json::parse(client.recv_line());
            CPPUNIT_ASSERT_EQUAL_MESSAGE(
                "a failing error_v1 is answered with a goodbye, not an error",
                std::string("goodbye_v1"), hdr.at("msgType").get<std::string>());
            client.close();
        }

        proc.stop(2000);
    }

    void testNodeToNodeSrcCheckAppliesToOneHopOnly()
    {
        // A node-to-node link carries messages relayed from a third party,
        // whose src names the originator rather than the relaying node, so
        // only one-hop messages are held to the peer's identity there.  A
        // relayable message is not refused for its src; it still has to pass
        // signature verification, which today uses this peer's key and so
        // rejects a message signed by its originator.
        auto kp = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient node(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = node.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        node.send_line(make_node_hello_as("N_relaynode", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // One-hop, foreign src: refused.  Under the established-connection
        // policy a src mismatch (109) means the peer is not who it claims to
        // be, so the node answers error_v1 and closes the link; the relayable
        // case below therefore needs its own connection.
        dqvn::ComponentState impostor("C_someotherclientid");
        impostor.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 7;
        dqvn::Message ping_msg(std::move(ping), impostor);
        node.send_all(ping_msg.serialize());
        {
            const nlohmann::json hdr =
                nlohmann::json::parse(node.recv_line());
            CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                 hdr.at("msgType").get<std::string>());
            const std::vector<uint8_t> raw =
                dqvn::Base64::decode(hdr.at("payload").get<std::string>());
            const nlohmann::json payload =
                nlohmann::json::parse(std::string(raw.begin(), raw.end()));
            CPPUNIT_ASSERT_EQUAL(109, payload.at("errorNum").get<int>());
        }
        node.close();

        TcpClient node2(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        hello = node2.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        node2.send_line(make_node_hello_as("N_relaynode", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Relayable (broadcast, not one-hop), foreign src, signed by the
        // originator as a relayed message would be: not refused for its src.
        // The originator's key is unknown here, so the message is accepted
        // unverified and processed -- relayed on, which the node logs.  An
        // error_v1 answer is deliberately not expected: an error is never
        // answered with an error.
        auto originator_kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        node2.send_all(make_relayed_qso_frame(
            "N_relaynode", "N_originatornodeid", originator_kp));
        CPPUNIT_ASSERT_MESSAGE(
            "a relayed message should not be refused for its src on a "
            "node-to-node link",
            proc.wait_for_output("relaying qsoSubmission_v1 from N_originatornodeid",
                                 2000));

        node2.close();
        proc.stop(2000);
    }

    // A peer that stops reading (and stops answering pings) fills the write
    // queue for its connection.  Frames that do not fit are discarded and
    // counted, and the connection is still closed: the keepalive ping is never
    // answered, the pong timeout fires, and the socket is torn down.  Closing a
    // connection that is functionally dead, or half-open, matters more than
    // delivering the frames queued behind it.
    void testStalledPeerIsClosedAfterQueueFills()
    {
        // One cached peer, described at length, so a single discovery response
        // is large enough to fill a socket buffer.  The peer is a fake that
        // completes the handshake and then goes quiet: the node's outbound
        // connection to it stays up, so the peer cache is never exhausted.
        const uint16_t fake_port = pick_free_port();
        FakePeerServer peer(fake_port);

        // The cached key must be the one the fake peer presents, or the node
        // rejects its own outbound connection to it.
        std::string pem_json;
        for (char c : test_keypair()->public_key_pem()) {
            if (c == '\n')
                pem_json += "\\n";
            else if (c == '"')
                pem_json += "\\\"";
            else
                pem_json += c;
        }

        std::string cache_json =
            "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
            + std::to_string(fake_port)
            + ", \"comment\": \"" + std::string(40000, 'c')
            + "\", \"pubkey\": \"" + pem_json + "\" } ] }\n";

        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json", cache_json);

        // A small write queue, and keepalive timeouts short enough to test.
        const std::string config_path = home.path() + "/stalled-config.jsonc";
        write_file(config_path,
                   "{ \"node\": { \"advertiseAddr\": [ \"203.0.113.9:16230\" ],\n"
                   "            \"writeQueueMaxBytes\": 65536,\n"
                   "            \"writeQueueMaxFrames\": 4,\n"
                   "            \"idlePingInterval\": 1,\n"
                   "            \"pongTimeout\": 1 } }\n");

        std::atomic<bool> stop_peer(false);
        JoiningThread peer_thread([&peer, &stop_peer]() {
            if (!peer.accept_one(10000))
                return;
            peer.send_all(make_node_hello_as("N_fakepeerid", test_keypair()) + "\n");
            try {
                peer.recv_line(5000);
            } catch (const std::exception&) {
                return;
            }
            // Hold the connection open, but answer nothing.  Bounded so a
            // failed assertion (which unwinds into the joiner below) cannot
            // leave this thread running forever.
            for (int i = 0; i < 300 && !stop_peer.load(); ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
        });

        // No --debug here: the flood logs a line per request and per frame,
        // and a full stderr pipe blocks the node's event loop, which delays
        // the keepalive timers this test is about.
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        TcpClient client(AF_INET, kTestPort);
        const std::string node_id = recv_node_id(client);
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Ask for discovery responses and then read none of them: enough of
        // them to fill the socket buffers on both sides, so the frames after
        // that have to queue.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(test_keypair());
        for (int i = 0; i < 200; ++i) {
            auto req = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            req->reqCount = 32;
            dqvn::Message msg(std::move(req), state, node_id);
            client.send_all(msg.serialize());
        }

        // The queue fills and the frames that do not fit are discarded...
        CPPUNIT_ASSERT(proc.wait_for_output("discarding a frame", 10000));

        // ...and the peer that never answers a ping is given up on: the pong
        // timeout fires, the connection closes, and the discards are reported
        // as part of closing it.
        CPPUNIT_ASSERT(proc.wait_for_output("pong timeout, closing", 25000));
        CPPUNIT_ASSERT(proc.wait_for_output(": closed", 5000));
        CPPUNIT_ASSERT(proc.wait_for_output("frames discarded", 5000));

        client.close();
        stop_peer.store(true);
        peer_thread.join();
        peer.close();
        proc.stop(2000);
    }

    void testRelayedMessageVerifiedAgainstOriginatorKey()
    {
        // A message relayed onto a node-to-node link is verified with the key
        // of its originator.  The node knows a client's key once that client
        // has connected (TOFU) and a node's key from its peer cache; an
        // originator it has never learned cannot be verified at all, so the
        // message is accepted on the relaying node's word.
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 8, 8);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // A client connects, so the node learns its key, then leaves.
        auto client_kp = test_keypair();
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));
            client.send_line(make_hello_frame("clientHello_v1", client_kp));
            CPPUNIT_ASSERT(proc.wait_for_output(
                "hello_wait -> established (clientHello_v1", 3000));
        }

        // Wait for the node's own record of the close rather than a fixed
        // delay, so the relay connection does not overlap it.
        CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

        // A node-to-node connection, which relays messages to us.
        auto relay_kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        TcpClient relay(AF_INET, kTestPort);
        CPPUNIT_ASSERT(contains(relay.recv_line(), "nodeHello_v1"));
        relay.send_line(make_node_hello_as("N_relaynode", relay_kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1", 3000));

        // Relay a qsoSubmission_v1 claiming `originator_id` and signed with
        // `signing_kp`.  A broadcast message is relayable rather than one-hop,
        // so the node takes it from the relaying peer on that peer's word; an
        // accepted one is relayed on, which the node logs.
        auto relay_qso =
            [&](const std::string& originator_id,
                const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_kp,
                std::string* msg_id_out)
            {
                relay.send_all(make_relayed_qso_frame(
                    "N_relaynode", originator_id, signing_kp, msg_id_out));
            };

        auto other_kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

        // Signed by the originator whose key the node learned at clientHello:
        // it verifies, and the message is processed (and so relayed on).  The
        // test payload is not a valid submission shape, so the node's handler
        // refuses it and sends error_v1 back to that originator along the
        // return route.
        std::string client_qso_id;
        relay_qso(kTestClientId, client_kp, &client_qso_id);
        CPPUNIT_ASSERT_MESSAGE(
            "a relayed message signed by its known originator should verify",
            proc.wait_for_output(
                std::string("relaying qsoSubmission_v1 from ") + kTestClientId, 2000));
        {
            const nlohmann::json err = recv_routed_error(
                relay, kTestClientId, "N_relaynode", client_qso_id);
            CPPUNIT_ASSERT_EQUAL(
                static_cast<int>(dqvn::ERR_SUBMISSION_BAD_FORMAT),
                err.at("errorNum").get<int>());
        }

        // Originator never seen: nothing to verify against, so it is accepted
        // and the condition is logged.  Its malformed payload is refused by
        // the submission handler, again answered to the originator.
        std::string unseen_qso_id;
        relay_qso("C_neverseenclientid", other_kp, &unseen_qso_id);
        CPPUNIT_ASSERT(proc.wait_for_output(
            "no public key for originator \"C_neverseenclientid\"", 2000));
        CPPUNIT_ASSERT_MESSAGE(
            "a relayed message from an unknown originator should be accepted",
            proc.wait_for_output("relaying qsoSubmission_v1 from C_neverseenclientid",
                                 2000));
        {
            const nlohmann::json err = recv_routed_error(
                relay, "C_neverseenclientid", "N_relaynode", unseen_qso_id);
            CPPUNIT_ASSERT_EQUAL(
                static_cast<int>(dqvn::ERR_SUBMISSION_BAD_FORMAT),
                err.at("errorNum").get<int>());
        }

        // Claiming a known originator but signed by another key: dropped.  The
        // relaying peer is not at fault, so the link is kept and the peer is
        // not addressed by the error; the originator is told along the return
        // route reversed from seenBy (T47d).
        std::string refused_id;
        relay_qso(kTestClientId, other_kp, &refused_id);
        CPPUNIT_ASSERT_MESSAGE(
            "a relayed message signed by anyone but its originator is dropped",
            proc.wait_for_output("dropping relayed qsoSubmission_v1", 2000));
        const nlohmann::json err =
            recv_routed_error(relay, kTestClientId, "N_relaynode", refused_id);
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SIGNATURE_MISMATCH),
                             err.at("errorNum").get<int>());

        // The link survived the drop: another relayable message is processed.
        relay_qso("C_afterreject", other_kp, nullptr);
        CPPUNIT_ASSERT_MESSAGE(
            "the link must stay usable after a dropped relayed message",
            proc.wait_for_output("relaying qsoSubmission_v1 from C_afterreject", 2000));

        relay.close();
        proc.stop(2000);
    }

    // An id is namespaced by the kind of component it names: "N_" for a node,
    // "C_" for a client.  A client cannot claim a known node's id, so it
    // cannot shadow that node's cached key: the clientHello is refused, the
    // peer cache's key for the node still stands, the genuine node's relayed
    // messages verify, and messages forged in the node's name are refused.
    void testClientCannotClaimANodeIdOrShadowItsKey()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 8, 8);

        // The node already knows a peer node's key, as a discovery response
        // leaves it: an identity-only record with no address to dial.
        auto peer_kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        write_identity_peer_cache(home.path(), "N_peernodea",
                                  peer_kp->public_key_pem(), "peer node");

        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // A client claims that node's id, with a key of its own.  The node
        // refuses the hello in silence -- the id is a valid node id, so the
        // refusal is logged as a type mismatch and the connection is closed
        // without an error_v1 or goodbye_v1.  Nothing is pinned to the node's
        // id.  The close is waited for rather than assumed with a fixed delay,
        // so the relay link below does not open over a connection the node
        // still has.
        auto attacker_kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));
            client.send_line(make_client_hello_as("N_peernodea", attacker_kp));
            expect_silent_close(client, proc, "names a node, not a client");
        }

        // The relay hop: a node-to-node connection, which is what carries a
        // message attributed to a third-party originator.
        auto relay_kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        TcpClient relay(AF_INET, kTestPort);
        CPPUNIT_ASSERT(contains(relay.recv_line(), "nodeHello_v1"));
        relay.send_line(make_node_hello_as("N_relaynode", relay_kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1", 3000));

        // The genuine node's message, signed by the key the node has cached
        // for that node: it verifies and is relayed on.  Its malformed
        // submission payload is refused by the handler, which answers the
        // originator along the return route.
        std::string genuine_id;
        relay.send_all(make_relayed_qso_frame("N_relaynode", "N_peernodea",
                                              peer_kp, &genuine_id));
        CPPUNIT_ASSERT_MESSAGE(
            "the genuine node's own message should verify and be relayed",
            proc.wait_for_output("relaying qsoSubmission_v1 from N_peernodea", 2000));
        {
            const nlohmann::json err = recv_routed_error(
                relay, "N_peernodea", "N_relaynode", genuine_id);
            CPPUNIT_ASSERT_EQUAL(
                static_cast<int>(dqvn::ERR_SUBMISSION_BAD_FORMAT),
                err.at("errorNum").get<int>());
        }

        // A message claiming that node's id but signed by the claimant's key is
        // dropped: the peer cache's key for the node is still the genuine one.
        // The error goes to the originator along the return route, not to the
        // relaying peer (T47d).
        std::string refused_id;
        relay.send_all(make_relayed_qso_frame("N_relaynode", "N_peernodea",
                                              attacker_kp, &refused_id));
        CPPUNIT_ASSERT_MESSAGE(
            "a message forged in the node's name must be dropped",
            proc.wait_for_output("dropping relayed qsoSubmission_v1", 2000));
        const nlohmann::json err =
            recv_routed_error(relay, "N_peernodea", "N_relaynode", refused_id);
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SIGNATURE_MISMATCH),
                             err.at("errorNum").get<int>());

        // The link survived: the genuine node's next message still verifies.
        relay.send_all(make_relayed_qso_frame("N_relaynode", "N_peernodea",
                                              peer_kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "relaying qsoSubmission_v1 from N_peernodea", 2000));

        relay.close();
        proc.stop(2000);
    }

    void testErrorV1IsNotAnsweredWithErrorV1()
    {
        // An error_v1 is a reply, not a request.  Answering it with an
        // error_v1 of our own leaves two nodes exchanging errors for as long
        // as the connection lasts: every reply is a fresh, correctly signed
        // message with a current issue time, so no clock skew or replay check
        // stops it.  The node logs the error it received and sends nothing
        // back, and the connection carries on working.
        auto kp = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        TcpClient peer(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        const std::string hello = peer.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        const std::string node_id =
            nlohmann::json::parse(hello).at("src").get<std::string>();
        peer.send_line(make_node_hello_as("N_relaynode", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1", 3000));

        // The peer reports an error, addressed to the node it is connected to,
        // as a node does when it refuses a message from this one.
        dqvn::ComponentState relay("N_relaynode");
        relay.set_keypair(kp);
        auto err = std::make_unique<dqvn::ErrorPayload>();
        err->origin = "N_relaynode";
        err->inResponseTo = "refused-message-id";
        err->errorNum = 1;              // ERR_UNKNOWN_MSG_TYPE
        err->errorMsg = "unrecognized message type: nodeDiscoveryResp_v1";
        dqvn::Message err_msg(std::move(err), relay, node_id);
        peer.send_all(err_msg.serialize());

        // It is logged...
        CPPUNIT_ASSERT(proc.wait_for_output(
            "received error_v1 from N_relaynode", 2000));
        CPPUNIT_ASSERT(proc.running());

        // ...and nothing is sent for it.  A ping follows, and the frame the
        // node answers with must be its pong: the node answers in the order it
        // reads, so an error_v1 answering the error would arrive here instead.
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 4321;
        dqvn::Message ping_msg(std::move(ping), relay, node_id);
        peer.send_all(ping_msg.serialize());

        const nlohmann::json hdr = nlohmann::json::parse(peer.recv_line());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "an error_v1 must not be answered with an error_v1",
            std::string("pong_v1"), hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "the connection is still usable after an error_v1",
            4321, payload.at("id").get<int>());

        peer.close();
        proc.stop(2000);
    }

    void testTtlNonPositiveSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify ttl to 0.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["ttl"] = 0;
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(101, payload.at("errorNum").get<int>());
        client.close();
        proc.stop(2000);
    }

    void testIssuedAtNonPositiveSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify issuedAt to 0.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["issuedAt"] = 0;
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(102, payload.at("errorNum").get<int>());
        client.close();
        proc.stop(2000);
    }

    void testExpiresAtInvalidSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify expiresAt to -2.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["expiresAt"] = -2;
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(103, payload.at("errorNum").get<int>());
        client.close();
        proc.stop(2000);
    }

    void testClockSkewExceededSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify issuedAt to 1000 (far
        // past, way beyond the default 60s clock skew).
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["issuedAt"] = 1000;
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(104, payload.at("errorNum").get<int>());
        client.close();
        proc.stop(2000);
    }

    void testNonceMissingSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify nonce to empty.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["nonce"] = "";
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(106, payload.at("errorNum").get<int>());
        client.close();
        proc.stop(2000);
    }

    void testSignatureMismatchSendsErrorV1()
    {
        // Use the shared test keypair for the hello (so the TOFU check
        // passes) and a DIFFERENT keypair for the test message so the
        // node's validate_incoming detects a signature mismatch
        // (ERR_SIGNATURE_MISMATCH, 107).
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> hello_kp
            = test_keypair();
        auto msg_kp =
            std::make_shared<dqvn::crypto::Ed25519KeyPair>(
                dqvn::crypto::Ed25519KeyPair::generate());
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        const std::string node_id = recv_node_id(client);
        client.send_line(make_hello_frame("clientHello_v1", hello_kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message signed with msg_kp (different
        // from hello_kp).  All header fields are valid; validate_incoming
        // passes steps 1-7 but fails at step 8 (signature mismatch).
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(msg_kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state, node_id);
        const std::string wire = msg.serialize();
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(107, payload.at("errorNum").get<int>());
        client.close();
        proc.stop(2000);
    }

    void testPayloadInvalidSendsErrorV1()
    {
        // Use a shared keypair so signature validation passes; the error
        // is triggered by a payload that fails validate().
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a nodeDiscoveryReq_v1 message with reqCount=0.  The
        // payload passes deserialize (from_json accepts any reqCount)
        // but NodeDiscoveryReqPayload::validate() returns false for
        // reqCount < 1, triggering ERR_PAYLOAD_INVALID (108).
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto req = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
        req->reqCount = 0;
        dqvn::Message msg(std::move(req), state);
        const std::string wire = msg.serialize();
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(108, payload.at("errorNum").get<int>());
        client.close();
        proc.stop(2000);
    }

    // A msgId the node has already accepted is a duplicate: the same frame
    // arriving twice must be refused with ERR_MESSAGEID_INVALID (110) rather
    // than processed and relayed a second time.  The first copy is accepted
    // and answered with a pong.
    void testDuplicateMessageIdSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        const std::string node_id = recv_node_id(client);
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state, node_id);
        const std::string wire = msg.serialize();
        const std::string sent_msg_id = msg.header().msgId;

        // The first copy is accepted: a pong comes back.
        client.send_all(wire);
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                             hdr.at("msgType").get<std::string>());

        // The byte-identical frame again: refused as a duplicate.
        client.send_all(wire);
        response = client.recv_line();
        hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(110, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "already seen"));

        client.close();
        proc.stop(2000);
    }

    // A frame whose nonce the node has already seen is a replay and must be
    // refused with ERR_NONCE_INVALID (111).  Both msgId and nonce are part of
    // the signed input, so a replaying peer cannot rewrite either without
    // breaking the signature: the only replay that reaches the nonce check is
    // the original frame arriving again, and the msgId window would refuse it
    // first.  Shrink the msgId window to 1 and send a second message in
    // between: the first message's msgId is evicted while its nonce is still
    // tracked (the nonce window stays at its default), so the first frame can
    // be replayed and the nonce check is what refuses it.
    void testReplayedNonceSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        const std::string config_path = home.path() + "/replay-config.jsonc";
        write_file(config_path,
                   "{ \"node\": { \"numMessageIdsTracked\": 1 } }\n");
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path,
             "--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        const std::string node_id = recv_node_id(client);
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message first(std::move(ping), state, node_id);
        const std::string first_wire = first.serialize();
        const std::string first_msg_id = first.header().msgId;

        client.send_all(first_wire);
        CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                             nlohmann::json::parse(client.recv_line())
                                 .at("msgType").get<std::string>());

        // A second message pushes the first's msgId out of the 1-entry id
        // window.  Its own nonce is tracked, but the first's nonce remains in
        // the separate nonce window.
        auto ping2 = std::make_unique<dqvn::PingPayload>();
        ping2->id = 43;
        dqvn::Message second(std::move(ping2), state, node_id);
        client.send_all(second.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                             nlohmann::json::parse(client.recv_line())
                                 .at("msgType").get<std::string>());

        // Replay the first frame byte for byte: its msgId was evicted, so the
        // msgId check passes and the nonce check refuses it.
        client.send_all(first_wire);
        const nlohmann::json hdr =
            nlohmann::json::parse(client.recv_line());
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT_EQUAL(first_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(111, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "nonce"));

        client.close();
        proc.stop(2000);
    }

    // A message whose seenBy does not end with the peer that handed it over is
    // refused with ERR_SEENBY_INVALID (112).  A peer cannot attribute a frame to
    // someone else by rewriting the unsigned field.
    void testSeenByMismatchSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        const std::string node_id = recv_node_id(client);
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // A valid one-hop ping from this peer, then replace its seenBy with
        // another hop's id.  seenBy is not signed, so the signature still
        // verifies and the seenBy check is what refuses the frame.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state, node_id);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["seenBy"] = nlohmann::json::array({"N_someotherhop"});
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(112, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "seenBy"));

        client.close();
        proc.stop(2000);
    }

    void testNonUtf8FrameSendsErrorV1()
    {
        // Non-UTF-8 bytes in an inbound JSON frame make the frame unparseable,
        // so nlohmann's parse() throws parse_error.  That is a framing
        // violation: the node answers with error_v1 (ERR_BAD_FRAME) and a
        // goodbye_v1 that does not invite a reconnect, then closes
        // (protocol.md, "Framing").  Before the sanitize_utf8 fix, the
        // parser's what() (which may carry the raw non-UTF-8 byte in its "last
        // read" context) was used directly in the ErrorPayload.errorMsg field,
        // and nlohmann's dump() would throw "type_error.316: invalid UTF-8
        // byte" when serializing the error_v1 response -- silently dropping
        // the connection without an error reaching the peer.
        //
        // This test verifies that the node sends a valid error_v1 (and then
        // goodbye_v1) instead of crashing, that the errorMsg field decodes as
        // valid JSON, and that the framing error is reported as ERR_BAD_FRAME.
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Send a JSON frame with non-UTF-8 bytes inside a string value.
        // \xFF is an invalid UTF-8 lead byte; nlohmann rejects the frame
        // with parse_error and includes the raw byte in e.what().
        const std::string non_utf8_frame =
            std::string("{\"msgId\":\"t1\",\"msgType\":\"") +
            "\xFF\xFE" + "\"}";
        client.send_line(non_utf8_frame);

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        // The core assertion: the base64-decoded payload must parse as
        // valid JSON.  Before sanitize_utf8 this would throw because the
        // errorMsg field contained invalid UTF-8 bytes from the parse
        // error's what() message.
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(payload.contains("errorMsg"));
        // No frame was parsed, so there is no msgId to correlate.
        CPPUNIT_ASSERT(payload.at("inResponseTo").is_null());
        // errorNum=7 for ERR_BAD_FRAME: the outer frame did not parse, which
        // is a framing violation and not a payload error.
        CPPUNIT_ASSERT_EQUAL(7, payload.at("errorNum").get<int>());

        // Read the goodbye_v1 that follows the error_v1: a peer that could not
        // frame a message is not invited to reconnect at once.
        response = client.recv_line();
        hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> goodbye_raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json goodbye_payload =
            nlohmann::json::parse(std::string(goodbye_raw.begin(), goodbye_raw.end()));
        CPPUNIT_ASSERT_EQUAL(false,
                             goodbye_payload.at("shouldReconnect").get<bool>());

        client.close();
        proc.stop(2000);
    }

    void testFramingErrorSendsGoodbyeV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Send a malformed JSON frame.  After error_v1, the server should
        // send goodbye_v1 before closing the connection.
        client.send_line("{invalid");

        // Read the error_v1 response and verify it.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw1 =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json err_payload =
            nlohmann::json::parse(std::string(raw1.begin(), raw1.end()));
        CPPUNIT_ASSERT(err_payload.at("inResponseTo").is_null());
        // A frame that does not parse is a framing violation: ERR_BAD_FRAME
        // (7), not a payload error (task 22).
        CPPUNIT_ASSERT_EQUAL(7, err_payload.at("errorNum").get<int>());

        // Read the goodbye_v1 response and verify it.
        response = client.recv_line();
        hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw2 =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json goodbye_payload =
            nlohmann::json::parse(std::string(raw2.begin(), raw2.end()));
        CPPUNIT_ASSERT(!goodbye_payload.at("origin").get<std::string>().empty());
        CPPUNIT_ASSERT(!goodbye_payload.at("reason").get<std::string>().empty());
        // A frame-level parse failure is a framing violation, so the peer is
        // not invited to reconnect at once (protocol.md, "Framing").
        CPPUNIT_ASSERT_EQUAL(false,
                             goodbye_payload.at("shouldReconnect").get<bool>());

        client.close();
        proc.stop(2000);
    }

    void testSignalShutdownSendsGoodbyeV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Ask the node to shut down the way a supervisor or an operator's tool
        // does, which is the platform's request: SIGTERM on POSIX, the
        // clean-shutdown named event on Windows.  The node's handler sends
        // goodbye_v1 on each active connection (with shouldReconnect=false and
        // the reason naming what asked), then stops.  The goodbye data is
        // queued to the kernel TCP stack before io_context::stop() so the
        // client receives it.
        dqvn_test::terminate_process(proc.pid(), 5000);

        // Read the goodbye_v1 response.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("origin").get<std::string>().empty());
        // The reason names the request, which is the signal on POSIX and the
        // event on Windows (see shutdown_reason()).
        CPPUNIT_ASSERT_MESSAGE(
            "goodbye reason: " + payload.at("reason").get<std::string>(),
            contains(payload.at("reason").get<std::string>(),
                     shutdown_reason()));
        CPPUNIT_ASSERT_EQUAL(false,
                             payload.at("shouldReconnect").get<bool>());

        client.close();
        // The node is shutting down from our request; wait for it to exit
        // cleanly on its own rather than asking again.
        CPPUNIT_ASSERT_EQUAL(0, proc.wait_exit(5000));
    }

    void testPingPong()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        // Drain the node's greeting nodeHello_v1 and learn the node id, the
        // dest a one-hop message must name.
        const std::string node_id = recv_node_id(client);

        // Send a clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a signed ping_v1 message with id=42.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state, node_id);
        const std::string sent_id = msg.header().msgId;
        client.send_all(msg.serialize());

        // Receive the pong_v1 response.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                             hdr.at("msgType").get<std::string>());

        // Decode the payload and verify the id matches.
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(payload.contains("id"));
        CPPUNIT_ASSERT_EQUAL(42, payload.at("id").get<int>());

        client.close();
        proc.stop(2000);
    }

    // A node with an empty peer cache answers a discovery request with an
    // empty nodes array.  That is the valid answer (protocol.md "Node
    // discovery response"), not a frame to withhold: the requester gets the
    // reply it was promised, the frame passes the payload validator on the way
    // out, and the node stays up serving the connection.
    void testEmptyDiscoveryResponseIsValid()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        // Drain the node's greeting, then complete the handshake.
        const std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        const std::string node_id =
            nlohmann::json::parse(hello).at("src").get<std::string>();
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // A signed, one-hop discovery request for a handful of peers.
        dqvn::ComponentState state(kTestClientId);
        state.set_keypair(test_keypair());
        auto req = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
        req->reqCount = 8;
        dqvn::Message msg(std::move(req), state, node_id);
        client.send_all(msg.serialize());

        // Read frames until the response arrives (a keepalive may interleave).
        nlohmann::json payload;
        bool got_response = false;
        for (int i = 0; i < 10 && !got_response; ++i) {
            const std::string line = client.recv_line();
            const nlohmann::json hdr = nlohmann::json::parse(line);
            if (hdr.at("msgType").get<std::string>() != "nodeDiscoveryResp_v1")
                continue;
            const std::vector<uint8_t> raw =
                dqvn::Base64::decode(hdr.at("payload").get<std::string>());
            payload = nlohmann::json::parse(std::string(raw.begin(), raw.end()));
            got_response = true;
        }
        CPPUNIT_ASSERT_MESSAGE("no nodeDiscoveryResp_v1 was sent",
                               got_response);

        // An empty array is present and empty, not a missing or null field.
        CPPUNIT_ASSERT(payload.contains("nodes"));
        CPPUNIT_ASSERT(payload.at("nodes").is_array());
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0),
                             payload.at("nodes").size());

        // The payload is the one the validator accepts: an empty list is a
        // valid answer, so the frame the node produced would pass its own
        // outbound rules.
        dqvn::NodeDiscoveryRespPayload decoded;
        decoded.from_json(payload);
        CPPUNIT_ASSERT_EQUAL(std::string(""), decoded.validate());

        // The connection is still served: a ping gets its pong, so the empty
        // response did not take the node or the connection down.
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 7;
        dqvn::Message ping_msg(std::move(ping), state, node_id);
        client.send_all(ping_msg.serialize());
        bool got_pong = false;
        for (int i = 0; i < 10 && !got_pong; ++i) {
            const std::string line = client.recv_line();
            const nlohmann::json hdr = nlohmann::json::parse(line);
            if (hdr.at("msgType").get<std::string>() == "pong_v1")
                got_pong = true;
        }
        CPPUNIT_ASSERT_MESSAGE("the node stopped serving after the empty response",
                               got_pong);
        CPPUNIT_ASSERT(proc.running());

        client.close();
        proc.stop(2000);
    }

    // Coverage note: fatal stop on an invalid outbound frame.
    //
    // There is no process-level test here that drives a node into
    // PeerConnection::send_message() with a frame its own validator rejects.
    // Stage 1 removed every producer that could do so (empty discovery
    // response, half-identity entries, relay with no TTL left, looped seenBy,
    // handshake errors before the peer id is known), and the remaining
    // producers build their payloads from validated state.  Provoking the
    // failure from outside would take a test seam, and without one a test
    // could only assert the negative (nothing bad happened), which proves
    // nothing.
    //
    // The two send funnels -- PeerConnection::send_message() and
    // OutboundConnectionManager::send_message() -- share one validator,
    // Message::validate_outgoing(), and one fatal path,
    // ComponentState::fatal_error().  The lib tests cover the validator
    // directly (test_message_outgoing.cpp) and the fatal stop through the
    // outbound-manager funnel (test_connection_manager_session.cpp, with a
    // throwing handler and a fake peer that must receive nothing).  The node
    // side differs only in the key resolution and the handler installed in
    // dqvn-node.cpp, which exits non-zero after flushing the log.
};

CPPUNIT_TEST_SUITE_REGISTRATION(TcpSuite);
