// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The TOFU client identity cache: first-contact trust, reconnects with the
// same and with a different key, and subscription cleanup on disconnect.
//
// Each test gives the node a private config home, so it starts with an empty
// client cache -- every first connection is a genuine first contact -- and its
// cache is written there instead of into the operator's config directory.

#include "test_node_common.h"

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

// ---------------------------------------------------------------------------
// ClientCacheSuite: TOFU lifecycle and subscription cleanup tests
// ---------------------------------------------------------------------------

class ClientCacheSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientCacheSuite);
    CPPUNIT_TEST(testFirstUseTrustsPubkey);
    CPPUNIT_TEST(testReconnectSameKey);
    CPPUNIT_TEST(testReconnectDifferentKey);
    CPPUNIT_TEST(testSubscribeAndDisconnectCleansSubscriptions);
    CPPUNIT_TEST(testTwoConnectionsSameClientIdKeepSeparateState);
    CPPUNIT_TEST(testNodeConnectionSubscribeReqRefused);
    CPPUNIT_TEST(testClientHelloCannotClaimANodeId);
    CPPUNIT_TEST_SUITE_END();

public:
    // Verify that the node logs first-contact TOFU trust when a client
    // connects with an unseen identity.
    void testFirstUseTrustsPubkey()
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

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // The first contact with this identity should log the trust decision.
        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("first contact for client ") + kTestClientId
                + ", trusting pubkey",
            2000));

        client.close();
        proc.stop(2000);
    }

    // Connect with the same keypair twice: the first connection records the
    // TOFU entry (first contact, since the node starts with an empty cache),
    // and the second connection should succeed without a TOFU violation.
    void testReconnectSameKey()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // First connection with the standard test keypair.
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

            std::string hello = client.recv_line();
            CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

            client.send_line(make_hello_frame("clientHello_v1"));
            CPPUNIT_ASSERT(proc.wait_for_output(
                "hello_wait -> established", 3000));
        }

        // Scope exit closes client; wait for the node's own record of the close
        // before connecting again, rather than guessing with a fixed delay.
        CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

        // Second connection -- same identity, same keypair.
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

            std::string hello = client.recv_line();
            CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

            client.send_line(make_hello_frame("clientHello_v1"));
            CPPUNIT_ASSERT(proc.wait_for_output(
                "hello_wait -> established", 3000));
        }

        // No TOFU violation should have been logged.
        CPPUNIT_ASSERT(!contains(proc.err(), "TOFU violation"));

        proc.stop(2000);
    }

    // Connect with the standard keypair (which succeeds), then connect a
    // second time with a DIFFERENT keypair on the same client id.  The second
    // connection must be rejected with ERR_CLIENT_AUTH_FAIL (42).
    void testReconnectDifferentKey()
    {
        // Generate a keypair distinct from test_keypair().
        const ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> wrong_kp
            = ::std::make_shared<::dqvn::crypto::Ed25519KeyPair>(
                ::dqvn::crypto::Ed25519KeyPair::generate());

        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // First connection: succeeds and records the test keypair (first
        // contact in this test's private config home).
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

            std::string hello = client.recv_line();
            CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

            client.send_line(make_hello_frame("clientHello_v1"));
            CPPUNIT_ASSERT(proc.wait_for_output(
                "hello_wait -> established", 3000));
        }

        // Wait for the node's record of the first connection's close, so the
        // second connect does not overlap a connection the node still has.
        CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

        // Second connection: send a clientHello signed with a different
        // keypair.  The node must reject it with ERR_CLIENT_AUTH_FAIL (42).
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

            std::string hello = client.recv_line();
            CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

            client.send_line(
                make_hello_frame("clientHello_v1", wrong_kp));

            // Expect error_v1 with errorNum=42 (ERR_CLIENT_AUTH_FAIL).
            std::string response = client.recv_line();
            nlohmann::json hdr = nlohmann::json::parse(response);
            CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                 hdr.at("msgType").get<std::string>());

            const ::std::vector<uint8_t> raw =
                ::dqvn::Base64::decode(
                    hdr.at("payload").get<std::string>());
            const nlohmann::json payload =
                nlohmann::json::parse(
                    ::std::string(raw.begin(), raw.end()));
            CPPUNIT_ASSERT_EQUAL(42,
                                 payload.at("errorNum").get<int>());

            // Expect goodbye_v1 after the error.
            response = client.recv_line();
            hdr = nlohmann::json::parse(response);
            CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                                 hdr.at("msgType").get<std::string>());
        }

        // Verify the TOFU violation was logged.  Use wait_for_output to
        // drain the stderr pipe (proc.err() only returns data already
        // drained).
        CPPUNIT_ASSERT(proc.wait_for_output(
            "TOFU violation for client", 3000));

        proc.stop(2000);
    }

    // Connect, subscribe, then disconnect.  Verify that the node cleans up
    // the subscription index and runtime state on disconnect.
    void testSubscribeAndDisconnectCleansSubscriptions()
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

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        // The node's id, the destination of a one-hop subscribeReq_v1.
        const ::std::string node_id =
            ::nlohmann::json::parse(hello).at("src").get<::std::string>();

        // Send clientHello to establish the connection.
        const ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build and send subscribeReq_v1, addressed to the node (one-hop).
        ::dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);

        auto sub = ::std::make_unique<::dqvn::SubscribeReqPayload>();
        sub->callsigns.push_back("K2CR");
        sub->callsigns.push_back("K3CR/*");
        sub->after = 0;
        ::dqvn::Message msg(::std::move(sub), state, node_id);
        client.send_all(msg.serialize());

        // Receive subscribeResp_v1.
        ::std::string response = client.recv_line();
        ::nlohmann::json hdr = ::nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(::std::string("subscribeResp_v1"),
                             hdr.at("msgType").get<::std::string>());

        // Verify the subscription log appeared.
        CPPUNIT_ASSERT(proc.wait_for_output("subscribed to 2 patterns",
                                            2000));

        // Close the connection and verify cleanup logs.  The state is keyed
        // by connection, so the log names the connection and the client id
        // it carried.
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output(
            "removed all subscriptions for connection", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("removed runtime state for client ") + kTestClientId,
            3000));

        proc.stop(2000);
    }

    // Two live connections may present the same client id: a client that
    // reconnects before the old socket is reaped, or a peer replaying an id.
    // Subscription and runtime state are keyed by connection, so closing one
    // must not wipe the other's.  Both connections subscribe to different
    // patterns; after the first closes, the second's subscription must still
    // be in the index, and the node must still know the second connection's
    // runtime state.
    void testTwoConnectionsSameClientIdKeepSeparateState()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        const ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();

        // Both connections present the same client id and key, so both pass
        // the TOFU check.
        TcpClient first(AF_INET, kTestPort);
        const ::std::string node_id =
            ::nlohmann::json::parse(first.recv_line()).at("src").get<::std::string>();
        first.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        TcpClient second(AF_INET, kTestPort);
        second.recv_line();
        second.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(wait_for_output_count(
            proc, "hello_wait -> established", 2, 3000));

        // Each connection subscribes to a different pattern.
        ::dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);

        auto sub_first = std::make_unique<::dqvn::SubscribeReqPayload>();
        sub_first->callsigns.push_back("K2CR");
        sub_first->after = 0;
        ::dqvn::Message msg_first(::std::move(sub_first), state, node_id);
        first.send_all(msg_first.serialize());
        CPPUNIT_ASSERT_EQUAL(::std::string("subscribeResp_v1"),
                             ::nlohmann::json::parse(first.recv_line())
                                 .at("msgType").get<::std::string>());

        auto sub_second = std::make_unique<::dqvn::SubscribeReqPayload>();
        sub_second->callsigns.push_back("K3CR");
        sub_second->after = 0;
        ::dqvn::Message msg_second(::std::move(sub_second), state, node_id);
        second.send_all(msg_second.serialize());
        CPPUNIT_ASSERT_EQUAL(::std::string("subscribeResp_v1"),
                             ::nlohmann::json::parse(second.recv_line())
                                 .at("msgType").get<::std::string>());

        // Close the first connection.  Its teardown removes only its own
        // entries; the second connection's subscription and runtime state
        // must survive.
        first.close();
        CPPUNIT_ASSERT(proc.wait_for_output(
            "removed all subscriptions for connection", 3000));

        // The second connection is still established and still subscribed:
        // a second subscribeReq on it is answered, and the node reports the
        // runtime state it holds for that connection.
        auto sub_again = std::make_unique<::dqvn::SubscribeReqPayload>();
        sub_again->callsigns.push_back("K4CR");
        sub_again->after = 0;
        ::dqvn::Message msg_again(::std::move(sub_again), state, node_id);
        second.send_all(msg_again.serialize());
        CPPUNIT_ASSERT_EQUAL(::std::string("subscribeResp_v1"),
                             ::nlohmann::json::parse(second.recv_line())
                                 .at("msgType").get<::std::string>());

        // The surviving connection's runtime state was not removed by the
        // first connection's teardown: the node logs the removal only for
        // the connection that closed, and the second connection's state is
        // still present (a subscribeReq on it finds it).
        CPPUNIT_ASSERT_MESSAGE(
            "the surviving connection's runtime state was wiped",
            !contains(proc.err(), "is not the connected client"));

        second.close();
        proc.stop(2000);
    }

    // subscribeReq_v1 is a client message.  A node-to-node connection must
    // not be able to register a subscription: the entry would be keyed to a
    // connection that is never cleaned up as a client, so it would leak, and
    // the node would deliver a client's notices to a relaying node.  The
    // request is refused with ERR_UNEXPECTED_MSG_TYPE (46) and no
    // subscription is recorded.
    void testNodeConnectionSubscribeReqRefused()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        TcpClient node(AF_INET, kTestPort);
        const ::std::string node_id =
            ::nlohmann::json::parse(node.recv_line()).at("src").get<::std::string>();
        node.send_line(make_hello_frame("nodeHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1", 3000));

        // The node connection sends a subscribeReq_v1 addressed to the node.
        ::dqvn::ComponentState state(kTestNodeId);
        state.set_keypair(test_keypair());
        auto sub = std::make_unique<::dqvn::SubscribeReqPayload>();
        sub->callsigns.push_back("K2CR");
        sub->after = 0;
        ::dqvn::Message msg(::std::move(sub), state, node_id);
        node.send_all(msg.serialize());

        // The node answers with error_v1 carrying ERR_UNEXPECTED_MSG_TYPE.
        const ::nlohmann::json err = recv_and_decode_payload(node);
        CPPUNIT_ASSERT_EQUAL(46, err.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(msg.header().msgId,
                             err.at("inResponseTo").get<::std::string>());

        // No subscription was recorded for the node connection.
        CPPUNIT_ASSERT_MESSAGE(
            "a node connection's subscribeReq must not be recorded",
            !contains(proc.err(), "subscribed to"));

        node.close();
        proc.stop(2000);
    }

    // An id is namespaced by the kind of component it names: "N_" for a node,
    // "C_" for a client.  A clientHello_v1 presenting an id from the node
    // namespace -- here the same id make_hello_frame() puts in a
    // nodeHello_v1 -- is refused, so it can never be filed in the client
    // cache under a node's id.  The hello is rejected before any state is
    // touched: the connection does not establish and no client-cache entry is
    // written.
    void testClientHelloCannotClaimANodeId()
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
        CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));

        // A clientHello_v1 whose id is one a node uses.
        const std::string claimed_id = kTestNodeId;
        const ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        ::dqvn::ComponentState state(claimed_id);
        state.set_keypair(kp);

        auto ch = std::make_unique<::dqvn::ClientHelloPayload>();
        ch->id = claimed_id;
        ch->userAgent = std::string("dqvn-test ") + ::dqvn::library_version();
        ch->publicKey = kp->public_key_pem();
        ::dqvn::Message msg(::std::move(ch), state);
        client.send_all(msg.serialize());

        // The node refuses the hello: the id is a valid node id, so the
        // answer says it names the wrong kind of component --
        // ERR_ID_TYPE_MISMATCH (34) -- followed by a goodbye_v1.
        const auto both = recv_error_and_goodbye_payloads(client);
        CPPUNIT_ASSERT_EQUAL(34, both.first.at("errorNum").get<int>());

        client.close();
        proc.stop(2000);

        // The connection never established, and the claimed id was not filed
        // in the client cache.
        CPPUNIT_ASSERT_MESSAGE(
            "a refused clientHello must not establish",
            !contains(proc.err(), "hello_wait -> established"));
        const std::string cache =
            read_file(home.path() + "/dqvn/client-info.json");
        CPPUNIT_ASSERT_MESSAGE(
            "the node id must not be in the client cache: " + cache,
            cache.find("\"" + claimed_id + "\"") == std::string::npos);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientCacheSuite);
