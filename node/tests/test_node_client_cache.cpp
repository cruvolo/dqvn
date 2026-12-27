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

#include <crypto/RsaKeyPair.h>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

using namespace dqvn_node_test;

namespace
{
    // Spawn the node binary with `home` as its private config home and wait for
    // its listener.  `home` must outlive the returned process.
    NodeProcess
    spawn_test_node(const TempConfigHome& home)
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        return proc;
    }

    // The client-cache entry for `id` in the node's "test" network, read back
    // from the file the node writes at shutdown; nullopt when the id is not
    // cached (or the file was never written).
    std::optional<nlohmann::json>
    cached_client(const std::string& config_home, const std::string& id)
    {
        const std::string text = read_file(config_home + "/client-info.json");
        if (text.empty())
            return std::nullopt;
        const nlohmann::json doc = nlohmann::json::parse(text);
        if (!doc.contains("test") || !doc["test"].is_array())
            return std::nullopt;
        for (const auto& entry : doc["test"]) {
            if (entry.contains("id") && entry["id"].is_string()
                    && entry["id"].get<std::string>() == id)
                return entry;
        }
        return std::nullopt;
    }

    // Build a valid, signed clientHello_v1 carrying explicit userAgent and
    // comment text, with no trailing newline (send_line() adds it).
    std::string
    make_client_hello_with_text(
        const std::string& client_id,
        const std::shared_ptr<::dqvn::crypto::Ed25519KeyPair>& kp,
        const std::string& user_agent,
        const std::string& comment)
    {
        ::dqvn::ComponentState state(client_id);
        state.set_keypair(kp);

        auto ch = std::make_unique<::dqvn::ClientHelloPayload>();
        ch->id = client_id;
        ch->userAgent = user_agent;
        ch->comment = comment;
        ch->publicKey = kp->public_key_pem();
        ch->publicKeyFingerprint = kp->fingerprint_wire();

        ::dqvn::Message msg(std::move(ch), state);
        std::string frame = msg.serialize();
        if (!frame.empty() && frame.back() == '\n')
            frame.pop_back();
        return frame;
    }

    // Write a client-cache file holding one entry for `id` with `pubkey`.  An
    // empty `pubkey` writes a null one: the state an unvalidated hello left
    // behind in a cache written by an earlier release.  The node loads this
    // file before any connection can be checked against it.
    void
    write_client_cache_entry(const std::string& config_home,
                             const std::string& id,
                             const std::string& pubkey,
                             const std::string& last_address = "192.0.2.1",
                             int64_t last_message = 1700000000)
    {
        const std::string dir = config_home;
        std::filesystem::create_directories(dir);
        nlohmann::json entry;
        entry["id"] = id;
        entry["pubkey"] = pubkey.empty() ? nlohmann::json(nullptr)
                                         : nlohmann::json(pubkey);
        entry["lastAddress"] = last_address;
        entry["lastMessage"] = last_message;
        nlohmann::json doc;
        doc["test"] = nlohmann::json::array({entry});
        write_file(dir + "/client-info.json", doc.dump(2) + "\n");
    }
} // namespace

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
    CPPUNIT_TEST(testSubscribeReqInvalidPatternRefused);
    CPPUNIT_TEST(testNodeConnectionSubscribeReqRefused);
    CPPUNIT_TEST(testClientConnectionSyncRequestRefused);
    CPPUNIT_TEST(testClientHelloCannotClaimANodeId);
    CPPUNIT_TEST(testClientHelloTextLoggedSanitized);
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
    // connection must be refused in silence: the pinned key is the only one
    // trusted for the id, and a refused hello gets no error_v1 or goodbye_v1.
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
        // keypair.  The node must refuse it in silence -- no error_v1, no
        // goodbye_v1 -- and log the TOFU violation as the reason.
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

            std::string hello = client.recv_line();
            CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

            client.send_line(
                make_hello_frame("clientHello_v1", wrong_kp));

            // The refusal is silent, and the reason is logged: proc.err() only
            // returns data already drained, so wait_for_output() pumps it.
            expect_silent_close(client, proc, "TOFU violation for client");
        }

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

    // A subscribeReq_v1 with an invalid callsign pattern is refused by payload
    // validation with ERR_PAYLOAD_INVALID (108).  The handler never runs, so
    // no pattern reaches the subscription index and no subscribeResp_v1 is
    // sent; the connection stays established and a subsequent valid request is
    // answered normally.
    void testSubscribeReqInvalidPatternRefused()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_test_node(home);

        TcpClient client(AF_INET, kTestPort);
        const ::std::string node_id =
            ::nlohmann::json::parse(client.recv_line()).at("src").get<::std::string>();
        const ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        ::dqvn::ComponentState state(kTestClientId);
        state.set_keypair(kp);

        auto bad = ::std::make_unique<::dqvn::SubscribeReqPayload>();
        bad->callsigns.push_back("K2 CR");
        bad->after = 0;
        ::dqvn::Message bad_msg(::std::move(bad), state, node_id);
        client.send_all(bad_msg.serialize());

        const ::nlohmann::json err = recv_and_decode_payload(client);
        CPPUNIT_ASSERT_EQUAL(108, err.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(bad_msg.header().msgId,
                             err.at("inResponseTo").get<::std::string>());
        const ::std::string error_msg = err.at("errorMsg").get<::std::string>();
        CPPUNIT_ASSERT_MESSAGE("error must name the payload and pattern: "
                                   + error_msg,
                               error_msg.find("subscribeReq_v1")
                                   != ::std::string::npos);
        CPPUNIT_ASSERT_MESSAGE("error must name the pattern index: "
                                   + error_msg,
                               error_msg.find("callsigns[0]")
                                   != ::std::string::npos);

        // The validation failure was logged and recorded no subscription side
        // effects: the handler that clears and writes the index never ran.
        CPPUNIT_ASSERT(proc.wait_for_output("callsigns[0]", 2000));
        CPPUNIT_ASSERT_MESSAGE(
            "an invalid subscribeReq must not add a subscription",
            !contains(proc.err(), "node: added subscription"));
        CPPUNIT_ASSERT_MESSAGE(
            "an invalid subscribeReq must not be recorded as subscribed",
            !contains(proc.err(), "subscribed to"));
        CPPUNIT_ASSERT_MESSAGE(
            "an invalid subscribeReq must not clear existing subscriptions",
            !contains(proc.err(), "removed all subscriptions"));

        // The link stays usable: a valid subscription on the same connection
        // is acknowledged.
        auto good = ::std::make_unique<::dqvn::SubscribeReqPayload>();
        good->callsigns.push_back("K2CR");
        good->after = 0;
        ::dqvn::Message good_msg(::std::move(good), state, node_id);
        client.send_all(good_msg.serialize());
        const ::nlohmann::json resp_hdr =
            ::nlohmann::json::parse(client.recv_line());
        CPPUNIT_ASSERT_EQUAL(::std::string("subscribeResp_v1"),
                             resp_hdr.at("msgType").get<::std::string>());
        CPPUNIT_ASSERT(proc.wait_for_output("subscribed to 1 patterns", 2000));

        client.close();
        proc.stop(2000);
    }

    // subscribeReq_v1 is a client message.  A node-to-node connection must
    // not be able to register a subscription: the entry would be keyed to a
    // connection that is never cleaned up as a client, so it would leak, and
    // the node would deliver a client's notices to a relaying node.  The
    // request is refused with ERR_UNEXPECTED_MSG_TYPE (206) and no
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
        CPPUNIT_ASSERT_EQUAL(206, err.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(msg.header().msgId,
                             err.at("inResponseTo").get<::std::string>());

        // No subscription was recorded for the node connection.
        CPPUNIT_ASSERT_MESSAGE(
            "a node connection's subscribeReq must not be recorded",
            !contains(proc.err(), "subscribed to"));

        node.close();
        proc.stop(2000);
    }

    // The mirror of the rule above: the sync pair is node-to-node only, so a
    // client connection neither sends nor receives it.  Before the by-kind
    // table (gh issue #48, T46) nothing refused a sync frame on a client
    // connection: it reached the node's application handler, which answers the
    // same 206 for a different reason ("not handled by this node yet").  Both
    // refusals are 206, so the test tells them apart by the diagnosis: the
    // connection's names the connection kind the type requires, and the log
    // line records the kind this connection is.
    void testClientConnectionSyncRequestRefused()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_test_node(home);

        TcpClient client(AF_INET, kTestPort);
        const ::std::string node_id =
            ::nlohmann::json::parse(client.recv_line()).at("src").get<::std::string>();
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1", 3000));

        // A sync probe, addressed one hop to the node, signed by the client
        // this connection established.
        ::dqvn::ComponentState state(kTestClientId);
        state.set_keypair(test_keypair());
        auto req = std::make_unique<::dqvn::SubmissionsSyncReqPayload>();
        req->syncType = "probe";
        req->shardBitmask = 0;
        req->shardValue = 0;
        req->rootEpoch = 1;
        req->rootHash = ::dqvn::Base64::encode_urlsafe(::std::vector<uint8_t>(32, 0));
        req->treeSizeRecords = 0;
        ::dqvn::Message msg(::std::move(req), state, node_id);
        client.send_all(msg.serialize());

        // The connection refuses it, naming the rule the type is held to.
        const ::nlohmann::json err = recv_and_decode_payload(client);
        CPPUNIT_ASSERT_EQUAL(206, err.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(msg.header().msgId,
                             err.at("inResponseTo").get<::std::string>());
        CPPUNIT_ASSERT_MESSAGE(
            "a sync frame on a client connection must be refused by the "
            "connection's by-kind rule, naming the kind the type requires",
            err.at("errorMsg").get<::std::string>().find("node-to-node")
                != ::std::string::npos);

        // The refusal is logged with the kind this connection actually is.
        CPPUNIT_ASSERT(proc.wait_for_output("refusing submissionsSyncReq_v1", 2000));
        CPPUNIT_ASSERT(contains(proc.err(), "client-to-node connection"));

        // The refusal kept the connection: a ping sent on it afterwards is
        // answered with a pong, which a connection that the refusal had closed
        // could not be.
        auto ping = std::make_unique<::dqvn::PingPayload>();
        ping->id = 7;
        ::dqvn::Message ping_msg(::std::move(ping), state, node_id);
        client.send_all(ping_msg.serialize());
        const ::nlohmann::json pong = recv_and_decode_payload(client);
        CPPUNIT_ASSERT_EQUAL(static_cast<::std::uint64_t>(7),
                             pong.at("id").get<::std::uint64_t>());

        client.close();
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
        ch->publicKeyFingerprint = kp->fingerprint_wire();
        ::dqvn::Message msg(::std::move(ch), state);
        client.send_all(msg.serialize());

        // The node refuses the hello in silence: the id is a valid node id, so
        // the type mismatch is the logged reason and the connection is closed
        // with no error_v1 and no goodbye_v1.
        expect_silent_close(client, proc, "names a node, not a client");

        client.close();
        proc.stop(2000);

        // The connection never established, and the claimed id was not filed
        // in the client cache.
        CPPUNIT_ASSERT_MESSAGE(
            "a refused clientHello must not establish",
            !contains(proc.err(), "hello_wait -> established"));
        const std::string cache =
            read_file(home.path() + "/client-info.json");
        CPPUNIT_ASSERT_MESSAGE(
            "the node id must not be in the client cache: " + cache,
            cache.find("\"" + claimed_id + "\"") == std::string::npos);
    }

    // The node logs the client's userAgent and comment from an accepted
    // clientHello_v1.  Both fields come from the peer and are untrusted, so
    // CR/LF, control bytes and ESC sequences are replaced before they reach
    // the log.
    void testClientHelloTextLoggedSanitized()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_test_node(home);

        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));

        const auto kp = std::make_shared<::dqvn::crypto::Ed25519KeyPair>(
            ::dqvn::crypto::Ed25519KeyPair::generate());
        const std::string raw_user_agent =
            std::string("client/1\r\nforged\x1b[31m");
        const std::string raw_comment =
            std::string("client comment\r\nforged\x1b[0m");
        client.send_line(make_client_hello_with_text(
            kTestClientId, kp, raw_user_agent, raw_comment));

        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("hello_wait -> established (clientHello_v1, id=")
                + kTestClientId + ")",
            3000));

        const std::string expected =
            std::string("clientHello_v1 from ") + kTestClientId
            + " (userAgent=\"client/1??forged?[31m\", "
              "comment=\"client comment??forged?[0m\")";
        CPPUNIT_ASSERT_MESSAGE(
            "the node did not log the client hello text sanitized: "
                + proc.err(),
            proc.wait_for_output(expected, 2000));
        CPPUNIT_ASSERT_MESSAGE(
            "raw ESC reached the node log: " + proc.err(),
            !contains(proc.err(), "\x1b"));
        CPPUNIT_ASSERT_MESSAGE(
            "raw CR reached the node log: " + proc.err(),
            !contains(proc.err(), "\r"));

        client.close();
        proc.stop(2000);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientCacheSuite);

// ---------------------------------------------------------------------------
// ClientHelloValidationSuite: an inbound client hello must prove its key
// ---------------------------------------------------------------------------
// The node validates a clientHello_v1 exactly as it validates a nodeHello_v1:
// the payload must be well formed, its publicKey must parse as an Ed25519 PEM,
// and the frame's signature must verify against the key the client is pinned
// to (or, on first contact, the key it presents).  Before the fix the client
// branch accepted any client hello -- it never parsed the PEM, never checked
// the signature, and never called the payload validator -- so any peer could
// claim an unused client id, and an empty or garbage publicKey was pinned on
// first contact, locking the genuine client out with ERR_CLIENT_AUTH_FAIL
// (42) until the entry was removed.
//
// A refused client hello is dropped in silence (no error_v1, no goodbye_v1,
// as protocol.md requires for hello validation failures), the connection is
// closed, the reason is logged, and nothing is pinned, recorded, or
// established.  A known id whose cached entry has no key is repaired by the
// first validated hello rather than refused.
class ClientHelloValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientHelloValidationSuite);
    CPPUNIT_TEST(testEmptyPublicKeyRejected);
    CPPUNIT_TEST(testWhitespacePublicKeyRejected);
    CPPUNIT_TEST(testGarbagePublicKeyRejected);
    CPPUNIT_TEST(testMissingPublicKeyRejected);
    CPPUNIT_TEST(testTruncatedPemRejected);
    CPPUNIT_TEST(testCorruptedPemBodyRejected);
    CPPUNIT_TEST(testRsaPublicKeyRejected);
    CPPUNIT_TEST(testForgedSignatureRejected);
    CPPUNIT_TEST(testEmptyCachedPubkeyRepaired);
    CPPUNIT_TEST(testKnownIdMatchingKeyUpdatesLastSeen);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEmptyPublicKeyRejected();
    void testWhitespacePublicKeyRejected();
    void testGarbagePublicKeyRejected();
    void testMissingPublicKeyRejected();
    void testTruncatedPemRejected();
    void testCorruptedPemBodyRejected();
    void testRsaPublicKeyRejected();
    void testForgedSignatureRejected();
    void testEmptyCachedPubkeyRepaired();
    void testKnownIdMatchingKeyUpdatesLastSeen();

private:
    // Send a clientHello_v1 for C_badkeyclient with `public_key` as its
    // presented key and assert the whole refusal: no response frame, the
    // logged reason, a closed connection, no pin or established state, and a
    // node still serving.  `log_detail` is the part of the payload validation
    // message that says what was wrong with the key.
    void expect_public_key_rejected(const std::string& public_key,
                                    const std::string& log_detail);
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientHelloValidationSuite);

void
ClientHelloValidationSuite::expect_public_key_rejected(
    const std::string& public_key,
    const std::string& log_detail)
{
    TempConfigHome home;
    NodeProcess proc = spawn_test_node(home);

    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));

    client.send_line(make_client_hello_with_public_key(
        "C_badkeyclient", test_keypair(), public_key));

    // A refused hello is dropped in silence: no error_v1, no goodbye_v1.  The
    // frame would arrive well inside the 500 ms wait if it were sent.
    const std::optional<std::string> reply = client.try_recv_line(200);
    CPPUNIT_ASSERT_MESSAGE(
        "a refused client hello was answered: "
            + (reply ? *reply : std::string()),
        !reply);

    // The reason appears in the log, and the connection is closed.
    CPPUNIT_ASSERT(proc.wait_for_output("publicKey " + log_detail, 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "closing connection without a response", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

    // Nothing was established, and nothing was pinned.
    CPPUNIT_ASSERT_MESSAGE(
        "the refused client hello established",
        !contains(proc.err(),
                  "hello_wait -> established (clientHello_v1, id=C_badkeyclient)"));
    const std::string cache =
        read_file(home.path() + "/client-info.json");
    CPPUNIT_ASSERT_MESSAGE("the refused client key was pinned: " + cache,
                           !contains(cache, "C_badkeyclient"));

    // The node kept serving: a fresh connection with a valid hello
    // establishes.  This is the assertion the pre-fix tree fails -- there the
    // malformed key was accepted, pinned, and established.
    TcpClient second(AF_INET, kTestPort);
    second.recv_line(3000);
    second.send_line(make_client_hello_as("C_aliveafterbadkey", test_keypair()));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "hello_wait -> established (clientHello_v1, id=C_aliveafterbadkey)",
        3000));

    client.close();
    second.close();
    proc.stop(2000);
}

void
ClientHelloValidationSuite::testEmptyPublicKeyRejected()
{
    expect_public_key_rejected("", "is empty");
}

void
ClientHelloValidationSuite::testWhitespacePublicKeyRejected()
{
    expect_public_key_rejected("  \t  ",
                               "is not a valid Ed25519 public key PEM");
}

void
ClientHelloValidationSuite::testGarbagePublicKeyRejected()
{
    expect_public_key_rejected("x", "is not a valid Ed25519 public key PEM");
}

// A payload with no publicKey field at all is refused while the frame is
// decoded, before the client branch is reached: the connection is closed in
// silence and nothing is recorded.
void
ClientHelloValidationSuite::testMissingPublicKeyRejected()
{
    TempConfigHome home;
    NodeProcess proc = spawn_test_node(home);

    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));

    client.send_line(make_client_hello_without_public_key(
        "C_missingkey", test_keypair()));

    const std::optional<std::string> reply = client.try_recv_line(200);
    CPPUNIT_ASSERT_MESSAGE(
        "a client hello without a key was answered: "
            + (reply ? *reply : std::string()),
        !reply);
    CPPUNIT_ASSERT(proc.wait_for_output("bad frame from hello_wait", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));
    CPPUNIT_ASSERT_MESSAGE(
        "the key-less client hello established",
        !contains(proc.err(), "hello_wait -> established"));

    TcpClient second(AF_INET, kTestPort);
    second.recv_line(3000);
    second.send_line(make_client_hello_as("C_aliveaftermissing", test_keypair()));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "hello_wait -> established (clientHello_v1, id=C_aliveaftermissing)",
        3000));

    client.close();
    second.close();
    proc.stop(2000);
}

void
ClientHelloValidationSuite::testTruncatedPemRejected()
{
    const std::string pem = test_keypair()->public_key_pem();
    expect_public_key_rejected(pem.substr(0, pem.size() / 2),
                               "is not a valid Ed25519 public key PEM");
}

void
ClientHelloValidationSuite::testCorruptedPemBodyRejected()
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
ClientHelloValidationSuite::testRsaPublicKeyRejected()
{
    // A genuine RSA SubjectPublicKeyInfo PEM: RSA is for LoTW certificates,
    // never an identity key.  The shared loader parses it (task 33), so the
    // refusal is the algorithm rule, named in the detail.
    static const std::string rsa_pem =
        dqvn::crypto::RsaKeyPair::generate().public_key_pem();
    expect_public_key_rejected(rsa_pem,
                               "is not a valid Ed25519 public key PEM "
                               "(Ed25519 is the only identity algorithm; "
                               "RSA is for LoTW certificates only)");
}

// A client hello whose payload names one key but is signed by another is
// refused: the signature is the proof that the client holds the key it asks
// the node to trust.  The connection is closed in silence and the id stays
// free, so the genuine client can still claim it.
void
ClientHelloValidationSuite::testForgedSignatureRejected()
{
    const auto presented_key =
        std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
    const auto signing_key =
        std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

    TempConfigHome home;
    NodeProcess proc = spawn_test_node(home);

    TcpClient forged(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    CPPUNIT_ASSERT(contains(forged.recv_line(), "nodeHello_v1"));
    forged.send_line(make_client_hello_signed_by_other(
        "C_forgedclient", presented_key, signing_key));

    // No error_v1 and no goodbye_v1: the hello failed validation.
    const std::optional<std::string> reply = forged.try_recv_line(200);
    CPPUNIT_ASSERT_MESSAGE(
        "a forged client hello was answered: "
            + (reply ? *reply : std::string()),
        !reply);

    // The log names the failure and its protocol error number.
    CPPUNIT_ASSERT(proc.wait_for_output(
        "clientHello_v1 from C_forgedclient failed validation: [107] "
        "Signature does not match source key",
        3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "closing connection without a response", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

    CPPUNIT_ASSERT_MESSAGE(
        "the forged client hello established",
        !contains(proc.err(),
                  "hello_wait -> established (clientHello_v1, id=C_forgedclient)"));

    // The id is still free and no key is pinned for it.  The genuine client
    // (the shared test keypair) establishes and is pinned.  Before the fix the
    // forged hello was accepted and pinned presented_key, so this hello was
    // refused with ERR_CLIENT_AUTH_FAIL (202).
    TcpClient genuine(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    genuine.recv_line(3000);
    genuine.send_line(make_client_hello_as("C_forgedclient", test_keypair()));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "hello_wait -> established (clientHello_v1, id=C_forgedclient)", 3000));

    forged.close();
    genuine.close();
    proc.stop(2000);

    const std::optional<nlohmann::json> entry =
        cached_client(home.path(), "C_forgedclient");
    CPPUNIT_ASSERT(entry.has_value());
    CPPUNIT_ASSERT_EQUAL(test_keypair()->public_key_pem(),
                         entry->at("pubkey").get<std::string>());
}

// A cache entry with no pubkey -- what an earlier release wrote when it
// accepted a client hello without checking it -- must be repaired by the first
// validated hello, not treated as a TOFU mismatch.  After the repair the same
// client reconnects normally.
void
ClientHelloValidationSuite::testEmptyCachedPubkeyRepaired()
{
    TempConfigHome home;
    write_client_cache_entry(home.path(), kTestClientId, "");
    NodeProcess proc = spawn_test_node(home);

    {
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));
        client.send_line(make_client_hello_as(kTestClientId, test_keypair()));
        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("hello_wait -> established (clientHello_v1, id=")
                + kTestClientId + ")",
            3000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            std::string("pinned pubkey for known client ") + kTestClientId,
            3000));
    }

    CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

    {
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        client.recv_line(3000);
        client.send_line(make_client_hello_as(kTestClientId, test_keypair()));
        CPPUNIT_ASSERT(wait_for_output_count(
            proc,
            std::string("hello_wait -> established (clientHello_v1, id=")
                + kTestClientId + ")",
            2, 3000));
    }

    proc.stop(2000);

    const std::optional<nlohmann::json> entry =
        cached_client(home.path(), kTestClientId);
    CPPUNIT_ASSERT(entry.has_value());
    CPPUNIT_ASSERT_EQUAL(test_keypair()->public_key_pem(),
                         entry->at("pubkey").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"),
                         entry->at("lastAddress").get<std::string>());
}

// A known client presenting the pinned key passes validation and has its
// last-seen address and timestamp refreshed in the cache.
void
ClientHelloValidationSuite::testKnownIdMatchingKeyUpdatesLastSeen()
{
    TempConfigHome home;
    write_client_cache_entry(home.path(), kTestClientId,
                             test_keypair()->public_key_pem());
    NodeProcess proc = spawn_test_node(home);

    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));
    client.send_line(make_client_hello_as(kTestClientId, test_keypair()));
    CPPUNIT_ASSERT(proc.wait_for_output(
        std::string("hello_wait -> established (clientHello_v1, id=")
            + kTestClientId + ")",
        3000));

    client.close();
    proc.stop(2000);

    const std::optional<nlohmann::json> entry =
        cached_client(home.path(), kTestClientId);
    CPPUNIT_ASSERT(entry.has_value());
    CPPUNIT_ASSERT_EQUAL(test_keypair()->public_key_pem(),
                         entry->at("pubkey").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"),
                         entry->at("lastAddress").get<std::string>());
    CPPUNIT_ASSERT(entry->at("lastMessage").get<int64_t>() > 1700000000);
}
