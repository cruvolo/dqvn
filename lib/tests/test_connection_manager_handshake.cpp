// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// The hello exchange: what the manager sends when it dials, and the identity
// rules it enforces on the hello it receives.
//
// A peer whose public key does not match the one cached for it (trust on first
// use) is refused with an error_v1; a node's outbound nodeHello_v1 must carry
// the network parameters and a non-empty listeningOn list, or the listening
// peer rejects it; and a peer that presents this component's own id is this
// component reaching itself, which is dropped before any reply is sent.

#include "test_connection_manager_common.h"

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_ocm_test;

class OutboundHandshakeSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundHandshakeSuite);
    CPPUNIT_TEST(testPubkeyMismatchSendsErrorV1);
    CPPUNIT_TEST(testNodeHelloAdvertisesNetworkAndListeningOn);
    CPPUNIT_TEST(testSelfHelloDroppedBeforeReply);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPubkeyMismatchSendsErrorV1();
    void testNodeHelloAdvertisesNetworkAndListeningOn();
    void testSelfHelloDroppedBeforeReply();
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundHandshakeSuite);

void
OutboundHandshakeSuite::testPubkeyMismatchSendsErrorV1()
{
    using namespace dqvn;

    // A listener that accepts a connection, sends a valid nodeHello_v1 with
    // key A, then reads the response to verify the peer sends an error_v1 with
    // ERR_NODE_AUTH_FAIL because the cached public key (key B) does not match.
    LoopbackListener listener;

    // Generate two keypairs:
    //   key A -- the server uses this to sign and publish the hello
    //   key B -- stored in the PeerCache as the previously-seen key (TOFU)
    auto wrong_kp = crypto::Ed25519KeyPair::generate();    // key B

    ComponentState server_state = make_state("test-peer-id");   // key A

    std::atomic<bool> error_ok(false);

    JoiningThread server_thread([&listener, &server_state, &error_ok]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (ec)
            return;

        // Build and send a valid nodeHello_v1 signed with key A.
        send_hello(sock, server_state, "tofu-test-server", {listener.address()});

        // Read the response.  The OCM should send an error_v1 with
        // errorNum=43 (ERR_NODE_AUTH_FAIL) before disconnecting.
        boost::asio::streambuf read_buf;
        {
            std::string line;
            boost::asio::read_until(sock, read_buf, '\n', ec);
            std::istream is(&read_buf);
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();

            if (!line.empty()) {
                const Message resp = Message::deserialize(line);
                const std::string& msg_type = resp.header().msgType;
                if (msg_type == "error_v1") {
                    const std::string json_str = [&]() {
                        const std::vector<uint8_t> bytes =
                            Base64::decode(resp.header().payload);
                        return Bytes::to_string(bytes);
                    }();
                    const nlohmann::json j =
                        nlohmann::json::parse(json_str);
                    if (j.contains("errorNum")
                        && j["errorNum"].is_number_integer()
                        && j["errorNum"].get<int>()
                           == ERR_NODE_AUTH_FAIL) {
                        error_ok.store(true);
                    }
                }
            }
        }
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-tofu-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);

    // Pre-populate the cache with key B (different from the server's key A).
    // On receiving the hello the TOFU check fires and sends error_v1.
    scratch.cache().set_peer_pubkey("test", peer, wrong_kp.public_key_pem());

    ComponentState state = make_state("test-client-id");

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    std::string handler_error;

    // maxRetries=0: on first failure the manager calls fail_attempt(),
    // which calls try_next(), which finds no more peers and reports that
    // through the handler.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-tofu-test",
               nlohmann::json::object(),
               0,       // maxRetries (no retries -- fail immediately)
               1,       // tcpTimeout (1 second)
               60,      // maxClockSkew
               10,      // helloTimeout (10s, should never fire)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                   std::string /*remote_id*/,
                   std::string error) {
                   handler_called = true;
                   handler_error = std::move(error);
               });

    io.run();

    // The TOFU mismatch failed the only attempt, so the handler is called
    // with the exhausted cache.
    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "handler should report the exhausted cache, got: " + handler_error,
        handler_error.find("no peers to try") != std::string::npos);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE(
        "error_v1 with ERR_NODE_AUTH_FAIL should have been received",
        error_ok.load());

    mgr->stop();
    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testNodeHelloAdvertisesNetworkAndListeningOn()
{
    using namespace dqvn;

    // A node that dials a peer must send a nodeHello_v1 that the peer will
    // accept: the network parameters (so the peer can confirm the network
    // matches) and a non-empty listeningOn list (so the peer can dial it
    // back).  Without either, the listening node rejects the connection and
    // node-to-node links never come up.
    LoopbackListener listener;

    ComponentState server_state = make_state("peer-node-id");

    // What the server observed in the manager's hello reply.
    std::atomic<bool> got_reply(false);
    std::atomic<bool> valid_reply(false);
    std::atomic<bool> has_network_params(false);
    std::atomic<bool> has_listening_on(false);
    std::string reply_error;

    JoiningThread server_thread(
        [&listener, &server_state, &got_reply, &valid_reply,
         &has_network_params, &has_listening_on, &reply_error]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;

            // Send our own nodeHello_v1 first (the manager reads it before
            // replying) without draining the reply, which we inspect below.
            if (!send_hello(sock, server_state, "ocm-test-server", {"127.0.0.1:16230"}))
                return;

            // Read the manager's nodeHello_v1 reply and inspect it.
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (ec)
                return;
            std::istream is(&buf);
            std::string line;
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            got_reply.store(true);
            try {
                const Message resp = Message::deserialize(line);
                if (resp.header().msgType != "nodeHello_v1") {
                    reply_error = "expected nodeHello_v1, got "
                        + resp.header().msgType;
                    return;
                }
                const auto& hello =
                    static_cast<const NodeHelloPayload&>(resp.payload());
                has_network_params.store(
                    !hello.networkParams.is_null()
                    && hello.networkParams.is_object()
                    && !hello.networkParams.empty());
                has_listening_on.store(!hello.listeningOn.empty());
                valid_reply.store(hello.validate().empty());
            } catch (const std::exception& e) {
                reply_error = e.what();
            }
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-node-hello-advertise-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);

    ComponentState state = make_state("test-node-id");

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    nlohmann::json network_params = nlohmann::json::object();
    network_params["name"] = "test";

    mgr->set_target_peer(peer);
    mgr->set_listening_on({"127.0.0.1:16230"});
    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-node-hello-test",
               network_params,
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the manager sent a hello reply", got_reply.load());
    CPPUNIT_ASSERT_MESSAGE("the reply is a valid nodeHello_v1: " + reply_error,
                           valid_reply.load());
    CPPUNIT_ASSERT_MESSAGE("the outbound nodeHello_v1 carries networkParams",
                           has_network_params.load());
    CPPUNIT_ASSERT_MESSAGE("the outbound nodeHello_v1 carries listeningOn",
                           has_listening_on.load());

    mgr->stop();
    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testSelfHelloDroppedBeforeReply()
{
    using namespace dqvn;

    // A node that dials a peer which turns out to present the node's own id is
    // this node reaching itself: the manager must drop the connection before
    // sending its own nodeHello_v1, mark the peer self in the cache, and report
    // the refusal through the handler exactly once.
    LoopbackListener listener;

    // The fake peer presents the same id as the connecting manager: a
    // self-connection from the manager's point of view.
    const std::string shared_id = "self-node-id";
    ComponentState server_state = make_state(shared_id);

    std::atomic<bool> got_reply(false);

    JoiningThread server_thread(
        [&listener, &server_state, &got_reply]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;

            if (!send_hello(sock, server_state, "ocm-test-server", {"127.0.0.1:16230"}))
                return;

            // The manager must NOT reply; any frame read here is the bug.
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (!ec && buf.size() > 0)
                got_reply.store(true);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    ScratchPeerCache scratch("dqvn-ocm-self-hello-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);

    ComponentState state = make_state(shared_id);

    boost::asio::io_context io;
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    nlohmann::json network_params = nlohmann::json::object();
    network_params["name"] = "test";

    int handler_calls = 0;
    std::string handler_error;
    mgr->set_target_peer(peer);
    mgr->set_listening_on({"127.0.0.1:16230"});
    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-self-hello-test",
               network_params,
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   ++handler_calls;
                   CPPUNIT_ASSERT(socket == nullptr);
                   handler_error = std::move(error);
               });

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the manager did not reply to the self hello",
                           !got_reply.load());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the refusal is reported exactly once",
                                 1, handler_calls);
    CPPUNIT_ASSERT_MESSAGE("the report names the self connection: "
                               + handler_error,
                           handler_error.find("self") != std::string::npos);
    const std::optional<PeerInfo> info = scratch.cache().peer_info("test", peer);
    CPPUNIT_ASSERT(info.has_value());
    CPPUNIT_ASSERT_MESSAGE("the peer is marked self", info->self);

    mgr->stop();
    listener.acceptor().close();
}
