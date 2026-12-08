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
//
// The hello's identity is also held to the id grammar: the payload id and the
// header src must agree, the id's namespace must match the hello type, and a
// dialed peer must answer with a nodeHello_v1 (this manager only dials nodes).
//
// A dialer, unlike a listening node, answers a refused hello with an error_v1
// when the hello named an id it can address, so the peer learns which rule
// refused it: signature mismatch (107), invalid payload or key (108), id
// conflict (113), wrong id kind or a non-hello answer (114), network
// incompatibility (200), and trust-on-first-use key mismatch (203).  An absent
// or malformed id cannot be addressed and gets no frame.

#include "test_connection_manager_common.h"

#include <cppunit/extensions/HelperMacros.h>

#include <algorithm>
#include <vector>

#include <crypto/RsaKeyPair.h>

using namespace dqvn_ocm_test;

namespace
{
    // Send a nodeHello_v1 whose payload id is `payload_id` while the frame's
    // header src is `state.id()`.  The two agree when the caller passes the
    // state's own id; passing anything else builds the two-identities frame
    // the manager must refuse.  The frame is signed by the state's key, so it
    // is otherwise valid.
    bool send_node_hello_with_payload_id(
        boost::asio::ip::tcp::socket& sock,
        dqvn::ComponentState& state,
        const std::string& payload_id,
        const std::vector<std::string>& listening_on)
    {
        using namespace dqvn;

        auto nh = std::make_unique<NodeHelloPayload>();
        nh->id = payload_id;
        nh->userAgent = "ocm-test-server";
        nh->publicKey = state.keypair()->public_key_pem();
        nh->publicKeyFingerprint = state.keypair()->fingerprint_wire();
        nh->listeningOn = listening_on;
        nh->networkParams = test_network_params();

        boost::system::error_code ec;
        Message msg(std::move(nh), state, "*", dqvn::now() + 30);
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        return !ec;
    }

    // Send a clientHello_v1 for `state`, signed by its key.
    bool send_client_hello(boost::asio::ip::tcp::socket& sock,
                           dqvn::ComponentState& state)
    {
        using namespace dqvn;

        auto ch = std::make_unique<ClientHelloPayload>();
        ch->id = state.id();
        ch->userAgent = "ocm-test-server";
        ch->publicKey = state.keypair()->public_key_pem();
        ch->publicKeyFingerprint = state.keypair()->fingerprint_wire();

        boost::system::error_code ec;
        Message msg(std::move(ch), state, "*", dqvn::now() + 30);
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        return !ec;
    }

    // Accept one connection, send the hello built by `send`, then wait for the
    // manager to close the connection.  The reply, when the manager sends one,
    // is read and discarded: the read ends at the first frame or at the close,
    // whichever the refusal produces.
    template <typename SendHello>
    void serve_refused_hello(LoopbackListener& listener,
                             SendHello send)
    {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (ec)
            return;
        if (!send(sock))
            return;

        boost::asio::streambuf buf;
        boost::asio::read_until(sock, buf, '\n', ec);
    }

    // What a fake peer read back in answer to the hello it sent, decoded far
    // enough to check the refusal.
    struct HelloReply
    {
        // False when the manager closed without sending anything.
        bool received = false;
        std::string msg_type;
        std::string src;
        std::string dest;
        std::string in_response_to;
        int error_num = 0;
        // True when the connection ended after the frame: a second read found
        // end-of-stream rather than another frame.
        bool closed_after = false;
    };

    // Read the manager's answer to the hello `sock` carried.  Reading ends at
    // the first frame or at end-of-stream, so a manager that closes silently
    // and one that sends an error then closes both return here; the fields say
    // which happened.  An error_v1's payload is decoded so the caller can
    // check the number and the message it answers.
    HelloReply read_hello_reply(boost::asio::ip::tcp::socket& sock)
    {
        using namespace dqvn;

        HelloReply reply;

        boost::system::error_code ec;
        boost::asio::streambuf buf;
        boost::asio::read_until(sock, buf, '\n', ec);
        {
            std::istream is(&buf);
            std::string line;
            if (std::getline(is, line)) {
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                reply.received = true;
                try {
                    const Message msg = Message::deserialize(line);
                    reply.msg_type = msg.header().msgType;
                    reply.src = msg.header().src;
                    reply.dest = msg.header().dest;
                    if (msg.header().msgType == "error_v1") {
                        const auto& err =
                            static_cast<const ErrorPayload&>(msg.payload());
                        reply.error_num = err.errorNum;
                        reply.in_response_to = err.inResponseTo;
                    }
                } catch (const std::exception&) {
                    // Left as an unparsed frame: `msg_type` stays empty, which
                    // no assertion below mistakes for an error_v1.
                }
            }
        }

        // The refused attempt is closed by the manager.  Confirming that here
        // makes "the connection is then closed" an assertion rather than an
        // assumption; a second frame, should one ever come, is not a close.
        boost::system::error_code after_ec;
        boost::asio::streambuf after;
        boost::asio::read_until(sock, after, '\n', after_ec);
        reply.closed_after = static_cast<bool>(after_ec);
        return reply;
    }

    // Send a nodeHello_v1 for `signer`'s identity that publishes
    // `public_key` as its "publicKey".  With the signer's own key this is an
    // ordinary hello; with any other key the frame is signed by a key it does
    // not name, which is the signature failure a dialer must report.  The
    // frame's msgId is stored in `msg_id` so the caller can check the error's
    // inResponseTo.  Returns false when the write failed.
    bool send_node_hello_with_key(boost::asio::ip::tcp::socket& sock,
                                  dqvn::ComponentState& signer,
                                  const std::string& public_key,
                                  const std::string& listening_on,
                                  std::string& msg_id)
    {
        using namespace dqvn;

        auto nh = std::make_unique<NodeHelloPayload>();
        nh->id = signer.id();
        nh->userAgent = "ocm-test-server";
        nh->publicKey = public_key;
        nh->publicKeyFingerprint = fingerprint_of(public_key);
        nh->listeningOn = {listening_on};
        nh->networkParams = test_network_params();

        Message msg(std::move(nh), signer, "*", dqvn::now() + 30);
        msg_id = msg.header().msgId;

        boost::system::error_code ec;
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        return !ec;
    }

    // Send a nodeHello_v1 for `signer` with `network_params` as its payload's
    // networkParams (omitted entirely when null).  The frame's msgId is stored
    // in `msg_id`.  Returns false when the write failed.
    bool send_node_hello_with_params(boost::asio::ip::tcp::socket& sock,
                                     dqvn::ComponentState& signer,
                                     const nlohmann::json& network_params,
                                     std::string& msg_id)
    {
        using namespace dqvn;

        auto nh = std::make_unique<NodeHelloPayload>();
        nh->id = signer.id();
        nh->userAgent = "ocm-test-server";
        nh->publicKey = signer.keypair()->public_key_pem();
        nh->publicKeyFingerprint = signer.keypair()->fingerprint_wire();
        nh->listeningOn = {"127.0.0.1:16230"};
        nh->networkParams = network_params;

        Message msg(std::move(nh), signer, "*", dqvn::now() + 30);
        msg_id = msg.header().msgId;

        boost::system::error_code ec;
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        return !ec;
    }
}

class OutboundHandshakeSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundHandshakeSuite);
    CPPUNIT_TEST(testPubkeyMismatchSendsErrorV1);
    CPPUNIT_TEST(testNodeHelloAdvertisesNetworkAndListeningOn);
    CPPUNIT_TEST(testSelfHelloDroppedBeforeReply);
    CPPUNIT_TEST(testHelloWithoutKeypairDoesNotEscapeHandler);
    CPPUNIT_TEST(testHelloWithInvalidUtf8DoesNotEscapeHandler);
    CPPUNIT_TEST(testDialedPeerClientHelloRefused);
    CPPUNIT_TEST(testHelloPayloadIdMismatchRefused);
    CPPUNIT_TEST(testHelloWrongNamespaceRefused);
    CPPUNIT_TEST(testHelloIdDiffersFromCachedIdRefused);
    CPPUNIT_TEST(testKnownIdWithDifferentKeyRefused);
    CPPUNIT_TEST(testKnownIdWithoutKeyPinsKey);
    CPPUNIT_TEST(testRefusedHelloDoesNotPinKey);
    CPPUNIT_TEST(testReplayedHelloRefused);
    CPPUNIT_TEST(testHelloSignatureMismatchSendsErrorV1);
    CPPUNIT_TEST(testHelloEmptyPublicKeySendsErrorV1);
    CPPUNIT_TEST(testHelloMalformedPublicKeySendsErrorV1);
    CPPUNIT_TEST(testHelloRsaPublicKeySendsErrorV1);
    CPPUNIT_TEST(testHelloNetworkMismatchSendsErrorV1);
    CPPUNIT_TEST(testHelloMissingNetworkParamsSendsErrorV1);
    CPPUNIT_TEST(testHelloMalformedNetworkParamsSendsErrorV1);
    CPPUNIT_TEST(testHelloWithMalformedIdSendsNoFrame);
    CPPUNIT_TEST(testNonHelloAnswerSendsNoFrame);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPubkeyMismatchSendsErrorV1();
    void testNodeHelloAdvertisesNetworkAndListeningOn();
    void testSelfHelloDroppedBeforeReply();
    void testHelloWithoutKeypairDoesNotEscapeHandler();
    void testHelloWithInvalidUtf8DoesNotEscapeHandler();
    void testDialedPeerClientHelloRefused();
    void testHelloPayloadIdMismatchRefused();
    void testHelloWrongNamespaceRefused();
    void testHelloIdDiffersFromCachedIdRefused();
    void testKnownIdWithDifferentKeyRefused();
    void testKnownIdWithoutKeyPinsKey();
    void testRefusedHelloDoesNotPinKey();
    void testReplayedHelloRefused();
    void testHelloSignatureMismatchSendsErrorV1();
    void testHelloEmptyPublicKeySendsErrorV1();
    void testHelloMalformedPublicKeySendsErrorV1();
    void testHelloRsaPublicKeySendsErrorV1();
    void testHelloNetworkMismatchSendsErrorV1();
    void testHelloMissingNetworkParamsSendsErrorV1();
    void testHelloMalformedNetworkParamsSendsErrorV1();
    void testHelloWithMalformedIdSendsNoFrame();
    void testNonHelloAnswerSendsNoFrame();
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

    ComponentState server_state = make_state("N_testpeer1");   // key A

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
        // errorNum=203 (ERR_NODE_AUTH_FAIL) before disconnecting.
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

    ScratchPeerCache scratch("dqvn-ocm-tofu-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);

    // Pre-populate the cache with key B (different from the server's key A).
    // On receiving the hello the TOFU check fires and sends error_v1.
    scratch.cache().set_peer_pubkey("test", peer, wrong_kp.public_key_pem());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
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

    ComponentState server_state = make_state("N_peernode1");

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

    ScratchPeerCache scratch("dqvn-ocm-node-hello-advertise-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);

    ComponentState state = make_state("N_testnode1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    nlohmann::json network_params = test_network_params();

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
    const std::string shared_id = "N_selfnode1";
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

    ScratchPeerCache scratch("dqvn-ocm-self-hello-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);

    ComponentState state = make_state(shared_id);

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // loop below unwinds past the cleanup at the end of the test, leaving the
    // fake peer blocked in its read and the join above it hanging.  Declared
    // after the manager so it runs before the manager's shared_ptr is released.
    ConnectionTestGuard guard;
    guard.add(*mgr);
    guard.add(listener.acceptor());

    nlohmann::json network_params = test_network_params();

    int handler_calls = 0;
    bool handler_socket_null = false;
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
                   handler_socket_null = !socket;
                   handler_error = std::move(error);
               });

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refusal must not hand over a socket",
                           handler_socket_null);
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

    // The slot the attempt created in the owner's shared table is retired.  A
    // refusal is not a disconnect -- no connection came up -- so the disconnect
    // callback never runs for it, and only closed entries are ever purged from
    // that table: an attempt left in `hello_wait` would be counted against the
    // owner's connection capacity for the life of the process.
    const std::deque<Connection>& conns = state.connections();
    const auto slot = std::find_if(conns.begin(), conns.end(),
        [&peer](const Connection& c) { return c.peer == peer; });
    CPPUNIT_ASSERT_MESSAGE("the attempt should have a tracked connection",
                           slot != conns.end());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the refused attempt's slot must be closed",
                                 ConnectionState::closed, slot->state);

    mgr->stop();
    listener.acceptor().close();
}

namespace
{
    // Dial `listener`'s peer with a client manager and run until the attempt
    // is refused.  Returns the log captured at info level, which carries the
    // reason the hello was refused; `handler_called` reports whether the
    // ConnectHandler ran.
    std::string run_refused_hello(ScratchPeerCache& scratch,
                                  dqvn::ComponentState& state,
                                  bool& handler_called)
    {
        using namespace dqvn;

        // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
        boost::asio::io_context& io = dqvn_test::io_context_for_test();
        auto mgr = std::make_shared<OutboundConnectionManager>(
            io, scratch.cache(), "test");

        LogCapture log(Severity::info);
        mgr->start(state,
                   ConnectionType::client,
                   "dqvn-ocm-hello-id-test",
                   nlohmann::json::object(),
                   0, 1, 60, 10, 0, 0, 0,
                   [&handler_called](
                       std::shared_ptr<boost::asio::ip::tcp::socket>,
                       std::string,
                       std::string) {
                       handler_called = true;
                   });
        io.run();
        mgr->stop();
        return log.text();
    }
}

void
OutboundHandshakeSuite::testDialedPeerClientHelloRefused()
{
    using namespace dqvn;

    // This manager only ever dials a node, and a node answers with a
    // nodeHello_v1.  A peer that answers with a clientHello_v1 is not the kind
    // of component the connection is for, so it is refused with
    // ERR_ID_TYPE_MISMATCH rather than accepted as a client peer.
    LoopbackListener listener;
    ComponentState server_state = make_state("C_peerclient1");
    HelloReply reply;

    JoiningThread server_thread([&listener, &server_state, &reply]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        if (!send_client_hello(sock, server_state))
            return;
        reply = read_hello_reply(sock);
    });

    ScratchPeerCache scratch("dqvn-ocm-client-hello-refused-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the clientHello: " + log,
        log.find("dialed peer answered with clientHello_v1")
            != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is ERR_ID_TYPE_MISMATCH: " + log,
        log.find("[114]") != std::string::npos);

    // The hello named a client id, which is valid id syntax, so the dialer
    // can address the peer and tells it why the connection failed before
    // closing.
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_ID_TYPE_MISMATCH),
                         reply.error_num);
    CPPUNIT_ASSERT_EQUAL(std::string("C_peerclient1"), reply.dest);
    CPPUNIT_ASSERT_EQUAL(state.id(), reply.src);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloPayloadIdMismatchRefused()
{
    using namespace dqvn;

    // A hello carries its identity twice: the payload's "id" and the frame
    // header's "src".  A frame that names one node in the payload and another
    // in the header has no single identity to trust, so it is refused with
    // ERR_ID_INVALID.  The frame is signed by the header src's key, so only
    // the disagreement between the two fields is wrong with it.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peermismatch1");
    HelloReply reply;

    JoiningThread server_thread([&listener, &server_state, &reply]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        if (!send_node_hello_with_payload_id(
                sock, server_state, "N_othernode1", {"127.0.0.1:16230"}))
            return;
        reply = read_hello_reply(sock);
    });

    ScratchPeerCache scratch("dqvn-ocm-hello-id-mismatch-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names both ids: " + log,
        log.find("N_othernode1") != std::string::npos
            && log.find("N_peermismatch1") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is ERR_ID_INVALID: " + log,
        log.find("[113]") != std::string::npos);

    // The payload id is valid id syntax, so the dialer answers the frame it
    // cannot trust with an error_v1 naming that id, then closes.
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_ID_INVALID), reply.error_num);
    CPPUNIT_ASSERT_EQUAL(std::string("N_othernode1"), reply.dest);
    CPPUNIT_ASSERT_EQUAL(state.id(), reply.src);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloWrongNamespaceRefused()
{
    using namespace dqvn;

    // A nodeHello_v1 must name a node.  A nodeHello_v1 whose id is a client id
    // is refused with ERR_ID_TYPE_MISMATCH: accepting it would file a client
    // id in the node peer cache, which is the namespace confusion the id
    // grammar exists to prevent.
    LoopbackListener listener;
    ComponentState server_state = make_state("C_peerclient1");
    HelloReply reply;

    JoiningThread server_thread([&listener, &server_state, &reply]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        if (!send_node_hello_with_payload_id(
                sock, server_state, server_state.id(),
                {"127.0.0.1:16230"}))
            return;
        reply = read_hello_reply(sock);
    });

    ScratchPeerCache scratch("dqvn-ocm-hello-namespace-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the wrong namespace: " + log,
        log.find("which names a client, not a node") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is ERR_ID_TYPE_MISMATCH: " + log,
        log.find("[114]") != std::string::npos);

    // A client id is valid id syntax, so the answer can be addressed even
    // though it names the wrong namespace for this hello.
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_ID_TYPE_MISMATCH),
                         reply.error_num);
    CPPUNIT_ASSERT_EQUAL(std::string("C_peerclient1"), reply.dest);
    CPPUNIT_ASSERT_EQUAL(state.id(), reply.src);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloIdDiffersFromCachedIdRefused()
{
    using namespace dqvn;

    // The address was dialed because the cache says which node is at it.  A
    // peer answering from that address as a different node is not that node:
    // the hello is refused, and the address keeps the identity the cache had
    // for it, so every later attempt is held to the same expectation.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peeraswered1");

    JoiningThread server_thread([&listener, &server_state]() {
        serve_refused_hello(
            listener,
            [&server_state](boost::asio::ip::tcp::socket& sock) {
                return send_hello(sock, server_state, "ocm-test-server",
                                  {"127.0.0.1:16230"});
            });
    });

    ScratchPeerCache scratch("dqvn-ocm-cached-id-mismatch-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);
    scratch.cache().set_peer_id("test", peer, "N_peerexpected1");

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the id cached for the dialed address: " + log,
        log.find("N_peerexpected1") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the id the peer answered with: " + log,
        log.find("N_peeraswered1") != std::string::npos);

    // The address keeps the identity it had: the peer that answered did not
    // get to replace it.
    const std::optional<PeerInfo> info =
        scratch.cache().peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the dialed address is still cached",
                           info.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_peerexpected1"), info->id);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testKnownIdWithDifferentKeyRefused()
{
    using namespace dqvn;

    // The dialed address carries no identity at all: it was learned from an
    // IRC nick, a DNS seed or a fallback seed, so the check against the cached
    // entry for the address has nothing to compare.  The id the peer presents
    // is one the cache already knows, pinned there to another key, so this
    // peer cannot be that node wherever it answers from: the hello is refused
    // with ERR_NODE_AUTH_FAIL and nothing from it is recorded for the address.
    LoopbackListener listener;
    const auto other_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state = make_state("N_peerknownal1");

    std::atomic<bool> error_ok(false);

    JoiningThread server_thread([&listener, &server_state, &error_ok]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (ec)
            return;

        if (!send_hello(sock, server_state, "ocm-test-server",
                        {"127.0.0.1:16230"}))
            return;

        // The refusal is reported to the peer as error_v1 carrying
        // ERR_NODE_AUTH_FAIL (203) before the connection is dropped.
        boost::asio::streambuf read_buf;
        boost::asio::read_until(sock, read_buf, '\n', ec);
        if (ec)
            return;
        std::istream is(&read_buf);
        std::string line;
        std::getline(is, line);
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty())
            return;
        try {
            const Message resp = Message::deserialize(line);
            if (resp.header().msgType != "error_v1")
                return;
            const std::string json_str = [&]() {
                const std::vector<uint8_t> bytes =
                    Base64::decode(resp.header().payload);
                return Bytes::to_string(bytes);
            }();
            const nlohmann::json j = nlohmann::json::parse(json_str);
            if (j.contains("errorNum") && j["errorNum"].is_number_integer()
                && j["errorNum"].get<int>() == ERR_NODE_AUTH_FAIL) {
                error_ok.store(true);
            }
        } catch (const std::exception&) {
        }
    });

    ScratchPeerCache scratch("dqvn-ocm-known-id-key-mismatch-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);
    // The id is known from an earlier contact and pinned to another key.
    scratch.cache().add_identity("test", "N_peerknownal1",
                                 other_kp.public_key_pem());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the by-id key mismatch: " + log,
        log.find("presented a public key that differs from the one cached for "
                 "that id") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "error_v1 with ERR_NODE_AUTH_FAIL should have been received",
        error_ok.load());

    // The refused hello identified nothing: the address stays anonymous and
    // the identity pinned for the id is untouched.
    const std::optional<PeerInfo> info =
        scratch.cache().peer_info("test", peer);
    CPPUNIT_ASSERT_MESSAGE("the dialed address is still cached",
                           info.has_value());
    CPPUNIT_ASSERT_MESSAGE("the refused hello identified the address",
                           info->id.empty());
    CPPUNIT_ASSERT_MESSAGE("the refused hello pinned a key for the address",
                           info->pubkey.empty());
    const std::optional<PeerInfo> known =
        scratch.cache().identity_info("test", "N_peerknownal1");
    CPPUNIT_ASSERT_MESSAGE("the known identity is still cached",
                           known.has_value());
    CPPUNIT_ASSERT_EQUAL(other_kp.public_key_pem(), known->pubkey);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testKnownIdWithoutKeyPinsKey()
{
    using namespace dqvn;

    // An id learned from a peer exchange carries no key when the response that
    // named it had none.  The first hello from that id pins the key it
    // presents, exactly as the node's inbound path pins it, so both ends of a
    // link bind the id to a key the same way.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peerknownal1");

    std::atomic<bool> got_reply(false);

    JoiningThread server_thread([&listener, &server_state, &got_reply]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        listener.acceptor().accept(sock, ec);
        if (ec)
            return;
        if (!send_hello(sock, server_state, "ocm-test-server",
                        {listener.address()}))
            return;

        // The manager answers with its own hello once it has accepted ours.
        boost::asio::streambuf buf;
        boost::asio::read_until(sock, buf, '\n', ec);
        got_reply.store(!ec);
    });

    ScratchPeerCache scratch("dqvn-ocm-known-id-pin-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);
    scratch.cache().add_identity("test", "N_peerknownal1");

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");

    bool connected = false;
    std::string remote_id;
    std::string error_msg;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-known-id-pin-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket>,
                   std::string id,
                   std::string error) {
                   remote_id = std::move(id);
                   error_msg = std::move(error);
                   connected = error_msg.empty();
               });

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the handshake succeeded: " + error_msg, connected);
    CPPUNIT_ASSERT_EQUAL(std::string("N_peerknownal1"), remote_id);
    CPPUNIT_ASSERT_MESSAGE("the peer read the manager's hello reply",
                           got_reply.load());

    const std::optional<PeerInfo> known =
        scratch.cache().identity_info("test", "N_peerknownal1");
    CPPUNIT_ASSERT_MESSAGE("the known id is still cached", known.has_value());
    CPPUNIT_ASSERT_EQUAL(server_state.keypair()->public_key_pem(),
                         known->pubkey);

    mgr->stop();
    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testRefusedHelloDoesNotPinKey()
{
    using namespace dqvn;

    // A hello that is refused must leave nothing behind.  Here the id it
    // presents is known without a key, so the by-id check passes, but the
    // address dialed is cached as a different node, so the hello is refused:
    // the key it presented must not be pinned for the id it claimed.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peerknownal1");

    JoiningThread server_thread([&listener, &server_state]() {
        serve_refused_hello(
            listener,
            [&server_state](boost::asio::ip::tcp::socket& sock) {
                return send_hello(sock, server_state, "ocm-test-server",
                                  {"127.0.0.1:16230"});
            });
    });

    ScratchPeerCache scratch("dqvn-ocm-refused-hello-pin-test");
    const Peer peer = listener.peer();
    scratch.cache().add("test", peer);
    scratch.cache().set_peer_id("test", peer, "N_otherexpected1");
    scratch.cache().add_identity("test", "N_peerknownal1");

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the address id mismatch: " + log,
        log.find("N_otherexpected1") != std::string::npos);

    // The refused hello pinned no key for the id it claimed.
    const std::optional<PeerInfo> known =
        scratch.cache().identity_info("test", "N_peerknownal1");
    CPPUNIT_ASSERT_MESSAGE("the known identity is still cached",
                           known.has_value());
    CPPUNIT_ASSERT_MESSAGE("a refused hello pinned a key for the id it claimed",
                           known->pubkey.empty());

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloWithoutKeypairDoesNotEscapeHandler()
{
    using namespace dqvn;

    // A component whose signing key is missing builds a hello that cannot be
    // signed: Message's constructor throws.  The build happens inside the
    // manager's read handler (the peer's hello has just been read), and an
    // exception escaping a completion handler unwinds the io_context and takes
    // the component's event loop with it -- the whole process, for a caller
    // that does not wrap run().  The client helper deliberately carries on when
    // its configured keypair fails to load, so this is a state a client can be
    // in.
    //
    // The attempt must fail instead, with the reason logged, and the loop must
    // return normally.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_keylessserver1");

    JoiningThread server_thread([&listener, &server_state]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        // Send a valid hello, and do not wait for the manager's reply: it
        // cannot build one, and a failure in this test must not leave the
        // thread blocked in a read that never completes (the assertion below
        // unwinds past the cleanup that would close the socket).
        send_hello(sock, server_state, "ocm-test-server",
                   {listener.address()});
    });

    ScratchPeerCache scratch("dqvn-ocm-keyless-test");
    scratch.cache().add("test", listener.peer());

    // No keypair: this is the state under test.
    ComponentState state("C_keylessclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    bool handler_socket_null = false;
    std::string handler_error;

    LogCapture log(Severity::error);

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-keyless-test",
               nlohmann::json::object(),
               1,       // maxRetries (one attempt: the failure ends the pass)
               1,       // tcpTimeout
               60,      // maxClockSkew
               10,      // helloTimeout (should never fire)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   handler_called = true;
                   handler_socket_null = !socket;
                   handler_error = std::move(error);
               });

    // Bounded rather than io.run(): the failure under test is the exception
    // escaping this call, which cppunit reports as an error rather than a
    // failure.
    io.run_for(std::chrono::seconds(20));

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
    CPPUNIT_ASSERT_MESSAGE("no socket should have been handed over",
                           handler_socket_null);
    CPPUNIT_ASSERT_MESSAGE("the pass should have ended, got: " + handler_error,
                           !handler_error.empty());

    // The attempt failed for the reason under test, at the point it was built,
    // rather than the exception reaching the loop.
    const std::string log_text = log.text();
    CPPUNIT_ASSERT_MESSAGE("the hello build failure should be logged",
        log_text.find("failed to build or send our hello") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the log should name the missing keypair: "
                               + log_text,
        log_text.find("keypair") != std::string::npos);

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundHandshakeSuite::testHelloWithInvalidUtf8DoesNotEscapeHandler()
{
    using namespace dqvn;

    // The other way our hello can fail to reach the wire: it carries text that
    // is not valid UTF-8 (a user agent or a comment taken from configuration),
    // which the frame cannot be built or serialized from.  This runs in the
    // read handler, after the peer's hello was read, so it must be contained as
    // well -- and the attempt must end there, not sit waiting: the hello timer
    // was cancelled when the peer's hello arrived, so nothing else would end
    // it.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_utf8server1");

    JoiningThread server_thread([&listener, &server_state]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        // Send a valid hello and do not wait for a reply: the manager cannot
        // build one, and a failing test must not leave this thread blocked.
        send_hello(sock, server_state, "ocm-test-server",
                   {listener.address()});
    });

    ScratchPeerCache scratch("dqvn-ocm-bad-utf8-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_utf8client1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    bool handler_called = false;
    bool handler_socket_null = false;

    LogCapture log(Severity::error);

    mgr->start(state,
               ConnectionType::client,
               // A user agent that is not valid UTF-8: "\xff" cannot appear in
               // a UTF-8 string.
               std::string("dqvn-ocm-bad-utf8-\xff\xfe"),
               nlohmann::json::object(),
               1,       // maxRetries (one attempt: the failure ends the pass)
               1,       // tcpTimeout
               60,      // maxClockSkew
               10,      // helloTimeout (should never fire)
               0,       // peerDiscoveryInterval (0 = disabled)
               0,       // idlePingTimeout (0 = disabled)
               0,       // pongTimeout (0 = disabled)
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string /*error*/) {
                   handler_called = true;
                   handler_socket_null = !socket;
               });

    // Bounded rather than io.run(): the failure under test is an exception
    // escaping this call, which cppunit reports as an error rather than a
    // failure.
    io.run_for(std::chrono::seconds(20));

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
    CPPUNIT_ASSERT_MESSAGE("no socket should have been handed over",
                           handler_socket_null);

    // The frame was refused where it was built -- Message's constructor
    // serializes the payload it signs, so the unusable text is found there --
    // and the attempt ended there rather than waiting for a timer that is no
    // longer armed.
    const std::string log_text = log.text();
    CPPUNIT_ASSERT_MESSAGE("the serialization failure should be logged: "
                               + log_text,
        log_text.find("failed to build or send our hello") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the log should name the bad text: " + log_text,
        log_text.find("UTF-8") != std::string::npos);

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

void
OutboundHandshakeSuite::testReplayedHelloRefused()
{
    using namespace dqvn;

    // The same serialized nodeHello_v1 is offered on two successive attempts.
    // The first attempt accepts it; the second is a replay and must be
    // refused.  The manager holds no per-connection hello state -- the message
    // history is the component's -- so the repeat is recognized across
    // attempts.  Without that, a captured hello could be replayed inside the
    // clock-skew window without the replayer holding any private key, since
    // the frame's signature still verifies.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_replayserver1");

    std::string hello_frame;
    {
        auto nh = std::make_unique<NodeHelloPayload>();
        nh->id = server_state.id();
        nh->userAgent = "ocm-replay-server";
        nh->publicKey = server_state.keypair()->public_key_pem();
        nh->publicKeyFingerprint = server_state.keypair()->fingerprint_wire();
        nh->listeningOn = {listener.address()};
        nh->networkParams = test_network_params();
        Message msg(std::move(nh), server_state, "*", dqvn::now() + 30);
        hello_frame = msg.serialize();
    }

    std::atomic<std::size_t> replay_reply_bytes(0);

    JoiningThread server_thread(
        [&listener, &hello_frame, &replay_reply_bytes]() {
            boost::system::error_code ec;

            // First connection: the hello exchange completes.
            boost::asio::ip::tcp::socket first(listener.io());
            if (!accept_with_deadline(listener.acceptor(), first, 10000))
                return;
            boost::asio::write(first, boost::asio::buffer(hello_frame), ec);
            if (ec)
                return;
            {
                boost::asio::streambuf buf;
                boost::asio::read_until(first, buf, '\n', ec);
                if (ec)
                    return;
            }

            // Second connection: the identical frame.  The manager refuses a
            // replay without a reply, so this read ends with the connection
            // closing and nothing buffered.
            boost::asio::ip::tcp::socket second(listener.io());
            if (!accept_with_deadline(listener.acceptor(), second, 10000))
                return;
            boost::asio::write(second, boost::asio::buffer(hello_frame), ec);
            if (ec)
                return;
            boost::asio::streambuf reply;
            boost::asio::read_until(second, reply, '\n', ec);
            replay_reply_bytes.store(reply.size());
        });

    ScratchPeerCache scratch("dqvn-ocm-hello-replay-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    // The node configures this in production; the test sets it explicitly so
    // the hello replay check is enabled.
    state.set_message_history_limits(64, 64);

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");

    // Put the teardown on every path: an assertion that throws out of the
    // handler unwinds past the cleanup at the end of the test.
    ConnectionTestGuard guard;
    guard.add(*mgr);
    guard.add(listener.acceptor());

    LogCapture log(Severity::warn);

    int handler_calls = 0;
    std::string first_error;
    std::string second_error;

    // std::function, not auto: the first call's handler starts the second
    // attempt.  A budget of zero means either attempt ends the pass.
    std::function<void()> start_manager;
    start_manager = [&]() {
        mgr->start(state,
                   ConnectionType::client,
                   "dqvn-ocm-hello-replay-test",
                   nlohmann::json::object(),
                   0,       // maxRetries (one attempt per pass)
                   1,       // tcpTimeout
                   60,      // maxClockSkew
                   10,      // helloTimeout (should never fire)
                   0,       // peerDiscoveryInterval (0 = disabled)
                   0,       // idlePingTimeout (0 = disabled)
                   0,       // pongTimeout (0 = disabled)
                   [&](std::shared_ptr<boost::asio::ip::tcp::socket>,
                       std::string,
                       std::string error) {
                       const int call = ++handler_calls;
                       if (call == 1) {
                           first_error = error;
                           // End the handshake and dial the same peer again;
                           // the peer answers every attempt with the frame it
                           // sent the first time.
                           mgr->stop();
                           start_manager();
                       } else {
                           second_error = error;
                       }
                   });
    };

    start_manager();
    io.run_for(std::chrono::seconds(20));

    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "the handshake and the refused replay should each report once",
        2, handler_calls);
    CPPUNIT_ASSERT_MESSAGE("the first handshake failed: " + first_error,
                           first_error.empty());
    CPPUNIT_ASSERT_MESSAGE(
        "the replay should fail the attempt, not connect: " + second_error,
        second_error.find("no peers to try") != std::string::npos);

    // A refused hello gets no error_v1 and no goodbye_v1: the peer must not
    // be given a reply it can use to consume resources or amplify traffic.
    CPPUNIT_ASSERT_MESSAGE(
        "the replayed hello was answered with a frame",
        replay_reply_bytes.load() == 0);

    const std::string log_text = log.text();
    CPPUNIT_ASSERT_MESSAGE("the replay should be logged: " + log_text,
                           log_text.find("replayed hello") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the replay reason should name the duplicate: "
                               + log_text,
                           log_text.find("already seen") != std::string::npos);

    // Only the accepted hello is in the history; the refused replay added
    // nothing, and the manager's own outbound hello is not recorded.
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         state.message_history().message_id_count());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         state.message_history().nonce_count());

    // Clean up.
    mgr->stop();
    listener.acceptor().close();
    server_thread.join();
}

namespace
{
    // Run a node-type manager against `listener`, whose fake peer answered
    // with a nodeHello built by the caller, until the attempt is refused.  The
    // hello is checked against `network_params`.  Returns the log captured at
    // info level, which carries the refusal's reason and code.
    std::string run_refused_node_hello(LoopbackListener& listener,
                                       ScratchPeerCache& scratch,
                                       dqvn::ComponentState& state,
                                       const nlohmann::json& network_params,
                                       bool& handler_called)
    {
        using namespace dqvn;

        // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
        boost::asio::io_context& io = dqvn_test::io_context_for_test();
        auto mgr = std::make_shared<OutboundConnectionManager>(
            io, scratch.cache(), "test");

        ConnectionTestGuard guard;
        guard.add(*mgr);
        guard.add(listener.acceptor());

        LogCapture log(Severity::info);
        mgr->set_listening_on({"127.0.0.1:16230"});
        mgr->start(state,
                   ConnectionType::node,
                   "dqvn-ocm-hello-semantic-test",
                   network_params,
                   0, 1, 60, 10, 0, 0, 0,
                   [&handler_called](
                       std::shared_ptr<boost::asio::ip::tcp::socket>,
                       std::string,
                       std::string) {
                       handler_called = true;
                   });
        io.run();
        mgr->stop();
        return log.text();
    }
}

void
OutboundHandshakeSuite::testHelloSignatureMismatchSendsErrorV1()
{
    using namespace dqvn;

    // A hello whose publicKey names a key that did not sign the frame proves
    // nothing: the signature must verify against the key the hello presents.
    // The frame is otherwise well formed and its id is valid, so the dialer
    // answers with error_v1 carrying ERR_SIGNATURE_MISMATCH before closing,
    // and the error names the hello it refuses.
    LoopbackListener listener;
    const auto other_kp = crypto::Ed25519KeyPair::generate();
    ComponentState server_state = make_state("N_peersigbad1");
    std::string hello_msg_id;
    HelloReply reply;

    JoiningThread server_thread(
        [&listener, &server_state, &other_kp, &hello_msg_id, &reply]() {
            boost::asio::ip::tcp::socket sock(listener.io());
            if (!accept_with_deadline(listener.acceptor(), sock, 10000))
                return;
            if (!send_node_hello_with_key(sock, server_state,
                                          other_kp.public_key_pem(),
                                          listener.address(), hello_msg_id))
                return;
            reply = read_hello_reply(sock);
        });

    ScratchPeerCache scratch("dqvn-ocm-hello-signature-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the signature check: " + log,
        log.find("[107]") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_SIGNATURE_MISMATCH),
                         reply.error_num);
    CPPUNIT_ASSERT_EQUAL(server_state.id(), reply.dest);
    CPPUNIT_ASSERT_EQUAL(state.id(), reply.src);
    CPPUNIT_ASSERT_EQUAL(hello_msg_id, reply.in_response_to);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloEmptyPublicKeySendsErrorV1()
{
    using namespace dqvn;

    // A hello with no publicKey cannot prove the identity it claims.  The
    // dialer refuses it as an invalid payload (108) rather than letting the
    // key loader's exception end the attempt without a word, and the id it
    // names is valid so the peer is told why.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peernokey1");
    HelloReply reply;

    JoiningThread server_thread([&listener, &server_state, &reply]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        std::string msg_id;
        if (!send_node_hello_with_key(sock, server_state, std::string(),
                                      listener.address(), msg_id))
            return;
        reply = read_hello_reply(sock);
    });

    ScratchPeerCache scratch("dqvn-ocm-hello-empty-key-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the payload check: " + log,
        log.find("[108]") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the missing publicKey: " + log,
        log.find("no publicKey") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_PAYLOAD_INVALID),
                         reply.error_num);
    CPPUNIT_ASSERT_EQUAL(server_state.id(), reply.dest);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloMalformedPublicKeySendsErrorV1()
{
    using namespace dqvn;

    // A publicKey that is present but is not a parseable Ed25519 PEM is the
    // same refusal as an empty one: the payload, not the protocol, is at
    // fault, and the loader's std::runtime_error must not escape the read
    // handler.  Ed25519 is the only identity algorithm, so a truncated or
    // corrupted PEM is refused rather than tried as another key type.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peergarbagekey1");
    HelloReply reply;

    JoiningThread server_thread([&listener, &server_state, &reply]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        const std::string bad_pem =
            "-----BEGIN PUBLIC KEY-----\n"
            "AAAA\n"
            "-----END PUBLIC KEY-----\n";
        std::string msg_id;
        if (!send_node_hello_with_key(sock, server_state, bad_pem,
                                      listener.address(), msg_id))
            return;
        reply = read_hello_reply(sock);
    });

    ScratchPeerCache scratch("dqvn-ocm-hello-bad-key-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the payload check: " + log,
        log.find("[108]") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the unparseable publicKey: " + log,
        log.find("not a valid Ed25519 public key PEM") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_PAYLOAD_INVALID),
                         reply.error_num);
    CPPUNIT_ASSERT_EQUAL(server_state.id(), reply.dest);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloRsaPublicKeySendsErrorV1()
{
    using namespace dqvn;

    // A well-formed RSA SubjectPublicKeyInfo PEM is not an Ed25519 PEM, and RSA
    // is for LoTW certificates only, never an identity key.  The dialer's
    // algorithm-agnostic loader can read it (task 33 moved the hello load off
    // the Ed25519-only loader), so the refusal must come from the shared
    // identity-algorithm rule the payload validator also applies, not from the
    // loader failing to parse the body.  The report is still 108 and the detail
    // still names the rule, exactly as before the refactor.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peerrsakey1");
    HelloReply reply;

    static const std::string rsa_pem =
        crypto::RsaKeyPair::generate(2048).public_key_pem();

    JoiningThread server_thread([&listener, &server_state, &reply]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        std::string msg_id;
        if (!send_node_hello_with_key(sock, server_state, rsa_pem,
                                      listener.address(), msg_id))
            return;
        reply = read_hello_reply(sock);
    });

    ScratchPeerCache scratch("dqvn-ocm-hello-rsa-key-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the payload check: " + log,
        log.find("[108]") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the RSA rule: " + log,
        log.find("RSA is for LoTW certificates only") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the refusal says the key parsed as RSA: " + log,
                           log.find("is a rsa key") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_PAYLOAD_INVALID),
                         reply.error_num);
    CPPUNIT_ASSERT_EQUAL(server_state.id(), reply.dest);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloNetworkMismatchSendsErrorV1()
{
    using namespace dqvn;

    // A node that answers for a different network cannot be part of this one.
    // The dialer validates the network parameters it was configured with and
    // reports the incompatibility as ERR_NETWORK_MISMATCH (200) before
    // closing.  Both objects are otherwise well formed, so the payload
    // validator passes and the difference is the only fault.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peerothernet1");
    HelloReply reply;

    nlohmann::json other_network = test_network_params();
    other_network["name"] = "other";

    JoiningThread server_thread(
        [&listener, &server_state, &other_network, &reply]() {
            boost::asio::ip::tcp::socket sock(listener.io());
            if (!accept_with_deadline(listener.acceptor(), sock, 10000))
                return;
            std::string msg_id;
            if (!send_node_hello_with_params(sock, server_state,
                                             other_network, msg_id))
                return;
            reply = read_hello_reply(sock);
        });

    ScratchPeerCache scratch("dqvn-ocm-hello-network-mismatch-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("N_testnode1");
    nlohmann::json network_params = test_network_params();

    bool handler_called = false;
    const std::string log = run_refused_node_hello(
        listener, scratch, state, network_params, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the network check: " + log,
        log.find("[200]") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names both networks: " + log,
        log.find("local=\"test\"") != std::string::npos
            && log.find("peer=\"other\"") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_NETWORK_MISMATCH),
                         reply.error_num);
    CPPUNIT_ASSERT_EQUAL(server_state.id(), reply.dest);
    CPPUNIT_ASSERT_EQUAL(state.id(), reply.src);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloMissingNetworkParamsSendsErrorV1()
{
    using namespace dqvn;

    // networkParams is required in a nodeHello_v1, and the payload validator
    // owns that rule: a peer that omits it has sent a payload the protocol does
    // not define, so the refusal is ERR_PAYLOAD_INVALID (108) rather than the
    // ERR_NETWORK_MISMATCH (200) that a well-formed but incompatible object
    // draws.  The dialer can address the id the hello named, so it answers with
    // error_v1 carrying the code before closing.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peernoparams1");
    HelloReply reply;

    JoiningThread server_thread([&listener, &server_state, &reply]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        std::string msg_id;
        if (!send_node_hello_with_params(sock, server_state,
                                         nlohmann::json(), msg_id))
            return;
        reply = read_hello_reply(sock);
    });

    ScratchPeerCache scratch("dqvn-ocm-hello-no-params-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("N_testnode1");
    nlohmann::json network_params = test_network_params();

    bool handler_called = false;
    const std::string log = run_refused_node_hello(
        listener, scratch, state, network_params, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the payload check: " + log,
        log.find("[108]") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the missing parameters: " + log,
        log.find("networkParams is missing") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_PAYLOAD_INVALID),
                         reply.error_num);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloMalformedNetworkParamsSendsErrorV1()
{
    using namespace dqvn;

    // A networkParams object that is present but does not have the shape
    // protocol.md defines (here: no hashProfiles) is refused by the payload
    // validator as ERR_PAYLOAD_INVALID (108), not as the ERR_NETWORK_MISMATCH
    // (200) that a well-formed object with different values draws.  The check
    // runs before the comparison against the local network, so the peer is told
    // its payload is malformed rather than that its network differs, and the
    // comparison never reads a field that is not there.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peermalformed1");
    HelloReply reply;

    nlohmann::json malformed = test_network_params();
    malformed.erase("hashProfiles");

    JoiningThread server_thread(
        [&listener, &server_state, &malformed, &reply]() {
            boost::asio::ip::tcp::socket sock(listener.io());
            if (!accept_with_deadline(listener.acceptor(), sock, 10000))
                return;
            std::string msg_id;
            if (!send_node_hello_with_params(sock, server_state, malformed,
                                             msg_id))
                return;
            reply = read_hello_reply(sock);
        });

    ScratchPeerCache scratch("dqvn-ocm-hello-bad-params-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("N_testnode1");
    bool handler_called = false;
    const std::string log = run_refused_node_hello(
        listener, scratch, state, test_network_params(), handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the payload check: " + log,
        log.find("[108]") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the malformed field: " + log,
        log.find("is missing \"hashProfiles\"") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the manager answered the refused hello",
                           reply.received);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(ERR_PAYLOAD_INVALID),
                         reply.error_num);
    CPPUNIT_ASSERT_EQUAL(server_state.id(), reply.dest);
    CPPUNIT_ASSERT_MESSAGE("the connection closed after the error",
                           reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testHelloWithMalformedIdSendsNoFrame()
{
    using namespace dqvn;

    // A hello whose id is not valid component id syntax has no identity this
    // component can address: an attacker-supplied string must never become a
    // frame's destination (the send path treats an invalid dest as an
    // internal fault and stops the process).  The refusal is reported in the
    // log and the connection is closed with no frame, exactly as the
    // listening node handles the same id.
    LoopbackListener listener;
    // The fake peer's ComponentState carries the malformed id, so the frame's
    // header src and payload id agree on it: only the id's syntax is wrong.
    ComponentState server_state = make_state("X_bad");
    HelloReply reply;

    JoiningThread server_thread([&listener, &server_state, &reply]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        std::string msg_id;
        if (!send_node_hello_with_key(
                sock, server_state, server_state.keypair()->public_key_pem(),
                listener.address(), msg_id))
            return;
        reply = read_hello_reply(sock);
    });

    ScratchPeerCache scratch("dqvn-ocm-hello-bad-id-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is the id check: " + log,
        log.find("[113]") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the refusal names the malformed id: " + log,
                           log.find("X_bad") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "no frame may be addressed to a malformed id", !reply.received);
    CPPUNIT_ASSERT_MESSAGE("the connection was closed", reply.closed_after);

    listener.acceptor().close();
}

void
OutboundHandshakeSuite::testNonHelloAnswerSendsNoFrame()
{
    using namespace dqvn;

    // The dialed peer answers with a well-formed message that is not a hello
    // at all.  This manager reads only the hello's payload id, so it has no
    // identity to address; the refusal is classified as
    // ERR_ID_TYPE_MISMATCH (114) in the log and the connection closes without
    // a frame.
    LoopbackListener listener;
    ComponentState server_state = make_state("N_peernonhello1");
    HelloReply reply;

    JoiningThread server_thread([&listener, &server_state, &reply]() {
        boost::system::error_code ec;
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;

        auto ping = std::make_unique<PingPayload>();
        ping->id = 1;
        Message msg(std::move(ping), server_state, "*", dqvn::now() + 30);
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        if (ec)
            return;

        reply = read_hello_reply(sock);
    });

    ScratchPeerCache scratch("dqvn-ocm-non-hello-answer-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");
    bool handler_called = false;
    const std::string log = run_refused_hello(scratch, state, handler_called);

    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the refused hello is reported", handler_called);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal names the unexpected message type: " + log,
        log.find("expected hello, got ping_v1") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "the refusal is ERR_ID_TYPE_MISMATCH: " + log,
        log.find("[114]") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(
        "no frame may be addressed to an id this manager never read",
        !reply.received);
    CPPUNIT_ASSERT_MESSAGE("the connection was closed", reply.closed_after);

    listener.acceptor().close();
}
