// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Validation of the messages that arrive on an established connection: who
// signed them, and what the manager does when the signature is not the
// originator's.

#include "test_connection_manager_common.h"

#include <mutex>

#include <crypto/RsaKeyPair.h>
#include <optional>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_ocm_test;

namespace
{
    // Reads newline-terminated frames from the fake peer's socket, with a
    // deadline per frame.  The fake peer runs on the listener's io_context, so
    // the read is driven there; the reply the manager sends is what is being
    // waited for.  Returns the frame without its terminator, or nothing when
    // none arrived in time: a reply that never comes must fail the assertion
    // that wanted it rather than block the whole test binary.
    //
    // The buffer spans calls: one socket read can carry several frames (the
    // manager's error_v1 and goodbye_v1 are often written back to back), and
    // async_read_until pulls any trailing bytes into the buffer.  Keeping the
    // buffer across calls preserves those bytes for the next frame.
    class FrameReader
    {
    public:
        std::optional<std::string> read(boost::asio::ip::tcp::socket& sock,
                                        boost::asio::io_context& io,
                                        std::chrono::milliseconds timeout)
        {
            bool got_frame = false;

            // The deadline ends a wait that would otherwise never finish, so a
            // missing reply fails the test instead of hanging it.  Closing the
            // socket is what ends the read, leaving the context no work to do.
            boost::asio::steady_timer deadline(io, timeout);
            deadline.async_wait(
                [&sock](const boost::system::error_code& ec) {
                    if (ec)
                        return;
                    boost::system::error_code ignored;
                    sock.close(ignored);
                });

            boost::asio::async_read_until(
                sock, buf_, '\n',
                [&got_frame, &deadline](const boost::system::error_code& ec,
                                        std::size_t) {
                    got_frame = !ec;
                    deadline.cancel();
                });

            // A stopped context must be restarted before it will run again.
            io.restart();
            io.run();
            if (!got_frame)
                return std::nullopt;

            std::istream is(&buf_);
            std::string line;
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            return line;
        }

    private:
        boost::asio::streambuf buf_;
    };

    std::optional<std::string> read_frame_with_deadline(
        boost::asio::ip::tcp::socket& sock,
        boost::asio::io_context& io,
        std::chrono::milliseconds timeout)
    {
        FrameReader reader;
        return reader.read(sock, io, timeout);
    }

    // An installed originator key lookup that knows one client id.  Used to
    // show that the owner's resolver is consulted before the manager's own
    // peer cache, and for ids of either namespace.
    std::optional<std::string> lookup_client_key(const std::string& id)
    {
        if (id == "C_cachedclient1")
            return std::string("lookup-key");
        return std::nullopt;
    }

    // An installed originator key lookup that knows one node id and the public key it was built with.  This is the
    // resolver an owner installs to cover caches the manager cannot see, so a key it returns must be used to
    // verify a relayed message, not merely noted as present.
    class OneNodeKeyLookup
    {
    public:
        OneNodeKeyLookup(std::string id, std::string pubkey_pem)
            : id_(std::move(id)), pubkey_pem_(std::move(pubkey_pem))
        {
        }

        std::optional<std::string> operator()(const std::string& id) const
        {
            if (id == id_)
                return pubkey_pem_;
            return std::nullopt;
        }

    private:
        std::string id_;
        std::string pubkey_pem_;
    };

    // Drive one malformed-frame case against a connecting manager.  The fake
    // peer completes the handshake and then sends `frame` as one line.  A
    // frame that is not a single JSON object is a framing violation
    // (protocol.md, "Framing"): the manager must answer error_v1
    // (ERR_BAD_FRAME, empty inResponseTo) and goodbye_v1 (shouldReconnect
    // false), close, and report the disconnect to its owner.  `what` names the
    // case for the failure messages.
    void
    run_malformed_frame_case(const std::string& frame, const std::string& what)
    {
        using namespace dqvn;

        LoopbackListener listener;
        ComponentState server_state = make_state("N_badframeserver1");

        std::atomic<int> error_num(-1);
        std::atomic<bool> in_response_empty(false);
        std::atomic<bool> got_goodbye(false);
        std::atomic<bool> goodbye_reconnect(true);

        JoiningThread server_thread(
            [&listener, &server_state, &frame, &error_num, &in_response_empty,
             &got_goodbye, &goodbye_reconnect]() {
                boost::system::error_code ec;
                boost::asio::ip::tcp::socket sock(listener.io());
                listener.acceptor().accept(sock, ec);
                if (ec)
                    return;
                if (!serve_hello(sock, server_state))
                    return;

                const std::string line = frame + "\n";
                boost::asio::write(sock, boost::asio::buffer(line), ec);
                if (ec)
                    return;

                // error_v1 first, then goodbye_v1, then the close.
                FrameReader reader;
                const std::optional<std::string> first = reader.read(
                    sock, listener.io(), std::chrono::milliseconds(3000));
                if (first) {
                    try {
                        const Message resp = Message::deserialize(*first);
                        if (resp.header().msgType == "error_v1") {
                            const auto& e =
                                static_cast<const ErrorPayload&>(resp.payload());
                            error_num.store(e.errorNum);
                            in_response_empty.store(e.inResponseTo.empty());
                        }
                    } catch (...) {
                        // error_num stays -1
                    }
                }
                const std::optional<std::string> second = reader.read(
                    sock, listener.io(), std::chrono::milliseconds(3000));
                if (second) {
                    try {
                        const Message resp = Message::deserialize(*second);
                        if (resp.header().msgType == "goodbye_v1") {
                            got_goodbye.store(true);
                            const auto& g =
                                static_cast<const GoodbyePayload&>(resp.payload());
                            goodbye_reconnect.store(g.shouldReconnect);
                        }
                    } catch (...) {
                        // got_goodbye stays false
                    }
                }
            });

        ScratchPeerCache scratch("dqvn-ocm-malformed-frame-test");
        scratch.cache().add("test", listener.peer());

        ComponentState state = make_state("C_testclient1");

        // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
        boost::asio::io_context& io = dqvn_test::io_context_for_test();
        auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

        // The framing violation is the manager's own decision to close, so the
        // owner must be told: a connection left established with no read armed
        // would hold capacity forever.
        std::atomic<bool> disconnected(false);
        mgr->set_disconnect_handler(
            [&disconnected](const std::string&) {
                disconnected.store(true);
            });

        mgr->start(state,
                   ConnectionType::client,
                   "dqvn-ocm-malformed-frame-test",
                   nlohmann::json::object(),
                   0, 1, 60, 10, 0, 0, 0,
                   [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                      std::string,
                      std::string) {});

        io.run();
        server_thread.join();

        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            what + ": must be reported as ERR_BAD_FRAME (7)",
            7, error_num.load());
        CPPUNIT_ASSERT_MESSAGE(
            what + ": the error_v1 must carry an empty inResponseTo "
                   "(no frame parsed, so no msgId to correlate)",
            in_response_empty.load());
        CPPUNIT_ASSERT_MESSAGE(what + ": must be followed by goodbye_v1",
                               got_goodbye.load());
        CPPUNIT_ASSERT_MESSAGE(
            what + ": the goodbye_v1 must not invite an immediate reconnect",
            !goodbye_reconnect.load());
        CPPUNIT_ASSERT_MESSAGE(
            what + ": the manager must report the connection ended, not leave it established",
            disconnected.load());

        mgr->stop();
        listener.acceptor().close();
    }
}

struct OutboundFatalError
{
};

class OutboundValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundValidationSuite);
    CPPUNIT_TEST(testSrcMismatchRejected);
    CPPUNIT_TEST(testRelayedMessageVerifiedAgainstOriginatorKey);
    CPPUNIT_TEST(testKnownOriginatorKeyFromLookupRefusesBadRelayedSignature);
    CPPUNIT_TEST(testRelayedFrameClaimingLocalIdRejected);
    CPPUNIT_TEST(testErrorV1IsNotAnsweredWithErrorV1);
    CPPUNIT_TEST(testOversizedFrameAbortsConnection);
    CPPUNIT_TEST(testUnparseableFrameAbortsConnection);
    CPPUNIT_TEST(testNonObjectFrameAbortsConnection);
    CPPUNIT_TEST(testOriginatorPubkeyDispatchesOnNamespace);
    CPPUNIT_TEST(testDestPolicyRejectedOnReceive);
    CPPUNIT_TEST(testApplicationMessageReachesHandler);
    CPPUNIT_TEST(testOutgoingRelayRefusesRsaOriginatorKey);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSrcMismatchRejected();
    void testRelayedMessageVerifiedAgainstOriginatorKey();
    void testKnownOriginatorKeyFromLookupRefusesBadRelayedSignature();
    void testRelayedFrameClaimingLocalIdRejected();
    void testErrorV1IsNotAnsweredWithErrorV1();
    void testOversizedFrameAbortsConnection();
    void testUnparseableFrameAbortsConnection();
    void testNonObjectFrameAbortsConnection();
    void testOriginatorPubkeyDispatchesOnNamespace();
    void testDestPolicyRejectedOnReceive();
    void testApplicationMessageReachesHandler();
    void testOutgoingRelayRefusesRsaOriginatorKey();
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundValidationSuite);

void
OutboundValidationSuite::testSrcMismatchRejected()
{
    using namespace dqvn;

    // The connecting manager verifies an established message with the key the
    // peer presented in its hello, and the signature covers src, so a message
    // claiming another originator would otherwise be accepted as that
    // identity.  It must be refused with ERR_SRC_MISMATCH instead.
    LoopbackListener listener;

    ComponentState server_state = make_state("N_mismatchserver1");

    std::atomic<int> error_num(-1);

    JoiningThread server_thread(
        [&listener, &server_state, &error_num]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, server_state))
                return;

            // A ping signed with this connection's key but claiming a
            // different originator.
            ComponentState impostor("N_someother1");
            impostor.set_keypair(server_state.keypair());
            auto ping = std::make_unique<PingPayload>();
            ping->id = 5;
            Message msg(std::move(ping), impostor);
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
            if (ec)
                return;

            // The manager must answer with error_v1 / ERR_SRC_MISMATCH
            // rather than a pong.
            boost::asio::streambuf buf;
            boost::asio::read_until(sock, buf, '\n', ec);
            if (ec)
                return;
            std::istream is(&buf);
            std::string line;
            std::getline(is, line);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            try {
                const Message resp = Message::deserialize(line);
                if (resp.header().msgType == "error_v1") {
                    const auto& err =
                        static_cast<const ErrorPayload&>(resp.payload());
                    error_num.store(err.errorNum);
                }
            } catch (...) {
                // error_num stays -1
            }
            // Returning closes the socket, which lets the manager's read
            // loop end and io.run() return.
        });

    ScratchPeerCache scratch("dqvn-ocm-src-mismatch-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-src-mismatch-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();

    server_thread.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a message claiming another src must be refused with ERR_SRC_MISMATCH",
        109, error_num.load());

    mgr->stop();
    listener.acceptor().close();
}

// A node-to-node link carries broadcast messages relayed from a third party,
// signed by their originator rather than by the relaying peer.  Such a message
// is verified with the originator's own key when it is known; when it is not,
// it cannot be verified at all and is accepted on the strength of the relaying
// peer, which is assumed to have verified it before forwarding.  A message
// signed by anyone but its claimed originator is dropped: the relay is not the
// peer's fault, so the link is kept and no error_v1 is sent (task 6).
void
OutboundValidationSuite::testRelayedMessageVerifiedAgainstOriginatorKey()
{
    using namespace dqvn;

    LoopbackListener listener;

    // The peer on the wire, and the originator of the relayed messages.
    ComponentState relay_state = make_state("N_relaynode");
    ComponentState originator_state = make_state("N_originatornode");
    ComponentState impostor_state = make_state("N_impostornode1");

    // The accepted messages, in the order the manager handed them to the relay
    // callback, and whether the refused one drew any reply at all.
    std::mutex relayed_mutex;
    std::vector<std::string> relayed_srcs;
    std::string refusal_reply;
    std::string refused_msg_id;

    JoiningThread server_thread(
        [&listener, &relay_state, &originator_state, &impostor_state,
         &refusal_reply, &refused_msg_id]()
        {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, relay_state))
                return;

            // Relay one qsoSubmission_v1 claiming `src` and signed by `kp`.  A broadcast
            // message is what a node relays onward, and being broadcast it is
            // relayable rather than one-hop, so it is not held to the identity
            // of the peer it arrived from.  A real relay stamps its own id into
            // seenBy as the last hop before forwarding (ttl and seenBy are not
            // signed, so the originator's signature survives), and the manager
            // requires the last entry to name the peer the frame arrived from.
            auto relay_one = [&](const std::string& src,
                                 const std::shared_ptr<crypto::KeyPair>& kp)
            {
                ComponentState origin(src);
                origin.set_keypair(kp);
                auto qso = std::make_unique<QsoSubmissionPayload>();
                qso->matchHash = "match-hash";
                qso->revision = 1;
                qso->payload = "payload";
                qso->keypart = "keypart";
                qso->signature = "callsign-signature";
                qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
                Message msg(std::move(qso), origin);
                msg.prepare_for_relay(relay_state.id());
                const std::string msg_id = msg.header().msgId;
                boost::asio::write(sock, boost::asio::buffer(msg.serialize()),
                                   ec);
                return msg_id;
            };

            // The accepted messages are answered with nothing.  The refused
            // one is answered with an error_v1 addressed to its originator
            // along the return route reversed from seenBy (T47d).
            relay_one("N_neverseennode", impostor_state.keypair());
            relay_one(originator_state.id(), originator_state.keypair());
            refused_msg_id =
                relay_one(originator_state.id(), impostor_state.keypair());
            if (ec)
                return;

            const std::optional<std::string> line = read_frame_with_deadline(
                sock, listener.io(), std::chrono::milliseconds(500));
            if (line)
                refusal_reply = *line;
            // Returning closes the socket, which lets the manager's read loop
            // end and io.run() return.
        });

    ScratchPeerCache scratch("dqvn-ocm-relay-verify-test");
    scratch.cache().add("test", listener.peer());

    // The originator's key is in the peer cache (an identity-only record), so
    // the manager can verify a message relayed from it.
    CPPUNIT_ASSERT(scratch.cache().add_identity(
        "test", "N_originatornode",
        originator_state.keypair()->public_key_pem()));

    ComponentState state = make_state("N_localrelay1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // An accepted broadcast message is handed to the relay callback, which is
    // where the node forwards it to its other node connections: that, and not
    // any reply, is what accepting it means.
    mgr->set_relay_callback(
        [&relayed_mutex, &relayed_srcs](const Message& msg) {
            std::lock_guard<std::mutex> lock(relayed_mutex);
            relayed_srcs.push_back(msg.header().src);
        });

    // ConnectionType::node: this manager dials as a node, and the peer answers
    // with a nodeHello, so the link is node-to-node and relayable.  A node
    // hello must advertise at least one listening address and carry a
    // well-formed networkParams object, or the outbound validator rejects the
    // frame.
    mgr->set_listening_on({"127.0.0.1:16230"});
    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-relay-verify-test",
               test_network_params(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    std::vector<std::string> accepted;
    {
        std::lock_guard<std::mutex> lock(relayed_mutex);
        accepted = relayed_srcs;
    }

    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "only the two messages that passed validation are relayed on",
        static_cast<std::size_t>(2), accepted.size());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message from an unknown originator cannot be verified and "
        "is accepted on the relaying peer's word",
        std::string("N_neverseennode"), accepted[0]);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message signed by its known originator verifies",
        std::string("N_originatornode"), accepted[1]);
    CPPUNIT_ASSERT_MESSAGE(
        "a relayed message that fails validation must be answered with a "
        "routed error_v1 addressed to its originator",
        !refusal_reply.empty());
    const dqvn::Message reply = dqvn::Message::deserialize(refusal_reply);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.header().msgType);
    CPPUNIT_ASSERT_EQUAL(originator_state.id(), reply.header().dest);
    const std::vector<std::string> expected_route = {
        relay_state.id(), originator_state.id()};
    CPPUNIT_ASSERT(reply.header().sourceRoute == expected_route);
    const auto& err =
        static_cast<const dqvn::ErrorPayload&>(reply.payload());
    CPPUNIT_ASSERT_EQUAL(refused_msg_id, err.inResponseTo);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SIGNATURE_MISMATCH),
                         err.errorNum);

    mgr->stop();
    listener.acceptor().close();
}

// The originator key can also come from the owner's resolver rather than the
// manager's own peer cache: a node installs a lookup that covers its node and
// client caches, and a key it returns must be used to verify a relayed
// message.  This locks in the known-key half of the audit: with that key
// present, a message signed by its originator is accepted and a message whose
// signature is bad -- even though it names a known originator -- is dropped
// rather than falling back to the unverified path.
void
OutboundValidationSuite::testKnownOriginatorKeyFromLookupRefusesBadRelayedSignature()
{
    using namespace dqvn;

    LoopbackListener listener;

    ComponentState relay_state = make_state("N_relaynode");
    ComponentState originator_state = make_state("N_originatornode");
    ComponentState impostor_state = make_state("N_impostornode1");

    std::mutex relayed_mutex;
    std::vector<std::string> relayed_srcs;
    std::string refusal_reply;
    std::string refused_msg_id;

    JoiningThread server_thread(
        [&listener, &relay_state, &originator_state, &impostor_state,
         &refusal_reply, &refused_msg_id]()
        {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, relay_state))
                return;

            // Relay one qsoSubmission_v1 claiming `src` and signed by `kp`, with the
            // relaying node's id appended as the last hop.
            auto relay_one = [&](const std::string& src,
                                 const std::shared_ptr<crypto::KeyPair>& kp)
            {
                ComponentState origin(src);
                origin.set_keypair(kp);
                auto qso = std::make_unique<QsoSubmissionPayload>();
                qso->matchHash = "match-hash";
                qso->revision = 1;
                qso->payload = "payload";
                qso->keypart = "keypart";
                qso->signature = "callsign-signature";
                qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
                Message msg(std::move(qso), origin);
                msg.prepare_for_relay(relay_state.id());
                const std::string msg_id = msg.header().msgId;
                boost::asio::write(sock, boost::asio::buffer(msg.serialize()),
                                   ec);
                return msg_id;
            };

            // The valid one first and the bad one last.  The bad one draws a
            // routed error_v1 to its originator, not an error to the relaying
            // peer; the link is kept.
            relay_one(originator_state.id(), originator_state.keypair());
            refused_msg_id =
                relay_one(originator_state.id(), impostor_state.keypair());
            if (ec)
                return;

            const std::optional<std::string> line = read_frame_with_deadline(
                sock, listener.io(), std::chrono::milliseconds(500));
            if (line)
                refusal_reply = *line;
        });

    ScratchPeerCache scratch("dqvn-ocm-relay-lookup-verify-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("N_localrelay2");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");

    // The only source of the originator's key is the resolver: the peer cache
    // above holds the relaying peer's address and no identity for the
    // originator, so a fallback to validate_without_signature() would accept
    // the bad signature and leave the count at one.
    mgr->set_originator_key_lookup(OneNodeKeyLookup(
        originator_state.id(), originator_state.keypair()->public_key_pem()));

    mgr->set_relay_callback(
        [&relayed_mutex, &relayed_srcs](const Message& msg) {
            std::lock_guard<std::mutex> lock(relayed_mutex);
            relayed_srcs.push_back(msg.header().src);
        });

    LogCapture log(Severity::info);

    // A node hello must advertise at least one listening address and carry a
    // well-formed networkParams object.
    mgr->set_listening_on({"127.0.0.1:16230"});
    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-relay-lookup-verify-test",
               test_network_params(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    const std::string logged = log.text();

    std::vector<std::string> accepted;
    {
        std::lock_guard<std::mutex> lock(relayed_mutex);
        accepted = relayed_srcs;
    }

    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "only the correctly signed message is relayed on",
        static_cast<std::size_t>(1), accepted.size());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message signed by its known originator verifies",
        std::string("N_originatornode"), accepted[0]);
    CPPUNIT_ASSERT_MESSAGE(
        "a relayed message with a known originator key and a bad signature "
        "must be answered with a routed error_v1 addressed to its originator",
        !refusal_reply.empty());
    const dqvn::Message reply = dqvn::Message::deserialize(refusal_reply);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.header().msgType);
    CPPUNIT_ASSERT_EQUAL(originator_state.id(), reply.header().dest);
    const std::vector<std::string> expected_route = {
        relay_state.id(), originator_state.id()};
    CPPUNIT_ASSERT(reply.header().sourceRoute == expected_route);
    const auto& err =
        static_cast<const dqvn::ErrorPayload&>(reply.payload());
    CPPUNIT_ASSERT_EQUAL(refused_msg_id, err.inResponseTo);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SIGNATURE_MISMATCH),
                         err.errorNum);
    CPPUNIT_ASSERT_MESSAGE(
        "the known originator key must be used, not skipped as unknown: "
            + logged,
        logged.find("no public key for originator") == std::string::npos);

    mgr->stop();
    listener.acceptor().close();
}

// A relayed message may name a third party in src, but never this component.
// Claiming the local id is spoofing our identity: it must be refused with
// ERR_SRC_MISMATCH and never handed to the relay callback, which would fan it
// out as though this component had originated it.  The link stays.  The frame
// carries only the relaying hop in seenBy, as a forger can, so the routing-loop
// check does not catch it.
void
OutboundValidationSuite::testRelayedFrameClaimingLocalIdRejected()
{
    using namespace dqvn;

    LoopbackListener listener;

    ComponentState relay_state = make_state("N_relaynode");

    std::atomic<int> refusal_error_num(-1);
    std::atomic<int> relayed(0);
    std::string local_id;

    JoiningThread server_thread(
        [&listener, &relay_state, &refusal_error_num, &local_id]()
        {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, relay_state, &local_id))
                return;
            if (local_id.empty())
                return;

            // A broadcast qsoSubmission_v1 is relayable by type.  Its src is the
            // connecting component's own id -- learned from its hello -- and
            // it is signed by the relaying node's key, as an attacker's would
            // be.
            ComponentState spoof(local_id);
            spoof.set_keypair(relay_state.keypair());
            auto qso = std::make_unique<QsoSubmissionPayload>();
            qso->matchHash = "match-hash";
            qso->revision = 1;
            qso->payload = "payload";
            qso->keypart = "keypart";
            qso->signature = "callsign-signature";
            qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
            Message msg(std::move(qso), spoof);
            msg.prepare_for_relay(relay_state.id());
            msg.header_mutable().seenBy = {relay_state.id()};
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
            if (ec)
                return;

            // The manager must answer with error_v1 / ERR_SRC_MISMATCH rather
            // than relay the frame.
            const std::optional<std::string> line = read_frame_with_deadline(
                sock, listener.io(), std::chrono::milliseconds(3000));
            if (line) {
                try {
                    const Message resp = Message::deserialize(*line);
                    if (resp.header().msgType == "error_v1") {
                        const auto& e =
                            static_cast<const ErrorPayload&>(resp.payload());
                        refusal_error_num.store(e.errorNum);
                    }
                } catch (...) {
                    // refusal_error_num stays -1
                }
            }
            // Returning closes the socket, which lets the manager's read loop
            // end and io.run() return.
        });

    ScratchPeerCache scratch("dqvn-ocm-self-src-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("N_localspoof1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");

    mgr->set_relay_callback(
        [&relayed](const Message&) {
            relayed.fetch_add(1);
        });

    mgr->set_listening_on({"127.0.0.1:16230"});
    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-self-src-test",
               test_network_params(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message claiming the local id must be refused with ERR_SRC_MISMATCH",
        static_cast<int>(ERR_SRC_MISMATCH), refusal_error_num.load());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a relayed message claiming the local id must not be relayed on",
        0, relayed.load());

    mgr->stop();
    listener.acceptor().close();
}

// An error_v1 is a reply, not a request.  Answering it with an error_v1 of our
// own is how two nodes end up exchanging errors for as long as the connection
// lasts: each reply is a fresh, correctly signed message with a current issue
// time, so nothing in the validation path stops it.  The manager logs it and
// sends nothing back, and the connection carries on working.
void
OutboundValidationSuite::testErrorV1IsNotAnsweredWithErrorV1()
{
    using namespace dqvn;

    LoopbackListener listener;

    ComponentState server_state = make_state("N_relaynode");
    ComponentState local_node_state = make_state("N_localnode1");

    std::atomic<bool> got_pong(false);
    std::atomic<int> pong_id(-1);

    JoiningThread server_thread(
        [&listener, &server_state, &got_pong, &pong_id]()
        {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, server_state))
                return;

            // An error_v1 such as a node sends when it refuses a message from
            // this manager, addressed to the manager it is answering.
            auto err = std::make_unique<ErrorPayload>();
            err->origin = server_state.id();
            err->inResponseTo = "refused-message-id";
            err->errorNum = ERR_UNKNOWN_MSG_TYPE;
            err->errorMsg = "unrecognized message type: nodeDiscoveryResp_v1";
            const int64_t now = dqvn::now();
            Message msg(std::move(err), server_state, "N_localnode1",
                        now + 30);
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
            if (ec)
                return;

            // Then a ping.  The answer to the ping must be the next frame on
            // the wire: an error_v1 answering the error would arrive first,
            // the manager answering in the order it reads.
            auto ping = std::make_unique<PingPayload>();
            ping->id = 4321;
            Message ping_msg(std::move(ping), server_state, "N_localnode1");
            boost::asio::write(sock, boost::asio::buffer(ping_msg.serialize()),
                               ec);
            if (ec)
                return;

            const std::optional<std::string> line = read_frame_with_deadline(
                sock, listener.io(), std::chrono::milliseconds(3000));
            if (line) {
                try {
                    const Message resp = Message::deserialize(*line);
                    if (resp.header().msgType == "pong_v1") {
                        const auto& pong =
                            static_cast<const PongPayload&>(resp.payload());
                        got_pong.store(true);
                        pong_id.store(pong.id);
                    }
                } catch (...) {
                    // Not a pong, so the first frame was something else.
                }
            }
            // Returning closes the socket, which lets the manager's read loop
            // end and io.run() return.
        });

    ScratchPeerCache scratch("dqvn-ocm-error-no-reply-test");
    scratch.cache().add("test", listener.peer());

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // A node hello must advertise at least one listening address and carry a
    // well-formed networkParams object.
    mgr->set_listening_on({"127.0.0.1:16230"});
    mgr->start(local_node_state,
               ConnectionType::node,
               "dqvn-ocm-error-no-reply-test",
               test_network_params(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE(
        "an error_v1 must not be answered with an error_v1: the frame after it "
        "should be the pong answering the ping",
        got_pong.load());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "the connection is still usable after an error_v1",
        4321, pong_id.load());

    mgr->stop();
    listener.acceptor().close();
}

void
OutboundValidationSuite::testOversizedFrameAbortsConnection()
{
    using namespace dqvn;

    // A peer that sends more than the maximum frame size without a terminator
    // makes async_read_until complete with boost::asio::error::not_found.  That
    // is a framing violation, not a socket error: an established connection
    // must answer it with error_v1 (ERR_BAD_FRAME, empty inResponseTo) and
    // goodbye_v1, then close and report the disconnect to its owner.  It must
    // never be left established with its read unarmed (task 14).
    LoopbackListener listener;

    ComponentState server_state = make_state("N_oversizeserver1");

    // PeerConnection::kMaxFrameSize is 1 MiB; one byte more cannot fit the
    // manager's streambuf with no delimiter.
    const std::size_t kOversizedFrameBytes = 1 * 1024 * 1024 + 1;

    std::atomic<int> error_num(-1);
    std::atomic<bool> got_goodbye(false);

    JoiningThread server_thread(
        [&listener, &server_state, &error_num, &got_goodbye]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, server_state))
                return;

            // The manager stops reading once its buffer holds the maximum, so
            // the write can fail part way; that is the expected outcome.
            const std::string oversized(kOversizedFrameBytes, 'x');
            (void)boost::asio::write(sock, boost::asio::buffer(oversized), ec);
            ec.clear();

            // error_v1 first, then goodbye_v1, then the close.
            FrameReader reader;
            const std::optional<std::string> first = reader.read(
                sock, listener.io(), std::chrono::milliseconds(3000));
            if (first) {
                try {
                    const Message resp = Message::deserialize(*first);
                    if (resp.header().msgType == "error_v1") {
                        const auto& e =
                            static_cast<const ErrorPayload&>(resp.payload());
                        error_num.store(e.errorNum);
                    }
                } catch (...) {
                    // error_num stays -1
                }
            }
            const std::optional<std::string> second = reader.read(
                sock, listener.io(), std::chrono::milliseconds(3000));
            if (second) {
                try {
                    const Message resp = Message::deserialize(*second);
                    got_goodbye.store(resp.header().msgType == "goodbye_v1");
                } catch (...) {
                    // got_goodbye stays false
                }
            }
        });

    ScratchPeerCache scratch("dqvn-ocm-oversized-frame-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    // The framing violation is the manager's own decision to close, so the
    // owner must be told: a connection left established with no read armed
    // would hold capacity forever.
    std::atomic<bool> disconnected(false);
    mgr->set_disconnect_handler(
        [&disconnected](const std::string&) {
            disconnected.store(true);
        });

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-oversized-frame-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "an oversized frame must be reported as ERR_BAD_FRAME (7)",
        7, error_num.load());
    CPPUNIT_ASSERT_MESSAGE(
        "an oversized frame must be followed by goodbye_v1",
        got_goodbye.load());
    CPPUNIT_ASSERT_MESSAGE(
        "the manager must report the connection ended, not leave it established",
        disconnected.load());

    mgr->stop();
    listener.acceptor().close();
}

void
OutboundValidationSuite::testUnparseableFrameAbortsConnection()
{
    // A line that is not JSON at all has no outer frame to act on.  It is a
    // framing violation reported as ERR_BAD_FRAME, not as a malformed payload
    // (task 22).
    run_malformed_frame_case("not json", "unparseable frame");
}

void
OutboundValidationSuite::testNonObjectFrameAbortsConnection()
{
    // A JSON array parses, but a message is a single JSON object: the frame
    // scope refuses it with ERR_BAD_FRAME rather than reporting a payload
    // problem (task 22).
    run_malformed_frame_case("[1,2,3]", "non-object frame");
}

void
OutboundValidationSuite::testOriginatorPubkeyDispatchesOnNamespace()
{
    using namespace dqvn;

    // The originator key lookup dispatches on the id's namespace.  This
    // manager's peer cache holds node identities only, so a node id is looked
    // up there and a client id is not -- even when the cache happens to hold
    // an entry under that exact string.  Consulting the cache for any id is
    // the ordering bug that let an id of one kind reach an entry of the other.
    ScratchPeerCache scratch("dqvn-ocm-originator-pubkey-test");
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");

    // A node id: the cached key is returned.
    const std::string node_key =
        crypto::P384KeyPair::generate().public_key_pem();
    scratch.cache().add_identity("test", "N_cachednode1", node_key);
    const std::optional<std::string> node_result =
        mgr->originator_pubkey("N_cachednode1");
    CPPUNIT_ASSERT_MESSAGE("a cached node id has a key", node_result.has_value());
    CPPUNIT_ASSERT_EQUAL(node_key, *node_result);

    // A client id: never looked up in the node peer cache, even though an
    // entry of that name exists.
    const std::string client_key =
        crypto::P384KeyPair::generate().public_key_pem();
    scratch.cache().add_identity("test", "C_cachedclient1", client_key);
    CPPUNIT_ASSERT_MESSAGE(
        "a client id is not looked up in the node peer cache",
        !mgr->originator_pubkey("C_cachedclient1").has_value());

    // A malformed id names nothing, even with a cache entry under that exact
    // string.
    scratch.cache().add_identity("test", "not-an-id", client_key);
    CPPUNIT_ASSERT_MESSAGE(
        "a malformed id names nothing",
        !mgr->originator_pubkey("not-an-id").has_value());

    // An unknown node id has no key.
    CPPUNIT_ASSERT_MESSAGE(
        "an unknown node id has no key",
        !mgr->originator_pubkey("N_unknownnode1").has_value());

    // An installed lookup is the first choice, for either namespace: the
    // owner's resolver covers both caches.
    mgr->set_originator_key_lookup(lookup_client_key);
    const std::optional<std::string> lookup_result =
        mgr->originator_pubkey("C_cachedclient1");
    CPPUNIT_ASSERT_MESSAGE("the installed lookup is consulted",
                           lookup_result.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("lookup-key"), *lookup_result);
}

// The manager's established dispatcher passes its own id to the validators, so
// a one-hop message addressed to another component is refused with error_v1 /
// ERR_ID_INVALID.  The manager treats a validation failure as a bad peer: it
// answers the frame, says goodbye, and ends the connection.
void
OutboundValidationSuite::testDestPolicyRejectedOnReceive()
{
    using namespace dqvn;

    LoopbackListener listener;

    ComponentState server_state = make_state("N_destpoliceserver1");
    std::atomic<int> error_num(-1);

    JoiningThread server_thread(
        [&listener, &server_state, &error_num]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, server_state))
                return;

            // A ping addressed to a third component.  Without the dest check
            // the manager would answer it with a pong.
            auto ping = std::make_unique<PingPayload>();
            ping->id = 5;
            Message msg(std::move(ping), server_state, "N_othernode");
            boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
            if (ec)
                return;

            const std::optional<std::string> line = read_frame_with_deadline(
                sock, listener.io(), std::chrono::milliseconds(3000));
            if (line) {
                try {
                    const Message resp = Message::deserialize(*line);
                    if (resp.header().msgType == "error_v1") {
                        const auto& e = static_cast<const ErrorPayload&>(resp.payload());
                        error_num.store(e.errorNum);
                    }
                } catch (...) {
                    // error_num stays -1
                }
            }
            // Returning closes the socket, which lets the manager's read loop
            // end and io.run() return.
        });

    ScratchPeerCache scratch("dqvn-ocm-dest-policy-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-dest-policy-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();

    server_thread.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "a one-hop message addressed elsewhere must be refused with ERR_ID_INVALID",
        static_cast<int>(ERR_ID_INVALID), error_num.load());

    mgr->stop();
    listener.acceptor().close();
}

// A validated application message the connection has no further use for is
// handed to the owner's message handler, and only then: the manager's own
// handling for a type (an error_v1 is logged) runs first, but the owner still
// receives the message.  Nothing is answered on the wire.  Without a handler
// the application-only types would be refused as ERR_UNEXPECTED_MSG_TYPE, which
// is what this callback exists to avoid.  The subscribe pair has no
// connection-level handling at all: the client compares a subscribeResp_v1
// against the request it sent, in its own handler (gh issue #36, T43).
void
OutboundValidationSuite::testApplicationMessageReachesHandler()
{
    using namespace dqvn;

    LoopbackListener listener;

    // The fake peer is a node; its identity signs every message it sends.
    ComponentState server_state = make_state("N_applicationmsgserver");

    // What the owner's handler saw, written on the io thread and read after
    // io.run() returns.
    std::mutex delivered_mutex;
    std::vector<std::string> delivered_types;
    std::string ack_in_response_to;
    std::string ack_state;
    std::string ack_status;
    std::string error_in_response_to;
    int error_num = -1;
    std::size_t subscribe_patterns = 0;

    // Whether the peer's socket got any reply at all.  None of the three
    // messages is answered, so a reply would be the manager talking back.
    std::atomic<bool> got_reply(false);

    JoiningThread server_thread(
        [&listener, &server_state, &got_reply]() {
            using namespace dqvn;

            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;

            // Complete the handshake and learn the connecting client's id,
            // which every reply below must name in dest.
            std::string client_id;
            if (!serve_hello(sock, server_state, &client_id))
                return;

            // A match hash is the URL-safe base64 of a 32-byte hash.
            std::vector<uint8_t> hash_bytes(32);
            for (std::size_t i = 0; i < hash_bytes.size(); ++i)
                hash_bytes[i] = static_cast<uint8_t>(i);

            auto ack = std::make_unique<QsoSubmissionAckPayload>();
            ack->inResponseTo = "submission-frame-1";
            ack->matchHash = Base64::encode_urlsafe(hash_bytes);
            ack->state = "ACK";
            ack->status = "Success";
            ack->storedAt = now();
            boost::asio::write(
                sock,
                boost::asio::buffer(
                    Message(std::move(ack), server_state, client_id).serialize()),
                ec);
            if (ec)
                return;

            auto err = std::make_unique<ErrorPayload>();
            err->origin = server_state.id();
            err->inResponseTo = "request-frame-1";
            err->errorNum = ERR_RATE_LIMITED;
            err->errorMsg = "rate limited";
            boost::asio::write(
                sock,
                boost::asio::buffer(
                    Message(std::move(err), server_state, client_id).serialize()),
                ec);
            if (ec)
                return;

            auto sub = std::make_unique<SubscribeRespPayload>();
            sub->callsigns.push_back("K2CR/*");
            boost::asio::write(
                sock,
                boost::asio::buffer(
                    Message(std::move(sub), server_state, client_id).serialize()),
                ec);
            if (ec)
                return;

            // None of the three is answered.  Waiting for a frame that must
            // not come also ends the connection: the deadline closes the
            // socket, which lets the manager's read loop and io.run() return.
            got_reply.store(read_frame_with_deadline(
                                sock, listener.io(),
                                std::chrono::milliseconds(300))
                                .has_value());
        });

    ScratchPeerCache scratch("dqvn-ocm-application-message-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    mgr->set_message_handler(
        [&delivered_mutex, &delivered_types, &ack_in_response_to, &ack_state,
         &ack_status, &error_in_response_to, &error_num, &subscribe_patterns](
            const Message& msg,
            const EstablishedMessageHandler::Reply& /*reply*/) {
            std::lock_guard<std::mutex> lock(delivered_mutex);
            delivered_types.push_back(msg.header().msgType);
            if (msg.header().msgType == "qsoSubmissionAck_v1") {
                const auto& ack =
                    static_cast<const QsoSubmissionAckPayload&>(msg.payload());
                ack_in_response_to = ack.inResponseTo;
                ack_state = ack.state;
                ack_status = ack.status;
            } else if (msg.header().msgType == "error_v1") {
                const auto& e = static_cast<const ErrorPayload&>(msg.payload());
                error_in_response_to = e.inResponseTo;
                error_num = e.errorNum;
            } else if (msg.header().msgType == "subscribeResp_v1") {
                const auto& resp =
                    static_cast<const SubscribeRespPayload&>(msg.payload());
                subscribe_patterns = resp.callsigns.size();
            }
        });

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-application-message-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [](std::shared_ptr<boost::asio::ip::tcp::socket>,
                  std::string,
                  std::string) {});

    io.run();
    server_thread.join();

    {
        std::lock_guard<std::mutex> lock(delivered_mutex);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "all three application messages must reach the owner's handler",
            static_cast<std::size_t>(3), delivered_types.size());
        CPPUNIT_ASSERT_EQUAL_MESSAGE("first delivered message", std::string("qsoSubmissionAck_v1"),
                                     delivered_types[0]);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("second delivered message", std::string("error_v1"),
                                     delivered_types[1]);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("third delivered message", std::string("subscribeResp_v1"),
                                     delivered_types[2]);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("the ack payload must arrive intact",
                                     std::string("submission-frame-1"), ack_in_response_to);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("the ack state must arrive intact", std::string("ACK"),
                                     ack_state);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("the ack status must arrive intact",
                                     std::string("Success"), ack_status);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("the error payload must arrive intact",
                                     std::string("request-frame-1"), error_in_response_to);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("the error number must arrive intact",
                                     static_cast<int>(ERR_RATE_LIMITED), error_num);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("the subscription response must arrive intact",
                                     static_cast<std::size_t>(1), subscribe_patterns);
    }
    CPPUNIT_ASSERT_MESSAGE("delivering application messages must not answer them",
                           !got_reply.load());

    mgr->stop();
    listener.acceptor().close();
}

// Sending a relayed message uses the cached originator key to validate the
// frame.  A cached RSA key is not a P-384 identity key; it is corrupt state for
// this path, so the manager removes the identity through its handler and stops
// with a fatal diagnostic naming P-384 and RSA rather than sending the frame.
void
OutboundValidationSuite::testOutgoingRelayRefusesRsaOriginatorKey()
{
    using namespace dqvn;

    LoopbackListener listener;
    ComponentState server_state = make_state("N_outrelayserver1");

    JoiningThread server_thread(
        [&listener, &server_state]() {
            boost::system::error_code ec;
            boost::asio::ip::tcp::socket sock(listener.io());
            listener.acceptor().accept(sock, ec);
            if (ec)
                return;
            if (!serve_hello(sock, server_state))
                return;
            // Keep the connection up while the manager's posted send runs.
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        });

    ScratchPeerCache scratch("dqvn-ocm-outgoing-relay-rsa-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("N_outrelaylocal1");
    ComponentState originator = make_state("N_outrelayorigin1");

    const std::string originator_id = originator.id();
    const std::string rsa_pem =
        crypto::RsaKeyPair::generate(2048).public_key_pem();

    // Leaked on purpose: Windows IOCP timer teardown can fault; see
    // io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");
    mgr->set_originator_key_lookup(
        OneNodeKeyLookup(originator_id, rsa_pem));
    mgr->set_listening_on({"127.0.0.1:16230"});

    bool handler_called = false;
    std::string handler_error;
    bool fatal_thrown = false;
    bool send_completed = false;
    std::string fatal_reason;
    std::string invalid_id;

    mgr->set_originator_key_invalid_handler(
        [&invalid_id](const std::string& id) { invalid_id = id; });

    mgr->start(state,
               ConnectionType::node,
               "dqvn-ocm-outgoing-relay-rsa-test",
               test_network_params(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket>,
                   std::string,
                   std::string error) {
                   handler_called = true;
                   handler_error = std::move(error);
                   state.set_fatal_error_handler(
                       [&](const std::string& reason) {
                           fatal_reason = reason;
                           throw OutboundFatalError{};
                       });
                   boost::asio::post(io, [&]() {
                       auto qso = std::make_unique<QsoSubmissionPayload>();
                       qso->matchHash = "match-hash";
                       qso->revision = 1;
                       qso->payload = "payload";
                       qso->keypart = "keypart";
                       qso->signature = "callsign-signature";
                       qso->publicKeyFingerprint =
                           dqvn_test::test_public_key_fingerprint();
                       Message relayed(std::move(qso), originator);
                       relayed.prepare_for_relay(state.id());
                       try {
                           mgr->send_message(relayed);
                           send_completed = true;
                       } catch (const OutboundFatalError&) {
                           fatal_thrown = true;
                       }
                   });
               });

    io.run();
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("connect handler should have been called",
                           handler_called);
    CPPUNIT_ASSERT_MESSAGE("connect handler reported: " + handler_error,
                           handler_error.empty());
    CPPUNIT_ASSERT_MESSAGE("the frame was accepted without a fatal error",
                           !send_completed);
    CPPUNIT_ASSERT_MESSAGE("the fatal handler should have thrown",
                           fatal_thrown);
    CPPUNIT_ASSERT_MESSAGE("the invalid originator handler named the wrong id",
                           invalid_id == originator_id);
    CPPUNIT_ASSERT_MESSAGE(
        "fatal reason should name P-384 and RSA, got: " + fatal_reason,
        fatal_reason.find("P-384 is the only identity algorithm")
            != std::string::npos
            && fatal_reason.find("rsa") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("fatal reason should name the originator, got: "
                               + fatal_reason,
                           fatal_reason.find(originator_id) != std::string::npos);

    mgr->stop();
    listener.acceptor().close();
}
