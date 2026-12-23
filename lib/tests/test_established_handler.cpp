// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::EstablishedMessageHandler (lib/src/EstablishedMessageHandler.cpp),
// the one implementation of the established-state receive pipeline shared by
// node/src/PeerConnection.cpp (the listening side) and
// lib/src/OutboundConnectionManager.cpp (the dialing side).
//
// The handler touches no socket and no Asio object, so these tests drive it
// directly with fake callbacks: a frame goes in, and what the handler reported
// (its FrameDisposition) and what it handed the callbacks (error_v1, goodbye_v1,
// pong_v1, a relayed message) come out.  No event loop and no node process are
// involved, which is what makes the reply/close policy cheap to pin down here.
//
// The suites are split by topic:
//   FramingPolicySuite      framing and decode failures (task 6/11/22)
//   IdentityPolicySuite     the src rules and the close-on-identity policy
//   ValidationPolicySuite   which validation failures keep the link
//   ReplayPolicySuite       loop-before-history (task 8), duplicates (task 7),
//                           and the quiet drop of a repeated broadcast
//                           (gh issue #57)
//   DispatchPolicySuite     per-type dispatch, 206, and the unexpected pong
//   ByKindPolicySuite       the by-kind table of protocol.md, both ends of both
//                           connection kinds (gh issue #48, T46)

#include <Base64.h>
#include <EstablishedMessageHandler.h>
#include <Identity.h>
#include <Message.h>
#include <ProtocolErrors.h>

#include <crypto/Ed25519KeyPair.h>

#include "test_message_common.h"

#include <cppunit/extensions/HelperMacros.h>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace
{
    using dqvn::ConnectionKind;
    using dqvn::EstablishedMessageHandler;
    using dqvn::FrameDisposition;
    using dqvn::Message;

    // The kind of component an id names, for a FakeHost computing a connection
    // kind from the two ids a test named it with.  An id that names nothing --
    // which no test uses -- is not a node, the strict reading
    // dqvn::connection_kind() applies.
    dqvn::ConnectionType identity_kind(const std::string& id)
    {
        const std::optional<dqvn::ConnectionType> type = dqvn::identity_type(id);
        if (type)
            return *type;
        return dqvn::ConnectionType::unknown;
    }

    // One recorded outgoing frame.
    struct SentError
    {
        std::string in_response_to;
        int error_num = 0;
        std::string error_msg;
    };

    struct SentGoodbye
    {
        std::string reason;
        bool should_reconnect = true;
        std::string in_response_to;
    };

    // A fake connection: the local identity, the peer identity, and the
    // callbacks the handler invokes, recorded rather than sent.  One instance
    // is one connection, so a test can rebuild the handler to check that state
    // (the message history) really is per component rather than per connection.
    //
    // The two ids are the whole of the connection's identity: which kind of
    // connection it is, and which end this component is, both follow from them
    // (see kind()).
    class FakeHost
    {
    public:
        FakeHost(std::string local_id, std::string peer_id)
            : state_(std::move(local_id)),
              peer_id_(std::move(peer_id))
        {
            state_.set_keypair(std::make_shared<dqvn::crypto::Ed25519KeyPair>(
                dqvn::crypto::Ed25519KeyPair::generate()));
            state_.set_message_history_limits(256, 256);
        }

        const dqvn::ComponentState& state() const { return state_; }
        const std::string& peer_id() const { return peer_id_; }

        // The kind of this connection, computed from the two ids with the same
        // function the production callers use on the kinds their hellos
        // established, so a test states the connection once and cannot
        // contradict it.
        dqvn::ConnectionKind kind() const
        {
            return dqvn::connection_kind(identity_kind(state_.id()),
                                         identity_kind(peer_id_));
        }

        // The handler for this connection, wired to the recorders below.  The peer
        // key is passed already parsed, as the production callers do (task 34),
        // so a test cannot reintroduce a per-frame PEM parse without changing
        // this boundary.
        std::unique_ptr<EstablishedMessageHandler> make_handler(
            std::shared_ptr<const dqvn::crypto::KeyPair> peer_key)
        {
            EstablishedMessageHandler::Callbacks callbacks;
            callbacks.key_resolver =
                [this](const std::string& id) { return resolve_key(id); };
            callbacks.relay =
                [this](const Message& m) { relayed.push_back(m); };
            callbacks.forward =
                [this](const std::string& next_hop, const Message& m) {
                    forwarded_hops.push_back(next_hop);
                    if (!forward_available)
                        return false;
                    forwarded.push_back(m);
                    return true;
                };
            callbacks.send_message =
                [this](const Message& m) {
                    sent_types.push_back(m.header().msgType);
                    sent_messages.push_back(m);
                    if (m.header().msgType == "pong_v1")
                        sent_pongs.push_back(
                            static_cast<const dqvn::PongPayload&>(m.payload()).id);
                };
            callbacks.send_error =
                [this](const std::string& in_response_to, int num,
                       const std::string& msg) {
                    errors.push_back({in_response_to, num, msg});
                };
            callbacks.send_goodbye =
                [this](const std::string& reason, bool should_reconnect,
                       const std::string& in_response_to) {
                    goodbyes.push_back({reason, should_reconnect, in_response_to});
                };

            auto handler = std::make_unique<EstablishedMessageHandler>(
                state_, "test connection", peer_id_, std::move(peer_key),
                kind(), 60, max_ttl, keepalive_, std::move(callbacks));
            return handler;
        }

        // The handler under test, built once against this host's peer key.
        // The PEM form is accepted here so the existing tests read naturally;
        // an empty PEM is the "no peer public key" case, which stays a null
        // parsed key.
        void start(const std::string& peer_pubkey_pem)
        {
            std::shared_ptr<const dqvn::crypto::KeyPair> peer_key;
            if (!peer_pubkey_pem.empty()) {
                peer_key = std::shared_ptr<const dqvn::crypto::KeyPair>(
                    dqvn::crypto::KeyPair::load_public_key_pem(peer_pubkey_pem));
            }
            handler_ = make_handler(std::move(peer_key));
        }

        FrameDisposition feed(const std::string& frame)
        {
            return handler_->handle_frame(frame);
        }

        // Install an application-message handler on the handler under test that
        // records what it receives, so a test can assert delivery as well as the
        // connection's own handling.  The types delivered are the application
        // ones (see EstablishedMessageHandler); with none installed those types
        // are reported as ERR_UNEXPECTED_MSG_TYPE instead.
        void install_application_handler()
        {
            handler_->set_application_message_handler(
                [this](const Message& msg) {
                    delivered_types.push_back(msg.header().msgType);
                    delivered.push_back(msg);
                });
        }

        // The public key returned for a relayed message's originator.  Empty
        // (set with set_originator_key) means the key is not known, which is
        // the "accept on the relaying peer's word" path.
        std::optional<std::string> originator_key;

        // The forward callback's answer for a next hop: true means the hop is
        // reachable and the prepared frame is recorded in `forwarded`; false
        // means no connection reaches it, which the handler answers with
        // ERR_ROUTE_UNAVAIL.  `forwarded_hops` records every lookup, reachable
        // or not.
        bool forward_available = true;

        // The configured node.maxTtl ceiling passed to the handler; 30 is the
        // default the handler is built with elsewhere in this suite.
        int max_ttl = 30;

        std::vector<std::string> sent_types;
        std::vector<uint64_t> sent_pongs;
        std::vector<Message> sent_messages;
        std::vector<SentError> errors;
        std::vector<SentGoodbye> goodbyes;
        std::vector<Message> relayed;
        std::vector<std::string> forwarded_hops;
        std::vector<Message> forwarded;
        std::vector<std::string> delivered_types;
        std::vector<Message> delivered;

        dqvn::KeepaliveController& keepalive() { return keepalive_; }

    private:
        std::shared_ptr<const dqvn::crypto::KeyPair>
        resolve_key(const std::string& id)
        {
            if (id == state_.id())
                return state_.keypair();
            if (!originator_key)
                return nullptr;
            return std::shared_ptr<const dqvn::crypto::KeyPair>(
                dqvn::crypto::KeyPair::load_public_key_pem(*originator_key));
        }

        dqvn::ComponentState state_;
        std::string peer_id_;
        dqvn::KeepaliveController keepalive_{0, 0, 0};
        std::unique_ptr<EstablishedMessageHandler> handler_;
    };

    // A peer: an identity with a fresh keypair, used to sign the frames a test
    // feeds to the handler.
    struct Peer
    {
        explicit Peer(std::string id)
            : state(std::move(id))
        {
            state.set_keypair(std::make_shared<dqvn::crypto::Ed25519KeyPair>(
                dqvn::crypto::Ed25519KeyPair::generate()));
        }

        std::string pem() const { return state.keypair()->public_key_pem(); }
        std::string fingerprint() const { return state.keypair()->fingerprint_wire(); }

        dqvn::ComponentState state;
    };

    // A serialized frame as one line (no terminator), ready for feed().
    std::string wire(const Message& m)
    {
        std::string frame = m.serialize();
        if (!frame.empty() && frame.back() == '\n')
            frame.pop_back();
        return frame;
    }

    // Reparse a wire frame and replace one header field.  ttl, seenBy and
    // sourceRoute are not part of the signature, so a frame rewritten this way
    // still verifies; the other fields are for the cases that must not.
    std::string with_header(const std::string& frame,
                            const std::string& field,
                            const nlohmann::json& value)
    {
        nlohmann::json j = nlohmann::json::parse(frame);
        j[field] = value;
        return j.dump();
    }

    // A ping_v1 from `peer` to `dest`.
    std::string ping_frame(const Peer& peer, const std::string& dest,
                           uint64_t id = 1)
    {
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = id;
        return wire(Message(std::move(ping), peer.state, dest));
    }

    // An error_v1 from `peer` to `dest`.
    std::string error_frame(const Peer& peer, const std::string& dest)
    {
        auto err = std::make_unique<dqvn::ErrorPayload>();
        err->origin = peer.state.id();
        err->inResponseTo = "some-msg-id";
        err->errorNum = 1;
        err->errorMsg = "test";
        return wire(Message(std::move(err), peer.state, dest));
    }

    // A qsoSubmission_v1 relayed through `relay_id`, claiming `originator_id`.
    std::string relayed_qso_frame(const Peer& originator,
                                  const std::string& relay_id)
    {
        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash = "match-hash";
        qso->revision = 1;
        qso->payload = "payload";
        qso->keypart = "keypart";
        qso->signature = "callsign-signature";
        qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        Message m(std::move(qso), originator.state);
        m.prepare_for_relay(relay_id);
        return wire(m);
    }

    // A callsignSigningKey_v1 broadcast from `peer`: a broadcast a client sends
    // directly, on its own connection, with no relay involved.
    std::string callsign_key_frame(const Peer& peer)
    {
        auto key = std::make_unique<dqvn::CallsignSigningKeyPayload>(
            dqvn::CallsignSigningKeyPayload::from_keypair(
                dqvn_test::test_identity_key()));
        return wire(Message(std::move(key), peer.state));
    }

    // A qsoSubmissionAck_v1 from `peer` to `dest`: a source-routed message with
    // an empty route, so it has reached its final recipient.
    std::string ack_frame(const Peer& peer, const std::string& dest)
    {
        auto ack = std::make_unique<dqvn::QsoSubmissionAckPayload>();
        ack->inResponseTo = "submission-frame-1";
        ack->matchHash = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0));
        ack->state = "ACK";
        ack->status = "Success";
        ack->storedAt = dqvn::now();
        return wire(Message(std::move(ack), peer.state, dest));
    }

    // A source-routed qsoSubmissionAck_v1 from `origin` addressed to `dest`
    // along `route` (next hop first, last entry equal to dest).  `seen_by`
    // replaces the constructor's one-entry seenBy so a test can describe a
    // frame relayed through an earlier hop; its last entry is the peer the
    // frame arrives from.
    std::string routed_ack_frame(const Peer& origin,
                                 const std::vector<std::string>& seen_by,
                                 const std::string& dest,
                                 const std::vector<std::string>& route)
    {
        auto ack = std::make_unique<dqvn::QsoSubmissionAckPayload>();
        ack->inResponseTo = "submission-frame-1";
        ack->matchHash = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0));
        ack->state = "ACK";
        ack->status = "Success";
        ack->storedAt = dqvn::now();
        Message m(std::move(ack), origin.state, dest, 0, route);
        m.header_mutable().seenBy = seen_by;
        return wire(m);
    }

    // A source-routed error_v1 from `origin` addressed to `dest` along `route`.
    Message routed_error_message(const Peer& origin,
                                 const std::string& dest,
                                 const std::vector<std::string>& route = {})
    {
        auto err = std::make_unique<dqvn::ErrorPayload>();
        err->origin = origin.state.id();
        err->inResponseTo = "some-msg-id";
        err->errorNum = 1;
        err->errorMsg = "test";
        return Message(std::move(err), origin.state, dest, 0, route);
    }

    std::string routed_error_frame(const Peer& origin,
                                   const std::string& dest,
                                   const std::vector<std::string>& route)
    {
        return wire(routed_error_message(origin, dest, route));
    }

    // A subscribeReq_v1 from `peer` to `dest`, requesting one callsign.
    std::string subscribe_req_frame(const Peer& peer, const std::string& dest)
    {
        auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
        sub->callsigns.push_back("K2CR");
        sub->after = 0;
        return wire(Message(std::move(sub), peer.state, dest));
    }

    // A subscribeResp_v1 from `peer` to `dest`, confirming one pattern.
    std::string subscribe_resp_frame(const Peer& peer, const std::string& dest)
    {
        auto resp = std::make_unique<dqvn::SubscribeRespPayload>();
        resp->callsigns.push_back("K2CR/*");
        return wire(Message(std::move(resp), peer.state, dest));
    }

    // A submissionsSyncReq_v1 from `peer` to `dest`: the minimal probe for the
    // all-nodes shard, whose payload every other required field is optional
    // for.
    std::string sync_req_frame(const Peer& peer, const std::string& dest)
    {
        auto req = std::make_unique<dqvn::SubmissionsSyncReqPayload>();
        req->syncType = "probe";
        req->shardBitmask = 0;
        req->shardValue = 0;
        req->rootEpoch = 1;
        req->rootHash = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0));
        req->treeSizeRecords = 0;
        return wire(Message(std::move(req), peer.state, dest));
    }

    // A submissionsSyncResp_v1 from `peer` to `dest`: the probe answer for the
    // same shard and root as sync_req_frame().
    std::string sync_resp_frame(const Peer& peer, const std::string& dest)
    {
        auto resp = std::make_unique<dqvn::SubmissionsSyncRespPayload>();
        resp->syncType = "probe";
        resp->inSync = true;
        resp->shardBitmask = 0;
        resp->shardValue = 0;
        resp->rootEpoch = 1;
        resp->rootHash = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0));
        return wire(Message(std::move(resp), peer.state, dest));
    }

    const std::string kLocalNodeId = "N_localtestnode";
    const std::string kPeerNodeId = "N_peertestnode";
    const std::string kLocalClientId = "C_localtestclient";
    const std::string kPeerClientId = "C_peertestclient";
}

// ---------------------------------------------------------------------------
// Framing and decode failures
// ---------------------------------------------------------------------------

class FramingPolicySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(FramingPolicySuite);
    CPPUNIT_TEST(testEmptyFrameIsFramingViolation);
    CPPUNIT_TEST(testUnparseableFrameIsFramingViolation);
    CPPUNIT_TEST(testUnparseableErrorV1IsNotAnswered);
    CPPUNIT_TEST(testInvalidErrorV1IsNotAnswered);
    CPPUNIT_TEST(testUnknownTypeIsDecodeFailureWithReconnect);
    CPPUNIT_TEST(testNonObjectFrameIsFramingViolation);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEmptyFrameIsFramingViolation();
    void testUnparseableFrameIsFramingViolation();
    void testUnparseableErrorV1IsNotAnswered();
    void testInvalidErrorV1IsNotAnswered();
    void testUnknownTypeIsDecodeFailureWithReconnect();
    void testNonObjectFrameIsFramingViolation();
};

CPPUNIT_TEST_SUITE_REGISTRATION(FramingPolicySuite);

void
FramingPolicySuite::testEmptyFrameIsFramingViolation()
{
    // An empty line is a framing violation in the established state: the peer
    // gets ERR_BAD_FRAME with an empty inResponseTo, a goodbye that does not
    // invite a reconnect, and the connection closes.  Nothing else is sent.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing, host.feed(""));

    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_BAD_FRAME), host.errors[0].error_num);
    CPPUNIT_ASSERT(host.errors[0].in_response_to.empty());

    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.goodbyes.size());
    CPPUNIT_ASSERT_EQUAL(false, host.goodbyes[0].should_reconnect);
}

void
FramingPolicySuite::testUnparseableFrameIsFramingViolation()
{
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing,
                         host.feed("{\"msgId\": \"x\", not json"));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_BAD_FRAME), host.errors[0].error_num);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.goodbyes.size());
    CPPUNIT_ASSERT_EQUAL(false, host.goodbyes[0].should_reconnect);
}

void
FramingPolicySuite::testUnparseableErrorV1IsNotAnswered()
{
    // A frame that does not parse at all is a framing violation and draws the
    // framing error_v1, whatever msgType it claimed: the handler cannot read
    // the frame, so it cannot know it was an error_v1 and the "never answer a
    // reply" rule does not apply.  Contrast testInvalidErrorV1IsNotAnswered,
    // where the frame parses and its msgType is known.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    const std::string broken = error_frame(peer, kLocalNodeId) + " trailing garbage";

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing, host.feed(broken));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_BAD_FRAME),
                         host.errors[0].error_num);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.goodbyes.size());
}

void
FramingPolicySuite::testInvalidErrorV1IsNotAnswered()
{
    // A well-formed error_v1 that fails validation is logged and dropped, and
    // the failure still closes the link (its signature proves the peer is not
    // who it claims to be), but no error_v1 is sent back (task 7).
    Peer peer(kPeerClientId);
    Peer signer("C_othersigner");
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    const std::string frame = error_frame(signer, kLocalNodeId);
    // Claim the peer as src (which invalidates the signature) and keep seenBy
    // consistent with it; neither change makes the frame an error_v1 that the
    // handler should answer.
    const std::string ready =
        with_header(with_header(frame, "src", kPeerClientId),
                    "seenBy", nlohmann::json::array({kPeerClientId}));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing, host.feed(ready));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.goodbyes.size());
}

void
FramingPolicySuite::testUnknownTypeIsDecodeFailureWithReconnect()
{
    // A frame whose msgType is not a protocol type fails in the payload
    // factory, which is a decode failure (not ERR_BAD_FRAME), so the goodbye
    // invites a reconnect: the peer's mistake is fixable.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    const std::string frame = with_header(ping_frame(peer, kLocalNodeId),
                                          "msgType", "bogus_v1");
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_UNKNOWN_MSG_TYPE), host.errors[0].error_num);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.goodbyes.size());
    CPPUNIT_ASSERT_EQUAL(true, host.goodbyes[0].should_reconnect);
}

void
FramingPolicySuite::testNonObjectFrameIsFramingViolation()
{
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing, host.feed("[1, 2, 3]"));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_BAD_FRAME), host.errors[0].error_num);
}

// ---------------------------------------------------------------------------
// The src rules and the close-on-identity policy
// ---------------------------------------------------------------------------

class IdentityPolicySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(IdentityPolicySuite);
    CPPUNIT_TEST(testOneHopFromAnotherSrcClosesLink);
    CPPUNIT_TEST(testSignatureMismatchClosesLink);
    CPPUNIT_TEST(testRelayedSrcOnNodeToNodeLinkIsAllowed);
    CPPUNIT_TEST(testRelayedSrcFromAClientPeerIsRefused);
    CPPUNIT_TEST(testRelayedSrcReachesAClientFromItsNodePeer);
    CPPUNIT_TEST(testRelayedFrameClaimingLocalIdIsRefused);
    CPPUNIT_TEST(testMissingPeerKeyKeepsLink);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOneHopFromAnotherSrcClosesLink();
    void testSignatureMismatchClosesLink();
    void testRelayedSrcOnNodeToNodeLinkIsAllowed();
    void testRelayedSrcFromAClientPeerIsRefused();
    void testRelayedSrcReachesAClientFromItsNodePeer();
    void testRelayedFrameClaimingLocalIdIsRefused();
    void testMissingPeerKeyKeepsLink();
};

CPPUNIT_TEST_SUITE_REGISTRATION(IdentityPolicySuite);

void
IdentityPolicySuite::testOneHopFromAnotherSrcClosesLink()
{
    // A one-hop message whose src is not the peer: ERR_SRC_MISMATCH, and the
    // failure means the peer is not who it claims to be, so the link closes.
    Peer peer(kPeerClientId);
    Peer impostor("C_impostorclient");
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing,
                         host.feed(ping_frame(impostor, kLocalNodeId)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SRC_MISMATCH), host.errors[0].error_num);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.goodbyes.size());
    CPPUNIT_ASSERT_EQUAL(false, host.goodbyes[0].should_reconnect);
}

void
IdentityPolicySuite::testSignatureMismatchClosesLink()
{
    // A ping whose src is the peer but which is signed by another key: the
    // signature check fails with ERR_SIGNATURE_MISMATCH, which closes the link.
    Peer peer(kPeerClientId);
    Peer signer("C_othersigner");
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 1;
    const std::string frame = wire(Message(std::move(ping), signer.state,
                                           kLocalNodeId));
    // The src must be the peer for the signature to be the failure under test.
    const std::string with_src = with_header(frame, "src", kPeerClientId);
    // seenBy must start with src; rewrite it too (it is not signed).
    const std::string ready =
        with_header(with_src, "seenBy", nlohmann::json::array({kPeerClientId}));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing, host.feed(ready));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SIGNATURE_MISMATCH),
                         host.errors[0].error_num);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.goodbyes.size());
}

void
IdentityPolicySuite::testRelayedSrcOnNodeToNodeLinkIsAllowed()
{
    // On a node-to-node link a broadcast message may name a third party in src
    // and is accepted (unverified when the originator key is unknown).
    Peer peer(kPeerNodeId);
    Peer originator("N_originatornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         host.feed(relayed_qso_frame(originator, kPeerNodeId)));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.relayed.size());
    CPPUNIT_ASSERT_EQUAL(originator.state.id(), host.relayed[0].header().src);
}

void
IdentityPolicySuite::testRelayedSrcFromAClientPeerIsRefused()
{
    // The same frame from a client peer is not a relay: a client has no further
    // hops, so a third-party src from one is a claim rather than a message the
    // peer is handing on, and a node would flood it onward on the client's
    // word.  It is held to the peer's identity and refused.
    Peer peer(kPeerClientId);
    Peer originator("C_originatorclient");
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing,
                         host.feed(relayed_qso_frame(originator, kPeerClientId)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SRC_MISMATCH), host.errors[0].error_num);
}

void
IdentityPolicySuite::testRelayedSrcReachesAClientFromItsNodePeer()
{
    // A node hands a broadcast on to its subscribed clients over their
    // connection, and the source stays the originator's: a relay never rewrites
    // src, because src is what selects the key the signature is verified with,
    // and the relaying node's key would not match the originator's signature.
    // So a client's connection carries a third-party src, the frame is verified
    // against the originator's key, and it is delivered.
    Peer peer(kPeerNodeId);
    Peer originator("N_originatornode");
    FakeHost host(kLocalClientId, kPeerNodeId);
    CPPUNIT_ASSERT(host.kind() == ConnectionKind::client_to_node);
    host.start(peer.pem());
    host.install_application_handler();
    host.originator_key = originator.pem();

    const std::string frame = relayed_qso_frame(originator, kPeerNodeId);
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmission_v1"), host.delivered_types[0]);
    CPPUNIT_ASSERT_EQUAL(originator.state.id(), host.delivered[0].header().src);
    CPPUNIT_ASSERT_EQUAL(nlohmann::json::parse(frame).at("signature").get<std::string>(),
                         host.delivered[0].header().signature);

    // One hop is the exception the other way: it is addressed to this peer
    // alone, so a node peer may not hand over one naming a third party either.
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing,
                         host.feed(ping_frame(originator, kLocalClientId)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SRC_MISMATCH), host.errors[0].error_num);
}

void
IdentityPolicySuite::testRelayedFrameClaimingLocalIdIsRefused()
{
    // A relayed message may name a third party, but not this component.
    Peer peer(kPeerNodeId);
    Peer attacker("N_someothernode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());

    // Build the frame from the local id, then relay it through the peer so its
    // src is the local id and the seenBy ends with the peer.
    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = "match-hash";
    qso->revision = 1;
    qso->payload = "payload";
    qso->keypart = "keypart";
    qso->signature = "callsign-signature";
    qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    Message m(std::move(qso), attacker.state);
    // Claim the local id, and make the local id's key resolvable so the
    // failure cannot be "no key" instead.
    m.header_mutable().src = kLocalNodeId;
    m.header_mutable().seenBy = {kLocalNodeId};
    m.prepare_for_relay(kPeerNodeId);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing, host.feed(wire(m)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SRC_MISMATCH), host.errors[0].error_num);
}

void
IdentityPolicySuite::testMissingPeerKeyKeepsLink()
{
    // A connection that reaches the established state without the peer's key is
    // an internal fault: report ERR_INTERNAL and keep the link (its state may
    // still be recovered).
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start("");

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         host.feed(ping_frame(peer, kLocalNodeId)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_INTERNAL), host.errors[0].error_num);
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

// ---------------------------------------------------------------------------
// Which validation failures keep the link
// ---------------------------------------------------------------------------

class ValidationPolicySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ValidationPolicySuite);
    CPPUNIT_TEST(testTtlZeroKeepsLink);
    CPPUNIT_TEST(testExpiredMessageKeepsLink);
    CPPUNIT_TEST(testRelayedValidationFailureReturnsRoutedError);
    CPPUNIT_TEST(testRelayedValidationFailureWithoutReturnRouteSendsNothing);
    CPPUNIT_TEST(testRelayedErrorV1ValidationFailureIsNotAnswered);
    CPPUNIT_TEST(testHandlerExceptionIsReportedAsInternal);
    CPPUNIT_TEST(testHandlerProtocolExceptionKeepsItsCode);
    CPPUNIT_TEST_SUITE_END();

public:
    void testTtlZeroKeepsLink();
    void testExpiredMessageKeepsLink();
    void testRelayedValidationFailureReturnsRoutedError();
    void testRelayedValidationFailureWithoutReturnRouteSendsNothing();
    void testRelayedErrorV1ValidationFailureIsNotAnswered();
    void testHandlerExceptionIsReportedAsInternal();
    void testHandlerProtocolExceptionKeepsItsCode();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ValidationPolicySuite);

void
ValidationPolicySuite::testTtlZeroKeepsLink()
{
    // A well-formed message from the peer that fails validation (here ttl 0)
    // is reported and the link is kept.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    const std::string frame =
        with_header(ping_frame(peer, kLocalNodeId), "ttl", 0);
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_TTL_INVALID), host.errors[0].error_num);
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
ValidationPolicySuite::testExpiredMessageKeepsLink()
{
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    // issuedAt far in the past: the clock-skew check (104) fires.
    const std::string frame = with_header(ping_frame(peer, kLocalNodeId),
                                          "issuedAt", 1000);
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_CLOCK_SKEW_EXCEEDED),
                         host.errors[0].error_num);
}

void
ValidationPolicySuite::testRelayedValidationFailureReturnsRoutedError()
{
    // A relayed third-party message that fails validation is not the peer's
    // fault: the link is kept and the relaying peer is not answered, but the
    // originator is told why its message was refused along the return route
    // reversed from seenBy (T47d, DQ19).  The originator key is known here and
    // does not match the signature, so the failure is a real one.
    Peer peer(kPeerNodeId);
    Peer originator("N_originatornode");
    Peer impostor("N_impostornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.originator_key = impostor.pem();

    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = "match-hash";
    qso->revision = 1;
    qso->payload = "payload";
    qso->keypart = "keypart";
    qso->signature = "callsign-signature";
    qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    Message m(std::move(qso), originator.state);
    m.prepare_for_relay(kPeerNodeId);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(wire(m)));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
    CPPUNIT_ASSERT(host.relayed.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.sent_messages.size());

    const Message& reply = host.sent_messages[0];
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.header().msgType);
    CPPUNIT_ASSERT_EQUAL(kLocalNodeId, reply.header().src);
    CPPUNIT_ASSERT_EQUAL(originator.state.id(), reply.header().dest);
    const std::vector<std::string> expected_route = {kPeerNodeId,
                                                     originator.state.id()};
    CPPUNIT_ASSERT(reply.header().sourceRoute == expected_route);
    const std::vector<std::string> expected_seen = {kLocalNodeId};
    CPPUNIT_ASSERT(reply.header().seenBy == expected_seen);

    const auto& err = static_cast<const dqvn::ErrorPayload&>(reply.payload());
    CPPUNIT_ASSERT_EQUAL(m.header().msgId, err.inResponseTo);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SIGNATURE_MISMATCH),
                         err.errorNum);
    CPPUNIT_ASSERT(err.errorMsg.find("signature") != std::string::npos);
    CPPUNIT_ASSERT_NO_THROW(
        reply.validate_outgoing(kLocalNodeId, host.state().keypair().get()));
}

void
ValidationPolicySuite::testRelayedValidationFailureWithoutReturnRouteSendsNothing()
{
    // When the refused frame's seenBy does not reverse into a usable route the
    // failure is logged and nothing is sent: no error to the relaying peer and
    // no error to the originator (T47d).
    Peer peer(kPeerNodeId);
    Peer originator("N_originatornode");
    Peer impostor("N_impostornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.originator_key = impostor.pem();

    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = "match-hash";
    qso->revision = 1;
    qso->payload = "payload";
    qso->keypart = "keypart";
    qso->signature = "callsign-signature";
    qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    Message m(std::move(qso), originator.state);
    m.prepare_for_relay(kPeerNodeId);
    // A repeated hop reverses into a route with a loop: no route can be built.
    m.header_mutable().seenBy = {
        originator.state.id(), kPeerNodeId, originator.state.id(), kPeerNodeId};

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(wire(m)));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
    CPPUNIT_ASSERT(host.relayed.empty());
    CPPUNIT_ASSERT(host.sent_messages.empty());
}

void
ValidationPolicySuite::testRelayedErrorV1ValidationFailureIsNotAnswered()
{
    // An error_v1 is never answered with an error_v1, including when it is a
    // relayed third-party error_v1 that fails validation (T47d).
    Peer peer(kPeerNodeId);
    Peer originator("N_originatornode");
    Peer impostor("N_impostornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.originator_key = impostor.pem();

    Message m = routed_error_message(originator, kLocalNodeId);
    m.prepare_for_relay(kPeerNodeId);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(wire(m)));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
    CPPUNIT_ASSERT(host.sent_messages.empty());
}

void
ValidationPolicySuite::testHandlerExceptionIsReportedAsInternal()
{
    // A per-type handler that throws anything but a ProtocolException is an
    // internal fault, reported as ERR_INTERNAL and keeping the link.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    auto handler = host.make_handler(
        std::shared_ptr<const dqvn::crypto::KeyPair>(
            dqvn::crypto::KeyPair::load_public_key_pem(peer.pem())));
    handler->set_node_discovery_req_handler(
        [](const Message&) { throw std::runtime_error("boom"); });

    auto req = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
    req->reqCount = 4;
    const std::string frame = wire(Message(std::move(req), peer.state,
                                           kLocalNodeId));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, handler->handle_frame(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_INTERNAL), host.errors[0].error_num);
}

void
ValidationPolicySuite::testHandlerProtocolExceptionKeepsItsCode()
{
    // A handler that proves the payload is bad names the code itself and it is
    // preserved (task 23).
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    auto handler = host.make_handler(
        std::shared_ptr<const dqvn::crypto::KeyPair>(
            dqvn::crypto::KeyPair::load_public_key_pem(peer.pem())));
    handler->set_application_message_handler(
        [](const Message&) {
            throw dqvn::ProtocolException(dqvn::ERR_PAYLOAD_INVALID, "bad list");
        });

    auto req = std::make_unique<dqvn::SubscribeReqPayload>();
    req->callsigns.push_back("K2CR");
    const std::string frame = wire(Message(std::move(req), peer.state,
                                           kLocalNodeId));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, handler->handle_frame(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_PAYLOAD_INVALID), host.errors[0].error_num);
}

// ---------------------------------------------------------------------------
// Loop-before-history and duplicates
// ---------------------------------------------------------------------------

class ReplayPolicySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ReplayPolicySuite);
    CPPUNIT_TEST(testLoopDropDoesNotConsumeHistory);
    CPPUNIT_TEST(testDuplicateIsRefused);
    CPPUNIT_TEST(testDuplicateErrorV1IsNotAnswered);
    CPPUNIT_TEST(testDuplicateRelayedBroadcastIsDroppedQuietly);
    CPPUNIT_TEST(testDuplicateBroadcastNonceIsDroppedQuietly);
    CPPUNIT_TEST(testDuplicateBroadcastFromTheOriginatorIsDroppedQuietly);
    CPPUNIT_TEST(testDuplicateSourceRoutedIsStillRefused);
    CPPUNIT_TEST_SUITE_END();

public:
    void testLoopDropDoesNotConsumeHistory();
    void testDuplicateIsRefused();
    void testDuplicateErrorV1IsNotAnswered();
    void testDuplicateRelayedBroadcastIsDroppedQuietly();
    void testDuplicateBroadcastNonceIsDroppedQuietly();
    void testDuplicateBroadcastFromTheOriginatorIsDroppedQuietly();
    void testDuplicateSourceRoutedIsStillRefused();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ReplayPolicySuite);

void
ReplayPolicySuite::testLoopDropDoesNotConsumeHistory()
{
    // A frame whose seenBy already names the local id has come back around and
    // is a routing loop: it is dropped.  Its msgId/nonce must NOT be recorded
    // (task 8).  seenBy is not signed, so a peer could take a genuine relayed
    // frame, splice the victim's id into seenBy, and have the poisoned history
    // refuse the genuine copy that arrives later by another path.
    Peer peer(kPeerNodeId);
    Peer originator("N_originatornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());

    const std::string genuine = relayed_qso_frame(originator, kPeerNodeId);

    // The poisoned copy: seenBy starts with the originator (so it passes the
    // "starts with src" rule) and ends with the peer it arrived from (so it
    // passes the "last entry is the peer" rule), but the local id is spliced
    // in between, which makes it a loop.
    nlohmann::json poisoned = nlohmann::json::parse(genuine);
    poisoned["seenBy"] = nlohmann::json::array(
        {originator.state.id(), kLocalNodeId, kPeerNodeId});

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(poisoned.dump()));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.relayed.empty());

    // The genuine frame, with the same msgId and nonce, is still accepted and
    // relayed: proof the dropped loop did not consume the history entry.
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(genuine));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.relayed.size());
    CPPUNIT_ASSERT(host.errors.empty());
}

void
ReplayPolicySuite::testDuplicateIsRefused()
{
    // A repeated msgId/nonce is a replay: refused with the history's code and
    // the link is kept.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    const std::string frame = ping_frame(peer, kLocalNodeId);
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.sent_pongs.size());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT(host.errors[0].error_num == dqvn::ERR_MESSAGEID_INVALID
                     || host.errors[0].error_num == dqvn::ERR_NONCE_INVALID);
    // Still only one pong: the replay was not processed.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.sent_pongs.size());
}

void
ReplayPolicySuite::testDuplicateErrorV1IsNotAnswered()
{
    // A repeated error_v1 is dropped quietly: an error is never answered with
    // an error (task 7).
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    const std::string frame = error_frame(peer, kLocalNodeId);
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
ReplayPolicySuite::testDuplicateRelayedBroadcastIsDroppedQuietly()
{
    // A broadcast is flooded along every route the network offers, so a node
    // with more than one path to a peer legitimately receives a second copy of
    // the same frame as the copies taken by different routes converge on it
    // (gh issue #57).  The later copy is dropped -- not processed, not relayed
    // -- and, unlike a repeated one-hop or source-routed message, draws no
    // error_v1: the node peer that handed it over did nothing wrong.
    Peer peer(kPeerNodeId);
    Peer originator("N_originatornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.install_application_handler();

    const std::string frame = relayed_qso_frame(originator, kPeerNodeId);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.relayed.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
    CPPUNIT_ASSERT(host.errors.empty());

    // The second copy: the msgId and the nonce are both already in the
    // component's history, so the history refuses it.
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
    // The copy was acted on in no other way: not relayed again, and not handed
    // to the store a second time.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.relayed.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
}

void
ReplayPolicySuite::testDuplicateBroadcastNonceIsDroppedQuietly()
{
    // The exemption covers both halves of the history.  A later copy of a
    // broadcast that reuses the nonce under a fresh msgId is the same frame
    // arriving again, and is dropped just as quietly as a repeated msgId.
    // Both frames are signed correctly over their own fields, so the copy is
    // refused for its nonce rather than for its signature.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());
    host.install_application_handler();

    const std::string payload_json =
        dqvn::CallsignSigningKeyPayload::from_keypair(
            dqvn_test::test_identity_key()).to_json().dump();
    // make_signed_frame() reuses one fixed nonce, which is what makes the
    // second frame a replay of the first despite its fresh msgId.
    const std::string first = dqvn_test::make_signed_frame(
        peer.state, "C_peertestclient_1_firstcopy", "callsignSigningKey_v1",
        payload_json, "*");
    const std::string second = dqvn_test::make_signed_frame(
        peer.state, "C_peertestclient_2_secondcopy", "callsignSigningKey_v1",
        payload_json, "*");

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(first));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
    CPPUNIT_ASSERT(host.errors.empty());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(second));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
}

void
ReplayPolicySuite::testDuplicateBroadcastFromTheOriginatorIsDroppedQuietly()
{
    // The exemption follows the message's semantics, not the path it arrived
    // by: a broadcast repeated by the very component that originated it, on its
    // own connection, is dropped quietly too.  Nothing else is done with it,
    // and the link stays up.
    Peer client(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(client.pem());
    host.install_application_handler();

    const std::string frame = callsign_key_frame(client);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.relayed.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.relayed.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
}

void
ReplayPolicySuite::testDuplicateSourceRoutedIsStillRefused()
{
    // The exemption is for broadcasts alone (gh issue #57).  A source-routed
    // message cannot arrive by two routes: it follows the one route its
    // originator chose, so a repeated msgId or nonce is a replay by the peer
    // that sent or relayed it, and is refused with the history's code while the
    // link is kept.
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.install_application_handler();

    const std::string frame = ack_frame(peer, kLocalNodeId);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT(host.errors[0].error_num == dqvn::ERR_MESSAGEID_INVALID
                     || host.errors[0].error_num == dqvn::ERR_NONCE_INVALID);
    CPPUNIT_ASSERT(host.goodbyes.empty());
    // Still only one delivery: the replay was not acted on.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
}

// ---------------------------------------------------------------------------
// Per-type dispatch
// ---------------------------------------------------------------------------

class DispatchPolicySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DispatchPolicySuite);
    CPPUNIT_TEST(testPingIsAnsweredWithPong);
    CPPUNIT_TEST(testKnownTypeInWrongContextIsUnexpected);
    CPPUNIT_TEST(testSecondHelloIsUnexpected);
    CPPUNIT_TEST(testUnexpectedPongSendsGoodbyeAndCloses);
    CPPUNIT_TEST(testRelayPreparationLeavesMessageIntact);
    CPPUNIT_TEST(testGoodbyeClosesWithoutReply);
    CPPUNIT_TEST(testErrorIsLoggedNotAnswered);
    CPPUNIT_TEST(testSubscribeReqReachesApplicationHandler);
    CPPUNIT_TEST(testSubscribeRespReachesClientApplicationHandler);
    CPPUNIT_TEST(testQsoSubmissionIsRelayedAndDelivered);
    CPPUNIT_TEST(testSourceRoutedFrameIsForwardedToNextHop);
    CPPUNIT_TEST(testSourceRoutedUnreachableHopReturnsRouteUnavail);
    CPPUNIT_TEST(testSourceRoutedNoReturnRouteSendsNothing);
    CPPUNIT_TEST(testSourceRoutedErrorIsNotAnsweredOnUnreachableHop);
    CPPUNIT_TEST(testSourceRoutedFrameForLocalIsNotForwarded);
    CPPUNIT_TEST(testSourceRoutedTtlInsufficientReturnsTtlInvalid);
    CPPUNIT_TEST(testSourceRoutedErrorForLocalReachesApplicationHandler);
    CPPUNIT_TEST(testSourceRoutedFinalHopToClientKeepsClientHop);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPingIsAnsweredWithPong();
    void testKnownTypeInWrongContextIsUnexpected();
    void testSecondHelloIsUnexpected();
    void testUnexpectedPongSendsGoodbyeAndCloses();
    void testRelayPreparationLeavesMessageIntact();
    void testGoodbyeClosesWithoutReply();
    void testErrorIsLoggedNotAnswered();
    void testSubscribeReqReachesApplicationHandler();
    void testSubscribeRespReachesClientApplicationHandler();
    void testQsoSubmissionIsRelayedAndDelivered();
    void testSourceRoutedFrameIsForwardedToNextHop();
    void testSourceRoutedUnreachableHopReturnsRouteUnavail();
    void testSourceRoutedNoReturnRouteSendsNothing();
    void testSourceRoutedErrorIsNotAnsweredOnUnreachableHop();
    void testSourceRoutedFrameForLocalIsNotForwarded();
    void testSourceRoutedTtlInsufficientReturnsTtlInvalid();
    void testSourceRoutedErrorForLocalReachesApplicationHandler();
    void testSourceRoutedFinalHopToClientKeepsClientHop();
};

CPPUNIT_TEST_SUITE_REGISTRATION(DispatchPolicySuite);

void
DispatchPolicySuite::testPingIsAnsweredWithPong()
{
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         host.feed(ping_frame(peer, kLocalNodeId, 42)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.sent_pongs.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(42), host.sent_pongs[0]);
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testKnownTypeInWrongContextIsUnexpected()
{
    // A reply the connection does not handle (a discovery response arriving
    // at a component with no handler for it) is refused, the link is kept
    // (task 12), and no error_v1 is sent back: all *Resp_v* types are replies
    // and a reply is never answered with an error_v1.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    auto resp = std::make_unique<dqvn::NodeDiscoveryRespPayload>();
    const std::string frame = wire(Message(std::move(resp), peer.state,
                                           kLocalNodeId));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testSecondHelloIsUnexpected()
{
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    auto hello = std::make_unique<dqvn::ClientHelloPayload>();
    hello->id = kPeerClientId;
    hello->publicKey = peer.pem();
    hello->publicKeyFingerprint = peer.fingerprint();
    const std::string frame = wire(Message(std::move(hello), peer.state,
                                           kLocalNodeId));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_UNEXPECTED_MSG_TYPE),
                         host.errors[0].error_num);
}

void
DispatchPolicySuite::testUnexpectedPongSendsGoodbyeAndCloses()
{
    // A pong whose id matches no outstanding ping: goodbye plus close, and no
    // error_v1 (task 5/13).
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    auto pong = std::make_unique<dqvn::PongPayload>();
    pong->id = 999;
    const std::string frame = wire(Message(std::move(pong), peer.state,
                                           kLocalNodeId));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.goodbyes.size());
    CPPUNIT_ASSERT(host.errors.empty());
}

void
DispatchPolicySuite::testRelayPreparationLeavesMessageIntact()
{
    // The relay gets a copy prepared for the next hop: ttl decremented, the
    // local id appended to seenBy.  Everything the signature covers (src,
    // dest, payload, signature, msgId) is preserved.
    Peer peer(kPeerNodeId);
    Peer originator("N_originatornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());

    const std::string frame = relayed_qso_frame(originator, kPeerNodeId);
    const nlohmann::json before = nlohmann::json::parse(frame);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.relayed.size());

    const Message& relayed = host.relayed[0];
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         relayed.header().msgId);
    CPPUNIT_ASSERT_EQUAL(before.at("src").get<std::string>(),
                         relayed.header().src);
    CPPUNIT_ASSERT_EQUAL(before.at("dest").get<std::string>(),
                         relayed.header().dest);
    CPPUNIT_ASSERT_EQUAL(before.at("signature").get<std::string>(),
                         relayed.header().signature);
    CPPUNIT_ASSERT_EQUAL(kLocalNodeId, relayed.header().seenBy.back());
    CPPUNIT_ASSERT_EQUAL(before.at("ttl").get<int>() - 1,
                         relayed.header().ttl);

    // The original frame on the wire was not the one mutated: feed() owned it.
    CPPUNIT_ASSERT_EQUAL(before.at("seenBy").size() + 1,
                         relayed.header().seenBy.size());
}

void
DispatchPolicySuite::testGoodbyeClosesWithoutReply()
{
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    auto gb = std::make_unique<dqvn::GoodbyePayload>();
    gb->origin = kPeerClientId;
    gb->reason = "done";
    gb->shouldReconnect = false;
    const std::string frame = wire(Message(std::move(gb), peer.state,
                                           kLocalNodeId));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::close, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testErrorIsLoggedNotAnswered()
{
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         host.feed(error_frame(peer, kLocalNodeId)));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testSubscribeReqReachesApplicationHandler()
{
    // A subscription is client application state: the connection carries the
    // request, and the owner's handler decides what it means (gh issue #36,
    // T43).  It is delivered, and nothing is answered on the connection's own
    // behalf.  The peer is a client, so the by-kind rule admits the frame
    // (ByKindPolicySuite pins the refusal).
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());
    host.install_application_handler();

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         host.feed(subscribe_req_frame(peer, kLocalNodeId)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
    CPPUNIT_ASSERT_EQUAL(std::string("subscribeReq_v1"), host.delivered_types[0]);
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testSubscribeRespReachesClientApplicationHandler()
{
    // The other half of the by-kind rule: on a client's connection the response
    // is valid, and it goes to the client's handler, which compares it against
    // the request it sent (gh issue #36, T43; the rule itself is
    // ByKindPolicySuite).
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalClientId, kPeerNodeId);
    host.start(peer.pem());
    host.install_application_handler();

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         host.feed(subscribe_resp_frame(peer, kLocalClientId)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
    CPPUNIT_ASSERT_EQUAL(std::string("subscribeResp_v1"), host.delivered_types[0]);
    CPPUNIT_ASSERT(host.errors.empty());
}

void
DispatchPolicySuite::testQsoSubmissionIsRelayedAndDelivered()
{
    // qsoSubmission_v1 is application logic as well as a broadcast: what it
    // means belongs to the store (T25), so the owner's handler sees the
    // validated original after the connection has relayed its copy, exactly as
    // the other two broadcasts do (gh issue #36, T43).
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.install_application_handler();

    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = "match-hash";
    qso->revision = 1;
    qso->payload = "payload";
    qso->keypart = "keypart";
    qso->signature = "callsign-signature";
    qso->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
    const std::string frame = wire(Message(std::move(qso), peer.state));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.relayed.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmission_v1"), host.delivered_types[0]);
    // The delivered message is the original the peer sent, not the copy
    // prepared for the next hop: the copy has a lower ttl.
    CPPUNIT_ASSERT_EQUAL(nlohmann::json::parse(frame).at("ttl").get<int>(),
                         host.delivered[0].header().ttl);
    CPPUNIT_ASSERT(host.errors.empty());
}

void
DispatchPolicySuite::testSourceRoutedFrameIsForwardedToNextHop()
{
    // A source-routed frame whose dest is another component goes to the one
    // connection that reaches the new head of its route, after the pop
    // (T47c, DQ19).  The frame the next hop receives carries exactly the route
    // the originator wrote minus this hop, with this node appended to seenBy
    // and ttl decremented; it is never flooded and never delivered locally.
    Peer peer(kPeerNodeId);
    Peer origin("N_originatornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.originator_key = origin.pem();
    host.start(peer.pem());
    host.install_application_handler();

    const std::string frame = routed_ack_frame(
        origin, {origin.state.id(), kPeerNodeId}, "C_finalclient1",
        {kLocalNodeId, "N_nexthop1", "C_finalclient1"});
    const nlohmann::json before = nlohmann::json::parse(frame);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.forwarded_hops.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_nexthop1"), host.forwarded_hops[0]);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.forwarded.size());

    const Message& forwarded = host.forwarded[0];
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(),
                         forwarded.header().msgId);
    CPPUNIT_ASSERT_EQUAL(before.at("src").get<std::string>(),
                         forwarded.header().src);
    CPPUNIT_ASSERT_EQUAL(before.at("dest").get<std::string>(),
                         forwarded.header().dest);
    CPPUNIT_ASSERT_EQUAL(before.at("signature").get<std::string>(),
                         forwarded.header().signature);
    CPPUNIT_ASSERT_EQUAL(before.at("ttl").get<int>() - 1,
                         forwarded.header().ttl);
    const std::vector<std::string> expected_route = {"N_nexthop1",
                                                     "C_finalclient1"};
    CPPUNIT_ASSERT(forwarded.header().sourceRoute == expected_route);
    const std::vector<std::string> expected_seen = {
        origin.state.id(), kPeerNodeId, kLocalNodeId};
    CPPUNIT_ASSERT(forwarded.header().seenBy == expected_seen);

    // Not a broadcast relay, not local delivery, and no error: the frame was
    // forwarded and nothing else.
    CPPUNIT_ASSERT(host.relayed.empty());
    CPPUNIT_ASSERT(host.delivered_types.empty());
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.sent_messages.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testSourceRoutedUnreachableHopReturnsRouteUnavail()
{
    // No connection for the next hop: the originator is answered with
    // ERR_ROUTE_UNAVAIL along the return route reversed from seenBy (T47c,
    // DQ19).  The reply is sent back over the connection the frame arrived on,
    // which is the first hop of that route.
    Peer peer(kPeerNodeId);
    Peer origin("C_originclient1");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.originator_key = origin.pem();
    host.start(peer.pem());
    host.forward_available = false;

    const std::string frame = routed_ack_frame(
        origin, {origin.state.id(), kPeerNodeId}, "C_finalclient1",
        {kLocalNodeId, "N_missingnode1", "C_finalclient1"});
    const nlohmann::json before = nlohmann::json::parse(frame);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.forwarded_hops.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_missingnode1"), host.forwarded_hops[0]);
    CPPUNIT_ASSERT(host.forwarded.empty());
    CPPUNIT_ASSERT(host.relayed.empty());
    CPPUNIT_ASSERT(host.delivered_types.empty());
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.sent_messages.size());

    const Message& reply = host.sent_messages[0];
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.header().msgType);
    CPPUNIT_ASSERT_EQUAL(kLocalNodeId, reply.header().src);
    CPPUNIT_ASSERT_EQUAL(origin.state.id(), reply.header().dest);
    const std::vector<std::string> expected_route = {kPeerNodeId,
                                                     origin.state.id()};
    CPPUNIT_ASSERT(reply.header().sourceRoute == expected_route);
    const std::vector<std::string> expected_seen = {kLocalNodeId};
    CPPUNIT_ASSERT(reply.header().seenBy == expected_seen);
    CPPUNIT_ASSERT_EQUAL(dqvn::Message::kMultihopTtl, reply.header().ttl);

    const auto& err = static_cast<const dqvn::ErrorPayload&>(reply.payload());
    CPPUNIT_ASSERT_EQUAL(kLocalNodeId, err.origin);
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(), err.inResponseTo);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_ROUTE_UNAVAIL),
                         err.errorNum);
    CPPUNIT_ASSERT(err.errorMsg.find("N_missingnode1") != std::string::npos);
    CPPUNIT_ASSERT_NO_THROW(
        reply.validate_outgoing(kLocalNodeId, host.state().keypair().get()));
}

void
DispatchPolicySuite::testSourceRoutedNoReturnRouteSendsNothing()
{
    // When no return route can be built from seenBy the failure is logged and
    // no error_v1 is sent (T47c, DQ19).  A seenBy with a repeated hop passes
    // receipt validation but reverses into a route with a loop.
    Peer peer(kPeerNodeId);
    Peer origin("N_originatornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.originator_key = origin.pem();
    host.start(peer.pem());
    host.forward_available = false;

    const std::string frame = routed_ack_frame(
        origin,
        {origin.state.id(), kPeerNodeId, origin.state.id(), kPeerNodeId},
        "C_finalclient1",
        {kLocalNodeId, "N_missingnode1", "C_finalclient1"});

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.forwarded_hops.size());
    CPPUNIT_ASSERT(host.forwarded.empty());
    CPPUNIT_ASSERT(host.sent_messages.empty());
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testSourceRoutedErrorIsNotAnsweredOnUnreachableHop()
{
    // An error_v1 is never answered with an error_v1, even when it is the
    // frame that cannot be forwarded.
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.forward_available = false;

    const std::string frame = routed_error_frame(
        peer, "C_finalclient1",
        {kLocalNodeId, "N_missingnode1", "C_finalclient1"});

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.forwarded_hops.size());
    CPPUNIT_ASSERT(host.forwarded.empty());
    CPPUNIT_ASSERT(host.sent_messages.empty());
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testSourceRoutedFrameForLocalIsNotForwarded()
{
    // A source-routed frame whose dest is this component is not forwarded; it
    // goes to the local dispatch path (T47e owns local delivery).
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.install_application_handler();

    const std::string frame = routed_ack_frame(
        peer, {peer.state.id()}, kLocalNodeId, {kLocalNodeId});

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.forwarded_hops.empty());
    CPPUNIT_ASSERT(host.forwarded.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"),
                         host.delivered_types[0]);
    CPPUNIT_ASSERT(host.sent_messages.empty());
}

void
DispatchPolicySuite::testSourceRoutedTtlInsufficientReturnsTtlInvalid()
{
    // A relay whose ttl cannot pay for the remaining route does not forward the
    // frame and answers the originator with ERR_TTL_INVALID along the return
    // route (T47d, DQ19).  The configured maxTtl clamp is what leaves the ttl
    // short here; the relaying peer is not answered.
    Peer peer(kPeerNodeId);
    Peer origin("C_originclient1");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.originator_key = origin.pem();
    host.max_ttl = 1;
    host.start(peer.pem());

    const std::string frame = routed_ack_frame(
        origin, {origin.state.id(), kPeerNodeId}, "C_finalclient1",
        {kLocalNodeId, "N_nexthop1", "C_finalclient1"});
    const nlohmann::json before = nlohmann::json::parse(frame);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.forwarded_hops.empty());
    CPPUNIT_ASSERT(host.forwarded.empty());
    CPPUNIT_ASSERT(host.relayed.empty());
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.sent_messages.size());

    const Message& reply = host.sent_messages[0];
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.header().msgType);
    CPPUNIT_ASSERT_EQUAL(kLocalNodeId, reply.header().src);
    CPPUNIT_ASSERT_EQUAL(origin.state.id(), reply.header().dest);
    const std::vector<std::string> expected_route = {kPeerNodeId,
                                                     origin.state.id()};
    CPPUNIT_ASSERT(reply.header().sourceRoute == expected_route);

    const auto& err = static_cast<const dqvn::ErrorPayload&>(reply.payload());
    CPPUNIT_ASSERT_EQUAL(before.at("msgId").get<std::string>(), err.inResponseTo);
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_TTL_INVALID),
                         err.errorNum);
    CPPUNIT_ASSERT(err.errorMsg.find("ttl") != std::string::npos);
    CPPUNIT_ASSERT_NO_THROW(
        reply.validate_outgoing(kLocalNodeId, host.state().keypair().get()));
}

void
DispatchPolicySuite::testSourceRoutedErrorForLocalReachesApplicationHandler()
{
    // A source-routed error_v1 whose dest is this component has reached its
    // final recipient: it is logged and delivered to the application handler,
    // and never answered (T47d).
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.install_application_handler();

    const std::string frame = routed_error_frame(
        peer, kLocalNodeId, {kLocalNodeId});

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), host.delivered_types[0]);
    CPPUNIT_ASSERT(host.sent_messages.empty());
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testSourceRoutedFinalHopToClientKeepsClientHop()
{
    // A frame whose remaining route head names a client is relayed with the
    // same rule as one whose next hop is a node: this node's hop is consumed
    // and the frame leaves with the remaining route intact, so the final hop
    // to a client leaves the penultimate node with one hop still named (T47e,
    // DQ19).  The ttl is decremented once for this node's hop.
    Peer peer(kPeerNodeId);
    Peer origin("N_originatornode");
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.originator_key = origin.pem();
    host.start(peer.pem());
    host.install_application_handler();

    const std::string frame = routed_ack_frame(
        origin, {origin.state.id(), kPeerNodeId}, "C_targetclient1",
        {kLocalNodeId, "C_targetclient1"});
    const nlohmann::json before = nlohmann::json::parse(frame);

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.forwarded_hops.size());
    CPPUNIT_ASSERT_EQUAL(std::string("C_targetclient1"),
                         host.forwarded_hops[0]);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.forwarded.size());

    const Message& forwarded = host.forwarded[0];
    CPPUNIT_ASSERT_EQUAL(std::string("C_targetclient1"),
                         forwarded.header().dest);
    const std::vector<std::string> expected_route = {"C_targetclient1"};
    CPPUNIT_ASSERT(forwarded.header().sourceRoute == expected_route);
    const std::vector<std::string> expected_seen = {
        origin.state.id(), kPeerNodeId, kLocalNodeId};
    CPPUNIT_ASSERT(forwarded.header().seenBy == expected_seen);
    CPPUNIT_ASSERT_EQUAL(before.at("ttl").get<int>() - 1,
                         forwarded.header().ttl);

    // The frame is not delivered locally at the node: it is for the client.
    CPPUNIT_ASSERT(host.delivered_types.empty());
    CPPUNIT_ASSERT(host.relayed.empty());
    CPPUNIT_ASSERT(host.sent_messages.empty());
    CPPUNIT_ASSERT(host.errors.empty());
}

// ---------------------------------------------------------------------------
// The by-kind table (protocol.md, "Message types by connection kind")
// ---------------------------------------------------------------------------

namespace
{
// The detail each restricted type is refused with: what the type is sent by and
// what it is valid on.  These are the wire-visible errorMsg strings, so a peer
// reads the same diagnosis for the same mistake however it made it (gh issue
// #48, T46).
const char* const kSubscribeReqRule =
    "a subscribeReq_v1 is sent by a client on a client-to-node connection";
const char* const kSubscribeRespRule =
    "a subscribeResp_v1 is sent by a node on a client-to-node connection";
const char* const kSyncReqRule =
    "a submissionsSyncReq_v1 is sent by a node on a node-to-node connection";
const char* const kSyncRespRule =
    "a submissionsSyncResp_v1 is sent by a node on a node-to-node connection";

// The refusal the by-kind rule owes a frame: one more error_v1, carrying
// ERR_UNEXPECTED_MSG_TYPE and the type's detail, the link kept rather than
// closed, and the frame acted on in no other way -- not delivered to the
// application handler, not relayed.  `rule` is the detail the table states for
// the type, which is what makes this a check of the table rather than of the
// handler's construction of the string.  Each count is read against what the
// connection had already recorded, so a test can put several frames, valid and
// refused, through one connection and see each one's effect on its own: that a
// refusal keeps the link is exactly what lets the next frame arrive at all.
void
assert_by_kind_refusal(FakeHost& host, const std::string& frame,
                       const std::string& rule,
                       bool expect_error = true)
{
    const std::size_t errors_before = host.errors.size();
    const std::size_t goodbyes_before = host.goodbyes.size();
    const std::size_t delivered_before = host.delivered_types.size();
    const std::size_t relayed_before = host.relayed.size();

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));

    if (expect_error) {
        CPPUNIT_ASSERT_EQUAL(errors_before + 1, host.errors.size());
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_UNEXPECTED_MSG_TYPE),
                             host.errors[errors_before].error_num);
        CPPUNIT_ASSERT_EQUAL(rule, host.errors[errors_before].error_msg);
    } else {
        // A *Resp_v* type is a reply, and a reply is never answered with an
        // error_v1 even when the connection refuses it.
        CPPUNIT_ASSERT_EQUAL(errors_before, host.errors.size());
    }
    CPPUNIT_ASSERT_EQUAL(goodbyes_before, host.goodbyes.size());
    CPPUNIT_ASSERT_EQUAL(delivered_before, host.delivered_types.size());
    CPPUNIT_ASSERT_EQUAL(relayed_before, host.relayed.size());
}

// The delivery a restricted frame gets on a connection kind that carries it:
// the application handler is given the type and nothing is answered on the
// connection's own behalf.  Counted the same way, for the same reason.
void
assert_by_kind_delivery(FakeHost& host, const std::string& frame,
                        const std::string& msg_type)
{
    const std::size_t errors_before = host.errors.size();
    const std::size_t goodbyes_before = host.goodbyes.size();
    const std::size_t delivered_before = host.delivered_types.size();

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));

    CPPUNIT_ASSERT_EQUAL(delivered_before + 1, host.delivered_types.size());
    CPPUNIT_ASSERT_EQUAL(msg_type, host.delivered_types[delivered_before]);
    CPPUNIT_ASSERT_EQUAL(errors_before, host.errors.size());
    CPPUNIT_ASSERT_EQUAL(goodbyes_before, host.goodbyes.size());
}
} // namespace

class ByKindPolicySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ByKindPolicySuite);
    CPPUNIT_TEST(testNodeToNodeCarriesTheSyncPair);
    CPPUNIT_TEST(testNodeToNodeRefusesTheSubscribePair);
    CPPUNIT_TEST(testANodeCarriesSubscribeReqAndRefusesSubscribeResp);
    CPPUNIT_TEST(testAClientCarriesSubscribeRespAndRefusesSubscribeReq);
    CPPUNIT_TEST(testANodeRefusesTheSyncPair);
    CPPUNIT_TEST(testAClientRefusesTheSyncPair);
    CPPUNIT_TEST(testAValidTypeWithoutAnApplicationHandlerIsReported);
    CPPUNIT_TEST(testConnectionKindIsNodeToNodeOnlyWhenBothEndsAreNodes);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeToNodeCarriesTheSyncPair();
    void testNodeToNodeRefusesTheSubscribePair();
    void testANodeCarriesSubscribeReqAndRefusesSubscribeResp();
    void testAClientCarriesSubscribeRespAndRefusesSubscribeReq();
    void testANodeRefusesTheSyncPair();
    void testAClientRefusesTheSyncPair();
    void testAValidTypeWithoutAnApplicationHandlerIsReported();
    void testConnectionKindIsNodeToNodeOnlyWhenBothEndsAreNodes();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ByKindPolicySuite);

void
ByKindPolicySuite::testNodeToNodeCarriesTheSyncPair()
{
    // The sync pair is node-to-node only, and a node-to-node link carries it in
    // both directions: the peer here is a node, so both frames reach the node's
    // handler (T32/T33 own what it does with them; until then the node answers
    // 206 from its own handler, which is not this connection's refusal).
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalNodeId, kPeerNodeId);
    CPPUNIT_ASSERT(host.kind() == ConnectionKind::node_to_node);
    host.start(peer.pem());
    host.install_application_handler();

    assert_by_kind_delivery(host, sync_req_frame(peer, kLocalNodeId),
                            "submissionsSyncReq_v1");
    assert_by_kind_delivery(host, sync_resp_frame(peer, kLocalNodeId),
                            "submissionsSyncResp_v1");
}

void
ByKindPolicySuite::testNodeToNodeRefusesTheSubscribePair()
{
    // A subscription belongs to a client, so neither half of the pair is valid
    // on a node-to-node link, whichever end sends it: a node does not
    // subscribe, and a node is not subscribed.
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalNodeId, kPeerNodeId);
    host.start(peer.pem());
    host.install_application_handler();

    assert_by_kind_refusal(host, subscribe_req_frame(peer, kLocalNodeId),
                           kSubscribeReqRule);
    assert_by_kind_refusal(host, subscribe_resp_frame(peer, kLocalNodeId),
                           kSubscribeRespRule, false);
}

void
ByKindPolicySuite::testANodeCarriesSubscribeReqAndRefusesSubscribeResp()
{
    // The node end of a client-to-node connection: the client's request is the
    // frame this end exists to receive, and the response is the frame the other
    // end receives, so a subscribeResp_v1 arriving here is refused.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    CPPUNIT_ASSERT(host.kind() == ConnectionKind::client_to_node);
    host.start(peer.pem());
    host.install_application_handler();

    assert_by_kind_delivery(host, subscribe_req_frame(peer, kLocalNodeId),
                            "subscribeReq_v1");
    assert_by_kind_refusal(host, subscribe_resp_frame(peer, kLocalNodeId),
                           kSubscribeRespRule, false);
}

void
ByKindPolicySuite::testAClientCarriesSubscribeRespAndRefusesSubscribeReq()
{
    // The client end of a client-to-node connection: the response is this end's
    // half of the pair, and the request is the node's other end's, so a
    // subscribeReq_v1 arriving here is refused.  This is the direction the
    // per-kind list alone does not state, and the half a by-kind check that
    // looked only at the connection kind would let through.
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalClientId, kPeerNodeId);
    CPPUNIT_ASSERT(host.kind() == ConnectionKind::client_to_node);
    host.start(peer.pem());
    host.install_application_handler();

    assert_by_kind_delivery(host, subscribe_resp_frame(peer, kLocalClientId),
                            "subscribeResp_v1");
    assert_by_kind_refusal(host, subscribe_req_frame(peer, kLocalClientId),
                           kSubscribeReqRule);
}

void
ByKindPolicySuite::testANodeRefusesTheSyncPair()
{
    // A client connection is not a sync session: a node refuses both sync types
    // arriving from a client, so a client cannot drive a sync and a node does
    // not answer one.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());
    host.install_application_handler();

    assert_by_kind_refusal(host, sync_req_frame(peer, kLocalNodeId), kSyncReqRule);
    assert_by_kind_refusal(host, sync_resp_frame(peer, kLocalNodeId), kSyncRespRule,
                           false);
}

void
ByKindPolicySuite::testAClientRefusesTheSyncPair()
{
    // The other end of a client-to-node connection, and the case that had no
    // enforcement before this table: a client used to drop a sync frame quietly
    // in its own application handler, and now the connection answers 206 on the
    // node's behalf, so the node learns its frame was wrong for the connection.
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalClientId, kPeerNodeId);
    host.start(peer.pem());
    host.install_application_handler();

    assert_by_kind_refusal(host, sync_req_frame(peer, kLocalClientId), kSyncReqRule);
    assert_by_kind_refusal(host, sync_resp_frame(peer, kLocalClientId), kSyncRespRule,
                           false);
}

void
ByKindPolicySuite::testAValidTypeWithoutAnApplicationHandlerIsReported()
{
    // A type the by-kind table admits is still reported when this connection
    // has no handler to deliver it to, and the report is the generic one rather
    // than the by-kind rule's detail: the frame was valid for the connection,
    // and the connection had nowhere to put it.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         host.feed(subscribe_req_frame(peer, kLocalNodeId)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_UNEXPECTED_MSG_TYPE),
                         host.errors[0].error_num);
    CPPUNIT_ASSERT(host.errors[0].error_msg != kSubscribeReqRule);
    CPPUNIT_ASSERT(host.errors[0].error_msg.find("subscribeReq_v1") != std::string::npos);
}

void
ByKindPolicySuite::testConnectionKindIsNodeToNodeOnlyWhenBothEndsAreNodes()
{
    // The rule the production callers feed the handler: only a node at both
    // ends is node-to-node.  A client at either end, and a kind a caller has not
    // established, all read as client-to-node, so an unknown peer kind cannot
    // buy a component the node-to-node behavior (the sync session, the
    // node-only traffic of the by-kind table).
    CPPUNIT_ASSERT(dqvn::connection_kind(dqvn::ConnectionType::node,
                                         dqvn::ConnectionType::node)
                   == ConnectionKind::node_to_node);
    CPPUNIT_ASSERT(dqvn::connection_kind(dqvn::ConnectionType::node,
                                         dqvn::ConnectionType::client)
                   == ConnectionKind::client_to_node);
    CPPUNIT_ASSERT(dqvn::connection_kind(dqvn::ConnectionType::client,
                                         dqvn::ConnectionType::node)
                   == ConnectionKind::client_to_node);
    CPPUNIT_ASSERT(dqvn::connection_kind(dqvn::ConnectionType::client,
                                         dqvn::ConnectionType::client)
                   == ConnectionKind::client_to_node);
    CPPUNIT_ASSERT(dqvn::connection_kind(dqvn::ConnectionType::node,
                                         dqvn::ConnectionType::unknown)
                   == ConnectionKind::client_to_node);
    CPPUNIT_ASSERT(dqvn::connection_kind(dqvn::ConnectionType::unknown,
                                         dqvn::ConnectionType::unknown)
                   == ConnectionKind::client_to_node);

    // The spellings a log line or an error detail can carry.
    CPPUNIT_ASSERT_EQUAL(std::string("node-to-node"),
                         std::string(dqvn::connection_kind_name(
                             ConnectionKind::node_to_node)));
    CPPUNIT_ASSERT_EQUAL(std::string("client-to-node"),
                         std::string(dqvn::connection_kind_name(
                             ConnectionKind::client_to_node)));
}
