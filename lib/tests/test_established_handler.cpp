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
//   ReplayPolicySuite       loop-before-history (task 8) and duplicates (task 7)
//   DispatchPolicySuite     per-type dispatch, 206, and the unexpected pong

#include <EstablishedMessageHandler.h>
#include <Identity.h>
#include <Message.h>
#include <ProtocolErrors.h>

#include <crypto/Ed25519KeyPair.h>

#include "test_message_common.h"

#include <cppunit/extensions/HelperMacros.h>

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace
{
    using dqvn::EstablishedMessageHandler;
    using dqvn::FrameDisposition;
    using dqvn::Message;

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
    class FakeHost
    {
    public:
        FakeHost(std::string local_id, std::string peer_id, bool peer_is_node)
            : state_(std::move(local_id)),
              peer_id_(std::move(peer_id)),
              peer_is_node_(peer_is_node)
        {
            state_.set_keypair(std::make_shared<dqvn::crypto::Ed25519KeyPair>(
                dqvn::crypto::Ed25519KeyPair::generate()));
            state_.set_message_history_limits(256, 256);
        }

        const dqvn::ComponentState& state() const { return state_; }
        const std::string& peer_id() const { return peer_id_; }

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
            callbacks.send_message =
                [this](const Message& m) {
                    sent_types.push_back(m.header().msgType);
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
                peer_is_node_, 60, 30, keepalive_, std::move(callbacks));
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

        std::vector<std::string> sent_types;
        std::vector<uint64_t> sent_pongs;
        std::vector<SentError> errors;
        std::vector<SentGoodbye> goodbyes;
        std::vector<Message> relayed;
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
        bool peer_is_node_;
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    CPPUNIT_TEST(testRelayedSrcOnClientLinkIsRefused);
    CPPUNIT_TEST(testRelayedFrameClaimingLocalIdIsRefused);
    CPPUNIT_TEST(testMissingPeerKeyKeepsLink);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOneHopFromAnotherSrcClosesLink();
    void testSignatureMismatchClosesLink();
    void testRelayedSrcOnNodeToNodeLinkIsAllowed();
    void testRelayedSrcOnClientLinkIsRefused();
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerNodeId, true);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open,
                         host.feed(relayed_qso_frame(originator, kPeerNodeId)));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.relayed.size());
    CPPUNIT_ASSERT_EQUAL(originator.state.id(), host.relayed[0].header().src);
}

void
IdentityPolicySuite::testRelayedSrcOnClientLinkIsRefused()
{
    // The same frame on a link with a client is not a relay path: it is held
    // to the peer's identity and refused.
    Peer peer(kPeerClientId);
    Peer originator("C_originatorclient");
    FakeHost host(kLocalNodeId, kPeerClientId, false);
    host.start(peer.pem());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::closing,
                         host.feed(relayed_qso_frame(originator, kPeerClientId)));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SRC_MISMATCH), host.errors[0].error_num);
}

void
IdentityPolicySuite::testRelayedFrameClaimingLocalIdIsRefused()
{
    // A relayed message may name a third party, but not this component.
    Peer peer(kPeerNodeId);
    Peer attacker("N_someothernode");
    FakeHost host(kLocalNodeId, kPeerNodeId, true);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    CPPUNIT_TEST(testRelayedValidationFailureIsDroppedQuietly);
    CPPUNIT_TEST(testHandlerExceptionIsReportedAsInternal);
    CPPUNIT_TEST(testHandlerProtocolExceptionKeepsItsCode);
    CPPUNIT_TEST_SUITE_END();

public:
    void testTtlZeroKeepsLink();
    void testExpiredMessageKeepsLink();
    void testRelayedValidationFailureIsDroppedQuietly();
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
ValidationPolicySuite::testRelayedValidationFailureIsDroppedQuietly()
{
    // A relayed third-party message that fails validation is not the peer's
    // fault: it is dropped, the link is kept, and no frame is sent back
    // (task 6).  The originator key is known here and does not match the
    // signature, so the failure is a real one.
    Peer peer(kPeerNodeId);
    Peer originator("N_originatornode");
    Peer impostor("N_impostornode");
    FakeHost host(kLocalNodeId, kPeerNodeId, true);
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
}

void
ValidationPolicySuite::testHandlerExceptionIsReportedAsInternal()
{
    // A per-type handler that throws anything but a ProtocolException is an
    // internal fault, reported as ERR_INTERNAL and keeping the link.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    CPPUNIT_TEST_SUITE_END();

public:
    void testLoopDropDoesNotConsumeHistory();
    void testDuplicateIsRefused();
    void testDuplicateErrorV1IsNotAnswered();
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
    FakeHost host(kLocalNodeId, kPeerNodeId, true);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
    host.start(peer.pem());

    const std::string frame = error_frame(peer, kLocalNodeId);
    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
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
    CPPUNIT_TEST(testSubscribePairIsRefusedOnTheWrongConnectionKind);
    CPPUNIT_TEST(testSubscribeRespReachesClientApplicationHandler);
    CPPUNIT_TEST(testQsoSubmissionIsRelayedAndDelivered);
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
    void testSubscribePairIsRefusedOnTheWrongConnectionKind();
    void testSubscribeRespReachesClientApplicationHandler();
    void testQsoSubmissionIsRelayedAndDelivered();
};

CPPUNIT_TEST_SUITE_REGISTRATION(DispatchPolicySuite);

void
DispatchPolicySuite::testPingIsAnsweredWithPong()
{
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    // A type the connection does not handle (a discovery response arriving at
    // a component with no handler for it) is ERR_UNEXPECTED_MSG_TYPE (206),
    // and the link is kept (task 12).
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId, false);
    host.start(peer.pem());

    auto resp = std::make_unique<dqvn::NodeDiscoveryRespPayload>();
    const std::string frame = wire(Message(std::move(resp), peer.state,
                                           kLocalNodeId));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_UNEXPECTED_MSG_TYPE),
                         host.errors[0].error_num);
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testSecondHelloIsUnexpected()
{
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerNodeId, true);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    FakeHost host(kLocalNodeId, kPeerClientId, false);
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
    // behalf.
    Peer peer(kPeerClientId);
    FakeHost host(kLocalNodeId, kPeerClientId, false);
    host.start(peer.pem());
    host.install_application_handler();

    auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
    sub->callsigns.push_back("K2CR");
    sub->after = 0;
    const std::string frame = wire(Message(std::move(sub), peer.state, kLocalNodeId));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.delivered_types.size());
    CPPUNIT_ASSERT_EQUAL(std::string("subscribeReq_v1"), host.delivered_types[0]);
    CPPUNIT_ASSERT(host.errors.empty());
    CPPUNIT_ASSERT(host.goodbyes.empty());
}

void
DispatchPolicySuite::testSubscribePairIsRefusedOnTheWrongConnectionKind()
{
    // The subscribe pair is client-to-node only (protocol.md, "Message types by
    // connection kind"): a node does not subscribe and a node is not
    // subscribed, so a subscribeReq_v1 from a node peer and a subscribeResp_v1
    // at a node are refused with 206 and the link is kept.  This is the minimal
    // form of the by-kind table that gh issue #48 (T46) completes.
    {
        Peer peer(kPeerNodeId);
        FakeHost host(kLocalNodeId, kPeerNodeId, true);
        host.start(peer.pem());
        host.install_application_handler();

        auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
        sub->callsigns.push_back("K2CR");
        sub->after = 0;
        const std::string frame = wire(Message(std::move(sub), peer.state, kLocalNodeId));

        CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_UNEXPECTED_MSG_TYPE),
                             host.errors[0].error_num);
        CPPUNIT_ASSERT(host.delivered_types.empty());
        CPPUNIT_ASSERT(host.goodbyes.empty());
    }
    {
        Peer peer(kPeerClientId);
        FakeHost host(kLocalNodeId, kPeerClientId, false);
        host.start(peer.pem());
        host.install_application_handler();

        auto resp = std::make_unique<dqvn::SubscribeRespPayload>();
        resp->callsigns.push_back("K2CR/*");
        const std::string frame = wire(Message(std::move(resp), peer.state, kLocalNodeId));

        CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_UNEXPECTED_MSG_TYPE),
                             host.errors[0].error_num);
        CPPUNIT_ASSERT(host.delivered_types.empty());
    }
    {
        // With no handler installed the request has nowhere to go, and the
        // connection reports that as it does for any type it cannot deliver.
        Peer peer(kPeerClientId);
        FakeHost host(kLocalNodeId, kPeerClientId, false);
        host.start(peer.pem());

        auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
        sub->callsigns.push_back("K2CR");
        sub->after = 0;
        const std::string frame = wire(Message(std::move(sub), peer.state, kLocalNodeId));

        CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), host.errors.size());
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_UNEXPECTED_MSG_TYPE),
                             host.errors[0].error_num);
    }
}

void
DispatchPolicySuite::testSubscribeRespReachesClientApplicationHandler()
{
    // The other half of the same rule: on a client's connection the response is
    // valid, and it goes to the client's handler, which compares it against the
    // request it sent (gh issue #36, T43).
    Peer peer(kPeerNodeId);
    FakeHost host(kLocalClientId, kPeerNodeId, true);
    host.start(peer.pem());
    host.install_application_handler();

    auto resp = std::make_unique<dqvn::SubscribeRespPayload>();
    resp->callsigns.push_back("K2CR/*");
    const std::string frame = wire(Message(std::move(resp), peer.state, kLocalClientId));

    CPPUNIT_ASSERT_EQUAL(FrameDisposition::keep_open, host.feed(frame));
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
    FakeHost host(kLocalNodeId, kPeerNodeId, true);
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
