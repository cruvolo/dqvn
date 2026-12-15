// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "EstablishedMessageHandler.h"

#include "Identity.h"
#include "Log.h"
#include "Util.h"

#include <crypto/KeyPair.h>

#include <nlohmann/json.hpp>

#include <exception>
#include <memory>
#include <stdexcept>
#include <utility>

namespace dqvn
{

EstablishedMessageHandler::EstablishedMessageHandler(ComponentState& state,
                                                     std::string context,
                                                     std::string peer_id,
                                                     std::shared_ptr<const crypto::KeyPair> peer_key,
                                                     bool peer_is_node,
                                                     int max_clock_skew,
                                                     int max_ttl,
                                                     KeepaliveController& keepalive,
                                                     Callbacks callbacks)
    : state_(state),
      context_(std::move(context)),
      peer_id_(std::move(peer_id)),
      peer_key_(std::move(peer_key)),
      peer_is_node_(peer_is_node),
      // A malformed local id cannot occur for an identity this component
      // loaded, and treating one as a node keeps the minimal subscribe rule
      // below on the refusing side rather than the permissive one.
      local_is_node_(dqvn::identity_type(state_.id()) != ConnectionType::client),
      max_clock_skew_(max_clock_skew),
      max_ttl_(max_ttl),
      keepalive_(keepalive),
      callbacks_(std::move(callbacks))
{
}

void
EstablishedMessageHandler::set_node_discovery_req_handler(TypedHandler handler)
{
    node_discovery_req_handler_ = std::move(handler);
}

void
EstablishedMessageHandler::set_node_discovery_resp_handler(TypedHandler handler)
{
    node_discovery_resp_handler_ = std::move(handler);
}

void
EstablishedMessageHandler::set_application_message_handler(TypedHandler handler)
{
    application_message_handler_ = std::move(handler);
}

void
EstablishedMessageHandler::reply_error(const std::string& offending_type,
                                       const std::string& in_response_to,
                                       int error_num,
                                       const std::string& error_msg)
{
    // An error_v1 is itself a reply, and answering a reply with another reply
    // would let two components trade error_v1s forever.  The rule is applied
    // here, in one place, so every failure path obeys it (task 7).  The
    // failure is still logged, at the call site, with full detail.
    if (is_reply_message_type(offending_type)) {
        Log::warn() << context_ << ": not answering an " << offending_type
                    << " with an error_v1 (err=" << error_num << " \""
                    << sanitize_utf8(error_msg) << "\")";
        return;
    }
    if (!callbacks_.send_error)
        return;
    callbacks_.send_error(in_response_to, error_num, error_msg);
}

FrameDisposition
EstablishedMessageHandler::send_goodbye_and_finish(const std::string& reason,
                                                    bool should_reconnect,
                                                    const std::string& in_response_to)
{
    if (!callbacks_.send_goodbye)
        return FrameDisposition::close;
    callbacks_.send_goodbye(reason, should_reconnect, in_response_to);
    return FrameDisposition::closing;
}

FrameDisposition
EstablishedMessageHandler::frame_failure(const std::string& msg_id,
                                         const std::string& msg_type,
                                         int error_num,
                                         const std::string& detail,
                                         bool should_reconnect)
{
    Log::error() << context_ << ": bad frame: " << sanitize_utf8(detail);
    reply_error(msg_type, msg_id, error_num, detail);
    return send_goodbye_and_finish("bad frame: " + detail, should_reconnect, msg_id);
}

FrameDisposition
EstablishedMessageHandler::identity_failure(const std::string& msg_type,
                                            const std::string& msg_id,
                                            int error_num,
                                            const std::string& detail)
{
    // The peer is not who it claims to be (a message it signed fails its own
    // signature, or a one-hop message names another originator).  The link is
    // not worth keeping: report the fault, say goodbye, close.
    Log::warn() << context_ << ": message identity check failed: "
                << sanitize_utf8(detail);
    reply_error(msg_type, msg_id, error_num, detail);
    return send_goodbye_and_finish(detail, false, msg_id);
}

FrameDisposition
EstablishedMessageHandler::validation_failure(const std::string& msg_type,
                                              const std::string& msg_id,
                                              int error_num,
                                              const std::string& detail)
{
    // A well-formed message from the peer that fails validation: report it and
    // keep the link, which is still usable.
    Log::warn() << context_ << ": message validation failed: "
                << sanitize_utf8(detail);
    reply_error(msg_type, msg_id, error_num, detail);
    return FrameDisposition::keep_open;
}

FrameDisposition
EstablishedMessageHandler::handle_frame(const std::string& frame)
{
    trace_incoming(context_, frame);

    // An empty frame is a framing violation (protocol.md, "Framing"): there is
    // no message and no msgId, so the peer gets ERR_BAD_FRAME with an empty
    // inResponseTo, a goodbye, and a close (task 11).
    if (frame.empty()) {
        return frame_failure("", "", ERR_BAD_FRAME,
                             "empty frame is not a valid message", false);
    }

    std::unique_ptr<Message> msg;
    try {
        msg = std::make_unique<Message>(Message::deserialize(frame));
    } catch (const ProtocolException& e) {
        // The frame did not decode.  Recover the msgId and msgType from the
        // raw JSON when it parses far enough: the msgId correlates the reply,
        // and the msgType is what tells us the offending frame was itself a
        // reply and must not be answered with one (task 7).
        std::string msg_id;
        std::string msg_type;
        try {
            // Just for error reporting and correlation; the duplicate-key
            // rejector is not needed here.
            const nlohmann::json j = nlohmann::json::parse(frame);
            if (j.is_object()) {
                if (j.contains("msgId") && j["msgId"].is_string())
                    msg_id = j["msgId"].get<std::string>();
                if (j.contains("msgType") && j["msgType"].is_string())
                    msg_type = j["msgType"].get<std::string>();
            }
        } catch (...) {
        }
        // frame_failure() logs the detail.  ERR_BAD_FRAME is a framing
        // violation and does not invite a reconnect; the other decode codes
        // (unknown type, bad base64, bad payload JSON, missing/mistyped header
        // field, duplicate key) are the peer's to fix, so a reconnect is not
        // discouraged.
        const bool reconnect = (e.error() != ERR_BAD_FRAME);
        return frame_failure(msg_id, msg_type, e.error_num(), e.what(), reconnect);
    } catch (const std::exception& e) {
        // Defense in depth: deserialize() reports every failure as a
        // ProtocolException, so this is an internal fault rather than a bad
        // frame.  Report it and keep the link.
        Log::error() << context_ << ": unexpected exception decoding frame: "
                     << sanitize_utf8(e.what());
        reply_error("", "", ERR_INTERNAL, e.what());
        return FrameDisposition::keep_open;
    } catch (...) {
        Log::error() << context_ << ": unknown exception decoding frame";
        reply_error("", "", ERR_INTERNAL, "unknown exception decoding frame");
        return FrameDisposition::keep_open;
    }

    const std::string& msg_type = msg->header().msgType;
    const std::string& msg_id = msg->header().msgId;

    // In established state the peer's public key must be known.  If it is
    // missing the connection state is wrong, which is an internal fault: report
    // it and keep the link.
    if (!peer_key_) {
        Log::error() << context_ << ": no peer public key in established state";
        return validation_failure(msg_type, msg_id, ERR_INTERNAL,
                                  "no peer public key available");
    }

    // The src rules.  A message must come from the peer on this connection,
    // with one exception: a node-to-node link carries broadcast and
    // source-routed messages relayed from a third party, whose src names that
    // originator rather than the relaying node.  Being relayable is a property
    // of the message's semantics -- only a one-hop message is addressed to this
    // peer alone -- so a link with a client at either end is never a relay path
    // and stays strict for every message.
    const bool from_peer = msg->header().src == peer_id_;
    const bool one_hop = msg->payload().semantics() == MessageSemantics::one_hop;
    const bool relayable = peer_is_node_ && !one_hop;

    if (!from_peer && !relayable) {
        return identity_failure(
            msg_type, msg_id, ERR_SRC_MISMATCH,
            "message src \"" + msg->header().src
                + "\" is not the peer on this connection (\"" + peer_id_ + "\")");
    }

    // A relayed message must not claim this component as its originator: we did
    // not originate the frame, and accepting it would let a peer attribute
    // forged data to us (task 19).  ERR_SRC_MISMATCH is the code -- src is a
    // valid id, just not a legitimate one for this path.
    if (!from_peer && msg->header().src == state_.id()) {
        return identity_failure(
            msg_type, msg_id, ERR_SRC_MISMATCH,
            "relayed message src \"" + msg->header().src
                + "\" is this component's own identity");
    }

    // Validate the message (signature, timestamps, ttl, nonce, payload
    // semantics, seenBy, dest/route) against the key that must have signed it.
    try {
        if (from_peer) {
            // The key is the identity the hello established, already parsed by
            // the caller, so it must be an identity algorithm.  The loader that
            // produced it accepts RSA for LoTW certificates, which is never an
            // identity key; refusing it here keeps the same behavior the
            // Ed25519-only loader had (tasks 33, 34).
            if (peer_key_->algorithm() != crypto::kIdentityAlgorithm)
                throw std::invalid_argument(
                    "peer public key is a " + peer_key_->algorithm()
                    + " key; Ed25519 is the only identity algorithm");
            msg->validate_incoming(*peer_key_, state_.id(), max_clock_skew_, peer_id_);
        } else {
            // Relayed through a node-to-node link: the signature is the
            // originator's, so verify it with the originator's own key.  The
            // resolver returns a parsed key (normally through dqvn::KeyCache),
            // so no PEM is parsed on this per-frame path.
            const std::shared_ptr<const crypto::KeyPair> originator_key =
                callbacks_.key_resolver
                    ? callbacks_.key_resolver(msg->header().src)
                    : nullptr;
            if (originator_key) {
                if (originator_key->algorithm() != crypto::kIdentityAlgorithm)
                    throw std::invalid_argument(
                        "originator public key is a " + originator_key->algorithm()
                        + " key; Ed25519 is the only identity algorithm");
                msg->validate_incoming(*originator_key, state_.id(), max_clock_skew_, peer_id_);
            } else {
                // No key for this originator, so the signature cannot be
                // checked at all.  Accept the message on the strength of the
                // relaying hop, which is assumed to have verified it before
                // forwarding: check everything else about it.
                Log::info() << context_ << ": no public key for originator \""
                            << msg->header().src << "\"; accepting the message relayed by "
                            << peer_id_ << " unverified";
                msg->validate_without_signature(state_.id(), max_clock_skew_, peer_id_);
            }
        }
    } catch (const ProtocolException& e) {
        if (!from_peer) {
            // A relayed third-party message that fails validation is not the
            // peer's fault and must not kill the link: log it, do not relay it
            // onward, and drop it (task 6).
            //
            // TODO(task 18c): the originator should be told why its message was
            // refused, by sending an error_v1 to `msg->header().src` along a
            // sourceRoute reversed from this frame's seenBy.  Source-route
            // forwarding and error return routing do not exist yet (task 18 is
            // validation only), so the failure is logged and the frame dropped.
            Log::warn() << context_ << ": dropping relayed " << msg_type << " " << msg_id
                        << " from " << msg->header().src
                        << " that failed validation: " << sanitize_utf8(e.what());
            return FrameDisposition::keep_open;
        }
        const int code = e.error_num();
        if (code == ERR_SIGNATURE_MISMATCH || code == ERR_SRC_MISMATCH) {
            return identity_failure(msg_type, msg_id, code, e.what());
        }
        return validation_failure(msg_type, msg_id, code, e.what());
    } catch (const std::exception& e) {
        // A key that cannot be loaded (a corrupt peer or originator key) or any
        // other non-protocol failure.  The message is not the peer's fault, so
        // report ERR_INTERNAL and keep the link.
        return validation_failure(msg_type, msg_id, ERR_INTERNAL, e.what());
    }

    // A message whose seenBy already names this component has travelled a loop
    // and come back: drop it rather than process or relay it again.  This runs
    // BEFORE remember_as_seen() (task 8) so a message dropped as a loop does
    // not consume its msgId/nonce: seenBy is not part of the signature, so a
    // peer could take a genuine frame, add this component's id to seenBy, and
    // have the poisoned history refuse the genuine copy that arrives later by
    // another path.
    if (msg->has_seen(state_.id())) {
        Log::warn() << context_ << ": dropping " << msg_type << " " << msg_id
                    << " from " << msg->header().src
                    << ": routing loop (seenBy already names this node)";
        return FrameDisposition::keep_open;
    }

    // Refuse a duplicate or replay: a msgId or nonce this component has already
    // accepted must not be processed or relayed a second time.  The history
    // belongs to the component, so a repeat that arrives on another connection
    // is refused as well.
    try {
        msg->remember_as_seen(state_.message_history());
    } catch (const ProtocolException& e) {
        // A repeated error_v1 is dropped quietly: reply_error() suppresses the
        // reply because the offending frame is a reply (task 7).
        Log::warn() << context_ << ": duplicate " << msg_type << " " << msg_id
                    << ": " << sanitize_utf8(e.what());
        return validation_failure(msg_type, msg_id, e.error_num(), e.what());
    }

    // A valid received message resets the keepalive idle timer.
    keepalive_.notify_received(now());

    return dispatch(*msg, frame);
}

FrameDisposition
EstablishedMessageHandler::dispatch(const Message& msg, const std::string& /*frame*/)
{
    const std::string& msg_type = msg.header().msgType;

    if (msg_type == "ping_v1")
        return handle_ping(msg);
    if (msg_type == "pong_v1")
        return handle_pong(msg);
    if (msg_type == "goodbye_v1")
        return handle_goodbye(msg);
    if (msg_type == "error_v1")
        return deliver_application(msg, handle_error(msg));
    if (msg_type == "qsoSubmission_v1")
        return deliver_application(msg, handle_relayable(msg));
    if (msg_type == "qsl_v1" || msg_type == "callsignSigningKey_v1")
        return deliver_application(msg, handle_relayable(msg));
    if (msg_type == "nodeDiscoveryReq_v1")
        return run_typed(node_discovery_req_handler_, msg, msg_type);
    if (msg_type == "nodeDiscoveryResp_v1")
        return run_typed(node_discovery_resp_handler_, msg, msg_type);

    // The subscribe pair is client-to-node only (protocol.md, "Message types
    // by connection kind"): a subscription belongs to a client, so a
    // subscribeReq_v1 can only come from a client peer, and a subscribeResp_v1
    // can only be received by a client.  The rule is a property of the
    // connection kinds rather than of the owner's handler, so it is applied
    // here, before the handler, and it is refused rather than delivered.  This
    // is the minimal form of the rule -- two types, using the peer kind and the
    // local id -- and gh issue #48 (T46) replaces it with the full table.
    if (msg_type == "subscribeReq_v1") {
        if (peer_is_node_)
            return refuse_unexpected_type(
                msg, "a subscribeReq_v1 is sent by a client, and this peer is a node");
        return run_typed(application_message_handler_, msg, msg_type);
    }
    if (msg_type == "subscribeResp_v1") {
        if (local_is_node_)
            return refuse_unexpected_type(
                msg, "a subscribeResp_v1 is sent to a client, and this component is a node");
        return run_typed(application_message_handler_, msg, msg_type);
    }

    if (msg_type == "qsoSubmissionAck_v1"
        || msg_type == "submissionsSyncReq_v1"
        || msg_type == "submissionsSyncResp_v1")
        return run_typed(application_message_handler_, msg, msg_type);

    // A known type used in the wrong context (a hello on an established link, a
    // discovery response arriving at a listener, and so on).  A genuinely
    // unknown type never reaches here: payload_factory() refuses it during
    // deserialize().  ERR_UNEXPECTED_MSG_TYPE says "valid type, wrong kind of
    // connection", which is the honest diagnosis (task 12).
    return run_typed(TypedHandler(), msg, msg_type);
}

FrameDisposition
EstablishedMessageHandler::refuse_unexpected_type(const Message& msg,
                                                  const std::string& detail)
{
    Log::warn() << context_ << ": refusing " << msg.header().msgType << " "
                << msg.header().msgId << ": " << sanitize_utf8(detail);
    return validation_failure(msg.header().msgType, msg.header().msgId,
                              ERR_UNEXPECTED_MSG_TYPE, detail);
}

FrameDisposition
EstablishedMessageHandler::run_typed(const TypedHandler& handler,
                                     const Message& msg,
                                     const std::string& msg_type)
{
    if (!handler) {
        Log::warn() << context_ << ": message type " << msg_type
                    << " is not valid on this connection";
        return validation_failure(
            msg_type, msg.header().msgId, ERR_UNEXPECTED_MSG_TYPE,
            "message type is not valid on this kind of connection: " + msg_type);
    }

    HandlerFailure failure;
    if (run_message_handler(context_ + ": error handling " + msg_type,
                            handler, msg, failure)) {
        return validation_failure(
            msg_type, msg.header().msgId, failure.error_num,
            "error handling " + msg_type + ": " + failure.message);
    }
    return FrameDisposition::keep_open;
}

FrameDisposition
EstablishedMessageHandler::deliver_application(const Message& msg,
                                               FrameDisposition disposition)
{
    // The connection's own handling runs first.  If it sent an error_v1 or
    // decided that the connection must go, the owner is not given the message:
    // there is nothing for it to act on that the peer has not already been
    // told.  A type with no connection-level handling of its own is dispatched
    // straight to the application handler instead (see dispatch()).
    if (disposition != FrameDisposition::keep_open)
        return disposition;
    if (!application_message_handler_)
        return disposition;

    HandlerFailure failure;
    if (run_message_handler(context_ + ": error handling " + msg.header().msgType,
                            application_message_handler_, msg, failure)) {
        // The owner's callback is not the protocol peer, so a failure in it
        // says nothing about the frame.  run_message_handler() has logged it;
        // the message is dropped and the connection is kept, rather than
        // answering the peer for the owner's fault.
        Log::debug() << context_ << ": application handler failed for "
                     << msg.header().msgType << "; message not delivered";
    }
    return disposition;
}

FrameDisposition
EstablishedMessageHandler::handle_ping(const Message& msg)
{
    const auto& ping = static_cast<const PingPayload&>(msg.payload());
    keepalive_.on_ping_received(now(), ping.id);

    // Building and sending the reply can throw; this runs inside the caller's
    // read handler, so the failure is contained here.  The peer's ping simply
    // goes unanswered, which its own keepalive reports.
    try {
        auto pong = std::make_unique<PongPayload>();
        pong->id = ping.id;
        Message resp(std::move(pong), state_, peer_id_, now() + 30);
        if (callbacks_.send_message)
            callbacks_.send_message(resp);
    } catch (const std::exception& e) {
        Log::error() << context_ << ": could not answer ping_v1: "
                     << sanitize_utf8(e.what());
    }
    return FrameDisposition::keep_open;
}

FrameDisposition
EstablishedMessageHandler::handle_pong(const Message& msg)
{
    const auto& pong = static_cast<const PongPayload&>(msg.payload());
    if (!keepalive_.on_pong_received(pong.id)) {
        // A pong that matches no outstanding ping means the peer's keepalive
        // state is out of sync.  Say goodbye and close (task 5); a fresh
        // connection resets the ping state, so a reconnect is reasonable.
        Log::warn() << context_ << ": unexpected pong id " << pong.id
                    << ", closing";
        return send_goodbye_and_finish("unexpected pong id", true, msg.header().msgId);
    }
    return FrameDisposition::keep_open;
}

FrameDisposition
EstablishedMessageHandler::handle_goodbye(const Message& msg)
{
    const auto& gb = static_cast<const GoodbyePayload&>(msg.payload());
    Log::info() << context_ << ": received goodbye_v1 from " << peer_id_
                << " (origin=" << sanitize_utf8(gb.origin)
                << ", reason=\"" << sanitize_utf8(gb.reason)
                << "\", shouldReconnect=" << (gb.shouldReconnect ? "true" : "false")
                << ")";
    // The peer is disconnecting: close without a goodbye of our own.
    return FrameDisposition::close;
}

FrameDisposition
EstablishedMessageHandler::handle_error(const Message& msg)
{
    const auto& e = static_cast<const ErrorPayload&>(msg.payload());
    Log::warn() << context_ << ": received error_v1 from " << sanitize_utf8(e.origin)
                << " (via " << peer_id_ << ")"
                << " (inResponseTo=\"" << sanitize_utf8(e.inResponseTo) << "\""
                << ", errorNum=" << e.errorNum
                << ", errorMsg=\"" << sanitize_utf8(e.errorMsg) << "\")";
    // TODO(task 18c): a source-routed error_v1 is delivered to the component it
    // names in `dest` (the originator of the message being refused) once
    // forwarding and local delivery exist.  Until then it is only logged.
    return FrameDisposition::keep_open;
}

FrameDisposition
EstablishedMessageHandler::handle_relayable(const Message& msg)
{
    // A broadcast (qsoSubmission_v1/qsl_v1/callsignSigningKey_v1) is flooded to the
    // component's other connections.  The message was already checked for a
    // routing loop (its seenBy does not name this component) and for a
    // duplicate, so it is safe to prepare a copy for the next hop.  Local
    // handling of these types is not implemented yet: callsign-key storage for
    // callsignSigningKey_v1, match-hash storage for qsoSubmission_v1, and signature
    // accumulation plus delivery to subscribed clients for qsl_v1, arrive with
    // those milestones.
    if (!callbacks_.relay)
        return FrameDisposition::keep_open;
    if (msg.header().ttl <= 0)
        return FrameDisposition::keep_open;

    Log::info() << context_ << ": relaying " << msg.header().msgType
                << " from " << msg.header().src;

    try {
        // prepare_for_relay() mutates header fields only (ttl, seenBy,
        // sourceRoute) and leaves the payload, signature, src and dest intact,
        // so it runs on a copy and the original is left for the error reply.
        Message relayed = msg;
        relayed.prepare_for_relay(state_.id(), max_ttl_);

        // A message that arrived with ttl 1 has no hops left after the
        // decrement above: it may still be consumed locally, but it must not be
        // forwarded.
        if (relayed.header().ttl <= 0) {
            Log::debug() << context_ << ": not forwarding " << msg.header().msgType
                         << " " << msg.header().msgId << ": no ttl remaining";
            return FrameDisposition::keep_open;
        }

        callbacks_.relay(relayed);
    } catch (const std::exception& e) {
        // The relay runs inside the caller's read handler; whatever it throws
        // must not reach the event loop.  The message is simply not relayed.
        Log::error() << context_ << ": relaying " << msg.header().msgType << " "
                     << msg.header().msgId << " failed: " << sanitize_utf8(e.what());
    }
    return FrameDisposition::keep_open;
}

} // namespace dqvn
