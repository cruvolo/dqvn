// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "EstablishedMessageHandler.h"

#include "Identity.h"
#include "JsonParse.h"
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

namespace
{
    // One entry of the by-kind table (protocol.md, "Message types by connection
    // kind"): a message type restricted to one kind of connection, and the end
    // of such a connection that may send it.  A receiver holds an arriving
    // frame of the type to both facts, so a type that only one end sends is
    // refused when it arrives from the other, whatever the connection kind
    // (gh issue #48, T46).  All four restricted types are one hop, so the
    // sender of a frame of one is the peer on this connection rather than a
    // third party relaying it, and `sender` is read against the peer's kind.
    struct ByKindRule
    {
        // The value of the msgType header field.
        const char* msg_type;
        // The only kind of connection that may carry the type.
        ConnectionKind kind;
        // The kind of component that may send it.  Both ends of a node-to-node
        // connection are nodes, so this separates only the two ends of a
        // client-to-node connection.
        ConnectionType sender;
        // The rule as the refusal states it: what the type is sent by and what
        // it is valid on.  One detail string per type, so a peer always reads
        // the same diagnosis for the same mistake (task 12).
        const char* detail;
    };

    // The four restricted types, in the order protocol.md lists them.  Every
    // other type is valid on either kind of connection, so it has no entry and
    // no refusal on this account.
    const ByKindRule kByKindRules[] = {
        {"subscribeReq_v1", ConnectionKind::client_to_node, ConnectionType::client,
         "a subscribeReq_v1 is sent by a client on a client-to-node connection"},
        {"subscribeResp_v1", ConnectionKind::client_to_node, ConnectionType::node,
         "a subscribeResp_v1 is sent by a node on a client-to-node connection"},
        {"submissionsSyncReq_v1", ConnectionKind::node_to_node, ConnectionType::node,
         "a submissionsSyncReq_v1 is sent by a node on a node-to-node connection"},
        {"submissionsSyncResp_v1", ConnectionKind::node_to_node, ConnectionType::node,
         "a submissionsSyncResp_v1 is sent by a node on a node-to-node connection"},
    };

    // The rule for `msg_type`, or nullptr when the type is valid on either kind
    // of connection.
    const ByKindRule*
    by_kind_rule(const std::string& msg_type)
    {
        for (const ByKindRule& rule : kByKindRules) {
            if (msg_type == rule.msg_type)
                return &rule;
        }
        return nullptr;
    }

    // The kind of the peer end, from the kind of the connection and which end
    // this component is: a node-to-node connection has a node at both ends, and
    // on a client-to-node connection the peer is the end this component is not.
    ConnectionType
    peer_connection_type(ConnectionKind kind, bool local_is_node)
    {
        if (kind == ConnectionKind::node_to_node)
            return ConnectionType::node;
        return local_is_node ? ConnectionType::client : ConnectionType::node;
    }

    // Classify an exception thrown by the application handler that now takes
    // the reply surface, by the same rule run_message_handler() applies to the
    // TypedHandler forms: a ProtocolException keeps its code, anything else is
    // ERR_INTERNAL.
    bool
    run_application_handler(
        const std::string& context,
        const EstablishedMessageHandler::ApplicationMessageHandler& handler,
        const Message& msg,
        const EstablishedMessageHandler::Reply& reply,
        HandlerFailure& failure)
    {
        try {
            handler(msg, reply);
        } catch (const ProtocolException& e) {
            Log::warn() << context << ": handler reported a protocol error: "
                        << e.what();
            failure.error_num = e.error_num();
            failure.message = e.what();
            return true;
        } catch (const std::exception& e) {
            Log::error() << context << ": handler failed (internal error): "
                         << e.what();
            failure.error_num = ERR_INTERNAL;
            failure.message = e.what();
            return true;
        } catch (...) {
            Log::error() << context << ": handler failed (unknown exception type)";
            failure.error_num = ERR_INTERNAL;
            failure.message = "unknown exception in message handler";
            return true;
        }
        return false;
    }
} // namespace

ConnectionKind
connection_kind(ConnectionType local, ConnectionType peer)
{
    if (local == ConnectionType::node && peer == ConnectionType::node)
        return ConnectionKind::node_to_node;
    return ConnectionKind::client_to_node;
}

const char*
connection_kind_name(ConnectionKind kind)
{
    return kind == ConnectionKind::node_to_node ? "node-to-node" : "client-to-node";
}

EstablishedMessageHandler::EstablishedMessageHandler(ComponentState& state,
                                                     std::string context,
                                                     std::string peer_id,
                                                     std::shared_ptr<const crypto::KeyPair> peer_key,
                                                     ConnectionKind kind,
                                                     int max_clock_skew,
                                                     int max_ttl,
                                                     KeepaliveController& keepalive,
                                                     Callbacks callbacks)
    : state_(state),
      context_(std::move(context)),
      peer_id_(std::move(peer_id)),
      peer_key_(std::move(peer_key)),
      kind_(kind),
      // A malformed local id cannot occur for an identity this component
      // loaded, and treating one as a node keeps the by-kind rules below on the
      // refusing side rather than the permissive one.
      local_is_node_(dqvn::identity_type(state_.id()) != ConnectionType::client),
      peer_kind_(peer_connection_type(kind, local_is_node_)),
      max_clock_skew_(max_clock_skew),
      max_ttl_(max_ttl),
      keepalive_(keepalive),
      callbacks_(std::move(callbacks))
{
    // A node-to-node connection has a node at its local end as well as its
    // peer's, so a caller that says node-to-node for a connection whose local
    // id names a client has the kind wrong.  Nothing else can check it -- the
    // peer's kind came from the caller too -- and a wrong kind would enforce the
    // wrong half of the table, so it is reported rather than left to be worked
    // out from the refusals it causes.
    if (kind_ == ConnectionKind::node_to_node && !local_is_node_) {
        Log::error() << context_ << ": connection kind is node-to-node, but the local id \""
                     << state_.id() << "\" names a client";
    }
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
    if (!handler) {
        application_message_handler_ = nullptr;
        return;
    }
    application_message_handler_ =
        [handler](const Message& msg, const Reply&) { handler(msg); };
}

void
EstablishedMessageHandler::set_application_message_handler(
    ApplicationMessageHandler handler)
{
    application_message_handler_ = std::move(handler);
}

EstablishedMessageHandler::Reply
EstablishedMessageHandler::make_reply()
{
    Reply reply;
    reply.send = std::bind(&EstablishedMessageHandler::send_application_message,
                           this, std::placeholders::_1);
    reply.send_error =
        std::bind(&EstablishedMessageHandler::send_application_error, this,
                  std::placeholders::_1, std::placeholders::_2,
                  std::placeholders::_3);
    reply.send_routed =
        std::bind(&EstablishedMessageHandler::send_routed_application_reply,
                  this, std::placeholders::_1, std::placeholders::_2);
    reply.send_routed_error =
        std::bind(&EstablishedMessageHandler::send_routed_application_error,
                  this, std::placeholders::_1, std::placeholders::_2,
                  std::placeholders::_3);
    return reply;
}

bool
EstablishedMessageHandler::send_application_message(const Message& msg)
{
    if (!callbacks_.send_message)
        return false;
    callbacks_.send_message(msg);
    return true;
}

bool
EstablishedMessageHandler::send_application_error(const std::string& in_response_to,
                                                  int error_num,
                                                  const std::string& error_msg)
{
    if (!callbacks_.send_error)
        return false;
    callbacks_.send_error(in_response_to, error_num, error_msg);
    return true;
}

bool
EstablishedMessageHandler::send_routed_application_reply(
    const Message& received,
    std::unique_ptr<MsgPayload> payload)
{
    if (!payload) {
        Log::error() << context_ << ": cannot send a routable reply for "
                     << received.header().msgType << " "
                     << received.header().msgId << ": payload is null";
        return false;
    }

    const std::string reply_type = payload->msg_type();
    if (payload->semantics() != MessageSemantics::source_route) {
        Log::error() << context_ << ": cannot send " << reply_type
                     << " as a source-routed reply to "
                     << received.header().msgType << " "
                     << received.header().msgId << ": the reply type is not "
                        "source-routed";
        return false;
    }

    // The return route is the received frame's seenBy reversed with this
    // component dropped from the head, exactly as the connection-level error
    // path builds it (T47d, DQ19).  Stamping a copy with this component adds
    // the head build_return_route() expects; looping and length rules then
    // apply as everywhere a route is built.
    Message stamped = received;
    stamped.header_mutable().seenBy.push_back(state_.id());
    const Message::ReturnRoute route =
        Message::build_return_route(stamped, state_.id());
    if (!route) {
        Log::error() << context_ << ": cannot route " << reply_type << " reply for "
                     << received.header().msgType << " "
                     << received.header().msgId << " from "
                     << received.header().src
                     << ": no return route can be built from seenBy";
        return false;
    }

    // The reply leaves over the connection the message arrived on, so the
    // route's first hop must be that connection's peer.
    if (route.hops.front() != peer_id_) {
        Log::error() << context_ << ": cannot route " << reply_type << " reply for "
                     << received.header().msgType << " "
                     << received.header().msgId << " from "
                     << received.header().src << ": return route starts at \""
                     << route.hops.front() << "\", not this connection's peer \""
                     << peer_id_ << "\"";
        return false;
    }

    if (!callbacks_.send_message) {
        Log::error() << context_ << ": cannot send " << reply_type << " reply for "
                     << received.header().msgType << " "
                     << received.header().msgId << " to " << route.dest
                     << ": no send callback is installed";
        return false;
    }

    try {
        const auto now = dqvn::now();
        Message reply(std::move(payload), state_, route.dest, now + 30, route.hops);
        callbacks_.send_message(reply);

        Log::info() << context_ << ": sending " << reply_type << " "
                    << reply.header().msgId << " to " << route.dest << " via "
                    << route.hops.front() << " in response to "
                    << received.header().msgType << " "
                    << received.header().msgId;
        return true;
    } catch (const std::exception& e) {
        Log::error() << context_ << ": failed to send " << reply_type
                     << " reply for " << received.header().msgType << " "
                     << received.header().msgId << ": "
                     << sanitize_utf8(e.what());
        return false;
    }
}

bool
EstablishedMessageHandler::send_routed_application_error(
    const Message& received,
    int error_num,
    const std::string& error_msg)
{
    // A reply (error_v1 or any *Resp_v* type) is never answered with an
    // error_v1, however it failed.
    if (is_reply_message_type(received.header().msgType)) {
        Log::warn() << context_ << ": not answering "
                    << received.header().msgType << " "
                    << received.header().msgId << " with error " << error_num
                    << ": a reply is never answered with an error_v1";
        return false;
    }

    auto payload = std::make_unique<ErrorPayload>();
    payload->origin = state_.id();
    payload->inResponseTo = is_valid_msg_id(received.header().msgId)
        ? received.header().msgId
        : std::string();
    payload->errorNum = error_num;
    payload->errorMsg = sanitize_utf8(error_msg);
    return send_routed_application_reply(received, std::move(payload));
}

void
EstablishedMessageHandler::reply_error(const std::string& offending_type,
                                       const std::string& in_response_to,
                                       int error_num,
                                       const std::string& error_msg)
{
    // error_v1 and every *Resp_v* type is a reply, and answering a reply with
    // another reply would let two components trade error_v1s forever.  The
    // rule is applied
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
    // An empty frame is a framing violation (protocol.md, "Framing"): there is
    // no message and no msgId, so the peer gets ERR_BAD_FRAME with an empty
    // inResponseTo, a goodbye, and a close (task 11).
    if (frame.empty()) {
        trace_incoming(context_, frame);
        return frame_failure("", "", ERR_BAD_FRAME,
                             "empty frame is not a valid message", false);
    }

    std::unique_ptr<Message> msg;
    try {
        msg = std::make_unique<Message>(Message::deserialize(frame));
    } catch (const ProtocolException& e) {
        // The frame did not decode, so there is no Message to trace; the raw
        // fallback only runs when trace logging is enabled.
        trace_incoming(context_, frame);
        // Recover the msgId and msgType from the
        // raw JSON when it parses far enough: the msgId correlates the reply,
        // and the msgType is what tells us the offending frame was itself a
        // reply and must not be answered with one (task 7).
        std::string msg_id;
        std::string msg_type;
        try {
            // Just for error reporting and correlation; the duplicate-key
            // rejector is not needed here, but the depth bound is, so the
            // diagnostic parse of an over-deep frame cannot overflow.
            const nlohmann::json j = parse_json_bounded(frame);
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
        trace_incoming(context_, frame);
        Log::error() << context_ << ": unexpected exception decoding frame: "
                     << sanitize_utf8(e.what());
        reply_error("", "", ERR_INTERNAL, e.what());
        return FrameDisposition::keep_open;
    } catch (...) {
        trace_incoming(context_, frame);
        Log::error() << context_ << ": unknown exception decoding frame";
        reply_error("", "", ERR_INTERNAL, "unknown exception decoding frame");
        return FrameDisposition::keep_open;
    }

    // The message is already parsed, so trace it as a Message rather than
    // re-parsing the raw frame; the call is a no-op when trace is disabled.
    trace_incoming(context_, *msg);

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
    // with one exception: a message from a node peer may be a broadcast or
    // source-routed message relayed from a third party, whose src names that
    // originator rather than the relaying node.
    //
    // A relay never rewrites src, because the receiver selects the key that
    // verifies the signature by src: the originator's, resolved from the id the
    // frame carries.  A relay that substituted its own id would hand the
    // receiver a key that cannot match the signature, so the originator's id is
    // the only one that can travel, and accepting it is what lets a node pass a
    // broadcast on to the further hops -- and to its subscribed clients, whose
    // connection has a client at the near end and a node at the far one.
    //
    // Being relayed is possible for any semantic but one hop: a one-hop message
    // is addressed to this peer alone, so it names the peer by definition.  And
    // it takes a node peer: a node has the other connections a relay comes
    // from and goes to, whereas a client peer has no further hops, so a
    // third-party src from one is a claim rather than a relay, and a node would
    // flood it onward on the client's word.
    const bool from_peer = msg->header().src == peer_id_;
    const bool one_hop = msg->payload().semantics() == MessageSemantics::one_hop;
    const bool relayed_from_third_party =
        peer_kind_ == ConnectionType::node && !one_hop;

    if (!from_peer && !relayed_from_third_party) {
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
            // Relayed by a node peer: the signature is the originator's, so
            // verify it with the originator's own key -- the one src names,
            // which is why a relay never rewrites src.  The resolver returns a
            // parsed key (normally through dqvn::KeyCache), so no PEM is parsed
            // on this per-frame path.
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
            // onward, and tell the originator why its message was refused
            // along the return route reversed from this frame's seenBy (T47d,
            // DQ19).  The error is addressed to the originator, never to the
            // relaying peer.  When no return route can be built the failure is
            // logged at error level and nothing is sent.
            Log::warn() << context_ << ": dropping relayed " << msg_type << " " << msg_id
                        << " from " << msg->header().src
                        << " that failed validation: " << sanitize_utf8(e.what());
            send_routed_error_for_received(*msg, e.error_num(), e.what());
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
        // A repeated broadcast is dropped quietly, with no error_v1 (gh issue
        // #57).  A broadcast is flooded along every route the network has, so a
        // node with more than one path to a peer legitimately receives a copy
        // of the same frame by each path; the later copies are the flood
        // working, not a fault of the peer that handed one over, and answering
        // each with an error_v1 sends an error back down a path that did
        // nothing wrong.  The message is already handled, so the copy is
        // neither processed nor relayed.
        //
        // The other semantics are unchanged: a one-hop or source-routed msgId
        // or nonce that repeats is a replay by the peer that sent it, or by the
        // node peer that relayed it, and is refused with the history's code.  A
        // repeated error_v1 is dropped quietly either way: reply_error()
        // suppresses the reply because the offending frame is a reply (task 7).
        if (msg->payload().semantics() == MessageSemantics::broadcast) {
            Log::debug() << context_ << ": duplicate " << msg_type << " " << msg_id
                         << " from " << msg->header().src
                         << " already handled; dropped without an error reply: "
                         << sanitize_utf8(e.what());
            return FrameDisposition::keep_open;
        }
        Log::warn() << context_ << ": duplicate " << msg_type << " " << msg_id
                    << ": " << sanitize_utf8(e.what());
        if (!from_peer) {
            // A repeated source-routed frame relayed from a third party is a
            // validation failure on that relayed frame: the originator is told
            // along the return route, and the relaying peer is not answered.
            send_routed_error_for_received(*msg, e.error_num(), e.what());
            return FrameDisposition::keep_open;
        }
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

    // The by-kind rules (protocol.md, "Message types by connection kind") are
    // applied first, whatever handler the type has: a frame of a type this kind
    // of connection does not carry, or one that arrived from the end that does
    // not send it, is refused rather than delivered, so the type's owner never
    // repeats the rule and no path can act on the frame instead.  The refusal
    // keeps the link (task 12).
    const ByKindRule* rule = by_kind_rule(msg_type);
    if (rule && (kind_ != rule->kind || peer_kind_ != rule->sender))
        return refuse_unexpected_type(msg, rule->detail);

    // A source-routed frame whose dest is this component has reached its final
    // recipient and is delivered locally by the per-type handlers below: an
    // error_v1 to error handling (and the application handler), a
    // qsoSubmissionAck_v1 to the application handler.  One whose dest is
    // another component is forwarded to the next hop its originator named,
    // whether that hop is a node or a client (T47c/T47e, DQ19).  No node
    // delivers a frame addressed to another component, so a frame addressed
    // elsewhere never reaches the per-type handlers or the application handler
    // here.
    if (msg.payload().semantics() == MessageSemantics::source_route
        && msg.header().dest != state_.id()) {
        const FrameDisposition disposition = handle_source_route_forward(msg);
        if (callbacks_.source_route_forwarded) {
            try {
                callbacks_.source_route_forwarded(msg);
            } catch (const std::exception& e) {
                Log::error() << context_ << ": source-route forwarded callback for "
                             << msg.header().msgType << " " << msg.header().msgId
                             << " failed: " << sanitize_utf8(e.what());
            } catch (...) {
                Log::error() << context_ << ": source-route forwarded callback for "
                             << msg.header().msgType << " " << msg.header().msgId
                             << " failed with an unknown exception";
            }
        }
        return disposition;
    }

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

    // The application types the connection carries but does not interpret (see
    // the class comment).  The subscribe pair is here because a subscription is
    // client application state; its by-kind rule was applied above, so what
    // reaches this line is a subscribeReq_v1 from a client and a
    // subscribeResp_v1 at a client, the two frames that are valid at all.  With
    // no handler installed the type is reported as ERR_UNEXPECTED_MSG_TYPE, as
    // it is for any type this connection cannot deliver.
    if (msg_type == "subscribeReq_v1" || msg_type == "subscribeResp_v1"
        || msg_type == "qsoSubmissionAck_v1"
        || msg_type == "keyReq_v1" || msg_type == "keyResp_v1"
        || msg_type == "submissionsSyncReq_v1"
        || msg_type == "submissionsSyncResp_v1")
        return run_application(msg, msg_type);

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
    // The connection kind goes in the log line rather than in the reply: the
    // detail states the rule the type is held to, and the kind this connection
    // actually is says which half of it the peer's frame failed.
    Log::warn() << context_ << ": refusing " << msg.header().msgType << " "
                << msg.header().msgId << " (" << connection_kind_name(kind_)
                << " connection): " << sanitize_utf8(detail);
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

    Reply reply = make_reply();
    HandlerFailure failure;
    if (run_application_handler(
            context_ + ": error handling " + msg.header().msgType,
            application_message_handler_, msg, reply, failure)) {
        // The owner's callback is not the protocol peer, so a failure in it
        // says nothing about the frame.  The helper has logged it; the message
        // is dropped and the connection is kept, rather than answering the
        // peer for the owner's fault.
        Log::debug() << context_ << ": application handler failed for "
                     << msg.header().msgType << "; message not delivered";
    }
    return disposition;
}

FrameDisposition
EstablishedMessageHandler::run_application(const Message& msg,
                                           const std::string& msg_type)
{
    if (!application_message_handler_) {
        Log::warn() << context_ << ": message type " << msg_type
                    << " is not valid on this connection";
        return validation_failure(
            msg_type, msg.header().msgId, ERR_UNEXPECTED_MSG_TYPE,
            "message type is not valid on this kind of connection: " + msg_type);
    }

    Reply reply = make_reply();
    HandlerFailure failure;
    if (run_application_handler(context_ + ": error handling " + msg_type,
                                application_message_handler_, msg, reply,
                                failure)) {
        return validation_failure(
            msg_type, msg.header().msgId, failure.error_num,
            "error handling " + msg_type + ": " + failure.message);
    }
    return FrameDisposition::keep_open;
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
    // A source-routed error_v1 whose dest is another component was forwarded
    // by dispatch() before reaching here; one whose dest is this component has
    // reached its final recipient.  It is logged here and handed on to the
    // application message handler by deliver_application(), which owns what a
    // refusal means to this component.  Nothing is answered: a reply is never
    // answered with an error_v1.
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

FrameDisposition
EstablishedMessageHandler::handle_source_route_forward(const Message& msg)
{
    // The frame was validated on receipt: the head of sourceRoute names this
    // component, the last entry names dest, no hop repeats or was already
    // visited, and the ttl covers the remaining hops.  prepare_for_relay()
    // consumes this hop -- pop, decrement ttl, append seenBy -- and leaves the
    // rest of the route exactly as the originator wrote it.  A relay never
    // adds, extends or replaces a route.
    Message relayed = msg;
    try {
        relayed.prepare_for_relay(state_.id(), max_ttl_);
    } catch (const std::exception& e) {
        Log::error() << context_ << ": could not prepare " << msg.header().msgType
                     << " " << msg.header().msgId << " for forwarding: "
                     << sanitize_utf8(e.what());
        return FrameDisposition::keep_open;
    }

    if (relayed.header().sourceRoute.empty()) {
        // Validation requires a route ending at dest, so with dest elsewhere
        // there is always a hop left after this one is consumed.  Reaching
        // here means the frame no longer names anywhere to go.
        Log::error() << context_ << ": not forwarding " << msg.header().msgType
                     << " " << msg.header().msgId
                     << ": sourceRoute is empty with dest " << msg.header().dest;
        return FrameDisposition::keep_open;
    }

    // The ttl must pay for every remaining hop.  A relay clamps an oversized
    // ttl to its configured maximum before the decrement, which can leave
    // fewer hops than the route needs; ttl exhaustion is the same condition.
    // The frame is not forwarded, and the originator is told why with
    // ERR_TTL_INVALID along the return route (T47d).
    if (!relayed.route_within_ttl_budget()) {
        const std::string detail =
            "ttl " + std::to_string(relayed.header().ttl)
            + " is not sufficient for a sourceRoute of "
            + std::to_string(relayed.header().sourceRoute.size())
            + " remaining hop(s)";
        Log::error() << context_ << ": not forwarding " << msg.header().msgType
                     << " " << msg.header().msgId << ": " << detail;
        send_routed_error(relayed, ERR_TTL_INVALID, detail);
        return FrameDisposition::keep_open;
    }

    const std::string next_hop = relayed.header().sourceRoute.front();

    // The relay logic is the same whether the next hop is a node or a client:
    // this node's hop is consumed (the pop, ttl decrement and seenBy append
    // prepare_for_relay() already did) and the frame goes to the one
    // connection that reaches `next_hop`, leaving the rest of the route
    // intact.  A node holding the client's connection therefore hands the
    // client a route whose single remaining entry is the client itself, with
    // dest naming it; the client's receipt validation accepts that (the head
    // is its own id and the last entry is dest), and its local dispatch
    // delivers the frame.
    bool sent = false;
    if (callbacks_.forward) {
        try {
            sent = callbacks_.forward(next_hop, relayed);
        } catch (const std::exception& e) {
            // A connection was found (or the lookup threw), and the failure is
            // ours rather than an unavailable route, so no ERR_ROUTE_UNAVAIL is
            // sent; the frame is simply not forwarded.
            Log::error() << context_ << ": forwarding " << msg.header().msgType
                         << " " << msg.header().msgId << " to " << next_hop
                         << " failed: " << sanitize_utf8(e.what());
            return FrameDisposition::keep_open;
        }
    }

    if (!sent) {
        Log::error() << context_ << ": cannot forward " << msg.header().msgType
                     << " " << msg.header().msgId << " from " << msg.header().src
                     << " to " << msg.header().dest
                     << ": no connection to next hop \"" << next_hop << "\"";
        send_routed_error(relayed, ERR_ROUTE_UNAVAIL,
                          "no connection to next hop \"" + next_hop + "\"");
        return FrameDisposition::keep_open;
    }

    Log::info() << context_ << ": forwarding " << msg.header().msgType << " "
                << msg.header().msgId << " from " << msg.header().src << " to "
                << next_hop << " (dest " << msg.header().dest << ")";
    return FrameDisposition::keep_open;
}

bool
EstablishedMessageHandler::send_routed_error(const Message& prepared,
                                             int error_num,
                                             const std::string& error_msg)
{
    // The routed form of send_error_v1(): a source-routed error_v1 addressed
    // to the originator of the refused frame, with the route reversed from
    // seenBy and inResponseTo naming the refused msgId.
    // A reply (error_v1 or any *Resp_v* type) is never answered with an
    // error_v1, however it failed (protocol.md, "Established connection
    // errors").  That applies to a reply this component cannot forward too:
    // the failure is logged and the frame dropped.
    if (is_reply_message_type(prepared.header().msgType)) {
        Log::warn() << context_ << ": not answering " << prepared.header().msgType
                    << " " << prepared.header().msgId << " with error " << error_num
                    << ": a reply is never answered with an error_v1";
        return false;
    }

    const Message::ReturnRoute route =
        Message::build_return_route(prepared, state_.id());
    if (!route) {
        Log::error() << context_ << ": cannot return error " << error_num
                     << " for " << prepared.header().msgType << " "
                     << prepared.header().msgId << " from " << prepared.header().src
                     << ": no return route can be built from seenBy";
        return false;
    }

    // The route is returned over the connection the refused frame arrived on,
    // so its first hop must be that connection's peer; otherwise the peer
    // would reject the route as not naming it (ERR_ROUTE_INVALID).  A frame
    // whose seenBy was forged or failed validation may reverse into such a
    // path, and then no route from here can reach the originator.
    if (route.hops.front() != peer_id_) {
        Log::error() << context_ << ": cannot return error " << error_num
                     << " for " << prepared.header().msgType << " "
                     << prepared.header().msgId << " from " << prepared.header().src
                     << ": return route starts at \"" << route.hops.front()
                     << "\", not this connection's peer \"" << peer_id_ << "\"";
        return false;
    }

    if (!callbacks_.send_message) {
        Log::error() << context_ << ": cannot return error " << error_num
                     << " for " << prepared.header().msgType << " "
                     << prepared.header().msgId << " to " << route.dest
                     << ": no send callback is installed";
        return false;
    }

    try {
        auto payload = std::make_unique<ErrorPayload>();
        payload->origin = state_.id();
        payload->inResponseTo = is_valid_msg_id(prepared.header().msgId)
                                    ? prepared.header().msgId
                                    : std::string();
        payload->errorNum = error_num;
        payload->errorMsg = sanitize_utf8(error_msg);

        const auto now = dqvn::now();
        Message reply(std::move(payload), state_, route.dest, now + 30, route.hops);
        callbacks_.send_message(reply);

        Log::info() << context_ << ": returning error " << error_num << " for "
                    << prepared.header().msgType << " "
                    << prepared.header().msgId << " to " << route.dest
                    << " via " << route.hops.front();
        return true;
    } catch (const std::exception& e) {
        Log::error() << context_ << ": failed to return error " << error_num
                     << " for " << prepared.header().msgType << " "
                     << prepared.header().msgId << ": " << sanitize_utf8(e.what());
        return false;
    }
}

bool
EstablishedMessageHandler::send_routed_error_for_received(
    const Message& received,
    int error_num,
    const std::string& error_msg)
{
    // Stamp a copy with this component at the end of seenBy without validating
    // the frame: the refusal path runs precisely because validation failed, so
    // the stamp is what lets build_return_route() reverse the path the frame
    // actually came by.  It also rejects a path that cannot reach the
    // originator (empty, repeated, malformed, or not ending at src).
    Message stamped = received;
    stamped.header_mutable().seenBy.push_back(state_.id());
    return send_routed_error(stamped, error_num, error_msg);
}

} // namespace dqvn
