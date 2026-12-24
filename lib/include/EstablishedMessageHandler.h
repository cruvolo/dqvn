// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_ESTABLISHEDMESSAGEHANDLER_H
#define DQVN_ESTABLISHEDMESSAGEHANDLER_H

#include "ComponentState.h"
#include "KeepaliveController.h"
#include "Message.h"
#include "ProtocolErrors.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include <crypto/KeyPair.h>

namespace dqvn
{

// ---------------------------------------------------------------------------
// EstablishedMessageHandler
// ---------------------------------------------------------------------------
// The one implementation of the established-state receive pipeline, shared by
// the listening side (node/src/PeerConnection.cpp) and the dialing side
// (lib/src/OutboundConnectionManager.cpp).  Before this class the two ends of
// the same link each reimplemented the same steps -- deserialize disposition,
// the src rules, key resolution, validation, loop and duplicate ordering,
// keepalive notification, and per-type dispatch -- and had already drifted
// apart, so a policy change had to be made twice and the two ends could
// disagree about the same frame.  See docs/buglist-todo.md task 5.
//
// The class owns no socket and no Asio object: it is pure protocol logic, so
// it can be driven from a unit test with fake callbacks and no event loop.  The
// caller owns the transport, the connection state, and the role-specific side
// effects, which it supplies as callbacks.
//
// Pipeline (handle_frame), in order:
//
//   1. empty frame -> framing violation (task 11)
//   2. deserialize; a decode failure -> framing/decode policy
//   3. the src rules: the frame must come from the peer, except that a message
//      from a node peer may be a broadcast or source-routed message relayed
//      from a third party, whose src is that originator's -- a relay never
//      rewrites src, since the key that verifies the signature is the one src
//      names; a relayed frame may not name the local id
//   4. resolve the key to verify with (the peer's, or the originator's for a
//      relayed frame) and validate the frame
//   5. routing-loop check (task 8: before the history record, so a frame
//      dropped as a loop does not consume its msgId/nonce)
//   6. record the msgId/nonce in the message history; a repeat is a replay
//   7. notify the keepalive controller of a valid received message
//   8. per-type dispatch
//
// Reply/close policy (task 6; recorded in protocol.md "Established connection
// errors"):
//
//   * framing/decode violation (no usable message): error_v1 when the peer is
//     addressable, a goodbye_v1, and close.
//   * a validation failure that means the peer is not who it claims to be --
//     ERR_SIGNATURE_MISMATCH (107) or ERR_SRC_MISMATCH (109): error_v1, a
//     goodbye_v1, and close.
//   * any other validation failure on a well-formed message from the peer:
//     error_v1, keep the link.
//   * a validation failure on a relayed third-party message: log it, keep the
//     link, do not relay it onward, and answer the originator with an error_v1
//     along the return route reversed from the frame's seenBy (T47d).  The
//     relay is not at fault, so nothing is addressed to it; when no return
//     route can be built the failure is logged at error level and nothing is
//     sent.
//   * an internal error while handling: ERR_INTERNAL, keep the link.
//   * an error_v1 is never answered with an error_v1, however it failed: the
//     error is logged and dropped (task 7).
//
// The per-type handlers for the messages that appear on an established link
// are split in two.  The common ones (ping/pong/goodbye/error and the
// broadcast relay) are implemented here.  Discovery -- the request, answered
// by the listening side, and the response, consumed by the dialing side -- is
// installed as a callback; a type with no handler installed is reported as
// ERR_UNEXPECTED_MSG_TYPE (206), which is what "valid type, wrong kind of
// connection" means (task 12).
//
// Everything else is application logic -- state the component above the
// connection owns rather than the connection itself -- and is delivered to an
// application message handler when one is installed, subject to the by-kind
// rules below: qsoSubmissionAck_v1, error_v1, subscribeReq_v1, subscribeResp_v1,
// qsoSubmission_v1, qsl_v1, callsignSigningKey_v1, submissionsSyncReq_v1 and
// submissionsSyncResp_v1.
// The handler runs after the connection has done whatever it owes the message
// (an error_v1 is logged, a broadcast is relayed), so it sees the validated
// original, not the relayed copy.  With none installed, qsoSubmissionAck_v1,
// the subscribe pair and the sync pair are reported as
// ERR_UNEXPECTED_MSG_TYPE, and the broadcasts keep their relay-only behavior.
// That split is the decision recorded in gh issue #36 (T43).
//
// Some message types are valid on only one kind of connection (protocol.md,
// "Message types by connection kind"): the subscribe pair is client-to-node
// only and the submissionsSync pair is node-to-node only, and within a
// client-to-node connection each half of the subscribe pair is sent by one end
// alone.  A frame of such a type that arrives on the other kind of connection,
// or from the end that does not send it, is refused with
// ERR_UNEXPECTED_MSG_TYPE (206) before any handler sees it, and the link is
// kept.  That rule is a property of the two connection kinds rather than of
// either handler, so it is enforced here, from the ConnectionKind the
// constructor was given, by the per-type table in dispatch() (gh issue #48,
// T46).

// The kind of an established connection, in the terms protocol.md's "Message
// types by connection kind" list uses: node-to-node when both ends are nodes,
// client-to-node when an end is a client.  The kind is a property of the pair,
// not of one end, so it does not say which end this component is; each handler
// answers that from its own identity (see the class comment of
// EstablishedMessageHandler).
enum class ConnectionKind
{
    node_to_node,
    client_to_node
};

// The kind of the connection between a local component of kind `local` and a
// peer of kind `peer`.  A connection is node-to-node only when both ends are
// positively nodes: a client at either end, or a kind the caller has not
// established (ConnectionType::unknown), makes it client-to-node, which is the
// strict reading of what the node-to-node types require.  An unestablished kind
// therefore cannot buy a component the node-to-node behavior.  A caller
// computes this once the peer's kind is known, which for both production
// callers is the hello exchange.
ConnectionKind connection_kind(ConnectionType local, ConnectionType peer);

// The protocol.md spelling of a connection kind, "node-to-node" or
// "client-to-node", for a log line or an error detail.
const char* connection_kind_name(ConnectionKind kind);

// What the caller's read loop should do after handle_frame() has processed one
// frame.
enum class FrameDisposition
{
    // The connection remains usable: re-arm the read.
    keep_open,

    // A goodbye_v1 has been handed to the goodbye callback and the connection
    // is closing; the caller must not re-arm the read, and must let its own
    // teardown (which closes the socket once the goodbye is written) run.
    closing,

    // End the connection now.  No frame is pending: this is a bare close, used
    // when the peer said goodbye or the connection cannot be addressed.
    close
};

class EstablishedMessageHandler
{
public:
    // The parsed public key known for the identity `id`, or nullptr when it is
    // not known.  Consulted to verify a message relayed from a third party.
    // The caller owns the parse (normally through dqvn::KeyCache), so the
    // handler never parses a PEM on the per-frame path (task 34).
    using KeyResolver =
        std::function<std::shared_ptr<const crypto::KeyPair>(const std::string& id)>;

    // Notified for a source-routed message this component received whose dest
    // is elsewhere, after the forwarding attempt.  The component is not
    // expected to process the frame locally; the node uses this to request
    // missing key material (originator and seenBy identifiers) for cache
    // population without queueing the forwarded frame.  Exceptions are caught
    // and logged by the dispatcher.
    using ForwardedMessageCallback = std::function<void(const Message& msg)>;

    // Relay a prepared broadcast/source-routed message to the component's
    // other connections.  The message has already been copied and had its
    // header adjusted for the next hop (ttl decremented, this component
    // appended to seenBy, this component popped from the head of sourceRoute
    // when it names this component), so the callback only fans it out.  The
    // message is borrowed and must not be retained.
    using RelayCallback = std::function<void(const Message& msg)>;

    // Send a constructed reply over the connection (a pong_v1, or a
    // discovery/subscription response built by a role handler).  The message is
    // borrowed and must not be retained.
    using SendMessageCallback = std::function<void(const Message& msg)>;

    // The reply surface supplied to an application-message handler.  Both
    // established connection implementations (the listening PeerConnection and
    // the dialing OutboundConnectionManager) provide the same surface through
    // this shared handler, so application behavior is the same on every
    // established connection:
    //
    //   send          -- write `msg` over this connection unchanged (a one-hop
    //                    response such as subscribeResp_v1);
    //   send_error    -- direct error_v1 to the connection's peer, as other
    //                    connection-level paths use;
    //   send_routed   -- send `payload` as a source-routed reply to the
    //                    originator of `received`, along the return route
    //                    reversed from `received`'s seenBy, over this
    //                    connection (qsoSubmissionAck_v1);
    //   send_routed_error -- send an error_v1 to the originator of `received`
    //                    along that same return route.
    //
    // Each returns false when the reply could not be sent or routed; the
    // reason is logged by the handler.  The reply is valid only for the
    // duration of the application-message callback.
    struct Reply
    {
        std::function<bool(const Message& msg)> send;
        std::function<bool(const std::string& in_response_to,
                           int error_num,
                           const std::string& error_msg)> send_error;
        std::function<bool(const Message& received,
                           std::unique_ptr<MsgPayload> payload)> send_routed;
        std::function<bool(const Message& received,
                           int error_num,
                           const std::string& error_msg)> send_routed_error;
    };

    // Application-message handler with the reply surface.  The one-argument
    // TypedHandler form is kept for handlers that never reply to the message.
    using ApplicationMessageHandler =
        std::function<void(const Message& msg, const Reply& reply)>;

    // Send a prepared source-routed frame to the connection that reaches
    // `next_hop` (T47c, DQ19).  The message has already had this component's
    // hop consumed (ttl decremented, this component appended to seenBy, this
    // component popped from the head of sourceRoute), so the callback only
    // delivers it to that one connection, never a flood.  Returns true when a
    // connection was found and the frame handed to it, false when no
    // established connection reaches `next_hop`; the handler answers false
    // with ERR_ROUTE_UNAVAIL to the originator along the return route.  The
    // message is borrowed and must not be retained.
    using ForwardCallback = std::function<bool(const std::string& next_hop,
                                               const Message& msg)>;

    // Send an error_v1 to the peer.  `in_response_to` is the offending frame's
    // msgId; the implementation drops it when it is not a valid message id,
    // since echoing such a value would make the reply invalid too.
    using ErrorCallback = std::function<void(
        const std::string& in_response_to, int error_num,
        const std::string& error_msg)>;

    // Send a goodbye_v1 and close the connection once it has been written.
    // `should_reconnect` tells the peer whether an immediate retry is
    // warranted.
    using GoodbyeCallback = std::function<void(
        const std::string& reason, bool should_reconnect,
        const std::string& in_response_to)>;

    // A per-type handler for one of the role-specific message types.  It runs
    // after the frame has been validated and recorded, and may throw a
    // ProtocolException naming the fault (classified by run_message_handler)
    // or any other exception (reported as ERR_INTERNAL).
    using TypedHandler = std::function<void(const Message& msg)>;

    struct Callbacks
    {
        KeyResolver key_resolver;
        ForwardedMessageCallback source_route_forwarded;
        RelayCallback relay;
        ForwardCallback forward;
        SendMessageCallback send_message;
        ErrorCallback send_error;
        GoodbyeCallback send_goodbye;
    };

    // `state` supplies the local identity (id, keypair) and the component-wide
    // message history.  `context` is a log prefix such as
    // "connection 192.0.2.1:5000" or "outbound connection manager".  `peer_id`
    // and `peer_key` are the identity the connection's hello established: the
    // key is already parsed by the caller (normally from dqvn::KeyCache), so
    // the handler does no PEM parse per frame.  A null key is the existing
    // ERR_INTERNAL "no peer public key" path.  `kind` is the kind of this
    // connection (see ConnectionKind and connection_kind()): with the local
    // identity it fixes what the peer is, which is what the by-kind rules in
    // dispatch() are applied against and what admits a message relayed from a
    // third party (a node peer may relay one, a client peer may not).
    // `keepalive` is notified of every valid received message.  A callback left
    // unset is a no-op.
    EstablishedMessageHandler(ComponentState& state,
                              std::string context,
                              std::string peer_id,
                              std::shared_ptr<const crypto::KeyPair> peer_key,
                              ConnectionKind kind,
                              int max_clock_skew,
                              int max_ttl,
                              KeepaliveController& keepalive,
                              Callbacks callbacks);

    EstablishedMessageHandler(const EstablishedMessageHandler&) = delete;
    EstablishedMessageHandler& operator=(const EstablishedMessageHandler&) = delete;

    // Install the handler for one discovery message type.  With none installed
    // the type is reported as ERR_UNEXPECTED_MSG_TYPE.
    void set_node_discovery_req_handler(TypedHandler handler);
    void set_node_discovery_resp_handler(TypedHandler handler);

    // Install the handler for the application messages the owner consumes (see
    // the class comment).  It runs once the frame has been validated, recorded
    // and the connection's own handling for it has finished.  For
    // qsoSubmissionAck_v1, the subscribe pair and the submissionsSync messages
    // it is the only handler: with none installed those types are reported as
    // ERR_UNEXPECTED_MSG_TYPE.  An exception it throws is classified by
    // run_message_handler, like every other TypedHandler.
    void set_application_message_handler(TypedHandler handler);

    // As above, with the reply surface an application handler such as the
    // node's qsoSubmission_v1 handler uses to answer the originator.
    void set_application_message_handler(ApplicationMessageHandler handler);

    // Process one complete frame (one line, LF already stripped).  Returns what
    // the caller's read loop should do.  Never throws: every failure is turned
    // into the reply/close policy above.
    FrameDisposition handle_frame(const std::string& frame);

private:
    // --- pipeline stages ---

    // A framing or decode violation: report it (ERR_BAD_FRAME unless the
    // decoded code says otherwise), send a goodbye, close.  `msg_id` is the
    // offending frame's msgId when one could be recovered, otherwise empty.
    FrameDisposition frame_failure(const std::string& msg_id,
                                   const std::string& msg_type,
                                   int error_num,
                                   const std::string& detail,
                                   bool should_reconnect);

    // A failure that means the peer is not who it claims to be: report it,
    // send a goodbye, close.
    FrameDisposition identity_failure(const std::string& msg_type,
                                      const std::string& msg_id,
                                      int error_num,
                                      const std::string& detail);

    // A validation failure on a well-formed message from the peer: report it
    // and keep the link.
    FrameDisposition validation_failure(const std::string& msg_type,
                                        const std::string& msg_id,
                                        int error_num,
                                        const std::string& detail);

    // Dispatch a validated message to its per-type handler.
    FrameDisposition dispatch(const Message& msg, const std::string& frame);

    // Run the application-message handler for a type that is dispatched
    // straight to it (qsoSubmissionAck_v1, the subscribe pair and the sync
    // pair), with the same reply surface deliver_application() supplies.
    FrameDisposition run_application(const Message& msg,
                                     const std::string& msg_type);

    // Build the reply surface bound to this connection.  The returned Reply
    // must not outlive the handler or the callback that receives it.
    Reply make_reply();

    // Reply implementations used by make_reply().
    bool send_application_message(const Message& msg);
    bool send_application_error(const std::string& in_response_to,
                                int error_num,
                                const std::string& error_msg);
    bool send_routed_application_reply(const Message& received,
                                       std::unique_ptr<MsgPayload> payload);
    bool send_routed_application_error(const Message& received,
                                       int error_num,
                                       const std::string& error_msg);

    FrameDisposition handle_ping(const Message& msg);
    FrameDisposition handle_pong(const Message& msg);
    FrameDisposition handle_goodbye(const Message& msg);
    FrameDisposition handle_error(const Message& msg);
    FrameDisposition handle_relayable(const Message& msg);
    // Forward a source-routed frame whose dest is another component to the new
    // head of its route, or answer the originator with ERR_ROUTE_UNAVAIL when
    // no connection reaches that hop (T47c).
    FrameDisposition handle_source_route_forward(const Message& msg);

    // Send an error_v1 to the originator of `prepared` (a frame this component
    // has already stamped with prepare_for_relay()) along the return route
    // reversed from its seenBy (T47c/T47d, DQ19).  This is the routed form of
    // send_error_v1(): `dest` is the originator, the route starts at the hop
    // the refused frame arrived from, and inResponseTo is the refused frame's
    // msgId.  Returns true when the error was handed to the send callback;
    // returns false, with the reason logged, when the triggering frame is
    // itself an error_v1, no return route can be built or does not start at
    // this connection's peer, or no send callback is installed.
    bool send_routed_error(const Message& prepared,
                           int error_num,
                           const std::string& error_msg);

    // Build a return route for a received frame that may not have passed
    // validation and send `error_num`/`error_msg` to its originator along it.
    // Stamps a copy with this component at the end of seenBy (without
    // validating the frame) so build_return_route() can reverse the path, then
    // calls send_routed_error().  Used by the relayed-validation-failure and
    // duplicate-replay paths of handle_frame().
    bool send_routed_error_for_received(const Message& received,
                                        int error_num,
                                        const std::string& error_msg);

    // Hand `msg` to the application message handler, if one is installed and
    // `disposition` left the connection usable.  Used where the connection has
    // its own handling to do first; the types with no connection-level handling
    // are dispatched to the application handler directly.
    FrameDisposition deliver_application(const Message& msg,
                                         FrameDisposition disposition);

    // Run one role-specific handler, classifying whatever it throws, or report
    // ERR_UNEXPECTED_MSG_TYPE when none is installed.
    FrameDisposition run_typed(const TypedHandler& handler,
                               const Message& msg,
                               const std::string& msg_type);

    // Refuse a validated message whose type is not valid on this kind of
    // connection: report it as ERR_UNEXPECTED_MSG_TYPE and keep the link, so
    // the peer learns the diagnosis without losing the connection for a
    // per-message fault.  Called from the by-kind check at the top of
    // dispatch(), once per restricted type, with that type's detail string.
    FrameDisposition refuse_unexpected_type(const Message& msg,
                                            const std::string& detail);

    // --- helpers ---

    // Hand a goodbye_v1 to the goodbye callback and report that the connection
    // is closing.  Returns `close` instead when no goodbye callback is
    // installed, so the caller still tears the connection down.
    FrameDisposition send_goodbye_and_finish(const std::string& reason,
                                             bool should_reconnect,
                                             const std::string& in_response_to);

    // Send the error_v1 reply owed to the peer, unless the offending frame is
    // itself a reply (task 7: an error_v1 is never answered with an error_v1).
    void reply_error(const std::string& offending_type,
                     const std::string& in_response_to,
                     int error_num,
                     const std::string& error_msg);

    ComponentState& state_;
    std::string context_;
    std::string peer_id_;
    std::shared_ptr<const crypto::KeyPair> peer_key_;
    ConnectionKind kind_;
    // Whether this component is a node, derived once from the local id.  A
    // node-to-node connection needs no derivation; the two ends of a
    // client-to-node connection differ only here.
    bool local_is_node_;
    // The kind of the peer end, derived from the two above: a node-to-node
    // connection has a node at both ends, and on a client-to-node connection
    // the peer is the end this component is not.  What the by-kind rules in
    // dispatch() compare against the sender their type requires.
    ConnectionType peer_kind_;
    int max_clock_skew_;
    int max_ttl_;
    KeepaliveController& keepalive_;
    Callbacks callbacks_;

    TypedHandler node_discovery_req_handler_;
    TypedHandler node_discovery_resp_handler_;
    ApplicationMessageHandler application_message_handler_;
};

} // namespace dqvn

#endif // DQVN_ESTABLISHEDMESSAGEHANDLER_H
