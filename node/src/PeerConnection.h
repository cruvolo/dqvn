// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#ifndef DQVN_NODE_PEERCONNECTION_H
#define DQVN_NODE_PEERCONNECTION_H

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/streambuf.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include <ClientCache.h>
#include <ComponentState.h>
#include <EstablishedMessageHandler.h>
#include <KeepaliveController.h>
#include <Message.h>
#include <PeerCache.h>
#include <WriteQueue.h>

#include "NodeState.h"

namespace dqvn::node
{

    // Per-connection async handler for a single peer connection.
    //
    // Implements the protocol handshake state machine:
    //   disconnected -> connecting -> hello_wait -> established
    //
    // On accept the node sends a NodeHello (dest="*") and waits for the peer's
    // hello response (nodeHello_v1 or clientHello_v1).  Any other message type
    // in hello_wait is logged but ignored; a parse failure or oversized frame
    // closes the connection immediately.
    //
    // Holds a shared_ptr to itself (enable_shared_from_this) so that async
    // read/write handlers keep the object alive while I/O is pending.  When
    // the connection closes the last shared_ptr drops and the object is
    // destroyed.
    class PeerConnection : public std::enable_shared_from_this<PeerConnection>
    {
        friend class TcpServer;
    public:
        // Construct a handler for an accepted socket.  `node` provides the
        // local identity (id, keypair) for signing the NodeHello and the
        // connection tracking list; `conn_id` is the stable id of the tracked
        // connection this peer occupies.  `client_cache` provides the persisted
        // TOFU client identity store.
        PeerConnection(boost::asio::ip::tcp::socket socket,
                       NodeState& node,
                       dqvn::PeerCache& cache,
                       dqvn::ClientCache& client_cache,
                       uint64_t conn_id,
                       int hello_timeout,
                       int max_clock_skew,
                       int idle_ping_interval,
                       int idle_ping_timeout,
                       int pong_timeout,
                       int max_nodes,
                       int max_clients,
                       int max_ttl,
                       std::size_t write_queue_max_bytes,
                       std::size_t write_queue_max_frames);

        ~PeerConnection();

        // Begin the handshake: log the origin, send NodeHello (dest="*"),
        // transition to hello_wait, and start reading responses.
        void start();

        // The human-readable origin string ("host:port") of the remote peer.
        const std::string& origin() const { return origin_; }

        // The type recorded for this connection's tracked slot: node or
        // client, or unknown before a hello has identified the peer.  Used by
        // the server to keep client connections out of the node-to-node relay.
        ConnectionType peer_type() const;

        // The shard the peer advertised in its nodeHello_v1 (zero for a client
        // or an unsharded node), captured when the hello was accepted.
        uint16_t peer_shard_bitmask() const { return peer_shard_bitmask_; }
        uint16_t peer_shard_value() const { return peer_shard_value_; }

        // The public key (PEM) we hold for the identity `id`, taken from the
        // TOFU client cache for a client or the peer cache for a node, or
        // nullopt when we have never learned it.
        std::optional<std::string> originator_pubkey(const std::string& id) const;

        // The parsed key for the identity `id`, the form the established
        // handler's KeyResolver takes.  Goes through dqvn::KeyCache so the key
        // is parsed once and reused across every frame and connection;
        // nullptr when the key is not known, and throws when a cached key is
        // present but cannot be parsed (corrupt identity state).
        std::shared_ptr<const crypto::KeyPair> originator_key(const std::string& id) const;

        // Gracefully tear this connection down: send goodbye_v1 with
        // shouldReconnect=false, then close the socket.  Safe from any state
        // and a no-op once the connection is closing or closed (the reason
        // text is ignored in that case).  Used by duplicate-id resolution,
        // through the NodeState teardown callback, to drop a connection whose
        // slot was decided elsewhere.
        void graceful_close(const std::string& reason);

        // Relay a validated message through this connection.  Delegates to
        // send_message() but assumes the caller has already validated the
        // message and that this connection is in `established` state.  Logs
        // at debug level.  Does nothing when the connection is not
        // established or is closing/closed.
        void relay_message(const Message& msg);

        // Callback type for relaying a broadcast message to other peers.
        // Invoked by the connection when it receives a message the node
        // should forward (qsoSubmission_v1, qsl_v1, callsignSigningKey_v1).  The callback is
        // set by TcpServer when the connection is created and is the relay
        // handler in dqvn-node.cpp, which fans the message out to the node's
        // other connections.  The message has already been prepared for the
        // next hop by the shared EstablishedMessageHandler (ttl decremented,
        // this node appended to seenBy, this node popped from the head of
        // sourceRoute), so the callback only fans it out; it is const and must
        // not be retained.
        using RelayCallback = std::function<void(const Message& msg)>;

        // Set the relay callback for this connection.  The callback is
        // invoked from the established dispatch for messages that the node
        // should relay (qsoSubmission_v1, qsl_v1, callsignSigningKey_v1).
        void set_relay_callback(RelayCallback cb);

        // Callback type for sending a prepared source-routed frame to the
        // connection that reaches `next_hop` (T47c).  Installed by TcpServer
        // from the node's forward handler, which looks the hop up in the
        // node's connection index; returns false when no established
        // connection reaches that id.  The message has already had this
        // component's hop consumed and is const, borrowed for the call.
        using ForwardCallback = std::function<bool(const std::string& next_hop,
                                                   const Message& msg)>;

        // Set the forward callback for this connection.
        void set_forward_callback(ForwardCallback cb);

        using SourceRouteForwardedCallback = std::function<void(const Message& msg)>;
        void set_source_route_forwarded_callback(SourceRouteForwardedCallback cb);

        // Callback invoked for a validated application message this connection
        // received that the connection itself has no further use for.  The
        // types delivered are the ones EstablishedMessageHandler lists as
        // application logic: qsoSubmissionAck_v1, error_v1, subscribeReq_v1,
        // subscribeResp_v1, qsoSubmission_v1, qsl_v1, callsignSigningKey_v1,
        // submissionsSyncReq_v1 and submissionsSyncResp_v1, less whatever the
        // by-kind rules refuse for this peer: a node peer is refused the
        // subscribe pair, and a client peer the sync pair.  What each one
        // means is the node's business, not the connection's: the connection
        // carries the message, and the component above it decides (gh issue
        // #36, T43).  The message is borrowed for the duration of the call and
        // is the validated original, not the copy prepared for the next hop.
        //
        // The reply the handler may owe the peer (a subscribeResp_v1, an ack,
        // an error_v1) goes back over this connection through the reply
        // surface EstablishedMessageHandler supplies: a source-routed reply is
        // built and sent by the shared handler, identically on this accepted
        // connection and on one dialed by the node.  TcpServer installs this
        // callback per connection, so the handler also knows which connection
        // it belongs to.
        //
        // It runs inside the read handler, so it must not block; an exception
        // it throws is caught and logged, and the connection is kept.  Must be
        // set before the connection is established (TcpServer sets it as each
        // connection is created); with none installed, EstablishedMessageHandler
        // keeps reporting the types with no connection-level handling as
        // ERR_UNEXPECTED_MSG_TYPE.
        using MessageHandler = std::function<void(
            const Message& msg, const dqvn::EstablishedMessageHandler::Reply& reply)>;

        // One-argument compatibility form for handlers that never reply.
        using SimpleMessageHandler = std::function<void(const Message& msg)>;

        // Set the callback invoked for the application messages this connection
        // has no further use for (see MessageHandler).
        void set_message_handler(MessageHandler cb);
        void set_message_handler(SimpleMessageHandler cb);

        // Callback invoked once, when the peer's hello has been accepted and
        // the connection enters `established`, with the component id the hello
        // established.  TcpServer installs it to index the connection by id for
        // source-route forwarding (T47a, gh issue #59).  It runs inside the
        // hello handler, so it must not block; whatever it throws is logged and
        // the connection is kept.
        using IdentifiedHandler = std::function<void(const std::string& id)>;

        // Callback invoked when an established connection stops being usable:
        // it enters `closing` (a goodbye is on its way) or `closed`.  Installed
        // beside IdentifiedHandler so the id index drops the connection at the
        // first moment it can no longer forward, rather than only when the
        // object is destroyed.
        using ClosedHandler = std::function<void()>;

        // Set the callbacks declared above.  Both must be set before the hello
        // is processed (TcpServer sets them as each connection is created).
        void set_identified_handler(IdentifiedHandler cb);
        void set_closed_handler(ClosedHandler cb);

        // Send `msg` to this connection's peer on behalf of the owner's
        // application-message handler.  The frame is validated as any other
        // outbound frame is, and the peer must be addressable, so the message
        // must be addressed (dest) to it.  Used to answer a request over the
        // connection it arrived on.  Returns false, dropping the message, when
        // the connection is no longer established (the peer disconnected).
        bool send_app_message(const Message& msg);

        // Send an error_v1 to this connection's peer on behalf of the owner's
        // application-message handler.  `in_response_to` is the msgId of the
        // message that triggered the error, and is left out of the payload when
        // it is not a valid message id (see is_valid_msg_id()).  Returns false
        // when the connection is no longer established or the peer is not
        // addressable.
        bool send_app_error(const std::string& in_response_to,
                            int error_num,
                            const std::string& error_msg);

    private:
        // Maximum accepted frame size.  A single DQVN message is well under
        // 1 MiB; this limit prevents memory exhaustion from a slow-drip peer
        // that never sends a newline.
        static constexpr std::size_t kMaxFrameSize = 1 * 1024 * 1024;

        // Start an async read for a newline-delimited line.
        void do_read();

        // Completion handler for do_read.
        void on_read(const boost::system::error_code& ec, std::size_t n);

        // Report a framing violation detected at the read layer -- an
        // oversized frame, and any other failure to obtain one complete
        // line -- and tear the connection down.  In established state the
        // peer is addressable, so an error_v1 (ERR_BAD_FRAME, empty
        // inResponseTo) and a goodbye_v1 are sent before the close; in the
        // handshake states there is no id to address and the connection is
        // closed without a frame.
        void abort_framing_failure(const std::string& detail);

        // Build and send a NodeHello message.
        void send_hello();

        // Record this connection's remote identity in the tracked Connection
        // slot: its type (node or client) and a PeerInfo carrying the remote
        // id, public key, user agent, and comment.  The id makes duplicate
        // node connections detectable across inbound and outbound connections.
        void record_peer_identity(ConnectionType type,
                                  const std::string& user_agent,
                                  const std::string& comment);

        // True when a new connection of `type` is within the configured
        // capacity: the number of already-established connections of that
        // type is below `max_count`.  A `max_count` of 0 or less means
        // unlimited.
        bool has_capacity(ConnectionType type, int max_count) const;

        // Reject an over-capacity connection: log a warning, send error_v1
        // with `error_num` (ERR_TOO_MANY_NODES or ERR_TOO_MANY_CLIENTS) and a
        // goodbye_v1 with shouldReconnect=false, then close.  `kind` is
        // "node" or "client", used in the error and goodbye text.
        void reject_over_capacity(const std::string& msg_id,
                                  int error_num,
                                  const std::string& kind);

        // Validate that the peer's networkParams (from a nodeHello_v1) are
        // compatible with our local configuration, comparing them year by year
        // around the current UTC year (dqvn::compare_network_params, shared
        // with the dialing side).  Years after the current UTC year that only
        // one side covers are logged at warn level; a difference that would
        // change the hash of a QSO this node can already validate is a
        // mismatch.  Returns true if compatible; false on a mismatch, after
        // sending error_v1 (ERR_NETWORK_MISMATCH) and goodbye_v1 and closing
        // the connection.
        bool validate_peer_network_params(const nlohmann::json& peer_params,
                                          const std::string& msg_id);

        // Close the connection and update the tracked state.
        void close();

        // Discard anything the peer sent that this connection never read, before the socket is closed.  Windows
        // closes a socket abortively (an RST, not a FIN) when its receive queue still holds data at close time,
        // and the reset throws away whatever the peer has not yet read -- including the error_v1 and goodbye_v1
        // this node just wrote.  A framing violation leaves the peer's excess bytes queued by design (the read
        // stops at the frame-size limit), which is exactly that state, so the diagnostic frames the protocol
        // requires would be lost on Windows.  Reads only bytes the kernel already holds (available()), so it never
        // waits on the peer.  Does nothing while an async read is armed: that read owns the receive path, and a
        // synchronous read beside it would be undefined.
        void drain_receive_queue();

        // Arm the deadline for the `closing` state.  See kClosingGraceSeconds
        // and the definition of this method for why `closing` needs a liveness
        // timer of its own.
        void arm_closing_timer();

        // Set the internal state and propagate to NodeState's tracked connection.
        void set_state(ConnectionState s);

        // Parse `line` as a JSON frame and dispatch according to the current
        // handshake state.  The hello-wait branches close the connection
        // directly on a refusal; the established branch drives the shared
        // EstablishedMessageHandler, which reports through the connection state
        // (closing/closed) whether the read loop should continue.
        void handle_frame(const std::string& line);

        // Build the shared EstablishedMessageHandler for this connection once
        // the hello has established the peer identity and the connection is
        // about to enter the established state.  The handler owns the
        // established-state receive pipeline; this class supplies transport
        // callbacks, its role-specific handler (the discovery request), and the
        // owner's application-message handler (see set_message_handler).
        void create_established_handler();

        // Handle an incoming nodeDiscoveryReq_v1: build a nodeDiscoveryResp_v1
        // with up to reqCount peers from the cache, sorted by last successful
        // connection (most recent first), excluding the requesting peer.
        void handle_discovery_req(const Message& msg);

        // Hand an application message the shared handler accepted to the owner's
        // message handler (see MessageHandler).  Used as the
        // EstablishedMessageHandler application message callback; contains
        // whatever the callback throws so it cannot reach the event loop.
        void deliver_application_message(
            const Message& msg,
            const dqvn::EstablishedMessageHandler::Reply& reply);

        // Start the periodic keepalive timer.  Fires every ~10s to check
        // whether a ping should be sent or a pong has timed out.
        void start_keepalive_timer();

        // Completion handler for the keepalive timer.  Calls check_send_ping
        // and is_pong_expired on the KeepaliveController and acts on them.
        void on_keepalive_timer(const boost::system::error_code& ec);

        // True when `remote_id_` is a peer this connection may address a
        // frame to: the hello has been read and its id is a syntactically
        // valid component id.  Every frame that uses `remote_id_` as its
        // `dest` is gated on this, because Message::validate_outgoing()
        // refuses an invalid dest and send_message() treats that refusal as
        // an internal fault that stops the node.
        bool peer_addressable() const;

        // Record an accepted hello in the node's message history, so a
        // captured hello cannot be replayed inside the clock-skew window: the
        // frame's signature still verifies for a replayer who does not hold
        // the private key, but its msgId and nonce are already known.  A
        // repeat of either is a refused hello: the reason is logged, the
        // connection is closed without an error_v1 or goodbye_v1, and false is
        // returned.  The history is left unchanged for a refused hello, since
        // MessageHistory::record checks both values before it records either.
        bool remember_hello(const Message& hello);

        // Send an error_v1 message back to the peer.  `in_response_to` is the
        // msgId of the message that triggered the error; it is left out of the
        // payload when it is not a valid message id (see
        // dqvn::is_valid_msg_id()), since echoing such a value would make this
        // frame invalid too.  Logs at info level.
        void send_error_v1(const std::string& in_response_to,
                           int error_num,
                           const std::string& error_msg);

        // Queue error_v1 followed by goodbye_v1 and then close the connection.
        // The write queue keeps them in order and writes one at a time, so both
        // reach the wire before the socket is closed.  `in_response_to` is
        // omitted from both payloads when it is not a valid message id.
        void send_error_and_goodbye_and_close(
            const std::string& in_response_to,
            int error_num,
            const std::string& error_msg,
            const std::string& goodbye_reason,
            bool shouldReconnect);

        // Queue a goodbye_v1 message and close the connection once it has been
        // written (or dropped), so the frame reaches the wire before the socket
        // goes.  `reason` is a human-readable explanation.  `shouldReconnect`
        // tells the peer whether to attempt reconnection.  When
        // `in_response_to` is non-empty and a valid message id, it indicates
        // which incoming message triggered the goodbye.
        void send_goodbye_and_close(const std::string& reason,
                                    bool shouldReconnect,
                                    const std::string& in_response_to = "");

        // Queue `msg` for the peer.  Logs at trace level for ping_v1 and
        // pong_v1 (including the id field), and at debug level for any other
        // message type.  The frame is written after every frame already
        // queued, so the connection may send from anywhere at any time;
        // `on_write`, when given, runs once the frame has been written or
        // dropped.
        void send_message(const Message& msg,
                          dqvn::WriteQueue::WriteCallback on_write = nullptr);

        // send_message() without the optional write callback, for use as an
        // EstablishedMessageHandler callback (std::bind cannot apply a default
        // argument, so the two-argument form cannot be bound to a one-argument
        // callback).
        void send_message_bound(const Message& msg);

        // Fan a message the shared handler has already prepared for the next
        // hop out to the node's other connections, through the relay callback
        // TcpServer installed.  Used as the EstablishedMessageHandler relay
        // callback.
        void relay_prepared(const Message& msg);

        // Send a prepared source-routed frame to the one connection that
        // reaches `next_hop`, through the forward callback TcpServer
        // installed.  Used as the EstablishedMessageHandler forward callback.
        bool forward_prepared(const std::string& next_hop, const Message& msg);

        void notify_source_route_forwarded(const Message& msg);

        // Shared so a queued frame can hold the socket it was written to.
        std::shared_ptr<boost::asio::ip::tcp::socket> socket_;

        // Serialises writes: Boost.Asio allows only one write per socket.
        std::shared_ptr<dqvn::WriteQueue> writes_;
        std::string origin_;
        // The peer's address as a bare string ("192.0.2.1", "2001:db8::1"),
        // or "unknown" when the endpoint could not be resolved.  Kept apart
        // from origin_, which is a display string ("host:port", IPv6
        // bracketed): the client cache stores an address, and parsing one back
        // out of origin_ would have to cope with the brackets and the
        // sentinel.
        std::string remote_host_;
        std::string remote_id_;   // peer's node id, captured from hello
        std::string remote_pubkey_pem_;  // peer's public key PEM, from hello
        // The shard advertised in the peer's nodeHello_v1; zero for a client.
        uint16_t peer_shard_bitmask_ = 0x0000;
        uint16_t peer_shard_value_ = 0x0000;
        // The parsed form of remote_pubkey_pem_, handed to the established
        // handler so no frame re-parses it (task 34).
        std::shared_ptr<const dqvn::crypto::KeyPair> remote_key_;
        int max_clock_skew_ = 60;        // from config (default 60s)
        ConnectionState state_ = ConnectionState::disconnected;
        NodeState& node_;
        dqvn::PeerCache& peer_cache_;
        dqvn::ClientCache& client_cache_;
        uint64_t conn_id_;
        int hello_timeout_ = 10;
        int max_nodes_ = 0;      // node.maxNodes; 0 == unlimited
        int max_clients_ = 0;    // node.maxClients; 0 == unlimited
        int max_ttl_ = 0;        // node.maxTtl; relayed ttl ceiling, 0 == disabled

        boost::asio::steady_timer hello_timer_;
        boost::asio::steady_timer keepalive_timer_;
        boost::asio::streambuf read_buf_ = boost::asio::basic_streambuf(kMaxFrameSize);
        // Whether an async read is currently outstanding on the socket.  Set when a read starts, cleared by its
        // completion; it is the condition under which drain_receive_queue() must leave the socket alone.
        bool read_armed_ = false;
        dqvn::KeepaliveController keepalive_;
        uint64_t total_bytes_ = 0;
        RelayCallback relay_callback_;
        ForwardCallback forward_callback_;
        SourceRouteForwardedCallback source_route_forwarded_callback_;
        MessageHandler message_handler_;
        // Identity and close notifications for the owner's id index; see
        // IdentifiedHandler and ClosedHandler.
        IdentifiedHandler identified_handler_;
        ClosedHandler closed_handler_;

        // The shared established-state receive pipeline (see
        // EstablishedMessageHandler).  Created when the connection enters the
        // established state and destroyed with the connection; null before
        // then.
        std::unique_ptr<dqvn::EstablishedMessageHandler> established_handler_;

        // Grace period for the `closing` state: how long a queued goodbye_v1
        // is given to reach the wire before the connection is closed anyway.
        // The keepalive timer stops once the state leaves `established` (see
        // on_keepalive_timer) and the hello timer only covers hello_wait, so
        // without this deadline a goodbye that cannot be written -- a peer
        // that stopped reading and left the socket's send buffer full -- would
        // pin this connection, its socket and its write queue in `closing` for
        // good.  Mirrors the default pong_timeout, the window the node already
        // allows an established peer to respond.
        static constexpr int kClosingGraceSeconds = 30;

        // Deadline for the `closing` state.  Armed when the connection enters
        // `closing` and cancelled by close(); see arm_closing_timer().
        boost::asio::steady_timer closing_timer_;
    };

} // namespace dqvn::node

#endif
