// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#ifndef DQVN_NODE_NODENODECONNECTIONMANAGER_H
#define DQVN_NODE_NODENODECONNECTIONMANAGER_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <cstddef>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <ClientCache.h>
#include <Message.h>
#include <OutboundConnectionManager.h>
#include <PeerCache.h>

#include "ConnectionIndex.h"
#include "NodeState.h"

namespace dqvn::node
{

    // Node-to-node outbound connection manager.
    //
    // Orchestrates multiple OutboundConnectionManager instances to maintain
    // outbound peer connections up to the configured maxNodes limit.  Selects
    // peers from the PeerCache, starts/fills slots as connections succeed or
    // fail, and handles duplicate-node-id resolution (closing the older
    // connection when a duplicate is detected).
    //
    // A slot is occupied from the moment a dial starts, not only once the connection establishes: the limit bounds
    // the node connections the node holds (inbound and outbound, established or still handshaking), and a peer is
    // dialed by at most one attempt at a time.
    //
    // Also provides a relay interface for broadcasting validated messages to
    // all established outbound peers, excluding those already in seenBy.
    class NodeNodeConnectionManager
    {
    public:
        // Construct the manager.  `max_nodes` limits the total number of node connections the node holds, inbound
        // and outbound, established or still handshaking; a dial in flight already occupies its slot.  0 (or any
        // non-positive value) means unlimited, matching TcpServer and PeerConnection: the dialer then applies no
        // limit of its own, and the process's descriptor limit is the ceiling.  The remaining parameters are
        // passed through to each OutboundConnectionManager.
        NodeNodeConnectionManager(boost::asio::io_context& io,
                                  NodeState& node,
                                  dqvn::PeerCache& peer_cache,
                                  dqvn::ClientCache& client_cache,
                                  const std::string& network,
                                  int max_nodes,
                                  int max_retries,
                                  int tcp_timeout,
                                  int max_clock_skew,
                                  int hello_timeout,
                                  int peer_discovery_interval,
                                  int idle_ping_timeout,
                                  int pong_timeout,
                                  int write_queue_max_bytes,
                                  int write_queue_max_frames);

        // Not copyable or movable (holds steady_timer and async callbacks).
        NodeNodeConnectionManager(const NodeNodeConnectionManager&) = delete;
        NodeNodeConnectionManager& operator=(const NodeNodeConnectionManager&)
            = delete;

        // Stops every tracked connection and clears their NodeState teardown
        // callbacks, so no callback capturing this manager can outlive it.
        ~NodeNodeConnectionManager();

        // Begin the peer-selection loop: immediately tries to fill outbound
        // connection slots, then re-checks on a periodic timer.
        void start();

        // Stop all outbound OCMs and the selection timer.  Sends goodbye_v1
        // on each established connection.  Safe to call when not running.
        // Returns true when at least one tracked connection was stopped, so a
        // caller knows whether any goodbye write was queued to flush.
        bool stop();

        // The number of tracked outbound connections: established ones plus dials still in flight.
        std::size_t size() const { return outbound_.size(); }

        // Callback type for relaying a broadcast message received on an
        // outbound connection (see OutboundConnectionManager::RelayCallback).
        using RelayCallback = std::function<void(const Message& msg)>;

        // Set the relay callback installed on every outbound connection, so a
        // broadcast message received on a link this node dialed is forwarded
        // exactly like one received on a link it accepted.  Call before
        // start() so the first connections get it too.
        void set_relay_callback(RelayCallback cb);

        // Callback type for sending a prepared source-routed frame to the one
        // connection that reaches `next_hop` (T47c), as
        // TcpServer::ForwardCallback.
        using ForwardCallback = std::function<bool(const std::string& next_hop,
                                                   const dqvn::Message& msg)>;

        // Set the forward callback installed on every outbound connection, so a
        // source-routed frame received on a link this node dialed is forwarded
        // to its next hop exactly like one received on a link it accepted.
        // Call before start() so the first connections get it too.
        void set_forward_callback(ForwardCallback cb);

        using SourceRouteForwardedCallback = std::function<void(const Message& msg)>;
        void set_source_route_forwarded_callback(SourceRouteForwardedCallback cb);

        // Callback invoked for a validated application message received on a
        // connection this node dialed, with the tracked connection id that keys
        // the node's per-connection state (0 when the connection has gone) and
        // the reply surface the connection's shared EstablishedMessageHandler
        // supplies.  This is the dialed half of TcpServer::MessageHandler, so
        // the node has one handler for the messages whose meaning is its own
        // however the connection was made: a qsoSubmission_v1 a node peer hands
        // over is stored and acked whether it arrived on a connection this node
        // accepted or one it dialed (T25, T26).
        //
        // Must be set before start(), so the first connection dialed has it;
        // with none installed, the types the connection has no handler for are
        // reported to the peer as ERR_UNEXPECTED_MSG_TYPE, as before.
        using MessageHandler = std::function<void(
            uint64_t conn_id,
            const dqvn::Message& msg,
            const dqvn::EstablishedMessageHandler::Reply& reply)>;

        // One-argument compatibility form for handlers that never reply.
        using SimpleMessageHandler = std::function<void(
            uint64_t conn_id, const dqvn::Message& msg)>;

        // Set the callback invoked for the application messages arriving on
        // dialed connections (see MessageHandler).
        void set_message_handler(MessageHandler cb);
        void set_message_handler(SimpleMessageHandler cb);

        // Callbacks for established outbound node-to-node connections: the
        // established callback fires once the hello has identified the peer,
        // with the peer's advertised shard; the closed callback fires when the
        // connection ends or is closed by this manager.  The dialed half of
        // TcpServer's node connection callbacks (T33).
        using NodeEstablishedCallback = std::function<void(
            uint64_t conn_id,
            const std::string& id,
            uint16_t shard_bitmask,
            uint16_t shard_value)>;
        using NodeClosedCallback = std::function<void(
            uint64_t conn_id, const std::string& id)>;
        void set_node_connection_callbacks(NodeEstablishedCallback established,
                                           NodeClosedCallback closed);

        // Relay `msg` to every established outbound node connection whose
        // remote_id is not in `exclude_ids`.  Every handle here is a node
        // connection (the manager only dials nodes), so unlike the inbound
        // relay there is no client to filter out.  The caller is responsible
        // for having called msg.prepare_for_relay() if the message is being
        // forwarded.
        void relay_to_all_outbound_nodes(
            const Message& msg,
            const std::set<std::string>& exclude_ids);

        // The handle that sends on the established connection this node dialed
        // to the component `id`, or an empty handle when no such connection
        // exists.  The directed counterpart of the relay above, used to forward
        // a source-routed frame to its next hop (T47c) and to deliver one to
        // the component that is `dest` (T47e).
        //
        // The lookup runs on the read path, so absence is an ordinary result
        // rather than an error or an exception.  Only a connection whose hello
        // established an id is indexed, so a dial still in flight is never a
        // forwarding target, and the entry is dropped when the connection ends.
        ConnectionHandle connection_for_id(const std::string& id) const;

        // The handle that sends on the established connection this node dialed
        // with connection id `conn_id`, or an empty handle when that connection
        // is no longer established or was never indexed under a peer id.  The
        // dialed half of TcpServer::connection_for_conn_id(), used for a reply
        // sent later than the frame it answers (T44).
        ConnectionHandle connection_for_conn_id(uint64_t conn_id) const;

    private:
        // One tracked outbound connection handle.
        struct OutboundHandle {
            std::shared_ptr<OutboundConnectionManager> ocm;
            std::string remote_id;
            dqvn::Peer peer;
            // The tracked connection id once the hello has established the
            // peer, and 0 while the dial is still in flight.  Kept here so the
            // id index can be dropped by the connection that owns the entry,
            // not by an address lookup that may no longer resolve after the
            // socket ends.
            uint64_t conn_id = 0;
        };

        // Drop the id index entry owned by the connection `conn_id`, logging
        // the id it was indexed under (if any) at debug level.
        void drop_indexed_connection(uint64_t conn_id);

        // Pick peers from the cache and start OCM instances for each
        // available slot, then arm the selection timer for the next wake-up.
        // Called on startup, on the selection timer, and when a connection
        // ends or a dial fails.
        void select_and_connect();

        // The body of select_and_connect(): one selection pass, without arming
        // the timer.  Kept separate so the timer is armed exactly once, after
        // the pass, however the pass exits.
        void select_and_connect_pass();

        // Arm selection_timer_ for the sooner of peer_discovery_interval_ and
        // the earliest peer retry time, so a peer whose (possibly short)
        // backoff elapses is retried promptly instead of waiting for a fixed
        // tick.  A no-op when no timer is wanted (interval disabled and no
        // peer waiting on a backoff) or when stopped.
        void schedule_selection();

        // Completion handler for each OCM's ConnectHandler.  Records the
        // result and checks for duplicate remote ids.
        void on_connection_result(
            std::shared_ptr<boost::asio::ip::tcp::socket> socket,
            std::string remote_id,
            std::string error_msg,
            const dqvn::Peer& peer,
            std::shared_ptr<OutboundConnectionManager> ocm);

        // Close one tracked outbound connection: send a goodbye_v1
        // (shouldReconnect=false) through its manager, mark its NodeState slot
        // closed, and drop the handle.  Invoked from the NodeState teardown
        // callback when duplicate-id resolution picks this connection.
        void close_outbound(const std::shared_ptr<OutboundConnectionManager>& ocm,
                            const dqvn::Peer& peer,
                            const std::string& reason);

        // Handle an outbound connection ending on its own -- the peer closed
        // it, sent a goodbye, or a read/keepalive/protocol error ended it.
        // Invoked from the outbound manager's disconnect callback: drop the
        // handle, mark its NodeState slot closed so the capacity is free
        // again, and try to fill the freed slot.
        void on_outbound_disconnected(
            const std::shared_ptr<OutboundConnectionManager>& ocm,
            const std::string& reason);

        // The public key (PEM) the node holds for `id`, from the TOFU client
        // cache or the peer cache, or nullopt when it has never been learned.
        // Installed on each outbound manager so a message relayed through one
        // can be verified against its originator.
        std::optional<std::string> originator_pubkey(
            const std::string& id) const;

        // Forward one dialed connection's application message to the owner's
        // handler, with the tracked id of the connection it arrived on.  Used
        // as each outbound manager's message callback; the outbound manager
        // contains whatever the handler throws, so nothing reaches the event
        // loop.
        void forward_application_message(
            const dqvn::Peer& peer,
            const dqvn::Message& msg,
            const dqvn::EstablishedMessageHandler::Reply& reply);

        // Selection timer handler.  Re-fires select_and_connect() and re-arms.
        void on_selection_timer(const boost::system::error_code& ec);

        boost::asio::io_context& io_;
        NodeState& node_;
        dqvn::PeerCache& peer_cache_;
        dqvn::ClientCache& client_cache_;
        std::string network_;

        int max_nodes_ = 30;    // 0 == unlimited (bounded by the descriptor limit)
        int max_retries_ = 3;
        int tcp_timeout_ = 5;
        int max_clock_skew_ = 60;
        int hello_timeout_ = 10;
        int peer_discovery_interval_ = 300;
        int idle_ping_timeout_ = 90;
        int pong_timeout_ = 30;

        // Bound on what may be queued for each outbound connection while a
        // write is in flight (see WriteQueue).
        std::size_t write_queue_max_bytes_ = 256 * 1024;
        std::size_t write_queue_max_frames_ = 512;

        // Active outbound handles.  Shared_ptr references keep the OCM
        // objects alive; they are removed when the connection drops or is
        // stopped.
        // Installed on each outbound connection so it can relay a broadcast
        // message onward; empty when the owner does not relay.
        RelayCallback relay_callback_;

        // Installed on each outbound connection so a source-routed frame it
        // receives can be forwarded to its one next hop; empty when the owner
        // does not forward.
        ForwardCallback forward_callback_;
        SourceRouteForwardedCallback source_route_forwarded_callback_;

        // Installed on each outbound connection so the application messages it
        // receives reach the node's handler; empty when the owner has none.
        MessageHandler message_handler_;

        // Connection lifecycle callbacks for the node's sync driver (T33).
        NodeEstablishedCallback node_established_callback_;
        NodeClosedCallback node_closed_callback_;

        std::vector<OutboundHandle> outbound_;

        // id -> the established outbound connection that reaches it, for
        // source-route forwarding and delivery (see connection_for_id).
        ConnectionIndex index_;

        boost::asio::steady_timer selection_timer_;
        bool running_ = false;
        bool stopped_ = false;
    };

} // namespace dqvn::node

#endif // DQVN_NODE_NODENODECONNECTIONMANAGER_H
