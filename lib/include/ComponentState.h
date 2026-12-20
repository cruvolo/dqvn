// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_COMPONENTSTATE_H
#define DQVN_COMPONENTSTATE_H

#include "MessageHistory.h"
#include "Peer.h"
#include "PeerCache.h"
#include "crypto/KeyPair.h"

#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace dqvn
{

    // Tracks the protocol handshake lifecycle of a single TCP connection.
    //   disconnected -- not yet connected
    //   connecting    -- TCP connect in progress
    //   hello_wait    -- TCP up, waiting for HELLO message
    //   established   -- protocol handshake complete; normal operation
    //   closing       -- initiating shutdown
    //   closed        -- connection fully torn down
    //
    // There is deliberately no "waiting for a pong" state: a keepalive ping
    // does not move a connection out of `established`.  Whether a pong is
    // outstanding is the KeepaliveController's business (see
    // KeepaliveController::is_pong_expired()), and the dispatch path accepts
    // messages only in `established`, so a state entered after a ping would
    // discard every inbound frame -- the pong that ends the wait included.
    // A connection whose pong never arrives is closed from `established`.
    enum class ConnectionState {
        disconnected,
        connecting,
        hello_wait,
        established,
        closing,
        closed
    };

    // Whether the remote end of a connection is a DQVN validation node
    // or a DQVN client.
    enum class ConnectionType {
        unknown,
        node,
        client
    };

    // One active or pending TCP connection.  References the remote peer,
    // optional metadata from the peer cache, whether the remote is a node
    // or client, and the current protocol handshake state.  Discovery
    // timestamps track the exchange of nodeDiscoveryReq/Resp messages.
    struct Connection {
        Peer peer;

        // The local address:port this connection is bound to, when known.  Together with `peer` it forms the TCP
        // 4-tuple (remote address, remote port, local address, local port) that identifies the connection
        // independently of any protocol identity.  A node listens on several addresses, so the local side
        // distinguishes connections that arrive on different listeners from the same remote host.  Left at
        // 0.0.0.0:0 when the owner did not record it.
        Peer local;

        std::optional<PeerInfo> peer_info;
        ConnectionType type = ConnectionType::node;
        ConnectionState state = ConnectionState::disconnected;

        // Direction of the connection: true when the remote dialed this
        // component (the connection was accepted by the listener), false when
        // this component dialed the remote.  Set once when the connection is
        // first tracked and never changed; a connection is dialed or accepted,
        // never both.  Defaults to false because every tracked connection that
        // is not an accepted one was dialed by an outbound connection manager.
        bool inbound = false;

        // Stable identity for this tracked connection.  Assigned from a
        // monotonic per-component counter when the entry is appended through
        // ComponentState::add_connection(); unique for the life of the process
        // and never reused.  Owners key their handles on this id rather than on
        // a vector index, so erasing a closed entry cannot make a handle still
        // held by an async handler address a different connection.  Zero means
        // the entry was appended directly onto connections() and carries no id.
        uint64_t conn_id = 0;

        // Unix timestamp when the connection reached `closed`, or 0 while it is
        // still open.  A closed node connection is retained briefly (see
        // ComponentState::set_closed_retention_seconds()); the retention purge
        // uses this to decide when to erase it.  A client connection is erased
        // as soon as it closes, so this stays 0 for one.
        int64_t closed_at = 0;

        // Unix timestamp when nodeDiscoveryReq was sent over this connection
        // (or 0 if it has not been sent).
        int64_t discovery_req_sent_at = 0;

        // Unix timestamp when nodeDiscoveryResp was received on this
        // connection (or 0 if it has not been received).
        int64_t discovery_resp_received_at = 0;

        // The shard the remote node advertised in its nodeHello_v1, in the
        // discovery encoding: the high bits its match hashes share.  Zero for
        // an unsharded node and for a client.  Sync sessions exist only
        // between nodes advertising the same shard (DQ12), so the driver
        // reads this rather than probing a peer that serves another shard.
        uint16_t peer_shard_bitmask = 0x0000;
        uint16_t peer_shard_value = 0x0000;
    };

    // Base class holding identity, keypair, and connection collection for
    // a local component instance (a node or client).  Subclasses add node-
    // or client-specific fields.
    class ComponentState
    {
    public:
        explicit ComponentState(std::string id = std::string());

        // Identity
        const std::string& id() const;
        void set_id(const std::string& id);

        // Keypair (may be null; use std::shared_ptr with no deleter for a
        // stack-allocated keypair that must outlive this object)
        const std::shared_ptr<crypto::KeyPair>& keypair() const;
        void set_keypair(std::shared_ptr<crypto::KeyPair> kp);

        // Connections
        //
        // The tracked connection table.  Held as a std::deque, not a
        // std::vector, because an entry's address must be stable for as long as
        // the entry exists: owners keep the pointer connection_by_id() /
        // find_open_connection() handed them, and a vector moves (or, on
        // append, reallocates) its elements, which leaves such a pointer
        // dangling or naming a different connection.
        std::deque<Connection>& connections();
        const std::deque<Connection>& connections() const;

        // --- Connection tracking ---
        //
        // connections() is the tracked connection table.  Every entry appended
        // through add_connection() carries a stable conn_id; owners key their
        // handles on that id instead of a table index, so a closed entry can
        // be erased without invalidating a handle an async handler still holds.

        // Append a tracked connection and return its freshly assigned conn_id.
        // Retained closed entries whose retention window has elapsed are erased
        // first, so the table stays bounded by the churn within the window
        // without needing a timer.  Appending never invalidates a pointer or a
        // conn_id already handed out.
        uint64_t add_connection(Connection conn);

        // The tracked connection with `conn_id`, or nullptr when it is not
        // present (never assigned, or already erased).  The pointer names the
        // same entry -- and stays valid -- until that entry is itself erased,
        // which a later remove_connection() or purge_closed_connections() may
        // do.  It is never invalidated by another connection being appended or
        // erased.  Re-look-up by conn_id after such a call rather than holding
        // the pointer across it.
        Connection* connection_by_id(uint64_t conn_id);
        const Connection* connection_by_id(uint64_t conn_id) const;

        // The tracked connection for `peer` that is not closed, or nullptr.
        // A closed entry may be retained briefly, so it must never be mistaken
        // for the live connection when a peer redials.  The lifetime rule is
        // connection_by_id()'s.
        Connection* find_open_connection(const Peer& peer);

        // Mark the connection with `conn_id` closed and, when it is a client
        // connection or the retention window is zero, erase it at once.  A
        // closed node connection is retained for closed_retention_seconds() so
        // a handle its owner still holds stays valid, then erased by a later
        // purge.  A no-op when `conn_id` is not present.  Only the closed
        // connection's own pointer is invalidated.
        void remove_connection(uint64_t conn_id);

        // Erase every retained closed connection whose retention window has
        // elapsed.  Called from add_connection(); owners may also call it.  A
        // pointer to an open connection, or to a closed one still inside its
        // window, survives it.
        void purge_closed_connections();

        // How long a closed node connection is retained in connections() before
        // it is erased, in seconds.  Zero (the default) erases immediately.
        // Only a connection whose type is `node` is ever retained: a client
        // connection, or one that never identified itself either way, is
        // erased as soon as it closes, whatever this is.
        void set_closed_retention_seconds(int seconds);
        int closed_retention_seconds() const;

        // Active network profile name (e.g. "main", "test", "dev")
        const std::string& network() const;
        void set_network(const std::string& network);

        const std::string& comment() const;
        void set_comment(const std::string& comment);

        // Recently accepted message ids and nonces for this component.  In memory only: a restart begins with an
        // empty history.  See MessageHistory.
        MessageHistory& message_history();
        const MessageHistory& message_history() const;

        // Set the history window sizes from the component's configuration (0
        // disables a field).  See Config::node_num_message_ids_tracked() and
        // its client counterpart.
        void set_message_history_limits(int num_message_ids_tracked,
                                        int num_nonces_tracked);

        // Supply the action to take on an unrecoverable error.  The handler must not return.  The default, used
        // when none is installed, logs the reason and calls std::_Exit(EXIT_FAILURE).  Tests install a handler
        // that throws, so a fatal path can be asserted without ending the test process.
        void set_fatal_error_handler(std::function<void(const std::string&)> handler);

        // Report an unrecoverable error and stop.  Logs at fatal severity through the configured sinks, flushes
        // the log so the reason survives the exit, then invokes the handler.  Never returns.
        [[noreturn]] void fatal_error(const std::string& reason) const;

    protected:
        std::string id_;
        std::shared_ptr<crypto::KeyPair> keypair_;
        std::deque<Connection> connections_;
        MessageHistory message_history_;

        // Next conn_id handed out by add_connection().  Starts at 1 so that 0
        // can mean "no id" (see Connection::conn_id).
        uint64_t next_conn_id_ = 1;

        // Seconds a closed node connection is retained in connections_ before
        // the purge erases it.  0 erases immediately.  Client connections are
        // always erased immediately, whatever this is.
        int closed_retention_seconds_ = 0;

        std::string network_;
        std::string comment_;

        // Action for fatal_error().  Empty selects the default that terminates the process.
        std::function<void(const std::string&)> fatal_error_handler_;
    };

} // namespace dqvn

#endif
