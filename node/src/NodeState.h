// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#ifndef DQVN_NODE_NODESTATE_H
#define DQVN_NODE_NODESTATE_H

#include <ComponentState.h>
#include <libdqvn.h>

#include <cassert>
#include <cstddef>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "node_version.h"

namespace dqvn::node
{

    // Node identity and connection tracking for a validation node.
    // Inherits ComponentState (id, keypair, connections) and adds node-specific
    // fields (user-agent string, listening addresses).
    //
    // Threading: this class is not synchronized, and every method must run on
    // the thread that owns the object -- the node's io_context thread, which is
    // the thread that constructs it (dqvn-node.cpp builds the NodeState in main
    // and later calls io.run() on that same thread; the operator's diagnostic
    // dump runs there too).  The trackers below -- connections_, closers_,
    // glob_to_connections_, connection_to_globs_ and client_runtime_states_ --
    // are mutated from connection handlers with no mutex, which is sound only
    // under that one-thread rule: adding a second io_context thread, or moving
    // the dump off io, would turn each of them into a data race.  A debug build
    // asserts the rule in every method (assert_owner_thread()); a ship build
    // compiles the check out.  Callers must also never hold a pointer or
    // reference into one of those containers across a call that can erase from
    // it, which is why the accessors here return copies or ids, not pointers.
    class NodeState : public ComponentState
    {
    public:
        using ComponentState::ComponentState;

        // In-memory runtime state for a connected client.  Created during
        // clientHello processing and removed on disconnect.  Subscriptions
        // are the glob patterns the client wants to receive QSL notices for.
        //
        // The state is keyed by the connection's stable conn_id, not by the client id: two live connections may
        // present the same client id (a client that reconnects before the old socket is reaped, or a peer
        // replaying an id), and id-keyed state would let either connection's teardown wipe the other's
        // subscriptions.  The id the client presented is kept here for logging and for resolving a subscription
        // back to the client it belongs to.
        struct ClientRuntimeState {
            std::string client_id;
            std::vector<std::string> subscriptions;
            std::vector<std::string> route;   // source route for multi-hop responses
        };

        // User-agent reported in NodeHello messages.  Build-time constant:
        // all nodes of this version use the same string; it does not change
        // at runtime.
        static constexpr const char* kUserAgent =  DQVN_NODE_VER_COMPONENT " " DQVN_NODE_VER_VERSION;

        // --- Connection tracking ---
        // A connection's owner (TcpServer for an accepted one, the outbound
        // managers for a dialed one) keeps the stable conn_id the base class
        // assigned to the entry, rather than a slot index.  A closed entry can
        // then be erased without the owner's handle coming to address a
        // different connection.  See ComponentState::add_connection().

        // Update the state of the tracked connection `conn_id`.  A no-op when
        // the id is not present, which happens when the connection closed and
        // its entry was erased before an async handler ran.
        void update_connection_state(uint64_t conn_id, ConnectionState s);

        // Update the discovery_resp_received_at timestamp on the connection
        // with `conn_id`.  A no-op when the id is not present.
        void update_connection_discovery_resp(uint64_t conn_id, int64_t ts);

        // Mark the connection with `conn_id` closed and erase its entry per the
        // retention policy (see ComponentState::remove_connection()), and drop
        // its teardown callback registration.  A no-op when the id is not
        // present.
        void remove_connection(uint64_t conn_id);

        // --- Connection teardown ---
        // A connection's owner registers a teardown callback for its
        // connection: TcpServer for an inbound PeerConnection,
        // NodeNodeConnectionManager for an outbound connection.  NodeState
        // invokes it when another part of the node has decided the connection
        // must close (duplicate-id resolution), so the socket is torn down even
        // though the decision was made elsewhere.  The callback must drive the
        // connection to `closed`.
        using ConnectionCloser = std::function<void(const std::string& reason)>;

        // Register (or replace) the teardown callback for `conn_id`.
        void set_connection_closer(uint64_t conn_id, ConnectionCloser closer);

        // Drop the teardown callback for `conn_id`.  Called automatically by
        // remove_connection(); owners may also call it directly.
        void clear_connection_closer(uint64_t conn_id);

        // Resolve a duplicate remote node id: every established node
        // connection other than `new_conn_id` whose recorded `peer_info->id`
        // matches `remote_id` (inbound or outbound) is transitioned to
        // `closing` and torn down through its registered closer.  This runs
        // when a node connection becomes established, so the newly established
        // connection wins and the older one is dropped.  Returns the number of
        // connections closed.
        std::size_t close_duplicate_node_connections(const std::string& remote_id,
                                                     uint64_t new_conn_id);

        // The id of the tracked connection whose peer address is `peer` and
        // whose state is not closed, or 0 when none matches.  Used by the
        // node-to-node manager to attach identity and a closer to the entry the
        // outbound manager created.  A closed entry may be retained briefly, so
        // it must never be mistaken for the live connection when a peer redials.
        uint64_t find_open_connection_id(const Peer& peer) const;

        // Count the established connections of `type` (node or client).  The
        // node's capacity checks use this at hello time: a new connection
        // whose type already has the configured maximum number of established
        // connections is rejected before it becomes established.  The count
        // falls as connections close, so capacity is reclaimed on disconnect.
        std::size_t count_established(ConnectionType type) const;

        // Count the open connections of `type`: every tracked connection of that type that has not reached
        // `closed`, whether it is established or still handshaking.  A connection occupies its slot from the
        // moment it is tracked, so this is the count that bounds how many connections the node may have at once:
        // an outbound dial that is still connecting, or waiting for a hello, already holds the slot it will use.
        // A caller that counted only established connections would see a slot being dialed as free and start a
        // second dial for it.  A closed entry is excluded even while it is retained for the diagnostic window.
        std::size_t count_open(ConnectionType type) const;

        // True when `peer` is one of this node's own advertised listening
        // identities, or -- when `id` is non-empty -- when `id` is this node's
        // own id.  Use this to reject an outbound candidate that is the node
        // itself, whatever discovery source produced it.  A v4-mapped IPv6
        // spelling of a listening address matches its IPv4 form.
        bool is_self(const Peer& peer, const std::string& id) const;

        // The addresses the node listens on, for the NodeHelloPayload.
        const std::vector<std::string>& listening_on() const
        {
            assert_owner_thread();
            return listening_on_;
        }
        void set_listening_on(const std::vector<std::string>& addrs)
        {
            assert_owner_thread();
            listening_on_ = addrs;
        }

        // The active network's hashing parameters used to build QSO match
        // hashes, advertised in NodeHello so peers know what parameters to
        // use.  Set once at startup from the active network profile; never
        // changes while the node runs.
        const nlohmann::json& network_params() const
        {
            assert_owner_thread();
            return network_params_;
        }
        void set_network_params(const nlohmann::json& params)
        {
            assert_owner_thread();
            network_params_ = params;
        }

        // The shard this node's submission store serves, advertised in
        // nodeHello_v1 (shardBitmask and shardValue) and used by the node's
        // sync driver to decide whether a connected peer's advertised shard
        // matches its own.  Set once at startup from the opened store.
        void set_local_shard(uint16_t bitmask, uint16_t value)
        {
            assert_owner_thread();
            local_shard_bitmask_ = bitmask;
            local_shard_value_ = value;
        }
        uint16_t local_shard_bitmask() const
        {
            assert_owner_thread();
            return local_shard_bitmask_;
        }
        uint16_t local_shard_value() const
        {
            assert_owner_thread();
            return local_shard_value_;
        }

        // --- Client subscription index ---
        // Register a subscription glob for the connection `conn_id`.  That connection's client will receive QSL
        // notices whose callsign matches this glob.  Updates both the forward (glob -> set of conn ids) and
        // reverse (conn id -> set of globs) indices.
        //
        // The index is keyed by conn_id, not by client id: two live connections may present the same client id,
        // and each has its own subscription set.  Keying by id would let one connection's subscribeReq replace, or
        // its teardown wipe, the other's.
        void add_client_subscription(uint64_t conn_id, const std::string& glob);

        // Remove all subscription entries for `conn_id` from both indices.  Called on subscribeReq (to replace the
        // old subscription set) and on disconnect.  A no-op when the connection has no subscriptions.
        void remove_all_client_subscriptions(uint64_t conn_id);

        // The set of connection ids subscribed to a given glob, or an empty set when no connection is watching
        // that pattern.  A caller that needs the client id behind a connection resolves it through
        // client_runtime_state().
        std::set<uint64_t> connections_for_glob(const std::string& glob) const;

        // The set of connection ids whose subscription patterns match `callsign`, in either
        // call position.  Used to deliver live QSL notices to matching subscribers.
        std::set<uint64_t> connections_for_callsign(const std::string& callsign) const;

        // Callback invoked when a client's runtime state is removed on disconnect.  QSL
        // delivery uses it to drop frames queued for that connection.  Set before the
        // io_context runs.
        using ClientDisconnectCallback = std::function<void(uint64_t conn_id)>;
        void set_client_disconnect_callback(ClientDisconnectCallback cb);

        // --- Client runtime state lifecycle ---
        // Create a runtime state entry for a newly connected client, keyed by its connection id and recording the
        // client id it presented.  Must be called during clientHello processing, before any subscribeReq
        // can arrive.
        void add_client_runtime_state(uint64_t conn_id, const std::string& client_id);

        // Remove the runtime state entry for a disconnected connection.  A no-op when the connection never had
        // one.  Caller should also call remove_all_client_subscriptions() beforehand.
        void remove_client_runtime_state(uint64_t conn_id);

        // Look up the runtime state for a connected client by connection id.  Returns a copy of the entry, and an
        // empty optional when the connection is not known (never a client, or state was already removed).  A copy
        // rather than a pointer into the map: the entry is erased when the connection is torn down, so a pointer
        // would dangle for its holder from that moment on.  Use set_client_subscriptions() to change an entry.
        std::optional<ClientRuntimeState> client_runtime_state(uint64_t conn_id) const;

        // Replace the subscription list recorded for the connection `conn_id`, and return whether the connection
        // had a runtime state to update.  This is how a caller publishes a state change without holding a
        // reference into the map across the call.
        bool set_client_subscriptions(uint64_t conn_id,
                                      const std::vector<std::string>& subscriptions);

    private:
        std::vector<std::string> listening_on_;
        nlohmann::json network_params_;
        uint16_t local_shard_bitmask_ = 0x0000;
        uint16_t local_shard_value_ = 0x0000;

        // Teardown callbacks keyed by connection id, set by each connection's
        // owner and invoked for duplicate-id resolution.  Ids are never reused,
        // so a stale registration cannot be mistaken for a live one; the entry
        // is dropped when the connection is removed.
        std::map<uint64_t, ConnectionCloser> closers_;

        // Client subscription index.  glob_to_connections_ maps each subscription glob pattern to the set of
        // connection ids that should receive QSL notices for matching callsigns.  connection_to_globs_ is the
        // reverse map, enabling fast cleanup on disconnect without scanning the entire forward index.  Both are
        // keyed by conn_id so two connections presenting the same client id stay independent.
        std::map<std::string, std::set<uint64_t>> glob_to_connections_;
        std::map<uint64_t, std::set<std::string>> connection_to_globs_;

        // Per-connected-client runtime state.  Entry exists from clientHello until disconnect.  Keyed by conn_id;
        // the client id the connection presented is recorded inside the entry.
        std::map<uint64_t, ClientRuntimeState> client_runtime_states_;
        ClientDisconnectCallback client_disconnect_callback_;

        // Debug-only assertion of the single-thread contract described in the class comment: every method runs on
        // the thread that constructed this object.  Inlined, and compiled out entirely under NDEBUG, so a ship
        // build pays nothing for it.
        void assert_owner_thread() const
        {
            assert(owner_thread_ == std::this_thread::get_id());
        }

        // The thread that constructed this object, which is the only thread allowed to call it (see the class
        // comment).  Read by assert_owner_thread().
        std::thread::id owner_thread_ = std::this_thread::get_id();
    };

} // namespace dqvn::node

#endif
