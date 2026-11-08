// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#ifndef DQVN_NODE_NODESTATE_H
#define DQVN_NODE_NODESTATE_H

#include <ComponentState.h>
#include <libdqvn.h>

#include <cstddef>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "node_version.h"

namespace dqvn::node
{

    // Node identity and connection tracking for a validation node.
    // Inherits ComponentState (id, keypair, connections) and adds node-specific
    // fields (user-agent string, listening addresses).
    class NodeState : public ComponentState
    {
    public:
        using ComponentState::ComponentState;

        // In-memory runtime state for a connected client.  Created during
        // clientHello processing and removed on disconnect.  Subscriptions
        // are the glob patterns the client wants to receive QSL notices for.
        struct ClientRuntimeState {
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

        // True when `peer` is one of this node's own advertised listening
        // identities, or -- when `id` is non-empty -- when `id` is this node's
        // own id.  Use this to reject an outbound candidate that is the node
        // itself, whatever discovery source produced it.  A v4-mapped IPv6
        // spelling of a listening address matches its IPv4 form.
        bool is_self(const Peer& peer, const std::string& id) const;

        // The addresses the node listens on, for the NodeHelloPayload.
        const std::vector<std::string>& listening_on() const
        {
            return listening_on_;
        }
        void set_listening_on(const std::vector<std::string>& addrs)
        {
            listening_on_ = addrs;
        }

        // The active network's hashing parameters used to build QSO match
        // hashes, advertised in NodeHello so peers know what parameters to
        // use.  Set once at startup from the active network profile; never
        // changes while the node runs.
        const nlohmann::json& network_params() const
        {
            return network_params_;
        }
        void set_network_params(const nlohmann::json& params)
        {
            network_params_ = params;
        }

        // --- Client subscription index ---
        // Register a subscription glob for a client id.  That client will
        // receive QSL notices whose callsign matches this glob.  Updates
        // both the forward (glob -> set of client ids) and reverse (client
        // id -> set of globs) indices.
        void add_client_subscription(const std::string& client_id,
                                     const std::string& glob);

        // Remove all subscription entries for `client_id` from both indices.
        // Called on subscribeReq (to replace the old subscription set) and
        // on disconnect.
        void remove_all_client_subscriptions(const std::string& client_id);

        // The set of client ids that are subscribed to a given glob, or an
        // empty set when no client is watching that pattern.
        std::set<std::string> clients_for_glob(const std::string& glob) const;

        // --- Client runtime state lifecycle ---
        // Create a runtime state entry for a newly connected client.  Must
        // be called during clientHello processing, before any subscribeReq
        // can arrive.
        void add_client_runtime_state(const std::string& client_id);

        // Remove the runtime state entry for a disconnected client.  Caller
        // should also call remove_all_client_subscriptions() beforehand.
        void remove_client_runtime_state(const std::string& client_id);

        // Look up the runtime state for a connected client.  Returns null
        // when the client is not known (not connected or state was already
        // removed).  The returned pointer is valid until the next call to
        // remove_client_runtime_state or add_client_runtime_state for the
        // same id.  May return null; caller must check.
        ClientRuntimeState* client_runtime_state(const std::string& client_id);

    private:
        std::vector<std::string> listening_on_;
        nlohmann::json network_params_;

        // Teardown callbacks keyed by connection id, set by each connection's
        // owner and invoked for duplicate-id resolution.  Ids are never reused,
        // so a stale registration cannot be mistaken for a live one; the entry
        // is dropped when the connection is removed.
        std::map<uint64_t, ConnectionCloser> closers_;

        // Client subscription index.  glob_to_clients_ maps each subscription
        // glob pattern to the set of client ids that should receive QSL
        // notices for matching callsigns.  client_to_globs_ is the reverse
        // map, enabling fast cleanup on disconnect without scanning the
        // entire forward index.
        std::map<std::string, std::set<std::string>> glob_to_clients_;
        std::map<std::string, std::set<std::string>> client_to_globs_;

        // Per-connected-client runtime state.  Entry exists from clientHello
        // until disconnect.  Keyed by client id.
        std::map<std::string, ClientRuntimeState> client_runtime_states_;
    };

} // namespace dqvn::node

#endif
