// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#ifndef DQVN_NODE_NODESTATE_H
#define DQVN_NODE_NODESTATE_H

#include <ComponentState.h>
#include <libdqvn.h>

#include <cstddef>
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

        // Allocate a new slot in the connections list and return its index.
        // During async operations PeerConnection holds the socket itself;
        // the index is used to update the logical Connection state from the
        // async handlers.
        size_t add_connection(const ::dqvn::Connection& conn);

        // Update the state of the tracked connection at `idx`.  Silently
        // ignores an out-of-range index (may happen if remove_connection
        // already ran and the slot was reclaimed -- safe to call from an
        // async handler that fires after close).
        void update_connection_state(size_t idx, ConnectionState s);

        // Update the discovery_resp_received_at timestamp on the connection
        // at `idx`.  Silently ignores an out-of-range index.
        void update_connection_discovery_resp(size_t idx, int64_t ts);

        // Mark the connection at `idx` as closed.  For now the slot remains
        // in the vector; slot reclamation comes with a later milestone.
        void remove_connection(size_t idx);

        // Check whether an established connection at an index other than
        // `new_idx` shares the same `remote_id`.  If so, the older connection
        // is closed (its state is set to `closed` so its read loop will tear
        // it down asynchronously).  Returns the index of the older connection
        // when a duplicate was found and closed, or `npos` when there is no
        // collision.
        std::size_t check_duplicate_node_id(const std::string& remote_id,
                                            std::size_t new_idx);

        // Count the established connections of `type` (node or client).  The
        // node's capacity checks use this at hello time: a new connection
        // whose type already has the configured maximum number of established
        // connections is rejected before it becomes established.  The count
        // falls as connections close, so capacity is reclaimed on disconnect.
        std::size_t count_established(ConnectionType type) const;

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
