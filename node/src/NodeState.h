// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#ifndef DQVN_NODE_NODESTATE_H
#define DQVN_NODE_NODESTATE_H

#include <ComponentState.h>
#include <libdqvn.h>

#include <cstddef>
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

    private:
        std::vector<std::string> listening_on_;
        nlohmann::json network_params_;
    };

} // namespace dqvn::node

#endif
