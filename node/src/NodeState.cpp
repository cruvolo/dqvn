// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include "NodeState.h"

#include <Log.h>

namespace dqvn::node
{

size_t
NodeState::add_connection(const ::dqvn::Connection& conn)
{
    const size_t idx = connections_.size();
    connections_.push_back(conn);
    return idx;
}

void
NodeState::update_connection_state(size_t idx, ConnectionState s)
{
    if (idx < connections_.size())
        connections_[idx].state = s;
}

void
NodeState::remove_connection(size_t idx)
{
    if (idx >= connections_.size())
        return;
    Log::debug() << "connection index " << idx
                 << ": removing from state tracking";
    connections_[idx].state = ConnectionState::closed;
    // The slot remains in the vector for now; reclamation arrives with a
    // later milestone that manages connection lifecycle more actively.
}

std::size_t
NodeState::check_duplicate_node_id(const std::string& remote_id,
                                    std::size_t new_idx)
{
    if (remote_id.empty() || new_idx >= connections_.size())
        return static_cast<std::size_t>(-1);

    for (std::size_t i = 0; i < connections_.size(); ++i) {
        if (i == new_idx)
            continue;
        if (connections_[i].type != ConnectionType::node)
            continue;
        if (connections_[i].state != ConnectionState::established)
            continue;
        if (!connections_[i].peer_info)
            continue;
        if (connections_[i].peer_info->id != remote_id)
            continue;

        // Found a duplicate established connection at an older index.
        // Mark it as closed; the read loop will detect the state change
        // and tear down the socket asynchronously.
        Log::info() << "node: duplicate node id " << remote_id
                    << " connection at idx " << i
                    << " is older, closing it";
        connections_[i].state = ConnectionState::closed;
        return i;
    }
    return static_cast<std::size_t>(-1);
}

std::size_t
NodeState::count_established(ConnectionType type) const
{
    std::size_t count = 0;
    for (const Connection& conn : connections_) {
        if (conn.type == type && conn.state == ConnectionState::established)
            ++count;
    }
    return count;
}

void
NodeState::update_connection_discovery_resp(size_t idx, int64_t ts)
{
    if (idx < connections_.size())
        connections_[idx].discovery_resp_received_at = ts;
}

// ---------------------------------------------------------------------------
// Client subscription index
// ---------------------------------------------------------------------------

void
NodeState::add_client_subscription(const std::string& client_id,
                                    const std::string& glob)
{
    if (glob.empty())
        return;
    glob_to_clients_[glob].insert(client_id);
    client_to_globs_[client_id].insert(glob);
    Log::debug() << "node: added subscription " << glob << " for client "
                 << client_id;
}

void
NodeState::remove_all_client_subscriptions(const std::string& client_id)
{
    // Remove this client from every glob's client set, then drop the glob
    // entry when its set empties.
    const auto client_it = client_to_globs_.find(client_id);
    if (client_it != client_to_globs_.end()) {
        for (const std::string& glob : client_it->second) {
            const auto glob_it = glob_to_clients_.find(glob);
            if (glob_it != glob_to_clients_.end()) {
                glob_it->second.erase(client_id);
                if (glob_it->second.empty())
                    glob_to_clients_.erase(glob_it);
            }
        }
        client_to_globs_.erase(client_it);
    }
    Log::debug() << "node: removed all subscriptions for client "
                 << client_id;
}

std::set<std::string>
NodeState::clients_for_glob(const std::string& glob) const
{
    const auto it = glob_to_clients_.find(glob);
    if (it == glob_to_clients_.end())
        return std::set<std::string>();
    return it->second;
}

// ---------------------------------------------------------------------------
// Client runtime state lifecycle
// ---------------------------------------------------------------------------

void
NodeState::add_client_runtime_state(const std::string& client_id)
{
    // Creating a second entry for the same client id is a no-op; the state
    // may already exist if the client says clientHello more than once on the
    // same connection, or between connections that share an id (the latter
    // should not happen -- the connection-level state tracks per-connection
    // identity -- but is handled gracefully).
    if (client_runtime_states_.count(client_id)) {
        Log::debug() << "node: client runtime state already exists for "
                     << client_id << ", reusing";
        return;
    }
    client_runtime_states_[client_id] = ClientRuntimeState{};
    Log::debug() << "node: created runtime state for client " << client_id;
}

void
NodeState::remove_client_runtime_state(const std::string& client_id)
{
    const auto it = client_runtime_states_.find(client_id);
    if (it == client_runtime_states_.end()) {
        Log::debug() << "node: no runtime state to remove for client "
                     << client_id;
        return;
    }
    client_runtime_states_.erase(it);
    Log::debug() << "node: removed runtime state for client " << client_id;
}

NodeState::ClientRuntimeState*
NodeState::client_runtime_state(const std::string& client_id)
{
    const auto it = client_runtime_states_.find(client_id);
    if (it == client_runtime_states_.end())
        return nullptr;
    return &it->second;
}

} // namespace dqvn::node