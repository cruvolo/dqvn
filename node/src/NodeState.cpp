// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include "NodeState.h"

#include <Log.h>
#include <PublicIpAddress.h>

#include <boost/asio/ip/address.hpp>

#include <optional>
#include <string>

namespace dqvn::node
{

namespace
{

// A v4-mapped IPv6 address ("::ffff:1.2.3.4") rewritten as the equivalent IPv4
// address, so the two spellings of the same host compare equal.  Mirrors the
// normalization PeerCache and TcpServer apply to peer addresses.
boost::asio::ip::address
normalize_address(boost::asio::ip::address address)
{
    if (address.is_v6() && address.to_v6().is_v4_mapped())
        return address.to_v6().to_v4();
    return address;
}

} // namespace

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
    // The owner is gone; drop its teardown callback so it cannot be invoked
    // (and cannot keep a destroyed owner alive).
    clear_connection_closer(idx);
    // The slot remains in the vector for now; reclamation arrives with a
    // later milestone that manages connection lifecycle more actively.
}

void
NodeState::set_connection_closer(std::size_t idx, ConnectionCloser closer)
{
    closers_[idx] = std::move(closer);
}

void
NodeState::clear_connection_closer(std::size_t idx)
{
    closers_.erase(idx);
}

std::size_t
NodeState::close_duplicate_node_connections(const std::string& remote_id,
                                            std::size_t new_idx)
{
    if (remote_id.empty())
        return 0;

    // Collect the matching slots first: invoking a closer tears that
    // connection down, which mutates the vector through remove_connection().
    std::vector<std::size_t> duplicates;
    for (std::size_t i = 0; i < connections_.size(); ++i) {
        if (i == new_idx)
            continue;
        const Connection& c = connections_[i];
        if (c.type != ConnectionType::node)
            continue;
        if (c.state != ConnectionState::established)
            continue;
        if (!c.peer_info || c.peer_info->id != remote_id)
            continue;
        duplicates.push_back(i);
    }

    for (const std::size_t i : duplicates) {
        Log::info() << "node: duplicate node id " << remote_id
                    << ": closing connection at idx " << i;
        connections_[i].state = ConnectionState::closing;

        // Run the owner's closer (a copy: it may erase its own registration
        // through remove_connection()).  It drives the slot to `closed`.
        const auto it = closers_.find(i);
        if (it != closers_.end() && it->second) {
            const ConnectionCloser closer = it->second;
            closer("duplicate node id");
        } else {
            // No owner registered a closer: we cannot close the socket, so
            // surface it rather than leaving a half-open connection behind.
            Log::error() << "node: duplicate node id " << remote_id
                         << ": connection at idx " << i
                         << " has no teardown callback";
            connections_[i].state = ConnectionState::closed;
        }
    }
    return duplicates.size();
}

std::size_t
NodeState::find_by_peer(const Peer& peer) const
{
    for (std::size_t i = 0; i < connections_.size(); ++i) {
        if (connections_[i].peer == peer)
            return i;
    }
    return npos;
}

bool
NodeState::is_self(const Peer& peer, const std::string& id) const
{
    if (!id.empty() && id == id_)
        return true;

    const Peer normalized{normalize_address(peer.address), peer.port};
    for (const std::string& text : listening_on_) {
        const std::optional<Peer> self = dqvn::parse_advertise_addr(text);
        if (!self)
            continue;
        if (self->port == normalized.port
            && normalize_address(self->address) == normalized.address)
            return true;
    }
    return false;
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