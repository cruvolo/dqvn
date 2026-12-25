// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include "NodeState.h"

#include <Log.h>
#include <PublicIpAddress.h>
#include <Subscription.h>
#include <Util.h>

#include <boost/asio/ip/address.hpp>

#include <exception>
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
        return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped,
                                                address.to_v6());
    return address;
}

} // namespace

void
NodeState::update_connection_state(uint64_t conn_id, ConnectionState s)
{
    assert_owner_thread();
    Connection* conn = connection_by_id(conn_id);
    if (!conn)
        return;
    conn->state = s;
    // Stamp the close time so the retention purge knows when the window
    // started, whatever path drove the connection to `closed`.
    if (s == ConnectionState::closed && conn->closed_at == 0)
        conn->closed_at = dqvn::now();
}

void
NodeState::update_connection_discovery_resp(uint64_t conn_id, int64_t ts)
{
    assert_owner_thread();
    Connection* conn = connection_by_id(conn_id);
    if (conn)
        conn->discovery_resp_received_at = ts;
}

void
NodeState::remove_connection(uint64_t conn_id)
{
    assert_owner_thread();
    // The owner is gone; drop its teardown callback so it cannot be invoked
    // (and cannot keep a destroyed owner alive).  The base class marks the
    // connection closed and erases the entry per the retention policy: at once
    // for a client connection, after the configured window for a node one.
    clear_connection_closer(conn_id);
    ComponentState::remove_connection(conn_id);
}

void
NodeState::set_connection_closer(uint64_t conn_id, ConnectionCloser closer)
{
    assert_owner_thread();
    closers_[conn_id] = std::move(closer);
}

void
NodeState::clear_connection_closer(uint64_t conn_id)
{
    assert_owner_thread();
    closers_.erase(conn_id);
}

std::size_t
NodeState::close_duplicate_node_connections(const std::string& remote_id,
                                            uint64_t new_conn_id)
{
    assert_owner_thread();
    if (remote_id.empty())
        return 0;

    // Collect the matching connections first: invoking a closer tears that
    // connection down, which erases it from the table and mutates closers_.
    std::vector<uint64_t> duplicates;
    for (const Connection& c : connections_) {
        if (c.conn_id == new_conn_id)
            continue;
        if (c.type != ConnectionType::node)
            continue;
        if (c.state != ConnectionState::established)
            continue;
        if (!c.peer_info || c.peer_info->id != remote_id)
            continue;
        duplicates.push_back(c.conn_id);
    }

    for (const uint64_t conn_id : duplicates) {
        Log::info() << "node: duplicate node id " << remote_id
                    << ": closing connection id " << conn_id;

        // Run the owner's closer (a copy: it erases its own registration
        // through remove_connection()).  It drives the connection to `closed`.
        // This runs inside whatever io handler resolved the duplicate -- a peer
        // connection's read handler, say -- so a throw from the closer is
        // caught here rather than allowed to reach the event loop.  The entry
        // is left as it is: the closer's own teardown, or the purge, retires it.
        const auto it = closers_.find(conn_id);
        if (it != closers_.end() && it->second) {
            Connection* conn = connection_by_id(conn_id);
            if (conn)
                conn->state = ConnectionState::closing;
            const ConnectionCloser closer = it->second;
            try {
                closer("duplicate node id");
            } catch (const std::exception& e) {
                Log::error() << "node: closing duplicate node connection id "
                             << conn_id << " failed: " << e.what();
            }
        } else {
            // No owner registered a closer: we cannot close the socket, so
            // surface it rather than leaving a half-open connection behind.
            // remove_connection() marks it closed and schedules its erasure.
            Log::error() << "node: duplicate node id " << remote_id
                         << ": connection id " << conn_id
                         << " has no teardown callback";
            remove_connection(conn_id);
        }
    }
    return duplicates.size();
}

uint64_t
NodeState::find_open_connection_id(const Peer& peer) const
{
    assert_owner_thread();
    for (const Connection& conn : connections_) {
        if (conn.state != ConnectionState::closed && conn.peer == peer)
            return conn.conn_id;
    }
    return 0;
}

bool
NodeState::is_self(const Peer& peer, const std::string& id) const
{
    assert_owner_thread();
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
    assert_owner_thread();
    std::size_t count = 0;
    for (const Connection& conn : connections_) {
        if (conn.type == type && conn.state == ConnectionState::established)
            ++count;
    }
    return count;
}

std::size_t
NodeState::count_open(ConnectionType type) const
{
    assert_owner_thread();
    std::size_t count = 0;
    for (const Connection& conn : connections_) {
        // Every state but `closed` holds the slot: `closing` is a connection whose socket is still open while its
        // goodbye is written, and an outbound dial in `disconnected`/`connecting`/`hello_wait` has the slot it
        // will use once it establishes.
        if (conn.type == type && conn.state != ConnectionState::closed)
            ++count;
    }
    return count;
}

// ---------------------------------------------------------------------------
// Client subscription index
// ---------------------------------------------------------------------------

void
NodeState::add_client_subscription(uint64_t conn_id, const std::string& glob)
{
    assert_owner_thread();
    if (glob.empty() || conn_id == 0)
        return;
    glob_to_connections_[glob].insert(conn_id);
    connection_to_globs_[conn_id].insert(glob);
    Log::debug() << "node: added subscription " << glob << " for connection " << conn_id;
}

void
NodeState::remove_all_client_subscriptions(uint64_t conn_id)
{
    assert_owner_thread();
    // Remove this connection from every glob's connection set, then drop the glob entry when its set empties.
    const auto conn_it = connection_to_globs_.find(conn_id);
    if (conn_it != connection_to_globs_.end()) {
        for (const std::string& glob : conn_it->second) {
            const auto glob_it = glob_to_connections_.find(glob);
            if (glob_it != glob_to_connections_.end()) {
                glob_it->second.erase(conn_id);
                if (glob_it->second.empty())
                    glob_to_connections_.erase(glob_it);
            }
        }
        connection_to_globs_.erase(conn_it);
    }
    Log::debug() << "node: removed all subscriptions for connection " << conn_id;
}

std::set<uint64_t>
NodeState::connections_for_glob(const std::string& glob) const
{
    assert_owner_thread();
    const auto it = glob_to_connections_.find(glob);
    if (it == glob_to_connections_.end())
        return std::set<uint64_t>();
    return it->second;
}

std::set<uint64_t>
NodeState::connections_for_callsign(const std::string& callsign) const
{
    assert_owner_thread();
    std::set<uint64_t> matched;
    if (callsign.empty())
        return matched;
    for (const auto& entry : glob_to_connections_) {
        if (callsign_matches_pattern(entry.first, callsign))
            matched.insert(entry.second.begin(), entry.second.end());
    }
    return matched;
}

void
NodeState::set_client_disconnect_callback(ClientDisconnectCallback cb)
{
    assert_owner_thread();
    client_disconnect_callback_ = std::move(cb);
}

// ---------------------------------------------------------------------------
// Client runtime state lifecycle
// ---------------------------------------------------------------------------

void
NodeState::add_client_runtime_state(uint64_t conn_id, const std::string& client_id)
{
    assert_owner_thread();
    if (conn_id == 0)
        return;

    // Creating a second entry for the same connection is a no-op; the state may already exist if the client says
    // clientHello more than once on the same connection.  Two connections presenting the same client id get
    // separate entries, which is the point of keying by conn_id.
    const auto [it, inserted] = client_runtime_states_.try_emplace(conn_id);
    if (!inserted) {
        Log::debug() << "node: client runtime state already exists for connection " << conn_id << ", reusing";
        return;
    }
    it->second.client_id = client_id;
    Log::debug() << "node: created runtime state for client " << client_id << " on connection " << conn_id;
}

void
NodeState::remove_client_runtime_state(uint64_t conn_id)
{
    assert_owner_thread();
    const auto it = client_runtime_states_.find(conn_id);
    if (it == client_runtime_states_.end()) {
        Log::debug() << "node: no runtime state to remove for connection " << conn_id;
        return;
    }
    const std::string client_id = it->second.client_id;
    client_runtime_states_.erase(it);
    Log::debug() << "node: removed runtime state for client " << client_id << " on connection " << conn_id;
    if (client_disconnect_callback_) {
        try {
            client_disconnect_callback_(conn_id);
        } catch (const std::exception& e) {
            Log::warn() << "node: client disconnect callback failed for connection "
                        << conn_id << ": " << e.what();
        }
    }
}

std::optional<NodeState::ClientRuntimeState>
NodeState::client_runtime_state(uint64_t conn_id) const
{
    assert_owner_thread();
    const auto it = client_runtime_states_.find(conn_id);
    if (it == client_runtime_states_.end())
        return std::nullopt;
    return it->second;
}

bool
NodeState::set_client_subscriptions(uint64_t conn_id,
                                    const std::vector<std::string>& subscriptions)
{
    assert_owner_thread();
    const auto it = client_runtime_states_.find(conn_id);
    if (it == client_runtime_states_.end())
        return false;
    it->second.subscriptions = subscriptions;
    Log::debug() << "node: recorded " << subscriptions.size()
                 << " subscriptions for connection " << conn_id;
    return true;
}

} // namespace dqvn::node
