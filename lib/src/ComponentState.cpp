// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "ComponentState.h"

#include <Log.h>

#include "Util.h"

#include <algorithm>
#include <cstddef>

namespace dqvn
{

ComponentState::ComponentState(std::string id)
    : id_(std::move(id))
{
}

const std::string& ComponentState::id() const
{
    return id_;
}

void ComponentState::set_id(const std::string& id)
{
    id_ = id;
}

const std::shared_ptr<crypto::KeyPair>& ComponentState::keypair() const
{
    return keypair_;
}

void ComponentState::set_keypair(std::shared_ptr<crypto::KeyPair> kp)
{
    keypair_ = std::move(kp);
}

std::vector<Connection>& ComponentState::connections()
{
    return connections_;
}

const std::vector<Connection>& ComponentState::connections() const
{
    return connections_;
}

uint64_t
ComponentState::add_connection(Connection conn)
{
    // Bound the table: erase retained closed entries whose window has elapsed
    // before adding another.  Purging here, rather than on a timer, keeps the
    // purge on the same path as the growth it bounds.
    purge_closed_connections();

    conn.conn_id = next_conn_id_++;
    conn.closed_at = 0;
    const uint64_t conn_id = conn.conn_id;
    connections_.push_back(std::move(conn));
    return conn_id;
}

Connection*
ComponentState::connection_by_id(uint64_t conn_id)
{
    if (conn_id == 0)
        return nullptr;
    for (Connection& conn : connections_) {
        if (conn.conn_id == conn_id)
            return &conn;
    }
    return nullptr;
}

const Connection*
ComponentState::connection_by_id(uint64_t conn_id) const
{
    if (conn_id == 0)
        return nullptr;
    for (const Connection& conn : connections_) {
        if (conn.conn_id == conn_id)
            return &conn;
    }
    return nullptr;
}

Connection*
ComponentState::find_open_connection(const Peer& peer)
{
    for (Connection& conn : connections_) {
        if (conn.state != ConnectionState::closed && conn.peer == peer)
            return &conn;
    }
    return nullptr;
}

void
ComponentState::remove_connection(uint64_t conn_id)
{
    Connection* conn = connection_by_id(conn_id);
    if (!conn)
        return;

    // Only a connection that identified itself as a node earns the retention
    // window, which exists so a handle an owner still holds stays valid across
    // teardown.  Everything else -- a client, or a connection that never got a
    // usable hello -- is reclaimed at once, so unidentified peers cannot
    // accumulate in the table.
    const bool erase_now =
        conn->type != ConnectionType::node || closed_retention_seconds_ <= 0;

    conn->state = ConnectionState::closed;
    conn->closed_at = dqvn::now();

    if (erase_now) {
        const std::size_t idx =
            static_cast<std::size_t>(conn - connections_.data());
        connections_.erase(connections_.begin()
                           + static_cast<std::ptrdiff_t>(idx));
        Log::debug() << "connection id " << conn_id
                     << ": erased from state tracking";
    } else {
        Log::debug() << "connection id " << conn_id
                     << ": closed, retained for " << closed_retention_seconds_
                     << "s";
    }

    purge_closed_connections();
}

void
ComponentState::purge_closed_connections()
{
    if (connections_.empty())
        return;

    const int64_t now = dqvn::now();
    const int retention = closed_retention_seconds_;

    const auto end = std::remove_if(
        connections_.begin(), connections_.end(),
        [&](const Connection& conn) {
            if (conn.state != ConnectionState::closed)
                return false;
            // Retain only connections that identified as nodes; a client or an
            // unidentified connection is reclaimed as soon as it is closed.
            if (conn.type != ConnectionType::node)
                return true;
            if (retention <= 0)
                return true;
            // A closed entry with no close time has no window to wait out.
            return conn.closed_at == 0 || now - conn.closed_at >= retention;
        });
    connections_.erase(end, connections_.end());
}

void
ComponentState::set_closed_retention_seconds(int seconds)
{
    closed_retention_seconds_ = seconds;
}

int
ComponentState::closed_retention_seconds() const
{
    return closed_retention_seconds_;
}

const std::string& ComponentState::comment() const
{
    return comment_;
}

void ComponentState::set_comment(const std::string& comment)
{
    comment_ = comment;
}

const std::string& ComponentState::network() const
{
    return network_;
}

void ComponentState::set_network(const std::string& network)
{
    network_ = network;
}

MessageHistory& ComponentState::message_history()
{
    return message_history_;
}

const MessageHistory& ComponentState::message_history() const
{
    return message_history_;
}

void ComponentState::set_message_history_limits(int num_message_ids_tracked,
                                                int num_nonces_tracked)
{
    message_history_.set_limits(num_message_ids_tracked, num_nonces_tracked);
}

} // namespace dqvn
