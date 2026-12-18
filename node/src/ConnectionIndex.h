// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#ifndef DQVN_NODE_CONNECTIONINDEX_H
#define DQVN_NODE_CONNECTIONINDEX_H

#include <Message.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <utility>

namespace dqvn::node
{

// A handle to one established connection, resolved from the component id its
// hello established.  Invoking it sends one message to that connection's peer.
// An empty handle means no established connection reaches the id: absence is
// an ordinary result of a lookup on the read path, never an error.  The caller
// answers a source-routed frame it cannot route with ERR_ROUTE_UNAVAIL (T47c)
// or logs the failure (T47d).
//
// The message is expected to be prepared for its next hop already (ttl
// decremented, seenBy extended, the sending component popped from the head of
// the route); a handle only delivers it.
using ConnectionHandle = std::function<void(const Message& msg)>;

// Index from the component id a connection's hello established to the handle
// that sends on that connection (T47a, gh issue #59).  The node keeps one on
// each half of its connections: TcpServer indexes the connections it accepted
// (nodes and clients alike), and NodeNodeConnectionManager indexes the ones it
// dialed.  Source-route forwarding and the final hop to a client then take the
// one connection to the next id instead of flooding every connection.
//
// The index records the connection id that owns each entry, so a close removes
// exactly the entry the closing connection put there.  Without it, an older
// connection of a duplicate id closing after a newer one had replaced it would
// erase the newer connection's entry.  An empty id or an empty handle indexes
// nothing: a connection whose peer has not identified itself must never be a
// forwarding target.
//
// Not thread-safe, like the connection tables it mirrors: every method runs on
// the node's io_context thread.
class ConnectionIndex
{
public:
    // Record `handle` under the component id `id` for the connection
    // `conn_id`.  An empty `id` or an empty `handle` indexes nothing and drops
    // an entry the same connection already had.  The same connection announcing
    // another id gives up its old entry, and a second connection announcing an
    // id already indexed replaces that connection's entry.
    void insert(const std::string& id,
                uint64_t conn_id,
                ConnectionHandle handle)
    {
        if (id.empty() || !handle) {
            erase(conn_id);
            return;
        }

        // A connection announces one id.  Drop whatever it announced before.
        const auto conn_it = by_conn_.find(conn_id);
        if (conn_it != by_conn_.end()) {
            if (conn_it->second == id) {
                const auto entry = by_id_.find(id);
                if (entry != by_id_.end()) {
                    entry->second.handle = std::move(handle);
                    return;
                }
            }
            by_id_.erase(conn_it->second);
            by_conn_.erase(conn_it);
        }

        // An id is reached by one connection.  A second established connection
        // presenting it (duplicate-id resolution has not closed the older one
        // yet) takes the entry over.
        const auto id_it = by_id_.find(id);
        if (id_it != by_id_.end()) {
            by_conn_.erase(id_it->second.conn_id);
            by_id_.erase(id_it);
        }

        by_id_.emplace(id, Entry{conn_id, std::move(handle)});
        by_conn_.emplace(conn_id, id);
    }

    // Drop the entry the connection `conn_id` recorded, returning the id it was
    // indexed under, or an empty string when the connection had no entry (it
    // never identified itself, or a newer connection has already taken over
    // its id).
    std::string erase(uint64_t conn_id)
    {
        const auto conn_it = by_conn_.find(conn_id);
        if (conn_it == by_conn_.end())
            return std::string();

        const std::string id = conn_it->second;
        by_conn_.erase(conn_it);

        const auto id_it = by_id_.find(id);
        if (id_it != by_id_.end() && id_it->second.conn_id == conn_id) {
            by_id_.erase(id_it);
            return id;
        }
        return std::string();
    }

    // The handle for `id`, or an empty handle when no established connection is
    // indexed under it.  Never throws.
    ConnectionHandle find(const std::string& id) const
    {
        const auto it = by_id_.find(id);
        if (it == by_id_.end())
            return ConnectionHandle();
        return it->second.handle;
    }

    // The handle for the connection `conn_id`, or an empty handle when that
    // connection is not established or was never indexed under an id.  This is
    // the lookup for a reply that is sent later than the frame it answers (a
    // queued qsoSubmission_v1 acknowledged after its callsign key arrives, T44):
    // it resolves only the connection the frame arrived on, never a newer one
    // that happens to present the same id.
    ConnectionHandle find_by_conn(uint64_t conn_id) const
    {
        const auto conn_it = by_conn_.find(conn_id);
        if (conn_it == by_conn_.end())
            return ConnectionHandle();
        const auto id_it = by_id_.find(conn_it->second);
        if (id_it == by_id_.end() || id_it->second.conn_id != conn_id)
            return ConnectionHandle();
        return id_it->second.handle;
    }

    // The number of indexed connections.
    std::size_t size() const
    {
        return by_id_.size();
    }

    // Whether no connection is indexed.
    bool empty() const
    {
        return by_id_.empty();
    }

private:
    struct Entry
    {
        uint64_t conn_id = 0;
        ConnectionHandle handle;
    };

    // id -> the connection that reaches it.
    std::map<std::string, Entry> by_id_;

    // connection id -> the id it is indexed under, so a close erases by the
    // connection and not by an id a newer connection may now own.
    std::map<uint64_t, std::string> by_conn_;
};

} // namespace dqvn::node

#endif // DQVN_NODE_CONNECTIONINDEX_H