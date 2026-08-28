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

} // namespace dqvn::node