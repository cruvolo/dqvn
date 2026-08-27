// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#ifndef DQVN_NODE_NODESTATE_H
#define DQVN_NODE_NODESTATE_H

#include <ComponentState.h>

namespace dqvn::node
{

    class NodeState : public ComponentState
    {
    public:
        using ComponentState::ComponentState;
        // TODO: node-specific fields (listenAddr, port, advertise addresses, etc.)
    };

} // namespace dqvn::node

#endif