// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#ifndef DQVN_CLIENT_CLIENTSTATE_H
#define DQVN_CLIENT_CLIENTSTATE_H

#include <ComponentState.h>

namespace dqvn::client
{

    class ClientState : public ComponentState
    {
    public:
        using ComponentState::ComponentState;
        // TODO: client-specific fields
    };

} // namespace dqvn::client

#endif
