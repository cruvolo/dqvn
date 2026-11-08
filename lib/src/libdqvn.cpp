// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "libdqvn.h"
#include "libdqvn_version.h"

namespace dqvn
{
    const char*
    library_version()
    {
        return DQVN_LIB_VER_VERSION;
    }

    const char*
    library_build()
    {
        return DQVN_LIB_BUILD;
    }

    const char*
    library_name()
    {
        return DQVN_LIB_VER_COMPONENT;
    }
}
