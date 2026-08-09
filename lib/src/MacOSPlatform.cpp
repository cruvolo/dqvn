// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "MacOSPlatform.h"

namespace dqvn
{
    std::string
    MacOSPlatform::os_name() const
    {
        return "macos";
    }

    // Stub: returns a placeholder until the real ::gethostname() call is
    // wired up.
    std::string
    MacOSPlatform::hostname() const
    {
        return "localhost";
    }

    // Stub: returns a placeholder until the real ::getpid() call is wired up.
    int64_t
    MacOSPlatform::pid() const
    {
        return 0;
    }
}
