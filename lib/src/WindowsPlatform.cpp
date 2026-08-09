// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "WindowsPlatform.h"

namespace dqvn
{
    std::string
    WindowsPlatform::os_name() const
    {
        return "windows";
    }

    // Stub: returns a placeholder until the real ::GetComputerNameA() call is
    // wired up.
    std::string
    WindowsPlatform::hostname() const
    {
        return "localhost";
    }

    // Stub: returns a placeholder until the real ::GetCurrentProcessId() call
    // is wired up.
    int64_t
    WindowsPlatform::pid() const
    {
        return 0;
    }
}
