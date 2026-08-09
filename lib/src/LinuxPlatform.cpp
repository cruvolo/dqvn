// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "LinuxPlatform.h"

namespace dqvn
{
    std::string
    LinuxPlatform::os_name() const
    {
        return "linux";
    }

    // Stub: returns a placeholder until the real ::gethostname() call is
    // wired up.
    std::string
    LinuxPlatform::hostname() const
    {
        return "localhost";
    }

    // Stub: returns a placeholder until the real ::getpid() call is wired up.
    int64_t
    LinuxPlatform::pid() const
    {
        return 0;
    }
}
