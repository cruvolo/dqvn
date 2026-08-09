// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "LinuxPlatform.h"

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>
#include <unistd.h>

namespace dqvn
{
    // This is the platform implementation exercised by CI and the unit tests.
    std::string
    LinuxPlatform::os_name() const
    {
        return "linux";
    }

    std::string
    LinuxPlatform::hostname() const
    {
        char buf[256];
        if (::gethostname(buf, sizeof(buf)) != 0) {
            throw std::runtime_error("LinuxPlatform::hostname: gethostname failed: " +
                                     std::string(std::strerror(errno)));
        }
        buf[sizeof(buf) - 1] = '\0';        // gethostname may not NUL-terminate on truncation
        return std::string(buf);
    }

    int64_t
    LinuxPlatform::pid() const
    {
        return static_cast<int64_t>(::getpid());
    }
}
