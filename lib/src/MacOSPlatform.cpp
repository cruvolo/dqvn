// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// UNTESTED: this implementation is only built on macOS, which the Linux dev
// environment and CI never do; its methods are not verified by the unit tests.

#include "MacOSPlatform.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <unistd.h>

namespace dqvn
{
    std::string
    MacOSPlatform::os_name() const
    {
        return "macos";
    }

    std::string
    MacOSPlatform::hostname() const
    {
        char buf[256];
        if (::gethostname(buf, sizeof(buf)) != 0) {
            throw std::runtime_error("MacOSPlatform::hostname: gethostname failed: " +
                                     std::string(std::strerror(errno)));
        }
        buf[sizeof(buf) - 1] = '\0';        // gethostname may not NUL-terminate on truncation
        return std::string(buf);
    }

    int64_t
    MacOSPlatform::pid() const
    {
        return static_cast<int64_t>(::getpid());
    }

    std::string
    MacOSPlatform::config_directory() const
    {
        // Apple's convention for per-user application data.
        const char* home = std::getenv("HOME");
        if (home == nullptr)
            throw std::runtime_error("MacOSPlatform::config_directory: HOME is not set");
        return (std::filesystem::path(home) / "Library" / "Application Support" / "dqvn").string();
    }
}
