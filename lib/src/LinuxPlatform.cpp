// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "LinuxPlatform.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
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

    std::string
    LinuxPlatform::config_directory() const
    {
        // XDG Base Directory Specification: $XDG_CONFIG_HOME/dqvn, falling back
        // to $HOME/.config/dqvn.
        const char* xdg = std::getenv("XDG_CONFIG_HOME");
        if (xdg != nullptr && *xdg != '\0') {
            return (std::filesystem::path(xdg) / "dqvn").string();
        }
        const char* home = std::getenv("HOME");
        if (home == nullptr)
            throw std::runtime_error("LinuxPlatform::config_directory: neither XDG_CONFIG_HOME nor HOME is set");
        return (std::filesystem::path(home) / ".config" / "dqvn").string();
    }
}
