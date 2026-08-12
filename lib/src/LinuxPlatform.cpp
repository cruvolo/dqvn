// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "LinuxPlatform.h"

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>

namespace dqvn
{
    // This is the platform implementation exercised by CI and the unit tests.
    std::string
    LinuxPlatform::os_name() const
    {
        return "linux";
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
