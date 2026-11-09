// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "LinuxPlatform.h"

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <ctime>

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
        // The dqvn-specific override wins over every per-OS convention.
        const std::string override_dir = config_directory_override();
        if (!override_dir.empty())
            return override_dir;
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

    // ::strptime returns a pointer just past the last converted character, or
    // NULL on the first mismatch (including an out-of-range field value, which
    // POSIX requires to fail the whole parse).  Both glibc and macOS libc
    // provide it, but the macOS version is broken.
    size_t
    LinuxPlatform::strptime(const std::string& input,
                            const std::string& format,
                            struct tm& result) const
    {
        char* end = ::strptime(input.c_str(), format.c_str(), &result);
        if (end == nullptr)
            return 0;
        return static_cast<size_t>(end - input.c_str());
    }
}
