// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// UNTESTED: this implementation is only built on macOS, which the Linux dev
// environment and CI never do; its methods are not verified by the unit tests.

#include "MacOSPlatform.h"

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>

namespace dqvn
{
    std::string
    MacOSPlatform::os_name() const
    {
        return "macos";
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
