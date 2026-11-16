// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Platform.h"

#include "LinuxPlatform.h"
#include "MacOSPlatform.h"
#include "WindowsPlatform.h"

#include <cstdlib>
#include <filesystem>
#include <string>

namespace dqvn
{
    std::string
    Platform::config_directory_override()
    {
        // $DQVN_CONFIG_HOME names the parent of the dqvn directory, the same
        // shape $XDG_CONFIG_HOME has on Linux.  As with the XDG variable, an
        // empty value counts as unset rather than naming the current directory,
        // which would put dqvn's state in the working directory.
        const char* home = std::getenv("DQVN_CONFIG_HOME");
        if (home == nullptr || *home == '\0')
            return std::string();
        return (std::filesystem::path(home) / "dqvn").string();
    }

    int64_t
    Platform::self_pid()
    {
        // The instance's own pid, reached through the singleton: a default
        // argument is evaluated where the function is called, and that context
        // has no object for a member function call (see the declaration).
        return instance().pid();
    }

    Platform&
    Platform::instance()
    {
        // Select the implementation for the compile-time operating system.
        // All three child headers are included above so the concrete types are
        // complete here; that is why the child headers must stay free of
        // OS-specific includes.  These #ifdefs are the only ones in the
        // platform hierarchy: the build selects the matching .cpp for the
        // current OS (see lib/src/Makefile).  The wsl build runs on Linux but
        // targets native win64 with the mingw64 cross-compiler, which defines
        // _WIN32, so WindowsPlatform is selected there too.
#ifdef __linux__
        static LinuxPlatform platform;
#elif defined(__APPLE__)
        static MacOSPlatform platform;
#elif defined(_WIN32)
        static WindowsPlatform platform;
#else
# error "Platform::instance: unsupported compile-time operating system"
#endif
        return platform;
    }
}
