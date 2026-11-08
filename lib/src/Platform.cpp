// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Platform.h"

#include "LinuxPlatform.h"
#include "MacOSPlatform.h"
#include "WindowsPlatform.h"

namespace dqvn
{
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
