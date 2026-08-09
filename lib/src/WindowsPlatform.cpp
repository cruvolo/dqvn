// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// UNTESTED: this implementation is only built by the wsl build (mingw64
// cross-compiler) for Windows-native targets, which the Linux dev environment
// and CI never do; its methods are not verified by the unit tests.

#include "WindowsPlatform.h"

#include <stdexcept>
#include <string>
#include <windows.h>

namespace dqvn
{
    std::string
    WindowsPlatform::os_name() const
    {
        return "windows";
    }

    std::string
    WindowsPlatform::hostname() const
    {
        char buf[MAX_COMPUTERNAME_LENGTH + 1];
        DWORD size = static_cast<DWORD>(sizeof(buf));
        if (::GetComputerNameA(buf, &size) == 0) {
            throw std::runtime_error("WindowsPlatform::hostname: GetComputerNameA failed: error " +
                                     std::to_string(static_cast<unsigned long>(::GetLastError())));
        }
        // On success size is the name length in chars, excluding the NUL.
        return std::string(buf, size);
    }

    int64_t
    WindowsPlatform::pid() const
    {
        return static_cast<int64_t>(::GetCurrentProcessId());
    }
}
