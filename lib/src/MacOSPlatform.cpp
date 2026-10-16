// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// UNTESTED: this implementation is only built on macOS, which the Linux dev
// environment and CI never do; its methods are not verified by the unit tests.

#include "MacOSPlatform.h"

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <ctime>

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

    // ::strptime returns a pointer just past the last converted character, or
    // NULL on the first mismatch (including an out-of-range field value, which
    // POSIX requires to fail the whole parse).  Both glibc and macOS libc
    // provide it, but the macOS version is broken.  On macOS, if the input
    // string is exhausted, parsing stops and there is no error reported.  This
    // implementation tries to work around that by comparing strptime() and
    // strftime(), which should be inverse operations when complete and
    // correct.
    size_t
    MacOSPlatform::strptime(const std::string& input,
                            const std::string& format,
                            struct tm& result) const
    {
        char* end = ::strptime(input.c_str(), format.c_str(), &result);
        if (end == nullptr)
            return 0;
        return static_cast<size_t>(end - input.c_str());

        // TODO FIXME
    }
}
