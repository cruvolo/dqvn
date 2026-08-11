// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// UNTESTED: this implementation is only built on macOS, which the Linux dev
// environment and CI never do; its methods are not verified by the unit tests.

#include "MacOSPlatform.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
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

    // macOS ships POSIX strptime(3) in libc, so this matches the Linux
    // implementation exactly.
    size_t
    MacOSPlatform::strptime(const std::string& input,
                            const std::string& format,
                            struct tm& result) const
    {
        char* end = ::strptime(input.c_str(), format.c_str(), &result);
        if (end == nullptr)
            return 0;
        return static_cast<size_t>(end - input.c_str());
    }

    // macOS libc provides the BSD timegm() extension, so this matches the
    // Linux implementation exactly.
    time_t
    MacOSPlatform::timegm(struct tm& tm) const
    {
        return ::timegm(&tm);
    }

    // macOS ships POSIX gmtime_r(3), so this matches the Linux implementation
    // exactly.
    bool
    MacOSPlatform::gmtime(int64_t timestamp, struct tm& result) const
    {
        // time_t is 64-bit (static_assert in Platform.h), so this cannot narrow.
        const time_t t = static_cast<time_t>(timestamp);
        return ::gmtime_r(&t, &result) != nullptr;
    }
}
