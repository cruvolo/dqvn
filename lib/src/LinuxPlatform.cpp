// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "LinuxPlatform.h"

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

    size_t
    LinuxPlatform::strptime(const std::string& input,
                            const std::string& format,
                            struct tm& result) const
    {
        // ::strptime returns a pointer just past the last converted character,
        // or NULL on the first mismatch (including an out-of-range field value,
        // which POSIX requires to fail the whole parse).
        char* end = ::strptime(input.c_str(), format.c_str(), &result);
        if (end == nullptr)
            return 0;
        return static_cast<size_t>(end - input.c_str());
    }

    // The BSD-origin timegm() extension is provided by glibc: like mktime()
    // but computed in UTC, never consulting the local timezone.  It normalizes
    // out-of-range fields, fills in tm_wday/tm_yday, and returns (time_t)-1 on
    // overflow.
    time_t
    LinuxPlatform::timegm(struct tm& tm) const
    {
        return ::timegm(&tm);
    }

    // ::gmtime_r fills in the struct tm in UTC, including tm_wday/tm_yday, and
    // returns NULL if the timestamp is outside the representable range.  It
    // keeps its result in the caller's buffer, so it is thread-safe.
    bool
    LinuxPlatform::gmtime(int64_t timestamp, struct tm& result) const
    {
        // time_t is 64-bit (static_assert in Platform.h), so this cannot narrow.
        const time_t t = static_cast<time_t>(timestamp);
        return ::gmtime_r(&t, &result) != nullptr;
    }
}
