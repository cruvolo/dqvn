// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_PLATFORM_H
#define DQVN_PLATFORM_H

#include <cstdint>
#include <string>

namespace dqvn
{
    // Abstract base for the OS-specific platform layer.  The dqvn library is
    // portable across Linux, macOS, and Windows; operations whose details
    // differ per OS (hostnames, process IDs, configuration directories, ...)
    // are declared here and implemented by the per-OS subclass that
    // Platform::instance() selects at compile time.
    //
    // Only the Linux implementation (LinuxPlatform.cpp) is exercised by CI and
    // the unit tests; the macOS and Windows implementations are untested.
    class Platform
    {
    public:
        virtual ~Platform() = default;

        // Name of the compile-time operating system: "linux", "macos", or
        // "windows".  Used in log lines and user-visible strings.
        virtual std::string os_name() const = 0;

        // Local hostname, used for node identity and logging.  Implemented
        // with ::gethostname() on POSIX and ::GetComputerNameA() on Windows.
        // Throws std::runtime_error if the hostname cannot be determined.
        virtual std::string hostname() const = 0;

        // Process ID of the calling process, used to disambiguate log and temp
        // file names.  Implemented with ::getpid() on POSIX and
        // ::GetCurrentProcessId() on Windows.
        virtual int64_t pid() const = 0;

        // Directory for dqvn's local configuration files: $HOME/.config/dqvn
        // on Linux (honoring $XDG_CONFIG_HOME per the XDG Base Directory
        // specification), %APPDATA%\dqvn on Windows, and
        // $HOME/Library/Application Support/dqvn on macOS.  The directory may
        // not exist yet; callers create it as needed.  Throws
        // std::runtime_error if the governing environment variable is not set.
        virtual std::string config_directory() const = 0;

        // The platform for the compile-time operating system.  This is the
        // only place the platform #ifdefs live; see Platform.cpp.
        static Platform& instance();
    };
}

#endif
