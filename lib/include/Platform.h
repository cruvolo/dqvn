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
    // differ per OS (hostnames, process IDs, paths, ...) are declared here and
    // implemented by the per-OS subclass that Platform::instance() selects at
    // compile time.
    //
    // All methods are stubs for now: the hierarchy exists to establish the
    // abstraction before real implementations are needed.  Each method's doc
    // comment notes the OS calls the real implementation will use.
    class Platform
    {
    public:
        virtual ~Platform() = default;

        // Name of the compile-time operating system: "linux", "macos", or
        // "windows".  Used in log lines and user-visible strings.
        virtual std::string os_name() const = 0;

        // Local hostname, used for node identity and logging.  Real
        // implementations use ::gethostname() on POSIX and ::GetComputerNameA()
        // on Windows.
        virtual std::string hostname() const = 0;

        // Process ID of the calling process, used to disambiguate log and temp
        // file names.  Real implementations use ::getpid() on POSIX and
        // ::GetCurrentProcessId() on Windows.
        virtual int64_t pid() const = 0;

        // The platform for the compile-time operating system.  This is the
        // only place the platform #ifdefs live; see Platform.cpp.
        static Platform& instance();
    };
}

#endif
