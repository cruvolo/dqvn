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
#include <fcntl.h>
#include <sys/stat.h>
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

    // Classic double-fork daemonization, the same POSIX recipe as the Linux
    // implementation: fork and have the parent exit, setsid() to leave the
    // controlling terminal, fork again so the daemon cannot reacquire a
    // controlling terminal, chdir("/"), clear the umask, and close every file
    // descriptor (reopening the standard streams on /dev/null).  macOS ships
    // all of these in libc, so nothing here is Linux-specific.
    void
    MacOSPlatform::daemonize() const
    {
        const pid_t pid = ::fork();
        if (pid < 0)
            throw std::runtime_error("MacOSPlatform::daemonize: first fork failed: " +
                                     std::string(std::strerror(errno)));
        if (pid > 0)
            ::_exit(EXIT_SUCCESS);          // the invoking process is done

        if (::setsid() < 0)
            throw std::runtime_error("MacOSPlatform::daemonize: setsid failed: " +
                                     std::string(std::strerror(errno)));

        const pid_t pid2 = ::fork();
        if (pid2 < 0)
            throw std::runtime_error("MacOSPlatform::daemonize: second fork failed: " +
                                     std::string(std::strerror(errno)));
        if (pid2 > 0)
            ::_exit(EXIT_SUCCESS);          // the session leader is done

        if (::chdir("/") != 0)
            throw std::runtime_error("MacOSPlatform::daemonize: chdir(/) failed: " +
                                     std::string(std::strerror(errno)));

        // Inheriting the caller's umask would give the daemon unpredictable
        // file modes; clear it so the daemon's own mode arguments apply.
        ::umask(0);

        // Close every inherited descriptor.  sysconf(_SC_OPEN_MAX) reports the
        // current soft limit; cap the scan at a large-but-sane bound so a
        // pathological limit cannot turn startup into a near-endless loop.
        long maxfd = ::sysconf(_SC_OPEN_MAX);
        if (maxfd < 0)
            maxfd = 1024;                   // sysconf failed; close a sane range
        if (maxfd > (1L << 20))
            maxfd = (1L << 20);
        for (long fd = 0; fd < maxfd; ++fd)
            ::close(static_cast<int>(fd));

        // Reopen the standard streams on /dev/null: closing fds 0, 1, and 2
        // outright would let the next open() land on a stream, so give the
        // daemon explicit /dev/null streams instead.
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull < 0)
            throw std::runtime_error("MacOSPlatform::daemonize: open(/dev/null) failed: " +
                                     std::string(std::strerror(errno)));
        ::dup2(devnull, STDIN_FILENO);
        ::dup2(devnull, STDOUT_FILENO);
        ::dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO)
            ::close(devnull);
    }
}
