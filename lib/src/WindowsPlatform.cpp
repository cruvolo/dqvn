// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// UNTESTED: this implementation is only built by the wsl build (mingw64
// cross-compiler) for Windows-native targets, which the Linux dev environment
// and CI never do; its methods are not verified by the unit tests.

#include "WindowsPlatform.h"

#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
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

    std::string
    WindowsPlatform::config_directory() const
    {
        // Roaming per-user application data.  %APPDATA% is set by the shell to
        // C:\Users\<name>\AppData\Roaming.  (SHGetKnownFolderPath with
        // FOLDERID_RoamingAppData is the API equivalent, but it needs the
        // Shell32 import; the env var is sufficient here.)
        const char* appdata = std::getenv("APPDATA");
        if (appdata == nullptr)
            throw std::runtime_error("WindowsPlatform::config_directory: APPDATA is not set");
        return (std::filesystem::path(appdata) / "dqvn").string();
    }

    // Windows has no POSIX strptime, so this uses the standard-library
    // equivalent, std::get_time().  POSIX strptime behavior is the documented
    // contract; std::get_time is a close but not identical approximation (for
    // example, it does not reliably reject out-of-range field values such as
    // month 13, and it understands fewer of the %-conversions).  The consumed
    // count comes from tellg(), i.e. the get position just past the parsed
    // fields.
    size_t
    WindowsPlatform::strptime(const std::string& input,
                              const std::string& format,
                              struct tm& result) const
    {
        std::istringstream in(input);
        in >> std::get_time(&result, format.c_str());
        if (in.fail())
            return 0;
        const std::streampos pos = in.tellg();
        if (pos == std::streampos(-1))
            return input.size();    // parse succeeded; assume the whole input was consumed
        return static_cast<size_t>(pos);
    }

    // _mkgmtime() is the MSVC equivalent of BSD timegm(): it converts a
    // broken-down UTC time to epoch seconds without consulting the local
    // timezone, and returns (time_t)-1 (setting errno to EINVAL) if the time
    // cannot be represented.  timegm() behavior is the documented contract.
    time_t
    WindowsPlatform::timegm(struct tm& tm) const
    {
        return ::_mkgmtime(&tm);
    }

    // _gmtime64_s() is the MSVC equivalent of POSIX gmtime_r(): it fills in the
    // broken-down UTC time in the caller's buffer, using a 64-bit time_t so
    // dates before 1970 and far in the future are representable.  It returns
    // 0 on success and a nonzero errno_t on failure.  gmtime_r() behavior is
    // the documented contract.
    bool
    WindowsPlatform::gmtime(int64_t timestamp, struct tm& result) const
    {
        const __time64_t t = static_cast<__time64_t>(timestamp);
        return ::_gmtime64_s(&result, &t) == 0;
    }

    // Windows has no fork() or process-session concept, so a background
    // process is a fresh copy of the executable created with DETACHED_PROCESS
    // (no console, no inherited handles).  The DQVN_DAEMONIZED environment
    // variable distinguishes the detached child from the original process:
    // the parent sets it before spawning and the child inherits it, so on the
    // child's re-entry into the program this method is a no-op.  Otherwise the
    // current process spawns the detached child and then terminates itself,
    // because if it simply returned, both processes would run the daemon body.
    void
    WindowsPlatform::daemonize() const
    {
        // If the marker is "1", this process is the detached child the parent
        // spawned: continue as the daemon.
        char marker[16] = {0};
        const DWORD marker_len = ::GetEnvironmentVariableA(
            "DQVN_DAEMONIZED", marker, sizeof(marker));
        if (marker_len == 1 && std::string(marker) == "1")
            return;

        // Mark this environment so the detached child inherits the marker and
        // knows not to daemonize again.
        if (::SetEnvironmentVariableA("DQVN_DAEMONIZED", "1") == 0)
            throw std::runtime_error("WindowsPlatform::daemonize: SetEnvironmentVariableA failed: error " +
                                     std::to_string(static_cast<unsigned long>(::GetLastError())));

        // CreateProcess may write to the command line buffer it is given, so
        // the process's own command line must be copied before use.
        const std::string command_line(::GetCommandLineA());
        std::vector<char> mutable_command_line(command_line.begin(),
                                               command_line.end());
        mutable_command_line.push_back('\0');

        STARTUPINFOA si;
        ::ZeroMemory(&si, sizeof(si));
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi;
        ::ZeroMemory(&pi, sizeof(pi));
        const BOOL spawned = ::CreateProcessA(
            nullptr,                        // application name from the command line
            mutable_command_line.data(),
            nullptr,                        // default process security attributes
            nullptr,                        // default thread security attributes
            FALSE,                          // do not inherit handles
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            nullptr,                        // inherit this environment, incl. the marker
            nullptr,                        // inherit the current directory
            &si,
            &pi);
        if (!spawned) {
            const std::string err =
                std::to_string(static_cast<unsigned long>(::GetLastError()));
            // Undo the marker so a caller that retries starts from a clean
            // environment.
            (void)::SetEnvironmentVariableA("DQVN_DAEMONIZED", nullptr);
            throw std::runtime_error("WindowsPlatform::daemonize: CreateProcess failed: error " + err);
        }
        ::CloseHandle(pi.hThread);
        ::CloseHandle(pi.hProcess);

        // The original process has done its job: terminate it so only the
        // detached child keeps running.  This never returns.
        ::ExitProcess(0);
    }
}
