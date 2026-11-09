// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// UNTESTED: this implementation is only built by the wsl build (mingw64
// cross-compiler) for Windows-native targets, which the Linux dev environment
// and CI never do; its methods are not verified by the unit tests.

#include "WindowsPlatform.h"

#include "PublicIpAddress.h"

#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <functional>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
// winsock2.h must precede windows.h, which otherwise pulls in the older
// winsock.h and conflicts on the shared type names.
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>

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
        // The dqvn-specific override applies to every platform, so a caller
        // that sets it gets the same location on Windows as elsewhere.
        const std::string override_dir = config_directory_override();
        if (!override_dir.empty())
            return override_dir;
        // Roaming per-user application data.  %APPDATA% is set by the shell to
        // C:\Users\<name>\AppData\Roaming.  (SHGetKnownFolderPath with
        // FOLDERID_RoamingAppData is the API equivalent, but it needs the
        // Shell32 import; the env var is sufficient here.)
        const char* appdata = std::getenv("APPDATA");
        if (appdata == nullptr)
            throw std::runtime_error("WindowsPlatform::config_directory: APPDATA is not set");
        return (std::filesystem::path(appdata) / "dqvn").string();
    }

    // Windows access is governed by the access control list a new directory
    // inherits from its parent, not by POSIX mode bits, so there is no 0755
    // equivalent to set.  std::filesystem::create_directories creates each
    // missing component and leaves existing ones (and their ACLs) alone.
    void
    WindowsPlatform::create_directories(const std::string& dir) const
    {
        if (dir.empty())
            throw std::runtime_error("WindowsPlatform::create_directories: empty path");

        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(dir), ec);
        if (ec) {
            throw std::runtime_error("WindowsPlatform::create_directories: cannot create "
                                     + dir + ": " + ec.message());
        }
    }

    // Write to a temporary in the destination directory, flush it, and replace
    // the destination with MoveFileExA(MOVEFILE_REPLACE_EXISTING).  On NTFS that
    // replacement is atomic, so a reader sees the complete old file or the
    // complete new one and a failure before the replace leaves the old file
    // untouched.  The new file inherits the directory's ACL.
    void
    WindowsPlatform::write_file_atomic(const std::string& path,
                                       const std::string& text) const
    {
        const std::filesystem::path target(path);
        const std::filesystem::path parent = target.parent_path();
        if (!parent.empty())
            create_directories(parent.string());

        const std::string directory =
            parent.empty() ? std::string(".") : parent.string();

        // GetTempFileNameA creates a uniquely named zero-byte file in the
        // destination directory.  The name need not be secret; the destination
        // and its ACL are what matter.  A three-character prefix is used
        // because that is all the API documents.
        char temp_name[MAX_PATH + 1] = {0};
        if (::GetTempFileNameA(directory.c_str(), "dqv", 0, temp_name) == 0) {
            throw std::runtime_error(
                "WindowsPlatform::write_file_atomic: GetTempFileNameA failed in "
                + directory + ": error "
                + std::to_string(static_cast<unsigned long>(::GetLastError())));
        }

        const HANDLE handle = ::CreateFileA(temp_name, GENERIC_WRITE, 0, nullptr,
                                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                            nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const DWORD open_error = ::GetLastError();
            ::DeleteFileA(temp_name);
            throw std::runtime_error(
                "WindowsPlatform::write_file_atomic: cannot open temporary file in "
                + directory + ": error "
                + std::to_string(static_cast<unsigned long>(open_error)));
        }

        bool written = true;
        std::size_t offset = 0;
        while (written && offset < text.size()) {
            const DWORD chunk = static_cast<DWORD>(
                std::min<std::size_t>(text.size() - offset,
                                      static_cast<std::size_t>(1) << 30));
            DWORD count = 0;
            if (!::WriteFile(handle, text.data() + offset, chunk, &count, nullptr)
                || count == 0) {
                written = false;
            } else {
                offset += count;
            }
        }
        if (written && !::FlushFileBuffers(handle))
            written = false;
        const DWORD write_error = written ? 0 : ::GetLastError();
        ::CloseHandle(handle);
        if (!written) {
            ::DeleteFileA(temp_name);
            throw std::runtime_error(
                "WindowsPlatform::write_file_atomic: cannot write temporary file in "
                + directory + ": error "
                + std::to_string(static_cast<unsigned long>(write_error)));
        }

        if (::MoveFileExA(temp_name, path.c_str(),
                          MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
            const DWORD move_error = ::GetLastError();
            ::DeleteFileA(temp_name);
            throw std::runtime_error(
                "WindowsPlatform::write_file_atomic: cannot replace " + path
                + ": error "
                + std::to_string(static_cast<unsigned long>(move_error)));
        }
    }

    bool
    WindowsPlatform::make_file_private(const std::string&) const
    {
        // FIXME TODO
        // Windows has no per-file mode bits to set; access is governed by the
        // ACL the file inherited from its directory.  There is nothing to
        // tighten, so this reports success without changing anything.
        return true;
    }

    bool
    WindowsPlatform::file_is_private(const std::string&) const
    {
        // FIXME TODO
        // Windows has no per-file mode bits; access is governed by the ACL the
        // file inherited from its directory.  Report the file as private so a
        // caller does not try to tighten a mode that does not exist.
        return true;
    }

    bool
    WindowsPlatform::is_root() const
    {
        // FIXME TODO
        // An administrator token does not bypass file permissions the way POSIX
        // root does, so there is no privileged-bypass case to report.
        return false;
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

    namespace
    {
        // Every unicast IP address configured on the host's interfaces, as
        // text in the form accepted by boost::asio::ip::make_address.  Uses
        // GetAdaptersAddresses(), the Windows analog of getifaddrs().  Throws
        // std::runtime_error if the enumeration fails.
        std::vector<std::string>
        interface_addresses()
        {
            std::vector<std::string> addresses;

            const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                GAA_FLAG_SKIP_DNS_SERVER;
            ULONG size = 0;
            const ULONG needed =
                ::GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &size);
            if (needed == ERROR_NO_DATA)
                return addresses;           // no interfaces at all
            if (needed != ERROR_BUFFER_OVERFLOW) {
                throw std::runtime_error(
                    "WindowsPlatform::public_ip_addresses: GetAdaptersAddresses failed: error " +
                    std::to_string(static_cast<unsigned long>(needed)));
            }

            std::vector<unsigned char> buffer(size);
            const ULONG got = ::GetAdaptersAddresses(
                AF_UNSPEC, flags, nullptr,
                reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
            if (got != ERROR_SUCCESS) {
                throw std::runtime_error(
                    "WindowsPlatform::public_ip_addresses: GetAdaptersAddresses failed: error " +
                    std::to_string(static_cast<unsigned long>(got)));
            }

            for (const IP_ADAPTER_ADDRESSES* adapter =
                     reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());
                 adapter != nullptr; adapter = adapter->Next) {
                for (const IP_ADAPTER_UNICAST_ADDRESS* unicast =
                         adapter->FirstUnicastAddress;
                     unicast != nullptr; unicast = unicast->Next) {
                    const SOCKADDR* sa = unicast->Address.lpSockaddr;
                    if (sa->sa_family == AF_INET) {
                        const auto* sin =
                            reinterpret_cast<const struct sockaddr_in*>(sa);
                        char buf[INET_ADDRSTRLEN];
                        if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr)
                            addresses.push_back(buf);
                    } else if (sa->sa_family == AF_INET6) {
                        const auto* sin6 =
                            reinterpret_cast<const struct sockaddr_in6*>(sa);
                        char buf[INET6_ADDRSTRLEN];
                        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr)
                            addresses.push_back(buf);
                    }
                }
            }
            return addresses;
        }
    }

    std::vector<std::string>
    WindowsPlatform::public_ip_addresses() const
    {
        return public_addresses_from(interface_addresses());
    }

    // The Winsock ::getaddrinfo(), unlike its POSIX twin, requires Winsock to
    // have been initialized first.  WSAStartup is reference-counted, so
    // calling it again is harmless; WSACleanup is deliberately never called
    // because the process may resolve again later and a cleanup concurrent
    // with another caller's socket use would be racy.  The rest mirrors the
    // POSIX implementation: AF_UNSPEC for both A and AAAA records, NULL
    // service so only the host is resolved, and SOCK_STREAM so the result is
    // one entry per address rather than one per (protocol, address) pair.
    std::vector<boost::asio::ip::address>
    WindowsPlatform::resolve_dns(const std::string& hostname) const
    {
        WSADATA data;
        const int startup = ::WSAStartup(MAKEWORD(2, 2), &data);
        if (startup != 0) {
            throw std::runtime_error(
                "WindowsPlatform::resolve_dns: WSAStartup failed: error " +
                std::to_string(static_cast<unsigned long>(startup)));
        }

        struct addrinfo hints;
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;        // A and AAAA records
        hints.ai_socktype = SOCK_STREAM;    // one entry per address

        struct addrinfo* list = nullptr;
        const int rc = ::getaddrinfo(hostname.c_str(), nullptr, &hints, &list);
        if (rc != 0) {
            throw std::runtime_error(
                "WindowsPlatform::resolve_dns: getaddrinfo(\"" + hostname +
                "\") failed: " + std::string(::gai_strerror(rc)));
        }

        std::vector<boost::asio::ip::address> addresses;
        for (const struct addrinfo* ai = list; ai != nullptr; ai = ai->ai_next) {
            if (ai->ai_family == AF_INET) {
                const auto* sin =
                    reinterpret_cast<const struct sockaddr_in*>(ai->ai_addr);
                boost::asio::ip::address_v4::bytes_type bytes;
                std::memcpy(bytes.data(), &sin->sin_addr, bytes.size());
                addresses.push_back(boost::asio::ip::address_v4(bytes));
            } else if (ai->ai_family == AF_INET6) {
                const auto* sin6 =
                    reinterpret_cast<const struct sockaddr_in6*>(ai->ai_addr);
                boost::asio::ip::address_v6::bytes_type bytes;
                std::memcpy(bytes.data(), &sin6->sin6_addr, bytes.size());
                addresses.push_back(
                    boost::asio::ip::address_v6(bytes, sin6->sin6_scope_id));
            }
        }
        ::freeaddrinfo(list);
        return addresses;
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

    // Windows has no equivalent of SIGUSR1.  The C runtime's signal() supports
    // only SIGINT, SIGILL, SIGFPE, SIGSEGV, SIGTERM, and SIGABRT (plus the
    // console-related SIGBREAK), and none of those can be raised by another
    // process as a user-defined notification.  Boost.Asio's signal_set is
    // built on that same signal() on Windows, so it cannot watch SIGUSR1
    // either.  The trigger therefore needs a native mechanism; the plan is a
    // named event object plus a waiting thread:
    //
    //   * At install time, create an auto-reset event with CreateEventA(),
    //     named "Local\dqvn-node-dump".  The Local\ namespace is per logon
    //     session, which is where an interactive operator runs the node; a
    //     future Windows service running in session 0 would need "Global\".
    //     Several nodes may run on one host, so the name should carry the
    //     process id, or the node should record the event name beside its
    //     configuration so the trigger side can find it.
    //   * Wait on the event with RegisterWaitForSingleObject() (or a dedicated
    //     thread blocked in WaitForSingleObject()) and, when it is signalled,
    //     post `handler` to the io_context with boost::asio::post(), so the
    //     dump runs on an io thread exactly as the POSIX implementation does.
    //   * The returned DiagnosticTrigger owns the event handle and the wait
    //     registration; its destructor unregisters the wait and closes the
    //     handle.
    //   * The trigger side -- a `dqvn-node --dump` mode or a small helper --
    //     calls OpenEventA(EVENT_MODIFY_STATE, FALSE, name) and SetEvent().
    //
    // This works for the daemonized node: daemonize() relaunches the process
    // with DETACHED_PROCESS, which has no console, but named kernel objects are
    // unaffected by that.  Console control events are not an option for the
    // same reason: GenerateConsoleCtrlEvent() cannot reach a process that has
    // no console.
    std::unique_ptr<DiagnosticTrigger>
    WindowsPlatform::install_diagnostic_trigger(boost::asio::io_context&,
                                                std::function<void()>) const
    {
        throw std::runtime_error(
            "WindowsPlatform::install_diagnostic_trigger: not implemented on Windows: "
            "there is no user-defined signal.  See the comment above for the planned "
            "named-event design.");
    }
}
