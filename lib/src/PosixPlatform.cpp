// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "PosixPlatform.h"

#include "PublicIpAddress.h"

#include <boost/asio/signal_set.hpp>

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace dqvn
{
    std::string
    PosixPlatform::hostname() const
    {
        char buf[256];
        if (::gethostname(buf, sizeof(buf)) != 0) {
            throw std::runtime_error("PosixPlatform::hostname: gethostname failed: " +
                                     std::string(std::strerror(errno)));
        }
        buf[sizeof(buf) - 1] = '\0';        // gethostname may not NUL-terminate on truncation
        return std::string(buf);
    }

    int64_t
    PosixPlatform::pid() const
    {
        return static_cast<int64_t>(::getpid());
    }

    // ::strptime returns a pointer just past the last converted character, or
    // NULL on the first mismatch (including an out-of-range field value, which
    // POSIX requires to fail the whole parse).  Both glibc and macOS libc
    // provide it.
    size_t
    PosixPlatform::strptime(const std::string& input,
                            const std::string& format,
                            struct tm& result) const
    {
        char* end = ::strptime(input.c_str(), format.c_str(), &result);
        if (end == nullptr)
            return 0;
        return static_cast<size_t>(end - input.c_str());
    }

    // The BSD-origin timegm() extension is provided by both glibc and macOS
    // libc: like mktime() but computed in UTC, never consulting the local
    // timezone.  It normalizes out-of-range fields, fills in tm_wday/tm_yday,
    // and returns (time_t)-1 on overflow.
    time_t
    PosixPlatform::timegm(struct tm& tm) const
    {
        return ::timegm(&tm);
    }

    // ::gmtime_r fills in the struct tm in UTC, including tm_wday/tm_yday, and
    // returns NULL if the timestamp is outside the representable range.  It
    // keeps its result in the caller's buffer, so it is thread-safe.
    bool
    PosixPlatform::gmtime(int64_t timestamp, struct tm& result) const
    {
        // time_t is 64-bit (static_assert in Platform.h), so this cannot narrow.
        const time_t t = static_cast<time_t>(timestamp);
        return ::gmtime_r(&t, &result) != nullptr;
    }

    namespace
    {
        // Every IP address configured on the host's interfaces, as text in
        // the form accepted by boost::asio::ip::make_address.  Uses
        // getifaddrs(3), the standard interface enumeration on Linux and
        // macOS.  Throws std::runtime_error if the enumeration fails.
        std::vector<std::string>
        interface_addresses()
        {
            struct ifaddrs* list = nullptr;
            if (::getifaddrs(&list) != 0) {
                throw std::runtime_error("PosixPlatform::public_ip_addresses: getifaddrs failed: " +
                                         std::string(std::strerror(errno)));
            }

            std::vector<std::string> addresses;
            for (const struct ifaddrs* ifa = list; ifa != nullptr; ifa = ifa->ifa_next) {
                if (ifa->ifa_addr == nullptr)
                    continue;               // interface with no address (e.g. a down link)
                switch (ifa->ifa_addr->sa_family) {
                case AF_INET: {
                    const auto* sin =
                        reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_addr);
                    char buf[INET_ADDRSTRLEN];
                    if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr)
                        addresses.push_back(buf);
                    break;
                }
                case AF_INET6: {
                    const auto* sin6 =
                        reinterpret_cast<const struct sockaddr_in6*>(ifa->ifa_addr);
                    char buf[INET6_ADDRSTRLEN];
                    if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr)
                        addresses.push_back(buf);
                    break;
                }
                default:
                    break;                  // not an IP address (AF_PACKET, AF_BLUETOOTH, ...)
                }
            }
            ::freeifaddrs(list);
            return addresses;
        }
    }

    std::vector<std::string>
    PosixPlatform::public_ip_addresses() const
    {
        return public_addresses_from(interface_addresses());
    }

    // ::getaddrinfo with ai_family AF_UNSPEC returns both A and AAAA records
    // for the name, one entry per address.  The service name is NULL so only
    // the numeric host address is resolved, never a service name, and
    // ai_socktype SOCK_STREAM keeps the result to one entry per address rather
    // than one per (protocol, address) pair.  A lookup failure -- NXDOMAIN,
    // an unreachable resolver, or a name with no A or AAAA record -- returns a
    // nonzero rc; the EAI_* code is converted to text with ::gai_strerror.
    std::vector<boost::asio::ip::address>
    PosixPlatform::resolve_dns(const std::string& hostname) const
    {
        struct addrinfo hints;
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;        // A and AAAA records
        hints.ai_socktype = SOCK_STREAM;    // one entry per address

        struct addrinfo* list = nullptr;
        const int rc = ::getaddrinfo(hostname.c_str(), nullptr, &hints, &list);
        if (rc != 0) {
            throw std::runtime_error(
                "PosixPlatform::resolve_dns: getaddrinfo(\"" + hostname +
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

    // Classic double-fork daemonization: the first fork makes the invoking
    // process exit so the shell or launching program sees the command finish
    // immediately; setsid() puts the child in a new session with no controlling
    // terminal; and the second fork guarantees the daemon is not a session
    // leader, so it can never reacquire a controlling terminal by opening a
    // tty.  The daemon then runs from "/", inherits no umask, and holds no
    // inherited file descriptors.  The forked parents use _exit() rather than
    // exit() so they do not run atexit handlers or flush stdio buffers that
    // belong to the daemon's own process state.
    void
    PosixPlatform::daemonize() const
    {
        const pid_t pid = ::fork();
        if (pid < 0)
            throw std::runtime_error("PosixPlatform::daemonize: first fork failed: " +
                                     std::string(std::strerror(errno)));
        if (pid > 0)
            ::_exit(EXIT_SUCCESS);          // the invoking process is done

        if (::setsid() < 0)
            throw std::runtime_error("PosixPlatform::daemonize: setsid failed: " +
                                     std::string(std::strerror(errno)));

        const pid_t pid2 = ::fork();
        if (pid2 < 0)
            throw std::runtime_error("PosixPlatform::daemonize: second fork failed: " +
                                     std::string(std::strerror(errno)));
        if (pid2 > 0)
            ::_exit(EXIT_SUCCESS);          // the session leader is done

        if (::chdir("/") != 0)
            throw std::runtime_error("PosixPlatform::daemonize: chdir(/) failed: " +
                                     std::string(std::strerror(errno)));

        // Inheriting the caller's umask would give the daemon unpredictable
        // file modes; clear it so the daemon's own mode arguments apply.
        ::umask(0);

        // Close every inherited descriptor.  sysconf(_SC_OPEN_MAX) reports the
        // current soft limit; cap the scan at a large-but-sane bound because a
        // platform can report a near-infinite limit (e.g. under systemd).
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
            throw std::runtime_error("PosixPlatform::daemonize: open(/dev/null) failed: " +
                                     std::string(std::strerror(errno)));
        ::dup2(devnull, STDIN_FILENO);
        ::dup2(devnull, STDOUT_FILENO);
        ::dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO)
            ::close(devnull);
    }

    namespace
    {
        // POSIX implementation of the diagnostic trigger: a Boost.Asio
        // signal_set watching SIGUSR1.  Boost.Asio installs its own signal
        // handler and reports the signal through the io_context, so the
        // caller's handler runs on an io thread, where logging and allocation
        // are safe, instead of in signal context where they would not be.
        //
        // The wait is re-armed after every delivery, so the trigger keeps
        // firing for as long as its handle is alive.  Destroying the handle
        // destroys the signal_set, which discards the pending wait.  Should
        // asio instead complete that wait late with an error, the error path
        // returns before it touches the handler or the destroyed object.
        class Sigusr1DiagnosticTrigger : public DiagnosticTrigger
        {
        public:
            Sigusr1DiagnosticTrigger(boost::asio::io_context& io,
                                     std::function<void()> handler)
                : signals_(io, SIGUSR1)
                , handler_(std::move(handler))
            {
                arm();
            }

            ~Sigusr1DiagnosticTrigger() override = default;

        private:
            void arm()
            {
                signals_.async_wait(
                    [this](const boost::system::error_code& ec, int) {
                        // A set error means the wait was cancelled: the trigger
                        // is being destroyed, or the io_context stopped.  Do
                        // not run the handler or re-arm.
                        if (ec)
                            return;
                        handler_();
                        arm();
                    });
            }

            boost::asio::signal_set signals_;
            std::function<void()> handler_;
        };
    }

    std::unique_ptr<DiagnosticTrigger>
    PosixPlatform::install_diagnostic_trigger(boost::asio::io_context& io,
                                              std::function<void()> handler) const
    {
        return std::unique_ptr<DiagnosticTrigger>(
            new Sigusr1DiagnosticTrigger(io, std::move(handler)));
    }
}
