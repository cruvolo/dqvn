// dqvn-asio-selftest: isolate the pipe plumbing the test harness depends on, in
// stages, so the failing stage names itself.
//
// The harness spawns the client with two boost::asio readable_pipes as stdout
// and stderr (lib/tests/support/process_common.cpp).  On the failing box the
// child dies of SIGPIPE on its first log write, which means the read end of its
// stdout/stderr pipe was not open anywhere when it wrote.  This program walks
// the same path in steps and reports each:
//
//   1. raw epoll_create1 + epoll_ctl(ADD) on a plain pipe
//   2. asio readable_pipe standalone: construct, then check the fd is usable
//   3. process_stdio spawn of /bin/echo through two readable_pipes, capturing
//   4. the same with the dqvn-client binary and --version
//
// Run it with no arguments (it finds the client at the usual relative path, or
// pass the client path as arg 1).
//
// Build (clang, matching this project's linux box):
//   clang++ -std=c++17 -O0 -g dqvn-asio-selftest.cpp -o dqvn-asio-selftest \
//       -lboost_filesystem -lboost_system -lpthread
// Then, for the alternate reactors:
//   clang++ -std=c++17 -O0 -g -DBOOST_ASIO_DISABLE_EPOLL ... \
//   clang++ -std=c++17 -O0 -g -DBOOST_PROCESS_V2_DISABLE_PIDFD_OPEN ...
// A stage that fails under epoll but not under select points at the reactor; a
// stage that fails identically under both points at fd handling or the spawn.

#include <boost/asio/io_context.hpp>
#include <boost/asio/readable_pipe.hpp>
#include <boost/process/v2/process.hpp>
#include <boost/process/v2/stdio.hpp>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace bp = boost::process::v2;
namespace asio = boost::asio;

static bool fd_open(int fd)
{
    char path[64];
    std::snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    return ::access(path, F_OK) == 0;
}

static const char* status_name(int raw)
{
    static char buf[64];
    if (WIFSIGNALED(raw))
        std::snprintf(buf, sizeof buf, "killed by signal %d (%s)",
                      WTERMSIG(raw), strsignal(WTERMSIG(raw)));
    else if (WIFEXITED(raw))
        std::snprintf(buf, sizeof buf, "exited %d", WEXITSTATUS(raw));
    else
        std::snprintf(buf, sizeof buf, "unrecognised status %d", raw);
    return buf;
}

// Read one readable_pipe until EOF or deadline, with async reads as the
// harness does.
static std::string drain(asio::readable_pipe& p, asio::io_context& io, int ms)
{
    std::shared_ptr<std::string> text = std::make_shared<std::string>();
    std::shared_ptr<std::vector<char>> buf = std::make_shared<std::vector<char>>(4096);
    std::shared_ptr<bool> open = std::make_shared<bool>(true);
    std::function<void(const boost::system::error_code&, std::size_t)> loop;
    loop = [&p, text, buf, open, &loop](const boost::system::error_code& ec, std::size_t n) {
        if (ec) { *open = false; return; }
        text->append(buf->data(), n);
        p.async_read_some(asio::buffer(buf->data(), buf->size()), loop);
    };
    p.async_read_some(asio::buffer(buf->data(), buf->size()), loop);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (*open && std::chrono::steady_clock::now() < deadline) {
        io.run_for(std::chrono::milliseconds(10));
        if (io.stopped()) io.restart();
    }
    return *text;
}

static int stage_epoll()
{
    std::printf("== stage 1: raw epoll on a pipe ==\n");
    const int ep = ::epoll_create1(0);
    if (ep < 0) {
        std::printf("  epoll_create1 FAILED: %s\n", std::strerror(errno));
        return 1;
    }
    int p[2];
    if (::pipe(p) != 0) {
        std::printf("  pipe FAILED: %s\n", std::strerror(errno));
        return 1;
    }
    struct epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.fd = p[0];
    const int r = ::epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
    std::printf("  epoll_ctl(ADD, pipe read end fd %d): %s\n", p[0],
                r ? std::strerror(errno) : "ok");
    ::close(p[0]);
    ::close(p[1]);
    ::close(ep);
    return r ? 1 : 0;
}

static int stage_standalone_pipe()
{
    std::printf("== stage 2: asio readable_pipe alone ==\n");
    asio::io_context io;
    try {
        asio::readable_pipe pipe(io);
        std::printf("  constructed; native_handle=%d\n", pipe.native_handle());
    } catch (const std::exception& e) {
        std::printf("  CONSTRUCTION THREW: %s\n", e.what());
        return 1;
    }
    std::printf("  ok\n");
    return 0;
}

static int stage_spawn(const char* what, const char* exe,
                       const std::vector<std::string>& args)
{
    std::printf("== %s: spawn %s ==\n", what, exe);
    asio::io_context io;
    try {
        asio::readable_pipe out(io);
        asio::readable_pipe err(io);
        bp::process_stdio stdio{ {}, out, err };
        // The pipe is created by process_stdio's constructor above (it assigns
        // the read end to `out`), so the fd is only valid after that point.
        const int out_fd = out.native_handle();
        const int err_fd = err.native_handle();
        std::printf("  read ends: out=%d (open %d) err=%d (open %d)\n",
                    out_fd, fd_open(out_fd), err_fd, fd_open(err_fd));

        bp::process proc(io, exe, args, stdio);
        std::printf("  child pid %ld; read ends after spawn: out open %d err open %d\n",
                    static_cast<long>(proc.id()), fd_open(out_fd), fd_open(err_fd));

        const std::string o = drain(out, io, 5000);
        const std::string e = drain(err, io, 5000);
        const int raw = proc.wait();
        std::printf("  child %s\n", status_name(raw));
        std::printf("  stdout %zu bytes, stderr %zu bytes\n", o.size(), e.size());
        if (WIFSIGNALED(raw) || o.empty())
            return 1;
    } catch (const std::exception& e) {
        std::printf("  THREW: %s\n", e.what());
        return 1;
    }
    return 0;
}

int main(int argc, char** argv)
{
    const char* client = argc > 1 ? argv[1] : "./client/src/out/debug-linux/dqvn-client";
    int failures = 0;
    failures += stage_epoll();
    failures += stage_standalone_pipe();
    failures += stage_spawn("stage 3: /bin/echo", "/bin/echo", {"hello"});
    failures += stage_spawn("stage 4: dqvn-client --version", client, {"--version"});
    std::printf("\n%d stage(s) failed\n", failures);
    return failures ? 1 : 0;
}