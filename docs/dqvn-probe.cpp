// dqvn stdio-pipe probe: mirrors what the test harness does when it spawns the
// client (stdout/stderr captured through boost::asio readable pipes) and checks
// whether the child inherits the *read* end of its own stdout pipe, or an
// unrelated fd that keeps the pipe open.
//
// Why this matters: the failing transcript shows the spawned client dying with
// SIGPIPE inside Log::Stream::~Stream (flushing stdout).  SIGPIPE is delivered
// only when *no* process holds the read end of the pipe.  If the child is
// ignoring SIGPIPE, write() returns EPIPE instead, which would be visible in
// the client's own error path instead.  So the question is whether something in
// this environment closes the read end while the child is still writing: the
// harness closing it, boost's pipe handling in this version, or the child
// itself.
//
// Build and run in the environment where `make test` fails:
//   clang++ -std=c++17 -O0 -g -include functional dqvn-probe.cpp -o dqvn-probe \
//       -lboost_filesystem -lboost_system -lpthread
//   LD_LIBRARY_PATH=$TOPDIR/lib/src/out/debug-linux ./dqvn-probe \
//       $TOPDIR/client/src/out/debug-linux/dqvn-client
// Then compare with the same probe in an environment where the tests pass.

#include <boost/process/v2/process.hpp>
#include <boost/process/v2/stdio.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/readable_pipe.hpp>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace bp = boost::process::v2;
namespace asio = boost::asio;

static std::string drain(asio::readable_pipe& p, asio::io_context& io, int ms)
{
    std::shared_ptr<std::string> got = std::make_shared<std::string>();
    std::shared_ptr<std::vector<char>> buf = std::make_shared<std::vector<char>>(8192);
    std::shared_ptr<bool> open = std::make_shared<bool>(true);
    std::function<void(const boost::system::error_code&, std::size_t)> next;
    next = [&p, got, buf, open, &next](const boost::system::error_code& ec, std::size_t n) {
        if (ec) { *open = false; return; }
        got->append(buf->data(), n);
        p.async_read_some(asio::buffer(buf->data(), buf->size()), next);
    };
    p.async_read_some(asio::buffer(buf->data(), buf->size()), next);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (*open && std::chrono::steady_clock::now() < deadline) {
        io.run_for(std::chrono::milliseconds(5));
        if (io.stopped()) io.restart();
    }
    return *got;
}

static void dump_child_fds(long pid)
{
    std::printf("child fds:\n");
    std::fflush(stdout);
    char cmd[256];
    std::snprintf(cmd, sizeof cmd,
                  "ls -l /proc/%ld/fd 2>/dev/null || echo '  (no /proc: child already gone)'", pid);
    std::system(cmd);
}

int main(int argc, char** argv)
{
    const char* client = argc > 1 ? argv[1] : "./client/src/out/debug-linux/dqvn-client";
    const int drainMs = argc > 2 ? std::atoi(argv[2]) : 1000;

    // Spawn a sleep-like child instead of the client when asked, so the probe
    // can inspect the child's inherited descriptors while it is alive:
    //   ./dqvn-probe /bin/sleep 1000 --hold
    const bool hold = argc > 2 && std::strcmp(argv[2], "--hold") == 0;

    asio::io_context io;
    asio::readable_pipe out(io);
    asio::readable_pipe err(io);
    bp::process_stdio stdio{ {}, out, err };

    std::printf("read ends: out fd %d  err fd %d\n",
                out.native_handle(), err.native_handle());
    std::fflush(stdout);

    bp::process proc = hold
        ? bp::process(io, client, {"2"}, stdio)
        : bp::process(io, client, {"--version"}, stdio);

    std::printf("child pid %ld\n", static_cast<long>(proc.id()));
    dump_child_fds(static_cast<long>(proc.id()));

    if (hold) {
        // Leave it running long enough for a human (or another shell) to see
        // whether the read end is open in the child.
        std::printf("holding for 5 s; the child should NOT hold the read end\n");
        std::fflush(stdout);
        ::sleep(5);
        proc.terminate();
        return 0;
    }

    const std::string outText = drain(out, io, drainMs);
    const std::string errText = drain(err, io, drainMs);
    const int raw = proc.wait();

    std::printf("raw wait status = %d\n", raw);
    if (WIFSIGNALED(raw)) {
        std::printf("  CHILD KILLED BY SIGNAL %d (%s)\n", WTERMSIG(raw),
                    strsignal(WTERMSIG(raw)));
        std::printf("  stdout bytes that arrived: %zu\n", outText.size());
        std::printf("  stderr bytes that arrived: %zu\n", errText.size());
        return 2;
    }
    if (WIFEXITED(raw))
        std::printf("  child exited normally, code %d\n", WEXITSTATUS(raw));
    std::printf("stdout (%zu bytes):\n%s\n", outText.size(), outText.c_str());
    std::printf("stderr (%zu bytes):\n%s\n", errText.size(), errText.c_str());
    return 0;
}