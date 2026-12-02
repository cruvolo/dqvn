// dqvn-pipe-probe: reproduce the test harness's spawn-and-capture in isolation.
//
// The harness (lib/tests/support/process_common.cpp) creates two asio
// readable_pipe objects, hands their write ends to the child as stdout/stderr
// through boost::process::v2::process_stdio, and drains them while the child
// runs.  The failing transcript shows the spawned client dying of SIGPIPE on
// its FIRST log write, which means the read end was already closed when the
// child started writing.
//
// This probe does exactly that one spawn, with the same objects, and reports:
//   * the pipe read-end fds as asio reports them
//   * whether each read end is actually open in the parent afterwards
//     (checked against /proc/<pid>/fd, so a silently-failed assign() shows up)
//   * the child's raw wait status, so a signal death is explicit
//   * the bytes captured
//
// Usage:
//   dqvn-pipe-probe <path-to-dqvn-client>
// Build:
//   ${CXX} -std=c++17 -O0 -g dqvn-pipe-probe.cpp -o dqvn-pipe-probe \
//       -lboost_filesystem -lboost_system -lpthread

#include <boost/process/v2/process.hpp>
#include <boost/process/v2/stdio.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/readable_pipe.hpp>
#include <boost/system/error_code.hpp>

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

static bool fd_is_open(int fd)
{
    char path[64];
    std::snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    return ::access(path, F_OK) == 0;
}

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <path-to-dqvn-client>\n", argv[0]);
        return 64;
    }
    const char* client = argv[1];

    asio::io_context io;
    asio::readable_pipe out(io);
    asio::readable_pipe err(io);
    bp::process_stdio stdio{ {}, out, err };

    std::printf("read ends reported by asio: out=%d err=%d\n",
                out.native_handle(), err.native_handle());
    std::printf("open in parent NOW:        out=%d err=%d\n",
                fd_is_open(out.native_handle()), fd_is_open(err.native_handle()));
    std::fflush(stdout);

    bp::process proc(io, client, {"--version"}, stdio);

    std::printf("child started, pid %ld\n", static_cast<long>(proc.id()));
    std::printf("open in parent AFTER spawn: out=%d err=%d\n",
                fd_is_open(out.native_handle()), fd_is_open(err.native_handle()));

    // Drain both pipes the way the harness does: async reads that append.
    std::shared_ptr<std::string> outText = std::make_shared<std::string>();
    std::shared_ptr<std::string> errText = std::make_shared<std::string>();
    std::shared_ptr<std::vector<char>> buf = std::make_shared<std::vector<char>>(4096);
    std::shared_ptr<bool> outOpen = std::make_shared<bool>(true);
    std::shared_ptr<bool> errOpen = std::make_shared<bool>(true);

    std::function<void(asio::readable_pipe&, std::shared_ptr<std::string>,
                       std::shared_ptr<bool>)> readLoop;
    readLoop = [&buf, &readLoop](asio::readable_pipe& pipe,
                                std::shared_ptr<std::string> text,
                                std::shared_ptr<bool> open) {
        pipe.async_read_some(
            asio::buffer(buf->data(), buf->size()),
            [&pipe, text, open, &readLoop, &buf](const boost::system::error_code& ec,
                                                 std::size_t n) {
                if (ec) { *open = false; return; }
                text->append(buf->data(), n);
                readLoop(pipe, text, open);
            });
    };
    readLoop(out, outText, outOpen);
    readLoop(err, errText, errOpen);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while ((*outOpen || *errOpen) && std::chrono::steady_clock::now() < deadline) {
        io.run_for(std::chrono::milliseconds(10));
        if (io.stopped()) io.restart();
    }

    const int raw = proc.wait();
    std::printf("raw wait status %d: ", raw);
    if (WIFSIGNALED(raw))
        std::printf("CHILD KILLED BY SIGNAL %d (%s)\n", WTERMSIG(raw),
                    strsignal(WTERMSIG(raw)));
    else if (WIFEXITED(raw))
        std::printf("child exited normally, code %d\n", WEXITSTATUS(raw));
    else
        std::printf("(unrecognised)\n");

    std::printf("stdout captured (%zu bytes)\n%s\n", outText->size(), outText->c_str());
    std::printf("stderr captured (%zu bytes)\n%s\n", errText->size(), errText->c_str());
    return 0;
}