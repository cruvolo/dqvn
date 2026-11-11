// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Shared helpers for the dqvn-node black-box regression tests.
//
// Every suite spawns the built node binary (DQVN_NODE_BIN) as a child process
// and checks its stdout, stderr, exit code, and log files.  This header holds
// the pieces all the suites need: starting and reaping the child, pointing its
// config directory at a scratch directory, poking its TCP listener, building
// the wire frames the tests send it, and reading the frames it sends back.
// test_node_common.cpp defines them, test_node_main.cpp is the runner, and the
// per-topic test_node_*.cpp files hold the suites themselves.

#ifndef DQVN_NODE_TEST_COMMON_H
#define DQVN_NODE_TEST_COMMON_H

#include <algorithm>
#include <atomic>
#include <thread>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <boost/asio/ip/address.hpp>

#include <Base64.h>
#include <Message.h>
#include <Platform.h>
#include <ComponentState.h>
#include <crypto/Ed25519KeyPair.h>
#include <PublicIpAddress.h>
#include <libdqvn.h>

#include <nlohmann/json.hpp>

namespace dqvn_node_test
{

// Shared listen port for all tests in this suite process.  Initialized by
// main() so every test binds the same port, avoiding conflicts with a
// running node on the default port (16230).
extern uint16_t kTestPort;

// The ids the shared hello builders present.  Ids are namespaced by kind:
// "N_" names a node, "C_" names a client, and the body is alphanumeric.  The
// header src and the payload id of every frame the harness builds agree, as
// the node requires.
inline constexpr const char* kTestNodeId = "N_testnode1";
inline constexpr const char* kTestClientId = "C_testclient1";

// The result of running a command: its exit code, the pid of the spawned
// child, plus the captured stdout/stderr.
struct CommandResult
{
    int exit_code = -1;
    pid_t pid = -1;
    std::string out;
    std::string err;
};

// A running child process with capture pipes.  The node is a daemon: once it
// has started it runs its event loop (the TCP listener) forever, so the tests
// cannot wait for it to exit on its own.  This class spawns the child, polls
// its stdout/stderr for expected log lines, and terminates it cleanly with
// SIGTERM (SIGKILL if it lingers).  It is movable but not copyable; the
// destructor always reaps the child.
class NodeProcess
{
public:
    explicit NodeProcess(const std::vector<std::string>& argv);
    ~NodeProcess();

    NodeProcess(const NodeProcess&) = delete;
    NodeProcess& operator=(const NodeProcess&) = delete;
    NodeProcess(NodeProcess&& other) noexcept;

    // Poll both capture pipes until `needle` appears in stdout or stderr, or
    // timeout_ms elapses.  Returns true if found.
    bool wait_for_output(const std::string& needle, int timeout_ms);

    // Wait for the child to exit on its own and both pipes to drain to EOF,
    // or timeout_ms elapses.  Returns the exit code, or -1 on timeout.
    int wait_exit(int timeout_ms);

    // Send SIGTERM and wait up to timeout_ms for a clean exit (SIGKILL if it
    // lingers).  Returns the exit code.
    int terminate(int timeout_ms);

    bool running() const { return running_; }
    long pid() const { return pid_; }
    int exit_code() const { return exit_code_; }
    const std::string& out() const { return out_; }
    const std::string& err() const { return err_; }

private:
    // Poll both pipes for up to timeout_ms, draining into out_/err_, until
    // `done` is satisfied; returns done().
    template <typename Predicate>
    bool drain_until(Predicate done, int timeout_ms);

    // Nonblocking waitpid(WNOHANG); records the exit code and clears running_.
    void reap();

    long pid_ = -1;
    int out_fd_ = -1;
    int err_fd_ = -1;
    std::string out_;
    std::string err_;
    bool running_ = true;
    int exit_code_ = -1;
};

// Poll both capture pipes for up to timeout_ms, draining into out_/err_, until
// `done` is satisfied; returns done().
template <typename Predicate>
bool
NodeProcess::drain_until(Predicate done, int timeout_ms)
{
    const int step_ms = 20;
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += step_ms) {
        fd_set rfds;
        FD_ZERO(&rfds);
        int maxfd = -1;
        if (out_fd_ >= 0) {
            FD_SET(out_fd_, &rfds);
            maxfd = std::max(maxfd, out_fd_);
        }
        if (err_fd_ >= 0) {
            FD_SET(err_fd_, &rfds);
            maxfd = std::max(maxfd, err_fd_);
        }
        if (maxfd < 0) {
            // Both pipes at EOF, so no more output can arrive.  The child may
            // not be a reapable zombie quite yet, so wait it out rather than
            // giving up.
            reap();
            if (done())
                return true;
            ::usleep(static_cast<useconds_t>(step_ms) * 1000);
            continue;
        }
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = static_cast<suseconds_t>(step_ms) * 1000;
        const int rc = ::select(maxfd + 1, &rfds, nullptr, nullptr, &tv);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        char buf[4096];
        if (rc > 0) {
            if (out_fd_ >= 0 && FD_ISSET(out_fd_, &rfds)) {
                const ssize_t n = ::read(out_fd_, buf, sizeof(buf));
                if (n > 0)
                    out_.append(buf, static_cast<size_t>(n));
                else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                    ::close(out_fd_);
                    out_fd_ = -1;
                }
            }
            if (err_fd_ >= 0 && FD_ISSET(err_fd_, &rfds)) {
                const ssize_t n = ::read(err_fd_, buf, sizeof(buf));
                if (n > 0)
                    err_.append(buf, static_cast<size_t>(n));
                else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                    ::close(err_fd_);
                    err_fd_ = -1;
                }
            }
        }
        reap();
        if (done())
            return true;
    }
    return done();
}

// A temporary directory, removed on destruction, used to point the node's
// config directory at a scratch location.  Every test that starts the node
// (which loads a configuration, and may then write a default config file, a
// generated node identity, a client cache, a peer cache, or a log file) gives
// it one of these by way of spawn_node_with_config_home /
// run_node_with_config_home, so the operator's real config directory is never
// touched.  Each test declares its own, which is also what gives every node a
// clean client cache on startup.
class TempConfigHome
{
public:
    TempConfigHome()
    {
        const std::string tmpl =
            std::string(P_tmpdir) + "/dqvn-node-test-XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        if (::mkdtemp(buf.data()) == nullptr)
            throw std::runtime_error("TempConfigHome: mkdtemp failed");
        path_ = buf.data();
    }

    ~TempConfigHome()
    {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    const std::string& path() const
    {
        return path_;
    }

private:
    std::string path_;
};

// A thread that joins on destruction.
//
// Several tests drive a fake peer on a second thread and join it at the end.
// If an assertion fails first, the test body unwinds with that thread still
// joinable, and std::thread's destructor calls std::terminate -- which aborts
// the whole test binary and hides the failure that caused the unwind.  Joining
// in the destructor reports the failure instead.
class JoiningThread
{
public:
    template <typename F>
    explicit JoiningThread(F&& body)
        : thread_(std::forward<F>(body))
    {
    }

    ~JoiningThread()
    {
        if (thread_.joinable())
            thread_.join();
    }

    void join()
    {
        if (thread_.joinable())
            thread_.join();
    }

    JoiningThread(const JoiningThread&) = delete;
    JoiningThread& operator=(const JoiningThread&) = delete;

private:
    std::thread thread_;
};

// Open a TCP connection to `family` loopback on `port`, retrying briefly on
// connection-refused while the freshly spawned node brings its listener up.
// Returns the connected descriptor.
int connect_loopback(int family, uint16_t port);

// A small blocking TCP client used to poke the node's listener in the
// connection tests.  The node discards everything, so the client just sends
// and closes.
class TcpClient
{
public:
    TcpClient(int family, uint16_t port)
        : fd_(connect_loopback(family, port))
    {
    }

    ~TcpClient()
    {
        close();
    }

    void send_all(const std::string& data)
    {
        std::size_t off = 0;
        while (off < data.size()) {
            const ssize_t n =
                ::send(fd_, data.data() + off, data.size() - off, MSG_NOSIGNAL);
            if (n < 0)
                throw std::runtime_error("TcpClient: send() failed: " +
                                         std::string(std::strerror(errno)));
            off += static_cast<std::size_t>(n);
        }
    }

    // Send data followed by '\n', so the node's async_read_until sees a
    // complete line-delimited frame.
    void send_line(const std::string& data)
    {
        send_all(data);
        send_all("\n");
    }

    // Read up to `len` bytes from the socket (blocking).  Returns the number
    // of bytes actually read, or 0 on close/error.  Non-blocking reads are
    // not needed for the test's single-threaded client.
    std::size_t read_some(void* buf, std::size_t len)
    {
        const ssize_t n = ::recv(fd_, buf, len, 0);
        if (n <= 0)
            return 0;
        return static_cast<std::size_t>(n);
    }

    void close()
    {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    // Read one line-delimited frame (up to '\n') from the socket.  Returns
    // the line without the trailing newline.  Uses an internal buffer so
    // excess data beyond the first newline is preserved across calls --
    // important when recv() returns both the header and payload lines in
    // a single read.  Throws if the connection closes or no data arrives
    // within the poll timeout.
    std::string recv_line()
    {
        return recv_line(kDefaultRecvTimeoutMs);
    }

    // As recv_line(), with an explicit poll timeout.  The tests that assert a
    // frame did *not* arrive pass a short one: the wait is what the assertion
    // costs, and nothing can make a frame the node never sends appear later.
    std::string recv_line(int timeout_ms)
    {
        // Search the existing buffer for a newline first.
        for (;;) {
            const std::size_t nl = recv_buf_.find('\n');
            if (nl != std::string::npos) {
                std::string line = recv_buf_.substr(0, nl);
                recv_buf_.erase(0, nl + 1);
                return line;
            }
            // No complete line in the buffer; read more data from the socket.
            struct pollfd pfd;
            pfd.fd = fd_;
            pfd.events = POLLIN;
            const int pret = ::poll(&pfd, 1, timeout_ms);
            if (pret < 0)
                throw std::runtime_error("TcpClient: poll() failed");
            if (pret == 0)
                throw std::runtime_error("TcpClient: timeout waiting for newline");
            char buf[4096];
            const ssize_t n = ::recv(fd_, buf, sizeof(buf), 0);
            if (n <= 0)
                throw std::runtime_error("TcpClient: connection closed before newline");
            recv_buf_.append(buf, static_cast<std::size_t>(n));
        }
    }

    // The default poll timeout for recv_line(): generous, since the peer is a
    // real process on loopback and the wait only has to outlast its scheduling.
    static constexpr int kDefaultRecvTimeoutMs = 3000;

private:
    int fd_ = -1;
    std::string recv_buf_;       // Buffer for inter-recv_line overflow data.
};

// A single-connection listening socket that stands in for a peer node.  The
// node under test is pointed at it through its peer cache, dials it, and the
// test plays the far side of the hello exchange.
class FakePeerServer
{
public:
    explicit FakePeerServer(uint16_t port)
    {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0)
            throw std::runtime_error("FakePeerServer: socket() failed");
        const int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&sa),
                   sizeof(sa)) != 0) {
            const int e = errno;
            ::close(listen_fd_);
            listen_fd_ = -1;
            throw std::runtime_error("FakePeerServer: bind() failed: " +
                                     std::string(std::strerror(e)));
        }
        if (::listen(listen_fd_, 4) != 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            throw std::runtime_error("FakePeerServer: listen() failed");
        }
    }

    ~FakePeerServer()
    {
        close();
        if (listen_fd_ >= 0)
            ::close(listen_fd_);
    }

    // Accept one connection, waiting up to timeout_ms.  Returns false on
    // timeout.
    bool accept_one(int timeout_ms)
    {
        struct pollfd pfd;
        pfd.fd = listen_fd_;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, timeout_ms) <= 0)
            return false;
        conn_fd_ = ::accept(listen_fd_, nullptr, nullptr);
        return conn_fd_ >= 0;
    }

    // Read one '\n'-terminated frame, waiting up to timeout_ms for data.
    std::string recv_line(int timeout_ms)
    {
        for (;;) {
            const std::size_t nl = recv_buf_.find('\n');
            if (nl != std::string::npos) {
                std::string line = recv_buf_.substr(0, nl);
                recv_buf_.erase(0, nl + 1);
                return line;
            }
            struct pollfd pfd;
            pfd.fd = conn_fd_;
            pfd.events = POLLIN;
            const int pret = ::poll(&pfd, 1, timeout_ms);
            if (pret < 0)
                throw std::runtime_error("FakePeerServer: poll() failed");
            if (pret == 0)
                throw std::runtime_error(
                    "FakePeerServer: timeout waiting for a frame");
            char buf[4096];
            const ssize_t n = ::recv(conn_fd_, buf, sizeof(buf), 0);
            if (n <= 0)
                throw std::runtime_error("FakePeerServer: connection closed");
            recv_buf_.append(buf, static_cast<std::size_t>(n));
        }
    }

    // Write `data` verbatim.  Message::serialize() already ends with a newline,
    // so this sends exactly one frame; adding another would leave a blank line
    // that the peer's read loop treats as a malformed frame.
    void send_all(const std::string& data)
    {
        std::size_t off = 0;
        while (off < data.size()) {
            const ssize_t n = ::send(conn_fd_, data.data() + off,
                                     data.size() - off, MSG_NOSIGNAL);
            if (n < 0)
                throw std::runtime_error("FakePeerServer: send() failed");
            off += static_cast<std::size_t>(n);
        }
    }

    void close()
    {
        if (conn_fd_ >= 0) {
            ::close(conn_fd_);
            conn_fd_ = -1;
        }
    }

private:
    int listen_fd_ = -1;
    int conn_fd_ = -1;
    std::string recv_buf_;
};

// An IRC server on loopback for the discovery tests: the node under test is
// configured to use it as its network's IRC server, dials it, and registers.
//
// The library's IRC mock cannot serve these tests: it shares an io_context
// with the client under test, while the client here is a separate process.  So
// this is the same shape as FakePeerServer -- a listening socket the test
// drives -- with the little IRC protocol the registration needs.
//
// Binding port 0 and reading the assignment back (rather than picking a free
// port and then binding it) keeps a second test on the same host from taking
// the port in between.  The conversation is played inline by the test, so
// there is no server thread: accept_one(), wait_for_line(), and send_line()
// are called in the order the node's client reaches each step.
class IrcStubServer
{
public:
    IrcStubServer()
    {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0)
            throw std::runtime_error("IrcStubServer: socket() failed");
        const int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(0);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&sa),
                   sizeof(sa)) != 0) {
            const int e = errno;
            ::close(listen_fd_);
            listen_fd_ = -1;
            throw std::runtime_error("IrcStubServer: bind() failed: " +
                                     std::string(std::strerror(e)));
        }
        if (::listen(listen_fd_, 4) != 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            throw std::runtime_error("IrcStubServer: listen() failed");
        }
        sockaddr_in bound{};
        socklen_t bound_len = sizeof(bound);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound),
                          &bound_len) != 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            throw std::runtime_error("IrcStubServer: getsockname() failed");
        }
        port_ = ntohs(bound.sin_port);
    }

    ~IrcStubServer()
    {
        close();
        if (listen_fd_ >= 0)
            ::close(listen_fd_);
    }

    // The port the node should be configured to use as its IRC server port.
    uint16_t port() const { return port_; }

    // Accept the node's IRC client, waiting up to timeout_ms.  Returns false
    // on timeout.
    bool accept_one(int timeout_ms)
    {
        struct pollfd pfd;
        pfd.fd = listen_fd_;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, timeout_ms) <= 0)
            return false;
        conn_fd_ = ::accept(listen_fd_, nullptr, nullptr);
        return conn_fd_ >= 0;
    }

    // Read lines until one contains `needle`, or timeout_ms elapses; returns
    // whether it appeared.  Every line read is recorded, so the test can
    // assert on the rest of the conversation afterwards.
    bool wait_for_line(const std::string& needle, int timeout_ms)
    {
        const int step_ms = 20;
        for (int elapsed = 0; elapsed < timeout_ms; elapsed += step_ms) {
            std::string line;
            if (!recv_line(step_ms, line))
                continue;
            if (line.find(needle) != std::string::npos)
                return true;
        }
        return false;
    }

    // The lines the client has sent, in order.
    const std::vector<std::string>& received() const { return received_; }

    // Send one CRLF-terminated line to the client.
    void send_line(const std::string& line)
    {
        const std::string framed = line + "\r\n";
        std::size_t off = 0;
        while (off < framed.size()) {
            const ssize_t n = ::send(conn_fd_, framed.data() + off,
                                     framed.size() - off, MSG_NOSIGNAL);
            if (n < 0)
                throw std::runtime_error("IrcStubServer: send() failed");
            off += static_cast<std::size_t>(n);
        }
    }

    // Answer a registration with RPL_WELCOME and the end-of-MOTD numeric, the
    // two lines that make the client consider itself registered and join its
    // channel.
    void welcome(const std::string& nick)
    {
        send_line(":irc.test 001 " + nick + " :Welcome to the Internet Relay Network " + nick);
        send_line(":irc.test 376 " + nick + " :End of MOTD");
    }

    void close()
    {
        if (conn_fd_ >= 0) {
            ::close(conn_fd_);
            conn_fd_ = -1;
        }
    }

private:
    // Read one line, waiting up to timeout_ms for it.  Returns false when the
    // timeout expires with no complete line, rather than throwing: the caller
    // polls with a deadline of its own.
    bool recv_line(int timeout_ms, std::string& line)
    {
        for (;;) {
            const std::size_t nl = recv_buf_.find('\n');
            if (nl != std::string::npos) {
                line = recv_buf_.substr(0, nl);
                recv_buf_.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                if (!line.empty())
                    received_.push_back(line);
                return true;
            }
            struct pollfd pfd;
            pfd.fd = conn_fd_;
            pfd.events = POLLIN;
            const int pret = ::poll(&pfd, 1, timeout_ms);
            if (pret < 0)
                throw std::runtime_error("IrcStubServer: poll() failed");
            if (pret == 0)
                return false;
            char buf[4096];
            const ssize_t n = ::recv(conn_fd_, buf, sizeof(buf), 0);
            if (n <= 0)
                return false;
            recv_buf_.append(buf, static_cast<std::size_t>(n));
        }
    }

    int listen_fd_ = -1;
    int conn_fd_ = -1;
    uint16_t port_ = 0;
    std::string recv_buf_;
    std::vector<std::string> received_;
};

// Run argv (argv[0] is the program path), capture stdout/stderr and the exit
// code.  The child is expected to exit on its own (help, version, or an error
// path); commands that run the live daemon use NodeProcess directly instead.
CommandResult run_command(const std::vector<std::string>& argv);

// Run the node binary (DQVN_NODE_BIN) with the given arguments.  The child
// inherits the caller's environment, so it uses the operator's real config
// directory: only invocations that fail before the configuration is loaded
// (help, version, and rejected options) may use this; anything that reaches
// configuration loading would create and modify files there.  Use
// run_node_with_config_home for those.
CommandResult run_node(const std::vector<std::string>& args);

// True if `haystack` contains `needle`.
bool contains(const std::string& haystack, const std::string& needle);

// The IRC discovery nick that advertises a node at `address` on `port`.
std::string discovery_nick(const std::string& address, uint16_t port);

// Run the node with DQVN_CONFIG_HOME pointed at `config_home`, then restore the
// previous value of the variable (or unset it) once the node has finished.
// This is the form every test that loads a configuration uses: the node gets a
// private home (see TempConfigHome) instead of the operator's real config
// directory, so the run leaves no state behind.
CommandResult run_node_with_config_home(
    const std::vector<std::string>& args,
    const std::string& config_home);

// Spawn a live (long-running) node with the given arguments, prepending the
// node binary path as argv[0] (the counterpart of run_node for processes that
// do not exit on their own).  Like run_node it inherits the caller's
// environment, so only spawns that fail before configuration loading may use
// it; see spawn_node_with_config_home.
NodeProcess spawn_node(const std::vector<std::string>& args);

// Spawn a live (long-running) node with DQVN_CONFIG_HOME pointed at
// `config_home`.  The child captures the variable at exec time, so the
// parent's value is restored immediately after the spawn.  `config_home` must
// outlive the returned process (declare the TempConfigHome before the
// NodeProcess, so the process is reaped before the directory is removed).
NodeProcess spawn_node_with_config_home(
    const std::vector<std::string>& args,
    const std::string& config_home);

// Read the whole of `path`, or "" if it does not exist.
std::string read_file(const std::string& path);

// Write `contents` to `path`.  Throws std::runtime_error on failure.
void write_file(const std::string& path, const std::string& contents);

// Write the quiet-logging configuration into `home`, whose path is returned.
std::string write_quiet_logging_config(const TempConfigHome& home);

// Write the node.maxNodes / node.maxClients capacity configuration into `home`,
// whose path is returned.
std::string write_capacity_config(const TempConfigHome& home,
                                  int max_nodes,
                                  int max_clients,
                                  int peer_discovery_interval = 0);

// Extract the process id from a startup log line like
// "dqvn-node starting (pid 12345)", or -1 if the text carries none.
long pid_from_log(const std::string& text);

// Wait up to timeout_ms for `path` to exist and contain `needle`.
bool wait_for_file_contains(const std::string& path,
                            const std::string& needle,
                            int timeout_ms);

// True once the process at `pid` can no longer run: either it is gone (kill
// reports ESRCH) or it has become a zombie awaiting reaping by its parent.
bool process_terminated(long pid);

// Poll until the daemonized node `pid` has terminated (exited, or zombie if
// init never reaps), or timeout_ms elapses.
bool wait_for_process_gone(long pid, int timeout_ms);

// An ephemeral loopback port that nothing is listening on, obtained by binding
// a throwaway socket to port 0 and reading back the assignment.
uint16_t pick_free_port();

// Whether the host has a usable IPv6 loopback.
bool ipv6_loopback_available();

// Pick a random port from the test-usable ranges 1025-15999, 17000-32767.
uint16_t pick_test_port();

// The shared test keypair: the TOFU cache records this keypair on first use,
// and every subsequent test presents the same identity, so the match succeeds.
// Generated once per test-runner process.
::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> test_keypair();

// The networkParams JSON the node under test advertises for its default "test"
// network: name, bucket geometry, and the 2026/2027 hash profiles.
nlohmann::json test_network_params();

// Build a valid wire-format hello frame (nodeHello_v1 or clientHello_v1) that
// a test client can send back to the node under test.
std::string make_hello_frame(
    const std::string& msg_type,
    std::shared_ptr<dqvn::crypto::Ed25519KeyPair> kp = nullptr);

// Build a valid wire-format nodeHello_v1 frame with specific networkParams.
std::string make_node_hello_with_network(
    const nlohmann::json& network_params,
    std::shared_ptr<dqvn::crypto::Ed25519KeyPair> kp);

// Build a valid wire-format nodeHello_v1 frame presenting an explicit node id
// and key.
std::string make_node_hello_as(
    const std::string& node_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp);

// Build a nodeHello_v1 frame presenting `node_id` with the public key of
// `presented_key` in the payload but signed by `signing_key`.  The node under
// test only accepts a hello whose signature matches the key it presents, so a
// frame built with two different keys must be refused; use this to exercise
// that check.  Pass the same keypair for both arguments to build a frame that
// would otherwise be valid.
std::string make_node_hello_signed_by_other(
    const std::string& node_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& presented_key,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_key);

// Write a peer-cache file into `config_home`/dqvn/peer-cache.json carrying one
// identity-only record (no address or port) for `id` with `pubkey` and
// `comment`.  This is the state a node is in when it has learned a peer's
// identity without ever having an address for it -- from a discovery response,
// or from a previous connection.  The pubkey PEM is JSON-escaped, so the
// caller passes it raw.  Throws std::runtime_error when the file cannot be
// written.
void write_identity_peer_cache(const std::string& config_home,
                               const std::string& id,
                               const std::string& pubkey,
                               const std::string& comment);

// Read one line-delimited DQVN frame from `client`, parse the header, and
// return the decoded payload JSON.
nlohmann::json recv_and_decode_payload(TcpClient& client);

// Read an error_v1 response followed by a goodbye_v1 from `client` after
// sending a frame that should trigger a network mismatch rejection.
// Returns the error_v1 payload so the caller can inspect errorNum.
nlohmann::json recv_error_and_goodbye(TcpClient& client);

// Read an error_v1 response followed by a goodbye_v1 and return both decoded
// payloads as (error, goodbye).
std::pair<nlohmann::json, nlohmann::json> recv_error_and_goodbye_payloads(
    TcpClient& client);

// Read one line-delimited frame from `client`, assert it is a goodbye_v1, and
// return its decoded payload.
nlohmann::json recv_goodbye_payload(TcpClient& client);

// Drain the node's own nodeHello_v1 from an already-connected client, then
// send a hello of `msg_type` back.
void answer_hello(TcpClient& client, const std::string& msg_type);

// Wait up to timeout_ms for the node's combined stdout+stderr to contain at
// least `want` occurrences of `needle`.
bool wait_for_output_count(NodeProcess& proc,
                           const std::string& needle,
                           std::size_t want,
                           int timeout_ms);

} // namespace dqvn_node_test

#endif // DQVN_NODE_TEST_COMMON_H
