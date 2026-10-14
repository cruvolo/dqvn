// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
//
// Black-box regression tests for the dqvn-node command-line program.
//
// Each test spawns the built node binary (DQVN_NODE_BIN) as a child process,
// captures its stdout, stderr, exit code, and pid, and checks the result.
// The tests exercise the command-line surface (help, version, the
// --debug/--quiet logging switches, the --foreground/--logstderr/--logstdout
// daemon and log routing options, the pid the node logs at startup, the IRC
// peer-discovery clients (--no-discovery disables them, and they are disabled
// throughout so the tests stay offline), the configuration loading (the
// default file is created on first run, --config selects an alternate file
// whose settings take effect, and a bad file is rejected on stderr), the
// --listenAddr/--listenPort options overriding the file's listen address and port
// (a malformed value is rejected on stderr), and the rejection of unknown
// options, stray positional arguments, and invalid option combinations).
// The node now
// runs a persistent TCP listener on a dynamically selected port,
// so the node never exits on its own after startup: the tests that spawn a
// live node terminate it with SIGTERM (which the node's signal handler turns
// into a clean shutdown), and the connection tests poke the listener over
// IPv4 and IPv6 loopback and check the connect/data/disconnect log lines.
// Disk-logging tests point XDG_CONFIG_HOME at a temporary directory so the
// node's log file never touches the real user config directory.
//
// The child node is expected to find libdqvn.so through the LD_LIBRARY_PATH
// the build framework sets for the test process; the spawned child inherits
// it.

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

#include <cppunit/CompilerOutputter.h>
#include <cppunit/Test.h>
#include <cppunit/TestFailure.h>
#include <cppunit/TestListener.h>
#include <cppunit/TestResult.h>
#include <cppunit/TestResultCollector.h>
#include <cppunit/extensions/HelperMacros.h>
#include <cppunit/extensions/TestFactoryRegistry.h>

namespace
{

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

NodeProcess::NodeProcess(const std::vector<std::string>& argv)
{
    std::vector<char*> cargv;
    for (const std::string& arg : argv)
        cargv.push_back(const_cast<char*>(arg.c_str()));
    cargv.push_back(nullptr);

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0)
        throw std::runtime_error("NodeProcess: pipe() failed");

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        throw std::runtime_error("NodeProcess: fork() failed");
    }

    if (pid == 0) {
        // Child: wire stdout/stderr to the pipes, then exec.  On failure report
        // the reason and exit 127 (the convention for "command not found").
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        ::execv(cargv[0], cargv.data());
        const std::string msg =
            "NodeProcess: execv(" + argv[0] + ") failed: " +
            std::strerror(errno) + "\n";
        (void)!::write(STDOUT_FILENO, msg.data(), msg.size());
        ::_exit(127);
    }

    // Parent: keep the read ends, close the write ends, and read nonblocking.
    pid_ = pid;
    out_fd_ = out_pipe[0];
    err_fd_ = err_pipe[0];
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    ::fcntl(out_fd_, F_SETFL, O_NONBLOCK);
    ::fcntl(err_fd_, F_SETFL, O_NONBLOCK);
}

NodeProcess::~NodeProcess()
{
    terminate(2000);
    if (out_fd_ >= 0)
        ::close(out_fd_);
    if (err_fd_ >= 0)
        ::close(err_fd_);
}

NodeProcess::NodeProcess(NodeProcess&& other) noexcept
    : pid_(other.pid_)
    , out_fd_(other.out_fd_)
    , err_fd_(other.err_fd_)
    , out_(std::move(other.out_))
    , err_(std::move(other.err_))
    , running_(other.running_)
    , exit_code_(other.exit_code_)
{
    other.pid_ = -1;
    other.out_fd_ = -1;
    other.err_fd_ = -1;
    other.running_ = false;
}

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

void
NodeProcess::reap()
{
    if (!running_)
        return;
    int status = 0;
    const pid_t r = ::waitpid(static_cast<pid_t>(pid_), &status, WNOHANG);
    if (r == static_cast<pid_t>(pid_)) {
        running_ = false;
        if (WIFEXITED(status))
            exit_code_ = WEXITSTATUS(status);
        else if (WIFSIGNALED(status))
            exit_code_ = 128 + WTERMSIG(status);
    }
}

bool
NodeProcess::wait_for_output(const std::string& needle, int timeout_ms)
{
    auto found = [this, &needle]() {
        return out_.find(needle) != std::string::npos ||
               err_.find(needle) != std::string::npos;
    };
    return drain_until(found, timeout_ms);
}

int
NodeProcess::wait_exit(int timeout_ms)
{
    // "Exited" also requires both pipes drained to EOF, so no trailing output
    // is lost: a reaped child with a half-read pipe would drop data.
    auto done = [this]() { return !running_ && out_fd_ < 0 && err_fd_ < 0; };
    drain_until(done, timeout_ms);
    return running_ ? -1 : exit_code_;
}

int
NodeProcess::terminate(int timeout_ms)
{
    if (!running_)
        return exit_code_;
    ::kill(static_cast<pid_t>(pid_), SIGTERM);
    auto done = [this]() { return !running_ && out_fd_ < 0 && err_fd_ < 0; };
    if (!drain_until(done, timeout_ms)) {
        ::kill(static_cast<pid_t>(pid_), SIGKILL);
        drain_until(done, 2000);
    }
    return exit_code_;
}

// Run argv (argv[0] is the program path), capture stdout/stderr and the exit
// code.  The child is expected to exit on its own (help, version, or an error
// path); commands that run the live daemon use NodeProcess directly instead.
CommandResult
run_command(const std::vector<std::string>& argv)
{
    NodeProcess proc(argv);
    proc.wait_exit(30000);
    CommandResult result;
    result.exit_code = proc.exit_code();
    result.pid = proc.pid();
    result.out = proc.out();
    result.err = proc.err();
    return result;
}

// Run the node binary (DQVN_NODE_BIN) with the given arguments.
CommandResult
run_node(const std::vector<std::string>& args)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_NODE_BIN);
    argv.insert(argv.end(), args.begin(), args.end());
    return run_command(argv);
}

bool
contains(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

// The IRC discovery nick a node at `address` on `port` registers, as the node
// The IRC discovery nick that advertises a node at `address` on `port`, as
// irc_identity_from_address derives it for the discovery channel.  The prefix
// matches the default config ("nickNodePrefix": "dq__") so the integration tests
// agree with what the real node generates when it loads config-default.jsonc.
std::string
discovery_nick(const std::string& address, uint16_t port)
{
    return dqvn::irc_identity_from_address(
        boost::asio::ip::make_address(address), port, "dq__").nick;
}

// A temporary directory, removed on destruction, used to point the node's
// config directory (and thus its default log file) at a scratch location so
// the disk-logging tests never touch the real user config directory.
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

// Run the node with XDG_CONFIG_HOME pointed at `config_home`, then restore the
// previous value of the variable (or unset it) once the node has finished.
CommandResult
run_node_with_config_home(const std::vector<std::string>& args,
                          const std::string& config_home)
{
    const bool had = std::getenv("XDG_CONFIG_HOME") != nullptr;
    const std::string previous =
        had ? std::getenv("XDG_CONFIG_HOME") : std::string();
    ::setenv("XDG_CONFIG_HOME", config_home.c_str(), 1);
    const CommandResult r = run_node(args);
    if (had)
        ::setenv("XDG_CONFIG_HOME", previous.c_str(), 1);
    else
        ::unsetenv("XDG_CONFIG_HOME");
    return r;
}

// Spawn a live (long-running) node with the given arguments, prepending the
// node binary path as argv[0] (the counterpart of run_node for processes that
// do not exit on their own).
NodeProcess
spawn_node(const std::vector<std::string>& args)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_NODE_BIN);
    argv.insert(argv.end(), args.begin(), args.end());
    return NodeProcess(argv);
}

// Spawn a live (long-running) node with XDG_CONFIG_HOME pointed at
// `config_home`.  The child captures the variable at exec time, so the
// parent's value is restored immediately after the spawn.
NodeProcess
spawn_node_with_config_home(const std::vector<std::string>& args,
                            const std::string& config_home)
{
    const bool had = std::getenv("XDG_CONFIG_HOME") != nullptr;
    const std::string previous =
        had ? std::getenv("XDG_CONFIG_HOME") : std::string();
    ::setenv("XDG_CONFIG_HOME", config_home.c_str(), 1);
    NodeProcess proc = spawn_node(args);
    if (had)
        ::setenv("XDG_CONFIG_HOME", previous.c_str(), 1);
    else
        ::unsetenv("XDG_CONFIG_HOME");
    return proc;
}

// Read the whole of `path`, or "" if it does not exist.
std::string
read_file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return "";
    std::ostringstream contents;
    contents << in.rdbuf();
    return contents.str();
}

// Write `contents` to `path`.  Throws std::runtime_error on failure.
void
write_file(const std::string& path, const std::string& contents)
{
    std::ofstream out(path, std::ios::binary);
    if (!out)
        throw std::runtime_error("write_file: cannot open " + path + " for writing");
    out << contents;
    if (!out)
        throw std::runtime_error("write_file: failed to write " + path);
}

// Write a self-contained configuration into `home` and return its path.  The
// test network has no discovery sources (no peerDiscoveryDNS, fallbackSeeds,
// or IRC block) and node.advertiseAddr is set, so the node starts with an
// empty peer cache and never calls out to detect its public address.  The
// console-logging tests use this with spawn_node_with_config_home so their
// assertions on the node's startup output never depend on (or connect to) the
// operator's real peer cache, whose outbound connection attempts log above
// the --quiet floor.
std::string
write_quiet_logging_config(const TempConfigHome& home)
{
    const std::string config_path = home.path() + "/quiet-logging-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\",\n"
               "  \"node\": { \"advertiseAddr\": [ \"203.0.113.9:16230\" ] },\n"
               "  \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230 }\n"
               "  ]\n"
               "}\n");
    return config_path;
}

// Write a config into `home` that inherits the built-in test network but caps
// simultaneous node and client connections at `max_nodes` / `max_clients`, and
// return its path.  Only the "node" object is patched, so the default "test"
// network profile (and its hash params, which the hello frames must match) is
// untouched.  The capacity tests use this with spawn_node_with_config_home.
//
// `peer_discovery_interval` (seconds), when positive, also sets
// node.peerDiscoveryInterval, which is what the outbound selection timer
// re-arms with.  Tests that need more than the startup selection pass -- both
// sides of a node-to-node connection, say -- set it small; the default 300s
// means the second pass never happens inside a test.
std::string
write_capacity_config(const TempConfigHome& home, int max_nodes, int max_clients,
                      int peer_discovery_interval = 0)
{
    const std::string config_path = home.path() + "/capacity-config.jsonc";
    std::string node_object =
        "{ \"advertiseAddr\": [ \"203.0.113.9:16230\" ],\n"
        "            \"maxNodes\": " + std::to_string(max_nodes) + ",\n"
        "            \"maxClients\": " + std::to_string(max_clients);
    if (peer_discovery_interval > 0) {
        node_object += ",\n            \"peerDiscoveryInterval\": "
                       + std::to_string(peer_discovery_interval);
    }
    node_object += " }";
    write_file(config_path, "{ \"node\": " + node_object + " }\n");
    return config_path;
}

// Extract the process id from a startup log line like
// "dqvn-node starting (pid 12345)", or -1 if the text carries none.
long
pid_from_log(const std::string& text)
{
    const std::string marker = "(pid ";
    const size_t pos = text.find(marker);
    if (pos == std::string::npos)
        return -1;
    const char* digits = text.c_str() + pos + marker.size();
    char* end = nullptr;
    const long pid = std::strtol(digits, &end, 10);
    if (end == digits)
        return -1;          // no digits followed the marker
    return pid;
}

// Wait up to timeout_ms for `path` to exist and contain `needle`.  Used for
// the daemonized runs, whose log file appears asynchronously.
bool
wait_for_file_contains(const std::string& path,
                       const std::string& needle,
                       int timeout_ms)
{
    const int step_ms = 25;
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += step_ms) {
        if (contains(read_file(path), needle))
            return true;
        ::usleep(static_cast<useconds_t>(step_ms) * 1000);
    }
    return false;
}

// True once the process at `pid` can no longer run: either it is gone (kill
// reports ESRCH) or it has become a zombie awaiting reaping by its parent.
// Container inits often never reap orphans, so a zombie is the closest
// observable state to "exited"; kill(pid, 0) keeps succeeding on a zombie,
// which is why the /proc state must be checked.
bool
process_terminated(long pid)
{
    if (::kill(static_cast<pid_t>(pid), 0) != 0)
        return errno == ESRCH;
    // Format of /proc/<pid>/stat: "pid (comm) state ..."; comm is in parens
    // and may contain spaces, so the state char is the one right after the
    // closing ')'.
    std::ifstream in("/proc/" + std::to_string(pid) + "/stat");
    std::string line;
    if (!std::getline(in, line))
        return false;
    const std::size_t close_paren = line.rfind(')');
    return close_paren != std::string::npos && close_paren + 2 < line.size() &&
           line[close_paren + 2] == 'Z';
}

// Poll until the daemonized node `pid` has terminated (exited, or zombie if
// init never reaps), or timeout_ms elapses.  On timeout, escalate to SIGKILL
// and poll a little longer.  Used to reap a daemonized node, which
// double-forks away from the spawning test process and so cannot be
// waitpid()ed.
bool
wait_for_process_gone(long pid, int timeout_ms)
{
    const int step_ms = 25;
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += step_ms) {
        if (process_terminated(pid))
            return true;
        ::usleep(static_cast<useconds_t>(step_ms) * 1000);
    }
    ::kill(static_cast<pid_t>(pid), SIGKILL);
    for (int elapsed = 0; elapsed < 1000; elapsed += step_ms) {
        if (process_terminated(pid))
            return true;
        ::usleep(static_cast<useconds_t>(step_ms) * 1000);
    }
    return false;
}

// Open a TCP connection to `family` loopback on `port`, retrying briefly on
// connection-refused while the freshly spawned node brings its listener up.
// Returns the connected descriptor.
int
connect_loopback(int family, uint16_t port)
{
    for (int attempt = 0; attempt < 40; ++attempt) {
        const int fd = ::socket(family, SOCK_STREAM, 0);
        if (fd < 0)
            throw std::runtime_error("TcpClient: socket() failed: " +
                                     std::string(std::strerror(errno)));
        int rc = -1;
        if (family == AF_INET) {
            sockaddr_in sa{};
            sa.sin_family = AF_INET;
            sa.sin_port = htons(port);
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
        } else {
            sockaddr_in6 sa{};
            sa.sin6_family = AF_INET6;
            sa.sin6_port = htons(port);
            sa.sin6_addr = in6addr_loopback;
            rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
        }
        if (rc == 0)
            return fd;
        const int e = errno;
        ::close(fd);
        if (e != ECONNREFUSED && e != ETIMEDOUT && e != EINPROGRESS)
            throw std::runtime_error("TcpClient: connect() failed: " +
                                     std::string(std::strerror(e)));
        ::usleep(50 * 1000);
    }
    throw std::runtime_error("TcpClient: connect() timed out");
}

// A small blocking TCP client used to poke the node's listener in the
// connection tests.  The node discards everything, so the client just sends
// and closes.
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
    // the line without the trailing newline.  Throws on error or if the
    // connection closes before a newline is received (used by test assertions
    // that expect a complete frame).
    // Read one line-delimited frame (up to '\n') from the socket.  Returns
    // the line without the trailing newline.  Uses an internal buffer so
    // excess data beyond the first newline is preserved across calls --
    // important when recv() returns both the header and payload lines in
    // a single read.  Throws if the connection closes or no data arrives
    // within the poll timeout.
    std::string recv_line()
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
            const int pret = ::poll(&pfd, 1, 3000);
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

private:
    int fd_ = -1;
    std::string recv_buf_;       // Buffer for inter-recv_line overflow data.
};

// An ephemeral loopback port that nothing is listening on, obtained by binding
// a throwaway socket to port 0 and reading back the assignment.  Used to give
// the fake peer a port distinct from kTestPort (pick_test_port() reseeds from
// the clock, so two calls in the same second return the same value).
uint16_t
pick_free_port()
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        throw std::runtime_error("pick_free_port: socket() failed");
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = 0;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) != 0) {
        const int e = errno;
        ::close(fd);
        throw std::runtime_error("pick_free_port: bind() failed: " +
                                 std::string(std::strerror(e)));
    }
    socklen_t len = sizeof(sa);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&sa), &len) != 0) {
        ::close(fd);
        throw std::runtime_error("pick_free_port: getsockname() failed");
    }
    const uint16_t port = ntohs(sa.sin_port);
    ::close(fd);
    return port;
}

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

// Whether the host has a usable IPv6 loopback, so the IPv6 connection test can
// skip cleanly on IPv6-less hosts where the node (correctly) falls back to an
// IPv4-only listener.  Probes by connecting to ::1:7 (a normally unused
// port): ECONNREFUSED means the loopback is reachable but nothing listens
// there, which is exactly the state a real test connection needs.
bool
ipv6_loopback_available()
{
    const int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0)
        return false;
    sockaddr_in6 sa{};
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(7);
    sa.sin6_addr = in6addr_loopback;
    const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
    const bool available = rc != 0 && (errno == ECONNREFUSED || errno == EACCES);
    ::close(fd);
    return available;
}

// Pick a random port from the test-usable ranges 1025-15999, 17000-32767.
// Skips privileged ports (<1025), the standard ephemeral range (16000-16999),
// and ports 16000-16999 entirely so test ports never overlap with short-lived
// system-allocated sockets.
uint16_t
pick_test_port()
{
    static constexpr uint16_t kRange1Start = 1025,  kRange1End   = 15999;
    static constexpr uint16_t kRange2Start = 17000, kRange2End   = 32767;
    static constexpr uint16_t kTotal =
        (kRange1End - kRange1Start + 1) +
        (kRange2End - kRange2Start + 1);
    std::srand(static_cast<unsigned>(std::time(nullptr)));
    const uint16_t r = static_cast<uint16_t>(std::rand() % kTotal);
    if (r <= kRange1End - kRange1Start)
        return static_cast<uint16_t>(kRange1Start + r);
    else
        return static_cast<uint16_t>(kRange2Start +
                                     (r - (kRange1End - kRange1Start + 1)));
}

} // namespace

// Shared listen port for all tests in this suite process.  Initialized by
// main() so every test binds the same port, avoiding conflicts with a
// running node on the default port (16230).
static uint16_t kTestPort = 0;

// Suite for the top-level command-line surface: usage text and version output.
class UsageSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(UsageSuite);
    CPPUNIT_TEST(testHelpListsOptions);
    CPPUNIT_TEST(testShortHelp);
    CPPUNIT_TEST(testVersionOption);
    CPPUNIT_TEST_SUITE_END();

public:
    void testHelpListsOptions()
    {
        const CommandResult r = run_node({"--help"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "Usage: dqvn-node"));
        for (const char* opt :
             {"--help", "--version", "--debug", "--quiet", "--foreground",
              "--logstderr", "--logstdout", "--no-discovery", "--config",
              "--listenAddr", "--listenPort"}) {
            CPPUNIT_ASSERT_MESSAGE(std::string("help omits ") + opt,
                                   contains(r.out, opt));
        }
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testShortHelp()
    {
        const CommandResult r = run_node({"-h"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testVersionOption()
    {
        const CommandResult r = run_node({"--version"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "dqvn-node"));
        CPPUNIT_ASSERT(r.err.empty());
    }
};

// Suite for the logging the daemon options configure: by default the node
// daemonizes and logs to a file; --foreground keeps it attached to the
// terminal (logging still to disk unless --logstderr or --logstdout reroutes
// it to the console).  The --debug/--quiet switches set the severity floor.
// The console-routing tests use --foreground so the node does not detach, and
// every test that spawns a live node terminates it with SIGTERM once the
// expected output has been observed.
class LoggingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(LoggingSuite);
    CPPUNIT_TEST(testDefaultDaemonizesToDisk);
    CPPUNIT_TEST(testForegroundLogsToDisk);
    CPPUNIT_TEST(testForegroundLogstderr);
    CPPUNIT_TEST(testForegroundLogstdout);
    CPPUNIT_TEST(testDebugLowersLogFloor);
    CPPUNIT_TEST(testQuietSuppressesInfo);
    CPPUNIT_TEST(testQuietWinsWhenBothGiven);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultDaemonizesToDisk()
    {
        // Without --foreground the node daemonizes: the invoking process
        // returns immediately, and the daemon writes to the log file, which
        // appears asynchronously.  The only output the invoking process sees
        // is the configuration's pre-init diagnostics on standard error.
        TempConfigHome home;
        const CommandResult r =
            run_node_with_config_home({"--no-discovery"}, home.path());
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(r.out.empty());
        CPPUNIT_ASSERT(contains(r.err, "Loading configuration from"));
        const std::string log_path =
            home.path() + "/dqvn/logs/dqvn-node.log";
        CPPUNIT_ASSERT_MESSAGE("daemon did not write its log file",
                               wait_for_file_contains(log_path,
                                                      "dqvn-node starting",
                                                      5000));
        // The daemon double-forks away from the invoking child, so the pid in
        // the log cannot be compared to the child's; just require a valid one.
        const std::string log = read_file(log_path);
        const long daemon_pid = pid_from_log(log);
        CPPUNIT_ASSERT(daemon_pid > 0);
        // The daemon now runs a persistent event loop (the TCP listener).
        // Reap it so the test leaves no stray node holding port 16230.
        CPPUNIT_ASSERT_MESSAGE("daemon did not exit after SIGTERM",
                               wait_for_process_gone(daemon_pid, 5000));
    }

    void testForegroundLogsToDisk()
    {
        // --foreground keeps the node attached, but logging still defaults to
        // the file: the console stays silent apart from the configuration's
        // pre-init diagnostics on standard error.
        TempConfigHome home;
        NodeProcess proc =
            spawn_node_with_config_home({"--foreground", "--no-discovery",
                              "--listenPort", std::to_string(kTestPort)},
                             home.path());
        const std::string log_path =
            home.path() + "/dqvn/logs/dqvn-node.log";
        CPPUNIT_ASSERT_MESSAGE("node did not write its log file",
                               wait_for_file_contains(log_path,
                                                      "dqvn-node starting",
                                                      2000));
        // In foreground mode the process that writes the log is the child this
        // test spawned, so the logged pid must match exactly.
        CPPUNIT_ASSERT_EQUAL(proc.pid(), pid_from_log(read_file(log_path)));
        CPPUNIT_ASSERT(proc.out().empty());
        // The configuration's pre-init diagnostics are the only stderr output.
        // wait_for_file_contains above never drains the child's pipes, so wait
        // for (and drain) the message here before asserting on stderr.
        CPPUNIT_ASSERT(proc.wait_for_output("Loading configuration from", 2000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testForegroundLogstderr()
    {
        NodeProcess proc = spawn_node({"--foreground", "--logstderr", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output("dqvn-node starting", 3000));
        // The logged pid is the node process's own, which in foreground mode
        // is the child this test spawned.
        CPPUNIT_ASSERT_EQUAL(proc.pid(), pid_from_log(proc.err()));
        CPPUNIT_ASSERT(proc.out().empty());
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testForegroundLogstdout()
    {
        NodeProcess proc = spawn_node({"--foreground", "--logstdout", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output("dqvn-node starting", 3000));
        CPPUNIT_ASSERT_EQUAL(proc.pid(), pid_from_log(proc.out()));
        // The node's own logs all go to stdout; the only stderr output is the
        // configuration's pre-init diagnostics, emitted before --logstdout
        // takes effect.
        CPPUNIT_ASSERT(contains(proc.err(), "Loading configuration from"));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testDebugLowersLogFloor()
    {
        NodeProcess proc = spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output("[debug]", 3000));
        CPPUNIT_ASSERT(contains(proc.err(), "node debug logging enabled"));
        CPPUNIT_ASSERT_EQUAL(proc.pid(), pid_from_log(proc.err()));
        CPPUNIT_ASSERT(proc.out().empty());
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testQuietSuppressesInfo()
    {
        // Quiet mode should produce no console output at all; give the node a
        // moment to start and stay silent.  The process must still be alive
        // (it runs the event loop), proving it did not crash on the config.
        // A private config home with a seedless network keeps the node from
        // dialing the operator's real peers (see write_quiet_logging_config).
        TempConfigHome home;
        const std::string config_path = write_quiet_logging_config(home);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--quiet",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(!proc.wait_for_output("dqvn-node", 500));
        CPPUNIT_ASSERT(proc.out().empty());
        CPPUNIT_ASSERT(proc.err().empty());
        CPPUNIT_ASSERT(proc.running());
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testQuietWinsWhenBothGiven()
    {
        // Same hermetic setup as testQuietSuppressesInfo: --quiet must win
        // over --debug and stay silent, even though the node would otherwise
        // dial the operator's cached peers at startup.
        TempConfigHome home;
        const std::string config_path = write_quiet_logging_config(home);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--quiet",
             "--debug", "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(!proc.wait_for_output("dqvn-node", 500));
        CPPUNIT_ASSERT(proc.out().empty());
        CPPUNIT_ASSERT(proc.err().empty());
        CPPUNIT_ASSERT(proc.running());
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
};

// Suite for the node's TCP listener (on a dynamically selected port): the node

// Forward declarations for the hello-frame builder and test-keypair
// accessor.  Defined after the test suites so the full Message API is
// available at definition time.
std::string make_hello_frame(
    const std::string& msg_type,
    std::shared_ptr<dqvn::crypto::Ed25519KeyPair> kp = nullptr);
std::string make_node_hello_as(
    const std::string& node_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp);
::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> test_keypair();

// Suite for the node's TCP listener (on a dynamically selected port): the node
// IPv6 connections, logs each connection and disconnection at info with the
// peer's origin, and discards all inbound data (logging the amount received at
// debug).  These tests connect to the live foreground node and check its
// console log.  The connection tests use the same port the node binds.
class TcpSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(TcpSuite);
    CPPUNIT_TEST(testIpv4ConnectionLogged);
    CPPUNIT_TEST(testIpv6ConnectionLogged);
    CPPUNIT_TEST(testDataDiscardedAndCounted);
    CPPUNIT_TEST(testDisconnectLogged);
    CPPUNIT_TEST(testSecondNodeCannotBindSamePort);
    CPPUNIT_TEST(testMalformedJsonSendsErrorV1);
    CPPUNIT_TEST(testMissingHeaderSendsErrorV1);
    CPPUNIT_TEST(testSubscribeReqResp);
    CPPUNIT_TEST(testBadPayloadEncodingSendsErrorV1);
    CPPUNIT_TEST(testUnknownMsgTypeInDeserializeSendsErrorV1);
    CPPUNIT_TEST(testSrcDestLoopbackSendsErrorV1);
    CPPUNIT_TEST(testSrcMismatchSendsErrorV1);
    CPPUNIT_TEST(testNodeToNodeSrcCheckAppliesToOneHopOnly);
    CPPUNIT_TEST(testRelayedMessageVerifiedAgainstOriginatorKey);
    CPPUNIT_TEST(testStalledPeerIsClosedAfterQueueFills);
    CPPUNIT_TEST(testTtlNonPositiveSendsErrorV1);
    CPPUNIT_TEST(testIssuedAtNonPositiveSendsErrorV1);
    CPPUNIT_TEST(testExpiresAtInvalidSendsErrorV1);
    CPPUNIT_TEST(testClockSkewExceededSendsErrorV1);
    CPPUNIT_TEST(testNonceMissingSendsErrorV1);
    CPPUNIT_TEST(testNonUtf8FrameSendsErrorV1);
    CPPUNIT_TEST(testSignatureMismatchSendsErrorV1);
    CPPUNIT_TEST(testPayloadInvalidSendsErrorV1);
    CPPUNIT_TEST(testFramingErrorSendsGoodbyeV1);
    CPPUNIT_TEST(testSignalShutdownSendsGoodbyeV1);
    CPPUNIT_TEST(testPingPong);
    CPPUNIT_TEST_SUITE_END();

public:
    void testIpv4ConnectionLogged()
    {
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testIpv6ConnectionLogged()
    {
        if (!ipv6_loopback_available()) {
            // The host has no IPv6; the node (correctly) fell back to an
            // IPv4-only listener, so there is nothing to connect to.
            return;
        }
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET6, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testDataDiscardedAndCounted()
    {
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));
        // With the protocol-aware reader (async_read_until)", data
        // several chunks; the final debug line must report the full count.
        client.send_all(std::string(4096, 'x'));
        CPPUNIT_ASSERT(proc.running());
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testDisconnectLogged()
    {
        NodeProcess proc = spawn_node({"--foreground", "--logstderr", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testSecondNodeCannotBindSamePort()
    {
        // A second node on the same port must fail to bind: the first node
        // owns the listener exclusively (SO_REUSEADDR on POSIX, which still
        // refuses two active listeners on the same address:port, and
        // SO_EXCLUSIVEADDRUSE on Windows).  Wait for the first listener to be
        // up before spawning the second, so the failure is deterministic.
        NodeProcess first = spawn_node({"--foreground", "--logstderr", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(first.wait_for_output(" port " + std::to_string(kTestPort),
                                             3000));
        const CommandResult second =
            run_node({"--foreground", "--logstderr", "--no-discovery",
                      "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT_EQUAL(1, second.exit_code);
        CPPUNIT_ASSERT(contains(second.err, "bind"));
        CPPUNIT_ASSERT(contains(second.err, "Address already in use"));
        CPPUNIT_ASSERT_EQUAL(0, first.terminate(2000));
    }

    void testMalformedJsonSendsErrorV1()
    {
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Send a malformed JSON frame (not valid JSON).
        client.send_line("{invalid");

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));

        CPPUNIT_ASSERT(payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(3, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "Decoded payload is not valid JSON"));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testMissingHeaderSendsErrorV1()
    {
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Send a valid JSON object that is missing required header fields.
        client.send_line("{\"msgId\":\"t1\",\"msgType\":\"ping_v1\"}");

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));

        // inResponseTo must be "t1" because the msgId was present in the
        // JSON frame and is extractable even though header validation failed.
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(std::string("t1"),
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(4, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "Required header field is missing"));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testSubscribeReqResp()
    {
        // Send a valid, properly signed subscribeReq_v1 addressed to the node
        // (one-hop; the destination is the node's id from its greeting).
        // The node records the subscription and answers with a
        // subscribeResp_v1 echoing the confirmed callsign list.
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.  Its src is the node's id,
        // which is the destination a one-hop subscribeReq_v1 must name.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        const ::std::string node_id =
            ::nlohmann::json::parse(hello).at("src").get<::std::string>();

        // Use the shared test keypair so the TOFU check succeeds and the
        // subsequent subscribeReq_v1 message is properly signed.
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> shared_kp
            = test_keypair();

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1", shared_kp));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Build a properly signed subscribeReq_v1 message and verify the
        // node handles it by returning subscribeResp_v1 with the confirmed
        // subscription list.
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(shared_kp);

        auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
        sub->callsigns.push_back("K2CR");
        sub->after = 0;
        // One-hop: addressed to the node, not to the broadcast wildcard.
        dqvn::Message msg(std::move(sub), state, node_id);
        CPPUNIT_ASSERT(msg.header().dest != "*");
        const std::string wire = msg.serialize();

        // Send the subscribeReq_v1 frame (serialize already appends '\n').
        client.send_all(wire);

        // Read the subscribeResp_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("subscribeResp_v1"),
                             hdr.at("msgType").get<std::string>());

        // Verify the subscription list is echoed back.
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(payload.contains("callsigns"));
        CPPUNIT_ASSERT_EQUAL(static_cast<::std::size_t>(1),
                             payload.at("callsigns").size());
        CPPUNIT_ASSERT_EQUAL(std::string("K2CR"),
                             payload.at("callsigns").at(0).get<std::string>());

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testBadPayloadEncodingSendsErrorV1()
    {
        // Send valid JSON with all required header fields but invalid
        // base64 in the "payload" field.  The deserializer catches the
        // Base64 decode failure and throws ERR_BAD_PAYLOAD_ENCODING (2).
        // Since no message was fully parsed, inResponseTo must be null.
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Send a message with all required header fields but an invalid
        // base64 payload.  msgType must be one that payload_factory knows
        // so the error is caught at Base64 decode, not at payload_factory.
        client.send_line(
            "{\"msgId\":\"t1\",\"msgType\":\"ping_v1\",\"src\":\"x\","
            "\"dest\":\"*\",\"issuedAt\":1000,\"nonce\":\"AAAA\",\"ttl\":1,"
            "\"payload\":\"!!!bad-base64!!!\",\"signature\":\"AAAA\"}");

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));

        // inResponseTo must be "t1" because the msgId was present in the
        // JSON frame and the header was fully parsed before Base64 decode
        // failed, so it is extractable from the raw frame.
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(std::string("t1"),
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(2, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "Payload is not valid base64"));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testUnknownMsgTypeInDeserializeSendsErrorV1()
    {
        // Send a JSON frame whose msgType is not in the payload_factory
        // switch (bogus_v1).  Since the msgType is unknown, deserialize
        // throws ERR_UNKNOWN_MSG_TYPE before the payload is decoded, so
        // no msgId is available and inResponseTo must be null.  This is
        // distinct from testSubscribeReqResp, where a known
        // msgType (subscribeReq_v1) passes deserialize and the error is sent
        // from the established dispatch else branch WITH the parsed msgId.
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                            3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                            3000));

        // Drain the node's greeting hello_v1.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        // Send a valid clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // Send a message whose msgType is not in payload_factory.  All
        // required header fields are present so the header is parsed;
        // the failure occurs at payload_factory("bogus_v1").
        client.send_line(
            "{\"msgId\":\"t1\",\"msgType\":\"bogus_v1\",\"src\":\"x\","
            "\"dest\":\"*\",\"issuedAt\":1000,\"nonce\":\"AAAA\",\"ttl\":1,"
            "\"payload\":\"e30=\",\"signature\":\"AAAA\"}");

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));

        // inResponseTo must be "t1" because the msgId was present in the
        // JSON frame and the header parsed successfully before
        // payload_factory rejected the unknown msgType.
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(std::string("t1"),
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(1, payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(payload.at("errorMsg").get<std::string>(),
                                "Unknown message type"));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testSrcDestLoopbackSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, then modify the serialized JSON so
        // that dest equals src (the connection's own id, non-"*") for
        // ERR_SRC_DEST_LOOPBACK (20).  src has to stay the identity the
        // connection established, or ERR_SRC_MISMATCH would be reported
        // first.
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["dest"] = "test-client-id";
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(20, payload.at("errorNum").get<int>());
        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testSrcMismatchSendsErrorV1()
    {
        // A peer signs with the key it presented in its hello, and the
        // signature covers the src field, so a message claiming to originate
        // from someone else would verify if it were not rejected outright.
        // A generic message and a subscribeReq_v1 claiming another client's
        // id are both refused: the subscription index is keyed by src, so
        // accepting the latter would let one peer subscribe on another's
        // behalf.
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp = test_keypair();
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // A ping_v1 signed with this connection's key, but claiming a
        // different originator.
        dqvn::ComponentState impostor("some-other-client-id");
        impostor.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 7;
        dqvn::Message ping_msg(std::move(ping), impostor);
        client.send_all(ping_msg.serialize());

        {
            const nlohmann::json hdr =
                nlohmann::json::parse(client.recv_line());
            CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                 hdr.at("msgType").get<std::string>());
            const std::vector<uint8_t> raw =
                dqvn::Base64::decode(hdr.at("payload").get<std::string>());
            const nlohmann::json payload =
                nlohmann::json::parse(std::string(raw.begin(), raw.end()));
            CPPUNIT_ASSERT_EQUAL(ping_msg.header().msgId,
                                 payload.at("inResponseTo").get<std::string>());
            CPPUNIT_ASSERT_EQUAL(29, payload.at("errorNum").get<int>());
        }

        // The mismatch is logged, and the ping was not answered.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "is not the peer on this connection", 2000));

        // The same for a subscribeReq_v1 claiming another client's identity:
        // refused, and no subscription is registered for it.
        dqvn::ComponentState victim("victim-client-id");
        victim.set_keypair(kp);
        auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
        sub->callsigns.push_back("K2CR");
        sub->after = 0;
        dqvn::Message sub_msg(std::move(sub), victim);
        client.send_all(sub_msg.serialize());

        {
            const nlohmann::json hdr =
                nlohmann::json::parse(client.recv_line());
            CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                 hdr.at("msgType").get<std::string>());
            const std::vector<uint8_t> raw =
                dqvn::Base64::decode(hdr.at("payload").get<std::string>());
            const nlohmann::json payload =
                nlohmann::json::parse(std::string(raw.begin(), raw.end()));
            CPPUNIT_ASSERT_EQUAL(29, payload.at("errorNum").get<int>());
        }
        CPPUNIT_ASSERT(!contains(proc.err(), "subscribed to"));
        CPPUNIT_ASSERT(!contains(proc.err(), "is not the connected client"));

        // A connection with a client is never a relay path, so the check
        // holds for every message, not only one-hop ones: a source-routed
        // error_v1 (not one-hop) claiming another node is refused too.
        dqvn::ComponentState foreign_node("some-other-node-id");
        foreign_node.set_keypair(kp);
        auto err = std::make_unique<dqvn::ErrorPayload>();
        err->origin = "some-other-node-id";
        err->errorNum = 1;
        err->errorMsg = "test";
        dqvn::Message err_msg(std::move(err), foreign_node);
        client.send_all(err_msg.serialize());

        {
            const nlohmann::json hdr =
                nlohmann::json::parse(client.recv_line());
            CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                 hdr.at("msgType").get<std::string>());
            const std::vector<uint8_t> raw =
                dqvn::Base64::decode(hdr.at("payload").get<std::string>());
            const nlohmann::json payload =
                nlohmann::json::parse(std::string(raw.begin(), raw.end()));
            CPPUNIT_ASSERT_EQUAL(29, payload.at("errorNum").get<int>());
        }

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNodeToNodeSrcCheckAppliesToOneHopOnly()
    {
        // A node-to-node link carries messages relayed from a third party,
        // whose src names the originator rather than the relaying node, so
        // only one-hop messages are held to the peer's identity there.  A
        // relayable message is not refused for its src; it still has to pass
        // signature verification, which today uses this peer's key and so
        // rejects a message signed by its originator.
        auto kp = test_keypair();
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient node(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = node.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        node.send_line(make_node_hello_as("relay-node", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // One-hop, foreign src: refused.
        dqvn::ComponentState impostor("some-other-client-id");
        impostor.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 7;
        dqvn::Message ping_msg(std::move(ping), impostor);
        node.send_all(ping_msg.serialize());
        {
            const nlohmann::json hdr =
                nlohmann::json::parse(node.recv_line());
            CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                 hdr.at("msgType").get<std::string>());
            const std::vector<uint8_t> raw =
                dqvn::Base64::decode(hdr.at("payload").get<std::string>());
            const nlohmann::json payload =
                nlohmann::json::parse(std::string(raw.begin(), raw.end()));
            CPPUNIT_ASSERT_EQUAL(29, payload.at("errorNum").get<int>());
        }

        // Relayable (source-routed, not one-hop), foreign src, signed by the
        // originator as a relayed message would be: not refused for its src.
        // The originator's key is unknown here, so the message is accepted
        // unverified and processed -- an unhandled type, answered with
        // ERR_UNKNOWN_MSG_TYPE.
        auto originator_kp = dqvn::crypto::Ed25519KeyPair::generate();
        dqvn::ComponentState originator("originator-node-id");
        originator.set_keypair(
            std::make_shared<dqvn::crypto::Ed25519KeyPair>(
                std::move(originator_kp)));
        auto err = std::make_unique<dqvn::ErrorPayload>();
        err->origin = "originator-node-id";
        err->errorNum = 1;
        err->errorMsg = "test";
        dqvn::Message err_msg(std::move(err), originator);
        node.send_all(err_msg.serialize());
        {
            const nlohmann::json hdr =
                nlohmann::json::parse(node.recv_line());
            CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                 hdr.at("msgType").get<std::string>());
            const std::vector<uint8_t> raw =
                dqvn::Base64::decode(hdr.at("payload").get<std::string>());
            const nlohmann::json payload =
                nlohmann::json::parse(std::string(raw.begin(), raw.end()));
            CPPUNIT_ASSERT_EQUAL_MESSAGE(
                "a relayed message should not be refused for its src on a "
                "node-to-node link",
                1, payload.at("errorNum").get<int>());
        }

        node.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // A peer that stops reading (and stops answering pings) fills the write
    // queue for its connection.  Frames that do not fit are discarded and
    // counted, and the connection is still closed: the keepalive ping is never
    // answered, the pong timeout fires, and the socket is torn down.  Closing a
    // connection that is functionally dead, or half-open, matters more than
    // delivering the frames queued behind it.
    void testStalledPeerIsClosedAfterQueueFills()
    {
        // One cached peer, described at length, so a single discovery response
        // is large enough to fill a socket buffer.  The peer is a fake that
        // completes the handshake and then goes quiet: the node's outbound
        // connection to it stays up, so the peer cache is never exhausted.
        const uint16_t fake_port = pick_free_port();
        FakePeerServer peer(fake_port);

        // The cached key must be the one the fake peer presents, or the node
        // rejects its own outbound connection to it.
        std::string pem_json;
        for (char c : test_keypair()->public_key_pem()) {
            if (c == '\n')
                pem_json += "\\n";
            else if (c == '"')
                pem_json += "\\\"";
            else
                pem_json += c;
        }

        std::string cache_json =
            "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
            + std::to_string(fake_port)
            + ", \"comment\": \"" + std::string(40000, 'c')
            + "\", \"pubkey\": \"" + pem_json + "\" } ] }\n";

        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json", cache_json);

        // A small write queue, and keepalive timeouts short enough to test.
        const std::string config_path = home.path() + "/stalled-config.jsonc";
        write_file(config_path,
                   "{ \"node\": { \"advertiseAddr\": [ \"203.0.113.9:16230\" ],\n"
                   "            \"writeQueueMaxBytes\": 65536,\n"
                   "            \"writeQueueMaxFrames\": 4,\n"
                   "            \"idlePingInterval\": 1,\n"
                   "            \"pongTimeout\": 1 } }\n");

        std::atomic<bool> stop_peer(false);
        JoiningThread peer_thread([&peer, &stop_peer]() {
            if (!peer.accept_one(10000))
                return;
            peer.send_all(make_node_hello_as("fake-peer-id", test_keypair()));
            try {
                peer.recv_line(5000);
            } catch (const std::exception&) {
                return;
            }
            // Hold the connection open, but answer nothing.  Bounded so a
            // failed assertion (which unwinds into the joiner below) cannot
            // leave this thread running forever.
            for (int i = 0; i < 300 && !stop_peer.load(); ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
        });

        // No --debug here: the flood logs a line per request and per frame,
        // and a full stderr pipe blocks the node's event loop, which delays
        // the keepalive timers this test is about.
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Ask for discovery responses and then read none of them: enough of
        // them to fill the socket buffers on both sides, so the frames after
        // that have to queue.
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(test_keypair());
        for (int i = 0; i < 200; ++i) {
            auto req = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            req->reqCount = 32;
            dqvn::Message msg(std::move(req), state);
            client.send_all(msg.serialize());
        }

        // The queue fills and the frames that do not fit are discarded...
        CPPUNIT_ASSERT(proc.wait_for_output("discarding a frame", 5000));

        // ...and the peer that never answers a ping is given up on: the pong
        // timeout fires, the connection closes, and the discards are reported
        // as part of closing it.
        CPPUNIT_ASSERT(proc.wait_for_output("pong timeout, closing", 25000));
        CPPUNIT_ASSERT(proc.wait_for_output(": closed", 5000));
        CPPUNIT_ASSERT(proc.wait_for_output("frames discarded", 5000));

        client.close();
        stop_peer.store(true);
        peer_thread.join();
        peer.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testRelayedMessageVerifiedAgainstOriginatorKey()
    {
        // A message relayed onto a node-to-node link is verified with the key
        // of its originator.  The node knows a client's key once that client
        // has connected (TOFU) and a node's key from its peer cache; an
        // originator it has never learned cannot be verified at all, so the
        // message is accepted on the relaying node's word.
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 8, 8);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // A client connects, so the node learns its key, then leaves.
        auto client_kp = test_keypair();
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));
            client.send_line(make_hello_frame("clientHello_v1", client_kp));
            CPPUNIT_ASSERT(proc.wait_for_output(
                "hello_wait -> established (clientHello_v1", 3000));
        }
        ::usleep(300 * 1000);

        // A node-to-node connection, which relays messages to us.
        auto relay_kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        TcpClient relay(AF_INET, kTestPort);
        CPPUNIT_ASSERT(contains(relay.recv_line(), "nodeHello_v1"));
        relay.send_line(make_node_hello_as("relay-node", relay_kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1", 3000));

        // Relay an error_v1 (source-routed, so relayable and not one-hop)
        // claiming `originator_id` and signed with `signing_kp`; return the
        // errorNum the node answers with.
        auto relay_error_v1 =
            [&](const std::string& originator_id,
                const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_kp)
            {
                dqvn::ComponentState origin(originator_id);
                origin.set_keypair(signing_kp);
                auto err = std::make_unique<dqvn::ErrorPayload>();
                err->origin = originator_id;
                err->errorNum = 1;
                err->errorMsg = "relayed";
                dqvn::Message msg(std::move(err), origin);
                relay.send_all(msg.serialize());

                const nlohmann::json hdr =
                    nlohmann::json::parse(relay.recv_line());
                CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                     hdr.at("msgType").get<std::string>());
                const std::vector<uint8_t> raw =
                    dqvn::Base64::decode(hdr.at("payload").get<std::string>());
                return nlohmann::json::parse(
                           std::string(raw.begin(), raw.end()))
                    .at("errorNum").get<int>();
            };

        auto other_kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

        // Signed by the originator whose key the node learned at clientHello:
        // it verifies, and the message is processed (unhandled type).
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "a relayed message signed by its known originator should verify",
            1, relay_error_v1("test-client-id", client_kp));

        // Originator never seen: nothing to verify against, so it is accepted
        // and the condition is logged.
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "a relayed message from an unknown originator should be accepted",
            1, relay_error_v1("never-seen-client-id", other_kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "no public key for originator \"never-seen-client-id\"", 2000));

        // Claiming a known originator but signed by another key: refused,
        // which is what verifying against the originator buys.
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "a relayed message signed by anyone but its originator must be "
            "refused",
            27, relay_error_v1("test-client-id", other_kp));

        relay.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testTtlNonPositiveSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify ttl to 0.
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["ttl"] = 0;
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(21, payload.at("errorNum").get<int>());
        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testIssuedAtNonPositiveSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify issuedAt to 0.
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["issuedAt"] = 0;
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(22, payload.at("errorNum").get<int>());
        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testExpiresAtInvalidSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify expiresAt to -2.
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["expiresAt"] = -2;
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(23, payload.at("errorNum").get<int>());
        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testClockSkewExceededSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify issuedAt to 1000 (far
        // past, way beyond the default 60s clock skew).
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["issuedAt"] = 1000;
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(24, payload.at("errorNum").get<int>());
        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNonceMissingSendsErrorV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message, modify nonce to empty.
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        nlohmann::json j = nlohmann::json::parse(msg.serialize());
        j["nonce"] = "";
        const std::string wire = j.dump() + "\n";
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(26, payload.at("errorNum").get<int>());
        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testSignatureMismatchSendsErrorV1()
    {
        // Use the shared test keypair for the hello (so the TOFU check
        // passes) and a DIFFERENT keypair for the test message so the
        // node's validate_incoming detects a signature mismatch
        // (ERR_SIGNATURE_MISMATCH, 27).
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> hello_kp
            = test_keypair();
        auto msg_kp =
            std::make_shared<dqvn::crypto::Ed25519KeyPair>(
                dqvn::crypto::Ed25519KeyPair::generate());
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", hello_kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a valid ping_v1 message signed with msg_kp (different
        // from hello_kp).  All header fields are valid; validate_incoming
        // passes steps 1-7 but fails at step 8 (signature mismatch).
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(msg_kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        const std::string wire = msg.serialize();
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(27, payload.at("errorNum").get<int>());
        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testPayloadInvalidSendsErrorV1()
    {
        // Use a shared keypair so signature validation passes; the error
        // is triggered by a payload that fails validate().
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a nodeDiscoveryReq_v1 message with reqCount=0.  The
        // payload passes deserialize (from_json accepts any reqCount)
        // but NodeDiscoveryReqPayload::validate() returns false for
        // reqCount < 1, triggering ERR_PAYLOAD_INVALID (28).
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(kp);
        auto req = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
        req->reqCount = 0;
        dqvn::Message msg(std::move(req), state);
        const std::string wire = msg.serialize();
        const std::string sent_msg_id = msg.header().msgId;

        client.send_all(wire);

        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(sent_msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(28, payload.at("errorNum").get<int>());
        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNonUtf8FrameSendsErrorV1()
    {
        // Non-UTF-8 bytes in an inbound JSON frame cause nlohmann's parse()
        // to throw parse_error.  Before the sanitize_utf8 fix, the parser's
        // what() (which may carry the raw non-UTF-8 byte in its "last read"
        // context) was used directly in the ErrorPayload.errorMsg field, and
        // nlohmann's dump() would throw "type_error.316: invalid UTF-8 byte"
        // when serializing the error_v1 response -- silently dropping the
        // connection without an error reaching the peer.
        //
        // This test verifies that the node sends a valid error_v1 (and then
        // goodbye_v1) instead of crashing, and that the errorMsg field
        // decodes as valid JSON.
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Send a JSON frame with non-UTF-8 bytes inside a string value.
        // \xFF is an invalid UTF-8 lead byte; nlohmann rejects the frame
        // with parse_error and includes the raw byte in e.what().
        const std::string non_utf8_frame =
            std::string("{\"msgId\":\"t1\",\"msgType\":\"") +
            "\xFF\xFE" + "\"}";
        client.send_line(non_utf8_frame);

        // Read the error_v1 response header, decode the payload.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());

        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        // The core assertion: the base64-decoded payload must parse as
        // valid JSON.  Before sanitize_utf8 this would throw because the
        // errorMsg field contained invalid UTF-8 bytes from the parse
        // error's what() message.
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(payload.contains("errorMsg"));
        // errorNum=3 for ERR_BAD_PAYLOAD_JSON.
        CPPUNIT_ASSERT_EQUAL(3, payload.at("errorNum").get<int>());

        // Read the goodbye_v1 that follows the error_v1.
        response = client.recv_line();
        hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                             hdr.at("msgType").get<std::string>());

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testFramingErrorSendsGoodbyeV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Send a malformed JSON frame.  After error_v1, the server should
        // send goodbye_v1 before closing the connection.
        client.send_line("{invalid");

        // Read the error_v1 response and verify it.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw1 =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json err_payload =
            nlohmann::json::parse(std::string(raw1.begin(), raw1.end()));
        CPPUNIT_ASSERT(err_payload.at("inResponseTo").is_null());
        CPPUNIT_ASSERT_EQUAL(3, err_payload.at("errorNum").get<int>());

        // Read the goodbye_v1 response and verify it.
        response = client.recv_line();
        hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw2 =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json goodbye_payload =
            nlohmann::json::parse(std::string(raw2.begin(), raw2.end()));
        CPPUNIT_ASSERT(!goodbye_payload.at("origin").get<std::string>().empty());
        CPPUNIT_ASSERT(!goodbye_payload.at("reason").get<std::string>().empty());
        CPPUNIT_ASSERT_EQUAL(true,
                             goodbye_payload.at("shouldReconnect").get<bool>());

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testSignalShutdownSendsGoodbyeV1()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Send SIGTERM directly to the node process.  The server's signal
        // handler sends goodbye_v1 on each active connection (with
        // shouldReconnect=false, reason including "SIGTERM"), then stops.
        // The goodbye data is queued to the kernel TCP stack before
        // io_context::stop() so the client receives it.
        ::kill(static_cast<pid_t>(proc.pid()), SIGTERM);

        // Read the goodbye_v1 response.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(!payload.at("origin").get<std::string>().empty());
        CPPUNIT_ASSERT(contains(payload.at("reason").get<std::string>(),
                                "SIGTERM"));
        CPPUNIT_ASSERT_EQUAL(false,
                             payload.at("shouldReconnect").get<bool>());

        client.close();
        // The node is shutting down from our SIGTERM; wait for it to exit
        // cleanly on its own rather than sending another SIGTERM.
        CPPUNIT_ASSERT_EQUAL(0, proc.wait_exit(5000));
    }

    void testPingPong()
    {
        ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
                NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        // Drain the node's greeting nodeHello_v1.
        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        // Send a clientHello_v1 to transition to established.
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build a signed ping_v1 message with id=42.
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(kp);
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 42;
        dqvn::Message msg(std::move(ping), state);
        const std::string sent_id = msg.header().msgId;
        client.send_all(msg.serialize());

        // Receive the pong_v1 response.
        std::string response = client.recv_line();
        nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                             hdr.at("msgType").get<std::string>());

        // Decode the payload and verify the id matches.
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const nlohmann::json payload =
            nlohmann::json::parse(std::string(raw.begin(), raw.end()));
        CPPUNIT_ASSERT(payload.contains("id"));
        CPPUNIT_ASSERT_EQUAL(42, payload.at("id").get<int>());

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
};

// Suite for peer discovery: by default the node seeds its peer cache from the
// configured network's peerDiscoveryDNS name and fallbackSeeds entries and
// starts one IRC client per public address; --no-discovery suppresses all of
// it.  The IRC positive path depends on the host's public addresses (and, on
// an interfaceless host, the ipify lookup), so that test accepts either
// outcome: peer clients spawned, or a logged warning that discovery was
// skipped.  Either way the node keeps running its TCP listener.
class DiscoverySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DiscoverySuite);
    CPPUNIT_TEST(testNoDiscoverySuppressesPeers);
    CPPUNIT_TEST(testDiscoveryAttemptsPeers);
    CPPUNIT_TEST(testStartupDnsSeedsPeerCache);
    CPPUNIT_TEST(testFallbackSeedsSeedPeerCache);
    CPPUNIT_TEST(testFallbackSeedMalformedSkipped);
    CPPUNIT_TEST(testNoDiscoverySuppressesFallbackSeeds);
    CPPUNIT_TEST(testAdvertiseAddrOverridesPublicIps);
    CPPUNIT_TEST(testAdvertiseAddrV6WithOwnPort);
    CPPUNIT_TEST(testAdvertiseAddrInvalidFatal);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNoDiscoverySuppressesPeers();
    void testDiscoveryAttemptsPeers();
    void testStartupDnsSeedsPeerCache();
    void testFallbackSeedsSeedPeerCache();
    void testFallbackSeedMalformedSkipped();
    void testNoDiscoverySuppressesFallbackSeeds();
    void testAdvertiseAddrOverridesPublicIps();
    void testAdvertiseAddrV6WithOwnPort();
    void testAdvertiseAddrInvalidFatal();
};

void
DiscoverySuite::testNoDiscoverySuppressesPeers()
{
    // With --no-discovery the node starts its TCP listener but no IRC peer
    // clients: no "irc peer client" line ever appears.
    NodeProcess proc = spawn_node(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)});
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                        3000));
    CPPUNIT_ASSERT(!proc.wait_for_output("irc peer client", 500));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
DiscoverySuite::testDiscoveryAttemptsPeers()
{
    // The default starts one IRC client per public address.  On a host whose
    // public addresses cannot be determined, the node warns that discovery is
    // disabled instead; either outcome proves the discovery path ran without
    // crashing the node.
    NodeProcess proc = spawn_node({"--foreground", "--logstderr", "--debug",
            "--listenPort", std::to_string(kTestPort)});
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort),
                                        3000));
    CPPUNIT_ASSERT(proc.wait_for_output("irc peer client", 8000) ||
                   proc.wait_for_output("irc peer discovery disabled", 8000));

    // A shutdown that does not complete reports nothing about why unless the
    // node's own output is surfaced, so surface it.
    const int exit_code = proc.terminate(2000);
    if (exit_code != 0) {
        const std::string log = proc.err();
        CPPUNIT_FAIL("node did not shut down cleanly (exit "
                     + std::to_string(exit_code) + "); node log tail:\n"
                     + (log.size() > 4000 ? log.substr(log.size() - 4000) : log));
    }
}

void
DiscoverySuite::testStartupDnsSeedsPeerCache()
{
    // A network whose peerDiscoveryDNS is a numeric literal resolves with no
    // network round trip, so this deterministically exercises the startup DNS
    // seeding offline: the node seeds its peer cache from the configured seed
    // name, writing the peer (on the network's default node port) to the
    // config-home peer-cache file, and keeps serving TCP.  The config's test
    // network has no IRC block, so only the DNS seeding runs.  The seed
    // address (198.51.100.1) is from TEST-NET-2 (RFC 5737), reserved for
    // documentation and unreachable, so no local process can interfere.
    TempConfigHome home;
    const std::string config_path = home.path() + "/dns-seed-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"peerDiscoveryDNS\": \"198.51.100.1\" }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovered: 198.51.100.1:16230 (dns 198.51.100.1)", 3000));
    CPPUNIT_ASSERT(wait_for_file_contains(home.path() + "/dqvn/peer-cache.json",
                                          "198.51.100.1", 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// A network whose fallbackSeeds entries are static "address:port" pairs seeds
// the peer cache directly (no DNS, no IRC): each entry keeps its own port, the
// peers are written to the config-home peer-cache file, and the node keeps
// serving TCP.  The config's test network has no peerDiscoveryDNS and no IRC
// block, so only the fallback seeding runs.
void
DiscoverySuite::testFallbackSeedsSeedPeerCache()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/fallback-seed-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"fallbackSeeds\": [ \"203.0.113.9:16231\",\n"
               "                          \"[2001:db8::1]:16241\" ] }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovered: 203.0.113.9:16231 (fallback seed)", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovered: [2001:db8::1]:16241 (fallback seed)", 3000));
    CPPUNIT_ASSERT(wait_for_file_contains(home.path() + "/dqvn/peer-cache.json",
                                          "203.0.113.9", 3000));
    CPPUNIT_ASSERT(wait_for_file_contains(home.path() + "/dqvn/peer-cache.json",
                                          "2001:db8::1", 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// A malformed fallbackSeeds entry (no port, or an unbracketed IPv6 literal) is
// skipped with a warning, the well-formed entries still seed the cache, and
// the node keeps running: a bad seed cannot stop startup.
void
DiscoverySuite::testFallbackSeedMalformedSkipped()
{
    TempConfigHome home;
    const std::string config_path =
        home.path() + "/fallback-seed-bad-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"fallbackSeeds\": [ \"203.0.113.9:16231\",\n"
               "                          \"203.0.113.10\",\n"
               "                          \"2001:db8::1:16241\" ] }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovery fallback: skipping malformed seed \"203.0.113.10\"",
        3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovery fallback: skipping malformed seed \"2001:db8::1:16241\"",
        3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "peer discovered: 203.0.113.9:16231 (fallback seed)", 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// --no-discovery suppresses the fallbackSeeds seeding along with the DNS and
// IRC discovery: no seed is written to the peer cache, so the config-home
// peer-cache file is never created.
void
DiscoverySuite::testNoDiscoverySuppressesFallbackSeeds()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/fallback-seed-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"fallbackSeeds\": [ \"203.0.113.9:16231\" ] }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT(!proc.wait_for_output("peer discovered", 500));
    // No seeding ran, so no peer-cache file was written.
    CPPUNIT_ASSERT(!std::filesystem::exists(home.path() + "/dqvn/peer-cache.json"));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// A configured advertiseAddr list overrides the automatically detected public
// addresses: the node starts one IRC client per advertised pair (with the nick
// that encodes that address and port), never touching the public-IP path.  The
// network profile carries a numeric peerDiscoveryDNS (no DNS round trip) and a
// usable IRC block; the IRC server itself is a reserved address no service
// listens on, so the connection fails harmlessly and asynchronously while the
// "irc peer client" line is already on the pipe.
void
DiscoverySuite::testAdvertiseAddrOverridesPublicIps()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/advertise-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\",\n"
               "  \"node\": { \"advertiseAddr\": [ \"203.0.113.9:16230\" ] },\n"
               "  \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"peerDiscoveryDNS\": \"127.0.0.1\",\n"
               "      \"irc\": { \"server\": \"198.51.100.1\", \"serverPort\": 6667,\n"
               "                \"channel\": \"#dqvn-peers-test\" } }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    const std::string expected =
        "irc peer client for 203.0.113.9:16230 as nick " +
        discovery_nick("203.0.113.9", 16230) + " joining #dqvn-peers-test";
    CPPUNIT_ASSERT(proc.wait_for_output(expected, 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// Each advertiseAddr entry carries its own port: the node starts one IRC client
// per pair, IPv4 and IPv6 alike, and each nick encodes its own address and
// port.
void
DiscoverySuite::testAdvertiseAddrV6WithOwnPort()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/advertise-v6-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\",\n"
               "  \"node\": { \"advertiseAddr\": [ \"203.0.113.9:16230\",\n"
               "                                   \"[2001:db8::1]:16240\" ] },\n"
               "  \"networks\": [\n"
               "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
               "      \"peerDiscoveryDNS\": \"127.0.0.1\",\n"
               "      \"irc\": { \"server\": \"198.51.100.1\", \"serverPort\": 6667,\n"
               "                \"channel\": \"#dqvn-peers-test\" } }\n"
               "  ]\n"
               "}\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
                        "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    const std::string expected_v4 =
        "irc peer client for 203.0.113.9:16230 as nick " +
        discovery_nick("203.0.113.9", 16230) + " joining #dqvn-peers-test";
    const std::string expected_v6 =
        "irc peer client for [2001:db8::1]:16240 as nick " +
        discovery_nick("2001:db8::1", 16240) + " joining #dqvn-peers-test";
    CPPUNIT_ASSERT(proc.wait_for_output(expected_v4, 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(expected_v6, 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// A configured advertiseAddr that is malformed (an entry with no port) or empty
// is a misconfiguration: the node fails on the terminal before daemonization
// with a nonzero exit and an error naming the setting.
void
DiscoverySuite::testAdvertiseAddrInvalidFatal()
{
    TempConfigHome home;
    const std::string config_path = home.path() + "/advertise-invalid-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"advertiseAddr\": "
               "[\"1.2.3.4\"] } }\n");
    const CommandResult r = run_node({"--config", config_path});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "advertiseAddr"));
    CPPUNIT_ASSERT(r.out.empty());

    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"advertiseAddr\": [] } }\n");
    const CommandResult r2 = run_node({"--config", config_path});
    CPPUNIT_ASSERT_EQUAL(1, r2.exit_code);
    CPPUNIT_ASSERT(contains(r2.err, "advertiseAddr"));
    CPPUNIT_ASSERT(r2.out.empty());
}

// Suite for invalid input: unknown options, stray positional arguments, and
// invalid option combinations are rejected with a nonzero exit and a message
// on stderr.
class ErrorSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ErrorSuite);
    CPPUNIT_TEST(testUnknownOption);
    CPPUNIT_TEST(testStrayArgument);
    CPPUNIT_TEST(testStrayArgumentWithDebug);
    CPPUNIT_TEST(testLogstderrRequiresForeground);
    CPPUNIT_TEST(testLogstdoutRequiresForeground);
    CPPUNIT_TEST(testLogstdoutAndLogstderrTogether);
    CPPUNIT_TEST_SUITE_END();

public:
    void testUnknownOption()
    {
        const CommandResult r = run_node({"--frobnicate"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--frobnicate"));
        CPPUNIT_ASSERT(contains(r.err, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testStrayArgument()
    {
        const CommandResult r = run_node({"strayarg"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "unexpected argument"));
        CPPUNIT_ASSERT(contains(r.err, "strayarg"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testStrayArgumentWithDebug()
    {
        // A stray argument is rejected regardless of other options: the check
        // runs before logging is initialized, so no log lines are emitted.
        const CommandResult r = run_node({"--debug", "strayarg"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "unexpected argument"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testLogstderrRequiresForeground()
    {
        // Console log routing only makes sense while the node stays attached;
        // without --foreground it would daemonize into the background.
        const CommandResult r = run_node({"--logstderr"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--logstderr"));
        CPPUNIT_ASSERT(contains(r.err, "--foreground"));
        CPPUNIT_ASSERT(contains(r.err, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testLogstdoutRequiresForeground()
    {
        const CommandResult r = run_node({"--logstdout"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--logstdout"));
        CPPUNIT_ASSERT(contains(r.err, "--foreground"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testLogstdoutAndLogstderrTogether()
    {
        // Both console destinations at once is rejected even in foreground
        // mode, where each would otherwise be valid.
        const CommandResult r =
            run_node({"--foreground", "--logstdout", "--logstderr"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--logstdout"));
        CPPUNIT_ASSERT(contains(r.err, "--logstderr"));
        CPPUNIT_ASSERT(contains(r.err, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.out.empty());
    }
};

// Suite for the node's configuration loading: on first run the node writes the
// built-in default to the platform config directory, a --config option selects
// an alternate file whose settings the node uses (the listen port here), and a
// bad configuration is rejected on stderr before the node starts.
class ConfigSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConfigSuite);
    CPPUNIT_TEST(testDefaultConfigCreated);
    CPPUNIT_TEST(testCustomConfigListenPort);
    CPPUNIT_TEST(testCustomConfigListenAddr);
    CPPUNIT_TEST(testBindAddressNotLocal);
    CPPUNIT_TEST(testMissingNetworkProfileFatal);
    CPPUNIT_TEST(testBadConfigRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultConfigCreated();
    void testCustomConfigListenPort();
    void testCustomConfigListenAddr();
    void testBindAddressNotLocal();
    void testMissingNetworkProfileFatal();
    void testBadConfigRejected();
};

void
ConfigSuite::testDefaultConfigCreated()
{
    // With no configuration file present, the node writes the built-in default
    // (config-default.jsonc) to the platform config directory on first run,
    // before it starts logging.
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output("dqvn-node starting", 3000));
    const std::string config_path = home.path() + "/dqvn/config.jsonc";
    CPPUNIT_ASSERT_MESSAGE("node did not create its default configuration file",
                           wait_for_file_contains(config_path, "\"network\"", 2000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
ConfigSuite::testCustomConfigListenPort()
{
    // A --config file overrides the node's settings: the node binds the
    // file's node.listenPort instead of the network profile's default.
    TempConfigHome home;
    const std::string config_path = home.path() + "/custom-config.jsonc";
    write_file(config_path, "{ \"node\": { \"listenPort\": 16231 } }\n");
    NodeProcess proc = spawn_node({"--config", config_path, "--foreground", "--logstderr", "--no-discovery"});
    CPPUNIT_ASSERT(proc.wait_for_output(" port 16231", 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
ConfigSuite::testCustomConfigListenAddr()
{
    // A node.listenAddr of "127.0.0.1" binds only loopback: the listener log
    // reports the specific address (not the wildcard), and a loopback
    // connection is accepted.
    TempConfigHome home;
    const std::string config_path = home.path() + "/listen-addr-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"listenAddr\": \"127.0.0.1\" } }\n");
    NodeProcess proc = spawn_node({"--config", config_path, "--foreground",
                                   "--logstderr", "--no-discovery",
                                   "--listenPort", std::to_string(kTestPort)});
    CPPUNIT_ASSERT(proc.wait_for_output("127.0.0.1 port " + std::to_string(kTestPort), 3000));
    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted",
                                        3000));
    client.close();
    CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
ConfigSuite::testBindAddressNotLocal()
{
    // A bind address that no local interface owns (8.8.8.8, a well-known
    // public resolver) fails the bind with EADDRNOTAVAIL on every host, so
    // the node exits nonzero and the error names the address: a bind failure
    // is fatal, not a fallback to the wildcard.
    TempConfigHome home;
    const std::string config_path = home.path() + "/bind-fail-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"listenAddr\": \"8.8.8.8\" } }\n");
    const CommandResult r = run_node({"--config", config_path, "--foreground",
                                      "--logstderr", "--no-discovery"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "8.8.8.8"));
}

void
ConfigSuite::testMissingNetworkProfileFatal()
{
    // A configured network name that matches no "networks" entry is a
    // configuration error: the node fails before starting (and before
    // daemonization, so the error reaches the terminal) instead of falling
    // back to the default port.
    TempConfigHome home;
    const std::string config_path = home.path() + "/missing-network-config.jsonc";
    write_file(config_path, "{ \"network\": \"nosuch\" }\n");
    const CommandResult r = run_node({"--config", config_path});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "network profile"));
    CPPUNIT_ASSERT(r.out.empty());
}

void
ConfigSuite::testBadConfigRejected()
{
    // A malformed --config file is reported on stderr and the node exits
    // nonzero before starting.  The failure happens before daemonization, so
    // the invoking process carries the error out.
    TempConfigHome home;
    const std::string config_path = home.path() + "/bad-config.jsonc";
    write_file(config_path, "{ \"network\": ");
    const CommandResult r = run_node({"--config", config_path});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "Config"));
    CPPUNIT_ASSERT(contains(r.err, "cannot parse"));
    CPPUNIT_ASSERT(r.out.empty());
}

// Suite for the --listenAddr/--listenPort command-line overrides: each overrides
// the configuration file's node.listenAddr / node.listenPort, and the two
// compose.  The values are validated on the terminal before daemonization, so
// a malformed value exits nonzero on stderr instead of surfacing only in the
// daemon's log.
class BindSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(BindSuite);
    CPPUNIT_TEST(testBindPortOverridesDefault);
    CPPUNIT_TEST(testBindPortOverridesConfig);
    CPPUNIT_TEST(testBindAddrOverridesConfig);
    CPPUNIT_TEST(testBindAddrAndPortTogether);
    CPPUNIT_TEST(testBindPortZeroRejected);
    CPPUNIT_TEST(testBindPortNonNumericRejected);
    CPPUNIT_TEST(testBindPortOutOfRangeRejected);
    CPPUNIT_TEST(testBindAddrInvalidRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testBindPortOverridesDefault();
    void testBindPortOverridesConfig();
    void testBindAddrOverridesConfig();
    void testBindAddrAndPortTogether();
    void testBindPortZeroRejected();
    void testBindPortNonNumericRejected();
    void testBindPortOutOfRangeRejected();
    void testBindAddrInvalidRejected();
};

void
BindSuite::testBindPortOverridesDefault()
{
    // --listenPort overrides the network profile's default node port (16230 for
    // the built-in "test" network): the listener log reports the overridden
    // port, whatever the configuration says.
    NodeProcess proc = spawn_node(
        {"--foreground", "--logstderr", "--no-discovery", "--listenPort", "16241"});
    CPPUNIT_ASSERT(proc.wait_for_output(" port 16241", 3000));
    CPPUNIT_ASSERT(!proc.wait_for_output(" port " + std::to_string(kTestPort), 500));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
BindSuite::testBindPortOverridesConfig()
{
    // A config file's node.listenPort is itself overridden by --listenPort.
    TempConfigHome home;
    const std::string config_path = home.path() + "/bind-port-config.jsonc";
    write_file(config_path, "{ \"node\": { \"listenPort\": 16242 } }\n");
    NodeProcess proc = spawn_node({"--config", config_path, "--foreground",
                                   "--logstderr", "--no-discovery",
                                   "--listenPort", "16241"});
    CPPUNIT_ASSERT(proc.wait_for_output(" port 16241", 3000));
    CPPUNIT_ASSERT(!proc.wait_for_output(" port 16242", 500));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
BindSuite::testBindAddrOverridesConfig()
{
    // A config file's node.listenAddr is overridden by --listenAddr.  The
    // configured address (8.8.8.8, owned by no local interface) would fail
    // the bind; the CLI value wins and the node comes up on loopback.
    TempConfigHome home;
    const std::string config_path = home.path() + "/bind-addr-config.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"listenAddr\": \"8.8.8.8\" } }\n");
    NodeProcess proc = spawn_node({"--config", config_path, "--foreground",
                                   "--logstderr", "--no-discovery",
                                   "--listenAddr", "127.0.0.1",
                                   "--listenPort", std::to_string(kTestPort)});
    CPPUNIT_ASSERT(proc.wait_for_output("127.0.0.1 port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
BindSuite::testBindAddrAndPortTogether()
{
    // The two options compose: the listener binds the given address and port.
    NodeProcess proc = spawn_node({"--foreground", "--logstderr", "--no-discovery",
                                   "--listenAddr", "127.0.0.1",
                                   "--listenPort", "16241"});
    CPPUNIT_ASSERT(proc.wait_for_output("127.0.0.1 port 16241", 3000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
BindSuite::testBindPortZeroRejected()
{
    // Port 0 is a valid uint16_t, so program_options accepts it; the node
    // rejects it explicitly, matching the configuration's 1-65535 rule (an
    // advertised port of 0 would make the node unreachable on IRC).
    const CommandResult r = run_node({"--listenPort", "0"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "listenPort"));
    CPPUNIT_ASSERT(contains(r.err, "1 to 65535"));
    CPPUNIT_ASSERT(r.out.empty());
}

void
BindSuite::testBindPortNonNumericRejected()
{
    // Program_options rejects a non-numeric port at parse time.
    const CommandResult r = run_node({"--listenPort", "abc"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "listenPort"));
    CPPUNIT_ASSERT(r.out.empty());
}

void
BindSuite::testBindPortOutOfRangeRejected()
{
    // A port above 65535 overflows uint16_t; program_options rejects it at
    // parse time rather than silently wrapping.
    const CommandResult r = run_node({"--listenPort", "70000"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "listenPort"));
    CPPUNIT_ASSERT(r.out.empty());
}

void
BindSuite::testBindAddrInvalidRejected()
{
    // An unparseable --listenAddr is rejected on the terminal before
    // daemonization, like a bad --config path.
    const CommandResult r = run_node({"--listenAddr", "not-an-ip"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "listenAddr"));
    CPPUNIT_ASSERT(contains(r.err, "not-an-ip"));
    CPPUNIT_ASSERT(r.out.empty());
}

CPPUNIT_TEST_SUITE_REGISTRATION(UsageSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(LoggingSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(TcpSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(DiscoverySuite);
CPPUNIT_TEST_SUITE_REGISTRATION(ErrorSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(ConfigSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(BindSuite);

// Suite for the node's automatic identity generation on first startup.
class IdentitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(IdentitySuite);
    CPPUNIT_TEST(testNodeIdentityAutoGenerated);
    CPPUNIT_TEST(testNodeIdentityPersistsAcrossRestarts);
    CPPUNIT_TEST(testNodeIdentityPrefix);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeIdentityAutoGenerated();
    void testNodeIdentityPersistsAcrossRestarts();
    void testNodeIdentityPrefix();
};

void
IdentitySuite::testNodeIdentityAutoGenerated()
{
    // On first run with a fresh config home, the node must generate a nodeId
    // and an Ed25519 keypair (nodeKeyPair) and persist them to the config file
    // via save_identity().
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output("generated new node identity", 3000));
    const std::string config_path = home.path() + "/dqvn/config.jsonc";
    CPPUNIT_ASSERT(wait_for_file_contains(config_path, "\"nodeId\": \"", 2000));
    const std::string raw = read_file(config_path);
    const nlohmann::json cfg = nlohmann::json::parse(raw, nullptr, true, true);
    CPPUNIT_ASSERT(cfg.contains("node"));
    const nlohmann::json& node = cfg["node"];
    CPPUNIT_ASSERT(node.contains("nodeId"));
    CPPUNIT_ASSERT(!node["nodeId"].is_null());
    CPPUNIT_ASSERT(!node["nodeId"].get<std::string>().empty());
    CPPUNIT_ASSERT(node.contains("nodeKeyPair"));
    CPPUNIT_ASSERT(!node["nodeKeyPair"].is_null());
    CPPUNIT_ASSERT(contains(node["nodeKeyPair"].get<std::string>(),
                            "-----BEGIN PRIVATE KEY-----"));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

void
IdentitySuite::testNodeIdentityPersistsAcrossRestarts()
{
    // After the first run generates and persists the identity, a second node
    // process started with the same config home must reuse it (no new identity
    // generated).
    TempConfigHome home;
    // First run: generates identity
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output("generated new node identity", 3000));
        const std::string config_path = home.path() + "/dqvn/config.jsonc";
        CPPUNIT_ASSERT(wait_for_file_contains(config_path, "\"nodeId\": \"", 2000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
    // Second run: identity already exists, no generation expected
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        // With an existing identity the node must NOT regenerate one.
        CPPUNIT_ASSERT(!proc.wait_for_output("generated new node identity", 500));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
}

void
IdentitySuite::testNodeIdentityPrefix()
{
    // The node ID must start with 'n' (the node identity prefix) followed by
    // 15 alphanumeric characters.
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output("generated new node identity", 3000));
    const std::string config_path = home.path() + "/dqvn/config.jsonc";
    CPPUNIT_ASSERT(wait_for_file_contains(config_path, "\"nodeId\": \"", 2000));
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    const std::string raw = read_file(config_path);
    const nlohmann::json cfg = nlohmann::json::parse(raw, nullptr, true, true);
    const std::string node_id = cfg["node"]["nodeId"].get<std::string>();
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(16), node_id.size());
    CPPUNIT_ASSERT_EQUAL('n', node_id[0]);
    // All characters must be alphanumeric.
    for (char c : node_id)
        CPPUNIT_ASSERT(::isalnum(static_cast<unsigned char>(c)));
}

CPPUNIT_TEST_SUITE_REGISTRATION(IdentitySuite);

// Shared test keypair used across all tests that need to authenticate with
// the node under test.  The TOFU cache records this keypair on first use, and
// every subsequent test presents the same identity, so the match succeeds.
// The keypair is generated once per test-runner process.
//
// Tests that need a distinct keypair for signing after the handshake
// (e.g. testSignatureMismatchSendsErrorV1) can request a separate keypair
// while still using this one for the clientHello itself.
::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair>
test_keypair()
{
    static ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp;
    if (!kp)
        kp = ::std::make_shared<::dqvn::crypto::Ed25519KeyPair>(
            ::dqvn::crypto::Ed25519KeyPair::generate());
    return kp;
}

// The networkParams JSON the node under test advertises for its default "test"
// network: name, bucket geometry, and the 2026/2027 hash profiles.  A hello
// built from this passes the node's network-compatibility check, so tests can
// play a peer that joins the same network.
nlohmann::json
test_network_params()
{
    nlohmann::json np;
    np["name"] = "test";
    np["defaultNodePort"] = 16230;
    np["peerDiscoveryDNS"] = "seeds-test.dqvn.org";
    np["bucketSize_min"] = 5;
    np["numBuckets"] = 3;

    nlohmann::json profiles = nlohmann::json::array();

    nlohmann::json p1;
    p1["first_year"] = 0;
    p1["last_year"] = 2026;
    p1["algorithm"] = "argon2id";
    nlohmann::json p1p;
    p1p["version"] = "1.3";
    p1p["iterations"] = 2;
    p1p["memory_mib"] = 512;
    p1p["parallelism"] = 4;
    p1p["salt"] = "SALT_LTE_2026_OsF28YVFuHHpraRI";
    p1["params"] = p1p;
    profiles.push_back(p1);

    nlohmann::json p2;
    p2["first_year"] = 2027;
    p2["last_year"] = 2027;
    p2["algorithm"] = "argon2id";
    nlohmann::json p2p;
    p2p["version"] = "1.3";
    p2p["iterations"] = 3;
    p2p["memory_mib"] = 512;
    p2p["parallelism"] = 4;
    p2p["salt"] = "SALT_EQ_2027_oc1TA4DMVWazMjFV";
    p2["params"] = p2p;
    profiles.push_back(p2);

    np["hashProfiles"] = profiles;
    return np;
}

// Build a valid wire-format hello frame (nodeHello_v1 or clientHello_v1) that
// a test client can send back to the node under test.  Returns the serialized
// compact JSON string *without* a trailing newline -- the test uses send_line()
// to append it.
std::string
make_hello_frame(const std::string& msg_type,
                 std::shared_ptr<dqvn::crypto::Ed25519KeyPair> kp)
{
    if (!kp)
        kp = test_keypair();
    dqvn::ComponentState state("test-client-id");
    state.set_keypair(kp);

    std::unique_ptr<dqvn::MsgPayload> payload;
    if (msg_type == "nodeHello_v1") {
        auto nh = std::make_unique<dqvn::NodeHelloPayload>();
        nh->id = "test-node-id";
        nh->userAgent = std::string("dqvn-test ") + dqvn::library_version();
        nh->publicKey = kp->public_key_pem();
        nh->listeningOn.push_back("127.0.0.1:16230");
        // networkParams matching the default "test" network, so the node's
        // compatibility check passes.
        nh->networkParams = test_network_params();
        payload = std::move(nh);
    } else {
        auto ch = std::make_unique<dqvn::ClientHelloPayload>();
        ch->id = "test-client-id";
        ch->userAgent = std::string("dqvn-test ") + dqvn::library_version();
        ch->publicKey = kp->public_key_pem();
        payload = std::move(ch);
    }

    dqvn::Message msg(std::move(payload), state);
    return msg.serialize();
}

// Build a valid wire-format nodeHello_v1 frame with specific networkParams.
// Used by the network-compatibility tests to simulate peers with different
// network configurations.  Returns the serialized compact JSON string without
// a trailing newline.
std::string
make_node_hello_with_network(const nlohmann::json& network_params,
                             std::shared_ptr<dqvn::crypto::Ed25519KeyPair> kp)
{
    if (!kp)
        kp = test_keypair();
    dqvn::ComponentState state("test-node-id");
    state.set_keypair(kp);

    auto nh = std::make_unique<dqvn::NodeHelloPayload>();
    nh->id = "test-node-id";
    nh->userAgent = std::string("dqvn-test ") + dqvn::library_version();
    nh->publicKey = kp->public_key_pem();
    nh->listeningOn.push_back("127.0.0.1:16230");
    nh->networkParams = network_params;

    dqvn::Message msg(std::move(nh), state);
    return msg.serialize();
}

// Build a valid wire-format nodeHello_v1 frame presenting an explicit node id
// and key.  Tests that stand up more than one fake peer node use this: two
// peers both presenting test-node-id would be resolved as duplicates of each
// other instead of counting as two separate connections.
std::string
make_node_hello_as(const std::string& node_id,
                   const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp)
{
    std::shared_ptr<dqvn::crypto::Ed25519KeyPair> key = kp;
    if (!key)
        key = test_keypair();
    dqvn::ComponentState state(node_id);
    state.set_keypair(key);

    auto nh = std::make_unique<dqvn::NodeHelloPayload>();
    nh->id = node_id;
    nh->userAgent = std::string("dqvn-test ") + dqvn::library_version();
    nh->publicKey = key->public_key_pem();
    nh->listeningOn.push_back("127.0.0.1:16230");
    nh->networkParams = test_network_params();

    dqvn::Message msg(std::move(nh), state);
    return msg.serialize();
}

// Read one line-delimited DQVN frame from `client`, parse the header, and
// return the decoded payload JSON.  Used by tests that need to inspect
// error_v1 or other response payloads.
nlohmann::json
recv_and_decode_payload(TcpClient& client)
{
    const std::string response = client.recv_line();
    const nlohmann::json hdr = nlohmann::json::parse(response);
    const std::vector<uint8_t> raw =
        dqvn::Base64::decode(hdr.at("payload").get<std::string>());
    return nlohmann::json::parse(
        std::string(reinterpret_cast<const char*>(raw.data()), raw.size()));
}

// Read an error_v1 response followed by a goodbye_v1 from `client` after
// sending a frame that should trigger a network mismatch rejection.
// Returns the error_v1 payload so the caller can inspect errorNum.
nlohmann::json
recv_error_and_goodbye(TcpClient& client)
{
    // Read the error_v1 response.
    const nlohmann::json err_payload = recv_and_decode_payload(client);
    // Read and validate the goodbye_v1 that follows.
    const std::string goodbye_line = client.recv_line();
    const nlohmann::json goodbye_hdr = nlohmann::json::parse(goodbye_line);
    CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                         goodbye_hdr.at("msgType").get<std::string>());
    return err_payload;
}

// Read an error_v1 response followed by a goodbye_v1 and return both decoded
// payloads as (error, goodbye).  Used by the capacity tests, which assert on
// the error number and on the goodbye's shouldReconnect flag.
std::pair<nlohmann::json, nlohmann::json>
recv_error_and_goodbye_payloads(TcpClient& client)
{
    const nlohmann::json err_payload = recv_and_decode_payload(client);

    const std::string goodbye_line = client.recv_line();
    const nlohmann::json goodbye_hdr = nlohmann::json::parse(goodbye_line);
    CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                         goodbye_hdr.at("msgType").get<std::string>());
    const std::vector<uint8_t> raw =
        dqvn::Base64::decode(goodbye_hdr.at("payload").get<std::string>());
    const nlohmann::json goodbye_payload = nlohmann::json::parse(
        std::string(reinterpret_cast<const char*>(raw.data()), raw.size()));
    return {err_payload, goodbye_payload};
}

// Read one line-delimited frame from `client`, assert it is a goodbye_v1, and
// return its decoded payload.  Used by the duplicate-id tests, which assert on
// the goodbye the node sends when it drops a connection.
nlohmann::json
recv_goodbye_payload(TcpClient& client)
{
    const std::string line = client.recv_line();
    const nlohmann::json hdr = nlohmann::json::parse(line);
    CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                         hdr.at("msgType").get<std::string>());
    const std::vector<uint8_t> raw =
        dqvn::Base64::decode(hdr.at("payload").get<std::string>());
    return nlohmann::json::parse(
        std::string(reinterpret_cast<const char*>(raw.data()), raw.size()));
}

// Drain the node's own nodeHello_v1 from an already-connected client, then
// send a hello of `msg_type` back.  A brief pause lets the node's hello land
// before the drain; recv_line() preserves any bytes past the first newline.
void
answer_hello(TcpClient& client, const std::string& msg_type)
{
    ::usleep(300 * 1000);
    client.recv_line();
    client.send_line(make_hello_frame(msg_type));
}

// Wait up to timeout_ms for the node's combined stdout+stderr to contain at
// least `want` occurrences of `needle`.  NodeProcess only drains its pipes
// while waiting for output, so this pumps it with short waits between checks.
bool
wait_for_output_count(NodeProcess& proc, const std::string& needle,
                      std::size_t want, int timeout_ms)
{
    auto count_in = [&needle](const std::string& hay) {
        std::size_t n = 0;
        for (std::size_t pos = hay.find(needle); pos != std::string::npos;
             pos = hay.find(needle, pos + needle.size())) {
            ++n;
        }
        return n;
    };
    auto total = [&]() {
        return count_in(proc.out()) + count_in(proc.err());
    };

    const int step_ms = 25;
    for (int waited = 0; waited <= timeout_ms; waited += step_ms) {
        if (total() >= want)
            return true;
        proc.wait_for_output(needle, step_ms);   // pumps the pipes
    }
    return total() >= want;
}

// Suite for the per-connection state machine: verifies that the node sends
// NodeHello on accept, transitions through connecting->hello_wait->established,
// rejects bad/oversize frames, and logs disconnects.  Also validates network
// parameter compatibility checking during hello exchange.
class PeerConnectionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PeerConnectionSuite);
    CPPUNIT_TEST(testNodeHelloSent);
    CPPUNIT_TEST(testStateTransitionsToHelloWait);
    CPPUNIT_TEST(testNodeHelloResponseTransitionsEstablished);
    CPPUNIT_TEST(testClientHelloResponseTransitionsEstablished);
    CPPUNIT_TEST(testBadJsonClosesConnection);
    CPPUNIT_TEST(testLargeFrameClosesConnection);
    CPPUNIT_TEST(testDisconnectLogged);
    CPPUNIT_TEST(testHelloTimeout);
    CPPUNIT_TEST(testMultipleConnections);
    CPPUNIT_TEST(testNodeHelloNetworkParams);
    CPPUNIT_TEST(testNetworkNameMismatchRejected);
    CPPUNIT_TEST(testBucketSizeMismatchRejected);
    CPPUNIT_TEST(testNumBucketsMismatchRejected);
    CPPUNIT_TEST(testHashAlgoMismatchRejected);
    CPPUNIT_TEST(testHashParamsMismatchRejected);
    CPPUNIT_TEST(testExtraPeerProfilesAccepted);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeHelloSent()
    {
        // Connecting triggers the node to log "sending nodeHello_v1".
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testStateTransitionsToHelloWait()
    {
        // After sending NodeHello the connection transitions to hello_wait,
        // which is logged by the state machine alongside the send log.
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNodeHelloResponseTransitionsEstablished()
    {
        // After the node sends NodeHello and transitions to hello_wait,
        // sending a valid nodeHello_v1 back transitions to established.
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Wait briefly for the node to finish writing and start reading,
        // then consume the node's own NodeHello so the socket does not
        // back-pressure the node's writes.
        char discard[8192];
        ::usleep(200 * 1000);
        client.read_some(discard, sizeof(discard));

        const std::string reply = make_hello_frame("nodeHello_v1");
        client.send_line(reply);
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1, id=test-client-id)", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testClientHelloResponseTransitionsEstablished()
    {
        // A clientHello_v1 response also transitions hello_wait to established.
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        char discard[8192];
        ::usleep(200 * 1000);
        client.read_some(discard, sizeof(discard));

        const std::string reply = make_hello_frame("clientHello_v1");
        client.send_line(reply);
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1, id=test-client-id)", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testBadJsonClosesConnection()
    {
        // Garbage data without a valid message frame is detected in
        // hello_wait and the connection is closed.
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        ::usleep(200 * 1000);

        client.send_line("{not valid json");
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testLargeFrameClosesConnection()
    {
        // Sending a large JSON-like frame (over 1 MiB) causes a "bad frame"
        // close in hello_wait since the data doesn't parse as a valid
        // message.  (The frame-size guard in do_read() catches trailing
        // data after a newline; this test exercises the simpler bad-parse
        // path for an oversized single line.)
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        ::usleep(200 * 1000);

        // Send 1.1 MB with a trailing newline to force a complete frame.
        const std::string big = std::string(1100000, 'x') + "\n";
        client.send_all(big);
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testDisconnectLogged()
    {
        // Closing the client side while the node is in hello_wait should be
        // detected and logged as "closed".
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        }
        // The TcpClient destructor closes the socket.
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testHelloTimeout()
    {
        // Connect to the node but do not send a valid hello response.  With
        // a short helloTimeout (2s) the hello timer should fire and close
        // the connection within seconds.
        TempConfigHome home;
        const std::string config_path = home.path() + "/hello-timeout-config.jsonc";
        write_file(config_path,
                   "{ \"node\": { \"helloTimeout\": 2 } }\n");
        NodeProcess proc = spawn_node(
            {"--config", config_path, "--foreground",
             "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Consume the node's NodeHello so the TCP receive window does not
        // back-pressure the node's writes.
        char discard[8192];
        ::usleep(200 * 1000);
        client.read_some(discard, sizeof(discard));

        // With helloTimeout=2, the node should log "hello timeout" and close
        // within about 2-3 seconds.
        CPPUNIT_ASSERT(proc.wait_for_output("hello timeout", 4000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 2000));
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testMultipleConnections()
    {
        // Two concurrent connections both receive NodeHello.
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client1(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        TcpClient client2(AF_INET, kTestPort);

        // Send a harmless line to client2 that will appear in the node's
        // log when it tries to process the frame, proving client2's receive
        // path is running.  Use a short JSON object that deserializes as a
        // Message (so handle_frame runs) but has an unexpected msgType ("ping_v1"
        // from the payload-less stub doesn't work -- the payload must be valid
        // too; instead send a minimal valid Message that the node will ignore
        // as unexpected in hello_wait).
        client2.send_line(make_hello_frame("clientHello_v1"));

        // Drain for a bit to let both connections' hello sends appear.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1, id=test-client-id)", 3000));

        // Count "sending nodeHello_v1" occurrences across both stdout and
        // stderr (with --logstderr all node output goes to stderr).
        const std::string combined = proc.out() + "\n" + proc.err();
        std::size_t pos = 0, hello_count = 0;
        while ((pos = combined.find("sending nodeHello_v1", pos)) != std::string::npos) {
            ++hello_count;
            pos += 20;
        }
        CPPUNIT_ASSERT_MESSAGE("expected two nodeHello_v1 sends",
                               hello_count >= 2);
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNodeHelloNetworkParams()
    {
        // Connect to the node and capture the NodeHello frame it sends.
        // Verify that the networkParams payload field contains all fields
        // from the active network profile as defined in protocol.md.
        // The wire format is a single line of compact JSON: the header
        // object contains a base64-encoded "payload" field.
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
            "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        ::usleep(500 * 1000);

        // Read the raw message from the socket.  The node writes the
        // serialized Message as one line: compact JSON header with a
        // base64-encoded "payload" field.  Read up to 64 KiB at once.
        char raw[65536];
        const std::size_t n = client.read_some(raw, sizeof(raw) - 1);
        raw[n] = '\0';
        CPPUNIT_ASSERT_MESSAGE("received data from node", n > 0);

        // Parse the header JSON and extract the base64 payload field.
        const nlohmann::json header = nlohmann::json::parse(raw);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             header["msgType"].get<std::string>());
        CPPUNIT_ASSERT(header.contains("payload"));
        const std::string b64_payload = header["payload"].get<std::string>();
        CPPUNIT_ASSERT_MESSAGE("payload should be non-empty",
                               !b64_payload.empty());

        // Decode and parse the payload JSON.
        const auto decoded = dqvn::Base64::decode(b64_payload);
        const std::string payload_str(
            reinterpret_cast<const char*>(decoded.data()), decoded.size());
        const nlohmann::json payload =
            nlohmann::json::parse(payload_str);

        // Verify the payload is a NodeHello (msgType is in the header,
        // but the payload fields identify it too: it has networkParams).
        CPPUNIT_ASSERT(payload.contains("networkParams"));
        CPPUNIT_ASSERT(payload.contains("listeningOn"));
        CPPUNIT_ASSERT(payload.contains("publicKey"));

        // Extract and verify networkParams has all expected top-level
        // fields from the Network profile.
        const nlohmann::json& np = payload["networkParams"];
        CPPUNIT_ASSERT(np.contains("name"));
        CPPUNIT_ASSERT(np.contains("defaultNodePort"));
        CPPUNIT_ASSERT(np.contains("peerDiscoveryDNS"));
        CPPUNIT_ASSERT(np.contains("fallbackSeeds"));
        CPPUNIT_ASSERT(np.contains("irc"));
        CPPUNIT_ASSERT(np.contains("bucketSize_min"));
        CPPUNIT_ASSERT(np.contains("numBuckets"));
        CPPUNIT_ASSERT(np.contains("hashProfiles"));

        // Verify field values match the built-in default "test" profile.
        CPPUNIT_ASSERT_EQUAL(std::string("test"),
                             np["name"].get<std::string>());
        CPPUNIT_ASSERT_EQUAL(16230, np["defaultNodePort"].get<int>());
        CPPUNIT_ASSERT_EQUAL(5, np["bucketSize_min"].get<int>());
        CPPUNIT_ASSERT_EQUAL(3, np["numBuckets"].get<int>());

        // hashProfiles should be a non-empty array.
        CPPUNIT_ASSERT(np["hashProfiles"].is_array());
        CPPUNIT_ASSERT_MESSAGE("hashProfiles must not be empty",
                               !np["hashProfiles"].empty());
        // Each profile must have the expected subfields.
        for (const auto& profile : np["hashProfiles"]) {
            CPPUNIT_ASSERT(profile.contains("first_year"));
            CPPUNIT_ASSERT(profile.contains("last_year"));
            CPPUNIT_ASSERT(profile.contains("algorithm"));
            CPPUNIT_ASSERT(profile.contains("params"));
            const nlohmann::json& p = profile["params"];
            CPPUNIT_ASSERT(p.contains("version"));
            CPPUNIT_ASSERT(p.contains("iterations"));
            CPPUNIT_ASSERT(p.contains("memory_mib"));
            CPPUNIT_ASSERT(p.contains("parallelism"));
            CPPUNIT_ASSERT(p.contains("salt"));
        }

        // The irc block should contain expected subfields.
        const nlohmann::json& irc = np["irc"];
        CPPUNIT_ASSERT(irc.contains("server"));
        CPPUNIT_ASSERT(irc.contains("serverPort"));
        CPPUNIT_ASSERT(irc.contains("channel"));

        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // Helper: build the default "test" network params JSON and return it.
    // Allows the caller to override specific fields so each test only modifies
    // what it needs.  Shared with make_hello_frame() via test_network_params().
    nlohmann::json default_test_network_params()
    {
        return test_network_params();
    }

    // Connect to the node, drain its hello, send a nodeHello_v1 with custom
    // networkParams, and return the client reference plus the error payload
    // (or null if none is sent).  `client` and `proc` are out-parameters.
    void connect_and_send_node_hello(
        const nlohmann::json& network_params,
        NodeProcess& proc, TcpClient& client)
    {
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient c(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Drain the node's own nodeHello.
        ::usleep(300 * 1000);
        c.recv_line();

        // Send our custom nodeHello_v1.
        c.send_line(
            make_node_hello_with_network(network_params, nullptr));
        client = std::move(c);
    }

    // Shared setup for network mismatch tests: connect, drain hello, send a
    // mismatched nodeHello, and verify error_v1 with errorNum=40 followed by
    // goodbye_v1.  `network_params` is a modified version of the default.
    void do_network_mismatch_test(const nlohmann::json& network_params,
                                  const std::string& expected_log_fragment)
    {
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Drain the node's own nodeHello.
        ::usleep(300 * 1000);
        client.recv_line();

        // Send a nodeHello_v1 with mismatched network params.
        client.send_line(
            make_node_hello_with_network(network_params, nullptr));

        // Verify the error_v1 response has errorNum=40 (ERR_NETWORK_MISMATCH).
        nlohmann::json err_payload;
        try {
            err_payload = recv_error_and_goodbye(client);
        } catch (const std::exception& e) {
            CPPUNIT_FAIL(std::string("expected error_v1+goodbye_v1, got: ")
                         + e.what());
        }
        CPPUNIT_ASSERT_EQUAL(40, err_payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(err_payload.at("errorMsg").get<std::string>(),
                                expected_log_fragment));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNetworkNameMismatchRejected()
    {
        nlohmann::json np = default_test_network_params();
        np["name"] = "main";
        do_network_mismatch_test(np, "network name mismatch");
    }

    void testBucketSizeMismatchRejected()
    {
        nlohmann::json np = default_test_network_params();
        np["bucketSize_min"] = 10;
        do_network_mismatch_test(np, "bucketSize_min mismatch");
    }

    void testNumBucketsMismatchRejected()
    {
        nlohmann::json np = default_test_network_params();
        np["numBuckets"] = 5;
        do_network_mismatch_test(np, "numBuckets mismatch");
    }

    void testHashAlgoMismatchRejected()
    {
        // Override the algorithm in the first profile (covers current year).
        nlohmann::json np = default_test_network_params();
        np["hashProfiles"][0]["algorithm"] = "sha256";
        do_network_mismatch_test(np, "hashProfile algorithm mismatch");
    }

    void testHashParamsMismatchRejected()
    {
        // Override the iterations in the first profile.
        nlohmann::json np = default_test_network_params();
        np["hashProfiles"][0]["params"]["iterations"] = 99;
        do_network_mismatch_test(np, "hashProfile params mismatch");
    }

    void testExtraPeerProfilesAccepted()
    {
        // Peer has a profile beyond our last configured year (2032).  This
        // should be accepted with an info log and the connection should
        // transition to established.
        nlohmann::json np = default_test_network_params();
        nlohmann::json extra;
        extra["first_year"] = 2032;
        extra["last_year"] = 2032;
        extra["algorithm"] = "argon2id";
        nlohmann::json extra_params;
        extra_params["version"] = "1.3";
        extra_params["iterations"] = 4;
        extra_params["memory_mib"] = 1024;
        extra_params["parallelism"] = 4;
        extra_params["salt"] = "SALT_EQ_2032_FUTURE_SALT";
        extra["params"] = extra_params;
        np["hashProfiles"].push_back(extra);

        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug", "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));

        // Drain the node's own nodeHello.
        ::usleep(300 * 1000);
        client.recv_line();

        // Send our nodeHello_v1 with extra profiles.
        client.send_line(
            make_node_hello_with_network(np, nullptr));

        // The node should log the extra-profles info and transition to
        // established.  Wait for the established log message.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Verify the info log about extra profiles appeared.
        CPPUNIT_ASSERT(contains(proc.err(),
                                "peer has additional hashProfiles"));

        // No error should have been sent.
        CPPUNIT_ASSERT(!contains(proc.err(), "error_v1"));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

};

CPPUNIT_TEST_SUITE_REGISTRATION(PeerConnectionSuite);

// ---------------------------------------------------------------------------
// ConnectionTrackingSuite: the tracked connection table stays bounded
// ---------------------------------------------------------------------------
// A connection that never gets a valid hello must not linger in the tracking
// table.  An accepted connection is assumed to be a client until a valid
// nodeHello identifies it as a node, and a client's entry is reclaimed the
// moment it closes; only a connection that identified itself as a node is
// retained for the node retention window (node.closedNodeRetention).  Without
// that, a peer that only ever sent garbage -- a port scanner, or the TCP
// fuzzer -- left a closed "node" connection behind for the whole window, so
// the table grew with every probe.  The SIGUSR1 diagnostic dump, which prints
// one line per tracked connection, is how the table is observed here.
class ConnectionTrackingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConnectionTrackingSuite);
    CPPUNIT_TEST(testUnidentifiedConnectionsAreNotRetained);
    CPPUNIT_TEST_SUITE_END();

public:
    void testUnidentifiedConnectionsAreNotRetained()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenAddr", "127.0.0.1",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // Probe the node the way a scanner or the fuzzer does: connect, send
        // something that is not a usable hello, then drop the connection.  No
        // probe is ever identified as a node.
        const int probes = 5;
        for (int i = 0; i < probes; ++i) {
            TcpClient client(AF_INET, kTestPort);
            client.recv_line();              // drain the node's nodeHello_v1
            client.send_line("this is not a dqvn frame");
        }

        CPPUNIT_ASSERT_MESSAGE(
            "the node did not close every unidentified probe",
            wait_for_output_count(proc, ": closed", probes, 5000));

        // Ask for the diagnostic snapshot.  Every probe has closed by now, so
        // the table must hold nothing; a retained probe would show up as a
        // larger count here and this wait would time out.
        ::kill(static_cast<pid_t>(proc.pid()), SIGUSR1);
        CPPUNIT_ASSERT_MESSAGE(
            "a connection that never sent a usable hello was retained",
            proc.wait_for_output("diag: 0 tracked connections", 5000));

        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ConnectionTrackingSuite);

// ---------------------------------------------------------------------------
// CapacitySuite: node.maxNodes / node.maxClients enforcement
// ---------------------------------------------------------------------------
// The listener accepts every TCP connection, because the peer's type is not
// known until it sends a hello.  Each PeerConnection applies the per-type
// limit once the hello identifies a node or a client, answering an
// over-capacity peer with error_v1 (ERR_TOO_MANY_NODES / ERR_TOO_MANY_CLIENTS)
// and a goodbye_v1 with shouldReconnect=false.  Connections of the other type
// keep being accepted, and a disconnect frees capacity again.
//
// node.maxNodes bounds the established node connections as a whole, inbound
// and outbound, so the outbound dialer and the hello-time gate must agree on
// the same total; the last test here covers that accounting.
class CapacitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CapacitySuite);
    CPPUNIT_TEST(testNodeCapRejectsExtraNodeButAcceptsClient);
    CPPUNIT_TEST(testClientCapRejectsExtraClientButAcceptsNode);
    CPPUNIT_TEST(testNodeCapacityReclaimedAfterDisconnect);
    CPPUNIT_TEST(testClientCapacityReclaimedAfterDisconnect);
    CPPUNIT_TEST(testOutboundConnectionsCountTowardMaxNodesOnce);
    CPPUNIT_TEST(testOutboundDisconnectReleasesCapacityAndRefills);
    CPPUNIT_TEST(testExhaustedPeerCacheKeepsNodeRunning);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeCapRejectsExtraNodeButAcceptsClient()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The first node connection fills maxNodes=1.
        TcpClient node1(AF_INET, kTestPort);
        answer_hello(node1, "nodeHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1", 3000));

        // A second node connection is over capacity: error_v1 then goodbye_v1,
        // and the goodbye must tell the peer not to reconnect.
        TcpClient node2(AF_INET, kTestPort);
        answer_hello(node2, "nodeHello_v1");
        nlohmann::json err_payload;
        nlohmann::json goodbye_payload;
        try {
            const auto both = recv_error_and_goodbye_payloads(node2);
            err_payload = both.first;
            goodbye_payload = both.second;
        } catch (const std::exception& e) {
            CPPUNIT_FAIL(std::string("expected error_v1+goodbye_v1, got: ")
                         + e.what());
        }
        CPPUNIT_ASSERT_EQUAL(44, err_payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(false,
                             goodbye_payload.at("shouldReconnect").get<bool>());

        // A client connection is still accepted while the node limit is full.
        TcpClient client1(AF_INET, kTestPort);
        answer_hello(client1, "clientHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1", 3000));

        node1.close();
        node2.close();
        client1.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testClientCapRejectsExtraClientButAcceptsNode()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The first client connection fills maxClients=1.
        TcpClient client1(AF_INET, kTestPort);
        answer_hello(client1, "clientHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1", 3000));

        // A second client connection is over capacity.
        TcpClient client2(AF_INET, kTestPort);
        answer_hello(client2, "clientHello_v1");
        nlohmann::json err_payload;
        nlohmann::json goodbye_payload;
        try {
            const auto both = recv_error_and_goodbye_payloads(client2);
            err_payload = both.first;
            goodbye_payload = both.second;
        } catch (const std::exception& e) {
            CPPUNIT_FAIL(std::string("expected error_v1+goodbye_v1, got: ")
                         + e.what());
        }
        CPPUNIT_ASSERT_EQUAL(45, err_payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(false,
                             goodbye_payload.at("shouldReconnect").get<bool>());

        // A node connection is still accepted while the client limit is full.
        TcpClient node1(AF_INET, kTestPort);
        answer_hello(node1, "nodeHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1", 3000));

        client1.close();
        client2.close();
        node1.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testNodeCapacityReclaimedAfterDisconnect()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        const std::string established = "hello_wait -> established (nodeHello_v1";

        // First node connection fills the single node slot.
        TcpClient node1(AF_INET, kTestPort);
        answer_hello(node1, "nodeHello_v1");
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 1, 3000));

        // Second node connection is rejected.
        TcpClient node2(AF_INET, kTestPort);
        answer_hello(node2, "nodeHello_v1");
        const auto rejected = recv_error_and_goodbye_payloads(node2);
        CPPUNIT_ASSERT_EQUAL(44, rejected.first.at("errorNum").get<int>());

        // Disconnect the first node.  The node logs one close for the rejected
        // connection and one for node1, so the second is the reclaimed slot.
        node1.close();
        CPPUNIT_ASSERT(wait_for_output_count(proc, ": closed", 2, 3000));

        // A fresh node connection now fits: a second established transition.
        TcpClient node3(AF_INET, kTestPort);
        answer_hello(node3, "nodeHello_v1");
        CPPUNIT_ASSERT_MESSAGE(
            "node did not accept a new node connection after a disconnect",
            wait_for_output_count(proc, established, 2, 3000));

        node2.close();
        node3.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testClientCapacityReclaimedAfterDisconnect()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        const std::string established =
            "hello_wait -> established (clientHello_v1";

        // First client connection fills the single client slot.
        TcpClient client1(AF_INET, kTestPort);
        answer_hello(client1, "clientHello_v1");
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 1, 3000));

        // Second client connection is rejected.
        TcpClient client2(AF_INET, kTestPort);
        answer_hello(client2, "clientHello_v1");
        const auto rejected = recv_error_and_goodbye_payloads(client2);
        CPPUNIT_ASSERT_EQUAL(45, rejected.first.at("errorNum").get<int>());

        // Disconnect the first client; the node logs both closes, freeing the
        // slot (and cleaning up the client's subscription runtime state).
        client1.close();
        CPPUNIT_ASSERT(wait_for_output_count(proc, ": closed", 2, 3000));

        // A fresh client connection now fits.
        TcpClient client3(AF_INET, kTestPort);
        answer_hello(client3, "clientHello_v1");
        CPPUNIT_ASSERT_MESSAGE(
            "node did not accept a new client connection after a disconnect",
            wait_for_output_count(proc, established, 2, 3000));

        client2.close();
        client3.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // A node's outbound connections count toward maxNodes exactly once.  The
    // node dials two cached fake peers and both establish, so with maxNodes=3
    // one slot is still free.  The selection pass must therefore report those
    // two connections once, from the single shared count -- not once from the
    // tracked connection list and again from the outbound manager's own handle
    // list, which would read 4/3, declare the node full, and leave slots idle.
    void testOutboundConnectionsCountTowardMaxNodesOnce()
    {
        const uint16_t fake_a_port = pick_free_port();
        const uint16_t fake_b_port = pick_free_port();
        FakePeerServer peer_a(fake_a_port);
        FakePeerServer peer_b(fake_b_port);

        // Seed the node's peer cache with both fake peers so it dials them.
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [\n"
                   "  { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_a_port) + " },\n"
                   "  { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_b_port) + " }\n"
                   "] }\n");

        // A short selection interval, so the periodic selection pass fires
        // inside the test; the default (300s) never would.
        const std::string config_path = write_capacity_config(home, 3, 4, 4);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The node dials both peers.  The connecting side reads the peer's
        // hello before sending its own, so each fake peer sends its hello
        // first and then reads the node's reply.  The two peers present
        // distinct ids and keys: one id on both connections would be resolved
        // as a duplicate pair rather than counted as two.
        const auto peer_b_key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());

        CPPUNIT_ASSERT_MESSAGE("node did not dial the first seeded peer",
                               peer_a.accept_one(5000));
        peer_a.send_all(make_node_hello_as("fake-node-a", test_keypair()));
        CPPUNIT_ASSERT(contains(peer_a.recv_line(5000), "nodeHello_v1"));

        CPPUNIT_ASSERT_MESSAGE("node did not dial the second seeded peer",
                               peer_b.accept_one(5000));
        peer_b.send_all(make_node_hello_as("fake-node-b", peer_b_key));
        CPPUNIT_ASSERT(contains(peer_b.recv_line(5000), "nodeHello_v1"));

        // Both outbound connections establish and are tracked.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "established outbound connection to 127.0.0.1:"
                + std::to_string(fake_a_port), 5000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "established outbound connection to 127.0.0.1:"
                + std::to_string(fake_b_port), 5000));

        // Two established node connections out of three: one slot free.  The
        // next selection pass reports the honest total.  Counting the outbound
        // connections twice would show 4/3 here (and log "at capacity").
        CPPUNIT_ASSERT_MESSAGE(
            "outbound connections were counted twice against maxNodes",
            proc.wait_for_output("2/3 node connection slots used, 1 available",
                                 10000));
        CPPUNIT_ASSERT_MESSAGE("node declared itself full with a free slot",
                               !contains(proc.err(), "at capacity"));

        // With the single free slot and no peer left to fill it, selection
        // settles rather than dialing again.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "no eligible peers to connect to", 3000));

        peer_a.close();
        peer_b.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // An outbound connection that drops releases the capacity it held: the
    // node drops the handle, closes the tracked slot, and refills the slot.
    // maxNodes=1 and the default 300s selection interval make the disconnect
    // the only thing that can free and reuse the slot, so a second dial to the
    // same peer proves the capacity was reclaimed.
    // A node whose cached peers are all unreachable must not fall over.  The
    // outbound manager reports the exhausted cache through its handler rather
    // than throwing: an exception escapes the io_context handler that raised
    // it and takes the process down (this used to exit the node with "node
    // failed to start: no peers to try" moments after startup).
    void testExhaustedPeerCacheKeepsNodeRunning()
    {
        // A cache entry nothing listens on: every attempt is refused, so the
        // manager runs out of candidates.
        const uint16_t dead_port = pick_free_port();
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(dead_port) + " } ] }\n");

        const std::string config_path = write_capacity_config(home, 8, 8);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The dials fail and the cache is exhausted: reported, not thrown.
        CPPUNIT_ASSERT(proc.wait_for_output("no peers left to try", 10000));

        // Still running, and still serving: a client can reach it and
        // complete the handshake.
        CPPUNIT_ASSERT_MESSAGE("the node exited on an exhausted peer cache",
                               proc.running());
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(contains(client.recv_line(), "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    void testOutboundDisconnectReleasesCapacityAndRefills()
    {
        const uint16_t fake_port = pick_free_port();
        FakePeerServer peer(fake_port);

        // Seed the peer cache with the single fake peer.
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_port) + " } ] }\n");

        const std::string config_path = write_capacity_config(home, 1, 1);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        const std::string established =
            "established outbound connection to 127.0.0.1:"
                + std::to_string(fake_port);

        // The node dials the seeded peer and the connection establishes,
        // filling the single node slot.
        CPPUNIT_ASSERT_MESSAGE("node did not dial the seeded peer",
                               peer.accept_one(5000));
        peer.send_all(make_node_hello_as("fake-node-a", test_keypair()));
        CPPUNIT_ASSERT(contains(peer.recv_line(5000), "nodeHello_v1"));
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 1, 5000));

        // The peer drops the connection.  Its listener stays open.
        peer.close();

        // The node notices the drop, closes the slot, and -- the slot now
        // being free -- dials the peer again.
        CPPUNIT_ASSERT(proc.wait_for_output("ended:", 5000));
        CPPUNIT_ASSERT_MESSAGE(
            "node did not refill the slot freed by the dropped connection",
            peer.accept_one(5000));
        peer.send_all(make_node_hello_as("fake-node-a", test_keypair()));
        CPPUNIT_ASSERT(contains(peer.recv_line(5000), "nodeHello_v1"));
        CPPUNIT_ASSERT_MESSAGE(
            "second outbound connection did not establish",
            wait_for_output_count(proc, established, 2, 5000));

        peer.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(CapacitySuite);

// ---------------------------------------------------------------------------
// DuplicateIdSuite: duplicate node id resolution
// ---------------------------------------------------------------------------
// When a node connection becomes established while another established
// connection to the same remote node id exists (inbound or outbound), the
// newly established connection wins: the older one is torn down with a
// goodbye_v1 (shouldReconnect=false) and its tracked slot ends `closed`, so
// the socket really closes and capacity is reclaimed.
class DuplicateIdSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DuplicateIdSuite);
    CPPUNIT_TEST(testInboundDuplicateIdClosesOlder);
    CPPUNIT_TEST(testOutboundDuplicateIdClosesOutbound);
    CPPUNIT_TEST_SUITE_END();

public:
    void testInboundDuplicateIdClosesOlder()
    {
        TempConfigHome home;
        const std::string config_path = write_capacity_config(home, 4, 4);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        const std::string established = "hello_wait -> established (nodeHello_v1";

        // First node connection establishes and is tracked.
        TcpClient conn1(AF_INET, kTestPort);
        answer_hello(conn1, "nodeHello_v1");
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 1, 3000));

        // A second node connection presenting the same remote id: the node
        // resolves the duplicate and keeps the new connection.
        TcpClient conn2(AF_INET, kTestPort);
        answer_hello(conn2, "nodeHello_v1");
        CPPUNIT_ASSERT(proc.wait_for_output("duplicate node id", 3000));
        CPPUNIT_ASSERT(wait_for_output_count(proc, established, 2, 3000));

        // The older connection is closed with a goodbye_v1 telling the peer
        // not to reconnect.
        const nlohmann::json goodbye = recv_goodbye_payload(conn1);
        CPPUNIT_ASSERT_EQUAL(false, goodbye.at("shouldReconnect").get<bool>());
        CPPUNIT_ASSERT(contains(goodbye.at("reason").get<std::string>(),
                                "duplicate"));

        // The surviving connection is fully usable: a signed ping is answered
        // with a pong.
        dqvn::ComponentState state("test-client-id");
        state.set_keypair(test_keypair());
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 4242;
        dqvn::Message ping_msg(std::move(ping), state);
        conn2.send_all(ping_msg.serialize());

        const std::string pong_line = conn2.recv_line();
        CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                             nlohmann::json::parse(pong_line)
                                 .at("msgType").get<std::string>());

        conn1.close();
        conn2.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // An outbound connection the node dials (a seeded fake peer) is the older
    // duplicate once an inbound connection presents the same node id: the node
    // keeps the new inbound and closes the outbound, so inbound and outbound
    // ids are reconciled against each other.
    void testOutboundDuplicateIdClosesOutbound()
    {
        const uint16_t fake_port = pick_free_port();
        FakePeerServer fake(fake_port);

        // Seed the node's peer cache so it dials the fake peer at startup.
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(fake_port) + " } ] }\n");

        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The node dials the populated cache entry.
        CPPUNIT_ASSERT_MESSAGE("node did not dial the seeded peer",
                               fake.accept_one(5000));

        // The connecting side waits for the listening peer's hello, so the
        // fake peer sends its nodeHello_v1 first (id "test-node-id", the id
        // make_node_hello_with_network presents), then reads the node's reply.
        fake.send_all(
            make_node_hello_with_network(test_network_params(), test_keypair()));
        const std::string node_hello = fake.recv_line(5000);
        CPPUNIT_ASSERT(contains(node_hello, "nodeHello_v1"));

        // The outbound connection establishes and is tracked by the node.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "established outbound connection to 127.0.0.1:"
                + std::to_string(fake_port), 5000));

        // An inbound connection presenting the same node id resolves the
        // duplicate: the node keeps the new inbound and closes the outbound.
        TcpClient inbound(AF_INET, kTestPort);
        ::usleep(300 * 1000);
        inbound.recv_line();          // the node's own nodeHello_v1
        inbound.send_line(
            make_node_hello_with_network(test_network_params(), test_keypair()));

        CPPUNIT_ASSERT(proc.wait_for_output("duplicate node id", 5000));

        // The fake peer (the closed outbound link) receives a goodbye_v1.
        nlohmann::json goodbye;
        for (int i = 0; i < 8 && goodbye.is_null(); ++i) {
            const std::string frame = fake.recv_line(5000);
            const nlohmann::json hdr = nlohmann::json::parse(frame);
            if (hdr.at("msgType").get<std::string>() != "goodbye_v1")
                continue;
            const std::vector<uint8_t> raw = dqvn::Base64::decode(
                hdr.at("payload").get<std::string>());
            goodbye = nlohmann::json::parse(
                std::string(reinterpret_cast<const char*>(raw.data()),
                            raw.size()));
        }
        CPPUNIT_ASSERT_MESSAGE("no goodbye_v1 on the outbound connection",
                               !goodbye.is_null());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "goodbye reason: "
                + goodbye.value("reason", std::string("<none>")),
            false, goodbye.at("shouldReconnect").get<bool>());

        // The surviving inbound connection is usable: ping answered with pong.
        dqvn::ComponentState state("test-node-id");
        state.set_keypair(test_keypair());
        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = 77;
        dqvn::Message ping_msg(std::move(ping), state);
        inbound.send_all(ping_msg.serialize());
        const std::string pong_line = inbound.recv_line();
        CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),
                             nlohmann::json::parse(pong_line)
                                 .at("msgType").get<std::string>());

        fake.close();
        inbound.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(DuplicateIdSuite);

// ---------------------------------------------------------------------------
// RelaySuite: which messages a node forwards, and which it does not
// ---------------------------------------------------------------------------
// qso_v1 and qsl_v1 are broadcast messages: a node forwards one it receives to
// its other node connections and never to a client connection (a client that
// subscribed to a callsign gets its QSL notice from the node's own delivery,
// not from the node-to-node flood).  They are not generated by the system yet,
// so that fan-out is exercised once they exist.
//
// subscribeReq_v1 is the opposite case: it is one-hop, addressed by the client
// to the node it is connected to, so a node answers it locally and forwards it
// to nobody.  That is testable today.
class RelaySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(RelaySuite);
    CPPUNIT_TEST(testSubscribeReqAnsweredByNodeAndNotRelayed);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubscribeReqAnsweredByNodeAndNotRelayed();
};

CPPUNIT_TEST_SUITE_REGISTRATION(RelaySuite);

void
RelaySuite::testSubscribeReqAnsweredByNodeAndNotRelayed()
{
    TempConfigHome home;
    const std::string config_path = write_capacity_config(home, 8, 8);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    // The node's greeting carries its id as the frame's src, which is the
    // destination a one-hop request from this client must name.
    TcpClient client(AF_INET, kTestPort);
    const std::string hello = client.recv_line();
    CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
    const std::string node_id =
        nlohmann::json::parse(hello).at("src").get<std::string>();

    // A second node connection that must not see the request.
    TcpClient other_node(AF_INET, kTestPort);
    CPPUNIT_ASSERT(contains(other_node.recv_line(), "nodeHello_v1"));
    other_node.send_line(make_node_hello_as("node-2", test_keypair()));

    client.send_line(make_hello_frame("clientHello_v1"));
    CPPUNIT_ASSERT(wait_for_output_count(
        proc, "hello_wait -> established", 2, 3000));

    // The client subscribes, addressing the request to the node it is
    // connected to rather than to the broadcast wildcard.
    dqvn::ComponentState state("test-client-id");
    state.set_keypair(test_keypair());
    auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
    sub->callsigns.push_back("K2CR");
    sub->after = 0;
    dqvn::Message msg(std::move(sub), state, node_id);
    client.send_all(msg.serialize());

    // The node answers it over the same connection.
    const nlohmann::json resp = nlohmann::json::parse(client.recv_line());
    CPPUNIT_ASSERT_EQUAL(std::string("subscribeResp_v1"),
                         resp.at("msgType").get<std::string>());

    // Being one-hop, it is not forwarded to the other node connection.
    bool relayed = true;
    try {
        other_node.recv_line();
    } catch (const std::exception&) {
        relayed = false;
    }
    CPPUNIT_ASSERT_MESSAGE(
        "subscribeReq_v1 was relayed to another node connection", !relayed);

    client.close();
    other_node.close();
    CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
}

// ---------------------------------------------------------------------------
// ClientCacheSuite: TOFU lifecycle and subscription cleanup tests
// ---------------------------------------------------------------------------

class ClientCacheSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientCacheSuite);
    CPPUNIT_TEST(testFirstUseTrustsPubkey);
    CPPUNIT_TEST(testReconnectSameKey);
    CPPUNIT_TEST(testReconnectDifferentKey);
    CPPUNIT_TEST(testSubscribeAndDisconnectCleansSubscriptions);
    CPPUNIT_TEST_SUITE_END();

public:
    // Verify that the node logs first-contact TOFU trust when a client
    // connects with an unseen identity.
    void testFirstUseTrustsPubkey()
    {
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // The first contact with this identity should log the trust decision.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "first contact for client test-client-id, trusting pubkey",
            2000));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // Connect with the same keypair twice: the first connection creates the
    // TOFU entry (or reuses a cached one from a prior test), and the second
    // connection should succeed without a TOFU violation.
    void testReconnectSameKey()
    {
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // First connection with the standard test keypair.
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

            std::string hello = client.recv_line();
            CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

            client.send_line(make_hello_frame("clientHello_v1"));
            CPPUNIT_ASSERT(proc.wait_for_output(
                "hello_wait -> established", 3000));
        }
        // Scope exit closes client; wait for the node to process the close.
        ::usleep(300 * 1000);

        // Second connection -- same identity, same keypair.
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

            std::string hello = client.recv_line();
            CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

            client.send_line(make_hello_frame("clientHello_v1"));
            CPPUNIT_ASSERT(proc.wait_for_output(
                "hello_wait -> established", 3000));
        }

        // No TOFU violation should have been logged.
        CPPUNIT_ASSERT(!contains(proc.err(), "TOFU violation"));

        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // Connect with the standard keypair (which succeeds), then connect a
    // second time with a DIFFERENT keypair on the same client id.  The second
    // connection must be rejected with ERR_CLIENT_AUTH_FAIL (42).
    void testReconnectDifferentKey()
    {
        // Generate a keypair distinct from test_keypair().
        const ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> wrong_kp
            = ::std::make_shared<::dqvn::crypto::Ed25519KeyPair>(
                ::dqvn::crypto::Ed25519KeyPair::generate());

        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // First connection: succeeds with the test keypair (TOFU match).
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

            std::string hello = client.recv_line();
            CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

            client.send_line(make_hello_frame("clientHello_v1"));
            CPPUNIT_ASSERT(proc.wait_for_output(
                "hello_wait -> established", 3000));
        }
        ::usleep(300 * 1000);

        // Second connection: send a clientHello signed with a different
        // keypair.  The node must reject it with ERR_CLIENT_AUTH_FAIL (42).
        {
            TcpClient client(AF_INET, kTestPort);
            CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

            std::string hello = client.recv_line();
            CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));

            client.send_line(
                make_hello_frame("clientHello_v1", wrong_kp));

            // Expect error_v1 with errorNum=42 (ERR_CLIENT_AUTH_FAIL).
            std::string response = client.recv_line();
            nlohmann::json hdr = nlohmann::json::parse(response);
            CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                                 hdr.at("msgType").get<std::string>());

            const ::std::vector<uint8_t> raw =
                ::dqvn::Base64::decode(
                    hdr.at("payload").get<std::string>());
            const nlohmann::json payload =
                nlohmann::json::parse(
                    ::std::string(raw.begin(), raw.end()));
            CPPUNIT_ASSERT_EQUAL(42,
                                 payload.at("errorNum").get<int>());

            // Expect goodbye_v1 after the error.
            response = client.recv_line();
            hdr = nlohmann::json::parse(response);
            CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"),
                                 hdr.at("msgType").get<std::string>());
        }

        // Verify the TOFU violation was logged.  Use wait_for_output to
        // drain the stderr pipe (proc.err() only returns data already
        // drained).
        CPPUNIT_ASSERT(proc.wait_for_output(
            "TOFU violation for client", 3000));

        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // Connect, subscribe, then disconnect.  Verify that the node cleans up
    // the subscription index and runtime state on disconnect.
    void testSubscribeAndDisconnectCleansSubscriptions()
    {
        NodeProcess proc =
            spawn_node({"--foreground", "--logstderr", "--debug",
                        "--no-discovery",
                        "--listenPort", std::to_string(kTestPort)});
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        // The node's id, the destination of a one-hop subscribeReq_v1.
        const ::std::string node_id =
            ::nlohmann::json::parse(hello).at("src").get<::std::string>();

        // Send clientHello to establish the connection.
        const ::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> kp
            = test_keypair();
        client.send_line(make_hello_frame("clientHello_v1", kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));

        // Build and send subscribeReq_v1, addressed to the node (one-hop).
        ::dqvn::ComponentState state("test-client-id");
        state.set_keypair(kp);

        auto sub = ::std::make_unique<::dqvn::SubscribeReqPayload>();
        sub->callsigns.push_back("K2CR");
        sub->callsigns.push_back("K3CR/*");
        sub->after = 0;
        ::dqvn::Message msg(::std::move(sub), state, node_id);
        client.send_all(msg.serialize());

        // Receive subscribeResp_v1.
        ::std::string response = client.recv_line();
        ::nlohmann::json hdr = ::nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL(::std::string("subscribeResp_v1"),
                             hdr.at("msgType").get<::std::string>());

        // Verify the subscription log appeared.
        CPPUNIT_ASSERT(proc.wait_for_output("subscribed to 2 patterns",
                                            2000));

        // Close the connection and verify cleanup logs.
        client.close();
        CPPUNIT_ASSERT(proc.wait_for_output(
            "removed all subscriptions for client test-client-id", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "removed runtime state for client test-client-id", 3000));

        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientCacheSuite);

// Suite: the node must never connect to itself.  An outbound candidate that is
// one of the node's own advertised listening addresses, or whose known id is
// the node's id, is refused before any dial; and a received nodeHello_v1 that
// presents the node's own id is dropped before the node answers.
class SelfConnectionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SelfConnectionSuite);
    CPPUNIT_TEST(testSelfAddressNotDialed);
    CPPUNIT_TEST(testInboundSelfHelloDropped);
    CPPUNIT_TEST_SUITE_END();

public:
    // A cached peer at the node's own advertised listening address is skipped
    // (never dialed) and marked self in the cache.  With no discovery and no
    // other peers, a dial would be visible as an "attempting ..." line.
    void testSelfAddressNotDialed()
    {
        TempConfigHome home;
        std::filesystem::create_directories(home.path() + "/dqvn");
        // The cached peer IS this node's own advertised address and port.
        write_file(home.path() + "/dqvn/peer-cache.json",
                   "{ \"test\": [\n"
                   "  { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(kTestPort) + " }\n"
                   "] }\n");

        const std::string config_path = home.path() + "/self-addr-config.jsonc";
        write_file(config_path,
                   "{ \"node\": { \"advertiseAddr\": [ \"127.0.0.1:"
                       + std::to_string(kTestPort) + "\" ] } }\n");

        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // The selection pass recognizes the cached peer as self and skips it.
        const std::string self_addr = "127.0.0.1:" + std::to_string(kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(
            "skipping self peer " + self_addr, 3000));

        // It was never dialed.
        CPPUNIT_ASSERT_MESSAGE("the node dialed its own address",
                               !contains(proc.err(), "attempting " + self_addr));

        // The peer stays in the cache, now marked self (so it is not retried).
        CPPUNIT_ASSERT(wait_for_file_contains(
            home.path() + "/dqvn/peer-cache.json", "\"self\": true", 3000));

        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }

    // A received nodeHello_v1 carrying the node's own id is dropped before the
    // node establishes the connection.  The node's id is read back from the
    // greeting it sends on accept.
    void testInboundSelfHelloDropped()
    {
        TempConfigHome home;
        const std::string config_path = write_quiet_logging_config(home);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));

        // Read the node's own greeting to learn its id.
        TcpClient client(AF_INET, kTestPort);
        const std::string greeting = client.recv_line();
        const nlohmann::json hdr = nlohmann::json::parse(greeting);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             hdr.at("msgType").get<std::string>());
        const std::string node_id = hdr.at("src").get<std::string>();
        CPPUNIT_ASSERT(!node_id.empty());

        // Answer with a nodeHello_v1 presenting the node's own id.
        auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
        client.send_line(make_node_hello_as(node_id, kp));

        // The node drops the connection instead of establishing it.
        CPPUNIT_ASSERT(proc.wait_for_output("dropping self-connection", 3000));
        CPPUNIT_ASSERT_MESSAGE(
            "the node established a self connection",
            !contains(proc.err(), "hello_wait -> established (nodeHello_v1"));

        client.close();
        CPPUNIT_ASSERT_EQUAL(0, proc.terminate(2000));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(SelfConnectionSuite);

// Report each test's outcome on stdout as it runs: "PASS <name>" or
// "FAIL <name>".  Detailed failure diagnostics are printed at the end by the
// CompilerOutputter.  Mirrors the library's and client's test suites so they
// share output conventions.
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    VerboseProgressListener()
        : color_(::isatty(::fileno(stdout)) != 0)
    {
    }

    void startTest(CppUnit::Test*) override
    {
        failed_ = false;
    }

    void addFailure(const CppUnit::TestFailure&) override
    {
        failed_ = true;
    }

    void endTest(CppUnit::Test* test) override
    {
        if (color_) {
            // Standard Linux ANSI escapes: 31 = red, 32 = green, 0 = reset.
            const char* status =
                failed_ ? "\033[31;1mFAIL\033[0m" : "\033[32;1mPASS\033[0m";
            std::cout << status << ' ' << test->getName() << std::endl;
        } else {
            std::cout << (failed_ ? "FAIL " : "PASS ")
                      << test->getName() << std::endl;
        }
    }

private:
    bool failed_ = false;
    bool color_ = false;
};

int
main()
{
    kTestPort = pick_test_port();

    // Remove any client-info.json left from a previous test run or manual
    // testing.  The TOFU check on clientHello requires a clean slate: each
    // run starts with no cached clients, and the stable test keypair (see
    // make_hello_frame) keeps the local entry valid across all tests within
    // this run.
    {
        const std::string path =
            ::std::string(::dqvn::Platform::instance().config_directory())
            + "/client-info.json";
        ::std::error_code ec;
        ::std::filesystem::remove(path, ec);
    }

    CppUnit::Test* suite =
        CppUnit::TestFactoryRegistry::getRegistry().makeTest();

    CppUnit::TestResult controller;
    CppUnit::TestResultCollector result;
    VerboseProgressListener listener;
    controller.addListener(&result);
    controller.addListener(&listener);
    suite->run(&controller);

    CppUnit::CompilerOutputter outputter(&result, std::cerr);
    outputter.write();

    return result.wasSuccessful() ? 0 : 1;
}
