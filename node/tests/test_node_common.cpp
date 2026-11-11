// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Shared helpers for the dqvn-node black-box regression tests; see
// test_node_common.h for the declarations.

#include "test_node_common.h"

#include <cppunit/extensions/HelperMacros.h>

namespace dqvn_node_test
{

// Shared listen port for all tests in this suite process.  Initialized by
// main() so every test binds the same port, avoiding conflicts with a
// running node on the default port (16230).
uint16_t kTestPort = 0;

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

// Run the node with DQVN_CONFIG_HOME pointed at `config_home`, then restore the
// previous value of the variable (or unset it) once the node has finished.
CommandResult
run_node_with_config_home(const std::vector<std::string>& args,
                          const std::string& config_home)
{
    const bool had = std::getenv("DQVN_CONFIG_HOME") != nullptr;
    const std::string previous =
        had ? std::getenv("DQVN_CONFIG_HOME") : std::string();
    ::setenv("DQVN_CONFIG_HOME", config_home.c_str(), 1);
    const CommandResult r = run_node(args);
    if (had)
        ::setenv("DQVN_CONFIG_HOME", previous.c_str(), 1);
    else
        ::unsetenv("DQVN_CONFIG_HOME");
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

// Spawn a live (long-running) node with DQVN_CONFIG_HOME pointed at
// `config_home`.  The child captures the variable at exec time, so the
// parent's value is restored immediately after the spawn.
NodeProcess
spawn_node_with_config_home(const std::vector<std::string>& args,
                            const std::string& config_home)
{
    const bool had = std::getenv("DQVN_CONFIG_HOME") != nullptr;
    const std::string previous =
        had ? std::getenv("DQVN_CONFIG_HOME") : std::string();
    ::setenv("DQVN_CONFIG_HOME", config_home.c_str(), 1);
    NodeProcess proc = spawn_node(args);
    if (had)
        ::setenv("DQVN_CONFIG_HOME", previous.c_str(), 1);
    else
        ::unsetenv("DQVN_CONFIG_HOME");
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
                      int peer_discovery_interval)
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

// Ask the daemonized node `pid` to shut down with SIGTERM, then poll until it
// has terminated (exited, or zombie if init never reaps) or timeout_ms
// elapses.  On timeout, escalate to SIGKILL and poll a little longer.  Used to
// reap a daemonized node, which double-forks away from the spawning test
// process and so cannot be waitpid()ed.  The SIGTERM is what the node's
// handler turns into a clean shutdown; without it the wait would always run
// out its whole timeout before the SIGKILL.
bool
wait_for_process_gone(long pid, int timeout_ms)
{
    ::kill(static_cast<pid_t>(pid), SIGTERM);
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
    // The header src and the payload id must agree, and the id must be valid
    // in the namespace of the hello that presents it.
    const std::string id = msg_type == "nodeHello_v1" ? kTestNodeId : kTestClientId;
    dqvn::ComponentState state(id);
    state.set_keypair(kp);

    std::unique_ptr<dqvn::MsgPayload> payload;
    if (msg_type == "nodeHello_v1") {
        auto nh = std::make_unique<dqvn::NodeHelloPayload>();
        nh->id = id;
        nh->userAgent = std::string("dqvn-test ") + dqvn::library_version();
        nh->publicKey = kp->public_key_pem();
        nh->listeningOn.push_back("127.0.0.1:16230");
        // networkParams matching the default "test" network, so the node's
        // compatibility check passes.
        nh->networkParams = test_network_params();
        payload = std::move(nh);
    } else {
        auto ch = std::make_unique<dqvn::ClientHelloPayload>();
        ch->id = id;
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
    dqvn::ComponentState state(kTestNodeId);
    state.set_keypair(kp);

    auto nh = std::make_unique<dqvn::NodeHelloPayload>();
    nh->id = kTestNodeId;
    nh->userAgent = std::string("dqvn-test ") + dqvn::library_version();
    nh->publicKey = kp->public_key_pem();
    nh->listeningOn.push_back("127.0.0.1:16230");
    nh->networkParams = network_params;

    dqvn::Message msg(std::move(nh), state);
    return msg.serialize();
}

// Build a valid wire-format nodeHello_v1 frame presenting an explicit node id
// and key.  Tests that stand up more than one fake peer node use this: two
// peers both presenting kTestNodeId would be resolved as duplicates of each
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

// A nodeHello_v1 that presents one key in its payload but is signed by another.
// The node under test must refuse it: the signature proves key possession, and
// a hello signed by a key it does not present proves nothing about the
// presented key.  Built by signing the frame with `signing_key` and then
// swapping the payload's publicKey for `presented_key`'s, which invalidates the
// signature the sender computed.
std::string
make_node_hello_signed_by_other(
    const std::string& node_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& presented_key,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_key)
{
    const std::string signed_frame = make_node_hello_as(node_id, signing_key);

    // Decode the payload, replace the publicKey, and re-encode.  The header
    // (including the signature over the original payload) is kept as-is, so the
    // frame no longer verifies.
    const nlohmann::json hdr = nlohmann::json::parse(signed_frame);
    const std::vector<uint8_t> raw =
        dqvn::Base64::decode(hdr.at("payload").get<std::string>());
    nlohmann::json payload = nlohmann::json::parse(
        std::string(reinterpret_cast<const char*>(raw.data()), raw.size()));
    payload["publicKey"] = presented_key->public_key_pem();

    nlohmann::json forged = hdr;
    const std::string payload_json = payload.dump();
    forged["payload"] = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(payload_json.begin(), payload_json.end()));
    return forged.dump();
}

void
write_identity_peer_cache(const std::string& config_home,
                          const std::string& id,
                          const std::string& pubkey,
                          const std::string& comment)
{
    auto escape = [](const std::string& s) {
        std::string out;
        for (char c : s) {
            if (c == '\n')
                out += "\\n";
            else if (c == '"')
                out += "\\\"";
            else if (c == '\\')
                out += "\\\\";
            else
                out += c;
        }
        return out;
    };

    const std::string dir = config_home + "/dqvn";
    std::filesystem::create_directories(dir);
    write_file(dir + "/peer-cache.json",
               "{ \"test\": [\n"
               "  { \"address\": null, \"port\": null,\n"
               "    \"id\": \"" + escape(id) + "\",\n"
               "    \"pubkey\": \"" + escape(pubkey) + "\",\n"
               "    \"comment\": \"" + escape(comment) + "\" }\n"
               "] }\n");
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
// send a hello of `msg_type` back.  The drain blocks until the greeting
// arrives, so no fixed pause is needed; recv_line() preserves any bytes past
// the first newline for the caller's later reads.
void
answer_hello(TcpClient& client, const std::string& msg_type)
{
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

} // namespace dqvn_node_test
