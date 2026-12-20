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
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio/ip/address.hpp>

#include "test_support.h"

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
// main() from dqvn_test::pick_free_port(), so it is a port the kernel assigned
// and nothing held at startup; sharing one value keeps every test off the
// default node port (16230).
extern uint16_t kTestPort;

// The ids the shared hello builders present.  Ids are namespaced by kind:
// "N_" names a node, "C_" names a client, and the body is alphanumeric.  The
// header src and the payload id of every frame the harness builds agree, as
// the node requires.
inline constexpr const char* kTestNodeId = "N_testnode1";
inline constexpr const char* kTestClientId = "C_testclient1";

// A valid wire key fingerprint (crypto::KeyPair::fingerprint_wire()), for the
// callsign signing key a qsoSubmission_v1 or qsl_v1 payload names in its
// publicKeyFingerprint field.  The payload validators parse the field, so a
// placeholder string is refused.  Generated once per test process from a
// throwaway key; nothing here resolves the fingerprint back to a key.
inline const std::string&
test_public_key_fingerprint()
{
    static const std::string fingerprint =
        dqvn::crypto::Ed25519KeyPair::generate().fingerprint_wire();
    return fingerprint;
}

// The result of running a command: its exit code, the pid of the spawned
// child, plus the captured stdout/stderr.
struct CommandResult
{
    int exit_code = -1;
    long pid = -1;
    std::string out;
    std::string err;
};

// A running child process with captured stdout and stderr.  The node is a
// daemon: once it has started it runs its event loop (the TCP listener)
// forever, so the tests cannot wait for it to exit on its own.  This wraps the
// portable dqvn_test::ChildProcess -- which spawns the child, captures both
// streams, and stops it (a clean shutdown request, then a hard kill if it
// lingers, on both platforms) -- and keeps the accessor names the suites
// already use.  It is movable but not copyable; the wrapped child is stopped
// when this goes out of scope.
class NodeProcess
{
public:
    explicit NodeProcess(const std::vector<std::string>& argv,
                         const std::map<std::string, std::string>& env = {});
    ~NodeProcess();

    NodeProcess(const NodeProcess&) = delete;
    NodeProcess& operator=(const NodeProcess&) = delete;
    NodeProcess(NodeProcess&& other) noexcept;
    NodeProcess& operator=(NodeProcess&& other) noexcept;

    // Poll both capture streams until `needle` appears in stdout or stderr,
    // or timeout_ms elapses.  Returns true if found.
    bool wait_for_output(const std::string& needle, int timeout_ms);

    // Wait for the child to exit on its own and both streams to reach EOF, or
    // timeout_ms elapses.  Returns the exit code, or -1 on timeout.
    int wait_exit(int timeout_ms);

    // Stop the child and wait up to timeout_ms for it to exit.  Returns the
    // exit code.  A child that had to be hard-killed reports 137, the code
    // Platform::force_terminate() gives a process it stopped; tests use stop()
    // rather than assert on that value.
    int terminate(int timeout_ms);

    // Stop a live node and assert it shut down cleanly.  The request goes
    // through dqvn::Platform::request_shutdown(), which is SIGTERM on POSIX and
    // the clean-shutdown named event on Windows, so a node that was running
    // runs its shutdown path and exits 0 on either platform.  A node that had
    // already exited on its own must report 0 too, so a crash near the end of a
    // test is not hidden; any other code means the request did not reach the
    // node and it had to be killed, which is worth failing on.
    void stop(int timeout_ms = 2000);

    bool running() const { return child_.running(); }
    long pid() const { return child_.pid(); }
    int exit_code() const { return child_.exit_code(); }

    // The captured output so far.  The streams are pumped first, so the
    // returned text is current.
    const std::string& out() { return child_.out(); }
    const std::string& err() { return child_.err(); }

    // Whether `needle` appears in anything the child has written to stdout or
    // stderr so far.  Both streams are pumped first, so the answer covers
    // everything captured to this point.
    //
    // This is the assertion side of "a line did NOT appear": a wait of a fixed
    // span (the old !wait_for_output(needle, 500)) passes for the wrong reason
    // when the node has not reached the emitting path yet.  Wait first for a
    // line the node logs after the forbidden one would have been written, then
    // ask this: the absence is then a fact about a point the node has passed.
    bool output_contains(const std::string& needle);

    // Drain the capture streams for up to timeout_ms without asserting
    // anything, so a diagnostic dump can gather the child's last output (and
    // so a child blocked on a full capture pipe can finish writing it).
    void pump(int timeout_ms) { child_.pump(timeout_ms); }

private:
    dqvn_test::ChildProcess child_;
};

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
        : dir_("dqvn-node-test-")
        , path_(dir_.path().string())
    {
    }

    const std::string& path() const
    {
        return path_;
    }

private:
    dqvn_test::TempDir dir_;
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

// True when `line` is a submissionsSyncReq_v1 frame: the node's sync driver
// (T33) sends its own probe to every same-shard node peer the moment the
// connection is established, and the existing tests that drive a neighbouring
// node connection are about their own frames, not that probe.  The receive
// helpers skip such a frame; tests that assert on the sync exchange use the
// *_raw() variants.
bool is_sync_request_frame(const std::string& line);

// A small blocking TCP client used to poke the node's listener in the
// connection tests.  The node discards everything, so the client just sends
// and closes.  Thin wrapper over dqvn_test::TcpClient with the line and
// read-some helpers the tests already use.
class TcpClient
{
public:
    TcpClient(int family, uint16_t port)
        : client_(std::make_unique<dqvn_test::TcpClient>(family, port))
    {
    }

    ~TcpClient() = default;

    TcpClient(const TcpClient&) = delete;
    TcpClient& operator=(const TcpClient&) = delete;
    TcpClient(TcpClient&& other) noexcept = default;
    TcpClient& operator=(TcpClient&& other) noexcept = default;

    void send_all(const std::string& data)
    {
        client_->send_all(data);
    }

    // As send_all(), but stops (without throwing) when the node closes the
    // connection, returning the number of bytes written.  For a sender whose
    // payload makes the node close mid-write (an oversized frame), where a
    // short write is the expected outcome.
    std::size_t try_send_all(const std::string& data)
    {
        return client_->try_send_all(data);
    }

    // Send data followed by '\n', so the node's async_read_until sees a
    // complete line-delimited frame.
    void send_line(const std::string& data)
    {
        client_->send_line(data);
    }

    // Read up to `len` bytes from the socket, returning the number of bytes
    // actually read, or 0 when nothing arrives before the default timeout.
    std::size_t read_some(void* buf, std::size_t len)
    {
        const std::string data = client_->read_some(kDefaultRecvTimeoutMs);
        const std::size_t n = std::min(len, data.size());
        if (n > 0)
            std::memcpy(buf, data.data(), n);
        return n;
    }

    void close()
    {
        if (client_)
            client_->close();
    }

    // Read one line-delimited frame (up to '\n') from the socket.  Returns
    // the line without the trailing newline.  Throws if the connection closes
    // or no data arrives within the timeout.
    std::string recv_line()
    {
        return recv_line(kDefaultRecvTimeoutMs);
    }

    // As recv_line(), with an explicit timeout.  The tests that assert a
    // frame did *not* arrive pass a short one: the wait is what the assertion
    // costs, and nothing can make a frame the node never sends appear later.
    // A submissionsSyncReq_v1 solicitation from the node's sync driver is
    // skipped; use recv_line_raw() to receive it.
    std::string recv_line(int timeout_ms)
    {
        using clock = std::chrono::steady_clock;
        const clock::time_point deadline =
            clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const long remaining = static_cast<long>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - clock::now()).count());
            const int wait_ms = remaining > 0 ? static_cast<int>(remaining) : 1;
            std::string line = client_->recv_line(wait_ms);
            if (!is_sync_request_frame(line))
                return line;
        }
    }

    // As recv_line(), returning nullopt instead of throwing when no frame
    // arrives within the timeout (or the peer closes first).  For a test that
    // asserts a frame did not arrive, where a timeout is the expected outcome.
    // A submissionsSyncReq_v1 solicitation is skipped within the same window.
    std::optional<std::string> try_recv_line(int timeout_ms)
    {
        using clock = std::chrono::steady_clock;
        const clock::time_point deadline =
            clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const long remaining = static_cast<long>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - clock::now()).count());
            if (remaining <= 0)
                return std::nullopt;
            std::optional<std::string> line =
                client_->try_recv_line(static_cast<int>(remaining));
            if (!line)
                return std::nullopt;
            if (!is_sync_request_frame(*line))
                return line;
        }
    }

    // Receive one frame without skipping the node's sync request.
    std::string recv_line_raw(int timeout_ms)
    {
        return client_->recv_line(timeout_ms);
    }
    std::optional<std::string> try_recv_line_raw(int timeout_ms)
    {
        return client_->try_recv_line(timeout_ms);
    }

    // The default timeout for recv_line(): generous, since the peer is a real
    // process on loopback and the wait only has to outlast its scheduling.
    static constexpr int kDefaultRecvTimeoutMs = 3000;

private:
    std::unique_ptr<dqvn_test::TcpClient> client_;
};

// A single-connection listening socket that stands in for a peer node.  The
// node under test is pointed at it through its peer cache, dials it, and the
// test plays the far side of the hello exchange.
class FakePeerServer
{
public:
    explicit FakePeerServer(uint16_t port)
        : listener_(AF_INET, port, 4)
    {
    }

    FakePeerServer(const FakePeerServer&) = delete;
    FakePeerServer& operator=(const FakePeerServer&) = delete;

    // Accept one connection, waiting up to timeout_ms.  Returns false on
    // timeout.
    bool accept_one(int timeout_ms)
    {
        return listener_.accept_one(timeout_ms);
    }

    // Read one '\n'-terminated frame, waiting up to timeout_ms for data.
    // Throws on timeout or when the peer closes, as the tests expect.  A
    // submissionsSyncReq_v1 from the node's sync driver is skipped within the
    // same window.
    std::string recv_line(int timeout_ms)
    {
        using clock = std::chrono::steady_clock;
        const clock::time_point deadline =
            clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const long remaining = static_cast<long>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - clock::now()).count());
            const int wait_ms = remaining > 0 ? static_cast<int>(remaining) : 1;
            std::string line = listener_.recv_line(wait_ms);
            if (!is_sync_request_frame(line))
                return line;
        }
    }

    // Receive one frame without skipping the node's sync request.
    std::string recv_line_raw(int timeout_ms)
    {
        return listener_.recv_line(timeout_ms);
    }

    // Write `data` verbatim.  Message::serialize() already ends with a newline,
    // so this sends exactly one frame; adding another would leave a blank line
    // that the peer's read loop treats as a malformed frame.
    void send_all(const std::string& data)
    {
        listener_.send_all(data);
    }

    // Close the accepted connection, keeping the listener open.
    void close()
    {
        listener_.close_connection();
    }

private:
    dqvn_test::TcpListener listener_;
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
        : listener_(AF_INET, 0, 4)
    {
    }

    IrcStubServer(const IrcStubServer&) = delete;
    IrcStubServer& operator=(const IrcStubServer&) = delete;

    // The port the node should be configured to use as its IRC server port.
    uint16_t port() const { return listener_.port(); }

    // Accept the node's IRC client, waiting up to timeout_ms.  Returns false
    // on timeout.
    bool accept_one(int timeout_ms)
    {
        return listener_.accept_one(timeout_ms);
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
        listener_.send_all(line + "\r\n");
    }

    // Answer a registration with RPL_WELCOME and the end-of-MOTD numeric, the
    // two lines that make the client consider itself registered and join its
    // channel.
    void welcome(const std::string& nick)
    {
        send_line(":irc.test 001 " + nick + " :Welcome to the Internet Relay Network " + nick);
        send_line(":irc.test 376 " + nick + " :End of MOTD");
    }

    // Close the accepted connection, keeping the listener open.
    void close()
    {
        listener_.close_connection();
    }

private:
    // Read one line, waiting up to timeout_ms for it.  Returns false when the
    // timeout expires with no complete line, rather than throwing: the caller
    // polls with a deadline of its own.
    bool recv_line(int timeout_ms, std::string& line)
    {
        const std::optional<std::string> got =
            listener_.try_recv_line(timeout_ms);
        if (!got)
            return false;
        line = *got;
        // The line-oriented helpers strip the trailing CR, so the recorded
        // line is the protocol text the client sent.
        if (!line.empty())
            received_.push_back(line);
        return true;
    }

    dqvn_test::TcpListener listener_;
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

// Run the operator tool dqvn-node-remote (DQVN_NODE_REMOTE_BIN) the same way,
// capturing its stdout, stderr and exit code.  `env` is added to the child's
// environment, which is how a test points it at a private configuration
// directory (DQVN_CONFIG_HOME) instead of the operator's; an empty map
// inherits the caller's environment, which is only safe for invocations that
// fail before the configuration is loaded (--help, --version, a rejected
// option, an unknown command).
CommandResult run_remote(const std::vector<std::string>& args,
                         const std::map<std::string, std::string>& env = {});

// Run the offline store tool dqvn-node-store (DQVN_NODE_STORE_BIN) the same
// way.  It loads configuration and acts on a store root, so every invocation
// that reaches a command needs a private DQVN_CONFIG_HOME in `env`; an empty
// map is only safe for --help/--version and argument errors.
CommandResult run_store_tool(const std::vector<std::string>& args,
                             const std::map<std::string, std::string>& env = {});

// True if `haystack` contains `needle`.
bool contains(const std::string& haystack, const std::string& needle);

// The listener log line TcpServer::start() emits is "... listening on <addr>
// port <n> (<family>)".  Matching the delimited form and its trailing " ("
// keeps a shorter port number from matching as a prefix of a longer one (a
// node bound to 16241 logs "port 16241", which contains "port 1624"), and
// keeps the match anchored to the listener record.
std::string listener_line(uint16_t port);

// As listener_line(), with the bound address in front of the port.
std::string listener_line_on(const std::string& address, uint16_t port);

// The IRC discovery nick that advertises a node at `address` on `port`.
std::string discovery_nick(const std::string& address, uint16_t port);

// Run the node with DQVN_CONFIG_HOME pointed at `config_home`, then restore the
// previous value of the variable (or unset it) once the node has finished.
// This is the form every test that loads a configuration uses: the node gets a
// private home (see TempConfigHome) instead of the operator's real config
// directory, so the run leaves no state behind.
CommandResult run_node_with_config_home(
    const std::vector<std::string>& args,
    const std::string& config_home,
    const std::map<std::string, std::string>& extra_env = {});

// Spawn a live (long-running) node with the given arguments, prepending the
// node binary path as argv[0] (the counterpart of run_node for processes that
// do not exit on their own).  Like run_node it inherits the caller's
// environment, so only spawns that fail before configuration loading may use
// it; see spawn_node_with_config_home.
NodeProcess spawn_node(const std::vector<std::string>& args);

// Spawn a live (long-running) node with DQVN_CONFIG_HOME pointed at
// `config_home`.  The variable is passed in the child's environment only, so
// the parent's environment is never modified.  `config_home` must outlive the
// returned process (declare the TempConfigHome before the NodeProcess, so the
// process is reaped before the directory is removed).
NodeProcess spawn_node_with_config_home(
    const std::vector<std::string>& args,
    const std::string& config_home,
    const std::map<std::string, std::string>& extra_env = {});

// Read the whole of `path`, or "" if it does not exist.
std::string read_file(const std::string& path);

// Write `contents` to `path`.  Throws std::runtime_error on failure.
void write_file(const std::string& path, const std::string& contents);

// Write the quiet-logging configuration into `home`, whose path is returned.
std::string write_quiet_logging_config(const TempConfigHome& home);

// The text of a configuration for the control-channel tests: the built-in
// "test" network profile, an advertised address (so the node starts without
// probing the host for a public IP), the store root at `submissions_dir` --
// where the control channel's endpoint is derived from and appears -- and the
// quiesce timeout the export handshake's safety net uses.
//
// `store_min_free_mib` is node.storeMinFreeMiB for the run: the default of 0
// disables the store's free-space guard, which is what the control-channel
// tests want, because a test asserts the node's behavior and not the free space
// of whatever filesystem the test host put its scratch directory on.  A test
// that wants the guard sets the floor here and DQVN_TEST_FREE_SPACE_BYTES in the
// child's environment (the `extra_env` argument of spawn_node_with_config_home).
//
// The text is returned rather than written, because the tests write it both
// where a path can be handed to the node and the tool (--config <path>) and as
// the default <config dir>/config.jsonc, which is what the tool reads when it
// is given no root at all.
std::string store_control_config_text(const std::string& submissions_dir,
                                      int quiesce_timeout_sec,
                                      int store_min_free_mib = 0);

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

// The lines of `text` that contain `needle`, each keeping its newline, so a
// failure message can carry the relevant part of a node's captured output
// rather than all of it.
std::string lines_containing(const std::string& text, const std::string& needle);

// The lines of `text` that record a severity below warn -- the `[trace]`,
// `[debug]` and `[info]` tags the console formatter writes.  This is what a
// --quiet run must not produce: --quiet raises the floor to warn, so any of
// these in the output means the floor was not applied.  It is the assertion a
// quiet test wants, rather than "nothing was written": a warning is above the
// floor by definition and a quiet run may legitimately write one (a connection
// whose peer never sent its hello cannot be told goodbye, and the node says so
// when it shuts such a connection down).  Lines at warn or above are not
// returned, so the assertion no longer depends on whether such a warning
// happened to be emitted.
std::string lines_below_warn(const std::string& text);

// A failure message for an assertion on the node's peer-cache file: what the
// file holds now, the node's own record of the writes it made (PeerCache lines)
// and of the peers it cached in memory (discovery lines).  A test that asserts
// a peer is on disk then says why it was not: an address that was never
// cached, a write that was deferred and never flushed (the cache coalesces
// writes and only a clean shutdown flushes the last of them, so a node stopped
// with force_terminate() loses it), or a write that failed.
std::string peer_cache_report(const std::string& config_home, NodeProcess& proc);

// The reason a node reports for a shutdown it was asked for through the
// platform, which is what it logs and what it puts in the reason of the
// goodbye_v1 it sends peers: the signal that arrived on POSIX ("SIGTERM" for
// the request a test or a tool sends), and the name of the event on Windows
// ("shutdown event").  Tests that assert the reason read it from here rather
// than hard-code one platform's string; the strings themselves are the contract
// documented on Platform::install_shutdown_trigger().
std::string shutdown_reason();

// True once the process at `pid` can no longer run: either it is gone or it
// has become a zombie awaiting reaping by its parent.
bool process_terminated(long pid);

// Poll until the daemonized node `pid` has terminated (exited, or zombie if
// init never reaps), or timeout_ms elapses.
bool wait_for_process_gone(long pid, int timeout_ms);

// An ephemeral loopback port that nothing is listening on (see
// dqvn_test::pick_free_port).
uint16_t pick_free_port();

// Whether the host has a usable IPv6 loopback (see
// dqvn_test::ipv6_loopback_available).
bool ipv6_loopback_available();

// The shared test keypair: the TOFU cache records this keypair on first use,
// and every subsequent test presents the same identity, so the match succeeds.
// Generated once per test-runner process.
::std::shared_ptr<::dqvn::crypto::Ed25519KeyPair> test_keypair();

// The networkParams JSON the node under test advertises for its default "test"
// network: name, bucket geometry, and the 2026/2027 hash profiles.
nlohmann::json test_network_params();

// Rewrite one field of a serialized frame's payload, keeping the header -- and
// therefore the signature, which is now stale -- as it was.  A null `value`
// erases the field.  The returned frame has no trailing newline; callers add
// one with send_line().  Used to build a frame that is valid except for one
// payload value or the signature that covers it.
std::string rewrite_payload_field(const std::string& frame,
                                  const std::string& field,
                                  const nlohmann::json& value);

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

// As make_node_hello_as(), for a clientHello_v1 presenting an explicit client
// id and key.  The header src and the payload id both carry `client_id`, as the
// node requires.  The id is not validated here, so a test can present an id
// the node must refuse.
std::string make_client_hello_as(
    const std::string& client_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp);

// Build a nodeHello_v1 frame presenting `node_id` and signed by `signing_key`,
// with `public_key` as the payload's publicKey string.  The frame itself is
// well formed -- the signature is made by signing_key over the exact payload
// bytes -- so the presented key string is the only thing wrong with it.  Used
// to exercise the hello publicKey validation (empty, malformed, truncated, or
// a valid PEM of an algorithm the identity policy refuses).
std::string make_node_hello_with_public_key(
    const std::string& node_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_key,
    const std::string& public_key);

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

// Build a clientHello_v1 frame presenting `client_id` and signed by
// `signing_key`, with `public_key` as the payload's publicKey string.  As
// make_node_hello_with_public_key(), for the client hello: the signature is
// valid over the exact payload bytes, so the presented key string is the only
// thing wrong with the frame.
std::string make_client_hello_with_public_key(
    const std::string& client_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_key,
    const std::string& public_key);

// Build a clientHello_v1 frame presenting `client_id` with the public key of
// `presented_key` in the payload but signed by `signing_key`.  As
// make_node_hello_signed_by_other(), for the client hello.
std::string make_client_hello_signed_by_other(
    const std::string& client_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& presented_key,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_key);

// Build a clientHello_v1 frame from make_client_hello_as() with the payload's
// publicKey field removed.
std::string make_client_hello_without_public_key(
    const std::string& client_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp);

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

// Assert that the node refused a frame by closing the connection in silence:
// no frame of any kind arrives within `window_ms` (an error_v1 or goodbye_v1
// would arrive well inside it), the refusal is logged with `reason` as a
// substring, and the connection is closed.  This is the whole policy
// protocol.md ("Connection sequence") sets for a hello a listening node
// refuses: close immediately without an error_v1 or goodbye_v1, and log the
// reason for the operator.  `reason` is the part of the log line that names
// what was wrong with the frame.
void expect_silent_close(TcpClient& client,
                         NodeProcess& proc,
                         const std::string& reason,
                         int window_ms = 500);

// Read one line-delimited frame from `client`, assert it is a goodbye_v1, and
// return its decoded payload.
nlohmann::json recv_goodbye_payload(TcpClient& client);

// Drain the node's own nodeHello_v1 from an already-connected client, then
// send a hello of `msg_type` back.  Returns the node id the drained hello named
// in src: a one-hop message from this connection must use it as its dest.
std::string answer_hello(TcpClient& client, const std::string& msg_type);

// Read one frame from `client`, which must be the node's greeting nodeHello_v1,
// and return the node id it names in src.  The id varies per node process
// (auto-generated), so tests capture it here rather than hard-coding one.
std::string recv_node_id(TcpClient& client);

// Wait up to timeout_ms for the node's combined stdout+stderr to contain at
// least `want` occurrences of `needle`.
bool wait_for_output_count(NodeProcess& proc,
                           const std::string& needle,
                           std::size_t want,
                           int timeout_ms);

} // namespace dqvn_node_test

#endif // DQVN_NODE_TEST_COMMON_H
