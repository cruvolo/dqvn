// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Shared helpers for the dqvn-node black-box regression tests; see
// test_node_common.h for the declarations.

#include "test_node_common.h"

#include <Config.h>
#include <HashTree.h>

#include <cppunit/extensions/HelperMacros.h>

namespace dqvn_node_test
{

// Shared listen port for all tests in this suite process.  Initialized by
// main() so every test binds the same port, avoiding conflicts with a
// running node on the default port (16230).
uint16_t kTestPort = 0;

namespace
{
    // The node binary path followed by the test's arguments, the form every
    // spawn and command run uses.
    std::vector<std::string>
    node_argv(const std::vector<std::string>& args)
    {
        std::vector<std::string> argv;
        argv.push_back(DQVN_NODE_BIN);
        argv.insert(argv.end(), args.begin(), args.end());
        return argv;
    }

    // Wait for one command to finish and collect its output.
    CommandResult
    finish_command(NodeProcess& proc)
    {
        proc.wait_exit(30000);
        CommandResult result;
        result.exit_code = proc.exit_code();
        result.pid = proc.pid();
        result.out = proc.out();
        result.err = proc.err();
        return result;
    }

    // An empty submission store built once per test process, copied into each
    // spawned node's default config home before it starts.  A node that opens
    // a root with no checkpoint builds and writes the 2 MiB empty-tree
    // checkpoint on every start (about 200 ms at debug optimization); copying a
    // checkpointed empty store takes a couple of milliseconds and leaves the
    // node with the same empty store it would have created, so every test still
    // starts from zero records and the tests that store entries still build
    // their own state on top.
    const std::string&
    empty_store_template()
    {
        static const std::unique_ptr<dqvn_test::TempDir> dir =
            std::make_unique<dqvn_test::TempDir>("dqvn-node-store-template-");
        static const std::string root = []() -> std::string {
            const std::string path = (dir->path() / "submissions").string();
            dqvn::config::Config cfg((dir->path() / "config.jsonc").string());
            cfg.set_node_store_min_free_mib(0);
            std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(path, cfg);
            return path;
        }();
        return root;
    }

    // Copy the template store to `dest` when it is not already there.
    void
    copy_empty_store_to(const std::filesystem::path& dest)
    {
        std::error_code ec;
        if (std::filesystem::exists(dest, ec))
            return;
        std::filesystem::create_directories(dest.parent_path(), ec);
        if (ec)
            throw std::runtime_error("preseed_empty_store: cannot create " +
                                     dest.parent_path().string() + ": " + ec.message());
        std::filesystem::copy(empty_store_template(),
                              dest,
                              std::filesystem::copy_options::recursive,
                              ec);
        if (ec)
            throw std::runtime_error("preseed_empty_store: cannot copy to " +
                                     dest.string() + ": " + ec.message());
    }

    // Seed the empty store at the two roots the node tests configure: the
    // default <config home>/dqvn/submissions and the explicit
    // <config home>/submissions some suites name in their config file.
    void
    preseed_empty_store(const std::string& config_home)
    {
        const std::filesystem::path base(config_home);
        copy_empty_store_to(base / "dqvn" / "submissions");
        copy_empty_store_to(base / "submissions");
    }

} // namespace


// Strip the frame terminator Message::serialize() appends, so a frame built for
// send_line() (which appends its own LF) reaches the wire as exactly one line.
// A frame sent with two LFs puts an empty line after the message, and an empty
// line is a framing violation: in the established state the node answers it
// with error_v1 and closes the connection.
std::string
frame_for_send_line(std::string frame)
{
    if (!frame.empty() && frame.back() == '\n')
        frame.pop_back();
    return frame;
}

// The wire fingerprint of the public-key PEM `pem`, or an empty string when
// the PEM cannot be loaded.  A hello's validator recomputes the fingerprint
// from the key it presents and refuses a payload whose two halves disagree, so
// every hello builder here must publish the presented key's fingerprint.  A PEM
// that cannot be loaded is refused for the key before the fingerprint is
// examined, so the empty placeholder is enough for those cases.
std::string
fingerprint_of(const std::string& pem)
{
    try {
        return dqvn::crypto::KeyPair::load_public_key_pem(pem)->fingerprint_wire();
    } catch (const std::exception&) {
        return std::string();
    }
}

// Rewrite one field of a serialized frame's payload, keeping the header --
// and therefore the signature, which is now stale -- as it was.  A null
// `value` erases the field.  The returned frame has no trailing newline;
// callers add one with send_line().  Used to build a frame that is valid
// except for one payload value or the signature that covers it.
std::string
rewrite_payload_field(const std::string& frame,
                      const std::string& field,
                      const nlohmann::json& value)
{
    const nlohmann::json hdr = nlohmann::json::parse(frame);
    const std::vector<uint8_t> raw =
        dqvn::Base64::decode(hdr.at("payload").get<std::string>());
    nlohmann::json payload = nlohmann::json::parse(
        std::string(reinterpret_cast<const char*>(raw.data()), raw.size()));
    if (value.is_null())
        payload.erase(field);
    else
        payload[field] = value;

    nlohmann::json forged = hdr;
    const std::string payload_json = payload.dump();
    forged["payload"] = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(payload_json.begin(), payload_json.end()));
    return forged.dump();
}

bool
is_sync_request_frame(const std::string& line)
{
    try {
        const nlohmann::json header = nlohmann::json::parse(line);
        return header.is_object()
            && header.contains("msgType")
            && header.at("msgType").is_string()
            && header.at("msgType").get<std::string>() == "submissionsSyncReq_v1";
    } catch (const std::exception&) {
        return false;
    }
}

NodeProcess::NodeProcess(const std::vector<std::string>& argv,
                         const std::map<std::string, std::string>& env)
    : child_(argv, env)
{
}

NodeProcess::~NodeProcess() = default;

NodeProcess::NodeProcess(NodeProcess&& other) noexcept
    : child_(std::move(other.child_))
{
}

NodeProcess&
NodeProcess::operator=(NodeProcess&& other) noexcept
{
    if (this != &other)
        child_ = std::move(other.child_);
    return *this;
}

bool
NodeProcess::wait_for_output(const std::string& needle, int timeout_ms)
{
    return child_.wait_for_output(needle, timeout_ms);
}

bool
NodeProcess::output_contains(const std::string& needle)
{
    return contains(child_.out(), needle) || contains(child_.err(), needle);
}

int
NodeProcess::wait_exit(int timeout_ms)
{
    // "Exited" also requires both streams drained to EOF, so no trailing
    // output is lost; dqvn_test::ChildProcess::wait_exit enforces that.
    return child_.wait_exit(timeout_ms);
}

int
NodeProcess::terminate(int timeout_ms)
{
    return child_.terminate(timeout_ms);
}

void
NodeProcess::stop(int timeout_ms)
{
    // Check for an exit that already happened before asking for a stop, so a
    // node that crashed is not mistaken for one this call terminated.
    child_.poll_exit();
    const int code = child_.terminate(timeout_ms);
    CPPUNIT_ASSERT_MESSAGE("node is still running after terminate()", !child_.running());
    // A node that was asked to stop and took the request exits 0 on every
    // platform: terminate() asks through dqvn::Platform::request_shutdown()
    // (SIGTERM on POSIX, the clean-shutdown named event on Windows), and the
    // node runs the shutdown path either way.  A node that had already exited
    // on its own reports 0 too, so a crash near the end of a test is not
    // hidden.  A non-zero code here means the request was not delivered and the
    // process had to be killed, which is a defect worth failing on.
    CPPUNIT_ASSERT_EQUAL_MESSAGE("node did not shut down cleanly", 0, code);
}

// Run argv (argv[0] is the program path), capture stdout/stderr and the exit
// code.  The child is expected to exit on its own (help, version, or an error
// path); commands that run the live daemon use NodeProcess directly instead.
CommandResult
run_command(const std::vector<std::string>& argv)
{
    NodeProcess proc(argv);
    return finish_command(proc);
}

// Run the node binary (DQVN_NODE_BIN) with the given arguments.
CommandResult
run_node(const std::vector<std::string>& args)
{
    return run_command(node_argv(args));
}

// Run the operator tool dqvn-node-remote (DQVN_NODE_REMOTE_BIN).
CommandResult
run_remote(const std::vector<std::string>& args,
           const std::map<std::string, std::string>& env)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_NODE_REMOTE_BIN);
    argv.insert(argv.end(), args.begin(), args.end());
    NodeProcess proc(argv, env);
    return finish_command(proc);
}

// Run the offline store tool dqvn-node-store (DQVN_NODE_STORE_BIN).
CommandResult
run_store_tool(const std::vector<std::string>& args,
               const std::map<std::string, std::string>& env)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_NODE_STORE_BIN);
    argv.insert(argv.end(), args.begin(), args.end());
    NodeProcess proc(argv, env);
    return finish_command(proc);
}

bool
contains(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

std::string
listener_line(uint16_t port)
{
    return " port " + std::to_string(port) + " (";
}

std::string
listener_line_on(const std::string& address, uint16_t port)
{
    return address + listener_line(port);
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

// Run the node with DQVN_CONFIG_HOME pointed at `config_home`, `extra_env`
// beside it.  Both are overlaid on the child's environment only, so the parent
// is untouched; `extra_env` is how a test sets a variable the node reads that
// is not the configuration directory, such as the store's free-space override
// (DQVN_TEST_FREE_SPACE_BYTES, Platform.h).
CommandResult
run_node_with_config_home(const std::vector<std::string>& args,
                          const std::string& config_home,
                          const std::map<std::string, std::string>& extra_env)
{
    std::map<std::string, std::string> env{{"DQVN_CONFIG_HOME", config_home}};
    env.insert(extra_env.begin(), extra_env.end());
    NodeProcess proc(node_argv(args), env);
    return finish_command(proc);
}

// Spawn a live (long-running) node with the given arguments, prepending the
// node binary path as argv[0] (the counterpart of run_node for processes that
// do not exit on their own).
NodeProcess
spawn_node(const std::vector<std::string>& args)
{
    return NodeProcess(node_argv(args));
}

// Spawn a live (long-running) node with DQVN_CONFIG_HOME pointed at
// `config_home`, `extra_env` beside it (see run_node_with_config_home above).
NodeProcess
spawn_node_with_config_home(const std::vector<std::string>& args,
                            const std::string& config_home,
                            const std::map<std::string, std::string>& extra_env)
{
    preseed_empty_store(config_home);
    std::map<std::string, std::string> env{{"DQVN_CONFIG_HOME", config_home}};
    env.insert(extra_env.begin(), extra_env.end());
    return NodeProcess(node_argv(args), env);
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
//
// The network entry is a complete profile, built from test_network_params():
// a nodeHello_v1 must carry a non-empty hashProfiles set, and a node whose
// network omits one fails its own outgoing validation on the first accepted
// connection and stops.  Using the same values the test peers build their
// hellos from also keeps a hello made by make_node_hello_as() compatible with
// this node's network.
std::string
write_quiet_logging_config(const TempConfigHome& home)
{
    const std::string config_path = home.path() + "/quiet-logging-config.jsonc";

    nlohmann::json config;
    config["network"] = "test";
    config["node"] = {{"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})}};
    config["networks"] = nlohmann::json::array({test_network_params()});
    write_file(config_path, config.dump(2) + "\n");
    return config_path;
}

// The text of a configuration for the control-channel tests.  Like
// write_quiet_logging_config(), it carries the test network profile and an
// advertised address, so the node starts without probing the host and without
// talking to the operator's peer cache, and adds the store root the control
// channel's endpoint is derived from and the quiesce timeout its safety net
// uses.
std::string
store_control_config_text(const std::string& submissions_dir,
                          int quiesce_timeout_sec,
                          int store_min_free_mib)
{
    nlohmann::json config;
    config["network"] = "test";
    config["node"] = {{"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
                      {"submissionsDir", submissions_dir},
                      {"storeMinFreeMiB", store_min_free_mib},
                      {"quiesceTimeoutSec", quiesce_timeout_sec}};
    config["networks"] = nlohmann::json::array({test_network_params()});
    return config.dump(2) + "\n";
}

// Write a config into `home` that inherits the built-in test network but caps
// simultaneous node and client connections at `max_nodes` / `max_clients`, and
// return its path.  Only the "node" object is patched, so the default "test"
// network profile (and its hash params, which the hello frames must match) is
// untouched.  The capacity tests use this with spawn_node_with_config_home.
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
        // Drain any child this thread spawned on each poll step: a node running
        // with --debug --logstderr can otherwise fill its capture pipe while
        // the test waits for a file it writes, blocking the node's io thread
        // (the same reason the socket waits drain through drain_active_child()).
        dqvn_test::drain_active_child();
        if (contains(read_file(path), needle))
            return true;
        dqvn_test::sleep_ms(step_ms);
    }
    return false;
}

std::string
lines_containing(const std::string& text, const std::string& needle)
{
    std::string kept;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        if (line.find(needle) != std::string::npos)
            kept += line + "\n";
    }
    return kept;
}

std::string
lines_below_warn(const std::string& text)
{
    // The console formatter writes the severity as "[" << severity << "] ",
    // with or without a leading timestamp ("[info] ..." from the pre-init
    // guard sink, "2026-01-01 00:00:00.000000 [info] ..." from an initialized
    // one), and never again on the line.  The tag is therefore the first
    // bracketed token, and matching it there -- rather than anywhere in the
    // line -- keeps a message body that quotes a tag (a peer's comment, say)
    // from reading as a record at that severity.
    static const char* const kTags[] = {"[trace] ", "[debug] ", "[info] "};

    std::string kept;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        const std::size_t bracket = line.find('[');
        if (bracket == std::string::npos)
            continue;
        for (const char* tag : kTags) {
            const std::size_t len = std::strlen(tag);
            if (line.compare(bracket, len, tag) == 0) {
                kept += line + "\n";
                break;
            }
        }
    }
    return kept;
}

std::string
peer_cache_report(const std::string& config_home, NodeProcess& proc)
{
    const std::string contents = read_file(config_home + "/dqvn/peer-cache.json");
    std::string report = "peer-cache.json holds:\n";
    report += contents.empty() ? "(no file, or an empty one)\n" : contents + "\n";
    report += "node peer-cache output:\n";
    report += lines_containing(proc.err(), "PeerCache");
    report += "node discovery output:\n";
    report += lines_containing(proc.err(), "peer discover");
    return report;
}

std::string
shutdown_reason()
{
    // The strings are the interface contract on
    // Platform::install_shutdown_trigger(): the signal name on POSIX and the
    // event name on Windows.
#if defined(_WIN32)
    return "shutdown event";
#else
    return "SIGTERM";
#endif
}

// True once the process at `pid` can no longer run: either it is gone or it
// has become a zombie awaiting reaping by its parent.  Container inits often
// never reap orphans, so a zombie is the closest observable state to "exited".
bool
process_terminated(long pid)
{
    return !dqvn_test::process_exists(pid);
}

// Ask the daemonized node `pid` to shut down gracefully and wait until it has
// terminated (exited, or zombie if init never reaps) or timeout_ms elapses.
// On timeout, dqvn_test::terminate_process escalates to a hard kill and polls
// a little longer.  Used to reap a daemonized node, which double-forks away
// from the spawning test process and so cannot be waited on as a child.  The
// graceful request is what the node's handler turns into a clean shutdown.
bool
wait_for_process_gone(long pid, int timeout_ms)
{
    return dqvn_test::terminate_process(pid, timeout_ms);
}

// An ephemeral loopback port that nothing is listening on.  Used to give a
// fake peer a port distinct from the node's own listener.
uint16_t
pick_free_port()
{
    return dqvn_test::pick_free_port();
}

// Whether the host has a usable IPv6 loopback, so the IPv6 connection test can
// skip cleanly on IPv6-less hosts where the node (correctly) falls back to an
// IPv4-only listener.
bool
ipv6_loopback_available()
{
    return dqvn_test::ipv6_loopback_available();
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
    p1p["salt"] = "SALT_LTE_2026_D11lQMfGSF22fbAU";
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
    p2p["salt"] = "SALT_EQ_2027_RepokpPuEqrbBn63";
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
        nh->publicKeyFingerprint = kp->fingerprint_wire();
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
        ch->publicKeyFingerprint = kp->fingerprint_wire();
        payload = std::move(ch);
    }

    dqvn::Message msg(std::move(payload), state);
    return frame_for_send_line(msg.serialize());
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
    nh->publicKeyFingerprint = kp->fingerprint_wire();
    nh->listeningOn.push_back("127.0.0.1:16230");
    nh->networkParams = network_params;

    dqvn::Message msg(std::move(nh), state);
    return frame_for_send_line(msg.serialize());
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
    nh->publicKeyFingerprint = key->fingerprint_wire();
    nh->listeningOn.push_back("127.0.0.1:16230");
    nh->networkParams = test_network_params();

    dqvn::Message msg(std::move(nh), state);
    return frame_for_send_line(msg.serialize());
}

// As make_node_hello_as(), for a clientHello_v1 presenting an explicit client
// id and key.
std::string
make_client_hello_as(const std::string& client_id,
                     const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp)
{
    std::shared_ptr<dqvn::crypto::Ed25519KeyPair> key = kp;
    if (!key)
        key = test_keypair();
    dqvn::ComponentState state(client_id);
    state.set_keypair(key);

    auto ch = std::make_unique<dqvn::ClientHelloPayload>();
    ch->id = client_id;
    ch->userAgent = std::string("dqvn-test ") + dqvn::library_version();
    ch->publicKey = key->public_key_pem();
    ch->publicKeyFingerprint = key->fingerprint_wire();

    dqvn::Message msg(std::move(ch), state);
    return frame_for_send_line(msg.serialize());
}

// Build a nodeHello_v1 frame presenting `node_id` and signed by `signing_key`,
// with an explicit string in the payload's publicKey field.  The frame is
// otherwise valid: the signature is made by signing_key over the exact payload
// bytes, so the caller controls only the presented key string.
std::string
make_node_hello_with_public_key(
    const std::string& node_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_key,
    const std::string& public_key)
{
    dqvn::ComponentState state(node_id);
    state.set_keypair(signing_key);

    auto nh = std::make_unique<dqvn::NodeHelloPayload>();
    nh->id = node_id;
    nh->userAgent = std::string("dqvn-test ") + dqvn::library_version();
    nh->publicKey = public_key;
    nh->publicKeyFingerprint = fingerprint_of(public_key);
    nh->listeningOn.push_back("127.0.0.1:16230");
    nh->networkParams = test_network_params();

    dqvn::Message msg(std::move(nh), state);
    return frame_for_send_line(msg.serialize());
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
    // Sign the frame with signing_key, then replace the payload's publicKey
    // with presented_key's and keep the header (including the now-invalid
    // signature) as-is.
    const std::string frame =
        rewrite_payload_field(make_node_hello_as(node_id, signing_key),
                              "publicKey",
                              presented_key->public_key_pem());
    // The fingerprint must follow the key it names, or the payload is refused
    // for the mismatch before the stale signature is ever checked, and the
    // frame would test the wrong rule.
    return rewrite_payload_field(frame,
                                 "publicKeyFingerprint",
                                 presented_key->fingerprint_wire());
}

// Build a clientHello_v1 frame presenting `client_id` and signed by
// `signing_key`, with `public_key` as the payload's publicKey string.
std::string
make_client_hello_with_public_key(
    const std::string& client_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_key,
    const std::string& public_key)
{
    dqvn::ComponentState state(client_id);
    state.set_keypair(signing_key);

    auto ch = std::make_unique<dqvn::ClientHelloPayload>();
    ch->id = client_id;
    ch->userAgent = std::string("dqvn-test ") + dqvn::library_version();
    ch->publicKey = public_key;
    ch->publicKeyFingerprint = fingerprint_of(public_key);

    dqvn::Message msg(std::move(ch), state);
    return frame_for_send_line(msg.serialize());
}

// As make_node_hello_signed_by_other(), for a clientHello_v1.
std::string
make_client_hello_signed_by_other(
    const std::string& client_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& presented_key,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& signing_key)
{
    const std::string frame =
        rewrite_payload_field(make_client_hello_as(client_id, signing_key),
                              "publicKey",
                              presented_key->public_key_pem());
    return rewrite_payload_field(frame,
                                 "publicKeyFingerprint",
                                 presented_key->fingerprint_wire());
}

// Build a clientHello_v1 frame from make_client_hello_as() with the payload's
// publicKey field removed.  The frame parses as JSON, but the typed payload
// rejects the missing field before any key can be used.
std::string
make_client_hello_without_public_key(
    const std::string& client_id,
    const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp)
{
    return rewrite_payload_field(make_client_hello_as(client_id, kp),
                                 "publicKey",
                                 nlohmann::json(nullptr));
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

// Assert the node refused a frame by closing the connection in silence; see the
// declaration for the policy this pins.
void
expect_silent_close(TcpClient& client, NodeProcess& proc,
                    const std::string& reason, int window_ms)
{
    // A refusal that sent a frame would put it on the wire immediately, so a
    // reply arriving inside the window is the failure.  Nothing is drained
    // here: recv_line() would report the close itself, which is the expected
    // outcome and not the assertion.
    const std::optional<std::string> reply = client.try_recv_line(window_ms);
    CPPUNIT_ASSERT_MESSAGE(
        "the node answered a frame it refused silently: "
            + (reply ? *reply : std::string("(nothing received)")),
        !reply);

    // The reason is logged for the operator, and the connection is closed.
    CPPUNIT_ASSERT_MESSAGE("the silent refusal was not logged: " + reason,
                           proc.wait_for_output(reason, 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));
}

// Drain the node's own nodeHello_v1 from an already-connected client, then
// send a hello of `msg_type` back.  The drain blocks until the greeting
// arrives, so no fixed pause is needed; recv_line() preserves any bytes past
// the first newline for the caller's later reads.
std::string
answer_hello(TcpClient& client, const std::string& msg_type)
{
    const std::string hello = client.recv_line();
    client.send_line(make_hello_frame(msg_type));
    return nlohmann::json::parse(hello).at("src").get<std::string>();
}

std::string
recv_node_id(TcpClient& client)
{
    return nlohmann::json::parse(client.recv_line()).at("src").get<std::string>();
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
