// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include <boost/asio/io_context.hpp>
#include <boost/program_options.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <Config.h>
#include <ComponentState.h>
#include <IrcClient.h>
#include <Message.h>
#include <OutboundConnectionManager.h>
#include <PeerCache.h>
#include <PublicIpAddress.h>
#include <Qso.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <libdqvn.h>
#include <Log.h>
#include <nlohmann/json.hpp>

#include "client_version.h"

namespace po = boost::program_options;

using dqvn::Log;

namespace
{

// The options accepted before the command word.  Parsing is intentionally
// lenient about unrecognized tokens here: anything not consumed by these
// options is assumed to belong to the command that follows and is re-parsed
// by that command's own options below.
po::options_description
global_options()
{
    po::options_description desc("Global options");
    desc.add_options()
        ("help,h", "print this help message and exit")
        ("version", "print version information and exit")
        ("trace", "enable trace-level logging (most verbose)")
        ("debug", "enable debug-level logging")
        ("quiet", "only log warnings and above")
        ("no-discovery", "disable peer discovery: no IRC channel join, no DNS seeding, no fallback seeds; use peers in the cache")
        ("subscribe", po::value<std::string>(),
         "subscribe to one or more callsigns (comma-separated) with standard "
         "glob variants: CALL, CALL/*, */CALL, */CALL/*")
        ("subscribe-strict", po::value<std::string>(),
         "subscribe to one or more exact callsigns (comma-separated) without "
         "glob expansion")
        ("config", po::value<std::string>(),
         "path to the configuration file (default: config.jsonc in the platform config directory)");
    return desc;
}

// The options used for actual parsing: global_options() plus the "command"
// key that the first positional argument maps to.  Program_options refuses
// to store a positional whose key is not a declared option (store() throws
// unknown_option for it), so the key has to be registered even though it is
// never meant to appear in help output.  Keeping it in a separate description
// that only feeds the parser means --help does not advertise "--command" as a
// global flag; help prints global_options() instead.
po::options_description
command_line_options()
{
    po::options_description desc = global_options();
    desc.add_options()
        ("command", po::value<std::string>(), "the command to run");
    return desc;
}

void
print_usage(std::ostream& os)
{
    os << "Usage: dqvn-client [global options] <command> [command options]\n"
          "\n"
       << global_options() << "\n"
          "Commands:\n"
          "  version          print version information\n"
          "  test-connection  connect to a peer from the cache\n"
          "  test-submission  build QSO submissions and print them as JSON\n";
}

// The "version" command and the --version alias: prints the client name and
// the library version.  The command accepts no options; main() rejects any
// that are given, and the option form needs no command word.
int
version_command()
{
    std::cout << DQVN_CLIENT_VER_COMPONENT << " " << DQVN_CLIENT_VER_VERSION << "\n";
    std::cout << DQVN_CLIENT_BUILD << "\n";
    std::cout << dqvn::library_build() << "\n";
    return EXIT_SUCCESS;
}

// The options accepted by the "test-submission" command: the QSO fields, the
// optional awards JSON, and the signing key file.  Every option takes a value.
po::options_description
test_submission_options()
{
    po::options_description desc("test-submission options");
    desc.add_options()
        ("mycall", po::value<std::string>(), "your callsign")
        ("theircall", po::value<std::string>(), "the other station's callsign")
        ("utctime", po::value<std::string>(), "QSO time in ISO 8601 format (T and Z optional)")
        ("mode", po::value<std::string>(), "radio mode (e.g. CW, FT8, SSB)")
        ("band", po::value<std::string>(), "band (e.g. 20m, 40m)")
        ("awards", po::value<std::string>(), "JSON object with awards data for the QSO (default {})")
        ("keyfile", po::value<std::string>(), "file with the raw 32-byte signing key");
    return desc;
}

void
print_test_submission_usage(std::ostream& os)
{
    os << "Usage: dqvn-client test-submission [options]\n"
          "\n"
          "Build one QSO submission per timestamp bucket and print them to\n"
          "standard output as a JSON array.\n"
          "\n"
       << test_submission_options()
       << "  --help               print this help message and exit\n";
}

// The option keys the "test-submission" command accepts, so main can reject an
// option that belongs to a different command (e.g. "version --mycall").
std::set<std::string>
test_submission_option_names()
{
    std::set<std::string> names;
    // Bind the description to a named local: options() returns a reference to a
    // member of the description, which would dangle past the full-expression
    // if iterated on a temporary.
    const po::options_description desc = test_submission_options();
    for (const auto& opt : desc.options())
        names.insert(opt->long_name());
    return names;
}

// The "test-submission" command: build a QSO from the command-line fields,
// sign and encrypt it into one submission per timestamp bucket
// (Qso::create_submissions), and print the resulting JSON documents to
// standard output as a JSON array.  The options were already parsed by main()
// into the shared variables_map.  The active network profile from the loaded
// configuration supplies the hashing context (bucket geometry and hash
// profiles) that create_submissions requires.
int
test_submission_command(const po::variables_map& vm,
                        const dqvn::config::Config& cfg)
{
    // The QSO fields and the signing key are all required; only --awards may
    // be omitted, in which case it defaults to an empty JSON object.
    const char* required_options[] = {
        "mycall", "theircall", "utctime", "mode", "band", "keyfile"
    };
    for (const char* name : required_options) {
        if (!vm.count(name)) {
            Log::fatal() << "error: missing required option --" << name;
            return EXIT_FAILURE;
        }
    }

    try {
        // The signing key is a raw 32-byte Ed25519 private key, the same format
        // the POC writes to dqvn-poc/dqvn_keys/*.bin.
        std::ifstream in(vm["keyfile"].as<std::string>(), std::ios::binary);
        if (!in)
            throw std::runtime_error(
                "cannot open key file: " + vm["keyfile"].as<std::string>());
        const std::vector<uint8_t> key_bytes(
            (std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        const dqvn::crypto::Ed25519KeyPair keypair(key_bytes);

        // Optional awards JSON snippet; an empty object when omitted.
        nlohmann::json awards = nlohmann::json::object();
        if (vm.count("awards")) {
            try {
                awards = nlohmann::json::parse(vm["awards"].as<std::string>());
            } catch (const nlohmann::json::parse_error& e) {
                throw std::invalid_argument("--awards is not valid JSON: " +
                                            std::string(e.what()));
            }
        }

        dqvn::Qso qso(vm["mycall"].as<std::string>(),
                      vm["theircall"].as<std::string>(),
                      vm["band"].as<std::string>(),
                      vm["mode"].as<std::string>(),
                      vm["utctime"].as<std::string>());
        qso.set_awards(awards);

        // The hashing context comes from the active network profile: its
        // bucket geometry (numBuckets buckets of bucketSize_min minutes) and
        // its difficulty-ratchet hash profiles.  A configured network name
        // that matches no profile is a configuration error, not a best-effort
        // warning: unlike peer discovery, the hashing parameters are not
        // optional, and both sides of a QSO must hash identically.
        const std::optional<dqvn::config::Network> active =
            cfg.network_by_name(cfg.network());
        if (!active)
            throw std::runtime_error(
                "network profile \"" + cfg.network() + "\" not found in configuration");

        // create_submissions() normalizes and validates the QSO, then hashes
        // (Argon2id), signs, and encrypts it into the wire-format submissions,
        // one per timestamp bucket.
        const std::vector<nlohmann::json> submissions = qso.create_submissions(
            keypair, static_cast<unsigned>(active->num_buckets),
            static_cast<unsigned>(active->bucket_size_min), active->hash_profiles);
        std::cout << nlohmann::json(submissions).dump(2) << "\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& e) {
        Log::fatal() << "error: " << e.what();
        return EXIT_FAILURE;
    }
}

// ---------------------------------------------------------------------------
// Per-method peer discovery helpers
// ---------------------------------------------------------------------------

// Join the IRC peer-discovery channel, add the nodes found there to `cache`
// under `network`, then disconnect and return so the caller can continue with
// the command.  The server, port, and channel come from the configured network
// profile's IRC settings.  Discovery is best-effort: an unreachable server is
// given up on after a timeout rather than allowed to hang the client.
void
discovery_irc_join(const std::string& network, dqvn::PeerCache& cache,
                   const std::string& server, uint16_t server_port,
                   const std::string& channel,
                   const std::string& client_prefix,
                   const std::string& node_prefix)
{
    static constexpr std::chrono::seconds kDiscoveryTimeout(10);

    boost::asio::io_context io;
    dqvn::IrcClient::Config config;
    config.server = server;
    config.port = server_port;
    if (!client_prefix.empty())
        config.nick = client_prefix + dqvn::random_alphanumeric(
            // Keep the total nick within IRC limits: prefix + rand(12) is
            // safe for prefixes up to about 16 characters.
            12);
    else
        config.nick = dqvn::random_alphanumeric(16);
    config.username = dqvn::random_alphanumeric(8);
    config.realname = config.nick;
    config.channel = channel;

    dqvn::IrcClient client(io, config);

    // The channel's nick list ends the exchange: add every peer the discovery
    // nicks advertise to the cache, then quit and let the caller continue.  No
    // self-exclusion applies: for the client a co-located node (the host's own
    // address and listening port) is a valid connection target, not itself.
    bool got_names = false;
    client.set_nicklist_callback(
        [&, node_prefix](const std::string&, const std::vector<std::string>& nicks) {
            dqvn::add_irc_peers(cache, network, nicks, false, {}, node_prefix);
            got_names = true;
            client.quit("peer discovery complete");
        });

    client.start();

    // Drive the exchange until the nick list arrives or the deadline passes.
    // While disconnected the IrcClient keeps rescheduling reconnect timers, so
    // io_context::run_for() slices the loop; the callback above sets
    // got_names and quits the client, which leaves no work for the loop.
    const std::chrono::steady_clock::time_point start =
        std::chrono::steady_clock::now();
    while (!got_names &&
           std::chrono::steady_clock::now() - start < kDiscoveryTimeout) {
        io.run_for(std::chrono::milliseconds(100));
    }

    if (!got_names) {
        Log::warn() << "peer discovery timed out after "
                    << kDiscoveryTimeout.count()
                    << "s; continuing without peers";
        client.quit("peer discovery timeout");
        // Abandon any in-flight connect/read so io.run() returns now; the
        // IrcClient is destroyed (closing the socket) at scope end.
        io.stop();
        return;
    }

    // The callback quit the client; drain the QUIT and the socket close so the
    // disconnect completes cleanly before the io_context is destroyed.
    io.run();
}

// Join the configured network profile's IRC channel, log the nodes found
// there, then disconnect.  Best-effort: a failure must not stop the caller
// from proceeding.
void
discovery_irc(dqvn::PeerCache& cache,
               const dqvn::config::Network& network)
{
    // A profile with no IRC block has an empty server and channel, which
    // IrcClient's constructor would reject; skip discovery instead.
    if (network.irc.server_port < 1 || network.irc.server_port > 65535
        || network.irc.server.empty() || network.irc.channel.empty()) {
        Log::warn() << "network profile \"" << network.name
                    << "\" has no usable IRC settings; peer discovery skipped";
        return;
    }
    try {
        discovery_irc_join(network.name, cache,
                           network.irc.server,
                           static_cast<uint16_t>(network.irc.server_port),
                           network.irc.channel,
                           network.irc.nick_client_prefix,
                           network.irc.nick_node_prefix);
    } catch (const std::exception& e) {
        Log::warn() << "peer discovery failed: " << e.what();
    }
}

// Run all three peer discovery methods (DNS, fallback seeds, IRC) to prime
// the peer cache.  Each method is best-effort: a failure in one does not
// stop the others from running.  Callers that need to gate discovery on
// their own conditions (--no-discovery, cache state, etc.) do so before
// calling this function.
void
run_peer_discovery(dqvn::PeerCache& cache,
                    const dqvn::config::Network& network)
{
    // Seed from DNS and fallback seeds first (best-effort, already
    // handles empty config and all errors internally).
    dqvn::seed_peers(cache, network.name,
                     network.peer_discovery_dns,
                     static_cast<uint16_t>(network.default_node_port),
                     network.fallback_seeds);

    // Startup peer discovery: join the configured network profile's IRC
    // channel, log the nodes found there, then disconnect and run the
    // command.  Best-effort; a failure must not stop the client from
    // proceeding.
    discovery_irc(cache, network);
}

// ---------------------------------------------------------------------------
// "test-connection" command
// ---------------------------------------------------------------------------

// The options accepted by the "test-connection" command.
po::options_description
test_connection_options()
{
    po::options_description desc("test-connection options");
    desc.add_options()
        ("discovery",
         "always run peer discovery, even if the cache has successful connections");
    return desc;
}

void
print_test_connection_usage(std::ostream& os)
{
    os << "Usage: dqvn-client test-connection [options]\n"
          "\n"
          "Connect to a peer from the peer cache.  If no peer has been\n"
          "successfully connected before (or --discovery is given), run\n"
          "DNS seeding, fallback seeding, and IRC peer discovery first.\n"
          "\n"
       << test_connection_options()
       << "  --help               print this help message and exit\n";
}

// The option keys the "test-connection" command accepts.
std::set<std::string>
test_connection_option_names()
{
    std::set<std::string> names;
    const po::options_description desc = test_connection_options();
    for (const auto& opt : desc.options())
        names.insert(opt->long_name());
    return names;
}

// The "test-connection" command: check the peer cache for a successful
// connection; if none exists (or --discovery is given), run all three peer
// discovery sources (DNS, fallback seeds, IRC) to prime the cache, then use
// OutboundConnectionManager to connect to a peer.
int
test_connection_command(const po::variables_map& vm,
                         dqvn::PeerCache& peer_cache,
                         const dqvn::config::Config& cfg,
                         const std::optional<dqvn::config::Network>& active)
{
    // -----------------------------------------------------------------------
    // 1. Peer discovery (if needed)
    // -----------------------------------------------------------------------
    const bool force_discovery = vm.count("discovery") > 0;
    const bool discovery_disabled = vm.count("no-discovery") > 0;

    if (force_discovery && discovery_disabled) {
        Log::fatal() << "cannot use --no-discovery and --discovery options together";
        return EXIT_FAILURE;
    }

    // Check whether any peer has a successful connection.
    bool has_success = false;
    if (active) {
        const std::map<dqvn::Peer, dqvn::PeerInfo> all =
            peer_cache.peers_with_info(active->name);
        for (const auto& entry : all) {
            if (entry.second.connectSuccessCount > 0) {
                has_success = true;
                break;
            }
        }
    }

    if (active && !discovery_disabled && (force_discovery || !has_success)) {
        if (force_discovery)
            Log::info() << "test-connection: --discovery set, forcing peer discovery";
        else
            Log::info() << "test-connection: no successful connections found, running peer discovery";

        run_peer_discovery(peer_cache, *active);
    }

    // -----------------------------------------------------------------------
    // 2. Connect to a peer
    // -----------------------------------------------------------------------
    if (!active) {
        Log::fatal() << "error: no active network profile";
        return EXIT_FAILURE;
    }

    // There must be at least one peer to try.
    {
        const std::map<dqvn::Peer, dqvn::PeerInfo> all =
            peer_cache.peers_with_info(active->name);
        if (all.empty()) {
            Log::fatal() << "error: no peers in cache for network \"" << active->name << "\"";
            return EXIT_FAILURE;
        }
        Log::info() << "test-connection: " << all.size() << " peers in cache";
    }

    // Build the client's ComponentState from the config identity.
    dqvn::ComponentState client_state(cfg.client_id());
    // Unrecoverable validation failures must stop the process instead of unwinding through Asio
    // handlers, which would swallow the exception and keep running with invalid state.
    client_state.set_fatal_error_handler([](const std::string& reason) {
        Log::fatal() << "client stopping: " << reason;
        Log::flush();
        std::_Exit(EXIT_FAILURE);
    });
    client_state.set_network(active->name);
    // Remember recently accepted message ids and nonces so a duplicate or
    // replay from the node is refused.  In memory only; 0 disables a field.
    client_state.set_message_history_limits(
        cfg.client_num_message_ids_tracked(),
        cfg.client_num_nonces_tracked());
    // Every DQVN client message is signed, and clientHello_v1 carries the client's public key, so a
    // client without a usable signing keypair would send a hello the node must reject.  Both an absent
    // keypair and one that cannot be loaded are configuration errors: fail before any connection attempt
    // rather than warn and continue.
    if (cfg.client_key_pair().empty()) {
        Log::fatal() << "test-connection: no client keypair configured; clientHello_v1 requires a signing keypair";
        return EXIT_FAILURE;
    }
    try {
        auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::load_private_key_pem(cfg.client_key_pair()));
        client_state.set_keypair(std::move(kp));
    } catch (const std::exception& e) {
        Log::fatal() << "test-connection: failed to load client keypair: " << e.what();
        return EXIT_FAILURE;
    }

    // Create an io_context and run the outbound connection manager.
    boost::asio::io_context io;

    auto mgr = std::make_shared<dqvn::OutboundConnectionManager>(
        io, peer_cache, active->name);

    // Bound what may be buffered for the node while a write is in flight.
    mgr->set_write_limits(
        static_cast<std::size_t>(cfg.client_write_queue_max_bytes()),
        static_cast<std::size_t>(cfg.client_write_queue_max_frames()));

    const uint32_t max_retries = static_cast<uint32_t>(cfg.client_max_retries());
    const int tcp_timeout = cfg.client_tcp_timeout();
    const int max_clock_skew = cfg.client_max_clock_skew();
    const int hello_timeout = cfg.client_hello_timeout();
    const int discovery_interval = cfg.client_peer_discovery_interval();
    const std::string user_agent = "dqvn-client-test-connection";

    bool connected = false;
    mgr->start(client_state,
               dqvn::ConnectionType::client,
               user_agent,
               active->to_json(),
               max_retries,
               tcp_timeout,
               max_clock_skew,
               hello_timeout,
               discovery_interval,
               cfg.client_idle_ping_timeout(),
               cfg.client_pong_timeout(),
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                   std::string remote_id,
                   std::string error_msg) {
                   if (!error_msg.empty()) {
                       Log::info() << "test-connection: failed: " << error_msg;
                   } else {
                       Log::info() << "test-connection: connected to " << remote_id;
                       connected = true;

                       const std::vector<std::string> subscribe_patterns = cfg.client_subscribe();
                       if (!subscribe_patterns.empty()) {
                           auto payload = std::make_unique<dqvn::SubscribeReqPayload>();
                           payload->callsigns = subscribe_patterns;
                           payload->after = 0;

                           const auto now = dqvn::now();

                           try {
                               // subscribeReq_v1 is one-hop: it is addressed
                               // to the node this client is connected to, not
                               // to the broadcast wildcard, and is never
                               // relayed onward.
                               dqvn::Message msg(
                                   std::move(payload),
                                   client_state,
                                   remote_id,
                                   now + 30);

                               mgr->send_message(msg);
                               Log::info() << "test-connection: subscribeReq_v1 sent to "
                                           << remote_id << " ("
                                           << subscribe_patterns.size() << " pattern(s))";
                           } catch (const std::exception& e) {
                               Log::warn() << "test-connection: failed to send subscribeReq_v1: "
                                           << e.what();
                           }
                       }
                   }
               });

    // Run until the manager completes (success or exhaustion).
    io.run();

    return connected ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace

int
main(int argc, char* argv[])
{
    // The parse description carries every option the client knows: the global
    // options, the hidden "command" key the first positional maps to, and each
    // command's own options.  A command's options are registered up front so
    // their values are consumed as option values rather than positionals; the
    // command word is the only positional.  main() rejects an option that
    // belongs to a different command after dispatch.
    po::options_description opts = command_line_options();
    opts.add(test_submission_options());
    opts.add(test_connection_options());

    po::positional_options_description pos;
    pos.add("command", 1);

    po::variables_map vm;
    try {
        po::store(po::command_line_parser(argc, argv)
                      .options(opts)
                      .positional(pos)
                      .run(),
                  vm);
        po::notify(vm);
    } catch (const po::error& e) {
        Log::fatal() << "error: " << e.what();
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    if (vm.count("help") && !vm.count("command")) {
        print_usage(std::cout);
        return EXIT_SUCCESS;
    }

    // --version is the global alias for the "version" command.  Like --help it
    // needs no command word, so it is handled before the "no command" error
    // below; and like the version command it returns before the configuration
    // is loaded or peer discovery starts.
    if (vm.count("version"))
        return version_command();

    if (!vm.count("command")) {
        Log::fatal() << "error: no command specified";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    const std::string command = vm["command"].as<std::string>();

    // --help with a command shows that command's own options (global usage for
    // commands that take none).  --help is a global option, so it is parsed no
    // matter where it appears on the line and is routed to the command here.
    if (vm.count("help")) {
        if (command == "test-connection")
            print_test_connection_usage(std::cout);
        else if (command == "test-submission")
            print_test_submission_usage(std::cout);
        else
            print_usage(std::cout);
        return EXIT_SUCCESS;
    }

    // Reject an option that belongs to a different command: version accepts no
    // options, and a test-submission option passed to another command is a
    // mistake rather than something to silently ignore.
    const std::set<std::string> allowed_ts = test_submission_option_names();
    const std::set<std::string> allowed_tc = test_connection_option_names();
    for (const auto& entry : vm) {
        const std::string& key = entry.first;
        if (key == "command" || key == "help" || key == "version"
            || key == "trace" || key == "debug" || key == "quiet"
            || key == "no-discovery" || key == "subscribe"
            || key == "subscribe-strict" || key == "config")
            continue;
        const bool valid =
            (command == "test-submission" && allowed_ts.count(key)) ||
            (command == "test-connection" && allowed_tc.count(key));
        if (!valid) {
            Log::fatal() << "error: option --" << key << " is not valid for the \""
                      << command << "\" command";
            return EXIT_FAILURE;
        }
    }

    // Reject an unknown command before peer discovery runs, so a typo fails
    // fast instead of first spending up to the discovery timeout on the
    // network.
    if (command != "version" && command != "test-submission"
        && command != "test-connection") {
        Log::fatal() << "error: unknown command \"" << command << "\"";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    // The "version" command is network-free: it prints the version and exits
    // before the configuration is loaded (which would otherwise create the
    // default file on first run) or peer discovery starts.
    if (command == "version")
        return version_command();

    // Load the configuration (creating the default on first run) before
    // logging is set up: its info messages reach the pre-init guard sink,
    // which writes them to standard error so they do not pollute the
    // command's stdout, and a bad --config path is reported on stderr.  An
    // optional guards the load so the error path returns here instead of
    // running any further code with no configuration.  --quiet raises the
    // guard's floor to warn, so the config messages are suppressed like any
    // other info record.
    if (vm.count("quiet"))
        Log::set_preinit_min_severity(dqvn::Severity::warn);
    const std::string config_path = vm.count("config")
        ? vm["config"].as<std::string>()
        : dqvn::config::Config::config_path();
    std::optional<dqvn::config::Config> cfg;
    try {
        cfg.emplace(config_path);
    } catch (const std::exception& e) {
        Log::fatal() << "error: " << e.what();
        return EXIT_FAILURE;
    }

    // Resolve the active network profile up front: it drives peer discovery
    // and the peer cache's per-network set.  A configured network name that
    // matches no profile leaves it empty, and discovery (best-effort) warns
    // about that below.
    const std::optional<dqvn::config::Network> active =
        cfg->network_by_name(cfg->network());

    // Load the peer cache, the persisted per-network list of peers to connect
    // to, so cached peers are known at startup even when IRC discovery is
    // skipped.  Nothing writes to it yet: discovered peers are logged only
    // until outbound connections (a later milestone) consume the cache.  This
    // runs before Log::init so its diagnostics go to the pre-init guard sink
    // (stderr) like the configuration's own, keeping the command's stdout pure
    // for its result.
    dqvn::PeerCache peer_cache;
    if (active) {
        const std::set<dqvn::Peer> cached = peer_cache.peers(active->name);
        Log::info() << "Loaded " << peer_cache.size() << " cached peers, "
                    << cached.size() << " for network \"" << active->name << "\"";
    }

    // Restore the default logging setup: records at info level and above go to
    // standard output.  The global --trace, --debug, and --quiet options move
    // the floor down to trace, debug, or up to warn respectively.  When
    // multiple are given, the more restrictive level wins.
    Log::Config config;
    config.console = Log::Console::Stdout;
    if (vm.count("quiet"))
        config.min_severity = dqvn::Severity::warn;
    else if (vm.count("debug"))
        config.min_severity = dqvn::Severity::debug;
    else if (vm.count("trace"))
        config.min_severity = dqvn::Severity::trace;
    Log::init(config);

    // On first startup the client has no identity: clientId and clientKeyPair
    // are null in the default configuration.  Generate a random alphanumeric ID
    // and an Ed25519 signing keypair, persist them to the config file
    // (preserving comments via save_identity()), and log what was generated.
    // This runs after Log::init() so the log message goes to the configured
    // log sink (stdout by default), not stderr.
    if (cfg->client_id().empty())
        cfg->generate_client_identity(config_path);

    // ---------------------------------------------------------------------------
    // Process --subscribe / --subscribe-strict: generate the callsign glob list,
    // set client.subscribe in the config, and persist to the config file using
    // text-level patching so comments and other values are preserved.
    // ---------------------------------------------------------------------------
    {
        std::vector<std::string> subscribe_patterns;
        std::vector<std::string> original_callsigns;
        bool have_subscribe = false;
        std::string raw;  // capture the raw input for logging

        if (vm.count("subscribe")) {
            // Parse the comma-separated callsign list.
            raw = vm["subscribe"].as<std::string>();
            std::istringstream stream(raw);
            std::string token;
            while (std::getline(stream, token, ',')) {
                // Trim whitespace around each token.
                const std::string::size_type s =
                    token.find_first_not_of(" \t");
                const std::string::size_type e =
                    token.find_last_not_of(" \t");
                if (s != std::string::npos)
                    token = token.substr(s, e - s + 1);
                if (!token.empty()) {
                    original_callsigns.push_back(token);
                    // Standard glob variants: exact, as wildcard right, as
                    // wildcard left, as wildcard both sides.
                    subscribe_patterns.push_back(token);
                    subscribe_patterns.push_back(token + "/*");
                    subscribe_patterns.push_back("*/" + token);
                    subscribe_patterns.push_back("*/" + token + "/*");
                }
            }
            have_subscribe = true;
        } else if (vm.count("subscribe-strict")) {
            // Parse the comma-separated callsign list, use as-is.
            raw = vm["subscribe-strict"].as<std::string>();
            std::istringstream stream(raw);
            std::string token;
            while (std::getline(stream, token, ',')) {
                const std::string::size_type s =
                    token.find_first_not_of(" \t");
                const std::string::size_type e =
                    token.find_last_not_of(" \t");
                if (s != std::string::npos)
                    token = token.substr(s, e - s + 1);
                if (!token.empty()) {
                    original_callsigns.push_back(token);
                    subscribe_patterns.push_back(token);
                }
            }
            have_subscribe = true;
        }

        if (have_subscribe) {
            if (!subscribe_patterns.empty()) {
                // Log the option used and enumerate all callsigns.
                if (vm.count("subscribe")) {
                    Log::info() << "--subscribe: " << raw;
                    for (const std::string& call : original_callsigns) {
                        Log::info() << "  " << call << " -> "
                            << call << ", " << call << "/*"
                            << ", */" << call << ", */" << call << "/*";
                    }
                } else {
                    Log::info() << "--subscribe-strict: " << raw;
                    for (const std::string& call : original_callsigns)
                        Log::info() << "  " << call;
                }
                Log::info() << "setting client.subscribe: "
                            << subscribe_patterns.size() << " pattern(s)";
            }
            cfg->set_client_subscribe(subscribe_patterns);
            cfg->save_subscribe(config_path);
        }
    }

    if (command == "test-connection")
        return test_connection_command(vm, peer_cache, *cfg, active);

    return test_submission_command(vm, *cfg);
}
