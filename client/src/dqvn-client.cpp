// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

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
#include <stdexcept>
#include <string>
#include <vector>

#include <Config.h>
#include <IrcClient.h>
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
        ("debug", "enable debug-level logging")
        ("quiet", "only log warnings and above")
        ("no-discovery", "disable peer discovery: no IRC channel join, no DNS seeding, no fallback seeds")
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
          "  test-submission  build a QSO submission and print it as JSON\n";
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
          "Build a QSO submission and print it to standard output as a JSON\n"
          "document.\n"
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
// sign and encrypt it into a submission (Qso::create_submission), and print
// the resulting JSON document to standard output.  The options were already
// parsed by main() into the shared variables_map.  The active network profile
// from the loaded configuration supplies the hashing context (bucket geometry
// and hash profiles) that create_submission requires.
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
            std::cerr << "error: missing required option --" << name << "\n";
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

        // create_submission() normalizes and validates the QSO, then hashes
        // (Argon2id), signs, and encrypts it into the wire-format submission.
        const nlohmann::json submission = qso.create_submission(
            keypair, static_cast<unsigned>(active->num_buckets),
            static_cast<unsigned>(active->bucket_size_min), active->hash_profiles);
        std::cout << submission.dump(2) << "\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return EXIT_FAILURE;
    }
}

// Join the IRC peer-discovery channel, add the nodes found there to `cache`
// under `network`, then disconnect and return so the caller can continue with
// the command.  The server, port, and channel come from the configured network
// profile's IRC settings.  Discovery is best-effort: an unreachable server is
// given up on after a timeout rather than allowed to hang the client.
void
run_peer_discovery(const std::string& network, dqvn::PeerCache& cache,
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
        std::cerr << "error: " << e.what() << "\n";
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
        std::cerr << "error: no command specified\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    const std::string command = vm["command"].as<std::string>();

    // --help with a command shows that command's own options (global usage for
    // commands that take none).  --help is a global option, so it is parsed no
    // matter where it appears on the line and is routed to the command here.
    if (vm.count("help")) {
        if (command == "test-submission")
            print_test_submission_usage(std::cout);
        else
            print_usage(std::cout);
        return EXIT_SUCCESS;
    }

    // Reject an option that belongs to a different command: version accepts no
    // options, and a test-submission option passed to another command is a
    // mistake rather than something to silently ignore.
    const std::set<std::string> allowed = test_submission_option_names();
    for (const auto& entry : vm) {
        const std::string& key = entry.first;
        if (key == "command" || key == "help" || key == "version"
            || key == "debug" || key == "quiet" || key == "no-discovery"
            || key == "config")
            continue;
        if (command != "test-submission" || !allowed.count(key)) {
            std::cerr << "error: option --" << key << " is not valid for the \""
                      << command << "\" command\n";
            return EXIT_FAILURE;
        }
    }

    // Reject an unknown command before peer discovery runs, so a typo fails
    // fast instead of first spending up to the discovery timeout on the
    // network.
    if (command != "version" && command != "test-submission") {
        std::cerr << "error: unknown command \"" << command << "\"\n";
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
        std::cerr << "error: " << e.what() << "\n";
        return EXIT_FAILURE;
    }

    // Validate max_clock_skew: a zero or negative value would silently
    // disable clock skew enforcement on every incoming message, which is
    // a fatal misconfiguration.
    {
        const int skew = cfg->client_max_clock_skew();
        if (skew <= 0)
            throw std::runtime_error(
                "client.maxClockSkew must be a positive number of seconds (got "
                + std::to_string(skew) + ")");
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
    // standard output.  The global --debug and --quiet options move the floor
    // down to debug or up to warn respectively.  When both are given, --quiet
    // wins: the more restrictive level is the safer default.
    Log::Config config;
    config.console = Log::Console::Stdout;
    if (vm.count("quiet"))
        config.min_severity = dqvn::Severity::warn;
    else if (vm.count("debug"))
        config.min_severity = dqvn::Severity::debug;
    Log::init(config);

    // On first startup the client has no identity: clientId and clientKeyPair
    // are null in the default configuration.  Generate a random alphanumeric ID
    // and an Ed25519 signing keypair, persist them to the config file
    // (preserving comments via save_identity()), and log what was generated.
    // This runs after Log::init() so the log message goes to the configured
    // log sink (stdout by default), not stderr.
    if (cfg->client_id().empty()) {
        const std::string id = "c" + dqvn::random_alphanumeric(15);
        Log::info() << "generated new client identity: " << id;
        const dqvn::crypto::Ed25519KeyPair keypair =
            dqvn::crypto::Ed25519KeyPair::generate();
        const std::string pem = keypair.private_key_pem();
        cfg->set_client_id(id);
        cfg->set_client_key_pair(pem);
        cfg->save_identity(config_path);
    }

    // Seed the peer cache from the configured network's peerDiscoveryDNS name
    // before IRC discovery: every A and AAAA address of the seed host becomes
    // a peer on the network's default node port, so the client begins with
    // bootstrapped peers even before the IRC channel is reached.  Like the
    // node's seeding and the IRC discovery logs below, this runs after
    // Log::init, so its diagnostics go to the normal console sink with the
    // rest of the client's logs.  It is best-effort and gated by
    // --no-discovery: a not-yet-created seed name or an unreachable resolver
    // only warns (add_dns_peers logs it), and a disk-write failure while
    // seeding warns too rather than failing the command.
    if (active && !vm.count("no-discovery") && !active->peer_discovery_dns.empty()) {
        try {
            dqvn::add_dns_peers(
                peer_cache, active->name, active->peer_discovery_dns,
                static_cast<uint16_t>(active->default_node_port));
        } catch (const std::exception& e) {
            Log::warn() << "peer discovery dns: seeding failed: " << e.what();
        }
    }

    // The configured network's fallbackSeeds entries are static "address:port"
    // bootstrap peers, seeded alongside the DNS seeding above.  Unlike DNS
    // seeding each entry carries its own port, so the peer is added exactly as
    // configured rather than on the network's default node port.  Like the
    // other discovery sources this is best-effort and gated by --no-discovery:
    // a malformed seed only warns (add_fallback_seeds logs it), and a
    // disk-write failure while seeding warns too rather than failing the
    // command.
    if (active && !vm.count("no-discovery") && !active->fallback_seeds.empty()) {
        try {
            dqvn::add_fallback_seeds(peer_cache, active->name,
                                     active->fallback_seeds);
        } catch (const std::exception& e) {
            Log::warn() << "peer discovery fallback: seeding failed: " << e.what();
        }
    }

    // Startup peer discovery: join the configured network profile's IRC
    // channel, log the nodes found there, then disconnect and run the command.
    // Discovery is best-effort; a failure must not stop the client from
    // proceeding.
    if (!vm.count("no-discovery")) {
        // A profile with no IRC block has an empty server and channel, which
        // IrcClient's constructor would reject; skip discovery instead.
        if (active && active->irc.server_port >= 1 && active->irc.server_port <= 65535
            && !active->irc.server.empty() && !active->irc.channel.empty()) {
            try {
                run_peer_discovery(active->name, peer_cache,
                                   active->irc.server,
                                   static_cast<uint16_t>(active->irc.server_port),
                                   active->irc.channel,
                                   active->irc.nick_client_prefix,
                                   active->irc.nick_node_prefix);
            } catch (const std::exception& e) {
                Log::warn() << "peer discovery failed: " << e.what();
            }
        } else {
            Log::warn() << "network profile \"" << cfg->network()
                        << "\" has no usable IRC settings; peer discovery skipped";
        }
    }

    return test_submission_command(vm, *cfg);
}
