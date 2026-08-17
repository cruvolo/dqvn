// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/program_options.hpp>
#include <boost/system/error_code.hpp>

#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <memory>
#include <vector>

#include <IrcClient.h>
#include <Log.h>
#include <Platform.h>
#include <PublicIpAddress.h>
#include <libdqvn.h>

#include "TcpServer.h"

namespace po = boost::program_options;

using dqvn::Log;

namespace
{

// The node accepts only global options.  Unlike dqvn-client there is no
// command word: the daemon has a single mode of operation, so the command
// sub-options and the hidden positional "command" key are absent.
po::options_description
options()
{
    po::options_description desc("Options");
    desc.add_options()
        ("help,h", "print this help message and exit")
        ("version", "print version information and exit")
        ("debug", "enable debug-level logging")
        ("quiet", "only log warnings and above")
        ("foreground", "run in the foreground instead of daemonizing")
        ("logstderr", "write logs to standard error (requires --foreground)")
        ("logstdout", "write logs to standard output (requires --foreground)")
        ("no-discovery", "do not start the IRC peer-discovery clients");
    return desc;
}

void
print_usage(std::ostream& os)
{
    os << "Usage: dqvn-node [options]\n"
          "\n"
          "DQVN validation node daemon.\n"
          "\n"
       << options();
}

// Where the daemon writes its log by default: a "logs" subdirectory of the
// platform configuration directory (e.g. $HOME/.config/dqvn/logs/dqvn-node.log
// on Linux).  Computed before daemonize() runs because daemonize changes the
// working directory to "/"; the result is an absolute path, so it stays valid
// afterward.
std::string
default_log_path()
{
    return (std::filesystem::path(dqvn::Platform::instance().config_directory())
            / "logs" / "dqvn-node.log")
        .string();
}

// Start one IRC peer-discovery client per public address and return them so
// the caller keeps them alive for the life of the io_context.  Each client
// registers with the IRC identity that encodes that address and the node's
// listening port (see dqvn::irc_identity_from_address), so a peer that sees
// the nick in the discovery channel can connect back to the node.
//
// The discovery server and channel are hardcoded until the node gains real
// configuration.  If the host's public addresses cannot be determined, the
// discovery clients are skipped with a warning: the node keeps serving TCP
// connections, it just cannot advertise itself on IRC.
std::vector<std::unique_ptr<dqvn::IrcClient>>
start_irc_discovery(boost::asio::io_context& io)
{
    static constexpr char kDiscoveryServer[] = "irc.oftc.net";
    static constexpr uint16_t kDiscoveryPort = 6667;
    static constexpr char kDiscoveryChannel[] = "#dqvn-peers-test";

    std::vector<std::unique_ptr<dqvn::IrcClient>> clients;
    std::vector<std::string> addresses;
    try {
        addresses = dqvn::Platform::instance().public_ip_addresses();
    } catch (const std::exception& e) {
        Log::warn() << "irc peer discovery disabled: " << e.what();
        return clients;
    }

    for (const std::string& text : addresses) {
        boost::system::error_code ec;
        const boost::asio::ip::address addr =
            boost::asio::ip::make_address(text, ec);
        if (ec) {
            Log::warn() << "irc peer discovery: skipping unparseable address \""
                        << text << "\"";
            continue;
        }
        const dqvn::IrcIdentity identity = dqvn::irc_identity_from_address(
            addr, dqvn::node::TcpServer::kDefaultPort);
        dqvn::IrcClient::Config config;
        config.server = kDiscoveryServer;
        config.port = kDiscoveryPort;
        config.nick = identity.nick;
        config.username = identity.username;
        config.realname = identity.nick;
        config.channel = kDiscoveryChannel;
        auto client = std::make_unique<dqvn::IrcClient>(io, config);
        client->start();
        Log::info() << "irc peer client for " << text << " as nick "
                    << identity.nick << " joining " << kDiscoveryChannel;
        clients.push_back(std::move(client));
    }
    return clients;
}

} // namespace

int
main(int argc, char* argv[])
{
    // The description is bound to a named local for the duration of main; the
    // parsed_options returned below holds a pointer to it.
    const po::options_description desc = options();

    po::variables_map vm;
    po::parsed_options parsed(&desc);
    try {
        parsed = po::command_line_parser(argc, argv).options(desc).run();
        po::store(parsed, vm);
        po::notify(vm);
    } catch (const po::error& e) {
        std::cerr << "error: " << e.what() << "\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    if (vm.count("help")) {
        print_usage(std::cout);
        return EXIT_SUCCESS;
    }
    if (vm.count("version")) {
        std::cout << "dqvn-node " << dqvn::library_version() << "\n";
        return EXIT_SUCCESS;
    }

    // The node accepts no positional arguments.  Program_options numbers any
    // unnamed token (position_key >= 0) and store() silently drops those with
    // no positional mapping, so reject them explicitly rather than let them
    // pass through.
    for (const auto& opt : parsed.options) {
        if (opt.position_key >= 0) {
            std::cerr << "error: unexpected argument \""
                      << opt.original_tokens.front() << "\"\n";
            print_usage(std::cerr);
            return EXIT_FAILURE;
        }
    }

    const bool foreground = vm.count("foreground") != 0;
    const bool log_stderr = vm.count("logstderr") != 0;
    const bool log_stdout = vm.count("logstdout") != 0;
    const bool no_discovery = vm.count("no-discovery") != 0;

    // --logstderr/--logstdout route the log to a terminal, which only makes
    // sense while the node stays in the foreground; the daemon default is a
    // file.  Reject them without --foreground, and reject the two together.
    if (!foreground && (log_stderr || log_stdout)) {
        std::cerr << "error: option --"
                  << (log_stderr ? "logstderr" : "logstdout")
                  << " requires --foreground\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }
    if (log_stderr && log_stdout) {
        std::cerr << "error: options --logstderr and --logstdout are mutually "
                     "exclusive\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    try {
        // By default the node logs to a file; --logstderr/--logstdout (which
        // force --foreground) reroute the log to the console instead.  --debug
        // lowers the floor to debug level, --quiet raises it to warn; when
        // both are given the more restrictive (quiet) wins, as in dqvn-client.
        Log::Config config;
        if (vm.count("quiet"))
            config.min_severity = dqvn::Severity::warn;
        else if (vm.count("debug"))
            config.min_severity = dqvn::Severity::debug;
        if (log_stderr)
            config.console = Log::Console::Stderr;
        else if (log_stdout)
            config.console = Log::Console::Stdout;
        else
            config.file = Log::FileSinkConfig{default_log_path()};

        // Detach from the terminal unless --foreground was given.  This must
        // run before Log::init(): daemonize() closes every file descriptor, so
        // a log file opened first would be closed right back.  On return (or
        // with --foreground) we continue here as the daemon; on POSIX the
        // invoking process has already exited.
        if (!foreground)
            dqvn::Platform::instance().daemonize();

        Log::init(config);

        // The daemon event loop: the TCP listener services incoming
        // connections asynchronously, and a signal_set stops the loop on
        // SIGINT/SIGTERM so the daemon shuts down cleanly.  io.run() blocks in
        // the native reactor (epoll on Linux, kqueue on macOS) while idle, so
        // the daemon burns no CPU between events.
        //
        // The signal handler must be installed before the first log line
        // below: whoever reads that line may act on it (e.g. a supervisor
        // sending SIGTERM), and a signal delivered first would hit the default
        // disposition and kill the daemon without cleanup.
        boost::asio::io_context io;
        // Owned here so the IRC peer clients live for the life of io_context;
        // they are destroyed (closing their sockets) after io.run() returns.
        std::vector<std::unique_ptr<dqvn::IrcClient>> irc_clients;
        boost::asio::signal_set signals(io, SIGINT, SIGTERM);
        signals.async_wait(
            [&io, &irc_clients](const boost::system::error_code& ec, int /*signum*/) {
                if (ec)
                    return;
                // Send QUIT on each peer client, then stop the loop.
                for (const auto& client : irc_clients)
                    client->quit("node shutting down");
                io.stop();
            });

        // The pid is read after daemonize() above, so in the default (daemon)
        // mode it is the daemon's pid, not that of the process the user
        // launched.
        Log::info() << "dqvn-node starting (pid "
                    << dqvn::Platform::instance().pid() << ")";
        Log::debug() << "node debug logging enabled";

        dqvn::node::TcpServer server(io, dqvn::node::TcpServer::kDefaultPort);
        server.start();
        if (!no_discovery)
            irc_clients = start_irc_discovery(io);
        io.run();
    } catch (const std::exception& e) {
        // After daemonize() stderr is /dev/null, so also report through the
        // log; a failure here is otherwise invisible to the operator.
        Log::error() << "node failed to start: " << e.what();
        std::cerr << "error: " << e.what() << "\n";
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
