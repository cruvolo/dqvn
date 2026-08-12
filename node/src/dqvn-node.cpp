// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include <boost/asio/io_context.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/program_options.hpp>

#include <csignal>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>

#include <Log.h>
#include <Platform.h>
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
        ("logstdout", "write logs to standard output (requires --foreground)");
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
        boost::asio::signal_set signals(io, SIGINT, SIGTERM);
        signals.async_wait(
            [&io](const boost::system::error_code& /*ec*/, int /*signum*/) {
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
