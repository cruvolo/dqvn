// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include <boost/program_options.hpp>

#include <cstdlib>
#include <iostream>

#include <Log.h>
#include <libdqvn.h>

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
        ("quiet", "only log warnings and above");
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

    // The node is a daemon: logs go to standard error so standard output stays
    // clean for any process output.  --debug lowers the floor to debug level,
    // --quiet raises it to warn; when both are given the more restrictive
    // (quiet) wins, as in dqvn-client.
    Log::Config config;
    config.console = Log::Console::Stderr;
    if (vm.count("quiet"))
        config.min_severity = dqvn::Severity::warn;
    else if (vm.count("debug"))
        config.min_severity = dqvn::Severity::debug;
    Log::init(config);

    // Placeholder daemon body: the node proper (peer discovery, message relay,
    // validation) is future work.  Report through the logging facade so the
    // --debug/--quiet switches have an observable effect.
    Log::info() << "dqvn-node starting";
    Log::debug() << "node debug logging enabled";

    return EXIT_SUCCESS;
}
