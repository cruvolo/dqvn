// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include <boost/program_options.hpp>

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

#include <libdqvn.h>
#include <Log.h>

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
        ("debug", "enable debug-level logging")
        ("quiet", "only log warnings and above");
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
          "  version    print version information\n";
}

// The "version" command: prints the client name and the library version.  It
// accepts no options or other arguments.
int
version_command(const std::vector<std::string>& args)
{
    if (!args.empty()) {
        std::cerr << "error: version takes no arguments\n";
        return EXIT_FAILURE;
    }
    std::cout << "dqvn-client " << dqvn::library_version() << "\n";
    return EXIT_SUCCESS;
}

} // namespace

int
main(int argc, char* argv[])
{
    const po::options_description opts = command_line_options();

    // The first positional argument is the command word; every other token is
    // left unregistered and collected below as the command's own arguments.
    po::positional_options_description pos;
    pos.add("command", 1);

    po::variables_map vm;
    std::optional<po::parsed_options> parsed;
    try {
        parsed.emplace(po::command_line_parser(argc, argv)
                           .options(opts)
                           .positional(pos)
                           .allow_unregistered()
                           .run());
        po::store(*parsed, vm);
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

    if (!vm.count("command")) {
        std::cerr << "error: no command specified\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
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

    // The first collected token is the command word itself; the rest are the
    // arguments for that command.
    std::vector<std::string> args =
        po::collect_unrecognized(parsed->options, po::include_positional);
    if (!args.empty())
        args.erase(args.begin());

    const std::string command = vm["command"].as<std::string>();

    if (command == "version")
        return version_command(args);

    std::cerr << "error: unknown command \"" << command << "\"\n";
    print_usage(std::cerr);
    return EXIT_FAILURE;
}
