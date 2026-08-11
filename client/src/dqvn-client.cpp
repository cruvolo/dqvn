// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include <boost/program_options.hpp>

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include <Qso.h>
#include <crypto/Ed25519KeyPair.h>
#include <libdqvn.h>
#include <Log.h>
#include <nlohmann/json.hpp>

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
          "  version          print version information\n"
          "  test-submission  build a QSO submission and print it as JSON\n";
}

// The "version" command: prints the client name and the library version.  It
// accepts no options; main() rejects any that are given.
int
version_command()
{
    std::cout << "dqvn-client " << dqvn::library_version() << "\n";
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
// parsed by main() into the shared variables_map.
int
test_submission_command(const po::variables_map& vm)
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

        // create_submission() normalizes and validates the QSO, then hashes
        // (Argon2id), signs, and encrypts it into the wire-format submission.
        const nlohmann::json submission = qso.create_submission(keypair);
        std::cout << submission.dump(2) << "\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return EXIT_FAILURE;
    }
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
        if (key == "command" || key == "help" || key == "debug" || key == "quiet")
            continue;
        if (command != "test-submission" || !allowed.count(key)) {
            std::cerr << "error: option --" << key << " is not valid for the \""
                      << command << "\" command\n";
            return EXIT_FAILURE;
        }
    }

    if (command == "version")
        return version_command();
    if (command == "test-submission")
        return test_submission_command(vm);

    std::cerr << "error: unknown command \"" << command << "\"\n";
    print_usage(std::cerr);
    return EXIT_FAILURE;
}
