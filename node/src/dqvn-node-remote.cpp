// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// dqvn-node-remote: send one operator command to a running dqvn-node over its
// local control channel (DQ16, docs/hash-storage.md 22.1) and print the
// reply.
//
// The endpoint is derived from the node's submissions directory by
// Platform::control_channel_name(), so this tool needs the same root the node
// was started with and nothing else: --config names the configuration file
// the node uses (or the platform's default path is read), --root names the
// directory directly for a node whose store is not where the configuration
// says.  The channel's permission -- 0600 on POSIX, a current-user ACL on
// Windows -- is the authentication; there is no key, no password and no
// session.
//
// The exit code says whether the node carried the command out: 0 for a
// {"ok":true,...} reply, 1 for a refusal or for a channel that could not be
// reached.  The reply is printed to standard output as one JSON line, which is
// what a script reads; a refusal is also reported on standard error in words,
// so a person running the command sees why it failed without parsing JSON.
// The tool's own log goes to standard error as well, quiet by default (warnings
// and above) and opened up by --debug or --trace, which is how the control
// channel's per-exchange records become visible.

#include <boost/program_options.hpp>

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include <Config.h>
#include <Log.h>
#include <Platform.h>
#include <Util.h>
#include <libdqvn.h>
#include <nlohmann/json.hpp>

#include "ControlProtocol.h"
#include "node_remote_version.h"

namespace po = boost::program_options;

using dqvn::Log;
using dqvn::node::ControlCommand;

namespace
{
    // The options the tool accepts on the command line.  The command word
    // itself is not among them: it is the one positional argument, declared
    // separately by parser_options() so --help does not advertise it.
    po::options_description
    options()
    {
        po::options_description desc("Options");
        desc.add_options()
            ("help,h", "print this help message and exit")
            ("version", "print version information and exit")
            ("trace", "enable trace-level logging, including the control channel "
             "exchange (most verbose)")
            ("debug", "enable debug-level logging, including the control channel "
             "exchange")
            ("config", po::value<std::string>(),
             "path to the node's configuration file (default: config.jsonc in the "
             "platform config directory)")
            ("root", po::value<std::string>(),
             "the node's submissions directory, when it is not the configured one")
            ("timeout", po::value<int>(),
             "seconds to wait for the reply, 1-86400 (default 30)")
            ("deep", "verify: read every bucket, not just the checkpoint and the "
             "dirty buckets")
            ("bucket", po::value<std::vector<std::uint16_t>>()->composing(),
             "compact: a bucket id to compact (repeatable; default: every bucket)")
            ("older-than-days", po::value<int>(),
             "evict: evict entries older than this many days");
        return desc;
    }

    // The description used for actual parsing: options() plus the "command"
    // key the first positional argument maps to.  Program_options refuses to
    // store a positional whose key is not a declared option, so the key has to
    // be registered even though it never appears in help output.
    po::options_description
    parser_options()
    {
        po::options_description desc = options();
        desc.add_options()
            ("command", po::value<std::string>(), "the command to run");
        return desc;
    }

    void
    print_usage(std::ostream& os)
    {
        os << "Usage: dqvn-node-remote [options] <command> [command options]\n"
              "\n"
              "Send one operator command to a running dqvn-node over its local\n"
              "control channel and print the reply.\n"
              "\n"
           << options() << "\n"
              "Commands:\n"
              "  info      report the store's format, geometry and sizes\n"
              "  verify    verify the store's Merkle tree (--deep reads every bucket)\n"
              "  compact   compact bucket files (--bucket N, repeatable)\n"
              "  evict     evict entries older than N days (--older-than-days N)\n"
              "  export    stop the store and release it for a copy\n"
              "  resume    start the store again after an export\n";
    }

    // The "version" command and the --version alias: the tool's name and
    // version, the build it came from, and the library version it links.
    int
    version_command()
    {
        std::cout << DQVN_NODE_REMOTE_VER_COMPONENT << " "
                  << DQVN_NODE_REMOTE_VER_VERSION << "\n";
        std::cout << DQVN_NODE_REMOTE_BUILD << "\n";
        std::cout << dqvn::library_build() << "\n";
        return EXIT_SUCCESS;
    }

    // The options each command accepts, as the keys Program_options stored.
    // An option that belongs to another command is a mistake rather than
    // something to ignore: a --deep on a compact, silently dropped, would let
    // an operator believe a verification ran.
    bool
    option_allowed_for(const std::string& command, const std::string& key)
    {
        // Every command takes the global options.
        if (key == "command" || key == "help" || key == "version"
            || key == "trace" || key == "debug"
            || key == "config" || key == "root" || key == "timeout")
            return true;

        if (command == "verify")
            return key == "deep";
        if (command == "compact")
            return key == "bucket";
        if (command == "evict")
            return key == "older-than-days";
        return false;
    }

    // The parameters the command's request carries, built from the parsed
    // options.  The node's parser checks them again -- it is the authority on
    // what a command takes -- but a tool that sent a malformed request would
    // only learn that from a refusal.
    nlohmann::json
    command_params(const std::string& command, const po::variables_map& vm)
    {
        nlohmann::json params = nlohmann::json::object();
        if (command == "verify") {
            if (vm.count("deep"))
                params["deep"] = true;
        } else if (command == "compact") {
            if (vm.count("bucket"))
                params["buckets"] = vm["bucket"].as<std::vector<std::uint16_t>>();
        } else if (command == "evict") {
            params["olderThanDays"] = vm["older-than-days"].as<int>();
        }
        return params;
    }

    // The node's submissions directory.  --root names it directly; otherwise
    // the node's own configuration supplies node.submissionsDir, whose
    // %%CONFIGDIR%% default resolves against this user's configuration
    // directory exactly as it does when the node loads it.
    bool
    resolve_root(const po::variables_map& vm, std::string& root)
    {
        if (vm.count("root")) {
            root = vm["root"].as<std::string>();
            if (root.empty()) {
                std::cerr << "error: --root must not be empty\n";
                return false;
            }
            return true;
        }

        const std::string config_path = vm.count("config")
            ? vm["config"].as<std::string>()
            : dqvn::config::Config::config_path();
        try {
            const dqvn::config::Config cfg(config_path);
            root = cfg.node_submissions_dir();
        } catch (const std::exception& e) {
            std::cerr << "error: " << dqvn::sanitize_log_text(e.what()) << "\n";
            return false;
        }
        if (root.empty()) {
            std::cerr << "error: node.submissionsDir is not configured in "
                      << dqvn::sanitize_log_text(config_path) << "\n";
            return false;
        }
        return true;
    }

    // The whole exchange is bounded below a day, so the millisecond
    // conversion cannot overflow an int.
    constexpr int kMaxTimeoutSeconds = 86400;

    bool
    resolve_timeout_ms(const po::variables_map& vm, int& timeout_ms)
    {
        if (!vm.count("timeout")) {
            timeout_ms = 30000;
            return true;
        }
        const int seconds = vm["timeout"].as<int>();
        if (seconds < 1 || seconds > kMaxTimeoutSeconds) {
            std::cerr << "error: --timeout must be from 1 to "
                      << kMaxTimeoutSeconds << " seconds\n";
            return false;
        }
        timeout_ms = seconds * 1000;
        return true;
    }
}

int
main(int argc, char* argv[])
{
    // The description is bound to a named local for the duration of main; the
    // parsed options hold a pointer to it.
    const po::options_description desc = parser_options();

    po::positional_options_description positional;
    positional.add("command", 1);

    po::variables_map vm;
    try {
        po::store(po::command_line_parser(argc, argv)
                      .options(desc)
                      .positional(positional)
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
    if (vm.count("version"))
        return version_command();

    if (!vm.count("command")) {
        std::cerr << "error: no command specified\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }
    const std::string command = vm["command"].as<std::string>();

    const ControlCommand control_command =
        dqvn::node::control_command_from_word(command);
    if (control_command == ControlCommand::unknown) {
        std::cerr << "error: unknown command \""
                  << dqvn::sanitize_log_text(command) << "\"\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    for (const auto& entry : vm) {
        if (!option_allowed_for(command, entry.first)) {
            std::cerr << "error: option --" << entry.first
                      << " is not valid for the \"" << command << "\" command\n";
            print_usage(std::cerr);
            return EXIT_FAILURE;
        }
    }

    // The tool's result is the reply on standard output, so its log goes to
    // standard error and is quiet by default: warnings and above, which is what
    // keeps the configuration's own info records out of an operator's
    // pipeline.  --debug and --trace lower that floor, and that is how the
    // control channel's records become visible -- the platform logs the
    // endpoint it derives, the connect, and both halves of the exchange at
    // debug, so none of them appears without one of these two options.
    if (vm.count("trace"))
        Log::set_preinit_min_severity(dqvn::Severity::trace);
    else if (vm.count("debug"))
        Log::set_preinit_min_severity(dqvn::Severity::debug);
    else
        Log::set_preinit_min_severity(dqvn::Severity::warn);

    std::string root;
    if (!resolve_root(vm, root))
        return EXIT_FAILURE;

    int timeout_ms = 0;
    if (!resolve_timeout_ms(vm, timeout_ms))
        return EXIT_FAILURE;

    std::string reply;
    try {
        const std::string request =
            dqvn::node::build_control_request(control_command, command_params(command, vm));
        reply = dqvn::Platform::instance().request_control(root, request, timeout_ms);
    } catch (const std::exception& e) {
        // No node listening, a node that died mid-exchange, or a request that
        // outlasted the timeout: all failures to reach the channel rather than
        // answers from it.  The platform's message names the endpoint and the
        // reason.
        std::cerr << "error: " << dqvn::sanitize_log_text(e.what()) << "\n";
        return EXIT_FAILURE;
    }

    const dqvn::node::ControlResponse response =
        dqvn::node::parse_control_response(reply);
    std::cout << reply << "\n";
    if (!response.ok) {
        // The message already names the error number -- the node composes it
        // from the canonical text and the detail -- so it is printed as it
        // arrived rather than numbered twice.  The structured fields are on
        // standard output for a script.
        std::cerr << "error: " << dqvn::sanitize_log_text(response.error_msg) << "\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
