// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Command-line test harness for dqvn::IrcClient.  Connects to a real IRC
// server (plain TCP or TLS with --tls noauth), joins the configured channel,
// prints the channel's nick list once it completes, and prints each subsequent
// user join.  Built by `make` (as an EXE, not a TESTEXE: it needs a live
// server, so `make test` deliberately does not run it).  Run manually with the
// library on the loader path, e.g.:
//
//     LD_LIBRARY_PATH=lib/src/out/debug-linux ./lib/tests/out/debug-linux/irc-client-harness
//         --server irc.example.net --port 6697 --tls noauth --channel '#dqvn' --nick mycall
//
// Interrupt with Ctrl-C to send QUIT and exit.

#include "IrcClient.h"

#include <Log.h>

#include <boost/asio/io_context.hpp>
#include <boost/asio/signal_set.hpp>
#include <boost/system/error_code.hpp>

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace
{

const char* kUsage =
    "Usage: irc-client-harness [options]\n"
    "\n"
    "Connect to an IRC server as a test of dqvn::IrcClient, join a channel,\n"
    "print the channel nick list on join, and print each subsequent user join.\n"
    "\n"
    "Options:\n"
    "  --server HOST    IRC server hostname or IP (required)\n"
    "  --port N         server TCP port (default 6667)\n"
    "  --tls MODE       transport security: off (plain TCP) or noauth (TLS, certs ignored)\n"
    "  --nick NAME      registration nick (default 'dqvn-test')\n"
    "  --username NAME  USER command username (defaults to nick)\n"
    "  --realname NAME  USER command realname (defaults to nick)\n"
    "  --channel CHAN   channel to join (required)\n"
    "  --mode MODES     user modes to set after registration, e.g. +i\n"
    "  --debug          log at debug level instead of info\n"
    "  --help           show this help and exit\n";

// Consume the value following `flag`, or report the missing value.  Advances
// `i` past the value on success.
bool
get_value(int& i, int argc, char** argv, const std::string& flag, std::string& value)
{
    if (i + 1 >= argc) {
        std::cerr << "error: " << flag << " requires a value\n";
        return false;
    }
    value = argv[++i];
    return true;
}

} // namespace

int
main(int argc, char** argv)
{
    dqvn::IrcClient::Config cfg;
    cfg.nick = "dqvn-test";
    bool have_server = false;
    bool have_channel = false;
    bool debug = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        std::string value;
        if (arg == "--help") {
            std::cout << kUsage;
            return 0;
        } else if (arg == "--debug") {
            debug = true;
        } else if (arg == "--server") {
            if (!get_value(i, argc, argv, arg, value))
                return 2;
            cfg.server = value;
            have_server = true;
        } else if (arg == "--port") {
            if (!get_value(i, argc, argv, arg, value))
                return 2;
            try {
                unsigned long port = std::stoul(value);
                if (port == 0 || port > 65535)
                    throw std::out_of_range("port out of range");
                cfg.port = static_cast<uint16_t>(port);
            } catch (const std::exception& e) {
                std::cerr << "error: --port expects a number between 1 and 65535\n";
                return 2;
            }
        } else if (arg == "--tls") {
            if (!get_value(i, argc, argv, arg, value))
                return 2;
            if (!dqvn::irc_tls_mode_from_string(value, cfg.tls)) {
                std::cerr << "error: --tls expects 'off' or 'noauth'\n";
                return 2;
            }
        } else if (arg == "--nick") {
            if (!get_value(i, argc, argv, arg, value))
                return 2;
            cfg.nick = value;
        } else if (arg == "--username") {
            if (!get_value(i, argc, argv, arg, value))
                return 2;
            cfg.username = value;
        } else if (arg == "--realname") {
            if (!get_value(i, argc, argv, arg, value))
                return 2;
            cfg.realname = value;
        } else if (arg == "--channel") {
            if (!get_value(i, argc, argv, arg, value))
                return 2;
            cfg.channel = value;
            have_channel = true;
        } else if (arg == "--mode") {
            if (!get_value(i, argc, argv, arg, value))
                return 2;
            cfg.user_modes = value;
        } else {
            std::cerr << "error: unknown option '" << arg << "'\n\n" << kUsage;
            return 2;
        }
    }

    if (!have_server) {
        std::cerr << "error: --server is required\n\n" << kUsage;
        return 2;
    }
    if (!have_channel) {
        std::cerr << "error: --channel is required\n\n" << kUsage;
        return 2;
    }

    dqvn::Log::Config log_config;
    log_config.min_severity = debug ? dqvn::Severity::debug : dqvn::Severity::info;
    log_config.console = dqvn::Log::Console::Stderr;
    dqvn::Log::init(log_config);

    // Leaked on purpose: Windows IOCP timer teardown can fault when this
    // process exits; see lib/tests/asio/timer-thread-teardown.md.  The harness
    // is a standalone tool, so it cannot use the test-support helper.
    boost::asio::io_context& io = *new boost::asio::io_context();
    dqvn::IrcClient client(io, cfg);

    client.set_nicklist_callback(
        [](const std::string& channel, const std::vector<std::string>& nicks) {
            std::cout << "NAMES " << channel << ":";
            for (const std::string& nick : nicks)
                std::cout << " " << nick;
            std::cout << "\n";
        });
    client.set_user_join_callback([](const std::string& channel, const std::string& nick) {
        std::cout << "+ " << nick << " joined " << channel << "\n";
    });

    // Ctrl-C or SIGTERM sends QUIT and ends the run.
    boost::asio::signal_set signals(io, SIGINT, SIGTERM);
    signals.async_wait([&client, &io](const boost::system::error_code& ec, int signum) {
        if (ec)
            return;
        std::cout << "\nsignal " << signum << ": quitting\n";
        client.quit("harness terminated");
        io.stop();
    });

    client.start();
    try {
        io.run();
    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
