// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Command-line surface: usage/version output, the logging the daemon
// options configure, and the rejection of invalid input.  These are the
// tests that run the node to completion rather than leaving it up.

#include "test_node_common.h"

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

// Suite for the top-level command-line surface: usage text and version output.
class UsageSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(UsageSuite);
    CPPUNIT_TEST(testHelpListsOptions);
    CPPUNIT_TEST(testShortHelp);
    CPPUNIT_TEST(testVersionOption);
    CPPUNIT_TEST_SUITE_END();

public:
    void testHelpListsOptions()
    {
        const CommandResult r = run_node({"--help"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "Usage: dqvn-node"));
        for (const char* opt :
             {"--help", "--version", "--debug", "--quiet", "--foreground",
              "--logstderr", "--logstdout", "--no-discovery", "--config",
              "--listenAddr", "--listenPort"}) {
            CPPUNIT_ASSERT_MESSAGE(std::string("help omits ") + opt,
                                   contains(r.out, opt));
        }
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testShortHelp()
    {
        const CommandResult r = run_node({"-h"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testVersionOption()
    {
        const CommandResult r = run_node({"--version"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "dqvn-node"));
        CPPUNIT_ASSERT(contains(r.out, "external libraries:"));
        CPPUNIT_ASSERT(contains(r.out, "openssl: compiled against "));
        CPPUNIT_ASSERT(r.err.empty());
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(UsageSuite);

// Suite for the logging the daemon options configure: by default the node
// daemonizes and logs to a file; --foreground keeps it attached to the
// terminal (logging still to disk unless --logstderr or --logstdout reroutes
// it to the console).  The --debug/--quiet switches set the severity floor.
// The console-routing tests use --foreground so the node does not detach, and
// every test that spawns a live node stops it with stop() once the expected
// output has been observed: that asks the platform for a clean shutdown
// (SIGTERM on POSIX, the clean-shutdown named event on Windows), so the node
// runs its shutdown path and exits 0 on either platform.  Each test points the
// node's config directory at a private home, so the default configuration, the
// generated node identity, and the log file it writes there never reach the
// operator's real config directory.
class LoggingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(LoggingSuite);
    CPPUNIT_TEST(testDefaultDaemonizesToDisk);
    CPPUNIT_TEST(testForegroundLogsToDisk);
    CPPUNIT_TEST(testForegroundLogstderr);
    CPPUNIT_TEST(testForegroundLogstdout);
    CPPUNIT_TEST(testDebugLowersLogFloor);
    CPPUNIT_TEST(testQuietSuppressesInfo);
    CPPUNIT_TEST(testQuietWinsWhenBothGiven);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultDaemonizesToDisk()
    {
        // Without --foreground the node daemonizes: the invoking process
        // returns immediately, and the daemon writes to the log file, which
        // appears asynchronously.  The only output the invoking process sees
        // is the configuration's pre-init diagnostics on standard error.
        TempConfigHome home;
        const CommandResult r =
            run_node_with_config_home({"--no-discovery"}, home.path());
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(r.out.empty());
        CPPUNIT_ASSERT(contains(r.err, "Loading configuration from"));
        const std::string log_path =
            home.path() + "/logs/dqvn-node.log";
        CPPUNIT_ASSERT_MESSAGE("daemon did not write its log file",
                               wait_for_file_contains(log_path,
                                                      "dqvn-node starting",
                                                      5000));
        // The daemon double-forks away from the invoking child, so the pid in
        // the log cannot be compared to the child's; just require a valid one.
        const std::string log = read_file(log_path);
        const long daemon_pid = pid_from_log(log);
        CPPUNIT_ASSERT(daemon_pid > 0);
        // The daemon now runs a persistent event loop (the TCP listener).
        // Reap it so the test leaves no stray node holding port 16230.
        CPPUNIT_ASSERT_MESSAGE("daemon did not exit after the shutdown request",
                               wait_for_process_gone(daemon_pid, 5000));
    }

    void testForegroundLogsToDisk()
    {
        // --foreground keeps the node attached, but logging still defaults to
        // the file: the console stays silent apart from the configuration's
        // pre-init diagnostics on standard error.
        TempConfigHome home;
        NodeProcess proc =
            spawn_node_with_config_home({"--foreground", "--no-discovery",
                              "--listenPort", std::to_string(kTestPort)},
                             home.path());
        const std::string log_path =
            home.path() + "/logs/dqvn-node.log";
        CPPUNIT_ASSERT_MESSAGE("node did not write its log file",
                               wait_for_file_contains(log_path,
                                                      "dqvn-node starting",
                                                      2000));
        // In foreground mode the process that writes the log is the child this
        // test spawned, so the logged pid must match exactly.
        CPPUNIT_ASSERT_EQUAL(proc.pid(), pid_from_log(read_file(log_path)));
        CPPUNIT_ASSERT(proc.out().empty());
        // The configuration's pre-init diagnostics are the only stderr output.
        // wait_for_file_contains above never drains the child's pipes, so wait
        // for (and drain) the message here before asserting on stderr.
        CPPUNIT_ASSERT(proc.wait_for_output("Loading configuration from", 2000));
        proc.stop(2000);
    }

    void testForegroundLogstderr()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output("dqvn-node starting", 3000));
        // The logged pid is the node process's own, which in foreground mode
        // is the child this test spawned.
        CPPUNIT_ASSERT_EQUAL(proc.pid(), pid_from_log(proc.err()));
        CPPUNIT_ASSERT(proc.out().empty());
        proc.stop(2000);
    }

    void testForegroundLogstdout()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstdout", "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output("dqvn-node starting", 3000));
        CPPUNIT_ASSERT_EQUAL(proc.pid(), pid_from_log(proc.out()));
        // The node's own logs all go to stdout; the only stderr output is the
        // configuration's pre-init diagnostics, emitted before --logstdout
        // takes effect.
        CPPUNIT_ASSERT(contains(proc.err(), "Loading configuration from"));
        proc.stop(2000);
    }

    void testDebugLowersLogFloor()
    {
        TempConfigHome home;
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
             std::to_string(kTestPort)},
            home.path());
        // Wait for the node's own statement that the floor is debug, by name.
        // Waiting for any "[debug]" record instead is satisfied earlier on
        // Windows: installing the shutdown trigger logs at debug level before
        // this line, and contains()/pid_from_log() below pump what has arrived
        // rather than waiting, so they would race the rest of the node's
        // startup.  The marker follows "dqvn-node starting (pid ...)", so
        // waiting for it covers both.
        CPPUNIT_ASSERT(proc.wait_for_output("node debug logging enabled", 3000));
        // The record itself carries the debug tag, which is what --debug
        // lowered the floor to, and it went to stderr, the sink this run asked
        // for.
        const std::string marker = lines_containing(proc.err(), "node debug logging enabled");
        CPPUNIT_ASSERT_MESSAGE("the marker line is not tagged debug: " + marker,
                               contains(marker, "[debug]"));
        CPPUNIT_ASSERT_EQUAL(proc.pid(), pid_from_log(proc.err()));
        CPPUNIT_ASSERT(proc.out().empty());
        proc.stop(2000);
    }

    void testQuietSuppressesInfo()
    {
        // Quiet mode raises the floor to warn, so the run must record nothing
        // below warn: no trace, debug or info line, from startup through
        // shutdown.  That is the assertion, rather than "nothing was written":
        // a warning is above the floor by definition and this run may write
        // one, because the node warns when it shuts down a connection whose
        // peer never sent its hello, and the probe below is closed before the
        // shutdown request (whether the node has reaped that disconnect by
        // then is a race between two events on its event loop).  A node that
        // has not reached the emitting path yet would also record nothing
        // below warn, so the floor is asserted only after the node has
        // demonstrably passed its startup.  Quiet suppresses every line below
        // the floor (the pre-init diagnostics included), so that evidence is
        // read from outside the log: the identity the node generates is
        // persisted into its configuration file before the listener starts,
        // and the listener then accepts a loopback connection and sends its
        // greeting hello, which is what the suppressed "listening on" line
        // would have reported.  The node must still be running, and stop()
        // requires the shutdown request to reach it.  A private config home
        // with a seedless network keeps the node from dialing the operator's
        // real peers (see write_quiet_logging_config).
        TempConfigHome home;
        const std::string config_path = write_quiet_logging_config(home);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--quiet",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT_MESSAGE(
            "node did not persist the identity it generated",
            wait_for_file_contains(config_path, "\"nodeId\": \"", 5000));
        TcpClient probe(AF_INET, kTestPort);
        CPPUNIT_ASSERT(contains(probe.recv_line(), "nodeHello_v1"));
        probe.close();
        CPPUNIT_ASSERT(proc.running());
        proc.stop(2000);
        // The floor held for the whole run: no record below warn reached
        // stderr, from startup through the clean exit above, and stdout, which
        // nothing writes to under --logstderr, stayed empty outright.
        CPPUNIT_ASSERT_MESSAGE("quiet mode wrote to stdout: " + proc.out(), proc.out().empty());
        const std::string err_below = lines_below_warn(proc.err());
        CPPUNIT_ASSERT_MESSAGE("quiet mode wrote below warn to stderr:\n" + err_below,
                               err_below.empty());
    }

    void testQuietWinsWhenBothGiven()
    {
        // Same hermetic setup and same assertion as testQuietSuppressesInfo,
        // with --debug given as well: --quiet must win, so the floor stays at
        // warn and no trace, debug or info line is recorded, even though
        // --debug alone would lower the floor to debug and the node would
        // otherwise dial the operator's cached peers at startup.
        TempConfigHome home;
        const std::string config_path = write_quiet_logging_config(home);
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--quiet",
             "--debug", "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        // As in testQuietSuppressesInfo: wait for the startup the suppressed
        // lines would have reported (the persisted identity, then the listener
        // answering) before concluding that the floor held.  The debug line
        // --debug would have added is what tells the two floors apart, so the
        // node must have passed it: the listener answers only after it.
        CPPUNIT_ASSERT_MESSAGE(
            "node did not persist the identity it generated",
            wait_for_file_contains(config_path, "\"nodeId\": \"", 5000));
        TcpClient probe(AF_INET, kTestPort);
        CPPUNIT_ASSERT(contains(probe.recv_line(), "nodeHello_v1"));
        probe.close();
        CPPUNIT_ASSERT(proc.running());
        proc.stop(2000);
        CPPUNIT_ASSERT_MESSAGE("quiet mode wrote to stdout: " + proc.out(), proc.out().empty());
        const std::string err_below = lines_below_warn(proc.err());
        CPPUNIT_ASSERT_MESSAGE("quiet mode wrote below warn to stderr:\n" + err_below,
                               err_below.empty());
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(LoggingSuite);

// Suite for invalid input: unknown options, stray positional arguments, and
// invalid option combinations are rejected with a nonzero exit and a message
// on stderr.
class ErrorSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ErrorSuite);
    CPPUNIT_TEST(testUnknownOption);
    CPPUNIT_TEST(testStrayArgument);
    CPPUNIT_TEST(testStrayArgumentWithDebug);
    CPPUNIT_TEST(testLogstderrRequiresForeground);
    CPPUNIT_TEST(testLogstdoutRequiresForeground);
    CPPUNIT_TEST(testLogstdoutAndLogstderrTogether);
    CPPUNIT_TEST_SUITE_END();

public:
    void testUnknownOption()
    {
        const CommandResult r = run_node({"--frobnicate"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--frobnicate"));
        CPPUNIT_ASSERT(contains(r.err, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testStrayArgument()
    {
        const CommandResult r = run_node({"strayarg"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "unexpected argument"));
        CPPUNIT_ASSERT(contains(r.err, "strayarg"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testStrayArgumentWithDebug()
    {
        // A stray argument is rejected regardless of other options: the check
        // runs before logging is initialized, so no log lines are emitted.
        const CommandResult r = run_node({"--debug", "strayarg"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "unexpected argument"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testLogstderrRequiresForeground()
    {
        // Console log routing only makes sense while the node stays attached;
        // without --foreground it would daemonize into the background.
        const CommandResult r = run_node({"--logstderr"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--logstderr"));
        CPPUNIT_ASSERT(contains(r.err, "--foreground"));
        CPPUNIT_ASSERT(contains(r.err, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testLogstdoutRequiresForeground()
    {
        const CommandResult r = run_node({"--logstdout"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--logstdout"));
        CPPUNIT_ASSERT(contains(r.err, "--foreground"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testLogstdoutAndLogstderrTogether()
    {
        // Both console destinations at once is rejected even in foreground
        // mode, where each would otherwise be valid.
        const CommandResult r =
            run_node({"--foreground", "--logstdout", "--logstderr"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--logstdout"));
        CPPUNIT_ASSERT(contains(r.err, "--logstderr"));
        CPPUNIT_ASSERT(contains(r.err, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.out.empty());
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(ErrorSuite);
