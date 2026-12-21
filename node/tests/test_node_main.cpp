// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Black-box regression tests for the dqvn-node command-line program.
//
// Each test spawns the built node binary (DQVN_NODE_BIN) as a child process,
// captures its stdout, stderr, exit code, and pid, and checks the result.
// The tests exercise the command-line surface (help, version, the
// --debug/--quiet logging switches, the --foreground/--logstderr/--logstdout
// daemon and log routing options, the pid the node logs at startup, the IRC
// peer-discovery clients (--no-discovery disables them, and they are disabled
// throughout so the tests stay offline), the configuration loading (the
// default file is created on first run, --config selects an alternate file
// whose settings take effect, and a bad file is rejected on stderr), the
// --listenAddr/--listenPort options overriding the file's listen address and port
// (a malformed value is rejected on stderr), and the rejection of unknown
// options, stray positional arguments, and invalid option combinations).
// The node now
// runs a persistent TCP listener on a dynamically selected port,
// so the node never exits on its own after startup: the tests that spawn a
// live node stop it with SIGTERM (which the node's signal handler turns
// into a clean shutdown; on Windows the node is hard-killed instead), and the
// connection tests poke the listener over
// IPv4 and IPv6 loopback and check the connect/data/disconnect log lines.
// Every test that starts the node points DQVN_CONFIG_HOME at a private
// temporary directory, so no test reads or writes the operator's real
// configuration directory (its client cache, peer cache, or log file).
//
// The child node is expected to find libdqvn.so through the LD_LIBRARY_PATH
// the build framework sets for the test process; the spawned child inherits
// it.
//
// This file is only the runner: the suites register themselves with cppunit
// from the sibling test_node_*.cpp files and share the helpers declared in
// test_node_common.h.

#include "test_node_common.h"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <sstream>

#include <Log.h>

#include <cppunit/CompilerOutputter.h>
#include <cppunit/Test.h>
#include <cppunit/TestFailure.h>
#include <cppunit/TestListener.h>
#include <cppunit/TestResult.h>
#include <cppunit/TestResultCollector.h>
#include <cppunit/extensions/TestFactoryRegistry.h>

using namespace dqvn_node_test;

// Report each test's outcome on stdout as it runs: the test's duration in
// seconds (three decimals, right-aligned on the decimal point), its
// PASS/FAIL/SKIP status, and the test name.  Detailed failure diagnostics are
// printed at the end by the CompilerOutputter.  Mirrors the library's and
// client's test suites so they share output conventions.
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    VerboseProgressListener()
        : color_(dqvn::Platform::instance().stdout_is_terminal())
    {
    }

    void startTest(CppUnit::Test*) override
    {
        failed_ = false;
        start_ = std::chrono::steady_clock::now();
    }

    void addFailure(const CppUnit::TestFailure&) override
    {
        failed_ = true;
    }

    void endTest(CppUnit::Test* test) override
    {
        const double seconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - start_).count();

        // A skip means the host could not exercise the test, so it is reported
        // separately and does not count as a failure.  A recorded failure
        // outranks it.  The take runs even when the test failed, so the state
        // cannot leak into the next test.
        std::string skip_reason;
        const bool skipped = dqvn_test::take_skip_reason(skip_reason) && !failed_;
        if (skipped)
            ++skipped_;

        // Standard Linux ANSI escapes: 31 = red, 32 = green, 33 = yellow,
        // 0 = reset.
        const char* status;
        if (failed_)
            status = color_ ? "\033[31;1mFAIL\033[0m" : "FAIL";
        else if (skipped)
            status = color_ ? "\033[33;1mSKIP\033[0m" : "SKIP";
        else
            status = color_ ? "\033[32;1mPASS\033[0m" : "PASS";

        // The duration column is 7 wide: three decimals plus three integer
        // digits ("999.999"), which is past any test's runtime, so every line's
        // decimal point lines up.  A local stream carries the fixed-point
        // formatting so it does not linger on std::cout for later output.
        std::ostringstream duration;
        duration << std::fixed << std::setprecision(3) << std::setw(7) << seconds;

        std::cout << '[' << status << "] " << duration.str() << 's'
                  << ' ' << test->getName();
        if (skipped && !skip_reason.empty())
            std::cout << " (" << skip_reason << ')';
        std::cout << std::endl;
    }

    std::size_t skipped() const
    {
        return skipped_;
    }

private:
    bool failed_ = false;
    bool color_ = false;
    std::size_t skipped_ = 0;
    std::chrono::steady_clock::time_point start_;
};

// Select the test named on the command line.  CppUnit names each leaf
// "Suite::testName", the same string the progress listener prints, and
// findTest() accepts that full path (or a suite name to run that suite).
// Returns nullptr when no test has the name.
CppUnit::Test*
find_test_by_name(CppUnit::Test* root, const std::string& name)
{
    try {
        return root->findTest(name);
    } catch (const std::invalid_argument&) {
        return nullptr;
    }
}

int
main(int argc, char* argv[])
{
    if (argc > 2) {
        std::cerr << "usage: " << argv[0] << " [testName]" << std::endl;
        return 2;
    }

    // Quiet in-process library logging to the warn floor, the same floor the
    // node's --quiet option sets, so routine info records (for example a store
    // opened in process) do not dominate test output.  Spawned node processes
    // keep their own logging settings.
    dqvn::Log::set_preinit_min_severity(dqvn::Severity::warn);

    // Spawned nodes inherit this environment, and the library's test seam
    // skips the checkpoint fsync; every store write and read-back is still
    // exercised, and the node tests care about behavior, not power-loss
    // durability.
    (void)dqvn_test::env_set("DQVN_TEST_DISABLE_FSYNC", "1");

    // A port the kernel assigns and nothing held: kTestPort used to be drawn
    // from a clock-seeded rand() range with no bind check, so two suites that
    // started in the same second could agree on a value already in use.
    kTestPort = pick_free_port();

    // No cleanup of the real configuration directory is needed: every test
    // that starts the node gives it a private config home of its own (see
    // spawn_node_with_config_home), so a run leaves no state -- a client
    // cache, peer cache, or generated node identity -- behind.
    CppUnit::Test* suite =
        CppUnit::TestFactoryRegistry::getRegistry().makeTest();
    CppUnit::Test* selected = suite;
    if (argc == 2) {
        selected = find_test_by_name(suite, argv[1]);
        if (selected == nullptr) {
            std::cerr << argv[0] << ": no test named '" << argv[1] << "'" << std::endl;
            delete suite;
            return 2;
        }
    }

    CppUnit::TestResult controller;
    CppUnit::TestResultCollector result;
    VerboseProgressListener listener;
    controller.addListener(&result);
    controller.addListener(&listener);
    selected->run(&controller);

    CppUnit::CompilerOutputter outputter(&result, std::cerr);
    outputter.write();

    if (listener.skipped() > 0) {
        std::cout << "Skipped " << listener.skipped()
                  << " test(s) (see [SKIP] lines)" << std::endl;
    }

    // The registry hands back a freshly built composite suite that owns every
    // test suite, test caller, and fixture beneath it.  It must be destroyed
    // only after the outputter has read the results, which hold pointers into
    // those tests.  Leaking it leaks the whole tree.
    delete suite;

    return result.wasSuccessful() ? 0 : 1;
}
