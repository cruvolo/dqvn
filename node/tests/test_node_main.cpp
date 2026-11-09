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
// live node terminate it with SIGTERM (which the node's signal handler turns
// into a clean shutdown), and the connection tests poke the listener over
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

#include <cppunit/CompilerOutputter.h>
#include <cppunit/Test.h>
#include <cppunit/TestFailure.h>
#include <cppunit/TestListener.h>
#include <cppunit/TestResult.h>
#include <cppunit/TestResultCollector.h>
#include <cppunit/extensions/TestFactoryRegistry.h>

using namespace dqvn_node_test;

// Report each test's outcome on stdout as it runs: "PASS <name>" or
// "FAIL <name>".  Detailed failure diagnostics are printed at the end by the
// CompilerOutputter.  Mirrors the library's and client's test suites so they
// share output conventions.
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    VerboseProgressListener()
        : color_(::isatty(::fileno(stdout)) != 0)
    {
    }

    void startTest(CppUnit::Test*) override
    {
        failed_ = false;
    }

    void addFailure(const CppUnit::TestFailure&) override
    {
        failed_ = true;
    }

    void endTest(CppUnit::Test* test) override
    {
        if (color_) {
            // Standard Linux ANSI escapes: 31 = red, 32 = green, 0 = reset.
            const char* status =
                failed_ ? "\033[31;1mFAIL\033[0m" : "\033[32;1mPASS\033[0m";
            std::cout << status << ' ' << test->getName() << std::endl;
        } else {
            std::cout << (failed_ ? "FAIL " : "PASS ")
                      << test->getName() << std::endl;
        }
    }

private:
    bool failed_ = false;
    bool color_ = false;
};

int
main()
{
    kTestPort = pick_test_port();

    // No cleanup of the real configuration directory is needed: every test
    // that starts the node gives it a private config home of its own (see
    // spawn_node_with_config_home), so a run leaves no state -- a client
    // cache, peer cache, or generated node identity -- behind.
    CppUnit::Test* suite =
        CppUnit::TestFactoryRegistry::getRegistry().makeTest();

    CppUnit::TestResult controller;
    CppUnit::TestResultCollector result;
    VerboseProgressListener listener;
    controller.addListener(&result);
    controller.addListener(&listener);
    suite->run(&controller);

    CppUnit::CompilerOutputter outputter(&result, std::cerr);
    outputter.write();

    // The registry hands back a freshly built composite suite that owns every
    // test suite, test caller, and fixture beneath it.  It must be destroyed
    // only after the outputter has read the results, which hold pointers into
    // those tests.  Leaking it leaks the whole tree.
    delete suite;

    return result.wasSuccessful() ? 0 : 1;
}
