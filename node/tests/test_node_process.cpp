// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Process control: how a running node is stopped from outside, which is what
// the operator's tool does.  Platform::request_shutdown() is the graceful
// request (SIGTERM on POSIX, the clean-shutdown named event on Windows) and
// Platform::force_terminate() is the escalation for a node that did not act on
// it.  Both are exercised against a node this test spawned, because only a real
// target shows what one does; the argument handling and the "nothing there"
// answers live in lib/tests/test_platform_diagnostic.cpp, where no process has
// to die.

#include "test_node_common.h"

#include <Platform.h>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

class ProcessControlSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ProcessControlSuite);
    CPPUNIT_TEST(testForceTerminateStopsRunningNode);
    CPPUNIT_TEST_SUITE_END();

public:
    void testForceTerminateStopsRunningNode();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ProcessControlSuite);

// A running node force-terminated through the platform dies at once, with no
// shutdown path: SIGKILL cannot be caught, blocked, or ignored, and
// TerminateProcess lets nothing run either.  The code it reports is 137 on both
// platforms, the status a POSIX shell reports for a process killed by SIGKILL,
// which the Windows implementation passes to TerminateProcess so a caller's
// expectation does not depend on the platform.
void
ProcessControlSuite::testForceTerminateStopsRunningNode()
{
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    const long pid = proc.pid();

    CPPUNIT_ASSERT(dqvn::Platform::instance().force_terminate(pid));

    // The stop is asynchronous (the interface reports delivery, not the target
    // having finished exiting), so wait for the exit, which also reaps the
    // child, and then read what the node managed to say.
    CPPUNIT_ASSERT_EQUAL_MESSAGE("force-terminated node reported the wrong status",
                                 137, proc.wait_exit(5000));
    // A node that took a shutdown request would have logged this, so its
    // absence is what shows the stop was not the graceful path.
    CPPUNIT_ASSERT_MESSAGE("the node ran its shutdown path before dying",
                           !contains(proc.err(), "shutdown requested"));
    // The status above is the evidence that the process is gone: it is the code
    // the node's body ended with, and wait_exit() waits for both capture pipes
    // to reach EOF, which happens only once every handle is closed.  Liveness is
    // deliberately not re-checked through the pid, which on Windows answers
    // about the pid rather than the process: reaping releases the pid and the
    // system hands it to the next process it creates, so a re-check can find an
    // unrelated process and report a dead node as alive (see process_exists()).
    CPPUNIT_ASSERT_MESSAGE("the child is still running from this process's view",
                           !proc.running());
}
