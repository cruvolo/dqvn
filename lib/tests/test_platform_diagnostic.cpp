// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the platform's triggers and the requests that drive them:
// Platform::install_diagnostic_trigger() with request_diagnostic_dump(),
// install_shutdown_trigger() with request_shutdown(), and force_terminate(),
// the stop that does not ask.  The runner and the other suites live in sibling
// files and register through the same CPPUNIT_TEST_SUITE mechanism.
//
// The POSIX implementation (Linux, macOS) uses a SIGUSR1 handler for the dump
// and a SIGINT/SIGTERM one for the shutdown, so those tests raise the signal at
// themselves and pump the io_context to observe it.  The Windows
// implementation registers a named kernel event per trigger kind for the
// process pid, so the Windows tests raise those events through
// WindowsNamedEvent and pump the io_context the same way.  The Windows branch
// also checks that several named triggers coexist in one process, and that a
// named event does not outlive the process that installed it.
//
// The request suites are written once for both platforms: the requests are the
// product's own calls, and a test that used a signal directly would not be
// testing what an operator's tool does.  See docs/windows-tests-porting.md.

#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>

#include <boost/asio/io_context.hpp>

#include "Platform.h"

#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

#if defined(_WIN32)
#include "WindowsNamedEvent.h"
#include "WindowsPlatform.h"
#else
#include <csignal>
#endif

class DiagnosticTriggerSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DiagnosticTriggerSuite);
#if defined(_WIN32)
    CPPUNIT_TEST(testWindowsEventInvokesHandler);
    CPPUNIT_TEST(testWindowsTriggerRearms);
    CPPUNIT_TEST(testWindowsDestroyRemovesEvent);
    CPPUNIT_TEST(testWindowsMultipleNamedTriggers);
    CPPUNIT_TEST(testWindowsEventDoesNotSurviveProcess);
#else
    CPPUNIT_TEST(testSigusr1InvokesHandler);
    CPPUNIT_TEST(testTriggerRearms);
    CPPUNIT_TEST(testDestroyCancelsTrigger);
#endif
    CPPUNIT_TEST_SUITE_END();

public:
#if defined(_WIN32)
    void testWindowsEventInvokesHandler();
    void testWindowsTriggerRearms();
    void testWindowsDestroyRemovesEvent();
    void testWindowsMultipleNamedTriggers();
    void testWindowsEventDoesNotSurviveProcess();
#else
    void testSigusr1InvokesHandler();
    void testTriggerRearms();
    void testDestroyCancelsTrigger();
#endif
};

CPPUNIT_TEST_SUITE_REGISTRATION(DiagnosticTriggerSuite);

// Unit tests for the clean-shutdown pair: Platform::install_shutdown_trigger(),
// which arranges for a request to run a handler on the event loop, and
// Platform::request_shutdown(), which sends the request (SIGTERM on POSIX, the
// shutdown named event on Windows).  They run on both platforms without a
// branch: the reason string the trigger reports is the only documented
// difference, and request_shutdown() reports the same outcomes on each.
//
// The tests are in-process: the trigger is installed here and the request is
// sent to this process's own pid by default, so the whole path runs without a
// second binary.  The pid still selects the target, which the unknown-pid case
// asserts: a request aimed at a pid with no trigger reports false and leaves
// this process's own handler untouched.
class ShutdownRequestSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ShutdownRequestSuite);
    CPPUNIT_TEST(testRequestShutdownInvokesHandler);
    CPPUNIT_TEST(testRequestShutdownSelectsTargetPid);
    CPPUNIT_TEST(testRequestShutdownRejectsUnusablePid);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRequestShutdownInvokesHandler();
    void testRequestShutdownSelectsTargetPid();
    void testRequestShutdownRejectsUnusablePid();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ShutdownRequestSuite);

// Unit tests for Platform::request_diagnostic_dump(), the sending half of the
// diagnostic trigger: SIGUSR1 on POSIX, the dump named event on Windows.  Like
// the tests above they are in-process, with the trigger installed here and the
// request sent to this process's own pid, so both platforms run the same code.
//
// One case is POSIX-only in effect rather than by branch: SIGUSR1's default
// disposition terminates the process, so a request aimed at a process with no
// trigger installed can only be sent where the fixture installs one.  Every
// test here leaves the trigger installed for the whole call, exactly as the
// interface documents the caller must.
//
// Each test pumps the io_context (run_until) before asserting, which is not
// only how the handler is observed: Asio delivers POSIX signals through one
// process-wide pipe, so a signal that arrives while no loop is running is read
// by the next loop that does, and would otherwise be charged to a later test.
// A test that fails before its first pump can therefore make the next one see
// an extra delivery; the first failure is the real one.
class DiagnosticDumpRequestSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DiagnosticDumpRequestSuite);
    CPPUNIT_TEST(testRequestDiagnosticDumpInvokesHandler);
    CPPUNIT_TEST(testRequestDiagnosticDumpSelectsTargetPid);
    CPPUNIT_TEST(testRequestDiagnosticDumpRejectsUnusablePid);
    CPPUNIT_TEST(testDumpAndShutdownAreSeparateTriggers);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRequestDiagnosticDumpInvokesHandler();
    void testRequestDiagnosticDumpSelectsTargetPid();
    void testRequestDiagnosticDumpRejectsUnusablePid();
    void testDumpAndShutdownAreSeparateTriggers();
};

CPPUNIT_TEST_SUITE_REGISTRATION(DiagnosticDumpRequestSuite);

// Unit tests for Platform::force_terminate(), the unconditional stop.  What a
// test process can check on its own is the argument handling and the "nothing
// there" answer: force-terminating this process would end the run, and a
// process belonging to another user is not something a test can create.  The
// stop of a live process is covered where a real target can be spawned, in
// node/tests/test_node_process.cpp, which kills a running node with it.
class ForceTerminateSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ForceTerminateSuite);
    CPPUNIT_TEST(testForceTerminateUnknownPidReportsFalse);
    CPPUNIT_TEST(testForceTerminateRejectsUnusablePid);
    CPPUNIT_TEST_SUITE_END();

public:
    void testForceTerminateUnknownPidReportsFalse();
    void testForceTerminateRejectsUnusablePid();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ForceTerminateSuite);

// Run the loop in short slices until `done` is true or `ms` elapses.  The
// trigger re-arms after every delivery, so a single run_for() would always
// wait out its whole window; slicing lets the tests return as soon as their
// expectation holds (and the destroy tests still stop at their cap).
//
// run_for() returns as soon as there is no work left, which is immediate when
// nothing has been queued yet.  On POSIX that never matters: the signal_set's
// async_wait is outstanding work, so run_for() really waits out the slice.  On
// Windows the delivery is a post() from the named event's waiter thread and
// does not exist yet when the loop starts, so without sleeping out the rest of
// the slice the loop spins through its iterations in microseconds and the
// window closes before the post arrives.  Sleep the remainder of each slice to
// make the window wall-clock real.
static bool
run_until(boost::asio::io_context& io,
          std::chrono::milliseconds ms,
          const std::function<bool()>& done)
{
    const std::chrono::milliseconds step(5);
    const std::chrono::steady_clock::time_point deadline =
        std::chrono::steady_clock::now() + ms;
    for (;;) {
        if (done())
            return true;
        io.restart();
        const std::chrono::steady_clock::time_point slice =
            std::chrono::steady_clock::now();
        io.run_for(step);
        if (done())
            return true;
        const std::chrono::steady_clock::duration elapsed =
            std::chrono::steady_clock::now() - slice;
        if (elapsed < step)
            std::this_thread::sleep_for(step - elapsed);
        if (std::chrono::steady_clock::now() >= deadline)
            return done();
    }
}

#if defined(_WIN32)

// The cap on a wait for the event's waiter thread and the io_context to
// deliver a raised event.
static const std::chrono::milliseconds kEventWait(500);

// The platform as its Windows implementation, which exposes
// install_named_trigger() for triggers other than the diagnostic one.
static const dqvn::WindowsPlatform&
windows_platform()
{
    return static_cast<const dqvn::WindowsPlatform&>(dqvn::Platform::instance());
}

// The event name a trigger of this kind registers for this process.  A fresh
// WindowsNamedEvent raises it exactly as the future trigger command will.
static std::string
trigger_event_name(const char* trigger)
{
    return dqvn::WindowsPlatform::trigger_event_name(
        trigger, dqvn::Platform::instance().pid());
}

// TEMPORARY DIAGNOSTIC: monotonic milliseconds, to order the test's marks
// against the library's "diag:" records.
static long long
diag_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

// Print the delivery timing when the handler did not run inside the window.
static void
dump_delivery_miss(const char* test_name,
                   const std::string& event_name,
                   long long raised_at,
                   int fired,
                   bool run_until_ok)
{
    const long long gave_up_at = diag_ms();
    std::cout << "\n[diagnostic] " << test_name
              << ": handler did not run in the wait window"
              << " (raised at t=" << raised_at << "ms, gave up at t="
              << gave_up_at << "ms after " << (gave_up_at - raised_at)
              << "ms of a " << kEventWait.count() << "ms window"
              << "; run_until=" << (run_until_ok ? "true" : "false")
              << ", fired=" << fired
              << ", event=\"" << event_name
              << "\", test thread=" << std::this_thread::get_id() << ")\n"
              << std::flush;
}

// Raising the event runs the handler once, on an io thread rather than on the
// named event's waiter thread.
void
DiagnosticTriggerSuite::testWindowsEventInvokesHandler()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const std::string dump_event =
        trigger_event_name(dqvn::WindowsPlatform::kTriggerDiagnosticDump);
    const std::thread::id io_thread = std::this_thread::get_id();
    int fired = 0;
    std::thread::id handler_thread;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired, &handler_thread] {
                ++fired;
                handler_thread = std::this_thread::get_id();
            });

    dqvn::WindowsNamedEvent raiser(dqvn::WindowsNamedEvent::Scope::Local);
    const long long raised_at = diag_ms();
    CPPUNIT_ASSERT(raiser.raise_event(dump_event));

    const bool fired_once = run_until(io, kEventWait, [&fired] { return fired >= 1; });
    if (fired != 1)
        dump_delivery_miss(
            "DiagnosticTriggerSuite::testWindowsEventInvokesHandler",
            dump_event, raised_at, fired, fired_once);
    CPPUNIT_ASSERT_EQUAL(1, fired);
    CPPUNIT_ASSERT(handler_thread == io_thread);
}

// The trigger re-arms after each delivery, so it keeps firing rather than
// being disarmed by the first event.
void
DiagnosticTriggerSuite::testWindowsTriggerRearms()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const std::string dump_event =
        trigger_event_name(dqvn::WindowsPlatform::kTriggerDiagnosticDump);
    int fired = 0;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    dqvn::WindowsNamedEvent raiser(dqvn::WindowsNamedEvent::Scope::Local);
    const long long first_raised_at = diag_ms();
    CPPUNIT_ASSERT(raiser.raise_event(dump_event));
    const bool first_fired = run_until(io, kEventWait, [&fired] { return fired >= 1; });
    if (fired != 1)
        dump_delivery_miss("DiagnosticTriggerSuite::testWindowsTriggerRearms",
                           dump_event, first_raised_at, fired, first_fired);
    CPPUNIT_ASSERT_EQUAL(1, fired);

    const long long second_raised_at = diag_ms();
    CPPUNIT_ASSERT(raiser.raise_event(dump_event));
    const bool second_fired = run_until(io, kEventWait, [&fired] { return fired >= 2; });
    if (fired != 2)
        dump_delivery_miss(
            "DiagnosticTriggerSuite::testWindowsTriggerRearms (second raise)",
            dump_event, second_raised_at, fired, second_fired);
    CPPUNIT_ASSERT_EQUAL(2, fired);
}

// Destroying the handle uninstalls the trigger: the named event is closed, so
// raising it finds nothing to signal, and the loop has no work left to run.
void
DiagnosticTriggerSuite::testWindowsDestroyRemovesEvent()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const std::string dump_event =
        trigger_event_name(dqvn::WindowsPlatform::kTriggerDiagnosticDump);
    int fired = 0;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    dqvn::WindowsNamedEvent raiser(dqvn::WindowsNamedEvent::Scope::Local);
    CPPUNIT_ASSERT(raiser.raise_event(dump_event));
    run_until(io, kEventWait, [&fired] { return fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, fired);

    trigger.reset();

    // The event object is gone, so nothing is listening for the name.
    CPPUNIT_ASSERT(!raiser.raise_event(dump_event));

    // No further delivery is pending in the io_context.
    io.restart();
    io.run_for(kEventWait);
    CPPUNIT_ASSERT_EQUAL(1, fired);
}

// Several named triggers coexist in one process: raising one runs only its
// handler, and destroying one leaves the other installed.  The clean-shutdown
// kind stands in for the next trigger to be implemented; only the diagnostic
// kind has a Platform install_* method so far.
void
DiagnosticTriggerSuite::testWindowsMultipleNamedTriggers()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    const std::string dump_event =
        trigger_event_name(dqvn::WindowsPlatform::kTriggerDiagnosticDump);
    const std::string shutdown_event =
        trigger_event_name(dqvn::WindowsPlatform::kTriggerCleanShutdown);
    int dump_fired = 0;
    int shutdown_fired = 0;

    std::unique_ptr<dqvn::TriggerHandle> dump =
        windows_platform().install_named_trigger(
            dqvn::WindowsPlatform::kTriggerDiagnosticDump,
            io,
            [&dump_fired] { ++dump_fired; });
    std::unique_ptr<dqvn::TriggerHandle> shutdown =
        windows_platform().install_named_trigger(
            dqvn::WindowsPlatform::kTriggerCleanShutdown,
            io,
            [&shutdown_fired] { ++shutdown_fired; });

    dqvn::WindowsNamedEvent raiser(dqvn::WindowsNamedEvent::Scope::Local);

    // Raising the dump event runs the dump handler and not the shutdown one.
    CPPUNIT_ASSERT(raiser.raise_event(dump_event));
    run_until(io, kEventWait, [&dump_fired] { return dump_fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, dump_fired);
    CPPUNIT_ASSERT_EQUAL(0, shutdown_fired);

    // And the reverse: each kind keeps its own event object.
    CPPUNIT_ASSERT(raiser.raise_event(shutdown_event));
    run_until(io, kEventWait, [&shutdown_fired] { return shutdown_fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, dump_fired);
    CPPUNIT_ASSERT_EQUAL(1, shutdown_fired);

    // A second trigger of the same kind collides while the first is
    // installed.
    CPPUNIT_ASSERT_THROW(
        windows_platform().install_named_trigger(
            dqvn::WindowsPlatform::kTriggerDiagnosticDump, io, [] {}),
        std::runtime_error);

    // Destroying one trigger removes only its event.
    dump.reset();
    CPPUNIT_ASSERT(!raiser.raise_event(dump_event));
    CPPUNIT_ASSERT(raiser.raise_event(shutdown_event));
    run_until(io, kEventWait, [&shutdown_fired] { return shutdown_fired >= 2; });
    CPPUNIT_ASSERT_EQUAL(1, dump_fired);
    CPPUNIT_ASSERT_EQUAL(2, shutdown_fired);
}

#ifndef DQVN_NAMED_EVENT_HARNESS
#error "DQVN_NAMED_EVENT_HARNESS must be defined for the named-event lifetime test"
#endif

// A name no other test run is using, so an orphaned harness from an
// interrupted run cannot make this test observe the wrong event.  The parent
// picks the name and passes it to the child, which registers it.
static std::string
process_lifetime_event_name()
{
    std::random_device random;
    return "dqvn-test-lifetime-" +
           std::to_string(dqvn::Platform::instance().pid()) + "-" +
           std::to_string(random());
}

// A named kernel event belongs to the process that created it: the object
// lives only while at least one handle to it is open, and the kernel closes
// every handle when a process terminates, including a force termination that
// runs no cleanup code.  The event must therefore not survive its process; a
// leaked event would let a later process with the same trigger name open a
// stale object and misfire or mask the real trigger.
void
DiagnosticTriggerSuite::testWindowsEventDoesNotSurviveProcess()
{
    const std::string event_name = process_lifetime_event_name();
    dqvn::WindowsNamedEvent raiser(dqvn::WindowsNamedEvent::Scope::Local);

    // A fresh name: nothing is listening before the harness starts.
    CPPUNIT_ASSERT(!raiser.raise_event(event_name));

    // The harness installs the event, prints "ready", and blocks.
    dqvn_test::ChildProcess child({DQVN_NAMED_EVENT_HARNESS, event_name});
    CPPUNIT_ASSERT(child.wait_for_output("ready", 10000));

    // The event is visible to another process by name, which is the property
    // the triggers rely on.
    CPPUNIT_ASSERT(raiser.raise_event(event_name));

    // Force-terminate the harness -- through the support layer, which escalates
    // to Platform::force_terminate() (TerminateProcess on Windows) once the
    // shutdown request finds nothing listening, as it does here -- and confirm
    // the process is gone.
    child.terminate(5000);
    CPPUNIT_ASSERT(!child.running());

    // The kernel releases the child's handles as it terminates, so the object
    // disappears once the process is gone.  Poll briefly in case the last
    // handle closes a moment after the exit is observed.
    bool gone = false;
    for (int attempt = 0; attempt < 200 && !gone; ++attempt) {
        gone = !raiser.raise_event(event_name);
        if (!gone)
            dqvn_test::sleep_ms(10);
    }
    CPPUNIT_ASSERT(gone);
}

#else

// The cap on a wait for the reactor to notice a signal.  The signal is
// delivered within the same process, so the latency is a reactor turn, but the
// wait itself is bounded by this in case the handler never runs.
static const std::chrono::milliseconds kSignalWait(500);

// A SIGUSR1 delivered to the process runs the handler once.
void
DiagnosticTriggerSuite::testSigusr1InvokesHandler()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    int fired = 0;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    ::raise(SIGUSR1);
    run_until(io, kSignalWait, [&fired] { return fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, fired);
}

// The trigger re-arms after each delivery, so it keeps firing rather than
// being disarmed by the first signal.
void
DiagnosticTriggerSuite::testTriggerRearms()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    int fired = 0;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    ::raise(SIGUSR1);
    run_until(io, kSignalWait, [&fired] { return fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, fired);

    ::raise(SIGUSR1);
    run_until(io, kSignalWait, [&fired] { return fired >= 2; });
    CPPUNIT_ASSERT_EQUAL(2, fired);
}

// Destroying the handle uninstalls the trigger: the pending wait is cancelled,
// so the loop has no work left and a further run returns without waiting out
// its whole timeout.  (SIGUSR1 is deliberately not raised again here: with the
// trigger gone the signal has its default disposition, which terminates the
// process.)
void
DiagnosticTriggerSuite::testDestroyCancelsTrigger()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    int fired = 0;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    ::raise(SIGUSR1);
    run_until(io, kSignalWait, [&fired] { return fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, fired);

    trigger.reset();

    // With the trigger gone the loop has no work left, so this run returns
    // well before the cap; the cap is what the assertion measures against.
    io.restart();
    const std::chrono::steady_clock::time_point start =
        std::chrono::steady_clock::now();
    io.run_for(kSignalWait);
    const std::chrono::steady_clock::duration elapsed =
        std::chrono::steady_clock::now() - start;
    CPPUNIT_ASSERT(elapsed < kSignalWait / 2);
    CPPUNIT_ASSERT_EQUAL(1, fired);
}

#endif

// The cap on a wait for a delivered shutdown request to reach the handler.  The
// signal or the event is raised from this process, so the latency is a reactor
// turn, but the wait is bounded by this in case the handler never runs.
static const std::chrono::milliseconds kRequestWait(500);

// The reason the shutdown trigger reports on this platform, which is the string
// install_shutdown_trigger() documents: the signal that arrived on POSIX, and
// the name of the event on Windows.  The caller puts it in its log line and in
// the reason it gives peers in its goodbye, so it is part of the interface.
static std::string
expected_shutdown_reason()
{
#if defined(_WIN32)
    return "shutdown event";
#else
    return "SIGTERM";
#endif
}

// A request sent to this process runs the handler installed here, with the
// reason the platform documents.
void
ShutdownRequestSuite::testRequestShutdownInvokesHandler()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    int fired = 0;
    std::string reason;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_shutdown_trigger(
            io, [&fired, &reason](const std::string& reported) {
                ++fired;
                reason = reported;
            });

    // No pid: the default is this process, which is where the trigger is.
    CPPUNIT_ASSERT(dqvn::Platform::instance().request_shutdown());
    run_until(io, kRequestWait, [&fired] { return fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, fired);
    CPPUNIT_ASSERT_EQUAL(expected_shutdown_reason(), reason);
}

// The pid selects the target.  A request aimed at a pid that has no trigger
// reports false and delivers nothing here, and one aimed at this process's own
// pid, given explicitly, reaches the handler the default argument would have
// named.
void
ShutdownRequestSuite::testRequestShutdownSelectsTargetPid()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    int fired = 0;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_shutdown_trigger(
            io, [&fired](const std::string&) { ++fired; });

    // A pid no process can have: Linux caps pids at 2^22 by default and macOS
    // at 99998, so 2^30 is past the limit on both (and still fits a pid_t, so
    // it is a request that addresses nothing rather than a rejected value).
    const int64_t unused_pid = int64_t(1) << 30;
    CPPUNIT_ASSERT(!dqvn::Platform::instance().request_shutdown(unused_pid));

    // Nothing was delivered here, which is what gives the false above its
    // meaning: a request that ignored the pid and went to this process instead
    // would have run the handler.  run_until() waits out the whole window on
    // both platforms, so this is not a race that passes by returning early.
    CPPUNIT_ASSERT(!run_until(io, kRequestWait, [&fired] { return fired >= 1; }));
    CPPUNIT_ASSERT_EQUAL(0, fired);

    CPPUNIT_ASSERT(dqvn::Platform::instance().request_shutdown(
        dqvn::Platform::instance().pid()));
    run_until(io, kRequestWait, [&fired] { return fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, fired);
}

// A value that cannot name one process is rejected rather than handed to the
// system, where it would mean something else entirely: on POSIX a zero or
// negative pid addresses a process group, so a request with one would stop the
// caller's own process group (this test process among them), and a value past
// the platform's pid range would be truncated and land on an unrelated
// process.  No trigger is installed here, so a leak past the guard would take
// the test run down rather than fail an assertion.
void
ShutdownRequestSuite::testRequestShutdownRejectsUnusablePid()
{
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().request_shutdown(0),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().request_shutdown(-1),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().request_shutdown(int64_t(1) << 40),
                         std::invalid_argument);
}

// A dump request sent to this process runs the handler installed here, and it
// keeps running it: the trigger re-arms after every delivery, so a second
// request is served the same way an operator's second `dump` is.
void
DiagnosticDumpRequestSuite::testRequestDiagnosticDumpInvokesHandler()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    int fired = 0;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    // No pid: the default is this process, which is where the trigger is.
    CPPUNIT_ASSERT(dqvn::Platform::instance().request_diagnostic_dump());
    run_until(io, kRequestWait, [&fired] { return fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, fired);

    CPPUNIT_ASSERT(dqvn::Platform::instance().request_diagnostic_dump());
    run_until(io, kRequestWait, [&fired] { return fired >= 2; });
    CPPUNIT_ASSERT_EQUAL(2, fired);
}

// The pid selects the target, and a target with no trigger reports false and
// delivers nothing here; the trigger stays installed throughout, because on
// POSIX a SIGUSR1 to a process without one terminates it rather than being
// ignored.
void
DiagnosticDumpRequestSuite::testRequestDiagnosticDumpSelectsTargetPid()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    int fired = 0;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    const int64_t unused_pid = int64_t(1) << 30;
    CPPUNIT_ASSERT(!dqvn::Platform::instance().request_diagnostic_dump(unused_pid));
    CPPUNIT_ASSERT(!run_until(io, kRequestWait, [&fired] { return fired >= 1; }));
    CPPUNIT_ASSERT_EQUAL(0, fired);

    CPPUNIT_ASSERT(dqvn::Platform::instance().request_diagnostic_dump(
        dqvn::Platform::instance().pid()));
    run_until(io, kRequestWait, [&fired] { return fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, fired);
}

// The guard the other requests have, and the same reason for it: a pid that
// cannot name one process must not reach the system call, where a non-positive
// value means a process group and an oversized one is truncated.  The trigger
// is installed here too, so a leaked SIGUSR1 would fire the handler rather than
// kill the run -- and the assertions below would then see a spurious dump.
void
DiagnosticDumpRequestSuite::testRequestDiagnosticDumpRejectsUnusablePid()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    int fired = 0;
    std::unique_ptr<dqvn::TriggerHandle> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().request_diagnostic_dump(0),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().request_diagnostic_dump(-1),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().request_diagnostic_dump(int64_t(1) << 40),
        std::invalid_argument);

    CPPUNIT_ASSERT_EQUAL(0, fired);
}

// The two triggers are separate: a dump request runs the dump handler and not
// the shutdown one, and a shutdown request runs the shutdown handler and not
// the dump one.  On POSIX that is two signals and on Windows two event names,
// and a platform that confused them would send a daemon into the wrong path --
// a dump request stopping the node, or a shutdown request merely logging a
// snapshot.
void
DiagnosticDumpRequestSuite::testDumpAndShutdownAreSeparateTriggers()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    int dumps = 0;
    int shutdowns = 0;
    std::unique_ptr<dqvn::TriggerHandle> dump_trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&dumps] { ++dumps; });
    std::unique_ptr<dqvn::TriggerHandle> shutdown_trigger =
        dqvn::Platform::instance().install_shutdown_trigger(
            io, [&shutdowns](const std::string&) { ++shutdowns; });

    CPPUNIT_ASSERT(dqvn::Platform::instance().request_diagnostic_dump());
    run_until(io, kRequestWait, [&dumps] { return dumps >= 1; });
    CPPUNIT_ASSERT_EQUAL_MESSAGE("a dump request ran the dump handler more than once",
                                 1, dumps);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("a dump request ran the shutdown handler", 0, shutdowns);

    CPPUNIT_ASSERT(dqvn::Platform::instance().request_shutdown());
    run_until(io, kRequestWait, [&shutdowns] { return shutdowns >= 1; });
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the shutdown request ran the dump handler",
                                 1, dumps);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the shutdown request ran the shutdown handler twice",
                                 1, shutdowns);
}

// A force-terminate aimed at a pid no process has reports false rather than
// throwing, exactly as a shutdown request for a process that has already
// exited does: an operator's tool escalates to this when a daemon ignored the
// request, and "it is already gone" is success for that purpose, not an error.
void
ForceTerminateSuite::testForceTerminateUnknownPidReportsFalse()
{
    const int64_t unused_pid = int64_t(1) << 30;
    CPPUNIT_ASSERT(!dqvn::Platform::instance().force_terminate(unused_pid));
}

// The guard the shutdown request has, and it matters more here: a zero or
// negative pid addresses a process group on POSIX, so an unguarded SIGKILL
// would take out the caller's whole process group (this test process among
// them), and a value past the platform's pid range would be truncated onto an
// unrelated process.  No process is stopped by these calls, which is what the
// assertions check: that they never reach the system call.
void
ForceTerminateSuite::testForceTerminateRejectsUnusablePid()
{
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().force_terminate(0),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().force_terminate(-1),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().force_terminate(int64_t(1) << 40),
                         std::invalid_argument);
}