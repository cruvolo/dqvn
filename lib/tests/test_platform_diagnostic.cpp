// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for Platform::install_diagnostic_trigger(), the operator-requested
// diagnostic dump trigger.  The runner and the other suites live in sibling
// files and register through the same CPPUNIT_TEST_SUITE mechanism.
//
// The POSIX implementation (Linux, macOS) is a SIGUSR1 handler, so those tests
// raise the signal at themselves and pump the io_context to observe it.  The
// Windows implementation registers a named kernel event per trigger kind for
// the process pid, so the Windows tests raise those events through
// WindowsNamedEvent and pump the io_context the same way.  The Windows branch
// also checks that several named triggers coexist in one process.

#include <chrono>
#include <functional>
#include <memory>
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
#else
    void testSigusr1InvokesHandler();
    void testTriggerRearms();
    void testDestroyCancelsTrigger();
#endif
};

CPPUNIT_TEST_SUITE_REGISTRATION(DiagnosticTriggerSuite);

// Run the loop in short slices until `done` is true or `ms` elapses.  The
// trigger re-arms after every delivery, so a single run_for() would always
// wait out its whole window; slicing lets the tests return as soon as their
// expectation holds (and the destroy tests still stop at their cap).
static bool
run_until(boost::asio::io_context& io,
          std::chrono::milliseconds ms,
          const std::function<bool()>& done)
{
    const std::chrono::milliseconds step(5);
    for (std::chrono::milliseconds waited(0); waited <= ms; waited += step) {
        if (done())
            return true;
        io.restart();
        io.run_for(step);
    }
    return done();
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
    std::unique_ptr<dqvn::DiagnosticTrigger> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired, &handler_thread] {
                ++fired;
                handler_thread = std::this_thread::get_id();
            });

    dqvn::WindowsNamedEvent raiser(dqvn::WindowsNamedEvent::Scope::Local);
    CPPUNIT_ASSERT(raiser.raise_event(dump_event));

    run_until(io, kEventWait, [&fired] { return fired >= 1; });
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
    std::unique_ptr<dqvn::DiagnosticTrigger> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    dqvn::WindowsNamedEvent raiser(dqvn::WindowsNamedEvent::Scope::Local);
    CPPUNIT_ASSERT(raiser.raise_event(dump_event));
    run_until(io, kEventWait, [&fired] { return fired >= 1; });
    CPPUNIT_ASSERT_EQUAL(1, fired);

    CPPUNIT_ASSERT(raiser.raise_event(dump_event));
    run_until(io, kEventWait, [&fired] { return fired >= 2; });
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
    std::unique_ptr<dqvn::DiagnosticTrigger> trigger =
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

    std::unique_ptr<dqvn::DiagnosticTrigger> dump =
        windows_platform().install_named_trigger(
            dqvn::WindowsPlatform::kTriggerDiagnosticDump,
            io,
            [&dump_fired] { ++dump_fired; });
    std::unique_ptr<dqvn::DiagnosticTrigger> shutdown =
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
    std::unique_ptr<dqvn::DiagnosticTrigger> trigger =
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
    std::unique_ptr<dqvn::DiagnosticTrigger> trigger =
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
    std::unique_ptr<dqvn::DiagnosticTrigger> trigger =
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