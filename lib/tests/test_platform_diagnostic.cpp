// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for Platform::install_diagnostic_trigger(), the operator-requested
// diagnostic dump trigger.  The runner and the other suites live in sibling
// files and register through the same CPPUNIT_TEST_SUITE mechanism.
//
// The POSIX implementation (Linux, macOS) is a SIGUSR1 handler, so these tests
// raise the signal at themselves and pump the io_context to observe it.  The
// Windows implementation is a stub that throws, so the Windows build asserts
// that instead.

#include <chrono>
#include <csignal>
#include <functional>
#include <memory>
#include <stdexcept>

#include <boost/asio/io_context.hpp>

#include "Platform.h"

#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

class DiagnosticTriggerSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DiagnosticTriggerSuite);
#if defined(_WIN32)
    CPPUNIT_TEST(testWindowsStubThrows);
#else
    CPPUNIT_TEST(testSigusr1InvokesHandler);
    CPPUNIT_TEST(testTriggerRearms);
    CPPUNIT_TEST(testDestroyCancelsTrigger);
#endif
    CPPUNIT_TEST_SUITE_END();

public:
#if defined(_WIN32)
    void testWindowsStubThrows();
#else
    void testSigusr1InvokesHandler();
    void testTriggerRearms();
    void testDestroyCancelsTrigger();
#endif
};

CPPUNIT_TEST_SUITE_REGISTRATION(DiagnosticTriggerSuite);

#if defined(_WIN32)

// Windows has no user-defined signal, so the trigger is not implemented there.
// The call must fail loudly rather than silently do nothing.
void
DiagnosticTriggerSuite::testWindowsStubThrows()
{
    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().install_diagnostic_trigger(io, [] {}),
        std::runtime_error);
}

#else

// The cap on a wait for the reactor to notice a signal.  The signal is
// delivered within the same process, so the latency is a reactor turn, but the
// wait itself is bounded by this in case the handler never runs.
static const std::chrono::milliseconds kSignalWait(500);

// Run the loop in short slices until `done` is true or `ms` elapses.  The
// trigger re-arms after every delivery, so a single run_for() would always
// wait out its whole window; slicing lets the tests return as soon as their
// expectation holds (and the destroy test still stops at its cap).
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
