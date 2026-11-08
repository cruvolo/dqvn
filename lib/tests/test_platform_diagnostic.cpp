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
#include <memory>
#include <stdexcept>

#include <boost/asio/io_context.hpp>

#include "Platform.h"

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
    boost::asio::io_context io;
    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().install_diagnostic_trigger(io, [] {}),
        std::runtime_error);
}

#else

// The waits are generous on purpose: the signal is delivered within the same
// process, so the only latency is the reactor noticing it.
static const std::chrono::milliseconds kSignalWait(500);

// A SIGUSR1 delivered to the process runs the handler once.
void
DiagnosticTriggerSuite::testSigusr1InvokesHandler()
{
    boost::asio::io_context io;
    int fired = 0;
    std::unique_ptr<dqvn::DiagnosticTrigger> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    ::raise(SIGUSR1);
    io.run_for(kSignalWait);
    CPPUNIT_ASSERT_EQUAL(1, fired);
}

// The trigger re-arms after each delivery, so it keeps firing rather than
// being disarmed by the first signal.
void
DiagnosticTriggerSuite::testTriggerRearms()
{
    boost::asio::io_context io;
    int fired = 0;
    std::unique_ptr<dqvn::DiagnosticTrigger> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    ::raise(SIGUSR1);
    io.run_for(kSignalWait);
    CPPUNIT_ASSERT_EQUAL(1, fired);

    io.restart();
    ::raise(SIGUSR1);
    io.run_for(kSignalWait);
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
    boost::asio::io_context io;
    int fired = 0;
    std::unique_ptr<dqvn::DiagnosticTrigger> trigger =
        dqvn::Platform::instance().install_diagnostic_trigger(
            io, [&fired] { ++fired; });

    ::raise(SIGUSR1);
    io.run_for(kSignalWait);
    CPPUNIT_ASSERT_EQUAL(1, fired);

    trigger.reset();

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
