// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Minimal reproducer for the Windows IOCP timer-thread teardown fault.
//
// See timer-thread-teardown.md in this directory for the analysis, the build
// and run instructions, and what each platform is expected to do.  In short:
// each iteration creates an io_context, constructs steady_timers on it (which
// starts Asio's internal IOCP timer thread), pumps it the way the tests do,
// leaves long waits armed, cancels them so aborted completions stay queued,
// stops the loop, and then destroys the context.  On Windows with full page
// heap the process can fault inside Asio's timer thread; on Linux the program
// exits normally.

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>

namespace
{
    void
    noop(const boost::system::error_code&)
    {
    }

    // Run the loop for one short slice, as the tests' pump helpers do: restart
    // the context after a stop, run briefly, stop again.
    void
    pump(boost::asio::io_context& io)
    {
        io.restart();
        io.run_for(std::chrono::milliseconds(1));
        io.stop();
    }

    // One create/use/destroy cycle.  The long waits are left armed and then
    // cancelled, so each cancel posts an aborted completion into the context
    // while the timer thread is still alive; the context is stopped and
    // destroyed without draining them.  Repeating this recycles
    // waitable-timer handle values, which is part of what makes the fault
    // appear.
    void
    cycle()
    {
        boost::asio::io_context io;
        boost::asio::steady_timer first(io, std::chrono::hours(1));
        boost::asio::steady_timer second(io, std::chrono::hours(1));
        boost::asio::steady_timer third(io, std::chrono::hours(1));
        first.async_wait(noop);
        second.async_wait(noop);
        third.async_wait(noop);

        // A short timer so one completion lands successfully during the pump,
        // as a live connection's timer does in the tests.
        boost::asio::steady_timer quick(io, std::chrono::milliseconds(1));
        quick.async_wait(noop);

        pump(io);
        pump(io);

        first.cancel();
        second.cancel();
        third.cancel();
        io.stop();
    }
} // namespace

int
main()
{
    constexpr std::size_t kIterations = 5000;
    for (std::size_t i = 0; i < kIterations; ++i)
        cycle();
    return 0;
}