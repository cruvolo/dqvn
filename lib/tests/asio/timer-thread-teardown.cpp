// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Minimal reproducer for the Windows IOCP timer-thread teardown fault.
//
// See timer-thread-teardown.md in this directory for the analysis, the build
// and run instructions, and what each platform is expected to do.  In short:
// each iteration creates an io_context, constructs a steady_timer on it (which
// starts Asio's internal IOCP timer thread), arms the timer, and then destroys
// the context while that thread is alive.  On Windows with full page heap the
// process can fault inside Asio's timer thread; on Linux the program exits
// normally.

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>

namespace
{
    // One create/use/destroy cycle.  The timer is armed and the loop is given
    // one short slice, then the context goes out of scope with its timer thread
    // still alive.  Repeating this recycles waitable-timer handle values, which
    // is part of what makes the fault appear.
    void
    cycle()
    {
        boost::asio::io_context io;
        boost::asio::steady_timer timer(io, std::chrono::milliseconds(1));
        timer.async_wait([](const boost::system::error_code&) {
        });
        io.run_for(std::chrono::milliseconds(1));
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