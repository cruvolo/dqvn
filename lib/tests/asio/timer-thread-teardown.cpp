// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Minimal standalone reproducer for the Windows IOCP timer-thread teardown
// fault.  No DQVN code: Boost.Asio only.
//
// See timer-thread-teardown.md in this directory for the analysis, the build
// and run instructions, and what each platform is expected to do.  The program
// loops over the same object graph a short-lived test used: an io_context with
// steady_timers, a loopback TCP connection with a read left pending, and a
// resolver (which starts Asio's private resolver work threads on Windows).  It
// pumps the loop in short slices, cancels the timers and closes the sockets so
// aborted and cancelled completions stay queued, stops the loop, and then
// destroys the context.  On Windows with full page heap the process can fault
// inside Asio's timer thread; on Linux the program exits normally.
//
// One line per iteration is printed to stderr and flushed, so the last line in
// the log identifies the iteration at which the fault occurred.

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdio>

namespace
{
    using boost::asio::ip::tcp;

    // The read buffers live for the life of the process: a socket operation
    // may still complete after the cycle's stack frame is gone, and Asio writes
    // received bytes into these buffers from the kernel-side completion.
    std::array<char, 256> accepted_read_buffer;
    std::array<char, 256> client_read_buffer;

    // Likewise for a large write the peer never reads: it is still pending when
    // the sockets are closed, so the context has an outstanding IOCP write
    // operation to destroy during shutdown.
    std::array<char, 1 << 20> write_buffer;

    void
    noop(const boost::system::error_code&)
    {
    }

    void
    noop_read(const boost::system::error_code&, std::size_t)
    {
    }

    void
    noop_resolve(const boost::system::error_code&,
                 const tcp::resolver::results_type&)
    {
    }

    // Run the loop for one short slice, as the tests' pump helpers do: restart
    // the context after a stop, run briefly, stop again.
    void
    pump(boost::asio::io_context& io, std::chrono::milliseconds ms)
    {
        io.restart();
        io.run_for(ms);
        io.stop();
    }

    // One create/use/destroy cycle.  The timers are left armed and then
    // cancelled, and the sockets are closed with their reads still pending, so
    // aborted completions stay queued when the context is destroyed.  Repeating
    // this recycles waitable-timer and socket handle values, which is part of
    // what makes the fault appear.
    void
    cycle(std::size_t iteration)
    {
        std::fprintf(stderr, "cycle %zu\n", iteration);
        std::fflush(stderr);

        boost::asio::io_context io;

        boost::asio::steady_timer first(io, std::chrono::hours(1));
        boost::asio::steady_timer second(io, std::chrono::hours(1));
        boost::asio::steady_timer quick(io, std::chrono::milliseconds(1));
        first.async_wait(noop);
        second.async_wait(noop);
        quick.async_wait(noop);

        // The resolver starts Asio's private resolver work threads, which are
        // a separate win_iocp_io_context torn down with the context.
        tcp::resolver resolver(io);
        resolver.async_resolve("localhost", "6667", noop_resolve);

        // A loopback connection whose accepted side has a read outstanding.
        boost::system::error_code ec;
        tcp::acceptor acceptor(io);
        const tcp::endpoint endpoint(boost::asio::ip::make_address("127.0.0.1"), 0);
        acceptor.open(endpoint.protocol(), ec);
        if (!ec)
            acceptor.bind(endpoint, ec);
        if (!ec)
            acceptor.listen(boost::asio::socket_base::max_listen_connections, ec);
        tcp::socket accepted(io);
        tcp::socket client(io);
        if (!ec) {
            acceptor.async_accept(accepted, noop);
            client.async_connect(acceptor.local_endpoint(), noop);
        }

        // Let the connection establish and the resolver thread start.  Pumping
        // until the accept completes keeps the run short on a fast host and
        // gives a loaded one a bounded number of slices to get there.
        for (int slice = 0; slice < 50 && !accepted.is_open(); ++slice)
            pump(io, std::chrono::milliseconds(1));

        if (accepted.is_open()) {
            accepted.async_read_some(boost::asio::buffer(accepted_read_buffer), noop_read);
            client.async_read_some(boost::asio::buffer(client_read_buffer), noop_read);
            boost::asio::async_write(client, boost::asio::buffer(write_buffer), noop_read);
        }
        pump(io, std::chrono::milliseconds(1));

        // Cancel and close, leaving the aborted completions in the context.
        first.cancel();
        second.cancel();
        quick.cancel();
        accepted.close(ec);
        client.close(ec);
        acceptor.close(ec);
        io.stop();
    }
} // namespace

int
main()
{
    constexpr std::size_t kIterations = 2000;
    for (std::size_t i = 0; i < kIterations; ++i)
        cycle(i);
    return 0;
}