// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_STORESPACEGUARD_H
#define DQVN_STORESPACEGUARD_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>

#include "HashTree.h"

namespace dqvn
{
    // The periodic re-check of a store's space bounds (docs/hash-storage.md
    // 7.3 and 16.6; gh issues #41 and #42).  The store owns the bounds and does
    // the work: HashTree::open() refuses a root whose bound is already violated,
    // and every new entry passes through HashTree::check_space(), so a store
    // whose pressure has cleared accepts the next submission on its own.  What
    // that leaves uncovered is a *paused* store that nothing is being submitted
    // to: without this class, its state and the fact that it cleared would both
    // go unnoticed and unlogged until the next submission arrived.  This class
    // is the schedule for that case -- a timer on the node's io_context that
    // re-checks every ten seconds, whether or not the store is paused -- and
    // nothing more; it holds no state of its own, and the store's report is
    // what an operator reads.
    //
    // The node constructs one beside the store it opens and arms it at startup,
    // so it runs for the life of the node.  A tool that opens a store for an
    // operator command does not need one, because such a tool acts on the store
    // rather than waiting for it.
    //
    // Threading: every method runs on the thread that runs the io_context,
    // which is the store's single mutator (19.1, DQ5), so the check it makes
    // needs no lock.  `io` and `store` must both outlive the guard, and the
    // guard must be destroyed after the io_context has stopped, as the timer's
    // own contract requires.  The re-check is one filesystem query and one pass
    // over the store's metadata array (10.1), so the cadence costs nothing
    // measurable at the default interval.
    class StoreSpaceGuard
    {
    public:
        // The default cadence, in seconds: ten.  Disk pressure appears and
        // clears on the timescale of another process writing, an operator
        // freeing space, or a compaction reclaiming it -- seconds to minutes --
        // and the check is cheap, so a shorter interval buys nothing and a much
        // longer one would leave a paused store looking stuck.  The interval is
        // a constructor argument so a test can drive it in milliseconds.
        static constexpr int kDefaultIntervalSeconds = 10;

        // A guard over the open store `store`.  Throws std::invalid_argument
        // for an interval that is zero or negative, which would busy the
        // io_context with re-checks.
        StoreSpaceGuard(boost::asio::io_context& io,
                        HashTree& store,
                        std::chrono::milliseconds interval
                            = std::chrono::seconds(kDefaultIntervalSeconds));

        // Stop the re-check if it is running.  The store is not touched: it
        // keeps whatever state its last check left it in, and its next entry
        // still takes its own check.  The destructor cancels the same wait
        // without the log line, and without reading the store at all.
        ~StoreSpaceGuard();

        StoreSpaceGuard(const StoreSpaceGuard&) = delete;
        StoreSpaceGuard& operator=(const StoreSpaceGuard&) = delete;

        // Arm the periodic re-check.  The first check waits one interval: the
        // store has just been opened and has checked itself (HashTree::open()),
        // so an immediate one would only repeat it.  Calling this while the
        // guard is already running does nothing.
        void start();

        // Stop the periodic re-check, if it is running.  The guard can be
        // started again afterwards.
        void stop();

        // Re-check the store now, without waiting for the timer, and return
        // what the store's bounds say: this is HashTree::check_space() and the
        // timer's whole body, exposed so that a test needs no clock and an
        // operator command can force a check.  Throws std::runtime_error when
        // the store cannot measure its own space, which the timer path logs
        // rather than throwing.
        HashTree::SpaceState recheck();

    private:
        // Arm the timer for one interval from now.
        void arm();

        // The timer's handler: re-check, then arm again while the guard is
        // running.  A check that throws is logged here, never propagated: an
        // exception escaping into io_context::run() would end the node.
        void on_timer(const boost::system::error_code& error);

        HashTree& store_;
        std::chrono::milliseconds interval_;
        boost::asio::steady_timer timer_;
        bool running_ = false;
    };
}

#endif // DQVN_STORESPACEGUARD_H
