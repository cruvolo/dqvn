// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// The store's periodic space re-check; see StoreSpaceGuard.h for what it is
// for and the contract it holds to.

#include "StoreSpaceGuard.h"

#include <Log.h>

#include <boost/asio/error.hpp>

#include <exception>
#include <stdexcept>
#include <string>

namespace dqvn
{
    StoreSpaceGuard::StoreSpaceGuard(boost::asio::io_context& io,
                                     HashTree& store,
                                     std::chrono::milliseconds interval)
        : store_(store)
        , interval_(interval)
        , timer_(io)
    {
        // Only a nonsense configuration or a test reaches this: the interval is
        // a constructor argument with a default, not a configuration key.
        if (interval_.count() <= 0) {
            throw std::invalid_argument(
                "StoreSpaceGuard: the re-check interval must be positive");
        }
    }

    StoreSpaceGuard::~StoreSpaceGuard()
    {
        // The timer's handler refers to this object, so the wait must be gone
        // before the object is: cancel() drops the pending one, and the
        // io_context must already have stopped, as the timer's own contract
        // requires of a caller that destroys one.  The store is deliberately
        // not touched here, not even to log: the guard's contract is that the
        // store outlives it, and a shutdown path should not depend on that
        // holding through the ordering of a teardown.
        running_ = false;
        timer_.cancel();
    }

    void
    StoreSpaceGuard::start()
    {
        if (running_)
            return;
        running_ = true;
        arm();
        Log::debug() << "StoreSpaceGuard: re-checking the store at " << store_.store_root()
                     << " every " << interval_.count() << " ms";
    }

    void
    StoreSpaceGuard::stop()
    {
        if (!running_)
            return;
        running_ = false;
        timer_.cancel();
        Log::debug() << "StoreSpaceGuard: stopped re-checking the store at "
                     << store_.store_root();
    }

    HashTree::SpaceState
    StoreSpaceGuard::recheck()
    {
        // The store answers, reports and logs the transition itself (7.3,
        // 16.6): there is nothing for the guard to decide, which is why a
        // guard holds no state of its own.
        return store_.check_space();
    }

    void
    StoreSpaceGuard::arm()
    {
        timer_.expires_after(interval_);
        timer_.async_wait([this](const boost::system::error_code& error) { on_timer(error); });
    }

    void
    StoreSpaceGuard::on_timer(const boost::system::error_code& error)
    {
        if (error == boost::asio::error::operation_aborted)
            return;                     // stop() or the destructor cancelled the wait

        try {
            (void)recheck();
        } catch (const std::exception& e) {
            // A store that cannot measure its space is reported here rather than
            // thrown: this runs on the io_context, and an exception escaping
            // into io_context::run() would end the node (the control channel's
            // handler makes the same choice).  The store still refuses new
            // entries on its own, so a failed re-check costs the log line, not
            // the guard's purpose.
            Log::error() << "StoreSpaceGuard: the re-check of " << store_.store_root()
                         << " failed: " << e.what();
        }

        // Re-arm whatever the check found: the guard runs for the life of the
        // node, and a paused store is exactly the one whose clearing needs to
        // be noticed.
        if (running_)
            arm();
    }
}
