// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "KeepaliveController.h"

#include <algorithm>

namespace dqvn
{

KeepaliveController::KeepaliveController(int interval_seconds,
                                          int timeout_seconds,
                                          int pong_timeout_seconds)
    : idle_interval_(interval_seconds)
    , idle_timeout_(timeout_seconds)
    , pong_timeout_(pong_timeout_seconds)
{
}

void
KeepaliveController::notify_received(int64_t now)
{
    last_activity_at_ = now;

    // A valid message from the peer cancels any pending pong wait: the peer
    // is clearly alive without needing a pong.  This avoids a race where a
    // ping is immediately followed by a real message from the peer, meaning
    // the pong will never arrive but the connection is fine.
    awaiting_pong_ = false;
}

void
KeepaliveController::on_ping_received(int64_t now, uint64_t ping_id)
{
    (void)ping_id;
    notify_received(now);
}

bool
KeepaliveController::on_pong_received(uint64_t id)
{
    // A pong may only name a ping this side actually sent.  Ping ids are handed
    // out monotonically from 1 (see check_send_ping), so any id outside
    // [1, next_ping_seq_) was never issued here; protocol.md requires a pong's
    // id to match the ping it answers, so that is the protocol error the caller
    // closes the connection on.
    //
    // The awaiting_pong_ flag cannot be consulted for this.  The owner calls
    // notify_received() for every valid message, including the pong itself, so
    // by the time a pong reaches this function the wait has already been
    // cancelled and the flag is false -- which is why the id check used to
    // never run.
    if (id == 0 || id >= next_ping_seq_)
        return false;

    if (id == current_ping_id_) {
        // The pong answers the ping we are waiting on: the wait is over.
        awaiting_pong_ = false;
        current_ping_id_ = 0;
    }

    // A pong naming an older ping is stale rather than hostile -- it crossed a
    // message in flight, and the peer has proved it is alive either way -- so
    // it is not reported as a mismatch.
    return true;
}

uint64_t
KeepaliveController::check_send_ping(int64_t now)
{
    // If we are already waiting for a pong, do not send another.
    if (awaiting_pong_)
        return 0;

    // The idle clock starts when the connection is established, but nothing
    // tells the controller about establishment: notify_received() is only
    // called for messages the owner dispatches, and a fresh connection has
    // received none.  last_activity_at_ is still 0 (the epoch) at the first
    // poll, so now - last_activity_at_ dwarfs any window and a ping would go
    // out immediately after the handshake, opening a pong wait against a peer
    // that has never been idle.  The first check therefore starts the clock and
    // sends nothing.
    if (last_activity_at_ == 0) {
        last_activity_at_ = now;
        return 0;
    }

    const int64_t idle_duration = now - last_activity_at_;

    // The two windows are the two roles of the three-timer design: the listening
    // side's idlePingInterval and the connecting side's idlePingTimeout.  A
    // connection is one or the other, so a side passes 0 for the window it does
    // not use (the connecting side passes 0 for the interval), and the shorter
    // of the enabled windows decides when the ping goes out.
    int threshold = std::min(
        idle_interval_ > 0 ? idle_interval_ : INT32_MAX,
        idle_timeout_  > 0 ? idle_timeout_  : INT32_MAX);

    if (threshold < INT32_MAX && idle_duration >= threshold) {
        awaiting_pong_ = true;
        ping_sent_at_ = now;
        current_ping_id_ = next_ping_seq_++;
        return current_ping_id_;
    }

    return 0;
}

bool
KeepaliveController::is_pong_expired(int64_t now)
{
    if (!awaiting_pong_ || pong_timeout_ <= 0)
        return false;

    return (now - ping_sent_at_) >= pong_timeout_;
}

int
KeepaliveController::poll_interval_seconds() const
{
    // Start from the default tick and shorten it to the tightest enabled
    // window, so no enabled window can be noticed later than it expires.
    // A window of 0 is disabled and does not constrain the tick.
    const int windows[] = {idle_interval_, idle_timeout_, pong_timeout_};
    int interval = 10;
    for (const int window : windows) {
        if (window > 0)
            interval = std::min(interval, window);
    }
    return interval;
}

} // namespace dqvn
