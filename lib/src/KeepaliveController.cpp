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
    if (!awaiting_pong_)
        return true;   // not waiting for one, so nothing to mismatch

    if (id != current_ping_id_)
        return false;  // id mismatch -- caller should treat as error

    awaiting_pong_ = false;
    current_ping_id_ = 0;
    return true;
}

uint64_t
KeepaliveController::check_send_ping(int64_t now)
{
    // If we are already waiting for a pong, do not send another.
    if (awaiting_pong_)
        return 0;

    const int64_t idle_duration = now - last_activity_at_;

    // Determine the shortest applicable threshold.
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
