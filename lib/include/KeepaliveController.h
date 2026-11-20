// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_KEEPALIVECONTROLLER_H
#define DQVN_KEEPALIVECONTROLLER_H

#include <cstdint>

namespace dqvn
{

// ---------------------------------------------------------------------------
// KeepaliveController
// ---------------------------------------------------------------------------
// Shared ping/pong keepalive state machine for all connection types (incoming
// node, incoming client, outgoing node, outgoing client).
//
// The controller implements the three-timer design from protocol.md:
//   idlePingInterval  -- listening side sends a ping after this many seconds
//                        of idle time (any valid received message resets)
//   idlePingTimeout   -- connecting side sends a ping when no valid message
//                        has been received in this many seconds
//   pongTimeout       -- after sending a ping, if no matching pong arrives
//                        within this window the connection is stale
//
// Usage:
//   1. Call notify_received(now) on every valid received message.
//   2. Call on_ping_received(now) when a ping_v1 arrives; use the returned
//      id for the pong_v1 response.
//   3. Call on_pong_received(id) when a pong_v1 arrives.
//   4. On a periodic timer, call check_send_ping(now) and
//      is_pong_expired(now) to drive outgoing keepalive probes; the interval
//      to arm it with is poll_interval_seconds().
//      is_pong_expired must be checked first -- if true, close the
//      connection immediately (no goodbye message per protocol spec).
class KeepaliveController
{
public:
    // Default constructor (all timers disabled).  Used by classes that
    // receive the keepalive parameters after construction.
    KeepaliveController() = default;

    // Construct the controller.
    // A connection is either the listening side or the connecting side, so a
    // side disables the window that belongs to the other role by passing 0:
    //   interval_seconds:  idlePingInterval (0 = this side does not run the
    //                      listening-side idle ping; the fallback timeout
    //                      below can still initiate one)
    //   timeout_seconds:   idlePingTimeout  (0 = never send fallback ping)
    //   pong_timeout_seconds: pongTimeout   (0 = no pong enforcement)
    KeepaliveController(int interval_seconds,
                         int timeout_seconds,
                         int pong_timeout_seconds);

    // Call on every valid received message.  Resets the idle timer so the
    // next ping is sent interval_seconds later.
    void notify_received(int64_t now);

    // Call when a ping_v1 is received.  `ping_id` is the id field from the
    // incoming ping payload -- the caller passes it through so the controller
    // can register activity and cancel any pending pong wait.  Resets the
    // idle timer.
    void on_ping_received(int64_t now, uint64_t ping_id);

    // Call when a pong_v1 is received.  Returns true when the id names a ping
    // this controller sent -- the ping being waited on, or an older one whose
    // pong crossed a message in flight.  Returns false only for an id that was
    // never issued; the caller should treat that as a protocol error and close
    // the connection.  Note that on_pong_received() cannot test the
    // awaiting-pong flag: the owner calls notify_received() for every valid
    // message, including the pong itself, which cancels the wait first.
    bool on_pong_received(uint64_t id);

    // Check whether a ping should be sent.  Returns 0 when no ping is due;
    // non-zero is the id to use for the ping_v1 payload.  A non-zero return
    // means the controller has transitioned to awaiting-pong state, so
    // subsequent calls to is_pong_expired() will be responsive.  The first
    // call after construction starts the idle clock instead of pinging, so a
    // connection is never pinged before the window has actually elapsed since
    // establishment.
    uint64_t check_send_ping(int64_t now);

    // Returns true when the controller is waiting for a pong and the
    // pong_timeout has elapsed since the ping was sent.  The caller must
    // close the connection without sending a goodbye message.
    bool is_pong_expired(int64_t now);

    // How often the owner should call check_send_ping()/is_pong_expired().
    // Ten seconds suits the default windows (60/90/30), but a deployment that
    // configures shorter ones would otherwise wait out a whole tick before
    // noticing a ping is due or a pong has expired, so the tick tracks the
    // shortest enabled window.  Never more than ten seconds.
    int poll_interval_seconds() const;

private:
    int idle_interval_ = 60;
    int idle_timeout_ = 90;
    int pong_timeout_ = 30;

    int64_t last_activity_at_ = 0;
    int64_t ping_sent_at_ = 0;
    uint64_t current_ping_id_ = 0;
    uint64_t next_ping_seq_ = 1;
    bool awaiting_pong_ = false;
};

} // namespace dqvn

#endif // DQVN_KEEPALIVECONTROLLER_H
