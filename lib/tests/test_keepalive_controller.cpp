// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only
//
// KeepaliveController is the ping/pong state machine behind every connection
// type (incoming node/client, outgoing node/client).  It is pure arithmetic
// over caller-supplied timestamps, so these tests drive it directly: no
// sockets, no timers and no sleeps, and therefore nothing that can be flaky.

#include "KeepaliveController.h"

#include <cstdint>

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    // A plausible current time.  dqvn::now() is seconds since the Unix epoch,
    // so this is a real 2026 value of that clock: a controller that has never
    // been told when the connection came up measures a huge idle time against
    // it, which is what the idle baseline test pins down.
    const int64_t kNow = 1770000000;

    // The default windows from protocol.md (60/90/30) and the outbound
    // controller's configuration (interval 0, fallback timeout 90).
    const int kIdleInterval = 60;
    const int kIdleTimeout = 90;
    const int kPongTimeout = 30;
}

class KeepaliveControllerSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(KeepaliveControllerSuite);
    CPPUNIT_TEST(testNoPingOnTheFirstCheck);
    CPPUNIT_TEST(testPingAfterTheIdleIntervalAndNotBefore);
    CPPUNIT_TEST(testZeroIntervalStillSendsTheFallbackPing);
    CPPUNIT_TEST(testNoSecondPingWhileAwaitingOne);
    CPPUNIT_TEST(testPongTimeoutAfterPingSent);
    CPPUNIT_TEST(testReceivedMessageRestartsTheIdleClock);
    CPPUNIT_TEST(testNeverIssuedPongIdIsReported);
    CPPUNIT_TEST(testStalePongIdIsNotReported);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNoPingOnTheFirstCheck();
    void testPingAfterTheIdleIntervalAndNotBefore();
    void testZeroIntervalStillSendsTheFallbackPing();
    void testNoSecondPingWhileAwaitingOne();
    void testPongTimeoutAfterPingSent();
    void testReceivedMessageRestartsTheIdleClock();
    void testNeverIssuedPongIdIsReported();
    void testStalePongIdIsNotReported();
};

CPPUNIT_TEST_SUITE_REGISTRATION(KeepaliveControllerSuite);

void
KeepaliveControllerSuite::testNoPingOnTheFirstCheck()
{
    dqvn::KeepaliveController keepalive(kIdleInterval, kIdleTimeout, kPongTimeout);

    // The owner arms the keepalive timer when the handshake completes and
    // never calls notify_received() for a connection that has received
    // nothing, so the first poll has to start the idle clock rather than
    // conclude the connection has been idle since the epoch.
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow));

    // Nothing is outstanding, so no pong can have expired however long the
    // clock runs afterwards.
    CPPUNIT_ASSERT(!keepalive.is_pong_expired(kNow + 100000));
}

void
KeepaliveControllerSuite::testPingAfterTheIdleIntervalAndNotBefore()
{
    dqvn::KeepaliveController keepalive(kIdleInterval, kIdleTimeout, kPongTimeout);

    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow));       // baseline
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow + 59));  // one second early
    CPPUNIT_ASSERT(keepalive.check_send_ping(kNow + kIdleInterval) != 0);
}

void
KeepaliveControllerSuite::testZeroIntervalStillSendsTheFallbackPing()
{
    // An interval of 0 means "this side is not the listening side", which is
    // what OutboundConnectionManager passes: the connecting side relies on the
    // fallback idlePingTimeout instead, so the ping must still be sent.
    dqvn::KeepaliveController keepalive(0, kIdleTimeout, kPongTimeout);

    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow));       // baseline
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow + 89));
    CPPUNIT_ASSERT(keepalive.check_send_ping(kNow + kIdleTimeout) != 0);
}

void
KeepaliveControllerSuite::testNoSecondPingWhileAwaitingOne()
{
    dqvn::KeepaliveController keepalive(kIdleInterval, kIdleTimeout, kPongTimeout);

    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow));
    const uint64_t ping_id = keepalive.check_send_ping(kNow + kIdleInterval);
    CPPUNIT_ASSERT(ping_id != 0);

    // While the ping is unanswered no further ping is due, and no new id is
    // issued: the caller would have to send it with an id it never got.
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow + 120));
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow + 600));

    CPPUNIT_ASSERT(keepalive.on_pong_received(ping_id));
}

void
KeepaliveControllerSuite::testPongTimeoutAfterPingSent()
{
    dqvn::KeepaliveController keepalive(kIdleInterval, kIdleTimeout, kPongTimeout);

    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow));
    const int64_t sent_at = kNow + kIdleInterval;
    CPPUNIT_ASSERT(keepalive.check_send_ping(sent_at) != 0);

    CPPUNIT_ASSERT(!keepalive.is_pong_expired(sent_at + kPongTimeout - 1));
    CPPUNIT_ASSERT(keepalive.is_pong_expired(sent_at + kPongTimeout));
}

void
KeepaliveControllerSuite::testReceivedMessageRestartsTheIdleClock()
{
    dqvn::KeepaliveController keepalive(kIdleInterval, kIdleTimeout, kPongTimeout);

    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow));

    // A valid message one second before the ping would be due moves the
    // deadline to a full interval after it.
    const int64_t message_at = kNow + kIdleInterval - 1;
    keepalive.notify_received(message_at);
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(message_at + kIdleInterval - 1));
    CPPUNIT_ASSERT(keepalive.check_send_ping(message_at + kIdleInterval) != 0);
}

void
KeepaliveControllerSuite::testNeverIssuedPongIdIsReported()
{
    dqvn::KeepaliveController keepalive(kIdleInterval, kIdleTimeout, kPongTimeout);

    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow));
    const uint64_t ping_id = keepalive.check_send_ping(kNow + kIdleInterval);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), ping_id);   // ids start at 1 and count up

    // The owner calls notify_received() for every valid message, including the
    // pong itself, before it hands the id to on_pong_received(), so the id
    // check cannot depend on the awaiting-pong flag still being set.
    keepalive.notify_received(kNow + kIdleInterval + 1);
    CPPUNIT_ASSERT_MESSAGE("a pong id that was never issued must be reported as a mismatch",
                           !keepalive.on_pong_received(9999));

    // The pong that answers the ping is accepted.
    keepalive.notify_received(kNow + kIdleInterval + 2);
    CPPUNIT_ASSERT(keepalive.on_pong_received(ping_id));

    // Without the owner's notify_received() the bogus id must leave the wait
    // outstanding, so the pong timeout still applies to the real ping.
    dqvn::KeepaliveController direct(kIdleInterval, kIdleTimeout, kPongTimeout);
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), direct.check_send_ping(kNow));
    const int64_t sent_at = kNow + kIdleInterval;
    CPPUNIT_ASSERT(direct.check_send_ping(sent_at) != 0);
    CPPUNIT_ASSERT(!direct.on_pong_received(9999));
    CPPUNIT_ASSERT(!direct.is_pong_expired(sent_at + kPongTimeout - 1));
    CPPUNIT_ASSERT(direct.is_pong_expired(sent_at + kPongTimeout));
}

void
KeepaliveControllerSuite::testStalePongIdIsNotReported()
{
    // A pong can cross a message in flight: the wait for the first ping ends
    // as soon as any valid message arrives, and a second ping goes out before
    // the first pong reaches us.  That late pong is stale, not hostile, and
    // must not be reported as a mismatch, or a slow but healthy peer would be
    // closed.
    dqvn::KeepaliveController keepalive(1, 0, 10);

    CPPUNIT_ASSERT_EQUAL(uint64_t(0), keepalive.check_send_ping(kNow));
    const uint64_t first_ping = keepalive.check_send_ping(kNow + 1);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), first_ping);

    keepalive.notify_received(kNow + 2);
    const uint64_t second_ping = keepalive.check_send_ping(kNow + 3);
    CPPUNIT_ASSERT_EQUAL(uint64_t(2), second_ping);

    keepalive.notify_received(kNow + 4);
    CPPUNIT_ASSERT(keepalive.on_pong_received(first_ping));

    // The ping actually being waited on is still accepted as well.
    keepalive.notify_received(kNow + 5);
    CPPUNIT_ASSERT(keepalive.on_pong_received(second_ping));
}
