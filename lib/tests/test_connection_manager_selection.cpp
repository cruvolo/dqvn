// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Choosing which peer to dial: the peer the caller named rather than one the
// manager's own selection would have preferred, the time-based eligibility
// rules PeerSelection applies, and the attempt bookkeeping that goes with
// them.

#include "test_connection_manager_common.h"

#include <map>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_ocm_test;

class OutboundPeerSelectionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundPeerSelectionSuite);
    CPPUNIT_TEST(testTargetPeerIsDialed);
    CPPUNIT_TEST(testTargetPeerOutOfRetriesIsNotDialed);
    CPPUNIT_TEST(testFailedAttemptClosesConnectionSlot);
    CPPUNIT_TEST(testPeerSelectionSkipsSelf);
    CPPUNIT_TEST(testPeerSelectionTimeGate);
    CPPUNIT_TEST(testPeerSelectionPicksLeastRecentlyAttempted);
    CPPUNIT_TEST(testCachePeerInBackoffNotDialed);
    CPPUNIT_TEST_SUITE_END();

public:
    void testTargetPeerIsDialed();
    void testTargetPeerOutOfRetriesIsNotDialed();
    void testFailedAttemptClosesConnectionSlot();
    void testPeerSelectionSkipsSelf();
    void testPeerSelectionTimeGate();
    void testPeerSelectionPicksLeastRecentlyAttempted();
    void testCachePeerInBackoffNotDialed();
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundPeerSelectionSuite);

// A manager told to dial a particular peer dials that peer, even when its own
// selection over the cache would have chosen a different one.  The caller has
// already filtered the cache -- peers that are connected, or out of retries --
// and records the connection against the peer it named, so the attempt has to
// go to that peer and not to whatever selection would prefer.
//
// Which peer was dialed is read back from the cache: every attempt records
// itself there, so the counts say where the dial went without needing a peer
// to answer it.
void
OutboundPeerSelectionSuite::testTargetPeerIsDialed()
{
    using namespace dqvn;

    ScratchPeerCache scratch("dqvn-ocm-target-test");

    // Both peers are ports nothing listens on: the attempt fails, but it still
    // records itself against the peer it was made to.
    const Peer target{boost::asio::ip::make_address("127.0.0.1"),
                      unused_loopback_port()};
    const Peer other{boost::asio::ip::make_address("127.0.0.1"),
                     unused_loopback_port()};
    scratch.cache().add("test", target);
    scratch.cache().add("test", other);

    // Give the target an attempt behind it: the cache-driven selection prefers
    // peers that have never been attempted, so left to itself it would pick
    // `other`.
    scratch.cache().record_attempt("test", target);

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    int handler_calls = 0;
    mgr->set_target_peer(target);
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-target-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket>,
                   std::string,
                   std::string) {
                   ++handler_calls;
               });

    io.run();

    const std::optional<PeerInfo> target_info = scratch.cache().peer_info("test", target);
    const std::optional<PeerInfo> other_info = scratch.cache().peer_info("test", other);
    CPPUNIT_ASSERT(target_info && other_info);
    CPPUNIT_ASSERT_MESSAGE("the dial went to the chosen peer",
                           target_info->connectAttemptCount == 2);
    CPPUNIT_ASSERT_MESSAGE("the peer the selection would have preferred was "
                           "never dialed",
                           other_info->connectAttemptCount == 0);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the exhausted attempt is reported once",
                                 1, handler_calls);

    mgr->stop();
}

// A target whose retries are used up is not dialed again: the manager reports
// the exhausted attempt through the handler, once, and stops -- the peer cache
// is not consulted for a replacement.
void
OutboundPeerSelectionSuite::testTargetPeerOutOfRetriesIsNotDialed()
{
    using namespace dqvn;

    // A port nothing listens on, so the one allowed attempt fails.
    ScratchPeerCache scratch("dqvn-ocm-target-retries-test");

    const Peer target{boost::asio::ip::make_address("127.0.0.1"),
                      unused_loopback_port()};
    scratch.cache().add("test", target);

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    int handler_calls = 0;
    std::string handler_error;
    mgr->set_target_peer(target);
    // maxRetries = 0: one attempt, no retries.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-target-retries-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   ++handler_calls;
                   CPPUNIT_ASSERT(socket == nullptr);
                   handler_error = std::move(error);
               });

    io.run();

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the handler runs exactly once", 1,
                                 handler_calls);
    CPPUNIT_ASSERT_MESSAGE("the exhausted attempt is reported: " + handler_error,
                           handler_error.find("no peers to try")
                               != std::string::npos);

    mgr->stop();
}

// An outbound attempt that never establishes must not leave its tracked slot
// stuck in `connecting` (or `hello_wait`).  Nothing else drives an outbound
// slot out of a transient state on failure -- the disconnect callback only
// fires for a connection that came up -- so a refused peer used to stay
// `connecting` in the diagnostics forever.  The slot must end `closed`.
void
OutboundPeerSelectionSuite::testFailedAttemptClosesConnectionSlot()
{
    using namespace dqvn;

    // A port nothing listens on, so the one allowed attempt is refused.
    ScratchPeerCache scratch("dqvn-ocm-close-on-fail-test");

    const Peer peer{boost::asio::ip::make_address("127.0.0.1"),
                    unused_loopback_port()};
    scratch.cache().add("test", peer);

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    int handler_calls = 0;
    std::string handler_error;
    mgr->set_target_peer(peer);
    // maxRetries = 0: one attempt, no retries.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-close-on-fail-test",
               nlohmann::json::object(),
               0, 1, 60, 10, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   ++handler_calls;
                   CPPUNIT_ASSERT(socket == nullptr);
                   handler_error = std::move(error);
               });

    io.run();

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the handler runs exactly once", 1,
                                 handler_calls);
    CPPUNIT_ASSERT_MESSAGE("the failed attempt is reported: " + handler_error,
                           handler_error.find("no peers to try")
                               != std::string::npos);

    // The refused peer's slot is closed, not left mid-handshake.
    CPPUNIT_ASSERT_EQUAL_MESSAGE("exactly one tracked connection",
                                 std::size_t(1), state.connections().size());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("a failed attempt is closed, not connecting",
                                 ConnectionState::closed,
                                 state.connections()[0].state);

    mgr->stop();
}

// PeerSelection never returns a peer marked self, whether it is the only
// candidate or competes with a real peer.
void
OutboundPeerSelectionSuite::testPeerSelectionSkipsSelf()
{
    using namespace dqvn;

    const Peer self_peer{boost::asio::ip::make_address("203.0.113.9"), 16230};
    const Peer real_peer{boost::asio::ip::make_address("203.0.113.10"), 16230};

    PeerInfo self_info;
    self_info.self = true;
    const PeerInfo real_info;

    std::map<Peer, PeerInfo> candidates;
    candidates[self_peer] = self_info;
    candidates[real_peer] = real_info;

    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    const auto pick = PeerSelection::select(candidates, now);
    CPPUNIT_ASSERT(pick.has_value());
    CPPUNIT_ASSERT_MESSAGE("the non-self peer is chosen",
                           pick->first == real_peer);

    // A cache holding only a self peer yields nothing to dial.
    std::map<Peer, PeerInfo> only_self;
    only_self[self_peer] = self_info;
    CPPUNIT_ASSERT(!PeerSelection::select(only_self, now).has_value());
}

// Eligibility is time-based: a peer that failed and is still serving its
// backoff is skipped, a peer whose nextRetryAt has elapsed is eligible again,
// and a never-attempted peer is always eligible and preferred.
void
OutboundPeerSelectionSuite::testPeerSelectionTimeGate()
{
    using namespace dqvn;

    const int64_t now = 1000000;
    const Peer never{boost::asio::ip::make_address("203.0.113.10"), 16230};
    const Peer backed{boost::asio::ip::make_address("203.0.113.11"), 16230};
    const Peer due{boost::asio::ip::make_address("203.0.113.12"), 16230};

    PeerInfo backed_info;
    backed_info.connectAttemptCount = 2;
    backed_info.lastAttempt = now - 5;
    backed_info.nextRetryAt = now + 100;

    PeerInfo due_info;
    due_info.connectAttemptCount = 1;
    due_info.lastAttempt = now - 50;
    due_info.nextRetryAt = now;

    std::map<Peer, PeerInfo> all;
    all[never] = PeerInfo{};
    all[backed] = backed_info;
    all[due] = due_info;

    // A never-attempted peer beats a due, previously-attempted one.
    const auto pick = PeerSelection::select(all, now);
    CPPUNIT_ASSERT(pick.has_value());
    CPPUNIT_ASSERT(pick->first == never);

    // Without it, the due peer is chosen and the backed-off one is skipped.
    std::map<Peer, PeerInfo> tried;
    tried[backed] = backed_info;
    tried[due] = due_info;
    const auto pick2 = PeerSelection::select(tried, now);
    CPPUNIT_ASSERT(pick2.has_value());
    CPPUNIT_ASSERT(pick2->first == due);

    // A moment earlier nothing is due, and earliest_retry_at reports when the
    // soonest one will be -- not "never".
    CPPUNIT_ASSERT(!PeerSelection::select(tried, now - 1).has_value());
    const std::optional<int64_t> earliest =
        PeerSelection::earliest_retry_at(tried, now - 1);
    CPPUNIT_ASSERT(earliest.has_value());
    CPPUNIT_ASSERT_EQUAL(now, *earliest);

    // A candidate that is already due contributes no future retry time.
    const std::optional<int64_t> earliest_all =
        PeerSelection::earliest_retry_at(all, now);
    CPPUNIT_ASSERT(earliest_all.has_value());
    CPPUNIT_ASSERT_EQUAL(now + 100, *earliest_all);

    // An empty candidate set has nothing due and no retry time.
    CPPUNIT_ASSERT(!PeerSelection::select({}, now).has_value());
    CPPUNIT_ASSERT(!PeerSelection::earliest_retry_at({}, now).has_value());
}

// Among peers whose backoff has elapsed, the least-recently-attempted is
// chosen, so attempts spread across the eligible set rather than hammering
// the most recent one.
void
OutboundPeerSelectionSuite::testPeerSelectionPicksLeastRecentlyAttempted()
{
    using namespace dqvn;

    const int64_t now = 2000000;
    const Peer older{boost::asio::ip::make_address("203.0.113.20"), 16230};
    const Peer newer{boost::asio::ip::make_address("203.0.113.21"), 16230};

    PeerInfo older_info;
    older_info.connectAttemptCount = 1;
    older_info.lastAttempt = now - 100;
    older_info.nextRetryAt = now - 90;
    PeerInfo newer_info;
    newer_info.connectAttemptCount = 1;
    newer_info.lastAttempt = now - 10;
    newer_info.nextRetryAt = now - 5;

    std::map<Peer, PeerInfo> candidates;
    candidates[newer] = newer_info;
    candidates[older] = older_info;

    const auto pick = PeerSelection::select(candidates, now);
    CPPUNIT_ASSERT(pick.has_value());
    CPPUNIT_ASSERT(pick->first == older);
}

// A cached peer that failed recently is in its backoff, so the manager does
// not dial it again immediately: with no other due peer it reports an
// exhausted pass through the handler and leaves the attempt count untouched.
// This is the "not yet due" behavior that replaced the old permanent
// per-peer retry limit.
void
OutboundPeerSelectionSuite::testCachePeerInBackoffNotDialed()
{
    using namespace dqvn;

    ScratchPeerCache scratch("dqvn-ocm-backoff-test");

    // A port nothing listens on: were the peer dialed, the attempt would fail
    // and be recorded.
    const Peer peer{boost::asio::ip::make_address("127.0.0.1"),
                    unused_loopback_port()};
    scratch.cache().add("test", peer);

    // Put the peer behind a fresh failure backoff (count 1, nextRetryAt in the
    // future) so no never-tried peer remains.
    scratch.cache().record_attempt("test", peer);
    const std::optional<PeerInfo> before = scratch.cache().peer_info("test", peer);
    CPPUNIT_ASSERT(before.has_value());
    CPPUNIT_ASSERT(before->connectAttemptCount == 1);

    ComponentState state = make_state("C_testclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(io, scratch.cache(), "test");

    int handler_calls = 0;
    std::string handler_error;
    // maxRetries = 0 -> one-attempt pass; the peer is skipped, so no dial.
    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-backoff-test",
               nlohmann::json::object(),
               0, 1, 60, 1, 0, 0, 0,
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                   std::string /*remote_id*/,
                   std::string error) {
                   ++handler_calls;
                   CPPUNIT_ASSERT(socket == nullptr);
                   handler_error = std::move(error);
               });

    io.run();

    CPPUNIT_ASSERT_EQUAL_MESSAGE("the handler runs exactly once", 1,
                                 handler_calls);
    CPPUNIT_ASSERT_MESSAGE("the pass reports nothing due: " + handler_error,
                           handler_error.find("no peers to try")
                               != std::string::npos);

    // The peer was not dialed: its attempt count is unchanged and it is still
    // waiting out its backoff.
    const std::optional<PeerInfo> after = scratch.cache().peer_info("test", peer);
    CPPUNIT_ASSERT(after.has_value());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the backed-off peer was not dialed",
                                 1, after->connectAttemptCount);
    CPPUNIT_ASSERT(after->nextRetryAt >= before->nextRetryAt);

    mgr->stop();
}
