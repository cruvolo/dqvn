// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the subscription request/response comparison
// (lib/include/Subscription.h).  The client makes this comparison when a
// subscribeResp_v1 arrives, because the response names no request it answers;
// gh issue #36 (T43) moved it out of the connection manager and into the
// client's own handler, and these are its tests.

#include "Subscription.h"

#include <cppunit/extensions/HelperMacros.h>

#include <initializer_list>
#include <string>
#include <vector>

namespace
{

std::vector<std::string>
patterns(std::initializer_list<const char*> items)
{
    std::vector<std::string> out;
    for (const char* item : items)
        out.push_back(item);
    return out;
}

void
assert_patterns(const std::vector<std::string>& actual,
                std::initializer_list<const char*> expected)
{
    CPPUNIT_ASSERT_EQUAL(expected.size(), actual.size());
    std::size_t i = 0;
    for (const char* item : expected) {
        CPPUNIT_ASSERT_EQUAL(std::string(item), actual[i]);
        ++i;
    }
}

} // namespace

class SubscriptionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SubscriptionSuite);
    CPPUNIT_TEST(testExactMatchHasNoExtraAndNoMissing);
    CPPUNIT_TEST(testUnrequestedConfirmedPatternIsExtra);
    CPPUNIT_TEST(testUnconfirmedRequestedPatternIsMissing);
    CPPUNIT_TEST(testPartialOverlapReportsBothSides);
    CPPUNIT_TEST(testRepeatedPatternsAreDeduplicated);
    CPPUNIT_TEST(testNoRequestOnRecordReportsConfirmedAsExtra);
    CPPUNIT_TEST(testEmptyResponseReportsEveryRequestedPattern);
    CPPUNIT_TEST(testJoinPatternsRendersTheList);
    CPPUNIT_TEST(testPatternMatching);
    CPPUNIT_TEST_SUITE_END();

public:
    void testExactMatchHasNoExtraAndNoMissing();
    void testUnrequestedConfirmedPatternIsExtra();
    void testUnconfirmedRequestedPatternIsMissing();
    void testPartialOverlapReportsBothSides();
    void testRepeatedPatternsAreDeduplicated();
    void testNoRequestOnRecordReportsConfirmedAsExtra();
    void testEmptyResponseReportsEveryRequestedPattern();
    void testJoinPatternsRendersTheList();
    void testPatternMatching();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SubscriptionSuite);

void
SubscriptionSuite::testExactMatchHasNoExtraAndNoMissing()
{
    // The honored subscription: every requested pattern is confirmed and
    // nothing else is.
    const dqvn::SubscriptionComparison result = dqvn::compare_subscriptions(
        patterns({"K2CR", "K2CR/*"}), patterns({"K2CR", "K2CR/*"}));

    CPPUNIT_ASSERT(result.extra.empty());
    CPPUNIT_ASSERT(result.missing.empty());
    assert_patterns(result.requested, {"K2CR", "K2CR/*"});
    assert_patterns(result.confirmed, {"K2CR", "K2CR/*"});
}

void
SubscriptionSuite::testUnrequestedConfirmedPatternIsExtra()
{
    // A pattern the peer says it subscribed us to that we never asked for is
    // reported as extra, and the rest of the request is honored.
    const dqvn::SubscriptionComparison result = dqvn::compare_subscriptions(
        patterns({"K2CR"}), patterns({"K2CR", "W1AW/*"}));

    assert_patterns(result.extra, {"W1AW/*"});
    CPPUNIT_ASSERT(result.missing.empty());
}

void
SubscriptionSuite::testUnconfirmedRequestedPatternIsMissing()
{
    // A requested pattern the peer did not confirm is reported as missing.
    const dqvn::SubscriptionComparison result = dqvn::compare_subscriptions(
        patterns({"K2CR", "K2CR/*"}), patterns({"K2CR"}));

    assert_patterns(result.missing, {"K2CR/*"});
    CPPUNIT_ASSERT(result.extra.empty());
}

void
SubscriptionSuite::testPartialOverlapReportsBothSides()
{
    const dqvn::SubscriptionComparison result = dqvn::compare_subscriptions(
        patterns({"K2CR", "K2CR/*"}), patterns({"K2CR", "W1AW"}));

    assert_patterns(result.extra, {"W1AW"});
    assert_patterns(result.missing, {"K2CR/*"});
}

void
SubscriptionSuite::testRepeatedPatternsAreDeduplicated()
{
    // The protocol carries lists, and a repeated pattern says nothing more than
    // one occurrence does, so neither a repeat on the wire nor a repeat within
    // one list may look like a partial subscription.
    const dqvn::SubscriptionComparison result = dqvn::compare_subscriptions(
        patterns({"K2CR", "K2CR", "K2CR/*"}), patterns({"K2CR/*", "K2CR", "K2CR"}));

    CPPUNIT_ASSERT(result.extra.empty());
    CPPUNIT_ASSERT(result.missing.empty());
    assert_patterns(result.requested, {"K2CR", "K2CR/*"});
    assert_patterns(result.confirmed, {"K2CR", "K2CR/*"});
}

void
SubscriptionSuite::testNoRequestOnRecordReportsConfirmedAsExtra()
{
    // A response can arrive with no request on record: nothing obliges the peer
    // to have answered one.  Every pattern it confirms is then unrequested, and
    // the caller reports that case in its own words.
    const dqvn::SubscriptionComparison result =
        dqvn::compare_subscriptions({}, patterns({"K2CR"}));

    CPPUNIT_ASSERT(result.requested.empty());
    assert_patterns(result.extra, {"K2CR"});
    CPPUNIT_ASSERT(result.missing.empty());
}

void
SubscriptionSuite::testEmptyResponseReportsEveryRequestedPattern()
{
    // A response that confirms nothing leaves every requested pattern missing.
    const dqvn::SubscriptionComparison result =
        dqvn::compare_subscriptions(patterns({"K2CR", "W1AW/*"}), {});

    CPPUNIT_ASSERT(result.confirmed.empty());
    CPPUNIT_ASSERT(result.extra.empty());
    assert_patterns(result.missing, {"K2CR", "W1AW/*"});
}

void
SubscriptionSuite::testJoinPatternsRendersTheList()
{
    // The log line's rendering of a pattern list: comma-separated, and "none"
    // rather than an empty string when there is nothing to name.
    CPPUNIT_ASSERT_EQUAL(std::string("none"), dqvn::join_patterns({}));
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR"), dqvn::join_patterns(patterns({"K2CR"})));
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR, K2CR/*, W1AW"),
                         dqvn::join_patterns(patterns({"K2CR", "K2CR/*", "W1AW"})));
}

void
SubscriptionSuite::testPatternMatching()
{
    CPPUNIT_ASSERT(dqvn::callsign_matches_pattern("K2CR", "K2CR"));
    CPPUNIT_ASSERT(!dqvn::callsign_matches_pattern("K2CR", "K2CR/7"));
    CPPUNIT_ASSERT(dqvn::callsign_matches_pattern("K2CR/*", "K2CR/7"));
    CPPUNIT_ASSERT(dqvn::callsign_matches_pattern("*/K1ABC", "KH6/K1ABC"));
    CPPUNIT_ASSERT(dqvn::callsign_matches_pattern("*/K1ABC/*", "KH6/K1ABC/M"));
    CPPUNIT_ASSERT(dqvn::callsign_matches_pattern("*/*", "KH6/K1ABC"));
    CPPUNIT_ASSERT(dqvn::callsign_matches_pattern("K2*", "K2CR"));
    CPPUNIT_ASSERT(dqvn::callsign_matches_pattern("*CR", "K2CR"));
    CPPUNIT_ASSERT(dqvn::callsign_matches_pattern("K*R", "K2CR"));
    CPPUNIT_ASSERT(dqvn::callsign_matches_pattern("K***R", "K2CR"));
    CPPUNIT_ASSERT(!dqvn::callsign_matches_pattern("K*Z", "K2CR"));
    CPPUNIT_ASSERT(!dqvn::callsign_matches_pattern("K2CR", "K2CRX"));
    CPPUNIT_ASSERT(!dqvn::callsign_matches_pattern("K2CR", "W1AW"));
    CPPUNIT_ASSERT(!dqvn::callsign_matches_pattern("", "K2CR"));
    CPPUNIT_ASSERT(!dqvn::callsign_matches_pattern("K2CR", ""));
    CPPUNIT_ASSERT(!dqvn::callsign_matches_pattern("K2CR/X", "K2CR"));
}
