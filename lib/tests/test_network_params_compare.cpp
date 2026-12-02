// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// The year-by-year comparison of a peer nodeHello_v1's networkParams against
// the local network's (dqvn::compare_network_params).
//
// protocol.md ("Node Hello") is the reference.  A QSO's UTC year selects the
// hash profile that hashes it, so two nodes agree on a QSO's match hash only
// when they agree on the profile for that year, and each side's ratchet must
// cover its years contiguously.  Every year from 0 through the current UTC year
// must be covered identically by both sides; a difference there, or a hole in
// either ratchet, is ERR_NETWORK_MISMATCH (200).  Years after the current UTC
// year are the ratchet's not-yet-reached future: a year only one side covers is
// reported as a warning and the hello is still accepted.
//
// The comparison is shared by the listening node (node::PeerConnection) and the
// dialing side (dqvn::OutboundConnectionManager), so its tests drive it
// directly here; the two callers' wire behavior (error_v1 plus goodbye on a
// mismatch, a warn log for a coverage difference) is pinned by their own
// suites.  The payload's structural rules are in test_message_network_params.cpp.

#include <cstdint>
#include <string>
#include <vector>

#include "NetworkParams.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace
{

// The UTC year the tests treat as "now".  Fixed so the tests do not depend on
// the clock; the compare function takes it as a parameter for exactly this.
constexpr int kCurrentYear = 2026;

// Argon2id-shaped parameters; the comparison treats them as an opaque object,
// so the field names only have to look like the real ones.
nlohmann::json
argon_params(int iterations, const std::string& salt)
{
    return nlohmann::json{{"version", "1.3"}, {"iterations", iterations},
                          {"memory_mib", 512}, {"parallelism", 4},
                          {"salt", salt}};
}

nlohmann::json
profile(int first_year, int last_year, const std::string& algorithm,
        const nlohmann::json& params)
{
    return nlohmann::json{{"first_year", first_year},
                          {"last_year", last_year},
                          {"algorithm", algorithm},
                          {"params", params}};
}

// A networkParams object; the name and bucket geometry are the ones the
// comparison expects unless a test overrides them.
nlohmann::json
network(const std::vector<nlohmann::json>& profiles)
{
    return nlohmann::json{{"name", "test"},
                          {"bucketSize_min", 5},
                          {"numBuckets", 3},
                          {"hashProfiles", profiles}};
}

// The local network the tests compare against: one profile covering everything
// through 2026, then the 2027 ratchet step.
nlohmann::json
local_network()
{
    return network({profile(0, 2026, "argon2id", argon_params(2, "SALT_LTE_2026")),
                    profile(2027, 2027, "argon2id", argon_params(3, "SALT_EQ_2027"))});
}

} // namespace

class NetworkParamsCompareSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NetworkParamsCompareSuite);
    CPPUNIT_TEST(testIdenticalNetworkAccepted);
    CPPUNIT_TEST(testNameMismatchRejected);
    CPPUNIT_TEST(testBucketSizeMismatchRejected);
    CPPUNIT_TEST(testNumBucketsMismatchRejected);
    CPPUNIT_TEST(testPeerNarrowedPastCoverageRejected);
    CPPUNIT_TEST(testPeerMovedFirstYearForwardRejected);
    CPPUNIT_TEST(testPeerMissingCurrentYearRejected);
    CPPUNIT_TEST(testPeerCoverageGapRejected);
    CPPUNIT_TEST(testPeerCoverageOverlapRejected);
    CPPUNIT_TEST(testPeerInvertedYearRangeRejected);
    CPPUNIT_TEST(testPeerEmptyProfilesRejected);
    CPPUNIT_TEST(testFutureYearBothSidesCompared);
    CPPUNIT_TEST(testPeerAdditionalFutureYearsAccepted);
    CPPUNIT_TEST(testLocalAdditionalFutureYearsAccepted);
    CPPUNIT_TEST(testFutureYearBecomesMismatchOnceCurrent);
    CPPUNIT_TEST(testParamsComparedAsWholeObject);
    CPPUNIT_TEST(testPeerProvidesItsOwnSchema);
    CPPUNIT_TEST(testWarningFormatNamesYearAndProfile);
    CPPUNIT_TEST(testHugeClaimedYearBounded);
    CPPUNIT_TEST_SUITE_END();

public:
    void testIdenticalNetworkAccepted();
    void testNameMismatchRejected();
    void testBucketSizeMismatchRejected();
    void testNumBucketsMismatchRejected();
    void testPeerNarrowedPastCoverageRejected();
    void testPeerMovedFirstYearForwardRejected();
    void testPeerMissingCurrentYearRejected();
    void testPeerCoverageGapRejected();
    void testPeerCoverageOverlapRejected();
    void testPeerInvertedYearRangeRejected();
    void testPeerEmptyProfilesRejected();
    void testFutureYearBothSidesCompared();
    void testPeerAdditionalFutureYearsAccepted();
    void testLocalAdditionalFutureYearsAccepted();
    void testFutureYearBecomesMismatchOnceCurrent();
    void testParamsComparedAsWholeObject();
    void testPeerProvidesItsOwnSchema();
    void testWarningFormatNamesYearAndProfile();
    void testHugeClaimedYearBounded();
};

void
NetworkParamsCompareSuite::testIdenticalNetworkAccepted()
{
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), local_network(), kCurrentYear);
    CPPUNIT_ASSERT_MESSAGE(result.detail, result.compatible);
    CPPUNIT_ASSERT(result.warnings.empty());
}

void
NetworkParamsCompareSuite::testNameMismatchRejected()
{
    nlohmann::json peer = local_network();
    peer["name"] = "other";
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("network name mismatch") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("local=\"test\"") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("peer=\"other\"") != std::string::npos);
}

void
NetworkParamsCompareSuite::testBucketSizeMismatchRejected()
{
    nlohmann::json peer = local_network();
    peer["bucketSize_min"] = 10;
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("bucketSize_min mismatch") != std::string::npos);
}

void
NetworkParamsCompareSuite::testNumBucketsMismatchRejected()
{
    nlohmann::json peer = local_network();
    peer["numBuckets"] = 5;
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("numBuckets mismatch") != std::string::npos);
}

void
NetworkParamsCompareSuite::testPeerNarrowedPastCoverageRejected()
{
    // The peer dropped the years 2021-2026 from its ratchet.  A QSO from any of
    // those years can be submitted now, and the peer could not hash it, so this
    // is the failure the coverage rule exists for.
    const nlohmann::json peer =
        network({profile(0, 2020, "argon2id", argon_params(2, "SALT_LTE_2026"))});
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("hashProfile missing for year 2021") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("the peer has no profile") != std::string::npos);
}

void
NetworkParamsCompareSuite::testPeerMovedFirstYearForwardRejected()
{
    // The peer's first profile starts at 2025, so years 0-2024 are uncovered on
    // its side.  Moving first_year must not be a way to shrink coverage.
    const nlohmann::json peer =
        network({profile(2025, 2027, "argon2id", argon_params(2, "SALT_LTE_2026"))});
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("hashProfile missing for year 0") != std::string::npos);
}

void
NetworkParamsCompareSuite::testPeerMissingCurrentYearRejected()
{
    // A year covered by the local network only, at or before the current year,
    // is a mismatch even though it is the last year the ratchet has reached: a
    // QSO dated in that year can be submitted now, and the peer could not hash
    // it.
    const nlohmann::json peer =
        network({profile(0, 2025, "argon2id", argon_params(2, "SALT_LTE_2026"))});
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("hashProfile missing for year 2026") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("the peer has no profile") != std::string::npos);
}

void
NetworkParamsCompareSuite::testPeerCoverageGapRejected()
{
    // A hole inside the peer's own ratchet: 2028 is covered, 2027 is not.
    nlohmann::json peer = local_network();
    peer["hashProfiles"].push_back(
        profile(2029, 2030, "argon2id", argon_params(4, "SALT_EQ_2029")));
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("hashProfile coverage gap") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("peer has no profile for year 2028") != std::string::npos);
}

void
NetworkParamsCompareSuite::testPeerCoverageOverlapRejected()
{
    // Two peer profiles both cover 2027: the year would select one of them
    // arbitrarily, so the ratchet is not a function of the year.
    nlohmann::json peer = local_network();
    peer["hashProfiles"].push_back(
        profile(2027, 2028, "argon2id", argon_params(3, "SALT_EQ_2027")));
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("hashProfile coverage overlap") != std::string::npos);
}

void
NetworkParamsCompareSuite::testPeerInvertedYearRangeRejected()
{
    nlohmann::json peer = local_network();
    peer["hashProfiles"][0]["first_year"] = 2030;
    peer["hashProfiles"][0]["last_year"] = 2020;
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("inverted") != std::string::npos);
}

void
NetworkParamsCompareSuite::testPeerEmptyProfilesRejected()
{
    nlohmann::json peer = local_network();
    peer["hashProfiles"] = nlohmann::json::array();
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("hashProfiles is empty") != std::string::npos);
}

void
NetworkParamsCompareSuite::testFutureYearBothSidesCompared()
{
    // Both sides plan 2027, but the peer's 2027 step uses different parameters.
    // The ratchet has not been reached, yet the difference is still a mismatch:
    // the peer would hash a 2027 QSO differently.
    nlohmann::json peer = local_network();
    peer["hashProfiles"][1]["params"]["iterations"] = 9;
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("hashProfile params mismatch for year 2027")
                               != std::string::npos);

    // The same holds for a different algorithm.
    peer = local_network();
    peer["hashProfiles"][1]["algorithm"] = "sha256";
    const dqvn::NetworkParamsComparison algo_result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!algo_result.compatible);
    CPPUNIT_ASSERT_MESSAGE(algo_result.detail,
                           algo_result.detail.find("hashProfile algorithm mismatch for year 2027")
                               != std::string::npos);
}

void
NetworkParamsCompareSuite::testPeerAdditionalFutureYearsAccepted()
{
    // The peer ratchets further ahead than we have planned.  No QSO can carry a
    // date there yet, so the hello is accepted, but each extra year is logged.
    nlohmann::json peer = local_network();
    peer["hashProfiles"].push_back(
        profile(2028, 2028, "argon2id", argon_params(2, "SALT_EQ_2028")));
    peer["hashProfiles"].push_back(
        profile(2029, 2029, "argon2id", argon_params(3, "SALT_EQ_2029")));

    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT_MESSAGE(result.detail, result.compatible);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), result.warnings.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(2028), result.warnings[0].year);
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(2029), result.warnings[1].year);
    for (const dqvn::NetworkParamsWarning& warning : result.warnings) {
        CPPUNIT_ASSERT_MESSAGE("the local side is the one missing a profile",
                               warning.local_missing && !warning.peer_missing);
        CPPUNIT_ASSERT_MESSAGE(warning.format(),
                               warning.format().find("SALT_EQ_20") != std::string::npos);
    }
}

void
NetworkParamsCompareSuite::testLocalAdditionalFutureYearsAccepted()
{
    // We have planned a year the peer has not adopted yet.  It is not a
    // mismatch -- the peer simply cannot validate a QSO from that year until it
    // upgrades -- but the operator is told.
    nlohmann::json local = local_network();
    local["hashProfiles"].push_back(
        profile(2028, 2028, "argon2id", argon_params(2, "SALT_EQ_2028")));

    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local, local_network(), kCurrentYear);
    CPPUNIT_ASSERT_MESSAGE(result.detail, result.compatible);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), result.warnings.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(2028), result.warnings[0].year);
    CPPUNIT_ASSERT_MESSAGE("the peer is the one missing a profile",
                           result.warnings[0].peer_missing
                               && !result.warnings[0].local_missing);
}

void
NetworkParamsCompareSuite::testFutureYearBecomesMismatchOnceCurrent()
{
    // A single future year on one side only, checked against a current year
    // that has already moved past it: the same shape is a mismatch when the
    // year is not in the future (testPeerMissingCurrentYearRejected), because
    // the asymmetry only matters once a QSO can carry that date.
    nlohmann::json local = local_network();
    local["hashProfiles"].push_back(
        profile(2028, 2028, "argon2id", argon_params(2, "SALT_EQ_2028")));
    nlohmann::json peer = local_network();
    peer["hashProfiles"].push_back(
        profile(2028, 2028, "argon2id", argon_params(2, "SALT_EQ_2028")));

    // With the current year at 2028, the year both sides cover must match; a
    // peer that dropped it is refused.
    nlohmann::json narrowed = local_network();
    const dqvn::NetworkParamsComparison at_2028 =
        dqvn::compare_network_params(local, narrowed, 2028);
    CPPUNIT_ASSERT(!at_2028.compatible);
    CPPUNIT_ASSERT_MESSAGE(at_2028.detail,
                           at_2028.detail.find("hashProfile missing for year 2028")
                               != std::string::npos);

    // With the current year still at 2026, the same pair is accepted with a
    // warning.
    const dqvn::NetworkParamsComparison before_2028 =
        dqvn::compare_network_params(local, narrowed, kCurrentYear);
    CPPUNIT_ASSERT_MESSAGE(before_2028.detail, before_2028.compatible);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), before_2028.warnings.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(2028), before_2028.warnings[0].year);
}

void
NetworkParamsCompareSuite::testParamsComparedAsWholeObject()
{
    // The params object is compared in full, not field by field, so an extra
    // element that changes what a hash consumes is caught without naming any
    // algorithm's fields.
    nlohmann::json peer = local_network();
    peer["hashProfiles"][0]["params"]["extra"] = 1;
    dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("hashProfile params mismatch") != std::string::npos);

    // A renamed field is a different object too: there is no alias table that
    // would let a peer's spelling of memory_mib pass for ours.
    peer = local_network();
    peer["hashProfiles"][0]["params"].erase("memory_mib");
    peer["hashProfiles"][0]["params"]["mem_mib"] = 512;
    result = dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
}

void
NetworkParamsCompareSuite::testPeerProvidesItsOwnSchema()
{
    // The comparison does not know argon2id, so an algorithm whose parameters
    // have completely different names is compared just as well: same names and
    // values pass, different values do not.
    const nlohmann::json bcrypt_like =
        nlohmann::json{{"cost", 12}, {"rounds", 3}};
    const nlohmann::json local =
        network({profile(0, 2026, "bcrypt", bcrypt_like)});
    const nlohmann::json same =
        network({profile(0, 2026, "bcrypt", bcrypt_like)});

    dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local, same, kCurrentYear);
    CPPUNIT_ASSERT_MESSAGE(result.detail, result.compatible);

    nlohmann::json different = same;
    different["hashProfiles"][0]["params"]["cost"] = 13;
    result = dqvn::compare_network_params(local, different, kCurrentYear);
    CPPUNIT_ASSERT(!result.compatible);
    CPPUNIT_ASSERT_MESSAGE(result.detail,
                           result.detail.find("hashProfile params mismatch") != std::string::npos);
}

void
NetworkParamsCompareSuite::testWarningFormatNamesYearAndProfile()
{
    nlohmann::json peer = local_network();
    peer["hashProfiles"].push_back(
        profile(2028, 2028, "argon2id", argon_params(2, "SALT_EQ_2028")));
    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), result.warnings.size());

    const std::string line = result.warnings[0].format();
    CPPUNIT_ASSERT_MESSAGE(line, line.find("year 2028") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(line,
                           line.find("the local network has no profile") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(line, line.find("\"algorithm\":\"argon2id\"") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(line, line.find("SALT_EQ_2028") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(line, line.find('\n') == std::string::npos);
}

void
NetworkParamsCompareSuite::testHugeClaimedYearBounded()
{
    // A peer may claim a ratchet table reaching arbitrarily far into the
    // future.  The comparison must neither loop over those years nor write a
    // line for each: the warnings are capped and the remainder is summarized.
    nlohmann::json peer = local_network();
    peer["hashProfiles"].push_back(
        profile(2028, 2028, "argon2id", argon_params(2, "SALT_EQ_2028")));

    nlohmann::json huge;
    huge["first_year"] = 2029;
    // A uint64 that does not fit in int64: the payload validator accepts any
    // JSON integer, so the comparison must not throw on it.
    huge["last_year"] = 18446744073709551615ULL;
    huge["algorithm"] = "argon2id";
    huge["params"] = argon_params(2, "SALT_EQ_HUGE");
    peer["hashProfiles"].push_back(huge);

    const dqvn::NetworkParamsComparison result =
        dqvn::compare_network_params(local_network(), peer, kCurrentYear);
    CPPUNIT_ASSERT_MESSAGE(result.detail, result.compatible);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(33), result.warnings.size());

    // The first warnings are individual years; the last summarizes the rest.
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(2028), result.warnings[0].year);
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(1), result.warnings[0].count);
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(2029), result.warnings[1].year);
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(1), result.warnings[1].count);

    const dqvn::NetworkParamsWarning& summary = result.warnings.back();
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(2060), summary.year);
    CPPUNIT_ASSERT(summary.count > 1000000000000000000ULL);
    CPPUNIT_ASSERT_MESSAGE(summary.format(),
                           summary.format().find("years from 2060") != std::string::npos);
}

CPPUNIT_TEST_SUITE_REGISTRATION(NetworkParamsCompareSuite);
