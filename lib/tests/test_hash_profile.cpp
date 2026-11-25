// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::HashProfile: the difficulty-ratchet profiles from
// proposal.md (sourced from the default configuration's active network),
// date/timestamp lookup, overlap validation, and JSON serialization.

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "HashProfile.h"
#include "Config.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

using dqvn::HashProfile;

// Expected values for the default configuration's ratchet (the active
// network's hashProfiles), matching the difficulty ratchet in proposal.md
// ("Hash difficulty ratcheting").
struct ExpectedProfile
{
    const char* salt;
    int first_year;
    int last_year;
    int iterations;
    int memory_mib;
    int parallelism;
};

static const ExpectedProfile kExpectedRatchet[] = {
    {"SALT_LTE_2026_OsF28YVFuHHpraRI", 0, 2026, 2, 512, 4},
    {"SALT_EQ_2027_oc1TA4DMVWazMjFV", 2027, 2027, 3, 512, 4},
    {"SALT_EQ_2028_L4sLluSniFYSSCi3", 2028, 2028, 2, 768, 4},
    {"SALT_EQ_2029_P4AsLNAuKbyhAaRo", 2029, 2029, 3, 768, 4},
    {"SALT_EQ_2030_FxEqCGpc3s8BKx2B", 2030, 2030, 2, 1024, 4},
    {"SALT_EQ_2031_tHxq19Alg4dAS5aC", 2031, 2031, 3, 1024, 4},
};

// Builds a minimal profile for tests that craft their own profile sets.
static HashProfile
make_profile(const std::string& salt, int first_year, int last_year)
{
    HashProfile p;
    p.algorithm = "argon2id";
    p.version = "1.3";
    p.salt = salt;
    p.iterations = 2;
    p.memory_mib = 512;
    p.parallelism = 4;
    p.first_year = first_year;
    p.last_year = last_year;
    return p;
}

// The active network's hash profiles from the built-in default configuration,
// the source of the difficulty ratchet now that the standalone
// HashProfile::defaults()/save()/load() file API is gone.  A Config is
// constructed from a throwaway path so the shipped default document is used,
// never the operator's config home.  The path's parent is a per-call TempDir,
// because constructing a Config at a missing path writes the default document
// there: a fixed name would have two runs (or two users) overwrite each other.
static std::vector<HashProfile>
default_profiles()
{
    const dqvn_test::TempDir dir("dqvn-hashprofile-test-");
    const std::string path = (dir.path() / "config.jsonc").string();
    const dqvn::config::Config cfg(path);
    const std::optional<dqvn::config::Network> active =
        cfg.network_by_name(cfg.network());
    CPPUNIT_ASSERT(active.has_value());
    return active->hash_profiles;
}

class HashProfileSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashProfileSuite);
    CPPUNIT_TEST(testConfigDefaultRatchet);
    CPPUNIT_TEST(testGetForDate);
    CPPUNIT_TEST(testGetForDateOutOfRange);
    CPPUNIT_TEST(testGetForDateMalformed);
    CPPUNIT_TEST(testGetForTimestamp);
    CPPUNIT_TEST(testGetForTimestampOutOfRange);
    CPPUNIT_TEST(testGetForYearGap);
    CPPUNIT_TEST(testCheckNoOverlap);
    CPPUNIT_TEST(testJsonRoundTrip);
    CPPUNIT_TEST(testFromJsonInvalid);
    CPPUNIT_TEST_SUITE_END();

public:
    void testConfigDefaultRatchet();
    void testGetForDate();
    void testGetForDateOutOfRange();
    void testGetForDateMalformed();
    void testGetForTimestamp();
    void testGetForTimestampOutOfRange();
    void testGetForYearGap();
    void testCheckNoOverlap();
    void testJsonRoundTrip();
    void testFromJsonInvalid();
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashProfileSuite);

void
HashProfileSuite::testConfigDefaultRatchet()
{
    const std::vector<HashProfile> defs = default_profiles();
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(6), defs.size());
    for (size_t i = 0; i < defs.size(); ++i) {
        CPPUNIT_ASSERT_EQUAL(std::string("argon2id"), defs[i].algorithm);
        CPPUNIT_ASSERT_EQUAL(std::string("1.3"), defs[i].version);
        CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[i].salt), defs[i].salt);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].first_year, defs[i].first_year);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].last_year, defs[i].last_year);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].iterations, defs[i].iterations);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].memory_mib, defs[i].memory_mib);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].parallelism, defs[i].parallelism);
    }
}

void
HashProfileSuite::testGetForDate()
{
    const std::vector<HashProfile> defs = default_profiles();
    // The first profile has an open lower bound: any year <= 2026.
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_date("1900-01-01", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_date("2026-01-01", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_date("2026-12-31", defs).salt);
    // Year-only and datetime forms are accepted.
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_date("2026", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[1].salt), HashProfile::get_for_date("2027-12-31T23:59:59Z", defs).salt);
    // Each ratchet year selects its own profile.
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[1].salt), HashProfile::get_for_date("2027-01-01", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[1].salt), HashProfile::get_for_date("2027-05-14", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[2].salt), HashProfile::get_for_date("2028-06-30", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[3].salt), HashProfile::get_for_date("2029-03-15", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[4].salt), HashProfile::get_for_date("2030-10-10", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[5].salt), HashProfile::get_for_date("2031-01-01", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[5].salt), HashProfile::get_for_date("2031-12-31", defs).salt);
    // The rest of the parameters come along with the selected profile.
    const HashProfile p = HashProfile::get_for_date("2027-05-14", defs);
    CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[1].iterations, p.iterations);
    CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[1].memory_mib, p.memory_mib);
}

void
HashProfileSuite::testGetForDateOutOfRange()
{
    const std::vector<HashProfile> defs = default_profiles();
    // The ratchet table ends at 2031; later dates have no profile yet.
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2032-01-01", defs), std::out_of_range);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2032", defs), std::out_of_range);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2099-12-31", defs), std::out_of_range);
}

void
HashProfileSuite::testGetForDateMalformed()
{
    const std::vector<HashProfile> defs = default_profiles();
    // Too short to contain a year.
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("", defs), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("202", defs), std::invalid_argument);
    // The year must be four digits.
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("abc", defs), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("20a7-01-01", defs), std::invalid_argument);
    // Extended format requires '-' after the year; basic format is rejected.
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("20270514", defs), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2027/05/14", defs), std::invalid_argument);
}

void
HashProfileSuite::testGetForTimestamp()
{
    const std::vector<HashProfile> defs = default_profiles();
    // Timestamps are interpreted as UTC; the UTC year selects the profile.
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_timestamp(1767225600, defs).salt);  // 2026-01-01 00:00:00Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_timestamp(1798761599, defs).salt);  // 2026-12-31 23:59:59Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[1].salt), HashProfile::get_for_timestamp(1798761600, defs).salt);  // 2027-01-01 00:00:00Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[2].salt), HashProfile::get_for_timestamp(1830297600, defs).salt);  // 2028-01-01 00:00:00Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[5].salt), HashProfile::get_for_timestamp(1924992000, defs).salt);  // 2031-01-01 00:00:00Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[5].salt), HashProfile::get_for_timestamp(1956527999, defs).salt);  // 2031-12-31 23:59:59Z
}

void
HashProfileSuite::testGetForTimestampOutOfRange()
{
    const std::vector<HashProfile> defs = default_profiles();
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_timestamp(1956528000, defs), std::out_of_range);  // 2032-01-01 00:00:00Z
}

void
HashProfileSuite::testGetForYearGap()
{
    // A year covered by no profile is allowed (only overlaps are invalid);
    // looking up the missing year then throws.
    std::vector<HashProfile> gapped;
    gapped.push_back(make_profile("GAP_A", 2024, 2026));
    gapped.push_back(make_profile("GAP_B", 2028, 2028));
    CPPUNIT_ASSERT_EQUAL(std::string("GAP_A"), HashProfile::get_for_date("2025-06-01", gapped).salt);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2027-06-01", gapped), std::out_of_range);
}

void
HashProfileSuite::testCheckNoOverlap()
{
    // The default configuration's ratchet is non-overlapping: every year is
    // covered by exactly one profile, so the check must accept it.
    const std::vector<HashProfile> defaults = default_profiles();
    CPPUNIT_ASSERT_NO_THROW(HashProfile::check_no_overlap(defaults));

    // One range fully contained in another: A [2024,2027] and B [2026,2026].
    std::vector<HashProfile> nested;
    nested.push_back(make_profile("A", 2024, 2027));
    nested.push_back(make_profile("B", 2026, 2026));
    CPPUNIT_ASSERT_THROW(HashProfile::check_no_overlap(nested), std::invalid_argument);

    // Ranges sharing a single boundary year: [2024,2026] and [2026,2027].
    std::vector<HashProfile> boundary;
    boundary.push_back(make_profile("C", 2024, 2026));
    boundary.push_back(make_profile("D", 2026, 2027));
    CPPUNIT_ASSERT_THROW(HashProfile::check_no_overlap(boundary), std::invalid_argument);

    // Disjoint ranges, with a gap between them, are fine.
    std::vector<HashProfile> disjoint;
    disjoint.push_back(make_profile("E", 2024, 2025));
    disjoint.push_back(make_profile("F", 2027, 2028));
    CPPUNIT_ASSERT_NO_THROW(HashProfile::check_no_overlap(disjoint));
}

void
HashProfileSuite::testJsonRoundTrip()
{
    const std::vector<HashProfile> defs = default_profiles();
    const HashProfile p = defs[2];
    const nlohmann::json j = p.to_json();
    // Every parameter is serialized; relative_time (informational only, not an
    // Argon2 parameter) is not part of the format.
    CPPUNIT_ASSERT(j.contains("algorithm"));
    CPPUNIT_ASSERT(j.contains("version"));
    CPPUNIT_ASSERT(j.contains("salt"));
    CPPUNIT_ASSERT(j.contains("iterations"));
    CPPUNIT_ASSERT(j.contains("memory_mib"));
    CPPUNIT_ASSERT(j.contains("parallelism"));
    CPPUNIT_ASSERT(j.contains("first_year"));
    CPPUNIT_ASSERT(j.contains("last_year"));
    CPPUNIT_ASSERT(!j.contains("relative_time"));
    const HashProfile back = HashProfile::from_json(j);
    CPPUNIT_ASSERT_EQUAL(p.salt, back.salt);
    CPPUNIT_ASSERT_EQUAL(p.algorithm, back.algorithm);
    CPPUNIT_ASSERT_EQUAL(p.version, back.version);
    CPPUNIT_ASSERT_EQUAL(p.iterations, back.iterations);
    CPPUNIT_ASSERT_EQUAL(p.memory_mib, back.memory_mib);
    CPPUNIT_ASSERT_EQUAL(p.parallelism, back.parallelism);
    CPPUNIT_ASSERT_EQUAL(p.first_year, back.first_year);
    CPPUNIT_ASSERT_EQUAL(p.last_year, back.last_year);
}

void
HashProfileSuite::testFromJsonInvalid()
{
    const nlohmann::json base = {
        {"algorithm", "argon2id"}, {"version", "1.3"}, {"salt", "S"},
        {"iterations", 2}, {"memory_mib", 512}, {"parallelism", 4},
        {"first_year", 2026}, {"last_year", 2026},
    };
    // A missing required field surfaces as nlohmann::json::out_of_range
    // (from .at()); it derives from std::exception, not std::out_of_range.
    nlohmann::json missing = base;
    missing.erase("salt");
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(missing), nlohmann::json::out_of_range);
    // Empty algorithm.
    nlohmann::json bad_algo = base;
    bad_algo["algorithm"] = "";
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(bad_algo), std::invalid_argument);
    // Non-positive cost parameters.
    nlohmann::json bad_iter = base;
    bad_iter["iterations"] = 0;
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(bad_iter), std::invalid_argument);
    nlohmann::json bad_mem = base;
    bad_mem["memory_mib"] = -1;
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(bad_mem), std::invalid_argument);
    // Inverted year range.
    nlohmann::json bad_range = base;
    bad_range["first_year"] = 2030;
    bad_range["last_year"] = 2020;
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(bad_range), std::invalid_argument);
}
