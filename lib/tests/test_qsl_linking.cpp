// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for one-way QSO-to-QSL linking (docs/client-persistence.md
// section 5.1 and IP8; docs/m6-plan.md section 10, T59b): matching by
// unordered callsign pair, UTC date, per-call band/mode, satellite and exact
// awards against any stored QSO revision; multiple-QSO ambiguity; per-link
// supersession; advisory resubmit state and clearing; idempotent relinking;
// one-way invariants and reference resolution.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "Qsl.h"
#include "QslBuilder.h"
#include "QslLinker.h"
#include "QslRecordStore.h"
#include "Qso.h"
#include "QsoRecordStore.h"
#include "Timestamp.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>
#include <nlohmann/json.hpp>

namespace fs = std::filesystem;

namespace
{

std::string
read_text(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

struct QslSpec
{
    std::string qso_date = "2026-04-10";
    std::string sat;
    std::string call1 = "K1ABC";
    std::string band1 = "80m";
    std::string mode1 = "SSB";
    int64_t revision1 = 0;
    nlohmann::json awards1 = {{"usState", "CT"}};
    std::string call2 = "W2DEF";
    std::string band2 = "80m";
    std::string mode2 = "SSB";
    int64_t revision2 = 0;
    nlohmann::json awards2 = {{"usState", "NY"}};
};

dqvn::QslBody
make_qsl(
    const QslSpec& spec)
{
    dqvn::QslBody qsl;
    qsl.qsoDateUtc = spec.qso_date;
    if (!spec.sat.empty())
        qsl.sat = spec.sat;
    qsl.crossBand = spec.band1 != spec.band2;
    qsl.crossMode = spec.mode1 != spec.mode2;
    qsl.call1.callsign = spec.call1;
    qsl.call1.band = spec.band1;
    qsl.call1.mode = spec.mode1;
    qsl.call1.revision = spec.revision1;
    qsl.call1.awards = spec.awards1;
    qsl.call2.callsign = spec.call2;
    qsl.call2.band = spec.band2;
    qsl.call2.mode = spec.mode2;
    qsl.call2.revision = spec.revision2;
    qsl.call2.awards = spec.awards2;
    return qsl;
}

dqvn::QslRecord
make_qsl_record(
    const dqvn::QslBody& body,
    const std::vector<dqvn::QslAdvisory>& advisories = {})
{
    dqvn::QslRecord record;
    record.recordVersion = dqvn::QslRecord::kCurrentRecordVersion;
    record.qslRecordId = dqvn::qsl_record_id(body).hex;
    record.qsl = body;
    record.rawQsl = dqvn::canonical_qsl_bytes(body);
    record.firstSeenAt = 100;
    record.updatedAt = 100;
    for (const dqvn::QslAdvisory& advisory : advisories) {
        dqvn::QslAdvisoryRecord advisory_record;
        advisory_record.advisory = advisory;
        record.advisories.push_back(advisory_record);
    }
    return record;
}

dqvn::SubmissionRevision
make_revision(
    int revision,
    const nlohmann::json& awards)
{
    dqvn::SubmissionRevision rev;
    rev.revision = revision;
    rev.awards = awards;
    rev.callsignSigningKeyFingerprint = "fp-linking-test";
    rev.submittedAt = 100;
    rev.lastSubmittedAt = 100;
    dqvn::SubmissionFrame frame;
    frame.payload = "payload";
    frame.keypart = "keypart";
    frame.signature = "signature";
    rev.frames.push_back(frame);
    return rev;
}

dqvn::QsoRecord
make_qso_record(
    const std::string& my_call,
    const std::string& their_call,
    const std::string& timestamp,
    const std::vector<std::pair<int, nlohmann::json>>& revisions,
    const std::string& band = "80m",
    const std::string& mode = "SSB",
    const std::string& their_band = std::string(),
    const std::string& their_mode = std::string(),
    const std::string& sat = std::string())
{
    const int64_t epoch = dqvn::Timestamp::parse_iso(timestamp);
    dqvn::Qso qso(my_call, their_call, band, mode, epoch);
    if (!their_band.empty())
        qso.set_their_band(their_band);
    if (!their_mode.empty())
        qso.set_their_mode(their_mode);
    if (!sat.empty())
        qso.set_sat(sat);
    qso.normalize();

    dqvn::QsoRecord record;
    record.recordVersion = dqvn::QsoRecord::kCurrentRecordVersion;
    record.qso = dqvn::qso_identifier_from_qso(qso, "test");
    record.qsoRecordId = dqvn::qso_record_id(record.qso);
    record.createdAt = 100;
    record.updatedAt = 100;

    dqvn::SubmissionBucket bucket;
    bucket.bucketTimestamp = (epoch / 300) * 300;
    bucket.matchHash = "hash-" + record.qsoRecordId.substr(0, 8);
    record.buckets.push_back(bucket);

    for (const auto& entry : revisions) {
        dqvn::SubmissionRevision rev = make_revision(entry.first, entry.second);
        rev.frames[0].bucketTimestamp = bucket.bucketTimestamp;
        rev.frames[0].matchHash = bucket.matchHash;
        record.revisions.push_back(rev);
    }
    return record;
}

dqvn::QslAdvisory
make_advisory(
    const std::string& reason,
    const std::vector<std::string>& callsigns,
    const std::vector<int64_t>& revisions)
{
    dqvn::QslAdvisory advisory;
    advisory.reason = reason;
    advisory.resubmit = callsigns;
    advisory.revision = revisions;
    return advisory;
}

bool
has_qsl_ref(
    const dqvn::QsoRecord& record,
    const std::string& qsl_id,
    dqvn::QslRef& found)
{
    for (const dqvn::QslRef& ref : record.qslRefs) {
        if (ref.qslRecordId == qsl_id) {
            found = ref;
            return true;
        }
    }
    return false;
}

} // namespace

class QslLinkingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslLinkingSuite);
    CPPUNIT_TEST(testMatchesAgainstAnyRevisionAndAwards);
    CPPUNIT_TEST(testLinkSingleQsoAndOneWayInvariant);
    CPPUNIT_TEST(testQslBeforeQsoAndNoMatch);
    CPPUNIT_TEST(testAmbiguityAndAwardsSelectivity);
    CPPUNIT_TEST(testSupersessionPerLink);
    CPPUNIT_TEST(testSupersessionOnlyApplicableLinks);
    CPPUNIT_TEST(testEqualRevisionsRemainProvisional);
    CPPUNIT_TEST(testAdvisoryResubmitStateAndClear);
    CPPUNIT_TEST(testAdvisoryIgnoresUnknownReasonAndOtherCall);
    CPPUNIT_TEST(testRelinkAllIdempotentAndResolution);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testMatchesAgainstAnyRevisionAndAwards();
    void testLinkSingleQsoAndOneWayInvariant();
    void testQslBeforeQsoAndNoMatch();
    void testAmbiguityAndAwardsSelectivity();
    void testSupersessionPerLink();
    void testSupersessionOnlyApplicableLinks();
    void testEqualRevisionsRemainProvisional();
    void testAdvisoryResubmitStateAndClear();
    void testAdvisoryIgnoresUnknownReasonAndOtherCall();
    void testRelinkAllIdempotentAndResolution();

private:
    std::unique_ptr<dqvn_test::TempDir> dir_;

    fs::path root() const
    {
        return dir_->path();
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslLinkingSuite);

void
QslLinkingSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-qsl-linking-test-");
}

void
QslLinkingSuite::tearDown()
{
    dir_.reset();
}

void
QslLinkingSuite::testMatchesAgainstAnyRevisionAndAwards()
{
    const dqvn::QslBody same_band = make_qsl(QslSpec());

    dqvn::QsoRecord qso = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}});
    CPPUNIT_ASSERT(dqvn::qsl_matches_qso(same_band, qso));

    // The reversed orientation matches the other call's awards.
    dqvn::QsoRecord reversed = make_qso_record(
        "W2DEF", "K1ABC", "2026-04-10T12:01:00Z", {{0, {{"usState", "NY"}}}});
    CPPUNIT_ASSERT(dqvn::qsl_matches_qso(same_band, reversed));

    // Awards must equal the QSL side's awards exactly.
    dqvn::QsoRecord wrong_awards = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "MA"}}}});
    CPPUNIT_ASSERT(!dqvn::qsl_matches_qso(same_band, wrong_awards));

    // Date, band, mode and satellite must agree.
    dqvn::QsoRecord wrong_date = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-11T12:01:00Z", {{0, {{"usState", "CT"}}}});
    CPPUNIT_ASSERT(!dqvn::qsl_matches_qso(same_band, wrong_date));
    dqvn::QsoRecord wrong_band = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}},
        "40m");
    CPPUNIT_ASSERT(!dqvn::qsl_matches_qso(same_band, wrong_band));
    dqvn::QsoRecord wrong_mode = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}},
        "80m", "CW");
    CPPUNIT_ASSERT(!dqvn::qsl_matches_qso(same_band, wrong_mode));
    dqvn::QsoRecord wrong_sat = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}},
        "80m", "SSB", "", "", "AO91");
    CPPUNIT_ASSERT(!dqvn::qsl_matches_qso(same_band, wrong_sat));

    // Any stored revision's awards can match.
    dqvn::QsoRecord multi_revision = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "MA"}}}});
    multi_revision.revisions.push_back(
        make_revision(1, {{"usState", "CT"}}));
    multi_revision.revisions.back().frames[0].bucketTimestamp =
        multi_revision.buckets[0].bucketTimestamp;
    multi_revision.revisions.back().frames[0].matchHash =
        multi_revision.buckets[0].matchHash;
    CPPUNIT_ASSERT(dqvn::qsl_matches_qso(same_band, multi_revision));

    // Cross-band, cross-mode and satellite fields compare by sorted call.
    QslSpec sat_spec;
    sat_spec.band1 = "2m";
    sat_spec.band2 = "70cm";
    sat_spec.mode1 = "SSB";
    sat_spec.mode2 = "FM";
    sat_spec.sat = "AO91";
    const dqvn::QslBody satellite = make_qsl(sat_spec);
    dqvn::QsoRecord sat_qso = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}},
        "2m", "SSB", "70cm", "FM", "AO91");
    CPPUNIT_ASSERT(dqvn::qsl_matches_qso(satellite, sat_qso));
    dqvn::QsoRecord no_sat = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}},
        "2m", "SSB", "70cm", "FM");
    CPPUNIT_ASSERT(!dqvn::qsl_matches_qso(satellite, no_sat));
    dqvn::QsoRecord wrong_cross_band = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}},
        "2m", "SSB", "2m", "FM", "AO91");
    CPPUNIT_ASSERT(!dqvn::qsl_matches_qso(satellite, wrong_cross_band));
}

void
QslLinkingSuite::testLinkSingleQsoAndOneWayInvariant()
{
    dqvn::QsoRecordStore qso_store((root() / "qsos").string());
    dqvn::QslRecordStore qsl_store((root() / "qsls").string());
    dqvn::QslLinker linker(qso_store, qsl_store);

    const dqvn::QsoRecord qso = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}});
    qso_store.create(qso);
    const dqvn::QslBody body = make_qsl(QslSpec());
    const dqvn::QslRecord qsl_record = make_qsl_record(body);
    qsl_store.create(qsl_record);
    const std::string qsl_id = qsl_record.qslRecordId;
    const std::string qsl_path = qsl_store.path_for(qsl_id);
    const std::string qsl_before = read_text(qsl_path);

    const dqvn::QslLinkReport report = linker.link_qsl(qsl_id, 500);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), report.matched_qso_record_ids.size());
    CPPUNIT_ASSERT_EQUAL(qso.qsoRecordId, report.matched_qso_record_ids[0]);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), report.refs_added);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), report.refs_updated);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), report.resubmit_states_set);

    const std::optional<dqvn::QsoRecord> linked = qso_store.load(qso.qsoRecordId);
    CPPUNIT_ASSERT(linked.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), linked->qslRefs.size());
    const dqvn::QslRef& ref = linked->qslRefs[0];
    CPPUNIT_ASSERT_EQUAL(qsl_id, ref.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(int64_t(500), ref.recordedAt);
    CPPUNIT_ASSERT(!ref.ambiguous);
    CPPUNIT_ASSERT(!ref.superseded);
    CPPUNIT_ASSERT(!linked->revisionNeeded.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(500), linked->updatedAt);

    // The QSL store is never written by linking and holds no reverse fields.
    CPPUNIT_ASSERT_EQUAL(qsl_before, read_text(qsl_path));
    CPPUNIT_ASSERT(qsl_before.find("qsoRecordId") == std::string::npos);
    CPPUNIT_ASSERT(qsl_before.find("qslRefs") == std::string::npos);
    CPPUNIT_ASSERT(qsl_before.find("superseded") == std::string::npos);

    // Relinking the same QSL is idempotent: no new ref, no updatedAt change.
    const dqvn::QslLinkReport again = linker.link_qsl(qsl_id, 600);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), again.matched_qso_record_ids.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), again.refs_added);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), again.refs_updated);
    const dqvn::QsoRecord unchanged = *qso_store.load(qso.qsoRecordId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), unchanged.qslRefs.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(500), unchanged.updatedAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(500), unchanged.qslRefs[0].recordedAt);
}

void
QslLinkingSuite::testQslBeforeQsoAndNoMatch()
{
    dqvn::QsoRecordStore qso_store((root() / "qsos").string());
    dqvn::QslRecordStore qsl_store((root() / "qsls").string());
    dqvn::QslLinker linker(qso_store, qsl_store);

    const dqvn::QslBody body = make_qsl(QslSpec());
    const dqvn::QslRecord qsl_record = make_qsl_record(body);
    qsl_store.create(qsl_record);

    // No matching QSO: linking leaves the QSL unlinked and writes nothing.
    const dqvn::QslLinkReport no_match = linker.link_qsl(qsl_record.qslRecordId, 100);
    CPPUNIT_ASSERT(no_match.matched_qso_record_ids.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), no_match.refs_added);
    CPPUNIT_ASSERT(!fs::exists(root() / "qsos"));

    // When the matching QSO is created later, link_qso adds the reference.
    const dqvn::QsoRecord qso = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}});
    qso_store.create(qso);
    const dqvn::QslLinkReport linked = linker.link_qso(qso.qsoRecordId, 200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), linked.matched_qso_record_ids.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), linked.refs_added);

    const dqvn::QsoRecord loaded = *qso_store.load(qso.qsoRecordId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), loaded.qslRefs.size());
    CPPUNIT_ASSERT_EQUAL(qsl_record.qslRecordId, loaded.qslRefs[0].qslRecordId);
    CPPUNIT_ASSERT(!loaded.qslRefs[0].ambiguous);

    // A stored QSL with different awards is not linked.
    dqvn::QsoRecord other_qso = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T13:01:00Z", {{0, {{"usState", "MA"}}}});
    qso_store.create(other_qso);
    const dqvn::QslLinkReport other = linker.link_qso(other_qso.qsoRecordId, 300);
    CPPUNIT_ASSERT(other.matched_qso_record_ids.empty());
    CPPUNIT_ASSERT(qso_store.load(other_qso.qsoRecordId)->qslRefs.empty());
}

void
QslLinkingSuite::testAmbiguityAndAwardsSelectivity()
{
    dqvn::QsoRecordStore qso_store((root() / "qsos").string());
    dqvn::QslRecordStore qsl_store((root() / "qsls").string());
    dqvn::QslLinker linker(qso_store, qsl_store);

    // Two identical-pair QSOs on the same date with the same awards: a QSL
    // whose awards match both applies to both and is ambiguous on each.
    const dqvn::QsoRecord qso_a = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}});
    const dqvn::QsoRecord qso_b = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:02:00Z", {{0, {{"usState", "CT"}}}});
    qso_store.create(qso_a);
    qso_store.create(qso_b);

    const dqvn::QslBody both_body = make_qsl(QslSpec());
    const dqvn::QslRecord both = make_qsl_record(both_body);
    qsl_store.create(both);

    const dqvn::QslLinkReport report =
        linker.link_qsl(both.qslRecordId, 400);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), report.matched_qso_record_ids.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), report.refs_added);
    for (const std::string& id : {qso_a.qsoRecordId, qso_b.qsoRecordId}) {
        const dqvn::QsoRecord loaded = *qso_store.load(id);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), loaded.qslRefs.size());
        CPPUNIT_ASSERT(loaded.qslRefs[0].ambiguous);
        CPPUNIT_ASSERT(!loaded.qslRefs[0].superseded);
    }

    // A QSL whose awards match only one QSO's stored revision links only to
    // that QSO and is unambiguous.
    const dqvn::QsoRecord qso_c = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:03:00Z",
        {{0, {{"usState", "CT"}}}, {1, {{"usState", "MA"}}}});
    qso_store.create(qso_c);
    QslSpec ma_spec;
    ma_spec.awards1 = {{"usState", "MA"}};
    const dqvn::QslBody ma_body = make_qsl(ma_spec);
    const dqvn::QslRecord ma = make_qsl_record(ma_body);
    qsl_store.create(ma);
    const dqvn::QslLinkReport ma_report =
        linker.link_qsl(ma.qslRecordId, 500);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), ma_report.matched_qso_record_ids.size());
    CPPUNIT_ASSERT_EQUAL(qso_c.qsoRecordId, ma_report.matched_qso_record_ids[0]);
    const dqvn::QsoRecord c_loaded = *qso_store.load(qso_c.qsoRecordId);
    dqvn::QslRef ref;
    CPPUNIT_ASSERT(has_qsl_ref(c_loaded, ma.qslRecordId, ref));
    CPPUNIT_ASSERT(!ref.ambiguous);
    CPPUNIT_ASSERT(!has_qsl_ref(*qso_store.load(qso_a.qsoRecordId),
                                ma.qslRecordId, ref));
    CPPUNIT_ASSERT(!has_qsl_ref(*qso_store.load(qso_b.qsoRecordId),
                                ma.qslRecordId, ref));

    // A QSL whose awards match no stored revision adds no link.
    QslSpec none_spec;
    none_spec.awards1 = {{"usState", "TX"}};
    const dqvn::QslRecord none = make_qsl_record(make_qsl(none_spec));
    qsl_store.create(none);
    CPPUNIT_ASSERT(linker.link_qsl(none.qslRecordId, 600)
                       .matched_qso_record_ids.empty());
}

void
QslLinkingSuite::testSupersessionPerLink()
{
    dqvn::QsoRecordStore qso_store((root() / "qsos").string());
    dqvn::QslRecordStore qsl_store((root() / "qsls").string());
    dqvn::QslLinker linker(qso_store, qsl_store);

    const dqvn::QsoRecord qso_a = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}});
    const dqvn::QsoRecord qso_b = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:02:00Z", {{0, {{"usState", "CT"}}}});
    qso_store.create(qso_a);
    qso_store.create(qso_b);

    const dqvn::QslRecord old_qsl = make_qsl_record(make_qsl(QslSpec()));
    qsl_store.create(old_qsl);
    linker.link_qsl(old_qsl.qslRecordId, 100);

    // A higher revision on one side still matching both QSOs supersedes both
    // old links, while both QSL records remain stored.
    QslSpec rev_spec;
    rev_spec.revision1 = 1;
    const dqvn::QslRecord new_qsl = make_qsl_record(make_qsl(rev_spec));
    qsl_store.create(new_qsl);
    const dqvn::QslLinkReport report =
        linker.link_qsl(new_qsl.qslRecordId, 200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), report.matched_qso_record_ids.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), report.refs_superseded);
    for (const std::string& id : {qso_a.qsoRecordId, qso_b.qsoRecordId}) {
        const dqvn::QsoRecord loaded = *qso_store.load(id);
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), loaded.qslRefs.size());
        dqvn::QslRef old_ref;
        dqvn::QslRef new_ref;
        CPPUNIT_ASSERT(has_qsl_ref(loaded, old_qsl.qslRecordId, old_ref));
        CPPUNIT_ASSERT(has_qsl_ref(loaded, new_qsl.qslRecordId, new_ref));
        CPPUNIT_ASSERT(old_ref.superseded);
        CPPUNIT_ASSERT(!new_ref.superseded);
    }
    CPPUNIT_ASSERT(qsl_store.exists(old_qsl.qslRecordId));
    CPPUNIT_ASSERT(qsl_store.exists(new_qsl.qslRecordId));
}

void
QslLinkingSuite::testSupersessionOnlyApplicableLinks()
{
    dqvn::QsoRecordStore qso_store((root() / "qsos").string());
    dqvn::QslRecordStore qsl_store((root() / "qsls").string());
    dqvn::QslLinker linker(qso_store, qsl_store);

    // QSO A has a MA revision, QSO B only CT; both share the old QSL.
    const dqvn::QsoRecord qso_a = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z",
        {{0, {{"usState", "CT"}}}, {1, {{"usState", "MA"}}}});
    const dqvn::QsoRecord qso_b = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:02:00Z", {{0, {{"usState", "CT"}}}});
    qso_store.create(qso_a);
    qso_store.create(qso_b);

    const dqvn::QslRecord old_qsl = make_qsl_record(make_qsl(QslSpec()));
    qsl_store.create(old_qsl);
    linker.link_qsl(old_qsl.qslRecordId, 100);

    QslSpec new_spec;
    new_spec.revision1 = 1;
    new_spec.awards1 = {{"usState", "MA"}};
    const dqvn::QslRecord new_qsl = make_qsl_record(make_qsl(new_spec));
    qsl_store.create(new_qsl);
    const dqvn::QslLinkReport report =
        linker.link_qsl(new_qsl.qslRecordId, 200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), report.matched_qso_record_ids.size());
    CPPUNIT_ASSERT_EQUAL(qso_a.qsoRecordId, report.matched_qso_record_ids[0]);

    // QSO A's old link is superseded and it gains the new link.
    const dqvn::QsoRecord a_loaded = *qso_store.load(qso_a.qsoRecordId);
    dqvn::QslRef a_old;
    dqvn::QslRef a_new;
    CPPUNIT_ASSERT(has_qsl_ref(a_loaded, old_qsl.qslRecordId, a_old));
    CPPUNIT_ASSERT(has_qsl_ref(a_loaded, new_qsl.qslRecordId, a_new));
    CPPUNIT_ASSERT(a_old.superseded);
    CPPUNIT_ASSERT(!a_new.superseded);

    // QSO B keeps its old QSL link, not superseded and with no new link.
    const dqvn::QsoRecord b_loaded = *qso_store.load(qso_b.qsoRecordId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), b_loaded.qslRefs.size());
    dqvn::QslRef b_old;
    CPPUNIT_ASSERT(has_qsl_ref(b_loaded, old_qsl.qslRecordId, b_old));
    CPPUNIT_ASSERT(!b_old.superseded);
    dqvn::QslRef unused;
    CPPUNIT_ASSERT(!has_qsl_ref(b_loaded, new_qsl.qslRecordId, unused));
    CPPUNIT_ASSERT(qsl_store.exists(old_qsl.qslRecordId));
}

void
QslLinkingSuite::testEqualRevisionsRemainProvisional()
{
    dqvn::QsoRecordStore qso_store((root() / "qsos").string());
    dqvn::QslRecordStore qsl_store((root() / "qsls").string());
    dqvn::QslLinker linker(qso_store, qsl_store);

    // The QSO has two revisions; both QSLs share equal per-side revisions but
    // differ in awards, as a conflict selection change can produce.
    const dqvn::QsoRecord qso = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z",
        {{0, {{"usState", "CT"}}}, {1, {{"usState", "MA"}}}});
    qso_store.create(qso);

    const dqvn::QslRecord qsl_a = make_qsl_record(make_qsl(QslSpec()));
    QslSpec ma_spec;
    ma_spec.awards1 = {{"usState", "MA"}};
    const dqvn::QslRecord qsl_b = make_qsl_record(make_qsl(ma_spec));
    qsl_store.create(qsl_a);
    qsl_store.create(qsl_b);

    linker.link_qsl(qsl_a.qslRecordId, 100);
    linker.link_qsl(qsl_b.qslRecordId, 200);

    const dqvn::QsoRecord loaded = *qso_store.load(qso.qsoRecordId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), loaded.qslRefs.size());
    for (const dqvn::QslRef& ref : loaded.qslRefs)
        CPPUNIT_ASSERT(!ref.superseded);

    // Equal per-side revisions never supersede even across contacts with
    // different awards; the pure helper agrees.
    CPPUNIT_ASSERT(!dqvn::qsl_supersedes(qsl_a.qsl, qsl_b.qsl));
    CPPUNIT_ASSERT(!dqvn::qsl_supersedes(qsl_b.qsl, qsl_a.qsl));
}

void
QslLinkingSuite::testAdvisoryResubmitStateAndClear()
{
    dqvn::QsoRecordStore qso_store((root() / "qsos").string());
    dqvn::QslRecordStore qsl_store((root() / "qsls").string());
    dqvn::QslLinker linker(qso_store, qsl_store);

    const dqvn::QsoRecord qso = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}});
    qso_store.create(qso);

    const dqvn::QslAdvisory conflict = make_advisory(
        "revision_conflict", {"K1ABC"}, {0});
    const dqvn::QslRecord conflict_qsl =
        make_qsl_record(make_qsl(QslSpec()), {conflict});
    qsl_store.create(conflict_qsl);

    const dqvn::QslLinkReport report =
        linker.link_qsl(conflict_qsl.qslRecordId, 100);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), report.resubmit_states_set);
    dqvn::QsoRecord loaded = *qso_store.load(qso.qsoRecordId);
    CPPUNIT_ASSERT(loaded.revisionNeeded.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(1), *loaded.revisionNeeded);
    CPPUNIT_ASSERT(loaded.to_json().at("revisionNeeded").get<int64_t>() == 1);

    // A higher-revision QSL matching the same QSO supersedes the advisory
    // link and clears the revision requirement.
    QslSpec rev1_spec;
    rev1_spec.revision1 = 1;
    const dqvn::QslRecord rev1 = make_qsl_record(make_qsl(rev1_spec));
    qsl_store.create(rev1);
    const dqvn::QslLinkReport clear_report =
        linker.link_qsl(rev1.qslRecordId, 200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), clear_report.resubmit_states_cleared);
    loaded = *qso_store.load(qso.qsoRecordId);
    CPPUNIT_ASSERT(!loaded.revisionNeeded.has_value());
    CPPUNIT_ASSERT(!loaded.to_json().contains("revisionNeeded"));
    dqvn::QslRef conflict_ref;
    CPPUNIT_ASSERT(has_qsl_ref(loaded, conflict_qsl.qslRecordId, conflict_ref));
    CPPUNIT_ASSERT(conflict_ref.superseded);

    // An advisory at a higher revision names its own revision and requires
    // the next one.
    QslSpec rev2_spec;
    rev2_spec.revision1 = 2;
    const dqvn::QslAdvisory conflict2 = make_advisory(
        "revision_conflict", {"K1ABC"}, {2});
    const dqvn::QslRecord rev2 =
        make_qsl_record(make_qsl(rev2_spec), {conflict2});
    qsl_store.create(rev2);
    linker.link_qsl(rev2.qslRecordId, 300);
    loaded = *qso_store.load(qso.qsoRecordId);
    CPPUNIT_ASSERT(loaded.revisionNeeded.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(3), *loaded.revisionNeeded);
}

void
QslLinkingSuite::testAdvisoryIgnoresUnknownReasonAndOtherCall()
{
    {
        dqvn::QsoRecordStore qso_store((root() / "qsos-a").string());
        dqvn::QslRecordStore qsl_store((root() / "qsls-a").string());
        dqvn::QslLinker linker(qso_store, qsl_store);

        const dqvn::QsoRecord qso = make_qso_record(
            "K1ABC", "W2DEF", "2026-04-10T12:01:00Z",
            {{0, {{"usState", "CT"}}}});
        qso_store.create(qso);
        const dqvn::QslAdvisory future = make_advisory(
            "future_reason", {"K1ABC"}, {0});
        const dqvn::QslRecord record =
            make_qsl_record(make_qsl(QslSpec()), {future});
        qsl_store.create(record);
        const dqvn::QslLinkReport report = linker.link_qsl(record.qslRecordId, 100);
        CPPUNIT_ASSERT_EQUAL(std::size_t(0), report.resubmit_states_set);
        CPPUNIT_ASSERT(!qso_store.load(qso.qsoRecordId)->revisionNeeded.has_value());
    }
    {
        dqvn::QsoRecordStore qso_store((root() / "qsos-b").string());
        dqvn::QslRecordStore qsl_store((root() / "qsls-b").string());
        dqvn::QslLinker linker(qso_store, qsl_store);

        const dqvn::QsoRecord qso = make_qso_record(
            "K1ABC", "W2DEF", "2026-04-10T12:01:00Z",
            {{0, {{"usState", "CT"}}}});
        qso_store.create(qso);
        const dqvn::QslAdvisory other = make_advisory(
            "revision_conflict", {"W2DEF"}, {0});
        const dqvn::QslRecord record =
            make_qsl_record(make_qsl(QslSpec()), {other});
        qsl_store.create(record);
        const dqvn::QslLinkReport report = linker.link_qsl(record.qslRecordId, 100);
        CPPUNIT_ASSERT_EQUAL(std::size_t(0), report.resubmit_states_set);
        CPPUNIT_ASSERT(!qso_store.load(qso.qsoRecordId)->revisionNeeded.has_value());
    }
}

void
QslLinkingSuite::testRelinkAllIdempotentAndResolution()
{
    dqvn::QsoRecordStore qso_store((root() / "qsos").string());
    dqvn::QslRecordStore qsl_store((root() / "qsls").string());
    dqvn::QslLinker linker(qso_store, qsl_store);

    const dqvn::QsoRecord qso_a = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:01:00Z", {{0, {{"usState", "CT"}}}});
    const dqvn::QsoRecord qso_b = make_qso_record(
        "K1ABC", "W2DEF", "2026-04-10T12:02:00Z", {{0, {{"usState", "CT"}}}});
    qso_store.create(qso_a);
    qso_store.create(qso_b);

    const dqvn::QslRecord qsl = make_qsl_record(make_qsl(QslSpec()));
    qsl_store.create(qsl);

    // A full pass adds missing links for both matching QSOs.
    const dqvn::QslLinkReport first = linker.relink_all(700);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), first.matched_qso_record_ids.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), first.refs_added);

    const dqvn::QsoRecord a_before = *qso_store.load(qso_a.qsoRecordId);
    const dqvn::QsoRecord b_before = *qso_store.load(qso_b.qsoRecordId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), a_before.qslRefs.size());
    CPPUNIT_ASSERT(a_before.qslRefs[0].ambiguous);
    CPPUNIT_ASSERT_EQUAL(qsl.qslRecordId, a_before.qslRefs[0].qslRecordId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), b_before.qslRefs.size());
    CPPUNIT_ASSERT(b_before.qslRefs[0].ambiguous);
    const std::string qsl_path = qsl_store.path_for(qsl.qslRecordId);
    const std::string qsl_before = read_text(qsl_path);

    // Re-running changes nothing, including updatedAt.
    const dqvn::QslLinkReport second = linker.relink_all(800);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), second.matched_qso_record_ids.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), second.refs_added);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), second.refs_updated);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), second.refs_superseded);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), second.resubmit_states_set);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), second.resubmit_states_cleared);
    CPPUNIT_ASSERT_EQUAL(a_before.to_json().dump(),
                         qso_store.load(qso_a.qsoRecordId)->to_json().dump());
    CPPUNIT_ASSERT_EQUAL(b_before.to_json().dump(),
                         qso_store.load(qso_b.qsoRecordId)->to_json().dump());
    CPPUNIT_ASSERT_EQUAL(qsl_before, read_text(qsl_path));

    // Resolve the references: one record, loaded, and ambiguous.
    const dqvn::QslLinkResolution resolution =
        dqvn::QslLinker::qsls_for_qso(a_before, qsl_store);
    CPPUNIT_ASSERT(resolution.ambiguous);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), resolution.items.size());
    CPPUNIT_ASSERT(resolution.items[0].record.has_value());
    CPPUNIT_ASSERT_EQUAL(qsl.qslRecordId, resolution.items[0].record->qslRecordId);
    CPPUNIT_ASSERT(resolution.items[0].error.empty());
    CPPUNIT_ASSERT(resolution.missing_qsl_ids.empty());

    // A missing QSL file and a corrupt linked QSL file are reported.
    qsl_store.remove(qsl.qslRecordId);
    const dqvn::QslLinkResolution missing =
        dqvn::QslLinker::qsls_for_qso(a_before, qsl_store);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), missing.items.size());
    CPPUNIT_ASSERT(!missing.items[0].record.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), missing.missing_qsl_ids.size());
    CPPUNIT_ASSERT_EQUAL(qsl.qslRecordId, missing.missing_qsl_ids[0]);

    qsl_store.create(qsl);
    {
        std::ofstream out(qsl_path, std::ios::binary | std::ios::trunc);
        out << "{broken";
    }
    const dqvn::QslLinkResolution corrupt =
        dqvn::QslLinker::qsls_for_qso(a_before, qsl_store);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), corrupt.items.size());
    CPPUNIT_ASSERT(!corrupt.items[0].record.has_value());
    CPPUNIT_ASSERT(!corrupt.items[0].error.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), corrupt.corrupt_qsl_ids.size());
    CPPUNIT_ASSERT_EQUAL(qsl.qslRecordId, corrupt.corrupt_qsl_ids[0]);
}
