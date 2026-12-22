// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for QslRecordStore and the QSL record model (IP5 / T52,
// docs/client-persistence.md section 5 and 9.2 Q1-Q6): canonical QSL id and
// path, upsert/merge, raw qsl byte preservation, privacy invariants, matching
// helper ambiguity, corruption and permissions, pending signatures,
// advisories, and the callsign index.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "ClientRecordFile.h"
#include "Message.h"
#include "Qsl.h"
#include "QslRecordStore.h"
#include "test_support.h"

#include "crypto/Ed25519KeyPair.h"

#include "qsl_fixtures.h"

#include <cppunit/extensions/HelperMacros.h>
#include <nlohmann/json.hpp>

namespace fs = std::filesystem;
namespace cr = dqvn::client_record;

namespace
{

std::string
read_text(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

dqvn::QslNotice
make_notice(const std::string& msg_id,
            const std::string& source,
            int64_t issued,
            int64_t received)
{
    dqvn::QslNotice notice;
    notice.msgId = msg_id;
    notice.sourceNodeId = source;
    notice.issuedAt = issued;
    notice.receivedAt = received;
    return notice;
}

dqvn::QslPayload
payload_from_qsl(const nlohmann::json& qsl)
{
    dqvn::QslPayload payload;
    payload.id = dqvn::qsl_record_id(qsl).wire;
    payload.qsl = dqvn::QslBody::from_json(qsl);
    payload.signedBy.push_back({
        dqvn_test::qsl_fixture_signer_id1(),
        "c2lnbmF0dXJlMQ",
        dqvn_test::qsl_fixture_fingerprint1()
    });
    return payload;
}

dqvn::QslPayload
fixture_payload()
{
    dqvn::QslPayload payload;
    payload.from_json(dqvn_test::qsl_fixture_same_band_payload());
    return payload;
}

std::string
raw_noncanonical_qsl()
{
    return
        "{ \"sat\": null,\n"
        "  \"call2\": { \"awards\": { \"usState\": \"NY\", \"grid6\": \"FN23tq\" },"
        " \"revision\": 0, \"mode\": \"SSB\", \"band\": \"80m\", \"callsign\": \"W2DEF\" },"
        "  \"qsoDateUtc\": \"2026-04-10\","
        "  \"call1\": { \"awards\": { \"usState\": \"CT\", \"dxccNum\": 291,"
        " \"dxccName\": \"United States of America\" },"
        " \"revision\": 0, \"mode\": \"SSB\", \"band\": \"80m\", \"callsign\": \"K1ABC\" } }";
}

} // namespace

class QslRecordStoreSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslRecordStoreSuite);
    CPPUNIT_TEST(testQslIdAndPath);
    CPPUNIT_TEST(testUpsertAndMerge);
    CPPUNIT_TEST(testRawQslPreservation);
    CPPUNIT_TEST(testPrivacyInvariant);
    CPPUNIT_TEST(testMatchingHelper);
    CPPUNIT_TEST(testCorruptionAndPermissions);
    CPPUNIT_TEST(testPendingSignaturesAndAdvisories);
    CPPUNIT_TEST(testRevisionsAndIndex);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testQslIdAndPath();
    void testUpsertAndMerge();
    void testRawQslPreservation();
    void testPrivacyInvariant();
    void testMatchingHelper();
    void testCorruptionAndPermissions();
    void testPendingSignaturesAndAdvisories();
    void testRevisionsAndIndex();

private:
    std::unique_ptr<dqvn_test::TempDir> dir_;

    fs::path scratch_dir() const
    {
        return dir_->path();
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslRecordStoreSuite);

void
QslRecordStoreSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-qsl-store-test-");
}

void
QslRecordStoreSuite::tearDown()
{
    dir_.reset();
}

void
QslRecordStoreSuite::testQslIdAndPath()
{
    const nlohmann::json qsl = dqvn_test::qsl_fixture_same_band_qsl();
    const dqvn::QslRecordId id = dqvn::qsl_record_id(qsl);
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_id(), id.wire);
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_id_hex(), id.hex);

    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    CPPUNIT_ASSERT_THROW(dqvn::QslRecordStore(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(store.path_for("bad"), std::invalid_argument);

    const std::string expected_path =
        (root / id.hex.substr(0, 1) / id.hex.substr(1, 1) / id.hex.substr(2, 1)
         / (id.hex.substr(3) + ".json")).string();
    CPPUNIT_ASSERT_EQUAL(expected_path, store.path_for(id.hex));
    CPPUNIT_ASSERT_EQUAL(expected_path, store.path_for_qsl(qsl));

    // Whitespace and key-order differences in the received qsl object map to
    // the same canonical id.
    const nlohmann::json reordered = nlohmann::json::parse(
        "{ \"qsoDateUtc\": \"2026-04-10\", \"call2\": { \"callsign\": \"W2DEF\", "
        "\"band\": \"80m\", \"mode\": \"SSB\", \"revision\": 0, \"awards\": "
        "{ \"usState\": \"NY\", \"grid6\": \"FN23tq\" } }, \"call1\": { "
        "\"callsign\": \"K1ABC\", \"band\": \"80m\", \"mode\": \"SSB\", "
        "\"revision\": 0, \"awards\": { \"dxccName\": \"United States of America\", "
        "\"dxccNum\": 291, \"usState\": \"CT\" } } }");
    CPPUNIT_ASSERT_EQUAL(id.hex, dqvn::qsl_record_id(reordered).hex);

    // Changed awards map to another id.
    nlohmann::json changed = qsl;
    changed["call1"]["awards"]["usState"] = "MA";
    CPPUNIT_ASSERT(dqvn::qsl_record_id(changed).hex != id.hex);

    // Reads on a missing store do not create the root.
    CPPUNIT_ASSERT(!store.exists(id.hex));
    CPPUNIT_ASSERT(!store.load(id.hex).has_value());
    CPPUNIT_ASSERT(store.scan().records.empty());
    CPPUNIT_ASSERT(!fs::exists(root));
}

void
QslRecordStoreSuite::testUpsertAndMerge()
{
    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    dqvn::QslPayload payload = fixture_payload();
    const std::string id = dqvn::qsl_record_id(payload.qsl).hex;

    dqvn::QslRecord record = store.upsert_notice(
        payload, make_notice("M_one", "N_examplenode1", 100, 101));
    CPPUNIT_ASSERT_EQUAL(id, record.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.notices.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(101), record.firstSeenAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(101), record.updatedAt);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), cr::scan_record_files(root.string()).size());

    // The same qsl with an additional signature merges into one record.
    payload.signedBy.push_back({
        dqvn_test::qsl_fixture_signer_id2(),
        "c2lnbmF0dXJlMg",
        dqvn_test::qsl_fixture_fingerprint2()
    });
    record = store.upsert_notice(
        payload, make_notice("M_two", "N_examplenode2", 200, 201));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.notices.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(201), record.updatedAt);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), cr::scan_record_files(root.string()).size());

    // A repeated identical signature and notice are deduplicated.
    record = store.upsert_notice(
        payload, make_notice("M_two", "N_examplenode2", 200, 201));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.notices.size());

    // Reload sees the same merged record.
    const std::optional<dqvn::QslRecord> loaded = store.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), loaded->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), loaded->notices.size());
    CPPUNIT_ASSERT_EQUAL(std::string("M_two"), loaded->notices[1].msgId);

    // A QSL with different content is a separate file.
    nlohmann::json other_qsl = dqvn_test::qsl_fixture_same_band_qsl();
    other_qsl["call1"]["awards"]["usState"] = "MA";
    dqvn::QslPayload other_payload = payload_from_qsl(other_qsl);
    const std::string other_id = dqvn::qsl_record_id(other_qsl).hex;
    CPPUNIT_ASSERT(other_id != id);
    store.upsert_notice(other_payload,
                        make_notice("M_other", "N_examplenode1", 300, 301));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), cr::scan_record_files(root.string()).size());
    CPPUNIT_ASSERT(store.exists(id));
    CPPUNIT_ASSERT(store.exists(other_id));
}

void
QslRecordStoreSuite::testRawQslPreservation()
{
    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    dqvn::QslPayload payload = fixture_payload();
    const std::string raw = raw_noncanonical_qsl();
    payload.raw_qsl_json = raw;
    const std::string id = dqvn::qsl_record_id(payload.qsl).hex;

    const dqvn::crypto::Ed25519KeyPair key =
        dqvn::crypto::Ed25519KeyPair::generate();
    const std::string signature_b64 = dqvn::Base64::encode_urlsafe(
        key.sign(dqvn::Bytes::from_string(raw)));

    dqvn::QslRecord record = store.upsert_notice(
        payload, make_notice("M_raw", "N_examplenode1", 100, 101));
    CPPUNIT_ASSERT_EQUAL(raw, record.rawQsl);

    const std::string file_text = read_text(store.path_for(id));
    CPPUNIT_ASSERT(file_text.find(raw) != std::string::npos);

    const std::optional<dqvn::QslRecord> loaded = store.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT_EQUAL(raw, loaded->rawQsl);
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(loaded->rawQsl, key, signature_b64));

    // Malformed qsl input is rejected with the path/context, not stored.
    dqvn::QslPayload bad = payload_from_qsl(dqvn_test::qsl_fixture_same_band_qsl());
    bad.qsl.call1.band = "20M";
    bad.id = dqvn::qsl_record_id(dqvn_test::qsl_fixture_same_band_qsl()).wire;
    CPPUNIT_ASSERT_THROW(
        store.upsert_notice(bad, make_notice("M_bad", "N_examplenode1", 1, 2)),
        std::invalid_argument);
}

void
QslRecordStoreSuite::testPrivacyInvariant()
{
    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    dqvn::QslPayload payload = fixture_payload();
    const std::string id = dqvn::qsl_record_id(payload.qsl).hex;
    store.upsert_notice(payload, make_notice("M_priv", "N_examplenode1", 100, 101));
    const std::string text = read_text(store.path_for(id));

    const char* const forbidden[] = {
        "callsignSigningKeyFingerprint",
        "matchHash",
        "qsoRecordId",
        "qsoTimestamp",
        "qslRefs",
        "clientId"
    };
    for (const char* token : forbidden)
        CPPUNIT_ASSERT_MESSAGE(std::string("serialized QSL contains ") + token,
                               text.find(token) == std::string::npos);

    const nlohmann::json parsed = nlohmann::json::parse(text);
    CPPUNIT_ASSERT(parsed.contains("signedBy"));
    CPPUNIT_ASSERT(parsed["signedBy"][0].contains("nodeId"));
    CPPUNIT_ASSERT(parsed["signedBy"][0].contains("nodePublicKeyFingerprint"));
    CPPUNIT_ASSERT(parsed.contains("qslRecordId"));
    CPPUNIT_ASSERT(parsed.contains("qsl"));
}

void
QslRecordStoreSuite::testMatchingHelper()
{
    const dqvn::QslBody same_band =
        dqvn::QslBody::from_json(dqvn_test::qsl_fixture_same_band_qsl());

    dqvn::QslQsoFields candidate;
    candidate.myCall = "K1ABC";
    candidate.theirCall = "W2DEF";
    candidate.band = "80m";
    candidate.mode = "SSB";
    candidate.utcDate = "2026-04-10";

    dqvn::QslMatchResult result =
        dqvn::match_qsos_in_memory(same_band, {candidate});
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), result.matches.size());
    CPPUNIT_ASSERT(!result.ambiguous);

    // Reversed orientation matches the same QSL.
    dqvn::QslQsoFields reversed = candidate;
    reversed.myCall = "W2DEF";
    reversed.theirCall = "K1ABC";
    result = dqvn::match_qsos_in_memory(same_band, {reversed});
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), result.matches.size());

    // Two candidates match the same fields and report ambiguity.
    dqvn::QslQsoFields second = candidate;
    result = dqvn::match_qsos_in_memory(same_band, {candidate, second});
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), result.matches.size());
    CPPUNIT_ASSERT(result.ambiguous);

    // A different date, band, mode or satellite does not match.
    dqvn::QslQsoFields wrong = candidate;
    wrong.utcDate = "2026-04-11";
    CPPUNIT_ASSERT(dqvn::match_qsos_in_memory(same_band, {wrong}).matches.empty());
    wrong = candidate;
    wrong.band = "40m";
    CPPUNIT_ASSERT(dqvn::match_qsos_in_memory(same_band, {wrong}).matches.empty());
    wrong = candidate;
    wrong.mode = "CW";
    CPPUNIT_ASSERT(dqvn::match_qsos_in_memory(same_band, {wrong}).matches.empty());
    wrong = candidate;
    wrong.sat = "AO91";
    CPPUNIT_ASSERT(dqvn::match_qsos_in_memory(same_band, {wrong}).matches.empty());

    // Exact awards match only the side that supplied them.
    dqvn::QslQsoFields with_awards = candidate;
    with_awards.awards = nlohmann::json{{"usState", "CT"}};
    with_awards.awards = same_band.call1.awards;
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         dqvn::match_qsos_in_memory(same_band, {with_awards}).matches.size());
    with_awards.awards = same_band.call2.awards;
    CPPUNIT_ASSERT(dqvn::match_qsos_in_memory(same_band, {with_awards}).matches.empty());
    dqvn::QslQsoFields reversed_awards = reversed;
    reversed_awards.awards = same_band.call2.awards;
    CPPUNIT_ASSERT_EQUAL(
        std::size_t(1),
        dqvn::match_qsos_in_memory(same_band, {reversed_awards}).matches.size());

    // Cross-band/cross-mode and satellite fields are matched per ordered call.
    const dqvn::QslBody cross_band =
        dqvn::QslBody::from_json(dqvn_test::qsl_fixture_cross_band_payload()["qsl"]);
    dqvn::QslQsoFields cross_candidate;
    cross_candidate.myCall = "K1ABC";
    cross_candidate.theirCall = "W2DEF";
    cross_candidate.band = "2m";
    cross_candidate.theirBand = "70cm";
    cross_candidate.mode = "SSB";
    cross_candidate.utcDate = "2026-04-10";
    CPPUNIT_ASSERT_EQUAL(
        std::size_t(1),
        dqvn::match_qsos_in_memory(cross_band, {cross_candidate}).matches.size());
    cross_candidate.theirBand.clear();
    CPPUNIT_ASSERT(
        dqvn::match_qsos_in_memory(cross_band, {cross_candidate}).matches.empty());

    const dqvn::QslBody satellite =
        dqvn::QslBody::from_json(dqvn_test::qsl_fixture_satellite_payload()["qsl"]);
    dqvn::QslQsoFields sat_candidate;
    sat_candidate.myCall = "K1ABC";
    sat_candidate.theirCall = "W2DEF";
    sat_candidate.band = "2m";
    sat_candidate.theirBand = "70cm";
    sat_candidate.mode = "SSB";
    sat_candidate.theirMode = "FM";
    sat_candidate.sat = "AO91";
    sat_candidate.utcDate = "2026-04-10";
    CPPUNIT_ASSERT_EQUAL(
        std::size_t(1),
        dqvn::match_qsos_in_memory(satellite, {sat_candidate}).matches.size());
}

void
QslRecordStoreSuite::testCorruptionAndPermissions()
{
    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    dqvn::QslPayload payload = fixture_payload();
    const std::string id = dqvn::qsl_record_id(payload.qsl).hex;
    store.upsert_notice(payload, make_notice("M_perm", "N_examplenode1", 100, 101));
    const std::string path = store.path_for(id);

    if (dqvn_test::has_posix_file_modes()) {
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0600),
                             dqvn_test::file_mode_bits(path));
    }

    // Truncate the file: load and upsert throw naming the path, scan reports it.
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << "{";
    out.close();

    try {
        store.load(id);
        CPPUNIT_FAIL("corrupt QSL file was loaded");
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(std::string(e.what()).find(path) != std::string::npos);
    }
    const dqvn::QslRecordScanResult scan = store.scan();
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), scan.records.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), scan.corrupt.size());
    CPPUNIT_ASSERT_EQUAL(path, scan.corrupt[0].path);

    try {
        store.upsert_notice(payload, make_notice("M_corrupt", "N_examplenode1", 2, 3));
        CPPUNIT_FAIL("upsert on corrupt QSL file succeeded");
    } catch (const std::runtime_error& e) {
        CPPUNIT_ASSERT(std::string(e.what()).find(path) != std::string::npos);
    }
}

void
QslRecordStoreSuite::testPendingSignaturesAndAdvisories()
{
    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    dqvn::QslPayload payload = fixture_payload();
    const std::string id = dqvn::qsl_record_id(payload.qsl).hex;
    store.upsert_notice(payload, make_notice("M_adv", "N_examplenode1", 100, 101));

    dqvn::QslSignedByEntry pending;
    pending.nodeId = "N_examplenode2";
    pending.signature = "c2lnbmF0dXJlMg";
    pending.nodePublicKeyFingerprint = dqvn_test::qsl_fixture_fingerprint2();

    dqvn::QslRecord record = store.add_signature(
        id, pending, dqvn::QslRecordStore::SignatureState::pending, 200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.pendingSignedBy.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(101), record.updatedAt);

    record = store.resolve_pending_signature(id, pending, true, 200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.signedBy.size());
    CPPUNIT_ASSERT(record.pendingSignedBy.empty());
    CPPUNIT_ASSERT_EQUAL(int64_t(200), record.updatedAt);
    CPPUNIT_ASSERT_THROW(store.resolve_pending_signature(id, pending, true, 201),
                         std::runtime_error);

    // Advisories merge by canonical identity and remain separate when they
    // differ; pending advisory signatures stay apart until resolved.
    dqvn::QslPayload with_advisory;
    with_advisory.from_json(dqvn_test::qsl_fixture_advisory_payload());
    record = store.upsert_notice(
        with_advisory, make_notice("M_adv2", "N_examplenode2", 300, 301));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(301), record.updatedAt);

    const dqvn::QslAdvisory advisory = record.advisories[0].advisory;
    dqvn::QslSignedByEntry advisory_pending;
    advisory_pending.nodeId = dqvn_test::qsl_fixture_signer_id1();
    advisory_pending.signature = "c2lnbmF0dXJlMQ";
    advisory_pending.nodePublicKeyFingerprint = dqvn_test::qsl_fixture_fingerprint1();
    record = store.add_advisory_signature(
        id, advisory, advisory_pending,
        dqvn::QslRecordStore::SignatureState::pending, 400);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories[0].pendingSignedBy.size());
    record = store.resolve_pending_advisory_signature(
        id, advisory, advisory_pending, true, 400);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.advisories[0].signedBy.size());
    CPPUNIT_ASSERT(record.advisories[0].pendingSignedBy.empty());
    CPPUNIT_ASSERT_EQUAL(int64_t(400), record.updatedAt);

    dqvn::QslAdvisory other;
    other.reason = "another_reason";
    other.resubmit = {"W2DEF"};
    other.revision = {0};
    record = store.add_advisory_signature(
        id, other, pending, dqvn::QslRecordStore::SignatureState::verified, 500);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories[1].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(500), record.updatedAt);

    const std::optional<dqvn::QslRecord> loaded = store.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), loaded->advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), loaded->signedBy.size());
}

void
QslRecordStoreSuite::testRevisionsAndIndex()
{
    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    dqvn::QslPayload revisions;
    revisions.from_json(dqvn_test::qsl_fixture_revisions_payload());
    const std::string rev_id = dqvn::qsl_record_id(revisions.qsl).hex;
    CPPUNIT_ASSERT_EQUAL(std::string("12d2977b0f383760e5cda0b7d39cfe51f6d51aeecdd5aed8797e62f829c402bb"),
                         rev_id);
    dqvn::QslRecord record = store.upsert_notice(
        revisions, make_notice("M_rev", "N_examplenode1", 100, 101));
    CPPUNIT_ASSERT_EQUAL(int64_t(0), record.qsl.call1.revision);
    CPPUNIT_ASSERT_EQUAL(int64_t(3), record.qsl.call2.revision);

    dqvn::QslPayload same_band = fixture_payload();
    const std::string id = dqvn::qsl_record_id(same_band.qsl).hex;
    store.upsert_notice(same_band, make_notice("M_idx", "N_examplenode1", 200, 201));

    CPPUNIT_ASSERT_EQUAL(std::size_t(2), store.qsl_ids_for_callsign("k1abc").size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), store.qsl_ids_for_callsign("K1ABC").size());
    const std::vector<std::string> k1_ids = store.qsl_ids_for_callsign("K1ABC");
    CPPUNIT_ASSERT(std::find(k1_ids.begin(), k1_ids.end(), id) != k1_ids.end());
    CPPUNIT_ASSERT(std::find(k1_ids.begin(), k1_ids.end(), rev_id) != k1_ids.end());
    const std::optional<int64_t> latest_k1 =
        store.latest_updated_at_for_callsign("K1ABC");
    CPPUNIT_ASSERT(latest_k1.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(201), *latest_k1);
    const std::optional<int64_t> latest_w2 =
        store.latest_updated_at_for_callsign("W2DEF");
    CPPUNIT_ASSERT(latest_w2.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(201), *latest_w2);
    CPPUNIT_ASSERT(store.qsl_ids_for_callsign("N0CALL").empty());

    store.rebuild_index();
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), store.qsl_ids_for_callsign("K1ABC").size());

    store.remove(id);
    CPPUNIT_ASSERT(!store.exists(id));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.qsl_ids_for_callsign("K1ABC").size());
    CPPUNIT_ASSERT(!store.remove(id));
}
