// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for QslRecordStore and the QSL record model (IP5 / T52,
// docs/client-persistence.md section 5 and 9.2 Q1-Q6): canonical QSL id and
// path, upsert/merge, raw qsl byte preservation, privacy invariants, matching
// helper ambiguity, corruption and permissions, signature and advisory
// merging, and the callsign index.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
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

#include "crypto/P384KeyPair.h"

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

void
write_text(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary);
    out << text;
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

dqvn::QslRecord
record_from_payload(const dqvn::QslPayload& payload)
{
    dqvn::QslRecord record;
    record.recordVersion = dqvn::QslRecord::kCurrentRecordVersion;
    record.qslRecordId = dqvn::qsl_record_id(payload.qsl).hex;
    record.qsl = payload.qsl;
    record.rawQsl = dqvn::canonical_qsl_bytes(payload.qsl);
    for (const dqvn::SignedByEntry& entry : payload.signedBy) {
        dqvn::QslSignedByEntry stored;
        stored.nodeId = entry.id;
        stored.signature = entry.signature;
        stored.nodePublicKeyFingerprint = entry.publicKeyFingerprint;
        record.signedBy.push_back(stored);
    }
    return record;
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
    CPPUNIT_TEST(testSignatureAndAdvisoryMerging);
    CPPUNIT_TEST(testSignatureDedupStableAcrossResign);
    CPPUNIT_TEST(testRevisionsAndIndex);
    CPPUNIT_TEST(testOutOfRangeRevisionsRejected);
    CPPUNIT_TEST(testMonotonicUpdatedAtClock);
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
    void testSignatureAndAdvisoryMerging();
    void testSignatureDedupStableAcrossResign();
    void testRevisionsAndIndex();
    void testOutOfRangeRevisionsRejected();
    void testMonotonicUpdatedAtClock();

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

    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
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
QslRecordStoreSuite::testSignatureAndAdvisoryMerging()
{
    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    dqvn::QslPayload payload = fixture_payload();
    const std::string id = dqvn::qsl_record_id(payload.qsl).hex;
    store.upsert_notice(payload, make_notice("M_adv", "N_examplenode1", 100, 101));

    dqvn::QslSignedByEntry second;
    second.nodeId = "N_examplenode2";
    second.signature = "c2lnbmF0dXJlMg";
    second.nodePublicKeyFingerprint = dqvn_test::qsl_fixture_fingerprint2();

    dqvn::QslRecord record = store.add_signature(id, second, 200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(200), record.updatedAt);

    // Advisories merge by canonical identity and remain separate when they
    // differ.
    dqvn::QslPayload with_advisory;
    with_advisory.from_json(dqvn_test::qsl_fixture_advisory_payload());
    record = store.upsert_notice(
        with_advisory, make_notice("M_adv2", "N_examplenode2", 300, 301));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(301), record.updatedAt);

    const dqvn::QslAdvisory advisory = record.advisories[0].advisory;
    dqvn::QslSignedByEntry advisory_signer;
    advisory_signer.nodeId = dqvn_test::qsl_fixture_signer_id1();
    advisory_signer.signature = "c2lnbmF0dXJlMQ";
    advisory_signer.nodePublicKeyFingerprint = dqvn_test::qsl_fixture_fingerprint1();
    record = store.add_advisory_signature(id, advisory, advisory_signer, 400);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(400), record.updatedAt);

    dqvn::QslAdvisory other;
    other.reason = "another_reason";
    other.resubmit = {"W2DEF"};
    other.revision = {0};
    record = store.add_advisory_signature(id, other, second, 500);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories[1].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(500), record.updatedAt);

    const std::optional<dqvn::QslRecord> loaded = store.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), loaded->advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), loaded->signedBy.size());
}

// Deterministic P-384 signing makes re-signing the same QSL emit identical
// 96-byte P1363 bytes, so the exact-signature dedup tuple is stable: adding
// the same signer again is a duplicate and does not change the record or its
// updatedAt.
void
QslRecordStoreSuite::testSignatureDedupStableAcrossResign()
{
    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();

    dqvn::QslPayload payload = fixture_payload();
    const std::string raw = raw_noncanonical_qsl();
    payload.raw_qsl_json = raw;
    const std::string id = dqvn::qsl_record_id(payload.qsl).hex;
    payload.signedBy.clear();
    payload.signedBy.push_back(dqvn::SignedByEntry{
        "N_signernode1",
        dqvn::Base64::encode_urlsafe(
            key.sign(dqvn::Bytes::from_string(raw))),
        key.fingerprint_wire()
    });
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(128),
                         payload.signedBy[0].signature.size());

    const std::string first_signature = payload.signedBy[0].signature;
    payload.signedBy[0].signature = dqvn::Base64::encode_urlsafe(
        key.sign(dqvn::Bytes::from_string(raw)));
    CPPUNIT_ASSERT_EQUAL(first_signature, payload.signedBy[0].signature);

    dqvn::QslRecord record = store.upsert_notice(
        payload, make_notice("M_resign1", "N_signernode1", 100, 101));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(101), record.updatedAt);

    dqvn::QslSignedByEntry stored;
    stored.nodeId = payload.signedBy[0].id;
    stored.signature = payload.signedBy[0].signature;
    stored.nodePublicKeyFingerprint = payload.signedBy[0].publicKeyFingerprint;
    record = store.add_signature(id, stored, 200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(101), record.updatedAt);

    record = store.upsert_notice(
        payload, make_notice("M_resign2", "N_signernode1", 300, 301));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(first_signature, record.signedBy[0].signature);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.notices.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(101), record.updatedAt);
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

void
QslRecordStoreSuite::testOutOfRangeRevisionsRejected()
{
    const fs::path root = scratch_dir() / "qsls";
    dqvn::QslRecordStore store(root.string());
    dqvn::QslPayload same = fixture_payload();
    const std::string id = dqvn::qsl_record_id(same.qsl).hex;
    store.upsert_notice(
        same, make_notice("M_ok", dqvn_test::qsl_fixture_signer_id1(), 100, 101));
    const fs::path path = store.path_for(id);
    const std::string valid = read_text(path);

    // An in-memory record whose call revisions are near INT64_MAX fails
    // validation instead of being stored or summed.
    {
        dqvn::QslRecord record = record_from_payload(same);
        record.qsl.call1.revision = std::numeric_limits<int64_t>::max() - 1;
        record.qsl.call2.revision = std::numeric_limits<int64_t>::max() - 1;
        CPPUNIT_ASSERT_THROW(record.validate(), std::runtime_error);
        CPPUNIT_ASSERT_THROW(store.create(record), std::runtime_error);
    }

    // The same out-of-range revisions on disk are rejected by load() and
    // reported as corrupt by scan(); nothing overflows or loads them.
    {
        nlohmann::json malformed = nlohmann::json::parse(valid);
        const int64_t near_max = std::numeric_limits<int64_t>::max() - 1;
        malformed["qsl"]["call1"]["revision"] = near_max;
        malformed["qsl"]["call2"]["revision"] = near_max;
        write_text(path, malformed.dump());
        CPPUNIT_ASSERT_THROW(store.load(id), std::runtime_error);
        const dqvn::QslRecordScanResult scanned = store.scan();
        CPPUNIT_ASSERT(scanned.records.empty());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), scanned.corrupt.size());
        CPPUNIT_ASSERT_EQUAL(path.string(), scanned.corrupt[0].path);
        write_text(path, valid);
    }

    // The valid record remains loadable after restoration.
    CPPUNIT_ASSERT(store.load(id).has_value());
}

void
QslRecordStoreSuite::testMonotonicUpdatedAtClock()
{
    const fs::path root = scratch_dir() / "qsls";
    const std::string clock_path = (root / "qsl-clock").string();

    dqvn::QslPayload same = fixture_payload();
    const std::string same_id = dqvn::qsl_record_id(same.qsl).hex;
    dqvn::QslPayload revisions;
    revisions.from_json(dqvn_test::qsl_fixture_revisions_payload());
    const std::string rev_id = dqvn::qsl_record_id(revisions.qsl).hex;

    dqvn::QslRecord record;
    {
        dqvn::QslRecordStore store(root.string());
        record = store.upsert_notice(
            same, make_notice("M_clock1", dqvn_test::qsl_fixture_signer_id1(), 100, 200));
        CPPUNIT_ASSERT_EQUAL(int64_t(200), record.updatedAt);
        CPPUNIT_ASSERT(fs::exists(clock_path));
        if (dqvn_test::has_posix_file_modes()) {
            CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0600),
                                 dqvn_test::file_mode_bits(clock_path));
        }

        // A backward clock on a merge never lowers updatedAt.
        same.signedBy.push_back({
            dqvn_test::qsl_fixture_signer_id2(),
            "c2lnbmF0dXJlMg",
            dqvn_test::qsl_fixture_fingerprint2()
        });
        record = store.upsert_notice(
            same, make_notice("M_clock2", dqvn_test::qsl_fixture_signer_id2(), 50, 100));
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.signedBy.size());
        CPPUNIT_ASSERT_EQUAL(int64_t(200), record.updatedAt);

        // A second record created with a lower requested time is clamped to the
        // store-wide clock.
        record = store.upsert_notice(
            revisions,
            make_notice("M_clock3", dqvn_test::qsl_fixture_signer_id1(), 60, 150));
        CPPUNIT_ASSERT_EQUAL(int64_t(200), record.updatedAt);

        // Signature and advisory merges with lower requested times are
        // clamped to the store-wide clock.
        dqvn::QslSignedByEntry extra;
        extra.nodeId = "N_examplenode4";
        extra.signature = "c2lnbmF0dXJlNA";
        extra.nodePublicKeyFingerprint = dqvn_test::qsl_fixture_fingerprint1();
        record = store.add_signature(same_id, extra, 10);
        CPPUNIT_ASSERT_EQUAL(int64_t(200), record.updatedAt);

        dqvn::QslAdvisory advisory;
        advisory.reason = "revision_conflict";
        advisory.resubmit = {"K1ABC"};
        advisory.revision = {0};
        record = store.add_advisory_signature(same_id, advisory, extra, 10);
        CPPUNIT_ASSERT_EQUAL(int64_t(200), record.updatedAt);

        // A generic update that changes content and sets a lower time is
        // clamped; the record keeps the store-wide clock value.
        dqvn::QslSignedByEntry updated;
        updated.nodeId = "N_examplenode5";
        updated.signature = "c2lnbmF0dXJlNQ";
        updated.nodePublicKeyFingerprint = dqvn_test::qsl_fixture_fingerprint2();
        record = store.update(rev_id, [&updated](dqvn::QslRecord& value) {
            value.signedBy.push_back(updated);
            value.updatedAt = 5;
        });
        CPPUNIT_ASSERT_EQUAL(int64_t(200), record.updatedAt);

        // A newly created record is clamped too.
        dqvn::QslPayload satellite;
        satellite.from_json(dqvn_test::qsl_fixture_satellite_payload());
        const std::string sat_id = dqvn::qsl_record_id(satellite.qsl).hex;
        dqvn::QslRecord created = record_from_payload(satellite);
        created.firstSeenAt = 100;
        created.updatedAt = 100;
        store.create(created);
        const std::optional<dqvn::QslRecord> stored_sat = store.load(sat_id);
        CPPUNIT_ASSERT(stored_sat.has_value());
        CPPUNIT_ASSERT_EQUAL(int64_t(200), stored_sat->updatedAt);

        // Advance the clock to 400 with another record.
        dqvn::QslPayload cross_band;
        cross_band.from_json(dqvn_test::qsl_fixture_cross_band_payload());
        record = store.upsert_notice(
            cross_band,
            make_notice("M_clock4", dqvn_test::qsl_fixture_signer_id1(), 400, 400));
        CPPUNIT_ASSERT_EQUAL(int64_t(400), record.updatedAt);

        // Marking local/published flags does not change content or advance
        // updatedAt even when the store clock is ahead of that record.
        store.update(sat_id, [](dqvn::QslRecord& value) {
            value.signedBy[0].local = true;
        });
        record = store.update(sat_id, [](dqvn::QslRecord& value) {
            value.signedBy[0].published = true;
        });
        CPPUNIT_ASSERT_EQUAL(int64_t(200), record.updatedAt);
    }

    // The clock survives a store restart.
    {
        dqvn::QslRecordStore restarted(root.string());
        dqvn::QslPayload cross_mode;
        cross_mode.from_json(dqvn_test::qsl_fixture_cross_mode_payload());
        const dqvn::QslRecord record = restarted.upsert_notice(
            cross_mode,
            make_notice("M_clock5", dqvn_test::qsl_fixture_signer_id1(), 100, 100));
        CPPUNIT_ASSERT_EQUAL(int64_t(400), record.updatedAt);
    }

    // A store with records but no clock file initializes the clock from the
    // greatest stored updatedAt and recreates the clock file.
    CPPUNIT_ASSERT(fs::remove(clock_path));
    {
        dqvn::QslRecordStore store_without_clock(root.string());
        nlohmann::json state_qsl = dqvn_test::qsl_fixture_same_band_qsl();
        state_qsl["call1"]["awards"]["usState"] = "MA";
        dqvn::QslPayload state_payload = payload_from_qsl(state_qsl);
        const dqvn::QslRecord record = store_without_clock.upsert_notice(
            state_payload,
            make_notice("M_clock6", dqvn_test::qsl_fixture_signer_id1(), 50, 50));
        CPPUNIT_ASSERT_EQUAL(int64_t(400), record.updatedAt);
        CPPUNIT_ASSERT(fs::exists(clock_path));

        // A corrupt clock file is refused instead of silently restarting at 0.
        {
            std::ofstream out(clock_path, std::ios::binary | std::ios::trunc);
            out << "{";
        }
        nlohmann::json next_qsl = dqvn_test::qsl_fixture_same_band_qsl();
        next_qsl["call2"]["awards"]["grid6"] = "FN23xx";
        dqvn::QslPayload next_payload = payload_from_qsl(next_qsl);
        const std::string next_id = dqvn::qsl_record_id(next_payload.qsl).hex;
        try {
            store_without_clock.upsert_notice(
                next_payload,
                make_notice("M_clock7", dqvn_test::qsl_fixture_signer_id1(), 60, 60));
            CPPUNIT_FAIL("corrupt QSL clock file was accepted");
        } catch (const std::runtime_error& e) {
            CPPUNIT_ASSERT(std::string(e.what()).find(clock_path) != std::string::npos);
        }
        CPPUNIT_ASSERT(!store_without_clock.exists(next_id));
    }
}
