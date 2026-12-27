// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for QsoRecordStore operations (docs/client-persistence.md, IP4,
// section 9.1 S4/S7-S16): create/load/exists/update/scan/remove under the
// nibble tree with owner-only files and the writer lock, corrupt-file
// reporting, should_skip/resume decisions, frame/ack/error recording, revision
// and refresh semantics, version rejection, and one-way qslRefs.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "ClientRecordFile.h"
#include "Platform.h"
#include "Qso.h"
#include "QsoRecordStore.h"
#include "test_support.h"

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

    dqvn::Qso
    make_qso(int64_t timestamp = 1796918000)
    {
        return dqvn::Qso("K1ABC", "W2DEF", "20m", "SSB", timestamp);
    }

    int64_t
    bucket_for(int64_t timestamp)
    {
        return (timestamp / 300) * 300;
    }

    dqvn::SubmissionBucket
    make_bucket(int64_t timestamp, const std::string& hash)
    {
        dqvn::SubmissionBucket bucket;
        bucket.bucketTimestamp = timestamp;
        bucket.matchHash = hash;
        return bucket;
    }

    dqvn::SubmissionFrame
    make_frame(int64_t bucket_timestamp, const std::string& hash,
               const std::string& tag)
    {
        dqvn::SubmissionFrame frame;
        frame.bucketTimestamp = bucket_timestamp;
        frame.matchHash = hash;
        frame.payload = "payload-" + tag;
        frame.keypart = "keypart-" + tag;
        frame.signature = "signature-" + tag;
        return frame;
    }

    dqvn::SubmissionAck
    make_ack(const std::string& msg_id, const std::string& state,
             const std::string& status, std::optional<int> highest,
             int64_t received_at)
    {
        dqvn::SubmissionAck ack;
        ack.msgId = msg_id;
        ack.nodeId = "N_abc123";
        ack.state = state;
        ack.status = status;
        ack.highestRevision = highest;
        ack.storedAt = received_at + 10;
        ack.receivedAt = received_at;
        return ack;
    }

    dqvn::QsoRecord
    make_record(const dqvn::Qso& qso, const std::string& network,
                int bucket_count = 1, const std::string& tag = "x")
    {
        dqvn::QsoRecord record;
        record.recordVersion = 1;
        record.qso = dqvn::qso_identifier_from_qso(qso, network);
        record.qsoRecordId = dqvn::qso_record_id(record.qso);
        record.createdAt = 100;
        record.updatedAt = 100;

        dqvn::SubmissionRevision rev;
        rev.revision = 0;
        rev.awards = nlohmann::json::object({{"award", tag}});
        rev.callsignSigningKeyFingerprint = "fp-" + tag;
        rev.submittedAt = 0;
        rev.lastSubmittedAt = 0;
        rev.acceptedAt = std::nullopt;

        const int64_t base_bucket = bucket_for(qso.timestamp());
        for (int i = 0; i < bucket_count; ++i) {
            const int64_t bucket_ts = base_bucket + i * 300;
            const std::string hash = "hash-" + tag + "-" + std::to_string(i);
            record.buckets.push_back(make_bucket(bucket_ts, hash));
            rev.frames.push_back(make_frame(bucket_ts, hash, tag));
        }
        record.revisions.push_back(rev);
        return record;
    }

    void
    bump_created_at(dqvn::QsoRecord& record)
    {
        record.createdAt = 12345;
    }

    void
    bump_updated_at(dqvn::QsoRecord& record)
    {
        record.updatedAt += 1;
    }

    struct RecordCounter
    {
        std::size_t count = 0;
        void operator()(const dqvn::QsoRecord&) { ++count; }
    };

    struct CorruptCollector
    {
        std::vector<std::string> paths;
        std::vector<std::string> messages;
        void operator()(const std::string& path, const std::string& message)
        {
            paths.push_back(path);
            messages.push_back(message);
        }
    };

    struct ExtraQslRefMutation
    {
        std::string qsl_id;
        int64_t recorded_at = 0;
        void operator()(dqvn::QsoRecord& record) const
        {
            record.qslRefs.push_back({qsl_id, recorded_at, false});
        }
    };

    void
    ack_worker(dqvn::QsoRecordStore* store, const std::string& id,
               int64_t bucket_timestamp, int worker)
    {
        for (int i = 0; i < 20; ++i) {
            dqvn::SubmissionAck ack = make_ack(
                "M_" + std::to_string(worker) + "_" + std::to_string(i),
                "NACK", "Duplicate", std::nullopt, 1000 + i);
            store->record_ack(id, 0, bucket_timestamp, ack);
        }
    }

    void
    qsl_worker(dqvn::QsoRecordStore* store, const std::string& id, int worker)
    {
        for (int i = 0; i < 20; ++i) {
            const std::string qsl_id =
                cr::sha256_hex("qsl-" + std::to_string(worker) + "-" + std::to_string(i));
            store->upsert_qsl_ref(id, qsl_id, false, 2000 + i);
        }
    }

    void
    update_worker(dqvn::QsoRecordStore* store, const std::string& id)
    {
        for (int i = 0; i < 30; ++i)
            store->update(id, bump_updated_at);
    }

    void
    reader_worker(dqvn::QsoRecordStore* store, const std::string& id, bool* ok)
    {
        *ok = true;
        for (int i = 0; i < 30; ++i) {
            try {
                const std::optional<dqvn::QsoRecord> loaded = store->load(id);
                if (!loaded)
                    *ok = false;
            } catch (const std::exception&) {
                *ok = false;
            }
        }
    }
}

class QsoRecordStoreOpsSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QsoRecordStoreOpsSuite);
    CPPUNIT_TEST(testCreateLoadExistsAndPermissions);
    CPPUNIT_TEST(testUpdateAtomicAndCorruption);
    CPPUNIT_TEST(testStoredQsoIdentifierValidation);
    CPPUNIT_TEST(testScanHundredRecordsAndCorrupt);
    CPPUNIT_TEST(testLockSerialization);
    CPPUNIT_TEST(testRemove);
    CPPUNIT_TEST(testShouldSkipResumeAndRevision);
    CPPUNIT_TEST(testRevisionBoundsOnStore);
    CPPUNIT_TEST(testRevisionTimestampsAndRefresh);
    CPPUNIT_TEST(testVersionRejection);
    CPPUNIT_TEST(testQslRefs);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testCreateLoadExistsAndPermissions();
    void testUpdateAtomicAndCorruption();
    void testStoredQsoIdentifierValidation();
    void testScanHundredRecordsAndCorrupt();
    void testLockSerialization();
    void testRemove();
    void testShouldSkipResumeAndRevision();
    void testRevisionBoundsOnStore();
    void testRevisionTimestampsAndRefresh();
    void testVersionRejection();
    void testQslRefs();

private:
    std::unique_ptr<dqvn_test::TempDir> dir_;

    fs::path scratch_dir() const
    {
        return dir_->path();
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(QsoRecordStoreOpsSuite);

void
QsoRecordStoreOpsSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-store-ops-test-");
}

void
QsoRecordStoreOpsSuite::tearDown()
{
    dir_.reset();
}

void
QsoRecordStoreOpsSuite::testCreateLoadExistsAndPermissions()
{
    const fs::path root = scratch_dir() / "qsos";
    dqvn::QsoRecordStore store(root.string());
    CPPUNIT_ASSERT_EQUAL(root.string(), store.directory());
    CPPUNIT_ASSERT_THROW(dqvn::QsoRecordStore(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(store.path_for("bad"), std::invalid_argument);

    const dqvn::QsoRecord record = make_record(make_qso(), "main", 2, "tag");
    const std::string id = record.qsoRecordId;

    // Reads on a missing store do not create the root.
    CPPUNIT_ASSERT(!store.exists(id));
    CPPUNIT_ASSERT(!store.load(id).has_value());
    CPPUNIT_ASSERT(store.scan().records.empty());
    CPPUNIT_ASSERT(store.list().empty());
    CPPUNIT_ASSERT(!fs::exists(root));

    store.create(record);
    CPPUNIT_ASSERT(fs::exists(root));
    CPPUNIT_ASSERT(store.exists(id));
    const std::optional<dqvn::QsoRecord> loaded = store.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT(loaded->to_json() == record.to_json());

    // Nibble path under the root.
    const std::string expected_path =
        (root / id.substr(0, 1) / id.substr(1, 1) / id.substr(2, 1)
         / (id.substr(3) + ".json")).string();
    CPPUNIT_ASSERT_EQUAL(expected_path, store.path_for(id));
    CPPUNIT_ASSERT(fs::exists(expected_path));

    if (dqvn_test::has_posix_file_modes()) {
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root / id.substr(0, 1)));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root / id.substr(0, 1)
                                                       / id.substr(1, 1)));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0700),
                             dqvn_test::file_mode_bits(root / id.substr(0, 1)
                                                       / id.substr(1, 1)
                                                       / id.substr(2, 1)));
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned long>(0600),
                             dqvn_test::file_mode_bits(expected_path));
    }

    // create refuses to overwrite.
    const std::string before = read_text(expected_path);
    bool threw = false;
    try {
        store.create(record);
    } catch (const std::runtime_error& e) {
        threw = true;
        CPPUNIT_ASSERT(std::string(e.what()).find(expected_path) != std::string::npos);
    }
    CPPUNIT_ASSERT(threw);
    CPPUNIT_ASSERT_EQUAL(before, read_text(expected_path));
}

void
QsoRecordStoreOpsSuite::testUpdateAtomicAndCorruption()
{
    const fs::path root = scratch_dir() / "qsos";
    dqvn::QsoRecordStore store(root.string());
    const dqvn::QsoRecord record = make_record(make_qso(), "main", 1, "u");
    store.create(record);
    const std::string id = record.qsoRecordId;
    const fs::path path = store.path_for(id);

    // Update replaces the whole file atomically.
    const dqvn::QsoRecord updated = store.update(id, bump_created_at);
    CPPUNIT_ASSERT_EQUAL(int64_t(12345), updated.createdAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(12345), store.load(id)->createdAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(12345),
                         dqvn::QsoRecord::from_json(
                             cr::read_json_file(path.string()), path.string())
                             .createdAt);

    // Stale temp and non-json files are ignored.
    write_text(root / ".dqvn-tmp-abc", "garbage");
    write_text(root / "stray.tmp", "garbage");
    write_text(root / "notes.txt", "garbage");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.scan().records.size());
    CPPUNIT_ASSERT(store.scan().corrupt.empty());

    // Malformed JSON names the path and leaves the file untouched.
    const std::string malformed = "{\"recordVersion\": ";
    write_text(path, malformed);
    bool threw = false;
    try {
        store.load(id);
    } catch (const std::runtime_error& e) {
        threw = true;
        CPPUNIT_ASSERT(std::string(e.what()).find(path.string()) != std::string::npos);
    }
    CPPUNIT_ASSERT(threw);
    CPPUNIT_ASSERT_EQUAL(malformed, read_text(path));
    CPPUNIT_ASSERT_THROW(store.update(id, bump_created_at), std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(malformed, read_text(path));

    const dqvn::QsoRecordScanResult scanned = store.scan();
    CPPUNIT_ASSERT(scanned.records.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), scanned.corrupt.size());
    CPPUNIT_ASSERT_EQUAL(path.string(), scanned.corrupt[0].path);
    CPPUNIT_ASSERT(scanned.corrupt[0].message.find(path.string()) != std::string::npos);
    CPPUNIT_ASSERT_THROW(store.list(), std::runtime_error);
    std::vector<dqvn::QsoRecordScanError> errors;
    CPPUNIT_ASSERT(store.list(&errors).empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), errors.size());

    // Truncated JSON is also reported.
    write_text(path, record.to_json().dump().substr(0, 20));
    CPPUNIT_ASSERT_THROW(store.load(id), std::runtime_error);

    // Missing required field.
    nlohmann::json missing = record.to_json();
    missing.erase("buckets");
    write_text(path, missing.dump());
    CPPUNIT_ASSERT_THROW(store.load(id), std::runtime_error);
    CPPUNIT_ASSERT_THROW(store.update(id, bump_created_at), std::runtime_error);

    // Stored qsoRecordId must match the requested ID.
    nlohmann::json wrong_id = record.to_json();
    wrong_id["qsoRecordId"] = std::string(64, 'd');
    write_text(path, wrong_id.dump());
    threw = false;
    try {
        store.load(id);
    } catch (const std::runtime_error& e) {
        threw = true;
        CPPUNIT_ASSERT(std::string(e.what()).find(path.string()) != std::string::npos);
    }
    CPPUNIT_ASSERT(threw);
}

void
QsoRecordStoreOpsSuite::testStoredQsoIdentifierValidation()
{
    const fs::path root = scratch_dir() / "qsos";
    dqvn::QsoRecordStore store(root.string());
    const dqvn::Qso qso = make_qso();
    const dqvn::QsoRecord record = make_record(qso, "main", 1, "v");

    // Raw operator spelling is normalized on lookup and not stored.
    dqvn::Qso raw(" k1abc ", "w2def", "20M", "LSB", int64_t(1796918000));
    store.create(record);
    const std::optional<dqvn::QsoRecord> loaded = store.load(raw, "main");
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), loaded->qso.myCall);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), loaded->qso.mode);
    CPPUNIT_ASSERT_EQUAL(std::string("20m"), loaded->qso.band);

    // A record whose stored QSO identifier fields differ from the requested
    // QSO is rejected with the path.
    nlohmann::json tampered = record.to_json();
    tampered["qso"]["myCall"] = "K1ABD";
    const fs::path path = store.path_for(record.qsoRecordId);
    write_text(path, tampered.dump());
    bool threw = false;
    try {
        store.load(qso, "main");
    } catch (const std::runtime_error& e) {
        threw = true;
        CPPUNIT_ASSERT(std::string(e.what()).find(path.string()) != std::string::npos);
    }
    CPPUNIT_ASSERT(threw);
    // A QSO that is not this record's returns no record.
    dqvn::Qso other = make_qso(1796918060);
    CPPUNIT_ASSERT(!store.load(other, "main").has_value());
}

void
QsoRecordStoreOpsSuite::testScanHundredRecordsAndCorrupt()
{
    const fs::path root = scratch_dir() / "many";
    dqvn::QsoRecordStore store(root.string());
    std::set<std::string> ids;
    for (int i = 0; i < 100; ++i) {
        dqvn::QsoRecord record =
            make_record(make_qso(1796918000 + i * 5), "test", 1, "r" + std::to_string(i));
        ids.insert(record.qsoRecordId);
        store.create(record);
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(100), ids.size());

    const std::string corrupt_id(64, 'c');
    const fs::path corrupt_path = store.path_for(corrupt_id);
    dqvn::Platform::instance().write_file_atomic(corrupt_path.string(), "{broken");

    const dqvn::QsoRecordScanResult scanned = store.scan();
    CPPUNIT_ASSERT_EQUAL(std::size_t(100), scanned.records.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), scanned.corrupt.size());
    CPPUNIT_ASSERT_EQUAL(corrupt_path.string(), scanned.corrupt[0].path);

    std::set<std::string> seen;
    for (const dqvn::QsoRecord& record : scanned.records)
        seen.insert(record.qsoRecordId);
    CPPUNIT_ASSERT(seen == ids);

    RecordCounter counter;
    CorruptCollector corrupt;
    store.scan(std::ref(counter), std::ref(corrupt));
    CPPUNIT_ASSERT_EQUAL(std::size_t(100), counter.count);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), corrupt.paths.size());
    CPPUNIT_ASSERT_EQUAL(corrupt_path.string(), corrupt.paths[0]);

    std::vector<dqvn::QsoRecordScanError> errors;
    const std::vector<dqvn::QsoRecord> listed = store.list(&errors);
    CPPUNIT_ASSERT_EQUAL(std::size_t(100), listed.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), errors.size());
}

void
QsoRecordStoreOpsSuite::testLockSerialization()
{
    const fs::path root = scratch_dir() / "locked";
    dqvn::QsoRecordStore store_a(root.string());
    dqvn::QsoRecordStore store_b(root.string());
    const dqvn::QsoRecord record = make_record(make_qso(), "main", 1, "lock");
    store_a.create(record);
    const std::string id = record.qsoRecordId;
    const int64_t bucket = record.buckets[0].bucketTimestamp;

    // Two store instances in two threads update the same record: every ack
    // and every qslRef survives the read-modify-write.
    std::thread t1(ack_worker, &store_a, std::cref(id), bucket, 1);
    std::thread t2(qsl_worker, &store_b, std::cref(id), 1);
    t1.join();
    t2.join();

    const std::optional<dqvn::QsoRecord> loaded = store_a.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(20), loaded->revisions[0].frames[0].acks.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(20), loaded->qslRefs.size());

    // A reader running against concurrent atomic updates never sees a torn
    // file.
    std::thread writer(update_worker, &store_a, std::cref(id));
    bool reader_ok = false;
    std::thread reader(reader_worker, &store_b, std::cref(id), &reader_ok);
    writer.join();
    reader.join();
    CPPUNIT_ASSERT(reader_ok);
    CPPUNIT_ASSERT(store_a.exists(id));
}

void
QsoRecordStoreOpsSuite::testRemove()
{
    const fs::path root = scratch_dir() / "remove";
    dqvn::QsoRecordStore store(root.string());
    const dqvn::QsoRecord rec1 = make_record(make_qso(1796918000), "main", 1, "one");
    const dqvn::QsoRecord rec2 = make_record(make_qso(1796918100), "main", 1, "two");
    store.create(rec1);
    store.create(rec2);

    const std::string id1 = rec1.qsoRecordId;
    const std::string id2 = rec2.qsoRecordId;
    CPPUNIT_ASSERT(store.remove(id1));
    CPPUNIT_ASSERT(!store.exists(id1));
    CPPUNIT_ASSERT(store.exists(id2));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.scan().records.size());

    // Removing a missing record is not an error.
    CPPUNIT_ASSERT(!store.remove(id1));
    CPPUNIT_ASSERT_NO_THROW(store.remove(id1));

    // Empty directories are not confused with records.
    fs::create_directories(root / "a" / "b" / "c");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.scan().records.size());
    CPPUNIT_ASSERT(store.scan().corrupt.empty());

    // A missing store root is not created by remove.
    dqvn::QsoRecordStore missing_store((scratch_dir() / "absent").string());
    CPPUNIT_ASSERT(!missing_store.remove(id1));
    CPPUNIT_ASSERT(!fs::exists(scratch_dir() / "absent"));
}

void
QsoRecordStoreOpsSuite::testShouldSkipResumeAndRevision()
{
    const fs::path root = scratch_dir() / "decisions";
    dqvn::QsoRecordStore store(root.string());
    const dqvn::Qso qso = make_qso();
    const nlohmann::json awards = nlohmann::json::object({{"state", "NY"}});
    const std::string fp = "fp";

    // Fresh QSO.
    dqvn::SubmissionDecision decision = store.should_skip(qso, "main", awards, fp);
    CPPUNIT_ASSERT(decision.kind == dqvn::SubmissionDecisionKind::new_record);
    CPPUNIT_ASSERT(!decision.record.has_value());
    const std::string id = dqvn::qso_record_id(qso, "main");
    CPPUNIT_ASSERT_EQUAL(id, decision.qsoRecordId);

    // Begin the pending submission: two buckets, stored payloads, no answers.
    const int64_t b0 = bucket_for(qso.timestamp());
    const int64_t b1 = b0 + 300;
    std::vector<dqvn::SubmissionBucket> buckets = {
        make_bucket(b0, "hash0"),
        make_bucket(b1, "hash1"),
    };
    std::vector<dqvn::SubmissionFrame> frames = {
        make_frame(b0, "hash0", "zero"),
        make_frame(b1, "hash1", "one"),
    };
    store.begin_submission(qso, "main", 0, awards, fp, buckets, frames, 100);
    CPPUNIT_ASSERT(store.exists(id));

    // No answers yet: resume both buckets with the stored payload fields.
    decision = store.should_skip(qso, "main", awards, fp);
    CPPUNIT_ASSERT(decision.kind == dqvn::SubmissionDecisionKind::resume);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), decision.pendingFrames.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), decision.pendingBuckets.size());
    CPPUNIT_ASSERT_EQUAL(b0, decision.pendingBuckets[0]);
    CPPUNIT_ASSERT_EQUAL(b1, decision.pendingBuckets[1]);
    CPPUNIT_ASSERT_EQUAL(std::string("payload-zero"), decision.pendingFrames[0].payload);
    CPPUNIT_ASSERT_EQUAL(std::string("keypart-zero"), decision.pendingFrames[0].keypart);
    CPPUNIT_ASSERT_EQUAL(std::string("signature-zero"),
                         decision.pendingFrames[0].signature);
    CPPUNIT_ASSERT_EQUAL(std::string("hash0"), decision.pendingFrames[0].matchHash);

    // One bucket held: only the other is pending.
    store.record_ack(id, 0, b0,
                     make_ack("M_a0", "ACK", "Success", std::nullopt, 101));
    decision = store.should_skip(qso, "main", awards, fp);
    CPPUNIT_ASSERT(decision.kind == dqvn::SubmissionDecisionKind::resume);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), decision.pendingFrames.size());
    CPPUNIT_ASSERT_EQUAL(b1, decision.pendingBuckets[0]);

    // Error answer is not held: frame stays in the resume set.
    dqvn::SubmissionError err;
    err.msgId = "M_err";
    err.nodeId = "N_abc123";
    err.errorNum = 305;
    err.errorName = "ERR_STORE_PAUSED";
    err.errorMsg = "paused";
    err.receivedAt = 102;
    store.record_error(id, 0, b1, err);
    decision = store.should_skip(qso, "main", awards, fp);
    CPPUNIT_ASSERT(decision.kind == dqvn::SubmissionDecisionKind::resume);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), decision.pendingFrames.size());
    CPPUNIT_ASSERT_EQUAL(b1, decision.pendingBuckets[0]);

    // All buckets held: skip.
    store.record_ack(id, 0, b1,
                     make_ack("M_a1", "NACK", "Refreshed", std::nullopt, 103));
    decision = store.should_skip(qso, "main", awards, fp);
    CPPUNIT_ASSERT(decision.kind == dqvn::SubmissionDecisionKind::skip);

    // Different awards: new revision required.
    decision = store.should_skip(qso, "main",
                                 nlohmann::json::object({{"state", "CA"}}), fp);
    CPPUNIT_ASSERT(decision.kind == dqvn::SubmissionDecisionKind::revision_needed);
    CPPUNIT_ASSERT(decision.nextRevision.has_value());
    CPPUNIT_ASSERT_EQUAL(1, *decision.nextRevision);

    // Different key fingerprint: key mismatch.
    decision = store.should_skip(qso, "main", awards, "other-fp");
    CPPUNIT_ASSERT(decision.kind == dqvn::SubmissionDecisionKind::key_mismatch);

    // Different network is a different QSO record entirely.
    decision = store.should_skip(qso, "test", awards, fp);
    CPPUNIT_ASSERT(decision.kind == dqvn::SubmissionDecisionKind::new_record);
    CPPUNIT_ASSERT(decision.qsoRecordId != id);

    // Revision_needed NACK blocks same-revision resubmission and reports the
    // required next revision.
    store.record_ack(id, 0, b0,
                     make_ack("M_rn", "NACK", "Revision_needed", 3, 104));
    decision = store.should_skip(qso, "main", awards, fp);
    CPPUNIT_ASSERT(decision.kind == dqvn::SubmissionDecisionKind::revision_needed);
    CPPUNIT_ASSERT(decision.nextRevision.has_value());
    CPPUNIT_ASSERT_EQUAL(4, *decision.nextRevision);

    // Non-object awards are refused.
    CPPUNIT_ASSERT_THROW(store.should_skip(qso, "main", nlohmann::json::array(), fp),
                         std::invalid_argument);
}

void
QsoRecordStoreOpsSuite::testRevisionBoundsOnStore()
{
    const fs::path root = scratch_dir() / "revision-bounds";
    dqvn::QsoRecordStore store(root.string());
    const dqvn::QsoRecord record = make_record(make_qso(), "main", 1, "x");
    store.create(record);
    const std::string id = record.qsoRecordId;
    const fs::path path = store.path_for(id);
    const int64_t bucket = record.buckets[0].bucketTimestamp;
    const std::string before = read_text(path);

    // An ack with highestRevision INT_MAX is refused by record_ack and leaves
    // the stored record untouched; the arithmetic never reaches an overflow.
    const dqvn::SubmissionAck too_high = make_ack(
        "M_bad", "NACK", "Revision_needed", std::numeric_limits<int>::max(), 200);
    CPPUNIT_ASSERT_THROW(store.record_ack(id, 0, bucket, too_high), std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(before, read_text(path));

    // A locally loaded record carrying highestRevision INT_MAX is rejected by
    // load() and by should_skip(), not wrapped or acted upon.
    {
        nlohmann::json bad = record.to_json();
        bad["revisions"][0]["frames"][0]["acks"].push_back(
            {{"msgId", "M_bad"},
             {"nodeId", "N_abc123"},
             {"state", "NACK"},
             {"status", "Revision_needed"},
             {"highestRevision", std::numeric_limits<int>::max()},
             {"storedAt", 200},
             {"receivedAt", 200}});
        write_text(path, bad.dump());
        CPPUNIT_ASSERT_THROW(store.load(id), std::runtime_error);
        CPPUNIT_ASSERT_THROW(
            store.should_skip(make_qso(), "main", record.revisions[0].awards,
                              record.revisions[0].callsignSigningKeyFingerprint),
            std::runtime_error);
        write_text(path, before);
    }

    // highestRevision at INT_MAX - 1 is valid; should_skip reports
    // revision_needed but names no successor revision because the protocol
    // maximum leaves none.
    {
        const dqvn::SubmissionAck at_max = make_ack(
            "M_max", "NACK", "Revision_needed",
            static_cast<int>(dqvn::kMaxRevision), 200);
        const dqvn::QsoRecord updated = store.record_ack(id, 0, bucket, at_max);
        CPPUNIT_ASSERT_EQUAL(
            static_cast<int>(dqvn::kMaxRevision),
            *updated.revisions[0].frames[0].acks[0].highestRevision);
        const dqvn::SubmissionDecision decision =
            store.should_skip(make_qso(), "main", record.revisions[0].awards,
                              record.revisions[0].callsignSigningKeyFingerprint);
        CPPUNIT_ASSERT(decision.kind
                       == dqvn::SubmissionDecisionKind::revision_needed);
        CPPUNIT_ASSERT(!decision.nextRevision.has_value());
        CPPUNIT_ASSERT(decision.detail.find("no higher revision")
                       != std::string::npos);
    }

    // An ordinary bounded highestRevision still yields the next revision.
    {
        const dqvn::Qso qso2 = make_qso(1796918300);
        const dqvn::QsoRecord record2 = make_record(qso2, "main", 1, "y");
        store.create(record2);
        const dqvn::SubmissionAck normal =
            make_ack("M_ok", "NACK", "Revision_needed", 4, 300);
        store.record_ack(record2.qsoRecordId, 0,
                         record2.buckets[0].bucketTimestamp, normal);
        const dqvn::SubmissionDecision decision = store.should_skip(
            qso2, "main", record2.revisions[0].awards,
            record2.revisions[0].callsignSigningKeyFingerprint);
        CPPUNIT_ASSERT(decision.kind
                       == dqvn::SubmissionDecisionKind::revision_needed);
        CPPUNIT_ASSERT(decision.nextRevision.has_value());
        CPPUNIT_ASSERT_EQUAL(5, *decision.nextRevision);
    }
}

void
QsoRecordStoreOpsSuite::testRevisionTimestampsAndRefresh()
{
    const fs::path root = scratch_dir() / "revisions";
    dqvn::QsoRecordStore store(root.string());
    const dqvn::Qso qso = make_qso();
    const nlohmann::json awards1 = nlohmann::json::object({{"v", 1}});
    const nlohmann::json awards2 = nlohmann::json::object({{"v", 2}});
    const std::string id = dqvn::qso_record_id(qso, "main");

    const int64_t b0 = bucket_for(qso.timestamp());
    const int64_t b1 = b0 + 300;
    std::vector<dqvn::SubmissionBucket> buckets = {
        make_bucket(b0, "hash0"),
        make_bucket(b1, "hash1"),
    };
    std::vector<dqvn::SubmissionFrame> frames = {
        make_frame(b0, "hash0", "zero"),
        make_frame(b1, "hash1", "one"),
    };
    store.begin_submission(qso, "main", 0, awards1, "fp1", buckets, frames, 100);

    // Frame header fields, attempts and submission timestamps.
    dqvn::QsoRecord rec =
        store.record_frame_framed(id, 0, b0, "M_frame", 1000, 1030);
    CPPUNIT_ASSERT_EQUAL(std::string("M_frame"), rec.revisions[0].frames[0].msgId);
    CPPUNIT_ASSERT_EQUAL(int64_t(1000), rec.revisions[0].frames[0].issuedAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(1030), rec.revisions[0].frames[0].expiresAt);
    CPPUNIT_ASSERT_EQUAL(0, rec.revisions[0].frames[0].attempts);

    rec = store.record_frame_sent(id, 0, b0, "M_frame", 1000, 1030, 1001);
    CPPUNIT_ASSERT_EQUAL(1, rec.revisions[0].frames[0].attempts);
    CPPUNIT_ASSERT_EQUAL(int64_t(1001), rec.revisions[0].frames[0].sentAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(1001), rec.revisions[0].submittedAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(1001), rec.revisions[0].lastSubmittedAt);

    rec = store.record_frame_sent(id, 0, b0, "M_frame2", 1010, 1040, 1011);
    CPPUNIT_ASSERT_EQUAL(2, rec.revisions[0].frames[0].attempts);
    CPPUNIT_ASSERT_EQUAL(int64_t(1001), rec.revisions[0].submittedAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(1011), rec.revisions[0].lastSubmittedAt);

    // acceptedAt is set once on the first holding answer.
    rec = store.record_ack(id, 0, b0,
                           make_ack("M_a1", "ACK", "Success", std::nullopt, 1005));
    CPPUNIT_ASSERT(rec.revisions[0].acceptedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(1005), *rec.revisions[0].acceptedAt);
    rec = store.record_ack(id, 0, b0,
                           make_ack("M_a2", "NACK", "Duplicate", std::nullopt, 1006));
    CPPUNIT_ASSERT_EQUAL(int64_t(1005), *rec.revisions[0].acceptedAt);

    // add_revision numbers 0 then 1 and keeps separate awards and frames.
    std::vector<dqvn::SubmissionFrame> frames2 = {
        make_frame(b0, "hash0", "two"),
        make_frame(b1, "hash1", "two"),
    };
    rec = store.add_revision(id, awards2, "fp2", frames2, 2000);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), rec.revisions.size());
    CPPUNIT_ASSERT_EQUAL(0, rec.revisions[0].revision);
    CPPUNIT_ASSERT_EQUAL(awards1, rec.revisions[0].awards);
    CPPUNIT_ASSERT_EQUAL(1, rec.revisions[1].revision);
    CPPUNIT_ASSERT_EQUAL(awards2, rec.revisions[1].awards);
    CPPUNIT_ASSERT_EQUAL(std::string("fp2"),
                         rec.revisions[1].callsignSigningKeyFingerprint);
    CPPUNIT_ASSERT(!rec.revisions[1].acceptedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(2000), rec.revisions[1].lastSubmittedAt);
    CPPUNIT_ASSERT_EQUAL(std::string("payload-two"), rec.revisions[1].frames[0].payload);

    // An explicit revision number overload appends revision 2.
    rec = store.add_revision(id, 2, awards1, "fp3", frames2, 3000);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), rec.revisions.size());
    CPPUNIT_ASSERT_EQUAL(2, rec.revisions[2].revision);
    CPPUNIT_ASSERT_EQUAL(awards1, rec.revisions[2].awards);
    CPPUNIT_ASSERT_EQUAL(std::string("fp3"),
                         rec.revisions[2].callsignSigningKeyFingerprint);

    // Out-of-order revision is refused.
    dqvn::SubmissionRevision stale;
    stale.revision = 1;
    stale.awards = awards1;
    stale.callsignSigningKeyFingerprint = "fp1";
    stale.frames = frames;
    CPPUNIT_ASSERT_THROW(store.add_revision(id, stale), std::runtime_error);

    // Refresh candidates: age from the last accepted issuedAt, not storedAt;
    // ordered oldest first; fully held records only.
    dqvn::QsoRecordStore refresh_store((scratch_dir() / "refresh").string());
    struct HeldSpec
    {
        int64_t timestamp;
        int64_t issued_at;
        int64_t stored_at;
    };
    const HeldSpec specs[] = {
        {1796918000, 1000, 5000},   // candidate
        {1796918300, 1800, 100},    // too new (storedAt is older but ignored)
        {1796918600, 500, 9999},    // candidate, oldest
        {1796918900, 1500, 1500},   // boundary: age == retention
    };
    std::vector<std::string> ids;
    for (const HeldSpec& spec : specs) {
        const dqvn::Qso q = make_qso(spec.timestamp);
        dqvn::QsoRecord r = make_record(q, "main", 1, std::to_string(spec.timestamp));
        r.revisions[0].frames[0].issuedAt = spec.issued_at;
        r.revisions[0].frames[0].expiresAt = spec.issued_at + 30;
        r.revisions[0].frames[0].sentAt = spec.issued_at;
        dqvn::SubmissionAck ack = make_ack("M_ok", "ACK", "Success", std::nullopt,
                                           spec.issued_at + 1);
        ack.storedAt = spec.stored_at;
        r.revisions[0].frames[0].acks.push_back(ack);
        r.revisions[0].acceptedAt = spec.issued_at + 1;
        refresh_store.create(r);
        ids.push_back(r.qsoRecordId);
    }

    const std::vector<dqvn::QsoRecord> candidates =
        refresh_store.find_refresh_candidates(2500, 1000);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), candidates.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(500), candidates[0].revisions[0].frames[0].issuedAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(1000), candidates[1].revisions[0].frames[0].issuedAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(1500), candidates[2].revisions[0].frames[0].issuedAt);
    CPPUNIT_ASSERT_EQUAL(ids[2], candidates[0].qsoRecordId);
    CPPUNIT_ASSERT_EQUAL(ids[0], candidates[1].qsoRecordId);
    CPPUNIT_ASSERT_EQUAL(ids[3], candidates[2].qsoRecordId);
    CPPUNIT_ASSERT_THROW(refresh_store.find_refresh_candidates(2500, -1),
                         std::invalid_argument);

    // Expired pending frames are still resumable and are not refresh
    // candidates.
    dqvn::QsoRecord pending = make_record(make_qso(1796919200), "main", 1, "pending");
    pending.revisions[0].frames[0].issuedAt = 10;
    pending.revisions[0].frames[0].expiresAt = 40;
    refresh_store.create(pending);
    const std::vector<dqvn::QsoRecord> pend = refresh_store.find_pending();
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), pend.size());
    CPPUNIT_ASSERT_EQUAL(pending.qsoRecordId, pend[0].qsoRecordId);
    const std::vector<dqvn::QsoRecord> after_pending =
        refresh_store.find_refresh_candidates(50000, 1000);
    CPPUNIT_ASSERT_EQUAL(std::size_t(4), after_pending.size());
    for (const dqvn::QsoRecord& candidate : after_pending)
        CPPUNIT_ASSERT(candidate.qsoRecordId != pending.qsoRecordId);
}

void
QsoRecordStoreOpsSuite::testVersionRejection()
{
    const fs::path root = scratch_dir() / "version";
    dqvn::QsoRecordStore store(root.string());
    const dqvn::QsoRecord record = make_record(make_qso(), "main", 1, "ver");
    store.create(record);
    const std::string id = record.qsoRecordId;
    const fs::path path = store.path_for(id);

    nlohmann::json newer = record.to_json();
    newer["recordVersion"] = 2;
    const std::string text = newer.dump();
    write_text(path, text);

    bool threw = false;
    try {
        store.load(id);
    } catch (const std::runtime_error& e) {
        threw = true;
        CPPUNIT_ASSERT(std::string(e.what()).find(path.string()) != std::string::npos);
    }
    CPPUNIT_ASSERT(threw);
    CPPUNIT_ASSERT_THROW(store.update(id, bump_created_at), std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(text, read_text(path));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.scan().corrupt.size());
}

void
QsoRecordStoreOpsSuite::testQslRefs()
{
    const fs::path root = scratch_dir() / "qslrefs";
    dqvn::QsoRecordStore store(root.string());
    const dqvn::QsoRecord record = make_record(make_qso(), "main", 1, "qref");
    store.create(record);
    const std::string id = record.qsoRecordId;
    const std::string qsl_a(64, 'a');
    const std::string qsl_b(64, 'b');

    dqvn::QsoRecord rec = store.upsert_qsl_ref(id, qsl_a, false, 100);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), rec.qslRefs.size());
    CPPUNIT_ASSERT_EQUAL(qsl_a, rec.qslRefs[0].qslRecordId);
    CPPUNIT_ASSERT_EQUAL(int64_t(100), rec.qslRefs[0].recordedAt);
    CPPUNIT_ASSERT(!rec.qslRefs[0].ambiguous);
    CPPUNIT_ASSERT(!rec.qslRefs[0].superseded);

    // Updating the flag deduplicates and keeps the original recordedAt.
    rec = store.upsert_qsl_ref(id, qsl_a, true, 200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), rec.qslRefs.size());
    CPPUNIT_ASSERT(rec.qslRefs[0].ambiguous);
    CPPUNIT_ASSERT_EQUAL(int64_t(100), rec.qslRefs[0].recordedAt);

    // Other refs preserved.
    rec = store.upsert_qsl_ref(id, qsl_b, false, 300);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), rec.qslRefs.size());
    CPPUNIT_ASSERT_EQUAL(qsl_a, rec.qslRefs[0].qslRecordId);
    CPPUNIT_ASSERT_EQUAL(qsl_b, rec.qslRefs[1].qslRecordId);

    // Round-trips through JSON.
    const std::optional<dqvn::QsoRecord> loaded = store.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), loaded->qslRefs.size());
    CPPUNIT_ASSERT(loaded->qslRefs[0].ambiguous);
    CPPUNIT_ASSERT_EQUAL(int64_t(300), loaded->qslRefs[1].recordedAt);

    // Removing one ref leaves the other; removing a missing one is a no-op.
    rec = store.remove_qsl_ref(id, qsl_a);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), rec.qslRefs.size());
    CPPUNIT_ASSERT_EQUAL(qsl_b, rec.qslRefs[0].qslRecordId);
    rec = store.remove_qsl_ref(id, qsl_a);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), rec.qslRefs.size());

    // Invalid QSL record IDs are refused.
    CPPUNIT_ASSERT_THROW(store.upsert_qsl_ref(id, "bad", false, 1),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(store.remove_qsl_ref(id, std::string(64, 'A')),
                         std::invalid_argument);

    // The submission record carries no QSL content or reverse fields.
    const nlohmann::json j = store.load(id)->to_json();
    const std::string text = j.dump();
    CPPUNIT_ASSERT(text.find("signedBy") == std::string::npos);
    CPPUNIT_ASSERT(text.find("nodePublicKeyFingerprint") == std::string::npos);
    CPPUNIT_ASSERT(text.find("qsl\":") == std::string::npos);
    CPPUNIT_ASSERT(j.at("qslRefs").at(0).size() == 4);
    CPPUNIT_ASSERT(!j.at("qslRefs").at(0).at("superseded").get<bool>());
}
