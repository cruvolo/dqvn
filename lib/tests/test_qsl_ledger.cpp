// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for QslLedger (docs/m6-plan.md section 8.3, T53): work and done
// lifecycle, reload skips, production persistence checks, exact input-pair
// keys, missing QSL / signature handling, key-unavailable retry, advisory-only
// updates, stale results, torn-tail repair, malformed lines, corrupt headers,
// compaction, file privacy and crash ordering.

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "Platform.h"
#include "HashTree.h"
#include "Qsl.h"
#include "QslLedger.h"
#include "QslRecordStore.h"
#include "test_support.h"

#include "crypto/Ed25519KeyPair.h"

#include "qsl_fixtures.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

std::string
hex_id(uint64_t value)
{
    std::ostringstream out;
    out << std::string(48, '0') << std::hex << std::setw(16) << std::setfill('0') << value;
    return out.str();
}

dqvn::Hash256
make_id(uint64_t value)
{
    return dqvn::Hash256::from_hex(hex_id(value));
}

dqvn::Hash256
make_match_hash(uint64_t value, const std::string& bucket_hex)
{
    return dqvn::Hash256::from_hex(bucket_hex + hex_id(value).substr(4));
}

dqvn::QslLedgerInput
make_input(uint64_t entry_id,
           uint64_t revision,
           uint64_t issued_at,
           const std::string& callsign = std::string())
{
    dqvn::QslLedgerInput input;
    input.entry_id = make_id(entry_id);
    input.revision = revision;
    input.issued_at = issued_at;
    input.callsign = callsign;
    return input;
}

std::string
read_text(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

void
append_raw(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary | std::ios::app);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::string
sign_text(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    return dqvn::Base64::encode_urlsafe(key.sign(data));
}

dqvn::QslSignedByEntry
own_signer(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    dqvn::QslSignedByEntry entry;
    entry.nodeId = "N_ledgernode1";
    entry.nodePublicKeyFingerprint = key.fingerprint_wire();
    entry.signature = sign_text(key, text);
    entry.local = true;
    return entry;
}

dqvn::QslAdvisory
conflict_advisory()
{
    dqvn::QslAdvisory advisory;
    advisory.reason = "revision_conflict";
    advisory.resubmit = {"K1ABC"};
    advisory.revision = {0};
    return advisory;
}

dqvn::QslRecord
make_record(const dqvn::crypto::KeyPair& key, bool with_advisory, bool sign_advisory)
{
    dqvn::QslRecord record;
    record.recordVersion = dqvn::QslRecord::kCurrentRecordVersion;
    record.qsl = dqvn::QslBody::from_json(dqvn_test::qsl_fixture_same_band_qsl());
    record.qslRecordId = dqvn::qsl_record_id(record.qsl).hex;
    record.rawQsl = dqvn::canonical_qsl_bytes(record.qsl);
    record.signedBy.push_back(own_signer(key, record.rawQsl));
    record.firstSeenAt = 100;
    record.updatedAt = 100;
    if (with_advisory) {
        dqvn::QslAdvisoryRecord advisory_record;
        advisory_record.advisory = conflict_advisory();
        if (sign_advisory) {
            const std::string wire_id = dqvn::qsl_record_id(record.qsl).wire;
            const std::string signed_text =
                wire_id + "|" + dqvn::canonical_advisory_bytes(advisory_record.advisory);
            advisory_record.signedBy.push_back(own_signer(key, signed_text));
        }
        record.advisories.push_back(advisory_record);
    }
    return record;
}

dqvn::QslLedgerResult
make_qsl_result(const dqvn::QslRecord& record, bool with_advisory)
{
    dqvn::QslLedgerResult result;
    result.input_a = make_input(1, 0, 100, "K1ABC");
    result.input_b = make_input(2, 0, 200, "W2DEF");
    result.outcome = dqvn::QslLedgerOutcome::qsl;
    result.qsl_id = record.qslRecordId;
    if (with_advisory)
        result.advisory_digests.push_back(dqvn::advisory_digest(conflict_advisory()));
    return result;
}

void
clear_advisory_signatures(dqvn::QslRecord& record)
{
    for (dqvn::QslAdvisoryRecord& advisory : record.advisories)
        advisory.signedBy.clear();
}

size_t
count_lines_with_type(const std::string& text, const std::string& type)
{
    std::size_t count = 0;
    const std::string needle = "\"type\":\"" + type + "\"";
    std::size_t offset = 0;
    while (offset < text.size()) {
        const std::size_t newline = text.find('\n', offset);
        if (newline == std::string::npos)
            break;
        if (text.substr(offset, newline - offset).find(needle) != std::string::npos)
            ++count;
        offset = newline + 1;
    }
    return count;
}

nlohmann::json
manual_input_json(const dqvn::QslLedgerInput& input)
{
    nlohmann::json j;
    j["entryId"] = input.entry_id.to_hex();
    j["revision"] = input.revision;
    j["issuedAt"] = input.issued_at;
    if (!input.callsign.empty())
        j["callsign"] = input.callsign;
    return j;
}

std::string
manual_result_line(const dqvn::QslLedgerResult& result)
{
    nlohmann::json j;
    j["type"] = "result";
    j["outcome"] = dqvn::qsl_ledger_outcome_name(result.outcome);
    j["inputA"] = manual_input_json(result.input_a);
    j["inputB"] = manual_input_json(result.input_b);
    if (!result.qsl_id.empty())
        j["qslId"] = result.qsl_id;
    if (!result.advisory_digests.empty())
        j["advisoryDigests"] = result.advisory_digests;
    if (!result.reason.empty())
        j["reason"] = result.reason;
    return j.dump() + "\n";
}

} // namespace

class QslLedgerSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslLedgerSuite);
    CPPUNIT_TEST(testWorkLifecycleAndReload);
    CPPUNIT_TEST(testWorkSplitting);
    CPPUNIT_TEST(testResultKeyAndOutcomes);
    CPPUNIT_TEST(testProductionRequiresPersistence);
    CPPUNIT_TEST(testMissingQslAndSignatureNoSkip);
    CPPUNIT_TEST(testAdvisoryOnlyUpdate);
    CPPUNIT_TEST(testStaleResult);
    CPPUNIT_TEST(testTornTailAndMalformedLines);
    CPPUNIT_TEST(testCorruptHeader);
    CPPUNIT_TEST(testCompaction);
    CPPUNIT_TEST(testCrashOrdering);
    CPPUNIT_TEST(testProductionCompactsCompletedWork);
    CPPUNIT_TEST(testCrashBetweenResultAndCompaction);
    CPPUNIT_TEST(testCompactionLeavesCompleteFile);
    CPPUNIT_TEST(testPrivacyAndNoFingerprints);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testWorkLifecycleAndReload();
    void testWorkSplitting();
    void testResultKeyAndOutcomes();
    void testProductionRequiresPersistence();
    void testMissingQslAndSignatureNoSkip();
    void testAdvisoryOnlyUpdate();
    void testStaleResult();
    void testTornTailAndMalformedLines();
    void testCorruptHeader();
    void testCompaction();
    void testCrashOrdering();
    void testProductionCompactsCompletedWork();
    void testCrashBetweenResultAndCompaction();
    void testCompactionLeavesCompleteFile();
    void testPrivacyAndNoFingerprints();

private:
    std::unique_ptr<dqvn_test::TempDir> dir_;
    fs::path ledger_dir() const { return dir_->path() / "qsl-state"; }
    fs::path qsl_dir() const { return dir_->path() / "qsls"; }
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslLedgerSuite);

void
QslLedgerSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-qsl-ledger-test-");
}

void
QslLedgerSuite::tearDown()
{
    dir_.reset();
}

void
QslLedgerSuite::testWorkLifecycleAndReload()
{
    const dqvn::Hash256 match = make_match_hash(1, "a1b2");
    const dqvn::Hash256 first = make_id(11);
    const dqvn::Hash256 second = make_id(12);
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        CPPUNIT_ASSERT_EQUAL(uint64_t(1), ledger.record_work(match, {second, first, first}));
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), ledger.pending_work().size());
        const dqvn::QslLedgerWork work = ledger.pending_work()[0];
        CPPUNIT_ASSERT(match == work.match_hash);
        CPPUNIT_ASSERT_EQUAL(uint64_t(1), work.attempt);
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), work.entry_ids.size());
        CPPUNIT_ASSERT(first < second);
        CPPUNIT_ASSERT(work.entry_ids[0] == first);
        CPPUNIT_ASSERT(work.entry_ids[1] == second);

        // Empty work writes nothing and returns 0.
        CPPUNIT_ASSERT_EQUAL(uint64_t(0), ledger.record_work(match, {}));

        ledger.mark_work_done(match, 1);
        CPPUNIT_ASSERT(ledger.pending_work().empty());
        CPPUNIT_ASSERT_EQUAL(uint64_t(2), ledger.record_work(match, {first}));
    }

    // Reload preserves pending work and continues attempt numbering.
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        const std::vector<dqvn::QslLedgerWork> pending = ledger.pending_work();
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), pending.size());
        CPPUNIT_ASSERT_EQUAL(uint64_t(2), pending[0].attempt);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), pending[0].entry_ids.size());
        ledger.mark_work_done(match, 2);
        CPPUNIT_ASSERT_EQUAL(uint64_t(3), ledger.record_work(match, {second}));
    }
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        const std::vector<dqvn::QslLedgerWork> pending = ledger.pending_work();
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), pending.size());
        CPPUNIT_ASSERT_EQUAL(uint64_t(3), pending[0].attempt);
        ledger.mark_work_done(match, 3);
        CPPUNIT_ASSERT(ledger.pending_work().empty());
    }
}

void
QslLedgerSuite::testWorkSplitting()
{
    const dqvn::Hash256 match = make_match_hash(2, "c3d4");
    std::vector<dqvn::Hash256> ids;
    for (uint64_t i = 1; i <= 1100; ++i)
        ids.push_back(make_id(1000 + i));
    uint64_t attempt = 0;
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        attempt = ledger.record_work(match, ids);
        CPPUNIT_ASSERT_EQUAL(uint64_t(1), attempt);
    }
    dqvn::QslLedger ledger(ledger_dir().string());
    const std::string file_text = read_text(ledger.path_for(match));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), count_lines_with_type(file_text, "work"));
    const std::vector<dqvn::QslLedgerWork> pending = ledger.pending_work();
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), pending.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1100), pending[0].entry_ids.size());
    CPPUNIT_ASSERT_EQUAL(attempt, pending[0].attempt);
}

void
QslLedgerSuite::testResultKeyAndOutcomes()
{
    dqvn::QslLedger ledger(ledger_dir().string());
    const dqvn::Hash256 match = make_match_hash(3, "a1b2");
    const dqvn::QslLedgerInput first = make_input(21, 0, 100);
    const dqvn::QslLedgerInput second = make_input(22, 1, 200);

    dqvn::QslLedgerResult invalid;
    invalid.input_a = first;
    invalid.input_b = second;
    invalid.outcome = dqvn::QslLedgerOutcome::invalid;
    invalid.reason = "orientation_mismatch";
    ledger.record_result(match, invalid);

    // Both input orders and changed issuedAt find or miss the exact key.
    const std::optional<dqvn::QslLedgerResult> found =
        ledger.lookup_result(match, second, first);
    CPPUNIT_ASSERT(found.has_value());
    CPPUNIT_ASSERT(found->outcome == dqvn::QslLedgerOutcome::invalid);
    CPPUNIT_ASSERT_EQUAL(std::string("orientation_mismatch"), found->reason);
    CPPUNIT_ASSERT(found->input_a.entry_id < found->input_b.entry_id);
    CPPUNIT_ASSERT(!ledger.lookup_result(
                        match, make_input(21, 0, 101), second).has_value());
    CPPUNIT_ASSERT(!ledger.lookup_result(
                        match, make_input(21, 1, 100), second).has_value());
    CPPUNIT_ASSERT_THROW(ledger.lookup_result(match, first, first), std::invalid_argument);

    dqvn::QslRecordStore store(qsl_dir().string());
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::QslLedgerSkipDecision invalid_skip = dqvn::QslLedger::evaluate_skip(
        *found, store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(invalid_skip.action == dqvn::QslLedgerSkipAction::skip_validation);

    dqvn::QslLedgerResult retry;
    retry.input_a = first;
    retry.input_b = second;
    retry.outcome = dqvn::QslLedgerOutcome::key_unavailable;
    retry.reason = "key_unavailable";
    ledger.record_result(match, retry);
    const std::optional<dqvn::QslLedgerResult> found_retry =
        ledger.lookup_result(match, first, second);
    CPPUNIT_ASSERT(found_retry.has_value());
    CPPUNIT_ASSERT(!found_retry->final_outcome());
    const dqvn::QslLedgerSkipDecision retry_skip = dqvn::QslLedger::evaluate_skip(
        *found_retry, store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(retry_skip.action == dqvn::QslLedgerSkipAction::retryable_key);

    // A qsl result cannot be written through the non-production entry point.
    dqvn::QslLedgerResult qsl_result;
    qsl_result.input_a = make_input(21, 0, 100, "K1ABC");
    qsl_result.input_b = make_input(22, 0, 200, "W2DEF");
    qsl_result.outcome = dqvn::QslLedgerOutcome::qsl;
    qsl_result.qsl_id = dqvn_test::qsl_fixture_same_band_id_hex();
    CPPUNIT_ASSERT_THROW(ledger.record_result(match, qsl_result), std::invalid_argument);

    // Field validation: callsigns only on qsl, reason required for failures.
    dqvn::QslLedgerResult bad_invalid = invalid;
    bad_invalid.input_a.callsign = "K1ABC";
    CPPUNIT_ASSERT_THROW(ledger.record_result(match, bad_invalid), std::runtime_error);
    bad_invalid = invalid;
    bad_invalid.reason.clear();
    CPPUNIT_ASSERT_THROW(ledger.record_result(match, bad_invalid), std::runtime_error);

    // Reload returns the latest result for each exact key.
    dqvn::QslLedger reloaded(ledger_dir().string());
    CPPUNIT_ASSERT(reloaded.lookup_result(match, first, second).has_value());
    CPPUNIT_ASSERT(reloaded.lookup_result(match, second, first)->outcome
                   == dqvn::QslLedgerOutcome::key_unavailable);
}

void
QslLedgerSuite::testProductionRequiresPersistence()
{
    dqvn::QslRecordStore store(qsl_dir().string());
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::QslRecord record = make_record(key, false, false);
    const dqvn::QslLedgerResult result = make_qsl_result(record, false);
    const dqvn::Hash256 match = make_match_hash(4, "a1b2");

    dqvn::QslLedger ledger(ledger_dir().string());
    // Nothing is persisted yet: the production result must be refused.
    CPPUNIT_ASSERT_THROW(
        ledger.record_production_result(match, result, store, "N_ledgernode1", key),
        std::runtime_error);
    CPPUNIT_ASSERT(!ledger.lookup_result(
                        match, result.input_a, result.input_b).has_value());

    // The wrong node id/key does not verify.
    store.create(record);
    std::string wrong_node = "N_othernode1";
    CPPUNIT_ASSERT_THROW(
        ledger.record_production_result(match, result, store, wrong_node, key),
        std::runtime_error);
    const dqvn::crypto::Ed25519KeyPair other_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    CPPUNIT_ASSERT_THROW(
        ledger.record_production_result(match, result, store, "N_ledgernode1", other_key),
        std::runtime_error);

    ledger.record_production_result(match, result, store, "N_ledgernode1", key);
    const std::optional<dqvn::QslLedgerResult> stored =
        ledger.lookup_result(match, result.input_a, result.input_b);
    CPPUNIT_ASSERT(stored.has_value());
    CPPUNIT_ASSERT(stored->outcome == dqvn::QslLedgerOutcome::qsl);
    CPPUNIT_ASSERT_EQUAL(record.qslRecordId, stored->qsl_id);

    dqvn::QslLedgerSkipDecision skip = ledger.lookup_skip(
        match, result.input_a, result.input_b, store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::skip_validation);

    // Wrong callsign/revision pairing in the result is refused.
    dqvn::QslLedgerResult wrong_revision = result;
    wrong_revision.input_a.revision = 7;
    CPPUNIT_ASSERT_THROW(
        ledger.record_production_result(match, wrong_revision, store, "N_ledgernode1", key),
        std::runtime_error);

    // Reload yields the same result and skip.
    dqvn::QslLedger reloaded(ledger_dir().string());
    skip = reloaded.lookup_skip(match, result.input_a, result.input_b,
                                store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::skip_validation);
}

void
QslLedgerSuite::testMissingQslAndSignatureNoSkip()
{
    dqvn::QslRecordStore store(qsl_dir().string());
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::QslRecord record = make_record(key, false, false);
    const dqvn::QslLedgerResult result = make_qsl_result(record, false);
    const dqvn::Hash256 match = make_match_hash(5, "a1b2");

    dqvn::QslLedger ledger(ledger_dir().string());
    store.create(record);
    ledger.record_production_result(match, result, store, "N_ledgernode1", key);

    // Removing the QSL record means no skip and regeneration is required.
    CPPUNIT_ASSERT(store.remove(record.qslRecordId));
    dqvn::QslLedgerSkipDecision skip = ledger.lookup_skip(
        match, result.input_a, result.input_b, store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::none);
    CPPUNIT_ASSERT(!skip.detail.empty());

    // A record whose own signature was removed also does not suppress.
    store.create(record);
    store.update(record.qslRecordId, clear_advisory_signatures);
    // clear_advisory_signatures leaves top-level signatures intact, so this
    // still skips.  Now remove the top-level signature with a mutation helper.
    store.update(record.qslRecordId, [](dqvn::QslRecord& rec) { rec.signedBy.clear(); });
    skip = ledger.lookup_skip(match, result.input_a, result.input_b,
                              store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::none);

    // A changed qsl body no longer hashes to the recorded id.
    const dqvn::QslRecord changed = make_record(key, false, false);
    store.remove(record.qslRecordId);
    store.create(changed);
    // Restore the original record, then check tampering by pointing the result
    // at another id.
    dqvn::QslLedgerResult other_id = result;
    other_id.qsl_id = std::string(64, 'f');
    CPPUNIT_ASSERT(!dqvn::QslLedger::verify_persisted_qsl(
        other_id, store, "N_ledgernode1", key, nullptr, nullptr));
}

void
QslLedgerSuite::testAdvisoryOnlyUpdate()
{
    dqvn::QslRecordStore store(qsl_dir().string());
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::QslRecord record = make_record(key, true, true);
    const dqvn::QslLedgerResult result = make_qsl_result(record, true);
    const dqvn::Hash256 match = make_match_hash(6, "a1b2");
    const std::string digest = dqvn::advisory_digest(conflict_advisory());

    dqvn::QslLedger ledger(ledger_dir().string());
    store.create(record);
    ledger.record_production_result(match, result, store, "N_ledgernode1", key);
    dqvn::QslLedgerSkipDecision skip = ledger.lookup_skip(
        match, result.input_a, result.input_b, store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::skip_validation);

    // Losing this node's advisory signature leaves the QSL valid but asks for
    // the advisory-only update, not pair revalidation.
    store.update(record.qslRecordId, clear_advisory_signatures);
    skip = ledger.lookup_skip(match, result.input_a, result.input_b,
                              store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::advisory_only);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), skip.missing_advisory_digests.size());
    CPPUNIT_ASSERT_EQUAL(digest, skip.missing_advisory_digests[0]);

    // A QSL without the listed advisory at all is also advisory-only.
    store.update(record.qslRecordId, [](dqvn::QslRecord& rec) { rec.advisories.clear(); });
    skip = ledger.lookup_skip(match, result.input_a, result.input_b,
                              store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::advisory_only);
    CPPUNIT_ASSERT_EQUAL(digest, skip.missing_advisory_digests[0]);

    // Signing it again restores the full skip.
    store.update(record.qslRecordId, [&key](dqvn::QslRecord& rec) {
        rec.advisories.clear();
        dqvn::QslAdvisoryRecord advisory_record;
        advisory_record.advisory = conflict_advisory();
        const std::string wire_id = dqvn::qsl_record_id(rec.qsl).wire;
        const std::string signed_text =
            wire_id + "|" + dqvn::canonical_advisory_bytes(advisory_record.advisory);
        advisory_record.signedBy.push_back(own_signer(key, signed_text));
        rec.advisories.push_back(advisory_record);
    });
    skip = ledger.lookup_skip(match, result.input_a, result.input_b,
                              store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::skip_validation);

    // Updating the result's advisory digest list for the same exact input key
    // replaces the cached result without affecting the skip.
    ledger.record_production_result(match, result, store, "N_ledgernode1", key);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), ledger.stats().results);
}

void
QslLedgerSuite::testStaleResult()
{
    dqvn::QslRecordStore store(qsl_dir().string());
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::QslRecord record = make_record(key, false, false);
    const dqvn::Hash256 match = make_match_hash(7, "a1b2");

    dqvn::QslLedger ledger(ledger_dir().string());
    dqvn::QslLedgerResult stale;
    stale.input_a = make_input(71, 0, 100);
    stale.input_b = make_input(72, 0, 200);
    stale.outcome = dqvn::QslLedgerOutcome::stale;
    stale.qsl_id = record.qslRecordId;
    ledger.record_result(match, stale);

    // Without the existing QSL the stale result does not skip.
    dqvn::QslLedgerSkipDecision skip = ledger.lookup_skip(
        match, stale.input_a, stale.input_b, store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::none);

    store.create(record);
    skip = ledger.lookup_skip(match, stale.input_a, stale.input_b,
                              store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::skip_validation);

    dqvn::QslLedgerResult bad = stale;
    bad.input_a.callsign = "K1ABC";
    CPPUNIT_ASSERT_THROW(ledger.record_result(match, bad), std::runtime_error);
}

void
QslLedgerSuite::testTornTailAndMalformedLines()
{
    const dqvn::Hash256 match = make_match_hash(8, "a1b2");
    const dqvn::Hash256 a = make_id(81);
    const dqvn::Hash256 b = make_id(82);
    uint64_t attempt = 0;
    std::string path;
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        path = ledger.path_for(match);
        attempt = ledger.record_work(match, {a, b});
        dqvn::QslLedgerResult invalid;
        invalid.input_a = make_input(81, 0, 100);
        invalid.input_b = make_input(82, 0, 200);
        invalid.outcome = dqvn::QslLedgerOutcome::invalid;
        invalid.reason = "decryption_failed";
        ledger.record_result(match, invalid);
    }

    // A crash mid-append leaves a trailing fragment with no newline.
    append_raw(path, "{\"type\":\"work\",\"match");

    {
        dqvn::QslLedger ledger(ledger_dir().string());
        const std::vector<dqvn::QslLedgerWork> pending = ledger.pending_work();
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), pending.size());
        CPPUNIT_ASSERT_EQUAL(attempt, pending[0].attempt);
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), pending[0].entry_ids.size());
        CPPUNIT_ASSERT(ledger.lookup_result(
                           match, make_input(81, 0, 100), make_input(82, 0, 200))
                           .has_value());
        CPPUNIT_ASSERT(ledger.stats().repaired_tails >= 1);
        const std::string repaired = read_text(path);
        CPPUNIT_ASSERT(!repaired.empty());
        CPPUNIT_ASSERT_EQUAL('\n', repaired.back());
        CPPUNIT_ASSERT(repaired.find("\"type\":\"work\",\"match")
                       == std::string::npos);
    }

    // A complete malformed line in the middle is logged and skipped, but later
    // valid lines are still loaded.
    append_raw(path, "not valid json\n");
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        dqvn::QslLedgerResult second;
        second.input_a = make_input(83, 0, 100);
        second.input_b = make_input(84, 0, 200);
        second.outcome = dqvn::QslLedgerOutcome::invalid;
        second.reason = "signature_invalid";
        ledger.record_result(match, second);
    }
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        CPPUNIT_ASSERT(ledger.lookup_result(
                           match, make_input(81, 0, 100), make_input(82, 0, 200))
                           .has_value());
        CPPUNIT_ASSERT(ledger.lookup_result(
                           match, make_input(83, 0, 100), make_input(84, 0, 200))
                           .has_value());
        CPPUNIT_ASSERT(ledger.stats().malformed_lines >= 1);
    }
}

void
QslLedgerSuite::testCorruptHeader()
{
    const dqvn::Hash256 match = make_match_hash(9, "a1b2");
    const fs::path path = fs::path(ledger_dir()) / "ledger" / "a" / "1" / "b" / "2.jsonl";
    fs::create_directories(path.parent_path());
    {
        std::ofstream out(path, std::ios::binary);
        out << "this is not a ledger header\n{\"type\":\"work\"}\n";
    }

    dqvn::QslLedger ledger(ledger_dir().string());
    CPPUNIT_ASSERT(ledger.pending_work().empty());
    CPPUNIT_ASSERT(ledger.stats().corrupt_headers >= 1);
    const uint64_t attempt = ledger.record_work(match, {make_id(91)});
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), attempt);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), ledger.pending_work().size());
    const std::string rewritten = read_text(path);
    CPPUNIT_ASSERT(rewritten.find("\"format\":\"dqvn-qsl-ledger\"")
                   != std::string::npos);

    dqvn::QslLedger reloaded(ledger_dir().string());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), reloaded.pending_work().size());
}

void
QslLedgerSuite::testCompaction()
{
    const dqvn::Hash256 match = make_match_hash(10, "b0c1");
    const dqvn::Hash256 other_match = make_match_hash(11, "b0c1");
    dqvn::QslLedger ledger(ledger_dir().string());

    const uint64_t attempt = ledger.record_work(match, {make_id(101), make_id(102)});
    ledger.mark_work_done(match, attempt);
    const uint64_t pending_attempt = ledger.record_work(other_match, {make_id(103)});
    ledger.record_work(other_match, {make_id(104)});
    const std::vector<dqvn::QslLedgerWork> pending_before = ledger.pending_work();
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), pending_before.size());
    CPPUNIT_ASSERT_EQUAL(pending_attempt + 1, pending_before[0].attempt);

    dqvn::QslLedgerResult invalid;
    invalid.input_a = make_input(101, 0, 100);
    invalid.input_b = make_input(102, 0, 200);
    invalid.outcome = dqvn::QslLedgerOutcome::invalid;
    invalid.reason = "first_reason";
    ledger.record_result(match, invalid);
    invalid.reason = "second_reason";
    ledger.record_result(match, invalid);

    dqvn::QslLedgerResult other;
    other.input_a = make_input(103, 0, 100);
    other.input_b = make_input(104, 0, 200);
    other.outcome = dqvn::QslLedgerOutcome::key_unavailable;
    other.reason = "key_unavailable";
    ledger.record_result(other_match, other);

    const fs::path path = ledger.path_for(match);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3),
                         count_lines_with_type(read_text(path), "work"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         count_lines_with_type(read_text(path), "done"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(3),
                         count_lines_with_type(read_text(path), "result"));

    ledger.compact();

    const std::string compacted = read_text(path);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), count_lines_with_type(compacted, "work"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), count_lines_with_type(compacted, "done"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), count_lines_with_type(compacted, "result"));

    // The latest duplicate result won, and the pending work union survived.
    const std::optional<dqvn::QslLedgerResult> loaded = ledger.lookup_result(
        match, invalid.input_a, invalid.input_b);
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("second_reason"), loaded->reason);
    const std::vector<dqvn::QslLedgerWork> pending_after = ledger.pending_work();
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), pending_after.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), pending_after[0].entry_ids.size());
    CPPUNIT_ASSERT_EQUAL(pending_attempt + 1, pending_after[0].attempt);

    dqvn::QslLedger reloaded(ledger_dir().string());
    CPPUNIT_ASSERT(reloaded.lookup_result(match, invalid.input_a, invalid.input_b)
                       .has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), reloaded.pending_work().size());
}

void
QslLedgerSuite::testCrashOrdering()
{
    dqvn::QslRecordStore store(qsl_dir().string());
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::QslRecord record = make_record(key, false, false);
    const dqvn::QslLedgerResult result = make_qsl_result(record, false);
    const dqvn::Hash256 match = make_match_hash(12, "a1b2");

    // Crash before QSL persistence: work remains, no result, no skip.
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        const uint64_t attempt = ledger.record_work(match, {make_id(121), make_id(122)});
        CPPUNIT_ASSERT_THROW(
            ledger.record_production_result(match, result, store, "N_ledgernode1", key),
            std::runtime_error);
        CPPUNIT_ASSERT_EQUAL(attempt, ledger.pending_work()[0].attempt);
    }
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        const dqvn::QslLedgerSkipDecision skip = ledger.lookup_skip(
            match, result.input_a, result.input_b, store, "N_ledgernode1", key);
        CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::none);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), ledger.pending_work().size());
    }

    // After QSL persistence and result append, the completed work line is
    // compacted away immediately (T53a), and retry does not duplicate the
    // node's signature.
    store.create(record);
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        ledger.record_production_result(match, result, store, "N_ledgernode1", key);
        CPPUNIT_ASSERT(ledger.pending_work().empty());
        const std::string text = read_text(ledger.path_for(match));
        CPPUNIT_ASSERT_EQUAL(std::size_t(0), count_lines_with_type(text, "work"));
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), count_lines_with_type(text, "result"));
    }
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        const dqvn::QslLedgerSkipDecision skip = ledger.lookup_skip(
            match, result.input_a, result.input_b, store, "N_ledgernode1", key);
        CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::skip_validation);
        CPPUNIT_ASSERT(ledger.pending_work().empty());
        CPPUNIT_ASSERT(ledger.lookup_result(
                           match, result.input_a, result.input_b).has_value());
    }
    const std::optional<dqvn::QslRecord> stored = store.load(record.qslRecordId);
    CPPUNIT_ASSERT(stored.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored->signedBy.size());
}

void
QslLedgerSuite::testProductionCompactsCompletedWork()
{
    dqvn::QslRecordStore store(qsl_dir().string());
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::QslRecord record = make_record(key, false, false);
    const dqvn::QslLedgerResult result = make_qsl_result(record, false);
    const dqvn::Hash256 match = make_match_hash(14, "a1b2");
    const dqvn::Hash256 other_match = make_match_hash(15, "a1b2");

    dqvn::QslLedger ledger(ledger_dir().string());
    ledger.record_work(match, {make_id(141), make_id(142)});
    ledger.record_work(other_match, {make_id(143)});

    dqvn::QslLedgerResult other_result;
    other_result.input_a = make_input(143, 0, 100);
    other_result.input_b = make_input(144, 0, 200);
    other_result.outcome = dqvn::QslLedgerOutcome::invalid;
    other_result.reason = "decryption_failed";
    ledger.record_result(other_match, other_result);

    store.create(record);
    ledger.record_production_result(match, result, store, "N_ledgernode1", key);

    // The completed work line for `match` is gone; the other pending work
    // line and both distinct results remain.
    const std::string text = read_text(ledger.path_for(match));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), count_lines_with_type(text, "work"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), count_lines_with_type(text, "result"));
    CPPUNIT_ASSERT(text.find(match.to_hex()) == std::string::npos);
    CPPUNIT_ASSERT(text.find(other_match.to_hex()) != std::string::npos);

    const std::vector<dqvn::QslLedgerWork> pending = ledger.pending_work();
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), pending.size());
    CPPUNIT_ASSERT(pending[0].match_hash == other_match);
    CPPUNIT_ASSERT(ledger.lookup_result(match, result.input_a, result.input_b)
                       .has_value());
    CPPUNIT_ASSERT(ledger.lookup_result(
                       other_match, other_result.input_a, other_result.input_b)
                       .has_value());
    const dqvn::QslLedgerSkipDecision skip = ledger.lookup_skip(
        match, result.input_a, result.input_b, store, "N_ledgernode1", key);
    CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::skip_validation);

    dqvn::QslLedger reloaded(ledger_dir().string());
    const std::vector<dqvn::QslLedgerWork> reloaded_pending = reloaded.pending_work();
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), reloaded_pending.size());
    CPPUNIT_ASSERT(reloaded_pending[0].match_hash == other_match);
    CPPUNIT_ASSERT(reloaded.lookup_result(match, result.input_a, result.input_b)
                       .has_value());
}

void
QslLedgerSuite::testCrashBetweenResultAndCompaction()
{
    dqvn::QslRecordStore store(qsl_dir().string());
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::QslRecord record = make_record(key, false, false);
    const dqvn::QslLedgerResult result = make_qsl_result(record, false);
    const dqvn::Hash256 match = make_match_hash(16, "a1b2");
    store.create(record);

    // Build the state a crash between the result append and immediate work
    // compaction leaves: the work line and the result line both present.
    std::string path;
    {
        dqvn::QslLedger ledger(ledger_dir().string());
        path = ledger.path_for(match);
        ledger.record_work(match, {make_id(161), make_id(162)});
        append_raw(path, manual_result_line(result));
    }

    {
        dqvn::QslLedger ledger(ledger_dir().string());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), ledger.pending_work().size());
        CPPUNIT_ASSERT(ledger.lookup_result(match, result.input_a, result.input_b)
                           .has_value());
        const dqvn::QslLedgerSkipDecision skip = ledger.lookup_skip(
            match, result.input_a, result.input_b, store, "N_ledgernode1", key);
        CPPUNIT_ASSERT(skip.action == dqvn::QslLedgerSkipAction::skip_validation);

        // Retrying the production result is idempotent: it records the result
        // again, then compacts the work line away and collapses the duplicate
        // result to one.
        ledger.record_production_result(match, result, store, "N_ledgernode1", key);
        CPPUNIT_ASSERT(ledger.pending_work().empty());
        const std::string text = read_text(path);
        CPPUNIT_ASSERT_EQUAL(std::size_t(0), count_lines_with_type(text, "work"));
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), count_lines_with_type(text, "result"));
        CPPUNIT_ASSERT(ledger.lookup_result(match, result.input_a, result.input_b)
                           .has_value());
    }

    // The compacted file is complete on reload.
    dqvn::QslLedger reloaded(ledger_dir().string());
    CPPUNIT_ASSERT(reloaded.pending_work().empty());
    CPPUNIT_ASSERT(reloaded.lookup_result(match, result.input_a, result.input_b)
                       .has_value());
}

void
QslLedgerSuite::testCompactionLeavesCompleteFile()
{
    const dqvn::Hash256 match = make_match_hash(17, "a1b2");
    dqvn::QslLedger ledger(ledger_dir().string());
    ledger.record_work(match, {make_id(171), make_id(172)});
    dqvn::QslLedgerResult invalid;
    invalid.input_a = make_input(171, 0, 100);
    invalid.input_b = make_input(172, 0, 200);
    invalid.outcome = dqvn::QslLedgerOutcome::invalid;
    invalid.reason = "decryption_failed";
    ledger.record_result(match, invalid);

    // A partial temp file left by an interrupted earlier compaction is not a
    // ledger file and does not affect the rewrite or reload.
    const fs::path path = ledger.path_for(match);
    const fs::path stray = path.parent_path() / ".dqvn-partial-tmp";
    append_raw(stray, "{\"type\":\"work\",\"match");
    ledger.compact_bucket(match);
    const std::string text = read_text(path);
    CPPUNIT_ASSERT(!text.empty());
    CPPUNIT_ASSERT_EQUAL('\n', text.back());
    CPPUNIT_ASSERT(text.find("partial") == std::string::npos);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), count_lines_with_type(text, "work"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), count_lines_with_type(text, "result"));

    dqvn::QslLedger reloaded(ledger_dir().string());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), reloaded.pending_work().size());
    CPPUNIT_ASSERT(reloaded.lookup_result(
                       match, invalid.input_a, invalid.input_b).has_value());
    std::error_code ec;
    fs::remove(stray, ec);
}

void
QslLedgerSuite::testPrivacyAndNoFingerprints()
{
    dqvn::QslRecordStore store(qsl_dir().string());
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::QslRecord record = make_record(key, false, false);
    const dqvn::QslLedgerResult result = make_qsl_result(record, false);
    const dqvn::Hash256 match = make_match_hash(13, "a1b2");

    dqvn::QslLedger ledger(ledger_dir().string());
    const dqvn::Hash256 work_id = make_id(131);
    ledger.record_work(match, {work_id});

    dqvn::QslLedgerResult invalid;
    invalid.input_a = make_input(131, 0, 100);
    invalid.input_b = make_input(132, 0, 200);
    invalid.outcome = dqvn::QslLedgerOutcome::invalid;
    invalid.reason = "bad_signature";
    ledger.record_result(match, invalid);

    store.create(record);
    ledger.record_production_result(match, result, store, "N_ledgernode1", key);

    const fs::path path = ledger.path_for(match);
    CPPUNIT_ASSERT(dqvn::Platform::instance().file_is_private(path.string()));

    const std::string text = read_text(path);
    // A result line has no match hash or fingerprint, and only the qsl result
    // stores callsigns.
    CPPUNIT_ASSERT(text.find("\"fingerprint\"") == std::string::npos);
    CPPUNIT_ASSERT(text.find(key.fingerprint_wire()) == std::string::npos);
    std::size_t offset = 0;
    while (offset < text.size()) {
        const std::size_t newline = text.find('\n', offset);
        if (newline == std::string::npos)
            break;
        const std::string line = text.substr(offset, newline - offset);
        offset = newline + 1;
        if (line.find("\"type\":\"result\"") != std::string::npos
            && line.find("\"outcome\":\"invalid\"") != std::string::npos) {
            CPPUNIT_ASSERT(line.find("K1ABC") == std::string::npos);
            CPPUNIT_ASSERT(line.find("callsign") == std::string::npos);
            CPPUNIT_ASSERT(line.find("matchHash") == std::string::npos);
        }
        if (line.find("\"type\":\"result\"") != std::string::npos
            && line.find("\"outcome\":\"qsl\"") != std::string::npos) {
            CPPUNIT_ASSERT(line.find("matchHash") == std::string::npos);
            CPPUNIT_ASSERT(line.find("K1ABC") != std::string::npos);
        }
    }
}
