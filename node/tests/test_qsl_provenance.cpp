// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

// Tests for the MatchCoordinator on the submission store mutator (T55,
// issue #95): batched write notifications, revision/conflict selection,
// validator/builder invocation, ledger skips, persistence ordering, retry
// queue and key-arrival wake-up, crash recovery and startup reconciliation.

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "CallsignPubKeyStore.h"
#include "Config.h"
#include "HashTree.h"
#include "MatchCoordinator.h"
#include "Qsl.h"
#include "QslLedger.h"
#include "QslRecordStore.h"
#include "test_support.h"

#include "crypto/AesGcm.h"
#include "crypto/Ed25519KeyPair.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

dqvn::Hash256
hash_with_tag(std::uint8_t tag)
{
    std::vector<std::uint8_t> bytes(dqvn::Hash256::kSize, 0x55);
    bytes[0] = tag;
    return dqvn::Hash256::from_bytes(bytes);
}

std::shared_ptr<const dqvn::crypto::KeyPair>
make_callsign_key()
{
    return std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
}

dqvn::Hash256
fingerprint_of(const dqvn::crypto::KeyPair& key)
{
    return dqvn::Hash256::from_bytes(key.fingerprint_bytes());
}

nlohmann::json
qso_plaintext(const std::string& my_call,
              const std::string& their_call,
              const std::string& band,
              const std::string& mode,
              const std::string& sat,
              const nlohmann::json& awards,
              const std::string& date = "2026-04-10")
{
    nlohmann::json j;
    j["my_call"] = my_call;
    j["their_call"] = their_call;
    j["utc_date"] = date;
    j["band"] = band;
    j["mode"] = mode;
    j["sat"] = sat;
    j["awards"] = awards;
    return j;
}

dqvn::Entry
build_entry(const dqvn::Hash256& match_hash,
            std::uint64_t revision,
            const dqvn::Hash256& fingerprint,
            const dqvn::Hash256& keypart,
            const std::string& plaintext,
            const dqvn::crypto::KeyPair& signer,
            const std::string& encrypted,
            std::uint64_t issued_at,
            const std::string& msg_id)
{
    const std::vector<std::uint8_t> signature =
        signer.sign(dqvn::Bytes::from_string(plaintext));
    dqvn::PayloadSignature payload_signature{};
    std::copy(signature.begin(), signature.end(), payload_signature.begin());

    nlohmann::json submission;
    submission["matchHash"] = match_hash.to_base64();
    submission["revision"] = static_cast<int64_t>(revision);
    submission["payload"] = encrypted;
    submission["keypart"] = keypart.to_base64();
    submission["signature"] = dqvn::Base64::encode_urlsafe(signature);
    submission["publicKeyFingerprint"] = fingerprint.to_base64();

    dqvn::Entry entry;
    entry.match_hash = match_hash;
    entry.revision = revision;
    entry.key_fingerprint = fingerprint;
    entry.keypart = keypart;
    entry.signature = payload_signature;
    entry.signed_core["msgId"] = msg_id;
    entry.signed_core["msgType"] = "qsoSubmission_v1";
    entry.signed_core["src"] = "C_testsender";
    entry.signed_core["dest"] = "*";
    entry.signed_core["issuedAt"] = static_cast<int64_t>(issued_at);
    entry.signed_core["nonce"] =
        dqvn::Base64::encode_urlsafe(std::vector<std::uint8_t>(16, 0x5a));
    entry.signed_core["payload"] = dqvn::Base64::encode_urlsafe(
        dqvn::Bytes::from_string(submission.dump()));
    entry.signed_core["signature"] =
        dqvn::Base64::encode_urlsafe(std::vector<std::uint8_t>(64, 0x11));
    entry.entry_id = dqvn::HashTree::entry_id(
        match_hash, revision, fingerprint, keypart, payload_signature);
    return entry;
}

struct PairFixture
{
    std::shared_ptr<const dqvn::crypto::KeyPair> key1;
    std::shared_ptr<const dqvn::crypto::KeyPair> key2;
    dqvn::Hash256 match_hash;
    dqvn::Hash256 fp1;
    dqvn::Hash256 fp2;
    dqvn::Hash256 kp1;
    dqvn::Hash256 kp2;
    std::vector<std::uint8_t> match_key;
};

PairFixture
make_fixture(std::uint8_t tag)
{
    PairFixture f;
    f.key1 = make_callsign_key();
    f.key2 = make_callsign_key();
    f.match_hash = hash_with_tag(tag);
    f.fp1 = fingerprint_of(*f.key1);
    f.fp2 = fingerprint_of(*f.key2);
    f.match_key.resize(32);
    for (std::size_t i = 0; i < f.match_key.size(); ++i)
        f.match_key[i] = static_cast<std::uint8_t>(tag + i + 1);
    std::vector<std::uint8_t> kp1_bytes(32);
    for (std::size_t i = 0; i < kp1_bytes.size(); ++i)
        kp1_bytes[i] = static_cast<std::uint8_t>(0x60 + i + tag);
    f.kp1 = dqvn::Hash256::from_bytes(kp1_bytes);
    f.kp2 = dqvn::Hash256::from_bytes(
        dqvn::Bytes::xor_bytes(f.match_key, kp1_bytes));
    return f;
}

dqvn::Entry
make_side_entry(const PairFixture& f,
                int side,
                std::uint64_t revision,
                const nlohmann::json& plaintext,
                std::uint64_t issued_at,
                const std::string& msg_id)
{
    const std::string raw = plaintext.dump();
    const std::string encrypted = dqvn::crypto::AesGcm::encrypt_b64(
        f.match_key, dqvn::Bytes::from_string(raw));
    if (side == 1) {
        return build_entry(f.match_hash, revision, f.fp1, f.kp1, raw, *f.key1,
                           encrypted, issued_at, msg_id);
    }
    return build_entry(f.match_hash, revision, f.fp2, f.kp2, raw, *f.key2,
                       encrypted, issued_at, msg_id);
}

dqvn::QslLedgerInput
ledger_input_of(const dqvn::Entry& entry)
{
    dqvn::QslLedgerInput input;
    input.entry_id = entry.entry_id;
    input.revision = entry.revision;
    input.issued_at = entry.stored_issued_at();
    return input;
}

void
add_key(dqvn::CallsignPubKeyStore& store,
        const std::shared_ptr<const dqvn::crypto::KeyPair>& key)
{
    store.add(key->fingerprint_wire(), key->public_key_pem());
}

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

std::size_t
line_count(const std::string& text)
{
    return static_cast<std::size_t>(std::count(text.begin(), text.end(), '\n'));
}

void
mark_record_published(dqvn::QslRecord& record)
{
    for (dqvn::QslSignedByEntry& entry : record.signedBy) {
        if (entry.local)
            entry.published = true;
    }
    for (dqvn::QslAdvisoryRecord& advisory : record.advisories) {
        for (dqvn::QslSignedByEntry& entry : advisory.signedBy) {
            if (entry.local)
                entry.published = true;
        }
    }
}

void
clear_advisory_signatures(dqvn::QslRecord& record)
{
    for (dqvn::QslAdvisoryRecord& advisory : record.advisories)
        advisory.signedBy.clear();
}

struct RecordingPublisher
{
    std::vector<dqvn::QslRecord> records;

    void operator()(const dqvn::QslRecord& record) { records.push_back(record); }
};

struct OrderCheckingPublisher
{
    const dqvn::QslRecordStore* qsl_store = nullptr;
    dqvn::QslLedger* ledger = nullptr;
    const dqvn::crypto::KeyPair* node_key = nullptr;
    dqvn::Hash256 match_hash;
    dqvn::QslLedgerInput first;
    dqvn::QslLedgerInput second;
    std::vector<dqvn::QslRecord> records;
    bool record_present = false;
    bool ledger_present = false;
    bool signature_present = false;

    void operator()(const dqvn::QslRecord& record)
    {
        records.push_back(record);
        try {
            const std::optional<dqvn::QslRecord> loaded =
                qsl_store->load(record.qslRecordId);
            record_present = loaded.has_value();
            if (loaded) {
                for (const dqvn::QslSignedByEntry& entry : loaded->signedBy) {
                    if (dqvn::verify_qsl_signature(
                            loaded->rawQsl, *node_key, entry.signature)) {
                        signature_present = true;
                        break;
                    }
                }
            }
            const std::optional<dqvn::QslLedgerResult> result =
                ledger->lookup_result(match_hash, first, second);
            ledger_present = result.has_value()
                && result->outcome == dqvn::QslLedgerOutcome::qsl
                && result->qsl_id == record.qslRecordId;
        } catch (const std::exception&) {
        }
    }
};

} // namespace

class MatchCoordinatorSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MatchCoordinatorSuite);
    CPPUNIT_TEST(testBatchWriteProducesQslInOrder);
    CPPUNIT_TEST(testReframedEntryDoesNotDuplicateSignatureOrNotice);
    CPPUNIT_TEST(testRevisionConflictSelectsRankedValidCombination);
    CPPUNIT_TEST(testBothSidesConflictedSeparateAdvisories);
    CPPUNIT_TEST(testHigherRevisionInvalidKeepsExistingQsl);
    CPPUNIT_TEST(testStaleLowerRevisionIgnored);
    CPPUNIT_TEST(testOutOfRangeStoredQslIgnored);
    CPPUNIT_TEST(testLedgerSkipsAndReload);
    CPPUNIT_TEST(testMissingQslRecordRegenerates);
    CPPUNIT_TEST(testMissingLedgerRevalidatesIdempotently);
    CPPUNIT_TEST(testKeyUnavailableRetryWakesOnKeyArrival);
    CPPUNIT_TEST(testKeyUnavailableInvalidResultReplacesRetry);
    CPPUNIT_TEST(testKeyUnavailableCallbackAndPendingKeyReplay);
    CPPUNIT_TEST(testAdvisoryOnlyUpdateSignsOnlyAdvisory);
    CPPUNIT_TEST(testLaterConflictAddsAdvisoryWithoutRevalidation);
    CPPUNIT_TEST(testStartupReconcilesStoredEntries);
    CPPUNIT_TEST(testStartupDrainsPendingWork);
    CPPUNIT_TEST(testUnpublishedAttestationQueuedAfterRestart);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testBatchWriteProducesQslInOrder();
    void testReframedEntryDoesNotDuplicateSignatureOrNotice();
    void testRevisionConflictSelectsRankedValidCombination();
    void testBothSidesConflictedSeparateAdvisories();
    void testHigherRevisionInvalidKeepsExistingQsl();
    void testStaleLowerRevisionIgnored();
    void testOutOfRangeStoredQslIgnored();
    void testLedgerSkipsAndReload();
    void testMissingQslRecordRegenerates();
    void testMissingLedgerRevalidatesIdempotently();
    void testKeyUnavailableRetryWakesOnKeyArrival();
    void testKeyUnavailableInvalidResultReplacesRetry();
    void testKeyUnavailableCallbackAndPendingKeyReplay();
    void testAdvisoryOnlyUpdateSignsOnlyAdvisory();
    void testLaterConflictAddsAdvisoryWithoutRevalidation();
    void testStartupReconcilesStoredEntries();
    void testStartupDrainsPendingWork();
    void testUnpublishedAttestationQueuedAfterRestart();

private:
    fs::path submissions_dir() const { return dir_->path() / "submissions"; }
    fs::path qsls_dir() const { return dir_->path() / "qsls"; }
    fs::path state_dir() const { return dir_->path() / "qsl-state"; }
    fs::path keys_dir() const { return dir_->path() / "callsign-keys"; }

    std::unique_ptr<dqvn::HashTree> open_store() const
    {
        dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
        cfg.set_node_checkpoint_journal_mib(64);
        cfg.set_node_checkpoint_interval_sec(86400);
        return dqvn::HashTree::open(submissions_dir().string(), cfg);
    }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(MatchCoordinatorSuite);

void
MatchCoordinatorSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-match-coordinator-");
}

void
MatchCoordinatorSuite::tearDown()
{
    dir_.reset();
}

void
MatchCoordinatorSuite::testBatchWriteProducesQslInOrder()
{
    const PairFixture f = make_fixture(1);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);

    OrderCheckingPublisher publisher;
    publisher.qsl_store = &qsls;
    publisher.ledger = &ledger;
    publisher.node_key = &node_key;
    publisher.match_hash = f.match_hash;
    publisher.first = ledger_input_of(e1);
    publisher.second = ledger_input_of(e2);
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e1, e2}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), outcomes.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    CPPUNIT_ASSERT(publisher.record_present);
    CPPUNIT_ASSERT(publisher.ledger_present);
    CPPUNIT_ASSERT(publisher.signature_present);

    const dqvn::QslRecord& record = publisher.records[0];
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), record.qsl.call1.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), record.qsl.call2.callsign);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT(record.signedBy[0].local);
    CPPUNIT_ASSERT(!record.signedBy[0].published);
    CPPUNIT_ASSERT(record.advisories.empty());

    const std::optional<dqvn::QslLedgerResult> result = ledger.lookup_result(
        f.match_hash, publisher.first, publisher.second);
    CPPUNIT_ASSERT(result.has_value());
    CPPUNIT_ASSERT(result->outcome == dqvn::QslLedgerOutcome::qsl);
    CPPUNIT_ASSERT_EQUAL(record.qslRecordId, result->qsl_id);
    CPPUNIT_ASSERT(result->advisory_digests.empty());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), coord.stats().qsls_produced);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), coord.stats().publish_notifications);

    // A duplicate write makes no store change and therefore reports nothing.
    store->insert_or_append(e1, outcomes.emplace_back());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), coord.stats().notifications);
}

void
MatchCoordinatorSuite::testReframedEntryDoesNotDuplicateSignatureOrNotice()
{
    const PairFixture f = make_fixture(2);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e1, e2}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    const std::string qsl_id = publisher.records[0].qslRecordId;
    const std::string ledger_path = ledger.path_for(f.match_hash);
    const std::size_t lines_before = line_count(read_text(ledger_path));

    // The same entry id re-framed later: an update, not a new QSL.
    const dqvn::Entry e1_later = make_side_entry(f, 1, 0, p1, 250, "msg-1-later");
    CPPUNIT_ASSERT(e1_later.entry_id == e1.entry_id);
    dqvn::HashTree::InsertOutcome outcome;
    store->insert_or_append(e1_later, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kUpdated, outcome.kind);

    const dqvn::QslRecord loaded = *qsls.load(qsl_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), loaded.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), coord.stats().qsls_produced);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), coord.stats().publish_notifications);
    // The new input key has a result, and the old one is still recorded.
    CPPUNIT_ASSERT(ledger.lookup_result(
                       f.match_hash,
                       ledger_input_of(e1_later),
                       ledger_input_of(e2)).has_value());
    const std::size_t lines_after = line_count(read_text(ledger_path));
    CPPUNIT_ASSERT(lines_after >= lines_before);
}

void
MatchCoordinatorSuite::testRevisionConflictSelectsRankedValidCombination()
{
    const PairFixture f = make_fixture(3);
    const nlohmann::json invalid =
        qso_plaintext("K1ABC", "W2DEF", "20M", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json valid_low =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json valid_high =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "ME"}});
    const nlohmann::json side_b =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});

    const dqvn::Entry e_invalid =
        make_side_entry(f, 1, 0, invalid, 200, "msg-invalid");
    const dqvn::Entry e_low =
        make_side_entry(f, 1, 0, valid_low, 100, "msg-low");
    const dqvn::Entry e_b = make_side_entry(f, 2, 0, side_b, 100, "msg-b");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e_invalid, e_low, e_b}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());

    const dqvn::QslRecord conflict_record = publisher.records[0];
    CPPUNIT_ASSERT_EQUAL(std::string("CT"),
                         conflict_record.qsl.call1.awards.at("usState").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), conflict_record.advisories.size());
    const dqvn::QslAdvisory advisory =
        conflict_record.advisories[0].advisory;
    CPPUNIT_ASSERT_EQUAL(std::string("revision_conflict"), advisory.reason);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), advisory.resubmit.size());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), advisory.resubmit[0]);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), advisory.revision[0]);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         conflict_record.advisories[0].signedBy.size());
    CPPUNIT_ASSERT(conflict_record.advisories[0].signedBy[0].local);
    const dqvn::QslRecordId wire_id =
        dqvn::qsl_record_id(conflict_record.qsl);
    CPPUNIT_ASSERT(dqvn::verify_advisory_signature(
        wire_id.wire, advisory, node_key,
        conflict_record.advisories[0].signedBy[0].signature));

    const std::string advisory_identity = dqvn::advisory_digest(advisory);
    const std::optional<dqvn::QslLedgerResult> production =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e_low),
                             ledger_input_of(e_b));
    CPPUNIT_ASSERT(production.has_value());
    CPPUNIT_ASSERT(production->outcome == dqvn::QslLedgerOutcome::qsl);
    CPPUNIT_ASSERT_EQUAL(conflict_record.qslRecordId, production->qsl_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), production->advisory_digests.size());
    CPPUNIT_ASSERT_EQUAL(advisory_identity, production->advisory_digests[0]);

    // The invalid top-ranked combination was recorded as a final failure.
    const std::optional<dqvn::QslLedgerResult> invalid_result =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e_invalid),
                             ledger_input_of(e_b));
    CPPUNIT_ASSERT(invalid_result.has_value());
    CPPUNIT_ASSERT(invalid_result->outcome == dqvn::QslLedgerOutcome::invalid);
    CPPUNIT_ASSERT_EQUAL(std::string("invalid_band"), invalid_result->reason);

    // A later conflict entry with greater issuedAt changes the selection and
    // produces another QSL with an advisory.
    const dqvn::Entry e_high =
        make_side_entry(f, 1, 0, valid_high, 300, "msg-high");
    store->insert_or_append(e_high, outcomes.emplace_back());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), publisher.records.size());
    const dqvn::QslRecord high_record = publisher.records[1];
    CPPUNIT_ASSERT(high_record.qslRecordId != conflict_record.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(std::string("ME"),
                         high_record.qsl.call1.awards.at("usState").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), high_record.advisories.size());
    CPPUNIT_ASSERT(qsls.exists(conflict_record.qslRecordId));
    CPPUNIT_ASSERT(qsls.exists(high_record.qslRecordId));

    // A strictly higher unambiguous revision removes the advisory and produces
    // a new QSL.
    const dqvn::Entry e_rev1 =
        make_side_entry(f, 1, 1, valid_high, 400, "msg-rev1");
    store->insert_or_append(e_rev1, outcomes.emplace_back());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), publisher.records.size());
    const dqvn::QslRecord rev1_record = publisher.records[2];
    CPPUNIT_ASSERT(rev1_record.qsl.call1.revision == 1);
    CPPUNIT_ASSERT(rev1_record.advisories.empty());
    const std::optional<dqvn::QslLedgerResult> rev1_result =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e_rev1),
                             ledger_input_of(e_b));
    CPPUNIT_ASSERT(rev1_result.has_value());
    CPPUNIT_ASSERT(rev1_result->advisory_digests.empty());
}

void
MatchCoordinatorSuite::testBothSidesConflictedSeparateAdvisories()
{
    const PairFixture f = make_fixture(4);
    const nlohmann::json a0 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json a1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json b0 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const nlohmann::json b1 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NJ"}});

    const dqvn::Entry ea0 = make_side_entry(f, 1, 0, a0, 100, "msg-a0");
    const dqvn::Entry ea1 = make_side_entry(f, 1, 0, a1, 200, "msg-a1");
    const dqvn::Entry eb0 = make_side_entry(f, 2, 1, b0, 100, "msg-b0");
    const dqvn::Entry eb1 = make_side_entry(f, 2, 1, b1, 200, "msg-b1");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({ea0, ea1, eb0, eb1}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    const dqvn::QslRecord& record = publisher.records[0];
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.advisories.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(0), record.qsl.call1.revision);
    CPPUNIT_ASSERT_EQUAL(int64_t(1), record.qsl.call2.revision);
    std::set<std::string> resubmit;
    for (const dqvn::QslAdvisoryRecord& advisory : record.advisories) {
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), advisory.advisory.resubmit.size());
        resubmit.insert(advisory.advisory.resubmit[0]);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), advisory.signedBy.size());
    }
    CPPUNIT_ASSERT(resubmit == std::set<std::string>({"K1ABC", "W2DEF"}));
}

void
MatchCoordinatorSuite::testHigherRevisionInvalidKeepsExistingQsl()
{
    const PairFixture f = make_fixture(5);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const nlohmann::json invalid =
        qso_plaintext("K1ABC", "W2DEF", "20M", "SSB", "", {{"usState", "MA"}});

    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e1, e2}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    const std::string rev0_id = publisher.records[0].qslRecordId;

    const dqvn::Entry bad_rev1 =
        make_side_entry(f, 1, 1, invalid, 200, "msg-bad-rev1");
    store->insert_or_append(bad_rev1, outcomes.emplace_back());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    CPPUNIT_ASSERT(qsls.exists(rev0_id));
    const std::optional<dqvn::QslLedgerResult> invalid_stored =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(bad_rev1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(invalid_stored.has_value());
    CPPUNIT_ASSERT(invalid_stored->outcome == dqvn::QslLedgerOutcome::invalid);

    const dqvn::Entry good_rev2 =
        make_side_entry(f, 1, 2, p1, 300, "msg-good-rev2");
    store->insert_or_append(good_rev2, outcomes.emplace_back());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), publisher.records.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(2), publisher.records[1].qsl.call1.revision);
    CPPUNIT_ASSERT(publisher.records[1].qslRecordId != rev0_id);
    CPPUNIT_ASSERT(qsls.exists(rev0_id));
}

void
MatchCoordinatorSuite::testStaleLowerRevisionIgnored()
{
    const PairFixture f = make_fixture(6);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});

    const dqvn::Entry e1_rev0 = make_side_entry(f, 1, 0, p1, 100, "msg-1-r0");
    const dqvn::Entry e1_rev1 = make_side_entry(f, 1, 1, p1, 100, "msg-1-r1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e1_rev0, e1_rev1, e2}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    const std::string rev1_id = publisher.records[0].qslRecordId;
    CPPUNIT_ASSERT_EQUAL(int64_t(1), publisher.records[0].qsl.call1.revision);

    // Remove the rev1 entry, leaving only the older rev0 record in the store.
    const std::vector<dqvn::Hash256> rev1_ids{e1_rev1.entry_id};
    store->erase(f.match_hash, &rev1_ids, dqvn::HashTree::EvictReason::kLocalPolicy);
    coord.run_startup_reconciliation();

    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    CPPUNIT_ASSERT(qsls.exists(rev1_id));
    const std::optional<dqvn::QslLedgerResult> stale =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1_rev0),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(stale.has_value());
    CPPUNIT_ASSERT(stale->outcome == dqvn::QslLedgerOutcome::stale);
    CPPUNIT_ASSERT_EQUAL(rev1_id, stale->qsl_id);
}

void
MatchCoordinatorSuite::testOutOfRangeStoredQslIgnored()
{
    const PairFixture f1 = make_fixture(21);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f1, 1, 0, p1, 100, "msg-oob-1");
    const dqvn::Entry e2 = make_side_entry(f1, 2, 0, p2, 100, "msg-oob-2");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f1.key1);
    add_key(keys, f1.key2);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e1, e2}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    const std::string old_id = publisher.records[0].qslRecordId;

    // Replace the stored QSL record on disk with revisions near INT64_MAX.
    // The index already names this id, so the coordinator's stale-QSL search
    // reaches the record and must reject it without overflowing the revision
    // sum or selecting it.
    const fs::path record_path = qsls.path_for(old_id);
    nlohmann::json malformed = nlohmann::json::parse(read_text(record_path));
    const int64_t near_max = std::numeric_limits<int64_t>::max() - 1;
    malformed["qsl"]["call1"]["revision"] = near_max;
    malformed["qsl"]["call2"]["revision"] = near_max;
    write_text(record_path, malformed.dump());
    CPPUNIT_ASSERT_THROW(qsls.load(old_id), std::runtime_error);

    // A second contact with the same callsigns triggers the stale-QSL search;
    // the malformed record is skipped and the new QSL is still produced.
    const PairFixture f2 = make_fixture(22);
    add_key(keys, f2.key1);
    add_key(keys, f2.key2);
    const nlohmann::json q1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}},
                      "2026-04-11");
    const nlohmann::json q2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}},
                      "2026-04-11");
    const dqvn::Entry g1 = make_side_entry(f2, 1, 0, q1, 200, "msg-oob-3");
    const dqvn::Entry g2 = make_side_entry(f2, 2, 0, q2, 200, "msg-oob-4");
    outcomes.clear();
    store->insert_batch({g1, g2}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), publisher.records.size());
}

void
MatchCoordinatorSuite::testLedgerSkipsAndReload()
{
    const PairFixture f = make_fixture(7);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    {
        dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
        add_key(keys, f.key1);
        add_key(keys, f.key2);
        std::unique_ptr<dqvn::HashTree> store = open_store();
        dqvn::QslRecordStore qsls(qsls_dir().string());
        dqvn::QslLedger ledger(state_dir().string());
        dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                     "N_testnode1", node_key);
        RecordingPublisher publisher;
        coord.set_qsl_ready_callback(std::ref(publisher));
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        store->insert_batch({e1, e2}, outcomes);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
        qsls.update(publisher.records[0].qslRecordId, mark_record_published);
    }
    const fs::path ledger_path = dqvn::QslLedger(state_dir().string()).path_for(f.match_hash);
    const std::string ledger_before = read_text(ledger_path);
    const std::size_t ledger_lines_before = line_count(ledger_before);

    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));
    coord.run_startup_reconciliation();

    CPPUNIT_ASSERT(publisher.records.empty());
    CPPUNIT_ASSERT(coord.stats().validations_skipped >= 1);
    CPPUNIT_ASSERT_EQUAL(ledger_lines_before, line_count(read_text(ledger_path)));
    const std::optional<dqvn::QslLedgerResult> result =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(result.has_value());
    CPPUNIT_ASSERT(result->outcome == dqvn::QslLedgerOutcome::qsl);
}

void
MatchCoordinatorSuite::testMissingQslRecordRegenerates()
{
    const PairFixture f = make_fixture(8);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    std::string qsl_id;
    {
        dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
        add_key(keys, f.key1);
        add_key(keys, f.key2);
        std::unique_ptr<dqvn::HashTree> store = open_store();
        dqvn::QslRecordStore qsls(qsls_dir().string());
        dqvn::QslLedger ledger(state_dir().string());
        dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                     "N_testnode1", node_key);
        RecordingPublisher publisher;
        coord.set_qsl_ready_callback(std::ref(publisher));
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        store->insert_batch({e1, e2}, outcomes);
        qsl_id = publisher.records[0].qslRecordId;
        qsls.update(qsl_id, mark_record_published);
        qsls.remove(qsl_id);
    }

    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));
    coord.run_startup_reconciliation();

    CPPUNIT_ASSERT(qsls.exists(qsl_id));
    const dqvn::QslRecord record = *qsls.load(qsl_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    const std::optional<dqvn::QslLedgerResult> result =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(result.has_value());
    CPPUNIT_ASSERT(result->outcome == dqvn::QslLedgerOutcome::qsl);
}

void
MatchCoordinatorSuite::testMissingLedgerRevalidatesIdempotently()
{
    const PairFixture f = make_fixture(9);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    std::string qsl_id;
    {
        dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
        add_key(keys, f.key1);
        add_key(keys, f.key2);
        std::unique_ptr<dqvn::HashTree> store = open_store();
        dqvn::QslRecordStore qsls(qsls_dir().string());
        dqvn::QslLedger ledger(state_dir().string());
        dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                     "N_testnode1", node_key);
        RecordingPublisher publisher;
        coord.set_qsl_ready_callback(std::ref(publisher));
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        store->insert_batch({e1, e2}, outcomes);
        qsl_id = publisher.records[0].qslRecordId;
        qsls.update(qsl_id, mark_record_published);
    }
    fs::remove_all(state_dir());

    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));
    coord.run_startup_reconciliation();

    const dqvn::QslRecord record = *qsls.load(qsl_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT(publisher.records.empty());
    const std::optional<dqvn::QslLedgerResult> result =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(result.has_value());
    CPPUNIT_ASSERT(result->outcome == dqvn::QslLedgerOutcome::qsl);
}

void
MatchCoordinatorSuite::testKeyUnavailableRetryWakesOnKeyArrival()
{
    const PairFixture f = make_fixture(10);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e1, e2}, outcomes);
    CPPUNIT_ASSERT(publisher.records.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), coord.pending_retry_count());
    const std::optional<dqvn::QslLedgerResult> pending =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(pending.has_value());
    CPPUNIT_ASSERT(pending->outcome == dqvn::QslLedgerOutcome::key_unavailable);

    add_key(keys, f.key2);
    coord.on_callsign_key_added(f.key2->fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), coord.pending_retry_count());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    const std::optional<dqvn::QslLedgerResult> result =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(result.has_value());
    CPPUNIT_ASSERT(result->outcome == dqvn::QslLedgerOutcome::qsl);
}

void
MatchCoordinatorSuite::testKeyUnavailableInvalidResultReplacesRetry()
{
    const PairFixture f = make_fixture(13);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}},
                      "2026-04-11");
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e1, e2}, outcomes);
    CPPUNIT_ASSERT(publisher.records.empty());
    const std::optional<dqvn::QslLedgerResult> pending =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(pending.has_value());
    CPPUNIT_ASSERT(pending->outcome == dqvn::QslLedgerOutcome::key_unavailable);

    // Once the missing key arrives the pair validates and fails on the date
    // mismatch; the final invalid result replaces the retryable one.
    add_key(keys, f.key2);
    coord.on_callsign_key_added(f.key2->fingerprint_wire());
    CPPUNIT_ASSERT(publisher.records.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), coord.pending_retry_count());
    const std::optional<dqvn::QslLedgerResult> result =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(result.has_value());
    CPPUNIT_ASSERT(result->outcome == dqvn::QslLedgerOutcome::invalid);
    CPPUNIT_ASSERT_EQUAL(std::string("date_mismatch"), result->reason);
}

void
MatchCoordinatorSuite::testKeyUnavailableCallbackAndPendingKeyReplay()
{
    const PairFixture f = make_fixture(12);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));
    std::vector<std::string> requested;
    coord.set_missing_callsign_key_callback(
        [&requested](const std::string& fingerprint) {
            requested.push_back(fingerprint);
        });

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e1, e2}, outcomes);
    CPPUNIT_ASSERT(publisher.records.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), requested.size());
    CPPUNIT_ASSERT_EQUAL(f.key2->fingerprint_wire(), requested[0]);
    const std::size_t first_count = requested.size();

    // A node with no connected peer asks again once a peer becomes available.
    coord.request_pending_keys();
    CPPUNIT_ASSERT_EQUAL(first_count + 1, requested.size());
    CPPUNIT_ASSERT_EQUAL(f.key2->fingerprint_wire(), requested.back());

    add_key(keys, f.key2);
    coord.on_callsign_key_added(f.key2->fingerprint_wire());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), coord.pending_retry_count());

    // Once the key is held there is nothing left to request.
    const std::size_t before_done = requested.size();
    coord.request_pending_keys();
    CPPUNIT_ASSERT_EQUAL(before_done, requested.size());
}

void
MatchCoordinatorSuite::testAdvisoryOnlyUpdateSignsOnlyAdvisory()
{
    const PairFixture f = make_fixture(11);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p1_other =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 200, "msg-1");
    const dqvn::Entry e1_other =
        make_side_entry(f, 1, 0, p1_other, 100, "msg-1-other");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    std::string qsl_id;
    {
        dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
        add_key(keys, f.key1);
        add_key(keys, f.key2);
        std::unique_ptr<dqvn::HashTree> store = open_store();
        dqvn::QslRecordStore qsls(qsls_dir().string());
        dqvn::QslLedger ledger(state_dir().string());
        dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                     "N_testnode1", node_key);
        RecordingPublisher publisher;
        coord.set_qsl_ready_callback(std::ref(publisher));
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        store->insert_batch({e1, e1_other, e2}, outcomes);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
        qsl_id = publisher.records[0].qslRecordId;
        CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                             qsls.load(qsl_id)->advisories.size());
        qsls.update(qsl_id, mark_record_published);
        qsls.update(qsl_id, clear_advisory_signatures);
    }

    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));
    coord.run_startup_reconciliation();

    const dqvn::QslRecord record = *qsls.load(qsl_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    CPPUNIT_ASSERT(coord.stats().validations_skipped >= 1);
}

void
MatchCoordinatorSuite::testLaterConflictAddsAdvisoryWithoutRevalidation()
{
    const PairFixture f = make_fixture(12);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p1_other =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 200, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");

    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    store->insert_batch({e1, e2}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    const std::string qsl_id = publisher.records[0].qslRecordId;
    CPPUNIT_ASSERT(publisher.records[0].advisories.empty());
    qsls.update(qsl_id, mark_record_published);
    const uint64_t skipped_before = coord.stats().validations_skipped;

    // A second entry at the same revision makes the side conflicted while the
    // selected pair stays the same.  The cached QSL is reused; only the
    // advisory signature is added.
    const dqvn::Entry e1_other =
        make_side_entry(f, 1, 0, p1_other, 100, "msg-1-other");
    store->insert_or_append(e1_other, outcomes.emplace_back());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), publisher.records.size());
    CPPUNIT_ASSERT(coord.stats().validations_skipped > skipped_before);
    const dqvn::QslRecord record = *qsls.load(qsl_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.advisories[0].signedBy.size());
    const std::optional<dqvn::QslLedgerResult> result =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(result.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), result->advisory_digests.size());
}

void
MatchCoordinatorSuite::testStartupReconcilesStoredEntries()
{
    const PairFixture f = make_fixture(13);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    {
        std::unique_ptr<dqvn::HashTree> store = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        store->insert_batch({e1, e2}, outcomes);
    }

    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));
    coord.run_startup_reconciliation();

    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    const std::optional<dqvn::QslLedgerResult> result =
        ledger.lookup_result(f.match_hash,
                             ledger_input_of(e1),
                             ledger_input_of(e2));
    CPPUNIT_ASSERT(result.has_value());
    CPPUNIT_ASSERT(result->outcome == dqvn::QslLedgerOutcome::qsl);
}

void
MatchCoordinatorSuite::testStartupDrainsPendingWork()
{
    const PairFixture f = make_fixture(14);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    {
        std::unique_ptr<dqvn::HashTree> store = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        store->insert_batch({e1, e2}, outcomes);
        dqvn::QslLedger ledger(state_dir().string());
        ledger.record_work(f.match_hash, {e1.entry_id, e2.entry_id});
    }

    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), ledger.pending_work().size());
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));
    coord.run_startup_reconciliation();

    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    CPPUNIT_ASSERT(ledger.pending_work().empty());
}

void
MatchCoordinatorSuite::testUnpublishedAttestationQueuedAfterRestart()
{
    const PairFixture f = make_fixture(15);
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_side_entry(f, 1, 0, p1, 100, "msg-1");
    const dqvn::Entry e2 = make_side_entry(f, 2, 0, p2, 100, "msg-2");
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    std::string qsl_id;
    {
        // No publication callback is installed: the QSL, signature and ledger
        // result persist, and the notice is still unpublished at the crash.
        dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
        add_key(keys, f.key1);
        add_key(keys, f.key2);
        std::unique_ptr<dqvn::HashTree> store = open_store();
        dqvn::QslRecordStore qsls(qsls_dir().string());
        dqvn::QslLedger ledger(state_dir().string());
        dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                     "N_testnode1", node_key);
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        store->insert_batch({e1, e2}, outcomes);
        qsl_id = dqvn::qsl_record_id(
            qsls.list().at(0).qsl).hex;
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), qsls.list().size());
    }

    dqvn::CallsignPubKeyStore keys(keys_dir().string(), 64);
    add_key(keys, f.key1);
    add_key(keys, f.key2);
    std::unique_ptr<dqvn::HashTree> store = open_store();
    dqvn::QslRecordStore qsls(qsls_dir().string());
    dqvn::QslLedger ledger(state_dir().string());
    dqvn::MatchCoordinator coord(*store, keys, qsls, ledger,
                                 "N_testnode1", node_key);
    RecordingPublisher publisher;
    coord.set_qsl_ready_callback(std::ref(publisher));
    coord.run_startup_reconciliation();

    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.records.size());
    CPPUNIT_ASSERT_EQUAL(qsl_id, publisher.records[0].qslRecordId);
    const dqvn::QslRecord record = *qsls.load(qsl_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT(record.signedBy[0].local);
    CPPUNIT_ASSERT(!record.signedBy[0].published);
}
