// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the HashTree change observer and startup reconciliation
// iteration (T54, DQ24, docs/m6-plan.md section 8.1): every write path reports
// the affected full match hashes and entry ids, batches are coalesced,
// duplicates and rejected writes report nothing, recovery writes are reported,
// callback exceptions are contained, and the full-store iteration feeds the
// startup reconciliation pass.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Config.h"
#include "HashTree.h"
#include "ProtocolErrors.h"
#include "test_support.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

const char* const kStoreDirName = "submissions";

dqvn::Hash256
hash_in_bucket(std::uint16_t bucket, std::uint8_t tag)
{
    std::vector<std::uint8_t> bytes(dqvn::Hash256::kSize, 0);
    bytes[0] = static_cast<std::uint8_t>(bucket >> 8);
    bytes[1] = static_cast<std::uint8_t>(bucket & 0xff);
    bytes[2] = tag;
    return dqvn::Hash256::from_bytes(bytes);
}

dqvn::Hash256
value_with_tag(std::uint8_t first, std::uint8_t tag)
{
    std::vector<std::uint8_t> bytes(dqvn::Hash256::kSize, 0);
    bytes[0] = first;
    bytes[1] = tag;
    return dqvn::Hash256::from_bytes(bytes);
}

dqvn::PayloadSignature
signature_with_tag(std::uint8_t tag)
{
    dqvn::PayloadSignature signature{};
    for (std::size_t i = 0; i < signature.size(); ++i)
        signature[i] = static_cast<std::uint8_t>(tag + i);
    return signature;
}

nlohmann::json
signed_core_of(const nlohmann::json& payload, std::uint64_t issued_at, const std::string& msg_id)
{
    const std::string text = payload.dump();
    nlohmann::json core;
    core["msgId"] = msg_id;
    core["msgType"] = "qsoSubmission_v1";
    core["src"] = "C_testsender";
    core["dest"] = "*";
    core["issuedAt"] = static_cast<std::int64_t>(issued_at);
    core["nonce"] = dqvn::Base64::encode_std_padded(std::vector<std::uint8_t>(16, 0x5a));
    core["payload"] = dqvn::Base64::encode_urlsafe(
        std::vector<std::uint8_t>(text.begin(), text.end()));
    core["signature"] = dqvn::Base64::encode_std_padded(std::vector<std::uint8_t>(64, 0x11));
    return core;
}

nlohmann::json
submission_payload(const dqvn::Hash256& match_hash,
                   const dqvn::Hash256& keypart,
                   const dqvn::Hash256& fingerprint,
                   const dqvn::PayloadSignature& signature,
                   std::uint64_t revision)
{
    nlohmann::json payload;
    payload["matchHash"] = match_hash.to_base64();
    payload["revision"] = static_cast<std::int64_t>(revision);
    payload["payload"] = "AAAAAAAAAAAAAAAA:BBBBBBBB:CCCCCCCCCCCCCCCC";
    payload["keypart"] = keypart.to_base64();
    payload["signature"] =
        dqvn::Base64::encode_urlsafe(std::vector<std::uint8_t>(signature.begin(),
                                                              signature.end()));
    payload["publicKeyFingerprint"] = fingerprint.to_base64();
    return payload;
}

dqvn::Entry
make_entry(const dqvn::Hash256& match_hash,
           std::uint8_t tag,
           std::uint64_t revision = 0,
           std::uint64_t issued_at = 1765000000,
           const std::string& msg_id = "msg-1")
{
    dqvn::Entry entry;
    entry.match_hash = match_hash;
    entry.revision = revision;
    entry.keypart = value_with_tag(0x40, tag);
    entry.key_fingerprint = value_with_tag(0x20, tag);
    entry.signature = signature_with_tag(tag);
    entry.signed_core = signed_core_of(
        submission_payload(match_hash,
                           entry.keypart,
                           entry.key_fingerprint,
                           entry.signature,
                           revision),
        issued_at,
        msg_id);
    entry.entry_id = dqvn::HashTree::entry_id(match_hash,
                                              revision,
                                              entry.key_fingerprint,
                                              entry.keypart,
                                              entry.signature);
    return entry;
}

std::vector<std::string>
hex_ids(const std::vector<dqvn::Hash256>& ids)
{
    std::vector<std::string> out;
    out.reserve(ids.size());
    for (const dqvn::Hash256& id : ids)
        out.push_back(id.to_hex());
    return out;
}

// Collects every notification the store delivers, in order.
struct ChangeRecorder
{
    std::vector<std::vector<dqvn::HashTree::MatchHashChange>> notifications;

    void operator()(const std::vector<dqvn::HashTree::MatchHashChange>& changes)
    {
        notifications.push_back(changes);
    }

    void clear() { notifications.clear(); }

    std::map<std::string, std::set<std::string>> flattened() const
    {
        std::map<std::string, std::set<std::string>> out;
        for (const std::vector<dqvn::HashTree::MatchHashChange>& batch : notifications) {
            for (const dqvn::HashTree::MatchHashChange& change : batch) {
                std::set<std::string>& ids = out[change.match_hash.to_hex()];
                for (const dqvn::Hash256& id : change.entry_ids)
                    ids.insert(id.to_hex());
            }
        }
        return out;
    }
};

// Reads the affected hash through lookup() from inside the callback: the
// callback runs on the store mutator with the table and bucket files updated.
struct LookupObserver
{
    dqvn::HashTree* tree = nullptr;
    bool called = false;
    bool found = false;
    std::size_t entries = 0;
    dqvn::Hash256 wanted;

    void operator()(const std::vector<dqvn::HashTree::MatchHashChange>& changes)
    {
        called = true;
        for (const dqvn::HashTree::MatchHashChange& change : changes) {
            if (change.match_hash != wanted)
                continue;
            const dqvn::HashTree::LookupResult result = tree->lookup(change.match_hash);
            found = result.found;
            entries = result.entries.size();
        }
    }
};

// Throws from the callback on the first two calls (one std::exception and one
// non-standard exception), then succeeds.
struct ThrowingObserver
{
    int calls = 0;
    std::vector<std::vector<dqvn::HashTree::MatchHashChange>> after_throw;

    void operator()(const std::vector<dqvn::HashTree::MatchHashChange>& changes)
    {
        ++calls;
        if (calls == 1)
            throw std::runtime_error("observer failure");
        if (calls == 2)
            throw 42;
        after_throw.push_back(changes);
    }
};

struct MatchVisitor
{
    std::vector<dqvn::HashTree::MatchHashChange> seen;
    std::size_t stop_after = static_cast<std::size_t>(-1);

    bool operator()(const dqvn::HashTree::MatchHashChange& change)
    {
        seen.push_back(change);
        return seen.size() < stop_after;
    }
};

void
append_file(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary | std::ios::app);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

} // namespace

class HashTreeObserverSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashTreeObserverSuite);
    CPPUNIT_TEST(testInsertReportsAffectedHashAndEntry);
    CPPUNIT_TEST(testWrappersReportWrites);
    CPPUNIT_TEST(testDuplicateAndRejectedReportNothing);
    CPPUNIT_TEST(testBatchCoalescesAndFilters);
    CPPUNIT_TEST(testCallbackExceptionIsContained);
    CPPUNIT_TEST(testImportReportsImportedEntries);
    CPPUNIT_TEST(testRecoveryJournalReplayReportsOnlyReplayed);
    CPPUNIT_TEST(testRecoveryBucketRebuildReportsUnjournaledAppend);
    CPPUNIT_TEST(testRecoveryReadAllReportsStoredEntries);
    CPPUNIT_TEST(testRecoveryCallbackExceptionIsContained);
    CPPUNIT_TEST(testFullStoreIteration);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testInsertReportsAffectedHashAndEntry();
    void testWrappersReportWrites();
    void testDuplicateAndRejectedReportNothing();
    void testBatchCoalescesAndFilters();
    void testCallbackExceptionIsContained();
    void testImportReportsImportedEntries();
    void testRecoveryJournalReplayReportsOnlyReplayed();
    void testRecoveryBucketRebuildReportsUnjournaledAppend();
    void testRecoveryReadAllReportsStoredEntries();
    void testRecoveryCallbackExceptionIsContained();
    void testFullStoreIteration();

private:
    fs::path store_root() const { return dir_->path() / kStoreDirName; }
    fs::path bucket_path(std::uint16_t bucket) const
    {
        return dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
    }

    dqvn::config::Config config(int max_entries = 1024) const
    {
        dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
        cfg.set_node_checkpoint_journal_mib(64);
        cfg.set_node_checkpoint_interval_sec(86400);
        cfg.set_node_max_entries_per_bucket(max_entries);
        return cfg;
    }

    std::unique_ptr<dqvn::HashTree> open_store_at(const fs::path& root,
                                                  const dqvn::HashTree::ChangeObserver& observer =
                                                      dqvn::HashTree::ChangeObserver(),
                                                  int max_entries = 1024) const
    {
        return dqvn::HashTree::open(root.string(), config(max_entries), observer);
    }

    std::unique_ptr<dqvn::HashTree> open_store(const dqvn::HashTree::ChangeObserver& observer =
                                                   dqvn::HashTree::ChangeObserver()) const
    {
        return open_store_at(store_root(), observer);
    }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashTreeObserverSuite);

void
HashTreeObserverSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-hashtree-observer-");
}

void
HashTreeObserverSuite::tearDown()
{
    dir_.reset();
}

void
HashTreeObserverSuite::testInsertReportsAffectedHashAndEntry()
{
    ChangeRecorder recorder;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    tree->set_change_observer(std::ref(recorder));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), recorder.notifications.size());

    const dqvn::Hash256 hash = hash_in_bucket(0x1010, 0x01);
    const dqvn::Entry entry = make_entry(hash, 0x01);
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert(entry, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), recorder.notifications.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), recorder.notifications[0].size());
    CPPUNIT_ASSERT(recorder.notifications[0][0].match_hash == hash);
    CPPUNIT_ASSERT(hex_ids(recorder.notifications[0][0].entry_ids) ==
                   std::vector<std::string>{entry.entry_id.to_hex()});

    // The callback can read through lookup() and sees the stored entry.
    recorder.clear();
    tree->set_change_observer(dqvn::HashTree::ChangeObserver());
    LookupObserver lookup;
    lookup.tree = tree.get();
    lookup.wanted = hash_in_bucket(0x1010, 0x02);
    tree->set_change_observer(std::ref(lookup));
    const dqvn::Entry second = make_entry(lookup.wanted, 0x02);
    tree->insert(second, outcome);
    CPPUNIT_ASSERT(lookup.called);
    CPPUNIT_ASSERT(lookup.found);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), lookup.entries);
}

void
HashTreeObserverSuite::testWrappersReportWrites()
{
    ChangeRecorder recorder;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    tree->set_change_observer(std::ref(recorder));
    dqvn::HashTree::InsertOutcome outcome;

    const dqvn::Hash256 hash_a = hash_in_bucket(0x2020, 0x01);
    const dqvn::Entry a = make_entry(hash_a, 0x01);
    tree->insert(a, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), recorder.notifications.size());
    CPPUNIT_ASSERT(recorder.notifications.back()[0].match_hash == hash_a);

    const dqvn::Hash256 hash_b = hash_in_bucket(0x2020, 0x02);
    const dqvn::Entry b = make_entry(hash_b, 0x02);
    tree->append(b, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), recorder.notifications.size());
    CPPUNIT_ASSERT(recorder.notifications.back()[0].match_hash == hash_b);

    const dqvn::Hash256 hash_c = hash_in_bucket(0x2020, 0x03);
    const dqvn::Entry c = make_entry(hash_c, 0x03);
    tree->insert_or_append(c, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), recorder.notifications.size());
    CPPUNIT_ASSERT(recorder.notifications.back()[0].match_hash == hash_c);

    // A reframe with a later issuedAt replaces the stored copy but keeps the
    // entry id, and the update reports that same id.
    recorder.clear();
    dqvn::Entry a_later = a;
    a_later.signed_core["issuedAt"] = static_cast<std::int64_t>(1765000100);
    a_later.signed_core["msgId"] = "msg-later";
    tree->insert_or_append(a_later, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kUpdated, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), recorder.notifications.size());
    CPPUNIT_ASSERT(recorder.notifications[0][0].match_hash == hash_a);
    CPPUNIT_ASSERT(hex_ids(recorder.notifications[0][0].entry_ids) ==
                   std::vector<std::string>{a.entry_id.to_hex()});
}

void
HashTreeObserverSuite::testDuplicateAndRejectedReportNothing()
{
    ChangeRecorder recorder;
    std::unique_ptr<dqvn::HashTree> tree =
        open_store_at(store_root(), std::ref(recorder), 1);
    const dqvn::Hash256 hash = hash_in_bucket(0x3030, 0x01);
    const dqvn::Entry entry = make_entry(hash, 0x01);
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), recorder.notifications.size());

    // The same entry again, and an older reframing: both duplicates, neither
    // changes the store, so neither reports.
    recorder.clear();
    tree->insert_or_append(entry, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
    const dqvn::Entry older = make_entry(hash, 0x01, 0, 1764999000, "msg-older");
    tree->insert_or_append(older, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), recorder.notifications.size());

    // A second entry in the same bucket is rejected at the one-entry cap.  A
    // single insert raises ERR_BUCKET_FULL after the outcome is set; a batch
    // reports the rejection in the outcome.  Neither reports a change.
    const dqvn::Entry rejected = make_entry(hash_in_bucket(0x3030, 0x02), 0x02);
    bool threw_full = false;
    try {
        tree->insert_or_append(rejected, outcome);
    } catch (const dqvn::ProtocolException&) {
        threw_full = true;
    }
    CPPUNIT_ASSERT(threw_full);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), recorder.notifications.size());

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({rejected}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), outcomes.size());
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kRejected, outcomes[0].kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), recorder.notifications.size());
}

void
HashTreeObserverSuite::testBatchCoalescesAndFilters()
{
    ChangeRecorder recorder;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    tree->set_change_observer(std::ref(recorder));

    // An unrelated entry in the same bucket, stored before the batch: it must
    // not be reported by the batch.
    const dqvn::Hash256 other_hash = hash_in_bucket(0x4040, 0x01);
    const dqvn::Entry other = make_entry(other_hash, 0x01);
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert(other, outcome);
    recorder.clear();

    const dqvn::Hash256 hash_a = hash_in_bucket(0x4040, 0x02);
    const dqvn::Hash256 hash_b = hash_in_bucket(0x4040, 0x03);
    const dqvn::Entry a1 = make_entry(hash_a, 0x02);
    const dqvn::Entry a2 = make_entry(hash_a, 0x03, 1);
    const dqvn::Entry b1 = make_entry(hash_b, 0x04);
    // A duplicate of an existing stored entry and a repeat within the batch.
    const dqvn::Entry dup = make_entry(other_hash, 0x01);

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({a1, a2, b1, dup, a1}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), outcomes.size());
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcomes[3].kind);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcomes[4].kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), recorder.notifications.size());

    const std::vector<dqvn::HashTree::MatchHashChange>& batch = recorder.notifications[0];
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), batch.size());
    const std::map<std::string, std::set<std::string>> flat = recorder.flattened();
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), flat.size());
    CPPUNIT_ASSERT(flat.count(other_hash.to_hex()) == 0);
    CPPUNIT_ASSERT((flat.at(hash_a.to_hex()) ==
                   std::set<std::string>{a1.entry_id.to_hex(), a2.entry_id.to_hex()}));
    CPPUNIT_ASSERT((flat.at(hash_b.to_hex()) ==
                   std::set<std::string>{b1.entry_id.to_hex()}));
    // The match hashes are in ascending order in the coalesced notification.
    CPPUNIT_ASSERT(batch[0].match_hash < batch[1].match_hash);
    // Each match hash appears once, with its entry ids sorted.
    for (const dqvn::HashTree::MatchHashChange& change : batch) {
        for (std::size_t i = 1; i < change.entry_ids.size(); ++i)
            CPPUNIT_ASSERT(change.entry_ids[i - 1] < change.entry_ids[i]);
    }
}

void
HashTreeObserverSuite::testCallbackExceptionIsContained()
{
    ThrowingObserver observer;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    tree->set_change_observer(std::ref(observer));
    dqvn::HashTree::InsertOutcome outcome;

    const dqvn::Entry a = make_entry(hash_in_bucket(0x5050, 0x01), 0x01);
    const dqvn::Entry b = make_entry(hash_in_bucket(0x5050, 0x02), 0x02);
    const dqvn::Entry c = make_entry(hash_in_bucket(0x5050, 0x03), 0x03);
    tree->insert_or_append(a, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    tree->insert_or_append(b, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    tree->insert_or_append(c, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);

    // All three writes were accepted and stored; the third callback ran after
    // the two exceptions were contained.
    CPPUNIT_ASSERT_EQUAL(3, observer.calls);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), observer.after_throw.size());
    CPPUNIT_ASSERT(observer.after_throw[0][0].match_hash == c.match_hash);
    for (const dqvn::Entry& entry : {a, b, c}) {
        const dqvn::HashTree::LookupResult found = tree->lookup(entry.match_hash);
        CPPUNIT_ASSERT(found.found);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
        CPPUNIT_ASSERT(found.entries[0].entry_id == entry.entry_id);
    }
}

void
HashTreeObserverSuite::testImportReportsImportedEntries()
{
    const fs::path source_root = dir_->path() / "source";
    dqvn::Hash256 hash_a;
    dqvn::Entry a1;
    dqvn::Entry a2;
    dqvn::Entry a3;
    dqvn::Hash256 hash_b;
    dqvn::Entry b1;
    {
        std::unique_ptr<dqvn::HashTree> source = open_store_at(source_root);
        hash_a = hash_in_bucket(0x6060, 0x01);
        a1 = make_entry(hash_a, 0x01);
        a2 = make_entry(hash_a, 0x02, 1);
        a3 = make_entry(hash_a, 0x03, 2);
        hash_b = hash_in_bucket(0x6161, 0x04);
        b1 = make_entry(hash_b, 0x04);
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        source->insert_batch({a1, a2, a3, b1}, outcomes);
        source->checkpoint(true);
    }

    ChangeRecorder recorder;
    std::unique_ptr<dqvn::HashTree> target = open_store(std::ref(recorder));
    dqvn::HashTree::InsertOutcome outcome;
    // Pre-store one source entry so the import sees it as a duplicate.
    target->insert(a2, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    recorder.clear();

    target->import_store(source_root.string());
    const std::map<std::string, std::set<std::string>> flat = recorder.flattened();
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), flat.size());
    CPPUNIT_ASSERT((flat.at(hash_a.to_hex()) ==
                   std::set<std::string>{a1.entry_id.to_hex(), a3.entry_id.to_hex()}));
    CPPUNIT_ASSERT((flat.at(hash_b.to_hex()) ==
                   std::set<std::string>{b1.entry_id.to_hex()}));
    // The two new entries under hash_a were coalesced into one change in its
    // batch notification.
    bool coalesced = false;
    for (const std::vector<dqvn::HashTree::MatchHashChange>& batch : recorder.notifications) {
        for (const dqvn::HashTree::MatchHashChange& change : batch) {
            if (change.match_hash == hash_a && change.entry_ids.size() == 2)
                coalesced = true;
        }
    }
    CPPUNIT_ASSERT(coalesced);

    // Importing the same source again changes nothing and reports nothing.
    recorder.clear();
    target->import_store(source_root.string());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), recorder.notifications.size());
}

void
HashTreeObserverSuite::testRecoveryJournalReplayReportsOnlyReplayed()
{
    const dqvn::Hash256 hash_a = hash_in_bucket(0x7070, 0x01);
    const dqvn::Entry a = make_entry(hash_a, 0x01);
    const dqvn::Hash256 hash_b = hash_in_bucket(0x7070, 0x02);
    const dqvn::Entry b = make_entry(hash_b, 0x02, 0, 1765000060, "msg-b");
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert(a, outcome);
        tree->checkpoint(true);
        // a is checkpointed; b is only in the journal and is replayed at open.
        tree->insert(b, outcome);
        CPPUNIT_ASSERT(tree->journal_bytes() > 0);
    }

    ChangeRecorder recorder;
    {
        std::unique_ptr<dqvn::HashTree> reopened = open_store(std::ref(recorder));
        const std::map<std::string, std::set<std::string>> flat = recorder.flattened();
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), flat.size());
        CPPUNIT_ASSERT(flat.count(hash_a.to_hex()) == 0);
        CPPUNIT_ASSERT((flat.at(hash_b.to_hex()) ==
                       std::set<std::string>{b.entry_id.to_hex()}));
        const dqvn::HashTree::LookupResult found = reopened->lookup(hash_b);
        CPPUNIT_ASSERT(found.found);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
        reopened->checkpoint(true);
    }

    // A clean reopen has nothing to replay and reports nothing.
    ChangeRecorder clean;
    {
        std::unique_ptr<dqvn::HashTree> reopened = open_store(std::ref(clean));
        CPPUNIT_ASSERT_EQUAL(std::size_t(0), clean.notifications.size());
    }
}

void
HashTreeObserverSuite::testRecoveryBucketRebuildReportsUnjournaledAppend()
{
    const std::uint16_t bucket = 0x8080;
    const dqvn::Hash256 hash_a = hash_in_bucket(bucket, 0x01);
    const dqvn::Entry a = make_entry(hash_a, 0x01);
    const dqvn::Hash256 hash_b = hash_in_bucket(bucket, 0x02);
    const dqvn::Entry b = make_entry(hash_b, 0x02, 0, 1765000060, "msg-b");
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert(a, outcome);
        tree->checkpoint(true);
    }

    // An append whose journal record never landed: the bucket file is longer
    // than the checkpoint's baseline (19.2).
    dqvn::Entry written = b;
    written.submitted = 1765000061;
    append_file(bucket_path(bucket), written.to_line());

    ChangeRecorder recorder;
    {
        std::unique_ptr<dqvn::HashTree> reopened = open_store(std::ref(recorder));
        const std::map<std::string, std::set<std::string>> flat = recorder.flattened();
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), flat.size());
        CPPUNIT_ASSERT(flat.count(hash_a.to_hex()) == 0);
        CPPUNIT_ASSERT((flat.at(hash_b.to_hex()) ==
                       std::set<std::string>{b.entry_id.to_hex()}));
        CPPUNIT_ASSERT(reopened->lookup(hash_b).found);
    }
}

void
HashTreeObserverSuite::testRecoveryReadAllReportsStoredEntries()
{
    const dqvn::Hash256 hash_a = hash_in_bucket(0x9090, 0x01);
    const dqvn::Entry a = make_entry(hash_a, 0x01);
    const dqvn::Hash256 hash_b = hash_in_bucket(0x9191, 0x02);
    const dqvn::Entry b = make_entry(hash_b, 0x02);
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({a, b}, outcomes);
        tree->checkpoint(true);
    }
    // Lose the checkpoint: open() rebuilds the table from every bucket file.
    fs::remove(store_root() / "nodes.dqvn");

    ChangeRecorder recorder;
    {
        std::unique_ptr<dqvn::HashTree> reopened = open_store(std::ref(recorder));
        const std::map<std::string, std::set<std::string>> flat = recorder.flattened();
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), flat.size());
        CPPUNIT_ASSERT((flat.at(hash_a.to_hex()) ==
                       std::set<std::string>{a.entry_id.to_hex()}));
        CPPUNIT_ASSERT((flat.at(hash_b.to_hex()) ==
                       std::set<std::string>{b.entry_id.to_hex()}));
        CPPUNIT_ASSERT(reopened->lookup(hash_a).found);
        CPPUNIT_ASSERT(reopened->lookup(hash_b).found);
    }
}

void
HashTreeObserverSuite::testRecoveryCallbackExceptionIsContained()
{
    const dqvn::Hash256 hash = hash_in_bucket(0xa0a0, 0x01);
    const dqvn::Entry entry = make_entry(hash, 0x01);
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert(entry, outcome);
        tree->checkpoint(true);
    }
    fs::remove(store_root() / "nodes.dqvn");

    ThrowingObserver observer;
    std::unique_ptr<dqvn::HashTree> reopened = open_store(std::ref(observer));
    CPPUNIT_ASSERT_EQUAL(1, observer.calls);
    const dqvn::HashTree::LookupResult found = reopened->lookup(hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
}

void
HashTreeObserverSuite::testFullStoreIteration()
{
    const dqvn::Hash256 hash_a = hash_in_bucket(0xb0b0, 0x01);
    const dqvn::Hash256 hash_b = hash_in_bucket(0xb0b0, 0x02);
    const dqvn::Hash256 hash_c = hash_in_bucket(0xb1b1, 0x03);
    const dqvn::Entry a1 = make_entry(hash_a, 0x01);
    const dqvn::Entry a2 = make_entry(hash_a, 0x02, 1);
    const dqvn::Entry b1 = make_entry(hash_b, 0x03);
    const dqvn::Entry c1 = make_entry(hash_c, 0x04);
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({a1, a2, b1, c1}, outcomes);
        tree->checkpoint(true);
    }

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    MatchVisitor visitor;
    tree->for_each_match_hash(std::ref(visitor));
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), visitor.seen.size());

    std::map<std::string, std::set<std::string>> seen;
    for (const dqvn::HashTree::MatchHashChange& change : visitor.seen) {
        CPPUNIT_ASSERT(seen.count(change.match_hash.to_hex()) == 0);
        std::set<std::string>& ids = seen[change.match_hash.to_hex()];
        for (const dqvn::Hash256& id : change.entry_ids)
            ids.insert(id.to_hex());
    }
    CPPUNIT_ASSERT((seen.at(hash_a.to_hex()) ==
                   std::set<std::string>{a1.entry_id.to_hex(), a2.entry_id.to_hex()}));
    CPPUNIT_ASSERT((seen.at(hash_b.to_hex()) ==
                   std::set<std::string>{b1.entry_id.to_hex()}));
    CPPUNIT_ASSERT((seen.at(hash_c.to_hex()) ==
                   std::set<std::string>{c1.entry_id.to_hex()}));

    // The visitor can stop the walk early.
    MatchVisitor stopped;
    stopped.stop_after = 1;
    tree->for_each_match_hash(std::ref(stopped));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stopped.seen.size());
}
