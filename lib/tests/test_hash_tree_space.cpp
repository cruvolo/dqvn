// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the store's two space bounds (lib/src/HashTree.cpp and
// lib/src/StoreSpaceGuard.cpp; docs/hash-storage.md 7.3 and 16.6): the
// free-space floor of `node.storeMinFreeMiB`, the on-disk cap of
// `node.storeMaxMiB`, the fatal start and the pause they produce, and the
// periodic re-check that notices a pause clearing.  Case P5 of the document's
// test plan (21.7) is here, together with the runtime half of the same
// behavior, which the plan lists as E11's M5 shape (gh issues #41 and #42).
//
// The free space a filesystem reports cannot be arranged in CI, so the tests
// that need a store below its floor use the DQVN_TEST_FREE_SPACE_BYTES override
// (Platform.h), and the tests that need one that is not below its floor use it
// too, so a host with an unusually full filesystem cannot fail them.  The
// override is put back by the object that set it, so a failing assertion cannot
// leak it into the cases that follow.
//
// The store is never asked to hold a real submission: the entries here are
// structurally exact and opaque, as in test_hash_tree_ops.cpp, which is all the
// store ever looks at (DQ8).

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Config.h"
#include "HashTree.h"
#include "ProtocolErrors.h"
#include "StoreSpaceGuard.h"
#include "test_support.h"

#include <boost/asio/io_context.hpp>

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

const char* const kStoreDirName = "submissions";

// The free space the tests report, in bytes: 1 GiB, which is under the shipped
// default floor's neighborhood only if the operator raised it, and far above a
// test store's own size.  A test that wants the floor violated sets the
// variable to something below the configured floor instead.
const char* const kPlentyOfFreeSpace = "1073741824";

// The override variable itself (Platform.h).
const char* const kFreeSpaceVariable = "DQVN_TEST_FREE_SPACE_BYTES";

// The cap a test sets when the cap is not what it is testing: 1 GiB, well above
// anything a test store holds, so it never binds.
const int kLooseCapMib = 1024;

// The cap a test sets when it wants the cap to bind: 3 MiB, the smallest cap
// above the checkpoint every open leaves behind (about 2 MiB at depth 16; 8.2),
// because the cap is judged against the store's whole on-disk size.  A cap below
// the checkpoint is a store that refuses to open rather than one that pauses,
// which is A3's case; A5 and A6 are the pause, and they need a store that opens.
const int kCapMib = 3;
const std::uint64_t kCapBytes = static_cast<std::uint64_t>(kCapMib) * 1024 * 1024;

// An upper bound on the entries one fill stores, so that a fill whose target the
// store cannot reach fails the calling test's own assertion rather than looping
// here.  A line comes to about 32 KiB, so the largest fill here -- twice the
// 3 MiB cap, of which the store's own checkpoint is the first 2 MiB -- takes
// about a hundred of them.
const std::uint32_t kFillLimit = 8192;

// The free-space override, in force for the life of the object and put back
// when it goes out of scope, so that a failing assertion inside a test cannot
// leak the seam into the cases that follow it.  The cases that do not want it
// set say so by value, and one of them ("0") is what makes the free-space floor
// bind.
class FreeSpaceOverride
{
public:
    explicit FreeSpaceOverride(const std::string& value)
        : saved_(dqvn_test::env_get(kFreeSpaceVariable))
    {
        if (!dqvn_test::env_set(kFreeSpaceVariable, value))
            throw std::runtime_error("test: cannot set the free-space override");
    }

    ~FreeSpaceOverride()
    {
        if (saved_)
            (void)dqvn_test::env_set(kFreeSpaceVariable, *saved_);
        else
            (void)dqvn_test::env_unset(kFreeSpaceVariable);
    }

    FreeSpaceOverride(const FreeSpaceOverride&) = delete;
    FreeSpaceOverride& operator=(const FreeSpaceOverride&) = delete;

private:
    std::optional<std::string> saved_;
};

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
value_with_tag(std::uint8_t tag)
{
    std::vector<std::uint8_t> bytes(dqvn::Hash256::kSize, 0);
    bytes[0] = tag;
    bytes[1] = static_cast<std::uint8_t>(tag + 1);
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

// The bytes an entry's opaque ciphertext field carries.  The store treats the
// field as opaque (DQ8), and the space tests only care about the bytes it
// occupies on disk; a larger entry reaches a multi-megabyte cap in far fewer
// inserts (each a bucket-file create and rename), without changing what the
// cap, the erasure or the guard is tested against.
constexpr std::size_t kEntryPayloadBytes = 32768;

// One entry, structurally exact and opaque as in test_hash_tree_ops.cpp: the
// identity fields of a submission payload, a signed core with the same field
// set, and a callsign signature of the 64 bytes 6.1 hashes.  The ciphertext
// field is padded so a line is about 32 KiB, which fills a store to the
// smallest cap it can be given in a few dozen entries rather than thousands.
dqvn::Entry
make_entry(const dqvn::Hash256& match_hash, std::uint8_t tag, std::uint64_t issued_at)
{
    const dqvn::Hash256 keypart = value_with_tag(static_cast<std::uint8_t>(tag + 2));
    const dqvn::Hash256 fingerprint = value_with_tag(static_cast<std::uint8_t>(tag + 3));
    const dqvn::PayloadSignature signature = signature_with_tag(tag);
    const std::uint64_t revision = 0;

    nlohmann::json payload;
    payload["matchHash"] = match_hash.to_base64();
    payload["revision"] = static_cast<std::int64_t>(revision);
    payload["payload"] = "AAAAAAAAAAAAAAAA:BBBBBBBB:CCCCCCCCCCCCCCCC:"
                         + std::string(kEntryPayloadBytes, 'A');
    payload["keypart"] = keypart.to_base64();
    payload["signature"] =
        dqvn::Base64::encode_urlsafe(std::vector<std::uint8_t>(signature.begin(),
                                                              signature.end()));
    payload["publicKeyFingerprint"] = fingerprint.to_base64();

    // The base64 URL-safe payload JSON, as an in-memory signed core and its
    // bucket line carry it (bucket serialization converts it on disk), so a
    // reader that parses the line back for its identity fields
    // (Entry::from_line) finds the same ones this entry was built with.
    const std::string text = payload.dump();
    nlohmann::json core;
    core["msgId"] = "M_test_" + std::to_string(tag);
    core["msgType"] = "qsoSubmission_v1";
    core["src"] = "C_testsender";
    core["dest"] = "*";
    core["issuedAt"] = static_cast<std::int64_t>(issued_at);
    core["nonce"] = dqvn::Base64::encode_std_padded(std::vector<std::uint8_t>(16, 0x5a));
    core["payload"] = dqvn::Base64::encode_urlsafe(
        std::vector<std::uint8_t>(text.begin(), text.end()));
    core["signature"] = dqvn::Base64::encode_std_padded(
        std::vector<std::uint8_t>(signature.begin(), signature.end()));

    dqvn::Entry entry;
    entry.match_hash = match_hash;
    entry.revision = revision;
    entry.keypart = keypart;
    entry.key_fingerprint = fingerprint;
    entry.signature = signature;
    entry.signed_core = core;
    entry.entry_id = dqvn::HashTree::entry_id(match_hash, revision, fingerprint, keypart,
                                              signature);
    return entry;
}

// The length of one of the store's own files, or 0 when it is absent.
std::uint64_t
file_bytes(const fs::path& store_root, const char* name)
{
    std::error_code error;
    const std::uintmax_t size = fs::file_size(store_root / name, error);
    return error ? 0 : static_cast<std::uint64_t>(size);
}

// The bytes every file under `root` occupies, measured from the directory rather
// than from the store's own accounting: a store whose size is under-reported is
// one whose cap never binds.  This is the same set of files the store counts as
// its size (7.3) -- the bucket files, the journal, the checkpoint and
// `meta.dqvn` -- plus the writer lock, which is empty.
std::uint64_t
directory_bytes(const fs::path& root)
{
    std::uint64_t total = 0;
    std::error_code walk_error;
    for (const fs::directory_entry& entry : fs::recursive_directory_iterator(root, walk_error)) {
        std::error_code entry_error;
        if (!entry.is_regular_file(entry_error) || entry_error)
            continue;
        const std::uintmax_t size = entry.file_size(entry_error);
        if (!entry_error)
            total += static_cast<std::uint64_t>(size);
    }
    return total;
}

// A configuration of the test's own, never the operator's, in `dir`.
std::unique_ptr<dqvn::config::Config>
make_config(const fs::path& dir)
{
    return std::make_unique<dqvn::config::Config>((dir / "config.jsonc").string());
}

} // namespace

class HashTreeSpaceSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashTreeSpaceSuite);
    CPPUNIT_TEST(testStoreBytesCountsTheWholeStore);
    CPPUNIT_TEST(testRefusesToOpenBelowTheFreeFloor);
    CPPUNIT_TEST(testRefusesToOpenPastTheSizeCap);
    CPPUNIT_TEST(testOpensWithinBothBounds);
    CPPUNIT_TEST(testRefusesNewEntriesPastTheCap);
    CPPUNIT_TEST(testResumesWhenTheCapClears);
    CPPUNIT_TEST(testGuardRecheckWithoutTheTimer);
    CPPUNIT_TEST(testGuardNoticesTheCapClearing);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testStoreBytesCountsTheWholeStore();
    void testRefusesToOpenBelowTheFreeFloor();
    void testRefusesToOpenPastTheSizeCap();
    void testOpensWithinBothBounds();
    void testRefusesNewEntriesPastTheCap();
    void testResumesWhenTheCapClears();
    void testGuardRecheckWithoutTheTimer();
    void testGuardNoticesTheCapClearing();

private:
    fs::path store_root() const { return dir_->path() / kStoreDirName; }

    // Open a store with the shipped defaults except for the keys a test sets.
    // The cap is given in MiB, the unit node.storeMaxMiB is stated in.
    std::unique_ptr<dqvn::HashTree> open_store(int max_mib, int min_free_mib = 0) const
    {
        std::unique_ptr<dqvn::config::Config> cfg = make_config(dir_->path());
        cfg->set_node_store_max_mib(max_mib);
        cfg->set_node_store_min_free_mib(min_free_mib);
        return dqvn::HashTree::open(store_root().string(), *cfg);
    }

    // The entry the tests store: a distinct match hash, bucket and tag per
    // `tag`, so no two of them collide in a bucket.
    static dqvn::Entry entry_for(std::uint16_t bucket, std::uint8_t tag)
    {
        return make_entry(hash_in_bucket(bucket, tag), tag,
                          static_cast<std::uint64_t>(1765000000 + tag));
    }

    // Store entries, one per bucket, until the store's own size reaches `cap`,
    // and return the entries stored.  Throws (from the store) if a bound is
    // reached before that, which is how a test with too small a cap fails
    // loudly rather than looping, and stops at kFillLimit entries so that a cap
    // the fill cannot reach fails the caller's own assertion instead.
    std::vector<dqvn::Entry> fill_to(std::unique_ptr<dqvn::HashTree>& tree, std::uint64_t cap)
    {
        std::vector<dqvn::Entry> stored;
        for (std::uint32_t i = 0; i < kFillLimit && tree->store_bytes() < cap; ++i) {
            const dqvn::Entry entry = entry_for(static_cast<std::uint16_t>(0x1000 + i),
                                               static_cast<std::uint8_t>(i));
            dqvn::HashTree::InsertOutcome outcome;
            tree->insert_or_append(entry, outcome);
            stored.push_back(entry);
        }
        return stored;
    }

    // Remove everything the tests stored, which is what frees a store past its
    // cap: an erasure deletes the bucket file, and a checkpoint would also
    // truncate the journal.  Nothing here calls check_space(), so the store's
    // recorded state stays what the last check left it in -- which is what
    // makes testGuardNoticesTheCapClearing a test of the timer.
    static void erase_all(std::unique_ptr<dqvn::HashTree>& tree,
                          const std::vector<dqvn::Entry>& entries)
    {
        for (const dqvn::Entry& entry : entries)
            tree->erase(entry.match_hash, nullptr, dqvn::HashTree::EvictReason::kLocalPolicy);
    }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashTreeSpaceSuite);

void
HashTreeSpaceSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-hashtree-space-");
}

void
HashTreeSpaceSuite::tearDown()
{
    dir_.reset();
}

// The measurement the cap is compared against, checked against the files on
// disk rather than against the store's own accounting: a store whose size is
// under-reported is one whose cap never binds.
void
HashTreeSpaceSuite::testStoreBytesCountsTheWholeStore()
{
    const FreeSpaceOverride free_space(kPlentyOfFreeSpace);
    std::unique_ptr<dqvn::HashTree> tree = open_store(kLooseCapMib);
    // The store holds the checkpoint of its own empty table from the first open
    // (8.2), so the fill is stated as a few kilobytes of records on top of what
    // the open already left rather than as an absolute size.
    const std::vector<dqvn::Entry> stored = fill_to(tree, tree->store_bytes() + 3000);
    CPPUNIT_ASSERT(!stored.empty());

    // What the store counts: the bucket lines it holds, the journal a restart
    // would replay, the checkpoint and the metadata file.  The journal is the
    // file's length, and the buckets are their committed lengths, which is what
    // the store's own report says.
    const dqvn::HashTree::TreeStats stats = tree->stats();
    const std::uint64_t expected = stats.bytes
                                 + tree->journal_bytes()
                                 + file_bytes(store_root(), "nodes.dqvn")
                                 + file_bytes(store_root(), "meta.dqvn");
    CPPUNIT_ASSERT_EQUAL(expected, tree->store_bytes());
    // It is more than the bucket files alone, which is the whole point of a
    // cap that is not `stats().bytes`: a store whose journal and checkpoint are
    // free would let a node exceed its configured size by 5 MiB per restart.
    CPPUNIT_ASSERT(tree->store_bytes() > stats.bytes);

    // A checkpoint truncates the journal, and the measurement follows it down
    // rather than keeping a running total of its own.
    tree->checkpoint(true);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->journal_bytes());
    CPPUNIT_ASSERT_EQUAL(stats.bytes + file_bytes(store_root(), "nodes.dqvn")
                             + file_bytes(store_root(), "meta.dqvn"),
                         tree->store_bytes());
    CPPUNIT_ASSERT(tree->store_bytes() > 0);
}

// P5 of 21.7: a root below the floor does not open, and the message says which
// key and by how much.  The three cases are what make it a test rather than a
// restatement: the same store, on the same filesystem, opens once the floor is
// turned off.
void
HashTreeSpaceSuite::testRefusesToOpenBelowTheFreeFloor()
{
    // 1 MiB free against the shipped default floor of 128 MiB is a shortfall of
    // 127 MiB, which is the number the message must carry along with the key.
    {
        const FreeSpaceOverride free_space(std::to_string(1024 * 1024));
        try {
            (void)open_store(kLooseCapMib, 128);
            CPPUNIT_ASSERT_MESSAGE("a store below its free-space floor must not open", false);
        } catch (const std::runtime_error& e) {
            const std::string text = e.what();
            CPPUNIT_ASSERT(text.find("node.storeMinFreeMiB") != std::string::npos);
            CPPUNIT_ASSERT(text.find(std::to_string(127ull * 1024 * 1024)) != std::string::npos);
            CPPUNIT_ASSERT(text.find("134217728") != std::string::npos);
        }
    }

    // A floor of 0 disables the half that would have refused it, so the same
    // override opens the store: the floor, not the override or the filesystem,
    // was the refusal.
    {
        const FreeSpaceOverride free_space("0");
        std::unique_ptr<dqvn::HashTree> tree = open_store(kLooseCapMib, 0);
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kOk, tree->space_report().state);
    }

    // The shipped default (128 MiB) against a plentiful filesystem: the check
    // has to pass for an ordinary store on an ordinary disk, or the enforcement
    // would be a store that never opens.
    const FreeSpaceOverride free_space(kPlentyOfFreeSpace);
    std::unique_ptr<dqvn::HashTree> ordinary = open_store(kLooseCapMib);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kOk, ordinary->space_report().state);
}

// A store already past its cap does not open either (7.3): the fatal half of
// the rule, and the one that would otherwise let a node run every write of a
// store it cannot add to.  Two shapes of store are over their cap: one whose
// records put it there, and one that holds nothing but the checkpoint an open
// leaves behind (8.2), which is what a cap below the checkpoint's own size
// produces.
void
HashTreeSpaceSuite::testRefusesToOpenPastTheSizeCap()
{
    const FreeSpaceOverride free_space(kPlentyOfFreeSpace);
    // A store filled to twice the cap under a cap that does not bind, and then
    // reopened under the binding one.  The cap is judged against the store's
    // whole on-disk size, which is the bucket files, the journal, the checkpoint
    // an open leaves behind and `meta.dqvn` (7.3, 8.2), so the fill aims at twice
    // the cap in total.
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store(kLooseCapMib);
        const std::vector<dqvn::Entry> stored = fill_to(tree, 2 * kCapBytes);
        CPPUNIT_ASSERT(!stored.empty());
        CPPUNIT_ASSERT(tree->store_bytes() >= 2 * kCapBytes);
    }

    try {
        (void)open_store(kCapMib);
        CPPUNIT_ASSERT_MESSAGE("a store past its size cap must not open", false);
    } catch (const std::runtime_error& e) {
        const std::string text = e.what();
        CPPUNIT_ASSERT(text.find("node.storeMaxMiB") != std::string::npos);
        // The key, the cap it is set to in both units, and the shortfall: what
        // the store holds is measured from its files rather than from the
        // store's own accounting, so a size the store under-reported would not
        // satisfy this.
        CPPUNIT_ASSERT(text.find("3 MiB (3145728 bytes)") != std::string::npos);
        CPPUNIT_ASSERT(text.find(std::to_string(directory_bytes(store_root()) - kCapBytes)) !=
                       std::string::npos);
    }

    // The smallest cap the configuration allows, 1 MiB, under a store that has
    // never held a record: the checkpoint the open writes is itself past the cap,
    // so the store refuses to open rather than opening and pausing for good,
    // because nothing reclaims the checkpoint's own bytes (7.3).
    const fs::path empty_root = dir_->path() / "empty";
    std::unique_ptr<dqvn::config::Config> tight = make_config(dir_->path());
    tight->set_node_store_max_mib(1);
    tight->set_node_store_min_free_mib(0);
    try {
        (void)dqvn::HashTree::open(empty_root.string(), *tight);
        CPPUNIT_ASSERT_MESSAGE("a cap below the checkpoint must not open", false);
    } catch (const std::runtime_error& e) {
        const std::string text = e.what();
        CPPUNIT_ASSERT(text.find("node.storeMaxMiB") != std::string::npos);
        CPPUNIT_ASSERT(text.find("1 MiB (1048576 bytes)") != std::string::npos);
    }
    // The file it was judged against is the checkpoint of the empty tree, and it
    // and `meta.dqvn` are all the store holds: the header, every interior node, no
    // bucket row and the CRC (8.2).  A store that held records too would be the
    // case above rather than this one.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(8 + 4 + 4 + 2 + 2 + 8 + 8 +
                                       (dqvn::HashTree::kValueCount - dqvn::HashTree::kBucketCount) *
                                           dqvn::Hash256::kSize +
                                       8 + 4),
                         file_bytes(empty_root, "nodes.dqvn"));
    CPPUNIT_ASSERT_EQUAL(file_bytes(empty_root, "meta.dqvn") +
                             file_bytes(empty_root, "nodes.dqvn"),
                         directory_bytes(empty_root));
}

void
HashTreeSpaceSuite::testOpensWithinBothBounds()
{
    const FreeSpaceOverride free_space(kPlentyOfFreeSpace);
    // The shipped bounds: a 128 MiB floor and a 10 GiB cap (10240 MiB).
    std::unique_ptr<dqvn::config::Config> cfg = make_config(dir_->path());
    std::unique_ptr<dqvn::HashTree> tree =
        dqvn::HashTree::open(store_root().string(), *cfg);

    const dqvn::HashTree::SpaceReport& report = tree->space_report();
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kOk, report.state);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(128) * 1024 * 1024, report.min_free_bytes);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(10737418240ull), report.max_store_bytes);
    // The report carries the two measurements rather than re-deriving them, so
    // a mismatch here means the refusal text would state numbers that are not
    // the ones the comparison used.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1073741824), report.free_bytes);
    CPPUNIT_ASSERT_EQUAL(tree->store_bytes(), report.store_bytes);
}

// The runtime half: a store that grows past its cap while running refuses the
// next entry with the protocol's pause error, naming the key and the shortfall.
void
HashTreeSpaceSuite::testRefusesNewEntriesPastTheCap()
{
    const FreeSpaceOverride free_space(kPlentyOfFreeSpace);
    const std::uint64_t cap = kCapBytes;
    std::unique_ptr<dqvn::HashTree> tree = open_store(kCapMib);
    const std::vector<dqvn::Entry> stored = fill_to(tree, cap);
    CPPUNIT_ASSERT(!stored.empty());
    CPPUNIT_ASSERT(tree->store_bytes() >= cap);

    const dqvn::Entry next = entry_for(0x2000, 1);
    dqvn::HashTree::InsertOutcome outcome;
    try {
        tree->insert_or_append(next, outcome);
        CPPUNIT_ASSERT_MESSAGE("a store past its cap must refuse a new entry", false);
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_STORE_PAUSED), e.error_num());
        const std::string text = e.what();
        CPPUNIT_ASSERT(text.find("node.storeMaxMiB") != std::string::npos);
        CPPUNIT_ASSERT(text.find(std::to_string(cap)) != std::string::npos);
        CPPUNIT_ASSERT(text.find(std::to_string(tree->store_bytes() - cap)) != std::string::npos);
    }

    // A batch is refused the same way, and nothing of it is written: the
    // condition is the store's rather than any entry's, so it is not reported
    // per entry as kRejected.
    std::vector<dqvn::Entry> batch{entry_for(0x2001, 2), entry_for(0x2002, 3)};
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    CPPUNIT_ASSERT_THROW(tree->insert_batch(batch, outcomes), dqvn::ProtocolException);
    CPPUNIT_ASSERT(outcomes.empty());
    const dqvn::HashTree::LookupResult missed = tree->lookup(batch[0].match_hash);
    CPPUNIT_ASSERT(!missed.found);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kPastByteCap, tree->space_report().state);
}

// And the other direction: freeing enough space lets the next entry in, with no
// timer and no operator command in between, because every batch takes its own
// measurement.
void
HashTreeSpaceSuite::testResumesWhenTheCapClears()
{
    const FreeSpaceOverride free_space(kPlentyOfFreeSpace);
    const std::uint64_t cap = kCapBytes;
    std::unique_ptr<dqvn::HashTree> tree = open_store(kCapMib);
    const std::vector<dqvn::Entry> stored = fill_to(tree, cap);
    CPPUNIT_ASSERT(tree->store_bytes() >= cap);
    // The insert that crossed the cap checked before it wrote, so the crossing
    // shows on the next check rather than on that one: this is the check the
    // store would take on the next submission.
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kPastByteCap, tree->check_space());

    // An erasure deletes each bucket file, and the store falls back under the
    // cap.  It is not re-checked by the erasure itself, so the state stays what
    // the last check left it in until something asks.
    erase_all(tree, stored);
    CPPUNIT_ASSERT(tree->store_bytes() < cap);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kPastByteCap, tree->space_report().state);

    const dqvn::Entry entry = entry_for(0x3000, 1);
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    CPPUNIT_ASSERT(outcome.kind == dqvn::HashTree::InsertOutcome::kNewHash);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kOk, tree->space_report().state);
    CPPUNIT_ASSERT(tree->lookup(entry.match_hash).found);
}

// The guard's check, without a clock: what the timer fires, and the answer it
// gets.
void
HashTreeSpaceSuite::testGuardRecheckWithoutTheTimer()
{
    const FreeSpaceOverride free_space(kPlentyOfFreeSpace);
    const std::uint64_t cap = kCapBytes;
    std::unique_ptr<dqvn::HashTree> tree = open_store(kCapMib);
    dqvn::StoreSpaceGuard guard(dqvn_test::io_context_for_test(), *tree);

    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kOk, guard.recheck());
    const std::vector<dqvn::Entry> stored = fill_to(tree, cap);
    CPPUNIT_ASSERT(tree->store_bytes() >= cap);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kPastByteCap, guard.recheck());
    erase_all(tree, stored);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kOk, guard.recheck());
}

// The periodic re-check itself: a paused store that nothing is being submitted
// to is noticed and resumed by the timer.  The store's recorded state is left
// deliberately stale (erasing frees space but does not check) so that only the
// timer can clear it, and the io_context is run in bounded slices rather than
// with run(), so a guard that never fires fails the test rather than hanging it
// (the same pattern test_connection_manager_connect.cpp uses).
void
HashTreeSpaceSuite::testGuardNoticesTheCapClearing()
{
    const FreeSpaceOverride free_space(kPlentyOfFreeSpace);
    const std::uint64_t cap = kCapBytes;
    std::unique_ptr<dqvn::HashTree> tree = open_store(kCapMib);
    const std::vector<dqvn::Entry> stored = fill_to(tree, cap);
    CPPUNIT_ASSERT(tree->store_bytes() >= cap);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kPastByteCap, tree->check_space());

    // Nothing checks the store between here and the timer below: this erasure
    // frees the space without touching the recorded state, so only the guard's
    // own re-check can turn it back to kOk.
    erase_all(tree, stored);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::SpaceState::kPastByteCap, tree->space_report().state);

    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    dqvn::StoreSpaceGuard guard(io, *tree, std::chrono::milliseconds(5));
    guard.start();
    // A second start is a no-op rather than a second timer.
    guard.start();

    bool cleared = false;
    for (int attempt = 0; attempt < 40 && !cleared; ++attempt) {
        io.run_for(std::chrono::milliseconds(25));
        cleared = tree->space_report().state == dqvn::HashTree::SpaceState::kOk;
    }
    guard.stop();
    CPPUNIT_ASSERT_MESSAGE("the periodic re-check must resume a paused store", cleared);
    // The store accepted the next entry without any submission having driven a
    // check of its own.
    const dqvn::Entry entry = entry_for(0x4000, 1);
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    CPPUNIT_ASSERT(outcome.kind == dqvn::HashTree::InsertOutcome::kNewHash);
}
