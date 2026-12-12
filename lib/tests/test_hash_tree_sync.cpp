// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the sync read paths of dqvn::HashTree (lib/src/HashTree.cpp;
// docs/hash-storage.md sections 9, 12.2, 13 and 16.4): the range read a fetch
// streams from, the per-bucket rows a summary reports, the non-empty child
// values the compare phase descends by, and the merge rule a fetched entry goes
// through on the receive side.  Cases S1 to S8 and S16 of the document's test
// plan (21.5) are here at the store level; their protocol half -- the messages,
// the span, the cursor and the budgets -- is T32/T33, and its end-to-end form on
// two nodes is node/tests/test_node_sync.cpp (T34).
//
// The compare phase is exercised through an oracle in this file: a descent from
// the root that asks each side for the non-empty children a span below a node
// and follows the ones whose values differ, exactly as 12.2 describes.  The
// assertions it feeds are about concrete buckets computed from the entries the
// test inserted, so a wrong descent fails the case rather than agreeing with
// itself; the descent is also what makes the localization claim testable, since
// it counts the nodes it had to ask about.
//
// The entries are the same synthetic but structurally exact submissions the
// sibling test_hash_tree_ops.cpp uses, and every case that reads a bucket file
// reads it through the public API or through the file's own lines, so an
// assertion is about what the store says rather than about what the test
// remembers.  Every store lives under its own dqvn_test::TempDir, and a case
// that needs two or three stores gives each its own root: the writer lock of
// 19.1 lets one store own a root at a time.  The checkpoint cadence is pushed
// far out of the way, as the sibling crash suite does, so no case depends on a
// commit having taken a checkpoint.

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "Base64.h"
#include "Config.h"
#include "HashTree.h"
#include "Util.h"
#include "test_support.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

const char* const kStoreDirName = "submissions";

// A time that is fixed rather than "now", so a case can say what a stored
// `issuedAt` must be.
const std::uint64_t kIssuedAt = 1765000000;

// --- the synthetic submission, as test_hash_tree_ops.cpp builds it ---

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
    core["payload"] = dqvn::Base64::encode_std_padded(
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
           const dqvn::Hash256& keypart,
           const dqvn::Hash256& fingerprint,
           const dqvn::PayloadSignature& signature,
           std::uint64_t revision,
           std::uint64_t issued_at,
           const std::string& msg_id)
{
    dqvn::Entry entry;
    entry.match_hash = match_hash;
    entry.revision = revision;
    entry.keypart = keypart;
    entry.key_fingerprint = fingerprint;
    entry.signature = signature;
    entry.signed_core =
        signed_core_of(submission_payload(match_hash, keypart, fingerprint, signature, revision),
                       issued_at,
                       msg_id);
    entry.entry_id = dqvn::HashTree::entry_id(match_hash, revision, fingerprint, keypart,
                                              signature);
    return entry;
}

// One entry of its own in `bucket`, distinguished from every other entry by
// `tag`: a distinct match hash, keypart, fingerprint and callsign signature, so
// two of them are two entries with two entry ids.
dqvn::Entry
entry_in_bucket(std::uint16_t bucket, std::uint8_t tag, std::uint64_t issued_at = kIssuedAt)
{
    return make_entry(hash_in_bucket(bucket, tag),
                      value_with_tag(0x40, tag),
                      value_with_tag(0x20, tag),
                      signature_with_tag(tag),
                      0,
                      issued_at,
                      "msg-" + std::to_string(bucket) + "-" + std::to_string(tag));
}

// --- the file, for the two damage cases ---

std::vector<std::string>
bucket_lines(const fs::path& store_root, std::uint16_t bucket)
{
    const fs::path path = dqvn::HashTree::bucket_file_path(store_root.string(), bucket);
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return {};

    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        lines.push_back(line);
    }
    return lines;
}

void
append_file(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary | std::ios::app);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

// The entry ids of a bucket file in the order the file holds them: its arrival
// order, which is what a fetch order must be told apart from (9.1, 13).
std::vector<dqvn::Hash256>
arrival_order(const fs::path& store_root, std::uint16_t bucket)
{
    const std::vector<std::string> lines = bucket_lines(store_root, bucket);
    std::vector<dqvn::Hash256> ids;
    for (std::size_t index = 1; index < lines.size(); ++index)  // line 0 is the header (7.1)
        ids.push_back(dqvn::Entry::from_line(nlohmann::json::parse(lines[index])).entry_id);
    return ids;
}

std::size_t
entry_line_count(const fs::path& store_root, std::uint16_t bucket)
{
    const std::vector<std::string> lines = bucket_lines(store_root, bucket);
    return lines.empty() ? 0 : lines.size() - 1;  // line 0 is the header (7.1)
}

// --- the two halves of a sync session, as 12.2 describes them ---

// What a responder's page assembler keeps between calls.  The store copies the
// visitor into its std::function, so a visitor owns none of the state it
// records: it points at this, the way a lambda that captures by reference does.
struct Page
{
    std::size_t limit = 0;  // 0 means no budget
    bool has_after = false;
    std::uint16_t after_bucket = 0;
    dqvn::Hash256 after_id;
    std::size_t calls = 0;
    std::vector<dqvn::Entry> entries;
};

// A page assembler.  `limit` entries are collected and then it returns false,
// which is how a page ends at its budget and leaves a cursor (12.2 Phase C,
// DQ7).  `has_after` is the cursor a resumed page carries: the entries at or
// before it are skipped, which is the requester's half of "no repeat" (13's
// nextCursor).  `calls` counts every call, including the ones a cursor skipped,
// so a case can tell a skip from a stop.
struct PageVisitor
{
    Page* page = nullptr;

    bool operator()(const dqvn::Entry& entry)
    {
        ++page->calls;
        if (page->has_after) {
            const std::uint16_t bucket = dqvn::HashTree::bucket_of(entry.match_hash);
            if (bucket < page->after_bucket)
                return true;
            if (bucket == page->after_bucket && !(page->after_id < entry.entry_id))
                return true;
        }
        page->entries.push_back(entry);
        return page->limit == 0 || page->entries.size() < page->limit;
    }
};

std::vector<dqvn::Entry>
stream_all(const dqvn::HashTree& tree, std::uint16_t bucket_start, std::uint16_t bucket_end)
{
    Page page;
    tree.lookup_range(bucket_start, bucket_end, PageVisitor{&page});
    return page.entries;
}

// The responder's Phase C answer for one bucket: every stored entry of it, in
// the fetch order (13).
std::vector<dqvn::Entry>
fetch_bucket(const dqvn::HashTree& source, std::uint16_t bucket)
{
    return stream_all(source, bucket, bucket);
}

// The receive side: a fetched entry goes through the store's ordinary insert
// path and its merge rule, and never through the submission handler's NACK rule
// (9.5, 12.2, 13.2).
std::vector<dqvn::HashTree::InsertOutcome>
insert_entries(dqvn::HashTree& target, const std::vector<dqvn::Entry>& entries)
{
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    outcomes.reserve(entries.size());
    for (const dqvn::Entry& entry : entries) {
        dqvn::HashTree::InsertOutcome outcome;
        target.insert_or_append(entry, outcome);
        outcomes.push_back(outcome);
    }
    return outcomes;
}

// The compare phase of 12.2 at the store level: descend from the root, one span
// at a time, following the children whose values differ, until the leaves are
// reached.  What comes back is the set of buckets the two stores disagree
// about, and the number of nodes the descent had to ask about -- which is what
// makes "proportional to the differing subtrees, not to the store" an assertion
// a case can make.
struct CompareResult
{
    std::vector<std::uint16_t> buckets;
    std::size_t nodes_visited = 0;
};

const dqvn::HashTree::ChildValue*
find_child(const std::vector<dqvn::HashTree::ChildValue>& children, std::uint16_t index)
{
    for (const dqvn::HashTree::ChildValue& child : children) {
        if (child.index == index)
            return &child;
    }
    return nullptr;
}

// The span the wire would use at `level`: at most six levels at once, and never
// past the leaves (12.2, 13.1).
unsigned
span_at(unsigned level)
{
    return std::min<unsigned>(6, dqvn::HashTree::kDepth - level);
}

CompareResult
compare_stores(const dqvn::HashTree& a, const dqvn::HashTree& b)
{
    CompareResult result;
    std::vector<std::pair<unsigned, std::uint32_t>> pending;
    pending.emplace_back(0, 0);
    while (!pending.empty()) {
        const unsigned level = pending.back().first;
        const std::uint32_t pos = pending.back().second;
        pending.pop_back();

        const unsigned span = span_at(level);
        std::vector<dqvn::HashTree::ChildValue> left;
        std::vector<dqvn::HashTree::ChildValue> right;
        a.child_values(level, pos, span, left);
        b.child_values(level, pos, span, right);
        ++result.nodes_visited;

        std::vector<std::uint16_t> differing;
        for (const dqvn::HashTree::ChildValue& child : left) {
            const dqvn::HashTree::ChildValue* peer = find_child(right, child.index);
            if (peer == nullptr || peer->value != child.value)
                differing.push_back(child.index);
        }
        for (const dqvn::HashTree::ChildValue& child : right) {
            if (find_child(left, child.index) == nullptr)
                differing.push_back(child.index);
        }
        std::sort(differing.begin(), differing.end());

        for (std::uint16_t index : differing) {
            const unsigned child_level = level + span;
            const std::uint32_t child_pos =
                static_cast<std::uint32_t>((pos << span) + index);
            if (child_level == dqvn::HashTree::kDepth)
                result.buckets.push_back(static_cast<std::uint16_t>(child_pos));
            else
                pending.emplace_back(child_level, child_pos);
        }
    }
    std::sort(result.buckets.begin(), result.buckets.end());
    return result;
}

// One sync round: the compare, then each side's fetch of the buckets that
// differ.  Both sides offer every entry they hold in such a bucket and merge
// what they receive, which is Phase C run in both directions (12.2).  Returns
// the number of differing buckets, which is zero once the two agree.
std::size_t
sync_round(dqvn::HashTree& a, dqvn::HashTree& b)
{
    const CompareResult diff = compare_stores(a, b);
    for (std::uint16_t bucket : diff.buckets) {
        // Both sides are read before either is written, so a fetch never serves
        // what the same round just inserted.
        const std::vector<dqvn::Entry> from_a = fetch_bucket(a, bucket);
        const std::vector<dqvn::Entry> from_b = fetch_bucket(b, bucket);
        insert_entries(b, from_a);
        insert_entries(a, from_b);
    }
    return diff.buckets.size();
}

// Round after round until the two stores hold the same set, which is the
// termination rule of 12.2: a session ends when a compare finds nothing left.
void
converge(dqvn::HashTree& a, dqvn::HashTree& b)
{
    for (int round = 0; round < 8; ++round) {
        if (sync_round(a, b) == 0)
            return;
    }
    CPPUNIT_FAIL("two stores did not converge in eight sync rounds");
}

} // namespace

class HashTreeSyncSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashTreeSyncSuite);
    CPPUNIT_TEST(testEmptyStore);
    CPPUNIT_TEST(testSummariesMatchTheTable);
    CPPUNIT_TEST(testReversedRangeIsRefused);
    CPPUNIT_TEST(testRangeStreamsInFetchOrder);
    CPPUNIT_TEST(testRangeStopAndResume);
    CPPUNIT_TEST(testRangeSkipsADamagedBucket);
    CPPUNIT_TEST(testRangeIgnoresATornTail);
    CPPUNIT_TEST(testChildValuesAtLevels);
    CPPUNIT_TEST(testChildValuesRejectsImpossibleRequests);
    CPPUNIT_TEST(testDefaultValueIsLevelBound);
    CPPUNIT_TEST(testCompareFindsNoDifference);
    CPPUNIT_TEST(testCompareLocalizesOneDifference);
    CPPUNIT_TEST(testCompareOfAnEmptyPeer);
    CPPUNIT_TEST(testConvergeBothWaysToOneRoot);
    CPPUNIT_TEST(testMergeByTimeRegister);
    CPPUNIT_TEST(testFetchOverwritesTheSendersReceiptTime);
    CPPUNIT_TEST(testSyncStoresTwoFramingsOfOneRevision);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testEmptyStore();
    void testSummariesMatchTheTable();
    void testReversedRangeIsRefused();
    void testRangeStreamsInFetchOrder();
    void testRangeStopAndResume();
    void testRangeSkipsADamagedBucket();
    void testRangeIgnoresATornTail();
    void testChildValuesAtLevels();
    void testChildValuesRejectsImpossibleRequests();
    void testDefaultValueIsLevelBound();
    void testCompareFindsNoDifference();
    void testCompareLocalizesOneDifference();
    void testCompareOfAnEmptyPeer();
    void testConvergeBothWaysToOneRoot();
    void testMergeByTimeRegister();
    void testFetchOverwritesTheSendersReceiptTime();
    void testSyncStoresTwoFramingsOfOneRevision();

private:
    fs::path store_root() const { return dir_->path() / kStoreDirName; }
    fs::path bucket_path(std::uint16_t bucket) const
    {
        return dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
    }

    // A store under its own root.  The checkpoint budget is far above what a
    // case commits and the interval is a day, so no commit takes one.
    std::unique_ptr<dqvn::HashTree> open_store_at(const fs::path& root) const
    {
        dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
        cfg.set_node_checkpoint_journal_mib(64);
        cfg.set_node_checkpoint_interval_sec(86400);
        return dqvn::HashTree::open(root.string(), cfg);
    }

    std::unique_ptr<dqvn::HashTree> open_store() const { return open_store_at(store_root()); }

    // A second store, and a third: each needs a root of its own, because the
    // single-writer lock of 19.1 lets one store own a root at a time.
    fs::path root_a() const { return dir_->path() / "a"; }
    fs::path root_b() const { return dir_->path() / "b"; }
    fs::path root_c() const { return dir_->path() / "c"; }
    std::unique_ptr<dqvn::HashTree> open_store_a() const { return open_store_at(root_a()); }
    std::unique_ptr<dqvn::HashTree> open_store_b() const { return open_store_at(root_b()); }
    std::unique_ptr<dqvn::HashTree> open_store_c() const { return open_store_at(root_c()); }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashTreeSyncSuite);

void
HashTreeSyncSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-hashtree-sync-");
}

void
HashTreeSyncSuite::tearDown()
{
    dir_.reset();
}

// S1 and S3, the store half: an empty store has one root to compare, no child
// below it, no summary row and nothing to stream.
void
HashTreeSyncSuite::testEmptyStore()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    CPPUNIT_ASSERT(tree->root() == tree->empty_subtree(0));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->stats().records);

    // A range of 65,536 buckets is a range of empty buckets, so the summary is
    // empty rather than a run of invisible rows (6.3).
    std::vector<dqvn::HashTree::BucketSummary> rows;
    tree->summaries(0, 0xffff, rows);
    CPPUNIT_ASSERT(rows.empty());

    // A range over buckets with no file at all: each one is the empty bucket, so
    // the visitor is never called (9.1).
    Page page;
    tree->lookup_range(0x1000, 0x101f, PageVisitor{&page});
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), page.entries.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), page.calls);

    // The compare of an empty tree against itself: the whole tree below the
    // root is the empty-subtree value, so no child is reported and the root is
    // the value at level 0 of the empty table (6.3).
    std::vector<dqvn::HashTree::ChildValue> children;
    tree->child_values(0, 0, dqvn::HashTree::kDepth, children);
    CPPUNIT_ASSERT(children.empty());
    CPPUNIT_ASSERT(tree->is_empty_subtree_value(0, tree->root()));
}

// 16.4 and 13.2: the summary rows are the node's statement about its own tree,
// so each one carries the count the metadata holds and the leaf the node table
// holds, in ascending bucket order, with the empty buckets left out.
void
HashTreeSyncSuite::testSummariesMatchTheTable()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry_in_bucket(0x2000, 0x01), outcome);
    tree->insert_or_append(entry_in_bucket(0x1000, 0x02), outcome);
    tree->insert_or_append(entry_in_bucket(0x2000, 0x03), outcome);

    std::vector<dqvn::HashTree::BucketSummary> rows;
    tree->summaries(0x1000, 0x2fff, rows);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), rows.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x1000), rows[0].bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), rows[0].count);
    CPPUNIT_ASSERT(rows[0].leaf_digest == tree->value(dqvn::HashTree::kDepth, 0x1000));
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x2000), rows[1].bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), rows[1].count);
    CPPUNIT_ASSERT(rows[1].leaf_digest == tree->value(dqvn::HashTree::kDepth, 0x2000));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), tree->bucket_meta(0x2000).entry_count);

    // The two empty buckets inside that range, 0x1500 and 0x2500, are the
    // empty-leaf value and not rows: their absence is the statement (6.3).
    CPPUNIT_ASSERT(tree->value(dqvn::HashTree::kDepth, 0x1500) == tree->empty_leaf());
    CPPUNIT_ASSERT(tree->value(dqvn::HashTree::kDepth, 0x2500) == tree->empty_leaf());

    // Both ends of a range are inclusive, so a range that ends on a non-empty
    // bucket includes it and one that starts before another picks it up.
    rows.clear();
    tree->summaries(0x0fff, 0x2000, rows);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), rows.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x1000), rows[0].bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x2000), rows[1].bucket);

    rows.clear();
    tree->summaries(0x1001, 0x1fff, rows);
    CPPUNIT_ASSERT(rows.empty());

    // Rows are appended to `out`, so a caller that collects two ranges gets
    // both, and a range with no non-empty bucket adds nothing.
    rows.clear();
    tree->summaries(0x0000, 0x0fff, rows);
    CPPUNIT_ASSERT(rows.empty());
    tree->summaries(0x1000, 0x1000, rows);
    tree->summaries(0x2000, 0x2000, rows);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), rows.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x1000), rows[0].bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x2000), rows[1].bucket);
}

// A range whose start is past its end is structurally impossible rather than
// empty, which is the store's convention for a bad request (17).  The protocol
// answers the same request with ERR_SYNC_RANGE_INVALID (13.3).
void
HashTreeSyncSuite::testReversedRangeIsRefused()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry_in_bucket(0x1000, 0x01), outcome);

    std::vector<dqvn::HashTree::BucketSummary> rows;
    bool threw = false;
    try {
        tree->summaries(0x2000, 0x1000, rows);
    } catch (const std::invalid_argument& e) {
        threw = true;
        CPPUNIT_ASSERT(std::string(e.what()).find("2000") != std::string::npos);
    }
    CPPUNIT_ASSERT_MESSAGE("a range whose start is past its end must be refused", threw);
    CPPUNIT_ASSERT(rows.empty());

    Page page;
    threw = false;
    try {
        tree->lookup_range(0x2000, 0x1000, PageVisitor{&page});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT_MESSAGE("a range whose start is past its end must be refused", threw);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), page.calls);

    // A range of one bucket is a range like any other: the two bounds may be
    // equal.
    std::vector<dqvn::Entry> one = stream_all(*tree, 0x1000, 0x1000);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), one.size());
}

// 13 and 12.2 Phase C: a fetch streams bucket by bucket and, within a bucket,
// by entry id -- not in the order the bucket file holds them, which is arrival
// order and differs between nodes.  The cursor a page leaves is only meaningful
// because that order is total and the same on both sides.
void
HashTreeSyncSuite::testRangeStreamsInFetchOrder()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    // Three entries in one bucket and one in each of two others, inserted so
    // that neither the bucket order nor the entry id order is the arrival
    // order.  The three tags here are chosen so the file's order (0x07, 0x04,
    // 0x02) is not the entry id order (0x04, 0x02, 0x07).
    tree->insert_or_append(entry_in_bucket(0x1010, 0x07), outcome);
    tree->insert_or_append(entry_in_bucket(0x1001, 0x01), outcome);
    tree->insert_or_append(entry_in_bucket(0x1010, 0x04), outcome);
    tree->insert_or_append(entry_in_bucket(0x1010, 0x02), outcome);
    tree->insert_or_append(entry_in_bucket(0x1020, 0x05), outcome);

    const std::vector<dqvn::Entry> streamed = stream_all(*tree, 0x1000, 0x102f);
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), streamed.size());
    // The stream and the store's own count of what it holds agree, which is the
    // cross-check the probe's `treeSizeRecords` rests on (13.1).
    CPPUNIT_ASSERT_EQUAL(tree->stats().records, static_cast<std::uint64_t>(streamed.size()));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), tree->stats().buckets_with_records);

    const std::uint16_t expected_buckets[5] = {0x1001, 0x1010, 0x1010, 0x1010, 0x1020};
    for (std::size_t index = 0; index < streamed.size(); ++index) {
        CPPUNIT_ASSERT_EQUAL(expected_buckets[index],
                             dqvn::HashTree::bucket_of(streamed[index].match_hash));
    }

    // Within the bucket that holds three entries, the order is by entry id.
    std::vector<dqvn::Hash256> streamed_ids;
    for (const dqvn::Entry& entry : streamed) {
        if (dqvn::HashTree::bucket_of(entry.match_hash) == 0x1010)
            streamed_ids.push_back(entry.entry_id);
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), streamed_ids.size());
    CPPUNIT_ASSERT(streamed_ids[0] < streamed_ids[1]);
    CPPUNIT_ASSERT(streamed_ids[1] < streamed_ids[2]);

    // And that order is not the file's order: the file holds them as they
    // arrived, so a walk that passed the file's lines through would fail here.
    std::vector<dqvn::Hash256> arrival = arrival_order(store_root(), 0x1010);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), arrival.size());
    std::vector<dqvn::Hash256> sorted_arrival = arrival;
    std::sort(sorted_arrival.begin(), sorted_arrival.end());
    CPPUNIT_ASSERT(sorted_arrival != arrival);
    CPPUNIT_ASSERT(streamed_ids == sorted_arrival);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), entry_line_count(store_root(), 0x1010));

    // The entries are the stored entries, not copies of the frames: the signed
    // core is the one the file holds, and the line it writes back parses to the
    // same entry id, which is what lets a receiver store what it fetched.
    for (const dqvn::Entry& entry : streamed) {
        const dqvn::Entry again = dqvn::Entry::from_line(nlohmann::json::parse(entry.to_line()));
        CPPUNIT_ASSERT(again.entry_id == entry.entry_id);
        CPPUNIT_ASSERT(again.match_hash == entry.match_hash);
    }
}

// 12.2 Phase C and DQ7: the visitor's false is a page boundary, and the cursor
// that names the last entry sent lets the next page resume with no repeat and
// no gap.
void
HashTreeSyncSuite::testRangeStopAndResume()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry_in_bucket(0x1010, 0x07), outcome);
    tree->insert_or_append(entry_in_bucket(0x1001, 0x01), outcome);
    tree->insert_or_append(entry_in_bucket(0x1010, 0x04), outcome);
    tree->insert_or_append(entry_in_bucket(0x1010, 0x02), outcome);
    tree->insert_or_append(entry_in_bucket(0x1020, 0x05), outcome);

    const std::vector<dqvn::Entry> full = stream_all(*tree, 0x1000, 0x102f);
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), full.size());

    // A responder with a budget of two entries stops the walk there.
    Page first;
    first.limit = 2;
    tree->lookup_range(0x1000, 0x102f, PageVisitor{&first});
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), first.entries.size());
    CPPUNIT_ASSERT(first.entries[0].entry_id == full[0].entry_id);
    CPPUNIT_ASSERT(first.entries[1].entry_id == full[1].entry_id);

    // The cursor names the bucket and the entry id of the last entry sent.  The
    // next page starts in that bucket and skips what was already sent, so the
    // two pages are the whole stream: no entry twice and none missing.
    Page rest;
    rest.has_after = true;
    rest.after_bucket = dqvn::HashTree::bucket_of(first.entries.back().match_hash);
    rest.after_id = first.entries.back().entry_id;
    tree->lookup_range(rest.after_bucket, 0x102f, PageVisitor{&rest});
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), rest.entries.size());
    // The resumed page re-reads the cursor's bucket, so its calls are more than
    // its entries: the entries of the cursor itself are skipped, not stopped.
    CPPUNIT_ASSERT(rest.calls >= rest.entries.size() + 1);

    std::vector<dqvn::Hash256> resumed;
    for (const dqvn::Entry& entry : first.entries)
        resumed.push_back(entry.entry_id);
    for (const dqvn::Entry& entry : rest.entries)
        resumed.push_back(entry.entry_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), resumed.size());
    for (std::size_t index = 0; index < full.size(); ++index)
        CPPUNIT_ASSERT(resumed[index] == full[index].entry_id);

    // A budget of one is a page of one rather than a stall, and the entry it
    // stops on is the same entry the full stream would send first.
    Page one;
    one.limit = 1;
    tree->lookup_range(0x1000, 0x102f, PageVisitor{&one});
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), one.entries.size());
    CPPUNIT_ASSERT(one.entries[0].entry_id == full[0].entry_id);
}

// 8.3, 9.1 and 12.2: a damaged bucket is skipped by a range read rather than
// served or allowed to stop the walk.  Its lines are not the set the table
// describes, so they are not something a peer should be given, and the repair
// is a session in the other direction.
void
HashTreeSyncSuite::testRangeSkipsADamagedBucket()
{
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry_in_bucket(0x1201, 0x01), outcome);
        tree->insert_or_append(entry_in_bucket(0x1202, 0x01), outcome);
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), tree->stats().records);

        // A line that is not an entry line: the bucket holds records the store
        // cannot read.
        append_file(bucket_path(0x1201), "not a JSON line\n");
        CPPUNIT_ASSERT(tree->lookup(hash_in_bucket(0x1201, 0x01)).damaged_bucket);

        const std::vector<dqvn::Entry> streamed = stream_all(*tree, 0x1200, 0x120f);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), streamed.size());
        CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x1202),
                             dqvn::HashTree::bucket_of(streamed[0].match_hash));

        // The damaged bucket's row is still in the table, so it is still counted
        // as a record: what the store says it holds is not the same statement as
        // what it can serve (8.3).
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), tree->stats().records);
    }

    // Reopened, the damage is found again and the bucket is still skipped: an
    // open neither repairs it nor hides it, because only a sync can (8.3, 9.1).
    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT(reopened->lookup(hash_in_bucket(0x1201, 0x01)).damaged_bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->stats().damaged_buckets);
    const std::vector<dqvn::Entry> streamed = stream_all(*reopened, 0x1200, 0x120f);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), streamed.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x1202),
                         dqvn::HashTree::bucket_of(streamed[0].match_hash));
}

// 9.1 and 19.2: a torn tail is not damage.  The bytes a crash left past the
// last LF are invisible to readers, so a range read streams the committed
// entries and leaves the fragment for the next append to cut back.
void
HashTreeSyncSuite::testRangeIgnoresATornTail()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry_in_bucket(0x1300, 0x01), outcome);
    tree->insert_or_append(entry_in_bucket(0x1300, 0x02), outcome);

    const std::uintmax_t committed = fs::file_size(bucket_path(0x1300));
    append_file(bucket_path(0x1300), "{\"hash\":\"a12f0");
    CPPUNIT_ASSERT(fs::file_size(bucket_path(0x1300)) > committed);

    const std::vector<dqvn::Entry> streamed = stream_all(*tree, 0x1300, 0x1300);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), streamed.size());
    for (const dqvn::Entry& entry : streamed)
        CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x1300),
                             dqvn::HashTree::bucket_of(entry.match_hash));

    // The bucket is healthy: a lookup of it is not damaged, and no repair was
    // counted, because there was nothing to repair (8.4 invariant 1).
    CPPUNIT_ASSERT(!tree->lookup(hash_in_bucket(0x1300, 0x01)).damaged_bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), tree->stats().repaired_tails);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), tree->stats().damaged_buckets);
}

// 12.2: the compare phase's view of one side.  The children a node reports are
// the non-empty descendants a span below it, with the values the table holds,
// and at a span that reaches the leaves they are the non-empty buckets.
void
HashTreeSyncSuite::testChildValuesAtLevels()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    // Two buckets that share a level-6 ancestor (0x1000 and 0x1010 are both
    // below the node at level 6 with index 4) and two that do not.
    tree->insert_or_append(entry_in_bucket(0x1000, 0x01), outcome);
    tree->insert_or_append(entry_in_bucket(0x1010, 0x02), outcome);
    tree->insert_or_append(entry_in_bucket(0x8000, 0x03), outcome);
    tree->insert_or_append(entry_in_bucket(0xf000, 0x04), outcome);

    // A span that reaches the leaves reports one child per non-empty bucket.
    std::vector<dqvn::HashTree::ChildValue> children;
    tree->child_values(0, 0, dqvn::HashTree::kDepth, children);
    CPPUNIT_ASSERT_EQUAL(std::size_t(4), children.size());
    const std::uint16_t expected[4] = {0x1000, 0x1010, 0x8000, 0xf000};
    for (std::size_t index = 0; index < children.size(); ++index) {
        CPPUNIT_ASSERT_EQUAL(expected[index], children[index].index);
        CPPUNIT_ASSERT(children[index].value == tree->value(dqvn::HashTree::kDepth,
                                                            children[index].index));
    }

    // A span of six reports one child per non-empty subtree, so the two buckets
    // under index 4 are one child: the index is the subtree's position, and the
    // empty subtrees between the non-empty ones are not reported at all.
    children.clear();
    tree->child_values(0, 0, 6, children);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), children.size());
    const std::uint16_t expected_level_six[3] = {4, 32, 60};
    for (std::size_t index = 0; index < children.size(); ++index) {
        CPPUNIT_ASSERT_EQUAL(expected_level_six[index], children[index].index);
        CPPUNIT_ASSERT(children[index].value == tree->value(6, children[index].index));
    }
    // The child that covers two buckets is their common ancestor's value, which
    // is neither bucket's leaf.
    CPPUNIT_ASSERT(children[0].value != tree->value(dqvn::HashTree::kDepth, 0x1000));
    CPPUNIT_ASSERT(children[0].value != tree->value(dqvn::HashTree::kDepth, 0x1010));

    // A subtree with nothing in it reports nothing, and a node with a single
    // non-empty descendant reports that one.
    children.clear();
    tree->child_values(6, 0, 6, children);
    CPPUNIT_ASSERT(children.empty());

    children.clear();
    tree->child_values(6, 4, 6, children);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), children.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0), children[0].index);  // bucket 0x1000
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(1), children[1].index);  // bucket 0x1010
    CPPUNIT_ASSERT(children[0].value == tree->value(12, 256));
    CPPUNIT_ASSERT(children[1].value == tree->value(12, 257));

    // A span of zero reports the node itself as index 0, which is the smallest
    // compare a session can run (12.2's floor for a store below one bucket).
    children.clear();
    tree->child_values(0, 0, 0, children);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), children.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0), children[0].index);
    CPPUNIT_ASSERT(children[0].value == tree->root());

    children.clear();
    tree->child_values(dqvn::HashTree::kDepth, 0x1000, 0, children);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), children.size());
    CPPUNIT_ASSERT(children[0].value == tree->value(dqvn::HashTree::kDepth, 0x1000));

    // A bucket with no entries has the empty-leaf value, which is not reported.
    children.clear();
    tree->child_values(dqvn::HashTree::kDepth, 0x1400, 0, children);
    CPPUNIT_ASSERT(children.empty());
}

// 13.1: the span is bounded by the depth, and a node's position is bounded by
// its level.  Asking for either outside the tree is a request the store refuses
// rather than one it answers with a wrong subtree.
void
HashTreeSyncSuite::testChildValuesRejectsImpossibleRequests()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry_in_bucket(0x1000, 0x01), outcome);
    std::vector<dqvn::HashTree::ChildValue> children;

    bool threw = false;
    try {
        tree->child_values(dqvn::HashTree::kDepth + 1, 0, 0, children);
    } catch (const std::out_of_range&) {
        threw = true;
    }
    CPPUNIT_ASSERT_MESSAGE("a level past the depth must be refused", threw);

    threw = false;
    try {
        tree->child_values(1, 0, dqvn::HashTree::kDepth, children);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT_MESSAGE("a span that reaches past the leaves must be refused", threw);

    threw = false;
    try {
        tree->child_values(4, 16, 0, children);
    } catch (const std::out_of_range&) {
        threw = true;
    }
    CPPUNIT_ASSERT_MESSAGE("a position outside its level must be refused", threw);
    CPPUNIT_ASSERT(children.empty());

    // The whole tree is a legal request, and so is the deepest node's own
    // position.
    tree->child_values(0, 0, dqvn::HashTree::kDepth, children);
    CPPUNIT_ASSERT(!children.empty());

    threw = false;
    try {
        tree->is_empty_subtree_value(dqvn::HashTree::kDepth + 1, tree->root());
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    CPPUNIT_ASSERT_MESSAGE("a level past the depth has no default value", threw);
}

// 6.3: an empty subtree is a value, and the value is bound to its level, which
// is what keeps an all-empty subtree from being presented at another depth.
void
HashTreeSyncSuite::testDefaultValueIsLevelBound()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry_in_bucket(0x1000, 0x01), outcome);

    for (unsigned level = 0; level <= dqvn::HashTree::kDepth; ++level)
        CPPUNIT_ASSERT(tree->is_empty_subtree_value(level, tree->empty_subtree(level)));

    // A bucket that holds an entry is not the default at the leaf level, and one
    // that holds nothing is.
    CPPUNIT_ASSERT(!tree->is_empty_subtree_value(dqvn::HashTree::kDepth,
                                                tree->value(dqvn::HashTree::kDepth, 0x1000)));
    CPPUNIT_ASSERT(tree->is_empty_subtree_value(dqvn::HashTree::kDepth,
                                                tree->value(dqvn::HashTree::kDepth, 0x1001)));

    // The binding: the empty-leaf constant is the default at the leaves only,
    // and a shallow subtree's default is not a deeper level's.
    CPPUNIT_ASSERT(!tree->is_empty_subtree_value(dqvn::HashTree::kDepth - 1, tree->empty_leaf()));
    CPPUNIT_ASSERT(!tree->is_empty_subtree_value(3, tree->empty_subtree(4)));
    CPPUNIT_ASSERT(!tree->is_empty_subtree_value(4, tree->empty_subtree(3)));

    // The populated path's ancestors are not the default at their levels, which
    // is what makes an index a compare descends into one the peer holds.
    CPPUNIT_ASSERT(!tree->is_empty_subtree_value(0, tree->root()));
    CPPUNIT_ASSERT(!tree->is_empty_subtree_value(6, tree->value(6, 4)));
}

// S1 and S8, the store half: two stores holding the same entries agree at the
// root and below it, whatever order the entries arrived in.  An agreeing pair
// costs one probe of the root's children and no descent, which is what makes a
// session between in-sync nodes cheap.
void
HashTreeSyncSuite::testCompareFindsNoDifference()
{
    const std::uint16_t buckets[8] = {0x0100, 0x1234, 0x4000, 0x5555,
                                      0x8000, 0xabcd, 0xc000, 0xf000};
    std::unique_ptr<dqvn::HashTree> a = open_store_a();
    std::unique_ptr<dqvn::HashTree> b = open_store_b();
    dqvn::HashTree::InsertOutcome outcome;
    for (std::size_t index = 0; index < 8; ++index)
        a->insert_or_append(entry_in_bucket(buckets[index],
                                            static_cast<std::uint8_t>(index + 1)),
                            outcome);

    // The same eight entries into b, in the opposite order and as one batch.
    std::vector<dqvn::Entry> batch;
    for (std::size_t index = 8; index > 0; --index) {
        batch.push_back(entry_in_bucket(buckets[index - 1],
                                        static_cast<std::uint8_t>(index)));
    }
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    b->insert_batch(batch, outcomes);

    CPPUNIT_ASSERT(a->root() == b->root());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(8), a->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(8), b->stats().records);

    const CompareResult diff = compare_stores(*a, *b);
    CPPUNIT_ASSERT(diff.buckets.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), diff.nodes_visited);
}

// S2, the store half: a difference in one bucket is found by descending the
// subtrees that hold it and no others, and the two stores converge once each
// side has fetched that bucket.
void
HashTreeSyncSuite::testCompareLocalizesOneDifference()
{
    const std::uint16_t buckets[8] = {0x0100, 0x1234, 0x4000, 0x5555,
                                      0x8000, 0xabcd, 0xc000, 0xf000};
    std::unique_ptr<dqvn::HashTree> a = open_store_a();
    std::unique_ptr<dqvn::HashTree> b = open_store_b();
    dqvn::HashTree::InsertOutcome outcome;
    for (std::size_t index = 0; index < 8; ++index) {
        const std::uint8_t tag = static_cast<std::uint8_t>(index + 1);
        a->insert_or_append(entry_in_bucket(buckets[index], tag), outcome);
        // b holds a different entry in exactly one of the eight buckets.
        b->insert_or_append(entry_in_bucket(buckets[index],
                                            static_cast<std::uint8_t>(buckets[index] == 0x8000
                                                                          ? tag + 0x40 : tag)),
                            outcome);
    }

    const CompareResult diff = compare_stores(*a, *b);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), diff.buckets.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x8000), diff.buckets[0]);

    // Localized: the descent asked about one node per level rather than walking
    // the other seven buckets, which is the bounded comparison of 12.2 and the
    // reason the store is spread out here.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(8), a->stats().buckets_with_records);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), diff.nodes_visited);

    // The bucket that differs is the one a fetch is asked for, and one round
    // leaves the two stores equal: a holds what b had and b holds what a had.
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sync_round(*a, *b));
    CPPUNIT_ASSERT(a->root() == b->root());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(9), a->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(9), b->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), sync_round(*a, *b));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), sync_round(*b, *a));
}

// S3, the store half: an empty peer is told every non-empty bucket and acquires
// all of them, which is what a joining node does.
void
HashTreeSyncSuite::testCompareOfAnEmptyPeer()
{
    std::unique_ptr<dqvn::HashTree> a = open_store_a();
    std::unique_ptr<dqvn::HashTree> b = open_store_b();
    dqvn::HashTree::InsertOutcome outcome;
    a->insert_or_append(entry_in_bucket(0x0400, 0x01), outcome);
    a->insert_or_append(entry_in_bucket(0x0400, 0x02), outcome);
    a->insert_or_append(entry_in_bucket(0xbeef, 0x03), outcome);

    const CompareResult diff = compare_stores(*a, *b);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), diff.buckets.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0400), diff.buckets[0]);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0xbeef), diff.buckets[1]);
    // The descent visits one node per level and, at each level, the children
    // that hold something rather than every child of the tree.
    CPPUNIT_ASSERT(diff.nodes_visited <= 3 + diff.buckets.size());

    converge(*a, *b);
    CPPUNIT_ASSERT(a->root() == b->root());
    CPPUNIT_ASSERT_EQUAL(a->stats().records, b->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), b->stats().records);
}

// S4 and S8: two stores that were apart each hold records the other never saw,
// including in a bucket they share, and one session in each direction leaves
// them at the root of a store that always held everything.
void
HashTreeSyncSuite::testConvergeBothWaysToOneRoot()
{
    std::unique_ptr<dqvn::HashTree> a = open_store_a();
    std::unique_ptr<dqvn::HashTree> b = open_store_b();
    std::unique_ptr<dqvn::HashTree> c = open_store_c();
    dqvn::HashTree::InsertOutcome outcome;
    a->insert_or_append(entry_in_bucket(0x2000, 0x01), outcome);
    a->insert_or_append(entry_in_bucket(0x3000, 0x02), outcome);
    a->insert_or_append(entry_in_bucket(0x9000, 0x03), outcome);
    b->insert_or_append(entry_in_bucket(0x3000, 0x04), outcome);  // the shared bucket
    b->insert_or_append(entry_in_bucket(0xa000, 0x05), outcome);
    CPPUNIT_ASSERT(a->root() != b->root());

    // c holds the union, inserted in a third order, so the root the two reach
    // can be compared with a root that never saw a partial set.
    const std::uint16_t union_buckets[4] = {0x2000, 0x3000, 0x9000, 0xa000};
    c->insert_or_append(entry_in_bucket(0x3000, 0x04), outcome);
    c->insert_or_append(entry_in_bucket(0xa000, 0x05), outcome);
    for (std::size_t index = 0; index < 3; ++index)
        c->insert_or_append(entry_in_bucket(union_buckets[index],
                                            static_cast<std::uint8_t>(index + 1)),
                            outcome);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(5), c->stats().records);

    converge(*a, *b);
    CPPUNIT_ASSERT(a->root() == b->root());
    // The converged state is the same set whichever direction the session ran,
    // and it is the set c always held: the tree is a grow-only set inside one
    // cutoff, so two nodes that exchange records reach one root (12.1).
    CPPUNIT_ASSERT(a->root() == c->root());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(5), a->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(5), b->stats().records);
    // The bucket they shared now holds both records on both sides.
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), entry_line_count(root_a(), 0x3000));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), entry_line_count(root_b(), 0x3000));
}

// S16: the stored copy of an entry id is the one with the greatest signed
// `issuedAt`, so a peer's older copy adds nothing and its later copy replaces
// the line -- and the node keeps its own receipt time either way (6.1, 7.2,
// 9.4, 13.2).
void
HashTreeSyncSuite::testMergeByTimeRegister()
{
    std::unique_ptr<dqvn::HashTree> a = open_store_a();
    std::unique_ptr<dqvn::HashTree> b = open_store_b();
    const dqvn::Hash256 hash = hash_in_bucket(0x0a0b, 0x01);
    const dqvn::Hash256 keypart = value_with_tag(0x40, 0x01);
    const dqvn::Hash256 fingerprint = value_with_tag(0x20, 0x01);
    const dqvn::PayloadSignature signature = signature_with_tag(0x60);
    const dqvn::Entry first = make_entry(hash, keypart, fingerprint, signature, 0, kIssuedAt,
                                         "msg-1");
    const dqvn::Entry later = make_entry(hash, keypart, fingerprint, signature, 0,
                                         kIssuedAt + 60, "msg-2");

    // The two framings are one entry: the header's `issuedAt` and `msgId` are
    // not inputs of the entry id (6.1), which is what keeps a reframing from
    // becoming a second record.
    CPPUNIT_ASSERT(first.entry_id == later.entry_id);
    CPPUNIT_ASSERT(first.stored_issued_at() != later.stored_issued_at());

    dqvn::HashTree::InsertOutcome outcome;
    a->insert_or_append(first, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    b->insert_or_append(later, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);

    const dqvn::Entry stored_in_a = a->lookup(hash).entries[0];
    CPPUNIT_ASSERT_EQUAL(kIssuedAt, stored_in_a.stored_issued_at());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), entry_line_count(root_a(), 0x0a0b));
    const dqvn::Hash256 leaf_in_a = a->value(dqvn::HashTree::kDepth, 0x0a0b);
    const dqvn::Hash256 root_before = a->root();

    // b fetches a's copy, which is the older one: it is a duplicate and the
    // stored copy comes back, which is the ack path DQ2 gives a client too.  The
    // leaf and the file do not move.
    const dqvn::Hash256 leaf_in_b = b->value(dqvn::HashTree::kDepth, 0x0a0b);
    const std::vector<dqvn::Entry> from_a = fetch_bucket(*a, 0x0a0b);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), from_a.size());
    std::vector<dqvn::HashTree::InsertOutcome> outcomes = insert_entries(*b, from_a);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcomes[0].kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), outcomes[0].duplicates.size());
    CPPUNIT_ASSERT_EQUAL(kIssuedAt + 60, outcomes[0].duplicates[0].stored_issued_at());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), entry_line_count(root_b(), 0x0a0b));
    CPPUNIT_ASSERT(leaf_in_b == b->value(dqvn::HashTree::kDepth, 0x0a0b));

    // a fetches b's copy, which is the later one: the stored copy is replaced,
    // one line remains, the leaf and the root move, and the receipt time a
    // recorded when it first held the id does not (7.2).
    const std::vector<dqvn::Entry> from_b = fetch_bucket(*b, 0x0a0b);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), from_b.size());
    outcomes = insert_entries(*a, from_b);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kUpdated, outcomes[0].kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), entry_line_count(root_a(), 0x0a0b));
    const dqvn::Entry replaced = a->lookup(hash).entries[0];
    CPPUNIT_ASSERT_EQUAL(kIssuedAt + 60, replaced.stored_issued_at());
    CPPUNIT_ASSERT_EQUAL(stored_in_a.submitted, replaced.submitted);
    CPPUNIT_ASSERT(a->value(dqvn::HashTree::kDepth, 0x0a0b) != leaf_in_a);
    CPPUNIT_ASSERT(a->root() != root_before);
    CPPUNIT_ASSERT(a->root() == b->root());

    // And the merge is idempotent: the same copies again change nothing.
    insert_entries(*a, from_b);
    insert_entries(*b, from_a);
    CPPUNIT_ASSERT(a->root() == b->root());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), entry_line_count(root_a(), 0x0a0b));
}

// 7.2 and 13.2: `submitted` is the receiving node's own receipt time and never
// the sender's.  A fetched line carries the sender's value, and a receiver
// writes its own whatever it was handed.
void
HashTreeSyncSuite::testFetchOverwritesTheSendersReceiptTime()
{
    std::unique_ptr<dqvn::HashTree> a = open_store_a();
    std::unique_ptr<dqvn::HashTree> b = open_store_b();
    const dqvn::Hash256 hash = hash_in_bucket(0x0c0d, 0x01);
    dqvn::HashTree::InsertOutcome outcome;
    a->insert_or_append(entry_in_bucket(0x0c0d, 0x01), outcome);
    const dqvn::Entry stored_in_a = a->lookup(hash).entries[0];

    // What a responder serves carries its own receipt time, which is advisory
    // to the receiver.
    const std::vector<dqvn::Entry> from_a = fetch_bucket(*a, 0x0c0d);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), from_a.size());
    CPPUNIT_ASSERT_EQUAL(stored_in_a.submitted, from_a[0].submitted);

    // A caller that fills the field in is ignored: the store sets it from its
    // own clock, so the two nodes do not end up claiming the same receipt time.
    dqvn::Entry forged = from_a[0];
    forged.submitted = 12345;
    const std::uint64_t before = static_cast<std::uint64_t>(dqvn::now());
    b->insert_or_append(forged, outcome);
    const std::uint64_t after = static_cast<std::uint64_t>(dqvn::now());
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);

    const dqvn::Entry stored_in_b = b->lookup(hash).entries[0];
    CPPUNIT_ASSERT(stored_in_b.submitted != 12345);
    CPPUNIT_ASSERT(stored_in_b.submitted >= before);
    CPPUNIT_ASSERT(stored_in_b.submitted <= after);
    // The line on disk carries the same value the store reported, so a later
    // re-read and a later sync serve that time rather than the sender's.
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), entry_line_count(root_b(), 0x0c0d));
    const nlohmann::json line = nlohmann::json::parse(bucket_lines(root_b(), 0x0c0d)[1]);
    CPPUNIT_ASSERT_EQUAL(stored_in_b.submitted, line.at("submitted").get<std::uint64_t>());
    const std::vector<dqvn::Entry> from_b = fetch_bucket(*b, 0x0c0d);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), from_b.size());
    CPPUNIT_ASSERT_EQUAL(stored_in_b.submitted, from_b[0].submitted);
}

// 12.2: the local `(matchHash, revision, fingerprint)` NACK is the submission
// handler's rule and is deliberately not applied on the sync path, so a record
// a peer holds with the same revision but a different id is stored rather than
// refused.
void
HashTreeSyncSuite::testSyncStoresTwoFramingsOfOneRevision()
{
    std::unique_ptr<dqvn::HashTree> a = open_store_a();
    std::unique_ptr<dqvn::HashTree> b = open_store_b();
    const dqvn::Hash256 hash = hash_in_bucket(0x0e0f, 0x01);
    const dqvn::Hash256 fingerprint = value_with_tag(0x20, 0x01);
    const dqvn::PayloadSignature signature = signature_with_tag(0x60);
    // Two entries for one match hash under one revision and one fingerprint: the
    // keyparts differ, so the ids differ, which is the same shape as the two
    // sides of a QSO.
    dqvn::HashTree::InsertOutcome outcome;
    a->insert_or_append(make_entry(hash, value_with_tag(0x40, 0x01), fingerprint, signature, 0,
                                   kIssuedAt, "msg-1"),
                        outcome);
    a->insert_or_append(make_entry(hash, value_with_tag(0x40, 0x02), fingerprint, signature, 0,
                                   kIssuedAt, "msg-2"),
                        outcome);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), a->stats().records);

    const std::vector<dqvn::Entry> from_a = fetch_bucket(*a, 0x0e0f);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), from_a.size());
    const std::vector<dqvn::HashTree::InsertOutcome> outcomes = insert_entries(*b, from_a);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcomes[0].kind);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kAppendedHash, outcomes[1].kind);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), b->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), entry_line_count(root_b(), 0x0e0f));
    CPPUNIT_ASSERT(a->root() == b->root());
}
