// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the shard movement of dqvn::HashTree (lib/src/HashTree.cpp;
// docs/hash-storage.md sections 6.5, 14, 15 and 21.6): the subtree a store
// serves, the move between depths, the export of one shard to a fresh root and
// the merge of another root's records into this one.  Cases D1 to D10 of the
// document's test plan (21.6) are here at the store level; their node half --
// the vote that decides a split, the discovery that advertises the shard, the
// donation pass between two running nodes and the driver that syncs a new shard
// -- is Release 2.0 work on top of T32/T33, and the store-level form of each is
// the one this file can assert without a network.
//
// Every case builds its expectation from the parent's own table or from the
// files on disk rather than from what the test remembers: a shard root is
// checked against the parent's child value, an export's files against the
// source's bytes, a join against a store that always held both halves, and a
// prepared subset against a sync that has to complete it.  That is what makes
// the cases assertions about the store instead of about the test's arithmetic.
//
// The entries are the same synthetic but structurally exact submissions the
// sibling suites use, and every store lives under its own dqvn_test::TempDir
// with a root of its own, because the single-writer lock of 19.1 lets one store
// own a root at a time.  The checkpoint cadence is pushed far out of the way, so
// only the checkpoints a shard move, an export and an import take by design are
// written.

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

#include <boost/crc.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

// A time that is fixed rather than "now", so a case can say what a stored
// `issuedAt` must be.
const std::uint64_t kIssuedAt = 1765000000;

// The shards the cases below split at: the two halves of the whole tree and two
// of its quarters.
const dqvn::HashTree::ShardMask kWholeTree{0x0000, 0x0000};
const dqvn::HashTree::ShardMask kLowHalf{0x8000, 0x0000};
const dqvn::HashTree::ShardMask kHighHalf{0x8000, 0x8000};
const dqvn::HashTree::ShardMask kFirstQuarter{0xc000, 0x0000};
const dqvn::HashTree::ShardMask kSecondQuarter{0xc000, 0x4000};
const dqvn::HashTree::ShardMask kLastQuarter{0xc000, 0xc000};

// The buckets the two halves of the test store hold.  The low half's are all
// below 0x8000 and the high half's all at or above it, so which half a record is
// in is a fact about its match hash, and the tag `t` a case gives an entry is
// the same on both sides of a split: an entry inserted into a half is the entry
// the parent holds, not a copy of it.
const std::uint16_t kLowBuckets[3] = {0x0400, 0x1000, 0x7ffe};
const std::uint16_t kHighBuckets[3] = {0x8000, 0xa100, 0xffff};

std::uint8_t
half_tag(bool high, std::size_t index)
{
    return static_cast<std::uint8_t>(index + (high ? 0x11 : 1));
}

// --- the synthetic submission, as the sibling suites build it ---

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
    core["payload"] =
        dqvn::Base64::encode_std_padded(std::vector<std::uint8_t>(text.begin(), text.end()));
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

// --- the file, for the checks that read what a store wrote ---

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

std::size_t
entry_line_count(const fs::path& store_root, std::uint16_t bucket)
{
    const std::vector<std::string> lines = bucket_lines(store_root, bucket);
    return lines.empty() ? 0 : lines.size() - 1;  // line 0 is the header (7.1)
}

bool
bucket_file_exists(const fs::path& store_root, std::uint16_t bucket)
{
    std::error_code ec;
    return fs::exists(dqvn::HashTree::bucket_file_path(store_root.string(), bucket), ec);
}

std::uint64_t
bucket_file_bytes(const fs::path& store_root, std::uint16_t bucket)
{
    std::error_code ec;
    return static_cast<std::uint64_t>(
        fs::file_size(dqvn::HashTree::bucket_file_path(store_root.string(), bucket), ec));
}

// The bucket a path under `buckets/` names, or false when the path is not the
// four-nibble layout of 7.
bool
bucket_from_relative_path(const fs::path& relative, std::uint16_t& bucket)
{
    const std::string text = relative.generic_string();
    if (text.size() != 12 || text[1] != '/' || text[3] != '/' || text[5] != '/' ||
        text.compare(7, 5, ".dqvn") != 0) {
        return false;
    }
    std::uint16_t value = 0;
    const std::size_t positions[4] = {0, 2, 4, 6};
    for (std::size_t position : positions) {
        const char digit = text[position];
        std::uint16_t nibble = 0;
        if (digit >= '0' && digit <= '9')
            nibble = static_cast<std::uint16_t>(digit - '0');
        else if (digit >= 'a' && digit <= 'f')
            nibble = static_cast<std::uint16_t>(digit - 'a' + 10);
        else
            return false;
        value = static_cast<std::uint16_t>((value << 4) | nibble);
    }
    bucket = value;
    return true;
}

// Every bucket a store root holds a file for, in ascending order: what a split
// partitions and a copy has to reproduce, read from the directory rather than
// from the store, so a case does not assert what the store says about itself.
std::vector<std::uint16_t>
bucket_files_in(const fs::path& store_root)
{
    std::vector<std::uint16_t> buckets;
    const fs::path dir = store_root / "buckets";
    std::error_code ec;
    if (!fs::is_directory(dir, ec))
        return buckets;

    fs::recursive_directory_iterator item(dir, ec);
    const fs::recursive_directory_iterator end;
    for (; item != end; item.increment(ec)) {
        if (ec)
            break;
        std::error_code entry_error;
        if (!item->is_regular_file(entry_error))
            continue;
        std::uint16_t bucket = 0;
        const fs::path relative = fs::relative(item->path(), dir, entry_error);
        if (entry_error || !bucket_from_relative_path(relative, bucket))
            continue;
        buckets.push_back(bucket);
    }
    std::sort(buckets.begin(), buckets.end());
    buckets.erase(std::unique(buckets.begin(), buckets.end()), buckets.end());
    return buckets;
}

// The four hex digits a bucket id is spelled with in a path and in a bucket
// header (7.1).
std::string
bucket_hex_text(std::uint16_t bucket)
{
    static const char kDigits[] = "0123456789abcdef";
    std::string text;
    text.push_back(kDigits[(bucket >> 12) & 0x0f]);
    text.push_back(kDigits[(bucket >> 8) & 0x0f]);
    text.push_back(kDigits[(bucket >> 4) & 0x0f]);
    text.push_back(kDigits[bucket & 0x0f]);
    return text;
}

// --- a checkpoint read field by field, for the layout case ---

// Replace a file's bytes, for the cases that hand the store a broken checkpoint.
void
write_file(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

// CRC32C (Castagnoli) over the bytes before the trailing checksum of a
// checkpoint, so a case can rewrite a field and keep the file readable up to the
// check it means to exercise (8.2).
std::uint32_t
crc32c(const std::string& text)
{
    boost::crc_optimal<32, 0x1EDC6F41, 0xFFFFFFFF, 0xFFFFFFFF, true, true> crc;
    crc.process_bytes(text.data(), text.size());
    return static_cast<std::uint32_t>(crc.checksum());
}

// The offset-checked setters of a field in a checkpoint the test assembles: an
// offset past the text is a mismatch between the test's arithmetic and the
// layout of 8.2, so it fails here rather than writing past the string.
void
put_be16(std::string& text, std::size_t offset, std::uint16_t value)
{
    if (offset + 2 > text.size()) {
        throw std::out_of_range("put_be16: offset " + std::to_string(offset) + " is past the " +
                                std::to_string(text.size()) + "-byte text");
    }
    text[offset] = static_cast<char>((value >> 8) & 0xff);
    text[offset + 1] = static_cast<char>(value & 0xff);
}

void
put_be32(std::string& text, std::size_t offset, std::uint32_t value)
{
    if (offset + 4 > text.size()) {
        throw std::out_of_range("put_be32: offset " + std::to_string(offset) + " is past the " +
                                std::to_string(text.size()) + "-byte text");
    }
    for (std::size_t i = 0; i < 4; ++i)
        text[offset + i] = static_cast<char>((value >> (8 * (3 - i))) & 0xff);
}

std::uint16_t
get_be16(const std::string& text, std::size_t offset)
{
    return static_cast<std::uint16_t>((static_cast<std::uint8_t>(text[offset]) << 8) |
                                      static_cast<std::uint8_t>(text[offset + 1]));
}

std::uint32_t
get_be32(const std::string& text, std::size_t offset)
{
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i)
        value = (value << 8) | static_cast<std::uint8_t>(text[offset + i]);
    return value;
}

std::uint64_t
get_be64(const std::string& text, std::size_t offset)
{
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i)
        value = (value << 8) | static_cast<std::uint8_t>(text[offset + i]);
    return value;
}

dqvn::Hash256
get_hash(const std::string& text, std::size_t offset)
{
    return dqvn::Hash256::from_bytes(std::vector<std::uint8_t>(
        text.begin() + static_cast<std::ptrdiff_t>(offset),
        text.begin() + static_cast<std::ptrdiff_t>(offset) + dqvn::Hash256::kSize));
}

// --- the two halves of a sync session, as 12.2 describes them ---

// A visitor that keeps every entry a range read hands it.  It owns the vector it
// fills, because the store copies the visitor into the std::function it takes.
struct CollectVisitor
{
    std::vector<dqvn::Entry>* entries = nullptr;

    bool operator()(const dqvn::Entry& entry)
    {
        entries->push_back(entry);
        return true;
    }
};

// A visitor that takes nothing: for the ranges a case expects to be refused.
struct IgnoreVisitor
{
    bool operator()(const dqvn::Entry&) { return true; }
};

std::vector<dqvn::Entry>
stream_all(const dqvn::HashTree& tree, std::uint16_t bucket_start, std::uint16_t bucket_end)
{
    std::vector<dqvn::Entry> entries;
    CollectVisitor visitor{&entries};
    tree.lookup_range(bucket_start, bucket_end, visitor);
    return entries;
}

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

// The compare phase of 12.2 at the store level, from the node at (`level`,
// `pos`): descend one span at a time, following the children whose values
// differ, until the leaves are reached.  What comes back is the set of buckets
// the two stores disagree about and the number of nodes the descent asked
// about, which is what makes "proportional to the differing subtrees" an
// assertion a case can make.  Both stores must serve the subtree the descent
// starts in: a sharded store's own root level is the shallowest it can answer
// for (6.5), which is why a compare between stores of different depths starts at
// the deeper one's root.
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
compare_at(const dqvn::HashTree& a,
           const dqvn::HashTree& b,
           unsigned level,
           std::uint32_t pos)
{
    CompareResult result;
    std::vector<std::pair<unsigned, std::uint32_t>> pending;
    pending.emplace_back(level, pos);
    while (!pending.empty()) {
        const unsigned node_level = pending.back().first;
        const std::uint32_t node_pos = pending.back().second;
        pending.pop_back();

        const unsigned span = span_at(node_level);
        std::vector<dqvn::HashTree::ChildValue> left;
        std::vector<dqvn::HashTree::ChildValue> right;
        a.child_values(node_level, node_pos, span, left);
        b.child_values(node_level, node_pos, span, right);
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
            const unsigned child_level = node_level + span;
            const std::uint32_t child_pos = static_cast<std::uint32_t>((node_pos << span) + index);
            if (child_level == dqvn::HashTree::kDepth)
                result.buckets.push_back(static_cast<std::uint16_t>(child_pos));
            else
                pending.emplace_back(child_level, child_pos);
        }
    }
    std::sort(result.buckets.begin(), result.buckets.end());
    return result;
}

// One sync round in the subtree at (`level`, `pos`): the compare, then each
// side's fetch of the buckets that differ.  Both sides offer every entry they
// hold in such a bucket and merge what they receive, which is Phase C run in
// both directions (12.2).  Returns the number of differing buckets, which is
// zero once the two agree.
std::size_t
sync_round_at(dqvn::HashTree& a,
              dqvn::HashTree& b,
              unsigned level,
              std::uint32_t pos)
{
    const CompareResult diff = compare_at(a, b, level, pos);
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
converge_at(dqvn::HashTree& a,
            dqvn::HashTree& b,
            unsigned level,
            std::uint32_t pos)
{
    for (int round = 0; round < 8; ++round) {
        if (sync_round_at(a, b, level, pos) == 0)
            return;
    }
    CPPUNIT_FAIL("two stores did not converge in eight sync rounds");
}

} // namespace

class HashTreeShardSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashTreeShardSuite);
    CPPUNIT_TEST(testShardMaskArithmetic);
    CPPUNIT_TEST(testSplitPartitionsTheParent);
    CPPUNIT_TEST(testSplitRootDepthMatchesTheParentsChild);
    CPPUNIT_TEST(testExportCopiesBucketFilesByteForByte);
    CPPUNIT_TEST(testExportedCheckpointNamesTheShard);
    CPPUNIT_TEST(testSplitThenSyncConverges);
    CPPUNIT_TEST(testJoinEqualsAStoreThatAlwaysHeldBoth);
    CPPUNIT_TEST(testJoinThenSyncFillsTheGap);
    CPPUNIT_TEST(testWrongShardSubmissionIsRefused);
    CPPUNIT_TEST(testInterruptedExportIsCompletedBySync);
    CPPUNIT_TEST(testReadinessReportMatchesTheHalves);
    CPPUNIT_TEST(testTheDeepestShardIsOneBucket);
    CPPUNIT_TEST(testSplitAndJoinAreIdempotent);
    CPPUNIT_TEST(testShardSurvivesARestart);
    CPPUNIT_TEST(testMoveRefusesToLeaveRecordsBehind);
    CPPUNIT_TEST(testReadsAreRestrictedToTheShard);
    CPPUNIT_TEST(testDonationPassServesTheGivenAwayHalf);
    CPPUNIT_TEST(testImportAdoptsTheSourceShard);
    CPPUNIT_TEST(testImportMergesAndIsIdempotent);
    CPPUNIT_TEST(testImportRefusesWhatItCannotServe);
    CPPUNIT_TEST(testExportRefusesBadDestinations);
    CPPUNIT_TEST(testReconcileLeavesAStrayBucketAlone);
    CPPUNIT_TEST(testABadShardCheckpointIsRebuilt);
    CPPUNIT_TEST(testWholeTreeIsWrittenInTheOneLayout);
    CPPUNIT_TEST(testACheckpointOfAnotherVersionIsRebuilt);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testShardMaskArithmetic();
    void testSplitPartitionsTheParent();
    void testSplitRootDepthMatchesTheParentsChild();
    void testExportCopiesBucketFilesByteForByte();
    void testExportedCheckpointNamesTheShard();
    void testSplitThenSyncConverges();
    void testJoinEqualsAStoreThatAlwaysHeldBoth();
    void testJoinThenSyncFillsTheGap();
    void testWrongShardSubmissionIsRefused();
    void testInterruptedExportIsCompletedBySync();
    void testReadinessReportMatchesTheHalves();
    void testTheDeepestShardIsOneBucket();
    void testSplitAndJoinAreIdempotent();
    void testShardSurvivesARestart();
    void testMoveRefusesToLeaveRecordsBehind();
    void testReadsAreRestrictedToTheShard();
    void testDonationPassServesTheGivenAwayHalf();
    void testImportAdoptsTheSourceShard();
    void testImportMergesAndIsIdempotent();
    void testImportRefusesWhatItCannotServe();
    void testExportRefusesBadDestinations();
    void testReconcileLeavesAStrayBucketAlone();
    void testABadShardCheckpointIsRebuilt();
    void testWholeTreeIsWrittenInTheOneLayout();
    void testACheckpointOfAnotherVersionIsRebuilt();

private:
    // The roots a case uses: `parent` holds both halves, every other named root
    // is a store or an export destination of its own.
    fs::path root(const char* name) const { return dir_->path() / name; }

    // A store under its own root.  The checkpoint budget is far above what a
    // case commits and the interval is a day, so the only checkpoints are the
    // ones a shard move, an export and an import take by design.
    std::unique_ptr<dqvn::HashTree> open_store_at(const fs::path& store_root) const
    {
        dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
        cfg.set_node_checkpoint_journal_mib(64);
        cfg.set_node_checkpoint_interval_sec(86400);
        return dqvn::HashTree::open(store_root.string(), cfg);
    }

    // The store that holds every record of both halves: the parent of a split
    // and the oracle a join is checked against (D1, D5).
    std::unique_ptr<dqvn::HashTree> open_parent_with_both_halves() const
    {
        std::unique_ptr<dqvn::HashTree> parent = open_store_at(root("parent"));
        dqvn::HashTree::InsertOutcome outcome;
        for (std::size_t index = 0; index < 3; ++index)
            parent->insert_or_append(entry_in_bucket(kLowBuckets[index], half_tag(false, index)),
                                     outcome);
        for (std::size_t index = 0; index < 3; ++index)
            parent->insert_or_append(entry_in_bucket(kHighBuckets[index], half_tag(true, index)),
                                     outcome);
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), parent->stats().records);
        return parent;
    }

    // One half's records in a store that serves the whole tree: what a node that
    // saw only its own half holds before it is moved to that half (14.2 step 2).
    // The entries are the parent's own, so the two agree on every leaf.
    std::unique_ptr<dqvn::HashTree> open_store_with_half(const fs::path& store_root,
                                                        bool high) const
    {
        std::unique_ptr<dqvn::HashTree> store = open_store_at(store_root);
        dqvn::HashTree::InsertOutcome outcome;
        for (std::size_t index = 0; index < 3; ++index)
            store->insert_or_append(entry_in_bucket(high ? kHighBuckets[index]
                                                         : kLowBuckets[index],
                                                    half_tag(high, index)),
                                    outcome);
        return store;
    }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashTreeShardSuite);

void
HashTreeShardSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-hashtree-shard-");
}

void
HashTreeShardSuite::tearDown()
{
    dir_.reset();
}

// 14.1 and 6.5: a shard is the subtree at popcount(bitmask), its bucket range is
// the mask's bits of its value, and the two children of a split partition that
// range.  A mask that is not contiguous from the top is not a shard, and a value
// with a bit outside the mask is not a position in one.
void
HashTreeShardSuite::testShardMaskArithmetic()
{
    CPPUNIT_ASSERT_EQUAL(unsigned(0), kWholeTree.depth());
    CPPUNIT_ASSERT(kWholeTree.is_valid());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), kWholeTree.first_bucket());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(65536), kWholeTree.bucket_count());
    CPPUNIT_ASSERT(kWholeTree.contains(0x0000));
    CPPUNIT_ASSERT(kWholeTree.contains(0xffff));

    CPPUNIT_ASSERT_EQUAL(unsigned(1), kLowHalf.depth());
    CPPUNIT_ASSERT(kLowHalf.is_valid());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(32768), kLowHalf.bucket_count());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), kLowHalf.first_bucket());
    CPPUNIT_ASSERT(kLowHalf.contains(0x0000));
    CPPUNIT_ASSERT(kLowHalf.contains(0x7fff));
    CPPUNIT_ASSERT(!kLowHalf.contains(0x8000));
    CPPUNIT_ASSERT(!kLowHalf.contains(0xffff));
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x8000), kHighHalf.first_bucket());
    CPPUNIT_ASSERT(kHighHalf.contains(0x8000));
    CPPUNIT_ASSERT(kHighHalf.contains(0xffff));
    CPPUNIT_ASSERT(!kHighHalf.contains(0x7fff));

    const dqvn::HashTree::ShardMask one_bucket{0xffff, 0x1234};
    CPPUNIT_ASSERT_EQUAL(unsigned(16), one_bucket.depth());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), one_bucket.bucket_count());
    CPPUNIT_ASSERT(one_bucket.contains(0x1234));
    CPPUNIT_ASSERT(!one_bucket.contains(0x1235));

    // The two halves of the whole tree partition it: every bucket is in exactly
    // one of them, which is what a split has to preserve (D1).
    std::size_t low = 0;
    std::size_t high = 0;
    for (std::uint32_t bucket = 0; bucket <= 0xffff; ++bucket) {
        const std::uint16_t id = static_cast<std::uint16_t>(bucket);
        const bool in_low = kLowHalf.contains(id);
        const bool in_high = kHighHalf.contains(id);
        CPPUNIT_ASSERT(in_low != in_high);
        low += in_low ? 1 : 0;
        high += in_high ? 1 : 0;
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(32768), low);
    CPPUNIT_ASSERT_EQUAL(std::size_t(32768), high);

    // A parent is one level shallower and the children of a shard partition it
    // (14.1, 15).
    const dqvn::HashTree::ShardMask parent = kLowHalf.parent();
    CPPUNIT_ASSERT_EQUAL(unsigned(0), parent.depth());
    CPPUNIT_ASSERT(parent.is_valid());
    CPPUNIT_ASSERT(parent.contains(0x0000));
    CPPUNIT_ASSERT(parent.contains(0xffff));
    CPPUNIT_ASSERT_EQUAL(parent.bitmask, kWholeTree.bitmask);
    CPPUNIT_ASSERT_EQUAL(parent.value, kWholeTree.value);

    dqvn::HashTree::ShardMask first;
    dqvn::HashTree::ShardMask second;
    kLowHalf.children(first, second);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kFirstQuarter.bitmask), first.bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kFirstQuarter.value), first.value);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kSecondQuarter.bitmask), second.bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kSecondQuarter.value), second.value);
    CPPUNIT_ASSERT(first.is_valid());
    CPPUNIT_ASSERT(second.is_valid());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowHalf.bitmask), first.parent().bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowHalf.value), first.parent().value);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowHalf.bitmask), second.parent().bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowHalf.value), second.parent().value);

    // A mask that is not contiguous from the top names no subtree, and a value
    // that sets a bit the mask does not names no position in one.
    CPPUNIT_ASSERT(!(dqvn::HashTree::ShardMask{0x5000, 0x0000}.is_valid()));
    CPPUNIT_ASSERT(!(dqvn::HashTree::ShardMask{0x8000, 0x0080}.is_valid()));
    CPPUNIT_ASSERT(!(dqvn::HashTree::ShardMask{0x0000, 0x0001}.is_valid()));

    // The whole tree has no parent, and a shard of one bucket has no children.
    CPPUNIT_ASSERT_THROW(kWholeTree.parent(), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(one_bucket.children(first, second), std::invalid_argument);
}

// D1: exporting each half of a store's records makes two roots whose bucket sets
// partition the parent's, with no record lost and none in both.
void
HashTreeShardSuite::testSplitPartitionsTheParent()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    const std::vector<std::uint16_t> parent_buckets = bucket_files_in(root("parent"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(6), parent_buckets.size());

    parent->export_shard(root("low").string(), kLowHalf);
    parent->export_shard(root("high").string(), kHighHalf);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), parent->stats().records);

    std::unique_ptr<dqvn::HashTree> low = open_store_at(root("low"));
    std::unique_ptr<dqvn::HashTree> high = open_store_at(root("high"));

    // The two halves hold three records each and the six are the parent's six:
    // no record was lost by the split and none was copied to both sides.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), low->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), high->stats().records);
    CPPUNIT_ASSERT_EQUAL(parent->stats().records, low->stats().records + high->stats().records);

    const std::vector<std::uint16_t> low_buckets = bucket_files_in(root("low"));
    const std::vector<std::uint16_t> high_buckets = bucket_files_in(root("high"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), low_buckets.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), high_buckets.size());
    for (std::uint16_t bucket : low_buckets) {
        CPPUNIT_ASSERT(kLowHalf.contains(bucket));
        CPPUNIT_ASSERT(!kHighHalf.contains(bucket));
    }
    for (std::uint16_t bucket : high_buckets) {
        CPPUNIT_ASSERT(kHighHalf.contains(bucket));
        CPPUNIT_ASSERT(!kLowHalf.contains(bucket));
    }
    std::vector<std::uint16_t> union_buckets = low_buckets;
    union_buckets.insert(union_buckets.end(), high_buckets.begin(), high_buckets.end());
    std::sort(union_buckets.begin(), union_buckets.end());
    CPPUNIT_ASSERT(union_buckets == parent_buckets);

    // The two shard roots are the parent's two child values, one level down, and
    // they differ from each other and from the whole tree's root, so neither half
    // is answering with the value the parent had (D2).
    CPPUNIT_ASSERT(low->shard_root() == parent->value(1, 0));
    CPPUNIT_ASSERT(high->shard_root() == parent->value(1, 1));
    CPPUNIT_ASSERT(low->shard_root() != high->shard_root());
    CPPUNIT_ASSERT(low->shard_root() != parent->root());
    CPPUNIT_ASSERT_EQUAL(unsigned(1), low->root_depth());
    CPPUNIT_ASSERT_EQUAL(unsigned(1), high->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowHalf.bitmask), low->shard().bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowHalf.value), low->shard().value);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kHighHalf.value), high->shard().value);
}

// D2: a store that holds one half and is moved to that child shard reports the
// parent's child value as its shard root, which is what makes the half a shard
// of the tree rather than a store of its own.
void
HashTreeShardSuite::testSplitRootDepthMatchesTheParentsChild()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    const dqvn::Hash256 child_low = parent->value(1, 0);
    const dqvn::Hash256 child_high = parent->value(1, 1);

    std::unique_ptr<dqvn::HashTree> low = open_store_with_half(root("low"), false);
    CPPUNIT_ASSERT_EQUAL(unsigned(0), low->root_depth());
    CPPUNIT_ASSERT(low->root() != child_low);

    low->move_to_root_depth(1, kLowHalf.value);
    CPPUNIT_ASSERT_EQUAL(unsigned(1), low->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowHalf.bitmask), low->shard().bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowHalf.value), low->shard().value);
    CPPUNIT_ASSERT(low->shard().is_valid());
    CPPUNIT_ASSERT(low->shard_root() == child_low);
    CPPUNIT_ASSERT(low->root() == low->shard_root());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), low->stats().records);

    std::unique_ptr<dqvn::HashTree> high = open_store_with_half(root("high"), true);
    high->move_to_root_depth(1, kHighHalf.value);
    CPPUNIT_ASSERT(high->shard_root() == child_high);
    CPPUNIT_ASSERT(high->root() != child_low);

    // The moved store and the parent agree on every value of the shard's
    // subtree, not only at its root: the store was rebuilt from its own leaves,
    // so a wrong index or a wrong level would have to show below the root too.
    for (unsigned level = 1; level <= dqvn::HashTree::kDepth; ++level) {
        const std::uint32_t width = 1u << (level - 1);
        for (std::uint32_t index = 0; index < width; ++index)
            CPPUNIT_ASSERT(low->value(level, index) == parent->value(level, index));
    }

    // The exported half of a split is the same store, so the two ways of making
    // a shard agree: the parent's child value is what both report.
    parent->export_shard(root("exported").string(), kLowHalf);
    std::unique_ptr<dqvn::HashTree> exported = open_store_at(root("exported"));
    CPPUNIT_ASSERT(exported->shard_root() == low->shard_root());
    CPPUNIT_ASSERT_EQUAL(exported->stats().bytes, low->stats().bytes);
}

// D3: an export copies bucket files byte for byte -- the same lines, the same
// header line and the same seal -- because nothing about a bucket depends on the
// tree above it (14.2 step 2).
void
HashTreeShardSuite::testExportCopiesBucketFilesByteForByte()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);

    for (std::size_t index = 0; index < 3; ++index) {
        const std::uint16_t bucket = kLowBuckets[index];
        const fs::path source = dqvn::HashTree::bucket_file_path(root("parent").string(), bucket);
        const fs::path copied = dqvn::HashTree::bucket_file_path(root("low").string(), bucket);
        CPPUNIT_ASSERT_EQUAL(dqvn::read_file(source.string()), dqvn::read_file(copied.string()));

        // The header line is the source's, field for field: a rewrite would have
        // given the file a new seal, and the copy must not (7.1).
        const std::vector<std::string> lines = bucket_lines(root("low"), bucket);
        const std::vector<std::string> source_lines = bucket_lines(root("parent"), bucket);
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), lines.size());
        CPPUNIT_ASSERT_EQUAL(source_lines[0], lines[0]);
        const nlohmann::json header = nlohmann::json::parse(lines[0]);
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), header.at("n").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(bucket_hex_text(bucket), header.at("bk").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(entry_line_count(root("parent"), bucket),
                             entry_line_count(root("low"), bucket));
        CPPUNIT_ASSERT_EQUAL(bucket_file_bytes(root("parent"), bucket),
                             bucket_file_bytes(root("low"), bucket));
    }

    // The export does not hold the other half at all: a split leaves the other
    // half's buckets behind in the root it was split from, never deleted (14.2
    // step 2).
    for (std::size_t index = 0; index < 3; ++index) {
        CPPUNIT_ASSERT(!bucket_file_exists(root("low"), kHighBuckets[index]));
        CPPUNIT_ASSERT(bucket_file_exists(root("parent"), kHighBuckets[index]));
    }
}

// 8.2 and 23 item 7: the checkpoint names the shard and holds only its own
// levels, so a restart serves the shard the last checkpoint wrote rather than
// the whole tree.
void
HashTreeShardSuite::testExportedCheckpointNamesTheShard()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);

    const std::string text = dqvn::read_file((root("low") / "nodes.dqvn").string());
    CPPUNIT_ASSERT_EQUAL(std::string("DQVNTREE"), text.substr(0, 8));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(3), get_be32(text, 8));   // the one layout
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(16), get_be32(text, 12));  // tree depth
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x8000), get_be16(text, 16));  // shard bitmask
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(text, 18));  // shard value

    // The table of a shard at depth 1 is levels 1..15: 2^15 - 1 interior nodes
    // whose first is the shard root and whose next two are the level below it
    // (6.5, 8.1).  The depth is the popcount of the mask, so it is not in the
    // header, and the node count the header states is what sizes the table.
    const std::uint64_t node_count = get_be64(text, 28);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t((1u << 15) - 1), node_count);
    const std::size_t nodes_offset = 36;
    CPPUNIT_ASSERT(get_hash(text, nodes_offset) == parent->value(1, 0));
    CPPUNIT_ASSERT(get_hash(text, nodes_offset + 32) == parent->value(2, 0));
    CPPUNIT_ASSERT(get_hash(text, nodes_offset + 64) == parent->value(2, 1));

    // One row per non-empty bucket of the half, in ascending order, with the
    // leaf the parent holds and the length of the file that was copied.
    const std::size_t rows_offset =
        nodes_offset + static_cast<std::size_t>(node_count) * dqvn::Hash256::kSize;
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), get_be64(text, rows_offset));
    const std::size_t row_size = 2 + 8 + 8 + 4 + dqvn::Hash256::kSize;
    for (std::size_t row = 0; row < 3; ++row) {
        const std::size_t offset = rows_offset + 8 + row * row_size;
        const std::uint16_t bucket = get_be16(text, offset);
        CPPUNIT_ASSERT_EQUAL(kLowBuckets[row], bucket);
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), get_be64(text, offset + 10));
        CPPUNIT_ASSERT_EQUAL(bucket_file_bytes(root("low"), bucket), get_be64(text, offset + 2));
        CPPUNIT_ASSERT(get_hash(text, offset + 22) == parent->value(dqvn::HashTree::kDepth, bucket));
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(rows_offset + 8 + 3 * row_size + 4), text.size());

    // The store that opens on it serves the shard the file names.
    std::unique_ptr<dqvn::HashTree> low = open_store_at(root("low"));
    CPPUNIT_ASSERT_EQUAL(unsigned(1), low->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x8000), low->shard().bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), low->shard().value);
    CPPUNIT_ASSERT(low->shard_root() == parent->value(1, 0));
}

// D4: a new node of the new shard, empty and moved to that shard, converges on
// the exported half by the sync exchange of 12.2 alone.
void
HashTreeShardSuite::testSplitThenSyncConverges()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);

    std::unique_ptr<dqvn::HashTree> exported = open_store_at(root("low"));
    std::unique_ptr<dqvn::HashTree> fresh = open_store_at(root("fresh"));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), fresh->stats().records);

    // The new node takes the shard before it has any records: moving an empty
    // store is always allowed, because it holds nothing outside the new shard
    // (14.2 step 2).
    fresh->move_to_root_depth(1, kLowHalf.value);
    CPPUNIT_ASSERT(fresh->shard_root() == fresh->empty_subtree(1));

    // Both serve the low half at depth 1, so the session starts at that root.
    const CompareResult diff = compare_at(*fresh, *exported, 1, 0);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), diff.buckets.size());
    for (std::size_t index = 0; index < 3; ++index)
        CPPUNIT_ASSERT_EQUAL(kLowBuckets[index], diff.buckets[index]);
    // The descent is proportional to what differs rather than to the store: a
    // handful of nodes to reach the three buckets, where the shard holds 32,767
    // interior nodes and a walk of all of them is what the comparison avoids.
    CPPUNIT_ASSERT(diff.nodes_visited < 3 * (diff.buckets.size() + 1));

    converge_at(*fresh, *exported, 1, 0);
    CPPUNIT_ASSERT(fresh->shard_root() == exported->shard_root());
    CPPUNIT_ASSERT(fresh->shard_root() == parent->value(1, 0));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), fresh->stats().records);
    CPPUNIT_ASSERT_EQUAL(exported->stats().records, fresh->stats().records);
    for (std::size_t index = 0; index < 3; ++index)
        CPPUNIT_ASSERT(bucket_file_exists(root("fresh"), kLowBuckets[index]));
}

// D5: a join is the inverse of a split.  The survivor moves to the parent shard
// -- a memory operation, not a disk one (15 step 1) -- and then takes the other
// half's records, after which its root is the root of a store that always held
// both.
void
HashTreeShardSuite::testJoinEqualsAStoreThatAlwaysHeldBoth()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);
    parent->export_shard(root("high").string(), kHighHalf);
    const dqvn::Hash256 parent_root = parent->root();
    const dqvn::Hash256 empty_above = parent->empty_subtree(1);

    // The survivor: the high half's node grows its maintained set to the parent
    // shard, which is what makes the low half's buckets storable in it at all.
    std::unique_ptr<dqvn::HashTree> survivor = open_store_at(root("high"));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), survivor->stats().records);
    survivor->move_to_root_depth(0, 0);
    CPPUNIT_ASSERT_EQUAL(unsigned(0), survivor->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), survivor->stats().records);
    // Its own half is where it was, and the half it has not been given yet is
    // the empty subtree: the move added a level without inventing records.
    CPPUNIT_ASSERT(survivor->value(1, 1) == parent->value(1, 1));
    CPPUNIT_ASSERT(survivor->value(1, 0) == empty_above);
    CPPUNIT_ASSERT(survivor->root() != parent_root);

    // The leaving node's records are merged in whole, and the survivor's root is
    // then the root of the store that always held both.
    survivor->import_store(root("low").string());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), survivor->stats().records);
    CPPUNIT_ASSERT(survivor->root() == parent_root);

    // The other direction reaches the same root: the low half's node survives
    // instead, takes the high half's records, and lands on the same value.
    std::unique_ptr<dqvn::HashTree> other = open_store_at(root("low"));
    other->move_to_root_depth(0, 0);
    CPPUNIT_ASSERT(other->value(1, 0) == parent->value(1, 0));
    other->import_store(root("high").string());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), other->stats().records);
    CPPUNIT_ASSERT(other->root() == parent_root);
    CPPUNIT_ASSERT(other->root() == survivor->root());
}

// D6: a peer of the other half fills the gap.  The survivor that has moved to
// the parent shard compares with a node that serves the half it is missing, and
// the buckets that differ are exactly that half's.
void
HashTreeShardSuite::testJoinThenSyncFillsTheGap()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);
    parent->export_shard(root("high").string(), kHighHalf);
    const dqvn::Hash256 parent_root = parent->root();

    std::unique_ptr<dqvn::HashTree> survivor = open_store_at(root("low"));
    survivor->move_to_root_depth(0, 0);

    // The peer serves the high half, one level deeper than the survivor's new
    // root: the shallowest node the two can compare is that half's root, and the
    // survivor answers for it because it now serves the parent shard (6.5).
    std::unique_ptr<dqvn::HashTree> peer = open_store_at(root("high"));
    const CompareResult diff = compare_at(*survivor, *peer, 1, 1);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), diff.buckets.size());
    for (std::size_t index = 0; index < 3; ++index)
        CPPUNIT_ASSERT_EQUAL(kHighBuckets[index], diff.buckets[index]);

    converge_at(*survivor, *peer, 1, 1);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), survivor->stats().records);
    CPPUNIT_ASSERT(survivor->root() == parent_root);
    // The peer holds nothing the survivor does not, so the peer's own set does
    // not move: a join gives records to the survivor and takes none from it.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), peer->stats().records);
    CPPUNIT_ASSERT(peer->shard_root() == parent->value(1, 1));

    // The leaving node gives its records up only once the survivor has them,
    // which is the conditioned deletion of 15 step 3: it erases its own shard
    // (14, 9.6) and the survivor keeps what it was given.  A store that erases
    // the whole of its shard is an empty store of that shard, not a store of the
    // whole tree.
    for (std::size_t index = 0; index < 3; ++index) {
        peer->erase(hash_in_bucket(kHighBuckets[index], half_tag(true, index)), nullptr,
                    dqvn::HashTree::EvictReason::kShardMove);
    }
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), peer->stats().records);
    CPPUNIT_ASSERT_EQUAL(unsigned(1), peer->root_depth());
    CPPUNIT_ASSERT(peer->shard_root() == peer->empty_subtree(1));
    CPPUNIT_ASSERT(!bucket_file_exists(root("high"), kHighBuckets[0]));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), survivor->stats().records);
    CPPUNIT_ASSERT(survivor->root() == parent_root);
}

// D7: a submission for a bucket the shard does not serve is refused rather than
// silently stored.  The single-entry path refuses it with an exception (9.3,
// 9.4) and the batch path reports it as an outcome, so the entries around it are
// still stored (9.5).
void
HashTreeShardSuite::testWrongShardSubmissionIsRefused()
{
    std::unique_ptr<dqvn::HashTree> low = open_store_with_half(root("low"), false);
    low->move_to_root_depth(1, kLowHalf.value);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), low->stats().records);

    // The bucket is the sibling's, so this store holds nothing like it and must
    // not start to.
    const dqvn::Entry outside = entry_in_bucket(0x9abc, 0x21);
    CPPUNIT_ASSERT(!kLowHalf.contains(0x9abc));

    dqvn::HashTree::InsertOutcome outcome;
    CPPUNIT_ASSERT_THROW(low->insert_or_append(outside, outcome), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->insert(outside, outcome), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->append(outside, outcome), std::invalid_argument);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), low->stats().records);
    CPPUNIT_ASSERT(!bucket_file_exists(root("low"), 0x9abc));

    // A batch that mixes the two: the entry this store serves is stored and the
    // other is refused, so one stray submission does not fail the batch around
    // it (9.5, DQ17).
    const std::vector<dqvn::Entry> batch{entry_in_bucket(0x0500, 0x31), outside};
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    low->insert_batch(batch, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), outcomes.size());
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcomes[0].kind);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kRejected, outcomes[1].kind);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(4), low->stats().records);
    CPPUNIT_ASSERT(!bucket_file_exists(root("low"), 0x9abc));

    // And a read of a hash outside the shard is refused rather than answered
    // `not_found`, which would be a statement about the network rather than
    // about this node (9.2).
    CPPUNIT_ASSERT_THROW(low->lookup(outside.match_hash), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->contains(outside.match_hash), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->erase(outside.match_hash, nullptr,
                                    dqvn::HashTree::EvictReason::kShardMove),
                         std::invalid_argument);
}

// D8: an export that was interrupted leaves a root whose files are a subset of
// the shard, with no checkpoint claiming otherwise, and a sync completes it
// (14.3).  The interruption is what a crash between two copies leaves: some
// bucket files and no checkpoint.
void
HashTreeShardSuite::testInterruptedExportIsCompletedBySync()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);
    std::unique_ptr<dqvn::HashTree> complete = open_store_at(root("low"));
    const dqvn::Hash256 complete_root = complete->shard_root();
    complete.reset();

    // The subset: the checkpoint gone and one bucket file gone.
    std::error_code ec;
    fs::remove(root("low") / "nodes.dqvn", ec);
    CPPUNIT_ASSERT(!ec);
    fs::remove(dqvn::HashTree::bucket_file_path(root("low").string(), kLowBuckets[1]), ec);
    CPPUNIT_ASSERT(!ec);

    // It opens as a store of its own -- no checkpoint, so the bucket files are
    // the record (8.3) -- and its shard has to be set again, because the
    // checkpoint was where the store wrote it down (8.2).
    std::unique_ptr<dqvn::HashTree> partial = open_store_at(root("low"));
    CPPUNIT_ASSERT_EQUAL(unsigned(0), partial->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), partial->stats().records);
    partial->move_to_root_depth(1, kLowHalf.value);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), partial->stats().records);
    // A subset is not the shard: its root is a tree in which the missing bucket
    // is empty, which no complete half can have.
    CPPUNIT_ASSERT(partial->shard_root() != complete_root);

    // The sync finds the one bucket that differs and fetches it.
    const CompareResult diff = compare_at(*partial, *parent, 1, 0);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), diff.buckets.size());
    CPPUNIT_ASSERT_EQUAL(kLowBuckets[1], diff.buckets[0]);
    converge_at(*partial, *parent, 1, 0);

    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), partial->stats().records);
    CPPUNIT_ASSERT(partial->shard_root() == complete_root);
    CPPUNIT_ASSERT(partial->shard_root() == parent->value(1, 0));
    CPPUNIT_ASSERT(bucket_file_exists(root("low"), kLowBuckets[1]));

    // And the completed half is a store in its own right: it reopens with the
    // shard its checkpoint now names and the same root.
    const dqvn::Hash256 recovered = partial->shard_root();
    partial.reset();
    std::unique_ptr<dqvn::HashTree> reopened = open_store_at(root("low"));
    CPPUNIT_ASSERT_EQUAL(unsigned(1), reopened->root_depth());
    CPPUNIT_ASSERT(reopened->shard_root() == recovered);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), reopened->stats().records);
}

// D9: the readiness report a split vote is given is the halves' own record and
// byte counts, taken from the store's metadata and measured against the files.
void
HashTreeShardSuite::testReadinessReportMatchesTheHalves()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();

    std::uint64_t low_bytes = 0;
    std::uint64_t high_bytes = 0;
    for (std::size_t index = 0; index < 3; ++index) {
        low_bytes += bucket_file_bytes(root("parent"), kLowBuckets[index]);
        high_bytes += bucket_file_bytes(root("parent"), kHighBuckets[index]);
    }

    const dqvn::HashTree::ShardReady ready = parent->shard_readiness();
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), ready.records0);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), ready.records1);
    CPPUNIT_ASSERT_EQUAL(low_bytes, ready.bytes0);
    CPPUNIT_ASSERT_EQUAL(high_bytes, ready.bytes1);

    // And it is the report of the store's own shard: for a node that serves one
    // half, the two numbers are that half's two quarters.
    std::unique_ptr<dqvn::HashTree> low = open_store_with_half(root("low"), false);
    low->move_to_root_depth(1, kLowHalf.value);
    const dqvn::HashTree::ShardReady quarter_ready = low->shard_readiness();
    // Two of the three buckets are below 0x4000 and one is above it.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), quarter_ready.records0);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), quarter_ready.records1);
    const std::uint64_t first_quarter_bytes = bucket_file_bytes(root("low"), kLowBuckets[0]) +
                                              bucket_file_bytes(root("low"), kLowBuckets[1]);
    CPPUNIT_ASSERT_EQUAL(first_quarter_bytes, quarter_ready.bytes0);
    CPPUNIT_ASSERT_EQUAL(bucket_file_bytes(root("low"), kLowBuckets[2]), quarter_ready.bytes1);
}

// 6.5 and 14.2 step 6: the deepest shard is one bucket.  Its table has a single
// leaf and no interior node at all, and a store that holds anything else must
// export the bucket it keeps rather than move to it.
void
HashTreeShardSuite::testTheDeepestShardIsOneBucket()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    const dqvn::Hash256 leaf = parent->value(dqvn::HashTree::kDepth, kLowBuckets[0]);

    // The refusal first: the half's records are three buckets, so the move to
    // one of them would leave two behind.
    std::unique_ptr<dqvn::HashTree> half = open_store_with_half(root("half"), false);
    CPPUNIT_ASSERT_THROW(half->move_to_root_depth(16, kLowBuckets[0]), std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(unsigned(0), half->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), half->stats().records);

    // The same shard, made by export, is a store whose single leaf is the
    // parent's leaf for that bucket.
    parent->export_shard(root("bucket").string(),
                         dqvn::HashTree::ShardMask{0xffff, kLowBuckets[0]});
    std::unique_ptr<dqvn::HashTree> one = open_store_at(root("bucket"));
    CPPUNIT_ASSERT_EQUAL(unsigned(16), one->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0xffff), one->shard().bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowBuckets[0]), one->shard().value);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), one->shard().bucket_count());
    CPPUNIT_ASSERT(one->shard_root() == leaf);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), one->stats().records);
    CPPUNIT_ASSERT(one->value(16, kLowBuckets[0]) == leaf);
    CPPUNIT_ASSERT_THROW(one->value(16, kLowBuckets[1]), std::out_of_range);
    CPPUNIT_ASSERT_THROW(one->value(15, 0), std::out_of_range);
    CPPUNIT_ASSERT_THROW(one->shard_readiness(), std::invalid_argument);

    // Its checkpoint holds no interior node, which is the smallest table the
    // format has (8.2).
    const std::string text = dqvn::read_file((root("bucket") / "nodes.dqvn").string());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(3), get_be32(text, 8));        // the one layout
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0xffff), get_be16(text, 16));  // shard bitmask
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), get_be64(text, 28));       // no interior node
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), get_be64(text, 36));       // one bucket row
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(kLowBuckets[0]), get_be16(text, 44));

    // A store that holds one bucket may move to it in place: nothing is outside
    // the shard it takes.
    std::unique_ptr<dqvn::HashTree> single = open_store_at(root("single"));
    dqvn::HashTree::InsertOutcome outcome;
    single->insert_or_append(entry_in_bucket(kLowBuckets[0], half_tag(false, 0)), outcome);
    single->move_to_root_depth(16, kLowBuckets[0]);
    CPPUNIT_ASSERT_EQUAL(unsigned(16), single->root_depth());
    CPPUNIT_ASSERT(single->shard_root() == leaf);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), single->stats().records);

    // And at that depth the sibling bucket is outside the shard, so nothing may
    // be stored in it at all.
    CPPUNIT_ASSERT_THROW(single->insert_or_append(entry_in_bucket(0x0401, 0x71), outcome),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(single->lookup(hash_in_bucket(0x0401, 0x71)), std::invalid_argument);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), single->stats().records);
}

// D10: a split and a join are idempotent.  Exporting the same half twice makes
// two identical roots, importing the same source twice stores nothing new, and a
// move to the shard a store already serves is a no-op that does not even move
// the epoch.
void
HashTreeShardSuite::testSplitAndJoinAreIdempotent()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("first").string(), kLowHalf);
    parent->export_shard(root("second").string(), kLowHalf);

    std::unique_ptr<dqvn::HashTree> first = open_store_at(root("first"));
    std::unique_ptr<dqvn::HashTree> second = open_store_at(root("second"));
    CPPUNIT_ASSERT(first->shard_root() == second->shard_root());
    CPPUNIT_ASSERT_EQUAL(first->stats().records, second->stats().records);
    for (std::size_t index = 0; index < 3; ++index) {
        CPPUNIT_ASSERT_EQUAL(
            dqvn::read_file(dqvn::HashTree::bucket_file_path(root("first").string(),
                                                             kLowBuckets[index]).string()),
            dqvn::read_file(dqvn::HashTree::bucket_file_path(root("second").string(),
                                                             kLowBuckets[index]).string()));
    }
    // The two checkpoints are identical as well: the table is a function of the
    // records and the shard, not of the order they were written in.
    CPPUNIT_ASSERT_EQUAL(dqvn::read_file((root("first") / "nodes.dqvn").string()),
                         dqvn::read_file((root("second") / "nodes.dqvn").string()));

    // A split run twice onto the same destination is refused rather than
    // half-written: a root that already holds a store is not a destination.
    CPPUNIT_ASSERT_THROW(parent->export_shard(root("first").string(), kLowHalf),
                         std::runtime_error);

    // A second move to the shard the store already serves changes nothing: not
    // the root, not the epoch, not the bytes on disk.
    const dqvn::Hash256 shard_root = first->shard_root();
    const std::uint64_t epoch_before = first->epoch();
    const std::uint64_t bytes = first->stats().bytes;
    first->move_to_root_depth(1, kLowHalf.value);
    CPPUNIT_ASSERT(first->shard_root() == shard_root);
    CPPUNIT_ASSERT_EQUAL(epoch_before, first->epoch());
    CPPUNIT_ASSERT_EQUAL(bytes, first->stats().bytes);

    // Importing the same records twice adds no line and does not move the root.
    first->import_store(root("second").string());
    CPPUNIT_ASSERT(first->shard_root() == shard_root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), first->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), entry_line_count(root("first"), kLowBuckets[0]));

    // A move out to the parent and back to the same child lands on the same
    // root, and the sibling half was never invented: it is the empty subtree.
    first->move_to_root_depth(0, 0);
    CPPUNIT_ASSERT(first->value(1, 0) == shard_root);
    CPPUNIT_ASSERT(first->value(1, 1) == first->empty_subtree(1));
    first->move_to_root_depth(1, kLowHalf.value);
    CPPUNIT_ASSERT(first->shard_root() == shard_root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), first->stats().records);
}

// 8.2 and 14: the shard a store serves is durable.  A store that was moved and a
// store that was exported both come back as the shard they were, from the
// checkpoint alone.
void
HashTreeShardSuite::testShardSurvivesARestart()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);
    const dqvn::Hash256 shard_root = parent->value(1, 0);
    // The parent never moves and never exports its own root, so its checkpoint
    // has to be asked for: what it writes is the layout a whole-tree store has.
    parent->checkpoint(true);
    const dqvn::Hash256 parent_root = parent->root();
    parent.reset();

    {
        std::unique_ptr<dqvn::HashTree> moved = open_store_with_half(root("moved"), false);
        moved->move_to_root_depth(1, kLowHalf.value);
        CPPUNIT_ASSERT(moved->shard_root() == shard_root);
    }

    // The moved store and the exported one are the same shard with the same
    // records, so a restart of either is a restart of the same statement.
    std::unique_ptr<dqvn::HashTree> reopened_moved = open_store_at(root("moved"));
    CPPUNIT_ASSERT_EQUAL(unsigned(1), reopened_moved->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x8000), reopened_moved->shard().bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), reopened_moved->shard().value);
    CPPUNIT_ASSERT(reopened_moved->shard_root() == shard_root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), reopened_moved->stats().records);

    std::unique_ptr<dqvn::HashTree> exported = open_store_at(root("low"));
    CPPUNIT_ASSERT(exported->shard_root() == reopened_moved->shard_root());
    CPPUNIT_ASSERT_EQUAL(exported->stats().records, reopened_moved->stats().records);
    CPPUNIT_ASSERT_EQUAL(exported->stats().bytes, reopened_moved->stats().bytes);

    // A store that serves the whole tree writes the same layout as any other,
    // naming the whole tree as the shard at depth 0 with an empty mask and an
    // empty value (8.2).
    const std::string text = dqvn::read_file((root("parent") / "nodes.dqvn").string());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(3), get_be32(text, 8));        // the one layout
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(text, 16));  // shard bitmask
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(text, 18));  // shard value
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(dqvn::HashTree::kValueCount -
                                       dqvn::HashTree::kBucketCount),
                         get_be64(text, 28));
    std::unique_ptr<dqvn::HashTree> parent_again = open_store_at(root("parent"));
    CPPUNIT_ASSERT_EQUAL(unsigned(0), parent_again->root_depth());
    CPPUNIT_ASSERT(parent_again->root() == parent_root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), parent_again->stats().records);
}

// 14.2 step 6: one root, one shard.  A store that holds records the new shard
// does not serve refuses the move rather than answering for a shard while
// holding another's data; the half it keeps is exported instead.
void
HashTreeShardSuite::testMoveRefusesToLeaveRecordsBehind()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();

    // The parent holds both halves, so moving it to either child would leave
    // records outside the shard it would then serve.
    bool threw = false;
    try {
        parent->move_to_root_depth(1, kLowHalf.value);
    } catch (const std::runtime_error& e) {
        threw = true;
        // The message names the bucket that is in the way and the export that
        // resolves it, because an operator reading a log has only the line.
        CPPUNIT_ASSERT(std::string(e.what()).find("8000") != std::string::npos);
        CPPUNIT_ASSERT(std::string(e.what()).find("export_shard") != std::string::npos);
    }
    CPPUNIT_ASSERT_MESSAGE("a move that would leave records behind must be refused", threw);
    CPPUNIT_ASSERT_EQUAL(unsigned(0), parent->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), parent->stats().records);
    CPPUNIT_ASSERT(parent->root() != parent->empty_subtree(0));

    // Moving to the shard a store already serves is not a move, so the parent
    // may be told it is the whole tree.
    parent->move_to_root_depth(0, 0);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), parent->stats().records);

    // A store with one half may move up to the parent, which is the join's first
    // step, and back down to the same child.
    std::unique_ptr<dqvn::HashTree> low = open_store_with_half(root("low"), false);
    low->move_to_root_depth(1, kLowHalf.value);
    const dqvn::Hash256 half_root = low->shard_root();
    low->move_to_root_depth(0, 0);
    CPPUNIT_ASSERT(low->value(1, 0) == half_root);
    CPPUNIT_ASSERT(low->value(1, 1) == low->empty_subtree(1));
    low->move_to_root_depth(1, kLowHalf.value);
    CPPUNIT_ASSERT(low->shard_root() == half_root);

    // A shard the tree does not have is a bad request rather than a refused
    // move: a discontiguous mask, a value outside its mask, and a depth past the
    // tree.
    CPPUNIT_ASSERT_THROW(low->move_to_root_depth(16, 0x0400), std::runtime_error);
    CPPUNIT_ASSERT_THROW(low->move_to_root_depth(1, 0x0001), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->move_to_root_depth(17, 0x0000), std::invalid_argument);
}

// 6.5 and 14.3: the reads a shard answers are the reads of its own subtree.  A
// range, a level or a position outside it is refused rather than answered with
// the empty subtree's value or with part of a range.
void
HashTreeShardSuite::testReadsAreRestrictedToTheShard()
{
    std::unique_ptr<dqvn::HashTree> low = open_store_with_half(root("low"), false);
    low->move_to_root_depth(1, kLowHalf.value);

    // The store's own subtree is answered, at the shard root and below it.
    CPPUNIT_ASSERT(low->value(1, 0) == low->shard_root());
    CPPUNIT_ASSERT(!low->is_empty_subtree_value(1, low->shard_root()));
    std::vector<dqvn::HashTree::ChildValue> children;
    low->child_values(1, 0, dqvn::HashTree::kDepth - 1, children);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), children.size());

    // Levels above the shard root are not maintained: the store has no value for
    // them, and the empty subtree's value would claim it knows they are empty
    // (6.5).
    CPPUNIT_ASSERT_THROW(low->value(0, 0), std::out_of_range);
    CPPUNIT_ASSERT_THROW(low->child_values(0, 0, 1, children), std::out_of_range);

    // The sibling's positions at each level are outside the shard.
    CPPUNIT_ASSERT_THROW(low->value(1, 1), std::out_of_range);
    CPPUNIT_ASSERT_THROW(low->value(dqvn::HashTree::kDepth, 0x9000), std::out_of_range);
    CPPUNIT_ASSERT_THROW(low->value(2, 2), std::out_of_range);
    CPPUNIT_ASSERT_THROW(low->child_values(1, 1, 0, children), std::out_of_range);
    CPPUNIT_ASSERT_THROW(low->child_values(2, 3, 0, children), std::out_of_range);

    // A range that reaches outside the shard is refused: a responder answers for
    // its own shard only, so it must not answer for part of a range (14.3).
    std::vector<dqvn::HashTree::BucketSummary> rows;
    CPPUNIT_ASSERT_THROW(low->summaries(0x0000, 0xffff, rows), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->summaries(0x8000, 0x8fff, rows), std::invalid_argument);
    IgnoreVisitor ignore;
    CPPUNIT_ASSERT_THROW(low->lookup_range(0x7000, 0x9000, ignore), std::invalid_argument);

    // The ranges it does serve are answered, with the store's own buckets.
    low->summaries(0x0000, 0x7fff, rows);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), rows.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), stream_all(*low, 0x0000, 0x7fff).size());

    // A named compaction outside the shard is refused too: the store rewrites
    // only what it serves, while its own buckets are compacted normally.
    CPPUNIT_ASSERT_THROW(low->compact({0x9000}), std::invalid_argument);
    low->compact({kLowBuckets[0]});
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), low->stats().records);
}

// 14.3: the donation pass before a parent root is retired.  The old root is the
// responder and the other shard is the requester, and what it serves is the
// buckets the other side lacks -- including one that only it ever received.
void
HashTreeShardSuite::testDonationPassServesTheGivenAwayHalf()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    // The record only the parent has: the node that will serve the high half
    // never received it, which is what a partition before a split leaves (14.3).
    dqvn::HashTree::InsertOutcome outcome;
    parent->insert_or_append(entry_in_bucket(0xb000, 0x41), outcome);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(7), parent->stats().records);

    // The other shard's node: it serves the high half and holds three of its
    // four records.
    std::unique_ptr<dqvn::HashTree> high = open_store_with_half(root("high"), true);
    high->move_to_root_depth(1, kHighHalf.value);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), high->stats().records);
    CPPUNIT_ASSERT(!bucket_file_exists(root("high"), 0xb000));

    // The comparison names the bucket the other shard lacks, and the old root
    // serves it: the donor is the responder in this direction (14.3).
    const CompareResult diff = compare_at(*high, *parent, 1, 1);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), diff.buckets.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0xb000), diff.buckets[0]);

    const std::vector<dqvn::Entry> donated = fetch_bucket(*parent, 0xb000);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), donated.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0xb000), dqvn::HashTree::bucket_of(donated[0].match_hash));
    insert_entries(*high, donated);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(4), high->stats().records);

    // The pass is what keeps the split from dropping the minority's data: the
    // high half's node now agrees with the parent about its half, and the parent
    // was asked to give records away, not to take any.
    CPPUNIT_ASSERT(high->shard_root() == parent->value(1, 1));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(7), parent->stats().records);

    // A healthy shard makes the pass empty: with the other half complete there
    // is nothing to serve, and the compare costs one probe of the shard root.
    const CompareResult healthy = compare_at(*high, *parent, 1, 1);
    CPPUNIT_ASSERT(healthy.buckets.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), healthy.nodes_visited);

    // The same pass at a second level: a node that already serves a shard and
    // splits again gives away one of its children, and the donor answers at the
    // deeper shard's root because a node's own root is the shallowest level it
    // can speak for (6.5).  The donor's shard is the whole low half; the
    // requester serves its second quarter and holds none of it.
    std::unique_ptr<dqvn::HashTree> donor = open_store_with_half(root("donor-low"), false);
    donor->move_to_root_depth(1, kLowHalf.value);
    dqvn::HashTree::InsertOutcome donated_outcome;
    donor->insert_or_append(entry_in_bucket(0x2000, 0x61), donated_outcome);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(4), donor->stats().records);

    std::unique_ptr<dqvn::HashTree> second_quarter = open_store_at(root("second-quarter"));
    second_quarter->move_to_root_depth(2, kSecondQuarter.value);
    const CompareResult quarter_diff = compare_at(*second_quarter, *donor, 2, 1);
    // The quarter holds nothing, so every bucket the donor has in it differs.
    // Its own half's buckets that are in the second quarter are the ones at or
    // above 0x4000: of the three records the donor holds, one is, and the other
    // two are in the first quarter and are not served to this requester.
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), quarter_diff.buckets.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x7ffe), quarter_diff.buckets[0]);

    converge_at(*second_quarter, *donor, 2, 1);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), second_quarter->stats().records);
    CPPUNIT_ASSERT(second_quarter->shard_root() == donor->value(2, 1));
    // The donor's own half is untouched by serving the pass, including the
    // record of its own that the requester's quarter does not cover.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(4), donor->stats().records);
    // The donor still holds the record only it ever received, so its half is not
    // the parent's child value: that record is exactly what the pass exists to
    // keep, and it is still there after serving three of its buckets.
    CPPUNIT_ASSERT(donor->shard_root() != parent->value(1, 0));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         donor->lookup(hash_in_bucket(0x2000, 0x61)).entries.size());
}

// 14.2 step 3 and 22: a store built from an export is that export's shard.  An
// empty store adopts the source's shard and takes its records, and the result is
// the store the export is.
void
HashTreeShardSuite::testImportAdoptsTheSourceShard()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);
    std::unique_ptr<dqvn::HashTree> exported = open_store_at(root("low"));

    std::unique_ptr<dqvn::HashTree> built = open_store_at(root("built"));
    CPPUNIT_ASSERT_EQUAL(unsigned(0), built->root_depth());
    built->import_store(root("low").string());

    // The shard comes from the source's checkpoint, not from its records, so the
    // imported root is the shard it was exported from (8.2, 14.2 step 3).
    CPPUNIT_ASSERT_EQUAL(unsigned(1), built->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x8000), built->shard().bitmask);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), built->shard().value);
    CPPUNIT_ASSERT(built->shard_root() == exported->shard_root());
    CPPUNIT_ASSERT_EQUAL(exported->stats().records, built->stats().records);
    CPPUNIT_ASSERT_EQUAL(exported->stats().bytes, built->stats().bytes);
    for (std::size_t index = 0; index < 3; ++index)
        CPPUNIT_ASSERT(bucket_file_exists(root("built"), kLowBuckets[index]));

    // A source that serves the whole tree is a store of the whole tree: nothing
    // is adopted, and the import is a copy of its records.
    std::unique_ptr<dqvn::HashTree> whole = open_store_at(root("whole"));
    whole->import_store(root("parent").string());
    CPPUNIT_ASSERT_EQUAL(unsigned(0), whole->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), whole->stats().records);
    CPPUNIT_ASSERT(whole->root() == parent->root());

    // A store that has already been moved keeps the shard it serves: the join
    // moved the survivor to the parent before it took the sibling's records
    // (15 step 1), and an import must not move it back.
    std::unique_ptr<dqvn::HashTree> moved = open_store_at(root("moved"));
    moved->move_to_root_depth(1, kLowHalf.value);
    moved->import_store(root("low").string());
    CPPUNIT_ASSERT_EQUAL(unsigned(1), moved->root_depth());
    CPPUNIT_ASSERT(moved->shard_root() == exported->shard_root());
    CPPUNIT_ASSERT_EQUAL(exported->stats().records, moved->stats().records);
}

// 9.5, 13.2 and D10: an import is merged by the entry id and the time register,
// exactly as a sync fetch is, so it is idempotent and a record the store already
// holds stays one line.
void
HashTreeShardSuite::testImportMergesAndIsIdempotent()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    std::unique_ptr<dqvn::HashTree> target = open_store_at(root("target"));

    // The target already holds one of the source's entries, so the merge has a
    // duplicate to recognize, and one record of its own that the source lacks.
    dqvn::HashTree::InsertOutcome outcome;
    target->insert_or_append(entry_in_bucket(kLowBuckets[0], half_tag(false, 0)), outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    target->insert_or_append(entry_in_bucket(0x0500, 0x51), outcome);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), target->stats().records);

    const std::uint64_t before = static_cast<std::uint64_t>(dqvn::now());
    target->import_store(root("parent").string());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(7), target->stats().records);  // 6 + the one of its own
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), entry_line_count(root("target"), kLowBuckets[0]));
    const dqvn::Hash256 root_after_first = target->root();

    // An imported record carries the source's signed `issuedAt` and this node's
    // own receipt time, which is the rule a sync fetch is merged by (7.2, 13.2).
    const std::vector<dqvn::Entry> imported = target->lookup(hash_in_bucket(kLowBuckets[1],
                                                                           half_tag(false, 1)))
                                                  .entries;
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), imported.size());
    CPPUNIT_ASSERT_EQUAL(kIssuedAt, imported[0].stored_issued_at());
    CPPUNIT_ASSERT(imported[0].submitted >= before);

    // The same import again changes nothing: the entries are duplicates by id,
    // so no line is added and the root does not move.
    target->import_store(root("parent").string());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(7), target->stats().records);
    CPPUNIT_ASSERT(target->root() == root_after_first);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), entry_line_count(root("target"), kLowBuckets[0]));

    // The record the target had of its own is untouched, and the source's
    // entries it did not have are one line each.
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         target->lookup(hash_in_bucket(0x0500, 0x51)).entries.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), entry_line_count(root("target"), kHighBuckets[0]));
}

// 22 and 14.3: an import refuses what it cannot serve, and it does so before it
// writes anything, so a refused import leaves the destination exactly as it was.
void
HashTreeShardSuite::testImportRefusesWhatItCannotServe()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);
    parent->export_shard(root("high").string(), kHighHalf);

    // The destination serves the low half: the high half's records are outside
    // it, and a store merges only what it serves (14.3).  The check is before any
    // write, so the destination keeps its own set and its own root.
    std::unique_ptr<dqvn::HashTree> low = open_store_at(root("low"));
    bool threw = false;
    try {
        low->import_store(root("high").string());
    } catch (const std::runtime_error& e) {
        threw = true;
        CPPUNIT_ASSERT(std::string(e.what()).find("8000") != std::string::npos);
    }
    CPPUNIT_ASSERT_MESSAGE("an import of records outside the shard must be refused", threw);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), low->stats().records);
    CPPUNIT_ASSERT(low->shard_root() == parent->value(1, 0));
    for (std::size_t index = 0; index < 3; ++index)
        CPPUNIT_ASSERT(!bucket_file_exists(root("low"), kHighBuckets[index]));

    // A source that is not a store root, and this store's own root, are refused
    // as requests rather than reported as empty imports.
    const fs::path not_a_store = root("not-a-store");
    CPPUNIT_ASSERT(fs::create_directories(not_a_store));
    CPPUNIT_ASSERT_THROW(low->import_store(not_a_store.string()), std::runtime_error);
    CPPUNIT_ASSERT_THROW(low->import_store(root("low").string()), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->import_store(""), std::invalid_argument);

    // A source with no bucket files at all is an import of nothing rather than
    // an error: it is a store root, with a buckets directory, that is empty.
    const fs::path empty_store = root("empty");
    CPPUNIT_ASSERT(fs::create_directories(empty_store / "buckets"));
    low->import_store(empty_store.string());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), low->stats().records);
    CPPUNIT_ASSERT(low->shard_root() == parent->value(1, 0));

    // A source whose files disagree with its own checkpoint -- a root assembled
    // by hand or half-split -- cannot have its shard believed, and it is refused
    // before the destination is moved to it.  The stray file is the parent's
    // other half, copied into the export's bucket tree.
    parent->export_shard(root("mixed").string(), kLowHalf);
    const fs::path stray = dqvn::HashTree::bucket_file_path(root("mixed").string(), kHighBuckets[0]);
    std::error_code stray_error;
    CPPUNIT_ASSERT(fs::create_directories(stray.parent_path(), stray_error));
    std::ofstream(stray, std::ios::binary) << dqvn::read_file(
        dqvn::HashTree::bucket_file_path(root("parent").string(), kHighBuckets[0]).string());

    std::unique_ptr<dqvn::HashTree> destination = open_store_at(root("destination"));
    bool refused = false;
    try {
        destination->import_store(root("mixed").string());
    } catch (const std::runtime_error& e) {
        refused = true;
        CPPUNIT_ASSERT(std::string(e.what()).find("checkpoint") != std::string::npos);
    }
    CPPUNIT_ASSERT_MESSAGE("a source outside its own checkpoint must be refused", refused);
    // Nothing was written and nothing was adopted: the destination is still the
    // empty store of the whole tree it was.
    CPPUNIT_ASSERT_EQUAL(unsigned(0), destination->root_depth());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), destination->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), bucket_files_in(root("destination")).size());
}

// 14.2 step 2: an export writes a fresh root, and it refuses to write over one:
// its own root, a path inside it, a directory that holds anything, a store root,
// and a shard that is not one of its own.
void
HashTreeShardSuite::testExportRefusesBadDestinations()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();

    CPPUNIT_ASSERT_THROW(parent->export_shard(root("parent").string(), kLowHalf),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(parent->export_shard((root("parent") / "inside").string(), kLowHalf),
                         std::invalid_argument);

    const fs::path occupied = root("occupied");
    CPPUNIT_ASSERT(fs::create_directories(occupied));
    std::ofstream(occupied / "something") << "not a store\n";
    CPPUNIT_ASSERT_THROW(parent->export_shard(occupied.string(), kLowHalf), std::runtime_error);

    // A store that has already been exported to is not a destination either, and
    // a file where the root should be is not one at all.
    parent->export_shard(root("low").string(), kLowHalf);
    CPPUNIT_ASSERT_THROW(parent->export_shard(root("low").string(), kLowHalf),
                         std::runtime_error);
    const fs::path not_a_directory = root("file");
    std::ofstream(not_a_directory) << "not a directory\n";
    CPPUNIT_ASSERT_THROW(parent->export_shard(not_a_directory.string(), kLowHalf),
                         std::runtime_error);

    // A shard that is not one of the store's own: a shallower one it does not
    // serve, a sibling half, a quarter of the sibling, and masks and values that
    // name no shard of the tree at all.
    std::unique_ptr<dqvn::HashTree> low = open_store_at(root("low"));
    CPPUNIT_ASSERT_THROW(low->export_shard(root("bigger").string(), kWholeTree),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->export_shard(root("sibling").string(), kHighHalf),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->export_shard(root("third").string(), kLastQuarter),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->export_shard(root("bad").string(),
                                           dqvn::HashTree::ShardMask{0x5000, 0x0000}),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->export_shard(root("bad2").string(),
                                           dqvn::HashTree::ShardMask{0x8000, 0x0100}),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(low->export_shard("", kLowHalf), std::invalid_argument);
    CPPUNIT_ASSERT(!fs::exists(root("bigger")));
    CPPUNIT_ASSERT(!fs::exists(root("sibling")));

    // Its own half, one level down, is a shard of it: the quarters of a half are
    // exported by the store that serves the half (D1's partition, one level
    // deeper).
    low->export_shard(root("quarter").string(), kFirstQuarter);
    std::unique_ptr<dqvn::HashTree> quarter = open_store_at(root("quarter"));
    CPPUNIT_ASSERT_EQUAL(unsigned(2), quarter->root_depth());
    CPPUNIT_ASSERT(quarter->shard_root() == low->value(2, 0));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), quarter->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), bucket_files_in(root("quarter")).size());
}

// 8.3 and 14.2 step 6: a bucket file outside the store's shard -- one the root it
// was split from holds -- is left exactly as it is.  It is not read, not counted,
// not served, and the store's own root does not move because of it.
void
HashTreeShardSuite::testReconcileLeavesAStrayBucketAlone()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);
    std::unique_ptr<dqvn::HashTree> low = open_store_at(root("low"));
    const dqvn::Hash256 shard_root = low->shard_root();
    low.reset();

    // The stray file: a bucket of the other half, copied into this root by an
    // operator or left by a half-finished hand move.  It is a well-formed bucket
    // file, so nothing about it is damaged; it is simply not this store's.
    const fs::path stray = dqvn::HashTree::bucket_file_path(root("low").string(), kHighBuckets[0]);
    std::error_code ec;
    CPPUNIT_ASSERT(fs::create_directories(stray.parent_path(), ec));
    std::ofstream(stray, std::ios::binary) << dqvn::read_file(
        dqvn::HashTree::bucket_file_path(root("parent").string(), kHighBuckets[0]).string());
    CPPUNIT_ASSERT(fs::exists(stray));

    std::unique_ptr<dqvn::HashTree> reopened = open_store_at(root("low"));
    CPPUNIT_ASSERT_EQUAL(unsigned(1), reopened->root_depth());
    CPPUNIT_ASSERT(reopened->shard_root() == shard_root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), reopened->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), reopened->stats().damaged_buckets);
    CPPUNIT_ASSERT(!reopened->shard().contains(kHighBuckets[0]));
    CPPUNIT_ASSERT(fs::exists(stray));

    // An export of the store's own shard does not carry it either.
    reopened->export_shard(root("again").string(), kLowHalf);
    CPPUNIT_ASSERT(!bucket_file_exists(root("again"), kHighBuckets[0]));
    std::unique_ptr<dqvn::HashTree> again = open_store_at(root("again"));
    CPPUNIT_ASSERT(again->shard_root() == shard_root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), again->stats().records);
}

// 8.2 and 8.3: a checkpoint the reader cannot trust is discarded rather than
// partially believed, and the bucket files, which are the authority, are then
// the record.  The checks a sharded checkpoint adds are the shard identity it
// carries and the bucket rows it names: a file that fails either leaves a store
// that serves the whole tree, rebuilt from the files, rather than one that
// serves a shard the file got wrong.
void
HashTreeShardSuite::testABadShardCheckpointIsRebuilt()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->export_shard(root("low").string(), kLowHalf);
    std::unique_ptr<dqvn::HashTree> low = open_store_at(root("low"));
    const dqvn::Hash256 shard_root = low->shard_root();
    low.reset();

    const fs::path checkpoint_path = root("low") / "nodes.dqvn";
    const std::string good = dqvn::read_file(checkpoint_path.string());

    // A mask that is not a shard of the tree: its bits are not contiguous, so
    // the file describes a shard the tree does not have and nothing about its
    // table can be believed.  The header is refused before the CRC is read, so
    // the edit needs no CRC of its own.
    {
        std::string bad = good;
        put_be16(bad, 16, 0x2000);
        CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x2000), get_be16(bad, 16));
        write_file(checkpoint_path, bad);
    }
    {
        std::unique_ptr<dqvn::HashTree> rebuilt = open_store_at(root("low"));
        CPPUNIT_ASSERT_EQUAL(unsigned(0), rebuilt->root_depth());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), rebuilt->stats().records);
        CPPUNIT_ASSERT(rebuilt->root() != shard_root);
    }

    // A mask that is a shard of the tree but not the one whose table the file
    // holds: the depth follows from the mask now, so what refuses this is the
    // node count, which is the only remaining statement of how deep the table
    // is (8.2).
    {
        std::string bad = good;
        put_be16(bad, 16, 0xe000);   // depth 3, over a table of depth 1
        write_file(checkpoint_path, bad);
    }
    {
        std::unique_ptr<dqvn::HashTree> rebuilt = open_store_at(root("low"));
        CPPUNIT_ASSERT_EQUAL(unsigned(0), rebuilt->root_depth());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), rebuilt->stats().records);
        CPPUNIT_ASSERT(rebuilt->root() != shard_root);
    }

    // A row for a bucket outside the shard the same file names: the checkpoint
    // of another shard's table, or a corrupt one, and either way not this
    // store's.  The CRC is rewritten so the row check is what refuses it.
    {
        std::string bad = good;
        const std::uint64_t node_count = get_be64(bad, 28);
        const std::size_t rows_offset =
            36 + static_cast<std::size_t>(node_count) * dqvn::Hash256::kSize;
        put_be16(bad, rows_offset + 8, 0x9000);
        CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x9000), get_be16(bad, rows_offset + 8));
        put_be32(bad, bad.size() - 4, crc32c(bad.substr(0, bad.size() - 4)));
        write_file(checkpoint_path, bad);
    }
    {
        std::unique_ptr<dqvn::HashTree> rebuilt = open_store_at(root("low"));
        CPPUNIT_ASSERT_EQUAL(unsigned(0), rebuilt->root_depth());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), rebuilt->stats().records);
        CPPUNIT_ASSERT(rebuilt->root() != shard_root);
    }

    // The unmodified checkpoint is the shard it names, so the two refusals above
    // are about the edits and not about the layout.
    write_file(checkpoint_path, good);
    std::unique_ptr<dqvn::HashTree> restored = open_store_at(root("low"));
    CPPUNIT_ASSERT_EQUAL(unsigned(1), restored->root_depth());
    CPPUNIT_ASSERT(restored->shard_root() == shard_root);
}

// 8.2: one layout, whatever the shard.  A store that serves the whole tree
// writes the same header as one that serves a half, naming the whole tree as the
// shard at depth 0 with an empty mask and an empty value, so a reader never has
// to tell one shape of header from another.  The file is read rather than
// discarded and rebuilt, which the case proves by the file being unchanged after
// the open: an open that rebuilt anything writes a checkpoint of its own (8.3).
void
HashTreeShardSuite::testWholeTreeIsWrittenInTheOneLayout()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->checkpoint(true);
    const dqvn::Hash256 root_before = parent->root();
    parent.reset();

    const fs::path checkpoint_path = root("parent") / "nodes.dqvn";
    const std::string text = dqvn::read_file(checkpoint_path.string());
    CPPUNIT_ASSERT_EQUAL(std::string("DQVNTREE"), text.substr(0, 8));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(3), get_be32(text, 8));   // the one layout
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(16), get_be32(text, 12));  // tree depth
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(text, 16));  // shard bitmask
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(text, 18));  // shard value
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(dqvn::HashTree::kValueCount -
                                       dqvn::HashTree::kBucketCount),
                         get_be64(text, 28));
    // The header is 36 bytes, so the table of the whole tree starts there and
    // the root is its first value (8.1).  There is no root depth field: the mask
    // 0x0000 is the whole tree, whose depth is its popcount of 0.
    CPPUNIT_ASSERT(get_hash(text, 36) == root_before);

    std::unique_ptr<dqvn::HashTree> reopened = open_store_at(root("parent"));
    CPPUNIT_ASSERT_EQUAL(unsigned(0), reopened->root_depth());
    CPPUNIT_ASSERT(reopened->shard().is_valid());
    CPPUNIT_ASSERT(reopened->root() == root_before);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), reopened->stats().records);
    CPPUNIT_ASSERT_EQUAL(text, dqvn::read_file(checkpoint_path.string()));
}

// 8.2 and 8.3: a checkpoint of another version is not read.  The store rebuilds
// its table from the bucket files, which are the authority on which entries
// exist, and writes the layout this build knows -- so a store written by a build
// that knew the older layout is upgraded by being rebuilt once rather than
// interpreted.
void
HashTreeShardSuite::testACheckpointOfAnotherVersionIsRebuilt()
{
    std::unique_ptr<dqvn::HashTree> parent = open_parent_with_both_halves();
    parent->checkpoint(true);
    const dqvn::Hash256 root_before = parent->root();
    parent.reset();

    const fs::path checkpoint_path = root("parent") / "nodes.dqvn";
    const std::string current = dqvn::read_file(checkpoint_path.string());

    // An older file: the root depth field the version-2 layout carried, put back
    // in front of the mask and value, so the table it holds is the same and only
    // the header is the older shape.
    std::string older = current.substr(0, 16);
    older.append(4, '\0');
    older += current.substr(16);
    put_be32(older, 8, 2);
    put_be32(older, older.size() - 4, crc32c(older.substr(0, older.size() - 4)));
    CPPUNIT_ASSERT_EQUAL(std::size_t(current.size() + 4), older.size());
    write_file(checkpoint_path, older);

    std::unique_ptr<dqvn::HashTree> upgraded = open_store_at(root("parent"));
    CPPUNIT_ASSERT_EQUAL(unsigned(0), upgraded->root_depth());
    CPPUNIT_ASSERT(upgraded->root() == root_before);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6), upgraded->stats().records);

    // The file is this build's layout now: the older one was refused, the table
    // came from the files, and the checkpoint the open took names the whole tree
    // in the one layout (8.3).
    const std::string after = dqvn::read_file(checkpoint_path.string());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(3), get_be32(after, 8));
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(after, 16));
    CPPUNIT_ASSERT_EQUAL(current.size(), after.size());
    upgraded.reset();

    // And the store it describes opens as the store it was, from the checkpoint
    // rather than from a rebuild.
    std::unique_ptr<dqvn::HashTree> reopened = open_store_at(root("parent"));
    CPPUNIT_ASSERT(reopened->root() == root_before);
    CPPUNIT_ASSERT_EQUAL(after, dqvn::read_file(checkpoint_path.string()));
}
