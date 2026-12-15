// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the checkpoint and the journal of dqvn::HashTree
// (lib/src/HashTree.cpp; docs/hash-storage.md sections 8.2, 8.3, 16.5, 19.2):
// the byte layout of nodes.dqvn and of a journal record, the commit that writes
// a batch's records after the bucket appends they describe, replay at open, the
// checkpoint order and its truncation, the torn-tail rules on both files, and
// the startup baseline check in both directions.  Cases C1 to C10 of the
// document's test plan (21.3) are here, C6, C7 and C10 being the three rows of
// the crash matrix that belong to compaction (T16d, 16.5); C11 is the policy
// files (M8/M14).  The behaviour of compaction and of `erase()` beyond the
// crash rows is in the sibling test_hash_tree_evict.cpp.
//
// The entries are the same synthetic-but-structurally-exact submissions the
// sibling test_hash_tree_ops.cpp uses, and the journal and checkpoint bytes are
// built here by a second implementation of the layouts the document states, so
// a test that hands the store a hand-written checkpoint or journal record is
// checking the store against the layout rather than against itself.  A layout
// change that the store and this file disagree on fails loudly, which is the
// point of C8's known-answer style cases.
//
// Every store lives under its own dqvn_test::TempDir, and a test that needs a
// second store gives it a second root: the writer lock of 19.1 lets one store
// own a root at a time.

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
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

const char* const kStoreDirName = "submissions";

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

// --- files, lines and JSON, as test_hash_tree_ops.cpp reads them ---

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

std::string
read_file(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void
write_file(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

void
append_file(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary | std::ios::app);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

nlohmann::json
parse_line(const std::string& line)
{
    return nlohmann::json::parse(line);
}

// The seal of a bucket file's header (7.1), decoded from the base64 the header
// carries it in, so a test can build a journal record a compaction would write.
std::uint64_t
header_seal(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    std::string header;
    std::getline(in, header);
    const nlohmann::json fields = parse_line(header);
    const std::vector<std::uint8_t> bytes =
        dqvn::Base64::decode(fields.at("s").get<std::string>());
    if (bytes.size() != 8)
        throw std::runtime_error("test: a bucket seal must be 8 bytes");
    std::uint64_t seal = 0;
    for (std::uint8_t byte : bytes)
        seal = (seal << 8) | byte;
    return seal;
}

// --- the byte layouts the store writes, built here independently ---

void
put_be16(std::vector<std::uint8_t>& out, std::uint16_t value)
{
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value & 0xff));
}

void
put_be32(std::vector<std::uint8_t>& out, std::uint32_t value)
{
    for (int shift = 24; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xff));
}

void
put_be64(std::vector<std::uint8_t>& out, std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xff));
}

void
put_hash(std::vector<std::uint8_t>& out, const dqvn::Hash256& value)
{
    out.insert(out.end(), value.bytes().begin(), value.bytes().end());
}

std::uint16_t
get_be16(const std::string& text, std::size_t offset)
{
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(static_cast<std::uint8_t>(text[offset])) << 8) |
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
    return dqvn::Hash256::from_bytes(
        std::vector<std::uint8_t>(text.begin() + static_cast<std::ptrdiff_t>(offset),
                                  text.begin() + static_cast<std::ptrdiff_t>(offset) +
                                      dqvn::Hash256::kSize));
}

// CRC32C of the Castagnoli polynomial, which is what the store writes (8.2).
std::uint32_t
crc32c(const std::string& text)
{
    boost::crc_optimal<32, 0x1EDC6F41, 0xFFFFFFFF, 0xFFFFFFFF, true, true> crc;
    crc.process_bytes(text.data(), text.size());
    return static_cast<std::uint32_t>(crc.checksum());
}

// One journal record as a test builds or reads it (8.2).
struct TestJournalRecord
{
    std::uint64_t epoch = 0;
    std::uint16_t bucket = 0;
    std::uint64_t entry_count = 0;
    std::uint64_t committed_bytes = 0;
    std::uint64_t seal = 0;
    dqvn::Hash256 leaf;
    std::vector<dqvn::Hash256> removed;
    std::vector<dqvn::Hash256> added;
    std::vector<dqvn::Hash256> updated;
};

std::string
journal_record(const TestJournalRecord& record)
{
    std::vector<std::uint8_t> body;
    put_be64(body, record.epoch);
    put_be16(body, record.bucket);
    put_be64(body, record.entry_count);
    put_be64(body, record.committed_bytes);
    put_be64(body, record.seal);
    put_hash(body, record.leaf);
    put_be32(body, static_cast<std::uint32_t>(record.removed.size()));
    for (const dqvn::Hash256& id : record.removed)
        put_hash(body, id);
    put_be32(body, static_cast<std::uint32_t>(record.added.size()));
    for (const dqvn::Hash256& id : record.added)
        put_hash(body, id);
    put_be32(body, static_cast<std::uint32_t>(record.updated.size()));
    for (const dqvn::Hash256& id : record.updated)
        put_hash(body, id);

    std::vector<std::uint8_t> bytes;
    put_be32(bytes, static_cast<std::uint32_t>(body.size()));
    bytes.insert(bytes.end(), body.begin(), body.end());
    const std::string covered(bytes.begin(), bytes.end());
    put_be32(bytes, crc32c(covered));
    return std::string(bytes.begin(), bytes.end());
}

// Every record in a journal, checked against its own CRC: the reader a test uses
// to assert what the store committed.
std::vector<TestJournalRecord>
parse_journal(const std::string& text)
{
    std::vector<TestJournalRecord> records;
    std::size_t offset = 0;
    while (offset < text.size()) {
        const std::uint32_t length = get_be32(text, offset);
        const std::size_t end = offset + 4 + length + 4;
        if (end > text.size())
            throw std::runtime_error("test: a journal record runs past the end of the file");
        const std::uint32_t stored = get_be32(text, end - 4);
        if (stored != crc32c(text.substr(offset, 4 + length)))
            throw std::runtime_error("test: a journal record's CRC does not check out");

        TestJournalRecord record;
        std::size_t position = offset + 4;
        record.epoch = get_be64(text, position);
        position += 8;
        record.bucket = get_be16(text, position);
        position += 2;
        record.entry_count = get_be64(text, position);
        position += 8;
        record.committed_bytes = get_be64(text, position);
        position += 8;
        record.seal = get_be64(text, position);
        position += 8;
        record.leaf = get_hash(text, position);
        position += dqvn::Hash256::kSize;

        std::vector<dqvn::Hash256>* const lists[3] = {&record.removed, &record.added,
                                                      &record.updated};
        for (std::vector<dqvn::Hash256>* const list : lists) {
            const std::uint32_t count = get_be32(text, position);
            position += 4;
            for (std::uint32_t i = 0; i < count; ++i) {
                list->push_back(get_hash(text, position));
                position += dqvn::Hash256::kSize;
            }
        }
        if (position != end - 4)
            throw std::runtime_error("test: a journal record's id lists do not fill it");
        records.push_back(record);
        offset = end;
    }
    return records;
}

} // namespace

class HashTreeCrashSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashTreeCrashSuite);
    CPPUNIT_TEST(testReopenFromCheckpoint);
    CPPUNIT_TEST(testFirstStartLeavesACheckpoint);
    CPPUNIT_TEST(testCheckpointByteLayout);
    CPPUNIT_TEST(testBatchJournalRecords);
    CPPUNIT_TEST(testTornJournalTail);
    CPPUNIT_TEST(testTornBucketTail);
    CPPUNIT_TEST(testAppendedButNotJournaled);
    CPPUNIT_TEST(testCheckpointEpochSkipsOlderRecords);
    CPPUNIT_TEST(testCorruptCheckpointRebuilt);
    CPPUNIT_TEST(testCorruptJournalRecordDiscarded);
    CPPUNIT_TEST(testLostCheckpointAndJournal);
    CPPUNIT_TEST(testShortenedBucketRebuilt);
    CPPUNIT_TEST(testMissingBucketFileIsDamaged);
    CPPUNIT_TEST(testAutomaticCheckpointByTime);
    CPPUNIT_TEST(testCompactionCrashBeforeRename);
    CPPUNIT_TEST(testCompactionCrashAfterRename);
    CPPUNIT_TEST(testCompactionJournalRecord);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testReopenFromCheckpoint();
    void testFirstStartLeavesACheckpoint();
    void testCheckpointByteLayout();
    void testBatchJournalRecords();
    void testTornJournalTail();
    void testTornBucketTail();
    void testAppendedButNotJournaled();
    void testCheckpointEpochSkipsOlderRecords();
    void testCorruptCheckpointRebuilt();
    void testCorruptJournalRecordDiscarded();
    void testLostCheckpointAndJournal();
    void testShortenedBucketRebuilt();
    void testMissingBucketFileIsDamaged();
    void testAutomaticCheckpointByTime();
    void testCompactionCrashBeforeRename();
    void testCompactionCrashAfterRename();
    void testCompactionJournalRecord();

private:
    fs::path store_root() const { return dir_->path() / kStoreDirName; }
    fs::path bucket_path(std::uint16_t bucket) const
    {
        return dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
    }
    fs::path checkpoint_path() const { return store_root() / "nodes.dqvn"; }
    fs::path journal_path() const { return store_root() / "journal.dqvn"; }

    // A store under its own root.  The byte budget is far above what a test
    // commits and the interval is a day, so no checkpoint is taken unless a test
    // asks for one; a test that wants the cadence passes its own values.
    std::unique_ptr<dqvn::HashTree> open_store_at(const fs::path& root,
                                                 int checkpoint_mib = 64,
                                                 int checkpoint_interval = 86400) const
    {
        dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
        cfg.set_node_checkpoint_journal_mib(checkpoint_mib);
        cfg.set_node_checkpoint_interval_sec(checkpoint_interval);
        return dqvn::HashTree::open(root.string(), cfg);
    }

    std::unique_ptr<dqvn::HashTree> open_store() const { return open_store_at(store_root()); }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashTreeCrashSuite);

void
HashTreeCrashSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-hashtree-crash-");
}

void
HashTreeCrashSuite::tearDown()
{
    dir_.reset();
}

// C1 and 8.2: records and the root survive a clean close and reopen, and a
// restart that finds a checkpoint does not rewrite it.
void
HashTreeCrashSuite::testReopenFromCheckpoint()
{
    const dqvn::Entry first = make_entry(hash_in_bucket(0xa12f, 0x01), value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash_in_bucket(0x0f0f, 0x01),
                                          value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                          1765000060, "msg-2");

    dqvn::Hash256 root;
    std::uint64_t epoch = 0;
    std::string checkpoint_text;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({first, second}, outcomes);
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcomes[0].kind);
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcomes[1].kind);
        // One commit, so one epoch: the counter is per committed batch (8.2).
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), tree->epoch());
        CPPUNIT_ASSERT(tree->journal_bytes() > 0);

        // Not forced: there is a journal to record, so this writes one.  The
        // assertions below only hold if it did.
        tree->checkpoint(false);
        root = tree->root();
        epoch = tree->epoch();
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->journal_bytes());
        const dqvn::HashTree::TreeStats stats = tree->stats();
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), stats.records);
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), stats.buckets_with_records);
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), stats.epoch);
        checkpoint_text = read_file(checkpoint_path());
        CPPUNIT_ASSERT(checkpoint_text.size() > 2 * 1024 * 1024);
    }

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT(reopened->root() == root);
    CPPUNIT_ASSERT_EQUAL(epoch, reopened->epoch());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), reopened->journal_bytes());
    // The table came from the checkpoint rather than from a rescan, which is
    // visible: an open that rebuilds anything writes a new checkpoint, and this
    // one wrote nothing.
    CPPUNIT_ASSERT_EQUAL(checkpoint_text, read_file(checkpoint_path()));
    const std::vector<dqvn::Entry> entries{first, second};
    for (const dqvn::Entry& entry : entries) {
        const dqvn::HashTree::LookupResult found = reopened->lookup(entry.match_hash);
        CPPUNIT_ASSERT(found.found);
        CPPUNIT_ASSERT(!found.damaged_bucket);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
        CPPUNIT_ASSERT(found.entries[0].entry_id == entry.entry_id);
        CPPUNIT_ASSERT_EQUAL(entry.signed_core.dump(), found.entries[0].signed_core.dump());
    }
    const dqvn::HashTree::TreeStats stats = reopened->stats();
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), stats.records);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), stats.repaired_tails);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), stats.damaged_buckets);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), stats.repaired_journals);

    // The same entry again is still a duplicate, so the table is the one the
    // files hold and not an empty table that lost its records.
    dqvn::HashTree::InsertOutcome outcome;
    reopened->insert_or_append(first, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
}

// 8.2 and gh issue #46: an open that loaded no checkpoint is checkpointed before
// it returns, which the document states as one rule with two cases -- a table
// that had to be rebuilt from the files, and one that had no checkpoint to load.
// The second is a first start on an empty root, and it used to leave without a
// `nodes.dqvn`, so the rule and the code disagreed.
void
HashTreeCrashSuite::testFirstStartLeavesACheckpoint()
{
    dqvn::Hash256 root;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        CPPUNIT_ASSERT_MESSAGE("a first start on an empty root must leave a checkpoint",
                               fs::exists(checkpoint_path()));
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->stats().records);
        root = tree->root();
    }

    // It is the empty tree's own checkpoint: the header, every interior node of
    // the whole tree, no bucket row at all, and the CRC (8.2).
    const std::string text = read_file(checkpoint_path());
    const std::uint64_t node_count = dqvn::HashTree::kValueCount - dqvn::HashTree::kBucketCount;
    // magic | u32 version | u32 depth | u16 shardBitmask | u16 shardValue
    // | u64 epoch | u64 nodeCount, so the node values begin at byte 36.  There
    // is no root depth field: the shard root's depth is the popcount of the
    // mask, and the whole tree is the mask 0x0000 at depth 0.
    const std::size_t nodes_offset = 8 + 4 + 4 + 2 + 2 + 8 + 8;
    CPPUNIT_ASSERT_EQUAL(std::string("DQVNTREE"), text.substr(0, 8));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(3), get_be32(text, 8));    // format version
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(16), get_be32(text, 12));  // tree depth
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(text, 16));  // shard bitmask
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(text, 18));  // shard value
    CPPUNIT_ASSERT_EQUAL(node_count, get_be64(text, 28));
    CPPUNIT_ASSERT_EQUAL(root.to_hex(), get_hash(text, nodes_offset).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), get_be64(text, nodes_offset + node_count * 32));
    CPPUNIT_ASSERT_EQUAL(std::size_t(nodes_offset + node_count * 32 + 8 + 4), text.size());
    CPPUNIT_ASSERT_EQUAL(crc32c(text.substr(0, text.size() - 4)), get_be32(text, text.size() - 4));

    // The next start reads that file rather than rebuilding the table: an open
    // that rebuilt anything writes a checkpoint of its own, so the bytes being
    // the same is what says this one wrote nothing (8.3).
    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT(reopened->root() == root);
    CPPUNIT_ASSERT_EQUAL(text, read_file(checkpoint_path()));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), reopened->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), reopened->stats().repaired_journals);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), reopened->stats().damaged_buckets);
}

// 8.2: the checkpoint's bytes are the layout the document states, field for
// field, and the CRC covers all of them.  A change to the layout, the level
// order of the node values, or the CRC's parameters fails here.
void
HashTreeCrashSuite::testCheckpointByteLayout()
{
    const dqvn::Entry low = make_entry(hash_in_bucket(0x0102, 0x01), value_with_tag(0x40, 0x01),
                                       value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                       1765000000, "msg-low");
    const dqvn::Entry high = make_entry(hash_in_bucket(0xf0f0, 0x01), value_with_tag(0x40, 0x02),
                                        value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                        1765000060, "msg-high");

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({low, high}, outcomes);
    tree->checkpoint(true);

    const std::string text = read_file(checkpoint_path());
    const std::uint64_t node_count = dqvn::HashTree::kValueCount - dqvn::HashTree::kBucketCount;
    // magic | u32 version | u32 depth | u16 shardBitmask | u16 shardValue
    // | u64 epoch | u64 nodeCount, so the node values begin at byte 36.  There
    // is one layout now, and a store that serves the whole tree names it as the
    // shard at depth 0 with an empty mask and an empty value (8.2); the depth of
    // a shard's root is the popcount of its mask, not a field of the file.
    const std::size_t nodes_offset = 8 + 4 + 4 + 2 + 2 + 8 + 8;
    const std::size_t rows_offset = nodes_offset + node_count * dqvn::Hash256::kSize;
    const std::size_t row_size = 2 + 8 + 8 + 4 + dqvn::Hash256::kSize;

    CPPUNIT_ASSERT_EQUAL(std::string("DQVNTREE"), text.substr(0, 8));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(3), get_be32(text, 8));   // format version
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(16), get_be32(text, 12));  // tree depth
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(text, 16));  // shard bitmask
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0000), get_be16(text, 18));  // shard value
    CPPUNIT_ASSERT_EQUAL(tree->epoch(), get_be64(text, 20));
    CPPUNIT_ASSERT_EQUAL(node_count, get_be64(text, 28));
    CPPUNIT_ASSERT_EQUAL(std::size_t(nodes_offset + node_count * dqvn::Hash256::kSize + 8 +
                                     2 * row_size + 4),
                         text.size());

    // The node values are the table's, in level order (8.1): a value's index in
    // the file is 2^level - 1 + pos, so level 0 is the root and level 16 would be
    // a leaf, which lives in a row instead.
    CPPUNIT_ASSERT_EQUAL(tree->root().to_hex(), get_hash(text, nodes_offset).to_hex());
    const unsigned levels[5] = {0, 1, 5, 11, 15};
    const std::uint32_t positions[5] = {0, 1, 0, 1234, 32767};
    for (std::size_t i = 0; i < 5; ++i) {
        const std::uint32_t index =
            dqvn::HashTree::value_index(levels[i], positions[i]);
        const dqvn::Hash256 expected = tree->value(levels[i], positions[i]);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("level " + std::to_string(levels[i]) + " position " +
                                         std::to_string(positions[i]),
                                     expected.to_hex(),
                                     get_hash(text, nodes_offset + index * 32).to_hex());
    }

    // Two rows, in ascending bucket order, one per non-empty bucket (6.3).
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), get_be64(text, rows_offset));
    const std::uint16_t buckets[2] = {0x0102, 0xf0f0};
    for (std::size_t row = 0; row < 2; ++row) {
        const std::size_t offset = rows_offset + 8 + row * row_size;
        CPPUNIT_ASSERT_EQUAL(buckets[row], get_be16(text, offset));
        CPPUNIT_ASSERT_EQUAL(tree->bucket_meta(buckets[row]).byte_size,
                             get_be64(text, offset + 2));
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), get_be64(text, offset + 10));
        // Nothing is dirty at a checkpoint: the file it names has been fsynced.
        CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), get_be32(text, offset + 18));
        CPPUNIT_ASSERT_EQUAL(tree->value(dqvn::HashTree::kDepth, buckets[row]).to_hex(),
                             get_hash(text, offset + 22).to_hex());
    }

    // The trailing CRC32C covers every byte before it (8.2).
    CPPUNIT_ASSERT_EQUAL(crc32c(text.substr(0, text.size() - 4)), get_be32(text, text.size() - 4));

    // Flipping one byte of the body is caught, which is what makes the CRC worth
    // writing: the store must not read a corrupted table, it rebuilds from the
    // bucket files instead.
    const dqvn::Hash256 root = tree->root();
    tree.reset();
    std::string corrupted = text;
    corrupted[rows_offset + 20] = static_cast<char>(corrupted[rows_offset + 20] ^ 0x01);
    write_file(checkpoint_path(), corrupted);
    std::unique_ptr<dqvn::HashTree> after = open_store();
    CPPUNIT_ASSERT(after->root() == root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), after->stats().records);
}

// 8.2: a batch produces one record per bucket it touched, all at one epoch, and
// the record carries the committed length, the seal, the leaf and the ids of
// what changed.  A later reframing is an update rather than an add.
void
HashTreeCrashSuite::testBatchJournalRecords()
{
    const dqvn::Entry one = make_entry(hash_in_bucket(0x0a0a, 0x01), value_with_tag(0x40, 0x01),
                                       value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                       1765000000, "msg-1");
    const dqvn::Entry two = make_entry(hash_in_bucket(0x0b0b, 0x01), value_with_tag(0x40, 0x02),
                                       value_with_tag(0x20, 0x02), signature_with_tag(0x61), 1,
                                       1765000300, "msg-2");
    const dqvn::Entry three = make_entry(hash_in_bucket(0x0c0c, 0x01),
                                         value_with_tag(0x40, 0x03),
                                         value_with_tag(0x20, 0x03), signature_with_tag(0x62), 2,
                                         1765000600, "msg-3");

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({one, two, three}, outcomes);

    // Three entries, three buckets, three records, one epoch, and a file each
    // written once (9.5).
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), tree->stats().buckets_with_records);
    const std::vector<TestJournalRecord> records = parse_journal(read_file(journal_path()));
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), records.size());
    const std::vector<dqvn::Entry> entries{one, two, three};
    for (std::size_t index = 0; index < records.size(); ++index) {
        const TestJournalRecord& record = records[index];
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), record.epoch);
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::bucket_of(entries[index].match_hash),
                             record.bucket);
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), record.entry_count);
        CPPUNIT_ASSERT_EQUAL(tree->bucket_meta(record.bucket).byte_size, record.committed_bytes);
        CPPUNIT_ASSERT_EQUAL(header_seal(bucket_path(record.bucket)), record.seal);
        CPPUNIT_ASSERT_EQUAL(tree->value(dqvn::HashTree::kDepth, record.bucket).to_hex(),
                             record.leaf.to_hex());
        CPPUNIT_ASSERT(record.removed.empty());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.added.size());
        CPPUNIT_ASSERT(record.added[0] == entries[index].entry_id);
        CPPUNIT_ASSERT(record.updated.empty());
    }
    // The journal's length is the sum of its records, which is what the
    // checkpoint cadence measures (8.2).
    std::uint64_t expected_bytes = 0;
    for (const TestJournalRecord& record : records)
        expected_bytes += journal_record(record).size();
    CPPUNIT_ASSERT_EQUAL(expected_bytes, tree->journal_bytes());

    // The same award framed later is an update of the stored copy: one record
    // for the bucket, with the id in the update list and not the add list, and
    // the seal of the file the rewrite created (7.1, 9.4).
    dqvn::Entry later = one;
    later.signed_core["issuedAt"] = static_cast<std::int64_t>(1765000900);
    later.signed_core["msgId"] = "msg-1-again";
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(later, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kUpdated, outcome.kind);

    const std::vector<TestJournalRecord> after = parse_journal(read_file(journal_path()));
    CPPUNIT_ASSERT_EQUAL(std::size_t(4), after.size());
    const TestJournalRecord& update = after[3];
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), update.epoch);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::bucket_of(one.match_hash), update.bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), update.entry_count);
    CPPUNIT_ASSERT_EQUAL(tree->bucket_meta(update.bucket).byte_size, update.committed_bytes);
    CPPUNIT_ASSERT_EQUAL(header_seal(bucket_path(update.bucket)), update.seal);
    CPPUNIT_ASSERT(update.added.empty());
    CPPUNIT_ASSERT(update.removed.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), update.updated.size());
    CPPUNIT_ASSERT(update.updated[0] == one.entry_id);
    // A rewrite gave the file a new seal, and the record carries it (16.5).
    CPPUNIT_ASSERT(update.seal != records[0].seal);
}

// C3 and 8.2: a journal whose last record was cut short replays to the last
// record whose CRC checks out, and the partial record is cut away.
void
HashTreeCrashSuite::testTornJournalTail()
{
    const dqvn::Entry entry = make_entry(hash_in_bucket(0x2345, 0x01), value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");

    dqvn::Hash256 root;
    std::uint64_t epoch = 0;
    dqvn::Hash256 leaf;
    std::uint64_t committed = 0;
    std::string checkpoint_text;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);
        tree->checkpoint(true);
        root = tree->root();
        epoch = tree->epoch();
        leaf = tree->value(dqvn::HashTree::kDepth, 0x2345);
        committed = tree->bucket_meta(0x2345).byte_size;
        checkpoint_text = read_file(checkpoint_path());
    }

    // A journal holding a record the checkpoint already accounts for, and the
    // first 100 bytes of the record that would follow it: a crash mid-write.
    TestJournalRecord whole;
    whole.epoch = epoch + 1;
    whole.bucket = 0x2345;
    whole.entry_count = 1;
    whole.committed_bytes = committed;
    whole.seal = header_seal(bucket_path(0x2345));
    whole.leaf = leaf;
    whole.added.push_back(entry.entry_id);
    const std::string whole_bytes = journal_record(whole);

    TestJournalRecord torn;
    torn.epoch = epoch + 2;
    torn.bucket = 0x2345;
    torn.entry_count = 1;
    torn.committed_bytes = committed;
    torn.seal = whole.seal;
    torn.leaf = leaf;
    torn.added.push_back(entry.entry_id);
    const std::string torn_bytes = journal_record(torn);
    // The fragment is long enough to look like the beginning of a record, and
    // the length field it carries points past the bytes the file holds: the case
    // a reader must treat as a torn tail rather than as a record to interpret.
    CPPUNIT_ASSERT(torn_bytes.size() > 100);
    CPPUNIT_ASSERT(get_be32(torn_bytes, 0) > 100 - 8);

    write_file(journal_path(), whole_bytes + torn_bytes.substr(0, 100));
    CPPUNIT_ASSERT_EQUAL(whole_bytes.size() + 100, read_file(journal_path()).size());

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    // The partial record is gone and the whole one was applied, which changed
    // nothing the checkpoint did not already say.
    CPPUNIT_ASSERT_EQUAL(whole_bytes.size(), read_file(journal_path()).size());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->stats().repaired_journals);
    CPPUNIT_ASSERT_EQUAL(epoch + 1, reopened->epoch());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(whole_bytes.size()), reopened->journal_bytes());
    CPPUNIT_ASSERT(reopened->root() == root);
    CPPUNIT_ASSERT_EQUAL(checkpoint_text, read_file(checkpoint_path()));
    const dqvn::HashTree::LookupResult found = reopened->lookup(entry.match_hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT(!found.damaged_bucket);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
    CPPUNIT_ASSERT(found.entries[0].entry_id == entry.entry_id);
}

// C2 and 19.2: a partial line at the end of a bucket file is not damage and is
// not read; the next append cuts it back.
void
HashTreeCrashSuite::testTornBucketTail()
{
    const dqvn::Entry entry = make_entry(hash_in_bucket(0xcccc, 0x01), value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry other = make_entry(hash_in_bucket(0xcccc, 0x01),
                                         value_with_tag(0x40, 0x02),
                                         value_with_tag(0x20, 0x02), signature_with_tag(0x61), 1,
                                         1765000060, "msg-2");

    std::uint64_t committed = 0;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);
        tree->checkpoint(true);
        committed = tree->bucket_meta(0xcccc).byte_size;
    }

    append_file(bucket_path(0xcccc), "{\"hash\":\"cccc");
    CPPUNIT_ASSERT(fs::file_size(bucket_path(0xcccc)) > committed);

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    // The committed length still matches the table, so this is a torn tail
    // rather than a bucket to rebuild (8.4).
    const dqvn::HashTree::LookupResult found = reopened->lookup(entry.match_hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT(!found.damaged_bucket);
    CPPUNIT_ASSERT_EQUAL(committed, reopened->bucket_meta(0xcccc).byte_size);
    // Nothing was repaired by the open, and the partial bytes are still there:
    // the repair belongs to the next append (9.4).
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), reopened->stats().repaired_tails);
    CPPUNIT_ASSERT(fs::file_size(bucket_path(0xcccc)) > committed);
    CPPUNIT_ASSERT(reopened->bucket_meta(0xcccc).flags & dqvn::HashTree::kBucketTornTail);

    dqvn::HashTree::InsertOutcome outcome;
    reopened->insert_or_append(other, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kAppendedHash, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->stats().repaired_tails);
    // The file now ends at a line boundary and every line of it is a complete
    // JSON object: the partial text was not merged into the line after it.
    const std::string text = read_file(bucket_path(0xcccc));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), text.size() - text.rfind('\n'));
    const std::vector<std::string> lines = bucket_lines(store_root(), 0xcccc);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), lines.size());
    for (const std::string& line : lines) {
        bool parsed = true;
        try {
            parse_line(line);
        } catch (const std::exception&) {
            parsed = false;
        }
        CPPUNIT_ASSERT_MESSAGE("every line must be complete JSON: " + line, parsed);
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(2),
                         reopened->lookup(entry.match_hash).entries.size());
}

// C4 and 8.3: a bucket file that grew past the table's baseline is an append
// whose journal record never landed, and the startup check recovers it.
void
HashTreeCrashSuite::testAppendedButNotJournaled()
{
    const dqvn::Entry first = make_entry(hash_in_bucket(0x7770, 0x01),
                                         value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash_in_bucket(0x7770, 0x02),
                                          value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                          1765000060, "msg-2");
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(first, outcome);
        tree->checkpoint(true);
    }

    // A line appended by a run that crashed before it journaled it: the file is
    // longer than the committed length the checkpoint holds.
    dqvn::Entry written = second;
    written.submitted = static_cast<std::uint64_t>(dqvn::now());
    append_file(bucket_path(0x7770), written.to_line());

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    const dqvn::HashTree::LookupResult found = reopened->lookup(second.match_hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT(!found.damaged_bucket);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
    CPPUNIT_ASSERT(found.entries[0].entry_id == second.entry_id);
    CPPUNIT_ASSERT(reopened->lookup(first.match_hash).found);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), reopened->stats().records);
    // The recovered row is what the open just wrote a checkpoint for, so the
    // journal is empty again.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), reopened->journal_bytes());
    const std::string checkpoint_text = read_file(checkpoint_path());

    // A store that received both entries normally has the same root: the table
    // is what the files hold and not what the lost journal record said.
    const fs::path reference_root = dir_->path() / "reference";
    {
        std::unique_ptr<dqvn::HashTree> reference = open_store_at(reference_root);
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        reference->insert_batch({first, second}, outcomes);
        CPPUNIT_ASSERT(reference->root() == reopened->root());
    }

    // And the checkpoint the open wrote is used by the next start, which does
    // not rewrite it.
    reopened.reset();
    std::unique_ptr<dqvn::HashTree> again = open_store();
    CPPUNIT_ASSERT_EQUAL(checkpoint_text, read_file(checkpoint_path()));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), again->stats().records);
}

// C5 and 19.2: a crash between a checkpoint's rename and its journal truncation
// leaves records the checkpoint already holds, and replay skips them rather
// than applying them a second time.
void
HashTreeCrashSuite::testCheckpointEpochSkipsOlderRecords()
{
    const dqvn::Entry entry = make_entry(hash_in_bucket(0x3131, 0x01), value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");

    dqvn::Hash256 root;
    dqvn::Hash256 leaf;
    std::uint64_t epoch = 0;
    std::uint64_t committed = 0;
    std::uint64_t seal = 0;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);
        tree->checkpoint(true);
        root = tree->root();
        epoch = tree->epoch();
        leaf = tree->value(dqvn::HashTree::kDepth, 0x3131);
        committed = tree->bucket_meta(0x3131).byte_size;
        seal = header_seal(bucket_path(0x3131));
    }

    // A record at the checkpoint's own epoch, claiming a wrong leaf and count
    // but the committed length the table has, so an implementation that applied
    // it would not be corrected by the length check: the row would simply be
    // wrong and the root with it.
    TestJournalRecord stale;
    stale.epoch = epoch;
    stale.bucket = 0x3131;
    stale.entry_count = 999;
    stale.committed_bytes = committed;
    stale.seal = seal;
    stale.leaf = value_with_tag(0xaa, 0xbb);
    stale.added.push_back(entry.entry_id);
    write_file(journal_path(), journal_record(stale));

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT(reopened->root() == root);
    CPPUNIT_ASSERT_EQUAL(epoch, reopened->epoch());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->bucket_meta(0x3131).entry_count);
    CPPUNIT_ASSERT(reopened->value(dqvn::HashTree::kDepth, 0x3131) == leaf);
    const dqvn::HashTree::LookupResult found = reopened->lookup(entry.match_hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT(!found.damaged_bucket);
    // Every record was at or below the checkpoint's epoch, so the journal
    // describes nothing the checkpoint does not already hold and is truncated.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), reopened->journal_bytes());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), read_file(journal_path()).size());
}

// 8.3: a checkpoint that cannot be read is not a failure, it is a rebuild.
void
HashTreeCrashSuite::testCorruptCheckpointRebuilt()
{
    const dqvn::Entry first = make_entry(hash_in_bucket(0x4040, 0x01),
                                         value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash_in_bucket(0x4141, 0x01),
                                          value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                          1765000060, "msg-2");
    dqvn::Hash256 root;
    std::string checkpoint_text;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({first, second}, outcomes);
        tree->checkpoint(true);
        root = tree->root();
        checkpoint_text = read_file(checkpoint_path());
    }

    // One flipped byte in the node table: the CRC no longer checks out, so the
    // table is rebuilt from the bucket files, which are the authority.
    std::string corrupt = checkpoint_text;
    corrupt[1000] = static_cast<char>(corrupt[1000] ^ 0x40);
    write_file(checkpoint_path(), corrupt);
    std::unique_ptr<dqvn::HashTree> rebuilt = open_store();
    CPPUNIT_ASSERT(rebuilt->root() == root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), rebuilt->stats().records);
    CPPUNIT_ASSERT(rebuilt->lookup(first.match_hash).found);
    CPPUNIT_ASSERT(rebuilt->lookup(second.match_hash).found);
    // The open wrote a checkpoint of the table it rebuilt, so the next start
    // reads one instead of scanning the files again.
    const std::string rebuilt_text = read_file(checkpoint_path());
    CPPUNIT_ASSERT(rebuilt_text != corrupt);
    CPPUNIT_ASSERT_EQUAL(checkpoint_text.size(), rebuilt_text.size());
    rebuilt.reset();

    std::unique_ptr<dqvn::HashTree> again = open_store();
    CPPUNIT_ASSERT(again->root() == root);
    CPPUNIT_ASSERT_EQUAL(rebuilt_text, read_file(checkpoint_path()));

    // A checkpoint that was truncated rather than corrupted fails the length
    // check instead of the CRC, and is repaired the same way.
    again.reset();
    write_file(checkpoint_path(), checkpoint_text.substr(0, 100));
    std::unique_ptr<dqvn::HashTree> from_short = open_store();
    CPPUNIT_ASSERT(from_short->root() == root);
    CPPUNIT_ASSERT(from_short->lookup(first.match_hash).found);
    CPPUNIT_ASSERT(from_short->lookup(second.match_hash).found);
}

// 8.2 and 8.3: a journal record that is bad but is not the final one makes the
// journal untrustworthy, so the journal is discarded whole and the table is
// rebuilt from the bucket files, which lose nothing.
void
HashTreeCrashSuite::testCorruptJournalRecordDiscarded()
{
    const dqvn::Entry first = make_entry(hash_in_bucket(0x5050, 0x01),
                                         value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash_in_bucket(0x5151, 0x01),
                                          value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                          1765000060, "msg-2");
    const dqvn::Entry third = make_entry(hash_in_bucket(0x5252, 0x01),
                                         value_with_tag(0x40, 0x03),
                                         value_with_tag(0x20, 0x03), signature_with_tag(0x62), 0,
                                         1765000120, "msg-3");

    dqvn::Hash256 root;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(first, outcome);
        // The checkpoint covers the first submission; the two that follow are
        // journal records on top of it, so there is something to replay.
        tree->checkpoint(true);
        tree->insert_or_append(second, outcome);
        tree->insert_or_append(third, outcome);
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), tree->epoch());
        root = tree->root();
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), parse_journal(read_file(journal_path())).size());
    }

    // Corrupt the first of the two records, one that is not the last: the store
    // can no longer tell which of the remaining bytes were written and which
    // were corrupted.
    std::string journal = read_file(journal_path());
    CPPUNIT_ASSERT(get_be32(journal, 0) + 8 < journal.size());
    journal[20] = static_cast<char>(journal[20] ^ 0x01);
    write_file(journal_path(), journal);

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->stats().repaired_journals);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), read_file(journal_path()).size());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), reopened->journal_bytes());
    CPPUNIT_ASSERT(reopened->root() == root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), reopened->stats().records);
    for (const dqvn::Entry& entry : {first, second, third}) {
        const dqvn::HashTree::LookupResult found = reopened->lookup(entry.match_hash);
        CPPUNIT_ASSERT(found.found);
        CPPUNIT_ASSERT(!found.damaged_bucket);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
        CPPUNIT_ASSERT(found.entries[0].entry_id == entry.entry_id);
    }
    // The rebuild wrote a checkpoint, so the journal was truncated for that
    // reason too; what matters is that the records it could not read did not
    // stop the store and did not change the set it holds.
    CPPUNIT_ASSERT(fs::exists(checkpoint_path()));
}

// C8 and 8.3: a lost checkpoint, or a lost checkpoint and journal, is repaired
// by scanning the bucket files.
void
HashTreeCrashSuite::testLostCheckpointAndJournal()
{
    const dqvn::Entry first = make_entry(hash_in_bucket(0x6060, 0x01),
                                         value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash_in_bucket(0x6161, 0x01),
                                          value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                          1765000060, "msg-2");
    dqvn::Hash256 root;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({first, second}, outcomes);
        tree->checkpoint(true);
        root = tree->root();
    }

    // Both derived files gone: the bucket files are then the only record, and a
    // full scan rebuilds the same table, so the same root.
    fs::remove(checkpoint_path());
    fs::remove(journal_path());
    std::unique_ptr<dqvn::HashTree> rebuilt = open_store();
    CPPUNIT_ASSERT(rebuilt->root() == root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), rebuilt->stats().records);
    CPPUNIT_ASSERT(rebuilt->lookup(first.match_hash).found);
    CPPUNIT_ASSERT(rebuilt->lookup(second.match_hash).found);
    // The rebuild wrote a checkpoint, so the next start has one.
    CPPUNIT_ASSERT(fs::exists(checkpoint_path()));
    const std::string checkpoint_text = read_file(checkpoint_path());
    rebuilt.reset();

    // A journal with no checkpoint to attach to is discarded rather than
    // applied: its records describe deltas from a state this store does not
    // have (8.3).
    fs::remove(checkpoint_path());
    TestJournalRecord orphan;
    orphan.epoch = 7;
    orphan.bucket = 0x6060;
    orphan.entry_count = 999;
    orphan.committed_bytes = 1;
    orphan.leaf = value_with_tag(0xcc, 0xdd);
    write_file(journal_path(), journal_record(orphan));
    std::unique_ptr<dqvn::HashTree> from_files = open_store();
    CPPUNIT_ASSERT(from_files->root() == root);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), read_file(journal_path()).size());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), from_files->stats().repaired_journals);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), from_files->bucket_meta(0x6060).entry_count);
    CPPUNIT_ASSERT(from_files->lookup(first.match_hash).found);
    // The scan wrote the checkpoint the first rebuild had, so nothing on disk
    // depends on which of the two ways the table was recovered.
    CPPUNIT_ASSERT_EQUAL(checkpoint_text, read_file(checkpoint_path()));
}

// C9 and 8.3: a bucket file shorter than the baseline is not accepted as
// short-but-valid while the store runs, and at a start it is the file that wins
// -- the removed records are gone from this node and a sync repairs them.
void
HashTreeCrashSuite::testShortenedBucketRebuilt()
{
    const dqvn::Entry first = make_entry(hash_in_bucket(0x7070, 0x01),
                                         value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash_in_bucket(0x7070, 0x02),
                                          value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                          1765000060, "msg-2");

    dqvn::Hash256 survivor_root;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({first, second}, outcomes);
        tree->checkpoint(true);

        // While the store runs, a file that no longer matches the table is
        // damage, not a shorter bucket: a growth-only check would call it
        // healthy and serve the records the table still believes in.
        const std::vector<std::string> lines = bucket_lines(store_root(), 0x7070);
        CPPUNIT_ASSERT_EQUAL(std::size_t(3), lines.size());
        write_file(bucket_path(0x7070), lines[0] + "\n" + lines[1] + "\n");
        CPPUNIT_ASSERT(fs::file_size(bucket_path(0x7070)) < tree->bucket_meta(0x7070).byte_size);
        CPPUNIT_ASSERT(tree->lookup(second.match_hash).damaged_bucket);
        CPPUNIT_ASSERT(!tree->lookup(second.match_hash).found);

        // A store holding only the surviving entry has the root the shortened
        // file implies, and it is what the reopened store must agree with.
        const fs::path reference_root = dir_->path() / "reference";
        std::unique_ptr<dqvn::HashTree> reference = open_store_at(reference_root);
        dqvn::HashTree::InsertOutcome outcome;
        reference->insert_or_append(first, outcome);
        survivor_root = reference->root();
    }

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    // The file is the authority on which entries exist, so the shorter one is
    // adopted: the record whose line is gone is gone, and the store says so
    // rather than reporting damage forever.
    const dqvn::HashTree::LookupResult gone = reopened->lookup(second.match_hash);
    CPPUNIT_ASSERT(!gone.found);
    CPPUNIT_ASSERT(!gone.damaged_bucket);
    CPPUNIT_ASSERT(reopened->lookup(first.match_hash).found);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->bucket_meta(0x7070).entry_count);
    CPPUNIT_ASSERT(reopened->root() == survivor_root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), reopened->stats().records);
}

// 8.3 and 9.1: a bucket whose file is missing while the table says it held
// entries is damage, at a start and at a lookup, rather than an empty bucket.
void
HashTreeCrashSuite::testMissingBucketFileIsDamaged()
{
    const dqvn::Entry entry = make_entry(hash_in_bucket(0x8181, 0x01), value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");

    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);
        tree->checkpoint(true);
        CPPUNIT_ASSERT(tree->lookup(entry.match_hash).found);

        // The file disappears behind the store's back.
        fs::remove(bucket_path(0x8181));
        const dqvn::HashTree::LookupResult damaged = tree->lookup(entry.match_hash);
        CPPUNIT_ASSERT(damaged.damaged_bucket);
        CPPUNIT_ASSERT(!damaged.found);
        CPPUNIT_ASSERT(damaged.entries.empty());
        CPPUNIT_ASSERT(!tree->contains(entry.match_hash));
    }

    // At a start, the checkpoint's row says the bucket held an entry, so the
    // missing file is damage rather than the empty bucket a bucket with no row
    // and no file would be.
    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    const dqvn::HashTree::LookupResult damaged = reopened->lookup(entry.match_hash);
    CPPUNIT_ASSERT(damaged.damaged_bucket);
    CPPUNIT_ASSERT(!damaged.found);
    CPPUNIT_ASSERT(reopened->stats().damaged_buckets >= 1);
    // It is not silently stored as an empty bucket either.
    CPPUNIT_ASSERT(reopened->bucket_meta(0x8181).byte_size > 0);
}

// DQ18 and 8.2: the time half of the checkpoint cadence.  The byte half compares
// the same journal length against node.checkpointJournalMiB, which a test cannot
// reach without committing sixteen megabytes.
void
HashTreeCrashSuite::testAutomaticCheckpointByTime()
{
    const dqvn::Entry first = make_entry(hash_in_bucket(0x9090, 0x01),
                                         value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash_in_bucket(0x9191, 0x01),
                                          value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                          1765000060, "msg-2");

    dqvn::Hash256 root;
    {
        // A long interval: a commit does not checkpoint, however many there are.
        std::unique_ptr<dqvn::HashTree> tree = open_store_at(store_root(), 64, 3600);
        // The open wrote the checkpoint a store with none to load gets (8.2), and
        // this keeps its bytes: the commit below must not replace them, or the
        // cadence would be checkpointing on every commit.
        const std::string opened_checkpoint = read_file(checkpoint_path());
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(first, outcome);
        CPPUNIT_ASSERT(tree->journal_bytes() > 0);
        CPPUNIT_ASSERT_EQUAL(opened_checkpoint, read_file(checkpoint_path()));
        tree->checkpoint(true);
        root = tree->root();
    }

    // A one second interval, and a commit after it: the commit takes the
    // checkpoint, which is the only way the journal can end up empty at an epoch
    // this small with a byte budget of 64 MiB.
    std::unique_ptr<dqvn::HashTree> tree = open_store_at(store_root(), 64, 1);
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(second, outcome);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    const dqvn::Entry third = make_entry(hash_in_bucket(0x9292, 0x01),
                                         value_with_tag(0x40, 0x03),
                                         value_with_tag(0x20, 0x03), signature_with_tag(0x62), 0,
                                         1765000120, "msg-3");
    tree->insert_or_append(third, outcome);

    CPPUNIT_ASSERT(fs::exists(checkpoint_path()));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->journal_bytes());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), tree->stats().records);
    CPPUNIT_ASSERT(tree->root() != root);
    const std::string checkpoint_text = read_file(checkpoint_path());
    tree.reset();

    // The checkpoint the cadence took is the one the next start reads.
    std::unique_ptr<dqvn::HashTree> reopened = open_store_at(store_root(), 64, 1);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), reopened->stats().records);
    CPPUNIT_ASSERT_EQUAL(checkpoint_text, read_file(checkpoint_path()));
    CPPUNIT_ASSERT(reopened->lookup(first.match_hash).found);
    CPPUNIT_ASSERT(reopened->lookup(second.match_hash).found);
    CPPUNIT_ASSERT(reopened->lookup(third.match_hash).found);
}

// C6 and 19.2: a compaction that crashed before its rename leaves the temp file
// it was building in tmp/ and the original bucket untouched.  The next start
// removes the temp and serves the entries, which is what "the rename is the last
// step" buys.
void
HashTreeCrashSuite::testCompactionCrashBeforeRename()
{
    const dqvn::Entry first = make_entry(hash_in_bucket(0x1234, 0x01),
                                         value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash_in_bucket(0x1234, 0x02),
                                          value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                          1765000060, "msg-2");

    dqvn::Hash256 root;
    std::uint64_t committed = 0;
    std::string bucket_text;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({first, second}, outcomes);
        tree->checkpoint(true);
        root = tree->root();
        committed = tree->bucket_meta(0x1234).byte_size;
        bucket_text = read_file(bucket_path(0x1234));
        CPPUNIT_ASSERT_EQUAL(committed, static_cast<std::uint64_t>(bucket_text.size()));
    }

    // What a crash in the middle of a compaction leaves behind: the temp file
    // the rewrite was writing, named for its bucket and its seal (7), still
    // partial because the rename into the bucket's directory never ran.
    const fs::path temp = store_root() / "tmp" / "1234.0102030405060708.tmp";
    write_file(temp, "{\"bk\":\"1234\",\"v\":1,\"n\":1,\"d\":\"AAAA");
    CPPUNIT_ASSERT(fs::exists(temp));

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    // The temp file is gone, the bucket is byte for byte what it was, and
    // nothing was rebuilt or counted as a repair: the cleanup is not a repair.
    CPPUNIT_ASSERT(!fs::exists(temp));
    CPPUNIT_ASSERT_EQUAL(bucket_text, read_file(bucket_path(0x1234)));
    CPPUNIT_ASSERT_EQUAL(committed, reopened->bucket_meta(0x1234).byte_size);
    CPPUNIT_ASSERT(reopened->root() == root);
    const dqvn::HashTree::LookupResult first_found = reopened->lookup(first.match_hash);
    CPPUNIT_ASSERT(first_found.found);
    CPPUNIT_ASSERT(!first_found.damaged_bucket);
    CPPUNIT_ASSERT(reopened->lookup(second.match_hash).found);
    const dqvn::HashTree::TreeStats stats = reopened->stats();
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), stats.records);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), stats.damaged_buckets);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), stats.repaired_journals);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), stats.repaired_tails);
}

// C7 and 19.2: a crash after a compaction's rename but before its journal record
// leaves a file the checkpoint has not heard about.  The bucket file is the
// authority (8.3), so the next start rescans it and the removal survives.
void
HashTreeCrashSuite::testCompactionCrashAfterRename()
{
    const dqvn::Entry keep = make_entry(hash_in_bucket(0x2345, 0x01), value_with_tag(0x40, 0x01),
                                        value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                        1765000000, "msg-1");
    const dqvn::Entry gone = make_entry(hash_in_bucket(0x2345, 0x02), value_with_tag(0x40, 0x02),
                                        value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                        1765000060, "msg-2");

    dqvn::Hash256 root_after_erase;
    std::uint64_t committed_before = 0;
    std::uint64_t committed_after = 0;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({keep, gone}, outcomes);
        tree->checkpoint(true);
        committed_before = tree->bucket_meta(0x2345).byte_size;
        // The checkpoint just truncated the journal, so the record the erase
        // writes is the whole file: dropping the journal below is exactly "the
        // record did not land".
        CPPUNIT_ASSERT_EQUAL(std::size_t(0), read_file(journal_path()).size());

        const std::vector<dqvn::Hash256> ids{gone.entry_id};
        tree->erase(gone.match_hash, &ids, dqvn::HashTree::EvictReason::kLocalPolicy);
        root_after_erase = tree->root();
        committed_after = tree->bucket_meta(0x2345).byte_size;
        CPPUNIT_ASSERT(committed_after < committed_before);
        CPPUNIT_ASSERT_EQUAL(committed_after,
                             static_cast<std::uint64_t>(fs::file_size(bucket_path(0x2345))));
        CPPUNIT_ASSERT(!tree->lookup(gone.match_hash).found);
        CPPUNIT_ASSERT(tree->lookup(keep.match_hash).found);
        CPPUNIT_ASSERT(read_file(journal_path()).size() > 0);
    }

    // The crash: the rename landed (the bucket holds the compacted file) and the
    // journal record that describes it did not.
    write_file(journal_path(), "");

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    // The file is the authority, so the shorter one is rebuilt from: the record
    // whose line is gone is gone, and the root is the one the clean erase left,
    // which is the assertion that the removal was not lost.
    const dqvn::HashTree::LookupResult erased = reopened->lookup(gone.match_hash);
    CPPUNIT_ASSERT(!erased.found);
    CPPUNIT_ASSERT(!erased.damaged_bucket);
    CPPUNIT_ASSERT(reopened->lookup(keep.match_hash).found);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->bucket_meta(0x2345).entry_count);
    CPPUNIT_ASSERT_EQUAL(committed_after, reopened->bucket_meta(0x2345).byte_size);
    CPPUNIT_ASSERT(reopened->root() == root_after_erase);
    const dqvn::HashTree::TreeStats stats = reopened->stats();
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), stats.records);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), stats.damaged_buckets);
    // An empty journal is not a torn one: nothing was discarded.
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), stats.repaired_journals);
}

// C10 and 16.5: the record a compaction writes carries the seal of the file it
// created and the length that file ended at, so a replay reproduces the
// post-compaction state and replaying the same record again is a no-op.
void
HashTreeCrashSuite::testCompactionJournalRecord()
{
    const dqvn::Entry first = make_entry(hash_in_bucket(0x3456, 0x01),
                                         value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash_in_bucket(0x3456, 0x02),
                                          value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 0,
                                          1765000060, "msg-2");

    dqvn::Hash256 root;
    std::uint64_t committed = 0;
    std::uint64_t seal_after = 0;
    std::uint64_t record_bytes = 0;
    std::string checkpoint_text;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({first, second}, outcomes);
        tree->checkpoint(true);
        committed = tree->bucket_meta(0x3456).byte_size;
        // The fragment of a line that a crash in the middle of an append leaves
        // past the last LF: in M5 the dead bytes a compaction reclaims (16.5),
        // which a reader ignores (9.1).  It is written here rather than by the
        // store, which repairs such a tail on the next append instead (9.4).
        const std::string fragment = "{\"hash\":\"a1234";
        append_file(bucket_path(0x3456), fragment);
        CPPUNIT_ASSERT_EQUAL(committed + fragment.size(),
                             static_cast<std::uint64_t>(fs::file_size(bucket_path(0x3456))));

        const std::uint64_t seal_before = header_seal(bucket_path(0x3456));
        tree->compact({0x3456});
        root = tree->root();
        // The file is now exactly its committed length: the fragment is gone and
        // a rewrite gave the header a new seal (7.1).
        CPPUNIT_ASSERT_EQUAL(committed,
                             static_cast<std::uint64_t>(fs::file_size(bucket_path(0x3456))));
        CPPUNIT_ASSERT_EQUAL(committed, tree->bucket_meta(0x3456).byte_size);
        seal_after = header_seal(bucket_path(0x3456));
        CPPUNIT_ASSERT(seal_after != seal_before);

        const std::vector<TestJournalRecord> records = parse_journal(read_file(journal_path()));
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), records.size());
        const TestJournalRecord& record = records[0];
        // The insert was epoch 1 and the checkpoint it took recorded that; the
        // compaction's commit is the next epoch (8.2).
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), record.epoch);
        CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x3456), record.bucket);
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), record.entry_count);
        CPPUNIT_ASSERT_EQUAL(committed, record.committed_bytes);
        CPPUNIT_ASSERT_EQUAL(seal_after, record.seal);
        CPPUNIT_ASSERT(record.seal != seal_before);
        CPPUNIT_ASSERT_EQUAL(tree->value(dqvn::HashTree::kDepth, 0x3456).to_hex(),
                             record.leaf.to_hex());
        // A dead byte was never an entry, so the removal list is empty (16.5).
        CPPUNIT_ASSERT(record.removed.empty());
        CPPUNIT_ASSERT(record.added.empty());
        CPPUNIT_ASSERT(record.updated.empty());
        record_bytes = static_cast<std::uint64_t>(journal_record(record).size());
        CPPUNIT_ASSERT_EQUAL(record_bytes, tree->journal_bytes());
        checkpoint_text = read_file(checkpoint_path());
    }

    // A replay applies the record onto a checkpoint that describes the file
    // before the compaction.  The length and the leaf are the same either way,
    // so the state is the one the compaction left, and the record stays in the
    // journal for the second replay below.
    std::unique_ptr<dqvn::HashTree> replayed = open_store();
    CPPUNIT_ASSERT(replayed->root() == root);
    CPPUNIT_ASSERT_EQUAL(committed, replayed->bucket_meta(0x3456).byte_size);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), replayed->stats().records);
    CPPUNIT_ASSERT_EQUAL(record_bytes, replayed->journal_bytes());
    CPPUNIT_ASSERT_EQUAL(checkpoint_text, read_file(checkpoint_path()));
    CPPUNIT_ASSERT(replayed->lookup(first.match_hash).found);
    CPPUNIT_ASSERT(replayed->lookup(second.match_hash).found);
    // The lines it names have not been fsynced since the compaction, so the
    // checkpoint that next names the bucket has to sync it (8.2).
    CPPUNIT_ASSERT((replayed->bucket_meta(0x3456).flags & dqvn::HashTree::kBucketDirty) != 0);
    replayed.reset();

    // The same bytes a second time: replaying a compaction record is idempotent
    // because the seal identifies the file it expects and the length matches it.
    std::unique_ptr<dqvn::HashTree> again = open_store();
    CPPUNIT_ASSERT(again->root() == root);
    CPPUNIT_ASSERT_EQUAL(committed, again->bucket_meta(0x3456).byte_size);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), again->stats().records);
    CPPUNIT_ASSERT_EQUAL(record_bytes, again->journal_bytes());
    CPPUNIT_ASSERT_EQUAL(checkpoint_text, read_file(checkpoint_path()));
    // The file the record identifies is the one still there: the second replay
    // expected the seal the first replay saw and found it.
    CPPUNIT_ASSERT_EQUAL(seal_after, header_seal(bucket_path(0x3456)));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), again->stats().repaired_journals);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), again->stats().damaged_buckets);
}
