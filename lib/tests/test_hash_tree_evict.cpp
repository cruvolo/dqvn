// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for compaction and erasure in dqvn::HashTree (lib/src/HashTree.cpp;
// docs/hash-storage.md sections 9.6, 16.5 and 19.2): what compaction reclaims and
// what it refuses to rewrite, the trigger that selects buckets when it is called
// without a list, and every shape of `erase()` -- one entry, every entry of a
// match hash, the last entry of a bucket, the id of another match hash that
// shares the bucket, and the requests that remove nothing.
// Case E4 of the document's test plan (21.4) is the compaction that shrinks a
// file and leaves the root alone, and E6 is the bucket that goes away with its
// last entry.  The rest of 21.4 -- certificates, disqualifications, retention --
// is the M8/M14 policy layer and is not tested here, because the store acts on
// none of it: M5 ships the removal primitive and nothing calls it.
//
// The three crash rows of compaction (C6, C7 and C10 of 21.3) are in the sibling
// test_hash_tree_crash.cpp, next to the other recovery cases they belong with.
//
// The entries are the same synthetic-but-structurally-exact submissions the
// sibling files build, and the journal is read back by a second implementation of
// its layout (8.2), so an assertion about a record checks the store against the
// document rather than against itself.
//
// Every store lives under its own dqvn_test::TempDir, and a test that needs a
// second store gives it a second root: the writer lock of 19.1 lets one store
// own a root at a time.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Config.h"
#include "HashTree.h"
#include "test_support.h"

#include <nlohmann/json.hpp>

#include <boost/crc.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

const char* const kStoreDirName = "submissions";

// How many bytes of a bucket file a store is willing to carry before the size
// trigger of 16.5 rewrites it, when a test does not say otherwise.
const std::int64_t kDefaultMaxBucketBytes = 64 * 1024 * 1024;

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

// One entry of `hash`, distinct from any other by `tag`: the keypart, the
// fingerprint and the signature all move with it, so the entry ids differ (6.1).
dqvn::Entry
entry_of(const dqvn::Hash256& hash, std::uint8_t tag, std::uint64_t revision,
         std::uint64_t issued_at)
{
    return make_entry(hash, value_with_tag(0x40, tag), value_with_tag(0x20, tag),
                      signature_with_tag(static_cast<std::uint8_t>(0x60 + tag)), revision,
                      issued_at, "msg-" + std::to_string(tag));
}

// --- files and lines ---

std::string
read_file(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void
write_file(const fs::path& path, const std::string& text)
{
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

void
append_file(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary | std::ios::app);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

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
        lines.push_back(line);
    }
    return lines;
}

void
write_bucket_lines(const fs::path& store_root, std::uint16_t bucket,
                   const std::vector<std::string>& lines)
{
    std::string text;
    for (const std::string& line : lines)
        text += line + "\n";
    write_file(dqvn::HashTree::bucket_file_path(store_root.string(), bucket), text);
}

// The seal of a bucket file's header (7.1), decoded from the base64 it carries
// it in, so a test can tell a rewrite from the file it replaced.
std::uint64_t
header_seal(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    std::string header;
    std::getline(in, header);
    const nlohmann::json fields = nlohmann::json::parse(header);
    const std::vector<std::uint8_t> bytes =
        dqvn::Base64::decode(fields.at("s").get<std::string>());
    if (bytes.size() != 8)
        throw std::runtime_error("test: a bucket seal must be 8 bytes");
    std::uint64_t seal = 0;
    for (std::uint8_t byte : bytes)
        seal = (seal << 8) | byte;
    return seal;
}

// One stored line with the payload's revision changed in place.  The line still
// parses and is still its old length -- the edit is one digit of one character
// in the base64 payload -- but the entry id it yields is a different one, since
// `revision` is one of the id's five inputs (6.1).  A test cannot reach the leaf
// invariance check of compact() any other way without damaging the file.
std::string
line_with_revision(const std::string& line, std::uint64_t from, std::uint64_t to)
{
    nlohmann::json parsed = nlohmann::json::parse(line);
    nlohmann::json& core = parsed.at("msg");
    const std::vector<std::uint8_t> text = dqvn::Base64::decode(core.at("payload").get<std::string>());
    std::string payload_text(text.begin(), text.end());

    const std::string before = "\"revision\":" + std::to_string(from);
    const std::string after = "\"revision\":" + std::to_string(to);
    const std::size_t at = payload_text.find(before);
    if (at == std::string::npos || before.size() != after.size())
        throw std::runtime_error("test: the payload does not carry the revision to change");
    payload_text.replace(at, before.size(), after);

    core["payload"] = dqvn::Base64::encode_std_padded(
        std::vector<std::uint8_t>(payload_text.begin(), payload_text.end()));
    // The line as bucket_lines() hands it over: without its terminator, because
    // the caller writes the file back a line at a time.
    const std::string edited = parsed.dump();
    if (edited.size() != line.size())
        throw std::runtime_error("test: the edited line changed length");
    return edited;
}

// --- the journal, read by a second implementation of its layout (8.2) ---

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

std::uint32_t
crc32c(const std::string& text)
{
    boost::crc_optimal<32, 0x1EDC6F41, 0xFFFFFFFF, 0xFFFFFFFF, true, true> crc;
    crc.process_bytes(text.data(), text.size());
    return static_cast<std::uint32_t>(crc.checksum());
}

// The fields of one journal record a test asserts on.  The added and updated
// lists are parsed to check that the record's own bytes are consistent, and then
// dropped, because a compaction or a removal leaves them empty.
struct JournalRecordView
{
    std::uint64_t epoch = 0;
    std::uint16_t bucket = 0;
    std::uint64_t entry_count = 0;
    std::uint64_t committed_bytes = 0;
    std::uint64_t seal = 0;
    dqvn::Hash256 leaf;
    std::vector<dqvn::Hash256> removed;
};

std::vector<JournalRecordView>
journal_records(const fs::path& store_root)
{
    const std::string text = read_file(fs::path(store_root) / "journal.dqvn");
    std::vector<JournalRecordView> records;
    std::size_t offset = 0;
    while (offset < text.size()) {
        const std::uint32_t length = get_be32(text, offset);
        const std::size_t end = offset + 4 + length + 4;
        if (end > text.size() || length < 8 + 2 + 8 + 8 + 8 + dqvn::Hash256::kSize + 12)
            throw std::runtime_error("test: a journal record runs past the end of the file");
        if (get_be32(text, end - 4) != crc32c(text.substr(offset, 4 + length)))
            throw std::runtime_error("test: a journal record's CRC does not check out");

        JournalRecordView record;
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

        std::vector<dqvn::Hash256>* const lists[3] = {&record.removed, nullptr, nullptr};
        for (std::size_t list = 0; list < 3; ++list) {
            const std::uint32_t count = get_be32(text, position);
            position += 4;
            if (count > (end - 4 - position) / dqvn::Hash256::kSize)
                throw std::runtime_error("test: a journal record's id list overruns it");
            for (std::uint32_t i = 0; i < count; ++i) {
                const dqvn::Hash256 id = get_hash(text, position);
                position += dqvn::Hash256::kSize;
                if (lists[list] != nullptr)
                    lists[list]->push_back(id);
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

class HashTreeEvictSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashTreeEvictSuite);
    CPPUNIT_TEST(testCompactionReclaimsATornTail);
    CPPUNIT_TEST(testCompactionOfAnUntouchedBucketDoesNothing);
    CPPUNIT_TEST(testCompactionRefusesEntriesThatDoNotHashToTheLeaf);
    CPPUNIT_TEST(testCompactionRefusesAFileThatDisagreesWithTheTable);
    CPPUNIT_TEST(testTriggerSelectsByDeadShare);
    CPPUNIT_TEST(testTriggerSelectsByFileSize);
    CPPUNIT_TEST(testTriggerSkipsADamagedBucket);
    CPPUNIT_TEST(testEraseEveryEntryOfAMatchHash);
    CPPUNIT_TEST(testEraseNamedEntryIds);
    CPPUNIT_TEST(testEraseNamedEntryIdsStayInTheNamedMatchHash);
    CPPUNIT_TEST(testEraseTheLastEntryOfABucket);
    CPPUNIT_TEST(testEraseThatRemovesNothing);
    CPPUNIT_TEST(testEraseRefusesDamage);
    CPPUNIT_TEST(testEraseSurvivesAReopen);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testCompactionReclaimsATornTail();
    void testCompactionOfAnUntouchedBucketDoesNothing();
    void testCompactionRefusesEntriesThatDoNotHashToTheLeaf();
    void testCompactionRefusesAFileThatDisagreesWithTheTable();
    void testTriggerSelectsByDeadShare();
    void testTriggerSelectsByFileSize();
    void testTriggerSkipsADamagedBucket();
    void testEraseEveryEntryOfAMatchHash();
    void testEraseNamedEntryIds();
    void testEraseNamedEntryIdsStayInTheNamedMatchHash();
    void testEraseTheLastEntryOfABucket();
    void testEraseThatRemovesNothing();
    void testEraseRefusesDamage();
    void testEraseSurvivesAReopen();

private:
    fs::path store_root() const { return dir_->path() / kStoreDirName; }
    fs::path bucket_path(std::uint16_t bucket) const
    {
        return dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
    }

    // A store under its own root.  The checkpoint budget is far above what a test
    // commits and the interval is a day, so no commit takes one unless the test
    // asks; the compaction triggers are the caller's, defaulting to the values
    // config-default.jsonc carries.
    std::unique_ptr<dqvn::HashTree> open_store_at(
        const fs::path& root, int threshold_pct = 20,
        std::int64_t max_bucket_bytes = kDefaultMaxBucketBytes) const
    {
        dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
        cfg.set_node_checkpoint_journal_mib(64);
        cfg.set_node_checkpoint_interval_sec(86400);
        cfg.set_node_compaction_threshold(threshold_pct);
        cfg.set_node_max_bucket_bytes(max_bucket_bytes);
        return dqvn::HashTree::open(root.string(), cfg);
    }

    std::unique_ptr<dqvn::HashTree> open_store(int threshold_pct = 20,
                                               std::int64_t max_bucket_bytes = kDefaultMaxBucketBytes) const
    {
        return open_store_at(store_root(), threshold_pct, max_bucket_bytes);
    }

    // A store holding exactly `entry`, at a root of its own, so a test can say
    // what a root must equal after an entry was removed without recomputing it.
    dqvn::Hash256 root_of_only(const dqvn::Entry& entry) const
    {
        const fs::path reference_root = dir_->path() / "reference";
        std::unique_ptr<dqvn::HashTree> reference = open_store_at(reference_root);
        dqvn::HashTree::InsertOutcome outcome;
        reference->insert_or_append(entry, outcome);
        return reference->root();
    }

    // The root of a store holding nothing at all.
    dqvn::Hash256 empty_root() const
    {
        const fs::path reference_root = dir_->path() / "empty-reference";
        return open_store_at(reference_root)->root();
    }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashTreeEvictSuite);

void
HashTreeEvictSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-hashtree-evict-");
}

void
HashTreeEvictSuite::tearDown()
{
    dir_.reset();
}

// E4 and 16.5: compaction reclaims the bytes past the last line, leaves every
// entry and the leaf alone, and gives the file a new seal so the rewrite is
// visible in the header the journal record names.
void
HashTreeEvictSuite::testCompactionReclaimsATornTail()
{
    const dqvn::Entry first = entry_of(hash_in_bucket(0x0a0b, 0x01), 0x01, 0, 1765000000);
    const dqvn::Entry second = entry_of(hash_in_bucket(0x0a0b, 0x02), 0x02, 0, 1765000060);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({first, second}, outcomes);
    const std::uint64_t committed = tree->bucket_meta(0x0a0b).byte_size;
    const dqvn::Hash256 leaf = tree->value(dqvn::HashTree::kDepth, 0x0a0b);
    const dqvn::Hash256 root = tree->root();
    const std::uint64_t epoch_before = tree->epoch();
    const std::uint64_t seal_before = header_seal(bucket_path(0x0a0b));

    // The fragment of a line a crash in the middle of an append leaves: in M5 the
    // only dead bytes a bucket file can carry, which a reader ignores (9.1).  The
    // store cannot be made to leave one behind, because the next append repairs
    // it (9.4), so a test writes it.
    append_file(bucket_path(0x0a0b), "{\"hash\":\"0a0b");
    CPPUNIT_ASSERT(fs::file_size(bucket_path(0x0a0b)) > committed);

    tree->compact({0x0a0b});

    // The file is its committed length again with a new seal, and nothing about
    // the entries moved: same leaf, same root, same metadata, same records.
    CPPUNIT_ASSERT_EQUAL(committed,
                         static_cast<std::uint64_t>(fs::file_size(bucket_path(0x0a0b))));
    CPPUNIT_ASSERT(header_seal(bucket_path(0x0a0b)) != seal_before);
    CPPUNIT_ASSERT(tree->value(dqvn::HashTree::kDepth, 0x0a0b) == leaf);
    CPPUNIT_ASSERT(tree->root() == root);
    CPPUNIT_ASSERT_EQUAL(committed, tree->bucket_meta(0x0a0b).byte_size);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), tree->bucket_meta(0x0a0b).entry_count);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), tree->stats().records);
    CPPUNIT_ASSERT(tree->lookup(first.match_hash).found);
    CPPUNIT_ASSERT(tree->lookup(second.match_hash).found);

    // Two records: the one the batch wrote and the one the compaction wrote, the
    // second at the next epoch, carrying the new seal, the length the file ended
    // at, and nothing removed: a dead byte was never an entry (16.5).
    const std::vector<JournalRecordView> records = journal_records(store_root());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), records.size());
    const JournalRecordView& record = records[1];
    CPPUNIT_ASSERT_EQUAL(epoch_before + 1, record.epoch);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0a0b), record.bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), record.entry_count);
    CPPUNIT_ASSERT_EQUAL(committed, record.committed_bytes);
    CPPUNIT_ASSERT_EQUAL(header_seal(bucket_path(0x0a0b)), record.seal);
    CPPUNIT_ASSERT(record.seal != seal_before);
    CPPUNIT_ASSERT(record.leaf == leaf);
    CPPUNIT_ASSERT(record.removed.empty());
}

// 16.5: a bucket whose bytes all belong to entry lines has nothing to reclaim, so
// compaction leaves its file, its seal and the journal exactly as they are.
void
HashTreeEvictSuite::testCompactionOfAnUntouchedBucketDoesNothing()
{
    const dqvn::Entry entry = entry_of(hash_in_bucket(0x0b0c, 0x01), 0x01, 0, 1765000000);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    const std::string before = read_file(bucket_path(0x0b0c));
    const std::uint64_t seal_before = header_seal(bucket_path(0x0b0c));
    const std::uint64_t epoch_before = tree->epoch();
    const std::int64_t journal_before = static_cast<std::int64_t>(tree->journal_bytes());

    tree->compact({0x0b0c});
    // A bucket with no file at all is the empty bucket, and there is nothing to
    // rewrite there either (6.3).
    tree->compact({0x0d0e});

    CPPUNIT_ASSERT_EQUAL(before, read_file(bucket_path(0x0b0c)));
    CPPUNIT_ASSERT_EQUAL(seal_before, header_seal(bucket_path(0x0b0c)));
    CPPUNIT_ASSERT_EQUAL(epoch_before, tree->epoch());
    CPPUNIT_ASSERT_EQUAL(journal_before, static_cast<std::int64_t>(tree->journal_bytes()));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), journal_records(store_root()).size());
    // The trigger finds nothing either, because neither bucket has dead bytes.
    tree->compact();
    CPPUNIT_ASSERT_EQUAL(journal_before, static_cast<std::int64_t>(tree->journal_bytes()));
    CPPUNIT_ASSERT(tree->lookup(entry.match_hash).found);
}

// 16.5: the invariant compaction rests on.  The effective entries of the file
// must hash to the leaf the table already holds; a file whose lines no longer do
// is not the file the table describes, and nothing is renamed over it.
void
HashTreeEvictSuite::testCompactionRefusesEntriesThatDoNotHashToTheLeaf()
{
    const dqvn::Entry first = entry_of(hash_in_bucket(0x0c0d, 0x01), 0x01, 0, 1765000000);
    const dqvn::Entry second = entry_of(hash_in_bucket(0x0c0d, 0x02), 0x02, 0, 1765000060);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({first, second}, outcomes);
    const dqvn::Hash256 leaf = tree->value(dqvn::HashTree::kDepth, 0x0c0d);
    const std::uint64_t committed = tree->bucket_meta(0x0c0d).byte_size;
    const std::uint64_t epoch_before = tree->epoch();
    const std::size_t journal_before = journal_records(store_root()).size();

    // A line edited in place: same bytes, same length, a different entry id, and
    // a dead fragment past it so there is something for a compaction to reclaim.
    // The edit is invisible to the store's own checks -- the file is still the
    // length the table says and every line still parses -- and only the digest
    // the entries hash to disagrees.
    const std::string fragment = "{\"hash\":\"0c0d";
    std::vector<std::string> lines = bucket_lines(store_root(), 0x0c0d);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), lines.size());
    lines[2] = line_with_revision(lines[1], 0, 1);
    // The edit is inside the base64 payload, so it is invisible in the line's
    // own text; what shows it happened is that the line changed and kept its
    // length, which is what makes every one of the store's other checks pass.
    CPPUNIT_ASSERT(lines[2] != lines[1]);
    CPPUNIT_ASSERT_EQUAL(lines[1].size(), lines[2].size());
    write_bucket_lines(store_root(), 0x0c0d, lines);
    append_file(bucket_path(0x0c0d), fragment);
    const std::string edited = read_file(bucket_path(0x0c0d));
    // The three lines are still exactly their committed length, so it is the
    // leaf check and not the baseline check that has to refuse this file.
    CPPUNIT_ASSERT_EQUAL(committed,
                         static_cast<std::uint64_t>(fs::file_size(bucket_path(0x0c0d))) -
                             fragment.size());

    CPPUNIT_ASSERT_THROW(tree->compact({0x0c0d}), std::runtime_error);

    // Nothing was renamed: the file is still the edited one, the leaf is still
    // the one the table holds, and the epoch did not move.
    CPPUNIT_ASSERT_EQUAL(edited, read_file(bucket_path(0x0c0d)));
    CPPUNIT_ASSERT(tree->value(dqvn::HashTree::kDepth, 0x0c0d) == leaf);
    CPPUNIT_ASSERT_EQUAL(epoch_before, tree->epoch());
    CPPUNIT_ASSERT_EQUAL(journal_before, journal_records(store_root()).size());
}

// 8.3 and 9.1: a file whose committed length is not the one the table holds is
// damage, and a maintenance rewrite of it would commit whatever the disagreement
// is.  Compaction refuses, the same way an insert does.
void
HashTreeEvictSuite::testCompactionRefusesAFileThatDisagreesWithTheTable()
{
    const dqvn::Entry stored = entry_of(hash_in_bucket(0x0e0f, 0x01), 0x01, 0, 1765000000);
    const dqvn::Entry unjournaled = entry_of(hash_in_bucket(0x0e0f, 0x02), 0x02, 0, 1765000060);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(stored, outcome);
    const std::uint64_t committed = tree->bucket_meta(0x0e0f).byte_size;

    // A whole, well-formed entry line that the store never committed: its file is
    // longer than the baseline in both directions the check knows about.
    append_file(bucket_path(0x0e0f), unjournaled.to_line());
    CPPUNIT_ASSERT(fs::file_size(bucket_path(0x0e0f)) > committed);
    CPPUNIT_ASSERT(tree->lookup(stored.match_hash).damaged_bucket);

    CPPUNIT_ASSERT_THROW(tree->compact({0x0e0f}), std::runtime_error);
    // A bucket the caller named is refused; the trigger never looks at this one,
    // because the flag it selects on records the bytes a start found past the
    // last line of a file (8.3), and this append happened while the store ran.
    // Either way the file is left exactly as it is.
    tree->compact();
    CPPUNIT_ASSERT_EQUAL(committed + unjournaled.to_line().size(),
                         static_cast<std::uint64_t>(fs::file_size(bucket_path(0x0e0f))));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), journal_records(store_root()).size());
}

// 16.5: with no list, compaction takes the buckets the trigger selects.  A bucket
// whose dead bytes are past node.compactionThreshold percent of its file
// qualifies; one with a byte of tail does not, and neither does a bucket the
// append already repaired.
void
HashTreeEvictSuite::testTriggerSelectsByDeadShare()
{
    const dqvn::Entry in_a = entry_of(hash_in_bucket(0x1111, 0x01), 0x01, 0, 1765000000);
    const dqvn::Entry in_b = entry_of(hash_in_bucket(0x2222, 0x01), 0x02, 0, 1765000060);
    const dqvn::Entry in_c = entry_of(hash_in_bucket(0x3333, 0x01), 0x03, 0, 1765000120);

    {
        std::unique_ptr<dqvn::HashTree> tree = open_store(50);
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({in_a, in_b, in_c}, outcomes);
        // A checkpoint, so the reopen below reconciles against a table rather
        // than rebuilding one from every file (8.3).
        tree->checkpoint(true);
    }

    // The tails a crash would have left: a large one in 0x1111, a single byte in
    // 0x2222, and none at all in 0x3333.  The torn flag is what a start sets on
    // a file that is longer than its baseline (8.3), so the reopen is what makes
    // them visible to the trigger.
    append_file(bucket_path(0x1111), std::string(2000, 'x'));
    append_file(bucket_path(0x2222), "x");

    std::unique_ptr<dqvn::HashTree> tree = open_store(50);
    const std::uint64_t seal_a = header_seal(bucket_path(0x1111));
    const std::uint64_t seal_b = header_seal(bucket_path(0x2222));
    const std::uint64_t committed_a = tree->bucket_meta(0x1111).byte_size;
    const std::uint64_t committed_b = tree->bucket_meta(0x2222).byte_size;
    const dqvn::Hash256 root = tree->root();
    CPPUNIT_ASSERT((tree->bucket_meta(0x1111).flags & dqvn::HashTree::kBucketTornTail) != 0);
    CPPUNIT_ASSERT((tree->bucket_meta(0x2222).flags & dqvn::HashTree::kBucketTornTail) != 0);

    tree->compact();

    // 0x1111 is over the threshold and is rewritten; 0x2222 is under both
    // triggers and is left byte for byte alone.
    CPPUNIT_ASSERT_EQUAL(committed_a,
                         static_cast<std::uint64_t>(fs::file_size(bucket_path(0x1111))));
    CPPUNIT_ASSERT(header_seal(bucket_path(0x1111)) != seal_a);
    CPPUNIT_ASSERT_EQUAL(committed_b + 1,
                         static_cast<std::uint64_t>(fs::file_size(bucket_path(0x2222))));
    CPPUNIT_ASSERT_EQUAL(seal_b, header_seal(bucket_path(0x2222)));
    CPPUNIT_ASSERT(tree->root() == root);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(3), tree->stats().records);
    // One record, for the one bucket that was rewritten.
    const std::vector<JournalRecordView> records = journal_records(store_root());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), records.size());
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x1111), records[0].bucket);
    CPPUNIT_ASSERT_EQUAL(committed_a, records[0].committed_bytes);
}

// 16.5: the size half of the trigger.  With a threshold no file can reach, only
// the length decides, and a bucket whose bytes are all live is not a candidate
// even when it is past the bound: in M5 compaction has nothing to give back.
void
HashTreeEvictSuite::testTriggerSelectsByFileSize()
{
    const dqvn::Entry in_a = entry_of(hash_in_bucket(0x4444, 0x01), 0x01, 0, 1765000000);
    const dqvn::Entry in_b = entry_of(hash_in_bucket(0x5555, 0x01), 0x02, 0, 1765000060);

    {
        // 100 percent is the impossible end of the share rule, so only the size
        // bound of 512 bytes can select a bucket; every one-entry file is over it.
        std::unique_ptr<dqvn::HashTree> tree = open_store(100, 512);
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        tree->insert_batch({in_a, in_b}, outcomes);
        tree->checkpoint(true);
    }

    // 0x4444 gets a small tail and 0x5555 none, and both files are past the bound.
    append_file(bucket_path(0x4444), "{\"hash\":\"4444");

    std::unique_ptr<dqvn::HashTree> tree = open_store(100, 512);
    const std::uint64_t seal_a = header_seal(bucket_path(0x4444));
    const std::uint64_t seal_b = header_seal(bucket_path(0x5555));
    const std::string bytes_b = read_file(bucket_path(0x5555));
    const std::uint64_t committed_a = tree->bucket_meta(0x4444).byte_size;
    CPPUNIT_ASSERT(committed_a > 512);

    tree->compact();

    CPPUNIT_ASSERT_EQUAL(committed_a,
                         static_cast<std::uint64_t>(fs::file_size(bucket_path(0x4444))));
    CPPUNIT_ASSERT(header_seal(bucket_path(0x4444)) != seal_a);
    // 0x5555 is past the size bound too, but it has nothing dead, so it is not a
    // candidate and not rewritten.
    CPPUNIT_ASSERT_EQUAL(bytes_b, read_file(bucket_path(0x5555)));
    CPPUNIT_ASSERT_EQUAL(seal_b, header_seal(bucket_path(0x5555)));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), journal_records(store_root()).size());
}

// 16.5: a pass over the trigger skips a damaged bucket rather than aborting.  One
// damaged bucket is what a sync repairs, and an operator's compaction sweep must
// not stop at the first one it meets.
void
HashTreeEvictSuite::testTriggerSkipsADamagedBucket()
{
    const dqvn::Entry entry = entry_of(hash_in_bucket(0x6666, 0x01), 0x01, 0, 1765000000);

    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);
        tree->checkpoint(true);
    }

    // One bucket with a tail the trigger will select, and one whose file is not a
    // bucket file at all: a header that does not parse is damage (7.1, 8.3).
    append_file(bucket_path(0x6666), std::string(2000, 'x'));
    const fs::path damaged_path = bucket_path(0x7777);
    write_file(damaged_path, "not a bucket file\n");
    const std::string damaged_bytes = read_file(damaged_path);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), tree->stats().damaged_buckets);
    CPPUNIT_ASSERT((tree->bucket_meta(0x7777).flags & dqvn::HashTree::kBucketDamaged) != 0);
    const std::uint64_t seal = header_seal(bucket_path(0x6666));
    const std::uint64_t committed = tree->bucket_meta(0x6666).byte_size;

    // No exception: the damaged bucket is skipped with a warning and the healthy
    // candidate is still compacted.
    tree->compact();

    CPPUNIT_ASSERT_EQUAL(committed,
                         static_cast<std::uint64_t>(fs::file_size(bucket_path(0x6666))));
    CPPUNIT_ASSERT(header_seal(bucket_path(0x6666)) != seal);
    CPPUNIT_ASSERT_EQUAL(damaged_bytes, read_file(damaged_path));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), journal_records(store_root()).size());
    // A named bucket is refused rather than skipped, because the caller asked
    // for that one (9.6).
    CPPUNIT_ASSERT_THROW(tree->compact({0x7777}), std::runtime_error);
}

// 9.6 and 16.5: erasing a match hash in a bucket that holds several of them
// leaves the other hashes alone, recomputes the leaf over the survivors, and
// journals the removal with the ids it covered.
void
HashTreeEvictSuite::testEraseEveryEntryOfAMatchHash()
{
    const dqvn::Hash256 hash_a = hash_in_bucket(0x0e10, 0x01);
    const dqvn::Hash256 hash_b = hash_in_bucket(0x0e10, 0x02);
    const dqvn::Entry a0 = entry_of(hash_a, 0x01, 0, 1765000000);
    // The same match hash at a later revision: a different entry id (6.1), so
    // this is the pair an erasure-by-match-hash has to take together.
    const dqvn::Entry a1 = entry_of(hash_a, 0x02, 1, 1765000060);
    const dqvn::Entry b0 = entry_of(hash_b, 0x03, 0, 1765000120);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({a0, a1, b0}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(3), tree->bucket_meta(0x0e10).entry_count);
    const dqvn::Hash256 root_before = tree->root();
    const std::uint64_t epoch_before = tree->epoch();
    const dqvn::Hash256 leaf_before = tree->value(dqvn::HashTree::kDepth, 0x0e10);

    tree->erase(hash_a, nullptr, dqvn::HashTree::EvictReason::kLocalPolicy);

    // One line is left, and it is the one for the other match hash.
    const dqvn::HashTree::LookupResult erased = tree->lookup(hash_a);
    CPPUNIT_ASSERT(!erased.found);
    CPPUNIT_ASSERT(!erased.damaged_bucket);
    CPPUNIT_ASSERT(erased.entries.empty());
    const dqvn::HashTree::LookupResult kept = tree->lookup(hash_b);
    CPPUNIT_ASSERT(kept.found);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), kept.entries.size());
    CPPUNIT_ASSERT(kept.entries[0].entry_id == b0.entry_id);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), tree->bucket_meta(0x0e10).entry_count);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), tree->stats().records);

    // The leaf is the digest of the survivor alone, which is what a store that
    // never held the erased entries would have.
    CPPUNIT_ASSERT(tree->value(dqvn::HashTree::kDepth, 0x0e10) != leaf_before);
    CPPUNIT_ASSERT(tree->root() == root_of_only(b0));
    CPPUNIT_ASSERT(tree->root() != root_before);

    // Two records: one for the batch, which touched the single bucket the whole
    // batch lands in, and one for the erasure.  The second carries both ids in
    // its removal list, the length the rewritten file ended at, and the seal its
    // header now holds.
    const std::vector<JournalRecordView> records = journal_records(store_root());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), records.size());
    const JournalRecordView& record = records[1];
    CPPUNIT_ASSERT_EQUAL(epoch_before + 1, record.epoch);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0e10), record.bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), record.entry_count);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(fs::file_size(bucket_path(0x0e10))),
                         record.committed_bytes);
    CPPUNIT_ASSERT_EQUAL(tree->bucket_meta(0x0e10).byte_size, record.committed_bytes);
    CPPUNIT_ASSERT_EQUAL(header_seal(bucket_path(0x0e10)), record.seal);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.removed.size());
    CPPUNIT_ASSERT(record.removed[0] == a0.entry_id);
    CPPUNIT_ASSERT(record.removed[1] == a1.entry_id);
    CPPUNIT_ASSERT(record.leaf == tree->value(dqvn::HashTree::kDepth, 0x0e10));
}

// 9.6: named entry ids remove exactly those entries and nothing else, even when
// the bucket holds several entries of the same match hash.
void
HashTreeEvictSuite::testEraseNamedEntryIds()
{
    const dqvn::Hash256 hash = hash_in_bucket(0x0e11, 0x01);
    const dqvn::Entry first = entry_of(hash, 0x01, 0, 1765000000);
    const dqvn::Entry second = entry_of(hash, 0x02, 1, 1765000060);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({first, second}, outcomes);

    const std::vector<dqvn::Hash256> ids{second.entry_id};
    tree->erase(hash, &ids, dqvn::HashTree::EvictReason::kAge);

    const dqvn::HashTree::LookupResult found = tree->lookup(hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT(!found.damaged_bucket);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
    CPPUNIT_ASSERT(found.entries[0].entry_id == first.entry_id);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), tree->bucket_meta(0x0e11).entry_count);
    CPPUNIT_ASSERT(tree->root() == root_of_only(first));

    const std::vector<JournalRecordView> records = journal_records(store_root());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), records.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), records[1].removed.size());
    CPPUNIT_ASSERT(records[1].removed[0] == second.entry_id);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), records[1].entry_count);
}

// 9.6: a named entry id is removed only from the match hash the caller names.  A
// bucket holds many match hashes and the ids are looked up in that bucket, so an
// id that is stored in the bucket under a neighbor's record must not reach the
// neighbor's line: a sweep of one record cannot delete another record that
// happens to share its bucket.
void
HashTreeEvictSuite::testEraseNamedEntryIdsStayInTheNamedMatchHash()
{
    const dqvn::Hash256 hash_a = hash_in_bucket(0x0e15, 0x01);
    const dqvn::Hash256 hash_b = hash_in_bucket(0x0e15, 0x02);
    const dqvn::Entry in_a = entry_of(hash_a, 0x01, 0, 1765000000);
    const dqvn::Entry in_b = entry_of(hash_b, 0x02, 0, 1765000000);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({in_a, in_b}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), tree->bucket_meta(0x0e15).entry_count);
    const std::string before = read_file(bucket_path(0x0e15));
    const std::uint64_t epoch_before = tree->epoch();

    // The other match hash's id, named against this one: nothing is removed, so
    // nothing is rewritten and the epoch does not move.
    const std::vector<dqvn::Hash256> other{in_b.entry_id};
    tree->erase(hash_a, &other, dqvn::HashTree::EvictReason::kDisqualified);

    CPPUNIT_ASSERT_EQUAL(before, read_file(bucket_path(0x0e15)));
    CPPUNIT_ASSERT_EQUAL(epoch_before, tree->epoch());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), journal_records(store_root()).size());
    CPPUNIT_ASSERT(tree->lookup(hash_a).found);
    CPPUNIT_ASSERT(tree->lookup(hash_b).found);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), tree->bucket_meta(0x0e15).entry_count);

    // Both ids named against hash_a: the one that belongs to hash_a goes, the
    // one that belongs to hash_b stays.
    const std::vector<dqvn::Hash256> both{in_a.entry_id, in_b.entry_id};
    tree->erase(hash_a, &both, dqvn::HashTree::EvictReason::kDisqualified);

    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), tree->bucket_meta(0x0e15).entry_count);
    const dqvn::HashTree::LookupResult a_found = tree->lookup(hash_a);
    CPPUNIT_ASSERT(!a_found.found);
    CPPUNIT_ASSERT(!a_found.damaged_bucket);
    const dqvn::HashTree::LookupResult b_found = tree->lookup(hash_b);
    CPPUNIT_ASSERT(b_found.found);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), b_found.entries.size());
    CPPUNIT_ASSERT(b_found.entries[0].entry_id == in_b.entry_id);
    CPPUNIT_ASSERT(tree->root() == root_of_only(in_b));

    const std::vector<JournalRecordView> records = journal_records(store_root());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), records.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), records[1].removed.size());
    CPPUNIT_ASSERT(records[1].removed[0] == in_a.entry_id);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0e15), records[1].bucket);
}

// E6, 6.3 and 9.6: the last entry of a bucket does not leave a header-only file
// behind.  The file is deleted, the leaf is the empty-leaf constant, and the root
// is the one a store that never held the entry has.
void
HashTreeEvictSuite::testEraseTheLastEntryOfABucket()
{
    const dqvn::Entry entry = entry_of(hash_in_bucket(0x0e12, 0x01), 0x01, 0, 1765000000);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    // A checkpoint, so the reopen below loads a table and replays the removal
    // onto it rather than rebuilding from the files (8.3).
    tree->checkpoint(true);
    const std::uint64_t epoch_before = tree->epoch();
    CPPUNIT_ASSERT(fs::exists(bucket_path(0x0e12)));

    tree->erase(entry.match_hash, nullptr, dqvn::HashTree::EvictReason::kShardMove);

    // Gone: no file, the empty-leaf constant at the leaf, no records, and the
    // root of an empty store.
    CPPUNIT_ASSERT(!fs::exists(bucket_path(0x0e12)));
    CPPUNIT_ASSERT(tree->value(dqvn::HashTree::kDepth, 0x0e12) == tree->empty_leaf());
    CPPUNIT_ASSERT(tree->root() == empty_root());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->stats().buckets_with_records);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->bucket_meta(0x0e12).byte_size);
    const dqvn::HashTree::LookupResult found = tree->lookup(entry.match_hash);
    CPPUNIT_ASSERT(!found.found);
    CPPUNIT_ASSERT(!found.damaged_bucket);

    // One record, the removal the checkpoint did not describe.  It says the
    // bucket is empty and carries no seal, because there is no file left to
    // identify (7.1, 8.2).
    const std::vector<JournalRecordView> records = journal_records(store_root());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), records.size());
    const JournalRecordView& record = records[0];
    CPPUNIT_ASSERT_EQUAL(epoch_before + 1, record.epoch);
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0e12), record.bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), record.entry_count);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), record.committed_bytes);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), record.seal);
    CPPUNIT_ASSERT(record.leaf == tree->empty_leaf());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.removed.size());
    CPPUNIT_ASSERT(record.removed[0] == entry.entry_id);

    // The removal is durable on its own: the rewrite synced the file it replaced
    // and the directory the name lived in (9.6), and the next start replays the
    // record and finds the file already gone.
    const std::uint64_t epoch = tree->epoch();
    tree.reset();
    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT_EQUAL(epoch, reopened->epoch());
    CPPUNIT_ASSERT(reopened->root() == empty_root());
    CPPUNIT_ASSERT(!fs::exists(bucket_path(0x0e12)));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), reopened->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), reopened->stats().damaged_buckets);
    CPPUNIT_ASSERT(!reopened->lookup(entry.match_hash).found);
    CPPUNIT_ASSERT(!reopened->lookup(entry.match_hash).damaged_bucket);
}

// 9.6: an erasure that covers nothing is ordinary operation.  Nothing is
// rewritten, no journal record is staged, and the epoch does not move, whether
// the match hash is absent from a bucket that exists or the named id is not
// stored.
void
HashTreeEvictSuite::testEraseThatRemovesNothing()
{
    const dqvn::Entry entry = entry_of(hash_in_bucket(0x0e13, 0x01), 0x01, 0, 1765000000);
    const dqvn::Hash256 absent = hash_in_bucket(0x0e13, 0x09);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    const std::string before = read_file(bucket_path(0x0e13));
    const std::uint64_t epoch_before = tree->epoch();
    const std::int64_t journal_before = static_cast<std::int64_t>(tree->journal_bytes());

    // A hash in the same bucket that was never stored.
    tree->erase(absent, nullptr, dqvn::HashTree::EvictReason::kLocalPolicy);
    // A stored hash, and an entry id that is not in the bucket.
    const std::vector<dqvn::Hash256> unknown{value_with_tag(0xab, 0xcd)};
    tree->erase(entry.match_hash, &unknown, dqvn::HashTree::EvictReason::kDisqualified);
    // A hash whose bucket has no file at all (6.3).
    tree->erase(hash_in_bucket(0x0e14, 0x01), nullptr, dqvn::HashTree::EvictReason::kAge);

    CPPUNIT_ASSERT_EQUAL(before, read_file(bucket_path(0x0e13)));
    CPPUNIT_ASSERT_EQUAL(epoch_before, tree->epoch());
    CPPUNIT_ASSERT_EQUAL(journal_before, static_cast<std::int64_t>(tree->journal_bytes()));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), journal_records(store_root()).size());
    CPPUNIT_ASSERT(tree->lookup(entry.match_hash).found);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), tree->bucket_meta(0x0e13).entry_count);
}

// 8.3 and 9.6: an erasure computes the survivors from what the file holds, so a
// bucket the store cannot read, or one whose file contradicts the table, is
// refused rather than rewritten.  Nothing about the damage is changed by the
// attempt.
void
HashTreeEvictSuite::testEraseRefusesDamage()
{
    const dqvn::Entry entry = entry_of(hash_in_bucket(0x0e15, 0x01), 0x01, 0, 1765000000);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    const std::string bucket_bytes = read_file(bucket_path(0x0e15));

    // A file that is not a bucket file at all.
    write_file(bucket_path(0x0e15), "not a bucket file\n");
    CPPUNIT_ASSERT_THROW(tree->erase(entry.match_hash, nullptr, dqvn::HashTree::EvictReason::kAge),
                         std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(std::string("not a bucket file\n"), read_file(bucket_path(0x0e15)));

    // A file that is a bucket file but not the one the table describes.
    write_file(bucket_path(0x0e15), bucket_bytes);
    const dqvn::Entry later = entry_of(hash_in_bucket(0x0e15, 0x03), 0x03, 0, 1765005000);
    append_file(bucket_path(0x0e15), later.to_line());
    const std::string longer = read_file(bucket_path(0x0e15));
    CPPUNIT_ASSERT_THROW(tree->erase(entry.match_hash, nullptr, dqvn::HashTree::EvictReason::kAge),
                         std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(longer, read_file(bucket_path(0x0e15)));

    // A file that is gone while the table says the bucket held entries.
    fs::remove(bucket_path(0x0e15));
    CPPUNIT_ASSERT_THROW(tree->erase(entry.match_hash, nullptr, dqvn::HashTree::EvictReason::kAge),
                         std::runtime_error);

    // None of the three attempts wrote a journal record or moved the epoch.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), tree->epoch());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), journal_records(store_root()).size());
}

// 9.6 and 8.2: a removal recorded in the journal replays at the next start, so an
// erased entry does not come back from the file it was removed from.
void
HashTreeEvictSuite::testEraseSurvivesAReopen()
{
    const dqvn::Hash256 hash = hash_in_bucket(0x0e16, 0x01);
    const dqvn::Entry keep = entry_of(hash, 0x01, 0, 1765000000);
    const dqvn::Entry gone = entry_of(hash, 0x02, 1, 1765000060);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({keep, gone}, outcomes);
    tree->checkpoint(true);
    const std::uint64_t committed = tree->bucket_meta(0x0e16).byte_size;

    const std::vector<dqvn::Hash256> ids{gone.entry_id};
    tree->erase(hash, &ids, dqvn::HashTree::EvictReason::kLocalPolicy);
    const dqvn::Hash256 root = tree->root();
    const std::uint64_t epoch = tree->epoch();
    const std::uint64_t erased_bytes = tree->bucket_meta(0x0e16).byte_size;
    CPPUNIT_ASSERT(erased_bytes < committed);
    tree.reset();

    // The checkpoint describes the file before the erasure, so the state here
    // comes from the journal record the erasure staged onto it.
    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT(reopened->root() == root);
    CPPUNIT_ASSERT_EQUAL(epoch, reopened->epoch());
    CPPUNIT_ASSERT_EQUAL(erased_bytes, reopened->bucket_meta(0x0e16).byte_size);
    CPPUNIT_ASSERT_EQUAL(erased_bytes,
                         static_cast<std::uint64_t>(fs::file_size(bucket_path(0x0e16))));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->bucket_meta(0x0e16).entry_count);
    const dqvn::HashTree::LookupResult erased = reopened->lookup(hash);
    CPPUNIT_ASSERT(erased.found);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), erased.entries.size());
    CPPUNIT_ASSERT(erased.entries[0].entry_id == keep.entry_id);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), reopened->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), reopened->stats().damaged_buckets);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), reopened->stats().repaired_journals);
}
