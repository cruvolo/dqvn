// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for HashTree::verify() (lib/src/HashTree.cpp; docs/hash-storage.md
// 8.3, 8.4 and 17, T16c): the shallow check of invariant 2, which recomputes the
// interior nodes from the leaf digests the table holds and reads no bucket file,
// and the deep check of invariant 1 and invariant 4, which reads every bucket
// and reports each damaged one rather than stopping at the first.
//
// The cases are the ones gh issue #43 asks for and the ones the invariants
// themselves imply: a healthy store is clean at both depths; a bucket file whose
// lines no longer hash to its leaf is reported by verify(true) and *not* by
// verify(false), because the shallow check makes no statement about a file; a
// missing file, a repeated entry id and a torn tail.  The last is informational
// rather than damage (8.4), and every case also checks that verify() changed
// nothing, since it takes no lock and is meant to read the store as a backup
// would.
//
// The entries are synthetic but structurally exact, built the same way
// test_hash_tree_ops.cpp builds them: the store never verifies a signature or
// decrypts anything (DQ8), so the callsign signature and ciphertext are opaque.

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

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

const char* const kStoreDirName = "submissions";

// A match hash whose first 16 bits are `bucket`, so a test can put an entry in
// a chosen bucket.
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
    payload["signature"] = dqvn::Base64::encode_urlsafe(
        std::vector<std::uint8_t>(signature.begin(), signature.end()));
    payload["publicKeyFingerprint"] = fingerprint.to_base64();
    return payload;
}

dqvn::Entry
make_entry(const dqvn::Hash256& match_hash,
           std::uint8_t tag,
           std::uint64_t issued_at)
{
    const dqvn::Hash256 keypart = value_with_tag(0x40, tag);
    const dqvn::Hash256 fingerprint = value_with_tag(0x20, tag);
    const dqvn::PayloadSignature signature = signature_with_tag(static_cast<std::uint8_t>(0x60 + tag));

    dqvn::Entry entry;
    entry.match_hash = match_hash;
    entry.revision = 0;
    entry.keypart = keypart;
    entry.key_fingerprint = fingerprint;
    entry.signature = signature;
    entry.signed_core =
        signed_core_of(submission_payload(match_hash, keypart, fingerprint, signature, 0),
                       issued_at,
                       "msg-" + std::to_string(tag));
    entry.entry_id =
        dqvn::HashTree::entry_id(match_hash, 0, fingerprint, keypart, signature);
    return entry;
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

std::vector<std::string>
bucket_lines(const std::string& store_root, std::uint16_t bucket)
{
    const fs::path path = dqvn::HashTree::bucket_file_path(store_root, bucket);
    std::ifstream in(path, std::ios::binary);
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

// Change one digit of an entry line's signed `issuedAt`, in place: the line
// still parses, its entry id is unchanged (6.1 excludes the time register) and
// its length is unchanged, but the leaf digest of 6.2 commits to the stored
// time register, so the lines no longer hash to the leaf the table holds.  That
// isolates invariant 1 of 8.4: a line the store can read, in a file of the
// length the table's baseline names, whose content is not what the table says.
// Editing the line's `hash` field instead would not do it, because a reader
// refuses a line whose `hash` is not its payload's matchHash (from_line), and
// the bucket would then be damaged for a different reason.
std::string
flip_issued_at_digit(std::string line)
{
    const std::string marker = "\"issuedAt\":";
    const std::size_t start = line.find(marker);
    if (start == std::string::npos)
        throw std::runtime_error("test: the line has no issuedAt field");
    std::size_t end = start + marker.size();
    while (end < line.size() && line[end] >= '0' && line[end] <= '9')
        ++end;
    if (end == start + marker.size())
        throw std::runtime_error("test: the issuedAt field has no digits");
    char& digit = line[end - 1];
    digit = (digit == '0') ? '1' : '0';
    return line;
}

} // namespace

class HashTreeVerifySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashTreeVerifySuite);
    CPPUNIT_TEST(testEmptyStoreIsCleanAtBothDepths);
    CPPUNIT_TEST(testHealthyStoreIsCleanAtBothDepths);
    CPPUNIT_TEST(testShallowVerifyDoesNotReadTheBuckets);
    CPPUNIT_TEST(testDeepVerifyReportsEveryDamagedBucket);
    CPPUNIT_TEST(testMissingBucketFileIsDamage);
    CPPUNIT_TEST(testRepeatedEntryIdIsDamage);
    CPPUNIT_TEST(testTornTailIsInformational);
    CPPUNIT_TEST(testVerifyChangesNothing);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testEmptyStoreIsCleanAtBothDepths();
    void testHealthyStoreIsCleanAtBothDepths();
    void testShallowVerifyDoesNotReadTheBuckets();
    void testDeepVerifyReportsEveryDamagedBucket();
    void testMissingBucketFileIsDamage();
    void testRepeatedEntryIdIsDamage();
    void testTornTailIsInformational();
    void testVerifyChangesNothing();

private:
    fs::path store_root() const { return dir_->path() / kStoreDirName; }

    std::unique_ptr<dqvn::HashTree> open_store() const
    {
        dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
        return dqvn::HashTree::open(store_root().string(), cfg);
    }

    // Whether any damaged bucket the check reported is `bucket`.
    static bool reported(const dqvn::HashTree::VerifyResult& result, std::uint16_t bucket)
    {
        for (const dqvn::HashTree::VerifyResult::DamagedBucket& damaged : result.damaged_buckets) {
            if (damaged.bucket == bucket)
                return true;
        }
        return false;
    }

    // The problem text for `bucket`, or "" when it was not reported.
    static std::string problem_for(const dqvn::HashTree::VerifyResult& result,
                                   std::uint16_t bucket)
    {
        for (const dqvn::HashTree::VerifyResult::DamagedBucket& damaged : result.damaged_buckets) {
            if (damaged.bucket == bucket)
                return damaged.problem;
        }
        return std::string();
    }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashTreeVerifySuite);

void
HashTreeVerifySuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-hashtree-verify-");
}

void
HashTreeVerifySuite::tearDown()
{
    dir_.reset();
}

// A store with nothing in it: the interior nodes are the empty-subtree table of
// 6.3, so invariant 2 holds and no bucket has a file.  A deep check examines the
// whole shard and finds nothing (8.4).
void
HashTreeVerifySuite::testEmptyStoreIsCleanAtBothDepths()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();

    const dqvn::HashTree::VerifyResult shallow = tree->verify(false);
    CPPUNIT_ASSERT(shallow.clean());
    CPPUNIT_ASSERT(shallow.interior_consistent);
    CPPUNIT_ASSERT(shallow.interior_problem.empty());
    CPPUNIT_ASSERT(shallow.damaged_buckets.empty());
    // A shallow check makes no statement about any file, so it reads none and
    // examines none.
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), shallow.buckets_checked);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), shallow.buckets_read);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), shallow.stats.records);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), shallow.journal_bytes);

    const dqvn::HashTree::VerifyResult deep = tree->verify(true);
    CPPUNIT_ASSERT(deep.clean());
    CPPUNIT_ASSERT(deep.interior_consistent);
    // Every bucket of the tree is examined, because a bucket whose file went
    // missing is damage the table's metadata is what reveals (8.3).
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(dqvn::HashTree::kBucketCount),
                         deep.buckets_checked);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), deep.buckets_read);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), deep.torn_tails);
}

// An ordinary store: entries in two buckets, every file exactly what the table
// describes.  Both depths are clean and the counts are the store's own (17).
void
HashTreeVerifySuite::testHealthyStoreIsCleanAtBothDepths()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(make_entry(hash_in_bucket(0xa12f, 0x01), 0x01, 1765000000), outcome);
    tree->insert_or_append(make_entry(hash_in_bucket(0xa12f, 0x02), 0x02, 1765000060), outcome);
    tree->insert_or_append(make_entry(hash_in_bucket(0x0011, 0x03), 0x03, 1765000120), outcome);

    const dqvn::HashTree::VerifyResult shallow = tree->verify(false);
    CPPUNIT_ASSERT(shallow.clean());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(3), shallow.stats.records);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(2), shallow.stats.buckets_with_records);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint32_t>(2), shallow.stats.max_bucket_entries);
    // Three entries over two buckets: the largest bucket's file is the one the
    // metadata array reports, and verify() reads no file to say so.
    CPPUNIT_ASSERT(shallow.stats.bytes > 0);

    const dqvn::HashTree::VerifyResult deep = tree->verify(true);
    CPPUNIT_ASSERT(deep.clean());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(3), deep.stats.records);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), deep.buckets_read);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), deep.torn_tails);
}

// The headline case of gh issue #43: a bucket file whose lines no longer hash to
// the leaf the table names is damage that only a deep check can find, because
// invariant 1 is a statement about the file (8.4).  The shallow check reads no
// bucket and must report the store clean.
void
HashTreeVerifySuite::testShallowVerifyDoesNotReadTheBuckets()
{
    const std::uint16_t bucket = 0xa12f;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    const dqvn::Entry entry = make_entry(hash_in_bucket(bucket, 0x01), 0x01, 1765000000);
    tree->insert_or_append(entry, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    const dqvn::Hash256 table_leaf = tree->value(dqvn::HashTree::kDepth, bucket);

    // Rewrite the entry line in place: same length, different match hash, so a
    // different entry id and therefore a different leaf digest.
    const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
    std::vector<std::string> lines = bucket_lines(store_root().string(), bucket);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), lines.size());
    const std::size_t before = read_file(path).size();
    lines[1] = flip_issued_at_digit(lines[1]);
    write_file(path, lines[0] + "\n" + lines[1] + "\n");
    CPPUNIT_ASSERT_EQUAL(before, read_file(path).size());

    // Invariant 2 still holds: the table is consistent with its own leaves, and
    // the file is what disagrees with the table.
    const dqvn::HashTree::VerifyResult shallow = tree->verify(false);
    CPPUNIT_ASSERT_MESSAGE("a shallow verify reads no bucket and cannot see the damaged file",
                           shallow.clean());
    CPPUNIT_ASSERT(shallow.interior_consistent);

    const dqvn::HashTree::VerifyResult deep = tree->verify(true);
    CPPUNIT_ASSERT(!deep.clean());
    CPPUNIT_ASSERT(deep.interior_consistent);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), deep.damaged_buckets.size());
    CPPUNIT_ASSERT_EQUAL(bucket, deep.damaged_buckets[0].bucket);
    // The whole shard is examined, not only the bucket with a file: a bucket
    // whose file went missing is damage the metadata is what reveals (8.3).
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(dqvn::HashTree::kBucketCount),
                         deep.buckets_checked);
    // The same rule a read uses (bucket_disagreement), so the reason names the
    // leaf the table holds, which is the value a reader would have trusted.
    CPPUNIT_ASSERT_MESSAGE("the reason must name the leaf the table holds",
                           problem_for(deep, bucket).find(table_leaf.to_hex())
                               != std::string::npos);

    // The store's own view is unchanged, and its read agrees with the check:
    // the bucket the verify reports damaged is the bucket a lookup refuses to
    // answer from (9.1).
    CPPUNIT_ASSERT(tree->lookup(hash_in_bucket(bucket, 0x01)).damaged_bucket);
}

// Every damaged bucket is reported, not only the first: an operator repairing a
// store wants the whole list (9.1).
void
HashTreeVerifySuite::testDeepVerifyReportsEveryDamagedBucket()
{
    const std::uint16_t first = 0x0011;
    const std::uint16_t second = 0xa12f;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(make_entry(hash_in_bucket(first, 0x01), 0x01, 1765000000), outcome);
    tree->insert_or_append(make_entry(hash_in_bucket(second, 0x02), 0x02, 1765000060), outcome);

    for (std::uint16_t bucket : {first, second}) {
        const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
        std::vector<std::string> lines = bucket_lines(store_root().string(), bucket);
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), lines.size());
        lines[1] = flip_issued_at_digit(lines[1]);
        write_file(path, lines[0] + "\n" + lines[1] + "\n");
    }

    const dqvn::HashTree::VerifyResult deep = tree->verify(true);
    CPPUNIT_ASSERT(!deep.clean());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), deep.damaged_buckets.size());
    CPPUNIT_ASSERT(reported(deep, first));
    CPPUNIT_ASSERT(reported(deep, second));
    // The pass visits buckets in ascending id order, so the report does too.
    CPPUNIT_ASSERT_EQUAL(first, deep.damaged_buckets[0].bucket);
    CPPUNIT_ASSERT_EQUAL(second, deep.damaged_buckets[1].bucket);
}

// A file that is gone while the table says the bucket held entries is damage
// rather than an empty bucket, because the absence of a file cannot be read as
// the empty-leaf constant when the table's leaf is not it (8.3).
void
HashTreeVerifySuite::testMissingBucketFileIsDamage()
{
    const std::uint16_t bucket = 0x1b1b;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(make_entry(hash_in_bucket(bucket, 0x01), 0x01, 1765000000), outcome);
    const std::uint64_t bytes = tree->bucket_meta(bucket).byte_size;
    CPPUNIT_ASSERT(bytes > 0);

    const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
    CPPUNIT_ASSERT(std::filesystem::remove(path));

    // The shallow check cannot see it, and the deep check reports it as damage.
    const dqvn::HashTree::VerifyResult shallow = tree->verify(false);
    CPPUNIT_ASSERT(shallow.clean());
    const dqvn::HashTree::VerifyResult deep = tree->verify(true);
    CPPUNIT_ASSERT(!deep.clean());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), deep.damaged_buckets.size());
    CPPUNIT_ASSERT_EQUAL(bucket, deep.damaged_buckets[0].bucket);
    CPPUNIT_ASSERT_MESSAGE("the reason must say the file is missing",
                           problem_for(deep, bucket).find("missing") != std::string::npos);
}

// Invariant 4 of 8.4: no entry id twice in a bucket.  The insert path enforces
// it (9.4), so reaching it means a file written by something else, and a deep
// check names the id rather than letting leaf_digest() refuse the set by
// throwing (6.2).
void
HashTreeVerifySuite::testRepeatedEntryIdIsDamage()
{
    const std::uint16_t bucket = 0x2c2c;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    const dqvn::Entry entry = make_entry(hash_in_bucket(bucket, 0x01), 0x01, 1765000000);
    tree->insert_or_append(entry, outcome);

    // The same line twice.  The file is now longer than the table's baseline
    // too, but the repeated id is what the check reports: it is checked first,
    // because the leaf digest of a set with a duplicated id is not defined.
    const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
    const std::vector<std::string> lines = bucket_lines(store_root().string(), bucket);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), lines.size());
    append_file(path, lines[1] + "\n");

    const dqvn::HashTree::VerifyResult deep = tree->verify(true);
    CPPUNIT_ASSERT(!deep.clean());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), deep.damaged_buckets.size());
    CPPUNIT_ASSERT_EQUAL(bucket, deep.damaged_buckets[0].bucket);
    const std::string problem = problem_for(deep, bucket);
    CPPUNIT_ASSERT_MESSAGE("the reason must name the repeated id",
                           problem.find(entry.entry_id.to_hex()) != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("the reason must say the id is there twice",
                           problem.find("twice") != std::string::npos);
}

// A torn tail is a crash mid-append: readers stop at the last LF and the next
// append repairs it, so it is informational rather than damage (8.4, 9.4).  A
// verify that does not take writer.lock may see one and must not report it as a
// damaged bucket.
void
HashTreeVerifySuite::testTornTailIsInformational()
{
    const std::uint16_t bucket = 0x3d3d;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(make_entry(hash_in_bucket(bucket, 0x01), 0x01, 1765000000), outcome);

    // A partial line past the last LF: its bytes are not part of the committed
    // length, so the table's baseline is still what the file holds.
    const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
    const std::uint64_t committed = tree->bucket_meta(bucket).byte_size;
    append_file(path, "{\"hash\":\"a12f");

    const dqvn::HashTree::VerifyResult deep = tree->verify(true);
    CPPUNIT_ASSERT_MESSAGE("a torn tail is not damage", deep.clean());
    CPPUNIT_ASSERT(deep.damaged_buckets.empty());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), deep.buckets_read);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), deep.torn_tails);
    // And the bytes past the last line are all that the torn tail is: the
    // committed length the check compared is unchanged.
    CPPUNIT_ASSERT_EQUAL(committed, tree->bucket_meta(bucket).byte_size);
}

// verify() takes no lock and writes nothing: it reads the table and the files
// the way a backup would, so a store it reports damaged is still damaged
// afterwards, and the second check says exactly the same thing (8.4).
void
HashTreeVerifySuite::testVerifyChangesNothing()
{
    const std::uint16_t bucket = 0xa12f;
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(make_entry(hash_in_bucket(bucket, 0x01), 0x01, 1765000000), outcome);

    const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), bucket);
    std::vector<std::string> lines = bucket_lines(store_root().string(), bucket);
    lines[1] = flip_issued_at_digit(lines[1]);
    write_file(path, lines[0] + "\n" + lines[1] + "\n");
    const std::string damaged_text = read_file(path);

    const dqvn::Hash256 root = tree->root();
    const std::uint64_t epoch = tree->epoch();
    const std::uint64_t journal = tree->journal_bytes();
    const std::uint64_t committed = tree->bucket_meta(bucket).byte_size;

    const dqvn::HashTree::VerifyResult first = tree->verify(true);
    CPPUNIT_ASSERT(!first.clean());

    // Nothing moved: not the root, not the epoch, not the journal, not the file
    // the check read, and not the table's baseline for the damaged bucket.
    CPPUNIT_ASSERT(tree->root() == root);
    CPPUNIT_ASSERT_EQUAL(epoch, tree->epoch());
    CPPUNIT_ASSERT_EQUAL(journal, tree->journal_bytes());
    CPPUNIT_ASSERT_EQUAL(committed, tree->bucket_meta(bucket).byte_size);
    CPPUNIT_ASSERT_EQUAL(damaged_text, read_file(path));

    const dqvn::HashTree::VerifyResult second = tree->verify(true);
    CPPUNIT_ASSERT_EQUAL(first.damaged_buckets.size(), second.damaged_buckets.size());
    CPPUNIT_ASSERT_EQUAL(problem_for(first, bucket), problem_for(second, bucket));
}
