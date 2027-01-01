// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the bucket files of dqvn::HashTree (lib/src/HashTree.cpp;
// docs/hash-storage.md sections 7, 9.1 to 9.5, 8.3 and 19.2): the header line,
// the entry line, lookup, the insert paths and their merge rule, the torn-tail
// repair, the single-writer lock, the rescan at open, and what a file that is
// not the one the table describes does to each of them (8.3, 9.1).  Cases O1 to
// O12 of the document's test plan (21.2) are here.
//
// The entries are synthetic but structurally exact: a submission payload with
// the same base64 fields a real one carries, wrapped in a signed core with the
// same field set.  The store never verifies a signature or decrypts anything
// (DQ8), so the callsign signature and the ciphertext are opaque bytes here, the
// way they are opaque to a node.  testFromSubmissionRealFrame() builds one
// through the real Qso and Message classes, so the path the node will take is
// covered too.
//
// Every store lives under its own dqvn_test::TempDir, and a test that needs a
// second store gives it a second root: the writer lock of 19.1 lets one store
// own a root at a time, which is itself a case below.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "Config.h"
#include "HashProfile.h"
#include "HashTree.h"
#include "Message.h"
#include "Platform.h"
#include "ProtocolErrors.h"
#include "Qso.h"
#include "Util.h"
#include "test_message_common.h"
#include "test_support.h"

#include "crypto/P384KeyPair.h"
#include "crypto/Sha256.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

const char* const kStoreDirName = "submissions";

// The one submission this suite stores by hand, as a set of fields.  The
// match hash lands in the bucket its first two bytes name, so a test can put
// entries in a chosen bucket.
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

// The signed core of a frame carrying `payload`: the field set of 7.2 with the
// mutable relay fields absent, which is what the store keeps.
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
    core["signature"] = dqvn::Base64::encode_std_padded(std::vector<std::uint8_t>(96, 0x11));
    return core;
}

// The submission payload JSON for one entry: the four identity fields of 6.1
// plus the revision, in the shape a real submission has.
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

// One entry as the node's submission handler will build it (T25): the decoded
// identity fields plus the signed core, and the entry id over those fields.
// The store recomputes the id when it reads the line back, so a round trip
// through a test using this helper checks that the two agree.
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

// One entry in `bucket`, distinguished by `tag`, for the tests that need a
// stored record but not a particular one.
dqvn::Entry
entry_in_bucket(std::uint16_t bucket, std::uint8_t tag, const std::string& msg_id)
{
    return make_entry(hash_in_bucket(bucket, tag),
                      value_with_tag(0x40, tag),
                      value_with_tag(0x20, tag),
                      signature_with_tag(tag),
                      0,
                      1765000000,
                      msg_id);
}

// The lines of a bucket file, the header first, from the file itself: an
// assertion about what is on disk rather than about what the store remembers.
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

// Re-verify a frame signature the way a holder of the sender's key does: hash
// the exact payload bytes, never a parsed or re-serialized payload object, and
// rebuild the pipe-separated signature input from the signed fields.  `expiresAt`
// is absent from the core when the frame had none, where the signature input
// carries 0.
bool
verify_frame_signature(const nlohmann::json& core,
                       const std::vector<uint8_t>& payload_bytes,
                       const dqvn::crypto::KeyPair& key)
{
    const std::string payload_hash_b64 =
        dqvn::Base64::encode_urlsafe(dqvn::crypto::Sha256::hash(payload_bytes));
    const std::int64_t expires_at =
        core.contains("expiresAt") ? core.at("expiresAt").get<std::int64_t>() : 0;
    const std::string sig_input =
        core.at("msgId").get<std::string>() + "|" +
        core.at("msgType").get<std::string>() + "|" +
        core.at("src").get<std::string>() + "|" +
        core.at("dest").get<std::string>() + "|" +
        std::to_string(core.at("issuedAt").get<std::int64_t>()) + "|" +
        std::to_string(expires_at) + "|" +
        core.at("nonce").get<std::string>() + "|" + payload_hash_b64;
    const std::vector<uint8_t> signature =
        dqvn::Base64::decode(core.at("signature").get<std::string>());
    return key.verify(signature, dqvn::Bytes::from_string(sig_input));
}

// The hash profiles the shipped default configuration's active network
// carries, read through a throwaway config path so no operator's real
// configuration is touched.  create_submissions takes no defaults, so the one
// test that builds a real submission must supply them.
const std::vector<dqvn::HashProfile>&
default_profiles()
{
    static const std::vector<dqvn::HashProfile> profiles = []() {
        const dqvn_test::TempDir dir("dqvn-hashtree-profile-test-");
        const dqvn::config::Config cfg((dir.path() / "config.jsonc").string());
        const std::optional<dqvn::config::Network> active =
            cfg.network_by_name(cfg.network());
        if (!active)
            throw std::runtime_error("test: the default configuration has no active network");
        return active->hash_profiles;
    }();
    return profiles;
}

} // namespace

class HashTreeOpsSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashTreeOpsSuite);
    CPPUNIT_TEST(testInsertThenLookup);
    CPPUNIT_TEST(testLookupOfAnAbsentBucket);
    CPPUNIT_TEST(testTwoEntriesOneHash);
    CPPUNIT_TEST(testTwoSidesOfOneHash);
    CPPUNIT_TEST(testDuplicateAndOlderCopy);
    CPPUNIT_TEST(testUpdateToALaterTime);
    CPPUNIT_TEST(testOutcomeKinds);
    CPPUNIT_TEST(testBatchAcrossBuckets);
    CPPUNIT_TEST(testBatchRepeatsWithinTheBatch);
    CPPUNIT_TEST(testFullHashFilter);
    CPPUNIT_TEST(testLookupOrderIsArrivalOrder);
    CPPUNIT_TEST(testReopenRebuildsTheTable);
    CPPUNIT_TEST(testSecondStoreRefusedUntilTheFirstIsClosed);
    CPPUNIT_TEST(testQuiesceReleasesTheLockAndCheckpoints);
    CPPUNIT_TEST(testWritesRefusedWhileQuiesced);
    CPPUNIT_TEST(testResumeReacquiresTheLock);
    CPPUNIT_TEST(testResumeRefusesAChangedJournal);
    CPPUNIT_TEST(testTornTailRepair);
    CPPUNIT_TEST(testDamagedBucket);
    CPPUNIT_TEST(testInsertRefusesAnEntryWithoutATimeRegister);
    CPPUNIT_TEST(testLineWithoutATimeRegisterIsDamaged);
    CPPUNIT_TEST(testShortenedBucketIsDamaged);
    CPPUNIT_TEST(testHeaderCarriesTheCountAndLeafAtTheWrite);
    CPPUNIT_TEST(testPerBucketCap);
    CPPUNIT_TEST(testFileModes);
    CPPUNIT_TEST(testSymlinkedBucketIsRefused);
    CPPUNIT_TEST(testFromSubmissionRealFrame);
    CPPUNIT_TEST(testResignSameAwardStableEntryId);
    CPPUNIT_TEST(testStoredLinePreservesSignedPayloadBytes);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testInsertThenLookup();
    void testLookupOfAnAbsentBucket();
    void testTwoEntriesOneHash();
    void testTwoSidesOfOneHash();
    void testDuplicateAndOlderCopy();
    void testUpdateToALaterTime();
    void testOutcomeKinds();
    void testBatchAcrossBuckets();
    void testBatchRepeatsWithinTheBatch();
    void testFullHashFilter();
    void testLookupOrderIsArrivalOrder();
    void testReopenRebuildsTheTable();
    void testSecondStoreRefusedUntilTheFirstIsClosed();
    void testQuiesceReleasesTheLockAndCheckpoints();
    void testWritesRefusedWhileQuiesced();
    void testResumeReacquiresTheLock();
    void testResumeRefusesAChangedJournal();
    void testTornTailRepair();
    void testDamagedBucket();
    void testInsertRefusesAnEntryWithoutATimeRegister();
    void testLineWithoutATimeRegisterIsDamaged();
    void testShortenedBucketIsDamaged();
    void testHeaderCarriesTheCountAndLeafAtTheWrite();
    void testPerBucketCap();
    void testFileModes();
    void testSymlinkedBucketIsRefused();
    void testFromSubmissionRealFrame();
    void testResignSameAwardStableEntryId();
    void testStoredLinePreservesSignedPayloadBytes();

private:
    fs::path store_root() const { return dir_->path() / kStoreDirName; }

    std::unique_ptr<dqvn::HashTree> open_store() const
    {
        return open_store_at(store_root());
    }

    std::unique_ptr<dqvn::HashTree> open_store_at(const fs::path& root,
                                                 int max_entries_per_bucket = 0) const
    {
        dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
        if (max_entries_per_bucket > 0)
            cfg.set_node_max_entries_per_bucket(max_entries_per_bucket);
        return dqvn::HashTree::open(root.string(), cfg);
    }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashTreeOpsSuite);

void
HashTreeOpsSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-hashtree-ops-");
}

void
HashTreeOpsSuite::tearDown()
{
    dir_.reset();
}

// O1 and O10: an entry goes in, comes back, and is on disk in the shape of 7.1
// and 7.2.
void
HashTreeOpsSuite::testInsertThenLookup()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0xa12f, 0x01);
    const dqvn::Hash256 keypart = value_with_tag(0x40, 0x02);
    const dqvn::Hash256 fingerprint = value_with_tag(0x20, 0x03);
    const dqvn::PayloadSignature signature = signature_with_tag(0x60);
    const dqvn::Entry entry = make_entry(hash, keypart, fingerprint, signature, 0, 1765000000,
                                         "msg-1");

    const dqvn::Hash256 empty_root = tree->root();
    const std::uint64_t before = static_cast<std::uint64_t>(dqvn::now());
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    const std::uint64_t after = static_cast<std::uint64_t>(dqvn::now());
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    CPPUNIT_ASSERT(outcome.duplicates.empty());
    // A new match-hash node changes the root: the leaf covers one more entry.
    CPPUNIT_ASSERT(tree->root() != empty_root);

    const dqvn::HashTree::LookupResult found = tree->lookup(hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT(!found.damaged_bucket);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
    // The id the reader recomputes from the payload is the one the insert was
    // given: a mismatch here would mean two nodes disagree on the record.
    CPPUNIT_ASSERT(found.entries[0].entry_id == entry.entry_id);
    CPPUNIT_ASSERT(found.entries[0].match_hash == hash);
    CPPUNIT_ASSERT(found.entries[0].revision == 0);
    CPPUNIT_ASSERT(found.entries[0].signature == signature);
    CPPUNIT_ASSERT(found.entries[0].keypart == keypart);
    CPPUNIT_ASSERT(found.entries[0].key_fingerprint == fingerprint);
    CPPUNIT_ASSERT_EQUAL(entry.signed_core.dump(), found.entries[0].signed_core.dump());
    // The receipt time is this node's own clock, read when it stored the
    // entry, and never the sender's issuedAt (7.2).
    CPPUNIT_ASSERT(found.entries[0].submitted >= before);
    CPPUNIT_ASSERT(found.entries[0].submitted <= after);
    CPPUNIT_ASSERT(found.entries[0].submitted != 1765000000u);
    CPPUNIT_ASSERT(found.entries[0].stored_issued_at() == 1765000000u);

    // O2: the sibling hash in the same bucket is not present, and neither is a
    // hash in a bucket with no file.
    CPPUNIT_ASSERT(tree->contains(hash));
    CPPUNIT_ASSERT(!tree->contains(hash_in_bucket(0xa12f, 0x02)));
    CPPUNIT_ASSERT(!tree->contains(hash_in_bucket(0x0000, 0x01)));

    // The file is at the nibble path of 7, holds a header and one entry line,
    // and the entry line has the field set of 7.2 with `hash` first.
    CPPUNIT_ASSERT(fs::is_regular_file(dqvn::HashTree::bucket_file_path(store_root().string(),
                                                                        0xa12f)));
    const std::vector<std::string> lines = bucket_lines(store_root(), 0xa12f);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), lines.size());
    const nlohmann::json header = parse_line(lines[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("a12f"), header.at("bk").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(1, header.at("v").get<int>());
    // At the write, the header's count and leaf describe the file (7.1).
    CPPUNIT_ASSERT_EQUAL(1u, header.at("n").get<unsigned>());
    CPPUNIT_ASSERT_EQUAL(dqvn::Hash256::from_base64(header.at("d").get<std::string>())
                             .to_hex(),
                         tree->value(dqvn::HashTree::kDepth, 0xa12f).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::size_t(8), dqvn::Base64::decode(header.at("s").get<std::string>())
                                             .size());

    CPPUNIT_ASSERT_EQUAL(std::string("{\"hash\":\""), lines[1].substr(0, 9));
    const nlohmann::json line = parse_line(lines[1]);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), line.size());
    CPPUNIT_ASSERT_EQUAL(hash.to_hex(), line.at("hash").get<std::string>());
    const nlohmann::json& msg = line.at("msg");
    // The signed core and nothing else: no mutable relay field survived, and
    // every signed field is there.
    CPPUNIT_ASSERT(!msg.contains("ttl"));
    CPPUNIT_ASSERT(!msg.contains("seenBy"));
    CPPUNIT_ASSERT(!msg.contains("sourceRoute"));
    for (const char* field : {"msgId", "msgType", "src", "dest", "issuedAt", "nonce",
                              "payloadStr", "signature"}) {
        CPPUNIT_ASSERT_MESSAGE(field, msg.contains(field));
    }
    CPPUNIT_ASSERT(!msg.contains("payload"));
    // The line is the authority, so the metadata mirrors it (8.1).
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), tree->bucket_meta(0xa12f).entry_count);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(lines[0].size() + 1 + lines[1].size() + 1),
                         tree->bucket_meta(0xa12f).byte_size);
}

// O8: an absent bucket is not_found and no error, and looking does not create
// the file it found nothing in.
void
HashTreeOpsSuite::testLookupOfAnAbsentBucket()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0x1234, 0x01);

    const dqvn::HashTree::LookupResult found = tree->lookup(hash);
    CPPUNIT_ASSERT(!found.found);
    CPPUNIT_ASSERT(!found.damaged_bucket);
    CPPUNIT_ASSERT(found.entries.empty());
    CPPUNIT_ASSERT(!tree->contains(hash));
    CPPUNIT_ASSERT(!fs::exists(dqvn::HashTree::bucket_file_path(store_root().string(), 0x1234)));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), tree->bucket_meta(0x1234).entry_count);
}

// O3: two entries for one match hash are two entries, and the leaf covers both.
void
HashTreeOpsSuite::testTwoEntriesOneHash()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0xbeef, 0x01);
    const dqvn::Entry first = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x10), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash, value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x01), signature_with_tag(0x20), 1,
                                          1765000060, "msg-2");

    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(first, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    tree->insert_or_append(second, outcome);
    // The match hash is already in the bucket, so this is another entry for
    // it, not a new match-hash node (9.3, 9.4).
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kAppendedHash, outcome.kind);

    const dqvn::HashTree::LookupResult found = tree->lookup(hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), found.entries.size());
    CPPUNIT_ASSERT(found.entries[0].entry_id == first.entry_id);
    CPPUNIT_ASSERT(found.entries[1].entry_id == second.entry_id);

    // The leaf is the digest of both (entry id, stored time) pairs (6.2).
    const std::vector<dqvn::LeafEntry> leaf{{first.entry_id, 1765000000},
                                            {second.entry_id, 1765000060}};
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::leaf_digest(0xbeef, leaf).to_hex(),
                         tree->value(dqvn::HashTree::kDepth, 0xbeef).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), bucket_lines(store_root(), 0xbeef).size());
}

// O4: the two sides of one QSO share a match hash and differ in fingerprint,
// keypart and signature, so they are two entries and neither is a duplicate.
void
HashTreeOpsSuite::testTwoSidesOfOneHash()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0x0001, 0x01);
    const dqvn::Entry side_a = make_entry(hash, value_with_tag(0x40, 0x0a),
                                          value_with_tag(0x20, 0x0a), signature_with_tag(0x30), 0,
                                          1765000000, "msg-a");
    const dqvn::Entry side_b = make_entry(hash, value_with_tag(0x40, 0x0b),
                                          value_with_tag(0x20, 0x0b), signature_with_tag(0x40), 0,
                                          1765001000, "msg-b");

    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(side_a, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    tree->insert_or_append(side_b, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kAppendedHash, outcome.kind);

    const dqvn::HashTree::LookupResult found = tree->lookup(hash);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), found.entries.size());
    CPPUNIT_ASSERT(found.entries[0].entry_id != found.entries[1].entry_id);
    // They are the same award and different callers: the fingerprints, the
    // keyparts and the signatures differ, which is what makes them two ids.
    CPPUNIT_ASSERT(found.entries[0].key_fingerprint != found.entries[1].key_fingerprint);
    CPPUNIT_ASSERT(found.entries[0].keypart != found.entries[1].keypart);
    CPPUNIT_ASSERT(found.entries[0].signature != found.entries[1].signature);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), bucket_lines(store_root(), 0x0001).size());
}

// O5 and O12: the same entry again, and an older copy of it, are duplicates and
// change nothing.
void
HashTreeOpsSuite::testDuplicateAndOlderCopy()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0x0f0f, 0x01);
    const dqvn::Entry entry = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");

    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    const std::uint64_t bytes = tree->bucket_meta(0x0f0f).byte_size;
    const dqvn::Hash256 root = tree->root();

    // The same framing again: the id is the same, so it is a duplicate, and
    // the stored entry comes back for the ack (9.4 step 2, DQ2).
    tree->insert_or_append(entry, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), outcome.duplicates.size());
    CPPUNIT_ASSERT(outcome.duplicates[0].entry_id == entry.entry_id);
    CPPUNIT_ASSERT_EQUAL(bytes, tree->bucket_meta(0x0f0f).byte_size);
    CPPUNIT_ASSERT(tree->root() == root);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), bucket_lines(store_root(), 0x0f0f).size());

    // An older reframing of the same award carries no new information (6.1).
    const dqvn::Entry older = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1764999000, "msg-0");
    tree->insert_or_append(older, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), outcome.duplicates.size());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1765000000),
                         outcome.duplicates[0].stored_issued_at());
    CPPUNIT_ASSERT_EQUAL(bytes, tree->bucket_meta(0x0f0f).byte_size);
    CPPUNIT_ASSERT(tree->root() == root);
}

// O11: a later reframing of the same award replaces the stored copy, and the
// time register and the leaf digest move with it.
void
HashTreeOpsSuite::testUpdateToALaterTime()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0x2222, 0x01);
    const dqvn::Entry first = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry other = make_entry(hash_in_bucket(0x2222, 0x02), value_with_tag(0x40, 0x09),
                                         value_with_tag(0x20, 0x09), signature_with_tag(0x09), 0,
                                         1765000000, "msg-9");

    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(first, outcome);
    tree->insert_or_append(other, outcome);
    const std::vector<std::string> before = bucket_lines(store_root(), 0x2222);
    const dqvn::Hash256 root_before = tree->root();
    const std::uint64_t receipt_time = tree->lookup(first.match_hash).entries[0].submitted;

    // The same award, framed later.  The ciphertext and the header may differ;
    // the identity fields and the award payload do not (6.1).
    dqvn::Entry later = first;
    later.signed_core["issuedAt"] = static_cast<std::int64_t>(1765000600);
    later.signed_core["msgId"] = "msg-1-again";
    tree->insert_or_append(later, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kUpdated, outcome.kind);
    CPPUNIT_ASSERT(outcome.duplicates.empty());
    CPPUNIT_ASSERT(tree->root() != root_before);

    // One line for the id, not two, and it is the later copy.
    const std::vector<std::string> after = bucket_lines(store_root(), 0x2222);
    CPPUNIT_ASSERT_EQUAL(before.size(), after.size());
    const dqvn::HashTree::LookupResult found = tree->lookup(first.match_hash);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
    CPPUNIT_ASSERT(found.entries[0].entry_id == first.entry_id);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1765000600), found.entries[0].stored_issued_at());
    // The other record in the same bucket is untouched and still found.
    const dqvn::HashTree::LookupResult untouched = tree->lookup(other.match_hash);
    CPPUNIT_ASSERT(untouched.found);
    CPPUNIT_ASSERT(untouched.entries[0].entry_id == other.entry_id);
    // The node keeps the receipt time it first recorded for this id, rather
    // than the time of the rewrite (7.2).
    CPPUNIT_ASSERT_EQUAL(receipt_time, found.entries[0].submitted);

    // The other entry's line is byte for byte what it was: a rewrite replaces
    // one line, not the file's contents.
    const nlohmann::json other_before = parse_line(before[2]);
    const nlohmann::json other_after = parse_line(after[2]);
    CPPUNIT_ASSERT_EQUAL(other_before.dump(), other_after.dump());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), tree->bucket_meta(0x2222).entry_count);
}

// O7: the four kinds of outcome a caller can observe.
void
HashTreeOpsSuite::testOutcomeKinds()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0x3333, 0x01);
    const dqvn::Entry first = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry second = make_entry(hash, value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 1,
                                          1765000000, "msg-2");

    dqvn::HashTree::InsertOutcome outcome;
    tree->insert(first, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);

    tree->append(second, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kAppendedHash, outcome.kind);

    // A caller that asks for insert() on an existing hash, or append() on a new
    // one, gets what actually happened rather than what it expected.
    tree->insert(second, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
    tree->append(make_entry(hash_in_bucket(0x3334, 0x01), value_with_tag(0x40, 0x03),
                            value_with_tag(0x20, 0x03), signature_with_tag(0x62), 0, 1765000000,
                            "msg-3"),
                 outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);

    dqvn::Entry later = first;
    later.signed_core["issuedAt"] = static_cast<std::int64_t>(1765000900);
    tree->insert_or_append(later, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kUpdated, outcome.kind);
    tree->insert_or_append(later, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
}

// O6: one submitting side of a QSO is three buckets, and a batch writes each of
// them once.
void
HashTreeOpsSuite::testBatchAcrossBuckets()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Entry one = make_entry(hash_in_bucket(0x4400, 0x01), value_with_tag(0x40, 0x01),
                                       value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                       1765000000, "msg-1");
    const dqvn::Entry two = make_entry(hash_in_bucket(0x5500, 0x01), value_with_tag(0x40, 0x01),
                                       value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                       1765000300, "msg-2");
    const dqvn::Entry three = make_entry(hash_in_bucket(0x6600, 0x01), value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000600, "msg-3");

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({one, two, three}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), outcomes.size());
    for (const dqvn::HashTree::InsertOutcome& outcome : outcomes)
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);

    CPPUNIT_ASSERT_EQUAL(std::size_t(2), bucket_lines(store_root(), 0x4400).size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), bucket_lines(store_root(), 0x5500).size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), bucket_lines(store_root(), 0x6600).size());
    CPPUNIT_ASSERT(tree->lookup(one.match_hash).found);
    CPPUNIT_ASSERT(tree->lookup(two.match_hash).found);
    CPPUNIT_ASSERT(tree->lookup(three.match_hash).found);

    // The same batch again is three duplicates and writes nothing.
    const std::uint64_t bytes = tree->bucket_meta(0x4400).byte_size;
    tree->insert_batch({one, two, three}, outcomes);
    for (const dqvn::HashTree::InsertOutcome& outcome : outcomes)
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(bytes, tree->bucket_meta(0x4400).byte_size);
}

// 9.5: an entry that repeats one earlier in the same batch is a duplicate of
// that one, not a second line.
void
HashTreeOpsSuite::testBatchRepeatsWithinTheBatch()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0x7777, 0x01);
    const dqvn::Entry entry = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const dqvn::Entry other = make_entry(hash, value_with_tag(0x40, 0x02),
                                         value_with_tag(0x20, 0x02), signature_with_tag(0x61), 1,
                                         1765000000, "msg-2");

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({entry, entry, other, entry}, outcomes);
    CPPUNIT_ASSERT_EQUAL(std::size_t(4), outcomes.size());
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcomes[0].kind);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcomes[1].kind);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kAppendedHash, outcomes[2].kind);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcomes[3].kind);
    // The first occurrence wins, and the duplicate reports it (9.5).
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), outcomes[1].duplicates.size());
    CPPUNIT_ASSERT(outcomes[1].duplicates[0].entry_id == entry.entry_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), bucket_lines(store_root(), 0x7777).size());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), tree->bucket_meta(0x7777).entry_count);
}

// O9: two hashes sharing the first 16 bits are one bucket but two records, and
// neither leaks into the other's lookup.
void
HashTreeOpsSuite::testFullHashFilter()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 left = hash_in_bucket(0x8888, 0x01);
    const dqvn::Hash256 right = hash_in_bucket(0x8888, 0x02);  // same bucket, other byte
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::bucket_of(left), dqvn::HashTree::bucket_of(right));

    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(make_entry(left, value_with_tag(0x40, 0x01), value_with_tag(0x20, 0x01),
                                      signature_with_tag(0x60), 0, 1765000000, "msg-l"),
                           outcome);
    tree->insert_or_append(make_entry(right, value_with_tag(0x40, 0x01), value_with_tag(0x20, 0x01),
                                      signature_with_tag(0x60), 0, 1765000000, "msg-r"),
                           outcome);

    const dqvn::HashTree::LookupResult found_left = tree->lookup(left);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found_left.entries.size());
    CPPUNIT_ASSERT(found_left.entries[0].match_hash == left);
    const dqvn::HashTree::LookupResult found_right = tree->lookup(right);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found_right.entries.size());
    CPPUNIT_ASSERT(found_right.entries[0].match_hash == right);
    CPPUNIT_ASSERT(found_left.entries[0].entry_id != found_right.entries[0].entry_id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), bucket_lines(store_root(), 0x8888).size());
}

// 9.1: the order is local arrival order, which is the file's order.
void
HashTreeOpsSuite::testLookupOrderIsArrivalOrder()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0x9999, 0x01);
    std::vector<dqvn::Entry> entries;
    for (std::uint8_t index = 0; index < 5; ++index) {
        entries.push_back(make_entry(hash, value_with_tag(0x40, index),
                                     value_with_tag(0x20, index),
                                     signature_with_tag(static_cast<std::uint8_t>(0x60 + index)),
                                     index, 1765000000 + index, "msg-" + std::to_string(index)));
    }
    // The last one first, so arrival order and id order cannot be confused.
    std::vector<dqvn::Entry> shuffled{entries[4], entries[0], entries[2], entries[1], entries[3]};
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch(shuffled, outcomes);

    const dqvn::HashTree::LookupResult found = tree->lookup(hash);
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), found.entries.size());
    for (std::size_t index = 0; index < shuffled.size(); ++index)
        CPPUNIT_ASSERT(found.entries[index].entry_id == shuffled[index].entry_id);
}

// 8.3: the files are the authority, so a reopened store describes what they
// hold without a checkpoint to read.
void
HashTreeOpsSuite::testReopenRebuildsTheTable()
{
    const dqvn::Hash256 hash = hash_in_bucket(0xaaaa, 0x01);
    const dqvn::Entry entry = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");

    dqvn::Hash256 root;
    std::uint64_t bytes = 0;
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);
        tree->insert_or_append(make_entry(hash_in_bucket(0xbbbb, 0x01), value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x62), 1,
                                          1765000060, "msg-2"),
                               outcome);
        root = tree->root();
        bytes = tree->bucket_meta(0xaaaa).byte_size;
    }

    // The checkpoint goes, so the bucket files are the only record of what the
    // store holds and the reopen has to scan them (8.2, 8.3).  Every open leaves
    // a checkpoint behind now, which is why this one is removed rather than
    // being absent: the case is the rescan, not the file's absence.
    std::error_code ec;
    const bool removed = fs::remove(store_root() / "nodes.dqvn", ec);
    CPPUNIT_ASSERT_MESSAGE("the store must have had a checkpoint to remove", removed && !ec);

    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT(reopened->root() == root);
    const dqvn::HashTree::LookupResult found = reopened->lookup(hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
    CPPUNIT_ASSERT(found.entries[0].entry_id == entry.entry_id);
    CPPUNIT_ASSERT_EQUAL(bytes, reopened->bucket_meta(0xaaaa).byte_size);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->bucket_meta(0xaaaa).entry_count);
    // And an insert after the reopen still sees the stored entry as stored:
    // the same entry is a duplicate rather than a second line.
    dqvn::HashTree::InsertOutcome outcome;
    reopened->insert_or_append(entry, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
}

// 19.1, case P3 of 21.7: one store owns a root at a time.
void
HashTreeOpsSuite::testSecondStoreRefusedUntilTheFirstIsClosed()
{
    std::unique_ptr<dqvn::HashTree> first = open_store();
    std::string message;
    bool threw = false;
    try {
        open_store();
    } catch (const std::runtime_error& e) {
        threw = true;
        message = e.what();
    }
    CPPUNIT_ASSERT_MESSAGE("a second store on one root must be refused", threw);
    CPPUNIT_ASSERT_MESSAGE("the refusal must name the lock",
                           message.find("writer.lock") != std::string::npos);

    // Releasing the first store releases the lock.
    first.reset();
    std::unique_ptr<dqvn::HashTree> second = open_store();
    CPPUNIT_ASSERT(second != nullptr);
}

// 22.1: the export handshake.  Quiescing flushes, checkpoints and releases
// writer.lock, so the journal is empty, another handle can take the lock, and
// a second store can open the root while the first is stopped.
void
HashTreeOpsSuite::testQuiesceReleasesTheLockAndCheckpoints()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Entry entry = entry_in_bucket(0xa12f, 0x31, "msg-q1");
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    CPPUNIT_ASSERT(tree->journal_bytes() > 0);
    CPPUNIT_ASSERT(!tree->is_quiesced());

    tree->quiesce();
    CPPUNIT_ASSERT(tree->is_quiesced());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->journal_bytes());
    {
        // The checkpoint truncated the file the export copies.
        std::unique_ptr<dqvn::PlatformFile> journal =
            dqvn::Platform::instance().open_for_append(
                (store_root() / "journal.dqvn").string());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0),
                             static_cast<std::uint64_t>(journal->size()));
    }

    // writer.lock is released: another handle takes it, and a second store can
    // open the root while the first one is stopped for the export.
    {
        std::unique_ptr<dqvn::PlatformFile> lock =
            dqvn::Platform::instance().open_for_append(
                (store_root() / "writer.lock").string());
        CPPUNIT_ASSERT(lock->try_lock());
        lock->unlock();
    }
    {
        std::unique_ptr<dqvn::HashTree> second = open_store();
        CPPUNIT_ASSERT(second != nullptr);
    }

    tree->resume();
    CPPUNIT_ASSERT(!tree->is_quiesced());
    const dqvn::Entry later = entry_in_bucket(0xb234, 0x32, "msg-q2");
    tree->insert_or_append(later, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    CPPUNIT_ASSERT(tree->lookup(entry.match_hash).found);
}

// 22.1: while the store is stopped, every mutating entry point refuses with
// ERR_STORE_PAUSED while the read paths keep answering.  A caller that did not
// go through the control channel cannot write a store whose lock is released.
void
HashTreeOpsSuite::testWritesRefusedWhileQuiesced()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Entry entry = entry_in_bucket(0xc345, 0x33, "msg-q3");
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    tree->quiesce();

    // Reads are still served.
    CPPUNIT_ASSERT(tree->lookup(entry.match_hash).found);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), tree->stats().records);

    struct Refusal
    {
        const char* what;
        bool refused;
    };
    Refusal refusals[] = {
        {"insert", false},
        {"erase", false},
        {"compact", false},
    };
    try {
        tree->insert_or_append(entry_in_bucket(0xc346, 0x34, "msg-q4"), outcome);
    } catch (const dqvn::ProtocolException& e) {
        refusals[0].refused = true;
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_STORE_PAUSED), e.error_num());
    }
    try {
        tree->erase(entry.match_hash, nullptr, dqvn::HashTree::EvictReason::kAge);
    } catch (const dqvn::ProtocolException& e) {
        refusals[1].refused = true;
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_STORE_PAUSED), e.error_num());
    }
    try {
        tree->compact({0});
    } catch (const dqvn::ProtocolException& e) {
        refusals[2].refused = true;
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_STORE_PAUSED), e.error_num());
    }
    for (const Refusal& refusal : refusals)
        CPPUNIT_ASSERT_MESSAGE(std::string(refusal.what) + " must be refused while quiesced",
                               refusal.refused);

    // The committing calls are harmless while stopped: quiesce already did
    // both, and there is no journal handle to write through.
    tree->flush();
    tree->checkpoint(true);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->journal_bytes());
}

// 22.1: resume reacquires writer.lock, and a resume that cannot have it leaves
// the store stopped rather than running without the lock.
void
HashTreeOpsSuite::testResumeReacquiresTheLock()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    tree->quiesce();

    std::unique_ptr<dqvn::PlatformFile> held =
        dqvn::Platform::instance().open_for_append(
            (store_root() / "writer.lock").string());
    CPPUNIT_ASSERT(held->try_lock());
    CPPUNIT_ASSERT_THROW(tree->resume(), std::runtime_error);
    CPPUNIT_ASSERT_MESSAGE("a resume that cannot take the lock must leave the store quiesced",
                           tree->is_quiesced());

    held->unlock();
    held.reset();
    tree->resume();
    CPPUNIT_ASSERT(!tree->is_quiesced());

    // The store holds the lock again.
    std::unique_ptr<dqvn::PlatformFile> probe =
        dqvn::Platform::instance().open_for_append(
            (store_root() / "writer.lock").string());
    CPPUNIT_ASSERT(!probe->try_lock());
}

// 22.1: a journal that grew while the lock was released means another process
// wrote to the store.  The in-memory table cannot describe that write, so the
// store stays stopped rather than resuming on a snapshot it no longer matches.
void
HashTreeOpsSuite::testResumeRefusesAChangedJournal()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    tree->quiesce();

    {
        std::unique_ptr<dqvn::PlatformFile> journal =
            dqvn::Platform::instance().open_for_append(
                (store_root() / "journal.dqvn").string());
        journal->append("x");
    }
    CPPUNIT_ASSERT_THROW(tree->resume(), std::runtime_error);
    CPPUNIT_ASSERT(tree->is_quiesced());

    // Once the store is back as the export left it, the resume works.
    {
        std::unique_ptr<dqvn::PlatformFile> journal =
            dqvn::Platform::instance().open_for_append(
                (store_root() / "journal.dqvn").string());
        journal->truncate(0);
    }
    tree->resume();
    CPPUNIT_ASSERT(!tree->is_quiesced());
}

// 9.4 step 5 and 19.2: a torn tail is ignored by a reader and cut back by the
// next append.
void
HashTreeOpsSuite::testTornTailRepair()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0xcccc, 0x01);
    const dqvn::Entry entry = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);

    // A crash mid-append leaves a partial line.  A reader stops at the last LF,
    // so the entry is still found and the bucket is not damaged.
    const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), 0xcccc);
    append_file(path, "{\"hash\":\"cccc");
    CPPUNIT_ASSERT(tree->lookup(hash).found);
    CPPUNIT_ASSERT(!tree->lookup(hash).damaged_bucket);
    // The file has the header, the complete entry line, and the partial text:
    // the last of the three is what a reader ignores and an append repairs.
    const std::vector<std::string> torn = bucket_lines(store_root(), 0xcccc);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), torn.size());
    CPPUNIT_ASSERT_EQUAL(std::string("{\"hash\":\"cccc"), torn[2]);

    // The next append repairs the tail before writing, so the two entries are
    // separate lines and the partial text is gone.
    const dqvn::Entry second = make_entry(hash, value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 1,
                                          1765000060, "msg-2");
    tree->insert_or_append(second, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kAppendedHash, outcome.kind);

    const std::string text = read_file(path);
    // The file ends exactly at a line terminator, and every line of it is a
    // complete JSON object: the partial text was cut back rather than left to
    // merge with the line written after it.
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
    const dqvn::HashTree::LookupResult found = tree->lookup(hash);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), found.entries.size());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), tree->bucket_meta(0xcccc).entry_count);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(text.size()),
                         tree->bucket_meta(0xcccc).byte_size);
}

// 8.3 and 9.1: a bucket file that is not one is reported as damaged, never as
// empty and never as a silent partial read.
void
HashTreeOpsSuite::testDamagedBucket()
{
    const dqvn::Hash256 hash = hash_in_bucket(0xdddd, 0x01);
    const dqvn::Entry entry = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);

        // A line that is not an entry line: the bucket holds records the store
        // cannot read, which is damage rather than an empty bucket.
        const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), 0xdddd);
        append_file(path, "not a JSON line\n");
        const dqvn::HashTree::LookupResult damaged = tree->lookup(hash);
        CPPUNIT_ASSERT(damaged.damaged_bucket);
        CPPUNIT_ASSERT(!damaged.found);
        CPPUNIT_ASSERT(damaged.entries.empty());
        CPPUNIT_ASSERT(!tree->contains(hash));

        // Writing to it would mean merging against records the store cannot
        // see, so it is refused (the remedy is a sync repair, 9.1).
        bool threw = false;
        try {
            tree->insert_or_append(make_entry(hash_in_bucket(0xdddd, 0x02),
                                              value_with_tag(0x40, 0x02),
                                              value_with_tag(0x20, 0x02),
                                              signature_with_tag(0x62), 0, 1765000060, "msg-2"),
                                   outcome);
        } catch (const std::runtime_error&) {
            threw = true;
        }
        CPPUNIT_ASSERT_MESSAGE("a damaged bucket must not be written to", threw);
    }

    // The reopened store finds the same damage: the scan of 8.3 marks the
    // bucket rather than reading past the line it cannot parse.
    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT(reopened->lookup(hash).damaged_bucket);
}

// 9.4 step 1 and 9.5's first phase: the store refuses an entry it cannot hash
// rather than persisting it.  The one structural rule the store itself depends
// on is the time register the leaf digest commits to (6.2), and an entry whose
// signed core cannot supply one has to be refused before anything is written:
// the digest is computed from (entry id, stored issuedAt), so accepting it would
// throw from the middle of a commit or, on an append, from after the line it
// describes was already on disk.  from_submission() and from_line() cannot build
// such an entry, so reaching this is composing an Entry by hand.  The case makes
// the refused entry an append to a bucket that already holds a record, which is
// the shape in which "write, then hash" would leave the file a line longer than
// the table says.
void
HashTreeOpsSuite::testInsertRefusesAnEntryWithoutATimeRegister()
{
    // Two match hashes in one bucket, so the second is an append.
    const dqvn::Hash256 good_hash = hash_in_bucket(0x1b1b, 0x01);
    const dqvn::Hash256 bad_hash = hash_in_bucket(0x1b1b, 0x02);
    const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), 0x1b1b);

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(make_entry(good_hash, value_with_tag(0x40, 0x01),
                                      value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                      1765000000, "msg-1"),
                           outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    const std::uintmax_t bytes_before = fs::file_size(path);
    const std::size_t lines_before = bucket_lines(store_root(), 0x1b1b).size();

    dqvn::Entry bad = make_entry(bad_hash, value_with_tag(0x40, 0x02), value_with_tag(0x20, 0x02),
                                 signature_with_tag(0x61), 0, 1765000060, "msg-2");
    bad.signed_core.erase("issuedAt");

    bool threw = false;
    std::string message;
    try {
        tree->insert_or_append(bad, outcome);
    } catch (const std::invalid_argument& e) {
        threw = true;
        message = e.what();
    }
    CPPUNIT_ASSERT_MESSAGE("an entry with no time register must be refused", threw);

    // Refused before the bucket file was touched: it is the length and the line
    // count it had, and the store still holds its one record, so a caller's
    // fault has not left a line the table does not describe behind (9.1).
    CPPUNIT_ASSERT_EQUAL(bytes_before, fs::file_size(path));
    CPPUNIT_ASSERT_EQUAL(lines_before, bucket_lines(store_root(), 0x1b1b).size());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), tree->stats().records);
    CPPUNIT_ASSERT(tree->lookup(good_hash).found);
    CPPUNIT_ASSERT(!tree->lookup(good_hash).damaged_bucket);
    CPPUNIT_ASSERT_MESSAGE("the refusal names the time register it could not read",
                           message.find("issuedAt") != std::string::npos);

    // The batch path refuses the whole batch the same way and names the place
    // in it, with the file still untouched: the first phase validates before
    // the second writes anything, so the good entry beside it is not written
    // either (9.5).
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    threw = false;
    message.clear();
    try {
        tree->insert_batch({bad, make_entry(hash_in_bucket(0x1b1c, 0x03),
                                            value_with_tag(0x40, 0x03),
                                            value_with_tag(0x20, 0x03),
                                            signature_with_tag(0x62), 0, 1765000060, "msg-3")},
                           outcomes);
    } catch (const std::invalid_argument& e) {
        threw = true;
        message = e.what();
    }
    CPPUNIT_ASSERT_MESSAGE("a batch holding an unstorable entry must be refused", threw);
    CPPUNIT_ASSERT_EQUAL(bytes_before, fs::file_size(path));
    CPPUNIT_ASSERT_EQUAL(lines_before, bucket_lines(store_root(), 0x1b1b).size());
    CPPUNIT_ASSERT(!fs::exists(dqvn::HashTree::bucket_file_path(store_root().string(), 0x1b1c)));
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), tree->stats().records);
    CPPUNIT_ASSERT_MESSAGE("the refusal names the entry's place in the batch",
                           message.find("entry 0") != std::string::npos);

    // The refusal is not a bucket left broken: the same entry with its time
    // register restored stores, which is what tells "refused" from "damaged".
    // It lands as a new match-hash node, because the refused one was never
    // written: a store that had appended first and hashed afterwards would find
    // the old line here and call this an append.
    dqvn::Entry repaired = bad;
    repaired.signed_core["issuedAt"] = static_cast<std::int64_t>(1765000060);
    tree->insert_or_append(repaired, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(2), tree->stats().records);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), bucket_lines(store_root(), 0x1b1b).size());
}

// 8.3, 9.1, 6.1 and 6.2: the time register is part of what a line means, so a
// signed core that cannot supply one is not an entry line.  The case edits a
// stored line in place -- one key renamed, the byte count unchanged -- so the
// file is still the length the table holds and every other check passes.  The
// line parser is what has to refuse it, because the leaf digest is computed from
// (entry id, stored issuedAt): a line without a readable time register cannot be
// hashed, and a store that only found out when it hashed one would throw out of
// a read, a reconcile or a compaction instead of reporting damage.
void
HashTreeOpsSuite::testLineWithoutATimeRegisterIsDamaged()
{
    const dqvn::Hash256 hash = hash_in_bucket(0x1a1a, 0x01);
    const dqvn::Entry entry = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);
        CPPUNIT_ASSERT(tree->lookup(hash).found);

        const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), 0x1a1a);
        const std::uintmax_t before = fs::file_size(path);
        std::string text = read_file(path);
        const std::size_t at = text.find("\"issuedAt\"");
        CPPUNIT_ASSERT(at != std::string::npos);
        text.replace(at, 10, "\"issuedat\"");
        {
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            out << text;
        }
        CPPUNIT_ASSERT_EQUAL(before, fs::file_size(path));

        // Damage, reported rather than thrown: the bucket is not the set the
        // table describes, so the caller logs it and asks for a sync (9.1).
        const dqvn::HashTree::LookupResult damaged = tree->lookup(hash);
        CPPUNIT_ASSERT(damaged.damaged_bucket);
        CPPUNIT_ASSERT(!damaged.found);
        CPPUNIT_ASSERT(damaged.entries.empty());
        CPPUNIT_ASSERT(!tree->contains(hash));
    }

    // A reopen still opens: a bucket that is damaged is damage, not a fault that
    // stops the store (8.3).
    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT(reopened->lookup(hash).damaged_bucket);
}

// 8.3 and 9.1: a file that is shorter than the table says is damage, not a
// short-but-valid bucket.  A growth-only check would call this bucket healthy.
void
HashTreeOpsSuite::testShortenedBucketIsDamaged()
{
    const dqvn::Hash256 hash = hash_in_bucket(0x1212, 0x01);
    const dqvn::Entry entry = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);
        CPPUNIT_ASSERT(tree->lookup(hash).found);

        // An operator, a partial restore, or a disk fault cut the last line
        // off.  The table still describes the longer file, so the bucket no
        // longer matches what the store believes it holds.
        const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), 0x1212);
        const std::uintmax_t full = fs::file_size(path);
        const std::uintmax_t header_only = fs::file_size(path) / 2;
        fs::resize_file(path, header_only + 1);
        const dqvn::HashTree::LookupResult damaged = tree->lookup(hash);
        CPPUNIT_ASSERT(damaged.damaged_bucket);
        CPPUNIT_ASSERT(!damaged.found);
        CPPUNIT_ASSERT(full > header_only);
    }

    // Reopened, the scan reads the short file and records what it holds, so the
    // bucket is consistent again (with the entry gone, which sync repairs).
    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    const dqvn::HashTree::LookupResult found = reopened->lookup(hash);
    CPPUNIT_ASSERT(!found.found);
    CPPUNIT_ASSERT(!found.damaged_bucket);
}

// 7.1: the header carries the count and leaf of the file at the moment it is
// written, which is why an append makes it historical rather than wrong.
void
HashTreeOpsSuite::testHeaderCarriesTheCountAndLeafAtTheWrite()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0xeeee, 0x01);
    const dqvn::Entry entry = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);

    const std::string header_text = bucket_lines(store_root(), 0xeeee)[0];
    const nlohmann::json header = parse_line(header_text);
    CPPUNIT_ASSERT_EQUAL(1u, header.at("n").get<unsigned>());

    // An append leaves the header alone: the file grows, the header's count
    // does not, and the table keeps the true count (8.1, 8.3).
    tree->insert_or_append(make_entry(hash, value_with_tag(0x40, 0x02),
                                      value_with_tag(0x20, 0x02), signature_with_tag(0x61), 1,
                                      1765000060, "msg-2"),
                           outcome);
    CPPUNIT_ASSERT_EQUAL(header_text, bucket_lines(store_root(), 0xeeee)[0]);
    CPPUNIT_ASSERT_EQUAL(1u, parse_line(bucket_lines(store_root(), 0xeeee)[0]).at("n").get<unsigned>());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), tree->bucket_meta(0xeeee).entry_count);

    // A rewrite (here, an update) writes the header with what the file then
    // holds, and a new seal, because the file is a new file.
    const std::string seal_before = header.at("s").get<std::string>();
    dqvn::Entry later = entry;
    later.signed_core["issuedAt"] = static_cast<std::int64_t>(1765000900);
    tree->insert_or_append(later, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kUpdated, outcome.kind);

    const nlohmann::json rewritten = parse_line(bucket_lines(store_root(), 0xeeee)[0]);
    CPPUNIT_ASSERT_EQUAL(2u, rewritten.at("n").get<unsigned>());
    // A rewrite is a new file, so it carries a new seal (7.1).
    CPPUNIT_ASSERT(rewritten.at("s").get<std::string>() != seal_before);
    // And the count and leaf it carries are the ones the table then holds.
    CPPUNIT_ASSERT_EQUAL(dqvn::Hash256::from_base64(rewritten.at("d").get<std::string>())
                             .to_hex(),
                         tree->value(dqvn::HashTree::kDepth, 0xeeee).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), tree->bucket_meta(0xeeee).entry_count);
}

// 11 and 13.3: the per-bucket cap stops a bucket growing without bound, as an
// error for one submission and as an outcome inside a batch.
void
HashTreeOpsSuite::testPerBucketCap()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store_at(store_root(), 1);
    const dqvn::Hash256 hash = hash_in_bucket(0xf0f0, 0x01);
    const dqvn::Entry first = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(first, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);

    // One entry per bucket here, so a second entry of any kind is refused with
    // the error the protocol names (11).
    const dqvn::Entry second = make_entry(hash, value_with_tag(0x40, 0x02),
                                          value_with_tag(0x20, 0x02), signature_with_tag(0x61), 1,
                                          1765000060, "msg-2");
    bool threw = false;
    std::string message;
    try {
        tree->insert_or_append(second, outcome);
    } catch (const dqvn::ProtocolException& e) {
        threw = true;
        message = e.what();
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_BUCKET_FULL), e.error_num());
    }
    CPPUNIT_ASSERT_MESSAGE("a full bucket must refuse a submission", threw);
    CPPUNIT_ASSERT(message.find("f0f0") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), bucket_lines(store_root(), 0xf0f0).size());

    // The batch path reports the same condition as an outcome, so the entries
    // around it still land (9.5).
    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch({second, make_entry(hash_in_bucket(0xf0f1, 0x01), value_with_tag(0x40, 0x03),
                                           value_with_tag(0x20, 0x03), signature_with_tag(0x62), 0,
                                           1765000060, "msg-3")},
                       outcomes);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kRejected, outcomes[0].kind);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcomes[1].kind);
    CPPUNIT_ASSERT(tree->lookup(hash_in_bucket(0xf0f1, 0x01)).found);
}

// 7.3: the store's directories are 0755 and its files 0644.  A submission
// holds no secret -- the payload is encrypted and the callsigns are not
// recoverable -- and the store is deliberately open and inspectable, so an
// operator can grep it, back it up and verify it with standard tools.
void
HashTreeOpsSuite::testFileModes()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file modes on this platform");
        return;
    }

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    const dqvn::Hash256 hash = hash_in_bucket(0xa12f, 0x01);
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(make_entry(hash, value_with_tag(0x40, 0x01),
                                      value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                      1765000000, "msg-1"),
                           outcome);

    // The root and the nibble directories the store created.
    CPPUNIT_ASSERT_EQUAL(0755UL, dqvn_test::file_mode_bits(store_root()));
    CPPUNIT_ASSERT_EQUAL(0755UL, dqvn_test::file_mode_bits(store_root() / "buckets"));
    CPPUNIT_ASSERT_EQUAL(0755UL, dqvn_test::file_mode_bits(store_root() / "buckets" / "a"));
    CPPUNIT_ASSERT_EQUAL(0755UL,
                         dqvn_test::file_mode_bits(store_root() / "buckets" / "a" / "1" / "2"));
    // A bucket file written through the temp-and-rename path of 9.4 step 6
    // keeps the mode it was created with, and so does the metadata file.
    CPPUNIT_ASSERT_EQUAL(0644UL,
                         dqvn_test::file_mode_bits(
                             dqvn::HashTree::bucket_file_path(store_root().string(), 0xa12f)));
    CPPUNIT_ASSERT_EQUAL(0644UL, dqvn_test::file_mode_bits(store_root() / "meta.dqvn"));
}

// 7.3 and P2 of 21.7: a bucket path replaced by a symbolic link is refused,
// never followed.  The file the link points at is not the bucket the node table
// describes, so a read reports the bucket as damaged (8.3, 9.1) and a write
// refuses it outright (9.4), and in neither case is the file outside the store
// opened, let alone written to.  A link is what a local attacker with access to
// the store's directories would leave behind to redirect the store's own I/O.
void
HashTreeOpsSuite::testSymlinkedBucketIsRefused()
{
    const dqvn::Hash256 hash = hash_in_bucket(0xa12f, 0x01);
    const dqvn::Entry entry = make_entry(hash, value_with_tag(0x40, 0x01),
                                         value_with_tag(0x20, 0x01), signature_with_tag(0x60), 0,
                                         1765000000, "msg-1");
    const fs::path path = dqvn::HashTree::bucket_file_path(store_root().string(), 0xa12f);
    {
        std::unique_ptr<dqvn::HashTree> tree = open_store();
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry, outcome);
        CPPUNIT_ASSERT(tree->lookup(hash).found);

        // The file outside the store, and the link at the bucket's own path
        // that points at it.  The bucket file itself is gone, so the path the
        // table knows is now a name that resolves somewhere else.
        const fs::path outside = dir_->path() / "outside.dqvn";
        append_file(outside, "not a bucket file\n");
        CPPUNIT_ASSERT(fs::remove(path));
        if (!dqvn_test::create_symlink(outside, path)) {
            dqvn_test::skip("this host does not permit creating symbolic links");
            return;
        }

        // A read refuses it as damage rather than reading the target, which is
        // what a caller acts on: it logs the bucket and asks a peer to repair
        // it (8.3).
        const dqvn::HashTree::LookupResult damaged = tree->lookup(hash);
        CPPUNIT_ASSERT(damaged.damaged_bucket);
        CPPUNIT_ASSERT(!damaged.found);
        CPPUNIT_ASSERT(damaged.entries.empty());
        CPPUNIT_ASSERT(!tree->contains(hash));

        // A write would append a line to the file the link names, so it is
        // refused, and the refusal says which rule it is (9.4).
        bool threw = false;
        std::string message;
        try {
            tree->insert_or_append(make_entry(hash_in_bucket(0xa12f, 0x02),
                                              value_with_tag(0x40, 0x02),
                                              value_with_tag(0x20, 0x02),
                                              signature_with_tag(0x62), 0, 1765000060, "msg-2"),
                                   outcome);
        } catch (const std::runtime_error& e) {
            threw = true;
            message = e.what();
        }
        CPPUNIT_ASSERT_MESSAGE("a write through a symlinked bucket must be refused", threw);
        CPPUNIT_ASSERT(message.find("symbolic link") != std::string::npos);

        // The file the link points at is exactly as it was: nothing was
        // appended to it and nothing was read from it into the store.
        CPPUNIT_ASSERT_EQUAL(std::string("not a bucket file\n"), read_file(outside));
    }

    // Reopened, the store finds the link for itself and reports the bucket
    // damaged, and it opens: damage is a repair rather than a fault that stops
    // the store (8.3).
    std::unique_ptr<dqvn::HashTree> reopened = open_store();
    CPPUNIT_ASSERT(reopened->lookup(hash).damaged_bucket);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), reopened->stats().damaged_buckets);
}

// The path the node will take (T25): a real submitted frame, built by Qso and
// signed by Message, turned into entries the way the handler will.
void
HashTreeOpsSuite::testFromSubmissionRealFrame()
{
    dqvn::crypto::P384KeyPair signing_key = dqvn::crypto::P384KeyPair::generate();
    dqvn::Qso qso("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    qso.set_awards({{"state", "CT"}});
    const std::vector<nlohmann::json> submissions =
        qso.create_submissions(signing_key, 3, 5, default_profiles());

    const dqvn::ComponentState state = dqvn_test::make_test_state("C_testsender");
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    std::vector<dqvn::Entry> entries;
    for (const nlohmann::json& submission : submissions) {
        dqvn::QsoSubmissionPayload payload;
        payload.from_json(submission);
        dqvn::Message frame(payload.clone(), state, "*");
        entries.push_back(dqvn::Entry::from_submission(frame, payload));
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), entries.size());
    // One QSO is three buckets, so three match hashes that differ only in the
    // timestamp bucket.
    CPPUNIT_ASSERT(entries[0].match_hash != entries[1].match_hash);

    std::vector<dqvn::HashTree::InsertOutcome> outcomes;
    tree->insert_batch(entries, outcomes);
    for (const dqvn::HashTree::InsertOutcome& outcome : outcomes)
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);

    for (const dqvn::Entry& entry : entries) {
        const dqvn::HashTree::LookupResult found = tree->lookup(entry.match_hash);
        CPPUNIT_ASSERT(found.found);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
        // The id the handler computed equals the one the store recomputes from
        // the stored line, which is what makes two nodes agree on a record.
        CPPUNIT_ASSERT(found.entries[0].entry_id == entry.entry_id);
        // The stored line kept the signed core, so a holder of the sender's key
        // can re-verify the frame from the file.
        CPPUNIT_ASSERT(!found.entries[0].signed_core.contains("ttl"));
        CPPUNIT_ASSERT(!found.entries[0].signed_core.contains("seenBy"));
        CPPUNIT_ASSERT(found.entries[0].signed_core.contains("payload"));
        CPPUNIT_ASSERT(!found.entries[0].signed_core.contains("payloadStr"));
        const std::vector<uint8_t> payload_bytes = dqvn::Base64::decode(
            found.entries[0].signed_core.at("payload").get<std::string>());
        CPPUNIT_ASSERT(verify_frame_signature(found.entries[0].signed_core,
                                              payload_bytes,
                                              *state.keypair()));
        CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmission_v1"),
                             found.entries[0].signed_core.at("msgType").get<std::string>());
    }

    // The same frame again is a duplicate, and the store adds nothing.
    tree->insert_batch(entries, outcomes);
    for (const dqvn::HashTree::InsertOutcome& outcome : outcomes)
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kDuplicate, outcome.kind);
}

// Re-signing and re-encrypting the same award is the same entry: deterministic
// P-384 signing yields the identical 96-byte signature in every submission,
// and the entry id (which hashes the signature) stays identical even when the
// ciphertext is fresh.  A changed award signs different bytes and gives a new
// entry id.
void
HashTreeOpsSuite::testResignSameAwardStableEntryId()
{
    const dqvn::crypto::P384KeyPair signing_key =
        dqvn::crypto::P384KeyPair::generate();
    dqvn::ComponentState state("C_testsender");
    state.set_keypair(std::make_shared<dqvn::crypto::P384KeyPair>(signing_key));

    dqvn::Qso qso("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    qso.set_awards({{"state", "CT"}});
    const std::vector<nlohmann::json> first_subs =
        qso.create_submissions(signing_key, 3, 5, default_profiles());
    const std::vector<nlohmann::json> second_subs =
        qso.create_submissions(signing_key, 3, 5, default_profiles());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), first_subs.size());
    CPPUNIT_ASSERT_EQUAL(first_subs.size(), second_subs.size());

    for (std::size_t i = 0; i < first_subs.size(); ++i) {
        dqvn::QsoSubmissionPayload first_payload;
        first_payload.from_json(first_subs[i]);
        dqvn::QsoSubmissionPayload second_payload;
        second_payload.from_json(second_subs[i]);
        CPPUNIT_ASSERT_EQUAL(first_payload.signature, second_payload.signature);
        CPPUNIT_ASSERT_EQUAL(
            std::size_t(96),
            dqvn::Base64::decode(first_payload.signature).size());
        // The AES key and IV are fresh, so the ciphertext differs, yet the
        // signature is over the plaintext award and does not change.
        CPPUNIT_ASSERT(first_payload.payload != second_payload.payload);

        dqvn::Message first_frame(first_payload.clone(), state, "*");
        dqvn::Message second_frame(second_payload.clone(), state, "*");
        const dqvn::Entry first_entry =
            dqvn::Entry::from_submission(first_frame, first_payload);
        const dqvn::Entry second_entry =
            dqvn::Entry::from_submission(second_frame, second_payload);
        CPPUNIT_ASSERT(first_entry.entry_id == second_entry.entry_id);
    }

    // A changed award produces a different signature and a different entry id
    // at the same match hash and revision.
    dqvn::Qso changed("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    changed.set_awards({{"state", "MA"}});
    const std::vector<nlohmann::json> changed_subs =
        changed.create_submissions(signing_key, 3, 5, default_profiles());
    for (std::size_t i = 0; i < first_subs.size(); ++i) {
        dqvn::QsoSubmissionPayload first_payload;
        first_payload.from_json(first_subs[i]);
        dqvn::QsoSubmissionPayload changed_payload;
        changed_payload.from_json(changed_subs[i]);
        CPPUNIT_ASSERT(first_payload.signature != changed_payload.signature);
        dqvn::Message first_frame(first_payload.clone(), state, "*");
        dqvn::Message changed_frame(changed_payload.clone(), state, "*");
        const dqvn::Entry first_entry =
            dqvn::Entry::from_submission(first_frame, first_payload);
        const dqvn::Entry changed_entry =
            dqvn::Entry::from_submission(changed_frame, changed_payload);
        CPPUNIT_ASSERT(first_entry.entry_id != changed_entry.entry_id);
    }
}

// 7.2: payloadStr holds the exact decoded payload bytes as a JSON string, not a
// re-serialization of the parsed object, so a sender's frame signature can be
// re-verified from the stored line.  The payload here is deliberately written
// with reordered keys, whitespace and escaped Unicode: re-dumping the parsed
// object would change those bytes and invalidate the signature.  The base64
// matchHash and fingerprint values are also greppable in the line.
void
HashTreeOpsSuite::testStoredLinePreservesSignedPayloadBytes()
{
    const dqvn::ComponentState state = dqvn_test::make_test_state("C_testsigner");
    const dqvn::Hash256 match_hash = hash_in_bucket(0x5a5a, 0x01);
    const std::string match_hash_b64 = match_hash.to_base64();
    const dqvn::Hash256 keypart = value_with_tag(0x40, 0x02);
    const dqvn::Hash256 fingerprint = value_with_tag(0x20, 0x03);
    const dqvn::PayloadSignature callsign_signature = signature_with_tag(0x60);
    const std::string signature_b64 = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(callsign_signature.begin(), callsign_signature.end()));

    const std::string raw_payload =
        "{ \"payload\": \"caf\\u00e9\\traw\",\n"
        "  \"publicKeyFingerprint\": \"" + fingerprint.to_base64() + "\",\n"
        "  \"revision\": 7,\n"
        "  \"keypart\": \"" + keypart.to_base64() + "\",\n"
        "  \"matchHash\": \"" + match_hash_b64 + "\",\n"
        "  \"signature\": \"" + signature_b64 + "\" }";
    CPPUNIT_ASSERT(nlohmann::json::parse(raw_payload).dump() != raw_payload);

    const std::string frame_text = dqvn_test::make_signed_frame(
        state, "msg-payload-bytes", "qsoSubmission_v1", raw_payload, "*");
    const dqvn::Message frame = dqvn::Message::deserialize(frame_text);
    const auto& payload =
        static_cast<const dqvn::QsoSubmissionPayload&>(frame.payload());
    const dqvn::Entry entry = dqvn::Entry::from_submission(frame, payload);
    CPPUNIT_ASSERT(entry.signed_core.contains("payload"));
    CPPUNIT_ASSERT(!entry.signed_core.contains("payloadStr"));
    const std::vector<uint8_t> raw_bytes(raw_payload.begin(), raw_payload.end());
    CPPUNIT_ASSERT(dqvn::Base64::decode(
                       entry.signed_core.at("payload").get<std::string>()) == raw_bytes);
    CPPUNIT_ASSERT(verify_frame_signature(entry.signed_core, raw_bytes, *state.keypair()));

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    dqvn::HashTree::InsertOutcome outcome;
    tree->insert_or_append(entry, outcome);
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::InsertOutcome::kNewHash, outcome.kind);

    const dqvn::HashTree::LookupResult found = tree->lookup(match_hash);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
    const nlohmann::json& stored = found.entries[0].signed_core;
    CPPUNIT_ASSERT(stored.contains("payload"));
    CPPUNIT_ASSERT(!stored.contains("payloadStr"));
    CPPUNIT_ASSERT_EQUAL(entry.signed_core.dump(), stored.dump());
    CPPUNIT_ASSERT(verify_frame_signature(stored, raw_bytes, *state.keypair()));

    const std::string line = bucket_lines(store_root(), 0x5a5a)[1];
    CPPUNIT_ASSERT(line.find(fingerprint.to_base64()) != std::string::npos);
    CPPUNIT_ASSERT(line.find(match_hash_b64) != std::string::npos);
    const nlohmann::json line_msg = parse_line(line).at("msg");
    CPPUNIT_ASSERT_EQUAL(raw_payload, line_msg.at("payloadStr").get<std::string>());
    CPPUNIT_ASSERT(!line_msg.contains("payload"));
    CPPUNIT_ASSERT(verify_frame_signature(line_msg, raw_bytes, *state.keypair()));

    // A line that still carries the base64 wire field, or a payloadStr that is
    // not a JSON object, is not an entry line.
    nlohmann::json old_line = parse_line(line);
    old_line["msg"]["payload"] = old_line["msg"].at("payloadStr");
    old_line["msg"].erase("payloadStr");
    CPPUNIT_ASSERT_THROW(dqvn::Entry::from_line(old_line), std::invalid_argument);

    nlohmann::json bad_line = parse_line(line);
    bad_line["msg"]["payloadStr"] = "not json";
    CPPUNIT_ASSERT_THROW(dqvn::Entry::from_line(bad_line), std::invalid_argument);
    bad_line["msg"]["payloadStr"] = "[]";
    CPPUNIT_ASSERT_THROW(dqvn::Entry::from_line(bad_line), std::invalid_argument);
    bad_line["msg"].erase("payloadStr");
    CPPUNIT_ASSERT_THROW(dqvn::Entry::from_line(bad_line), std::invalid_argument);

    // 6.1 stores the fixed 96-byte P-384 P1363 signature: the old 64-byte
    // length and other lengths are refused, naming the field and the required
    // length.
    for (const std::size_t length : {std::size_t(64), std::size_t(95),
                                     std::size_t(97)}) {
        nlohmann::json short_line = parse_line(line);
        nlohmann::json short_payload =
            nlohmann::json::parse(short_line["msg"].at("payloadStr").get<std::string>());
        short_payload["signature"] =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(length, 0x11));
        short_line["msg"]["payloadStr"] = short_payload.dump();
        bool rejected = false;
        try {
            dqvn::Entry::from_line(short_line);
        } catch (const std::invalid_argument& e) {
            rejected = true;
            const std::string message = e.what();
            CPPUNIT_ASSERT_MESSAGE("the refusal names the signature field",
                                   message.find("\"signature\"") != std::string::npos);
            CPPUNIT_ASSERT_MESSAGE("the refusal names the required length",
                                   message.find("96 bytes") != std::string::npos);
        }
        CPPUNIT_ASSERT_MESSAGE(
            "a wrong-length payload signature is refused", rejected);
    }
}
