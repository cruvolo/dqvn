// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the geometry and hashing half of dqvn::HashTree
// (lib/include/HashTree.h; docs/hash-storage.md sections 5, 6 and 8.1): the
// bucket path, the empty-subtree table, the entry id, the leaf digest, the
// interior node hash, and the in-memory node table with its bucket metadata.
// Cases H1 to H8 of the document's test plan (21.1) are here.
//
// The literal hex vectors of testKnownAnswers were computed from the section 6
// definitions by two implementations that share no code with this one (python
// hashlib and a standalone OpenSSL program), so they pin the format rather than
// restate the implementation.  A change to a domain string, a type byte, a
// field order or an endianness fails that test by name.
//
// Every store the tests open lives under a dqvn_test::TempDir, so two users (or
// two runs) on one host never share a directory.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "Config.h"
#include "HashTree.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

// The store of issue #6 lives under a fresh directory per test.
const char* const kStoreDirName = "submissions";

// The inputs the known-answer vectors are built from: the byte sequences
// 0x00..0x1f, 0x20..0x3f, 0x40..0x5f and 0x60..0x9f, so a test builds the same
// value the vector was computed from without a 64-digit literal.
dqvn::Hash256
sequential_value(std::uint8_t first)
{
    std::vector<std::uint8_t> bytes(dqvn::Hash256::kSize);
    for (std::size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = static_cast<std::uint8_t>(first + i);
    return dqvn::Hash256::from_bytes(bytes);
}

dqvn::PayloadSignature
sequential_signature(std::uint8_t first)
{
    dqvn::PayloadSignature signature{};
    for (std::size_t i = 0; i < signature.size(); ++i)
        signature[i] = static_cast<std::uint8_t>(first + i);
    return signature;
}

// The known-answer vectors of 21.1 H8.
const char* const kEmptyLeafHex =
    "9cfaa8419a400254142f897feae1a45ee58572b309dad43a3a78549bab4ca014";
const char* const kEmptyRootHex =
    "03b393dc8b1d218ddd4aad483703eea28e24dfb8938955b7bb60cc7a8b07421d";
const char* const kEmptySubtree1Hex =
    "7ee0cca9b4feb4cc31fab67acb0f1005911c10ad81241c8470629e88e356aca7";
const char* const kNodeHash3Hex =
    "0a47d31752717c5d9c6db9a3683c6d7aca06fda884920f42bdedfa457d9de981";
const char* const kNodeHash4Hex =
    "cde60fea00248fbf4006f1084eb812cbbc57cb8800fb16668df3d8b5e2075f79";
const char* const kLeafA12fHex =
    "9630b56e1b8ed4b41c9f9143858d309eafb6281e6c8dfc6a465bc8df5fbdc9da";
const char* const kLeafA12eHex =
    "029d149bbeae6dfcaaf1b119a38d372d3c5f2156d22ccd75b827aafc37cbf3b0";
const char* const kEntryIdHex =
    "8fa788477034d0d65180c9958e5f011fd5537a76a4f644f6320cecb45b27db1a";
const char* const kEntryIdRevision8Hex =
    "15a45a58f0b0de6d78c6d8014c7f7faf3bf5ede5872ff94ea58aed5871230c00";

// Every byte 0xff, whose base64 spelling differs between the standard alphabet
// (with '/') and the URL-safe one (with '_').  to_base64() emits the URL-safe
// alphabet without padding, and a decoder accepts either alphabet, with or
// without padding, so all four spellings below are one value.
const char* const kAllOnesHex =
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const char* const kAllOnesBase64StdPadded = "//////////////////////////////////////////8=";
const char* const kAllOnesBase64StdUnpadded = "//////////////////////////////////////////8";
const char* const kAllOnesBase64UrlPadded = "__________________________________________8=";
const char* const kAllOnesBase64UrlUnpadded = "__________________________________________8";

// A field of a metadata file, big-endian, as meta_bytes() and the layout test
// both need it.
std::string
be32(std::uint32_t value)
{
    std::string text;
    for (int shift = 24; shift >= 0; shift -= 8)
        text.push_back(static_cast<char>((value >> shift) & 0xff));
    return text;
}

// The store's one bad-format fixture: a well-formed meta.dqvn with `version`
// and `depth` filled in as asked.
std::string
meta_bytes(const std::string& magic,
           std::uint32_t version,
           std::uint32_t depth)
{
    std::string text = magic;
    text += be32(version);
    text += be32(depth);
    text.append(8, '\0');  // the creation time, which nothing validates
    return text;
}

void
write_file(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::string
read_file(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

} // namespace

class HashTreeHashSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashTreeHashSuite);
    CPPUNIT_TEST(testEmptyLeafConstant);
    CPPUNIT_TEST(testEmptySubtreeTable);
    CPPUNIT_TEST(testEmptyRootOfFreshStore);
    CPPUNIT_TEST(testMetaFileLayout);
    CPPUNIT_TEST(testMetaFormatRefused);
    CPPUNIT_TEST(testLeftoverTempDoesNotPoisonCreation);
    CPPUNIT_TEST(testOpenRefusesEmptyRoot);
    CPPUNIT_TEST(testBucketOf);
    CPPUNIT_TEST(testBucketRelativePath);
    CPPUNIT_TEST(testPositionAtLevel);
    CPPUNIT_TEST(testValueIndex);
    CPPUNIT_TEST(testLeafDigestOrderIndependence);
    CPPUNIT_TEST(testLeafDigestPathBinding);
    CPPUNIT_TEST(testLeafDigestRefusesIllegalSets);
    CPPUNIT_TEST(testNodeHashBindsLevelAndOrder);
    CPPUNIT_TEST(testEntryIdStability);
    CPPUNIT_TEST(testEntryIdSeparation);
    CPPUNIT_TEST(testKnownAnswers);
    CPPUNIT_TEST(testSetLeafPropagatesToRoot);
    CPPUNIT_TEST(testBucketMetaRows);
    CPPUNIT_TEST(testValueBounds);
    CPPUNIT_TEST(testHash256Conversions);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testEmptyLeafConstant();
    void testEmptySubtreeTable();
    void testEmptyRootOfFreshStore();
    void testMetaFileLayout();
    void testMetaFormatRefused();
    void testLeftoverTempDoesNotPoisonCreation();
    void testOpenRefusesEmptyRoot();
    void testBucketOf();
    void testBucketRelativePath();
    void testPositionAtLevel();
    void testValueIndex();
    void testLeafDigestOrderIndependence();
    void testLeafDigestPathBinding();
    void testLeafDigestRefusesIllegalSets();
    void testNodeHashBindsLevelAndOrder();
    void testEntryIdStability();
    void testEntryIdSeparation();
    void testKnownAnswers();
    void testSetLeafPropagatesToRoot();
    void testBucketMetaRows();
    void testValueBounds();
    void testHash256Conversions();

private:
    fs::path store_root() const { return dir_->path() / kStoreDirName; }
    std::unique_ptr<dqvn::HashTree> open_store() const
    {
        return open_store_at(store_root());
    }
    // A second store must have its own root: the writer lock of 19.1 lets one
    // store own a root at a time, so two stores in one test cannot share one.
    std::unique_ptr<dqvn::HashTree> open_store_at(const fs::path& root) const
    {
        // A configuration in the test's own scratch directory, so the store's
        // settings are the shipped defaults and the operator's real
        // configuration is never read.
        const dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
        return dqvn::HashTree::open(root.string(), cfg);
    }

    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashTreeHashSuite);

void
HashTreeHashSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-hashtree-hash-");
}

void
HashTreeHashSuite::tearDown()
{
    dir_.reset();
}

// H1/H2, the constant half: an empty bucket has one designated value, and it is
// the same value wherever it appears.
void
HashTreeHashSuite::testEmptyLeafConstant()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyLeafHex), tree->empty_leaf().to_hex());
    CPPUNIT_ASSERT(tree->empty_leaf() == tree->empty_subtree(dqvn::HashTree::kDepth));
    // Not the all-zero value: an unseeded table would pass a comparison against
    // a default-constructed Hash256 but mean nothing.
    CPPUNIT_ASSERT(tree->empty_leaf() != dqvn::Hash256());
}

// H2: every level of the empty-subtree table is the node hash of two copies of
// the level below, which is what makes one table serve every all-empty subtree.
void
HashTreeHashSuite::testEmptySubtreeTable()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    for (unsigned level = 0; level < dqvn::HashTree::kDepth; ++level) {
        CPPUNIT_ASSERT(tree->empty_subtree(level) ==
                       dqvn::HashTree::node_hash(level,
                                                 tree->empty_subtree(level + 1),
                                                 tree->empty_subtree(level + 1)));
    }
    // The levels are distinct values: a table that did not fold the level in
    // would collapse to one value.
    CPPUNIT_ASSERT(tree->empty_subtree(0) != tree->empty_subtree(1));
    CPPUNIT_ASSERT(tree->empty_subtree(1) != tree->empty_subtree(2));
    CPPUNIT_ASSERT_THROW(tree->empty_subtree(dqvn::HashTree::kDepth + 1),
                         std::invalid_argument);
}

// H1: opening a store that does not exist yet creates the layout, and its root
// is the empty tree's.
void
HashTreeHashSuite::testEmptyRootOfFreshStore()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    CPPUNIT_ASSERT_EQUAL(store_root().string(), tree->store_root());
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyRootHex), tree->root().to_hex());
    CPPUNIT_ASSERT(tree->root() != dqvn::Hash256());

    // The layout of section 7 that this piece creates.
    CPPUNIT_ASSERT(fs::is_directory(store_root()));
    CPPUNIT_ASSERT(fs::is_directory(store_root() / "buckets"));
    CPPUNIT_ASSERT(fs::is_directory(store_root() / "tmp"));
    CPPUNIT_ASSERT(fs::is_regular_file(store_root() / "meta.dqvn"));

    // Every leaf is the empty-leaf constant, not the default value the vector
    // was sized with.
    CPPUNIT_ASSERT(tree->value(dqvn::HashTree::kDepth, 0) == tree->empty_leaf());
    CPPUNIT_ASSERT(tree->value(dqvn::HashTree::kDepth, 0xa12f) == tree->empty_leaf());
    CPPUNIT_ASSERT(tree->value(0, 0) == tree->root());

    // Reopening an existing store gives the same empty root, and does not
    // rewrite the metadata (the creation time is written once).
    tree.reset();
    const std::string meta = read_file(store_root() / "meta.dqvn");
    std::unique_ptr<dqvn::HashTree> again = open_store();
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyRootHex), again->root().to_hex());
    CPPUNIT_ASSERT_EQUAL(meta, read_file(store_root() / "meta.dqvn"));
    // It also leaves no temp file behind: the rename consumed it.
    CPPUNIT_ASSERT(!fs::exists(store_root() / "tmp" / "meta.tmp"));
}

// The layout of meta.dqvn as this build writes it.  The file is the record of
// the format version and the depth, so its bytes are a compatibility surface.
void
HashTreeHashSuite::testMetaFileLayout()
{
    open_store();
    const std::string meta = read_file(store_root() / "meta.dqvn");
    CPPUNIT_ASSERT_EQUAL(std::size_t(24), meta.size());
    // The magic, the format version and the depth, big-endian.
    CPPUNIT_ASSERT_EQUAL(std::string("DQVNMETA") + be32(1) + be32(16),
                         meta.substr(0, 16));
    // The creation time is a plausible unix time, not zero: the clock is read,
    // not skipped.
    std::uint64_t created = 0;
    for (std::size_t i = 16; i < 24; ++i)
        created = (created << 8) | static_cast<std::uint8_t>(meta[i]);
    CPPUNIT_ASSERT(created > 1700000000u);
}

// A store whose metadata names a format this build does not implement is
// refused, with a message naming the file, rather than reinterpreted.
void
HashTreeHashSuite::testMetaFormatRefused()
{
    open_store();
    const fs::path meta_path = store_root() / "meta.dqvn";

    const std::vector<std::string> bad_metas{
        "",                                    // no file content at all
        std::string(10, 'x'),                  // shorter than the header
        meta_bytes("BADMAGIC", 1, 16),         // not a DQVN store
        meta_bytes("DQVNMETA", 2, 16),         // a format version this build lacks
        meta_bytes("DQVNMETA", 1, 8),          // a tree depth this build lacks
        std::string(meta_bytes("DQVNMETA", 1, 16)) + "trailing",  // longer than the header
    };
    for (const std::string& bad : bad_metas) {
        write_file(meta_path, bad);
        std::string message;
        bool threw = false;
        try {
            open_store();
        } catch (const std::runtime_error& e) {
            threw = true;
            message = e.what();
        }
        CPPUNIT_ASSERT_MESSAGE("a bad meta.dqvn must be refused", threw);
        CPPUNIT_ASSERT_MESSAGE("the refusal must name the file",
                               message.find("meta.dqvn") != std::string::npos);
    }

    // The refused file is left alone: opening does not rewrite what it cannot
    // read, so an operator still has it to inspect.
    const std::string unknown_version = meta_bytes("DQVNMETA", 2, 16);
    write_file(meta_path, unknown_version);
    CPPUNIT_ASSERT_THROW(open_store(), std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(unknown_version, read_file(meta_path));
}

void
HashTreeHashSuite::testOpenRefusesEmptyRoot()
{
    const dqvn::config::Config cfg((dir_->path() / "config.jsonc").string());
    CPPUNIT_ASSERT_THROW(dqvn::HashTree::open("", cfg), std::invalid_argument);
}

// A store whose creation crashed leaves the temp file the metadata write goes
// through.  It must not be appended to and renamed into place as the metadata
// file, or a crash would poison the store it was halfway through creating.
void
HashTreeHashSuite::testLeftoverTempDoesNotPoisonCreation()
{
    fs::create_directories(store_root() / "buckets");
    fs::create_directories(store_root() / "tmp");
    write_file(store_root() / "tmp" / "meta.tmp", "partial garbage from a crash");

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyRootHex), tree->root().to_hex());
    CPPUNIT_ASSERT_EQUAL(std::size_t(24), read_file(store_root() / "meta.dqvn").size());
    CPPUNIT_ASSERT(!fs::exists(store_root() / "tmp" / "meta.tmp"));

    // And the store opens again, reading the metadata it wrote.
    tree.reset();
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyRootHex), open_store()->root().to_hex());
}

// The bucket id is the first 16 bits of the match hash, most significant bit
// first: getting the byte order wrong is the mistake this catches.
void
HashTreeHashSuite::testBucketOf()
{
    std::vector<std::uint8_t> bytes(dqvn::Hash256::kSize, 0);
    bytes[0] = 0xa1;
    bytes[1] = 0x2f;
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0xa12f),
                         dqvn::HashTree::bucket_of(dqvn::Hash256::from_bytes(bytes)));

    // A hash whose only set bit is in the first byte is a high bucket id, and
    // one whose only set bit is in the second is a low one: the two are not
    // swapped.
    bytes[1] = 0x00;
    bytes[0] = 0x80;
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x8000),
                         dqvn::HashTree::bucket_of(dqvn::Hash256::from_bytes(bytes)));
    bytes[0] = 0x00;
    bytes[1] = 0x80;
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0080),
                         dqvn::HashTree::bucket_of(dqvn::Hash256::from_bytes(bytes)));

    // Only the first two bytes take part: a later byte cannot change the id.
    bytes[1] = 0x01;
    bytes[2] = 0xff;
    CPPUNIT_ASSERT_EQUAL(std::uint16_t(0x0001),
                         dqvn::HashTree::bucket_of(dqvn::Hash256::from_bytes(bytes)));
}

// One hex nibble per path component, most significant first, the fourth naming
// the file (7).
void
HashTreeHashSuite::testBucketRelativePath()
{
    CPPUNIT_ASSERT_EQUAL(std::string("buckets/a/1/2/f.dqvn"),
                         dqvn::HashTree::bucket_relative_path(0xa12f).generic_string());
    CPPUNIT_ASSERT_EQUAL(std::string("buckets/0/0/0/0.dqvn"),
                         dqvn::HashTree::bucket_relative_path(0x0000).generic_string());
    CPPUNIT_ASSERT_EQUAL(std::string("buckets/f/f/f/f.dqvn"),
                         dqvn::HashTree::bucket_relative_path(0xffff).generic_string());
    // The nibbles are the bucket's, in order: a bucket that is not a palindrome
    // in its nibbles is the case a swapped order fails.
    CPPUNIT_ASSERT_EQUAL(std::string("buckets/1/2/3/4.dqvn"),
                         dqvn::HashTree::bucket_relative_path(0x1234).generic_string());

    const fs::path expected = fs::path("/store/root") / "buckets" / "1" / "2" / "3" / "4.dqvn";
    CPPUNIT_ASSERT_EQUAL(expected.generic_string(),
                         dqvn::HashTree::bucket_file_path("/store/root", 0x1234)
                             .generic_string());
}

void
HashTreeHashSuite::testPositionAtLevel()
{
    const dqvn::Hash256 high = sequential_value(0x00);  // first byte 0x00
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0),
                         dqvn::HashTree::position_at_level(high, 0));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0),
                         dqvn::HashTree::position_at_level(high, 1));

    // Bit 7 of the first byte is the root's first branch: 0x80 goes right at
    // level 1, 0x40 goes left.
    std::vector<std::uint8_t> bytes(dqvn::Hash256::kSize, 0);
    bytes[0] = 0x80;
    const dqvn::Hash256 right = dqvn::Hash256::from_bytes(bytes);
    bytes[0] = 0x40;
    const dqvn::Hash256 left = dqvn::Hash256::from_bytes(bytes);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), dqvn::HashTree::position_at_level(right, 1));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), dqvn::HashTree::position_at_level(left, 1));

    // Each level's position is its parent's shifted left with one more bit:
    // this is the property the sync compare phase walks (12.2).
    for (unsigned level = 0; level < dqvn::HashTree::kDepth; ++level) {
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::position_at_level(sequential_value(0x5a), level),
                             dqvn::HashTree::position_at_level(sequential_value(0x5a), level + 1) / 2);
    }
    // At the leaf level the position is the bucket id.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint32_t>(dqvn::HashTree::bucket_of(sequential_value(0x5a))),
                         dqvn::HashTree::position_at_level(sequential_value(0x5a),
                                                           dqvn::HashTree::kDepth));
    CPPUNIT_ASSERT_THROW(dqvn::HashTree::position_at_level(high, dqvn::HashTree::kDepth + 1),
                         std::invalid_argument);
}

// The level-order index of 8.1, and the table extent it implies.
void
HashTreeHashSuite::testValueIndex()
{
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), dqvn::HashTree::value_index(0, 0));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), dqvn::HashTree::value_index(1, 0));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(2), dqvn::HashTree::value_index(1, 1));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(3), dqvn::HashTree::value_index(2, 0));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(65535 + 0xa12f),
                         dqvn::HashTree::value_index(16, 0xa12f));
    // The last value of the table is the last bucket: 2^17 - 1 values in all.
    CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::kValueCount - 1,
                         dqvn::HashTree::value_index(16, dqvn::HashTree::kBucketCount - 1));
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(131071), dqvn::HashTree::kValueCount);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(65536), dqvn::HashTree::kBucketCount);
    CPPUNIT_ASSERT_THROW(dqvn::HashTree::value_index(17, 0), std::invalid_argument);
}

// H3: the leaf digest is independent of the order the entries arrive in, which
// is the property anti-entropy rests on, and the stored time is committed.
void
HashTreeHashSuite::testLeafDigestOrderIndependence()
{
    const dqvn::LeafEntry a{sequential_value(0x00), 1765000000};
    const dqvn::LeafEntry b{sequential_value(0x20), 1764800000};

    std::vector<dqvn::LeafEntry> forward{a, b};
    std::vector<dqvn::LeafEntry> backward{b, a};
    CPPUNIT_ASSERT(dqvn::HashTree::leaf_digest(0xa12f, forward) ==
                   dqvn::HashTree::leaf_digest(0xa12f, backward));

    // The time register is part of the digest: two nodes holding the same ids
    // but different stored copies must differ, so sync exchanges them.
    const std::vector<dqvn::LeafEntry> later{b, dqvn::LeafEntry{sequential_value(0x00), 1765000001}};
    CPPUNIT_ASSERT(dqvn::HashTree::leaf_digest(0xa12f, later) !=
                   dqvn::HashTree::leaf_digest(0xa12f, forward));

    // A different id, and one more entry, both change it.
    const std::vector<dqvn::LeafEntry> other{dqvn::LeafEntry{sequential_value(0x40), 1765000000}, b};
    CPPUNIT_ASSERT(dqvn::HashTree::leaf_digest(0xa12f, other) !=
                   dqvn::HashTree::leaf_digest(0xa12f, forward));
    const std::vector<dqvn::LeafEntry> three{a, b, other[0]};
    CPPUNIT_ASSERT(dqvn::HashTree::leaf_digest(0xa12f, three) !=
                   dqvn::HashTree::leaf_digest(0xa12f, forward));
}

// H4: a non-empty leaf binds its bucket, so the same entries at another
// position give another value.
void
HashTreeHashSuite::testLeafDigestPathBinding()
{
    const std::vector<dqvn::LeafEntry> entries{{sequential_value(0x00), 1765000000},
                                               {sequential_value(0x20), 1764800000}};
    CPPUNIT_ASSERT(dqvn::HashTree::leaf_digest(0xa12f, entries) !=
                   dqvn::HashTree::leaf_digest(0xa12e, entries));
    // One bit apart, and a bucket with the same entries plus one other bucket
    // entirely: both differ from the same set elsewhere.
    CPPUNIT_ASSERT(dqvn::HashTree::leaf_digest(0x0000, entries) !=
                   dqvn::HashTree::leaf_digest(0x8000, entries));
}

void
HashTreeHashSuite::testLeafDigestRefusesIllegalSets()
{
    // An empty bucket is the empty-leaf constant, not a digest of nothing
    // (6.3); hashing an empty string would be a value no other node computes.
    CPPUNIT_ASSERT_THROW(dqvn::HashTree::leaf_digest(0xa12f, {}), std::invalid_argument);

    // One id twice, with different times: the sort would not be total, so two
    // nodes could encode two different digests for one bucket.
    const dqvn::Hash256 id = sequential_value(0x00);
    const std::vector<dqvn::LeafEntry> duplicated{{id, 1765000000}, {id, 1764800000}};
    CPPUNIT_ASSERT_THROW(dqvn::HashTree::leaf_digest(0xa12f, duplicated),
                         std::invalid_argument);
}

// H5: the level of an interior node is part of its value, and the child order
// matters.
void
HashTreeHashSuite::testNodeHashBindsLevelAndOrder()
{
    const dqvn::Hash256 left = sequential_value(0x00);
    const dqvn::Hash256 right = sequential_value(0x20);
    CPPUNIT_ASSERT(dqvn::HashTree::node_hash(3, left, right) !=
                   dqvn::HashTree::node_hash(4, left, right));
    CPPUNIT_ASSERT(dqvn::HashTree::node_hash(3, left, right) !=
                   dqvn::HashTree::node_hash(3, right, left));
    CPPUNIT_ASSERT(dqvn::HashTree::node_hash(3, left, right) !=
                   dqvn::HashTree::node_hash(3, left, left));
    // A leaf's value is not an interior node's, so the level of a node at the
    // leaf depth is refused rather than hashed as a node above it.
    CPPUNIT_ASSERT_THROW(dqvn::HashTree::node_hash(dqvn::HashTree::kDepth, left, right),
                         std::invalid_argument);
}

// H6: the entry id is a function of the decoded bytes, so the same value spelled
// differently is one id.
void
HashTreeHashSuite::testEntryIdStability()
{
    const dqvn::PayloadSignature signature = sequential_signature(0x60);
    const dqvn::Hash256 from_hex =
        dqvn::HashTree::entry_id(dqvn::Hash256::from_hex(kAllOnesHex),
                                 7,
                                 dqvn::Hash256::from_hex(kAllOnesHex),
                                 dqvn::Hash256::from_hex(kAllOnesHex),
                                 signature);

    // The URL-safe alphabet, and the unpadded form of each, decode to the same
    // bytes as the hex, so all four spellings give one id.
    const std::vector<std::string> spellings{
        kAllOnesBase64StdPadded,
        kAllOnesBase64StdUnpadded,
        kAllOnesBase64UrlPadded,
        kAllOnesBase64UrlUnpadded,
    };
    for (const std::string& spelling : spellings) {
        const dqvn::Hash256 value = dqvn::Hash256::from_base64(spelling);
        CPPUNIT_ASSERT_MESSAGE("the base64 spelling must decode to the hex value",
                               value == dqvn::Hash256::from_hex(kAllOnesHex));
        CPPUNIT_ASSERT(dqvn::HashTree::entry_id(value, 7, value, value, signature) ==
                       from_hex);
    }

    // And a value built from raw bytes is the same value again.
    std::vector<std::uint8_t> ones(dqvn::Hash256::kSize, 0xff);
    CPPUNIT_ASSERT(dqvn::Hash256::from_bytes(ones) == dqvn::Hash256::from_hex(kAllOnesHex));
}

// H7: each of the five identity inputs changes the id, and a field the id
// deliberately excludes cannot: the second half is the known-answer vector,
// which would fail if issuedAt, a header field or the ciphertext were hashed.
void
HashTreeHashSuite::testEntryIdSeparation()
{
    const dqvn::Hash256 match_hash = sequential_value(0x00);
    const dqvn::Hash256 fingerprint = sequential_value(0x20);
    const dqvn::Hash256 keypart = sequential_value(0x40);
    const dqvn::PayloadSignature signature = sequential_signature(0x60);
    const dqvn::Hash256 base =
        dqvn::HashTree::entry_id(match_hash, 7, fingerprint, keypart, signature);

    // The same call gives the same id: nothing else is consulted.
    CPPUNIT_ASSERT(dqvn::HashTree::entry_id(match_hash, 7, fingerprint, keypart, signature) ==
                   base);
    CPPUNIT_ASSERT(dqvn::HashTree::entry_id(match_hash, 8, fingerprint, keypart, signature) !=
                   base);
    CPPUNIT_ASSERT(dqvn::HashTree::entry_id(sequential_value(0x01), 7, fingerprint, keypart,
                                            signature) != base);
    CPPUNIT_ASSERT(dqvn::HashTree::entry_id(match_hash, 7, sequential_value(0x21), keypart,
                                            signature) != base);
    CPPUNIT_ASSERT(dqvn::HashTree::entry_id(match_hash, 7, fingerprint, sequential_value(0x41),
                                            signature) != base);
    dqvn::PayloadSignature other = signature;
    other[0] = static_cast<std::uint8_t>(other[0] + 1);
    CPPUNIT_ASSERT(dqvn::HashTree::entry_id(match_hash, 7, fingerprint, keypart, other) !=
                   base);

    // The revision is an unsigned value: revision 0 and revision 2^63 are not
    // the same, and neither is the same as a sign-extended negative.
    CPPUNIT_ASSERT(dqvn::HashTree::entry_id(match_hash, 0, fingerprint, keypart, signature) !=
                   dqvn::HashTree::entry_id(match_hash, 0x8000000000000000ULL, fingerprint,
                                            keypart, signature));
}

// H8: the literal vectors.  These are the format; changing an encoding without
// changing the format version fails here.
void
HashTreeHashSuite::testKnownAnswers()
{
    const dqvn::Hash256 left = sequential_value(0x00);
    const dqvn::Hash256 right = sequential_value(0x20);
    const std::vector<dqvn::LeafEntry> entries{{left, 1765000000}, {right, 1764800000}};

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyLeafHex), tree->empty_leaf().to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyRootHex), tree->empty_subtree(0).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptySubtree1Hex), tree->empty_subtree(1).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kNodeHash3Hex),
                         dqvn::HashTree::node_hash(3, left, right).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kNodeHash4Hex),
                         dqvn::HashTree::node_hash(4, left, right).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kLeafA12fHex),
                         dqvn::HashTree::leaf_digest(0xa12f, entries).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kLeafA12eHex),
                         dqvn::HashTree::leaf_digest(0xa12e, entries).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kEntryIdHex),
                         dqvn::HashTree::entry_id(left, 7, right, sequential_value(0x40),
                                                  sequential_signature(0x60)).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kEntryIdRevision8Hex),
                         dqvn::HashTree::entry_id(left, 8, right, sequential_value(0x40),
                                                  sequential_signature(0x60)).to_hex());
}

// set_leaf() rewrites the leaf and every value above it.  The expected root is
// recomputed here from the empty-subtree table by a different path: buckets 0
// and 1 are the two children of the root's leftmost node at every level, so the
// walk up is the table's values with one node replaced at each level.
void
HashTreeHashSuite::testSetLeafPropagatesToRoot()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();

    const dqvn::Hash256 digest0 = dqvn::HashTree::leaf_digest(
        0x0000, {{sequential_value(0x00), 1765000000}});
    const dqvn::Hash256 digest1 = dqvn::HashTree::leaf_digest(
        0x0001, {{sequential_value(0x20), 1764800000}});

    tree->set_leaf(0x0000, digest0);
    CPPUNIT_ASSERT(tree->value(16, 0x0000) == digest0);
    CPPUNIT_ASSERT(tree->root() != tree->empty_subtree(0));
    // The sibling bucket is untouched.
    CPPUNIT_ASSERT(tree->value(16, 0x0001) == tree->empty_leaf());

    tree->set_leaf(0x0001, digest1);
    CPPUNIT_ASSERT(tree->value(16, 0x0001) == digest1);

    dqvn::Hash256 expected = dqvn::HashTree::node_hash(15, digest0, digest1);
    CPPUNIT_ASSERT(tree->value(15, 0) == expected);
    for (unsigned level = 15; level > 0; --level) {
        expected = dqvn::HashTree::node_hash(level - 1, expected,
                                             tree->empty_subtree(level));
    }
    CPPUNIT_ASSERT_EQUAL(expected.to_hex(), tree->root().to_hex());

    // Two buckets that are not siblings land in different subtrees, and a
    // bucket far away leaves the near path's values alone.
    std::unique_ptr<dqvn::HashTree> farTree = open_store_at(dir_->path() / "other-submissions");
    farTree->set_leaf(0xffff, digest0);
    CPPUNIT_ASSERT(farTree->value(16, 0xffff) == digest0);
    CPPUNIT_ASSERT(farTree->value(16, 0) == farTree->empty_leaf());
    CPPUNIT_ASSERT(farTree->root() != tree->root());

    // Clearing both buckets restores the empty tree exactly.
    tree->set_leaf(0x0000, tree->empty_leaf());
    tree->set_leaf(0x0001, tree->empty_leaf());
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyRootHex), tree->root().to_hex());
    CPPUNIT_ASSERT(tree->value(15, 0) == tree->empty_subtree(15));
}

// The per-bucket metadata of 8.1: one 16-byte row per bucket, and the rows do
// not overlap.
void
HashTreeHashSuite::testBucketMetaRows()
{
    CPPUNIT_ASSERT_EQUAL(std::size_t(16), sizeof(dqvn::HashTree::BucketMeta));

    std::unique_ptr<dqvn::HashTree> tree = open_store();
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->bucket_meta(0x1234).byte_size);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), tree->bucket_meta(0x1234).entry_count);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), tree->bucket_meta(0x1234).flags);

    tree->bucket_meta(0x1234).byte_size = 40960;
    tree->bucket_meta(0x1234).entry_count = 17;
    tree->bucket_meta(0x1234).flags = dqvn::HashTree::kBucketDirty;
    tree->bucket_meta(0x1235).entry_count = 1;

    CPPUNIT_ASSERT_EQUAL(std::uint64_t(40960), tree->bucket_meta(0x1234).byte_size);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(17), tree->bucket_meta(0x1234).entry_count);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(1), tree->bucket_meta(0x1235).entry_count);
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), tree->bucket_meta(0x1235).byte_size);
    // The flag bits are distinct, so a set bit is not read as another flag.
    CPPUNIT_ASSERT(dqvn::HashTree::kBucketDirty != dqvn::HashTree::kBucketDamaged);
    CPPUNIT_ASSERT(dqvn::HashTree::kBucketTornTail != dqvn::HashTree::kBucketDamaged);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(dqvn::HashTree::kBucketDirty),
                         tree->bucket_meta(0x1234).flags &
                             dqvn::HashTree::kBucketDirty);
    CPPUNIT_ASSERT_EQUAL(std::uint32_t(0),
                         tree->bucket_meta(0x1234).flags &
                             dqvn::HashTree::kBucketDamaged);
}

// The table's extent: every level below the root is readable through its last
// position, and one past the extent is refused rather than read.
void
HashTreeHashSuite::testValueBounds()
{
    std::unique_ptr<dqvn::HashTree> tree = open_store();
    for (unsigned level = 0; level <= dqvn::HashTree::kDepth; ++level) {
        const std::uint32_t last = (1u << level) - 1;
        CPPUNIT_ASSERT(tree->value(level, last) ==
                       tree->empty_subtree(level));
    }
    CPPUNIT_ASSERT_THROW(tree->value(dqvn::HashTree::kDepth + 1, 0), std::out_of_range);
    CPPUNIT_ASSERT_THROW(tree->value(dqvn::HashTree::kDepth, 65536), std::out_of_range);
    CPPUNIT_ASSERT_THROW(tree->value(1, 2), std::out_of_range);
}

void
HashTreeHashSuite::testHash256Conversions()
{
    const dqvn::Hash256 value = dqvn::Hash256::from_hex(kEmptyLeafHex);
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyLeafHex), value.to_hex());
    CPPUNIT_ASSERT_EQUAL(dqvn::Hash256::kHexLength, value.to_hex().size());
    CPPUNIT_ASSERT(value == dqvn::Hash256::from_base64(value.to_base64()));
    CPPUNIT_ASSERT_EQUAL(value.to_hex(),
                         dqvn::Hash256::from_base64(value.to_base64()).to_hex());

    // to_base64() emits the URL-safe alphabet without padding, and any of the
    // four spellings decodes: the all-ones value spells differently in each
    // alphabet, so this is the case a decoder that knew only one would fail.
    CPPUNIT_ASSERT_EQUAL(std::string(kAllOnesBase64UrlUnpadded),
                         dqvn::Hash256::from_hex(kAllOnesHex).to_base64());
    CPPUNIT_ASSERT_EQUAL(std::string(kAllOnesHex),
                         dqvn::Hash256::from_base64(kAllOnesBase64StdPadded).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kAllOnesHex),
                         dqvn::Hash256::from_base64(kAllOnesBase64StdUnpadded).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kAllOnesHex),
                         dqvn::Hash256::from_base64(kAllOnesBase64UrlPadded).to_hex());
    CPPUNIT_ASSERT_EQUAL(std::string(kAllOnesHex),
                         dqvn::Hash256::from_base64(kAllOnesBase64UrlUnpadded).to_hex());

    // Uppercase hex is accepted and normalized to lowercase.
    std::string upper(kEmptyLeafHex);
    for (char& c : upper) {
        if (c >= 'a' && c <= 'f')
            c = static_cast<char>(c - 'a' + 'A');
    }
    CPPUNIT_ASSERT_EQUAL(std::string(kEmptyLeafHex), dqvn::Hash256::from_hex(upper).to_hex());

    // The order is bytewise, most significant first, as the sorted leaf
    // encoding of 6.2 needs.
    CPPUNIT_ASSERT(dqvn::Hash256::from_hex(std::string(62, '0') + "01") <
                   dqvn::Hash256::from_hex(std::string(62, '0') + "02"));
    CPPUNIT_ASSERT(dqvn::Hash256::from_hex("00" + std::string(62, '0')) <
                   dqvn::Hash256::from_hex("01" + std::string(62, '0')));

    // Wrong lengths and malformed encodings are refused, never truncated or
    // zero-filled.
    CPPUNIT_ASSERT_THROW(dqvn::Hash256::from_hex(std::string(63, '0')), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Hash256::from_hex(std::string(65, '0')), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Hash256::from_hex(std::string(62, '0') + "zz"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Hash256::from_bytes(std::vector<std::uint8_t>(31, 0)),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Hash256::from_bytes(std::vector<std::uint8_t>(33, 0)),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Hash256::from_base64("AAAA"), std::invalid_argument);
}
