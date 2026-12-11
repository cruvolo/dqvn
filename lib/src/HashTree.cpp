// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "HashTree.h"

#include "Base64.h"
#include "Bytes.h"
#include "Log.h"
#include "Platform.h"
#include "Util.h"

#include <crypto/Sha256.h>

#include <algorithm>
#include <cstring>
#include <system_error>
#include <utility>

// Every hash input below is the concatenation of a domain separation string, a
// type byte and the fields named in docs/hash-storage.md section 6, in that
// order, with every integer in network byte order.  The domain strings and the
// type bytes together are what keep a leaf digest from being read as an
// interior node, an entry id from being read as a leaf, and so on.
namespace
{
    // Field values in the hashes that follow are big-endian (network byte
    // order) everywhere in the store, so a value has one encoding on disk, in
    // memory and in a hash input.

    void
    append_literal(std::vector<uint8_t>& out, const char* text)
    {
        const std::size_t length = std::strlen(text);
        out.insert(out.end(), text, text + length);
    }

    void
    append_be16(std::vector<uint8_t>& out, uint16_t value)
    {
        out.push_back(static_cast<uint8_t>(value >> 8));
        out.push_back(static_cast<uint8_t>(value & 0xff));
    }

    void
    append_be32(std::vector<uint8_t>& out, uint32_t value)
    {
        for (int shift = 24; shift >= 0; shift -= 8)
            out.push_back(static_cast<uint8_t>((value >> shift) & 0xff));
    }

    void
    append_be64(std::vector<uint8_t>& out, uint64_t value)
    {
        for (int shift = 56; shift >= 0; shift -= 8)
            out.push_back(static_cast<uint8_t>((value >> shift) & 0xff));
    }

    void
    append_hash(std::vector<uint8_t>& out, const dqvn::Hash256& value)
    {
        const std::array<uint8_t, dqvn::Hash256::kSize>& bytes = value.bytes();
        out.insert(out.end(), bytes.begin(), bytes.end());
    }

    // The order the leaf digest of 6.2 encodes its entries in: by entry id
    // alone, the total order the digest's commutativity rests on.
    bool
    leaf_entry_less(const dqvn::LeafEntry& a, const dqvn::LeafEntry& b)
    {
        return a.entry_id < b.entry_id;
    }

    // A bucket id as the four hexadecimal digits it is spelled with everywhere
    // else: its path (7), the shard mask of the wire protocol, the "bk" field
    // of the bucket header (7.1).
    std::string
    bucket_hex(uint16_t bucket)
    {
        static const char kDigits[] = "0123456789abcdef";
        std::string text;
        text.push_back(kDigits[(bucket >> 12) & 0x0f]);
        text.push_back(kDigits[(bucket >> 8) & 0x0f]);
        text.push_back(kDigits[(bucket >> 4) & 0x0f]);
        text.push_back(kDigits[bucket & 0x0f]);
        return text;
    }

    // The digest of an all-empty bucket (6.3).  It is a constant, not a
    // function of a bucket, which is what makes emptiness a value two nodes can
    // compare rather than an absence they must interpret.
    dqvn::Hash256
    empty_leaf_constant()
    {
        std::vector<uint8_t> input;
        append_literal(input, "dqvn-empty-leaf-v1");
        input.push_back(0x00);
        return dqvn::Hash256::from_bytes(dqvn::crypto::Sha256::hash(input));
    }

    // The empty-subtree table Z of 6.3, built once per store by the HashTree
    // constructor and cached in the instance.  Z[kDepth] is the empty-leaf
    // constant and each level below it is the node hash of two copies of the
    // level above, so an all-empty subtree has one value wherever it appears
    // and the table is 17 values rather than one per bucket.
    std::array<dqvn::Hash256, dqvn::HashTree::kDepth + 1>
    build_empty_table()
    {
        std::array<dqvn::Hash256, dqvn::HashTree::kDepth + 1> table;
        table[dqvn::HashTree::kDepth] = empty_leaf_constant();
        for (unsigned level = dqvn::HashTree::kDepth; level > 0; --level) {
            table[level - 1] = dqvn::HashTree::node_hash(
                level - 1, table[level], table[level]);
        }
        return table;
    }

    // The store layout of 7 that this piece creates: the store root, the
    // directory holding the bucket tree, and the directory atomic replacement
    // writes its temp files in.  create_directories() gives each one mode 0755
    // (7.3) and is a no-op for one that already exists.
    void
    create_store_layout(const std::string& store_root)
    {
        const std::filesystem::path root(store_root);
        dqvn::Platform& platform = dqvn::Platform::instance();
        platform.create_directories(store_root);
        platform.create_directories((root / "buckets").string());
        platform.create_directories((root / "tmp").string());
    }

    // The byte layout of meta.dqvn (7):
    //
    //     char[8] magic "DQVNMETA" | u32 version | u32 depth | u64 created
    //
    // The format version and the tree depth are what a future format change
    // bumps, and an unknown value in either is a fatal, legible startup error
    // rather than a silent reinterpretation of the files beneath it.
    constexpr char kMetaMagic[] = "DQVNMETA";
    constexpr std::size_t kMetaMagicLength = 8;
    constexpr uint32_t kFormatVersion = 1;
    constexpr std::size_t kMetaSize = kMetaMagicLength + 4 + 4 + 8;

    uint32_t
    read_be32(const std::string& text, std::size_t offset)
    {
        uint32_t value = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            value = (value << 8) |
                    static_cast<uint8_t>(text[offset + i]);
        }
        return value;
    }

    // Write meta.dqvn for a store being created.  The file goes to tmp/ and is
    // renamed into place, so a crash mid-write leaves no meta.dqvn at all
    // rather than a half-written one the next open would refuse; tmp/ is on the
    // same filesystem, which is what makes the rename atomic (7).  The file is
    // written through open_for_append(), which gives it mode 0644 explicitly:
    // the store is deliberately open and inspectable, and carries no secret
    // (7.3).
    void
    write_meta(const std::string& store_root, const std::filesystem::path& path)
    {
        const std::uint64_t created = static_cast<std::uint64_t>(dqvn::now());
        std::vector<uint8_t> bytes;
        bytes.insert(bytes.end(), kMetaMagic, kMetaMagic + kMetaMagicLength);
        append_be32(bytes, kFormatVersion);
        append_be32(bytes, dqvn::HashTree::kDepth);
        append_be64(bytes, created);

        const std::string text(bytes.begin(), bytes.end());
        const std::filesystem::path temp =
            std::filesystem::path(store_root) / "tmp" / "meta.tmp";

        dqvn::Platform& platform = dqvn::Platform::instance();
        {
            std::unique_ptr<dqvn::PlatformFile> file =
                platform.open_for_append(temp.string());
            // Truncate rather than trust: a crash during an earlier creation
            // leaves a partial temp file behind, and appending to it would
            // rename a corrupt metadata file into place.
            file->truncate(0);
            file->append(text);
        }
        platform.rename_file(temp.string(), path.string());
        platform.sync_directory(store_root);

        dqvn::Log::debug() << "HashTree: wrote " << text.size() << " bytes to "
                           << temp.string() << " and renamed it over " << path.string();
        dqvn::Log::info() << "HashTree: created " << path.string() << " (format "
                          << kFormatVersion << ", depth " << dqvn::HashTree::kDepth
                          << ", created " << created << ")";
    }

    // Check the store's meta.dqvn, writing it when the store is new.  A store
    // whose format version or depth this build does not implement is refused
    // with a message naming both what it found and what it expected: the files
    // beneath it are not reinterpreted (7).
    void
    ensure_meta(const std::string& store_root)
    {
        const std::filesystem::path path =
            std::filesystem::path(store_root) / "meta.dqvn";

        std::error_code ec;
        const bool exists = std::filesystem::exists(path, ec);
        if (ec) {
            throw std::runtime_error("HashTree: cannot check " + path.string() + ": " +
                                     ec.message());
        }
        if (!exists) {
            dqvn::Log::debug() << "HashTree: " << store_root
                               << " has no meta.dqvn, creating one";
            write_meta(store_root, path);
            return;
        }

        dqvn::Log::debug() << "HashTree: reading " << path.string();
        std::string text;
        try {
            text = dqvn::read_file(path.string());
        } catch (const std::runtime_error& e) {
            throw std::runtime_error("HashTree: cannot read " + path.string() + ": " +
                                     e.what());
        }

        if (text.size() != kMetaSize) {
            throw std::runtime_error(
                "HashTree: " + path.string() + " is " + std::to_string(text.size()) +
                " bytes, expected " + std::to_string(kMetaSize));
        }
        if (std::memcmp(text.data(), kMetaMagic, kMetaMagicLength) != 0) {
            dqvn::Log::debug() << "HashTree: " << path.string()
                               << " does not start with the " << kMetaMagic << " magic";
            throw std::runtime_error("HashTree: " + path.string() +
                                     " is not a DQVN store (bad magic)");
        }

        const uint32_t version = read_be32(text, kMetaMagicLength);
        if (version != kFormatVersion) {
            throw std::runtime_error(
                "HashTree: " + path.string() + " is storage format version " +
                std::to_string(version) + ", this build implements version " +
                std::to_string(kFormatVersion));
        }

        const uint32_t depth = read_be32(text, kMetaMagicLength + 4);
        if (depth != dqvn::HashTree::kDepth) {
            throw std::runtime_error(
                "HashTree: " + path.string() + " is a depth " + std::to_string(depth) +
                " tree, this build implements depth " +
                std::to_string(dqvn::HashTree::kDepth));
        }

        uint64_t created = 0;
        for (std::size_t i = kMetaMagicLength + 8; i < kMetaSize; ++i)
            created = (created << 8) | static_cast<uint8_t>(text[i]);
        dqvn::Log::debug() << "HashTree: " << path.string() << " is format " << version
                           << ", depth " << depth << ", created " << created;
    }
}

namespace dqvn
{

Hash256
Hash256::from_bytes(const std::vector<uint8_t>& bytes)
{
    if (bytes.size() != kSize) {
        throw std::invalid_argument("Hash256: a value is " + std::to_string(kSize) +
                                    " bytes, got " + std::to_string(bytes.size()));
    }
    Hash256 value;
    std::copy(bytes.begin(), bytes.end(), value.bytes_.begin());
    return value;
}

Hash256
Hash256::from_hex(const std::string& hex)
{
    // Bytes::from_hex() rejects an odd length and any non-hex character, and
    // from_bytes() then holds the result to the one legal length.
    return from_bytes(Bytes::from_hex(hex));
}

Hash256
Hash256::from_base64(const std::string& text)
{
    return from_bytes(Base64::decode(text));
}

std::string
Hash256::to_hex() const
{
    return Bytes::to_hex(std::vector<uint8_t>(bytes_.begin(), bytes_.end()));
}

std::string
Hash256::to_base64() const
{
    return Base64::encode_urlsafe(std::vector<uint8_t>(bytes_.begin(), bytes_.end()));
}

HashTree::HashTree(const std::string& store_root)
    : store_root_(store_root),
      empty_table_(build_empty_table()),
      values_(kValueCount),
      meta_(kBucketCount)
{
    seed_empty();
    Log::debug() << "HashTree: " << store_root_ << ": table allocated, " << kValueCount
                 << " values (" << kValueCount * sizeof(Hash256) << " bytes) and "
                 << kBucketCount << " bucket metadata rows ("
                 << kBucketCount * sizeof(BucketMeta) << " bytes); empty root "
                 << root().to_hex();
}

void
HashTree::seed_empty()
{
    for (unsigned level = 0; level <= kDepth; ++level) {
        const Hash256& empty = empty_subtree(level);
        const uint32_t first = value_index(level, 0);
        const uint32_t count = 1u << level;
        for (uint32_t i = 0; i < count; ++i)
            values_[first + i] = empty;
        Log::trace() << "HashTree: " << store_root_ << ": level " << level << ": values ["
                     << first << ", " << (first + count) << ") set to " << empty.to_hex();
    }
}

std::unique_ptr<HashTree>
HashTree::open(const std::string& store_root)
{
    if (store_root.empty())
        throw std::invalid_argument("HashTree::open: empty store root");

    Log::debug() << "HashTree: opening the store at " << store_root;
    create_store_layout(store_root);
    ensure_meta(store_root);

    std::unique_ptr<HashTree> tree(new HashTree(store_root));
    Log::info() << "HashTree: opened " << store_root << " at depth " << kDepth
                << ", root " << tree->root().to_hex();
    return tree;
}

uint16_t
HashTree::bucket_of(const Hash256& match_hash)
{
    const std::array<uint8_t, Hash256::kSize>& bytes = match_hash.bytes();
    return static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8) |
                                 static_cast<uint16_t>(bytes[1]));
}

uint32_t
HashTree::position_at_level(const Hash256& match_hash, unsigned level)
{
    if (level > kDepth) {
        throw std::invalid_argument("HashTree::position_at_level: level " +
                                    std::to_string(level) + " is past the depth " +
                                    std::to_string(kDepth));
    }
    // The path to a leaf is the bucket id read most significant bit first, so
    // the position at a level is the top `level` bits of the match hash, right
    // aligned: bit 7 of the first byte is the root's first branch (5.1).
    const std::array<uint8_t, Hash256::kSize>& bytes = match_hash.bytes();
    uint32_t position = 0;
    for (unsigned i = 0; i < level; ++i) {
        const uint8_t byte = bytes[i / 8];
        const unsigned bit = 7 - (i % 8);
        position = (position << 1) | ((byte >> bit) & 0x01);
    }
    return position;
}

uint32_t
HashTree::value_index(unsigned level, uint32_t pos)
{
    if (level > kDepth) {
        throw std::invalid_argument("HashTree::value_index: level " +
                                    std::to_string(level) + " is past the depth " +
                                    std::to_string(kDepth));
    }
    return (1u << level) - 1 + pos;
}

std::filesystem::path
HashTree::bucket_relative_path(uint16_t bucket)
{
    // The four hex digits of the bucket id, most significant first, one path
    // component each, the last naming the file.
    const std::string hex = bucket_hex(bucket);
    std::filesystem::path path("buckets");
    path /= hex.substr(0, 1);
    path /= hex.substr(1, 1);
    path /= hex.substr(2, 1);
    path /= hex.substr(3, 1) + ".dqvn";
    return path;
}

std::filesystem::path
HashTree::bucket_file_path(const std::string& store_root, uint16_t bucket)
{
    return std::filesystem::path(store_root) / bucket_relative_path(bucket);
}

Hash256
HashTree::entry_id(const Hash256& match_hash,
                   uint64_t revision,
                   const Hash256& key_fingerprint,
                   const Hash256& keypart,
                   const PayloadSignature& payload_signature)
{
    std::vector<uint8_t> input;
    input.reserve(16 + Hash256::kSize * 3 + 8 + payload_signature.size());
    append_literal(input, "dqvn-entry-v1");
    input.push_back(0x00);
    append_hash(input, match_hash);
    append_be64(input, revision);
    append_hash(input, key_fingerprint);
    append_hash(input, keypart);
    input.insert(input.end(), payload_signature.begin(), payload_signature.end());
    return Hash256::from_bytes(crypto::Sha256::hash(input));
}

Hash256
HashTree::leaf_digest(uint16_t bucket, const std::vector<LeafEntry>& entries)
{
    if (entries.empty()) {
        throw std::invalid_argument("HashTree::leaf_digest: an empty bucket is the "
                                    "empty-leaf constant (6.3), not a digest");
    }

    std::vector<LeafEntry> sorted(entries);
    std::sort(sorted.begin(), sorted.end(), leaf_entry_less);
    for (std::size_t i = 1; i < sorted.size(); ++i) {
        if (sorted[i].entry_id == sorted[i - 1].entry_id) {
            throw std::invalid_argument(
                "HashTree::leaf_digest: entry id " + sorted[i].entry_id.to_hex() +
                " appears twice in bucket " +
                std::to_string(static_cast<unsigned>(bucket)));
        }
    }

    std::vector<uint8_t> input;
    input.reserve(16 + 2 + 8 + sorted.size() * (Hash256::kSize + 8));
    append_literal(input, "dqvn-leaf-v1");
    input.push_back(0x01);
    append_be16(input, bucket);
    append_be64(input, static_cast<uint64_t>(sorted.size()));
    for (const LeafEntry& entry : sorted) {
        append_hash(input, entry.entry_id);
        append_be64(input, entry.stored_issued_at);
    }
    return Hash256::from_bytes(crypto::Sha256::hash(input));
}

Hash256
HashTree::node_hash(unsigned level, const Hash256& left, const Hash256& right)
{
    if (level >= kDepth) {
        throw std::invalid_argument("HashTree::node_hash: level " +
                                    std::to_string(level) +
                                    " is a leaf, not an interior node");
    }
    std::vector<uint8_t> input;
    input.reserve(16 + 1 + 1 + Hash256::kSize * 2);
    append_literal(input, "dqvn-node-v1");
    input.push_back(0x01);
    input.push_back(static_cast<uint8_t>(level));
    append_hash(input, left);
    append_hash(input, right);
    return Hash256::from_bytes(crypto::Sha256::hash(input));
}

const Hash256&
HashTree::empty_leaf() const
{
    return empty_subtree(kDepth);
}

const Hash256&
HashTree::empty_subtree(unsigned level) const
{
    if (level > kDepth) {
        throw std::invalid_argument("HashTree::empty_subtree: level " +
                                    std::to_string(level) + " is past the depth " +
                                    std::to_string(kDepth));
    }
    return empty_table_[level];
}

const Hash256&
HashTree::value(unsigned level, uint32_t pos) const
{
    if (level > kDepth) {
        throw std::out_of_range("HashTree::value: level " + std::to_string(level) +
                                " is past the depth " + std::to_string(kDepth));
    }
    if (pos >= (1u << level)) {
        throw std::out_of_range("HashTree::value: position " + std::to_string(pos) +
                                " is outside level " + std::to_string(level));
    }
    return values_[value_index(level, pos)];
}

void
HashTree::set_leaf(uint16_t bucket, const Hash256& digest)
{
    // By value: the reference would alias the slot the assignment below
    // overwrites, and the log line would report the new value as the old one.
    const Hash256 previous = values_[value_index(kDepth, bucket)];
    values_[value_index(kDepth, bucket)] = digest;

    // Walk up: at each level the node on the path is the parent of the pair the
    // level below holds at position 2 * pos and 2 * pos + 1, until the position
    // is the root's (8.1).
    uint32_t pos = bucket;
    for (unsigned level = kDepth; level > 0; --level) {
        pos >>= 1;
        const unsigned parent_level = level - 1;
        const uint32_t left = 2 * pos;
        values_[value_index(parent_level, pos)] = node_hash(
            parent_level,
            values_[value_index(level, left)],
            values_[value_index(level, left + 1)]);
    }

    // A caller sets either a leaf digest over the bucket's stored entries or
    // the empty-leaf constant, which is what the last entry of a bucket going
    // away leaves behind (9.6).  The bucket is logged as the four hex digits it
    // is everywhere else: its path, the shard mask and the file header.
    const bool now_empty = (digest == empty_leaf());
    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                 << previous.to_hex() << " -> " << digest.to_hex()
                 << (now_empty ? " (bucket now empty)" : "") << ", root " << root().to_hex();
}

} // namespace dqvn
