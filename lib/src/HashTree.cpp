// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "HashTree.h"

#include "Base64.h"
#include "Bytes.h"
#include "Config.h"
#include "Log.h"
#include "Message.h"
#include "Platform.h"
#include "ProtocolErrors.h"
#include "Util.h"

#include <crypto/Sha256.h>

#include <openssl/err.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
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

    // The value of one lowercase hex digit, or -1 for anything else.
    int
    hex_value(char c)
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        return -1;
    }

    // A fresh seal for a bucket file being written (7.1): eight random bytes
    // that identify this rewrite in the journal record T16c pairs with it.
    uint64_t
    new_seal()
    {
        unsigned char bytes[8];
        if (RAND_bytes(bytes, static_cast<int>(sizeof(bytes))) != 1) {
            const unsigned long error = ERR_get_error();
            // ERR_error_string() returns char *, not const char *, so the
            // prefix has to be a std::string for the concatenation to type.
            throw std::runtime_error(std::string("HashTree: RAND_bytes failed for a bucket "
                                                 "seal: ") +
                                     ERR_error_string(error, nullptr));
        }
        uint64_t seal = 0;
        for (unsigned char byte : bytes)
            seal = (seal << 8) | byte;
        return seal;
    }

    std::string
    seal_hex(uint64_t seal)
    {
        std::vector<uint8_t> bytes;
        for (int shift = 56; shift >= 0; shift -= 8)
            bytes.push_back(static_cast<uint8_t>((seal >> shift) & 0xff));
        return dqvn::Bytes::to_hex(bytes);
    }

    // The bucket id a bucket file's path names, relative to `buckets/`, or
    // false when the path is not the four-nibble layout of 7 (a stray file, or
    // a name an operator made by hand).
    bool
    bucket_from_path(const std::filesystem::path& relative, uint16_t& bucket)
    {
        const std::string text = relative.generic_string();
        // "n/n/n/n.dqvn", one hex digit per component.
        if (text.size() != 12 || text[1] != '/' || text[3] != '/' || text[5] != '/' ||
            text.compare(7, 5, ".dqvn") != 0) {
            return false;
        }
        uint16_t value = 0;
        const std::size_t positions[4] = {0, 2, 4, 6};
        for (std::size_t position : positions) {
            const int digit = hex_value(text[position]);
            if (digit < 0)
                return false;
            value = static_cast<uint16_t>((value << 4) | static_cast<uint16_t>(digit));
        }
        bucket = value;
        return true;
    }

    // A required string field of a JSON object, named as `where` spells it in
    // an error.  Throws std::invalid_argument when it is absent or not a
    // string, because every caller here is decoding something whose fields are
    // not optional.
    std::string
    required_string(const nlohmann::json& object, const char* name, const char* where)
    {
        const auto it = object.find(name);
        if (it == object.end() || !it->is_string()) {
            throw std::invalid_argument(std::string(where) + ": field \"" + name +
                                        "\" is missing or not a string");
        }
        return it->get<std::string>();
    }

    // A 32-byte hash field of a submission payload, decoded from the URL-safe
    // base64 a hash travels in.
    dqvn::Hash256
    hash_field(const nlohmann::json& payload, const char* name, const char* where)
    {
        const std::string text = required_string(payload, name, where);
        try {
            return dqvn::Hash256::from_base64(text);
        } catch (const std::invalid_argument& e) {
            throw std::invalid_argument(std::string(where) + ": field \"" + name +
                                        "\" " + e.what());
        }
    }

    // Fill an entry's identity fields (6.1) from a decoded submission payload:
    // the base64 `payload` field of a signed core (7.2), or the JSON of a
    // QsoSubmissionPayload.  Throws std::invalid_argument naming the field that
    // did not decode: an entry whose id cannot be computed is one whose line no
    // other node would compute the same digest for.
    void
    decode_identity_fields(const nlohmann::json& payload, dqvn::Entry& entry)
    {
        const char* const where = "qsoSubmission payload";
        entry.match_hash = hash_field(payload, "matchHash", where);
        entry.keypart = hash_field(payload, "keypart", where);
        entry.key_fingerprint = hash_field(payload, "publicKeyFingerprint", where);

        const std::string signature_text = required_string(payload, "signature", where);
        std::vector<uint8_t> signature;
        try {
            signature = dqvn::Base64::decode(signature_text);
        } catch (const std::exception& e) {
            throw std::invalid_argument(std::string(where) +
                                        ": field \"signature\" is not valid base64: " + e.what());
        }
        if (signature.size() != entry.signature.size()) {
            throw std::invalid_argument(
                std::string(where) + ": field \"signature\" must decode to " +
                std::to_string(entry.signature.size()) + " bytes, got " +
                std::to_string(signature.size()));
        }
        std::copy(signature.begin(), signature.end(), entry.signature.begin());

        const auto revision = payload.find("revision");
        if (revision == payload.end() || !revision->is_number_integer()) {
            throw std::invalid_argument(std::string(where) +
                                        ": field \"revision\" is missing or not an integer");
        }
        const int64_t value = revision->get<int64_t>();
        if (value < 0) {
            throw std::invalid_argument(std::string(where) + ": field \"revision\" is " +
                                        std::to_string(value) + ", which is not a version");
        }
        entry.revision = static_cast<uint64_t>(value);
    }

    // The JSON of the submission payload a signed core carries: its `payload`
    // field base64-decoded.  Throws std::invalid_argument when it does not
    // decode to a JSON object, which makes the line that holds it unreadable.
    nlohmann::json
    decode_signed_core_payload(const nlohmann::json& signed_core)
    {
        const std::string text =
            required_string(signed_core, "payload", "stored entry's signed core");
        std::vector<uint8_t> bytes;
        try {
            bytes = dqvn::Base64::decode(text);
        } catch (const std::exception& e) {
            throw std::invalid_argument(std::string("stored entry's signed core: \"payload\" is "
                                                    "not valid base64: ") + e.what());
        }
        try {
            return nlohmann::json::parse(std::string(bytes.begin(), bytes.end()));
        } catch (const nlohmann::json::exception& e) {
            throw std::invalid_argument(std::string("stored entry's signed core: \"payload\" "
                                                    "does not decode to JSON: ") + e.what());
        }
    }

    // A count and its noun, with the singular used for exactly one, so a log
    // line reads "1 entry" and not "1 entries".
    std::string
    plural(std::size_t count, const char* singular, const char* many)
    {
        return std::to_string(count) + " " + (count == 1 ? singular : many);
    }

    // The name a log line gives an outcome kind, so a debug line says what
    // happened rather than a number.
    const char*
    outcome_name(dqvn::HashTree::InsertOutcome::Kind kind)
    {
        switch (kind) {
        case dqvn::HashTree::InsertOutcome::kNewHash:
            return "new match-hash node";
        case dqvn::HashTree::InsertOutcome::kAppendedHash:
            return "appended to an existing match hash";
        case dqvn::HashTree::InsertOutcome::kUpdated:
            return "replaced the stored copy";
        case dqvn::HashTree::InsertOutcome::kDuplicate:
            return "duplicate";
        case dqvn::HashTree::InsertOutcome::kRejected:
            return "refused";
        }
        return "unknown outcome";
    }

    // The leaf encoding of a set of entries: (entry id, stored time) pairs of
    // 6.2, which is what the leaf digest commits to.
    std::vector<dqvn::LeafEntry>
    leaf_entries_of(const std::vector<dqvn::Entry>& entries)
    {
        std::vector<dqvn::LeafEntry> leaf;
        leaf.reserve(entries.size());
        for (const dqvn::Entry& entry : entries)
            leaf.push_back(dqvn::LeafEntry{entry.entry_id, entry.stored_issued_at()});
        return leaf;
    }

    // Write `text` as a bucket file: to a temp file under tmp/ named for the
    // bucket and the seal, then renamed over the bucket (7, 9.4 step 6).  The
    // rename is the last step, so a crash leaves either the old file or the
    // complete new one.
    void
    replace_bucket_file(const std::string& store_root,
                        uint16_t bucket,
                        uint64_t seal,
                        const std::string& text)
    {
        const std::filesystem::path path =
            dqvn::HashTree::bucket_file_path(store_root, bucket);
        const std::filesystem::path temp = std::filesystem::path(store_root) / "tmp" /
            (bucket_hex(bucket) + "." + seal_hex(seal) + ".tmp");

        dqvn::Platform& platform = dqvn::Platform::instance();
        // The bucket's own directory, which a rename into it will not create:
        // open_for_append() makes the temp file's parents, not the
        // destination's (7).
        platform.create_directories(path.parent_path().string());
        {
            std::unique_ptr<dqvn::PlatformFile> file =
                platform.open_for_append(temp.string());
            file->truncate(0);
            file->append(text);
        }
        platform.rename_file(temp.string(), path.string());
        dqvn::Log::debug() << "HashTree: " << store_root << ": wrote "
                           << dqvn::HashTree::bucket_file_path(store_root, bucket).string()
                           << " from " << temp.string() << " (" << text.size() << " bytes)";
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
HashTree::open(const std::string& store_root, const config::Config& cfg)
{
    if (store_root.empty())
        throw std::invalid_argument("HashTree::open: empty store root");

    Log::debug() << "HashTree: opening the store at " << store_root;
    create_store_layout(store_root);
    ensure_meta(store_root);

    // The single-writer lock of 19.1: a second process fails here rather than
    // writing to the same files.  It is held for as long as the store is open.
    const std::filesystem::path lock_path =
        std::filesystem::path(store_root) / "writer.lock";
    std::unique_ptr<PlatformFile> writer_lock =
        Platform::instance().open_for_append(lock_path.string());
    if (!writer_lock->try_lock()) {
        throw std::runtime_error("HashTree: another process holds " + lock_path.string() +
                                 ", so the store at " + store_root +
                                 " is in use; refusing to open it");
    }
    Log::debug() << "HashTree: " << store_root << ": took " << lock_path.string();

    std::unique_ptr<HashTree> tree(new HashTree(store_root));
    tree->writer_lock_ = std::move(writer_lock);
    tree->max_entries_per_bucket_ =
        static_cast<uint32_t>(cfg.node_max_entries_per_bucket());
    Log::debug() << "HashTree: " << store_root << ": node.maxEntriesPerBucket = "
                 << tree->max_entries_per_bucket_;

    // Until T16c reads a checkpoint, the files are the only record of what is
    // stored, so the table is rebuilt from them (8.3).
    tree->rescan_buckets();

    Log::info() << "HashTree: opened " << store_root << " at depth " << kDepth << ", root "
                << tree->root().to_hex();
    return tree;
}

HashTree::~HashTree() = default;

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

// ---------------------------------------------------------------------------
// The entry line (7.2)
// ---------------------------------------------------------------------------

uint64_t
Entry::stored_issued_at() const
{
    const auto issued_at = signed_core.find("issuedAt");
    if (issued_at == signed_core.end() || !issued_at->is_number_integer()) {
        throw std::invalid_argument("stored entry: the signed core has no integer \"issuedAt\"");
    }
    const int64_t value = issued_at->get<int64_t>();
    if (value < 0)
        throw std::invalid_argument("stored entry: \"issuedAt\" is negative");
    return static_cast<uint64_t>(value);
}

std::string
Entry::to_line() const
{
    // The line of 7.2: the match hash as hex first, this node's receipt time,
    // and the signed core.  nlohmann's object sorts keys, so `hash` is first
    // and the text is the same on every node that stores the same entry.
    nlohmann::json line;
    line["hash"] = match_hash.to_hex();
    line["submitted"] = submitted;
    line["msg"] = signed_core;
    return line.dump() + "\n";
}

Entry
Entry::from_line(const nlohmann::json& line)
{
    if (!line.is_object())
        throw std::invalid_argument("stored entry line: not a JSON object");

    const std::string hash_text = required_string(line, "hash", "stored entry line");
    const auto submitted = line.find("submitted");
    if (submitted == line.end() || !submitted->is_number_unsigned()) {
        throw std::invalid_argument(
            "stored entry line: field \"submitted\" is missing or not an unsigned integer");
    }
    const auto msg = line.find("msg");
    if (msg == line.end() || !msg->is_object())
        throw std::invalid_argument("stored entry line: field \"msg\" is missing or not an object");

    Entry entry;
    try {
        entry.match_hash = Hash256::from_hex(hash_text);
    } catch (const std::invalid_argument& e) {
        throw std::invalid_argument(std::string("stored entry line: field \"hash\" ") + e.what());
    }
    const Hash256 hash = entry.match_hash;
    entry.submitted = submitted->get<uint64_t>();
    entry.signed_core = *msg;

    // The record in this store is a QSO submission; anything else is not an
    // entry line, and its payload would not carry the identity fields below.
    const std::string type = required_string(*msg, "msgType", "stored entry line's signed core");
    if (type != "qsoSubmission_v1") {
        throw std::invalid_argument("stored entry line: msgType is \"" + type +
                                    "\", not \"qsoSubmission_v1\"");
    }

    decode_identity_fields(decode_signed_core_payload(*msg), entry);
    if (entry.match_hash != hash) {
        throw std::invalid_argument("stored entry line: field \"hash\" is " + hash_text +
                                    ", which is not the payload's matchHash");
    }

    entry.entry_id = HashTree::entry_id(entry.match_hash,
                                        entry.revision,
                                        entry.key_fingerprint,
                                        entry.keypart,
                                        entry.signature);
    return entry;
}

Entry
Entry::from_submission(const Message& frame, const QsoSubmissionPayload& payload)
{
    const MsgHeader& header = frame.header();

    // The signed core of 7.2: exactly the header fields the frame signature
    // covers, in the frame's own JSON.  The mutable relay fields (ttl, seenBy,
    // sourceRoute) are not signed and are rewritten by every hop, so storing
    // them would give two nodes different lines for one record.
    Entry entry;
    entry.signed_core["msgId"] = header.msgId;
    entry.signed_core["msgType"] = header.msgType;
    entry.signed_core["src"] = header.src;
    entry.signed_core["dest"] = header.dest;
    entry.signed_core["issuedAt"] = header.issuedAt;
    if (header.expiresAt != 0)
        entry.signed_core["expiresAt"] = header.expiresAt;
    entry.signed_core["nonce"] = header.nonce;
    entry.signed_core["payload"] = header.payload;
    entry.signed_core["signature"] = header.signature;

    // The identity fields come from the payload the frame carries, decoded the
    // same way as for a stored line, so both paths compute one entry id.
    decode_identity_fields(payload.to_json(), entry);
    entry.entry_id = HashTree::entry_id(entry.match_hash,
                                        entry.revision,
                                        entry.key_fingerprint,
                                        entry.keypart,
                                        entry.signature);
    return entry;
}

// ---------------------------------------------------------------------------
// Bucket files (7.1, 9.1 to 9.5)
// ---------------------------------------------------------------------------

std::string
HashTree::header_line(uint16_t bucket,
                      uint32_t entry_count,
                      const Hash256& leaf,
                      uint64_t seal)
{
    // 7.1: the bucket id, the format version of the bucket file, the count and
    // leaf digest of the entries the file is being written with, and a seal
    // that identifies this rewrite.  Count and digest describe the file at the
    // moment it is written; an append after that makes them historical, which
    // is why they are a rollback check and not the authority (7.1).
    std::vector<uint8_t> seal_bytes;
    for (int shift = 56; shift >= 0; shift -= 8)
        seal_bytes.push_back(static_cast<uint8_t>((seal >> shift) & 0xff));

    nlohmann::json header;
    header["bk"] = bucket_hex(bucket);
    header["v"] = 1;
    header["n"] = entry_count;
    header["d"] = leaf.to_base64();
    header["s"] = Base64::encode_urlsafe(seal_bytes);
    return header.dump() + "\n";
}

HashTree::BucketFile
HashTree::read_bucket(uint16_t bucket) const
{
    BucketFile result;
    const std::filesystem::path path = bucket_file_path(store_root_, bucket);

    std::error_code ec;
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) {
        result.damaged = true;
        result.why_damaged = "cannot check the path: " + ec.message();
        return result;
    }
    if (!exists)
        return result;  // no file is the empty bucket (7)

    result.exists = true;
    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                 << ": reading " << path.string();
    // Read through the platform's handle rather than a std::ifstream: the
    // store locks a bucket file while an append or a compaction writes it, and
    // on Windows a second handle would be denied the locked range (Platform.h).
    std::unique_ptr<PlatformFile> file =
        Platform::instance().open_for_append(path.string());
    result.raw_bytes = file->size();
    if (result.raw_bytes == 0) {
        result.damaged = true;
        result.why_damaged = "the file is empty: a bucket file starts with a header line";
        return result;
    }

    std::string text(result.raw_bytes, '\0');
    std::size_t read = 0;
    while (read < text.size()) {
        const std::size_t got = file->read_at(read, &text[read], text.size() - read);
        if (got == 0)
            break;
        read += got;
    }
    if (read != result.raw_bytes) {
        result.damaged = true;
        result.why_damaged = "short read: " + std::to_string(read) + " of " +
                             std::to_string(result.raw_bytes) + " bytes";
        return result;
    }
    text.resize(read);

    // Everything through the last LF is committed; a partial line past it is a
    // torn tail, which stops being invisible only when an append repairs it
    // (9.4 step 5, 19.2).  Readers ignore it, so it is not damage.
    const std::size_t last_lf = text.rfind('\n');
    if (last_lf == std::string::npos) {
        result.damaged = true;
        result.why_damaged = "no line terminator: the file has no complete line";
        return result;
    }
    result.usable_bytes = last_lf + 1;

    std::size_t position = 0;
    bool header_read = false;
    while (position < result.usable_bytes) {
        const std::size_t end = text.find('\n', position);
        const std::string line = text.substr(position, end - position);
        position = end + 1;

        if (!header_read) {
            header_read = true;
            try {
                const nlohmann::json header = nlohmann::json::parse(line);
                if (!header.is_object())
                    throw std::invalid_argument("the header is not a JSON object");
                const std::string bk = required_string(header, "bk", "bucket header");
                if (bk != bucket_hex(bucket)) {
                    throw std::invalid_argument("the header names bucket " + bk +
                                                ", but the file is bucket " +
                                                bucket_hex(bucket));
                }
                const auto version = header.find("v");
                if (version == header.end() || !version->is_number_integer() ||
                    version->get<int64_t>() != 1) {
                    throw std::invalid_argument("the header's format version is not 1");
                }
                const auto count = header.find("n");
                if (count == header.end() || !count->is_number_unsigned())
                    throw std::invalid_argument("the header has no unsigned \"n\"");
                const std::string digest =
                    required_string(header, "d", "bucket header");
                const std::string seal = required_string(header, "s", "bucket header");
                Hash256::from_base64(digest);  // must be a 32-byte digest
                const std::vector<uint8_t> seal_bytes = Base64::decode(seal);
                if (seal_bytes.size() != 8)
                    throw std::invalid_argument("the header's seal is not 8 bytes");
                for (uint8_t byte : seal_bytes)
                    result.seal = (result.seal << 8) | byte;
            } catch (const std::exception& e) {
                result.damaged = true;
                result.why_damaged = std::string("header: ") + e.what();
                result.entries.clear();
                return result;
            }
            continue;
        }

        try {
            result.entries.push_back(Entry::from_line(nlohmann::json::parse(line)));
        } catch (const std::exception& e) {
            result.damaged = true;
            result.why_damaged = "line " + std::to_string(result.entries.size() + 1) + ": " +
                                 e.what();
            result.entries.clear();
            return result;
        }
    }

    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                 << plural(result.entries.size(), "entry", "entries") << " in "
                 << result.usable_bytes << " bytes, "
                 << plural(result.raw_bytes - result.usable_bytes, "byte", "bytes")
                 << " past the last line, seal " << seal_hex(result.seal);
    if (result.raw_bytes > result.usable_bytes) {
        Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << ": the torn tail is ignored by readers and cut back by the next "
                        "append (9.4)";
    }
    return result;
}

void
HashTree::set_bucket_state(uint16_t bucket,
                           uint64_t committed_bytes,
                           const std::vector<Entry>& entries,
                           uint32_t flags)
{
    BucketMeta& meta = meta_[bucket];
    meta.byte_size = committed_bytes;
    meta.entry_count = static_cast<uint32_t>(entries.size());
    meta.flags = flags;

    set_leaf(bucket, entries.empty() ? empty_leaf() : leaf_digest(bucket, leaf_entries_of(entries)));
}

void
HashTree::rescan_buckets()
{
    const std::filesystem::path buckets_dir = std::filesystem::path(store_root_) / "buckets";
    std::error_code ec;
    if (!std::filesystem::exists(buckets_dir, ec))
        return;

    uint64_t bucket_count = 0;
    uint64_t record_count = 0;
    std::error_code walk_error;
    std::filesystem::recursive_directory_iterator item(buckets_dir, walk_error);
    const std::filesystem::recursive_directory_iterator end;
    for (; item != end; item.increment(walk_error)) {
        if (walk_error) {
            Log::warn() << "HashTree: " << store_root_ << ": the bucket scan stopped early: "
                        << walk_error.message();
            break;
        }
        std::error_code entry_error;
        if (!item->is_regular_file(entry_error))
            continue;

        uint16_t bucket = 0;
        const std::filesystem::path relative =
            std::filesystem::relative(item->path(), buckets_dir, entry_error);
        if (entry_error || !bucket_from_path(relative, bucket)) {
            Log::warn() << "HashTree: " << store_root_ << ": ignoring " << item->path().string()
                        << ": not a bucket file path";
            continue;
        }

        const BucketFile file = read_bucket(bucket);
        if (file.damaged) {
            ++damaged_buckets_;
            meta_[bucket].flags |= kBucketDamaged;
            Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                         << " is damaged: " << file.why_damaged;
            continue;
        }
        set_bucket_state(bucket, file.usable_bytes, file.entries, 0);
        ++bucket_count;
        record_count += file.entries.size();
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << ": table rebuilt from "
                     << plural(file.entries.size(), "entry", "entries") << " in "
                     << file.usable_bytes << " bytes, leaf " << value(kDepth, bucket).to_hex()
                     << ", flags " << meta_[bucket].flags;
    }
    Log::debug() << "HashTree: " << store_root_ << ": rescan read "
                 << plural(bucket_count, "bucket", "buckets") << " holding "
                 << plural(record_count, "entry", "entries") << ", "
                 << plural(damaged_buckets_, "damaged bucket", "damaged buckets");
}

HashTree::LookupResult
HashTree::lookup(const Hash256& match_hash) const
{
    return scan(match_hash, "lookup", true);
}

bool
HashTree::contains(const Hash256& match_hash) const
{
    // The same bucket, the same filter and the same damage rules as lookup();
    // one body, so the two can never answer differently.
    return scan(match_hash, "contains", false).found;
}

HashTree::LookupResult
HashTree::scan(const Hash256& match_hash, const char* operation, bool collect) const
{
    const uint16_t bucket = bucket_of(match_hash);
    Log::debug() << "HashTree: " << store_root_ << ": " << operation << " " << match_hash.to_hex()
                 << ": bucket " << bucket_hex(bucket);
    const BucketFile file = read_bucket(bucket);
    LookupResult result;

    if (file.damaged) {
        result.damaged_bucket = true;
        Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " is damaged: " << file.why_damaged;
        return result;
    }
    if (!file.exists)
        return result;  // not_found: an absent file and an empty bucket are one answer (6.3)

    // The baseline and leaf checks of 9.1: the file must be the length the
    // table says, and its lines must hash to the leaf the table holds.  A
    // disagreement is damage rather than a silent choice between the two
    // (8.3).
    const BucketMeta& meta = meta_[bucket];
    if (file.usable_bytes != meta.byte_size) {
        result.damaged_bucket = true;
        Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " is " << file.usable_bytes << " bytes, the table says "
                     << meta.byte_size;
        return result;
    }
    const Hash256& table_leaf = value(kDepth, bucket);
    const Hash256 actual_leaf =
        file.entries.empty() ? empty_leaf() : leaf_digest(bucket, leaf_entries_of(file.entries));
    if (table_leaf != actual_leaf) {
        result.damaged_bucket = true;
        Log::error() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " hashes to " << actual_leaf.to_hex() << ", the table holds "
                     << table_leaf.to_hex();
        return result;
    }

    for (const Entry& entry : file.entries) {
        if (entry.match_hash == match_hash) {
            result.found = true;
            if (collect)
                result.entries.push_back(entry);
        }
    }
    if (result.found) {
        Log::debug() << "HashTree: " << store_root_ << ": " << operation << " "
                     << match_hash.to_hex() << ": found in bucket " << bucket_hex(bucket);
        if (collect) {
            Log::debug() << "HashTree: " << store_root_ << ": " << operation << " "
                         << match_hash.to_hex() << ": "
                         << plural(result.entries.size(), "entry", "entries") << " returned";
        }
    } else if (file.entries.empty()) {
        Log::debug() << "HashTree: " << store_root_ << ": " << operation << " "
                     << match_hash.to_hex() << ": bucket " << bucket_hex(bucket)
                     << " holds no entries";
    } else {
        Log::debug() << "HashTree: " << store_root_ << ": " << operation << " "
                     << match_hash.to_hex() << ": not in bucket " << bucket_hex(bucket)
                     << ": its entries (" << file.entries.size() << ") are other records";
    }
    return result;
}

void
HashTree::insert(const Entry& entry, InsertOutcome& outcome)
{
    insert_or_append(entry, outcome);
}

void
HashTree::append(const Entry& entry, InsertOutcome& outcome)
{
    insert_or_append(entry, outcome);
}

void
HashTree::insert_or_append(const Entry& entry, InsertOutcome& outcome)
{
    Log::debug() << "HashTree: " << store_root_ << ": storing entry "
                 << entry.entry_id.to_hex() << " (bucket " << bucket_hex(bucket_of(entry.match_hash))
                 << ", revision " << entry.revision << ", issuedAt " << entry.stored_issued_at()
                 << ")";
    const std::vector<Entry> entries{entry};
    std::vector<InsertOutcome> outcomes;
    insert_batch(entries, outcomes);
    outcome = outcomes.front();
    Log::debug() << "HashTree: " << store_root_ << ": entry " << entry.entry_id.to_hex() << ": "
                 << outcome_name(outcome.kind);

    // A single submission to a full bucket is refused with the error the
    // protocol names (11, 13.3); the batch path reports the same condition as
    // an outcome so one full bucket does not fail the thousands of entries
    // around it (9.5).
    if (outcome.kind == InsertOutcome::kRejected &&
        meta_[bucket_of(entry.match_hash)].entry_count >= max_entries_per_bucket_) {
        throw ProtocolException(
            ERR_BUCKET_FULL,
            "bucket " + bucket_hex(bucket_of(entry.match_hash)) + " holds " +
                std::to_string(meta_[bucket_of(entry.match_hash)].entry_count) +
                " entries, the configured maximum is " +
                std::to_string(max_entries_per_bucket_));
    }
}

void
HashTree::insert_batch(const std::vector<Entry>& entries,
                       std::vector<InsertOutcome>& outcomes)
{
    outcomes.assign(entries.size(), InsertOutcome());
    Log::debug() << "HashTree: " << store_root_ << ": batch of "
                 << plural(entries.size(), "entry", "entries")
                 << ", checking for repeats within it";

    // Phase one, without touching a file: an entry that repeats one earlier in
    // this batch is a duplicate of it, not a second line (9.5).  The store's
    // duplicate key is the entry id of 6.1; the (matchHash, revision,
    // fingerprint) rule of DQ2 is the submission handler's, not the store's.
    std::map<std::pair<uint16_t, Hash256>, std::size_t> pending;
    std::map<uint16_t, std::vector<std::size_t>> by_bucket;
    for (std::size_t index = 0; index < entries.size(); ++index) {
        const uint16_t bucket = bucket_of(entries[index].match_hash);
        const std::pair<uint16_t, Hash256> key{bucket, entries[index].entry_id};
        const auto seen = pending.find(key);
        if (seen != pending.end()) {
            outcomes[index].kind = InsertOutcome::kDuplicate;
            outcomes[index].duplicates.push_back(entries[seen->second]);
            Log::trace() << "HashTree: " << store_root_ << ": entry "
                         << entries[index].entry_id.to_hex() << " in bucket "
                         << bucket_hex(bucket) << " repeats an earlier entry of this batch";
            continue;
        }
        pending.emplace(key, index);
        by_bucket[bucket].push_back(index);
    }

    // Phase two: one read and one write per bucket the batch touches, so a
    // thousand-QSO batch is a few hundred file opens rather than three
    // thousand (9.5).
    Log::debug() << "HashTree: " << store_root_ << ": batch touches "
                 << plural(by_bucket.size(), "bucket", "buckets");
    for (const std::pair<const uint16_t, std::vector<std::size_t>>& group : by_bucket)
        apply_bucket(group.first, group.second, entries, outcomes);

    // One line for the whole batch, so a caller that logs a submission does not
    // have to read the per-bucket lines to find out what happened.
    std::size_t stored = 0;
    std::size_t updated = 0;
    std::size_t duplicates = 0;
    std::size_t refused = 0;
    for (const InsertOutcome& outcome : outcomes) {
        switch (outcome.kind) {
        case InsertOutcome::kNewHash:
        case InsertOutcome::kAppendedHash:
            ++stored;
            break;
        case InsertOutcome::kUpdated:
            ++updated;
            break;
        case InsertOutcome::kDuplicate:
            ++duplicates;
            break;
        case InsertOutcome::kRejected:
            ++refused;
            break;
        }
    }
    if (entries.size() > 1) {
        Log::debug() << "HashTree: " << store_root_ << ": batch of "
                     << plural(entries.size(), "entry", "entries") << ": "
                     << plural(stored, "entry stored", "entries stored") << ", "
                     << plural(updated, "updated", "updated") << ", "
                     << plural(duplicates, "duplicate", "duplicates") << ", "
                     << plural(refused, "refused", "refused");
    }
}

void
HashTree::apply_bucket(uint16_t bucket,
                       const std::vector<std::size_t>& indices,
                       const std::vector<Entry>& entries,
                       std::vector<InsertOutcome>& outcomes)
{
    const std::filesystem::path path = bucket_file_path(store_root_, bucket);
    const BucketFile file = read_bucket(bucket);
    if (file.damaged) {
        Log::error() << "HashTree: " << store_root_ << ": refusing to write to damaged bucket "
                     << bucket_hex(bucket) << ": " << file.why_damaged;
        throw std::runtime_error("HashTree: bucket " + bucket_hex(bucket) + " of the store at " +
                                 store_root_ + " is damaged (" + file.why_damaged +
                                 "); it must be repaired from a peer before it is written to");
    }

    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                 << ": storing " << plural(indices.size(), "entry", "entries")
                 << " of the batch against the "
                 << plural(file.entries.size(), "entry", "entries") << " already there";

    std::map<Hash256, std::size_t> stored_by_id;
    std::set<Hash256> stored_hashes;
    for (std::size_t index = 0; index < file.entries.size(); ++index) {
        stored_by_id.emplace(file.entries[index].entry_id, index);
        stored_hashes.insert(file.entries[index].match_hash);
    }

    std::vector<Entry> result = file.entries;
    std::vector<std::string> appended;
    bool rewrite = false;
    for (std::size_t index : indices) {
        const Entry& incoming = entries[index];
        const auto stored = stored_by_id.find(incoming.entry_id);
        if (stored == stored_by_id.end()) {
            if (result.size() >= max_entries_per_bucket_) {
                outcomes[index].kind = InsertOutcome::kRejected;
                Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                            << " holds " << result.size() << " entries, the maximum; refusing "
                            << incoming.entry_id.to_hex();
                continue;
            }
            // 9.3 or 9.4: a match hash the bucket has not held is a new
            // match-hash node, one it has held is another entry for it.  A
            // match-hash node is a grouping inside the leaf, not a tree node.
            const InsertOutcome::Kind kind = stored_hashes.count(incoming.match_hash)
                                                 ? InsertOutcome::kAppendedHash
                                                 : InsertOutcome::kNewHash;
            outcomes[index].kind = kind;
            stored_hashes.insert(incoming.match_hash);

            Entry added = incoming;
            // The receipt time is this node's own, never the sender's (7.2).
            added.submitted = static_cast<uint64_t>(now());
            appended.push_back(added.to_line());
            result.push_back(added);
            Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                         << ": entry " << incoming.entry_id.to_hex() << " is "
                         << outcome_name(kind);
            continue;
        }

        Entry& previous = result[stored->second];
        const std::uint64_t incoming_time = incoming.stored_issued_at();
        const std::uint64_t stored_time = previous.stored_issued_at();
        if (incoming_time <= stored_time) {
            // The stored copy already carries this time or a later one, so the
            // incoming one adds nothing (9.4 step 2).
            outcomes[index].kind = InsertOutcome::kDuplicate;
            outcomes[index].duplicates.push_back(previous);
            Log::trace() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                         << ": entry " << incoming.entry_id.to_hex()
                         << " is a duplicate: its issuedAt " << incoming_time
                         << " is not later than the stored " << stored_time;
            continue;
        }

        // The same award, framed later: the stored copy becomes the incoming
        // one, because the time register takes the greatest value (6.1, 9.4).
        // The node keeps the receipt time it first recorded for this id.
        Entry replaced = incoming;
        replaced.submitted = previous.submitted;
        previous = replaced;
        rewrite = true;
        outcomes[index].kind = InsertOutcome::kUpdated;
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << ": entry " << incoming.entry_id.to_hex()
                     << ": replacing the stored copy, issuedAt " << stored_time << " -> "
                     << incoming_time << ", receipt time kept at " << replaced.submitted;
    }

    if (appended.empty() && !rewrite) {
        // Nothing changed: every entry of this group was already stored or was
        // refused, so the file and the table are left exactly as they are.
        Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                     << " unchanged, " << plural(indices.size(), "entry", "entries")
                     << " considered";
        return;
    }

    uint64_t committed_bytes = 0;
    if (file.exists && !rewrite) {
        // A pure append, through the file the store already knows.  The
        // bucket's own lock is held while it is written (9.4 step 4); the
        // process-wide writer lock already excludes a second process, and this
        // is what keeps a cooperating tool out of the middle of an append.
        std::unique_ptr<PlatformFile> handle =
            Platform::instance().open_for_append(path.string());
        handle->lock();
        const uint64_t current = handle->size();
        if (current < file.usable_bytes) {
            // The file shrank between the read and the append: something other
            // than this store touched it, and appending would write a line
            // after a file whose remaining content no longer matches the table.
            throw std::runtime_error(
                "HashTree: bucket " + bucket_hex(bucket) + " of the store at " + store_root_ +
                " shrank from " + std::to_string(file.usable_bytes) + " to " +
                std::to_string(current) + " bytes while it was being written; it must be "
                "repaired from a peer");
        }
        if (current > file.usable_bytes) {
            // 9.4 step 5, before every append and not only at open: a crash
            // between two appends must not merge two entries into one
            // unparseable line (19.2).
            const uint64_t discarded = current - file.usable_bytes;
            Log::warn() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket)
                        << ": repaired a torn tail, discarding " << discarded << " bytes";
            handle->truncate(file.usable_bytes);
            ++repaired_tails_;
        }
        std::string text;
        for (const std::string& line : appended)
            text += line;
        handle->append(text);
        handle->unlock();
        committed_bytes = file.usable_bytes + text.size();
    } else {
        // A new bucket, or a rewrite after an update (9.4 step 6): the whole
        // file is written, header first, and renamed into place.  The header
        // carries the count and leaf of what the file then holds (7.1), so it
        // is accurate at every rewrite and historical after an append.
        //
        // The bucket's own lock is not taken here: the destination must not be
        // open across the rename (a locked handle would make MoveFileEx over it
        // fail on Windows), and the process that holds writer.lock is the only
        // writer there can be.  T16d revisits this for compaction, whose window
        // is longer.
        const uint64_t seal = new_seal();
        const Hash256 leaf =
            result.empty() ? empty_leaf() : leaf_digest(bucket, leaf_entries_of(result));
        std::string text =
            header_line(bucket, static_cast<uint32_t>(result.size()), leaf, seal);
        for (const Entry& entry : result)
            text += entry.to_line();
        replace_bucket_file(store_root_, bucket, seal, text);
        committed_bytes = text.size();
    }

    set_bucket_state(bucket, committed_bytes, result, kBucketDirty);
    const char* const action = !file.exists ? "created"
                                            : (rewrite ? "rewrote" : "appended to");
    Log::debug() << "HashTree: " << store_root_ << ": bucket " << bucket_hex(bucket) << ": "
                 << action << " " << plural(result.size(), "entry", "entries") << " in "
                 << committed_bytes << " bytes (" << appended.size() << " added), leaf "
                 << value(kDepth, bucket).to_hex() << ", flags "
                 << bucket_meta(bucket).flags;
}

} // namespace dqvn
