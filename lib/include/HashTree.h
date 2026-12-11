// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_HASHTREE_H
#define DQVN_HASHTREE_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace dqvn
{
    // The QSO submission store: a fixed-depth sparse binary Merkle tree over
    // the top 16 bits of the match hash, specified by docs/hash-storage.md.
    // This file is storage format version 1; the section numbers in the
    // comments below are that document's, and every hash input they describe
    // is reproduced here exactly so the two cannot drift apart.
    //
    // This piece (T16a of the milestone plan, issue #6) delivers the geometry,
    // the node and leaf hashes, the entry id, the empty-subtree table and the
    // in-memory node table with its per-bucket metadata, plus enough of the
    // store's on-disk layout to open a fresh store.  Bucket files (T16b), the
    // checkpoint and journal (T16c), compaction (T16d), the sync read paths
    // (T16e) and shard movement (T16f) come later and extend this class; an
    // open store therefore has an empty table and the root of an empty tree
    // until T16c replays what is on disk.
    //
    // Threading (19.1): every function is called from the single store mutator
    // that owns the table and the bucket files, so none of them takes a lock
    // the caller does not already hold.
    //
    // Failure is reported by throwing.  std::invalid_argument means the caller
    // passed something structurally impossible (a value that is not 32 bytes,
    // a leaf digest of an empty or duplicated entry set, a level past the
    // depth); std::out_of_range means a level or position outside the table;
    // std::runtime_error means the store cannot be opened, or what is on disk
    // is not a store this version can read.  Nothing here throws on a
    // well-formed request.
    //
    // The store logs through dqvn::Log as it works: info for the lifecycle (a
    // store opened, a metadata file created), debug for the detail an operator
    // debugging a store wants (the layout and metadata read back, each leaf
    // set and the root it produced).  The pure hashing functions of section 6
    // log nothing: they run once per hash and have no state to report.

    // A 32-byte value of the store: a match hash, an entry id, a callsign key
    // fingerprint, a keypart, a leaf digest, or an interior node value.  The
    // store never carries one of these as a std::string, so a hex/base64
    // confusion is a compile error rather than a silent mismatch (17).  A
    // value is immutable once built; the factories are the only way in.
    class Hash256
    {
    public:
        // The length of the value, in bytes, and the length of its hex form.
        static constexpr std::size_t kSize = 32;
        static constexpr std::size_t kHexLength = 2 * kSize;

        // The all-zero value.
        Hash256() = default;

        // `bytes` must be exactly kSize long.  Throws std::invalid_argument
        // for any other length.
        static Hash256 from_bytes(const std::vector<uint8_t>& bytes);

        // Parse 64 hex digits, upper or lower case.  Throws
        // std::invalid_argument for any other length or a non-hex character.
        static Hash256 from_hex(const std::string& hex);

        // Decode base64, in either the standard or the URL-safe alphabet, with
        // or without padding, to exactly kSize bytes.  Throws
        // std::invalid_argument for a length that is not kSize or a malformed
        // encoding.
        static Hash256 from_base64(const std::string& text);

        // Lowercase hex, kHexLength characters.
        std::string to_hex() const;

        // URL-safe base64 without padding, the form the wire protocol uses for
        // a hash.
        std::string to_base64() const;

        // The raw bytes, most significant first.
        const std::array<uint8_t, kSize>& bytes() const { return bytes_; }

        // Equality, and the bytewise order the sorted leaf encoding of 6.2
        // sorts entry ids by (which is also numeric order, since the bytes are
        // most significant first).
        bool operator==(const Hash256& other) const { return bytes_ == other.bytes_; }
        bool operator!=(const Hash256& other) const { return bytes_ != other.bytes_; }
        bool operator<(const Hash256& other) const { return bytes_ < other.bytes_; }

    private:
        std::array<uint8_t, kSize> bytes_{};
    };

    // One entry as a leaf digest commits to it (6.2): the entry id of 6.1 and
    // the stored copy's time register, which is the `issuedAt` of the greatest
    // stored copy of that id.  The sort the digest is defined over is by id
    // alone; the time does not affect the order.
    struct LeafEntry
    {
        Hash256 entry_id;
        uint64_t stored_issued_at = 0;
    };

    // The callsign key's signature over the plaintext award payload: 64 raw
    // bytes.  It is the fifth input of the entry id (6.1), and it is what makes
    // the id stable across re-encryption and sensitive to a changed award.
    using PayloadSignature = std::array<uint8_t, 64>;

    class HashTree
    {
    public:
        // Geometry (5.1, 5.2).  The depth is fixed for storage format version
        // 1: the tree has one leaf per 16-bit bucket, and 2^17 - 1 values in
        // all (levels 0 to 15 are interior nodes and level 16 is the leaves).
        static constexpr unsigned kDepth = 16;
        static constexpr uint32_t kBucketCount = 1u << kDepth;
        static constexpr uint32_t kValueCount = (1u << (kDepth + 1)) - 1;

        // The per-bucket metadata of 8.1: the in-memory mirror of the bucket
        // file that makes the baseline check of 8.3 and the damage test of 9.1
        // cheap.  It is not hashed, and it carries no entry data: the file is
        // the authority on which entries exist.  16 bytes, one row per bucket,
        // so 1 MiB for the whole table.
        struct BucketMeta
        {
            // The committed length of the bucket file, which is the baseline
            // the startup check compares the file against (8.2, 8.3).
            uint64_t byte_size = 0;
            // Entries the file holds, whether or not they are still effective
            // (6.2, 16.5).
            uint32_t entry_count = 0;
            // BucketFlag bits.
            uint32_t flags = 0;
        };

        // State the metadata row carries.  These are the bits this piece
        // defines; a later piece adds one here rather than inventing a second
        // field.
        enum BucketFlag : uint32_t
        {
            kBucketDirty = 1u << 0,     // appended or rewritten since the last checkpoint (8.2)
            kBucketTornTail = 1u << 1,  // an append was cut short and is repaired on the next one (9.4)
            kBucketDamaged = 1u << 2,   // the file disagrees with the table, so the bucket is damaged (8.3, 9.1)
        };

        // Open the store at `store_root`, creating the directory tree and
        // `meta.dqvn` if they do not exist (7), and return a tree whose node
        // table is the empty tree of 6.3: every interior value is the
        // empty-subtree hash for its level and every leaf is the empty-leaf
        // constant, so root() is Z[0].  Throws std::runtime_error when the
        // root cannot be created, when `meta.dqvn` cannot be read, or when it
        // names a format version or a tree depth this build does not
        // implement.
        //
        // The store's configuration (the per-bucket entry cap, the cache
        // budgets, the checkpoint cadence) is read by the pieces that use it;
        // T16b adds it to this signature when the first of them lands.  Taking
        // the writer lock of 19.1, checking free space against
        // node.storeMinFreeMiB (7.3) and loading the checkpoint and journal
        // (8.2) are likewise later pieces.
        static std::unique_ptr<HashTree> open(const std::string& store_root);

        // The root of the store, as given to open().
        const std::string& store_root() const { return store_root_; }

        // --- geometry ---

        // The 16-bit bucket id of a match hash: its first 16 bits, read most
        // significant bit first (5.1).  The path to a leaf is this value's
        // bits from the top.
        static uint16_t bucket_of(const Hash256& match_hash);

        // The position of the node at `level` that is an ancestor of
        // `match_hash`, in [0, 2^level): level 0 is the root, whose position is
        // always 0, and level kDepth is the bucket.  `level` must be at most
        // kDepth.  This is the index the sync compare phase walks (12.2) and
        // the identity a shard is expressed in (14.1).
        static uint32_t position_at_level(const Hash256& match_hash, unsigned level);

        // The position of node `pos` at `level` in the node table, the
        // level-order index of 8.1: 2^level - 1 + pos, so level 0's single node
        // is index 0 and the bucket `pos` of level kDepth is index
        // kBucketCount - 1 + pos.  `level` must be at most kDepth.
        static uint32_t value_index(unsigned level, uint32_t pos);

        // The bucket file's path relative to the store root: one hex nibble per
        // path component, most significant first, the fourth nibble naming the
        // file, so bucket 0xa12f is buckets/a/1/2/f.dqvn (7).  The path uses
        // the platform's separator.
        static std::filesystem::path bucket_relative_path(uint16_t bucket);

        // The absolute path of the bucket file for a store rooted at
        // `store_root`.
        static std::filesystem::path bucket_file_path(const std::string& store_root,
                                                      uint16_t bucket);

        // --- hashing (6) ---

        // The entry id of 6.1: SHA-256 over the domain string, the match hash,
        // the revision (big-endian), the callsign key fingerprint, the keypart
        // and the callsign signature over the plaintext award payload.  The
        // frame header, the mutable relay fields, `issuedAt` and the ciphertext
        // are deliberately not inputs, so a re-encrypted retransmission of the
        // same award is one entry and a changed award is not.
        static Hash256 entry_id(const Hash256& match_hash,
                                uint64_t revision,
                                const Hash256& key_fingerprint,
                                const Hash256& keypart,
                                const PayloadSignature& payload_signature);

        // The leaf digest of 6.2: SHA-256 over the domain string, the bucket,
        // the entry count (big-endian) and each (entry id, stored time) pair,
        // in ascending entry id order.  `entries` need not be sorted; the
        // digest is independent of the order they arrive in, which is what
        // makes two nodes holding the same set agree on it.
        //
        // Throws std::invalid_argument for an empty set, which is the
        // empty-leaf constant rather than a digest (6.3), and for a set that
        // names one entry id twice.  The second is a data error, not a
        // formality: the sort would not be total, so two nodes holding the
        // same duplicated id could encode two different digests for one bucket
        // and could never converge.
        static Hash256 leaf_digest(uint16_t bucket, const std::vector<LeafEntry>& entries);

        // The interior node of 6.4: SHA-256 over the domain string, the level
        // of the node itself as one byte, and the two child values.  `level`
        // must be below kDepth, since a node at kDepth is a leaf.
        static Hash256 node_hash(unsigned level, const Hash256& left, const Hash256& right);

        // The empty-leaf constant of 6.3: the value of a bucket with no
        // entries.  It is the same value wherever it appears, because an empty
        // bucket has no position to bind; a non-empty leaf binds its bucket id
        // (6.2), which is the asymmetry that keeps an empty leaf from being
        // presented at another bucket's position.
        const Hash256& empty_leaf() const;

        // Z[level] of 6.3: the value of an all-empty subtree rooted at a node
        // of `level`.  Level kDepth is empty_leaf() and level 0 is the root of
        // a completely empty tree.  `level` must be at most kDepth.
        //
        // The 17-entry table is built once, by the constructor, and held by the
        // store for as long as it is open, so a call is an array read.  Almost
        // every operation asks for one of these values: seeding a fresh store,
        // erasing the last entry of a bucket, and the default half of every
        // path walk that touches a sparse region.
        const Hash256& empty_subtree(unsigned level) const;

        // --- the in-memory node table (8.1) ---

        // The value at `level` and `pos`: an interior node below kDepth, or a
        // leaf digest at kDepth.  Throws std::out_of_range for a level above
        // kDepth or a position outside [0, 2^level).
        const Hash256& value(unsigned level, uint32_t pos) const;

        // The value of the whole tree: the node at level 0, which is Z[0] while
        // the store is empty.
        const Hash256& root() const { return values_[value_index(0, 0)]; }

        // Set the leaf digest of `bucket` and recompute the value of every
        // ancestor up to the root (16 node hashes, 10.1).  A bucket that has
        // become empty is set to empty_leaf(), which restores the empty tree's
        // value along that path.
        void set_leaf(uint16_t bucket, const Hash256& digest);

        // The metadata row of `bucket`, mutable so the piece that writes the
        // bucket file can keep the mirror current (8.1).
        const BucketMeta& bucket_meta(uint16_t bucket) const { return meta_[bucket]; }
        BucketMeta& bucket_meta(uint16_t bucket) { return meta_[bucket]; }

    private:
        explicit HashTree(const std::string& store_root);

        // Fill the table with the empty tree: every value at every level is
        // that level's empty-subtree hash.
        void seed_empty();

        std::string store_root_;
        // Z[0..kDepth], the empty-subtree table of 6.3, built by the
        // constructor and cached here for the life of the store.
        std::array<Hash256, kDepth + 1> empty_table_;
        std::vector<Hash256> values_;  // kValueCount values, level order (8.1)
        std::vector<BucketMeta> meta_; // kBucketCount rows (8.1)
    };
}

#endif // DQVN_HASHTREE_H
