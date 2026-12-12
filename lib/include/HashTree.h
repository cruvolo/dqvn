// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_HASHTREE_H
#define DQVN_HASHTREE_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace dqvn
{
    namespace config { class Config; }
    class Message;
    class PlatformFile;
    class QsoSubmissionPayload;

    // The QSO submission store: a fixed-depth sparse binary Merkle tree over
    // the top 16 bits of the match hash, specified by docs/hash-storage.md.
    // This file is storage format version 1; the section numbers in the
    // comments below are that document's, and every hash input they describe
    // is reproduced here exactly so the two cannot drift apart.
    //
    // The pieces of the milestone plan's T16 that are built:
    //
    // - T16a: the geometry, the node and leaf hashes, the entry id, the
    //   empty-subtree table, the in-memory node table with its per-bucket
    //   metadata, and the store's layout and `meta.dqvn`.
    // - T16b: the bucket files (7.1, 7.2) -- the header line, one line per
    //   entry, lookup, the insert paths of 9.3 to 9.5 with the merge rule of
    //   9.4, the torn-tail repair, the single-writer lock, and the full rescan
    //   of 8.3 that rebuilds the table from the files at open.
    // - T16c: the checkpoint and the journal (8.2) -- the byte layout of
    //   `nodes.dqvn` and of a journal record with its add, delete and update
    //   lists and its `committedBytes`, the commit that writes a batch's
    //   journal records after the bucket appends they describe, replay at open,
    //   the checkpoint order with its fsyncs, the torn-journal rules, the
    //   startup baseline check of 8.3 in both directions, and the diagnostics
    //   an operator command reads (17).  There is deliberately no fsync on the
    //   commit path (DQ3): the journal is a recovery record for this node's own
    //   crash, not a durability promise to the client, and a record lost to a
    //   power failure is repaired from a peer (12).
    // - T16d: compaction and `erase()` (9.6, 16.5) -- the rewrite of one bucket
    //   file to a temp file and a rename over the original with a fresh seal,
    //   the leaf invariance check a compaction rests on, the trigger that
    //   selects the buckets to compact, the removal list the journal carries,
    //   and the deletion of a bucket whose last entry went away.  The policy
    //   that decides *what* to erase -- eviction certificates, disqualifications
    //   and retention -- is M8/M14 and is not here: M5 ships the primitive, and
    //   nothing in M5 calls it.
    // - T16e: the sync read paths (9, 12.2, 13) -- the range read a fetch
    //   streams from, in the fetch order of 13 (buckets ascending, and within a
    //   bucket by entry id ascending), the per-bucket rows the summary mode of
    //   16.4 reports, the non-empty child values the compare phase descends by,
    //   and the default-value test those rest on.  The receive side is
    //   deliberately not a second path: a fetched entry goes through
    //   insert_or_append(), which merges by the entry id and the time register
    //   exactly as a submission does (9.5, 13.2).  The protocol half of a sync
    //   session -- the messages, the span, the cursor and the budgets -- is the
    //   node's work (T32/T33); these reads state what the store holds in the
    //   shape that half consumes.
    //
    // Still to come: shard movement (T16f, Release 2.0), the sync messages and
    // their driver (T32/T33), and the control channel and operator commands
    // (T17, T42).  The bucket index cache of 10.3 is not built either: an
    // operation reads the bucket file it touches, which is the cold path of 9.1
    // and correct at the sizes section 18 predicts.  `node.bucketIndexCacheMiB`
    // is validated and reserved, because 10.3 makes building the cache a
    // measurement of a real workload rather than an assumption of this milestone
    // (gh issue #39), and the read paths here -- a sequential bucket range
    // rather than a lookup by match hash -- are not the ones a cache of
    // per-match-hash offsets would speed up.
    //
    // Threading (19.1): every function is called from the single store mutator
    // that owns the table and the bucket files, so none of them takes a lock
    // the caller does not already hold.  The store takes the process-wide
    // `writer.lock` for as long as it is open, which is what makes "one
    // mutator" true across processes as well as threads.
    //
    // Failure is reported by throwing.  std::invalid_argument means the caller
    // passed something structurally impossible (a value that is not 32 bytes,
    // a leaf digest of an empty or duplicated entry set, a level past the
    // depth, a frame whose payload does not decode, an entry whose signed core
    // cannot supply the time register a leaf digest needs), std::out_of_range
    // means a level or position outside the table; std::runtime_error means the
    // store cannot be opened, another process holds it, or what is on disk is not a
    // store this version can read; and ProtocolException(ERR_BUCKET_FULL) is a
    // refusal the protocol names (11, 13.3).  Nothing here throws on a
    // well-formed request: a duplicate submission, a bucket that is full during
    // a batch, and an entry for another shard are outcomes, not exceptions.
    //
    // The store logs through dqvn::Log as it works, and the levels are a
    // contract:
    //
    // - info: the store's lifecycle, the facts an operator reads once.  A store
    //   opened, a metadata file created.
    // - debug: one line per operation, bucketed file and record classification:
    //   the layout and metadata read back, the config the store took, what a
    //   lookup found (or did not), what a batch contained and what each entry
    //   became, each bucket file as it is read and written (its lengths, entry
    //   count and seal), each metadata update, each leaf set and the root it
    //   produced, each journal batch as it is committed, each journal record as
    //   it is replayed, each checkpoint as it is taken (its epoch, its bytes,
    //   the buckets it flushed), each compaction and erasure (the bucket it
    //   rewrote or deleted, what it removed, the seal and length the file ended
    //   at), each bucket the compaction trigger selects or passes over, each
    //   sync read (the range a fetch walks and what it streamed, the summary it
    //   built, the node a compare asked about, where a page stopped and the
    //   entry id it stopped on).  This is the level to raise to trace a
    //   submission or a lookup through the store, a deletion, a sync session, or
    //   a restart.
    // - trace: the per-record detail a debug line summarizes: one line per
    //   entry classified, per line appended, per entry a range read streams and
    //   per bucket file it opens, per row a summary reports, per child a compare
    //   reports, per table level seeded, per bucket the baseline check left
    //   alone, the checkpoint decision it was not time to take, and why a bucket
    //   failed to be a compaction candidate, under both triggers or with no dead
    //   bytes left.
    // - warn: something repaired or ignored (a bucket tail or a journal tail
    //   cut back, a bucket rebuilt from its file at open, a stray file in the
    //   bucket tree or in tmp/, an entry refused at the per-bucket cap, and a
    //   damaged bucket the compaction trigger passed over).
    // - error: a bucket whose file cannot be read as a bucket file, a bucket
    //   whose file is missing while the table says it held entries, a bucket
    //   whose file disagrees with the table when something is about to rewrite
    //   it, a bucket whose entries do not hash to its leaf, and a checkpoint or
    //   journal that had to be discarded and rebuilt.
    //
    // A record below the configured minimum severity is discarded without being
    // formatted (Log.h), so a debug line on a hot path costs a comparison when
    // debug logging is off.  The pure hashing functions of section 6 log
    // nothing, and neither does the default test is_empty_subtree_value(),
    // which a compare asks once per descendant: those run per hash or per child
    // and have no state to report.  The functions that do report are the ones
    // that read a file, change a bucket or walk a range, and each names the
    // bucket, the entry ids and the counts involved.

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

    // One stored entry: the line of 7.2 plus the identity fields the entry id
    // is computed over (6.1).  A caller builds one with from_submission() from
    // a frame it has received, or gets one back from lookup() or a sync fetch,
    // which parse a stored line with from_line().
    //
    // The line is the authority on what is stored; every field here is either
    // read from it or derived from it, never a second authority for the same
    // fact (7.2).
    struct Entry
    {
        // The identity fields of 6.1: the five inputs of the entry id, the
        // first of which is also the bucket key.
        Hash256 match_hash;
        uint64_t revision = 0;
        Hash256 key_fingerprint;
        Hash256 keypart;
        PayloadSignature signature{};

        // This node's receipt time, the one local fact a line carries (7.2).
        // The store sets it when it stores the entry, and a value a caller put
        // here is ignored; on an update the stored copy's value is kept,
        // because it is when this node first held that id.
        uint64_t submitted = 0;

        // The invariant, signed core of the frame: `msgId`, `msgType`, `src`,
        // `dest`, `issuedAt`, `expiresAt` when present, `nonce`, `payload` and
        // `signature`, with the mutable relay fields stripped.  It is kept as
        // the frame's own JSON so the signature can be re-verified from the
        // stored line.
        nlohmann::json signed_core;

        // The entry id of 6.1, derived from the identity fields above by
        // from_line() and from_submission().
        Hash256 entry_id;

        // The stored copy's time register: `issuedAt` from the signed core,
        // which the leaf digest commits to (6.2).  Throws std::invalid_argument
        // when the signed core has no usable `issuedAt`.
        uint64_t stored_issued_at() const;

        // The stored line of 7.2, terminated by a LF: the match hash as hex
        // first, this node's receipt time, and the signed core.
        std::string to_line() const;

        // Parse a stored line (7.2) back into an entry, recomputing the entry
        // id from the base64 payload inside the signed core (6.1).  Throws
        // std::invalid_argument for anything that is not a well-formed entry
        // line: a missing or mistyped field, a hash that does not decode to 32
        // bytes, a signed core with no non-negative integer `issuedAt` (the time
        // register the leaf digest commits to, 6.2), or a payload whose identity
        // fields do not.
        static Entry from_line(const nlohmann::json& line);

        // Build the entry for a frame this node has received: `frame` supplies
        // the signed core and `payload` the identity fields.  Intended for the
        // submission handler, which has already validated the payload
        // structurally (T18); a payload field that does not decode throws
        // std::invalid_argument rather than storing an entry whose id would
        // differ from every other node's.
        static Entry from_submission(const Message& frame,
                                     const QsoSubmissionPayload& payload);
    };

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
        // `meta.dqvn` if they do not exist (7), and return a store whose node
        // table describes what the bucket files hold.  The sequence is the one
        // 8.2 and 8.3 fix: load `nodes.dqvn` if it is there and readable,
        // replay the journal records newer than its epoch, then reconcile the
        // table with the bucket files -- reading only the ones whose committed
        // length disagrees with the table.  With no checkpoint to read, or one
        // that cannot be read, the journal has nothing to attach to and the
        // table has to be rebuilt from every bucket file (the full rescan of
        // 8.3, which is the fallback rather than the rule); the rebuilt table is
        // then checkpointed so the next start does not repeat the scan.  A
        // bucket that is rebuilt or replayed from a file is marked dirty, so the
        // checkpoint that next names it fsyncs it first.  A bucket whose file
        // cannot be read or parsed is marked damaged and counted; nothing is
        // repaired or rewritten by an open beyond the checkpoint and the journal
        // truncation above.  Throws std::runtime_error when the root cannot be
        // created, `meta.dqvn` cannot be read or names a format this build does
        // not implement, another process holds `writer.lock` (19.1), or a file
        // of the store cannot be read or written.
        //
        // The store takes the single-writer lock for as long as it is open and
        // keeps it until it is destroyed; releasing it while the node is
        // quiesced for an export is the control channel's work (22.1, T17), and
        // `cfg` supplies the settings the store reads: `node.maxEntriesPerBucket`
        // (11), `node.checkpointJournalMiB` and `node.checkpointIntervalSec`
        // (8.2, DQ18).
        static std::unique_ptr<HashTree> open(const std::string& store_root,
                                              const config::Config& cfg);

        // The store is created by open() and destroyed by whoever holds it: the
        // destructor closes the bucket handles and releases `writer.lock`.  Not
        // copyable, because it owns the table and the lock (19.1).
        ~HashTree();
        HashTree(const HashTree&) = delete;
        HashTree& operator=(const HashTree&) = delete;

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

        // What one call to insert(), append() or insert_or_append() did with an
        // entry, and the reason it did nothing when it did nothing.
        struct InsertOutcome
        {
            enum Kind
            {
                kNewHash,       // the bucket held no entry for this match hash (9.3)
                kAppendedHash,  // it held one, and this is another entry (9.4)
                kUpdated,       // the same entry id was stored with an older time register
                kDuplicate,     // the same entry id is stored with an equal or greater time
                kRejected,      // refused without an exception: a full bucket, another shard
            };

            Kind kind = kRejected;

            // For kDuplicate, the stored entry that was already there: the ack path
            // of DQ2 gives the client back what the node holds (9.4 step 2).
            std::vector<Entry> duplicates;
        };

        // The answer to lookup() (9.1).
        struct LookupResult
        {
            // True when at least one effective entry has the match hash.
            bool found = false;
            // True when the bucket file could not be trusted: its committed length
            // disagrees with the table, its header is not a header, a line in it
            // is not an entry line, or the file is missing while the table says
            // it held entries.  The caller logs it and asks for a sync repair;
            // the entries below are then empty (8.3, 9.1).
            bool damaged_bucket = false;
            // Every effective entry with the match hash, in the order the bucket
            // file holds them, which is local arrival order and differs between
            // nodes; a caller that needs an order sorts by entry id (9.1).
            std::vector<Entry> entries;
        };

        // --- looking up and storing entries (9.1 to 9.5) ---

        // Every effective entry whose match hash is `match_hash`, from the one
        // bucket that hash names.  A bucket file that is absent, or present
        // with no usable lines, is `not_found` rather than an error: an empty
        // bucket and a missing file are the same statement (6.3, 9.1).  A file
        // whose committed length disagrees with the table, whose lines do not
        // hash to the leaf the table holds, or that is missing while the table
        // says the bucket held entries, is `damaged_bucket`.
        //
        // Logs the bucket it read and what it found at debug, and the damage at
        // error.
        LookupResult lookup(const Hash256& match_hash) const;

        // Whether any effective entry has this match hash.  The same bucket and
        // the same filter as lookup(), answered without building the result.
        // The answer is about *this node's* store and says nothing about a
        // peer's (9.2).  It reads the bucket as lookup() does and logs the same
        // way, naming itself as `contains`.
        bool contains(const Hash256& match_hash) const;

        // Store `entry`, which must not already have its match hash in the
        // bucket (9.3), or which must (9.4); both do the same work and report
        // what they found, so a caller that guesses wrong gets the truth rather
        // than a silent difference.  `outcome` reports what happened.  Throws
        // ProtocolException(ERR_BUCKET_FULL) when the bucket is at
        // node.maxEntriesPerBucket (11), and std::invalid_argument when the
        // entry is one the store cannot hash (see insert_batch below).
        void insert(const Entry& entry, InsertOutcome& outcome);
        void append(const Entry& entry, InsertOutcome& outcome);

        // Store `entry`, reporting whether its match hash was new (9.5).  This
        // is the call the submission handler makes: it does not need to know.
        // Throws std::invalid_argument, before anything is written, when the
        // entry's signed core cannot supply the time register the leaf digest
        // commits to (6.2): the entry could not be hashed into the leaf, so it
        // is refused rather than stored and then found unhashable.
        void insert_or_append(const Entry& entry, InsertOutcome& outcome);

        // Store a batch, one outcome per entry in the order given (9.5).  The
        // entries are grouped by bucket so each file is opened, read and
        // written once, and an entry that repeats one earlier in the same batch
        // is a duplicate of it.  An entry the store refuses without an error
        // (a full bucket, another shard) is kRejected in its own outcome and
        // does not stop the rest of the batch.
        //
        // 9.5's first phase is also where the batch is validated, and the one
        // rule the store itself depends on is the entry's time register: the
        // leaf digest commits to (entry id, stored issuedAt) (6.2), so an entry
        // whose signed core cannot supply a non-negative integer `issuedAt`
        // cannot be stored.  Such a batch is refused with std::invalid_argument
        // naming the entry and nothing at all is written, which is what keeps a
        // bucket from being appended to and then found unhashable partway
        // through the commit.
        void insert_batch(const std::vector<Entry>& entries,
                          std::vector<InsertOutcome>& outcomes);

        // --- the sync read paths (9, 12.2, 13, T16e) ---
        //
        // What the store states about itself to answer a sync session: the
        // child values a compare descends by, the per-bucket rows a summary
        // reports, and the range read a fetch streams from.  The session itself
        // -- the messages of 13, the span, the cursor and the budgets of 12.2 --
        // belongs to the node (T32/T33); these functions are the reads it makes
        // of one side's tree.  The receive side is not here: a fetched entry is
        // handed to insert_or_append(), which merges by the entry id and the
        // time register exactly as a submission does (9.5, 13.2).

        // One bucket's row of a sync summary (13.2's `summaries`, 16.4): the
        // entries the bucket file holds and the leaf digest the node table holds
        // for it.
        struct BucketSummary
        {
            uint16_t bucket = 0;

            // Entries the file holds, whether or not they are still effective:
            // the bucket metadata's `entry_count` (8.1).  In M5 every stored
            // entry is effective, so this is also the count the leaf below
            // covers; the two differ only once eviction exists, when a line
            // stays in the file until the next compaction (6.2, 16.4).
            uint64_t count = 0;

            // The leaf digest at kDepth: over the bucket's effective entries
            // (6.2), which is the value the compare phase and the root are built
            // from.
            Hash256 leaf_digest;
        };

        // One descendant of a node in the compare phase (12.2, 13.1's
        // `children` and 13.2's `childHashes`): the index of the subtree under
        // the node, in [0, 2^span), and the value the table holds for it.
        struct ChildValue
        {
            // The position of the descendant within the node, so the descendant
            // is the node at level `level + span` and position
            // `pos * 2^span + index`.  Sixteen bits is exactly the width of the
            // index at the deepest span the tree has, and it is the width the
            // wire carries one in (`SyncChildHash::index`).
            uint16_t index = 0;
            Hash256 value;
        };

        // Append a row for each non-empty bucket of `bucket_start..bucket_end`
        // inclusive, in ascending bucket order (16.4).  Built from the node
        // table and the bucket metadata alone: it reads no bucket file, so it is
        // cheap enough to answer a range of a few hundred buckets, and it is the
        // node's statement about its own tree rather than about what is on disk.
        // A bucket whose file is damaged still has the row the table gives it;
        // that its lines cannot be served shows on the fetch path instead (8.3).
        //
        // An empty bucket is not reported at all, which is a complete statement
        // because the tree commits to emptiness: the absence of a row is the
        // empty-leaf value of 6.3.
        //
        // Throws std::invalid_argument when `bucket_start` is past
        // `bucket_end`.
        void summaries(uint16_t bucket_start,
                       uint16_t bucket_end,
                       std::vector<BucketSummary>& out) const;

        // Stream the stored entries of the buckets `bucket_start..bucket_end`
        // inclusive to `visitor`, one call per entry, in the fetch order of 13:
        // buckets ascending, and within a bucket by entry id ascending.  That
        // order is what a fetch cursor rests on -- it is a total order over the
        // entries two nodes agree on, so a page boundary resumed from the last
        // entry id neither repeats nor skips a record -- and it is deliberately
        // not the file's order, which is arrival order and differs between
        // nodes (9.1).
        //
        // `visitor` returns false to stop the walk, which is how a responder
        // stops at its record or byte budget and leaves a cursor (12.2 Phase C).
        // It receives a const reference to an entry the store holds only for the
        // call, and it is copied into the std::function the call takes, so what
        // it records has to live outside it: a functor pointing at the caller's
        // state, or a lambda that captures by reference.
        //
        // A bucket with no file is the empty bucket and contributes no call
        // (6.3).  A bucket whose file is damaged -- one that cannot be read, one
        // whose file is missing while the table says it held entries, or one
        // whose lines disagree with the table -- is skipped with an error rather
        // than failing the walk or serving lines the table does not describe:
        // one damaged bucket must not stop the sync of the thousands of records
        // around it, and its repair is a sync in the other direction (8.3, 9.1).
        //
        // In M5 every stored entry is effective, so every line of a healthy
        // bucket is streamed.  The eviction cutoff of 16.2 and the
        // disqualification set of 16.3 belong right here once they exist,
        // because a fetch may send only effective entries (6.2, 16.4).
        //
        // Throws std::invalid_argument when `bucket_start` is past
        // `bucket_end`.
        void lookup_range(uint16_t bucket_start,
                          uint16_t bucket_end,
                          const std::function<bool(const Entry&)>& visitor) const;

        // Append the non-empty descendants `span` levels below the node at
        // (`level`, `pos`), in ascending index order (12.2's compare phase).  A
        // descendant is the node at level `level + span` and position
        // `pos * 2^span + index`, so a `span` of 0 reports the node itself as
        // index 0 and a `span` of `kDepth - level` reaches the leaves.  Each
        // entry appended is one child reference of the wire protocol: a
        // requester's `children` list is the indexes, and a responder's
        // `childHashes` rows are the indexes and values it holds for the ones
        // the requester does not.
        //
        // A descendant whose value is the empty-subtree value of its level is
        // not reported: an empty subtree is represented by a value rather than
        // by an absence (6.3), so what a caller gets is its non-empty set, and
        // the two sides of a compare exchange sets of indexes and read an index
        // that neither lists as the empty subtree they share.
        //
        // Throws std::out_of_range for a `level` past kDepth or a `pos` outside
        // [0, 2^level), and std::invalid_argument for a `span` that reaches past
        // the leaves.
        void child_values(unsigned level,
                          uint32_t pos,
                          unsigned span,
                          std::vector<ChildValue>& out) const;

        // Whether `value` is the all-empty subtree value for a node at `level`
        // (6.3): the value the table holds for a subtree that holds no records,
        // which is what a compare reads as "nothing here" rather than as an
        // absence.  This is the "deciding whether a node value is the default"
        // use of the Z table, and it is level-bound: the default at one level is
        // not the default at another.
        //
        // Throws std::invalid_argument for a level past kDepth.
        bool is_empty_subtree_value(unsigned level, const Hash256& value) const;

        // Why an entry was erased.  The store acts on none of these -- it is the
        // policy layer's answer (M8/M14), logged here so an operator can see
        // which authority removed a record (9.6, 16.1).
        enum class EvictReason
        {
            kAge,           // the applied eviction cutoff passed it (16.2)
            kDisqualified,  // a signed disqualification covered it (16.3)
            kLocalPolicy,   // the operator or disk pressure (16.1, 16.6)
            kShardMove,     // the bucket belongs to another shard now (14, 15)
        };

        // --- compaction and erasure (9.6, 16.5, T16d) ---

        // Remove entries and reclaim the space their lines hold, by rewriting
        // the one bucket they are in: the survivors go to a temp file, which is
        // synced and renamed over the bucket, the header line is rewritten with
        // the new count, digest and seal, and the removal is journaled (9.6).
        //
        // With `entry_ids` null every entry whose match hash is `match_hash` is
        // removed; otherwise the named entry ids are.  An id names its match
        // hash (6.1), so the ids are looked up in `match_hash`'s bucket.
        //
        // A bucket whose last entry goes away has its file deleted rather than
        // left as a header-only file, and its leaf becomes the empty-leaf
        // constant.  An erase that removes nothing is a no-op: nothing is
        // rewritten, no journal record is staged, and the epoch does not move.
        //
        // Throws std::runtime_error when the bucket is damaged or its file
        // disagrees with the table, because what is stored there cannot be read
        // and so cannot be rewritten (8.3).  `reason` is a policy layer's name
        // for the removal and is logged, never acted on here: the store excludes
        // an entry from a leaf only when the caller has already removed it.
        void erase(const Hash256& match_hash,
                   const std::vector<Hash256>* entry_ids,
                   EvictReason reason);

        // Rewrite bucket files to reclaim their dead bytes (16.5): the bytes a
        // crash left past the last line in M5, and in M8/M14 also the lines of
        // entries an eviction removed.  The leaf does not change -- it already
        // covers only the effective entries (6.2) -- and a compaction that
        // recomputes a different digest refuses to rename and throws instead,
        // because that means the filter that decides which entries are effective
        // is wrong.
        //
        // With a list, exactly those buckets are compacted; a named bucket that
        // has nothing dead is left alone, which is the M5 common case (the next
        // append cuts a torn tail back anyway).  With an empty list every bucket
        // the trigger of 16.5 selects is compacted: one whose dead bytes are
        // past node.compactionThreshold percent of the file, or whose file is
        // past node.maxBucketBytes.  Nothing calls this on a schedule: in M5
        // compaction runs when an operator, the control channel (22.1) or a test
        // asks for it, and the periodic pass arrives with the eviction policy
        // that gives it something to reclaim (M8/M14).
        //
        // Throws std::runtime_error for a named bucket that is damaged or that
        // disagrees with the table, and for a leaf the rewrite does not
        // reproduce.  A bucket the trigger selects that is damaged is skipped
        // with a warning rather than aborting the pass, because a sync repairs
        // it and an operator's `store-compact` should not stop at the first one.
        void compact(const std::vector<uint16_t>& buckets = {});

        // --- committing, checkpointing and replaying (8.2, T16c) ---

        // Write the journal batch the changes so far have staged and then
        // evaluate the checkpoint cadence.  Every operation that changes a
        // bucket file is written and then its journal record is staged, so a
        // caller that has just stored entries finds the journal correct on
        // return; the method is public so that the ordering rule of 8.2 -- the
        // journal batch is written after the bucket appends it describes -- has
        // one place that performs the write.  A call may therefore take a
        // checkpoint, when the journal has reached node.checkpointJournalMiB or
        // node.checkpointIntervalSec has passed since the last one.
        void flush();

        // Commit the table to `nodes.dqvn` and truncate the journal (8.2).
        // With `force` false this writes a checkpoint only when there is
        // something to record -- a staged batch, a journal with records in it,
        // or a bucket marked dirty -- because an empty one is a 2 MiB write for
        // nothing.  With `force` true it writes one whether or not anything
        // changed.  The order is the one 8.2 fixes, and the fsyncs in it are
        // why this is not on the commit path: fsync every dirty bucket file,
        // write and fsync `tmp/nodes.tmp`, rename it over `nodes.dqvn`, fsync
        // the store directory, then truncate the journal.  Throws
        // std::runtime_error when the table does not satisfy the tree's own
        // invariant 2 of 8.4 (an implementation fault, and one a checkpoint
        // must not record) or when a file cannot be written.
        void checkpoint(bool force = false);

        // The epoch of the table (8.2): the counter the last committed batch
        // gave it, which a checkpoint records and the next start skips records
        // at or below.  Diagnostic.
        uint64_t epoch() const { return epoch_; }

        // The journal's length in bytes: what a restart would replay before the
        // baseline check.  Zero after a checkpoint, and grown by each committed
        // batch; the checkpoint cadence is expressed in it.
        uint64_t journal_bytes() const { return journal_bytes_; }

        // What an operator command reports about the store (17, T27's
        // diagnostics).  It is built from the metadata array and never reads a
        // bucket file, so it is cheap; `records` counts entries, which is three
        // times the one-sided submission count (section 4 of the document).
        struct TreeStats
        {
            uint64_t records = 0;
            uint64_t buckets_with_records = 0;
            uint64_t bytes = 0;                 // the total of the bucket files' committed lengths
            uint32_t max_bucket_entries = 0;
            uint32_t max_bucket_bytes = 0;
            uint32_t repaired_tails = 0;        // bucket tails cut back before an append (9.4)
            uint32_t damaged_buckets = 0;
            uint32_t repaired_journals = 0;     // journal tails cut back or journals discarded (8.2)
            uint64_t epoch = 0;
        };
        TreeStats stats() const;

    private:
        explicit HashTree(const std::string& store_root);

        // Read a bucket file into memory: its header, its entries, and the two
        // lengths the baseline check needs (the committed length through the
        // last LF, and the file's length as found, which is larger when an
        // append was cut short).  A bucket that is absent is not an error; a
        // bucket whose file cannot be parsed comes back marked damaged, with
        // `why_damaged` naming what was wrong.  Logs what it read at debug.
        struct BucketFile
        {
            bool exists = false;        // a file is there
            bool damaged = false;       // it is not a bucket file this version can read
            std::string why_damaged;    // the detail for the log and the caller
            uint64_t usable_bytes = 0;  // committed length: through the last LF
            uint64_t raw_bytes = 0;     // the length as found; larger is a torn tail
            uint64_t seal = 0;          // the header's seal (7.1)
            std::vector<Entry> entries; // in file order, which is arrival order
        };
        BucketFile read_bucket(uint16_t bucket) const;

        // The shared body of lookup() and contains(): the one bucket the match
        // hash names, the baseline and leaf checks of 9.1, and the entries,
        // collected only when `collect` is set so that a caller which wants
        // only the answer does not copy what it does not look at.  `operation`
        // names the caller in the log.
        LookupResult scan(const Hash256& match_hash,
                          const char* operation,
                          bool collect) const;

        // The reason a bucket file is not the file the node table describes, or
        // an empty string when it is (8.3, 8.4 invariant 1, 9.1).  The cases,
        // in the order they are checked:
        //
        // - the file cannot be read as a bucket file at all (`file.damaged`);
        // - the file is gone while the table says the bucket held entries,
        //   which is damage rather than an empty bucket, because the missing
        //   file's leaf is not the empty-leaf constant;
        // - the committed length differs from the table's baseline in either
        //   direction (a longer file is an append whose journal record never
        //   landed, a shorter one a compaction whose record never landed);
        // - the lines the file holds do not hash to the leaf the table holds,
        //   which is the one disagreement the length check cannot see.
        //
        // The one body every read path uses, so a lookup and a range read can
        // never disagree about whether a bucket is trustworthy.  It reads no
        // file: `file` has already been read by the caller.  The caller logs the
        // result at error and reports the bucket as damaged, or skips it.
        std::string bucket_disagreement(uint16_t bucket, const BucketFile& file) const;

        // Record what a bucket file now holds and recompute its leaf: the
        // committed length, the entries in file order, and the flag bits to
        // set.  The leaf digest covers the (entry id, stored time) pairs of
        // every entry (6.2), or is the empty-leaf constant when there are none.
        void set_bucket_state(uint16_t bucket,
                              uint64_t committed_bytes,
                              const std::vector<Entry>& entries,
                              uint32_t flags);

        // Whether the store can hash `entry` into a leaf at all: the digest
        // commits to the entry's time register (6.2), and the rule for a usable
        // one lives in Entry::stored_issued_at().  The insert paths ask this
        // before they write anything, because an entry that fails it would
        // otherwise throw from the middle of a leaf computation -- or, on an
        // append, from after the line it describes was already on disk (9.4
        // step 1, 9.5's first phase).  An entry read back from a line or built
        // from a frame always passes, so this only ever refuses a caller-composed
        // Entry; the caller names what it was doing in its own exception.
        static bool is_storable(const Entry& entry);

        // The bucket file's header line (7.1), carrying the count and leaf of
        // the entries the file is being written with and a fresh seal.
        static std::string header_line(uint16_t bucket,
                                       uint32_t entry_count,
                                       const Hash256& leaf,
                                       uint64_t seal);

        // Store the entries at `indices` of `entries` in one bucket: read the
        // file, classify each entry against what is stored, write the result,
        // and update the leaf and metadata.  Outcomes are recorded at the
        // caller's index for each entry.
        void apply_bucket(uint16_t bucket,
                          const std::vector<std::size_t>& indices,
                          const std::vector<Entry>& entries,
                          std::vector<InsertOutcome>& outcomes);

        // --- compaction and erasure (9.6, 16.5, T16d) ---

        // Write one bucket file from `survivors`, or delete it when they are
        // empty, and commit the change: the new committed length, entry count,
        // leaf and flags go into the table row, and one journal record carries
        // the new length, the new seal and the removed ids (8.2, 9.6).  The
        // rewrite is the one maintenance operation that syncs -- the temp file
        // is fsynced before the rename and the bucket's directory after it, so
        // the removal does not depend on the next checkpoint (9.6, 16.5).
        // `expected_bytes` is the length the caller read the file at, checked
        // just before the rewrite so a file that changed under the reader is
        // refused rather than silently overwritten.
        void rewrite_bucket(uint16_t bucket,
                            const std::vector<Entry>& survivors,
                            const std::vector<Hash256>& removed,
                            uint64_t expected_bytes);

        // The buckets the trigger of 16.5 selects when compact() is called
        // without a list: one whose dead bytes are past
        // node.compactionThreshold percent of its file, or whose file is past
        // node.maxBucketBytes.  In M5 the only dead bytes are the fragment a
        // crash left past the last line, which is what the torn-tail flag
        // records, so only a bucket carrying that flag is examined and the
        // size rule can only add a bucket that is already a candidate.  A
        // damaged bucket is never a candidate: it is repaired from a peer, not
        // rewritten.
        std::vector<uint16_t> compaction_candidates() const;

        // Compact one bucket: read its file, keep every effective entry, verify
        // that their digest is the leaf the table already holds, and rewrite.
        // A bucket with nothing dead is left as it is, which is the common case
        // in M5.
        void compact_bucket(uint16_t bucket);

        // Check invariants 1 and 4 of 8.4 for one bucket before its file is
        // rewritten: the digest of the effective entries the file holds is the
        // leaf the table names, and no entry id appears twice.  A mismatch means
        // the file is not the file the table describes -- damage, or an
        // implementation fault in the filter that decides which entries are
        // effective -- and either way nothing may be written over it.  `operation`
        // names the caller in the log.  Throws std::runtime_error.
        //
        // In M5 the caller passes every line the file holds, because every stored
        // entry is effective: there is no cutoff and no disqualification.  Those
        // are M8/M14, and the caller passes the effective subset once they exist,
        // which is the set the leaf digest of 6.2 covers.
        void verify_effective_leaf(uint16_t bucket,
                                   const std::vector<Entry>& entries,
                                   const char* operation) const;

        // Fill the table with the empty tree: every value at every level is
        // that level's empty-subtree hash.
        void seed_empty();

        // --- the checkpoint and the journal (8.2) ---

        // Visit every bucket file under `buckets/` and reconcile the table with
        // it (8.3).  With `read_all` set -- a table with no checkpoint it could
        // load -- every file is read and the table is rebuilt from its lines.
        // Without it, a file whose committed length still equals the table's
        // baseline is left unread, and one whose length differs in either
        // direction is rebuilt from the file, which is the authority: a longer
        // file is an append whose journal record never landed, and a shorter
        // one is a compaction whose journal record never landed.  A bucket
        // whose file is missing while the table says it held entries is marked
        // damaged and left for a sync repair.  Returns the number of buckets it
        // rebuilt, which is what tells open() that the checkpoint it loaded no
        // longer describes the table.
        uint64_t reconcile_bucket_files(bool read_all);

        // Read `nodes.dqvn` into the table.  Returns false when there is none
        // or it is not a checkpoint this build can read (a bad magic, a version
        // or depth this build does not implement, a length that does not
        // describe its rows, or a CRC32C that does not check out); the caller
        // then rebuilds from the bucket files, which is the fallback of 8.3
        // rather than a failure.  Logs what it found.
        bool load_checkpoint();

        // Replay `journal.dqvn` onto the table a checkpoint loaded, skipping
        // records at or below `checkpoint_epoch` (a crash between the
        // checkpoint's rename and its truncation leaves those, 19.2).  A torn
        // final record is cut back with a warning; a record that is bad but not
        // final makes the journal untrustworthy, so the journal is discarded
        // and the bucket files are then the only record (8.3).  Returns false
        // in that case, and true when the table stands.
        bool replay_journal(uint64_t checkpoint_epoch);

        // Stage one journal record for a bucket a commit just changed: the
        // epoch the batch takes, the bucket, the entry count and committed
        // length the file now has, the seal a rewrite gave it, its new leaf
        // digest, and the entry ids added and whose stored copy was replaced.
        // `removed` is empty in this piece: nothing deletes an entry until
        // compaction and erase() (T16d), and the field is in the record format
        // because a compaction record carries it (8.2).
        void stage_journal_record(uint16_t bucket,
                                  uint64_t entry_count,
                                  uint64_t committed_bytes,
                                  uint64_t seal,
                                  const Hash256& leaf,
                                  const std::vector<Hash256>& removed,
                                  const std::vector<Hash256>& added,
                                  const std::vector<Hash256>& updated);

        // Take a checkpoint when the journal has reached the configured byte
        // threshold or the configured interval has passed since the last one
        // (8.2).  Called from flush(), so the cadence is a function of what has
        // been committed rather than of a timer thread.
        void checkpoint_if_due();

        // The body of checkpoint(): the table's serialized form, the fsyncs and
        // the rename of 8.2, and the journal truncation.  Never called without
        // first checking that the table is consistent with its own leaves.
        void write_checkpoint();

        // `nodes.dqvn` as the bytes of 8.2: the magic, the format version, the
        // depth, the epoch, the interior node values in level order, one row
        // per non-empty bucket in ascending bucket order, and a CRC32C over
        // every byte before it.
        std::string checkpoint_bytes() const;

        // Check the tree's own invariant 2 of 8.4: every interior node equals
        // node_hash of its children.  Checked before a checkpoint names the
        // table, because a table that does not satisfy it is a fault in the
        // store rather than in what is on disk, and writing it would carry the
        // fault into the next start.  Throws std::runtime_error naming the
        // level and position that disagrees.
        void verify_interior_nodes() const;

        // Recompute every interior node from the leaves, bottom up.  Called
        // after a journal replay changed leaf values, which is the one path
        // that sets a leaf without walking the path above it.
        void recompute_interior_nodes();

        // fsync every bucket file marked kBucketDirty, before a checkpoint
        // names the lines in it (8.2).  A dirty bucket whose file is gone is
        // reported and skipped rather than created empty.
        void sync_dirty_buckets();

        // Whether any bucket is marked kBucketDirty.
        bool has_dirty_bucket() const;

        // Set the journal to empty and forget the staged batch, which a
        // checkpoint has just superseded: it already names every bucket the
        // batch wrote, and has fsynced it.
        void truncate_journal();

        // Delete the files a crashed checkpoint or compaction left in `tmp/`,
        // with a warning each (7).  Called from open() once the writer lock is
        // held, so nothing else can be using them.
        void remove_stray_temp_files();

        std::string store_root_;
        // Z[0..kDepth], the empty-subtree table of 6.3, built by the
        // constructor and cached here for the life of the store.
        std::array<Hash256, kDepth + 1> empty_table_;
        std::vector<Hash256> values_;  // kValueCount values, level order (8.1)
        std::vector<BucketMeta> meta_; // kBucketCount rows (8.1)

        // The single-writer lock of 19.1, held from open() until the store is
        // destroyed, so a second process fails to open the store rather than
        // writing to it.
        std::unique_ptr<PlatformFile> writer_lock_;

        // The journal (8.2), open for the life of the store: one handle that
        // appends the committed batches, truncates at a checkpoint and is read
        // back at a start.
        std::unique_ptr<PlatformFile> journal_;

        // A committed batch's journal records, as the bytes flush() writes in
        // one append, and the epoch they carry.  Records are staged as each
        // bucket is written and the batch is written once at the end of the
        // commit, which is the ordering 8.2 requires; `pending_epoch_` is zero
        // when nothing is staged.
        std::string pending_journal_;
        uint64_t pending_epoch_ = 0;

        // The settings this piece reads, copied at open().  The two checkpoint
        // keys are held in the unit this code compares in, clamped to the
        // minimum the configuration documents so a bad value cannot make the
        // store checkpoint on every commit.
        uint32_t max_entries_per_bucket_ = 0;
        uint64_t checkpoint_journal_bytes_ = 0;
        uint64_t checkpoint_interval_sec_ = 0;
        // The two compaction triggers of 16.5, copied at open(): the dead share
        // of a file past which it is rewritten, and the length past which it is
        // rewritten whatever share is dead.
        uint64_t compaction_threshold_pct_ = 0;
        uint64_t max_bucket_bytes_ = 0;

        // The table's epoch (8.2) and the size of the journal a restart would
        // replay; the byte count is what the checkpoint cadence compares.
        uint64_t epoch_ = 0;
        uint64_t journal_bytes_ = 0;
        uint64_t last_checkpoint_ = 0;

        // Diagnostics the operator commands report (TreeStats): tails
        // repaired before an append, buckets found damaged by a read, and
        // journal tails cut back or journals discarded at a start.
        uint64_t repaired_tails_ = 0;
        uint64_t damaged_buckets_ = 0;
        uint64_t repaired_journals_ = 0;
    };
}

#endif // DQVN_HASHTREE_H
