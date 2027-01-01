// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_HASHTREE_H
#define DQVN_HASHTREE_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <set>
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
    // This file is that document's T16, and the section numbers in the comments
    // below are its; every hash input it describes is reproduced here exactly so
    // the two cannot drift apart.
    //
    // The pieces of the milestone plan's T16 that are built:
    //
    // - T16a: the geometry, the node and leaf hashes, the entry id, the
    //   empty-subtree table, the in-memory node table with its per-bucket
    //   metadata, and the store's layout and `meta.dqvn`.
    // - T16b: the bucket files (7.1, 7.2) -- the header line, one line per
    //   entry, lookup, the insert paths of 9.3 to 9.5 with the merge rule of
    //   9.4, the torn-tail repair, the single-writer lock, and the full rescan
    //   of 8.3 that rebuilds the table from the files at open.  It also enforces
    //   the store's two space bounds (7.3, 16.6): a store below
    //   `node.storeMinFreeMiB` or at or past `node.storeMaxMiB` refuses to
    //   open when the bound is already violated and refuses new entries while
    //   it is violated, which is a pause rather than a deletion -- the
    //   reclamation those bounds are meant to drive is M8/M14.  The periodic
    //   re-check that notices a pause clearing is `StoreSpaceGuard`, beside this
    //   header.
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
    // - T16f: shard movement (14, 15) -- the shard a store serves as a subtree
    //   of the fixed depth-16 tree, `move_to_root_depth()` to change it,
    //   `export_shard()` to write the buckets of one shard to a fresh root
    //   byte for byte, `import_store()` to merge another root's records in, and
    //   the `ShardReady` readiness report a split vote needs.  A store that
    //   serves a shard keeps only that shard's levels of the node table, so it
    //   reports the value at its shard root as the one a peer compares (6.5).
    //   The pass that donates the half a node gives away before it retires the
    //   parent root is the sync machinery with the roles swapped (14.3): the
    //   reads it needs are T16e's, and the driver is the node's (T33).
    //
    // Still to come: the sync messages and their driver (T32/T33), and the
    // control channel and operator commands (T17, T42).  The bucket index cache
    // of 10.3 is not built either: an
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
    // cannot supply the time register a leaf digest needs, a shard mask that is
    // not contiguous, a hash or a bucket range outside the store's shard on the
    // single-entry path), std::out_of_range means a level or position outside
    // the table; std::runtime_error means the store cannot be opened, another
    // process holds it, what is on disk is not a store this version can read, a
    // shard move would leave records outside the shard it names, or the space
    // bounds of 7.3 cannot be measured; and ProtocolException is a refusal the
    // protocol names -- ERR_BUCKET_FULL for a bucket at its entry cap (11) and
    // ERR_STORE_PAUSED for a store that is not accepting new entries until its
    // disk pressure clears (7.3, 16.6, 13.3).  Nothing here throws on a
    // well-formed request: a duplicate submission, a bucket that is full during
    // a batch, and an entry for another shard in a batch are outcomes, not
    // exceptions.
    //
    // A submission for another shard is relayed rather than stored (14.3,
    // DQ17), so the node never asks the store to hold one; the store's own
    // refusal is the guard that keeps two shards from mixing in one root.
    //
    // The store logs through dqvn::Log as it works, and the levels are a
    // contract:
    //
    // - info: the store's lifecycle, the facts an operator reads once.  A store
    //   opened, a metadata file created, a store moved to a shard, an export
    //   completed, records imported from another root.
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
    //   entry id it stopped on), each shard move (the shard it left and the one
    //   it took, the values the table gained or dropped, the shard root), each
    //   export and import (the shard, the destination, what was copied, what the
    //   merge made of it) and the readiness report of 14.2.  This is the level
    //   to raise to trace a submission or a lookup through the store, a
    //   deletion, a sync session, a split, a join, or a restart.
    // - trace: the per-record detail a debug line summarizes: one line per
    //   entry classified, per line appended, per entry a range read streams and
    //   per bucket file it opens, per row a summary reports, per child a compare
    //   reports, per table level seeded, per bucket the baseline check left
    //   alone, per bucket file copied by an export or a shard move, per level a
    //   shard move reseeded, the checkpoint decision it was not time to take,
    //   and why a bucket failed to be a compaction candidate, under both
    //   triggers or with no dead bytes left.
    // - warn: something repaired or ignored (a bucket tail or a journal tail
    //   cut back, a bucket rebuilt from its file at open, a stray file in the
    //   bucket tree or in tmp/, an entry refused at the per-bucket cap, an entry
    //   refused because the store is not accepting new entries under its space
    //   bounds, an entry refused for another shard in a batch, a bucket file
    //   outside the store's shard left alone, a damaged bucket the compaction
    //   trigger passed over).
    // - error: a bucket whose file cannot be read as a bucket file, a bucket
    //   whose file is missing while the table says it held entries, a bucket
    //   whose file disagrees with the table when something is about to rewrite
    //   it, a bucket whose entries do not hash to its leaf, a checkpoint or
    //   journal that had to be discarded and rebuilt, a request the store
    //   refuses because it names another shard, and the check that finds a
    //   space bound of 7.3 violated, which is where an operator reads which key
    //   was reached and by how much.  That line appears once per change of
    //   state: the store logs nothing while it stays in one, and logs one info
    //   line when it has room again.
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

        // As from_bytes(), from a fixed-size array (the digest form the hash
        // helpers return).
        static Hash256 from_bytes(const std::array<uint8_t, kSize>& bytes);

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

    // The callsign key's signature over the plaintext award payload: the fixed
    // 96-byte P-384 P1363 `r||s` form.  It is the fifth input of the entry id
    // (6.1), and it is what makes the id stable across re-encryption and
    // sensitive to a changed award.
    using PayloadSignature = std::array<uint8_t, 96>;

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
        // stored line; bucket serialization handles the decoded-payload line
        // field conversion internally (7.2).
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
        // id from the decoded payload inside the signed core (6.1).  The
        // bucket line's payload representation is converted back to the
        // in-memory signed core's base64 payload internally.  Throws
        // std::invalid_argument for anything that is not a well-formed entry
        // line: a missing or mistyped field, a hash that does not decode to 32
        // bytes, a signed core with no non-negative integer `issuedAt` (the time
        // register the leaf digest commits to, 6.2), or a decoded payload that
        // does not parse to a JSON object carrying the identity fields.
        static Entry from_line(const nlohmann::json& line);

        // Build the entry for a frame this node has received: `frame` supplies
        // the signed core and `payload` the identity fields.  Bucket
        // serialization stores the payload decoded internally (to_line);
        // Entry retains the signed core's base64 `payload`.  Intended for the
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
        // The storage format this build implements, as `meta.dqvn` carries it
        // (7).  It is reported by the `info` control command and refused by
        // open() when a store names another one.
        static constexpr uint32_t kFormatVersion = 1;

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
        // 8.3, which is the fallback rather than the rule).  A table that was
        // rebuilt, or an open that loaded no checkpoint at all, is checkpointed
        // before the open returns (8.2), so a store that lost its derived files
        // pays the scan once rather than on every start and a first start on an
        // empty root leaves one behind.  A bucket that is rebuilt or replayed
        // from a file is marked dirty, so the checkpoint that next names it
        // fsyncs it first.  A bucket whose file cannot be read or parsed is
        // marked damaged and counted; nothing is repaired or rewritten by an
        // open beyond the checkpoint and the journal truncation above.  Throws
        // std::runtime_error when the root cannot be created, `meta.dqvn` cannot
        // be read or names a format this build does not implement, another
        // process holds `writer.lock` (19.1), or a file of the store cannot be
        // read or written.
        //
        // The store takes the single-writer lock when it is opened and keeps it
        // until it is quiesced for an export or destroyed; quiesce() releases it
        // and resume() takes it again (22.1).  `cfg` supplies the settings the
        // store reads: `node.maxEntriesPerBucket` (11),
        // `node.checkpointJournalMiB` and `node.checkpointIntervalSec` (8.2,
        // DQ18), `node.compactionThreshold` and `node.maxBucketBytes`
        // (16.5), and the two space bounds `node.storeMinFreeMiB` and
        // `node.storeMaxMiB` (7.3, 16.6).
        //
        // A store that opens with a space bound of 7.3 already violated is
        // refused rather than opened and then refusing every write: the check
        // is taken before the recovery work, so a store below its free-space
        // floor fails without writing anything, and again once the table
        // describes what is on disk, so the byte cap is judged against the
        // store's whole size.  Throws std::runtime_error naming the key, the
        // value it is set to and the shortfall, which is the fatal start of
        // 7.3: an operator raises the bound or frees the space and starts
        // again.  A store that opens within its bounds is checked from then on
        // by check_space(), which every new entry passes through.
        //
        // The store's shard comes from the checkpoint (6.5, 14): a checkpoint
        // that names a shard makes the store serve it, which is how a restart
        // after a split comes back as the shard it was moved to, and a fresh
        // root -- one with no checkpoint, or one whose checkpoint this build
        // cannot read -- is the whole tree at depth 0.
        // One affected full match hash and the entry ids a write added or
        // updated under it.  A batch or recovery notification coalesces the
        // changed entries of one match hash into one item, with the entry ids
        // in ascending order; a duplicate, rejected or no-op write contributes
        // nothing.
        struct MatchHashChange
        {
            Hash256 match_hash;
            std::vector<Hash256> entry_ids;
        };

        // Called after a successful mutation with the affected match hashes
        // and changed entry ids.  It runs on the store mutator thread, after
        // the bucket files and node table are updated and before flush() can
        // checkpoint past the change; it may call lookup() or any const read
        // method, but must not call a mutating HashTree method.  Whatever it
        // throws is logged and contained, so an accepted write is not failed.
        using ChangeObserver = std::function<void(const std::vector<MatchHashChange>&)>;

        // Visitor for the full-store iteration of for_each_match_hash(); it
        // returns false to stop the walk.
        using MatchHashVisitor = std::function<bool(const MatchHashChange&)>;

        //
        // `observer` is called for recovery writes this open performs (journal
        // replay and baseline rebuild), before the open checkpoints away the
        // recovery state that identifies them.  An observer installed later
        // with set_change_observer() sees subsequent writes only; the
        // full-store iteration of for_each_match_hash() is the startup
        // reconciliation input for state that predates the observer.
        static std::unique_ptr<HashTree> open(const std::string& store_root,
                                              const config::Config& cfg,
                                              const ChangeObserver& observer = ChangeObserver());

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

        // The position of node `pos` at `level` in the node table of a store
        // that serves the whole tree, the level-order index of 8.1:
        // 2^level - 1 + pos, so level 0's single node is index 0 and the bucket
        // `pos` of level kDepth is index kBucketCount - 1 + pos.  `level` must be
        // at most kDepth.  A sharded store's table starts at its shard root
        // instead of at level 0 and is indexed the same way from there (6.5), so
        // this is the depth-0 case of that layout rather than a second one.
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
        // leaf digest at kDepth.  `pos` is an absolute position in the tree --
        // for a leaf that is the bucket id -- because that is what every caller
        // has: a bucket id, or a node position a compare walked down to.  A
        // level above the store's shard root, or a position outside the shard's
        // range at that level, is not a value this store maintains: it throws
        // std::out_of_range rather than answering with the empty subtree's value,
        // which would say "nothing here" about a region the store does not serve
        // (6.5).  Throws std::out_of_range for a level above kDepth or an
        // absolute position outside [0, 2^level) as well.
        const Hash256& value(unsigned level, uint32_t pos) const;

        // The store's root value: the value at level 0 for a store that serves
        // the whole tree, which is Z[0] of 6.3 while it is empty, and the value
        // at the root of its shard for a sharded store.  Either way it is the
        // hash two nodes compare to decide whether they are in sync (12.1), and
        // the table holds it at index 0.
        const Hash256& root() const { return values_[0]; }

        // Set the leaf digest of `bucket` and recompute the value of every
        // ancestor up to the shard root (16 node hashes for an unsharded store,
        // fewer for a sharded one, 10.1).  A bucket that has become empty is set
        // to empty_leaf(), which restores the empty tree's value along that path.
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

            // The receipt time of the stored record for kNewHash, kAppendedHash
            // and kUpdated (the entry's own `submitted` value, which a later
            // replacement keeps), and of the stored copy for kDuplicate.  0
            // when no stored time applies (kRejected, or a repeat within the
            // same batch whose receipt time is not yet assigned).  The ack
            // path reports this as qsoSubmissionAck_v1 `storedAt`.
            uint64_t stored_at = 0;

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
        // A hash whose bucket is outside the store's shard, and so a match hash
        // this store cannot hold, throws std::invalid_argument rather than
        // answering `not_found`: a negative answer from a node that does not
        // serve the shard says nothing about the network (9.2).
        //
        // Logs the bucket it read and what it found at debug, and the damage at
        // error.
        LookupResult lookup(const Hash256& match_hash) const;

        // Whether any effective entry has this match hash.  The same bucket and
        // the same filter as lookup(), answered without building the result.
        // The answer is about *this node's* store and says nothing about a
        // peer's (9.2).  It reads the bucket as lookup() does and logs the same
        // way, naming itself as `contains`; a bucket outside the store's shard
        // is refused with std::invalid_argument, as lookup() refuses it.
        bool contains(const Hash256& match_hash) const;

        // Store `entry`, which must not already have its match hash in the
        // bucket (9.3), or which must (9.4); both do the same work and report
        // what they found, so a caller that guesses wrong gets the truth rather
        // than a silent difference.  `outcome` reports what happened.  Throws
        // ProtocolException(ERR_BUCKET_FULL) when the bucket is at
        // node.maxEntriesPerBucket (11), ProtocolException(ERR_STORE_PAUSED)
        // when the store is not accepting new entries under its space bounds
        // (7.3, 16.6), std::invalid_argument when the hash is outside the
        // store's shard (9.3, 9.4) or when the entry is one the store cannot
        // hash (see insert_batch below).  A batch, by contrast, reports an
        // out-of-shard entry as kRejected rather than failing the entries
        // around it (9.5).
        void insert(const Entry& entry, InsertOutcome& outcome);
        void append(const Entry& entry, InsertOutcome& outcome);

        // Store `entry`, reporting whether its match hash was new (9.5).  This
        // is the call the submission handler makes: it does not need to know.
        // Throws std::invalid_argument, before anything is written, when the
        // entry's signed core cannot supply the time register the leaf digest
        // commits to (6.2) -- the entry could not be hashed into the leaf, so it
        // is refused rather than stored and then found unhashable -- and when its
        // bucket is outside the store's shard, which is the node's to relay
        // rather than the store's to hold (14.3, DQ17).
        void insert_or_append(const Entry& entry, InsertOutcome& outcome);

        // Store a batch, one outcome per entry in the order given (9.5).  The
        // entries are grouped by bucket so each file is opened, read and
        // written once, and an entry that repeats one earlier in the same batch
        // is a duplicate of it.  An entry the store refuses without an error
        // (a full bucket, a hash outside the store's shard) is kRejected in its
        // own outcome and does not stop the rest of the batch; the node relays
        // such a submission rather than storing it (14.3, DQ17).
        //
        // 9.5's first phase is also where the batch is validated, and the one
        // rule the store itself depends on is the entry's time register: the
        // leaf digest commits to (entry id, stored issuedAt) (6.2), so an entry
        // whose signed core cannot supply a non-negative integer `issuedAt`
        // cannot be stored.  Such a batch is refused with std::invalid_argument
        // naming the entry and nothing at all is written, which is what keeps a
        // bucket from being appended to and then found unhashable partway
        // through the commit.
        //
        // The store's space bounds (7.3, 16.6) are the one condition that is
        // not about any entry: a store with less free space than
        // node.storeMinFreeMiB, or at or past node.storeMaxMiB, accepts no new
        // entry at all, and it throws ProtocolException(ERR_STORE_PAUSED) naming
        // the key and the shortfall rather than reporting kRejected, which would
        // say the entry was at fault.  The check is taken here, on the way in,
        // rather than trusted from an earlier one: it is one filesystem query
        // and one pass over the metadata array, and taking it here is what makes
        // a store whose pressure has cleared accept the first submission that
        // arrives after it, with no timer or operator action in between.
        void insert_batch(const std::vector<Entry>& entries,
                          std::vector<InsertOutcome>& outcomes);

        // Install the one change observer (T54).  It is called after every
        // successful insert, append or update, once per insert_batch() call
        // with the batch's affected entries coalesced, and after an
        // import_store() batch; duplicate, rejected and no-op writes report
        // nothing.  An empty function clears it.  Recovery writes observed
        // during open() are reported only to the observer passed to open().
        //
        // The observer runs on the same thread and after the store state has
        // been updated, so a callback may call lookup().  It must not call a
        // mutating HashTree method; QSL storage is a different store, so
        // writing a QSL does not recurse into this one.  An exception thrown
        // by the observer is logged and contained.
        void set_change_observer(ChangeObserver observer);

        // Full-store reconciliation input for startup before network traffic
        // (T54, DQ24): visit every stored match hash of the store's shard with
        // all of its entry ids, coalesced by match hash and in ascending
        // bucket, match hash and entry id order.  The visitor returns false to
        // stop the walk.  A damaged bucket is skipped with an error, as in
        // lookup_range().  This reads every non-empty bucket, so it is the
        // expensive startup pass the plan permits.
        void for_each_match_hash(const MatchHashVisitor& visitor) const;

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
        // `bucket_end`, or when the range is not one the store's shard serves
        // (14.3: a responder answers for its own shard only).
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
        // `bucket_end`, or when the range is not one the store's shard serves
        // (14.3: a responder answers for its own shard only).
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
        // Throws std::out_of_range for a `level` past kDepth, a `level` above
        // the store's shard root (6.5), or a `pos` outside the shard's range at
        // that level, and std::invalid_argument for a `span` that reaches past
        // the leaves.  A compare between two nodes of different depths starts at
        // the deeper shard root's level and absolute position, which is a
        // position the shallower store serves as a descendant (14.3's donation
        // pass and the sync a split is completed by).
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

        // --- shards: the subtree a store serves (6.5, 14, 15, T16f) ---
        //
        // A shard is the subtree of the fixed depth-16 tree that a store is
        // responsible for: the node at depth popcount(bitmask) whose position is
        // the mask's bits of `value` (14.1).  A store maintains that subtree and
        // nothing above it, so its node table holds levels root_depth()..kDepth
        // with the shard-relative index of 6.5 (a sharded node's table is smaller
        // than an unsharded one's and never larger), and the value a peer
        // compares is the one at the shard root.  An unsharded store -- what
        // every M5 store is, and what a fresh root is -- serves the whole tree:
        // depth 0, mask 0 and value 0, so its shard root is the tree's root.
        //
        // The records of a store are always inside its shard: a submission for
        // another shard is relayed and not stored (14.3, DQ17), an export copies
        // only one shard's buckets, and the one operation that could mix two
        // shards in one root -- a move to a deeper shard while the store still
        // holds the other half's records -- is refused (14.2 step 6: one root,
        // one shard).  What makes a store a shard of a parent it served before is
        // export_shard() of the half it keeps into a fresh root, which is then
        // opened on its own.

        // A shard: the subtree at depth popcount(bitmask) (6.5, 14.1).  The
        // encoding is the wire protocol's: `bitmask` is the shardBitmask and
        // `value` the shardValue, most significant bit first, and the two
        // together are what a peer's discovery advertises.
        struct ShardMask
        {
            // The high bits that identify the shard.  They are contiguous from
            // bit 15 down, which is what makes the shard a subtree (5.2); a mask
            // that is not is_valid() rather than a shard.
            uint16_t bitmask = 0;
            // The value of those bits.  `value` may not set a bit the mask does
            // not (is_valid()), so the two cannot describe one subtree two ways.
            uint16_t value = 0;

            // popcount(bitmask): the depth of the shard's root node (6.5).
            unsigned depth() const;

            // Whether the mask's set bits are contiguous from bit 15 down and
            // `value` sets no bit outside it.  A shard a caller built is checked
            // with this before it is used.
            bool is_valid() const;

            // The first bucket id the shard covers, which is `value`: its bits
            // below the mask's are zero in a valid shard.
            uint16_t first_bucket() const { return value; }

            // How many buckets the shard covers: 2^(kDepth - depth()).  It is a
            // bucket count, so it is 65536 for the whole tree.
            uint32_t bucket_count() const;

            // Whether the shard serves `bucket`, which is the test 14.3 and DQ17
            // make on a submission's match hash.
            bool contains(uint16_t bucket) const;

            // The shard one level shallower, which is what a join merges into
            // (15).  Throws std::invalid_argument at depth 0, whose shard is the
            // whole tree and has no parent.
            ShardMask parent() const;

            // The two shards one level deeper, which is what a split makes of
            // this one (14.1): `low` takes the new bit clear and `high` takes it
            // set.  Throws std::invalid_argument at kDepth, where the shard is a
            // single bucket.
            void children(ShardMask& low, ShardMask& high) const;
        };

        // The readiness report a split vote is given before it decides (14.2
        // step 1): the records and bytes on each side of the split of this
        // store's own shard.  `0` is the child that takes the new bit clear and
        // `1` the child that takes it set, which is the order children() names
        // them in.
        struct ShardReady
        {
            uint64_t records0 = 0;
            uint64_t records1 = 0;
            uint64_t bytes0 = 0;
            uint64_t bytes1 = 0;
        };

        // The shard this store serves (6.5, 14).  A store that has never been
        // moved serves the whole tree: depth 0, mask 0, value 0.
        ShardMask shard() const;

        // popcount(shard().bitmask): the depth of the store's root, which is 0
        // for an unsharded store and kDepth for a store that serves one bucket.
        unsigned root_depth() const { return root_depth_; }

        // The value of the whole tree for an unsharded store, and the value at
        // the root of the store's shard for a sharded one: the one hash two
        // nodes serving the same shard compare to find out whether they are in
        // sync (12.1).  Levels above it are not maintained, so this is the
        // highest value the store can state.
        const Hash256& shard_root() const;

        // The records and bytes on each side of the split of this store's own
        // shard, built from the metadata array alone (14.2 step 1).  Throws
        // std::invalid_argument for a store whose shard is one bucket, which
        // cannot be split.
        ShardReady shard_readiness() const;

        // Change the shard this store serves (14, 15): the subtree at depth
        // `new_root_depth` whose high bits are `new_shard_value`, which must be
        // a shard of the tree this store is part of (the mask's bits are
        // contiguous and `new_shard_value` sets no bit outside them).  The
        // store's own records decide whether it may move: every bucket it holds
        // a record in must be inside the new shard, because a root that serves
        // one shard and holds another's records is the stale-routing hazard of
        // 14.2 step 6.  A store that holds records elsewhere is therefore moved
        // by exporting the half it keeps to a fresh root (export_shard) rather
        // than in place.  The move is the memory operation of 15 step 1 -- the
        // table is reallocated for the new depth, the leaves of the buckets the
        // store holds are placed in it, and the interior nodes above them are
        // recomputed -- plus the checkpoint that makes the new shard durable, so
        // a restart serves it rather than the one before (8.2's nodeCount and
        // the checkpoint's shard fields).  A move to the shard the store already
        // serves is a no-op, which is what makes running a split or a join twice
        // harmless (D10).
        //
        // Throws std::invalid_argument for a shard that is not one of the tree's
        // (a discontiguous mask, a value with bits outside it, a depth past
        // kDepth) and std::runtime_error when a record the store holds is
        // outside the new shard, with a message naming the bucket.
        void move_to_root_depth(uint8_t new_root_depth, uint16_t new_shard_value);

        // Write the buckets of `shard` to a fresh store root at `dest_root`
        // (14.2 step 2): one bucket file copied byte for byte -- nothing about a
        // bucket depends on the tree above it -- plus the metadata file and a
        // checkpoint naming `shard`, so the root is a complete store that opens
        // as that shard, with its shard root equal to the parent's child value
        // (D2, D3).  `shard` must be a shard of this store's own.
        //
        // The order is the one a crash has to leave a usable root in: the bucket
        // files first, the checkpoint last, and the checkpoint written through
        // tmp/ and a rename so it is complete or absent.  An export that is
        // interrupted therefore leaves a root whose files are a subset of the
        // shard, which a sync completes (14.3, D8); it never leaves a checkpoint
        // that names files which are not there.  The copied bucket files are not
        // fsynced individually: losing one of them to a power failure is a
        // damaged bucket that a sync repairs, which is the same trade the submit
        // path makes (DQ3), while the checkpoint itself is synced.
        //
        // The destination's `writer.lock` is taken for the length of the copy, so
        // a node cannot start on a half-written export (22), and it is refused
        // when the destination already holds a store.  Throws
        // std::invalid_argument for a shard that is not this store's, and
        // std::runtime_error when the destination cannot be written or a bucket
        // of the shard is missing or shorter than the table says, since copying
        // one of those would make the export a silent subset.
        void export_shard(const std::string& dest_root, const ShardMask& shard);

        // Merge another store root's records into this one (14.2 step 3, 22's
        // `store-import`): every bucket file under `src_root/buckets/` is read
        // and its entries go through insert_batch(), so the entry id and the
        // time register merge them exactly as a sync fetch does (9.5, 13.2) and
        // running the same import twice changes nothing (D10).  Records the
        // store already holds are duplicates rather than second lines, and the
        // source's checkpoint, journal and `submitted` values are not copied:
        // the bucket files are the authority on which entries exist (8.3), and
        // the receipt time of a record is the one this node observed (7.2).
        //
        // A store that is empty and still serves the whole tree adopts the
        // source's shard, because a root built from an export is that export's
        // shard (22); a store that has records or has already been moved keeps
        // the shard it serves, which is the join case of 15, where the survivor
        // moves to the parent shard first and then takes the sibling's records.
        //
        // Refuses, before writing a record, a source that is not a store root, a
        // source whose files disagree with the shard its own checkpoint names (a
        // root assembled by hand or half-split, whose shard cannot be believed),
        // a record of the source outside the shard this store serves, and this
        // store's own root as the source.  A source a node is running on is read
        // rather than refused: this reads it exactly as a sync fetch would, so a
        // torn tail or a bucket rewritten mid-read is a subset at worst, and the
        // next sync repairs it.  Throws std::runtime_error when the source
        // cannot be read, is not a store root, holds a damaged bucket, or
        // disagrees with itself or with the shard this store serves.
        void import_store(const std::string& src_root);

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
        // hash (6.1), so the ids are looked up in `match_hash`'s bucket, and a
        // named id whose line is under another match hash of that same bucket
        // is left alone: the removal is confined to the match hash the caller
        // named, so a sweep of one record cannot reach a neighbor's line.
        //
        // A bucket whose last entry goes away has its file deleted rather than
        // left as a header-only file, and its leaf becomes the empty-leaf
        // constant.  An erase that removes nothing is a no-op: nothing is
        // rewritten, no journal record is staged, and the epoch does not move.
        //
        // Throws std::runtime_error when the bucket is damaged or its file
        // disagrees with the table, because what is stored there cannot be read
        // and so cannot be rewritten (8.3), and std::invalid_argument when the
        // bucket is not one the store's shard serves: a store removes only what
        // it holds.  `reason` is a policy layer's name for the removal and is
        // logged, never acted on here: the store excludes an entry from a leaf
        // only when the caller has already removed it.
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
        // disagrees with the table, for a leaf the rewrite does not reproduce,
        // and for a named bucket outside the store's shard.  A bucket the
        // trigger selects that is damaged is skipped with a warning rather than
        // aborting the pass, because a sync repairs it and an operator's
        // `store-compact` should not stop at the first one.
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

        // Stop writing for an export (22.1, T27): flush the staged batch, take
        // a checkpoint, close the journal and release `writer.lock`, so the
        // operator's copy sees one consistent snapshot and a second process can
        // take the lock.  Every mutating operation is refused with
        // ProtocolException(ERR_STORE_PAUSED) until resume(); the read paths
        // keep working.  A throw from the checkpoint or the unlock leaves the
        // store active and still holding the lock, so a failed quiesce is not
        // reported as one.
        void quiesce();

        // Start writing again after quiesce(): reacquire `writer.lock`, reopen
        // the journal, and accept mutations.  Throws std::runtime_error and
        // stays quiesced when the lock is held by another process (the export
        // tool has not finished) or when the journal is not empty (another
        // process wrote to the store while it was stopped); the operator's
        // tool reports the former, and the latter is the case the released
        // lock is meant to make impossible.
        void resume();

        // Whether the store is stopped for an export (22.1).  StoreControl keeps
        // the node's own view of the same handshake, and the info command
        // reports this one.
        bool is_quiesced() const { return quiesced_; }

        // What an operator command reports about the store (17, T27's
        // diagnostics).  It is built from the metadata array and never reads a
        // bucket file, so it is cheap; `records` counts entries, which is three
        // times the one-sided submission count (section 4 of the document), and
        // it covers the buckets the store's shard serves.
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

        // What verify() found (8.4, 17).  It is a returned value rather than an
        // exception, because finding damage is the command's purpose: the
        // invariants of 8.4 are the store's own statements, and a command that
        // reports them is how an operator learns that a file, a partial restore
        // or a bad compaction left the store inconsistent (3).  verify() never
        // changes the store, so the result is a snapshot of what it read.
        struct VerifyResult
        {
            // Invariant 2 (8.4): every interior node equals node_hash of its
            // children, recomputed from the leaf digests the table already
            // holds.  A mismatch is a fault in the table itself rather than in
            // a file, and `interior_problem` describes the first one; the string
            // is empty exactly when the table is consistent.
            bool interior_consistent = true;
            std::string interior_problem;

            // One bucket whose file disagrees with the table, or that repeats an
            // entry id.  Deep only: a shallow verify reads no bucket file and
            // cannot make a statement about one (8.4).
            struct DamagedBucket
            {
                uint16_t bucket = 0;
                // What is wrong with it, in the terms bucket_disagreement()
                // states: a file that cannot be read, one that is missing while
                // the table says it held entries, a committed length that
                // differs from the baseline, lines that do not hash to the leaf
                // the table names (invariant 1, 8.3), or an entry id that
                // appears twice (invariant 4).
                std::string problem;
            };
            // Every damaged bucket, not the first: a deep verify reports each
            // one rather than stopping, because an operator repairing a store
            // wants the whole list (9.1).  Empty for a shallow verify.
            std::vector<DamagedBucket> damaged_buckets;

            // Deep only.  `buckets_checked` is every bucket of the store's shard
            // (the whole tree unsharded), `buckets_read` the ones whose file
            // exists and was read, and `torn_tails` the files whose last line is
            // incomplete.  A torn tail is informational rather than damage: it
            // is a crash mid-append, invisible to readers until the next append
            // repairs it (8.4, 9.4), and a verify that does not take
            // writer.lock may see one.
            uint64_t buckets_checked = 0;
            uint64_t buckets_read = 0;
            uint64_t torn_tails = 0;

            // The store's counts and counters (17): the epoch, the record and
            // bucket counts, the largest bucket, and the repair counters, read
            // from the metadata array and never from a bucket file.
            TreeStats stats;
            // journal_bytes(): what a restart would replay (8.2).
            uint64_t journal_bytes = 0;

            // True when the check found nothing: the interior nodes agree and no
            // bucket is damaged.  A torn tail does not make a store unclean.
            bool clean() const
            {
                return interior_consistent && damaged_buckets.empty();
            }
        };

        // Check the store's own consistency (8.3, 8.4, 17, T16c).  A shallow
        // verify (`deep` false) recomputes the interior node values from the
        // leaf digests the table already holds and checks invariant 2, reading
        // no bucket file; a deep verify additionally reads every bucket of the
        // shard and checks invariant 1 (its lines hash to the leaf the table
        // names) and invariant 4 (no entry id twice in a bucket), reporting each
        // damaged bucket rather than stopping at the first.
        //
        // It does not take `writer.lock`: it reads the table and the bucket
        // files the way a backup would, so a bucket caught mid-append is
        // reported as a torn tail rather than as damage (8.4).  Every per-bucket
        // check goes through the same rule a read uses (bucket_disagreement),
        // so a verify and a lookup can never disagree about whether a bucket is
        // trustworthy (8.3, 9.1).
        //
        // Nothing about the store is changed and nothing here throws for
        // damage: the result is what the check found, which is what the command
        // exists to report.  A bucket file that cannot be read at all is
        // reported as a damaged bucket too.
        VerifyResult verify(bool deep) const;

        // --- the store's own bounds (7.3, 16.6) ---
        //
        // The two settings that bound the store rather than its records:
        // `node.storeMinFreeMiB`, the free space the filesystem holding the
        // store must have for the store to accept a new entry, and
        // `node.storeMaxMiB`, the total on-disk size past which it accepts
        // none.  Both are read at open() and enforced from then on; a store that
        // opens with either already violated is refused (open), and one that
        // reaches a bound while running refuses new entries until it clears,
        // which is what the pause and its re-check are for.
        //
        // What the bounds do not do is delete anything: the reclamation the
        // 16.1 local-policy row wants -- erasing what the size cap forces out --
        // is M8/M14, so a store past its cap stays past it until an operator
        // compacts or erases, or the bound is raised.  Refusing new entries is
        // the whole of the enforcement here.  An operator sees the state in the
        // logs (a transition each way) and in the store's report below.

        // What the store's bounds say about accepting a new entry.
        enum class SpaceState
        {
            kOk,              // there is room: a new entry is stored
            kBelowFreeFloor,  // the filesystem has less free space than node.storeMinFreeMiB
            kPastByteCap,     // the store's own on-disk size is at or past node.storeMaxMiB
        };

        // The stable token a control command or a diagnostic line reports for
        // a space state: "ok", "belowFreeFloor" or "pastByteCap".  It is not
        // prose, because a script reads the info result and a log line must
        // not change its spelling when someone edits a sentence.
        static const char* space_state_token(SpaceState state);

        // What the last check measured, and what it compared against.  Kept so
        // that the refusal text, the log lines and an operator command all
        // report one set of numbers rather than each taking its own measurement.
        struct SpaceReport
        {
            SpaceState state = SpaceState::kOk;
            uint64_t free_bytes = 0;      // free space on the filesystem holding the store
            uint64_t store_bytes = 0;     // the store's own on-disk size
            uint64_t min_free_bytes = 0;  // node.storeMinFreeMiB in bytes, 0 when the floor is off
            uint64_t max_store_bytes = 0; // node.storeMaxMiB in bytes
        };

        // Measure the store's free space and its own size, compare both against
        // the configured bounds, and report whether a new entry may be stored.
        // The bounds are exclusive in the ways their names say: the store is
        // below its floor when it has *less* free space than
        // node.storeMinFreeMiB, and past its cap when its own size is *at or
        // above* node.storeMaxMiB (the configuration states it in MiB; the
        // comparison is in bytes).  A floor of 0 disables that half, which is
        // what `node.storeMinFreeMiB` documents; the cap has no off switch
        // beyond a value no store can reach.
        //
        // A change of state is logged once: entering a violated state at error,
        // naming the key, the value it is set to and the shortfall, and
        // returning to kOk at info.  Staying in one logs nothing, because this
        // runs on every batch and on every re-check, and a line per call would
        // bury the transition.  Every call reports its numbers at trace.
        //
        // Cheap enough to run per batch (10.1): one filesystem query, one pass
        // over the metadata array, and the sizes of the journal, the checkpoint
        // and the metadata file.  It is *not* cheap enough for a caller to run
        // per record of a batch, which is why insert_batch() takes it once for
        // the batch.
        //
        // The store re-checks for itself on every new entry, so a store that
        // has room again accepts the next one whatever else does or does not
        // happen.  The StoreSpaceGuard class is the other half: a periodic
        // re-check, so a store that is paused while nothing is being submitted
        // is noticed and logged as it clears (16.6).
        //
        // Throws std::runtime_error when either measurement fails: a store that
        // cannot say how much room it has must not accept entries, and the
        // failure is a local IO fault with no wire meaning (17).
        SpaceState check_space();

        // The numbers the last check_space() measured, or a report of kOk with
        // zeroes before the first one, which open() always takes.  Diagnostic.
        const SpaceReport& space_report() const { return space_report_; }

        // The store's own on-disk size in bytes: the committed length of each
        // bucket file of the store's shard, plus `journal.dqvn`, `nodes.dqvn`
        // and `meta.dqvn`.  This is the figure `node.storeMaxMiB` bounds, and
        // it is deliberately not `TreeStats::bytes`, which is the bucket files
        // alone.  It is the *committed* bucket length, so a torn tail (9.4) and
        // the temp files of a checkpoint or compaction in progress are not
        // counted; the first is reclaimed by the next append or compaction and
        // the second live in `tmp/` for the length of one operation, so both are
        // below the noise of a 10 GiB cap.  It reads no bucket file, so it is
        // cheap, and it is derived from the metadata array rather than kept as a
        // running total, so it cannot drift from what the table says.
        uint64_t store_bytes() const;

    private:
        explicit HashTree(const std::string& store_root);

        // Refuse a mutating operation while the store is quiesced for an
        // export (22.1): a caller that did not go through the control channel
        // still cannot write a store whose lock is released and whose journal
        // is closed.  `operation` names the call in the refusal text.
        void require_active(const char* operation) const;

        // Read a bucket file into memory: its header, its entries, and the two
        // lengths the baseline check needs (the committed length through the
        // last LF, and the file's length as found, which is larger when an
        // append was cut short).  A bucket that is absent is not an error; a
        // bucket whose file cannot be parsed comes back marked damaged, with
        // `why_damaged` naming what was wrong.  So does one whose path is a
        // symbolic link: the store does not follow one (7.3), and reading the
        // file it points at would be reading a file the operator did not put
        // here, so the bucket is reported damaged rather than read.
        // Logs what it read at debug.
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

        // Read a bucket file of any store root: the body of read_bucket(), which
        // is this store's own root, and of the import of another root's records
        // (14.2 step 3).  `where` names the store in the log.
        BucketFile read_bucket_at(const std::string& store_root,
                                  uint16_t bucket,
                                  const char* where) const;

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

        // Build the observer notification for a batch from the outcomes and
        // entries that produced them: only kNewHash, kAppendedHash and kUpdated
        // count, grouped by full match hash with entry ids in ascending order.
        static std::vector<MatchHashChange> collect_changes(
            const std::vector<Entry>& entries,
            const std::vector<InsertOutcome>& outcomes);

        // Deliver one notification to the installed observer, containing any
        // exception it throws.  No-op when the observer is empty.
        void notify_observer(const std::vector<MatchHashChange>& changes);

        // Remember one entry id a recovery write (journal replay or baseline
        // rebuild) touched, to be reported once open() has reconciled the table.
        void record_recovery_entry(uint16_t bucket, const Hash256& entry_id);

        // Resolve the remembered recovery entry ids to their match hashes and
        // notify the observer, one coalesced notification per affected bucket.
        // Clears the remembered set; does nothing more when no observer is set.
        void emit_recovery_observations();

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
        // that level's empty-subtree hash.  `root_depth` is 0 for a store that
        // serves the whole tree and the store's own depth otherwise, so the
        // levels seeded are `root_depth`..kDepth and the levels above the shard
        // root are not in the table at all (6.5).
        void seed_empty(unsigned root_depth);

        // --- the shard a store serves (6.5, 14, 15, T16f) ---

        // (Re)allocate the node table for a shard at `root_depth` and seed it
        // with the empty tree: 2^(kDepth - root_depth + 1) - 1 values, the
        // interior nodes of levels root_depth..kDepth-1 first and the leaves of
        // level kDepth last, which is the shard-relative level order of 6.5.
        // The metadata array is indexed by bucket id and is not touched: it is
        // the same 1 MiB for every shard.
        void allocate_table(unsigned root_depth);

        // How many values the node table of a store serving a shard at
        // `root_depth` holds: 2^(kDepth - root_depth + 1) - 1, which is
        // kValueCount for the whole tree (6.5, 8.1).  Throws
        // std::invalid_argument for a depth past kDepth.
        static uint32_t table_value_count(unsigned root_depth);

        // The index in this store's table of the node at absolute position `pos`
        // of `level`: the shard-relative index of 6.5,
        // pos - first_position(level) + 2^(level - root_depth) - 1.  `level` must
        // be at least root_depth() and `pos` inside the shard at that level; the
        // callers check both before they get here, so this is arithmetic.
        uint32_t table_index(unsigned level, uint32_t pos) const;

        // The first absolute position at `level` that the store's shard covers,
        // and the number of positions it covers there: 2^(level - root_depth).
        // `level` must be at least root_depth() and at most kDepth.
        uint32_t shard_first_position(unsigned level) const;
        uint32_t shard_width(unsigned level) const;

        // Whether `bucket` is one the store's shard serves (14.1, 6.5).  This is
        // the test every read and write of a bucket passes on the way in, and
        // the one that keeps a submission for another shard out of this root
        // (14.3, DQ17).
        bool in_shard(uint16_t bucket) const;

        // Whether this store's shard is the whole tree: depth 0, mask 0 and
        // value 0, which is what a store opened on a fresh root serves.
        bool serves_whole_tree() const;

        // Move the table to the shard `root_depth`/`shard_value` and recompute
        // it: keep the leaf of every bucket whose leaf is not the empty-leaf
        // constant, place it at its new shard-relative index, and recompute the
        // interior nodes from the leaves up.  Every non-empty leaf must be in
        // the new shard, which the caller has checked; a store that is empty
        // needs no leaf work at all.  This is the memory operation of 15 step 1,
        // and it is what carries a join's grown level set.  `operation` names
        // the caller in the log.
        void refit_table(unsigned root_depth, uint16_t shard_value, const char* operation);

        // Check that `bitmask`'s set bits are contiguous from bit 15 down and
        // that `value` sets no bit outside it, which is what makes the pair a
        // shard of this tree rather than an arbitrary region (5.2, 14.1).
        // `operation` names the caller in the log.  Throws
        // std::invalid_argument, and logs the detail at error.
        static void check_shard_mask(uint8_t root_depth,
                                     uint16_t bitmask,
                                     uint16_t value,
                                     const char* operation);

        // Refuse a bucket range the store's shard does not serve (14.3): a
        // responder answers for its own shard only, so a range that reaches
        // outside it is a request this store cannot answer rather than one it
        // answers partially.  `operation` names the caller in the log.  Throws
        // std::invalid_argument.
        void check_shard_range(uint16_t bucket_start,
                               uint16_t bucket_end,
                               const char* operation) const;

        // The buckets of `shard` that this store holds a record in, in ascending
        // order, with the committed length of each file: what an export copies.
        struct ShardBucket
        {
            uint16_t bucket = 0;
            uint64_t byte_size = 0;
        };
        std::vector<ShardBucket> shard_buckets(const ShardMask& shard) const;

        // --- the store's own bounds (7.3, 16.6) ---

        // check_space() and then refuse the store when either bound is
        // violated: the fatal half of 7.3, which open() calls before the
        // recovery work and again after it.  Throws std::runtime_error carrying
        // the same sentence a refusal quotes, so the key, the value it is set to
        // and the shortfall read the same whether the store failed to open or
        // refused an entry.
        void require_space_for_open();

        // The sentence a refusal or a log line states a violated bound with:
        // the key, the value it is set to, what was measured and the shortfall,
        // as in "node.storeMinFreeMiB is 128 MiB (134217728 bytes) and the
        // filesystem holding the store has 1048576 bytes free, 133169152 bytes
        // short of it", or "node.storeMaxMiB is 1 MiB (1048576 bytes) and the
        // store holds 3000000 bytes, 1951424 bytes past it".  Built from
        // space_report_, which check_space() has just set, so a caller that has
        // not checked gets the last check's numbers.  The empty string when the
        // state is kOk.
        std::string space_bound_text() const;

        // The length of one of the store's own files, or 0 when it is not
        // there.  A file that cannot be examined counts as absent rather than
        // failing the measurement: this feeds a bound, and turning an
        // unreadable file into an exception would report a disk-space refusal
        // as an internal fault.
        uint64_t store_file_bytes(const char* name) const;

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
        // tree depth, the shard the file names, the epoch, the interior node
        // values in level order, one row per non-empty bucket in ascending
        // bucket order, and a CRC32C over every byte before it.  There is one
        // layout: the shard is always named, and a store that serves the whole
        // tree names the shard at depth 0 with an empty mask and an empty value.
        std::string checkpoint_bytes() const;

        // The same bytes for a store serving `root_depth`/`shard_value`, taken
        // from this store's table: the export of a shard writes a checkpoint
        // naming the shard the fresh root will serve, whose node values are the
        // ones this store already holds at those absolute positions (14.2 step
        // 2, D2).  The shard must be one this store serves, so every value it
        // asks for is in the table.
        std::string checkpoint_bytes_for(unsigned root_depth, uint16_t shard_value) const;

        // The first interior node that does not equal node_hash of its children,
        // described as the sentence verify_interior_nodes() throws and verify()
        // reports, or an empty string when the table satisfies invariant 2 of
        // 8.4.  The one body both use, so a checkpoint's check and an operator's
        // verify cannot disagree about the table.
        std::string interior_disagreement() const;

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
        // The node table of the shard this store serves: 2^(kDepth -
        // root_depth_ + 1) - 1 values in the shard-relative level order of 6.5,
        // whose index 0 is the shard root (8.1).
        std::vector<Hash256> values_;
        std::vector<BucketMeta> meta_; // kBucketCount rows (8.1), indexed by bucket id

        // The single-writer lock of 19.1, held from open() until the store is
        // quiesced for an export or destroyed, so a second process fails to
        // open the store rather than writing to it.
        std::unique_ptr<PlatformFile> writer_lock_;

        // The journal (8.2), open while the store is active: one handle that
        // appends the committed batches, truncates at a checkpoint and is read
        // back at a start.  quiesce() closes it after the checkpoint, and
        // resume() opens it again.
        std::unique_ptr<PlatformFile> journal_;

        // True between quiesce() and resume(): the store is stopped for an
        // export, the journal handle is closed and writer.lock is released.
        bool quiesced_ = false;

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

        // The two space bounds of 7.3 and 16.6, copied at open() in the unit
        // this code compares in -- bytes, from the MiB the configuration states
        // them in -- and the numbers the last check measured.  A floor of 0 is
        // the configuration's way of turning that half off; the cap is clamped
        // to at least 1 MiB so that a bad value cannot make every store refuse
        // every entry, rather than trusted.
        uint64_t min_free_bytes_ = 0;
        uint64_t max_store_bytes_ = 0;
        SpaceReport space_report_;

        // The table's epoch (8.2) and the size of the journal a restart would
        // replay; the byte count is what the checkpoint cadence compares.
        uint64_t epoch_ = 0;
        uint64_t journal_bytes_ = 0;
        uint64_t last_checkpoint_ = 0;

        // The shard this store serves (6.5, 14): the depth of its root, the mask
        // of the high bits that identify it and the value of those bits. A store
        // opened on a fresh root -- and every M5 store -- serves the whole tree:
        // depth 0, mask 0, value 0.  The checkpoint is where the three are made
        // durable (8.2), so a restart serves the shard the last checkpoint named
        // rather than the one before a split.
        unsigned root_depth_ = 0;
        uint16_t shard_bitmask_ = 0;
        uint16_t shard_value_ = 0;

        // Diagnostics the operator commands report (TreeStats): tails
        // repaired before an append, buckets found damaged by a read, and
        // journal tails cut back or journals discarded at a start.
        uint64_t repaired_tails_ = 0;
        uint64_t damaged_buckets_ = 0;
        uint64_t repaired_journals_ = 0;

        // The node's single write observer (T54), and the recovery entry ids
        // collected during open() until they are resolved and reported before
        // the open checkpoints away the recovery state.
        ChangeObserver change_observer_;
        std::map<uint16_t, std::set<Hash256>> recovery_entry_ids_;
    };
}

#endif // DQVN_HASHTREE_H
