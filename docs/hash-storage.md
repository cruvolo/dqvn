# Hash Storage: Disk-Backed Sparse Merkle Tree

File: hash-storage.md
Author: Chris Ruvolo K2CR
License: LGPLv3 only (intended for lib/ integration)
Status: design. Supersedes the append-only bucket store previously described in this file; the tree is
mutable, not append-only (see section 16).

## 1. Summary

Submission storage is a fixed-depth sparse binary Merkle tree over the top 16 bits of the
256-bit match hash. The tree has 65,536 leaves; a leaf is a bucket file holding every
submission record whose match hash starts with that 16-bit prefix. Each match hash inside a
bucket may have any number of entries (revisions, callsign key fingerprints, complementary
keyparts of the two sides of a QSO). Leaves are JSON Lines files that are appended to during
normal operation and rewritten atomically only to remove entries. The tree is therefore a
*mutable* Merkle tree: an entry can be inserted, and it can later be evicted -- scrubbed --
by age, by a signed disqualification, or by local policy, and the leaf digest and the path to
the root are recomputed. Interior node hashes are held in a compact in-memory table, made
durable by a checkpoint file plus a write-ahead journal. The root of the tree is a single
32-byte hash; two nodes synchronize by comparing root and then subtree hashes, descending only
into the parts that differ, and fetching the bucket leaves there. No rebalancing is ever
required. Sharding is an aligned subtree: a shard is the subtree at depth
`popcount(shardBitmask)`, so shard split and join are subtree export and union, served by the
same synchronization messages. Deletion is convergent because eviction is a signed certificate
whose cutoff every node applies identically; section 16 makes that argument, including the
"resurrection" hazard it creates and how it is closed. That policy machinery is M8/M14 work;
M5 ships the mutable store and the `erase()` primitive, with retention limits off and the two
disk-space bounds of 7.3 enforced as a refusal.

The three goals, in order, are **correctness**, **scaling** via sharding, and **performance**.
Every choice below is made against that order: the tree is as simple as it can be while keeping
the convergence argument exact, and the performance work (cache, batched journal commits,
range scanning) is confined to places that cannot change the observable set of records.

## 2. Scope and relation to other documents

- `proposal.md` Part 4 fixes the match hash: 256 bits of Argon2id over the normalized match
  string, three adjacent timestamp buckets per QSO. This document never recomputes it; it
  stores and indexes it.
- `protocol.md` fixes the wire messages and their validation. The synchronization messages
  proposed in section 13 belong in `protocol.md` and the error table there, under the task
  numbers of `docs/plan-milestone-5.md` (T20, T23, T32, T33). They are drafted here because the
  message contents are determined by the tree shape; they are not yet in `protocol.md`.
- `proposal.md` Part 10 M5 lists the storage requirement and points at this file; section 24
  lists the plan changes that this redesign implies, for the user to review.
- `docs/m5-decisions.md` DQ4 is the decision that this document answers, and DQ3 (no fsync
  in the submit path) and DQ9 (the disk-space guard) are assumed as stated there. DQ5 chose
  storage inline on the io_context; this format needs a single mutator, and under DQ5 the io
  thread is it, so a bucket open or a compaction costs the loop the latency section 10 sizes
  rather than stalling a queue. Section 19.1 notes that the format is unchanged if a worker
  with a bounded queue is put in front of the mutator later. DQ6 (sync ordering) and DQ12
  (re-flood rules) are assumed but *changed*: the Merkle comparison replaces the count-only
  summary for finding gaps, and eviction and disqualification add certificate and tombstone
  exchange. Section 24 lists all of it.
- Storage code is `lib/include/HashTree.h` and `lib/src/HashTree.cpp`, LGPLv3 only, with
  OS-specific file operations behind `Platform` as `CLAUDE.md` requires. This document is
  the implementation spec for that task (T16 in the milestone plan, reshaped).
- **Timeframe.** The tree, bucket files, journal, checkpoint, `erase()`, compaction, sync, and
  the two disk-space bounds of 7.3 are built. The policy machinery -- sections 16.2-16.4, 16.6-16.7
  and all of 21.4 -- is future M8 (trust) and M14 (anti-spam): the `dqnv/` files, eviction
  certificates, disqualifications, cutoff and `policyDigest` are designed here but not built,
  and automatic eviction is off: no cutoff exists, `storeRetentionDays` arrives with the
  certificates that read it, and the reclamation that the byte cap of 7.3 is meant to drive --
  deleting what the cap forces out, and the `degraded` flag in discovery -- arrives with that
  policy. What the two disk-space keys do today is refuse: a store past a bound does not open,
  and one that reaches a bound while running pauses until the pressure clears. Section 16.5
  (compaction) is built, because
  it also reclaims torn tails and uncommitted appends, not only evicted entries. Section 21.6
  (shard split and join) is future Release 2.0. Every mention of a certificate, cutoff or
  policy digest is marked **M8/M14**, and every sharding exercise **2.0**.

This document is not a wire protocol for QSO data itself. Submission messages remain as
specified in `protocol.md`; the storage layer holds complete, signed messages and never
re-signs, rewrites or decrypts them. It also never derives, from a stored entry, which callsigns
are in it: the blind-matching constraint of `proposal.md` Part 4 means the store cannot tell
even its own operator who a record is from, and the design does not add an index that would
make that possible. The only non-hash key in the store is `submitted`, which is local receipt
time.

## 3. Why a Merkle tree

The previous design (one append-only file per 16-bit prefix, no common summary) has three
problems that matter at the current milestone:

1. **No way to compare two nodes cheaply.** Anti-entropy by scanning every file is I/O
   proportional to the whole store. The milestone asks a joining node to compare against a
   peer with a bounded exchange; a single root hash answers "are we equal" in 32 bytes, and
   a subtree comparison localizes the difference in a few hundred KB.
2. **No way to prove a bucket is empty.** A node cannot distinguish "the peer does not have
   this bucket" from "the peer has it and did not send it" by omission alone. A sparse tree
   commits to emptiness as a value (the empty-subtree hash), so a bitmap over a level is a
   complete statement about that level.
3. **No integrity summary of the stored set.** A digest of the whole store lets an operator
   detect disk corruption, a bad compaction, a partial restore, or a node that is silently
   diverging, without reading every record.

The three properties the tree provides, in the order the goals require:

- **Convergence.** Records are added, and records are removed only under a signed statement
  that every node can check and adopt: an eviction certificate whose cutoff every node takes
  as the maximum it has seen, or a signed disqualification. The local clock may decide *when*
  to propose a certificate, but it never decides *what* is evicted; that is the shared cutoff.
  The stored set is therefore a set with a deterministic, shared eviction cutoff and a shared
  disqualification set, which behaves like a grow-only set inside that cutoff. Two nodes that
  run the sync algorithm against each other reach the same set regardless of message order,
  retries, or interruption, provided both run the same certificate and disqualification rules.
  Section 16 gives the argument and names the cases where convergence can lag. The
  certificate and disqualification machinery is M8/M14; the tree and the `erase()` primitive
  are M5.
- **Deletion.** Vacuuming old or spam records is a first-class operation, not a rewrite of
  the design: eviction removes entries from a bucket, compacts the bucket file, recomputes
  the leaf and the path, and journals the removal so a restart reproduces it. The tree is
  deliberately not an append-only structure, because "append-only forever" and "no
  cryptocurrency" point in opposite directions here: storage that can never shrink lets one
  spammer force every node to keep every junk record permanently.
- **Bounded comparison.** Root compare is 32 bytes; level compare is at most 256 hashes per
  message (section 12.2), and normally far fewer because empty children are a constant. The
  cost of finding a difference is proportional to the number of differing subtrees, not to
  the size of the store.
- **Cheap persistence.** The whole tree state above the leaf files is 5 MiB at the design
  depth, so it is cached in RAM and written to a checkpoint quickly, and the journal is the
  only per-insert durability cost.

A full 256-bit tree is not used. A tree with one leaf per match hash would need 10^8 leaf
files at the current target, which no filesystem wants, and it would let a shard boundary
fall inside a hash path. Depth 16 aligns the leaf with the existing 16-bit bucket, with the
wire protocol's 16-bit shard mask, and with a sane file count. See section 20 for the
rejected alternatives.

## 4. Terminology

| Term | Meaning |
|---|---|
| match hash | The 256-bit Argon2id half-hash that identifies a QSO. 32 bytes, 64 hex digits. |
| bucket id | First 16 bits of the match hash, MSB first; 4 hex digits. |
| bucket leaf | A tree leaf at depth 16, addressed by bucket id; one file. |
| entry | One stored record: a signed `qsoSubmission_v1` message plus metadata. Immutable. |
| match-hash node | The group of leaf entries sharing one full match hash. Not a separate node in v1. |
| entry id | SHA-256 of identity fields (6.1); serialization-independent. |
| leaf digest | Hash of bucket id plus sorted entry ids; the level-16 value. |
| interior node | A tree node at depth 0 to 15; a hash of level and children. |
| node table | Interior and leaf hashes (4 MiB) plus bucket metadata (1 MiB); see 10.4. |
| checkpoint | `nodes.dqvn`: the node table, a CRC and an epoch. |
| journal | Append-only records of committed leaf changes since the checkpoint. |
| epoch | Counter incremented per committed batch. Diagnostic only. |
| rootDepth | Depth of the shard root: `popcount(shardBitmask)`; 0 unsharded, 16 for one bucket. |
| shard root hash | Node value at `rootDepth`; what two peers compare. |

The unit "record" means one entry. One submitting side of a QSO produces three records (three
adjacent timestamp buckets), and a completed QSO has both sides, so it occupies six entries.
The record count is therefore three times the one-sided submission count, or six times the
completed-QSO count; section 18 keeps the two columns separate.

## 5. Key space and tree geometry

### 5.1 Geometry

- Depth `D = 16`, fixed for storage format version 1. The tree has `2^16 = 65,536` leaves
  and `2^17 - 1 = 131,071` nodes in total.
- The path to a leaf is the bucket id read most significant bit first: bit 15 of the first
  byte is the root's first branch, bit 0 of the second byte is the last branch at depth 16.
  This is the same bit order the protocol uses in the shard table of `proposal.md`, so a
  shard mask and a tree origin are the same bit string, not two encodings that must be kept
  in agreement.
- A leaf is *not* a single match hash. It is a bucket: every record whose match hash starts
  with the 16-bit prefix. A bucket may hold thousands of distinct match hashes, and each of
  those may hold several entries. Lookups filter on the full hash inside the leaf.
- Empty leaves are represented by the single empty-leaf constant (6.3) and have no file. The
  tree is sparse in the filesystem sense: only buckets with at least one record have a file.

```
depth 0                         root
                              /      \
depth 1                    N(0)      N(1)          interior nodes: 32-byte hashes
                          /   \      /   \         held in the node table
depth 2                N(00) N(01) N(10) N(11)
                          ...
depth 15             ... 2^15 nodes ...
depth 16         leaf(0000) leaf(0001) ... leaf(ffff)   bucket files, JSON Lines
```

### 5.2 Why depth 16

- It is the maximum shard width the wire protocol can express: `shardBitmask` is a 16-bit
  value with contiguous high bits, so the finest possible shard is one bucket. A tree
  deeper than 16 would have shard boundaries that cut through a node's own subtree, which
  makes export and proof logic strictly harder for no benefit.
- The 16-bit bucket is the unit that already has a wire meaning (the shard mask), and a
  16-way fan-out per path component is the layout of section 7.
- It bounds the file count at 65,536, which is comfortable on Linux, macOS and Windows,
  and bounds the node table at 5 MiB, which is comfortable on any node including a
  single-board computer.
- Sharding, not a deeper tree, is the scaling mechanism past roughly 10^8 records on one
  node; the size table is section 18 and the deeper-tree option is section 23, item 3.

The depth is recorded in `meta.dqvn` and in the checkpoint. Changing it is a storage format
version change with a migration, not a runtime option.

### 5.3 Distribution assumption and defense

Uniformity of Argon2id output is assumed. It is not merely assumed for load balancing; it is
the reason the bucket sizes can be predicted by a Poisson model with mean `records / 65536`,
and the capacity numbers in section 18 use that. The assumption holds for *honest* input
because the match string has fields the submitter cannot choose freely for a second party, so
the hash of a real QSO is a random draw.

It does *not* hold against a deliberate attacker. To land a record in a chosen 16-bit bucket,
an attacker generates candidate inputs and grinds until their hashes share that prefix:
expected `2^16 = 65,536` Argon2id evaluations, not one. At the current ratchet (2 iterations, 512 MiB)
that is 65,536 memory-hard evaluations, a serious but not prohibitive amount of compute for a
determined attacker, and exactly the kind of cost the parameterized hash exists to impose. The
storage defenses are therefore proportional and do not assume the attack away:

- The per-bucket entry cap (`node.maxEntriesPerBucket`) refuses more entries to one bucket,
  so the attack can fill buckets but cannot make any one unbounded.
- Age eviction (16.2, M8/M14) removes the attacker's records once the network's cutoff passes
  them, so the grinding has to be repeated to keep a bucket full, which changes a one-time cost
  into a sustained one.
- Compaction (16.5) keeps a bloated bucket from dragging its neighbors through rewrites, so
  the attack costs the attacker work and the node I/O proportional to its own junk, not to the
  whole store.
- A further step, if the test network measures a sustained skew, is a per-bucket rate limit by
  source identity (an M14 anti-spam measure); it is not part of the storage format and is
  noted here only so the storage bounds are known to be the first line, not the only line.

### 5.4 What the node knows, and what it does not

A stored submission is opaque apart from its clear-text fields. The node sees the match hash,
the revision, the keypart, the encrypted payload, the callsign key fingerprint and the signed
frame header. It does not see the callsigns, band, mode, the QSO date, or the Argon2id profile
and salt that produced the match hash. Two consequences the storage must honor:

- **There is no per-year partition.** The client selects the hash profile by QSO date
  (`proposal.md` Part 4), but the resulting hash does not reveal the year to the node, and the
  node has no way to tell which profile was used. The tree is one namespace over all years;
  `meta.dqvn` records the format, not a salt or a year. A design that partitioned storage by
  year would need the node to recover a value it is specifically denied.
- **No index may be keyed by a hidden field.** The only key the node has is the match hash.
  Everything else it might want to report about a record it must learn from a match, not from
  the store.

This is also why age eviction (16.2) uses the signed frame `issuedAt` and not the QSO date:
the latter is not available before a match, and the storage layer never decrypts.

## 6. Node hashing

All hashes are SHA-256. Domain separation and length prefixes make every value a distinct
hash input, so a node value cannot be reinterpreted as a leaf, or vice versa.

### 6.1 Entry identity

```
entry_id = SHA256( "dqvn-entry-v1"       || 0x00
                 || match_hash            (32 bytes raw)
                 || revision              (u64 big-endian)
                 || fingerprint           (32 bytes raw, callsign key fingerprint)
                 || keypart               (32 bytes raw)
                 || payload_signature )   (96 bytes raw)
```

`match_hash`, `fingerprint` and `keypart` are the decoded bytes, not their base64 text. The
`payload_signature` is the callsign key's fixed 96-byte IEEE P1363 signature (`r||s`,
zero-padded), which `Qso::create_submissions()` computes
over the **plaintext** award payload (`my_call`, `their_call`, `utc_date`, `band`, `mode`,
`awards`), not over the ciphertext.  The ECDSA message digest for that P-384 signature is
SHA-384; the key fingerprint and every node hash in this section are SHA-256.  That makes
it the content commitment of the award data, and it gives the id three properties the
design needs:

- It is **stable across re-encryption.** A retransmission that encrypts the same award data
  with a fresh IV has a different ciphertext but the same signature, so it is the same entry.
- It **changes exactly when the award data changes** (for a fixed match hash, the other signed
  fields are fixed), so a changed award is never silently collapsed into the old record under
  one id.
- It is **deterministic** under P-384.  Signatures are low-S canonicalized (the signer emits `s
  <= n/2` and the verifier rejects `s > n/2`), and signing is always deterministic
  (`nonce-type:1`; there is no random-nonce option), so two independent framings of the same
  award produce one id rather than two.

The exclusions are as important:

- **The frame header is excluded** (`msgId`, `src`, `dest`, `nonce`, `issuedAt`, `seenBy`,
  TTL, `sourceRoute`). Relays change `seenBy`, `ttl` and `sourceRoute`; a reframing changes
  `msgId` and `nonce`; if any were in the id, two nodes would compute different ids for one
  record and never converge.
- **`issuedAt` is excluded too, and is a separate register.** It is signed and identical
  across relays, but a client that reframes a late retransmission signs a new one. Putting it
  in the id would turn every reframing into a second stored copy of the same award. Instead,
  the *stored copy* for an id is the frame with the greatest `issuedAt` seen, and the leaf
  digest commits to that value as well as the id (6.2). A later copy replaces the line; a
  copy with an equal or earlier time is a duplicate. This is a last-writer-wins register
  ordered by the sender's signed time, so it is deterministic and commutative.
- **The ciphertext is excluded.** It carries a fresh random IV and is transport, not identity;
  both copies decrypt to the same award data under the same match key.
- **The transmitting or relaying node id is nowhere.** A record is identified by the
  submission, not by who handed it over. The node that first stored it is not knowable by a
  node that received it by sync, and the submitting node is the frame's `src`, which is
  header. Authenticity comes from the callsign and frame signatures; provenance from M8.

The time register uses the **greatest** time, not the earliest. The earliest is not
order-independent once eviction exists: with two copies at `t1 < cutoff < t2`, a node that
merges first would use `t1` and evict, while a node that evicts first and then receives the
`t2` copy would accept it (it is younger than the cutoff) and keep it, so the two orders reach
different sets. Taking the greatest time is commutative with that accept rule: whichever order
the operations arrive in, the survivor is the youngest copy, and every node that has seen both
agrees. The practical meaning is that a record lives until the *last* transmission of it is
older than the cutoff, which is the honest reading of "how long has this been around": a
sender that keeps reframing it is re-asserting it, and each re-assertion is signed and
clock-checked.

Two consequences to state plainly:

- A retransmission with unchanged award data is one entry, even if re-encrypted, and a late
  reframe only moves its time register. This is the storage behavior DQ2 wants.
- A changed award under the *same* revision has a different signature and therefore a different
  id. The local submission path still NACKs it as a duplicate by the `(matchHash, revision,
  fingerprint)` rule, which is the signal to the client to bump the revision (DQ11, M10). If
  two nodes accepted two such framings before either NACKed, sync stores both ids; M6 must
  treat equal revisions with different ids as a client error and choose deterministically (by
  the stored `issuedAt`) rather than silently picking one.

### 6.2 Leaf digest

A non-empty leaf commits to its position, its size and its exact *effective* entry set: the
entries at or above the applied eviction cutoff (16.2) and not disqualified (16.3). Both
exclusions are M8/M14; in M5 the filter is empty and every stored entry is effective. When
they exist they are shared, signed state, not local policy, so every node filters the same way.
An empty effective set uses the constant of section 6.3:

```
leaf_digest(bucket, [(entry_id, stored_issued_at)] sorted by entry_id) =
    SHA256( "dqvn-leaf-v1"      || 0x01
          || bucket             (u16 big-endian)
          || entry_count        (u64 big-endian)
          || for each: entry_id (32 bytes) || issued_at (u64 big-endian) )
```

The `issued_at` term is the stored copy's time register (6.1), so two nodes that hold the same
ids but different stored copies (different times) have different leaf digests and exchange the
records until the younger copy wins everywhere. The sort is by id and is total; the time does
not affect the order, so the encoding is unambiguous.

The sort is required and is why the leaf digest is independent of arrival order. So is the
time register: the stored copy is the one with the greatest `issuedAt`, and maximum is
commutative, so two nodes that saw the same copies in different orders store the same time.
This is the property that makes anti-entropy work: two nodes with the same set of entries must
produce the same leaf digest, and therefore the same root, or a sync pass would never
terminate.
Including `bucket` binds the value to its position, so a leaf digest computed for one bucket
cannot be presented as the value at another, even by a malicious prover. The count prefix is
redundant with fixed 32-byte elements but makes the encoding unambiguous without relying on
that.

### 6.3 Empty subtree and the default table

An empty bucket has one designated value, a compile-time constant with no bucket id in it:

```
EMPTY_LEAF = SHA256( "dqvn-empty-leaf-v1" || 0x00 )
Z[D]       = EMPTY_LEAF
Z[d]       = node_hash(d, Z[d+1], Z[d+1])   for d = D-1 .. 0
```

The definition is by cases and the cases are exclusive: a bucket with zero entries has the
value `EMPTY_LEAF` and nothing else, so `leaf_digest` of 6.2 is defined only for
`entry_count >= 1`. A header-only file (a compaction that left no survivors, or a crash before
the first append) is therefore the empty bucket, and a reader that finds one reports the
constant rather than hashing a zero-entry string.

`Z[d]` is the hash of an all-empty subtree of height `d+1`; `Z[0]` is the root of a completely
empty tree. The 17-entry table is computed once at startup and is used for two things:
deciding whether a node value is "the default" (so an empty bucket is represented and
comparable like any other, and exclusion is a value rather than an absence), and seeding the
tree. Because all-empty subtrees are the same value wherever they appear, this is a single
table, not a per-bucket expansion; the empty case is the only case with a position-independent
value, and it is the one in which position does not matter.

Note the deliberate asymmetry: a *non-empty* leaf includes its bucket id (6.2) and an *empty*
leaf does not (it is a constant). An attacker cannot exploit this. To move a non-empty leaf to
another position, they must recompute the digest with the other bucket id, which changes the
value; to substitute an empty leaf, they assert emptiness, which is exactly what the constant
means. Section 6.4's interior level binding closes the remaining degree of freedom.

### 6.4 Interior node

```
node_hash(level, left, right) =
    SHA256( "dqvn-node-v1" || 0x01 || u8(level) || left || right )
```

`level` is the depth of the node itself (0 for the root). Including it prevents a subtree at
one depth from being substituted for a subtree at another depth, which matters when a proof
is checked against a root at a different `rootDepth` after a shard split. Path binding of
leaves plus level binding of interior nodes is enough: a subtree hash is a function of the
multiset of (bucket, entry set) pairs beneath it and of the shape above them.

### 6.5 Root and shard root

The root hash is `node_hash` at level 0 for an unsharded node. A sharded node computes and
maintains node values at levels `rootDepth..D` only, and reports the value at `rootDepth` as
its shard root; levels above `rootDepth` are outside its responsibility, are not maintained,
and are not allocated in its node table. The table is therefore indexed relative to the
shard: `index(level, pos) = pos + (2^(level - rootDepth) - 1)` for
`rootDepth <= level < D`, so a shard at depth `d` holds `2^(D-d)-1` interior nodes (at most
65,535 for an unsharded node) and `2^(D-d)` leaf digests. A shard serving one bucket holds no
interior nodes at all.
All sync messages carry `shardBitmask` and `shardValue`, and the depth of the shard root
follows from the mask as `popcount(shardBitmask)`; the depth is not carried, because the mask
determines it and a second copy could only disagree (13). A sync session is only ever opened
with a peer that advertises the same shard, because comparing the value at level 4
on one side with the value at level 6 on the other is meaningless; a request that arrives for a
shard the responder does not serve is `ERR_SYNC_UNAVAILABLE` (13.3), and there is no
"mismatch" error and no relay of sync messages. Section 8.1 gives the table layout for a
sharded node, which is smaller than an unsharded one's and never larger.

### 6.6 What the hashes authenticate, and what they do not

The tree hashes are an index integrity mechanism. A record's authenticity comes from the
message signature and the TOFU rules of `protocol.md`, never from the Merkle tree. This
distinction is deliberate and has two consequences:

- A peer can lie about its hashes and serve any bucket contents it likes. The receiver
  validates each received `qsoSubmission_v1` independently and inserts what passes, so a lie
  costs convergence, not data integrity. Detection of a lying peer is a reputation matter
  (M8), not a Merkle matter.
- An inclusion proof generated from the node table proves "this entry is in the tree whose
  root hash is R". Whether R itself means anything to a third party requires that R be
  signed or announced in a way the third party trusts. That is future work (section 23),
  and the proof API is designed so it can be added without changing the storage format.

## 7. On-disk layout

```
<configdir>/submissions/
  meta.dqvn                 format magic, version, tree depth, creation time
  nodes.dqvn                checkpoint: epoch, node-table dump, CRC32C
  journal.dqvn              write-ahead journal since the checkpoint
  writer.lock               flock(LOCK_EX) held by the mutator while active (22.1)
  tmp/                      temp files for atomic replace (same filesystem)
  control.sock              local control channel (22.1); POSIX, pipe on Windows,
                            or in /tmp when the root is too deep for a socket path
  dqnv/                     future M8/M14; see 16
    disqual.dqvn            disqualifications (16.3); not part of the tree
    evict.dqvn              eviction certificates (16.2); not part of the tree
  buckets/
    a/
      1/
        2/
          f.dqvn             bucket file for bucket id 0xa12f
    ...
```

The bucket id is spelled one hex nibble per path component, most significant first, with the
fourth nibble naming the file: bucket `0xa12f` is `buckets/a/1/2/f.dqvn`.

- The first three levels are directories of at most 16 entries, and the fourth level is a
  directory holding at most 16 files. The deepest directories number at most `16^3 = 4096`,
  and the files at most 65,536. Sixteen entries per directory is far below any filesystem's
  practical limit, the tree is shallow enough that no component is a long name, and an
  operator can read a hash prefix off a path one nibble at a time. A flat
  `buckets/a12f.dqvn` would also work at this count, but the nibble layout keeps every
  directory's linear scan trivial and makes a prefix range visible as a subtree.
- `dqnv/` holds the two policy files, which are siblings of the tree and not leaves: a
  disqualification is keyed by entry id and a certificate by a cutoff, neither by match hash,
  so neither has a place in the 16-bit key space and neither is counted in any leaf digest.
  Their combined digest is the `policyDigest` of 16.4.
- Bucket files are created on demand. Absence of a file means the bucket is empty, which is
  equivalent to a file present with zero records.
- `control.sock` is a runtime endpoint, not store data: it is created at startup (removed if a
  crash left it) and is never copied by `store-export`. On Windows the endpoint is a named pipe,
  so nothing appears in the directory; on POSIX a root too deep for a Unix socket path gets it
  at `/tmp/dqvn-ctl-<hash>.sock` instead (22.1), so nothing appears in the directory there
  either.
- `meta.dqvn` is written once at first use and replaced atomically on a format upgrade.
  Opening a store whose version or depth is unknown is a fatal startup error with a legible
  message, never a silent reinterpretation; the checkpoint's own version is a separate number,
  because a store can be re-checkpointed in a layout this build knows while the files beneath it
  are unchanged (8.2).  Its layout is 24 bytes,
  `magic "DQVNMETA" | u32 version | u32 depth | u64 created`, and the version this document
  specifies is 1 at depth 16.  This is the P-384 storage format: there is no migration from
  pre-P-384 Ed25519 state, the store restarts from scratch, and a bucket line carrying a
  non-96-byte payload signature is refused when decoded rather than reinterpreted.
  Every integer in every file of the store is big-endian
  (network byte order), the same order the hash inputs of section 6 use, so a value has one
  encoding on disk, in memory and inside a hash.
- `tmp/` is on the same filesystem as `buckets/`, so `rename()` is atomic. A leftover file
  there is a crashed compaction or checkpoint, is harmless, and is deleted at startup with
  a warning in the log. A compaction temp file is named for its bucket and seal, so a crash
  can tell which bucket it was rewriting; the killed process's 0-byte or partial file is
  simply discarded, never renamed into place because the rename is the last step.
- The single-writer `writer.lock` is a POSIX `flock` on POSIX and a `LockFileEx` exclusive
  lock on Windows, both behind `Platform`; the behavior the store depends on is only "a
  second open fails to acquire it", not the lock primitive.

### 7.1 Bucket file format

A bucket file is a JSON Lines document: one JSON object per line, LF terminated, UTF-8. The
first line is a header:

```jsonc
{"bk":"a12f","v":1,"n":143,"d":"<base64 32-byte leaf digest>","s":"<base64 8-byte seal>"}
```

Thereafter, one line per entry. The file is append-only during normal operation; the header is
rewritten only when compaction rewrites the file (9.6, 16.5). Because it is written once per
file, not once per append, the extra fields cost nothing on the hot path. They are a rollback
check, not the authority: on open after a crash they are compared with the node table, and the
seal (a random value created when the file is rewritten and carried in the journal record for
the compacted leaf) shows whether the rename that the journal expected actually happened.
Counts and digests also live in the node table, which is derived state (section 8.3), so a
disagreement between a bucket file and the node table is always repairable by rescanning the
file, and the file is always the authority on which entries exist.

### 7.2 Entry line

```jsonc
{"hash":"a12f...","submitted":1765000000,"msg":{
  "msgId":"...","msgType":"qsoSubmission_v1","src":"C_...","dest":"*",
  "issuedAt":1764999990,"nonce":"...",
  "payloadStr":"{\"matchHash\":\"...\",\"revision\":0,\"payload\":\"...\", ...}",
  "signature":"..."
}}
```

| Field | Type | Meaning |
|---|---|---|
| `hash` | hex, 64 digits | Full match hash; first key, checked cheaply by a reader. |
| `submitted` | integer | Local receipt time, unsigned. Diagnostic and anti-spam accounting only. |
| `msg` | object | The invariant, signed core of the frame; see below. |

`msg` is **not** the frame as it arrived. It is the subset the frame signature covers, and
nothing else: `msgId`, `msgType`, `src`, `dest`, `issuedAt`, `expiresAt` (when present),
`nonce`, `payloadStr` and `signature`. The mutable relay fields -- `ttl`, `seenBy`,
`sourceRoute` -- are stripped before storing, because every hop rewrites them and they are not
signed.

`payloadStr` replaces the wire header's base64 `payload` field. It is a JSON string whose value
is the decoded payload JSON exactly as it travelled, not a re-serialization of the parsed
object. The frame signature covers SHA-256 of those raw payload bytes, so a holder of the
source's public key re-verifies the signature from the stored line by hashing the string's
bytes, never by parsing and re-dumping the JSON; key order, whitespace and escape sequences are
therefore preserved. JSON string escaping doubles the payload's quotes and backslashes inside
the line, but payload values such as the base64 `matchHash` and `publicKeyFingerprint` are
directly searchable in the file. With this subset the frame signature can be re-verified from
the stored line by anyone holding the source's public key; with the whole frame it also could,
but the line would differ between two nodes that received the same record by different paths,
which defeats the point of a content-addressed store. `expiresAt` is kept when it was present
because it is in the signed input; omitting it when absent is correct, not a lost field.

An entry line is immutable once it is on disk, with one exception defined in 9.4: a later
reframing of the same id (a greater signed `issuedAt`) replaces the line, because the id's
time register is part of the leaf digest. A later revision, a different callsign key
fingerprint, or the complementary keypart of the other side is a *different* entry on its own
line, never a replacement. This is the whole point of the record being a set: the second side
of a QSO must be storable without touching the first side's line.

Why `submitted` is here and nothing else local is. It is the one fact the node knows that the
wire does not: when *this* node first held the entry. It is **not** the sender's `issuedAt` and
must never be set to it: `issuedAt` is already in `msg` as a signed fact, and copying it into
`submitted` would duplicate a value the node did not observe and lose the one it did. It is
used for two things, both diagnostic: an operator asking when a bucket grew, and M14's
anti-spam accounting of how long local junk has been present. It is never used for eviction,
which is driven by the signed `issuedAt` in the message header (16.2), because a local receipt
time differs between nodes and would make eviction non-convergent.

The source id and the issue time an operator might want for tracing are already present and
signed in `msg`: `msg.src` for the submitting client or node, `msg.issuedAt` for the signed
time. A local copy of either would be a second, unsigned authority for the same fact; the two
can disagree, and there is no rule for which wins. The rule is therefore: signed facts are
read from `msg`, local facts are only ever `submitted`, and no record comparison uses either
(the entry id of 6.1 excludes every header field and every local field).

### 7.3 Filesystem and permissions

- Directory mode 0755 and file mode 0644 are correct and are what the node creates. A
  submission holds no secret: the payload is encrypted and the callsigns are not recoverable,
  and the store is explicitly an open, inspectable record. Private permissions would only
  make an operator's `grep`, backup and `store-verify` harder and would suggest a
  confidentiality the format does not provide.
- The store does not follow symlinks when creating or opening a bucket file, so a local
  attacker cannot redirect a write. This is about write integrity, not secrecy. The refusal
  is part of the open rather than a check before it, so nothing can be swapped into the path
  in between: POSIX passes `O_NOFOLLOW`, and Windows -- which has no such flag -- opens the
  reparse point itself (`FILE_FLAG_OPEN_REPARSE_POINT`) and refuses the handle it gets when
  the file it names is one. It covers every file the store opens and not only the bucket
  files, because the journal, the checkpoint, the `tmp/` file a rewrite renames into place
  and `writer.lock` are no safer to redirect than a bucket is. A read gets the same
  treatment: a bucket path that is a symlink is reported as a damaged bucket (8.3, 9.1)
  rather than read through, and an operation that would write it is refused (9.4).
- The node refuses to start if the store root is not writable; that is fatal and legible, and
  it never silently degrades to memory-only operation.
- **The disk-space bounds are enforced by the store** (implemented; gh issues #41 and #42).
  The two keys are `node.storeMinFreeMiB`, the free space the filesystem holding the store
  must have, and `node.storeMaxMiB`, the store's own on-disk size, counted over the bucket
  files, the journal, the checkpoint and `meta.dqvn`. The rule has two halves:
    - **At startup, a violated bound is fatal.** `HashTree::open()` measures both bounds and
      throws with a message naming the key, the value it is set to and the shortfall, so a node
      that could not write refuses to start rather than coming up and refusing every write. The
      free-space half is checked before the recovery work, so a store below its floor fails
      without writing anything; the size half is checked again once the table describes what is
      on disk, because a store's size is only known then.
    - **While running, a violated bound pauses the store.** New entries are refused with
      `ERR_STORE_PAUSED` (305) and the same statement of the key and the shortfall, which is the
      answer a submission gets and the signal for the client to retry (DQ2). Nothing is deleted:
      reclamation is the local-policy deletion of 16.6, which is M8/M14, so a paused store stays
      paused until space is freed or the operator raises the bound.
  The check is taken on every new entry, so a store whose pressure has cleared accepts the next
  submission with no operator action and no timer in between, and every ten seconds by
  `StoreSpaceGuard`, so a paused store that nothing is being submitted to is noticed and logged
  as it clears.  The node opens the store before it installs its control channel or binds its
  listener, and arms the guard beside it, so both halves of the rule are live in the node: a
  store it cannot use stops the node before it serves anything, and one that reaches a bound
  while running pauses and resumes without an operator.  (The node's operator commands are
  T42; the submission handler is T25 and is landed, so a submission the node serves is
  written through `insert_or_append()`.)  A transition is logged once in
  each direction (entering at
  error, clearing at info); `HashTree::space_report()` carries the numbers. The `degraded` flag a
  peer would see in
  discovery (16.6) is **M8/M14**: it needs a field the protocol does not carry yet, which is why
  the enforcement is a refusal and a log line here rather than a new message.
  An operator setting `node.storeMaxMiB` should keep it clear of the checkpoint, because a
  store holds one from its first open and nothing reclaims the checkpoint's own bytes: a cap
  below the checkpoint's size is a store that refuses to open, since the checkpoint the open
  writes puts it past the cap before it holds a single record (8.2, 18).

## 8. In-memory model and consistency with disk

### 8.1 The node table

The node table is one 32-byte value per interior node, in level order:

```
index(level, pos) = 2^level - 1 + pos        // unsharded: pos in [0, 2^level)
```

- Levels 0..15: `2^16 - 1 = 65,535` interior nodes, 2,097,120 bytes.
- Level 16 is the leaves: 65,536 digests, 2,097,152 bytes.
- A sharded node holds only `rootDepth..D` and uses the shard-relative index of 6.5, so its
  table is at most this size and typically far smaller. Everything below is stated for the
  unsharded maximum; a sharded node scales down proportionally.
- Alongside it, a per-bucket metadata array: `u64 byteSize`, `u32 entryCount`, `u32 flags`
  (16 bytes per bucket, 1,048,576 bytes). It is not hashed; it is the in-memory mirror of the
  file that makes the baseline check of 8.3 and the damage test of 9.1 cheap. The per-file
  seal lives in the bucket header and in the journal, not here, because it is only needed
  while replaying a compaction; the checkpoint needs the committed length, not the seal.

The full table is 5 MiB (4 MiB hashed plus 1 MiB metadata), small enough to hold in memory on
every supported platform. It is the authoritative in-memory state of the tree during runtime.
Bucket contents are not in memory beyond the bucket index cache described in section 10.3.

### 8.2 Checkpoint and journal

Every integer in both files is big-endian, as everywhere in the store, and every hash is its
32 raw bytes rather than its hex or base64 text. The byte order of the machine writing the file
never enters into it: an integer is emitted and consumed as bytes, one at a time, so a node on a
big-endian host and one on a little-endian host produce and accept identical files. Nothing in
the store may move an integer to or from a file as a host word -- a `memcpy`, a union or a
pointer cast -- because that is the one way this could become host-dependent.

```
nodes.dqvn:
  char[8] magic "DQVNTREE" | u32 version=3 | u32 depth
  | u16 shardBitmask | u16 shardValue | u64 epoch | u64 nodeCount
  nodeCount * 32 bytes of node values, level order   // interior nodes, levels rootDepth..15
  u64 bucketCount                                    // non-empty buckets of the shard only
  bucketCount * { u16 bucket | u64 committedBytes | u64 entryCount
                | u32 flags | 32 bytes leafDigest }   // ascending bucket order
  u32 crc32c over every byte above
  // the policy files under dqnv/ are authoritative and are not duplicated here

journal.dqvn:
  repeated records, each:
    u32 length                                   // the bytes of the body that follow
    u64 epoch | u16 bucket | u64 entryCount | u64 committedBytes
    | u64 seal | 32 bytes leafDigest
    | u32 delCount | delCount * 32 bytes removed entry ids
    | u32 addCount | addCount * 32 bytes added entry ids
    | u32 updCount | updCount * 32 bytes entry ids whose stored copy was replaced
    u32 crc32c over the length field and the body
```

There is **one checkpoint layout, version 3**, and a store writes it whatever shard it serves: the
shard is always named, and a store that serves the whole tree names it as the shard at depth 0
with an empty mask and an empty value. A reader therefore never has to tell one shape of header
from another, and the shard is named by its mask and value alone: the depth of its root,
`rootDepth`, is `popcount(shardBitmask)`, which the mask already determines, so the header does not
carry a second copy of it that could disagree. The depth a restart comes back as is therefore the
one the last checkpoint's mask names (6.5, 14), and `move_to_root_depth()` (T16f) is durable
exactly when its checkpoint lands.

The `version` and `depth` of the checkpoint are the checkpoint's own version and the tree depth
(3 and 16), and they are deliberately separate from the store's format version in `meta.dqvn`:
the bucket files, the journal and `meta.dqvn` are unchanged by sharding, so it is the checkpoint's
layout alone that the number marks. A checkpoint of any other version, of another depth, or whose
`nodeCount` is not the table of the shard it names
(`2^(depth - popcount(shardBitmask)) - 1`), is not read: it is discarded in favour of a rebuild
from the bucket files, as any unreadable checkpoint is (8.3). That is also how a store written by
an older build is upgraded: the file is refused, the table is rebuilt from the files, which are
the authority on which entries exist, and the next checkpoint writes this layout, so the store is
rebuilt once rather than reinterpreted. The shard a checkpoint names must be one of the tree's: a
mask whose set bits are not contiguous from bit 15 down, or a value that sets a bit the mask does
not, is refused with the rest of the file, and so is a row for a bucket outside the shard,
because installing it would put a bucket the store does not serve into its table. `nodeCount`
covers the interior nodes only; a leaf lives in its bucket's row, and a bucket with no row is the
empty bucket, whose value is the constant of 6.3. That is
what keeps the file proportional to the records rather than to the 65,536 buckets, and it is why a
sharded node's checkpoint holds a smaller table (23, item 7). The `flags` word is written with
`dirty` cleared, because a bucket the checkpoint names is one whose file the checkpoint has just
synced (8.1).

The two departures the sketch above leaves open, and which the implementation fixes:

- **`length` counts the body only, and the `crc32c` covers the length field and the body.** A
  record whose length field is itself corrupt therefore fails the CRC rather than sending a
  reader to the wrong bytes, which is what makes a torn tail a single well-defined case.
- **`crc32c` is CRC32C (Castagnoli)** with the standard parameters: the polynomial `0x1EDC6F41`
  in its normal form, the initial remainder and the final xor both `0xFFFFFFFF`, and the input
  and the remainder reflected. It is the checksum a hardware `crc32c` instruction or a standard
  Castagnoli implementation produces for the same bytes. The checkpoint uses the same function
  over everything before its trailing CRC.

- Every record carries the exact `committedBytes` at which its bucket file ended, and the
  checkpoint stores the same value per non-empty bucket. This is the *baseline* the startup
  check needs: a file whose length differs from the baseline in either direction is a
  candidate for rescan, whether it grew (an append whose journal record was lost) or shrank
  (a compaction whose journal record was lost). A growth-only check cannot see a shrinkage.
- A commit that touches a set of buckets produces one journal record per touched bucket,
  written as a single batch (one `writev()` or one buffered write). DQ3 chose *no fsync in the
  submit path*, because a node that loses a record can re-sync it from a peer. The journal is a
  write-ahead record for *recovery from our own crash*, not a durability promise to the client,
  and the ordering it needs is order of writes, not fsync per commit: the journal batch is
  written after the bucket appends, so a crash that loses the journal is a crash that also lost
  (some of) the appends it described, and the baseline check repairs either direction.
  `fsync()` is called only at a checkpoint, and only after syncing every bucket file the
  checkpoint describes, so a checkpoint never commits a table entry whose bucket line is not
  yet on disk.
- In the record format above, `delCount` is non-zero only for a commit that removed entries
  (compaction, eviction); `updCount` for a commit that replaced the stored copy of an id with a
  later `issuedAt` (9.4). Replay applies removals, then additions, then updates -- though in
  practice a record has one kind -- and the record carries the post-commit `entryCount`,
  `committedBytes` and `leafDigest`, so replay trusts the digest and uses the id lists only for
  diagnostics and `verify --deep`.
- Replay at startup: load the checkpoint, then apply every journal record with
  `epoch > checkpoint.epoch`. A record carries the leaf digest it produced, so replay sets it
  and recomputes every interior node on the path to the root from the children. It does not
  need the entry set to do this, which is why the digest, not the id lists, is what replay
  trusts. Each digest is independently checked against a rescan whenever the bucket file is
  read (8.3, 9.1); a mismatch there is damage rather than a silent choice between memory and
  disk, so the bucket is reported as damaged and a sync repairs it. The id lists are used only
  to answer a disqualification or a `verify --deep`, not to rebuild the digest, so a compaction
  record replays correctly without replay having to know which entries survived.
- A journal is only ever replayed onto the checkpoint it was written against. A store with no
  checkpoint to load (a first start, a lost or corrupt checkpoint) has no state for the records
  to apply to, so the journal is discarded rather than replayed and the table is rebuilt from
  the bucket files (8.3). A record whose bucket was replayed or rebuilt is marked dirty, so the
  checkpoint that next names it syncs its file first.
- Recovery is then the sequence of 8.3: load the checkpoint, replay the journal onto it, and
  reconcile the table with the bucket files -- reading only the files whose committed length
  disagrees with the baseline, and marking a bucket whose file is missing while the table says
  it held entries as damaged. A table that had to be rebuilt from the files, or that had no
  checkpoint to load, is checkpointed before the open returns, so a store that lost its derived
  files pays the scan once rather than on every start.
- Checkpointing, in order: `fsync()` every dirty bucket file; write a new `nodes.tmp` from
  memory; `fsync()` it; `rename()` over `nodes.dqvn`; `fsync()` the directory; then
  truncate `journal.dqvn` to zero. The first step is what makes the checkpoint a statement about
  data that is actually durable; without it the table could name an entry whose line a power
  loss took, and a symmetric baseline check would only catch that after a rescan the
  checkpoint was meant to avoid. If a crash happens between the rename and the truncate,
  replay finds only records at epochs at or below the checkpoint's and skips them, so the
  operation is idempotent.
- A torn journal tail (a partial final record, or a length or CRC failure on the final record)
  is truncated back to the last complete record, logged at warn, and counted in diagnostics:
  the store's `TreeStats` carries `repairedTails` for the bucket tails of 9.4 and
  `repairedJournals` for the journal repairs and discards of this section, which the operator
  commands report (17, 22). Every earlier record is intact because records are self-delimiting
  with a length and a CRC.
  A record whose length or CRC is bad anywhere but the tail cannot be told from a record that
  was valid when written and was later corrupted, so the journal as a whole is not trusted:
  it is discarded in its entirety, and the bucket files, which are the authority, are then the
  only record (8.3). What 8.2 forbids is *partially believing* the file -- reading past a
  record it could not verify -- and discarding it whole satisfies that while leaving the node
  a repair rather than a start that refuses.
- Checkpoint cadence is measured in journal bytes, not records: a checkpoint is taken when
  `journal.dqvn` has grown by `node.checkpointJournalMiB` (default 16) or when
  `node.checkpointIntervalSec` (default 300) has passed, whichever comes first. The unit is
  bytes because the thing being bounded is *replay time*, and replay cost is proportional to
  journal bytes, not to the number of records the journal happens to describe (a record that
  touches one bucket costs one journal record; a batch that touches many costs many). A
  16 MiB journal replays in tens of milliseconds from the page cache; the checkpoint itself is
  the 4 MiB table plus 1 MiB of metadata of 8.1, written once, so the steady-state write cost
  is a 5 MiB append every 16 MiB of journal, about 30%. A per-record checkpoint would write
  5 MiB per record, and a fixed record count would bound the wrong quantity. The metadata is
  in the checkpoint rather than rebuilt by scanning 65,536 headers at load for the same
  reason: the load path is meant to be a sequential read plus a short replay, nothing more.

### 8.3 Which side is authoritative

The bucket file is the authority on *which entries exist*. The node table is a derived
index. Three consequences, all deliberate:

- A lost or corrupt checkpoint/journal is repaired by scanning all bucket files and
  recomputing the table (slow, minutes at 10^8 records, but correct and non-destructive).
  `dqvn-node-remote verify` exposes this as an operator command.
- A missing or shortened bucket file with a non-empty node-table leaf is a detected
  corruption: the leaf digest will not be the empty-leaf constant, and the per-bucket byte
  size recorded in memory (8.1) will not match the file on disk. Lookup therefore reports the
  bucket as damaged rather than as empty, and sync pulls the records from a peer. This is why
  the leaf digest is path-bound for non-empty buckets (6.2): the absence of a file cannot
  masquerade as an empty value, and a truncated file cannot masquerade as a short one.
- A bucket file's length differing from its `committedBytes` in the checkpoint (8.2) is
  repaired at startup by rescanning that bucket and recomputing its leaf and path. The check
  is symmetric and that matters: a *longer* file is an append whose journal record was lost,
  and a *shorter* one is a compaction whose journal record was lost. A growth-only check
  cannot see the second, which is why the baseline is a byte count stored in the checkpoint
  and in every journal record rather than an in-memory comparison.

### 8.4 Consistency invariants

Held at every point where the store is quiescent:

1. For every bucket file that exists, `leaf_digest(bucket, effective entries in file)` equals
   the leaf value in the node table (an empty effective set must be the empty-leaf constant).
   "Effective" means entries at or above the applied cutoff and not disqualified (M8/M14); an
   unevicted line may legitimately still be in the file until the next compaction, and the
   leaf already excludes it. Invariant 1 is *not* a claim that the file offset equals the
   size in memory, because a torn tail is legal until repaired.
2. Every interior node in the table equals `node_hash(level, left, right)` of its children.
3. The root is the value at level 0; a sharded node's shard root is the value at level
   `rootDepth`.
4. No entry appears twice in a bucket under the same entry id.

Invariant 2 is checked on every checkpoint write (cheap: 4 MiB of hashing) and by `store-verify`,
which recomputes the interior nodes from the leaf digests the node table already holds.
Invariant 1 is a statement about the bucket files, so it is checked by `store-verify --deep`,
which reads every bucket. Invariant 4 is enforced by the insert path (section 9.4) and re-checked
by `verify --deep`.

## 9. Operations

The requested operations appear here in order: 1 (lookup) and 2 (contains) are 9.1 and 9.2;
3 (insert a new match-hash node) and 4 (append) are 9.3 and 9.4, with 5 (insert or append) as
9.5; 6 (rebalancing) is 9.7, which says why there is none; 7 (storage operations for sync) is
12.2; 8 (messages for sync) is 13; 9 and 10 (shard split and join) are 14 and 15. Deletion,
which the mutable tree requires, is 9.6 and section 16.

The signatures below return a value or nothing, not a status: a failure is thrown (17), and an
outcome that is ordinary operation (a duplicate, a new match-hash node) is a returned value
rather than an exception. A store that cannot do what was asked throws, and the exception says
why.

### 9.1 Lookup by match hash

```
LookupResult lookup(const Hash256& match_hash);
```

1. `bucket = first 16 bits of match_hash`.
2. Read the bucket file if it exists; if the in-memory bucket index (section 10.3) is warm,
   use it to seek to the byte offsets of the relevant lines.
3. Return every *effective* entry whose `hash` equals the full match hash: an entry below the
   applied cutoff (16.2) or covered by a known disqualification (16.3), both M8/M14, is not
   returned, even if its line is still in the file because compaction has not run. The order is local arrival
   order, which differs between nodes and after a sync; the API makes no ordering guarantee,
   and a caller that needs one sorts by entry id.
4. If the file does not exist, return `not_found`; zero usable lines in an existing file is
   the same answer, because a header-only file is the empty bucket (6.3). Readers stop at the
   last LF, so a torn trailing line (a crash mid-append) is invisible to them before it is
   repaired, and the length compared below is the committed length through that LF, which is
   why a torn tail is not damage (8.4). If the file exists but that length differs from
   `committedBytes` in memory (8.2), or its leaf in the node table is neither the empty-leaf
   constant nor the digest of the lines actually read, return `damaged_bucket`; the caller
   logs it and requests a sync repair.

Cost: one bucket open plus a scan of the bucket, or an indexed seek. At the design target of
10^7 records a bucket is about 150 KB, which is well under a millisecond of sequential read on
an SSD; at 10^8 it is about 1.5 MB, one or two milliseconds. Either is dominated by the open,
which the bucket index cache cannot remove. Lookup is not on the matching hot path in the
sense that matters: a match scan (M6) reads each bucket once and compares all hashes in it,
which is the sequential case the layout is optimized for.

This operation should throw an exception when a request is made for a hash outside of the current
shard.

### 9.2 Is match hash present?

```
bool contains(const Hash256& match_hash) const;
```

The same bucket derivation as lookup. Return true if any *effective* entry has the full hash
(the same filter as 9.1). Because a bucket can be large, the implementation may use the bucket
index to answer without a full scan. The answer is a statement about *this node's* store; it
is not a network-wide answer, and the API comment must say so, because a negative answer from
one node says nothing about a peer's store.

This operation should throw an exception when a request is made for a hash outside of the current
shard.

### 9.3 Insert a new match-hash node

```
void insert(const Entry& entry, InsertOutcome& outcome);
```

"New match-hash node" is the case where the bucket does not yet contain any entry with this
full match hash. The steps are the same as append (9.4) up to the bucket write; the
distinction is only that the bucket index gains a new hash key, and the leaf digest changes by
the entry id alone. Section 4 already states that in format v1 a match-hash node is a
grouping inside the leaf, not a separate tree node, so no tree node is created for it.

This operation should throw an exception when an insert is attempted for a hash outside of the
current shard.

### 9.4 Append to an existing match-hash node

```
void append(const Entry& entry, InsertOutcome& outcome);
```

1. Derive the bucket and validate the entry structurally (the validator of T18; the store
   assumes a decoded, well-formed entry and refuses anything else rather than persisting it).
2. Compute `entry_id` (6.1). If an entry with that id exists in the bucket, compare the
   incoming `msg.issuedAt` with the stored one:
   - **greater**: the same award re-framed later. The stored copy becomes the incoming one,
     because the time register of 6.1 takes the greatest value. Mark the bucket for a replace
     and set the outcome to `updated`.
   - **equal or lower**: `duplicate`, with the stored entry returned, which is the ack path
     of DQ2. A lower time is an older copy of the same award and carries no new information.
3. Refuse the entry up front if `msg.issuedAt < applied_cutoff` (16.2) or a known
   disqualification covers its entry id (16.3), both M8/M14. A copy that would only lower the
   time is already handled above; a copy that would raise it is held to the cutoff like any
   other insertion. Same-shard check: if the match hash falls outside this node's shard, throw
   (9.3) rather than treating it as a store error.
4. Take `flock(LOCK_EX)` on the bucket file. (The writer lock in the store root is already held
   by the mutator; the per-bucket lock serializes an append against a second cooperating
   process and against a compaction of the same bucket.)
5. If the file is non-empty and its last byte is not LF, truncate back to the last LF and log
   a repaired-tail warning with the number of bytes discarded. This is the DQ4 repair rule and
   it happens before every append, not only at open, so a crash between two appends of one
   batch cannot merge two entries into one unparseable line.
6. Write the new line. For a **new id** this is the append of step 6 in 9.3: one `write()`,
   with the return value required to equal the line length, and a short write is a fatal store
   error rather than a retry that could interleave with another writer. For an **update** the
   file cannot simply be appended to, because that would leave two lines for one id; rewrite
   it to a temp file without the old line and with the new one, `fsync()` if the operation
   is a maintenance pass, then `rename()` over the original, exactly as `erase` does (9.6).
   Updates are rare (a retry after a lost ack) and a bucket is at most a few MB, so the cost
   is acceptable and the invariant "one line per id" stays exact.
7. Update the in-memory bucket index and the `leafDigest` (the id is unchanged, the stored
   time term changed), then propagate `node_hash(level, ...)` up the path to `rootDepth`,
   recording the new value for the journal. An update goes in the journal's `upd` list rather
   than its add or delete list (8.2), because replay needs the new digest and the id, not the
   direction of the change.
8. Release the bucket lock. There is no per-append fsync (DQ3): the ack to the client follows
   the *enqueue*, and durability of an individual append to power loss is not promised. What is
   promised is that the journal batch is written after the appends it describes, so recovery can
   always tell whether a line is present and fix the table either way (8.2, 8.3). A client that
   needs its submission preserved re-sends it and gets `duplicate`, which is the DQ3 tradeoff:
   the node syncs its own loss from a peer rather than paying an fsync per QSO.

This operation should throw an exception when an append is attempted for a hash outside of the
current shard.

### 9.5 Insert or append

```
void insert_or_append(const Entry& entry, InsertOutcome& outcome);
```

The only difference from 9.3/9.4 is the outcome enum: `new_hash`, `appended_hash`, `updated`,
`duplicate`, `rejected`. This is the API the submission handler (T25) uses; it does not need to
know whether the match hash was already present, only that the entry is stored, replaced a
stored copy with a later time, or is a duplicate.

A note on the duplicate key. Two checks exist and they are not the same key. The local
submission path rejects a record whose `(matchHash, revision, fingerprint)` is already
present *with different content* -- a different entry id, so the award data is not the one
already stored under that revision -- which is the DQ2 NACK and the client's duplicate
signal. A re-send of the record itself, with the same entry id, is not refused there: the
store's time register decides it, which is the second bullet below. The *store* dedupes on
the entry id of 6.1, which also carries the keypart and the callsign signature, and merges
the stored copy by the signed `issuedAt`:

- two sides of a QSO have different fingerprints and keyparts, so they are two ids;
- a re-encrypted retransmission of the same award has the same signature and therefore the
  same id, and if its `issuedAt` is greater it replaces the stored copy rather than adding one;
- an older copy (lower `issuedAt`) is a duplicate and is ignored;
- changed award data has a different signature and therefore a different id, which is the
  client telling the network that the content is not the same. Per DQ11/M10 it should have
  been a new revision, and the local NACK says so; if two nodes accepted the two framings, the
  two ids exist until the M6 match layer resolves them.

This is why the ciphertext and the frame header are excluded from the id (6.1): they are
transport, and including either would give two ids to one stored submission.

A batch form exists because one side of a QSO produces three entries and a client batch
produces thousands:

```
void insert_batch(const std::vector<Entry>& entries, std::vector<InsertOutcome>& outcomes);
```

The batch is applied in two phases. First, every entry is validated, its entry id computed,
and checked against the in-memory bucket index (10.3), the disqualification set, *and a
per-batch pending set of (bucket, entry id) pairs already seen in this batch*. The entry id is
the store's duplicate key, so a resend is caught here; the DQ2 `(matchHash, revision,
fingerprint)` NACK is a separate check the submission handler performs before calling the
store (9.5). Disqualified entries are resolved without disk I/O. The pending set is required:
the in-memory index is not updated until Phase 2 writes, so without it two identical entries
in one batch both pass Phase 1 and both are appended, breaking invariant 4 of 8.4. The first
occurrence wins and later ones are reported `duplicate`. Second, the surviving entries are grouped by bucket,
each bucket file is opened once, all lines are appended under one lock, and all touched leaves
are updated. This makes a thousand-QSO batch a few hundred opens rather than three thousand,
and it makes the journal batch a natural unit.

Crash safety across the batch: a crash mid-way leaves some buckets appended and the journal
empty, because the journal is written only after the whole batch's appends. On restart the
baseline check of section 8.3 finds the buckets whose length differs from `committedBytes`,
rescans them, and recomputes. Records that were appended but never journaled are therefore
recovered, which is the correct direction: a record present on disk is not lost because its
journal record did not make it.

This operation should reject (without an exception) the subset of entries attempted for a match
hash outside of the current shard.

### 9.6 Erasing

```
void erase(const Hash256& matchHash, const std::vector<Hash256>* entryIds, EvictReason reason);
```

The deletion primitive that sections 15 and 16 build on, listed here beside the insert
operations because it is the other half of "mutable". It removes the named entries (or every
entry for a match hash when `entryIds` is null) by compacting the one bucket they are in:
rewrite the survivors to a temp file, `fsync()` it (a maintenance operation may sync; only
the submit path may not), `rename()` over the bucket, rewrite the per-bucket header line with
the new count, digest and seal (section 7.1), recompute the in-memory leaf if any removed entry
was effective (otherwise the leaf is unchanged), and journal the removal. A bucket whose
effective set is empty is deleted rather than left as a header-only file, and its leaf becomes
the empty constant. `apply_certificate`, `apply_disqualification`, `publish_eviction` and the
local-policy path all call it; none of them has its own removal code. See 16.5 for the crash
rules and 19.2 for the recovery rows.

The removal is confined to `matchHash`. A bucket holds many match hashes, and the named ids are
looked up in that bucket rather than at a store-wide index, so an id is removed only when its
line is under the match hash the caller named: a named id that is stored in the same bucket
under *another* match hash is left alone, which is what keeps a sweep of one record from
deleting a record it was never aimed at. An id the caller names that the bucket does not hold
at all is not removed either.

What it refuses, because the removal is computed from the lines the file holds: a bucket whose
file cannot be parsed, one whose file is missing while the table says it held entries, and one
whose committed length disagrees with the table. Each of those is damage (8.3) and is repaired
by a sync, not by a rewrite that would commit whatever the disagreement is; the same three cases
are the ones `insert` refuses (9.4). Before the survivors are written, the digest of the entries
the file holds is checked against the leaf the table names, which is invariant 1 of 8.4 and
catches the one disagreement the length and parse checks cannot: a file of the right length
whose lines are not the ones the leaf commits to. An erasure that removes nothing is not an
error and not a rewrite: it logs and returns, because a policy sweep may name an entry a peer
never stored, and the epoch does not move.

### 9.7 Rebalancing

No structural rebalancing is ever needed, and there is no code for it. The reasons are in
section 11. The only data movement between nodes is a shard split or join (sections 14 and
15), which is an administrative, voted operation, not a response to imbalance inside a tree.

## 10. Performance model

### 10.1 Cost of the operations

| Operation | Disk work | Memory work |
|---|---|---|
| lookup, warm index | 1 open, 1 indexed read of the line range | hash map probe |
| lookup, cold index | 1 open, sequential scan of one bucket | build index entry |
| insert_or_append, batch | 1 append per bucket in the batch, amortized checkpoint | path recompute, 16 hashes |
| same-id reframe (update) | 1 bucket rewrite; rare (a retry) | path recompute, 16 hashes |
| journal commit | one batch record per touched bucket, no fsync (DQ3) | - |
| checkpoint | 4 MiB sequential write every 200k records | full-table hash check |
| lookup of a bucket range for sync | sequential scan of the bucket | leaf digest per bucket |
| root compare | none | 32-byte compare |
| level compare (span 6) | none | 64 child indexes, <= 320 bytes |
| space check (7.3) | 1 free-space query, 3 file sizes | pass over the metadata array |

### 10.2 Why SSD

The layout is chosen for a device where a random 4 KiB read costs a few tens of microseconds
and a sequential read runs at hundreds of MB/s. That makes two things true that would not be
on a spinning disk: a bucket scan is cheap even at 1.5 MB, and the path recompute per insert
does not need to write 16 interior nodes to disk because they are in memory. The design does
not depend on SSD for correctness: on a spinning disk it still works, with lookups taking tens
of milliseconds and the checkpoint write taking a rotation. The superseded design's
spinning-media optimizations (sequential only, one seek per bucket) are retained for the
bucket files, so a node on a spinning disk runs acceptably.

Write amplification per committed record, at the defaults: one bucket line (~1 KB, sequential,
appended), one journal record (~100 bytes plus 32 per entry id), and 4 MiB / 200k = ~20 bytes
of checkpoint. The SSD sees a few hundred bytes of extra write per KB of record, which is well
below the level where wear or write amplification matters for this workload.

### 10.3 Bucket index cache

A per-bucket map `match_hash -> [line offsets]`, built on first access by scanning the bucket
file and updated incrementally on append. An LRU holds the indexes of the most recently used
buckets in memory, keyed by bucket id, with a budget of `node.bucketIndexCacheMiB` (default
64). **M5 does not build it.** An operation reads the bucket file it touches -- the cold path
of 9.1, which is correct and cheap at the sizes of section 18 -- and the key is validated and
reserved. Whether it is worth building is a measurement of a real workload, because the cache
covers a shrinking fraction of a growing store while accesses are uniformly random (5.3); that
measurement is gh issue #39.
A bucket index is one 40-byte entry per distinct match hash: about 6 KB at 10^7 records
(mean 153 per bucket) and about 60 KB at 10^8 (mean 1,526), so 64 MiB holds roughly ten
thousand buckets at 10^7 and a thousand at 10^8 -- comfortably more than a validation scan of
a region touches at once.
The index is a pure cache: it is never authoritative and is discarded on shutdown. Its
correctness requirement is only that an append updates it before the next lookup can see the
new line, which the single-writer contract guarantees.

### 10.4 Which layers are cached, and what N should be

The design question is how many of the top layers are held in memory, and whether N should
scale dynamically. The answer for the current depth is unusually simple:

- **All 16 interior levels are always cached.** 65,535 nodes of 32 bytes is 2 MiB.
- **All 65,536 leaf digests are cached.** Another 2 MiB. They are as hot as the interior
  nodes: every lookup, insert and sync comparison reads one, and computing one from a bucket
  file is the expensive part of a cold access.
- **The full hashed table is 4 MiB** plus the 1 MiB metadata array (8.1). Counting the leaf
  level, the tree has 17 levels (0..16), so **N = 17**: the whole tree is cached and the
  "cache" is the table itself. The leaves are part of it, not a separate cache.

The general rule, if the depth changes or memory is tight, is

```
N = min( D + 1, floor( log2( ratio(B, 32) + 1 ) ) )   // N = levels 0..N-1 cached
```

where `N` counts cached levels from the root (level `D` is the leaves, so `N = D + 1` is the
whole tree), `B` is the cache budget in bytes and `ratio(B, 32) = B/32`. The node count in
levels 0..N-1 is `2^N - 1`, so the budget covers them when `2^N - 1 <= B/32`. Worked examples:

| Budget B | N | Levels cached | Bytes used |
|---|---|---|---|
| 1 MiB | 15 | 0..14 (interior only) | 1.0 MiB |
| 2 MiB | 16 | 0..15 (all interior) | 2 MiB |
| 4 MiB | 17 (capped) | 0..16 (whole tree) | 4 MiB |
| 8 MiB | 17 (capped) | 0..16 (whole tree) | 4 MiB |

N below 17 leaves some levels on disk, which is legal but slower; N below 15 would leave an
interior level that every path walk needs, so the configuration refuses `node.treeCacheMiB`
under 1 MiB rather than accept a pathological cache.

- **Should N scale dynamically?** At depth 16, no. The table is 4 MiB, the formula is exact at
  startup, and every level is used on every operation, so there is no state for a runtime
  policy to exploit: N = 17 is right for every store size and every workload. The configuration
  key `node.treeCacheMiB` (default 8) exists only so a memory-constrained node can trade
  latency for RAM; a value below 4 leaves part of the table on disk, and the node logs the
  reduced N once at startup. **M5 does not build that rule.** The store holds the whole table
  in memory whatever the budget says, so the key is validated (it must be at least 1 MiB) and
  reserved rather than acted on, and no reduced N is possible yet; a node that needs the
  partial cache is the node for which the rule is built, and it does not exist today.
- A future depth of 24 (section 23, item 3) has `2^25 - 1 = 33.5M` interior nodes, 1 GiB if
  fully materialized, so it cannot all be cached on a small node. There the formula with a 64 MiB
  budget gives N = 21: levels 0..20 in memory, the four levels 21..23 fetched on a path walk.
  Because a walk touches one node per level and the top levels are on every insert, N should
  then be *dynamic*: recomputed from the configured budget plus a per-level miss counter (raise
  N by one when level N misses more than 5% of accesses in the sampling window; lower it when
  the platform reports memory pressure). That rule is specified now so a depth change needs no
  new design; it is not needed for v1 and is not built.

## 11. Why no rebalancing is needed

The question "will rebalancing be needed?" has a structural answer and an operational one.

**Structurally, no.** A Merkle tree over a fixed key space is not a search tree. Its shape is a
function of the key width, not of the data: every leaf is at depth 16 by construction, and an
interior node has a defined value for every subtree designator, whether or not the subtree
holds data (an all-empty subtree is the precomputed default of 6.3). There is no rotation, no split, no
merge, no occupancy rule, and no height change, so there is nothing to rebalance. This is the
same reason a binary tree over fixed-width keys never rebalances, and it is true whether the
keys are uniformly distributed or not. A bucket that receives more records than another is a
*distribution* fact, not a structural defect: its leaf digest simply covers more entries, and
its file is bigger. Rotations could not move a record to a different bucket anyway, because a
record's bucket is determined by its own hash.

**Operationally, the thing that would need balancing is shard assignment, not tree shape.**
If more nodes volunteer for shard `0x00xx` than for `0xffxx`, the network has an imbalance of
*servers*, and the remedy is a shard split (section 14) or node movement, which `proposal.md`
Part 7 already describes as a voted decision. That is network scheduling, and this document
only guarantees that the storage can execute it: a split at any mask is a subtree export with
no data rewrite inside the tree, and a join is a union.

**The one skew that could matter** is a single bucket receiving an anomalous share of
records, which is the chosen-prefix attack of section 5.3. The defenses are proportional and
do not involve reshaping the tree: a per-bucket entry cap (`node.maxEntriesPerBucket`, default
1,000,000, refused with `ERR_BUCKET_FULL`), the age-based eviction of section 16 which bounds
how long junk accumulates, and compaction granularity (section 15) which keeps a bloated bucket
from dragging its neighbors through rewrites. If a bucket still sustains disproportionate load
at 10^8 records, the right response is a deeper tree (depth 20 or 24, a format version change
with an online migration script), not per-node rebalancing, because the depth is a property of
the whole shard and both sides of a match must agree on it.

## 12. Synchronization of two nodes

### 12.1 What "in sync" means

Two nodes that serve the same shard are in sync when they hold the same set of entries for
every bucket at or below `rootDepth`, and therefore the same shard root hash. Because entry
identity is the hash of the immutable payload fields (6.1), "same set" is well defined even
when the two nodes received the records in different orders, from different peers, with
different headers.

Neither local append order nor `submitted` time participates. This is the answer to
`plan-milestone-5.md` DQ6: the ordering is the Merkle tree, and a "since cursor" is not
needed for correctness. A cursor may still be used as a *hint* to make the common case
(recently missed records) cheaper than a full descent, but a full descent is always the
fallback and always correct.

### 12.2 The three-phase exchange

Every sync session between two nodes serving the same shard has the same shape.

**Phase A -- root probe.** Each side sends its shard root hash, `shardBitmask`, `shardValue`,
its root epoch (`rootEpoch`), its record count (`treeSizeRecords`), and (M8/M14)
its applied eviction cutoff and a `policyDigest` over its disqualifications and that cutoff
(16.4). The shard root's depth is `popcount(shardBitmask)`, so naming the mask names the depth:
the depth is not a field of the message. If the roots, the shard, the cutoff and the policy
digest all agree, the nodes are in
sync and the session ends; in M5 the last two are absent and only the roots and shard are
compared. The root covers the effective entry set; the policy digest covers the rules that
decide it, and neither implies the other. Counts are not compared, because two different sets
can have the same count. If the cutoffs differ, the node with the lower one applies the
certificate and sweeps before comparing (16.2), so the rest of the session runs on a shared
cutoff.

**Phase B -- level comparison.** If the roots differ, the two sides compare the children of
the differing node, level by level, until they reach the leaves. `span` is the number of levels
reported at once. It is chosen so that one message carries at most 64 child references
(4 KiB of hash at 64 bytes each when an interior hash is sent): `span = 2` compares four
grandchildren per node, `span = 6` reaches the leaves six levels down. The requester uses the
maximum safe span for the node `span = min(6, 16 - level)` and sends it in the request; the
responder uses the requested span. The span does not depend on either side's record count, so
the two peers always agree on it, and a sharded node's deeper root naturally caps the span by
the remaining depth.

- The requester names the node to compare by its `level` and `pos`, and sends the indexes of
  its non-empty children within the span (at most 64 numbers, each 0..63). The responder
  replies with all of its own non-empty children within the span under that node, each with
  its hash. The requester compares those values with its own and descends beneath every child
  whose value differs or that it lacks.
- For children the *responder* lacks, the requester offers its own subtree over the same
  message pair in the other direction: sync is symmetric, and both sides may fill gaps. That
  is what makes two partially partitioned nodes converge in one session rather than two.

**Phase C -- leaf transfer.** The requester asks for bucket ranges
(`bucketStart..bucketEnd`, at most `node.syncMaxBuckets` per request, default 8192) and the
responder streams the matching entries with pagination per DQ7: a budget of
`node.syncMaxRecords` and `node.syncMaxBytes`, a cursor in the response, and the rule that one
record over budget is still sent so a large record cannot wedge the walk. Records are inserted
through the normal `insert_or_append` path of the receiver, with the merge rules of 6.1 and
9.4 and none of the local NACK rule:

- an id the receiver lacks is inserted;
- an id it has with a **lower** stored `issuedAt` is replaced by the incoming copy (the time
  register takes the greater value), which changes the leaf digest and is the one case where
  sync modifies an existing line;
- an id it has with an equal or greater time is a duplicate and is ignored;
- a record below the receiver's applied cutoff or covered by a known disqualification
  (M8/M14) is not inserted.

The local `(matchHash, revision, fingerprint)` NACK is deliberately not applied on the sync
path: refusing there would let two nodes that received different framings keep different sets
forever. Records are not re-flooded (DQ12).

**Summary-assisted catch-up.** The driver uses the summary mode instead of the compare
descent when the local store is empty, when the peer's count is known from its requests and
the local store holds less than half as many records, or when a compare response leaves at
least eight subtrees queued. A summary sweep asks for the shard's bucket space in fixed
ranges of at most `node.syncMaxBuckets` buckets (default 8192; eight requests cover the
unsharded tree) with no adaptive splitting or pagination. The requester compares each
returned `(bucket, count, leafDigest)` row with its own `HashTree::summaries()` output for
the same range; a missing bucket or differing leaf digest becomes a pending bucket for the
normal fetch wave, and a count difference with an equal digest is logged only. A summary
request carries no `rootHash`, so the responder uses a `treeSizeRecords` mismatch as its
disagreement signal for reverse sync. A summary range refused with
`ERR_SYNC_RANGE_INVALID` disables summary for that connection's passes and falls back to
the compare descent, so a requester with a wider `syncMaxBuckets` than the responder does
not abort the session.

**Correction and termination.** After inserting a response batch, the receiver recomputes its
affected leaf digests and its root. If the root now equals the peer's, the session is in sync;
if it differs, the receiver re-runs Phase B, which descends again only into what still differs.
Termination: every Phase C batch strictly increases the receiver's effective entry set or
reduces the number of differing nodes, both monotone under a fixed peer snapshot, and a fetch
never re-sends an entry the receiver would reject. With finite stores the process ends. A
session that makes no progress on three consecutive rounds declares the peer
`ERR_SYNC_DIVERGED` and backs off, which catches a peer whose reported hashes do not match the
data it serves.

### 12.3 Deleted entries during sync

Eviction (M8/M14) is the one thing that makes sync non-monotone, and section 16 removes the
problem at its source: eviction is a signed certificate, the effective cutoff is the shared
maximum over certificates, and every node applies the same cutoff to the same entries. A certificate is
exchanged in the probe before the roots are compared, so by the time Phase B runs the two sides
are looking at the same effective set. A peer's summary never deletes: a node deletes only
under its own applied cutoff, a certificate it has seen, or a disqualification.

### 12.4 Consistency: the snapshot rule

A sync pass must compare against one internally consistent view, because a comparison that
mixes hashes from two points in time can both loop and miss a record. Two rules:

- The store's node table is updated only by the single writer thread, and all hashes a sync
  pass reads are read from that thread (or from the table it published at a checkpoint). A
  batch that commits mid-pass changes the root; the pass uses the root it read at Phase A and
  finishes with whatever mismatch remains, caught by the next pass. It never mixes a leaf read
  from one epoch with a root from another in a way that could produce a false "in sync".
- Bucket file reads confirm, via `committedBytes` and the digests in the node table (8.2),
  that the file matches the expected leaf. A file that changed under the reader (because a
  commit appended to it) is re-read, or the bucket is deferred to the next pass; it is never
  silently combined.

These are the "stable snapshot" requirements that distributed Merkle-diff designs (for example
TigerBeetle's state sync) emphasize as more important than the hash function itself: a phantom
from a shifting snapshot is the main way a diff protocol loops or misses a key.

## 13. Synchronization messages (normative text in `protocol.md`)

Two message types, a request and a response, carry every phase of section 12: root probe, level
comparison, leaf fetch and the per-bucket summary. One pair rather than one per phase keeps a
session a stream of small frames and keeps the routing and validation rules in one place.
Both are **one hop**, sent only to a node that advertises the same shard (same
`shardBitmask` and `shardValue`, from which its root depth follows), validated like every other
frame, and signed by
the sending node. They are never relayed: a node outside the shard neither receives nor
forwards them. A request that names a shard the responder does not serve is answered with
`ERR_SYNC_UNAVAILABLE`, not relayed and not rejected as malformed.

Both types are on the **one hop** list in `protocol.md` "Routing semantics and `dest`", and on
the node-to-node-only list in "Message types by connection kind"; a client connection sends
neither and receives neither. The sections and field tables below are also in `protocol.md`,
which is the normative copy; this section keeps them beside the design they implement. The two
submission-validation errors are 207 and 208 in the 200 block. The sync errors that describe
the request are 209 and 210 there; the responder's internal and resource states are 302-305 in
the 300 block.

Fields marked **M8/M14** are absent until the eviction and disqualification work of section 16
lands. In M5 the fields are omitted, the responder treats them as absent, and both sides use
the M5 rules (no eviction, no disqualification); a message that includes them from a peer that
has not negotiated the feature is answered with `ERR_BAD_FIELD`.

### 13.1 `submissionsSyncReq_v1`

```jsonc
{
  "shardBitmask": 0,           // required, u16: same encoding as nodeHello/discovery
  "shardValue": 0,             // required, u16: the high bits this node serves
  "syncType": "probe",         // required: probe | compare | fetch | summary
  "rootEpoch": 184467,         // required, u64: epoch of the requester's applied root
  "rootHash": "<base64 32B>",  // required for probe/compare; absent otherwise
  "treeSizeRecords": 1000000,  // required, u64: records in the requester's shard
  "cutoff": 1764800000,        // optional, M8/M14: applied eviction cutoff (16.2)
  "policyDigest": "<b64 32B>", // optional, M8/M14: over disqualifications + cutoff (16.4)

  "compare": {                 // required iff syncType == "compare"
    "level": 4,                // required, popcount(shardBitmask)..16: depth of the node
    "pos": 2,                  // required, u32: position of the node at that level
    "span": 6,                 // required, 0..min(6, 16-level): children below level
    "children": [ 2, 5, 63 ]   // required: indexes of the requester's non-empty children
  },

  "fetch": {                   // required iff syncType == "fetch"
    "bucketStart": 4096,       // required, u16: first bucket id in the range
    "bucketEnd": 4607,         // required, u16: last bucket id, inclusive
    "cursor": "<opaque>"       // optional: absent on the first request of a range
  },

  "summary": {                 // required iff syncType == "summary"
    "bucketStart": 0,          // required, u16
    "bucketEnd": 65535         // required, u16, inclusive
  },

  "maxRecords": 512,           // optional, u32: response record budget, default syncMaxRecords
  "maxBytes": 262144           // optional, u32: response byte budget, default syncMaxBytes
}
```

| Field | Required | Meaning |
|---|---|---|
| `shardBitmask` | yes | The shard the requester serves, in the discovery encoding; popcount is the root depth. |
| `shardValue` | yes | The value of those bits. Must match the responder's, or `ERR_SYNC_UNAVAILABLE`. |
| `syncType` | yes | Which body is present and what the responder does. |
| `rootEpoch` | yes | The requester's checkpoint epoch; used for logs and loop detection, never for correctness. |
| `rootHash` | probe/compare | The requester's root over its shard. |
| `treeSizeRecords` | yes | Used for limits and logs; not compared and not used to derive `span`. |
| `cutoff` | M8/M14 | The requester's fully applied eviction cutoff. |
| `policyDigest` | M8/M14 | Digest of the requester's effective policy set. |
| `compare.level` | compare | The depth of the node whose `2^span` descendants are compared; `popcount(shardBitmask)..16`. |
| `compare.pos` | compare | The position of that node at `compare.level`, within the requester's shard. |
| `compare.span` | compare | Levels per compare, chosen in `0..min(6, 16 - level)`; responder uses it. |
| `compare.children` | compare | Ascending indexes of the requester's non-empty children under that node. |
| `fetch.bucketStart` / `bucketEnd` | fetch | Half-open range of bucket ids to stream, inclusive of both ends. |
| `fetch.cursor` | fetch | Opaque continuation from a previous `nextCursor`; absent on the first call. |
| `summary.bucketStart` / `bucketEnd` | summary | Range whose per-bucket counts and digests are wanted. |
| `maxRecords` | no | Response record budget; the responder clamps it to its own configured maximum. |
| `maxBytes` | no | Response byte budget; clamped to leave room for the frame header. |

- `probe` is the cheap check: the responder compares `rootHash`, `cutoff` and `policyDigest`
  and answers `inSync`. It is sent after a local commit that changes the root, and on
  reconnect, so a quiet store costs nothing.
- `compare` is the descent: the requester names the node by `level`, `pos` and `span`, and the
  responder answers with all its non-empty descendants at `level + span` under that node, as
  `childHashes`. The payload validator bounds `span` to `0..min(6, 16 - level)`, and the
  responder uses the requested span.
- `fetch` streams entries in bucket order, then entry id order, so a dropped connection resumes
  from `cursor` without a repeat or a gap.
- `summary` reports per-bucket `count` and `leafDigest`; it is what tells "the peer has a newer
  cutoff" apart from "the peer is missing a live record" (16.4).

### 13.2 `submissionsSyncResp_v1`

```jsonc
{
  "syncType": "probe",         // required: echoes the request
  "inSync": false,             // required for probe; absent otherwise
  "shardBitmask": 0,           // required
  "shardValue": 0,             // required
  "rootHash": "<b64 32B>",     // required: responder's root over its shard
  "rootEpoch": 184467,         // required: responder's applied epoch
  "cutoff": 1764800000,        // optional, M8/M14
  "policyDigest": "<b64 32B>", // optional, M8/M14

  "records": [                 // fetch: full entry lines, exactly as stored
    { "hash": "a12f...", "submitted": 1765000000, "msg": { ... } }
  ],

  "childHashes": [             // compare: the responder's non-empty children
    { "index": 2, "hash": "<b64 32B>" }
  ],

  "summaries": [               // summary: per-bucket counts and digests
    { "bucket": 4096, "count": 3, "leafDigest": "<b64 32B>" }
  ],

  "nextCursor": "<opaque>",    // optional: continuation for the next fetch; absent when done
  "maxRecords": 512,           // optional: what the responder applied, for logs
  "maxBytes": 262144           // optional: idem
}
```

| Field | Required | Meaning |
|---|---|---|
| `syncType` | yes | Echoes the request so the requester knows which body is present. |
| `inSync` | probe | True only if roots, cutoffs and policy digests all match. |
| `shardBitmask`, `shardValue` | yes | The responder's shard identity, checked against the request. |
| `rootHash` | yes | The responder's root over its shard. |
| `rootEpoch` | yes | The responder's applied epoch at the moment the body was built. |
| `cutoff` | M8/M14 | Responder's applied cutoff; a difference is fixed by certificate exchange |
| `policyDigest` | M8/M14 | The responder's effective policy digest. |
| `records` | fetch | Full stored entries (7.2), `msg` stripped to the signed core |
| `childHashes` | compare | Ascending indexes and 32-byte node values for all the responder's non-empty descendants at `level + span` under the requested node. |
| `summaries` | summary | Per-bucket `count` and `leafDigest`, in ascending bucket order. |
| `nextCursor` | fetch | Continuation token; absent means the requested range is exhausted. |
| `maxRecords`, `maxBytes` | no | What the responder actually applied, so a requester can adapt its next request. |

- A response carries at most one of `records`, `childHashes`, `summaries`; the requester knows
  which by `syncType`. Every response carries its shard identity and root, so the requester
  can check each round against one consistent responder state.
- `records` are full entries, not bare frames, so the receiver stores exactly what it fetched
  and a later sync of the same bucket transfers the same bytes. A bare frame would lose the
  local `submitted` value and force the receiver to rebuild the line. The `msg` inside is the
  signed core of 7.2, already stripped of the mutable relay fields, so two paths to the same
  record produce the same line. The receiver writes its own `submitted`; the sender's value is
  advisory and is overwritten, because the field means *this* node's receipt time.
- A response must fit one frame: `protocol.md` caps a frame at 1 MiB, so `maxBytes` is clamped
  to `1 MiB - overhead` by the responder whatever the request asks, and a single entry that
  exceeds the cap alone is refused at submission time by the size bound of DQ8.
- An empty `records` array with a `nextCursor` means "continue"; an empty array with no cursor
  means the range was genuinely empty, a fact the requester can act on because the tree commits
  to emptiness.

### 13.3 New error numbers

| Code | Name | Meaning |
|---|---|---|
| 209 | `ERR_SYNC_RANGE_INVALID` | bucket range, level or span out of bounds for the tree depth |
| 210 | `ERR_SYNC_UNAVAILABLE` | responder does not serve this shard or has no slot |
| 302 | `ERR_SYNC_BUSY` | responder is mid-checkpoint or compaction; retry |
| 303 | `ERR_SYNC_DIVERGED` | no progress in three rounds; hashes do not match data |
| 304 | `ERR_BUCKET_FULL` | per-bucket entry cap reached; submission refused |
| 305 | `ERR_STORE_PAUSED` | store is paused for maintenance or disk pressure; retry later (7.3, 22) |

There is no shard-mismatch error. A `qsoSubmission_v1` for another shard is valid and is
relayed; the receiving node simply does not store it (14.3). The only mismatch a sync message
can have is "this node does not serve your shard", and that is `ERR_SYNC_UNAVAILABLE`.

## 14. Shard splitting

### 14.1 Model

A shard is a subtree, not a byte range. The node serving shard `(mask, value)` at root depth
`d = popcount(mask)` is responsible for the node value at depth `d`. Splitting at the next bit

```
mask' = mask | (1 << (15 - d))       // take the next MSB
value0 = value    (bit d reads 0)     // one child
value1 = value | (1 << (15 - d))      // the other child
```

produces two shards at depth `d+1`, whose entries are exactly the buckets whose next bit is 0
or 1. No record changes its bucket, and no path in the tree changes: the two halves are the
left and right children of the node the old shard owned.

### 14.2 The operation

1. **Vote and assign.** `proposal.md` Part 7 requires a voted decision. The storage side only
   publishes a readiness report: the size in records and bytes of each half, so the vote has
   facts. This adds a field to the existing node discovery response (the `ShardReady` struct of
   section 17); it does not change the storage.
2. **Each side keeps its half.** A node that was serving the parent splits its own store by
   the new bit: it copies the buckets of its own half to a fresh store root (`export_shard`,
   which writes those bucket files byte for byte, because nothing about a bucket depends on
   the tree above it) and then retires the old root. The other half's buckets are left behind
   in the retired root, never deleted, so a crash during the split leaves the old store fully
   intact and the new one a subset that sync completes. A node that was not serving the parent
   instead takes an empty store at `d+1` and fills it by sync.
3. **Import and verify.** A node opening the fresh root rescans it (`store-import`), which
   builds its table from the bucket files and checks every leaf; or, if it is the sync case,
   it runs the normal section 12 exchange against any node of the new shard. No special message
   is needed: `rootDepth = d+1` and the same probe/compare/fetch converge it.
4. **Advertise the new depth.** Both nodes raise `rootDepth` to `d+1`, set `shardBitmask` to
   `mask'`, and keep only the new level set `d+1..D`. Levels `0..d` belonged to the parent's
   index; a fresh root simply does not have them, and an in-place node drops the stale ones,
   freeing `2^(d+1)-1` values. The data files of the owned half are untouched either way.
5. **Peers** learn of the split through the discovery messages they already handle, and dial
   the new shard when they need it. Clients are not involved: a client keeps the one node it
   connected to, and that node relays a submission for a shard it does not serve just as it
   does today. There is no per-shard client assignment to re-point.
6. **Retiring the old root is the only destructive step**, and it happens after the new root
   is open, verified and advertised *and* the donation pass of 14.3 has served anything the
   other shard lacked. It is not required for the node's own correctness once that pass is
   done, and an operator may keep the retired root offline as a backup. A node
   that keeps the old root on disk must not serve it: answering for the parent shard after
   advertising `d+1` is the stale-routing hazard. The subtle failure this replaces is a node
   that "exports its half" and keeps serving the other half from the same root; the store has
   no way to tell which half a request is for, so the only safe rule is one root, one shard.

### 14.3 Safety properties

- *No lost records.* The union of the two halves equals the parent before the split. Each side
  copies its own half file for file or fetches it by sync, and the old root is retired only
  after the new one is open and verified (step 6). A crash at any point leaves the old root
  complete, so nothing is lost; at worst the process is repeated on restart.
- *Donation before retirement.* A record in the half a node is giving away could be one only
  that node ever received (the peers were partitioned before the split). Before retiring, the
  old root is compared with the other shard's root, and the node serves (does not receive) any
  bucket the other shard lacks. On a healthy shard the comparison is equal and the pass is
  empty; on a partitioned one it is what keeps the split from dropping the minority's data. It
  is the same Phase B/Phase C machinery, with this node as the responder and the other shard as
  the requester.
- *No wrong-shard writes.* A node stores only submissions whose `matchHash` falls in its
  shard. The check is trivial: `qsoSubmission_v1` carries `matchHash` in the clear
  (protocol.md "QSO Submission"), so the receiver reads its first 16 bits on arrival and, if
  they are outside its shard, *relays the submission and does not store it*. It is not an
  error and not a rejection: the message is valid and is addressed to the whole network, and
  the nodes of that shard will ACK or NACK it with `qsoSubmissionAck_v1` (DQ2). A node outside
  the shard neither acks nor stores, which is exactly what "relay and ignore" means for a
  broadcast. The *blind* property is that the callsigns are not visible, not that the hash is
  not; the hash must be visible for the node to match against it at all.
- *Monotone idempotence.* Running a split twice, or a sync after a split, converges because
  every step is a set union or a filter by a bit.

## 15. Shard joining

Joining is the inverse: when a shard's peer count drops below the threshold of Part 7, two
adjacent shards merge into their parent.

1. **Assign** which node survives, by the same vote. The survivor sets `rootDepth` to `d - 1`
   and `shardBitmask` to the parent mask, which *grows* its maintained set to include one more
   level, `2^(d-1)` nodes; this is a memory operation, not a disk one.
2. **Merge by sync.** The survivor runs the section 12 exchange with every node of the other
   half, at the parent depth. Since both sides now compute a value at the parent depth, the
   descend finds every bucket the survivor lacks and fetches it. No special join message.
3. **The leaving node** evicts its store after the survivor confirms it has every bucket, with
   the same conditioned deletion as 14.2 step 6: it compacts bucket files whose summaries match
   the survivor's and then may delete its store directory. It stays a node (it may take a new
   shard or serve as a client-facing node); it must not keep answering as the old shard,
   because a stale node that did would become a routing hazard. If the survivor lags, the
   leaving node keeps the data and is marked `overlapping`, exactly as in a split, until the
   condition clears.
4. **Clients are not affected.** A client stays connected to the one node it chose; that node
   relays submissions for shards it does not serve, so a join changes which peer stores a
   record, never which node a client talks to. Client discovery finds *a* node, not a shard.
   The only client-visible effect is that a submission may take one more hop, which the flood
   and TTL rules already cover.

### 15.1 Split and join as one primitive

Both are expressible as "change `rootDepth` to `d'`, then run sync with the peers of the shard
at `d'`", and both are built from the same three pieces: `move_to_root_depth()`, the normal
sync driver, and the eviction of 9.6. A split with `d' = d + 1` copies or syncs the owned half
into a fresh root, donates the other half (14.3), and retires the old root; a join with
`d' = d - 1` adds the sibling's range by sync and drops the sibling once it is caught up. The
implementation should have one `move_to_root_depth(d')` plus the driver and the eviction path,
not two code paths; the difference in the tests is the data set, not the code.

## 16. Deletion, eviction and convergence

**Future work: M8 (trust) and M14 (anti-spam) for 16.2-16.4 and 16.6-16.7.** This section
exists because the tree is not append-only (section 1 and the user decision it records) and
because `proposal.md` constraint 13 requires untrusted QSOs to be expired and purged. The
design goal is that deletion is bounded, safe, and convergent, without a central authority.
The store implements the mutable tree, the per-bucket leaf recompute, `erase()` (9.6),
compaction (16.5) and the two disk-space bounds of 7.3, but none of the *policy*: no
certificate is published or accepted, no disqualification
is honored, no cutoff exists, and `storeRetentionDays` lands with the
policy that reads it, which keeps every retention path inert. What the bounds do is refuse,
not delete: the space they free is freed by an operator or a compaction. M8/M14 are
then a policy layer over an existing mechanism, not a storage rewrite.

### 16.1 Three kinds of deletion

| Kind | Trigger | Authority | Scope |
|---|---|---|---|
| Age eviction | `storeRetentionDays` | signed certificate, cutoff shared (16.2) | range below cutoff |
| Disqualification | `qsoDisqualification_v1` | entry's key or a trusted node key (M8) | one entry |
| Local policy | operator, disk pressure | the local operator | entry, bucket or range |

The first is the "old crust" mechanism in its simplest form and needs no new message. The
second is what makes spam removable network-wide and needs a message and a trust rule. The
third is what protects a single node and must *not* delete data the network considers valid;
it deletes only entries that are already past their horizon or that the node cannot store, and
it logs every such action.

### 16.2 Age eviction as a signed certificate (M8/M14)

The age cannot come from the match hash: it is a one-way Argon2id output, and the bucket
timestamp that went into it is exactly what the security argument requires not to be
recoverable from a stored record. Nor can it come from `submitted`, which is a local receipt
time that differs between nodes; two nodes would then evict different records and their roots
would differ forever.

The record does carry a second timestamp that both sides of a QSO already agree on: the
message header's `issuedAt`, which the sender signs, which both sides receive on the wire, and
which the node has already validated against its clock within `node.maxClockSkew` (default
60 s, `protocol.md` `ERR_CLOCK_SKEW_EXCEEDED`). But making each node compare that field to its
own `now` is what creates the disagreement: two clocks, two sweeps, two answers near the
boundary, and a root difference that a fetch cannot close because one side refuses the record.
The design removes the boundary instead of tolerating it.

**Eviction is stated, not inferred.** A node that has swept a range publishes a signed
`qsoEviction_v1`:

```jsonc
{
  "cutoff": 1764800000,     // entries with issuedAt < cutoff are evicted
  "issuedAt": 1764800060,   // when this statement was made
  "reason": "age"
}
```

The statement is signed by the publishing node's identity key, broadcast to node peers (it is
small and rare; it is never sent to clients) and stored in `dqnv/evict.dqvn`, a sibling of the
disqualification file with the same shape. The *effective*
cutoff at any node is the maximum `cutoff` among every valid certificate it has seen. That
value is shared state, not a local clock reading, so two nodes that have seen the same
certificates compute the same effective cutoff, apply it to the same entries and reach the same
root. There is no margin and no time-boundary window on the comparison.

The rules that make a certificate valid:

- `cutoff` must be at most `issuedAt - storeRetentionDays * 86400 - maxClockSkew`. A node may
  therefore only evict records that are already older than the network's retention floor; it
  cannot use a certificate to evict fresh data. This is what replaces the trust problem of
  "any node can delete everything": the most a certificate can do is age out what the network
  has already agreed is old.
- `issuedAt` is validated against the receiver's clock within `maxClockSkew`, exactly as any
  message's `issuedAt` is. A certificate dated in the future is refused.
- `storeRetentionDays` is a network parameter compared in `NetworkParams::compare()`
  (section 16.6); it is not a per-node whim, because a longer local retention would be
  overridden by the first peer's certificate and a shorter one would publish certificates the
  network accepts anyway. The parameter is the retention, full stop.
- The certificate set is monotone: certificates are never removed, so the effective cutoff is
  monotone non-decreasing and an entry, once evicted, stays evicted. A re-sent entry with
  `issuedAt < cutoff` is refused at insert time, which is what closes the resurrection hazard.
  A *re-assertion* with `issuedAt >= cutoff` is a later signed transmission of the same id
  (6.1); it is accepted and moves the id's time register forward, so the record lives until the
  last transmission is past the cutoff. That is the intended meaning of the aggressive re-send
  loophole: the sender must keep spending its own key and clock to keep its own record alive.

Why the cutoff is the only shared variable, and not a per-node clock: the local sweep computes
a *candidate* cutoff from its own clock and publishes it as a certificate. The candidate must
clear the retention floor and the skew check above, so a node whose clock is ahead cannot
publish a cutoff that evicts another node's fresh record; at worst it publishes one up to
`maxClockSkew` sooner than a peer would, and the peer adopts the same value when it sees the
certificate. Every node then applies the same cutoff to the same set, so the roots agree by
construction.

**Applying a certificate.** Learning a cutoff higher than the local applied cutoff is a
maintenance operation in two phases. First, every bucket that holds an entry below the cutoff
has its leaf recomputed over the survivors (6.2); the path to the root follows. That is the
phase that changes the root, and it is bounded by the buckets touched. Second, compaction
(16.5) may rewrite those bucket files to reclaim the space, at any later time; it does not
change the root, because the leaf already excluded the evicted entries. The node advertises
the applied cutoff once the *first* phase is complete, not when it has merely learned the
value, so a peer never compares against a half-updated root. An idle store's recompute phase
is a handful of leaf hashes; the expensive part is the optional compaction, which the ordinary
compaction schedule performs later.

**Bounded disagreement that remains.** Between a node publishing a certificate and a peer
receiving it, the two use different cutoffs and their roots differ on the affected entries. The
exchange of 12.2 sends the certificate set in the probe; the node with the lower applied cutoff
applies the newer certificate and sweeps, then re-probes. There is no data fetched and no record
re-sent, so the window costs a round trip, not bandwidth, and it closes on its own. This is the
one place where convergence lags and it is bounded by one probe plus one sweep, not by a time
margin.

Why not the payload's `utc_date`: the payload is encrypted and the node cannot read it before
a match. Why not a new plaintext field in `qsoSubmission_v1`: the message header's `issuedAt`
is already present, signed and receiver-validated, so no wire change is needed. The time
register of 6.1 limits what a submitter can do with it: a *backdated* reframing is an older
copy of the id and is ignored, so it cannot age a record out early; a *future* `issuedAt` is
refused by the clock check, so a record cannot be future-dated past retention; and a
re-assertion at the current time only extends the life of the sender's own record, at the cost
of one signed frame. No submitter can move another user's expiry, because each side's record
carries its own signed header.

### 16.3 Disqualification (M8)

A disqualification is a signed statement: "entry id X is invalid, signed by key K, reason R,
at time T". It is stored in `dqnv/disqual.dqvn`, a sibling of the eviction file and not part of
the tree (it is keyed by entry id, not by match hash), so `store-verify` and `store-export`
treat it as one more file. It is announced to peers and synced like the rest. The rules:

- A disqualification is valid if it is signed by the callsign key whose fingerprint is in the
  entry being disqualified, *or* by a node key whose trust weight is at or above the configured
  threshold (M8). It is *never* accepted from an arbitrary key, even when the entry's own
  signature does not verify here: "does not verify here" is not evidence that the entry is
  invalid, since a node may not yet have the callsign key (`callsignSigningKey_v1` not yet
  received), and accepting it would let any node delete any record.
- Every node that holds the entry removes it, and every node that later receives the entry
  refuses to store it for as long as the disqualification is known. That second half is the
  important one: without it, a peer that never heard of the disqualification re-sends the
  entry, it is re-inserted, and the entry resurrects. The disqualification is the tombstone,
  and the tombstone is what makes deletion propagate.
- It is immutable and kept forever (an entry id and a signature). Its own expiry is a future
  policy question (section 23); the storage cost is bounded by the number of disqualified
  entries, which is small compared with the records they remove.
- Applying one is a two-phase operation like a certificate: recompute the affected leaves and
  the root first, compact later. The disqualification is announced only after the recompute,
  for the same reason as 16.2.

### 16.4 What the comparison covers, and the policy digest (M8/M14)

The tree root covers every entry that is neither disqualified nor below the applied eviction
cutoff. Both exclusions are shared, signed statements (the disqualification set and the cutoff,
which is the maximum over certificates), so two nodes holding the same certificates and the
same entries compute the same root.
The probe carries, beside the root, a `policyDigest` over the sorted disqualification entry
ids and the applied cutoff, so two nodes with equal roots but different policy sets are not
reported as in sync; the policy sets are exchanged first and the roots are compared after
applying them.

The summary mode of `submissionsSyncResp_v1` returns, per bucket, `count` (entries currently
stored, including any not yet compacted) and `leafDigest` over the effective entries. A count
difference is expected when one side has applied a certificate and the other has not, and the
certificate exchange closes it; a `leafDigest` difference beyond that is a real content
difference, and the responder serves the bucket. The fetch path never sends an entry below the
receiver's applied cutoff or covered by a disqualification the receiver knows, so a peer's
stale copy cannot be re-inserted.

### 16.5 The authoritative "what exists"

Because deletion exists, the bucket file is no longer append-only, and three mechanisms are
needed and specified here:

- **Compaction.** Rewrite a bucket file to a temp file without the evicted entries, then
  `rename()` over the original (atomic, same directory). The leaf does not change: the digest
  already covers only effective entries (6.2), so compaction is a space reclamation and the
  implementation verifies the recomputed digest equals the stored one before the rename. This
  is a useful invariant, not bookkeeping -- a mismatch means the filter in 6.2 is wrong.
  Compaction is triggered per bucket by `node.compactionThreshold` (default: dead bytes --
  uncommitted tails in M5, evicted entries in M8/M14 -- exceed 20 percent of the file, or the
  file exceeds `node.maxBucketBytes`, default 64 MiB), by a periodic pass, and by operator
  command. In M5 the only dead bytes are those a crash left past the last line of a bucket
  file; the eviction share of the trigger is inert until M8/M14. It runs on the store mutator.
  **M5 runs it only when asked.** `compact()` compacts the buckets it is given, and with no
  list it compacts the ones the trigger selects; nothing calls it on a schedule, because until
  eviction exists there is nothing a periodic pass could reclaim that the next append does not
  already cut back. The periodic pass, and with it the trigger's place in the commit path,
  arrives with the eviction policy of M8/M14. Until then the trigger is what an operator's
  `store-compact` with no bucket list applies (22), and a bucket with no dead bytes is left
  alone whichever way it was selected.
- **Journaling the removal.** A journal record with the new `committedBytes`, the removed list
  and the new header's seal is written for each compacted bucket. Replay uses `committedBytes`
  and the seal to reproduce the post-compaction file state; it does not need the surviving ids,
  because the leaf value is unchanged and the ids are only for diagnostics and
  `verify --deep`. Replay of a compaction record after the rename has already happened is
  idempotent because the seal identifies the file it expects and `committedBytes` matches it.
- **Crash window.** If a crash happens after the rename but before the journal record, the
  bucket file is authoritative and the startup baseline check (8.3) finds the shorter file,
  rescans it, and recomputes the leaf -- so the removal is not lost. If it happens before the rename,
  the temp file is orphaned, the original is intact, and the removal is retried. There is no
  ordering in which the survivors are lost: the renamed file always contains every survivor,
  and the original contains a superset of them. Two cases the shapes above do not cover, stated
  because the implementation has to pick a behavior for them:
    - A compaction that removes *no line* -- in M5, every one, since only tail bytes are dead --
      rewrites the file to the same length with a new seal. A lost journal record for it is
      therefore invisible to the baseline check, and does not need to be visible: the file the
      record names and the file on disk hold the same entries, so the state is the same either
      way, and only the seal tells the two apart. The seal is recorded so that is knowable, not
      because anything must act on it.
    - A bucket whose last effective entry is erased is *deleted* (9.6). A crash after the
      deletion but before its journal record leaves the file gone and the table, which a
      checkpoint still describes, saying the bucket held entries: the baseline check reports
      damage (8.3) rather than a removal, and a sync then fetches the records back. That is the
      resurrection hazard 16.2 names, and it is why deletion is not convergent in M5 and why the
      cutoff, not the file's absence, is what makes it so in M8/M14. An erasure syncs the file it
      replaced and the directory the name lived in (9.6), which narrows this window to a power
      loss between two syscalls rather than tolerating it.

### 16.6 Boundedness

Without a bound, "deletion is allowed" is a loophole for denial of service in the other
direction: a peer could claim everything is spam. The bounds:

- All four bounds below are the store's business, and two of them are **implemented**:
  `node.storeMinFreeMiB` and `node.storeMaxMiB` are read and enforced by `HashTree`, as 7.3
  states, with the refusal a full bucket gets (`ERR_BUCKET_FULL`, 11) and the per-peer sync
  budgets `node.syncMaxRecords` and `node.syncMaxBytes`, which the sync handler (T32) enforces
  on the wire. What stays M8/M14 is the *reclamation* those bounds are meant to drive: erasing
  what the size cap forces out, the `degraded` flag a peer reads in discovery, and
  `storeRetentionDays`, whose certificates produce the entries a reclamation removes. A store
  over its cap therefore refuses new entries until an operator frees space or raises the bound,
  and nothing deletes records on its own.
- The retention is a configuration value, not a per-node whim, and is published in the node's
  `networkParams` as `storeRetentionDays` so two peers agree on it before sync. Because
  `protocol.md` says unknown `networkParams` fields are ignored, this needs a matching check in
  `NetworkParams::compare()` (the same place `bucketSize_min` is compared): a retention that
  differs at all is `ERR_NETWORK_MISMATCH`. Zero means the network keeps everything and no
  node publishes a certificate; because the cutoff is shared, it is a network-wide setting
  rather than a local one, and a zero-retention node cannot sync with an evicting network (its
  peers would sweep it through certificates it refuses, so the roots could never agree). The
  default is zero, which keeps the feature off until the network decides to turn it on. The key
  lands with the certificates that read it, not in M5: a key nothing consults, and a
  `NetworkParams::compare()` rule for a field no M5 message carries, would be a rule no test
  could state.
- A certificate can only evict what is already past the retention floor (16.2), so the
  strongest certificate a hostile node can publish removes what the network had already agreed
  to remove; it cannot reach a fresh record.
- Disqualification requires a signature from one of the keys in 16.3; an unsigned
  "delete everything" statement is not a message type.
- Local policy deletion of data the network still considers valid is allowed only to keep the
  node under `node.storeMaxMiB`; it is logged with counts and entry ids, and the node reports
  itself as `degraded` in discovery so peers do not treat its summary as authoritative for
  repairs. A degraded node is repaired by sync when the pressure clears. **M8/M14**, except for
  the part that is already built: the bounds themselves are enforced, as 7.3 states -- the store
  refuses to open past a bound and refuses new entries while one is violated, which is a pause
  rather than a deletion. What is missing here is the reclamation this row describes (deleting
  what the cap forces out) and the `degraded` flag in discovery, which needs a protocol field.

### 16.7 Does deletion break the "hashes authenticate" claim?

No, and the section states it so the two are not conflated. The tree commits to the *current*
set; eviction changes the set and therefore the root, deliberately. An inclusion proof is a
proof about the set at the epoch it was made. A node that wants to prove "this entry was in the
tree at epoch E" retains the checkpoint's root at E (checkpoints are cheap and retainable), and
the proof is against that root. This is the same relationship a log-structured store has with
its snapshots, and it is why the checkpoint is kept as a named epoch rather than only as a
rolling file.

## 17. API surface

`lib/include/HashTree.h`, LGPLv3 only. All functions are called from the single store
mutator per 19.1, which under DQ5 is the node's io_context thread; the node marshals
asynchronous requests into it. No function takes a lock internally that the mutator does not
already hold, and the header says so.

```cpp
class HashTree
{
public:
    enum class EvictReason { Age, Disqualified, LocalPolicy, ShardMove };
    struct LookupResult { bool found; bool damagedBucket; std::vector<Entry> entries; };
    struct InsertOutcome { enum Kind { NewHash, AppendedHash, Updated, Duplicate, Rejected }
                          kind; std::vector<Entry> duplicates; };
    struct TreeStats { uint64_t records; uint64_t bucketsWithRecords; uint64_t bytes;
                       uint32_t maxBucketEntries; uint32_t maxBucketBytes;
                       uint32_t repairedTails; uint32_t damagedBuckets;
                       uint32_t repairedJournals; uint64_t epoch; };
    struct ShardMask { uint16_t bitmask, value;   // the subtree a store serves (14.1)
                       unsigned depth() const; bool contains(uint16_t bucket) const;
                       bool is_valid() const; ShardMask parent() const;
                       void children(ShardMask& low, ShardMask& high) const; };
    struct ShardReady { uint64_t records0, records1, bytes0, bytes1; };
    struct VerifyResult {                            // what verify() found (8.4, T16c)
        bool interior_consistent; std::string interior_problem;   // invariant 2, 8.4
        struct DamagedBucket { uint16_t bucket; std::string problem; };
        std::vector<DamagedBucket> damaged_buckets;  // invariant 1 and 4, deep only
        uint64_t buckets_checked, buckets_read, torn_tails;       // deep only
        TreeStats stats; uint64_t journalBytes;      // 17, 8.2
        bool clean() const; };

    static std::unique_ptr<HashTree> open(const std::string& storeRoot,
                                          const Config& cfg);
    void flush();                        // write the pending journal batch
    void checkpoint(bool force = false);
    uint64_t epoch() const;              // the last committed batch's counter (8.2)
    uint64_t journal_bytes() const;      // what a restart would replay (8.2)

    // The export handshake of 22.1. quiesce() flushes, checkpoints, closes the
    // journal and releases writer.lock; every mutating call then throws
    // ProtocolException(ERR_STORE_PAUSED) and the read paths keep answering.
    // resume() takes the lock back and reopens the journal, and throws while
    // staying quiesced if the lock is held or the journal is not empty.
    void quiesce();
    void resume();
    bool is_quiesced() const;

    static constexpr uint32_t kFormatVersion = 1;   // what meta.dqvn carries (7)
    static constexpr unsigned kDepth = 16;          // the geometry of 5.1
    static constexpr uint32_t kBucketCount = 1u << kDepth;

    // 1-5: the requested minimum.
    LookupResult lookup(const Hash256& matchHash);
    bool contains(const Hash256& matchHash);
    void insert(const Entry& entry, InsertOutcome& outcome);        // new match-hash node
    void append(const Entry& entry, InsertOutcome& outcome);        // existing match-hash node
    void insert_or_append(const Entry& entry, InsertOutcome& outcome);
    void insert_batch(const std::vector<Entry>& entries, std::vector<InsertOutcome>& outcomes);

    // 6: rebalancing. Intentionally absent; see section 11.
    // Undoing a bad local-policy eviction is not a separate operation: it is insert() of the
    // saved entry, and it refuses if a disqualification covers the entry id (16.3).

    // 7-10: sync reads, deletion, shard movement.
    void lookup_range(uint16_t bucketStart, uint16_t bucketEnd,
                      const std::function<bool(const Entry&)>& visitor);   // sync Phase C
    void summaries(uint16_t bucketStart, uint16_t bucketEnd,
                   std::vector<BucketSummary>& out);                       // sync summary
    void child_values(unsigned level, uint32_t pos, unsigned span,
                      std::vector<ChildValue>& out);                       // sync compare
    bool is_empty_subtree_value(unsigned level, const Hash256& value) const;  // 6.3's default test
    void erase(const Hash256& matchHash, const std::vector<Hash256>* entryIds,
               EvictReason reason);                                          // 9.6
    uint64_t applied_cutoff() const;                                          // 16.2
    Hash256 policy_digest() const;                                            // 16.4
    // M8/M14 policy. In M5 these exist only as no-ops behind a feature check, and the
    // default retention of 0 means no certificate is ever produced or accepted.
    void publish_eviction(uint64_t now, uint64_t retentionDays);              // 16.2
    void apply_certificate(const EvictionCertificate& cert);                  // 16.2
    void apply_disqualification(const Disqualification& d);                   // 16.3
    void compact(const std::vector<uint16_t>& buckets = {});                  // 16.5

    // The shard a store serves (6.5, 14, 15). `move_to_root_depth()` takes the
    // new shard, not only its depth, because a depth alone does not name one
    // when a store shrinks: the children of its shard are two, and the records
    // it holds say which of them it is already serving (14.2 step 6).
    ShardMask shard() const;
    unsigned root_depth() const;
    const Hash256& shard_root() const;
    ShardReady shard_readiness() const;                                       // 14.2 step 1
    void move_to_root_depth(uint8_t newRootDepth, uint16_t newShardValue);    // 14/15
    void export_shard(const std::string& destRoot, const ShardMask& shard);   // 14.2 step 2
    void import_store(const std::string& srcRoot);                            // 22, 14.2 step 3

    VerifyResult verify(bool deep) const;                                     // 8.3, 8.4
    TreeStats stats() const;
    const Hash256& root() const;

    // The store's own bounds (7.3, 16.6); implemented.
    enum class SpaceState { Ok, BelowFreeFloor, PastByteCap };
    struct SpaceReport { SpaceState state; uint64_t freeBytes, storeBytes,
                         minFreeBytes, maxStoreBytes; };
    SpaceState check_space();             // measure both bounds, log a transition, answer
    const SpaceReport& space_report() const;   // what the last check measured
    uint64_t store_bytes() const;         // the store's own on-disk size, what the cap bounds
    static const char* space_state_token(SpaceState state);
                                          // "ok", "belowFreeFloor" or "pastByteCap"
};

// The periodic re-check of those bounds, on the node's io_context (lib/include/StoreSpaceGuard.h):
// a timer that calls check_space() every ten seconds, so a paused store that nothing is being
// submitted to is noticed and logged as it clears. The store refuses on every entry by itself,
// so the guard is the idle half of the same rule; the node constructs one beside the store it
// opens and arms it at startup. Platform::free_space_bytes() is the query both rest on.
class StoreSpaceGuard
{
public:
    StoreSpaceGuard(boost::asio::io_context& io, HashTree& store,
                    std::chrono::milliseconds interval = std::chrono::seconds(10));
    void start();
    void stop();
    HashTree::SpaceState recheck();       // the timer's body, without the clock
};
```

`ShardMask` is the `{bitmask, value}` pair of 13.1, with `depth()`, `contains()`, `parent()`,
`children()` and `is_valid()`: the subtree a store serves is named the same way inside the store,
on the wire and in a log line. `ShardReady` is `{records0, records1, bytes0, bytes1}`, the two
halves of a proposed split. `root()` is the store's own root, which is the whole tree's root for
an unsharded store and the shard root otherwise; `value(level, pos)` takes an absolute position
and refuses a level above that root, and a range read or a compare refuses what the shard does not
serve, so a store never answers for a region it does not maintain.

`Entry` is the decoded form of one bucket line (7.2) plus the derived `entryId`. `BucketSummary`
is the `count`/`leafDigest` pair of 16.4, reported for the non-empty buckets of the range only,
because the absence of a row is the empty-leaf value (6.3). `ChildValue` is one row of the
compare phase: an index in [0, `2^span`) and the node value the table holds for it, which is what
13.1's `children` list and 13.2's `childHashes` rows carry, reported for the non-empty descendants
only, since an empty subtree is a value rather than an absence (6.3). `VerifyResult` is what
`verify()` found (8.4): invariant 2 at both depths, and with `deep` the per-bucket damage of
invariant 1 and invariant 4, each with the bucket id and the reason `bucket_disagreement()`
states, plus the counts and counters of `TreeStats` and `journal_bytes()`; `clean()` is the single
verdict the command's caller reads. `Hash256` is a 32-byte value
type with the comparison, hex and base64 helpers `Bytes` and `Base64` already provide; the
storage does not use `std::string` for hashes, so a hex/base64 confusion is a compile error
rather than a silent mismatch. A comment on each function in the header names the failure it can
report and the section that defines it.

The three read paths state one side's tree to a sync session, in the shape the session's messages
consume: `child_values()` is the compare phase's view of a node, `summaries()` is the summary
mode's, and `lookup_range()` is the fetch's, which visits in the order 13 fixes -- bucket
ascending, then entry id ascending within a bucket, so the cursor a page leaves is a total order
both sides agree on -- and stops when the visitor returns false, which is how a page ends at its
budget (DQ7). A bucket whose file is damaged is skipped with an error by `lookup_range()` rather
than served or allowed to fail the walk (8.3); the repair is a session in the other direction.

**How a store failure is reported.** By throwing, not by a returned result type: the code that
calls the store is a single mutator (19.1) whose callers are message handlers, and a thrown
error carries its text to the one place that logs it and answers the peer without a check
after every call. The exception names the failure:

- a `ProtocolException` carrying the wire error number when the failure is one the protocol
  names, so `ERR_BUCKET_FULL` for a bucket at its entry cap, or `ERR_STORE_PAUSED` for a store
  whose space bound of 7.3 is violated, reaches the client unchanged (13.3). The
  rule already in `ProtocolErrors.h` applies: a `ProtocolException` keeps its number for the
  `error_v1`, and any other exception is an internal fault reported as `ERR_INTERNAL` with the
  message logged and never shown as a payload problem;
- `std::runtime_error` for a local failure that has no wire meaning: a store that cannot be
  opened, a corrupt or unreadable checkpoint, a damaged bucket, an IO error;
- `std::invalid_argument` for a request that is structurally impossible (a value that is not 32
  bytes, a leaf digest of an empty or duplicated entry set), and `std::out_of_range` for a
  level or position outside the tree.

No function throws on a well-formed request: the outcome of an acceptable submission is the
`InsertOutcome` it returns, not an exception. A duplicate is an outcome (`Duplicate`), because
a re-sent submission is normal operation rather than an error.

## 18. Sizes and capacity

At roughly 0.8-1 KB per JSON line (a signed message with the decoded payload stored as
`payloadStr` instead of base64-expanded, plus the line metadata; the encrypted award payload
inside it is incompressible by design). A "record" is one entry, so a *completed* QSO occupies
six of them: each side submits its own message, with its own keypart, fingerprint and
signature, and both must be stored for the match to decrypt. The QSO column below is therefore
records / 6, and a one-sided submission is three records (one entry id x three adjacent
timestamp buckets).

| Records | QSOs | Bucket mean | Max bucket (p99.9) | Store | Node table | Journal |
|---|---|---|---|---|---|---|
| 10^5 | ~17k | 1.5 | 7 | 80 MB | 5 MiB | 16 MiB |
| 10^6 | ~167k | 15 | 29 | 800 MB | 5 MiB | 16 MiB |
| 10^7 | ~1.7M | 153 | 192 | 8 GB | 5 MiB | 16 MiB |
| 10^8 | ~16.7M | 1,526 | 1,648 | 80 GB | 5 MiB | 16 MiB |

The max-bucket column is the exact Poisson p99.9 upper quantile. The per-bucket cap of
section 11 is several hundred times above it, so the cap does not bind under honest load.
The journal column is the steady-state size between checkpoints, and it is constant because
the checkpoint is taken when the journal reaches `node.checkpointJournalMiB` (16). That is
also the figure to plan disk for: journal plus checkpoint is about 21 MiB of transient space,
whatever the store holds. The bucket metadata adds 1 MiB to the node table at every size.
The default cap of 7.3, 10240 MiB (10 GiB), sits just above the 10^7-record row: a node that
stores more than that stops accepting entries until the operator raises `node.storeMaxMiB` or
frees space, which is the bound's whole purpose and is why the reclamation of 16.6 belongs
beside it.

- **Node table** is 5 MiB at every size (4 MiB of hashes plus 1 MiB of bucket metadata),
  because it is a function of depth, not of record count. This is the property that makes
  sharding unnecessary until far beyond 10^8 and cheap when it arrives. It is also why a
  joiner's first comparison is not proportional to what it must fetch.
- **Journal** is bounded by the checkpoint cadence in bytes, not by store size: a checkpoint
  at 16 MiB of journal leaves at most that much to replay, and the 5 MiB checkpoint it writes
  is the other transient file. Neither grows with the store.
- **Lookup** at 10^8 reads a 1.5 MB bucket, a few milliseconds cold, microseconds warm.
- **A full-store scan** (compaction sweep, `verify --deep`) at 10^8 reads 80 GB, minutes on an
  SSD, tens of minutes on a spinning disk. It is a maintenance operation.

Sharding is needed when a single node's store is too large for its disk or its scan budget,
not for tree reasons. At the current per-node budgets (a few hundred GB) that is somewhere
past 10^8 records, which matches `proposal.md`'s "hundreds of millions" target. A 10^7-record
store is 8 GB and scans in seconds, so splitting it would add peers and handoff cost for no
benefit; section 5.2 says the same.

## 19. Concurrency and crash safety

### 19.1 Threading

- One store mutator owns everything mutable: the node table, the bucket index cache, the
  journal file, the open bucket handles. DQ5 decided that this mutator is the node's
  io_context thread, inline: there is no store worker and no completion plumbing in M5, so a
  blocking bucket open or a compaction costs the loop the latency section 10 sizes rather than
  stalling a queue. A later milestone may put a dedicated worker with a bounded queue in front
  of the mutator; the format does not change if it does, because what matters for the format
  is exactly one mutator, which is what makes the "no lock in the header" claim of section 17
  true.
- The format requires a single mutator and no per-commit fsync (8.2); both are about ordering
  and where code runs, not about bytes on disk. If DQ5 is revisited and storage moves to a
  worker thread, the format and every recovery rule here are unchanged; only the latency of a
  blocking open or a compaction moves off the io thread.
- A separate `flock(LOCK_EX)` on `writer.lock` makes a second *process* fail to open the
  store rather than corrupt it. The error is legible and fatal. The mutator holds it while the
  node is active and releases it only while quiesced for `store-export` (22.1). The channel's
  `state:"quiesced"` reply is the readiness signal; the released lock is what lets the export
  tool (or a second process) touch the files safely.
  `store-verify` does *not* take the lock at all, because taking `LOCK_SH` on a lock held
  `LOCK_EX` for the node's active life would block forever; verify opens the bucket files and
  `nodes.dqvn` directly, in the same read-only way a backup would, and relies on the
  append-only-plus-atomic-rename discipline to see a consistent view rather than on a lock. It
  may observe a bucket mid-append; that is why it stops at the last LF and reports a torn tail
  as informational rather than as an error.
- Readers inside the process do not need a lock: there is exactly one writer and every read
  path is entered on the same mutator.

### 19.2 Crash matrix

| Crash point | Consequence | Recovery |
|---|---|---|
| Mid bucket append | Torn last line | Truncate to last LF on next append; count in `repairedTails` |
| Mid batch append | Buckets longer than the baseline | Startup baseline check rescans |
| Mid journal write | Torn last journal record | Truncate to last CRC-valid record |
| After journal, before ack | Journaled, not acked | Retry gets `duplicate`; power loss is peer-repaired |
| Mid certificate apply (M8/M14) | Some leaves recomputed | Restart finishes from the policy file |
| Mid disqualification apply (M8/M14) | Same, for its leaves | Same |
| Mid old-root retirement | Old root complete, new verified | Retirement retried; nothing lost |
| Mid checkpoint write | Old checkpoint intact, temp orphaned | Delete temp; old checkpoint plus journal replay |
| After checkpoint rename, before truncate | Journal holds applied epochs | Replay skips them |
| Mid compaction, before rename | Original intact, temp orphaned | Delete temp; removal retried |
| After compaction rename, before journal | File shorter than the baseline | Rescan sees the removal |
| Mid shard copy | New root is a subset | `store-import` rescans and checks; sync completes it |
| Mid donation pass | Old root intact, peer incomplete | Donation restarts before retirement |

Every row where data is at stake has the same answer: the bucket file is the authority and the
table is recomputed, which is the invariant of 8.3 doing its job. The policy rows are the
exception and are deliberately not data: the policy files are small, append-only and
order-independent, so replaying them is always safe and applying one twice is a no-op.

### 19.3 Recovery time

| Damage | Work | At 10^8 records |
|---|---|---|
| Torn tail | one file, append-sized | ms |
| Lost checkpoint + journal | full scan of 65,536 files | minutes |
| One bad leaf | one bucket scan | ms |
| Sharded node startup | scan of its subtree only | proportional to shard |

The full scan is the worst case and it is why the checkpoint cadence is aggressive: it is the
only path whose cost scales with the store. Operators are told to run `verify` periodically
(section 22) so they never discover it during an incident.

## 20. Alternatives considered

### 20.1 Append-only bucket store, no tree (the previous design)

Simplest possible, and the superseded version of this file argued for it honestly. Rejected
because there is no root to compare, no way to prove emptiness, no integrity digest, no
resilience to disk corruption, and -- decisively -- no bounded-cost way to *delete*: deleting
from an append-only store is a tombstone that grows forever, the failure its own margin note
called out ("this sucks, means the data grows without end"). Without deletion it cannot honor
`proposal.md` constraint 13.

### 20.2 One file per match hash (a full 256-bit tree)

Would give the smallest leaf and the finest proofs, but 10^8 files is unusable on every
supported filesystem, every insert is a file create and a directory update, and a shard
boundary would no longer align with a file. Rejected on the third goal (performance) and
because it makes shard granularity finer than any useful shard.

### 20.3 A B-tree or LSM over the hash, not a Merkle tree

A B-tree gives excellent lookup and range performance and is a solved problem, but it has no
root hash, so sync degrades to per-bucket count summaries and the "bounded comparison" property
is lost. Also, every in-place update of an internal node is a random write and a torn-page risk
that needs a write-ahead log of its own: the design would grow the journal this document already
has and get less than the Merkle tree gives for it.

### 20.4 An embedded database (SQLite, LMDB, RocksDB)

Rejected for the same reasons as before: a dependency, a versioning surface, a second crash
model, and no portable story for the Windows build in `makefiles/`. The operations this store needs
deliberately fit a filesystem: sequential append, atomic rename, directory listing, `flock`.

### 20.5 A bitmap commitment per level (no hashes)

A 65,536-bit bitmap (8 KiB) says which buckets are non-empty and is far smaller than the node
table. But it commits only to presence, not to contents, so it cannot detect two nodes that
have different records under the same bucket. It is a possible *supplement*, not a
replacement, and the tree already carries the same information in its default-hash pattern, so
v1 does not add one.

### 20.6 Path-compressed (Patricia) Merkle tree

Compresses chains of single-child nodes, which shrinks proofs for sparse sets. Rejected for v1
because the leaf is a bucket and the tree has only 16 levels with a dense bottom, so compression
saves little, and it introduces a second node encoding (extension nodes) that must be
serialized, versioned, and tested. The depth-16 table is simpler and its memory cost is 5 MiB.
This is the change to make if a future depth of 24 or 32 makes the table too big.

### 20.7 What the field does

The design is deliberately the common shape rather than an exotic one. Implementations that
solve the same problem converge on the same pieces: a fixed-depth sparse tree with only
non-empty nodes stored, a precomputed table of empty-subtree hashes so emptiness is a value,
path-bound non-empty leaves so two different keys cannot share a leaf digest, and
diff-then-fetch anti-entropy between peers. This design's own choices -- the leaf being a
bucket, the node table fully in memory, content-addressed entry ids, and eviction as a signed
certificate rather than a per-record tombstone -- are the parts specific to DQVN's bucket
scheme and to the "no cryptocurrency" constraint. See "Prior art" at the end of this document.

## 21. Test plan

The existing conventions apply: `lib/tests/test_hash_tree.cpp` and friends, randomized temp
directories via `mkstemps()`, no hard-coded paths or ports, two concurrent test users must not
step on each other, each file under 2000 lines, and the support layer in `lib/tests/support/`
provides the platform-neutral file operations. Tests are not tautologies: every case asserts a
value that is wrong in a plausible alternative design or implementation.

### 21.1 Geometry and hashing (`test_hash_tree_hash.cpp`)

| # | Case | Asserts |
|---|---|---|
| H1 | Empty tree root | Equals the precomputed empty hash; opening a fresh store and `root()` agree |
| H2 | Empty-subtree table | `Z[d] == node_hash(d, Z[d+1], Z[d+1])` for every d, and `Z[0]` equals H1's root |
| H3 | Leaf order independence | Same entries, and their reframings in any order, yield one leaf digest |
| H4 | Leaf digest path binding | Same entries under two bucket ids give two different digests |
| H5 | Level binding | The same child pair at two levels gives two different node hashes |
| H6 | Entry id stability | Key order, whitespace, base64 padding variants give one id |
| H7 | Entry id separation | Revision, key, keypart, signature change id; `issuedAt`, header, AES do not |
| H8 | Known-answer vectors | Literal hex leaf and node hashes; a format change fails loudly |

H4 and H5 catch the two classic mistakes: omitting the bucket id from a non-empty leaf (two
positions could then share a digest) and omitting the level from the interior node (a
subtree could then verify against its own root). H1 and H2 together catch the third: an empty
leaf that is not the constant would make an empty bucket and a damaged bucket
indistinguishable.

### 21.2 Basic operations (`test_hash_tree_ops.cpp`)

| # | Case | Asserts |
|---|---|---|
| O1 | Insert then lookup | Returns exactly the entry; root has changed from empty |
| O2 | Is-present | True for the inserted hash, false for a sibling hash in the same bucket |
| O3 | Append, two entries same hash | Lookup returns both, in insertion order; leaf digest covers both |
| O4 | Two keyparts | Two entries, one hash, different fingerprints; both present, not a duplicate |
| O5 | Duplicate | Re-insert of the same entry id returns `duplicate`, file length unchanged |
| O6 | Batch of 3 for one side | Three buckets touched, three lines, one journal batch |
| O7 | insert_or_append outcomes | `new_hash`, `appended_hash`, `updated`, `duplicate` each observed once |
| O8 | Bucket missing | Lookup and contains return `not_found`, never a read error |
| O9 | Full hash filter | Two hashes sharing 16 bits do not leak into each other's lookup result |
| O10 | Entry line shape | `hash` is first; `msg` has only the signed core with `payloadStr`; `jq` round-trips |
| O11 | Time register, later | Same id, greater `issuedAt`: line replaced, one line remains, digest changes |
| O12 | Time register, older | Same id, lower `issuedAt`: ignored; digest unchanged |

O4 and O9 are the assertions that a naive "one entry per bucket" store would fail.

### 21.3 Persistence and crash (`test_hash_tree_crash.cpp`)

| # | Case | Asserts |
|---|---|---|
| C1 | Reopen | Every record and the root survive a clean close and reopen |
| C2 | Torn tail | Truncated to last LF; earlier records intact; counter increments |
| C3 | Torn journal | A journal truncated mid-record replays to the last CRC-valid record; root correct |
| C4 | Appended, not journaled | Size check recovers it; root correct |
| C5 | Checkpoint then replay | Records at and below the checkpoint epoch are skipped, not double-applied |
| C6 | Compaction crash before rename | Original intact, temp ignored, entry still findable |
| C7 | Compaction crash after rename | File is authoritative; removal survives |
| C8 | Lost checkpoint and journal | Full rescan rebuilds the identical root |
| C9 | Bucket file shortened | Size check marks it damaged, not shorter-but-valid |
| C10 | Compaction journal | Seal and `committedBytes` match; second replay is a no-op |
| C11 | Policy replay | Both files replay to the same cutoff and digest |
| C12 | First start | An open with no checkpoint to load leaves one; the next start reads it, not a rescan |

C4 catches the ordering bug in both directions: a committed append that was lost, and a
present append whose commit was lost. C9 proves the baseline check earns its keep; E5 proves
the empty-leaf constant does. C2 and C3 together prove a crash cannot merge two records into
one unparseable line, the failure mode the previous version of this file noted against
itself. C10 and C11 cover the new second journal shape and the policy files. C12 is the rule
of 8.2 that an open which loaded no checkpoint writes one, which is what a first start on an
empty root does (gh issue #46).

### 21.4 Deletion and eviction (`test_hash_tree_evict.cpp`) -- E4 and E6 are M5, the rest M8/M14

E4 and E6 are the two cases the removal primitive of M5 can exercise on its own: compaction that
reclaims dead bytes, and the bucket that goes away with its last entry. The file also holds the
cases that check what the primitive refuses -- a damaged bucket, a file that disagrees with the
table, a file whose entries do not hash to the leaf -- and the trigger that selects buckets when
compaction is called with no list (16.5). E1, E2, E3, E5 and E7 to E12 need the certificate and
disqualification machinery and arrive with it.

| # | Case | Asserts |
|---|---|---|
| E1 | Certificate from `issuedAt` | A sweep evicts entries below its cutoff; a fresh one survives |
| E2 | Eviction root | The root after a sweep equals a store built only from the survivors |
| E3 | Certificate authority | A cutoff above `issuedAt - retention - skew` is refused; a valid one applies |
| E4 | Compaction | File is smaller, survivors intact, journal record replays to the same root |
| E5 | Evict the last entry of a hash | Lookup `not_found`; the bucket does not become `damaged` |
| E6 | Last entry of a bucket | Leaf is the empty-leaf constant; file removed |
| E7 | Two nodes, one evicts | The peer keeps it; the next sync does not resurrect it |
| E8 | Re-insert after eviction | An entry below the applied cutoff is refused |
| E9 | Disqualification signature | Wrong-key or unsigned disqualification refused; entry survives |
| E10 | Re-insert disqualified | Refused while the disqualification is known |
| E11 | Disk-pressure eviction | Only entries below the cutoff go; the node reports degraded |
| E12 | Two sweeps, one cutoff | Two certificates with different cutoffs give the maximum on both nodes |

E1 and E12 are the convergence tests: a local clock may trigger a sweep but may not change the
effective set beyond what the shared certificate allows. E7, E8 and E10 are the resurrection
tests and are the reason 16.2 and 16.3 exist. E1 must use a signed `issuedAt`, not a bucket
timestamp, because the latter is not recoverable (`proposal.md` Part 4).

### 21.5 Sync (`test_hash_tree_sync.cpp`, plus `node/tests/test_node_sync.cpp` at T34)

| # | Case | Asserts |
|---|---|---|
| S1 | Identical stores | Probe returns `inSync`, zero further messages |
| S2 | One record difference | Descend reaches the right bucket; exactly that record is transferred |
| S3 | Empty side | Every non-empty bucket is fetched; root matches at the end |
| S4 | One record missing on each side | Both are transferred; the session is symmetric |
| S5 | Pagination | Small budget gives a cursor; resume has no gap and no repeat |
| S6 | Oversize record | One record larger than `maxBytes` is still sent; the walk does not wedge |
| S7 | Interrupted session | Drops mid-fetch, resumes, converges; no record lost or duplicated |
| S8 | Order independence | Either direction gives one root (the CRDT property) |
| S9 | Insert during sync | A concurrent append cannot cause a false `inSync` |
| S10 | Diverged peer | Hashes that do not match its data give `ERR_SYNC_DIVERGED` |
| S11 | Other-shard peer | A sync request for a shard the peer does not serve is unavailable |
| S12 | Cutoff differs | The lower-cutoff node applies the certificate, sweeps, then compares |
| S13 | Policy digest | Equal roots but different policy is not `inSync`; the policy syncs first |
| S14 | Fetch skips evicted | A record below the receiver's cutoff is neither sent nor accepted |
| S15 | Compaction mid-session | A compaction on either side does not lose a live record |
| S16 | Time-register merge | Same id, peer's copy later: replaced; earlier: ignored; both converge |

S8 is the single most important test in the document: it is the assertion that the design is a
CRDT and not merely "eventually right on a good day". It must be run with randomized insertion
orders, not a fixed script. S12-S14 pin the certificate exchange, the part of deletion most
likely to be re-broken by a later change.

### 21.6 Sharding (`test_hash_tree_shard.cpp`) -- Release 2.0

D1 to D10 are the store-level cases, in `lib/tests/test_hash_tree_shard.cpp` (T16f); the node half
of the same behaviour -- the vote, the discovery, the donation pass between two running nodes and
the sync driver that completes a new shard -- is the driver of 2.0, on top of T32/T33.

| # | Case | Asserts |
|---|---|---|
| D1 | Split by mask | The two halves' bucket sets partition the parent with no overlap and no loss |
| D2 | Split root depth | After `move_to_root_depth(d+1)` it equals the parent's child b |
| D3 | Split does not rewrite data | Exported bucket files are byte-identical (same header line and entries) |
| D4 | Split then sync | A new node of the new shard converges to the exported half |
| D5 | Join | Union equals the parent set; root equals a store that always held both |
| D6 | Join then sync | A peer of the other half fills the gap |
| D7 | Wrong-shard submission | A bucket outside the shard is refused, not silently stored |
| D8 | Split crash | Mid-export crash leaves a subset; sync repairs it |
| D9 | Vote readiness report | `ShardReady` counts equal the actual half contents |
| D10 | Idempotence | Split run twice, join run twice: same roots, no duplicates |

### 21.7 Platform and permissions (`test_hash_tree_platform.cpp`)

| # | Case | Asserts |
|---|---|---|
| P1 | Directory modes | Root and subdirectories 0755, files 0644, on POSIX |
| P2 | Symlink refusal | A bucket path replaced by a symlink is not followed (POSIX where supported) |
| P3 | Two processes | Second `open()` on one root fails legibly, no corruption |
| P4 | Read-only verify | `verify` runs beside a writer without blocking it unduly |
| P5 | Space bounds at open | `open()` below the floor or past the cap fails fatally (A1-A4 of 21.8) |
| P6 | Windows paths | Nibble paths, long config roots, `MoveFileEx` replace; on CI |

P3 and P6 are the ones the CI round is most likely to fail first (see T36 in the milestone
plan); they are listed so they are not discovered by a user.

### 21.8 The store's space bounds (`test_hash_tree_space.cpp`, gh issues #41 and #42)

The two bounds of 7.3 and 16.6 are the store's own, so their cases are the store's: the fatal
start, the pause, the resume, and the periodic re-check. A genuinely full filesystem cannot be
arranged in CI, so the floor's cases use the `DQVN_TEST_FREE_SPACE_BYTES` override of
`Platform.h`, and the floor's own query is covered in `test_platform_storage.cpp`.

| # | Case | Asserts |
|---|---|---|
| A1 | Store size | `store_bytes()` is the buckets plus the journal, checkpoint and metadata files |
| A2 | Below the floor at open | `open()` throws naming `storeMinFreeMiB` and the shortfall; floor 0 opens it |
| A3 | Past the cap at open | `open()` throws naming `storeMaxMiB` and what it holds, records or not |
| A4 | Within both bounds | The report carries both measurements and both values, not re-derived ones |
| A5 | Past the cap while running | The next entry and the next batch are refused `ERR_STORE_PAUSED` |
| A6 | Resume without a timer | An erasure under the cap lets the next entry in: the entry path re-checks |
| A7 | Guard re-check | `recheck()` answers both ways, including the state an erasure leaves |
| A8 | Guard notices the clearing | The timer turns a stale state back to `Ok`; the store accepts again |

A2 and A3 are the fatal half, and the floor-0 case in A2 is what makes A2 a test of the floor
rather than of the override. A3 is taken twice because a store can be past its cap with no
records in it at all: a cap below the checkpoint an open writes leaves a store that holds
nothing but that file, and it refuses to open rather than opening and pausing for good. A5 and
A6 together are the pause and the resume: the point of the rule is that the store stops
writing and starts again by itself. A8 is the one case that proves the timer, by leaving the
recorded state stale in a way only a re-check can clear.

### 21.9 Property and fuzz testing

- **Model check.** A trivial in-memory model (a `map<bucket, map<entryId, maxIssuedAt>>` plus a
  simulated clock) is the oracle for every randomized sequence of insert/reframe/evict/compact/
  advance-time; after each operation the root must equal the model's recomputed root (over
  entries not evicted by the applied cutoff and not disqualified). This is the test that
  catches an incremental-update bug the targeted cases miss.
- **Sequence fuzz.** Random operations, random reopen points, random crash injection between
  every two write operations (a seam in the store's IO wrapper that can abort the mutator at a
  chosen point), asserting recovery to a root the model agrees with once the durability rule
  of 9.4 is applied: an entry whose commit returned must survive, one whose commit did not
  returned may legitimately be absent or present. The crash matrix of 19.2 is the seed list;
  the fuzz extends it.
- **Two-store sync fuzz.** Two store objects over two temp roots, random subsets, repeated
  bidirectional sync until the roots agree, with random evictions and *independently advanced
  simulated clocks* that sweep at different wall-clock times.
  Failure to converge in a bounded number of rounds is the assertion, not just a wrong final
  root; a test that only checks the final root cannot tell "converged" from "gave up".
- **Scale smoke (not in CI).** 10^6 records generated and looked up, to keep the constants in
  section 18 honest; a nightly target, marked slow.

### 21.10 What the test suite must prove about the goals

1. **Correctness:** the model oracle and the crash injection; H3/H4/H5 for the hash format;
   C2-C11 for durability; O11/O12/S16 for the time register; E2, E3, E7-E12 for deletion;
   S12-S15 for the cutoff exchange.
2. **Sharding:** D1, D2, D5 for the set logic; D4 and D6 for the sync path over a boundary.
3. **Performance:** the scale smoke and a micro-benchmark asserting the operation table of
   section 10.1 within a factor (not a wall-clock bound in CI, which would be flaky).

## 22. Operator operations

Every operation below states whether it runs against a live node or needs the store quiesced.
"Online" means the node keeps accepting submissions and serving peers throughout.  Worked examples
and the backup/restore runbook are in `docs/store-operations.md`.  Commands
that act on a running node (`store-info`, `store-verify`, `store-export`) go through the
control channel of 22.1, driven by `dqvn-node-remote`.  The offline and stopped commands
(`store-import`, `store-restore`) are not suitable for a remote-control tool: they read and
write the store root directly, take its `writer.lock` themselves to prove no node is running
on it, and are implemented by the standalone `dqvn-node-store` executable.  A format
migration also runs standalone with no node on that root.

| Command | Mode | Tool | Notes |
|---|---|---|---|
| `store-info` | online | `dqvn-node-remote info` | Format, geometry, counts, space state |
| `store-verify [--deep]` | online | `dqvn-node-remote verify [--deep]` | Tree check; `--deep` reads every bucket |
| `store-export PATH` | **quiesced** | `dqvn-node-remote export PATH` | Snapshot to PATH; see 22.1 |
| `store-import PATH` | offline | `dqvn-node-store import PATH` | Build/verify PATH; `--root DEST` merges |
| `store-restore PATH` | **stopped** | `dqvn-node-store restore PATH` | Stage/verify/swap; `--root DEST` picks |
| format migration | **stopped** | standalone | Node refuses an un-migrated root |

A format migration is the store's (`meta.dqvn`'s) version, and the node refuses to start on a root
that carries one it does not implement. The checkpoint's own layout is a separate number and needs
no migration: a checkpoint of a version this build does not implement is discarded and the table
rebuilt from the bucket files, which are the authority on which entries exist, and the next
checkpoint writes the layout this build knows (8.2, 8.3).

**`store-import` versus `store-restore`.** They act on different things:

- `store-import PATH` takes a directory produced by `store-export` (or by a previous node's
  submission root) and *builds a store at PATH or at a new configured root* without ever
  touching a root a node is serving. It rescans the bucket files, rebuilds the checkpoint and
  table, verifies every leaf and entry id, and reports what it repaired. It is the way to
  inspect a backup, seed a fresh node, or move a store to a new machine/directory.
- `store-restore PATH` is the disaster-recovery swap: the node is stopped, the configured
  `submissions/` root is moved aside or deleted, the export is copied into its place, the
  checkpoint is rebuilt if needed, and the node is started normally. It replaces the served
  root; `store-import` never does.

Both refuse to run if another process holds `writer.lock` on the destination, and both verify
before declaring success.

### 22.1 The control channel, and quiescing

The two existing Trigger facilities are only good for actions with no argument: `SIGUSR1` /
`dqvn-node-dump-<pid>` for a diagnostic dump, and `SIGINT`/`SIGTERM` /
`dqvn-node-shutdown-<pid>` for shutdown. Most operator commands need a parameter (a bucket
list, an age, an export path) and a result, and `SIGUSR2` is the only signal left on POSIX
while a named event on Windows still cannot carry a payload. A signal is therefore the wrong
mechanism, and this design does not allocate another one. Instead the node exposes a local
**control channel** behind `Platform`:

- `Platform::install_control_channel(io, root, handler)` in the node; on POSIX it binds an
  `AF_UNIX` socket at `<root>/control.sock`, chmods it to 0600, and only then listens, so there
  is no window in which another user can connect (bind, chmod, listen, in that order). A store
  root deeper than an `AF_UNIX` path allows -- 103 bytes on macOS, 107 on Linux -- gets the
  socket at `/tmp/dqvn-ctl-<128-bit hash of the canonical root>.sock` instead, because the
  endpoint name must stay a pure function of the root: that is what lets a client knowing only
  the root find it, and the hash is a naming device rather than a security boundary (the
  0600 socket is the boundary). The fallback is what keeps a deep `node.submissionsDir` from
  being a configuration the node cannot start on. On
  Windows it creates a named pipe `\\.\pipe\dqvn-node-<id>` with an ACL that admits the
  current user alone, `<id>` being a 128-bit hash of the canonical store root rather than the
  pid: the name is derived by `Platform::control_channel_name(root)` on both platforms, which
  is what lets a client that knows only the root find the endpoint. `Platform::request_control(root, request)`
  is the client half, so the CLI does not encode either.
- The wire is one JSON object per line in each direction, one request per connection:
  `{"protocol":1,"cmd":"compact","buckets":[4096,4607]}`. The response is
  `{"ok":true,"result":{...}}` or `{"ok":false,"errorNum":...,"errorMsg":...}`. A stale socket
  file from a crash is removed at startup; the Windows pipe name is unique per pid.
- Commands served in M5 are `info`, `verify`, `export` and its `resume` (the channel also
  recognizes `compact` and `evict` and refuses them until their work lands; eviction is
  M8/M14).  The handler validates the command (the endpoint's permissions are the
  authentication), then posts the work to the store mutator; the connection stays open until
  the work completes, so a result is a real completion, not an enqueue.

Quiescing for `store-export` uses the same channel:

- `export` makes the node stop dequeuing new store work, let the in-flight batch and any
  compaction finish, take a checkpoint, release `writer.lock`, and reply
  `{"ok":true,"state":"quiesced"}`. New submissions get `ERR_STORE_PAUSED` (13.3) and peers
  retry; the node does not disconnect them.
- The CLI then copies `meta.dqvn`, `nodes.dqvn` and the bucket and `dqnv/` files to PATH,
  leaving out the runtime files (`journal.dqvn`, `tmp/`, `writer.lock`, `control.sock`).  It
  holds the source root's `writer.lock` while it does, so a second node cannot start on the
  same root and a racing `resume` fails until the copy finishes; the destination's
  `writer.lock` is held for the copy itself and removed, with the destination's `tmp/`, when
  the copy completes.  On success the tool sends `resume`, and prints
  one JSON line with the destination path and the files and bytes copied; on a copy failure
  it resumes the store before reporting the error.  Without PATH, `export` is the bare quiesce
  handshake and `resume` starts the store again.
- `resume` reacquires `writer.lock`, reopens the journal, and resumes. If the CLI dies
  mid-copy, the node resumes after `node.quiesceTimeoutSec` (default 600); the timeout is the
  safety net, the reply is the handshake. The copy itself must not be interrupted by a resume,
  so the node ignores a `resume` for a live export until the CLI reports completion.

**Commands are serialized on the node's io thread.** Every control command is dispatched on
the same `io_context` thread that owns the store, so one runs at a time and a long one holds
everything else: peer I/O, keepalives, other control requests, the `node.quiesceTimeoutSec`
deadline and the `StoreSpaceGuard` re-check all wait behind it. `verify --deep` is the case to
watch, because it reads every bucket of the shard; on a large store it can outlast the client's
`--timeout` (30 seconds by default), and the tool then reports a failure while the node still
carries the queued command out. Do not run a deep verify against the same root as an export,
and raise `--timeout` for commands against a large store.

The deadline is deferred by a running command rather than dropped: the store stays quiesced
until the thread is free, then resumes, and a resume that cannot take `writer.lock` back (the
export tool is still copying) leaves the store stopped and the deadline armed to try again.
The read-only commands are still served while quiesced, against the stopped store's consistent
snapshot; each is logged when that happens, and `verify` reports how long it took.

**How a command asks permission.** It does not send a signal at all: it opens the control
channel and names the command. The channel is the permission check (0600 socket or current-user
ACL), the parameter transport, and the completion signal. Signals remain for the two actions
that have no arguments, which keeps them short-lived and non-blocking: `SIGUSR1` returns at
once, and `SIGTERM` is a shutdown the process supervisor may repeat. Everything that must wait
for a result, or carry a value, is a channel command.

`store-import` and `store-restore` do not use the channel: they are standalone in
`dqvn-node-store`, they take `writer.lock` themselves, and a node must not be running on the
destination.  `import` in place opens the root, which rebuilds the table and checkpoint from
the bucket files when they are absent or stale (8.3), verifies it deeply and reports the
counters; `--root DEST` opens DEST (or creates it) and merges PATH with `import_store()`.  If a
node holds the root's lock, the open fails and names `writer.lock`.  `restore` validates and
stages the export beside the destination, opens and verifies the staged copy deeply, refuses
if it is not clean, then takes the destination's lock (failing if a node is running there),
renames the old root aside and the staged root into place, and removes the old root.

## 23. Open questions and future work

1. **Disqualification trust and revocation.** The signature rule of 16.3 needs the M8 trust
   weights, and a disqualification is currently kept forever. Whether it may itself expire
   (which would let a resurrected entry return) and how a wrongly-issued disqualification is
   revoked are M8 work. The storage impact is small: the `dqnv/` file and its sync are the only
   places it touches.
2. **Proving inclusion to a third party.** The proof API is not built. The node table supports
   it directly (a path from the leaf to the root is 16 hashes), and the epoch naming of 16.7
   is the hook. Deciding what a root *means* to a third party -- a signed checkpoint, an
   awards-committee key, or nothing -- is a protocol question, not a storage one.
3. **A deeper tree.** If 10^8 records per shard is exceeded without splitting, depth 24 gives
   16.7M buckets at the cost of a 1 GiB table if all levels are materialized, which is why
   10.4's partial cache and its dynamic N rule exist. The on-disk format already carries the
   depth and `move_to_root_depth` is the same primitive; the work is a migration.
4. **Tombstone retention.** Section 16.3 keeps disqualifications forever. The standard
   anti-entropy hazard is that a tombstone removed too early lets a key resurrect; DQVN does not
   remove them, so the hazard does not apply today. Revisit only together with (1).
5. **Bucket-level compression.** A bucket's JSON lines repeat structural text (`"msg":{`,
   base64 padding). A per-line binary encoding or zstd over the survivor set of a compacted
   bucket would cut I/O materially at 10^8. Deferred until the scale smoke says it matters, and
   it must keep the "readable with standard tools" property or lose it deliberately.
6. **Observed vs. theoretical bucket distribution.** The Poisson figures in section 18 should
   be replaced by a measured histogram from the test network before the cap and compaction
   thresholds are considered final.
7. **Sharded checkpoint.** Implemented by T16f. A node's table is the subtree it serves, so its
   checkpoint holds that subtree alone, and the checkpoint carries the shard itself (depth, mask
   and value) so a restart comes back serving the shard the last checkpoint named. The layout is
   one shape for every store, which means a table that starts at the shard root rather than at
   level 0 is the normal case rather than a variant, and a store written before the layout existed
   is upgraded by being rebuilt from its bucket files once (8.2, 8.3).

## 24. Relation to the milestone plan and proposed task changes

This document changes the storage design that `docs/plan-milestone-5.md` assumed, so the
following adjustments are proposed to that plan and to `docs/m5-decisions.md`. They are
proposals for review, not edits made to those files:

- **DQ4** is answered here. The "record format" it asks to finalize is section 7.2 and the
  dedup key is the entry id of section 6.1 (not the `(matchHash, revision, fingerprint)` triple
  it sketched: the triple is a *consequence* of the entry id, and the entry id is what the
  leaf digest sorts on).
- **DQ6** becomes "compare Merkle subtree hashes, after exchanging the policy set" rather than
  "per-bucket count summaries". Counts remain as the `summary` mode of 16.4, so the DQ6
  message pair survives with a new body and a policy pre-step.
- **T16** becomes `HashTree` per this document, split into T16a (geometry, hashing, in-memory
  table), T16b (bucket files, insert/lookup, crash repair), T16c (journal, checkpoint,
  recovery), T16d (compaction and `erase()`; the policy that decides what to erase is M8/M14),
  T16e (sync read paths), T16f (shard move/export).
  This is a larger task than "L"; the split is what makes it reviewable.
- **T24** (this document) is done; the remaining documentation task is T35, operator docs.
- **T32/T33** keep their shape: the handler serves `submissionsSyncReq_v1` and
  `submissionsSyncResp_v1` (section 13), the driver runs the phases of section 12. T33 gains
  restartable per-peer state that is just `(level, bucketStart, cursor)`, which is cheap to
  persist. The plan's names `qsoSubmissionsReq_v1`/`qsoSubmissionsResp_v1` are replaced; they
  were never in `protocol.md`.
- **New tasks** implied: `qsoEviction_v1` and `qsoDisqualification_v1` payload types, the
  certificate's retention and signature rules (16.2, 16.3; all M8/M14), a CLI exposing
  `store-info/verify/export/import/restore` (T35 area), and the `dqnv/` policy files
  and their sync. `qsoEviction_v1` is broadcast to nodes (it is small and rare) and is never
  sent to clients; `qsoDisqualification_v1` follows the same rule.
- **A `Platform` addition for the control channel** (22.1): `install_control_channel()` and
  `request_control()`, an `AF_UNIX` socket at `<root>/control.sock` (0600) on POSIX and a
  current-user named pipe on Windows, with a line-delimited JSON request/response and the
  commands listed in 22.1. No new signal is allocated; `SIGUSR1` stays the dump and
  `SIGINT`/`SIGTERM` the shutdown. This is a T15-area change and needs a test in the platform
  test file on each OS, including a Unix-socket permission check and a Windows ACL check.
  `free_space_bytes()` joins it from the store's side (7.3): the bytes an unprivileged process
  may still write on the filesystem holding a path, `::statvfs()` on POSIX and
  `::GetDiskFreeSpaceEx()` on Windows, with the `DQVN_TEST_FREE_SPACE_BYTES` override a test
  uses to put a store below its floor without filling a filesystem.
- **T21 config keys**, in addition to the ones the plan lists: `node.submissionsDir`
  (replacing the plan's `node.storeDir`, to match the `submissions/` root), `node.treeCacheMiB` (8),
  `node.bucketIndexCacheMiB` (64), `node.maxEntriesPerBucket` (1000000),
  `node.compactionThreshold` (20, a percentage), `node.maxBucketBytes` (64 MiB),
  `node.checkpointJournalMiB` (16), `node.checkpointIntervalSec` (300),
  `node.syncMaxBuckets` (8192), and the ones the plan already names (`node.storeMinFreeMiB`,
  `node.storeMaxMiB`, `node.syncMaxRecords`, `node.syncMaxBytes`). Each needs a default in
  `config-default.jsonc` and a test in `test_config.cpp`, per the plan's own rule.
  `node.storeMinFreeMiB` and `node.storeMaxMiB` are read and enforced by the store (7.3,
  gh issues #41 and #42); the reclamation they are meant to drive -- the local-policy deletion
  of 16.6 -- is what stays with M8/M14.
- **`storeRetentionDays` is a policy key, not an M5 one.** Its config default, its
  `networkParams` entry and the `compare()` check of 16.6 arrive together with the
  certificates that read it (M8/M14), because a key nothing consults and a comparison for a
  field no M5 message carries are rules no test can state. M5's submission path has no cutoff
  check for it to drive (9.4 step 3 is M8/M14).
- **No change** to the submission path (T25/T26), the client path (T29-T31) or the protocol
  frame rules. They store and fetch entries (7.2) and the `qsoSubmission_v1` wire message is
  untouched. The behavioral additions are the cutoff and disqualification checks in the
  `insert` path's precondition (16.2, 16.3), both lookups in the `dqnv/` files; no new message
  is needed on the submission path, though a rejected submission's `error_v1` should say which
  check refused it.

## 25. Summary of decisions

| Question | Decision |
|---|---|
| Structure | Fixed-depth (16) sparse binary Merkle tree, leaf = 16-bit bucket file |
| Leaf contents | Many entries per match hash; entries immutable; a set, not versions |
| Hash | SHA-256 domain-separated; leaf binds bucket; interior binds level |
| Entry identity | Logical submission plus callsign signature; time is a merged register, not id |
| Cache | Whole node table in memory (5 MiB); N = 17 at depth 16; formula for deeper trees |
| Durability | Checkpoint plus journal; no per-commit fsync (DQ3); ack on enqueue |
| Authority | Bucket file is truth; node table is a derived index, rebuildable by scan |
| Rebalancing | None, ever; shard assignment is the only balancing |
| Sync | Probe root (plus cutoff/policy when M8/M14); compare levels; fetch |
| Deletion (M8/M14) | Signed eviction certificate, disqualification tombstone, local policy |
| Space bounds (7.3) | `storeMinFreeMiB`, `storeMaxMiB`; fatal at open, paused while running |
| Sharding | Subtree at `rootDepth`; split/join = change depth + sync |
| Goals order | Correctness first, sharding second, performance third |

## Prior art

The design borrows the shape of several well-established systems and departs from them only
where DQVN's constraints require it. The sources that informed the choices:

- [NodeReal, Geth path-based storage model][noderel] -- content-addressed node storage and its append-only cost;
  why this design keeps the node table in memory and only the leaf files on disk.
- [Geth v1.9.0 release notes][geth] -- the freezer: recent state indexed, old data appended and never rewritten.
  The checkpoint/journal split follows it.
- [merkle-variants sparse tree](https://docs.rs/merkle-variants/latest/merkle_variants/sparse/) and
  [ethresear.ch, "Optimizing sparse Merkle trees"](https://ethresear.ch/t/optimizing-sparse-merkle-trees/3751) --
  precomputed empty-subtree hashes; the same construction at depth 16 is section 6.3.
- [hoytech/quadrable](https://github.com/hoytech/quadrable) -- proof compression and sparse-tree optimizations; the
  "empty is a value" framing.
- [protolambda/eth-merkle-trees][protolambda] -- path compression and its tradeoffs; why Patricia
  compression is rejected for v1 (20.6).
- [vacp2p/pmtree](https://github.com/vacp2p/pmtree) -- a fixed-depth sparse Merkle tree over a pluggable
  key-value store with crash-safe batched writes. Informs the checkpoint/journal pairing of section 8.
- [murbard/plebeia](https://github.com/murbard/plebeia) -- a sparse Merkle tree on disk with append-only node
  allocation and a separate leaf store; the closest analogue, and the source of the leaf-store split.
- [tigerbeetle: the sync protocol][tigerbeetle] -- merkleize the replica state, compare roots, descend only where
  they differ, fetch the leaves; the direct source for 12.2's phases.
- [WiscKey (FAST '16)][wisckey] and [an LSM design survey][lsm] -- key/value separation and write-amplification
  budgeting; informs 10.2 and the compaction tradeoffs of 16.5.
- [Spooky: Granulating LSM-Tree Compactions Correctly (VLDB)](https://www.vldb.org/pvldb/vol15/p3075-sarkar.pdf) --
  size-partitioned compaction bounding space and write amplification; the model for the per-bucket trigger.

[noderel]: https://blog.nodereal.io/geth-path-based-storage-model-and-inline-state-prune
[geth]: https://blog.ethereum.org/2019/07/08/geth-v1-9-0
[protolambda]: https://github.com/protolambda/eth-merkle-trees
[wisckey]: https://www.usenix.org/conference/fast16/technical-sessions/presentation/lu
[lsm]: https://link.springer.com/article/10.1007/s10619-017-7218-3
[tigerbeetle]: https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/internals/vsr.md
