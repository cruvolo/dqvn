# Submission Sync: Example Exchange, Tree and Storage Changes

File: sync.md
Author: Chris Ruvolo K2CR
License: LGPLv3 only
Status: describes the implemented `submissionsSyncReq_v1` responder (T32) and
sync driver (T33) of Milestone 5.

This document follows one concrete exchange between two nodes that serve the same
shard, showing the messages on the wire and what happens to the sparse Merkle tree
and the on-disk bucket files.  The normative message field table is
`docs/hash-storage.md` section 13 and `protocol.md`; the design rationale is
`docs/hash-storage.md` sections 12-13.

Hashes in the message examples are written as symbolic placeholders such as
`<R_A>` and `<L_B>` for readability.  On the wire a 32-byte hash is URL-safe
base64; in a bucket file the match hash and entry ids are lowercase hex.

## 1. Initial scenario

Two nodes, A and B, both serve the unsharded tree (`shardBitmask` 0,
`shardValue` 0, root depth 0).  Each has exactly one stored record, in sibling
buckets:

- Node A holds entry `e1`, entry id `id1`, stored copy `issuedAt` `t1`, match hash
  `12a0...` (bucket `0x12a0`).
- Node B holds entry `e2`, entry id `id2`, stored copy `issuedAt` `t2`, match hash
  `12a1...` (bucket `0x12a1`).

The bucket id is the top 16 bits of the match hash, and the tree path reads those
bits most significant first, one bit per level.  The two buckets differ only in
their last bit, so their top 15 bits (bits 15..1) are the same.  Dropping the last
bit is a right shift by one:

```
0x12a0 = 0001 0010 1010 0000
0x12a1 = 0001 0010 1010 0001
         bits 15..1 are identical: 0001 0010 1010 000
         bit 0 differs: 0 for 0x12a0, 1 for 0x12a1

0x12a0 >> 1 = 0x0950 = 000 1001 0101 0000
0x12a1 >> 1 = 0x0950 = 000 1001 0101 0000
```

That common 15-bit prefix is also the position of their shared parent node at
depth 15: at level `L` a bucket's node position is its top `L` bits, i.e.
`bucket >> (16 - L)`, so at `L = 15` both buckets map to position `0x0950`.  At
depth 16 the path takes the final bit as the two children of that node: child 0
is bucket `0x12a0` (`0x0950 << 1`) and child 1 is bucket `0x12a1`
(`(0x0950 << 1) | 1`).

Both nodes serve the whole tree and have one record each, so the compare span at
each level is the maximum safe span of section 12.2:

```
span = min(6, 16 - level)
```

`6` is the protocol's limit, not a store setting: a compare with span `s`
reports up to `2^s` descendants, and the protocol caps one compare response at
64 child references (`2^6 = 64`, about 4 KiB at 64 bytes per encoded child
reference).  The request validator also caps `compare.span` at
`min(6, 16 - compare.level)` so a compare near the leaves cannot reach past
depth 16.  The span does not depend on either side's record count, so both peers
agree on it, and the responder uses the requested span.

In this example the descent takes three compares: at the root (level 0, span 6),
at level 6 (span 6) and at level 12 (span 4, since only four levels remain).  A
compare at level 0 with span 6 reports descendants at level 6; the single
record's level-6 node is at position `0x12a0 >> 10 = 4`, so its index within the
span is 4.  The next compare at level 6 position 4 with span 6 reports the
level-12 node at position `4 << 6 = 0x100` plus index 42 (`0x12a0 >> 4 = 0x12a`),
and the final compare at level 12 position `0x12a` with span 4 reaches the
leaves at depth 16.

The tree before the exchange:

```
depth 0                          R_A                    R_B
                                /   \                  /   \
depth 1..14              [ same non-empty prefix path up to depth 15 ]
                                |                        |
depth 15                  N15_A (pos 0x0950)      N15_B (pos 0x0950)
                             /          \             /          \
depth 16            leaf(0x12a0)   leaf(0x12a1)  leaf(0x12a0)  leaf(0x12a1)
                    L_A           EMPTY_LEAF    EMPTY_LEAF    L_B
```

Where:

```
L_A    = leaf_digest(0x12a0, [(id1, t1)])
L_B    = leaf_digest(0x12a1, [(id2, t2)])
N15_A  = node_hash(15, L_A, EMPTY_LEAF)
N15_B  = node_hash(15, EMPTY_LEAF, L_B)
R_A    = path recomputed from N15_A up to level 0, with empty sibling subtrees
R_B    = path recomputed from N15_B up to level 0, with empty sibling subtrees
R_AB   = the root with N15_AB = node_hash(15, L_A, L_B) on that path
```

The other subtrees along the two paths are empty and hold the default
`Z[d]` value of `docs/hash-storage.md` 6.3.

The storage before the exchange:

```
A: submissions/buckets/1/2/a/0.dqvn
   {"bk":"12a0","v":1,"n":1,"d":"<L_A>","s":"<sealA>"}
   {"hash":"12a0...","submitted":...,"msg":{... e1 ...}}

B: submissions/buckets/1/2/a/1.dqvn
   {"bk":"12a1","v":1,"n":1,"d":"<L_B>","s":"<sealB>"}
   {"hash":"12a1...","submitted":...,"msg":{... e2 ...}}
```

Neither node has a bucket file for the other's bucket yet; an absent file is the
empty bucket.

## 2. Connection and probes

Sync messages are one-hop, node-to-node only, signed by the sending node, and are
never relayed.  On a node-to-node connection becoming established, both ends send
their own probe immediately, without waiting for `nodeDiscoveryResp_v1`.  Both ends
also run a pass when the store resumes from a quiesce, on the periodic
`node.syncInterval` timer, and in reverse after serving a peer whose hashes
disagreed with ours (section 6).

For clarity the rest of this document follows A's pass first and B's pass next.
On a live connection the two passes run concurrently and their frames interleave;
each side has at most one outstanding request on the connection, and every response
names the responder's shard, root and epoch.

`rootEpoch` is the requester's local store epoch (`HashTree::epoch()`, also
carried in `TreeStats::epoch`): the store's counter incremented for each committed
batch, persisted in the checkpoint and carried on each journal record so replay
restores the same counter (docs/hash-storage.md 8.2).  It is each node's own
counter, not a network clock or a shared sequence number, and the two sides do
not compare it for equality; in M5 it is carried for logs and loop detection
only.  The values `41` for A and `40` for B here are illustrative (for example, A
has committed one more batch than B when the probes are sent) and the offset has
no effect on `inSync` or on the compare/fetch exchange.  The epoch is updated in
every response as well: `rootEpoch` names the epoch of the tree whose root the
responder is reporting at that moment.

The probes cross:

```
A -> B: submissionsSyncReq_v1
{
  "shardBitmask": 0, "shardValue": 0,
  "syncType": "probe",
  "rootEpoch": 41, "rootHash": "<R_A>",
  "treeSizeRecords": 1
}

B -> A: submissionsSyncReq_v1
{
  "shardBitmask": 0, "shardValue": 0,
  "syncType": "probe",
  "rootEpoch": 40, "rootHash": "<R_B>",
  "treeSizeRecords": 1
}
```

Each answers with its own root and `inSync: false`, because the roots differ:

```
B -> A: submissionsSyncResp_v1
{
  "syncType": "probe", "inSync": false,
  "shardBitmask": 0, "shardValue": 0,
  "rootHash": "<R_B>", "rootEpoch": 40
}

A -> B: submissionsSyncResp_v1
{
  "syncType": "probe", "inSync": false,
  "shardBitmask": 0, "shardValue": 0,
  "rootHash": "<R_A>", "rootEpoch": 41
}
```

If the roots had matched, `inSync` would be `true` and the pass would end with no
compare or fetch.  If a node sends a request naming another shard, the responder
answers `error_v1` with `ERR_SYNC_UNAVAILABLE` (210).  In M5 the optional `cutoff`
and `policyDigest` fields are absent; a request carrying either is refused with
`ERR_BAD_FIELD` (5).

## 3. Compare descent (A pulling B's missing record)

A compares its root against B's by descending the nodes that differ.  The first
compare names the root at level 0, position 0, span 6, with the index of A's
non-empty descendant at level 6:

```
A -> B: submissionsSyncReq_v1
{
  "shardBitmask": 0, "shardValue": 0, "syncType": "compare",
  "rootEpoch": 41, "rootHash": "<R_A>", "treeSizeRecords": 1,
  "compare": { "level": 0, "pos": 0, "span": 6, "children": [4] }
}

B -> A: submissionsSyncResp_v1
{
  "syncType": "compare",
  "shardBitmask": 0, "shardValue": 0,
  "rootHash": "<R_B>", "rootEpoch": 40,
  "childHashes": [ { "index": 4, "hash": "<N6_B>" } ]
}
```

A's value for that descendant is `N6_A`, which differs from `N6_B`.  Because
span 6 reported the node at level 6 (not a leaf), A asks about that node's
descendants at level 12:

```
A: compare { "level": 6, "pos": 4, "span": 6, "children": [42] }
B: childHashes [ { "index": 42, "hash": "<N12_B>" } ]
```

A's level-12 value `N12_A` differs from `N12_B`, so A asks about that node's
descendants at the leaves (level 12 plus the remaining span 4):

```
A: compare { "level": 12, "pos": 0x12a, "span": 4, "children": [0] }
B: childHashes [ { "index": 1, "hash": "<L_B>" } ]
```

B reports only its non-empty leaf, index 1 for bucket `0x12a1`.  A's local leaf
for `0x12a1` is empty, while B's is `L_B`, so A records bucket `0x12a1` as a
bucket to fetch.  A's local child index 0 (`0x12a0`, which B lacks) is not fetched
in this direction.  The compare queue is now empty and the fetchable set is not,
so A starts a fetch wave.

### 3.1 Summary-assisted catch-up

For a broad gap a compare descent can still queue many subtrees.  The driver instead runs
a summary sweep when:

- the local store is empty;
- the peer's record count, learned from its sync requests, is more than twice the local
  count; or
- a compare response leaves at least eight subtrees queued.

A sweep requests the shard's bucket range in fixed ranges of at most
`node.syncMaxBuckets` buckets (default 8192, so eight requests cover the unsharded tree) and
compares each returned `(bucket, count, leafDigest)` with the local
`HashTree::summaries()` rows for the same range.  A bucket missing locally or with a
different leaf digest joins the pending fetch set; a count difference with an equal leaf
digest is only logged.  The driver then runs the normal fetch wave.  There is no adaptive
splitting or summary pagination: if the responder refuses a summary range with
`ERR_SYNC_RANGE_INVALID` (for example because its `syncMaxBuckets` is smaller), the driver
disables summary for that connection and falls back to the compare descent rather than
aborting the pass.

## 4. Fetch and the first change to A

A asks for the range containing the diverging bucket.  The request carries no
`rootHash`; it names the inclusive bucket range and, on later pages, the opaque
`cursor` returned as `nextCursor`:

```
A -> B: submissionsSyncReq_v1
{
  "shardBitmask": 0, "shardValue": 0, "syncType": "fetch",
  "rootEpoch": 41, "treeSizeRecords": 1,
  "fetch": { "bucketStart": 0x12a1, "bucketEnd": 0x12a1 }
}
```

B streams the stored entry `e2` as a full stored record (its `msg` is the signed
core with mutable relay fields stripped), clamped by its configured record and
byte budgets.  This example fits one page, so `nextCursor` is absent:

```
B -> A: submissionsSyncResp_v1
{
  "syncType": "fetch",
  "shardBitmask": 0, "shardValue": 0,
  "rootHash": "<R_B>", "rootEpoch": 40,
  "records": [
    { "hash": "12a1...", "submitted": 1765000100,
      "msg": { "msgId": "msg-e2", "msgType": "qsoSubmission_v1", ... } }
  ],
  "maxRecords": 250, "maxBytes": 972800
}
```

If a page stops at a budget, the response still contains at least one entry when
one exists (an oversize record cannot wedge the walk), `nextCursor` is set, and A
sends another fetch for the same range with `fetch.cursor` set to that token until
a response has no cursor.  The current implementation's cursor names the last sent
entry as four hex bucket digits, a colon, and the 64 hex entry-id digits.

A inserts `e2` through `HashTree::insert_or_append()` (the sync merge rule of 9.5):

- its entry id is not present, so a line is appended to a new bucket file for
  `0x12a1`, with A's own `submitted` receipt time;
- the leaf digest for `0x12a1` becomes `L_B`, its path up to the root is
  recomputed, and the journal gets a record for the touched bucket.

After the insert A's tree and storage are:

```
A's tree after fetching e2:

depth 0                          R_AB
                                /    \
depth 1..14              [ same prefix path ]
                                |
depth 15                  N15_AB (pos 0x0950)
                             /          \
depth 16            leaf(0x12a0)   leaf(0x12a1)
                    L_A            L_B
```

```
A: submissions/buckets/1/2/a/0.dqvn   (unchanged)
   {"bk":"12a0","v":1,"n":1,"d":"<L_A>","s":"<sealA>"}
   {"hash":"12a0...","submitted":...,"msg":{... e1 ...}}

A: submissions/buckets/1/2/a/1.dqvn   (new file, appended entry)
   {"bk":"12a1","v":1,"n":1,"d":"<L_B>","s":"<seal>"}
   {"hash":"12a1...","submitted":<A's receipt time>,"msg":{... e2 ...}}
```

B's tree is still `R_B`; A's root is now `R_AB`.  A's peer root from the latest
response was `R_B`, so the roots still differ and A re-runs compare.  The descent
now finds `leaf(0x12a0)` present only on A (peer returns `[]`) and
`leaf(0x12a1)` equal on both (`L_B == L_B`), leaving no bucket to fetch.  A's pass
completes:

- the fetch carried `e2` and A applied one change;
- A's tree is a superset of B's, so A's root stays `R_AB` and differs from B's
  `R_B`.  A does not delete anything: B must pull `e1` in the other direction.

## 5. B's pass and convergence

B runs the same shape against A.  Its probe answered with `R_B` against A's
`R_A` (the probes cross before either node fetches), and its later compare
responses carry whatever root A has at that moment (`R_A` before A's insert,
`R_AB` after it).  At depth 16 B finds:

- `leaf(0x12a0)`: B is empty, A has `L_A` => bucket `0x12a0` to fetch;
- `leaf(0x12a1)`: B has `L_B`; A returns `[]` before its insert or `L_B` after
  it.  Either way B needs nothing from A there and fetches nothing.

B fetches `bucketStart`/`bucketEnd` `0x12a0..0x12a0` from A and receives `e1`.
Inserting it creates B's bucket file for `0x12a0` and recomputes `0x12a0`,
`N15`, and the path to the root.  B's tree and storage become:

```
B's tree after fetching e1:

depth 0                          R_AB
                                /    \
depth 1..14              [ same prefix path ]
                                |
depth 15                  N15_AB (pos 0x0950)
                             /          \
depth 16            leaf(0x12a0)   leaf(0x12a1)
                    L_A            L_B
```

```
B: submissions/buckets/1/2/a/0.dqvn   (new file)
   {"bk":"12a0","v":1,"n":1,"d":"<L_A>","s":"<seal>"}
   {"hash":"12a0...","submitted":<B's receipt time>,"msg":{... e1 ...}}

B: submissions/buckets/1/2/a/1.dqvn   (unchanged)
   {"bk":"12a1","v":1,"n":1,"d":"<L_B>","s":"<sealB>"}
   {"hash":"12a1...","submitted":...,"msg":{... e2 ...}}
```

B's re-compare now finds both leaves equal and no bucket to fetch; the pass
completes.  Both nodes hold both bucket files, the same `leaf(0x12a0)=L_A` and
`leaf(0x12a1)=L_B`, the same `N15_AB`, and the same root `R_AB`.

```
Before:                    After:
A root R_A   B root R_B    A root R_AB  B root R_AB
A: {e1}      B: {e2}       A: {e1,e2}   B: {e1,e2}
```

Because A's pass changed the store, A also starts passes with its other
same-shard peers immediately (DQ12); synced records are never re-flooded as
broadcasts.

## 6. Same-id merge and reverse sync

### 6.1 Same entry id with a later `issuedAt`

Entry identity (docs/hash-storage.md 6.1) excludes `issuedAt`; the stored copy
for an id is the one with the greatest signed `issuedAt`, and the leaf digest
commits to `(entry_id, issuedAt)`.  Suppose B's bucket held the same `id1` as A
but with a later `issuedAt`; write A's time as `t1` and B's later time as
`t1_later`, with `t1_later > t1`:

- B's compare still sees differing leaf digests for `0x12a0` and fetches it;
- `insert_or_append()` sees the existing entry id, compares `t1_later > t1`,
  replaces the stored line (a bucket rewrite, one line remains), keeps A's
  original `submitted` receipt time, and records the id in the journal's update
  list;
- `leaf_digest(0x12a0, ...)` changes because its time term changed, the path to
  the root is recomputed, and the next compare reports the new digest.

An incoming copy with an equal or lower `issuedAt` is a duplicate and changes
nothing.  The sync path never applies the local submission NACK rule; it merges
by entry id and time register.

### 6.2 Reverse sync after serving a peer

When a node answers a peer's sync request and the peer's merkle tree disagrees
with ours -- its probe or compare carries a different `rootHash`, a summary
request carries a different `treeSizeRecords`, or a fetch response sends records
-- the responder marks a reverse pass for that peer.  Each
subsequent sync request from that peer resets a 500 ms debounce timer; when the
peer's requests stop, the node probes the peer and runs its own compare/fetch
pass.  That is what lets a peer that initiated only one direction finish with both
sides converged: if B had fetched `e1` from A but A had not yet run its own pass,
A's reverse pass after B's transaction would fetch `e2` from B.

The other driver triggers use the same messages:

- connection established on either end: immediate probe (both sides);
- store resume after a quiesce: probe all same-shard peers;
- every `node.syncInterval` seconds per connection: periodic probe;
- after a pass that changed the store: passes with other same-shard peers.

A peer whose `nodeHello_v1` advertises a different `shardBitmask`/`shardValue` is
skipped without sending a sync request.  A peer answering `ERR_SYNC_UNAVAILABLE`
is marked unavailable for that connection.  A fetch error such as
`ERR_SYNC_RANGE_INVALID` (209) aborts the pass; a busy or paused peer
(`ERR_SYNC_BUSY` 302, `ERR_STORE_PAUSED` 305, `ERR_RATE_LIMITED` 301) aborts the
pass and is retried by a later trigger.  Three fetch waves in a row that receive
no records count as no progress; the driver aborts the pass rather than looping.

## 7. Packet-flow summary

```
A                                       B
|--- probe (R_A, E_A, count 1) -------->|
|<-- probe (R_B, E_B, count 1) ---------|
|<-- probe resp (inSync:false, R_B) ----|
|--- probe resp (inSync:false, R_A) ---->|
|--- compare L0 P0 span6 [4] ---------->|
|<-- compare resp childHashes {4,N6_B} -|
|--- compare L6 P4 span6 [42] --------->|
|<-- compare resp childHashes {42,N12_B}|
|--- compare L12 P0x12a span4 [0] ----->|
|<-- compare resp childHashes {1,L_B} --|   (bucket 0x12a1 to fetch)
|--- fetch 0x12a1..0x12a1 ------------->|
|<-- fetch resp records [e2] -----------|
|  A inserts e2: leaf(0x12a1)=L_B, root R_AB; re-compare finds no fetch  |
|  B's own pass fetches e1 from A's 0x12a0; B inserts e1; both root R_AB |
```
