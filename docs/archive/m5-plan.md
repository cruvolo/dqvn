# Milestone 5 Plan: QSO Submissions

Status: draft for review
Scope: Milestone 5 of `proposal.md` "Part 10: The Roadmap"

---

## 1. Purpose

This document breaks Milestone 5 (QSO submissions) into tasks that can each be
taken on alone: decided, implemented, tested and reviewed without waiting on the
rest of the milestone.  It records what already exists, what is missing, the
design questions that must be answered before certain code can be written, the
dependency order, and the criteria for calling the milestone done.

Numbering used throughout:

- `DQn` -- a design question, DQ1 to DQ18.  Each is itself a task with a written
  decision as its deliverable.
- `Tn` -- an implementation, test or documentation task, T15 to T42.  The two
  series do not overlap, and the task numbers begin at 15 to keep them from
  colliding with a design-question number when either is extended.

Every task lists its dependencies by id.  A task with no dependency can start
immediately.

---

## 2. What M5 Delivers (definition of done)

1. A client can take a QSO from its command line (`submission`, DQ14),
   build the wire-format submissions (three per QSO, one per timestamp bucket),
   and send them to a node.  A batch input file and a full `submit` command are
   deferred.
2. The node accepts each submission, validates everything it is able to
   validate, stores it on disk (no fsync in the submit path, DQ3),
   acknowledges it to the submitting client, and floods it to its node peers.
   A node that loses a record on a crash repairs it by syncing with a peer.
3. A node restarted after a submission still has the record.
4. A node that connects to a peer for the first time, and a node that has been
   offline for a while, both reach the same set of stored submissions as that
   peer.
5. A node can detect that it is missing records a peer has, and repair the gap
   without human intervention.
6. All of the above is covered by tests that run from `make test` on Linux, and
   that build and run on macOS and Windows through the existing CI workflows.
7. Every submission carries the crossband, cross-mode and satellite slots in
   its match string from the start: the fixed eight-field format with empty
   values for an ordinary QSO.  Ordinary, crossband, cross-mode and satellite
   contacts are all representable, so adding those features later is not a
   match-string change.
8. A source-routed frame (`error_v1`, `qsoSubmissionAck_v1`) crosses more than one
   hop: an intermediate node forwards it to the next hop without flooding, the
   node that is `dest` delivers it, a node holding the client a frame is
   addressed to hands it to that client, and a next hop with no connection
   answers the originator with `ERR_ROUTE_UNAVAIL` (DQ19, T47).

---

## 3. Out of Scope for M5

- Match-hash collision detection, decryption, QSL generation and QSL notices
  (Milestone 6).  M5 stores and moves submissions; it never matches them.
- ADIF and LoTW import (Milestone 7).  M5 submits one QSO at a time from
  `submission`; a batch QSO file is deferred, and ADIF is not M5.
- Trust scoring, web of trust, banning (Milestone 8).
- Award data handling beyond carrying the opaque `awards` object through
  (Milestone 9).
- Versioned QSO updates and superseding an existing record (Milestone 10).  M5
  carries `revision` as part of the entry identity and NACKs a repeat of the
  same revision, and the client keeps the local submission record that M10 will
  build the new-revision flow on; M5 has no way to produce a new revision.
- Sharding, rebalancing, and shard-aware sync (Release 2.0).  All nodes serve
  all hash prefixes in M5.
- Full crossband, cross-mode and satellite support: operator workflow, ADIF
  `BAND_RX`/`rxMode`/`SAT_NAME` import, the LoTW accepted-name list and alias
  mapping, QSL and award handling.  M5 reserves the match-string and payload
  slots (DQ15) and lets the library and tests populate them; the features are
  Release 2.0 and M7.
- Source-route discovery.  A node forwards a route the originator built, and a
  relay never adds, extends or replaces one (DQ19).  Asking peers for a route to
  an unknown id, the way the credential query in `docs/todo.md` would, is not
  M5: a frame whose return route cannot be built is logged.

---

## 4. Current State

### 4.1 Already implemented (verified in the working tree)

- `qsoSubmission_v1` payload type: `QsoSubmissionPayload` in `lib/include/Message.h`, with
  `to_json()`/`from_json()`/`validate()` in `lib/src/Message.cpp`, registered in
  the `deserialize()` message-type factory.
- `callsignSigningKey_v1` payload type: `CallsignSigningKeyPayload` in
  `lib/include/Message.h`, same plumbing, broadcast semantics, and relayed with
  the other broadcasts.  It publishes a station's callsign signing key (public
  key PEM plus its wire fingerprint); a `qsoSubmission_v1` names that key by fingerprint.
- Submission generation: `Qso::create_submissions()` in `lib/src/Qso.cpp` builds
  one flat `qsoSubmission_v1` payload per timestamp bucket (matchHash, revision, payload,
  keypart, signature, publicKeyFingerprint).  The callsign key itself is
  published separately, once per batch, in a `callsignSigningKey_v1` message
  (`CallsignSigningKeyPayload::from_keypair()`); the submission carries only the
  key's wire fingerprint (`KeyPair::fingerprint_wire()`).  It is byte-compatible
  with the POC except for that key indirection; DQ15/T39 change the match string
  and payload, so that compatibility ends.
- Normalization, validation, match strings, timestamp bucketing: `Qso.cpp`,
  `Timestamp.cpp`.  The match string is currently the five-field
  `call1|call2|band|mode|bucket_timestamp`; it has one band and one mode, and no
  crossband, cross-mode or satellite slots yet.
- Hashing and crypto primitives: `crypto::Hash` (Argon2id), `crypto::AesGcm`,
  `crypto::Sha256::hmac`, `crypto::Ed25519KeyPair`, `Base64`, `Bytes`.
- Broadcast flooding of `qsoSubmission_v1` and `qsl_v1` across the node mesh, with TTL
  handling, `seenBy` loop rejection and per-peer exclusion:
  `node/src/dqvn-node.cpp` (relay handler), `PeerConnection`, `TcpServer`,
  `OutboundConnectionManager`.  Client connections are deliberately not relay
  targets.
- Source-route validation, forwarding, local delivery and return routing (T47,
  DQ19, done): `Message::validate_dest_and_route()` holds `dest` and
  `sourceRoute` to the message's routing semantics (the last entry equals `dest`,
  no repeated hop, no hop already in `seenBy`, the route no longer than `ttl`, and
  the local id at the head of a received route), and `Message::prepare_for_relay()`
  pops the head when it names this node, decrements `ttl` under the configured
  clamp and appends to `seenBy`.  `EstablishedMessageHandler` forwards a frame
  whose `dest` is elsewhere on the single connection to the new head (a directed
  send, never the flood), answers the originator with `ERR_ROUTE_UNAVAIL` (116)
  when a hop has no connection and `ERR_TTL_INVALID` (101) when the remaining
  route cannot be paid for, delivers a frame only when `dest` is the local id, and
  sends the final hop to a client over the connection of the node that holds it
  (leaving the client's own id as the sole remaining route entry).  A refusal of
  a relayed frame is returned along the refused frame's `seenBy` reversed with the
  refusing component's own id dropped from the head; `Message::build_return_route()`
  builds that route, and a component with no route logs at error level and sends
  nothing.  `ERR_ROUTE_INVALID` is 115.
- Per-hash storage *design*: `docs/hash-storage.md` (a fixed-depth sparse Merkle
  tree over the top 16 bits of the match hash: bucket leaf files under
  `<configdir>/submissions/buckets/`, a 5 MiB in-memory node table, a checkpoint
  plus journal, and Merkle-based sync).  No storage code exists.
- Client submission: `submission` builds a QSO, selects the callsign key
  from the key store (DQ10, gh issue #52), publishes it to a node in a
  `callsignSigningKey_v1` message, and sends one `qsoSubmission_v1` frame per
  timestamp bucket after it, every frame a broadcast carrying
  `client.initialTtlMultihop` as its ttl (gh issue #56).  `--dry-run` prints
  every frame and contacts no node.  Acknowledgement waiting and the DQ11 local
  submission record are implemented (gh issues #73-#76, #78); QSL persistence
  and linking are M6.
  `test-connection` runs peer discovery, dials a node, sends
  `subscribeReq_v1`.
- Config: `client.initialTtlMultihop`, network `bucketSize_min`, `numBuckets`,
  `hashProfiles`, node/client identity keys, write-queue limits.

### 4.2 Missing

- Any on-disk storage code, and the Platform file primitives it needs beyond
  the standard library or boost (append, lock, sync, truncate, rename, delete,
  list), plus the local control channel (`install_control_channel` /
  `request_control`) for operator commands.  These should use the C++ standard
  library where it suffices instead of the Platform class; Platform
  implementations handle the differing behavior among Linux, macOS and Windows.
- The answer to a submission: the `qsoSubmissionAck_v1` type exists (T19) but
  nothing sends one, and a refused submission is logged and not answered (T26).
- Node-side handling of a `qsoSubmission_v1` it receives: it is validated (T18),
  routed by shard (DQ17) and stored (T25), on a connection the node accepted or
  one it dialed.
- Node-to-node submission sync: no `submissionsSyncReq_v1` /
  `submissionsSyncResp_v1`, no Merkle comparison, no cursor, no gap detection.
- Any operator tooling: `store-info`, `store-verify`, `store-compact`,
  `store-export`, `store-import` or `store-restore`.
- Any of the M8/M14 deletion policy: the `dqnv/` files, eviction certificates,
  disqualifications, or the retention cutoff.
- Client QSL persistence: no QSL record store, client QSL ingestion or one-way
  `qslRefs` linking yet (M6); the local QSO submission record (DQ11) is
  implemented.  There is no batch QSO input.
- Any way for a client to see an inbound message other than the ones the
  connection manager consumes internally: `OutboundConnectionManager` has
  connect/disconnect/relay/originator-key callbacks only, so an ack has nowhere
  to land.
- Crossband, cross-mode and satellite placeholders in the match string, and the
  QSO model and payload fields they need: `Qso` has one band and one mode and no
  other-station fields, and the payload has no satellite name (DQ15, T39).

---

## 5. Design Questions

Each question below is a task: the deliverable is a written decision.  The
decision belongs in `protocol.md` when it changes the wire format, in
`docs/hash-storage.md` when it changes storage, and in `docs/m5-decisions.md`
(a new file) in all cases, with a short rationale and the alternatives that were
rejected.  The recommendation given here is a starting point, not a decision.

### DQ1: Keep `qso_v1`, or rename to `qsoSubmission_v1`?

Context: `proposal.md` M5 asks "maybe rename to `qsoSubmission_v1`? TBD".  The
type is already implemented (`QsoSubmissionPayload`), documented in `protocol.md`, and
used in tests.  Renaming now costs a protocol edit, a class rename, test churn,
and nothing else: there is no deployed network yet, so it is cheap today and
more expensive after M7.

Options: (a) keep `qso_v1`; (b) rename to `qsoSubmission_v1` for symmetry with
`qsoSubmissionAck_v1`.

Decision: (b) rename to `qsoSubmission_v1`.  This overrules the recommendation
originally recorded here, which was (a) on the grounds that `qso_v1` is shorter
at three frames per contact.  The symmetry with `qsoSubmissionAck_v1` and the
fuller name won.  The wire type, the payload class (`QsoSubmissionPayload`) and
`protocol.md` are renamed accordingly.

Blocks: `T19`, `T23`.

### DQ2: What does `qsoSubmissionAck_v1` confirm, and when is it sent?

Context: the client's only signal that a submission is safely in the network is
this ACK.  A QSO produces three frames; a client submitting a thousand QSOs
produces three thousand ACKs (from each node that accepts them).

Sub-questions and options:

- Granularity: one ack per frame (per bucket), or one ack per QSO?  Per frame is
  the natural primitive, since each frame is an independent `qsoSubmission_v1` message
  with its own `msgId`; the client aggregates three acks into one QSO result.
- Rejection: a `success`/`errorNum` field inside the ack, or a separate
  `error_v1` for rejections?  `protocol.md` already defines `error_v1` for
  invalid requests, so rejection is `error_v1` with `inResponseTo` set to the
  submission's `msgId`, and the ack means "accepted".
- Durability: is the ack sent when the record is queued, when it is written, or
  when it is on stable storage (fsync'd)?  Decision: sent when the record is
  enqueued into the store -- accepted, not fsync'd.  DQ3 chose no fsync in the
  submit path, and a record lost to a power failure is repaired by peer sync.
  The ack is an acceptance signal, not a durability promise; a client that needs
  the record preserved re-sends it and gets `duplicate`.
- Duplicate submissions: the same QSO re-sent (a lost ack, a resumed batch)
  produces a record that is already present.  Is that an error or an
  acknowledgement?  Recommendation: acknowledgement, carrying a `duplicate`
  status, so a retrying client terminates rather than retries forever.

Proposed `qsoSubmissionAck_v1` payload (per DQ1/DQ2):

```jsonc
{
  "inResponseTo": "<msgId of the qsoSubmission_v1 frame>",
  "matchHash": "<echo of the submission's matchHash>",
  "state": "ACK" | "NACK",            /* extensible string, not a bool */
  "status": "Success" | "Duplicate",  /* extensible string, not a bool */
  "highestRevision": 1,               /* when NACK Duplicate, tell client: need a revision greater than this */
  "storedAt": 1745942400              /* unix time the node committed it */
}
```

Semantics: source routed, multi-hop, `src` the node, `dest` the submitting
client's id, sent from node to node and ultimately to the client.  Each node
processing a submission will generate an ack.

Blocks: `T19`, `T20`, `T26`, `T30`, and `T47` for the delivery of an ack generated
by a node the client is not directly connected to (DQ19).

### DQ3: Storage durability and the cost of fsync

Decision: (c) -- **no fsync in the submit path**.  A submission is appended to its
bucket file, one journal batch is written after it, and the ack follows the
enqueue.  A node that loses a record to a power failure re-syncs it from a peer,
which is the durability model `proposal.md` already assumes for a node that comes
back online.

Why not (b) group commit: it was the recommendation when the store was an
append-only file whose only recovery path was the fsync itself.  The redesign
(`docs/hash-storage.md` section 8) has a checkpoint plus journal whose purpose is
*crash recovery*, not a durability promise to the client, and its baseline check
repairs a bucket file in either direction (a longer file is an append whose
journal record was lost; a shorter one is a compaction whose journal record was
lost).  An fsync per commit would buy the client nothing it cannot get by
re-sending and receiving a `duplicate` ack (DQ2).

The checkpoint is the only place that syncs: it fsyncs every dirty bucket file,
then writes and fsyncs `nodes.dqvn`, then renames, so a checkpoint never names a
line a power loss took.  A checkpoint happens when the journal reaches
`node.checkpointJournalMiB` (default 16) or every `node.checkpointIntervalSec`
(default 300) (DQ18).

Consequence for the ack: it is an acknowledgement of acceptance (`ERR_STORE_PAUSED`
while quiesced aside), not of stable storage, and `docs/m5-decisions.md` DQ2 says
so.

Blocks: `T16`, `T26`.

### DQ4: Finalize the storage record format, and fix `hash-storage.md`

Decision: finalized in `docs/hash-storage.md`; the detailed answer is also
in `docs/m5-decisions.md` as "DQ4".  The points the implementer needs:

- **Tree:** fixed depth 16, one leaf per 16-bit bucket, sparse, with a
  precomputed empty-subtree table.  Root at `<configdir>/submissions/`; bucket
  `0xa12f` at `buckets/a/1/2/f.dqvn`; directories 0755, files 0644.
- **Entry line:** `{"hash","submitted","msg"}`.  `hash` first, `submitted` is the
  storing node's receipt time, and `msg` is the *signed core* of the frame
  (`msgId`, `msgType`, `src`, `dest`, `issuedAt`, `expiresAt`, `nonce`,
  `payloadStr`, `signature`) with the mutable relay fields stripped.  `payloadStr`
  holds the decoded payload JSON string in place of the wire header's base64
  `payload` field, with the exact payload bytes the frame signature covers.
- **Entry id:** SHA-256 over the domain string `"dqvn-entry-v1"`, a `0x00` type
  byte, `match_hash`, the revision as a big-endian u64, `fingerprint`, `keypart`
  and `payload_signature`, in that order; section 6.1 of `docs/hash-storage.md`
  gives the byte-exact input.  The domain string and type byte are what separate
  the id from any other hash built from the same fields.  The signature signs the
  plaintext award payload, so the id is stable across re-encryption; the frame
  header and ciphertext are excluded.
- **Time register:** the stored copy of an id is the frame with the greatest
  signed `issuedAt`; the leaf digest commits to `(entry id, stored time)`.  This
  is what makes eviction convergent.
- **Dedup:** the store dedupes on the entry id and merges by time; the handler
  separately NACKs a repeated `(matchHash, revision, fingerprint)` per DQ2.  Sync
  merges by id/time and does not apply the NACK rule.
- **Deletion:** M5 ships `erase()` and compaction; the policy (certificates,
  disqualifications, retention) is M8/M14.
- **Crash and layout rules:** no fsync in the submit path (DQ3), the baseline
  check of section 8.3, the bucket header's count/digest/seal, and the journal's
  removal and update lists.

The previous DQ4 text (truncated tail, tombstones, dedup triple) is superseded;
the document it asked to fix now states all of it.

Blocks: `T16`, `T24` (done), `T27`.

### DQ5: Where does storage run?

Decision: (c) -- **inline on the io_context, with no fsync**, as recorded in
`docs/m5-decisions.md`.  This is compatible with the tree design: the format
needs exactly one mutator (section 19.1 of `docs/hash-storage.md`), and the io
thread is it.  There is no store worker and no completion plumbing in M5.

The cost is that a bucket open, a bucket scan on sync, or a compaction blocks
every connection while it runs.  Section 10 of `docs/hash-storage.md` sizes
those operations: a warm lookup is an indexed read, a cold one scans at most a
few MB, a compaction rewrites one bucket, and a sync fetch is bounded by
`node.syncMaxRecords`/`node.syncMaxBytes`.  If profiling on the test network
shows a stall that matters, a single worker with a queue can be introduced
without changing the on-disk format or any recovery rule (section 19.1 says so
explicitly), but that is not M5 work.

Blocks: `T16`, `T25`, `T27`.

### DQ6: What ordering does submission sync use?

Decision: no global order and no `since` cursor for correctness.  Sync compares
Merkle subtree hashes and fetches the differing buckets; the ordering question
does not arise.  The session has four phases (`docs/hash-storage.md` section 12):

1. **Probe** the shard root, root depth and epoch, record count, and (M8/M14)
   the applied cutoff and policy digest.  Equal roots and policy end the session.
2. **Compare** a bounded span of children at a time (`span` <= 6, at most 64
   child references), descending only into subtrees that differ; both sides may
   fill gaps, so the exchange is symmetric.
3. **Fetch** the differing buckets with a budget (`maxRecords`, `maxBytes`) and a
   cursor, as entries (full stored lines), not bare frames.
4. **Terminate** when the roots agree; no progress on three rounds is
   `ERR_SYNC_DIVERGED`.  A record below the receiver's cutoff or covered by a
   known disqualification is not inserted, and a same-id copy with a greater
   `issuedAt` replaces the stored one.

The messages are `submissionsSyncReq_v1` and `submissionsSyncResp_v1` (one hop,
node-to-node, same-shard only, never relayed).  The plan's previous names
`qsoSubmissionsReq_v1`/`qsoSubmissionsResp_v1` and the count-summary recommendation
are withdrawn.  A summary mode remains for the deletion case: per-bucket counts
and leaf digests, to distinguish a peer with a newer cutoff from a peer missing a
live record.

Blocks: `T32`, `T33`.

### DQ7: How is a sync response paginated?

Decision: the request carries `maxRecords` and `maxBytes`; a response carries an
array of entries plus `nextCursor`.  An empty page with a cursor means "continue";
an empty page without one means the range was genuinely empty, which the
requester can act on because the tree commits to emptiness.  The responder emits
at least one entry when one exists even if it alone exceeds `maxBytes`, so a
large record cannot wedge the walk, and clamps `maxBytes` to leave room for the
frame header.  The field table is `docs/hash-storage.md` section 13.2.

Blocks: `T19`, `T32`.

### DQ8: What can a node actually validate about a submission?

Context: everything identifying about a submission is inside the encrypted
payload, and the encryption key cannot be recovered until a match.  This shapes
what M5 can reject, what M6 must check, and what M8 can ever enforce.  Worth
writing down before the validation code is written, because the temptation is to
specify checks the node cannot perform.

What a node *can* check at submission time: message-level checks it already does
(signature against the client's TOFU key, `seenBy`, TTL, nonce, dupes); payload
structure (matchHash decodes to exactly 32 bytes, keypart to 32 bytes, the
ciphertext field has `iv:ct:tag` with a 12-byte IV and 16-byte tag on decode,
publicKeyFingerprint decodes to a 32-byte digest, signature decodes to 64
bytes); the `revision` is one it knows; for the separate `callsignSigningKey_v1`
message, that its publicKey parses as an Ed25519 SubjectPublicKeyInfo PEM and
that its fingerprint matches the one the submission names; size and rate bounds
(DQ9).

What it *cannot* check: whether the callsign signature is valid (its payload
bytes are encrypted); whether the Argon2id parameters match the year's ratchet
(neither the parameters nor the contact year are visible); whether the two
callsigns are plausible; whether the record is a real QSO at all.

Consequences to record: the callsign signature is verified at match time, when
the payload is decrypted (M6); the yearly ratchet cannot be enforced by nodes at
submission time, so the ratchet is a client contract and a match-time
consistency property, not a node-enforced rule; and the only submit-time lever
against abuse is rate limiting, since content is opaque by design (`todo.md`
already asks whether anti-spam is impossible in principle -- this is where that
is decided for this milestone).

One more, from the storage design: the entry id (`docs/hash-storage.md` 6.1)
includes the callsign signature, but the node only *hashes* it, it cannot
*verify* it before a match.  That is safe: the id is computed from bytes the
sender published and every receiver can recompute identically, and authenticity
is still established at match time (M6).  A node that stored an unverifiable
signature has stored opacity, not trust; trust is DQ8's list and M8.

Blocks: `T18`, `T25`, `T20`.

### DQ9: Which anti-spam bounds land in M5?

Decision (revised 2026-12-12; the earlier answers, which deferred the disk bounds
and then kept them reserved, are superseded -- see `docs/m5-decisions.md` DQ9):
M5 implements (iv), the bound on
outstanding sync bytes per peer (`node.syncMaxBytes`, `node.syncMaxRecords`), and
the per-bucket entry cap (`node.maxEntriesPerBucket`, refused with
`ERR_BUCKET_FULL`) that the store already carries.  It also enforces the two
disk-space bounds (`node.storeMinFreeMiB`, `node.storeMaxMiB`), per the user's
instruction on gh issues #41 and #42: a store that opens with a bound already
violated is a fatal, legible startup failure, and one that reaches a bound while
running pauses -- new entries are refused with `ERR_STORE_PAUSED`, the store
re-checks on every entry and every ten seconds, and it resumes by itself once the
pressure clears.  What stays deferred is the reclamation the cap is meant to
drive (the local-policy deletion of `docs/hash-storage.md` 16.6, M8/M14) and the
`degraded` flag in discovery, which needs a protocol field.

`node.storeRetentionDays` is deferred with that policy as well: the key, its
default, and its `networkParams` comparison arrive with the certificates that
read it, since a key nothing consults would be a rule no test can state.

Blocks: `T25`, `T32`, `T33`.

### DQ10: Where does a client keep a per-callsign key?

Decision: `~/.config/dqvn/callsignKeys/`, one private key PEM file per callsign,
serialized and deserialized through `KeyPair`; directory mode 0700 through
`Platform::create_private_directory()`, key files mode 0600 through
`Platform::write_file_atomic()` (revised 2026-12-15, gh issue #52; the earlier
"files mode 700" was a slip -- 0700 on a file is owner-execute, and 0600 is what
the issue asks for and what the platform's own private-file helper sets).
`--keyfile` is removed in the same revision: `submission` takes the signing
key for `--mycall` from the store, and generates and stores one on first use if
it does not exist.  A callsign must be transformed to a path-safe name because
many contain `/` as a prefix or suffix separator, and the file is given the
`.pem` of the form it holds (`W1AW/3` is `W1AW_3.pem`).

The store's API names no concrete key type: a key is loaded through the
algorithm-agnostic `KeyPair::load_private_key_pem()` and handed out as a
`std::shared_ptr<const crypto::KeyPair>`, and the one concrete site left is the
file-local generator that produces a fresh key (the counterpart of Config's
`generate_identity_keypair()`).  A loaded key whose `algorithm()` is not
`crypto::kIdentityAlgorithm` is refused: the dispatcher accepts RSA, which is an
LoTW certificate and never a callsign signing key.

The directory name `callsignKeys` (not `callsigns`) matches the decision; the
path is overridable by `client.callsignKeyDir`.  M7's LoTW-imported keys use the
same PEM form.

Blocks: `T21`, `T29`, `T30`.

### DQ11: How does the client avoid double-submitting, and what happens to a lost ack?

Context: a batch of a thousand QSOs takes minutes; a crash, a disconnect, or a
dropped ack in the middle is normal.  Re-sending a record is safe (the node
dedups and answers `duplicate`, DQ2), so the risk is not correctness but wasted
work and confusing output.

Options: (a) no spool: the client reports what was acknowledged and exits, and
the operator re-runs the whole batch (safe because of dedup, wasteful); (b) a
spool file of unacknowledged frames, written before sending and removed on ack,
resumed with `--resume`; (c) keep a client record of the QSO details and the
submissions, which is required to know that a new revision is needed.

Recommendation: (c) in its minimal M5 form, using (b) as the mechanism.  The
client keeps a local record of the QSOs it has submitted, indexable by QSO
identity -- the callsigns, band, mode and contact timestamp, which is the match
string without its bucket -- so a resumed run can skip a QSO it has already
submitted *before* paying for the Argon2id hash.  Each entry records that
identity, the revision, the callsign key it was signed with, the match hashes
generated for it, and the acknowledgement state of each frame; the queue of
unacknowledged frames is part of that record rather than a separate spool file.

This is more code than a bare spool, but it is the thing M10 needs anyway: a
submission for a match hash that is already submitted, with changed award data,
is a new *revision*, and the only way to know that is to have kept the record.
The local record must not be treated as authoritative for correctness: the
node's `duplicate` acknowledgement (DQ2) is what makes a re-send safe, so a lost
or stale local record costs wasted frames, never a bad match.  M5 records
revision 0 only and has no way to produce a new revision; M10 builds the
new-revision flow on top of this record.  `--dry-run` (print the frames without
sending) should exist regardless, since it is the easiest way to test submission
without a node.

Blocks: `T30`, `T31`.

### DQ12: Should synced records be re-flooded or acknowledged?

Decision: no, and sync is same-shard only.

- Synced records are inserted locally and are never re-flooded.  A record that
  only arrived by sync is old by definition; re-flooding it would inject it into
  the mesh on every anti-entropy pass.  After a sync with one peer completes,
  node A begins a sync with its other same-shard peers immediately; that is how
  the result reaches them, not a broadcast.
- All nodes accepting a submission send a `qsoSubmissionAck_v1`.  A node
  outside the submission's shard relays it and does not store it or ack it.
  The nodes of the correct shard store it, and the client must only wait for
  the first successful ack.  Further acks may be received and the client should
  make a record of all acks received.
- Sync sessions exist only between nodes advertising the same shard
  (`shardBitmask`, `shardValue`; the depth of the shard root is the popcount of
  the mask and is not carried).  A request for another shard is
  `ERR_SYNC_UNAVAILABLE`; there is no shard-mismatch error.

State all three rules in `protocol.md` (T23).

Blocks: `T25`, `T32`, `T33`.

### DQ13: How does an inbound application message reach the client?

Decision: (a), a generic message handler callback
(`set_message_handler(std::function<void(Message&)>)`) invoked on the io_context
thread for message types the connection manager does not consume.  The message is
validated as far as the connection can validate it.  A message handled this way
whose callsign key is unknown is queued while a `callsignSigningKey_v1` request
goes out to the node; it is not dropped.  The callback must be set before
`start()`.

Blocks: `T22`, `T30`; through T22, `T43`, `T44`.

### DQ14: What does the client's local QSO input look like?

Decision: for M5, the client uses the `submission` command line to submit a
single QSO (three records).  There is no batch QSO file and no `submit` command
in M5; the format below is recorded for the batch form that follows, because
`create_submissions()` already takes the same fields.

The callsign key is chosen automatically from `--mycall`; if no key exists for
that callsign, one is generated and stored (DQ10).  `--their-band`, `--their-mode`
and `--sat` are added so the library and tests can populate the crossband,
cross-mode and satellite slots.

If a batch input is built, it is a JSON array (or JSON Lines file) of objects
with `my_call`/`their_call`/`band`/`mode`/`utc_time`/`awards`, plus the optional
`their_band`, `their_mode` and `sat`.  The ADIF parser in M7 feeds the same
in-memory form.

Blocks: `T30`, `T40`.

### DQ15: How do crossband, cross-mode and satellite placeholders enter the match string?

Decision: the match string becomes eight fixed fields:

```
match_string = "call1|call2|band1|band2|mode1|mode2|sat|bucket_timestamp"
```

- `call1`/`call2` are the lexicographically sorted callsigns, as today.  `band1`/`mode1`
  are `call1`'s transmit band and mode; `band2`/`mode2` are `call2`'s.  Each station maps
  its own values to the slot its callsign occupies, not always to the `1` slot.
- `band2` is empty when both stations are on the same band.  `mode2` is empty when both
  use the same mode after normalization.  A crossband QSO sets `band2`, a cross-mode QSO
  sets `mode2`, and a QSO that is both sets both.  `mode2` is `call2`'s transmit mode,
  which is `call1`'s receive mode.
- `sat` is the normalized satellite name, empty for a non-satellite contact.  Both
  stations must log the same name.
- The timestamp is field 8, the Unix bucket timestamp.
- `band1`/`band2` and `mode1`/`mode2` use the existing normalization (band aliases,
  `LSB`/`USB` -> `SSB`).

Examples:

```
W1AW|ZL1ABC|15m||SSB|||1796918000          ordinary, single-band single-mode
AB1C|W1AW|160m|80m|SSB|||1796918300        crossband
AB1C|W1AW|70cm||FM||AO91|1796918600        satellite, same band/mode
K2CR|NE1C|2m||SSB|CW||1796918900           cross-mode (K2CR SSB, NE1C CW)
```

**Satellite canonicalization.**  M5 uppercases and removes every character that is not
`A-Z` or `0-9`, so `AO-91`, `AO 91` and `AO91` all become `AO91`.  M5 accepts any input
and applies that stripping; it does not require the LoTW list.  M7's ADIF import owns the
canonical LoTW accepted-name list, the alias mapping for satellites with multiple names
(`CAS-3A`/`XW-2A` -> `XW2A`, `TQ-1`/`TO-108` -> `TO108`), the warning/prompt for a name
not on the list, and the rule that `RX_BAND`/`RX_FREQ` are ignored when `PROP_MODE==SAT`
with a non-empty `SAT_NAME`.  The mapping is a separate config file that can be updated
from GitHub independently (M7).

**Trailing-pipe canonicalization.**  All trailing `|` characters are stripped before
hashing.  The timestamp is field 8 and is never empty, so this is a no-op today; it lets
a future optional field appended after the timestamp be absent or empty and still hash
identically.

**Missing other-station values.**  On the client command line, if the other band or mode
is not supplied, the QSO is assumed same-band and same-mode and the field is empty.  For
ADIF, a missing `BAND_RX` means the same band; `rxMode` is the other station's mode (M7).

**Payload.**  `sat` is added to the encrypted payload.  Each side keeps its own `band`
and `mode`; `their_band`/`their_mode` are inputs used to build the match string and are
not payload fields, because the two payloads supply both sides at match time.  M6
cross-checks that the two payloads agree on the satellite name and that the band/mode
pair is consistent with the match string.

The old seven-field recommendation (one `mode`, `no truncation`) is withdrawn.

Blocks: `T39`, `T40`, `T41`, new cases in `T31`.

### DQ16: Operator control channel and quiescing

Decision: a local control channel rather than another signal.  `Platform` gains
`install_control_channel()`/`request_control()`: an `AF_UNIX` socket with 0600 on
POSIX, a current-user named pipe on Windows, line-delimited JSON commands
(`info`, `verify`, `compact`, `evict`, `export`, `resume`).  `SIGUSR1` stays the
dump and `SIGINT`/`SIGTERM` the shutdown; `SIGUSR2` is not used.  `store-export`
quiesces through the channel, copies, and resumes; the timeout is the safety net.
`store-import` and `store-restore` are standalone.  Details in
`docs/hash-storage.md` 22.1.

Blocks: `T15`, `T17`, `T42`.

### DQ17: Submission routing in a sharded network

Decision: a submission whose `matchHash` is outside a node's shard is relayed,
not stored and not acked; the shard's nodes store it and the client's node acks
it.  Sync is same-shard only, and a request for another shard is
`ERR_SYNC_UNAVAILABLE`.  There is no `ERR_SHARD_MISMATCH`.  The match hash is in
the clear, so the check is a 16-bit comparison, not a hidden-field problem.

Blocks: `T20`, `T23`, `T25`.

### DQ18: Checkpoint cadence

Decision: by journal bytes and time: `node.checkpointJournalMiB` (16) or
`node.checkpointIntervalSec` (300), whichever comes first.  Replay cost is
proportional to journal bytes; the checkpoint is about 5 MiB.

Blocks: `T16`, `T21`.

### DQ19: How are source-routed frames forwarded, delivered and returned?

Answered on 2026-12-16 and promoted into M5 (gh issue #49, T47) from `docs/buglist-todo.md` item 18,
whose user decisions answer the questions that item raised.  Answer: an intermediate node forwards the
frame to the new head of its route (a directed send, never the flood) and answers
`ERR_ROUTE_UNAVAIL` when that hop has no connection; local delivery happens only when `dest` is the
local id, and the final hop of a route reaches a client through the connection of the node that holds
it; an `error_v1` (or an ack) is returned to the originator along the route reversed from the refused
frame's `seenBy`, logged at error level when no route can be built; a relay never adds, extends or
replaces a route.  The full answer is `docs/m5-decisions.md` DQ19; the sub-tasks are T47a to T47g.

Blocks: `T47a` to `T47g`, and `T30` (gh issue #26).

---

## 6. Task Breakdown

Sizes are rough: S is a focused change with its own tests, M is a day or so of
work across a few files, L is a multi-day task that should be reviewed in
pieces.

### Phase 0: Decisions

| Id | Task | Depends | Size |
|----|------|---------|------|
| DQ1 | Decide the submission message name; record it | - | S -- DONE |
| DQ2 | Decide ack granularity, fields, and durability promise | - | S -- DONE |
| DQ3 | Decide durability/commit policy for storage | - | S -- DONE |
| DQ4 | Finalize the storage record format; fix `hash-storage.md` | - | S -- DONE |
| DQ5 | Decide the storage threading model | - | S -- DONE |
| DQ6 | Decide the sync ordering and gap-detection scheme | - | M -- DONE |
| DQ7 | Decide sync response pagination and budgets | - | S -- DONE |
| DQ8 | Write down what a node can and cannot validate | - | S -- DONE |
| DQ9 | Decide which anti-spam bounds M5 implements | - | S -- DONE |
| DQ10 | Decide per-callsign key location and format | - | S -- DONE |
| DQ11 | Decide the client's local submission record (dedup, resume, versioning) | - | M -- DONE |
| DQ12 | Decide re-flood and ack scope for synced/relayed submissions | - | S -- DONE |
| DQ13 | Decide how inbound application messages reach the client | - | S -- DONE |
| DQ14 | Decide the client's local QSO input format | - | S -- DONE |
| DQ15 | Decide crossband, cross-mode and satellite match-string slots | - | M -- DONE |
| DQ16 | Decide the operator control channel and quiescing | - | S -- DONE |
| DQ17 | Decide submission routing in a sharded network | - | S -- DONE |
| DQ18 | Decide the checkpoint cadence | - | S -- DONE |
| DQ19 | Decide source-route forwarding, delivery and return routing | - | M -- DONE |

Deliverable for all of Phase 0: `docs/m5-decisions.md` (sections appended, DQ15
updated in place), plus edits to `protocol.md` and `docs/hash-storage.md` where a
decision changes them.  Every DQ needed by M5 is recorded there.  Each decision is small enough to
be reviewed on its own.

### Phase 1: Library foundations

| Id | Task | Depends | Size |
|----|------|---------|------|
| T15 | Platform storage primitives and control channel | - | L |
| T16 | `HashTree`: geometry, bucket files, merge, checkpoint/journal, compaction | DQ4, T15 | L |
| T17 | Control channel and quiesce plumbing in the node | DQ16, T15 | M |
| T18 | Submission payload structural validation helper | DQ8 | S |
| T19 | Payloads: submission ack, sync request and response | DQ1, DQ2, DQ7, DQ17 | M |
| T20 | Protocol error numbers and messages for submission, sync and quiesce | DQ8, DQ9, DQ16 | S |
| T21 | Config keys for the store, sync, rate limits and callsign keys | DQ9, DQ10, DQ18 | M |
| T22 | `OutboundConnectionManager` inbound application message handler | DQ13 | M |
| T39 | `Qso` crossband/cross-mode/satellite fields and match string | DQ15 | M |

T15 -- `lib/include/Platform.h` plus the four platform implementations and their
tests.  Don't add to Platform when work-alikes exist in the standard library or in
Boost.  Needed by the store and the control channel, and only by them, so it is a
cleanly separable change: open-for-append (creating parent directories), advisory
lock and unlock, flush to stable storage (checkpoint only), file size, truncate to
offset, atomic rename, remove, directory listing (name plus type), and the control
endpoint (`install_control_channel`, `request_control`, and the name derivation:
`AF_UNIX` socket with 0600 on POSIX, current-user named pipe on Windows).  Every
one of these is OS-specific, so per `CLAUDE.md` none may appear in `HashTree.cpp`
as a direct system call.  POSIX implementations are the reference; Windows uses
`_open`/`_O_APPEND`, `LockFileEx`, `FlushFileBuffers`, `_chsize_s`, `MoveFileEx`,
`FindFirstFile`, and `CreateNamedPipe`/`ConnectNamedPipe` with a security
descriptor for the current user.  Tests must run two users concurrently, so use
`mkstemps()`-style random paths through `libdqvn_testsupport.a`; the socket test
checks that a second user is refused, and the pipe test checks the ACL.

T16 -- `lib/include/HashTree.h`, `lib/src/HashTree.cpp`, license LGPLv3 only as
`docs/hash-storage.md` states.  The implementation splits into six reviewable
pieces, T16a-T16f; M5 delivers a-e and 2.0 delivers f:

- **T16a** geometry and hashing: the 16-bit bucket path (one hex nibble per
  component, `buckets/a/1/2/f.dqvn`), the leaf digest over `(entry id, stored
  issuedAt)`, the interior `level`-bound node hash, the empty-subtree table, and
  the in-memory node table with its 1 MiB bucket-metadata array.  It also opens
  a fresh store: it creates the root, `buckets/` and `tmp/`, and writes or
  validates `meta.dqvn` (24 bytes: magic, format version, tree depth, creation
  time, every integer big-endian).  Taking `writer.lock` is T16b, and the
  explicit file modes are T16b and T27.
- **T16b** bucket files: the header (`bk`, `v`, `n`, `d`, `s`), append one JSON
  line per entry with `hash` first and `msg` stripped to the signed core with the
  decoded `payloadStr`, lookup
  returning all entries for a full hash, the same-id merge by greatest
  `issuedAt` (a rewrite), the DQ2 NACK being the handler's job rather than the
  store's, torn-tail repair, and the 0755/0644 permissions.  It also takes the
  single-writer `writer.lock` of `docs/hash-storage.md` 19.1, being the first
  piece that writes: `open()` fails legibly when another process holds it, and
  it is released only while quiesced.  T16a created the layout without it, and
  no other piece claimed it; the test is P3 of 21.7.  -- DONE, including the two
  disk-space bounds (`node.storeMinFreeMiB` and `node.storeMaxMiB`, gh issues
  #41 and #42): `open()` refuses a store that is already past either one,
  `insert_batch()` refuses a new entry while one is violated, with
  `ERR_STORE_PAUSED`, `Platform::free_space_bytes()` and `HashTree::store_bytes()`
  are the two measurements, `HashTree::check_space()` is the comparison and its
  log, and `StoreSpaceGuard` is the periodic re-check that resumes a paused store
  while nothing is being submitted.  Tests are 21.8 (`test_hash_tree_space.cpp`),
  P5 of 21.7 and `StoreStartupSuite` in `node/tests/test_node_store_cli.cpp`.
  The node opens the store at startup and arms the guard, ahead of the rest of
  T27: a store below a bound or one another node holds now stops the node, and
  the operator reads the store's numbers in its startup log.

  `open()` also takes the store's configuration, because the per-bucket cap
  (`node.maxEntriesPerBucket`) is the first setting the store reads.  With no
  checkpoint to read yet, `open()` rebuilds the table from the bucket files --
  the full rescan of 8.3, which T16c keeps as the fallback for a lost or corrupt
  checkpoint rather than the rule, so that code is not thrown away.  The bucket
  index cache of 10.3 is not built: an operation reads the bucket file it
  touches, which is the cold path of 9.1, and `node.bucketIndexCacheMiB` is
  validated and reserved: whether it is worth building is a measurement of real
  workloads, not an assumption, and is recorded as gh issue #39 outside M5.
- **T16c** checkpoint and journal: the `nodes.dqvn` format, the journal record
  with add/delete/update lists and `committedBytes`, replay, checkpoint ordering
  (fsync dirty buckets, then checkpoint, rename, truncate), torn-journal rules,
  the baseline check in both directions, and the policy files' inert M5 state.

  The byte layout of both files is now exact, and `docs/hash-storage.md` 8.2
  states it: the journal record's `length` counts its body only and the CRC32C
  covers the length field and the body, so a corrupt length fails the check
  instead of aiming a reader at the wrong offset; the checkpoint's `nodeCount`
  is the interior nodes of an unsharded store (`2^16 - 1`) and a checkpoint that
  names any other is discarded like any other unreadable one; its `flags` word
  is written with the dirty bit cleared, since the file it names has just been
  fsynced.  A record that is bad but is not the final one does not make the
  start fail: 8.2 calls that a fatal integrity error and 8.3 repairs a corrupt
  journal by scanning the bucket files, and what the implementation does is the
  repair -- the journal is discarded whole, never partially believed, and the
  files, which are the authority, are then the only record.  A journal with no
  checkpoint to attach to is discarded for the same reason, and a table rebuilt
  from the files, or one with no checkpoint to load, is checkpointed before
  `open()` returns so the scan is paid once rather than on every start.  The
  policy files under `dqnv/` are entirely M8/M14: M5 creates neither the
  directory nor the files, so C11 of section 21.3 belongs to that work.
- **T16d** compaction: trigger, temp file + rename, leaf invariance check, and
  the crash rows of section 19.2.  Eviction proper is M8/M14, not M5.  -- DONE.
  `compact()` rewrites the buckets it is given (or, with no list, the ones the
  trigger selects) and `erase()` is the removal primitive; nothing calls either
  on a schedule, so the periodic pass of `docs/hash-storage.md` 16.5 arrives
  with the eviction policy that gives it something to reclaim.  The crash rows
  C6, C7 and C10 are in `lib/tests/test_hash_tree_crash.cpp` and the rest of the
  behaviour is in `lib/tests/test_hash_tree_evict.cpp` (E4 and E6 of 21.4);
  `node.compactionThreshold` (20) and `node.maxBucketBytes` (64 MiB) are the two
  config keys the trigger reads (T21 area).
- **T16e** sync reads: range iteration (streaming callback, not a vector),
  per-bucket summaries, level hashes for the compare phase, and the entry merge
  rule on the receive side.  -- DONE.  `lookup_range()`, `summaries()`,
  `child_values()` and the default-value test they rest on are in
  `lib/include/HashTree.h`; the fetch order is the one 13 fixes (buckets
  ascending, then entry id ascending within a bucket), so the cursor a page
  leaves is a total order both nodes agree on, and a damaged bucket is skipped
  with an error rather than served or allowed to stop the walk (8.3).  The
  receive side needs no second store API: a fetched entry goes through
  `insert_or_append()`, which merges by the entry id and the time register
  exactly as a submission does and never applies the DQ2 NACK.  The tests are
  `lib/tests/test_hash_tree_sync.cpp`: S1 to S8 and S16 of 21.5 at the store
  level, including a compare descent that reports the buckets two stores
  disagree about, a two-store convergence check against a store built from the
  union, and the pagination a page boundary and its cursor produce.  The
  protocol half of sync is T32/T33.
- **T16f** shard move and export (Release 2.0): `move_to_root_depth`,
  `export_shard`, `import_store`, the donation pass, and the protocol tests of
  section 21.6.

Tests are the files of `docs/hash-storage.md` section 21: `test_hash_tree_hash`,
`_ops`, `_crash`, `_evict` (M8/M14), `_sync`, `_shard` (2.0), `_space` (the two
disk-space bounds, gh issues #41 and #42), `_platform`, plus
the model/fuzz tests.  Keep each under 2000 lines; the split above is the
boundary.

T17 -- the control channel and quiesce plumbing.  The node installs the Platform
control endpoint and dispatches `info`, `verify`, `compact`, `export` and
`resume` to the store; `export` quiesces (drain, checkpoint, release
`writer.lock`, reply `quiesced`), the operator tool copies, and `resume`
reacquires.  `node.quiesceTimeoutSec` is the safety net, `ERR_STORE_PAUSED` the
submission answer while paused.  Tests: a request/response round trip, a
permission check, export/resume with a concurrent submission, and timeout
resume.  The store does not run on a worker thread (DQ5); this task replaces the
old "worker with group commit" task.  Add a `dqvn-node-remote` command-line tool
that uses the control channel.

T18 -- a function that takes a decoded `qsoSubmission_v1` payload and returns a
human-readable rejection reason or empty, covering exactly the DQ8 list: hash
length, keypart length, ciphertext structure and IV/tag lengths, key exists for fingerprint,
signature length, valid revision.  Put it beside `QsoSubmissionPayload::validate()`, or
extend that method's body; either way the node and the client both call it, so it
belongs in the library.  Tests are table-driven and must include the
accept-the-good case, never only rejections.

T19 -- three new payload subclasses in `Message.h`/`Message.cpp`, registered in
the `deserialize()` factory, each with `to_json`/`from_json`/`validate` and
round-trip tests in `lib/tests/test_message_*.cpp`: `QsoSubmissionAck`,
`SubmissionsSyncReq`, `SubmissionsSyncResp`.  The sync pair follows the field
table of `docs/hash-storage.md` section 13, including the required/optional split
and the `records` array of full entry lines.  Reuse the existing
`opt_integer`/required-field helpers so error numbering stays consistent.

T20 -- additions to `ProtocolErrors.h`, `ProtocolErrors.cpp` and the table in
`protocol.md`, all three in lockstep as `CLAUDE.md` requires.  Blocks: for
submission validation (`ERR_SUBMISSION_BAD_FORMAT`, `ERR_SUBMISSION_UNKNOWN_KEY`),
and for sync and quiesce (`ERR_SYNC_RANGE_INVALID`, `ERR_SYNC_BUSY`,
`ERR_SYNC_UNAVAILABLE`, `ERR_SYNC_DIVERGED`, `ERR_BUCKET_FULL`,
`ERR_STORE_PAUSED`).  The 100-116 block is full and `ProtocolErrors.h` is full
through 206.  There is no `ERR_SHARD_MISMATCH`; a submission for another shard is
valid and is relayed (DQ17).  A duplicate submission is an ack status, not an error
(DQ2).

T21 -- `lib/src/config/config-default.jsonc` is the single source of truth for
defaults (`Config.h` says so explicitly), so every new key is added there first
and the getters/setters follow the existing patterns:

 * `node.submissionsDir` (`%%CONFIGDIR%%/submissions`)
 * `node.treeCacheMiB` (8)
 * `node.bucketIndexCacheMiB` (64)
 * `node.maxEntriesPerBucket` (1000000)
 * `node.checkpointJournalMiB` (16)
 * `node.checkpointIntervalSec` (300)
 * `node.storeMinFreeMiB` (128)
 * `node.storeMaxMiB` (10240)
 * `node.syncInterval` (300)
 * `node.syncMaxRecords` (250)
 * `node.syncMaxBytes` (950 KiB)
 * `node.syncMaxBuckets` (8192)
 * `node.quiesceTimeoutSec` (600)
 * `client.callsignKeyDir` (`%%CONFIGDIR%%/callsignKeys`)
 * `client.submitAckTimeout` (25)

The two compaction triggers of `docs/hash-storage.md` 16.5 landed with T16d
rather than here, because only compaction reads them: `node.compactionThreshold`
(20, a percentage in 1-100) and `node.maxBucketBytes` (64 MiB).

`node.storeRetentionDays` is deliberately not an M5 key: per the revised DQ9 it
arrives with the eviction policy that reads it (M8/M14), together with its
`networkParams` entry and comparison.  `node.storeMinFreeMiB` and
`node.storeMaxMiB` land here and are read by the store (T16b, gh issues #41 and
#42): the store refuses to open past either bound and refuses new entries while
one is violated.  The reclamation the cap is meant to drive remains M8/M14.

Tests in `lib/tests/test_config.cpp` cover defaults, override, and bad values.

T22 -- the DQ13 callback in `OutboundConnectionManager`, plus whatever TOFU
lookup and validation the decision calls for, plus tests in
`lib/tests/test_connection_manager_*.cpp`.  Note the manager already has an
established pattern for this kind of hook (`set_relay_callback`,
`set_disconnect_handler`), and the callback must be set before `start()`.
Blocks: `T30`, `T43`, `T44`.

T39 -- extend `Qso` in `lib/include/Qso.h` and `lib/src/Qso.cpp` for DQ15.  Add
the other station's band (`their_band`), the other station's transmit mode
(`their_mode`), and the satellite name (`sat`), each optional and empty by
default, with getters, setters that clear `is_normalized()` (like every existing
setter), and constructor arguments where natural.  `normalize()` normalizes the
second band with the existing `normalize_band()`, the second mode with the
existing mode normalization, and the satellite name per DQ15 (uppercase, then
`A-Z`/`0-9` only, so `AO-91` -> `AO91`).  After normalization, a second band or
mode that is absent or equal to the local one collapses to the empty field.

`validate()` accepts an empty second band or a valid ADIF band, an empty second
mode or a known mode, and an empty or canonical satellite name; it rejects a
non-ADIF band or an unknown mode.  It does not require the satellite name to be
in the LoTW list; M5 accepts any input and strips it, and M7 owns the list and
alias mapping (DQ15).

`match_strings()` emits the fixed eight-field format
`call1|call2|band1|band2|mode1|mode2|sat|bucket_timestamp`, mapping the local and
other values onto the `call1`/`call2` slots by sorted callsign order, and strips
all trailing `|` before hashing (a no-op today because the timestamp is last).

`create_submissions()` adds `sat` to the encrypted payload and leaves `band` and
`mode` as the submitter's own transmit values; `their_band`/`their_mode` are not
payload fields (the two payloads supply both sides at match time, and M6
cross-checks them).

Tests in `lib/tests/test_timestamp_qso.cpp`: the shapes (ordinary, crossband,
cross-mode, satellite, crossband plus cross-mode, satellite plus cross-mode),
the both-perspectives property (the same contact built from either station yields
byte-identical strings), normalization of band aliases, modes and satellite
spellings (`AO-91`, `AO 91`, `AO91` -> `AO91`), the empty-value defaults for a
missing other band/mode, trailing-pipe canonicalization, and rejection of an
invalid band or mode.  Update the existing separator-count assertion to eight
fields.  In the submission suite (`lib/tests/test_qso_submission.cpp`, split
out of `test_dqvn_crypto.cpp` to stay under the 2000-line test-file limit),
update `expected_payload()` for the new `sat` field, add a crossband plus
cross-mode plus satellite matching pair that collides, decrypts and
cross-checks, and revise the POC byte-compatibility comments.  This task is
independent of the storage chain, so it can run
alongside T16/T17.

### Phase 2: Protocol and storage documents

| Id | Task | Depends | Size |
|----|------|---------|------|
| T23 | `protocol.md`: ack and sync sections, routing, error table | DQ1, DQ2, DQ6, DQ7, DQ12, DQ17, T20 | M -- DONE |
| T24 | `docs/hash-storage.md`: rewrite as an implementation spec | DQ3, DQ4, DQ5, DQ9 | M -- DONE |
| T41 | `proposal.md` Part 4 and `protocol.md`: match-string and payload format | DQ15, T39 | S |
| T43 | Audit handler ownership; move `subscribeReq`/`Resp` to application handlers | T22 | M |

T23 -- DONE.  `protocol.md` now carries the ack and both sync sections in the
existing style (semantics line, JSON schema with comments, required/optional
field table), the ack added to the **source route** list, both sync types to the
**one hop** list, and a new "Message types by connection kind" list holding the
sync pair as node-to-node only.  The error numbers were already in the table
from T20, and the sections record the DQ8 submit-time validation limit, the DQ17
shard relay rule and the DQ12 ack and no-re-flood rules.  The field tables of
`docs/hash-storage.md` section 13 are merged as written, and that section now
points at `protocol.md` as the normative copy.

T24 -- DONE.  `docs/hash-storage.md` is now the implementation spec: tree
geometry, hashing, bucket and entry format, entry identity and the time
register, the node table, checkpoint/journal and recovery, compaction, sync and
its messages, sharding (2.0), deletion policy (M8/M14), the API, operator
commands, the control channel, sizes, alternatives, prior art and the test
plan.  No FIXME remains.

T41 -- bring the crypto reference in line with the code as T39 lands it.
`proposal.md` "Part 4" defines `match_string` in "Hash generation" and repeats
it in the enumeration-entropy discussion; both must show the eight-field
format, the call1-perspective band/mode order, the empty-field rules, the
satellite normalization (`AO91`), and the trailing-pipe canonicalization.
"Normalization" must explain the call1-perspective band/mode order and the
satellite rule, and note that the LoTW list and alias mapping are M7.
`protocol.md` "QSO Submission `qsoSubmission_v1` payload" must describe the
payload's `sat` field and the meaning of `band`/`mode` for a crossband or
cross-mode contact, and point at `proposal.md` for the match-string format,
which is opaque on the wire.  T23 owns the ack/sync sections and the error
table and T41 owns this section; they touch different parts of `protocol.md`,
so either order works.

T43 -- code, not documents: audit every message type as connection logic or
application logic, then move `subscribeReq_v1`/`subscribeResp_v1` handling out
of `OutboundConnectionManager` and `PeerConnection` and into application
handlers, using T22's hook.  Depends: T22.  Detail: gh issue #36.

### Phase 3: Node submission path

| Id | Task | Depends | Size |
|----|------|---------|------|
| T25 | Accept, validate, store and flood an inbound `qsoSubmission_v1` | DQ8, DQ9, DQ12, DQ17, T16, T18 | L -- DONE |
| T26 | Ack the submitting client; reject with `error_v1` | DQ2, T19, T20, T25 | M -- DONE |
| T27 | Wire the store into the node: startup, config, permissions, diagnostics | T16, T17, T21 | M |
| T28 | Node tests: accept, ack, store, restart, duplicate, reject | T25, T26, T27 | L |
| T45 | Node callsign signing key store fed by `callsignSigningKey_v1` | DQ8 | S -- DONE |
| T44 | Queue a submission naming an unknown callsign signing key until the key arrives | T22, T43, T45 | M -- DONE |
| T47 | Source-route forwarding, local delivery and error return routing | DQ19, T25, T43 | L -- DONE |

T25 -- DONE.  A submission is handled by `handle_qso_submission()` in
`node/src/dqvn-node.cpp`, reached from the node's application-message handler
`handle_application_message()` (T43's hook, gh issue #36), and one method serves
every arrival path: a client on a connection the node accepted, a node on a
connection it accepted, and a node on a connection it dialed.  The third is what
`NodeNodeConnectionManager::set_message_handler()` was added for, installed on
every outbound connection beside the relay callback.  Both accepted and dialed
connections supply the same reply surface from the shared
`EstablishedMessageHandler` (T26), and every use goes through the handler's
guarded helpers.

The order is structural validation (T18, in the two halves protocol.md names
separately: `ERR_SUBMISSION_BAD_FORMAT` and `ERR_SUBMISSION_UNKNOWN_KEY`), the
DQ17 shard rule, the DQ2 duplicate rule against the node's own record, then the
store insert.  Three things about the shape of it are deliberate:

- **The flood is not the handler's.**  The connection relays a broadcast before
  the node's turn (T43), and that order is the right one: a node that cannot
  validate a submission it is handing on -- because the callsign signing key has
  not reached it yet (T44) -- must still relay it, and every node validates the
  frame for itself.  "Never flood a record that is not validated" is therefore
  the connection's frame-level validation, which runs before any flood, and not
  the node's structural check, which runs after it.
- **The DQ2 rule is not the store's duplicate key.**  The store dedupes on the
  entry id of 6.1, which carries the keypart and the callsign signature, so a
  client that re-frames a revision it has already used with *different* award
  data would be stored as a second record.  The handler refuses that instead
  (the client's signal to bump the revision, DQ2/DQ11); a re-send of the record
  itself is left to the store's time register, so a later reframing replaces the
  stored copy and an equal or older one is a duplicate (9.4, 9.5).
- **The store call is `insert_or_append()`**, one frame being one record (one
  timestamp bucket of one side of a QSO): it is 9.5's documented
  submission-handler entry point, the batch of one with the full-bucket refusal
  raised as `ERR_BUCKET_FULL`.

The rate-limit step the earlier text of this task carried is not here: DQ9's
revised decision implements no submission rate limiter, and rate limiting is
buglist item 20, future work (T28's test list drops its case accordingly).

The handler returns a verdict -- stored, updated, duplicate, refused with the
error number, or another shard -- and sends no frame of its own.  The answer to
the submitting client is T26's, built from that verdict.  Client connections
are never relay targets (already true).

T26 -- the ack frame built from the verdict `handle_qso_submission()` returns
(T25) and sent on the connection the submission arrived on, one ack per frame,
`NACK`/`duplicate` for a repeat of `(matchHash, revision, fingerprint)` per DQ2,
carrying the verdict's `highest_revision` and `stored_at`.  Every node that
accepts a submission on its shard answers the originator, whether the frame
arrived directly from the client or was relayed by a node peer on an accepted or
dialed connection (a submission outside the shard is relayed and not acked);
the shared `EstablishedMessageHandler` supplies the same source-routed reply
surface on every established connection, building the return route from the
frame's `seenBy` (the direct client case has `sourceRoute` holding just the
client id).  Guard the case where the client disconnects before the ack is sent
(drop it, log it).  A rejection is an `error_v1` to the originator along that
return route, with `inResponseTo` set to the submission's `msgId` and the
verdict's `error_num` and `detail`.  While the store is quiesced
(`ERR_STORE_PAUSED`), the ack is the error, not a success.

T26 -- DONE.  `answer_qso_submission()` in `node/src/dqvn-node.cpp` builds the
answer from the T25 verdict: `qsoSubmissionAck_v1` with `ACK`/`Success` for a
stored frame, `NACK`/`Duplicate` with `highestRevision` and the stored record's
`storedAt` for a repeat, and `error_v1` carrying the verdict's number and detail
for a refusal.  `EstablishedMessageHandler::Reply` gives the application handler
the same reply surface on accepted and dialed connections: `send_routed` and
`send_routed_error` build the return route from the received frame's `seenBy`
(reversed with this component dropped) and send it over the connection the frame
arrived on, which is just the client id for a direct submission and the relay
path for a node-to-node one.  `TcpServer::ConnectionReply`,
`PeerConnection::MessageHandler`, `OutboundConnectionManager::MessageHandler` and
`NodeNodeConnectionManager::MessageHandler` carry that shared surface (with
one-argument compatibility overloads), so a broadcast submission relayed over
either direction of a node-to-node link is stored and acked exactly as a client's
is.  Other-shard submissions are relayed and not acked (DQ17); a reply the dead
connection cannot carry is dropped and logged.  `InsertOutcome::stored_at`
exposes the store's receipt time so the ack reports the record's own `submitted`
value.  Tests: `node/tests/test_node_submission_ack.cpp` (ack response, duplicate
and re-framed duplicate NACKs, error_v1 generation including an open link after a
refusal, and relayed submissions over both an inbound and an outbound node-to-node
connection).  `TcpSuite` cases that relay malformed submissions now drain the
routed `ERR_SUBMISSION_BAD_FORMAT` error each one legitimately produces.

T27 -- `node/src/dqvn-node.cpp` constructs the `HashTree`, sets
`node.submissionsDir` from config, creates the directory tree with the
documented permissions, installs the control channel and its quiesce handler
(T17), passes the submission handler into
`TcpServer`/`NodeNodeConnectionManager` (both already forward callbacks to their
connections), checkpoints on shutdown (including the signal path), and extends
`dump_diagnostics()` with record count, bucket count/bytes, largest bucket,
journal size, repaired tails, epoch and the store's space state
(`HashTree::space_report()` and `store_bytes()`, so an operator sees the numbers
the refusal cites).  -- DONE.  The store itself, its startup checks, the
`StoreSpaceGuard` and the startup log landed with T16b (gh issues #41 and #42):
the node opens it before the control channel and the listener, and a store
directory that cannot be opened, one below `node.storeMinFreeMiB`, one at or
past `node.storeMaxMiB`, and one another node already holds (`writer.lock`)
each stop the node with the key, the shortfall and the log line rather than
running without writing.

T27 closed the rest.  `NodeStoreService::info` reports the store's format,
geometry, record and bucket counts, largest bucket, journal bytes, epoch,
repair counters and the last space check, reading no bucket file and omitting
the shard depth (it is `ShardMask::depth()` from the mask).  `HashTree` gained
`quiesce()`, `resume()` and `is_quiesced()`: quiesce flushes, checkpoints,
closes the journal and releases `writer.lock`, every mutating entry point then
refuses with `ERR_STORE_PAUSED`, and resume takes the lock back and reopens the
journal, staying quiesced when the lock is held or the journal is not empty.
`StoreControl` clears its state only on a successful resume and re-arms the
timeout when one fails.  The node checkpoints after `io.run()` returns on
every clean stop, the signal path included, and skips it for a store that is
quiesced.  `dump_diagnostics()` gained the record, bucket, largest-bucket,
journal, epoch, repair and space lines.  The submission handler stays with
T25, through the generic application hook T43 added; the outbound half is
T25/T32/T44 work.  Section 22.1 notes the serialization of commands on the io
thread and its effect on the quiesce deadline; the remaining operator-facing
write-up of `info` and the export handoff is T35's.

T28 -- `node/tests/test_node_submission.cpp`, following the existing node test
harness (`test_node_common.h`), with randomized ports and temp directories.
Cases: a client submits one QSO (three frames) and gets three acks; the record is
on disk at the nibble path with the documented `hash`/`submitted`/`msg` line and
the `msg` has no mutable relay fields; the same batch re-sent is acked as
duplicate and adds no lines; a malformed submission (bad hash length, bad
ciphertext) gets the right `error_v1` and is not stored; a submission naming a
callsign signing key the node has not seen is refused with
`ERR_SUBMISSION_UNKNOWN_KEY` and is not stored; a re-framing of a revision
already used with different award data is answered `NACK`/`Duplicate` with
`highestRevision` and is not stored; a relayed `qsoSubmission_v1` for this shard
is stored and acked to its originator along the return route; one for another
shard is relayed, not stored, not acked, and one that arrives on a connection
the node dialed is stored and acked the same way; a second framing of the same
award with a later `issuedAt` replaces the stored copy (one line remains); a
node killed and restarted still has the record.  (No rate-limit case: DQ9's
revised decision implements no submission rate limiter, and rate limiting is
buglist item 20.)

T45 -- DONE.  The store is `dqvn::CallsignPubKeyStore`
(`lib/include/CallsignPubKeyStore.h`, `lib/src/CallsignPubKeyStore.cpp`) and the
node's handler for the message type is `handle_callsign_signing_key()` in
`node/src/dqvn-node.cpp`, reached through the application-message hook T43 added.

The store holds a fingerprint (the URL-safe base64 of the 32-byte digest, the
wire form) mapped to the public-key PEM published under it, in memory and on
disk.  The memory is a `dqvn::LruMap` bound by the new
`node.callsignPubKeyCacheSize` (default 128, and
`CallsignPubKeyStore::kDefaultCapacity` is the same value, which a test pins), so
a peer that publishes unbounded distinct keys cannot grow the node's memory
without limit.  The disk is one file per key, `<fingerprint>.pem`, four
directories deep under `node-callsignPubKeys` in the platform configuration
directory: the directories are named one hexadecimal digit per level by the
fingerprint's top 16 bits, most significant nibble first, so a digest beginning
0xa1 0xb2 puts its file at `a/1/b/2/<fingerprint>.pem`.  The nesting keeps the
largest directory at sixteen entries whatever the store holds and makes a subtree
something an operator can move, back up or delete on its own; it is derived from
the fingerprint alone, so it costs no index.  The fingerprint is the file name
because its alphabet (A-Z, a-z, 0-9, `-`, `_`) is path-safe with
no transform, so the value a message names is the value that names the file, and a
value that is not a fingerprint -- or one in another spelling of the same digest,
which the decoder also accepts -- is refused rather than turned into a name, since
a `/` in one would name a path outside the store directory.  A
lookup misses in memory, reads the file, holds it to the same checks, caches it and
returns it; a file that cannot be read, or that holds a key other than the one its
name claims, is logged and treated as absent rather than thrown, since the lookup
path is driven by network input (and the check is what makes the store safe on a
case-insensitive filesystem).  The keys are public material -- they travel in the
clear on the network -- so the directory is the ordinary 0755 and each key file is
made readable by others (0644, `Platform::make_file_public()`; read for Everyone on
Windows, which is the same policy the hash store's bucket files carry, and a new
Platform method that mirrors `make_file_private()`).  A key file found owner-only
when it is loaded is widened then, as the client's private-key store tightens one
it finds readable by others.

Validation on insert is the DQ8 check for this type: the PEM parses as a public
key, its algorithm is `crypto::kIdentityAlgorithm` (the algorithm-agnostic loader
also accepts RSA, which is an LoTW certificate and never a callsign signing key),
and the fingerprint computed from the key equals the fingerprint it is stored
under.  A key that fails is not stored, and the caller is told through
`ProtocolException(ERR_PAYLOAD_INVALID)`; the node's handler answers such a frame
with `error_v1` and drops it.  In practice that branch is defense in depth --
`CallsignSigningKeyPayload::validate()` applies the same checks to the frame
before the handler runs, so an invalid key is refused a layer earlier and never
reaches the store.  The PEM written is the one libcrypto re-renders, so the file
holds one fixed rendering of a key rather than whatever spelling a peer sent.

`CallsignPubKeyStore::key_known_predicate()` supplies the `key_known` predicate
`validate_qso_submission_payload()` takes (T25's use), and
`set_key_added_callback()` is the change notification T44 waits on: it fires for a
key the store did not already hold, after the key is in memory and on disk.

One limit is known and left to its owner.  Nothing bounds the number of key
files a node may keep: how long a key is kept and what an operator may evict are
the deletion policy of `docs/hash-storage.md` 16.5 (M8/M14).

The other limit this note used to record is closed by T25: only accepted
connections fed the store, because `NodeNodeConnectionManager` installed no
application-message handler, so a key that arrived over a connection the node
dialed was relayed but not stored.  T25 added that hook (gh issue #20), and the
node's one application-message handler now serves both halves of its
connections, so a key is stored however the link was made.  The storage path is
T45's own; the connection plumbing was T43's and is T25's on the dialed side.

Tests: `lib/tests/test_callsign_pub_key_store.cpp` (the store itself: the naming
rule, insert validation and each way a key can fail it, the disk fallback behind
the memory, the bound and its LRU order, the notification, the predicate, and what
a lookup does with a file that is not the key its name claims) and
`node/tests/test_node_callsign_key.cpp` (the wiring over the wire: a published key
lands on disk holding the key that fingerprint names, the message is not answered,
the frame is relayed to a node peer, a invalid key is refused with
`ERR_PAYLOAD_INVALID`, and a key already on disk after a restart is reported as
held rather than stored again).  `lib/tests/test_config.cpp` covers the new
configuration key.

T44 -- DONE.  A `qsoSubmission_v1` naming a `publicKeyFingerprint` the node's
`CallsignPubKeyStore` does not know is queued instead of refused at once
(`PendingSubmissionQueue`, `node/src/PendingSubmissionQueue.h/.cpp`).  The
structural check runs first, and the DQ17 shard rule runs before the key check,
so an out-of-shard submission is relayed without being queued or answered.  The
queue is a `dqvn::LruMap` keyed by `(fingerprint, revision, matchHash)`, so a
repeat of a queued triple is logged and dropped rather than queued twice.  It is
bounded to 128 frames and 4 MiB overall, and 64 frames and 1 MiB per
fingerprint; a cap evicts the least recently used entry (or entries) and answers
each evicted originator `ERR_SUBMISSION_UNKNOWN_KEY` with the eviction reason.
Each entry's deadline is `node.pendingMessageTimeoutSec` (default 30,
validated at least 1); expiry answers `ERR_SUBMISSION_UNKNOWN_KEY` with the
timeout reason.  Both eviction and expiry send the `error_v1` along the return
route over the connection the frame arrived on, using `ConnectionIndex`'s new
connection-id lookup (`TcpServer::connection_for_conn_id`,
`NodeNodeConnectionManager::connection_for_conn_id`), never a newer connection
presenting the same id; when that connection is gone the record is still
processed and the reply is dropped and logged.

`CallsignPubKeyStore::set_key_added_callback()` is the drain trigger T45
provided: after the key is in memory and on disk, the callback takes every
queued entry for its fingerprint (in arrival order) and re-activates each through
`handle_qso_submission()` and `answer_qso_submission()` with a synthesized
`Reply` bound to the original connection, so storage, ACK/NACK and error replies
follow the same path as a fresh frame.  The broadcast relay is untouched; the
connection floods a broadcast before the node's handler sees it, so a queued
submission for this node's shard still reaches node peers, as the tests assert.

Tests are `node/tests/test_node_submission.cpp` (`SubmissionQueueSuite`): queued
submission drained by a later key (with the bucket file checked), duplicate
while queued, timeout, the 128-frame overall cap, the 64-frame per-fingerprint
cap, a client that disconnects before the key arrives (record stored, ack
dropped), and relay to a node peer while queued.  `SubmissionAckSuite`'s
unknown-key case now expects the queued frame's ack after key publication, and
`lib/tests/test_config.cpp` covers the new configuration key.

T47 -- DONE.  The data plane for a source-routed frame: forwarding, local
delivery and error return routing (sub-tasks T47a to T47g, gh issue #49,
promoted into the milestone on 2026-12-16 and completed 2026-12-17).  The
validation half was done first (buglist item 18a): the frame rules of
`protocol.md` are enforced in `Message::validate_dest_and_route()`,
`prepare_for_relay()` pops the head, decrements `ttl` and appends to `seenBy`, and
the error numbers exist.

T47a -- DONE.  `dqvn::node::ConnectionIndex` maps the component id a hello
established to a handle for the one connection that reaches it.  The node keeps
one index on each half of its connections: `TcpServer` indexes the connections it
accepted (nodes and clients alike) and `NodeNodeConnectionManager` indexes the
ones it dialed.  A close removes the entry its connection recorded, a second
connection announcing the same id takes the entry over, and absence is an empty
handle rather than an exception.  Tests:
`node/tests/test_node_connection_lookup.cpp` (`ConnectionIndexSuite` and the
inbound and outbound suites).

T47b -- DONE.  The `Message` constructor builds a source-routed frame from an
explicit route (next hop first, last entry equal to `dest`, `seenBy` seeded with
the sender, `ttl` covering the route), and `validate_outgoing()` accepts it.
`Message::build_return_route()` reverses a received frame's `seenBy` and drops
this component's own id from the head; it reports "no route" rather than throwing
when the originator cannot be reached.  Tests: `lib/tests/test_message_outgoing.cpp`
and `lib/tests/test_connection_manager_session.cpp`.

T47c -- DONE.  `EstablishedMessageHandler::handle_source_route_forward()` takes a
source-routed frame whose `dest` is elsewhere, has `prepare_for_relay()` pop this
node's hop, decrement `ttl` and append to `seenBy`, then sends it through the
`forward` callback on the one connection of the new head -- never the flood.  The
route is passed through unchanged.  A missing connection calls
`send_routed_error()` with `ERR_ROUTE_UNAVAIL`; a `ttl` that cannot pay for the
remaining route sends `ERR_TTL_INVALID`.  A write failure after a connection was
found is logged and does not send `ERR_ROUTE_UNAVAIL`.  The node wires the
callback to the `ConnectionIndex` lookup.  Tests:
`lib/tests/test_established_handler.cpp` and parts of
`node/tests/test_node_source_route.cpp`.

T47d -- DONE.  `send_routed_error()` and `send_routed_error_for_received()` send
the routed `error_v1`: the refused frame's `seenBy` reversed with this node's id
dropped from the head, `dest` the refused frame's `src`, `inResponseTo` its
`msgId`.  The reply goes back over the connection the refused frame arrived on,
so its first hop must be that connection's peer.  No route, or a first hop that is
not the peer, is logged at error level and sends nothing.  `error_v1` is never
answered with an `error_v1`, and no peer is asked for a route.  The validation
failure of a relayed frame and the forward-time `ERR_TTL_INVALID` and
`ERR_ROUTE_UNAVAIL` answers both use it.  Tests:
`lib/tests/test_established_handler.cpp` and `node/tests/test_node_source_route.cpp`.

T47e -- DONE.  Dispatch delivers a source-routed frame locally when `dest` is the
local id (`error_v1` to error handling and the application handler, and
`qsoSubmissionAck_v1` to the application handler), and otherwise forwards it.  The
final hop to a client is the same directed send over the node's connection to it:
after the node pops itself, the client receives a frame whose `sourceRoute`
contains only the client's own id (equal to `dest`), not an empty route, and its
own dispatch delivers it locally.  The ack's own handler is T26's; this task gets
the frame to it.

T47f -- DONE.  `node/tests/test_node_source_route.cpp` carries `SourceRouteSuite`
(single node: forwarding to one hop only, unreachable hop, refused relayed frame
answering the originator, no return route, local delivery to a node, delivery to
only the addressed client, unknown client, a node not in the route, and invalid
route shapes) and `MultiNodeSourceRouteSuite` (three-node path to a client,
unreachable hop across nodes, intermediate `ttl` exhaustion, malformed route,
exact `ttl` budget, and broadcast flood across a three-node chain).

T47g -- DONE.  `protocol.md`'s "Routing semantics and `dest`" and "Established
connection errors" now state forwarding, local delivery, the final client hop and
return routing as implemented.  `docs/todo.md` records what T47 settles about the
local return route and keeps route discovery from peers open.  The error table,
`ProtocolErrors.h` and `ProtocolErrors.cpp` were checked in step, with no wire
change and no frame documented as arriving at a destination client with an empty
route.

T47 blocks T30 (gh issue #26): a `submission` run waits for acknowledgements, and
a client that is not directly connected to the accepting node receives them only
over a route.  It does not block T26 (gh issue #21), which owns the ack frame and
its one-hop form; T47b's helper is what a multi-hop ack will use when a topology
needs one.

### Phase 4: Client submission path

| Id | Task | Depends | Size |
|----|------|---------|------|
| T29 | Per-callsign key management command | DQ10, T21 | M |
| T40 | Client input for crossband, cross-mode and satellite fields | DQ14, DQ15, T39 | S |
| T30 | `submission` send path: auto key, send, acks, local record | DQ11, DQ14, T19, T22, T29, T40 | L |
| T31 | Client tests for keys, submission, ack wait, resume, local record | T29, T30 | L |

T29 -- `dqvn-client callsign-key --generate --callsign K2CR`, `--list`,
`--show`, and directory handling, writing a PEM private key per DQ10 (not raw
bytes) and reporting the path.  `--keyfile` is gone (gh issue #52): the key is
selected automatically from `--mycall` and generated on first use.  The store
itself is `dqvn::CallsignKeyStore` (`lib/include/CallsignKeyStore.h`), which
uses `Platform::create_private_directory()` for the 0700 directory and
`Platform::write_file_atomic()` for the 0600 key files, names a key file for the
callsign with the `.pem` extension, and maps `/` in a callsign to a path-safe
character.  What T29 adds is the command over it: `--list` walks the directory's
`.pem` files, `--show` reports a key's path and fingerprint, and `--generate`
calls `key_for_callsign()`.

T40 -- the client input surface for DQ15's fields.  Add optional `--their-band`,
`--their-mode` and `--sat` options to `submission` in
`client/src/dqvn-client.cpp` and pass them to `Qso`.  A missing other band or
mode means the QSO is same-band/same-mode (DQ15).  `--sat` accepts any spelling
and the library strips it to the M5 canonical form; the LoTW list and warning
are M7.  If a batch QSO file is added later, it carries the same optional
`their_band`, `their_mode` and `sat` members.  Do not build the full
crossband/satellite operator workflow (ADIF `BAND_RX`/`SAT_NAME`, awards, QSL
display); that is Release 2.0 and M7.  This is enough to create, print and test
submissions that use the slots.

T30 -- M5 uses `submission` for a single QSO, per
`docs/m5-decisions.md` DQ14: the command selects or generates the callsign key
from `--mycall`, builds the three submissions, sends them, waits for ACKs for
25 seconds (`client.submitAckTimeout`; `--ack-timeout` overrides it for one run),
and reports the result.  Reuse the
existing client connection path (`test-connection` already discovers a peer,
dials, and handles disconnects).  `--dry-run` prints the frames.  The local
submission record and resume flow are per DQ11 and are the groundwork for the
batch `submit` command, which is deferred: M5 does not add a QSO batch file or
a new `submit` command.  If a batch input is added later, progress output must
be legible for a thousand-QSO batch (a line per N QSOs, not per frame).

The key publication this begins with is in place (gh issue #53): the command
dials, publishes the callsign signing key in a `callsignSigningKey_v1` message,
and prints the submissions unsent.  T30 adds the submission send on the same
connection (after the key message, before the goodbyes) and moves the printing
under `--dry-run`, which prints every frame the client would send today.  T30
also carries `client.initialTtlMultihop` onto both frames: the Message
constructor's broadcast default is 30, the shipped value of that setting, and
nothing yet sets an outgoing ttl, so the key message uses the default.

The send half is done (gh issue #56, 2026-12-16): the command was renamed
`submission`, and it sends the key message and then one `qsoSubmission_v1` frame
per bucket on the same connection, in that order, each a broadcast whose ttl is
the configured `client.initialTtlMultihop` (a configured value below 1 is
refused up front, since a frame with ttl 0 is one every node must reject).  One
frame is queued at a time, so a failed write stops the run rather than being
followed by frames the node cannot use; the connection closes with a goodbye
once the last frame is written, and the run reports how many frames it sent.
The printing moved under `--dry-run`, which still contacts no node.  What
remains of T30 is the acknowledgement wait (`client.submitAckTimeout`) and the
DQ11 local submission record, both of which need the node's ack (T26) to have
something to wait for; they stay with gh issue #26.

T30 implementation status (gh issues #73-#76, #78, #100): `client.qsosDir` and
`client.qslsDir` config keys, `ClientRecordFile` helpers, `QsoRecord` /
`QsoRecordStore` model and operations, and the client `submission` record
integration (skip before hashing, `--force-send`, resume, ACK/NACK/error
recording, `--debug` diagnostics) are in place.  The M6 follow-on work in
`docs/client-persistence.md` -- QSL record store and shared QSL id/raw bytes/
advisories/revisions (IP5), client QSL ingestion (IP7), one-way `qslRefs`
linking with per-link supersession and `revisionNeeded` (IP8), and per-node
payload-`updatedAt` cursors with `subscribe --since` (T60) -- is also
implemented.

T31 -- `client/tests/test_client_submit.cpp` with a fake node socket, in the
style the existing client tests use (`test_client.cpp` already stands up a fake
node and reads frames; the harness both files use is in
`client/tests/test_client_common.h`).  The file exists already, carrying the
key-publication cases of gh issue #53: the published frame's type, destination,
ttl, signature and anonymity, the submissions printed unsent, and `--dry-run`
printing every frame and contacting no node.  M5 cases (single QSO per DQ14): one QSO produces three
frames with distinct match hashes and the right TTL and dest; acks are
correlated to frames and summarized; an ack that never arrives times out and is
reported; a key generated by `callsign-key` is reused and is private; the same
key produces byte-identical frames across runs (determinism of the match string
and hash); the optional `their_band`, `their_mode` and `sat` fields reach the generated
submissions; an ordinary, a crossband, a cross-mode and a satellite QSO each
produce the expected match hashes; a crossband, cross-mode or satellite contact
logged from the opposite perspective produces identical hashes; `AO-91` and
`AO 91` both hash as `AO91`; and trailing `|` on the constructed string do not
change the hash.

Cases for the deferred batch form, written when it lands: N QSOs produce 3N
frames; a re-run after a crash re-sends only the unacknowledged frames; a QSO
already in the local record is skipped before it is hashed (prove the skip, not
merely that frames are not re-sent); a match hash already recorded with a
changed award object is a candidate new revision rather than a silent duplicate.

T31 implementation status: `lib/tests/test_config.cpp`,
`test_client_record_file.cpp`, `test_qso_record_store.cpp`,
`test_qso_record_store_ops.cpp` and `client/tests/test_client_persistence.cpp`
cover the completed M5 persistence work.  The M6 client-persistence coverage is
in `lib/tests/test_qsl_record_store.cpp`, `test_qsl_linking.cpp`,
`test_qsl_cursor.cpp` and `client/tests/test_client_qsl_ingestion.cpp` /
`test_client_qsl_subscribe.cpp` (with the QSL model and ledger suites beside
them).

### Phase 5: Node-to-node synchronization

| Id | Task | Depends | Size |
|----|------|---------|------|
| T32 | Sync handler: probe, level compare, fetch, summary, pagination | DQ6, DQ7, DQ9, T16, T19 | L |
| T33 | Sync driver: on-connect, periodic, gap fill, merge, rate limits | DQ6, DQ12, T32 | L |
| T34 | Node tests: two-node sync, gap repair, restart, partition, pagination | T32, T33 | L |

T32 -- a handler in the node for `submissionsSyncReq_v1`.  It runs on the io
thread (DQ5) and answers `probe`, `compare`, `fetch` and `summary` per
`docs/hash-storage.md` sections 12-13: probe compares roots and, when M8/M14 is
present, cutoff and policy digest; compare returns the child values the peer
lacks at a bounded span; fetch streams entries with the request's budgets and a
cursor; summary returns per-bucket counts and leaf digests.  Enforce the
per-peer sync rate limit and the same-shard rule (a request for another shard is
`ERR_SYNC_UNAVAILABLE`).  A response must fit one frame; clamp `maxBytes`
accordingly.  Two entries for one id are not both sent: the responder sends its
stored copy and the requester merges by `issuedAt` (section 9.4).

T33 -- the driver.  After a node-to-node connection completes its discovery
exchange, the connecting node probes that peer; if the roots differ it descends
the levels that differ and fetches the buckets, inserting through
`insert_or_append` with the sync merge rule (a same-id copy with a greater
`issuedAt` replaces the stored one) and never applying the local DQ2 NACK rule.
Received records are not re-flooded; the driver starts a pass with the next
same-shard peer instead (DQ12).  Each connection runs a periodic pass on
`node.syncInterval`.  Restartable state is `(level, bucketStart, cursor)`, which
is cheap to recompute from a fresh probe after a reconnect; no durable cursor is
required because root compare is cheap.  Same-shard only; a peer that does not
serve the shard is skipped.

T34 -- `node/tests/test_node_sync.cpp`.  Cases: node B starts empty, connects,
and ends with exactly node A's records and root; B restarts and does not
duplicate anything; a record deleted from B's store (simulating loss) is restored
by the next pass; a difference confined to one subtree is localized without
walking the rest; a record larger than `maxBytes` still makes progress one at a
time; a budget stops the walk mid-range and the cursor resumes without skipping
or repeating; same-id copies merge to the greater `issuedAt`; a partition test
where both nodes accept different submissions and then reconnect, with both
converging on the same root; a request for another shard is unavailable; rate
limiting a peer that asks too often.

### Phase 6: Hardening, documentation, milestone close

| Id | Task | Depends | Size |
|----|------|---------|------|
| T35 | Store operator documentation: layout, backup, restore, compaction | T24, T27 | S |
| T36 | Cross-platform CI: build and run the new tests on macOS and Windows | T15, T16, T17, T28, T34 | M |
| T42 | `dqvn-node-remote store-*` CLI: info, verify, export, import, restore | T16, T17 | M |
| T37 | Update `proposal.md` M5 status, `README.md`, `docs/todo.md` | all | S |
| T38 | Milestone verification: clean build, full test run, end-to-end manual run | all | M |

T35 -- a short document (extend `docs/hash-storage.md` or add
`docs/store-operations.md`) covering what an operator needs: where the store
lives, how to inspect it with standard tools, how to back it up consistently
while the node runs, how to restore, and what compaction does to a file.
`docs/hash-storage.md` section 22 already covers the commands, their online
versus quiesced modes, and the control channel; T35 can focus on worked
examples and the backup/restore runbook.  -- DONE.  `docs/store-operations.md`
covers the store layout, inspection with standard tools, the `dqvn-node-remote`
and `dqvn-node-store` command reference, the M5 configuration keys, the
backup/restore and move/seed runbooks, the space bounds and pause behavior, the
M5 compaction status, and the hashing throughput figures for large batches.
`docs/hash-storage.md` section 22 links to it.

T36 -- the local environment is Linux only, so the Windows and macOS work is
verified by the maintainer running the CI workflow.  Preparation on our side:
every new Platform primitive has all four implementations, no `#ifdef` outside
`Platform.cpp` and the test support library, the tests use the test-support
abstractions (temp dirs, random ports, process control) rather than POSIX calls,
and the new test files are registered in the per-component Makefiles.  The
control channel needs its own per-OS test (Unix socket permissions versus named
pipe ACL) and the nibble bucket paths need a Windows long-path case.  Expect a
round of fixes after the first CI run.

T37 -- mark the completed M5 items in `proposal.md` "Part 10" the way M1-M4 are
marked, note anything deferred, refresh the checklists in `docs/todo.md` (several
open questions there are decided by DQ8, DQ9 and DQ12), and add the new
config keys to any operator-facing documentation.  -- DONE.  M5 is marked DONE
2026-12-20 with each item and its deferrals (IRC TLS, batch submission, later
milestones); `README.md` lists the new operator tools and store runbook;
`docs/todo.md` records the DQ8/DQ9/DQ12 answers and new follow-ups (satellite
alias list, bucket index cache, deletion policy, rate limiting); the M5 config
keys are documented in `docs/store-operations.md` section 4.

T38 -- `make clean && make -j8` then `make test`, as `CLAUDE.md` requires on
every task; in addition, a manual end-to-end run against the `test` network
configuration: two nodes on one host with different ports and submission
directories, one client submitting an ordinary, a crossband and a satellite QSO,
the second node syncing (and converging on the same root hash), `store-info`,
`store-verify` and a quiesced `store-export`/`store-import`, and a restart of
each node to confirm persistence.  ASan/UBSan only if asked.

T42 -- the `dqvn-node-remote store-*` commands of `docs/hash-storage.md` section 22,
using the control channel for the online ones and standalone invocations for
import/restore.  Each command is small; the value is that an operator can
diagnose a node without a debugger and can back up or restore a store
consistently.  Tests are `node/tests/test_node_store_cli.cpp` for the channel
round trips and refusal cases, with the heavy operations covered by T16's
tests.  -- DONE.  `dqvn-node-remote` serves the online commands (`info`,
`verify`, `export [PATH]`, `resume`): `export PATH` drives the quiesce, copy,
resume handshake in one invocation, holding the source root's `writer.lock`
during the copy and the destination's while writing it, and prints one JSON
line with the files and bytes copied.  Compaction and eviction are not M5 work
and are no longer advertised by the remote tool.  The offline and stopped
commands live in a separate executable, `dqvn-node-store`: `import PATH`
rebuilds and deeply verifies a root from its bucket files (or with `--root
DEST` merges PATH into DEST), and `restore PATH` stages and verifies an export
beside the destination, takes the destination's `writer.lock` to prove the node
is stopped, swaps it in and removes the old root.  Both tools share
`StoreSnapshot.cpp` for the snapshot copy through `PlatformFile`.

Deferred, not M5: the deletion policy (eviction certificates, disqualifications,
their signed messages and the `dqnv/` files) is stated in `docs/hash-storage.md`
sections 16 and 22 and recorded as M8/M14 in `docs/m5-decisions.md`.  It is not a
task in this milestone; M5 ships only `erase()`, and compaction.

---

## 7. Dependency Graph

```
Phase 0 (decisions)
  DQ1..DQ19   independent; all decided, and they gate the code below

Phase 1 (lib)
  T15 Platform --> T16 HashTree
  T15 Platform --> T17 control channel      (needs DQ16)
  T18 validate        (needs DQ8)
  T19 payloads        (needs DQ1, DQ2, DQ7, DQ17)
  T20 errors          (needs DQ8, DQ9, DQ16)
  T21 config          (needs DQ9, DQ10, DQ18)
  T22 app-msg hook    (needs DQ13)
  T39 Qso crossband/sat  (needs DQ15; independent of the storage chain)

Phase 2 (docs)
  T20 --> T23 protocol.md     (also needs DQ1, DQ2, DQ6, DQ7, DQ12, DQ17)
  T24 hash-storage.md         DONE
  T22 --> T43 handler ownership audit

Phase 3 (node submission)
  T16, T18 --> T25 --> T26    (T26 also needs T19, T20)
  T16, T17, T21 --> T27
  T25, T26, T27 --> T28
  T45 key store               (needs DQ8)
  T22, T43, T45 --> T44 unknown-key queue
  T47a lookup-by-id           (needs DQ19)
  T47a --> T47c forward       (T47b route construction is independent)
  T47b, T47c --> T47d return routing
  T47a, T47b --> T47e local delivery   (the ack's own handler is T26's)
  T47c, T47d, T47e --> T47f tests, T47g docs

Phase 4 (client submission)
  T21 --> T29 --> T30         (T30 also needs T19, T22, DQ11, DQ14)
  T39, DQ14, DQ15 --> T40 --> T30
  T47 --> T30                 (an ack reaches a client that is not directly connected)
  T29, T30 --> T31

Phase 5 (sync)
  T16, T19 --> T32 --> T33 --> T34

Phase 6 (close)
  T24, T27 --> T35
  T16, T17 --> T42
  T15, T16, T17, T28, T34 --> T36
  everything --> T37, T38
```

---

## 8. Suggested Execution Order

The decisions gate the code, so they come first, but they are small writing
tasks and can all be produced in one pass for a single review.

1. **Batch A -- decisions.** DQ1 to DQ18, producing `docs/m5-decisions.md`.
   DQ4, DQ6 and DQ15 needed real thought; the rest are an hour's reading.  All
   are now recorded.
2. **Batch B -- independent library work, in parallel.** T15 (Platform) is on the
   critical path for the store and should start first.  T18, T19, T20, T21, T22
   and T39 touch different files and can proceed alongside it.  T15 then T16
   (the six pieces described under T16) is the serial chain; T17 (control channel)
   branches from T15 and can run beside T16.
3. **Batch C -- documents.** T23 and T41 follow the decisions and the error
   numbers; T24 is done.  T23 can be written while T16 is in progress.
4. **Batch D -- node submission path.** T25, T26, T27 then T28.  This is the
   first user-visible slice: a client-less test can already submit by hand.  T47
   (source-route forwarding and return routing, DQ19) runs beside this batch:
   T47a first, since forwarding, delivery and the `ERR_ROUTE_UNAVAIL` answer all
   need the lookup, with T47b (route construction) in parallel, then T47c and
   T47e, then T47d, T47f and T47g.
5. **Batch E -- client path.** T29, then T40, then T30, then T31, after T22
   lands.  T30 also waits for T47: a `submission` run waits for acknowledgements,
   and a client behind another node receives them only over a route.
6. **Batch F -- sync.** T32, T33, T34.  The largest remaining piece, and the one
   most likely to turn up design questions; DQ6 should be re-read before T33
   starts.
7. **Batch G -- close.** T35, T36, T37, T38.

A useful checkpoint is the end of Batch D: at that point the milestone's core
claim ("submissions are accepted, stored and acknowledged") is demonstrable, and
everything after it is client ergonomics, replication and polish.

---

## 9. Test Plan Summary

New test files:

| File | Covers |
|------|--------|
| `lib/tests/test_hash_tree_hash.cpp` | T16a: geometry, digests, empty table, store open |
| `lib/tests/test_hash_tree_ops.cpp` | T16b: insert, merge, lookup, line shape |
| `lib/tests/test_hash_tree_crash.cpp` | T16c: layouts, commit, replay, baselines, torn tails |
| `lib/tests/test_hash_tree_space.cpp` | T16b: the space bounds, the guard, P5 of 21.7 and A1-A8 of 21.8 |
| `lib/tests/test_hash_tree_sync.cpp` | T16e, T32: probes, compare, fetch, merge |
| `lib/tests/test_hash_tree_platform.cpp` | T15, T16: paths, modes, locking, channel |
| `lib/tests/test_hash_tree_shard.cpp` | T16f, Release 2.0 |
| `lib/tests/test_hash_tree_evict.cpp` | T16d eviction, M8/M14 |
| `lib/tests/test_message_ack_sync.cpp` | T19 |
| `lib/tests/test_qso_submission_validation.cpp` | T18 |
| `lib/tests/test_callsign_key_store.cpp` | T29 (the client's per-callsign private key store) |
| `lib/tests/test_callsign_pub_key_store.cpp` | T45 |
| `node/tests/test_node_submission.cpp` | T25, T26, T27, T28, T44 |
| `node/tests/test_node_callsign_key.cpp` | T45 |
| `node/tests/test_node_sync.cpp` | T32, T33, T34 |
| `node/tests/test_node_store_cli.cpp` | T17, T42 |
| `node/tests/test_node_source_route.cpp` | T47: forwarding, local delivery, return routing, `ERR_ROUTE_UNAVAIL` |
| `client/tests/test_client_submit.cpp` | T29, T30, T31, T40 |

Additions to existing files: `lib/tests/test_config.cpp` (T21),
`lib/tests/test_connection_manager_*.cpp` (T22, T43),
`lib/tests/test_message_*.cpp` (T19, T20),
`lib/tests/test_platform_*.cpp` (T15),
`lib/tests/test_timestamp_qso.cpp` and `lib/tests/test_qso_submission.cpp` (T39),
and registration in the per-component Makefiles.

Requirements taken from `CLAUDE.md` and worth repeating here because they are
easy to miss:

- No tautological tests; every test asserts behavior that could actually differ.
- Two users must be able to run the suite on one host at the same time: random
  ports, `mkstemps()`-based temp paths, no fixed filenames.
- Platform neutrality through `libdqvn_testsupport.a` rather than per-OS calls
  in test bodies, and per-test skips where a platform genuinely has no
  equivalent.
- No test file over 2000 lines; split rather than grow.
- Build and run the suite after every task (`make clean && make -j8`,
  `make test`), not only at the end.

The end-to-end case that must exist somewhere before the milestone closes: two
nodes, one client submitting an ordinary, a crossband, a cross-mode and a
satellite QSO (one at a time via `submission`, per DQ14), a full sync with
equal roots, an export and import, and a restart of every process with the state
intact.

---

## 10. Risks

1. **Sync convergence is the open-ended part.**  The Merkle design removes the
   cursor problems, but it has its own subtle failures: a comparison that mixes
   epochs, a fetch that re-sends a rejected entry, a same-id merge that picks the
   wrong time, or a partition where one side evicted what the other kept.
   Mitigation: T34's partition and time-register cases, the model/fuzz tests of
   `docs/hash-storage.md` 21.9, and keeping the merge rule (greatest signed
   `issuedAt`) in one function used by both the store and sync.
2. **The store is the first stateful component.**  Every other part of the
   system so far is in-memory and restartable.  Crash safety, permissions,
   concurrency and compaction are new ground; T16a-T16e carry that risk.
   Mitigation: the section 21 crash matrix, the restart case in T28, and a review
   of the baseline and seal rules in DQ4.
3. **Disk growth.**  One submitting side of a QSO is three records at roughly
   0.8 KB each; a completed QSO is six.  With no automatic eviction in M5, the store
   only grows, and a re-asserted record can extend its life.  Mitigation:
   `node.storeMaxMiB` and the free-space floor are enforced by the store (T16b,
   gh issues #41 and #42), so a node at a bound stops accepting entries and says
   why rather than filling its disk; the size table is in `docs/hash-storage.md`
   section 18, and the reclamation that would let it start again is M14.
4. **Windows portability of the store and the channel.**  `flock`,
   `LockFileEx`, `FlushFileBuffers`, `O_APPEND`, atomic rename, `AF_UNIX` and
   the nibble paths all differ.  Mitigation: T15 is one contained task with
   tests and T36 a CI run; expect a fix round.
5. **Client throughput.**  Hashing dominates a large batch (about 250 ms per hash,
   750 ms per QSO, so 12.5 minutes for a thousand QSOs).  M5 submits one QSO from
   `submission` (DQ14), so this does not bite yet, but it is the reason the
   local submission record and the ack-wait path land in M5: a future batch
   `submit` command needs them, and retrofitting them later is worse.  Mitigation:
   keep hashing and the wire path separable, and record the throughput figure in
   the T35 operator notes.
6. **Scope creep into M6.**  Once records are stored, collision detection is
   tempting.  Mitigation: `HashTree::lookup()` returning a list is the only
   thing M5 owes M6; the match itself, decryption and QSL generation stay out.
7. **Source-route forwarding is a new path beside the flood.**  Every relay in
   M5 today is a flood to the node's other connections; a directed send adds an
   index that can be wrong (a closed connection, an id that changed) and a failure
   mode the flood does not have, a frame that reaches nobody and reports nothing
   if the unreachable case is not answered.  Mitigation: T47a maintains the index
   on connect and close, T47c answers the originator `ERR_ROUTE_UNAVAIL` when the
   hop has no connection, and T47f asserts that no other connection of an
   intermediate node receives the frame.
8. **Match-string asymmetry.**  The new slots are the one change in M5 that can
   silently prevent every match: if one station maps its band or mode to the
   wrong slot, normalizes a satellite name differently, or logs a crossband or
   cross-mode contact one-sided, the hashes never collide and nothing reports an
   error.  Mitigation: T39's both-perspectives property test, the empty-field
   rule, the trailing-pipe canonicalization, explicit operator guidance from
   T41, and the crossband, cross-mode and satellite QSOs in the T38 end-to-end
   run.

---

## 11. Documentation To Update

- `protocol.md`: `qsoSubmissionAck_v1`, `submissionsSyncReq_v1`,
  `submissionsSyncResp_v1`, their one-hop routing entries, the error-number
  table, ack and re-flood semantics, and the shard-relay rule (T23); the
  `qsoSubmission_v1` payload's `sat` field and the crossband/cross-mode meaning
  of `band`/`mode` (T41); source-route forwarding, local delivery and return
  routing as implemented (T47, DQ19, done).
- `docs/hash-storage.md`: implementation spec, no FIXMEs, corrected record
  format, entry identity and sync (T24, done), operator notes and control
  channel (T35).
- `docs/m5-decisions.md`: the final sections for DQ4, DQ6, DQ7, DQ16, DQ17, DQ18
  and DQ19, appended, and DQ15's eight-field match-string decision and
  clarifications.
- `docs/todo.md`: close the questions DQ8, DQ9 and DQ12 answer; add the ones they
  raise, including the satellite-name alias table left to M7 (DQ15) and recording
  what DQ19 settles about the return route, with route discovery from peers left
  open.
- `lib/src/config/config-default.jsonc`: commented defaults for every new key
  (T21), which is also where an operator reads them, including
  `node.submissionsDir`, `node.checkpointJournalMiB` and
  `node.quiesceTimeoutSec`.
- `proposal.md`: Part 4 "Hash generation" and "Normalization" show the
  eight-field match string, the trim rule and the satellite/crossband/cross-mode
  rules (T41); M5 status at close (T37).
- `README.md`: only if it describes the client's commands; a new `submit`
  command belongs there (T37).

---

## 12. Milestone Exit Checklist

- [x] Every DQ needed by M5 has a written decision, and the code matches it.
- [x] `protocol.md`, `ProtocolErrors.cpp` and the error table agree, with no
      `ERR_SHARD_MISMATCH` and the sync types in the one-hop list.
- [x] `docs/hash-storage.md` has no FIXME left.
- [x] A client submits a QSO with `submission`; every frame is acknowledged.
- [x] The records are on disk under `submissions/buckets/` at the nibble path,
      in the documented line format, with 0755/0644 permissions.
- [x] A restarted node still has them.
- [x] A second node syncs to the same set, reports the same root hash, and
      repairs a deliberately deleted record on the next pass.
- [x] A submission for another shard is relayed but not stored or acked.
- [x] A source-routed `error_v1` and a source-routed `qsoSubmissionAck_v1` cross a
      node to a client behind it: each hop pops itself, decrements `ttl` and
      appends to `seenBy`, no node floods the frame, and a route naming an
      unreachable hop answers the originator with `ERR_ROUTE_UNAVAIL`.
- [x] A duplicate submission is acknowledged as duplicate and adds no records;
      a later reframing of the same award replaces the stored copy (one line).
- [x] Malformed submissions are rejected with the documented error numbers.
- [x] The control channel answers `info`/`verify`, and a quiesced
      `store-export` followed by `store-import` verifies clean.
- [x] An ordinary, a crossband, a cross-mode and a satellite QSO each produce
      the fixed eight-field match string; the same contact logged by either
      station produces byte-identical strings, `AO-91` and `AO 91` both hash as
      `AO91`, trailing `|` does not change the hash, and each matches end to
      end.
- [ ] ~~Rate limits are enforced and tested.~~ OUT OF SCOPE
- [x] The store's space bounds are enforced: a store below
      `node.storeMinFreeMiB` or at or past `node.storeMaxMiB` refuses to open
      with a message naming the key and the shortfall, a store that reaches a
      bound while running refuses new entries with `ERR_STORE_PAUSED`, and it
      accepts them again once the space is freed.
- [x] `make clean && make -j8` and `make test` are clean on Linux.
- [x] CI is green on macOS and Windows.
- [x] No trailing whitespace, no CRLF, no em or en dashes, headers and licenses
      preserved, lines within 115 characters.
- [x] `proposal.md` M5 items marked done, with deferrals noted.
- [x] End-to-end manual run on the two-node `test` configuration passes.

---

## 13. Conventions To Honor

Repeated from `CLAUDE.md` because they are the rules most easily broken while
working through this plan:

- Never commit, branch, stash, push or merge; leave everything in the working
  tree for review.
- No `#ifdef` for a platform outside the existing one in `Platform.cpp` and the
  test-only support library.  No direct `flock`, `chmod`, `fork` and so on
  outside the Platform subclasses.
- Every libcrypto call gets its return value checked, and failures throw with
  `ERR_error_string()` and `ERR_get_error()`.
- Exceptions for error cases only, never for expected runtime conditions, and
  never on a hot path.
- Lambdas only where a named helper or a member function of similar size would
  be worse; the store mutator and the sync walk should prefer named functions.
- Protocol errors are added to `ProtocolErrors.h` and kept in sync with
  `protocol.md` and its table.
- No `<details>`/`<summary>` in prose intended for the user.
- Logging sufficient to debug: every rejection path logs why, with the ids
  involved.
- Notify the user with `~/bin/ntfy` when the task completes or input is needed;
  in a sub-agent workflow only the lead agent notifies.
