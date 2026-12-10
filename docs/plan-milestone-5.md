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

- `DQn` -- a design question, DQ1 to DQ15.  Each is itself a task with a written
  decision as its deliverable.
- `Tn` -- an implementation, test or documentation task, T15 to T41.  The two
  series do not overlap, and the task numbers begin at 15 to keep them from
  colliding with a design-question number when either is extended.

Every task lists its dependencies by id.  A task with no dependency can start
immediately.

---

## 2. What M5 Delivers (definition of done)

1. A client can take a batch of QSOs from a local file, build the wire-format
   submissions (three per QSO, one per timestamp bucket), and send them to a
   node.
2. The node accepts each submission, validates everything it is able to
   validate, stores it durably on disk, acknowledges it to the submitting
   client, and floods it to its node peers.
3. A node restarted after a submission still has the record.
4. A node that connects to a peer for the first time, and a node that has been
   offline for a while, both reach the same set of stored submissions as that
   peer.
5. A node can detect that it is missing records a peer has, and repair the gap
   without human intervention.
6. All of the above is covered by tests that run from `make test` on Linux, and
   that build and run on macOS and Windows through the existing CI workflows.
7. Every submission carries the crossband and satellite placeholders in its
   match string from the start: the fixed-arity format with empty values for an
   ordinary QSO.  Ordinary, crossband and satellite contacts are all
   representable, so adding the modes later is not a match-string change.

---

## 3. Out of Scope for M5

- Match-hash collision detection, decryption, QSL generation and QSL notices
  (Milestone 6).  M5 stores and moves submissions; it never matches them.
- ADIF and LoTW import (Milestone 7).  The client's local QSO input in M5 is a
  JSON file, not ADIF.
- Trust scoring, web of trust, banning (Milestone 8).
- Award data handling beyond carrying the opaque `awards` object through
  (Milestone 9).
- Versioned QSO updates and superseding an existing record (Milestone 10).  M5
  stores the `revision` field and dedups on it, and the client keeps the local
  submission record that M10 will build the new-revision flow on, but M5 has no
  way to produce a new revision.
- Sharding, rebalancing, and shard-aware sync (Release 2.0).  All nodes serve
  all hash prefixes in M5.
- Full crossband and satellite support: operator workflow, ADIF `BAND_RX` /
  `SAT_NAME` import, QSL and award handling.  M5 reserves the match-string and
  payload slots (DQ15) and lets the library and tests populate them; the feature
  itself is Release 2.0 and M7.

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
  `call1|call2|band|mode|bucket_timestamp`; it has no crossband or satellite
  slots yet.
- Hashing and crypto primitives: `crypto::Hash` (Argon2id), `crypto::AesGcm`,
  `crypto::Sha256::hmac`, `crypto::Ed25519KeyPair`, `Base64`, `Bytes`.
- Broadcast flooding of `qsoSubmission_v1` and `qsl_v1` across the node mesh, with TTL
  handling, `seenBy` loop rejection and per-peer exclusion:
  `node/src/dqvn-node.cpp` (relay handler), `PeerConnection`, `TcpServer`,
  `OutboundConnectionManager`.  Client connections are deliberately not relay
  targets.
- Per-hash storage *design*: `docs/hash-storage.md` (an append-only JSON Lines
  store bucketed by the first 16 bits of the match hash).  No code exists.
- Client scaffolding: `test-submission` builds and prints submissions locally;
  `test-connection` runs peer discovery, dials a node, sends `subscribeReq_v1`.
- Config: `client.initialTtlMultihop`, network `bucketSize_min`, `numBuckets`,
  `hashProfiles`, node/client identity keys, write-queue limits.

### 4.2 Missing

- Any on-disk storage code, and the Platform file primitives it needs
  (append, lock, sync, truncate, rename, delete, list). -- These should use the
  C++ standard library. We only need Platform implementations to handle
  differing behavior among the supported platforms (Linux, MacOS, Win64).
- Any acknowledgement of a submission; no `qsoSubmissionAck_v1` type.
- Node-side handling of a `qsoSubmission_v1` it receives: today it is relayed and not
  stored, not validated beyond the generic message checks, and not acknowledged
  (`PeerConnection::handle_frame`, the `qsoSubmission_v1` branch is explicit about this).
- Node-to-node submission sync: no `qsoSubmissionsReq_v1` /
  `qsoSubmissionsResp_v1`, no cursor, no gap detection.
- Client submission path: no per-callsign key storage, no way to read a batch of
  QSOs, no send-and-confirm flow.
- Any way for a client to see an inbound message other than the ones the
  connection manager consumes internally: `OutboundConnectionManager` has
  connect/disconnect/relay/originator-key callbacks only, so an ack has nowhere
  to land.
- Crossband and satellite placeholders in the match string, and the QSO model
  and payload fields they need: `Qso` has one band, and the payload has no
  satellite name (DQ15, T39).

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
produces three thousand ACKs.

Sub-questions and options:

- Granularity: one ack per frame (per bucket), or one ack per QSO?  Per frame is
  the natural primitive, since each frame is an independent `qsoSubmission_v1` message
  with its own `msgId`; the client aggregates three acks into one QSO result.
- Rejection: a `success`/`errorNum` field inside the ack, or a separate
  `error_v1` for rejections?  `protocol.md` already defines `error_v1` for
  invalid requests, so rejection is `error_v1` with `inResponseTo` set to the
  submission's `msgId`, and the ack means "accepted".
- Durability: is the ack sent when the record is queued, when it is written, or
  when it is on stable storage (fsync'd)?  This is a promise to the user, so it
  should mean "safe": sent after the record is durably committed.  See DQ3 for
  the cost.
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
  "storedAt": 1745942400              /* unix time the node committed it */
}
```

Semantics: source routed, multi-hop, `src` the node, `dest` the submitting
client's id, sent from node to node and ultimately to the client.  Each node
processing a submission will generate an ack.


Blocks: `T19`, `T20`, `T26`, `T30`.

### DQ3: Storage durability and the cost of fsync

Context: `docs/hash-storage.md` writes one JSON line per record and calls
`fdatasync()` per insert.  A QSO is three records, so a thousand-QSO batch is
three thousand fsyncs; on spinning media that is tens of seconds of pure commit
latency, and the acks cannot be sent before it.

Options: (a) fsync per insert, ack when it returns; (b) group commit -- inserts
are queued, the file is fsync'd once per short window (or when the queue drains),
and every insert in the batch is acknowledged when that fsync returns;
(c) no fsync in the submit path, periodic flush on a timer, ack on enqueue
(acknowledges acceptance, not durability).

Recommendation: (b) group commit, with ack after commit, in a worker thread so
the io_context never blocks (DQ5).  It keeps the durability promise DQ2 wants
and collapses three thousand commits into a few dozen.  The window should be
configurable (`node.storeFlushWindowMs`, default in the tens of ms) and the
queue must be bounded, with a full queue applying backpressure to the
submission handler rather than growing without limit (see DQ9).

Blocks: `T17`, `T26`.

### DQ4: Finalize the storage record format, and fix `hash-storage.md`

Context: `docs/hash-storage.md` carries two FIXMEs and at least one outright
error that implementation will run into.

- Truncated tail: the document claims a partial last line "is ignored on read",
  then notes correctly that a partial line followed by a later append merges
  into one unparseable line and can hide the next record.  A crash between write
  and fsync is exactly the case the format exists to survive, so it needs a real
  rule.  Recommendation: on opening a file for append, if the last byte is not
  LF, truncate back to the last LF (repair, log a warning, count it in the
  diagnostics).  Reads then never see a partial line.
- Deletion: the tombstone sketch is rejected in its own comment ("this sucks,
  means the data grows without end").  Recommendation: no tombstones in M5.
  Expiry is a compaction pass that rewrites a file without the expired records
  (atomic temp file + rename, as the document already describes).  With no
  expiry policy yet enacted, the pass is inert until DQ9 sets an age.
- Lookup must return *several* records, not one.  This is the important
  correction.  A match needs two records with the same hash from two different
  callsign keys, and the same submitter may re-send or revise a record, so a
  hash bucket is a list.  `lookup()` returns all records for a hash, and M6
  decides which pair (or which versions) forms a match.
- Dedup key: what makes two records "the same submission"?  Recommendation:
  (matchHash, revision, callsign key fingerprint), with the payload bytes compared as a
  tie-break, because the two sides of the same QSO publish complementary
  keyparts and must both be stored.  Deduping on matchHash alone would destroy
  the match.  State this explicitly in the document; it is the single easiest
  mistake to make here.
- Also fix: the record sketch in the document has a duplicate `signature` key in
  the example and an unclosed `msg` object, and its `src` field description is
  inconsistent with the table above it.

Blocks: `T16`, `T24`.

### DQ5: Where does storage run?

Context: `NodeState` documents a strict single-thread contract (asserted in
debug builds), and it must stay that way.  fsync on the io_context thread stalls
every connection the node has.

Options: (a) a dedicated worker thread with its own queue, completions posted
back to the io_context; (b) a `boost::asio::thread_pool(1)`; (c) inline on the
io_context thread with no fsync (rejected with DQ3c).

Recommendation: (a) a single store worker thread owned by the node, holding the
`HashStore`, with a queue carrying insert/iterate requests and a completion
posted to the io_context.  The worker never touches `NodeState`; the node's io
thread marshals into it.  This also gives sync responses (T32) a place to run
their disk scans without blocking the loop.

Blocks: `T17`, `T32`.

### DQ6: What ordering does submission sync use?

Context: `proposal.md` asks how a connecting node asks for "all after X", and
how gaps and split-brain are handled.  There is no global order: submissions
arrive at different nodes in different orders, and each node's local append
order is its own.  What every node does share is the key space of the store.

Options:

- (a) A global sequence number assigned by the originator, or the message's
  `issuedAt`, as a "since" cursor.  Cheap, but a node that lost an old record
  still believes it is current, so it never repairs the gap.  Also relies on
  originator clocks.
- (b) Cursor by the node's own acceptance time (the `submitted` field).
  Same gap problem, without the clock assumption.
- (c) Hash-space anti-entropy: the requester and responder compare per-bucket
  summaries over a range of the store's 16-bit prefix space, and the requester
  fetches the buckets that differ.
- (d) Full Merkle tree over the store, per prefix.  Correct and compact;
  more machinery than the milestone needs.

Recommendation: (c), in two parts, both riding on the same pair of message
types.  First, a range fetch with a `since` cursor (a) or (b) for bring-up and
recent-delta: a node that just connected asks with `since = 0`; an established
node asks with `since = now - k * syncInterval` to pick up what it missed while
disconnected.  Second, a cheap summary mode: the same request with
`summary: true` returns the per-second-level-bucket record count for the range,
the requester diffs it against its own counts, and asks for the buckets that
differ with an explicit bucket list.  That satisfies "identify gaps and ask for
individual fills" and gives self-correction, without a global order and without
a Merkle tree.  A digest (hash of the sorted record ids) rather than a count can
be substituted later if counts prove to collide in practice; counts are enough
for M5 and much easier to debug.

Blocks: `T32`, `T33`.

### DQ7: How is a sync response paginated?

Context: one frame is at most 1 MiB (`protocol.md` "Framing"), a `qsoSubmission_v1` is
about 2 KB, so a response can carry a few hundred records at most, and a store
holds millions.  The responder also must not build a whole response in memory.

Options: (a) one message per record, streamed, with the requester counting and
re-requesting; (b) an array of records per response with an explicit continuation
cursor; (c) an array with an implicit "ask again with the same cursor" retry.

Recommendation: (b).  The request carries a budget (`maxRecords`, `maxBytes`);
the response carries an array plus a cursor (`nextFirstByte`, `nextIndex`, or a
`done` flag), so the requester can resume exactly where it stopped, and a
response that happens to be empty mid-range is not ambiguous.  The responder
stops at both bounds, and must emit at least one record per response when one is
available even if it alone exceeds `maxBytes`, so a large record cannot wedge the
walk.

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

Blocks: `T18`, `T25`, `T20`.

### DQ9: Which anti-spam bounds land in M5?

Context: `proposal.md` puts spam and DoS work in M14, but the moment the node
accepts writes it needs *some* bound, or one client can fill the disk.

Options: implement now (i) a per-connection submission rate limit with
`ERR_RATE_LIMITED`, (ii) a maximum record age after which a record is eligible
for compaction (constraint 13 of `proposal.md`: untrusted QSOs expire), (iii) a
per-client and total store size cap, (iv) a bound on outstanding sync bytes per
peer; or defer all to M14.

Recommendation: implement (i) and (iv) in M5, as small, testable bounds, and
default (ii) and (iii) to "disabled" with the config keys present, so M14 can
turn them on without a config change.  Rationale: (i) and (iv) protect the node
that is running M5 today, and (ii) and (iii) risk discarding real data before the
network has critical mass (constraint 13 says the period may be reduced once it
is reached).

Blocks: `T25` (its validation and rate-limit path), `T32`, `T33`.

### DQ10: Where does a client keep a per-callsign key?

Context: `protocol.md` states a client's identity key is not its callsign key,
and M5 requires "client generates and keeps a per-callsign keypair".
`test-submission` today takes `--keyfile`, a file of the raw 32-byte Ed25519
private key, which is the POC's on-disk format.  `todo.md` separately notes that
private keys should move *out* of the config file.

Options: (a) one file per callsign, raw 32 bytes, under a configured callsign-key
directory; (b) one file per callsign in PKCS#8 PEM, matching the identity keys'
spelling; (c) a `callsigns` object in the config file (rejected: contradicts
`todo.md`).

Recommendation: (a), `%%CONFIGDIR%%/callsigns/<CALLSIGN>.bin` with the same raw
format `--keyfile` already reads, directory `0700` and files private through
`Platform::make_file_private()`, path overridable by `client.callsignKeyDir`.
It keeps the existing `--keyfile` path, the POC's format, and M7's LoTW-imported
keys on one footing.  Note the related cleanup (moving node/client identity keys
out of the config file) as a separate follow-on task, not part of M5.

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

Context: anti-entropy hands a node records it never saw on the wire.  Flooding
them would restore the "everyone hears everything" property but re-injects old
messages into the mesh on every sync, and the network then has two mechanisms
doing the same job.  Likewise, a submission relayed through a node reaches other
nodes without any of them being able to ack the originator, and the originator's
own node already acked it directly.

Options: (a) synced records are inserted locally only, never re-flooded; (b)
synced records are inserted and relayed as fresh broadcasts.

Recommendation: (a).  The node that acked the client has already flooded the
record; a record that only arrived by sync is by definition old, and re-flooding
it costs bandwidth on every anti-entropy pass.  Similarly, only the node the
client is connected to sends a `qsoSubmissionAck_v1`; a relayed submission
produces no ack, and the client must not wait for one from anywhere else.  State
both rules in `protocol.md`.

Blocks: `T25`, `T32`, `T33`.

### DQ13: How does an inbound application message reach the client?

Context: `OutboundConnectionManager` consumes the message types it owns
(hellos, ping/pong, discovery, subscribe response) and offers no way to hand
anything else to its owner.  An ack has nowhere to land, and M6's `qsl_v1`
delivery needs the same door.

Options: (a) a generic message handler callback
(`set_message_handler(std::function<void(Message&)>)`) invoked for message types
the manager does not consume; (b) a specific ack callback plus more specific ones
later; (c) move dispatch into the caller.

Recommendation: (a), one callback for unconsumed inbound types, called on the
io_context thread, with the message validated as far as the connection can
validate it.  It is the same shape as the existing relay callback, it serves M5
and M6, and it keeps type-specific logic in the component that cares.  Decide
explicitly whether a message handled by (a) with an unknown key is surfaced or
dropped, since TOFU lookup already exists for relayed messages.

Blocks: `T22`, `T30`.

### DQ14: What does the client's local QSO input look like?

Context: ADIF is M7.  M5 needs something to submit.

Options: (a) a JSON array (or JSON Lines file) of QSO objects with the same field
names `test-submission` already takes; (b) a CSV with a fixed column order
(`proposal.md` M1 mentions "PEM file, JSON or CSV"); (c) ADIF early.

Recommendation: (a) JSON, an array of objects with `my_call`/`their_call`/`band`/
`mode`/`utc_time`/`awards`, plus the optional `their_band` and `sat` fields DQ15
adds, since `create_submissions()` takes those fields and the POC's payload
shape uses those names.  Note the ADIF parser arriving in M7 feeds the same
in-memory form, so this file format is not a throwaway.

Blocks: `T30`, `T40`.

### DQ15: How do crossband and satellite placeholders enter the match string?

Context: `proposal.md` M5 now requires "placeholder values for cross-band and
satellite support in the match string", with the examples `|80m|40m|` for a
crossband contact from call1's perspective, `|80m||` when not crossband, and a
satellite field analogous to ADIF `SAT_NAME` that is empty for terrestrial,
ionospheric and EME contacts.  The match string is the Argon2id input and both
stations must produce byte-identical strings or their hashes never collide, so
the syntax must be fully deterministic.  This is also the cheapest moment to
change it: no network is deployed.  The release 2.0 entry for crossband and
satellite modes expects the format to be ready.

Sub-questions and recommendations:

- Field order and arity.  Recommendation:

  ```
  match_string = "call1|call2|band1|band2|mode|sat|bucket_timestamp"
  ```

  `band1` is the band of `call1` (the lexicographically smaller callsign) and is
  always non-empty.  `band2` is the band of `call2`, empty when both stations
  logged the same band.  `sat` is the normalized satellite name, empty for a
  non-satellite contact.  The bucket timestamp stays last.  The format is fixed
  arity: always seven fields and six separators.  That answers the "truncate
  extra `||||` at the end?" TBD with "no truncation": with the timestamp last
  there are no trailing empty fields, and a trim rule would be a second
  canonicalization that both sides have to implement identically for no gain.
- Rejected alternative: variable arity, appending `band2` and `sat` only when
  non-empty (or placing them after the timestamp and trimming trailing empty
  fields).  It would preserve the pre-change hashes for ordinary QSOs, but
  nothing is deployed to preserve, and a five-field string is then ambiguous
  with the old format.  Fixed arity also lets a reader split on `|` and index
  the fields by position; see the rejected-truncation note above.
- Which side's band is first.  Both stations know both bands, so both sort the
  callsigns and emit call1's band then call2's band; the string is from call1's
  perspective regardless of who builds it.  A station maps its own band to the
  slot its callsign occupies, not always to `band1`.  This is the same ordering
  rule the callsigns already use, and it is the single easiest mistake to make
  here.
- Crossband detection.  `Qso` gains a second band for the other station.  After
  normalization, if the second band is absent or equal to the first, the QSO is
  single-band and `band2` is empty; if it differs, the QSO is crossband and both
  bands are emitted.  Comparing after normalization means `40M`/`40m` and
  `75m`/`80m` do not create a spurious crossband.  A one-sided crossband record
  (one station logs the other's band, the other leaves it out) cannot match;
  that is inherent to the data and belongs in operator guidance, not in a
  validator.
- Satellite name normalization.  Recommendation: uppercase, then remove every
  character that is not `A-Z` or `0-9`; empty means non-satellite.  ADIF
  `SAT_NAME` designators are letters, digits, spaces and hyphens (`AO-91`,
  `SO-50`, `CAS-4A`, `ISS`), so the reduction loses no real distinction and
  makes the common spelling variants (`AO-91`, `AO 91`, `AO91`) collide.  Cap
  the normalized value at 32 characters and reject longer input, to bound the
  payload.  A richer alias table, including zero-padding variants such as
  `AO-7`/`AO-07`, is M7 work; note it there rather than building it now.  Both
  stations must log the satellite name or the strings differ and no match
  occurs; a satellite contact with `SAT_NAME` on one side only is the second
  easiest mistake, and also belongs in operator guidance.
- Satellite is not a propagation-mode field.  EME, meteor scatter, aurora and
  terrestrial contacts all use the empty `sat`, per the proposal.  Cross-mode
  satellite contacts (for example CW up and SSB down) are not representable
  because the format still has one `mode`; they remain unsupported after this
  change and are not part of M5.
- Scope.  M5 implements the slots and the library's ability to populate them;
  the full crossband and satellite feature (ADIF import, operator workflow in
  the `submit` command, QSL and award semantics) remains Release 2.0 and M7.
  Ordinary M5 submissions carry `band2` and `sat` empty, which is what makes
  this a placeholder rather than a feature.
- Payload.  Recommendation: add `sat` to the encrypted payload, empty for a
  non-satellite QSO, and leave `band` meaning the submitter's own transmit band.
  At match time (M6) the two decrypted payloads supply each side's band, so a
  separate `their_band` field would be redundant; the satellite name is not
  derivable from the other payload's fields, so it must be carried, and M6
  cross-checks that both payloads name the same satellite.  This changes the
  payload as well as the match string, made once now while there is no alpha
  release.  The ADIF mapping in M7 is `BAND` -> `band`, `BAND_RX` ->
  `their_band`, `SAT_NAME` -> `sat`.
- Revision.  This is the revision of the QSO award data.  This is not the
  version of the format.  A changed match string produces different hashes, so
  old and new records could never match anyway, and no data is deployed;
  `revision` 0 means the first time that QSO was submitted.  If the user
  corrects or adds an award field e.g. `{"state":"NJ"}` becomes
  `{"state":"NJ","pota":"US-1619"}` the match hash will still be the same and
  a new revision will have to be submitted.  Keys and match hash must not be
  changed.  A future match-string change after deployment would need its own
  mechanism (dual generation or a new message version, `qso_v2`), decided then.
- No new wire errors.  An invalid second band or satellite name is rejected by
  the client before submission (`Qso` throws `std::invalid_argument`, as it
  already does for an empty band), so `ProtocolErrors.h` is unchanged.  The
  node still cannot see any of these values.
- Test and comment fallout.  `create_submissions()` stops being byte-compatible
  with the POC because the match string and payload both change.  Update the
  assertions and the byte-compatibility comments in
  `lib/tests/test_timestamp_qso.cpp` and `lib/tests/test_dqvn_crypto.cpp`.  The
  raw Argon2id known-answer vector may keep its literal input; it tests the
  primitive, not `Qso`'s format, but its comment must not claim the string is
  the current QSO format.

Blocks: `T39`, `T40`, `T41`, and the new cases in `T31`.

---

## 6. Task Breakdown

Sizes are rough: S is a focused change with its own tests, M is a day or so of
work across a few files, L is a multi-day task that should be reviewed in
pieces.

### Phase 0: Decisions

| Id | Task | Depends | Size |
|----|------|---------|------|
| DQ1 | Decide the submission message name; record it | - | S |
| DQ2 | Decide ack granularity, fields, and durability promise | - | S |
| DQ3 | Decide durability/commit policy for storage | - | S |
| DQ4 | Finalize the storage record format; fix `hash-storage.md` | - | S |
| DQ5 | Decide the storage threading model | - | S |
| DQ6 | Decide the sync ordering and gap-detection scheme | - | M |
| DQ7 | Decide sync response pagination and budgets | - | S |
| DQ8 | Write down what a node can and cannot validate | - | S |
| DQ9 | Decide which anti-spam bounds M5 implements | - | S |
| DQ10 | Decide per-callsign key location and format | - | S |
| DQ11 | Decide the client's local submission record (dedup, resume, versioning) | - | M |
| DQ12 | Decide re-flood and ack scope for synced/relayed submissions | - | S |
| DQ13 | Decide how inbound application messages reach the client | - | S |
| DQ14 | Decide the client's local QSO input format | - | S |
| DQ15 | Decide the crossband and satellite match-string slots, normalization and payload | - | M |

Deliverable for all of Phase 0: `docs/m5-decisions.md` (new), plus edits to
`protocol.md` and `docs/hash-storage.md` where the decision changes them.  Each
decision is small enough to be reviewed on its own; a single agent can write all
of them in one pass and the user can accept or overturn each in the review.

### Phase 1: Library foundations

| Id | Task | Depends | Size |
|----|------|---------|------|
| T15 | Platform storage primitives | - | M |
| T16 | `HashStore`: bucket paths, insert, lookup-list, range iteration, stats | DQ4, T15 | L |
| T17 | Store worker thread with group commit and async completions | DQ3, DQ5, T16 | M |
| T18 | Submission payload structural validation helper | DQ8 | S |
| T19 | Payload classes: `QsoSubmissionAck`, `QsoSubmissionsReq`, `QsoSubmissionsResp` | DQ1, DQ2, DQ7 | M |
| T20 | Protocol error numbers and messages for submission and sync | DQ8, DQ9 | S |
| T21 | Config keys for store, sync, rate limits and callsign keys | DQ9, DQ10 | M |
| T22 | `OutboundConnectionManager` inbound application message handler | DQ13 | M |
| T39 | `Qso` crossband/satellite fields, match string and payload | DQ15 | M |

T15 -- `lib/include/Platform.h` plus the four platform implementations and their
tests.  Needed by the store, and only by the store, so it is a cleanly separable
change: open-for-append (create parent context if needed), advisory lock and
unlock, flush to stable storage, file size, truncate to offset, atomic rename,
remove, and directory listing (name plus type).  Every one of these is
OS-specific, so per `CLAUDE.md` none of them may appear in `HashStore.cpp` as a
direct system call.  POSIX implementations are the reference; Windows uses
`_open`/`_O_APPEND`, `LockFileEx`, `FlushFileBuffers`, `_chsize_s`, `MoveFileEx`
and `FindFirstFile`.  Tests must be able to run two users concurrently, so use
`mkstemps()`-style random paths through `libdqvn_testsupport.a`.

T16 -- `lib/include/HashStore.h`, `lib/src/HashStore.cpp`, license LGPLv3 only as
`docs/hash-storage.md` states.  Derive bucket paths from the 32-byte match hash,
append one JSON line per record with `hash` first, return all records for a hash
on lookup (DQ4), iterate a byte-prefix range for sync (streaming, callback per
record, not a vector of everything), repair a partial tail on open, expose counts
and byte totals for diagnostics, and dedup on the DQ4 key.  Tests:
`lib/tests/test_hash_store.cpp` -- path derivation including the two bucket bytes,
insert/lookup round trip, two records under one hash (the match case), duplicate
rejection, prefix-range iteration and its boundaries, tail repair after a
simulated crash, permissions of the created directories and files.

T17 -- the worker.  Bounded queue, group commit per DQ3, completion posted to an
`io_context`, orderly shutdown that flushes what is queued.  Test that a
completion is delivered, that inserts in one window share a commit, and that
shutdown does not lose queued records.

T18 -- a function that takes a decoded `qsoSubmission_v1` payload and returns a
human-readable rejection reason or empty, covering exactly the DQ8 list: hash
length, keypart length, ciphertext structure and IV/tag lengths, PEM parse,
signature length, known revision.  Put it beside `QsoSubmissionPayload::validate()`, or
extend that method's body; either way the node and the client both call it, so it
belongs in the library.  Tests are table-driven and must include the
accept-the-good case, never only rejections.

T19 -- three new payload subclasses in `Message.h`/`Message.cpp`, registered in
the `deserialize()` factory, each with `to_json`/`from_json`/`validate` and
round-trip tests in `lib/tests/test_message_*.cpp`.  Reuse the existing
`opt_integer`/required-field helpers so error numbering stays consistent.

T20 -- additions to `ProtocolErrors.h`, `ProtocolErrors.cpp` and the table in
`protocol.md`, all three in lockstep as `CLAUDE.md` requires.  Suggested
allocations: 117-121 for submission validation (`ERR_QSO_BAD_HASH`,
`ERR_QSO_BAD_KEYPART`, `ERR_QSO_BAD_PAYLOAD`, `ERR_QSO_VERSION_UNSUPPORTED`) and
207-209 for sync (`ERR_SYNC_RANGE_INVALID`, `ERR_SYNC_BUSY`, `ERR_SYNC_UNAVAILABLE`).
The 100-116 block is full.  A duplicate submission is an ack status, not an error
(DQ2).

T21 -- `lib/src/config/config-default.jsonc` is the single source of truth for
defaults (`Config.h` says so explicitly), so every new key is added there first
and the getters/setters follow the existing patterns: `node.storeDir`
(default `%%CONFIGDIR%%/store`), `node.storeFlushWindowMs`,
`node.storeMaxRecordAgeDays` (0 = keep), `node.storeCompactionThreshold`,
`node.submissionRateLimit`, `node.syncInterval`, `node.syncMaxRecords`,
`node.syncMaxBytes`, `client.callsignKeyDir`, `client.submitAckTimeout`,
`client.submitWindow`.  Tests in `lib/tests/test_config.cpp` cover defaults,
override, and validation of bad values.

T22 -- the DQ13 callback in `OutboundConnectionManager`, plus whatever TOFU
lookup and validation the decision calls for, plus tests in
`lib/tests/test_connection_manager_*.cpp`.  Note the manager already has an
established pattern for this kind of hook (`set_relay_callback`,
`set_disconnect_handler`), and the callback must be set before `start()`.

T39 -- extend `Qso` in `lib/include/Qso.h` and `lib/src/Qso.cpp` for DQ15.  Add
the other station's band (`their_band`) and the satellite name (`sat`), each
optional and empty by default, with getters, setters that clear
`is_normalized()` (like every existing setter), and constructor arguments where
that is natural.  `normalize()` normalizes the second band with the existing
`normalize_band()` and the satellite name per DQ15 (uppercase, `A-Z`/`0-9`
only); after normalization, a second band that is absent or equal to the first
collapses the QSO to single-band.  `validate()` accepts an empty second band or
a valid ADIF band, and an empty or canonical satellite name of at most 32
characters, and rejects anything else.  `match_strings()` emits the fixed
seven-field format, mapping the two bands onto `call1`/`call2` by the sorted
callsign order (DQ15).  `create_submissions()` adds `sat` to the encrypted
payload and leaves `band` as the submitter's own transmit band.  Tests in
`lib/tests/test_timestamp_qso.cpp`: the four shapes (single-band, crossband,
single-band satellite, crossband satellite), the both-perspectives property
(the same contact built from either station yields byte-identical strings),
normalization of band aliases and satellite spellings, the empty-value
defaults, and rejection of an invalid second band or satellite name.  Update
the existing separator-count assertion.  In `lib/tests/test_dqvn_crypto.cpp`,
update `expected_payload()` for the new payload field, add a crossband plus
satellite matching pair that collides, decrypts and cross-checks, and revise the
POC byte-compatibility comments.  This task is independent of the storage
chain, so it can run alongside T16/T17.

### Phase 2: Protocol and storage documents

| Id | Task | Depends | Size |
|----|------|---------|------|
| T23 | `protocol.md`: ack and sync sections, error table, ack/re-flood rules | DQ1, DQ2, DQ6, DQ7, DQ12, T20 | M |
| T24 | `docs/hash-storage.md`: rewrite as an implementation spec | DQ3, DQ4, DQ5, DQ9 | M |
| T41 | `proposal.md` Part 4 and `protocol.md`: match-string and payload format | DQ15, T39 | S |

T23 -- new sections for `qsoSubmissionAck_v1`, `qsoSubmissionsReq_v1` and
`qsoSubmissionsResp_v1` in the same style as the existing ones (semantics line,
JSON schema with comments, field-by-field notes), the new error numbers in the
table, and the rules from DQ12 written where a reader will find them.  Also
record the decided `qsoSubmission_v1` name (DQ1) and the note from DQ8 that the node cannot
verify the callsign signature at submission time.

T24 -- the storage document becomes the thing an implementer works from: no
remaining FIXMEs, the record format corrected, the dedup key stated, group
commit described, the worker model noted, compaction and expiry policy written
down with the config keys that control them, and the sync interaction (which
fields sync reads) described.

T41 -- bring the crypto reference in line with the code as T39 lands it.
`proposal.md` "Part 4" defines `match_string` in "Hash generation" and repeats
it in the enumeration-entropy discussion; both must show the seven-field
format, and "Normalization" must explain the call1-perspective band order and
the satellite-name normalization.  `protocol.md` "QSO Submission `qsoSubmission_v1`
payload" must describe the payload's `sat` field and the meaning of `band` for
a crossband contact, and point at `proposal.md` for the match-string format,
which is opaque on the wire.  T23 owns the ack/sync sections and the error
table and T41 owns this section; they touch different parts of `protocol.md`,
so either order works.

### Phase 3: Node submission path

| Id | Task | Depends | Size |
|----|------|---------|------|
| T25 | Accept, validate, store and flood an inbound `qsoSubmission_v1` | DQ8, DQ9, DQ12, T17, T18 | L |
| T26 | Ack the submitting client; reject with `error_v1` | DQ2, T19, T20, T25 | M |
| T27 | Wire the store into the node: startup, config, permissions, diagnostics | T17, T21 | M |
| T28 | Node tests: accept, ack, store, restart, duplicate, reject, rate limit | T25, T26, T27 | L |

T25 -- in `node/src/PeerConnection.cpp` the `qsoSubmission_v1` branch grows a local handler
alongside the existing relay.  Order: structural validation (T18), rate-limit
check (DQ9), dedup-and-store via the worker, then flood to node peers, and never
flood a record the store rejected.  The handler needs a callback supplied by the
node, in the same shape as `relay_callback_`: a `std::function` that takes the
message and a completion (`std::function<void(SubmissionResult)>`) so the store's
asynchronous commit can come back and produce the ack.  Client connections are
never relay targets (already true); node connections get the flood and no ack.

T26 -- the ack frame built from the completion, addressed to the client id, sent
on the connection the submission arrived on.  Guard the case where the
submission arrived over a node connection (`src` is a node, no ack) and the case
where the client disconnects before the commit completes (drop the ack, log it).
Rejections use `send_error_v1` with `inResponseTo` set to the submission's
`msgId`, which the file already does for other handlers.

T27 -- `node/src/dqvn-node.cpp` builds the store worker, sets `node.storeDir`
from config, creates the directory tree private to the user, passes the
submission handler into `TcpServer`/`NodeNodeConnectionManager` (both already
forward callbacks to their connections), flushes and joins the worker on shutdown
(including the signal path), and extends `dump_diagnostics()` with store counts,
file count, bytes, and the largest bucket.  Also handles the "store directory
unusable" startup failure, which must be fatal and legible.

T28 -- `node/tests/test_node_submission.cpp`, following the existing node test
harness (`test_node_common.h`), with randomized ports and temp directories.
Cases: a client submits one QSO (three frames) and gets three acks; the record
is on disk with the expected `hash` field and bucket path; the same batch re-sent
is acked as duplicate and adds no lines; a malformed submission (bad hash length,
bad ciphertext) gets the right `error_v1` and is not stored; a node that receives
a relayed `qsoSubmission_v1` stores it and does not ack; a submission that trips the rate
limit gets `ERR_RATE_LIMITED`; a node killed and restarted still has the record.

### Phase 4: Client submission path

| Id | Task | Depends | Size |
|----|------|---------|------|
| T29 | Per-callsign key management command | DQ10, T21 | M |
| T40 | Client input for the crossband and satellite fields | DQ14, DQ15, T39 | S |
| T30 | `submit` command: local QSO file, send, await acks, local record | DQ11, DQ14, T19, T22, T29, T40 | L |
| T31 | Client tests for keys, submission, ack wait, resume, local record | T29, T30 | L |

T29 -- `dqvn-client callsign-key --generate --callsign K2CR`, `--list`,
`--show`, and directory handling, writing the raw 32-byte key file per DQ10 and
reporting the path.  Also accept `--keyfile` where it exists today so the
`test-submission` command keeps working, and reuse
`Platform::make_file_private()`/`file_is_private()` for the permissions check
(`Config` already uses those for the config file).

T40 -- the client input surface for DQ15's fields.  Add optional `--their-band`
and `--sat` options to `test-submission` in `client/src/dqvn-client.cpp` and
pass them to `Qso`, defaulting to "the other station is on the same band" and
"not a satellite contact".  Define the matching optional `their_band` and `sat`
members in the DQ14 JSON QSO file and parse them in the `submit` command (T30).
Do not build the full crossband/satellite operator workflow (ADIF `BAND_RX`/
`SAT_NAME`, awards, QSL display); that is Release 2.0 and M7.  This is enough to
create, print and test submissions that use the slots.

T30 -- the `submit` command.  Read the local QSO file (DQ14), build each QSO with
`Qso::create_submissions()` using the active network's `numBuckets`,
`bucketSize_min` and `hashProfiles` (the code path `test-submission` already
uses), wrap each payload in a `Message` with `dest = "*"` and TTL from
`client.initialTtlMultihop`, send it, wait for the matching ack with
`client.submitAckTimeout`, and report per-QSO results plus a summary and a
non-zero exit code when anything went unacknowledged.  Reuse the existing client
connection path (`test-connection` already discovers a peer, dials, and handles
disconnects) rather than writing a second one.  The local submission record and
the resume flow are per DQ11.  `--dry-run` prints the frames.  Progress output
must be legible for a thousand-QSO batch (a line per N QSOs, not per frame).

T31 -- `client/tests/test_client_submit.cpp` with a fake node socket, in the
style the existing client tests use (`test_client.cpp` already stands up a fake
node and reads frames).  Cases: N QSOs produce 3N frames with distinct
matchHashes and the right TTL and dest; acks are correlated to frames and
summarized per QSO; an ack that never arrives times out and is reported; a
re-run after a simulated crash re-sends only the unacknowledged frames; a QSO
already in the local record is skipped before it is hashed (the test must prove
the skip, not merely that the frames are not re-sent); a match hash already
recorded with a changed award object is recorded as a candidate new revision
rather than silently duplicated; a key generated by `callsign-key` is reused and
is private; the same key produces byte-identical frames across runs
(determinism of the match string and hash); and the optional `their_band` and
`sat` input fields reach the generated submissions -- an ordinary, a crossband
and a satellite QSO each produce the expected set of match hashes, and the
crossband contact logged from the opposite perspective produces identical
hashes.

### Phase 5: Node-to-node synchronization

| Id | Task | Depends | Size |
|----|------|---------|------|
| T32 | Sync request handler: range fetch, summary mode, pagination | DQ6, DQ7, DQ9, T16, T17, T19 | L |
| T33 | Sync driver: on-connect, periodic, gap fill, rate limits | DQ6, DQ12, T32 | L |
| T34 | Node tests: two-node sync, gap repair, restart, partition convergence, pagination | T32, T33 | L |

T32 -- a handler in the node for `qsoSubmissionsReq_v1`.  Reads the store through
the worker (a range scan must not block the io thread), enforces the budget and
the per-peer sync rate limit, and answers with `qsoSubmissionsResp_v1` carrying
records and a cursor.  Summary mode answers with per-bucket counts for the range.
Two records for the same bucket are both sent; the responder does not dedup
against what the requester may already have.

T33 -- the driver.  After a node-to-node connection completes its discovery
exchange, the connecting node requests a full sync from that peer (`since = 0`
and a summary pass to catch gaps it was never told about); afterwards each
connection runs a periodic pass on `node.syncInterval`.  The received records are
inserted into the store through the dedup path and are *not* re-flooded (DQ12).
The walk must be restartable: if a connection drops mid-sync, the next pass
resumes, so the per-peer sync state has to be durable enough to survive a
reconnect, or cheap enough to start over.  Note that this runs on the io_context
with the store worker doing the disk work; the driver itself only iterates the
prefix space `0x00` to `0xFF` and tracks a cursor.

T34 -- `node/tests/test_node_sync.cpp`.  Cases: node B starts empty, connects,
and ends with exactly node A's records; B restarts and does not duplicate
anything; a record deleted from B's store (simulating loss) is restored by the
next summary pass; records larger than `maxBytes` still make progress one at a
time; a response budget stops the walk mid-range and the cursor resumes it
without skipping or repeating; the summary mode detects a per-bucket count
difference and the fill request closes it; a partition test where both nodes
accept different submissions and then reconnect, with both converging; rate
limiting a peer that asks too often.

### Phase 6: Hardening, documentation, milestone close

| Id | Task | Depends | Size |
|----|------|---------|------|
| T35 | Store operator documentation: layout, backup, restore, compaction | T24, T27 | S |
| T36 | Cross-platform CI: build and run the new tests on macOS and Windows | T15, T16, T28, T34 | M |
| T37 | Update `proposal.md` M5 status, `README.md`, `docs/todo.md` | all | S |
| T38 | Milestone verification: clean build, full test run, end-to-end manual run | all | M |

T35 -- a short document (extend `docs/hash-storage.md` or add
`docs/store-operations.md`) covering what an operator needs: where the store
lives, how to inspect it with standard tools, how to back it up consistently
while the node runs, how to restore, and what compaction does to a file.

T36 -- the local environment is Linux only, so the Windows and macOS work is
verified by the maintainer running the CI workflow.  Preparation on our side:
every new Platform primitive has all four implementations, no `#ifdef` outside
`Platform.cpp` and the test support library, the tests use the test-support
abstractions (temp dirs, random ports, process control) rather than POSIX calls,
and the new test files are registered in the per-component Makefiles.  Expect a
round of fixes after the first CI run.

T37 -- mark the completed M5 items in `proposal.md` "Part 10" the way M1-M4 are
marked, note anything deferred, refresh the checklists in `docs/todo.md` (several
open questions there are decided by DQ8, DQ9 and DQ12), and add the new
config keys to any operator-facing documentation.

T38 -- `make clean && make -j8` then `make test`, as `CLAUDE.md` requires on
every task; in addition, a manual end-to-end run against the `test` network
configuration: two nodes on one host with different ports and store
directories, one client submitting a small batch that includes an ordinary, a
crossband and a satellite QSO, the second node syncing, and a restart of each
node to confirm persistence.  ASan/UBSan only if asked.

---

## 7. Dependency Graph

```
Phase 0 (decisions)
  DQ1..DQ15   all independent; they gate the code below

Phase 1 (lib)
  T15 Platform --> T16 HashStore --> T17 worker
  T18 validate        (needs DQ8)
  T19 payloads        (needs DQ1, DQ2, DQ7)
  T20 errors          (needs DQ8, DQ9)
  T21 config          (needs DQ9, DQ10)
  T22 app-msg hook    (needs DQ13)
  T39 Qso crossband/sat  (needs DQ15; independent of the storage chain)

Phase 2 (docs)
  T20 --> T23 protocol.md     (also needs DQ1, DQ2, DQ6, DQ7, DQ12)
  DQ3, DQ4, DQ5, DQ9 --> T24 hash-storage.md
  DQ15, T39 --> T41 proposal.md/protocol.md match string

Phase 3 (node submission)
  T17, T18 --> T25 --> T26    (T26 also needs T19, T20)
  T17, T21 --> T27
  T25, T26, T27 --> T28

Phase 4 (client submission)
  T21 --> T29 --> T30         (T30 also needs T19, T22, DQ11, DQ14)
  T39, DQ14, DQ15 --> T40 --> T30
  T29, T30 --> T31

Phase 5 (sync)
  T16, T17, T19 --> T32 --> T33 --> T34

Phase 6 (close)
  T24, T27 --> T35
  T15, T16, T28, T34 --> T36
  everything --> T37, T38
```

---

## 8. Suggested Execution Order

The decisions gate the code, so they come first, but they are small writing
tasks and can all be produced in one pass for a single review.

1. **Batch A -- decisions.** DQ1 to DQ15, producing `docs/m5-decisions.md`.  DQ6
   (sync ordering) and DQ15 (match-string slots) need real thought; the rest
   are an hour's reading.
2. **Batch B -- independent library work, in parallel.** T15 (Platform) is on the
   critical path for the store and should start first.  T18, T19, T20, T21, T22
   and T39 touch different files and can proceed alongside it.  T15 then T16
   then T17 is a serial chain that only one worker should hold.
3. **Batch C -- documents.** T23, T24 and T41 follow the decisions and the error
   numbers; they can be written while T16/T17 are in progress.
4. **Batch D -- node submission path.** T25, T26, T27 then T28.  This is the
   first user-visible slice: a client-less test can already submit by hand.
5. **Batch E -- client path.** T29, then T40, then T30, then T31, after T22
   lands.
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
| `lib/tests/test_hash_store.cpp` | T16, T17 |
| `lib/tests/test_message_ack_sync.cpp` | T19 |
| `lib/tests/test_qso_submission_validation.cpp` | T18 |
| `node/tests/test_node_submission.cpp` | T25, T26, T27, T28 |
| `node/tests/test_node_sync.cpp` | T32, T33, T34 |
| `client/tests/test_client_submit.cpp` | T29, T30, T31, T40 |

Additions to existing files: `lib/tests/test_config.cpp` (T21),
`lib/tests/test_connection_manager_*.cpp` (T22),
`lib/tests/test_message_*.cpp` (T19, T20),
`lib/tests/test_platform_*.cpp` (T15),
`lib/tests/test_timestamp_qso.cpp` and `lib/tests/test_dqvn_crypto.cpp` (T39),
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
nodes, one client, a batch of QSOs that includes a crossband and a satellite
contact, a full sync, and a restart of every process with the state intact.

---

## 10. Risks

1. **Sync design is the open-ended part.**  DQ6 has the most uncertainty and the
   most ways to be subtly wrong (a lost record that no summary notices, a walk
   that skips a bucket at a boundary).  Mitigation: decide DQ6 before T32, keep
   the summary cheap and the cursor explicit, and make T34 include a partition
   case rather than only the happy path.
2. **The store is the first stateful component.**  Every other part of the system
   so far is in-memory and restartable.  Crash safety, permissions, concurrency
   and compaction are new ground; T16 and T17 carry that risk.  Mitigation: the
   tail-repair test, the restart test in T28, and a review of the file-locking
   and directory-permission decisions in DQ4.
3. **Write amplification and disk growth.**  Three records per QSO, each a full
   signed message at roughly 2 KB, means roughly 6 KB per contact before
   overhead.  With no expiry enacted (DQ9) the store only grows.  Mitigation:
   record the growth rate in T24, ship the size cap and age keys in T21 even if
   disabled, and revisit in M14 as `proposal.md` already plans.
4. **Windows portability of the store.**  `flock`, `fdatasync`, `O_APPEND` and
   atomic rename all differ.  Mitigation: T15 exists precisely so this is one
   contained task with tests, and T36 gives it a CI run; but expect a fix round.
5. **Client throughput.**  Hashing dominates a large batch (about 250 ms per hash,
   750 ms per QSO, so 12.5 minutes for a thousand QSOs).  That is a design
   property, not a bug, but it makes ack waiting, spooling and progress output
   (T30) matter much more than they would otherwise.  Mitigation: hash and send
   in a pipeline so hashing and network round trips overlap, and make the spool
   the default rather than an option.
6. **Scope creep into M6.**  Once records are stored, collision detection is
   tempting.  Mitigation: `HashStore::lookup()` returning a list is the only
   thing M5 owes M6; the match itself, decryption and QSL generation stay out.
7. **Match-string asymmetry.**  The new slots are the one change in M5 that can
   silently prevent every match: if one station maps its band to the wrong slot,
   normalizes a satellite name differently, or logs a crossband contact
   one-sided, the hashes never collide and nothing reports an error.  Mitigation:
   T39's both-perspectives property test, fixed arity with no trim rule to
   disagree on, explicit operator guidance from T41, and the crossband and
   satellite pair in the T38 end-to-end run.

---

## 11. Documentation To Update

- `protocol.md`: `qsoSubmissionAck_v1`, `qsoSubmissionsReq_v1`,
  `qsoSubmissionsResp_v1`, error-number table, ack and re-flood semantics (T23);
  the `qsoSubmission_v1` payload's `sat` field and the crossband meaning of `band` (T41).
- `docs/hash-storage.md`: implementation spec, no FIXMEs, corrected record
  format and dedup key (T24), operator notes (T35).
- `docs/m5-decisions.md`: new, one section per DQ.
- `docs/todo.md`: close the questions DQ8, DQ9 and DQ12 answer; add the ones they
  raise, including the satellite-name alias table left to M7 (DQ15).
- `lib/src/config/config-default.jsonc`: commented defaults for every new key
  (T21), which is also where an operator reads them.
- `proposal.md`: Part 4 "Hash generation" and "Normalization" show the
  seven-field match string and the satellite/crossband rules (T41); M5 status at
  close (T37).
- `README.md`: only if it describes the client's commands; a new `submit`
  command belongs there (T37).

---

## 12. Milestone Exit Checklist

- [ ] Every DQ has a written decision, and the code matches it.
- [ ] `protocol.md`, `ProtocolErrors.cpp` and the error table agree.
- [ ] `docs/hash-storage.md` has no FIXME left.
- [ ] A client submits a batch from a local file; every frame is acknowledged.
- [ ] The records are on disk in the documented layout, with the documented
      permissions.
- [ ] A restarted node still has them.
- [ ] A second node syncs to the same set, and repairs a deliberately deleted
      record on the next pass.
- [ ] A duplicate submission is acknowledged as duplicate and adds no records.
- [ ] Malformed submissions are rejected with the documented error numbers.
- [ ] An ordinary, a crossband and a satellite QSO each produce the fixed
      seven-field match string; the same contact logged by either station
      produces byte-identical strings, and each matches end to end.
- [ ] Rate limits are enforced and tested.
- [ ] `make clean && make -j8` and `make test` are clean on Linux.
- [ ] CI is green on macOS and Windows.
- [ ] No trailing whitespace, no CRLF, no em or en dashes, headers and licenses
      preserved, lines within 115 characters.
- [ ] `proposal.md` M5 items marked done, with deferrals noted.
- [ ] End-to-end manual run on the two-node `test` configuration passes.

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
  be worse; the store worker and the sync walk should prefer named functions.
- Protocol errors are added to `ProtocolErrors.h` and kept in sync with
  `protocol.md` and its table.
- No `<details>`/`<summary>` in prose intended for the user.
- Logging sufficient to debug: every rejection path logs why, with the ids
  involved.
- Notify the user with `~/bin/ntfy` when the task completes or input is needed;
  in a sub-agent workflow only the lead agent notifies.
