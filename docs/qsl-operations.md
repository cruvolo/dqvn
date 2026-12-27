# QSL, Ledger and Key Query Operations

File: qsl-operations.md
Author: Chris Ruvolo K2CR
License: LGPLv3 only
Status: operator guide for the Milestone 6 QSL record store, local verification
ledger, startup reconciliation, publication, client catch-up cursors and
direct key lookup.

The submission store has its own runbook in `docs/store-operations.md`.  The
design and on-disk decision record are in `docs/m6-plan.md` sections 8 through
10, `docs/m6-decisions.md` (DQ20-DQ28), `protocol.md` ("QSL notice `qsl_v1`
payload", "Key request `keyReq_v1`", "Key response `keyResp_v1`") and
`docs/client-persistence.md` section 5.

No QSL state is part of the submission store, its Merkle tree, `store-export`
or node-to-node sync.  A node can regenerate its own QSLs and signatures from
its submission store and callsign public-key cache; peer attestations and
advisories live only in the QSL store and are not synchronized between nodes.

## 1. Where QSL and key state lives

All paths below are relative to the platform configuration directory
(`%%CONFIGDIR%%`: `$XDG_CONFIG_HOME/dqvn/` or `$HOME/.config/dqvn/` on Linux,
`$HOME/Library/Application Support/dqvn/` on macOS, `%LOCALAPPDATA%\dqvn\` on
Windows, or `$DQVN_CONFIG_HOME/dqvn/` when set).

- `qsls/` (`node.qslsDir`), owner-only: the node's QSL records, one JSON file
  per record under a nibble-sharded tree, plus the `qsl-clock` timestamp file.
- `qsl-state/ledger/` (`node.qslStateDir`), owner-only: the node's local
  verification and production ledger, JSON Lines files sharded by match-hash
  bucket.
- `client/qsls/` (`client.qslsDir`), owner-only: client QSL records (same
  `QslRecordStore` format as the node's), plus `qsl-clock` and `qsl-cursors`.
- `client/qsos/` (`client.qsosDir`), owner-only: client submission records,
  which hold submission state, one-way `qslRefs` links, and `revisionNeeded`.
- `node-callsignPubKeys/` (fixed default directory, files 0644): the node's
  cache of public callsign signing keys, nibble-sharded by fingerprint.
- `callsignKeys/` (`client.callsignKeyDir`), owner-only: the client's private
  callsign signing keys, one PEM per callsign (not public material).
- `peer-cache.json` (fixed path): persisted node peer identities, public keys
  and addresses.
- `client-info.json` (fixed path): persisted client identities and public keys.

An empty or unusable `node.qslsDir` or `node.qslStateDir` is refused at config
validation.  If the node cannot initialize the QSL store, ledger, receiver,
delivery queue or publisher at startup, it fails to start with a message naming
`node.qslsDir` and the error; see the startup log line:

```
QSL record store <qslsDir>, verification ledger <qslStateDir>
```

The node and client create QSL store directories on demand and write records
atomically (`temp file` then replace).  Do not edit, rename or delete QSL store,
ledger or client persistence files while the owning process is running.

## 2. QSL record store

A QSL record file is
`<root>/<h0>/<h1>/<h2>/<h3:64>.json`, where `h` is the 64-character lowercase
hex `qslRecordId` (SHA-256 of `"dqvn-qsl-v1|"` plus canonical `qsl` JSON).  The
wire `qsl_v1.id` is the URL-safe base64 rendering (no padding) of the same
32-byte digest.

A record contains:

```jsonc
{
  "recordVersion": 1,
  "qslRecordId": "<64 hex>",
  "qsl": { ... },                    // exact raw qsl bytes the signatures cover
  "signedBy": [                      // verified top-level QSL signatures
    {
      "nodeId": "N_...",
      "signature": "<url-safe base64>",
      "nodePublicKeyFingerprint": "<wire fingerprint>",
      "local": true,                 // node only: this node's own attestation
      "published": true              // node only: notice was handed off
    }
  ],
  "advisories": [
    {
      "advisory": {
        "reason": "revision_conflict",
        "resubmit": [ "K1ABC" ],
        "revision": [ 0 ]
      },
      "signedBy": [ ... ]            // verified advisory signatures
    }
  ],
  "notices": [
    {
      "msgId": "<qsl_v1 frame msgId>",
      "sourceNodeId": "N_...",       // frame src
      "issuedAt": 1796918000,        // frame header issuedAt
      "updatedAt": 1796918050,       // payload data time; required on client delivery
      "receivedAt": 1796918052       // local receive time
    }
  ],
  "firstSeenAt": 1796918052,         // local clock when first stored
  "updatedAt": 1796918050            // local store update time (monotonic clock)
}
```

Notes for inspection:

- The record's `updatedAt` is its local store update time, assigned from the
  persisted store-wide monotonic clock in `<root>/qsl-clock`
  (`{"lastAssignedUpdatedAt": <unix seconds>}`), so it may be the clock time or
  the previous greatest assigned value, whichever is larger.  A missing clock
  file is initialized from the greatest `updatedAt` among valid records.  A new
  record or a new verified signature or advisory advances it; duplicate
  signatures/advisories/notices and marking `published` do not.  On a **node**
  record this is the stored last-update time sent to clients as payload
  `qsl_v1.updatedAt` and compared with `subscribeReq_v1.after`.  On a **client**
  record it is local only; it is not the catch-up cursor.
- `notices[].updatedAt` is the payload `qsl_v1.updatedAt` data timestamp carried
  by each delivery frame.  It is required and must be positive on a client
  local-envelope frame and is optional on node-to-node frames; each notice keeps
  the value from its own frame.  It is the source of the client's per-node
  catch-up cursor (section 6), distinct from both the record's local `updatedAt`
  and the frame header `issuedAt`.  The `local` and `published` fields on
  `signedBy` entries are node-only state and are omitted in client records.
- Advisories are keyed by their canonical `advisory` identity (reason, resubmit,
  revision), merge identical `signedBy` entries, keep differing advisories
  separate, and are retained forever.  Each advisory's parallel `revision`
  array matches the `qsl.call1`/`qsl.call2` revisions; a higher revision creates
  a new QSL record and client links mark the older one superseded per QSO.
- Unverified signatures are never stored in a record.  Missing keys are handled
  by the in-memory pending message queue and key queries (section 7): the valid
  subset already in a frame is stored and the remaining signers are skipped.
- The record contains no callsign signing key fingerprint, no `matchHash`, no
  QSO record ID, no local QSO timestamp and no submission reference.  Do not add
  any; the separation is a privacy invariant.
- A record is validated on load (schema, canonical id, raw qsl bytes, signature
  and advisory uniqueness, notice fields).  `load` of a corrupt file throws with
  the path.  Scans used by startup reconciliation, delivery catch-up and the
  publisher log a warning and skip a corrupt file:
  `skipping corrupt QSL record <path>: <reason>`.  The file is left in place for
  an operator to inspect or move aside; the node does not silently delete it.
- Files with names not ending in `.json` (such as `qsl-clock` and
  `qsl-cursors`) are not records and are ignored by record scans.

## 3. Verification and production ledger

The ledger lives under `node.qslStateDir` as
`<qslStateDir>/ledger/<b0>/<b1>/<b2>/<b3>.jsonl`, where the four nibbles are the
match hash's top 16 bits (the same bucket path as the submission store).  It is
an append-only JSON Lines file with a versioned header line:

```jsonc
{"format":"dqvn-qsl-ledger","version":1,"bucket":"a12f"}
{"type":"work","matchHash":"<64 hex>","attempt":3,"entryIds":["<64 hex>",...]}
{"type":"done","matchHash":"<64 hex>","throughAttempt":3}
{"type":"result","outcome":"qsl",
 "inputA":{"entryId":"<64 hex>","revision":0,"issuedAt":123,"callsign":"K1ABC"},
 "inputB":{"entryId":"<64 hex>","revision":3,"issuedAt":456,"callsign":"W2DEF"},
 "qslId":"<64 hex>","advisoryDigests":["<64 hex>",...]}
```

- `work` records pending work for a match hash changed by a submission write;
  `entryIds` are sorted and split across lines of at most 1024 ids; `attempt` is
  monotonic per match hash.  `done` clears attempts up to `throughAttempt`.
- `result` records an outcome for one exact input pair, ordered by ascending
  entry id and keyed by `(entryId, revision, issuedAt)` for both sides, not just
  by fingerprints.  `outcome` is one of:
  - `qsl`: a valid QSL was produced; `qslId` is the lowercase-hex record id and
    `advisoryDigests` are the sorted advisory identities.  Both `callsign`
    fields are present.  A `qsl` result is written only through the production
    path after verifying that the QSL record exists in the QSL store, recomputes
    to `qslId`, carries this node's verified QSL signature, and carries this
    node's verified signature on every listed advisory digest.
  - `invalid`: final validation failure with all required keys available; has
    `reason` and no qslId, advisory digests or callsigns.  Such a result
    suppresses rechecking the same pair while its inputs are unchanged.
  - `key_unavailable`: retryable missing callsign signing key; has `reason` and
    no qslId/advisory/callsign.  It never suppresses a retry once the key
    arrives.
  - `stale`: a valid pair older than an existing QSL for the same contact; has
    the existing QSL's `qslId` and no callsigns or advisory digests.
- No callsign signing key fingerprint and no match hash are stored on a result
  line; the entry ids commit to the inputs and the file path selects the bucket.
- The ledger is node-local and never exported or synchronized.  Losing a result
  only causes a recheck; every check is idempotent against the QSL store.
- Durability: appends are not fsynced in the submission path.  A torn trailing
  line is ignored and repaired (truncated) before the next read/write, logged as
  `repaired a torn tail`.  A complete malformed line is logged
  (`malformed line <n>`) and skipped without discarding later valid lines.  A
  malformed header is logged (`invalid header ... treating bucket as empty`); the
  bucket reads as empty and is rewritten on its next append.  A line longer than
  1 MiB is ignored with an error log.
- After a production `qsl` result is appended, pending work for that match hash
  is removed by an immediate atomic bucket rewrite (compaction), preserving
  other pending work and all distinct results.  A compaction failure is logged
  and leaves the work line for a later retry.
- The ledger is production provenance for this node: "this node validated
  these entry ids/revisions and produced its signature for this QSL".  It is
  deliberately node-local so a peer cannot suppress this node's independent
  validation and a new node generates its own QSLs from its imported
  submissions.

## 4. Startup reconciliation

Before serving network traffic, the node opens the submission store, QSL
record store, ledger and coordinator, registers the coordinator as the
submission store's change observer, and runs full startup reconciliation.  The
order is:

1. Drain pending ledger work: process every match hash with an unfinished
   `work` line.
2. Walk every match hash in the submission store once, using ledger skip
   decisions: a final result whose QSL record and this node's verified
   signature (and required advisory signatures) are still present skips
   cryptographic validation; an advisory-only gap signs only the missing
   advisory; a missing QSL record or missing/corrupt ledger entry revalidates
   and idempotently merges or recreates the record; `key_unavailable` retries
   when the callsign key is available.
3. Queue stored local attestations that are not yet marked `published`, so an
   interrupted broadcast is retried once a node peer exists.
4. Retry match hashes that hit transient errors, a damaged submission bucket or
   a missing callsign signing key.  A key arriving later wakes waiting match
   hashes automatically.

Consequences for an operator:

- Startup can be expensive on a large store (the plan explicitly allows it);
  this is expected, not a hang.  A missing or deleted ledger makes the full
  store revalidation pass run, and a new node built with `dqvn-node-store
  import` regenerates QSLs and its own ledger results from the imported
  submission store on its first start.
- A damaged submission bucket is logged and its match hash left pending for a
  later retry; it does not stop the rest of reconciliation.
- QSLs produced during startup are persisted and queued for publication; they
  wait if no node peer is connected yet.
- The reconciliation logs errors and warnings as `MatchCoordinator: ...` (for
  example `startup reconciliation of <hash> failed`, `cannot record work`,
  `cannot record production result`, `skipping corrupt QSL record`).  Check
  these before blaming a missing QSL on the network.

## 5. Publication and client delivery

A locally produced QSL or advisory signature is stored with `local: true` and
`published: false`.  The publisher builds the node's own single-signature
notice containing only this node's verified local QSL signature and only
advisories carrying this node's verified local signature.  It broadcasts the
frame to established node peers and, only after handoff succeeds, marks the
local signatures `published`.  Marking published does not change `updatedAt`.

- With no established node peer the record waits (`waiting for a node peer`);
  a peer becoming established triggers pending publication.  A failed send
  stays queued and retries about once per second.  A successful send logs
  `QslPublisher: sent qsl_v1 <id>`.
- If a record cannot be built into a valid payload (for example missing/invalid
  local signature or over `node.maxQslSignatures` for this node's own notice),
  the publisher logs `cannot build qsl_v1 for <id>` and drops that pending
  publication; the record and its signatures remain stored.
- Incoming `qsl_v1` frames are broadcasts: a node relays a broadcast to its
  node peers at the connection layer before local processing.  Local
  accumulation is deduplicated by signature and advisory tuples, so a reframed
  duplicate is not stored or delivered again, though the relay may still be
  seen on the wire.  A node does not originate a combined notice from peers'
  signatures.
- Client delivery uses a freshly originated local-envelope `qsl_v1` frame
  signed by the connected node with a current header `issuedAt` and the
  record's stored `updatedAt`.  Frames are queued per connection in ascending
  `(updatedAt, qsl id)` order for catch-up, then live notifications; a large
  record is split into frames of at most `node.maxQslSignatures` total
  signatures.  Delivery is filtered by the connection's subscription patterns
  against either callsign.  A disconnected connection's queued frames are
  dropped.  Catch-up logs `QslDelivery: connection <n>: queued <n> catch-up
  frame(s)`.

## 6. Client catch-up cursors

The client keeps per-node cursors in `<client.qslsDir>/qsl-cursors`:

```json
{"format":"dqvn-qsl-cursors","version":1,"nodes":{"N_examplenode1":1796918050}}
```

- The cursor for a node is the greatest payload `qsl_v1.updatedAt` among frames
  the client accepted and stored from that node; it is never header `issuedAt`
  and never moves backward.  A client local-envelope frame without a positive
  payload `updatedAt`, or with no verified top-level QSL signature, is rejected
  and not stored, so it does not advance the cursor.  A frame from a source that
  is not a valid node id also does not advance it.  An accepted idempotent
  duplicate still advances the cursor if its payload `updatedAt` is greater,
  because it was processed and verified even when the record itself did not
  change.
- A corrupt or unreadable `qsl-cursors` file makes cursor lookup fail; move the
  file aside while the client is not running to restart that node at `after=0`,
  or use `--since` for an explicit starting point.
- `dqvn-client subscribe` sends
  `after = max(0, saved_cursor - client.qslCursorSkewSec)` for that node
  (default skew overlap 86400 seconds, one day; 0 disables overlap).  A node
  with no saved cursor uses `after = 0`.  `--since TIMESTAMP` overrides the
  saved cursor for that run; `--since 0` forces a full resync.  The server
  compares inclusive (`updatedAt >= after`), so overlapping boundaries are
  expected and are deduplicated by the client QSL store.
- The client waits for `subscribeResp_v1` up to `client.catchupTimeoutSec`
  (default 30), then keeps the connection until `client.catchupIdleTimeoutSec`
  (default 2) of quiet after the response or last accepted `qsl_v1`, or until
  the peer disconnects.  It consumes all queued catch-up frames rather than
  stopping at the response.  Accepted QSLs are linked against local QSO
  records and update `revisionNeeded`/`superseded` through the per-link rules
  in `docs/client-persistence.md` section 5.1.  Linking writes only the QSO
  record: each `qslRefs` entry carries `qslRecordId`, `recordedAt`, `ambiguous`
  and per-link `superseded`; `revisionNeeded` is the minimum revision requested
  by an active linked advisory.  The QSL record itself is never modified by
  linking and carries no reverse reference.

## 7. Key lookup and caches

Nodes and clients cache public keys and answer `keyReq_v1` from their own
identity, cached peer/client identities, and callsign public keys.  The
protocol behavior is in `protocol.md` ("Key request `keyReq_v1`", "Key response
`keyResp_v1`").  Operator-visible state:

- Node identity keys and addresses: `peer-cache.json`; client identities:
  `client-info.json`; public callsign signing keys accepted by a node:
  `node-callsignPubKeys/<nibbles>/<fingerprint>.pem`.  Parsed keys are also
  held in the process-wide in-memory key cache (bound by `node.lruIdCacheSize`
  or `client.lruIdCacheSize`).
- A key learned from a `keyResp_v1` is pinned: an existing key for an id or
  fingerprint is never replaced (TOFU), and a response that tries to change one
  is dropped with a warning.  A response for a previously unknown node or
  client creates an identity-only cache record with no address or port.
- A key added or pinned by a response is remembered; if a message later fails
  validation under it, the newly added/pinned key is evicted and the failure is
  logged (`evicted newly cached key ... after message validation failed`).
- Messages waiting for a missing key are held in memory only, bounded by
  `node.pendingMessageMax`/`node.pendingMessageTimeoutSec` and
  `client.pendingMessageMax`/`client.pendingMessageTimeoutSec` (defaults 256
  messages and 30 seconds).  Pending state is lost on node restart; a client
  clears its pending messages and cancels key request timers on disconnect.
- Key requests for the same key and route coalesce while outstanding.  M6 has
  no alternate-route/peer retry or key-query rate limit (T57b is later work);
  a request that gets no answer times out with the pending entry's timeout and
  the message gets one final local processing attempt.

Relevant log lines (raise logging to debug for all of them):

```
pending message queue: queued entry ... awaiting N key(s)
key query <self>: sending keyReq_v1 <msgId> for <type> key ... to <dest> via ...
key query <self>: keyReq_v1 <msgId> timed out with no response
pending message queue: dequeued entry ... reason <...> (final attempt)
KeyQueryHandler: <self>: accepted keyResp_v1 ... for <type> key ...
KeyQueryHandler: <self>: dropping keyResp_v1: ...
QslReceiver: <self>: skipping signature in qsl_v1 ...: unknown node key for signer ...
```

## 8. What a QSL does and does not prove

A QSL proves that a node verified the paired submissions' keyparts and AES-GCM
authentication, both callsign signatures over the exact decrypted plaintext
bytes, and that the two plaintexts describe opposite sides of one contact
(callsign pair, UTC date, satellite, each side's transmitted band and mode, and
awards).  A node does not recompute the Argon2id match hash: the plaintext
omits the exact time bucket and testing every five-minute bucket of a date
would be a denial-of-service cost.  A self-created pair can therefore obtain a
QSL over an arbitrary match hash, but cannot obtain a QSL naming an honest
station without that station's callsign signature and a ciphertext its key
decrypts.  Node key trust, sybil resistance and reputation are M8/M14 concerns,
not M6 validation.

## 9. Backup, restore and recovery

`dqvn-node-remote export` and `dqvn-node-store import/restore` cover only the
submission store (`node.submissionsDir`).  They do not include `node.qslsDir`,
`node.qslStateDir`, `client.qslsDir`, `client.qsosDir`, trust caches or
callsign keys.  Back those up separately with appropriate permissions; the
client `callsignKeys/` directory holds private keys.

- For a consistent node snapshot, stop the node cleanly and copy the
  submission store, `node.qslsDir`, `node.qslStateDir`, `node-callsignPubKeys/`
  and `peer-cache.json` together.  The node's identity keypair is in
  `config.jsonc`.  `qslsDir` matters most: peer signatures and advisories in it
  are not synchronized from other nodes and cannot be regenerated by this node
  alone.  Restoring submissions from a snapshot without restoring QSL state is
  still safe: startup reconciliation regenerates this node's own QSLs and
  ledger results from the imported submissions.
- For a consistent client snapshot, stop client commands and copy
  `client/qsos/`, `client/qsls/` (records, `qsl-clock` and `qsl-cursors`),
  `callsignKeys/` and the client identity in `config.jsonc`.  `callsignKeys/`
  holds private keys.  Deleting `qsl-cursors` only forces a resync from
  `after=0`; deleting `client/qsls/` loses stored QSLs, which a later
  subscription can re-fetch; deleting `client/qsos/` loses resume state and the
  one-way `qslRefs`/`revisionNeeded` links, although stored QSL records remain.
- The ledger (`node.qslStateDir`) is safe to delete or lose while the node is
  stopped: startup revalidates the submission store and merges/recreates QSLs
  idempotently.  It can be backed up with `qslsDir` to avoid that expensive
  recheck.
- A QSL store's `qsl-clock` is initialized automatically when missing.  If it
  is corrupt, stop the owning process and remove it; the next write reinitializes
  it from the greatest `updatedAt` among valid records.  Do not hand-edit a
  record while the owning process is running.
- A corrupt QSL record is skipped with a warning during scans and rejected on a
  direct load of its id.  Stop the node, move the file aside for inspection,
  and restart.  If the QSL came from this node's own submissions, startup
  reconciliation can recreate it (and re-sign); peer attestations that were
  only in the corrupt file are lost.
- Ledger torn tails are repaired automatically; a corrupt ledger header or
  malformed line is logged and eventually rewritten by compaction or the next
  append.  Do not edit a ledger file under a running node.

## 10. Troubleshooting

**Matching submissions are present but no QSL appears.**  Look for
`MatchCoordinator: ...` log lines and inspect the ledger bucket for the match
hash under `qsl-state/ledger/`.

- No result yet: check that startup reconciliation completed and the QSL state
  directory is writable.
- `key_unavailable`: the callsign signing key is not held.  See key lookup logs
  and `node-callsignPubKeys/`; wait for the client to republish the key or for
  a successful `keyResp_v1`.  A key arrival wakes the waiting match hash.
- `invalid`: the pair failed validation; the ledger `reason` names it.
- `stale`: an existing QSL already has a higher revision.

**QSL record is stored but peers did not receive it.**  Look for
`QslPublisher: ...` log lines and check the record's `local` and `published`
fields.

- No established node peer: the notice waits and publishes when a peer is
  established.  A failed send retries about once per second.
- `cannot build qsl_v1`: the local attestation is missing/invalid, or the
  node's own notice exceeds `node.maxQslSignatures`.
- If `published` is true, the handoff succeeded; peers may still have dropped a
  reframed duplicate by signature tuple.

**Client subscription returns no QSLs or misses old ones.**  Check the client
log for `subscribeReq_v1 sent ... after=`, `queued ... catch-up frame(s)` and
`client: qsl_v1 ...`, and inspect `client/qsls/qsl-cursors`.

- Check the subscription patterns (`client.subscribe` or `--subscribe`).
- Check the saved cursor for that node id and `client.qslCursorSkewSec`.
- Use `dqvn-client subscribe --since 0` for a full resync.
- Confirm the node has the record in `node.qslsDir` and its stored `updatedAt`
  is at least the requested `after`.
- Frames missing a positive payload `updatedAt` are dropped by the client and
  do not advance the cursor; check the client log for the rejection reason.

**The client fails with `cannot read QSL cursor`.**  The
`<client.qslsDir>/qsl-cursors` file is corrupt or unreadable.  With no client
command running, move the file aside (or edit out the bad node entry) to start
that node from `after=0`, or use `--since`; the next subscription rewrites it.

**`skipping signature ... unknown node key` or an invalid QSL signature.**
Look for `QslReceiver: ... skipping signature ...` and `key query` lines.

- Missing node key: the message is queued and a `keyReq_v1` is sent; the valid
  subset is still stored.  Check connectivity and `peer-cache.json` /
  `client-info.json`.
- Invalid signature or id/fingerprint mismatch: skipped permanently for that
  signer and never stored as pending.
- A changed node key is a new node id; signatures under the old identity do not
  verify for the new one.

**`keyReq_v1 ... timed out with no response` or the pending queue never
drains.**  Look for `key query` and `pending message queue` log lines and check
the `pendingMessageMax` / `pendingMessageTimeoutSec` settings.

- No route or connection to the destination, destination lacks the key, an
  error answer, or unavailable key.  M6 has no alternate-route retry; check
  `ERR_ROUTE_UNAVAIL` / `ERR_KEY_UNAVAILABLE` logs and peer connectivity.
- Pending entries are in memory only and are dropped on restart.  Raise the
  timeout only if links are slow, not to hide a broken route.

**An advisory appears on a QSL or the client reports resubmission needed.**
Inspect `qsl.advisories` in the record, the client `linked qsl_v1 ...` log and
the QSO record's `revisionNeeded` field.

- Equal-revision conflict: at least two differing entries exist at one side's
  highest revision.  The advisory names the callsign(s) and conflicted
  revision; the station must submit a higher revision.
- A higher revision produces a new QSL that supersedes the old link.  Unknown
  `reason` warnings are informational and the advisory is retained.

**Startup logs `repaired a torn tail`, `malformed line` or `invalid header`.**
The message names the ledger file path.

- Torn tail: normal crash repair.
- Malformed complete line: skipped, later lines kept.
- Invalid header: bucket read as empty and rewritten on next append; losing
  ledger entries only costs revalidation.
- Corrupt QSL record warnings: move the file aside while stopped (see
  section 9).

**`cannot initialize the QSL stores` at startup.**  The node could not
construct the QSL record store, ledger, receiver, delivery queue or publisher
for the configured `node.qslsDir` / `node.qslStateDir`; the log line names the
directory and the error.  Fix the path and permissions or set a valid directory
in `config.jsonc`; restart the node.

## 11. Manual end-to-end verification

The automated end-to-end suites in `node/tests/test_qsl_*_e2e.cpp` drive the
built `dqvn-node` and `dqvn-client` binaries over loopback TCP with throwaway
config homes.  They are the reference for a manual run:

```
make -j16
make -C node/tests TOPDIR="$PWD" TEST=QslEndToEndSuite test
make -C node/tests TOPDIR="$PWD" TEST=QslConflictEndToEndSuite test
make -C node/tests TOPDIR="$PWD" TEST=QslCatchupEndToEndSuite test
make -C node/tests TOPDIR="$PWD" TEST=QslCrashEndToEndSuite test
make -C node/tests TOPDIR="$PWD" TEST=QslImportEndToEndSuite test
```

To reproduce a same-band match by hand, give each node and client its own
throwaway config home (`DQVN_CONFIG_HOME=$(mktemp -d)`) and write a
`config.jsonc` with the detuned `test` network profile used by
`node/tests/test_qsl_e2e_common.cpp` (`fast_network_params()`): five-minute
buckets, three buckets per submission, and the same Argon2id profile on both
sides.  Start node A with:

```
dqvn-node --config <home>/config.jsonc --foreground --logstderr \
    --no-discovery --listenPort <port>
```

Point client 1's `dqvn/peer-cache.json` at that port:

```
{"test": [{"address": "127.0.0.1", "port": <port>}]}
```

Then submit one side:

```
dqvn-client submission --config <client1>/config.jsonc --no-discovery \
    --mycall K1ABC --theircall W2DEF --utctime 2026-04-10T12:01:00Z \
    --band 80m --mode SSB --awards '{"usState":"CT"}' --ack-timeout 1
```

Submit the opposite side from client 2's home with `--mycall W2DEF --theircall
K1ABC --awards '{"usState":"NY"}'`.  After the ack, `node.qslsDir` holds one
record with the node signature and `node.qslStateDir` holds a ledger result with
`"outcome":"qsl"`.  A third client home with `client.subscribe` set to
`["K1ABC"]` and a seeded local QSO receives the QSL with `dqvn-client subscribe
--config <client3>/config.jsonc --no-discovery` and links it to its local QSO.
To repeat with two nodes, point node B's peer cache at node A, start it with a
second port, and expect each node to store its own signature plus the peer's.
