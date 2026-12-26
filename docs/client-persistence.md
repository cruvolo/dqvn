# Client Persistence: Local Submission and QSL Records

File: client-persistence.md
Author: Chris Ruvolo K2CR
License: LGPLv3 only (intended for lib/ integration)
Status: IP1-IP8 implemented (M5 QSO records and M6 QSL store, ingestion and linking);
IP9 documentation updated for the shared QSL store, advisories/revisions, per-link
supersession and per-node payload-`updatedAt` cursors.

## 1. Scope and invariants

This document specifies the client's local record of its QSO submissions (DQ11) and the
client's record of received QSL notices, and the operations performed on them. It is the
per-record JSON file storage option, with a possible future migration to SQLite.

### 1.1 Terminology

The protocol uses several distinct identifiers and cryptographic keys; this document uses
the following names consistently:

- **client ID**: the `C_...` identifier a client process uses as its own `src` in message
  headers, configured as `client.id`. It identifies the client connection, not a QSO, and is
  not a storage key or QSO identifier.
- **node ID**: the `N_...` identifier of a node, carried in message `src`/`dest`, ack and
  error headers, and QSL `signedBy[].id`. The record fields `nodeId` and `sourceNodeId` hold
  node IDs.
- **callsign signing key**: the per-callsign Ed25519 key stored in `CallsignKeyStore`, used
  to sign a QSO submission's plaintext award payload (the callsign-level `signature` field
  of `qsoSubmission_v1`). Its public half is the **callsign signing public key**, carried in
  `callsignSigningKey_v1`. The **callsign signing key fingerprint** is its wire fingerprint
  (`KeyPair::fingerprint_wire()`); the wire payload field `publicKeyFingerprint` in
  `callsignSigningKey_v1` and `qsoSubmission_v1` carries this fingerprint.
- **node public key**: a node's protocol signing keypair public half. Its **node public key fingerprint** is the
  wire field `publicKeyFingerprint` in QSL `signedBy[]` entries (and node hello/discovery
  messages), not a callsign signing key fingerprint.
- **QSO identifier fields**: the normalized network, my/their callsigns, bands, modes,
  satellite, and exact contact timestamp that name one local QSO record. The **QSO record
  ID** (`qsoRecordId`) is the lowercase hex SHA-256 of these fields in canonical form
  (section 3); it is a content-derived record identifier and file name, not a key
  fingerprint.
- **QSL record ID** (`qslRecordId`): the lowercase hex rendering of the 32-byte SHA-256 of
  `"dqvn-qsl-v1|"` plus the canonical `qsl` object (section 5), a content-derived record
  identifier and file name, not a key fingerprint.  The wire `qsl_v1.id` is the URL-safe
  base64 rendering of the same 32-byte value.
- **matchHash**: the Argon2id network match hash carried by `qsoSubmission_v1`; distinct
  from every identifier and fingerprint above.
- The words **fingerprint** and **public key** are always qualified as belonging to either a
  callsign signing key or a node key; **ID** names client, node, QSO record, and QSL record
  identifiers.

### 1.2 Privacy and separation invariants

The submission record needs the QSO details (including exposed callsigns) and the callsign
signing key fingerprint in the same place: DQ11 requires both, and it is private local state.
The QSL record, however, is public-after-match data (callsigns and awards are exposed once a
QSL exists). To avoid a stored record that directly ties a callsign signing key fingerprint
to exposed callsigns (which would aid enumeration attacks), the two are stored in separate
stores with a one-way link only:

- A QSL record contains no callsign signing key fingerprint, no node public key fingerprint
  outside its `signedBy` entries, no `matchHash`, no QSO record ID, no local QSO timestamp,
  no client ID, and no path or reference to a submission record.
- The submission record does not embed QSL content. It may hold one-way references to QSL
  record IDs in `qslRefs` (section 5.1); those references point from the private submission
  record to the QSL store and never the reverse.
- The QSL store is never written with any submission reference. Linking writes only the
  submission record's `qslRefs` (section 5.1).
- Association between a QSL and local QSOs is computed from the fields the QSL exposes.
  It is best-effort and can be ambiguous (multiple QSOs between the same pair on the same
  date/band/mode when only `qsoDateUtc`, `band`, `mode` and callsigns are present). That
  ambiguity is an accepted consequence of the secrecy constraints; the link records it with
  an `ambiguous` flag rather than guessing which QSO the QSL belongs to.

The local record is advisory only: the node's `Duplicate`, `Refreshed` and `Revision_needed`
NACKs remain the correctness backstop (DQ2/DQ11). A lost or stale local record costs wasted
frames, never a bad match.

## 2. Directories and nibble sharding

Two store roots, owner-only (directories 0700 via `Platform::create_private_directory()`,
files 0600 via `Platform::write_file_atomic()`):

- `client.qsosDir`, default `%%CONFIGDIR%%/client/qsos`
- `client.qslsDir`, default `%%CONFIGDIR%%/client/qsls`

The `client/` level avoids colliding with the node's store, whose default is
`%%CONFIGDIR%%/submissions` (`node.submissionsDir`).

Both stores use the node's nibble-path convention: one hex nibble per path component, most
significant first. A 64-character lowercase hex digest `h` (a QSO record ID or a QSL record
ID) maps to:

```
<root>/<h[0]>/<h[1]>/<h[2]>/<h[3:64]>.json
```

For example `h = 8f3a91...` is `client/qsos/8/f/3/a91....json`. Three single-nibble directory
levels (fan-out 16, at most 4096 directories), and the remaining 61 nibbles as the file stem.
At 100,000 records the average leaf directory holds about 24 files. Lowercase hex is used
because base64 would collide on case-insensitive filesystems (macOS, Windows). Only `.json`
files are store data; non-record store state (`qsl-clock`, `qsl-cursors`) has no `.json`
suffix and is ignored by record scans; stale temp files are ignored and cleaned up.

## 3. QSO record ID and submission file path

The QSO record ID is computed cheaply, before any Argon2id work, from the normalized QSO:

```
qso_identifier = compact JSON array:
["dqvn-client-qso-v1", network, my_call, their_call,
 band, their_band, mode, their_mode, sat, qso_timestamp]

qsoRecordId = lowercase hex SHA-256(qso_identifier)
```

Fields are normalized by `Qso::normalize()`: callsigns uppercase A-Z/0-9/'-'/'/', bands and
modes canonical ADIF values, `their_band`/`their_mode` empty when equal to the local value,
`sat` uppercase alphanumeric (e.g. `AO91`). `qso_timestamp` is the exact contact UTC Unix
epoch seconds. `network` is included so test/dev/main records never alias.

The QSO identifier fields are oriented as submitted (`my_call` selects the callsign signing
key; `my_call` and `their_call` are not sorted). Revision, awards, callsign signing key
fingerprint, and QSL reference data are not part of the QSO record ID.

## 4. Submission record file contents

One JSON object per file:

```jsonc
{
  "recordVersion": 1,
  "qsoRecordId": "<64 hex chars>",            // matches the path; checked on load
  "network": "main",
  "qso": {                                     // normalized QSO identifier fields
    "myCall": "K1ABC",
    "theirCall": "W2DEF",
    "band": "20m",
    "theirBand": "",                           // canonical: empty means same as band
    "mode": "SSB",
    "theirMode": "",                           // canonical: empty means same as mode
    "sat": "",                                 // canonical: empty means no satellite
    "qsoTimestamp": 1796918000,                // exact contact UTC epoch seconds
    "utcDate": "2026-05-10"                    // derived convenience field
  },
  "createdAt": 1796918012,                     // client clock, epoch seconds
  "updatedAt": 1796918050,
  "buckets": [                                 // one per timestamp bucket, ascending
    {
      "bucketTimestamp": 1796917800,
      "matchHash": "<url-safe base64 32 bytes>"
    }
  ],
  "revisions": [                               // one per submitted revision, ascending
    {
      "revision": 0,
      "awards": { },                           // exact JSON object submitted
      "callsignSigningKeyFingerprint": "<fingerprint of the callsign signing key>",
      "submittedAt": 1796918012,               // first send attempt, client clock
      "lastSubmittedAt": 1796918050,
      "acceptedAt": null,                      // first holding answer, or null
      "frames": [                              // one per bucket
        {
          "bucketTimestamp": 1796917800,
          "matchHash": "<url-safe base64 32 bytes>",
          "payload": "<AES-GCM wire payload string>",
          "keypart": "<url-safe base64 32 bytes>",
          "signature": "<callsign signing key signature over plaintext award payload>",
          "msgId": "<latest frame msgId>",
          "issuedAt": 1796918013,              // signed frame header time
          "expiresAt": 1796918043,             // frame header expiry
          "sentAt": 1796918013,                // client clock of last write
          "attempts": 1,
          "acks": [                            // every ack received, any node
            {
              "msgId": "<ack msgId>",
              "nodeId": "N_abc123",            // node ID of the ack sender (header src)
              "state": "ACK",                  // ACK | NACK | unknown
              "status": "Success",             // Success | Refreshed | Duplicate | Revision_needed | unknown
              "highestRevision": null,         // omitted when absent
              "storedAt": 1796918015,          // node's clock, from the ack
              "receivedAt": 1796918016         // client clock
            }
          ],
          "errors": [                          // every error_v1 answering this frame
            {
              "msgId": "<error_v1 msgId>",
              "nodeId": "N_abc123",            // node ID of the error sender
              "errorNum": 305,
              "errorName": "ERR_STORE_PAUSED",
              "errorMsg": "<sanitized detail>",
              "receivedAt": 1796918017
            }
          ]
        }
      ]
    }
  ],
  "qslRefs": [                                 // one-way refs to QSL records, section 5.1
    {
      "qslRecordId": "<64 hex QSL record ID>",
      "recordedAt": 1796920005,                // client clock when the link was written
      "ambiguous": false,                      // true when several QSOs matched the QSL
      "superseded": false                      // true when a higher-revision linked QSL exists
    }
  ],
  "revisionNeeded": 1                          // optional; minimum revision requested by advisory
}
```

Field notes:

- `awards` is the exact object signed for that revision; needed to detect an awards change
  for a new revision (M10) and for display/statistics.
- `qso` contains normalized QSO identifier fields only; original operator spelling is not
  stored.
- `callsignSigningKeyFingerprint` names the callsign signing key that signed this revision.
  The wire payload field `publicKeyFingerprint` of `qsoSubmission_v1` is filled from this
  value when the submission payload is reconstructed; the callsign signing public key itself
  is not stored here (it lives in `CallsignKeyStore` and was published in
  `callsignSigningKey_v1`).
- `buckets` records the match hashes generated for the QSO (independent of revision, since
  awards are not in the match string). `keypart`, `payload`, and `signature` are per revision
  and stored on each frame so a pending frame can be re-framed after its 30-second `expiresAt`
  without re-running Argon2id: the node's entry id excludes header fields and ciphertext, so
  only a new header (`msgId`, `issuedAt`, `expiresAt`, nonce) is needed.
- `signature` is the callsign signing key's signature over the plaintext award payload (the
  callsign-level signature of `qsoSubmission_v1`), not the frame header signature (added by
  the client's configured signing keypair when the frame is built).
- Four time notions are distinct and all preserved: `qsoTimestamp` (contact),
  `submittedAt`/`sentAt` (client), `issuedAt` (signed sender time used by node eviction/time
  register), `storedAt` (node clock from the ack). `acceptedAt` is the first holding answer
  (ACK/Success, NACK/Duplicate, or NACK/Refreshed).
- `acks[].nodeId` and `errors[].nodeId` are node IDs (wire `src`), not client IDs or
  callsign signing key fingerprints.
- `qslRefs` is the only QSO-to-QSL link (section 5.1). It is a list of QSL record IDs with
  the time the link was recorded, an ambiguity flag and a per-link supersession flag; it
  contains no QSL content, no node public key fingerprint, and no reverse reference exists
  in the QSL record. Duplicate `qslRecordId` entries are not kept. An absent `superseded`
  field in an older record means false.
- `revisionNeeded` is present only when an active (non-superseded) linked QSL carries a
  known advisory whose `resubmit`/`revision` arrays name this QSO's `myCall`; its value is
  the minimum revision to submit (`advisory revision + 1`). It is cleared when a
  higher-revision QSL supersedes the advisory-bearing link.
- Holding/derived dispositions are not stored: held, revision-needed, pending, error are
  recomputed from `acks`/`errors`; unknown `state`/`status` is never treated as acceptance.
- A record is created with its revision/frame entries and payloads before the first frame is
  written, so a crash mid-run leaves a resumable pending record. `--dry-run` never writes the
  store.

## 5. QSL record file contents

QSL files have their own QSL record ID derived only from the QSL's public content, not from
any local QSO record or callsign signing key. Define:

```
qsl_content = ASCII string "dqvn-qsl-v1|" plus canonical qsl bytes
qsl_digest = SHA-256(qsl_content)                  // 32 bytes
qslRecordId = lowercase hex(qsl_digest)            // local files and qslRefs
qsl_v1.id = URL-safe base64(qsl_digest)            // wire form, no padding
```

The canonical `qsl` bytes are compact alphabetical UTF-8 JSON with no whitespace (nlohmann
key ordering and escaping).  A null, missing or empty `sat` is omitted; a present false
`crossBand` or `crossMode` is invalid; floating-point values in `awards` are invalid and must
be represented as strings.  Receivers accept non-canonical wire JSON for signature
verification and preserve the exact received `qsl` bytes the signatures cover; the id is
always computed from canonical bytes regardless of wire formatting.  A node signature covers
the exact `qsl` bytes as transmitted, with no prefix.  An advisory signature covers the
ASCII bytes `wire_qsl_id + "|" + canonical_advisory`, where the advisory canonical identity is
the compact canonical JSON of the advisory object (reason, resubmit, revision) excluding its
`signedBy` array.

Same qsl re-noticed with additional node signatures hashes to the same file and merges
`signedBy`; a QSL whose awards changed in a later revision has different content and
therefore a different QSL record ID.

One file per distinct QSL content:

```jsonc
{
  "recordVersion": 1,
  "qslRecordId": "<64 hex chars>",
  "qsl": {                                     // verbatim/canonical qsl object as received
    "qsoDateUtc": "2026-05-10",
    "call1": { "callsign": "K1ABC", "band": "20m", "mode": "SSB", "revision": 0, "awards": { } },
    "call2": { "callsign": "W2DEF", "band": "20m", "mode": "SSB", "revision": 0, "awards": { } }
  },
  "signedBy": [                                // merged, deduplicated
    {
      "nodeId": "N_abc123",                    // wire signedBy[].id
      "signature": "<node signature>",
      "nodePublicKeyFingerprint": "<node public key fingerprint>"
    }
  ],
  "pendingSignedBy": [ ... ],                  // legacy/readable only; receiver does not populate
  "advisories": [                              // retained forever; merged by advisory identity
    {
      "advisory": {
        "reason": "revision_conflict",
        "resubmit": [ "K1ABC" ],
        "revision": [ 0 ]                      // parallel to resubmit; matches qsl.call*.revision
      },
      "signedBy": [ ... ],                     // verified advisory signatures
      "pendingSignedBy": [ ... ]               // legacy/readable only
    }
  ],
  "notices": [                                 // each qsl_v1 delivery
    {
      "msgId": "<qsl_v1 msgId>",
      "sourceNodeId": "N_abc123",              // wire header src
      "issuedAt": 1796920000,
      "updatedAt": 1796918050,                 // payload updatedAt; required on client delivery
      "receivedAt": 1796920001
    }
  ],
  "firstSeenAt": 1796920001,                   // client clock when first stored
  "updatedAt": 1796920010                    // local store update time (monotonic clock)
}
```

The `qsl` object is preserved in the exact form the signatures cover; if the client's JSON
round-trip cannot guarantee byte-for-byte equality, keep the received serialization alongside the
parsed form.  Per-call `band`, `mode` and `revision` are required; optional `sat`, `crossBand` and
`crossMode` fields are carried as-is.  The wire `signedBy[].id` maps
to `nodeId`, and wire `signedBy[].publicKeyFingerprint` maps to `nodePublicKeyFingerprint`
(a node public key fingerprint, never a callsign signing key fingerprint).  The `local` and
`published` fields on a `signedBy` entry are node-only publication state and are omitted in
client records.  `notices[].updatedAt` is the payload's top-level `updatedAt` data timestamp
when the frame carried one (required and positive on client local-envelope frames; optional
for node-to-node frames and absent in older records); it is the cursor source, distinct from
the record's own local `updatedAt` update time.  The record's `updatedAt` is assigned from the
shared store-wide monotonic clock in `<client.qslsDir>/qsl-clock` (a JSON object
`{"lastAssignedUpdatedAt":<unix seconds>}`); every new record or new verified signature or
advisory advances it, while duplicate signatures, advisories and notices do not.  The file
contains no QSO record ID, no callsign signing key fingerprint, no `matchHash`, no local QSO
timestamp, and no reference back to a submission record.

Advisories are merged by their canonical `advisory` identity (`reason`, `resubmit`,
`revision`, excluding `signedBy`): identical advisories accumulate their verified
`signedBy` entries, differing advisories remain separate entries, and advisories are retained
forever.  An advisory's `resubmit` and `revision` arrays are parallel; each revision equals
the matching `qsl.call1` or `qsl.call2` revision.  An unknown advisory `reason` is kept and
logged without triggering resubmit action.

### 5.1 QSO-to-QSL references

The only tie between a QSO submission record and a QSL record is the `qslRefs` list in the
submission record (section 4):

- **QSO to QSL only.** A QSL record never stores or references a QSO record ID, a
  submission path, a callsign signing key fingerprint, or a `matchHash`. A QSL file can be
  copied, inspected or exported without revealing which local submission or signing key it
  matched.
- **Matching.** A QSL matches a local QSO record when the normalized unordered callsign
  pair, `qsoDateUtc`, each station's transmit `band` and `mode`, and the top-level `sat`
  agree, and the QSL side's `awards` object exactly equals the awards of any stored revision
  of that QSO record. The QSL side awards are `call1.awards` when the QSO's `myCall` is
  `call1.callsign`, otherwise `call2.awards`.
- **Recording a reference.** When a QSL notice is ingested, the client matches its exposed
  fields and awards against local submission records. If exactly one QSO record matches, the
  client adds `{qslRecordId, recordedAt, ambiguous: false, superseded: false}` to that
  record's `qslRefs`. If several QSO records match, it adds the reference with
  `ambiguous: true` to each candidate record, recording the ambiguity rather than guessing.
  If no QSO record matches, no link is written at that time.
- **Late QSOs.** When a new submission record is created (or reloaded by a linking pass),
  the client scans the QSL store read-only for QSLs whose exposed fields and awards match
  the QSO and adds the same `qslRefs` entries. Thus a QSL received before its QSO was
  submitted is still linked when the QSO appears.
- **Supersession.** Supersession is tracked on each QSO-to-QSL reference, not globally on
  the QSL record. A linked QSL is marked `superseded: true` when another linked QSL for the
  same contact has both per-side revisions at least as high and at least one strictly
  higher. Equal revisions never supersede; two conflict-selection QSLs at equal revisions
  remain provisional. If a new QSL matches two QSOs both links are superseded as applicable;
  if it matches only one, the other QSO keeps its old, non-superseded link. Older QSL
  records remain stored.
- **Resubmit state.** If an active linked QSL has a known advisory whose parallel
  `resubmit`/`revision` arrays name the QSO's `myCall`, the QSO record's `revisionNeeded` is
  set to that advisory revision plus one (the highest such value across active links).
  Unknown advisory reasons do nothing. When a higher-revision QSL supersedes the
  advisory-bearing link, `revisionNeeded` is recomputed and cleared. Choosing and submitting
  the corrected revision is M10 work.
- **Idempotence.** References are deduplicated by `qslRecordId`. Re-running the linking pass
  updates an existing entry's `ambiguous` and `superseded` flags to their current values and
  never creates a second entry or a reverse reference; it makes no write when nothing
  changed.
- **Writes.** Linking reads the QSL store but writes only submission records. The QSL store
  is never modified by linking, so its files stay free of submission data.
- **Future ADIF export.** Export reads a QSO record, follows its `qslRefs` by `qslRecordId`
  into the QSL store, and maps QSL fields (date, awards, `signedBy` node signatures) into
  ADIF confirmation fields. An unambiguous reference is a confirmed QSL for that QSO. An
  ambiguous reference is reported as ambiguous and either excluded by the exporter or
  marked for operator resolution; the lack of a finer match is the accepted secrecy cost.

### 5.2 Per-node catch-up cursors

The client keeps its QSL catch-up cursors in `<client.qslsDir>/qsl-cursors`, a JSON object
`{"format":"dqvn-qsl-cursors","version":1,"nodes":{"N_...":<positive unix seconds>}}`.
The file has no `.json` suffix so the QSL record scan ignores it; it is written atomically and
owner-only.  Each node's cursor is the greatest payload `updatedAt` among frames the client has
processed and stored from that node, never header `issuedAt` and never moving backward.  A
client local-envelope frame without a positive payload `updatedAt`, or with no verified
top-level QSL signature, is rejected and not stored, so it does not advance the cursor.  An
accepted frame that is an idempotent duplicate still advances the cursor when its payload
`updatedAt` is greater, because it was verified even though the record did not change.  The
`subscribe` command sends `after = max(0, cursor - client.qslCursorSkewSec)` for a known node;
an unseen node starts with `after = 0`, and `--since` supplies an explicit lower bound instead.
An interrupted catch-up therefore resumes from its last processed frame, with inclusive overlap
covering the boundary and duplicate frames deduplicated by the QSL store.  A corrupt cursor file
fails cursor lookup; moving it aside while the client is stopped starts the node again at
`after = 0`.

## 6. Expected operations

Submission store, addressed through a library class (not raw JSON manipulation by callers):

- `qso_record_id(qso, network)` -- normalize, validate, build the canonical QSO identifier
  array, hash with SHA-256, and return the QSO record ID and path. Must not run Argon2id.
- `load(qsoRecordId)` / `exists(qsoRecordId)` -- open one file; verify `qsoRecordId` and the
  stored QSO identifier fields match the requested QSO; missing means no record; a corrupt
  file, wrong version, or mismatch is reported as an error naming the path, never silently
  replaced.
- `create(record)` -- insert a new record atomically; refuse to clobber an existing file.
- `update(qsoRecordId, mutation)` -- read-modify-write one record atomically (framing
  updates, ACK/error appends, revision acceptance timestamps, `qslRefs` updates). Mutations
  are serialized by an advisory store lock (`<root>/writer.lock`, like the node store) so
  concurrent client commands cannot lose an update; readers need no lock because files are
  replaced atomically.
- `list()` / `scan(callback)` -- walk the nibble tree and load every record. Used for
  statistics, history/status display, linking QSLs, and locating pending or refresh-candidate
  records. Corrupt files are reported, not skipped silently.
- `remove(qsoRecordId)` -- maintenance deletion (not exposed in M5; defined so future
  retention/cleanup has one path).
- `upsert_qsl_ref(qsoRecordId, qslRecordId, ambiguous, recordedAt)` / `remove_qsl_ref(...)` --
  maintain the one-way `qslRefs` list under the record lock; dedupe by `qslRecordId`.
- Higher-level helpers built from these: `should_skip(qso, network, awards,
  callsignSigningKeyFingerprint)` (lookup, canonical awards compare, all buckets held and not
  needing refresh -- returns before hashing); `begin_submission(...)`;
  `record_frame_sent(...)`; `record_ack(...)`; `record_error(...)`; `add_revision(...)` (M10);
  `find_pending()`; `find_refresh_candidates(now, retention)` using the last accepted
  `issuedAt`.

QSL store:

- `qsl_record_id(qsl)` -- canonicalize and hash; return the QSL record ID and path.
- `upsert_notice(payload, msgMeta)` -- load or create by `qslRecordId`, merge verified
  `signedBy` entries deduplicated by `(nodeId, signature, nodePublicKeyFingerprint)`, merge
  advisories by canonical advisory identity (merging identical `signedBy` entries, keeping
  differing advisories separate and retaining them forever), append the notice metadata
  (`msgId`, `sourceNodeId`, `issuedAt`, optional payload `updatedAt`, `receivedAt`), preserve
  the exact `qsl` serialization (raw text kept if parse/dump is not byte-identical), assign
  `firstSeenAt`/`updatedAt` through the monotonic store clock (advancing on a new record or
  new verified signature/advisory, not on duplicates), and write atomically.
- `add_signature` / `add_advisory_signature` / `resolve_pending_signature` /
  `resolve_pending_advisory_signature` -- merge a verified or legacy pending signature and
  advance `updatedAt` for new verified signatures; pending fields are readable but the
  receiver no longer populates them.
- `load(qslRecordId)` / `exists(qslRecordId)` / `list()` / `scan(callback)`.
- `remove(qslRecordId)` -- maintenance.
- `match_qsos_in_memory(qsl, candidate QSO identifier fields)` -- pure function filtering
  submitted QSO identifier fields by the QSL's exposed fields (unordered callsign pair,
  `qsoDateUtc`, each side's `band` and `mode`, the top-level `sat`, and optional exact
  awards); returns zero, one, or multiple candidate QSO records plus whether the result is
  ambiguous. It writes nothing and the caller records any reference only in the submission
  record's `qslRefs`.

Cross-store rules: no write operation touches both stores; the QSL store never receives a
callsign signing key fingerprint, `matchHash`, QSO record ID, or submission reference;
linking reads the QSL store and writes only submission records; statistics and matching join
the two stores in memory and only for display or link computation.

Store behavior to test: normalization variants (`LSB`/`SSB`, `AO-91`/`AO 91`, callsign case)
resolve to one QSO record ID and path; different network or timestamp resolves to another;
atomic replacement leaves either old or new complete JSON; a corrupt file and a QSO record ID
mismatch are reported; concurrent updates under the lock do not lose ACKs or references; QSL
merge accumulates all `signedBy`/notices; QSL files contain none of the submission key,
fingerprint, or record ID fields; `qslRefs` survive round-trip and remain one-way.

## 7. Possible future migration to SQLite

The JSON design is not tied to a query model: if logs grow or statistics/award queries become
central, a one-time migration can move both stores into SQLite without changing the semantic
fields. SQLite's dependency, versioning, crash-model and Windows-build costs remain the
reasons to defer it (see `docs/hash-storage.md` 20.4), not the data model.

To preserve the separation invariant, use two separate database files, still 0600 inside a
0700 directory, rather than joining the two stores in one database:

`client-submissions.sqlite3` (schema sketch):

```sql
CREATE TABLE qsos (
    qso_record_id TEXT PRIMARY KEY,      -- 64 hex
    network TEXT NOT NULL,
    my_call TEXT NOT NULL, their_call TEXT NOT NULL,
    band TEXT NOT NULL, their_band TEXT NOT NULL,
    mode TEXT NOT NULL, their_mode TEXT NOT NULL,
    sat TEXT NOT NULL,
    qso_timestamp INTEGER NOT NULL,
    utc_date TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE buckets (
    qso_record_id TEXT NOT NULL REFERENCES qsos(qso_record_id) ON DELETE CASCADE,
    bucket_timestamp INTEGER NOT NULL,
    match_hash TEXT NOT NULL,
    PRIMARY KEY (qso_record_id, bucket_timestamp)
);
CREATE TABLE revisions (
    id INTEGER PRIMARY KEY,
    qso_record_id TEXT NOT NULL REFERENCES qsos(qso_record_id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    awards_json TEXT NOT NULL,
    callsign_signing_key_fingerprint TEXT NOT NULL,
    submitted_at INTEGER NOT NULL,
    last_submitted_at INTEGER NOT NULL,
    accepted_at INTEGER,
    UNIQUE (qso_record_id, revision)
);
CREATE TABLE frames (
    id INTEGER PRIMARY KEY,
    revision_id INTEGER NOT NULL REFERENCES revisions(id) ON DELETE CASCADE,
    bucket_timestamp INTEGER NOT NULL,
    match_hash TEXT NOT NULL,
    payload TEXT NOT NULL,
    keypart TEXT NOT NULL,
    signature TEXT NOT NULL,
    msg_id TEXT, issued_at INTEGER, expires_at INTEGER,
    sent_at INTEGER, attempts INTEGER NOT NULL DEFAULT 0,
    UNIQUE (revision_id, bucket_timestamp)
);
CREATE TABLE acks (
    id INTEGER PRIMARY KEY,
    frame_id INTEGER NOT NULL REFERENCES frames(id) ON DELETE CASCADE,
    msg_id TEXT, node_id TEXT NOT NULL,
    state TEXT NOT NULL, status TEXT NOT NULL,
    highest_revision INTEGER,
    stored_at INTEGER, received_at INTEGER NOT NULL
);
CREATE TABLE errors (
    id INTEGER PRIMARY KEY,
    frame_id INTEGER NOT NULL REFERENCES frames(id) ON DELETE CASCADE,
    msg_id TEXT, node_id TEXT NOT NULL,
    error_num INTEGER NOT NULL, error_name TEXT NOT NULL,
    error_msg TEXT NOT NULL, received_at INTEGER NOT NULL
);
CREATE TABLE qsl_refs (
    qso_record_id TEXT NOT NULL REFERENCES qsos(qso_record_id) ON DELETE CASCADE,
    qsl_record_id TEXT NOT NULL,         -- one-way ref to client-qsls.sqlite3; no cross-DB FK
    recorded_at INTEGER NOT NULL,
    ambiguous INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (qso_record_id, qsl_record_id)
);
CREATE INDEX idx_qsos_scan ON qsos(network, qso_timestamp);
CREATE INDEX idx_acks_frame ON acks(frame_id);
CREATE INDEX idx_errors_frame ON errors(frame_id);
```

`client-qsls.sqlite3` (separate file; no callsign signing key fingerprints, match hashes,
QSO record IDs, foreign keys or columns that reference submissions):

```sql
CREATE TABLE qsls (
    qsl_record_id TEXT PRIMARY KEY,
    qsl_json TEXT NOT NULL,
    first_received_at INTEGER NOT NULL,
    last_received_at INTEGER NOT NULL
);
CREATE TABLE signed_by (
    qsl_record_id TEXT NOT NULL REFERENCES qsls(qsl_record_id) ON DELETE CASCADE,
    node_id TEXT NOT NULL,
    signature TEXT NOT NULL,
    node_public_key_fingerprint TEXT NOT NULL,
    PRIMARY KEY (qsl_record_id, node_id, signature, node_public_key_fingerprint)
);
CREATE TABLE qsl_notices (
    id INTEGER PRIMARY KEY,
    qsl_record_id TEXT NOT NULL REFERENCES qsls(qsl_record_id) ON DELETE CASCADE,
    msg_id TEXT, source_node_id TEXT NOT NULL,
    issued_at INTEGER NOT NULL, received_at INTEGER NOT NULL
);
```

`awards_json` and `qsl_json` hold the original JSON text; remaining semantic fields map
one-to-one. Indexes on `qsos` and `frames` make skip lookups and per-frame updates O(log n)
instead of a file open/rename; `GROUP BY` queries replace scans for statistics. `qsl_refs`
lives only in the submission database and has no reverse counterpart in the QSL database.

Migration procedure (when/if adopted):

1. Stop client commands (or take the store lock).
2. Create the two new databases in a temp directory; set `PRAGMA user_version = 1` and enable
   foreign keys; insert every JSON record in one transaction per database, validating
   `recordVersion` and the QSO record ID / QSL record ID values.
3. Verify row counts and canonical equality against the JSON files (e.g. re-serialize a sample
   and compare; compare every record's parsed JSON).
4. Atomically move the databases into place; rename the old JSON roots to a backup suffix
   rather than deleting them.
5. On failure or rollback, remove the new DB files and restore the JSON roots; the JSON files
   were untouched until step 4.
6. Subsequent schema changes use `PRAGMA user_version` migrations; optional export back to
   the JSON directory layout can remain for inspection or backup.

## 8. Implementation plan

The work is staged so each phase leaves the tree building and the existing suites passing.
Scope is the DQ11 local submission record, QSL persistence and one-way QSO-to-QSL references
as used by the M5 `submission` command and the client's inbound `qsl_v1` handler. The
new-revision producer and automatic refresh remain M10 / M8-M14 work; this plan provides the
data and operations they build on.

| Id  | Task | Issue | Files (new unless marked) | Depends |
|-----|------|-------|---------------------------|---------|
| IP1 | Config keys for the two stores | #73 | `lib/include/Config.h`, `lib/src/config/` | - |
| IP2 | Shared record-file helpers | #74 | `lib/src/ClientRecordFile.h/.cpp` | IP1 |
| IP3 | Submission record model and codec | #75 | `QsoRecordStore.h`, `.cpp` | IP2 |
| IP4 | Submission store operations | #76 | `lib/src/QsoRecordStore.cpp` | IP3 |
| IP5 | QSL record model and store | #77 | `QslRecordStore.h`, `.cpp` | IP2 |
| IP6 | Client `submission` integration | #78 | `client/src/dqvn-client.cpp` | IP1, IP4 |
| IP7 | Client QSL ingestion | #79 | `client/src/dqvn-client.cpp` | IP1, IP5 |
| IP8 | One-way QSO-to-QSL refs and linking | #80 | `QslRecordStore.h`, client | IP4, IP5, IP6, IP7 |
| IP9 | Documentation and verification | #81 | `docs/`, tests | IP1-IP8 |

Status 2026-12-25: IP1-IP8 and client catch-up (T60, gh issue #100) are
implemented.  The QSO and QSL models and stores are `QsoRecord` /
`QsoRecordStore` in `lib/include/QsoRecordStore.h` and `QslRecord` /
`QslRecordStore` in `lib/include/QslRecordStore.h`; linking is `QslLinker` in
`lib/include/QslLinker.h`; per-node cursors are `QslCursorStore` in
`lib/include/QslCursorStore.h`.  The client links after storing a QSL and
after creating a new submission record, provides the `subscribe` command with
`--since`, and supports `--force-send` and `--debug` record diagnostics.

### IP1: Configuration

Add `client.qsosDir` (default `%%CONFIGDIR%%/client/qsos`) and
`client.qslsDir` (default `%%CONFIGDIR%%/client/qsls`) to `config-default.jsonc`, with
getters/setters in `Config` following the `client.callsignKeyDir` pattern and
`%%CONFIGDIR%%` expansion. Validate as non-empty strings; reject unusable values the way
the key directory is checked. The defaults keep client records out of the node's
`%%CONFIGDIR%%/submissions` store. Config tests cover defaults, overrides, and bad values.

### IP2: Shared record-file helpers

A small internal helper used by both stores, not part of the public API:

- Nibble path construction from a 64-char lowercase hex QSO record ID or QSL record ID:
  `<root>/<d[0]>/<d[1]>/<d[2]>/<d[3:64]>.json`, with every created directory made
  owner-only (`Platform::create_private_directory()`) and every file written owner-only
  (`Platform::write_file_atomic()`). Validate that the digest is exactly 64 hex digits.
- Deterministic compact JSON serialization helpers and strict JSON field readers that throw
  `std::runtime_error` naming the file path on malformed input.
- File scanning (`std::filesystem::directory_iterator` only; skip non-`.json` and temp files),
  bounded file read, and removal (`std::filesystem::remove`).
- Store mutation lock: `<root>/writer.lock` opened through `Platform::open_for_append()` and
  locked with `PlatformFile::lock()` for the duration of a read-modify-write or create,
  released on scope exit. Readers take no lock because file replacement is atomic.

No new `Platform` methods and no `#ifdef`s outside `Platform`; SHA-256 comes from
`dqvn::crypto::Sha256` (whose libcrypto errors are already checked) and is used only for the
cheap QSO/QSL record IDs, never Argon2id.

### IP3: Submission record model and codec

Public data types in `QsoRecordStore.h` mirroring section 4:

- `QsoIdentifier` (network and normalized QSO fields, `qsoTimestamp`, `utcDate`)
- `QslRef` (`qslRecordId`, `recordedAt`, `ambiguous`, `superseded`)
- `SubmissionBucket` (`bucketTimestamp`, `matchHash`)
- `SubmissionAck` (all ACK/NACK fields with `nodeId` and optional `highestRevision`),
  `SubmissionError` (with `nodeId`)
- `SubmissionFrame` (bucket timestamp, match hash, `payload`/`keypart`/`signature`, framing
  metadata, ACK/error lists; no key fingerprint)
- `SubmissionRevision` (revision, awards, `callsignSigningKeyFingerprint`, submission
  timestamps, frames)
- `SubmissionRecord` (`recordVersion`, `qsoRecordId`, `QsoIdentifier`, created/updated,
  buckets, revisions, `qslRefs`, optional `revisionNeeded`)

Functions and behavior:

- `qso_record_id(const Qso& normalized_qso, const std::string& network)` builds the canonical
  domain-tagged JSON array of section 3, hashes it with SHA-256, and returns the lowercase hex
  QSO record ID. Callers normalize and validate the QSO first (`Qso::normalize()`/
  `validate()`); stored QSO identifier fields are canonical only.
- `to_json()`/`from_json()` with strict validation: `recordVersion == 1`, required fields and
  types, array ordering, valid `qsoRecordId`, `awards` object, known bucket/frame pairing,
  valid `qslRefs` entries (64-hex QSL record IDs, no duplicates). Unknown ACK
  `state`/`status` tokens are preserved as strings (never rejected, never treated as held).
  Optional fields such as `highestRevision` are omitted when absent; `acceptedAt` is null
  until set.
- Derived predicates only (nothing derived is persisted): `bucket_held(frame)` (ACK/Success,
  NACK/Duplicate, NACK/Refreshed), `bucket_revision_needed(frame)`,
  `bucket_pending(frame)`, `revision_held(revision)`, and the next required revision from any
  `Revision_needed` NACK.

### IP4: Submission store operations

`QsoRecordStore(const std::string& dir)` folded into `libdqvn.so` (add the sources to
`lib/src/Makefile`) provides the section 6 operations: `qso_record_id`/`path_for`, `exists`,
`load`, `create`, `update`, `scan`, `remove`, `upsert_qsl_ref`, `remove_qsl_ref`, and the
higher-level helpers:

- `create`/`update` hold the store lock, create nibble directories owner-only on demand, and
  replace the record atomically. `create` refuses an existing file; `update` reloads under the
  lock, applies the mutation, and rewrites. A store read on a missing root returns "no record"
  and does not create directories.
- `load` verifies `qsoRecordId` and that stored QSO identifier fields match the requested QSO;
  a corrupt file, wrong version, or mismatch throws with the path. No operation silently
  overwrites an unreadable record.
- `scan` invokes a callback per record and surfaces corrupt paths separately so callers can
  report them; order is unspecified.
- `should_skip(qso, network, awards, callsign_signing_key_fingerprint)` implements the
  pre-hash decision:
  - no record: not skipped; caller hashes and creates the pending record.
  - latest revision has equal awards (compact JSON equality), same callsign signing key
    fingerprint, and every bucket held: skip without hashing or contacting a node.
  - equal awards but some buckets pending or not held: resume; pending frames reuse the stored
    `payload`/`keypart`/`signature` (no re-hash) and the revision's
    `callsignSigningKeyFingerprint` with a freshly framed header (`msgId`, `issuedAt`,
    `expiresAt`, nonce), and held buckets are not resent.
  - any `Revision_needed` NACK: return "new revision required" with the minimum revision
    `highestRevision + 1`; do not resubmit the same revision.
  - awards differ from a submitted revision: return "new revision required"; M5 has no
    producer, so the command reports it rather than submitting different awards under the same
    revision.
  - callsign signing key fingerprint differs from the record's: return a callsign signing key mismatch error
    rather than submitting under a different callsign signing key.
  - different `network` is a different QSO record ID and never reaches this record.
- `record_frame_framed`, `record_frame_sent`, `record_ack`, `record_error`,
  `add_revision` (revision 0 in M5; API tested for M10), `find_pending`, and
  `find_refresh_candidates(now, retention)` using the last accepted frame's `issuedAt` (the
  signed time the node's eviction uses; `storedAt` is advisory and not used for age). The
  refresh query is implemented and tested, but no M5 command acts on it.
- `upsert_qsl_ref`/`remove_qsl_ref` maintain the one-way `qslRefs` list under the record lock,
  deduplicating by `qslRecordId` and updating the `ambiguous` flag when the candidate set
  changes.
- A submission record is written before the first frame is sent so a crash leaves a resumable
  pending record. `--dry-run` never calls the store.

### IP5: QSL record model and store

`QslRecordStore` in `lib/include/QslRecordStore.h` and `lib/src/QslRecordStore.cpp` (folded
into `libdqvn.so`) implements section 5:

- `qsl_record_id(qsl_json)`: parse and canonicalize the `qsl` object (compact alphabetical
  UTF-8 JSON; omit null/missing/empty `sat`; reject present false cross flags and float awards),
  compute the domain-tagged SHA-256, return the lowercase hex QSL record ID and nibble path
  under `qslsDir`; the wire URL-safe base64 `qsl_v1.id` is the same 32-byte digest.
- Public types `QslRecord` (including `firstSeenAt`, `updatedAt` and `advisories`),
  `QslSignedByEntry {nodeId, signature, nodePublicKeyFingerprint}` (with node-only
  `local`/`published` flags), `QslNotice {msgId, sourceNodeId, issuedAt, updatedAt,
  receivedAt}`, and `QslAdvisoryRecord`.
  `upsert_notice(payload, msgMeta)` loads or creates the file under the store lock, merges
  verified `signedBy` entries deduplicated by `(nodeId, signature,
  nodePublicKeyFingerprint)`, merges advisories by canonical advisory identity and retains
  them forever, appends notice metadata including the optional payload `updatedAt`, advances
  `updatedAt` through the persisted monotonic `<qslsDir>/qsl-clock` for a new record or new
  verified signature/advisory, preserves the exact `qsl` serialization (raw text kept if the
  parse/dump round-trip is not byte-identical), and writes atomically.  `add_signature`,
  `add_advisory_signature` and the pending-signature resolution helpers maintain the same
  merge rules; legacy pending fields remain readable but the receiver does not populate
  them.
- `load`, `exists`, `scan`, `remove`; malformed input throws with the path.
- The public API has no parameter or field for a callsign signing key fingerprint,
  `matchHash`, QSO record ID, or `qslRefs`; those types do not exist in this header. The
  matching helper `match_qsos_in_memory` is a pure function over QSL exposed fields and
  caller-supplied QSO identifier fields; it returns all candidate matches and whether the
  result is ambiguous, and never persists a link.

### IP6: Client `submission` command integration

In `client/src/dqvn-client.cpp`:

1. Keep the existing option parsing and callsign signing key selection. Construct
   `QsoRecordStore` from `cfg.client_qsos_dir()`.
2. Normalize and validate the QSO before the store lookup, compute the QSO record ID, and load
   the record. Run the `should_skip` decision before `Qso::create_submissions()` so a skipped
   QSO never pays Argon2id.
3. `--dry-run` keeps its current behavior (generate and print frames, contact no node, touch no
   store) and is checked before any record lookup or write.
4. Skip path: log a concise reason (already submitted/held) and exit success without dialing.
5. Precondition failures (new revision needed, callsign signing key mismatch, unreadable
   record, store write failure before sending) log a clear error and exit failure without
   sending.
6. Submit/resume path: build frames from fresh submissions or stored pending payloads, create
   or update the pending record before writing the first frame, then use the existing
   connection path and ack-wait machinery (`SubmissionRun`). The `callsignSigningKey_v1`
   message is still sent first on every run that sends frames. Update the record on each frame
   written and on each ACK/NACK/error response (node ID, state/status, `highestRevision`,
   `storedAt`, error fields, receive time). `acceptedAt` is set on the first holding answer.
   Keep the existing log lines and exit semantics for network outcome; a store update failure
   logs an error and makes the command return failure at the end (the submission itself still
   runs to the wait's conclusion).
7. After a new QSO record is created, invoke the IP8 linking scan so QSLs received before the
   QSO was submitted get their one-way references in `qslRefs`.
8. Record write ordering and error handling are explicit: if the pending record cannot be
   created before send, the command fails without sending. Frames are not sent twice in one
   run; a resumed run sends only frames whose stored state is not held.

### IP7: Client QSL ingestion

Replace the log-only `handle_qsl` body with: decode the `QslPayload` (already validated by the
connection), obtain the `QslRecordStore` from the configured `qslsDir`, and
`upsert_notice(payload, {msgId, sourceNodeId: src, issuedAt, updatedAt: payload.updatedAt,
receivedAt: now})`. A client local-envelope frame must carry a positive payload `updatedAt`
and verify at least one top-level QSL signature; otherwise it is rejected and not stored.
The handler passes only the payload and message metadata; it never passes the callsign
signing key, its fingerprint, a QSO record ID, or a submission record. After the QSL is
stored, invoke the IP8 linking step and advance the per-node cursor from the payload
`updatedAt`. Storage errors are logged as errors and do not tear down the connection.
`handle_qsl`'s log line remains. Multiple notices for the same `qsl` merge in the file; a
different `qsl` (awards changed in a later revision) creates a separate file and can add
another reference.

### IP8: One-way QSO-to-QSL references and linking

Implemented by `QslLinker` in `lib/include/QslLinker.h`, built on the two stores and driven
by the client:

- `link_qsl(qslRecordId, now)`: scans submission records (read-only use of their QSO
  identifier fields and revisions), matches with `qsl_matches_qso`, then updates only the
  matching submission records: `ambiguous=false` for a unique candidate, `ambiguous=true` on
  every candidate for multiple, no write for zero candidates.  It also sets per-link
  `superseded` flags and recomputes `revisionNeeded` from active advisory arrays.
- `link_qso(qsoRecordId, now)`: called after a new submission record is created; scans the
  QSL store read-only for matches and links all matching QSO records.
- `relink_all(now)`: maintenance/repair pass that adds missing links and refreshes
  `ambiguous`, `superseded` and `revisionNeeded`; idempotent and safe to rerun.  It writes
  only submission records.
- `qsls_for_qso(qsoRecord, QslRecordStore&)`: reads the submission record's `qslRefs`, loads
  each referenced QSL record by `qslRecordId`, and returns the QSL records plus flags for
  missing IDs, corrupt files and ambiguous links; the basis for future ADIF export.
- The QSL store API and files never receive a QSO record ID or reverse reference. A linking
  failure is logged and can be repaired by `relink_all`; the QSL itself is already stored.
- `QslCursorStore` in `lib/include/QslCursorStore.h` persists per-node cursors as described in
  section 5.2. `ClientKeyRuntime` advances the cursor for every accepted qsl_v1 frame after the
  frame's payload `updatedAt` is validated positive; `dqvn-client subscribe` (and
  `test-connection` when a subscription is configured) reads the cursor at connect time and uses
  `client.qslCursorSkewSec` (default 86400 seconds) for skew overlap.  The `subscribe` command
  consumes the response and every queued `qsl_v1` frame, closes after
  `client.catchupIdleTimeoutSec` of quiet (or peer disconnect), reports "no new QSLs" distinctly
  from connection/subscription failure, and reports any linked QSO records whose advisory state
  requests a higher revision.  `client.catchupTimeoutSec` bounds the wait for
  `subscribeResp_v1`.

### IP9: Documentation and verification

- After implementation, amend DQ11 in `docs/m5-decisions.md` to point at this file and record
  any decisions changed during implementation, and update the T30/T31 status text in
  `docs/plan-milestone-5.md`. Update the config default comments.
- Run `make incremental -j16` and `make test` during development; run `make clean && make -j16`
  then `make test` when the work is complete. Tests are added to the relevant makefiles
  (`lib/tests/Makefile`, `client/tests/Makefile`).
- Keep new library code free of platform conditionals; all filesystem behavior goes through
  `Platform` and the standard library. Verify the Linux build and tests locally; macOS and
  Windows runtime verification follows the existing CI path (T36).

## 9. Test plan

Tests follow the existing conventions: randomized temp directories via `dqvn_test::TempDir`
(or `mkstemps()`) and never the operator's configuration directory, no fixed ports, no
tautological assertions, each test source under 2000 lines, platform-neutral helpers from
`lib/tests/support`, and every test callable by name through the single-test command-line
parameter. macOS `size_t` comparisons cast explicitly where needed.

### 9.1 Library unit tests: `lib/tests/test_submission_record_store.cpp`

- **S1 -- QSO record ID normalization equivalence.** Callsign case/separators,
  `LSB`/`USB`/`SSB`, `75m`/`80m`, `AO-91`/`AO 91`, and an explicit `their_band == band`
  collapse to the same QSO record ID and path.
- **S2 -- QSO record ID separation.** Different network, one-second timestamp change, either
  callsign, band, mode, other band/mode, satellite, and swapped perspective each give a
  different QSO record ID.
- **S3 -- Known-answer QSO record ID vector.** A literal QSO/network produces the expected
  canonical JSON bytes, 64-hex QSO record ID, and `<n0>/<n1>/<n2>/<rest>.json` path (catches
  field-order/domain-tag/path changes).
- **S4 -- Stored QSO identifier validation.** A record whose `qsoRecordId` or stored QSO
  identifier fields do not match the requested QSO is rejected with the path; raw operator
  spelling is not stored.
- **S5 -- Full codec round trip.** Multiple revisions/frames, `callsignSigningKeyFingerprint`,
  ACK/Success, NACK Duplicate/Refreshed/Revision_needed with/without `highestRevision`,
  errors with `nodeId`, unknown state/status, nested awards, and `qslRefs` (unique and
  ambiguous) survive serialize/parse unchanged.
- **S6 -- Deterministic schema details.** `highestRevision` omitted when absent and present
  when set; timestamps are integers; awards object preserved verbatim; optional fields use
  the specified null/absent form; frames carry no key fingerprint field.
- **S7 -- Create and permissions.** `create` creates owner-only nibble directories and file
  (POSIX mode checks through test support; Windows compiles/runs), refuses to overwrite, and a
  read on a missing store creates nothing.
- **S8 -- Atomic update and corruption.** Update replaces the whole file; stale temp/non-json
  files are ignored; malformed JSON, unknown `recordVersion`, missing fields, and truncated
  files throw naming the path and leave the file untouched.
- **S9 -- Scan behavior.** A tree of at least 100 records spread over nibble shards is
  enumerated exactly once; corrupt files are reported separately, not skipped silently.
- **S10 -- Lock serialization.** Two store instances updating one record (ACK appends and
  `qslRefs` updates) under the writer lock lose neither update; a reader sees complete old or
  new JSON, never a torn file.
- **S11 -- Deletion.** `remove` deletes only the target record and its path; removing a
  missing record has the specified no-throw result; empty directories are not confused with
  records.
- **S12 -- Held/pending predicates.** ACK/Success, NACK/Duplicate and NACK/Refreshed count as
  held; Revision_needed is not held and exposes `highestRevision + 1`; errors and unknown
  state/status are not held; pending excludes answered frames.
- **S13 -- Skip and resume decisions.** Fresh QSO is not skipped; all-held same-awards record
  is skipped; one-pending record reports only pending buckets and reuses stored
  payload/keypart/signature/matchHash with fresh frame header; awards, callsign signing key
  fingerprint, and network differences take their error/separate-QSO-record paths;
  Revision_needed blocks same-revision resubmission.
- **S14 -- Revision and timestamp semantics.** `add_revision` 0 then 1 keeps separate awards
  and frames; `acceptedAt` set once on first holding answer; `lastSubmittedAt`/`attempts`
  advance; refresh candidates are ordered from the last accepted `issuedAt`, not `storedAt`,
  and expired pending frames are still resumable.
- **S15 -- Version rejection.** A `recordVersion` newer than supported is rejected rather
  than partially read or rewritten, keeping forward compatibility fail-closed.
- **S16 -- QSO-to-QSL reference storage.** `upsert_qsl_ref` deduplicates by `qslRecordId`,
  updates `ambiguous`, preserves other refs, and round-trips through JSON; `remove_qsl_ref`
  removes only the named ref; no QSL content, node public key fingerprint, or reverse field
  appears in the submission record.

### 9.2 Library unit tests: `lib/tests/test_qsl_record_store.cpp`

- **Q1 -- QSL record ID and path.** A literal QSL gives the expected canonical JSON, 64-hex
  QSL record ID, and nibble path; whitespace/key-order differences in the received object map
  to the same ID; changed awards map to another ID.
- **Q2 -- Upsert and merge.** Two notices of one QSL merge into one file, accumulate distinct
  `signedBy` entries keyed by `(nodeId, signature, nodePublicKeyFingerprint)`, deduplicate
  identical ones, and append both notices; two QSLs with different content are two files.
- **Q3 -- Raw preservation.** The stored `qsl` form retains the bytes needed for signature
  verification; malformed QSL or bad types are rejected with the path.
- **Q4 -- Privacy invariant.** Serialized QSL files and public API headers/signatures contain
  no callsign signing key fingerprint, no `matchHash`, no `qsoRecordId`, no `qsoTimestamp`,
  no client ID, and no `qslRefs`/submission path; node public key fingerprints appear only
  inside `signedBy` as `nodePublicKeyFingerprint`; local fields use `nodeId`/`sourceNodeId`.
- **Q5 -- Matching helper ambiguity.** Matching by unordered callsign pair/date/band/mode
  returns one candidate for a unique QSO, two candidates for two same-day/same-band/mode
  contacts, and zero when no field set matches; the helper writes nothing anywhere.
- **Q6 -- Corruption and permissions.** Corrupt QSL files throw with path on load/upsert, scan
  reports them, and files/directories are owner-only.
- **Q7 -- One-way linking.** With two matching QSO records, a QSL is referenced by both with
  `ambiguous=true` and a unique match gets `ambiguous=false`; the QSL file is byte-unchanged
  by linking and contains no QSO record ID; `relink_all` is idempotent; `qsls_for_qso` returns
  the referenced QSL records and flags missing/ambiguous IDs.

### 9.3 Config tests: `lib/tests/test_config.cpp` additions

- Defaults `client.qsosDir` and `client.qslsDir` expand to the `client/...` paths under
  the config directory and differ from the node's `node.submissionsDir`.
- Overrides parse and round-trip; empty or invalid values are rejected like other client
  directory settings.

### 9.4 Client black-box tests: `client/tests/test_client_persistence.cpp`

Added to `client/tests/Makefile`; uses the shared harness (`test_client_common.h`) and a fake
node that can answer ACK/NACK/error per frame. Split across files if the 2000-line limit
approaches.

- **C1 -- Submission creates record.** A real `submission` run against the fake node writes
  the file at the expected QSO record ID nibble path with normalized QSO identifier fields,
  buckets, revision 0 awards and `callsignSigningKeyFingerprint`, frame
  `payload`/`keypart`/`signature`/`msgId` matching the wire frames, ACK entries with node
  ID/state/status/`storedAt`, and owner-only permissions.
- **C2 -- Repeat submission skips before hashing.** A second identical run contacts no node
  (fake listener receives nothing), sends no frames, exits success, and leaves the record
  unchanged; a config whose hash profile would throw if hashing were attempted still
  succeeds, proving the skip occurred before Argon2id.
- **C3 -- Partial resume.** Fake node ACKs one of three buckets and ignores two. The next run
  sends the callsign signing key message and only the two pending submissions, with the same
  `payload`/`keypart`/`signature`/`matchHash` and new `msgId`/`issuedAt`/`expiresAt`; the
  already-held bucket is not resent; the store records the new acks and updated framing.
- **C4 -- ACK/NACK/error recording.** ACK, Duplicate, Refreshed, Revision_needed (with
  highestRevision), and `error_v1` (number/name/detail) each land in the record with the
  sender's node ID; an unknown state/status is recorded but not counted as held; logs
  preserve the existing per-node lines.
- **C5 -- Revisions, key, network.** Changed awards do not resubmit revision 0 and report
  new-revision-needed; changed callsign signing key reports key mismatch; the same QSO on a
  different network writes a separate QSO record ID record and is not skipped by the first
  network's ACK.
- **C6 -- Dry-run isolation.** `--dry-run` neither creates nor reads the store roots and
  modifies no existing record; its printed frames are unchanged from the current behavior.
- **C7 -- QSL ingestion and one-way reference.** A fake node delivers `qsl_v1`; the client
  writes the QSL file under `qslsDir` with exact qsl/signedBy/notices, adds a `qslRefs` entry
  to the matching QSO record (`ambiguous=false`), and with two matching QSO records adds
  `ambiguous=true` refs to both; the QSL file contains no callsign signing key fingerprint,
  matchHash, QSO record ID, or reverse reference. A second notice adds signatures/notices in
  the same file; a different-awards QSL creates another QSL record and can add another ref.
- **C8 -- Store failure handling.** A corrupt record file fails before any frame is sent with
  a message naming the path; an unwritable store aborts before send; a write failure during
  ACK handling logs an error and the command exits failure after the wait.
- **C9 -- Config paths.** With `DQVN_CONFIG_HOME`, defaults land in
  `dqvn/client/qsos` and `dqvn/client/qsls`; the node's `dqvn/submissions` is
  untouched; configured overrides are honored.
- **C10 -- QSL before QSO.** A QSL received before the QSO is submitted gets linked when the
  QSO record is later created; the same matching rules and ambiguity flag apply, and the QSL
  file is not modified.

### 9.5 Cross-platform and completion checks

- All library tests run on Linux, macOS and Windows via the existing CI path; permission
  assertions are split through `lib/tests/support` platform helpers, and nibble paths use only
  lowercase hex and short components so Windows path rules are exercised in CI.
- The client black-box tests use randomized ports and temp config homes so concurrent runs do
  not collide, and each test can be run alone by name.
- Additional non-CI coverage recommended during development: a generated 10,000-record scan to
  confirm nibble distribution and scan time remain practical; no timing assertion belongs in
  the default suite.
- Completion: `make clean && make -j16` then `make test` passes, the existing submission/key
  suites pass unchanged, and the record files written by the test runs are removed with their
  temp homes.
