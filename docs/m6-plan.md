# Milestone 6 Plan: Validation

Status: draft for review
Scope: Milestone 6 of `proposal.md` "Part 10: The Roadmap"

Background: `proposal.md` "Part 4", `protocol.md`, `docs/hash-storage.md`, and
`docs/client-persistence.md` (the client QSL model, IP5/IP7/IP8, is M6 work).

Numbering continues the milestone-plan series: design questions are `DQ20` onward and
implementation or test tasks are `T49` onward.

---

## 1. Purpose

M5 stores and moves opaque submissions without looking for a match.  M6 makes two stored
submissions with the same match hash into a validated QSL, publishes signed QSL notices,
stores them at nodes and clients, and lets a client catch up on what it missed while offline.

The two rules that shape this plan are:

1. A new QSL check runs after every write to the submission store.  It is not a periodic scan
   that might miss a newly paired record, and it covers sync and import writes as well as a
   submission received directly from a client.
2. Every node records beside its submission store which stored submission records produced
   each QSL it signs.  A QSL is not regenerated from the same inputs.  Two differing records at
   the same revision are a conflict: the node selects among valid pairs by the stored greatest
   `issuedAt`, publishes the QSL with a signed advisory naming the side that should resubmit,
   and replaces the QSL when a strictly higher revision arrives.

## 2. Definition of Done

1. When a write leaves two compatible submissions under one match hash, the node validates the
   pair, builds a QSL from their decrypted details, signs it with its node key, stores it, and
   broadcasts one `qsl_v1` notice.  The check runs after an insert, an update, a batch insert,
   a sync write, an import, and startup recovery of a write.
2. Pair validation decrypts both payloads with the recovered match key, verifies both AES-GCM
   tags and both callsign signatures, and checks that the two plaintexts describe opposite sides
   of the same QSO.  A same-band, cross-band, same-mode, cross-mode or satellite contact is
   represented in the QSL with each station's confirmed transmit band and mode and the
   satellite confirmation.  A pair that fails any check produces no QSL.
3. The node records, beside the submission store, that a particular pair of entry ids and
   revisions produced a particular QSL.  A later write involving the same records does no
   cryptographic work and produces no notice.  A fresh revision has its own QSL revision fields
   and produces a new QSL record, including when the other QSL content is unchanged.
4. Equal-revision conflicts select only among entries that form a valid pair with the other
   side, using the stored greatest `issuedAt` and then entry id as a deterministic tie-break.
   The QSL carries a separately signed advisory naming the conflicted callsign(s) to resubmit.
   A strictly higher revision produces a new QSL that supersedes the old one.
5. Nodes store all verified QSLs and all valid signatures they receive, regardless of their
   submission shard, and accumulate advisories separately from QSL signatures.  Duplicate
   `qsl_v1` notices are not relayed again.  A node does not sync QSLs from peers; a new node
   generates its own QSLs and signatures by applying rule 1 to its imported submission store.
6. Subscribers receive QSLs whose callsigns match their patterns, both live and from a
   `subscribeReq_v1` with `after` for catch-up.  Catch-up may deliver one merged record carrying
   the QSL and all accumulated signatures and advisories.  A record that gains a new signature
   or advisory is delivered again.
7. Clients verify what they can, store QSL records, signatures and advisories, merge repeated
   notices, supersede an older QSL when a higher-revision QSL arrives, and add one-way
   `qslRefs` links to matching local QSO records.  A QSL received before its QSO was submitted
   links when that QSO record is later created.
8. All of this is covered by unit, integration and crash-restart tests under `make test` on
   Linux, with the code buildable by the macOS and Windows CI jobs.

## 3. Out of Scope

- Trust in callsign keys, node scoring, banning, eviction and retention.  M6 verifies
  signatures with keys already held; whether a key is trustworthy is M8/M14.
- QSL display, ADIF export and award computation.  M6 stores and links QSLs; using them for
  awards is M9/M12/M7 export work.
- General revision editing at the client.  M6 enforces revision rules when records arrive and
  implements the M10 promise that a fresh revision may produce a new QSL.  The full client
  workflow for choosing and submitting a new revision remains M10.
- Cross-band, cross-mode and satellite operator workflows and ADIF import.  The M6 wire and
  validation work includes the QSL representation of both stations' transmit bands and modes
  and the satellite confirmation (section 6.1), but producing those submissions from user
  input remains M7/Release 2.0.
- Sharding and QSL movement during shard operations (Release 2.0).  A node generates QSLs for
  records in the shard it serves, but stores every QSL it sees regardless of shard.  QSLs are
  not part of the submission Merkle tree.
- Node-to-node QSL catch-up or synchronization.  The milestone explicitly does not require it.
  Nodes accumulate QSLs from broadcasts, and clients catch up from their connected node.

## 4. Current State

### 4.1 Available

- Stable entry identity and time register: `docs/hash-storage.md` 6.1.  The entry id commits to
  the match hash, revision, callsign key fingerprint, keypart and callsign payload signature,
  and excludes the frame, ciphertext and `issuedAt`.  Re-encrypting or re-framing an unchanged
  submission therefore keeps one id; changed content or a different revision has another id.
- The single store mutator and all submission write paths: `HashTree` insert, batch insert,
  sync apply and import.  `HashTree::lookup()` returns every effective entry for a match hash.
- Submission payload fields and signatures: `Qso::create_submissions()` builds the three
  encrypted payloads and signs the exact plaintext JSON bytes once.  The plaintext contains
  `my_call`, `their_call`, `utc_date`, `band`, `mode`, `sat` and `awards`.
- Callsign key distribution and the node key caches needed to resolve fingerprints.
- `qsl_v1` payload codec, broadcast flooding, subscriptions and wildcard matching,
  `subscribeReq_v1.after`, node client delivery plumbing, and the client connection's source
  rules.
- Client record and QSL specifications: `docs/client-persistence.md`, including QSL id
  canonicalization, the per-QSL file, signature merging, notices and `qslRefs`.  The C++
  `QslRecordStore` and client ingestion are not built yet.
- Store journal, checkpoint and recovery.  A write that reached a bucket file but not the
  journal is discovered by the recovery baseline; a replayed or repaired bucket is known to
  the store.

### 4.2 Missing

- The `qsl_v1` wire object still has one ambiguous `band` and `mode`, no per-side revision or
  explicit id, no advisory or advisory signature, and no notice-level data timestamp for the
  catch-up cursor.  It needs the DQ20-DQ22 fields of section 6 plus the `updatedAt` field of
  section 9.4 before the builder and clients can use it.
- A shared definition of QSL canonical bytes, QSL record id, and signature verification, used
  by nodes and clients rather than implemented twice.
- The match validator and QSL builder.
- A post-write notification carrying the match hashes and entry ids a `HashTree` mutation
  changed, including batch, import and recovery cases.
- A local verification/provenance ledger, and the coordinator that runs after writes and
  decides whether a QSL is new.
- A node QSL store, node-side signature accumulation and duplicate suppression, subscription
  catch-up and node delivery to clients.
- The client QSL store, ingestion, linking and catch-up command.

## 5. Terms and Invariants

A **submission entry** is one stored record: one side of one QSO for one match hash and one
revision.  Its stable identity is the `entry_id` of `docs/hash-storage.md` 6.1.

A **match hash set** is all effective entries the store holds under one 256-bit match hash.
It is usually one entry from each side, or two entries from each side when a retry or a new
revision was stored.  The 16-bit bucket is not a match; entries in one bucket with different
full hashes have nothing to do with each other.

A **match key** is recovered from two entries as `keypart_a XOR keypart_b`.  It is the key
that must authenticate both payloads.  The match key is never stored or logged.

A **QSL record** is the canonical `qsl` JSON object, its per-side revisions, the node
signatures over the `qsl`, and any separately signed advisories attached to it.  Its identity
is the QSL record id (section 6.2), which depends on the `qsl` content and revisions, not on
signatures or advisories.  Two notices with the same id are the same QSL with possibly more
signatures or advisories.  A fresh revision changes a per-side revision field and therefore
has a new QSL id and a new record, even if the awards are unchanged.

A **revision conflict** is two distinct entry ids for the same fingerprint at the same
revision.  The node does not discard either.  It selects among entries that form a valid pair
with the other side by stored greatest `issuedAt`, with entry id as tie-break, and attaches
an advisory naming the conflicted side(s) to resubmit.  A new conflict entry with a later
`issuedAt` may change the selection and produce another QSL at the same revision, still with
the advisory.  Only a strictly higher revision removes the conflict advisory and supersedes
the old QSL.

A **production record** says that a specific pair of entry ids, at specific revisions and
stored greatest `issuedAt` values, produced a specific QSL id.  It is the mechanism requested
by the milestone.  It references entry ids and their stored `issuedAt` snapshots, not message
ids, ciphertexts or arrival metadata, so a reframing or re-encryption does not invalidate it;
an `issuedAt` update changes the input key and costs one harmless recheck.  Callsigns are
stored only on a successful `qsl` result; no callsign signing key fingerprint is stored in a
result line.

Invariants:

- A QSL is generated only from two successfully validated entries with different callsign key
  fingerprints.  One station submitting both sides of its own QSO does not make a QSL.
- A production record is written only after the QSL record and this node's signature are
  durably stored.  A lost production record causes extra work, never a lost QSL.
- The same selected pair is not validated or signed again.
- A strictly higher revision produces a new QSL id; an equal revision can change only the
  selection among a conflict set, always with a resubmit advisory.
- QSL generation does not modify a submission, its entry id, the Merkle leaf or its sync state.

## 6. QSL Content, Identity and Signing

### 6.1 Building the qsl object

Both decrypted payloads must pass validation in section 7 before either is used.  The QSL
builder orients the pair by lexicographically sorted callsigns, as the match string does.  M6
updates `qsl_v1` per DQ20-DQ22 and the updated `protocol.md`.  The `id` is a top-level
`qsl_v1` field, outside the signed `qsl` sub-object.  The `qsl` sub-object carries each
station's band and mode inside its own call object, a revision for each side, the satellite
and explicit cross flags:

```json
{
  "id": "Sbqswjy9Bbb0UgFs4lPk0lyos7PgthQupdYn8EAn9wM",
  "qsl": {
    "qsoDateUtc": "2026-04-10",
    "sat": "AO91",
    "crossBand": true,
    "crossMode": true,
    "call1": {
      "callsign": "K1ABC",
      "band": "2m",
      "mode": "SSB",
      "revision": 0,
      "awards": {}
    },
    "call2": {
      "callsign": "W2DEF",
      "band": "70cm",
      "mode": "FM",
      "revision": 0,
      "awards": {}
    }
  },
  "advisories": [
    {
      "advisory": {
        "reason": "revision_conflict",
        "resubmit": ["K1ABC"],
        "revision": [0]
      },
      "signedBy": [
        {
          "id": "<nodeId>",
          "signature": "<base64>",
          "publicKeyFingerprint": "<fingerprint>"
        }
      ]
    }
  ],
  "signedBy": [
    {
      "id": "<nodeId>",
      "signature": "<base64>",
      "publicKeyFingerprint": "<fingerprint>"
    }
  ]
}
```

`band` and `mode` are always required on both calls and describe what that station was
transmitting.  Equal values mean a same-band/same-mode contact; different values mean a cross
contact.  `crossBand` and `crossMode` are inside `qsl`, present with value `true` only when
the corresponding values differ, and must be absent when false; a present `false` is invalid.
`sat` is an optional top-level `qsl` field.  Null, missing and empty string all mean no
satellite and are omitted from the canonical form; when satellite is present both payloads
must agree.  The builder emits the agreed name or omits the field, omits false cross flags,
and sets each call's `revision` from the selected entry for that side.  A revision in `qsl`
makes a new revision a new QSL id and a new QSL record, as DQ22 requires.

`qsoDateUtc` comes from the common date, each payload's `awards` object goes under its own
callsign, and unknown payload fields are ignored.  Awards remain bounded by frame and payload
limits.  `advisories` is optional and outside `qsl`.  It is attached when the selected pair
came from an equal-revision conflict.  Each advisory names a stable `reason`, the `resubmit`
callsigns, and a `revision` array parallel to `resubmit`; each entry must match the `revision`
in `qsl` for that callsign.  If both sides conflict at different revisions, one advisory can
list both with their revisions, or separate advisory objects may carry them.  Each advisory
has its own `signedBy` array, separate from the QSL's `signedBy`.  Identical advisories merge
their signature objects; differing advisories remain separate.  Advisories are retained
forever on the QSL record.

### 6.2 Canonical bytes, record id and signatures

One library helper owns all operations so a node and a client cannot disagree:

- `canonical_qsl_bytes(qsl)`: compact alphabetical UTF-8 JSON of the `qsl` sub-object, with no
  whitespace, using nlohmann's normal ordering and escaping.  Null, missing or empty `sat` is
  omitted; the builder omits false cross flags and the receiver rejects a present `false`, as
  the protocol requires.  A floating-point value anywhere in `awards` is invalid; a float
  must be represented as a string.  `id` is outside `qsl`, so there is no self-reference.
- `qsl_record_id(qsl)`: SHA-256 of the ASCII string `"dqvn-qsl-v1|"` followed by the canonical
  `qsl` bytes, encoded URL-safe base64 in the top-level `qsl_v1.id` and lowercase hex in local
  `qslRecordId` fields and paths.  These are two renderings of the same 32-byte value.  The
  transmitted `qsl_v1.id` must equal the computed id.  The provisional `dqvn-client-qsl-v1`
  tag in `docs/client-persistence.md` is replaced by this shared definition (DQ21).
- `verify_qsl_signature(raw_qsl, nodePublicKey, signature)`: verifies the node signature over
  the exact bytes of the `qsl` sub-object as transmitted in the wire message, with no prefix,
  exactly as DQ21 defines.  Receivers do not re-canonicalize before verification.  The wire
  codec must retain the raw `qsl` byte span alongside the parsed object.  Non-canonical JSON is
  accepted for signature verification, while the id is always computed over canonical bytes.
  The id is not part of the signature.
- `verify_advisory_signature(qslId, advisory, nodePublicKey, signature)`: verifies a node
  signature over the exact bytes `wire_qsl_id + "|" + canonical_advisory`, where `wire_qsl_id`
  is the URL-safe base64 string from the top-level id, followed by a pipe and the compact
  canonical advisory JSON with no whitespace or newline.  There is no domain prefix.  This
  prevents an advisory signature from being replayed onto another QSL or confused with a QSL
  signature.

Ed25519 is deterministic, so the same node signing the same `qsl` again produces the same
signature.  Signature entries are deduplicated by node id, fingerprint and signature bytes.
A second signature from the same node over the same QSL under another key is stored and
reported separately; deciding which keys to trust is M8.  Advisory signatures are deduplicated
by node id, fingerprint, QSL id and advisory bytes, separately from QSL signatures.

### 6.3 What validation proves, and what it does not

The node can prove that the holder of each callsign signing key signed a payload naming that
callsign, that the two keyparts recover a key authenticating both ciphertexts, and that the
decrypted details agree on both sides of one QSO.  It cannot cheaply prove that the match hash
was actually computed from that QSO.  The plaintext deliberately omits the exact time and
hash profile, and the match hash does not reveal the year.  Testing all 288 five-minute
buckets in the date with Argon2id would turn one incoming candidate into minutes of 512 MiB
memory-hard work and provide a denial of service.  M6 therefore does not recompute match
hashes.  A self-created pair can obtain a QSL over an arbitrary hash, but it cannot obtain a
QSL naming an honest station without that station's callsign signature and a ciphertext its
key decrypts.  Sybil resistance and the meaning of a node signature are M8 work.  The limitation
is recorded in the header and operator documentation, not left implicit.

## 7. Matching One Pair

The validator in `lib` is a pure function over two decoded entries, their resolved callsign
public keys and a small context (limits and canonicalizers).  It returns either a validated
pair or a typed reason.  It never writes a store, logs a payload and throws only for a
programming error or an allocation failure.

Checks, in order, stopping at the first failure:

1. Both entries have the same full match hash and different callsign key fingerprints.
   Resolve both public keys.  If a key is not held yet, return `key_unavailable`, which is
   retryable and is not cached as a permanent failure.
2. Decode both keyparts to 32 bytes.  Recover the candidate key by XOR.  Reject an all-zero
   key or identical keyparts.
3. Decrypt each payload with that key and its IV and tag.  Authentication failure rejects the
   pair before JSON parsing.  The wire format and decoding rules stay those of `AesGcm`.
4. Verify each callsign signature over the exact decrypted plaintext bytes using the resolved
   public key for that entry's fingerprint.  Parsing and re-serializing JSON before verification
   would change the signed bytes and is not allowed.
5. Parse the plaintext as a bounded JSON object.  Require exactly the known fields with the
   expected types: non-empty normalized callsigns, valid `YYYY-MM-DD` UTC date, valid band,
   mode and optional satellite, and an awards object.  Do not silently normalize a value the
   signer submitted; normalization is a client duty before hashing and signing.
6. Require opposite orientations: one payload's `my_call`/`their_call` is the other payload's
   reverse, and the names are two distinct callsigns.  Require the same UTC date and the same
   normalized satellite name, including both empty for a terrestrial contact.  Derive each
   station's transmit band and mode from its own signed payload.  Equal values describe a
   same-band/same-mode contact; unequal values are a valid cross-band or cross-mode contact
   and set the corresponding `crossBand` or `crossMode` flag in the QSL.  Map each station's
   band and mode onto its sorted callsign position; the agreed satellite goes in the
   top-level `qsl.sat` field and is omitted for a terrestrial contact.
7. Build the QSL object of section 6.1 using the selected entry's revision in each call.  This
   step cannot fail for a pair that passed 1-6 except for a size limit.  The advisory and its
   resubmit list are added by the coordinator from the conflict state, not by the pair
   validator.

The recovered key proves the ciphertexts are under the same key.  The callsign signatures
prove possession of each signing key.  Cross-field checks prove the signed plaintexts describe
one contact.  No check assumes the entry's wire signature or frame header proves any of this;
those were M5 validation.

## 8. Triggering Checks and Record Provenance

### 8.1 The write hook

Every `HashTree` mutating operation reports the affected match hashes and entry ids after the
store write has succeeded.  Notifications may be batched and coalesced, but the work is queued
on the same mutator before the store can checkpoint past it.  Before network traffic starts,
the node runs a full reconciliation pass over every stored match hash and uses the ledger to
skip pairs already checked.  This covers a clean or unclean restart, a ledger lost from a
checkpointed store, and any write whose observer never ran.  The startup pass is allowed to be
expensive.  This is one observer callback owned by the node, not a callback per caller:

- `insert`, `insert_or_append` and `append` report a new, appended or updated entry.
- `insert_batch` and the sync apply path report one combined set after the batch write.
- `import_store` reports every imported match hash, which is how a new node regenerates QSLs
  for the shared tree it received.
- Recovery reports a bucket it repaired or replayed.  A crash after the bucket append but
  before any QSL work is therefore retried at startup, and the full reconciliation pass also
  covers records already checkpointed before a crash that never reached the observer.
- A `Duplicate`, `Rejected` or no-op erasure reports nothing because no submission was written.

The callback runs on the same store-mutator thread, so it can call `lookup()` without taking a
lock.  It must not call a mutating `HashTree` method.  QSL storage is a different store, so
writing a QSL does not recurse into the submission store.

The submission ack is sent independently of the observer.  A validation failure or a full QSL
store is logged and queued for retry; it never turns an accepted submission into a NACK.
The observer catches every exception at its boundary because the submission write already
succeeded.

A durable work line is written in the verification ledger for each affected match hash and
entry before returning from the observer.  The line is removed or superseded only after the
check reaches a result.  A crash between the submission store write and that line is covered by
the recovery callback; a crash after it is covered by reading the pending lines at startup.
A node must drain this work before checkpointing away the recovery knowledge that would
identify it.

### 8.2 Selecting candidates and revisions

For an affected match hash, group its entries by callsign key fingerprint.  A pair candidate is
two entries from two different fingerprints.  To keep work proportional to the changed entries
and avoid quadratic scans of an attacker-filled hash set, the coordinator compares changed
entries against the other fingerprint groups, and uses the attempt cache to avoid rechecking a
pair that already has a final result.

For each fingerprint pair, the selected input from each side is its highest revision, with
these rules:

- A lower revision than a QSL already holds for that side is old and ignored.
- If one distinct entry id exists at the highest revision, it is that side's candidate.
- If several distinct entry ids exist at the highest revision for one fingerprint, that
  revision is conflicted.  Each entry's rank is its own stored greatest `issuedAt` within that
  entry id, with entry id as tie-break.  There is no comparison of times across the two sides.
  Every combination of the two sides' ranked candidates is tried and the first pair that
  validates is selected.  If the two sides do not agree on a valid pair, try the other
  combinations.  Arrival order is never used.
- If the highest revision has no valid pair, do not fall back to an older revision and do not
  change an existing QSL.  A strictly higher valid revision may produce one.  Key
  unavailability is not a validation failure; it stays pending and is retried when the key is
  learned.
- A valid lower revision is not used to create a downgrade QSL in response to an invalid
  higher record; a QSL already produced from the lower revision remains stored and valid.

The selected pair's revisions go into `call1.revision` and `call2.revision`.  When either side
is conflicted, the QSL is accompanied by an `advisories` entry whose `resubmit` list contains
the callsign of every side that had multiple differing records at its selected revision, and
whose `revision` is that conflicted revision.  If the two sides conflict at different
revisions, separate advisory entries carry the respective callsigns and revisions.  Each
advisory has its own `signedBy` signatures over `(qslId, canonical advisory)`, so it does not
change the QSL id or prevent other nodes from merging their QSL signatures.

A conflict entry arriving later with a greater stored `issuedAt` can change the selected pair
at the same revision.  That produces another QSL, still with an advisory.  A strictly higher
revision is unambiguous, has different revision fields and therefore a new QSL id, and
supersedes the earlier QSL.  This satisfies M10's "QSL generation uses the most recent
version" and "a new QSL upon upload with updated award information".  The same selected pair
is still validated and signed only once.

### 8.3 The verification ledger

The ledger is node-local state beside the submission store, for example under a configured
`node.qslStateDir`.  It is not inside the Merkle tree, is not exported by `store-export` and
is not synchronized.  That is deliberate: a marker is "this node has already produced its
signature from these records", which differs per node.  Synchronizing it would let a peer
suppress a local node's independent validation, and new nodes are required to generate their
own QSLs.

The ledger is an append-only JSON Lines file, sharded by the match hash's 16-bit bucket like
the submission store (`<qslStateDir>/ledger/<b0>/<b1>/<b2>/<b3>.jsonl`, with a versioned
header line) so one match hash's checks do not grow one unbounded file.  A line is one of:

```
header: {"format":"dqvn-qsl-ledger","version":1,"bucket":"<4hex>"}
work:   {"type":"work","matchHash":"<64hex>","attempt":N,
         "entryIds":["<64hex>",...]}
done:   {"type":"done","matchHash":"<64hex>","throughAttempt":N}
result: {"type":"result",
         "inputA":{"entryId":"<64hex>","revision":0,"issuedAt":123,"callsign":"K1ABC"},
         "inputB":{"entryId":"<64hex>","revision":3,"issuedAt":456,"callsign":"W2DEF"},
         "outcome":"qsl","qslId":"<64hex>",
         "advisoryDigests":["<64hex>",...]}
```

`inputA` and `inputB` are ordered by ascending entry id.  `outcome` is one of `qsl`,
`invalid`, `key_unavailable` or `stale`.  A `qsl` result carries the lowercase-hex QSL record
id, the sorted advisory digests (`advisory_digest()`), and the two validated callsigns.  No
callsign signing key fingerprint and no match hash are stored on a result line: the entry ids
commit to both, and the file path selects the bucket.  `invalid` and `key_unavailable` carry a
`reason` token and no callsigns; `key_unavailable` never suppresses a retry.  `stale` carries
the existing QSL id and no callsigns.  A `qsl` result is written only through the production
entry point, which checks the `QslRecordStore` record, recomputed QSL id, this node's verified
QSL signature and every listed advisory signature before appending.

Results are keyed by the exact input pair (entry ids, revisions and stored `issuedAt`), not
only the fingerprint pair, because a conflict can have several attempts at one revision.
`work` lines carry a monotonically increasing attempt; a `done` line clears attempts up to
`throughAttempt`.  Results are append-only history until a compaction rewrite; a duplicate
result for the same key is harmless and the latest wins.  A torn trailing line is invisible,
as with a bucket file, and repaired before the next append.  A complete malformed line is
logged and skipped without discarding later valid lines; a corrupt header makes the bucket
read as empty and is rewritten on the next append.  Since losing a result only costs a
recheck, the ledger needs no fsync in the submission path.  A pending work line may be fsynced
only when other durability requires it; recovery and the startup pass still work without it.
Compaction rewrites a bucket atomically, keeping the latest result per exact key and one
coalesced pending work line per match hash; distinct production results are retained in M6.
After a `qsl` production result is appended, pending work for that match hash is removed by an
immediate atomic bucket compaction (T53a): other pending work and all distinct results are
preserved, a crash leaves either the old file with the work line or the new compacted file,
and retrying the production result is idempotent.

The result is both the attempt cache and the production record.  On a later write:

1. If the selected input entry ids equal a result whose outcome is `qsl`, its QSL id is
   present in the node QSL store with this node's verified signature, and the qsl object still
   hashes to that id, skip validation.  If the conflict state also requires an advisory not yet
   signed by this node, add and sign only the advisory and do not revalidate the pair.  No
   duplicate QSL notice is emitted for the same signature or advisory.
2. If the selected inputs equal a final invalid result and all required keys were available
   when it was computed, skip the cryptographic checks.  A key arrival invalidates only the
   results computed with a missing key, not final failures.
3. If the selected pair is new, has a higher revision, or is another entry in a conflict set,
   run the validator of section 7 and select the pair as section 8.2 describes.
4. For an outcome `qsl`, persist the QSL and this node's signature first, and persist any
   signed advisory.  Then append the result carrying both input entry ids, revisions, stored
   `issuedAt` values, the QSL id and advisory digest.  A production record does not bind a
   revision to one entry forever; the conflict rules may later select another valid entry.
5. Only after durable QSL and advisory storage may the notice be queued for broadcast and
   client delivery.

Crash points all converge: before QSL persistence, work repeats; between QSL persistence and
the result, the next attempt finds its own signature already present and does not duplicate
it; between the result and broadcast, the QSL store's unpublished state queues the notice after
restart.  Receiving the same QSL from a peer does not create a production record.  It records
the peer's signature; this node only signs after doing its own validation.

The ledger result is the requested mechanism that marks a QSL as the result of a given pair of
records.  It lives next to the submission store rather than in the sync-committed entry
because a boolean in the entry would change its leaf digest and make a node-local fact a
network fact.

## 9. Node QSL Storage and Publication

### 9.1 Record and store

M6 builds one `QslRecordStore` in `lib`, used by nodes and clients.  It implements the file
model of `docs/client-persistence.md` section 5: one record per QSL id under a nibble-sharded
directory, exact `qsl` bytes retained, the per-side revisions, a set of node signatures,
separately signed advisories, and notice metadata.  A node stores every verified QSL it sees,
regardless of its submission shard (DQ25, DQ26).  It adds the node-required fields:

- `firstSeenAt` and `updatedAt`, the node clock when the record was first stored and last gained
  a verified signature or advisory.  The node keeps one persisted monotonic last-assigned time
  for the whole QSL store: every new or merged record gets
  `updatedAt = max(now, lastAssigned)`, so update times never go backward across records even
  if the system clock steps back;
- a local `published` state for a signature or advisory this node originated, set after the
  notice is handed to the transport (section 9.2);
- missing-key messages wait in the in-memory key query queue, not in the record store
  (T57c, #112);
- the highest revision seen for each callsign, so a newer QSL can mark an older QSL record for
  the same contact as superseded without deleting it.

Updates take a per-record lock and write a temp file then rename, so a crash leaves the old or
the new complete record.  The file is private to the node process (the existing single mutator
still owns all calls), and no cross-process locking beyond the existing store writer lock is
needed.  The node config adds `node.qslsDir`; the client keeps `client.qslsDir`.

The in-memory secondary index maps normalized callsign to QSL ids and records the largest
`updatedAt` for each.  It is rebuilt by scanning record files at startup.  The index is an
optimization only; the record files remain the authority.

### 9.2 Signing, publication and duplicate suppression

A QSL produced locally is signed with the node identity key and its signature is added to the
record's top-level `signedBy`.  If the selected pair came from a revision conflict, the node
also signs each advisory over `(qslId, canonical advisory)` and adds itself to that advisory's
`signedBy`.  One `qsl_v1` payload carrying the QSL, the QSL signatures and the advisories is
broadcast to node peers.  The node also delivers it on client connections whose subscription
matches either callsign.  A node receiving a QSL for another shard stores it like any other
QSL and does not generate a submission-based QSL for it.

A node does not rebroadcast a combined message it assembled from several peers' signatures.
Each node independently validates the shared submissions and originates its own
single-signature notice; flooding carries those notices.  What a node relays is an incoming
`qsl_v1` frame, unmodified, the first time the frame contains a signature tuple
`(qslId, nodeId, fingerprint, signature)` it has not seen.  The tuple is the gossip identity.
Message-id dedup and `seenBy` alone are insufficient because an attacker can reframe the same
QSL under a new message id without changing its content or signature.  The seen set is kept
in the node QSL store for verified signatures, so a restart does not lose the dedup identity
for a signature already stored; invalid signatures are skipped and logged per signer.

An incoming notice is structurally checked, its QSL id recomputed and its transmitted id
compared, and each QSL signature and advisory signature checked against the named node key
when that key is known.  Signatures are handled independently (T57c, #112): a missing node
key, a mismatched node id/fingerprint, or an invalid signature skips only that signer, logs a
warning with the node id and fingerprint, and counts it invalid; it is never stored as pending
or allowed to discard other valid signatures in the same frame.  A valid QSL signature is
merged into the record.  A valid advisory is merged separately: an identical canonical
advisory preserves and merges its signature objects, while a differing advisory remains a
separate entry; neither changes the QSL id.  An advisory with no verified signatures in the
frame is not created, and an existing advisory with the same canonical identity is left
untouched.  Advisories are retained forever.  An unknown advisory `reason` is logged at warn
level and kept without triggering resubmit action.

When a `qsl_v1` names a node key the node does not hold, the valid subset already in the frame
is stored immediately, the whole original message is queued in the in-memory pending message
queue, and a `keyReq_v1` is sent through the DQ28 direct key query (T57a).  On key arrival the
queued original message is reprocessed through the receiver: previously verified signatures
are deduplicated, newly resolvable signatures are added, and still-missing or invalid signers
are skipped; the message is not re-relayed and does not re-enter the queue.  Error, timeout or
queue eviction makes the same final local processing attempt, retaining the valid subset.
A stored record's notice is appended only when no notice with the same `msgId` is already
present, so reprocessing the same queued message does not duplicate the notice.  Only
whole-frame structural failures (malformed payload or advisory structure, bad id or raw bytes,
or store I/O errors) reject the entire frame; there is no receiver signature-count cap beyond
the 1 MiB frame limit; the node send side bounds signatures per outgoing frame with
`node.maxQslSignatures` (default 256), splitting larger client deliveries across frames;
they are logged.  A valid new signature or advisory updates `updatedAt` and is delivered to
matching subscribers, so a client that already has the QSL still acquires the new attestation.
A repeated signature or advisory produces no write or delivery.  Relaying of incoming
broadcasts remains relay-first as decided for T57a.  The gossip dedup tuple for advisories
includes `(qslId, nodeId, fingerprint, advisory digest, signature)`.

A locally originated signature not yet marked published is queued on startup and after a
transport failure.  Re-broadcasting it is safe because peers suppress the tuple; losing the
notice is not.

### 9.3 Delivering to clients

`qsl_v1` has broadcast semantics, but a client connection accepts only frames whose source is
the connected node unless the protocol grants a relay exception.  M6 resolves this by having
the node deliver a local envelope: the `qsl_v1` frame is originated and signed by the connected
node, while the `qsl` and `signedBy` payload fields are the stored record unchanged.  The
node's frame signature authenticates the envelope; the node signatures inside authenticate the
QSL and its accumulated attestations.  This avoids teaching clients to accept an arbitrary
third-party frame source on their only connection.  Relaying between nodes keeps the original
frame and src as today (DQ25).

The node delivers the full current record for a QSL, not only the signature or advisory just
received, so a client that missed an earlier attestation receives it in one notice.  This is
the merged QSL record DQ25 permits for subscription catch-up and live delivery.  Delivery is
filtered by the subscription patterns of `docs/client-persistence.md` matching either
`call1.callsign` or `call2.callsign`.  A connection that disconnects is removed by the
existing subscription cleanup; no QSL is queued for it.

Every frame delivered to a client is freshly originated by the connected node, so its header
`issuedAt` is the current send time and passes the normal clock-skew and expiry checks.  The
data timestamp is a separate top-level payload field, `updatedAt`, not the header time.  It
holds the delivering node's stored last-update time for the record and is outside the signed
`qsl` object, so it changes neither the QSL id nor any QSL or advisory signature; the enclosing
frame signature covers it through the payload hash.  It is required on frames a node delivers
to a client and must be a positive Unix-second integer (non-integer is `ERR_BAD_FIELD`,
non-positive is `ERR_PAYLOAD_INVALID`).  Only that structural check applies: `updatedAt` is
data time and is never compared with the current clock.  On node-to-node gossip the field is
optional and nodes ignore it for their own store; each node assigns its own `updatedAt` when
it stores or merges a record.

### 9.4 Catch-up with `subscribeReq_v1.after`

The existing `after` field is the catch-up cursor.  M6 gives it these semantics and updates
`protocol.md`, including the top-level `qsl_v1.updatedAt` field of section 9.3:

- The node includes every stored QSL record that matches any requested pattern and has
  its stored last-update timestamp `updatedAt >= after` (inclusive), including superseded QSLs
  and a QSL that only gained a new signature or advisory since the cursor.  Each is delivered
  as one merged record with the QSL, its per-side revisions, and all verified signatures and
  advisories the node holds.  Inclusive is chosen because Unix-second timestamps cannot
  distinguish two updates in one second; an extra duplicate is harmless and client storage
  deduplicates it.
- `after` absent or zero means no time filter.  Node store timestamps are the only times the
  filter compares; they use the store-wide monotonic `updatedAt` clock of section 9.1, so a
  node clock adjustment cannot assign a later update an earlier time.
- Header `issuedAt` and payload `updatedAt` have different jobs.  Every catch-up frame is
  newly originated with header `issuedAt` set to the current send time, so an old record still
  passes the header clock-skew and expiry validation.  Its payload `updatedAt` carries the
  record's stored update time, which may be much older.  A node must not copy `updatedAt` into
  the header, because header validation rejects a stale `issuedAt` with
  `ERR_CLOCK_SKEW_EXCEEDED`.
- Registration and catch-up are serialized on the node's mutator.  The connection is marked
  subscribed first, all matched stored records are queued as frames on that connection in
  ascending `(updatedAt, qsl id)` order, then live notifications follow.  Because the store
  clock is monotonic and registration precedes later writes, live frames have `updatedAt` at
  least the greatest value in the catch-up snapshot, so the whole stream is nondecreasing in
  data time even when old and new QSLs are mixed.  The node queues the whole catch-up rather
  than meting out one frame at a time, and never silently drops a middle record.  A QSL
  generated concurrently is therefore either in the catch-up set or in the live path, and a
  duplicate in both is harmless.
- The client cursor is the greatest payload `updatedAt` among frames it has processed and
  stored from that node, never moving backward; it is not header `issuedAt`.  The client
  forms its next `after` as `max(0, cursor - clockSkewAllowance)` with the configured skew
  overlap (default one day).  With ascending delivery, a disconnect during a multi-frame
  catch-up leaves the cursor at the last processed frame; every undelivered frame has an equal
  or greater `updatedAt`, and inclusive plus skew overlap re-sends the boundary.  Old and new
  records mixed in one catch-up therefore cannot advance the cursor past an undelivered old
  record, as a recent header `issuedAt` or a later record would.
- Cursors are tracked per delivering node id, because `updatedAt` comes from that node's
  clock.  When switching nodes, the client uses the new node's saved cursor; a node it has
  never used starts with `after=0` or the `--since` value.  A `--since` option allows an
  explicit full or ranged resync with `after=0` as the safe fallback, and client storage
  deduplicates overlapping results.

## 10. Client Ingestion, Storage and Links

The client implements `docs/client-persistence.md` IP5, IP7 and IP8:

- Validate the `qsl` shape, recompute and compare the top-level `qsl_v1.id` from canonical
  bytes, and verify QSL signatures against the exact `qsl` bytes received in the wire message.
  Non-canonical wire JSON is accepted for signature verification and its raw bytes are kept
  with the record.  Verify node QSL signatures and each advisory's signatures for keys the
  client knows.  Signatures are handled per signer as on a node (T57c, #112): valid
  signatures on a subset are accepted and stored, while missing-key or invalid signatures are
  skipped individually and never stored as pending.  The client key query runtime may hold
  the whole original message until missing keys arrive; reprocessing is idempotent and
  deduplicates notices.  A frame with no QSL signature verified from the connected node is
  logged and not accepted as a QSL the client claims to hold.  A local-envelope frame must
  also carry a positive payload `updatedAt`; the client rejects or drops a frame without it
  rather than storing a QSL whose cursor time is unknown.
- Merge by QSL id under the per-record lock, preserving the exact received `qsl` bytes that
  the signatures cover, concatenating unseen verified signatures, merging identical advisories
  while preserving their signature objects, keeping differing advisories separate, and
  recording each notice's message id, source node, frame issued time, payload `updatedAt` and
  received time.  Merge is idempotent across duplicate broadcasts and catch-up replies.  An
  unknown advisory `reason` is logged at warn level and does not trigger resubmit action.
- Run the linking pass after storing a QSL and after creating a new QSO record.  It compares
  the normalized callsign pair, UTC date, each call's band and mode, the top-level satellite,
  and exact awards JSON against any stored revision of local QSO records, orienting both sides
  by sorted callsign.  A QSL that exactly matches two QSOs applies to both; one whose awards
  match only one applies only to that one.  Links are deduplicated by QSL id and never write
  back from the QSL file to the QSO file beyond that one-way reference.
- Supersession is tracked on each QSO-to-QSL reference, not globally on the QSL record.  A
  newer QSL with both per-side revisions at least the linked QSL's and one strictly higher
  supersedes that link.  If a new QSL still applies to two QSOs, both links are superseded;
  if it now applies to only one, the other QSO keeps its old QSL link.  Older QSL records are
  retained for audit.  Two QSLs at equal revisions differing only because a conflict selection
  changed remain provisional, and the advisory stays active until a higher revision arrives.
- An advisory correlates `resubmit` callsigns with the parallel `revision` array.  If one of
  the client's callsigns is listed, the linked QSO record is marked as needing a revision
  higher than that advisory entry's revision.  M6 stores and reports that state and clears it
  when a higher-revision QSL arrives; choosing and submitting the corrected revision is M10.
- The client command that manages a subscription persists `client.subscribe` as today, sends
  `subscribeReq_v1` with `after` computed from that node's cursor (the greatest payload
  `updatedAt` it has processed from that node) minus the configured skew allowance, and waits
  for the response and all queued `qsl_v1` frames rather than exiting at the first response.
  A QSL received live while connected is stored through the same path.  Subscription failure
  is reported separately from "no new QSLs".
- A new revision changes a per-side revision field and therefore produces a new QSL id and
  record even if the awards are unchanged.  The client stores it alongside the old one, links
  it, and marks only the applicable old QSO-to-QSL links superseded.  The client does not
  delete older QSLs; award selection is M9/M12.

## 11. Design Questions and Tasks

Each design question has a short written decision in `docs/m6-decisions.md` before the tasks
that depend on it are implemented.

- **DQ20: How does the QSL wire object confirm cross-band, cross-mode and satellite
  contacts?** Each call object carries its station's transmit `band` and `mode`; both are
  required.  The optional top-level `qsl.sat` confirms a satellite and is omitted for a
  terrestrial contact.  `crossBand: true` or `crossMode: true` appears inside `qsl` only when
  the values differ; present `false` is invalid.
- **DQ21: How are QSL id and signing bytes defined?** Compact alphabetical UTF-8 `qsl` JSON
  is canonical; the id is a top-level `qsl_v1` field, outside `qsl`.  It is SHA-256 of
  `"dqvn-qsl-v1|"` plus canonical `qsl` bytes, URL-safe base64 on the wire and lowercase hex
  locally.  Node QSL signatures cover the exact `qsl` bytes received in the wire message, not
  a recanonicalized copy; non-canonical JSON is accepted and raw bytes are retained.  No
  floats are allowed in awards.  Advisory signatures cover
  `wire_qsl_id + "|" + canonical_advisory`, with no domain prefix.
- **DQ22: How are revisions selected and conflicts handled?** Highest revision per
  fingerprint.  Each conflicting entry ranks by its own stored greatest `issuedAt`, with
  entry-id tie-break; combinations are tried until a valid pair is found.  Per-side revisions
  are in the QSL, and a signed advisory carries a `resubmit` array and parallel `revision`
  array.  A strictly higher revision produces a new QSL that supersedes the old one.  Awards
  policy is deferred to M12.  Catch-up queues all matching frames in ascending data-time
  order; the payload `updatedAt` is the client cursor, adjusted for skew.
- **DQ23: What exactly marks "a QSL was produced by this record"?** A node-local append-only
  production ledger keyed by entry ids and revisions, with a qsl id, beside but outside the
  synced Merkle store.  A result is written after QSL persistence and prevents regeneration
  of the same selected pair, plus it provides provenance.
- **DQ24: What does "after every write" include and how does it survive a crash?** An
  observer called after every actual write, including batch, sync, import and recovery, may
  batch notifications.  A full reconciliation pass over stored records runs at startup before
  network traffic begins, using the ledger to skip completed matches.
- **DQ25: How is a QSL authenticated to clients and how is gossip deduplicated?** Node
  signatures authenticate the QSL; each node sends a notice on generation; nodes and clients
  accumulate signatures; catch-up may deliver one merged record.  Nodes accumulate every QSL
  regardless of shard.  Relays forward an unmodified frame once per signature tuple, and a
  node wraps its stored record in a locally originated frame for its client connection.
- **DQ26: What is stored at a node and how does catch-up work?** Shared `QslRecordStore`
  records with exact qsl bytes, per-side revisions, all verified signatures, signed
  advisories retained forever, a store-wide monotonic `updatedAt` and publish state.
  Unverified signatures are not persisted: valid signatures on a subset are stored and
  missing/invalid signers are skipped (T57c #112).  `updatedAt` is exposed as the
  top-level `qsl_v1` payload field on client delivery.
  Catch-up returns superseded QSLs too, inclusive at `after`, with all records queued in
  ascending `(updatedAt, qsl id)` order rather than meted out.
- **DQ27: How does a client avoid missing QSLs across node clock differences?** Header
  `issuedAt` is recent send time and cannot be the cursor for old records.  Client delivery
  frames carry the node's data timestamp in payload `updatedAt`, outside `qsl` and covered by
  the frame signature.  The client advances a per-node cursor to the greatest `updatedAt` of
  frames it has processed, never past an unprocessed prefix, and requests
  `after = max(0, cursor - configured skew)`, deduplicating inclusive overlap.  On node
  switch it uses that node's cursor; an unseen node starts with `after=0` or `--since`.
- **DQ28: How do unknown node keys affect signatures?** Direct source-routed key queries:
  `keyReq_v1` targets the message origin by reversing `seenBy` (or the owner suffix ending at
  the key owner's id when present), supports node, client and callsign keys, and is answered
  by `keyResp_v1` or `error_v1` `ERR_KEY_UNAVAILABLE` (T57a #98, #107-#111).  Missing-key
  messages are queued whole in memory, bounded by `pendingMessageMax` (256) and
  `pendingMessageTimeoutSec` (30) for node and client; all key requests are sent immediately
  and coalesced per key and route; all responses or any error, timeout or LRU eviction make
  one final local processing attempt with no re-enqueue.  Responses pin keys in the
  appropriate cache, enforce TOFU/no key replacement, self-validate when the originator was
  unknown, and evict newly obtained keys that fail validation.  Clients never request callsign
  keys and drop callsign responses.  A changed node key remains a new node id; invalid
  signatures are skipped per signer while valid signatures on a subset are stored (T57c
  #112).  Fallback/retry and rate/size limits are T57b (#106), deferred until after M6.

Task list.  Each task includes its unit tests; task size is S, M or L.  Dependencies are the
task or decision ids in parentheses.  Tasks are grouped into sprint-sized phases.

### Phase 1: Shared model, validation and QSL store

- **T49a (#89, DQ20-DQ22, M):** Align the shared QSL model and fixtures with the updated
  `qsl_v1` wire object in `protocol.md`: per-call band/mode, top-level `qsl.sat`,
  crossBand/crossMode flags, top-level id, per-call revision, optional advisories with
  parallel resubmit/revision arrays and nested signedBy, optional top-level `updatedAt`
  data timestamp, validation rules and failure reasons.
- **T49 (#90, T49a, DQ21, M):** Shared QSL model, canonical `qsl` bytes, id helpers
  (`"dqvn-qsl-v1|"`, URL-safe base64 on wire and hex locally), raw-wire-byte preservation for
  signature verification, float rejection in awards, QSL signature verification and advisory
  signature verification over `wire_qsl_id + "|" + canonical_advisory`; update
  `docs/client-persistence.md`.
- **T50 (#91, T49, DQ20, L):** Pair validator and typed failure reasons in `lib`; no-store pure
  implementation of section 7, including cross-band, cross-mode, satellite, sat aliases and
  cross flags.
- **T51 (#92, T50, DQ22, M):** QSL builder, per-side revisions, highest-revision selection,
  equal-revision conflict selection by per-entry greatest `issuedAt` and entry id, trying
  other combinations until a valid pair is found, advisory resubmit/revision arrays and
  supersession policy; pure tests.
- **T52 (#77, T49, L):** `QslRecordStore` record codec, atomic per-record merge, per-side
  revisions, raw qsl bytes, verified QSL signatures, separately signed advisories merged by
  identity and retained forever, persisted store-wide monotonic `updatedAt` clock, indexes
  and rebuild; client format IP5.

### Phase 2: Provenance, write hooks and coordinator

- **T53 (#93, T49, T51, T52, DQ23, DQ24, L):** `QslLedger` in `lib`: bucket-sharded JSON
  Lines verification/production ledger, exact-input-pair result cache, torn-tail repair,
  production persistence check against `QslRecordStore`, pending work with `done` attempts,
  compaction, and unit tests in `lib/tests/test_qsl_ledger.cpp`.
- **T53a (#105, T53, S):** Compact a completed work line away immediately after the QSL result
  is durably persisted, preserving other pending work and all distinct results.
- **T54 (#94, T49, DQ24, M):** `HashTree` change observer API and affected hashes/entries for
  every write, batch, import and recovery path, plus full-store reconciliation iteration at
  startup before network traffic.
- **T55 (#95, T51-T54, L):** `MatchCoordinator` on the store mutator: batched observer, full
  startup reconciliation using ledger skips, conflict selection, validator invocation,
  ledger, retry queue and key-arrival wake-up.

### Phase 3: Node generation, publication and key lookup

- **T56 (#96, T52, T55, L):** Node QSL generation, per-side revisions, own-key QSL and advisory
  signing, persistence ordering, durable publish state and startup queue.
- **T57 (#97, T52, DQ25, DQ28, M):** Node `qsl_v1` receive validation, raw-byte signature check,
  all-shard QSL storage, per-signature partial acceptance and QSL/advisory accumulation and
  merging (T57c), unknown-reason warn, gossip tuple suppression and no bad-frame relay.
- **T57a (#98, T57, DQ28, M, completed):** Direct key query for unknown keys: `keyReq_v1` /
  `keyResp_v1` codec and reply rules (#107); generic `PendingMessageQueue` and
  `KeyQueryManager`, routing, coalescing, expiry and generic pending config names (#108);
  lookup matrix, cache pinning, TOFU validation and eviction (#109); node wiring (#110);
  client wiring (#111).
- **T57b (#106, T57a, post-M6):** Key query fallback and retry against alternate routes and
  connected peers, request coalescing rate/size limits, and fallback tests; deferred until
  after M6.
- **T57c (#112, T57, DQ28, M, completed):** Partial acceptance of `qsl_v1` signatures:
  per-signer skip/store behavior in `QslReceiver`, no persisted unverified signatures, notice
  dedup for queued reprocessing, and eviction of newly cached keys that fail validation.

### Phase 4: Subscriptions, catch-up and client

- **T58 (#99, T52, T57, #68, M):** Subscription delivery, local-envelope client frames, merged QSL
  records with revisions/signatures/advisories, fresh header `issuedAt`, payload `updatedAt`
  data timestamp, snapshot/live ordering in ascending data time, inclusive `after` catch-up
  returning superseded QSLs, queuing all frames and data-timestamp cursor rules.
- **T59a (#79, T52, T57a, M):** Client QSL ingestion and storage (IP7): raw qsl bytes, canonical
  id check, per-signature signature/advisory verification with partial acceptance and skipped
  signer logging (matching T57c), notice merge and unknown reason logging.
- **T59b (#80, T59a, M):** Client linking and supersession (IP8): callsign/date/band/mode/sat and
  exact awards matching against any QSO revision, multiple-QSO links, per-link supersession,
  resubmit state from advisory arrays and idempotent relinking.
- **T60 (#100, T58, T59a, T59b, #68, M):** Client subscription/catch-up command, per-node
  payload-`updatedAt` cursor with skew overlap, resubmit-needed state, queued multi-frame
  catch-up and disconnect handling.

### Phase 5: Documentation, configuration, integration and verification

- **T61 (#101, T56-T60, S, completed):** Protocol and operator documentation: `qsl_v1` schema, raw signature
  bytes, advisory encoding and revision arrays, client envelope, `updatedAt` data field and
  `after`/data-time cursor, signature tuples, revision conflict, key query and validation
  limitation.
- **T61a (#81, T59a, T59b, T61, S, completed):** Client persistence documentation and verification (IP9):
  update `docs/client-persistence.md`, config comments and client tests to the shared QSL id,
  raw bytes, advisories, revisions and per-link supersession.
- **T62 (#102, T56, T60, S):** Remaining M6 config keys and defaults: `node.qslsDir`,
  signature/advisory and key-query bounds, client skew allowance (`node.qslStateDir` is added
  with T53).
- **T63 (#103, all, L):** End-to-end node/client/two-node tests, conflict/advisory/supersession
  tests, key query, catch-up cursor, crash matrix and manual instructions in
  `docs/qsl-operations.md` section 11.
- **T64 (#104, all, M):** Milestone verification: clean build, full test run and CI portability
  check.

Implementation order is the phase order.  T53 and T54 can proceed in parallel after T49/T51.
T56 must not land before T53's persistence ordering, and T58 must not land before duplicate
suppression in T57, or a subscriber sees a storm of repeated QSLs.  T58/T60 also depend on
the subscription pattern and `after` validation in issue #68.

## 12. Test Plan

Tests use temporary directories from the test support library and randomized ports, so two
users can run them at once.  They assert observable store state, transmitted frames and
validator results; no test calls a function just built to produce the value it then checks.

### 12.1 Validator and QSL identity (`lib/tests/test_qsl_validation.cpp`)

- Independent fixtures construct both sides, keyparts, AES-GCM payloads and callsign
  signatures; the validator accepts the pair and the built QSL has sorted calls and each side's
  own awards.
- For each field, tamper only that value: IV, tag, ciphertext, keypart, callsign signature,
  callsign, date, transmit band, transmit mode, satellite, awards object type, reversed
  orientation, same callsign and same fingerprint.  Each is refused for the named reason.
- A pair with different bands or different modes is valid, maps each station's band and mode
  into its own `call1` or `call2` object according to sorted callsign order, and sets
  `crossBand` or `crossMode`.  A same-band/same-mode pair has equal call values and omits the
  false cross flags.  A satellite pair carries the agreed top-level `qsl.sat`; a terrestrial
  pair omits it after normalizing null/missing/empty, and one side saying satellite while the
  other says none is refused.
- Per-side revisions from the selected entries appear in `call1.revision` and
  `call2.revision` and affect the QSL id.  Changing only a revision changes the id even when
  all other fields are equal.
- A pair encrypted under a key other than the XOR of the keyparts fails at authentication, not
  at parsing.  A signature over the exact received bytes verifies even when the wire JSON has
  different key order or whitespace; re-serializing before verification is tested as a
  rejection.  The QSL id is computed from canonical bytes regardless.  A float anywhere in
  awards is refused; the same value as a string is accepted.
- Validation with an absent callsign key returns `key_unavailable` and later succeeds when the
  key is supplied.  A completed validation works over an arbitrary match hash: the test records
  the M6 boundary that the hash itself is not recomputed.
- QSL schema validation rejects a missing call band or mode, a present false or mismatched
  cross flag, disagreeing satellites, a top-level id that does not recompute, and an unknown
  field in `qsl`.  The id is SHA-256 of `"dqvn-qsl-v1|"` plus canonical `qsl`; wire base64url
  and local hex decode to the same 32 bytes.  Changing the top-level id does not change the
  signed `qsl` bytes but is caught by recomputation.  An advisory signature verifies only for
  `wire_qsl_id + "|" + canonical_advisory`, fails when either is changed or transplanted, and
  the parallel `resubmit` and `revision` arrays must have equal lengths and matching callsigns.

### 12.2 Revision and provenance (`lib/tests/test_qsl_ledger.cpp`, `node/tests/test_qsl_provenance.cpp`)

The ledger unit tests cover work/done lifecycle and reload, attempt splitting, exact-pair
lookup and field validation, production persistence refusal and skip, missing QSL/signature,
key-unavailable retry, advisory-only update, stale result, torn-tail repair, malformed lines,
corrupt headers, compaction, crash ordering and privacy/no-fingerprint checks.  The node
provenance tests cover the coordinator behavior:

- A second write that changes only frame time or ciphertext of the same entry id causes no
  validator call and no QSL write.  A new revision produces a new QSL id even with unchanged
  awards because the per-side revision is in the QSL; a strictly higher revision supersedes
  the older record.  The same selected pair is not re-signed.
- Two distinct entry ids at one revision form a conflict.  Each entry ranks by its own stored
  greatest `issuedAt` with entry-id tie-break, independently per side.  The coordinator tries
  ranked combinations until one validates, skipping entries that do not pair, and attaches an
  advisory with parallel `resubmit` and `revision` arrays for every conflicted side.  A later
  conflict entry with greater `issuedAt` changes the selection and produces another QSL with
  the advisory.  A higher unambiguous revision removes the advisory and supersedes the earlier
  QSL.  Both sides conflicted lists both callsigns and revisions.
- Higher revisions on either side pair with the current revision of the other.  An invalid
  higher revision leaves an earlier valid QSL in place and does not select the earlier record
  for a new one.  A strictly higher valid revision recovers.
- Ledger reload yields the same skips.  A missing ledger causes revalidation and an idempotent
  QSL store merge.  A ledger result pointing at a missing QSL record does not suppress
  regeneration.  A result computed while a key was absent does not suppress a retry.  A
  conflict requiring an advisory not yet signed adds only the advisory signature without
  revalidating or duplicating the QSL signature.
- Crash simulation abandons objects between submission write, QSL write, ledger append and
  publish, then reopens from disk.  Assertion is exactly one stored QSL with one own signature,
  no duplicate signature and a queued publication for the unpublished case.
- A torn final ledger line is ignored and repaired before the next append; a malformed complete
  line is reported without discarding later valid lines in the test's recovery policy.

### 12.3 Every write triggers a check (`node/tests/test_store_write_hooks.cpp`)

- Instrument a fake coordinator and exercise each `HashTree` write: single insert, append
  update, insert-or-append, batch with several hashes, import merge and recovery replay.  Each
  reports exactly the affected full match hashes and entry ids, not the other hashes in the
  bucket, and reports once for a duplicate or rejected write that changes nothing.
- The callback sees the entry when it runs and can call `lookup()` on the same thread.  Throwing
  from a test callback does not fail the already accepted submission write and leaves retry
  work.
- A batch with two sides of one pair reports the hash once and generates one QSL.  A sync batch
  followed by an import into a new store makes the new node generate its own signature without
  receiving any QSL from a peer.
- Restart after an abrupt stop between a committed append and its callback recovers the hash
  and generates the QSL.  A clean restart after a completed result does no new work.  A full
  startup pass before network traffic over a checkpointed store whose ledger was removed finds
  and repairs a missing QSL, and over a complete store uses ledger skips and does no
  cryptographic work.

### 12.4 Node storage and publication (`node/tests/test_qsl_publish.cpp`)

- Two clients submit opposite sides in both orders; one `qsl_v1` is emitted, it is signed by the
  node and carries one signature, and a third matching bucket does not produce a second
  broadcast because the qsl id is the same.
- A subscribed client on the local node receives it; an unsubscribed client and a client with a
  non-matching wildcard do not.  A peer node receives it and stores it without a re-broadcast
  carrying merged signatures.
- Re-framing the same QSL with a new message id does not cause a second relay.  A second node's
  own signature is merged, updates `updatedAt` and is delivered once to subscribers; a third
  copy of that signature is ignored.  An invalid inner signature is skipped and not stored
  while valid signatures in the same frame are stored; a missing-key signer queues the whole
  original message while the valid subset is stored immediately.
- Two nodes on separate stores both import the submissions and each originates its own
  signature.  A client connected to one node receives both, and a new node importing only the
  submissions produces its own signature.  No test path carries a QSL between node stores.
- A node whose submission shard excludes a QSL still stores that QSL and every valid signature
  and advisory it receives, and serves it on catch-up.  An advisory arrives after the QSL and
  merges without changing the QSL id or invalidating existing QSL signatures.
- An unknown node key queues the whole original `qsl_v1` message for direct key query while
  any valid signatures are stored immediately.  A key response reprocesses the original
  message, verifies and merges the newly resolvable signatures once, deduplicates the notice
  and does not re-relay; a timeout, error or eviction final attempt keeps the valid subset and
  skips still-missing signers.
- Close and reopen preserves the QSL, revisions, signatures, advisories and index.  Pending
  signature fields are not persisted, and in-memory pending key queries are lost on restart.
  A stored but unpublished own signature or advisory is transmitted after restart.

### 12.5 Subscriptions and catch-up (`node/tests/test_qsl_catchup.cpp`)

- Subscribe with `after` before, at and after a record's stored last-update time; the boundary
  is included, a record updated only by a new signature or advisory is returned, a superseded
  QSL is returned, and a non-matching pattern is not.  The returned record is one merged QSL
  carrying all accumulated signatures and advisories.
- A QSL generated after subscription is delivered live once.  One generated while a catch-up
  batch is being assembled appears once or is harmless duplicate, never missing; a disconnect
  during catch-up stops delivery and removes the subscription.
- A large catch-up queues every matching frame without metering or dropping middle records;
  backpressure is applied by the connection.  The test asserts all records arrive across
  multiple frames and no truncation cursor is invented.
- A record whose stored `updatedAt` is far in the past is delivered in a freshly originated
  frame whose header `issuedAt` is current; it passes header validation without
  `ERR_CLOCK_SKEW_EXCEEDED`, and its payload `updatedAt` still carries the old data time.
  Header `issuedAt` is never set from the stored update time.
- Old and new QSLs are mixed in one catch-up: an ancient record and a recent record are both
  returned in ascending `(updatedAt, qsl id)` order, followed by a live update; the stream is
  nondecreasing in payload `updatedAt`.  Setting the node clock backward between updates still
  assigns the later update an equal or greater store timestamp.
- A catch-up disconnect after the first of several frames leaves the client cursor at that
  frame's payload `updatedAt`; reconnecting with `after = cursor - skew` returns the remaining
  records, including any older records the first run had not reached.  The cursor never uses
  header `issuedAt` and never moves backward; clock skew is tolerated by the skew overlap,
  duplicates are deduplicated, and `after=0` returns all matching records.
- Switching to another node uses that node's saved cursor instead of the first node's
  timestamp; a node with no saved cursor is queried with `after=0` or the explicit `--since`
  value.

### 12.6 Client store, ingestion and links (`client/tests/test_client_qsl.cpp`)

- Receive a valid QSL from a local-envelope frame, verify the node signature, write the exact
  qsl and metadata under `client.qslsDir`, and add one `qslRefs` entry to the one matching QSO.
  Receive the same record again with a second signature: one file, two signatures, one notice
  per delivery, same reference.
- A QSL arriving before its QSO record is stored remains, and creating the matching QSO later
  links it.  Linking compares callsign pair, date, per-call band/mode, satellite and exact
  awards JSON against any QSO revision.  A QSL matching two identical QSOs links to both; one
  whose awards match only one links only there.  A QSL for another callsign, date or awards
  gets no link.  Cross-band, cross-mode and satellite links compare the ordered confirmation
  fields rather than collapsing to one band or mode.  Relinking is idempotent.
- A new-revision QSL supersedes only the applicable QSO-to-QSL links.  If it still matches two
  QSOs both links supersede; if it matches only one, the other retains its old QSL link.  The
  older QSL record stays stored.  Receiving the same QSL with another signature or identical
  advisory merges into one record and preserves advisory signatures; differing advisories
  remain separate and an unknown reason logs a warning without resubmit action.
- An advisory naming the client's callsign with its parallel revision marks the linked QSO as
  needing a higher revision; a higher-revision QSL clears it.  Signatures are handled per
  signer: valid signatures on a subset are stored, while invalid or missing-key signatures are
  skipped, logged and create no reference; an unknown-key signature can later become verified.
- The subscription command sends the configured patterns and that node's computed
  payload-`updatedAt` cursor, consumes all delivered frames rather than stopping at the
  response, persists them, and reports "no new" distinctly from connection or subscription
  failure.

### 12.7 End-to-end and portability (`node/tests/test_qsl_e2e_common.*`,
`test_qsl_end_to_end.cpp`, `test_qsl_conflict_e2e.cpp`, `test_qsl_catchup_e2e.cpp`,
`test_qsl_crash_e2e.cpp`)

- `test_qsl_end_to_end.cpp` drives two clients and two nodes over real TCP connections on
  random ports and temporary config directories: submit a QSO from both sides, observe one
  QSL at each node with both signatures, disconnect a third subscribed client, submit and
  catch up later, and confirm its local QSO receives a link.  Repeat with a
  cross-band/cross-mode satellite fixture and assert the received QSL confirms both
  stations' bands and modes and the satellite.  Restart a node between submission and match
  and confirm recovery.  The sync case checks the "new node generates its own" requirement;
  the negative cases cover differing match hashes and same-match-hash tampered payloads
  producing no QSL and an `invalid` ledger result.
- `test_qsl_conflict_e2e.cpp` checks the equal-revision conflict advisory reaches an offline
  subscribed client through catch-up, and a higher-revision resubmission produces a
  superseding QSL that clears the resubmit state.
- `test_qsl_catchup_e2e.cpp` covers client key query success and `ERR_KEY_UNAVAILABLE`,
  multi-frame catch-up with `node.maxQslSignatures`, mixed old/new ascending order with old
  payload `updatedAt` in fresh `issuedAt` frames, interrupted catch-up resume with skew
  overlap, per-node cursor switching, and the backward-clock monotonic clamp.
- `test_qsl_crash_e2e.cpp` covers the crash matrix across submission persistence, QSL
  persistence, the ledger append, publication and restart, with hard-kill recovery.
- Keep each file below 2000 lines.  Run the suite normally on Linux; the clean build and build
  matrix exercise macOS and Windows, with paths and file replacement through the existing
  platform abstractions.

## 13. Risks and Completion Checks

- **The store hook grows into a second write path.**  Keep `HashTree` unaware of QSL policy: it
  emits changed identities and the coordinator decides.  A QSL store failure must never make a
  submission fail after it was accepted.
- **A marker suppresses a needed QSL.**  The marker is checked against actual QSL contents and
  this node's signature; missing state always means recheck.  Tests delete each side of the
  pair independently.
- **Revision conflict causes node divergence.**  Nodes select by the same deterministic
  greatest `issuedAt` and entry-id order, but two nodes that each saw only one conflicting
  record can sign different QSLs before sync.  Those signed objects cannot be withdrawn; the
  advisory asks the conflicted side to resubmit, and a higher revision supersedes them.
  Duplicate or conflicting-key behavior remains observable for M8.
- **QSL gossip amplification.**  Only a new signature tuple is forwarded, arrays and sizes are
  bounded, and each node originates at most one signature.  A load test with repeated frames
  asserts no growth beyond the configured seen set.
- **Privacy boundary.**  QSL content is public only after a match, but logs must contain IDs,
  counts and reasons, not decrypted awards or match keys.  A log-capture test submits a
  distinctive award value and asserts it never appears at info, warn or error level.

Completion checklist:

- [ ] DQ20-DQ28 decided in `docs/m6-decisions.md` and reflected in `protocol.md`,
      including per-call band/mode, top-level qsl.sat, cross flags, top-level id, revisions
      and advisories.
- [ ] Every HashTree write path, including sync, import and recovery, reaches a check; full
      startup reconciliation covers checkpointed writes.
- [ ] Production records stop revalidation of the same selected pair.
- [ ] Equal-revision conflicts select deterministically, carry a signed advisory and resolve
      on a higher revision; a higher revision always creates a new QSL record.
- [ ] Nodes store every QSL regardless of shard and accumulate QSL and advisory signatures.
- [ ] Node and client QSL stores survive restart and merge signatures/advisories
      idempotently.
- [ ] Online delivery and `after` catch-up pass, including merged records, superseded QSLs,
      queued multi-frame replies, fresh header `issuedAt` with payload `updatedAt` data
      timestamps, mixed old/new ordering and per-node data-time cursor with skew overlap.
- [ ] Client links match exact awards against QSO revisions and supersede per QSO link, not
      globally; QSLs that match two identical QSOs apply to both.
- [ ] Raw-wire signature verification, canonical id, advisory encoding/revision arrays, float
      rejection and direct key queries meet the DQ answers.
- [ ] Full startup reconciliation runs before network traffic and uses ledger skips.
- [ ] Clean build, full test run, and macOS/Windows CI preparation are complete.
