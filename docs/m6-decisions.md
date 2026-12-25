# M6 Design Questions, and answers/decisions

## DQ20: How does the QSL wire object confirm cross-band, cross-mode and satellite contacts?

The `call1` and `call2` object will each contain a `band` and `mode` value indicating the band/mode the
station was using when transmitting.  `sat` may appear at the top-level of qsl object.  `protocol.md` is updated.

```jsonc
{
  "id": "BBQ0TOBY8fINDbNFV5sRwGZOpwshVnWBkJlm0Aec7fM",
  "qsl": {
    "qsoDateUtc": "2026-04-10",
    "sat": null,          // must be omitted from canonical form if null/missing/empty string
    "call1": {
      "callsign": "K1ABC",
      "band": "80m",      // band and mode this station was transmitting
      "mode": "SSB",
      "revision": 0,
      "awards": { "usState": "CT" }
    },
    "call2": {
      "callsign": "W2DEF",
      "band": "80m",
      "mode": "SSB",
      "revision": 0,
      "awards": { "usState": "NY" }
    }
  }
}
```

Band and mode are always required.  `sat` is optional.  On single-band and single-mode QSOs, both `call1` and
`call2` will have band and mode, and they will agree.  If `sat` is present on either, it must be present and
the value must agree on both.

Further, when cross-band or cross-mode, the `qsl` object must include a `"crossBand": true` or
`"crossMode": true` value.


## DQ21: How are QSL id and signing bytes defined?

1. Compact alphabetical UTF-8 qsl json object (same object as in protocol.md, `qsl_v1.qsl`) is the canonical
   form.
2. Domain-tagged is not necessary, we should not be confusing this with anything else.
3. The wire id is SHA256 over the string "dqvn-qsl-v1|" plus the canonical qsl object form, expressed as
   url-safe base64; the local `qslRecordId` is the lowercase hex rendering of the same 32-byte value.
4. Node signature is over the exact bytes of the qsl object as transmitted, no prefix.  Receivers do not
   re-canonicalize before verification; canonical form is used for id generation.  The id is not part of the
   signature.


## DQ22: How are revisions selected and conflicts handled?

1. Select highest revision per fingerprint
2. Equal-revisions with different signature and award plaintext may be possible due to sync during a split
   brain, and the client forgetting its previous submissions (unlikely but possible).  We don't 100% know the
   user intention, but we could generate a QSL based on the most recent issuedAt, and indicate which side
   should resubmit.  The implication for awards can be deferred to M12.

   Added `advisories` array to `qsl_v1` message.  Signature on an advisory should be based on the tuple
   (`<qslID>`, `canonical advisory`) to prevent replay.

   Conflict will be resolved when the submitter makes a new submission with a new revision.  This will
   supersede the previous QSL and produce a new QSL record.

   Use the stored greatest `issuedAt` for all messages in the revision.  Only select between entries that
   create a valid QSL with the other side.

   When superseded by a new QSL, the old version with the advisories can be ignored.  QSL record publishes
   `revision` for each side of the QSO.

3. There's a concern for using `after` with a cursor and a large request split across several frames.  We can
   just queue the frames and not worry about meting them out one frame at a time.


## DQ23: What exactly marks "a QSL was produced by this record"?

Yes, do the local qsl ledger.


## DQ24: What does "after every write" include and how does it survive a crash?

After every record is written, either by handling a submission, a sync operation, import, recovery.  Can be
batched if helpful.  Should be run on startup.


## DQ25: How is a QSL authenticated to clients and how is gossip deduplicated?

QSL is authenticated to clients by node signatures of the QSL.  Each node sends a QSL message upon generation.
Each node and client accumulates signatures.  When a client makes a subscription request with an 'after'
field, the local node may provide the QSL and all accumulated signatures to the client as a merged qsl record.

Nodes must accumulate all QSLs, regardless of shard.


## DQ26: What is stored at a node and how does catch-up work?

Node stores each verified QSL, all valid signatures, signed advisories retained forever, last update
timestamp and publish state.  Pending signatures are never persisted: a frame with multiple signers stores
the valid subset and skips missing-key or invalid signers individually (T57c, #112); legacy pending fields
remain readable but are not populated.  Catch-up returns the stored record, including superseded QSLs,
inclusive at `after`.

Revised 2026-12-25: the node store keeps one persisted monotonic last-assigned `updatedAt` across all
records, so a clock step backward cannot make a later update older.  `updatedAt` is exposed on client
delivery as the top-level `qsl_v1.updatedAt` payload field, outside the signed `qsl` object and covered by
the frame signature.  Catch-up matches `updatedAt >= after` and queues frames in ascending
`(updatedAt, qsl id)` order before live notifications.


## DQ27: How does a client avoid missing QSLs across node clock differences?

It makes a subscription request based on the last updated timestamp, subtracting some for clock skew.

If needed, a full sync can be done with after=0.

Revised 2026-12-25: header `issuedAt` must be a recent timestamp or frame validation fails with
`ERR_CLOCK_SKEW_EXCEEDED`, so it cannot be the cursor for old records.  Each client delivery frame carries
the data timestamp in payload `updatedAt` and a fresh header `issuedAt`; the node never copies the stored
update time into the header.  The client advances a per-node cursor to the greatest payload `updatedAt`
among frames it has processed, never past an unprocessed prefix and never backward, and sends
`after = max(0, cursor - configured skew)`.  Because delivery is ascending in `updatedAt`, old and new QSLs
mixed in one catch-up cannot make a later frame jump the cursor over an undelivered old record; an
interrupted catch-up resumes from the last processed frame with inclusive skew overlap.  On node switch the
client uses that node's cursor; a node with no saved cursor starts with `after=0` or `--since`.


## DQ28: How do unknown node keys affect signatures?

Direct source-routed key query.  `keyReq_v1` requests a node, client or callsign public key by id or
fingerprint and is routed to the message origin by reversing `seenBy`, or to the key owner by reversing the
`seenBy` suffix ending at that owner when the owner appears in `seenBy`.  `keyResp_v1` answers with the key
and mirrors the request; a responder returns `error_v1` with `ERR_KEY_UNAVAILABLE` when it does not know the
key.  The request destination may answer for third-party cached keys as well as its own.  Node and client
source and destination combinations and all three key types are supported (#107-#111).

A component answers from its own identity key, `PeerCache` node identities, `ClientCache` client keys and,
for a client, its own callsign public keys from `CallsignKeyStore` (nodes use `CallsignPubKeyStore`).
Responses pin keys in the appropriate cache (creating identity-only records for unknown node/client ids),
enforce TOFU with no key replacement for an existing id, self-validate the response frame when the
originator was unknown, update `KeyCache`, and evict a newly obtained key that fails validation of a
dequeued message.  Clients never request callsign keys and log/drop callsign key responses.

Missing-key local messages are queued whole in memory, lost on restart, with one total-message bound per
component: `node.pendingMessageMax` / `client.pendingMessageMax` default 256 and
`node.pendingMessageTimeoutSec` / `client.pendingMessageTimeoutSec` default 30 seconds.  On enqueue, all
required `keyReq_v1` requests are sent immediately and coalesced per key identifier and route.  An entry is
dequeued when all keys resolve or on any error, timeout or LRU eviction; the dequeue makes one final local
processing attempt with the keys available and never re-enqueues.  Broadcasts are relayed first and a
dequeued message is not relayed again; clients never forward source-route messages.  `keyReq_v1` and
`keyResp_v1` themselves are not queued recursively waiting on an unknown originator key.

`qsl_v1` signatures and advisory signatures are handled per signer (T57c, #112): missing-key or invalid
signatures are skipped, logged with node id and fingerprint, counted invalid and never stored as pending,
while valid signatures on a subset of signers are still accepted and stored.  The whole original message is
queued for the missing keys while the valid subset is stored immediately; reprocessing on key arrival
deduplicates verified signatures and notices.  A changed node key is a new node id, not a replacement.
Fallback/retry against alternate routes or peers and rate/size limits are T57b (#106), deferred until after
M6.


---

## Remaining ambiguities:

  1. How does a client know the catch-up timestamp?
     qsl_v1 has no updatedAt field. The client can use the frame's issuedAt or its local receive time, but
     those are not the node's stored update time that subscribeReq_v1.after compares against. If the client
     switches nodes, clocks differ. Decide whether to:
     - add a notice-level updatedAt outside qsl, or
     - define the cursor from the signed frame time, or
     - store a separate cursor per node.

     The inclusive/exclusive boundary also needs to be fixed.

Answer (revised 2026-12-25): A frame's `issuedAt` must be recent or header validation rejects it with
`ERR_CLOCK_SKEW_EXCEEDED`, so it cannot carry a stored update time.  Use a notice-level
`qsl_v1.updatedAt` field outside `qsl`, covered by the frame signature and validated only as a positive
integer, not against the current clock.  It holds the delivering node's monotonic stored last-update time
and is required on client delivery.  Catch-up returns records with `updatedAt >= after` inclusive and
queues them in ascending `(updatedAt, qsl id)` order before live frames, so mixed old and new QSLs cannot
advance a cursor past an undelivered old record.  The client keeps a per-node cursor at the greatest
`updatedAt` of processed frames, adjusted for skew, as in revised DQ27.

  2. How is supersession scoped to one QSO?
     A QSL contains callsigns, UTC date, band, mode and revisions, but not the QSO time or match hash. Two different QSOs between the same
     stations on the same day, band and mode can produce QSLs with identical identifying fields. Per-call revisions then do not prove that one
     QSL supersedes the other.

     For a client, local QSO records and qslRefs may disambiguate. For a node, the submission match hash is known only through its local
     production ledger and is not in the QSL. Decide whether supersession is:
     - only a client-side action after linking, or
     - defined by a contact key that excludes time, or
     - carried by an opaque or explicit QSO identifier in the notice.

Answer:  To correlate a QSL to QSO, you can look at not only the callsigns, band, mode and utcDate, but also
the signed QSL awards versus the QSO's awards information.  If the QSL completely matches two QSOs that
exactly, then it should actually apply to both.  If the QSL only matches one's awards, then it should only
apply to that QSO.  (example: POTA operator drives between parks, changes `pota`, `grid6`, and `county` awards
specifiers)

To supersede a previous QSL, the `revision` value of each side should be looked at.

If a QSL is correlated to two QSOs, and then a new revision comes in, if it still equally applies to both it
should supersede on both.  If it now only applies to one, then it should supersede on the one, and the other
QSO should still reference the old QSL, which is still valid.

  3. Exact advisory encoding and identity.
     The DQs say the advisory signature covers (qslId, canonical advisory) but not the exact byte encoding, separator or domain prefix. Also
     decide:
     - whether identical advisories from multiple nodes merge under one advisory object;
     - whether advisories with different resubmit lists or revisions remain separate;
     - how an unknown reason token is handled;
     - how the revision in an advisory is checked when both sides have different revisions;
     - whether an advisory is retained forever on the QSL record or can be marked resolved.

Answer: utf-8 encoding, no domain prefix, use the wire-formatted (base64) qslId string, a pipe `|` character,
and then the compact canonical JSON of the advisory.  No whitespace, no newlines.
 - Yes, identical advisories merge, preserving the signature objects
 - Differing advisories remain separate
 - unknown reason gets a WARN level log
 - revision is now an array correlated with the resubmit index.
 - advisory is retained forever

  4. Node key lookup is explicitly TBD.
     DQ28 says ask peers, but M6 needs the mechanism: a new request message, an extension of node discovery, or direct key query. Also decide
     queue bounds, retry/expiry, whether clients can ask their connected node for other nodes' keys, and what happens if a node key changes or
     two keys claim the same node id.

Answer: Resolved as direct key query, node to node and client to node, with all key types and responder
caching; see DQ28 for the full decision.  Fallback/retry against alternate routes or peers and rate/size
limits are T57b (#106), deferred until after M6.  If a node's key changes, signatures will fail.  This is
by design.  The node will have to start over with a new Id.

  5. Startup check scope.
     DQ24 says checks should run at startup. A full scan of every submission can be expensive. The plan currently proposes a startup pass plus
     durable pending work, but does not specify how a record written and checkpointed before its observer ran is found without scanning the
     store. Decide between:
     - a durable dirty-hash log written with the store mutation;
     - recovery/replay information only;
     - a periodic full reconciliation pass.

Answer: A full reconciliation pass at startup makes sense, even if it is expensive.  This should happen before
network traffic has began.  Use the ledger to skip matches already made.

  6. Ranking when both sides are conflicted.
     DQ22 says use greatest stored issuedAt and only valid pairs. If both sides have multiple conflicting entries, the order between the two
     sides' candidates is not defined. The plan proposes descending (issuedAt, entryId) combinations, but that needs to be an explicit rule.

Answer: the greater stored issuedAt is within a entryId.  Each side will have it's own entryId (due to
different key fingerprints).  If the two sides don't agree, there is no QSL to make.  Try other combinations.

  7. Canonical JSON details.
     "Compact alphabetical UTF-8 JSON" needs exact rules for nested key ordering, escaping, Unicode, integer and floating-point rendering in
     awards, and whether a received noncanonical qsl is rejected or canonicalized before verification. This matters because both the ID and
     signature depend on exact bytes.

Answer: There is no floating point; a float value in the award data should fail validation.  If you need to
represent a float, use a string.  Normal NLohmann rules apply.  Do not re-canonicalize before verification.
Verify the exact bytes in the wire message.  Keep the wire string around if needed for signature verification.
Non-canonical JSON should not be rejected, but canonical json must be used for id generation.

  8. What validation does not prove.
     DQ answers do not explicitly confirm that nodes will not recompute the Argon2id match hash, because the exact bucket time is absent and
     brute-forcing a day's buckets is a denial-of-service cost. M6 can prove key recovery, payload authentication, signatures and agreement,
     but not that the match hash came from those QSO details. That boundary should be an explicit decision.

Answer: nodes do not recompute argon2id match hash.  There is no need to recompute it, as both sides of the
QSO have computed it and agree upon it.

  9. Catch-up contents.
     Should a node return superseded QSLs whose updatedAt is after the cursor? Returning all is simple and lets the client mark them
     superseded; filtering to current QSLs is smaller but requires the node to know contact identity. This needs a rule.

Answer: Yes, return them all.

  10. Small document mismatches.
      The DQ20 decision text places sat in the call objects, while the updated protocol.md places it at the top of qsl. The plan follows
      protocol.md. Also, the cross-band example in protocol.md currently has two call1 objects where the second should be call2.

Fixed DQ20.  Fixed protocol.md.
