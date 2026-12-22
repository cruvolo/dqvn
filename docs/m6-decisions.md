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

Node stores each verified QSL, all valid signatures, last update timestamp.


## DQ27: How does a client avoid missing QSLs across node clock differences?

It makes a subscription request based on the last updated timestamp, subtracting some for clock skew.

If needed, a full sync can be done with after=0.


## DQ28: How do unknown node keys affect signatures?

Queue them up, ask peer nodes for keys.  Mechanism TBD.  See todo.md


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

Answer: QSL timestamp is not accurate given that different nodes will have different clocks.  The frame's
`issuedAt` is just as good as any other value.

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

Answer: Yes, will have to ask peers.  Direct key query, node to node, client to node.  See todo.md

If a node's key changes, signatures will fail.  This is by design.  The node will have to start over with a
new Id.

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
