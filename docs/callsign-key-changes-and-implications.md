# New callsign signing key and existing QSLs (M6 analysis)

Date: 2026-12-23

This note records a design analysis of what happens when a callsign signing key is lost and
the user resubmits QSOs under a new key, what happens if the equal-revision pair is treated
as a conflict, and the security implications of the attack on a published QSL.

## Scenario

A QSL exists between callsigns A and B, where A signed its submissions with key A and B
signed with key B.  Later key A is lost (for example, a disk failure).  The user submits
their QSO records again under a new callsign signing key A' for the same callsign A.

## Question 1: What does the current code do?

### Match behavior

The match hash is computed over the eight-field match string and the bucket timestamp.  It
does not include any callsign signing key:

    call1|call2|band1|band2|mode1|mode2|sat|bucket_timestamp

`lib/src/Qso.cpp` derives the match hash and matching key from Argon2id over that string.
The keypart is also derived deterministically from the match key and match string, with the
side chosen by callsign ordering.  The signing key only affects the callsign signature and
`publicKeyFingerprint` in the submission.

Therefore the new A' submissions have the same `matchHash` values as the old A submissions
for the same QSO and bucket.  Their entry ids are different, because the entry id commits to
the match hash, revision, key fingerprint, keypart and callsign signature
(`lib/src/HashTree.cpp:1620-1639`).

The node accepts key A' because `CallsignPubKeyStore` is keyed by fingerprint and does not
associate a fingerprint with a callsign.  Publishing A' in `callsignSigningKey_v1` is
accepted even though key A is already known.

Client caveat: if the key file was lost but the client's local QSO store survived,
`QsoRecordStore::should_skip()` returns `key_mismatch` when the fingerprint recorded for
the latest revision differs from the new key (`lib/src/QsoRecordStore.cpp:1261-1267`), and
the submission command refuses.  A fresh local store (for example after a full disk
failure), or removal of the old record, is needed.  Also, `Qso::create_submissions()`
currently hardcodes revision 0 (`lib/src/Qso.cpp`).

### Pair selection

`MatchCoordinator::process_match_hash()` groups all entries under a match hash by
`key_fingerprint` and tries every pair of groups (`lib/src/MatchCoordinator.cpp:465-493`).
With entries from A, A' and B present:

- The old `(A, B)` pair is answered from the ledger cache; no cryptographic work repeats.
- `(A, A')` is rejected early by `validate_qsl_pair()`: both are the same side of the QSO
  and have identical keyparts (`lib/src/QslValidator.cpp:477-493`, `identical_keyparts`),
  and the same callsign on both sides would also fail `same_callsign`.
- `(A', B)` validates: the keyparts XOR to the same match key, the payloads decrypt and
  authenticate, the signatures verify under A' and B, and the plaintexts describe opposite
  sides of the same QSO with matching date and satellite.

There is no same-callsign, different-key conflict detection.  Conflict handling in
`QslBuilder` is limited to multiple distinct entry ids within one fingerprint group.  A and
A' are separate fingerprint groups, so no `revision_conflict` advisory is generated for a
key change.

### Same QSL content

The QSL body contains only `qsoDateUtc`, optional `sat`, `crossBand`/`crossMode`, and the
two call objects (callsign, transmit band, transmit mode, revision, awards).  It contains
no callsign signing key fingerprint, entry id or match hash (`lib/include/Qsl.h:46-72`).
Its id is SHA-256 of the canonical body.

If A' resubmits the same QSO with the same revision 0 and the same awards, the validated
QSL bytes are identical to the old QSL.  The id is the same.  In
`MatchCoordinator::ensure_qsl_attestations()`:

- The existing record is loaded.
- `has_own_qsl_signature()` is true, because P-384 signatures are deterministic (constant
  `nonce-type:1` with low-S canonicalization) and the node already signed the exact same bytes.
- No new local attestation is created.
- A new ledger production result is appended for the input pair `(A', B)` pointing at the
  same QSL id.
- `notify_record_publication()` finds no unpublished local signature or advisory, so the
  publish callback is not invoked.

Net result: no new QSL record, no replacement, no new notice, and no change to `updatedAt`.
The system silently treats A' as re-confirming the same public QSL.

### Different QSL content

If the resubmission changes anything in the QSL body, the id changes:

- Same revision 0, different awards: the new QSL is not stale because
  `find_stale_previous_qsl()` only rejects lower revisions
  (`lib/src/MatchCoordinator.cpp:826-829`) and `same_qsl_contact()` ignores awards.  A new
  QSL record is created alongside the old one, signed, stored and published.  The old
  record is untouched.  There is no advisory because the entries are in different
  fingerprint groups.  Equal-revision QSLs cannot supersede each other under
  `qsl_supersedes()`, so clients would see two provisional QSLs.
- Higher revision: revision is part of the QSL, so even unchanged awards produce a new QSL
  id and a new record alongside the old record.  "Supersession" is a client-side per-QSL
  link concept; the node does not delete or overwrite the old record.
- Lower revision than an existing QSL for the same contact: `find_stale_previous_qsl()`
  returns the existing record, the coordinator records a `stale` ledger result, and no new
  QSL is produced.

Old key A and the old entries remain in the submission store and key store.  There is no
eviction or trust-based key supersession in M6; that is M8/M14 work.

### Client subscriptions

There is currently no client delivery path for `qsl_v1`:

- `QslPublisher` broadcasts only to inbound and outbound node peers
  (`node/src/dqvn-node.cpp:1250-1273`); client connections are not relay targets
  (`node/src/TcpServer.cpp:330-350`).
- `subscribeReq_v1` only records the subscription and sends `subscribeResp_v1`; there is no
  live matching delivery or `after` catch-up yet.
- Client `handle_qsl()` only logs the frame with a TODO to decode, verify and store it
  (`client/src/dqvn-client.cpp:1345-1354`), and QSO linking is also a TODO.

So right now neither A's nor B's client receives any new QSL message.  Once Phase 4
delivery exists, the identical-QSL case still emits no notice because no new attestation
was produced.  A different-content or higher-revision case would produce a notice, and
both A and B subscribers matching either callsign would receive it.

## Question 2: What if equal-revision different awards are rejected as a conflict?

Treating `(A, B) rev 0` and `(A', B) rev 0` with different awards as a conflict is
conceptually clean: revision, not signing key, becomes the version identity of a callsign's
side of a QSO.  The implications are broader than a NACK.

### Operational effect

- The already-stored A/B QSL remains valid and stored.  Signed QSL records are immutable
  and are not retracted.
- No second QSL is produced for the A'/B pair at revision 0.
- A signed `revision_conflict` advisory is attached to the existing QSL (or another
  delivery mechanism is added), naming A and revision 0 and asking A to resubmit with a
  strictly higher revision.
- B does not need to resubmit.
- When A' submits revision 1, the QSL becomes `(A' rev 1, B rev 0)`.  Since revision is in
  the QSL body, that is a new QSL id.  It resolves the advisory and supersedes the old QSL
  for clients with linking and supersession implemented.  The old record is retained for
  audit.
- Until A resubmits revision 1, the new awards are not published and the old QSL remains
  the authoritative record.

### Where the rejection can happen

It cannot be enforced at submission acceptance:

- Callsigns are inside the encrypted payload; the submission handler sees opaque entries.
- `callsignSigningKey_v1` deliberately carries no callsign, and `CallsignPubKeyStore`
  maps fingerprint to key only.
- The conflict only becomes visible after decryption during pair validation, once the A'
  entry is paired with B and the plaintexts reveal the same callsign A.

Both rev-0 entries are therefore accepted, ACKed, stored and replicated.  "Rejecting" has
to mean the coordinator refuses to create a new QSL and handles the conflict.  The existing
`qsoSubmissionAck_v1` `NACK/Revision_needed` path cannot be used: it compares stored entries
with the same `key_fingerprint` within the match hash, which misses A' because its
fingerprint is new.

The client learns about the conflict only after match processing, through an advisory,
catch-up or live QSL delivery.  M6 has no client QSL ingestion and no M10 resubmit
workflow, so a key-loss user would have no practical way to learn to bump the revision or
to submit revision 1.  `Qso::create_submissions()` hardcodes revision 0 and the client
refuses with `key_mismatch` if its local QSO record still exists.

### Conflict scoping and determinism

- Conflict must be scoped to the same matched QSO (same match hash), not merely to
  callsign pair plus date/band/mode.  Two legitimate QSOs on the same day and band/mode can
  have different awards (the POTA example in DQ item 2); collapsing all same-revision
  callsign awards would merge them incorrectly.
- Conflict detection must group across fingerprints by the callsign in the validated
  plaintexts.  Current conflict handling is strictly per-fingerprint group.
- If a QSL is selected and an advisory attached, every node must select the same pair
  deterministically, as DQ22 requires for same-fingerprint conflicts (stored greatest
  `issuedAt`, entry id tie-break).
- If truly no QSL is produced, a newly joining node that imports all submissions has no
  existing QSL to attach an advisory to.  It needs either the DQ22 pattern (select a pair
  deterministically, produce that QSL with a signed advisory, and wait for a higher
  revision) or a new standalone advisory/conflict mechanism and a ledger outcome beyond
  `qsl`/`invalid`/`key_unavailable`/`stale`.
- The rev-0 A' entry stays in the shared submission store forever under current M6 rules,
  so every reconciliation and every new node must reach the same deterministic result.  It
  cannot simply be cached as `invalid`, because a later revision can supersede it and the
  old QSL remains valid.
- Supersession cannot rely on revision to establish authority, because a new fingerprint
  has a fresh revision space and can choose any revision.

## Question 3: The date-enumeration attack and its mitigations

### Attack assessment

The attack description is correct.  A published QSL contains the callsign pair, each
station's transmit band and mode, satellite, awards and `qsoDateUtc`.  It contains every
match-string field except the bucket timestamp.

An attacker with key A' can:

1. Build the sorted `match_string` for every 5-minute bucket of that UTC date, about 288
   candidates per day (plus adjacent date boundary buckets if needed).
2. Run Argon2id for each candidate, deriving `match_hash`, `matching_key`, and the correct
   keyfrag for its callsign position.
3. Encrypt an arbitrary plaintext signed by A', with `my_call` A, `their_call` B, the
   published date/band/mode/sat, and arbitrary awards such as `{}`.
4. Submit the entries with an arbitrary revision, such as 1.

The node does not recompute every match hash or verify where it came from (DQ item 8).
The node also does not let clients query submissions, so the attacker may have to submit
all 288 candidates; one will collide with one of B's stored bucket entries.  This is much
cheaper than the 2^55/2^82 spaces in `proposal.md`: publishing the UTC date intentionally
reduces the timestamp search space to one day, and callsigns and band/mode are published in
the QSL.  It is a targeted 288-hash attack, not an enumeration of the whole space.

Current validation does not tie A' to callsign A.  `validate_qsl_pair()` only checks that
the two entries have different fingerprints and that each signature verifies under the key
named by its own entry.  `CallsignPubKeyStore` maps fingerprints to keys without callsign
binding, and `qsl_v1` contains no callsign signing-key fingerprint or trust information.
The node therefore accepts the pair and signs the resulting QSL.  As recorded in
`docs/m6-plan.md` section 6.3, a node signature currently proves consistency, not ownership.

Two details make the override easy:

- Revision is scoped per `(matchHash, publicKeyFingerprint)` in the submission protocol
  (`highestRevision` in `protocol.md`).  A' is a new fingerprint, so it starts with a fresh
  revision space and can claim revision 1, or a very large non-negative `int64` revision.
- QSL supersession is based on revision ordering: `(A' rev 1, B rev 0)` satisfies
  `qsl_supersedes()` against `(A rev 0, B rev 0)`, and the old record is retained only as
  an older file/link.

### Mitigation 1: trust level of A' must be at least A's

Directionally correct and necessary, but not sufficient by itself.

- Trust must be bound to the callsign and the QSO time.  A global key trust score is not
  enough.  Proposal constraint 12 requires time-based callsign ownership; the question is
  whether A' was authorized to sign for callsign A at that contact's time.
- The system needs an identity/continuity rule, not only a numeric comparison.  If A is
  LoTW-trusted and A' is an untrusted throwaway key, `trust(A') < trust(A)` works.  If A'
  can obtain the same trust level through generic web-of-trust attestations, or an attacker
  legitimately acquires a later callsign certificate, comparison alone does not distinguish
  authorized rotation from takeover.  Old-key-signed rotation, LoTW certificate validity
  intervals, or an explicit time-based ownership policy is needed.
- Key loss becomes a trust-recovery problem.  A user who lost A cannot prove possession of A
  to authorize A'.  They need an external anchor: LoTW re-certification, a recovery key, or
  web-of-trust vouching.  Without that path, a legitimate A' with lower trust cannot update
  awards, while an attacker with equal trust could.
- Provenance must travel with the QSL or be verifiable by consumers.  `QslRecord` and the
  wire `qsl` deliberately contain no callsign signing-key fingerprint, match hash or QSO
  record id.  A validating node knows the fingerprints locally, but a peer receiving
  `qsl_v1`, a client, or an award consumer cannot see that revision 1 came from A'.  Trust
  evaluation of supersession needs that provenance, either in the QSL/attestation format or
  as node-signed trust statements consumers can verify.
- Where to apply it: nodes should refuse to treat an unauthorized key's QSL as superseding
  an authorized one, mark it untrusted or unconfirmed, or publish it without granting it
  authority.  M7/M8 propose untrusted QSLs and re-signing old QSLs when a key becomes
  trusted; M6 has no trust input in `MatchCoordinator`.
- Higher revision is not authority.  Since A' can claim any non-negative revision and can
  keep choosing revisions or an enormous one, revision ordering cannot protect against an
  unauthorized key.  Only the key/trust rule can.

### Mitigation 2: the original A/B QSL remains valid for awards

Partially correct.  Two things must be distinguished:

**What is true now:** The old `QslRecord` is immutable and retained.  `QslRecordStore`
does not delete it when a higher revision arrives, and its signatures remain
cryptographically valid.  The original A/B QSL is still available and still proves that A
and B signed that award data.

**What is not true without an explicit policy change:** The current M6/M10 model treats a
strictly higher revision as superseding the older QSL for the QSO-to-QSL link
(`qsl_supersedes()`, plan section 10, client linking supersession).  The old file is
retained "for audit", not promised as an active award source.  Award computation is M9/M12
and not implemented, but if it simply uses the current or highest-revision QSL per QSO,
the attacker's rev-1 QSL wins and the old QSL is ignored.

To make mitigation 2 effective, awards logic must change from "latest revision wins" to
something like:

- Keep all applicable QSLs as candidate claims for a QSO.
- Restrict supersession to QSLs produced from a key authorized for that callsign at that
  time (merging back into mitigation 1).
- When multiple claims exist, choose based on trust/ownership, not revision alone; or allow
  a claimant or local user to rely on any valid QSL from an authorized key, choosing one for
  award credit so the QSO is not double-counted.
- Recognize that a QSL from a key that cannot supersede must not be allowed to hide or
  override the old one in public queries, not just in the local client store.

There is one accidental partial protection in the planned client linking: linking compares
exact awards JSON against local QSO revisions, so a new QSL with attacker-chosen `{}` may
fail to link to A's local QSO if A submitted non-empty awards.  It is not a security
boundary:

- The attacker can copy B's side awards verbatim from the published QSL, so B's client
  (which only knows B's own awards) can still link and supersede its reference.
- The QSL is public and nodes sign and store it; any public query, web interface or award
  consumer selecting the latest revision can be misled.
- If A's QSO awards were empty, or the attacker matches the fields a given consumer checks,
  linking succeeds too.
- Legitimate award updates require the client to have stored the new revision before the
  QSL links; the equality check is for linking semantics, not attacker protection.

## Combined implications

The two mitigations are complementary and neither is complete alone:

1. The core defect is lack of callsign-key binding and trust, not revision conflict
   handling.  Once the date is public, 288 hashes are feasible, so any new key claiming
   call A can manufacture a matching entry.  Equal-revision conflict and advisory logic
   does not help because an attacker can pick a higher revision and a new fingerprint has
   an independent revision space.
2. Supersession rules must be key-authority aware.  A QSL from A' may be accepted as a
   cryptographically valid pair, but it must not supersede an A-authorized QSL unless A' is
   authorized for callsign A at that QSO time.  That requires callsign-key provenance and
   trust, and a representation peers and clients can verify.
3. Keeping the old QSL is necessary but not sufficient.  It preserves evidence and lets an
   award consumer fall back to it, but awards code must explicitly not treat revision
   supersession as invalidation of the old claim when the new claim's key is unauthorized.
   Otherwise standard "newest QSL per QSO" logic hands the attacker the override.
4. Legitimate key loss needs a recovery or rotation path: LoTW re-certification,
   old-key-signed rotation (impossible if the key is truly lost), or web-of-trust recovery.
   Otherwise lowering A's trust or requiring a higher revision strands the legitimate user
   rather than stopping the attacker.
5. Rate limiting helps only at the margins.  The offline work is 288 hashes per target QSL;
   even if a node rejects a 288-frame burst, the attack can be spread or targeted.  It is
   not a substitute for authority and trust rules.
