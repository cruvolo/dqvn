# Post-Quantum Cryptography for DQVN

Status: design study, for review
Scope: replacing or complementing Ed25519 with NIST-standardised post-quantum signatures
Related: `proposal.md` Part 4, `protocol.md` "Header" and "The basics", `docs/payload-compression.md`

**Revision note (2027-01-01):** this design study was written before milestone M06.1
(`docs/p384-migration.md`), which replaced Ed25519 with P-384 as the only identity algorithm.
The Ed25519 measurements and figures retained below are historical baselines, and these premises
are now stale:

- **Identity algorithm (sections 1 and 2):** identity keys are P-384, not Ed25519; Ed25519
  identity support is removed.  Signatures are fixed 96-byte IEEE P1363 P-384 values (low-S,
  deterministic via `nonce-type:1`), not 64-byte Ed25519 values; DER is used only for key
  storage and PEM serialization, never for signatures.
- **Key publication and embedding (sections 4.2 and 6.3):** keys are referenced on the wire by
  SHA-256 fingerprint; `qsoSubmission_v1` and QSL `signedBy` entries carry
  `publicKeyFingerprint`, not an embedded `publicKey`.  The callsign key is published once in
  `callsignSigningKey_v1` and resolved by fingerprint.
- **Per-frame PEM re-parse (sections 2 and 7):** the concrete `Ed25519KeyPair` call sites now
  use `crypto::KeyPair`, and parsed keys are cached per component by `KeyCache` rather than
  re-parsed from PEM on every frame.
- **Config identity (section 6.4):** the identity is a P-384 PKCS#8 PEM loaded
  algorithm-agnostically; no `keyAlgorithm` field is required because the PEM carries the
  algorithm.
- **TOFU key pinning (section 6.5):** pinning compares the received PEM text exactly, so a peer
  must present a stable PEM spelling; fingerprint normalization to the 49-byte SEC1 compressed
  point is separate from the pin comparison.  Caches restart from scratch, so no migration
  path is needed.

---

## 1. Executive summary

DQVN signs every wire frame with a persistent identity key, and signs every QSO
submission and every QSL entry with a callsign key.  All of those keys are
Ed25519 today (`protocol.md`, "The basics").  Ed25519 is broken by a
cryptographically relevant quantum computer: Shor's algorithm recovers the
private key from the public key, so every signature the network has ever
accepted, and every QSO record on disk, becomes forgeable.

This study measures what it would take to move to a post-quantum signature.
The primary candidate is **ML-DSA-87** (FIPS 204, ex-Dilithium, NIST security
category 5).  **FN-DSA-1024** (FIPS 206, ex-Falcon, category 5) has a much
better wire format and is assessed in section 3.2: it is 2.3x smaller than
ML-DSA-87 in total key material, but it is not in OpenSSL 3.5 and its standard
is still a draft.  The headline finding is that no single algorithm is the
problem: the implementation cost of ML-DSA is modest (libcrypto 3.5 already
ships ML-DSA, SLH-DSA and ML-KEM, and the existing `crypto::KeyPair` abstraction
absorbs a new subclass cleanly).  The problem is the wire format and the
storage format.

Measured sizes (this host, OpenSSL 3.5.9):

| Algorithm             | Public key PEM | Signature   | Sign        | Verify      | Keygen      |
|-----------------------|----------------|-------------|-------------|-------------|-------------|
| Ed25519               |          113 B |        64 B |     0.04 ms |     0.10 ms |     0.04 ms |
| ML-DSA-44 (cat 2)     |        1,860 B |     2,420 B |     0.65 ms |     0.13 ms |     0.10 ms |
| ML-DSA-65 (cat 3)     |        2,726 B |     3,309 B |     0.89 ms |     0.19 ms |     0.18 ms |
| **ML-DSA-87 (cat 5)** |     **3,595 B**| **4,627 B** | **1.12 ms** | **0.28 ms** | **0.26 ms** |
| SLH-DSA-SHA2-128s     |          122 B |     7,856 B |      319 ms |     0.37 ms |       41 ms |
| SLH-DSA-SHA2-256s     |          166 B |    29,792 B |      592 ms |     0.81 ms |           - |
| FN-DSA-1024 (cat 5)   |        2,510 B |     1,280 B |         n/a |         n/a |         n/a |

The FN-DSA row carries no timings because OpenSSL 3.5 does not implement it
(section 3.2); its sizes are the published FIPS 206 draft figures, and a
1,793-byte raw public key is a 2,510-byte SPKI PEM.

Every frame carries a header signature.  With ML-DSA-87 in the header, a
`ping_v1` frame grows from 320 to 6,460 bytes (deflated and base64-encoded, as
`docs/payload-compression.md` proposes), and a `nodeHello_v1` frame from 1,536
to 12,452.  With FN-DSA-1024 the same frames are 1,960 and 6,424 bytes.
Deflate does not help: a signature is pseudorandom and compressing it *grows*
the result (a 4,627-byte ML-DSA-87 signature compresses to 4,632).

Recommendation in one paragraph: **do not switch the identity key to a
post-quantum algorithm now, and do not run a hybrid scheme on every frame.**
Instead, (1) build the algorithm-agility that the protocol currently lacks,
because without it any change of signature algorithm is a hard fork of every
stored QSO that cannot coexist with the old one; (2) put the post-quantum
signature only where it protects data that must outlive the session --
specifically, add a **versioned, algorithm-tagged QSO signing profile** so that
new QSOs can be signed with a PQ algorithm alongside Ed25519 while old
submissions still verify; (3) keep the frame-level identity signature as Ed25519 for now,
revisited when a real migration trigger appears, because the per-frame size
cost of PQ identity is a permanent 20x tax on heartbeats and ham-radio links
(6x with FN-DSA-1024).  If a migration trigger *does* appear and a frame
signature switch is required, this report shows exactly what breaks: the frame
terminator budget, the 1 MiB frame limit, the TOFU key cache, and the config
identity format.  The work is bounded and the plan for it is below.

When a move happens, prefer ML-DSA-87 as the algorithm that is available and
standardised, and hold FN-DSA-1024 as the size-efficient choice to revisit once
FIPS 206 is final and packaged (section 3.2); the agility work is what makes
that a cheap decision rather than a fork.  Two results to note up front:
although a hybrid frame is 20x Ed25519 with ML-DSA-87, it is only 1.3-4.5%
larger than a PQ-only frame, because either PQ signature dwarfs the frame, so
if the frame header ever moves to PQ it should move *hybrid* (both signatures);
and **FN-DSA-1024 is the only candidate that keeps the archival QSO and QSL
records small enough to be comfortable on a ham-radio link**, which is why it
is named rather than dismissed despite not being in the platform library.

---

## 2. What is actually signed in DQVN

There are four distinct signing operations, and they do not have the same
lifetime or the same threat profile.  Conflating them is what makes "switch to
ML-DSA" sound simpler than it is.

1. **Frame header signature.**  Every message (`ping_v1`, `qsoSubmission_v1`,
   `nodeHello_v1`, ...) carries a `signature` in its header over
   `msgId|msgType|src|dest|issuedAt|expiresAt|nonce|hash(payload)`
   (`protocol.md`, "Header").  The signing key is the *identity* key: the node
   key, the client key, or the callsign key, all Ed25519.  A receiver verifies
   with the peer's key, loaded fresh from a PEM on *every message*
   (`lib/src/EstablishedMessageHandler.cpp:240-252`).

2. **QSO submission signature.**  Each `qsoSubmission_v1` payload carries a `signature`
   and `publicKey`: the callsign key's signature over the encrypted payload
   bytes (`lib/src/Qso.cpp`, `create_submissions`).  This is the signature that
   proves authorship of a QSO and is preserved for the life of the record.

3. **QSL entry signature.**  Each `qsl_v1` `signedBy` entry carries a
   `signature` and `publicKey`: a node's signature over the canonical compact
   form of the `qsl` object.  Signatures accumulate over the life of a QSL.

4. **LoTW trust bootstrap.**  LoTW certificates are RSA, and the design uses
   them only to bootstrap trust, never as an identity key (`protocol.md:50-56`).

The distinction that matters: (1) is **ephemeral** -- verified once, on the
connection, and forgotten.  (2) and (3) are **archival** -- stored, relayed,
re-verified years later, and the provenance proof of the whole system.  A
quantum computer that appears in 2035 attacks records signed today; it does not
retroactively attack a ping signature that was verified in 2026 over a link that
has since closed.

That is the key insight for the recommendation: spend the post-quantum budget
on (2) and (3), where the records must outlive the algorithm, and be sparing with
(1), where the records do not.  A PQ frame header is *sometimes* the right
answer, but it is a bandwidth decision as much as a security one, and it should
not be made before the archival record format is fixed, because if the two are
coupled (as they are today, since the same key signs both) then changing one
forces changing both.

---

## 3. Candidate algorithms

Five algorithms are considered: three that are standardised and shipped in the
platform library, and two that are standardised but are not yet in it.

Implemented in OpenSSL 3.5, the version in Debian 13 *trixie* (the project's
target, per `Dockerfile`) and the version installed in this workspace:
ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).  Both are measured on this host,
in-process, over a 1,000-byte message.

Standardised or in draft but **not in OpenSSL 3.5**: FN-DSA (FIPS 206, from
Falcon) and ML-KEM (FIPS 203, which is not a signature and does not apply here).
FN-DSA is covered in section 3.2 because its size profile is the strongest case
for it and the reason it deserves a decision rather than a dismissal.

### 3.1 ML-DSA (FIPS 204, CRYSTALS-Dilithium)

Lattice-based signature.  The recommended general-purpose PQ signature.

| Variant | NIST category | Pub key (raw) | Sig (raw) | Sign | Verify |
|---|---|---|---|---|---|
| ML-DSA-44 | 2 | 1,312 B | 2,420 B | 0.65 ms | 0.13 ms |
| ML-DSA-65 | 3 | 1,952 B | 3,309 B | 0.89 ms | 0.19 ms |
| ML-DSA-87 | 5 | 2,592 B | 4,627 B | 1.12 ms | 0.28 ms |

Category 5 is the NIST designation for "at least as hard to break as AES-256",
the strongest symmetric standard.  That matches the project's existing
choice of AES-256-GCM for payload encryption and Argon2id at 512 MiB, which
are already at or above category 5.  **ML-DSA-87 is the category-5 ML-DSA choice**
(section 3.5 prefers it because it is in the platform library, not because it is
the smallest): category-2 or category-3 would be the weakest link in an
otherwise AES-256-class design, and FN-DSA-512 is out for the same reason.

Operational properties verified against libcrypto on this host:

- **Signing can be deterministic.**  By default OpenSSL's ML-DSA signing is
  hedged (randomised), producing a different signature each time; the
  `OSSL_SIGNATURE_PARAM_DETERMINISTIC` parameter makes it deterministic (tested:
  two signatures of the same message under the same key are byte-identical).
  This matters for DQVN because a node that re-signs the same `qsl` object must
  not produce a signature that a peer could mistake for a different one, nor
  burn entropy on every entry of a large QSL.
- **A context string is supported** (`OSSL_SIGNATURE_PARAM_CONTEXT_STRING`),
  but it must be passed as an *octet* string, not a UTF-8 string.  A UTF-8
  parameter is accepted by `EVP_PKEY_CTX_set_params()` with a success return
  and then silently does nothing: both a verify with the context and a verify
  without it succeed, so the domain separation is lost without any error.  Use
  `OSSL_PARAM_construct_octet_string`.  A context such as `dqvn-v1` is good
  practice and free.
- **The private key is recoverable from a 32-byte (256 bit) seed.**
  `OSSL_PKEY_PARAM_ML_DSA_SEED` yields the seed, and `EVP_PKEY_fromdata()` with
  that seed reconstructs the identical public key (tested).  This matters for
  the config file: an ML-DSA-87 PKCS#8 private PEM is 6,774 bytes, far too big
  to store comfortably; the seed is 32 bytes and the config can store that
  instead.
- **No pre-hashing.**  ML-DSA signs the message whole; passing a digest to
  `EVP_DigestSignInit` fails with "invalid digest".  DQVN already signs whole
  messages (the header signature is over the full concatenated string), so this
  is not a change, but it rules out reusing the RSA signing path unchanged.
- **`EVP_PKEY_id()` returns the ML-DSA NID** on a parsed key, so the existing
  algorithm-agnostic PEM dispatcher in `lib/src/crypto/KeyPair.cpp` can use the
  same `switch` shape it uses for Ed25519 and RSA.

### 3.2 FN-DSA (FIPS 206, from Falcon)

Falcon is a lattice signature from a different family than ML-DSA (NTRU, with a
short-signature construction rather than Dilithium's).  It is much smaller than
ML-DSA and SLH-DSA on both halves of the key material.  This is the size table
that matters for DQVN, and it is why FN-DSA is treated here as a real candidate
rather than a footnote:

| Parameter set | NIST category | Public key | Signature (padded) | Private key |
|---|---|---|---|---|
| FN-DSA-512 | 1 | 897 B | 666 B | 1,281 B |
| FN-DSA-1024 | 5 | 1,793 B | 1,280 B | 2,305 B |

Sources: the NIST PQC forum size table, reproduced in the Falcon specification
and in IETF `draft-ietf-cose-falcon`.  These are the published draft figures;
NIST has said the final FIPS 206 text may refine encoding details.

The signature figures are for the **padded** encoding, which is the one that
gives a fixed size.  Falcon's default compressed encoding is variable-length:
about 1,261 bytes on average for FN-DSA-1024 with a 1,462-byte maximum, and
about 652 bytes average for FN-DSA-512 with a 752-byte maximum.  The
constant-time encoding is larger again (1,577 bytes for FN-DSA-1024).  All the
DQVN figures in this report use 1,280 bytes, the padded size, because a
fixed-size signature simplifies the frame and the record format.  A DQVN
implementation that chose the compressed encoding would average slightly
smaller and incur the variable-length handling noted below.

Compare the category-5 sets directly:

```
                       public key   signature   both
ML-DSA-87                 2,592 B     4,627 B   7,219 B
SLH-DSA-SHA2-256s           166 B    29,792 B  29,958 B
FN-DSA-1024               1,793 B     1,280 B   3,073 B
```

FN-DSA-1024 is **2.3x smaller than ML-DSA-87 in total key material**, and its
1,793-byte public key is close to the 1,600-byte SPKI PEM of the 1,024-bit RSA
keys LoTW certificates carry today, so it is small by the standards the project
already accepts for trust material.  Measured through the
DQVN envelope model (section 4), a `ping_v1` frame is 1,960 bytes against
6,460 for ML-DSA-87, a `qsoSubmission_v1` frame with an Ed25519 header is 6,304 bytes
against 13,364, and a 3-signer `qsl_v1` is 17,032 bytes against 38,424.  If wire
size were the only criterion, FN-DSA-1024 would win outright.

**What it costs.**  The compactness comes with three problems, in increasing
order of difficulty for DQVN.

1. **Not in the platform library.**  OpenSSL 3.5 has no FN-DSA (verified on this
host: `openssl list -signature-algorithms` shows ML-DSA and SLH-DSA only).
There is no stdlib implementation to wrap the way `MlDsaKeyPair` wraps ML-DSA.
Every DQVN deployment would need a new dependency (the reference C
implementation, `liboqs`, or a provider package such as `oqs-provider`), and that
dependency would have to be vendored or packaged for Linux, macOS and Windows
(the three CI targets).  For a project whose build is a hand-rolled GNU make
framework with four `apt`-installable dependencies, adding a C++/AVX2 crypto
library with its own build system and no stable C ABI is a substantial increase
in supply-chain and portability risk.

2. **FIPS 206 is not final.**  As of this study the Initial Public Draft is
still in NIST's approval chain, with an expected publication window of late 2026
to early 2027.  The draft is known to be changing the scheme in ways that matter
to implementers (hedged signing rather than plain randomised, an External-mu
mode, a HashFN-DSA variant, salt sampling moved outside the repeat loop).  Any
implementation written today is against a moving target, and a wire format that
freezes an FN-DSA signature encoding before the FIPS text settles risks a
signature that later versions cannot verify.  This is exactly the failure mode
`proposal.md` Part 5 item 2 warns about for the hash: once the wire format is
fixed, it is fixed for every record already stored.

3. **The implementation is fragile.**  Signing speed is not a problem: the
published figures for FN-DSA-1024 are roughly 0.5-5 ms depending on
implementation (the reference implementation on a modern x86 core is about
1-2 ms, with a long tail when the rejection sampler loops), against 1.1 ms for
ML-DSA-87.  That is acceptable for DQVN's usage.  The concern is correctness.
Falcon's signing samples from a discrete Gaussian and uses floating-point
arithmetic, and its side-channel and fault-attack surface is harder to get
right than ML-DSA's; NIST's own guidance treats Falcon as the harder of the two
to implement safely.  Keys in DQVN are long-lived and sign both
attacker-chosen and user-chosen data, so an implementation bug is not
hypothetical.  A constant-time implementation exists (the CT encoding in the
size note above), but it is a dependency DQVN would be trusting rather than
writing.

**Verdict.**  FN-DSA-1024 is the best wire format of the candidate set and the
worst dependency.  It should be the **next algorithm behind ML-DSA-87**, named
in the agility plan so that a future move is a parameter change, and adopted if
and when (a) FIPS 206 is final, (b) a vetted implementation ships in or
alongside OpenSSL on the three CI platforms, and (c) the wire size of ML-DSA-87
proves to be the binding constraint on a real network.  The agility work in
section 6 is what makes that a cheap decision later instead of a hard fork, so
it is the right thing to do now regardless of which algorithm wins.

One FN-DSA property is worth recording now: its default compressed signature
encoding is *variable length* (the size note above).  If it is ever adopted,
either the protocol mandates the padded encoding, so the length is fixed and a
malformed signature is detectable, or every frame must accept the compressed
range.  DQVN already treats a signature as an opaque base64 blob, so either is
workable, but a future key-id or fixed-offset scheme must not assume a fixed
signature size.  Mandating padded is the simpler choice and the one this report
assumes.

### 3.3 SLH-DSA (FIPS 205, SPHINCS+)

Hash-based signature.  Its security rests only on the security of SHA-2 or
SHAKE, so it is the conservative fallback if lattice cryptography is later
found weak.  The cost is size and signing time:

| Variant | Pub key | Sig | Sign | Verify |
|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 122 B | 7,856 B | 319 ms | 0.37 ms |
| SLH-DSA-SHA2-256s | 166 B | 29,792 B | 592 ms | 0.81 ms |

The public key is *tiny* (122 B, comparable to Ed25519's 113 B PEM), which makes
SLH-DSA superficially attractive for a node discovery response full of node
keys.  But its signature is 1.7x to 6x ML-DSA-87 and 6x to 23x FN-DSA-1024,
and a 592 ms signature is 500x the cost of an ML-DSA-87 signature and 15,000x
an Ed25519 one.  For a
network where users hash a thousand QSOs with Argon2id, 592 ms per signature
would be lost in the noise, but for a node signing thousands of QSL entries it
is a real throughput ceiling.  **SLH-DSA is the right conservative fallback to
name in the agility plan, not the right primary choice.**

### 3.4 ML-KEM (FIPS 203) is irrelevant here

ML-KEM is a *key encapsulation* mechanism.  DQVN's transport is deliberately
unencrypted (`protocol.md:13-15`, because content encryption is illegal on ham
radio), and the QSO payload encryption uses a key *derived* from Argon2id, not
exchanged.  There is nothing to encapsulate.  ML-KEM belongs to a future
optional encrypted transport between nodes on the internet, not to this
question.  Noted only so the report does not appear to have missed it.

### 3.5 Recommendation: ML-DSA-87 primary, FN-DSA-1024 first alternate

ML-DSA-87 is the strongest standardised PQ signature available in the platform
library, matches the category of the rest of DQVN's cryptography, is fast enough
for every DQVN operation, and has the operational ergonomics (deterministic
mode, seeds, context strings) that make it manageable.  Its weakness is size:
it is 2.3x FN-DSA-1024, which is the reason section 4 is uncomfortable.

Name **FN-DSA-1024** in the protocol as the designated size-efficient
alternative, to be adopted when FIPS 206 is final and a vetted implementation
ships with the platform toolchain (section 3.2).  Name **SLH-DSA-SHA2-256s** as
the designated conservative alternative for the day lattice cryptography itself
is questioned, since it depends only on SHA-2.  The three choices are a
deliberate spread: ML-DSA is the available-and-standard choice, FN-DSA is the
small choice, SLH-DSA is the hash-only choice.  An agility plan that can move
between them is worth more than any one of them.

---

## 4. The cost of post-quantum signatures on the wire

All figures below are measured with a Python model of the existing JSON
envelope (compact JSON, URL-safe base64, then deflate level 9 in a raw stream,
exactly the scheme of `docs/payload-compression.md`).  Every figure is a
**complete frame**: the whole header including its signature, plus the payload
field including its base64 and deflate encoding, in bytes on the wire.  Rows
are not comparable across tables unless both are framed the same way, so the
tables below state which signatures are Ed25519, ML-DSA-87, or FN-DSA-1024.
The FN-DSA figures are the same model applied to the published FIPS 206 sizes;
no FN-DSA library was available to measure, so they are projections from the
key sizes, not observations.

### 4.1 Per-frame header signature

The header signature is paid on **every frame**, including heartbeats.  This
is the dominant cost and the reason PQ identity cannot be added casually.

```
Message                 Ed25519   FN-DSA-1024   ML-DSA-87   ML87 / Ed
----------------------------------------------------------------------
ping_v1                     320        1,960        6,460        20x
goodbye_v1                  408        2,052        6,552        16x
nodeHello_v1              1,536        6,424       12,452         8x
nodeDiscoveryResp(32)     4,004      104,908      155,408        39x
nodeDiscoveryResp(100)   10,112      321,680      469,288        46x
```

A connection that exchanges a `nodeHello_v1` and then pings every 60 seconds
sends, per hour, about 60 heartbeats.  Under Ed25519 that is ~19 KB; under
ML-DSA-87 it is ~388 KB, a 20x increase on the lowest-value traffic the network
carries.  Under FN-DSA-1024 it is ~118 KB, a 6.1x increase.  On a 1,200-baud
packet radio link (a stated future transport, Release 2.0), 388 KB is roughly 45
minutes of continuous transmission for pings alone; 118 KB is roughly 14
minutes.  Both are far above Ed25519, which is the point: **no post-quantum
algorithm makes a per-frame header signature cheap**, FN-DSA only makes it
less catastrophic.

Hybrid frames (section 5.1) are omitted from this table for width.  They are
1.4% larger than PQ-only for ML-DSA-87 and 2.0% larger for FN-DSA-1024, because
either PQ signature dwarfs the extra 64-byte Ed25519 signature.

### 4.2 Per-QSO submission

Each QSO produces three `qsoSubmission_v1` frames, one per timestamp bucket, each carrying
the full `publicKey` and `signature`.  Full frames, deflated and base64-encoded:

```
record signature            one frame   per QSO (3 frames)
Ed25519 record (as today)       1,116                 3,348
FN-DSA-1024 record              6,304                18,912
FN-DSA-1024 record, key by id   3,060                 9,180
FN-DSA-1024 record, PQ header   8,024                24,072
ML-DSA-87 record               13,364                40,092
ML-DSA-87 record, key by id     8,756                26,268
ML-DSA-87 record, PQ header    19,812                59,436

Header signature is Ed25519 unless the row says otherwise.
```

The public key is embedded *three times* because the payload is flat per frame.
Dropping it to a key *id* (a hash of the SPKI, resolved from a key directory or
from the hello) removes about 4.7 KB per QSO frame with ML-DSA-87 and about
3.2 KB with FN-DSA-1024, at the cost of a key lookup path that does not exist
yet.  Even so, an ML-DSA-87 QSO is 12x an Ed25519 QSO on the wire when only the
record signature is PQ, and 18x when the header is too; FN-DSA-1024 is 5.6x and
7.2x respectively.  The 5-minute bucket triple means the network stores three
copies of the same key and signature per QSO; with ML-DSA-87 that is 3 x 6 KB of
overhead per contact, with FN-DSA-1024 3 x 3 KB.  **This is where FN-DSA pays
off most**: it cuts the per-QSO cost of a PQ record by more than half.

### 4.3 QSL notices

A QSL accumulates one signature and public key per signing node.  Full frames,
deflated and base64-encoded.  "Ed header + PQ entries" keeps the frame header
Ed25519 and signs the `signedBy` entries with the named algorithm, embedding
each signer's public key; "(ref)" encodes the key by id instead.  The ML-DSA-87
columns are as measured; the FN-DSA-1024 row is the same model on the FIPS 206
sizes.

```
entries   all Ed25519   ML-DSA-87    ML-DSA-87 (ref)   FN-DSA-1024
-------------------------------------------------------------------
1                 880       13,196              8,516         6,100
3               1,308       38,388             24,360        17,032
5               1,708       63,572             40,116        28,388
10              2,688      126,568             79,344        54,652
32              6,988      403,392            252,376       172,740
```

A QSL with 32 signers is 403 KB under ML-DSA-87 entries with an Ed25519 header,
against 7 KB today -- a 58x increase.  FN-DSA-1024 is 173 KB, 25x today and
**2.3x smaller than ML-DSA-87**, the same ratio as the raw key material.  At 3
signers per QSL and one QSL per QSO, a node that validates 10,000 QSOs generates
roughly 0.38 GB of QSL payloads under ML-DSA-87 and 0.17 GB under FN-DSA-1024,
and every node relays them.  Key-by-reference more than halves the ML-DSA-87
cost, because the embedded key is the larger half of each entry, and would save
proportionally less for FN-DSA-1024 (whose key is smaller relative to its
signature); it requires a key directory the protocol does not have.

The 1 MiB frame limit also becomes a *functional* limit:

```
entry type        Ed25519    FN-DSA-1024   ML-DSA-87
qsl signature      ~2,920          ~182        ~80
node entry         ~3,260          ~293       ~212
```

Under Ed25519 no realistic message comes close to the cap.  Under ML-DSA-87 a
`qsl_v1` with more than ~80 signers, or a `nodeDiscoveryResp_v1` listing more
than ~212 nodes, exceeds it; FN-DSA-1024 more than doubles those ceilings, to
roughly 182 and 293, and stays clear of the problem for any realistic message.
That failure mode is a framing violation that closes the connection
(`protocol.md:80-89`), not a graceful "too many signers".  Chunking (deferred at
`protocol.md:69-73`) would be required, or an in-band per-message cap that
refuses such a message with an `error_v1`.  **FN-DSA-1024 avoids needing that
mechanism at all.**

Deflate cannot rescue any of this.  The report's working assumption -- "zlib
savings is approximately 25% on a PEM-encoded key" -- is confirmed for the
*public key*: a 3,595-byte ML-DSA-87 PEM compresses to 2,745, a 23.6% saving
(the same 23.6% holds for ML-DSA-65, and 23.5% for FN-DSA-1024; Ed25519's
113-byte PEM saves 17.7%, or 20 bytes, and SLH-DSA's 122-byte PEM 16.4%).  But
the saving applies to the key only.  A **signature** is pseudorandom and does not compress at all:

```
ML-DSA-87 raw signature   4,627 B -> deflate 4,632 B (grows)
ML-DSA-87 b64 signature   6,172 B -> deflate 4,654 B (only undoes base64)
```

The deflate saving on a base64 signature is entirely the base64 overhead being
removed (the 4/3 ratio); the entropy itself is incompressible.  In a QSL full of
distinct signatures, deflate recovers the key-framing saving and the base64
saving and nothing more.  So **the payload-compression win that makes large
discovery responses cheap under Ed25519 does not carry over to post-quantum
signatures.** This is the single most important measurement in this report.  The
compression report's headline savings (89-96% on discovery responses) came from
node records whose keys were all identical in its model, so deflate could
deduplicate them almost entirely.  With a distinct key per node --
which is what a real network has, and what the measurement here uses -- those
same Ed25519 responses still compress well (roughly 75-82%) because the JSON
structure repeats, but once the keys are 3.6 KB ML-DSA-87 PEMs, or 4.6 KB
signatures in a QSL, the incompressible part dominates and only the base64 and
framing overhead (about 25%) is recoverable.

### 4.4 The archival record is where PQ is affordable

Splitting the two signatures apart is what makes the numbers work.  If the
frame header stays Ed25519 (64-byte header signature) and only the QSO and QSL
entries carry a PQ signature, the archival proof is protected at a fraction of
the cost of a fully PQ frame.  From the tables above, for ML-DSA-87:

- a QSL with 3 signers is 38,388 bytes instead of 44,548 fully PQ (and 1,308
  today), so the frame header's PQ signature is worth 6.1 KB of an already
  38 KB message -- about 14%;
- a QSO is 40,092 bytes instead of 59,436 fully PQ (and 3,348 today), so the
  header's PQ signature is worth 19 KB, a third of a PQ QSO.  Unlike the QSL
  case, the QSO's per-frame header is a significant fraction because the
  payload is small.

The same split with FN-DSA-1024 is cheaper enough that the header matters less
in absolute terms: a 3-signer QSL is 17,032 bytes with an Ed25519 header against
18,544 for a fully PQ frame, and a QSO is 18,912 against 24,072 bytes per QSO.
The archival record the network must keep for decades is then 2.3x smaller than
the ML-DSA-87 record and 5.6x the Ed25519 record, which is the best trade the
candidate set offers.

This is the shape the recommendation takes: the cheap-but-ephemeral signature
stays cheap, and the expensive-but-archival signature is the one that goes
post-quantum.  The split saves the most where messages are small and frequent,
and costs nothing where they are large and rare.  The choice of algorithm for
the archival signature is then a separate decision: ML-DSA-87 today because it
is available, FN-DSA-1024 when it is standardised and packaged.

---

## 5. Side-by-side: hybrid vs. wholesale switch

Two shapes are possible for supporting PQ on the frame signature.

### 5.1 Hybrid (Ed25519 plus a PQ algorithm, both, on every frame)

The safety argument for hybrid is real: if the PQ algorithm is later broken, the
Ed25519 signature still holds, and vice versa.  Measured, the cost is almost
nothing *relative to PQ-only*, whether the frame header or only the record
signatures go PQ:

```
                         PQ-only     hybrid   hybrid / PQ-only
ML-DSA-87:
  ping_v1                  6,460      6,548         1.4%
  qsoSubmission_v1, 3 frames        59,436     60,192         1.3%
FN-DSA-1024:
  ping_v1                  1,960      2,048         4.5%
  qsoSubmission_v1, 3 frames        24,072     24,876         3.3%
```

The hybrid frame is 1.3% to 4.5% larger than PQ-only because either PQ signature
dwarfs the 64 bytes the extra Ed25519 signature adds; it doubles the per-frame
verification work, still microseconds.  The 20x problem is *any* PQ in the frame
header, not the hybrid in particular, and FN-DSA reduces it to about 6x.  So the
honest statement is: **if the frame header ever moves to PQ, move to hybrid** --
the second signature is nearly free insurance.  The argument against hybrid
frames is not size; it is that the cost, whatever the algorithm, should not be
paid for ephemeral signatures yet.

### 5.2 Wholesale switch (Ed25519 -> one PQ algorithm)

Cheaper on the wire than hybrid by the 1.3% to 4.5% above, and simpler to
implement.  But it is a one-way door if done without agility: a verifier that
drops Ed25519 cannot verify any Ed25519 record already in the store.  The honest reading is that a
"wholesale switch" that preserves compatibility with existing records is *by
definition* a coexistence scheme in the verifier; the only question is whether
the wire allows the old algorithm.  A wholesale switch of the *wire* (refuse
Ed25519 frames) is possible only on a network that has never run Ed25519
publicly.  DQVN is pre-1.0 and the `main` network does not exist yet, so the
frame header could in principle switch before launch.  But the same code signs
the archival QSOs, so a frame switch that also changes the archival format is a
one-time migration -- compatible with "before launch", incompatible with "after
beta".

### 5.3 Mixed: Ed25519 frame header, PQ archival QSO/QSL

This is the shape the recommendation takes.  The frame header stays Ed25519
(cheap heartbeats, small discovery, no per-frame tax).  The QSO submission and
QSL entry signatures -- the archival ones -- gain an algorithm tag and a version,
so a QSO signed with ML-DSA-87 or FN-DSA-1024 is carried alongside Ed25519 QSOs
and both verify.  "Wholesale switch" of assets on the disk happens at the
*record* level: the QSO is the unit that is versioned (`proposal.md`, Milestone
10), not the network.

This is not a perfect answer: a quantum attacker who forges a frame header can
still inject a message, because the header proves the *sender of the frame*,
not the *author of the QSO*.  But the header's guarantee is only that a
peer signed the frame this connection carried; the QSO's own signature is what
binds the record to the callsign.  An attacker who forges the header but cannot
forge the QSO signature can inject garbage that no node will validate into a
QSL.  That is a degradation, not a break of the trust model.

---

## 6. Why the existing code makes this harder than it should be (and the fix)

### 6.1 The identity key type is hard-wired across seven files

`protocol.md:50-56` states "Ed25519 is the only identity algorithm".  The code
enforces it concretely:

- `crypto::KeyPair` is an abstract base with `Ed25519KeyPair` and `RsaKeyPair`
  subclasses, and an algorithm-agnostic `load_public_key_pem()` dispatcher
  (`lib/src/crypto/KeyPair.cpp:110-152`).  Adding `MlDsaKeyPair` is a ~250-line
  subclass plus a case in the dispatcher; that part is clean.
- But seven files type the *concrete* `Ed25519KeyPair` rather than the base
  (fourteen sites): `EstablishedMessageHandler.cpp:240,251`; `OutboundConnectionManager.cpp`
  lines 72, 76, 1659, 1668, 1892; `PeerConnection.cpp` lines 674, 812, 1608,
  1618; `Message.cpp:476`; `config/Config.cpp:1577,1591`; `dqvn-node.cpp:476`;
  `dqvn-client.cpp:191,274`.  `ComponentState` correctly stores a
  `shared_ptr<crypto::KeyPair>` (`ComponentState.h:215`), so the state is ready;
  the loaders and local temporaries are not.
- `Message.cpp:476` (`invalid_hello_public_key_detail`) uses
  `Ed25519KeyPair::load_public_key_pem()` as its identity check.  That is the
  single gate that decides whether a hello is valid, and it refuses anything
  that is not Ed25519 by construction.

The fix is mechanical: replace the concrete types with `crypto::KeyPair` and the
concrete loader with the algorithm-agnostic `KeyPair::load_public_key_pem()`.
That refactor is **worth doing regardless of PQ**, because it is exactly the
agility the protocol lacks today, and it is a precondition for any algorithm
change, hybrid or wholesale.

### 6.2 There is no algorithm tag on the wire

Every signature is a bare base64 blob, and the algorithm is implied by the key
that verified it.  That works only while there is exactly one algorithm.  A
post-quantum signature cannot be added without either (a) an explicit
algorithm field, or (b) inferring the algorithm from the key PEM's SPKI OID and
requiring the pair (key, signature) to agree.  (b) is possible with libcrypto
(`EVP_PKEY_id()` after parse tells you the type) and needs no wire change for
the *key*; but the verifier still has to be told which schemes are acceptable
before it parses an untrusted key, and the signature encoding must be
disambiguated.  The clean answer is an explicit `sigAlg` field next to every
signature that can be of a new type.  Adding fields to a message type is an
additive, non-breaking change (`protocol.md:31-34`: "Additive changes ... may
occur without changing the message type version"), so adding `sigAlg` is cheap
and does not force `qso_v2`/`qsl_v2`.

### 6.3 The QSO record has no algorithm tag and is versioned only by integer

`qsoSubmission_v1` has a `version` field (`lib/src/Qso.cpp`, `kQsoVersion = 0`) but no
algorithm tag.  A verifier sees `signature` and `publicKey` and must infer the
algorithm from the key.  That is workable, but it means the *publicKey field
itself* is the algorithm declaration, and the frame must therefore always carry
the key, not just a key id (section 4.2).  If a key-id scheme is ever wanted
(to remove the 3x key duplication in a QSO), the algorithm must be declared
independently.  Recommend `sigAlg: "ed25519" | "ml-dsa-87"` alongside
`publicKey` starting now, so the field exists before it is needed.

### 6.4 The config file's identity is an Ed25519 PEM

`Config::generate_node_identity()` (`Config.cpp:1577`) and the client equivalent
generate an `Ed25519KeyPair` and store `private_key_pem()`.  An ML-DSA-87 private
key is 6,774 bytes as PKCS#8 PEM.  A 32-byte seed is the right storage form
(verified: `EVP_PKEY_fromdata()` reconstructs the identical key, section 3.1).
The config format therefore needs `keyAlgorithm` plus either the seed or the
PEM, and the migration path for existing Ed25519 configs (which have neither
field) is "absent means ed25519".

### 6.5 The TOFU key cache is keyed by PEM equality

`PeerCache` stores `pubkey` as a string and compares it for equality
(`PeerCache.cpp:437-474`).  Under ML-DSA-87 that is a 3,595-byte string per peer
persisted and rewritten in the caches JSON.  It works, but it is large.  A
migration that changes a peer's key algorithm would look like a TOFU violation
(the stored PEM does not equal the new one) and be refused as
`ERR_NODE_AUTH_FAIL`.  Any algorithm migration must deliberately permit an
identity to change its key algorithm under a controlled rule.  Note that
"same identity, different signature algorithm" is possible in principle -- a
key is a key -- but DQVN's id is not the key, it is an opaque `N_`/`C_` name
bound to the key by TOFU, so the binding is what changes and the TOFU cache
must be told to accept it.  This is a strong argument for deciding the
identity-vs-archive split *before* any public network exists.

### 6.6 The frame budget and 1 MiB limit

`kMaxFrameSize = 1 MiB` (`OutboundConnectionManager.h:583`,
`PeerConnection.h:127`).  Under Ed25519 no message comes close.  Under
ML-DSA-87 a `qsl_v1` with more than ~80 signers, or a `nodeDiscoveryResp_v1`
listing more than ~212 nodes, exceeds it (section 4.3); FN-DSA-1024 raises those
ceilings to roughly 182 and 293, so the problem is much smaller with it.  The
*failure* if
reached is a framing violation that closes the connection
(`protocol.md:80-89`), not a graceful "too many signers".  The protocol needs
either a chunked-frame mechanism (deferred at `protocol.md:69-73`) or a
per-message cap that refuses an oversized message in-band.  This is independent
of PQ but becomes urgent if PQ signatures are adopted.

---

## 7. Performance

Measured in-process (no process startup), 1,000-byte message:

```
Algorithm      keygen     sign      verify   vs Ed25519 verify
Ed25519        0.039 ms  0.039 ms  0.101 ms     1x
ML-DSA-44      0.103 ms  0.649 ms  0.133 ms    1.3x
ML-DSA-65      0.176 ms  0.888 ms  0.185 ms    1.8x
ML-DSA-87      0.255 ms  1.120 ms  0.276 ms    2.7x
SLH-DSA-128s  41.2 ms   319.9 ms   0.374 ms    3.7x
FN-DSA-1024      n/a       n/a       n/a       n/a
```

FN-DSA-1024 cannot be measured on this host (no implementation), and the
published figures vary widely by implementation.  The reference implementation
signs a short message in roughly 1-2 ms on a modern x86 core, with a long tail
when the rejection sampler loops, and verifies in under 0.2 ms.  That is close
enough to ML-DSA-87 that signing speed is not the deciding factor; **wire size
is**, and FN-DSA wins it by 2.3x.

ML-DSA-87 verification is 2.7x Ed25519 verification, and FN-DSA-1024 verification
is comparable or better.  For a node that verifies every relayed frame, this is
a real but modest increase.  The dominant cost in the *current code* is not the
verify: it is that each message re-parses the
peer's PEM (`EstablishedMessageHandler.cpp:240`), measured at 0.016 ms for
Ed25519 and 0.037 ms for ML-DSA-87 per parse.  That is already a defect worth
fixing for Ed25519; it becomes a bigger one under PQ.  A cached `KeyPair` per
connection (parsed once at hello) removes the per-message parse entirely.  That
is an independent, worthwhile cleanup.

For the archival operations the cost is negligible: a user hashes Argon2id at
512 MiB three times per QSO, which is 250 ms-class work per hash; an ML-DSA-87
signature at 1.1 ms is invisible beside it.  A node signing 1,000 QSLs adds
~1.1 s with ML-DSA-87 against ~0.04 s with Ed25519.  **Performance is not the
reason to hesitate; wire size is.**

---

## 8. Recommendation

### 8.1 Now (independent of the PQ decision)

1. **Refactor the concrete `Ed25519KeyPair` call sites to `crypto::KeyPair`**
   (section 6.1).  This is the algorithm-agility the protocol lacks and is
   needed for any algorithm change.  It has no wire effect.
2. **Cache the parsed peer key per connection** instead of re-parsing the PEM
   on every frame (section 7).  No wire effect, immediate speedup.
3. **Add `sigAlg` (and optionally `keyId`) to `qsoSubmission_v1` and to `qsl_v1`'s
   `signedBy` entries** as additive fields (section 6.3), defaulting to
   `"ed25519"` when absent.  This costs ~20 bytes per signature today and makes
   a PQ record possible without a message version bump later.
4. **Add `keyAlgorithm` to the config identity** and accept the seed form for
   ML-DSA identities (section 6.4), defaulting to `"ed25519"` when absent.

### 8.2 When a migration trigger appears

A "trigger" is one of: ARRL or a major logging program announces PQ keys; a
credible quantum threat timeline of under ~15 years is endorsed by NIST or a
major national body; or the project's own threat model stops listing "quantum
computing threats" as out of scope (`proposal.md:520`).

Then, and not before:

1. **Adopt a PQ algorithm for new QSO submissions and QSL entries**, with
   `sigAlg: "ml-dsa-87"` (or `"fn-dsa-1024"` if it is available by then; see
   below).  Old records keep `sigAlg: "ed25519"` (or absent) and continue to
   verify with Ed25519.  This is the record-level "wholesale switch": the
   *format* moves, the *network* does not fork.  Which algorithm is a separate
   choice, and the agility work is what keeps it cheap: ML-DSA-87 if FN-DSA is
   still not packaged, FN-DSA-1024 if it is, because the archival record is
   2.3x smaller and the QSL-relay bandwidth is the biggest cost the network
   carries.
2. **Keep the frame header signature Ed25519** unless the trigger is severe
   enough to accept the heartbeat growth (20x for ML-DSA-87, 6x for
   FN-DSA-1024).  If it is, switch the frame header as a single, network-wide,
   versioned protocol change (`nodeHello_v2` / `clientHello_v2` declaring the
   frame signature algorithm), planned as the one unavoidable hard fork.  Ship
   it **hybrid** (both signatures): it is 1.3% to 4.5% larger than PQ-only and
   removes the risk of a single-algorithm break.
3. If FN-DSA is chosen for the archival record, its own standard must be final
   first (FIPS 206), and its signature encoding must be pinned by a version tag
   on the record so that a later FIPS text revision cannot strand the records
   already stored.
4. **Name SLH-DSA-SHA2-256s as the fallback** in the protocol's algorithm list,
   so a second post-quantum move is a parameter change, not another fork.

### 8.3 Do not

- Do not store an ML-DSA private key as PKCS#8 PEM in the config (6,774 B);
  store its 32-byte seed, or the project will have a 7 KB config file per
  identity.
- Do not rely on deflate to make PQ signatures smaller; measurement shows it
  only removes the base64 overhead, never the signature entropy (section 4.3).
- Do not put an ML-DSA-87 signature on every frame without also solving the
  `nodeDiscoveryResp_v1` (~458 KiB at 100 nodes) and `qsl_v1` (~394 KiB at 32
  signers with an Ed25519 header, ~391 KiB at 3 signers fully PQ) frame-size
  problems first; they approach the 1 MiB frame limit.  FN-DSA-1024 keeps them
  at ~314 KiB and ~169 KiB, which is not the same problem.
- Do not adopt FN-DSA on the strength of its size alone before FIPS 206 is
  final and a vetted implementation is packaged for all three CI platforms.
  Section 3.2 lists the three reasons: no OpenSSL support, an unsettled
  standard, and a harder-to-implement algorithm.
- Do not assume the payload-compression savings carry over.  They are mostly
  the deduplication of small, repeating Ed25519 keys; PQ keys are large and
  distinct, and only about 24% of them is recoverable (section 4.3).

---

## 9. Effort estimate

| Task | Size | Why |
|---|---|---|
| `MlDsaKeyPair` subclass + dispatcher case | ~250 lines | Fluent with `Ed25519KeyPair` |
| `FnDsaKeyPair` subclass, if FN-DSA is adopted | ~300 lines + a new dependency | Section 3.2 lists the cost |
| Concrete Ed25519 sites -> `crypto::KeyPair` | ~80 lines changed | Mechanical (section 6.1) |
| Cache parsed peer key per connection | ~100 lines | Removes per-frame PEM parse |
| `sigAlg` / `keyId` on qso/qsl, `keyAlgorithm` in config | ~150 lines + tests | Additive, compatible |
| Config seed storage + Ed25519 default | ~60 lines | Needed for PQ identity |
| Chunked frames (if PQ frame sig is ever adopted) | large, deferred | Only if 1 MiB is a real limit |

Files touched by the ML-DSA row and the three below it: `crypto/MlDsaKeyPair.{h,cpp}`,
`KeyPair.cpp`, `lib/crypto.mk`, `Message.{h,cpp}`, `Qso.cpp`, `Config.{h,cpp}`,
`EstablishedMessageHandler.cpp`, `OutboundConnectionManager.cpp`,
`PeerConnection.cpp`, `protocol.md`.

The two refactors and the two format items are worth doing now and are
independent of PQ.  The FN-DSA row is contingent on FIPS 206 and packaging and
is *not* recommended yet; a chunked frame mechanism (last row) is only needed if
ML-DSA-87 becomes the frame signature, and FN-DSA-1024 would make it
unnecessary.

---

## 10. Open questions for the project

1. **Frame signature or record signature first?**  This report recommends the
   record first.  If the project's threat model weights "an attacker who can
   forge a frame header can inject any message" more heavily than the 20x
   heartbeat cost, then the frame signature should move first, and the
   recommendation flips (and the gap narrows with FN-DSA-1024, at 6x rather than
   20x).  That is a judgement for the owner.
2. **Hybrid archival records?**  A QSO could carry both an Ed25519 and a PQ
   signature.  It halves the risk of an algorithm break during the transition
   and costs only the extra signature, not a larger record.  Worth a decision
   when the trigger arrives.
3. **ML-DSA-87 or FN-DSA-1024 for the archival record?**  This is the
   question this revision adds.  FN-DSA-1024 is 2.3x smaller and its wire
   format is the best of the set, but it is not in OpenSSL, its standard is a
   draft, and it is harder to implement safely (section 3.2).  The report
   recommends ML-DSA-87 now and FN-DSA-1024 when the three conditions in
   section 3.2 hold, but if the archival record size on a ham-radio link is
   judged the more urgent constraint, the answer inverts.  Decide when the
   trigger arrives, and decide it *once*, since a record format is hard to
   change.
4. **Key id vs. embedded key.**  Removing the 3x public-key duplication in a
   QSO (section 4.2) requires a key directory.  The peer cache could serve, but
   only for peers already known, and a newly seen QSO submitter's key has no
   cache entry.  So embedded-key is likely to stay, which means the 3x
   duplication stays; with ML-DSA-87 that is 6 KB per QSO of key, 18 KB per QSO
   total, and with FN-DSA-1024 3.6 KB and 11 KB.  A shared-key-per-QSO encoding
   (one key, three signatures) would remove 2/3 of it, and is worth considering
   *now* while the format is still v0.  The callsign key this depends on does
   not exist yet (it is upcoming work, a known requirement); settling the
   encoding before that lands is cheaper than changing it after.  The
   credential-resolution method this needs is the same one `docs/todo.md`
   records for asking peers about unknown ids, so the two questions should be
   decided together.
5. **Deterministic versus hedged ML-DSA signing.**  Deterministic is the
   natural fit for DQVN (reproducible archival records), but it removes the
   fault-attack hedging randomisation provides.  For QSL signatures a node
   produces without a fault path, deterministic is fine; for user-facing QSO
   signing, hedged may be safer.  Decide per signature type.
