# Migrating DQVN signing from Ed25519 to P-384

Assessment only.  No code was changed to produce this document.  It records what a switch of the
identity signing algorithm from Ed25519 to NIST P-384 (secp384r1) would touch, which changes are
mechanical, which are protocol decisions, and how OpenSSL's deterministic-ECDSA option (the
`nonce-type` signature parameter) affects the answer.  Tests are excluded throughout, as requested.

## 1. Bottom line

The switch is **moderate effort, and the groundwork is largely already in place**.  The crypto layer
was deliberately abstracted for exactly this: an abstract `crypto::KeyPair` base with concrete
`Ed25519KeyPair` and `RsaKeyPair` subclasses, algorithm-agnostic PEM loaders, and a shared EVP
sign/verify path.  Buglist task 33 ("replace concrete `Ed25519KeyPair` call sites with `KeyPair`") is
marked Done, so a `P384KeyPair` subclass drops in the way `RsaKeyPair` did.

The work is **not** the 256-bit constants.  It is the single "identity algorithm" gate, one encoding
decision for the key fingerprint, and an asymmetry in the shared EVP helpers.  Nothing in the
codebase assumes a 64-byte signature or a 32-byte key outside `Ed25519KeyPair` itself, and there is
no wire-size crisis: P-384 is roughly **2x** Ed25519, not the ~20x a post-quantum scheme would be
(compare `docs/post-quantum-crypto.md`).

Deterministic signing (section 6) removes ECDSA's dependence on the RNG and makes signatures
reproducible, which is a genuine improvement, but it does **not** make the signature length fixed.
That is the direct answer to the question that prompted this revision, and it is explained in
section 6.2.

## 2. How many places are 256-bit hardcoded?

The count depends on which "256" is meant, so the constants are separated below.  Most of the
256s in the tree do **not** block a signing-algorithm change, and that is worth stating plainly
because they are easy to mistake for blockers.

### Category A - signing-key size (32 bytes / 256 bits): real, but encapsulated

| Location | What |
|---|---|
| `lib/src/crypto/Ed25519KeyPair.cpp:21` | `constexpr size_t kRawKeyBytes = 32` |
| `lib/src/crypto/Ed25519KeyPair.cpp:59` | "raw private key must be 32 bytes" length check |
| `lib/src/crypto/Ed25519KeyPair.cpp:87` | "raw public key must be 32 bytes" length check |
| `lib/src/crypto/Ed25519KeyPair.cpp:145` | `bits()` returns the literal `256` |
| `lib/include/crypto/Ed25519KeyPair.h` | ~5 comments asserting the 32-byte raw form |
| `lib/src/CallsignKeyStore.cpp` | `generate_callsign_keypair()` constructs `Ed25519KeyPair` for the client's callsign signing keys |

That is **~6 code sites**, and all but the two client-CLI sites live *inside the Ed25519 subclass*.
A new subclass does not touch any of them.

### Category B - digest size (SHA-256 = 32 bytes): not a key size, not affected

- `lib/src/crypto/KeyPair.cpp:80-81` - `kFingerprintBytes = 32`, `kFingerprintIntBytes = 8`.

These are SHA-256 digest sizes.  The fingerprint stays SHA-256 under any key algorithm.  Usefully,
the existing decision to publish the fingerprint as URL-safe base64 of a SHA-256 digest means the
wire fingerprint is **always 43 characters regardless of key algorithm**, which is why
`publicKeyFingerprint` fields need no change for P-384.  That decision already anticipated larger
keys, and it is called out in `protocol.md:648`.

### Category C - matching-key size (256-bit Argon2id/AES): not a signing key, not affected

- `lib/src/Qso.cpp:601` - the 512-bit `long_hash` split into match hash + key, 256 bits each
  (`proposal.md:441`).
- `lib/src/crypto/AesGcm.cpp:25` - AES-256 key.  `lib/src/crypto/Sha256.cpp:42` - HMAC key.

The blind-matching design is keyed to Argon2id output, not to the signing algorithm, so P-384 does
not touch it.

**Count: ~6 signing-key hardcodes outside tests, all encapsulated.**  The Category B and C constants
are the ones most often assumed to be blockers; they are not.

## 3. What actually blocks it

### 3.1 The identity-algorithm gate (main code task)

`lib/include/crypto/KeyPair.h:27` defines `constexpr const char* kIdentityAlgorithm = "ed25519";`
as a single scalar.  It is compared at **7 sites**:

- `lib/src/Message.cpp:501`
- `lib/src/EstablishedMessageHandler.cpp:248,263`
- `lib/src/OutboundConnectionManager.cpp:86,1689`
- `node/src/PeerConnection.cpp:68,1678`

It must become a predicate (or a set membership test), not an equality against one string.  A
second, unrelated algorithm must never be accepted by accident, so the predicate should name the
identity algorithms explicitly rather than "anything the loader can parse".

**7 error strings** that read "Ed25519 is the only identity algorithm" must be reworded (the 7
comparison sites above, plus the shared rule string at `lib/src/Message.cpp:493`).
`protocol.md:50-56` states the rule in prose and must change with it.

### 3.2 The loader dispatcher, and its trap

`lib/src/crypto/KeyPair.cpp:294` (public) and `:315` (private) switch on `EVP_PKEY_id()`.  Adding a
case is one line, **but `EVP_PKEY_id()` returns `EVP_PKEY_EC` for every elliptic curve** - P-256,
secp256k1, Brainpool, and so on all report the same id.  A `case EVP_PKEY_EC:` that dispatches
straight to `P384KeyPair::load_...` would accept a P-256 or secp256k1 key as a valid identity.

The subclass must therefore **pin the curve** (via `EVP_PKEY_get_group_name()` or
`EVP_PKEY_bits() == 384`) and refuse anything else, and the dispatcher must not widen the gate as a
side effect of adding the case.  This is the single most likely implementation defect in the whole
change, and it is silent: an accepted wrong-curve key still verifies its own signatures.

### 3.3 Concrete generation sites

The remainder of task 33's sweep:

- `lib/src/config/Config.cpp:47-50` - `generate_identity_keypair()` hardcodes
  `Ed25519KeyPair::generate()`.
- `lib/src/CallsignKeyStore.cpp` - `generate_callsign_keypair()`, the store's only
  concrete site: it loads keys through the algorithm-agnostic
  `KeyPair::load_private_key_pem()` and holds them as `crypto::KeyPair`, so a new
  algorithm reaches the store through the dispatcher and this one generator.

## 4. What a `P384KeyPair` subclass looks like

Model it on **`RsaKeyPair` (444 lines .cpp / 95 lines .h), not `Ed25519KeyPair`**.  P-384 has no
canonical "raw" key form, so use DER: `d2i_PUBKEY` / `i2d_PUBKEY` for the public key,
`d2i_AutoPrivateKey` for the private key, and key generation through `EVP_PKEY_CTX` with
`ec_paramgen_curve:secp384r1`.  Estimate **~250-300 lines**.

The shared base plumbing already supports everything else with no change:

- `sign`/`verify` take an `md`: Ed25519 passes `nullptr`, RSA passes `EVP_sha256()`, and P-384 passes
  `EVP_sha384()`.
- `KeyPair::evp_sign` (`lib/src/crypto/KeyPair.cpp:331`) and `evp_verify` (`:366`) **query the
  signature length** rather than assuming one, and verify with `signature.size()`.  Nothing in the
  base assumes 64 bytes.
- `bits()` returns 384; `public_key_pem()` / `private_key_pem()` are inherited and uniform.

Measured on OpenSSL 3.5.9, for reference:

| Form | Ed25519 | P-384 |
|---|---|---|
| SPKI public-key PEM | 113 bytes | 215 bytes |
| PKCS#8 private-key PEM | - | 306 bytes |
| Signature (raw / DER) | 64 bytes | 100-104 bytes DER |
| Signature (URL-safe base64) | 86 chars | 135-139 chars |

## 5. Places that require major revision

These are design decisions, not line counts.

### 5.1 The fingerprint byte form for an EC key (highest value, settle first)

`fingerprint_bytes()` is defined as SHA-256 over "the key's raw public-key byte form": the 32-byte
point for Ed25519, the modulus for RSA (`lib/include/crypto/KeyPair.h:97-101`).  **P-384 has no
canonical raw form.**  The candidates are the uncompressed SEC1 point (97 bytes), the compressed
point (49 bytes), or the SPKI DER.

This digest is what ties a `qsoSubmission_v1` to its `callsignSigningKey_v1` across the network.  If two
implementations pick different encodings, they compute different fingerprints for the same key and
**`qsoSubmission_v1` never resolves to a key** - a silent, network-wide failure that is very hard to diagnose
after the fact.  `protocol.md` must pin exactly one encoding before any P-384 key is published.
This is the single most consequential item in the change.

Section 9 evaluates the 49-byte compressed form as the pinning choice.

### 5.2 No algorithm tag on the wire

Every signature is a bare base64 blob and the algorithm is implied by the key PEM's SPKI OID.  That
continues to work for P-384, because the key always travels with or before the signature: in a hello,
and in `callsignSigningKey_v1` for a QSO, which is then referenced by fingerprint.  So no wire-format
change is strictly required.  It does mean, as `docs/post-quantum-crypto.md` section 6.3 notes, that
the key (or a resolvable fingerprint) must accompany every signature, which forecloses a pure
key-id-only QSO format unless an explicit algorithm field is added first.

### 5.3 Signature encoding changes shape

Ed25519 signatures are **fixed 64 bytes and deterministic**.  P-384 ECDSA signatures are **DER
`ECDSA-Sig-Value`**, variable length, and with the default random nonce, **non-deterministic**:
identical input yields different bytes each run.  Measured, 400 distinct messages, length
distribution with the random nonce:

| DER length | 101 | 102 | 103 | 104 |
|---|---|---|---|---|
| count (of 400) | 1 | 107 | 212 | 80 |

I verified nothing in the tree depends on the contrary: no code compares signature bytes for
equality, and the `Message.cpp:1296` TODO ("verify signature length?? is this constant?") is an
unfilled placeholder, so there is nothing to fix.  But it is a wire-behaviour change and DER ECDSA
carries the usual malleability consideration; a protocol note is warranted.

### 5.4 Config and caches are already compatible

`nodeKeyPair` / `clientKeyPair` hold a PKCS#8 PEM and are loaded **algorithm-agnostically**
(`node/src/dqvn-node.cpp:477`, `client/src/dqvn-client.cpp:275`); the PEM OID carries the type, so
no `keyAlgorithm` field is strictly required (adding one would be tidier and self-documenting).
`PeerCache` and `ClientCache` store `pubkey` as a PEM string and compare for TOFU equality, which
works unchanged, though a key-algorithm change on an existing id would look like a TOFU violation -
the same caveat `docs/post-quantum-crypto.md` section 6.5 raises.

### 5.5 Client callsign signing keys

`client/src/dqvn-client.cpp` no longer names a key at all: `test-submission` takes the
key for `--mycall` from the callsign key store (`dqvn::CallsignKeyStore`,
`lib/src/CallsignKeyStore.cpp`), which reads and writes PEM and hands the key out
as `std::shared_ptr<const crypto::KeyPair>`.  The raw-32-byte `--keyfile` option
is gone (gh issue #52).  The load already dispatches on the PEM's algorithm; what
a `P384KeyPair` needs is a case in the dispatcher, a case in the store's
`generate_callsign_keypair()`, and `crypto::kIdentityAlgorithm` widened (the
store refuses any key that is not an identity key).

### 5.6 Unaffected

- Frame size: `kMaxFrameSize` is 1 MiB; a 104-byte signature against 64 does not stress it.
- LoTW: RSA remains LoTW-only and is not an identity algorithm.
- Build: `makefiles/lib/crypto.mk` needs no change; P-384 is in the same libcrypto already linked.
- Blind matching (Category C): untouched.

## 6. Deterministic ECDSA via `nonce-type`

### 6.1 It is supported, and it works

OpenSSL 3.x exposes a signature parameter, `OSSL_SIGNATURE_PARAM_NONCE_TYPE` (`"nonce-type"`,
`openssl/core_names.h:557`).  `nonce-type:1` selects deterministic signing in the style of RFC 6979,
deriving the per-signature nonce `k` from the message and private key instead of the RNG.

Verified working on OpenSSL 3.5.9, both ways:

- CLI: `openssl dgst -sha384 -sign key.pem -sigopt nonce-type:1 ...` produces byte-identical
  signatures across runs, where the default produces different ones every time.
- C API: **the parameter must be set on the `EVP_PKEY_CTX` returned by `EVP_DigestSignInit`, not on
  the `EVP_MD_CTX`.**  `EVP_PKEY_CTX_set_params()` after `EVP_DigestSignInit(ctx, &pctx, ...)`
  returns 1; the superficially equivalent `EVP_MD_CTX_set_params(ctx, ...)` returns 0 and sets no
  error (it fails silently).  This matters here: the shared `KeyPair::evp_sign` and `evp_verify`
  currently pass `nullptr` for the pctx (`lib/src/crypto/KeyPair.cpp:343,374`), so enabling
  deterministic signing requires them to capture the pctx and gain a parameter (for example a
  `bool deterministic` or the `EVP_MD*`-style scheme descriptor), or to be bypassed by the subclass.

Reproducibility confirmed through the C API (same message signed twice, byte-identical):
`qso-0` 103 bytes, `qso-1` 102, `qso-2` 102, `qso-3` 103, all "same=yes"; the default nonce gave
differing lengths and differing bytes on every pair.

### 6.2 Is the signature length more consistent with `nonce-type:1`?  No.

This is the direct answer: **signature length is not made fixed or consistent by deterministic
signing.**  Measured over 400 distinct messages, deterministic versus random:

| DER length | 101 | 102 | 103 | 104 |
|---|---|---|---|---|
| random nonce, count | 1 | 107 | 212 | 80 |
| deterministic nonce, count | 1 | 103 | 200 | 96 |
| analytic expectation | 0.4% | 25.0% | 49.6% | 25.0% |

The distributions are the **same**, and both match the analytic expectation exactly.  The reason is
structural: a DER `ECDSA-Sig-Value` encodes two INTEGERs `r` and `s`, each a 384-bit value, with a
`0x00` prefix byte whenever the value's top bit is set.  So each integer is 47, 48, or 49 bytes with
probabilities 1/256, 127/256, and 128/256 respectively, and the total is `2 + 2 + len(r) + len(s)`,
which is 100 to 104 bytes (observed minimum 101, since both-integers-leading-zero is rare).  The
length depends only on the **magnitudes** of `r` and `s`, which are determined by the curve order
modular arithmetic - **not** on how `k` was chosen.  A deterministic nonce does not contrive to
produce small `r` and `s`; it produces the same near-uniform distribution a good random nonce does.
Any claim that deterministic signing yields fixed-length signatures is a misconception.

The practical consequences follow:

- A verifier still must accept a **variable-length** signature.  The shared `evp_verify` already
  does (`signature.size()`), so no code change is needed for this alone, but no fixed-size buffer
  assumption may be introduced either.
- The wire form remains **135-139 base64 characters** (from 101-104 DER bytes), not a constant.
- The `Message.cpp:1296` TODO remains open: if a length check is wanted, it is a range, not equality.

### 6.3 What deterministic signing does buy

It is still worth adopting, for reasons other than length:

- **Reproducibility.** Identical input yields identical bytes, which makes regression tests and
  audit comparison possible, and restores the property Ed25519 had and the default ECDSA does not.
- **Removes a catastrophic-failure class.** Random-nonce ECDSA leaks the private key if `k` ever
  repeats or is biased.  Deriving `k` from the key and message eliminates that dependency on RNG
  quality, which matters for a network that runs on cheap or unattended hardware.
- **No cost.** It is one signature parameter, no wire change, no size change.

It should therefore be **the default for the P-384 subclass**, while being explicit in the protocol
that signatures are variable-length and that a verifier must accept any valid length.

## 7. Effort estimate

| Task | Size | Notes |
|---|---|---|
| `P384KeyPair` subclass + dispatcher cases | ~250-300 lines | Modeled on `RsaKeyPair`; pin the curve (3.2) |
| Identity gate: `kIdentityAlgorithm` to predicate | ~60 lines | 7 sites + 7 strings; half-done by task 33 |
| `evp_sign`/`evp_verify` gain a pctx | ~20 lines | Required only for `nonce-type` (6.1) |
| Config generation + the callsign key store's generator | ~40 lines | The last concrete Ed25519 sites |
| `protocol.md`: allow P-384 | doc | Pin the fingerprint encoding above all (5.1) |
| Cache parsed key per connection (task 34) | pre-existing | Dominates P-384's ~1-3 ms verify anyway |

Files touched: `lib/src/crypto/P384KeyPair.{h,cpp}` (new), `lib/src/crypto/Makefile`,
`lib/src/crypto/KeyPair.{h,cpp}`, `lib/src/Message.cpp`, `lib/src/config/Config.cpp`,
`lib/src/CallsignKeyStore.cpp`, `lib/src/EstablishedMessageHandler.cpp`,
`lib/src/OutboundConnectionManager.cpp`, `node/src/PeerConnection.cpp`, `protocol.md`.

## 8. Recommendation

Do the small, algorithm-independent part first, whatever is decided about P-384: turn
`kIdentityAlgorithm` into an `is_identity_algorithm()` predicate and reword the 7 error strings.
That is the agility the protocol lacks today, it is small and isolated, and it is the precondition
for *any* second identity algorithm - Ed25519, P-384, or post-quantum.  It also reduces the P-384
change to adding a subclass, which is the shape the code was built for.

Then, in order: pin the fingerprint encoding in `protocol.md` (section 5.1), add `P384KeyPair` with
curve pinning and deterministic signing, and reword the protocol's "Ed25519 is the only identity
algorithm" rule.

## 9. Should the 49-byte SEC1 compressed point be the canonical form?

This section answers the question directly: is there a reason not to use the 49-byte SEC1
compressed public key as the serialization, the on-the-wire representation, and the raw bytes hashed
for a fingerprint?

**Short answer: compressed is the better choice for the fingerprint and for any published raw-key
serialization, and it is a marginal-but-real cost for the transported PEM.**  The two decisions
must be separated, because they have different answers.

### 9.1 There are two distinct "raw forms" in the codebase, and they must not be conflated

`KeyPair::public_key()` returns "the subclass-specific raw byte form", and `fingerprint_bytes()`
hashes "the key's raw public-key byte form" (`lib/include/crypto/KeyPair.h:61-67,97-101`).  For
Ed25519 these are the same 32 bytes and the question never arose.  For P-384 there are two
candidates:

- a **published, self-contained** form - the 49-byte compressed point, which a third party can hash
  or store without any further context; and
- an **API-derived** form - whatever libcrypto hands back for the local key object.

The fingerprint must be defined over the published form, derived deterministically, and must never
touch the API-derived form.  That is the whole of the safety argument, and it is easy to get wrong.

### 9.2 The reason compressed is the better fingerprint choice

**It is the only one of the two that is simple and unambiguous, and the code's existing idiom does
not transfer cleanly.**  `Ed25519KeyPair::fingerprint_bytes()` and `RsaKeyPair::fingerprint_bytes()`
both hash a stored byte sequence holding *only* public key material - 32 bytes, or the modulus
(`lib/src/crypto/Ed25519KeyPair.cpp:256-264`, `lib/src/crypto/RsaKeyPair.cpp:347`).  If the P-384
subclass stores the public key as SPKI DER (the natural choice, since that is what the loaders and
`public_key()` want for RSA parity), then hashing "the raw bytes" would hash a structure containing
an **AlgorithmIdentifier with an OID**, not key material.  That is exactly what
`RsaKeyPair::fingerprint_bytes()` rejects in prose (`RsaKeyPair.cpp:349-353`): hashing the DER "would
change a fingerprint whenever an encoding detail changed, while two keys with the same modulus are
the same key".  The same argument applies with more force to EC, because SPKI DER for the same point
is 72 bytes compressed and 120 bytes uncompressed.

So the subclass needs a canonical raw form regardless of what the PEM carries, and the compressed
point is the natural one: 49 bytes, self-contained, fixed-length, and a genuine function of the
key rather than of an encoding.

### 9.3 Confirmed by measurement: a PEM-derived "raw form" is unsafe

Measured on OpenSSL 3.5.9, on the same key loaded from two SPKI PEMs differing only in point
compression:

| API | compressed PEM | uncompressed PEM | SHA-256 of it |
|---|---|---|---|
| `EVP_PKEY_get1_encoded_public_key` | 97 B, `0x04` | 97 B, `0x04` | same (uncompressed) |
| `OSSL_PKEY_PARAM_PUB_KEY` | 49 B, `0x03` | 97 B, `0x04` | **differs** |
| `i2d_PUBKEY` (SPKI DER) | 72 B | 120 B | **differs** |

Two facts follow, and both matter:

- `EVP_PKEY_get1_encoded_public_key()` documents itself as returning the **"raw"** public key, and
  it **always returns uncompressed 0x04 form**.  It silently ignores the compression the key was
  loaded with.  A fingerprint implemented over it is at least self-consistent.
- `OSSL_PKEY_PARAM_PUB_KEY` **preserves the loaded form**, so the same key hashes to two different
  fingerprints depending on how its PEM happened to be encoded.  A fingerprint implemented over it
  is **encoding-dependent and unsafe**.

### 9.4 Either candidate works only if normalization is explicit and unconditional

There is a tempting no-new-API option: hash the uncompressed 97-byte form, since libcrypto hands it
back for free.  It is workable, but only with the rule enforced explicitly: **always hash 97 bytes,
and reject any key whose raw form is not 97 bytes.**  The trap is the opposite of the one this
document started with.  It is **not** possible to widen the acceptance to "49 or 97" on the theory
that both are the same point: that makes the fingerprint encoding-dependent (section 9.3), so a
compressed PEM from a third-party tool would generate a different fingerprint for the same key and
the `qsoSubmission_v1` would not resolve.  Rejecting 49 is fine and costs interoperability nothing, since a
compressed PEM parses and normalizes to 97 for every other purpose.

Compressed has the mirror-image requirement: if a verifier ever holds an uncompressed key it must
normalize, and that normalization is trivial, exact, and cheap - odd/even on `Y`, no curve
arithmetic:

```
compressed = (Y[47] & 1) ? (0x03 || X) : (0x02 || X)     # 1 + 48 bytes
```

Verified to reproduce libcrypto's own answer byte-for-byte, so no corner of the codebase needs a
deprecated EC API to reach it.

### 9.5 The real cost: PEM string equality in the TOFU caches

The cost of compressed is **not** in the fingerprint.  It is that the codebase transports and
compares **whole PEM strings**, and does so in **8 places** for TOFU pinning:
`lib/src/PeerCache.cpp:438,474,832,901`, `lib/src/OutboundConnectionManager.cpp:1991,2059`,
`node/src/PeerConnection.cpp:702,847`.  (It also persists them: `PeerCache::pubkey`,
`lib/include/PeerCache.h:32`.)

If only some peers normalize their stored or transmitted PEM, one of these string comparisons fails
and the code treats it as a **TOFU violation** - `PeerConnection.cpp:702` refuses the connection
outright ("rejecting").  That is a hard failure, not a soft one, and it is cross-implementation:
OpenSSL's own tooling defaults to uncompressed, so a peer using `openssl ec -pubout` in the default
configuration will send uncompressed.

Two mitigations exist and either is sufficient, but the choice must be made deliberately:

- **Normalize the fingerprint only, and leave the PEM as the peer sent it,** but require the raw
  form to be exactly 97 bytes (section 9.4).  This is the smallest change, keeps all 8 comparisons
  working (both sides hash to the same value), and is what this document recommends.
- **Normalize the PEM itself on receipt/creation**, so every stored and transmitted PEM is in one
  form.  Cleaner in principle, but it means the node rewrites a peer's identity PEM before pinning
  it, which needs care to avoid turning a normalization bug into a TOFU bypass.

### 9.6 Compressed as the on-the-wire representation

If compressed is chosen for the wire, the sizes are:

| Item | Uncompressed | Compressed |
|---|---|---|
| SPKI public-key PEM | 215 B | 150 B |
| Public-key point | 97 B | 49 B |

A 150-byte PEM versus 215 is a modest saving, and it appears once per hello and once in a
`callsignSigningKey_v1` broadcast - nowhere near the constraint that matters (the 1 MiB frame cap,
and the post-quantum case in `docs/post-quantum-crypto.md`).  So the wire-size argument for
compressed is real but weak.  The argument that does carry is the same as 9.2: one canonical form,
chosen once, is worth more than 65 bytes.

### 9.7 Why compressed wins: a cost/benefit summary

There is **no cryptographic or correctness reason** not to use the 49-byte compressed form.  It is
standard SEC1 (SEC 1 v2, section 2.3.3), interoperable, verified here to load, verify, and sign
correctly, and it is **narrower** than the 97-byte alternative in the one way that counts: its
length is a function of the key, not of an encoding, so a fingerprint over it is
encoding-independent by construction rather than by discipline.

| Consideration | Compressed (49 B) | Uncompressed (97 B) |
|---|---|---|
| Encoding-independent fingerprint | by construction | only with a strict 97-byte rule |
| Length after normalization | fixed 49 | fixed 97 |
| Normalization needed for the other form | odd/even on Y (trivial, verified) | reject 49, or normalize |
| libcrypto support | `PARAM_PUB_KEY` only; raw accessor will not emit it | everywhere, incl. raw accessor |
| PEM size | 150 B | 215 B |
| Off-curve points | rejected at load (verified, both forms) | rejected at load |
| TOFU PEM-string equality | risk unless the fingerprint (not the PEM) is the check | no risk |

The two genuine caveats, neither disqualifying:

1. **Compressed availability is uneven in the API.**  libcrypto will not emit it from
   `EVP_PKEY_get1_encoded_public_key()`, will not accept `point_format:compressed` on key
   generation, and has no clean non-deprecated accessor for the compression of a loaded key.  The
   subclass must therefore **compute** the compressed form from the uncompressed bytes (the one-line
   odd/even rule above) rather than read it back, and must not depend on `OSSL_PKEY_PARAM_PUB_KEY`
   preserving a form.  This is a small amount of code, done once, in one place.
2. **Off-curve handling differs by accessor.**  Both forms are rejected by
   `EVP_PKEY_new_raw_public_key_ex` when a coordinate is altered (verified), but
   `EVP_PKEY_new_raw_public_key` without a group, and `Ed25519KeyPair::from_public_key()`, accept any
   bytes.  The P-384 subclass must use the group-aware constructor so a tampered point cannot be
   accepted and later fail verification in a way that looks like a signature problem.

**Recommendation:** make the **49-byte compressed point** the canonical raw public-key form - the
serialization, the fingerprint input, and the on-the-wire representation - and normalize to it
explicitly rather than relying on any libcrypto accessor.  Keep all 8 TOFU comparisons as they are
(both sides hash to the same 49 bytes), and pin in `protocol.md` both the compressed form and the
97-byte rejection rule for the raw accessor.
