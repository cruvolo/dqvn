# Migrating DQVN signing from Ed25519 to P-384

Assessment and implementation record.  The original assessment changed no production code; it
records what a switch of the identity signing algorithm from Ed25519 to NIST P-384 (secp384r1)
touches, which changes are mechanical, which are protocol decisions, and how OpenSSL's
deterministic-ECDSA option (the `nonce-type` signature parameter) affects the answer.  Tests are
excluded from the assessment sections, as requested; the task list at the end includes the test
work.

**Revision note (2026-12-31):** this revision updates the document for the code as it now stands
and for the following design decisions, which are now fixed:

- This is a **wholesale replacement** of Ed25519 by P-384, not a parallel deployment.  P-384 is the
  only identity algorithm; Ed25519 goes away.  There is no installed base to preserve: all keys,
  configuration files, caches, and datastores restart from scratch.  There is no requirement to load
  existing Ed25519 keys, keep existing entry ids, support a mixed Ed25519/P-384 network, or migrate a
  TOFU cache.
- **Fingerprints:** the canonical raw public-key form is the **49-byte SEC1 compressed point**
  (48-byte big-endian `X` with the `0x02`/`0x03` parity prefix).  Any P-384 key, whatever point
  encoding its PEM/SPKI carries, must be normalized to this form for fingerprinting, and
  `fingerprint_bytes()` hashes the 49-byte SEC1 value only - never SPKI DER, never the 97-byte
  uncompressed point, and never an API-retained encoding.
- **Signatures:** P-384 signatures use **IEEE P1363 fixed-length encoding**, not DER: exactly
  **96 bytes**, made of a 48-byte big-endian `r` followed by a 48-byte big-endian `s` (zero-padded),
  with **low-S canonicalization**.  Signing is always deterministic via `nonce-type:1`; there is no
  random-nonce option.  DER is still used for key storage and PEM serialization (SPKI / PKCS#8), but
  not for signatures in the protocol, the store, or the hashes.  OpenSSL's internal DER signature
  is converted inside `P384KeyPair`.

Three codebase changes since the first draft also matter:

- Keys are now **referenced on the wire by SHA-256 fingerprint**.  `publicKeyFingerprint` is carried
  beside the PEM in hellos, discovery entries, `callsignSigningKey_v1`, and `keyResp_v1`; it is the
  only key reference in `qsoSubmission_v1` and in a `qsl_v1` `signedBy` entry.  `keyReq_v1` /
  `keyResp_v1` can fetch a key by fingerprint.  Fingerprints are also the names of the node's
  callsign public-key files on disk.  The canonical raw-key encoding hashed for a P-384 fingerprint
  is therefore more consequential than the first draft assumed.
- Production code now uses the abstract `crypto::KeyPair` parent class at all call sites except two
  fresh-key generators (`Config::generate_identity_keypair()` and
  `CallsignKeyStore::generate_callsign_keypair()`) and the crypto layer's own dispatchers.  The
  concrete `Ed25519KeyPair` type is otherwise confined to `lib/src/crypto/` and can be removed
  cleanly.
- New code contains **fixed 64-byte signature-length assumptions** in QSO submission validation,
  QSL signature verification, and `HashTree::Entry`.  The first draft said nothing in the tree
  depended on a 64-byte signature; that is no longer true.  Under the fixed-length P1363 decision,
  these become fixed 96-byte checks rather than variable-length DER parsing.

**Implementation status (2027-01-01):** tasks T1-T13 (gh #163-#175) are implemented; T14-T17
(gh #176-#179) remain open.  Checkboxes in section 10 reflect this.

## 1. Bottom line

The switch is **moderate effort, and the groundwork is largely already in place**.  The crypto layer
was deliberately abstracted for exactly this: an abstract `crypto::KeyPair` base with concrete
`Ed25519KeyPair` and `RsaKeyPair` subclasses, algorithm-agnostic PEM/SPKI/certificate loaders, a
shared EVP sign/verify path, and a shared fingerprint pipeline in the base class.  Buglist task 33
("replace concrete `Ed25519KeyPair` call sites with `KeyPair`") is Done, so a `P384KeyPair` subclass
drops in the way `RsaKeyPair` did, and the old `Ed25519KeyPair` can be removed.

The work is:

1. implement `P384KeyPair` with curve pinning, DER key storage, the 49-byte SEC1 fingerprint
   normalization, fixed 96-byte P1363 signature conversion, always-deterministic ECDSA
   (`nonce-type:1`), and low-S canonicalization;
2. replace Ed25519 with P-384 in the crypto dispatchers, the two generators, the identity scalar
   `crypto::kIdentityAlgorithm` (now `"p384"`), and every Ed25519-only diagnostic and comment, then
   remove `Ed25519KeyPair`;
3. implement the decided 49-byte compressed-point fingerprint form, now used as the network-wide key
   reference and cache/file name;
4. change the fixed 64-byte signature checks to fixed 96-byte checks in `Message.cpp`, `Qsl.cpp`,
   `HashTree`, `QslValidator.cpp`, and `docs/hash-storage.md`; and
5. update the protocol and storage documentation and the tests for a P-384-only network.

Nothing in the production code assumes a 32-byte public key outside `Ed25519KeyPair` and the
algorithm-gate/generator sites, and there is no wire-size crisis: P-384 is roughly **2x** Ed25519,
not the ~20x a post-quantum scheme would be (compare `docs/post-quantum-crypto.md`).

Deterministic signing (section 6) removes ECDSA's dependence on the RNG and makes signatures
reproducible, which is required for stable QSO entry ids and QSL signature dedup.  The fixed
P1363 serialization makes every P-384 signature exactly 96 bytes regardless of the nonce.  The
two choices are separate: deterministic signing does not shorten DER, and fixed-width encoding
does not make a random nonce safe.

## 2. How many places are 256-bit hardcoded?

The count depends on which "256" is meant, so the constants are separated below.  Most of the
256s in the tree do **not** block a signing-algorithm change, and that is worth stating plainly
because they are easy to mistake for blockers.

### Category A - signing-key size (32 bytes / 256 bits): real, but encapsulated

| Location | What |
|---|---|
| `lib/src/crypto/Ed25519KeyPair.cpp:21` | `constexpr size_t kRawKeyBytes = 32` |
| `lib/src/crypto/Ed25519KeyPair.cpp:57-59` | "raw private key must be 32 bytes" length check |
| `lib/src/crypto/Ed25519KeyPair.cpp:85-87` | "raw public key must be 32 bytes" length check |
| `lib/src/crypto/Ed25519KeyPair.cpp:145` | `bits()` returns the literal `256` |
| `lib/include/crypto/Ed25519KeyPair.h:17-22,72-75` | comments asserting the 32-byte raw form |
| `lib/src/config/Config.cpp:48-53` | `generate_identity_keypair()` constructs `Ed25519KeyPair::generate()` |
| `lib/src/CallsignKeyStore.cpp:41-46` | `generate_callsign_keypair()` constructs `Ed25519KeyPair::generate()` |

All of these are deleted or replaced with P-384 in a wholesale replacement: the first five go away
with `Ed25519KeyPair`, and the two generator functions switch to `P384KeyPair::generate()` while
keeping their abstract `crypto::KeyPair` return types.  The crypto dispatcher in
`lib/src/crypto/KeyPair.cpp` also names `Ed25519KeyPair` in its four dispatch paths (`:259`,
`:532-533`, `:553-554`, `:643-644`); those become P-384 cases (section 3.2).

### Category B - digest size (SHA-256 = 32 bytes): not a key size, not affected

- `lib/src/crypto/KeyPair.cpp:317-318` - `kFingerprintBytes = 32`, `kFingerprintIntBytes = 8`.
- `lib/src/crypto/KeyPair.cpp:362-372` - `fingerprint_sha256_cached()`, the shared SHA-256 and cache.
- `lib/include/crypto/KeyPair.h:147` - `virtual fingerprint_bytes()`; `Ed25519KeyPair.cpp:256-264`
  hashes the raw 32-byte public key, and `RsaKeyPair.cpp:394-416` hashes the raw modulus.

These are SHA-256 digest sizes.  The fingerprint stays SHA-256 under any key algorithm.  Usefully,
the existing decision to publish the fingerprint as URL-safe base64 of a SHA-256 digest means the
wire fingerprint is **always 43 characters regardless of key algorithm** (`fingerprint_wire()`,
`lib/src/crypto/KeyPair.cpp:452-458`), which is why `publicKeyFingerprint` fields and the
fingerprint-named paths in `CallsignPubKeyStore` need no shape change for P-384.  That decision was
motivated by future larger keys and is called out in `protocol.md:765-766`.

### Category C - matching-key size (256-bit Argon2id/AES): not a signing key, not affected

- `lib/src/Qso.cpp:799-804` - the 512-bit `long_hash` split into match hash + key, 256 bits each
  (`proposal.md` "Blind matching").
- `lib/src/crypto/AesGcm.cpp:25` - AES-256 key.  `lib/src/crypto/Sha256.cpp:44-58` - HMAC key.

The blind-matching design is keyed to Argon2id output, not to the signing algorithm, so P-384 does
not touch it.

**Count: ~5 signing-key hardcodes inside the Ed25519 subclass plus 2 concrete generator sites
outside it.**  The Category B and C constants are the ones most often assumed to be blockers; they
are not.

## 3. What actually blocks it

### 3.1 The identity-algorithm gate (main code task)

`lib/include/crypto/KeyPair.h:31` defines `constexpr const char* kIdentityAlgorithm = "ed25519";`
as a single scalar.  It is compared at **11 sites**:

- `lib/src/Message.cpp:719`
- `lib/src/EstablishedMessageHandler.cpp:551,567`
- `lib/src/OutboundConnectionManager.cpp:69,1888`
- `node/src/PeerConnection.cpp:70,1880`
- `lib/src/CallsignKeyStore.cpp:86`
- `lib/src/CallsignPubKeyStore.cpp:158`
- `lib/src/KeyQueryHandler.cpp:42`
- `lib/src/QslValidator.cpp:167`

Because this is a wholesale replacement with one identity algorithm before and after, the scalar
design and the task 33 decision recorded in `docs/buglist-todo.md:2135-2142` (use
`KeyPair::algorithm()` against `kIdentityAlgorithm`, and do not add an `is_identity_algorithm()`
function) remain valid.  The change is to set `kIdentityAlgorithm` to `"p384"` and ensure
`P384KeyPair::algorithm()` returns that value, and update every error string and comment that names
Ed25519.  RSA remains refused everywhere an identity key is required.

**Error strings** that name Ed25519 as the only identity algorithm must be reworded:

- `lib/src/Message.cpp:711` (shared rule string), `:717`, `:720`
- `lib/src/OutboundConnectionManager.cpp:67`, `:72`, `:1892`
- `node/src/PeerConnection.cpp:72-73`, `:1883-1884`
- `lib/src/EstablishedMessageHandler.cpp:554`, `:570`
- `lib/src/QslValidator.cpp:170`

The algorithm wording at `CallsignPubKeyStore.cpp:159`, `CallsignKeyStore.cpp:87`, and
`KeyQueryHandler.cpp:43` also prints the scalar value and says `ed25519`; it will follow
`kIdentityAlgorithm`, but its stored `Supported: ed25519, rsa`-style strings in `KeyPair.cpp` must
be changed explicitly.

Source comments describing the rule are at `KeyPair.h:24-31`, `Message.cpp:688-706`,
`Message.h:768`, `CallsignKeyStore.h:36`, `CallsignPubKeyStore.h:77`, and several of the files above.
`protocol.md:50-56` states the rule in prose, `protocol.md:780` restates it for
`callsignSigningKey_v1`, and `protocol.md:1424` still calls the `keyResp_v1` PEM a required Ed25519
PEM.  All become P-384.

### 3.2 The loader dispatchers, and their trap

There are **four** dispatch paths in `lib/src/crypto/KeyPair.cpp`, and all must be changed from
Ed25519 to P-384:

- `key_pair_from_private_pkey()` (`:238-294`) - the passphrase-aware private-key path; it has
  explicit Ed25519/RSA branches and its own "supported: ed25519, rsa" error at `:291-293`.
- `KeyPair::load_public_key_pem()` (`:520-542`) - switches on `EVP_PKEY_id()`, error at `:538-540`.
- `KeyPair::load_private_key_pem()` (`:544-563`) - switches on `EVP_PKEY_id()`, error at `:559-561`.
- `KeyPair::from_public_key_spki()` (`:619-667`) - used by `from_certificate()` (`:669-673`) and by
  `RsaKeyPair`'s certificate constructor; has a special Ed25519 branch and an RSA switch case, error
  at `:663-665`.

In each path the `EVP_PKEY_ED25519` branch is removed and an `EVP_PKEY_EC` branch is added that
dispatches to `P384KeyPair`.  **The trap is that `EVP_PKEY_id()` returns `EVP_PKEY_EC` for every
elliptic curve** - P-256, secp256k1, Brainpool, and so on all report the same id.  A
`case EVP_PKEY_EC:` that dispatches straight to `P384KeyPair::load_...` would accept a P-256 or
secp256k1 key as a valid identity.  The subclass must therefore **pin the curve** (via
`EVP_PKEY_get_group_name()` or `EVP_PKEY_bits() == 384`, and reject anything else), and the
dispatcher must not widen the gate as a side effect of adding the case.  This is the single most
likely implementation defect in the whole change, and it is silent: an accepted wrong-curve key
still verifies its own signatures.  The SPKI path (`from_public_key_spki`) needs the same curve
pin, and the passphrase path should construct the P-384 key through a loader that pins the curve.

The old Ed25519 loader pinned its algorithm through `KeyPair::pem_read_private_key()` and
`pem_read_public_key()` with `expected_pkey_id` (`Ed25519KeyPair.cpp:267,300`).  For EC that check
alone is insufficient; `P384KeyPair`'s loaders must additionally verify the curve.  Remove the
`raw_ed25519_public_key()` helper (`KeyPair.cpp:296-313`) with the Ed25519 branch.

### 3.3 Concrete generation sites

The remaining concrete Ed25519 sites:

- `lib/src/config/Config.cpp:48-53` - `generate_identity_keypair()` hardcodes
  `Ed25519KeyPair::generate()` and returns `std::unique_ptr<crypto::KeyPair>`.
- `lib/src/CallsignKeyStore.cpp:41-46` - `generate_callsign_keypair()` hardcodes
  `Ed25519KeyPair::generate()` and returns `std::shared_ptr<const crypto::KeyPair>`.  The store
  loads keys through the algorithm-agnostic `KeyPair::load_private_key_pem()` and holds them as
  `crypto::KeyPair`, so P-384 reaches the store through the dispatcher and this one generator.

Those are the only production call sites that construct an `Ed25519KeyPair` outside
`lib/src/crypto/`.  Both switch to `P384KeyPair::generate()`.

### 3.4 Fixed signature-length assumptions (64 bytes -> 96 bytes)

The production code now enforces Ed25519's fixed 64-byte signature in several places.  Under the
wholesale replacement, all of them become fixed **96-byte** checks for the P1363 `r || s` form
(section 5.3).  No variable-length DER signature parsing is needed:

- `lib/src/Message.cpp:1670-1676` - `validate_qso_submission_payload()` requires the decoded
  `qsoSubmission_v1.signature` to be exactly 64 bytes; `lib/include/Message.h:434` documents that.
- `lib/src/Qsl.cpp:998-1010` - `decode_signature_b64()` requires 64 bytes;
  `verify_qsl_signature()` (`:1138`) and `verify_advisory_signature()` (`:1160`) also test
  `signature.size() != 64`; `lib/include/Qsl.h:210-211` documents "wrong-length signature".
- `lib/include/HashTree.h:252-255` - `PayloadSignature = std::array<uint8_t, 64>`; `Entry` stores
  `PayloadSignature signature` (`:273`).  `lib/src/HashTree.cpp:236-250` requires a submission's
  decoded signature to equal `entry.signature.size()` and copy it into the fixed array, and
  `HashTree::entry_id()` (`:1641-1656`) hashes the signature bytes into the entry id.
  `docs/hash-storage.md:252-273` documents the entry id as including the 64-byte raw signature.
- `lib/src/QslValidator.cpp:202-214` verifies the callsign signature from the fixed-size
  `Entry::signature`.

The message-header signature path is already length-agnostic in its containers:
`Message::verify()` (`Message.cpp:3073-3080`) base64-decodes and passes the bytes to
`KeyPair::verify()`, and `KeyPair::evp_verify()` (`KeyPair.cpp:713-738`) verifies with
`signature.size()`.  `P384KeyPair::verify()` itself will require exactly 96 bytes and return false
for anything else.

Signature bytes are also used as **equality/dedup keys** in several places: `QslReceiver`
(`lib/src/QslReceiver.cpp:23-34` `same_signer_tuple`, `:99-110` tuple keys), `QslRecordStore`
(`lib/src/QslRecordStore.cpp:114-120`), and `MatchCoordinator::signature_key()`
(`lib/src/MatchCoordinator.cpp:81-100`).  Under Ed25519 determinism made those stable; P-384 keeps
them stable with deterministic signing (section 6) and a low-S canonical rule (section 6.4).

### 3.5 Fingerprints as the key reference

`publicKeyFingerprint` is the network's key identifier.  The current wiring that P-384 must
continue to work with:

- `KeyPair::fingerprint_bytes()` is virtual (`KeyPair.h:147`), hashed by shared
  `fingerprint_sha256_cached()` (`KeyPair.cpp:362-372`), and rendered by `fingerprint_wire()`
  (`KeyPair.cpp:452-458`).  `fingerprint_int()`, `fingerprint()`, `fingerprint_long()`, and the
  parsers (`fingerprint_from_string`, `fingerprint_bytes_from_string`,
  `fingerprint_bytes_from_wire`) are in `KeyPair.cpp:374-482`.
- `nodeHello_v1`, `clientHello_v1`, `nodeDiscoveryResp_v1`, `callsignSigningKey_v1`, and
  `keyResp_v1` carry `publicKey` plus `publicKeyFingerprint` and validate that the two agree:
  `Message.cpp:702-742` (`invalid_public_key_fingerprint_detail()`), with callers at `:994`, `:1054`,
  `:1372`, `:1500-1505`, and `:2794-2795`.  Protocol sections: `protocol.md:392,443,656,666,
  759-783,1370-1424`.
- `qsoSubmission_v1` carries only `publicKeyFingerprint` (`Message.h:425`, `protocol.md:787-816`).
  The node's `CallsignPubKeyStore` is keyed by fingerprint and names its disk files for the
  fingerprint (`lib/include/CallsignPubKeyStore.h`), and `HashTree::Entry::key_fingerprint`
  (`HashTree.h:271`) is the decoded 32-byte fingerprint.
- `qsl_v1` `signedBy` entries carry `publicKeyFingerprint` (`protocol.md:1035-1050`); `QslReceiver`
  resolves the node key and checks `fingerprint_wire()` against the entry (`QslReceiver.cpp:314-331`,
  `:384-406`).
- `keyReq_v1` / `keyResp_v1` request and return keys by fingerprint (`protocol.md:1312-1424`), while
  `PeerCache::identity_by_fingerprint()` (`PeerCache.cpp:990-1006`) and
  `ClientCache::client_by_fingerprint()` (`ClientCache.cpp:222-236`) look up identities by
  fingerprint, and `CallsignKeyStore::find_public_pem_by_fingerprint()` (`CallsignKeyStore.cpp:222-261`)
  answers callsign key requests on the client.

The fingerprint form is fixed: every P-384 key is normalized to the 49-byte SEC1 compressed point,
and `fingerprint_bytes()` hashes only those 49 bytes.  See section 5.1.

## 4. What a `P384KeyPair` subclass looks like

Model the key storage on **`RsaKeyPair` (553 lines .cpp / 162 lines .h), not `Ed25519KeyPair`**.
P-384 keys have no canonical fixed "raw" byte form for storage, so use DER: SPKI for the public key,
traditional ECPrivateKey DER for the private key (the PKCS#8 PEM form is used for
`private_key_pem()`), `d2i_PUBKEY` / `i2d_PUBKEY` for the public key, `d2i_AutoPrivateKey` for
the private key, and key generation through `EVP_PKEY_CTX` with `ec_paramgen_curve:secp384r1`.
For fingerprints, as decided in section 5.1, every public key is normalized to the 49-byte SEC1
compressed point and only those 49 bytes are hashed.  Estimate **~300-350 lines** for the keypair
itself plus the P1363 signature conversion.  Provide
the concrete loader surface `RsaKeyPair` has (string/istream/file public and private loaders,
passphrase overloads that delegate to `KeyPair`'s shared passphrase loaders, `from_public_key` /
constructor from DER, certificate/SPKI construction), and add it to the four dispatchers in section
3.2 while removing the Ed25519 cases.

Signatures are **not DER on the protocol wire or in storage**.  `P384KeyPair::sign()` returns the
96-byte IEEE P1363 form (section 5.3), and `verify()` accepts exactly that form.  Signing is always
deterministic via `nonce-type:1`.  OpenSSL's EVP sign/verify still works in DER internally, so the
subclass converts:

- `sign()` gets DER bytes from the shared EVP sign path, parses them with `d2i_ECDSA_SIG()`,
  applies low-S, and writes `r` and `s` with `BN_bn2binpad()` into two 48-byte buffers.
- `verify()` rejects any length other than 96, splits the two 48-byte values, checks `1 <= r,s < n`
  and the low-S rule, builds an `ECDSA_SIG` with `ECDSA_SIG_set0()`, encodes it with
  `i2d_ECDSA_SIG()`, and calls the shared EVP verify path.
- Every libcrypto call is checked and failures throw with `ERR_error_string()` / `ERR_get_error()`;
  a malformed or wrong-length signature returns false rather than throwing.

The shared base plumbing supports the rest with a small change:

- `sign`/`verify` take an `md`: `P384KeyPair` passes `EVP_sha384()`, the ECDSA
  message digest for P-384.  RSA keeps `EVP_sha256()`.  This signing digest is
  separate from the key fingerprint, which remains SHA-256 over the 49-byte
  SEC1 compressed point (section 5.1).
- `KeyPair::evp_sign` (`lib/src/crypto/KeyPair.cpp:678-710`) and `evp_verify` (`:713-738`) query the
  signature length and verify with `signature.size()`.  The base plumbing is unchanged for P1363
  except for deterministic signing.
- `evp_sign`/`evp_verify` currently pass `nullptr` for the `EVP_PKEY_CTX*` out-parameter of
  `EVP_DigestSignInit`/`EVP_DigestVerifyInit` (`:690`, `:721`), so enabling deterministic signing
  requires capturing the pctx (section 6.1) in `evp_sign` or in the subclass's own EVP path.
- `bits()` returns 384; `public_key_pem()` / `private_key_pem()` use the shared `pem_public_key()` /
  `pem_private_key()` helpers (`KeyPair.cpp:741`, `:767`); the fingerprint helpers and cache live
  in the base.
- `from_public_key_spki()` and `from_certificate()` dispatch to `P384KeyPair` with the curve pinned.
- `Ed25519KeyPair` is deleted (header and source) once all references move to `P384KeyPair`.

Measured on OpenSSL 3.5.9, for reference:

| Form | Ed25519 (removed) | P-384 |
|---|---|---|
| SPKI public-key PEM | 113 bytes | 215 bytes |
| PKCS#8 private-key PEM | - | 306 bytes |
| Signature on the wire/storage (P1363 `r \|\| s`) | 64 bytes | **96 bytes fixed** |
| Signature URL-safe base64 (no padding) | 86 chars | **128 chars fixed** |
| OpenSSL-internal DER signature | - | 100-104 bytes (never exposes on wire) |

## 5. Places that require major revision

These are design decisions, not line counts.

### 5.1 The fingerprint byte form: 49-byte SEC1 compressed point (decided)

**Decision:** the canonical raw public-key form for a P-384 fingerprint is the **49-byte SEC1
compressed point**: the `0x02` (even `Y`) or `0x03` (odd `Y`) prefix followed by the 48-byte
big-endian `X` coordinate.  Every P-384 public key, whatever point encoding its PEM/SPKI carries,
must be normalized to this form for fingerprinting, and `fingerprint_bytes()` hashes the 49-byte
SEC1 value only.  It must not hash the 97-byte uncompressed point, SPKI DER, an
`OSSL_PKEY_PARAM_PUB_KEY`-retained form, or any other API-derived byte sequence.  The normalization
rule and its verification are in section 9.4.

`fingerprint_bytes()` is defined as SHA-256 over "the key's raw public-key byte form": the 32-byte
point for Ed25519, the modulus for RSA (`lib/include/crypto/KeyPair.h:103-107,145-147`,
implemented at `Ed25519KeyPair.cpp:256-264` and `RsaKeyPair.cpp:394-416`).  For P-384 the form is
now fixed by the decision above; the P-384 override computes the 49 bytes from the loaded key and
passes exactly that vector to `fingerprint_sha256_cached()`.  It should also verify that the
normalized vector is length 49 before hashing, treating any other length as an internal error.

This digest is now the primary key reference on the network, not just the link from a
`qsoSubmission_v1` to its `callsignSigningKey_v1`:

- every hello, discovery entry, callsign key publication, and key response states a
  `publicKey` and must confirm its computed fingerprint equals `publicKeyFingerprint`
  (`Message.cpp:702-742`; `protocol.md:392,443,656,666,759-783,1370-1424`);
- `qsoSubmission_v1` names its callsign key only by fingerprint (`protocol.md:787-816`);
- `qsl_v1` `signedBy` entries name node keys by fingerprint (`protocol.md:1035-1050`);
- `keyReq_v1` can request a key by `reqFingerprint` (`protocol.md:1312-1364`);
- `CallsignPubKeyStore` keys both memory entries and `<fingerprint>.pem` disk files by the wire
  fingerprint, and `CallsignKeyStore::find_public_pem_by_fingerprint()` iterates stored keys and
  compares `fingerprint_wire()` (`CallsignKeyStore.cpp:222-261`);
- `PeerCache` and `ClientCache` look up identities by recomputing the fingerprint of the stored PEM
  (`PeerCache.cpp:42-50,990-1006`; `ClientCache.cpp:32-40,222-236`);
- `HashTree::Entry::key_fingerprint` stores the decoded 32-byte fingerprint in every submission
  record (`HashTree.h:271`).

If any implementation hashes a different encoding, implementations compute different fingerprints
for the same P-384 key and **nothing resolves**: `qsoSubmission_v1` never finds its callsign key,
`qsl_v1` never finds its node key, `keyReq_v1` never matches, and a pinned identity looks like a
different key.  `protocol.md` must record the 49-byte compressed-point normalization and that
`fingerprint_bytes()` hashes only those 49 bytes.  This is the single most consequential item in the
change.  The wire shape stays 43 base64url characters, so no field syntax changes.  Because the
network restarts from scratch, there is no need to keep or migrate any Ed25519 fingerprint; the only
requirement is that all P-384 implementations agree from the first connection.

Section 9 records the decision and its rationale and measurements.

### 5.2 No algorithm tag on the wire

There is no explicit algorithm field in any message or in the fingerprint.  With Ed25519 replaced
wholesale, that is fine: there is one identity algorithm, P-384, and the algorithm is implied by the
key PEM's SPKI OID when the PEM is parsed.  The key travels in `nodeHello_v1`, `clientHello_v1`,
`nodeDiscoveryResp_v1`, `callsignSigningKey_v1`, and `keyResp_v1`; a fingerprint-only reference
(`qsoSubmission_v1`, `qsl_v1` `signedBy`, `keyReq_v1`) is resolved to a PEM through those messages
or local caches, and the algorithm is available at the point the key is parsed and a signature is
verified.  RSA remains LoTW-only and is refused as an identity key.

No wire-format field change is required for P-384.  `protocol.md` records that P-384 is the only
identity algorithm, that fingerprints resolve to P-384 PEMs, and that the P-384 signature encoding
is fixed-length P1363 (section 5.3).  Because all nodes, keys, configs, caches, and stores restart
from scratch, there is no mixed Ed25519/P-384 rollout, no version gate, and no old-node compatibility
problem.  Ed25519 identity support is removed.

This does mean, as `docs/post-quantum-crypto.md` section 6.3 notes, that a future pure key-id-only
QSO format with no resolvable PEM would need an explicit algorithm field first.  That is not needed
for P-384.

### 5.3 Signature encoding is fixed-length IEEE P1363 `r || s` (decided)

Ed25519 signatures are fixed 64 bytes.  P-384 signatures are **exactly 96 bytes**, using the IEEE
P1363 raw form: a 48-byte big-endian `r` followed by a 48-byte big-endian `s`, each zero-padded to
exactly 48 bytes.  This is the same fixed-`r || s` form used by RFC 7518 section 3.4 for JWS
`ES384` and by PKCS#11 `CKM_ECDSA`.  The wire and storage base64url text is always **128
characters** with no padding.  The form is big-endian, low-S canonicalized (section 6.4), and
always produced with deterministic `nonce-type:1` signing (section 6); there is no random-nonce
option.

The protocol, the store, and every signature field use this 96-byte form.  OpenSSL's EVP API emits
and consumes DER internally, so `P384KeyPair` converts at its boundary (section 4):

- On sign: call EVP sign (with deterministic `nonce-type:1`), parse the returned DER with
  `d2i_ECDSA_SIG()`, normalize `s` to low-S, and serialize `r` and `s` with `BN_bn2binpad()` into
  96 bytes.
- On verify: require exactly 96 bytes, split into 48-byte `r` and 48-byte `s`, check each is in
  `[1, n-1]` and the low-S rule, build an `ECDSA_SIG` with `ECDSA_SIG_set0()`, DER-encode it with
  `i2d_ECDSA_SIG()`, and call EVP verify.  Wrong length, out-of-range values, or non-low-S values
  are a failed verification (return false), not an exception.

The current code's fixed 64-byte checks (section 3.4) become fixed 96-byte checks:

- `Message.cpp:1670-1676` and `Message.h:434` - QSO submission structural validation and its
  documentation;
- `Qsl.cpp:998-1010,1138,1160` and `Qsl.h:210-211` - QSL/advisory signature verification;
- `HashTree.h:252-255,273` and `HashTree.cpp:236-250,1641-1656` - `PayloadSignature` becomes
  `std::array<uint8_t, 96>`, the stored payload signature is 96 bytes, and the entry-id input hashes
  96 bytes; `docs/hash-storage.md:252-273` changes its "64 bytes raw" wording to 96 bytes;
- `QslValidator.cpp:202-214` - verification from the stored entry signature.

This is simpler than a DER variable-length design: no DER parser touches network input or stored
records, every signature field has one exact length, and the existing fixed-size `HashTree` layout
stays fixed-size (at 96 bytes).  Because the datastore restarts from scratch, there is no existing
64-byte entry id to preserve.  If the `HashTree` format version should reflect the changed entry-id
input, bump it in the same pass (or document that the store restarts with format version 1).

Signature bytes are also used as **equality/dedup keys**: `QslReceiver` compares
`entry.signature` strings (`QslReceiver.cpp:23-34,99-110`), `QslRecordStore` deduplicates signature
tuples by exact signature text (`QslRecordStore.cpp:114-120,168-180`), and `MatchCoordinator`
builds publication keys from the signature text (`MatchCoordinator.cpp:81-100`).  Deterministic
signing (section 6) keeps re-signing reproducible, and the low-S rule (section 6.4) keeps the
96-byte encoding canonical so a malleated signature cannot create a second entry or signature
tuple.

### 5.4 Config and caches

`nodeKeyPair` / `clientKeyPair` hold a PKCS#8 PEM and are loaded **algorithm-agnostically**
(`node/src/dqvn-node.cpp:3030`, `client/src/dqvn-client.cpp:1174`); the PEM OID carries the type, so
no `keyAlgorithm` field is required.  The client puts its parsed identity key into the process-wide
`KeyCache` (`dqvn-client.cpp:1183`); the node does the same (`dqvn-node.cpp:3216-3219`).  `KeyCache`
caches parsed `crypto::KeyPair` objects keyed by component id (`lib/include/KeyCache.h`, capacity
from `lruIdCacheSize`), so the per-frame PEM-parse cost that task 34 tracked is now largely removed;
verification cost remains.  With the wholesale replacement, existing Ed25519 config keys are not
loaded; the network generates fresh P-384 keys on restart.

`PeerCache` and `ClientCache` still store `pubkey` as a PEM string and compare for TOFU equality on
the exact PEM text.  The current comparison sites are `PeerCache.cpp:454,490,850,927`,
`OutboundConnectionManager.cpp:2199,2267`, and `PeerConnection.cpp:750,924`.  Those comparisons work
for P-384 raw key material, and there is no key-algorithm migration to handle because the caches
restart empty.  The compressed/uncompressed PEM equality issue in section 9.5 still applies among
P-384 peers.  `CallsignPubKeyStore` re-renders accepted PEMs through `public_key_pem()` before
storing, but `PeerCache`/`ClientCache` keep the PEM as received.

### 5.5 Client callsign signing keys

`client/src/dqvn-client.cpp` no longer names a key at all: `submission` takes the key for
`--mycall` from the callsign key store (`dqvn::CallsignKeyStore`, `lib/src/CallsignKeyStore.cpp`),
which reads and writes PEM and hands the key out as
`std::shared_ptr<const crypto::KeyPair>`.  The raw-32-byte `--keyfile` option is gone (gh issue
#52).  The load already dispatches on the PEM's algorithm; replacing Ed25519 needs the P-384 case
in the dispatcher, `generate_callsign_keypair()` switched to `P384KeyPair::generate()` (`:41-46`),
and `kIdentityAlgorithm` set to `"p384"` (`CallsignKeyStore.cpp:86`, because the store refuses any
key that is not an identity key).  `find_public_pem_by_fingerprint()` (`:222-261`) compares wire
fingerprints, so it works unchanged once P-384 keys parse.  Existing Ed25519 callsign key files are
not migrated; the stores restart from scratch.

On the node side, `CallsignPubKeyStore` (`lib/src/CallsignPubKeyStore.cpp`) accepts published
callsign keys, validates algorithm at `:158`, requires the fingerprint to agree, and stores memory
entries and on-disk files under the wire fingerprint.  `KeyQueryHandler::parse_identity_key()`
(`lib/src/KeyQueryHandler.cpp:24-51`) validates key queries' keys and algorithm at `:42`.
`QslValidator::resolve_key()` (`lib/src/QslValidator.cpp:143-176`) validates the resolved callsign
key's algorithm at `:167`.  All three follow `kIdentityAlgorithm` to `"p384"` and the dispatcher to
`P384KeyPair`; their fingerprint handling is algorithm-agnostic.

### 5.6 Unaffected

- Frame size: `kMaxFrameSize` is 1 MiB (`lib/include/OutboundConnectionManager.h:717`); a 96-byte
  signature against 64 does not stress it.
- LoTW: RSA remains LoTW-only and is not an identity algorithm.
- Build: `makefiles/lib/crypto.mk` needs no change; P-384 is in the same libcrypto already linked.
  Only `lib/src/crypto/Makefile` needs `P384KeyPair.cpp` added and `Ed25519KeyPair.cpp` removed.
- Blind matching (Category C): untouched.
- Existing network state: all keys, configs, caches, and datastores restart from scratch, so no
  migration or backward-compatibility work is required.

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
  currently pass `nullptr` for the pctx (`lib/src/crypto/KeyPair.cpp:690,721`), so enabling
  deterministic signing requires capturing the pctx and gaining a parameter (for example a
  `bool deterministic` or a scheme descriptor), or implementing the signing path in
  `P384KeyPair`.

Reproducibility confirmed through the C API (same message signed twice, byte-identical):
`qso-0` 103 bytes, `qso-1` 102, `qso-2` 102, `qso-3` 103, all "same=yes"; the default nonce gave
differing lengths and differing bytes on every pair.  Those byte lengths are OpenSSL's internal
DER; after conversion to P1363 every P-384 signature is 96 bytes regardless of the nonce.

### 6.2 Signature length: DER varies, P1363 is fixed at 96 bytes

**Decision:** signatures on the wire and in storage are fixed 96-byte P1363 values.  Had they been
carried in DER, deterministic signing would not have made them fixed length.  Measured over 400
distinct messages, deterministic versus random:

| DER length | 101 | 102 | 103 | 104 |
|---|---|---|---|---|
| random nonce, count | 1 | 107 | 212 | 80 |
| deterministic nonce, count | 1 | 103 | 200 | 96 |
| analytic expectation | 0.4% | 25.0% | 49.6% | 25.0% |

The distributions are the **same**, and both match the analytic expectation.  DER encodes `r` and
`s` as INTEGERs, each a 384-bit value with a `0x00` prefix whenever the value's top bit is set, so
each integer is 47, 48, or 49 bytes (probabilities 1/256, 127/256, 128/256), and the total is
`2 + 2 + len(r) + len(s)`.  The length depends only on the magnitudes of `r` and `s`, not on how
`k` was chosen.  Analytically DER lengths range from 8 bytes (`r = s = 1`) to 104 bytes
(`6 + 49 + 49`); 100-104 is the typical range.

**The protocol does not use DER.**  The fixed P1363 encoding of section 5.3 always serializes `r`
and `s` as two 48-byte big-endian zero-padded values, so every P-384 signature is exactly **96
bytes** and **128 base64url characters**, whether the nonce was deterministic or random.  DER
exists only inside OpenSSL's EVP calls and is converted immediately in `P384KeyPair`.

### 6.3 What deterministic signing buys

It is required for P-384:

- **Reproducibility.** Identical input yields identical bytes, which makes regression tests and
  audit comparison possible, and restores the property Ed25519 had and the default ECDSA does not.
  More concretely, `HashTree::entry_id()` hashes the QSO signature into the entry id
  (`HashTree.cpp:1641-1656`, `docs/hash-storage.md:252-273`): with a random nonce, re-submitting the
  same QSO award would produce a different signature and therefore a different entry id, breaking
  the documented rule that a re-encrypted retransmission is the same entry and a changed award is a
  new one.  The QSL dedup tuple (`QslReceiver.cpp:23-34,99-110`, `QslRecordStore.cpp:114-120`) and
  `MatchCoordinator::signature_key()` (`MatchCoordinator.cpp:81-100`) also treat the signature text
  as part of identity, so a node re-signing the same QSL with a random nonce would create a second
  signature entry instead of a duplicate.
- **Removes a catastrophic-failure class.** Random-nonce ECDSA leaks the private key if `k` ever
  repeats or is biased.  Deriving `k` from the key and message eliminates that dependency on RNG
  quality, which matters for a network that runs on cheap or unattended hardware.
- **No cost.** It is one signature parameter, no wire change, no size change.

**Decision:** `P384KeyPair` always signs with deterministic `nonce-type:1`; there is no
random-nonce signing path.  The protocol is explicit that signatures are fixed-length 96-byte
P1363 values and a verifier accepts exactly that length.

### 6.4 Malleability matters because signature bytes are identity

ECDSA signatures are malleable: if `(r, s)` is valid then `(r, n - s)` is also valid.  Ed25519 had
no such issue.  Now that `HashTree::entry_id()` hashes the signature bytes and QSL signature dedup
keys on exact signature text, a malleated re-encoding of a P-384 signature would produce a distinct
QSO entry id or a second QSL `signedBy` entry for the same node (and, unlike DER, both encodings
would be the same 96 bytes because P1363 zero-pads both).  **Decision: low-S canonicalization.**

- The signer normalizes `s` to low-S (`s <= n/2`, replacing `s` with `n - s` when it is larger)
  before serializing the 96 bytes.
- The verifier rejects any signature whose `s > n/2`.

Because the network restarts from scratch, all P-384 signatures are held to this rule from the
first connection; there is no legacy high-S signature to accept.  Document it in `protocol.md` and
`docs/hash-storage.md`.

## 7. Effort estimate

| Task | Size | Notes |
|---|---|---|
| `P384KeyPair` + P1363 conversion + four dispatchers | ~400-450 | Modeled on `RsaKeyPair`; pin curve (3.2) |
| Implement 49-byte SEC1 fingerprint | ~30-50 | Normalize compressed/uncompressed; hash only 49 B (5.1) |
| Remove Ed25519; adopt P-384 | ~150-250 | Delete `Ed25519KeyPair`; `p384` gate |
| `evp_sign`/`evp_verify` capture pctx | ~20 | Required for `nonce-type` (6.1) |
| Low-S + deterministic signing | ~30-50 | Always `nonce-type:1`; reject high-S (6.3-6.4) |
| Change fixed 64-byte signature checks to 96 bytes | ~40-80 | `Message`, `Qsl`, `HashTree`, `QslValidator`; docs |
| `protocol.md` + `hash-storage`: record decisions | doc | 49-byte fp; 96-byte P1363; P-384 only |
| `KeyCache` parsed-key caching (task 34) | done | Already in `lib/src/KeyCache.cpp`; keyed by component id |

Files touched: `lib/include/crypto/P384KeyPair.h` and `lib/src/crypto/P384KeyPair.cpp` (new),
`lib/include/crypto/Ed25519KeyPair.h` and `lib/src/crypto/Ed25519KeyPair.cpp` (removed),
`lib/src/crypto/Makefile`, `lib/src/crypto/KeyPair.{h,cpp}`, `lib/src/Message.{h,cpp}`,
`lib/src/Qsl.{h,cpp}`, `lib/include/HashTree.h`, `lib/src/HashTree.cpp`, `lib/src/QslValidator.cpp`,
`lib/src/config/Config.cpp`, `lib/src/CallsignKeyStore.cpp` (and `.h` comments),
`lib/src/CallsignPubKeyStore.cpp` (and `.h` comments), `lib/src/KeyQueryHandler.cpp`,
`lib/src/EstablishedMessageHandler.cpp`, `lib/src/OutboundConnectionManager.cpp`,
`node/src/PeerConnection.cpp`, `protocol.md`, `docs/hash-storage.md`.

## 8. Implementation plan

The design decisions are fixed; record and implement them in this order:

1. Record in `protocol.md` and `docs/hash-storage.md` (sections 5.1 and 9): P-384 is the only
   identity algorithm; every key is normalized to the 49-byte SEC1 compressed point for
   fingerprinting and `fingerprint_bytes()` hashes only those 49 bytes; signatures are fixed
   96-byte big-endian P1363 `r || s`, low-S canonicalized, and always deterministic via
   `nonce-type:1`; DER is only for key storage/PEM; the network restarts from scratch.
2. Implement `P384KeyPair` with curve pinning, DER key/PEM serialization (keys only), the 49-byte
   SEC1 fingerprint normalization, P1363 conversion on sign/verify, always-deterministic signing,
   and low-S canonicalization.
3. Replace Ed25519 wholesale: switch the four `KeyPair.cpp` dispatchers to `P384KeyPair`, set
   `kIdentityAlgorithm = "p384"` and reword the error strings/comments, switch the two generators,
   and delete `Ed25519KeyPair`.
4. Change the fixed 64-byte signature checks in `Message.cpp`, `Qsl.cpp`, `HashTree`,
   `QslValidator.cpp`, and `docs/hash-storage.md` to fixed 96-byte checks.
5. Update the docs and tests for a P-384-only network.  There is no installed-base compatibility,
   mixed-algorithm rollout, TOFU migration, or datastore migration work.

## 9. The 49-byte SEC1 compressed point is the canonical fingerprint form (decided)

**Decision:** fingerprints are SHA-256 over the **49-byte SEC1 compressed public-key point**: the
`0x02`/`0x03` parity prefix and the 48-byte big-endian `X` coordinate.  Every P-384 key is
normalized to this form for fingerprinting regardless of the point encoding in its PEM or SPKI, and
`fingerprint_bytes()` hashes the 49-byte SEC1 value only.  This section records the decision and
its rationale; it replaces the earlier open question about which EC encoding to hash.

Signature encoding is separate: signatures use fixed 96-byte P1363 `r || s` (section 5.3), not DER
and not this point form.  Key storage and PEM transport remain standard DER SPKI / PKCS#8.

### 9.1 There are two distinct "raw forms" in the codebase, and they must not be conflated

`KeyPair::public_key()` returns "the subclass-specific raw byte form", and `fingerprint_bytes()`
hashes "the key's raw public-key byte form" (`lib/include/crypto/KeyPair.h:67-73,103-107,147`).  For
Ed25519 these were the same 32 bytes and the question never arose.  For P-384, the two distinct
forms are:

- the **canonical fingerprint form** - the 49-byte compressed point, which a third party can hash
  or store without any further context; and
- an **API-derived** form - whatever libcrypto hands back for the local key object (for example
  `OSSL_PKEY_PARAM_PUB_KEY`, which preserves the encoding the key was loaded with).

The decision is that the fingerprint is defined over the 49-byte canonical form, derived
deterministically, and `fingerprint_bytes()` must never hash the API-derived form or any other
encoding.  That is the whole of the safety argument, and it is easy to get wrong.  The shared
`fingerprint_sha256_cached()` helper (`KeyPair.cpp:362-372`) only hashes what `fingerprint_bytes()`
gives it, so the P-384 override must construct the 49-byte canonical value itself.

### 9.2 The reason compressed is the fingerprint choice

**It is simple and unambiguous, and the code's existing idiom does not transfer cleanly.**
`Ed25519KeyPair::fingerprint_bytes()` and `RsaKeyPair::fingerprint_bytes()` both hash a stored byte
sequence holding *only* public key material - 32 bytes, or the modulus
(`lib/src/crypto/Ed25519KeyPair.cpp:256-264`, `lib/src/crypto/RsaKeyPair.cpp:394-416`).  If the
P-384 subclass stores the public key as SPKI DER (the natural choice, since that is what the loaders
and `public_key()` want for RSA parity), then hashing "the raw bytes" would hash a structure
containing an **AlgorithmIdentifier with an OID**, not key material.  That is exactly what
`RsaKeyPair::fingerprint_bytes()` rejects in prose (`RsaKeyPair.cpp:396-401`): hashing the DER
"would change a fingerprint whenever an encoding detail changed, while two keys with the same
modulus are the same key".  The same argument applies with more force to EC, because SPKI DER for
the same point is 72 bytes compressed and 120 bytes uncompressed.

So the subclass has a canonical raw form independent of what the PEM carries, and the compressed
point is that form: 49 bytes, self-contained, fixed-length, and a genuine function of the key
rather than of an encoding.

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

### 9.4 Normalization requirement: always hash the 49-byte compressed point

The decision requires every P-384 key to be normalized to the 49-byte compressed point before
fingerprinting.  The loaded PEM/SPKI may carry either point encoding - compressed (49 bytes) or
uncompressed (97 bytes) - and both must produce the same 49-byte fingerprint input.  It is **not**
acceptable to hash the 97-byte form, the SPKI DER, the API-retained encoding, or "49 or 97
depending on how the key was loaded"; any of those makes the fingerprint encoding-dependent
(section 9.3), so a compressed PEM from a third-party tool would generate a different fingerprint
for the same key and the `qsoSubmission_v1` would not resolve.

Normalization is exact, fixed-length, and cheap - odd/even on `Y`, no curve arithmetic:

```
compressed = (Y[47] & 1) ? (0x03 || X) : (0x02 || X)     # 1 + 48 bytes
```

`fingerprint_bytes()` takes the key's uncompressed point, applies this rule, checks that the
resulting vector is exactly 49 bytes, and hashes only that vector (never the input bytes from the
API).  Verified to reproduce libcrypto's own answer byte-for-byte, so no corner of the codebase
needs a deprecated EC API to reach it.  A key whose point cannot be normalized (malformed or
off-curve) is rejected at load; it does not reach fingerprinting.

### 9.5 The real cost: PEM string equality in the TOFU caches

The cost of compressed is **not** in the fingerprint.  It is that the codebase transports and
compares **whole PEM strings**, and does so in **8 places** for TOFU pinning:
`PeerCache.cpp:454,490,850,927`, `OutboundConnectionManager.cpp:2199,2267`, and
`PeerConnection.cpp:750,924`.  (It also persists them: `PeerCache::pubkey` in `lib/include/PeerCache.h:33`,
`ClientCache` `pubkey` in `lib/include/ClientCache.h:22`.)

If only some peers normalize their stored or transmitted PEM, one of these string comparisons fails
and the code treats it as a **TOFU violation** - `PeerConnection.cpp:750` refuses the connection
outright ("rejecting").  That is a hard failure, not a soft one, and it is cross-implementation:
OpenSSL's own tooling defaults to uncompressed, so a peer using `openssl ec -pubout` in the default
configuration will send uncompressed.

**Decision (T12 audit):** normalize the fingerprint only and leave the PEM pin comparisons as
exact text equality.  `PeerCache`/`ClientCache` keep the PEM string the peer sent and
`OutboundConnectionManager`/`PeerConnection` compare that string byte-for-byte on each hello; this
is deliberate and documented in `protocol.md`.  Both point encodings hash to the same 49 bytes for
fingerprint lookup, but two PEM spellings of one key are distinct pinned text, so a peer must
present a stable PEM spelling for its identity key and a changed spelling is a TOFU mismatch.
Explicit PEM normalization on receipt/creation is deliberately not added: it would mean rewriting
a peer's identity text before pinning it and must be designed carefully so a normalization bug
cannot become a TOFU bypass.  `CallsignPubKeyStore` continues to store the re-rendered
`public_key_pem()` rather than the received PEM, keyed by the normalized fingerprint; that
difference from the TOFU caches is intentional.

### 9.6 Compressed as the on-the-wire PEM representation (optional)

The decision above fixes the fingerprint input.  It does not require rewriting PEM transport: key
PEMs remain standard SPKI DER, which by default carries the uncompressed point, and normalization
to 49 bytes happens for fingerprinting.  If compressed PEM is also desired on the wire, the sizes
are:

| Item | Uncompressed | Compressed |
|---|---|---|
| SPKI public-key PEM | 215 B | 150 B |
| Public-key point | 97 B | 49 B |

A 150-byte PEM versus 215 is a modest saving, and it appears once per hello and once in a
`callsignSigningKey_v1` broadcast - nowhere near the constraint that matters (the 1 MiB frame cap,
and the post-quantum case in `docs/post-quantum-crypto.md`).  So the wire-size argument for
compressed PEM is real but weak.  The argument that does carry is the same as 9.2: one canonical
form, chosen once, is worth more than 65 bytes.  The protocol decision is about the fingerprint
input; compressed PEM transport may be adopted later without changing fingerprints.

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
   `EVP_PKEY_new_raw_public_key` without a group (and the old
   `Ed25519KeyPair::from_public_key()`) accept any bytes.  The P-384 subclass must use the
   group-aware constructor so a tampered point cannot be accepted and later fail verification in a
   way that looks like a signature problem.

**Decision:** the **49-byte compressed point** is the canonical raw public-key form for
fingerprints.  Every P-384 key is normalized to it before hashing, and `fingerprint_bytes()` hashes
only those 49 bytes.  All 8 TOFU comparisons remain as they are (both sides hash to the same 49
bytes), `protocol.md` records the 49-byte compressed form and that only those bytes are hashed, and
the subclass computes the compressed form explicitly rather than relying on any libcrypto accessor.

## 10. Task list to complete the P-384 migration

Filed in GitHub under milestone `M06.1 -- switch from Ed25519 to P-384`: T1 is #163, T2 #164,
T3 #165, T4 #166, T5 #167, T6 #168, T7 #169, T8 #170, T9 #171, T10 #172, T11 #173,
T12 #174, T13 #175, T14 #176, T15 #177, T16 #178, and T17 #179.  Dependencies are linked in
GitHub as blocked-by relationships and listed for each task below.  This is a wholesale
replacement: no task preserves Ed25519 compatibility, installed keys, TOFU state, or old
datastore contents.

### Protocol and documentation

- [x] **T1: Record all fixed decisions in `protocol.md` and `docs/hash-storage.md`.** (gh #163)
  P-384 is the only identity algorithm, Ed25519 identity support is removed, RSA remains LoTW-only,
  and all keys/configs/caches/datastores restart from scratch.  Record that a fingerprint is
  SHA-256 of the normalized 49-byte SEC1 compressed point and `fingerprint_bytes()` hashes only
  those 49 bytes, never SPKI/97-byte/API-retained forms.  Record fixed 96-byte big-endian P1363
  `r || s`, low-S canonicalization (signer normalizes `s <= n/2`, verifier rejects `s > n/2`), and
  always-deterministic signing via `nonce-type:1`.  State that DER is used only for key storage/PEM,
  not signatures.  Update `docs/hash-storage.md` section 6.1 from 64-byte to 96-byte raw signature.
  Dependencies: none.

- [x] **T2: Implement `P384KeyPair` core and key loading.** (gh #164)
  Add `lib/include/crypto/P384KeyPair.h` and `lib/src/crypto/P384KeyPair.cpp` modeled on
  `RsaKeyPair`: secp384r1 generation through `EVP_PKEY_CTX`, DER SPKI public / traditional
  ECPrivateKey private storage (PKCS#8 PEM output), string/istream/file PEM loaders including
  passphrase overloads, SPKI and certificate
  construction, `algorithm()` returning `"p384"`, `bits()` 384, `public_key()`, `private_key()`,
  `public_key_pem()`, `private_key_pem()`.  Pin the curve in every loader and construction path:
  verify the key is EC and exactly secp384r1 (group name and/or `EVP_PKEY_bits() == 384`), reject
  P-256, secp256k1, Brainpool, and other EC keys, and use the group-aware raw point constructor so
  off-curve points are rejected at load.  Add `P384KeyPair.cpp` to `lib/src/crypto/Makefile`.
  Dependencies: T1.

- [x] **T3: Implement the 49-byte SEC1 fingerprint normalization.** (gh #165)
  In `P384KeyPair::fingerprint_bytes()`, normalize every loaded public key (compressed or
  uncompressed PEM/SPKI) to the 49-byte SEC1 compressed point `(0x02 or 0x03) || X` and pass only
  that 49-byte vector to `fingerprint_sha256_cached()`.  Verify the normalized vector is length 49
  and never hash 97 bytes, SPKI DER, `OSSL_PKEY_PARAM_PUB_KEY`, or any API-retained encoding.
  Include known-answer vectors for compressed and uncompressed PEM inputs yielding the same
  43-character `fingerprint_wire()`.
  Dependencies: T1, T2.

- [x] **T4: Implement 96-byte P1363 signatures with low-S and deterministic nonce.** (gh #166)
  `P384KeyPair::sign()` calls EVP with `EVP_sha384()` and captures the `EVP_PKEY_CTX*` from
  `EVP_DigestSignInit()` to set `nonce-type:1` unconditionally (extend the shared `evp_sign()` or
  implement the path in the subclass); parse the returned DER with `d2i_ECDSA_SIG()`, normalize
  `s` to low-S (`s = n - s` when `s > n/2`), and serialize 48-byte big-endian zero-padded `r` then
  48-byte `s` with `BN_bn2binpad()` into exactly 96 bytes.  `verify()` requires exactly 96 bytes,
  splits into 48-byte `r`/`s`, checks `1 <= r,s < n` and `s <= n/2`, builds `ECDSA_SIG` with
  `ECDSA_SIG_set0()`, encodes DER with `i2d_ECDSA_SIG()`, and calls `evp_verify()`.  Wrong length,
  out-of-range, or high-S signatures return false; libcrypto failures throw with
  `ERR_error_string()` / `ERR_get_error()`.  There is no random-nonce path.
  Dependencies: T1, T2.

### Identity gate, generators, and removal of Ed25519

- [x] **T5: Replace Ed25519 with P-384 in the four `KeyPair.cpp` dispatchers.** (gh #167)
  Update `key_pair_from_private_pkey()` (`lib/src/crypto/KeyPair.cpp:238-294`),
  `KeyPair::load_public_key_pem()` (`:520-542`), `KeyPair::load_private_key_pem()` (`:544-563`),
  and `KeyPair::from_public_key_spki()` (`:619-667`): remove the Ed25519 branches and the
  `raw_ed25519_public_key()` helper (`:296-313`), add `EVP_PKEY_EC` branches dispatching to
  `P384KeyPair` with the curve pin, and change the four "supported: ed25519, rsa" error strings to
  `p384, rsa`.  Keep RSA dispatch for LoTW.
  Dependencies: T2, T4.

- [x] **T6: Set the identity gate to P-384 and reword diagnostics.** (gh #168)
  Change `lib/include/crypto/KeyPair.h:31` to `kIdentityAlgorithm = "p384"` (matching
  `P384KeyPair::algorithm()`); the 11 comparison sites (`Message.cpp:719`,
  `EstablishedMessageHandler.cpp:551,567`, `OutboundConnectionManager.cpp:69,1888`,
  `PeerConnection.cpp:70,1880`, `CallsignKeyStore.cpp:86`, `CallsignPubKeyStore.cpp:158`,
  `KeyQueryHandler.cpp:42`, `QslValidator.cpp:167`) then accept P-384 and still refuse RSA.  No
  allowlist or predicate is needed for a single identity algorithm.  Reword every Ed25519-only error
  string and comment: `Message.cpp:711,717,720`, `OutboundConnectionManager.cpp:67,72,1892`,
  `PeerConnection.cpp:72-73,1883-1884`, `EstablishedMessageHandler.cpp:554,570`,
  `QslValidator.cpp:170`, `CallsignPubKeyStore.cpp:159`, `CallsignKeyStore.cpp:87`,
  `KeyQueryHandler.cpp:43`, `KeyPair.h:24-31,56-69`, `Message.h:768`, `CallsignKeyStore.h:36`,
  `CallsignPubKeyStore.h:77`, `Config.cpp:42-47`, `dqvn-node.cpp:3014`, `dqvn-client.cpp:3923`.
  Dependencies: T1, T2.

- [x] **T7: Switch key generation to P-384.** (gh #169)
  Update `Config.cpp:generate_identity_keypair()` (`lib/src/config/Config.cpp:48-53`) and
  `CallsignKeyStore.cpp:generate_callsign_keypair()` (`lib/src/CallsignKeyStore.cpp:41-46`) to
  return `P384KeyPair::generate()`, keeping the abstract `crypto::KeyPair` return types.  Update
  their comments that currently say Ed25519/task 33.
  Dependencies: T2.

- [x] **T8: Change QSO submission signature validation to 96 bytes.** (gh #170)
  Replace the exact-64-byte check in `validate_qso_submission_payload()`
  (`lib/src/Message.cpp:1670-1676`) and the 64-byte wording in `lib/include/Message.h:434` with the
  fixed 96-byte P1363 requirement.  Update error details and any message-validation tests.
  Dependencies: T1.

- [x] **T9: Change QSL and advisory signature verification to 96 bytes.** (gh #171)
  Change `decode_signature_b64()` (`lib/src/Qsl.cpp:998-1010`), `verify_qsl_signature()` (`:1138`),
  and `verify_advisory_signature()` (`:1160`) to require 96 bytes, and update `lib/include/Qsl.h:208-233`
  comments.  Wrong length remains a verification failure, not an exception.
  Dependencies: T1.

- [x] **T10: Change `HashTree::PayloadSignature` and stored entries to 96 bytes.** (gh #172)
  Replace `std::array<uint8_t,64>` (`lib/include/HashTree.h:252-255,273`) with
  `std::array<uint8_t,96>` and update comments; `decode_identity_fields()`
  (`lib/src/HashTree.cpp:236-250`), `HashTree::entry_id()` (`:1641-1656`), and
  `QslValidator::verify_signature()` (`lib/src/QslValidator.cpp:202-214`) then handle the
  96-byte signature, and `docs/hash-storage.md:252-273` describes 96 bytes.  The datastore restarts
  from scratch, so no old entry ids are preserved; bump `HashTree::kFormatVersion` if needed to
  make an old store fail to open rather than be misread.
  Dependencies: T1.

### Caches, audit, and remaining documentation

- [x] **T11: Audit signature equality, dedup, and malleability paths.** (gh #173)
  Check `lib/src/QslReceiver.cpp:23-34,99-110`, `lib/src/QslRecordStore.cpp:114-120,168-180`, and
  `lib/src/MatchCoordinator.cpp:81-100`; verify deterministic 96-byte P1363 signatures keep dedup
  stable and low-S rejection prevents malleated duplicates.  Grep production code for remaining
  `64`, `Ed25519`, `DER`, and `signature` assumptions and fix stale comments/log strings.
  Dependencies: T4, T8, T9, T10.

- [x] **T12: Verify key, fingerprint, cache, and key-query paths for P-384-only operation.** (gh #174)
  Exercise `Message.cpp` (`invalid_public_key_fingerprint_detail()`, hellos, discovery,
  `callsignSigningKey_v1`, `keyReq_v1`, `keyResp_v1`), `CallsignPubKeyStore`, `CallsignKeyStore`,
  `KeyQueryHandler`, `PeerCache::identity_by_fingerprint()`, `ClientCache::client_by_fingerprint()`,
  and `KeyCache`.  Confirm P-384 is accepted, RSA refused, compressed and uncompressed PEM inputs
  produce the same 49-byte fingerprint, and TOFU PEM comparisons behave consistently (fingerprint
  normalization only, or explicit PEM normalization if chosen).  Confirm invalid/old Ed25519 keys
  are refused, not silently loaded.
  Dependencies: T2, T3, T5, T6, T7, T10.

- [x] **T13: Sweep remaining documentation and comments.** (gh #175)
  Update stale Ed25519-only or DER-signature statements in `README.md`, `docs/post-quantum-crypto.md`,
  `docs/todo.md`, shared headers, and any other docs not covered by T1/T6.  Keep decision text in
  this document aligned with the implementation.
  Dependencies: T1, T6.

### Tests and verification

- [ ] **T14: Add P-384 crypto unit tests.** (gh #176)
  Cover key generation, PEM and DER round trips, passphrase-protected loading, SPKI/certificate
  loading, curve pinning rejection of P-256/secp256k1/Brainpool EC keys, off-curve point rejection,
  fingerprint normalization to the same 49-byte compressed point from compressed and uncompressed
  PEMs, exact 96-byte big-endian P1363 output, deterministic signing reproducibility, low-S
  normalization and high-S rejection, DER-to-P1363 and P1363-to-DER conversion, and wrong-length
  and out-of-range rejection.
  Dependencies: T2, T3, T4.

- [ ] **T15: Convert the existing test suite and add P-384-only integration coverage.** (gh #177)
  Replace `Ed25519KeyPair` test helpers and fixtures with `P384KeyPair` or the parent `KeyPair`,
  update node/client integration tests (handshakes, discovery, key request/response, callsign key
  publication, QSO submission validation/storage/sync, QSL signature verification/dedup, TOFU
  caches), and change wrong-algorithm tests to use RSA rather than Ed25519.  Add a P-384-only
  end-to-end submission/QSL round trip and verify 96-byte signatures throughout.  No
  mixed-algorithm compatibility tests are needed.
  Dependencies: T2, T3, T4, T5, T6, T7, T10, T14.

- [ ] **T16: Remove `Ed25519KeyPair` and all Ed25519 identity remnants.** (gh #178)
  Delete `lib/include/crypto/Ed25519KeyPair.h` and `lib/src/crypto/Ed25519KeyPair.cpp`, remove
  `Ed25519KeyPair.cpp` from `lib/src/crypto/Makefile` (keeping `P384KeyPair.cpp` added in T2), and
  remove any remaining includes, references, cases, and tests for Ed25519 identity keys.  Keep RSA
  for LoTW.
  Dependencies: T5, T6, T7, T15.

- [ ] **T17: Run full verification.** (gh #179)
  `make clean && make -j16` then `make test`; run the targeted crypto, message, QSL, hash-tree,
  node, and client suites; check Windows/macOS compile paths as needed for the new dispatcher/EC
  code; ensure no trailing whitespace, CRLF, or em/en dash characters were introduced.
  Dependencies: T11, T12, T13, T14, T15, T16.
