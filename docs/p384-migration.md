# Migrating DQVN signing from Ed25519 to P-384

Assessment only.  No production code was changed to produce this document.  It records what a switch
of the identity signing algorithm from Ed25519 to NIST P-384 (secp384r1) would touch, which changes
are mechanical, which are protocol decisions, and how OpenSSL's deterministic-ECDSA option (the
`nonce-type` signature parameter) affects the answer.  Tests are excluded from the assessment
sections, as requested; the task list at the end includes the test work.

**Revision note (2026-12-31):** this revision updates the document for the code as it now stands.
Since the first draft, three changes materially affect the migration:

- Keys are now **referenced on the wire by SHA-256 fingerprint**.  `publicKeyFingerprint` is carried
  beside the PEM in hellos, discovery entries, `callsignSigningKey_v1`, and `keyResp_v1`; it is the
  only key reference in `qsoSubmission_v1` and in a `qsl_v1` `signedBy` entry.  `keyReq_v1` /
  `keyResp_v1` can fetch a key by fingerprint.  Fingerprints are also the names of the node's
  callsign public-key files on disk.  The canonical raw-key encoding hashed for a P-384 fingerprint
  is therefore more consequential than the first draft assumed.
- Production code now uses the abstract `crypto::KeyPair` parent class at all call sites except two
  fresh-key generators (`Config::generate_identity_keypair()` and
  `CallsignKeyStore::generate_callsign_keypair()`) and the crypto layer's own dispatchers.  The
  concrete `Ed25519KeyPair` type is otherwise confined to `lib/src/crypto/`.
- New code contains **fixed 64-byte signature-length assumptions** in QSO submission validation,
  QSL signature verification, and `HashTree::Entry`.  The first draft said nothing in the tree
  depended on a 64-byte signature; that is no longer true.  It is now one of the main code tasks.

## 1. Bottom line

The switch is **moderate effort, and the groundwork is largely already in place**.  The crypto layer
was deliberately abstracted for exactly this: an abstract `crypto::KeyPair` base with concrete
`Ed25519KeyPair` and `RsaKeyPair` subclasses, algorithm-agnostic PEM/SPKI/certificate loaders, a
shared EVP sign/verify path, and a shared fingerprint pipeline in the base class.  Buglist task 33
("replace concrete `Ed25519KeyPair` call sites with `KeyPair`") is Done, so a `P384KeyPair` subclass
drops in the way `RsaKeyPair` did.

The work is **not** the 256-bit constants.  It is:

1. the single "identity algorithm" gate, which is now an equality test against one scalar
   (`crypto::kIdentityAlgorithm = "ed25519"`) at 11 sites and must become an allowlist or predicate;
2. one encoding decision for the P-384 key fingerprint, now used as the network-wide key reference
   and cache/file name;
3. an asymmetry in the shared EVP helpers needed for deterministic ECDSA; and
4. removing fixed 64-byte signature-length assumptions from `Message.cpp`, `Qsl.cpp`,
   `HashTree`, `QslValidator.cpp`, and `docs/hash-storage.md`.

Nothing in the production code assumes a 32-byte public key outside `Ed25519KeyPair` and the
algorithm-gate/generator sites, and there is no wire-size crisis: P-384 is roughly **2x** Ed25519,
not the ~20x a post-quantum scheme would be (compare `docs/post-quantum-crypto.md`).

Deterministic signing (section 6) removes ECDSA's dependence on the RNG and makes signatures
reproducible, which is a genuine improvement and is now **required for correctness of existing
dedup/entry-id behavior**, not just for auditability.  It does **not** make the signature length
fixed.  That is the direct answer to the question that prompted the original revision, and it is
explained in section 6.2.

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

The first five rows live *inside the Ed25519 subclass*; a new subclass does not touch any of them.
The two generator functions outside the subclass return the abstract `crypto::KeyPair`, so a switch
to P-384 is one line in each.  The crypto dispatcher in `lib/src/crypto/KeyPair.cpp` also names
`Ed25519KeyPair` in its four dispatch paths (`:259`, `:532-533`, `:553-554`, `:643-644`), which is
the intended place for an algorithm to be known.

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

It must become an allowlist or predicate (for example `is_identity_algorithm(const std::string&)`),
not an equality against one string.  A second, unrelated algorithm (RSA, which is for LoTW
certificates) must never be accepted by accident, so the predicate should name the identity
algorithms explicitly rather than accept "anything the loader can parse".

Note the decision recorded for task 33 in `docs/buglist-todo.md:2135-2142`: while there was one
identity algorithm, the decision was to use `KeyPair::algorithm()` against
`crypto::kIdentityAlgorithm` and **not** add an `is_identity_algorithm()` function.  Adding P-384
reopens that decision because one scalar cannot name two accepted algorithms.

**Error strings** that name Ed25519 as the only identity algorithm must be reworded:

- `lib/src/Message.cpp:711` (shared rule string), `:717`, `:720`
- `lib/src/OutboundConnectionManager.cpp:67`, `:72`, `:1892`
- `node/src/PeerConnection.cpp:72-73`, `:1883-1884`
- `lib/src/EstablishedMessageHandler.cpp:554`, `:570`
- `lib/src/QslValidator.cpp:170`

The algorithm wording at `CallsignPubKeyStore.cpp:159`, `CallsignKeyStore.cpp:87`, and
`KeyQueryHandler.cpp:43` also prints the single scalar value and needs to name the allowed set.

Source comments describing the rule are at `KeyPair.h:24-31`, `Message.cpp:688-706`,
`Message.h:768`, `CallsignKeyStore.h:36`, `CallsignPubKeyStore.h:77`, and several of the files above.
`protocol.md:50-56` states the rule in prose, `protocol.md:780` restates it for
`callsignSigningKey_v1`, and `protocol.md:1424` still calls the `keyResp_v1` PEM a required Ed25519
PEM.

### 3.2 The loader dispatchers, and their trap

There are **four** dispatch paths in `lib/src/crypto/KeyPair.cpp`, and all must gain a P-384 case:

- `key_pair_from_private_pkey()` (`:238-294`) - the passphrase-aware private-key path; it has
  explicit Ed25519/RSA branches and its own "supported: ed25519, rsa" error at `:291-293`.
- `KeyPair::load_public_key_pem()` (`:520-542`) - switches on `EVP_PKEY_id()`, error at `:538-540`.
- `KeyPair::load_private_key_pem()` (`:544-563`) - switches on `EVP_PKEY_id()`, error at `:559-561`.
- `KeyPair::from_public_key_spki()` (`:619-667`) - used by `from_certificate()` (`:669-673`) and by
  `RsaKeyPair`'s certificate constructor; has a special Ed25519 branch and an RSA switch case, error
  at `:663-665`.

Adding a case is short, **but `EVP_PKEY_id()` returns `EVP_PKEY_EC` for every elliptic curve** -
P-256, secp256k1, Brainpool, and so on all report the same id.  A `case EVP_PKEY_EC:` that
dispatches straight to `P384KeyPair::load_...` would accept a P-256 or secp256k1 key as a valid
identity.  The subclass must therefore **pin the curve** (via `EVP_PKEY_get_group_name()` or
`EVP_PKEY_bits() == 384`, and reject anything else), and the dispatcher must not widen the gate as
a side effect of adding the case.  This is the single most likely implementation defect in the whole
change, and it is silent: an accepted wrong-curve key still verifies its own signatures.  The SPKI
path (`from_public_key_spki`) needs the same curve pin.

The concrete loaders already pin their algorithm through `KeyPair::pem_read_private_key()` and
`pem_read_public_key()` with `expected_pkey_id` (`Ed25519KeyPair.cpp:267,300`).  For EC that check
alone is insufficient; `P384KeyPair`'s loaders must additionally verify the curve.

### 3.3 Concrete generation sites

The remainder of task 33's sweep:

- `lib/src/config/Config.cpp:48-53` - `generate_identity_keypair()` hardcodes
  `Ed25519KeyPair::generate()` and returns `std::unique_ptr<crypto::KeyPair>`.
- `lib/src/CallsignKeyStore.cpp:41-46` - `generate_callsign_keypair()` hardcodes
  `Ed25519KeyPair::generate()` and returns `std::shared_ptr<const crypto::KeyPair>`.  The store
  loads keys through the algorithm-agnostic `KeyPair::load_private_key_pem()` and holds them as
  `crypto::KeyPair`, so a new algorithm reaches the store through the dispatcher and this one
  generator.

Those are the only production call sites that construct an `Ed25519KeyPair` outside
`lib/src/crypto/`.

### 3.4 Fixed 64-byte signature-length assumptions (new since the first draft)

The production code now enforces Ed25519's fixed 64-byte signature in several places.  All must be
generalized because P-384 ECDSA signatures are DER-encoded and variable-length (section 5.3):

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

The message-header signature path is already length-agnostic: `Message::verify()`
(`Message.cpp:3073-3080`) base64-decodes and passes the bytes to `KeyPair::verify()`, and
`KeyPair::evp_verify()` (`KeyPair.cpp:713-738`) verifies with `signature.size()`.

Also, signature bytes are now used as **equality/dedup keys** in several places: `QslReceiver`
(`lib/src/QslReceiver.cpp:23-34` `same_signer_tuple`, `:99-110` tuple keys), `QslRecordStore`
(`lib/src/QslRecordStore.cpp:114-120`), and `MatchCoordinator::signature_key()`
(`lib/src/MatchCoordinator.cpp:81-100`).  Ed25519 determinism made those stable; P-384 needs
deterministic signing (section 6) and a malleability rule (section 6.4) to keep them stable.

### 3.5 Fingerprints as the key reference

Since the first draft, `publicKeyFingerprint` became the network's key identifier.  The current
wiring that P-384 must continue to work with:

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

A P-384 subclass must therefore choose and freeze exactly one raw public-key encoding for its
`fingerprint_bytes()` override, and every receiver must compute the same digest from the PEM.  See
section 5.1.

## 4. What a `P384KeyPair` subclass looks like

Model it on **`RsaKeyPair` (553 lines .cpp / 162 lines .h), not `Ed25519KeyPair`**.  P-384 has no
canonical "raw" key form, so use DER: `d2i_PUBKEY` / `i2d_PUBKEY` for the public key,
`d2i_AutoPrivateKey` for the private key, and key generation through `EVP_PKEY_CTX` with
`ec_paramgen_curve:secp384r1`.  Estimate **~300-350 lines**.  Because it is a generic key type, also
provide the concrete loader surface `RsaKeyPair` has (string/istream/file public and private loaders,
passphrase overloads that delegate to `KeyPair`'s shared passphrase loaders, `from_public_key` /
constructor from DER, certificate/SPKI construction), and add it to the four dispatchers in section
3.2.

The shared base plumbing already supports everything else with a small change:

- `sign`/`verify` take an `md`: Ed25519 passes `nullptr`, RSA passes `EVP_sha256()`, and P-384 passes
  `EVP_sha384()`.
- `KeyPair::evp_sign` (`lib/src/crypto/KeyPair.cpp:678-710`) and `evp_verify` (`:713-738`) **query
  the signature length** rather than assuming one, and verify with `signature.size()`.  Nothing in
  the base assumes 64 bytes.
- `evp_sign`/`evp_verify` currently pass `nullptr` for the `EVP_PKEY_CTX*` out-parameter of
  `EVP_DigestSignInit`/`EVP_DigestVerifyInit` (`:690`, `:721`), so enabling deterministic signing
  requires capturing the pctx (section 6.1).
- `bits()` returns 384; `public_key_pem()` / `private_key_pem()` are implemented via the shared
  `pem_public_key()` / `pem_private_key()` helpers (`KeyPair.cpp:741`, `:767`); the fingerprint
  helpers and cache live in the base.
- `from_public_key_spki()` and `from_certificate()` must dispatch to `P384KeyPair` with the curve
  pinned.

Measured on OpenSSL 3.5.9, for reference:

| Form | Ed25519 | P-384 |
|---|---|---|
| SPKI public-key PEM | 113 bytes | 215 bytes |
| PKCS#8 private-key PEM | - | 306 bytes |
| Signature (raw / DER) | 64 bytes | 100-104 bytes DER (observed 101-104) |
| Signature (URL-safe base64) | 86 chars | 135-139 chars |

## 5. Places that require major revision

These are design decisions, not line counts.

### 5.1 The fingerprint byte form for an EC key (highest value, settle first)

`fingerprint_bytes()` is defined as SHA-256 over "the key's raw public-key byte form": the 32-byte
point for Ed25519, the modulus for RSA (`lib/include/crypto/KeyPair.h:103-107,145-147`,
implemented at `Ed25519KeyPair.cpp:256-264` and `RsaKeyPair.cpp:394-416`).  **P-384 has no
canonical raw form.**  The candidates are the uncompressed SEC1 point (97 bytes), the compressed
point (49 bytes), or the SPKI DER.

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

If two implementations pick different encodings, they compute different fingerprints for the same
P-384 key and **nothing resolves**: `qsoSubmission_v1` never finds its callsign key, `qsl_v1` never
finds its node key, `keyReq_v1` never matches, and an existing pinned identity looks like a
different key.  `protocol.md` must pin exactly one encoding before any P-384 key is published.
This is the single most consequential item in the change.  The wire shape stays 43 base64url
characters, so no field syntax changes.

Section 9 evaluates the 49-byte compressed form as the pinning choice.

### 5.2 No algorithm tag on the wire

There is still no explicit algorithm field in any message or in the fingerprint.  The algorithm is
implied by the key PEM's SPKI OID when the PEM is parsed.  That continues to work for P-384: the
hello carries the PEM, discovery carries the PEM, `callsignSigningKey_v1` carries the PEM,
`keyResp_v1` carries the PEM, and a fingerprint-only reference (`qsoSubmission_v1`, `qsl_v1`
`signedBy`, `keyReq_v1`) is resolved to a PEM through those messages or local caches.  The algorithm
is therefore available at the point a key is parsed and a signature is verified.

The first draft claimed the key always travels with or before the signature.  That is no longer an
accurate statement of the protocol: `qsoSubmission_v1` and `qsl_v1` carry only fingerprints, and
`keyReq_v1` / `keyResp_v1` exist precisely because the key may be missed and fetched later.
Still, no wire-format change is strictly required for P-384, because the key (or the
`keyResp_v1` PEM that supplies it) is resolved by the time verification happens and carries its
algorithm in the SPKI OID.  What is required is that `protocol.md` name the accepted identity
algorithms and that every key-accepting path accept P-384 while still refusing RSA.

This does mean, as `docs/post-quantum-crypto.md` section 6.3 notes, that a pure key-id-only QSO
format with no resolvable PEM would need an explicit algorithm field first.  It also means an old
node that does not know P-384 will reject a P-384 hello/callsign key as an unsupported algorithm,
so the rollout in section 10 must address compatibility.

### 5.3 Signature encoding changes shape

Ed25519 signatures are **fixed 64 bytes and deterministic**.  P-384 ECDSA signatures are **DER
`ECDSA-Sig-Value`**, variable length, and with the default random nonce, **non-deterministic**:
identical input yields different bytes each run.  Measured, 400 distinct messages, length
distribution with the random nonce:

| DER length | 101 | 102 | 103 | 104 |
|---|---|---|---|---|
| count (of 400) | 1 | 107 | 212 | 80 |

The production code no longer treats 64 bytes as a mere placeholder: the fixed checks and storage
listed in section 3.4 must be changed:

- `Message.cpp:1670-1676` and `Message.h:434` - QSO submission structural validation and its
  documentation;
- `Qsl.cpp:998-1010,1138,1160` and `Qsl.h:210-211` - QSL/advisory signature verification;
- `HashTree.h:252-255,273` and `HashTree.cpp:236-250,1641-1656` - the stored payload signature and
  entry-id input, plus `docs/hash-storage.md:252-273`;
- `QslValidator.cpp:202-214` - verification from the stored entry signature.

The `HashTree` change is the most delicate: the entry id of `docs/hash-storage.md` section 6.1
currently includes the 64-byte signature as raw bytes.  A variable-length signature needs a
variable-length representation in `Entry`, `decode_identity_fields()`, the stored line, and the
entry-id input.  Keep existing Ed25519 entry ids unchanged if possible; decide whether the P-384
encoding needs a length prefix in the entry-id hash input (the current fields before the signature
are fixed size, so the signature is last, but an explicit length is safer for a variable field).

Signature bytes also participate in dedup and identity equality: `QslReceiver` compares
`entry.signature` strings in `same_signer_tuple()` and tuple keys
(`QslReceiver.cpp:23-34,99-110`), `QslRecordStore` deduplicates signature tuples by exact signature
text (`QslRecordStore.cpp:114-120,168-180`), and `MatchCoordinator` builds publication keys from the
signature text (`MatchCoordinator.cpp:81-100`).  A random nonce would make a re-signed QSO get a
different entry id and a re-signed QSL add a second signature from the same node, so deterministic
signing (section 6) and a malleability rule (section 6.4) are required for behavior parity with
Ed25519.  The wire form changes from 86 base64 characters to 135-139 characters, and a protocol note
on DER encoding and signature length is warranted.

### 5.4 Config and caches

`nodeKeyPair` / `clientKeyPair` hold a PKCS#8 PEM and are loaded **algorithm-agnostically**
(`node/src/dqvn-node.cpp:3030`, `client/src/dqvn-client.cpp:1174`); the PEM OID carries the type, so
no `keyAlgorithm` field is strictly required (adding one would be tidier and self-documenting).
The client puts its parsed identity key into the process-wide `KeyCache`
(`dqvn-client.cpp:1183`); the node does the same (`dqvn-node.cpp:3216-3219`).  `KeyCache` caches
parsed `crypto::KeyPair` objects keyed by component id (`lib/include/KeyCache.h`, capacity from
`lruIdCacheSize`), so the per-frame PEM-parse cost that task 34 tracked is now largely removed;
verification cost remains.

`PeerCache` and `ClientCache` still store `pubkey` as a PEM string and compare for TOFU equality on
the exact PEM text.  The current comparison sites are `PeerCache.cpp:454,490,850,927`,
`OutboundConnectionManager.cpp:2199,2267`, and `PeerConnection.cpp:750,924`.  Those comparisons work
unchanged for P-384 raw key material, though a key-algorithm change on an existing id would look
like a TOFU violation - the same caveat `docs/post-quantum-crypto.md` section 6.5 raises.
`CallsignPubKeyStore` re-renders accepted PEMs through `public_key_pem()` before storing, but
`PeerCache`/`ClientCache` keep the PEM as received, so the compressed/uncompressed PEM equality
issue in section 9.5 still applies there.

### 5.5 Client callsign signing keys

`client/src/dqvn-client.cpp` no longer names a key at all: `submission` takes the key for
`--mycall` from the callsign key store (`dqvn::CallsignKeyStore`, `lib/src/CallsignKeyStore.cpp`),
which reads and writes PEM and hands the key out as
`std::shared_ptr<const crypto::KeyPair>`.  The raw-32-byte `--keyfile` option is gone (gh issue
#52).  The load already dispatches on the PEM's algorithm; what a `P384KeyPair` needs is a case in
the dispatcher, a case in the store's `generate_callsign_keypair()` (`:41-46`), and the identity
gate widened (`CallsignKeyStore.cpp:86`, because the store refuses any key that is not an identity
key).  `find_public_pem_by_fingerprint()` (`:222-261`) already compares wire fingerprints, so it
works unchanged once P-384 keys parse.

On the node side, `CallsignPubKeyStore` (`lib/src/CallsignPubKeyStore.cpp`) accepts published
callsign keys, validates algorithm at `:158`, requires the fingerprint to agree, and stores memory
entries and on-disk files under the wire fingerprint.  `KeyQueryHandler::parse_identity_key()`
(`lib/src/KeyQueryHandler.cpp:24-51`) validates key queries' keys and algorithm at `:42`.
`QslValidator::resolve_key()` (`lib/src/QslValidator.cpp:143-176`) validates the resolved callsign
key's algorithm at `:167`.  All three need the widened identity predicate and a P-384 dispatcher;
their fingerprint handling is algorithm-agnostic.

### 5.6 Unaffected

- Frame size: `kMaxFrameSize` is 1 MiB (`lib/include/OutboundConnectionManager.h:717`); a 104-byte
  signature against 64 does not stress it.
- LoTW: RSA remains LoTW-only and is not an identity algorithm.
- Build: `makefiles/lib/crypto.mk` needs no change; P-384 is in the same libcrypto already linked.
  Only `lib/src/crypto/Makefile` needs the new `P384KeyPair.cpp` source added to
  `libdqvn_crypto_CXXFILES`.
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
  currently pass `nullptr` for the pctx (`lib/src/crypto/KeyPair.cpp:690,721`), so enabling
  deterministic signing requires them to capture the pctx and gain a parameter (for example a
  `bool deterministic` or a scheme descriptor), or to be bypassed by the subclass.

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
  does (`signature.size()`), so the crypto layer needs no change for this alone, but the fixed
  64-byte checks in section 3.4 must all be removed, including the fixed-size
  `HashTree::PayloadSignature`.
- The wire form is **135-139 base64 characters** (from 101-104 DER bytes), not a constant.
- There is no longer a `Message.cpp` signature-length TODO to keep open; the fixed check now in
  `validate_qso_submission_payload()` is an active rule that must become a range/shape rule.

### 6.3 What deterministic signing buys

It is still worth adopting, and for P-384 it is now effectively required:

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

It should therefore be **the default for the P-384 subclass**, while being explicit in the protocol
that signatures are variable-length and that a verifier must accept any valid length.

### 6.4 Malleability matters because signature bytes are identity

DER ECDSA signatures are malleable: if `(r, s)` is valid then `(r, n - s)` is also valid.  Ed25519
had no such issue.  Now that `HashTree::entry_id()` hashes the signature bytes and QSL signature
dedup keys on exact signature text, a malleated re-encoding of a P-384 signature would produce a
distinct QSO entry id or a second QSL `signedBy` entry for the same node.  The protocol must pick a
rule before P-384 signatures are published: either canonical low-S encoding (signer always emits
`s <= n/2`, and optionally the verifier rejects `s > n/2`) or dedup/identity rules that do not use
the signature bytes as the sole uniqueness key.  Low-S is the smaller change and preserves the
existing entry-id/dedup shape; whichever is chosen must be documented in `protocol.md` and
`docs/hash-storage.md`.

## 7. Effort estimate

| Task | Size | Notes |
|---|---|---|
| `P384KeyPair` subclass + four dispatcher cases | ~300-350 | Modeled on RsaKeyPair; pin curve (3.2) |
| Identity gate: `kIdentityAlgorithm` to allowlist/predicate | ~80 | 11 sites + strings; revisits task 33 |
| `evp_sign`/`evp_verify` capture pctx | ~20 | Required for `nonce-type` (6.1) |
| Config generation + callsign key store generator | ~40 | Two remaining Ed25519 generation sites |
| Remove fixed 64-byte signature rules | ~150-250 | `Message`, `Qsl`, `HashTree`, `QslValidator`; storage |
| Deterministic signing + low-S rule | ~20-40 | P-384 subclass/signer; protocol rule |
| `protocol.md` + `docs/hash-storage.md`: allow P-384 | doc | Pin fingerprint (5.1) and signature shape (5.3-5.4) |
| `KeyCache` parsed-key caching (task 34) | done | Already in `lib/src/KeyCache.cpp`; keyed by component id |

Files touched: `lib/include/crypto/P384KeyPair.h` and `lib/src/crypto/P384KeyPair.cpp` (new),
`lib/src/crypto/Makefile`, `lib/src/crypto/KeyPair.{h,cpp}`, `lib/src/Message.{h,cpp}`,
`lib/src/Qsl.{h,cpp}`, `lib/include/HashTree.h`, `lib/src/HashTree.cpp`, `lib/src/QslValidator.cpp`,
`lib/src/config/Config.cpp`, `lib/src/CallsignKeyStore.cpp` (and `.h` comments),
`lib/src/CallsignPubKeyStore.cpp` (and `.h` comments), `lib/src/KeyQueryHandler.cpp`,
`lib/src/EstablishedMessageHandler.cpp`, `lib/src/OutboundConnectionManager.cpp`,
`node/src/PeerConnection.cpp`, `protocol.md`, `docs/hash-storage.md`.

## 8. Recommendation

Settle the protocol decisions first, because they are what cannot be changed after keys are
published:

1. Pin the P-384 fingerprint raw-key encoding in `protocol.md` (section 5.1 and 9) and the
   signature encoding/length/malleability rule (sections 5.3, 6.4).
2. Replace the single `kIdentityAlgorithm` scalar with an explicit identity-algorithm allowlist or
   predicate and reword the error strings.  The task 33 decision not to introduce an
   `is_identity_algorithm()` function was made while Ed25519 was the only algorithm; P-384 requires
   two accepted algorithms, so revisit it.  This is small, isolated, and the precondition for any
   second identity algorithm.
3. Add `P384KeyPair` with curve pinning, the four dispatcher cases, the chosen fingerprint raw form,
   deterministic signing via the captured pctx, and the low-S rule.
4. Remove the fixed 64-byte signature assumptions in `Message.cpp`, `Qsl.cpp`, `HashTree`,
   `QslValidator.cpp`, and `docs/hash-storage.md`.
5. Switch the two generators (or make the identity algorithm configurable) and update the docs and
   tests, including the mixed Ed25519/P-384 network behavior and rollout sequence.

The order is: protocol decisions, identity gate, subclass, fixed-length cleanup, generators, docs
and tests.

## 9. Should the 49-byte SEC1 compressed point be the canonical form?

This section answers the question directly: is there a reason not to use the 49-byte SEC1
compressed public key as the serialization, the on-the-wire representation, and the raw bytes hashed
for a fingerprint?

**Short answer: compressed is the better choice for the fingerprint and for any published raw-key
serialization, and it is a marginal-but-real cost for the transported PEM.**  The two decisions
must be separated, because they have different answers.

### 9.1 There are two distinct "raw forms" in the codebase, and they must not be conflated

`KeyPair::public_key()` returns "the subclass-specific raw byte form", and `fingerprint_bytes()`
hashes "the key's raw public-key byte form" (`lib/include/crypto/KeyPair.h:67-73,103-107,147`).  For
Ed25519 these are the same 32 bytes and the question never arose.  For P-384 there are two
candidates:

- a **published, self-contained** form - the 49-byte compressed point, which a third party can hash
  or store without any further context; and
- an **API-derived** form - whatever libcrypto hands back for the local key object.

The fingerprint must be defined over the published form, derived deterministically, and must never
touch the API-derived form.  That is the whole of the safety argument, and it is easy to get wrong.
The shared `fingerprint_sha256_cached()` helper (`KeyPair.cpp:362-372`) only hashes what
`fingerprint_bytes()` gives it, so the P-384 override must construct the canonical bytes itself.

### 9.2 The reason compressed is the better fingerprint choice

**It is the only one of the two that is simple and unambiguous, and the code's existing idiom does
not transfer cleanly.**  `Ed25519KeyPair::fingerprint_bytes()` and `RsaKeyPair::fingerprint_bytes()`
both hash a stored byte sequence holding *only* public key material - 32 bytes, or the modulus
(`lib/src/crypto/Ed25519KeyPair.cpp:256-264`, `lib/src/crypto/RsaKeyPair.cpp:394-416`).  If the
P-384 subclass stores the public key as SPKI DER (the natural choice, since that is what the loaders
and `public_key()` want for RSA parity), then hashing "the raw bytes" would hash a structure
containing an **AlgorithmIdentifier with an OID**, not key material.  That is exactly what
`RsaKeyPair::fingerprint_bytes()` rejects in prose (`RsaKeyPair.cpp:396-401`): hashing the DER
"would change a fingerprint whenever an encoding detail changed, while two keys with the same
modulus are the same key".  The same argument applies with more force to EC, because SPKI DER for
the same point is 72 bytes compressed and 120 bytes uncompressed.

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
the `qsoSubmission_v1` would not resolve.  Rejecting 49 is fine and costs interoperability nothing,
since a compressed PEM parses and normalizes to 97 for every other purpose.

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
`PeerCache.cpp:454,490,850,927`, `OutboundConnectionManager.cpp:2199,2267`, and
`PeerConnection.cpp:750,924`.  (It also persists them: `PeerCache::pubkey` in `lib/include/PeerCache.h:33`,
`ClientCache` `pubkey` in `lib/include/ClientCache.h:22`.)

If only some peers normalize their stored or transmitted PEM, one of these string comparisons fails
and the code treats it as a **TOFU violation** - `PeerConnection.cpp:750` refuses the connection
outright ("rejecting").  That is a hard failure, not a soft one, and it is cross-implementation:
OpenSSL's own tooling defaults to uncompressed, so a peer using `openssl ec -pubout` in the default
configuration will send uncompressed.

Two mitigations exist and either is sufficient, but the choice must be made deliberately:

- **Normalize the fingerprint only, and leave the PEM as the peer sent it,** but require the raw
  form to be exactly one canonical encoding (section 9.4).  This is the smallest change, keeps all
  8 comparisons working (both sides hash to the same value), and is what this document recommends.
- **Normalize the PEM itself on receipt/creation**, so every stored and transmitted PEM is in one
  form.  Cleaner in principle, but it means the node rewrites a peer's identity PEM before pinning
  it, which needs care to avoid turning a normalization bug into a TOFU bypass.  Note that
  `CallsignPubKeyStore` already stores the re-rendered `public_key_pem()` rather than the received
  PEM, while `PeerCache`/`ClientCache` store the received string; unify or document that difference.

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
canonical-encoding rejection rule for the raw accessor.

## 10. Task list to complete the P-384 migration

Not yet filed in GitHub.  Ordered so protocol decisions come before code that depends on them.

### Protocol and format decisions

- [ ] **T1: Pin the P-384 canonical raw public-key encoding for fingerprints.**  Decide compressed
  (49-byte SEC1 point, section 9) versus another form; specify how a loaded uncompressed point is
  normalized; state that P-384 `fingerprint_bytes()` hashes only these bytes, in `protocol.md` and
  in the `P384KeyPair` comment.  Add known-answer test vectors for compressed and uncompressed PEM
  inputs producing the same 43-character `fingerprint_wire()`.
- [ ] **T2: Pin the P-384 signature encoding, length, determinism, and malleability rule.**  Specify
  DER `ECDSA-Sig-Value`, base64url on the wire, variable length 100-104 bytes (observed 101-104), and
  low-S canonicalization or another explicit malleability rule (section 6.4).  Update the signature
  length rules in `protocol.md` for frame, QSO submission, QSL, and advisory signatures.
- [ ] **T3: Define the accepted identity algorithms and rollout rule.**  State that both Ed25519 and
  P-384 are identity algorithms and RSA remains LoTW-only; specify whether existing Ed25519 keys and
  records remain valid (yes), whether new config/callsign keys default to P-384 or are configurable,
  and how old Ed25519-only nodes handle a P-384 peer (protocol/version gate or documented upgrade
  requirement).  Update `protocol.md:50-56,780,1424` and the "The basics" rule.
- [ ] **T4: Decide the TOFU/key-change story for algorithm migration.**  Confirm whether one id may
  ever change key algorithm (or only new identities/keys use P-384), document that an existing id
  changing key still looks like a TOFU violation, and state how `PeerCache`/`ClientCache` PEM
  normalization is handled for P-384.

### Crypto layer

- [ ] **T5: Implement `P384KeyPair`.**  Add `lib/include/crypto/P384KeyPair.h` and
  `lib/src/crypto/P384KeyPair.cpp` modeled on `RsaKeyPair`: secp384r1 generation through
  `EVP_PKEY_CTX`, DER public/private storage, PEM loaders (including passphrase overloads), SPKI and
  certificate construction, `algorithm()` `"p384"`, `bits()` 384, `public_key()`, `private_key()`,
  `public_key_pem()`, `private_key_pem()`, `sign()`/`verify()` using `EVP_sha384()`, and
  `fingerprint_bytes()` over the canonical form from T1.
- [ ] **T6: Pin the P-384 curve in every load entry point.**  In each P-384 loader (including
  `from_public_key_spki()` and certificate construction), verify the key is EC and is exactly
  secp384r1 (group name and/or `EVP_PKEY_bits() == 384`); reject P-256, secp256k1, Brainpool, and
  other EC keys with a descriptive `std::invalid_argument`.  Use the group-aware raw point
  constructor so off-curve points are rejected at load.
- [ ] **T7: Add P-384 to the four `KeyPair.cpp` dispatchers.**  `key_pair_from_private_pkey()`,
  `load_public_key_pem()`, `load_private_key_pem()`, and `from_public_key_spki()`; update the four
  "supported: ed25519, rsa" error strings and the `KeyPair.h` dispatcher comments.  Keep the
  EC-curve pin inside the P-384 branch so dispatch cannot accept a wrong curve.
- [ ] **T8: Add `P384KeyPair.cpp` to the crypto build.**  Update
  `lib/src/crypto/Makefile`'s `libdqvn_crypto_CXXFILES`; no new link dependency is needed.
- [ ] **T9: Capture the EVP pctx and support deterministic ECDSA.**  Change `KeyPair::evp_sign()`
  (and the signing path of `P384KeyPair` or a scheme parameter) to capture the `EVP_PKEY_CTX*` from
  `EVP_DigestSignInit()` and set `nonce-type:1` for P-384; leave Ed25519/RSA behavior unchanged.
  Keep `evp_verify()` length-agnostic.  Apply the T2 low-S rule on the P-384 signer/verifier.
- [ ] **T10: Make P-384 key generation selectable.**  Update
  `Config.cpp:generate_identity_keypair()` and
  `CallsignKeyStore.cpp:generate_callsign_keypair()` to produce the selected identity algorithm
  (default or config option per T3), keeping the abstract `KeyPair` return types.  Verify existing
  Ed25519 PEMs load unchanged through `KeyPair::load_private_key_pem()`.

### Identity gate and algorithm sweep

- [ ] **T11: Replace `kIdentityAlgorithm` with an explicit identity-algorithm allowlist/predicate.**
  Introduce a shared helper (for example `is_identity_algorithm(algorithm)` or an allowlist used by
  `KeyPair`) covering Ed25519 and P-384, while RSA stays refused.  Update all 11 comparison sites:
  `Message.cpp:719`, `EstablishedMessageHandler.cpp:551,567`,
  `OutboundConnectionManager.cpp:69,1888`, `PeerConnection.cpp:70,1880`,
  `CallsignKeyStore.cpp:86`, `CallsignPubKeyStore.cpp:158`, `KeyQueryHandler.cpp:42`, and
  `QslValidator.cpp:167`.
- [ ] **T12: Reword every Ed25519-only diagnostic and comment.**  Update
  `Message.cpp:711,717,720`, `OutboundConnectionManager.cpp:67,72,1892`,
  `PeerConnection.cpp:72-73,1883-1884`, `EstablishedMessageHandler.cpp:554,570`,
  `QslValidator.cpp:170`, the algorithm messages in `CallsignPubKeyStore.cpp`,
  `CallsignKeyStore.cpp`, `KeyQueryHandler.cpp`, and comments at `KeyPair.h:24-31,56-69`,
  `Message.h:768`, `CallsignKeyStore.h:36`, `CallsignPubKeyStore.h:77`, `Config.cpp:42-47`,
  `dqvn-node.cpp:3014`, and `dqvn-client.cpp:3923`.

### Fixed-length signature cleanup

- [ ] **T13: Generalize QSO submission signature validation.**  Remove the exact-64-byte check in
  `validate_qso_submission_payload()` (`Message.cpp:1670-1676`) and the 64-byte wording in
  `Message.h:434`; accept the Ed25519 length and valid P-384 DER length (or validate against the
  resolved callsign key's algorithm, adding a resolver if needed).  Update protocol error details
  and tests for wrong-length/malformed signatures.
- [ ] **T14: Generalize QSL and advisory signature verification.**  Change `decode_signature_b64()`,
  `verify_qsl_signature()`, and `verify_advisory_signature()` in `Qsl.cpp:998-1010,1138,1160` to
  accept variable lengths; update `Qsl.h:208-233` comments.  A malformed DER or wrong length for a
  P-384 key must remain a verification failure, not an error.
- [ ] **T15: Make `HashTree::PayloadSignature` variable-length.**  Replace
  `std::array<uint8_t,64>` (`HashTree.h:252-255,273`) and the fixed copy/check in
  `decode_identity_fields()` (`HashTree.cpp:236-250`) with a variable-length representation;
  update `HashTree::entry_id()` input handling (`:1641-1656`), `QslValidator::verify_signature()`,
  stored-line parsing, and `docs/hash-storage.md:252-273`.  Preserve existing Ed25519 entry ids and
  decide the P-384 length encoding in the entry-id input.  Add tests for Ed25519 stability and
  P-384 entry ids.
- [ ] **T16: Audit all signature equality and dedup code.**  Check `QslReceiver.cpp:23-34,99-110`,
  `QslRecordStore.cpp:114-120,168-180`, and `MatchCoordinator.cpp:81-100` after T2/T9; ensure
  deterministic P-384 signatures keep the same dedup behavior and the chosen low-S rule prevents
  malleated duplicates.  Grep the tree for remaining `64`, `Ed25519`, and `signature` assertions in
  production code.

### Caches, key stores, and wire validation

- [ ] **T17: Verify all key+fingerprint validation and key-query paths for P-384.**  Exercise
  `Message.cpp` (`invalid_public_key_fingerprint_detail()`, hellos, discovery,
  `callsignSigningKey_v1`, `keyReq_v1`, `keyResp_v1`), `CallsignPubKeyStore`,
  `CallsignKeyStore::find_public_pem_by_fingerprint()`, `KeyQueryHandler`,
  `PeerCache::identity_by_fingerprint()`, `ClientCache::client_by_fingerprint()`, and `KeyCache`.
  Confirm the recomputed fingerprint matches on compressed/uncompressed PEM input and that a P-384
  key in a hello/keyResp is accepted while RSA remains refused.  Check TOFU PEM equality and decide
  PEM normalization if needed.
- [ ] **T18: Update `protocol.md` and `docs/hash-storage.md` throughout.**  Cover identity algorithm
  rule, fingerprint definition/encoding, `publicKeyFingerprint` fields, `callsignSigningKey_v1`,
  `keyReq_v1`/`keyResp_v1`, QSO/QSL signature length and DER/low-S rules, entry-id signature field,
  and examples/comments that still say Ed25519-only.  Check sibling docs for stale statements that
  would mislead implementers (`docs/post-quantum-crypto.md`, `docs/todo.md`, `README.md` if it
  names Ed25519).

### Tests and verification

- [ ] **T19: Add P-384 crypto unit tests.**  Cover generate/sign/verify, PEM and DER round trips,
  passphrase-protected loading, SPKI/certificate loading, curve pinning rejection of non-P-384 EC
  keys, off-curve point rejection, fingerprint canonicalization across compressed and uncompressed
  PEMs, deterministic signing reproducibility, low-S normalization, and variable-length DER
  verification.
- [ ] **T20: Add mixed-algorithm integration tests.**  Node/client handshakes, discovery, key
  request/response, callsign key publication, QSO submission validation/storage/sync, QSL
  signature verification and dedup, and TOFU caches with both Ed25519 and P-384 identities;
  include existing Ed25519 records still verifying and a P-384 submission's entry id staying stable
  across re-encrypted retransmission.
- [ ] **T21: Run full verification.**  `make clean && make -j16` then `make test`; run the targeted
  crypto, message, QSL, hash-tree, node, and client suites; check Windows/macOS compile paths as
  needed for the new dispatcher/EC code, and ensure no trailing whitespace, CRLF, or em/en dash
  characters were introduced.