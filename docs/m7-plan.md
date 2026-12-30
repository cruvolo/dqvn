# Milestone 7 Plan: ADIF, LoTW Integration, NAT Traversal

Status: draft for review, updated to incorporate `docs/m7-decisions.md`
Scope: Milestone 7 of `proposal.md` "Part 10: The Roadmap"

Background: `proposal.md` "Part 4" (crypto), `proposal.md` "Part 7" (network design),
`docs/m7-tqsl-research.md` (tqsl and LoTW material), `docs/m7-decisions.md`,
`protocol.md`, `docs/m6-plan.md`, `docs/m6-decisions.md`, `docs/m5-decisions.md`, and the
open M7 issues #82 and #128 to #138.

Numbering continues the milestone-plan series: design questions are `DQ29` onward and
implementation, test or documentation tasks are `T65` onward.  Decisions DQ29-DQ40 and
DQ43 are recorded in `docs/m7-decisions.md`; DQ41, DQ42 and several follow-ups remain
open and are listed in section 12.

---

## 1. Purpose

M6 validates submissions and produces, signs, stores and delivers QSL records.  M7 makes
that system usable for an early-access release on the `test` network:

1. Clients import LoTW callsign keys (live tqsl directory, `.p12`, `.tbk`) into a
   separate LoTW keystore and embed a LoTW-signed attestation inside each encrypted QSO
   submission payload.  The attestation binds the DQVN callsign signing key to the LoTW
   callsign certificate; it is never distributed in the clear.
2. Nodes validate the attestation when a match hash collision decrypts the two payloads
   and a QSL is being constructed.  QSLs carry a per-side trust report advisory
   (`trusted` or default `unverified`) under the DQ30-DQ33 policy.  M7 does not build the
   M8 web-of-trust or retroactive re-signing.
3. Clients load ADIF logs, validate fields and outgoing award data, normalize them into
   the same QSO input used by the M5 `submission` command, and submit batches
   incrementally with deduplication, optional force transmit, skip/resume and progress
   reporting.
4. Nodes behind NAT obtain inbound reachability with configured traversal protocols and
   relays; the resulting addresses are added to or replace the advertised address list
   according to configuration (DQ43), with `advertiseAddr` taking precedence.
5. A small, bounded HTTPS GET client (Boost.Beast + Asio SSL + OpenSSL) and bounded
   XML/gzip handling (expat and zlib) are added to the library.  The HTTPS client serves the LoTW
   certificate status ("CRL") lookup and LoTW configuration/update retrieval; libcurl is
   not added.
6. The default network is verified as `test` and the early-access documentation,
   configuration and build are completed.

Two rules shape the plan:

- **LoTW trust is explicit, time-scoped evidence carried inside the ciphertext.**  A
  client does not gain trust merely by importing tqsl material.  The LoTW leaf key signs
  an attestation inside the encrypted QSO submission payload; nodes verify the pinned
  root chain, chain validity at leaf issuance, `issuedAt`, supersession markers, CRL
  status and QSO fields when the payloads are decrypted for a match.  No root or CA is
  trusted because it arrived in an attestation or user file; LoTW roots are not carried
  inside attestations.
- **All new parsing and network lookups are bounded and testable.**  HTTPS, XML, gzip,
  ADIF, UPnP/NAT-PMP/PCP and TURN input is untrusted.  Each path has size, nesting,
  timeout and decompression bounds; unit tests use mock transports or local servers on
  randomized ports and never touch the live network.  M7 must not change M6 QSL identity
  or signatures or the M5 match-hash format except where a decided protocol change
  requires it.

## 2. Definition of Done

1. A generic HTTPS GET client in `lib` uses Boost.Beast + Asio SSL + the existing
   OpenSSL, verifies TLS peer certificates and hostnames, uses a configurable/platform CA
   trust source, enforces connect/read/total timeouts and response-size limits, exposes
   an injectable transport for tests, and serves the LoTW certificate-status helper and
   LoTW configuration/data retrieval.
2. LoTW primitives and import are complete: native LoTW RSA SHA-1 signing/canonical data
   (#128), structured errors for separate PEM role bundles (#138), the common imported
   key model (#130), live tqsl directory import (#131), PKCS#12 import (#132), `.tbk`
   import (#133), and the callsign-certificate status/CRL helper (#134), following the
   pinned-2015/2023-root policy of #129 and the profile of #127.  Encrypted source keys
   are decrypted during import; the client's separate LoTW keystore stores the key,
   leaf certificate and CA certificate in the DQ35 files (key owner-only 0600) with no
   store passphrase.  Malformed/oversized input and old-root rejection are covered, and
   private keys/passphrases never appear in logs, terminal output or test fixtures.
3. The DQVN LoTW attestation model (#136) is embedded in the encrypted
   `qsoSubmission_v1` plaintext as `attestation` plus `attestationSig` (DQ29).  The
   attestation has no callsign-key fingerprint: the leaf certificate, intermediate CA
   chain (no roots) and `issuedAt` are canonical JSON with a domain prefix and SHA-256
   signature by the LoTW key; null/empty optional fields drop out of canonicalization.
   The client automatically includes the attestation whenever a valid LoTW key exists
   for the callsign (one valid key at a time); a changed attestation or superseding key
   is sent as a new submission revision, just like changed awards.  At match/QSL
   construction a node verifies the attestation and QSO per DQ30-DQ31: chain to a pinned
   root valid even if expired now, path unexpired and valid at leaf `notBefore`, no
   supersession marker (imported cert `supercededCertificate` OID `.5` or CRL
   `Superseded`), CRL status, `issuedAt` within the leaf validity window, leaf
   `AROcallsign` matching the QSO `my_call` after whitespace trim/uppercase,
   `utc_date` in the leaf QSO window, and DXCC when present.  CRL
   `Revoked`/`Bad serial` with an attestation present produces no QSL; a missing or
   malformed attestation is not consequential (QSL generated unverified); `Superceded`
   and unknown/unavailable status suppress only trust.
4. Nodes sign and publish valid QSL pairs under the M6 rules, except negative CRL cases
   with an attestation produce no QSL.  A QSL carries a `"reason": "trust_report"`
   advisory (DQ33) with both sides and parallel `sides`/`trust` values whenever either
   side is non-default; both sides default `unverified` needs no advisory.  A side is
   `trusted` when its attestation verifies.  Clients accept and store differing trust
   advisories; nodes need not agree if status differed.  The QSL `qsl` object, id and M6
   signatures are unchanged; DQ29 was updated to use this advisory design.  Handling a
   trust-level change later (for example a key boosted by matches with trusted keys) is
   TBD for M8.  M8's trust graph, demotion and re-signing are deferred.
5. A bounded ADIF parser reads headers and QSO records, maps the DQ36 fields (including
   `FREQ`, crossband receive fields, satellite fields, local-callsign/`STATION_CALLSIGN`
   consistency and optional `MY_*` award fields mapped to `dxcc`, `country`, `grid4`/
   `grid6`, `state`, `county`, `cqz`, `ituz`, `pota`, `sota`, `iota`, `grid4` array),
   validates QTH-associated award overrides with default fail-on-conflict, and validates
   award/location consistency with adapted TQSL/LoTW configuration data whose online vs
   cached-offline mechanism is TBD.  The first pass of ADIF import is validation of the
   whole file; missing
   or conflicting fields fail with user-facing diagnostics before hashing/sending.  A
   curated ADIF corpus from many producers is collected with a provenance/license
   manifest and exercised by the tests.  The client batch path implements DQ38
   (connection first, explicit my-call, whole-file validation first, key distribution
   first, incremental submission after validation, dedupe before hashing using local QSO
   details with `--force-transmit` not changing revision semantics, reply listening,
   dry-run, auto-new-revision option default off, reply-wait option).  Unknown
   `SAT_NAME` fails validation by default and can be overridden.
6. A node behind IPv4 NAT obtains inbound reachability using the DQ41/DQ42 choices once
   decided (UPnP IGD, NAT-PMP, PCP and/or TURN), validates external addresses, renews
   and deletes mappings, and adds to or replaces the advertised address list per DQ43
   configurable mode, with explicit `advertiseAddr` overriding it.  Tests use fake
   gateways/servers and leave no host mappings.
7. The default network is `test` for node and client defaults, help, docs and tests.
   Early-access documentation covers LoTW import/attestation, ADIF batch submission,
   NAT/relay configuration, the trust policy and known limitations (including accepted
   backdating risk).
8. All of the above has unit, integration and end-to-end tests under `make test` on
   Linux; the code builds in the macOS and Windows CI jobs; `make clean && make -j16`
   and `make test` pass; no test uses the live network or real user private keys; and
   each test cpp file stays at or below 2000 lines.

## 3. Out of Scope

- M8 web-of-trust, key scoring, trust thresholds, cross-checking QSLs from peers,
  demoting/banning nodes, retroactive re-signing of old QSLs when a callsign key becomes
  trusted, and general key-rotation timeliness.  M7 implements LoTW attestation evidence
  and the trust report advisory only.
- M9/M12 award computation and award tracking.  M7 parses and validates the DQ36
  outgoing award fields and their consistency with LoTW-derived configuration data, and
  carries them into the submission's awards data; award computation/presentation remains
  M9/M12.
- M10's general versioned-QSO workflow.  M7 implements the attestation/award-change
  resubmission path required by DQ29/DQ35 and the batch auto-new-revision option decided
  in DQ38; broader M10 revision policy remains M10.
- M11 packaging, Debian/AppImage/Windows/macOS installers, and full OS-store-backed
  CA-verified IRC TLS.  M7 adds a bounded HTTPS client with a documented CA-source policy
  but does not replace all existing HTTP uses (for example plain-HTTP ipify) or finish
  IRC TLS.
- Signed X.509 CRLs, offline status distribution, or operating a public LoTW status
  mirror.  The LoTW status endpoint is an unsigned HTTPS XML page whose authenticity
  depends on verified TLS.
- Pre-2015 LoTW roots and Production CAs, legacy MD5/SHA-1 certificate-chain signatures,
  1024-bit roots/CAs and the old 3072-bit CA `06`.  Current 1024-bit LoTW leaf keys and
  native LoTW SHA-1 QSO/CRQ signatures (#128) remain in scope.
- Automatic trust-store updates from the network or from user downloads.  Pinned roots
  change only by explicit source/config change; LoTW roots are never embedded in
  attestations.
- Downloading a user's callsign certificates from a LoTW account, or uploading DQVN
  submissions to LoTW.  M7 imports local material and queries certificate status.
  Validation uses adapted TQSL/LoTW configuration data; whether that config is an
  online operation or cached offline is TBD.  No offline log processing other than
  validation and `--dry-run`.
- ADIF export from DQVN, QSL export, or round-trip preservation of every ADIF field.
- Operating a public TURN relay.  If TURN remains in M7 after DQ42, only the node-side
  client for an operator-configured relay is in scope; no default relay service.
- NAT traversal for clients (they connect outbound), NAPT for IPv6 (IPv6 hosts usually
  do not need port mapping), and hole punching/STUN peer-to-peer NAT traversal.

## 4. Current State

### 4.1 Available

- Generic X.509 support: certificate parsing/accessors (#124), pinned trust store and
  chain verifier with timed and historical modes and `valid_at_issuance` (#125), and RSA
  key enhancements for X.509 keys, explicit digest selection (SHA-1 only for LoTW), and
  passphrase-protected PEM (#126).  `lib/src/crypto` already links libcrypto.
- LoTW profile and trust foundation: `lib/include/lotw/LotwProfile.h` and
  `LotwTrust.h` with OID constants, strict LoTW date parsing, canonical callsign
  comparison, QSO window and DXCC parsing, `supercededCertificate` marker handling,
  CA/leaf profile checks, PEM bundle classification, pinned 2015/2023 roots, and
  `LotwTrustPolicy::verify_current()`/`verify_historical()`.  #127 landed in commit
  `cdb73ff`; #129 landed in `f0cb9d3`.  The trust policy does not yet take a certificate
  set or CRL status input (#137), and separate root/authority/user bundle errors are
  incomplete (#138).
- tqsl research in `docs/m7-tqsl-research.md`: working directory layout, ADIF-like key
  record format, encrypted key and `.p12` encodings, `.tbk` structure, root/CA inventory,
  certificate profiles, status endpoint behavior, and scope decisions.
- M7 decisions in `docs/m7-decisions.md`: DQ29-DQ40, DQ43 and the follow-up
  clarifications are written; DQ41 and DQ42 remain TBD; DQ33 trust-change handling
  and the TQSL configuration source/caching mechanism remain TBD as issues #158 and
  #160-#162 (DQ40's XML question, #159, is resolved).  Supersession marker source and
  superseding key detection are resolved (`supercededCertificate` OID
  `1.3.6.1.4.1.12348.1.5` and/or CRL
  `Superseded`/newer `notBefore`).  The attestation lives inside the encrypted QSO
  submission payload, not as a new broadcast message.
- Network/client building blocks: Boost.Asio-based node and client io_contexts; M4
  connection/peer discovery/IRC/DNS fallback; M5 submission/callsign key distribution
  and `QsoRecordStore`; M6 `QslRecordStore`, signing, delivery, linking, advisories and
  client catch-up.  `protocol.md` defines `callsignSigningKey_v1`, `qsoSubmission_v1`
  and `qsl_v1`; the QSL advisory mechanism already signs canonical advisory objects over
  `wire qsl id + "|" + canonical advisory`, which the `trust_report` advisory can use.
- Client keys: `CallsignKeyStore` stores one Ed25519 callsign signing key per callsign,
  owner-only, refusing non-identity algorithms.  There is no separate LoTW keystore yet.
- QSO input: `Qso` normalizes callsigns, bands, modes and satellite names, carries
  `their_band`/`their_mode`/`sat`, and builds the eight-field match string.  M5 DQ14
  recorded the batch input shape and deferred the batch `submit` command (#82).  M5 DQ15
  deferred the LoTW satellite accepted-name/alias table to M7.  `Qso::create_submissions`
  currently emits the M6 plaintext fields; it has no attestation fields.
- HTTP/TLS: `lib/src/PublicIpAddress.cpp` already uses Boost.Beast for a plain-HTTP
  `api.ipify.org` GET with a deadline and injectable fetch stub.  `libdqvn` links
  `libssl` via `makefiles/lib/openssl_ssl.mk` and Boost.Asio; Boost 1.83 includes Beast.
  libcurl is not a project dependency and is not installed in the dev container.
- Configuration: `config-default.jsonc` already sets top-level `"network": "test"`, with
  `main`, `test` and `dev` profiles.  No HTTP CA-bundle, LoTW, ADIF, NAT or relay config
  keys exist.
- XML/gzip: expat and zlib build dependencies are wired into the library makefiles
  (`makefiles/lib/expat.mk`, `makefiles/lib/zlib.mk`), the CI dependency lists for
  Linux, macOS and Windows, and the README.  No library code uses them yet.
- Tests: CppUnit harness with randomized ports and temp paths via
  `lib/tests/support/`; existing LoTW profile/trust tests and certificate fixtures.

### 4.2 Missing

- Bounded HTTPS GET client with verified TLS, CA-source policy and test seam; bounded
  gzip (zlib) and bounded expat XML wrapper using the cross-platform build dependencies.
- Native LoTW SHA-1 helper/canonical data (#128), structured role-bundle loader (#138),
  CRL status helper (#134), common import model (#130), live tqsl (#131), `.p12` (#132)
  and `.tbk` (#133) importers, and status/supersession enforcement (#137).
- DQVN LoTW attestation object and builder/validator (#136), the QSO submission plaintext
  extension for `attestation`/`attestationSig` and its M6 validator update, QSL-time
  attestation verification/cache, and the `trust_report` advisory.
- Client LoTW keystore files (DQ35), `lotw-import` command (#135), and attestation
  attachment/revision flow in client submissions.
- ADIF parser, adapted TQSL/LoTW configuration-derived validation/satellite data
  (online vs cached-offline source TBD), ADIF corpus, batch submission command and tests
  (#82).
- NAT traversal protocols, NAT manager, mapping lifecycle/config/discovery integration,
  and TURN relay client (DQ41/DQ42 decisions pending).
- Protocol/config/documentation updates, default-network audit, and early-access release
  verification.
- The remaining TBDs in section 12 (trust-change handling, TQSL config source/cache,
  DQ41/DQ42).

## 5. Terms and Invariants

A **LoTW leaf certificate** is a callsign certificate under a pinned LoTW root.  It
carries `AROcallsign`, the mandatory QSO window extensions, optional DXCC and optional
`supercededCertificate` marker.  Its X.509 `notBefore`/`notAfter` govern the certificate
and chain validity; its QSO window extensions govern QSO eligibility.  The two are
independent.

A **pinned root** is one of the embedded 2015 or 2023 LoTW roots.  Production CAs are
never pinned; they are supplied intermediates in an attestation that must chain to a
pinned root.  LoTW root certificates are never distributed inside attestations.

A **LoTW attestation** is a DQVN object signed by a LoTW leaf's RSA key
(RSASSA-PKCS1-v1_5 with SHA-256) carrying the leaf certificate, intermediate CA chain
(no roots) and `issuedAt`, with no callsign-key fingerprint field.  It is carried inside
the encrypted `qsoSubmission_v1` plaintext as `attestation` plus `attestationSig`; the
encrypted payload's callsign signature covers it and its leaf `AROcallsign` binds to
`my_call`.  It is decrypted and used only to validate a match and construct/label a QSL.
It is not a QSO signature and does not make the RSA key a DQVN identity or callsign
signing key.  The callsign signing key remains Ed25519.

A **trust report advisory** is a M6-style advisory with `"reason": "trust_report"`,
`sides` matching `qsl.call1`/`call2`, and a parallel `trust` array whose per-side values
are `trusted` or `unverified`.  It is emitted whenever either side is non-default and
always includes both sides; both sides default `unverified` needs no advisory.  It is
signed over the normal advisory bytes and does not change the signed `qsl` object.  No
timestamp is added for now.

**Certificate status** is the result of the LoTW callsign-certificate status endpoint
for a leaf serial: `Unrevoked`, `Superceded`, `Expired`, `Revoked`, `Bad serial`, or an
`Unknown`/error result.  It covers leaf certificates only, never roots or CAs.  The
endpoint is keyed by serial alone and is not a signed CRL; there is assumed to be no
serial collision and response serial validation is minimal as long as the state can be
extracted.  The client caches concrete results in an `LruMap` of about 128 entries
indexed by serial with no age-out; `Unknown` results are not cached.

**Path validity** for DQ30 uses the chain verification result at leaf issuance (leaf
`notBefore`) plus structural signature/pinning checks even when the path is expired now.
`issuedAt` is checked against the leaf's X.509 validity window.  Exact callsign matching
strips whitespace and uppercases; portable suffixes remain part of the comparison.  A
QSO date is used only against the LoTW QSO window, never as an X.509 validation time.

A **callsign signing key** is the Ed25519 key in `CallsignKeyStore` used to sign
`qsoSubmission_v1` payloads.  A **LoTW key** is the RSA private key imported from tqsl
material and used only to sign DQVN attestations.  The client LoTW keystore stores the
decrypted RSA key, leaf certificate and CA certificate as separate PEM files per DQ35;
the filename follows the existing callsign filename convention (non-alphanumeric
characters to underscore, case preserved, so `K2CR/3` is `K2CR_3`).  There is one valid
key at a time for a callsign.

A **NAT mapping** is a temporary TCP port mapping from a gateway's external address/port
to the node's local listening address/port.  A **TURN-relayed address** is a
configured relay's transport address that forwards connections to the node.  DQ43
allows the configured mode to add mapped/relayed addresses to the advertised list or
replace it; explicit `node.advertiseAddr` entries override.

Invariants:

- Attestations are never transmitted or stored in the clear outside an encrypted QSO
  submission payload; there is no separate attestation broadcast message or dedup store.
  No LoTW root certificate is included in an attestation.  A new attestation is delivered
  through a new submission revision, which replaces the prior revision's attestation and
  award data.
- No root or CA becomes trusted because it was supplied inside an attestation or a user
  file.  Only the embedded 2015/2023 roots anchor trust; old roots and legacy chains are
  rejected.  Every path check validates every certificate on the path.
- DQ30/DQ31 status rules are applied explicitly: negative CRL results (`Revoked`,
  `Bad serial`) with an attestation present invalidate the QSO (no QSL generated);
  missing or malformed attestations are not consequential (QSL generated unverified);
  `Superceded`, `Unknown`/unreachable CRL, superseded marker and structural attestation
  failure suppress trust only and do not suppress QSL generation; `Expired` is valid
  for trust when `issuedAt` is before expiration, and can refer to either X.509 or CRL
  status.  A new QSL computed from an old superseded attestation validates and is
  generated unverified; the node signs the QSL record but not an attestation record.
- Leaf `AROcallsign` must match the QSO `my_call` after stripping whitespace and
  uppercasing, with no added or removed portable prefix/suffix.  QSO `utc_date` must lie
  in the leaf's inclusive QSO window; `dxccEntity` matches when present.
- A LoTW RSA key never replaces the Ed25519 callsign signing key, never signs a
  `qsoSubmission_v1`, and never uses SHA-1 for a DQVN attestation.
- Private keys and passphrases are never logged, printed, echoed, copied into test
  fixtures, or written with permissive permissions.  The client LoTW keystore keeps the
  key unencrypted at 0600 with no keystore passphrase; encrypted source keys are
  decrypted only during import.
- QSL identity and M6 signatures are unchanged.  Trust is reported through the existing
  advisory mechanism (DQ29 was updated to DQ33's advisory design); both sides are included
  whenever either side is non-default, and there is no timestamp for now.  A node signs
  every valid QSL pair except negative-CRL cases with an attestation present.
- ADIF/satellite canonicalization and award validation data are deterministic
  network-wide.  Validation data uses adapted TQSL/LoTW configuration whose online vs
  cached-offline mechanism is TBD; there is no offline log processing other than
  validation and `--dry-run`.
- HTTPS, XML, gzip, ADIF, UPnP, NAT-PMP, PCP and TURN parsing is bounded and defensive.
  NAT mappings are finite-leased, limited to the node's listening port, and removed on
  shutdown; tests use fake gateways and leave no host state.
- The default network is `test`.  No M7 change makes `main` the default.

## 6. LoTW Trust, Certificate Status and Attestations

### 6.1 Timelines and decision summary

M7 keeps these timelines separate (`docs/m7-tqsl-research.md` Sections 4 and 6):

1. **X.509 path validity** `notBefore`/`notAfter` on leaf, Production CA and root.
   DQ30 requires the chain to a pinned root to verify (it may be expired now) and the
   chain to be unexpired and valid at leaf issuance, which is the leaf certificate's
   `notBefore` (the existing `valid_at_issuance` result).  Supersession comes from the
   imported certificate's `supercededCertificate` extension (OID `1.3.6.1.4.1.12348.1.5`,
   value `<issuer>;<serial>`) and/or ARRL's CRL HTTPS endpoint returning `Superseded`.
2. **LoTW QSO window** `QSONotBeforeDate`/`QSONotAfterDate`: callsign/license eligibility
   for QSO dates, inclusive.  It does not say the certificate existed on that date and
   is never a validation time.  DQ30 checks the QSO `utc_date` against it.
3. **Attestation issuance** `issuedAt`: claimed time the LoTW key signed the DQVN
   attestation.  DQ30 requires it to be within the LoTW leaf's validity window (not
   expired).  Backdating is a known risk explicitly deemed minor by DQ32; no trusted
   timestamp is added in M7.
4. The QSO date must also satisfy the leaf QSO window, and DXCC must match when present.

DQ30/DQ31 replace the earlier proposed "current path valid at evaluation time" model.
The exact CRL status semantics are in section 6.3.

### 6.2 Attestation object (DQ29)

The attestation and its signature are fields of the QSO submission's encrypted payload
text, alongside the existing plaintext fields:

```jsonc
{
  // rest of the QSO submission payload fields: band, mode, my_call, their_call, awards, etc.
  "attestation": {
    "chain": [ "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n" ],
    "lotwCallsignCertificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
    "issuedAt": 1798500000                // claimed Unix seconds
  },
  // signature over the attestation object compact JSON form,
  // made with the LoTW callsign private key
  "attestationSig": "<base64url RSA PKCS#1 v1.5 SHA-256 signature>"
}
```

- The attestation is part of the ciphertext because it ties the DQVN callsign to a
  signing key, which would reduce enumeration attack search space if plaintext.  Upon a
  match hash collision the ciphertext is decrypted to validate the match and construct a
  QSL; then the attestation may be used to verify the DQVN callsign signing key belongs to
  the same owner as the LoTW key.  The client automatically includes the attestation
  whenever a valid LoTW key exists for the callsign; there should be only one valid key at
  a time.
- The signed bytes are compact canonical JSON with the ASCII domain prefix
  `"dqvn-lotw-attestation-v1|"`, no whitespace or newline, signed with SHA-256 by the
  LoTW callsign RSA private key (RSASSA-PKCS1-v1_5).  Optional fields that are null or
  empty string are dropped by canonicalization.  The signature is base64url per project
  convention.
- `lotwCallsignCertificate` is the LoTW callsign certificate whose RSA key signs;
  `chain` contains Production CA intermediates needed to reach a pinned root and never
  roots (roots are pinned).  A chain containing a root is rejected/omitted with a
  diagnostic.
- There is no callsign field or callsign-key fingerprint inside the attestation: the
  attestation sits inside the callsign-signed QSO submission payload, and the leaf
  `AROcallsign` must match the payload's `my_call` (DQ30).  The callsign signing key is
  already named by the payload's entry and `callsignSigningKey_v1` fingerprint.
- QSO window and DXCC are derived from the leaf by the verifier; an attestation does not
  override them.  The DQ29 TBD items (dxcc, QSO date, verified at issuance day) are
  resolved by DQ30: DXCC matches when present, QSO date is checked against the QSO
  window, and `issuedAt` is checked against leaf validity/chain issuance.
- If the attestation changes (for example a new LoTW certificate or superseding key), a
  new submission revision is sent, just like a change to the awards JSON.  The former
  revision's attestation/awards are replaced by the new revision.
- The attestation fields are bounded (leaf/chain size, certificate count, field lengths)
  and parsed defensively.  Because it extends the M6 plaintext, the M6 plaintext
  validator and callsign-signature coverage must be updated to allow these optional
  fields; the callsign signature covers the exact plaintext bytes including them.

### 6.3 Sufficient trust for a LoTW attestation (DQ30-DQ32)

The decision is:

1. **Chain:** the certificate chain to a pinned root verifies structurally (signatures,
   AKI/serial resolution, constraints, algorithms) even if expired now, and the chain
   was unexpired and valid at the time of issuance of the leaf callsign certificate,
   which is the leaf `notBefore`.
2. **Supersession marker:** lack of certificate supersession marker indicates this is
   the latest key.  The marker comes from the imported certificate's
   `supercededCertificate` extension (OID `1.3.6.1.4.1.12348.1.5`, value
   `<issuer>;<serial>`), and ARRL's CRL HTTPS endpoint also returns `Superseded`.
3. **CRL:** the CRL does not mark the key as superseded, with the status handling in the
   table below.
4. **Attestation timing:** `issuedAt` is within the LoTW leaf's X.509 validity window
   (not expired at `issuedAt`).  It may be in the past relative to verification; the
   chain itself may be expired at verification.
5. **When verifying the QSO associated with the attestation:**
   - Certificate `AROcallsign` matches the QSO callsign after stripping whitespace and
     uppercasing, with no prefix/suffix differences.
   - QSO `utc_date` lies within the LoTW leaf's `QSONotBeforeDate`/`QSONotAfterDate`
     window.
   - `dxccEntity` matches when present.

**CRL status mapping (DQ31):**

| Status | Trust effect | QSL generation effect |
| --- | --- | --- |
| `Unrevoked` | valid for trust boost | QSL may be generated and marked trusted |
| `Superceded` | invalid for trust boost | QSL still generated; side `unverified` |
| `Expired` | valid if `issuedAt` is before expiration | trusted when that condition holds; otherwise unverified |
| `Revoked` | invalid | no QSLs generated when attestation present |
| `Bad serial` | invalid | no QSLs generated when attestation present |
| No answer / `Unknown` / unable to check CRL | invalid for trust boost | QSL still generated; side `unverified` |

- CRL results are cached in a smallish `LruMap` (about 128 entries) indexed by serial,
  with no age-out.  `Unknown` is not cached.  There are assumed to be no serial
  collisions; response serial validation is minimal as long as the state can be
  extracted.  The endpoint is queried only for leaf/callsign certificates, never roots or
  CAs, and is not a signed CRL.
- `Expired` can refer to either X.509 status or CRL status.
- Negative CRL results (`Revoked`/`Bad serial`) generate no QSL when the attestation is
  present.  Malformed or missing attestations are not of consequence (QSL generated
  unverified).  With neither side having an attestation or any boosted trust level
  (M8), both sides default to `unverified`.

**Expanded question-by-question policy answers (as decided):**

- **Valid at key issuance?**  The chain must be valid at leaf certificate issuance, and
  the attestation `issuedAt` must lie within the leaf validity window.  The DQVN callsign
  key may predate the attestation; a new attestation requires a new revision.
- **Superseded in CRL?**  Invalid for trust boost; QSL generation is not negated.
- **Expired (X.509 or CRL)?**  X.509 chain expiry at verification is acceptable if the
  chain was valid at leaf issuance and `issuedAt` is inside the leaf validity; a CRL
  `Expired` status is valid if `issuedAt` is before expiration.  Outside those conditions
  it is unverified, and if `Revoked`/`Bad serial` it suppresses QSL generation.
- **Valid at attestation signing, then expires?**  DQ32: the attestation was valid at
  `issuedAt` and stays valid in the stored submission unless a new revision arrives; a
  new submission revision may carry a new attestation from the superseding leaf.  Leaf
  expiry does not invalidate existing submissions.  If CA/root certs expire, the leaf
  remains valid if issued when upstream certs were valid.
- **Superseded leaf?**  DQ32/DQ31: existing attestations on submissions remain valid;
  new submissions require a new attestation from the new leaf certificate, with a new
  revision that replaces the previous one.  `Superceded` gives no trust boost; a new QSL
  computed from an old superseded attestation still validates and is generated, but
  receives no further trust, and the node signs the QSL record but not the attestation
  record.
- **CA/root expires?**  DQ32: leaf remains valid if issued when upstream certs were
  valid.  New root requires a new software release with the newly pinned root.
- **Backdated `issuedAt`?**  Known risk deemed minor by DQ32; no trusted timestamp in
  M7.  Documented in the operator guide.
- **Revoked or bad serial?**  With an attestation present, invalid; generate no QSLs
  (DQ31).  Missing or malformed attestations do not suppress QSL generation.
- **CRL unreachable/unknown?**  Invalid for trust boost only; QSL still generated
  unverified.
- **Older/unpinned root or legacy MD5/SHA-1 chain?**  Reject as unpinned/unsupported
  with a clear error; never add to the trust store.
- **Multiple leaves/keys per callsign?**  Expect multiple certs and keys (DQ35), with
  one valid key at a time; each submission carries its attestation; a superseding key
  triggers resubmission/new revision.  Verification selects the evidence for the
  submitted key/callsign.

### 6.4 Lifecycle and revision behavior (DQ32)

- The attestation stays inside the encrypted submission payload opaquely unless a new
  submission revision is received.
- A new revision can carry a new attestation for a superseded key (leaf key rotates) and
  replaces the previous revision's attestation/award data.
- If leaf certificates expire, the attestation was still valid at `issuedAt` and there
  is no change to existing submissions.
- If CA or root certificates expire, the leaf is still valid if it was issued at a
  timestamp when the upstream certificates were still valid.
- If a leaf certificate is superseded, existing attestations on submissions remain
  valid, but new submissions require a new attestation from the new leaf certificate
  (with a new revision replacing the old).  A new QSL computed from an old superseded
  attestation still validates and is generated without further trust; the node signs
  the QSL record but not the attestation record.
- A new root certificate requires a new software release with the newly pinned root.
- Historical backdating of `issuedAt` is a known risk deemed minor.
- The former plan's "current acceptance requires a path valid at evaluation time" and
  separate historical-only acceptance mode are superseded by DQ30/DQ32.

### 6.5 Trust levels and QSL marking (DQ33)

QSLs are marked with a `"reason": "trust_report"` advisory.  Default trust level is
`unverified`, and no advisory is needed when both sides are default.  The advisory
shape is:

```jsonc
{
  "advisory": {
    "reason": "trust_report",            // non-default trust levels encountered
    "sides": [ "K1ABC", "W2DEF" ],       // must match qsl.call1/2
    "trust": [ "trusted", "unverified" ] // parallel to "sides" -- K1ABC trusted, W2DEF unverified
  },
  "signedBy": [
    {
      "id": "N_examplenode2",
      "signature": "c2lnbmF0dXJlMg", // over wire qsl_v1.id + "|" + canonical advisory
      "publicKeyFingerprint": "GKRmo4npSz0ZnJu5BV6_E8UWWlC0iMP-K8wlPAAzObm"
    }
  ]
}
```

- Per-side: `trusted` on each side that can be verified by a LoTW key; `unverified` on
  a side without a LoTW key (the default level).
- Ideally all nodes generate the same trust level, but the client accepts varying
  advisories with varying trust levels and stores them (using the existing M6 advisory
  storage/merge rules).
- Emit the advisory whenever either side is non-default; always include both sides
  when there is a report.
- No timestamp is added in the advisory for now.  How to handle changed trust
  conditions (for example a key's trust level is bumped up due to positively matched
  QSLs with trusted keys) is TBD and deferred.
- DQ29 was updated so trust is reported through this advisory rather than a separate
  `trustLevel` field; the QSL record is changed by the advisory, not inside signed `qsl`.

The `qsl` sub-object, its id and M6 QSL signatures remain unchanged under the advisory
design.  Nodes sign every valid M6 QSL pair except negative-CRL cases with an attestation
present; a superseded attestation still produces QSL generation but no trust boost.  The
client accepts and stores differing trust advisories from different nodes.

### 6.6 Distribution and storage of attestations (DQ34)

There is no separate attestation message, broadcast, relay, deduplication table or
attestation store.  The attestation is distributed and stored only with the QSO
submission inside the encrypted payload.  There is no deduplication; the submission
`revision` lets attestations and award data be replaced when they change.  A new
attestation for a callsign signing key causes a new submission revision distributed
inside the ciphertext of `qsoSubmission_v1` messages.  LoTW root certificates are not
distributed inside the attestation to reduce payload size.  Nodes decrypt and evaluate
it only when validating a match/QSL; it is not distributed or stored in the clear.
The client includes the attestation automatically whenever a valid LoTW key exists for
the callsign, and there should be only one valid key at a time.

### 6.7 Client LoTW key storage and import contract (DQ35)

- Separate LoTW-only keystore files/directory.  Keep the CA certificate, the user leaf
  certificate and the private key; no root certificates needed.  Use PEM formats
  (`-----BEGIN ...-----` blocks).  Filenames follow the existing callsign filename
  convention: non-alphanumeric callsign characters convert to underscore while case is
  preserved, so `K2CR/3` becomes `K2CR_3`:
  - private key (chmod 600): `$HOME/.config/dqvn/client/lotw/K2CR_3.key`
  - callsign leaf certificate: `$HOME/.config/dqvn/client/lotw/K2CR_3.cert`
  - intermediate CA certificate: `$HOME/.config/dqvn/client/lotw/K2CR_3.ca_cert`
- No passphrase for the client keystore for now.  If the source tqsl/LoTW material has an
  encrypted private key, it is decrypted during import with an explicit source
  passphrase and then stored by the client without a keystore passphrase (key file
  0600, unencrypted; fine for M7).  The source passphrase is never stored or logged;
  library paths never prompt on stdin.
- Re-import verifies that the key has not changed and takes no action.  Import of a
  superseding key indicates that QSO submissions should be re-submitted with a new
  revision.  Superseding key detection uses `supercededCertificate` (OID
  `1.3.6.1.4.1.12348.1.5`) or a certificate for the same callsign with a newer
  `notBefore` date.
- Expect multiple certs and multiple keys (for a callsign there should be only one valid
  key at a time).

## 7. ADIF Import, LoTW Configuration Data and Batch Submission

### 7.1 ADIF field mapping and validation (DQ36)

Add a bounded ADIF parser in `lib` (for example `dqvn::adif`), targeting ADIF 3.1.x.  It
parses headers (`<EOH>`), fields `<NAME:LEN:TYPE>value`, records ended by `<EOR>`,
case-insensitive names, optional type indicators, LF/CRLF tolerance, UTF-8 validation and
date/time forms, rejecting truncated lengths, malformed tags, missing `EOR`, oversized
fields/records/files and invalid UTF-8 with record/field diagnostics.

Mapping decisions:

- `CALL` -> `their_call`.
- `BAND` -> transmit band.
- `FREQ` -> mapped to transmit band if `BAND` is absent; error if `BAND` and `FREQ`
  disagree.
- `MODE` -> transmit mode.
- `QSO_DATE` / `TIME_ON` -> UTC timestamp.
- `BAND_RX` / `MODE_RX` / `FREQ_RX` -> receive/other-station fields if present and
  different; error if `BAND_RX` and `FREQ_RX` disagree.
- `SAT_NAME` / `PROP_MODE`: error if `PROP_MODE:SAT` without `SAT_NAME`; `SAT_NAME` is
  verified against the list of known valid satellites from the adapted LoTW
  configuration.  Unknown `SAT_NAME` fails validation by default, with an override.
- Local callsign selection in the client (explicit `--mycall`), but error if it conflicts
  with `STATION_CALLSIGN`.
- Local QTH selection, where the QTH is associated with award records that can override
  the ADIF; the default on a conflict between QTH-associated values and ADIF values is to
  fail validation.
- Optional outgoing award fields and their submission keys:
  - `MY_DXCC` (numeric) -> `dxcc`
  - `MY_COUNTRY` (text) -> `country`
  - `MY_GRIDSQUARE` (4 or 6 characters) -> `grid4` / `grid6`
  - `MY_STATE` (2 letters) -> `state`
  - `MY_CNTY` (for example `NJ,BERGEN`) -> `county`
  - `MY_CQ_ZONE` -> `cqz`
  - `MY_ITU_ZONE` -> `ituz`
  - `MY_POTA_REF` / `MY_SIG` and `MY_SIG_INFO` -> `pota`
  - `MY_SOTA_REF` -> `sota`
  - `MY_IOTA`, `MY_IOTA_ISLAND` -> `iota`
  - `MY_VUCC_GRIDS` -> `grid4` array (up to 4 grids)

The first pass of ADIF import is validation of the whole file.  Missing required fields
or conflicting records are reported to the user and the import fails.  Attempted signing
with a callsign that does not match claimed awards is a validation failure, for example a
callsign `W1AW` with `MY_COUNTRY` `North Korea`, checked using ITU prefixes, and
consistency checks among award fields, for example `MY_STATE` `NJ` with `MY_GRIDSQUARE`
`CM89` in California.  Validation uses adapted TQSL/LoTW configuration data; whether
that configuration is an online operation or cached offline is TBD.  No offline log
processing other than validation and `--dry-run`.  The DQVN client keeps a local copy of
QSO details to prevent duplicates; signing is as usual for QSO submissions, with the
attestation in the ciphertext payload.  M7 maps/validates these
fields; award computation remains M9.

### 7.2 Satellite names and LoTW configuration data (DQ37)

DQ37 says to use adapted LoTW configuration for satellite names, alongside the award
validation data in DQ36.  The accepted satellite names/aliases (for example `AO-91` ->
`AO91`, `CAS-3A`/`XW-2A` -> `XW2A`, `TO-108`/`TQ-1` -> `TO108`) and validation tables
(DXCC/ITU, states/counties/grids and related fields) are derived from the LoTW
configuration, versioned and deterministically applied so all peers produce the same
canonical match-hash values.  The TQSL config data source/caching mechanism is TBD (it
might be an online operation or cached offline).  Unknown `SAT_NAME` fails validation by
default, but can be overridden.

### 7.3 Batch and ADIF submission (DQ38)

The client batch path completes the deferred M5 `submit` work (#82) with the DQ38 flow:

1. Peer discovery and node connection established.
2. Read the ADIF input file, with explicit my-call selection.
3. Verify whole-file ADIF validity before hashing.
4. First transmit `callsignSigningKey_v1`.
5. Populate `QsoRecordStore`, produce `qsoSubmission_v1` records and broadcast to the
   network:
   - Deduplicate before hashing using the local copy of QSO details; provide
     `--force-transmit` to override deduplication without changing revision semantics.
   - Do this incrementally after whole-file validation; do not wait for the whole file to
     be processed before sending.
6. Listen for ACKs, errors and QSLs returning.
7. Provide a dry-run option, an auto-new-revision option (default off for now; can be
   changed in M10), and an option for how long to wait for replies after completion.

The per-QSO `QsoRecordStore` skip/resume rules from M5 still apply.  The auto-new-revision
behavior interacts with DQ29/DQ35 (new attestation/superseding key triggers a new
revision) and the M10 boundary; its default is off for now.  Whole-file validation occurs
before any hashing or sending; after validation passes, records are sent incrementally.
No offline log processing other than validation and `--dry-run`.

## 8. HTTPS GET Client and XML/Gzip Toolkit

### 8.1 HTTPS client (DQ39)

DQ39 decided **Boost.Beast + Boost.Asio SSL + the already-linked OpenSSL**.  Keep it
simple, correct, and not subject to tampering or attack.

- DQVN already uses Boost.Beast and Asio in `PublicIpAddress.cpp`, already links
  `libssl`/`libcrypto` and Boost.Asio on Linux, macOS and Windows, and supports Boost
  1.83.  libcurl is not a project dependency and is not installed in the dev container.
- Provide a bounded GET helper (with an injectable transport seam) supporting: HTTPS
  only by default, TLS peer certificate and hostname verification, SNI, strict URL
  parsing (host/port/path, no userinfo), User-Agent, connect/read/total deadlines,
  maximum header/body bytes, bounded redirects or none, status-code validation, and no
  credential/secret parameters.
- CA trust source: use OpenSSL's default verify paths plus an explicit configurable CA
  bundle path from config/Platform; on platforms where OpenSSL has no default store, the
  config/platform path must supply one.  Never disable verification as a fallback.
  Full OS-store integration and IRC TLS remain M11.
- Run status/config lookups away from the node's single protocol io_context thread
  (bounded worker/concurrency queue) so an unreachable LoTW host cannot stall gossip.
  Unit tests use a local TLS server with generated certificates or the injectable mock;
  no live network.
- Consumers: LoTW certificate-status helper (T69) now; T83 LoTW configuration data may
  also use the client if its online/cached-offline mechanism is chosen to be online
  (TBD); future LoTW config refreshes later.  The existing plain-HTTP ipify fetch may
  remain or later be refactored onto this helper.

### 8.2 XML and gzip handling (DQ40)

DQ40 decided **zlib** for gzip (needed for `.tbk` and other compressed LoTW input) and
**expat** for XML parsing (needed for `.tbk`, the LoTW CRL status response, and later the
UPnP/SOAP client).  Both were added to the Linux (`libexpat1-dev`, `zlib1g-dev`), macOS
(Homebrew `expat`, `zlib`) and Windows (MSYS2 `mingw-w64-ucrt-x86_64-expat`,
`mingw-w64-ucrt-x86_64-zlib`) build dependencies through `makefiles/lib/expat.mk` and
`makefiles/lib/zlib.mk`, with the CI dependency lists and README updated.  Expat was
chosen over a hand-written tokenizer or regex extraction because the inputs include
nested `.tbk` XML and untrusted CRL responses, where regex XML handling is fragile with
entities, nesting, encodings and boundary cases.  DQVN wraps expat in a small bounded
strict parser rather than exposing expat handlers to callers: reject DOCTYPE/DTD and
entity declarations, do not resolve external entities, allow only predefined entities
and character references, require strict UTF-8 input, and enforce input-size,
nesting-depth, element/attribute/text-length and token limits.  Malformed, truncated or
oversized input fails with a typed error.  Bounded gzip decompression similarly limits
output size and expansion ratio to stop decompression bombs.  T66 implements the
toolkit; T69, T73 and the T88 UPnP client consume it.

## 9. NAT Traversal and Relays

### 9.1 DQ41 status and proposed design

DQ41 (NAT mapping protocols and lifecycle) is still TBD in `docs/m7-decisions.md`.  The
proposal below is retained for review and must be decided before T87-T90:

- A node can listen on `IP_ADDR_ANY` behind an IPv4 NAT, so it must create an inbound TCP
  mapping for its listening port and advertise the gateway's external address/port.
- Configurable protocol list/order; proposed default order PCP, NAT-PMP, UPnP IGD (or the
  reverse for home-router compatibility).  Try sequentially through a common `NatMapper`
  abstraction, stop once verified, bounded timeouts/backoff; do not create duplicate
  mappings with every protocol at once.
- UPnP IGD: SSDP M-SEARCH on UDP 1900, bounded HTTP/XML/SOAP to
  WANIPConnection/WANPPPConnection (GetExternalIPAddress, AddPortMapping,
  GetSpecificPortMappingEntry, DeletePortMapping); restrict device description/control
  URLs to same-subnet/link-local/private gateway targets to avoid SSRF from forged SSDP.
- NAT-PMP: UDP 5351 to the default gateway (external address, TCP map, lease, response
  validation).  PCP (RFC 6887): MAP opcode with nonce, internal port, TCP transport,
  lease and response/error validation; gateway-based discovery.  IPv6 is left direct.
- Mapping lifecycle: map the node's listening port on the local address used toward the
  gateway; if the external port is unavailable accept a different external port if
  supplied; finite leases renewed before expiry; deleted on shutdown; gateway
  reboot/change re-discovers; validate external address with `is_public_address` and
  reject private/CGNAT/link-local/loopback answers; map only the gateway-route interface
  address and advertise all reachable addresses without duplicates.
- Config: `node.nat` enable/disable, protocol preference, discovery/retry intervals,
  lease duration, and explicit `node.advertiseAddr` precedence.  Default behavior,
  opt-in vs opt-out, and client participation (proposed clients do not map) are part of
  DQ41.

### 9.2 DQ42 status and proposed TURN design

DQ42 (TURN relays scope/use) is still TBD.  Proposal for review:

- For nodes behind symmetric NAT/CGNAT where port mapping fails, a configured TURN relay
  provides a public TCP relayed transport address.  Node-side client with
  operator-configured relay server/credentials (long-term auth, secret handling via
  config/secure prompt, never logged), TCP relay allocation (RFC 6062 scope decided),
  refresh, accept/forward peer connections, release on shutdown, advertised address via
  DQ43.  No public default relay; credentials never sent to peers/logged.  Clients stay
  outbound-only and connect to the relayed address like a normal TCP peer.
- DQ42 must decide whether full TURN is in the early-access scope or deferred with only
  a configuration/advertisement seam and tested stub.

### 9.3 Discovery and advertised addresses (DQ43)

DQ43 decided that NAT/relay addresses **add to or replace** the advertised address list,
configurable, with **replace** as the default, and remain overridable by the config
`advertiseAddr` field.

- Implement a configured mode (`add`/`replace`, default `replace`) for mapped/relayed
  public addresses relative to locally detected public addresses; explicit
  `node.advertiseAddr` entries override both.
- Mapped/relayed addresses feed the existing public address set used for node IRC
  registration, DNS/peer discovery and peer-cache announcements; changes trigger
  re-registration/announcement; never advertise private/local addresses as public;
  listening socket/port unchanged; startup/shutdown clean if a router ignores requests.
- Clients do not map (outbound only); DQ41/DQ42 remain TBD.

## 10. Wire, CLI, Configuration and Documentation

- **Wire protocol:** no new attestation broadcast message.  Update `protocol.md` for
  the optional QSO submission plaintext fields `attestation` and `attestationSig` (with
  the encrypted-payload privacy requirement, canonical signed bytes with domain prefix,
  null/empty field omission, intermediate-only chain, bounds and callsign-signature
  coverage), and for the `trust_report` advisory reason/schema (`sides`, `trust`
  parallel arrays, both sides included when either is non-default).  Add any new error
  number to `ProtocolErrors.h/.cpp` and the `protocol.md` table; reuse existing
  structural errors where possible.  Do not change M6 `qsl_v1.qsl`, its id, or existing
  signatures.
- **Client CLI:** add `lotw-import` (#135) with tqsl directory/source path, file
  selection, explicit source passphrase handling for encrypted source keys, DQ35
  keystore output (filename convention: `/` etc. to `_`, e.g. `K2CR_3.key`, `.cert`,
  `.ca_cert`, key unencrypted 0600), duplicate/re-import/superseding reporting and no
  secret output; automatically include the attestation in QSO submissions whenever a
  valid LoTW key/cert exists for the callsign (one valid key at a time); implement the
  DQ38 batch/ADIF submit path with whole-file validation first, `--force-transmit`
  (does not change revision semantics), dry-run, auto-new-revision (default off),
  reply-wait and progress/error reporting.  Existing commands continue unchanged.
- **Config:** add the DQ35 `client.lotwKeyDir` default (`%%CONFIGDIR%%/client/lotw`),
  CRL `LruMap` cache capacity (about 128, no age-out), LoTW status settings, batch
  progress/dedupe/revision options, unknown-satellite override, and `node.nat`/relay
  settings once DQ41/DQ42 decide them, with commented defaults in
  `config-default.jsonc` and validation in `Config`.  TQSL/LoTW validation data source
  and caching configuration depends on the TBD mechanism.  No secret defaults;
  `main`/`test`/`dev` profiles stay distinct and default remains `test`.
- **Docs:** add operator guides `docs/lotw-operations.md` (import, attestation inside
  payload, status/cache, trust policy, revision behavior and backdating caveat),
  `docs/adif-operations.md` (ADIF mapping, award validation/config data, batch/resume/
  error report), and `docs/nat-operations.md` (protocol selection, config, router/relay
  troubleshooting and security notes); update README/early-access instructions and
  `docs/m7-decisions.md`.

## 11. Design Questions and Tasks

Each design question's written decision is in `docs/m7-decisions.md` before dependent
tasks are implemented.  DQ29-DQ40 and DQ43 are reflected below; DQ41/DQ42 are open;
follow-up clarifications are listed in section 12.

### Design questions

- **DQ29: What is a DQVN LoTW attestation and what does it bind?**  Decided: carried
  inside the encrypted QSO submission payload (`attestation` + `attestationSig`), not
  plaintext; canonical JSON with a domain prefix, SHA-256 signed by the LoTW leaf RSA
  key, carrying leaf certificate, intermediate CA chain (no roots) and `issuedAt`; no
  callsign-key fingerprint is needed.  Optional null/empty fields drop from
  canonicalization.  Leaf `AROcallsign` matches QSO `my_call` after whitespace
  trim/uppercase.  Client includes it automatically when a valid LoTW key exists for the
  callsign (one valid key at a time).  A changed attestation requires a new revision;
  verification adds the DQ33 trust advisory (DQ29 updated).  **Blocks T75, T76, T79,
  T80.**

- **DQ30: What makes a LoTW key sufficiently trusted for an attestation?**  Decided:
  chain to pinned root structural/valid (may be expired now); chain unexpired and valid
  at leaf issuance (`notBefore`); no supersession marker (marker from imported cert
  `supercededCertificate` OID `1.3.6.1.4.1.12348.1.5`, value `<issuer>;<serial>`, and
  CRL `Superseded`); CRL not superseded; `issuedAt` within leaf validity; when verifying
  the QSO, `AROcallsign`
  matches the QSO callsign after whitespace trim/uppercase (no prefix/suffix
  differences), `utc_date` in the leaf QSO window, `dxccEntity` matches when present.
  **Blocks T70, T74, T75, T76, T77, T81.**

- **DQ31: How are LoTW certificate status (CRL), cache and unknown results used?**
  Decided status map: `Unrevoked` valid; `Superceded` invalid trust, QSL still
  generated; `Expired` valid if `issuedAt` before expiration (X.509 or CRL meaning);
  `Revoked` and `Bad serial` invalid and generate no QSLs when attestation present;
  malformed/missing attestation not consequential; no answer/`Unknown`/unable to check
  invalid trust but QSL still generated.  `LruMap` ~128 entries indexed by serial, no
  age-out, `Unknown` not cached, no serial collisions assumed, minimal response serial
  validation; leaf certificates only.  **Blocks T69, T74, T77.**

- **DQ32: What is the attestation lifecycle when certs expire, are superseded/revoked,
  roots rotate or keys rotate?**  Decided: attestation remains opaque in ciphertext
  unless a new revision arrives; new revision can carry new attestation for a
  superseding leaf and replace prior; leaf expiry does not invalidate existing
  submission because `issuedAt` was valid; CA/root expiry leaves valid if issued while
  upstream valid; superseded leaf keeps existing attestations valid but new submissions
  need new leaf/new revision; a new QSL from an old superseded attestation validates and
  is generated without trust; node signs QSL record but not attestation record; new root
  requires new software release; backdating deemed minor.  **Blocks T70, T74, T75, T77,
  T81.**

- **DQ33: What trust levels are recognized and how are QSLs marked?**  Decided:
  per-side `trusted`/`unverified` reported with `"reason": "trust_report"` advisory
  (`sides` matches `qsl.call1/2`, parallel `trust`); emitted when either side is
  non-default and always includes both sides; default `unverified` needs no advisory;
  clients accept varying advisories/store them; nodes may not agree; no timestamp for
  now; trust-level change handling (e.g. boost from matches) TBD (#158).  **Blocks
  T77 (#142), T80 (#144).**

- **DQ34: How are attestations distributed, stored and deduplicated?**  Decided:
  inside encrypted QSO submission payload only; no separate distribution/store/dedup;
  revision replaces attestation and award data; not clear because callsign-key binding
  reduces enumeration search space; no LoTW roots in attestation; automatically included
  when a valid key exists (one valid key at a time).  **Blocks T76, T79, T80.**

- **DQ35: Where does the client store imported LoTW keys and how are duplicates/
  rotation/passphrases handled?**  Decided: separate LoTW keystore, PEM files
  `client/lotw/<call>.key` (0600), `.cert`, `.ca_cert` under config client dir; filename
  follows existing callsign convention (`K2CR/3` -> `K2CR_3`), unencrypted key 0600,
  keep CA/leaf certs, no roots; no keystore passphrase (encrypted source key decrypted
  during import); re-import same key no-op; superseding key triggers resubmission/new
  revision (detected by `supercededCertificate` OID `1.3.6.1.4.1.12348.1.5` or same
  callsign cert with newer `notBefore`); multiple certs/keys expected but one valid key
  at a time.
  **Blocks T70, T78, T79.**

- **DQ36: Which ADIF fields map to DQVN QSO input and how are errors/versions
  handled?**  Decided mapping: `CALL`; `BAND`; `FREQ` mapped if `BAND` absent and error
  on conflict; `MODE`; `QSO_DATE`/`TIME_ON`; `BAND_RX`/`MODE_RX`/`FREQ_RX` if present
  and different with conflict errors; `SAT_NAME`/`PROP_MODE` with error on
  `PROP_MODE:SAT` without `SAT_NAME`, unknown `SAT_NAME` fails by default with override;
  client my-call selection erroring if conflicting with `STATION_CALLSIGN`; local QTH
  selection overriding ADIF awards, conflict fails validation; optional `MY_*` award
  fields mapped to `dxcc`, `country`, `grid4`/`grid6`, `state`, `county`, `cqz`, `ituz`,
  `pota`, `sota`, `iota`, `grid4` array.  Whole-file first-pass validation fails import
  on missing/conflicting fields; award/callsign consistency uses adapted TQSL/LoTW
  config (online vs cached-offline mechanism TBD #162); no offline log processing other
  than validation and `--dry-run`; client keeps local QSO details to prevent duplicates;
  signing as usual with attestation in ciphertext.  **Blocks T82 (#146), T83 (#147),
  T85 (#82), T86 (#149).**

- **DQ37: How are satellite names canonicalized and updated network-wide?**  Decided:
  use adapted LoTW configuration (see DQ36) for the satellite list/aliases and
  validation data; TQSL config source/caching mechanism TBD (#162); unknown name fails
  validation by default with override.  **Blocks T83 (#147), T85 (#82).**

- **DQ38: How does batch/ADIF submission work on the client?**  Decided workflow:
  connect first; ADIF input; explicit my-call; whole-file validation before hashing;
  send `callsignSigningKey_v1` first; populate `QsoRecordStore` and broadcast
  `qsoSubmission_v1` incrementally after validation; deduplicate before hashing using
  local QSO details with `--force-transmit` not changing revision semantics; listen for
  ACKs/errors/QSLs; dry-run option; auto-new-revision option default off for now (can
  change in M10); option for reply wait after completion.  **Blocks T85, T86.**

- **DQ39: Which HTTPS GET client and TLS policy?**  Decided: Boost.Beast + Asio SSL +
  OpenSSL; simple, correct, not subject to tampering or attack; bounded GET with
  mandatory TLS peer/hostname verification, CA-source policy, timeouts, caps,
  injectable transport, worker dispatch.  **Blocks T65, T69.**

- **DQ40: Which XML/gzip dependencies?**  Decided: zlib for gzip and expat for XML
  parsing, wrapped in a small bounded strict parser rejecting DTD/entity declarations,
  external entities, non-UTF-8 input and size/depth overruns; bounded gzip output-size
  and expansion-ratio limits.  **Blocks T66 (#140), T69 (#134), T73 (#133).**

- **DQ41: Which NAT mapping protocols and lifecycle?**  TBD (#160; section 9.1
  proposal: PCP/NAT-PMP/UPnP order, lifecycle, config/defaults).  **Blocks T87 (#150),
  T88 (#151), T89 (#152), T90 (#153).**

- **DQ42: How are TURN relays scoped and used?**  TBD (#161; section 9.2 proposal;
  decide full TURN vs deferred stub).  **Blocks T91 (#154), T92 (#155).**

- **DQ43: How does NAT/relay interact with discovery and advertised addresses?**
  Decided: NAT/relay addresses add to or replace the advertised address list,
  configurable, default replace; `advertiseAddr` override remains.  **Blocks T87
  (#150), T92 (#155), T93 (#156).**

### Task list

Each task includes its unit/integration tests; size is S, M or L.  Dependencies are the
task or decision ids in parentheses.  Each task is filed as a gh issue under milestone
M7; existing issues and newly filed issue numbers are shown in the task heading.

### Phase 1: Foundations and LoTW primitives/import

- **T65 (#139, DQ39, M):** Generic bounded HTTPS GET client in `lib` using Boost.Beast +
  Asio SSL + OpenSSL: URL parsing, TLS peer/hostname verification, SNI, CA-source
  config/Platform hook, timeouts, response caps, redirect policy, injectable transport,
  worker dispatch seam; config keys and tests with a local TLS server/mock.
- **T66 (#140, DQ40, S/M):** Use the zlib and expat dependencies wired into the
  Linux/macOS/Windows makefiles and CI dependency lists; implement bounded gzip
  decompression with output-size and expansion/ratio limits; implement the bounded expat
  wrapper with DTD/entity/oversize/deep/malformed rejection and strict UTF-8 encoding;
  tests.
- **T67 (#128, M):** LoTW RSA SHA-1 signature helper, canonical LoTW `SIGN_LOTW_V2`/
  `V1` signed-data builder/parser/verify, base64 CRQ path, GABBI/ADIF extraction;
  SHA-1 confined to LoTW format and unreachable from identity APIs; tests.
- **T68 (#138, S):** Structured role-bundle loader/validator for separate
  root/authorities/user PEM files, consistent classification/profile errors and tests.
- **T69 (#134, T65, T66, DQ31, M):** LoTW callsign-certificate status/CRL helper:
  leaf-only lookup, serial bytes/decimal, bounded XML parsing via the T66 expat wrapper,
  status mapping
  (`Unrevoked`, `Superceded`, `Expired`, `Revoked`, `Bad serial`, `Unknown`), minimal
  serial response handling (no collision assumption), injectable transport, `LruMap`
  cache (~128, no age-out, only concrete statuses), root/CA rejection; tests with mock
  transport.
- **T70 (#130, DQ30, DQ32, DQ35, L):** Common imported LoTW key model and validation:
  leaf/chain/profile/binding, chain structural validation and valid at leaf `notBefore`,
  `issuedAt` within leaf validity, supersession marker (cert `supercededCertificate`
  OID `.5` / CRL `Superseded`), CRL status inputs,
  QSO window/DXCC/exact callsign checks (trim+uppercase), encrypted-source passphrase
  handling, old-root/legacy rejection, duplicate/multiple/malformed errors, common API;
  tests with synthetic chains/fixtures.
- **T71 (#131, T70, T68, M):** Live tqsl directory importer: path defaults/override,
  key file ADIF parsing, certs bundles, public-key matching, portable filename mapping,
  deleted/orphan/pending handling, bounds, supplied CA chain validation, legacy provider,
  tests in randomized temp dirs.
- **T72 (#132, T70, M):** PKCS#12 importer: bounded `d2i_PKCS12`/MAC/authsafe/bags,
  modern PBES2 and weak RC2/3DES modes, bag attributes, duplicate/multiple cert handling,
  wrong-password distinct errors, supplied-chain validation, legacy provider tests.
- **T73 (#133, T70, T66, M):** `.tbk` importer: bounded gzip/XML via the T66 zlib/expat
  toolkit, `Certificates` keys/
  certs, ADIF-like `PrivateKey` decoding, multiple entries/duplicates, malformed/bomb
  rejection, supplied-chain validation, tests.
- **T74 (#137, T69, T70, DQ30-DQ32, M):** Enforce trust/status policy: collect
  `supercededCertificate` markers from imported certs and combine with CRL `Superseded`
  status, implement DQ31
  trust vs QSL-generation outcomes (negative CRL with attestation present: no QSL;
  missing/malformed attestation inconsequential; Superseded/Unknown trust-only;
  Expired conditional on `issuedAt`; superseded old attestation QSL validated but no
  trust), tests.

### Phase 2: Attestation in payload, QSL trust, and client LoTW integration

- **T75 (#136, DQ29, DQ30, T70, M):** DQVN attestation model, canonical bytes with
  domain prefix and null/empty field omission, SHA-256 RSA sign/verify, attestation
  fields (leaf cert, intermediate CA chain excluding roots, `issuedAt`; no callsign-key
  fingerprint), verification result and structured errors; tests.
- **T76 (#141, DQ29, DQ34, T75, M):** QSO submission payload extension: optional
  `attestation`/`attestationSig` fields inside encrypted plaintext,
  `Qso`/`create_submissions` input and output, M6 payload validator known-field/size/
  callsign-signature updates, revision semantics when attestation changes/replaces,
  update M6 tests; no separate
  attestation message/store.
- **T77 (#142, DQ30-DQ34, T69, T74, T75, T76, L):** Node QSL-time verification after
  payload decryption: attestation/chain/profile/QSO checks, CRL lookup/cache, DQ31
  no-QSL vs untrusted outcomes, emit/merge per-side `trust_report` advisory when either
  side is non-default with both sides included (default unverified omitted), client
  storage/display and differing advisories; T77 implements only the DQ33 advisory design;
  tests.
- **T78 (#135, DQ35, T70, T71, M):** Client LoTW keystore and `lotw-import` command:
  DQ35 files/paths (filename convention `K2CR_3.key`/`.cert`/`.ca_cert`, key 0600,
  no roots, configurable dir), source passphrase for encrypted source keys only, no
  keystore passphrase, re-import same-key no-op, superseding key detection
  (`supercededCertificate` or same-callsign cert with newer `notBefore`)/revision
  signal, multiple certs/keys (one valid key at a time),
  duplicate/orphan/pending/deleted reporting, no secret output; tests.
- **T79 (#143, DQ29, DQ34, DQ35, T75, T76, T78, M):** Client attestation creation and
  automatic attachment to QSO submissions whenever a valid LoTW key exists for the
  current Ed25519 callsign signing key (one valid key at a time), new revision on
  attestation/superseding key change, key distribution ordering; tests.
- **T80 (#144, DQ33, DQ34, DQ36, T76, T77, S):** Protocol/config/docs updates:
  `protocol.md` QSO payload attestation fields (no fingerprint, canonicalization,
  intermediates only) and `trust_report` advisory schema (both sides, non-default
  trigger), `ProtocolErrors` sync, config entries, `docs/lotw-operations.md`, README
  early-access notes; tests for updated validators.
- **T81 (#145, T65-T80, L):** LoTW integration end-to-end tests: encrypted payload
  attestation (not plaintext), automatic attestation/revision flow, QSL-time
  verification, trusted/untrusted `trust_report`, CRL status outcomes, expiry/
  supersession/rotation, restart, duplicate/conflicting advisories, no private key/
  passphrase leaks; files under 2000 lines.

### Phase 3: ADIF, LoTW configuration data and batch submission

- **T82 (#146, DQ36, L):** Bounded ADIF 3.1.x parser and `Qso` mapping library with
  DQ36 fields (CALL/BAND/FREQ/MODE/date-time/RX/SAT/PROP_MODE/my-call conflict/local QTH
  conflict/award fields mapped to their keys), unknown-SAT override, first-pass
  whole-file validation/diagnostics/errors and tests.
- **T83 (#147, DQ37, T82, T65 conditional, M):** LoTW configuration-derived validation
  data: obtain/parse/adapt the TQSL/LoTW config (online or cached-offline source
  mechanism TBD; use T65 if online) with satellite accepted names/aliases, DXCC/ITU,
  state/county/grid and award consistency tables, version/hash determinism, integration
  with ADIF validation and `Qso` satellite canonicalization; tests.  TQSL config
  mechanism blocks final source choice.
- **T84 (#148, user-requested ADIF corpus task, M):** Collect example ADIF files from
  many sources for import testing: WSJT-X, Log4OM, N1MM, DXLab, N3FJP, fldigi, CQRLog,
  KLog, MacLoggerDX, HRD, Win-Test, Hamrs, QRZ/Club Log/eQSL exports, LoTW GABBI/tqsl
  exports and public contest/club logs; document source URL, license/permission and
  privacy/redaction in a manifest; include headers, comments, modes/submodes, bands,
  satellites, crossband, award fields, LoTW signature fields, UTF-8/CRLF and known
  quirks; add synthetic malformed fixtures separately.  Store a small curated corpus
  under the test tree with expected parse outcomes and a corpus runner test; do not
  commit private or sensitive logs, and do not use real user keys.
- **T85 (#82, DQ38, T82, T83, T84, L):** Client batch/ADIF submission command per
  DQ38: connect/discovery first, explicit my-call, whole-file validation first, send
  `callsignSigningKey_v1` first, populate `QsoRecordStore`, produce/broadcast
  `qsoSubmission_v1` incrementally after validation, dedupe before hashing using local
  QSO details with `--force-transmit` not changing revision semantics, listen ACKs/
  errors/QSLs, dry-run, auto-new-revision option (default off, M10 may change),
  reply-wait option, progress/final summary/error report; tests per M5 T31 plus new
  DQ38 cases.
- **T86 (#149, DQ36, DQ38, T82-T85, M):** ADIF/batch end-to-end tests and
  `docs/adif-operations.md` including corpus regression, award validation/config data,
  satellite/crossband/portable callsign fixtures, error report legibility and client
  outputs; keep files under 2000 lines.

### Phase 4: NAT traversal and relays

- **T87 (#150, DQ41, DQ43, M):** NAT abstraction/manager, DQ43 add/replace advertised
  list mode with default replace, config keys/defaults (pending DQ41), gateway
  selection, public-address validation, lease/renew/delete lifecycle, retry/backoff,
  worker/timer integration, explicit `advertiseAddr` precedence; tests with fake
  mappers.  DQ41 pending.
- **T88 (#151, DQ41, T66, T87, M):** UPnP IGD client: SSDP discovery, bounded device/
  service XML parsing via the T66 expat wrapper with target restriction, SOAP
  GetExternalIPAddress/Add/
  GetSpecific/Delete mapping, lease handling, malformed/forged response rejection;
  tests with fake SSDP/HTTP server.
- **T89 (#152, DQ41, T87, M):** NAT-PMP client: gateway discovery, external address and
  TCP map, nonce/response validation, lease renewal/deletion, error/timeout handling;
  tests with mock UDP gateway.
- **T90 (#153, DQ41, T87, L):** PCP client (RFC 6887): MAP request/response, nonce,
  options, lease/error handling, gateway discovery; tests with mock PCP server.
- **T91 (#154, DQ42, T87, L):** Node-side TURN relay client for configured server if
  DQ42 keeps it: long-term auth, TCP allocation/RFC 6062 scope, refresh, accept/forward
  connections, release, secret handling, relayed-address advertisement; mock TURN
  server tests; no default relay.
- **T92 (#155, DQ42, DQ43, T87-T91, L):** NAT/relay end-to-end tests and
  `docs/nat-operations.md`: protocol fallback order, add/replace advertised list,
  mapping change/restart/cleanup, discovery re-registration, private/CGNAT rejection,
  no host state left by tests, operator troubleshooting.

### Phase 5: Early-access release and verification

- **T93 (#156, DQ43, T80, T86, T92, S/M):** Default-network and early-access audit:
  verify `test` remains default in config/help/docs/CLI, remove/flag any main-network
  hardcoding, complete README/operator docs and known limitations (including historical
  backdating and TURN availability), run manual smoke flow on test-style local config.
- **T94 (#157, all, M):** Milestone verification: clean build `make clean && make -j16`,
  full `make test`, CI portability check (Linux, macOS clang if available, Windows
  mingw syntax/build preparation), line/file-size/whitespace checks, and final review
  checklist.

Implementation order is the phase order within each track.  T65/T66 and T82/T84 can run
in parallel with LoTW work; T75/T76 can proceed after T70 while T78/T79 wait for T71 and
the wire decisions; T85 waits for T84/T83; NAT work is independent of LoTW except shared
config/docs and the unresolved DQ41/DQ42.  No task may change M6 QSL bytes/id or the M5
match-hash format without an explicit protocol decision and regression tests.

## 12. Open Clarifications Needed (Issues #158, #160-#162)

The previous clarifications are resolved in `docs/m7-decisions.md`: DQ29 updated to
DQ33 trust_report; both sides emitted when either is non-default and no timestamp;
DQ31 negative CRL/test cache rules; DQ30 `notBefore`, trim/uppercase and supersession
via imported cert `supercededCertificate` (OID `1.3.6.1.4.1.12348.1.5`, value
`<issuer>;<serial>`) and/or ARRL CRL `Superseded`; DQ29 canonicalization/no fingerprint/
intermediate-only chain; DQ35 filenames/unencrypted 600 and superseding-key detection
via the marker or same-callsign cert with newer `notBefore`; DQ36/DQ37 `MY_*` mapping
and offline log processing limited to validation and `--dry-run`; DQ38 whole-file
validation, force-transmit and auto-new-revision default off; DQ43 default replace;
DQ40 expat XML parser and zlib gzip handling.
The remaining TBDs are filed as issues:

1. **Trust-level changes (DQ33, #158):** How to handle changed trust conditions later,
   such as a key's trust level being bumped by positively matched QSLs with trusted keys
   (new revision, updated advisory, or node re-reporting) is TBD.
2. **NAT decisions (DQ41 #160 / DQ42 #161):** DQ41 protocol support/order, enable/opt-in
   default, renewal/retry policy, external address validation and client participation;
   DQ42 whether full TURN TCP relay is in M7 or deferred, and relay credentials/config.
   DQ43's default is fixed to replace on the advertised IP/port list, overridable by
   `advertiseAddr`.
3. **TQSL configuration data source/caching (DQ36/DQ37, #162):** The TQSL config file
   may be an online operation or cached offline; that mechanism and how the adapted
   data is distributed/validated is still TBD.  Offline log processing is limited to
   validation and `--dry-run`.

## 13. Test Plan

Tests use temporary directories and randomized ports from `lib/tests/support/`, so two
users can run them at once.  They assert observable outputs, stored state, transmitted
frames and explicit error reasons; no test calls a function just built to generate the
value it checks.  No unit test touches the live network or uses a real user key.

### 13.1 HTTPS, XML and gzip (`lib/tests/test_http_client.cpp`, `test_xml_gzip.cpp`)

- Local TLS server with generated CA/leaf: successful GET, wrong hostname, untrusted
  CA, expired cert, SNI selection, minimum TLS version, timeout (connect/read/total),
  response-size cap, malformed HTTP, 4xx/5xx status, redirect policy, URL parsing
  failures (userinfo, non-https, bad port).  Injectable transport failure propagates as
  a typed error, never as success.
- XML handling (expat wrapper): valid LoTW CRL/TBK-like documents, duplicate/missing
  fields, malformed tags, DTD/ENTITY rejection, external entity rejection, non-UTF-8
  input, deep nesting, oversized text/attribute, truncated input.
  Gzip: valid/empty/truncated/corrupt streams, expansion bomb/ratio cap, output-size
  cap.

### 13.2 LoTW primitives, import, status and trust
(`lib/tests/test_lotw_*.cpp`, `test_callsign_attestation.cpp`)

- #128 helper: known canonical LoTW V2/V1 strings, field order/trim/uppercase/optional
  empty fields, base64 padded CRQ path, tampered data/signature, wrong key, wrong
  length/base64, SHA-1 not reachable through identity APIs.
- Profile/trust extensions: synthetic root/CA/leaf chains under test anchors and pinned
  root fixtures; chain valid at leaf issuance even when expired at verification; leaf
  outliving issuer; wrong/unpinned root, old pre-2015 root, duplicate Subject DN/AKI
  resolution, supplied-CA success, unsupported MD5/SHA-1 chain rejection, `K2CR/3`
  portable callsign and CN-not-callsign checks, strict bad calendar dates, 64-bit+
  serials; QSO date before cert notBefore accepted by profile and checked only against
  the QSO window.
- Importers (#130-#133, #138): live tqsl layout with multiple/deleted/orphan/pending
  records, `K2CR_3` filename mapping, multiple `certs/user` leaves matched by public
  key; encrypted PKCS#8/legacy PEM and `.p12` modern/weak modes, wrong source passphrase,
  malformed MAC/tag, password separation; `.tbk` gzip/XML/ADIF decoding, truncated/
  bomb/malformed; old-root rejection with clear unsupported error; role-bundle missing/
  empty/malformed errors; DQ35 keystore file names/modes/no passphrase/re-import same
  key/superseding key; no secret appears in logs/output.
- Status (#134): fixture responses for every status including `Unrevoked`,
  `Superceded`, `Expired` (X.509 or CRL meaning), `Revoked`, `Bad serial`, unknown
  string, minimal serial extraction (no collision assumption), malformed/truncated/
  oversized XML,
  HTTP 4xx/5xx, timeout, TLS failure, root/CA query rejected, `LruMap` serial cache
  (~128, no age-out, `Unknown` not cached), root/CA rejection.
- Trust matrix (DQ30-DQ32): chain valid at leaf `notBefore` now expired; leaf X.509
  expiry with `issuedAt` inside validity; `issuedAt` before/after expiration; CRL
  `Expired` condition; supersession via imported cert `supercededCertificate` marker or
  CRL `Superseded`; CRL `Superceded` (trust
  suppressed, QSL still produced; new QSL from old superseded attestation unverified);
  `Revoked`/`Bad serial` with attestation present (no QSL) vs missing/malformed
  attestation (QSL produced unverified); unknown/offline (no trust, QSL produced);
  superseded leaf existing submission vs new submission revision; multiple valid/
  superseded certs/keys (one valid at a time); QSO window inclusive boundaries and
  mismatches; DXCC optional/mismatch; exact callsign/portable suffix matching with
  trim+uppercase; backdated `issuedAt` accepted as documented minor risk.
- Attestation (#136/DQ29): canonical bytes with domain prefix and null/empty field
  omission, sign/verify with generated RSA-1024 leaves, tampered fields/signature,
  wrong key/callsign/leaf, QSO-window vs X.509-time separation, wrong algorithm/SHA-1
  rejected for DQVN attestation, leaf/chain bounds, root-in-chain handling, no
  callsign-key fingerprint, embedded-in-plaintext validation.
- Payload/QSL trust (T76/T77): optional attestation fields in encrypted QSO plaintext
  and callsign signature coverage, revision replacement, malformed/oversized
  attestation inconsequential, no plaintext attestation distribution, QSL
  `trust_report` advisory sides/trust validation/signature/merge, non-default trigger
  and both sides included, default unverified omitted, differing node advisories
  stored by client, M6 QSL id/signature invariance, negative-CRL no-QSL cases,
  unknown-token handling.

### 13.3 ADIF, config data and batch
(`lib/tests/test_adif.cpp`, `test_adif_corpus.cpp`, `test_lotw_config_data.cpp`,
`client/tests/test_client_adif_submit.cpp`)

- Parser: headers/EOH, types/lengths, comments, case-insensitive names, LF/CRLF/BOM,
  UTF-8 valid/invalid, date/time forms, missing/invalid fields, `FREQ`/`BAND` mapping
  and conflict, `BAND_RX`/`MODE_RX`/`FREQ_RX` conflict and RX-ignore rule
  (`PROP_MODE:SAT` with `SAT_NAME`), `PROP_MODE:SAT` without `SAT_NAME` error,
  `SAT_NAME` list validation and override, local callsign vs `STATION_CALLSIGN`
  conflict, local QTH override/conflict, `MY_*` award mapping keys and
  ITU/state/grid/county consistency, unknown fields, truncated/oversized/
  too-many-record input, diagnostics with record index, first-pass whole-file import
  failure before hashing.
- Config data: adapted TQSL/LoTW config parsing/version/hash determinism, potential
  online or cached-offline source TBD, satellite/aliases, DXCC/ITU/state/county/grid
  tables, and offline validation/`--dry-run` only.
- Corpus: every clean fixture parses with expected record/QSO/award results, every
  malformed fixture fails with the expected reason, and the manifest records
  source/license/redaction; corpus runner runs under `make test` without network.
- Batch (DQ38): connect/discovery first, explicit my-call, whole-file validation
  before hashing, `callsignSigningKey_v1` first, N QSOs produce 3N frames incrementally
  after validation, dedupe before hashing using local QSO details, `--force-transmit`
  without changing revision semantics, crash/resume resends only unacknowledged frames,
  skip proof before hashing, listen ACKs/errors/QSLs, dry-run contacts no node,
  auto-new-revision option default off, reply-wait option, progress lines per N, final
  summary/error report, duplicates reported, selection/filtering, client connection
  rules and timeouts honored.

### 13.4 NAT/relay (`lib/tests/test_nat_*.cpp`, `node/tests/test_node_nat.cpp`)

Tests reflect final DQ41/DQ42/DQ43 choices; proposed coverage:

- Fake UPnP gateway: SSDP discovery, XML/SOAP mapping add/renew/delete, external IP
  public/private/CGNAT rejection, malformed/forged SSDP Location/control URL rejection,
  HTTP errors/timeouts, lease expiry and cleanup.
- Mock NAT-PMP/PCP gateways: external address/map/lease/renew/delete, response validation
  (source port/address, nonce, result codes), IPv4 TCP mapping, unsupported/error
  fallback to next protocol, protocol preference config.
- NAT manager: startup/shutdown, add-vs-replace advertised address config with default
  replace, explicit `advertiseAddr` precedence, mapping changes, gateway reboot,
  multiple addresses, discovery advertisement/IRC re-registration, no
  duplicate/private advertisements, failure does not block node startup.
- TURN (if retained): mock server auth success/failure, TCP allocation/refresh/connect/
  forward/release, secret not logged, relayed-address advertisement and peer connection,
  no default relay.
- Tests leave no mapping and use randomized ports/temp config; no live router/network.

### 13.5 End-to-end and portability

- LoTW flow: client imports synthetic/fixture key into DQ35 keystore, automatically
  creates an attestation inside the encrypted QSO payload whenever a valid LoTW key
  exists, publishes key + submissions, node decrypts/matches and signs QSL with
  `trust_report` trusted/unverified per CRL/status (both sides when non-default);
  missing/malformed attestation or bad status yields unverified QSL; `Revoked`/`Bad
  serial` with attestation present yields no QSL; `Expired` with valid `issuedAt`
  trusted; superseded old attestation yields untrusted QSL; superseded key/new
  revision becomes new QSL/revision; crash/restart; attestation never appears in
  plaintext logs; M6 QSL tests unchanged except addressed protocol updates.
- ADIF flow: batch ADIF import from corpus to two clients, whole-file validation
  failures fail import, award fields/local config validation, match, QSL linking;
  crash/resume; satellite/crossband/portable callsigns; local QSO dedupe/
  force-transmit/auto-new-revision (default off)/reply-wait.
- NAT integration: node behind fake gateway obtains mapped address according to
  add/replace config (default replace) and explicit `advertiseAddr`, appears in
  discovery/peer cache; relayed address path if DQ42 retains TURN; cleanup and config
  disable.
- Default network/early-access smoke: fresh config uses `test`, commands/help/docs agree,
  clean build/full `make test` pass, and CI prepares macOS/Windows compilation without
  new missing dependencies.  Keep test files under 2000 lines.

## 14. Risks and Completion Checks

- **Trust marking resolved to DQ33 advisory.**  DQ29 updated to use `trust_report`;
  QSL `qsl` bytes/id/M6 signatures stay unchanged.  T77 implements the advisory design
  (emitted when either side is non-default, both sides included); no timestamp for now.
  Handling later trust-level changes (e.g. boost from matched trusted keys) is TBD.
- **Backdating risk accepted.**  DQ32 deems historical `issuedAt` backdating minor; no
  trusted timestamp is added.  Document the limitation and ensure tests reflect the
  accepted behavior rather than inventing a freshness requirement.
- **CRL semantics and availability.**  Status endpoint is unsigned HTTPS XML; cache
  concrete statuses in `LruMap` (~128 entries, by serial, no age-out; `Unknown` not
  cached); minimal response serial validation under the no-collision assumption;
  `Expired` may mean X.509 or CRL status; negative results (`Revoked`/`Bad serial`)
  suppress QSL generation only when an attestation is present.  Rate-limit/lookup
  architecture for node QSL generation must avoid blocking the protocol thread or
  unbounded outbound HTTPS.
- **Private key at rest.**  DQ35 stores the imported LoTW private key unencrypted at
  0600 with no passphrase; attacker with filesystem access can sign attestations.
  Document the tradeoff; enforce owner-only permissions; source encrypted keys are
  decrypted only during import and never logged.
- **Attestation privacy and payload size.**  Attestation must stay encrypted; never
  log/plaintext-store it or expose root certs inside it; leaf/CA PEMs can be large, so
  bound payload sizes and update M6 payload validation/limits carefully.
- **Adapted TQSL/LoTW validation data source.**  The TQSL config file may be an
  online operation or cached offline; the mechanism is TBD.  Keep versions/hashes
  deterministic across peers so satellite/award validation cannot split match hashes;
  offline log processing is only validation and `--dry-run`.
- **XML/gzip/HTTP attack surface.**  Use bounded zlib expansion/ratio and the bounded
  expat wrapper (rejecting DTD/entity declarations, external entities, non-UTF-8
  encodings and depth/size overruns), TLS verification mandatory, no SSRF via
  redirects/Location, worker thread separation, size limits.  expat and zlib are in the
  Linux, macOS and Windows builds/CI.
- **ADIF diversity and scale.**  Corpus covers many producers but cannot cover every
  extension; strict diagnostics/error reports and whole-file first-pass validation catch
  bad records.  Bounded parsing prevents large-log memory blowups.  Records are sent
  incrementally only after whole-file validation passes.
- **NAT/router variability and TURN TBD.**  DQ41/DQ42 unresolved; DQ43 defaults to
  replacing the advertised IP/port list, overridable by `advertiseAddr`.  Bounded
  timeouts and fallback order prevent startup stalls.  Validate public external
  addresses, restrict UPnP targets, limit mapping to listening port, finite lease,
  clean deletion on shutdown.  TURN adds credentials/privacy/deployment concerns; no
  default relay and secrets never logged.
- **Scope creep into M8/M9/M10/M11.**  M7 records attestation evidence and trust advisory;
  does not build web-of-trust/demotion/re-signing, award computation, full M10 workflow,
  packaging or full IRC TLS.  Keep those seams explicit in decisions and tests.
- **Early-access release.**  Default remains `test`, docs cover limitations and
  troubleshooting, manual smoke path works without external accounts (mock/fixtures for
  tests), and Linux/macOS/Windows builds stay green.

Completion checklist:

- [ ] DQ29-DQ43 decisions and clarifications recorded in `docs/m7-decisions.md`
      (remaining TBDs tracked in section 12) and reflected in `protocol.md`, config,
      operator docs and tests.
- [ ] Bounded HTTPS GET client with verified TLS, CA-source policy, timeouts, caps and
      injectable transport; used by LoTW status helper (future config refresh seam).
- [ ] Bounded gzip (zlib) and bounded expat XML wrapper with cross-platform dependencies
      wired into builds and CI.
- [ ] LoTW profile/chain/status/import tasks #128, #130-#138 complete with DQ30/DQ31
      policy, old-root/legacy rejection, DQ35 keystore (filename convention,
      unencrypted 0600) and tests.
- [ ] DQVN attestation (#136) embedded in encrypted QSO payload (DQ29, no fingerprint,
      intermediate chain only, canonical JSON/domain prefix/SHA-256) and verified at
      QSL time (DQ30-DQ32); no plaintext attestation message/store.
- [ ] `trust_report` advisory implemented (both sides when either non-default, default
      unverified omitted; no timestamp); clients store differing advisories; M6
      ids/signatures preserved; negative CRL with attestation produces no QSL.
- [ ] Client LoTW keystore and `lotw-import` (#135) plus automatic attestation
      attachment/revision flow complete with no secret leaks.
- [ ] ADIF parser, adapted TQSL/LoTW config data (satellites/awards, online vs cached
      offline mechanism TBD, unknown-SAT override), curated multi-source corpus with
      manifest/tests, and
      DQ38 batch command (whole-file validation first, incremental send, local-copy
      dedupe, force-transmit, dry-run, auto-new-revision default off, reply-wait)
      complete.
- [ ] DQ41/DQ42 decisions recorded; NAT/TURN implementation, DQ43 default-replace
      advertised list (add/replace configurable, advertiseAddr override) and
      cleanup/mock tests complete as scoped.
- [ ] Default network verified `test`; early-access README/operator docs complete.
- [ ] Clean build, full test run, and macOS/Windows CI portability verified.
