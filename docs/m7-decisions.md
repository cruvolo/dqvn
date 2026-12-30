# M7 Design Questions, and answers/decisions

## 6.2 Attestation object (proposed, DQ29)

### DQ29: What is a DQVN LoTW attestation and what does it bind?

 - Attestation must be part of the ciphertext of the QSO submission payload.  It must not be plaintext because
   it ties the DQVN callsign to a signing key, which would reduce enumeration attack search space.
 - Upon match hash collision, the ciphertext will be decrypted in order to validate the match and construct a
   QSL object.  At that time, the attestation may be used to verify the dqvn callsign signing key belongs to
   the same owner as the lotw key.  The certificate's AROcallsign and `my_call` fields must match exactly.
   Resolved by DQ30: DXCC matches when present, QSO date within the QSO window, issuance
   validity at leaf notBefore.
 - Attestation object fields: LoTW leaf certificate, intermediate CA chain (no roots;
   roots are pinned) and issuedAt.  No DQVN callsign key fingerprint is needed in the
   attestation because it is inside the signed QSO submission payload and the leaf
   AROcallsign binds to my_call.
 - Canonical bytes are compact canonical JSON with a domain prefix, signed with SHA-256
   by the LoTW callsign private key (RSA PKCS#1 v1.5); optional fields that are null or
   empty string are dropped by canonicalization.  Chain includes intermediates but not
   roots.
 - If attestation changes (e.g. new lotw cert), a new submission revision is to be sent, just like if the
   awards JSON changed.
 - When an attested key is verified, the QSL record must be changed to add an advisory based on the trust
   level.  See DQ33.

## 6.3 Sufficient trust for a LoTW attestation (expanded questions, DQ30-DQ32)

### DQ30: What makes a LoTW key sufficiently trusted for an attestation?

 - cert chain to trusted (pinned) root is valid (but may be expired)
 - cert chain unexpired and valid *at the time of the issuance* of the leaf callsign cert
 - lack of cert supersession marker indicates this is the latest key
 - CRL doesn't mark the key as superseded
 - attestation issuedAt must be within the lotw leaf's validity window (not expired)
 - Then when verifying the QSO the attestation is associated with:
   - Cert `AROcallsign` matches QSO callsign (exactly; no prefix/suffix differences)
   - QSO `utc_date` be within the lotw leaf's QSO not before/after (OID .2/.3)
   - dxccEntity matches, if present
 - Clarifications: issuance means the leaf certificate `notBefore`; exact callsign
   matching strips whitespace and uppercases.  A supersession marker comes from the
   imported certificate's `supercededCertificate` extension (OID
   `1.3.6.1.4.1.12348.1.5`, value `<issuer>;<serial>`), and ARRL's CRL HTTPS endpoint
   also returns `Superseded`.

### DQ31: How are LoTW certificate status (CRL), cache and unknown results used?

 - CRL value handling varies:
   - `Unrevoked` - valid
   - `Superceded` - invalid for trust boost, but does not negate QSL generation
   - `Expired` - valid if `issuedAt` is before expiration
   - `Revoked` - invalid, generate no QSLs
   - `Bad serial` - invalid, generate no QSLs
   - No answer / `Unknown` / unable to check CRL: invalid for trust boost, but does not negate QSL generation
 - LruMap cache of CRL results, indexed by serial.  Smallish cache, perhaps 128 entries,
   no age-out.  Unknown results are not cached.  There are no serial collisions and
   serial response validation is minimal as long as the state can be extracted.
 - `Expired` can refer to either X.509 status or CRL status.
 - When an attestation is present and the CRL gives a negative result (`Revoked`/`Bad
   serial`), generate no QSLs.  Malformed or missing attestations are not of consequence
   (no trust, QSL generation unaffected).  If neither side has an attestation or any
   boosted trust level (M8), the default is `unverified` on both sides.
 - `Superceded` means any new attestations require a new key; existing attestations
   remain valid.  If a new QSL is computed for an old attestation that is now superseded,
   the QSOs validate and a QSL is generated, but no further trust is assigned.  The node
   signs the QSL record but not the attestation record.

### DQ32: What happens to an attestation on cert expiry, supersession, revocation, root or key rotation?

 - Attestation inside of ciphertext qso submission payload will stay there opaquely unless a new submission
   revision is received.
 - A new submission revision can have a new attestation for a superseded key (leaf key rotates)
 - If leaf certs expire, the attestation was still valid at the `issuedAt` time, and there is no change.
 - If CA or root certs expire, the leaf cert is still valid if issued at a timestamp when the upstream certs
   were still valid.
 - If leaf cert is superseded, then existing attestations on submissions are still valid.  But new submissions
   will require a new attestation from the new leaf certificate.  Those submissions can have a new `revision`
   number and replace the previous revisions.
 - If a new root certificate is issued, a new release of the software will be required with a newly pinned
   root certificate.
 - Historical backdating of `issuedAt` is a known risk and is deemed minor.
 - For an old superseded attestation on a new QSL, the QSO validates and a QSL is
   generated without trust boost; the node signs the QSL record but not the attestation
   record (see DQ31).

### DQ33: What trust levels are recognized and how are QSLs marked?

 - QSLs will be marked with a `"reason": "trust_report"` advisory.
 - Default trust level is `unverified`, and no advisory is needed in that situation.

```jsonc
    {
      "advisory": {
        "reason": "trust_report",            // non-default trust levels encountered
        "sides": [ "K1ABC", "W2DEF" ],       // must match qsl.call1/2
        "trust": [ "trusted", "unverified" ] // parallel to "sides" -- K1ABC is trusted, W2DEF is unverified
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

 - Per-side: `"trusted"` on each side that can be verified by lotw key.
   - level "unverified" on a side without a lotw key (which is the default level)
 - Ideally all nodes should generate the same trust level, but the client will have to accept varying
   advisories with varying trust levels and store them.
 - No timestamp in the advisory for now.  Emit the advisory whenever either side is
   non-default; always include both sides when there is a report.  How to handle changed
   trust conditions (for example a key's trust level is bumped up due to positively
   matched QSLs with trusted keys) is TBD.

### DQ34: How are attestations distributed, stored and deduplicated?

 - They are distributed and stored with the QSO submission in the encrypted payload.
 - There is no de-duplication, but there is submission `revision` which will allow the attestations and award
   data to be replaced if they change.
 - They are not distributed or stored in the clear because they tie a callsign to a key, which reduces
   enumeration attack search space.
 - If there is a new attestation for a callsign signing key, then the attestation causes a new `revision` of
   the submission, and is distributed inside the ciphertext of `qsoSubmission_v1` messages.
 - It is important that LoTW root certificates are not distributed inside the attestation to reduce payload
   size.
 - The client automatically includes the attestation whenever a valid LoTW key exists for the callsign; there
   should only be one valid key at a time.


### DQ35: Where does the client store imported LoTW keys and how are duplicates/rotation/passphrases handled?

 - Separate LoTW-only keystore files/directory.  Keep the CA certs, the user certs, and the private key.  No
   need to keep root certs.  Use PEM formats / `----- BEGIN CERTIFICATE -----` blocks.
     - private key (chmod 600): `$HOME/.config/dqvn/client/lotw/N2J.key`
     - callsign leaf certificate: `$HOME/.config/dqvn/client/lotw/N2J.cert`
     - intermediate CA certificate: `$HOME/.config/dqvn/client/lotw/N2J.ca_cert`
 - No passphrase for now.  If the LoTW keystore has the key encrypted, we will decrypt before storing it with
   the client.
 - Re-import verifies that the key has not changed and takes no action.
 - Import of a superseding key indicates that QSO submissions should be re-submitted with a new `revision`.
 - Expect that there will be multiple certs and multiple keys.
 - Filenames follow the existing callsign filename convention: non-alphanumeric callsign
   characters convert to underscore while preserving case, e.g. `K2CR/3` -> `K2CR_3`,
   with `.key`, `.cert` and `.ca_cert` suffixes.  An unencrypted private key at mode 0600
   is fine.
 - Superseding key detection: `supercededCertificate` (OID `1.3.6.1.4.1.12348.1.5`),
   or a certificate for the same callsign with a newer `notBefore` date.

### DQ36: Which ADIF fields map to DQVN QSO input and how are errors/versions handled?

 - CALL: their_call
 - BAND: tx band
 - FREQ: mapped to tx band if BAND not present; error out if they disagree
 - MODE: tx_mode
 - QSO_DATE/TIME_ON: UTC timestamp
 - BAND_RX/MODE_RX/FREQ_RX: rx fields if present and different; error if BAND_RX and FREQ_RX disagree
 - SAT_NAME/PROP_MODE: error if PROP_MODE:SAT without SAT_NAME - SAT_NAME to be verified against a list of
   known valid sats
 - local callsign selection in the client -- but error out if it conflicts with STATION_CALLSIGN
 - client-local QTH selection, where QTH is associated with awards records that can override the ADIF.
   Default if there is a conflict between the QTH associated values and the ADIF values is to fail validation.

 - Some fields are for outgoing awards (all optional):
   - MY_DXCC (numeric) -> `dxcc`
   - MY_COUNTRY (text) -> `country`
   - MY_GRIDSQUARE (4 or 6) -> `grid4` -> `grid6`
   - MY_STATE (2 letters) -> `state`
   - MY_CNTY ("NJ,BERGEN" example) -> `county`
   - MY_CQ_ZONE -> `cqz`
   - MY_ITU_ZONE -> `ituz`
   - MY_POTA_REF / MY_SIG & MY_SIG_INFO -> `pota`
   - MY_SOTA_REF -> `sota`
   - MY_IOTA, MY_IOTA_ISLAND -> `iota`
   - MY_VUCC_GRIDS -> `grid4 []` (array of up to 4 grids)

 - The first pass of ADIF import is validation. If required fields are missing or conflicting, it should be
   reported to the user and the import should fail.

 - Attempted signing with a callsign that doesn't match claimed awards is a validation failure (e.g. callsign
   is "W1AW" but `MY_COUNTRY` is "North Korea" is invalid.  We will have to do this based on ITU prefixes.
   Plus consistency checks in award fields.  e.g. `MY_STATE` is "NJ" but `MY_GRIDSQUARE` is `CM89` which is in
   California.  That is a validation failure as well.  We can use the LoTW configuration at
   `https://lotw.arrl.org/lotw/config.tq6` for most of this.  We may want to adapt it specifically to DQVN and
   host it ourselves so that it is under our control.  But, is it a single point of failure?  Need another way
   to sign and distribute to the network?
 - Validation data uses adapted TQSL/LoTW configuration; the config file might be an
   online operation or cached offline, mechanism TBD.  No offline log processing other
   than validation and `--dry-run`.  The DQVN client keeps a local copy of QSO details
   to prevent duplicates.  Signing is as usual for QSO submissions, with the attestation
   in the ciphertext payload.
 - Unknown `SAT_NAME` fails validation by default, but can be overridden.

## DQ37: How are satellite names canonicalized and updated network-wide?

 - Use adapted LoTW config (see end of DQ36).  The TQSL config data source/caching
   mechanism is TBD (may be online or cached offline).

## DQ38: How does batch/ADIF submission work on the client?

 - Peer discovery, node connection established
 - ADIF input file
 - Explicit my-call selection
 - Verify the ADIF validity before hashing
 - First transmit `callsignSigningKey_v1`
 - Populate QsoRecordStore, produce `qsoSubmission_v1` records and broadcast to the network
   - Deduplicate (before hashing), but have a --force-transmit option to override
   - Do this incrementally.  Do not wait for the whole file to be processed before sending.
 - Listen for ACKs, errors, QSLs returning
 - Dry-run option
 - Auto-new-revision option; defaults off for now, can be changed in M10
 - Option for time to wait for replies after completion
 - Whole file validation first, then send incrementally
 - `--force-transmit` does not change revision semantics

## DQ39: Which HTTPS GET client and TLS policy?

 - Boost.Beast + Asio SSL + OpenSSL
 - Must try to keep it simple, correct, and not subject to tampering or attack.

## DQ40: Which XML/gzip dependencies?

 - zlib
 - expat, used through a small bounded strict parser wrapper (reject DTD/entity
   declarations and external entities, require strict UTF-8 input, enforce input-size and
   nesting-depth limits).  Decided 2026-12-30; replaces the earlier open XML question.

## DQ41: Which NAT mapping protocols and lifecycle?

 - Still TBD.

## DQ42: How are TURN relays scoped and used?

 - Still TBD.

## DQ43: How does NAT/relay interact with discovery and advertised addresses?

 - NAT/relay to *add to* or *replace* the advertised address list.  Configurable; default replace.
 - Still able to be overriden by config `advertiseAddr` field.

