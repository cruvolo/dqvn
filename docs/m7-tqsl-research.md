# M7 feasibility research: ARRL TrustedQSL (tqsl)

Research date: 2026-12-28; updated 2026-12-29 with a snapshot of an active install's
`$HOME/.tqsl/certs/`.  tqsl source checked: `$HOME/tqsl`, master at commit `c0f57d10`
(version 2.8.8).  Reference proposal sections: "Part 4" (crypto) and "Milestone 7" (LoTW
integration).

## Summary

- tqsl keeps its PKI material in a per-user working directory: `$HOME/.tqsl` on Unix and macOS,
  `%APPDATA%\TrustedQSL` on Windows, overridable with `TQSLDIR`; server builds use
  `/var/lotw/tqsl` (`$HOME/tqsl/src/tqsllib.cpp:367-435`).  Keys are under `keys/`; certificate
  chains are stored locally as three PEM bundles under `certs/`: `root`, `authorities`, `user`.
- A callsign private key is RSA (LoTW generates 1024-bit keys) and is stored as PEM in a small
  ADIF-like key file.  Passphrase protection is optional and off by default
  (`DEFAULT_CERTPWD false`); when enabled tqsl calls
  `PEM_write_bio_PrivateKey(..., EVP_des_ede3_cbc(), password)` (`openssl_cert.cpp:782-791`).
  That asks for 3DES-CBC, but the exact on-disk encoding depends on the OpenSSL version: with
  OpenSSL 3.5.9 (this environment) it produced PKCS#8 EncryptedPrivateKeyInfo using
  PBES2 / PBKDF2-HMAC-SHA256 / 2048 iterations / 16-byte random salt / DES-EDE3-CBC; older
  OpenSSL releases emit the legacy `RSA PRIVATE KEY` PEM form with `DEK-Info: DES-EDE3-CBC`
  and EVP_BytesToKey(MD5, no salt, 1 iteration).  DQVN must accept both if it imports tqsl keys.
- The corresponding `$HOME/.tqsl/keys/` snapshot (2026-12-29) contains `N2J` (one record) and
  `K2CR_3` (two records appended for two certificate requests).  Key files are concatenated
  ADIF-like records (`<NAME:len>VALUE\n\n`, `<eor>` terminates a record); in this snapshot all
  keys are unencrypted PKCS#8 `-----BEGIN PRIVATE KEY-----` PEM, each private key derives a
  public key matching its `PUBLIC_KEY` SPKI, and that SPKI matches a leaf in `certs/user`
  except the second `K2CR_3` record, which is a new key request whose `.tq6` signing
  certificate has not been received yet (an expected pending state; the key is untrusted
  until the certificate arrives).  The matching leaves verify by signature through their
  Production CAs to the corresponding in-tree pinned 2015 or 2023 roots.  ARRL CRL queries
  report serial `612185` (`N2J`) as `Expired` and serial `777660` (`K2CR/3`) as `Superceded`.
  tqsl creates key files without `chmod`, so file permissions follow
  the process umask (the snapshot files are mode 0644 despite the 0700 directory).  Parsing
  details and per-record verification results are in Section 1, "Key file format".
- `.p12` export is separately passphrase-protected.  Default export asks OpenSSL for
  AES-256-CBC PBES2 with 2048 iterations and an OpenSSL-selected PRF/MAC digest (HMAC-SHA256 and
  MAC SHA-256 on OpenSSL 3.5.9); the certificate bag uses a fixed salt `"lamesalt"` while the
  key bag uses a random salt.  A "weak crypto" option for Apple Keychain uses
  pbeWithSHA1And40BitRC2-CBC (certificates), pbeWithSHA1And3-KeyTripleDES-CBC (key), and SHA-1 MAC.
- The full chain is stored locally and can be verified offline: roots and intermediates are in
  `certs/root` and `certs/authorities`, the leaf is in `certs/user`.  `.tq6` files also carry
  root, CA, and user certificates; `.p12` exports carry the verified chain.  tqsl contacts LoTW
  only for downloads and for certificate status ("CRL") lookups, cached in `cert_status.xml`.
- tqsl does not hard-pin a single LoTW root: it stores `certs/root` and `certs/authorities`
  as accumulating PEM bundles.  A snapshot of an active install's `$HOME/.tqsl/certs/`
  (copied 2026-12-29) contains 5 roots and 8 Production CAs spanning 2003-2023, not 2 roots
  and 2 CAs (Section 4).  As of 2026-12-29, only the 2023 root (serial `B6DC0911164D9C51`,
  valid 2023-06-28 to 2033-06-25) and its Production CA (serial `0A`, valid 2023-06-29 to
  2027-06-29) are unexpired; all earlier roots and CAs are expired.  The tqsl repository
  itself embeds only the old 2015 root and 2019 Production CA serial
  `577D40A73374699002690B7B146076E8CBB9B789` as fallback (`location.cpp:316,354,4281-4282`).
- The same snapshot's `certs/user` contains two RSA-1024 leaf certificates: `N2J` (a club call,
  expired 2024-08-31, issued by the 2019 Production CA `...789` under the 2015 root) and
  `K2CR/3` (portable call, valid to 2027-01-21, issued by Production CA `0A` under the 2023 root).
  Both chains verify offline against the pinned 2015/2023 roots at an appropriate validation time
  (Section 4).  These leaves expose two policy traps: a certificate's LoTW QSO date range can
  start before the leaf, CA, and root are valid, and a leaf's notAfter can outlive its issuing
  CA's notAfter.  Both are addressed in the validation policy in Section 6.
- tqsl's trust model is permissive and not suitable to copy as-is: any self-signed root in a
  `.tq6` or `.p12` is accepted into `certs/root`, root/CA expiry is ignored during chain
  verification, and the default does not prompt before accepting a new root.  DQVN pins only
  roots from 2015 onward (the 2015 and 2023 roots); Production CAs are not pinned and travel
  with callsign keys for chain validation.  Roots older than 2015 (2003, 2009, 2010), legacy
  MD5/SHA-1 certificate-chain signatures, and other features required only by old certs are
  explicitly out of scope (Section 4).
- A tqsl signing key is an RSA callsign certificate whose public key is also the signing key.
  LoTW QSO signatures are RSASSA-PKCS1-v1_5 with SHA-1 (`EVP_sha1()`, `openssl_cert.cpp:2215`).
  DQVN's existing `dqvn::crypto::RsaKeyPair` can be reused for the RSA operation and already
  loads 1024-bit keys, but it currently hardcodes SHA-256 for sign/verify and has no passphrase
  loader.  Certificate/X.509 parsing, pinned chain verification, LoTW custom extension parsing,
  and (for client key import) PKCS#12/encrypted-PEM support need to be added.

## 1. Where tqsl stores keys, certificates, and other crypto material

### Working directory

`tqsl_init()` chooses `tQSL_BaseDir` in `src/tqsllib.cpp:367-435`:

| Platform | Directory | Notes |
| --- | --- | --- |
| Unix, macOS | `$HOME/.tqsl` | Also used on macOS; if `HOME` is unset, relative `.tqsl`. |
| Windows | `%APPDATA%\TrustedQSL` | `SHGetFolderPathW(CSIDL_APPDATA)` + `\TrustedQSL`. |
| LOTW server build | `/var/lotw/tqsl` | `#ifdef LOTW_SERVER`. |
| Any | `$TQSLDIR` | Environment override wins on all platforms. |

The directory is created with mode 0700 (`pmkdir(path, 0700)`, `tqsllib.cpp:395`); subdirectories
are also created 0700.  tqsl's help documents the same paths as
`%AppData%\TrustedQSL` (Windows) or `$HOME/.tqsl` (UNIX, OSX)
(`apps/help/tqslapp/cab-modes.htm:22`).

`tQSL_RsrcDir` is a separate read-only resource directory (build-time `CONFDIR`, macOS bundle
resources, Windows registry `HKLM\Software\TrustedQSL\InstallPath`, with AppImage fallback);
it holds `config.xml`, `vuccgrids.dat`, `cab_modes.dat`, and `languages.dat`, not keys or
certificates (`tqsllib.cpp:205-283, 441-445`).

### Files under the working directory

| Path | Contents | Source |
| --- | --- | --- |
| `keys/<call>` | Keys: public/private PEM, callsign, CRQ metadata | `openssl_cert.cpp:4389-4416, 4798-4850` |
| `keys/<call>` details | Non-alnum call chars -> `_`; `DELETED` marks removed | `openssl_cert.cpp:4371,736-820` |
| `certs/root` | Trusted root certificates, concatenated PEM | `openssl_cert.cpp:4344-4360`, stored at 4625-4715 |
| `certs/authorities` | Intermediate CA certificates, concatenated PEM | `openssl_cert.cpp:4477-4505`, 4625-4715 |
| `certs/user` | Callsign (leaf) certificates, concatenated PEM | `openssl_cert.cpp:4487-4560`, 4344-4360 |
| `certs/user.*` | Temporary/backup variants of `certs/user` | `openssl_cert.cpp:3478,4900` |
| `certtrash/<callsign>` | Deleted certificate backups | `openssl_cert.cpp:4420-4440` |
| `cert_status.xml` | Cached LoTW certificate status ("CRL") replies | `openssl_cert.cpp:5539-5580` |
| `station_data*` | Station locations (used in signed QSO data) | `location.cpp:2858-2872` |
| `tqslconfig.tbk` | gzip XML backup of certificates and private keys | `apps/tqsl.cpp:5380-5525` |
| `uploaded.db`, `dberr.log` | SQLite duplicate-upload tracking | `tqslconvert.cpp:751-790` |
| `config.xml` etc. | Local copies of resources/config | `location.cpp:466-470`, `cabrillo.cpp:426-430` |

The key file's `PRIVATE_KEY` value is a PEM private key block, either unencrypted or encrypted
with the passphrase (see Section 2).  `PUBLIC_KEY` is a PEM SubjectPublicKeyInfo block.
`tqsl_getKeyEncoded()` returns the matching key record as base64-encoded ADIF text for backup
files (`openssl_cert.cpp:1480-1585`).

### Key file format (observed 2026-12-29)

The snapshot's `$HOME/.tqsl/keys/` contains `keys/N2J` (one record) and `keys/K2CR_3` (two
records, appended as separate certificate requests).  `K2CR/3` maps to `K2CR_3` by
`tqsl_clean_call()` (`openssl_cert.cpp:4371-4385`): each non-alphanumeric character becomes
`_` while case is preserved.  A key file is a concatenation of records; tqsl opens it with
`fopen(path, "a")` and appends one record per certificate request
(`openssl_cert.cpp:730-810`).  The `keys/` directory is created 0700
(`openssl_cert.cpp:4389-4416`), but tqsl does not `chmod` the key file itself, so its mode
follows the process umask.  The snapshot's key files are mode 0644 (world-readable); DQVN
importers must not assume key files are private on disk and must never log their contents.

Records use tqsl's ADIF-like syntax, parsed by `tqsl_read_key()` via `tqsl_getADIFField()`
(`openssl_cert.cpp:4798-4850`, `src/adif.cpp`).  Each field is written as
`<NAME:len>VALUE\n\n` (`tqsl_write_adif_field()`, `openssl_cert.cpp:4257-4286`) and a record
ends with `<eor>\n\n`.  The value is exactly `len` bytes and can contain newlines: PEM fields
include the trailing newline emitted by `PEM_write_bio_*()`, for example
`<PRIVATE_KEY:916>-----BEGIN PRIVATE KEY-----` and
`<PUBLIC_KEY:272>-----BEGIN PUBLIC KEY-----`.  The blank lines between fields are only
conventional; the parser scans for the next `<` outside a value and ignores other whitespace.
An empty value can be written `<NAME:0>` (observed on `TQSL_CRQ_ADDRESS2:0`) or `<NAME>` when
the value pointer is NULL.  Field names are matched case-insensitively and uppercased; unknown
fields yield `NO_NAME_MATCH` and are skipped until `eor`.  tqsl's bounds are 63 characters for
a field name, 9 digits for the length, 2000 bytes for `PUBLIC_KEY`, `PRIVATE_KEY`, `CALLSIGN`,
and each `TQSL_CRQ_*` field recognized by `tqsl_read_key()`, and 200 bytes for `DELETED`
(`TQSL_ADIF_FIELD_NAME_LENGTH_MAX`, `src/adif.h:27`; `adif_fields[]` in `tqsl_read_key()`).
A truncated value, oversized field, or record without `eor` is a parse error.

Fields written by `tqsl_createCertRequest()` appear in this observed order:
`TQSL_CRQ_PROVIDER`, `TQSL_CRQ_PROVIDER_UNIT`, `TQSL_CRQ_EMAIL`, `TQSL_CRQ_ADDRESS1`,
`TQSL_CRQ_ADDRESS2`, `TQSL_CRQ_CITY`, `TQSL_CRQ_STATE`, `TQSL_CRQ_POSTAL`,
`TQSL_CRQ_COUNTRY`, `CALLSIGN`, `TQSL_CRQ_DXCC_ENTITY`, `TQSL_CRQ_QSO_NOT_BEFORE`, optional
`TQSL_CRQ_QSO_NOT_AFTER`, `PRIVATE_KEY`, `PUBLIC_KEY`, then `<eor>`.
`tqsl_getKeyEncoded()` writes the same data in a different order and may add `TQSL_CRQ_NAME`,
`TQSL_CRQ_REQUEST`, `TQSL_CRQ_SIGNATURE`, and related fields; importers must accept any field
order and ignore unknown fields.  `DELETED` with value `True` marks a retired key
(`tqsl_replace_key()`, `openssl_cert.cpp:4878-4935`); tqsl ignores deleted records on the
first match pass and only falls back to them if no live key matches
(`tqsl_find_matching_key()`, `openssl_cert.cpp:5100-5240`).

In the 2026-12-29 snapshot all three records have an unencrypted PKCS#8
`-----BEGIN PRIVATE KEY-----` value (916 bytes including the final newline, no `Proc-Type`,
`DEK-Info`, or `ENCRYPTED` header) and a 1024-bit RSA `-----BEGIN PUBLIC KEY-----` SPKI value
(272 bytes including the final newline).  Loading each `PRIVATE_KEY` without a password
succeeded as an RSA-1024 key, and each derived public key's SPKI SHA-256 equals its record's
`PUBLIC_KEY` field.  Matching against `certs/user` and pinned roots:
- `keys/N2J`, one record: `CALLSIGN` = `N2J`, `TQSL_CRQ_DXCC_ENTITY` = 291,
  `TQSL_CRQ_QSO_NOT_BEFORE` = 2021-09-17, `TQSL_CRQ_QSO_NOT_AFTER` = 2021-09-20.  Its
  private-key-derived SPKI SHA-256 `e884028f...` matches `PUBLIC_KEY` and leaf serial `095759`
  (`AROcallsign=N2J`, `.2`/`.3` = 2021-09-17/2021-09-20, `.4` = 291); leaf signature verifies
  by CA `...789`, CA signature verifies by root `83FF0D4BEDE0CB43`, and that root is
  byte-identical to the in-tree pinned 2015 root, all time-valid at 2021-09-18 (all three
  certificates are expired now).
- `keys/K2CR_3`, record 1: `CALLSIGN` = `K2CR/3`, DXCC 291, `QSO_NOT_BEFORE` = 2023-01-20, no
  `QSO_NOT_AFTER`; private-key-derived SPKI SHA-256 `af8e15b6...` matches `PUBLIC_KEY` and leaf
  serial `0BDDBC` (`AROcallsign=K2CR/3`, `.2`/`.3` = 2023-01-20/2027-01-19, `.4` = 291); leaf
  signature verifies by CA `0A`, CA signature verifies by root `B6DC0911164D9C51`, and that
  root is byte-identical to the in-tree pinned 2023 root, all time-valid at 2026-12-29 (chain
  validation fails at the QSO date 2023-02-01 as not yet valid, and fails with the 2015 root
  as an unpinned issuer).
- `keys/K2CR_3`, record 2: identical CRQ metadata but a new private key (RSA-1024,
  unencrypted PKCS#8) whose derived SPKI SHA-256 `ad21b458...` matches its `PUBLIC_KEY` field
  but no certificate in `certs/user`, `certs/authorities`, or `certs/root`.  This is a new key
  request for which the `.tq6` signing certificate has not been received yet.  It is an
  expected pending condition: the key record is valid and waiting for its certificate, and the
  key is untrusted (cannot produce a trusted chain/attestation) until the `.tq6` arrives and a
  matching leaf is installed.  Importers must match records to leaves by public key, report
  pending key requests distinctly from invalid/mismatched records, and not key off filename or
  `CALLSIGN`.

The `TQSL_CRQ_*` metadata comes from the certificate request, not the issued certificate, so
it is supplementary.  `K2CR_3` omits `TQSL_CRQ_QSO_NOT_AFTER` while the leaf's `.3` is
2027-01-19; `N2J` matches all three values.  DQVN must take the authoritative QSO window and
DXCC from the leaf certificate profile (Section 6), using the key file metadata only as a
cross-check.

Key/certificate X.509 validity dates (`notBefore`/`notAfter`) govern when the key is valid for
signing events (such as creating an attestation); they are not QSO dates and must not be
construed as such.  A key being valid on a date says nothing about whether a QSO on that date
is eligible, and the QSO window extensions do not establish when the key may sign.  The two
timelines are separate (Section 6).

### External files and OS variation

- tqsl's wxWidgets preferences (`wxConfig("tqslapp")`, `apps/tqsl.cpp:6060`, `apps/tqslsign.cpp:395`)
  are stored by wxWidgets in the platform-native preferences store.  They contain settings
  (such as `CertPwd`, `P12OldCrypto`, window layout) but not private keys or certificates.
- User-selected files:
  - `.tq5`: certificate request written by tqsl.  Contains the CSR and metadata; the private
    key stays local in `keys/`.
  - `.tq6`: LoTW certificate response, XML (`<tqsldata><tqslcerts>`) containing PEM root, CA,
    and user certs (`location.cpp:4270-4340`).  Also used for configuration updates.
  - `.p12`: PKCS#12 container exported by the user; contains the private key and the verified
    certificate chain (root, CA, user) plus tqsl bag attributes (`openssl_cert.cpp:2425-2750`).
  - `.tbk`: configuration backup; gzip XML containing certs and private keys
    (`apps/tqsl.cpp:5380-5525`; restore code accepts `.tbk` through the same import path).

The layout is the same on Unix and macOS; only Windows changes the base path to `%APPDATA%`.
The resource directory varies more, but it contains no key material.

## 2. Password protection and encryption

### Local callsign private key

Passphrase protection exists but is optional.  The GUI preference is
"Enable passphrases for Callsign Certificates", `CertPwd`, default `false`
(`apps/tqsl_prefs.h:64`; read in `apps/crqwiz.cpp:242`, `apps/loadcertwiz.cpp:254,367`).
When disabled (the default), the certificate request wizard does not ask for a passphrase and
the key is written unencrypted.  When enabled, the wizard asks for a passphrase and passes it to
`tqsl_createCertRequest()`; a blank passphrase leaves the key unencrypted.

Writing the key (`openssl_cert.cpp:780-800`; also on PKCS#12 import at 3070-3090):

```c
if ((cipher = EVP_des_ede3_cbc()) == NULL) { ... }
len = strlen(password);
PEM_write_bio_PrivateKey(bio, key, cipher, password, len, NULL, NULL);
```

So the requested symmetric cipher is DES-EDE3-CBC (3-key triple-DES CBC).  The code does not
specify a KDF; `PEM_write_bio_PrivateKey` selects the container encoding and KDF according to
the linked OpenSSL version.  I reproduced the exact call with the installed OpenSSL 3.5.9:

- Output was `-----BEGIN ENCRYPTED PRIVATE KEY-----` (PKCS#8 EncryptedPrivateKeyInfo).
- Algorithm: PBES2, KDF PBKDF2, PRF hmacWithSHA256, 2048 iterations, random 16-byte salt,
  cipher DES-EDE3-CBC.
- Reading it back with `PEM_read_bio_PrivateKey` and the password succeeded.

Older OpenSSL releases (1.x and older 3.x builds) emitted the traditional PEM encryption form
instead: `-----BEGIN RSA PRIVATE KEY-----` with `Proc-Type: 4,ENCRYPTED` and
`DEK-Info: DES-EDE3-CBC,<8-byte IV>`.  That legacy form uses OpenSSL's EVP_BytesToKey with MD5,
no salt, and 1 iteration to derive the 24-byte key and 8-byte IV.  Both forms are read by
tqsl's `PEM_read_bio_PrivateKey` (`openssl_cert.cpp:5036-5050`).  tqsl loads OpenSSL 3's
`legacy` provider in `tqsl_init()` (`tqsllib.cpp:335-348`) because 3DES and related legacy
algorithms may not be in the default provider.

`tqsl_getCertificatePrivateKeyType()` distinguishes `TQSL_PK_TYPE_ENC` from
`TQSL_PK_TYPE_UNENC` by trying to unlock with an empty passphrase (`openssl_cert.cpp:2093-2112`).
The passphrase is required whenever the key is unlocked for signing or export; it is not needed
to copy the encoded key into a `.tbk` backup.

### PKCS#12 container (`.p12`)

`tqsl_exportPKCS12File()` uses a separate "certificate container passphrase" (can be blank),
distinct from the callsign key passphrase; the user can enter it in the Export dialog
(`apps/tqsl.cpp:7590-7675`).  `tqsl_exportPKCS12()` sets:

- Default mode: `cert_pbe = NID_aes_256_cbc`, `key_pbe = NID_aes_256_cbc`, `md = 0` (NULL),
  `PKCS12_DEFAULT_ITER` (2048).
  - Certificate bags: `PKCS12_pack_p7encdata(..., p12salt, 8, 2048, bags)` with fixed salt
    `"lamesalt"` (`openssl_cert.cpp:2634-2635`).
  - Key bag: `PKCS12_SAFEBAG_create_pkcs8_encrypt(NID_aes_256_cbc, pass, -1, NULL, 0, 2048, p8)`
    (`openssl_cert.cpp:2648-2653`), random salt supplied by OpenSSL.
  - MAC: `PKCS12_set_mac(..., 2048, NULL)` (`openssl_cert.cpp:2699`), digest chosen by OpenSSL.
  - On OpenSSL 3.5.9 the default export is PBES2 / PBKDF2-HMAC-SHA256 / 2048 iterations /
    AES-256-CBC for both encrypted bags, with MAC SHA-256 over 2048 iterations.  Because tqsl
    passes `md = NULL` and a cipher NID, the PRF and MAC digest are OpenSSL defaults and can
    differ on older OpenSSL versions (historically SHA-1).  Importers should accept the
    PBES2/PBKDF2 forms OpenSSL supports rather than hardcode the PRF.
- Weak crypto mode (`P12OldCrypto` preference / `tqsl_exportPKCS12FileWeakCrypto`, intended for
  Apple Keychain compatibility; `openssl_cert.cpp:2463-2470`, `apps/ChangeLog.txt:83,97`):
  - Certificates: `NID_pbe_WithSHA1And40BitRC2_CBC` (pbeWithSHA1And40BitRC2-CBC).
  - Key: `NID_pbe_WithSHA1And3_Key_TripleDES_CBC` (pbeWithSHA1And3-KeyTripleDES-CBC).
  - MAC digest: SHA-1.
  - Iterations: 2048.

`tqsl_importPKCS12()` verifies the PKCS#12 MAC with `PKCS12_verify_mac()`, decrypts the
shrouded key bag with `PKCS12_decrypt_skey()`, then re-writes the private key into the local key
store using `EVP_des_ede3_cbc()` and the local passphrase policy (`openssl_cert.cpp:2815-3185`).
The `.p12` password and the local key passphrase are independent.

## 3. Is the full certificate chain stored locally?

Yes.  tqsl stores the chain in three local PEM files under `<BaseDir>/certs/`:

- `certs/root`: trusted roots (`tqsl_handle_root_cert`, `openssl_cert.cpp:4450-4462`).
- `certs/authorities`: intermediate CAs (`tqsl_handle_ca_cert`, 4475-4505).
- `certs/user`: callsign leaf certificates (`tqsl_handle_user_cert`, 4508-4560).

All three are loaded from disk with `tqsl_ssl_load_certs_from_file()` and verified locally by
`tqsl_ssl_verify_cert()` (`openssl_cert.cpp:3945-4085`).  No web retrieval is required to verify
a chain once those files exist.  `.tq6` responses contain root, CA, and user certs, and `.p12`
export verifies the chain and writes every certificate in the chain into the PKCS#12 file
(`openssl_cert.cpp:2560-2620`).

Network access is needed only for other operations: downloading `.tq6` files from LoTW,
downloading configuration/update data, uploading signed logs, and checking certificate status
("CRL") at `https://lotw.arrl.org/lotw/crl?serial=<serial>` (`apps/tqsl_prefs.h:80`,
`apps/tqsl.cpp:3930-3985`).  Status results are cached in `cert_status.xml`; tqsl also marks
certificates superseded locally via the `supercededCertificate` extension in newer user certs
(`openssl_cert.cpp:991-1065`).

### External endpoints and retrieved data

tqsl's default LoTW endpoints are defined in `apps/tqsl_prefs.h:69-83` and can be overridden in
the Online preferences.  The external data sources and URLs are:

- Certificate status ("CRL"): `https://lotw.arrl.org/lotw/crl?serial=<serial>`
  (`DEFAULT_CERT_CHECK_URL`, `apps/tqsl_prefs.h:80`).  `tqsl_checkCertStatus()`
  (`apps/tqsl.cpp:3930-3985`) fetches it over HTTPS and extracts `<Status>...</Status>` using
  `DEFAULT_CERT_CHECK_RE` (`apps/tqsl_prefs.h:81`).  A live query for serial `1` on 2026-12-28
  returned `<LoTW_CRL><Serial>1</Serial><Status>Revoked</Status></LoTW_CRL>`; recognized status
  strings are `Bad serial`, `Superceded`, `Expired`, and `Unrevoked`
  (`openssl_cert.cpp:5613-5635`).  Results are cached in `cert_status.xml`
  (`openssl_cert.cpp:5539-5580`).  This is not a signed X.509 CRL, only an HTTPS page whose
  transport authenticity depends on TLS.  TLS peer verification is controlled by `VerifyCA`
  (`apps/tqsl_prefs.h:74`); on `CURLE_PEER_FAILED_VERIFICATION`, tqsl sets `verifyCA` to false
  for subsequent requests (`apps/tqsl.cpp:3975-3977`).
  The status endpoint is for callsign certificates only, not roots or CAs:
  `tqsl_getCertificateStatus()`/`tqsl_setCertificateStatus()` are documented for callsign
  certificates (`src/tqsllib.h:678-698`), and tqsl queries status only for user certs
  (`tqsl_handle_user_cert` sets `tQSL_ImportSerial` at `openssl_cert.cpp:4506-4511`; user-cert
  import cleanup and station/expiry checks at `apps/tqsl.cpp:3407,4105,7162-7165`).  Root and
  CA handlers never set `tQSL_ImportSerial` or invoke status lookup.  Live queries on
  2026-12-29 found no root/CA entries: the 64-bit root serials returned empty bodies, root
  serial `0` returned `Bad serial`, and the 48-digit CA serial `...788` returned `Bad serial`.
  Small CA serials `3`, `6`, `7`, `8`, `9`, `10` returned `Expired`/`Superceded`/`Revoked`,
  but the endpoint is keyed by serial alone with no issuer or certificate-type field, and
  serial `10` (CA `0A`, current and valid to 2027-06-29) returns `Superceded`; those hits are
  callsign-cert serials colliding in a serial-only namespace, not CA status.  The DQVN
  LoTW certificate status/CRL helper task is gh #134.
- Callsign certificate downloads: `https://lotw.arrl.org/lotwuser/certs.tq6` (referenced in
  `src/tqsllib.cpp:559,565,571`), managed through the LoTW user page
  `https://lotw.arrl.org/lotwuser/default` (`DEFAULT_LOTW_LOGIN_URL`, `apps/tqsl_prefs.h:83`).
  Certificate requests are uploaded via `https://lotw.arrl.org/lotwuser/upload`
  (`apps/help/tqslapp/certreq.htm:109`).  `.tq6` responses are also emailed by ARRL
  (`apps/help/tqslapp/certaccept.htm:12`).  The LoTW-issued `.tq6` XML is therefore the source
  of the root, CA, and callsign certificates when they are not already in the local store.
- Signed log upload: `https://lotw.arrl.org/lotw/upload` (`DEFAULT_UPL_URL`,
  `apps/tqsl_prefs.h:69`).
- Version and configuration updates: `https://lotw.arrl.org/lotw/tqslupdate`
  (`DEFAULT_UPD_URL`, `apps/tqsl_prefs.h:76`),
  `https://lotw.arrl.org/lotw/config_xml_version` (`apps/tqsl_prefs.h:77`), and
  `https://lotw.arrl.org/lotw/config.tq6` (`DEFAULT_CONFIG_FILE_URL`,
  `apps/tqsl_prefs.h:78`).
- LoTW PKI certificates: the tqsl repository contains only the old compiled-in 2015 root and
  2019 Production CA (`src/location.cpp:316,354`).  The copied active store contains all 5
  roots and 8 Production CAs inventoried in Section 4; certificates arrive via LoTW-issued
  `.tq6`/`.p12` files (see above) and accumulate locally in `certs/root` and
  `certs/authorities`.
- The HTTPS connections above authenticate the LoTW web server with public WebPKI roots
  (for example the GoDaddy root in tqsl's `ca-bundle.crt`; `apps/ChangeLog.txt:97`), which are
  separate from the LoTW callsign PKI root and certificates.

## 4. Root CA: single or rotated?

LoTW has rotated roots multiple times, and a tqsl install accumulates the history in
`certs/root` and `certs/authorities` rather than replacing it.  The copied snapshot of an
active install's `$HOME/.tqsl/certs/` (2026-12-29) contains 5 root certificates and 8
Production CA certificates.  Every root is self-signed (its AKI points to its own SKI and
serial; `openssl verify -no_check_time` succeeds for each), all share Subject DN
`CN=Logbook of the World Root CA` with `O=American Radio Relay League`, `OU=Logbook of the
World`, `CA:TRUE`, and all are RSA.

### Roots in `certs/root` (5)

Listed chronologically:

- serial `00`: 2003-09-19 to 2013-09-16, 1024-bit, MD5/RSA, SKI
  `8D:19:81:FB:53:CF:92:85:17:2D:D5:39:EC:E7:65:5D:1E:39:82:C9`; expired.
- serial `9DB7D4B48240C3F5`: 2009-09-25 to 2019-09-23, 1024-bit, SHA-1/RSA, SKI
  `30:AF:ED:4E:EE:59:FC:2F:27:50:B6:BC:C1:07:D6:0B:42:EA:55:F8`; expired.
- serial `E7B27BA978517C65`: 2010-09-15 to 2020-09-12, 1024-bit, SHA-1/RSA, SKI
  `AE:00:0C:A4:88:83:B9:90:F5:CD:38:CC:E8:54:68:F4:4B:54:A1:EC`; expired.
- serial `83FF0D4BEDE0CB43`: 2015-06-09 to 2025-06-06, 4096-bit, SHA-512/RSA, SKI
  `C7:FC:CA:C2:73:C5:AF:CB:5B:F5:3A:60:7D:9A:9C:1A:EF:C0:8D:93`; expired.  This is the
  `certs/root` fallback compiled into tqsl (`src/location.cpp:354`).
- serial `B6DC0911164D9C51`: 2023-06-28 to 2033-06-25, 4096-bit, SHA-512/RSA, SKI
  `4B:76:1F:EE:E4:40:5E:92:B8:26:A0:B9:1F:26:27:17:8B:B7:61:20`; valid on 2026-12-29.
  It is self-signed, not signed by the 2015 root.

### Production CAs in `certs/authorities` (8)

Each CA chains directly to the root named by its AKI keyid/serial; each was verified with
`openssl verify -no_check_time -CAfile <root> -untrusted <ca> <ca>`.  All share Subject DN
`CN=Logbook of the World Production CA`, `CA:TRUE`, and are RSA.

- Under root `00` (2003):
  - serial `03`: 2005-09-23 to 2009-09-23, 1024-bit, MD5/RSA; expired.
- Under root `E7B27BA978517C65` (2010):
  - serial `08`: 2011-09-09 to 2015-09-09, 1024-bit, SHA-1/RSA; expired.
  - serial `07`: 2012-09-04 to 2016-09-04, 1024-bit, SHA-1/RSA; expired.
  - serial `06`: 2015-06-08 to 2019-06-08, 3072-bit, SHA-256/RSA; expired.
- Under root `83FF0D4BEDE0CB43` (2015):
  - serial `09`: 2015-06-15 to 2019-06-15, 2048-bit, SHA-256/RSA; expired.
  - serial `577D40A73374699002690B7B146076E8CBB9B788`: 2019-06-19 03:06:49 to 2023-06-19,
    2048-bit, SHA-256/RSA, SKI `7D:68:53:01:A1:27:F4:05:F0:1F:4F:47:86:E6:23:07:8E:32:BF:C3`;
    expired.
  - serial `577D40A73374699002690B7B146076E8CBB9B789`: 2019-06-19 14:17:58 to 2023-06-19,
    2048-bit, SHA-256/RSA, SKI `A8:9F:6F:6A:80:B3:75:C2:3F:ED:E7:1C:FC:4F:33:70:A8:EC:2E:BF`;
    expired.  This is the `certs/authorities` fallback compiled into tqsl
    (`src/location.cpp:316`).
- Under root `B6DC0911164D9C51` (2023):
  - serial `0A`: 2023-06-29 to 2027-06-29, 2048-bit, SHA-256/RSA, SKI
    `B6:8E:C8:49:C4:0B:4A:DC:15:2B:FE:FF:CA:D2:54:94:06:2A:E8:BC`; valid on 2026-12-29.
- Root `9DB7D4B48240C3F5` (2009): no subordinate CA appears in this snapshot's authorities
  file.

### Callsign leaf certificates in `certs/user` (2)

The active install's `certs/user` snapshot (2026-12-29) contains two leaves.  Both are RSA-1024,
`sha256WithRSAEncryption`, `CA:FALSE`, `Key Usage: Digital Signature, Non Repudiation, Key
Encipherment`, carry `AROcallsign` (OID `1.3.6.1.4.1.12348.1.1`) plus CN and emailAddress in the
subject (CN is the holder or club name, not the callsign), DXCC `291` (United States), and have no
`supercededCertificate` extension.

| Field | Leaf 1 | Leaf 2 |
| --- | --- | --- |
| `AROcallsign` / CN | `N2J` / `West Bergen WPX Contest Club` | `K2CR/3` / `Chris Ruvolo` |
| Serial | `095759` (612185) | `0BDDBC` (777660) |
| Validity (UTC) | 2021-09-01 to 2024-08-31 | 2024-01-22 to 2027-01-21 |
| SKI | `6F:6D:ED:D1:...:D6:A0:5A:62` | `D9:12:2F:11:...:DF:DE:A0:EA` |
| QSO window (`.2`/`.3`) | 2021-09-17 to 2021-09-20 | 2023-01-20 to 2027-01-19 |
| Issuer CA | `577D...B789` (SKI `A8:9F:6F:6A:...`) | `0A` (SKI `B6:8E:C8:49:...`) |
| Root | `83FF0D4BEDE0CB43` (2015) | `B6DC0911164D9C51` (2023) |
| Chain verify | OK at 2021-09-18; expired now | OK now (2026-12-29) |

Verification performed with `openssl verify -CAfile <pinned root> -untrusted <matching CA>` (and
with the full `certs/authorities` bundle): both leaves reach their pinned root at a valid time;
using the wrong pinned root fails with `unable to get local issuer certificate`.  The in-tree
`lib/src/lotw/lotw_root_2015.pem` and `lotw_root_2023.pem` compare byte-for-byte (DER) with the
corresponding `certs/root` entries.

ARRL certificate status ("CRL") queries on 2026-12-29 used the decimal serials as tqsl's
`tqsl_getCertificateSerial()`/`tqsl_checkCertStatus()` does (`openssl_cert.cpp:1817-1825`,
`apps/tqsl.cpp:3930-3936`):

- `https://lotw.arrl.org/lotw/crl?serial=612185` (`N2J` leaf serial `095759` = 612185), HTTP
  200:
  ```xml
  <LoTW_CRL>
    <Serial>612185</Serial>
    <Status>Expired</Status>
  </LoTW_CRL>
  ```
- `https://lotw.arrl.org/lotw/crl?serial=777660` (`K2CR/3` leaf serial `0BDDBC` = 777660),
  HTTP 200:
  ```xml
  <LoTW_CRL>
    <Serial>777660</Serial>
    <Status>Superceded</Status>
  </LoTW_CRL>
  ```

`N2J` status `Expired` agrees with its X.509 expiry (2024-08-31).  `K2CR/3` is X.509-valid to
2027-01-21 but ARRL reports its certificate as `Superceded` (`TQSL_CERT_STATUS_SUP` in tqsl,
`openssl_cert.cpp:5613-5635`).  This is consistent with the new key request in `K2CR_3`
record 2 awaiting its `.tq6`: the replacement certificate is not present locally, the old leaf
must not be treated as current/trusted for new attestations, and record 2 has no certificate
serial until its `.tq6` arrives (so no CRL query applies to it yet).

Observations:

- As of 2026-12-29, only root `B6DC...` and CA `0A` are unexpired.  Historic QSOs still need
  validation at their signing time or in the explicit historical mode, not at the QSO date
  (Section 6); old roots/CAs remain in an active install, and tqsl's
  verification tolerates expiry (`openssl_cert.cpp:4323-4341`).  Keep the 2015 root pinned even
  though it expired 2025-06-06: leaves such as `N2J` were issued under it and still need
  historical verification.
- Validation-time trap (1): the LoTW QSO date range is independent of X.509 validity.  `K2CR/3`
  has `QSONotBeforeDate` 2023-01-20, which is before the leaf's notBefore (2024-01-22), the 2023
  root's notBefore (2023-06-28), and CA `0A`'s notBefore (2023-06-29).  `openssl verify -attime`
  at 2023-02-01 fails with "certificate is not yet valid" even though a 2023-02 QSO is inside the
  certificate's LoTW date range.  The QSO window is the callsign/license eligibility period and
  must not be used as the X.509 path validation time (Section 6).
- Validation-time trap (2): a leaf can outlive its issuer.  `N2J`'s notAfter is 2024-08-31, but
  its issuing CA `...789` expired 2023-06-19 (and the 2015 root expired 2025-06-06).  Path
  validation at e.g. 2023-07-01 must reject even though the leaf's own dates pass, so every
  certificate in the built path must be checked at the chosen validation time.  (`N2J`'s QSO
  window ends 2021-09-20, safely inside CA/root validity.)
- Callsign handling: `K2CR/3` shows that `AROcallsign` can contain a non-alphanumeric portable
  suffix.  tqsl maps each non-alphanumeric character to `_` for key filenames while preserving
  case, so the key filename would be `keys/K2CR_3` (`openssl_cert.cpp:4371-4385`).  tqsl's
  callsign comparisons are inconsistent: `find_matching_cert` uses `strcasecmp`
  (`tqslconvert.cpp:581`) while `tqsl_filter_cert_list` uses `strcmp`
  (`openssl_cert.cpp:3883`).  DQVN should define one canonical comparison (for example trim +
  uppercase then exact compare) and not assume callsigns are alphanumeric.
- Both leaves use `YYYY-MM-DD` extension date strings.  tqsl's `tqsl_initDate()` only bounds the
  day to 1..31 and accepts invalid calendar dates (`tqsllib.cpp:953-992`); DQVN should reject
  them.
- Two 2019 Production CAs exist with the same Subject DN and validity but different keys and
  serials (`...788` and `...789`, issued about 11 hours apart), both under the 2015 root.
  tqsl source embeds only `...789`.  Chain building and validation must handle both supplied
  intermediates and match by AKI/signature, not by subject/date/serial alone.
- CAs vary in key size: 1024-bit (`03`, `07`, `08`), 2048-bit (`09`, `...788`, `...789`,
  `0A`), and 3072-bit (`06`).  Roots vary: 1024-bit (2003/2009/2010) and 4096-bit
  (2015/2023).  Legacy chains use MD5/RSA (root `00`, CA `03`) and SHA-1/RSA (roots `9DB7...`
  and `E7B2...`, CAs `07` and `08`).  Those older roots/CAs and legacy certificate digests are
  out of DQVN scope (below); only current-format chains under the 2015/2023 roots are needed.
- The tqsl repository itself contains only the two fallback certs in `src/location.cpp:316,354`
  (commit `06714153`, "Install 'orphaned' root and CA cert", 2024-03-31); the complete
  inventory above comes from the copied active store.  The local files are accumulated PEM
  bundles (`tqsl_store_cert` appends; `tqsl_ssl_load_certs_from_BIO` loads a stack), so roots
  and CAs delivered in `.tq6`/`.p12` files are appended automatically.  The fallback pair is
  imported unconditionally at the start of `tqsl_importTQSLFile()` (`location.cpp:4281-4282`),
  with errors ignored as duplicate/expired.

DQVN scope decision (gh #125, #129):

- Pin only roots from 2015 onward: the 2015 root (serial `83FF0D4BEDE0CB43`) and the 2023 root
  (serial `B6DC0911164D9C51`).  Ignore and do not trust roots older than 2015 (2003 serial `00`,
  2009 serial `9DB7D4B48240C3F5`, 2010 serial `E7B27BA978517C65`); their keys and certificates
  are expired.
- Do not pin Production CA certificates.  Production CAs travel with the callsign keys and
  certificate chains (`.tq6`/`.p12`/`.tbk`/live tqsl store/attestation); the verifier validates
  the supplied CA against the pinned root and rejects chains not reaching a pinned root.
- Explicitly out of scope because they are needed only by old certs: pre-2015 roots and their
  CA chains, MD5/SHA-1 certificate-chain signatures, 1024-bit root/CA certificates, and the old
  3072-bit CA `06` under the 2010 root.  Current LoTW 1024-bit leaf RSA keys and SHA-1 QSO/CRQ
  data signatures remain in scope (#126, #128).
- In-tree `lib/src/lotw/` already carries the 2015 and 2023 root PEMs and needs no pinned CA
  certificates.  Trust updates stay explicit source/config changes; do not import roots from
  user submissions.

Security implication: `tqsl_handle_root_cert()` only verifies that the certificate is
self-signed, then stores it (`openssl_cert.cpp:4450-4462`).  `tqsl_importTQSLFile()` imports
any `<rootcert>`/`<cacert>` element from the XML, and `tqsl_importPKCS12()` classifies any
self-issued CA:TRUE cert as a root and imports it (`openssl_cert.cpp:2925-2955, 3160-3170`).
So tqsl's chain trust is effectively "whatever roots the imported file or the user supplied",
not a pinned ARRL root set.  By default `NotifyNewRoot` is false
(`apps/loadcertwiz.cpp:60-76`), so no confirmation is required for a new root.

For DQVN, pin the 2015 and 2023 LoTW roots in node code/configuration using authoritative
ARRL material, ignore pre-2015 roots, and accept Production CA intermediates supplied with
callsign certificates as long as they chain to a pinned root.  The snapshot shows this is not
a 2-root/2-CA set, but the DQVN trust store only needs the 2015/2023 roots; continue tracking
future root rotations as explicit trust-store updates.  Do not import roots from user
submissions.  Old-cert-only features (pre-2015 roots/CAs, MD5/SHA-1 certificate signatures,
1024-bit roots/CAs, old 3072-bit CA) are out of scope.

## 5. How tqsl bootstraps trust on a clean install

1. `tqsl_init()` creates `<BaseDir>` (0700).  On a clean install there are no keys or certs.
2. The user creates a certificate request.  tqsl generates a 1024-bit RSA key locally
   (`tqsl_new_rsa_key(1024)`, `openssl_cert.cpp:653, 4195`), writes the key record to
   `<BaseDir>/keys/<call>` (PRIVATE_KEY PEM encrypted only if passphrase policy is on), and
   produces a `.tq5` request.  No trust anchor is needed for this step.
3. LoTW returns a `.tq6` XML file.  `tqsl_importTQSLFile()` (`location.cpp:4270-4340`):
   - First installs the compiled-in fallback root (2015) and CA (2019) with no callback
     (`location.cpp:4280-4283`).
   - Parses `<tqslcerts>`: each `<rootcert>` goes through `tqsl_handle_root_cert` (self-signature
     check, then append to `certs/root`); each `<cacert>` through `tqsl_handle_ca_cert` (verify
     against `certs/root`, expired allowed, append to `certs/authorities`); each `<usercert>`
     through `tqsl_handle_user_cert` (verify against roots + authorities, match local private
     key by public key, append to `certs/user`).
   - With the GUI callback, new root/CA installation prompts only if `NotifyNewRoot`/`NotifyCA`
     is enabled; the default is no prompt.
4. Importing a `.p12` is an alternative bootstrap path: tqsl verifies the container MAC,
   classifies self-signed CA:TRUE certificates as roots, other CA:TRUE as authorities, and
   non-CA certs with an `AROcallsign` subject entry as user certificates, then imports them
   through the same handlers (`openssl_cert.cpp:2815-3200`).  This also accepts an entire
   self-consistent chain generated by whoever made the `.p12`.
5. `.tbk` restore imports saved root/CA/user certs and keys through the same cert handlers
   (`apps/tqsl.cpp:5620-5669`).

Thus tqsl's clean-install trust is bootstrapped by trusting the certificates carried in the
LoTW-issued `.tq6` (or in a user-imported `.p12`/`.tbk`), with an old compiled-in fallback for
orphaned responses.  There is no pinned-root signature verification of the bootstrap file.

## 6. Verifying the trust chain of a tqsl signing key

### Certificate contents and LoTW extensions

- Callsign (leaf) cert subject contains callsign in attribute OID `1.3.6.1.4.1.12348.1.1`,
  registered by tqsl as `AROcallsign` (`tqsllib.cpp:65-95`; used in requests at
  `openssl_cert.cpp:666-668`; read at `openssl_cert.cpp:1758-1764`).
- LoTW custom extension OIDs (`tqsllib.cpp:65-95`):
  - `1.3.6.1.4.1.12348.1.2` -- `QSONotBeforeDate`
  - `1.3.6.1.4.1.12348.1.3` -- `QSONotAfterDate`
  - `1.3.6.1.4.1.12348.1.4` -- `dxccEntity`
  - `1.3.6.1.4.1.12348.1.5` -- `supercededCertificate`
  - `.6` through `.14` are CRQ/issuer attributes used in PKCS#12 bag attributes and key metadata.
- tqsl reads extension values as raw ASCII text (`tqsl_get_cert_ext`, `openssl_cert.cpp:5414-5477`);
  it does not ASN.1-decode an inner type.  QSO date strings are `YYYYMMDD` or `YYYY-MM-DD`
  (`tqsllib.cpp:954-980`), and DXCC entity is a decimal string (`openssl_cert.cpp:2066-2088`).
  DQVN should read these OIDs numerically and treat extension values as bounded ASCII text,
  validating date syntax and numeric ranges.

### Chain validation

- To verify a leaf, a node needs the leaf cert, the Production CA supplied/attached with it,
  and a pinned root (2015 or 2023).
  tqsl uses OpenSSL `X509_verify_cert()` with roots installed via
  `X509_STORE_CTX_set0_trusted_stack()` (alias for `X509_STORE_CTX_trusted_stack`) and
  intermediates passed as the untrusted stack (`openssl_cert.cpp:4014-4085`).  It passes
  `purpose = 0` and does not request a specific purpose or EKU; it does rely on OpenSSL's normal
  chain-building/basic-constraints behavior.
- tqsl's verify callbacks tolerate errors: `tqsl_expired_is_ok` returns success for
  `X509_V_ERR_CERT_HAS_EXPIRED` and `X509_V_ERR_CERT_UNTRUSTED`; the root self-check callback
  also allows `X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT` and expired roots
  (`openssl_cert.cpp:4323-4341`).  This matters because the compiled-in 2015 root and 2019 CA
  are expired and the active-store snapshot contains five roots and eight CAs, almost all
  expired, yet tqsl still installs/uses them.  The GUI separately checks leaf expiration and
  superseded status when choosing a cert for signing (`tqsl_filter_cert_list`,
  `openssl_cert.cpp:3810-3930`).
- DQVN should not copy the "ignore expiry" behavior blindly, and must not equate the QSO date
  with the X.509 path validation time.  Key/certificate validity dates for signing events are
  not QSO dates and should not be construed as such: X.509 notBefore/notAfter apply to when a
  key may sign (attestation/signature time), while QSO eligibility is checked only against the
  QSO window extensions; neither range implies the other.  The 2026-12-29 `certs/user` snapshot
  shows two independent timelines:
  - QSO eligibility: the QSO date must fall within the leaf's `QSONotBeforeDate`/
    `QSONotAfterDate` extensions (the callsign/license period), and callsign/DXCC must match.
    This does not imply the certificate existed on the QSO date; `K2CR/3` permits QSOs from
    2023-01-20 although the leaf (2024-01-22), CA `0A` (2023-06-29), and 2023 root (2023-06-28)
    begin later (Section 4).
  - X.509 path validity: validate the full built path at a caller-supplied validation time using
    a validation-time parameter (for example `X509_VERIFY_PARAM_set_time`).  For a current/new
    attestation or import, that time is the authentication/attestation or import time, and leaf,
    CA, and root must all be valid then.  For historical LoTW signatures whose signing time is
    not authenticated, use an explicit historical mode that verifies path signatures, pinning,
    constraints, and algorithms without treating expiry as an error, records the expired result
    for caller policy, and never silently ignores expiry; do not pass the QSO date as validation
    time.  Check every certificate in the path: `N2J`'s leaf notAfter (2024-08-31) outlives its
    issuing CA `...789` (2023-06-19), so a leaf-only date check is insufficient.  Also check:
  - leaf subject `AROcallsign` equals the claimed callsign under one defined canonicalization
    (trim + case/exact rule; do not assume alphanumeric callsigns because portable suffixes such
    as `K2CR/3` occur, and note tqsl's own comparisons mix `strcasecmp` and `strcmp`); CN is a
    holder/club name, not the callsign;
  - QSO date falls within the certificate's `QSONotBeforeDate`/`QSONotAfterDate` extensions and
    is a real calendar date (tqsl enforces the range in `find_matching_cert`,
    `tqslconvert.cpp:575-605`, and cert filtering, but its date parser does not reject invalid
    calendar days);
  - same callsign/DXCC match as LoTW (`dxccEntity` extension; optional depending on attestation);
  - CA/root Basic Constraints CA:TRUE; treat absent Key Usage as acceptable because LoTW CA
    certs in the chain do not carry Key Usage, but validate it if present;
  - leaf is not superseded (the `supercededCertificate` extension is an issuer;serial marker in
    newer certs) and certificate status (`cert_status.xml` / online CRL) if current status is
    required (URL, response format, and source references are in Section 3).  The CRL covers
    callsign certificates only, not roots or CAs; do not use it to validate root/CA status.
    The online CRL is an HTTPS page parsed with a regex, not a signed X.509 CRL; it is
    advisory and cached locally.

### Signature algorithms and signed data

- LoTW callsign certs are RSA (LoTW creates 1024-bit RSA keys).  `tqsl_signDataBlock()` and
  `tqsl_verifyDataBlock()` use `EVP_SignInit/EVP_SignFinal` or `EVP_VerifyInit/EVP_VerifyFinal`
  with `EVP_sha1()` (`openssl_cert.cpp:2194-2270`), i.e. RSASSA-PKCS1-v1_5 with SHA-1.
  tqsl sets `OPENSSL_ENABLE_SHA1_SIGNATURES=1` on Linux/macOS in `tqsl_init()` (unless already
  set) because Fedora 41 disabled SHA-1 certificate signatures (`tqsllib.cpp:316-319`, commit
  `2deb1042`).  Root certs use SHA-512/RSA and CA certs use SHA-256/RSA in the observed
  2015+ chains; current leaf certificates use modern signatures as well.  Legacy MD5/SHA-1
  certificate-chain signatures are needed only by pre-2015 roots/CAs and old certificates, so
  they are out of DQVN scope (#125, #129).  SHA-1 data signatures for QSO/CRQ messages remain
  in scope (#128) because current LoTW signs them that way.
- What is signed for a LoTW QSO submission (`location.cpp:3762-3900`, `config.xml:7817-7873`):
  - `make_sign_data()` builds station data from the signature specification fields in
    `tSTATION` order, then `tqsl_getGABBItCONTACTData()` appends `tCONTACT` fields in order.
  - Current `LOTW` version 2.0 (`config.xml:7817-7848`):
    - `tSTATION`: `AU_STATE`, `CA_PROVINCE`, `CA_US_PARK`, `CN_PROVINCE`, `CQZ`, `DX_US_PARK`,
      `FI_KUNTA`, `GRIDSQUARE`, `IOTA`, `ITUZ`, `JA_CITY_GUN_KU`, `JA_PREFECTURE`,
      `RU_OBLAST`, `US_COUNTY`, `US_PARK`, `US_STATE`.
    - `tCONTACT`: `BAND`, `BAND_RX`, `CALL`, `FREQ`, `FREQ_RX`, `MODE`, `PROP_MODE`, `QSO_DATE`,
      `QSO_TIME`, `SAT_NAME`.
  - Values are trimmed, empty optional fields are omitted, required fields must be present, then
    the entire concatenated string is uppercased (`string_toupper`) before signing.  There are
    no delimiters between values.
  - The signature field name is `SIGN_LOTW_V2` (or `SIGN_LOTW_V1`) and its value is standard
    base64 of the raw RSA signature; `SIGNDATA` carries the canonical string.
  - The `.tq5` CRQ signature path uses the same `tqsl_sign_base64_data()` wrapper: base64-decode
    the payload, sign with `EVP_sha1`, base64-encode the signature (`openssl_cert.cpp:5510-5529`).

Therefore a verifier needs: a pinned trust store containing the accepted LoTW roots from 2015
onward (the 2015 and 2023 roots) from authoritative ARRL material, Production CA intermediates
supplied with the callsign certificate, X.509 path validation with a chosen validation time
and LoTW-specific constraints, extraction of the leaf RSA public key, and RSA PKCS#1 v1.5 SHA-1
verification over the canonical signed data.

## 7. What to add to dqvn::crypto

Existing facilities in `lib/include/crypto/` and `lib/src/crypto/`:

- `RsaKeyPair`: RSA loading/generation, PKCS#1 private DER internally, SPKI public DER, 1024..4096
  bit load range (1024 included specifically for third-party interoperability), and PEM
  load/emit.  `sign()`/`verify()` currently hardcode `EVP_sha256()` (`RsaKeyPair.cpp:309-344`).
- `KeyPair::load_private_key_pem()` parses unencrypted PEM only; `parse_pem_key()` calls
  `PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL)` (`KeyPair.cpp:36-67`) with no passphrase API.
- `Sha256`, `AesGcm`, `Hash`, `Ed25519KeyPair`, `Base64`, `Bytes`, `Util::read_file` already
  exist.  `lib/src/crypto` links libcrypto, so X.509 APIs are available without a new dependency.
- `lib/tests/support/test_cert.cpp` has a self-signed EC test-certificate helper; it can be
  extended or complemented with RSA/LoTW-shaped test certs.  There is no XML parser or zlib
  dependency in the DQVN build currently.

Recommended additions (filed as gh issues #124-#133; tests are part of each issue):

1. **X.509 certificate class** (`dqvn::crypto`, gh #124; for example `X509Certificate` in
   `crypto/X509Certificate.h`):
   - Parse DER and PEM (single cert and PEM bundles), retain raw DER, expose serial as bytes or
     BIGNUM (never a signed `long`; LoTW root serials exceed signed 64-bit), subject/issuer
     names, CN, arbitrary subject attribute by OID (including `AROcallsign`), notBefore/notAfter
     as UTC times, raw SPKI / `RsaKeyPair` public key, extension lookup by numeric OID with
     criticality and raw value, DER SPKI SHA-256 fingerprint, and signature verification
     helpers.
   - RAII wrappers for `X509`, `X509_EXTENSION`, `X509_NAME`, `EVP_PKEY`, `BIO`; every libcrypto
     failure throws `std::runtime_error` via `ERR_error_string(ERR_get_error())` per project
     convention; invalid input throws `std::invalid_argument`.
2. **Pinned trust store and chain verifier** (`dqvn::crypto`, gh #125; LoTW pinning/policy is
   gh #129):
   - Hold a configurable set of trusted root anchors and intermediates supplied by the caller.
     For LoTW the anchors are only the 2015 and 2023 roots; Production CAs are not pinned and
     travel with callsign certificates for chain validation.  The active-install snapshot has
     5 roots and 8 Production CAs (Section 4); roots older than 2015 and their CAs are ignored,
     and the in-tree `lib/src/lotw/` already carries the 2015 and 2023 root PEMs.  Update the
     pinned root set on rotation instead of hardcoding only tqsl's embedded fallback.
   - Verify a leaf against an explicit caller-chosen validation time, checking every certificate
     in the built path (observed leaf can outlive its issuer); also provide an explicit
     structural/signature historical mode that records expiry rather than an implicit
     ignore-expiry callback.  Accept intermediates from a supplied chain or the trust store;
     return the built chain or a structured error.  Callers must not pass a LoTW QSO date as
     validation time (Section 6).
   - Enforce CA basic constraints and key usage when present, reject unknown/unpinned roots,
     and do not use tqsl's accept-any-self-signed-root or expiry-ignoring callbacks.
   - Resolve roots and CAs by AKI/signature rather than Subject DN alone: multiple roots share
     a Subject DN, and two Production CAs share Subject DN and validity (serial `...788` vs
     `...789`) as supplied intermediates.
   - Explicitly out of scope: legacy certificate-chain digest support (MD5/SHA-1 certificate
     signatures), pre-2015 roots/CA chains, and other features required only by expired old
     certs.  No legacy digest opt-in is added.
3. **LoTW certificate profile/extensions** (`dqvn::lotw` in `lib/src/lotw/`, gh #127;
   LoTW-specific):
   - Constants for OIDs `1.3.6.1.4.1.12348.1.1` through `.5`, safe parsing of ASCII extension
     values, `QSONotBeforeDate`/`QSONotAfterDate`, `dxccEntity`, `supercededCertificate`.
   - Helpers to check callsign (canonical comparison of `AROcallsign`, including non-alphanumeric
     portable suffixes such as `K2CR/3`; never read CN as the callsign), QSO date range (strict
     calendar dates; eligibility independent of certificate notBefore/notAfter), and DXCC entity,
     and to build/validate a DQVN attestation signed by a LoTW key.
   - Pre-2015 roots/CAs and legacy MD5/SHA-1 certificate signatures are out of scope.
4. **RSA enhancements (`dqvn::crypto`, gh #126) and LoTW signature helper (`dqvn::lotw`,
   gh #128)**:
   - Generic `RsaKeyPair` (#126): add a digest-parameterized verify/sign path while keeping
     existing SHA-256 behavior unchanged; add loading an RSA public key from an X.509
     certificate (SPKI DER -> `from_public_key`, or `X509Certificate::public_key()`); add a
     passphrase-aware private-key loader (explicit passphrase or callback, never stdin
     prompts) supporting unencrypted PEM and encrypted PKCS#8/legacy PEM, clearing sensitive
     buffers appropriately.  MD5 RSA signing/verification is out of scope.
   - LoTW-specific helper in `dqvn::lotw` (#128): RSA PKCS#1 v1.5 with SHA-1 for native LoTW
     QSO/CRQ signatures (LoTW-only, never identity keys), the canonical LOTW V2/V1 signed-data
     builder/parser, base64 signature handling, and tests.  Current LoTW signs these messages
     with SHA-1, so this is not an old-cert-only feature.  A newly defined DQVN attestation
     signed by an imported LoTW RSA key can use SHA-256, but LoTW-format signatures cannot.
5. **Client key import support** (`dqvn::lotw` in `lib/src/lotw/`, gh #130-#133;
   LoTW-specific):
   - Common imported-key model and validation in `dqvn::lotw` (#130): key/cert/chain/metadata,
     validation against the pinned 2015/2023 LoTW root anchors using supplied CA intermediates
     and the LoTW profile, no stdin passphrase prompts.  Apply the Section 6 timing policy:
     QSO date checked only against the QSO window extensions; path validity checked at
     import/attestation time or an explicit historical mode, never at the QSO date.  Ignore
     pre-2015 roots and reject old-cert-only chains with a clear unsupported/expired error.
   - Live tqsl directory importer (#131): `keys/<call>`, `certs/root`, `certs/authorities`,
     `certs/user`, ADIF-like key records, PEM bundles, encrypted keys; avoids XML (format and
     observed snapshot details in Section 1, "Key file format").  Key filenames map
     non-alphanumeric callsign characters to `_` while preserving case (`K2CR/3` ->
     `keys/K2CR_3`); match key records to leaves by public key (and canonical callsign), since
     `certs/user` can hold several leaves and a single key file can hold multiple records,
     including pending key requests waiting for a `.tq6` certificate such as the second
     `K2CR_3` entry (expected and untrusted until the certificate arrives).  Skip `DELETED`
     records by default, accept any field order, bound field/record/file sizes to tqsl's
     parser limits, treat `TQSL_CRQ_*` metadata as supplementary to the leaf profile, and do
     not rely on key file permissions (tqsl creates them following the umask).  Uses supplied
     CA certs from `certs/authorities`/chain but ignores roots older than 2015.
   - PKCS#12 importer (#132): `d2i_PKCS12_bio` / MAC verification / `PKCS12_decrypt_skey` /
     certificate bag and attribute extraction, covering modern AES-256 PBES2 and weak
     3DES/RC2 forms.  Uses CA certs from the container chain, ignores embedded old roots.
   - `.tbk` importer (#133): gzip XML backup, base64 ADIF-like `PrivateKey`, certs and keys.
     DQVN currently has no XML/zlib dependency; `.tbk` needs one added (expat is used by tqsl,
     plus zlib), while the `.p12` and live-directory importers do not.  Uses CA certs from the
     backup chain, ignores embedded old roots.
   - Out of scope for import: pre-2015 root/CA certificates, MD5/SHA-1 certificate-chain
     signatures, and other features needed only by expired old certs.
   - Load OpenSSL 3's `legacy` provider (at least on import paths, or at crypto init) for
     3DES/PKCS#12 weak algorithms (key/container encryption, not old cert chains), and account
     for SHA-1 data-signature policy on Fedora-like builds.
   - Note: `.tq6` responses are XML containing certificates (not private keys); a `.tq6`
     importer is not part of #130-#133.  The client CLI command and client key-store
     integration that consumes tqsl key files is tracked separately in #135.
6. **LoTW certificate status/CRL helper** (`dqvn::lotw` in `lib/src/lotw/`, gh #134;
   LoTW-specific):
   - Query the callsign-certificate status endpoint
     `https://lotw.arrl.org/lotw/crl?serial=<serial>` only for leaf/user certificates (never
     roots or CAs), parse `<LoTW_CRL>` XML, map `Bad serial`, `Superceded`, `Expired`,
     `Unrevoked`, and observed `Revoked` values, use bounded/verified HTTPS transport with
     injectable mockable transport, define timeout/error-to-Unknown behavior, and add an
     optional bounded status cache.  Requires #124 and #127.
7. **Tests** (included in each issue above):
   - Generated RSA root/CA/leaf chains, multiple roots (including sharing a Subject DN),
     expired-at-now but valid-at-QSO-time checks, wrong issuer/AKI rejection, unpinned-root
     rejection, supplied-intermediate CA success.
   - Legacy MD5/SHA-1 certificate chains are out of scope; tests assert they are unsupported
     or rejected rather than implementing legacy cert verification.
   - LoTW custom extension parsing and date/callsign/DXCC checks.
   - RSA SHA-1 verification of LoTW-format canonical data; check RsaKeyPair rejects/permits
     SHA-1 only explicitly.
   - Encrypted PEM and PKCS#12 import tests (modern and weak modes), including wrong password.
   - Tests must use randomized temp paths/ports per project test rules; avoid embedding any
     real user private keys.  Any public LoTW root/CA certs used as fixtures must be sourced
     from authoritative ARRL material, not from an unverified third-party copy.

No new cryptographic library is required: all primitives (X.509, RSA, AES, SHA-1/SHA-2, PKCS#12)
are in the libcrypto already linked by `libdqvn_crypto`.  The main implementation work is the
certificate/chain layer, pinned 2015/2023 LoTW root trust bootstrap, current LoTW SHA-1
data-signature support, and passphrase/container import plumbing.

## Sources

- Local tqsl clone, master `c0f57d10` (`$HOME/tqsl`), files cited inline above (especially
  `src/tqsllib.cpp`, `src/openssl_cert.cpp`, `src/location.cpp`, `src/tqslconvert.cpp`,
  `src/config.xml`, `apps/tqsl.cpp`, `apps/tqsl_prefs.h`, `apps/ChangeLog.txt`).
- tqsl project: https://sourceforge.net/p/trustedqsl/tqsl/ci/master/tree/
- Live CRL endpoint query on 2026-12-28: `https://lotw.arrl.org/lotw/crl?serial=1` (default
  endpoint from `apps/tqsl_prefs.h:80`).
- Active tqsl certificate store snapshot copied from `$HOME/.tqsl/certs/root`,
  `$HOME/.tqsl/certs/authorities`, and `$HOME/.tqsl/certs/user` on 2026-12-29 (5 roots,
  8 Production CAs, 2 callsign leaves); inspected with `openssl x509` and `openssl verify`
  (including `-attime` checks at historical dates and rejection with the wrong pinned root).
- Existing DQVN code: `lib/include/crypto/*.h`, `lib/src/crypto/RsaKeyPair.cpp`,
  `lib/src/crypto/KeyPair.cpp`, `lib/tests/support/test_cert.cpp`.