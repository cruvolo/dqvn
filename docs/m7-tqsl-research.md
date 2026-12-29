# M7 feasibility research: ARRL TrustedQSL (tqsl)

Research date: 2026-12-28.  tqsl source checked: `$HOME/tqsl`, master at commit `c0f57d10`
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
- `.p12` export is separately passphrase-protected.  Default export asks OpenSSL for
  AES-256-CBC PBES2 with 2048 iterations and an OpenSSL-selected PRF/MAC digest (HMAC-SHA256 and
  MAC SHA-256 on OpenSSL 3.5.9); the certificate bag uses a fixed salt `"lamesalt"` while the
  key bag uses a random salt.  A "weak crypto" option for Apple Keychain uses
  pbeWithSHA1And40BitRC2-CBC (certificates), pbeWithSHA1And3-KeyTripleDES-CBC (key), and SHA-1 MAC.
- The full chain is stored locally and can be verified offline: roots and intermediates are in
  `certs/root` and `certs/authorities`, the leaf is in `certs/user`.  `.tq6` files also carry
  root, CA, and user certificates; `.p12` exports carry the verified chain.  tqsl contacts LoTW
  only for downloads and for certificate status ("CRL") lookups, cached in `cert_status.xml`.
- tqsl does not hard-pin a single LoTW root.  The only root and Production CA certificates
  in the tqsl repository are the old compiled-in pair: a 4096-bit "Logbook of the World Root
  CA" (serial `83FF0D4BEDE0CB43`, valid 2015-06-09 to 2025-06-06) and a 2048-bit "Logbook of
  the World Production CA" (serial `577D40A73374699002690B7B146076E8CBB9B789`, valid
  2019-06-19 to 2023-06-19) issued by that root (`location.cpp:316,354,4281-4282`).  Both are
  expired as of 2026-12-28.  tqsl stores PEM bundles in `certs/root` and `certs/authorities`
  and imports additional root/CA certificates from `.tq6`/`.p12` files.  The tqsl repository
  contains no newer/current root or CA certificate, so current trust anchors must come from
  LoTW-issued files or another authoritative ARRL source.
- tqsl's trust model is permissive and not suitable to copy as-is: any self-signed root in a
  `.tq6` or `.p12` is accepted into `certs/root`, root/CA expiry is ignored during chain
  verification, and the default does not prompt before accepting a new root.  DQVN nodes must
  pin the accepted LoTW roots (from authoritative ARRL material, including any rotated roots
  plus their matching Production CAs) and verify the chain against that pinned set, not trust
  roots supplied by a user file.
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
  2019 Production CA (`src/location.cpp:316,354`).  It contains no newer root or Production CA
  certificate in its worktree or git history, so tqsl cannot be used as a source for current
  root/CA identities, dates, or serials; current certificates come from LoTW-issued `.tq6`
  and `.p12` files (see above) or an authoritative ARRL/LoTW publication.
- The HTTPS connections above authenticate the LoTW web server with public WebPKI roots
  (for example the GoDaddy root in tqsl's `ca-bundle.crt`; `apps/ChangeLog.txt:97`), which are
  separate from the LoTW callsign PKI root and certificates.

## 4. Root CA: single or rotated?

tqsl's repository confirms only the following about LoTW roots and rotation:

- The only LoTW root and Production CA certificates present anywhere in the tqsl source tree or
  git history are the compiled-in pair in `src/location.cpp:316,354`, added by commit
  `06714153` ("Install 'orphaned' root and CA cert", 2024-03-31):
  - `certs/root` fallback (`location.cpp:354`): "Logbook of the World Root CA", 4096-bit RSA,
    self-signed SHA-512/RSA, serial `83FF0D4BEDE0CB43`, valid 2015-06-09 to 2025-06-06, SKI
    `C7:FC:CA:C2:73:C5:AF:CB:5B:F5:3A:60:7D:9A:9C:1A:EF:C0:8D:93`.
  - `certs/authorities` fallback (`location.cpp:316`): "Logbook of the World Production CA",
    2048-bit RSA, SHA-256/RSA, serial `577D40A73374699002690B7B146076E8CBB9B789`, valid
    2019-06-19 to 2023-06-19, issued by the 2015 root (its AKI keyid equals the root's SKI, and
    `openssl verify -no_check_time` with that root succeeds).
  - Both certificates are expired as of 2026-12-28.  They are imported unconditionally at the
    start of `tqsl_importTQSLFile()` (`location.cpp:4281-4282`), with errors ignored as
    duplicate/expired.
- Searches of the tqsl worktree and all git branches/tags find only those two PEM certificate
  literals; there is no newer root or Production CA certificate in the repository.
  Consequently tqsl's repository does not confirm whether LoTW has rotated to a new root, nor
  the serials, validity dates, keys, or cross-signing relationships of any current root/CA.
  Those facts must be obtained from LoTW-issued `.tq6`/`.p12` files or another authoritative
  ARRL source, not inferred from tqsl.
- tqsl's local `certs/root` and `certs/authorities` files are PEM bundles and can hold multiple
  certificates (`tqsl_store_cert` appends; `tqsl_ssl_load_certs_from_BIO` loads a stack).
  Therefore tqsl accepts a rotated root delivered through a `.tq6` or `.p12` without a code
  change.  HEAD still carries the old embedded fallback to repair old/orphaned files that omit
  root and CA; `.tq6`/`.p12` files carry whatever chain LoTW supplies at runtime.

Security implication: `tqsl_handle_root_cert()` only verifies that the certificate is
self-signed, then stores it (`openssl_cert.cpp:4450-4462`).  `tqsl_importTQSLFile()` imports
any `<rootcert>`/`<cacert>` element from the XML, and `tqsl_importPKCS12()` classifies any
self-issued CA:TRUE cert as a root and imports it (`openssl_cert.cpp:2925-2955, 3160-3170`).
So tqsl's chain trust is effectively "whatever roots the imported file or the user supplied",
not a pinned ARRL root set.  By default `NotifyNewRoot` is false
(`apps/loadcertwiz.cpp:60-76`), so no confirmation is required for a new root.

For DQVN, pin the accepted LoTW roots (and their matching Production CAs) in node
code/configuration using authoritative ARRL material, include any old chain still needed for
historic LoTW signatures, and continue to track future rotations as explicit trust-store
updates.  Do not import roots from user submissions.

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

- To verify a leaf, a node needs the leaf cert, the matching Production CA, and the pinned root.
  tqsl uses OpenSSL `X509_verify_cert()` with roots installed via
  `X509_STORE_CTX_set0_trusted_stack()` (alias for `X509_STORE_CTX_trusted_stack`) and
  intermediates passed as the untrusted stack (`openssl_cert.cpp:4014-4085`).  It passes
  `purpose = 0` and does not request a specific purpose or EKU; it does rely on OpenSSL's normal
  chain-building/basic-constraints behavior.
- tqsl's verify callbacks tolerate errors: `tqsl_expired_is_ok` returns success for
  `X509_V_ERR_CERT_HAS_EXPIRED` and `X509_V_ERR_CERT_UNTRUSTED`; the root self-check callback
  also allows `X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT` and expired roots
  (`openssl_cert.cpp:4323-4341`).  This matters because the compiled-in 2015 root and 2019 CA
  are expired, and tqsl still installs/uses them.  The GUI separately checks leaf expiration
  and superseded status when choosing a cert for signing (`tqsl_filter_cert_list`,
  `openssl_cert.cpp:3810-3930`).
- DQVN should not copy the "ignore expiry" behavior blindly.  For verifying a QSO or signature,
  validate the chain at the relevant time (QSO/signing time) using a validation-time parameter
  (for example `X509_VERIFY_PARAM_set_time`), or explicitly record the policy; a certificate
  that expired today can still have validly signed a historical QSO.  Also check:
  - leaf subject `AROcallsign` equals the claimed callsign (case-insensitive per tqsl's
    comparisons; consider exact/canonical handling);
  - QSO date falls within the certificate's `QSONotBeforeDate`/`QSONotAfterDate` extensions
    (tqsl enforces this in `find_matching_cert`, `tqslconvert.cpp:575-605`, and cert filtering);
  - same callsign/DXCC match as LoTW (`dxccEntity` extension; optional depending on attestation);
  - CA/root Basic Constraints CA:TRUE; treat absent Key Usage as acceptable because LoTW CA
    certs in the chain do not carry Key Usage, but validate it if present;
  - leaf is not superseded (the `supercededCertificate` extension is an issuer;serial marker in
    newer certs) and certificate status (`cert_status.xml` / online CRL) if current status is
    required (URL, response format, and source references are in Section 3).  Note the online
    CRL is an HTTPS page parsed with a regex, not a signed X.509
    CRL; it is advisory and cached locally.

### Signature algorithms and signed data

- LoTW callsign certs are RSA (LoTW creates 1024-bit RSA keys).  `tqsl_signDataBlock()` and
  `tqsl_verifyDataBlock()` use `EVP_SignInit/EVP_SignFinal` or `EVP_VerifyInit/EVP_VerifyFinal`
  with `EVP_sha1()` (`openssl_cert.cpp:2194-2270`), i.e. RSASSA-PKCS1-v1_5 with SHA-1.
  tqsl even sets `OPENSSL_ENABLE_SHA1_SIGNATURES=1` on Linux/macOS in `tqsl_init()` (unless
  already set) because Fedora 41 disabled SHA-1 certificate signatures (`tqsllib.cpp:316-319`,
  commit `2deb1042`).  Root certs use SHA-512/RSA, CA certs use SHA-256/RSA in the observed
  chains, but older leaf certificates may be signed with SHA-1, so X.509 verification must
  permit SHA-1 for LoTW legacy chains (OpenSSL 3/provider policy may need legacy support or an
  explicit policy decision).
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

Therefore a verifier needs: a pinned trust store containing the accepted LoTW root(s) and
matching Production CA(s) from authoritative ARRL material, X.509 path validation with a
chosen validation time and LoTW-specific constraints, extraction of the leaf RSA public key,
and RSA PKCS#1 v1.5 SHA-1 verification over the canonical signed data.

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

Recommended additions in `dqvn::crypto`:

1. **X.509 certificate class** (for example `X509Certificate` in `crypto/X509Certificate.h`):
   - Parse DER and PEM (single cert and PEM bundles), retain raw DER, expose serial as bytes or
     BIGNUM (never a signed `long`; LoTW root serials exceed signed 64-bit), subject/issuer
     names, CN, arbitrary subject attribute by OID (including `AROcallsign`), notBefore/notAfter
     as UTC times, raw SPKI / `RsaKeyPair` public key, extension lookup by numeric OID with
     criticality and raw value, DER SPKI SHA-256 fingerprint (and SHA-1 only if matching
     tqsl/legacy needs require it), and signature verification helpers.
   - RAII wrappers for `X509`, `X509_EXTENSION`, `X509_NAME`, `EVP_PKEY`, `BIO`; every libcrypto
     failure throws `std::runtime_error` via `ERR_error_string(ERR_get_error())` per project
     convention; invalid input throws `std::invalid_argument`.
2. **Pinned trust store and chain verifier** (for example `CertificateChain` /
   `TrustStore` in `crypto/CertificateChain.h`):
   - Hold a configurable set of trusted roots and intermediate CAs (shipped constants and/or
     configuration containing all accepted LoTW roots and matching Production CAs, with rotation
     handled by updating the set; do not hardcode only tqsl's expired 2015/2019 fallback).
   - Verify a leaf against a chosen validation time; accept intermediates from a supplied chain
     or the trust store; return the built chain or a structured error.
   - Enforce CA basic constraints and key usage when present, reject unknown/unpinned roots,
     and do not use tqsl's accept-any-self-signed-root or expiry-ignoring callbacks.
   - Resolve roots by signature/AKI rather than Subject DN alone, since multiple roots may
     share a subject; allow every pinned chain explicitly.
3. **LoTW certificate profile/extensions**:
   - Constants for OIDs `1.3.6.1.4.1.12348.1.1` through `.5`, safe parsing of ASCII extension
     values, `QSONotBeforeDate`/`QSONotAfterDate`, `dxccEntity`, `supercededCertificate`.
   - Helpers to check callsign, date range, and DXCC entity, and to build/validate a DQVN
     attestation signed by a LoTW key.
4. **RSA enhancements on `RsaKeyPair` / LoTW signature helper**:
   - Add a digest-parameterized verify/sign path (or a dedicated legacy helper) for RSA
     PKCS#1 v1.5 with SHA-1.  Keep existing SHA-256 behavior unchanged for current callers.
     This is required to verify native LoTW QSO/CRQ signatures; a newly defined DQVN attestation
     signed by an imported LoTW RSA key can use existing SHA-256, but LoTW-format signatures
     cannot.  SHA-1 must be treated as legacy LoTW-only, not used for identity keys.
   - Add loading an RSA public key from an X.509 certificate (SPKI DER -> `from_public_key`,
     or a direct `X509Certificate::public_key()` method).
   - Add a passphrase-aware private-key loader (explicit passphrase or callback, never stdin
     prompts) supporting both unencrypted PEM and encrypted PKCS#8/legacy PEM.  Zero/free
     sensitive buffers appropriately.
5. **Client key import support (if M7 includes pulling the secret key from LoTW)**:
   - PKCS#12 wrapper around `d2i_PKCS12_bio` / MAC verification / `PKCS12_decrypt_skey` /
     certificate bag and attribute extraction / export, covering modern AES-256 PBES2 and weak
     3DES/RC2 forms.
   - tqsl local store importer: parse `<BaseDir>/keys/<callsign>` ADIF-like fields
     (`PUBLIC_KEY`, `PRIVATE_KEY`, metadata), and/or `certs/user` + PEM bundles.  This avoids
     needing XML for the local store.
   - `.tq6` is XML and `.tbk` is gzip XML; DQVN currently has no XML/zlib dependency.  If
     direct import of those files is required, add a small XML parser (expat is used by tqsl)
     and zlib, or scope the feature to `.p12`/local store first and document the dependency.
   - Load OpenSSL 3's `legacy` provider (at least on import paths, or at crypto init) for
     3DES/PKCS#12 weak algorithms, and account for SHA-1 signature policy on Fedora-like builds.
6. **Tests**:
   - Generated RSA root/CA/leaf chains, multiple roots (including sharing a Subject DN),
     expired-at-now but valid-at-QSO-time checks, wrong issuer/AKI rejection, unpinned-root
     rejection.
   - LoTW custom extension parsing and date/callsign/DXCC checks.
   - RSA SHA-1 verification of LoTW-format canonical data; check RsaKeyPair rejects/permits
     SHA-1 only explicitly.
   - Encrypted PEM and PKCS#12 import tests (modern and weak modes), including wrong password.
   - Tests must use randomized temp paths/ports per project test rules; avoid embedding any
     real user private keys.  Any public LoTW root/CA certs used as fixtures must be sourced
     from authoritative ARRL material, not from an unverified third-party copy.

No new cryptographic library is required: all primitives (X.509, RSA, AES, SHA-1/SHA-2, PKCS#12)
are in the libcrypto already linked by `libdqvn_crypto`.  The main implementation work is the
certificate/chain layer, pinned LoTW trust bootstrap, SHA-1 legacy signature support, and
passphrase/container import plumbing.

## Sources

- Local tqsl clone, master `c0f57d10` (`$HOME/tqsl`), files cited inline above (especially
  `src/tqsllib.cpp`, `src/openssl_cert.cpp`, `src/location.cpp`, `src/tqslconvert.cpp`,
  `src/config.xml`, `apps/tqsl.cpp`, `apps/tqsl_prefs.h`, `apps/ChangeLog.txt`).
- tqsl project: https://sourceforge.net/p/trustedqsl/tqsl/ci/master/tree/
- Live CRL endpoint query on 2026-12-28: `https://lotw.arrl.org/lotw/crl?serial=1` (default
  endpoint from `apps/tqsl_prefs.h:80`).
- Existing DQVN code: `lib/include/crypto/*.h`, `lib/src/crypto/RsaKeyPair.cpp`,
  `lib/src/crypto/KeyPair.cpp`, `lib/tests/support/test_cert.cpp`.