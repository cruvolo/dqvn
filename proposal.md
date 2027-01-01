# Designing a Distributed QSO Validation Network (DQVN)

## Part 1: The Problem

As the costs of card printing and postage have risen, many digital QSL
services have become available to the ham radio community.  However, they are
all centralized systems with single points of failure.  The fragility of these
systems became most apparent when ARRL's LoTW had extended downtime in 2024
due to a hack and data breach.

There are many log matching QSL services, and they each have benefits and
flaws.  Let's examine each of the major services in turn:

### [eQSL](https://eqsl.cc/)

eQSL may be the earliest digital QSL service that is still in use.  It suffers
from some design flaws, including:

* poor user password hygiene
* no blind matching (a user can see incoming QSO requests and accept fake logs
  to match them); a dishonest user may send many fake contacts purposely in
  the hopes of people confirming them without checking their log
* no ability to segregate callsign assignment by time (so a previous callsign
  holder's QSOs are available to a new callsign holder)
* a user has to create new accounts for each location that they operate from,
  so that awards are calculated correctly
* a centralized proprietary platform, maintained by one owner

eQSL does offer some unique benefits though.  It allows users to generate
custom QSL images that mimic QSL cards, it provides an "authentication
guaranteed" endorsement of user identity, and it has its own awards tracking.

### ARRL's [Logbook of The World](https://www.arrl.org/logbook-of-the-world)

Logbook of The World (LoTW) was very ambitious, especially if considering some
of the [original design
specifications](https://www.eqsl.cc/qslcard/LOTWSpec.pdf).  It has had several
issues and growing pains over the years, with ARRL intermittently investing
into the platform but sometimes leaving it languishing.  Notably, LoTW is
believed to have run on a single computer in Newington, Connecticut for many
years.  It has had scaling problems in the past and has required hardware and
software upgrades.  Sometimes ARRL has invested in the platform, adding new
capabilities like introducing the CQ WPX award program.  But the extensive
2024 downtime, with the possibility of losing all QSO history, has shown that
ARRL is not always a good steward of the platform.

While design of the platform was ambitious, there have been concerns with it:

* scalability has been a repeated problem, with ARRL needing to invest in the
  design and deployment of the platform periodically
* single point of failure looms large, especially with ARRL membership
  dropping and the risk of the organization falling into a financial death
  spiral
* the difficulty of adding awards to the platform is notable.  When ARRL added
  the CQ WPX award in 2012, it stated it's intention to also add CQ's WAZ and
  USA-CA (USA Counties Award) award programs, but those awards have not been
  implemented to date.

  > We ...  look forward to the addition of the rest of CQ’s awards, including
  > Worked ALL Zones (WAZ), the USA-Counties Award (USA-CA) and the CQ DX
  > Awards over the coming months.
  > \[[ARRL 2012](https://www.arrl.org/news/arrl-launches-logbook-of-the-world-wpx-award-integration)\]
* pricing; ARRL awards require credits, and there is a cost associated with
  that, even though the process is digital and capable of being automated

The "blind match" (where a user can't see incoming QSOs) was a critical
innovation of LoTW, and it set the standard for other matching platforms.
This feature must be carried forward into new designs for meaningful QSO
matching.

Another thing LoTW definitely got right is the PKI infrastructure and
cryptographic signing of QSOs.  This aspect of the system is not a favorite
among the non-digital-native amateurs, but it is currently the best way we
have to verify ownership of a callsign.  We should be able to use that PKI
infrastructure to bootstrap trust on a distributed confirmation network.

### [Clublog](https://clublog.org/)

Clublog has brought forward a limited version of the blind match, while
allowing users to query a callsign's logs.  This is highly practical for
Clublog's OQRS service, but it produces issues with the possibility of a bogus
match.

As an example, when I [query logs of dxpedition
`CY0S`](https://clublog.org/logsearch/CY0S) for my callsign ( `K2CR` ), in
addition to the four digital contacts that match my logs, it shows a 40m CW
contact.  That's a busted QSO, incorrectly logging the callsign, as I was not
on the air on 40m CW.  We know the callsigns involved, mode, and band; the
only unknown aspect necessary for a match is the timestamp.  So if I wanted to
claim credit for that 40m CW contact with Sable Island, I could upload a
series of fake log entries covering the time that `CY0S` was known to be
active, and find the one that matches.  Using all valid inputs to find the one
suitable matching input is called an enumeration attack.  This kind of attack
is relatively easy in this situation because of the reduced search space,
needing only to guess the timestamp.

Clublog is also centralized.

### [Hamlog.online](https://hamlog.online/)

Hamlog.online (formerly hamlog.ru) has some interesting features, and a large
established user base due to former affiliation with the RDA award (Russian
Districts Award).  The ability to add QR codes to QSL images that allow one to
verify an OpenPGP signature of the QSL is unique and a different approach than
others.

However, the implementation has some difficulties.  You must use their
"WWPass" smartphone application for authentication (although old accounts seem
to still allow username/password authentication, new accounts must use their
app, and the app is required for the OpenPGP integration).  But the biggest
problem is that hamlog.online stores your private key in their database.

> When you’re using Hamlog.Online as your online QSL database, and are logging
> on using secure WWPass authentication, a public/private key pair will be
> automatically created for you. The entire process happens within your
> browser, and while Hamlog.Online stores your private key in its database, it
> is encrypted using another encryption key, which is only available through
> your WWPass authentication. Nobody else can use it. WWPass effectively acts
> as a personal key to a bank vault, where your private seal is kept. --
> ["HQSL in practice"](https://hqsl.net/hqsl-in-practice/)

The page goes on to explain that only PGP keys signed by their certification
key (acting as a PKI key authority) are considered valid.

This means that you must trust their WWPass application, that key management
is completely outside of a user's control, and the PGP web-of-trust is not
relevant to the validity at all.  Only Hamlog's centrally managed key
authority is able to bestow validity.

Further, Hamlog shows incoming QSL requests, hiding only the UTC time of day,
but providing callsign, mode, band, UTC date and RST.  So there is no blind
matching.  A user just would have to try many different timestamps in order to
produce a match on visible incoming QSLs.

And the service is highly centralized.  A compromise of the server can mean a
compromise of all keys.  An attacker would just have to preserve the decrypted
private keys as they are used.

### [QRZ.com](https://qrz.com/)

QRZ.com introduced a very user-friendly cloud logging database service.  It
allows users to directly enter QSOs, which is popular with people who don't
want to manage their own logs locally.  But the system does have some very
important design flaws:

* Similar to eQSL, it does not have blind matching, and a user can see
  incoming QSL requests.
* It has a LoTW integration which then allows a user to propagate potentially
  bogus logs from QRZ.com into LoTW.  To do this, a user is encouraged to
  compromise their secret key, username and password, by giving their
  certificates and login information to QRZ.com.  See [Logbook 3.0
  Documentation: Export to Logbook of the
  World](https://www.qrz.com/docs/logbook30/lotw-export).  This is a massive
  security risk.
* QRZ.com holds a user's logs hostage and doesn't allow the user to download
  an ADIF file of their logs unless they are a subscriber.
* QRZ.com is also a centralized service.

### Survey conclusion

While these different platforms have strengths and weaknesses, LoTW has been
widely adopted as the international standard for secure, open and free digital
QSL service.  This is a great accomplishment, and can be built upon.

I think we can design something better.  Something that enforces the benefits
of blind matching, something that isn't a centralized service, something
community-driven, something easily extensible for awards, and something
trustworthy.

## Part 2: The Goals

### Build on the strengths of LoTW

Given the criticisms of some of the existing platforms, can something better
be built? First we should maintain the important design goals of the existing
LoTW system:

1.  Maintaining the blind matching of LoTW, preventing information leakage
    (even internally)
2.  QSO matching criteria should be similar to LoTW: callsigns, band, mode,
    timestamp; support for cross-band QSOs, cross-mode QSOs and for amateur
    satellite QSOs can be made as well
3.  Non-exact timestamp matching, allowing minutes of clock skew between QSO
    participants
4.  Use LoTW certificates to bootstrap the trust model, where public keys
    signed by ARRL are considered trusted

### New requirements

Then we should build on this basis to provide new requirements:

5.  A distributed set of validation nodes, so there is no single point of
    failure; connecting to the validation network should be discoverable
    without central direction
6.  Anyone should be able to run a validation node, join the network and
    validate QSO matches (similar to blockchain applications)
7.  Users should be able to upload QSO records to the validation network and
    have them replicate across the network nodes
8.  Users without LoTW credentials should be able to produce a new key and
    start matching QSOs with other users; when a sufficient number of QSOs
    match from a sufficient number of different trusted keys, then that user's
    key should be considered fully trusted (this is a variant on the
    web-of-trust model)
9.  Support for multiple award systems (DXCC, WAS, WPX, POTA, etc.),
    extensible to future awards
10. Once a match is made, a record of the match should be published publicly;
    matched contacts are public and queryable, including award data, allowing
    anyone to validate confirmed QSOs and award status

## Part 3: The Constraints

In order to ensure correct blind QSO matching in the system, the design has to
be carefully constructed to prevent information leakage.

1.  Opposing callsigns must not be knowable before a match is made, even
    internally on the validation node
2.  After matching, QSO timestamps should only be published as the UTC date to
    avoid them being used in enumeration attacks
3.  The validation network must be able to scale to hundreds of millions of
    QSOs; the network should scale by sharding based on hash keys
4.  The validation network should allow anyone to join the network and
    participate in QSO matching and validation, producing the same records
    that everyone else has (similar to blockchain applications); the nodes in
    the network should collaborate to perform sharding, rebalancing, and
    scaling
5.  Users should be able to upload signed and hashed QSOs to the validation
    network and have valid messages replicate through the network
6.  Hashing algorithms like Argon2id should be used with high CPU/memory
    requirements in order to make enumeration attacks impractical; however,
    using a very high CPU/memory requirement would make submitting QSOs from
    older or weaker computers impractical, so the right balance should be
    found
7.  The system must work with historical QSO records, so no token or signature
    is required to be exchanged between participants
8.  Cryptocurrency tokens with monetary value *must not* be part of the
    design; this avoids perverse incentives, and allows parts of the
    validation network itself to communicate over ham radio where no pecuniary
    interest is allowed
9.  Proof-of-work must not be part of the design, as it would unnecessarily
    consume electric power
10. Once QSOs are entered into the system, that QSO should be considered
    immutable as far as the matching criteria is concerned; users should be
    able to provide new award data for a QSO, and those revisions should be
    brought forward to update any matching record (QSL); if matching criteria
    change, then that should be considered a new QSO uploaded to the system.
11. Users should be able to attach any award data they wish to their QSOs;
    including things like DXCC country, CQ Zone, ITU Zone, grid square, state,
    province, county, POTA park, IOTA island, SOTA summit, and so forth
12. System design must recognize that the current assignee of a callsign is
    not likely the only assignee of a callsign in the history of ham radio;
    provisions for time-based ownership and trust are required
13. Untrusted QSOs should be expired and purged from the system after some
    time period; that time period may be reduced once critical mass is reached

## Part 4: QSO Validation Design

Using cryptographic primitives, we can construct a QSO matching service that
preserves secrecy of the QSO until matches are made.  Upon match, then
sufficient information is available to decrypt the details of the QSO and
produce a QSL record.

### Hash collisions

The way the validation network works is that it doesn't have access to the
actual QSO details (which are encrypted), but instead it has access to hashes
produced by the user.  When two users upload QSO records with the same hash (a
hash collision), it means that they each uploaded a QSO with the same details,
which means that this is a candidate QSO match to produce a QSL record.

### Hashing QSO records

A user will take the fields in a QSO record, and use them to construct a hash.
The following fields are required and will be used to construct the hash:

 * user's callsign
 * other side's callsign
 * band
 * mode
 * timestamp

Additionally, if the QSO was cross-band, cross-mode or via satellite, the
following fields will be used as well:

 * RX band if cross-band
 * RX mode if cross-mode
 * satellite canonical name if via satellite

Both participants in the QSO *must construct the same hash*, which means that
the data being hashed must be normalized and represented in the same way by
both sides.

### Normalization

Note that order of fields will affect the hash as well.  So if user K1AA hashes
the callsigns in the order `K1AA,K2BB` and K2BB hashes the callsigns in the
order `K2BB,K1AA`, then the hashes will not match.  As such, the callsigns
involved should be sorted, so that both stations hash the callsigns in
lexicographical order, `K1AA,K2BB`.

Callsigns, including prefixes, suffixes, SSIDs and necessary decorations all
fall within the ASCII character set, so standard ASCII (or ASCII-compatible
such as UTF-8) lexicographical sort should be used.

Similarly, band and mode must be normalized as much as possible.  Bands are
normalized to the ADIF band names, such as `20m` and `80m` (with `75m` folded
into `80m`), and modes to the ADIF mode enumeration, where the two single
sideband modes `LSB` and `USB` get normalized to `SSB`.  And similar for other
modes as needed.

Each station's transmit band and mode go in the slot of its own callsign in
the sorted order, so a cross-band or cross-mode contact produces the same match
string from either side (see "Hash generation").  A second band or mode is
present only for such a contact, and is left empty when both sides used the
same value.

Satellite names are uppercased and stripped of every character that is not
`A-Z` or `0-9`, so `AO-91`, `AO 91` and `ao91` all reduce to `AO91`.

### Timestamp quantization

Timestamps require special handling, as no two stations are likely to produce
the exact same timestamps for unsynchronized modes (i.e. excluding WSJT
modes).  To allow timestamps to have clock skew, the timestamps should be
quantized into buckets.  So, for example, if we use a 5 minute bucket size,
and `K1AA` logs timestamp `2026-04-12 23:06:34` and `K2BB` logs the same date
but timestamp `23:08:12`, both of these timestamps would be *rounded down* to
the 5 minute bucket boundary, which would be `2026-04-12 23:05:00`.  Thus the
two QSOs would then have the same timestamp bucket.

But a problem ensues when the clock skew or log timing crosses bucket
boundaries.  So if `K1AA` logs `23:04:23` and `K2BB` logs `23:05:40`, one will
round down to `23:00` and the other to `23:05`.  Because of this, we must
generate hashes for adjacent buckets as well to allow adjacent bucket
matching.

So `K1AA` will produce hashes for timestamps `22:55`, `23:00` and `23:05`.
While `K2BB` will produce hashes for timestamps `23:00`, `23:05` and `23:10`.
In this case the `23:00` and `23:05` hashes will both match.

### Hash generation

A sufficiently expensive hashing algorithm should be used for the QSO matches
to prevent enumeration attacks.  Argon2id version 1.3 is the likely candidate
at the time of this writing.  A network-wide salt is required in order to have
the same hashes generated by both parties of the QSO.  The salt will be
changed based on the QSO timestamp bucket date, but will be the same for all
nodes on the network, and all QSOs given the matching criteria.

We set `argon2id()` to generate 512 bits of hash (64 bytes).  The first 256
bits will be used as the matching hash.  The latter 256 bits will be used as a
key (below).

```
match_string = "call1|call2|band1|band2|mode1|mode2|sat|bucket_timestamp"
raw_hash = argon2id(match_string, "SALT_LTE_2026_OsF28YVFuHHpraRI")
matching_hash = raw_hash[ 0, 32]
matching_key  = raw_hash[33, 64]
```

Where call1 and call2 are the sorted callsigns; band1 and mode1 are call1's
transmitting band and mode, and band2 and mode2 are call2's, each normalized
and placed in the slot of its own callsign.  A station fills whichever slots
its own callsign occupies rather than always the `1` slots.  band2 is omitted
when both stations used the same band, and mode2 when both used the same mode,
leaving both empty for a single-band, single-mode contact. `sat` is omitted when
no satellite was used.  Satellite names are normalized as described above, so
`AO-91` becomes `AO91`.  Lastly, the bucket timestamp is in seconds since epoch
(Unix time).

Examples:

 * `K1ABC|W2DEF|20m||SSB|||1775844300` -- single band, single mode, no satellite
 * `K1ABC|W2DEF|2m||SSB|CW||1775844600` -- cross-mode: SSB/CW
 * `K1ABC|W2DEF|60m|80m|SSB|||1775844900` -- cross-band: 60m/80m
 * `K1ABC|W2DEF|2m||FM||AO91|1775845200` -- via satellite AO-91

Trailing field separators are stripped from the match string before hashing.
This is a no-op today, since the bucket timestamp is the last field and is
never empty, but it allows a future version to append fields after the
timestamp without changing the hash of a QSO where those fields are empty.

Note that three match strings (and hashes) will be generated for each QSO, one
for each timestamp bucket.

In the future, hashes other than Argon2id may be selected, but the difficulty
should be similarly memory-bound, parallelism-bound and cpu-bound.  Any hash
used must be able to provide at least 512 bits of material.

### Hash difficulty ratcheting

Year by year, as hardware keeps getting faster and cheaper, it would make
sense to increase the hash parameters to increase the amount of CPU time and
memory required to run the hash.

As such, the following hash parameters are proposed, based on timestamp bucket
date, with relative computation time per hash:

| bucket date | algo          | salt(constant)           | iterations | memory (MiB) | threads | relative time (approximate) |
| ----------: | ------------: | -----------------------: | ---------: | -----------: | ------: | --------------------------: |
|     <= 2026 | argon2id v1.3 | `SALT_LTE_2026_OsF28...` |          2 |          512 |       4 |                        1.0x |
|        2027 | argon2id v1.3 |  `SALT_EQ_2027_oc1TA...` |          3 |          512 |       4 |                       1.32x |
|        2028 | argon2id v1.3 |  `SALT_EQ_2028_L4sLl...` |          2 |          768 |       4 |                       1.47x |
|        2029 | argon2id v1.3 |  `SALT_EQ_2029_P4AsL...` |          3 |          768 |       4 |                       1.92x |
|        2030 | argon2id v1.3 |  `SALT_EQ_2030_FxEqC...` |          2 |         1024 |       4 |                       1.94x |
|        2031 | argon2id v1.3 |  `SALT_EQ_2031_tHxq1...` |          3 |         1024 |       4 |                       2.54x |

This represents a doubling of difficulty in 4 years, which matches the
historical single-threaded performance speedup of general-purpose consumer
CPUs during the 2020s.

This is intended to keep difficulty increasing over time so that expense of
enumeration attacks also continue to grow over time.  This table will have to
be extended for future use.

It is important that the parameters of the hash are NOT disclosed in the QSO
submission, so that any enumeration search space is not reduced.

In the case where a timestamp is right on the cusp of a year boundary,
different variants of the QSO submission with different algorithms may be used
depending on the year the timestamp buckets fall into.  So a bucket of December
31 at 23:55 UTC may use a different hash mechanism than the next buckets of
January 1 at 00:00 or 00:05 UTC.  This is fine since both sides of the QSO will
use the same mechanism.

### QSO payload generation

QSO payloads contain all information that should be publicly published upon
validation of the QSO.  That includes both callsigns, the UTC date (not the
timestamp as that would enable more enumeration attacks), the band, the mode,
the satellite name (omitted for a contact not made via satellite), and any
award criteria.  Things like DXCC country, US state, POTA park, etc.
would go into the award criteria.  This should be constructed as a JSON
fragment and then signed with the user's private key.

An example payload follows:

```json
{
  "awards": {
    "dxcc": "USA",
    "state": "CT"
  },
  "band": "20m",
  "mode": "SSB",
  "my_call": "K1ABC",
  "their_call": "W2DEF",
  "utc_date": "2026-04-10"
}
```

The QSO payload then must be encrypted with the `matching_key` value which was
the second half of the hashed data returned from Argon2ID being run based on
the match string.  It is required to be deterministic so that both sides of the
QSO generate the same key.

```
iv = fresh random 12 bytes
encrypted_payload = iv + ":" + aes256(matching_key, iv, cleartext_payload) + ":" + aes256.getTag()
```

The encrypted payload (with the IV and 16-byte AES GCM tag) is then included
as part of the QSO record.

### Key fragments and recovery

We cannot include the raw key in the QSO record, because then anyone would be
able to decrypt the QSO and learn the payload.  But we *do* want the payload
to be able to be decrypted when *both sides* of the QSO record are found.

To that end, we will produce a masked fragment of the key, so that when both
sides are identified, the original key can be reconstructed via XOR on the two
fragments.

```
keyfrag1 = hmac_sha256(matching_key, 'constant' + match_string)
keyfrag2 = matching_key XOR keyfrag1
```

Note that the key and each key fragment are all the same size, 256 bits.

We only want to include one fragment, but the opposite fragment must be
included on the other side of the QSO.  We can use the two callsigns involved
in order to determine which fragment is included:

```
if my_call < their_call:
    keypart = keyfrag1
else:
    keypart = keyfrag2
```

Then to reconstruct the original key for decryption upon match, the order is
unimportant to the XOR operation:

```
matching_key = keypartA XOR keypartB
```

### Final construction

The submitted QSO records should also include the callsign signing key's fingerprint, and the signature of the
QSO record.  The key itself is published in a separate message (see `protocol.md`).  There will be one record
for each timestamp bucket.  Shortened examples follow.  Note that the `signature` and `publicKeyFingerprint`
fields are identical for each.  Signatures are P-384 (secp384r1) deterministic ECDSA in fixed 96-byte IEEE
P1363 form.

```json
{
  "matchHash": "q9zCHTV9HegMCTI98NkjzJIpG3KQtSA5eq1x8PdrEkQ",
  "payload": "fk7EE-IMIZCij0mEm_-t8A:m2oNs01....hx3IASBCAo:DJDPQqUndudZ4tvB1M37Bg",
  "keypart": "dn--DOZ55eIj1W7U-NnSi0nBYJZahoaYctDQJwVYzPs",
  "signature": "Dn5WD5Hp4axU1WbQf2gn3RNkuis1wU7z30p7JdpSW9G8F5Ge7_UuqvBViWik-MXcQBJpzSGnmz_XP24ImAriKGsc7IRMChaagbm5UP68QkDA0ouDnSIz5E7Av7_0YVEt",
  "publicKeyFingerprint": "F0naEy4EyIpqzAThTozb5Gptc24eCJPqpYREMvqj1rs"
}
```

```json
{
  "matchHash": "-Onp_sNhQHOTTNfziWvhi1lpe7BWKqdFP_Ii9ztNPTc",
  "payload": "T3CZEczUhbO8MtqwSWVTfw:nk7UVcCY...y_m5n7eI:A6vnZxql4g5EiOTjlJr0yA",
  "keypart": "xZ1lvlI6h9vyDhSxm6GaylTyoxXAJUl9Ouywu03y5AE",
  "signature": "Dn5WD5Hp4axU1WbQf2gn3RNkuis1wU7z30p7JdpSW9G8F5Ge7_UuqvBViWik-MXcQBJpzSGnmz_XP24ImAriKGsc7IRMChaagbm5UP68QkDA0ouDnSIz5E7Av7_0YVEt",
  "publicKeyFingerprint": "F0naEy4EyIpqzAThTozb5Gptc24eCJPqpYREMvqj1rs"
}
```

```json
{
  "matchHash": "qdXA35CZY1BsP-dZrH322FooURO8yut3I1_FlU4gmmY",
  "payload": "g8wW1jMoHsmj_J1E8ajlKA:x3qCOGfv...t4uG7yqu:KRPWaVWTsgbGjzfbYFIyzQ",
  "keypart": "HrgMjoCUIHn89FU-jjOnhZjfFHE8BpBl4z-FIFewDi8",
  "signature": "Dn5WD5Hp4axU1WbQf2gn3RNkuis1wU7z30p7JdpSW9G8F5Ge7_UuqvBViWik-MXcQBJpzSGnmz_XP24ImAriKGsc7IRMChaagbm5UP68QkDA0ouDnSIz5E7Av7_0YVEt",
  "publicKeyFingerprint": "F0naEy4EyIpqzAThTozb5Gptc24eCJPqpYREMvqj1rs"
}
```

## Part 5: Known weaknesses

The cryptographic design of this system does have tradeoffs and known
weaknesses.  First let us define the scope and threat model:

Assumptions:

 * Users will manage their private keys securely
 * Network participants are mostly honest but may contain malicious actors
 * Argon2id will continue to be expensive on GPUs and ASICs due to both memory
   and computation requirements

In-scope threats:

 * Enumeration attacks against common QSO parameters
 * QSO timing leakage from published QSL records, other venues
 * Spam/DoS via submission flooding
 * Malfunctioning nodes or clients

Out-of-scope threats:

 * Network takeover attacks (51% of validators)
 * Quantum computing threats
 * Side channel attacks
 * Nation-state attacks

With that said, there are several known areas of weakness:

1. Hash expense

   The time and memory requirements of the Argon2id hash algorithm are
   tunable, so that appropriate security choices can be made for each
   application using the hash.  See
   [RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4).
   A slower hash speed is better for security, as it lengthens the time
   required for enumeration attacks.  But a faster hash speed is better for
   user experience, as users will not want to wait a long time to upload their
   QSOs.

   An unusual constraint in our use case is that users are providing the hash,
   running on their local systems.  Additionally, the parameters have to be
   universal for everyone operating in the network in order to have hash
   collisions, which are required.

   Some users may be running this hash on a Raspberry pi with limited memory
   and CPU resources, while others may be running it on high end desktop
   computers with high powered CPUs and copious RAM.

   Where the use case is password authentication, the RFC recommends
   parameters that produce at least 500 ms hash computation time.  A hash
   taking about 500 ms on a high end desktop CPU would take about 10 seconds
   on a low end device like a Raspberry pi 3b.

   500ms per hash means 1.5 seconds per QSO (using three time buckets).  This
   yields a rate of 40 QSOs/minute, so it would take 25 minutes to hash 1000
   QSOs for upload.  On a high-end system.  To do the same task on a Raspberry
   pi 3b would take 8h 20m.  The usability of this system under that
   constraint would be frustrating for the average ham with an average
   computer, where it may take more than one second per hash.  I estimate that
   we should tune the hash parameters to take about 250 ms on an average
   machine.  That would be 750 ms per QSO, or about 80 QSOs per minute.  That
   would mean 12.5 minutes to hash a batch of 1000 QSOs.

   This makes logging on a device like a Raspberry pi *possible* but slow.  It
   weakens the security somewhat, but see discussion below for enumeration
   attacks.

2. The hash method is permanently fixed.

   Once the hash method and parameters are decided and in production, they are
   fixed and not modifiable for current QSOs.  So if it was found that the
   security of Argon2id was broken, and we needed to change the hash method or
   change parameters, we would be stuck with the QSO submissions up to that
   point.

   Even if we want to change the hash, in order to match older uploaded QSO
   submissions, the hash must not change for older QSOs.

   Therefore, the only method of changing the hash would be to set a date in
   the near future, and require that the hash method would change for all QSOs
   occurring after that date (the date of the contact, not the submission
   date).  Then users have a chance to upgrade and upload new QSOs in the new
   format.  But the old QSOs and any risk of their cryptographic model would
   still be present for QSOs before that date.  New submissions of old QSOs
   with an operating date before the changeover would still have to be
   submitted using the old algorithm.

3. Enumeration

   A potential weakness is the possibility for an attacker to enumerate all
   theoretically possible QSOs and produce hashes for each of them.  To make
   this impractical, an expensive hash algorithm is chosen, Argon2id.
   However, in the future it is possible that this expense is no longer a
   barrier and an attack could become practical.

   Let us compute the entropy of a standard QSO `match_string`:

   ```
   match_string = "call1|call2|band1|band2|mode1|mode2|sat|bucket_timestamp"
   ```

   For most countries, callsigns are typically in 1x2, 2x1, 2x2, 1x3, or 2x3
   formats.  Special event callsigns and other cases are being ignored for the
   purpose of this exercise.  The number of combinations of characters in
   these formats are:

   * 1x2: 26 * 10 * 26 * 26 = 175,760
   * 2x1: 26 * 26 * 10 * 26 = 175,760
   * 2x2: 26 * 26 * 10 * 26 * 26 = 4,569,760
   * 1x3: 26 * 10 * 26 * 26 * 26 = 4,569,760
   * 2x3: 26 * 26 * 10 * 26 * 26 * 26 = 118,813,760

   Summing this, we get 128,304,800 possibilities.  log2(128,304,800) yields 27
   bits of entropy per callsign.

   The number of popular bands is 12, if we count the worldwide bands between
   160m and 2m (inclusive).  That's about 4 bits of entropy.

   There are less than 8 popular modes over the last 30 years, with the vast
   majority being SSB, CW, FT8, RTTY, PSK, JT9, and JT65.  That's another 3
   bits of entropy.

   For timestamps, it will vary based on the bucket size.  For a 5 minute
   bucket size, there are 105,120 buckets in a (non-leap) year.  That's 17
   bits of entropy.  Do that over 16 years and it's another 4 bits.

   The total is: 27 + 27 + 4 + 3 + 17 + 4 = 82 bits for a full enumeration of
   the common form, in which `band2`, `mode2` and `sat` are empty.

   The optional fields widen that.  A second band value has 12 possible values
   plus `empty`, about 3.7 bits, and a second mode value 8 plus `empty`, about
   3.2 bits, so enumerating both cross-band and cross-mode contacts adds about
   7 bits and takes the total to about 89.  Satellite names add a few bits
   more.  The estimates below use the narrower 82-bit common form, so they are
   conservative.

   If the attacker only wants to enumerate his own possible QSO matches, take
   27 bits off and we get 55 bits (62 with the optional fields).  The callsign
   space can be both expanded with prefixes, suffixes and other formats, and
   it can be narrowed by limiting the QSOs to a particular target region.

   With current fast systems, expect about 100 ms to compute a hash.  It would
   take 114 million years to enumerate 2^55 opposing QSOs.  At that rate,
   trying to enumerate the full 2^82 data set would take 15.3 quadrillion
   years.

   Consider a future where Argon2id with our parameters takes 1 μs to compute
   a hash (100,000x faster than current systems), it would take 2^55
   microseconds (1142 years) to enumerate an attacker's opposing QSOs.
   Enumerating the entire 82-bit space at that rate would take 153 billion
   years.

   Again, this is a naive approach where the attacker doesn't do anything to
   narrow the search space.  Limiting the search space to only valid ITU
   prefixes and valid callsigns for each region would change these
   calculations greatly, but I expect that most enumeration attacks will
   remain impractical (but not impossible) due to the size of the search space
   and the expense of the hash.

   Note that using your own callsign and a single other callsign makes
   enumeration of all time slots, modes and bands possible in a
   not-unreasonable amount of time (< 1 year without parallelization).  This
   is not ideal, but considered to be acceptable as it would likely only net
   the attacker a single QSL, and would require the other station to have a
   known busted callsign or other mistake in their log.  This is considered
   unlikely except in cases where there is information leakage on other
   platforms (see below).

4. Information leakage via other platforms

   As discussed in the [Clublog](#clublog) and [eQSL](#eqsl) sections above,
   other platforms do not have fully blind matching like LoTW and this design
   maintain.  Because of that, it's possible to reduce the search space or
   create a QSO submission to this system based on information seen on these
   other platforms.

   I'm not sure a solution to this is possible as long as these other
   platforms continue to operate in this manner.

5. Spam prevention

   Since user data is provided in an opaque manner, it is possible for a
   malicious actor to use the network for data storage or file transfers or
   some other opaque purpose.  Since the spammer would never expect to have a
   hash collision, the data would eventually become purged, but if the
   malicious user is uploading data faster than it is purged, the network
   could still become overwhelmed.

   The project will have to examine options for how to prevent spam, junk or
   DoS attacks.  Message origins will have to be tracked carefully.

   It is important that clients are not given methods to query/retrieve
   particular QSO records, so that the network is not used for message passing
   or bulk storage without the expense of becoming a node.

6. Malfunctioning clients or nodes

   It is possible that malfunctioning clients or nodes may be present in the
   system.  As such, each node should keep a score on the correctness of peer
   and client actions.  If a client or peer is deemed consistently incorrect,
   it should become banned from the network.  Spam is a subset of this.

## Part 6: The Proof of Concept

Prerequisites (Debian):

```
apt-get install python3-argon2 python3-cryptography
```

Prerequisites (pip):

```
pip install argon2-cffi cryptography
```

### Submission generator

The [dqvn_generator.py](dqvn_generator.py) script will generate QSO submission
records in a `dqvn_subs/` directory.  Each file is a JSON corresponding to a
single QSO record, with multiple hashes to account for timestamp bucketing.
Structure is as above.

Sample output:

```
$ ./dqvn_generator.py
QSO: K1ABC -> W2DEF -- 20M SSB 2026-04-10T12:01:00
QSO: W2DEF -> K1ABC -- 20M SSB 2026-04-10T12:06:00
QSO: G3XYZ -> K1ABC -- 40M FT8 2026-04-10T12:00:00
QSO: JA1HJK -> W2DEF -- 20M FT8 2026-04-10T12:00:00
Generated 4 submissions in dqvn_subs/
```

The [dqvn_validator.py](dqvn_validator.py) script will read in the submitted
JSON files and look for hash collisions, then performing a QSO match, decrypt,
validation and then publishing a QSO record.

Sample output:

```
$ ./dqvn_validator.py
Loaded 4 submissions. Scanning for matches...
MATCH FOUND: K1ABC <-> W2DEF on 2026-04-10: 20m SSB
  Awards entities provided by K1ABC: {'dxcc': 'USA', 'state': 'CT'}
  Awards entities provided by W2DEF: {'dxcc': 'USA', 'pota': 'US-2001', 'state': 'NY'}
Found 1 matches for QSOs
```

## Part 7: Network design

### Overview

The network core will consist of a number of validation nodes, which anyone
can run and join the network to contribute to QSL validation.  Various clients
will be able to connect to nodes in order to upload QSO submissions and to
query the nodes for QSL information.

Messages will be passed between validation nodes in order to propagate through
the network.  A message will consist of a header and payload.  The header will
contain metadata that may be altered as the message proceeds through the
network.  The payload will be unaltered.

The validation nodes will auto-shard to allow scaling.  The nodes will
reorganize and rebalance the sharding as needed.

Clients will connect to the nodes to submit QSOs and perform queries.

There will be a production ("main") network and a "test" network.
Additionally, developers may run a private network for development purposes
("dev").  Each network type will have a different default port, so that a main
instance and a test instance can easily run on the same host.

### Peer discovery (bootstrapping)

Both nodes and clients will use the same mechanism to initially connect to the
network.  Both nodes and clients will keep a cache of peers and their
statuses, tracking whether successful connections have been made in the past.

When a node or client does not have a cache of peers, or the cache of peers is
exhausted without a connection, then a bootstrapping method will be used as
follows:

#### IRC network

An IRC network connection to a large and well-resourced IRC network will be
made, with nodes and clients joining a well-known channel, such as
`#dqvn-peers-main` or `#dqvn-peers-test`.  Nodes will use a nickname
consisting of a base64 encoding of their public IP address and port, with
base64 symbols using the "URL" encoding symbol set.  If a node has multiple
public routable addresses (e.g. IPv6 and IPv4), the node will make one
connection to the IRC network for each address.

When a node connects to the IRC network, the node should decode all valid IRC
nicks in the channel to get a list of IPv4 and IPv6 addresses to connect to.
Those should then be cached in the local peers list.  No IRC chat messages are
required to be exchanged.

The proposed node nickname format is `__[base64]`, with the longest base64
value being 25 characters (encoding of 18 bytes binary, consisting of 128 bits
for IPv6 address and 16 bits for port).  The base64 symbols will be
substituted as follows: `/` to `_`, `+` to `-`, with `=` omitted ("Base64URL"
encoding, see
[RFC 4648 §5](https://datatracker.ietf.org/doc/html/rfc4648#section-5)).

Clients can make the same IRC connection to discover nodes.  When clients
connect to the IRC network, their nicknames must use a different format that
does not have the leading double underscore.  Once a client gets a list of
peers, the client may disconnect from IRC, as the connection is no longer
needed.

#### DNS seeds

If the IRC connection is not successful, the client or node may fall back to
using DNS-based peer discovery.  Similar to bitcoin core, there will be a list
of seed IP addresses sent as an A record or AAAA record in response to a query
against a list of well-know DNS addresses.  The client will then attempt to
connect to each peer on it's default port.  Default port will vary by network
(main/test).

Ideally these DNS seeds should be updated automatically by some mechanism, but
will likely be manually maintained initially.

#### Build-time IP address fallback

During build, a list of peer IP addresses and ports should be discovered and
added to the binary.  If the IRC and DNS methods both fail, the client or node
should fall back to this list.

### Validation nodes

Validation nodes will connect to each other, up to a maximum number of
connections.  They will pass messages between them, and message headers will
be altered to provide a message relay path as nodes are traversed.  This will
be used for several purposes: 1) to prevent messages recirculating through the
network; 2) to provide accountability for message origins; 3) to allow
response message source routing for some kinds of messages.

Nodes will accept client connections, allow clients to submit QSO records and
request QSL records.  Nodes will publish QSL records to the network (nodes and
clients) as they happen and will respond to QSL record requests as clients
make them.

As new validation nodes are brought online, they will have to synchronize with
existing nodes.  To do so, they will have to connect directly to a node of the
same shard and request the necessary data.  Synchronization must happen on a
one-on-one basis instead of being relayed across the network to prevent
unnecessary network traffic to the other nodes.

#### Sharding

In order to scale to hundreds of millions of QSOs, nodes will self-organize
into shards by bitmasks on the match hash.

Shard state will consist of two values, the shard bitmask and the shard value,
which both operate on the MSB of the match hash.  16-bit values were chosen to
allow up to 65536 different shards as the network scales.  So bitmask 0x0000
would cover the entire network.  But bitmask 0x8000 would shard the network
into two pieces, one piece with shard value 0x0000 and the other with shard
value 0x8000.  Likewise consider a bitmask of 0xC000, which would shard the
network into four pieces.  See the following table:

| Pieces | bitmask hex (binary)         | shard value hex (binary)     |
| -----: | ---------------------------: | ---------------------------: |
|      1 | 0x0000 (0000'0000'0000'0000) | 0x0000 (0000'0000'0000'0000) |
|      2 | 0x8000 (1000'0000'0000'0000) | 0x0000 (0000'0000'0000'0000) |
|      2 | 0x8000 (1000'0000'0000'0000) | 0x8000 (1000'0000'0000'0000) |
|      4 | 0xC000 (1100'0000'0000'0000) | 0x0000 (0000'0000'0000'0000) |
|      4 | 0xC000 (1100'0000'0000'0000) | 0x4000 (0100'0000'0000'0000) |
|      4 | 0xC000 (1100'0000'0000'0000) | 0x8000 (1000'0000'0000'0000) |
|      4 | 0xC000 (1100'0000'0000'0000) | 0xC000 (1100'0000'0000'0000) |
|      8 | 0xE000 (1110'0000'0000'0000) | 0x0000 (0000'0000'0000'0000) |
|      8 | 0xE000 (1110'0000'0000'0000) | 0x2000 (0010'0000'0000'0000) |
|      8 | 0xE000 (1110'0000'0000'0000) | 0x4000 (0100'0000'0000'0000) |
|      8 | 0xE000 (1110'0000'0000'0000) | 0x6000 (0110'0000'0000'0000) |
|      8 | 0xE000 (1110'0000'0000'0000) | 0x8000 (1000'0000'0000'0000) |
|      8 | 0xE000 (1110'0000'0000'0000) | 0xA000 (1010'0000'0000'0000) |
|      8 | 0xE000 (1110'0000'0000'0000) | 0xC000 (1100'0000'0000'0000) |
|      8 | 0xE000 (1110'0000'0000'0000) | 0xE000 (1110'0000'0000'0000) |
|   etc. | | |

When the number of peers within a shard meets a threshold, the shard may split
into two groups, and the peers will choose at random whether to join the bit
`0` shard or the bit `1` shard.

If too few nodes exist in a shard, the shards may join together.

When the sharding becomes unbalanced within the network, nodes may move
between shards.

Sharding decisions must occur by vote on the network.

For synchronization after a sharding change, nodes must connect directly to
a node in the target shard.

Initial versions will not support sharding.

### Clients

Clients must use the same peer discovery logic as the nodes to find a node to
connect to.  Once connected, it may query the node and get a list of other
nodes that it may cache for future connections.  Clients should not connect to
more than one node.  Clients should disconnect from IRC once connected to a
node.

## Part 8: The Components

There will be four main components for the project, described as follows:

### Client library

A library with C bindings (for portability) that will allow someone to submit
QSOs into the validation network, query the validation network for QSL
results, and listen to live QSL results from the validation network.  It will
handle things like:

1. Connecting to the network
2. Trusted QSL (LoTW) key import
3. Key management
4. ADIF import
5. Generating QSO submission (hashing, signing, etc.)
6. Sending QSO submissions to the network
7. Receiving QSLs generated by the network
8. Receiving award status changes from the network

This library will be suitably licensed so that it may be integrated into a
wide variety of software. (BSD, LGPL, ?)

### Client command line tool

A command line tool that uses the client library, will work across platforms,
and provide a basic interface to the network.  It will allow a user to do
things like:

1. Key management
2. Import ADIFs
3. Location/Awards management
4. Submit QSOs
5. Recording validated QSLs generated by the network
6. Recording awards status generated by the network

### Validation node

The validation nodes will be designed to run as a daemon, and will provide a
docker container and debian build to allow it to be deployed easily.  It
should be cross-platform, but Linux primarily.  Other platforms will be
supported as testing environments and maintainers become available.

It must do things like:

1.  Be discoverable
2.  Periodically look for additional nodes to connect to
3.  Track reputation of peers, reject peers that have been spammers, making
    errors, etc.
4.  Handle client connections
5.  Handle node to node connections
6.  Share data/messages between nodes via gossip protocol
7.  Reject data/messages from spammers or otherwise invalid messages
8.  Provide historical messages to new nodes joining the network
9.  Node network auto-sharding, rebalancing
10. Handle client QSO submissions
11. Look for hash collisions
12. Validate that QSOs match and generate a QSL record
13. Publish QSL records to the network
<!-- 14. Track awards progress based on QSL records, publish award progress updates -->

### Web interface

A read-only web interface will be provided as part of the project.  It will
provide an HTTP/JSON API and rudimentary user interface for queries of QSL
records, award status, network health and node status.

As far as the network goes, this component will act just as any other client.

## Part 9: The Protocol

See [protocol.md](protocol.md).

## Part 10: The Roadmap

### Milestone 0: Initial Setup -- DONE

 * Git repos for each component
 * Decisions on programming language for each component
 * Decisions on license for each component
 * Build system, build dependencies, CI pipelines

### Milestone 1: Basic QSO signing -- DONE 2026-08-11

 * Command line client:
   * Produce signed QSOs based on input from a simple local data like PEM
     file, JSON or CSV
   * Timestamp quantization
   * Output written locally
   * Keypair management
   * Unit test crypto signing

### Milestone 2: Node daemon infrastructure -- DONE 2026-08-12

 * Node:
   * Run as a daemon (startup, shutdown, signal handling)
   * Logging
   * Listen on a TCP port (discarding traffic)
   * Unit testing framework

### Milestone 3: Peer discovery and bootstrapping -- DONE 2026-08-21

 * Nodes join IRC network for peer registration
   * Node must determine all public IP addresses being listened on
 * Clients connect to IRC network for node discovery
 * Configuration file shared between node and client
 * Both nodes and clients cache peers locally
 * DNS seed fallback
 * Hardcoded IP fallback

### Milestone 4: Connections -- DONE 2026-11-25

 * Formalize message framing, headers, transport
 * Formalize connection message sequence between client and node
 * Connection authentication/handshake
 * Node handles connection messages, responds
 * Propagate node network to clients
 * Client periodically requests a list of node peers
 * Node provides client a peer list of nodes to connect to
 * Client caches list of nodes from IRC and from node peers, to be used for
   later connections

### Milestone 5: QSO submissions -- DONE 2026-12-20

 * Add placeholder values for cross-band, cross-mode and satellite support in the match string -- DONE
   * Fixed eight-field format: `call1|call2|band1|band2|mode1|mode2|sat|bucket_timestamp`
   * Call1 < Call2, so Call1 is first, so do Call1's perspective: `|80m|40m|`
   * Without cross-band, just one: `|80m||`
   * Without cross-mode, just one: `|SSB||`
   * Satellites are also usually cross-band, but only include the uplink frequency (each station's TX freq).
       Add a `via sat` field: analog to `SAT_NAME` in adif, normalized
     * Empty string for terrestrial/ionospheric/EME QSO
   * Trailing `|` characters are stripped before hashing
 * Formalize messages for QSO submission: `qsoSubmission_v1` (renamed from `qso_v1`) -- DONE
   * Plus `qsoSubmissionAck_v1`, `callsignSigningKey_v1`, and the sync pair below
 * Client sends QSO submissions to node -- DONE (`dqvn-client submission`, one QSO per invocation)
   * Client generates and keeps a per-callsign keypair -- DONE (`client.callsignKeyDir`, private 0700/0600)
   * Uses initialTtlMultihop from config to set TTL -- DONE
   * Publishes the callsign signing key in `callsignSigningKey_v1` before the submissions -- DONE
   * Waits for ACK/NACK/error answers and keeps a local submission record -- DONE
   * Batch QSO input file and a `submit` command -- DEFERRED (M7 ADIF/LoTW work)
 * Node:
   * Accept messages for QSO submission -- DONE (structural validation, DQ8)
   * ACK client with `qsoSubmissionAck_v1` -- DONE (ACK/NACK; rejections as `error_v1`)
   * Stores submission records on disk (see [docs/hash-storage.md](hash-storage.md)) -- DONE
     * Sparse Merkle tree over 16-bit buckets, bucket files, checkpoint plus journal, no fsync in
       the submit path (DQ3), space bounds enforced
   * Passes submission messages to other peers -- DONE (broadcast flood with TTL and `seenBy`)
 * New nodes synchronize submissions from existing nodes -- DONE
   * Merkle Tree for synchronization -- DONE (root probe, subtree compare, paginated bucket fetch)
   * Must be consistent across the network -- synchronization and split brain problems -- DONE
   * Must allow for network self-correction if a node loses a submission -- DONE (on-connect,
     periodic, reverse sync and gap repair)
   * New messages to support this: `submissionsSyncReq_v1`, `submissionsSyncResp_v1` -- DONE
 * Operator tooling -- DONE: `dqvn-node-remote` and `dqvn-node-store`;
   see [docs/store-operations.md](store-operations.md)
 * IRC Client: add basic TLS support (unauthenticated) -- DEFERRED (not implemented in M5; design in
   [docs/irc-tls.md](irc-tls.md))
 * Deferred to later milestones: match validation, QSL generation and client QSL persistence (M6);
   ADIF/LoTW import, satellite accepted-name alias list and batch submission (M7); trust, rate
   limiting, eviction/retention and disqualifications (M8/M14); versioned award updates (M10);
   sharding and shard move/export (Release 2.0); source-route discovery from peers (future work)

### Milestone 6: Validation -- DONE 2026-12-28

 * Client subscription to topics: QSL messages by callsign(s)
 * Nodes implement collision detection on QSOs in hash table
 * Nodes validate QSOs cryptographically, generating QSL records
 * Nodes publish/broadcast de-duplicated signed QSL records to clients and node peers
 * Nodes store QSL records
 * Node's submission data store must indicate a QSL was produced to prevent unnecessary re-verification.
 * Clients receive QSL records and store
 * Clients receive QSL signatures from nodes and store
 * Clients can request new QSL records/signatures after a given time (e.g. the time of their last qsl), to
   catch what happened while they were offline.  Maybe one hop request to get QSLs from node they are
   connected to, but broadcast to collect QSL signatures from other nodes?
 * New nodes synchronize QSLs from existing nodes?  They can accept valid QSLs from other nodes, and all
   signatures.  But they don't actively seek synchronization. Nodes should generate their own QSLs based on
   the shared submission merkle tree state.  When they do, they can publish to the network.

### Milestone 7: ADIF, LoTW integration, NAT traversal

 * Clients to import signed keys from LoTW?
 * Nodes to recognize signed LoTW keys as trusted
   * Nodes have ARRL CA root cert pubkeys?
   * Nodes verify LoTW cert chain
   * Nodes verify LoTW attestation per callsign
   * Method to pull secret key from LoTW and use it to sign a callsign key
 * Nodes only sign QSL records when both sides are trusted?  No, various trust levels.
 * Nodes to published QSL records as "untrusted" if insufficient trust
 * Clients load ADIF logs for QSO submissions
 * NAT traversal: UPnP IGD, NAT PMP, PCP (RFC 6887), TURN relays
 * Default network is set to "test"
 * ***Early access release***

### Milestone 8: Peer network resilience, trust model

 * Nodes cross-check QSL results from peers, demote trust when invalid
 * Trust rating for QSO signing keys (Web-of-Trust)
   * Signed LoTW keys trusted initially
   * Increase trust upon match with trusted key
   * Trust threshold to become trusted
   * When key becomes trusted, nodes go back and sign old QSLs
 * Detect and ban malicious nodes
 * Detect and ban malicious clients
 * Rate limiting
 * Method to clean out old untrusted cruft from the tree, but set the thresholds high so that
   it gives the platform a chance to take off.

### Milestone 9: Award submissions

 * Client has location/award configurations, saved locally
 * ADIF parsing pulls location/award information from QSO records
 * Client QSO submissions have location data used for awards (DXCC, Zones,
   Grids, State/Province, County, IOTA, SOTA, POTA, etc.)
 * Client publishes award data based on QSL records, with signatures
   * DXCC
   * DXCC per band
   * DXCC per mode (phone/cw/digital)
   * CQ WAZ
   * CQ WPX
   * WAS
   * WAS per band
   * WAS per mode
   * VUCC grids
   * VUCC per band
   * FFMA
   * County hunters

### Milestone 10: Versioned QSO submissions

 * Client can update a QSO to change it's award information, but not the core
   matching fields; if core fields are changed, it's considered a different
   QSO.
 * Client keeps a record of it's QSO submissions, and if the match hash already
   was submitted, it creates a new QSO version
 * Node accepts new versions of QSOs, stored along side existing ones
 * Node rejects QSO submissions with a version number that already exists
   * This is part of the match hash collision detection process
 * QSL generation uses most recent version of QSO
 * If a QSL has already been generated, a new QSL will be generated upon QSO
   upload with updated award information

### Milestone 11: Cross-platform deployments/builds, Alpha release

 * IRC Client: add full CA-verified TLS support, obtaining certificates from OS store
 * Docker container for node
 * Debian package builds for lib, node, client (amd64/arm64)
 * Linux appImage
 * Support for MacOS command line (needs maintainer)
   * MacOS installable package / BREW?
 * Support for Win64 command line (needs maintainer)
   * Windows installable package (unsigned)
 * ***ALPHA RELEASE***

### Milestone 12: Award tracking

 * Changes based on alpha feedback
 * Client enhanced for basic award tracking (DXCC, WAS, WAZ, etc.)
   * e.g. 32 out of 50 states for WAS, etc.
 * Client queries nodes for QSL information
 * Nodes respond to QSL queries

### Milestone 13: REST API, web interface

 * Design HTTP/JSON REST API for querying QSL records, award status, node
   status/health, network status/health
 * Web interfaces joins the peer network and acts as a node?
 * Implement a lightweight web interface to query the API

### Milestone 14: Network hardening and testing

 * Address spam/DoS threat scenarios: traffic analysis, rate-limiting, etc.
 * Integration stress tests (submit large number of QSOs) for scale
 * Validate behavior under attack conditions
 * Expunge old untrusted records
 * Security audit

### Milestone 15: Public Beta #1 on the `test` network

 * Extensive documentation
 * Binaries and deployments tested
 * dqvn.org domain registration and test dns seeds, irc host?
 * Default network is set to "test"
 * ***BETA RELEASE***

### Milestone 16: Learn lessons from beta

 * Changes based on beta feedback
 * Repeat beta releases as needed

### Milestone 17: Production-ready network

 * Deploy a few nodes hosted in different places
 * Publish hardware and software requirements for nodes and clients
 * Network monitoring, logging, required hooks
 * dqvn.org `main` dns seeds

### Release 1.0 on `main` network

 * Default network is set to "main"
 * As needed

### Release 2.0

 * Network sharding
   * Hash-based sharding algorithm
   * Join/split based on metrics like CPU load, number of clients, number of
     hashes on node
   * Implement direct-to-node shard data synchronization
   * Test auto-scaling and auto-sharding
 * Specialized client that accepts connections via high speed packet radio for
   qso submissions only (no session, no pings), but connects to a node like any
   other client.
   * User side must retain signing key and deliver properly formatted
     submissions via packet.
   * User-local client still does key management, adif import, hashing,
     signing.  It just adds delivery out to a packet interface.
   * KISS port
   * AGWPE port
   * Data2G/Vara/Mercury support
 * Browser-based client
   * Webassembly (wasm) for fast client-side hashing?
   * Websocket for connection to nodes?  Or just a stub client like packet?
 * Cross-band, cross-mode or via satellite
 * Localization: Spanish, Japanese, German, Italian, Russian, Chinese, Portuguese, Ukrainian, Korean
   * Counts in lotw csv:
     * Spanish:
       * EA:  8411
       * XE:   720
       * TG:    76
       * HR:   104
       * YS:    55
       * YN:    65
       * TI:   259
       * HP:   161
       * CM:   428
       * HI:   202
       * KP4:  715
       * LU:  2004
       * CP:    21
       * CE:   766
       * HK:   633
       * HC:   197
       * ZP:    73
       * OA:   127
       * CX:   221
       * YV:   879
       * 3C:    20
       * +++: 16137
     * Japanese:
       * JA: 11665
     * German:
       * DL:  9633
       * OE:  1405
       * +++: 11038
     * Italian:
       * I:   8262
     * Russian:
       * UA:  7538
     * Chinese:
       * BY:  5579
       * BV:   235
       * +++: 5814
     * Portuguese:
       * PY:  4073
       * CT:  1644
       * +++: 5717
     * Ukrainian:
       * UR:  2178
     * Korean:
       * HL:   617
