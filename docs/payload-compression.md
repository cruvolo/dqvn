# Payload Compression Analysis: Adding Deflate Support to DQVN

## Overview

This report evaluates adding deflate-based compression to DQVN message payloads via
a new optional header field `payload-encoding`.  Two encoding values are proposed:

- `"base64"` -- the current scheme: raw JSON bytes base64-encoded (default when
  field is absent, backward compatible).
- `"deflate,base64"` -- raw JSON is deflate-compressed first, then base64-encoded.

The `payload-encoding` field is **only present when the encoding is not the default**.
Messages using plain base64 carry no extra header overhead.  This design preserves
backwards compatibility: existing implementations that never look at `payload-encoding`
will treat every payload as plain base64, which is correct.

## Methodology

For each message type, a realistic payload JSON was constructed matching the protocol
specification examples.  Sizes were computed for four representations:

- **raw** -- compact JSON (no whitespace), bytes
- **b64** -- raw base64-encoded
- **defl** -- raw deflate-compressed (zlib level 9, no header/trailer)
- **dB64** -- deflate-compressed then base64-encoded

Two metrics are reported:

- **Dpay** (delta payload) = b64 -- dB64, the change in the payload field's wire size
  when deflate is applied.  Positive means deflate is smaller.
- **Dwire** = Dpay -- 40, the net per-message wire savings after accounting for the
  `,"payload-encoding":"deflate,base64"` header field overhead (~40 bytes).
  Positive means the message as a whole is smaller with deflate enabled.

## Message Type Catalog

| Message Type         | Category     | Typical Size                     | Frequency |
|----------------------|--------------|----------------------------------|------------|
| ping_v1 / pong_v1    | Heartbeat    | 16B raw / 24B b64                | Very frequent (every ~60s per connection) |
| error_v1             | Error        | 99-182B raw / 132-244B b64       | Rare (error conditions) |
| goodbye_v1           | Connection   | 147B raw / 196B b64              | Per disconnect |
| nodeDiscoveryReq_v1  | Discovery    | 15B raw / 20B b64                | Once per connection |
| subscribeReq_v1      | Subscription | 74-434B raw / 100-580B b64       | Per subscription (may be large with many callsigns) |
| subscribeResp_v1     | Subscription | 55B raw / 76B b64                | Once per subscription |
| clientHello_v1       | Handshake    | 229B raw / 308B b64              | Once per connection |
| nodeHello_v1         | Handshake    | 1097B raw / 1464B b64            | Once per connection |
| qsoSubmission_v1               | Submission   | 663-1942B raw / 884-2592B b64    | Frequent (submissions) |
| nodeDiscoveryResp_v1 | Discovery    | 3.2-32KB raw / 4.3-43KB b64      | Once per connection (large with many nodes) |
| qsl_v1               | Notification | 259B-8.2KB raw / 348B-10.9KB b64 | Moderate (grows with signatures) |

## Detailed Measurements

```
Message                      raw     b64    defl    dB64    Dpay         Dwire
-----------------------------------------------------------------------------
ping_v1                       16     24      18      24     +0B (  0%)   -40B (-167%)
pong_v1                       16     24      18      24     +0B (  0%)   -40B (-167%)
error_v1 (short)              99    132      94     128     +4B (  3%)   -36B ( -27%)
error_v1 (full)              182    244     148     200    +44B ( 18%)    +4B (  +2%)
goodbye_v1                   147    196     132     176    +20B ( 10%)   -20B ( -10%)
nodeDiscoveryReq_v1           15     20      17      24     -4B (-20%)   -44B (-220%)
subscribeReq_v1 (1 pat)       21     28      23      32     -4B (-14%)   -44B (-157%)
subscribeReq_v1 (4 pat)       74    100      58      80    +20B ( 20%)   -20B ( -20%)
subscribeReq_v1 (40 pat)     434    580     162     216   +364B ( 63%)  +324B ( +56%)
subscribeResp_v1              55     76      39      52    +24B ( 32%)   -16B ( -21%)
clientHello_v1               229    308     188     252    +56B ( 18%)   +16B (  +5%)
nodeHello_v1                1097   1464     666     888   +576B ( 39%)  +536B ( +37%)
qsoSubmission_v1 (min 1 var)           379    508     281     376   +132B ( 26%)   +92B ( +18%)
qsoSubmission_v1 (small 3 vars)        663    884     305     408   +476B ( 54%)  +436B ( +49%)
qsoSubmission_v1 (standard ~2KB)       910   1216     404     540   +676B ( 56%)  +636B ( +52%)
qsoSubmission_v1 (full awards)        1942   2592     644     860  +1732B ( 67%) +1692B ( +65%)
ndResp_v1 (10 nodes)        3242   4324     363     484  +3840B ( 89%) +3800B ( +88%)
ndResp_v1 (32 nodes)       10370  13828     568     760 +13068B ( 95%)+13028B ( +94%)
ndResp_v1 (100 nodes)      32403  43204    1178    1572 +41632B ( 96%)+41592B ( +96%)
qsl_v1 (0 sigs)              259    348     153     204   +144B ( 41%)  +104B ( +30%)
qsl_v1 (5 sigs)             1645   2196     389     520  +1676B ( 76%) +1636B ( +74%)
qsl_v1 (10 sigs)            2855   3808     407     544  +3264B ( 86%) +3224B ( +85%)
qsl_v1 (32 sigs)            8179  10908     487     652 +10256B ( 94%)+10216B ( +94%)
```

## How Deflate Compression Behaves on DQVN Payloads

Deflate works by finding repeated byte sequences and encoding them as short
references to previous occurrences.  Three patterns determine how well it performs
on DQVN messages:

### 1. Repeated key-value structure (all types)
JSON field names repeat in every message: `"id":`, `"userAgent":`,
`"publicKey":`, `"signature":`, etc.  Deflate builds a dictionary of these
quickly and references them after their first appearance.  This alone saves
30-40% on most messages.

### 2. Repeated sub-objects (nodeDiscoveryResp_v1, qsl_v1, qsoSubmission_v1)
The node discovery response contains an array of nearly-identical node records.
The first record's structure becomes the dictionary, and each of the remaining
31 records costs only a few bytes--the differences in ids, IPs, and
public keys.  Compression ratios of 89-96% result.  Similarly, qsl_v1's
`signedBy` array compresses from a linear O(n) structure to near-O(1) for
many signatures.

### 3. High-entropy payloads (qsoSubmission_v1 variant hashes, keyparts, ciphertexts)
Base64-encoded hashes and encrypted payloads look close to random.  Deflate
cannot compress these, but they comprise a minority of the message bytes.
The overall message still benefits from structure compression.

### 4. Tiny payloads (ping, pong, small requests)
Deflate's own overhead (a few bytes of Huffman table metadata) exceeds the
payload size.  These messages always grow, not shrink, under deflate.

## Threshold Analysis

Mirroring the table above by category:

| Net Dwire    | Category                 | Message Types |
|--------------|--------------------------|---------------|
| negative     | LOSS (never use deflate) | ping_v1, pong_v1, nodeDiscoveryReq_v1, subscribeReq_v1 (1-4 pat), subscribeResp_v1, error_v1 (short), goodbye_v1 |
| +1 to +59B   | MARGINAL                 | error_v1 (full), clientHello_v1 |
| +60 to +399B | GOOD                     | qsoSubmission_v1 (min 1 var), qsl_v1 (0 sigs), subscribeReq_v1 (40 pat) |
| +400B+       | STRONG                   | qsoSubmission_v1 (all realistic), nodeHello_v1, nodeDiscoveryResp_v1 (any n>3), qsl_v1 (any sigs) |

The crossover point where deflate becomes beneficial is approximately **200 bytes
raw payload** (~270 bytes base64).  Below this, the 40-byte header field overhead
is rarely recouped.  Above it, savings range from modest to transformative.

## Overhead Analysis

The only overhead is the header field itself:

```
,"payload-encoding":"deflate,base64"   39 bytes  (used on compressed messages)
```

When the field is absent, the encoding is `"base64"` by default.  There is no
per-byte overhead for the field name or constant string comparison.  The
decompression step is negligible for modern CPUs even on embedded/ARM hardware.

## Impact by Message Frequency

Wire savings alone don't tell the full story: message frequency matters.

```
Message Type      Frequency Model        Typical Payload     Savings per msg
-------------     --------------         ----------------   ----------------
ping_v1           per 60 sec / conn      none (excluded)    n/a
pong_v1           per 60 sec / conn      none (excluded)    n/a
nodeDiscoveryReq  once / conn            none (excluded)    n/a
nodeDiscoveryResp once / conn            32 nodes: 12.9KB   13.0KB saved
nodeHello_v1      once / conn            1.1KB raw         536B saved
clientHello_v1    once / conn            229B raw           16B saved
subscribeReq_v1   per subscription       74-434B raw        -20B to +324B
subscribeResp_v1  per subscription       55B raw            n/a (loss)
qsoSubmission_v1            per QSO submission     0.9-1.9KB raw     436-1692B saved
qsl_v1            per QSL notification   259B-8KB raw      104-10216B saved
error_v1          rare                   99-182B raw       n/a (loss/skip)
goodbye_v1        per disconnect         147B raw           n/a (loss)
```

### Connection lifecycle wire savings (32-node network)

```
1. nodeHello_v1                     536B
2. nodeDiscoveryReq_v1              none (loss, skip)
3. nodeDiscoveryResp_v1 (32 nodes)  13,028B
4. clientHello_v1                   16B (marginal, skip)
5. subscribeReq_v1                  -20B to +324B
6. subscribeResp_v1                 none (loss, skip)
7. qsoSubmission_v1 (per submission)          +636B to +1692B each
8. qsl_v1 (per QSL, 5 sigs avg)     +1636B each
--------------------------------------------
One-time handshake savings:         ~13,580B (nodeHello + ndResp)
Per QSO submission:                 636-1,692B
Per QSL notice:                     1,636B (5 signatures)
```

## Implementation Recommendation

### Policy: sender decides

The sender knows the payload size and can decide per-message whether to
compress.  A simple rule:

> If the raw JSON payload is 200 bytes or larger, use `"deflate,base64"`.
> Otherwise, omit the `payload-encoding` field (plain `"base64"` is implicit).

This covers all messages that show positive net wire savings while avoiding
overhead on the tiny messages where deflate hurts.  The threshold can be
tuned empirically after deployment.

### Message types that would use deflate

| Always benefit | `nodeHello_v1`, `nodeDiscoveryResp_v1`, `qsoSubmission_v1`, `qsl_v1` |
|---|---|
| Sometimes benefit | `subscribeReq_v1` (>~10 patterns), `error_v1` (full form) |
| Never benefit | `ping_v1`, `pong_v1`, `nodeDiscoveryReq_v1`, `subscribeResp_v1`, `goodbye_v1`, short error_v1, short subscribeReq_v1 |

### Edge cases to consider

1. **Encrypted/random payloads inside qsoSubmission_v1.**  The variant `payload` fields
   are encrypted opaque strings (high entropy).  Deflate cannot compress them.
   But they are short (50-80 bytes each) relative to the total qsoSubmission_v1 message
   (~1KB), which is dominated by structured JSON, the PEM key, and repeated
   key parts.  The overall compression of 49-65% shows that the structure
   savings outweigh the incompressible ciphertext.

2. **Very large nodeDiscoveryResp_v1 (~100+ nodes).**  At 100 nodes (43KB base64
   payload), deflate compresses to 1.5KB -- a 96% reduction.  For ham radio
   links with limited bandwidth, this is transformative.  The compression is
   also fast: deflate is linear in payload size.

3. **Relay nodes decompress/recompress.**  Since the payload is immutable
   during relay, a relay node that strips or re-sets the payload-encoding
   would break the signature.  The signature is computed over
   `hash(payload)` (the base64 string as it appears in the header), so
   **deflation must happen before signing, and the receiver must verify the
   signature against the base64 payload field, decompress after verification.**
   This is consistent with the existing design.

4. **Backwards compatibility.**  Old nodes that do not recognize
   `payload-encoding` will try to base64-decode a deflated payload, producing
   garbage, then fail on JSON parse.  They should return `error_v1` with
   `ERR_BAD_PAYLOAD_JSON` or a new error code.  If the goal is seamless
   interop, a capability negotiation in `nodeHello_v1` / `clientHello_v1`
   could declare compression support, and deflate would only be used when
   both sides support it.  Given that the protocol is early-stage, simple
   unilateral sender-decision with a fallback error may be acceptable.

5. **Latency.**  Deflate level 9 on a 1KB payload takes ~0.1ms on modern
   hardware; decompression is even faster.  Negligible for any DQVN use case.

### Alternative: no field, per-type compression

An alternative to the `payload-encoding` header field is to specify in the
protocol document that certain message types MUST use deflate and others MUST
NOT.  This avoids the header overhead entirely.  The cost is inflexibility:
a future message type or an outlier case for an existing type cannot choose
differently.

The `payload-encoding` field approach is more flexible and the overhead is
only incurred on messages that benefit from it, so it is the recommended
design.

## Interaction with stored decoded payloads

A separate change to bucket entry storage (gh issue #70) stores the decoded payload as a
JSON string `payloadStr` in place of the base64 `payload` field in a stored entry line.  That
work is out of scope for this document.

The two changes interact: `payloadStr` relies on the stored string bytes being the exact
wire payload bytes, so a frame signature (SHA-256 over the raw payload bytes, per
`protocol.md`) can be re-verified without re-serializing JSON.  If deflate is adopted,
the raw payload bytes are compressed binary rather than UTF-8 JSON, so they cannot be
stored in a JSON string `payloadStr`.  If both changes are wanted later, the stored
representation must carry the payload encoding and preserve the exact binary signed
bytes, or keep a binary-safe (base64) field for the raw payload.

## Conclusion

| Aspect | Finding |
|---|---|
| Net wire savings on large messages | 37-96% reduction (substantial) |
| Overhead on tiny messages | 10-167% increase (significant, but these are tiny messages) |
| Threshold for benefit | ~200 bytes raw JSON payload |
| Best candidates | nodeDiscoveryResp_v1 (96% at 32 nodes), qsl_v1 (94% at 32 sigs), qsoSubmission_v1 (52-65%), nodeHello_v1 (37%) |
| Worst candidates | ping_v1, pong_v1, nodeDiscoveryReq_v1, subscribeResp_v1 |
| Implementation cost | One header field + one compress/decompress call per message |
| Backward compatibility | Add `payload-encoding` field only when using deflate; absent = legacy base64 |
| Ham radio value | Very high -- shaving 13KB per connection handshake and 0.6-10KB per QSO/QSL is significant on low-bandwidth links |

**Recommendation: Add `payload-encoding` as an optional header field.  Senders
apply deflate when the raw payload exceeds ~200 bytes.  Receivers check for the
field; if absent, assume `"base64"`; if present, decompress after signature
verification.  This gives the largest savings on the messages that carry data
(nodeDiscoveryResp_v1, qsoSubmission_v1, qsl_v1) while adding zero overhead to the
frequent heartbeat and control messages that would not benefit.**
