# DQVN Protocol Draft

## The basics

DQVN will have two type of communications:

1. node to node
2. client to node

Nodes will listen on a TCP port for incoming connections, using the same port
for incoming clients and incoming nodes.

The connection must be unencrypted (clear text), as we wish to accommodate
connections over ham radio, where encryption to obscure content is not legal.

Each node or client will have an ID and keypair that is generated on first
use.  These will persist across connections.  The key for the client will be
different than the key for the callsign (used to sign QSOs).

Message payloads will be signed by the originator.  The signature validation
model will be "trust on first use" (TOFU).

Messages will be JSON formatted, using UTF-8 encoding.

Semantics of the message will vary by message type.

Messages will consist of a header, and a payload.  The payload will be
immutable as a message is passed through the network, but the header will
change.

Message type should be versioned.  Additive changes to a message type may occur
without changing the message type version.  Breaking changes to a message type
must result in a new version.  Request/response message type pairs must be
incremented in lock step, so that response version matches request version.

Each instance on the network will generate a unique ID on startup, and a key
pair.  This ID and key pair are mapped to the node/client and identify it
uniquely on the network.  The ID will be used in the src/dest fields of the
header, in source routing, seenBy, etc.  The key pair will be used for the
signature.

An ID is namespaced by the kind of component it names: a node ID begins with
`N_`, a client ID with `C_`, and the rest is 1 to 32 alphanumeric characters
(`A-Z`, `a-z`, `0-9`).  The prefix says what kind of component may claim the
ID, so the two namespaces are disjoint.  A hello whose payload `id` differs
from its header `src`, or whose ID is in the other namespace, is refused.  IDs
appear in the `src`, `dest`, `sourceRoute`, and `seenBy` header fields and in
`msgId`.

An identity public key travels as a P-384 (secp384r1) SubjectPublicKeyInfo PEM.  P-384 is
the only identity algorithm: node keys, client keys, and callsign keys are all P-384.  RSA
keys are used for LoTW certificates only and are never an identity key, so a hello whose
`publicKey` is empty, not parseable, or an algorithm other than P-384 is refused exactly as
any other invalid hello: the connection is closed immediately without an `error_v1` or
`goodbye_v1`, and the reason is logged (see "Connection sequence").

A key reference on the wire is a fingerprint: base64url of the 32-byte SHA-256 digest of
the key's normalized 49-byte SEC1 compressed public-key point, always 43 characters.
Every P-384 key must be normalized to this form before fingerprinting, regardless of
whether its PEM/SPKI carries the compressed or uncompressed point.  The fingerprint is
over the 49-byte SEC1 value only.

A signature is the fixed 96-byte IEEE P1363 `r||s` form.  On the wire and in storage it is
base64url, always 128 characters.  Signatures are low-S canonicalized: the signer emits
`s <= n/2` (replacing `s` with `n - s` when it is larger), and the verifier rejects any
signature with `s > n/2`, where `n` is the secp384r1 curve order.  Signing is always
deterministic, using the OpenSSL `nonce-type:1` signature parameter; there is no
random-nonce option.  The ECDSA message digest is SHA-384; this is separate from the key
fingerprint, which is SHA-256 over the 49-byte SEC1 compressed point.  DER is used only
for key storage and PEM serialization (SPKI public keys and PKCS#8 private keys), never
for signatures on the wire or in storage.

Trust on first use (TOFU) identity pinning stores the received `publicKey` PEM text as an
opaque string and compares later presentations for exact text equality.  Fingerprint
normalization is separate from the pin comparison: the same P-384 key encoded with a
compressed versus uncompressed point has the same wire fingerprint and resolves through
fingerprint lookup, but the PEM text differs, so a returning node or client must present a
stable PEM spelling for its identity key.  A changed PEM spelling is a TOFU mismatch and
is refused.

### Framing

Each message is a single JSON object, serialized compactly (no whitespace
outside strings) and terminated by a single LF (0x0A).  A CR immediately before
the LF is tolerated and stripped, so CRLF line endings are accepted.  Compact
serialization is required: a message must contain no raw LF or CR bytes.  JSON
escaping already forces this for string contents (any embedded newline becomes
the two-character sequence backslash-n), and the base64 and PEM values in
payloads contain no raw line breaks in their encoded form, so no message
content can collide with the frame terminator.

A frame is one complete line: an LF-terminated run of bytes, at most 1,048,576
bytes (1 MiB) long including the terminator.  This is generous headroom: a
qsoSubmission_v1 is about 2 KB and a nodeDiscoveryResp_v1 with reqCount 32 is tens of KB.
If a future message type needs more, the constant is raised deliberately or the
data is chunked into a stream of frames rather than one oversized frame.

The receiving side must never accumulate more than the maximum frame length.  A
line that exceeds the maximum without a terminating LF is a framing violation,
as are a line that is not valid UTF-8 JSON, a line that is not a JSON object,
and a line with anything before or after the single JSON value.

A framing violation means the connection is likely dead: stop reading, close the
connection.  A framing violation (no frame parsed, so no msgId to correlate)
SHOULD still send an error_v1 response with errorNum `ERR_BAD_FRAME` and
inResponseTo set to null/empty before closing, to give the peer diagnostic
information.  Do not attempt to resynchronize on the same
connection.  Reconnecting is cheap for a legitimate peer, which only hits this on
a rare mid-message TCP reset; for a broken or hostile peer, the dropped connection
is exactly the desired outcome.  Semantic errors on well-formed messages (unknown
msgType, bad base64, network mismatch, and so on) are handled one layer up with
error_v1 and are not framing violations.

A peer that opens a connection and never completes a frame (or never sends the
hello) should additionally be reaped by a connection-level timeout, so
slowloris-style dribblers are bounded as well as large-frame senders.

Note: ***all base64 encodings in this project are actually base64url*** (see
[RFC 4648](https://www.rfc-editor.org/rfc/rfc4648.html#section-5)), with no
whitespace and no padding characters (no `=` at the end).

## Connection sequence

### Node to node

* TCP connection opens, listening node sends nodeHello_v1
* peer sends nodeHello_v1

Each side must validate the hello message received (structure, semantic, uniqueness for nonce and Id, etc.).
If there is a validation failure or an error processing the hello message on a node listener (inbound), the
connection must be closed immediately without an `error_v1` or `goodbye_v1` message being sent.  If there is a
failure on a dialing (outbound) client or node, an `error_v1` and `goodbye_v1` may be sent.  The listening
node must log the reported reason the connection is closed for diagnostic purposes.  When a connection is
closed silently without an error or goodbye, the reason for the failure must appear in logs.  This is to
prevent resource consumption by a malicious connection, and to prevent amplification attacks.  If a listening
node receives an error_v1 or goodbye_v1 before a hello message, the connection should be immediately closed.

After validation of the hello messages, the listening node then enters the
normal connection event handler, waiting for state change or requests from the
peer.  That the peer sent a nodeHello_v1 indicates the connection is
node-to-node and not client-to-node.

The connecting peer then should make the following requests:

* nodeDiscoveryReq_v1 -- to learn about peers on the network
* submissionsSyncReq_v1 -- to synchronize submissions with the peer (below)

After the responses to these requests are completed, then the two nodes should
have the same state and be in sync.

### Client to node

* TCP connection opens, listening node sends nodeHello_v1
* client sends clientHello_v1

Each side must validate the hello message received (structure, semantic, uniqueness for nonce and Id, etc.).
If there is a validation failure or an error processing the hello message on a node listener (inbound), the
connection must be closed immediately without an `error_v1` or `goodbye_v1` message being sent.  If there is a
failure on a dialing (outbound) client or node, an `error_v1` and `goodbye_v1` may be sent.  The listening
node must log the reported reason the connection is closed for diagnostic purposes.  When a connection is
closed silently without an error or goodbye, the reason for the failure must appear in logs.  This is to
prevent resource consumption by a malicious connection, and to prevent amplification attacks.  If a listening
node receives an error_v1 or goodbye_v1 before a hello message, the connection should be immediately closed.

After validation of the hello messages, the listening node then enters the
normal connection event handler, waiting for state change or requests from the
client.  That the peer sent a clientHello_v1 indicates the connection is
client-to-node and not node-to-node.

The connecting client should then make the following requests:

* nodeDiscoveryReq_v1 -- to learn about peers on the network
* subscribeReq_v1 -- to subscribe to QSL messages

The node will respond with `nodeDiscoveryResp_v1` and `subscribeResp_v1`.

## Keepalive

Ping/pong messages will be sent periodically.  By default, the listening node
will send a ping 60 seconds since the last valid message of any type.  The
connecting node/client will respond to the ping with a pong message.  If the
connecting node/client hasn't seen a ping from the node in 90 seconds, the
node/client will send a ping.

If either side doesn't receive a pong message within 30 seconds after a ping
message, the connection will be considered stale and reset.  No goodbye message
will be sent in that case.

## Header

Semantics:

* header may be altered as messages traverse from node to node
* `msgId`, `msgType`, `src`, `dest`, `issuedAt`, `expiresAt`, `nonce`, `payload` and `signature` must not be modified
* `msgId` must not be reused, ever; max 128 characters; must be ASCII printing characters other than `|` -- that
  is, `'!' <= c && c <= '~' && c != '|'`
* `msgType` indicates the payload message type, e.g. `nodeHello_v1`
* `ttl` must be decremented for each hop; if the value is over a maximum value (configurable), then the relayed
  message's `ttl` value may be significantly lower than the input message
* `dest` names the recipient.  Its legal values depend on the message's routing semantics; see "Routing
  semantics and dest" below
* `sourceRoute`, if present, must be an array of ids and must be popped as the message traverses hop to hop.  On a
  one-hop or broadcast message it has no meaning and must be absent, null, or an empty array; a null is accepted
  there as "no route".  On a source-routed message the field must be an array: an empty array means no hops
  remain, so the receiving component must be `dest`, and a null is `ERR_ROUTE_INVALID`.
* `seenBy` must be an array of ids and must never be null.  It must be appended to as the message traverses the
  network.  The originator seeds it with its own id and each hop appends its own, so the first entry must equal
  the header's `src` and the last entry must always name the component that last handled the message -- the peer
  it arrived from, at the moment it is received, and the sender, at the moment it is sent.  A message that would
  return to a component already named in `seenBy` is a routing loop: it must not be relayed and is dropped.  A
  wrong-typed, null, or empty `seenBy` is refused: `ERR_BAD_FIELD` for a present non-array (including null),
  `ERR_SEENBY_INVALID` for a list that is empty or does not start with `src`.
* `issuedAt` is required and contains the unix timestamp of the message origination.
* `expiresAt` is optional and contains the unix timestamp when the message becomes invalid
* `nonce` base64 of cryptographically random sequence of 16 bytes, never to be reused
* `signature` is required and is to be computed based on the following fields:
  * msgId
  * msgType
  * src
  * dest
  * issuedAt
  * expiresAt
  * nonce
  * hash(payload)

  `hash(payload)` is the SHA-256 of the payload *bytes* as they travel on the
  wire. That is, the bytes that are base64-encoded into the `payload` field, in
  the exact order and form the sender wrote them.  It is not the hash of the
  base64 value, nor a re-serialization of the decoded payload object.  JSON key
  order, insignificant whitespace, and the presence or absence of optional
  fields are all part of the signed bytes, so a receiver must hash exactly what
  it base64-decoded rather than round-tripping through its own serializer.  The
  signature therefore binds the transmitted payload: any change to those bytes
  -- including one that parses to an equal object -- invalidates it.

  The fields are concatenated in the order listed, with a single `|` between
  each.  Every field is guaranteed to be free of `|`: src/dest ids are
  alphanumeric, the timestamps are decimal integers, the nonce and payload hash
  are base64, `msgType` is a known protocol token, and `msgId` excludes the
  pipe by its header rule.  The signature input therefore cannot be re-split
  into a different set of fields.

### Routing semantics and `dest`

Every message type has one routing semantic, and `dest` -- and, for source routing, `sourceRoute` -- must be
consistent with it.  The rules apply to a frame a component receives and to one it sends.

* **Broadcast** (`qsoSubmission_v1`, `qsl_v1`, `callsignSigningKey_v1`): `dest` must be `*`.  A concrete `dest` would silently
  narrow the message to one recipient, so it is malformed and refused with `ERR_ID_INVALID`.
* **One hop** (`nodeHello_v1`, `clientHello_v1`, `ping_v1`, `pong_v1`, `goodbye_v1`, `nodeDiscoveryReq_v1`,
  `nodeDiscoveryResp_v1`, `subscribeReq_v1`, `subscribeResp_v1`, `submissionsSyncReq_v1`,
  `submissionsSyncResp_v1`): `dest` must name the component the message
  is addressed to.  A one-hop message received by a component other than the one it names is refused with
  `ERR_ID_INVALID`, and one must not be sent with `dest` `*`.  The one exception is a hello: a listening node
  sends its hello on accept before it has read the peer's hello, so it does not know the peer's id yet and
  uses `*`.
* **Source route** (`error_v1`, `qsoSubmissionAck_v1`, `keyReq_v1`, `keyResp_v1`): `dest` names the final
  recipient, which may be a node or a client, and must not be `*`.  A `keyReq_v1` or `keyResp_v1` must carry a
  non-empty `sourceRoute`.  When `sourceRoute` is non-empty:
  * the first entry is the current hop, the following entries are the remaining hops in order, and the last
    entry must equal `dest`;
  * no id may appear more than once.  A repeat is a loop;
  * no entry may name a component already listed in `seenBy`.  The message has already passed through that
    component, so routing through it again is a loop;
  * the number of entries may not exceed `ttl`, since every hop consumes one;
  * a component receiving the message must be the first entry (the next hop).

  A violation of a route rule is `ERR_ROUTE_INVALID`, except the `ttl` rule, which is `ERR_TTL_INVALID`.  An
  empty `sourceRoute` means the message has reached its final recipient, so a received source-routed message
  with an empty route must name the receiving component in `dest`, or it is refused with `ERR_ROUTE_INVALID`.

  A received source-routed message is delivered locally only when `dest` is the receiving component's own id.
  When `dest` is another component, the receiving node forwards the frame: it pops its own id from the head of
  `sourceRoute`, appends its own id to `seenBy`, decrements `ttl`, and sends the frame on the single connection
  that reaches the new head of the route.  This is a directed send, never the broadcast flood; a source-routed
  frame is never flooded.  The remaining route is passed through unchanged.  The same directed send reaches a
  client: the node holding the client's connection is the last hop, and after it consumes its own hop the
  client receives the frame with `sourceRoute` containing only the client's own id, equal to `dest`.  The
  client then accepts and delivers the frame locally under the rule above.  A frame addressed to a client that
  the node has no connection for is answered like any other missing next hop.

  When the next hop has no connection from this node, the frame is not forwarded.  The originator is sent an
  `error_v1` with `ERR_ROUTE_UNAVAIL` (116) along the return route described under "Established connection
  errors".  When the `ttl` cannot pay for the remaining route -- including when a relay clamps an oversized
  `ttl` to its configured maximum -- the frame is not forwarded, and the originator is sent an `error_v1` with
  `ERR_TTL_INVALID` (101) the same way.  A refused reply (`error_v1` or any `*Resp_v*` type) is never answered
  with another `error_v1`; when no return route can be built the failure is logged at error level and nothing
  is sent.

  A `sourceRoute` present on any other routing semantic is `ERR_ROUTE_INVALID`.  A route originates with the
  sender and is never added, extended, or replaced by a relay.

  `sourceRoute` is not part of the signature, so a relay on the path can rewrite it, and a receiver can hold it
  only to the structural rules above.  The authenticity of a message comes from its signature, and what is
  known of where it has been comes from `seenBy`, which each receiver checks against the connection the frame
  arrived on.

A sender must validate its own outbound frames before putting them on the
wire.  The frame must carry a `msgId` and well-formed `src`, `dest`, and
`seenBy` ids, a `ttl` greater than zero, a `nonce` that decodes to 16 bytes, a
non-empty `signature`, and a payload that is valid for its message type, and
`seenBy` must end with the sender's own id.  Its `dest` and `sourceRoute` must
also be valid for the message's routing semantics.

```json
{
  "msgId": "<unique id>",
  "msgType": "<string>",
  "src": "<id>",
  "dest": "<id>",
  "sourceRoute": [ "<id1>", "<id2>", "<id_n>" ],
  "seenBy": [ "<id1>", "<id2>", "<id_n>" ],
  "issuedAt": <unix time>,
  "expiresAt": <unix time>,
  "ttl": <int>,
  "nonce": "<string>",
  "payload": "<base64>",
  "signature": "<base64>"
}
```

A JSON object must not repeat a key, in the header or anywhere in the payload.
Parsers disagree about which occurrence wins (nlohmann/json keeps the last, some
keep the first), so a frame with a repeated key is resolved differently by
different implementations: one party would validate a value and act on another.
A repeated key within the same object is therefore a protocol error
(`ERR_DUPE_JSON_KEY`), and the recipient must not act on the frame.  The same
key name in two *different* objects -- two array elements, or the header and the
payload -- is not a repeat and is legal.

### Message types by connection kind

A message type may be valid on only one kind of connection, because the two kinds
carry different traffic.  A frame of such a type that arrives on the other kind is
refused with `ERR_UNEXPECTED_MSG_TYPE` (206) and is not acted on.  Within the one
kind, a type that only one end sends is refused the same way when it arrives from
the other end.

* **Node to node only** (`submissionsSyncReq_v1`, `submissionsSyncResp_v1`): sync is a
  node-to-node session, so a client connection neither sends nor receives them.  Either
  node of the connection may send them.
* **Client to node only** (`subscribeReq_v1`, `subscribeResp_v1`): a subscription belongs to
  a client, and a node does not subscribe to QSL notices.  Each half is one-way: the
  client sends `subscribeReq_v1` and the node sends `subscribeResp_v1`, so a request
  arriving at a client end or a response arriving at a node end is refused.

Every other type is valid on either connection, subject to its routing semantics.
The two hellos are not classified here: a listening node sends `nodeHello_v1` on
accept, before it knows which kind of peer it has, and the peer's own hello
settles that.

## Node Hello `nodeHello_v1` payload

Semantics: one hop, sent by listening node upon receiving a connection.  May
also be sent from node to node upon connecting.  A hello is the sender's own
identity claim and is never relayed: only the component it names as `src` may
send it (`ERR_SRC_MISMATCH` otherwise).

After a listening node sends a `nodeHello_v1` upon connecting, it waits up to
a configured time period (default 10 seconds) to receive a `nodeHello_v1` or
`clientHello_v1` in response.  If a valid hello message is not received in
that time period, the connection must be terminated.

Every `nodeHello_v1` must carry `networkParams`, and the object must have the
structure shown below: a non-empty `name` string, positive integer
`bucketSize_min` and `numBuckets`, and a `hashProfiles` array holding at least
one profile, each giving the years it covers (`first_year`, `last_year`), its
`algorithm`, and a `params` object.  The contents of a profile's `params` are
particular to the algorithm and are not otherwise constrained; fields beyond
those listed are allowed and ignored.  A node cannot compute a match hash
without a profile, so it has nothing to advertise when the array is empty.

Both the listening node and connecting component must validate networkParams.
A well-formed object is compared with the receiver's own network, year by
year, because a QSO's UTC year selects the profile that hashes it and two nodes
agree on a QSO's match hash only when they agree on the profile for its year:

- The `name` and the bucket geometry (`bucketSize_min`, `numBuckets`) must match
  exactly.
- Each side's profiles must cover their years contiguously: every year from the
  first profile's `first_year` through the last profile's `last_year` has exactly
  one profile, with no hole and no overlap.  A hole is a mismatch even in a
  future year, because the ratchet would otherwise not be a function of the year.
- For every year from 0 through the current UTC year, both sides must have a
  profile and the two must agree on `algorithm` and on the profile's `params`
  object in full (every element, whatever its name, so an algorithm whose
  parameters are named differently is compared just as well).  A year only one
  side covers, or a profile the two sides differ on, is a mismatch.
- Years after the current UTC year are the ratchet's not-yet-reached future.  A
  year both sides cover is compared as above, but a year only one side covers is
  not a mismatch: no QSO can carry its date yet.  Each such year is logged at
  "warn" level, naming the year, which side has no profile for it, and the
  profile that is present as compact JSON.  (A node may later ask its peers about
  years it has not been configured with; see `docs/todo.md`.)

A difference under any of those rules -- a different `name`, geometry, or
per-year profile -- is `ERR_NETWORK_MISMATCH` (200), and the connection is
terminated whether the receiver is a listening node or a dialer.  If there are
other differences to networkParams, the differences should be logged at "warn"
levels and the connection should continue.

The sharding fields are optional and hold the same 16-bit bitmask/value pair as
the discovery messages (`nodeDiscoveryReq_v1`, below); leaving them out is
equivalent to 0x0000, 0x0000, which is what a node that does not shard sends.
Nothing acts on the pair yet: it travels so that sharding can arrive in 2.0
without another wire format change.

```jsonc
{
  "id": "<id>",
  "userAgent": "dqvn-node v0.0.1",
  "comment": "Welcome to DQVN node, administered by CALLSIGN; see qrz.com for contact info",
  "listeningOn": [ "129.21.3.103:16230", "[2600:0420:f5:59::73]:16230" ],
  "publicKey": <P-384 SPKI PEM>,
  "publicKeyFingerprint": <base64url fingerprint, 43 chars>,
  "shardBitmask": 61440,   /* 0xF000: the top four bits of the hash */
  "shardValue": 16384,     /* 0x4000: those bits read 0100 */
  "networkParams": {
    "name": "test",
    "defaultNodePort": 16230,
    "peerDiscoveryDNS": "seeds-test.dqvn.org",
    "fallbackSeeds": [ "159.203.162.152:16230", "74.102.130.61:16230", "[2001:470:1f07:152c::2]:16230", "[2604:a880:800:a1::10b5:2001]:16230" ],
    "irc": {
      "server": "irc.geekshed.net",
      "serverPort": 6667,
      "tls": "off",
      "channel": "#dqvn-peers-test",
      "nickNodePrefix": "dq__",
      "nickClientPrefix": "dq_"
    },
    "bucketSize_min": 5,
    "numBuckets": 3,
    "hashProfiles": [
      {
        "first_year": 0,
        "last_year": 2026,
        "algorithm": "argon2id",
        "params": { "version": "1.3", "iterations": 2, "memory_mib": 512, "parallelism": 4, "salt": "SALT_LTE_2026_OsF28YVFuHHpraRI" }
      },
      {
        "first_year": 2027,
        "last_year": 2027,
        "algorithm": "argon2id",
        "params": { "version": "1.3", "iterations": 3, "memory_mib": 512, "parallelism": 4, "salt": "SALT_EQ_2027_oc1TA4DMVWazMjFV" }
      },
      // .. etc ..
    ]
    // .. etc ..
  }
}
```


## Client Hello `clientHello_v1` payload

Semantics: one hop, sent by client after receiving Node Hello. This provides
the public key of the client, not of the callsign.  Like a node hello it is
never relayed: only the component it names as `src` may send it.

```json
{
  "id": "<id>",
  "userAgent": "dqvn-client v0.0.1",
  "comment": "operated by CALLSIGN"
  "publicKey": <P-384 SPKI PEM>,
  "publicKeyFingerprint": <base64url fingerprint, 43 chars>,
}
```


## Ping `ping_v1` payload

Semantics: one hop, sent by either party to detect connection drops.  ID must
not be reused.

```json
{
    "id": <number>
}
```


## Pong `pong_v1` payload

Semantics: one hop, sent by either party in response to `ping_v1`.  ID must
match the ping message.

```json
{
    "id": <number>
}
```

## Error `error_v1` payload

Semantics: multi-hop, sent by any system in response to an invalid request or
other problem.  Uses source routing.

```json
{
  "origin": "<id>",
  "inResponseTo": "<msgId>",   /* optional -- null/empty on framing or decode errors with no msgId */
  "errorNum": <num>,
  "errorMsg": "Error description",
}
```

### errorNum values

| Code | Name | Description |
|------|------|-------------|
|  1 | `ERR_UNKNOWN_MSG_TYPE`       | msgType is not a known protocol type |
|  2 | `ERR_BAD_PAYLOAD_ENCODING`   | payload field is not valid base64 |
|  3 | `ERR_BAD_PAYLOAD_JSON`       | decoded payload is not valid JSON or is not a JSON object |
|  4 | `ERR_MISSING_HEADER_FIELD`   | a required header field is absent |
|  5 | `ERR_BAD_FIELD`              | a field does not have the type expected |
|  6 | `ERR_DUPE_JSON_KEY`          | a JSON object repeats a key |
|  7 | `ERR_BAD_FRAME`              | frame cannot be parsed as one JSON object, or exceeds the maximum frame size |
| 100 | `ERR_SRC_DEST_LOOPBACK`      | src and dest are identical for non-* |
| 101 | `ERR_TTL_INVALID`            | TTL is zero or negative, or TTL is insufficient for source route |
| 102 | `ERR_ISSUEDAT_INVALID`       | issuedAt is not a positive timestamp |
| 103 | `ERR_EXPIRESAT_INVALID`      | expiresAt is negative or <= issuedAt |
| 104 | `ERR_CLOCK_SKEW_EXCEEDED`    | `|now - issuedAt| > max_clock_skew` |
| 105 | `ERR_MESSAGE_EXPIRED`        | message has expired |
| 106 | `ERR_NONCE_MISSING`          | nonce field is empty or absent |
| 107 | `ERR_SIGNATURE_MISMATCH`     | signature does not match source key |
| 108 | `ERR_PAYLOAD_INVALID`        | payload semantic validation failed |
| 109 | `ERR_SRC_MISMATCH`           | src is not the peer on the connection, a relayed src names the local id, or an outgoing one-hop message's src is not the sending component |
| 110 | `ERR_MESSAGEID_INVALID`      | msgId is malformed (see "Header") or was already seen (duplicate or replay) |
| 111 | `ERR_NONCE_INVALID`          | nonce is not base64 of 16 bytes or was already seen |
| 112 | `ERR_SEENBY_INVALID`         | seenBy is absent, empty, does not start with src, or its last entry is not the peer the message arrived from |
| 113 | `ERR_ID_INVALID`             | an id is malformed, dest breaks the message's delivery rule (a broadcast with a concrete dest, a one-hop message addressed elsewhere), or a hello's payload id and header src disagree |
| 114 | `ERR_ID_TYPE_MISMATCH`       | a valid id names the wrong kind of component here |
| 115 | `ERR_ROUTE_INVALID`          | source route has a loop, last entry doesn't match dest, or is null on a source-routed message |
| 116 | `ERR_ROUTE_UNAVAIL`          | the next peer in the source route is not available from this node |
| 200 | `ERR_NETWORK_MISMATCH`       | networkParams incompatible differences |
| 201 | `ERR_HELLO_TIMEOUT`          | no valid hello received within timeout |
| 202 | `ERR_CLIENT_AUTH_FAIL`       | client public key does not match stored TOFU identity |
| 203 | `ERR_NODE_AUTH_FAIL`         | node public key does not match stored TOFU identity |
| 204 | `ERR_TOO_MANY_NODES`         | node connection limit (`node.maxNodes`) reached |
| 205 | `ERR_TOO_MANY_CLIENTS`       | client connection limit (`node.maxClients`) reached |
| 206 | `ERR_UNEXPECTED_MSG_TYPE`    | message type is not valid on this kind of connection |
| 207 | `ERR_SUBMISSION_BAD_FORMAT`  | qsoSubmission_v1 payload failed structural validation |
| 208 | `ERR_SUBMISSION_UNKNOWN_KEY` | publicKeyFingerprint names no published callsign signing key |
| 209 | `ERR_SYNC_RANGE_INVALID`     | bucket range, level or span out of bounds for the tree depth |
| 210 | `ERR_SYNC_UNAVAILABLE`       | responder does not serve this shard or has no slot |
| 211 | `ERR_KEY_UNAVAILABLE`        | the requested key is unknown or otherwise unavailable |
| 300 | `ERR_INTERNAL`               | unspecified internal error |
| 301 | `ERR_RATE_LIMITED`           | too many requests / rate limited |
| 302 | `ERR_SYNC_BUSY`              | responder is mid-checkpoint or compaction; retry |
| 303 | `ERR_SYNC_DIVERGED`          | no progress in three rounds; hashes do not match data |
| 304 | `ERR_BUCKET_FULL`            | per-bucket entry cap reached; submission refused |
| 305 | `ERR_STORE_PAUSED`           | store is paused for maintenance or disk pressure; retry later |


### Established connection errors

Once the hello handshake has completed, a frame that fails is handled by one
policy, applied identically by the listening node and by the dialing node or
client (both run the same code, see `EstablishedMessageHandler`).  The reaction
depends only on the class of failure, never on which end happened to dial:

* **Framing or decode violation** (no usable message: an empty line, an
  oversized line, or a line that is not one valid JSON object).  The connection
  cannot be resynchronized, so it is a connection-level fault: send an
  `error_v1` -- `ERR_BAD_FRAME` when the frame does not parse at all, otherwise
  the specific decode code (unknown `msgType`, bad base64, bad payload JSON, a
  missing or mistyped header field, a duplicate key) -- with `inResponseTo`
  null/empty when the frame was unreadable and the peer is addressable, then a
  `goodbye_v1` that does not invite a reconnect, then close.  See "Framing".
* **A failure that means the peer is not who it claims to be**: a message the
  peer signed that fails its own signature (`ERR_SIGNATURE_MISMATCH`), or a
  message whose `src` is not the peer (or is the local id) and is not one a node
  peer relayed (`ERR_SRC_MISMATCH`).  Send an `error_v1`, then a `goodbye_v1`,
  then close.
* **Any other validation failure on a well-formed message from the peer** (clock
  skew, expiry, nonce, `seenBy`, `dest`/route, payload semantics, a repeat of a
  one-hop or source-routed `msgId`/nonce): send an `error_v1` and keep the
  connection.  The link is still useful, and a transient or per-message fault
  is no reason to drop it.
* **A validation failure on a message relayed from a third party** (a node peer
  handing over a broadcast or source-routed message whose `src` is another
  component): do not relay the message onward, keep the connection, and send no
  frame back to the relaying peer -- the relay is not at fault.  Instead, tell
  the originator with an `error_v1` along the return route: the refused frame's
  `seenBy` reversed with this component's own id dropped from the head, `dest`
  the originator (the refused frame's `src`), `inResponseTo` the refused frame's
  `msgId`, `src` this component, and `seenBy` seeded with this component's id.
  The error goes back over the connection the refused frame arrived on, so the
  first hop of the return route must be that connection's peer.  If no return
  route can be built -- `seenBy` is empty, repeats a hop, does not end at the
  originator, or the route is longer than the `ttl` budget -- or its first hop is
  not the connection's peer, the failure is logged at error level and nothing is
  sent.  The same return route carries `ERR_ROUTE_UNAVAIL` and `ERR_TTL_INVALID`
  when a relayed source-routed frame cannot be forwarded onward.
* **An internal error while handling** (a key that cannot be loaded, an
  unexpected exception): send an `error_v1` with `ERR_INTERNAL` and keep the
  connection unless its state is no longer usable.
* **A reply is never answered with an `error_v1`**, however it failed: this
  covers `error_v1` and every `*Resp_v*` message type.  A reply is itself an
  answer, and answering a reply with another reply would let two components
  trade `error_v1`s forever.  The failure is logged and the frame is dropped;
  the connection policy above still applies (so a reply whose signature is bad
  still closes the connection, but without an error reply).

A message that has already visited this component (`seenBy` names the local id)
is a routing loop: it is dropped, and its `msgId`/`nonce` are *not* recorded, so
a genuine copy arriving later by another path is still accepted.

A broadcast (`dest` `*`: `qsoSubmission_v1`, `qsl_v1`, `callsignSigningKey_v1`)
is relayed along every node-to-node route the network offers, so a node with
more than one path to a peer receives several copies of the same message via
different paths.  A broadcast whose `msgId` or nonce has already been seen is
therefore dropped quietly without processing.  A debug log naming the message
is sufficient.

## Goodbye `goodbye_v1` payload

Semantics: one hop, sent to connections when disconnecting.  After receipt,
either side may close the connection.  "shouldReconnect" may be set to 'true'
when an *immediate* reconnection is warranted.

```json
{
  "origin": "<id>",
  "inResponseTo": "<msgId>", /* optional */
  "reason": "Reason for disconnecting",
  "shouldReconnect": true,
}
```


## Node discovery request `nodeDiscoveryReq_v1` payload

Semantics: one hop, sent by client or node after Hello handshake and periodically.

The sharding fields are optional; leaving them out is equivalent to 0x0000,
0x0000 (all nodes).  Both are unsigned 16-bit values, written as an integer
from 0 to 65535, since JSON doesn't support hexadecimal or binary values.

shardBitmask selects the most significant bits of the match hash and shardValue
is what those bits must equal, so the only valid masks are those whose set bits
run from the MSB down without a gap (0x0000, 0x8000, 0xC000, 0xE000, 0xF000,
0xF800, 0xFC00, 0xFE00, 0xFF00, 0xFF80, 0xFFC0, 0xFFE0, 0xFFF0, 0xFFF8, 0xFFFC,
0xFFFE, 0xFFFF), and shardValue may only set bits that shardBitmask selects.
See the table in proposal.md "Sharding".

```jsonc
{
  "reqCount": 32,
  "shardBitmask": 65520,   /* 0xFFF0: the top twelve bits of the hash */
  "shardValue": 65520      /* 0xFFF0: those bits read all ones */
}
```


## Node discovery response `nodeDiscoveryResp_v1` payload

Semantics: one hop, sent by node in response to Node discovery request.

The sharding fields are optional; leaving them out is equivalent to 0x0000,
0x0000 (all nodes).  Each entry carries the shard that node serves, in the same
form as the request.  A node that does not shard advertises 0x0000, 0x0000 and
answers with its whole peer cache.

A node with no peers to offer answers with an empty `nodes` array.  That is a
valid response, not a reason to omit the response: the requester was promised a
reply and must not be left waiting for one.

```jsonc
{
  "nodes": [
    {
      "id": "<id1>",
      "userAgent": "dqvn_node v0.0.1",
      "comment": "administered by CALLSIGN",
      "listeningOn": [ "129.21.3.103:16230", "[2600:0420:f5:59::73]:16230" ],
      "publicKey": <P-384 SPKI PEM>,
      "publicKeyFingerprint": <base64url fingerprint, 43 chars>,
      "shardBitmask": 61440,   /* 0xF000: the top four bits of the hash */
      "shardValue": 16384      /* 0x4000: those bits read 0100 */
    },
    {
      "id": "<id2>",
      "userAgent": "dqvn_node v0.0.1",
      "comment": "administered by CALLSIGN",
      "listeningOn": [ "129.21.3.104:16230", "[2600:0420:f5:59::88]:16230" ],
      "publicKey": <P-384 SPKI PEM>,
      "publicKeyFingerprint": <base64url fingerprint, 43 chars>,
      "shardBitmask": 61440,   /* 0xF000 */
      "shardValue": 32768      /* 0x8000: those bits read 1000 */
    },
  ]
}
```


## Client subscription request `subscribeReq_v1` payload

Semantics: sent by client, one-hop.  Indicates callsigns that the client wants
to get new QSL messages for.

```jsonc
{
  "callsigns": [
    "CALL",
    "CALL/*",
    "*/CALL",
    "*/CALL/*"
  ],
  "after": <unix time> // optional
}
```

The `callsigns` array carries 1 to 256 patterns.  Each pattern is 1 to 64
characters: one or more non-empty `/`-separated segments of uppercase letters
`A-Z`, digits `0-9`, and the wildcard `*`, which may appear anywhere in a
segment (`CALL`, `CALL/*`, `*/CALL`, `*/CALL/*`, `*/*` and `A*B` are all
legal).  A pattern without a `*` must be a valid callsign: zero or more
portable prefixes, an optional leading digit, one or two prefix letters, one
to four call-area digits, one or more suffix letters, and zero or more
portable/qualifier suffixes, for example `K2CR`, `K2CR/7`, `KH6/K1ABC`,
`W1AW/7/M`, `3D2AG` or `GB100ABC`.  Patterns are uppercase only; whitespace,
control characters, other punctuation, empty segments, and lowercase letters
are refused.

The `after` field is an optional signed 64-bit integer unix timestamp.  It
indicates that only QSLs updated at or after that timestamp should be sent.  A
value of 0 (or an absent field) means no time filter; negative values are
refused.  A request that violates these rules is refused with
`ERR_PAYLOAD_INVALID` (108); a non-integer `after` is refused with
`ERR_BAD_FIELD` (5).

The timestamp compared by `after` is the node's stored last-update time for a
record, which is the value delivered as the top-level `qsl_v1` payload field
`updatedAt`.  A client should use the greatest payload `updatedAt` as a cursor.
A record that gains a new signature or advisory after the catch-up snapshot is
delivered as a live update.  `after` absent or zero means no time filter.

The node's stored `updatedAt` acts as a monotonic clock, and so it will not step
backwards.

The node will send qsl messages based on it's stored data first, and then it will
send live updates.  A QSL generated concurrently is either in the catch-up set or in
the live path, and a duplicate in both is harmless.

A stored record whose total signatures (top-level QSL plus advisory signatures)
exceed the node's configured `node.maxQslSignatures` (default 256) is split across
multiple `qsl_v1` frames.  Receivers should merge frames by QSL id and deduplicate
repeated signatures.

The client cursor is the greatest payload `updatedAt` among frames it has
processed and stored from that delivering node, never header `issuedAt`, and
it never moves backward.

Cursors should be tracked by clients per delivering node id, because `updatedAt`
comes from that node's clock.  The client forms its next `after` as
`max(0, cursor - skew)`, where `skew` is the configured skew overlap
(`client.qslCursorSkewSec`, default 86400 seconds, one day; 0 disables the overlap).


## Subscription response `subscribeResp_v1` payload

Semantics: sent by node to client, one hop only.  Indicates callsigns that the
node believes the client is currently subscribed to.

```json
{
  "callsigns": [
    "CALL",
    "CALL/*",
    "*/CALL",
    "*/CALL/*"
  ]
}
```

The `callsigns` array obeys the same pattern rules and limits as the request:
1 to 256 valid patterns.  A response that violates them is refused with
`ERR_PAYLOAD_INVALID` (108).

## Callsign signing key distribution payload `callsignSigningKey_v1`

Semantics: sent by client, broadcast to all nodes.  Nodes will accumulate keys and store them for future use
in conjunction with `qsoSubmission_v1` messages.

A client must send one of these before each batch of `qsoSubmission_v1` messages it plans to send.  We use
fingerprints to reference the keys to allow larger keys to be stored in the future with post-quantum
algorithms.

These represent callsign signing keys, not node or client identity keys.  The key will only be referred to by
it's fingerprint.  The identity of the callsign holder, or the callsign itself, must not appear in these
messages.

```json
{
  "publicKey": "-----BEGIN PUBLIC KEY-----\nMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAETLXNkn6fAfCfOnrZfXohqz0dRL1woszz\ndMvUS+WASaO4hgQNbW0gBebzfs1XyQVTnxHe3JF82Or8y/j89Wqj8ZTuAyrRcgBT\nAlulln09lTVew9Lfi0I/jScBnop4/8ng\n-----END PUBLIC KEY-----\n",
  "publicKeyFingerprint": "F0naEy4EyIpqzAThTozb5Gptc24eCJPqpYREMvqj1rs"
}
```

The key and the fingerprint must agree. See `fingerprint_wire()` for how `publicKeyFingerprint` is generated.
`publicKey` must be a P-384 SubjectPublicKeyInfo PEM; a key of any other algorithm is refused.
`publicKeyFingerprint` is the 43-character wire fingerprint (SHA-256 of the key's normalized 49-byte SEC1
compressed point). These are validated by the receiving node before accepting or relaying the message.

A node keeps the keys it accepts, so a later `qsoSubmission_v1` naming a fingerprint can be resolved to the
correct key.

## QSO Submission `qsoSubmission_v1` payload

Semantics: sent by client, broadcast to all nodes.  Nodes will accumulate QSOs
and store them for possible future hash collisions.  One logged contact will
generate one of these for each timestamp bucket.  So at least three per QSO.

The `publicKeyFingerprint` field references keys sent by `callsignSigningKey_v1`
messages (above).  The key message and the submission can arrive out of order: a
node that has not yet seen the named key may queue the submission rather than
refusing it at once.

```json
{
  "matchHash": "q9zCHTV9HegMCTI98NkjzJIpG3KQtSA5eq1x8PdrEkQ",
  "revision": 0,
  "payload": "fk7EE-IMIZCij0mEm_-t8A:m2oNs01....hx3IASBCAo:DJDPQqUndudZ4tvB1M37Bg",
  "keypart": "dn--DOZ55eIj1W7U-NnSi0nBYJZahoaYctDQJwVYzPs",
  "signature": "Dn5WD5Hp4axU1WbQf2gn3RNkuis1wU7z30p7JdpSW9G8F5Ge7_UuqvBViWik-MXcQBJpzSGnmz_XP24ImAriKGsc7IRMChaagbm5UP68QkDA0ouDnSIz5E7Av7_0YVEt",
  "publicKeyFingerprint": "7iM4ut3F2vNS12QoiqJRRfAZsW6s6TI1jxLCINoOha6"
}
```

The `matchHash` is opaque on the wire: nodes compare hashes and never see the
match string that produced one.  Its construction, including how a cross-band,
cross-mode or satellite contact is represented, is defined in `proposal.md`
"Part 4".  Both stations of a contact compute the same `matchHash` when they
submit their own side of it.

The `payload` holds the encrypted QSO detail, which can only be decrypted once
both sides of a match are known.  Its plaintext is a JSON object signed with
the callsign signing key named by `publicKeyFingerprint`.

`revision` is a non-negative integer no greater than 2^31 - 2, the
shared protocol maximum.  A value above the maximum is invalid.

A submission is stored by the nodes serving its shard, and each of them
acknowledges it with `qsoSubmissionAck_v1` (below).  A node whose shard does not
hold the `matchHash` relays the frame like any other broadcast and neither stores
it nor acknowledges it.

The signature is of the future decrypted plaintext, so it cannot be verified at
submission time.  The node only checks the structure of the submission and that
it's not a duplicate.

## QSO Submission Ack `qsoSubmissionAck_v1` payload

Semantics: source route, sent by each node that accepts a `qsoSubmission_v1`
frame, addressed back to the submitting client.  One frame produces one ack
from every node that accepts it, so a three-bucket contact produces three acks
per node.

An ack means the record was accepted: it was handed to the store.  It does not
imply a guarantee of successful storage.  Any dropped submissions can be
synchronized from peers as needed.

If rejected, an `error_v1` is sent in response.

A record already held, or a revision conflict, is answered with a `NACK` ack:
`Refreshed` (same record re-framed later, time register advanced), `Duplicate`
(repeat with an equal or older time), or `Revision_needed` (same revision with
different award data).

A node outside the submission's shard relays the frame and sends no ack.  Every
node that accepts a frame sends its own ack, so a client keeps listening for a
full acknowledgement window after sending (it does not stop when the node it is
connected to has answered every frame) and records every ack it receives.  The
first successful ack confirms the submission.

```jsonc
{
  "inResponseTo": "<msgId of the qsoSubmission_v1 frame>",
  "matchHash": "q9zCHTV9HegMCTI98NkjzJIpG3KQtSA5eq1x8PdrEkQ",  // from the submission
  "state": "ACK",            // ACK | NACK; extensible token, not a boolean
  "status": "Success",       // Success | Refreshed | Duplicate | Revision_needed; extensible
  "highestRevision": 1,      // on NACK: highest stored revision for this key and hash
  "storedAt": 1745942400
}
```

| Field             | Required| Meaning |
|-------------------|---------|---------|
| `inResponseTo`    | yes     | The `msgId` of the `qsoSubmission_v1` frame this answers. |
| `matchHash`       | yes     | Echo of the submission's `matchHash`, so a client awaiting three acks can attribute each one to its frame. |
| `state`           | yes     | `ACK` for an accepted frame, `NACK` for a refused one. |
| `status`          | yes     | `Success` for a newly stored frame; for NACK, `Refreshed`, `Duplicate` or `Revision_needed`. |
| `highestRevision` | if NACK | The highest revision already stored for the submission's `(matchHash, publicKeyFingerprint)` pair. |
| `storedAt`        | yes     | Unix time the node stored the record: the receipt time of the record for an ack, the stored record's time for a NACK.  The node's own time, not the submission's `issuedAt`. |

* The pairs this version defines are `ACK`/`Success` and the NACK statuses
  `Refreshed`, `Duplicate` and `Revision_needed`.  An `ACK` with a NACK status,
  or a `NACK` with `Success`, is not valid.  A `state` or `status` a receiver
  does not know must not be read as acceptance.
* Every NACK must carry `highestRevision`.  `Revision_needed` requires a
  resubmission with a revision greater than it; `Refreshed` and `Duplicate`
  mean the record is already held and need no resubmission.  `highestRevision`
  is a non-negative integer no greater than 2^31 - 2, the shared protocol
  maximum; so `highestRevision + 1` cannot overflow a signed 32-bit integer.  A
  value outside that range is invalid.

## Submissions sync request `submissionsSyncReq_v1` payload

Semantics: one hop, node to node only, sent only to a node that advertises the
same shard (same `shardBitmask` and `shardValue`) and never relayed.
A request naming a shard the responder does not serve is `ERR_SYNC_UNAVAILABLE`.
One request and response pair can carry each phase of a sync session -- root
probe, level comparison, entry fetch and the per-bucket summary -- so a session
is a stream of small frames.  Both messages name the sender's shard with
`shardBitmask` and `shardValue` alone.

* `syncType` decides which body is present and what the responder does:
  * `probe` is the cheap check: the responder compares `rootHash` and answers
    `inSync`.  It is sent after a local commit that changes the root, and on
    reconnect, so a quiet store costs nothing.
  * `compare` is the descent: the requester names the node at `compare.level`
    and `compare.pos` and chooses `compare.span` in `0..min(6, 16 - level)`;
    the responder returns all its non-empty descendants at `level + span` under
    that node as `childHashes` using the requested span.  The requester compares
    the returned values with its own and descends where they differ.
  * `fetch` streams entries in bucket order and then entry id order, so a
    dropped connection resumes from `cursor` without a repeat or a gap.
  * `summary` reports a count and a leaf digest per bucket

```jsonc
{
  "shardBitmask": 0,           // required, u16: same encoding as nodeHello/discovery
  "shardValue": 0,             // required, u16: the high bits this node serves
  "syncType": "probe",         // required: probe | compare | fetch | summary
  "rootEpoch": 184467,         // required, u64: epoch of the requester's applied root
  "rootHash": "<base64 32B>",  // required for probe/compare; absent otherwise
  "treeSizeRecords": 1000000,  // required, u64: records in the requester's shard

  "compare": {                 // required iff syncType == "compare"
    "level": 4,                // required, popcount(shardBitmask)..16: depth of the node
    "pos": 2,                  // required, u32: position of the node at that level
    "span": 6,                 // required, 0..min(6, 16-level): children below level
    "children": [ 2, 5, 63 ]   // required: indexes of the requester's non-empty children
  },

  "fetch": {                   // required iff syncType == "fetch"
    "bucketStart": 4096,       // required, u16: first bucket id in the range
    "bucketEnd": 4607,         // required, u16: last bucket id, inclusive
    "cursor": "<opaque>"       // optional: absent on the first request of a range
  },

  "summary": {                 // required iff syncType == "summary"
    "bucketStart": 0,          // required, u16
    "bucketEnd": 65535         // required, u16, inclusive
  },

  "maxRecords": 512,           // optional, u32: response record budget, default syncMaxRecords
  "maxBytes": 262144           // optional, u32: response byte budget, default syncMaxBytes
}
```

| Field | Required | Meaning |
|-------|----------|---------|
| `shardBitmask`    | yes | The shard the requester serves, in the discovery encoding.  Its popcount is its root depth. |
| `shardValue`      | yes | The value of those bits.  Must match the responder's, or `ERR_SYNC_UNAVAILABLE`. |
| `syncType`        | yes | Which body is present and what the responder does. |
| `rootEpoch`       | yes | The requester's checkpoint epoch; used for logs and loop detection, never for correctness. |
| `rootHash`        | probe/compare | The requester's root over its shard. |
| `treeSizeRecords` | yes | Used for limits and logs; not compared and not used to derive `span`. |
| `compare.level`   | compare | The depth of the node whose `2^span` descendants are compared; `popcount(shardBitmask)..16`. |
| `compare.pos`     | compare | The position of that node at `compare.level`, within the requester's shard. |
| `compare.span`    | compare | Levels per compare, chosen in `0..min(6, 16 - level)`; responder uses it. |
| `compare.children`| compare | Ascending indexes of the requester's non-empty children under that node. |
| `fetch.bucketStart` / `bucketEnd` | fetch | Range of bucket ids to stream, inclusive of both ends. |
| `fetch.cursor`    | fetch | Opaque continuation from a previous `nextCursor`; absent on the first call. |
| `summary.bucketStart` / `bucketEnd` | summary | Range whose per-bucket counts and digests are wanted. |
| `maxRecords`      | no | Response record budget; the responder clamps it to its own configured maximum. |
| `maxBytes`        | no | Response byte budget; clamped to leave room for the frame header. |

## Submissions sync response `submissionsSyncResp_v1` payload

Semantics: one hop, node to node only, the response to a `submissionsSyncReq_v1`
in the same session.  At most one of `records`, `childHashes` and `summaries` is
present, and the echoed `syncType` says which.  Every response carries the
responder's shard identity and root, so the requester can check each round.  A
response must fit one frame, so `maxBytes` is clamped to leave room for the
frame header whatever the request asks.

`records` are full entry lines, exactly as the store writes them, whose `msg` is
the signed core of the frame with the mutable relay fields stripped.  The receiver
writes its own `submitted`: the sender's value is advisory, because the field
means *this* node's receipt time.  A record that arrives by sync is inserted
locally and is never relayed.

The responder emits at least one entry when one exists even if that entry alone
exceeds `maxBytes`, so a large record cannot wedge the walk.  An empty `records`
array with a `nextCursor` means "continue"; an empty one with no cursor means the
range was genuinely empty, which the requester can act on because the tree commits
to emptiness.

```jsonc
{
  "syncType": "probe",         // required: echoes the request
  "inSync": false,             // required for probe; absent otherwise
  "shardBitmask": 0,           // required
  "shardValue": 0,             // required
  "rootHash": "<b64 32B>",     // required: responder's root over its shard
  "rootEpoch": 184467,         // required: responder's applied epoch

  "records": [                 // fetch: full entry lines, exactly as stored
    { "hash": "a12f...", "submitted": 1765000000, "msg": { } }
  ],

  "childHashes": [             // compare: the responder's non-empty children
    { "index": 2, "hash": "<b64 32B>" }
  ],

  "summaries": [               // summary: per-bucket counts and digests
    { "bucket": 4096, "count": 3, "leafDigest": "<b64 32B>" }
  ],

  "nextCursor": "<opaque>",    // optional: continuation for the next fetch; absent when done
  "maxRecords": 512,           // optional: what the responder applied, for logs
  "maxBytes": 262144           // optional: idem
}
```

| Field | Required | Meaning |
|-------|----------|---------|
| `syncType`    | yes   | Echoes the request so the requester knows which body is present. |
| `inSync`      | probe | True only if the roots, cutoffs and policy digests all match. |
| `shardBitmask`, `shardValue` | yes | The responder's shard identity, checked against the request. |
| `rootHash`    | yes   | The responder's root over its shard. |
| `rootEpoch`   | yes   | The responder's applied epoch at the moment the body was built. |
| `records`     | fetch | Full stored entries, `msg` stripped to the signed core. |
| `childHashes` | compare | Ascending indexes and 32-byte node values for all the responder's non-empty descendants at `level + span` under the requested node. |
| `summaries`   | summary | Per-bucket `count` and `leafDigest`, in ascending bucket order. |
| `nextCursor`  | fetch   | Continuation token; absent means the requested range is exhausted. |
| `maxRecords`, `maxBytes` | no | What the responder actually applied, so a requester can adapt its next request. |

## QSL notice `qsl_v1` payload

Semantics: sent by node upon validated match, broadcast to all nodes; a node delivers
stored records to its subscribed clients in freshly originated, locally signed
envelope frames (see "Delivery to clients" below), not by relaying the original
broadcast frame unchanged.  Nodes and clients accumulate verified signatures and
advisories; a node stores every verified QSL it sees regardless of its submission
shard.

The `qsl` sub-object is the signed content.  Its `id` is a top-level `qsl_v1`
field, outside the signed `qsl` object. `id` is constructed by: SHA-256 of the ASCII
string `"dqvn-qsl-v1|"` followed by the canonical `qsl` bytes, base64url.

Canonical `qsl` bytes are compact alphabetical UTF-8 JSON with no whitespace; null,
missing and empty `sat` are omitted, and present but `false` cross flags are invalid.

The `publicKeyFingerprint` field references a node public key.  Unknown fields are
invalid in the `qsl_v1` payload, `qsl`, call objects, advisory objects, advisory
envelopes and `signedBy` entries.  The `awards` object is extensible: arbitrary
keys and values are allowed, except that floating-point values are invalid and
must be represented as strings.

| Field | Required | Meaning |
|-------|----------|---------|
| `id` | yes | base64url of SHA-256 of `"dqvn-qsl-v1|"` plus canonical `qsl` bytes. |
| `qsl` | yes | The signed QSL object. |
| `signedBy` | yes | Non-empty array of node signature objects over `qsl`. |
| `advisories` | no | Array of advisory entries, each with its own `signedBy`. |
| `updatedAt` | no | Delivering node's stored last-update time for the record, positive Unix seconds.  Required on frames a node delivers to a client; optional on node-to-node frames. |

Each `signedBy` entry has only `id` (node id), `publicKeyFingerprint` (base64url fingerprint of that node's
identity key), and `signature` (base64url of the fixed signature).  A `signedBy` entry inside an advisory uses
the same fields and encoding.

`qsl` fields:

| Field | Required | Meaning |
|-------|----------|---------|
| `qsoDateUtc` | yes | UTC date `YYYY-MM-DD`. |
| `sat` | no | Canonical satellite name (`A-Z`, `0-9`).  Absent, null and empty string all mean no satellite and are omitted from canonical form. |
| `crossBand` | no | Must be `true` when `call1.band` differs from `call2.band`; absent when equal.  Present but `false` is invalid. |
| `crossMode` | no | Must be `true` when `call1.mode` differs from `call2.mode`; absent when equal.  Present but `false` is invalid. |
| `call1`, `call2` | yes | The two stations, ordered by lexicographically sorted normalized callsigns (`call1.callsign < call2.callsign`). |

Each call object requires `callsign` (normalized valid callsign), `band` and
`mode` (canonical ADIF values this station transmitted), `revision` (the
non-negative integer that led to this match, no greater than
2^31 - 2, and `awards` (JSON object).

Each advisory entry has `advisory` and a non-empty `signedBy` array.  The
`advisory` object requires `reason` (non-empty stable token), `resubmit`
(non-empty array of valid normalized callsigns, each equal to `call1.callsign`
or `call2.callsign` with no repeats), and `revision` (array parallel to
`resubmit` whose entries are non-negative integers, equal to the matching
call's `revision` in `qsl`).

The advisory canonical bytes are the compact alphabetical UTF-8 JSON of the
`advisory` object alone (`reason`, `resubmit`, `revision`), with no whitespace
or newline.  An advisory signature covers the ASCII bytes of the wire top-level
`qsl_v1.id` string (the base64url text, not decoded bytes), a pipe `|`, and the
canonical advisory JSON, with no domain prefix and no trailing newline.  A
`signedBy` entry inside an advisory has the same fields and encoding as a
top-level one.

The known advisory `reason` token is `revision_conflict`.  It is emitted when
entries at a side's highest revision conflict: a node selects the highest
revision per callsign key fingerprint; if several distinct entry ids exist at
the highest revision, the entry for each side ranks by its own stored greatest
`issuedAt` with entry id as tie-break, and the node tries combinations until it
finds a valid pair.

The advisory's `resubmit` array names each conflicted callsign and the parallel
`revision` array gives that side's revision in `qsl` that the station must
supersede with a higher revision.

When a higher revision is validated it changes `qsl.call*.revision`, produces a
new QSL id and record, and supersedes the older QSL; the older QSL and its
advisory remain stored.  Advisories are retained forever on the QSL record.  An
unknown `reason` is validated and kept, logged at warn level, and triggers no
resubmit or other action.

A new verified signature or advisory advances `updatedAt` and is delivered to
matching subscribers, so a client that already holds the QSL still receives the
new attestation.

An incoming `qsl_v1` frame is a broadcast: under the normal broadcast rules a
node relays the frame unmodified to its other node peers before local
processing (the connection layer does not inspect the inner QSL signatures).

When a frame names a node key not held, the qsl message will be queued and then
processed once the key becomes known via a `keyResp_v1` message.

Advisory reasons use a free-form token to allow future changes.  Unexpected
values in any frame are logged at warn level and retained.

The `updatedAt` field is the delivering node's stored last-update time for the
record (Unix time).  It is data time and is never compared with the current
clock.  On node-to-node frames the field is optional.  On frames a node
delivers to a client it is required, positive, and holds that node's stored
update time.

A node delivers a stored QSL record to a subscribed client using a newly
originated `qsl_v1` frame signed by the node.  The payload's `qsl`, `signedBy`
and `advisories` are the stored record's content (signatures and advisories may
be split across frames if too voluminous for one); the node also includes its
stored `updatedAt`.

A node producing a QSL verifies that the two keyparts recover a key
authenticating both ciphertexts, that both callsign signatures verify over the
exact decrypted plaintext bytes, and that the two signed plaintexts describe
opposite sides of the same contact.

A QSL therefore proves cryptographic consistency of the paired payloads;
a malicious user could create a fake QSO by creating a public key for an
arbitrary callsign and injecting it into the system.  However, in future work
(M8), that key will be considered untrusted and not count towards QSLs.

```jsonc
{
  "advisories": [ // optional, not needed unless there is something to report
    {
      "advisory": {
        "reason": "revision_conflict", // two "revision 0" entries found; resubmit revision 1
        "resubmit": [ "K1ABC" ],
        "revision": [ 0 ]    // parallel to resubmit; must match qsl.call1/2 revision
      },
      "signedBy": [
        {
          "id": "N_examplenode2",
          "signature": "c2lnbmF0dXJlMgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // over wire qsl_v1.id + "|" + canonical advisory
          "publicKeyFingerprint": "GKRmo4npSz0ZnJu5BV6_E8UWWlC0iMP-K8wlPAAzObm"
        }
      ]
    }
  ],
  "id": "MJbBhLLY9WxzzLPlOrZ6tIrE3whaZGzMT0farYv7Rto", // hash of constant plus `qsl` sub-object only
  "qsl": {
    "qsoDateUtc": "2026-04-10",
    "sat": null,          // must be omitted field for canonicalization if null/missing/empty string
    "call1": {
      "callsign": "K1ABC",
      "band": "80m",      // band and mode this station was transmitting
      "mode": "SSB",
      "revision": 0,      // revision that led to this match
      "awards": {
        "dxccName": "United States of America",
        "dxccNum": 291,
        "usState": "CT",
        "county": "Fairfield",
        "cqZone": 5,
        "ituZone": 8,
        "grid4": "FN31",
        "grid6": "FN31gh"
      }
    },
    "call2": {
      "callsign": "W2DEF",
      "band": "80m",      // band and mode this station was transmitting
      "mode": "SSB",
      "revision": 3,      // revision that led to this match
      "awards": {
        "dxccName": "United States of America",
        "dxccNum": 291,
        "usState": "NY",
        "county": "Hamilton",
        "cqZone": 5,
        "ituZone": 8,
        "grid4": "FN23",
        "grid6": "FN23tq",
        "pota": "US-2001",
        "sota": "W2/GA-013"
      }
    }
  },
  "signedBy": [
    {
      "id": "N_examplenode1",
      "signature": "c2lnbmF0dXJlMQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "publicKeyFingerprint": "7iM4ut3F2vNS12QoiqJRRfAZsW6s6TI1jxLCINoOha6"
    }
  ],
  "updatedAt": 1796918050 // shown on client-delivery frames; positive Unix seconds
}
```

When cross-band or cross-mode, the `qsl` object must include `"crossBand": true`
or `"crossMode": true`.  They must be absent for a same-band or same-mode QSL.
Present but `false` is invalid because of canonicalization differences.

Cross-band:

```jsonc
{
  "id": "JbqICwbPFM3bHFyjSW3t5lJbol-1nVcFAgQzkJI7vCs",
  "qsl": {
    "qsoDateUtc": "2026-04-10",
    "crossBand": true,
    "call1": {
      "callsign": "K1ABC",
      "band": "80m",      // band and mode this station was transmitting
      "mode": "SSB",
      "revision": 0,
      "awards": { "usState": "CT" }
    },
    "call2": {
      "callsign": "W2DEF",
      "band": "60m",      // band and mode this station was transmitting
      "mode": "SSB",
      "revision": 0,
      "awards": { "usState": "NY" }
    }
  },
  "signedBy": [
    {
      "id": "N_examplenode1",
      "signature": "c2lnbmF0dXJlMQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "publicKeyFingerprint": "7iM4ut3F2vNS12QoiqJRRfAZsW6s6TI1jxLCINoOha6"
    }
  ],
  "updatedAt": 1796918050
}
```

Cross-mode:

```jsonc
{
  "id": "tuneuHuUi3ojY_YVgeSM4afNHSdjXWxklLeNS5vOU7s",
  "qsl": {
    "qsoDateUtc": "2026-04-10",
    "crossMode": true,
    "call1": {
      "callsign": "K1ABC",
      "band": "2m",
      "mode": "CW",                     // mode this station was transmitting
      "revision": 0,
      "awards": { "usState": "CT" }
    },
    "call2": {
      "callsign": "K4XYZ",
      "band": "2m",
      "mode": "SSB",                    // mode this station was transmitting
      "revision": 0,
      "awards": { "usState": "VA" }
    }
  },
  "signedBy": [
    {
      "id": "N_examplenode1",
      "signature": "c2lnbmF0dXJlMQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "publicKeyFingerprint": "7iM4ut3F2vNS12QoiqJRRfAZsW6s6TI1jxLCINoOha6"
    }
  ],
  "updatedAt": 1796918050
}
```

Satellite (note not cross-band since both are transmitting on uplink frequency --
and not cross-mode since this satellite only does FM).

```json
{
  "id": "9Dubm7RH4VBRbNCMfLIjlnOBlUWAYVKQzq6hIiQYVKs",
  "qsl": {
    "qsoDateUtc": "2026-04-10",
    "sat": "AO91",
    "call1": {
      "callsign": "K1ABC",
      "band": "70cm",
      "mode": "FM",
      "revision": 0,
      "awards": { "usState": "CT" }
    },
    "call2": {
      "callsign": "W2DEF",
      "band": "70cm",
      "mode": "FM",
      "revision": 0,
      "awards": { "usState": "NY" }
    }
  },
  "signedBy": [
    {
      "id": "N_examplenode1",
      "signature": "c2lnbmF0dXJlMQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "publicKeyFingerprint": "7iM4ut3F2vNS12QoiqJRRfAZsW6s6TI1jxLCINoOha6"
    }
  ],
  "updatedAt": 1796918050
}
```


## Key request `keyReq_v1`

Semantics: source routed.  Sent by a client or node when a received message
names an id or public key it does not have cached.  Both source and destination
may be a client or node.  Every `keyReq_v1` must carry a non-empty
`sourceRoute` (see "Routing semantics and dest").

The destination may be the key's owner or the message originator.  It may
answer for its own key or for any third-party public key it has cached; the
message origin need not be the canonical key holder.

A node requests a callsign signing key for a `qsoSubmission_v1` in its shard.
Normally these would be covered by the client pre-sending a
`callsignSigningKey_v1` broadcast, but this handles the case where that may be
missed.

A node or client may request the node keys named by `qsl_v1` top-level and
advisory signers, node keys named in `seenBy` (to populate its view for later
relayed messages), and keys on forwarded source-route frames.  A client
requests identity keys named by an application message (its originator and
`qsl_v1` signers); clients never request callsign keys.

Key request frames must not be queued recursively while waiting for an unknown
originator key.

Payload fields:

| Field | Required | Meaning |
|-------|----------|---------|
| `type` | yes | `node`, `client` or `callsign`. |
| `reqFingerprint` | one of | Wire-form key fingerprint: base64url, SHA-256 over the key's normalized form.  Exactly one of `reqFingerprint` and `reqId` must be present and non-empty.  Callsign keys are requested only by fingerprint. |
| `reqId` | one of | Component id of the requested node or client.  Must match the `N_` or `C_` namespace named by `type`; forbidden when `type` is `callsign`. |

A responder answers with `keyResp_v1` when it holds the key, or with `error_v1`
(routed back to the requester with `inResponseTo` set to the key request
`msgId`) carrying `ERR_KEY_UNAVAILABLE` (211) when it does not.

Regarding messages that might be enqueued, a broadcast or source-routed message
(e.g. `qsoSubmission_v1`, `qsl_v1`, `callsignSigningKey_v1`) is relayed first,
and a dequeued message is not relayed again.

For `qsl_v1`, the valid subset of signatures already verifiable is stored
immediately while the whole original message waits for its missing keys (see
the QSL section).

A queued message is dequeued when all its keys resolve, on any key request
error, on its timeout, or on eviction.  Every dequeue path makes one local
processing attempt with the keys available and never re-enqueues the message.

```jsonc
{
  "type": "node",
  "reqFingerprint": "7iM4ut3F2vNS12QoiqJRRfAZsW6s6TI1jxLCINoOha6", // exactly one of reqFingerprint or reqId
  //"reqId": "N_dslksfjd"                                           // alternative form: request by component id
}
```


## Key response `keyResp_v1`

Semantics: source routed.  Sent by a client or node in answer to a `keyReq_v1`.
Both the source and the destination may be a client or node.  Every
`keyResp_v1` must carry a non-empty `sourceRoute`.

Responses may be populated from:

* The component's own identity key
* Node identities in `PeerCache` and client identities in `ClientCache`
* Callsign signing public keys in a node's `CallsignPubKeyStore`
* Callsign signing public keys in a client's `CallsignKeyStore`

Payload fields:

| Field | Required | Meaning |
|-------|----------|---------|
| `inResponseTo` | yes | `msgId` of the `keyReq_v1` frame this answers; must be a valid msgId. |
| `type` | yes | Mirrors the request's `node`, `client` or `callsign`. |
| `fingerprint` | yes | base64url, SHA-256 fingerprint computed from `publicKey`.  Must equal the requested fingerprint when the request carried one. |
| `id` | no | Component id when known.  For a node or client it mirrors the requested id when the request was by id; a response requested only by fingerprint may resolve its id from the payload or from the local cache.  Must be absent when `type` is `callsign`. |
| `publicKey` | yes | PEM; its computed wire fingerprint must equal `fingerprint`. |

At minimum the response mirrors the request's identifier, and every accepted
response carries a fingerprint matching the key bytes.

Response handling:

Only a response whose `inResponseTo` names an outstanding request sent by this
component is processed.  Unsolicited, unknown or expired responses are logged
at warning level and dropped.

Note that a response that carries the originator's own id and key (the returned
key's id equals the frame `src`) must also authenticate the response frame: the
frame signature is verified under the returned key, applying TOFU.  A frame
whose signature does not verify is dropped.

A key for an existing id or fingerprint is pinned and never replaced.  A
response that attempts to change a key already cached for a node id, client id
or callsign fingerprint is logged at warning level and dropped.  A response for
this component's own id must match its local key.

The set of caches changed by a response is remembered.  If a message later
fails validation under a key newly obtained from a response, that newly added
or pinned key is evicted from the cache and the in-memory key cache while keys
that were already held remain.  The failed message is then handled as any other
validation failure and is not re-enqueued.

```jsonc
{
  "inResponseTo": "<msgId of the keyReq_v1 frame>",  // required
  "type": "node",                   // required, mirrors request
  "fingerprint": "7iM4ut3F2vNS12QoiqJRRfAZsW6s6TI1jxLCINoOha6", // required, matches publicKey
  "id": "N_dslksfjd",               // present when known; absent for callsign
  "publicKey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n" // required P-384 SPKI PEM
}
```

