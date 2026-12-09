# M4 Gaps: Updated Assessment (2026-09-10)

This document reassesses the Milestone 4 gaps identified in `m4-gaps.md` against
the current codebase.  Items marked **DONE** are fully or substantively
implemented.  Items marked with a status are partially done, not done, or
otherwise changed.

---

## Gap 1: Message parsing/serialization infrastructure

**Status: DONE**

`lib/src/Message.h` / `lib/src/Message.cpp` provide:

- `MsgHeader` with `to_json()`/`from_json()` for the wire-format header (all
  fields: msgId, msgType, src, dest, payload, signature, ttl, seenBy,
  sourceRoute, issuedAt, expiresAt, nonce).
- `MsgPayload` abstract base with concrete subclasses for every protocol type:
  `NodeHelloPayload`, `ClientHelloPayload`, `PingPayload`, `PongPayload`,
  `ErrorPayload`, `GoodbyePayload`, `NodeDiscoveryReqPayload`,
  `NodeDiscoveryRespPayload`, `SubscribeReqPayload`, `SubscribeRespPayload`,
  `QsoSubmissionPayload`, `QslPayload`.
- `Message` class with `serialize()` (compact JSON + LF framing), `deserialize()`
  (frame parsing with error handling), `verify()` (signature verification),
  `validate_incoming()` (full header/payload validation pipeline).
- `ProtocolErrors.h` defines the complete error-number table matching
  `protocol.md` and `ProtocolException` for throwing typed errors.
- LF-delimited framing with 1 MiB max size, CR stripping, all as specified.

This infrastructure was the largest M4 gap.  It is fully implemented.

---

## Gap 2: TcpServer discards data -- no handshake

**Status: DONE**

`TcpServer` no longer discards data.  On each accept it creates a
`PeerConnection` that:

- Sends `nodeHello_v1` (the listening node always sends hello first).
- Arms a hello-receipt timer (default 10s).
- Drives a per-connection state machine (`disconnected -> connecting ->
  hello_wait -> established -> closed`) via `handle_frame()`.
- Parses each incoming LF-delimited line as a JSON message, dispatches by
  `msgType`.
- Distinguishes node peers from clients by the response `msgType`: another
  `nodeHello_v1` means a peer node, `clientHello_v1` means a client.
- On `hello_wait` state, accepts only `nodeHello_v1` / `clientHello_v1`; any
  other type is logged and ignored; parse/validation failures close the
  connection.
- On `established` state, currently handles `nodeDiscoveryReq_v1`; unhandled
  types are logged at debug level.
- Properly closes the socket, cancels timers, and updates NodeState's connection
  tracking on disconnect.

---

## Gap 3: Hello message exchange implementation

**Status: MOSTLY DONE**

### Node side (PeerConnection)
- Sends `nodeHello_v1` with id, userAgent, comment, listeningOn, publicKey,
  networkParams.
- Validates the incoming hello response (signature, timestamps, public key).
- `parse_hello_response()` in OutboundConnectionManager validates peer identity
  against PeerCache (TOFU model: first-seen id and pubkey are trusted; mismatch
  causes rejection).
- Stores extracted identity fields (id, publicKey, userAgent, comment) in
  PeerCache on successful handshake.

### Client side (OutboundConnectionManager)
- Sends `clientHello_v1` (or `nodeHello_v1` for node-type connections) after
  receiving and validating the peer's hello.
- Full signature validation pipeline using
  `Message::validate_incoming()` / `Ed25519KeyPair::verify()`.

### TOFU key store
- No separate TOFU store exists; TOFU is handled inline through PeerCache (peer
  identity fields are persisted and checked on reconnect).  This matches the
  protocol's "trust on first use" model.

### Remaining: networkParams mismatch detection
- The node sends `networkParams` in its `nodeHello_v1`, and the receiving side
  has the data available, but **no code compares the received `networkParams`
  against the local network profile**.  An `ERR_NETWORK_MISMATCH` (200) error
  number exists in `ProtocolErrors.h` but is never sent or checked.
- The `ClientHelloPayload` does not carry `networkParams` (matching the spec),
  so mismatch detection only applies to node-to-node connections.

---

## Gap 4: Keepalive (ping/pong) implementation

**Status: NOT DONE**

`PingPayload` and `PongPayload` are defined in `Message.h`/`Message.cpp` with full
serialization/deserialization/validation, but neither `PeerConnection` (node) nor
`OutboundConnectionManager` (client) implements the keepalive lifecycle yet.

The idle timer, ping send, ping/pong handler dispatch, ping timeout, and
configurable `idlePingInterval`/`idlePingTimeout` need to be added.

---

## Gap 5: nodeDiscoveryReq/Resp exchange

**Status: DONE**

### Node side
- `PeerConnection::handle_discovery_req()` (in `node/src/PeerConnection.cpp`)
  handles incoming `nodeDiscoveryReq_v1`.
- Responds with `nodeDiscoveryResp_v1` populated from PeerCache, sorted by
  `lastConnect` descending, limited to `reqCount`, excluding the requesting
  peer itself.
- Consolidates duplicate peer IDs (same node on multiple addresses) into a
  single `NodeInfo` with multiple `listeningOn` entries.

### Client side
- `OutboundConnectionManager` sends `nodeDiscoveryReq_v1` periodically when
  `peerDiscoveryInterval > 0` (via the discovery timer).
- `handle_nodeDiscoveryResp()` (extracted from `dispatch_established()`) decodes
  the response, iterates `NodeInfo` entries, and merges them into PeerCache:
  - Addressable peers: parsed via `parse_advertise_addr()`, added via
    `cache_.add()`, identity fields set.
  - Identity-only nodes (empty `listeningOn` with non-empty `id`): added via
    `cache_.add_identity()`.

### PeerCache
- Stores all peer metadata: `id`, `pubkey`, `userAgent`, `comment`,
  `lastAttempt`, `lastConnect`, `connectAttemptCount`, `connectSuccessCount`.
- Supports both address-keyed and identity-only records.
- Disk persistence via JSON (serialized/deserialized with all fields).
- Duplicate detection and best-effort loading (corrupt file = empty cache).

### Protocol coverage
- The `nodeDiscoveryResp_v1` omits empty/unknown fields via conditional JSON
  emission (empty `id`, `userAgent`, `comment`, `publicKey` are not written).
  This is the answer to "what to send when fields are unknown."
- No pagination or maximum response size enforcement yet; `reqCount` is the only
  limit and defaults to 32.

---

## Gap 6: Outbound connection infrastructure

**Status: PARTIALLY DONE**

### Client
- `OutboundConnectionManager` in `lib/` provides a full async outbound connection
  manager: peer selection (biased toward untried peers), TCP connect with
  timeout, hello exchange, retry with backoff via `PeerSelection::select()` and
  `retryMap`, periodic peer discovery, established read loop.
- The client's `test-connection` command wires it up: runs peer discovery,
  selects a peer, connects, completes the handshake.

### Node
- The node has **no outbound connection capability**.  It is purely a passive
  listener.  `NodeState` has no reference to `OutboundConnectionManager`.
- The node never connects to discovered peers, never initiates the
  node-to-node `nodeHello_v1` exchange as the connecting party, and never sends
  `nodeDiscoveryReq_v1` to learn about the network.
- M4's requirement "Node handles connection messages, responds" is met by
  `PeerConnection`, but the passive-listener design means the node never
  discovers other nodes beyond what it absorbs from inbound client connections
  that share their peer lists.

---

## Gap 7: Connection-level timeouts and reconnection

**Status: MOSTLY DONE**

- **Hello timeout**: both `PeerConnection` (node, 10s default) and
  `OutboundConnectionManager` (client, configurable) arm a hello-receipt timer
  that fires if no valid hello is received.
- **TCP connect timeout**: `OutboundConnectionManager` arms a connect timer that
  fires if the TCP handshake does not complete in time (fixed: cancel on
  successful connect).
- **Retry/backoff**: `OutboundConnectionManager` uses `PeerSelection.select()`
  with a `retryMap` per peer; respects `maxRetries`; picks the peer with the
  oldest `lastAttempt` when all have been tried.
- **Max frame size**: both sides enforce a 1 MiB limit on accumulation with
  no newline, per the protocol spec.
- **Reconnection**: no reconnection strategy after the handshake succeeds and the
  connection drops; the client's `test-connection` is one-shot.

---

## Gap 8: Client state machine

**Status: PARTIALLY DONE**

The client now has a `test-connection` command that:

- Runs peer discovery (IRC + DNS + fallback seeds).
- Loads/examines the peer cache.
- Uses `OutboundConnectionManager` to connect.
- Completes the hello handshake.
- Periodically sends `nodeDiscoveryReq_v1` when `peerDiscoveryInterval > 0`.
- Receives and merges discovery responses into the peer cache.

Still missing from a full client connection flow:

- **Subscribe**: the client never sends `subscribeReq_v1` after the handshake
  (M6 territory, but referenced in the M4 connection sequence).
- **Ping/pong**: no keepalive during the established state; an idle connection
  stays open until the TCP stack notices the peer is gone.
- **Reconnect**: one-shot only; no reconnect if the connection drops.
- **Persistence**: the socket handed to the callback is never used for further
  I/O after `test-connection`; the manager stops after the handshake.
- **Client key persistence**: the `test-connection` command uses the config's
  `clientId` and `clientKeyPair` when available (already stored by the
  `generate_client_identity` path).

---

## Gap 9: Error handling infrastructure

**Status: DONE**

- `ProtocolErrors.h` defines all error numbers from `protocol.md` (1-7, 100-116, 200-206, 300-301):
  - Frame/content errors (1-7): UNKNOWN_MSG_TYPE, BAD_PAYLOAD_ENCODING,
    BAD_PAYLOAD_JSON, MISSING_HEADER_FIELD.
  - Message validation errors (100-108): SRC_DEST_LOOPBACK, TTL_INVALID,
    ISSUEDAT_INVALID, EXPIRESAT_INVALID, CLOCK_SKEW_EXCEEDED, MESSAGE_EXPIRED,
    NONCE_MISSING, SIGNATURE_MISMATCH, PAYLOAD_INVALID.
  - Protocol errors (200-201): NETWORK_MISMATCH, HELLO_TIMEOUT.
  - Internal errors (300-301): INTERNAL, RATE_LIMITED.
- `ProtocolException` pairs an error number with a detail string.
- `ErrorPayload` in `Message.h`/`.cpp` fully implements serialization and
  validation.
- `Message::deserialize()` and `Message::validate_incoming()` throw
  `ProtocolException` (or `std::invalid_argument`) on failures, carrying the
  appropriate error number.
- `Message::validate()` returns false for semantic violations.

What is missing: the *sending* of `error_v1` responses.  A peer that receives a
malformed or invalid message should respond with a framed `error_v1` rather than
(or in addition to) closing the connection.  Currently:

- Framing violations: connection closed immediately with no `error_v1` (correct
  per protocol.md -- no parseable msgId).
- Semantic errors (e.g. bad signature, expired message): the message throws
  during `validate_incoming()`, but the caller (`handle_frame()` in
  `PeerConnection`, `dispatch_established()` in `OutboundConnectionManager`)
  simply closes the connection or logs -- no `error_v1` is sent.

---

## Gap 10: Client subscription messages

**Status: NOT DONE**

- `SubscribeReqPayload` and `SubscribeRespPayload` are defined in
  `Message.h`/`Message.cpp`.
- Neither `PeerConnection` (node) nor `OutboundConnectionManager` (client)
  handles or sends subscription messages.
- The protocol flow says the client sends `subscribeReq_v1` after the hello, but
  no code does this.  The node's `handle_frame()` dispatcher has no
  `subscribeReq_v1` handler and would log it as unhandled.

---

## Gap 11: Network mismatch detection

**Status: NOT DONE**

- `NodeHelloPayload::networkParams` carries the full network profile (name, hash
  profiles, bucket geometry, IRC settings).  This field is populated in
  `PeerConnection::send_hello()` and `OutboundConnectionManager::send_hello()`.
- `ProtocolErrors.h` defines `ERR_NETWORK_MISMATCH` (200).
- **No code on either side** compares the received `networkParams` against the
  local configuration.  A node on `main` will happily handshake with a node on
  `test`, and neither will detect the inconsistency.
- The protocol.md specifies that incompatible differences in network name,
  bucketSize_min, numBuckets, and non-additive hashProfile differences should
  terminate the connection.  This is unimplemented.

---

## Summary: what remains for M4

| # | Gap | Status | Effort |
|---|-----|--------|--------|
| 1 | Message framing/parse | DONE | -- |
| 2 | TcpServer handshake | DONE | -- |
| 3 | Hello exchange | MOSTLY DONE (no networkParams check) | Small |
| 4 | Ping/pong keepalive | DONE | -- |
| 5 | Discovery req/resp | DONE | -- |
| 6 | Outbound connections | PARTIALLY DONE (node only listens) | Large |
| 7 | Timeouts/reconnection | MOSTLY DONE (no reconnect after drop) | Small |
| 8 | Client state machine | PARTIALLY DONE (no subscribe, no reconnect) | Medium |
| 9 | Error handling (sending) | NOT DONE (errors logged but not sent) | Medium |
| 10 | Subscribe messages | NOT DONE | Medium |
| 11 | Network mismatch detection | NOT DONE | Small |

### Highest priority remaining work

1. **Node outbound connections (Gap 6)**: The node needs an
   `OutboundConnectionManager` (or equivalent) to connect to discovered peers,
   exchange nodeHello_v1, send `nodeDiscoveryReq_v1`, and learn about the
   network.  The library component exists; the node just needs to use it.

2. **Error_v1 sending (Gap 9)**: Semantic validation failures in
   `handle_frame()` should construct and send an `error_v1` response instead of
   silently closing the connection.  This is a prerequisite for any
   non-trivial node-to-node or node-to-client interaction.

3. **SubscribeReq handling (Gap 10)**: The node should respond to
   `subscribeReq_v1` with an `error_v1` (NO_SUBSCRIPTIONS) placeholder rather
   than logging it as unhandled.  The client should send `subscribeReq_v1` after
   the handshake (or skip it when not yet implemented).

4. **Network mismatch detection (Gap 3/11)**: Compare received `networkParams`
   against local config in the hello handler, send `ERR_NETWORK_MISMATCH`, and
   close the connection on incompatible differences.
