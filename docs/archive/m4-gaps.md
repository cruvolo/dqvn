# Protocol Gaps for Milestone 4: Connections

Milestone 4 (from `proposal.md`) requires:

- Formalize message framing, headers, transport
- Formalize connection message sequence between client and node
- Propagate node network to clients
- Connection authentication/handshake
- Node handles connection messages, responds
- Client periodically requests a list of node peers
- Node provides client a peer list of nodes to connect to
- Client caches list of nodes from IRC and from node peers, for later connections

## What exists at M3

**Node daemon** (`node/src/dqvn-node.cpp`):
- IRC peer discovery, DNS seeding, fallback seeds
- `TcpServer` accepts connections but **discards all data** (comment: "All inbound traffic is discarded for now")
- `PeerCache` is loaded but no outbound connections are made

**Client** (`client/src/dqvn-client.cpp`):
- IRC peer discovery for node discovery
- DNS and fallback seed loading into `PeerCache`
- Only runs `test-submission` -- **no connect-to-node flow** at all

**`protocol.md`** defines these message types:
- `nodeHello_v1`, `clientHello_v1`
- `ping_v1` / `pong_v1`
- `error_v1`
- `goodbye_v1`
- `nodeDiscoveryReq_v1` / `nodeDiscoveryResp_v1`
- `subscribeReq_v1` / `subscribeResp_v1`
- `qsoSubmission_v1` / `qsl_v1` (M5/M6)

## Identified Gaps

### 1. No message parsing/serialization infrastructure

Neither the node nor the client has any code that:

- Parses the wire-format JSON framing (LF-delimited, max 1 MiB)
- Deserializes a JSON header into its fields (`msgId`, `msgType`, `src`, `dest`, `payload`, `signature`, `ttl`, `seenBy`, `sourceRoute`)
- Validates a signature against a known public key (TOFU model)
- Constructs outbound message headers (generating `msgId`, signing the payload, populating routing fields)

**What's needed**: A `Message` class or set of functions in `lib/` that handles frame parsing, header construction, payload signing, and signature verification. The existing `KeyPair` classes can sign/verify, but there is no wrapper connecting them to the wire format.

**Files affected**: `lib/src/` (new module), `node/src/TcpServer.cpp`, `client/src/dqvn-client.cpp`

---

### 2. TcpServer discards all data -- no handshake

`node/src/TcpServer.cpp` `Connection::do_read()` has a `// All inbound traffic is discarded for now.` comment and just logs received bytes. It needs a connection state machine:

- Maintain a per-connection read buffer and parse LF-terminated frames
- On the first complete frame, dispatch by `msgType`:
  - **node peer**: wait for `nodeHello_v1`, validate the public key (TOFU), send own `nodeHello_v1` back, then enter normal operation
  - **client**: send `nodeHello_v1` first (as the listening server), then wait for `clientHello_v1`, validate, enter normal operation
- Handle `ping_v1`/`pong_v1` keepalive timers
- Handle `goodbye_v1` clean disconnect
- Handle `error_v1` responses

**What's missing from `protocol.md`**:
- The node needs to **distinguish client vs node connections** after the TCP open. The listening node always sends `nodeHello_v1` first. If the reply is another `nodeHello_v1` it is a peer node; if `clientHello_v1` it is a client. This **type discrimination by response** should be explicitly documented.

**Files affected**: `node/src/TcpServer.cpp`, `protocol.md`

---

### 3. No Hello message exchange implementation

Neither `nodeHello_v1` nor `clientHello_v1` payloads are constructed, sent, or parsed anywhere.

**Node needs to**:
- Upon accept, build a `nodeHello_v1` payload (id, userAgent, comment, listeningOn addresses, publicKey, networkParams)
- Sign the payload and send the framed message
- Receive the peer's hello, extract their public key, store in a TOFU key store, validate the signature

**Client needs to**:
- Receive the node's `nodeHello_v1`, extract the node's public key, store in TOFU
- Send `clientHello_v1` (id, userAgent, publicKey)

**TOFU key store**: A new component is needed: a persistent mapping of peer ID -> public key, with first-seen trust semantics. Referenced in `protocol.md` ("signature validation model will be 'trust on first use'") but not elaborated or implemented.

**What's missing from `protocol.md`**:
- No timeout specification for how long the node waits for the hello response before dropping the connection
- No specification for the **network mismatch** response -- what happens when a connecting node sends `nodeHello_v1` with incompatible `networkParams` (wrong salt, different bucket sizes)? The doc mentions `error_v1` but neither defines error numbers nor specifies which fields must match for compatibility.

**Files affected**: `lib/src/` (new Message module, TOFU store), `node/src/TcpServer.cpp`, `client/src/dqvn-client.cpp`, `protocol.md`

---

### 4. No keepalive (ping/pong) implementation

The `ping_v1`/`pong_v1` message types are defined but never sent or responded to. Needs:

- A per-connection timer: send `ping_v1` after 60s of no messages (any type counts)
- Respond to `ping_v1` with `pong_v1` (matching the numeric id)
- Drop connection if no `pong_v1` within 30s of a `ping_v1`
- Both sides also send `ping_v1` if they have not heard from the peer in 90s

**Files affected**: `lib/src/` (new Connection or Timer module), `node/src/TcpServer.cpp`, `client/src/dqvn-client.cpp`

---

### 5. No nodeDiscoveryReq/Resp exchange

These messages handle the M4 requirements "Client periodically requests a list of node peers" and "Node provides client a peer list". Neither side sends or handles them:

**Node needs to**:
- Handle `nodeDiscoveryReq_v1` by returning its known peers (from `PeerCache` plus its own identity) as a `nodeDiscoveryResp_v1`

**Client needs to**:
- Send `nodeDiscoveryReq_v1` after the hello handshake
- Parse the response and add discovered peers to its `PeerCache`

**What's missing from code** (`PeerCache` deficiency):
- `PeerCache` stores only `Peer` (address + port) -- not `userAgent`, `comment`, or `publicKey`. When responding to `nodeDiscoveryReq_v1`, the node cannot populate those fields. Options:
  a. Extend the cache to store peer metadata
  b. Node fetches that info from each peer directly
  c. `nodeDiscoveryResp_v1` omits these fields when unknown

**Protocol gap**: The `nodeDiscoveryResp_v1` payload includes `userAgent`, `comment`, `listeningOn`, and `publicKey`, but there is no specification for what to send when these fields are unknown. Also, no maximum response size or pagination strategy for large networks is defined.

**Files affected**: `lib/src/PeerCache.cpp`, `lib/src/PeerCache.h`, `node/src/TcpServer.cpp`, `client/src/dqvn-client.cpp`, `protocol.md`

---

### 6. No outbound connection infrastructure

The node only listens for inbound connections. M4 needs the node to also:

- Connect outbound to discovered peers in `PeerCache`
- Perform the `nodeHello_v1` exchange as the connecting party
- Send `nodeSyncReq_v1` to synchronize state (sync itself is M5, but the request and response plumbing belongs here)

This requires an `OutboundPeerManager` or similar that periodically picks peers from the cache, opens connections, completes the handshake, and manages the connection lifecycle.

**What's missing from `protocol.md`**:
- No reconnection strategy or backoff specification
- No maximum number of concurrent outbound connections
- Should the node attempt to connect to all cached peers or only a subset?
- Should the node disconnect from some peers to make room for new ones?

**Files affected**: `node/src/` (new module), `protocol.md`

---

### 7. Connection-level timeouts and reconnection logic

`protocol.md` says "A peer that opens a connection and never completes a frame ... should additionally be reaped by a connection-level timeout" but there is no implementation. The `Connection` class needs:

- Accept timeout: drop a peer that does not send a valid frame within some interval (e.g. 30s after accept)
- Hello wait timeout: drop if no `nodeHello_v1`/`clientHello_v1` received within some interval after the first frame
- Reconnection: node should periodically retry peers it has cached but is not connected to

**Not specified in `protocol.md`**:
- Reconnection backoff strategy (linear, exponential?)
- Maximum number of concurrent outbound connections
- Maximum number of concurrent inbound connections

**Files affected**: `node/src/TcpServer.cpp`, `protocol.md`

---

### 8. No client state machine

The client currently has no connect-to-node flow. The only command is `test-submission` which runs locally. M4 needs the client to:

- Pick a node from its `PeerCache`
- Open a TCP connection
- Await the node's `nodeHello_v1`
- Send `clientHello_v1`
- Handle ping/pong keepalive
- Send `nodeDiscoveryReq_v1` to get the peer list
- Cache the discovered peers locally (in `PeerCache`)
- Handle `goodbye_v1` and reconnect if needed

Either a new command (e.g. `connect` or `discover`) or changes to support interactive mode.

**Files affected**: `client/src/dqvn-client.cpp`, `client/src/` (new module or new command implementation)

---

### 9. Error handling infrastructure

`protocol.md` defines the `error_v1` message shape but:

- `errorNum` values are a TODO (the section is blank)
- There is no code to construct or parse error messages
- No specification for which errors are recoverable vs fatal for a connection

**What needs to happen**: Define the error number table, implement `error_v1` construction and handling on both sides.

Error numbers should cover at minimum:
- `NETWORK_MISMATCH` -- incompatible network hash profiles
- `INVALID_SIGNATURE` -- signature validation failed
- `UNKNOWN_MSG_TYPE` -- unrecognized `msgType`
- `MALFORMED_PAYLOAD` -- payload cannot be parsed for its message type
- `INVALID_REQUEST` -- message is semantically invalid for the current connection state
- `AUTHENTICATION_FAILED` -- hello exchange did not validate

**Files affected**: `protocol.md`, `lib/src/` (new Message module), `node/src/TcpServer.cpp`

---

### 10. Client subscription messages (M6 adjacency)

The connection sequence in `protocol.md` says the client sends `subscribeReq_v1` after the hello. These messages are defined (M6 territory) but are referenced in the M4 connection flow. The hello exchange flow cannot be implemented without acknowledging `subscribeReq_v1` (even if just with a stub response that says "subscriptions not yet implemented").

**Workaround**: The node responds to `subscribeReq_v1` with an `error_v1` (NO_SUBSCRIPTIONS = unimplemented) for now, rather than implementing the full subscription machinery.

**Files affected**: `node/src/TcpServer.cpp`

---

### 11. Network mismatch detection

`nodeHello_v1` carries `networkParams` including hash profile table, bucket sizes, and network name. When two nodes from different networks (main vs test, or different hash profile versions) connect, the protocol should detect this and produce an `error_v1`. Needs:

- Validation logic in the node comparing received `networkParams` against its own
- Defined error number for network mismatch
- The connecting node should also validate the responder's `networkParams`
- For the `main` and `test` networks: should a main node accept a test node's connection at all? Probably not, but the protocol should say so.

**Files affected**: `lib/src/` (new Message validation), `node/src/TcpServer.cpp`, `protocol.md`

---

## Required Components by Location

### `lib/src/` (new modules)

| Component | Description |
|---|---|
| **Message framing/parse** | LF-delimited JSON frame parser; header + payload deserialization |
| **Message header construction** | Build signed message headers with msgId, src, dest, ttl, etc. |
| **TOFU key store** | Persistent peer ID -> public key mapping with first-seen trust |
| **Connection state machine** | Track connection phase (Hello wait -> Established -> Closing) |
| **Ping/pong timer** | Per-connection keepalive timer management |

### `node/src/` (new or extended modules)

| Component | Description |
|---|---|
| **TcpServer connection handler** | Replace discard stub with frame parsing, hello exchange, state machine |
| **OutboundPeerManager** | Connect to cached peers, do hello exchange, manage lifecycle |
| **Error response construction** | Build and send `error_v1` messages |

### `client/src/` (new or extended modules)

| Component | Description |
|---|---|
| **Connect flow** | Pick a node from cache, open TCP, do hello, discover peers |
| **New command(s)** | `connect` or `discover` command to drive the flow |

### `protocol.md` (documentation)

| Item | Description |
|---|---|
| **Type discrimination** | How the node distinguishes client-hello from node-hello by msgType |
| **Hello response timeout** | How long to wait for the hello response |
| **Network mismatch** | Which `networkParams` fields must match for compatibility |
| **Error number table** | Define the `error_v1` `errorNum` values |
| **Peer metadata** | What to populate in `nodeDiscoveryResp_v1` when fields are unknown |
| **Reconnection** | Strategy, backoff, max concurrent connections |