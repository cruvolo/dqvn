# Outbound message validation

## Summary

Every message this component puts on the wire should be semantically valid. If an outbound message
fails validation, that is a configuration or producer bug: the component must log a fatal error with
enough detail to diagnose it and stop, rather than send bogus data to a peer.

The work is split into two stages so that stage 2 never stops a healthy component on data it
legitimately produces:

- **Stage 1** fixes message generation. Every message the node and client produce must pass the
  outbound rules. No fatal behavior is added; the component keeps running.
- **Stage 2** adds `Message::validate_outgoing()` at the two send funnels and makes a failure fatal.

Scope: DQVN protocol messages sent over TCP by `node` and `client`. IRC discovery output (`IrcClient`)
and command output such as `dqvn-client test-submission` are not DQVN messages and are out of scope.

## Outbound paths today

There are exactly two funnels through which DQVN messages reach a socket. All four connection types
pass through one of them:

| Connection type | Class | Funnel | Write call |
|---|---|---|---|
| Inbound node | `dqvn::node::PeerConnection` | `send_message()` | `PeerConnection.cpp:1531` |
| Inbound client | `dqvn::node::PeerConnection` | `send_message()` | `PeerConnection.cpp:1531` |
| Outbound node | `dqvn::OutboundConnectionManager` | `send_message()` | `OutboundConnectionManager.cpp:1360` |
| Outbound client | `dqvn::OutboundConnectionManager` | `send_message()` | `OutboundConnectionManager.cpp:1360` |

The first two live in `node/src/`, the last two in `lib/src/`.

`PeerConnection::relay_message()` delegates to `send_message()`, and
`TcpServer::relay_to_all_inbound_nodes()` / `NodeNodeConnectionManager::relay_to_all_outbound_nodes()`
call those two funnels. So a single validation hook in each funnel covers every DQVN message, including
relays, hellos, keepalives, errors, goodbyes, discovery, and subscription traffic.

Producers that call the funnels (all must keep working after validation is enabled):

`PeerConnection`: hello (`:168`), pong (`:828`), discovery response (`:1002`), subscription response
(`:1174`), error (`:1405`, `:1443`), goodbye (`:1485`), ping (`:1591`).

`OutboundConnectionManager`: hello (`:613`), pong (`:1043`), error (`:1232`), goodbye (`:1270`),
discovery request (`:1808`), ping (`:1870`).

Client: `test-connection` sends `subscribeReq_v1` through `OutboundConnectionManager::send_message()`
(`client/src/dqvn-client.cpp:521-544`).

## What is validated today, and what is not

`Message::validate_incoming()`, `validate_without_signature()`, and `validate_seenby()` exist
(`lib/src/Message.cpp:1198-1342`). They check:

- `src`, `dest`, every `sourceRoute` entry, and every `seenBy` entry are syntactically valid ids
  (`ERR_ID_INVALID`), and `src != dest` unless `dest` is `"*"` (`ERR_SRC_DEST_LOOPBACK`).
- `ttl > 0` (`ERR_TTL_INVALID`).
- `issuedAt > 0`, `expiresAt` bounds and ordering, and the clock-skew and expiry windows
  (`ERR_ISSUEDAT_INVALID`, `ERR_EXPIRESAT_INVALID`, `ERR_CLOCK_SKEW_EXCEEDED`, `ERR_MESSAGE_EXPIRED`).
- `nonce` is non-empty (`ERR_NONCE_MISSING`).
- The payload's own `validate()` returns an empty string (`ERR_PAYLOAD_INVALID`).
- Optionally, `seenBy.back()` is the peer the message arrived from (`ERR_SEENBY_INVALID`).
- Optionally, the signature matches the claimed origin (`ERR_SIGNATURE_MISMATCH`).

Incoming validation already verifies a relayed message's signature whenever the originator's key is
known. `PeerConnection` (`node/src/PeerConnection.cpp:756-774`) and `OutboundConnectionManager`
(`lib/src/OutboundConnectionManager.cpp:952-972`) look the originator up and call
`validate_incoming()` with its key, falling back to `validate_without_signature()` only when the key is
unknown. Stage 1 adds tests to lock this in; if implementation finds a path where a known key is not
used, it is fixed there.

Nothing calls any of this on the send side. The `Message` constructor
(`lib/src/Message.cpp:1053-1110`) serializes `payload_->to_json()` and signs it without asking whether
the payload is semantically valid, and `prepare_for_relay()` can mutate `ttl` and `seenBy` after
construction. Anything produced by a config error, an empty cache, or a payload built with a defaulted
field goes straight to `serialize()`.

## Invalid outbound messages that are possible today

These are the concrete cases found while tracing the code. Stage 1 fixes each one.

1. Empty discovery response. `PeerConnection::handle_discovery_req()` logs "Still send a response with
   an empty nodes list" and calls `send_message()` with an empty `nodes` array
   (`node/src/PeerConnection.cpp:986-1002`). `NodeDiscoveryRespPayload::validate()` rejects exactly that
   ("nodes array is empty", `lib/src/Message.cpp:754-760`). A correctly configured node with an empty
   peer cache therefore emits a message its own validator rejects.
2. Discovery entries with half an identity. The same handler copies `PeerInfo` fields into `NodeInfo`.
   A cache entry with an `id` but no `pubkey` yields "node has id but no publicKey"; an anonymous entry
   with a `pubkey` yields "node has publicKey but no id" (`lib/src/Message.cpp:760-780`). Both are
   rejected by the validator.
3. Relay with no TTL left. The relay handler checks `msg.header().ttl <= 0` before
   `prepare_for_relay()`, then decrements (`node/src/dqvn-node.cpp:794-801`). A message that arrives
   with `ttl == 1` leaves this node with `ttl == 0` and is relayed anyway, which `validate_*` rejects
   (`ERR_TTL_INVALID`).
4. Looped relay and `seenBy`. `prepare_for_relay()` appends the local id only when absent
   (`lib/src/Message.cpp:1380-1385`). A message that returns to a node already in `seenBy` is relayed
   with the local id somewhere in the list but not at the end. Loops are not allowed: the relay must
   drop such a message, and `prepare_for_relay()` must append unconditionally so `seenBy.back()` is
   always the local id.
5. Handshake errors with an unknown peer id. `send_error_v1()` and `send_goodbye_and_close()` address
   the message to `remote_id_`. Before a hello has established that id, `dest` is the empty string,
   which is neither `"*"` nor a valid id and would fail validation. The current call sites are mostly
   after the id is known, but the path exists (for example an error raised while processing a bad
   `nodeHello_v1` before `remote_id_` is assigned in the inbound path).
6. Hello payloads from an incomplete identity. `NodeHelloPayload::validate()` requires non-empty
   `id`, `publicKey`, and `listeningOn`; `ClientHelloPayload::validate()` requires non-empty `id` and
   `publicKey`. A missing keypair or an empty advertised address list produces an invalid hello. The
   `Message` constructor already throws when there is no keypair, so this is usually caught earlier,
   but the producer should not rely on that.

## Stage 1: fix message generation

Stage 1 changes producers and the inbound loop check. It does not add outbound validation or fatal
behavior, so the component keeps running throughout.

### 1.1 `seenBy` and loops

The rule for every message that reaches a send funnel is: `seenBy` is non-empty, its last entry is the
local component id, and the local id appears exactly once. Loops are not allowed.

- Add `bool Message::has_seen(const std::string& id) const` to `Message` (a thin wrapper over
  `std::find` on `header_.seenBy`).
- `prepare_for_relay()` (`lib/src/Message.cpp:1344`): append `local_node_id` unconditionally. Remove
  the "unless already present" branch. Document that the caller must not relay a message that already
  names the local id.
- Relay handler (`node/src/dqvn-node.cpp:794-812`): before `prepare_for_relay()`, if
  `msg.has_seen(node_state->id())`, log at debug and return without relaying. This is the loop drop.
- Inbound established dispatch (`node/src/PeerConnection.cpp` and
  `lib/src/OutboundConnectionManager.cpp`): after validation and before dispatch, if
  `parsed->has_seen(local_id)`, log and drop the message. Message history already catches a duplicate
  `msgId` or nonce, but the seenBy check is explicit and still works when history is disabled.
- Result: a locally originated message has `seenBy == {local_id}` from the constructor; a relayed
  message has the local id appended exactly once at the end.

### 1.2 Relay TTL

After `prepare_for_relay()`, re-check `msg.header().ttl`. If it is zero or less, return without
relaying (`node/src/dqvn-node.cpp:801`). The message may still be consumed locally; only forwarding
stops.

### 1.3 Empty discovery response

Allow an empty `nodes` array in `NodeDiscoveryRespPayload::validate()` and state in `protocol.md` that a
node with no peers answers with an empty list. The alternative, suppressing the response, leaves the
requester waiting for a reply it was promised. The producer and the validator must agree.

### 1.4 Discovery entries

In `PeerConnection::handle_discovery_req()`, for an entry whose `id` is set but `publicKey` is empty send
only IP and port information.  Also, drop a `publicKey` when `id` is empty (treat the peer as anonymous,
sending only IP and port).  A cache entry can legitimately be partial; the response must not carry a half
identity.

### 1.5 Handshake errors with an unknown peer id

When `remote_id_` is empty, suppress the frame rather than sending it with an empty `dest`. Put the
check in `send_error_v1()` and `send_goodbye_and_close()` so every call site is covered:
`send_error_v1()` returns without sending; `send_goodbye_and_close()` closes the connection without
sending a goodbye. There is no id for `inResponseTo` either, so there is nothing useful to send.

### 1.6 Hello producers

Fail fast at startup instead of discovering the problem on the first hello:

- Node: if the keypair is missing or `listening_on()` is empty after looking up interfaces and using
  ipify, log a fatal error and exit before serving. `NodeHelloPayload::validate()` requires both.
- Client: if the configured keypair cannot be loaded, log a fatal error and return `EXIT_FAILURE`
  from `test_connection_command()` instead of warning and continuing.

### 1.7 Incoming validation audit

Confirm that a relayed message is signature-verified whenever the originator key is known, and add
tests that lock it in. The existing `testRelayedMessageVerifiedAgainstOriginatorKey`
(`lib/tests/test_connection_manager_validation.cpp:195`) covers the outbound manager; add the matching
node-side case if it is missing. If implementation finds a path where a known key is not used, fix it
in stage 1.

### Stage 1 tests

1. `lib/tests/test_message_history.cpp` (extend): `prepare_for_relay()` appends the local id
   unconditionally; `has_seen()` reports a loop; a looped message is not relayed.
2. `node/tests/test_node_peer.cpp` (extend): a relayed `qsoSubmission_v1` with `ttl == 1` is not forwarded; a
   message whose `seenBy` already names the node is dropped.
3. `node/tests/test_node_tcp.cpp` (extend): an empty-cache discovery request gets a valid empty
   response (or no response, per the decision) and the node stays up.
4. `node/tests/test_node_discovery.cpp` (extend): a cache entry with an id but no key does not produce
   a half-identity entry.
5. `node/tests/test_node_config.cpp` (extend): a node with no listening addresses fails at startup.
6. `client/tests/test_client.cpp` (extend): a client with no usable keypair fails before connecting.

## Stage 2: outbound validation and fatal stop

### Validator

Add to `lib/include/Message.h` / `lib/src/Message.cpp`:

```cpp
// Validate a message this component is about to send. `local_id` is this
// component's id. `signing_key` is the key the message's signature must
// verify against: this component's own key for a locally originated message
// (src == local_id), or the originator's key when this component knows it for
// a relayed message. Pass nullptr for a relayed message whose originator key
// is unknown; the signature is then only checked for presence. A locally
// originated message with a null key is an internal error.
// Throws ProtocolException on the first failure, with an error number that
// names the specific defect.
void validate_outgoing(const std::string& local_id,
                       const crypto::KeyPair* signing_key) const;
```

Rules, split by whether the message is local or relayed. Local means
`header().src == local_id`; relayed means anything else.

| Check | Locally originated | Relayed |
|---|---|---|
| `src`, `dest`, `sourceRoute`, `seenBy` ids valid | yes | yes |
| `src != dest` unless `dest == "*"` | yes | yes |
| `ttl > 0` (evaluated after any clamp/decrement) | yes | yes |
| `nonce` non-empty | yes | yes |
| `issuedAt > 0`, `expiresAt` ordering and absolute bounds | yes | yes |
| clock skew / expiry against local wall clock | yes | no (see below) |
| `payload_->validate()` empty | yes | yes |
| `seenBy` non-empty, `seenBy.back() == local_id`, local id appears once | yes | yes |
| `seenBy.front() == src` | yes | no |
| `signature` non-empty | yes | yes |
| signature verifies against `signing_key` | yes (key required) | yes when the key is known |

The relay signature check is defense in depth. Incoming validation already verified the signature when
the originator key was known (see "What is validated today"), so this catches a message mutated after
acceptance, not a new trust decision. When the key is unknown, only presence is checked, matching the
inbound fallback.

The clock-skew and expiry checks are deliberately skipped for relayed messages. Those checks describe
the originator's clock and lifetime, and were already applied when the message was accepted inbound.
Re-applying them on the send path creates a race: a message accepted just inside the inbound skew
window could cross it between dispatch and relay, and a correctly operating node would then be killed
for forwarding a message it was entitled to forward. The remaining checks still catch every structural
defect.

`validate_outgoing()` reuses the same helpers as `validate_without_signature()` so the rules cannot
drift, but it is a separate method because the seenBy and signature rules differ by role.

Do not fold this into `validate_incoming()`: the incoming signature check uses the claimed origin's
key, while the outgoing check uses this component's key or the known originator key, and the relay
clock exemptions differ.

### Fatal mechanism

Throwing an ordinary exception is not sufficient. The send path runs inside Boost.Asio handlers that
deliberately catch `std::exception` (and one `catch (...)`) to report protocol errors to the peer and
keep running; a validation failure thrown there would be swallowed, turned into an `error_v1`, or
converted into a goodbye, and the component would keep running with bad data. Every such catch site
would have to rethrow, which is easy to miss and to regress.

Instead, add a component-level fatal hook to `ComponentState` (`lib/include/ComponentState.h`):

```cpp
// Supply the action to take on an unrecoverable error. The handler must not
// return. The default handler, used when none is installed, logs the reason
// and calls std::_Exit(EXIT_FAILURE).
void set_fatal_error_handler(std::function<void(const std::string&)> handler);

// Report an unrecoverable error and stop. Logs at fatal severity through the
// configured sinks, flushes the log, then invokes the handler. Never returns.
[[noreturn]] void fatal_error(const std::string& reason) const;
```

- The send funnel calls `state.fatal_error(...)` with a complete diagnostic: component id, connection
  context (`origin_`, `remote_id_`, node or client), full message header (with payload omitted or
  truncated), the decoded payload, and the validator's exception text.
- `fatal_error()` logs at fatal severity, calls a new `Log::flush()` (`boost::log::core::get()->flush()`)
  so the reason survives the exit, then invokes the handler. If no handler is installed it logs and
  calls `std::_Exit(EXIT_FAILURE)`; `std::_Exit` is standard C++, so no Platform abstraction is needed.
- The node installs a handler after constructing `NodeState` that logs a final "node stopping for
  manual intervention" line and calls `std::_Exit(EXIT_FAILURE)`. The client does the same on its
  `ComponentState`. No goodbye is attempted: the component cannot be trusted to serialize a correct
  frame at that point, and an invalid message implies human investigation, not a transient fault.
- Tests install a handler that throws a dedicated `FatalOutboundError`, so a failing `send_message()`
  can be asserted without killing the test binary. The no-return contract makes this safe. A test that
  forgets to install a handler would abort the suite, which is a visible failure rather than a silent
  pass.

Rationale for a handler rather than a new exception type: an exception changes the shape of every
catch in the send path and reintroduces the swallowing problem, while a hook makes the stop happen at
a single, auditable point. It also keeps `ProtocolException` about wire protocol errors, which this is
not.

No new `ProtocolError` number is introduced: nothing about this failure is reported on the wire, so
`ProtocolErrors.h` stays in sync with `protocol.md`.

### Integration

1. `PeerConnection::send_message()` (`node/src/PeerConnection.cpp:1503`): resolve the signing key
   before validating.
   - When `msg.header().src == node_.id()`, use `node_.keypair().get()`.
   - Otherwise look the originator up with `originator_pubkey(msg.header().src)`. When a PEM is
     returned, load it into an `Ed25519KeyPair` and pass its address; when none is returned, pass
     `nullptr`.
   - Call `msg.validate_outgoing(node_.id(), key)`. Catch `ProtocolException` and call
     `node_.fatal_error(...)` with the connection context; do not let it reach the handler's existing
     `catch (std::exception&)`.
   - A cached key that is present but fails to load is corrupt state: call `fatal_error()` with the
     load error.
2. `OutboundConnectionManager::send_message()` (`lib/src/OutboundConnectionManager.cpp:1319`): the
   same resolution with `state_->id()`, `state_->keypair().get()`, and `originator_pubkey()`. The
   `state_` pointer is valid for every send after `start()`; guard the pre-`start()` case with an
   internal error.
3. Validate before any bookkeeping side effects. In `OutboundConnectionManager`, validate before
   `requested_subscribe_patterns_` is updated, so a rejected `subscribeReq_v1` does not alter
   connection state. In `PeerConnection`, validate before `writes_->send()` and before
   `trace_outgoing()`.
4. Both funnels are used by all four connection types, so no per-type code is needed.

### Stage 2 tests

1. `lib/tests/test_message_outgoing.cpp` (new): table-driven tests for `validate_outgoing()`.
   - Locally originated valid messages for every payload type pass.
   - A malformed `dest`, `src`, `sourceRoute`, or `seenBy` entry fails with `ERR_ID_INVALID`.
   - `ttl == 0` fails with `ERR_TTL_INVALID`; this is the relay case.
   - An empty `nonce`, empty `signature`, and a signature from the wrong key fail.
   - A payload missing a required field fails with `ERR_PAYLOAD_INVALID` for each payload type.
   - `seenBy.back() != local_id` fails; a local id appearing twice fails (loop).
   - A relayed message with `issuedAt` far in the past and an expired `expiresAt` passes, proving the
     clock exemption, while a relayed message with `ttl == 0` still fails.
   - A relayed message with a known originator key and a bad signature fails; with an unknown key and
     a present signature it passes.
2. `lib/tests/test_connection_manager_session.cpp` (extend): install a throwing fatal handler, call
   `OutboundConnectionManager::send_message()` with an invalid message, and assert the handler ran and
   that the fake peer received nothing. Repeat with a valid message to prove the funnel still sends.
3. `lib/tests/test_connection_manager_validation.cpp` (extend): a relayed message whose originator key
   is known and whose signature is bad is refused inbound (locks in the stage 1 audit).
4. `node/tests/test_node_tcp.cpp` (extend): a node process that would produce an invalid frame stops
   with a fatal log rather than sending it. If a producer path cannot be provoked without a test seam,
   cover the shared validator and the outbound-manager funnel, and note the gap.
5. `lib/tests/test_log.cpp` (extend): `Log::flush()` does not throw and is safe before `init()`.

## Verification

Per `CLAUDE.md`, after each stage:

```sh
make clean && make -j8
make test
```

No ASan/UBSan or valgrind run is required for this task unless requested. Do not introduce em/en
dashes, trailing whitespace, or CRLF.

## Documentation

- Update `protocol.md` with the discovery-response emptiness decision, the no-loop rule for `seenBy`,
  and a short statement that senders validate their own outbound frames.
- Update the `Message` class comment in `lib/include/Message.h` to describe the incoming and outgoing
  validation split and the `seenBy` rule.
- No change to `errors` on the wire is needed.

## Open decisions

1. Empty `nodeDiscoveryResp_v1`: allow an empty list (recommended) or suppress the response.

    Allow it to be empty.  Log the detail.

2. Errors raised before the peer's id is known: suppress (recommended) or send to `"*"`.

    Suppress and disconnect, similar to malformed frames.  Log the detail of the error.

3. Whether `qsoSubmission_v1` / `qsl_v1` should additionally be required to carry `dest == "*"`. This is a
   plausible rule but is not currently enforced inbound either, so it is left out of the initial
   change to avoid a new behavioral requirement.

    Leave the current functionality.  This question will be answered in Milestone 5.

4. A cached originator key that is present but cannot be parsed: fatal (recommended, it is corrupt
   state) or treat as unknown and log a warning.

   If it is cached and fails parsing, the key and ID should be removed from the cache, but the IP and
   port should remain.  Log prominently.

