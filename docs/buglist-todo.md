# Bug List To Do

Source: an audit of `Message` decoding/validation, the hello handshake, and the established-state receive
paths on 2026-11-27.  Line numbers are from commit `6a9a15e` and will move; each owner must re-verify the
finding against the current tree before patching.  No runtime reproduction was done for the audit; every
item starts with a new failing test.

Scope: framing, header/payload validation, hello handling, and established-state dispatch in
`node/src/PeerConnection.cpp` and `lib/src/OutboundConnectionManager.cpp`.  `qsoSubmission_v1`/`qsl_v1` payload
semantic validation (the TODOs in `QsoSubmissionPayload::validate()`) is explicitly out of scope.

Severity:

- Critical: remote, unauthenticated termination of the node process.
- High: authentication/authorization bypass, message loss, or a protocol rule an attacker can drive.
- Medium: correctness or observability gap with a plausible operational impact.
- Low: cleanup, hardening, or a decision needed before more code is built on top.

Process: one item per triage unit.  Every fix lands with regression tests that fail on the current tree.
Verify with `make clean && make -j16` then `make test`.  Never commit; leave the working tree for review.
Items marked `Design question` need a written decision, and usually a `protocol.md` update, before or with the
patch.

## Summary

| #  | Severity | Type           | Title                                                              | Resolution |
|----|----------|----------------|--------------------------------------------------------------------|------------|
| 1  | Critical | Bug            | Malformed or empty publicKey in nodeHello_v1 terminates the node   | Fixed      |
| 2  | Critical | Bug            | Error/goodbye to an invalid peer id terminates the node            | Fixed      |
| 3  | High     | Bug            | Inbound clientHello_v1 bypasses signature and payload validation   | Fixed      |
| 4  | High     | Bug            | Hellos are not recorded, so a captured hello can be replayed       | Fixed      |
| 5  | High     | Refactor/Design| Unify established-state message handling (inbound and outbound)    | Done       |
| 6  | High     | Bug+Design     | Inbound keeps the link after validation failure; outbound closes   | Fixed      |
| 7  | High     | Bug+Design     | An invalid error_v1 is answered with an error_v1                   | Fixed      |
| 8  | High     | Bug            | remember_as_seen before has_seen lets seenBy poison the history    | Fixed      |
| 9  | High     | Bug            | Outbound handshake failures other than 203 are not reported        | Fixed      |
| 10 | High     | Test           | Extend dqvn-fuzzer: hello content mutation, replay, policy cases   | Done       |
| 11 | Medium   | Bug            | Empty frame in established state is silently ignored inbound       | Fixed      |
| 12 | Medium   | Bug            | Known-but-unexpected types report ERR_UNKNOWN_MSG_TYPE             | Fixed      |
| 13 | Medium   | Design         | Unexpected pong id: define the policy and the error code           | Done       |
| 14 | Medium   | Bug            | Oversized frames and read errors skip the protocol's error_v1      | Fixed      |
| 15 | Medium   | Bug+Design     | nonce is checked only for emptiness, not base64 or 16 bytes        | Fixed      |
| 16 | Medium   | Bug+Design     | msgId is never validated; signature input separators unguarded     | Fixed      |
| 17 | Medium   | Design         | dest is not enforced against message semantics or the receiver     | Fixed      |
| 18 | Medium   | Design         | sourceRoute is unvalidated and source routing is unimplemented     | Fixed      |
| 19 | Medium   | Bug            | A relayed message may claim the local component id as its src      | Fixed      |
| 20 | Medium   | Design         | No rate limiting; ERR_RATE_LIMITED is defined but unused           | Future     |
| 21 | Medium   | Bug+Design     | Subscribe callsign globs and `after` are not validated             | Fixed      |
| 22 | Low      | Bug+Design     | Frame parse errors are reported as ERR_BAD_PAYLOAD_JSON            | Fixed      |
| 23 | Low      | Bug            | Handler failures are reported as ERR_PAYLOAD_INVALID               | Fixed      |
| 24 | Low      | Bug            | Decoded payload is not required to be a JSON object                | Fixed      |
| 25 | Low      | Bug            | Non-array sourceRoute/seenBy is silently discarded                 | Fixed      |
| 26 | Low      | Bug+Design     | networkParams requirement lives only in the consumers              | Fixed      |
| 27 | Low      | Refactor       | OutboundConnectionManager decodes the payload a second time        | Done       |
| 28 | Low      | Design         | Bounded history cannot honor "msgId must never be reused"          | Not a bug  |
| 29 | Medium   | Test           | dqvn-fuzzer reports false failures against the current policy      | Done       |
| 30 | Medium   | Bug            | A listener answers a forged-key nodeHello_v1 with 107 and goodbye  | Done       |
| 31 | Low      | Design         | Decide whether a hashProfiles year-coverage difference is a mismatch| Done      |
| 32 | Low      | Test           | MessageDestRouteSuite misses the "deliver to yourself" route shape | Done       |
| 33 | Low      | Refactor       | Replace concrete Ed25519KeyPair call sites with KeyPair            | Done       |
| 34 | Low      | Bug+Perf       | Peer public key PEM is re-parsed on every frame                    | Fixed      |

Design questions requiring a decision (in addition to the fix): 5, 6, 7, 13, 15, 16, 17, 18, 20, 21, 22,
26, 28, 31.  Recommended reading order for a designer: 17 and 18 together, then 5, then the rest.

Items 33 and 34 were added on 2026-12-03 from `docs/post-quantum-crypto.md` sections 8.1.1 and 8.1.2.
They are algorithm agility and performance work rather than defects found by the 2026-11-27 audit: neither
changes behavior on the wire, and both are worth landing whether or not a post-quantum move ever happens.

---

## Critical

### 1. Malformed or empty publicKey in nodeHello_v1 terminates the node

**Severity:** Critical
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:519-607` (the nodeHello branch, especially 588-607),
`lib/src/Message.cpp:423-439` (`NodeHelloPayload::validate`), `lib/src/crypto/KeyPair.cpp:34-63`,
`node/src/dqvn-node.cpp:917-930`.

**Problem:** The hello branch parses the presented PEM with
`crypto::Ed25519KeyPair::load_public_key_pem()` inside a `try` that catches only `ProtocolException`
(`PeerConnection.cpp:595`).  A malformed PEM makes `parse_pem_key()` throw `std::runtime_error`
(`KeyPair.cpp:53-56`); the wrong algorithm throws `std::invalid_argument` (`KeyPair.cpp:98-103`).  Neither
is a `ProtocolException`, so the exception escapes `handle_frame()` and the Asio read completion, then
escapes `io.run()`, and the main catch in `dqvn-node.cpp:917-930` returns `EXIT_FAILURE`.  The payload's
own `validate()` (which rejects an empty `publicKey`) is not reached, because it runs inside
`validate_incoming()` at `PeerConnection.cpp:594`, after the load.

An unauthenticated peer can trigger this with one TCP connection and one frame: read the node's hello on
accept, then send a `nodeHello_v1` with a different id, a valid header, matching payload id, the node's
own `networkParams`, a non-empty `listeningOn`, and `"publicKey": ""` (or `"x"`, or a valid RSA PEM).

**Expected:** The hello is refused with `ERR_PAYLOAD_INVALID` (108) plus a goodbye, the connection is
closed, and the node keeps serving.  No identity is pinned and no connection state is recorded.

**Fix:** Two layers, both worth doing:

1. In the nodeHello branch, wrap the PEM load plus `validate_incoming()` in a `catch (const std::exception&)`
   that converts a non-`ProtocolException` to `ProtocolException(ERR_PAYLOAD_INVALID, ...)` before the
   existing error-and-close handling.  A malformed presented key is a bad payload, not an internal error.
2. Validate the presented key structurally before use: either (a) parse it in
   `NodeHelloPayload::validate()` and return a descriptive error, so every consumer is protected and the
   error surfaces as `ERR_PAYLOAD_INVALID` through `validate_common()`; or (b) add a shared
   `crypto::KeyPair::is_valid_public_key_pem()` helper and call it from both hello paths.  Prefer (a) if
   Ed25519 remains the only identity algorithm; use the algorithm-neutral loader and check the returned
   type if algorithm agility is intended (design note below).  If (a) is chosen, the nodeHello branch must
   call `payload().validate()` explicitly before the PEM load, because `validate_incoming()`'s call comes
   after it; otherwise the branch still crashes before validation runs.

`NodeHelloPayload::validate()` only checks `publicKey.empty()` today; the PEM parse and the
Ed25519-versus-RSA distinction are missing.

**Design note:** Decide whether public-key PEMs in hellos must be Ed25519.  The handshake loads
`Ed25519KeyPair`, so RSA is currently rejected, but the recent algorithm-neutral `KeyPair` loaders suggest
future agility.  Document the rule in `protocol.md` and use the same loader in validation and in the
handshake.  Do not let the validation loader accept an algorithm the handshake rejects.

**Tests:** `node/tests/test_node_peer.cpp`.  Add cases for `publicKey` empty, whitespace, garbage text,
truncated PEM, a valid PEM with a corrupted body, a valid RSA SPKI PEM, and a valid Ed25519 PEM for a key
other than the one that signed the frame (that last one is the existing `ERR_SIGNATURE_MISMATCH` case and
must keep working).  For
each malformed-key case assert: the node survives, the client receives `errorNum` 108 and a goodbye, no
`hello_wait -> established` log line, and no peer-cache entry or pin for the id (use a private config
home).  Confirm the pre-fix tree fails (`node_status: DEAD` from the fuzzer, or a failed spawn in the
test).

**Fuzzer:** Task 10 adds these content mutations.

**Related:** Task 3 (client hello has the same problem with no check at all), task 9 (dialer-side hello
errors), task 10.

***User response:*** This bug is confirmed.  Verified with:

```sh
nc -t 1 localhost 16230 > /tmp/testmsg.json
./decode.sh < /tmp/testmsg.json \
    | sed -e 's/"publicKey": "[^"]*"/"publicKey": ""/; s/"\(src\|id\)": *"[^"]*"/"\1": "N_abc123"/g' \
    | ./repack.sh \
    | nc localhost 16230
```

***User design response:*** Ed25519 is the only algo currently allowed for node keys, client keys or callsign
keys.  RSA will be used for LoTW certificates only.  Sending an invalid Hello with RSA or an empty publicKey
field should be rejected by immediately closing the connection without error_v1 or goodbye_v1 message.  There
must be relevant log lines as to why the message was rejected.

***Status:*** DONE

---

### 2. Error or goodbye addressed to an invalid peer id terminates the node

**Severity:** Critical
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:388-461` (id checks), `:1463-1497` (`send_error_v1`),
`:1499-1537` (`send_error_and_goodbye_and_close`), `:1539-1606` (`send_goodbye_and_close`),
`lib/src/Message.cpp:1324-1329` (outgoing dest check), `:1657-1675` (`send_message` fatal path),
`lib/src/ComponentState.cpp:220-231`, `node/src/dqvn-node.cpp:507-511`.

**Problem:** The hello handler assigns `remote_id_ = parsed->header().src` before validating it
(`PeerConnection.cpp:388`).  When `is_valid_id(remote_id_)` fails at `:448-461`, the refusal path calls
`send_error_and_goodbye_and_close()`, which builds an error addressed to `remote_id_` (`:1486`) and then a
goodbye addressed to the same id (`:1584`).  `send_message()` validates every outgoing frame
(`:1657`) and rejects a `dest` that is not a valid id (`Message.cpp:1327-1329`); the resulting
`ProtocolException` is caught and passed to `node_.fatal_error()`, whose handler is
`std::_Exit(EXIT_FAILURE)` (`ComponentState.cpp:220-231`, wired at `dqvn-node.cpp:507-511`).  The
empty-string guard in `send_error_v1()` (`:1471-1476`) does not cover a non-empty invalid id.

Reproduction: connect, then send `nodeHello_v1` or `clientHello_v1` with `"src":"X_bad"` and a payload
`id` of `"X_bad"` (so the payload-id/header-src check at `:427` passes).  The node exits before writing the
error.  The goodbye path alone would also be fatal, so both senders need the guard.

**Expected:** A malformed peer id cannot be addressed.  Log the refusal, close the connection without
sending error_v1 or goodbye, and keep serving.  A malformed id must never reach `Message`'s `dest`.

**Fix:** Add a single predicate, for example `bool PeerConnection::peer_addressable() const` returning
`!remote_id_.empty() && is_valid_id(remote_id_)`, and use it wherever a frame is addressed to
`remote_id_` (`send_error_v1`, `send_goodbye_and_close`, and any future reply helper).  On failure, log at
warn with the offending id and fall through to `close()`.  Alternatively validate `remote_id_` immediately
after reading the hello and branch to a "closable, unaddressable peer" state before any sender can run.
Do not relax `send_message()`'s fatal behavior; the invariant is that this component never constructs an
outgoing frame from unvalidated attacker fields.

Audit the other `Message` construction sites for attacker-derived `dest`/`src`:
`PeerConnection.cpp:869, 1078, 1249, 1792` and `OutboundConnectionManager.cpp:745, 1293, 1566, 2309`.
The discovery and subscribe responses use `msg.header().src`, which `validate_common()` has already
checked as a valid id; note this in the plan so the auditor can confirm it.

**Tests:** `node/tests/test_node_peer.cpp` (node and client hello variants), plus a lib-level test if a
helper is added.  Cases: no prefix, wrong first character, empty body (`"N_"`), body with a hyphen or
underscore, body longer than 32, embedded NUL, whitespace.  Assert the connection is closed, the node
survives, no error_v1/goodbye is received with an invalid destination, and no identity or cache entry is
recorded.  On the current tree the node process exits; the test must prove that first.

**Fuzzer:** Task 10 adds valid-payload hellos with malformed ids.

**Related:** Task 3, task 10.

***User response:*** do the latter fix: validate the remote id and close connection immediately.  Log
appropriately.

***Status:*** DONE

---

## High

### 3. Inbound clientHello_v1 bypasses signature and payload validation

**Severity:** High
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:378-732` (hello dispatch), the client branch at `:643-700`,
`lib/src/Message.cpp:456-484` (`ClientHelloPayload::from_json`/`validate`), `lib/src/ClientCache.cpp:201-211`
(`ClientCache::add`).

**Problem:** The nodeHello branch validates the hello with the presented key (`:588-607`).  The clientHello
branch does not.  It assigns `remote_pubkey_pem_ = hello.publicKey`, records the peer identity, creates
client runtime state, TOFU-checks the *claimed* string against the cache, pins it on first contact, and
enters established state (`:643-705`).  It never loads or parses the PEM, never verifies the frame
signature, and never calls `ClientHelloPayload::validate()`.  The only caller of a payload `validate()`
is `Message::validate_common()` (`lib/src/Message.cpp:1395`), which is reached only through the
`validate_incoming()`, `validate_without_signature()`, and `validate_outgoing()` methods, and this path
calls none of them.

Consequences:

- No proof of possession of the presented key.  Any peer can claim any unused client id.
- An empty or garbage `publicKey` is accepted and persisted on first contact (`:693-694`;
  `ClientCache::add` accepts an empty pubkey).  The genuine client later presents a real key, fails the
  TOFU comparison at `:670-682`, receives `ERR_CLIENT_AUTH_FAIL`, and is locked out until the entry is
  removed.  This is a persistent, unauthenticated cache poison.
- Forged client hellos hold `node.maxClients` slots and create cache and runtime state.
- A captured client hello can be replayed (see task 4) within the clock-skew window.

**Expected:**

- The listener validates a client hello exactly as it validates a node hello: required fields non-empty,
  id syntax in the client namespace (already checked at `:489-514`), PEM parseable as the accepted
  identity algorithm, signature verifies against the presented key (or the cached key for a known id), and
  `validate()` passes (including `is_valid_client_id`).
- Nothing is pinned, recorded, or marked established until validation succeeds.
- An existing cached empty `pubkey` is treated as "known id, key not yet pinned" (the same idea as
  `PeerCache::set_identity_pubkey`, `lib/src/PeerCache.cpp:469-475`) so already-poisoned caches can
  recover by pinning the first validated key.  A non-empty cached key is never replaced.
- Multiple client connections with one id remain legal (the existing per-connection runtime state is
  keyed by `conn_id_`), so do not add duplicate-connection resolution.

**Fix:** Mirror the node branch, adapted for clients:

1. Validate the payload before touching state (`payload().validate()`, or rely on the shared validator if
   task 1 moves key checks there).
2. Determine the key to verify with: `existing && !existing->pubkey.empty() ? existing->pubkey :
   remote_pubkey_pem_`, as the node branch does at `:589-593`.
3. Load it inside `try`/`catch (std::exception)` and convert failures to `ERR_PAYLOAD_INVALID` (bad
   presented key) or the chosen code; do not let them escape.
4. Call `validate_incoming(key, max_clock_skew_)`.
5. Only then record the identity, create runtime state, pin/update the cache, and set established.  If
   validation fails, send the error and goodbye and do not leave state behind.

**Design note:** Task 1 decides the accepted algorithm and where PEM validation lives; use the same
answer here.  Also decide whether an existing cached key is checked for a match before or after the
signature check (the node path checks TOFU first to protect a live connection; clients have no duplicate
close, so either order is safe, but keep the two branches consistent).

**Tests:** `node/tests/test_node_client_cache.cpp` and `node/tests/test_node_peer.cpp`.

- Forged key: a clientHello whose payload names key A but is signed by key B is refused by closing the
  connection immediately without error_v1 or goodbye_v1.  A log line with `ERR_SIGNATURE_MISMATCH` (107) must
  be made.  The connection never establishes, and pins nothing.
- Empty, missing, whitespace, garbage, truncated, and RSA PEMs are refused with the task 1 code.
- A valid clientHello establishes and pins the key (existing first-contact log line).
- Known id with the cached key and a valid signature is accepted and updates `lastSeen`.
- Known id with a different key is refused with 202 (existing test).
- A cache entry with an empty pubkey is repaired by the first validated hello, and a subsequent valid
  hello from the same key succeeds.
- No forged hello may create a client-cache entry or a `hello_wait -> established` line.

**Fuzzer:** Task 10.

**Related:** Task 1, task 2, task 4, task 10.

***Status:*** DONE

---

### 4. Hellos are not recorded, so a captured hello can be replayed

**Severity:** High
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:378-732` (no `remember_as_seen` call),
`lib/src/OutboundConnectionManager.cpp:944-995` and `:2039-2050` (dialer hello path),
`lib/include/MessageHistory.h`.

**Problem:** `remember_as_seen()` is called only in the established dispatcher
(`PeerConnection.cpp:817-818`, `OutboundConnectionManager.cpp:1242`).  Hellos never enter the history, so
their `msgId` and `nonce` can be reused.  A captured signed `nodeHello_v1` replayed inside
`maxClockSkew` (60 s by default, `lib/src/config/Config.cpp:1036-1039`) passes signature and TOFU checks
without any private key; the duplicate resolution at `PeerConnection.cpp:712-720` then closes the genuine
node's connection.  On a broadcast medium, which the project targets, capture is trivial.  Replaying a
client hello is easier still, and today requires no signature at all because of task 3.

**Expected:** A hello is an accepted inbound message.  Once accepted, its msgId/nonce is recorded in the
receiving component's `MessageHistory`, and a later frame with the same msgId or nonce is refused as a
replay (`ERR_MESSAGEID_INVALID` 110 or `ERR_NONCE_INVALID` 111, whichever fires first) without tearing down
any existing connection.

**Fix:** On the listener, call `parsed->remember_as_seen(node_.message_history())` after all hello
validation and identity checks pass, and before `set_state(established)` and before
`close_duplicate_node_connections()`.  On the dialer, call
`msg.remember_as_seen(state_->message_history())` after `validate_incoming()` in
`parse_hello_response()`, before the cache pin and the identity recording at `:2070-2130`; guard for a
null `state_` the same way `dispatch_established()` does at `:1240`.  A replay failure is a normal
ProtocolException; send it when the peer is addressable (task 2's predicate) and close.  Do not record the
node's own outbound hello, only hellos received.

**Design note:** Decide the wire behavior for a replayed hello: error_v1 plus goodbye and
`shouldReconnect=false` is recommended, because the genuine peer uses a fresh hello when it reconnects and
a replayer should not be encouraged to retry.  Document it in `protocol.md` next to the hello rules.  Also
decide whether a hello that passes signature but fails a later identity check (for example a TOFU
mismatch) should consume its history entry; recording after every validated step but before the pin is
the simplest rule, and it is safe because the signature already binds the msgId.

**Tests:** `node/tests/test_node_peer.cpp` (node hello), `node/tests/test_node_client_cache.cpp` (client
hello), `lib/tests/test_connection_manager_handshake.cpp` (dialer side).

- Establish a connection with a freshly built hello, keep it open; connect again and send the identical
  frame.  Assert the second connection is refused with 110/111, the first connection still answers a ping
  or a discovery request, and no duplicate-close is logged.
- Same for a client hello.
- A hello with the same nonce but a new msgId is refused (nonce path).
- The dialer refuses a replayed node hello from the fake peer while its first connection remains up.

**Fuzzer:** Task 10 adds a replay category.

**Related:** Task 3, task 10, task 28.

***User response:*** Yes, record accepted Hello messages in MessageHistory.  Rejected Hello messages must be
silently dropped without polluting the MessageHistory.  The connection must be closed immediately without
error_v1 or goodbye_v1 generated or sent.  The log must contain a descriptive error about why the message
failed validation.  This is to prevent resource consumption by a malicious actor and to prevent amplification
attacks.  `protocol.md` is updated with this.

***Status:*** DONE

---

### 5. Unify established-state message handling (inbound and outbound)

**Severity:** High
**Type:** Refactor + Design question
**Where:** `node/src/PeerConnection.cpp:733-955` (inbound established branch) and
`lib/src/OutboundConnectionManager.cpp:1091-1357` (`dispatch_established`), plus their shared helpers.

**Problem:** The two established-state paths independently implement the same pipeline: src/one-hop
checks, peer-key lookup, originator-key lookup, validate_incoming/validate_without_signature, duplicate
history, routing-loop check, keepalive notification, and type dispatch.  They have already drifted:

- On a validation failure the inbound path sends an error and keeps the link (`PeerConnection.cpp:800-808`);
  the outbound path sends an error, a goodbye, and closes (`OutboundConnectionManager.cpp:1213-1231`),
  even for a relayed third-party message.

  Desired behavior: send an error and keep the link open for most cases.  send and error and goodbye when the
  error is severe enough that the connection will not be useful afterwards.  (e.g. framing error, some header
  errors like signature failure, etc.)

- An empty frame is silently ignored inbound (`PeerConnection.cpp:272-281`) but is a framing error and
  close outbound.

  Desired behavior: empty frame should be a framing error that causes connection to be closed.  When in the
  established state, an error and goodbye message should be sent before closing.

- The unexpected-pong response differs: silent close versus goodbye plus close.

  Desired behavior: Use goodbye plus close.

- The duplicate-versus-loop ordering is duplicated and both instances are wrong (task 8).

  User decision: To be addressed in task 8, not in this change.

- The handler-error code (`ERR_PAYLOAD_INVALID`) and the unhandled-type code (`ERR_UNKNOWN_MSG_TYPE`)
  are duplicated and both are questionable (tasks 12, 23).

  User decision: Task 23 has been completed.  Further changes will be addressed in task 12, not in this
  change.

- Only the outbound path re-decodes payloads in helpers (task 27).

  User decision: To be addressed in task 27, not in this change.

- The relay callback, keepalive controller, and connection-type checks are wired differently.

  User decision: there should only be one way to do it, and we should pick the most correct and robust among
  the different ways this is accomplished.  Aspects of one or the other may be mixed if the result is a better
  path.

Every future message type and every policy change must be made twice, and a divergence is a behavioral
bug between the dialing and listening ends of the same link.  This is the root cause of tasks 6, 7, 11,
12, 13, 14, 19, and 27.

**Expected:** One implementation of the established receive pipeline, used by both classes.  The shared
code owns: deserialize disposition, `src` rules (including "src is not the local id" for relayed
messages), key resolution, validation, duplicate/loop ordering, per-type dispatch, handler exception
classification, and the reply/close policy.  The two callers own only transport, connection state, and
their role-specific side effects (peer cache versus client cache, duplicate node resolution, relay fan-out,
keepalive plumbing).

**Proposed shape (design question):** A class in `lib/` (because `OutboundConnectionManager` lives there),
for example `EstablishedMessageHandler`, constructed with:

- local component id and `ComponentState` (history),
- a key resolver callback `std::optional<std::string>(const std::string& id)`,
- a relay callback,
- an error sender callback `(in_response_to, error_num, error_msg)`,
- a goodbye/close callback `(reason, should_reconnect, in_response_to)`,
- a keepalive observer callback,
- a flag for whether the link is node-to-node (relayed messages allowed) or has a client at either end.

It could expose `handle_frame(const std::string& line)` returning a small outcome enum (handled,
dropped, replied, close-requested) or invoke the callbacks.  Decide whether the class also owns the
per-type handlers (`nodeDiscoveryReq`, `subscribeReq`, `nodeDiscoveryResp`, `subscribeResp`, ping/pong,
goodbye, error) or whether those stay in the callers behind a dispatch interface; the former maximizes
unification, but the handlers need role-specific state (the node's caches and subscription index, the
manager's discovery callbacks), so a typed handler interface with injected callbacks is likely cleaner.

  User decision: the class should own the handlers for the above messages that are expected in the established
  state.  Separate handlers may be needed for node-node connections vs client->node or node->client sides.
  Function callbacks are preferred to lambdas.  (see CLAUDE.md)

Be explicit that the shared layer must not touch sockets or Asio.  It must be unit-testable with fake
callbacks.

  The shared layer must not touch sockets or Asio.  It must be unit testable in an expedient manner.

**Design decisions to record:**

1. Location (`lib/`), and whether it is public API or an internal header under `lib/src`.

   Decision: Yes, `lib/` and public API so that it can be used by node and client.

2. The callback interface and who owns message objects during dispatch.

   Decision: Yes to std::function typedef callbacks.  Avoid lambdas (see CLAUDE.md).  Message objects are
   owned by the shared `EstablishedMessageHandler` layer after deserialization during `handle_frame()`.
   Callbacks get a borrowed `const Message&` and whatever else they need.  Per-type handlers and the relay
   callbacks can get a borrowed raw frame string as well as the borrowed Message, and may copy fields or use
   the raw frame string, but must not retain pointers or references to either, or any members.
   `prepare_for_relay()` must construct a *copy* of the message, modifying header fields only, and preserving
   the payload, signature, src, dest, etc.  intact.  `prepare_for_relay()` looks at the message's semantics to
   follow the rules for either broadcast or source route type operations.  The relay callback receives the
   newly constructed message after the shared layer has run `prepare_for_relay()`, so it is `const` and only
   fans out. Handlers or callbacks that throw a `ProtocolException` will initiate an error message being sent,
   and so the `EstablishedMessageHandler` must retain the original message in order to correctly construct the
   error reply.

3. The reply/close policy matrix (see task 6) and whether it is a table in the shared code.

   Decision: Yes, follow the decisions in task 6.

4. Whether handler-specific logic is virtual methods on a per-role subclass or injected functions.

   Decision: Handler-specific logic can be in a subclass.

5. How the two roles express "src must be the peer" versus "relayed src is allowed" (the existing
   `node_to_node && !one_hop` rule).

   Decision: This has been addressed is tasks 26 and 27.  Validation now depends on the message semantic type.

**Sequence:** Do this after the two critical crashes (tasks 1, 2) but before or instead of the small
policy fixes (tasks 6, 7, 8, 11, 12, 13, 14, 19, 27).  The small fixes are described independently so they
can land first, but this task should absorb them to avoid fixing the same drift twice.  Warn the owner:
this patch touches both established paths and will conflict with any parallel work in them.

**Tests:** All existing suites must pass unchanged, especially `node/tests/test_node_tcp.cpp`,
`node/tests/test_node_peer.cpp`, `node/tests/test_node_discovery.cpp`,
`lib/tests/test_connection_manager_session.cpp`, `lib/tests/test_connection_manager_validation.cpp`, and
`lib/tests/test_connection_manager_discovery.cpp`.  Add a table-driven lib test that drives identical
frames through both role adapters (node-side and manager-side) and asserts identical error codes,
connection dispositions, and callback sequences.  Keep the node-only suite as integration coverage.

**Related:** Tasks 6, 7, 8, 11, 12, 13, 14, 19, 20, 27.

***Status:*** DONE -- `dqvn::EstablishedMessageHandler`
(`lib/include/EstablishedMessageHandler.h`, `lib/src/EstablishedMessageHandler.cpp`) is now the one
implementation of the established-state receive pipeline, used by `node::PeerConnection` (listening
side) and `dqvn::OutboundConnectionManager` (dialing side).  It owns deserialize disposition, the
`src` rules (including "relayed frame may not name the local id"), key resolution, validation, the
loop/duplicate ordering, keepalive notification, per-type dispatch, handler-exception
classification, and the reply/close policy; the callers own transport, connection state, and their
role-specific side effects, supplied as `std::function` callbacks bound to their own member functions
(no lambdas).  It touches no socket and no Asio object, so it is driven directly from a new
table-driven lib test (`lib/tests/test_established_handler.cpp`, 27 cases).  Rolled in: task 6 (the
reply/close matrix, below), task 7 (`is_reply_message_type()` consulted in one `reply_error()`
chokepoint), task 8 (loop check moved before `remember_as_seen()`), task 11 (empty frame is a framing
violation), task 12 (`ERR_UNEXPECTED_MSG_TYPE`, 206, for a known type in the wrong context), task 13
(unexpected pong: goodbye plus close), and task 27 (the dialer's `handle_nodeDiscoveryResp()` and
`parse_hello_response()` now use the typed payload instead of re-decoding `header.payload`).  The
already-completed task 19 (relayed src spoofing) and task 23 (`run_message_handler`) moved into the
shared pipeline unchanged.  Supporting changes: `MsgPayload::clone()` on every payload and a `Message`
copy constructor/assignment, so the relay works on a prepared copy while the original stays intact for
the error reply; a `std::function` overload of `run_message_handler()`; and the relay callback type is
now `const Message&` (the shared layer prepares the message, so the node's relay handler only fans
out).  Design decisions recorded in `protocol.md` ("Established connection errors") and
`docs/plan-task5-established-handler.md`.  Every existing suite passes: lib 761, node 176, client 42.

---

### 6. Inbound keeps the link after a validation failure; outbound closes it

**Severity:** High
**Type:** Bug + Design question
**Where:** `node/src/PeerConnection.cpp:775-808` and `lib/src/OutboundConnectionManager.cpp:1185-1231`.

**Problem:** Both paths run the same validation.  On failure the node sends `error_v1` and returns, leaving
the connection established; the outbound manager sends `error_v1`, then `send_goodbye_and_close(...,
shouldReconnect=true, ...)`.  Because the outbound path does not distinguish a message from the peer from a
relayed third-party message (allowed on node-to-node links), any node that relays one message which fails
validation on the dialer can force that dialer to drop and redial the link.  The same frame has opposite
consequences depending on which end happened to dial.

**Expected:** A documented, role-independent policy.  Recommended matrix, to be recorded in
`protocol.md`:

- Framing/decode violation (no usable message): `error_v1` when addressable, goodbye, close.
- Semantic validation failure on a well-formed message from the peer: `error_v1`, keep the link.
- Semantic validation failure on a relayed third-party message: do not relay the message. send `error_v1` to
  the source id using a sourceRoute based on the seenBy list.  Reference the frame's msgId, keep the link.  A
  relay is not the peer's fault and must not kill the link.
- Repeat offenders: rate limiting and eventual close (task 20, Future work).
- Internal error while handling: `ERR_INTERNAL`, keep the link unless the state is not usable.

**Fix:** Change the outbound manager to match the inbound behavior for message validation failures (no
goodbye, no close).  If task 5 lands first, implement the matrix once in the shared handler.  Keep close
paths for connection-level faults.

**Tests:** `lib/tests/test_connection_manager_validation.cpp`: the fake peer sends an expired, badly
signed, or wrong-seenBy message after a valid hello; assert the manager sends `error_v1`, does not send
`goodbye_v1`, and still answers a subsequent ping.  `node/tests/test_node_peer.cpp`: same assertions for
the listener.  Add a relayed case on a node-to-node link whose src is a third party with an unknown key:
assert the link stays.

**Related:** Task 5, task 20.

User decision: The "recommended matrix" has been edited to show desired behavior.

***Status:*** DONE

---

### 7. An invalid error_v1 is answered with an error_v1

**Severity:** High
**Type:** Bug + Design question
**Where:** `node/src/PeerConnection.cpp:740-808` (no-key and validation catches),
`:759-768` (src mismatch), and `lib/src/OutboundConnectionManager.cpp:1143-1231`, `:1167-1178`.

**Problem:** The duplicate-history path deliberately drops a repeated `error_v1` without replying
(`PeerConnection.cpp:813-829`, `OutboundConnectionManager.cpp:1236-1252`) because "an error_v1 is a reply
and must never be answered with an error_v1".  That rule is not applied earlier in the pipeline.  An
`error_v1` that fails validation (bad signature, bad payload, bad seenBy, clock skew) is answered with a
fresh `error_v1` from the validation catch; one whose src is not the peer is answered with
`ERR_SRC_MISMATCH`; one received when the peer key is missing is answered with `ERR_INTERNAL`.  A peer can
drive a 1:1 request/response loop by sending invalid error_v1s, and the code contradicts its own stated
invariant.

**Design question:** Confirm the intended rule.  Recommended: never transmit an `error_v1` in response to
any `error_v1`, valid or invalid; log the failure with full detail, apply the connection policy (keep the
link unless the frame was unparseable), and drop the message.  Alternatives are to answer only errors that
are not themselves replies, or to answer only connection-level failures; both need a protocol.md rule and
a test matrix.

**Fix:** Introduce one predicate (for example `is_reply(const std::string& msg_type)`) and consult it in
every failure path that would otherwise send an error: missing peer key, src mismatch, validation
exceptions, duplicate/replay, handler failures, and the unhandled-type branch.  In the shared handler
(task 5), make this a single chokepoint.  Update the comment at `PeerConnection.cpp:813-816` and the
equivalent in `OutboundConnectionManager.cpp` to state the general rule, and add the rule to
`protocol.md` ("Error" section).

**Tests:** Both roles.  Send an `error_v1` whose signature was made by a different key, one with an
empty/invalid payload, and one with a src that is not the peer.  Assert no `error_v1` is received in
response and that the connection disposition matches the chosen policy.  Send a valid `error_v1` and
assert it is logged and not answered (existing behavior).  Send a duplicate `error_v1` and assert the
existing silent drop still holds.

**Related:** Task 5, task 13.

***Status:*** DONE

---

### 8. remember_as_seen before has_seen lets seenBy poison the history

**Severity:** High
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:817-844` and `lib/src/OutboundConnectionManager.cpp:1240-1261`.

**Problem:** Both dispatchers record the message in `MessageHistory` and only then check whether the
message has already visited this component (`has_seen(local_id)`).  `seenBy` is not part of the signature
input (`protocol.md:157-174`), so a peer can take a validly signed frame it received and add the victim's
id to `seenBy`, leaving the signature intact (the last entry must still name the peer it arrives from).
The victim records the replayed frame, then drops it as a routing loop.  When the genuine frame arrives by
another path, it has the same msgId and nonce and is refused as a duplicate (`ERR_MESSAGEID_INVALID`).
The victim never processes the message.  The attack needs the victim's id, which is public, and a
node-to-node link; today the exploitable traffic is broadcast/source-routed (qso/qsl, out of scope, and
error_v1 once routing exists), but the ordering is message-type independent and must be fixed before more
types are added.

**Expected:** A message that is dropped as a routing loop does not consume its msgId/nonce.  A later
genuine copy can still be accepted.  The loop check is independent of history and should run first.

**Fix:** Move the `has_seen(local_id)` check before `remember_as_seen()` in both dispatchers, or skip
recording when the loop check fires.  Keep the duplicate check after validation.  Add a comment explaining
that recording a dropped loop would let a forged unsigned `seenBy` suppress the genuine message.  In the
shared handler (task 5), order is: validate, check loop, record, dispatch.

**Tests:** `node/tests/test_node_peer.cpp`, using a one-hop ping because it makes the ordering visible on
the wire.  The security impact is on relayed messages, but the ordering defect is message-type
independent and this test does not depend on qso/qsl or on error_v1's no-reply rule.

1. Connect and establish a client connection.  Record the node's id from its hello.
2. Build a valid, signed `ping_v1` from the client, serialize it, then edit the header JSON only:
   replace `seenBy` with `[<node id>, <client id>]`.  `seenBy` is unsigned, so the signature still
   verifies; the last entry is the peer, so the connection check passes; the node's id makes it a loop.
   Send it.  The node must drop it as a loop and must not answer with a pong.
3. Send the genuine frame (same msgId/nonce/payload/signature, original `seenBy` of `[<client id>]`).
   On the current tree the node answers `ERR_MESSAGEID_INVALID` and no pong, because the dropped loop was
   recorded.  After the fix it answers a `pong_v1` with the ping id.
4. Also assert a true duplicate of an accepted message is still refused after the reorder, so the fix did
   not disable replay detection.
5. If a relayed-message integration test is desired, repeat with a source-routed `error_v1` whose src the
   node does not know and observe the logs: the current tree logs "ignoring duplicate error_v1" for the
   genuine frame and never logs "received error_v1"; after the fix it logs "received error_v1" and not
   the duplicate warning.  Task 7's no-reply rule is why the wire is silent for this case.

A lib-level test can exercise the same ordering through `MessageHistory` if the node integration path is
too costly; the integration test is preferred because it pins the dispatcher order.

**Fuzzer:** Hard to target; a unit test is the right cover.

**Related:** Task 5, task 19, task 28.

***Status:*** DONE

---

### 9. Outbound handshake failures other than ERR_NODE_AUTH_FAIL are not reported

**Severity:** High
**Type:** Bug
**Where:** `lib/src/OutboundConnectionManager.cpp:944-968` (caller catch),
`:1771-1913` (`parse_hello_response`; validation and network checks),
`:2039-2068` (signature and TOFU).  Contrast `node/src/PeerConnection.cpp:427-607`, which answers most
failures.

**Problem:** `parse_hello_response()` throws `ProtocolException(ERR_NODE_AUTH_FAIL)` for a key mismatch,
and the caller forwards only that one code as `error_v1` (`:957-962`).  Every other hello failure is a bare
`std::invalid_argument` (message type, network name/bucket/numBuckets/hashProfile mismatch, missing
publicKey, PEM load failure) or a `ProtocolException` for id problems, and all of them go straight to
`fail_attempt()`, which closes without a frame.  In several of those cases the peer id is already known
and valid (`remote_id_` is set at `:1802`), so the dialer could address an error and give the peer a
diagnostic instead of a silent drop.  The listener reports the same class of failure.

**Expected:** Semantic hello failures with a valid, known peer id produce an `error_v1` with the
appropriate code before the connection is closed, consistently with the listener.  Failures where the id
is unknown or malformed produce no frame (task 2's rule: never address an unvalidated id).

**Fix:** Make `parse_hello_response()` throw `ProtocolException` with the right code for each semantic
failure rather than bare `std::invalid_argument`:

- id mismatch or malformed id: 113 (`ERR_ID_INVALID`)
- valid id in the wrong namespace / wrong hello type: 114 (`ERR_ID_TYPE_MISMATCH`)
- missing or unparseable `publicKey`: 108 (`ERR_PAYLOAD_INVALID`, per task 1's decision)
- signature failure: 107 (`ERR_SIGNATURE_MISMATCH`)
- network name, bucket size, bucket count, or hash-profile incompatibility: 200 (`ERR_NETWORK_MISMATCH`)
- TOFU key mismatch: 203 (`ERR_NODE_AUTH_FAIL`) as today
- malformed frame/decode: the frame/payload codes from `Message::deserialize()`

In the caller, send `error_v1` for these when `is_valid_id(remote_id_)`, then close via the normal attempt
teardown.  If the id is not addressable, log and close.  Do not send an error to an unverified id.

**Design note:** Sending an error to a peer that has not proven its key is a small change in behavior and
a 1:1 response, no amplification.  The listener already does it for valid-format ids.  Record the rule in
`protocol.md` and keep both ends aligned.

**Tests:** `lib/tests/test_connection_manager_handshake.cpp` with a fake peer that answers the manager's
hello with each bad hello.  Assert the transmitted `errorNum` and that the connection is then closed.
Include a case with a malformed id and assert no frame addressed to it is sent (and the manager does not
crash).

**Related:** Tasks 1, 2, 4, 10.

***Status:*** DONE

---

### 10. Extend dqvn-fuzzer: hello content mutation, replay, and policy cases

**Severity:** High (regression net for tasks 1-9)
**Type:** Test
**Where:** `node/tests/dqvn-fuzzer.cpp` (single file, one lane).

**Current coverage and why it misses these bugs:**

- `test_almost_valid_hello` (`:600-802`) mutates structure but sends `payload:"e30="` (the empty object)
  or malformed payloads, so `NodeHelloPayload::from_json()` throws before any content check runs.  Its
  `base_id` is `"fuzzer-..."`, which is an invalid id, but the payload never reaches the id checks.
- `test_node_hello_type_mutation` (`:2178-2280`) builds a fully valid nodeHello with a valid PEM and
  networkParams but mutates one field's JSON *type*; it never mutates a *value* inside `publicKey` or
  `id`.
- Established tests (`test_established_attack`, `:808-1071`) install a valid, signed clientHello fixture;
  no case mutates hello content, tests replay, or sends a valid hello whose payload is well-formed but
  semantically bad.
- The pass criterion is liveness after each iteration (`:2404-2424`), which is enough to catch the crashes
  but does not assert the on-wire error codes for policy cases.

**New work (keep it in this one file to avoid lane conflicts):**

1. Add a `hello_content_mutation` category.  Build a fully valid nodeHello and a fully valid clientHello
   the same way the tests do (`node/tests/test_node_common.cpp:440-475` is the reference), then mutate one
   payload value while keeping the header and signature structurally present:
   - `publicKey`: empty; whitespace; `"x"`; random printable ASCII; `-----BEGIN PUBLIC KEY-----` with a
     corrupted body; a valid Ed25519 PEM for a different key; a valid RSA SPKI PEM.
   - `id` (and `src` together): missing prefix; empty body (`N_`/`C_`); 33+ alnum; hyphen/underscore;
     embedded NUL; 10000 chars; valid node id in a clientHello and the reverse.
   - `publicKey` absent; `publicKey` null; `publicKey` as a number/array/object.
   - `networkParams`: absent, null, empty object, string, incompatible `name`, `bucketSize_min`,
     `numBuckets`, each hashProfile field, and extra deeply nested fields.
   - `listeningOn`: empty array, non-array, non-string entries, thousands of entries, very long address
     strings.
   For each, send it in `hello_wait` after consuming the node's hello.  Assert the node stays alive; for
   cases the protocol rejects, read the first `error_v1` and assert the chosen `errorNum` and that a
   goodbye follows or the connection closes per the task 1/3/9 policy.
2. Add a `hello_replay` category.  Send a freshly built, valid nodeHello (and separately a clientHello) on
   connection A, keep A open, then send the identical frame on connection B.  Assert B is refused with 110
   or 111, connection A remains usable (send a ping and expect a pong, or a discovery request and expect a
   response), and no duplicate-close log appears.
3. Add established-state variants for: empty line (`\n` and `\r\n`), an `error_v1` with a corrupted
   signature (assert no error_v1 reply), an `error_v1` whose src is not the peer, an unexpected pong id,
   a known-but-unexpected type (`nodeDiscoveryResp_v1` or `subscribeResp_v1` sent to a node), a frame over
   1 MiB terminated by LF, a non-array `sourceRoute`/`seenBy`, nonce values empty/1 byte/15 bytes/17
   bytes/non-base64/whitespace-padded, an empty msgId, a broadcast with `dest` other than `"*"`, and the
   task 8 seenBy-poison sequence.
4. Update the `FuzzCategory` enum, weights, per-category statistics, final report, and `--seed`
   reproducibility text.  Add a small helper that reads and parses the first `error_v1`/`goodbye_v1`
   response so assertions can check codes rather than only liveness.
5. Record the current-tree behavior for each new case in the task plan (crash, wrong code, or silently
   accepted) so the regression intent is clear.
6. Make multi-step tests for all existing test types so that a Hello is accepted, and then the test begins in
   the established state.  Continue to send randomized messages until the connection is terminated by the
   other side.  Variations: Node and Client connection types; change message type for the following messages.
   Mutate in ways described by all other tests.  Combine mutation types.

**Sequencing:** Run the new categories against the current tree first to demonstrate the crashes; then
land them with the fixes.  A fuzzer that reliably kills an unfixed node is not a useful CI target, so
merge it only after tasks 1-4 (or keep the new cases behind a `--known-broken` switch during development,
then remove the switch).  The fuzzer is not part of `make test`; document the invocation in the plan.

**Tests:** The fuzzer itself is the test; run it for at least 300 s against a node started with a private
config home, with a fixed seed, and check the reported per-category pass counts.

**Related:** Tasks 1-9, 11-19, 24, 25.

***Status:*** DONE

---

## Medium

### 11. Empty frame in established state is silently ignored inbound

**Severity:** Medium
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:269-281`; contrast
`lib/src/OutboundConnectionManager.cpp:1091-1117`.

**Problem:** `handle_frame()` returns immediately for an empty line in every state except `hello_wait`
(where it closes).  In established state an empty line is therefore ignored: no error, no close, and the
read loop re-arms.  `protocol.md:68-80` defines a frame as a JSON object line; an empty line is a framing
violation, and the outbound manager already treats it that way (`deserialize("")` fails, then
`error_v1` plus goodbye and close).  `\r\n` becomes empty after CR stripping, so it takes the same path.

**Expected:** In established state, an empty frame is a framing violation: send `error_v1` with an empty
`inResponseTo` (or the frame code from task 22) when the peer is addressable, send a goodbye, close.  In
`hello_wait` the identity is not known, so close without a frame as today.

**Fix:** Make the empty-line branch state-aware: established -> the same helper used for other framing
failures (unify with task 5); hello_wait -> close.  Align the error code with tasks 14 and 22.

**Tests:** `node/tests/test_node_tcp.cpp` or `test_node_peer.cpp`: establish a client connection, send
`"\n"` and separately `"\r\n"`, assert the node sends `error_v1` and `goodbye_v1` and closes, and the node
stays alive.  `lib/tests/test_connection_manager_validation.cpp`: assert the manager's existing behavior
and the chosen code.

**Fuzzer:** Task 10, item 3.

***Status:*** DONE

---

### 12. Known-but-unexpected message types report ERR_UNKNOWN_MSG_TYPE

**Severity:** Medium
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:947-953`, `lib/src/OutboundConnectionManager.cpp:1350-1355`.
`ERR_UNEXPECTED_MSG_TYPE` (206) is defined at `lib/include/ProtocolErrors.h:76` and already used at
`PeerConnection.cpp:1209-1211`.

**Problem:** The generic "unhandled msgType" branches report code 1, "msgType is not a known protocol
type".  A truly unknown type never reaches those branches: `payload_factory()` throws
`ERR_UNKNOWN_MSG_TYPE` during `deserialize()`.  The branches are reached only by a known type used in the
wrong context (for example `nodeDiscoveryResp_v1` or `subscribeResp_v1` arriving at a node, or a second
hello on an established link), which is exactly what code 206 describes.  The peer gets a misleading
diagnosis.

**Expected:** Code 206 with a detail naming the type and the connection kind.  The connection disposition
stays as today (error, no close) unless the unification task changes it.

**Fix:** Replace the code in both else branches.  Keep code 1 in `payload_factory()` and in
`Message::deserialize()` for genuinely unknown wire types.  Audit the other `ERR_UNKNOWN_MSG_TYPE` uses to
confirm there are no more.

**Tests:** `node/tests/test_node_peer.cpp`: on an established node or client connection send
`nodeDiscoveryResp_v1`, `subscribeResp_v1`, and a second `clientHello_v1`; assert `errorNum` 206.
`lib/tests/test_connection_manager_validation.cpp`: same through the manager.

**Fuzzer:** Task 10, item 3.

**Related:** Task 5.

***Status:*** DONE

---

### 13. Unexpected pong id: define the policy and the error code

**Severity:** Medium
**Type:** Design question
**Where:** `node/src/PeerConnection.cpp:875-881` (silent `close()`),
`lib/src/OutboundConnectionManager.cpp:1299-1305` (goodbye and close, no error),
`lib/include/ProtocolErrors.h:32-84`, `protocol.md:303-307` ("Pong ... ID must match the ping message").

**Problem:** A `pong_v1` whose id matches no outstanding ping is a protocol violation, but the two ends
react differently and neither sends an `error_v1`: the listener closes silently, the dialer sends a
goodbye and closes.  There is also no error code that clearly fits ("unexpected pong id"); 206 is about the
type, not the value, and 5/108 are about fields in a payload.  This is small, but it is a symptom of the
missing policy matrix.

**Expected:** One documented behavior.  Options to decide between:

- Treat it as a keepalive failure: close (or reset) without any frame, as the protocol's "no goodbye on a
  stale connection" rule suggests.  Then remove the outbound goodbye and make both ends silent.
- Treat it as a protocol violation: send an `error_v1` with a clearly defined code (5, 108, a new code, or
  extend 206's meaning), then goodbye and close.  Document the code in the table.

Recommendation: retain the keepalive semantics (silent close) unless the error is needed for diagnostics;
if so, add a new code rather than overloading 5/108/206.  Whichever is chosen, state it in `protocol.md` and
apply it in one shared place (task 5).

**Tests:** Both roles: establish, send a ping if needed to know the outstanding id, then send a pong with
a wrong id (0, random, an old id).  Assert the chosen wire behavior and that the node survives.

**Fuzzer:** Task 10, item 3.

**Related:** Tasks 5, 7.

***Status:*** DONE

---

### 14. Oversized frames and read errors skip the protocol's error_v1

**Severity:** Medium
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:204-226`, `:228-236`;
`lib/src/OutboundConnectionManager.cpp:998-1018`, `:1035-1055`; `protocol.md:68-80`.

**Problem:** The effective 1 MiB limit is the streambuf maximum (`PeerConnection.h:252`,
`OutboundConnectionManager.h:591`).  When a peer sends a line longer than that without a newline,
`async_read_until` completes with `boost::asio::error::not_found` ("buffer full before delimiter"), which
both read handlers treat as an ordinary read error and close with no frame (`PeerConnection.cpp:231-235`;
`OutboundConnectionManager.cpp:1038-1045`).  `protocol.md:70-75` says a framing/decode error SHOULD send an
`error_v1` with an empty `inResponseTo` before closing.  The same applies to the other deliberate framing
rejections: a line that is not an object (task 11/22) and an empty frame (task 11).

Two defensive paths are also wrong if they are ever reached.  The pre-read guards
(`PeerConnection.cpp:211-217`, `OutboundConnectionManager.cpp:1004-1008`) are probably unreachable given
the streambuf maximum, but the outbound one logs, calls `cancel_discovery_timer()`, and returns without
closing or re-arming the read, which would leave a zombie established connection; the `cancel_discovery_timer()`
call looks copied from the handshake path.

**Expected:** An oversized frame is a framing violation: when the connection is established and the peer
id is addressable, send `error_v1` with an empty `inResponseTo` (frame code per task 22) and a goodbye,
then close.  If the peer is not addressable, close.  A genuine socket error (reset, EOF) still closes with
no frame, since no write can be expected to land.  Never leave a connection established with no read
armed.

**Fix:** Distinguish `boost::asio::error::not_found` (frame too long) from a socket error in both read
handlers.  On `not_found`, call a shared `abort_framing_failure(msg_id, detail)` helper (or the task 5
pipeline) that sends the frame when possible and tears down; on a socket error, close as today.  Make the
defensive pre-read guards call the same teardown instead of returning.  In the plan, confirm whether a
line larger than 1 MiB terminated by LF can reach `deserialize()`; if so, add a post-getline length check.

**Tests:** `node/tests/test_node_tcp.cpp` and `lib/tests/test_connection_manager_validation.cpp`:
send 1 MiB+1 of non-LF data (triggers the streambuf limit), and separately a 1 MiB+1 line with an LF.
Assert the connection is torn down promptly, the chosen error/goodbye is sent when addressable, the
outbound manager does not leave a zombie, and the node survives.

**Fuzzer:** Existing `test_oversized_frame` (`:542-598`) plus task 10, item 3.

**Related:** Tasks 11, 22.

User decision: Keep defensive paths, but make sure the connection is closed correctly with no dangling state.
Send error_v1 and goodbye_v1 in established state when there is an oversized frame.  Then close.

***Status:*** DONE

---

### 15. nonce is checked only for emptiness, not base64 or 16 bytes

**Severity:** Medium
**Type:** Bug + Design question
**Where:** `lib/src/Message.cpp:1389-1392` (`validate_common`), `protocol.md:156`,
`lib/src/MessageHistory.cpp:47-62`.

**Problem:** `validate_common()` rejects only an empty nonce.  The protocol requires "base64 of
cryptographically random sequence of 16 bytes".  A nonce of `"x"`, `"AAAA"`, 15 bytes, 17 bytes,
whitespace, or arbitrary printable text is accepted.  The nonce is a replay key in `MessageHistory`,
which stores the exact string; two different spellings that decode to the same bytes are tracked
separately.  Re-spelling a captured frame requires the signing key (the nonce is in the signature input),
so this is not directly exploitable, but it undermines the canonical history key and accepts
non-conforming peers.

**Proposal:** In `validate_common()`, base64-decode the nonce with `Base64::decode()`, catch the decode
failure, and require exactly 16 decoded bytes.  Decide whether to require canonical encoding: the
generator uses `Base64::encode_urlsafe` (unpadded urlsafe, see `Message.cpp:1077-1081`);
`Base64::decode()` accepts standard/urlsafe alphabets plus ASCII whitespace
(`lib/src/Base64.cpp:110-134`).  Canonical enforcement would re-encode the decoded bytes and compare, or
reject whitespace and padding outright.  Canonical is recommended because history and any future
nonce-derived identifier should see one spelling per nonce; document the exact encoding in
`protocol.md`.

**Design question:** Which error code?  `ERR_NONCE_MISSING` (106) means empty/absent,
`ERR_NONCE_INVALID` (111) means already seen.  A malformed nonce is neither.  Options: add a new code
(for example `ERR_NONCE_MALFORMED`), broaden 111's description to "nonce is not a valid encoding or was
already seen", or use `ERR_BAD_FIELD` (5).  Recommendation: a distinct code, added to
`ProtocolErrors.h`, `ProtocolErrors.cpp`, and the `protocol.md` table, because the peer needs a precise
diagnosis.  If a new code is added, check peers tolerate codes they do not know (the error payload is
just a number; document it).

**Tests:** New `lib/tests/test_message_header_validation.cpp` (do not grow `test_dqvn.cpp`, which is
1798 lines) or `test_message_numeric.cpp`.  Build a valid message, rewrite the header nonce to: empty,
`"x"`, `"AAAA"` (3 bytes), 15 bytes, 17 bytes, a 16-byte value with whitespace, a standard-alphabet value,
a non-base64 value, and a very long value.  Assert the chosen code and that valid 16-byte urlsafe nonces
still pass.  Node integration: send such a message after establishment and assert the wire code, node
survival, and that the connection policy matches task 6.

**Fuzzer:** Task 10, item 3.

User decisions:

  1. Nonce validity must be checked: base64 decode succeeds, 16 bytes binary data is the result
  2. The description of ERR_NONCE_INVALID should be extended to cover this case.
  3. MessageHistory must use the decoded binary data, and accept lengths other than 16 bytes (defense in
     depth: reject messages with duplicate short/long nonces)
  4. Additional test: both url-safe b64 and standard b64 is decoded to the same value and rejected as
     duplicate.
  5. Additional test: Likewise with a whitespace-padded b64.

***Status:*** DONE

Implementation notes: `validate_common()` rejects a nonce that is not base64 or does not decode to 16 bytes
with `ERR_NONCE_INVALID` (111), whose description now covers both cases; an empty nonce keeps
`ERR_NONCE_MISSING` (106).  `MessageHistory` keys nonces by their decoded bytes (tagged to keep the decoded
and raw-text key spaces apart) and accepts any decoded length, so every spelling of a nonce is one entry
and a duplicate short or long nonce is refused.  Tests: new `lib/tests/test_message_header_validation.cpp`
for the wire check, and four new cases in `lib/tests/test_message_history.cpp` for the spellings and
lengths.  `protocol.md` documents the 16-byte requirement and the decoded-bytes comparison.

---

### 16. msgId is never validated; signature input separators unguarded

**Severity:** Medium
**Type:** Bug + Design question
**Where:** `lib/src/Message.cpp:141-175` (`MsgHeader::from_json` requires a string but not content),
`:1324-1344` (the id checks cover only src/dest/sourceRoute/seenBy, not msgId),
`protocol.md:142` ("msgId must not be reused, ever"), `:157-174` (signature input uses `|` separators).

**Problem:** An empty or arbitrary `msgId` is accepted.  `msgId` is logged, echoed in `inResponseTo`, used
as a history key, and is the first field of the concatenated signature input.  The other fields in that
input are constrained: `src`/`dest` are validated ids, `msgType` is a known type, the timestamps are
integers, the nonce is (after task 15) base64, and the payload hash is base64.  `msgId` is the only field
that can contain `|`, control characters, or arbitrary bytes that survive JSON parsing (the parser rejects
ill-formed UTF-8 but accepts `\n`, `\t`, and `|`).  A `|` in `msgId` makes the pipe-separated input
ambiguous, and control characters allow log injection in the node's log lines.

**Design question:** Define the msgId grammar.  Options:

- Minimal: non-empty, at most N bytes (for example 256), and printable ASCII excluding whitespace,
  control characters, and `|`.  Accepts other implementations' unique-id schemes.
- Structured: `<component-id>_<unix-millis>_<alnum>` matching `Message::generate_msg_id()`
  (`Message.cpp:1037-1051`).  Stronger, but it forces every implementation to use this scheme; the
  protocol says only "unique id", so this would be a wire-format change.  If chosen, update
  `protocol.md` and the versioning notes.

Recommendation: the minimal rule now (it closes the separator and log-injection holes without changing
interoperability), and leave structure to a future protocol version.  Whichever is chosen, validate in
`validate_common()` so all inbound and outgoing messages are held to it.

Also validate the related fields once the grammar exists: `ErrorPayload::inResponseTo` and
`GoodbyePayload::inResponseTo` (optional, but when present must be a valid msgId) and `ErrorPayload::origin`
/ `GoodbyePayload::origin` (must be a valid component id when non-empty; `validate()` currently only
checks non-empty).  These are currently attacker-controlled strings echoed into logs and payloads.

**Error code:** 110 means "message ID was reused"; 113 is for component ids.  Decide whether a malformed
msgId gets a new code, 5 (`ERR_BAD_FIELD`), or an extension of 110.  Recommendation: add a code (or use 5)
and document it.

**Fix:** Add `is_valid_msg_id()` (same style as `is_valid_id()` in `lib/src/Identity.cpp`) and call it from
`validate_common()`.  Enforce the content rules in `ErrorPayload::validate()` and
`GoodbyePayload::validate()` once msgId validation exists.  Update `protocol.md` and the error table.

**Tests:** New `lib/tests/test_message_header_validation.cpp`: empty, whitespace-only, newline, NUL,
`|`, 1 char, 256/257 chars, uppercase/lowercase/digits/underscore/hyphen, non-ASCII, and a valid generated
id.  Error/goodbye payload tests for `inResponseTo` and `origin`.  Node integration: send a signed message
with a `|` in `msgId` and assert the chosen code and node survival.

**Fuzzer:** Task 10 adds an empty msgId and odd msgId variants.

**Related:** Task 28.

User decisions:

 1. Extend the definition of `ERR_MESSAGEID_INVALID` for this case.
 2. Let's make msgId printing ASCII excluding the `|` pipe character.  So `'!' <= c && c <= '~' && c != '|'`
 3. Limit msgId to 128 characters

***Status:*** DONE

Implementation notes: `is_valid_msg_id()` (declared in `lib/include/Message.h`, defined in `lib/src/Message.cpp`)
implements the decided grammar: 1 to `kMsgIdMaxLength` (128) characters, each `'!' <= c && c <= '~' && c != '|'`.
`validate_common()` calls it first for every inbound and outgoing message and reports
`ERR_MESSAGEID_INVALID` (110), whose description and `protocol.md` table entry now cover a malformed id as well
as a reused one.  `ErrorPayload::validate()` and `GoodbyePayload::validate()` hold `origin` to a valid component
id and, when present, `inResponseTo` to the msgId grammar; the error detail renders untrusted bytes as `?` and
truncates long values, so a control character or a 10k-character id cannot forge or inflate a log line or an
`errorMsg`.  The reply senders in `node/src/PeerConnection.cpp` and `lib/src/OutboundConnectionManager.cpp`
drop an invalid `inResponseTo` instead of echoing it: an invalid payload would make the reply itself fail
outgoing validation, which is a fatal error for the node.  Tests: `lib/tests/test_message_header_validation.cpp`
gained the msgId grammar, generated-id, outgoing-path, and reply-payload cases; the new
`node/tests/test_node_msg_id.cpp` sends signed established-state frames with empty, piped, LF, NUL, spaced,
non-ASCII, and over-long msgIds, asserts 110 with a null `inResponseTo`, then proves the connection and the node
survive; the fuzzer's established-policy msgId case now covers the same variants and expects 110.

---

### 17. dest is not enforced against message semantics or the receiver

**Severity:** Medium
**Type:** Design question
**Where:** `lib/src/Message.cpp:1310-1329` (only loopback and id syntax),
`node/src/PeerConnection.cpp:733-955` and `lib/src/OutboundConnectionManager.cpp:1091-1357` (dispatch
never reads `dest`), `Message.h:26-30` (semantics), `protocol.md:146` ("dest may be `*` ...").

**Problem:** `dest` is checked only for "not equal to src when not `*`" and for id syntax.  Nothing
enforces that a broadcast (`MessageSemantics::broadcast`) has `dest == "*"`, that a one-hop message names
this component, or that a source-routed message is addressed here or routed onward.  The dispatchers
ignore `dest` entirely, so a one-hop `ping_v1` addressed to another node is still answered, and a
broadcast with a concrete destination is treated as a broadcast.  Today the concrete handlers are mostly
one-hop and stateless, so the impact is small; it becomes a real authorization gap as relayed and
source-routed messages are added.

**Design question:** Define the rules per semantics, including the hello exception (one-hop with `dest ==
"*"` because the peer is unknown).  Proposed table:

- `broadcast`: `dest == "*"`; a concrete destination is malformed. -- `ERR_ID_INVALID`
- `one_hop`: `dest == "*"` only for a hello; otherwise `dest == receiver`. -- `ERR_ID_INVALID`
- `source_route`: (`ERR_ROUTE_INVALID`): `dest` names the final recipient; `sourceRoute` names the remaining
  hops, next hop first (task 18 defines the exact route rules).  At an intermediate node `dest != local id`;
  at the final node `dest == local id`.  An incoming source routed message on an intermediate node will not
  match source or dest, but the first item in the route list must match the intermediate node.  All nodes
  must verify the last entry in `source_route` matches `dest`.  Source route must not have loops.  The length
  of the source route list must not exceed the TTL (`ERR_TTL_INVALID`).

A complication: `Message::validate_common()` does not know the local component id, so the receiver-side
half of the rule must be enforced in the dispatcher (which knows `node_.id()`/`state_->id()`) or
`validate_incoming()`/`validate_without_signature()` must gain a `local_id` parameter.  Decide which; a
`local_id` parameter is cleaner but touches every caller and test.  Outgoing validation already knows
`local_id` and can enforce the sender-side half.

**Fix:** Add the sender-side rules to `validate_outgoing()` (it has `local_id`) and the receiver-side
rules to the dispatcher or the validation API after the design decision.  Update `protocol.md` and the
error code usage (113/109 are the likely codes; choose and document).

**Tests:** New `lib/tests/test_message_header_validation.cpp` for the pure rules, and
`node/tests/test_node_peer.cpp` / `lib/tests/test_connection_manager_validation.cpp` for the receive
policy.  Cases: broadcast with a concrete dest; one-hop addressed to us; one-hop addressed elsewhere;
hello with `*`; source-routed at an intermediate node.  Assert the chosen code and that the connection
policy matches task 6.  Coordinate with task 18; the route cases need that design first.

**Fuzzer:** Task 10, item 3.

**Related:** Task 18, task 5.

User decisions:

  - Add the local id parameter to the validation methods.
  - Table needed a change: source route should be validated more.  The final entry in the source route must
    match dest.  The source route must not have loops.  No entry may appear in the source route more than
    once.  TTL on packet must be sufficient for number of remaining hops.  New error types have been added for
    these validations.

***Status:*** DONE, except items that are part of task 18.

---

### 18. sourceRoute is unvalidated and source routing is unimplemented

**Severity:** Medium
**Type:** Design question
**Where:** `lib/src/Message.cpp:162-165` (non-array silently ignored), `:1330-1337` (entries id-checked
only), `:1439-1451` (`prepare_for_relay` pops only the head), `node/src/PeerConnection.cpp:946` (TODO:
source route), `lib/src/OutboundConnectionManager.cpp:1349` (same TODO), `Message.h:26-30`,
`protocol.md:146-148`.

**Problem:** `sourceRoute` is id-checked but otherwise unvalidated: a non-array value is silently
discarded, there is no consistency rule between `sourceRoute`, `dest`, and the message semantics, and
there is no forwarding or delivery logic.  `error_v1` and `subscribeResp_v1` are declared source-routed,
but a received `error_v1` is only logged, never delivered to its originator.  `send_error_v1()` addresses
an error for a relayed message to the relaying peer (`dest = remote_id_`) rather than back along the
route.  This means an originator never learns why a relayed message was refused.  Because `sourceRoute`
is unsigned, any comment/validation must state that a relay can rewrite it; the security comes from
signatures and seenBy, not from the route.

**Design question:** Specify and document the source-route format and behavior:

1. Ordering and meaning: next hop first, final destination last, or destination first?  How does `dest`
   relate to the last entry and to the local id at an intermediate/final node?
2. What an intermediate node does: pop itself and forward, or forward unchanged when the head names a
   different node (the existing `prepare_for_relay` behavior for a message being flooded toward the
   route)?
3. How a node decides to deliver locally versus forward (is `dest == local id` the delivery condition?).
4. How an `error_v1` is routed back to the originator: reverse the path?  Use `seenBy`?  Require the
   route to be present in the inbound message?  What does a node do when the route is absent?
5. How TTL and seenBy interact with a source route; how loops are detected when a route repeats a hop.
6. Whether a route may be added to a message that arrived without one (for example `subscribeResp_v1` to
   a client behind a relay) and who is allowed to add it.
7. What the relayed-hop count limit is (a route of arbitrary length is a resource risk).

**Fix:** Update `protocol.md` first.  Then implement: strict parsing (task 25 rejects a non-array), route
consistency checks, forwarding in the node's relay path, local delivery when `dest == local id`, and
`error_v1` return routing.  This is the largest functional item in this list; split the implementation
plan into (a) validation -- see task #17, (b) forwarding, (c) error return routing, (d) tests.

**Tests:** Node integration with two or three nodes (see the existing multi-node tests in
`node/tests/test_node_discovery.cpp` and the connection-manager session tests).  A source-routed
`error_v1` generated at node C for a message originated by a client behind node A must travel back to A
and reach the client, with intermediate nodes popping themselves and decrementing TTL.  A route that
names an unknown hop, repeats a hop, names a non-id, or is inconsistent with `dest` is refused with the
chosen code.  A node not named in the route and not `dest` does not deliver.

**Fuzzer:** Task 10 covers non-array/malformed routes; the functional route tests belong in the node
suite.

**Related:** Tasks 17, 25, 5.

User decisions:

  1. current hop is first, next hop is second, final destination is last.  `dest` must match the last entry of
     the route.  `dest` may be a node or client.  intermediate nodes will not be either source or dest, but
     upon receipt should be top of the source route list.
  2. when forwarding, an intermediate node should pop itself off the route list, add itself to the seenBy
     list, decrement ttl, and send the message to the new first entry in the route list.  if there is no
     connection to that destination, an error_v1 `ERR_ROUTE_UNAVAIL` should be sent to the originator.
  3. node decides to deliver locally for source routed messages only if `dest` is the current node.
  4. `error_v1` should be sent back to the originator by reversing seenBy.  The node should always be able to
     determine route by reversing seenBy.  If a route is unknown, for now, log it as an error.  The
     possibility of asking peers for a route to an unknown id will be considered in the future.  See
     `docs/todo.md`
  5. TTL must be sufficient for message delivery (length of source route must be <= TTL).  Loops in source
     route can be detected by seeing the same entry more than once.  (e.g. copy the source route into a
     temporary list; sort the list; if any ID appears at least twice in a row, there's a loop and the message
     is invalid (`ERR_ROUTE_INVALID`))  If any node or client receives a message with it's own ID already in
     `seenBy`, then it must be logged with an error and dropped (for all semantics).  These should also be
     de-duplicated by msgId.
  6. Route may not be added to a message.  It must originate at the source with the route.
  7. Relayed hop count limit is set by TTL.  The node has a max TTL in configuration.  If a TTL larger than
     the max is received, the TTL must be set to (max - 1) before relaying.  If the TTL is not sufficient for
     the route at that point, the message should be considered in error and an `error_v1` with
     `ERR_TTL_INVALID` should be returned to the source.

***Status:*** (a) complete.  `Message::validate_dest_and_route()` and `Message::prepare_for_relay()`
enforce and apply every rule of `protocol.md`'s "Routing semantics and `dest`", with the route suites in
`lib/tests/test_message_header_validation.cpp` (MessageDestRouteSuite), `test_message_outgoing.cpp`,
`test_established_handler.cpp` and the fuzzer's route cases.

Parts (b) forwarding and (c) error return routing were promoted into M5 on 2026-12-16 as **T47** (gh
issue #49), split into sub-tasks T47a to T47g, with the decisions recorded in `docs/m5-decisions.md`
DQ19 and `docs/plan-milestone-5.md` Phase 3, and completed:

* A node whose id heads `sourceRoute` pops itself, appends itself to `seenBy`, decrements `ttl`, and
  forwards the frame on the one connection that reaches the new head (a directed send, never the
  flood), node or client.  No connection to the next hop answers the originator `ERR_ROUTE_UNAVAIL`
  (116) along the return route; a `ttl` that cannot pay for the remaining route answers
  `ERR_TTL_INVALID` (101) the same way.  A relay never adds, extends or replaces a route.
* Local delivery happens only when `dest` is the local component's id.  A frame handed to a client
  arrives with `sourceRoute` holding only the client's own id, equal to `dest`; the client delivers it
  locally.
* A validation failure on a relayed frame is returned to the originator along the refused frame's
  `seenBy` reversed with this node's own id dropped from the head.  When no route can be built the
  failure is logged at error level and nothing is sent; no peer is asked for a route
  (`docs/todo.md`).
* Tests: `node/tests/test_node_source_route.cpp` (single-node and three-node suites, including the
  unreachable hop, the final client hop, `ttl` exhaustion and a node not in the route),
  `node/tests/test_node_connection_lookup.cpp` (the id-to-connection index), and the route suites in
  `lib/tests/test_established_handler.cpp`, `test_connection_manager_session.cpp`,
  `test_message_outgoing.cpp` and `test_message_header_validation.cpp`.

---

### 19. A relayed message may claim the local component id as its src

**Severity:** Medium
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:756-798` and `lib/src/OutboundConnectionManager.cpp:1162-1211`
(the `from_peer`/relayed decision), `Message.cpp:1310-1399` (no local-id check).

**Problem:** On a node-to-node link, a message whose `src` is not the peer is accepted as relayed and
verified with `originator_pubkey(src)`; if no key is known for that id, it is accepted via
`validate_without_signature()` (`PeerConnection.cpp:789-798`).  There is no rule that a relayed message
may not claim this component's own id, and the cache normally has no entry for ourselves, so
`originator_pubkey(local id)` returns nothing and the unverified path is taken.  Today the non-one-hop
types are qso/qsl (out of scope) and error_v1 (which is only logged), so this is latent.  It becomes
serious when a broadcast is relayed or a source-routed message is answered: if this node then relays a
frame whose `src` is its own id, `send_message()` classifies it as locally originated, applies the
locally-originated seenBy/clock rules, and can call `fatal_error()` and exit.  It also lets an attacker
attribute forged data to this node.

**Expected:** A relayed message whose `src` is the local component id is refused as spoofing.  Do not
accept it, relay it, or answer it.  The link stays.

**Fix:** In the dispatcher, after the `from_peer` decision and before validation, reject a relayed frame
with `src == local_id`.  Which code?  `ERR_SRC_MISMATCH` (109) is closest (the src is a valid id but is not
legitimate for this path); 113 would suggest malformed, which it is not.  Document the choice.  Also add a
defense in depth: make the key resolver treat the local id as always known (or explicitly unknowable for
relayed messages) so the unverified path is never taken for ourselves.  In the shared handler (task 5),
this is one check in the src rule set.

**Tests:** `node/tests/test_node_peer.cpp`: establish a node-to-node link (both ends use generated
keys), send a well-formed `error_v1` with `src` set to the listening node's id (known from its hello) and
a valid `seenBy` ending at the peer.  Assert the node replies with the chosen code (or drops per task 7's
error-reply policy), does not relay it, does not answer it, and stays alive.  After the fix, also assert
`send_message()` is never reached with `src == local id` for a relayed frame (log inspection or a test
hook).

**Fuzzer:** Task 10, item 3 can generate the frame; the assertion needs the response code, which the new
helper supports.

**Related:** Task 5, task 8.

User decision: Use ERR_SRC_MISMATCH.  Do defense in depth.

***Status:*** DONE

---

### 20. No rate limiting; ERR_RATE_LIMITED is defined but unused

**Severity:** Medium
**Type:** Design question
**Where:** `lib/include/ProtocolErrors.h:83` (`ERR_RATE_LIMITED = 301`), both established dispatchers,
`node/src/TcpServer.cpp` (accept path), `node/src/NodeState.cpp` (connection accounting).

**Problem:** Every bad frame buys the sender an `error_v1` reply and, on the outbound side, a goodbye.
There is no per-connection, per-peer, or per-IP limit.  `maxNodes`/`maxClients` bound concurrent
connections but not churn: a peer can connect, send a bad hello, get refused, and reconnect indefinitely;
an established peer can spam invalid frames.  `ERR_RATE_LIMITED` exists but is never raised.  The new
crash fixes remove the worst consequences, but the reply path and handshake churn remain a cheap DoS.

**Design question:** Define the limits and where they live:

1. Scope: per remote IP, per verified component id, per connection, or a combination.  Be explicit about
   NAT (per-IP limits can penalize legitimate peers behind one address) and about unauthenticated
   connections (IP is the only handle).
2. What counts: TCP connects, hello attempts, invalid frames, error_v1 emitted, and messages per second.
3. Thresholds and windows, defaults, and config keys.  Are the defaults conservative (ham-radio links are
   slow; 10 frames/s is already enormous) and operator-tunable?
4. Response: reject with `ERR_RATE_LIMITED`, close, back off reconnects, or apply a token bucket to reading
   (do not drain the socket).  How does `shouldReconnect` behave?
5. Interaction with `maxNodes`/`maxClients`, duplicate resolution, and message history.
6. Whether the limits are enforced in the shared handler (task 5), the connection classes, or
   `NodeState`.

**Fix:** Implement after the unification task so there is one place for the established path, plus a
separate accept/hello limiter in `TcpServer`/`PeerConnection`.  Add config and defaults, log the reason,
and document error 301's meaning in `protocol.md` if it is emitted on the wire.

**Tests:** Integration: open and abandon N connections from one address (hello timeout / bad hello); send
M invalid frames on one connection; assert the chosen response and that a separate valid peer is
unaffected.  Unit tests for the limiter (clock injection, window edges) rather than sleeping.  Keep the
tests fast and use randomized ports/temp paths per the test rules.

**Related:** Tasks 5, 6.

***Status:*** This is future work, milestone 8.

---

### 21. Subscribe callsign globs and `after` are not validated

**Severity:** Medium
**Type:** Bug + Design question
**Where:** `lib/src/Message.cpp:1306-1375` (`SubscribeReqPayload`/`SubscribeRespPayload` validation;
TODO at `:1373`), `node/src/dqvn-node.cpp:863-905` (`subscribeReq_v1` branch of
`handle_application_message`, formerly `PeerConnection::handle_subscribe_req`),
`node/src/NodeState.cpp:202-310` (subscription index stores patterns verbatim), `protocol.md:667-700`
(subscription payloads; the prose calls the `after` field "since field"),
`client/src/dqvn-client.cpp:1949-2022` (`--subscribe` and `--subscribe-strict`),
`lib/src/config/Config.cpp:2431-2441` (`client.subscribe` checked only as an array of strings),
`lib/src/config/config-default.jsonc:166-169`.

**Problem:** `SubscribeReqPayload::validate()` and `SubscribeRespPayload::validate()` check only that the
`callsigns` array is non-empty.  Patterns are accepted with any length, any bytes, and any count
(including empty strings), and `after` is parsed as a signed `int64_t` with no lower bound, so negative
values are accepted.  (`require_integer` already refuses a non-integer or out-of-range `after` with
`ERR_BAD_FIELD` (5).)  The node clears the connection's subscriptions, inserts each pattern into its
subscription index and echoes the list in `subscribeResp_v1`; `NodeState::add_client_subscription()`
skips an empty glob in the index, but `set_client_subscriptions()` and the response still record it.
The client's `--subscribe` expands each token to the four standard forms and `--subscribe-strict` takes
tokens as-is; `client.subscribe` from config is only type-checked, so the client can also send an
unvalidated pattern.  There is no shared callsign/glob validator, although the protocol defines the
pattern forms (`CALL`, `CALL/*`, `*/CALL`, `*/CALL/*`).  No glob matcher exists yet (QSL delivery is M6);
the subscription index keys the pattern strings verbatim, so the validator must be reused when the
matcher is added.

**Design question:** Define the callsign grammar and the glob rules:

- What counts as `CALL`?  Amateur callsigns include portable suffixes (`K2CR/7`), special-event calls,
  and non-US formats; a strict ITU regex will reject legitimate calls.  Decide permissive versus strict,
  and document examples.
- Are only the four listed forms legal, or is any number of `*` segments allowed (`*/*`, `A*B`)?
- Maximum patterns per request (for example 256), maximum pattern length (for example 32/64), and
  permitted characters (printable ASCII, no control characters, no whitespace).
- `after`: must be >= 0; should it be bounded (for example not more than `now + maxClockSkew`, or not
  less than a configured epoch) to avoid meaningless values?  Is 0 the "no filter" sentinel?
- The same validator should apply on both the client and the node (the client can validate its own
  request before sending) and to the response (which the node generates and the client consumes).

**Fix:** Add a shared `is_valid_callsign_pattern()`/`is_valid_callsign()` helper (likely in `lib/`,
next to `Identity`, or a new `Callsign` unit), use it in both payload validators, cap the count, and
range-check `after`.  Validate `client.subscribe` at config load and `--subscribe`/`--subscribe-strict`
input with the same helper, and use it in the node's subscription matcher when that lands (M6).  Update
`protocol.md` with the grammar, limits and `after` rules, and correct the "since field" wording.

**Tests:** New or existing lib message test file: valid forms accepted; empty pattern, middle `*`,
whitespace, control characters, overlong, too many entries, and negative `after` refused with
`ERR_PAYLOAD_INVALID` (108); a non-integer `after` is already refused with `ERR_BAD_FIELD` (5) and
should be pinned.  Config/CLI tests: an invalid `client.subscribe` entry and `--subscribe-strict`
pattern fail legibly.  Node integration: a subscribeReq with an invalid pattern is refused with
`ERR_PAYLOAD_INVALID` and does not reach the subscription index or response.  Avoid tautologies: test
the helper directly and test the payload validator through `Message::deserialize` + validation.

**Related:** Task 10 (fuzzer can cover the count/length edges).

***Status:*** DONE (gh issue #68).  `lib/include/Subscription.h` / `Subscription.cpp` now provide the shared
`is_valid_callsign()`, `is_valid_callsign_pattern()`, `callsign_pattern_error()` and
`validate_callsign_patterns()` helpers with the decided grammar and limits (1 to 256 patterns, 1 to 64
characters each, uppercase `A-Z`/`0-9`/`*`/`/` with non-empty segments, a wildcard-free pattern must be a
valid callsign, multiple portable suffixes such as `W1AW/7/M` allowed; `after` is a full-width int64 with
`0` as the no-filter sentinel and negative values refused).  `SubscribeReqPayload::validate()` and
`SubscribeRespPayload::validate()` use the helpers and range-check `after`; invalid values are reported as
`ERR_PAYLOAD_INVALID` (108), while a non-integer `after` remains `ERR_BAD_FIELD` (5).  `client.subscribe`
is validated at config load, and `--subscribe`/`--subscribe-strict` validate their input and the expanded
pattern count before saving.  `protocol.md` documents the grammar, bounds and `after` rules.  Tests:
`lib/tests/test_subscribe_validation.cpp` (helper grammar and payload validation through
`Message::deserialize` + `validate_incoming`), `test_config.cpp`, `test_client.cpp`, and
`node/tests/test_node_client_cache.cpp`.

---

## Low

### 22. Frame parse errors are reported as ERR_BAD_PAYLOAD_JSON

**Severity:** Low
**Type:** Bug + Design question
**Where:** `lib/src/Message.cpp:1230-1251` (`deserialize` wraps every `nlohmann::json::exception` as 3),
`lib/include/ProtocolErrors.h:33-45`, `protocol.md:75-83` and the error table.

**Problem:** Code 3 is documented as "decoded payload is not valid JSON", but `deserialize()` uses it for
the outer frame too: "cannot parse frame: ...", including a frame that is not an object and duplicate-key
errors in the header (duplicate key has its own code 6, which is used correctly).  A peer reading
`errorNum` cannot distinguish a malformed frame from a malformed payload.  The PeerConnection's
`nlohmann::json::parse_error` catch at `:287-305` was effectively unreachable because `deserialize()` wraps
the exception first.

**Design question:** Add a frame-level code.  Codes 7 through 19 are free in the 1-19 "frame/content"
range.  Recommendation: add `ERR_BAD_FRAME = 7` ("frame is not a valid JSON object / cannot be parsed")
to `ProtocolErrors.h`, `ProtocolErrors.cpp`, `protocol.md`, and any peer-facing documentation.  It is an
additive change; peers treat unknown numbers as opaque, but confirm the client's error display handles
unknown codes gracefully.  Alternative: keep code 3 and correct its description to cover the frame; this
loses diagnostic precision but avoids a new number.  (Decided during task 14: `ERR_BAD_FRAME = 7` was
added then, so this item is now the wiring described below.)

**Fix:** Use the chosen code for the outer-frame parse error, a frame that is not an object, and any
trailing-data violation; keep 3 for the decoded payload and 6 for duplicate keys (in either the header or
the payload).  Remove or repurpose the dead catch in `PeerConnection::handle_frame`.

**Tests:** New `lib/tests/test_message_framing.cpp` (or extend `test_dqvn.cpp` carefully): not JSON,
truncated JSON, JSON array/string/number/null, leading/trailing garbage, duplicate header key, duplicate
payload key, and a valid frame with an invalid payload document.  Assert each code.  Node integration in
the fuzzer/policy tests.

User decision: `ERR_BAD_FRAME = 7` was added by the task 14 work and is already documented in
`protocol.md`; the remaining work is to use it for the outer frame.  Keep the `nlohmann` catches in
`PeerConnection::handle_frame` as defense in depth against a future library change that lets an
exception escape `deserialize()`; comment them as such.  A frame-level failure must go through
`abort_framing_failure()` (inbound node) and the equivalent path in `OutboundConnectionManager`, so
the peer gets the framing error_v1 and a goodbye that does not invite a reconnect, matching the
oversized-frame path, rather than the reconnect-inviting goodbye used for semantic errors.

***Status:*** DONE -- `deserialize()` reports `ERR_BAD_FRAME` for unparseable, non-object, invalid UTF-8,
and trailing-data frames; code 3 and 6 keep their payload/duplicate-key meanings.  Unit tests in
`lib/tests/test_message_framing.cpp`, established-state integration tests in
`lib/tests/test_connection_manager_validation.cpp` and `node/tests/test_node_framing.cpp`, the code-3
assertion in `node/tests/test_node_tcp.cpp` updated to 7, and fuzzer cases 17/18 cover the same class
on the wire.

**Related:** Tasks 11, 14, 24.

---

### 23. Handler failures are reported as ERR_PAYLOAD_INVALID

**Severity:** Low
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp:882-901` (discovery and subscribe dispatch catches),
`lib/src/OutboundConnectionManager.cpp:1274-1283` (discovery response catch).

**Problem:** Any exception thrown by a type handler is reported to the peer as `ERR_PAYLOAD_INVALID` (108),
with the exception text appended.  The exception may come from cache I/O, allocation, a state bug, or a
callback, none of which is the peer's fault.  Code 108 tells the peer to change its payload; code 300 is
the honest answer for an internal failure.  If the handler can prove the payload is bad, it should throw
a `ProtocolException` with the right code and the caller should preserve it.

**Fix:** Wrap handler dispatch in a helper that catches `ProtocolException` and preserves its code, and
catches `std::exception`/`...` and reports `ERR_INTERNAL` (300), logging the full exception locally.  Use
the helper in both roles and in the shared handler (task 5).  Audit the handlers to make sure validation
failures are raised as `ProtocolException(ERR_PAYLOAD_INVALID, ...)` where appropriate, so they do not
get remapped to 300.

**Tests:** Hard to inject a genuine internal handler failure without a seam.  Options: add a test hook to
the handler wrapper, or unit-test the wrapper helper directly with a lambda that throws each type; and
assert that a handler-thrown `ProtocolException(ERR_PAYLOAD_INVALID)` is preserved.  The wrapper test is
not a tautology if it drives both paths and checks the transmitted code.  Node integration cannot easily
force an internal failure; note that in the plan.

**Related:** Task 5.

***Status:*** DONE -- `run_message_handler()` in `lib/include/ProtocolErrors.h` classifies a handler's
exception in one place: a `ProtocolException` keeps its code, any other exception (including `...`) is
logged in full at the call site's context and reported as `ERR_INTERNAL` (300).  It is used for
`nodeDiscoveryReq_v1` and `subscribeReq_v1` inbound (`PeerConnection`) and `nodeDiscoveryResp_v1` outbound
(`OutboundConnectionManager`); the task 5 shared handler inherits it when that lands.  Audit: no handler
raises an untyped exception for a payload fault -- `MsgPayload::validate()` has already reported those as
108 before dispatch -- and `handle_nodeDiscoveryResp()`'s redundant re-decode can only fail on an internal
fault, which is now commented there.  User decision: no tests for this item, since a genuine internal
handler failure cannot be injected without adding a seam to production code; the helper adds no behavior
the existing suite can observe.  Existing suites pass (925): `make clean && make -j16`, `make test`.

---

### 24. Decoded payload is not required to be a JSON object

**Severity:** Low
**Type:** Bug
**Where:** `lib/src/Message.cpp:1154-1160`.

**Problem:** After base64-decoding `header.payload`, `deserialize()` parses it and passes the result
straight to `payload->from_json()`.  If the document is an array, string, number, or null, `from_json()`
calls `j.at("field")`, which throws `nlohmann::json::type_error`; that is caught and reported as
`ERR_BAD_FIELD` (5), implying a field's type is wrong when the whole document shape is wrong.  The
protocol requires a payload object.

**Fix:** Require `payload_doc.is_object()` immediately after parsing and throw
`ProtocolException(ERR_BAD_PAYLOAD_JSON, "payload document is not a JSON object")` (or the task 22 frame
code if a design decision says the frame and payload share it; code 3 is the right one here).  Keep the
duplicate-key rejection.

**Tests:** `lib/tests/test_dqvn.cpp` is at 1798 lines; add to a new `test_message_framing.cpp` or
`test_message_header_validation.cpp`.  Use a `ping_v1` frame and encode `[]`, `[1,2]`, `"x"`, `1`, `null`,
`true`, and `{}` as `header.payload`.  The non-object documents must fail with code 3 (the new object
check); `{}` is an object, so it reaches `require_integer()` and fails with code 3 as well ("required
numeric field \"id\" is absent").  Repeat with one typed payload that uses `j.at()` (for example a
`nodeHello_v1`) to confirm a missing field is still 3 and a present field of the wrong type is 5.  Do not
pick a payload whose fields are optional, such as `subscribeReq_v1`, where `{}` is accepted by `from_json`
and rejected later by `validate()` with 108; that is different behavior and belongs in task 21.

**Related:** Task 22.

Decision: Use ERR_BAD_PAYLOAD_JSON

***Status:*** DONE -- `Message::deserialize()` now requires the decoded payload document to be a JSON object.
A document of another shape (array, string, number, null, boolean) is refused with `ERR_BAD_PAYLOAD_JSON`
(3) and the detail "payload document is not a JSON object" before any payload class reads a field; the
duplicate-key parse still runs first, so a repeated key keeps `ERR_DUPE_JSON_KEY` (6).  A missing required
field remains 3 and a present field of the wrong JSON type remains `ERR_BAD_FIELD` (5), as the task
requires.  Code 3's description now covers the non-object case in `ProtocolErrors.h`,
`ProtocolErrors.cpp`, and the `protocol.md` error table.  Tests: `lib/tests/test_message_framing.cpp`
gained `testNonObjectPayloadDocumentIsRecognized` (nodeHello_v1 with `[]`, `[1,2]`, `"x"`, `1`, `-0.5`,
`null`, `true`, `false`; asserts code 3 and the new detail) and `testTypedPayloadFieldErrors` (missing
field is 3, wrong-typed field is 5), and the ping_v1 payload list in `testPayloadParseErrorStaysPayloadError`
now includes the array, number, and boolean documents.  On the pre-fix tree the nodeHello_v1 non-object
cases report 5 (from `j.at()` type errors), so the new test fails without the fix.

---

### 25. Non-array sourceRoute/seenBy is silently discarded

**Severity:** Low
**Type:** Bug
**Where:** `lib/src/Message.cpp:162-165` (`MsgHeader::from_json`).

**Problem:** `sourceRoute` and `seenBy` are assigned only when the field is present *and* an array.  A
present value of another type (string, object, number, boolean) is silently ignored, leaving the vector
empty.  The message is then processed as if the field had been absent.  For `seenBy`, the established
validator later rejects the empty list as "absent or empty" (112), which is a misleading diagnosis; for
`sourceRoute`, a wrong-typed route silently becomes a route-less message, which matters once source
routing exists (task 18).  A `null` value is arguably "absent" and may remain accepted for leniency, but
a wrong non-null type should be `ERR_BAD_FIELD`.

**Fix:** In `MsgHeader::from_json()`, if the field is present and not null:
require an array (`ERR_BAD_FIELD` if not), then read each entry as a string (`get<std::vector<std::string>>`
already throws a type error; map it to `ERR_BAD_FIELD` with the field name).  Decide and document the
`null` behavior.  Apply the same rule to `real` optional fields for consistency: `expiresAt` already
rejects non-integers; check `networkParams` under task 26.

**Tests:** `lib/tests/test_message_header_validation.cpp`: `sourceRoute`/`seenBy` as string, object,
number, boolean, array with a non-string entry, `null`, empty array, and valid arrays.  Assert the code
and the resulting vector.  Node integration: a hello or established message with a wrong-typed `seenBy`
gets 5, not 112; with a wrong-typed `sourceRoute` gets 5, not silent broadcast behavior.

**Related:** Task 16 (same new test file), task 18.

User decisions: null value is okay for sourceRoute in messages with one_hop or broadcast semantics.  An array
of IDs is required in multi-hop messages.  seenBy must never be null, it should always contain at least the
origination id (client/node), and the first seenBy must match the header source id field.

***Status:*** DONE -- `MsgHeader::from_json()` now parses seenBy with the same array helper as sourceRoute, so a
present non-array (string, object, number, boolean, array with a non-string entry) is `ERR_BAD_FIELD` (5) naming
the field instead of being dropped and later reported as `ERR_SEENBY_INVALID` (112); a null seenBy is also 5,
since the list is never null.  An explicitly null sourceRoute is recorded in `MsgHeader::sourceRouteWasNull` and
`validate_dest_and_route()` refuses it with `ERR_ROUTE_INVALID` (115) on a source-routed message, while a
one-hop or broadcast message still accepts null as "no route"; an empty array on a source-routed message keeps
its meaning of "reached the final recipient".  `validate_common()` now requires a non-empty seenBy to start
with `src` for every message and both directions (`ERR_SEENBY_INVALID`, 112), which replaces the
locally-originated-only check in `validate_outgoing()`.  `protocol.md` (header semantics, 112/115 rows),
`ProtocolErrors.h`, and `ProtocolErrors.cpp` carry the same rules.  Tests:
`lib/tests/test_message_header_validation.cpp` gained `MessageSeenBySuite::testSeenByFieldParsing`,
`testSeenByStartsWithSource`, and `MessageDestRouteSuite::testSourceRouteNullBySemantics`; the client-originator
case in `lib/tests/test_message_identity.cpp` sets the matching src; and
`node/tests/test_node_peer.cpp` gained `InboundHeaderTypeSuite`, which sends each wrong type on a fresh
connection and asserts error_v1 code 5 with the right `inResponseTo` (the node answers with error_v1 then
closes, which is the task 6 link policy, so the close is not asserted here), plus a null sourceRoute on a
one-hop ping being answered.

---

### 26. networkParams requirement lives only in the consumers

**Severity:** Low
**Type:** Bug + Design question
**Where:** `lib/src/Message.cpp:396-439` (`NodeHelloPayload::from_json` accepts any type; `validate`
does not check it), `node/src/PeerConnection.cpp:532-551`,
`lib/src/OutboundConnectionManager.cpp:1883-1884`.

**Problem:** The protocol requires `networkParams` in a nodeHello.  `NodeHelloPayload::validate()` does
not check it; the listener checks non-null/non-empty/object at `PeerConnection.cpp:535-548` and replies
`ERR_NETWORK_MISMATCH` (200), and the dialer does `payload.at("networkParams")` at
`OutboundConnectionManager.cpp:1884`, which turns a missing field into an unclassified
`nlohmann::json::out_of_range` and then a std::exception with no `error_v1` (task 9).  A future consumer
that calls `validate()` would accept a nodeHello with no network parameters.  Also, `networkParams` is
stored as arbitrary JSON, and a present non-object value is only caught by the consumer.

**Expected:** `NodeHelloPayload::validate()` requires `networkParams` to be a non-empty object, so every
consumer is protected.  Decide the wire code: a missing required payload field is `ERR_PAYLOAD_INVALID`
(108), while an *incompatible* set of parameters is `ERR_NETWORK_MISMATCH` (200).  The listener's current
check runs before `validate_incoming()` and sends 200 for a missing object; if the payload validator is
also added, the consumer check becomes unreachable for missing, and the policy changes.  Decide whether
that is acceptable, or move the "missing" check after validation and keep 200 for a missing object as a
network-parameters problem.  Whatever is chosen, write it in `protocol.md` and test both roles.

**Fix:** Add the object/non-empty requirement to `NodeHelloPayload::validate()`; make the consumer's
compatibility check (name, bucket size, bucket count, hash profiles) produce `ERR_NETWORK_MISMATCH` via a
`ProtocolException` rather than a bare `std::invalid_argument` (task 9); remove the dialer's `at()` and
use the typed payload (task 27).

**Tests:** New or existing message test file: `networkParams` absent, null, empty object, array, string,
number, and a valid object; assert the chosen code through `validate()`.  Node: hello without
networkParams gets the chosen code and closes; hello with incompatible params gets 200 (existing tests in
`test_node_peer.cpp` cover part of this; extend rather than duplicate).

**Related:** Tasks 9, 27.

Decision: missing networkParams is `ERR_PAYLOAD_INVALID`.  Incompatible differences between networkParams are
`ERR_NETWORK_MISMATCH`.  The structure of networkParams should be validated.  It must contain: name,
bucketSize_min, numBuckets, and hashProfiles.  HashProfiles must contain first_year, last_year, algorithm, and
a "params" object -- but the contents of params is unspecified as it would be particular to the algorithm.

***Status:*** DONE -- `NodeHelloPayload::validate()` now owns the networkParams rule, so every consumer is
protected and one end cannot accept what another refuses. It requires a non-empty JSON object (a null member
covers both "absent" and "present but null", which `from_json()` stores the same way) with a non-empty
`name` string, positive integer `bucketSize_min` and `numBuckets`, and a `hashProfiles` array holding at least
one profile, each carrying `first_year`, `last_year` (integers), a non-empty `algorithm` string, and a
`params` object. An empty array is refused as `"hashProfiles" is empty`: a network with no profile cannot
compute a match hash, so it has nothing to advertise. Missing or malformed is `ERR_PAYLOAD_INVALID` (108);
the error detail names the object, the field, and the profile index. The consumers no longer keep their own
copy of the rule: the listener's missing/empty check (which answered `ERR_NETWORK_MISMATCH`, 200) is gone, and
the dialer's is gone with it -- its `validate_incoming()` call moved above the network-parameters comparison,
so a malformed object is 108 and only a well-formed but incompatible one is 200, which is also the
listener's order.

`Message::validate_outgoing()` is now strict in two ways. The non-empty profile rule applies to the send path
through `validate()`: a node whose configuration leaves the set empty fails its own hello validation instead
of advertising a network it cannot use, so `node/tests/test_node_common.cpp:write_quiet_logging_config()`
(written before) now builds its "test" network from `test_network_params()`, and the client's fake node in
`client/tests/test_client.cpp` advertises the profile its configuration carries. Separately, a one-hop message
offered for sending with another component's `src` is refused with `ERR_SRC_MISMATCH` (109): a one-hop message
terminates at its recipient and is never relayed, and this closes the relay path's gap where an unknown
originator key leaves the signature unchecked. The rule is the payload's semantics, not the hello flag, so it
covers every one-hop type; it runs before the id grammar (a malformed src is not this component either), which
is the order the receive side already used.

The send side also gained the destination half of the one-hop rule. `Message::validate_dest_to_peer()` (new)
refuses a one-hop frame whose `dest` is not the peer of the connection it is being sent on, with
`ERR_ID_INVALID` (113); both `PeerConnection::send_message()` and `OutboundConnectionManager::send_message()`
call it after `validate_outgoing()`, in the same fatal-on-failure path. The frame-level rules could only see
`dest`; the connection is the layer that knows the peer. The single exception is the listening node's greeting
hello, sent on accept before the peer has identified itself: with no peer known, the only valid dest is `*`,
which is what that frame uses. This replaces the earlier hello-only form of both rules. `protocol.md`
("Routing semantics and `dest`", "Node Hello", "Client Hello", the 109 and 113 rows) states the required
shape, both codes, and the no-relay and peer-addressing rules.

Tests: new `lib/tests/test_message_network_params.cpp` (ten cases: absent, null, empty object, non-object,
each required field missing/retyped, the empty profile set, malformed profile, acceptance of well-formed and
of extra fields, the wire code through `deserialize()` + the validators, and the strict outgoing path), a new
`testHelloMalformedNetworkParamsSendsErrorV1` and the updated `testHelloMissingNetworkParamsSendsErrorV1` (now
108, was 200) in `test_connection_manager_handshake.cpp`, and a new `NodeHelloNetworkParamsSuite` in
`node/tests/test_node_hello_network_params.cpp` (six refusals asserted in full -- silent close, logged
reason, nothing pinned or established, node still serving -- plus an acceptance case). The one-hop src and
peer-dest rules are pinned in `test_message_outgoing.cpp`: `testOneHopMessageCannotBeRelayed()` offers a
relayed, correctly signed ping with the originator's key known and unknown, and `testMalformedHeaderIdsRefused()`
now pairs a malformed one-hop src (109, the src rule runs first) with a malformed relayed src (113, the
grammar); `testOneHopDestMustBeThePeer()` covers the new `validate_dest_to_peer()` -- addressed to the peer,
addressed elsewhere, the greeting's `*` with no peer known, the wildcard refused once the peer is known, and
the broadcast/source-routed frames it does not constrain. The connection-layer call is covered by every
existing node and client integration test, all of which send one-hop replies through it. The fuzzer's four
networkParams rows moved from `HE_ERROR 200` to `HE_SILENT`, which is the listener's hello refusal policy.
`make clean && make -j16` is clean and every suite passes: lib 734, node 176, client 42.

---

### 27. OutboundConnectionManager decodes the payload a second time

**Severity:** Low
**Type:** Refactor
**Where:** `lib/src/OutboundConnectionManager.cpp:1790-1797` (`parse_hello_response` re-decodes and
re-parses `header.payload`), `:1362-1369` (`handle_nodeDiscoveryResp` does the same).

**Problem:** `Message::deserialize()` has already base64-decoded the payload bytes and populated the typed
payload object.  Both helpers decode and parse the same bytes again with plain
`nlohmann::json::parse()`, bypassing the duplicate-key rejector and the `from_json()` normalization.  The
raw JSON is then read with `.at()`/`.value()`, so there are two interpretations of one frame and two
error-handling paths.  Missing fields become unclassified exceptions, and a future `from_json()` change
sanitizes only one of the two paths.

**Fix:** Use the typed payload: `dynamic_cast<const NodeHelloPayload&>(msg.payload())` in
`parse_hello_response()` and `dynamic_cast<const NodeDiscoveryRespPayload&>(msg.payload())` in
`handle_nodeDiscoveryResp()`.  The dynamic cast is safe because the payload factory selected the type
from `msgType`; assert it if desired.  For the hello, read `id`, `publicKey`, `comment`, `userAgent`, and
`networkParams` from the payload object.  For discovery, use `resp.nodes` directly.  Keep the validation
in `validate_incoming()` as the only semantic gate.  This also removes duplicate CPU work on attacker
input.

**Tests:** All existing connection-manager tests must pass:
`test_connection_manager_handshake.cpp`, `test_connection_manager_discovery.cpp`, and
`test_connection_manager_session.cpp`.  Add a case where the payload has a repeated key: the frame must
be refused by `deserialize()` (code 6) before either helper, proving there is no second, more permissive
parse.

**Related:** Task 5 (may subsume), task 26.

***Status:*** DONE

---

### 28. Bounded history cannot honor "msgId must never be reused"

**Severity:** Low
**Type:** Design question
**Where:** `lib/include/MessageHistory.h`, `lib/src/MessageHistory.cpp`,
`protocol.md:142` ("msgId must not be reused, ever"), tasks 4 and 8.

**Problem:** `MessageHistory` is an in-memory, bounded, count-based window of recent message ids and
nonces.  Once an entry is evicted, the same msgId can be accepted again.  The protocol says never.  A
restart also forgets everything.  This is documented in `Message.h` ("in memory only, so a restart
forgets"), but the protocol statement is absolute.  The clock-skew and expiry checks bound most replay
value, but a message with a long `expiresAt` and a replayed id after eviction can be replayed while still
valid, and task 4 extends the same mechanism to hellos.

**Design question:** Decide whether "ever" is an aspiration or a requirement:

1. Accept the window and reword `protocol.md` to "must not be reused within the retained window
   (implementation-defined)".
2. Persist ids (and nonces) with a time bound, for example until `expiresAt + skew` passes, which bounds
   storage to the set of live messages.  Consider a disk-backed store, its crash behavior, and the cost
   on ham-radio/low-power nodes.
3. Use a compact probabilistic structure (Bloom filter) for very old ids, accepting false positives, with
   a documented false-positive rate; pair it with a deterministic time bound.
4. Keep the bounded window and rely on `expiresAt`/`issuedAt` to make post-eviction replay impossible:
   require `expiresAt` to be no later than `issuedAt + window`, so a message cannot outlive its history
   entry.  This is a smaller change but constrains senders.

Recommendation: option 4 plus a protocol.md clarification, unless operators need long-lived messages.
Whichever is chosen, state the guarantee precisely and test the boundary (replay just before and just
after the limit).

**Fix:** Depends on the decision.  If the guarantee is the window, add a validation rule that bounds
`expiresAt` (and the maximum lifetime) by the configured history window, and document the limit.
If persistence is chosen, design the store and its cleanup before implementing.

**Tests:** `lib/tests/test_message_history.cpp`: eviction and replay at the boundary, nonce and msgId
independently, a restart (if persistence is chosen).  Node integration: a message with an `expiresAt`
beyond the allowed horizon is refused with the chosen code.

**Related:** Tasks 4, 8, 15, 16.

Status: NOT A BUG.  This is fine.

---

### 29. dqvn-fuzzer reports false failures against the current policy

**Severity:** Medium
**Type:** Test
**Where:** `node/tests/dqvn-fuzzer.cpp`: `read_node_hello` (`:804-807`), `link_answers_ping`
(`:783-797`), `test_hello_replay` (`:3229`), `test_hello_content_mutation` (`:3146`), `hello_accepted`
(`:3129`), the nonce-whitespace case of `test_established_policy` (`:3706-3718`), and `kHelloMutations`
(`:2843-2880`).

**Problem:** After the recent protocol changes the fuzzer's own expectations are stale, so its pass/fail
report no longer separates real defects from fuzzer drift.  A 150 s run of seed 12345 reported 51
failures of 409, and the largest groups are not defects in the node:

1. The greeting id is not recorded.  `read_node_hello()` reads the nodeHello but never calls
   `FrameStream::set_node_id()`, and `test_hello_replay` and `test_hello_content_mutation` never set it
   themselves.  `link_answers_ping()` (`:787`) then falls back to the wildcard and sends a one-hop ping
   addressed to `"*"`, which the dest policy of task 17 refuses with `ERR_ID_INVALID` (113).  This is
   the whole `hello_replay` category (0/23, "first hello did not establish on connection A") and every
   HE_ACCEPT `hello_content_mutation` case (`listeningOn very long address`, `listeningOn 5000 entries`
   fail with "accepted hello did not establish: no pong").  `establish_session()` does set the id, which
   is why the established categories are unaffected.
2. The nonce-with-whitespace-padding case (`:3706-3718`) still expects `{5,111}`, but task 15 decided that
   a nonce whose base64 spelling carries ASCII whitespace is valid when it decodes to 16 bytes (deduped
   by decoded bytes).  The node answers with a pong, recorded as "no error_v1; observed pong_v1".
3. Two `kHelloMutations` rows disagree with current behavior and need a decision, not a looser
   assertion: `publicKey valid Ed25519, other key` (`:2849`) is `HE_SILENT` but the node answers
   `ERR_SIGNATURE_MISMATCH` (107) plus goodbye, because the hello still names a valid, addressable id;
   `hashProfile last_year` (`:2879`) expects 200 plus goodbye but the node closes silently.  Re-derive
   both from `protocol.md` ("Connection sequence" and the error table) and the task 6/9 decisions.

The remaining failures are expected while their items are open and should be left as they are; they are
not fuzzer bugs: task 11 (empty frame), task 12 (known-but-unexpected types still answer 1, not 206),
task 25 (`seenBy` still 112, not 5), task 7 (an attacked error_v1 is answered with 109), task 8 (poisoned
seenBy history blocks the genuine frame), and task 6 (a header failure such as an object `sourceRoute`
still answers 5 and closes instead of keeping the link).

**Fix:** Parse the greeting's payload id inside `read_node_hello()` and record it, so every category gets
it, and make `link_answers_ping()` fail with a clear message when the id is empty instead of silently
addressing `"*"`.  Update the nonce-whitespace case to expect a pong, plus a separate sub-case that
re-sends the same padded nonce and expects `ERR_NONCE_INVALID` (111).  Settle the two hello rows against
the protocol first; do not change the node to match the fuzzer without that decision.  Finally, refresh
`docs/fuzzer-failures.md` with a seed, duration, total and the list of expected open-item failures, so a
new failure is distinguishable from the known set.

**Tests:** The fuzzer is the test.  Run the same seed and duration before and after: `hello_replay` must
go from 0/23 to all pass, the HE_ACCEPT cases and the nonce case must pass, and the remaining failures
must be exactly the documented open-item set.  The node and library suites are unaffected.

**Related:** Tasks 6, 7, 8, 10, 11, 12, 15, 17, 25.

***Update after task 5 (the established-state unification landed):*** The node and library suites pass;
what is stale now is the fuzzer's established-state expectations.  Every case in `test_established_policy`
must be re-derived from the single policy task 5 implemented in `lib/src/EstablishedMessageHandler.cpp`
and recorded in `protocol.md` ("Established connection errors").  Concretely:

* **Cases 1 and 2** (`:3575`, `:3594`), both `expect_no_reply_keep_link()`: an error_v1 is still never
  answered with an error_v1 (task 7), but the failure is classified by the shared pipeline, and 107/109
  means the peer is not who it claims to be, so the connection ends.  These need a new helper -- "no
  error_v1, a goodbye_v1 with `shouldReconnect` false, link dead" -- for example
  `expect_goodbye_only_close()`.  Case 2 is pinned to `SK_CLIENT` for exactly this reason and is the one
  that produces 109; do not expect it on a node-to-node link, where a source-routed error_v1 with a
  third-party `src` is relayable and the frame is accepted and logged instead.
* **Case 3** (`:3603`), `expect_silent_close()`: task 5 chose goodbye plus close for an unexpected pong
  id.  Same new helper.
* **Cases 6 and 7** (`:3650`, `:3660`), `expect_error_keep_link({5})`: a wrong-typed `seenBy` or
  `sourceRoute` fails `MsgHeader::from_json()`, that is, `deserialize()`, so it is a decode violation
  and not a semantic one: `expect_error_then_close({5})`.
* **Case 16** (`:3778`) does not test what it says.  Its poisoned `seenBy` is `{node_id, who.id}`, but
  `validate_common()` requires `seenBy.front() == src`, so validation refuses the frame with
  `ERR_SEENBY_INVALID` (112) before the loop check runs and the history is left untouched for the wrong
  reason.  Splice the local id in the middle instead (`{who.id, node_id, who.id}`): the frame then
  validates, `has_seen(local)` fires, it is dropped with no error_v1, and the genuine copy that follows
  is answered with a pong.  Task 8's own test recipe above has the same flaw and should be fixed with it.

Already correct under the new policy, so leave them alone: case 0 (empty frame, `{3, 7}` then close; the
node now answers 7), case 4 (known type in the wrong context, `{206}`, keep), case 5 (oversized,
`{7}`, close), cases 8-13 (nonce, keep), case 14 (malformed msgId, `{110}`, keep), case 15 (broadcast
with a concrete dest, `{5, 109, 113}`, keep), and cases 17-18 (non-object and frame-level parse
failures, `{7}`, close).

The paragraph above listing "remaining failures ... not fuzzer bugs" is now empty: tasks 6, 7, 8, 11
and 12 all landed with task 5, so an established-state case that still fails is a real defect or new
drift, not a documented open item.  Re-derive the list against the current tree and record the new
baseline (seed, duration, total, per-category counts) in `docs/fuzzer-failures.md`, so the next
regression is distinguishable from the known set.

Unaffected by task 5: every hello-path item above (the greeting id and `link_answers_ping()` wildcard,
the nonce-whitespace case, and the two `kHelloMutations` rows) is handshake behavior, and task 5
changed only the established state.

***Missing fuzzer coverage (cases to add, not expectations to correct):*** task 10 item 3 and task 17
both asked for dest and source-route cases that were never written.  The two clean builders pin the
routing fields rather than varying them: `build_established_frame()` always uses `node_id` as `dest`
(case 15, built through `make_qso_frame()`, is the sole exception and covers the broadcast rule alone),
and `build_hello_frame()` always uses `"*"`.  Neither ever sets a `sourceRoute`: the only such values in
the file are a non-array (case 7, which fails at parse) and the deliberately malformed "almost valid
hello" template, whose pass criterion is liveness alone.  So task 17's rule set is uncovered on the
wire.  Add:

* **One-hop addressed elsewhere**: a `ping_v1` (and a `subscribeReq_v1`) whose `dest` names another
  component.  Expect `ERR_ID_INVALID` (113), error_v1 with the frame's msgId in `inResponseTo`, and the
  link kept.  This is the case task 17 opened with; `node/tests/test_node_peer.cpp`'s
  `InboundDestPolicySuite` covers it, the fuzzer does not.
* **One-hop addressed to `"*"`** (any non-hello one-hop type): 113, keep.
* **The source-route rules**, as a new group of cases sharing one builder:
  * a `sourceRoute` on a semantics that never routes (a ping): 115;
  * a source-routed `error_v1` whose last entry is not `dest`: 115;
  * a route naming the same id twice: 115;
  * a route naming an id already in `seenBy`: 115;
  * a route longer than `ttl`: `ERR_TTL_INVALID` (101);
  * `sourceRoute` explicitly null on a source-routed message: 115;
  * received at a component that is not the route's head: 115;
  * an empty route whose `dest` is not the receiving component: 115.
  All are validation failures, so all keep the link.
* **The "deliver to yourself" shape**: a route of exactly `[node_id]` with `dest == node_id`.  That is
  the state task 18(b)'s popping scheme leaves at the final node, and nothing pins it today.  Settle
  whether it is accepted or is 115 and assert that; `MessageDestRouteSuite::testSourceRouteReceiver`
  has the same hole and should be extended with it.
* **Hello dest** (add rows to `kHelloMutations`): a nodeHello whose `dest` names a third party (113),
  and one whose `dest` is `"*"` (stays `HE_ACCEPT`, the greeting exception).

Mechanics this implies: `test_established_policy()` selects its variant with a literal
`rand_int(0, 18)`, so new cases mean raising that bound and adding the arms; the per-category
statistics, the final report, and the `--seed` reproducibility text must move with it (task 10 item 4).
`build_established_frame()` takes no `sourceRoute` or `dest` override, so it needs a parameter or a
header-rewrite helper before the route cases can be written.  The route cases exercise the validation
path only: with no forwarding (task 18(b)), a node can never be the intermediate hop in a real run.

***Status:*** DONE (fuzzer only).  The greeting id is now parsed and recorded in `read_node_hello()` and
`link_answers_ping()` fails with a diagnostic instead of addressing the wildcard; the fuzzer's stale
`networkParams` were corrected to the "test" network's salts (they carried the "main" salts, so every
node hello was refused with 200); the nonce-whitespace case asserts acceptance and then a 111 replay; the
established-state cases were re-derived from the task-5 policy (`expect_goodbye_only_close()` for cases
1-3, `expect_error_then_close(..., should_reconnect)` for the decode failures, the task-8 seenBy poison
spliced into the middle); and the missing dest/source-route coverage was added (variants 19-30).  Two
rows were left as open failures on purpose: the nodeHello forged-key branch answers 107 + goodbye where
protocol.md requires a silent close (see item 30 below), and a hashProfile year-coverage difference is
accepted where the fuzzer used to expect 200 (item 31).  See `docs/fuzzer-failures.md` for the baseline.

---

### 30. A listener answers a forged-key nodeHello_v1 with error 107 and a goodbye

**Severity:** Medium
**Type:** Bug
**Where:** `node/src/PeerConnection.cpp` (the nodeHello branch's `validate_incoming()` failure path),
`node/tests/test_node_peer.cpp::testForgedKeyRejected` (`:857-891`).

**Problem:** `protocol.md` "Connection sequence" requires a listening node to close the connection
immediately, without an `error_v1` or `goodbye_v1`, on any hello validation failure ("to prevent resource
consumption by a malicious connection, and to prevent amplification attacks").  The clientHello branch does
this, but the nodeHello branch sends `ERR_SIGNATURE_MISMATCH` (107) followed by a `goodbye_v1` when the
hello names a valid, addressable node id.  The two listener branches therefore disagree, and the node
replies to a peer that has proven nothing about its identity.  Task 3's user decision ("Rejected Hello
messages must be silently dropped... closed immediately without error_v1 or goodbye_v1") applies to both
branches; `test_node_peer.cpp::testForgedKeyRejected` still pins the divergent 107-plus-goodbye behavior
and must be updated with the fix.

**Fix:** Make the nodeHello signature-validation failure path close silently (log the reason, send no
frame), as the clientHello branch already does, and update `testForgedKeyRejected` and the fuzzer rows in
`kHelloMutations` ("publicKey other Ed25519 key (nodeHello)", "publicKey valid Ed25519, other key") to
expect the silent close.  The fuzzer currently keeps them as `HE_SILENT` and reports them as open
failures; once the node is fixed they pass without a fuzzer change.

**Related:** Tasks 3, 26, 29.

***Status:*** DONE -- The listener's hello dispatch now closes in silence on every hello it refuses, in both
branches: the payload-id/header-src mismatch, the id-namespace mismatch (wrong kind, and known in the other
namespace), the TOFU key mismatch, and the signature-validation failure all call `close()` instead of
`send_error_and_goodbye_and_close()`, so no `error_v1` or `goodbye_v1` reaches a peer that has proven
nothing about its identity (protocol.md "Connection sequence").  The only reply left on this path is the
well-formed-but-incompatible `networkParams` object (200), which protocol.md "Node Hello" requires on the
wire, and the capacity refusal (204/205), which is not a validation failure.  A message type other than a
hello in `hello_wait` is now closed rather than ignored, which is what protocol.md requires for an
`error_v1` or `goodbye_v1` received before a hello.

The tests that pinned the old behavior now assert the silent close through a new shared helper,
`expect_silent_close()` in `node/tests/test_node_common.h`: `testForgedKeyRejected` (was 107 plus goodbye),
`testKnownIdDifferentKeyRejected` and `testRejectedHelloDoesNotCloseExistingConnection` (was 203),
`testReconnectDifferentKey` (was 202), `testClientHelloCannotClaimANodeId` and
`TcpSuite::testClientCannotClaimANodeIdOrShadowItsKey` (was 114), and
`HelloReplaySuite::testRejectedHelloDoesNotEnterHistory` (was 107).  A new
`PeerConnectionSuite::testNonHelloFrameInHelloWaitIsClosed` covers the unexpected-type close.  The fuzzer's
`kHelloMutations` rows for the forged key (which already expected the silent close), the id-namespace
mismatch, and the third-party hello `dest` are `HE_SILENT`, and `docs/fuzzer-failures.md` records the new
baseline (seed 12345, 150 s: 502 tests, 0 failures).  `make test` passes (lib 761, client 42, node 177).

---

### 31. Decide whether a hashProfiles year-coverage difference is a network mismatch

**Severity:** Low
**Type:** Design question
**Where:** `node/src/PeerConnection.cpp:1343-1540` (`validate_peer_network_params`),
`lib/src/Message.cpp:556-604` (`validate_network_params_detail`), `protocol.md` "Node Hello".

**Problem:** `validate_peer_network_params()` compares only the profiles whose year ranges overlap, and
only their `algorithm` and `params`.  A peer that narrows a profile's coverage (for example `last_year`
2026 to 2020) or moves its `first_year` is therefore accepted, even though the peer then has no profile
for the years it dropped and can never produce a matching hash for a QSO in those years.  `protocol.md`
lists `ERR_NETWORK_MISMATCH` (200) only for a different `name`, `bucketSize_min`, `numBuckets`, or
"overlapping `hashProfiles` whose `algorithm` or `params` differ", so the current behavior is a
defensible reading -- and `testExtraPeerProfilesAccepted` already treats the opposite case (extra years)
as compatible.  It is also inconsistent with the "log other differences at warn" sentence in
`protocol.md`, since no warning is emitted today.

**Decision needed:** Either (a) confirm that coverage differences are compatible and add the warn-level log
`protocol.md` calls for, or (b) require the peer's profiles to cover the same years (a coverage gap is a
hash difference) and return 200.  Whichever is chosen, state it in `protocol.md` and extend
`test_node_peer.cpp`'s network-params suite.

**Related:** Tasks 26, 29.

***Status:*** DONE.

User decision: For each year that is valid in the local network hashProfile params (starting at 0), make
sure the peer params are identical.  If the peer has additional years, we can ignore that and log.  If we have
years in the future that the peer does not, we should also log that and warn.  For example, if we have a rule
for 2032, but the peer does not, and the current date is not in 2032 or later, we can log and warn.

So, to summarize, staring at 1900 to the current year (now 2026), we should check year by year what the local
profile is and what the peer profile is.  They must agree.  If either is absent, it is a 200 error.  Then, for
future years, we start at the next year (currently would be 2027), and continue checking the rest of the
profiles.  In the case where they are both present and do not agree, it is an error and 200 should be
returned.  In the case where we reach the end of our list, but the peer keeps going, we should log a warning
and log the json of the profile for each additional year.  In the case where the end of the peer's list is
reached, but our list continues, we should log a warning for each year, showing json of the profile.  If there
is any gap in years (e.g. 2028 is present, 2029 is not, and then 2030 is present), that should be a validation
error and 200 should be returned.

Logged warnings should indicate the peer, the year, whether ours or theirs is the one missing, and compact
json of the profile.

In the future, we may try to ask all peers on the network in order to learn about additional years, but that
is not decided yet (see todo.md).

Also note that the current validation of parameters is specific to the currently used argon2id parameters.  We
must not hardcode the parameter names in the comparison, but rather, we should compare all elements of params
regardless of the key.  This will be future-proofing the comparison in the situation where the algorithm and
name of the parameters changes.  For example, if there was a flaw in argon2id and we had to switch to bcrypt,
bcrypt takes different parameters.  Comparison of parameters for another algorithm must work as well.  Make it
generic.

Clarification (asked during implementation): a hole in the peer's ratchet *above* our own coverage (for
example the peer adding only 2032 when our last profile ends at 2027) is a hole like any other, so it is a 200
mismatch; the "peer keeps going" warning applies only when the peer's additional years are contiguous with
the years we cover.  The fuzzer's `hashProfile first_year` / `last_year` rows and
`testExtraPeerProfilesAccepted` were updated for this.

Implementation notes: the comparison now lives in one place, `dqvn::compare_network_params()`
(`lib/include/NetworkParams.h`, `lib/src/NetworkParams.cpp`), and both hello paths call it:
`PeerConnection::validate_peer_network_params()` (listening node) and `parse_hello_response()`
(`OutboundConnectionManager`, dialing side), replacing the two copies of the previous overlapping-range
comparison.  It compares name and bucket geometry exactly; requires each side's profiles to be contiguous (a
hole, an overlap, or an inverted range is a mismatch); compares `algorithm` and the whole `params` object
(JSON equality, so no argon2id field names are hardcoded and an algorithm with different parameter names
compares correctly) for every year from 0 through the current UTC year; and walks the year line in ranges
between profile boundaries so a peer-claimed `last_year` of 10^18 costs no more work than a small one.  Years
after the current UTC year that only one side covers are returned as warnings, one per year (capped at 32 with
a summarizing line), and logged at warn level with the year, which side lacks the profile, and the profile in
compact JSON; the hello is still accepted.  `utc_year_now()` supplies the current UTC year through
`Platform::gmtime`.  Tests: new `lib/tests/test_network_params_compare.cpp` (19 cases),
`node/tests/test_node_hello_network_params.cpp` gained four integration cases (narrowed coverage, moved
first_year, coverage gap, local future year warned and accepted), `test_node_peer.cpp`'s
`testExtraPeerProfilesAccepted` builds its peer set from the node's advertised params so the extra year is
contiguous, and the fuzzer's year rows expect 200 (run: seed 12345, 90 s, 308 tests, 0 failures).
`make test` passes (lib 780, client 42, node 181).

---

### 32. MessageDestRouteSuite does not cover the "deliver to yourself" route shape

**Severity:** Low
**Type:** Test
**Where:** `lib/tests/test_message_dest_route.cpp` (or wherever `MessageDestRouteSuite` lives),
`MessageDestRouteSuite::testSourceRouteReceiver`.

**Problem:** A source-routed message whose `sourceRoute` is exactly `[<local id>]` with `dest == <local
id>` is the shape task 18(b)'s popping scheme leaves at the final node: the head is the local component
and `dest` names the same component, so it must be delivered locally and not refused as a loop.  No test
pins this today, and the fuzzer cannot: `error_v1` is the only source-routed type, and an error_v1 is
never answered with an error_v1 (task 7), so an accepted frame and a refused one look identical on the
wire.  `testSourceRouteReceiver` should be extended with this case, and the other route rules
(last-entry-not-dest, repeated entry, an entry in `seenBy`, route longer than `ttl`, explicit null,
received at a component that is not the head, empty route addressed elsewhere) should be pinned there
too; the fuzzer only asserts that the link survives them.

**Related:** Tasks 17, 18, 29.

***Status:*** Done elsewhere:

- DispatchPolicySuite::testSourceRoutedFrameForLocalIsNotForwarded (test_established_handler.cpp:1607)
  delivers an ack with route [local] and dest == local to the application handler.
- DispatchPolicySuite::testSourceRoutedErrorForLocalReachesApplicationHandler (:1672) does the same for
  error_v1.
- MultiNodeSourceRouteSuite::testIntermediateTtlExhaustionAndLocalDest
  (node/tests/test_node_source_route.cpp:1321) has N2 receive route [N2] and deliver locally.

### 33. Concrete Ed25519KeyPair call sites block any algorithm change

**Severity:** Low (design debt; a precondition for algorithm agility)
**Type:** Refactor
**Where:** seven files, fourteen sites that name the concrete class instead of the base
`crypto::KeyPair`:

- `lib/src/EstablishedMessageHandler.cpp:240,241` and `:251,252` (`const crypto::Ed25519KeyPair ...`)
- `lib/src/OutboundConnectionManager.cpp:72,76` (`load_hello_public_key()` returns the concrete type),
  `:1659,1668` (`std::optional<crypto::Ed25519KeyPair> loaded_originator_key`), `:1892`
- `node/src/PeerConnection.cpp:674,675` and `:812,813` (inbound hello key), `:1608,1618`
  (`std::optional<crypto::Ed25519KeyPair> originator_key`)
- `lib/src/Message.cpp:476` (`invalid_hello_public_key_detail()` uses the concrete loader as the
  identity check)
- `lib/src/config/Config.cpp:1577,1591` (`generate_node_identity()`, `generate_client_identity()`)
- `node/src/dqvn-node.cpp:476,477` and `client/src/dqvn-client.cpp:274,275` (startup key load)

Also `client/src/dqvn-client.cpp:191`, which constructs an `Ed25519KeyPair` from a raw 32-byte key file
for the `qso` command: that one is a genuine format decision, not a mechanical substitution (design note 2).

**Problem:** `crypto::KeyPair` is already the right abstraction.  It is an abstract base with
the `Ed25519KeyPair` and `RsaKeyPair` subclasses, and an algorithm-agnostic loader
(`KeyPair::load_public_key_pem()`, `lib/src/crypto/KeyPair.cpp:110-152`), and `ComponentState` already
stores a `std::shared_ptr<crypto::KeyPair>` (`lib/include/ComponentState.h:215`).  The logic is
algorithm-neutral, so nothing above the concrete types needs to change when a third algorithm is added.
The fourteen sites above re-introduce the concrete type at the edges, and one of them is load-bearing:
`Message.cpp:476` is the single gate that decides whether a hello is valid, and it refuses anything that
`Ed25519KeyPair::load_public_key_pem()` rejects, which is "anything that is not Ed25519" by construction.

This is the agility gap `protocol.md:50-56` describes as a rule ("Ed25519 is the only identity
algorithm") but that the code also hardcodes in places where the abstraction would have covered it.
`docs/post-quantum-crypto.md` section 6.1 is the analysis; section 8.1.1 is the decision.

**Expected:** Every site that holds, loads, or receives a key uses `crypto::KeyPair` (by value, by
reference, or through `std::unique_ptr`/`std::shared_ptr`), and every load goes through
`KeyPair::load_public_key_pem()` or `KeyPair::load_private_key_pem()`.  `Message.cpp`'s identity check
uses the algorithm-agnostic loader and rejects the algorithms the handshake would reject, still with
`ERR_PAYLOAD_INVALID` detail text.  Behavior on the wire does not change: Ed25519 remains the only
identity algorithm until a separate decision changes that.  What changes is that a future decision costs
one subclass and a dispatcher case, not a sweep of fourteen call sites.

Do not change what is accepted.  `protocol.md` still says Ed25519 is the only identity algorithm, and this
task must not quietly widen that: the dispatcher accepts Ed25519 and RSA, and RSA is LoTW-only.  The
identity check in `Message.cpp` must still refuse RSA, so it needs a small policy predicate rather than
"the dispatcher accepted it".  The natural shape is a `crypto::KeyPair::is_identity_algorithm()` or an
explicit allowlist consulted by both `invalid_hello_public_key_detail()` and the handshake loaders, so
the two cannot drift apart (task 1's design note asks for exactly this).

**Design notes:**

1. `key_resolver` (`lib/include/EstablishedMessageHandler.h:139`) returns the PEM string, and the handler
   loads it on every frame.  Whether the resolver should return a parsed `std::shared_ptr<const
   crypto::KeyPair>` instead is the same question as task 34; decide them together.
2. The client's `--keyfile` path (`dqvn-client.cpp:191`) reads a raw 32-byte Ed25519 private key.  That is
   a documented POC-compatible format.  Leave it as the Ed25519 path and add the new algorithm through the
   config identity (`keyAlgorithm`, `docs/post-quantum-crypto.md` section 8.1.4) rather than by overloading
   that file.  If the raw format is retired, say so in `protocol.md` and `README.md`, not silently here.
3. The RsaKeyPair class is for LoTW certificates.  Do not let this refactor accidentally make RSA an
   accepted identity by routing it through the dispatcher without the policy predicate.

**Tests:** The existing crypto suite (`lib/tests/test_dqvn_crypto.cpp`, `test_crypto_keypair_loader.cpp`)
pins the dispatcher and the subclasses.  Add a test that drives `invalid_hello_public_key_detail()` (or the
new predicate) directly with an Ed25519 PEM, an RSA PEM, a malformed PEM, and an empty string, asserting
the same accept/refuse outcome the handshake produces.  This is not a tautology: it pins the policy in one
place and fails if the handshake and the validator ever disagree.  Every existing suite must pass with no
behavioral change; the node, client, and lib integration tests are the real regression net here.

**Related:** Task 34, task 1 (its design note asks for the same shared rule), task 26.

***Status:*** DONE -- every site that holds, loads, or receives a key now names `crypto::KeyPair`, and every
load goes through the algorithm-agnostic `KeyPair::load_public_key_pem()` / `load_private_key_pem()`.  The
identity rule is `key->algorithm() == crypto::kIdentityAlgorithm`, a single `constexpr const char*`
("ed25519") on the crypto base, consulted by the hello validator (`Message.cpp`, by way of the parsed key's
`algorithm()`), the dialer's hello loader (`OutboundConnectionManager.cpp:load_hello_public_key()`), the
listener's hello branch (`PeerConnection.cpp:require_identity_algorithm()`), and the relay send paths in both.
No `is_identity_algorithm()` function was added, per the decision below.  Behavior is unchanged: Ed25519
remains the only identity algorithm and RSA is still refused everywhere an identity key is required, with the
same `ERR_PAYLOAD_INVALID` (108) / close dispositions as before.  `Message.cpp`'s check now parses with the
shared loader, so a well-formed RSA PEM is refused by the algorithm rule (detail names RSA) rather than by the
loader failing on the PEM; malformed PEMs refuse through the loader's exception exactly as before.  Changes:
`lib/include/crypto/KeyPair.h` (`kIdentityAlgorithm`), `lib/src/Message.cpp`, `lib/src/EstablishedMessageHandler.cpp`,
`lib/src/OutboundConnectionManager.cpp`, `lib/src/config/Config.cpp` (one `generate_identity_keypair()` helper),
`node/src/PeerConnection.cpp`, `node/src/dqvn-node.cpp`, `client/src/dqvn-client.cpp` (identity load only; the
`qso` command's raw 32-byte `--keyfile` path stays concrete, as design note 2 directs).  Tests: new
`MessageIdentitySuite::testHelloPublicKeyAlgorithmPolicyAgreesWithHandshake` drives the payload validator with an
Ed25519, an RSA, and malformed keys and pins its verdict to `kIdentityAlgorithm`, failing if the handshake and
validator ever disagree; new `OutboundHandshakeSuite::testHelloRsaPublicKeySendsErrorV1` drives an RSA hello
through the dialer (108, detail names the RSA rule and that the PEM parsed as RSA); the node suites' RSA cases
now assert the algorithm-rule detail.  Task 34 (per-frame key caching and the resolver/parsed-key change) is
NOT done: it waits on the shared LRU cache and key-id decision recorded there.  All suites pass: lib 782, node
181, client 45.

User decisions:

Design:
1. yes, they should be done together
2. don't do this now, it's yet to be decided whether a 3rd keypair type will be used
3. correct

Additionally, use the `KeyPair::algorithm()` value to determine if the key is suitable for identity (right now
just "ed25519").  There is no reason to add an `is_identity_algorithm()` function.

---

### 34. The peer public key PEM is re-parsed on every frame

**Severity:** Low (performance and robustness, not correctness)
**Type:** Bug + performance
**Where:** `lib/src/EstablishedMessageHandler.cpp:240-241` (peer key), `:251-252` (relayed originator
key, also `lib/src/OutboundConnectionManager.cpp:1668` and `node/src/PeerConnection.cpp:1618`),
`lib/include/EstablishedMessageHandler.h:239` (`peer_pubkey_pem_`).

**Problem:** In `EstablishedMessageHandler::handle_frame()`, every inbound frame that needs a signature
check runs `crypto::Ed25519KeyPair::load_public_key_pem(...)`, which parses the PEM, runs
`PEM_read_bio_PUBKEY()`, and then extracts the raw key, before `validate_incoming()` uses it once and
drops it.  For a node-to-node link the relayed-message path does the same for the originator's key on
every relayed frame.  Measured on this host: 0.016 ms per Ed25519 parse, which at the default ping cadence
and a busy relay link is pure waste on every frame the process handles.

The waste is comparable to the signature check itself for Ed25519 (0.016 ms parse against 0.101 ms
verify), so this is not a throughput emergency today but it is roughly 15% of the cost of verifying a
frame, spent re-reading a key the connection already proved.  It becomes a larger one the moment a
post-quantum identity is adopted: an ML-DSA-87 public-key PEM is 3,595 bytes and parses in 0.037 ms, and
`docs/post-quantum-crypto.md` measures the per-frame header-signature work as the dominant cost of PQ
identity anyway.  Fixing the parse now means the PQ discussion is about wire size and signing, not about a
self-inflicted parse on every frame.  The same analysis is section 7 of that document; the decision is
section 8.1.2.

There is also a correctness edge: the PEM is parsed twice per connection (once by the caller that
established the identity, once per frame here), so a transient or malformed key is reported differently in
each place.  One parsed key per connection removes the duplicate error paths.

**Expected:** The peer's key is parsed once, when the connection's hello is validated, and the parsed
`crypto::KeyPair` can be reused for every frame on that connection (this does not apply to relayed frames).
The relayed originator's key is parsed once per originator (or once per frame only if it genuinely changes,
which it does not -- an identity's key is fixed by TOFU).  A cached key that cannot be parsed at all remains a
connection-level or identity failure as it is today, but it is reported once, at the place the key is loaded.

**Fix:** Change `EstablishedMessageHandler` to hold a parsed key rather than a PEM string.  The cleanest
form is a `std::shared_ptr<const crypto::KeyPair>`: the handler is constructed with the already-parsed
peer key, and the constructor no longer takes `peer_pubkey_pem`.  Both callers (`PeerConnection` and
`OutboundConnectionManager`) already load the peer key during the hello, so they hold it at the moment
they construct the handler; pass it through instead of discarding it.  For relayed messages, widen
`KeyResolver` from `std::optional<std::string>` to a parsed key (for example
`std::optional<std::shared_ptr<const crypto::KeyPair>>` or a small `ResolvedKey` struct carrying the id
and the key), and let the resolver cache parsed keys by id for the connection's lifetime.  Do not cache
across connections without respecting TOFU and task 33's policy predicate; a cache keyed by id with no
revalidation is a place where a changed key could be accepted silently.  The per-connection cache is the
safe unit because the hello already re-establishes the identity.

This is the same refactor surface as task 33, so land them together and avoid two passes over the same
lines.  Neither changes the wire.

**Tests:** `lib/tests/test_established_handler.cpp` (the table-driven suite) is the primary cover: drive
many frames through one handler and assert identical dispositions, and add a case where the peer key is
provided once and reused, so a future regression that reintroduces the per-frame parse fails.  A
`std::shared_ptr<const crypto::KeyPair>` that is null where a key is required must be the existing
`ERR_INTERNAL` "no peer public key" path, not a crash: keep that case.  The node and manager integration
suites (`node/tests/test_node_peer.cpp`, `lib/tests/test_connection_manager_session.cpp`) exercise the
real construction path and are the regression net for the wiring.

**Related:** Task 33.

***Status:*** Fixed.

User decision:

There should be a shared LRU in-memory key cache that maps IDs to Keys from all connections: inbound,
outbound, relays, node, client, etc.  The max number of keys in the LruMap should be taken from the
`lruIdCacheSize` configuration option.  Use

We should make sure to use the node/client ID string to map to the KeyPair in the LRU key cache.

Upon load, the most recently used keys will populate the LruMap.  This data should come from PeerCache, with
ordering by `lastConnect` field.  Similar for ClientCache.  Load ClientCache first so that if either stale nodes or
stale clients are to be pushed out of the LRU, then clients should go first.

***Note:*** the bounded LRU map this cache is built on is `dqvn::LruMap` (`lib/include/LruMap.h`, header-only,
tests in `lib/tests/test_lru_map.cpp`).  It holds a fixed number of entries with LRU eviction, takes the bound
in its constructor and changes it with `set_capacity()`, and a successful `find()` promotes an entry.  Every
`KeyPair` also has a `fingerprint_int()`/`fingerprint()` (`lib/include/crypto/KeyPair.h`) suitable as that
map's key.  Remaining for this item: key the map by the key pair's fingerprint or key id, value it with a
`std::shared_ptr<const crypto::KeyPair>`, and add the capacity as a configuration option.

Implementation: `dqvn::KeyCache` (`lib/include/KeyCache.h`, `lib/src/KeyCache.cpp`) is the singleton, a
mutex-guarded `LruMap<std::string, Entry>` with `Entry` holding the retained PEM and a
`std::shared_ptr<const crypto::KeyPair>`.  It is keyed by the node/client id string, per the user decision
above, because that is the key the relay path resolves by; the fingerprint remains the wire identity but is
not the map key.  Capacity comes from the component's own option -- `node.lruIdCacheSize`
(`Config::node_lru_id_cache_size()`) for the node, `client.lruIdCacheSize`
(`Config::client_lru_id_cache_size()`) for the client -- and
`prime()` loads `ClientCache` first then `PeerCache`, each oldest recency first, so stale clients are evicted
before stale nodes and the most recently used keys survive.  `KeyResolver` and both relay-verification paths
now take an already-parsed key, so the per-frame `load_public_key_pem()` is gone.  A key presented in an
unaccepted hello is parsed directly (not through the cache, whose entries are trusted keys only) and is filed
only after the hello is accepted, so a rejected hello cannot poison the id's cached key.  `PeerCache` and
`ClientCache` populate the cache as they pin keys and erase it as they forget or demote identities.  Tests:
`lib/tests/test_key_cache.cpp` and the existing handler/connection-manager suites.

---

## File lanes for parallel triage

Use these groups to avoid collisions.  Do not run two items from the same lane at once unless the plan
says the hunks are disjoint.

- Lane A (hello/handshake): 1, 2, 3, 4, 9.  Files: `node/src/PeerConnection.cpp` (hello branch),
  `lib/src/OutboundConnectionManager.cpp` (handshake), `lib/src/ClientCache.cpp`, `lib/src/Message.cpp`
  (`NodeHelloPayload`/`ClientHelloPayload` validation only if moved there).
- Lane B (established receive): 5, 6, 7, 8, 11, 12, 13, 14, 19, 23.  Files: both established dispatchers.
  Task 5 should be designed and sequenced first; if it lands first, the others become sub-items of it.
- Lane C (Message/header/payload validation): 15, 16, 17, 18, 22, 24, 25, 26, 28.  Files:
  `lib/src/Message.cpp`, `lib/include/ProtocolErrors.h`, `lib/src/ProtocolErrors.cpp`, `protocol.md`,
  new `lib/tests/test_message_*.cpp`.  Tasks 17 and 18 are a design pair; 22 depends on that decision for
  a new code; 26 depends on 9 for the wire code.
- Lane D (subscriptions): 21.  Files: `lib/src/Message.cpp` (subscribe payloads), a new callsign helper,
  `node/src/dqvn-node.cpp` (subscription handler), `client/src/dqvn-client.cpp` and
  `lib/src/config/Config.cpp` (client validation), `protocol.md`.
- Lane E (rate limiting): 20.  Do after task 5.
- Lane F (fuzzer): 10, 29.  Single file `node/tests/dqvn-fuzzer.cpp`; task 10 was prepared in parallel and
  merged after tasks 1-4; task 29 can run any time after the referenced tasks are settled.
- Lane G (refactor/design only): 27 (may fold into 5), 28.
- Lane H (crypto agility): 33, 34.  Files: `lib/src/EstablishedMessageHandler.cpp`,
  `lib/include/EstablishedMessageHandler.h`, `lib/src/OutboundConnectionManager.cpp`,
  `node/src/PeerConnection.cpp`, `lib/src/Message.cpp`, the two config identity generators, and
  `lib/src/crypto/`.  The two items touch the same lines and should run together.

## Notes for implementers

- Start each item with a failing test on the current tree.  For the two critical items, that test may
  observe the node process exiting; capture the exit and the log line in the plan before fixing.
- `~2000` lines per test file is the limit.  `lib/tests/test_dqvn.cpp` is already 1798 and
  `node/tests/test_node_tcp.cpp` is 1946; create new files rather than growing them.
- Randomize ports and temp paths in every integration test (`mkstemps`, the test support library in
  `lib/tests/support/`), per the project test rules.  Two users must be able to run the suite at once.
- Do not use `#ifdef` outside `Platform.cpp` and test code; none of these fixes should need platform
  code.
- Keep `ProtocolErrors.h`, `ProtocolErrors.cpp`, and the `protocol.md` table in sync for every code
  change.
- Any new error code needs a client-side path that displays or logs an unknown code sensibly; check
  `client/src/dqvn-client.cpp` before adding one.
- Avoid introducing em/en dashes, trailing whitespace, or CRLF.  The CI checks reject them.
- `qsoSubmission_v1`/`qsl_v1` payload semantic checks remain future work and are not part of this list; do not
  expand them while touching `Message.cpp` unless the item explicitly says so.
- macOS/Windows behavior for any change that touches platform or event-loop code (task 14, task 20) is
  verified only through GitHub Actions; say so in the plan rather than claiming local verification.
