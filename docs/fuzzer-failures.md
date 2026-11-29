# Fuzzer failures

Run of the extended `node/tests/dqvn-fuzzer.cpp` (task 10) against the current tree.  This run
demonstrates the behavior the new categories assert; the fuzzer was run with `--keep-going` so that
several findings could be recorded in one run.

- Date: 2026-11-28
- Tree: commit `51be16c` plus the working-tree changes (extended fuzzer, docs)
- Build: `make clean && make -j16` (debug, `-O0 -g`); `make test` passes (lib 671, client 42, node 158)
- Node: `dqvn-node --foreground --logstderr --debug --no-discovery --listenPort 17230` with a private
  `DQVN_CONFIG_HOME` (empty peer/client cache and message history), `peerDiscoveryInterval` 86400
- Fuzzer: `./node/tests/out/debug-linux/dqvn-fuzzer --seed 20261128 --keep-going 300 127.0.0.1:17230`
- Seed: **20261128**
- Result: 731 tests, 62 failing iterations, node survived the whole run (no crash, no exit)

The failures are policy divergences in open items of `docs/buglist-todo.md`; none is a crash.  The two
critical hello crashes (tasks 1 and 2) and the hello replay bug (task 4) are fixed on this tree: the
hello cases with malformed keys and ids are refused, `hello_replay` passes every iteration, and the
node stayed up through the whole run.

Reproduction: the RNG seed drives the category and case choice, so the same seed and duration replays
the same sequence.  A shorter duration stops before the later findings.  Use a fresh node config home
for each run (see `docs/bug-10-plan.md` for the full invocation).

## Findings

Each finding gives the fuzzer's observation, the expected behavior from `protocol.md` and the task
list, and the node log line that explains the observed behavior.  The "first seen" iteration is the
`FAILURE after N tests` value from the run; run the same seed and duration to reach it.

### 1. Empty frames in established state are silently ignored (task 11)

- Category: `established_policy`, case 0 (an LF-only frame and a CRLF-only frame).
- First seen: test 30 (LF; the CRLF variant was not drawn in this run).
- Expected: a framing violation; `error_v1` with an empty `inResponseTo` (code 3, or the proposed 7),
  then `goodbye_v1` and close.
- Observed: no frame at all.  The node's `handle_frame()` returns immediately for an empty line in
  established state and re-arms the read.  The connection stays usable.
- Fuzzer error: `no error_v1; observed (no frames)`.
- Node log: none; the path returns before any log statement.

### 2. An oversized frame is closed without the framing error_v1 and goodbye (task 14)

- Category: `established_policy`, case 5 (1,200,001 bytes ending in LF).
- First seen: test 307 (4 occurrences).
- Expected: a framing violation; `error_v1` with an empty `inResponseTo` (code 3 or 7), goodbye, close.
- Observed: no frame.  `async_read_until` completes with `boost::asio::error::not_found` when the
  streambuf maximum is reached; both read handlers treat it as an ordinary read error and close.
- Fuzzer error: `no error_v1; observed (no frames)`.
- Node log: `bad frame; read error: Element not found` (the not_found text), then `closed`.

### 3. Known-but-unexpected types report ERR_UNKNOWN_MSG_TYPE (task 12)

- Category: `established_policy`, case 4 (`nodeDiscoveryResp_v1`, `subscribeResp_v1`, and a second
  hello in established state).
- First seen: test 140 (`subscribeResp_v1`); also tests 458 (second hello) and 714
  (`nodeDiscoveryResp_v1`).
- Expected: `ERR_UNEXPECTED_MSG_TYPE` (206) with a detail naming the type and the connection kind.
- Observed: `errorNum` 1 (`ERR_UNKNOWN_MSG_TYPE`) from the generic unhandled-type branch.
- Fuzzer error: `errorNum 1 not in the expected set; observed error_v1 errorNum=1`.
- Node log: `unhandled msgType subscribeResp_v1 in established, sending error_v1`, followed by
  `sending error_v1 (err=1 ...)`.

### 4. An invalid error_v1 is answered with an error_v1 (task 7)

- Category: `established_policy`, cases 1 and 2.
- First seen: test 28 (`src` not the peer) and test 117 (corrupted signature); 1 and 5 occurrences
  respectively.
- Case 1: an `error_v1` with a corrupted signature.  Expected no reply; observed `error_v1` 107.
- Case 2: an `error_v1` whose `src` is not the peer on a client link.  Expected no reply; observed
  `error_v1` 109.
- Fuzzer error: `answered with error_v1 errorNum=107` and `... errorNum=109`.
- Node log: `message validation failed: [107] ...`, `sending error_v1 (err=107 ...)`, and
  `message src "..." is not the peer on this connection`, `sending error_v1 (err=109 ...)`.
- The duplicate-history path below already implements the no-reply rule for a repeated error_v1; the
  earlier failure paths do not consult it.

### 5. Malformed nonces are accepted (task 15)

- Category: `established_policy`, cases 9-13.
- First seen: test 33 (not base64); also 62 (1 byte), 74 (whitespace), 99 (15 bytes), 187 (17 bytes).
- Expected: a refusal with code 5, 111, or a new code, and the link stays (task 6 policy).
- Observed: the node processes the ping and answers with a pong for a 1-byte, 15-byte, 17-byte,
  non-base64, and whitespace-padded nonce.  An empty nonce already gets `ERR_NONCE_MISSING` (106), so
  only the empty case passes.
- Fuzzer error: `no error_v1; observed pong_v1`.
- Node log: no validation failure is logged; the connection keeps serving until the fuzzer closes it.

### 6. An empty msgId is accepted (task 16)

- Category: `established_policy`, case 14.
- First seen: test 101 (5 occurrences).
- Expected: an error (5, 113, or a new malformed-msgId code); the link stays.
- Observed: the ping is processed and answered with a pong.
- Fuzzer error: `no error_v1; observed pong_v1`.
- Node log: no validation failure; the connection keeps serving until the fuzzer closes it.

### 7. Non-array seenBy and sourceRoute are not reported as ERR_BAD_FIELD (task 25)

- Category: `established_policy`, cases 6 and 7.
- First seen: test 107 (`sourceRoute`); also 112 (`seenBy`).
- Case 6, `seenBy` as a string: the header parser silently discards it, leaving an empty vector; the
  established validator then reports `ERR_SEENBY_INVALID` (112).  Expected 5, not 112.
- Case 7, `sourceRoute` as an object: it is silently discarded, and the message is processed normally
  (pong).  Expected `ERR_BAD_FIELD` (5).
- Fuzzer error: `errorNum 112 not in the expected set` and `no error_v1; observed pong_v1`.
- Node log: `message validation failed: [112] seenBy is absent or empty` for case 6; no failure for
  case 7.

### 8. A broadcast with a concrete dest is not refused (task 17)

- Category: `established_policy`, case 15 (`qso_v1`, broadcast semantics, `dest` a concrete node id).
- First seen: test 118; also tests 209 and 729.
- Expected: an error per the `dest`-by-semantics rule; the link stays.
- Observed: no error; the node treats it as a broadcast and takes the relay path.  With no other node
  connections, nothing is forwarded.
- Fuzzer error: `no error_v1; observed (no frames)`.
- Node log: `relaying qso_v1 ...`, `not forwarding qso_v1 ...: no ttl remaining`.  The fuzzer's
  one-hop ttl of 1 is enough to enter the relay path and be dropped as exhausted.

### 9. seenBy poisoning consumes the message history (task 8)

- Category: `established_policy`, case 16.
- First seen: test 72 (4 occurrences).
- Sequence: a valid signed ping with `seenBy` rewritten to `[<node id>, <client id>]` (the signature
  still verifies, because `seenBy` is unsigned), then the genuine frame with the original `seenBy`.
- Expected: the poisoned frame is dropped as a routing loop without recording its msgId or nonce; the
  genuine frame is then accepted and answered with a pong; a true duplicate afterwards is refused
  with 110.
- Observed: the poisoned frame is logged as a routing loop and dropped, but it was recorded in the
  history first.  The genuine frame is refused as a duplicate: `ERR_MESSAGEID_INVALID` (110), no pong.
- Fuzzer error: `genuine frame after a loop-dropped copy was not answered with a pong`.
- Node log: `dropping ping_v1 ...: routing loop (seenBy already names this node)`, then
  `duplicate message refused: [110] ... msgId "..." was already seen`.

### 10. A hashProfile year-range difference is accepted (task 26 area)

- Category: `hello_content_mutation`, cases 34-35.
- First seen: test 16 (`last_year`) and test 18 (`first_year`).
- Expected: `ERR_NETWORK_MISMATCH` (200), because changing `first_year`/`last_year` changes which hash
  applies to the years the peer no longer covers.  `protocol.md` requires a mismatch for non-additive
  hashProfiles differences.
- Observed: the hello is accepted and the connection establishes.  The compatibility check only
  compares the overlapping years (and their params), so a profile that covers a strict subset of the
  local years is considered compatible.
- Fuzzer error: `expected error+goodbye+close: hello was accepted and the connection established`.
- Node log: `hello_wait -> established (nodeHello_v1, id=...)`; no network mismatch.
- This one is a semantic judgment: if the design intends year coverage to be additive, the case should
  be reclassified as accepted.  The evidence is recorded so the decision is explicit.

### 11. A forged node hello is answered with an error_v1 and goodbye (task 3)

- Category: `hello_content_mutation`, cases 5 and 42-43.
- First seen: test 125 (the explicit nodeHello case); case 5 failed at test 152.
- Expected (task 3 and `protocol.md` "Connection sequence"): a hello whose payload names a key it is
  not signed by is refused by closing the connection, with no `error_v1` or `goodbye_v1`; the reason
  is logged with `ERR_SIGNATURE_MISMATCH` (107).
- Observed: the clientHello branch closes silently (case 43 passes), but the nodeHello branch sends
  `error_v1` 107 followed by `goodbye_v1` (cases 5 and 42 fail).  The two listener branches disagree.
- Fuzzer error: `expected silent close: answered with error_v1 errorNum=107 | goodbye_v1`.
- Node log: `nodeHello_v1 from ... failed validation: [107] Signature does not match source key`,
  `sending error_v1 (err=107 ...)`, and a goodbye.
- The existing `test_node_peer.cpp::testForgedKeyRejected` asserts the node branch's current 107 plus
  goodbye behavior, so the implementation and the task text need a decision; the fuzzer follows the
  task text.

## Passes worth noting

- `hello_replay`: both hello types and both replay shapes (verbatim and same-nonce/new-msgId) pass.
  The replay is refused with no frame, and the genuine connection still answers a ping.
- `established_policy` case 3 (unexpected pong id): the node closes silently, matching the recommended
  keepalive semantics of task 13.
- `established_policy` case 8 (empty nonce): `ERR_NONCE_MISSING` (106).
- All hello cases with an invalid publicKey or a malformed id are refused, and the node survives.
- All pre-existing categories pass, and `multi_step` passes: no crash, no unexpected close from the
  established sessions.
- No node crash occurred in the run.

## Report

```text
=== Fuzzer Report ===
seed: 20261128
Duration: 300s
Total tests: 731
Failures: 62

  binary_garbage: 34/34  (failures: 0)
  valid_json_not_dqvn: 34/34  (failures: 0)
  oversized_frames: 14/14  (failures: 0)
  almost_valid_hello: 45/45  (failures: 0)
  established_attack: 46/46  (failures: 0)
  json_toxicity: 45/45  (failures: 0)
  protocol_edge: 30/30  (failures: 0)
  connection_abuse: 13/13  (failures: 0)
  multi_frame: 33/33  (failures: 0)
  frame_violations: 33/33  (failures: 0)
  malformed_base64: 33/33  (failures: 0)
  utf8_encoding: 27/27  (failures: 0)
  field_mutation: 56/56  (failures: 0)
  nodehello_type_mutation: 49/49  (failures: 0)
  hello_content_mutation: 67/73  (failures: 6)
  hello_replay: 59/59  (failures: 0)
  established_policy: 13/69  (failures: 56)
  multi_step: 38/38  (failures: 0)
```