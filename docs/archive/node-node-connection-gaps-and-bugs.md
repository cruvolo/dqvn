# Node-to-node connection: review of pending changes

Review of the staged node-to-node connection work (git working tree, `main`).  Git was left
untouched.  Build: `make clean && make -j8` passes (compiled with `-Wall -Wextra -Wpedantic
-Werror`).  Tests: lib 339 OK, client 28 OK, node 84 run / **2 failures**.

Files under review:

- `lib/include/Message.h`, `lib/src/Message.cpp`
- `node/src/Makefile`, `node/src/dqvn-node.cpp`
- `node/src/NodeNodeConnectionManager.{h,cpp}` (new)
- `node/src/NodeState.{h,cpp}`
- `node/src/PeerConnection.{h,cpp}`
- `node/src/TcpServer.{h,cpp}`

Context references: `protocol.md` (header semantics, relay/broadcast rules), `m4-gaps-updated.md`
(Gap 6, node outbound connections).

---

## 1. Test failures (reproduced) *DONE*

`LoggingSuite::testQuietSuppressesInfo` and `LoggingSuite::testQuietWinsWhenBothGiven` both fail:

```
test_node.cpp:903: Assertion  Expression: proc.err().empty()
test_node.cpp:915: Assertion  Expression: proc.err().empty()
```

Reproduced by hand:

```
$ dqvn-node --foreground --logstderr --quiet --no-discovery --listenPort 16239
2026-10-03 15:01:38 [error] No valid connection peer candidates.
```

Cause: `NodeNodeConnectionManager::start()` calls `select_and_connect()` (`NodeNodeConnectionManager.cpp:100`),
which unconditionally calls `PeerSelection::select()`.  That function logs at **error** level when every
cached peer has exhausted `maxRetries` (`lib/src/OutboundConnectionManager.cpp:76-78`).  This is the normal
steady state once peers have been tried.

Environment dependence: on a fresh HOME the peer cache is empty and the manager returns early
(`NodeNodeConnectionManager.cpp:129-134`), so no error is emitted -- this is why the failure needs a
populated peer cache (here `~/.config/dqvn` has 13 cached peers).  Separately, the quiet tests are now
inherently fragile: the node performs live outbound connection attempts at startup, so "no console output
at all" can no longer hold.

---

## 2. Critical bugs

### BUG 1: Accept loop goes permanently deaf after one capacity rejection *DONE*

`TcpServer.cpp:261-279`.  When at `max_nodes` the accept handler closes the socket and `return`s
**without calling `do_accept()`**.  The acceptor is only re-armed on the success path (`:310`) and the
transient-error path (`:257`).  So the first time the node hits the cap and rejects a connection, it stops
accepting *all* future connections forever, even after capacity frees up.

Also, this check runs immediately after `async_accept`, before any hello, so it cannot know whether the
peer is a node or a client: **it rejects clients too**.  A node at capacity becomes unreachable by clients.

### BUG 2: Duplicate-node-id resolution is entirely non-functional *DONE*

`Connection::peer_info` is never assigned anywhere in the tree (grep: only reads at `NodeState.cpp:52,54`,
`NodeNodeConnectionManager.cpp:144,333`, plus tests).  Inbound node connections only get `type` set
(`PeerConnection.cpp:347` sets client; nothing sets a node's `peer_info`).  Consequences:

- `NodeState::check_duplicate_node_id` (`NodeState.cpp:39-66`) can never match -- the
  `!connections_[i].peer_info` guard always fires.
- The manager's inbound scan (`NodeNodeConnectionManager.cpp:325-356`) likewise never matches.
- `connected_ids` (`:138-151`) never contains inbound node ids, so the manager will dial a peer it
  already has an inbound connection to.
- Even if a duplicate *were* found, teardown is not wired: both paths only set `state = closed`, and
  `PeerConnection` never polls that state (nothing syncs `node_.connections()` back into the connection),
  so the socket stays open indefinitely.  The helper added for exactly this,
  `TcpServer::close_connection_at_idx` (`TcpServer.cpp:220-236`), **is never called** (dead code); the
  comment at `NodeNodeConnectionManager.cpp:352-354` even says "TODO: add a TcpServer.close_connection()"
  while the method sits unused.

### BUG 3: Capacity is double-counted, and the two caps disagree *DONE*

`OutboundConnectionManager::set_current_state` pushes a `Connection` (type=node, state=established) into
the shared `node_.connections()` for every outbound success
(`lib/src/OutboundConnectionManager.cpp:1376-1404`).  So `select_and_connect`'s `inbound_established`
(`NodeNodeConnectionManager.cpp:106-112`) already includes outbound connections, and then adds
`outbound_.size()` on lines 115-116: outbound is counted twice, `available` is too small, and the node
under-connects.  Meanwhile `TcpServer`'s count (`:263-269`) uses the same set but a separate comparison,
so the enforced limit is not the "inbound + outbound" total the header documents.

Resolved: the two caps were reconciled first -- the accept-time `TcpServer` count is gone, and both the
hello-time gate (`PeerConnection::has_capacity`) and the dialer now read the one shared
`NodeState::count_established(ConnectionType::node)`.  The dialer's separate `inbound_established`
loop and its `+ outbound_.size()` term were then removed, so outbound is no longer counted twice.  A
debug line now reports the accounting every selection pass; `CapacitySuite::
testOutboundConnectionsCountTowardMaxNodesOnce` dials two fake peers against `maxNodes=3` and asserts
the pass reads `2/3 ... 1 available` (with the bug it reads 4/3 and logs "at capacity").

Note: in-flight outbound dials still are not counted, so a selection pass firing while a previous
pass's dials are unresolved can exceed `maxNodes` by up to that batch.  The selection timer (300s
default) is far longer than the dial timeouts, so this is not reachable in practice; revisit with
GAP 4, which gives outbound handles a lifecycle.

---

## 3. High-priority gaps

### GAP 4: No lifecycle for outbound handles *DONE*

OCM invokes its `ConnectHandler` exactly once (on success or exhaustion) and never notifies the manager
when the connection later drops.  Handles are only removed on `stop()` or duplicate detection, so
`outbound_` only grows.  Two effects:

- Dead connections permanently consume capacity; the node never refills freed slots.
- `send_to_all` (`NodeNodeConnectionManager.cpp:404-418`) calls `h.ocm->send_message(msg)`, but OCM resets
  `socket_` after a goodbye/timeout (`OutboundConnectionManager.cpp:698-705`, `163-207`); `send_message`
  dereferences `*socket_` with no null check (`:838`, `:855`) -> null deref / UB on the next relay.

Resolved in `lib/src/OutboundConnectionManager.cpp` and the node manager:

- OCM gained a `DisconnectHandler`, invoked exactly once when an established connection ends for any
  reason (peer close/EOF, received `goodbye_v1`, keepalive pong timeout, or an error the manager itself
  acts on).  It is deliberately not invoked when the owner ended the connection via `stop()` /
  `close_with_goodbye()`, since the owner already knows.
- The node manager sets that handler per outbound connection (through a `weak_ptr`, so the callback does
  not form an ownership cycle).  `on_outbound_disconnected()` drops the handle, marks the tracked slot
  `closed` (which frees the capacity `count_established()` counts), and calls `select_and_connect()` so
  the freed slot is refilled rather than waiting for the next 300s pass.
- `send_message()` now refuses to touch a null/closed socket (logging and reporting
  `not_connected` through the write callback), so a relay to a connection that has already gone is
  dropped instead of dereferencing null.
- Fixed a second, independent UB in the same function: the async write referred to a local
  `std::string wire` that was destroyed when `send_message()` returned.  The frame now lives in a
  `shared_ptr<std::string>` captured by the completion handler (the `PeerConnection.cpp` copies have the
  same shape and are still to fix -- see GAP 6).

Tests: `OutboundConnectionManagerSuite::testDisconnectHandlerOnPeerClose` (peer drops -> handler fires
once) and `testSendMessageAfterDisconnectIsSafe` (send after a `goodbye_v1` reports `not_connected`
rather than dereferencing the null socket; crashes without the guard).
`CapacitySuite::testOutboundDisconnectReleasesCapacityAndRefills` runs a node with `maxNodes=1` and the
default selection interval, drops the established outbound connection, and asserts the node logs the
end and dials the peer again -- proving the slot was freed and reused.

Still open: the in-flight-dial accounting note under BUG 3 above is unaffected by this change.

### GAP 5: Relay is wired only for `subscribeReq_v1`, on inbound sockets only *DONE*

- `qsoSubmission_v1` / `qsl_v1` -- the actual "broadcast to all nodes" messages per `protocol.md` (`:396`, `:428`) --
  are not relayed at all, and fall into the `ERR_UNKNOWN_MSG_TYPE` branch (`PeerConnection.cpp:526-533`).
- Messages arriving on an **outbound** OCM socket are not relayed:
  `OutboundConnectionManager::dispatch_established` (`:576-714`) has no relay hook.  A flood started on
  one link does not propagate through outbound links, which is most of the mesh.
- `TcpServer::relay_to_all` (`:206-218`) relays to *every* connection whose `remote_id_` is not excluded.
  Client connections have an empty `remote_id_`, so they receive everything (the `origin().empty()` guard
  at `:211` is meaningless -- `origin_` is always set).  No node/client filtering.
- `PeerConnection::handle_subscribe_req` keys everything by `remote_id_` (the peer on the wire), not
  `msg.header().src`.  A *relayed* subscribeReq from a node peer registers that **node's id** in the client
  subscription index and replies `subscribeResp_v1` to it.  If subscribeReq relay is intended,
  subscriptions must be keyed by `src`.
- `Message::prepare_for_relay` (`Message.cpp:941-958`) decrements `ttl` and appends `seenBy` but does
  **not** pop `sourceRoute`, which `protocol.md:138` requires per hop.

### GAP 6: Overlapping async writes on one socket *DONE*

`relay_to_all` can issue an `async_write` on a connection while a keepalive ping or handshake write is in
flight; Boost.Asio forbids overlapping `async_write` on the same socket (interleaved/corrupt frames).
Related pre-existing hazard now newly exercised: `send_message` passes `boost::asio::buffer(wire)` where
`wire` is a local `std::string` (same in `PeerConnection.cpp:1015,1054`), so the async write references a
destroyed buffer.

### Note: loop prevention is correct

The relay relies on `seenBy` excluding the origin, and `Message`'s constructor does push the origin id
(`Message.cpp:759`), so there is no echo back to the sender.  That part works.

---

## 4. Medium / low

- Capacity rejection closes the socket with no `nodeHello_v1`, `error_v1`, or `goodbye_v1`; the peer just
  sees an abrupt close.  There is no suitable `ProtocolErrors.h` entry for "at capacity".
- The manager's per-peer selection (`NodeNodeConnectionManager.cpp:192-267`) duplicates OCM's internal
  selection: `start()` takes no target peer, and `try_next()` re-selects from the whole cache
  (`OutboundConnectionManager.cpp:220-224`).  Since the completion handler returns only `remote_id`,
  `OutboundHandle.peer` and the "established outbound connection to ..." log can name a peer other than the
  one actually connected.
- Dead code added: `Message::header_mutable()` (`lib/include/Message.h:349`),
  `NodeNodeConnectionManager::size()`, `TcpServer::close_connection_at_idx()`.
- `NodeState::check_duplicate_node_id` is called unconditionally on establish, including `clientHello`
  connections (`PeerConnection.cpp:406`).
- Stale comment `dqvn-node.cpp:441-444`: "nothing consumes it yet (outbound connections arrive in a later
  milestone)".
- No tests were added for the new manager or relay (`node/tests/` is untouched by the diff).

---

## 5. Things that look right

- `prepare_for_relay` mutation is signature-safe: the signature input excludes `ttl`/`seenBy`
  (`Message.cpp:789-796`, `:866-871`).
- Origin is added to `seenBy`, so no echo loop.
- OCM parameter order matches the `start()` signature.
- `TcpServer` is a `friend` of `PeerConnection`, so the private `remote_id_` / `conn_idx_` access compiles.

---

## 6. Suggested work order

1. `TcpServer` accept loop: call `do_accept()` on the capacity path (BUG 1); decide whether the cap should
   apply to node connections only, after the hello identifies the peer type.
2. Populate `Connection::peer_info` for inbound node connections -- this unblocks all of BUG 2 -- then wire
   `close_connection_at_idx` (or an equivalent) so a detected duplicate is actually torn down.
3. Fix the capacity accounting (BUG 3) so inbound and outbound share one consistent total.
4. Remove the `Log::error` on the "no valid candidates" steady-state path (fixes the 2 test failures).
5. Give outbound handles a lifecycle: detect disconnect, drop the handle, and guard `send_to_all` against
   dead sockets (GAP 4).
6. Decide the relay scope and implement it consistently: which message types, both connection directions,
   node vs client filtering, `sourceRoute` popping, and `src`-keyed subscriptions (GAP 5).
