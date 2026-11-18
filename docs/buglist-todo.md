
## MEDIUM

**38. `ComponentState::connection_by_id()` hands out raw pointers into a `std::vector` that mutation invalidates.**
Reported as MEDIUM/LOW by ~2 reviewers. `lib/src/ComponentState.cpp:66-76` returns `&conn` from `connections_`;
`add_connection()` (`:51-64`) calls `purge_closed_connections()` first (which `erase`s elements) and then
`push_back`, so both paths invalidate previously returned pointers. Callers in node/ hold such a pointer across
other calls today (`NodeNodeConnectionManager.cpp:463-486` then calls `close_duplicate_node_connections`, whose
closers call `remove_connection()`; also `PeerConnection.cpp:573`, `NodeState.cpp:109-117`). It happens not to be
dereferenced after the erasing call, so this is a latent use-after-free rather than an observed one.
`remove_connection()` (`:118-124`) computes `idx = conn - connections_.data()`, correct only for a contiguous
vector -- exactly the container whose reallocation invalidates the pointers. Fix: return an id/index and document
the invalidation.

---

**39. `RSA` key size validated on generation but not on load.**
Reported as MEDIUM by ~2 reviewers. `lib/src/crypto/RsaKeyPair.cpp:140-142` enforces `1024 <= bits <= 4096`, but
`from_public_key` (`:109-135`) and `load_public_key_pem` (`:322-342`) and the private-key loaders accept whatever
`EVP_PKEY_bits()` reports. A peer-supplied public-key PEM used for verify-only could be a 512-bit key
(weak/forgeable) or an extremely large key (disproportionately expensive verify). `kMinRsaBits = 1024` (`:23`) is
itself below current guidance. Fix: apply the bound in all loaders and raise the minimum to 2048.

---

**40. `KeyPair::verify` throws on malformed signatures instead of returning false; base64 errors are misreported.**
Reported as MEDIUM/LOW by ~4 reviewers. `lib/src/crypto/KeyPair.cpp:134-137` throws `std::runtime_error` when
`EVP_DigestVerify` returns < 0; a hostile `signature` field reaches this directly from the wire via
`Message::verify` (`lib/src/Message.cpp:873`). Separately, `Base64::decode` on an invalid signature raises
`std::invalid_argument` (`lib/src/Base64.cpp:159-165`) or `std::runtime_error` (`:137/:154/:164`), not a
`ProtocolException`, so a bad signature surfaces as `ERR_INTERNAL` rather than `ERR_SIGNATURE_MISMATCH`, or escapes
unnumbered. `Message::deserialize`'s `catch (const std::invalid_argument&)` (`:829`) misses the `runtime_error`
variant. Note: one reviewer empirically confirmed on OpenSSL 3.0.22 that `EVP_DigestVerify` returns 0 (not -1) for
zero-length and wrong-length Ed25519 and RSA signatures, so the crypto decision itself is safe -- this is an
error-taxonomy/robustness issue. Also `ProtocolException` derives from `std::invalid_argument`, so `catch (const
ProtocolException&)` does not cover the bare throws. Fix: return false for signature mismatch and normalize the
base64 error type.

---

**41. `Config::validate()` does not cover several fields its getters read; getters throw `json::type_error`.**
Reported as MEDIUM by ~2 reviewers. `lib/src/config/Config.cpp:379-382` (`callsign`), `:649-654`
(`node_comment_raw`), `:677-684` (`node_id`), `:692-699` (`node_key_pair`), `:708-714` (`client_assume_port`),
`:876-898` (`client_id`/`client_key_pair`) read values that `validate()` never type-checks. A hand-edited
`"nodeId": 123` or `"callsign": true` loads successfully and the first getter call throws
`nlohmann::json::type_error.302`, which is `std::exception`-derived but not the `std::runtime_error` the header
contracts promise (`Config.h:99-101`). Also `lib/include/Config.h:285-286` declares
`client_connect_timeout()`/`set_client_connect_timeout()` that are never defined anywhere -- an undefined-reference
link error for any caller (dead API; `validate()` has no corresponding check).

---

**42. `TcpServer` accept loop: no "listener closed" guard and a spinning error re-arm.**
Reported as HIGH/MEDIUM by ~3 reviewers. `node/src/TcpServer.cpp:249-357`: the only way the loop terminates is
`operation_aborted`; there is no `closed_` flag, and `close_all()` (`:207`) closes the acceptor without disarming
the loop. If an accept completion is already queued when the SIGTERM handler runs `close_all()`, the queued handler
runs with `ec == success`, builds a `PeerConnection`, and re-arms `async_accept` on the now-closed acceptor; every
subsequent completion is `bad_descriptor`, which is not `operation_aborted`, so the error branch logs and re-arms
in a tight loop -- bounded only by the 200 ms `io.run_for()` grace in the signal handler. Secondary: the connection
accepted in that window is pushed onto `connections_` after `close_all()` cleared it (`:214`), so it never gets a
goodbye and its socket is never closed. Separately (`:257-263`), a non-abort accept error re-arms immediately; with
fd exhaustion (`EMFILE`/`ENFILE`) and a non-empty backlog the level-triggered reactor reports readable again every
time, producing repeated failures, one warn log per iteration, no backoff, 100% CPU until fds free. Nothing guards
on `acceptor_.is_open()` either. Fix: add a `closed_` flag checked before the re-arm and before constructing a
`PeerConnection`, and classify errors so only `try_again`/`would_block`/`too_many_opens`/`system_error` are treated
as transient.

---

**43. `PeerConnection`: phantom tracked slots, closing-state pinning, and a `shared_ptr` cycle.**
Reported as MEDIUM/LOW by ~4 reviewers. (a) `~PeerConnection` (`:65-77`) closes the socket and clears the write
queue but never calls `node_.remove_connection(conn_id_)`; if the object is destroyed without `close()` having run,
its NodeState slot stays non-closed forever and is counted as established, leaking node/client capacity. (b) A
connection in `closing` has no liveness timer: `:1193-1241` sets `closing` and queues the goodbye, and the only
path to `close()` is the goodbye's write callback (`:1226-1233`); no timer is armed, `on_keepalive_timer` returns
without re-arming once the state leaves `established`, and the hello timer's handler is a no-op outside
`hello_wait`. If the queued goodbye cannot complete (a peer that stops reading), the connection, its socket and its
WriteQueue are pinned in `closing` forever and the tracked entry is never marked closed, so the
`max_nodes`/`max_clients` gate (which counts only `established`) does not bound them either. (c) The queued-goodbye
callback holds `shared_ptr<PeerConnection>` while the PeerConnection owns the WriteQueue, forming a strong
reference cycle (PeerConnection -> `writes_` -> `WriteQueue::frames_` -> `std::function` ->
`shared_ptr<PeerConnection>`); teardown is deferred until the frame is written or the queue is cleared. The comment
at `:66-73` describes a destructor situation that cannot occur. (d) The over-capacity node path (`:346-350`)
returns before `record_peer_identity()`, so a rejected node is left in the tracking table typed `client`
(`TcpServer.cpp:306`) until `close()` erases it -- the table briefly misreports a node as a client and
`reject_over_capacity`'s own log counts via the same wrong type. (e) `has_capacity` (`:842-848`) is a
check-then-act with no reservation and no strand anywhere in TcpServer/PeerConnection -- safe only while the node
runs a single io thread.

---

**45. `KeepaliveController`: idle baseline never initialised; `idlePingInterval == 0` not honoured; pong matching is dead code.**
Reported as MEDIUM/LOW by ~4 reviewers. `lib/src/KeepaliveController.cpp:60`: `last_activity_at_` starts at 0 and
`notify_received()` is only called for messages dispatched through `dispatch_established` -- never at handshake
completion -- so at the first ~10 s tick `now - 0` exceeds any threshold and a ping goes out immediately after
establishment, contradicting the documented behaviour (`OutboundConnectionManager.h:158-162`). The resulting
unsolicited ping starts the pong timeout, so a slow peer can be dropped though it was never idle. Also the
`threshold = min(...)` computation still pings after `idle_timeout_` when `idle_interval_ == 0`, contradicting "0 =
never initiate pings" (`KeepaliveController.h:58`); with both 0 the threshold is INT32_MAX so a half-open
connection is never detected. `on_pong_received()` returns true for any id when `!awaiting_pong_`, and
`notify_received()` clears `awaiting_pong_` on any valid message, so the pong-id mismatch branch can never fire and
a peer that keeps sending suppresses `is_pong_expired()` indefinitely. Also `PeerConnection.cpp:1276-1289` gates
`relay_message` on `ConnectionState::pong_wait`, a state never set anywhere -- the tracked/dumped connection state
reports `established` while the connection is pong-expired and about to close. Fix: seed `last_activity_at_` at
establishment, honour `idlePingInterval == 0`, and either drive `pong_wait` or drop it from the guard.

---

**46. `WriteQueue::on_written()` error path notifies later frames before the failed one.**
Reported as MEDIUM/LOW by ~3 reviewers. `lib/src/WriteQueue.cpp:134-153`: on error the remaining frames are drained
and their callbacks invoked at `:143-146`, then `frame.on_write(ec, n)` runs at `:149-150` -- reverse queue order
relative to the successful path. A re-entrant `send()` from one of those callbacks can start a new write before the
failed frame's owner is told (`start_next()` at `:152` then no-ops because `writing_` is already true). Accounting
stays consistent, so this is a contract/ordering wart rather than corruption. Fix: invoke the failed frame's
callback before draining the tail, or document the ordering.

---

**47. `PeerCache` reverse-index consistency.**
Reported as MEDIUM/LOW by ~3 reviewers. (a) `set_peer_id()` (`:533-546`): `auto& id_map = id_to_peer_[network];`
runs before any branch is chosen, so a no-op call leaves an empty map permanently; in the `!peer_info.id.empty() &&
id.empty()` branch, `id_to_peer_.erase(network)` (`:540`) destroys the object `id_map` refers to, leaving `id_map`
dangling (harmless only because the branch does not touch it afterwards). (b) `load()` (`:288-340`): if two
address-keyed entries carry the same `id`, `network_id_map[id] = key` (`:313`) keeps only the last while both
remain in `peers_`, so `identity_info()`/`identities()` report one arbitrarily; branch 3 of `set_peer_id`
(`:542-546`) erases the old id from the index without checking that the mapping belongs to *this* peer. (c)
`remove_identity()` clears only `identities_`, not the `id_to_peer_` index. (d) `irc_peer_from_nick()` accepts port
0. Fix: index by `(id, Peer)`, skip duplicate-id entries with a warning, and clear both indexes.

---

**48. `Base64` passes `size_t` lengths to libcrypto `int` parameters with no bound check.**
Reported as MEDIUM/LOW by ~3 reviewers. `lib/src/Base64.cpp:43` (`BIO_write`), `:138` (`BIO_new_mem_buf`), `:152`
(`BIO_read`). A buffer above `INT_MAX` is truncated by the implicit conversion: for `BIO_write` the encoder
silently writes only part of the input (corrupt output, no error); a negative converted length for
`BIO_new_mem_buf` is interpreted as "NUL-terminated", reading past the end. `crypto/KeyPair.cpp:35-37` and
`crypto/Sha256.cpp:42-44` already guard this exact pattern (commits `4f6a923`, `affae69`); `AesGcm` guards against
`INT_MAX` too. Not reachable from the network (1 MiB frame cap) but `Base64::decode` is public API. Also
`:43-45/:105-106/:128-130`: encode checks only `r < 0`, not `r == data.size()`, so a partial write is undetected;
decode maps `-`/`_` and `+`/`/` interchangeably and accepts non-canonical trailing bits (`"QQ=="` and `"QR=="` both
decode to `0x41`), so wire fields are malleable without changing their decoded value. Fix: add the `INT_MAX` guard
and check the full write length.

---

**49. `Util::read_file` tests the wrong stream; `Config` read path same.**
Reported as MEDIUM/LOW by ~2 reviewers. `lib/src/Util.cpp:69-73` and `lib/src/config/Config.cpp:171-175`: `contents
<< in.rdbuf(); if (in.bad())` -- the streambuf insertion sets `failbit` on the *destination* `ostringstream`, not
on `in`, so a read failure after some bytes returns a silently truncated string. A truncated config is then
reported as a parse error instead of a read error. Fix: check `in` and the destination's state, or read with an
explicit loop.

---

**52. `dqvn-node.cpp` destruction-order inversion and leaked-context hazards.**
Reported as MEDIUM/LOW by ~2 reviewers. `irc_clients` is declared at `:505` and `peer_cache` at `:562`; C++
destroys in reverse order, so `~PeerCache` runs **before** `~IrcClient`, while the callbacks installed at
`:132-141` captured `&cache` -- any callback the IrcClient destructor (or a late async completion) makes after that
dereferences a destroyed `PeerCache`. Latent today. Related: `relay_handler` (`:745-746`) captures `&server` and
`&outbound_mgr` by reference and is copied into every `PeerConnection` and OCM `relay_callback_`; those are kept
alive by handlers in the deliberately leaked io_context (`:502`), so the `std::function` outlives the objects it
references -- not a live UAF only because nothing runs that io_context after the try block. Also `TcpServer server`
(`:682`) and `NodeNodeConnectionManager outbound_mgr` (`:725`) are stack objects destroyed while the leaked context
still holds their handlers, and `~NodeNodeConnectionManager::stop()` issues goodbyes into an already-stopped
context. Anything that later restarts or un-leaks that context will hit use-after-free. Fix: declare `irc_clients`
after the caches (or stop/destroy the IRC clients first).

---

**53. SIGINT/SIGTERM wait is armed once and never re-armed.**
Reported as MEDIUM/LOW by ~2 reviewers. `dqvn-node.cpp:511-514`: `signals.async_wait([...](const error_code& ec,
int signum) { if (ec) return; ... })` -- if the wait ever completes with `ec` set, the node neither shuts down nor
re-arms. Because a live `signal_set` keeps SIGINT/SIGTERM captured by Asio, later SIGTERMs are swallowed rather
than reaching the default disposition, so a supervisor would have to SIGKILL. Nothing currently cancels the wait,
so this is defensive-only. Fix: re-arm (or `io.stop()`) on the error path. Also noted: the signal handler runs
`close_all()` (`:525`) before `io.stop()` (`:545`), leaving a 200 ms window in which the accept handler can re-arm
against a closed acceptor (see #42).

---

**54. `NodeState` has no synchronization and hands out raw pointers.**
Reported as MEDIUM/LOW by ~2 reviewers. `connections_`, `closers_`, `glob_to_clients_`, `client_to_globs_`,
`client_runtime_states_` are all mutated from connection handlers with no mutex. Safe only because the daemon runs
a single `io.run()` and the only other thread-touching service (the Asio resolver) never touches NodeState -- an
assumption the code neither enforces nor documents. Adding a second `io.run()` thread, or moving the diagnostic
dump off io, turns every container into a data race. `NodeState::client_runtime_state()` (`NodeState.cpp:246-253`)
returns a raw pointer into `client_runtime_states_`, invalidated by any add/remove for the same id.

---

**58. `PosixPlatform`: unchecked `dup2`/`close`, list leaks on the throw path, and `umask(0)`.**
Reported as LOW/MEDIUM by ~3 reviewers. `lib/src/PosixPlatform.cpp:237-241`: the three `dup2()` calls and the
`close()` calls are unchecked, contrary to the project's convention; a failed `dup2` leaves the daemon with
closed/reused standard streams. The `/dev/null` open failure path at `:233-236` throws *after* the fd-closing loop
at `:227-228` already closed fds 0-2, so the diagnostic goes to a closed stream. `:101-127` (`interface_addresses`)
and `:160-178`: `freeifaddrs(list)`/`freeaddrinfo(list)` are reached only on the normal path, so a `std::bad_alloc`
from `addresses.push_back` leaks the OS-allocated list; same shape in `WindowsPlatform.cpp:120-171`. `:217`:
`umask(0)` is never restored and no daemon write path passes a mode (see #10).

---

## LOW

**60. `ClientCache::client_info_ref()` violates its own contract (currently dead code).**
`lib/src/ClientCache.cpp:278-285` returns `clients_[network][id]` -- `operator[]` on both maps *inserts* an empty
`ClientInfo` for an unknown id, contradicting the comment. Private and unused today, but a lookup would create a
bogus empty-id entry that `save()` serializes and `add()` refuses to correct.

---

**61. `ProtocolErrors::protocol_error_message()` returns an empty string for an unknown code.**
`lib/src/ProtocolErrors.cpp:73-76`: `what()` becomes `"[7] : detail"` -- no canonical text, so a wire error cannot
be reconstructed from the local code alone. The map currently covers all `ERR_*` in the header.

---

**62. Missing `.PHONY` declarations.**
Reported by ~2 reviewers. `makefiles/rules.mk:7,8,14,130,151,168` (`all`, `default`, `prep`, `libs`, `exes`,
`objs`; `default` also defined at `makefiles/start.mk:8`) and `node/Makefile:11,13`, `node/src/Makefile:42,46`,
`Makefile:14,16` (`run`, `stop`, `run-node`, `stop-node`) omit `.PHONY`. A file or directory with one of these
names makes the target a no-op; `objs`/`libs`/`run` are plausible directory names. Verified with a synthetic
makefile: a file named `all` makes make report `'all' is up to date` and skip the entire build.

---

**63. `OUTDIR` is a prerequisite with no rule; `depend`/`objs`/`libs`/`exes` fail on a fresh tree.**
Reported by ~2 reviewers. `makefiles/rules.mk:214`: `depend: $(OUTDIR) ...` names `$(OUTDIR)` but no rule creates
it (only the `outdirs` step mkdirs it, reached only from `all`/`prep`). Verified: `make depend` on a tree without
the directory prints `No rule to make target 'out/<build>-<os>'`. There is no order-only prerequisite to fix it for
`-j` either. Also `:216-224`: `depend` appends `g++ -M` output and ignores its exit status, so a failed
preprocessing run silently omits that unit's header list from `out/.../depend` -- later edits to those headers no
longer force a recompile.

---

**64. "BUILD not set" guard exists only in `outdirs`.**
`makefiles/rules.mk:36-40`. `test`/`objs`/`depend`/`libs`/`exes` do not depend on it, so `make BUILD= libs` uses
`OUTDIR=out/-linux` and fails later with a confusing compiler/linker error. Also `makefiles/os.sh` yields "unknown"
for an unrecognized `uname -s`, after which `start.mk:17` includes a nonexistent `makefiles/unknown.mk`, producing
a confusing include error.

---

**66. `makefiles/lib/*.mk` run `pkgconf` with no error check.**
`nl_json.mk:8-9`, `crypto.mk:9-10`, `argon2.mk:8-9`, `cppunit.mk:8-9`: a missing `pkgconf`/package silently yields
empty flags and a much later link error. Related: the Linux CI install step
(`.github/workflows/buildAction.yml:37`) does not install `pkgconf`/`pkg-config` although the build shells out to
it (the macOS step at `:41` and the dev Dockerfile do).

---

**67. Shell script defects.**
Reported by ~2 reviewers. (a) `decode.sh:1` is `#/bin/sh` (missing `!`) -- not a valid shebang, `execve` fails with
ENOEXEC; shellcheck SC1113. `$INPUT` is unquoted at `:6`/`:9` (SC2086) so whitespace/glob characters are mangled;
backticks (SC2006); `INPUT=$(cat /dev/stdin)` strips trailing newlines. (b) `docker-shell.sh:3,5`: `docker ps |
grep dqvn-claude-agent` matches by substring and can yield several ids or none; `$CONTAINER` is unquoted (SC2086);
with no match the command becomes `docker exec -it -u root /bin/bash`; no `set -e` or `docker ps` failure check.
(c) `docker-claude-agent.sh:7,19,20` contains hardcoded live API credentials (OpenRouter `sk-or-v1-ea4f...`,
DeepSeek `sk-f601...`). The file is untracked and excluded by the *parent* `/home/claude/.gitignore`, so it is not
in git history, but the repo's own `.gitignore` does not cover it -- moving or copying it into the tree would
commit the secrets.

---

**68. CI workflows do not gate pull requests.**
`.github/workflows/check_whitespace.yml:4` and `check_crlf.yml:4` use `on: push` only, unlike `buildAction.yml`
(`push` + `pull_request`), so the whitespace/CRLF checks do not run on PRs.

---

**69. Test suite: non-hermetic, tautological, and timing-dependent assertions.**
Reported by ~2 reviewers. (a) `client/tests/test_client.cpp` `SubmissionSuite` (`:641`,`:695`,`:756`) and
`ConfigSubmissionSuite` (`:981+`) run the client with the developer's *real* config home (no `XDG_CONFIG_HOME`
isolation) and assert against the shipped default network's bucket geometry/salt (`check_submission_shape`
hard-codes 3 variants; the golden `matchHash`/`keypart`/`signature` at `:774-782` are tied to the default 2026
salt). Any local config with a different active network/salt/buckets makes them fail spuriously, and the first run
creates `~/.config/dqvn/config.jsonc` as a side effect. Only `IdentitySuite`/`DiscoverySuite` isolate the home. (b)
`client/tests/test_client.cpp:79-179`: `run_command()` calls `::fork()` at `:93` while a `std::thread` started at
`:1290` is live; if that thread held a libc lock at fork the child can deadlock. `::waitpid(pid, &status, 0)` at
`:174` ignores its return value, so an EINTR leaves `status` unread and `result.exit_code` at -1. (c)
`node/tests/test_node_discovery.cpp:82-84`: the first assert's timeout was doubled to 6000 ms because the test
"fails intermittently in CI on linux-arm64"; the delay comes from startup public-IP/ipify + DNS work not bounded by
the test. The second assert is `wait_for_output("irc peer client", 8000) || wait_for_output("irc peer discovery
disabled", 8000)` -- mutually exclusive outcomes -- so it is satisfied whichever path runs and cannot detect a
regression in either. (d) `test_node_discovery.cpp:64`/`:213`, `test_node_client_cache.cpp:103`: assertions on the
*absence* of output within a short window pass for the wrong reason on a slow host. (e)
`node/tests/test_node_common.cpp:480-497` (`pick_test_port`): seeded with `std::srand(std::time(nullptr))` and
`rand() % kTotal` with no availability check; two test processes started in the same second select the same port.
`pick_free_port()` uses the kernel correctly, so the helpers are inconsistent. (f) Fixed sleeps as synchronization:
`node/tests/test_node_peer.cpp:87,110,132,155,204,268,367,393,483`, `test_node_tcp.cpp:798`,
`test_node_capacity.cpp:505`, `test_node_common.cpp:716`, and the `test_connection_manager_*.cpp` "give the server
thread a moment to start" -- classic CI flakiness sources. (g) Tautologies: `lib/tests/test_peer_cache.cpp:726`
(`peer.address.is_v4() || peer.address.is_v6()` cannot fail); `:1303` (the `!fs::exists(path)` disjunct makes a
wrongly removed cache file pass); `lib/tests/test_suite_main.cpp:56` (`CPPUNIT_ASSERT(true)`);
`client/tests/test_client.cpp:886` (`r.exit_code != 0` accepts any non-zero, cannot distinguish the intended
failure from a crash). (h) `lib/tests/Makefile:14` + `adif-strptime-probe.cpp:19`: registered as a TESTEXE so `make
test` runs it, but it asserts nothing and always exits 0 -- so `make test` cannot fail on the macOS `strptime` case
it documents. (i) `node/tests/test_node_common.cpp:28`/`client/tests/test_client.cpp:90`: when the first `pipe()`
succeeds and the second fails, the first pair of descriptors is leaked. (j) Network-dependent either-outcome tests:
`test_peer_cache.cpp:710`, `test_platform_public_ip.cpp:730-746`. Coverage gap noted:
`test_config.cpp`/`test_peer_cache.cpp` call `save_subscribe`/`save_identity` only once on a fresh file and would
not have caught the #11 comment-overwrite bug.
