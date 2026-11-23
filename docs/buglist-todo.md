## LOW

**69. Test suite: non-hermetic, tautological, and timing-dependent assertions (composite).**
Verified 2026-11-22 against the current tree.  Six of the original sub-items are already fixed and are
recorded here only so they are not re-opened: (a) config-home isolation (every client run now uses a
`TempConfigHome` and `DQVN_CONFIG_HOME`); (b) the ignored `waitpid()` return (the support layer now uses
Boost.Process, whose wait loop handles `EINTR`); (c) the either-outcome discovery assertion and the
doubled timeout (`testDiscoveryAttemptsPeers` now runs against `IrcStubServer`); (h) the ADIF `strptime`
probe (removed by 7ada131); (i) the leaked `pipe()` pair (raw `pipe()`/`fork()` removed from the tests);
and the #11 save-coverage gap (`save_subscribe()`/`save_identity()` now have repeated-run tests).  What
remains, plus other defects of the same kinds found in this pass, is listed below.  No fix is applied.

### Hermeticity and port selection

**69.1 Shared fixed scratch paths in the library tests.**
Issue: `test_config.cpp`, `test_peer_cache.cpp`, and `test_log.cpp` use one fixed directory
(`/tmp/dqvn-config-test`, `dqvn-peercache-test`, `dqvn-log-test`) and call `remove_all()` in
`setUp`/`tearDown`; `test_hash_profile.cpp`/`test_dqvn_crypto.cpp` share fixed config and PEM file
names.  Two users, or two runs of one user, delete or overwrite each other's files mid-test, which
breaks the CLAUDE.md two-users rule and the suites' own hermeticity claims.
Fix: Give each suite a per-run `dqvn_test::TempDir` member (as `PeerCacheIdentitySuite` and
`test_util_files.cpp` already do) and build every path from it; drop the fixed `scratch_dir()`
constants.  Create single files with `mkstemps()` in that directory.

**69.2 Node bind tests use hard-coded ports 16241/16242.**
Issue: `node/tests/test_node_config.cpp:231,248,283` pass literal ports while every other node test uses
the random `kTestPort`.  A second test process, or an operator's node, can hold those ports; the bind
then fails and the run reports a product defect that does not exist.
Fix: Take a free port per test (`pick_free_port()` or `kTestPort`) and use the same value in the
argument and the expected log line; remove the literals.

**69.3 `pick_test_port()` has no availability check and is clock-seeded.**
Issue: `node/tests/test_node_common.cpp:364-378` does `srand(time(nullptr))` and `rand() % kTotal`.  Two
suites started in the same second draw the same value, and a value already bound is not skipped, so the
node's bind fails.  `dqvn_test::pick_free_port()` uses the kernel correctly, so the two helpers disagree.
Fix: Replace the body with a bind-probe loop that retries on `EADDRINUSE` and uses the kernel-assigned
port where possible; delete the `srand`/`rand` path so one seed cannot make two processes agree.

### Timing and synchronization

**69.4 Fixed sleeps used as node-state synchronization.**
Issue: Node tests sleep 200-500 ms instead of waiting for an observable state:
`test_node_peer.cpp:134,158,181,204,253,318,417,443,533,798`, `test_node_client_cache.cpp:92,144`,
`test_node_tcp.cpp:843,947`, and `test_node_capacity.cpp:681`.  On a loaded host the node has not read,
closed, or written yet and the next assert fails; on a fast host the suite wastes the time.
Fix: Wait on the log line that marks the state (the "closed" or "established" record) with
`wait_for_output`, or add a `wait_for_output_count`-style helper.  Keep a sleep only where it is the
interval under test.

**69.5 The connection-manager suites sleep 50 ms after starting a thread or handler.**
Issue: Roughly three dozen sites sleep 50 ms right after starting a fake-server thread or queuing an
async handler, "to give the server thread a moment to start" (`test_connection_manager_connect.cpp:99`,
`handshake.cpp:190`, `discovery.cpp:96`, and the same pattern throughout `validation`/`session`).  The
acceptor is bound and listening in the `LoopbackListener` constructor, so the sleep proves nothing; under
load it can still be too short, and every test pays it.
Fix: Remove the sleeps.  A connect succeeds into the listen backlog whether or not the thread has reached
`accept()`; where a real barrier is needed, signal from the thread (a latch or promise) and wait on that.

**69.6 Unbounded server-thread loops can hang the test binary.**
Issue: `test_connection_manager_connect.cpp:93` and `session.cpp:647` spin on
`while (!release_server.load())`.  If an assertion fails before the matching `store(true)`, the
`JoiningThread` destructor joins a thread that never exits, so the binary hangs instead of reporting the
failure.  The destructor comment claims it reports the failure, which is not true here.
Fix: Bound the wait (`wait_for_flag(release_server, timeout)`, as the neighbouring tests already do) and
set the flag from a scope guard or the fixture's `tearDown`, so unwinding always releases the thread.

**69.7 Assertions thrown from Asio handlers skip teardown and strand the fake server.**
Issue: `test_connection_manager_session.cpp:694` and `handshake.cpp:420` assert inside a completion
handler.  A failure throws out of the handler and out of `io.run()`, skipping `mgr->stop()` and the
acceptor close.  A fake-server thread still blocked in `read_until` (handshake `serve_refused_hello`) then
waits for a close that never comes, and the `JoiningThread` destructor hangs the binary instead of
reporting the failure.  The stuffed-queue test's `while (!release_server)` loop at
`session.cpp:647` has the same hazard, because its `store(true)` is also skipped on an early throw.
Fix: Record the observed value in the handler and assert after `io.run()`.  Put `stop()`, the acceptor
close, and the release flag in a scope guard so they run on every path.

**69.8 Long sleeps inside handlers build timing overlaps.**
Issue: `test_connection_manager_connect.cpp:549` (3 s), `:598` (1.5 s), `:628` (3.5 s), and 200-300 ms
sleeps in the session suite force a race window by blocking a handler.  They cost wall-clock time and
still break on a loaded machine, as their own comments concede.
Fix: Drive the context with `io.run_for()` and order steps from `steady_timer` handlers instead of
sleeping inside one; assert on the times observed rather than on the sleeps.

### Assertions that cannot fail or pass for the wrong reason

**69.9 Tautological assertions.**
Issue: `SmokeSuite::testCppunitHarness` (`lib/tests/test_suite_main.cpp:63-65`) asserts `true`, `4 == 2 +
2`, and a string concatenation, so it cannot fail and tests nothing; `test_peer_cache.cpp:791` asserts
`peer.address.is_v4() || peer.address.is_v6()`, which holds for every `boost::asio::ip::address`.
Fix: Delete the harness test, or make it exercise a real property (that a failing assertion is recorded).
Replace the address check with an assertion on the expected family or address.

**69.10 An `exists` disjunct hides a wrongly removed cache file.**
Issue: `test_peer_cache.cpp:1383` asserts `inode == inode_of(path) || !fs::exists(path)` for the "no
write" case.  The second disjunct makes a file that was wrongly removed pass, which is the failure the
test exists to catch; the first remove did write, so the file is present.
Fix: Assert both facts: `CPPUNIT_ASSERT(fs::exists(path))` and `CPPUNIT_ASSERT_EQUAL(inode,
inode_of(path))`.

**69.11 Loose exit-code and stderr assertions accept the wrong failure.**
Issue: `client/tests/test_client.cpp:762` accepts `r.exit_code != 0` for the exhausted-connection case, so
a crash, a signal kill, or the wrong fatal error all pass; `:695` asserts only `!r.err.empty()`, which any
diagnostic satisfies.  Neither pins the intended failure.
Fix: Expect the specific code (1) and the expected message (`no peers`, `subscribeReq_v1 sent ...`);
remove the non-empty check.

**69.12 Absence assertions sampled inside a 500 ms window.**
Issue: `test_node_cli.cpp:208,226`, `test_node_discovery.cpp:77,262`, and `test_node_config.cpp:234,251,414`
assert that a line did not appear within 500 ms.  If the node has not reached the emitting path yet on a
slow host, the assertion passes for the wrong reason and a regression is missed.
Fix: Wait for a positive line that is logged after the forbidden one would be (the listener line or the
command result), then scan the accumulated output for absence, and assert the process is still running.

**69.13 Unanchored substring absence check can collide with the log format.**
Issue: `test_node_config.cpp:234` looks for the absence of `" port " + kTestPort`.  `kTestPort` can be a
four-digit value such as 1624, and the bound port 16241 logs `port 16241`, which contains that substring,
so the assertion fails spuriously (about one run in 30 000).  The check is not anchored to a log line.
Fix: Match whole lines (`lines_containing`) or a delimited form (`" port 1624 ("`), and assert the
expected line rather than the absence of another.

**69.14 Environment-gated tests pass by returning.**
Issue: `test_platform_public_ip.cpp:349-366` prints "skipped" and returns on an offline host;
`test_peer_cache.cpp:770-793` treats `added == 0` as success; `test_node_tcp.cpp:120-124` returns without
IPv6.  The success path can regress and never fail CI.  The first two also make live DNS/HTTP calls, so
they are slow and rate-limited.
Fix: Keep deterministic coverage (numeric literals, an injected resolver or address source) in the normal
suite, and move the live-network checks behind an opt-in target excluded from `make test`.

### Other

**69.15 `fork()` while a `std::thread` is live in `SubscribeSuite`.**
Issue: `client/tests/test_client.cpp:1187` has a server thread running while
`run_client_in_config_home()` calls `run_command()`, which forks (Boost.Process's default launcher uses
`fork()`).  The child can deadlock on a libc lock held by that thread at fork time.  The original
report's `waitpid`/`EINTR` part is fixed; the fork hazard is not.
Fix: Construct `dqvn_test::ChildProcess` first (the fork happens in its constructor), then start the
server thread, then `wait_exit()`.  The listener already queues the connection for the thread to accept.

**69.16 Stale comments and dead test code.**
Issue: `test_node_discovery.cpp:18-21` still says the discovery test "accepts either outcome" although it
now runs deterministically against `IrcStubServer`; `test_client.cpp:278-282` says runs without
`--config` use "the real config home", which is no longer true; `test_client.cpp:756` constructs a
`TempKeyFile` that is never used.
Fix: Update both comments to describe the current behavior and delete the unused key.