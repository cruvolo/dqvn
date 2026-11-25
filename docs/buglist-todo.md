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
