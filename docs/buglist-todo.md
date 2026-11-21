
## LOW

**60. `ClientCache::client_info_ref()` violates its own contract (currently dead code).**
`lib/src/ClientCache.cpp:278-285` returns `clients_[network][id]` -- `operator[]` on both maps *inserts* an empty
`ClientInfo` for an unknown id, contradicting the comment. Private and unused today, but a lookup would create a
bogus empty-id entry that `save()` serializes and `add()` refuses to correct.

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
