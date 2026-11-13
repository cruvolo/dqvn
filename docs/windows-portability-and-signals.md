# Windows portability and signal handling: review

**THIS FILE IS DEPRECATED**

See `docs/windows-tests-porting.md` For current information.

---

Review of `boost::asio::signal_set` usage and signal handling across the tree, plus what
`dqvn-node.cpp` does when built for Windows and whether `signal_set` is sufficiently portable.
Git was left untouched; no source was modified.  Baseline verification: `make clean && make -j8`
passes (`-Wall -Wextra -Wpedantic -Werror`), and `make test` reports lib 361 OK, client 29 OK,
node 98 OK.

Files reviewed:

- `node/src/dqvn-node.cpp` -- the daemon's only signal handling
- `lib/tests/irc-client-harness.cpp` -- the other `signal_set` use
- `node/tests/test_node.cpp`, `client/tests/test_client.cpp` -- tests that depend on signals
- `lib/src/WindowsPlatform.cpp`, `lib/include/Platform.h` -- the Windows process model
- `makefiles/lib/boost_asio.mk`, `makefiles/wsl.mk` -- build framework
- Boost 1.74 Asio internals: `detail/impl/signal_set_service.ipp`, `detail/impl/select_reactor.ipp`,
  `detail/impl/socket_ops.ipp`, `detail/posix_fd_set_adapter.hpp`, `io_context.hpp`

---

## 1. Inventory: where signals are handled

There are only two `signal_set` uses in the tree, plus one POSIX-only test dependency:

| Site | Behaviour |
| --- | --- |
| `node/src/dqvn-node.cpp:427` | `signal_set(io, SIGINT, SIGTERM)`, one `async_wait`, never re-armed |
| `lib/tests/irc-client-harness.cpp:153` | Same pattern; no shutdown grace period |
| `node/tests/test_node.cpp:322`, `:2492` | `::kill(pid, SIGTERM)` to stop spawned nodes |

Nothing handles `SIGHUP`, `SIGQUIT`, or `SIGPIPE`.

The design of the daemon handler is correct.  The expensive and non-signal-safe work -- walking
`irc_clients`, `server_ptr->close_all()`, `outbound_mgr_ptr->stop()`, even `Log::info()` -- runs in
an `io_context` handler, not in signal context.  Asio guarantees that: on POSIX the OS signal
handler only writes to a self-pipe and the reactor's `pipe_read_op` posts the handler op
(`detail/impl/signal_set_service.ipp:62-120`), so the user handler is invoked by the `io_context`
thread.  A single `io.run_for(200ms)` gives queued goodbyes a bounded window to reach the wire
before `io.stop()`.

Ordering is also right for both platforms.  `daemonize()` runs at `:354`, the `io_context` is
created at `:419`, and the signal set at `:427`, so the handler is installed in the process that
actually survives.  That matters more on Windows than on POSIX, where `fork()` would have inherited
the disposition anyway.

---

## 2. What `dqvn-node.cpp` does on Windows

### 2.1 It compiles and links

MinGW-w64 defines both constants (`/usr/x86_64-w64-mingw32/include/signal.h`: `SIGINT 2`,
`SIGTERM 15`, `SIGBREAK 21`).  Asio on Windows registers signals through the CRT `::signal()`, and
the MSVC/UCRT `signal` table is exactly `SIGABRT`, `SIGFPE`, `SIGILL`, `SIGINT`, `SIGSEGV`,
`SIGTERM`.  Both requested signals are in that list, so `signal_set::add()` succeeds and the
constructor at `:427` will not throw.

### 2.2 Foreground mode (`--foreground`, console attached): Ctrl+C works, nothing else does

- **Ctrl+C** -- Windows generates a console control event, the CRT runs the handler on a
  newly-created thread, and Asio's `boost_asio_signal_handler` calls `deliver_signal()` *directly*
  on Windows.  There is no self-pipe and no reactor involvement in that path
  (`signal_set_service.ipp:64-67`); the signal is posted straight to the scheduler.  The clean
  shutdown runs.  This matches the Boost docs: "Signal handling also works on Windows, as the
  Microsoft Visual C++ runtime library maps console events like Ctrl+C to the equivalent signal."
- **Ctrl+Break** -- maps to `SIGBREAK` (21), which is not in the set, so the default disposition
  terminates the process immediately.  Adding `SIGBREAK` on Windows would close this gap.
- **SIGTERM** -- dead code on Windows.  Microsoft's `signal` documentation states it outright:
  "The `SIGILL` and `SIGTERM` signals aren't generated under Windows. They're included for ANSI
  compatibility."  Nothing raises it, so half of the `signal_set` never fires.
- **Console close, logoff, system shutdown** -- these are console control events
  (`CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, `CTRL_SHUTDOWN_EVENT`) that the CRT does **not** map to
  a signal, and `signal_set` cannot see them at all: the `CTRL_*_EVENT` constants are not signal
  numbers and Asio rejects them.  Only a native `SetConsoleCtrlHandler` routine can observe them.
  Microsoft notes these events exist "so that the process has an opportunity to clean up before
  termination", but also warns that CRT and console functions may be unreliable during them and
  that the process gets only a short window before Windows terminates it regardless.

### 2.3 Default (daemon) mode: the signal handler is unreachable

`WindowsPlatform::daemonize()` (`lib/src/WindowsPlatform.cpp:240-293`) re-launches the executable
with `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` and then `ExitProcess(0)`s the parent.  Two
consequences:

- `DETACHED_PROCESS` -- the child does not inherit the parent's console and does not allocate one.
- `CREATE_NEW_PROCESS_GROUP` -- Ctrl+C is disabled for the new process group.

So in the default configuration there is no console to press Ctrl+C in and no console to close.
The signal handler installed at `:427` can never fire.  The only ways to stop the daemon are
`taskkill`, Task Manager End Task, logoff, or shutdown -- all hard terminates.

### 2.4 Consequence

On Windows the node starts and serves correctly, but the graceful shutdown path never runs in
daemon mode and is only reachable via Ctrl+C in foreground mode.  What is lost is the
`goodbye_v1` to peers, the IRC `QUIT`, and the final log lines.  Peer cache data is not lost:
`PeerCache::save()` runs on every mutation (`lib/src/PeerCache.cpp`), not only at shutdown.

---

## 3. Is `signal_set` sufficiently portable?

It is portable enough to compile, link, and faithfully implement the POSIX SIGINT/SIGTERM
contract, and Ctrl+C works on Windows.  It is **not** sufficient for Windows process lifecycle,
and in this program's own default daemon configuration it is inert.

If Windows is a real target, the node needs a second, native shutdown channel alongside
`signal_set`: a `SetConsoleCtrlHandler` routine under `#if defined(_WIN32)` that posts into the
`io_context`, so console close, logoff, and shutdown are caught.  A detached daemon with no console
still cannot be reached by console control events at all, so it additionally needs an explicit stop
mechanism -- a named event, a control socket, or a documented "kill it" contract.

---

## 4. Findings

### 4.1 `boost_asio.mk` justifies itself with a false premise (documentation bug)

`makefiles/lib/boost_asio.mk:19` claims the native reactors "also support
`boost::asio::signal_set` (which the select() reactor cannot observe)".

That is not true, at least on Boost 1.74 / Linux.  Tested directly: a program that creates an
`io_context`, a `signal_set(io, SIGINT, SIGTERM)` and an `async_wait`, then calls `raise(SIGTERM)`
from a second thread while `io.run()` blocks, prints `handler fired signum=15` both by default and
when built with:

```sh
g++ -std=c++17 -O0 -DBOOST_ASIO_DISABLE_EPOLL -DBOOST_ASIO_DISABLE_KQUEUE \
    -DBOOST_ASIO_DISABLE_DEV_POLL -o sigtest_select sigtest.cpp -lboost_system -lpthread
```

`nm -D` on the forced-select binary shows no `epoll_wait` import and zero `epoll_reactor` symbols,
versus 70 matches in the default build, so the select reactor really was in use.

The mechanism is visible in the source: `select_reactor::register_internal_descriptor()`
(`detail/impl/select_reactor.ipp:126-136`) enqueues the signal pipe's read operation into
`op_queue_`, and `select_reactor::run()` does `fd_sets_[i].set(op_queue_[i], ops)`, which `FD_SET`s
every descriptor in that queue before calling `select()`.  The pipe is observed normally.

There is one narrow real failure mode, but it is not "cannot observe":
`posix_fd_set_adapter::set()` returns false and cancels the operation with `error::fd_set_failure`
when the descriptor is `>= FD_SETSIZE` (1024).  That is an fd-exhaustion edge case at startup.

Recommendation: keep the conclusion (do not force the select reactor), but correct or drop the
parenthetical.  Note also that the sentence does not apply to the Windows target at all, since
signal delivery there never touches a reactor.

### 4.2 A second signal is silently swallowed

The `async_wait` at `:428` is not re-armed.  After the first SIGINT/SIGTERM, a second signal calls
`deliver_signal()`, finds an empty queue and only increments `undelivered_`
(`signal_set_service.ipp:466-497`), so it does nothing.  An operator cannot press Ctrl+C twice to
force a faster exit.  Low impact, because the leaked `io_context` makes the process exit promptly
anyway, but the behaviour is silent and undocumented.

### 4.3 SIGPIPE safety rests on Asio internals, not on anything in this repo

Nothing in DQVN ignores or handles `SIGPIPE`.  It happens to be safe, but only because of Asio:

- `io_context.hpp:656-663` selects `winsock_init<>` on Windows and installs `signal_init<>`
  (`std::signal(SIGPIPE, SIG_IGN)`) only on Solaris, QNX, HP-UX, AIX and OSF -- *not* on Linux or
  macOS.
- On Linux, `socket_ops.ipp` appends `MSG_NOSIGNAL` to `send`/`sendmsg`.
- On macOS/FreeBSD, `socket_ops.ipp` sets `SO_NOSIGPIPE` at `socket()` and `accept()`.

So writes to a peer that has gone away cannot kill the daemon.  Worth a comment somewhere in
`TcpServer`/`PeerConnection`, since a future non-Asio write path (a raw `write()` to a pipe or
socket) would reintroduce the hazard.

### 4.4 Duplicated comment in the shutdown block

`node/src/dqvn-node.cpp:401-409` and `:410-418` are two near-identical paragraphs explaining why
the `io_context` is heap-allocated and deliberately leaked.  Looks like a merge artifact; one
should go.

### 4.5 Stale comment about `--logstderr`/`--logstdout`

`node/src/dqvn-node.cpp:327-328` says these options "force --foreground".  They do not force it --
they *require* it, and are rejected without it at `:232`.  The corrected comment matters for the
Windows story, because it confirms daemon mode always logs to a file and never to a console that a
`DETACHED_PROCESS` child would not have.

### 4.6 The Windows build is not otherwise ready

The Windows target has larger problems than signals, so the above is currently academic:

- `makefiles/wsl.mk` is headed "TODO FIXME UNTESTED / NEEDS MAINTAINER" and has no Boost
  configuration at all.
- `makefiles/lib/boost_asio.mk:13` hardcodes `-lboost_system` for a host (Debian) Boost; a MinGW
  target needs a MinGW-built Boost.System, which the framework cannot currently produce or find.
- `node/tests/test_node.cpp` and `client/tests/test_client.cpp` are POSIX-only (`pipe`, `fork`,
  `execv`, `dup2`, `poll`, `kill`, `<sys/wait.h>`) with no `_WIN32` guards, so `make test` cannot
  build for Windows.
- `node/tests/test_node.cpp` is the regression suite for the shutdown path
  (`testSignalShutdownSendsGoodbyeV1`, `:2487-2511`), so there is no automated coverage of the
  Windows shutdown behaviour at all.

---

## References

- Boost.Asio: Signal Handling
  https://www.boost.org/doc/libs/latest/doc/html/boost_asio/overview/signals.html
  "Signal handling also works on Windows, as the Microsoft Visual C++ runtime library maps console
  events like Ctrl+C to the equivalent signal."
- `signal` (Microsoft Learn)
  https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/signal?view=msvc-170
  Supported signal table; "The `SIGILL` and `SIGTERM` signals aren't generated under Windows.
  They're included for ANSI compatibility."; the SIGINT handler runs on a newly generated thread.
- `SetConsoleCtrlHandler` (Microsoft Learn)
  https://learn.microsoft.com/en-us/windows/console/setconsolectrlhandler
  `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, `CTRL_SHUTDOWN_EVENT` and their clean-up caveats.
- Cannot add signals to boost::asio::signal_set under Windows (Stack Overflow)
  https://stackoverflow.com/questions/19787192/cannot-add-signals-to-boostasiosignal-set-under-windows
  The `CTRL_*_EVENT` constants are not signal numbers and `signal_set` rejects them.
- Gracefully terminate a Boost Asio based Windows console application (Stack Overflow)
  https://stackoverflow.com/questions/26404907/gracefully-terminate-a-boost-asio-based-windows-console-application
  Minimal repro confirming console close cannot be detected through `signal_set`;
  `SetConsoleCtrlHandler` plus stopping the `io_context` is the workaround.
