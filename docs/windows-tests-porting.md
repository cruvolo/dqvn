# Porting the test suites to Windows

## Goal

Make `make test` build and run the three test suites (`lib/tests`, `node/tests`, `client/tests`) on
Windows under the MSYS2 UCRT64 environment, without regressing Linux or macOS. The Windows job in
`.github/workflows/buildAction.yml` currently builds only the library and skips `make test`; the
test makefiles already gate the test binaries per OS (`TESTEXES_windows=`, `EXES_windows=`).

This document inventories the POSIX-only code, proposes a portable test-support layer with per-OS
implementations, and lays out a phased rollout. It complements `docs/archive/windows-portability-and-signals.md`,
which covers the production signal/daemon behavior and should be read first.

## Inventory: POSIX-only use in the tests

The list in the request ( `sys/wait.h`, `unistd.h`, `fork`, `execv`, `mkdtemp`, `MSG_NOSIGNAL` ) is
correct but incomplete. The tests also depend on the following, grouped by concern. File paths are
relative to the repository root; function names are given because line numbers drift.

### Process creation and control

- `pipe`, `dup2`, `_exit`, `STDOUT_FILENO`, `STDERR_FILENO`: `node/tests/test_node_common.cpp`
  (`NodeProcess`), `client/tests/test_client.cpp` (`run_command`).
- `fork`, `execv`: same two sites.
- `fcntl(fd, F_SETFL, O_NONBLOCK)`: same two sites; makes the capture pipes non-blocking.
- `waitpid` with `WNOHANG`, and `WIFEXITED`/`WEXITSTATUS`/`WIFSIGNALED`/`WTERMSIG`:
  `node/tests/test_node_common.cpp` (`reap`), `client/tests/test_client.cpp`.
- `kill(pid, 0)` and `errno == ESRCH` for liveness, `kill(pid, SIGTERM)`, `kill(pid, SIGKILL)`:
  `node/tests/test_node_common.cpp` (`process_terminated`, `wait_for_process_gone`, `terminate`).
- `/proc/<pid>/stat` to distinguish a zombie from a running process:
  `node/tests/test_node_common.cpp` (`process_terminated`). This is Linux-only even among POSIX
  systems; the test suite is built for Linux and macOS but this path only works on Linux.

### Readiness and raw I/O

- `select`, `fd_set`, `FD_ZERO`, `FD_SET`, `FD_ISSET`: `node/tests/test_node_common.h`
  (`drain_until`), `client/tests/test_client.cpp` (`run_command`).
- `poll`, `pollfd`, `POLLIN`: `node/tests/test_node_common.h` (`TcpClient`, `FakePeerServer`,
  `IrcStubServer`), `node/tests/dqvn-fuzzer.cpp`, `lib/tests/test_write_queue.cpp`.
- `read`, `write`, `close`, `errno`, `EINTR`, `EAGAIN`, `EWOULDBLOCK`: same sites.
- `recv(socket.native_handle(), ...)` on a Boost.Asio socket: `lib/tests/test_write_queue.cpp`
  (`LineReader`). `native_handle()` is an `int` on POSIX and a `SOCKET` (`UINT_PTR`) on Windows.

### Raw sockets

- `socket`, `bind`, `listen`, `accept`, `connect`, `getsockname`, `send`, `recv`, `setsockopt`,
  `shutdown`: `node/tests/test_node_common.h` (`TcpClient`, `FakePeerServer`, `IrcStubServer`),
  `node/tests/test_node_common.cpp` (`connect_loopback`, `pick_free_port`), `client/tests/test_client.cpp`
  (the fake node server), `node/tests/dqvn-fuzzer.cpp`.
- `getaddrinfo`, `freeaddrinfo`, `gai_strerror`: `node/tests/dqvn-fuzzer.cpp` (`resolve`).
- Address types and constants: `sockaddr_in`, `sockaddr_in6`, `sockaddr_storage`, `htons`, `ntohs`,
  `htonl`, `INADDR_LOOPBACK`, `in6addr_loopback`, `AF_INET`, `AF_INET6`, `SOCK_STREAM`,
  `SO_REUSEADDR`, `SOL_SOCKET`, `SHUT_RDWR`, `socklen_t`, and the POSIX `ssize_t` return types.
- `MSG_NOSIGNAL`: `node/tests/test_node_common.h` (`TcpClient`, `FakePeerServer`, `IrcStubServer`),
  `client/tests/test_client.cpp`, `node/tests/dqvn-fuzzer.cpp`.
- Error codes: `ECONNREFUSED`, `ETIMEDOUT`, `EINPROGRESS`, `EPIPE`, `ECONNRESET`, `EACCES`,
  `EAGAIN`, `EWOULDBLOCK`, `EINTR`, `ESRCH`.

### Temporary files and directories

- `mkdtemp` and `P_tmpdir`: `lib/tests/test_temp_dir.h`, `lib/tests/test_connection_manager_common.cpp`,
  `node/tests/test_node_common.h` (`TempConfigHome`). mingw-w64 provides `mkstemp` but not `mkdtemp`,
  and its `P_tmpdir` is `"\\"` (the root of the current drive), so both must be replaced rather than
  shimmed. `std::filesystem::temp_directory_path()` is the portable base.
- Comments in `lib/tests/test_peer_cache.cpp`, `lib/tests/test_client_cache.cpp`,
  `lib/tests/test_util_files.cpp` and `lib/tests/test_config.cpp` refer to `mkstemp()` temporaries;
  the assertions they introduce (no temporary left behind) are portable and should stay.
- `mkstemps()` is not available on every supported platform (mingw-w64 provides `mkstemp` but not the
  suffix-carrying form), so the tests use `dqvn_test::create_unique_file()` in the support layer. It
  builds a random name itself and creates it with `O_CREAT|O_EXCL` (`_O_CREAT|_O_EXCL` on Windows), so
  the name is reserved atomically like `mkstemps()` reserves one.

### File permissions and ownership

- `stat`, `st_mode`, `st_ino`: `lib/tests/test_util_files.cpp`, `lib/tests/test_config.cpp`,
  `lib/tests/test_log.cpp`, `lib/tests/test_peer_cache.cpp`, `lib/tests/test_client_cache.cpp`.
- `chmod` with mode bits `0600`, `0644`, `0755`, `0700`, `0500`: same files.
- `Platform::is_root()` guards the unwritable-directory test in `lib/tests/test_util_files.cpp`.
- Windows has no mode bits (only the read-only attribute), so these tests need a Windows policy:
  skip, or assert the ACL-based `Platform::file_is_private()` once that is implemented.
- `test_config.cpp` has an unconditional `#error` in its `permission_bits()` helper on Windows, so
  the whole file fails to compile there. The other files guard their helpers with `#ifndef _WIN32`
  but several test bodies still contain `#error "This test needs to be ported to this platform."`

### Environment variables

- `setenv`, `unsetenv`: `lib/tests/test_platform_public_ip.cpp`, `client/tests/test_client.cpp`
  (`run_command` env overrides), `node/tests/test_node_common.cpp` (`DQVN_CONFIG_HOME` save/restore).
  `getenv` is portable. Windows uses `_putenv_s` and has no `unsetenv` equivalent beyond setting an
  empty string (which is not the same as unset for `getenv` returning null).
- `TZ` is set in `lib/tests/test_platform_public_ip.cpp` (`testTimegm`) to prove `timegm` ignores it;
  Windows applies `TZ` only after `_tzset()`, and `_mkgmtime` ignores it regardless.

### Terminal detection

- `isatty` and `fileno(stdout)`: `lib/tests/test_suite_main.cpp`, `node/tests/test_node_main.cpp`,
  `client/tests/test_client.cpp` (`VerboseProgressListener`). Windows uses `_isatty(_fileno(stdout))`.

### Sleep

- `usleep`: `node/tests/test_node_common.cpp`, `node/tests/test_node_common.h`, and many
  `node/tests/test_node_*.cpp` files, plus `node/tests/dqvn-fuzzer.cpp`.
- This needs no platform split: replace every `usleep(n)` with a helper that calls
  `std::this_thread::sleep_for(std::chrono::microseconds(n))`.

### Other assumptions

- Output captured from a child may contain `\r\n` on Windows because the CRT text mode translates
  `\n`. Tests that use `contains()` are unaffected; exact equality assertions need normalization or
  `_setmode(_fileno(stdout), _O_BINARY)` in the child.
- The child finds `libdqvn` through `LD_LIBRARY_PATH` on POSIX and `PATH` on Windows. The build
  framework already handles this via `LDPATHVAR`/`LDPATHSEP`; the test binaries are linked with the
  import library (`libdqvn.dll.a`).
- The binaries are `dqvn-node.exe`, `dqvn-client.exe`, `dqvn-lib-test.exe`; the `$E` variable in the
  makefiles already carries the extension into `DQVN_NODE_BIN`/`DQVN_CLIENT_BIN` and the target names.
- mingw-w64 provides `pid_t`, `useconds_t`, `socklen_t`, `sockaddr_storage`, and `ssize_t`, so those
  typedefs do not need shims. The Winsock `send`/`recv` return `int` rather than `ssize_t`, so the
  socket wrapper should return `int` or `std::ptrdiff_t`.
- `poll`/`POLLIN`: Windows has `WSAPoll` in `<winsock2.h>` and `WSAPOLLFD`, whose `fd` member is a
  `SOCKET`. A wrapper hides the difference.
- `MSG_NOSIGNAL`: not defined on Windows; Windows `send` on a closed socket reports
  `WSAECONNRESET`/`WSAENOTCONN` instead of raising `SIGPIPE`, so the flag can be defined as `0` in
  the Windows wrapper.
- `getaddrinfo`, `freeaddrinfo`, `gai_strerror`, and `shutdown(SHUT_RDWR)` exist on Windows once
  Winsock is initialized, which requires `WSAStartup`/`WSACleanup`.

## What is already portable

- `dqvn::Platform` already abstracts the production differences the tests touch: `os_name`,
  `hostname`, `pid`, `config_directory`, `create_directories`, `write_file_atomic`,
  `make_file_private`, `file_is_private`, `is_root`, `strptime`, `timegm`, `gmtime`,
  `public_ip_addresses`, `daemonize`, and `install_diagnostic_trigger`. `WindowsPlatform.cpp`
  implements all of these except the named ones below, which are stubs.
- `lib/tests/test_platform_diagnostic.cpp` already selects a Windows case with
  `#if defined(_WIN32)` and asserts that the diagnostic trigger stub throws.
- Boost.Asio-based suites (`test_connection_manager_*.cpp`, `test_write_queue.cpp` apart from its
  raw read helpers) are portable.
- `std::filesystem`, `std::regex`, `std::thread`, `std::chrono`, and cppunit are portable.
- `test_platform_public_ip.cpp` already uses `Platform::strptime`/`timegm` rather than the C
  functions directly, and its config-directory env test is already guarded by `#ifdef __linux__`
  (it runs as a no-op on Windows today).

### Production gaps the tests will expose

- `WindowsPlatform::make_file_private` and `file_is_private` are stubs that return `true`
  (marked `FIXME TODO`). The POSIX permission tests cannot assert anything meaningful until these
  are implemented with a DACL, or the tests are told to skip.
- `WindowsPlatform::install_diagnostic_trigger` is implemented with a named kernel event
  (`WindowsNamedEvent`, see `lib/include/WindowsNamedEvent.h`): installation registers
  `Local\dqvn-node-dump-<pid>`, and the diagnostic suite raises it through
  `WindowsNamedEvent::raise_event()` instead of sending `SIGUSR1`.
- `Platform::install_shutdown_trigger` is installed the same way on Windows, with the event
  `Local\dqvn-node-shutdown-<pid>`. The daemon now asks the platform for both triggers instead of
  wiring up `signal_set` itself; see "Implemented: the platform shutdown trigger" below.
- Named triggers are per kind, not per process: `WindowsPlatform::trigger_event_name()` includes the
  trigger identifier (`dqvn-node-<trigger>-<pid>`) and `install_named_trigger()` installs one event
  per kind, so the diagnostic dump, the clean shutdown, and any others can be installed
  in the same process at once. Only a second trigger of the same kind collides.
- Named events must not outlive the process that installed them: the kernel closes every handle at
  termination, there is no cleanup code to run, so the object disappears with the process. A test
  against `named-event-harness.exe` force-terminates a process that holds an event and confirms the
  event is gone afterwards.
- `WindowsPlatform::daemonize` re-launches the process with `DETACHED_PROCESS` and `ExitProcess(0)`.
  The daemonized node has no console, and Windows has no cross-process `SIGTERM`. The node tests
  that stop a daemon with `kill(pid, SIGTERM)` have no direct Windows equivalent.
- `WindowsPlatform::is_root` returns `false`; tests that skip as root still run on Windows and must
  choose a Windows skip condition instead.

## Implemented: the platform shutdown trigger

The daemon's shutdown request now lives in the platform layer, next to the diagnostic trigger, so the
node no longer names a signal itself. `Platform::install_shutdown_trigger(io, handler)` returns a
handle that keeps the trigger installed, with the same lifetime and threading contract as
`install_diagnostic_trigger`: `handler` runs on an io thread, and destroying the handle uninstalls
the trigger. The handle interface was renamed from `DiagnosticTrigger` to `TriggerHandle`, because it
now backs more than the dump. The sending half is `Platform::request_shutdown(pid)`, covered below.

`handler` takes the reason the shutdown was requested, which the caller puts in its log line and in
the reason it gives peers in its `goodbye_v1`:

| Platform | Mechanism | Reason string |
| --- | --- | --- |
| Linux, macOS | `signal_set` on `SIGINT` and `SIGTERM` | `"SIGINT"` or `"SIGTERM"` |
| Windows | named event `Local\dqvn-node-shutdown-<pid>` (trigger id `shutdown`) | `"shutdown event"` |

Details worth knowing when porting the tests:

- POSIX: both triggers share one `signal_set`-based base class (`SignalTrigger` in
  `lib/src/PosixPlatform.cpp`), which re-arms the wait after every delivery; the diagnostic trigger
  (SIGUSR1) and the shutdown trigger (SIGINT/SIGTERM) supply only their signals and what to do with
  a delivery. `SIGINT` is the Ctrl-C path and `SIGTERM` the `kill <pid>`/supervisor path, as before,
  and installing the trigger replaces the default disposition (terminate) of both.
- Windows: the trigger is a named event and nothing else, so a delivery is a `post()` to the
  io_context from the event's waiter thread. `ReasonedHandler` in `lib/src/WindowsPlatform.cpp`
  adapts the reason-taking handler to the no-argument callable a named trigger posts; it holds the
  handler and the reason by value, so a delivery that runs after the handle is destroyed is safe.
- The node logs `shutdown requested by <reason>; shutting down` (the old line was
  `received signal 15 (SIGTERM); shutting down`) and closes its connections with the reason
  `node shutting down (<reason>)` (was `node shutting down (signal SIGTERM)`).
  `testSignalShutdownSendsGoodbyeV1` asserts only that the reason contains `SIGTERM`, so it still
  passes as written on POSIX.
- Both platforms now reject an empty handler with `std::invalid_argument`, as the interface always
  documented; the POSIX installers previously accepted one silently.
- `Platform::request_shutdown(pid)` is the sending half: it sends SIGTERM on POSIX and raises the
  shutdown named event on Windows, both aimed at `pid` (this process by default, through the
  `self_pid()` static helper a default argument needs). It returns false when nothing is listening
  (no process with that pid, or no daemon with that pid), and throws `std::invalid_argument` for a
  pid that cannot name one process: zero or negative (a process group on POSIX, which the tests
  document as a request that would stop the caller's own group) or above the platform's pid range
  (which a POSIX `kill()` would truncate onto an unrelated process). Its `std::runtime_error` case,
  a target that exists but belongs to another user, is the one outcome the tests do not cover: it
  needs a second user on the host.
- `Platform::request_diagnostic_dump(pid)` sends the dump request: SIGUSR1 on POSIX, the
  `Local\dqvn-node-dump-<pid>` event on Windows. It is the counterpart of
  `install_diagnostic_trigger()`, and it is what took the last signal out of the test suite: the
  node's dump test now calls it and runs on both platforms. Two differences from the shutdown
  request are worth knowing. On POSIX, SIGUSR1 terminates a process that has not installed the
  trigger, so asking a process that does not install one kills it. On Windows, a raise has no
  default action, so a target without the trigger is unaffected and the call merely reports false.
  The support layer's `raise_diagnostic_trigger()` and `supports_process_signals()` are gone with it:
  the first was a second name for this call, and the second existed only to gate the test that no
  longer needs gating.
- The tests for the requests are `ShutdownRequestSuite` and `DiagnosticDumpRequestSuite` in
  `lib/tests/test_platform_diagnostic.cpp`, next to the trigger tests they reuse the in-process
  signal/event plumbing from.  They install the trigger in the test process and send the request to
  its own pid, so they run unchanged on both platforms; the unknown-pid case is what proves the pid
  selects the target, and one test installs both triggers to prove a dump request cannot run the
  shutdown handler or the reverse.  Each test pumps the io_context before asserting, which is not
  only how the handler is observed: Asio carries POSIX signals through one process-wide pipe, so a
  delivery that no running loop consumed would otherwise be charged to a later test.
- `Platform::force_terminate(pid)` is the escalation, and the tool-facing way to stop a process that
  ignored the request: SIGKILL on POSIX, `TerminateProcess` on Windows. It reports the same outcomes
  as `request_shutdown()` (false when there is nothing to stop, an exception when the target is
  another user's), and both platforms reject the same unusable pids. A process stopped this way
  reports status 137 on both platforms: that is the POSIX shell's status for a process killed by
  SIGKILL, and the Windows implementation passes 137 to `TerminateProcess` so a caller's expectation
  does not depend on the platform. `lib/tests/test_platform_diagnostic.cpp` covers the argument
  handling and the "nothing there" answer (`ForceTerminateSuite`), and
  `node/tests/test_node_process.cpp` covers the stop of a live process by killing a running node and
  checking the status, which is the only way to check that half without ending the test run.
- The test support layer now asks through the platform rather than signalling directly:
  `terminate_process()`, `ChildProcess::terminate()` and `NodeProcess::stop()` all call
  `Platform::request_shutdown()` and escalate to `Platform::force_terminate()`, and
  `detail::request_graceful_stop()` and `detail::hard_kill()` are gone from
  `process_posix.cpp`/`process_windows.cpp`, along with the `#ifdef`-shaped differences they carried.
  Boost's own `process::terminate()` is no longer used either: it reports 260 on Windows, so a child
  stopped under a test would not look like one stopped by the operator's tool.  A killed child now
  reports 137 on both platforms.  A request that cannot be delivered is not raised out of the
  support layer's teardown paths (one of them is a destructor); it surfaces as the exit status the
  process reports instead.
- Audit: every cross-process shutdown request, terminate action and diagnostic request in the tree
  now goes through the platform.  The calls that stop a process are
  `PosixPlatform::request_shutdown`/`force_terminate` (the only `kill()` that sends a signal to end
  one) and their Windows counterparts (the only `TerminateProcess`); `request_diagnostic_dump()`
  covers the dump, which the support layer used to raise itself.  What is deliberately not routed
  through it: the IRC harness's own SIGINT/SIGTERM handler, which receives rather than requests; the
  `std::_Exit(EXIT_FAILURE)` calls in the fatal-error paths and `daemonize()`'s detach, which end
  *this* process rather than another one; and the `kill(pid, 0)`/`OpenProcess` liveness probes, which
  are queries.

Not done yet, deliberately:

- No command line tool wraps this yet. The open question below asks for one, with a POSIX
  implementation (signals) and a Windows one (named events); the library half it calls is in place
  (`request_shutdown`, `request_diagnostic_dump`, `force_terminate`).
- Windows console control events (Ctrl-C, console close, logoff, system shutdown) are not wired to
  the trigger, so a foreground node on Windows is still stopped by Ctrl-C without cleanup. Before
  this change the node watched `SIGINT` and `SIGTERM` through `signal_set`, which reached the Ctrl-C
  path but could never see a cross-process `SIGTERM`; a `SetConsoleCtrlHandler` routine is the fix,
  as `docs/archive/windows-portability-and-signals.md` describes.

## Using Boost to avoid reinventing the abstractions

Boost already covers much of what the support layer would otherwise hand-roll. The findings below
were checked against the local Debian 12 Boost 1.74 and the MSYS2 UCRT64 Boost 1.92; 1.74 is the
floor the plan targets because the local build uses it.

### Boost.Process v1

`#include <boost/process.hpp>` is present in 1.74 and later and is header-only for the uses below.
It pulls in `boost::system`/`boost::filesystem`, which the test binaries already link through
`LIB_BOOST_LOG`; a small `child`/`wait` program compiled and linked here with no extra flags.

It covers:

- Spawn: `boost::process::child(argv, ...)`, `boost::process::spawn`, `search_path`.
- Capture: `boost::process::ipstream` (blocking) and `boost::process::async_pipe` (Asio-integrated).
  A verified 1.74 pattern: create a `boost::asio::io_context` and two `async_pipe`s, pass them as
  `std_out > out, std_err > err`, and use `boost::asio::async_read_until` with
  `io.run_for(timeout)`. That replaces `pipe`, `dup2`, `fcntl(O_NONBLOCK)`, `select`, and the
  `drain_until` loop.
- Wait: `child.wait()`, `child.wait_for(duration)`, and the `on_exit` property (which uses
  `boost::asio::signal_set(SIGCHLD)` on POSIX and a wait handle on Windows). `child.exit_code()`
  replaces the `WIFEXITED`/`WEXITSTATUS` decode.
- Terminate: `child.terminate()` is `SIGKILL` on POSIX and `TerminateProcess` on Windows. It is the
  hard-kill option, not a graceful `SIGTERM`.
- Environment: `boost::process::env["NAME"] = value` passes overrides to the child without mutating
  the parent, replacing the `setenv`/`_putenv_s` dance around each spawn.

It does not cover:

- Graceful `SIGTERM`, on either platform. `child.terminate()` is always a hard kill.
- Liveness of a process the test did not spawn (the daemonized node). `child` cannot wait on an
  arbitrary pid; `kill(pid, 0)`/`/proc` on POSIX and `OpenProcess`/`WaitForSingleObject` on Windows
  remain for the daemon cases.
- `SIGUSR1`, or any cross-process signal on Windows.

### Boost.Process v2

v2 is not in 1.74, but 1.83 (the Ubuntu 24.04 system Boost) has the APIs this plan needs. Checked
against the `boost-1.83.0` source:

- `boost/process/v2.hpp` exists and includes `process.hpp`, `stdio.hpp`, `environment.hpp`,
  `execute.hpp`, `popen.hpp`, `process_handle.hpp`, `exit_code.hpp`, `pid.hpp`, and `start_dir.hpp`.
- `process` accepts an `io_context` (or any execution context) in its async-launch constructor, and
  provides `wait`, `running`, `exit_code`, `id`, `native_handle`, and `async_wait`. Windows
  implements `wait`/`running`/`async_wait` too.
- `process_stdio` accepts `boost::asio::basic_readable_pipe`/`basic_writable_pipe` on both POSIX and
  Windows. It is an aggregate with `in`, `out`, `err` in that order, so C++17 positional
  initialization works (`process_stdio{ {}, out, err }`) without needing C++20 designated
  initializers. `boost::asio::readable_pipe` exists in Asio 1.83.
- `request_exit()` is the graceful stop on POSIX: it calls `kill(pid, SIGTERM)`. On Windows it sends
  `WM_CLOSE` to windows owned by the pid via `EnumWindows`/`SendMessageW`, which a console node does
  not have, so it is not a Windows shutdown path.
- `terminate()` is `SIGKILL` on POSIX and `TerminateProcess` on Windows.

Caveats:

- 1.83's v2 is header-only by default (there is no `src/` directory; the implementation is in
  `.ipp` files, and `v2/src.hpp` is only for explicit separate compilation), so no link flag is
  needed. Boost 1.86 turned v2 into a compiled library by default, so 1.86+ needs `-lboost_process`
  (MSYS2's 1.92 package ships `libboost_process-mt.dll.a`; the apt and Homebrew packages must be
  checked).
- v2 was marked experimental through 1.83, so its API changed across releases; pin the code to the
  version range the build supports.
- v2 aliases `boost::filesystem` by default. `BOOST_PROCESS_USE_STD_FS` selects `std::filesystem`
  instead, but this is an ABI choice, not a local preference: with a compiled v2 the headers embed a
  `filesystem::path` in `default_launcher`, and the library's functions read that object. The
  distro builds (including MSYS2's `libboost_process-mt`, whose CMake leaves the option off) use
  Boost.Filesystem, so a caller that defines the macro while linking that library corrupts the
  launcher layout -- observed as a crash inside `UpdateProcThreadAttribute` during
  `CreateProcessW`. Only the header-only versions (before 1.86) use `std::filesystem`, where there
  is no library to disagree with.

Recommendation: v2 is sufficient at 1.83, but only if the project can raise the minimum Boost from
1.74. Ubuntu 24.04 (CI), MSYS2, and Homebrew meet that; the local Debian 12 environment does not.
Either install a newer Boost locally, gate v2 behind `#if BOOST_VERSION >= 108100` with a v1
fallback, or stay on v1 for the 1.74 floor. The fallback doubles the process code, so v1 remains the
practical choice until the floor moves.

Outcome: the floor was raised to 1.83 and the support layer uses v2 (see "Build integration"), with
`makefiles/lib/boost_process.mk` adding the compiled library's link flag for Boost 1.86 and later.
The v1 notes above are kept for history.

### Boost.Asio

Boost.Asio is already a project dependency and several suites already use it. It covers:

- TCP: `ip::tcp::acceptor`, `ip::tcp::socket`, `connect`, `accept`, `read_some`, `read_until`, `write`,
  `shutdown`. This replaces the raw socket API and removes `MSG_NOSIGNAL` (Asio appends it on Linux
  and uses `SO_NOSIGPIPE` on macOS), `WSAStartup`/`WSACleanup`, the `poll`/`select`/`WSAPoll`
  wrappers, and the `int` versus `SOCKET` `native_handle` split.
- Resolver: `ip::tcp::resolver` replaces `getaddrinfo`/`freeaddrinfo`/`gai_strerror`.
- Timeouts: `steady_timer` plus `io_context::run_for`, or a nonblocking `read_some` with
  `error::would_block` in a deadline loop, replaces `poll(timeout)`/`select(timeout)`.
- Signals: `boost::asio::signal_set`, already used by the node and the IRC harness. On Windows it
  observes only the CRT signals (Ctrl+C maps to `SIGINT`); `SIGUSR1` and cross-process `SIGTERM` are
  not available. See `docs/archive/windows-portability-and-signals.md`.

On Windows, Asio's `connect_pipe()` (which Boost.Process uses to capture a child's stdout and
stderr) names its pipe with `BCryptGenRandom()`, so the test link lines need `-lbcrypt`;
mingw-w64 ships the import library as part of the toolchain, so no package is added to the build
environment. The flag lives in `makefiles/lib/boost_asio.mk` with the other Windows system
libraries (`ws2_32`, `mswsock`).

The `LineReader` in `test_write_queue.cpp` is the clearest win: replace `::poll` plus
`::recv(socket.native_handle())` with `socket.read_some`/`read_until`, and `poll.h` and
`sys/socket.h` disappear.

### Boost.Filesystem

`boost::filesystem::unique_path(model)` generates a random path from a model string, but it does not
create it atomically. `std::filesystem` already provides `temp_directory_path()` and
`create_directory()`, and the project uses it everywhere. Keep the create-and-retry loop for the
atomic no-collision guarantee; Boost.Filesystem adds nothing here.

### Boost.Interprocess

`boost::interprocess::named_semaphore`, `named_mutex`, and `named_condition` are cross-platform named
synchronization primitives (`sem_open`/`CreateSemaphore`). They are an option for the Windows
diagnostic trigger and for a daemon shutdown channel, instead of raw `CreateEventA` and
`RegisterWaitForSingleObject`: the node waits on a named semaphore in a dedicated thread and posts to
the `io_context`, and a test or operator signals it from another process. The POSIX side already uses
`SIGUSR1`, so this is optional and Windows-only unless the trigger is unified.

### Boost.Predef

`boost/predef.h` provides `BOOST_OS_WINDOWS`, `BOOST_OS_LINUX`, and `BOOST_OS_MACOS`. It is a cleaner
spelling than `_WIN32`/`__linux__` in the test `#ifdef`s, but it is still a compile-time branch; use
it only where a branch is genuinely needed (the permission-policy skips and the diagnostic-trigger
test), not in the mechanics.

### What Boost does not replace

- `std::thread`/`std::chrono`: `boost::thread` would work, but the standard library is already used
  and portable; keep `std::this_thread::sleep_for` for `sleep_ms`.
- cppunit: swapping in Boost.Test is a separate change and out of scope.
- nlohmann::json: Boost.JSON is an alternative, but the project standardizes on nlohmann.
- File privacy: Boost has no ACL helper; `WindowsPlatform::make_file_private` and
  `file_is_private` are implemented directly with `SetNamedSecurityInfo`/`GetNamedSecurityInfo` and
  a DACL naming only the current user.

### Net effect on the support layer

With Boost the support layer becomes thin wrappers:

- `process.*`: `ChildProcess` over `boost::process::child` plus `async_pipe` capture. No `fork`,
  `exec`, `pipe`, `dup2`, `waitpid`, `fcntl`, or `select`. The pid-liveness and graceful-termination
  helpers stay platform-specific.
- `socket.*`: `TcpListener`/`TcpClient` over Asio `acceptor`/`socket` and `read_until`/`write`. No raw
  socket API, `poll`, `select`, or `WSAStartup`.
- `temp_dir.*`: `std::filesystem` plus create-and-retry. No `mkdtemp`, and no platform split.
- `env.*`: `boost::process::env` for child spawns; `_putenv_s`/`setenv` only for the tests that must
  mutate the parent environment to call `Platform::config_directory()`.
- `terminal.*`: `_isatty`/`_fileno` on Windows, unchanged on POSIX.
- `signal.*`: `raise(SIGUSR1)`/`kill(SIGTERM)` on POSIX; a named semaphore or `TerminateProcess` on
  Windows. In the implementation the trigger and the graceful stop share
  `process_posix.cpp`/`process_windows.cpp` with the pid-liveness helpers, because they are the same
  concern (a process operation Boost.Process cannot perform for a process the test did not spawn).

The archive layout stays as described below. The socket and temp-dir code carries no platform split,
and the remaining per-OS files (process, env, terminal, file modes) are small.

## Design: a test-support layer with per-OS implementations

Do not grow the production `Platform` class with test-only process, socket, or temp-dir helpers.
Instead add a small support library used only by the tests. Boost.Process and Boost.Asio do the heavy
lifting, so the library is a thin set of wrappers rather than a reimplementation of `fork`, `pipe`,
and `socket`. This keeps the library API focused and lets the remaining platform-specific code live
in its own file, as requested.

### Layout

```
lib/
  tests/
    support/
      Makefile                  LIBS = libdqvn_testsupport$A and per-OS _CXXFILES
      test_support.h            portable declarations
      process_internal.h        private hooks shared with the per-OS process files
      process_common.cpp        Boost.Process child, capture, wait, terminate (both OSes)
      process_posix.cpp         process_exists/terminate_process/SIGUSR1 via kill(2), /proc
      process_windows.cpp       process_exists/terminate_process via OpenProcess/TerminateProcess
      socket_common.cpp         Boost.Asio TCP wrappers (portable; no raw socket calls, no WSAStartup)
      temp_dir.cpp              std::filesystem temp_directory_path + create-and-retry
      env_posix.cpp             setenv/unsetenv
      env_windows.cpp           _putenv_s
      terminal_posix.cpp        isatty/fileno
      terminal_windows.cpp      _isatty/_fileno
      filemode_posix.cpp        stat/chmod permission helpers
      filemode_windows.cpp      no POSIX mode bits; has_posix_file_modes() false
```

Headers and implementations follow the project's existing pattern: a header declares the
interface, and each platform file implements it. Only one of each pair is listed in
`libdqvn_testsupport_$(OS)_CXXFILES`, so no `#ifdef _WIN32` is needed in most test sources. The
socket code needs no platform split because Boost.Asio already abstracts both socket APIs, and the
temp-dir implementation is portable (`std::filesystem` plus `create_directory` in a retry loop).
The graceful-signal and pid-liveness helpers live in `process_posix.cpp`/`process_windows.cpp`
rather than a separate signal pair, because they are the only process operations Boost.Process
cannot perform for a process the test did not spawn.

### Interface sketch

```cpp
namespace dqvn_test
{
    // Process
    struct CommandResult
    {
        int exit_code = -1;
        std::string out;
        std::string err;
    };

    CommandResult run_command(const std::vector<std::string>& argv,
                              const std::map<std::string, std::string>& env = {});

    class ChildProcess
    {
    public:
        explicit ChildProcess(const std::vector<std::string>& argv);
        ~ChildProcess();
        bool wait_for_output(const std::string& needle, int timeout_ms);
        int wait_exit(int timeout_ms);
        int terminate(int timeout_ms);
        bool running() const;
        long pid() const;
        int exit_code() const;
        const std::string& out() const;
        const std::string& err() const;
    };

    void sleep_ms(int ms);
    bool process_exists(long pid);
    int terminate_process(long pid);   // SIGTERM on POSIX; see below on Windows

    // Sockets
    class TcpListener
    {
    public:
        TcpListener();                 // binds port 0 on loopback
        uint16_t port() const;
        bool accept_one(int timeout_ms);
        std::string recv_line(int timeout_ms);
        void send_all(const std::string& data);
        void close();
    };

    class TcpClient
    {
    public:
        TcpClient(int family, uint16_t port);
        ~TcpClient();
        void send_all(const std::string& data);
        std::string recv_line(int timeout_ms);
        void close();
    };

    int connect_loopback(int family, uint16_t port);
    bool ipv6_loopback_available();
    uint16_t pick_free_port();

    // Temporary directories
    class TempDir
    {
    public:
        explicit TempDir(const std::string& prefix);
        ~TempDir();
        const std::filesystem::path& path() const;
    };

    // Environment
    std::optional<std::string> env_get(const char* name);
    bool env_set(const char* name, const std::string& value);
    bool env_unset(const char* name);
}
```

The sketch had a `raise_diagnostic_trigger(long pid)` here. It was not implemented: the requests a
test makes are the product's own calls now,
`Platform::request_shutdown()`/`request_diagnostic_dump()`/`force_terminate()`, and wrapping them
would add a second name for the same thing. `terminate_process()` remains, because it is not one
call but a request, a wait and an escalation.

The existing `NodeProcess`, `TcpClient`, `FakePeerServer`, `IrcStubServer`, `TempConfigHome`, and
`run_command` in `node/tests` and `client/tests` become thin wrappers over these helpers, or are
deleted in favor of them. The `lib/tests/test_temp_dir.h` helper is replaced by `TempDir` so there
is one implementation instead of two.

### Implementation notes

Most of the mechanics come from Boost, so the per-OS files are small:

- `run_command`/`ChildProcess`: `boost::process::v2::process` with two `boost::asio::readable_pipe`s
  for stdout/stderr, passed as `process_stdio`, driven by an `io_context` on both platforms. A small
  helper builds the child environment from `environment::current()` with the caller's entries
  overlaid, because v2's `process_environment` replaces rather than merges; with no overrides the
  child simply inherits. Boost 1.83's header-only v2 declares `process_environment::on_setup` but
  defines it only in the separate-compilation source, so below 1.86 the wrapper overlays the
  parent's environment for the duration of the spawn and restores it afterwards instead.
  `native_exit_code()` gives the status (normalized to `128 + signal` on POSIX); a failed spawn
  throws rather than reporting `127`. No `fork`, `exec`, `pipe`, `dup2`, `CreatePipe`,
  `CreateProcess`, or `waitpid` remains.
- `terminate()`: `process::terminate()` is `SIGKILL`/`TerminateProcess`. For a graceful `SIGTERM` on
  POSIX, `request_exit()` (or `::kill(pid, SIGTERM)`) is used first, under the platform helper.
  Windows has no cross-process `SIGTERM`; the options remain, in increasing fidelity:
  1. `TerminateProcess` (or `process::terminate()`): immediate, no `goodbye_v1`, no log flush.
  2. `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid)`: only reaches a process that shares a
     console. The foreground node has one; the `DETACHED_PROCESS` daemon does not.
  3. A named semaphore/event (for example `boost::interprocess::named_semaphore`) that the node
     watches and turns into a clean shutdown. This requires a production change (the same mechanism
     proposed for the diagnostic trigger), and is the only option that exercises the real shutdown
     path for a daemon.
  The plan recommended option 1 for the tests initially (the process stops, but the clean-shutdown
  assertion is skipped on Windows) and option 3 when the Windows shutdown path is implemented.
  Option 2 is a possible middle ground for a foreground node on a desktop, but it is fragile under
  CI, where the step may have no console. `docs/archive/windows-portability-and-signals.md` covers the
  production side.
  Option 3 is now implemented: `NodeProcess::stop()`, `ChildProcess::terminate()` and
  `terminate_process()` all ask through `Platform::request_shutdown()`, so Windows stops a node the
  way POSIX does and it exits 0 after running its shutdown path. The 260 exit status is left to the
  case it still describes: a child that had to be hard-killed, which for a dqvn daemon now means the
  request did not reach it.
- `TempDir`: `std::filesystem::temp_directory_path()` plus `create_directory()` in a retry loop. This
  is portable; no `mkdtemp`, no `P_tmpdir` (mingw's is `"\\"`), and no `CreateDirectoryA` wrapper.
- Sockets: `boost::asio::ip::tcp` on both platforms, so no `WSAStartup`, `WSAPoll`, `MSG_NOSIGNAL`,
  or `native_handle` type handling. `read_until` plus a `steady_timer` or nonblocking deadline gives
  the byte-level and line-level control the fake servers need.
- `getaddrinfo`/`freeaddrinfo`/`gai_strerror`: replaced by `ip::tcp::resolver`.
- Terminal detection: no helper is needed, because the product already answers it:
  `Platform::stdout_is_terminal()` is `_isatty(_fileno(stdout))` on Windows and
  `isatty(STDOUT_FILENO)` on POSIX, and the test runners call it like any other library code.  (An
  earlier draft had a support `stdout_is_tty()` for this; it was removed once the platform method
  existed, since two names for one call is one too many.)
- `env_set`/`env_unset`: only needed for the tests that mutate the parent process's environment
  (`Platform::config_directory`, `TZ`). Use `_putenv_s(name, value)`/`_putenv_s(name, "")` on
  Windows and `setenv`/`unsetenv` on POSIX; call `_tzset()` after setting `TZ` on Windows. Empty is
  not the same as unset, so `env_get` should treat empty as unset if a test relies on that
  distinction.
- `request_diagnostic_dump(pid)`: on POSIX, `kill(pid, SIGUSR1)`, whose default disposition
  terminates a process that has not installed the trigger, so the caller must know the target
  installs one. On Windows, raise the event named by
  `WindowsPlatform::trigger_event_name(kTriggerDiagnosticDump, pid)` through a `WindowsNamedEvent`,
  which is exactly the object the node's installed trigger watches; a raise has no default action,
  so a target without the trigger is simply unaffected. Other triggers (shutdown, reload) use their
  own identifiers the same way. The node still logs a failed trigger installation at info rather
  than warn, because on a platform whose trigger is unavailable the warn would be permanent and
  unactionable.
- Pid liveness for the daemonized node: `kill(pid, 0)`/`/proc` on POSIX;
  `OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)` plus `WaitForSingleObject` on
  Windows. Boost.Process cannot wait on a process it did not spawn.

### Build integration

The build framework compiles each `_CXXFILES` entry to `$(OUTDIR)/$@`, so sources outside the
component directory cannot be listed directly (the `libdqvn_config.mk` comments describe the same
limitation for archives). Build the support code as its own static archive instead:

- Add `lib/tests/support/Makefile` following the `libdqvn_config` pattern: `LIBS = libdqvn_testsupport$A`,
  `INCPATH += $(TOPDIR)/lib/include`, and `libdqvn_testsupport_$(OS)_CXXFILES` selecting the per-OS
  implementation files.
- Add `tests/support` to `lib/Makefile`'s `SUBDIRS` (before `tests`), so the archive is built by the
  `libs` target before any test binary links it.
- Add `makefiles/libdqvn_testsupport.mk` (the `libdqvn_crypto.mk` pattern) at
  `LIB_DQVN_TESTSUPPORT`, `LIB_DQVN_TESTSUPPORT_INC` and `LIB_DQVN_TESTSUPPORT_DEP`. In
  `lib/tests/Makefile`, `node/tests/Makefile`, and `client/tests/Makefile`:
  `INCPATH += $(LIB_DQVN_TESTSUPPORT_INC)`, `_LIBS += $(LIB_DQVN_TESTSUPPORT)`, and
  `_DEPS += $(LIB_DQVN_TESTSUPPORT_DEP)`.
- The archive is `.a` on every platform, so the archive path is the same. Its dependencies are
  Boost.Process v2, Boost.Asio and -- since the support layer drives the product's own process
  control -- `libdqvn` plus the C++ standard library.
- **Link order is load-bearing on Windows**: a library must follow whatever uses it, because GNU ld
  scans an archive once, left to right, and pulls a member only when it satisfies a symbol that is
  undefined at that moment. `-ldqvn` is an import library on Windows (`libdqvn.dll.a`, an archive of
  stubs), so the support archive's references to `dqvn::Platform::request_shutdown()` and friends
  cannot pull the matching stubs once `-ldqvn` has been passed. Write
  `$(LIB_DQVN_TESTSUPPORT)` before `$(LIB_DQVN)` in every link line that has both (the three test
  binaries and the node fuzzer do). The Linux and macOS builds link `libdqvn.so`, a shared object
  whose symbols stay available to later inputs, so the wrong order links there and fails only under
  mingw -- which is how this got as far as CI.
- Boost.Process **v2** is used, as the 1.83 floor was raised to provide it. v2 is header-only through
  Boost 1.85 and a compiled library from 1.86 on, so the link flag depends on the installed version.
  `makefiles/lib/boost_process.mk` runs `tools/boost_version.sh` and adds `-lboost_process`
  (`-lboost_process-mt` on MSYS2's `-mt` naming) plus `-lboost_filesystem` (`-mt` on MSYS2) only
  when BOOST_VERSION is 1.86 or later; the flags ride along in `LIB_DQVN_TESTSUPPORT` so every test
  binary that links the archive gets them. With a compiled library it defines
  `BOOST_PROCESS_DYN_LINK` and uses the library's Boost.Filesystem backend; only the header-only
  versions define `BOOST_PROCESS_USE_STD_FS`.
- Alternatively, a header-only `test_support.h` with `#ifdef _WIN32` inline implementations avoids
  the new component. With Boost the remaining code is small, so this is viable; the archive is still
  preferred because it keeps one copy of the platform files out of the three component directories
  and isolates the `-Werror` surface.

## Per-file work

### `lib/tests`

- `test_temp_dir.h`: replace the class with the support `TempDir` (or keep the header as a thin
  alias). Removes `unistd.h`, `mkdtemp`, `P_tmpdir`.
- `test_connection_manager_common.cpp`: use `TempDir`; removes `unistd.h` and `mkdtemp`.
- `test_suite_main.cpp`: use `Platform::stdout_is_terminal()`; removes `unistd.h`, `isatty`,
  `fileno`.
- `test_platform_public_ip.cpp`: replace `setenv`/`unsetenv` with `env_set`/`env_unset`; add a
  Windows branch to `testConfigDirectoryEnv` using `%LOCALAPPDATA%` (the WindowsPlatform reads
  `LOCALAPPDATA`); the TZ-shift half of `testTimegm` stays POSIX-only, because its `tzset()` call is
  a POSIX API;
  `testStrptime` keeps its strict cases, and `WindowsPlatform::strptime` range-checks the fields the
  format names so month 13 and day 40 are rejected as POSIX does.
- `test_platform_diagnostic.cpp`: no change; the Windows branch already asserts the stub throws.
- `test_util_files.cpp`: replace the five `#error` blocks with the privacy policy:
  - `testOwnerOnlyMode` and `testTrySetFilePermissions` now assert `Platform::file_is_private()`
    (mode 0600 on POSIX, an owner-only DACL on Windows) and use the support `make_file_shared()`
    helper to make a file shared and confirm the next write tightens it again.
  - `testDirectoryMode`, `testExistingDirectoryKeepsItsMode`, and
    `testWriteThrowsOnUnwritableDirectory` remain POSIX-only and skip when
    `has_posix_file_modes()` is false, since directory ACLs are out of scope. The name-only and
    atomicity tests stay.
- `test_config.cpp`: the privacy test asserts `Platform::file_is_private()` on both platforms, using
  `make_file_shared()` for the "legacy shared file is tightened" step. The atomic-write and
  config-content tests stay.
- `test_log.cpp`: `testLogFilePermissions` asserts `file_is_private()` plus `make_file_shared()`; the
  directory-mode test stays POSIX-only. The log-content and append tests stay.
- `test_peer_cache.cpp` and `test_client_cache.cpp`: the privacy tests assert `file_is_private()` and
  use `make_file_shared()`; the atomicity tests stay, with the inode assertions under `#ifndef
  _WIN32` (Windows `st_ino` is not a stable file identity; use `GetFileInformationByHandle` only if a
  Windows inode-equivalent is wanted).
- `test_write_queue.cpp`: rewrite `LineReader` on Boost.Asio directly (`socket.non_blocking(true)`
  plus `read_some`/`read_until` with a `steady_timer` deadline) instead of the support wrapper. That
  removes `poll.h`, `sys/socket.h`, and the `native_handle` use.
- `irc-client-harness.cpp`: no change; `boost::asio::signal_set(SIGINT, SIGTERM)` compiles and the
  harness is not run by `make test`.
- `named-event-harness.cpp`: Windows-only helper spawned by `test_platform_diagnostic.cpp`. It
  installs a named event, prints `ready`, and blocks; the test raises the event once, force-
  terminates the harness, and checks the event is gone. The test binary gets the harness path from
  `DQVN_NAMED_EVENT_HARNESS`, defined in `lib/tests/Makefile` the same way `DQVN_NODE_BIN` is.
- `test_platform_storage.cpp` and `test_platform_control.cpp` (T15): the mode assertions skip when
  `has_posix_file_modes()` is false, the socket-path cases are POSIX-only, and the pipe ACL case is
  Windows-only. Note that `dqvn_test::skip()` only records the skip; a test that calls it must
  return immediately, or it runs on and fails on the assertion the skip was meant to avoid.
- `test_message_shard.cpp`: `testShardMaskValidation` and `testShardValueWithinMask` skip on
  Windows. They sweep all 65536 mask values and all 65536 shard values through a node hello, whose
  validation parses a P-384 public key per call; under the Windows CI's full page heap that costs
  minutes (275 s and 514 s measured before the P-384 migration, with Ed25519, against 5 s and 10 s
  on Linux). The rule is still covered on
  Windows by `testInvalidShardRefusedOnTheWire`, and the sweeps run on Linux and macOS.

### `client/tests`

- `test_client.cpp`: delete the local `run_command` and use `dqvn_test::run_command`; replace the
  fake node server with `TcpListener`/`TcpClient`; replace `isatty`/`fileno` with
  `Platform::stdout_is_terminal()`;
  replace `setenv` with `env_set`; remove `fcntl.h`, `netinet/in.h`, `poll.h`, `sys/select.h`,
  `sys/socket.h`, `sys/types.h`, `sys/wait.h`, and `unistd.h`.
- The temp-directory path helpers already use `std::filesystem::temp_directory_path()` and stay.

### `node/tests`

- `test_node_common.h`/`.cpp`:
  - `NodeProcess`: wrap `ChildProcess` (or move the class into the support layer).
  - `TempConfigHome`: wrap `TempDir`.
  - `TcpClient`, `FakePeerServer`, `IrcStubServer`: wrap the support socket classes. The IRC stub
    needs the same line-oriented helpers; keep the protocol logic in the test, only the socket
    primitives move.
  - `connect_loopback`, `pick_free_port`, `ipv6_loopback_available`: support helpers.
  - `process_terminated`, `wait_for_process_gone`: on POSIX keep `kill(pid, 0)` and `/proc`; on
    Windows use `OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)` and
    `WaitForSingleObject(handle, 0)`, with `GetExitCodeProcess(STILL_ACTIVE)`.
  - `usleep`: replace with `sleep_ms`.
  - `drain_until`: use the support `wait_readable` instead of `select`.
  - Remove all the POSIX includes and add `test_support.h`.
- `test_node_main.cpp`: replace `isatty`/`fileno` with `Platform::stdout_is_terminal()`.
- `test_node_tcp.cpp`, `test_node_peer.cpp`, `test_node_cli.cpp`: replace `kill(pid, SIGTERM)` and
  `kill(pid, SIGUSR1)` with the platform's requests. That is done: the suites call
  `dqvn_test::terminate_process()`, which asks through `Platform::request_shutdown()`, and
  `Platform::request_diagnostic_dump()` for the dump, so no test names a signal and none is gated on
  the platform any more.
- `test_node_capacity.cpp`, `test_node_client_cache.cpp`, and the other suites: replace `usleep`
  with `sleep_ms`; no other POSIX calls.
- `dqvn-fuzzer.cpp`: replace raw sockets with the support layer; use `send_all` (no
  `MSG_NOSIGNAL`); replace `usleep` with `sleep_ms`; keep `shutdown(SHUT_RDWR)` and `getaddrinfo`
  behind the socket wrapper. Enable it as `EXES_windows=dqvn-fuzzer.exe` once it compiles; it is not
  run by `make test`.

## Behavioral differences to encode

- **Line endings**: normalize `\r\n` to `\n` in captured child output, or open the child's stdout in
  binary mode. This affects exact-string assertions; `contains()` assertions are unaffected.
- **Kernel error text**: do not assert on what the socket or file layer says about a failure.
  `error_code::message()` is the *system's* text: POSIX reports "Address already in use" and Windows
  reports Winsock's own sentence for the same condition, in whatever language the OS is set to, so a
  test pinned to either wording fails on the other platform (and on a non-English one). Assert what
  the product controls -- its own context string, such as `bind ipv4 acceptor` -- and the property
  the failure establishes, and carry the captured output in the failure message.
  `testSecondNodeCannotBindSamePort` is the worked example: the second node exits 1 with a bind
  failure and the *first* node is still accepting on the port. The codebase compares asio error
  *codes* portably (`ec == boost::asio::error::address_in_use`), so a product message can name the
  condition in text that reads the same everywhere if a test ever needs to assert the cause itself.
- **Pid liveness**: on Windows a pid is not an identity. Reaping a child releases its pid, and the
  next process the system creates can be given it, so `process_exists(pid)` -- which opens the pid
  again and waits on the handle -- can report a child that has exited as still running. A test that
  holds the child asks `ChildProcess::running()` instead, which is answered from the handle it kept;
  `ProcessControlSuite::testForceTerminateStopsRunningNode` asserts the exit status and that handle
  state rather than re-checking the pid. Pid liveness remains the only option for a process the test
  did not spawn (the daemonized node), where the pid comes from the log.
- **Daemon termination**: settled -- the platform request stops a node on every platform, and the
  test support uses it, so `NodeProcess::stop()` asserts exit status 0 unconditionally: a node that
  took the request exits 0, and a non-zero status means the request did not reach it, which is worth
  failing on. `testSignalShutdownSendsGoodbyeV1` runs on both platforms: it asserts the goodbye
  reason through `dqvn_test::shutdown_reason()`, which is the signal name on POSIX and the event
  name on Windows, rather than one platform's string.
- **Diagnostic trigger**: `SIGUSR1` has no Windows equivalent; the Windows trigger is the named
  event described above. `test_platform_diagnostic.cpp` raises it through `WindowsNamedEvent` and
  asserts the handler runs on an io thread, and that a second trigger kind can be installed
  alongside it. The request for a dump goes through the platform
  (`Platform::request_diagnostic_dump()`), so the node's dump test runs on both platforms too, and
  the support layer's `raise_diagnostic_trigger()`/`supports_process_signals()` are gone with it.
- **File privacy**: implemented with a DACL (see the answered open question). `make_file_private`
  replaces the DACL with one entry for the current user and protects it from directory inheritance;
  `file_is_private` requires every access-allowed entry to name that user. `write_file_atomic`
  tightens the temporary before the atomic replace, matching the POSIX `fchmod` order. The privacy
  tests assert `file_is_private()` on both platforms; the directory-mode tests remain POSIX-only.
- **strptime/timegm**: `WindowsPlatform::strptime` uses `std::get_time`, which does not range-check
  the numeric fields. It now validates the fields the format names (month 0-11, day 1-31, hour 0-23,
  minute 0-59, second 0-60), so the strict rejection cases in `testStrptime` ("2026-13-40") pass on
  Windows as they do on POSIX. `WindowsPlatform::timegm`/`gmtime` are implemented arithmetically
  (proleptic Gregorian), because `_mkgmtime`/`_gmtime64_s` only cover 1970-3000 and the signed
  timestamps include pre-epoch QSO dates. The `testTimegm` TZ-shift assertion stays POSIX-only
  because it calls `tzset()`.
- **Config directory env**: `testConfigDirectoryEnv` now has a Windows `%LOCALAPPDATA%` branch; the
  macOS `$HOME/Library/Application Support` branch can follow.
- **IPv6**: Windows supports IPv6 loopback; `ipv6_loopback_available` should work, with
  `WSAECONNREFUSED` and `WSAEACCES` in place of `ECONNREFUSED`/`EACCES`.
- **Timers on an io_context that is never run**: on Windows, constructing a timer starts an
  internal timer thread in its `io_context` on the first timer queue. That thread wakes on a
  waitable timer and posts a wake-up packet to the completion port; if nothing ever calls `run()`
  there is no consumer and the packets accumulate in nonpaged pool. This is upstream Asio issue
  #1772, whose fix (a `wake_pending_` guard, commit 2fbc4930) is not in Boost 1.92.0, the version
  MSYS2 ships. The rule for the tests is therefore: do not construct a timer on a context that will
  not be run (configuration validation uses `IrcClient::validate_config()` instead of constructing
  a client, and the write-queue line reader sleeps rather than creating a timer per poll slice).
  Production uses long-lived `io_context` objects and runs them, so this is a test-harness
  constraint, not a production path.
- **Completion handlers and their buffers**: a completion handler the `io_context` still holds may
  run after the object that armed it is gone. Cancelling a timer or closing a socket only *posts*
  the completion; on Windows IOCP the kernel delivers it asynchronously after the close. Any test
  harness that owns buffers a handler writes into must therefore either keep the operation's
  objects alive or have the handler check a lifetime token first. The IRC mock server uses the same
  `Lifetime` token as `IrcClient`, and waits for its own outstanding completions to retire
  (bounded) before it is destroyed, rather than assuming a fixed slice of wall time is enough.
- **Destroying a timer-bearing io_context on Windows**: an IOCP `io_context` starts a background
  timer thread on the first timer constructed on it, and destroying the context can leave that
  thread running against freed memory. The write faults in
  `win_iocp_io_context::timer_thread_function` and lands in whichever test next creates a timer,
  because Windows recycles the waitable-timer handle; the reported failing test therefore moves
  between runs. This is upstream asio issue #1477, still open, and it is why the test suites never
  destroy a context: `dqvn_test::io_context_for_test()` returns a fresh, deliberately leaked
  context (see `test_support.h`). `lib/tests/asio/timer-thread-teardown.md` has the analysis, a
  standalone reproducer, and the full page heap setup that makes the fault deterministic; full
  page heap is also what the manual Windows CI run enables.
- **Port selection**: `pick_free_port` binds port 0 and reads the assignment back; this is portable.
  The suite process asks it once for the shared `kTestPort` and again wherever a test needs a port of
  its own, so no test depends on a hard-coded or clock-seeded value.

## Rollout plan

1. **Support layer and compile-only pass.** Add `lib/tests/support`, wire it into the three test
   makefiles, and replace every POSIX include or `#error` with the portable helper or an `#ifndef`
   skip. Keep `TESTEXES_windows=` and `EXES_windows=` so CI does not try to run the binaries yet,
   but build them locally in an MSYS2 shell (or add a temporary `make tests` step) to catch
   compile errors. **DONE**
2. **Library tests.** Set `TESTEXES_windows=dqvn-lib-test$E` in `lib/tests/Makefile`. Fix the
   permission-policy tests first; they are the only ones that need a design decision. Run
   `make test` on Windows and compare the count with Linux. **DONE**
3. **Client tests.** Set `TESTEXES_windows=dqvn-client-test$E`. Port the command runner and the
   fake node server; this exercises the process and socket helpers that the node tests also need.
4. **Node tests.** Set `TESTEXES_windows=dqvn-node-test$E`. This is the largest step: process
   capture, daemon termination, the IRC stub, and the diagnostic-dump skip. Split it into the
   CLI/usage suites first, then the TCP/peer suites.
5. **Fuzzer.** Set `EXES_windows=dqvn-fuzzer$E`; it is built but not run.
6. **CI.** Remove `if: runner.os != 'Windows'` from the `make test` step and let the Windows job run
   the suite. Keep the Linux and macOS jobs unchanged.  **DONE**

## Verification

- After each phase, run `make clean && make -j8` and `make test` on Linux; the counts and timing
  should match the pre-port baseline.
- On Windows, run the same in the MSYS2 UCRT64 shell and confirm the suite count and the PASS lines.
  The expected Windows library-suite count is 587, two more than Linux's
  585: `DiagnosticTriggerSuite` registers the same three SIGUSR1 tests on POSIX, and on Windows the
  three named-event equivalents plus one test for several triggers coexisting and one for a named
  event not outliving its process.
  Every other Windows difference is an early return inside a registered test (permission policy,
  directory modes, the TZ-shift block, inode assertions), which still counts as a pass.  The
  environment is Linux-only locally, so the Windows runs happen in CI; see the memory note about
  verifying macOS/Windows through the action.
- Keep the Windows build warning-clean under `-Wall -Wextra -Wpedantic -Werror`. The support layer
  will surface a few mingw-specific warnings (format specifiers, `SOCKET` conversions); fix them
  rather than weakening the flags.
- Do not introduce emdash/endash, trailing whitespace, or CRLF (`.gitattributes` forces LF).

## Open questions -- WITH ANSWERS

- Windows shutdown channel: named semaphore/event (Boost.Interprocess is an option), control
  socket, or `TerminateProcess` for the tests? This determines whether the clean-shutdown and
  diagnostic-dump tests can run on Windows.

  ANSWER: Use a named event with boost.  Make a command line tool to raise the event(s) that will
  ship with the product.  Give it a posix implementation and a windows implementation.  Have the
  posix implementation use signals (SIGTERM, SIGUSR1) and the windows implementation use named
  events.  Set the DACL for process termination to only allow the active user to terminate.  Use the
  correct event namespace.

  STATUS (2026-11-16): the production half of this is in, on the library side. The platform installs
  SIGINT/SIGTERM on POSIX and the `shutdown` named event on Windows, `request_shutdown(pid)` sends
  the request to a pid, `request_diagnostic_dump(pid)` sends the dump request, `force_terminate(pid)`
  is the escalation, and the node uses the triggers instead of wiring `signal_set` itself; see
  "Implemented: the platform shutdown trigger". The test support layer calls the requests too, so
  every test that stops or dumps a node does it the way an operator's tool does, and no test is
  gated on the platform any more. Still to come: the command line tool itself. The DACL and the
  event namespace (`Local\`, current logon session) are already in `WindowsNamedEvent`.

- Minimum Boost version: v1 is the 1.74 floor and works everywhere today. v2 appears in 1.81, is
  header-only through 1.85, and has the needed API by 1.83; 1.86+ requires linking `boost_process`.
  If the floor can move to 1.83 the v2 code is viable; otherwise stay on v1.

  ANSWER: We are switching to boost 1.83.  When you begin to implement this, check the local boost
  version before you start.

- File privacy: implement DACLs in `WindowsPlatform`, or treat the existing stubs as the documented
  behavior and skip the mode assertions?

  ANSWER: Yes, implement this with a DACL so only the active user is able to access the file
  contents.  Ignore directory ACLs to the extent practical.

- Whether to keep the `test_platform_public_ip.cpp` `strptime` strictness tests on Windows, or add a
  separate Windows expectation set for `std::get_time`.

  ANSWER: Keep the strict tests.  If tests fail for now, that's okay.  It can be a TODO for later.

- Whether the support layer should be a top-level `tests` component or a `lib/tests/support`
  subcomponent that only the library tests link; the node and client tests need the same process and
  socket helpers, so a shared top-level component is the leading candidate.

  ANSWER: Create the support layer as a static library in `lib/tests/support/`, and have the node
  and client link against it, similar to how `libdqvn_crypto.a` is pulled in, with a `.mk` file in
  `makefiles/`.  Call the library `libdqvn_testsupport.a`.  Do not make tests for the test support
  library.  Assume all APIs work as documented until proven otherwise.

## References

- `docs/archive/windows-portability-and-signals.md`: production signal and daemon behavior, the
  `signal_set` limits on Windows, and the named-event diagnostic-trigger design.
- Boost.Process v1 (available in 1.74):
  https://www.boost.org/doc/libs/1_74_0/doc/html/process.html
- Boost.Process v2 (1.81+): https://www.boost.org/doc/libs/latest/doc/html/boost_process/v2.html
- Boost.Asio (TCP, resolver, timers, `signal_set`):
  https://www.boost.org/doc/libs/1_74_0/doc/html/boost_asio.html
- Boost.Interprocess (named semaphore/mutex/condition):
  https://www.boost.org/doc/libs/1_74_0/doc/html/interprocess.html
- Microsoft Learn: `CreateProcessA`, `CreatePipe`, `PeekNamedPipe`, `WaitForSingleObject`,
  `GetExitCodeProcess`, `TerminateProcess`, `GenerateConsoleCtrlEvent`, `WSAPoll`, `WSAStartup`,
  `_putenv_s`, `_tzset`, `_mkgmtime`, `_isatty`, `_fileno`.
- mingw-w64 headers: `mkstemp` in `<stdlib.h>`; `mkdtemp` and a usable `P_tmpdir` are absent;
  `P_tmpdir` is `"\\"` in `<stdio.h>`; `WSAPoll`/`POLLIN` in `<winsock2.h>`; `socklen_t` in
  `<ws2tcpip.h>`; `pid_t`/`useconds_t` in `<sys/types.h>`.
