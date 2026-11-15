# Asio IOCP timer-thread teardown fault on Windows

This note records a defect in Boost.Asio's Windows IOCP timer implementation
that makes the library test suite crash intermittently on Windows.  The defect
is in Asio, not in DQVN; the test suites avoid it by keeping their `io_context`
objects alive for the life of the test process.

The standalone reproducer next to this file is `timer-thread-teardown.cpp`.

## Expected behavior

On Windows, the IOCP backend gives each `io_context` a dedicated timer thread
the first time a timer is constructed on it.  `execution_context::shutdown()`,
called from `io_context::~io_context()`, is documented to run every service's
`shutdown()`, and `win_iocp_io_context::shutdown()` joins that timer thread
before the context is destroyed.  So destroying an `io_context` that owns a
timer should stop the timer thread before any of the context's memory is freed.
The `io_context` destructor is a normal, supported operation; a program that
creates and destroys short-lived contexts should not fault.

## Observed behavior

Destroying such a context can leave the timer thread running after the context
has been freed.  When the thread next wakes it writes `dispatch_required_`
through its captured `io_context_` pointer and faults:

    Thread 817 received signal SIGSEGV, Segmentation fault.
    0x00007ffe2e97eac7 in boost::asio::detail::win_iocp_io_context::
        timer_thread_function::operator() (this=0xaf90ff0)
        at boost/asio/detail/impl/win_iocp_io_context.ipp:73
    73            ::InterlockedExchange(&io_context_->dispatch_required_, 1);
    #1  win_thread::func<win_iocp_io_context::timer_thread_function>::run()
    #2  win_thread_function (arg=0xaf90fd0)

`gdb`'s `thread apply all bt` on the same crash also showed fifteen other timer
threads parked in `SleepEx` at `win_thread_function`'s post-`run()` state, one
per earlier test that had constructed a client.  That is the second part of the
signature: contexts are being torn down while their timer threads are still
alive, not just one unlucky thread.

The fault lands in whichever test happens to create the next timer, because
that is when a new waitable timer is created and armed.  Windows reuses handle
values, so the old thread's `WaitForSingleObject` can be woken by a handle that
now names the new timer, and it then writes through its stale `io_context_`.
That fits the observed timing, though the exact interleaving has not been
isolated.  The important part is that the reported failing test moves between
runs, because it is whichever test is constructing a timer when an old thread
wakes.

Boost 1.92.0's source does contain `timer_thread_.join()` at the end of
`win_iocp_io_context::shutdown()`, so this is not a missing call that one can
see by reading that function.  It behaves as though the join does not complete,
or is not reached, for these contexts; the parked threads visible in the
backtrace are the evidence.  An application cannot control that from outside,
which is why the workaround is to avoid the teardown altogether.

Without page heap the same write lands in freed-but-still-mapped memory, so the
corruption is silent and surfaces later as an unrelated heap fault.  That is
exactly the "failing test moves between runs" symptom this suite has shown.

## How Windows differs from Linux

Linux uses the epoll reactor.  Timers are entries in the reactor's timer heap
and are dispatched by the thread that calls `run()`; no background timer thread
exists, so no thread can outlive the context.  The same test code, same Asio
release and same compiler settings run cleanly on Linux.

Windows IOCP cannot wait on timers from the completion port, so Asio starts a
background thread per context that waits on a waitable timer and posts a
`wake_for_dispatch` packet.  That thread is the object that outlives the
context.  This is also why the Windows cost of a short-lived timer-bearing
context is one thread create/join, while Linux pays nothing comparable.

## Conditions that reproduce it

Observed with:

- Windows (GitHub `windows-2022` runner), MSYS2 UCRT64, mingw-w64 GCC 16.2.
- Boost 1.92.0 (the MSYS2 package).  The same signature is reported upstream on
  1.89 through 1.92.
- Full page heap enabled for the test binaries and for the reproducer
  (`GlobalFlag` = `0x02000000`, `PageHeapFlags` = `0x3` under `Image File
  Execution Options`).  Page heap is what makes the write fault
  deterministically; without it the corruption is silent and the program exits
  normally, which is not a reproduction.  The image name in the registry key
  must be exactly `timer-thread-teardown.exe`; page heap is selected per image,
  so enabling it for the test binaries does not cover the reproducer.
- Repeated creation and destruction of an `io_context` that had a timer
  constructed on it, while the timer thread is alive.  A single context that is
  created, given a timer, never run, and destroyed is usually harmless; the
  fault needs the handle recycling that comes from repeating the cycle, which
  a test suite does dozens of times.

Not reproduced on: Linux (any reactor), and not observed in long-lived
processes where the context is never destroyed, which is the production shape
of the node.  The earlier timer-only version of the standalone program also
exited cleanly on the Windows CI runner; see "Status in CI".  The current
version adds the two ingredients that version lacked, resolver work threads and
pending socket completions, so it is the best standalone reproduction available
outside the harness.

## Reproducer

The program loops 2000 times over the object graph a short-lived test used: create
an `io_context`, construct two long-lived `steady_timer`s (the first starts the
timer thread) plus one short timer, start an async resolve (which starts Asio's
private resolver work threads on Windows) and a loopback TCP connection with a
read and a large write left pending, pump the loop in start/run/stop slices,
then cancel the timers and close the sockets so aborted completions stay
queued, stop the loop, and destroy the context without draining those
completions.  It prints one
`cycle N` line per iteration (flushed), so the last line in a crash log names
the iteration that faulted.

Build and run on Windows in the MSYS2 UCRT64 shell:

    g++ -std=c++17 -O0 -g -o timer-thread-teardown.exe \
        timer-thread-teardown.cpp -lws2_32 -lmswsock -lbcrypt

    # Full page heap for just this image; needs an elevated shell.
    gflags /p /enable timer-thread-teardown.exe /full

    ./timer-thread-teardown.exe
    # If this cycle happens to hit the race: SIGSEGV inside
    # timer_thread_function (gdb: `gdb --args ./timer-thread-teardown.exe`,
    # then `run` and `bt`).  A clean exit is possible; see "Status in CI".

    gflags /p /disable timer-thread-teardown.exe

Without gflags, the two registry values it writes can be set directly under
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution
Options\timer-thread-teardown.exe` (both `REG_DWORD`: `GlobalFlag` =
`0x02000000`, `PageHeapFlags` = `0x3`), then delete the key to clean up.

On Linux the same program needs no extra libraries and should exit 0:

    g++ -std=c++17 -O0 -g -o timer-thread-teardown timer-thread-teardown.cpp
    ./timer-thread-teardown

If the Windows run does not fault after 2000 iterations, raise `kIterations`;
the fault is timing dependent, and page heap plus handle recycling is what makes
it reliable.

## Status in CI

Two manual Windows runs are recorded here.  In the first, page heap did not
cover `timer-thread-teardown.exe` (the registry step named only the test
binaries), so a clean exit carried no information.  In the second, the image was
in the page-heap list and the timer-only program still exited cleanly; that
step did not run under gdb, so page heap engagement was not separately
confirmed.  The current program adds the resolver work threads and the pending
socket completions that the timer-only cycle lacked.  The CI step runs it under
gdb as a diagnostic: gdb prints whether page heap engaged (`Page heap: pid ...
enabled with flags 0x3`) and, if the process faults, the timer thread's stack.
The step does not gate the build on the program faulting.

## Relation to asio bug #1477

The crash is the same one as [asio issue
#1477](https://github.com/chriskohlhoff/asio/issues/1477), "win_iocp_io_context::
timer_thread_function::operator()() Exception".  That report (Boost 1.84, MSVC
2022, Windows 10) shows the same frame, the same source line, and the same
observation that nothing in the stack leads back to application code.  It is
still open, with no diagnosis from the maintainer.  This note adds the parts
that report does not have:

- the specific conditions (page heap plus repeated context churn) that make the
  fault deterministic in CI;
- the Linux comparison, which explains why the same code is clean there;
- the observed count of parked timer threads, which shows the problem is
  teardown of the timer thread, not a one-off bad pointer;
- why the failure moves between tests (handle recycling plus a delayed heap
  symptom when page heap is off).

Issue [#1772](https://github.com/chriskohlhoff/asio/issues/1772) is a
different, also-open defect in the same subsystem: an unrun timer-bearing
context keeps posting wake-up packets.  Its fix (a `wake_pending_` guard,
upstream commit 2fbc4930) is not in Boost 1.92.0 either.  DQVN's tests avoid
that one by not leaving timers on contexts that are never run; this note is
about the teardown fault.

## Workaround used by the test suites

The test suites do not destroy their `io_context` objects.  Each test asks
`dqvn_test::io_context_for_test()` for a fresh, heap-allocated context and
leaks it; the test binary exits shortly after, so the leak is bounded.  A fresh
context per test keeps tests isolated, and not running the destructor removes
the defective teardown path entirely.  Production does the same thing for the
same reason: the node keeps a long-lived context alive for the life of the
process.

The two rules that follow for any new test code:

1. Never let a timer-bearing `io_context` go out of scope.  Use
   `dqvn_test::io_context_for_test()` (from `test_support.h`) instead of a
   stack-local `boost::asio::io_context`.
2. Do not assume that `io_context::stop()` releases anything.  It only stops
   the run loop; the timer thread lives until the context is destroyed, which
   is the operation that faults.