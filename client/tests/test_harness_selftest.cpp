// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Harness self-test for the child-process plumbing every black-box test depends
// on.  The library, node and client test binaries spawn a product binary through
// libdqvn_testsupport and capture its stdout and stderr, so a fault in that
// plumbing makes dozens of tests fail at once with an unrelated message.  This
// suite isolates the plumbing, prints the platform facts that explain a fault,
// and fails the run when it finds one the build flags cannot fix.
//
// The failure it was written for: on a Linux userspace newer than its kernel,
// Boost.Process compiles in a pidfd(2) wait because the installed headers know
// SYS_pidfd_open, but a kernel older than 5.3 has no such syscall.  Boost stores
// the failed pidfd as -1 and hands it to Asio's posix descriptor, whose assign()
// throws "Bad file descriptor".  That throw happens while the harness registers
// its own capture pipes, so every spawned child has a closed stdout and dies of
// SIGPIPE on its first write (exit 141).  makefiles/lib/boost_process.mk defines
// BOOST_PROCESS_V2_DISABLE_PIDFD_OPEN on Linux to select the portable waitpid
// path instead; this suite checks that the flags the build chose actually hold.
//
// The suite prints its diagnostics before the first test runs (see the runner),
// so a CI log carries the comparison facts even when every test passes.

#include <boost/asio/detail/config.hpp>
#include <boost/process/v2/detail/config.hpp>
#include <boost/version.hpp>

#include <cstddef>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

#include <cppunit/extensions/HelperMacros.h>

#include <Platform.h>
#include "test_support.h"
#include "libdqvn.h"

// The client binary the rest of the suite spawns, handed in by the Makefile so
// this file needs no copy of that path.
#ifndef DQVN_CLIENT_BIN
#error "DQVN_CLIENT_BIN must be defined by client/tests/Makefile"
#endif

// The compile flags the test-support archive was built with, written by
// lib/tests/support/Makefile.  A stale archive built by another make invocation
// is the one failure a name mismatch in this file cannot detect.
#ifndef DQVN_TESTSUPPORT_BUILD_FLAGS
#error "DQVN_TESTSUPPORT_BUILD_FLAGS must be defined by client/tests/Makefile"
#endif

#if defined(__linux__)
#include <sys/utsname.h>
#endif
#if !defined(_WIN32)
#include <csignal>
#endif

namespace
{

// The handle Boost.Process compiled in, from the macros its own headers export.
// Each has a different wait mechanism and a different failure mode, so the
// diagnostic names the one the build actually selected.
const char*
harness_wait_handle()
{
#if defined(BOOST_PROCESS_V2_PIDFD_OPEN)
    return "pidfd (pidfd_open; needs Linux 5.3 or newer)";
#elif defined(BOOST_PROCESS_V2_PDFORK)
    return "pdfork (FreeBSD)";
#elif defined(BOOST_PROCESS_V2_WINDOWS)
    return "windows process handle";
#else
    return "signal (waitpid + SIGCHLD)";
#endif
}

// The Asio reactor compiled in.
const char*
asio_reactor()
{
#if defined(BOOST_ASIO_HAS_IOCP)
    return "iocp";
#elif defined(BOOST_ASIO_HAS_EPOLL)
    return "epoll";
#elif defined(BOOST_ASIO_HAS_KQUEUE)
    return "kqueue";
#elif defined(BOOST_ASIO_HAS_POLL)
    return "poll";
#else
    return "select";
#endif
}

// Whether the capture pipes' read ends can be registered with this reactor.
// Epoll cannot watch a *regular file*, but a pipe is a perfectly ordinary
// epoll target on every kernel that has epoll, so the reactor name alone says
// nothing about whether capture works.  This is reported as a fact, not
// asserted: the spawn tests below are what actually prove the pipes deliver.

std::string
os_name()
{
    return dqvn::Platform::instance().os_name();
}

std::string
kernel_release()
{
#if defined(__linux__)
    struct utsname u;
    if (::uname(&u) != 0)
        return "(uname failed)";
    return u.release;
#else
    // macOS reports its Darwin release through os_name(); Windows has no
    // single equivalent, so the OS name stands in.
    return dqvn::Platform::instance().os_name();
#endif
}

std::string
compiler_name()
{
#if defined(__clang__)
    return "clang " + std::to_string(__clang_major__) + "." +
           std::to_string(__clang_minor__) + "." +
           std::to_string(__clang_patchlevel__);
#elif defined(__GNUC__)
    return "gcc " + std::to_string(__GNUC__) + "." +
           std::to_string(__GNUC_MINOR__) + "." +
           std::to_string(__GNUC_PATCHLEVEL__);
#elif defined(_MSC_VER)
    return "msvc " + std::to_string(_MSC_VER);
#else
    return "unknown compiler";
#endif
}

// The content of a small text file, or "" when it cannot be read.  Both callers
// need a diagnostic rather than an exception, so a missing file reads empty.
std::string
read_text(const std::string& path)
{
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (f == nullptr)
        return std::string();
    std::string text;
    char buf[4096];
    std::size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0)
        text.append(buf, n);
    std::fclose(f);
    return text;
}

#if defined(__linux__)
std::string
trimmed(std::string s)
{
    const std::size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos)
        return std::string();
    const std::size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}
#endif

void
fact(const std::string& label, const std::string& value)
{
    std::cout << "  " << label << ": " << value << std::endl;
}

// Whether the product binaries would die on a closed stdout.  A process that
// leaves SIGPIPE at its default disposition is killed by a write to a pipe with
// no reader; one that ignores it, or uses MSG_NOSIGNAL on sockets, reports
// EPIPE instead.  Only meaningful on POSIX: Windows has no SIGPIPE.
bool
sigpipe_would_kill_the_client()
{
#if defined(_WIN32)
    return false;
#else
    struct sigaction current {};
    if (::sigaction(SIGPIPE, nullptr, &current) != 0)
        return false;
    // A handler installed with SA_SIGINFO uses the union's sa_sigaction member;
    // one installed without it uses sa_handler (they share storage).  Checking
    // the three-argument pointer is only valid under SA_SIGINFO, hence the
    // branch rather than a single comparison.
    if ((current.sa_flags & SA_SIGINFO) != 0)
        return current.sa_sigaction == nullptr;
    return current.sa_handler == SIG_DFL;
#endif
}

// Run the client with `args`, capturing stdout and stderr the way every other
// test does, and report the outcome.  A signal death normalizes to 128 + signal,
// so a child killed by SIGPIPE reads back as 141.
dqvn_test::CommandResult
run_client(const std::vector<std::string>& args)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_CLIENT_BIN);
    argv.insert(argv.end(), args.begin(), args.end());
    return dqvn_test::run_command(argv, 15000);
}

// Where a capture fault sits, decided by running the same spawn helper on a
// different child:
//
//   harness  -- the harness cannot capture /bin/sh's output either, so no test
//               that spawns anything can pass.  A build-flag or platform fault.
//   client   -- the harness captures /bin/sh fine but not the dqvn client, so
//               the fault is in the client binary or in how its stdout is
//               consumed.  A product fault.
//   none     -- both captured.
//
// /bin/echo is used rather than the client because it exercises only the pipe
// plumbing; it exists on every POSIX platform, and the Windows build skips this
// probe (it has no POSIX pipes to speak of).
enum class CaptureFault { none, harness, client };

#if !defined(_WIN32)
bool
capture_works_for(const char* exe, const std::vector<std::string>& args)
{
    std::vector<std::string> argv;
    argv.push_back(exe);
    argv.insert(argv.end(), args.begin(), args.end());
    const dqvn_test::CommandResult r = dqvn_test::run_command(argv, 15000);
    return r.exit_code == 0 && !r.out.empty();
}
#endif

CaptureFault
classify_capture_fault()
{
#if defined(_WIN32)
    return CaptureFault::none;
#else
    const bool harness_ok = capture_works_for("/bin/echo", {"hello"});
    const bool client_ok = capture_works_for(DQVN_CLIENT_BIN, {"--version"});
    if (harness_ok && client_ok)
        return CaptureFault::none;
    return harness_ok ? CaptureFault::client : CaptureFault::harness;
#endif
}

} // namespace

// Declared by the runner in test_client.cpp and called once before any suite
// runs, so the platform facts appear at the top of a CI log whether or not the
// self-test passes.  Defined here rather than in the suite so the output comes
// even when CppUnit stops early on a fatal error.
void
harness_print_diagnostics()
{
    std::cout << "harness self-test diagnostics:" << std::endl;
    fact("os", os_name());
    fact("kernel", kernel_release());
    fact("compiler", compiler_name());
    fact("boost", std::to_string(BOOST_VERSION));
    fact("asio reactor", asio_reactor());
    fact("process wait handle", harness_wait_handle());
#if defined(BOOST_PROCESS_V2_DISABLE_PIDFD_OPEN)
    fact("BOOST_PROCESS_V2_DISABLE_PIDFD_OPEN", "defined (portable waitpid path)");
#else
    fact("BOOST_PROCESS_V2_DISABLE_PIDFD_OPEN", "not defined");
#endif
#if defined(BOOST_PROCESS_DYN_LINK)
    fact("BOOST_PROCESS_DYN_LINK", "defined (compiled Boost.Process)");
#else
    fact("BOOST_PROCESS_DYN_LINK", "not defined");
#endif
#if defined(BOOST_PROCESS_USE_STD_FS)
    fact("BOOST_PROCESS_USE_STD_FS", "defined");
#else
    fact("BOOST_PROCESS_USE_STD_FS", "not defined");
#endif
    fact("client killed by a closed stdout",
         sigpipe_would_kill_the_client() ? "yes (SIGPIPE default disposition)"
                                         : "no");

    // Rebuild safety: the archive was built by a different make invocation than
    // this file, so its recorded flags are the only way to see a mismatch.
    const std::string recorded = read_text(DQVN_TESTSUPPORT_BUILD_FLAGS);
    if (recorded.empty()) {
        fact("test-support build flags", "(not found at " +
                                             std::string(DQVN_TESTSUPPORT_BUILD_FLAGS) + ")");
    } else {
        std::cout << "  test-support build flags:" << std::endl << recorded;
        if (recorded.back() != '\n')
            std::cout << std::endl;
    }

#if defined(__linux__)
    fact("/proc/sys/fs/pipe-max-size", trimmed(read_text("/proc/sys/fs/pipe-max-size")));
    fact("/proc/sys/fs/pipe-user-pages-soft",
         trimmed(read_text("/proc/sys/fs/pipe-user-pages-soft")));
#endif
    std::cout << std::endl;

    std::cout << dqvn::library_build() << "\n";
    std::cout << dqvn::external_library_versions();
}

// Suite: the harness itself.  Registered with the default registry like every
// other suite; the runner prints the diagnostics above before any suite runs,
// so this suite's job is to fail loudly when the capture plumbing is broken.
class HarnessSelfTestSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HarnessSelfTestSuite);
    CPPUNIT_TEST(testSpawnAndCaptureStdout);
    CPPUNIT_TEST(testClientSurvivesCapturedStdout);
    CPPUNIT_TEST(testCaptureFaultIsLocalised);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSpawnAndCaptureStdout()
    {
        // The child must exit normally AND its stdout must arrive.  A zero exit
        // with zero bytes is the failure the suite exists to catch.
        const dqvn_test::CommandResult r = run_client({"--version"});
        CPPUNIT_ASSERT_EQUAL_MESSAGE("the client exited abnormally, not 0",
                                     0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE("the client wrote nothing to the captured stdout",
                               !r.out.empty());
        CPPUNIT_ASSERT_MESSAGE("the captured stdout is not the client's --version",
                               r.out.find("dqvn-client") != std::string::npos);
    }

    void testClientSurvivesCapturedStdout()
    {
        // A command that writes a fatal log line to stdout: the write that meets
        // the closed pipe in the failure case.  If the client's stdout could not
        // be captured, say so once, here, instead of in a dozen unrelated tests.
        // The callsign has no callsign characters, so the client stops before it
        // signs anything and reports why; nothing has to be on disk for it.
        const dqvn_test::CommandResult r = run_client(
            {"submission", "--no-discovery", "--quiet", "--mycall", "!!!",
             "--theircall", "W2DEF", "--utctime", "2026-04-10T12:01:00Z",
             "--mode", "SSB", "--band", "20m"});
        if (sigpipe_would_kill_the_client()) {
            CPPUNIT_ASSERT_MESSAGE(
                "the client was killed by a closed stdout (exit 141 = SIGPIPE);"
                " the capture pipe has no reader.  See the diagnostics above,"
                " and testCaptureFaultIsLocalised for whether the harness or the"
                " client is at fault.",
                r.exit_code != 141);
        }
        // Either way the client must have reached its own error path and
        // reported it, which is what the functional tests rely on.
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "the client did not run its own error path when its stdout was"
            " captured (exit " + std::to_string(r.exit_code) + ")",
            1, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE("the client's fatal message did not arrive",
                               r.out.find("holds no callsign character") != std::string::npos);
    }

    void testCaptureFaultIsLocalised()
    {
        // The important distinction when several suites fail at once: is the
        // harness unable to capture any child, or is this one binary special?
        // The first is a build-flag or platform fault; the second is a product
        // fault, and the functional tests' failures are then the real signal.
        //
        // The pidfd fault of Linux kernels older than 5.3 does not reach macOS:
        // its Boost.Process selects the plain signal handle (no pidfd, no
        // pdfork) and Asio selects kqueue, so a macOS capture failure points
        // somewhere else.  The diagnostics above name both, which is what makes
        // the two platforms comparable in one log.
        switch (classify_capture_fault()) {
        case CaptureFault::none:
            return;
        case CaptureFault::harness:
            CPPUNIT_FAIL(
                "the harness cannot capture even /bin/echo, so every test that"
                " spawns a child will fail whatever the child does.  This is a"
                " platform or build-flag fault; compare the wait handle and"
                " reactor in the diagnostics above with a platform where the"
                " suite passes.");
        case CaptureFault::client:
            CPPUNIT_FAIL(
                "the harness captures /bin/echo but not the dqvn client: the"
                " fault is in the client binary or in how it consumes its"
                " stdout, not in the harness.  Run the same command by hand with"
                " stdout redirected to a file to confirm.");
        }
    }
};

// Registered without a name so it joins the default suite every other suite
// registers with; a named registry is a separate tree that makeTest() does not
// include unless it is explicitly added.
CPPUNIT_TEST_SUITE_REGISTRATION(HarnessSelfTestSuite);
