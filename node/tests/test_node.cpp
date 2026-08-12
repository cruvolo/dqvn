// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
//
// Black-box regression tests for the dqvn-node command-line program.
//
// Each test spawns the built node binary (DQVN_NODE_BIN) as a child process,
// captures its stdout, stderr, exit code, and pid, and checks the result.
// The tests exercise the command-line surface (help, version, the
// --debug/--quiet logging switches, the --foreground/--logstderr/--logstdout
// daemon and log routing options, the pid the node logs at startup, and the
// rejection of unknown options, stray positional arguments, and invalid
// option combinations).  Disk-logging tests point XDG_CONFIG_HOME at a
// temporary directory so the node's log file never touches the real user
// config directory.
//
// The child node is expected to find libdqvn.so through the LD_LIBRARY_PATH
// the build framework sets for the test process; the spawned child inherits
// it.

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include <fcntl.h>
#include <sys/select.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cppunit/CompilerOutputter.h>
#include <cppunit/Test.h>
#include <cppunit/TestFailure.h>
#include <cppunit/TestListener.h>
#include <cppunit/TestResult.h>
#include <cppunit/TestResultCollector.h>
#include <cppunit/extensions/HelperMacros.h>
#include <cppunit/extensions/TestFactoryRegistry.h>

namespace
{

// The result of running a command: its exit code, the pid of the spawned
// child, plus the captured stdout/stderr.
struct CommandResult
{
    int exit_code = -1;
    pid_t pid = -1;
    std::string out;
    std::string err;
};

// Run argv (argv[0] is the program path) and capture stdout, stderr, and the
// exit code.  The child's streams are piped and drained concurrently with
// select() so a chatty process cannot deadlock the parent.  A failed exec is
// surfaced as exit code 127 with the reason on stdout.
CommandResult
run_command(const std::vector<std::string>& argv)
{
    std::vector<char*> cargv;
    for (const std::string& arg : argv)
        cargv.push_back(const_cast<char*>(arg.c_str()));
    cargv.push_back(nullptr);

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0)
        throw std::runtime_error("run_command: pipe() failed");

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        throw std::runtime_error("run_command: fork() failed");
    }

    if (pid == 0) {
        // Child: wire stdout/stderr to the pipes, then exec.  On failure report
        // the reason and exit 127 (the convention for "command not found").
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        ::execv(cargv[0], cargv.data());
        const std::string msg =
            "run_command: execv(" + argv[0] + ") failed: " +
            std::strerror(errno) + "\n";
        (void)!::write(STDOUT_FILENO, msg.data(), msg.size());
        ::_exit(127);
    }

    // Parent: close the write ends and drain both pipes nonblocking.
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    ::fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    ::fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

    CommandResult result;
    result.pid = pid;       // the spawned child, for tests that need it
    bool out_open = true;
    bool err_open = true;
    while (out_open || err_open) {
        fd_set rfds;
        FD_ZERO(&rfds);
        int maxfd = -1;
        if (out_open) {
            FD_SET(out_pipe[0], &rfds);
            maxfd = out_pipe[0];
        }
        if (err_open) {
            FD_SET(err_pipe[0], &rfds);
            maxfd = std::max(maxfd, err_pipe[0]);
        }
        if (::select(maxfd + 1, &rfds, nullptr, nullptr, nullptr) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        char buf[4096];
        if (out_open && FD_ISSET(out_pipe[0], &rfds)) {
            const ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
            if (n > 0)
                result.out.append(buf, static_cast<size_t>(n));
            else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
                out_open = false;
        }
        if (err_open && FD_ISSET(err_pipe[0], &rfds)) {
            const ssize_t n = ::read(err_pipe[0], buf, sizeof(buf));
            if (n > 0)
                result.err.append(buf, static_cast<size_t>(n));
            else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
                err_open = false;
        }
    }
    ::close(out_pipe[0]);
    ::close(err_pipe[0]);

    int status = 0;
    ::waitpid(pid, &status, 0);
    if (WIFEXITED(status))
        result.exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status))
        result.exit_code = 128 + WTERMSIG(status);
    return result;
}

// Run the node binary (DQVN_NODE_BIN) with the given arguments.
CommandResult
run_node(const std::vector<std::string>& args)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_NODE_BIN);
    argv.insert(argv.end(), args.begin(), args.end());
    return run_command(argv);
}

bool
contains(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

// A temporary directory, removed on destruction, used to point the node's
// config directory (and thus its default log file) at a scratch location so
// the disk-logging tests never touch the real user config directory.
class TempConfigHome
{
public:
    TempConfigHome()
    {
        const std::string tmpl =
            std::string(P_tmpdir) + "/dqvn-node-test-XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        if (::mkdtemp(buf.data()) == nullptr)
            throw std::runtime_error("TempConfigHome: mkdtemp failed");
        path_ = buf.data();
    }

    ~TempConfigHome()
    {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    const std::string& path() const
    {
        return path_;
    }

private:
    std::string path_;
};

// Run the node with XDG_CONFIG_HOME pointed at `config_home`, then restore the
// previous value of the variable (or unset it) once the node has finished.
CommandResult
run_node_with_config_home(const std::vector<std::string>& args,
                          const std::string& config_home)
{
    const bool had = std::getenv("XDG_CONFIG_HOME") != nullptr;
    const std::string previous =
        had ? std::getenv("XDG_CONFIG_HOME") : std::string();
    ::setenv("XDG_CONFIG_HOME", config_home.c_str(), 1);
    const CommandResult r = run_node(args);
    if (had)
        ::setenv("XDG_CONFIG_HOME", previous.c_str(), 1);
    else
        ::unsetenv("XDG_CONFIG_HOME");
    return r;
}

// Read the whole of `path`, or "" if it does not exist.
std::string
read_file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return "";
    std::ostringstream contents;
    contents << in.rdbuf();
    return contents.str();
}

// Extract the process id from a startup log line like
// "dqvn-node starting (pid 12345)", or -1 if the text carries none.
long
pid_from_log(const std::string& text)
{
    const std::string marker = "(pid ";
    const size_t pos = text.find(marker);
    if (pos == std::string::npos)
        return -1;
    const char* digits = text.c_str() + pos + marker.size();
    char* end = nullptr;
    const long pid = std::strtol(digits, &end, 10);
    if (end == digits)
        return -1;          // no digits followed the marker
    return pid;
}

// Wait up to timeout_ms for `path` to exist and contain `needle`.  Used for
// the daemonized runs, whose log file appears asynchronously.
bool
wait_for_file_contains(const std::string& path,
                       const std::string& needle,
                       int timeout_ms)
{
    const int step_ms = 25;
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += step_ms) {
        if (contains(read_file(path), needle))
            return true;
        ::usleep(static_cast<useconds_t>(step_ms) * 1000);
    }
    return false;
}

} // namespace

// Suite for the top-level command-line surface: usage text and version output.
class UsageSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(UsageSuite);
    CPPUNIT_TEST(testHelpListsOptions);
    CPPUNIT_TEST(testShortHelp);
    CPPUNIT_TEST(testVersionOption);
    CPPUNIT_TEST_SUITE_END();

public:
    void testHelpListsOptions()
    {
        const CommandResult r = run_node({"--help"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "Usage: dqvn-node"));
        for (const char* opt :
             {"--help", "--version", "--debug", "--quiet", "--foreground",
              "--logstderr", "--logstdout"}) {
            CPPUNIT_ASSERT_MESSAGE(std::string("help omits ") + opt,
                                   contains(r.out, opt));
        }
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testShortHelp()
    {
        const CommandResult r = run_node({"-h"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testVersionOption()
    {
        const CommandResult r = run_node({"--version"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "dqvn-node"));
        CPPUNIT_ASSERT(r.err.empty());
    }
};

// Suite for the logging the daemon options configure: by default the node
// daemonizes and logs to a file; --foreground keeps it attached to the
// terminal (logging still to disk unless --logstderr or --logstdout reroutes
// it to the console).  The --debug/--quiet switches set the severity floor.
// The console-routing tests use --foreground so the node does not detach.
class LoggingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(LoggingSuite);
    CPPUNIT_TEST(testDefaultDaemonizesToDisk);
    CPPUNIT_TEST(testForegroundLogsToDisk);
    CPPUNIT_TEST(testForegroundLogstderr);
    CPPUNIT_TEST(testForegroundLogstdout);
    CPPUNIT_TEST(testDebugLowersLogFloor);
    CPPUNIT_TEST(testQuietSuppressesInfo);
    CPPUNIT_TEST(testQuietWinsWhenBothGiven);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultDaemonizesToDisk()
    {
        // Without --foreground the node daemonizes: the invoking process
        // returns immediately with no console output, and the daemon writes to
        // the log file, which appears asynchronously.
        TempConfigHome home;
        const CommandResult r = run_node_with_config_home({}, home.path());
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(r.out.empty());
        CPPUNIT_ASSERT(r.err.empty());
        const std::string log_path =
            home.path() + "/dqvn/logs/dqvn-node.log";
        CPPUNIT_ASSERT_MESSAGE("daemon did not write its log file",
                               wait_for_file_contains(log_path,
                                                      "dqvn-node starting",
                                                      5000));
        // The daemon double-forks away from the invoking child, so the pid in
        // the log cannot be compared to the child's; just require a valid one.
        CPPUNIT_ASSERT(pid_from_log(read_file(log_path)) > 0);
    }

    void testForegroundLogsToDisk()
    {
        // --foreground keeps the node attached, but logging still defaults to
        // the file: the console stays silent.
        TempConfigHome home;
        const CommandResult r =
            run_node_with_config_home({"--foreground"}, home.path());
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(r.out.empty());
        CPPUNIT_ASSERT(r.err.empty());
        const std::string log_path =
            home.path() + "/dqvn/logs/dqvn-node.log";
        CPPUNIT_ASSERT_MESSAGE("node did not write its log file",
                               wait_for_file_contains(log_path,
                                                      "dqvn-node starting",
                                                      2000));
        // In foreground mode the process that writes the log is the child this
        // test spawned, so the logged pid must match exactly.
        CPPUNIT_ASSERT_EQUAL(static_cast<long>(r.pid),
                             pid_from_log(read_file(log_path)));
    }

    void testForegroundLogstderr()
    {
        const CommandResult r = run_node({"--foreground", "--logstderr"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "dqvn-node starting"));
        // The logged pid is the node process's own, which in foreground mode
        // is the child this test spawned.
        CPPUNIT_ASSERT_EQUAL(static_cast<long>(r.pid), pid_from_log(r.err));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testForegroundLogstdout()
    {
        const CommandResult r = run_node({"--foreground", "--logstdout"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "dqvn-node starting"));
        CPPUNIT_ASSERT_EQUAL(static_cast<long>(r.pid), pid_from_log(r.out));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testDebugLowersLogFloor()
    {
        const CommandResult r =
            run_node({"--foreground", "--logstderr", "--debug"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "[debug]"));
        CPPUNIT_ASSERT(contains(r.err, "node debug logging enabled"));
        CPPUNIT_ASSERT_EQUAL(static_cast<long>(r.pid), pid_from_log(r.err));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testQuietSuppressesInfo()
    {
        const CommandResult r =
            run_node({"--foreground", "--logstderr", "--quiet"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(r.err.empty());
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testQuietWinsWhenBothGiven()
    {
        const CommandResult r =
            run_node({"--foreground", "--logstderr", "--quiet", "--debug"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(r.err.empty());
        CPPUNIT_ASSERT(r.out.empty());
    }
};

// Suite for invalid input: unknown options, stray positional arguments, and
// invalid option combinations are rejected with a nonzero exit and a message
// on stderr.
class ErrorSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ErrorSuite);
    CPPUNIT_TEST(testUnknownOption);
    CPPUNIT_TEST(testStrayArgument);
    CPPUNIT_TEST(testStrayArgumentWithDebug);
    CPPUNIT_TEST(testLogstderrRequiresForeground);
    CPPUNIT_TEST(testLogstdoutRequiresForeground);
    CPPUNIT_TEST(testLogstdoutAndLogstderrTogether);
    CPPUNIT_TEST_SUITE_END();

public:
    void testUnknownOption()
    {
        const CommandResult r = run_node({"--frobnicate"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--frobnicate"));
        CPPUNIT_ASSERT(contains(r.err, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testStrayArgument()
    {
        const CommandResult r = run_node({"strayarg"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "unexpected argument"));
        CPPUNIT_ASSERT(contains(r.err, "strayarg"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testStrayArgumentWithDebug()
    {
        // A stray argument is rejected regardless of other options: the check
        // runs before logging is initialized, so no log lines are emitted.
        const CommandResult r = run_node({"--debug", "strayarg"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "unexpected argument"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testLogstderrRequiresForeground()
    {
        // Console log routing only makes sense while the node stays attached;
        // without --foreground it would daemonize into the background.
        const CommandResult r = run_node({"--logstderr"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--logstderr"));
        CPPUNIT_ASSERT(contains(r.err, "--foreground"));
        CPPUNIT_ASSERT(contains(r.err, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testLogstdoutRequiresForeground()
    {
        const CommandResult r = run_node({"--logstdout"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--logstdout"));
        CPPUNIT_ASSERT(contains(r.err, "--foreground"));
        CPPUNIT_ASSERT(r.out.empty());
    }

    void testLogstdoutAndLogstderrTogether()
    {
        // Both console destinations at once is rejected even in foreground
        // mode, where each would otherwise be valid.
        const CommandResult r =
            run_node({"--foreground", "--logstdout", "--logstderr"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--logstdout"));
        CPPUNIT_ASSERT(contains(r.err, "--logstderr"));
        CPPUNIT_ASSERT(contains(r.err, "Usage: dqvn-node"));
        CPPUNIT_ASSERT(r.out.empty());
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(UsageSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(LoggingSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(ErrorSuite);

// Report each test's outcome on stdout as it runs: "PASS <name>" or
// "FAIL <name>".  Detailed failure diagnostics are printed at the end by the
// CompilerOutputter.  Mirrors the library's and client's test suites so they
// share output conventions.
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    VerboseProgressListener()
        : color_(::isatty(::fileno(stdout)) != 0)
    {
    }

    void startTest(CppUnit::Test*) override
    {
        failed_ = false;
    }

    void addFailure(const CppUnit::TestFailure&) override
    {
        failed_ = true;
    }

    void endTest(CppUnit::Test* test) override
    {
        if (color_) {
            // Standard Linux ANSI escapes: 31 = red, 32 = green, 0 = reset.
            const char* status =
                failed_ ? "\033[31;1mFAIL\033[0m" : "\033[32;1mPASS\033[0m";
            std::cout << status << ' ' << test->getName() << std::endl;
        } else {
            std::cout << (failed_ ? "FAIL " : "PASS ")
                      << test->getName() << std::endl;
        }
    }

private:
    bool failed_ = false;
    bool color_ = false;
};

int
main()
{
    CppUnit::Test* suite =
        CppUnit::TestFactoryRegistry::getRegistry().makeTest();

    CppUnit::TestResult controller;
    CppUnit::TestResultCollector result;
    VerboseProgressListener listener;
    controller.addListener(&result);
    controller.addListener(&listener);
    suite->run(&controller);

    CppUnit::CompilerOutputter outputter(&result, std::cerr);
    outputter.write();

    return result.wasSuccessful() ? 0 : 1;
}
