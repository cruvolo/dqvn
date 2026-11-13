// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::Log, the Boost.Log facade: severity filtering, the
// optional ISO 8601 timestamps, the stdout/stderr console sink, and the
// optional rotating file sink.

#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

#include "Log.h"
#include "Platform.h"
#include "test_temp_dir.h"

#include <cppunit/extensions/HelperMacros.h>

#ifndef _WIN32
#include <sys/stat.h>
#endif

// The permission bits of `path`, or 07777 on failure.  Log-file permission
// assertions are POSIX-only: Windows has no mode bits (only the read-only
// attribute), so those tests are compiled out there.
#ifndef _WIN32
static unsigned
permission_bits(const std::string& path)
{
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0)
        return 07777;
    return static_cast<unsigned>(st.st_mode & 07777);
}
#endif

// A throwaway directory for log-file tests under the system temp directory.
static std::string
temp_log_dir()
{
    return (std::filesystem::temp_directory_path() / "dqvn-log-test").string();
}

// Reads a whole file into a string; returns an empty string if it cannot be
// opened (e.g. the file was never created).
static std::string
read_file(const std::string& path)
{
    std::ifstream in(path);
    if (!in)
        return std::string();
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

// Redirects an ostream's buffer for the lifetime of the guard, restoring the
// original on destruction (including when an assertion throws).
class OstreamBufGuard
{
public:
    OstreamBufGuard(std::ostream& os, std::streambuf* buf)
        : os_(os), saved_(os.rdbuf(buf))
    {
    }

    ~OstreamBufGuard()
    {
        os_.rdbuf(saved_);
    }

private:
    std::ostream& os_;
    std::streambuf* saved_;
};

// The LogSuite below uses dqvn::Log heavily, so bring just that one name into
// scope.
using dqvn::Log;

// Tests for dqvn::Log, the Boost.Log facade: severity filtering, the optional
// ISO 8601 timestamps, the stdout/stderr console sink, and the optional
// rotating file sink.
class LogSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(LogSuite);
    CPPUNIT_TEST(testFileSinkSeverityFiltering);
    CPPUNIT_TEST(testIsoTimestampsOn);
    CPPUNIT_TEST(testIsoTimestampsOff);
    CPPUNIT_TEST(testConsoleStdout);
    CPPUNIT_TEST(testConsoleStderr);
    CPPUNIT_TEST(testFileSinkNoRotation);
    CPPUNIT_TEST(testFileSinkRotation);
    CPPUNIT_TEST(testFileSinkMaxFiles);
    CPPUNIT_TEST(testInvalidConfig);
    CPPUNIT_TEST(testResetStopsLogging);
    CPPUNIT_TEST(testBeforeInitLogsToStderr);
    CPPUNIT_TEST(testStringMethods);
    CPPUNIT_TEST(testFlushBeforeInit);
    CPPUNIT_TEST(testFlushFileSink);
    CPPUNIT_TEST(testLogDirectoryPermissions);
    CPPUNIT_TEST(testLogFilePermissions);
    CPPUNIT_TEST_SUITE_END();

public:
    void testFileSinkSeverityFiltering();
    void testIsoTimestampsOn();
    void testIsoTimestampsOff();
    void testConsoleStdout();
    void testConsoleStderr();
    void testFileSinkNoRotation();
    void testFileSinkRotation();
    void testFileSinkMaxFiles();
    void testInvalidConfig();
    void testResetStopsLogging();
    void testBeforeInitLogsToStderr();
    void testStringMethods();
    void testFlushBeforeInit();
    void testFlushFileSink();
    void testLogDirectoryPermissions();
    void testLogFilePermissions();
};

CPPUNIT_TEST_SUITE_REGISTRATION(LogSuite);

void
LogSuite::testFileSinkSeverityFiltering()
{
    std::filesystem::remove_all(temp_log_dir());
    const std::string path = temp_log_dir() + "/filtered.log";

    Log::Config config;
    config.iso_timestamps = false;
    config.min_severity = dqvn::Severity::warn;
    Log::FileSinkConfig file;
    file.path = path;
    config.file = file;
    Log::init(config);

    Log::trace() << "trace dropped";
    Log::debug() << "debug dropped";
    Log::info() << "info dropped";
    Log::warn() << "warning kept";
    Log::error() << "error kept";
    Log::fatal() << "fatal kept";

    // Reset closes the backend so the file is fully flushed before reading.
    Log::reset();
    const std::string contents = read_file(path);

    // Records below the minimum severity are dropped without being formatted.
    CPPUNIT_ASSERT(contents.find("trace dropped") == std::string::npos);
    CPPUNIT_ASSERT(contents.find("debug dropped") == std::string::npos);
    CPPUNIT_ASSERT(contents.find("info dropped") == std::string::npos);
    // Records at or above it carry their severity label.
    CPPUNIT_ASSERT(contents.find("[warn] warning kept") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[error] error kept") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[fatal] fatal kept") != std::string::npos);
}

void
LogSuite::testIsoTimestampsOn()
{
    std::filesystem::remove_all(temp_log_dir());
    const std::string path = temp_log_dir() + "/stamped.log";

    Log::Config config;
    config.iso_timestamps = true;
    Log::FileSinkConfig file;
    file.path = path;
    config.file = file;
    Log::init(config);

    Log::info() << "stamped record";
    Log::reset();

    // e.g. "2026-08-11T19:02:30.413150Z [info] stamped record"
    const std::string contents = read_file(path);
    const std::regex pattern(R"(^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6} \[info\] stamped record)");
    CPPUNIT_ASSERT(std::regex_search(contents, pattern));
}

void
LogSuite::testIsoTimestampsOff()
{
    std::filesystem::remove_all(temp_log_dir());
    const std::string path = temp_log_dir() + "/plain.log";

    Log::Config config;
    config.iso_timestamps = false;
    Log::FileSinkConfig file;
    file.path = path;
    config.file = file;
    Log::init(config);

    Log::info() << "plain record";
    Log::reset();

    // No timestamp: the line begins directly with the severity bracket.
    const std::string contents = read_file(path);
    CPPUNIT_ASSERT(contents.find("[info] plain record") == 0);
}

void
LogSuite::testConsoleStdout()
{
    Log::Config config;
    config.console = Log::Console::Stdout;
    config.iso_timestamps = false;
    Log::init(config);

    std::stringbuf capture;
    OstreamBufGuard guard(std::cout, &capture);
    Log::info() << "to stdout";
    CPPUNIT_ASSERT(capture.str().find("[info] to stdout") != std::string::npos);
}

void
LogSuite::testConsoleStderr()
{
    Log::Config config;
    config.console = Log::Console::Stderr;
    config.iso_timestamps = false;
    Log::init(config);

    std::stringbuf capture;
    OstreamBufGuard guard(std::cerr, &capture);
    Log::info() << "to stderr";
    CPPUNIT_ASSERT(capture.str().find("[info] to stderr") != std::string::npos);
}

void
LogSuite::testFileSinkNoRotation()
{
    std::filesystem::remove_all(temp_log_dir());
    const std::string path = temp_log_dir() + "/single.log";

    Log::Config config;
    config.iso_timestamps = false;
    Log::FileSinkConfig file;
    file.path = path;
    file.rotation_size = 0;     // rotation disabled
    config.file = file;
    Log::init(config);

    for (int i = 0; i < 50; ++i)
        Log::info() << "record " << i;

    Log::reset();

    // With rotation disabled there is exactly one file and nothing was lost.
    int count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(temp_log_dir())) {
        (void)entry;
        ++count;
    }
    CPPUNIT_ASSERT_EQUAL(1, count);
    const std::string contents = read_file(path);
    CPPUNIT_ASSERT(contents.find("record 0") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("record 49") != std::string::npos);
}

void
LogSuite::testFileSinkRotation()
{
    std::filesystem::remove_all(temp_log_dir());
    std::filesystem::create_directories(temp_log_dir());

    Log::Config config;
    config.iso_timestamps = false;
    Log::FileSinkConfig file;
    file.path = temp_log_dir() + "/rot_%N.log";
    file.rotation_size = 256;
    config.file = file;
    Log::init(config);

    // Enough records to force several rotations.
    for (int i = 0; i < 2000; ++i)
        Log::info() << "rotation record " << i << " with padding to grow the file";

    Log::reset();

    // Rotation happened, and no record was lost across the rotated files.
    int count = 0;
    std::string all;
    for (const auto& entry : std::filesystem::directory_iterator(temp_log_dir())) {
        ++count;
        all += read_file(entry.path().string());
    }
    CPPUNIT_ASSERT(count > 1);
    CPPUNIT_ASSERT(all.find("rotation record 0") != std::string::npos);
    CPPUNIT_ASSERT(all.find("rotation record 1999") != std::string::npos);
}

void
LogSuite::testFileSinkMaxFiles()
{
    std::filesystem::remove_all(temp_log_dir());
    std::filesystem::create_directories(temp_log_dir());

    Log::Config config;
    config.iso_timestamps = false;
    Log::FileSinkConfig file;
    file.path = temp_log_dir() + "/max_%N.log";
    file.rotation_size = 256;
    file.max_files = 2;
    config.file = file;
    Log::init(config);

    for (int i = 0; i < 2000; ++i)
        Log::info() << "maxfiles record " << i << " with padding to grow the file";

    Log::reset();

    // The collector prunes old rotated files: far fewer remain than the ~100
    // this volume would otherwise produce, and the newest record survives.
    int count = 0;
    std::string all;
    for (const auto& entry : std::filesystem::directory_iterator(temp_log_dir())) {
        ++count;
        all += read_file(entry.path().string());
    }
    CPPUNIT_ASSERT(count <= 3);
    CPPUNIT_ASSERT(count >= 1);
    CPPUNIT_ASSERT(all.find("maxfiles record 1999") != std::string::npos);
}

void
LogSuite::testInvalidConfig()
{
    Log::Config config;
    Log::FileSinkConfig file;
    file.path = "";             // a file sink requires a non-empty path
    config.file = file;
    CPPUNIT_ASSERT_THROW(Log::init(config), std::invalid_argument);
}

void
LogSuite::testResetStopsLogging()
{
    Log::Config config;
    config.console = Log::Console::Stdout;
    config.iso_timestamps = false;
    Log::init(config);

    // While configured, the record reaches the console...
    std::stringbuf before;
    {
        OstreamBufGuard guard(std::cout, &before);
        Log::info() << "before reset";
    }
    CPPUNIT_ASSERT(before.str().find("before reset") != std::string::npos);

    // ...and reset() drops every configured sink, returning to the guard
    // sink, which writes later records to standard error instead of the
    // console.
    Log::reset();
    std::stringbuf after;
    std::stringbuf after_err;
    {
        OstreamBufGuard guard_out(std::cout, &after);
        OstreamBufGuard guard_err(std::cerr, &after_err);
        Log::info() << "after reset";
    }
    CPPUNIT_ASSERT(after.str().empty());
    CPPUNIT_ASSERT(after_err.str().find("after reset") != std::string::npos);
}

void
LogSuite::testBeforeInitLogsToStderr()
{
    // No init() in this test; reset() first so no sink survives from an
    // earlier test.  Logging before init() is safe: the guard sink writes the
    // record to standard error at or above the pre-init floor, so it never
    // reaches the console.
    Log::reset();
    std::stringbuf capture;
    std::stringbuf capture_err;
    {
        OstreamBufGuard guard_out(std::cout, &capture);
        OstreamBufGuard guard_err(std::cerr, &capture_err);
        Log::info() << "nothing configured";
    }
    CPPUNIT_ASSERT(capture.str().empty());
    CPPUNIT_ASSERT(capture_err.str().find("nothing configured") != std::string::npos);
}

void
LogSuite::testStringMethods()
{
    std::filesystem::remove_all(temp_log_dir());
    const std::string path = temp_log_dir() + "/string.log";

    Log::Config config;
    config.iso_timestamps = false;
    config.min_severity = dqvn::Severity::trace;
    Log::FileSinkConfig file;
    file.path = path;
    config.file = file;
    Log::init(config);

    // Every severity has a string form that logs the whole message.
    Log::trace("string trace");
    Log::debug("string debug");
    Log::info("string info");
    Log::warn("string warn");
    Log::error("string error");
    Log::fatal("string fatal");

    Log::reset();
    const std::string contents = read_file(path);
    CPPUNIT_ASSERT(contents.find("[trace] string trace") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[debug] string debug") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[info] string info") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[warn] string warn") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[error] string error") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("[fatal] string fatal") != std::string::npos);
}

// flush() is called before a fatal exit, which may happen before init() or
// after reset(); it must be safe with no configured sinks.
void
LogSuite::testFlushBeforeInit()
{
    Log::reset();
    CPPUNIT_ASSERT_NO_THROW(Log::flush());

    // A pending pre-init record is flushed without error too.
    Log::info() << "pre-init flush";
    CPPUNIT_ASSERT_NO_THROW(Log::flush());
}

// flush() forces a record to the file sink even when per-record auto-flush is
// off, so the fatal path does not lose the diagnostic that explains the exit.
void
LogSuite::testFlushFileSink()
{
    std::filesystem::remove_all(temp_log_dir());
    const std::string path = temp_log_dir() + "/flush.log";

    Log::Config config;
    config.iso_timestamps = false;
    Log::FileSinkConfig file;
    file.path = path;
    file.auto_flush = false;    // only flush() makes the record durable
    config.file = file;
    Log::init(config);

    Log::info() << "flushed by flush()";
    Log::flush();

    // Read before reset(): the record must already be on disk because flush()
    // pushed it, not because the sink was closed.
    const std::string contents = read_file(path);
    CPPUNIT_ASSERT(contents.find("[info] flushed by flush()") != std::string::npos);
    Log::reset();
}

// The log directory is created 0755 explicitly rather than left to the process
// umask: a directory needs its execute bits to be traversable, and the daemon
// runs with a restrictive umask that would otherwise make it 0700.
void
LogSuite::testLogDirectoryPermissions()
{
#ifndef _WIN32
    // The log directory is created by Log::init (it does not exist yet), so
    // this exercises the mode the library gives it.
    dqvn_test::TempDir scratch("dqvn-log-perm-dir-");
    const std::filesystem::path dir = scratch.path() / "logs";

    Log::Config config;
    config.iso_timestamps = false;
    Log::FileSinkConfig file;
    file.path = (dir / "perm-dir.log").string();
    config.file = file;
    Log::init(config);
    Log::info() << "into a fresh directory";
    Log::reset();

    CPPUNIT_ASSERT(std::filesystem::is_directory(dir));
    CPPUNIT_ASSERT_EQUAL(0755u, permission_bits(dir.string()));
#else
# error "This test needs to be ported to this platform."
#endif
}

// Boost.Log opens the log file itself with the process umask, so the sink's
// open handler tightens it to owner-only.  A pre-existing group/other-readable
// file must be tightened on the next open, not left readable.
void
LogSuite::testLogFilePermissions()
{
#ifndef _WIN32
    dqvn_test::TempDir scratch("dqvn-log-perm-file-");
    const std::string path = (scratch.path() / "perm.log").string();

    Log::Config config;
    config.iso_timestamps = false;
    Log::FileSinkConfig file;
    file.path = path;
    config.file = file;

    Log::init(config);
    Log::info() << "first run";
    Log::reset();
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));

    // Make it world-readable, as the old code would have left it, and confirm
    // the next run through the same sink puts it back to 0600.
    CPPUNIT_ASSERT_EQUAL(0, ::chmod(path.c_str(), 0644));
    CPPUNIT_ASSERT_EQUAL(0644u, permission_bits(path));

    Log::init(config);
    Log::info() << "second run";
    Log::reset();
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));

    // Both runs' records survive: the open mode is still append.
    const std::string contents = read_file(path);
    CPPUNIT_ASSERT(contents.find("first run") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("second run") != std::string::npos);
#else
# error "This test needs to be ported to this platform."
#endif
}
