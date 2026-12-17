// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::Log, the Boost.Log facade: severity filtering, the
// optional ISO 8601 timestamps, the stdout/stderr console sink, and the
// optional rotating file sink.

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

#include "Log.h"
#include "Platform.h"
#include "Util.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

// The permission bits of `path`.  The directory-mode assertion is POSIX-only
// (Windows directory ACLs are out of scope); file privacy is asserted with
// Platform::file_is_private() on both platforms.
static unsigned
permission_bits(const std::string& path)
{
    return static_cast<unsigned>(dqvn_test::file_mode_bits(path));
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

// Normalize the platform's record line endings to LF.  Boost.Log writes every
// line break of a record through the sink's std::ostream, and on Windows those
// streams are text mode, so each LF the message carries (the record terminator
// and the line breaks of a multi-line trace record) reaches the file as CRLF.
// A test about a record's content is not about the sink's line convention, so
// it reads the file through this.  A CR that is not part of CRLF is kept: that
// is exactly the bare control character the sanitizer must have removed.
static std::string
normalize_record_newlines(const std::string& contents)
{
    std::string out;
    out.reserve(contents.size());
    for (std::size_t i = 0; i < contents.size(); ++i) {
        if (contents[i] == '\r' && i + 1 < contents.size() && contents[i + 1] == '\n')
            continue;
        out += contents[i];
    }
    return out;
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
    CPPUNIT_TEST(testRecordsAreSanitized);
    CPPUNIT_TEST(testRecordLengthIsCapped);
    CPPUNIT_TEST(testTraceMultilineKeepsLineBreaks);
    CPPUNIT_TEST(testSanitizeLogTextHelper);
    CPPUNIT_TEST(testFlushBeforeInit);
    CPPUNIT_TEST(testFlushFileSink);
    CPPUNIT_TEST(testLogDirectoryPermissions);
    CPPUNIT_TEST(testLogFilePermissions);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    // A unique scratch directory per test, so two test runs on one host (or
    // two users) never share a log file.
    std::unique_ptr<dqvn_test::TempDir> dir_;

    std::string temp_log_dir() const
    {
        return dir_->path().string();
    }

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
    void testRecordsAreSanitized();
    void testRecordLengthIsCapped();
    void testTraceMultilineKeepsLineBreaks();
    void testSanitizeLogTextHelper();
    void testFlushBeforeInit();
    void testFlushFileSink();
    void testLogDirectoryPermissions();
    void testLogFilePermissions();
};

CPPUNIT_TEST_SUITE_REGISTRATION(LogSuite);

void
LogSuite::setUp()
{
    // The test runners raise the pre-init floor to warn so routine info
    // records stay out of the test output.  The guard-sink tests in this
    // suite assert on info records, so run the suite at the library default.
    dqvn::Log::set_preinit_min_severity(dqvn::Severity::info);
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-log-test-");
}

void
LogSuite::tearDown()
{
    dir_.reset();
    dqvn::Log::set_preinit_min_severity(dqvn::Severity::warn);
}

void
LogSuite::testFileSinkSeverityFiltering()
{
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
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file mode bits on this platform");
        return;
    }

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
}

// Boost.Log opens the log file itself with the process umask, so the sink's
// open handler tightens it to owner-only.  A pre-existing group/other-readable
// file must be tightened on the next open, not left readable.
void
LogSuite::testLogFilePermissions()
{
    dqvn::Platform& platform = dqvn::Platform::instance();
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
    CPPUNIT_ASSERT(platform.file_is_private(path));

    // Make it shared, as the old code would have left it, and confirm the next
    // run through the same sink puts it back to owner-only access.
    CPPUNIT_ASSERT(dqvn_test::make_file_shared(path));
    CPPUNIT_ASSERT(!platform.file_is_private(path));

    Log::init(config);
    Log::info() << "second run";
    Log::reset();
    CPPUNIT_ASSERT(platform.file_is_private(path));

    // Both runs' records survive: the open mode is still append.
    const std::string contents = read_file(path);
    CPPUNIT_ASSERT(contents.find("first run") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("second run") != std::string::npos);
}

// Text that comes from the network reaches a record unfiltered at the call
// site (a peer's reason string, error message, or comment is streamed in as
// an ordinary string), so the Log facade itself must make the record safe.
// CR and LF would split or forge a log entry, ESC would drive a terminal,
// NUL and other controls are not text, and bytes >= 0x80 could carry a
// UTF-8-encoded C1 control (0xC2 0x9B is CSI) or a bidi override.  All of
// them become '?', and the record stays one line.
void
LogSuite::testRecordsAreSanitized()
{
    const std::string path = temp_log_dir() + "/sanitized.log";

    Log::Config config;
    config.iso_timestamps = false;
    Log::FileSinkConfig file;
    file.path = path;
    config.file = file;
    Log::init(config);

    std::string untrusted = "a\r\nb";
    untrusted += '\x1b';                 // ESC, the start of a terminal sequence
    untrusted += "c";
    untrusted += std::string("\0d", 2);  // embedded NUL
    untrusted += "\xc2\x9b";             // UTF-8 for U+009B, a C1 CSI
    untrusted += "\xe2\x80\xae";         // UTF-8 for U+202E RIGHT-TO-LEFT OVERRIDE
    untrusted += "e";
    Log::info() << "peer said \"" << untrusted << "\"";

    Log::reset();
    const std::string contents = normalize_record_newlines(read_file(path));

    // CR, LF, ESC, NUL, and the five non-ASCII bytes each become one '?'.
    CPPUNIT_ASSERT(contents.find("peer said \"a??b?c?d?????e\"") != std::string::npos);
    CPPUNIT_ASSERT(contents.find('\r') == std::string::npos);
    CPPUNIT_ASSERT(contents.find('\x1b') == std::string::npos);
    CPPUNIT_ASSERT(contents.find('\0') == std::string::npos);
    // Exactly one line: the terminator the backend adds, and no break from the
    // value.  A forged record cannot exist.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         static_cast<std::size_t>(
                             std::count(contents.begin(), contents.end(), '\n')));
}

// A single record cannot be allowed to grow without bound: a frame may be up
// to a megabyte, and a trace record re-serializes much of it.  A record over
// the cap is cut and marked with "...", so the log line stays readable and
// one peer cannot fill the log with one record.
void
LogSuite::testRecordLengthIsCapped()
{
    const std::string path = temp_log_dir() + "/capped.log";

    Log::Config config;
    config.iso_timestamps = false;
    Log::FileSinkConfig file;
    file.path = path;
    config.file = file;
    Log::init(config);

    Log::info() << std::string(dqvn::kMaxMessageBytes + 500, 'a');

    Log::reset();
    const std::string contents = normalize_record_newlines(read_file(path));

    CPPUNIT_ASSERT(contents.find(std::string(dqvn::kMaxMessageBytes, 'a') + "...")
                   != std::string::npos);
    CPPUNIT_ASSERT(contents.find(std::string(dqvn::kMaxMessageBytes + 1, 'a'))
                   == std::string::npos);
    // "[info] " + the capped message + "..." + the terminator.
    CPPUNIT_ASSERT(contents.size() < dqvn::kMaxMessageBytes + 64);
}

// The trace pretty-printer lays its JSON out over several lines, so it opts
// out of line-break replacement.  Its own line breaks survive, while CR and
// the other controls in it do not, and a normal record still cannot span
// lines.
void
LogSuite::testTraceMultilineKeepsLineBreaks()
{
    const std::string path = temp_log_dir() + "/multiline.log";

    Log::Config config;
    config.iso_timestamps = false;
    config.min_severity = dqvn::Severity::trace;
    Log::FileSinkConfig file;
    file.path = path;
    config.file = file;
    Log::init(config);

    Log::trace_multiline("line one\nline two\rline three\x1b");
    Log::trace() << "single\rline\nbreak";
    Log::reset();
    // The pretty-printed record's own LF breaks reach the file as the
    // platform's line ending; normalize them so the assertion is about the
    // record's content.  A bare CR from the value would survive and fail the
    // assertion below.
    const std::string contents = normalize_record_newlines(read_file(path));

    CPPUNIT_ASSERT(contents.find("line one\nline two?line three?") != std::string::npos);
    CPPUNIT_ASSERT(contents.find("single?line?break") != std::string::npos);
    CPPUNIT_ASSERT(contents.find('\r') == std::string::npos);
    CPPUNIT_ASSERT(contents.find('\x1b') == std::string::npos);
}

// The sanitizer's rules at the edges: printable ASCII passes through, a line
// break (and only a line break) may be kept, all other bytes become '?', and
// the cap keeps exactly max_length bytes before the marker.  A value exactly
// at the cap is not marked as truncated.
void
LogSuite::testSanitizeLogTextHelper()
{
    using dqvn::sanitize_log_text;
    CPPUNIT_ASSERT_EQUAL(std::string("plain ASCII 123!~"),
                         sanitize_log_text("plain ASCII 123!~"));
    CPPUNIT_ASSERT_EQUAL(std::string("a?b?c"), sanitize_log_text("a\rb\nc"));
    CPPUNIT_ASSERT_EQUAL(std::string("a\nb"),
                         sanitize_log_text("a\nb", 0, /*keep_line_breaks=*/true));
    CPPUNIT_ASSERT_EQUAL(std::string("a?b"),
                         sanitize_log_text("a\rb", 0, /*keep_line_breaks=*/true));
    CPPUNIT_ASSERT_EQUAL(std::string("ab..."), sanitize_log_text("abcdef", 2));
    CPPUNIT_ASSERT_EQUAL(std::string("ab"), sanitize_log_text("ab", 2));
    CPPUNIT_ASSERT_EQUAL(std::string(""), sanitize_log_text(""));
}
