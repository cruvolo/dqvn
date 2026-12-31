// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Test runner and minimal suites: SmokeSuite (harness verification) and
// UtilSuite (random_alphanumeric, read_file).  Every test binary links
// libdqvn.so; the runner prints a PASS/FAIL/SKIP line per test, exits nonzero
// on any failure.

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>

#include "Log.h"
#include "libdqvn.h"
#include "Platform.h"
#include "Util.h"
#include "test_support.h"

#include <cppunit/CompilerOutputter.h>
#include <cppunit/Test.h>
#include <cppunit/TestListener.h>
#include <cppunit/TestResult.h>
#include <cppunit/TestResultCollector.h>
#include <cppunit/extensions/HelperMacros.h>
#include <cppunit/extensions/TestFactoryRegistry.h>

class SmokeSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SmokeSuite);
    CPPUNIT_TEST(testLibraryVersion);
    CPPUNIT_TEST(testExternalLibraryVersions);
    CPPUNIT_TEST(testCppunitHarness);
    CPPUNIT_TEST_SUITE_END();

public:
    void testLibraryVersion();
    void testExternalLibraryVersions();
    void testCppunitHarness();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SmokeSuite);

void
SmokeSuite::testLibraryVersion()
{
    // The test binary must actually reference a libdqvn symbol; otherwise the
    // linker's --as-needed flag would drop the -ldqvn dependency and this test
    // would not exercise linking and loading the library at all.
    const char *version = dqvn::library_version();
    CPPUNIT_ASSERT(version != nullptr);
    CPPUNIT_ASSERT(std::string(version).size() > 0);
}

void
SmokeSuite::testExternalLibraryVersions()
{
    // The version report names every external library the library uses and
    // gives a compiled-against version for each.  Only the libraries that
    // report a runtime version carry a linked clause; the header-only library
    // and the libraries without a runtime version query do not.
    const std::string versions = dqvn::external_library_versions();
    CPPUNIT_ASSERT(versions.rfind("external libraries:\n", 0) == 0);
    struct Expected
    {
        const char* name;
        bool has_linked;
    };
    for (const Expected& expected :
         {Expected{"argon2", false},
          Expected{"boost", false},
          Expected{"expat", true},
          Expected{"nlohmann_json", false},
          Expected{"openssl", true},
          Expected{"zlib", true}}) {
        const std::string prefix =
            std::string("  ") + expected.name + ": compiled against ";
        const std::size_t at = versions.find(prefix);
        CPPUNIT_ASSERT_MESSAGE(std::string("missing version line for ") + expected.name,
                               at != std::string::npos);
        const std::size_t line_end = versions.find('\n', at);
        CPPUNIT_ASSERT(line_end != std::string::npos);
        const std::string line = versions.substr(at, line_end - at);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            std::string("linked clause mismatch for ") + expected.name,
            expected.has_linked,
            line.find(", linked against ") != std::string::npos);
    }
}

void
SmokeSuite::testCppunitHarness()
{
    // Trivial checks that the harness itself is wired up correctly.
    CPPUNIT_ASSERT(true);
    CPPUNIT_ASSERT_EQUAL(4, 2 + 2);
    std::string greeting = "hello" + std::string(" world");
    CPPUNIT_ASSERT(greeting == "hello world");
}

// ---------------------------------------------------------------------------
// UtilSuite: random_alphanumeric() and read_file()
// ---------------------------------------------------------------------------

class UtilSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(UtilSuite);
    CPPUNIT_TEST(testRandomAlphanumericLength);
    CPPUNIT_TEST(testRandomAlphanumericFirstCharIsLetter);
    CPPUNIT_TEST(testRandomAlphanumericAllAlnum);
    CPPUNIT_TEST(testRandomAlphanumericNonDeterministic);
    CPPUNIT_TEST(testReadFileReadsWholeFile);
    CPPUNIT_TEST(testReadFileReadsEmptyFile);
    CPPUNIT_TEST(testReadFileThrowsForMissingFile);
    CPPUNIT_TEST(testReadFileThrowsForDirectory);
    CPPUNIT_TEST(testReadFileFollowsSymlinkToRegularFile);
    CPPUNIT_TEST(testReadFileFollowsSymlinkChain);
    CPPUNIT_TEST(testReadFileThrowsForSymlinkToDirectory);
    CPPUNIT_TEST(testReadFileThrowsForDanglingSymlink);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRandomAlphanumericLength();
    void testRandomAlphanumericFirstCharIsLetter();
    void testRandomAlphanumericAllAlnum();
    void testRandomAlphanumericNonDeterministic();
    void testReadFileReadsWholeFile();
    void testReadFileReadsEmptyFile();
    void testReadFileThrowsForMissingFile();
    void testReadFileThrowsForDirectory();
    void testReadFileFollowsSymlinkToRegularFile();
    void testReadFileFollowsSymlinkChain();
    void testReadFileThrowsForSymlinkToDirectory();
    void testReadFileThrowsForDanglingSymlink();
};

CPPUNIT_TEST_SUITE_REGISTRATION(UtilSuite);

void
UtilSuite::testRandomAlphanumericLength()
{
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), dqvn::random_alphanumeric(0).size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), dqvn::random_alphanumeric(1).size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(8), dqvn::random_alphanumeric(8).size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(16), dqvn::random_alphanumeric(16).size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(64), dqvn::random_alphanumeric(64).size());
}

void
UtilSuite::testRandomAlphanumericFirstCharIsLetter()
{
    for (int i = 0; i < 1000; ++i) {
        const std::string s = dqvn::random_alphanumeric(16);
        CPPUNIT_ASSERT(s.size() == 16);
        const char c = s[0];
        CPPUNIT_ASSERT((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
    }
}

void
UtilSuite::testRandomAlphanumericAllAlnum()
{
    const std::string s = dqvn::random_alphanumeric(256);
    CPPUNIT_ASSERT(s.size() == 256);
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        CPPUNIT_ASSERT((c >= 'a' && c <= 'z') ||
                       (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9'));
    }
}

void
UtilSuite::testRandomAlphanumericNonDeterministic()
{
    // Two consecutive calls should produce different results with overwhelming
    // probability (collision odds for 16-char strings are 1/62^16).
    const std::string a = dqvn::random_alphanumeric(16);
    const std::string b = dqvn::random_alphanumeric(16);
    CPPUNIT_ASSERT(a != b);
}

void
UtilSuite::testReadFileReadsWholeFile()
{
    // The file is larger than the reader's internal buffer and carries every
    // byte value, so the reader must concatenate all of its chunks and must not
    // mistake the short final read at end of file for a read error.
    dqvn_test::TempDir scratch("dqvn-util-read-");
    const std::filesystem::path path = scratch.path() / "whole.bin";

    std::string expected;
    for (int i = 0; i < 10000; ++i)
        expected.push_back(static_cast<char>(i & 0xFF));
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(expected.data(), static_cast<std::streamsize>(expected.size()));
    }

    CPPUNIT_ASSERT_EQUAL(expected, dqvn::read_file(path.string()));
}

void
UtilSuite::testReadFileReadsEmptyFile()
{
    // An empty file must read as an empty string, not as a read error.  This is
    // the regression that pins the fix: `contents << in.rdbuf()` sets failbit
    // when the source contributes no characters, so a fix that threw on the
    // destination stream's state would report every empty file as a failure.
    dqvn_test::TempDir scratch("dqvn-util-read-");
    const std::filesystem::path path = scratch.path() / "empty.bin";
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
    }

    CPPUNIT_ASSERT_EQUAL(std::string(), dqvn::read_file(path.string()));
}

void
UtilSuite::testReadFileThrowsForMissingFile()
{
    dqvn_test::TempDir scratch("dqvn-util-read-");
    const std::filesystem::path path = scratch.path() / "absent.bin";

    bool threw = false;
    try {
        (void)dqvn::read_file(path.string());
    } catch (const std::runtime_error&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);
}

void
UtilSuite::testReadFileThrowsForDirectory()
{
    // A directory path exists and opens for reading, but reading it fails.  The
    // stream layer cannot report that portably -- libstdc++ turns the file
    // buffer's ios_base::failure into badbit, while libc++ silently treats a
    // failed read as end of file -- so read_file rejects non-regular files up
    // front.  The old check missed this: `contents << in.rdbuf()` left `in`
    // good and put failbit on the destination, so read_file returned an empty
    // string and the caller reported a parse error instead of a read error.
    dqvn_test::TempDir scratch("dqvn-util-read-");

    bool threw = false;
    try {
        (void)dqvn::read_file(scratch.path().string());
    } catch (const std::runtime_error&) {
        threw = true;
    }
    CPPUNIT_ASSERT(threw);
}

void
UtilSuite::testReadFileFollowsSymlinkToRegularFile()
{
    // The type check uses std::filesystem::status(), which follows symlinks
    // (stat semantics) rather than symlink_status() (lstat), so a link to a
    // regular file must read as its target.  A test that only ever passed real
    // paths would not notice a check built on symlink_status(), which would
    // reject every symlinked configuration, key, or cache file.
    dqvn_test::TempDir scratch("dqvn-util-read-");
    const std::filesystem::path target = scratch.path() / "target.txt";
    const std::filesystem::path link = scratch.path() / "link.txt";
    {
        std::ofstream out(target, std::ios::binary | std::ios::trunc);
        out << "linked contents\n";
    }
    if (!dqvn_test::create_symlink(target, link)) {
        dqvn_test::skip("this host does not permit creating symbolic links");
        return;
    }

    CPPUNIT_ASSERT_EQUAL(std::string("linked contents\n"), dqvn::read_file(link.string()));
}

void
UtilSuite::testReadFileFollowsSymlinkChain()
{
    // Resolution follows the whole chain, so a link to a link to a file reads
    // the file.  A single-level resolution (a manual readlink, say) would stop
    // at the intermediate link and fail here.
    dqvn_test::TempDir scratch("dqvn-util-read-");
    const std::filesystem::path target = scratch.path() / "target.txt";
    const std::filesystem::path first = scratch.path() / "first.txt";
    const std::filesystem::path second = scratch.path() / "second.txt";
    {
        std::ofstream out(target, std::ios::binary | std::ios::trunc);
        out << "chained contents\n";
    }
    if (!dqvn_test::create_symlink(target, first)) {
        dqvn_test::skip("this host does not permit creating symbolic links");
        return;
    }
    if (!dqvn_test::create_symlink(first, second)) {
        dqvn_test::skip("this host does not permit creating symbolic links");
        return;
    }

    CPPUNIT_ASSERT_EQUAL(std::string("chained contents\n"), dqvn::read_file(second.string()));
}

void
UtilSuite::testReadFileThrowsForSymlinkToDirectory()
{
    // A link to a directory resolves to a directory, so it is rejected up front
    // exactly as the directory itself is, on every platform rather than by
    // whatever the stream layer does with the failed read.
    dqvn_test::TempDir scratch("dqvn-util-read-");
    const std::filesystem::path link = scratch.path() / "dirlink";
    if (!dqvn_test::create_symlink(scratch.path(), link)) {
        dqvn_test::skip("this host does not permit creating symbolic links");
        return;
    }

    bool threw = false;
    try {
        (void)dqvn::read_file(link.string());
    } catch (const std::runtime_error& e) {
        threw = true;
        CPPUNIT_ASSERT(std::string(e.what()).find("not a regular file") != std::string::npos);
    }
    CPPUNIT_ASSERT(threw);
}

void
UtilSuite::testReadFileThrowsForDanglingSymlink()
{
    // A link whose target does not exist reports file_type::not_found with
    // ENOENT also in the error code (both libstdc++ and libc++), so it is the
    // ordinary "cannot open" case.  Testing the error code first would report
    // it as a stat failure instead, which is what this pins.
    dqvn_test::TempDir scratch("dqvn-util-read-");
    const std::filesystem::path link = scratch.path() / "dangling.txt";
    if (!dqvn_test::create_symlink(scratch.path() / "absent.bin", link)) {
        dqvn_test::skip("this host does not permit creating symbolic links");
        return;
    }

    bool threw = false;
    try {
        (void)dqvn::read_file(link.string());
    } catch (const std::runtime_error& e) {
        threw = true;
        CPPUNIT_ASSERT(std::string(e.what()).find("cannot open") != std::string::npos);
    }
    CPPUNIT_ASSERT(threw);
}

// ---------------------------------------------------------------------------
// Test runner
// ---------------------------------------------------------------------------

// Prints one line per test as it completes: the test's duration in seconds (three
// decimals, right-aligned on the decimal point), its PASS/FAIL/SKIP status, and
// the test name.  The status is colored green/red/yellow when stdout is a
// terminal (standard ANSI escapes; plain text when piped).  The framework calls
// endTest even when a test fails, so the status is reliable.  Detailed failure
// diagnostics are printed separately in main().
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    VerboseProgressListener()
        : color_(dqvn::Platform::instance().stdout_is_terminal())
    {
    }

    void startTest(CppUnit::Test *) override
    {
        failed_ = false;
        start_ = std::chrono::steady_clock::now();
    }

    void addFailure(const CppUnit::TestFailure &) override
    {
        failed_ = true;
    }

    void endTest(CppUnit::Test *test) override
    {
        const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start_).count();

        // A skip means the host could not exercise the test, so it is reported
        // separately and does not count as a failure.  A recorded failure
        // outranks it.  The take runs even when the test failed, so the state
        // cannot leak into the next test.
        std::string skip_reason;
        const bool skipped = dqvn_test::take_skip_reason(skip_reason) && !failed_;
        if (skipped)
            ++skipped_;

        // Standard Linux ANSI escapes: 31 = red, 32 = green, 33 = yellow,
        // 0 = reset.
        const char *status;
        if (failed_)
            status = color_ ? "\033[31;1mFAIL\033[0m" : "FAIL";
        else if (skipped)
            status = color_ ? "\033[33;1mSKIP\033[0m" : "SKIP";
        else
            status = color_ ? "\033[32;1mPASS\033[0m" : "PASS";

        // The duration column is 7 wide: three decimals plus three integer
        // digits ("999.999"), which is past any test's runtime, so every line's
        // decimal point lines up.  A local stream carries the fixed-point
        // formatting so it does not linger on std::cout for later output.
        std::ostringstream duration;
        duration << std::fixed << std::setprecision(3) << std::setw(7) << seconds;

        std::cout << '[' << status << "] " << duration.str() << 's'
                  << ' ' << test->getName();
        if (skipped && !skip_reason.empty())
            std::cout << " (" << skip_reason << ')';
        std::cout << std::endl;
    }

    std::size_t skipped() const
    {
        return skipped_;
    }

private:
    bool failed_ = false;
    bool color_ = false;
    std::size_t skipped_ = 0;
    std::chrono::steady_clock::time_point start_;
};

// Select the test named on the command line.  CppUnit names each leaf
// "Suite::testName", the same string the progress listener prints, and
// findTest() accepts that full path (or a suite name to run that suite).
// Returns nullptr when no test has the name.
CppUnit::Test *
find_test_by_name(CppUnit::Test *root, const std::string &name)
{
    try {
        return root->findTest(name);
    } catch (const std::invalid_argument &) {
        return nullptr;
    }
}

int
main(int argc, char *argv[])
{
    if (argc > 2) {
        std::cerr << "usage: " << argv[0] << " [testName]" << std::endl;
        return 2;
    }

    // Quiet in-process library logging to the warn floor, the same floor node
    // and client --quiet sets, so routine info records do not dominate test
    // output.  The LogSuite tests that assert on the pre-init guard sink raise
    // it back to info for their own runs.
    dqvn::Log::set_preinit_min_severity(dqvn::Severity::warn);

    // Durability against a power loss is not something a test can stage, and
    // flushing every checkpoint the suites create to the disk costs far more
    // than the tests themselves; the library's test seam skips the fsync while
    // every write and read-back still goes through the filesystem.
    (void)dqvn_test::env_set("DQVN_TEST_DISABLE_FSYNC", "1");

    CppUnit::Test *suite = CppUnit::TestFactoryRegistry::getRegistry().makeTest();
    CppUnit::Test *selected = suite;
    if (argc == 2) {
        selected = find_test_by_name(suite, argv[1]);
        if (selected == nullptr) {
            std::cerr << argv[0] << ": no test named '" << argv[1] << "'" << std::endl;
            delete suite;
            return 2;
        }
    }

    CppUnit::TestResult controller;
    CppUnit::TestResultCollector result;
    controller.addListener(&result);

    VerboseProgressListener progress;
    controller.addListener(&progress);

    selected->run(&controller);

    // Footer from cppunit itself: "OK (n)" on success, or the full
    // "!!!FAILURES!!!" block with file/line/expression details on failure.
    std::cout << std::endl;
    CppUnit::CompilerOutputter outputter(&result, std::cerr);
    outputter.write();

    if (progress.skipped() > 0) {
        std::cout << "Skipped " << progress.skipped()
                  << " test(s) (see [SKIP] lines)" << std::endl;
    }

    delete suite;
    return result.wasSuccessful() ? 0 : 1;
}
