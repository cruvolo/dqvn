// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Test runner and minimal suites: SmokeSuite (harness verification) and
// UtilSuite (random_alphanumeric).  Every test binary links libdqvn.so; the
// runner prints a PASS/FAIL line per test, exits nonzero on any failure.

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <set>
#include <sstream>
#include <string>

#include "libdqvn.h"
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
    CPPUNIT_TEST(testCppunitHarness);
    CPPUNIT_TEST_SUITE_END();

public:
    void testLibraryVersion();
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
SmokeSuite::testCppunitHarness()
{
    // Trivial checks that the harness itself is wired up correctly.
    CPPUNIT_ASSERT(true);
    CPPUNIT_ASSERT_EQUAL(4, 2 + 2);
    std::string greeting = "hello" + std::string(" world");
    CPPUNIT_ASSERT(greeting == "hello world");
}

// ---------------------------------------------------------------------------
// UtilSuite: random_alphanumeric() utility
// ---------------------------------------------------------------------------

class UtilSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(UtilSuite);
    CPPUNIT_TEST(testRandomAlphanumericLength);
    CPPUNIT_TEST(testRandomAlphanumericFirstCharIsLetter);
    CPPUNIT_TEST(testRandomAlphanumericAllAlnum);
    CPPUNIT_TEST(testRandomAlphanumericNonDeterministic);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRandomAlphanumericLength();
    void testRandomAlphanumericFirstCharIsLetter();
    void testRandomAlphanumericAllAlnum();
    void testRandomAlphanumericNonDeterministic();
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

// ---------------------------------------------------------------------------
// Test runner
// ---------------------------------------------------------------------------

// Prints one line per test as it completes: the test's duration in seconds (three
// decimals, right-aligned on the decimal point), its PASS/FAIL status, and the
// test name.  The status is colored green/red when stdout is a terminal
// (standard ANSI escapes; plain text when piped).  The framework calls endTest
// even when a test fails, so the status is reliable.  Detailed failure
// diagnostics are printed separately in main().
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    VerboseProgressListener()
        : color_(dqvn_test::stdout_is_tty())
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

        // Standard Linux ANSI escapes: 31 = red, 32 = green, 0 = reset.
        const char* status = failed_ ? "\033[31;1mFAIL\033[0m" : "\033[32;1mPASS\033[0m";
        if (!color_) {
            status = failed_ ? "FAIL" : "PASS";
        }

        // The duration column is 7 wide: three decimals plus three integer
        // digits ("999.999"), which is past any test's runtime, so every line's
        // decimal point lines up.  A local stream carries the fixed-point
        // formatting so it does not linger on std::cout for later output.
        std::ostringstream duration;
        duration << std::fixed << std::setprecision(3) << std::setw(7) << seconds;

        std::cout << '[' << status << "] " << duration.str() << 's'
                  << ' ' << test->getName() << std::endl;
    }

private:
    bool failed_ = false;
    bool color_ = false;
    std::chrono::steady_clock::time_point start_;
};

int
main(void)
{
    CppUnit::TestResult controller;
    CppUnit::TestResultCollector result;
    controller.addListener(&result);

    VerboseProgressListener progress;
    controller.addListener(&progress);

    CppUnit::Test *suite = CppUnit::TestFactoryRegistry::getRegistry().makeTest();
    suite->run(&controller);

    // Footer from cppunit itself: "OK (n)" on success, or the full
    // "!!!FAILURES!!!" block with file/line/expression details on failure.
    std::cout << std::endl;
    CppUnit::CompilerOutputter outputter(&result, std::cerr);
    outputter.write();

    delete suite;
    return result.wasSuccessful() ? 0 : 1;
}
