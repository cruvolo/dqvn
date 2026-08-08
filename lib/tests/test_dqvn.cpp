// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// Unit tests for libdqvn, run via `make test` (cppunit).
//
// This file is the test driver plus the initial smoke suite.  It proves the
// harness works end to end: it compiles under the project's flags, links
// against libdqvn.so, and the runner exits nonzero on any failure so CI fails
// the build.  The crypto/submission suites arrive with the milestone-1 library
// code and register through the same CPPUNIT_TEST_SUITE mechanism.
//
// The driver reports every test by name with a PASS/FAIL status (see
// VerboseProgressListener), prints detailed diagnostics for any failures, then
// exits nonzero on failure.  Additional suites (see Base64Suite and
// BytesSuite) register through the same CPPUNIT_TEST_SUITE mechanism.

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "libdqvn.h"
#include "Base64.h"
#include "Bytes.h"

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

// Byte patterns that map to '+'/'/' and '-'/'_' in the alphabets.  Kept as
// named constants so commas inside the braced lists don't trip the
// CPPUNIT_ASSERT macros.
static const std::vector<uint8_t> FF3{0xFF, 0xFF, 0xFF};
static const std::vector<uint8_t> FBEFBE{0xFB, 0xEF, 0xBE};

// Expected outputs for valid unpadded input whose final group is partial
// (two and three data characters encode one and two bytes respectively).
// Named so commas inside the braced lists don't trip the CPPUNIT_ASSERT
// macros.
static const std::vector<uint8_t> BYTE0{0x00};
static const std::vector<uint8_t> BYTE0_10{0x00, 0x10};

// Expected byte vectors for the dqvn::Bytes tests.  Named so commas inside
// the braced lists don't trip the CPPUNIT_ASSERT macros.
static const std::vector<uint8_t> B61{0x61};
static const std::vector<uint8_t> B6162{0x61, 0x62};
static const std::vector<uint8_t> B616263{0x61, 0x62, 0x63};
static const std::vector<uint8_t> B616162{0x61, 0x61, 0x62};
static const std::vector<uint8_t> B616261{0x61, 0x62, 0x61};
static const std::vector<uint8_t> B0001FF80{0x00, 0x01, 0xFF, 0x80};
static const std::vector<uint8_t> BABCDEF{0xAB, 0xCD, 0xEF};
static const std::vector<uint8_t> BDEADBEEF{0xDE, 0xAD, 0xBE, 0xEF};

// Tests for dqvn::Base64, ported from the POC (dqvn-poc/*.cpp).
class Base64Suite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(Base64Suite);
    CPPUNIT_TEST(testEncodeStdPadded);
    CPPUNIT_TEST(testEncodeUrlsafe);
    CPPUNIT_TEST(testDecodeStd);
    CPPUNIT_TEST(testDecodeUrlsafe);
    CPPUNIT_TEST(testRoundTrip);
    CPPUNIT_TEST(testDecodeInvalidCharacters);
    CPPUNIT_TEST(testDecodeMalformedInput);
    CPPUNIT_TEST(testDecodeIgnoresWhitespace);
    CPPUNIT_TEST_SUITE_END();

public:
    void testEncodeStdPadded();
    void testEncodeUrlsafe();
    void testDecodeStd();
    void testDecodeUrlsafe();
    void testRoundTrip();
    void testDecodeInvalidCharacters();
    void testDecodeMalformedInput();
    void testDecodeIgnoresWhitespace();
};

CPPUNIT_TEST_SUITE_REGISTRATION(Base64Suite);

void
Base64Suite::testEncodeStdPadded()
{
    CPPUNIT_ASSERT_EQUAL(std::string(""), dqvn::Base64::encode_std_padded({}));
    CPPUNIT_ASSERT_EQUAL(std::string("YQ=="), dqvn::Base64::encode_std_padded(dqvn::Bytes::from_string("a")));
    CPPUNIT_ASSERT_EQUAL(std::string("YWI="), dqvn::Base64::encode_std_padded(dqvn::Bytes::from_string("ab")));
    CPPUNIT_ASSERT_EQUAL(std::string("YWJj"), dqvn::Base64::encode_std_padded(dqvn::Bytes::from_string("abc")));
    CPPUNIT_ASSERT_EQUAL(std::string("SGVsbG8sIFdvcmxkIQ=="),
                         dqvn::Base64::encode_std_padded(dqvn::Bytes::from_string("Hello, World!")));
    // Byte values that map to '+' and '/' in the standard alphabet.
    CPPUNIT_ASSERT_EQUAL(std::string("////"), dqvn::Base64::encode_std_padded(FF3));
    CPPUNIT_ASSERT_EQUAL(std::string("++++"), dqvn::Base64::encode_std_padded(FBEFBE));
    // 0x00..0x0F exercises every leading nibble.
    CPPUNIT_ASSERT_EQUAL(std::string("AAECAwQFBgcICQoLDA0ODw=="),
                         dqvn::Base64::encode_std_padded(std::vector<uint8_t>{
                             0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                             0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F}));
}

void
Base64Suite::testEncodeUrlsafe()
{
    CPPUNIT_ASSERT_EQUAL(std::string(""), dqvn::Base64::encode_urlsafe({}));
    CPPUNIT_ASSERT_EQUAL(std::string("YQ"), dqvn::Base64::encode_urlsafe(dqvn::Bytes::from_string("a")));
    CPPUNIT_ASSERT_EQUAL(std::string("YWI"), dqvn::Base64::encode_urlsafe(dqvn::Bytes::from_string("ab")));
    CPPUNIT_ASSERT_EQUAL(std::string("YWJj"), dqvn::Base64::encode_urlsafe(dqvn::Bytes::from_string("abc")));
    // No '=' padding in the URL-safe variant.
    CPPUNIT_ASSERT_EQUAL(std::string("SGVsbG8sIFdvcmxkIQ"),
                         dqvn::Base64::encode_urlsafe(dqvn::Bytes::from_string("Hello, World!")));
    CPPUNIT_ASSERT_EQUAL(std::string("____"), dqvn::Base64::encode_urlsafe(FF3));
    CPPUNIT_ASSERT_EQUAL(std::string("----"), dqvn::Base64::encode_urlsafe(FBEFBE));
}

void
Base64Suite::testDecodeStd()
{
    CPPUNIT_ASSERT(dqvn::Base64::decode("") == std::vector<uint8_t>{});
    CPPUNIT_ASSERT(dqvn::Base64::decode("YQ==") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("YWI=") == dqvn::Bytes::from_string("ab"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("YWJj") == dqvn::Bytes::from_string("abc"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("SGVsbG8sIFdvcmxkIQ==") == dqvn::Bytes::from_string("Hello, World!"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("////") == FF3);
    CPPUNIT_ASSERT(dqvn::Base64::decode("++++") == FBEFBE);
}

void
Base64Suite::testDecodeUrlsafe()
{
    // Missing '=' padding is tolerated, as in the POC.  A partial final group
    // (two or three data characters) still encodes its bytes.
    CPPUNIT_ASSERT(dqvn::Base64::decode("YQ") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("YWI") == dqvn::Bytes::from_string("ab"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("YWJj") == dqvn::Bytes::from_string("abc"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("SGVsbG8sIFdvcmxkIQ") == dqvn::Bytes::from_string("Hello, World!"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("____") == FF3);
    CPPUNIT_ASSERT(dqvn::Base64::decode("----") == FBEFBE);
    CPPUNIT_ASSERT(dqvn::Base64::decode("AB") == BYTE0);
    CPPUNIT_ASSERT(dqvn::Base64::decode("ABC") == BYTE0_10);
}

void
Base64Suite::testRoundTrip()
{
    const std::vector<std::string> samples = {
        "", "a", "ab", "abc", "abcd", "hello", "foobar", "Hello, World!",
        "\x00\x01\x02\x03\x04\x05", "\xFB\xEF\xBE", "\xFF\xFF\xFF",
    };
    for (const std::string& s : samples) {
        const std::vector<uint8_t> data = dqvn::Bytes::from_string(s);
        CPPUNIT_ASSERT(dqvn::Base64::decode(dqvn::Base64::encode_std_padded(data)) == data);
        CPPUNIT_ASSERT(dqvn::Base64::decode(dqvn::Base64::encode_urlsafe(data)) == data);
    }
}

void
Base64Suite::testDecodeInvalidCharacters()
{
    // A string with no valid base64 data at all is rejected, not silently
    // decoded to nothing.  This matters for a network-facing library: garbage
    // from a peer must surface as an error, never be mistaken for a real QSL.
    // (Whitespace-only input is the exception: RFC 4648 whitespace is stripped
    // before validation, so it decodes to nothing rather than throwing — see
    // testDecodeIgnoresWhitespace.)
    const std::vector<std::string> garbage = {
        "!", "#", "%", "%%%%", "$^&*",
    };
    for (const std::string& s : garbage) {
        CPPUNIT_ASSERT_THROW(dqvn::Base64::decode(s), std::invalid_argument);
    }
}

void
Base64Suite::testDecodeMalformedInput()
{
    // Malformed input is rejected with std::invalid_argument rather than being
    // mis-decoded by libcrypto's permissive decoder.
    // An embedded non-alphabet character.
    CPPUNIT_ASSERT_THROW(dqvn::Base64::decode("YQ!"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Base64::decode("YQ=!"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Base64::decode("YQ!="), std::invalid_argument);
    // Data appearing after '=' padding.
    CPPUNIT_ASSERT_THROW(dqvn::Base64::decode("YQ==Z"), std::invalid_argument);
    // Oversized or misaligned padding.
    CPPUNIT_ASSERT_THROW(dqvn::Base64::decode("YQ==="), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Base64::decode("====="), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Base64::decode("YQ="), std::invalid_argument);
    // A single data character cannot encode a byte.
    CPPUNIT_ASSERT_THROW(dqvn::Base64::decode("A"), std::invalid_argument);
    // Whitespace is stripped first; a remaining invalid character still throws.
    CPPUNIT_ASSERT_THROW(dqvn::Base64::decode("Y Q !"), std::invalid_argument);
}

void
Base64Suite::testDecodeIgnoresWhitespace()
{
    // RFC 4648 says implementations may ignore whitespace when decoding.
    // ASCII whitespace is stripped before validation, so it never triggers an
    // error, wherever it appears relative to the data characters.
    CPPUNIT_ASSERT(dqvn::Base64::decode("YQ==") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode(" YQ==") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("YQ ==") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("Y Q") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("Y\nQ==") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("\r\nYQ==\t") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("YQ==\r\n") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("YQ\v==") == dqvn::Bytes::from_string("a"));
    CPPUNIT_ASSERT(dqvn::Base64::decode("YQ\f==") == dqvn::Bytes::from_string("a"));
    // Data split across "lines", as in a PEM- or MIME-style block.
    CPPUNIT_ASSERT(dqvn::Base64::decode("SGVsbG8s\nIFdvcmxkIQ==") == dqvn::Bytes::from_string("Hello, World!"));
    // Whitespace alone carries no data, so it decodes to nothing.
    CPPUNIT_ASSERT(dqvn::Base64::decode("   ") == std::vector<uint8_t>{});
    CPPUNIT_ASSERT(dqvn::Base64::decode("\n") == std::vector<uint8_t>{});
    CPPUNIT_ASSERT(dqvn::Base64::decode("\t\r") == std::vector<uint8_t>{});
}

// Tests for dqvn::Bytes, ported from the POC (dqvn-poc/dqvn_validator.cpp).
class BytesSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(BytesSuite);
    CPPUNIT_TEST(testFromString);
    CPPUNIT_TEST(testToString);
    CPPUNIT_TEST(testStringRoundTrip);
    CPPUNIT_TEST(testToHex);
    CPPUNIT_TEST(testFromHex);
    CPPUNIT_TEST(testHexRoundTrip);
    CPPUNIT_TEST(testFromHexInvalid);
    CPPUNIT_TEST(testConcat);
    CPPUNIT_TEST_SUITE_END();

public:
    void testFromString();
    void testToString();
    void testStringRoundTrip();
    void testToHex();
    void testFromHex();
    void testHexRoundTrip();
    void testFromHexInvalid();
    void testConcat();
};

CPPUNIT_TEST_SUITE_REGISTRATION(BytesSuite);

void
BytesSuite::testFromString()
{
    CPPUNIT_ASSERT(dqvn::Bytes::from_string("") == std::vector<uint8_t>{});
    CPPUNIT_ASSERT(dqvn::Bytes::from_string("a") == B61);
    CPPUNIT_ASSERT(dqvn::Bytes::from_string("ab") == B6162);
    // NUL and high byte values pass through unchanged as data.  The input must
    // be a length-aware std::string: a bare char* literal would truncate at
    // the first NUL.
    const std::string raw("\x00\x01\xFF\x80", 4);
    CPPUNIT_ASSERT(dqvn::Bytes::from_string(raw) == B0001FF80);
}

void
BytesSuite::testToString()
{
    CPPUNIT_ASSERT(dqvn::Bytes::to_string(std::vector<uint8_t>{}) == std::string(""));
    CPPUNIT_ASSERT(dqvn::Bytes::to_string(B616263) == std::string("abc"));
    // Embedded NUL is preserved; the buffer is not treated as a C string.
    CPPUNIT_ASSERT(dqvn::Bytes::to_string(B0001FF80) == std::string("\x00\x01\xFF\x80", 4));
}

void
BytesSuite::testStringRoundTrip()
{
    const std::vector<std::string> samples = {
        "", "a", "abc", "hello", "Hello, World!", "\x00\x01\xFF\x80",
    };
    for (const std::string& s : samples) {
        CPPUNIT_ASSERT(dqvn::Bytes::to_string(dqvn::Bytes::from_string(s)) == s);
    }
}

void
BytesSuite::testToHex()
{
    CPPUNIT_ASSERT_EQUAL(std::string(""), dqvn::Bytes::to_hex(std::vector<uint8_t>{}));
    CPPUNIT_ASSERT_EQUAL(std::string("61"), dqvn::Bytes::to_hex(B61));
    CPPUNIT_ASSERT_EQUAL(std::string("616263"), dqvn::Bytes::to_hex(B616263));
    CPPUNIT_ASSERT_EQUAL(std::string("ffffff"), dqvn::Bytes::to_hex(FF3));
    CPPUNIT_ASSERT_EQUAL(std::string("0001ff80"), dqvn::Bytes::to_hex(B0001FF80));
    CPPUNIT_ASSERT_EQUAL(std::string("deadbeef"), dqvn::Bytes::to_hex(BDEADBEEF));
}

void
BytesSuite::testFromHex()
{
    CPPUNIT_ASSERT(dqvn::Bytes::from_hex("") == std::vector<uint8_t>{});
    CPPUNIT_ASSERT(dqvn::Bytes::from_hex("61") == B61);
    CPPUNIT_ASSERT(dqvn::Bytes::from_hex("616263") == B616263);
    // Upper- and lowercase digits are both accepted, in any mix.
    CPPUNIT_ASSERT(dqvn::Bytes::from_hex("ABCDEF") == BABCDEF);
    CPPUNIT_ASSERT(dqvn::Bytes::from_hex("abcdef") == BABCDEF);
    CPPUNIT_ASSERT(dqvn::Bytes::from_hex("AbCdEf") == BABCDEF);
}

void
BytesSuite::testHexRoundTrip()
{
    const std::vector<uint8_t> samples[] = {
        B61, B6162, B616263, B0001FF80, BDEADBEEF,
    };
    for (const std::vector<uint8_t>& v : samples) {
        CPPUNIT_ASSERT(dqvn::Bytes::from_hex(dqvn::Bytes::to_hex(v)) == v);
    }
}

void
BytesSuite::testFromHexInvalid()
{
    // An odd number of digits cannot describe whole bytes.
    CPPUNIT_ASSERT_THROW(dqvn::Bytes::from_hex("abc"), std::invalid_argument);
    // Characters outside 0-9a-fA-F are rejected.
    CPPUNIT_ASSERT_THROW(dqvn::Bytes::from_hex("61zz"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Bytes::from_hex("0g"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Bytes::from_hex("6!"), std::invalid_argument);
    // Whitespace is not a hex digit.
    CPPUNIT_ASSERT_THROW(dqvn::Bytes::from_hex("6 1"), std::invalid_argument);
}

void
BytesSuite::testConcat()
{
    // concat() takes two arguments, so results are captured in locals before
    // assertion (the CPPUNIT_ASSERT macros take a single argument).
    const std::vector<uint8_t> a_then_b = dqvn::Bytes::concat(B61, B6162);
    CPPUNIT_ASSERT(a_then_b == B616162);
    const std::vector<uint8_t> b_then_a = dqvn::Bytes::concat(B6162, B61);
    CPPUNIT_ASSERT(b_then_a == B616261);
    // Concatenating with an empty buffer is the identity.
    const std::vector<uint8_t> empty_left = dqvn::Bytes::concat(std::vector<uint8_t>{}, B6162);
    CPPUNIT_ASSERT(empty_left == B6162);
    const std::vector<uint8_t> empty_right = dqvn::Bytes::concat(B6162, std::vector<uint8_t>{});
    CPPUNIT_ASSERT(empty_right == B6162);
}

// Prints one line per test as it completes: the test name plus its PASS/FAIL
// status.  The framework calls endTest even when a test fails, so the status
// is reliable.  Detailed failure diagnostics are printed separately in main().
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    void startTest(CppUnit::Test *) override
    {
        failed_ = false;
    }

    void addFailure(const CppUnit::TestFailure &) override
    {
        failed_ = true;
    }

    void endTest(CppUnit::Test *test) override
    {
        std::cout << (failed_ ? "FAIL " : "PASS ") << test->getName() << std::endl;
    }

private:
    bool failed_ = false;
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
