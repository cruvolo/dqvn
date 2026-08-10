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

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "libdqvn.h"
#include "Base64.h"
#include "Bytes.h"
#include "HashProfile.h"
#include "Platform.h"
#include "crypto/Hash.h"
#include "crypto/Sha256.h"

// The other suites call into dqvn with fully qualified names; the
// HashProfileSuite below uses the class heavily, so bring just that one name
// into scope.
using dqvn::HashProfile;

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

// Expected values for HashProfile::defaults(), matching the difficulty ratchet
// in proposal.md ("Hash difficulty ratcheting").
struct ExpectedProfile
{
    const char* salt;
    int first_year;
    int last_year;
    int iterations;
    int memory_mib;
    int parallelism;
};

static const ExpectedProfile kExpectedRatchet[] = {
    {"SALT_LTE_2026_OsF28YVFuHHpraRI", 0, 2026, 2, 512, 4},
    {"SALT_EQ_2027_oc1TA4DMVWazMjFV", 2027, 2027, 3, 512, 4},
    {"SALT_EQ_2028_L4sLluSniFYSSCi3", 2028, 2028, 2, 768, 4},
    {"SALT_EQ_2029_P4AsLNAuKbyhAaRo", 2029, 2029, 3, 768, 4},
    {"SALT_EQ_2030_FxEqCGpc3s8BKx2B", 2030, 2030, 2, 1024, 4},
    {"SALT_EQ_2031_tHxq19Alg4dAS5aC", 2031, 2031, 3, 1024, 4},
};

// Builds a minimal profile for tests that craft their own profile sets.
static HashProfile
make_profile(const std::string& salt, int first_year, int last_year)
{
    HashProfile p;
    p.algorithm = "argon2id";
    p.version = "1.3";
    p.salt = salt;
    p.iterations = 2;
    p.memory_mib = 512;
    p.parallelism = 4;
    p.first_year = first_year;
    p.last_year = last_year;
    return p;
}

// A throwaway config file location under the system temp directory.
static std::string
temp_config_path()
{
    return (std::filesystem::temp_directory_path() / "dqvn-hashprofile-test.json").string();
}

// Writes a config file, used to exercise the load() error paths.
static void
write_config_file(const std::string& path, const std::string& contents)
{
    std::ofstream out(path);
    CPPUNIT_ASSERT(out.is_open());
    out << contents;
    CPPUNIT_ASSERT(out.good());
}

// Tests for dqvn::HashProfile: the difficulty-ratchet profiles from
// proposal.md, date/timestamp lookup, JSON serialization, and the
// $HOME/.config/dqvn/ config-file persistence.
class HashProfileSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashProfileSuite);
    CPPUNIT_TEST(testDefaultsRatchet);
    CPPUNIT_TEST(testGetForDate);
    CPPUNIT_TEST(testGetForDateOutOfRange);
    CPPUNIT_TEST(testGetForDateMalformed);
    CPPUNIT_TEST(testGetForTimestamp);
    CPPUNIT_TEST(testGetForTimestampOutOfRange);
    CPPUNIT_TEST(testGetForYearGap);
    CPPUNIT_TEST(testConfigPath);
    CPPUNIT_TEST(testSaveLoadRoundTrip);
    CPPUNIT_TEST(testSaveCreatesDirectories);
    CPPUNIT_TEST(testLoadMissingFileReturnsDefaults);
    CPPUNIT_TEST(testLoadMalformedConfig);
    CPPUNIT_TEST(testLoadOverlappingRejected);
    CPPUNIT_TEST(testSaveOverlappingRejected);
    CPPUNIT_TEST(testJsonRoundTrip);
    CPPUNIT_TEST(testFromJsonInvalid);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultsRatchet();
    void testGetForDate();
    void testGetForDateOutOfRange();
    void testGetForDateMalformed();
    void testGetForTimestamp();
    void testGetForTimestampOutOfRange();
    void testGetForYearGap();
    void testConfigPath();
    void testSaveLoadRoundTrip();
    void testSaveCreatesDirectories();
    void testLoadMissingFileReturnsDefaults();
    void testLoadMalformedConfig();
    void testLoadOverlappingRejected();
    void testSaveOverlappingRejected();
    void testJsonRoundTrip();
    void testFromJsonInvalid();
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashProfileSuite);

void
HashProfileSuite::testDefaultsRatchet()
{
    const std::vector<HashProfile> defs = HashProfile::defaults();
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(6), defs.size());
    for (size_t i = 0; i < defs.size(); ++i) {
        CPPUNIT_ASSERT_EQUAL(std::string("argon2id"), defs[i].algorithm);
        CPPUNIT_ASSERT_EQUAL(std::string("1.3"), defs[i].version);
        CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[i].salt), defs[i].salt);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].first_year, defs[i].first_year);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].last_year, defs[i].last_year);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].iterations, defs[i].iterations);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].memory_mib, defs[i].memory_mib);
        CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[i].parallelism, defs[i].parallelism);
    }
}

void
HashProfileSuite::testGetForDate()
{
    const std::vector<HashProfile> defs = HashProfile::defaults();
    // The first profile has an open lower bound: any year <= 2026.
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_date("1900-01-01", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_date("2026-01-01", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_date("2026-12-31", defs).salt);
    // Year-only and datetime forms are accepted.
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_date("2026", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[1].salt), HashProfile::get_for_date("2027-12-31T23:59:59Z", defs).salt);
    // Each ratchet year selects its own profile.
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[1].salt), HashProfile::get_for_date("2027-01-01", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[1].salt), HashProfile::get_for_date("2027-05-14", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[2].salt), HashProfile::get_for_date("2028-06-30", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[3].salt), HashProfile::get_for_date("2029-03-15", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[4].salt), HashProfile::get_for_date("2030-10-10", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[5].salt), HashProfile::get_for_date("2031-01-01", defs).salt);
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[5].salt), HashProfile::get_for_date("2031-12-31", defs).salt);
    // The rest of the parameters come along with the selected profile.
    const HashProfile p = HashProfile::get_for_date("2027-05-14", defs);
    CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[1].iterations, p.iterations);
    CPPUNIT_ASSERT_EQUAL(kExpectedRatchet[1].memory_mib, p.memory_mib);
}

void
HashProfileSuite::testGetForDateOutOfRange()
{
    const std::vector<HashProfile> defs = HashProfile::defaults();
    // The ratchet table ends at 2031; later dates have no profile yet.
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2032-01-01", defs), std::out_of_range);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2032", defs), std::out_of_range);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2099-12-31", defs), std::out_of_range);
}

void
HashProfileSuite::testGetForDateMalformed()
{
    const std::vector<HashProfile> defs = HashProfile::defaults();
    // Too short to contain a year.
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("", defs), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("202", defs), std::invalid_argument);
    // The year must be four digits.
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("abc", defs), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("20a7-01-01", defs), std::invalid_argument);
    // Extended format requires '-' after the year; basic format is rejected.
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("20270514", defs), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2027/05/14", defs), std::invalid_argument);
}

void
HashProfileSuite::testGetForTimestamp()
{
    const std::vector<HashProfile> defs = HashProfile::defaults();
    // Timestamps are interpreted as UTC; the UTC year selects the profile.
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_timestamp(1767225600, defs).salt);  // 2026-01-01 00:00:00Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[0].salt), HashProfile::get_for_timestamp(1798761599, defs).salt);  // 2026-12-31 23:59:59Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[1].salt), HashProfile::get_for_timestamp(1798761600, defs).salt);  // 2027-01-01 00:00:00Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[2].salt), HashProfile::get_for_timestamp(1830297600, defs).salt);  // 2028-01-01 00:00:00Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[5].salt), HashProfile::get_for_timestamp(1924992000, defs).salt);  // 2031-01-01 00:00:00Z
    CPPUNIT_ASSERT_EQUAL(std::string(kExpectedRatchet[5].salt), HashProfile::get_for_timestamp(1956527999, defs).salt);  // 2031-12-31 23:59:59Z
}

void
HashProfileSuite::testGetForTimestampOutOfRange()
{
    const std::vector<HashProfile> defs = HashProfile::defaults();
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_timestamp(1956528000, defs), std::out_of_range);  // 2032-01-01 00:00:00Z
}

void
HashProfileSuite::testGetForYearGap()
{
    // A year covered by no profile is allowed (only overlaps are invalid);
    // looking up the missing year then throws.
    std::vector<HashProfile> gapped;
    gapped.push_back(make_profile("GAP_A", 2024, 2026));
    gapped.push_back(make_profile("GAP_B", 2028, 2028));
    CPPUNIT_ASSERT_EQUAL(std::string("GAP_A"), HashProfile::get_for_date("2025-06-01", gapped).salt);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2027-06-01", gapped), std::out_of_range);
}

void
HashProfileSuite::testConfigPath()
{
    // The config lives in the platform configuration directory, which on
    // Linux is $XDG_CONFIG_HOME/dqvn with a $HOME/.config/dqvn fallback (see
    // dqvn::Platform::config_directory()).  Unset XDG_CONFIG_HOME for the
    // duration so the $HOME/.config branch is exercised deterministically;
    // restore both variables afterwards so the environment is unchanged for
    // any later test.
    const bool had_xdg = (std::getenv("XDG_CONFIG_HOME") != nullptr);
    const std::string saved_xdg = had_xdg ? std::string(std::getenv("XDG_CONFIG_HOME")) : std::string();
    const bool had_home = (std::getenv("HOME") != nullptr);
    const std::string saved_home = had_home ? std::string(std::getenv("HOME")) : std::string();

    ::unsetenv("XDG_CONFIG_HOME");  // POSIX; these live in the global namespace, not std
    const char* home = std::getenv("HOME");
    CPPUNIT_ASSERT(home != nullptr);
    const std::string path = HashProfile::config_path();
    CPPUNIT_ASSERT(path.rfind(home, 0) == 0);
    CPPUNIT_ASSERT(path.find("/.config/dqvn/hashprofiles.json") != std::string::npos);

    // Without HOME (and XDG_CONFIG_HOME) the location cannot be determined.
    ::unsetenv("HOME");
    bool threw = false;
    try {
        (void)HashProfile::config_path();
    } catch (const std::runtime_error&) {
        threw = true;
    }

    // Restore the environment before asserting so a failure cannot leak state.
    if (had_xdg) ::setenv("XDG_CONFIG_HOME", saved_xdg.c_str(), 1); else ::unsetenv("XDG_CONFIG_HOME");
    if (had_home) ::setenv("HOME", saved_home.c_str(), 1); else ::unsetenv("HOME");
    CPPUNIT_ASSERT(threw);
}

void
HashProfileSuite::testSaveLoadRoundTrip()
{
    const std::string path = temp_config_path();
    const std::vector<HashProfile> defs = HashProfile::defaults();
    HashProfile::save(defs, path);
    const std::vector<HashProfile> loaded = HashProfile::load(path);
    CPPUNIT_ASSERT_EQUAL(defs.size(), loaded.size());
    for (size_t i = 0; i < defs.size(); ++i) {
        CPPUNIT_ASSERT_EQUAL(defs[i].salt, loaded[i].salt);
        CPPUNIT_ASSERT_EQUAL(defs[i].algorithm, loaded[i].algorithm);
        CPPUNIT_ASSERT_EQUAL(defs[i].version, loaded[i].version);
        CPPUNIT_ASSERT_EQUAL(defs[i].iterations, loaded[i].iterations);
        CPPUNIT_ASSERT_EQUAL(defs[i].memory_mib, loaded[i].memory_mib);
        CPPUNIT_ASSERT_EQUAL(defs[i].parallelism, loaded[i].parallelism);
        CPPUNIT_ASSERT_EQUAL(defs[i].first_year, loaded[i].first_year);
        CPPUNIT_ASSERT_EQUAL(defs[i].last_year, loaded[i].last_year);
    }
    std::filesystem::remove(path);
}

void
HashProfileSuite::testSaveCreatesDirectories()
{
    // save() creates the parent directories for the config file.
    const std::string path =
        (std::filesystem::temp_directory_path() / "dqvn-test-nested" / "sub" / "hp.json").string();
    const std::vector<HashProfile> defs = HashProfile::defaults();
    HashProfile::save(defs, path);
    const std::vector<HashProfile> loaded = HashProfile::load(path);
    CPPUNIT_ASSERT_EQUAL(defs.size(), loaded.size());
    std::filesystem::remove_all(std::filesystem::temp_directory_path() / "dqvn-test-nested");
}

void
HashProfileSuite::testLoadMissingFileReturnsDefaults()
{
    const std::string path =
        (std::filesystem::temp_directory_path() / "dqvn-hashprofile-missing.json").string();
    std::filesystem::remove(path);  // ensure it is absent
    const std::vector<HashProfile> loaded = HashProfile::load(path);
    const std::vector<HashProfile> defs = HashProfile::defaults();
    CPPUNIT_ASSERT_EQUAL(defs.size(), loaded.size());
    CPPUNIT_ASSERT_EQUAL(defs[0].salt, loaded[0].salt);
}

void
HashProfileSuite::testLoadMalformedConfig()
{
    const std::string path = temp_config_path();

    // Not valid JSON at all.
    write_config_file(path, "this is not json");
    CPPUNIT_ASSERT_THROW(HashProfile::load(path), std::runtime_error);

    // Valid JSON missing the "hash_profiles" array.
    write_config_file(path, "{}");
    CPPUNIT_ASSERT_THROW(HashProfile::load(path), std::runtime_error);

    // "hash_profiles" present but not an array.
    write_config_file(path, "{\"hash_profiles\": 42}");
    CPPUNIT_ASSERT_THROW(HashProfile::load(path), std::runtime_error);

    // An entry missing a required field.
    write_config_file(path, "{\"hash_profiles\":[{\"algorithm\":\"argon2id\"}]}");
    CPPUNIT_ASSERT_THROW(HashProfile::load(path), std::runtime_error);

    // An entry whose year range is inverted.
    write_config_file(path,
        "{\"hash_profiles\":[{\"algorithm\":\"argon2id\",\"version\":\"1.3\",\"salt\":\"X\","
        "\"iterations\":2,\"memory_mib\":512,\"parallelism\":4,"
        "\"first_year\":2030,\"last_year\":2020}]}");
    CPPUNIT_ASSERT_THROW(HashProfile::load(path), std::runtime_error);

    std::filesystem::remove(path);
}

void
HashProfileSuite::testLoadOverlappingRejected()
{
    const std::string path = temp_config_path();
    // One range fully contains another: A [2024,2027] and B [2026,2026].
    write_config_file(path,
        "{\"hash_profiles\":["
        "{\"algorithm\":\"argon2id\",\"version\":\"1.3\",\"salt\":\"A\","
        "\"iterations\":2,\"memory_mib\":512,\"parallelism\":4,"
        "\"first_year\":2024,\"last_year\":2027},"
        "{\"algorithm\":\"argon2id\",\"version\":\"1.3\",\"salt\":\"B\","
        "\"iterations\":2,\"memory_mib\":512,\"parallelism\":4,"
        "\"first_year\":2026,\"last_year\":2026}]}");
    CPPUNIT_ASSERT_THROW(HashProfile::load(path), std::runtime_error);

    // Ranges sharing a single boundary year: [2024,2026] and [2026,2027].
    write_config_file(path,
        "{\"hash_profiles\":["
        "{\"algorithm\":\"argon2id\",\"version\":\"1.3\",\"salt\":\"C\","
        "\"iterations\":2,\"memory_mib\":512,\"parallelism\":4,"
        "\"first_year\":2024,\"last_year\":2026},"
        "{\"algorithm\":\"argon2id\",\"version\":\"1.3\",\"salt\":\"D\","
        "\"iterations\":2,\"memory_mib\":512,\"parallelism\":4,"
        "\"first_year\":2026,\"last_year\":2027}]}");
    CPPUNIT_ASSERT_THROW(HashProfile::load(path), std::runtime_error);

    std::filesystem::remove(path);
}

void
HashProfileSuite::testSaveOverlappingRejected()
{
    // save() refuses to write a set that could never be loaded.
    std::vector<HashProfile> overlap;
    overlap.push_back(make_profile("A", 2024, 2027));
    overlap.push_back(make_profile("B", 2026, 2026));
    CPPUNIT_ASSERT_THROW(HashProfile::save(overlap, temp_config_path()), std::invalid_argument);
}

void
HashProfileSuite::testJsonRoundTrip()
{
    const std::vector<HashProfile> defs = HashProfile::defaults();
    const HashProfile p = defs[2];
    const nlohmann::json j = p.to_json();
    // Every parameter is serialized; relative_time (informational only, not an
    // Argon2 parameter) is not part of the format.
    CPPUNIT_ASSERT(j.contains("algorithm"));
    CPPUNIT_ASSERT(j.contains("version"));
    CPPUNIT_ASSERT(j.contains("salt"));
    CPPUNIT_ASSERT(j.contains("iterations"));
    CPPUNIT_ASSERT(j.contains("memory_mib"));
    CPPUNIT_ASSERT(j.contains("parallelism"));
    CPPUNIT_ASSERT(j.contains("first_year"));
    CPPUNIT_ASSERT(j.contains("last_year"));
    CPPUNIT_ASSERT(!j.contains("relative_time"));
    const HashProfile back = HashProfile::from_json(j);
    CPPUNIT_ASSERT_EQUAL(p.salt, back.salt);
    CPPUNIT_ASSERT_EQUAL(p.algorithm, back.algorithm);
    CPPUNIT_ASSERT_EQUAL(p.version, back.version);
    CPPUNIT_ASSERT_EQUAL(p.iterations, back.iterations);
    CPPUNIT_ASSERT_EQUAL(p.memory_mib, back.memory_mib);
    CPPUNIT_ASSERT_EQUAL(p.parallelism, back.parallelism);
    CPPUNIT_ASSERT_EQUAL(p.first_year, back.first_year);
    CPPUNIT_ASSERT_EQUAL(p.last_year, back.last_year);
}

void
HashProfileSuite::testFromJsonInvalid()
{
    const nlohmann::json base = {
        {"algorithm", "argon2id"}, {"version", "1.3"}, {"salt", "S"},
        {"iterations", 2}, {"memory_mib", 512}, {"parallelism", 4},
        {"first_year", 2026}, {"last_year", 2026},
    };
    // A missing required field surfaces as nlohmann::json::out_of_range
    // (from .at()); it derives from std::exception, not std::out_of_range.
    nlohmann::json missing = base;
    missing.erase("salt");
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(missing), nlohmann::json::out_of_range);
    // Empty algorithm.
    nlohmann::json bad_algo = base;
    bad_algo["algorithm"] = "";
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(bad_algo), std::invalid_argument);
    // Non-positive cost parameters.
    nlohmann::json bad_iter = base;
    bad_iter["iterations"] = 0;
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(bad_iter), std::invalid_argument);
    nlohmann::json bad_mem = base;
    bad_mem["memory_mib"] = -1;
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(bad_mem), std::invalid_argument);
    // Inverted year range.
    nlohmann::json bad_range = base;
    bad_range["first_year"] = 2030;
    bad_range["last_year"] = 2020;
    CPPUNIT_ASSERT_THROW(HashProfile::from_json(bad_range), std::invalid_argument);
}

// Exercises dqvn::Platform against whichever per-OS implementation is compiled
// in (see lib/src/Makefile and Platform.cpp).  The suite runs on the
// compile-time OS, so it covers all three platforms in principle; but only the
// Linux build is verified here.  The macOS and Windows implementations, and
// their test paths, are untested.
class PlatformSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PlatformSuite);
    CPPUNIT_TEST(testSingleton);
    CPPUNIT_TEST(testOsName);
    CPPUNIT_TEST(testHostname);
    CPPUNIT_TEST(testPid);
    CPPUNIT_TEST(testConfigDirectory);
    CPPUNIT_TEST(testConfigDirectoryEnv);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSingleton();
    void testOsName();
    void testHostname();
    void testPid();
    void testConfigDirectory();
    void testConfigDirectoryEnv();
};

// The compile-time operating system, mirroring the single #ifdef in
// Platform::instance().  Only the __linux__ branch is exercised by CI.
static std::string
expected_os_name()
{
#ifdef __linux__
    return "linux";
#elif defined(__APPLE__)
    return "macos";
#elif defined(_WIN32)
    return "windows";
#else
#error "PlatformSuite: unsupported compile-time operating system"
#endif
}

CPPUNIT_TEST_SUITE_REGISTRATION(PlatformSuite);

void
PlatformSuite::testSingleton()
{
    dqvn::Platform& a = dqvn::Platform::instance();
    dqvn::Platform& b = dqvn::Platform::instance();
    CPPUNIT_ASSERT(&a == &b);
}

void
PlatformSuite::testOsName()
{
    // The singleton must return the implementation for the compile-time OS.
    CPPUNIT_ASSERT_EQUAL(expected_os_name(), dqvn::Platform::instance().os_name());
}

void
PlatformSuite::testHostname()
{
    // The real hostname() reads the system hostname; this only guards against
    // an empty result.  All implementations are bounded by a 256-byte buffer
    // (Windows' MAX_COMPUTERNAME_LENGTH is well under that).
    const std::string host = dqvn::Platform::instance().hostname();
    CPPUNIT_ASSERT(!host.empty());
    CPPUNIT_ASSERT(host.size() <= 256);
}

void
PlatformSuite::testPid()
{
    // A real process ID is always positive; the old stub returned 0.
    const int64_t pid = dqvn::Platform::instance().pid();
    CPPUNIT_ASSERT(pid > 0);
    // The PID is stable for the lifetime of the process.
    CPPUNIT_ASSERT_EQUAL(pid, dqvn::Platform::instance().pid());
}

void
PlatformSuite::testConfigDirectory()
{
    // The config directory is dqvn-specific and absolute on every platform
    // (Linux XDG, macOS Application Support, Windows %APPDATA%), so this runs
    // against whichever implementation is compiled in; only the Linux build is
    // verified here.
    const std::string dir = dqvn::Platform::instance().config_directory();
    CPPUNIT_ASSERT(!dir.empty());
    CPPUNIT_ASSERT(std::filesystem::path(dir).is_absolute());
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn"),
                         std::filesystem::path(dir).filename().string());
}

void
PlatformSuite::testConfigDirectoryEnv()
{
    // The governing environment variable differs per OS.  Only the __linux__
    // branch ($XDG_CONFIG_HOME with a $HOME/.config fallback) is exercised by
    // CI; the macOS ($HOME/Library/Application Support) and Windows (%APPDATA%)
    // env behavior is untested, so those builds run this as a no-op.
#ifdef __linux__
    const bool had_xdg = (std::getenv("XDG_CONFIG_HOME") != nullptr);
    const std::string saved_xdg = had_xdg ? std::string(std::getenv("XDG_CONFIG_HOME")) : std::string();
    const bool had_home = (std::getenv("HOME") != nullptr);
    const std::string saved_home = had_home ? std::string(std::getenv("HOME")) : std::string();

    // $XDG_CONFIG_HOME wins when set.
    ::setenv("XDG_CONFIG_HOME", "/tmp/dqvn-xdg", 1);
    ::setenv("HOME", "/tmp/dqvn-home", 1);
    const std::string xdg_dir = dqvn::Platform::instance().config_directory();

    // Without XDG_CONFIG_HOME, fall back to $HOME/.config.
    ::unsetenv("XDG_CONFIG_HOME");
    const std::string home_dir = dqvn::Platform::instance().config_directory();

    // Without either, the location cannot be determined.
    ::unsetenv("HOME");
    bool threw = false;
    try {
        (void)dqvn::Platform::instance().config_directory();
    } catch (const std::runtime_error&) {
        threw = true;
    }

    // Restore the environment before asserting so a failure cannot leak state.
    if (had_xdg) ::setenv("XDG_CONFIG_HOME", saved_xdg.c_str(), 1); else ::unsetenv("XDG_CONFIG_HOME");
    if (had_home) ::setenv("HOME", saved_home.c_str(), 1); else ::unsetenv("HOME");

    CPPUNIT_ASSERT_EQUAL((std::filesystem::path("/tmp/dqvn-xdg") / "dqvn").string(), xdg_dir);
    CPPUNIT_ASSERT_EQUAL((std::filesystem::path("/tmp/dqvn-home") / ".config" / "dqvn").string(), home_dir);
    CPPUNIT_ASSERT(threw);
#endif
}

// Exercises dqvn::crypto::Hash, the Argon2id wrapper around libargon2.  The
// golden vector in testKnownVector was produced by argon2_hash_libargon2()
// from dqvn-poc/dqvn_generator.cpp with the POC's Argon2Params (salt
// "dqvn_system_salt_2026", t=2, m=512 MiB, p=4, 32-byte Argon2id v1.3
// output); the profile below carries exactly those parameters, so a match
// proves Hash and the POC agree on the same input.
static HashProfile
poc_profile()
{
    HashProfile p;
    p.algorithm = "argon2id";
    p.version = "1.3";
    p.salt = "dqvn_system_salt_2026";
    p.iterations = 2;
    p.memory_mib = 512;
    p.parallelism = 4;
    return p;
}

// Cheap costs for the differential and determinism tests, so they do not pay
// the POC's 512 MiB per hash.
static HashProfile
cheap_profile()
{
    HashProfile p = poc_profile();
    p.iterations = 1;
    p.memory_mib = 16;
    p.parallelism = 2;
    return p;
}

class CryptoHashSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CryptoHashSuite);
    CPPUNIT_TEST(testKnownVector);
    CPPUNIT_TEST(testSingleParameterChangesHash);
    CPPUNIT_TEST(testDeterministic);
    CPPUNIT_TEST(testEmptyInputThrows);
    CPPUNIT_TEST(testUnsupportedAlgorithmThrows);
    CPPUNIT_TEST(testUnsupportedVersionThrows);
    CPPUNIT_TEST(testNonPositiveParamsThrows);
    CPPUNIT_TEST(testShortSaltThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testKnownVector();
    void testSingleParameterChangesHash();
    void testDeterministic();
    void testEmptyInputThrows();
    void testUnsupportedAlgorithmThrows();
    void testUnsupportedVersionThrows();
    void testNonPositiveParamsThrows();
    void testShortSaltThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CryptoHashSuite);

void
CryptoHashSuite::testKnownVector()
{
    const std::vector<uint8_t> out =
        dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", poc_profile());
    CPPUNIT_ASSERT_EQUAL(
        std::string("55119a97e55c4db8cad589730086925941ff1ec0f6dc2b4ee3048ef2505abfbf"),
        dqvn::Bytes::to_hex(out));
}

void
CryptoHashSuite::testSingleParameterChangesHash()
{
    // Cheap costs keep the differential test fast (the POC's 512 MiB per hash
    // would dominate); each variant differs from the baseline profile in
    // exactly one parameter.  Changing any one of salt, iterations, memory, or
    // threads (parallelism) must yield a hash that no longer matches the
    // previously generated baseline hash.
    const std::string input = "K2CR|W1AW|20M|SSB|1767225600";
    const HashProfile base = cheap_profile();

    const std::string baseline = dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, base));

    HashProfile p = base;
    p.salt = "a_different_salt_constant";
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, p)) != baseline);

    p = base;
    p.iterations = 2;  // different time cost
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, p)) != baseline);

    p = base;
    p.memory_mib = 32;  // different memory cost
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, p)) != baseline);

    p = base;
    p.parallelism = 4;  // different thread/lane count
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, p)) != baseline);
}

void
CryptoHashSuite::testDeterministic()
{
    const std::string input = "K2CR|W1AW|20M|SSB|1767225600";
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, cheap_profile())),
                         dqvn::Bytes::to_hex(dqvn::crypto::Hash::hash(input, cheap_profile())));
}

void
CryptoHashSuite::testEmptyInputThrows()
{
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash("", poc_profile()), std::invalid_argument);
}

void
CryptoHashSuite::testUnsupportedAlgorithmThrows()
{
    HashProfile p = poc_profile();
    p.algorithm = "argon2i";
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", p),
                         std::invalid_argument);
}

void
CryptoHashSuite::testUnsupportedVersionThrows()
{
    HashProfile p = poc_profile();
    p.version = "1.2";
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", p),
                         std::invalid_argument);
}

void
CryptoHashSuite::testNonPositiveParamsThrows()
{
    // A hand-built profile can bypass HashProfile::from_json()'s checks, so
    // Hash enforces positive costs itself (and thereby never asks argon2 to
    // allocate absurd memory from a negative value).
    const std::string input = "K2CR|W1AW|20M|SSB|1767225600";
    HashProfile p = poc_profile();
    p.iterations = 0;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash(input, p), std::invalid_argument);
    p = poc_profile();
    p.memory_mib = 0;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash(input, p), std::invalid_argument);
    p = poc_profile();
    p.parallelism = 0;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash(input, p), std::invalid_argument);
}

void
CryptoHashSuite::testShortSaltThrows()
{
    // Argon2 rejects salts shorter than 8 bytes; the libargon2 failure must
    // surface as std::runtime_error with its message, not be swallowed.
    HashProfile p = cheap_profile();
    p.salt = "abc";
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Hash::hash("K2CR|W1AW|20M|SSB|1767225600", p),
                         std::runtime_error);
}

// SHA-256 and HMAC-SHA256, ported from the POC's sha256_hash()/hmac_sha256()
// (dqvn-poc/dqvn_generator.cpp).  Known vectors are NIST FIPS 180-4 and
// RFC 4231.
class CryptoSha256Suite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CryptoSha256Suite);
    CPPUNIT_TEST(testSha256KnownVectors);
    CPPUNIT_TEST(testHmacKnownVectors);
    CPPUNIT_TEST(testDeterministic);
    CPPUNIT_TEST(testPocKeySplitFlow);
    CPPUNIT_TEST(testHmacEmptyKeyThrows);
    CPPUNIT_TEST(testHmacEmptyMessageThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSha256KnownVectors();
    void testHmacKnownVectors();
    void testDeterministic();
    void testPocKeySplitFlow();
    void testHmacEmptyKeyThrows();
    void testHmacEmptyMessageThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CryptoSha256Suite);

void
CryptoSha256Suite::testSha256KnownVectors()
{
    // NIST FIPS 180-4: SHA-256("abc") and SHA-256("").  The empty input
    // mirrors the POC, which hashes any buffer rather than rejecting empty
    // ones.
    CPPUNIT_ASSERT_EQUAL(
        std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(dqvn::Bytes::from_string("abc"))));

    const std::vector<uint8_t> empty;
    CPPUNIT_ASSERT_EQUAL(
        std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(empty)));
}

void
CryptoSha256Suite::testHmacKnownVectors()
{
    // RFC 4231 test cases 1-3.
    // 1: key = 0x0b * 20, data = "Hi There".
    CPPUNIT_ASSERT_EQUAL(
        std::string("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(
            std::vector<uint8_t>(20, 0x0b), dqvn::Bytes::from_string("Hi There"))));
    // 2: key = "Jefe", data = "what do ya want for nothing?".
    CPPUNIT_ASSERT_EQUAL(
        std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(
            dqvn::Bytes::from_string("Jefe"),
            dqvn::Bytes::from_string("what do ya want for nothing?"))));
    // 3: key = 0xaa * 20, data = 0xdd * 50.
    CPPUNIT_ASSERT_EQUAL(
        std::string("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(
            std::vector<uint8_t>(20, 0xaa), std::vector<uint8_t>(50, 0xdd))));
}

void
CryptoSha256Suite::testDeterministic()
{
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");
    const std::vector<uint8_t> key = dqvn::Bytes::from_string("some test key");
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(msg)),
                         dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(msg)));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(key, msg)),
                         dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(key, msg)));
}

void
CryptoSha256Suite::testPocKeySplitFlow()
{
    // The POC key-splitting flow (dqvn-poc/dqvn_generator.cpp): the AES key is
    // SHA256(match_hash + "|" + match_string), then keyfrag1 =
    // HMAC-SHA256(key, "dqvn_keyfrag_v1|" + match_string).  Both steps must be
    // deterministic so both sides of a QSO derive the same key fragments.
    // match_hash here is the hex of the golden Argon2 match hash; its exact
    // encoding is irrelevant to the flow.
    const std::string match_hash = "55119a97e55c4db8cad589730086925941ff1ec0f6dc2b4ee3048ef2505abfbf";
    const std::string match_string = "K2CR|W1AW|20M|SSB|1767225600";

    const std::vector<uint8_t> key_material =
        dqvn::Bytes::from_string(match_hash + "|" + match_string);
    const std::vector<uint8_t> key = dqvn::crypto::Sha256::hash(key_material);

    // The key must be 32 bytes: it is the AES-256-GCM submission key.
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(32), key.size());

    const std::vector<uint8_t> keyfrag_material =
        dqvn::Bytes::from_string("dqvn_keyfrag_v1|" + match_string);
    const std::vector<uint8_t> keyfrag1 = dqvn::crypto::Sha256::hmac(key, keyfrag_material);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(32), keyfrag1.size());

    // Deterministic: recomputing yields the same key and the same fragment.
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(key),
                         dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(key_material)));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(keyfrag1),
                         dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hmac(key, keyfrag_material)));
}

void
CryptoSha256Suite::testHmacEmptyKeyThrows()
{
    const std::vector<uint8_t> empty;
    const std::vector<uint8_t> msg = dqvn::Bytes::from_string("message");
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Sha256::hmac(empty, msg), std::invalid_argument);
}

void
CryptoSha256Suite::testHmacEmptyMessageThrows()
{
    const std::vector<uint8_t> key = dqvn::Bytes::from_string("key");
    const std::vector<uint8_t> empty;
    CPPUNIT_ASSERT_THROW(dqvn::crypto::Sha256::hmac(key, empty), std::invalid_argument);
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
