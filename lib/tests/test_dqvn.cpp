// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// Unit tests for libdqvn, run via `make test` (cppunit).
//
// This file is the test driver plus the non-crypto suites (Smoke, Base64,
// Bytes, HashProfile, Platform).  It proves the harness works end to end: it
// compiles under the project's flags, links against libdqvn.so, and the runner
// exits nonzero on any failure so CI fails the build.  The dqvn::crypto tests
// (match hashing, SHA-256, the keypair classes) live in test_dqvn_crypto.cpp
// and register through the same CPPUNIT_TEST_SUITE mechanism, which the driver
// picks up automatically.
//
// The driver reports every test by name with a PASS/FAIL status (see
// VerboseProgressListener), prints detailed diagnostics for any failures, then
// exits nonzero on failure.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <regex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <unistd.h>

#include "libdqvn.h"
#include "Base64.h"
#include "Bytes.h"
#include "ComponentState.h"
#include "Config.h"
#include "HashProfile.h"
#include "Log.h"
#include "Message.h"
#include "Platform.h"
#include "PublicIpAddress.h"
#include "Qso.h"
#include "Timestamp.h"
#include "Util.h"

#include "crypto/Ed25519KeyPair.h"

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

// Expected values for the Bytes::xor_bytes tests.  Named so commas inside the
// braced lists don't trip the CPPUNIT_ASSERT macros.
static const std::vector<uint8_t> B111213{0x11, 0x12, 0x13};
static const std::vector<uint8_t> B707070{0x70, 0x70, 0x70};
static const std::vector<uint8_t> FF4{0xFF, 0xFF, 0xFF, 0xFF};
static const std::vector<uint8_t> B21524110{0x21, 0x52, 0x41, 0x10};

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
    // before validation, so it decodes to nothing rather than throwing -- see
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
    CPPUNIT_TEST(testXor);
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
    void testXor();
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

void
BytesSuite::testXor()
{
    // xor_bytes() takes two arguments, so results are captured in locals before
    // assertion (the CPPUNIT_ASSERT macros take a single argument).
    // XORing with an all-zero buffer is the identity.
    const std::vector<uint8_t> identity =
        dqvn::Bytes::xor_bytes(B616263, std::vector<uint8_t>{0x00, 0x00, 0x00});
    CPPUNIT_ASSERT(identity == B616263);
    // A known XOR: 0x616263 ^ 0x111213 == 0x707070.
    const std::vector<uint8_t> known = dqvn::Bytes::xor_bytes(B616263, B111213);
    CPPUNIT_ASSERT(known == B707070);
    // XORing with an all-0xFF buffer is the bitwise complement.
    const std::vector<uint8_t> complement = dqvn::Bytes::xor_bytes(BDEADBEEF, FF4);
    CPPUNIT_ASSERT(complement == B21524110);
    // XOR is symmetric, matching the POC's use in key-fragment recovery.
    const std::vector<uint8_t> forward = dqvn::Bytes::xor_bytes(BDEADBEEF, FF4);
    const std::vector<uint8_t> reverse = dqvn::Bytes::xor_bytes(FF4, BDEADBEEF);
    CPPUNIT_ASSERT(forward == reverse);
    // XORing two empty buffers yields an empty buffer.
    const std::vector<uint8_t> empty =
        dqvn::Bytes::xor_bytes(std::vector<uint8_t>{}, std::vector<uint8_t>{});
    CPPUNIT_ASSERT(empty == std::vector<uint8_t>{});
    // A size mismatch is a programming error and is rejected.
    CPPUNIT_ASSERT_THROW(dqvn::Bytes::xor_bytes(B6162, B616263), std::invalid_argument);
}

// Expected values for the default configuration's ratchet (the active
// network's hashProfiles), matching the difficulty ratchet in proposal.md
// ("Hash difficulty ratcheting").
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

// The active network's hash profiles from the built-in default configuration,
// the source of the difficulty ratchet now that the standalone
// HashProfile::defaults()/save()/load() file API is gone.  A Config is
// constructed from a throwaway path so the shipped default document is used,
// never the operator's config home.
static std::vector<HashProfile>
default_profiles()
{
    const std::string path = temp_config_path();
    const dqvn::config::Config cfg(path);
    const std::optional<dqvn::config::Network> active =
        cfg.network_by_name(cfg.network());
    CPPUNIT_ASSERT(active.has_value());
    return active->hash_profiles;
}

// Tests for dqvn::HashProfile: the difficulty-ratchet profiles from
// proposal.md (sourced from the default configuration's active network),
// date/timestamp lookup, overlap validation, and JSON serialization.
class HashProfileSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HashProfileSuite);
    CPPUNIT_TEST(testConfigDefaultRatchet);
    CPPUNIT_TEST(testGetForDate);
    CPPUNIT_TEST(testGetForDateOutOfRange);
    CPPUNIT_TEST(testGetForDateMalformed);
    CPPUNIT_TEST(testGetForTimestamp);
    CPPUNIT_TEST(testGetForTimestampOutOfRange);
    CPPUNIT_TEST(testGetForYearGap);
    CPPUNIT_TEST(testCheckNoOverlap);
    CPPUNIT_TEST(testJsonRoundTrip);
    CPPUNIT_TEST(testFromJsonInvalid);
    CPPUNIT_TEST_SUITE_END();

public:
    void testConfigDefaultRatchet();
    void testGetForDate();
    void testGetForDateOutOfRange();
    void testGetForDateMalformed();
    void testGetForTimestamp();
    void testGetForTimestampOutOfRange();
    void testGetForYearGap();
    void testCheckNoOverlap();
    void testJsonRoundTrip();
    void testFromJsonInvalid();
};

CPPUNIT_TEST_SUITE_REGISTRATION(HashProfileSuite);

void
HashProfileSuite::testConfigDefaultRatchet()
{
    const std::vector<HashProfile> defs = default_profiles();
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
    const std::vector<HashProfile> defs = default_profiles();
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
    const std::vector<HashProfile> defs = default_profiles();
    // The ratchet table ends at 2031; later dates have no profile yet.
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2032-01-01", defs), std::out_of_range);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2032", defs), std::out_of_range);
    CPPUNIT_ASSERT_THROW(HashProfile::get_for_date("2099-12-31", defs), std::out_of_range);
}

void
HashProfileSuite::testGetForDateMalformed()
{
    const std::vector<HashProfile> defs = default_profiles();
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
    const std::vector<HashProfile> defs = default_profiles();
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
    const std::vector<HashProfile> defs = default_profiles();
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
HashProfileSuite::testCheckNoOverlap()
{
    // The default configuration's ratchet is non-overlapping: every year is
    // covered by exactly one profile, so the check must accept it.
    const std::vector<HashProfile> defaults = default_profiles();
    CPPUNIT_ASSERT_NO_THROW(HashProfile::check_no_overlap(defaults));

    // One range fully contained in another: A [2024,2027] and B [2026,2026].
    std::vector<HashProfile> nested;
    nested.push_back(make_profile("A", 2024, 2027));
    nested.push_back(make_profile("B", 2026, 2026));
    CPPUNIT_ASSERT_THROW(HashProfile::check_no_overlap(nested), std::invalid_argument);

    // Ranges sharing a single boundary year: [2024,2026] and [2026,2027].
    std::vector<HashProfile> boundary;
    boundary.push_back(make_profile("C", 2024, 2026));
    boundary.push_back(make_profile("D", 2026, 2027));
    CPPUNIT_ASSERT_THROW(HashProfile::check_no_overlap(boundary), std::invalid_argument);

    // Disjoint ranges, with a gap between them, are fine.
    std::vector<HashProfile> disjoint;
    disjoint.push_back(make_profile("E", 2024, 2025));
    disjoint.push_back(make_profile("F", 2027, 2028));
    CPPUNIT_ASSERT_NO_THROW(HashProfile::check_no_overlap(disjoint));
}

void
HashProfileSuite::testJsonRoundTrip()
{
    const std::vector<HashProfile> defs = default_profiles();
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
    CPPUNIT_TEST(testStrptime);
    CPPUNIT_TEST(testTimegm);
    CPPUNIT_TEST(testPublicIpAddresses);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSingleton();
    void testOsName();
    void testHostname();
    void testPid();
    void testConfigDirectory();
    void testConfigDirectoryEnv();
    void testStrptime();
    void testTimegm();
    void testPublicIpAddresses();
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

void
PlatformSuite::testStrptime()
{
    // strptime() documents POSIX strptime(3) semantics; the Linux and macOS
    // builds implement them directly with ::strptime(), while the Windows build
    // approximates them with std::get_time().  Only the POSIX (Linux) behavior
    // is verified here.
    dqvn::Platform& platform = dqvn::Platform::instance();

    // A full parse sets every field named by the format.  Callers must
    // zero-initialize the tm, because strptime leaves fields it does not set
    // untouched.
    struct tm full {};
    const size_t n_full = platform.strptime("2026-08-10 14:30:59", "%Y-%m-%d %H:%M:%S", full);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(19), n_full);
    CPPUNIT_ASSERT_EQUAL(2026 - 1900, full.tm_year);    // years since 1900
    CPPUNIT_ASSERT_EQUAL(8 - 1, full.tm_mon);           // zero-based month
    CPPUNIT_ASSERT_EQUAL(10, full.tm_mday);
    CPPUNIT_ASSERT_EQUAL(14, full.tm_hour);
    CPPUNIT_ASSERT_EQUAL(30, full.tm_min);
    CPPUNIT_ASSERT_EQUAL(59, full.tm_sec);

    // A compact format parses the same way.
    struct tm compact {};
    const size_t n_compact = platform.strptime("20260810", "%Y%m%d", compact);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(8), n_compact);
    CPPUNIT_ASSERT_EQUAL(2026 - 1900, compact.tm_year);
    CPPUNIT_ASSERT_EQUAL(8 - 1, compact.tm_mon);
    CPPUNIT_ASSERT_EQUAL(10, compact.tm_mday);

    // The format need not consume the whole input: trailing characters are
    // ignored, and only the parsed prefix is counted.
    struct tm prefix {};
    const size_t n_prefix = platform.strptime("2026-08-10Z", "%Y-%m-%d", prefix);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(10), n_prefix);

    // Any mismatch fails the whole parse, returning 0: empty input, a string
    // that is not a date, and an out-of-range field value.  Rejecting month 13
    // / day 40 is the canonical POSIX behavior (glibc rejects it); the Windows
    // std::get_time approximation is not guaranteed to.
    struct tm bad {};
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), platform.strptime("", "%Y-%m-%d", bad));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), platform.strptime("not-a-date", "%Y-%m-%d", bad));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), platform.strptime("2026-13-40", "%Y-%m-%d", bad));
}

void
PlatformSuite::testTimegm()
{
    // timegm() converts a broken-down UTC time to epoch seconds without ever
    // consulting the local timezone.  The Linux and macOS builds use the
    // BSD-origin timegm(); the Windows build uses _mkgmtime().  Only the
    // timegm() (Linux) behavior is verified here.
    dqvn::Platform& platform = dqvn::Platform::instance();

    // Known instant, verified with `date -u -d "2026-08-10 14:30:59" +%s`.
    struct tm known {};
    (void)platform.strptime("2026-08-10 14:30:59", "%Y-%m-%d %H:%M:%S", known);
    CPPUNIT_ASSERT_EQUAL(static_cast<time_t>(1786372259), platform.timegm(known));

    // Unlike mktime(), the result must not depend on the local timezone: the
    // same broken-down UTC time yields the same epoch for any TZ.  (POSIX TZ
    // strings are used so the test needs no tzdata.)  EST5 and PST8 differ by
    // 3 hours, so a timezone-sensitive conversion would produce different
    // results here.
    const bool had_tz = (std::getenv("TZ") != nullptr);
    const std::string saved_tz = had_tz ? std::string(std::getenv("TZ")) : std::string();
    ::setenv("TZ", "EST5", 1);          // UTC-5
    ::tzset();
    const time_t east = platform.timegm(known);
    ::setenv("TZ", "PST8", 1);          // UTC-8
    ::tzset();
    const time_t west = platform.timegm(known);
    // Restore the environment before asserting so a failure cannot leak state.
    if (had_tz) ::setenv("TZ", saved_tz.c_str(), 1); else ::unsetenv("TZ");
    ::tzset();
    CPPUNIT_ASSERT_EQUAL(east, west);

    // Out-of-range fields are normalized into calendar range, as with
    // mktime(): month 13 of 2026 is January of 2027.
    // (`date -u -d "2027-01-01 00:00:00" +%s` == 1798761600.)
    struct tm roll {};
    roll.tm_year = 2026 - 1900;
    roll.tm_mon = 12;                   // month 13
    roll.tm_mday = 1;
    CPPUNIT_ASSERT_EQUAL(static_cast<time_t>(1798761600), platform.timegm(roll));
}

void
PlatformSuite::testPublicIpAddresses()
{
    // The full enumeration + fallback path.  On a host with a public IPv4
    // interface no network is used; otherwise the ipify fallback runs, which
    // needs outbound access to http://api.ipify.org/.  In an environment with
    // neither (an offline sandbox), the method throws; that is an environment
    // limitation, not a code failure, so report it and pass.  The filtering
    // logic itself is covered deterministically by PublicIpAddressSuite.
    std::vector<std::string> addresses;
    try {
        addresses = dqvn::Platform::instance().public_ip_addresses();
    } catch (const std::runtime_error& e) {
        std::cout << "testPublicIpAddresses: skipped (no public IPv4 and ipify unreachable): "
                  << e.what() << std::endl;
        return;
    }

    // On success the result holds only distinct public addresses, in order,
    // and always includes a public IPv4.
    CPPUNIT_ASSERT(!addresses.empty());
    bool saw_ipv4 = false;
    std::set<std::string> seen;
    for (const std::string& text : addresses) {
        boost::system::error_code ec;
        const boost::asio::ip::address addr = boost::asio::ip::make_address(text, ec);
        CPPUNIT_ASSERT_MESSAGE("public_ip_addresses returned an unparseable address: " + text, !ec);
        CPPUNIT_ASSERT_MESSAGE("public_ip_addresses returned a non-public address: " + text,
                               dqvn::is_public_address(addr));
        CPPUNIT_ASSERT_MESSAGE("public_ip_addresses returned a duplicate: " + text,
                               seen.insert(text).second);
        if (addr.is_v4())
            saw_ipv4 = true;
    }
    CPPUNIT_ASSERT(saw_ipv4);
}

// Exercises the dqvn::PublicIpAddress classification, filtering, and
// response-parsing logic.  Everything here is deterministic: the network
// lookup (fetch_public_ipv4) is stubbed out, and the ipify fallback is
// exercised through the injected IpifyFetch so no test touches the network.
class PublicIpAddressSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PublicIpAddressSuite);
    CPPUNIT_TEST(testIpv4Classification);
    CPPUNIT_TEST(testIpv6Classification);
    CPPUNIT_TEST(testCidrMatch);
    CPPUNIT_TEST(testCidrMalformed);
    CPPUNIT_TEST(testFilterDropsNonPublicAndDedupes);
    CPPUNIT_TEST(testFallbackAppendsWhenNoPublicIpv4);
    CPPUNIT_TEST(testParseIpifyResponse);
    CPPUNIT_TEST(testIrcIdentityFromAddressV4);
    CPPUNIT_TEST(testIrcIdentityFromAddressV6);
    CPPUNIT_TEST(testIrcPeerFromNickRoundTripV4);
    CPPUNIT_TEST(testIrcPeerFromNickRoundTripV6);
    CPPUNIT_TEST(testIrcPeerFromNickMalformed);
    CPPUNIT_TEST(testParseAdvertiseAddr);
    CPPUNIT_TEST_SUITE_END();

public:
    void testIpv4Classification();
    void testIpv6Classification();
    void testCidrMatch();
    void testCidrMalformed();
    void testFilterDropsNonPublicAndDedupes();
    void testFallbackAppendsWhenNoPublicIpv4();
    void testParseIpifyResponse();
    void testIrcIdentityFromAddressV4();
    void testIrcIdentityFromAddressV6();
    void testIrcPeerFromNickRoundTripV4();
    void testIrcPeerFromNickRoundTripV6();
    void testIrcPeerFromNickMalformed();
    void testParseAdvertiseAddr();
};

// Parse an IPv4 or IPv6 address string, failing the test if it is malformed.
static boost::asio::ip::address_v4
test_v4(const char* text)
{
    boost::system::error_code ec;
    const boost::asio::ip::address_v4 addr = boost::asio::ip::make_address_v4(text, ec);
    CPPUNIT_ASSERT_MESSAGE(std::string("bad test IPv4 address: ") + text, !ec);
    return addr;
}

static boost::asio::ip::address_v6
test_v6(const char* text)
{
    boost::system::error_code ec;
    const boost::asio::ip::address_v6 addr = boost::asio::ip::make_address_v6(text, ec);
    CPPUNIT_ASSERT_MESSAGE(std::string("bad test IPv6 address: ") + text, !ec);
    return addr;
}

CPPUNIT_TEST_SUITE_REGISTRATION(PublicIpAddressSuite);

void
PublicIpAddressSuite::testIpv4Classification()
{
    using dqvn::is_public_ipv4;

    // Publicly routable addresses.
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("8.8.8.8")));
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("1.1.1.1")));
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("93.184.216.34")));
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("128.1.2.3")));

    // Just outside each excluded range stays public.
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("172.32.0.1")));       // past 172.16.0.0/12
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("192.169.0.1")));      // past 192.168.0.0/16
    CPPUNIT_ASSERT(is_public_ipv4(test_v4("100.128.0.1")));      // past 100.64.0.0/10

    // Non-public ranges.
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("0.0.0.0")));          // unspecified
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("0.1.2.3")));          // 0.0.0.0/8
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("10.0.0.1")));         // 10.0.0.0/8
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("172.16.0.1")));       // 172.16.0.0/12
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("172.31.255.255")));   // 172.16.0.0/12
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("192.168.1.5")));      // 192.168.0.0/16
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("100.64.0.1")));       // 100.64.0.0/10
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("169.254.1.1")));      // 169.254.0.0/16
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("127.0.0.1")));        // loopback
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("127.255.255.254")));  // loopback
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("192.0.0.1")));        // 192.0.0.0/24
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("192.0.2.1")));        // TEST-NET-1
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("192.88.99.1")));      // deprecated 6to4 relay
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("198.18.0.1")));       // 198.18.0.0/15
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("198.51.100.7")));     // TEST-NET-2
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("203.0.113.7")));      // TEST-NET-3
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("224.0.0.1")));        // multicast
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("239.255.255.255")));  // multicast
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("240.0.0.1")));        // 240.0.0.0/4
    CPPUNIT_ASSERT(!is_public_ipv4(test_v4("255.255.255.255")));  // limited broadcast
}

void
PublicIpAddressSuite::testIpv6Classification()
{
    using dqvn::is_public_ipv6;

    // Publicly routable addresses.
    CPPUNIT_ASSERT(is_public_ipv6(test_v6("2606:4700:4700::1111")));
    CPPUNIT_ASSERT(is_public_ipv6(test_v6("2001:4860:4860::8888")));
    CPPUNIT_ASSERT(is_public_ipv6(test_v6("2a00:1450:4001::1")));

    // Non-public ranges.
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("::")));               // unspecified
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("::1")));              // loopback
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("::8.8.8.8")));        // v4-compatible
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("::ffff:8.8.8.8")));   // v4-mapped
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("fe80::1")));          // link-local
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("fec0::1")));          // site-local
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("fc00::1")));          // unique-local
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("fd00::1")));          // unique-local
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("ff02::1")));          // multicast
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("64:ff9b::1")));       // NAT64 prefix
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("100::1")));           // discard-only
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("2001:db8::1")));      // documentation
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("3fff::1")));          // documentation
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("2001:10::1")));       // ORCHID
    CPPUNIT_ASSERT(!is_public_ipv6(test_v6("2001:20::1")));       // ORCHID
}

void
PublicIpAddressSuite::testCidrMatch()
{
    using dqvn::address_in_range;

    // IPv4 ranges: inside, outside, and at the boundaries.
    CPPUNIT_ASSERT(address_in_range(test_v4("10.0.0.1"), "10.0.0.0/8"));
    CPPUNIT_ASSERT(address_in_range(test_v4("10.255.255.255"), "10.0.0.0/8"));
    CPPUNIT_ASSERT(!address_in_range(test_v4("11.0.0.1"), "10.0.0.0/8"));
    CPPUNIT_ASSERT(address_in_range(test_v4("172.31.255.255"), "172.16.0.0/12"));
    CPPUNIT_ASSERT(!address_in_range(test_v4("172.32.0.1"), "172.16.0.0/12"));

    // Host bits in the base are ignored: "192.168.1.5/24" is 192.168.1.0/24.
    CPPUNIT_ASSERT(address_in_range(test_v4("192.168.1.200"), "192.168.1.5/24"));

    // A /32 matches only that one host; a /0 matches the whole family.
    CPPUNIT_ASSERT(address_in_range(test_v4("8.8.8.8"), "8.8.8.8/32"));
    CPPUNIT_ASSERT(!address_in_range(test_v4("8.8.8.9"), "8.8.8.8/32"));
    CPPUNIT_ASSERT(address_in_range(test_v4("192.168.1.1"), "0.0.0.0/0"));

    // A v4 address never matches a v6 range.
    CPPUNIT_ASSERT(!address_in_range(test_v4("8.8.8.8"), "fe80::/64"));

    // IPv6 ranges: inside, outside, and at the boundaries.
    CPPUNIT_ASSERT(address_in_range(test_v6("fe80::1"), "fe80::/64"));
    CPPUNIT_ASSERT(address_in_range(test_v6("fe80::ffff"), "fe80::/10"));
    CPPUNIT_ASSERT(!address_in_range(test_v6("fec0::1"), "fe80::/64"));
    CPPUNIT_ASSERT(address_in_range(test_v6("2001:db8:1:2:3:4:5:6"), "2001:db8::/32"));
    CPPUNIT_ASSERT(!address_in_range(test_v6("2001:db9::1"), "2001:db8::/32"));
    CPPUNIT_ASSERT(address_in_range(test_v6("2001:10::1"), "2001:10::/28"));
    CPPUNIT_ASSERT(!address_in_range(test_v6("2001:1100::1"), "2001:10::/28"));

    // A /128 matches only that one host; a /0 matches the whole family.
    CPPUNIT_ASSERT(address_in_range(test_v6("::1"), "::1/128"));
    CPPUNIT_ASSERT(!address_in_range(test_v6("::2"), "::1/128"));
    CPPUNIT_ASSERT(address_in_range(test_v6("::1"), "::/0"));

    // A v6 address never matches a v4 range.
    CPPUNIT_ASSERT(!address_in_range(test_v6("::1"), "10.0.0.0/8"));
}

void
PublicIpAddressSuite::testCidrMalformed()
{
    using dqvn::address_in_range;
    const boost::asio::ip::address_v4 addr = test_v4("8.8.8.8");

    CPPUNIT_ASSERT_THROW(address_in_range(addr, ""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "10.0.0.0"), std::invalid_argument);       // no prefix
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "not-an-address/8"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "10.0.0.0/33"), std::invalid_argument);    // > 32 bits
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "10.0.0.0/-1"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(address_in_range(addr, "10.0.0.0/x"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(address_in_range(test_v6("fe80::1"), "fe80::/129"),
                         std::invalid_argument);   // > 128 bits
    CPPUNIT_ASSERT_THROW(address_in_range(test_v6("fe80::1"), "fe80::/"),
                         std::invalid_argument);   // empty prefix
}

void
PublicIpAddressSuite::testFilterDropsNonPublicAndDedupes()
{
    bool fetch_called = false;
    const dqvn::IpifyFetch fetch = [&]() {
        fetch_called = true;
        return std::string("8.8.4.4");
    };

    const std::vector<std::string> input = {
        "127.0.0.1",                 // loopback
        "192.168.1.5",               // private
        "fe80::1",                   // link-local
        "fd00::1",                   // unique-local
        "8.8.8.8",                   // public v4
        "2001:4860:4860::8888",      // public v6
        "8.8.8.8",                   // duplicate
        "224.0.0.1",                 // multicast
    };
    const std::vector<std::string> result = dqvn::public_addresses_from(input, fetch);

    // A public IPv4 is present, so the fallback must not run.
    CPPUNIT_ASSERT(!fetch_called);
    // Only the two public addresses remain, in input order, deduplicated.
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), result.size());
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.8.8"), result[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("2001:4860:4860::8888"), result[1]);
}

void
PublicIpAddressSuite::testFallbackAppendsWhenNoPublicIpv4()
{
    bool fetch_called = false;
    const dqvn::IpifyFetch fetch = [&]() {
        fetch_called = true;
        return std::string("8.8.4.4");
    };

    // Only non-public and IPv6 addresses: no public IPv4 on any interface, so
    // the ipify lookup must run and its result be appended.
    const std::vector<std::string> input = {
        "192.168.1.5",
        "fd00::1",
        "2001:4860:4860::8888",
    };
    const std::vector<std::string> result = dqvn::public_addresses_from(input, fetch);
    CPPUNIT_ASSERT(fetch_called);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), result.size());
    CPPUNIT_ASSERT_EQUAL(std::string("2001:4860:4860::8888"), result[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.4.4"), result[1]);

    // With no addresses at all, the fallback still supplies a public IPv4.
    bool empty_fetch_called = false;
    const dqvn::IpifyFetch empty_fetch = [&]() {
        empty_fetch_called = true;
        return std::string("8.8.8.8");
    };
    const std::vector<std::string> empty_result = dqvn::public_addresses_from({}, empty_fetch);
    CPPUNIT_ASSERT(empty_fetch_called);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), empty_result.size());
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.8.8"), empty_result[0]);
}

void
PublicIpAddressSuite::testParseIpifyResponse()
{
    // The body is a bare IPv4 address; Boost.Beast has already stripped the
    // HTTP header block by the time parse_ipify_response() sees it.
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.8.8"), dqvn::parse_ipify_response("8.8.8.8\r\n"));
    CPPUNIT_ASSERT_EQUAL(std::string("1.2.3.4"), dqvn::parse_ipify_response("1.2.3.4\n"));
    CPPUNIT_ASSERT_EQUAL(std::string("1.2.3.4"), dqvn::parse_ipify_response("  1.2.3.4  "));

    // The body must be a single valid IPv4 address.
    CPPUNIT_ASSERT_THROW(dqvn::parse_ipify_response(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::parse_ipify_response("not-an-ip"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::parse_ipify_response("8.8.8.8 8.8.4.4"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::parse_ipify_response("1.2.3.4.5"), std::invalid_argument);
}

void
PublicIpAddressSuite::testIrcIdentityFromAddressV4()
{
    // The example from the design: 127.0.0.1:16230.  Loopback is not a public
    // address, but the encoding is the same as for a public one.
    const dqvn::IrcIdentity id =
        dqvn::irc_identity_from_address(test_v4("127.0.0.1"), 16230);
    CPPUNIT_ASSERT_EQUAL(std::string("__fwAAAT9m"), id.nick);
    CPPUNIT_ASSERT_EQUAL(std::string("fwAAAT9m"), id.username);

    // A public address and the default IRC port: 8.8.8.8:6667.
    const dqvn::IrcIdentity id2 =
        dqvn::irc_identity_from_address(test_v4("8.8.8.8"), 6667);
    CPPUNIT_ASSERT_EQUAL(std::string("__CAgICBoL"), id2.nick);
    CPPUNIT_ASSERT_EQUAL(std::string("CAgICBoL"), id2.username);

    // The IPv4 username is the nick body: the address+port value, minus the
    // two underscore prefixes.
    CPPUNIT_ASSERT_EQUAL(id.username.size() + 2, id.nick.size());
}

void
PublicIpAddressSuite::testIrcIdentityFromAddressV6()
{
    // The example from the design: [::1]:16230.
    const dqvn::IrcIdentity id =
        dqvn::irc_identity_from_address(test_v6("::1"), 16230);
    CPPUNIT_ASSERT_EQUAL(std::string("__AAAAAAAAAAAAAAAAAAAAAT9m"), id.nick);
    CPPUNIT_ASSERT_EQUAL(std::string("AAAAAT9m"), id.username);

    // A public IPv6 address with a nonzero low 32 bits, so the username
    // exercises the low-32-bits-plus-port path: 2606:4700:4700::1111:9999.
    const dqvn::IrcIdentity id2 =
        dqvn::irc_identity_from_address(test_v6("2606:4700:4700::1111"), 9999);
    CPPUNIT_ASSERT_EQUAL(std::string("__JgZHAEcAAAAAAAAAAAAREScP"), id2.nick);
    CPPUNIT_ASSERT_EQUAL(std::string("AAAREScP"), id2.username);

    // The IPv6 username is shorter than the nick body (low 32 bits plus the
    // port, not the whole 128-bit address).
    CPPUNIT_ASSERT(id.username.size() < id.nick.size());
}

void
PublicIpAddressSuite::testIrcPeerFromNickRoundTripV4()
{
    // Encode then decode restores the original address and port for IPv4.
    const uint16_t ports[] = {1, 16230, 6667, 65535};
    for (uint16_t port : ports) {
        const dqvn::IrcIdentity id =
            dqvn::irc_identity_from_address(test_v4("127.0.0.1"), port);
        const dqvn::Peer peer = dqvn::irc_peer_from_nick(id.nick);
        CPPUNIT_ASSERT(peer.address.is_v4());
        CPPUNIT_ASSERT_EQUAL(std::string("127.0.0.1"), peer.address.to_string());
        CPPUNIT_ASSERT_EQUAL(port, peer.port);
    }

    // The golden value from the encoder test: 8.8.8.8:6667.
    const dqvn::Peer peer = dqvn::irc_peer_from_nick("__CAgICBoL");
    CPPUNIT_ASSERT(peer.address.is_v4());
    CPPUNIT_ASSERT_EQUAL(std::string("8.8.8.8"), peer.address.to_string());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(6667), peer.port);
}

void
PublicIpAddressSuite::testIrcPeerFromNickRoundTripV6()
{
    // Encode then decode restores the original address and port for IPv6.
    const uint16_t ports[] = {1, 16230, 9999, 65535};
    for (uint16_t port : ports) {
        const dqvn::IrcIdentity id =
            dqvn::irc_identity_from_address(test_v6("2606:4700:4700::1111"), port);
        const dqvn::Peer peer = dqvn::irc_peer_from_nick(id.nick);
        CPPUNIT_ASSERT(peer.address.is_v6());
        CPPUNIT_ASSERT_EQUAL(std::string("2606:4700:4700::1111"),
                             peer.address.to_string());
        CPPUNIT_ASSERT_EQUAL(port, peer.port);
    }

    // The golden value from the encoder test: 2606:4700:4700::1111:9999.
    const dqvn::Peer peer = dqvn::irc_peer_from_nick("__JgZHAEcAAAAAAAAAAAAREScP");
    CPPUNIT_ASSERT(peer.address.is_v6());
    CPPUNIT_ASSERT_EQUAL(std::string("2606:4700:4700::1111"),
                         peer.address.to_string());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(9999), peer.port);
}

void
PublicIpAddressSuite::testIrcPeerFromNickMalformed()
{
    // A nick that is not a discovery nick: missing, short, or wrong prefix.
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("fwAAAT9m"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("_fwAAAT9m"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__"), std::invalid_argument);

    // The body must be valid base64url.
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__!!!!"), std::invalid_argument);

    // The decoded body must be 6 (IPv4 + port) or 18 (IPv6 + port) bytes.
    // "AAAAAAA" is 7 base64url chars decoding to 5 zero bytes; the 16-char
    // body decodes to 12 zero bytes.
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__AAAAAAA"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::irc_peer_from_nick("__AAAAAAAAAAAAAAAA"),
                         std::invalid_argument);
}

void
PublicIpAddressSuite::testParseAdvertiseAddr()
{
    // Valid forms: a bare IPv4 and a bracketed IPv6, each with a port.
    {
        const std::optional<dqvn::Peer> peer =
            dqvn::parse_advertise_addr("1.2.3.4:16230");
        CPPUNIT_ASSERT(peer.has_value());
        CPPUNIT_ASSERT(peer->address.is_v4());
        CPPUNIT_ASSERT_EQUAL(std::string("1.2.3.4"), peer->address.to_string());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(16230), peer->port);
    }
    {
        const std::optional<dqvn::Peer> peer =
            dqvn::parse_advertise_addr("[2001::1]:16230");
        CPPUNIT_ASSERT(peer.has_value());
        CPPUNIT_ASSERT(peer->address.is_v6());
        CPPUNIT_ASSERT_EQUAL(std::string("2001::1"), peer->address.to_string());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(16230), peer->port);
    }
    {
        // A distinct port, as a NAT/port-forwarding case would configure.
        const std::optional<dqvn::Peer> peer =
            dqvn::parse_advertise_addr("[2001:db8::1]:16240");
        CPPUNIT_ASSERT(peer.has_value());
        CPPUNIT_ASSERT_EQUAL(std::string("2001:db8::1"), peer->address.to_string());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(16240), peer->port);
    }
    {
        // The port range is 1..65535 inclusive at both ends.
        const std::optional<dqvn::Peer> min_port =
            dqvn::parse_advertise_addr("1.2.3.4:1");
        CPPUNIT_ASSERT(min_port.has_value());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(1), min_port->port);
        const std::optional<dqvn::Peer> max_port =
            dqvn::parse_advertise_addr("1.2.3.4:65535");
        CPPUNIT_ASSERT(max_port.has_value());
        CPPUNIT_ASSERT_EQUAL(static_cast<uint16_t>(65535), max_port->port);
    }

    // Malformed forms all come back empty.
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4").has_value());        // no port
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:0").has_value());      // port 0
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:65536").has_value());  // one past max
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:70000").has_value());  // far past max
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:16x30").has_value());  // non-digit
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:16230 ").has_value()); // trailing junk
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("").has_value());               // empty
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr(":16230").has_value());         // empty host
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("1.2.3.4:").has_value());       // empty port
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("not-an-address:16230").has_value());

    // IPv6 must be bracketed; unbracketed and half-bracketed forms are
    // rejected.
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("2001:db8::1:16230").has_value());
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("[2001:db8::1:16230").has_value()); // no ']'
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("[2001:db8::1]16230").has_value()); // no ':' after ']'
    CPPUNIT_ASSERT(!dqvn::parse_advertise_addr("[]:16230").has_value());           // empty brackets
}

// Exercises dqvn::Timestamp parsing against known unix epoch instants,
// verified with `date -u -d ... +%s`.  Parsing goes through
// Platform::strptime() + Platform::timegm(), so like the PlatformSuite it is
// exercised only on the Linux build.
class TimestampSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(TimestampSuite);
    CPPUNIT_TEST(testParseIsoVariants);
    CPPUNIT_TEST(testParseIsoPreEpoch);
    CPPUNIT_TEST(testParseIsoInvalidThrows);
    CPPUNIT_TEST(testParseAdifVariants);
    CPPUNIT_TEST(testParseAdifPreEpoch);
    CPPUNIT_TEST(testParseAdifInvalidThrows);
    CPPUNIT_TEST(testIsoAdifAgree);
    CPPUNIT_TEST(testGetTimestampBuckets);
    CPPUNIT_TEST(testGetTimestampBucketsPreEpoch);
    CPPUNIT_TEST(testGetTimestampBucketsUnrepresentableThrows);
    CPPUNIT_TEST(testGetTimestampBucketsEvenThrows);
    CPPUNIT_TEST(testGetTimestampBucketsZeroMinutesThrows);
    CPPUNIT_TEST(testGetTimestampBucketsCapThrows);
    CPPUNIT_TEST(testGetDateForTimestamp);
    CPPUNIT_TEST(testGetDateForTimestampPreEpoch);
    CPPUNIT_TEST(testGetDateForTimestampRoundTrip);
    CPPUNIT_TEST(testGetDateForTimestampUnrepresentableThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testParseIsoVariants();
    void testParseIsoPreEpoch();
    void testParseIsoInvalidThrows();
    void testParseAdifVariants();
    void testParseAdifPreEpoch();
    void testParseAdifInvalidThrows();
    void testIsoAdifAgree();
    void testGetTimestampBuckets();
    void testGetTimestampBucketsPreEpoch();
    void testGetTimestampBucketsUnrepresentableThrows();
    void testGetTimestampBucketsEvenThrows();
    void testGetTimestampBucketsZeroMinutesThrows();
    void testGetTimestampBucketsCapThrows();
    void testGetDateForTimestamp();
    void testGetDateForTimestampPreEpoch();
    void testGetDateForTimestampRoundTrip();
    void testGetDateForTimestampUnrepresentableThrows();
};

// cppunit cannot stringify std::vector, so compare bucket lists element-wise.
static void
check_buckets(const std::vector<int64_t>& expected,
              const std::vector<int64_t>& actual)
{
    CPPUNIT_ASSERT_EQUAL(expected.size(), actual.size());
    for (size_t i = 0; i < expected.size(); ++i)
        CPPUNIT_ASSERT_EQUAL(expected[i], actual[i]);
}

// 2026-08-10 14:30:59 UTC == 1786372259 and 2026-08-10 14:30:00 UTC ==
// 1786372200.
CPPUNIT_TEST_SUITE_REGISTRATION(TimestampSuite);

void
TimestampSuite::testParseIsoVariants()
{
    const int64_t expected = 1786372259;
    // The "T" separator, a space separator, a trailing "Z", and no trailing
    // "Z" are each accepted independently.
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_iso("2026-08-10T14:30:59Z"));
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_iso("2026-08-10 14:30:59Z"));
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_iso("2026-08-10T14:30:59"));
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_iso("2026-08-10 14:30:59"));
}

void
TimestampSuite::testParseIsoPreEpoch()
{
    // Dates before 1970 parse to negative values.  1969-12-31 23:59:59 UTC is
    // -1, the value timegm() also uses as its failure sentinel, so this also
    // exercises the errno disambiguation in parse_with_formats().
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(-1),
                         dqvn::Timestamp::parse_iso("1969-12-31T23:59:59Z"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(-1),
                         dqvn::Timestamp::parse_iso("1969-12-31 23:59:59"));
    // 1918-11-11 11:00:00 UTC: the World War I armistice came into effect at
    // the eleventh hour of the eleventh day of the eleventh month.
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(-1613826000),
                         dqvn::Timestamp::parse_iso("1918-11-11T11:00:00Z"));
}

void
TimestampSuite::testParseIsoInvalidThrows()
{
    // Empty input, non-timestamp text, a truncated timestamp, and an
    // out-of-range field value all fail with std::invalid_argument.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("not-a-date"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-10T14:30"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-13-40T14:30:59Z"), std::invalid_argument);
}

void
TimestampSuite::testParseAdifVariants()
{
    // Date and time, with or without the separating space, and with or
    // without the seconds field.
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1786372259),
                         dqvn::Timestamp::parse_adif("20260810 143059"));
    // The unspaced HHMMSS form must not be truncated to HHMM by the
    // seconds-omitted format (which would yield 14:30:00, not 14:30:59).
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1786372259),
                         dqvn::Timestamp::parse_adif("20260810143059"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1786372200),
                         dqvn::Timestamp::parse_adif("20260810 1430"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1786372200),
                         dqvn::Timestamp::parse_adif("202608101430"));
}

void
TimestampSuite::testParseAdifPreEpoch()
{
    // The ADIF encodings of the same pre-1970 instants, spaced and unspaced.
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(-1),
                         dqvn::Timestamp::parse_adif("19691231235959"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(-1),
                         dqvn::Timestamp::parse_adif("19691231 235959"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(-1613826000),
                         dqvn::Timestamp::parse_adif("19181111 110000"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(-1613826000),
                         dqvn::Timestamp::parse_adif("19181111110000"));
}

void
TimestampSuite::testParseAdifInvalidThrows()
{
    // Empty input, too-few date digits, an out-of-range field value, and a
    // bare hour (no minutes) all fail with std::invalid_argument.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("2026081"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20261310 1430"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20260810 14"), std::invalid_argument);
}

void
TimestampSuite::testIsoAdifAgree()
{
    // The two encodings of the same instant agree.
    const int64_t expected = 1786372259;
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_iso("2026-08-10T14:30:59Z"));
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_adif("20260810 143059"));
}

void
TimestampSuite::testGetTimestampBuckets()
{
    const int64_t ts = 1786372259;    // 2026-08-10 14:30:59 UTC

    // The example from the spec: 5 buckets of 10 minutes.  The timestamp is
    // floored onto the 10-minute boundary at 14:30:00 (1786372200), and the
    // buckets sit at offsets of -20, -10, 0, +10, and +20 minutes.
    check_buckets({1786371000, 1786371600, 1786372200, 1786372800, 1786373400},
                  dqvn::Timestamp::get_timestamp_buckets(ts, 5, 10));

    // The POC shape: 3 buckets of 5 minutes, offsets -5, 0, +5 minutes.
    check_buckets({1786371900, 1786372200, 1786372500},
                  dqvn::Timestamp::get_timestamp_buckets(ts, 3, 5));

    // A single bucket is just the quantized base.
    check_buckets({1786372200},
                  dqvn::Timestamp::get_timestamp_buckets(ts, 1, 10));

    // A timestamp already on a bucket boundary quantizes to itself.
    check_buckets({1786371000, 1786371600, 1786372200, 1786372800, 1786373400},
                  dqvn::Timestamp::get_timestamp_buckets(1786372200, 5, 10));

    // Composes with the parsers: parse the timestamp string, then bucket it.
    check_buckets(
        {1786371000, 1786371600, 1786372200, 1786372800, 1786373400},
        dqvn::Timestamp::get_timestamp_buckets(
            dqvn::Timestamp::parse_iso("2026-08-10T14:30:59Z"), 5, 10));
}

void
TimestampSuite::testGetTimestampBucketsEvenThrows()
{
    // Zero or an even bucket count is rejected; odd counts are accepted.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_timestamp_buckets(1786372200, 0, 10),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_timestamp_buckets(1786372200, 2, 10),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_timestamp_buckets(1786372200, 4, 10),
                         std::invalid_argument);
    CPPUNIT_ASSERT_NO_THROW(dqvn::Timestamp::get_timestamp_buckets(1786372200, 1, 10));
    CPPUNIT_ASSERT_NO_THROW(dqvn::Timestamp::get_timestamp_buckets(1786372200, 3, 10));
    CPPUNIT_ASSERT_NO_THROW(dqvn::Timestamp::get_timestamp_buckets(1786372200, 5, 10));
}

void
TimestampSuite::testGetTimestampBucketsCapThrows()
{
    // An odd count larger than the 1001-bucket cap is rejected up front, so a
    // caller cannot ask get_timestamp_buckets to allocate an absurdly large
    // vector (2^32-1 buckets would be ~34 GB).
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_timestamp_buckets(1786372200, 1003, 10),
                         std::invalid_argument);
    CPPUNIT_ASSERT_NO_THROW(dqvn::Timestamp::get_timestamp_buckets(1786372200, 1001, 10));
}

void
TimestampSuite::testGetTimestampBucketsZeroMinutesThrows()
{
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_timestamp_buckets(1786372200, 3, 0),
                         std::invalid_argument);
}

void
TimestampSuite::testGetTimestampBucketsPreEpoch()
{
    // A pre-1970 timestamp floors onto the bucket boundary at or below it:
    // -1 (1969-12-31 23:59:59) floors to -300 with 5-minute buckets, so the
    // 3-bucket window spans -600, -300, and 0.
    check_buckets({-600, -300, 0},
                  dqvn::Timestamp::get_timestamp_buckets(-1, 3, 5));
    // 1918-11-11 11:00:00 (the World War I armistice) sits exactly on a 5-minute
    // boundary, so the buckets straddle it symmetrically.  This also exercises
    // composing the parser with a pre-epoch instant.
    check_buckets({-1613826300, -1613826000, -1613825700},
                  dqvn::Timestamp::get_timestamp_buckets(
                      dqvn::Timestamp::parse_iso("1918-11-11T11:00:00Z"), 3, 5));
    // A single pre-epoch bucket still works.
    check_buckets({-300},
                  dqvn::Timestamp::get_timestamp_buckets(-1, 1, 5));
}

void
TimestampSuite::testGetTimestampBucketsUnrepresentableThrows()
{
    // Timestamps within a bucket of the int64 extremes are rejected rather
    // than silently overflowing the floor or the window.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_timestamp_buckets(INT64_MIN, 3, 5),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_timestamp_buckets(INT64_MAX, 3, 5),
                         std::invalid_argument);
    // A window too wide to represent (half * bucket_seconds would overflow
    // int64) is rejected before any arithmetic.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_timestamp_buckets(0, 4294967295u, 4294967295u),
                         std::invalid_argument);
}

void
TimestampSuite::testGetDateForTimestamp()
{
    // Known instants and their UTC dates (all verified with `date -u -d ...`):
    // 2026-08-10T14:30:59Z == 1786372259, 2026-08-10T00:00:00Z == 1786320000,
    // 2026-08-10T23:59:59Z == 1786406399, 2026-03-05T08:00:00Z == 1772697600,
    // 0 == 1970-01-01T00:00:00Z, 2025-12-31T23:59:59Z == 1767225599, and
    // 2026-01-01T00:00:00Z == 1767225600.
    CPPUNIT_ASSERT_EQUAL(std::string("2026-08-10"),
                         dqvn::Timestamp::get_date_for_timestamp(1786372259));
    // A timestamp already at midnight, and one at the last second of the day,
    // both map to the same date.
    CPPUNIT_ASSERT_EQUAL(std::string("2026-08-10"),
                         dqvn::Timestamp::get_date_for_timestamp(1786320000));
    CPPUNIT_ASSERT_EQUAL(std::string("2026-08-10"),
                         dqvn::Timestamp::get_date_for_timestamp(1786406399));
    CPPUNIT_ASSERT_EQUAL(std::string("2026-03-05"),
                         dqvn::Timestamp::get_date_for_timestamp(1772697600));
    CPPUNIT_ASSERT_EQUAL(std::string("1970-01-01"),
                         dqvn::Timestamp::get_date_for_timestamp(0));
    // Midnight on January 1, 2026 is the instant after the last second of 2025.
    CPPUNIT_ASSERT_EQUAL(std::string("2025-12-31"),
                         dqvn::Timestamp::get_date_for_timestamp(1767225599));
    CPPUNIT_ASSERT_EQUAL(std::string("2026-01-01"),
                         dqvn::Timestamp::get_date_for_timestamp(1767225600));
}

void
TimestampSuite::testGetDateForTimestampPreEpoch()
{
    // Pre-1970 dates map to their (negative) epoch instants: -1 is the last
    // second of 1969, and 1918-11-11T11:00:00Z (the World War I armistice) ==
    // -1613826000.
    CPPUNIT_ASSERT_EQUAL(std::string("1969-12-31"),
                         dqvn::Timestamp::get_date_for_timestamp(-1));
    CPPUNIT_ASSERT_EQUAL(std::string("1918-11-11"),
                         dqvn::Timestamp::get_date_for_timestamp(-1613826000));
}

void
TimestampSuite::testGetDateForTimestampRoundTrip()
{
    // The date string is the date-only prefix of the ISO encoding of the same
    // instant.
    const std::string iso = "2026-08-10T14:30:59Z";
    CPPUNIT_ASSERT_EQUAL(iso.substr(0, 10),
                         dqvn::Timestamp::get_date_for_timestamp(
                             dqvn::Timestamp::parse_iso(iso)));
    const std::string pre = "1918-11-11T11:00:00Z";
    CPPUNIT_ASSERT_EQUAL(pre.substr(0, 10),
                         dqvn::Timestamp::get_date_for_timestamp(
                             dqvn::Timestamp::parse_iso(pre)));
}

void
TimestampSuite::testGetDateForTimestampUnrepresentableThrows()
{
    // Instants the platform cannot represent as a UTC calendar time throw
    // rather than returning an unspecified or truncated date.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_date_for_timestamp(INT64_MIN),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::get_date_for_timestamp(INT64_MAX),
                         std::runtime_error);
}

// Tests for dqvn::Qso.  Timestamp expectations use the verified epochs from
// the TimestampSuite: 2026-08-10T14:30:59Z == 1786372259 and
// 1918-11-11T11:00:00Z == -1613826000.
class QsoSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QsoSuite);
    CPPUNIT_TEST(testDefaultConstructor);
    CPPUNIT_TEST(testFullConstructor);
    CPPUNIT_TEST(testIsoTimestampConstructor);
    CPPUNIT_TEST(testAccessorsAndSetters);
    CPPUNIT_TEST(testTimestampIsoSetter);
    CPPUNIT_TEST(testTimestampAdifSetter);
    CPPUNIT_TEST(testTimestampInvalidThrows);
    CPPUNIT_TEST(testAwards);
    CPPUNIT_TEST(testSettersResetNormalized);
    CPPUNIT_TEST(testNormalize);
    CPPUNIT_TEST(testNormalizeBand);
    CPPUNIT_TEST(testNormalizeModeMapping);
    CPPUNIT_TEST(testNormalizeModeAdif);
    CPPUNIT_TEST(testNormalizeIdempotent);
    CPPUNIT_TEST(testValidate);
    CPPUNIT_TEST(testMatchStrings);
    CPPUNIT_TEST(testMatchStringsSortedCallsigns);
    CPPUNIT_TEST(testMatchStringsNormalizes);
    CPPUNIT_TEST(testMatchStringsCustomBuckets);
    CPPUNIT_TEST(testMatchStringsInvalidBucketsThrow);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultConstructor();
    void testFullConstructor();
    void testIsoTimestampConstructor();
    void testAccessorsAndSetters();
    void testTimestampIsoSetter();
    void testTimestampAdifSetter();
    void testTimestampInvalidThrows();
    void testAwards();
    void testSettersResetNormalized();
    void testNormalize();
    void testNormalizeBand();
    void testNormalizeModeMapping();
    void testNormalizeModeAdif();
    void testNormalizeIdempotent();
    void testValidate();
    void testMatchStrings();
    void testMatchStringsSortedCallsigns();
    void testMatchStringsNormalizes();
    void testMatchStringsCustomBuckets();
    void testMatchStringsInvalidBucketsThrow();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QsoSuite);

void
QsoSuite::testDefaultConstructor()
{
    const dqvn::Qso q;
    CPPUNIT_ASSERT(q.my_call().empty());
    CPPUNIT_ASSERT(q.their_call().empty());
    CPPUNIT_ASSERT(q.band().empty());
    CPPUNIT_ASSERT(q.mode().empty());
    CPPUNIT_ASSERT(q.timestamp() == 0);
    // The awards object starts as an empty JSON object, not null.
    CPPUNIT_ASSERT(q.awards().is_object());
    CPPUNIT_ASSERT(q.awards().empty());
    CPPUNIT_ASSERT(!q.is_normalized());
}

void
QsoSuite::testFullConstructor()
{
    const dqvn::Qso q("K1ABC", "W2DEF", "20m", "SSB", 1786372259);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), q.my_call());
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), q.their_call());
    CPPUNIT_ASSERT_EQUAL(std::string("20m"), q.band());
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), q.mode());
    CPPUNIT_ASSERT(q.timestamp() == 1786372259);
    // A freshly constructed QSO is never already normalized, even though its
    // inputs happen to be.
    CPPUNIT_ASSERT(!q.is_normalized());
}

void
QsoSuite::testIsoTimestampConstructor()
{
    // The string form of the constructor parses an ISO 8601 timestamp.
    const dqvn::Qso q("K1ABC", "W2DEF", "20m", "SSB", "2026-08-10T14:30:59Z");
    CPPUNIT_ASSERT(q.timestamp() == 1786372259);
    CPPUNIT_ASSERT(!q.is_normalized());
}

void
QsoSuite::testAccessorsAndSetters()
{
    dqvn::Qso q;
    q.set_my_call("K1ABC");
    q.set_their_call("W2DEF");
    q.set_band("40m");
    q.set_mode("CW");
    q.set_timestamp(1786372259);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), q.my_call());
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), q.their_call());
    CPPUNIT_ASSERT_EQUAL(std::string("40m"), q.band());
    CPPUNIT_ASSERT_EQUAL(std::string("CW"), q.mode());
    CPPUNIT_ASSERT(q.timestamp() == 1786372259);
}

void
QsoSuite::testTimestampIsoSetter()
{
    dqvn::Qso q;
    q.set_timestamp_iso("2026-08-10T14:30:59Z");
    CPPUNIT_ASSERT(q.timestamp() == 1786372259);
    // Dates before the unix epoch are accepted and stored as negative values.
    q.set_timestamp_iso("1918-11-11T11:00:00Z");
    CPPUNIT_ASSERT(q.timestamp() == -1613826000);
}

void
QsoSuite::testTimestampAdifSetter()
{
    dqvn::Qso q;
    q.set_timestamp_adif("20260810 143059");
    CPPUNIT_ASSERT(q.timestamp() == 1786372259);
    q.set_timestamp_adif("19181111 110000");
    CPPUNIT_ASSERT(q.timestamp() == -1613826000);
}

void
QsoSuite::testTimestampInvalidThrows()
{
    dqvn::Qso q;
    CPPUNIT_ASSERT_THROW(q.set_timestamp_iso("not a timestamp"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(q.set_timestamp_adif("not a timestamp"), std::invalid_argument);
    // The ISO-timestamp constructor rejects malformed input too.
    CPPUNIT_ASSERT_THROW(dqvn::Qso("K1ABC", "W2DEF", "20m", "SSB", "not a timestamp"),
                         std::invalid_argument);
}

void
QsoSuite::testAwards()
{
    dqvn::Qso q;
    q.set_awards({{"state", "OH"}, {"county", "CUYAHOGA"}, {"dxcc", 291}, {"grid", "FN31"}});
    CPPUNIT_ASSERT_EQUAL(std::string("OH"), q.awards().at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("CUYAHOGA"), q.awards().at("county").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(291, q.awards().at("dxcc").get<int>());
    CPPUNIT_ASSERT_EQUAL(std::string("FN31"), q.awards().at("grid").get<std::string>());

    // The mutable accessor lets callers extend the object in place.
    q.awards()["cq_zone"] = 4;
    CPPUNIT_ASSERT_EQUAL(4, q.awards().at("cq_zone").get<int>());

    // set_awards() replaces the whole object.
    const nlohmann::json fresh = {{"grid", "DM03"}};
    q.set_awards(fresh);
    CPPUNIT_ASSERT_EQUAL(std::string("DM03"), q.awards().at("grid").get<std::string>());
    CPPUNIT_ASSERT(q.awards().size() == 1);
}

void
QsoSuite::testSettersResetNormalized()
{
    // Every setter, including the timestamp-string and awards forms, clears
    // the normalized flag once normalize() has set it.
    dqvn::Qso q;
    q.normalize();
    CPPUNIT_ASSERT(q.is_normalized());

    q.set_my_call("K1ABC");
    CPPUNIT_ASSERT(!q.is_normalized());
    q.normalize();
    q.set_their_call("W2DEF");
    CPPUNIT_ASSERT(!q.is_normalized());
    q.normalize();
    q.set_band("40m");
    CPPUNIT_ASSERT(!q.is_normalized());
    q.normalize();
    q.set_mode("CW");
    CPPUNIT_ASSERT(!q.is_normalized());
    q.normalize();
    q.set_timestamp(1);
    CPPUNIT_ASSERT(!q.is_normalized());
    q.normalize();
    q.set_timestamp_iso("2026-08-10T14:30:59Z");
    CPPUNIT_ASSERT(!q.is_normalized());
    q.normalize();
    q.set_timestamp_adif("20260810 143059");
    CPPUNIT_ASSERT(!q.is_normalized());
    q.normalize();
    q.set_awards({{"grid", "FN31"}});
    CPPUNIT_ASSERT(!q.is_normalized());
}

void
QsoSuite::testNormalize()
{
    // Lowercase callsigns and mode get uppercased (band is normalized to the
    // lowercase ADIF form, covered in testNormalizeBand); characters that are
    // not legal in a callsign are stripped.
    dqvn::Qso q(" k1abc!", "W2DEF/p", "40m", "usb", 1786372259);
    q.set_awards({{"grid", "FN31"}});
    q.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), q.my_call());
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF/P"), q.their_call());
    CPPUNIT_ASSERT_EQUAL(std::string("40m"), q.band());
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), q.mode());
    // normalize() leaves the timestamp and awards untouched.
    CPPUNIT_ASSERT(q.timestamp() == 1786372259);
    CPPUNIT_ASSERT_EQUAL(std::string("FN31"), q.awards().at("grid").get<std::string>());
    CPPUNIT_ASSERT(q.is_normalized());
}

void
QsoSuite::testNormalizeBand()
{
    // The ADIF band enumeration is canonical and lowercase; input is matched
    // case- and space-insensitively.
    dqvn::Qso a("K1ABC", "W2DEF", "40M", "SSB", 1786372259);
    a.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("40m"), a.band());
    dqvn::Qso b("K1ABC", "W2DEF", "70 CM", "SSB", 1786372259);
    b.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("70cm"), b.band());

    // Common aliases map to their ADIF bands: 75m is the voice segment of the
    // 80m allocation, and 2200m the common name for the 2190m band.
    dqvn::Qso c("K1ABC", "W2DEF", "75m", "SSB", 1786372259);
    c.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("80m"), c.band());
    dqvn::Qso d("K1ABC", "W2DEF", "2200m", "SSB", 1786372259);
    d.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("2190m"), d.band());

    // A band the ADIF list does not cover passes through lowercased, so
    // normalize() stays total even for unusual segments or frequency notation.
    dqvn::Qso e("K1ABC", "W2DEF", "5MHz", "SSB", 1786372259);
    e.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("5mhz"), e.band());
}

void
QsoSuite::testNormalizeModeMapping()
{
    // The two single-sideband modes map to SSB (proposal.md "Normalization");
    // other modes pass through uppercased.
    dqvn::Qso a("K1ABC", "W2DEF", "40m", "LSB", 1786372259);
    a.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), a.mode());
    dqvn::Qso b("K1ABC", "W2DEF", "40m", "usb", 1786372259);
    b.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), b.mode());
    dqvn::Qso c("K1ABC", "W2DEF", "40m", "cw", 1786372259);
    c.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("CW"), c.mode());
    dqvn::Qso d("K1ABC", "W2DEF", "40m", "ft8", 1786372259);
    d.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("FT8"), d.mode());
}

void
QsoSuite::testNormalizeModeAdif()
{
    // A submode that is not itself a valid mode normalizes to its primary mode
    // (the ADIF mode enumeration's second column).
    dqvn::Qso a("K1ABC", "W2DEF", "20m", "FSKHELL", 1786372259);
    a.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("HELL"), a.mode());

    // A submode that is ALSO a valid mode (an import-only mode) is kept, not
    // mapped to its parent: PSK31 stays PSK31 even though it is a submode of
    // PSK.
    dqvn::Qso b("K1ABC", "W2DEF", "20m", "PSK31", 1786372259);
    b.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("PSK31"), b.mode());

    // Matching is case-insensitive.
    dqvn::Qso c("K1ABC", "W2DEF", "20m", "fskhell", 1786372259);
    c.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("HELL"), c.mode());
    dqvn::Qso d("K1ABC", "W2DEF", "20m", "psk31", 1786372259);
    d.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("PSK31"), d.mode());

    // LSB and USB are ADIF submodes of SSB.
    dqvn::Qso e("K1ABC", "W2DEF", "20m", "LSB", 1786372259);
    e.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), e.mode());

    // More submode -> mode mappings, including a submode with spaces.
    dqvn::Qso f("K1ABC", "W2DEF", "20m", "JT9-1", 1786372259);
    f.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("JT9"), f.mode());
    dqvn::Qso g("K1ABC", "W2DEF", "20m", "VARA FM 1200", 1786372259);
    g.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("DYNAMIC"), g.mode());
    dqvn::Qso h("K1ABC", "W2DEF", "20m", "OLIVIA 4/125", 1786372259);
    h.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("OLIVIA"), h.mode());
    dqvn::Qso i("K1ABC", "W2DEF", "20m", "DMR", 1786372259);
    i.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("DIGITALVOICE"), i.mode());

    // A valid mode that has no submodes stays put.
    dqvn::Qso j("K1ABC", "W2DEF", "20m", "FT8", 1786372259);
    j.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("FT8"), j.mode());

    // A mode the ADIF enumeration does not cover passes through uppercased, so
    // normalize() stays total.
    dqvn::Qso k("K1ABC", "W2DEF", "20m", "foobar", 1786372259);
    k.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("FOOBAR"), k.mode());
}

void
QsoSuite::testValidate()
{
    // A QSO on a valid band and mode validates.
    dqvn::Qso good("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    CPPUNIT_ASSERT(good.validate());

    // A QSO that is not yet normalized is normalized first, so an uppercase
    // band and a submode validate after the implicit normalize(), which is
    // visible afterwards.
    dqvn::Qso submode("K1ABC", "W2DEF", "40M", "FSKHELL", 1786372259);
    CPPUNIT_ASSERT(submode.validate());
    CPPUNIT_ASSERT(submode.is_normalized());
    CPPUNIT_ASSERT_EQUAL(std::string("40m"), submode.band());
    CPPUNIT_ASSERT_EQUAL(std::string("HELL"), submode.mode());

    // A band the ADIF list does not cover fails validation.
    dqvn::Qso bad_band("K1ABC", "W2DEF", "5MHz", "SSB", 1786372259);
    CPPUNIT_ASSERT(!bad_band.validate());

    // A mode the ADIF enumeration does not cover fails validation.
    dqvn::Qso bad_mode("K1ABC", "W2DEF", "40m", "FOOBAR", 1786372259);
    CPPUNIT_ASSERT(!bad_mode.validate());

    // A submode that is also a valid mode (PSK31) validates.
    dqvn::Qso psk31("K1ABC", "W2DEF", "40m", "PSK31", 1786372259);
    CPPUNIT_ASSERT(psk31.validate());

    // A default QSO (empty band and mode) is not valid.
    dqvn::Qso empty;
    CPPUNIT_ASSERT(!empty.validate());
}

void
QsoSuite::testMatchStrings()
{
    // 2026-08-10T14:30:59Z quantizes to the 14:30 5-minute bucket, so the
    // three buckets are 14:25/14:30/14:35.  Each match string is
    // "call1|call2|band|mode|<bucket_timestamp>", in ascending bucket order.
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    const std::vector<dqvn::Qso::MatchString> matches = q.match_strings();
    const std::vector<int64_t> buckets = dqvn::Timestamp::get_timestamp_buckets(1786372259, 3, 5);
    CPPUNIT_ASSERT(matches.size() == 3);
    CPPUNIT_ASSERT(matches.size() == buckets.size());
    for (size_t i = 0; i < matches.size(); ++i) {
        CPPUNIT_ASSERT(matches[i].timestamp == buckets[i]);
        CPPUNIT_ASSERT(matches[i].match_string ==
                       "K1ABC|W2DEF|40m|SSB|" + std::to_string(buckets[i]));
    }
}

void
QsoSuite::testMatchStringsSortedCallsigns()
{
    // Both sides of the QSO must produce identical match strings, so the
    // callsigns are sorted lexicographically regardless of which station is
    // "mine".
    dqvn::Qso a("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    dqvn::Qso b("W2DEF", "K1ABC", "40m", "SSB", 1786372259);
    const std::vector<dqvn::Qso::MatchString> ma = a.match_strings();
    const std::vector<dqvn::Qso::MatchString> mb = b.match_strings();
    CPPUNIT_ASSERT(ma.size() == mb.size());
    for (size_t i = 0; i < ma.size(); ++i) {
        CPPUNIT_ASSERT(ma[i].match_string == mb[i].match_string);
        CPPUNIT_ASSERT(ma[i].timestamp == mb[i].timestamp);
    }
}

void
QsoSuite::testMatchStringsNormalizes()
{
    // An un-normalized QSO is normalized first, so the match strings use the
    // sorted, uppercased callsigns and normalized band/mode.
    dqvn::Qso q("w2def", "k1abc", "40M", "usb", 1786372259);
    const std::vector<dqvn::Qso::MatchString> matches = q.match_strings();
    CPPUNIT_ASSERT(q.is_normalized());
    CPPUNIT_ASSERT(matches.size() == 3);
    for (const dqvn::Qso::MatchString& m : matches) {
        CPPUNIT_ASSERT(m.match_string.rfind("K1ABC|W2DEF|40m|SSB|", 0) == 0);
        // Exactly four '|' separators: call1, call2, band, mode, timestamp.
        CPPUNIT_ASSERT(std::count(m.match_string.begin(), m.match_string.end(), '|') == 4);
    }
}

void
QsoSuite::testMatchStringsCustomBuckets()
{
    // 5 buckets of 10 minutes produce 5 match strings spaced 10 minutes apart.
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    const std::vector<dqvn::Qso::MatchString> matches = q.match_strings(5, 10);
    const std::vector<int64_t> buckets = dqvn::Timestamp::get_timestamp_buckets(1786372259, 5, 10);
    CPPUNIT_ASSERT(matches.size() == 5);
    CPPUNIT_ASSERT(matches.size() == buckets.size());
    for (size_t i = 0; i < matches.size(); ++i) {
        CPPUNIT_ASSERT(matches[i].timestamp == buckets[i]);
        CPPUNIT_ASSERT(matches[i].match_string ==
                       "K1ABC|W2DEF|40m|SSB|" + std::to_string(buckets[i]));
    }
}

void
QsoSuite::testMatchStringsInvalidBucketsThrow()
{
    // The bucket parameters are validated by Timestamp::get_timestamp_buckets
    // and rejected the same way.
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    CPPUNIT_ASSERT_THROW(q.match_strings(0, 5), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(q.match_strings(2, 5), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(q.match_strings(3, 0), std::invalid_argument);
    // An odd count over the cap is rejected by get_timestamp_buckets too.
    CPPUNIT_ASSERT_THROW(q.match_strings(1003, 5), std::invalid_argument);
}

void
QsoSuite::testNormalizeIdempotent()
{
    // Normalizing already-normalized values is a no-op, so calling normalize()
    // twice yields the same result.
    dqvn::Qso q("k1abc", "w2def/p", "40m", "usb", 1786372259);
    q.normalize();
    const std::string once = q.my_call() + "|" + q.their_call() + "|" + q.band() + "|" + q.mode();
    q.normalize();
    const std::string twice = q.my_call() + "|" + q.their_call() + "|" + q.band() + "|" + q.mode();
    CPPUNIT_ASSERT(once == twice);
    CPPUNIT_ASSERT(q.is_normalized());

    // An aliased band converges on the first pass: 75m -> 80m, and stays 80m.
    dqvn::Qso r("k1abc", "w2def", "75m", "usb", 1786372259);
    r.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("80m"), r.band());
    r.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("80m"), r.band());
}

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
// scope like the HashProfileSuite does for dqvn::HashProfile.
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
};

CPPUNIT_TEST_SUITE_REGISTRATION(LogSuite);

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

// ---- ComponentState -------------------------------------------------------

class ComponentStateSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ComponentStateSuite);
    CPPUNIT_TEST(testDefaultId);
    CPPUNIT_TEST(testSetId);
    CPPUNIT_TEST(testKeypair);
    CPPUNIT_TEST(testConnections);
    CPPUNIT_TEST(testConnectionDefaults);
    CPPUNIT_TEST(testComment);
    CPPUNIT_TEST(testNetwork);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultId();
    void testSetId();
    void testKeypair();
    void testConnections();
    void testConnectionDefaults();
    void testComment();
    void testNetwork();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ComponentStateSuite);

void
ComponentStateSuite::testDefaultId()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(cs.id().empty());

    dqvn::ComponentState cs2("hello");
    CPPUNIT_ASSERT_EQUAL(std::string("hello"), cs2.id());
}

void
ComponentStateSuite::testSetId()
{
    dqvn::ComponentState cs;
    cs.set_id("abc-123");
    CPPUNIT_ASSERT_EQUAL(std::string("abc-123"), cs.id());
}

void
ComponentStateSuite::testKeypair()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(!cs.keypair());  // null by default

    auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    cs.set_keypair(kp);
    CPPUNIT_ASSERT(!!cs.keypair());
    CPPUNIT_ASSERT(cs.keypair()->has_private());

    // Round-trip PEM
    const std::string pem = cs.keypair()->private_key_pem();
    auto loaded = dqvn::crypto::Ed25519KeyPair::load_private_key_pem(pem);
    cs.set_keypair(std::make_shared<dqvn::crypto::Ed25519KeyPair>(std::move(loaded)));
    CPPUNIT_ASSERT_EQUAL(pem, cs.keypair()->private_key_pem());
}

void
ComponentStateSuite::testConnections()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(cs.connections().empty());

    dqvn::Connection conn;
    conn.peer = dqvn::Peer{boost::asio::ip::make_address("127.0.0.1"), 16230};
    conn.state = dqvn::ConnectionState::established;
    cs.connections().push_back(conn);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), cs.connections().size());
    CPPUNIT_ASSERT_EQUAL(uint16_t(16230), cs.connections()[0].peer.port);
    CPPUNIT_ASSERT(cs.connections()[0].state == dqvn::ConnectionState::established);
}

void
ComponentStateSuite::testConnectionDefaults()
{
    dqvn::Connection conn;
    // ConnectionType defaults to node
    CPPUNIT_ASSERT(conn.type == dqvn::ConnectionType::node);
    // ConnectionState defaults to disconnected
    CPPUNIT_ASSERT(conn.state == dqvn::ConnectionState::disconnected);
    // peer_info defaults to empty
    CPPUNIT_ASSERT(!conn.peer_info.has_value());
}

void
ComponentStateSuite::testComment()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(cs.comment().empty());

    cs.set_comment("Welcome to DQVN node");
    CPPUNIT_ASSERT_EQUAL(std::string("Welcome to DQVN node"), cs.comment());
}

void
ComponentStateSuite::testNetwork()
{
    dqvn::ComponentState cs;
    CPPUNIT_ASSERT(cs.network().empty());

    cs.set_network("test");
    CPPUNIT_ASSERT_EQUAL(std::string("test"), cs.network());

    cs.set_network("main");
    CPPUNIT_ASSERT_EQUAL(std::string("main"), cs.network());
}

// Tests for dqvn::Message and the payload classes: wire-format serialization,
// deserialization, message-id generation, TTL assignment, and signing.
class MessageSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageSuite);
    CPPUNIT_TEST(testHeaderRoundTrip);
    CPPUNIT_TEST(testNodeHelloRoundTrip);
    CPPUNIT_TEST(testClientHelloRoundTrip);
    CPPUNIT_TEST(testPingPong);
    CPPUNIT_TEST(testMsgIdFormat);
    CPPUNIT_TEST(testMsgIdUniqueness);
    CPPUNIT_TEST(testTtlOneHop);
    CPPUNIT_TEST(testTtlBroadcast);
    CPPUNIT_TEST(testTtlSourceRoute);
    CPPUNIT_TEST(testSignAndVerify);
    CPPUNIT_TEST(testTamperedPayloadFailsVerify);
    CPPUNIT_TEST(testBadFrame);
    CPPUNIT_TEST(testUnknownMsgType);
    CPPUNIT_TEST(testAllPayloadTypes);
    CPPUNIT_TEST_SUITE_END();

public:
    void testHeaderRoundTrip();
    void testNodeHelloRoundTrip();
    void testClientHelloRoundTrip();
    void testPingPong();
    void testMsgIdFormat();
    void testMsgIdUniqueness();
    void testTtlOneHop();
    void testTtlBroadcast();
    void testTtlSourceRoute();
    void testSignAndVerify();
    void testTamperedPayloadFailsVerify();
    void testBadFrame();
    void testUnknownMsgType();
    void testAllPayloadTypes();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageSuite);

// Build a ComponentState with a fresh Ed25519 keypair for signing tests.
static dqvn::ComponentState
make_test_state(const std::string& id)
{
    dqvn::ComponentState cs(id);
    auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    cs.set_keypair(kp);
    return cs;
}

void
MessageSuite::testHeaderRoundTrip()
{
    dqvn::MsgHeader h;
    h.msgId = "test_12345_abc12345";
    h.msgType = "ping_v1";
    h.src = "node1";
    h.dest = "node2";
    h.sourceRoute = {"node1", "node2"};
    h.seenBy = {"node1"};
    h.ttl = 1;
    h.payload = "e30=";    // base64 "{}"
    h.signature = "c2ln";  // base64 "sig"

    const nlohmann::json j = h.to_json();
    const dqvn::MsgHeader back = dqvn::MsgHeader::from_json(j);

    CPPUNIT_ASSERT_EQUAL(h.msgId, back.msgId);
    CPPUNIT_ASSERT_EQUAL(h.msgType, back.msgType);
    CPPUNIT_ASSERT_EQUAL(h.src, back.src);
    CPPUNIT_ASSERT_EQUAL(h.dest, back.dest);
    CPPUNIT_ASSERT(h.sourceRoute == back.sourceRoute);
    CPPUNIT_ASSERT(h.seenBy == back.seenBy);
    CPPUNIT_ASSERT_EQUAL(h.ttl, back.ttl);
    CPPUNIT_ASSERT_EQUAL(h.payload, back.payload);
    CPPUNIT_ASSERT_EQUAL(h.signature, back.signature);

    // Optional arrays omitted from to_json() come back empty.
    dqvn::MsgHeader plain;
    const dqvn::MsgHeader plain_back = dqvn::MsgHeader::from_json(plain.to_json());
    CPPUNIT_ASSERT(plain_back.sourceRoute.empty());
    CPPUNIT_ASSERT(plain_back.seenBy.empty());
}

void
MessageSuite::testNodeHelloRoundTrip()
{
    const dqvn::ComponentState state = make_test_state("node-abc");

    auto payload = std::make_unique<dqvn::NodeHelloPayload>();
    payload->id = "node-abc";
    payload->userAgent = "dqvn/0.3.0";
    payload->comment = "Hello from test";
    payload->listeningOn = {"tcp://1.2.3.4:16230"};
    payload->publicKey = state.keypair()->public_key_pem();
    payload->networkParams = {{"bucketSize_min", 5}, {"numBuckets", 3}};

    const dqvn::Message msg(std::move(payload), state, "*");
    const std::string wire = msg.serialize();
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);

    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"), parsed.header().msgType);
    CPPUNIT_ASSERT_EQUAL(state.id(), parsed.header().src);
    CPPUNIT_ASSERT_EQUAL(std::string("*"), parsed.header().dest);
    CPPUNIT_ASSERT(parsed.header().seenBy.size() == 1);
    CPPUNIT_ASSERT_EQUAL(state.id(), parsed.header().seenBy[0]);

    const auto& p = dynamic_cast<const dqvn::NodeHelloPayload&>(parsed.payload());
    CPPUNIT_ASSERT_EQUAL(std::string("node-abc"), p.id);
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn/0.3.0"), p.userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("Hello from test"), p.comment);
    CPPUNIT_ASSERT(p.listeningOn.size() == 1);
    CPPUNIT_ASSERT_EQUAL(std::string("tcp://1.2.3.4:16230"), p.listeningOn[0]);
    CPPUNIT_ASSERT_EQUAL(state.keypair()->public_key_pem(), p.publicKey);
    CPPUNIT_ASSERT(p.networkParams.is_object());
    CPPUNIT_ASSERT_EQUAL(5, p.networkParams["bucketSize_min"].get<int>());
    CPPUNIT_ASSERT_EQUAL(3, p.networkParams["numBuckets"].get<int>());
}

void
MessageSuite::testClientHelloRoundTrip()
{
    const dqvn::ComponentState state = make_test_state("client-xyz");

    auto payload = std::make_unique<dqvn::ClientHelloPayload>();
    payload->id = "client-xyz";
    payload->userAgent = "dqvn/0.3.0";
    payload->comment = "Client test";
    payload->publicKey = state.keypair()->public_key_pem();

    const dqvn::Message msg(std::move(payload), state, "*");
    const std::string wire = msg.serialize();
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);

    CPPUNIT_ASSERT_EQUAL(std::string("clientHello_v1"), parsed.header().msgType);
    CPPUNIT_ASSERT_EQUAL(state.id(), parsed.header().src);
    const auto& p = dynamic_cast<const dqvn::ClientHelloPayload&>(parsed.payload());
    CPPUNIT_ASSERT_EQUAL(std::string("client-xyz"), p.id);
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn/0.3.0"), p.userAgent);
    CPPUNIT_ASSERT_EQUAL(std::string("Client test"), p.comment);
}

void
MessageSuite::testPingPong()
{
    const dqvn::ComponentState state = make_test_state("node-1");

    auto ping_payload = std::make_unique<dqvn::PingPayload>();
    ping_payload->id = 42;
    const dqvn::Message ping(std::move(ping_payload), state, "node-2");
    const std::string ping_wire = ping.serialize();
    const dqvn::Message parsed_ping = dqvn::Message::deserialize(ping_wire);
    CPPUNIT_ASSERT_EQUAL(std::string("ping_v1"), parsed_ping.header().msgType);
    CPPUNIT_ASSERT_EQUAL(std::string("node-2"), parsed_ping.header().dest);
    const auto& pp = dynamic_cast<const dqvn::PingPayload&>(parsed_ping.payload());
    CPPUNIT_ASSERT_EQUAL(uint64_t(42), pp.id);

    auto pong_payload = std::make_unique<dqvn::PongPayload>();
    pong_payload->id = 42;
    const dqvn::Message pong(std::move(pong_payload), state, "node-1");
    const std::string pong_wire = pong.serialize();
    const dqvn::Message parsed_pong = dqvn::Message::deserialize(pong_wire);
    CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"), parsed_pong.header().msgType);
    const auto& po = dynamic_cast<const dqvn::PongPayload&>(parsed_pong.payload());
    CPPUNIT_ASSERT_EQUAL(uint64_t(42), po.id);
}

void
MessageSuite::testMsgIdFormat()
{
    const dqvn::ComponentState state = make_test_state("node-42");

    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, "*");

    // Format: <originator>_<millis>_<random8>.  Millis is a variable-length
    // digit string, so anchor on the fixed parts: the originator prefix and
    // the 8-character random suffix after the final underscore.
    const std::string& id = msg.header().msgId;
    CPPUNIT_ASSERT(id.rfind("node-42_", 0) == 0);

    const size_t last_underscore = id.rfind('_');
    CPPUNIT_ASSERT(last_underscore != std::string::npos);
    CPPUNIT_ASSERT(last_underscore > std::string("node-42_").size());

    const std::string random_part = id.substr(last_underscore + 1);
    CPPUNIT_ASSERT_EQUAL(std::size_t(8), random_part.size());
    for (char c : random_part) {
        CPPUNIT_ASSERT((c >= 'a' && c <= 'z') ||
                       (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9'));
    }
}

void
MessageSuite::testMsgIdUniqueness()
{
    const dqvn::ComponentState state = make_test_state("node-1");
    std::set<std::string> ids;

    // 100 messages from one origin, then a batch from a second origin, must
    // all have distinct ids (collision odds ~1/62^8 per pair).
    for (int i = 0; i < 100; ++i) {
        auto payload = std::make_unique<dqvn::PingPayload>();
        payload->id = static_cast<uint64_t>(i);
        const dqvn::Message msg(std::move(payload), state, "*");
        CPPUNIT_ASSERT(ids.insert(msg.header().msgId).second);
    }
    const dqvn::ComponentState other = make_test_state("node-2");
    for (int i = 0; i < 100; ++i) {
        auto payload = std::make_unique<dqvn::PingPayload>();
        payload->id = static_cast<uint64_t>(i);
        const dqvn::Message msg(std::move(payload), other, "*");
        CPPUNIT_ASSERT(ids.insert(msg.header().msgId).second);
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(200), ids.size());

    // The originator id appears in every generated id.
    for (const std::string& id : ids) {
        CPPUNIT_ASSERT(id.rfind("node-1_", 0) == 0 || id.rfind("node-2_", 0) == 0);
    }
}

void
MessageSuite::testTtlOneHop()
{
    const dqvn::ComponentState state = make_test_state("node-1");

    // PingPayload has one_hop semantics.
    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, "*");
    CPPUNIT_ASSERT_EQUAL(1, msg.header().ttl);
}

void
MessageSuite::testTtlBroadcast()
{
    const dqvn::ComponentState state = make_test_state("node-1");

    // QsoPayload has broadcast semantics.
    auto payload = std::make_unique<dqvn::QsoPayload>();
    const dqvn::Message msg(std::move(payload), state, "*");
    CPPUNIT_ASSERT_EQUAL(30, msg.header().ttl);
}

void
MessageSuite::testTtlSourceRoute()
{
    const dqvn::ComponentState state = make_test_state("node-1");

    // ErrorPayload has source_route semantics; the TTL must come from the
    // payload, not from the destination argument.
    auto payload = std::make_unique<dqvn::ErrorPayload>();
    payload->origin = "node-1";
    payload->inResponseTo = "some-id";
    payload->errorNum = 404;
    payload->errorMsg = "Not found";
    const dqvn::Message msg(std::move(payload), state, "*");
    CPPUNIT_ASSERT_EQUAL(30, msg.header().ttl);
}

void
MessageSuite::testSignAndVerify()
{
    const dqvn::ComponentState state = make_test_state("node-signer");

    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, "*");

    // The payload JSON string is signed before base64 encoding; verify()
    // reconstructs the same JSON from the payload object and checks it.
    CPPUNIT_ASSERT(msg.verify(*state.keypair()));

    // A different key must fail verification rather than throw.
    const auto wrong_key = dqvn::crypto::Ed25519KeyPair::generate();
    CPPUNIT_ASSERT(!msg.verify(wrong_key));
}

void
MessageSuite::testTamperedPayloadFailsVerify()
{
    const dqvn::ComponentState state = make_test_state("node-tamper");

    auto payload = std::make_unique<dqvn::PingPayload>();
    payload->id = 1;
    const dqvn::Message msg(std::move(payload), state, "*");
    const std::string wire = msg.serialize();

    // Round-trips intact and verifies.
    const dqvn::Message parsed = dqvn::Message::deserialize(wire);
    CPPUNIT_ASSERT(parsed.verify(*state.keypair()));

    // Flip a byte in the payload JSON (the base64 payload field holds
    // "{\"id\":1}").  A different payload decodes to a different JSON string,
    // so the signature no longer matches.
    auto altered = dqvn::Message::deserialize(wire);
    // Re-sign the same header fields except payload, mimicking a peer that
    // rewrites an id field.  Since payload and signature are both in the
    // header, mutate the raw frame's payload to a different id and re-verify
    // against the original signature.
    const std::string tampered_json = nlohmann::json::parse(wire).dump();
    std::string payload_field = dqvn::Base64::encode_urlsafe(dqvn::Bytes::from_string("{\"id\":2}"));
    // url-safe alphabet differs from std; re-encode with the padded alphabet
    // the wire format uses.
    payload_field = dqvn::Base64::encode_std_padded(dqvn::Bytes::from_string("{\"id\":2}"));
    nlohmann::json tampered = nlohmann::json::parse(wire);
    tampered["payload"] = payload_field;
    const dqvn::Message tampered_msg = dqvn::Message::deserialize(tampered.dump());
    CPPUNIT_ASSERT(!tampered_msg.verify(*state.keypair()));
}

void
MessageSuite::testBadFrame()
{
    // Empty and non-JSON input is rejected.
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize("not json"), std::invalid_argument);
    // A JSON array is not a message.
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize("[]"), std::invalid_argument);
    // An object missing the required header fields is rejected.
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize("{}"), std::invalid_argument);
    // A header with an unknown msgType is rejected (see testUnknownMsgType).
    // A header whose payload is not valid base64 is rejected.
    const std::string bad_b64 =
        R"({"msgId":"x","msgType":"ping_v1","src":"a","dest":"*","ttl":1,"payload":"!!!","signature":"x"})";
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize(bad_b64), std::invalid_argument);
}

void
MessageSuite::testUnknownMsgType()
{
    const std::string frame =
        R"({"msgId":"x","msgType":"bogus_v9","src":"a","dest":"*","ttl":1,"payload":"e30=","signature":"x"})";
    CPPUNIT_ASSERT_THROW(dqvn::Message::deserialize(frame), std::invalid_argument);
}

void
MessageSuite::testAllPayloadTypes()
{
    using namespace dqvn;
    const ComponentState state = make_test_state("node-all");

    {
        // ErrorPayload
        auto p = std::make_unique<ErrorPayload>();
        p->origin = "node-1";
        p->inResponseTo = "req-1";
        p->errorNum = 500;
        p->errorMsg = "Server error";
        const Message msg(std::move(p), state, "node-2");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), parsed.header().msgType);
        const auto& ep = dynamic_cast<const ErrorPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::string("node-1"), ep.origin);
        CPPUNIT_ASSERT_EQUAL(std::string("req-1"), ep.inResponseTo);
        CPPUNIT_ASSERT_EQUAL(500, ep.errorNum);
        CPPUNIT_ASSERT_EQUAL(std::string("Server error"), ep.errorMsg);
    }

    {
        // GoodbyePayload
        auto p = std::make_unique<GoodbyePayload>();
        p->origin = "node-1";
        p->reason = "Shutting down";
        p->shouldReconnect = false;
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"), parsed.header().msgType);
        const auto& gp = dynamic_cast<const GoodbyePayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::string("node-1"), gp.origin);
        CPPUNIT_ASSERT_EQUAL(std::string("Shutting down"), gp.reason);
        CPPUNIT_ASSERT(!gp.shouldReconnect);
        // shouldReconnect defaults to true when omitted.
        const nlohmann::json no_reconnect = {{"origin", "node-1"}, {"reason", "bye"}};
        GoodbyePayload dflt;
        dflt.from_json(no_reconnect);
        CPPUNIT_ASSERT(dflt.shouldReconnect);
    }

    {
        // NodeDiscoveryReqPayload
        auto p = std::make_unique<NodeDiscoveryReqPayload>();
        p->reqCount = 16;
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("nodeDiscoveryReq_v1"), parsed.header().msgType);
        const auto& np = dynamic_cast<const NodeDiscoveryReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(16, np.reqCount);
    }

    {
        // NodeDiscoveryRespPayload
        auto p = std::make_unique<NodeDiscoveryRespPayload>();
        NodeInfo n;
        n.id = "node-2";
        n.userAgent = "dqvn/0.3.0";
        n.comment = "Peer node";
        n.listeningOn = {"tcp://5.6.7.8:16230"};
        n.publicKey = "pubkey-data";
        p->nodes.push_back(n);
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("nodeDiscoveryResp_v1"), parsed.header().msgType);
        const auto& np = dynamic_cast<const NodeDiscoveryRespPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), np.nodes.size());
        CPPUNIT_ASSERT_EQUAL(std::string("node-2"), np.nodes[0].id);
        CPPUNIT_ASSERT_EQUAL(std::string("tcp://5.6.7.8:16230"), np.nodes[0].listeningOn[0]);
    }

    {
        // SubscribeReqPayload
        auto p = std::make_unique<SubscribeReqPayload>();
        p->callsigns = {"K1ABC", "W2DEF"};
        p->after = 1000;
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("subscribeReq_v1"), parsed.header().msgType);
        const auto& sp = dynamic_cast<const SubscribeReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), sp.callsigns.size());
        CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), sp.callsigns[0]);
        CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), sp.callsigns[1]);
        CPPUNIT_ASSERT_EQUAL(int64_t(1000), sp.after);
    }

    {
        // SubscribeRespPayload
        auto p = std::make_unique<SubscribeRespPayload>();
        p->callsigns = {"K1ABC"};
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("subscribeResp_v1"), parsed.header().msgType);
        const auto& sp = dynamic_cast<const SubscribeRespPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), sp.callsigns.size());
        CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), sp.callsigns[0]);
    }

    {
        // QsoPayload
        auto p = std::make_unique<QsoPayload>();
        HashedQsoVariant v;
        v.matchHash = "abcdef123456";
        v.version = 1;
        v.payload = "base64payload";
        v.keypart = "keyfragment";
        p->hashedQsoVariants.push_back(v);
        p->signature = "callsign-sig";
        p->publicKey = "callsign-pubkey";
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("qso_v1"), parsed.header().msgType);
        const auto& qp = dynamic_cast<const QsoPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), qp.hashedQsoVariants.size());
        CPPUNIT_ASSERT_EQUAL(std::string("abcdef123456"), qp.hashedQsoVariants[0].matchHash);
        CPPUNIT_ASSERT_EQUAL(1, qp.hashedQsoVariants[0].version);
        CPPUNIT_ASSERT_EQUAL(std::string("callsign-sig"), qp.signature);
        CPPUNIT_ASSERT_EQUAL(std::string("callsign-pubkey"), qp.publicKey);
    }

    {
        // QslPayload
        auto p = std::make_unique<QslPayload>();
        p->qsl = {{"matchDate", "2026-08-10"}, {"call1", "K1ABC"}, {"call2", "W2DEF"}};
        SignedByEntry e;
        e.id = "node-1";
        e.signature = "node-sig";
        e.publicKey = "node-pubkey";
        p->signedBy.push_back(e);
        const Message msg(std::move(p), state, "*");
        const Message parsed = Message::deserialize(msg.serialize());
        CPPUNIT_ASSERT_EQUAL(std::string("qsl_v1"), parsed.header().msgType);
        const auto& qp = dynamic_cast<const QslPayload&>(parsed.payload());
        CPPUNIT_ASSERT(qp.qsl.is_object());
        CPPUNIT_ASSERT_EQUAL(std::string("2026-08-10"), qp.qsl["matchDate"].get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), qp.signedBy.size());
        CPPUNIT_ASSERT_EQUAL(std::string("node-1"), qp.signedBy[0].id);
        CPPUNIT_ASSERT_EQUAL(std::string("node-sig"), qp.signedBy[0].signature);
        CPPUNIT_ASSERT_EQUAL(std::string("node-pubkey"), qp.signedBy[0].publicKey);
    }
}

// Prints one line per test as it completes: the test name plus its PASS/FAIL
// status, colored green/red when stdout is a terminal (standard ANSI escapes;
// plain text when piped).  The framework calls endTest even when a test fails,
// so the status is reliable.  Detailed failure diagnostics are printed
// separately in main().
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    VerboseProgressListener()
        : color_(::isatty(::fileno(stdout)) != 0)
    {
    }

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
        if (color_) {
            // Standard Linux ANSI escapes: 31 = red, 32 = green, 0 = reset.
            const char* status = failed_ ? "\033[31;1mFAIL\033[0m" : "\033[32;1mPASS\033[0m";
            std::cout << status << ' ' << test->getName() << std::endl;
        } else {
            std::cout << (failed_ ? "FAIL " : "PASS ") << test->getName() << std::endl;
        }
    }

private:
    bool failed_ = false;
    bool color_ = false;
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
