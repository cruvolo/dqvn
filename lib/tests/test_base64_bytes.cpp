// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::Base64 and dqvn::Bytes, ported from the POC
// (dqvn-poc/*.cpp).

#include <cstdint>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"

#include <cppunit/extensions/HelperMacros.h>
#include <cppunit/extensions/TestFactoryRegistry.h>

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

// ---------------------------------------------------------------------------
// Base64Suite
// ---------------------------------------------------------------------------

class Base64Suite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(Base64Suite);
    CPPUNIT_TEST(testEncodeStdPadded);
    CPPUNIT_TEST(testEncodeUrlsafe);
    CPPUNIT_TEST(testEncodeLargeBuffer);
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
    void testEncodeLargeBuffer();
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
Base64Suite::testEncodeLargeBuffer()
{
    // The encoder hands its input to the chained memory BIO in a single
    // BIO_write(), whose return value is now required to equal the input size.
    // A buffer of the largest size the protocol can carry
    // (PeerConnection::kMaxFrameSize, 1 MiB) must encode in full rather than
    // trip that check, and the encoded length must follow the usual
    // 4 * ceil(n / 3) for the padded form.  1 MiB is 1 mod 3, so the unpadded
    // URL-safe form is two characters shorter.
    const std::size_t n = 1u * 1024u * 1024u;
    std::vector<uint8_t> data(n);
    for (std::size_t i = 0; i < n; i++)
        data[i] = static_cast<uint8_t>(i & 0xFF);

    const std::size_t padded_len = 4u * ((n + 2u) / 3u);
    const std::string padded = dqvn::Base64::encode_std_padded(data);
    CPPUNIT_ASSERT_EQUAL(padded_len, padded.size());
    CPPUNIT_ASSERT(dqvn::Base64::decode(padded) == data);

    const std::string urlsafe = dqvn::Base64::encode_urlsafe(data);
    CPPUNIT_ASSERT_EQUAL(padded_len - 2u, urlsafe.size());
    CPPUNIT_ASSERT(dqvn::Base64::decode(urlsafe) == data);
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

// ---------------------------------------------------------------------------
// BytesSuite
// ---------------------------------------------------------------------------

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
