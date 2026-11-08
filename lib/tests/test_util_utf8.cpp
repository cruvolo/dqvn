// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::sanitize_utf8() (lib/src/Util.cpp).
//
// sanitize_utf8() exists so that raw wire bytes can be placed in a JSON string
// without nlohmann::json::dump() throwing type_error.316.  The function must
// therefore accept exactly the byte sequences RFC 3629 calls well-formed UTF-8
// and reject everything else, including the four special cases that a lead-byte
// plus continuation-byte check misses:
//
//   E0 80..9F        overlong 3-byte form
//   ED A0..BF        UTF-16 surrogate half (U+D800..U+DFFF)
//   F0 80..8F        overlong 4-byte form
//   F4 90.., F5..F7  above U+10FFFF
//
// The assertions below are written against those ranges rather than against the
// implementation, and the strongest check -- that the sanitized string dumps
// without throwing -- uses nlohmann::json itself as the independent authority
// on UTF-8 validity.

#include <cstddef>
#include <cstdint>
#include <random>
#include <string>

#include "Util.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>
#include <cppunit/extensions/TestFactoryRegistry.h>

namespace
{
    // A byte as a one-character string.  Kept as a helper so the test bodies
    // read as byte sequences rather than casts.
    std::string
    byte_string(unsigned int value)
    {
        return std::string(1, static_cast<char>(value));
    }

    // True when `s` survives nlohmann::json::dump() unchanged.  This is the
    // property the production callers depend on: dump() throws type_error.316
    // on any byte sequence it considers ill-formed UTF-8.  A successful dump is
    // parsed back and compared so the check also proves the bytes survive the
    // escape/unescape round trip intact (NUL bytes included).
    bool
    dumps_unchanged(const std::string& s)
    {
        try {
            const nlohmann::json j = s;
            const std::string dumped = j.dump();
            const nlohmann::json reparsed = nlohmann::json::parse(dumped);
            return reparsed.is_string() && reparsed.get<std::string>() == s;
        } catch (...) {
            return false;
        }
    }

    // A deterministic pseudo-random byte source, so a failure reproduces.
    // mt19937 with a fixed seed; not a security primitive and not meant as one.
    class ByteFuzzer
    {
    public:
        explicit ByteFuzzer(uint32_t seed) : rng_(seed) {}

        std::string next(std::size_t max_length)
        {
            const std::size_t length = rng_() % (max_length + 1);
            std::string s;
            s.reserve(length);
            for (std::size_t i = 0; i < length; ++i)
                s.push_back(static_cast<char>(rng_() & 0xFF));
            return s;
        }

    private:
        std::mt19937 rng_;
    };
}

class UtilUtf8Suite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(UtilUtf8Suite);
    CPPUNIT_TEST(testAsciiPassesThroughUnchanged);
    CPPUNIT_TEST(testValidTwoByteSequencesPreserved);
    CPPUNIT_TEST(testTwoByteSpecialCasesReplaced);
    CPPUNIT_TEST(testThreeByteSequencesFollowRfc3629);
    CPPUNIT_TEST(testFourByteSequencesFollowRfc3629);
    CPPUNIT_TEST(testTruncatedSequencesReplaced);
    CPPUNIT_TEST(testStrayContinuationBytesReplaced);
    CPPUNIT_TEST(testBadContinuationBytesReplaced);
    CPPUNIT_TEST(testMixedValidAndInvalid);
    CPPUNIT_TEST(testReportedSequencesAreDumpSafe);
    CPPUNIT_TEST(testOutputIsDumpSafeForShortInputs);
    CPPUNIT_TEST(testIdempotent);
    CPPUNIT_TEST(testOutputNeverLongerThanInput);
    CPPUNIT_TEST(testFuzzedInputIsDumpSafe);
    CPPUNIT_TEST_SUITE_END();

public:
    void testAsciiPassesThroughUnchanged();
    void testValidTwoByteSequencesPreserved();
    void testTwoByteSpecialCasesReplaced();
    void testThreeByteSequencesFollowRfc3629();
    void testFourByteSequencesFollowRfc3629();
    void testTruncatedSequencesReplaced();
    void testStrayContinuationBytesReplaced();
    void testBadContinuationBytesReplaced();
    void testMixedValidAndInvalid();
    void testReportedSequencesAreDumpSafe();
    void testOutputIsDumpSafeForShortInputs();
    void testIdempotent();
    void testOutputNeverLongerThanInput();
    void testFuzzedInputIsDumpSafe();
};

CPPUNIT_TEST_SUITE_REGISTRATION(UtilUtf8Suite);

void
UtilUtf8Suite::testAsciiPassesThroughUnchanged()
{
    // Empty and plain ASCII are already valid and must be returned verbatim.
    CPPUNIT_ASSERT_EQUAL(std::string(""), dqvn::sanitize_utf8(""));
    CPPUNIT_ASSERT_EQUAL(std::string("hello"), dqvn::sanitize_utf8("hello"));
    CPPUNIT_ASSERT_EQUAL(std::string("a?b?c"), dqvn::sanitize_utf8("a?b?c"));

    // Every 7-bit value, NUL included, is valid UTF-8 and must be preserved.
    std::string all_ascii;
    for (unsigned int i = 0; i <= 0x7F; ++i)
        all_ascii += byte_string(i);
    CPPUNIT_ASSERT_EQUAL(all_ascii, dqvn::sanitize_utf8(all_ascii));

    // A long ASCII string exercises the reserve/copy path without reallocation.
    const std::string long_ascii(4096, 'x');
    CPPUNIT_ASSERT_EQUAL(long_ascii, dqvn::sanitize_utf8(long_ascii));
}

void
UtilUtf8Suite::testValidTwoByteSequencesPreserved()
{
    // U+0080 (C2 80) through U+07FF (DF BF) are the only well-formed 2-byte
    // sequences.  All 30 * 64 of them must come back untouched.
    for (unsigned int lead = 0xC2; lead <= 0xDF; ++lead) {
        for (unsigned int second = 0x80; second <= 0xBF; ++second) {
            const std::string seq = byte_string(lead) + byte_string(second);
            CPPUNIT_ASSERT_EQUAL(seq, dqvn::sanitize_utf8(seq));
        }
    }

    // Spot checks with named code points, embedded in text and repeated.
    CPPUNIT_ASSERT_EQUAL(std::string("\xC2\x80"), dqvn::sanitize_utf8("\xC2\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xC2\xA9"), dqvn::sanitize_utf8("\xC2\xA9"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xDF\xBF"), dqvn::sanitize_utf8("\xDF\xBF"));
    CPPUNIT_ASSERT_EQUAL(std::string("caf\xC3\xA9"), dqvn::sanitize_utf8("caf\xC3\xA9"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xC2\xA9\xC2\xA9\xC2\xA9"),
                         dqvn::sanitize_utf8("\xC2\xA9\xC2\xA9\xC2\xA9"));
}

void
UtilUtf8Suite::testTwoByteSpecialCasesReplaced()
{
    // C0 and C1 can only produce an overlong form (U+0000..U+007F), so they are
    // never valid lead bytes.  A continuation byte on its own is invalid too.
    // Each invalid byte becomes its own '?', so these produce "??".
    CPPUNIT_ASSERT_EQUAL(std::string("??"), dqvn::sanitize_utf8("\xC0\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("??"), dqvn::sanitize_utf8("\xC1\xBF"));
    CPPUNIT_ASSERT_EQUAL(std::string("??"), dqvn::sanitize_utf8("\xC0\xAF"));
    CPPUNIT_ASSERT_EQUAL(std::string("??"), dqvn::sanitize_utf8("\xC2\xC2"));

    // A 2-byte lead followed by a non-continuation byte: the lead becomes '?'
    // and the following byte is judged on its own, so ASCII survives it.
    CPPUNIT_ASSERT_EQUAL(std::string("?A"), dqvn::sanitize_utf8("\xC2\x41"));
    CPPUNIT_ASSERT_EQUAL(std::string("?\x7F"), dqvn::sanitize_utf8("\xC2\x7F"));

    // 0xF5..0xFF cannot lead any sequence in RFC 3629.
    for (unsigned int lead = 0xF5; lead <= 0xFF; ++lead) {
        const std::string seq = byte_string(lead) + byte_string(0x80);
        CPPUNIT_ASSERT_EQUAL(std::string("??"), dqvn::sanitize_utf8(seq));
    }
}

void
UtilUtf8Suite::testThreeByteSequencesFollowRfc3629()
{
    // U+0800 is E0 A0 80; E0 80..9F is the overlong form.  U+D7FF is ED 9F BF;
    // ED A0..BF encodes a surrogate half.  Every other E1..EF lead accepts any
    // continuation bytes.  Sweep the first two bytes against those ranges.
    for (unsigned int lead = 0xE0; lead <= 0xEF; ++lead) {
        for (unsigned int second = 0x80; second <= 0xBF; ++second) {
            const bool overlong = (lead == 0xE0 && second <= 0x9F);
            const bool surrogate = (lead == 0xED && second >= 0xA0);
            const bool valid = !overlong && !surrogate;
            const std::string seq =
                byte_string(lead) + byte_string(second) + byte_string(0x80);
            const std::string expected = valid ? seq : std::string("???");
            CPPUNIT_ASSERT_EQUAL(expected, dqvn::sanitize_utf8(seq));
        }
    }

    // Spot checks at the exact boundaries, named by code point.
    CPPUNIT_ASSERT_EQUAL(std::string("\xE0\xA0\x80"), dqvn::sanitize_utf8("\xE0\xA0\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("???"), dqvn::sanitize_utf8("\xE0\x9F\xBF"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xE2\x82\xAC"), dqvn::sanitize_utf8("\xE2\x82\xAC"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xED\x9F\xBF"), dqvn::sanitize_utf8("\xED\x9F\xBF"));
    CPPUNIT_ASSERT_EQUAL(std::string("???"), dqvn::sanitize_utf8("\xED\xA0\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("???"), dqvn::sanitize_utf8("\xED\xBF\xBF"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xEE\x80\x80"), dqvn::sanitize_utf8("\xEE\x80\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xEF\xBF\xBF"), dqvn::sanitize_utf8("\xEF\xBF\xBF"));
}

void
UtilUtf8Suite::testFourByteSequencesFollowRfc3629()
{
    // U+10000 is F0 90 80 80; F0 80..8F is the overlong form.  U+10FFFF is
    // F4 8F BF BF; F4 90.. exceeds the maximum code point.  F1..F3 accept any
    // continuation bytes.  Sweep the first two bytes against those ranges.
    for (unsigned int lead = 0xF0; lead <= 0xF4; ++lead) {
        for (unsigned int second = 0x80; second <= 0xBF; ++second) {
            const bool overlong = (lead == 0xF0 && second <= 0x8F);
            const bool too_high = (lead == 0xF4 && second >= 0x90);
            const bool valid = !overlong && !too_high;
            const std::string seq = byte_string(lead) + byte_string(second)
                + byte_string(0x80) + byte_string(0x80);
            const std::string expected = valid ? seq : std::string("????");
            CPPUNIT_ASSERT_EQUAL(expected, dqvn::sanitize_utf8(seq));
        }
    }

    // Spot checks at the exact boundaries.
    CPPUNIT_ASSERT_EQUAL(std::string("\xF0\x90\x80\x80"), dqvn::sanitize_utf8("\xF0\x90\x80\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("????"), dqvn::sanitize_utf8("\xF0\x8F\xBF\xBF"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xF1\x80\x80\x80"), dqvn::sanitize_utf8("\xF1\x80\x80\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xF3\xBF\xBF\xBF"), dqvn::sanitize_utf8("\xF3\xBF\xBF\xBF"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xF4\x8F\xBF\xBF"), dqvn::sanitize_utf8("\xF4\x8F\xBF\xBF"));
    CPPUNIT_ASSERT_EQUAL(std::string("????"), dqvn::sanitize_utf8("\xF4\x90\x80\x80"));

    // F5..F7 encode above U+10FFFF and must not be accepted as lead bytes.
    for (unsigned int lead = 0xF5; lead <= 0xF7; ++lead) {
        const std::string seq = byte_string(lead) + std::string("\x80\x80\x80");
        CPPUNIT_ASSERT_EQUAL(std::string("????"), dqvn::sanitize_utf8(seq));
    }
}

void
UtilUtf8Suite::testTruncatedSequencesReplaced()
{
    // A sequence cut off by the end of the string is invalid; each byte in it
    // becomes its own '?'.
    CPPUNIT_ASSERT_EQUAL(std::string("?"), dqvn::sanitize_utf8("\xC2"));
    CPPUNIT_ASSERT_EQUAL(std::string("??"), dqvn::sanitize_utf8("\xE2\x82"));
    CPPUNIT_ASSERT_EQUAL(std::string("??"), dqvn::sanitize_utf8("\xE0\xA0"));
    CPPUNIT_ASSERT_EQUAL(std::string("???"), dqvn::sanitize_utf8("\xF0\x90\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("???"), dqvn::sanitize_utf8("\xF4\x8F\xBF"));

    // The truncation only affects the incomplete tail; a valid prefix is kept.
    CPPUNIT_ASSERT_EQUAL(std::string("abc??"), dqvn::sanitize_utf8("abc\xE2\x82"));
    CPPUNIT_ASSERT_EQUAL(std::string("\xE2\x82\xAC?"),
                         dqvn::sanitize_utf8("\xE2\x82\xAC\xE2"));
}

void
UtilUtf8Suite::testStrayContinuationBytesReplaced()
{
    // Continuation bytes with no lead byte in front of them.
    CPPUNIT_ASSERT_EQUAL(std::string("?"), dqvn::sanitize_utf8("\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("?"), dqvn::sanitize_utf8("\xBF"));
    // The "b" is a separate literal so the hex escape does not absorb it.
    CPPUNIT_ASSERT_EQUAL(std::string("a?b"), dqvn::sanitize_utf8("a\x80" "b"));
    CPPUNIT_ASSERT_EQUAL(std::string("??"), dqvn::sanitize_utf8("\x80\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("??"), dqvn::sanitize_utf8("\xBF\x80"));
}

void
UtilUtf8Suite::testBadContinuationBytesReplaced()
{
    // A valid lead whose sequence fails: the lead becomes '?' and each byte is
    // then judged in its own position.  ASCII bytes inside the failed sequence
    // are kept; stray continuation bytes become '?'.
    CPPUNIT_ASSERT_EQUAL(std::string("??A"), dqvn::sanitize_utf8("\xE2\x82\x41"));
    CPPUNIT_ASSERT_EQUAL(std::string("?A?"), dqvn::sanitize_utf8("\xE2\x41\x82"));
    CPPUNIT_ASSERT_EQUAL(std::string("???A"), dqvn::sanitize_utf8("\xF0\x90\x80\x41"));
    CPPUNIT_ASSERT_EQUAL(std::string("??A?"), dqvn::sanitize_utf8("\xF0\x90\x41\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("?A??"), dqvn::sanitize_utf8("\xF0\x41\x80\x80"));

    // The second byte must be inside the per-lead range even when it is a
    // continuation byte; a valid third byte does not rescue it.
    CPPUNIT_ASSERT_EQUAL(std::string("???"), dqvn::sanitize_utf8("\xE0\x9F\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("???"), dqvn::sanitize_utf8("\xED\xA0\xBF"));
    CPPUNIT_ASSERT_EQUAL(std::string("????"), dqvn::sanitize_utf8("\xF0\x8F\x80\x80"));
    CPPUNIT_ASSERT_EQUAL(std::string("????"), dqvn::sanitize_utf8("\xF4\x90\x80\x80"));
}

void
UtilUtf8Suite::testMixedValidAndInvalid()
{
    // Valid sequences on either side of invalid bytes must survive exactly;
    // only the bad bytes are replaced.  "\xE2\x82\xAC" is U+20AC EURO SIGN.
    CPPUNIT_ASSERT_EQUAL(std::string("?\xE2\x82\xAC???"),
                         dqvn::sanitize_utf8("\xFF\xE2\x82\xAC\xED\xA0\x80"));
    // E0 80 80 is an overlong NUL: the E0 lead is replaced and the two
    // continuation bytes are stray, so it becomes "???".
    CPPUNIT_ASSERT_EQUAL(std::string("\xC2\xA9???\xC2\xA9"),
                         dqvn::sanitize_utf8("\xC2\xA9\xE0\x80\x80\xC2\xA9"));
    CPPUNIT_ASSERT_EQUAL(std::string("x\xF0\x9F\x98\x80?"),
                         dqvn::sanitize_utf8("x\xF0\x9F\x98\x80\xF5"));
}

void
UtilUtf8Suite::testReportedSequencesAreDumpSafe()
{
    // The three sequences named in bug #44 passed through the old function
    // unchanged and then made nlohmann::json::dump() throw type_error.316.
    // Each must now be replaced and dump without throwing.  Also cover the
    // F4 90.. and F5..F7 leads called out in the same report.
    const std::string cases[] = {
        std::string("\xED\xA0\x80"),
        std::string("\xE0\x80\x80"),
        std::string("\xF0\x80\x80\x80"),
        std::string("\xF4\x90\x80\x80"),
        std::string("\xF5\x80\x80\x80"),
        std::string("\xF6\x80\x80\x80"),
        std::string("\xF7\x80\x80\x80"),
    };
    for (const std::string& raw : cases) {
        // Precondition: the raw bytes really are dump-unsafe.  If nlohmann
        // ever relaxed its validation this test would stop proving anything,
        // so assert the premise rather than silently keep passing.
        CPPUNIT_ASSERT(!dumps_unchanged(raw));
        const std::string clean = dqvn::sanitize_utf8(raw);
        CPPUNIT_ASSERT_EQUAL(std::string(raw.size(), '?'), clean);
        CPPUNIT_ASSERT(dumps_unchanged(clean));
    }
}

void
UtilUtf8Suite::testOutputIsDumpSafeForShortInputs()
{
    // Exhaustive over every 1-byte and 2-byte string.  nlohmann::json is the
    // authority here: it throws type_error.316 on ill-formed UTF-8, so a
    // successful dump proves sanitize_utf8() did its job.  The raw input is
    // allowed to be dump-unsafe; only the sanitized output must be safe.
    for (unsigned int a = 0; a <= 0xFF; ++a) {
        const std::string one = byte_string(a);
        CPPUNIT_ASSERT(dumps_unchanged(dqvn::sanitize_utf8(one)));

        for (unsigned int b = 0; b <= 0xFF; ++b) {
            const std::string two = one + byte_string(b);
            const std::string clean = dqvn::sanitize_utf8(two);
            CPPUNIT_ASSERT(dumps_unchanged(clean));
            // A valid 2-byte sequence must also survive verbatim.
            if (dumps_unchanged(two))
                CPPUNIT_ASSERT_EQUAL(two, clean);
        }
    }
}

void
UtilUtf8Suite::testIdempotent()
{
    // Sanitizing an already-sanitized string must change nothing, since the
    // first pass leaves only well-formed sequences and '?' bytes.  A second
    // pass that altered the result would mean the first pass produced
    // something it does not itself accept.
    ByteFuzzer fuzzer(0x5A17u);
    for (int i = 0; i < 2000; ++i) {
        const std::string input = fuzzer.next(12);
        const std::string once = dqvn::sanitize_utf8(input);
        const std::string twice = dqvn::sanitize_utf8(once);
        CPPUNIT_ASSERT_EQUAL(once, twice);
    }

    // Targeted cases as well, in case the fuzzer misses a short pattern.
    const std::string targeted[] = {
        "",
        "plain",
        "\xC2",
        "\xE0\xA0",
        "\xF0\x90\x80",
        "\xED\xA0\x80",
        "\xE0\x80\x80",
        "\xF4\x90\x80\x80",
        "\xFF\xFE",
        "\x80\x80\x80\x80",
    };
    for (const std::string& input : targeted) {
        const std::string once = dqvn::sanitize_utf8(input);
        CPPUNIT_ASSERT_EQUAL(once, dqvn::sanitize_utf8(once));
    }
}

void
UtilUtf8Suite::testOutputNeverLongerThanInput()
{
    // Each invalid byte maps to exactly one '?' and each valid sequence is
    // copied 1:1, so the output length always equals the input length.  The
    // callers size buffers from the input length (and the function's reserve()
    // relies on it), so this invariant is part of the contract: replacing a
    // multi-byte sequence with a single '?' or a longer marker would break it.
    ByteFuzzer fuzzer(0x1234ABCDu);
    for (int i = 0; i < 2000; ++i) {
        const std::string input = fuzzer.next(16);
        const std::string clean = dqvn::sanitize_utf8(input);
        CPPUNIT_ASSERT_EQUAL(input.size(), clean.size());
    }

    // Targeted cases, including sequences long enough that a whole-sequence
    // replacement would shorten the output.
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), dqvn::sanitize_utf8("").size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(4), dqvn::sanitize_utf8("\xF4\x90\x80\x80").size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), dqvn::sanitize_utf8("\xE2\x82\xAC").size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), dqvn::sanitize_utf8("\xE2\x82").size());
}

void
UtilUtf8Suite::testFuzzedInputIsDumpSafe()
{
    // Random byte soup of realistic wire length: whatever the bytes are, the
    // sanitized string must dump without throwing and survive a round trip.
    ByteFuzzer fuzzer(0x0BADF00Du);
    for (int i = 0; i < 2000; ++i) {
        const std::string input = fuzzer.next(64);
        const std::string clean = dqvn::sanitize_utf8(input);
        CPPUNIT_ASSERT(dumps_unchanged(clean));
    }

    // The same check on a long, mostly-valid string with a bad byte sprinkled
    // through it, so the copy path runs on sequences near the buffer size.
    std::string mixed;
    for (int i = 0; i < 64; ++i) {
        mixed += "caf\xC3\xA9 ";         // "cafe" with an acute e
        mixed += byte_string(0x80);      // stray continuation byte
        mixed += "\xE2\x82\xAC";         // euro sign
        mixed += byte_string(0xED);      // surrogate lead, no valid sequence
    }
    CPPUNIT_ASSERT(dumps_unchanged(dqvn::sanitize_utf8(mixed)));
}
