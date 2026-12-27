// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::Timestamp (ISO 8601 and ADIF parsing, date extraction,
// bucket generation) and for dqvn::Qso (normalization, validation, match
// strings).  Timestamps and QSOs are tightly coupled: every QSO has a
// timestamp, and match strings depend on timestamp buckets.

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <string>
#include <vector>

#include "Qso.h"
#include "Timestamp.h"

#include <cppunit/extensions/HelperMacros.h>

// cppunit cannot stringify std::vector, so compare bucket lists element-wise.
static void
check_buckets(const std::vector<int64_t>& expected,
              const std::vector<int64_t>& actual)
{
    CPPUNIT_ASSERT_EQUAL(expected.size(), actual.size());
    for (size_t i = 0; i < expected.size(); ++i)
        CPPUNIT_ASSERT_EQUAL(expected[i], actual[i]);
}

// ---------------------------------------------------------------------------
// TimestampSuite
// ---------------------------------------------------------------------------

// 2026-08-10 14:30:59 UTC == 1786372259 and 2026-08-10 14:30:00 UTC ==
// 1786372200.
class TimestampSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(TimestampSuite);
    CPPUNIT_TEST(testParseIsoVariants);
    CPPUNIT_TEST(testParseIsoPreEpoch);
    CPPUNIT_TEST(testParseIsoInvalidThrows);
    CPPUNIT_TEST(testParseIsoRejectsShortFields);
    CPPUNIT_TEST(testParseIsoRejectsTrailingText);
    CPPUNIT_TEST(testParseAdifVariants);
    CPPUNIT_TEST(testParseAdifPreEpoch);
    CPPUNIT_TEST(testParseAdifInvalidThrows);
    CPPUNIT_TEST(testParseAdifRejectsShortFields);
    CPPUNIT_TEST(testParseAdifRejectsTrailingText);
    CPPUNIT_TEST(testParseRejectsOverlongInput);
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
    void testParseIsoRejectsShortFields();
    void testParseIsoRejectsTrailingText();
    void testParseAdifVariants();
    void testParseAdifPreEpoch();
    void testParseAdifInvalidThrows();
    void testParseAdifRejectsShortFields();
    void testParseAdifRejectsTrailingText();
    void testParseRejectsOverlongInput();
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
TimestampSuite::testParseIsoRejectsShortFields()
{
    // Unpadded fields are a distinct string from the documented format, so they
    // are rejected.  Each of these converts without error in POSIX strptime(),
    // which accepts one or two digits for most numeric conversions, and each
    // would otherwise yield a plausible but unintended instant:
    // "2026-08-10T14:3:5" as 14:03:05Z, and "26-08-10T14:30:59" as the year 26.
    // The check must be on the field widths, not on whether strptime() failed.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-10T14:3:5"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-10T4:30:59"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-8-10T14:30:59"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-1T14:30:59"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("26-08-10T14:30:59"), std::invalid_argument);

    // Leading whitespace is likewise skipped by strptime() and must not be
    // accepted as part of the timestamp.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso(" 2026-08-10T14:30:59"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("\t2026-08-10T14:30:59"), std::invalid_argument);

    // The unpadded forms that ARE documented stay accepted, so the check is on
    // field width alone and not on the separators: the "T" may be a space, the
    // trailing "Z" may be absent, and each of the four combinations parses to
    // the same instant.
    const int64_t expected = 1786372259;
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_iso("2026-08-10T14:30:59Z"));
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_iso("2026-08-10 14:30:59Z"));
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_iso("2026-08-10T14:30:59"));
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::Timestamp::parse_iso("2026-08-10 14:30:59"));
    // A double space is not one of the documented forms, even though strptime()
    // would match a space in the format against any run of whitespace.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-10  14:30:59"), std::invalid_argument);
}

void
TimestampSuite::testParseIsoRejectsTrailingText()
{
    // A UTC offset is NOT a UTC timestamp: "2026-04-10T12:01:00-05:00" is
    // 17:01:00Z, so reading it as 12:01:00Z would be a five-hour error.
    // strptime() converts the fields through the seconds and reports success
    // while leaving the offset unconsumed, so the trailing text must be
    // rejected rather than dropped.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-04-10T12:01:00-05:00"),
                         std::invalid_argument);
    // The date-shifting case is the reason this matters: 23:30:00-05:00 is
    // 2026-04-11T04:30:00Z, so dropping the offset would publish the wrong UTC
    // date, violating the "only the UTC date is published" invariant.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-04-10T23:30:00-05:00"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-04-10T12:01:00+00:00"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-04-10T12:01:00z"), std::invalid_argument);

    // Any other trailing text is rejected too, not just an offset: a second
    // timestamp, a fractional-seconds suffix, and a trailing newline.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-10T14:30:59 2026-08-11T00:00:00"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-10T14:30:59.123"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-10T14:30:59Zx"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-10T14:30:59\n"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso("2026-08-10T14:30:59 "), std::invalid_argument);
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
TimestampSuite::testParseAdifRejectsShortFields()
{
    // A short time field must be rejected, not padded: with the "HHMM" format
    // POSIX strptime() happily converts "143" as hour 14 and minute 3, so this
    // input used to be accepted as 14:03:00Z.  An hour is either followed by
    // all four of its remaining digits or by none of them.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20260810 143"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20260810143"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20260810 14305"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("2026081014305"), std::invalid_argument);

    // A short date is rejected for the same reason: strptime() reads a
    // seven-digit date as a valid date, so the width must be checked.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("2026081 1430"), std::invalid_argument);

    // The exact-width forms stay accepted: both time lengths, with the space
    // present or absent each time, all four mapping to one instant.
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1786372259),
                         dqvn::Timestamp::parse_adif("20260810 143059"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1786372259),
                         dqvn::Timestamp::parse_adif("20260810143059"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1786372200),
                         dqvn::Timestamp::parse_adif("20260810 1430"));
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1786372200),
                         dqvn::Timestamp::parse_adif("202608101430"));
}

void
TimestampSuite::testParseAdifRejectsTrailingText()
{
    // strptime() stops at the first character it cannot convert and reports
    // success, so trailing text the format does not cover must be rejected
    // rather than dropped.  A datetime qualifier is the realistic case: "Z",
    // ".5" for fractional seconds, and a second separator.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20260810 1430Z"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20260810 143059.5"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20260810  1430"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20260810143059 "), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("20260810 1430\n"), std::invalid_argument);
    // An ISO-formatted timestamp is not an ADIF one, even though its first
    // eight characters are digits.
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif("2026-08-10 14:30:59"),
                         std::invalid_argument);
}

void
TimestampSuite::testParseRejectsOverlongInput()
{
    // The timestamp shapes have fixed widths (20 for ISO with Z, 15 for ADIF
    // with a space and seconds).  Inputs past those widths are refused before
    // std::regex_match() runs, so a long string cannot exhaust the regex
    // executor's stack (gh issue #119).
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso(std::string(64, '0')),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_iso(std::string(100000, '0')),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        dqvn::Timestamp::parse_iso("2026-08-10T14:30:59Z" + std::string(64, '0')),
        std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif(std::string(64, '0')),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::Timestamp::parse_adif(std::string(100000, '0')),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        dqvn::Timestamp::parse_adif("20260810 143059" + std::string(64, '0')),
        std::invalid_argument);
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

// ---------------------------------------------------------------------------
// QsoSuite
// ---------------------------------------------------------------------------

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
    CPPUNIT_TEST(testNormalizeTheirBandAndMode);
    CPPUNIT_TEST(testNormalizeSatellite);
    CPPUNIT_TEST(testValidate);
    CPPUNIT_TEST(testValidateTheirFields);
    CPPUNIT_TEST(testMatchStrings);
    CPPUNIT_TEST(testMatchStringsSortedCallsigns);
    CPPUNIT_TEST(testMatchStringsBothPerspectives);
    CPPUNIT_TEST(testMatchStringsNormalizes);
    CPPUNIT_TEST(testMatchStringsShapes);
    CPPUNIT_TEST(testMatchStringsTrailingPipes);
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
    void testNormalizeTheirBandAndMode();
    void testNormalizeSatellite();
    void testValidate();
    void testValidateTheirFields();
    void testMatchStrings();
    void testMatchStringsSortedCallsigns();
    void testMatchStringsBothPerspectives();
    void testMatchStringsNormalizes();
    void testMatchStringsShapes();
    void testMatchStringsTrailingPipes();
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
    // The other station's band/mode and the satellite name default to empty:
    // same-band, same-mode, no satellite.
    CPPUNIT_ASSERT(q.their_band().empty());
    CPPUNIT_ASSERT(q.their_mode().empty());
    CPPUNIT_ASSERT(q.sat().empty());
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
    q.set_their_band("20m");
    q.set_their_mode("SSB");
    q.set_sat("AO-91");
    q.set_timestamp(1786372259);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), q.my_call());
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), q.their_call());
    CPPUNIT_ASSERT_EQUAL(std::string("40m"), q.band());
    CPPUNIT_ASSERT_EQUAL(std::string("CW"), q.mode());
    CPPUNIT_ASSERT_EQUAL(std::string("20m"), q.their_band());
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), q.their_mode());
    CPPUNIT_ASSERT_EQUAL(std::string("AO-91"), q.sat());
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
    q.set_their_band("20m");
    CPPUNIT_ASSERT(!q.is_normalized());
    q.normalize();
    q.set_their_mode("SSB");
    CPPUNIT_ASSERT(!q.is_normalized());
    q.normalize();
    q.set_sat("AO91");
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

void
QsoSuite::testNormalizeTheirBandAndMode()
{
    // The other station's band and mode normalize exactly like the local ones:
    // the band alias table and the mode/submode mapping both apply.
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    q.set_their_band("75m");
    q.set_their_mode("fskhell");
    q.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("80m"), q.their_band());
    CPPUNIT_ASSERT_EQUAL(std::string("HELL"), q.their_mode());

    // A different value is kept: this is a crossband, cross-mode contact.
    dqvn::Qso diff("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    diff.set_their_band("20M");
    diff.set_their_mode("cw");
    diff.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("20m"), diff.their_band());
    CPPUNIT_ASSERT_EQUAL(std::string("CW"), diff.their_mode());

    // Absent values stay empty, meaning same band and same mode.
    dqvn::Qso absent("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    absent.normalize();
    CPPUNIT_ASSERT(absent.their_band().empty());
    CPPUNIT_ASSERT(absent.their_mode().empty());

    // After normalization an equal value collapses to the empty field: both
    // 75m and 80m are the 80m band, and LSB and USB are both SSB.
    dqvn::Qso same("K1ABC", "W2DEF", "80m", "usb", 1786372259);
    same.set_their_band("75m");
    same.set_their_mode("LSB");
    same.normalize();
    CPPUNIT_ASSERT(same.their_band().empty());
    CPPUNIT_ASSERT(same.their_mode().empty());

    // The collapse is idempotent: normalizing again leaves the fields empty.
    same.normalize();
    CPPUNIT_ASSERT(same.their_band().empty());
    CPPUNIT_ASSERT(same.their_mode().empty());
}

void
QsoSuite::testNormalizeSatellite()
{
    // DQ15 satellite canonicalization: uppercase, then keep only A-Z and 0-9,
    // so every common spelling of AO-91 reduces to the same name.
    const char* const spellings[] = {"AO-91", "AO 91", "ao91", "AO91"};
    for (const char* spelling : spellings) {
        dqvn::Qso q("K1ABC", "W2DEF", "70cm", "FM", 1786372259);
        q.set_sat(spelling);
        q.normalize();
        CPPUNIT_ASSERT_EQUAL(std::string("AO91"), q.sat());
    }

    // Punctuation and case are both stripped: TQ-1 and TQ 1 become TQ1.
    dqvn::Qso q("K1ABC", "W2DEF", "70cm", "FM", 1786372259);
    q.set_sat(" tq-1 ");
    q.normalize();
    CPPUNIT_ASSERT_EQUAL(std::string("TQ1"), q.sat());

    // A non-satellite contact leaves the name empty.
    dqvn::Qso none("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    none.normalize();
    CPPUNIT_ASSERT(none.sat().empty());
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
QsoSuite::testValidateTheirFields()
{
    // The other station's band and mode are validated the same way as the
    // local ones: empty (same band/mode) or a valid ADIF value.
    dqvn::Qso good("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    good.set_their_band("20m");
    good.set_their_mode("CW");
    CPPUNIT_ASSERT(good.validate());

    // Aliases and submodes validate after the implicit normalize().
    dqvn::Qso normalized("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    normalized.set_their_band("75m");
    normalized.set_their_mode("fskhell");
    CPPUNIT_ASSERT(normalized.validate());
    CPPUNIT_ASSERT_EQUAL(std::string("80m"), normalized.their_band());
    CPPUNIT_ASSERT_EQUAL(std::string("HELL"), normalized.their_mode());

    // A non-ADIF second band is rejected.
    dqvn::Qso bad_band("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    bad_band.set_their_band("5MHz");
    CPPUNIT_ASSERT(!bad_band.validate());

    // An unknown second mode is rejected.
    dqvn::Qso bad_mode("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    bad_mode.set_their_mode("FOOBAR");
    CPPUNIT_ASSERT(!bad_mode.validate());

    // Any satellite spelling is accepted, because normalization strips it and
    // the accepted-name list belongs to M7 (DQ15).
    dqvn::Qso sat("K1ABC", "W2DEF", "70cm", "FM", 1786372259);
    sat.set_sat("AO-91");
    CPPUNIT_ASSERT(sat.validate());
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), sat.sat());
}

void
QsoSuite::testMatchStrings()
{
    // 2026-08-10T14:30:59Z quantizes to the 14:30 5-minute bucket, so the
    // three buckets are 14:25/14:30/14:35.  Each match string is the fixed
    // eight-field "call1|call2|band1|band2|mode1|mode2|sat|<bucket_timestamp>"
    // (DQ15); this same-band same-mode non-satellite QSO leaves band2, mode2
    // and sat empty.
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    const std::vector<dqvn::Qso::MatchString> matches = q.match_strings();
    const std::vector<int64_t> buckets = dqvn::Timestamp::get_timestamp_buckets(1786372259, 3, 5);
    CPPUNIT_ASSERT(matches.size() == 3);
    CPPUNIT_ASSERT(matches.size() == buckets.size());
    for (size_t i = 0; i < matches.size(); ++i) {
        CPPUNIT_ASSERT(matches[i].timestamp == buckets[i]);
        CPPUNIT_ASSERT(matches[i].match_string ==
                       "K1ABC|W2DEF|40m||SSB|||" + std::to_string(buckets[i]));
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
        CPPUNIT_ASSERT(m.match_string.rfind("K1ABC|W2DEF|40m||SSB|||", 0) == 0);
        // Exactly seven '|' separators: the eight fields of the DQ15 format.
        CPPUNIT_ASSERT(std::count(m.match_string.begin(), m.match_string.end(), '|') == 7);
    }
}

void
QsoSuite::testMatchStringsBothPerspectives()
{
    // A crossband, cross-mode, satellite QSO logged by both stations must
    // yield byte-identical match strings: each side maps its own transmit
    // values onto the slot its own callsign occupies in the sorted pair.
    // AB1C < W1AW, so AB1C's values are always band1/mode1.
    dqvn::Qso ab1c("AB1C", "W1AW", "2m", "SSB", 1786372259);
    ab1c.set_their_band("70cm");
    ab1c.set_their_mode("FM");
    ab1c.set_sat("AO-91");

    dqvn::Qso w1aw("W1AW", "AB1C", "70cm", "FM", 1786372259);
    w1aw.set_their_band("2m");
    w1aw.set_their_mode("SSB");
    w1aw.set_sat("ao91");

    const std::vector<dqvn::Qso::MatchString> ma = ab1c.match_strings();
    const std::vector<dqvn::Qso::MatchString> mb = w1aw.match_strings();
    CPPUNIT_ASSERT_EQUAL(ma.size(), mb.size());
    for (size_t i = 0; i < ma.size(); ++i) {
        CPPUNIT_ASSERT_EQUAL(ma[i].match_string, mb[i].match_string);
        CPPUNIT_ASSERT_EQUAL(ma[i].timestamp, mb[i].timestamp);
        CPPUNIT_ASSERT_EQUAL(std::string("AB1C|W1AW|2m|70cm|SSB|FM|AO91|") +
                                 std::to_string(ma[i].timestamp),
                             ma[i].match_string);
    }

    // The sorted order is by callsign, not by role: with the local call on the
    // other side of the pair, the local values move to the second slot.
    dqvn::Qso zl1("ZL1ABC", "W1AW", "15m", "SSB", 1786372259);
    zl1.set_their_band("10m");
    const std::vector<dqvn::Qso::MatchString> mz = zl1.match_strings();
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW|ZL1ABC|10m|15m|SSB|||") +
                             std::to_string(mz.at(1).timestamp),
                         mz.at(1).match_string);
}

void
QsoSuite::testMatchStringsShapes()
{
    // The DQ15 example shapes, each with an ordinary same-band same-mode
    // satellite-free QSO as the baseline.  The middle bucket is the bucket
    // containing the QSO timestamp, 1786372259 -> 1786372200.
    const int64_t bucket = 1786372200;

    // Ordinary: single band, single mode, no satellite.
    dqvn::Qso ordinary("W1AW", "ZL1ABC", "15m", "SSB", 1786372259);
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW|ZL1ABC|15m||SSB|||") + std::to_string(bucket),
                         ordinary.match_strings().at(1).match_string);

    // Crossband: the two stations are on different bands.
    dqvn::Qso crossband("AB1C", "W1AW", "160m", "SSB", 1786372259);
    crossband.set_their_band("80m");
    CPPUNIT_ASSERT_EQUAL(std::string("AB1C|W1AW|160m|80m|SSB|||") + std::to_string(bucket),
                         crossband.match_strings().at(1).match_string);

    // Cross-mode: same band, different modes (K2CR SSB, NE1C CW).
    dqvn::Qso crossmode("K2CR", "NE1C", "2m", "SSB", 1786372259);
    crossmode.set_their_mode("CW");
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR|NE1C|2m||SSB|CW||") + std::to_string(bucket),
                         crossmode.match_strings().at(1).match_string);

    // Satellite: same band and mode, with the normalized satellite name.
    dqvn::Qso satellite("AB1C", "W1AW", "70cm", "FM", 1786372259);
    satellite.set_sat("AO-91");
    CPPUNIT_ASSERT_EQUAL(std::string("AB1C|W1AW|70cm||FM||AO91|") + std::to_string(bucket),
                         satellite.match_strings().at(1).match_string);

    // Crossband plus cross-mode plus satellite: every optional slot filled.
    dqvn::Qso all("AB1C", "W1AW", "2m", "SSB", 1786372259);
    all.set_their_band("70cm");
    all.set_their_mode("FM");
    all.set_sat("AO 91");
    CPPUNIT_ASSERT_EQUAL(std::string("AB1C|W1AW|2m|70cm|SSB|FM|AO91|") + std::to_string(bucket),
                         all.match_strings().at(1).match_string);

    // A satellite cross-mode QSO with the same band: the mode slot is set,
    // the band slot is not.
    dqvn::Qso sat_cross("AB1C", "W1AW", "2m", "SSB", 1786372259);
    sat_cross.set_their_mode("CW");
    sat_cross.set_sat("AO-91");
    CPPUNIT_ASSERT_EQUAL(std::string("AB1C|W1AW|2m||SSB|CW|AO91|") + std::to_string(bucket),
                         sat_cross.match_strings().at(1).match_string);
}

void
QsoSuite::testMatchStringsTrailingPipes()
{
    // DQ15 trailing-pipe canonicalization: every trailing '|' is stripped
    // before hashing, so a future optional field appended after the timestamp
    // can be absent or empty and still hash identically.  A match string that
    // ends in its timestamp is unchanged.
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC|W2DEF|40m||SSB|||1786372200"),
                         dqvn::Qso::strip_trailing_pipes("K1ABC|W2DEF|40m||SSB|||1786372200"));
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC|W2DEF|40m||SSB"),
                         dqvn::Qso::strip_trailing_pipes("K1ABC|W2DEF|40m||SSB|||"));
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC|W2DEF|40m||SSB|||1786372200"),
                         dqvn::Qso::strip_trailing_pipes("K1ABC|W2DEF|40m||SSB|||1786372200|"));
    // A string of only empty optional fields leaves no separators at all.
    CPPUNIT_ASSERT_EQUAL(std::string(""), dqvn::Qso::strip_trailing_pipes("|||"));
    CPPUNIT_ASSERT_EQUAL(std::string(""), dqvn::Qso::strip_trailing_pipes(""));
    // Internal empty fields are preserved: only trailing pipes are stripped.
    CPPUNIT_ASSERT_EQUAL(std::string("a||b"), dqvn::Qso::strip_trailing_pipes("a||b||"));

    // Every emitted match string is already canonical: the timestamp is the
    // last field, so it never ends with a separator.
    dqvn::Qso q("K1ABC", "W2DEF", "40m", "SSB", 1786372259);
    for (const dqvn::Qso::MatchString& m : q.match_strings()) {
        CPPUNIT_ASSERT(!m.match_string.empty());
        CPPUNIT_ASSERT(m.match_string.back() != '|');
        CPPUNIT_ASSERT_EQUAL(m.match_string,
                             dqvn::Qso::strip_trailing_pipes(m.match_string));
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
                       "K1ABC|W2DEF|40m||SSB|||" + std::to_string(buckets[i]));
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
