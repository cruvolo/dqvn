// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_TIMESTAMP_H
#define DQVN_TIMESTAMP_H

#include <cstdint>
#include <string>
#include <vector>

namespace dqvn
{
    // Parsing of timestamp strings into unix epoch seconds, ported from the
    // POC's parse_iso_timestamp() (dqvn-poc/dqvn_generator.cpp).  Parsing goes
    // through the platform layer's strptime() and timegm(), but the input must
    // match the documented syntax exactly: the shape is checked before
    // strptime() runs and every format must consume the whole string, so a
    // field of the wrong width, a trailing UTC offset, or any other extra text
    // is rejected rather than silently reinterpreted (see parse_iso() and
    // parse_adif() below).
    //
    // Timestamps are always UTC; no timezone conversion is performed, dates
    // before the Unix epoch are represented as negative values, and a UTC
    // offset is not accepted.  A malformed string throws std::invalid_argument;
    // an instant that cannot be represented throws std::runtime_error.
    class Timestamp
    {
    public:
        // Parse an ISO 8601 timestamp "YYYY-MM-DDTHH:MM:SSZ" into unix epoch
        // seconds.  The "T" separator may be replaced with a space and the
        // trailing "Z" may be omitted, each independently: all four of
        // "2026-08-10T14:30:59Z", "2026-08-10 14:30:59Z", "2026-08-10T14:30:59",
        // and "2026-08-10 14:30:59" are accepted.  Every field must be the
        // width shown: "2026-08-10T14:3:5" and "26-08-10T14:30:59" are
        // rejected, as is any trailing text, including a UTC offset such as the
        // "-05:00" of "2026-04-10T12:01:00-05:00".  Dates before 1970 are
        // accepted and returned as negative values.
        static int64_t parse_iso(const std::string& timestamp);

        // Parse an ADIF-style timestamp "YYYYMMDD HHMMSS" into unix epoch
        // seconds.  The space is optional: "20260810 143059" and
        // "20260810143059" are both accepted.  The seconds field may be
        // omitted ("YYYYMMDD HHMM", space optional), in which case the seconds
        // are zero: "20260810 1430" and "202608101430" are both accepted.
        // Every digit is required: "20260810 143" is rejected rather than read
        // as 14:03, as is a second separator or any other extra text.  Dates
        // before 1970 are accepted and returned as negative values.
        static int64_t parse_adif(const std::string& timestamp);

        // Quantize `timestamp` (unix epoch seconds, negative for dates before
        // 1970) onto `minutes_per_bucket`-minute boundaries and return
        // `num_buckets` bucket timestamps centered on the quantized value,
        // mirroring the POC's get_timestamp_buckets().  The returned
        // timestamps are the quantized base plus offsets of
        // -(num_buckets-1)/2 .. +(num_buckets-1)/2 buckets, in ascending
        // order: e.g. 5 buckets of 10 minutes yield offsets of -20, -10, 0,
        // +10, and +20 minutes.
        //
        // `num_buckets` must be an odd number greater than zero (and at most
        // 1001, to bound the size of the returned vector), and
        // `minutes_per_bucket` greater than zero, or std::invalid_argument is
        // thrown.  The same exception is thrown if the resulting window falls
        // outside the representable int64 range.
        static std::vector<int64_t> get_timestamp_buckets(
            int64_t timestamp,
            unsigned int num_buckets,
            unsigned int minutes_per_bucket);

        // Return the UTC date of `timestamp` (unix epoch seconds, negative for
        // dates before 1970) as an ISO 8601 date string "YYYY-MM-DD".  This is
        // the date-only portion of a QSO that the network reveals on a match
        // (see proposal.md, Part 4: only the UTC *date* is published, never the
        // time).  The year is zero-padded with %04d, and the formatting is
        // locale-independent.  Throws std::runtime_error if `timestamp` cannot
        // be represented as a UTC calendar time, or if its year falls outside
        // the fixed-width 0000-9999 range the format can express.
        static std::string get_date_for_timestamp(int64_t timestamp);
    };
}

#endif
