// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_TIMESTAMP_H
#define DQVN_TIMESTAMP_H

#include <cstdint>
#include <string>

namespace dqvn
{
    // Parsing of timestamp strings into unix epoch seconds, ported from the
    // POC's parse_iso_timestamp() (dqvn-poc/dqvn_generator.cpp).  Parsing goes
    // through the platform layer's strptime() and timegm(), so the accepted
    // syntax is POSIX strptime's and, per the platform contract, any
    // characters trailing the parsed fields are ignored.
    //
    // Timestamps are always UTC; no timezone conversion is performed.  A
    // malformed string throws std::invalid_argument; an instant that cannot be
    // represented as a unix time throws std::runtime_error.
    class Timestamp
    {
    public:
        // Parse an ISO 8601 timestamp "YYYY-MM-DDTHH:MM:SSZ" into unix epoch
        // seconds.  The "T" separator may be replaced with a space and the
        // trailing "Z" may be omitted, each independently: all four of
        // "2026-08-10T14:30:59Z", "2026-08-10 14:30:59Z", "2026-08-10T14:30:59",
        // and "2026-08-10 14:30:59" are accepted.
        static uint64_t parse_iso(const std::string& timestamp);

        // Parse an ADIF-style timestamp "YYYYMMDD HHMMSS" into unix epoch
        // seconds.  The space is optional: "20260810 143059" and
        // "20260810143059" are both accepted.  The seconds field may be
        // omitted ("YYYYMMDD HHMM", space optional), in which case the seconds
        // are zero: "20260810 1430" and "202608101430" are both accepted.
        static uint64_t parse_adif(const std::string& timestamp);
    };
}

#endif
