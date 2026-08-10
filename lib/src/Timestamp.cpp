// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "Timestamp.h"

#include "Platform.h"

#include <cerrno>
#include <cstddef>
#include <ctime>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn
{
    namespace
    {
        // Shared parse-and-convert step, mirroring the POC's
        // parse_iso_timestamp(): empty input and a string matching no format
        // throw std::invalid_argument, and an instant timegm() cannot
        // represent throws std::runtime_error.  Returns signed unix epoch
        // seconds, so dates before 1970 come back negative.
        int64_t
        parse_with_formats(const std::string& timestamp,
                           const char* const* formats,
                           size_t nformats,
                           const char* method)
        {
            if (timestamp.empty())
                throw std::invalid_argument(std::string("Timestamp::") + method +
                                            ": timestamp is empty");

            Platform& platform = Platform::instance();
            struct tm tm = {};
            for (size_t i = 0; i < nformats; ++i) {
                if (platform.strptime(timestamp, formats[i], tm) != 0) {
                    // timegm() reports failure as (time_t)-1 with errno set, but
                    // (time_t)-1 is also the valid value for 1969-12-31 23:59:59
                    // UTC, which must parse cleanly.  Clear errno first and treat
                    // -1 as an error only when timegm() actually set it.
                    errno = 0;
                    const time_t t = platform.timegm(tm);
                    if (t == static_cast<time_t>(-1) && errno != 0)
                        throw std::runtime_error(std::string("Timestamp::") + method +
                                                 ": timegm failed for timestamp '" +
                                                 timestamp + "'");
                    return static_cast<int64_t>(t);
                }
            }
            throw std::invalid_argument(std::string("Timestamp::") + method +
                                        ": failed to parse timestamp '" + timestamp + "'");
        }
    }

    int64_t
    Timestamp::parse_iso(const std::string& timestamp)
    {
        // The four accepted forms, one per (separator, trailing-Z) pair.  The
        // no-Z formats also accept a trailing "Z", which strptime simply does
        // not consume.
        static const char* const kIsoFormats[] = {
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%SZ",
            "%Y-%m-%d %H:%M:%S",
        };
        return parse_with_formats(timestamp, kIsoFormats, 4, "parse_iso");
    }

    int64_t
    Timestamp::parse_adif(const std::string& timestamp)
    {
        // POSIX strptime matches a space in the format against zero or more
        // whitespace, so each format covers both the spaced and unspaced
        // forms.  The seconds format must be tried first: with the HHMM
        // format alone, an HHMMSS input would parse with its seconds silently
        // ignored.
        static const char* const kAdifFormats[] = {
            "%Y%m%d %H%M%S",
            "%Y%m%d %H%M",
        };
        return parse_with_formats(timestamp, kAdifFormats, 2, "parse_adif");
    }

    std::vector<int64_t>
    Timestamp::get_timestamp_buckets(int64_t timestamp,
                                     unsigned int num_buckets,
                                     unsigned int minutes_per_bucket)
    {
        if (num_buckets == 0 || num_buckets % 2 == 0)
            throw std::invalid_argument(
                "Timestamp::get_timestamp_buckets: num_buckets must be an odd number greater than zero");
        if (minutes_per_bucket == 0)
            throw std::invalid_argument(
                "Timestamp::get_timestamp_buckets: minutes_per_bucket must be greater than zero");

        // The window spans +/- half buckets around the quantized base, where
        // half = (num_buckets - 1) / 2.
        const int64_t bucket_seconds = static_cast<int64_t>(minutes_per_bucket) * 60;
        const int64_t half = (static_cast<int64_t>(num_buckets) - 1) / 2;
        if (half != 0 && bucket_seconds > std::numeric_limits<int64_t>::max() / half)
            throw std::invalid_argument(
                "Timestamp::get_timestamp_buckets: bucket window is too large");
        const int64_t half_seconds = half * bucket_seconds;

        // Keep `timestamp` clear of the int64 extremes so the floor below
        // cannot overflow; the window bounds then pin every returned bucket.
        // A date before 1970 is fine here -- only timestamps within a bucket
        // of the int64 limits are rejected.
        if (timestamp < std::numeric_limits<int64_t>::min() + bucket_seconds)
            throw std::invalid_argument(
                "Timestamp::get_timestamp_buckets: bucket window is too low");
        if (timestamp > std::numeric_limits<int64_t>::max() - bucket_seconds)
            throw std::invalid_argument(
                "Timestamp::get_timestamp_buckets: bucket window is too high");

        // Floor the timestamp onto the bucket boundary, as the POC does.  C++
        // division truncates toward zero, so a negative remainder means the
        // truncation rounded up past the bucket boundary; step down one bucket
        // to keep pre-epoch timestamps on the boundary at or below them.
        const int64_t remainder = timestamp % bucket_seconds;
        int64_t base = timestamp - remainder;
        if (remainder < 0)
            base -= bucket_seconds;

        // The window must not overflow.  With base pinned by the checks above,
        // these two bounds also keep base +/- k*bucket_seconds in range for
        // every offset k in [-half, half].
        if (base < std::numeric_limits<int64_t>::min() + half_seconds)
            throw std::invalid_argument(
                "Timestamp::get_timestamp_buckets: bucket window is too low");
        if (base > std::numeric_limits<int64_t>::max() - half_seconds)
            throw std::invalid_argument(
                "Timestamp::get_timestamp_buckets: bucket window is too high");

        std::vector<int64_t> buckets;
        buckets.reserve(num_buckets);
        for (int64_t offset = -half; offset <= half; ++offset)
            buckets.push_back(base + offset * bucket_seconds);
        return buckets;
    }
}
