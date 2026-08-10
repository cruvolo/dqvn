// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "Timestamp.h"

#include "Platform.h"

#include <cstddef>
#include <ctime>
#include <stdexcept>
#include <string>

namespace dqvn
{
    namespace
    {
        // Shared parse-and-convert step, mirroring the POC's
        // parse_iso_timestamp(): empty input and a string matching no format
        // throw std::invalid_argument, and an instant timegm() cannot
        // represent throws std::runtime_error.
        uint64_t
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
                    const time_t t = platform.timegm(tm);
                    if (t == static_cast<time_t>(-1))
                        throw std::runtime_error(std::string("Timestamp::") + method +
                                                 ": timegm failed for timestamp '" +
                                                 timestamp + "'");
                    return static_cast<uint64_t>(t);
                }
            }
            throw std::invalid_argument(std::string("Timestamp::") + method +
                                        ": failed to parse timestamp '" + timestamp + "'");
        }
    }

    uint64_t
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

    uint64_t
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
}
