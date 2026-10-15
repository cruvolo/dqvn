// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

// Diagnostic probe for ::strptime() and ::timegm(), the C library calls that
// dqvn::Timestamp::parse_adif() reaches through Platform::strptime() and
// Platform::timegm().  TimestampSuite::testParseAdifInvalidThrows() fails on
// macOS at the "20260810 14" case and passes on Linux, so this program prints
// the raw arguments and return values of those two calls and lets the two
// platforms' transcripts be compared side by side.  It calls the C API itself
// rather than the Platform wrapper, so nothing dqvn does can mask what libc
// returns.
//
// The sequence of calls mirrors lib/src/Timestamp.cpp's parse_with_formats():
// one zero-initialized struct tm is reused across the format list, ::strptime()
// is tried in order and the first format that matches wins, and ::timegm() runs
// only on that match with errno cleared immediately beforehand, so that the
// valid time_t -1 (1969-12-31 23:59:59 UTC) is not mistaken for a failure.
//
// The probe only reports.  It asserts nothing and always exits 0, so a
// surprising result cannot fail `make test`.
//
// Run on Linux and on macOS and compare the two transcripts.

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>

#if defined(_WIN32)

// ::strptime() and ::timegm() are POSIX interfaces and are absent from the
// Windows C library (the Windows Platform implementation approximates them with
// std::get_time() and _mkgmtime()), so there is nothing to probe here.  The
// failing case this program exists for is macOS-specific.
int
main(void)
{
    std::printf("adif-strptime-probe: ::strptime() and ::timegm() are POSIX only; skipping on Windows\n");
    return 0;
}

#else

namespace
{
    // Exactly the format list dqvn::Timestamp::parse_adif() uses.  Keep in sync
    // with kAdifFormats in lib/src/Timestamp.cpp.
    const char* const kAdifFormats[] = {
        "%Y%m%d %H%M%S",
        "%Y%m%d %H%M",
    };
    const size_t kNumAdifFormats = sizeof(kAdifFormats) / sizeof(kAdifFormats[0]);

    // The inputs TimestampSuite::testParseAdifInvalidThrows() feeds to
    // parse_adif().  Every one of them must throw std::invalid_argument on every
    // platform; "20260810 14" is the case that fails on macOS.
    const char* const kInvalidInputs[] = {
        "",
        "2026081",
        "20261310 1430",
        "20260810 14",
    };
    const size_t kNumInvalidInputs = sizeof(kInvalidInputs) / sizeof(kInvalidInputs[0]);

    // A known-good input from the sibling tests (1786372200 == 2026-08-10
    // 14:30:00 UTC), printed for comparison so the transcript also shows what a
    // successful parse looks like on the platform running it.
    const char* const kValidInput = "20260810 1430";

    void
    dump_tm(const char* label,
            const struct tm& value)
    {
        std::printf("        %s tm_sec=%d tm_min=%d tm_hour=%d tm_mday=%d tm_mon=%d tm_year=%d "
                    "tm_wday=%d tm_yday=%d tm_isdst=%d\n",
                    label,
                    value.tm_sec,
                    value.tm_min,
                    value.tm_hour,
                    value.tm_mday,
                    value.tm_mon,
                    value.tm_year,
                    value.tm_wday,
                    value.tm_yday,
                    value.tm_isdst);
    }

    // Prints a captured errno value.  The value is passed in rather than read
    // here, because strerror() may clobber errno.
    void
    dump_errno(const char* label,
               int e)
    {
        std::printf("        %s errno=%d (%s)\n", label, e, std::strerror(e));
    }

    // Runs one input through the same sequence of calls as parse_with_formats()
    // and prints every argument and result.
    void
    probe_input(const char* input)
    {
        std::printf("  ----------------------------------------------------------------------\n");
        std::printf("      input       : \"%s\"\n", input);
        std::printf("                    strlen=%zu\n", std::strlen(input));
        for (size_t i = 0; i < kNumAdifFormats; ++i) {
            std::printf("                    format[%zu]=\"%s\"\n",
                        i,
                        kAdifFormats[i]);
        }

        // Identical to the library: one zero-initialized struct tm, reused for
        // every format in the list, so a failed attempt leaves its partial
        // writes behind for the next format to see.
        struct tm tm = {};
        dump_tm("tm  initial :", tm);

        bool matched = false;
        for (size_t i = 0; i < kNumAdifFormats && !matched; ++i) {
            std::printf("      ::strptime(s, format[%zu], &tm)\n", i);
            errno = 0;
            dump_errno("errno before:", 0);
            char* end = ::strptime(input, kAdifFormats[i], &tm);
            const int strptime_errno = errno;
            if (end != nullptr) {
                std::printf("        end=%p (s + %ld, remaining \"%s\")  <- non-NULL, format matched\n",
                            static_cast<void*>(end),
                            static_cast<long>(end - input),
                            end);
            } else {
                std::printf("        end=NULL (0x0)  <- no match\n");
            }
            dump_errno("errno after :", strptime_errno);
            dump_tm("tm  after   :", tm);

            if (end == nullptr)
                continue;
            matched = true;

            // The library's return value from Platform::strptime().
            std::printf("        wrapper would return %ld (end - s)\n",
                        static_cast<long>(end - input));

            std::printf("      ::timegm(&tm)\n");
            errno = 0;
            dump_errno("errno before:", 0);
            const time_t t = ::timegm(&tm);
            const int timegm_errno = errno;
            std::printf("        return=%lld  (time_t is %zu bytes, %s)\n",
                        static_cast<long long>(t),
                        sizeof(time_t),
                        t == static_cast<time_t>(-1) ? "value is -1" : "value is not -1");
            dump_errno("errno after :", timegm_errno);
            dump_tm("tm  after   :", tm);

            // The library's failure test: -1 counts as an error only when
            // timegm() also set errno.
            if (t == static_cast<time_t>(-1) && timegm_errno != 0) {
                std::printf("        parse_adif would throw std::runtime_error\n");
            } else {
                std::printf("        parse_adif would return %lld\n", static_cast<long long>(t));
            }
        }

        if (!matched) {
            std::printf("      no format matched -> parse_adif would throw std::invalid_argument\n");
        }
        std::printf("\n");
    }
}

int
main(void)
{
    // Line-buffer so the transcript stays in order and survives a redirect.
    std::setvbuf(stdout, nullptr, _IOLBF, 0);

    std::printf("===============================================================================\n");
    std::printf("adif-strptime-probe: raw ::strptime() / ::timegm() behavior for the ADIF inputs\n");
    std::printf("used by TimestampSuite::testParseAdifInvalidThrows()\n");
    std::printf("\n");
    std::printf("  sizeof(time_t)=%zu sizeof(struct tm)=%zu sizeof(int)=%zu\n",
                sizeof(time_t),
                sizeof(struct tm),
                sizeof(int));
    std::printf("\n");

    std::printf("=== inputs that must be rejected (std::invalid_argument) ===\n\n");
    for (size_t i = 0; i < kNumInvalidInputs; ++i)
        probe_input(kInvalidInputs[i]);

    std::printf("=== known-good control: \"%s\" (1786372200 == 2026-08-10 14:30:00 UTC) ===\n\n", kValidInput);
    probe_input(kValidInput);

    return 0;
}

#endif
