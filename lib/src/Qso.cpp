// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "Qso.h"

#include "Timestamp.h"

namespace dqvn
{
    namespace
    {
        // Port of normalize_callsign() from dqvn-poc/dqvn_generator.cpp: keep
        // only A-Z, 0-9, '/' and '-', uppercasing letters.  Everything else is
        // dropped (including whitespace and punctuation).
        std::string
        normalize_callsign(const std::string& call)
        {
            std::string result;
            result.reserve(call.size());
            for (char c : call) {
                if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '/' || c == '-') {
                    result.push_back(c);
                } else if (c >= 'a' && c <= 'z') {
                    result.push_back(static_cast<char>(c - ('a' - 'A')));
                }
            }
            return result;
        }

        // Port of to_upper() from dqvn-poc/dqvn_generator.cpp: uppercase ASCII,
        // dropping non-ASCII bytes.  Used for mode.
        std::string
        to_upper(const std::string& str)
        {
            std::string result;
            result.reserve(str.size());
            for (char c : str) {
                if (c >= 'a' && c <= 'z') {
                    result.push_back(static_cast<char>(c - ('a' - 'A')));
                } else if (c >= 0) {
                    result.push_back(c);
                }
            }
            return result;
        }

        // Lowercase ASCII, dropping non-ASCII bytes: the mirror of to_upper(),
        // matching the lowercase form of the ADIF band enumeration.
        std::string
        to_lower(const std::string& str)
        {
            std::string result;
            result.reserve(str.size());
            for (char c : str) {
                if (c >= 'A' && c <= 'Z') {
                    result.push_back(static_cast<char>(c - ('A' - 'a')));
                } else if (c >= 0) {
                    result.push_back(c);
                }
            }
            return result;
        }

        // Strip ASCII whitespace, so "40 m" and "70 CM" match their ADIF
        // spellings.
        std::string
        strip_whitespace(const std::string& str)
        {
            std::string result;
            result.reserve(str.size());
            for (char c : str) {
                if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
                    result.push_back(c);
            }
            return result;
        }

        // The amateur radio band names, exactly as ADIF 3.1.7 enumerates them
        // (adif.org/317/ADIF_317.htm, "Band enumeration"): 33 bands from 2190m
        // to submm.  All are lowercase by construction, so a band input is
        // matched after lowercasing.
        const char* const kAdifBands[] = {
            "2190m",  "630m",  "560m",  "160m",  "80m",  "60m",  "40m",  "30m",
            "20m",    "17m",   "15m",   "12m",   "10m",  "8m",   "6m",   "5m",
            "4m",     "2m",    "1.25m", "70cm",  "33cm", "23cm", "13cm", "9cm",
            "6cm",    "3cm",   "1.25cm", "6mm",  "4mm",  "2.5mm", "2mm", "1mm",
            "submm",
        };

        // Common alternate spellings of a band, mapped to the canonical ADIF
        // value.  These are not themselves ADIF band values, so the alias table
        // is consulted before the canonical list.  75m is the voice segment
        // inside the 80m allocation, and 2200m is the common name for the 2190m
        // (135.7-137.8 kHz) band.
        const char* const kBandAliases[][2] = {
            {"75m", "80m"},
            {"2200m", "2190m"},
        };

        // The canonical ADIF spelling of a (lowercased, whitespace-stripped)
        // band name, or an empty string if it is not a recognized band.
        std::string
        canonical_band(const std::string& band)
        {
            for (const auto& alias : kBandAliases) {
                if (band == alias[0])
                    return alias[1];
            }
            for (const char* name : kAdifBands) {
                if (band == name)
                    return name;
            }
            return std::string();
        }

        // Normalize a band name onto the ADIF band enumeration.  A band the
        // list does not cover (an unusual segment, or a frequency notation such
        // as "7.0 MHz") passes through lowercased and space-stripped, so
        // normalize() stays total.
        std::string
        normalize_band(const std::string& band)
        {
            const std::string clean = strip_whitespace(to_lower(band));
            const std::string canonical = canonical_band(clean);
            return canonical.empty() ? clean : canonical;
        }
    }

    Qso::Qso() = default;

    Qso::Qso(const std::string& my_call,
             const std::string& their_call,
             const std::string& band,
             const std::string& mode,
             int64_t timestamp)
        : my_call_(my_call),
          their_call_(their_call),
          band_(band),
          mode_(mode),
          timestamp_(timestamp)
    {
    }

    Qso::Qso(const std::string& my_call,
             const std::string& their_call,
             const std::string& band,
             const std::string& mode,
             const std::string& iso_timestamp)
        : Qso(my_call, their_call, band, mode, Timestamp::parse_iso(iso_timestamp))
    {
    }

    const std::string&
    Qso::my_call() const
    {
        return my_call_;
    }

    const std::string&
    Qso::their_call() const
    {
        return their_call_;
    }

    const std::string&
    Qso::band() const
    {
        return band_;
    }

    const std::string&
    Qso::mode() const
    {
        return mode_;
    }

    int64_t
    Qso::timestamp() const
    {
        return timestamp_;
    }

    const nlohmann::json&
    Qso::awards() const
    {
        return awards_;
    }

    nlohmann::json&
    Qso::awards()
    {
        return awards_;
    }

    bool
    Qso::is_normalized() const
    {
        return is_normalized_;
    }

    void
    Qso::set_my_call(const std::string& my_call)
    {
        my_call_ = my_call;
        is_normalized_ = false;
    }

    void
    Qso::set_their_call(const std::string& their_call)
    {
        their_call_ = their_call;
        is_normalized_ = false;
    }

    void
    Qso::set_band(const std::string& band)
    {
        band_ = band;
        is_normalized_ = false;
    }

    void
    Qso::set_mode(const std::string& mode)
    {
        mode_ = mode;
        is_normalized_ = false;
    }

    void
    Qso::set_timestamp(int64_t timestamp)
    {
        timestamp_ = timestamp;
        is_normalized_ = false;
    }

    void
    Qso::set_timestamp_iso(const std::string& iso_timestamp)
    {
        set_timestamp(Timestamp::parse_iso(iso_timestamp));
    }

    void
    Qso::set_timestamp_adif(const std::string& adif_timestamp)
    {
        set_timestamp(Timestamp::parse_adif(adif_timestamp));
    }

    void
    Qso::set_awards(const nlohmann::json& awards)
    {
        awards_ = awards;
        is_normalized_ = false;
    }

    void
    Qso::normalize()
    {
        my_call_ = normalize_callsign(my_call_);
        their_call_ = normalize_callsign(their_call_);
        band_ = normalize_band(band_);
        mode_ = to_upper(mode_);
        if (mode_ == "LSB" || mode_ == "USB")
            mode_ = "SSB";
        is_normalized_ = true;
    }
} // namespace dqvn
