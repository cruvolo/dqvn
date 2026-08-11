// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "Qso.h"

#include "Timestamp.h"

#include <utility>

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

        // The valid modes from the ADIF 3.1.7 mode enumeration
        // (adif.org/317/ADIF_317.htm, section III.B.10), left column: the
        // current modes plus the deprecated "import-only" modes.  All are
        // uppercase by construction, so a mode input is matched after
        // uppercasing.
        const char* const kAdifModes[] = {
            "AM", "ARDOP", "ATV", "CHIP", "CLO", "CONTESTI", "CW",
            "DIGITALVOICE", "DOMINO", "DYNAMIC", "FAX", "FM", "FSK441", "FSK",
            "FT8", "HELL", "ISCAT", "JT4", "JT6M", "JT9", "JT44", "JT65",
            "MFSK", "MSK144", "MTONE", "MT63", "OFDM", "OLIVIA", "OPERA",
            "PAC", "PAX", "PKT", "PSK", "PSK2K", "Q15", "QRA64", "ROS", "RTTY",
            "RTTYM", "SSB", "SSTV", "T10", "THOR", "THRB", "TOR", "V4", "VOI",
            "WINMOR", "WSPR",
            // Deprecated "import-only" modes (kept as valid for import).
            "AMTORFEC", "ASCI", "C4FM", "CHIP64", "CHIP128", "DOMINOF",
            "DSTAR", "FMHELL", "FSK31", "GTOR", "HELL80", "HFSK", "JT4A",
            "JT4B", "JT4C", "JT4D", "JT4E", "JT4F", "JT4G", "JT65A", "JT65B",
            "JT65C", "MFSK8", "MFSK16", "PAC2", "PAC3", "PAX2", "PCW", "PSK10",
            "PSK31", "PSK63", "PSK63F", "PSK125", "PSKAM10", "PSKAM31",
            "PSKAM50", "PSKFEC31", "PSKHELL", "QPSK31", "QPSK63", "QPSK125",
            "THRBX",
        };

        // The submodes from the same enumeration's second column, mapped to
        // their primary mode.  normalize_mode() consults kAdifModes first, so a
        // submode that is also a valid mode (e.g. PSK31, an import-only mode)
        // is kept; this table catches the rest (e.g. FSKHELL -> HELL and
        // LSB/USB -> SSB).
        const char* const kSubmodeToMode[][2] = {
            // CHIP
            {"CHIP64", "CHIP"}, {"CHIP128", "CHIP"},
            // CW
            {"PCW", "CW"},
            // DIGITALVOICE
            {"C4FM", "DIGITALVOICE"}, {"DMR", "DIGITALVOICE"},
            {"DSTAR", "DIGITALVOICE"}, {"FREEDV", "DIGITALVOICE"},
            {"M17", "DIGITALVOICE"},
            // DOMINO
            {"DOM-M", "DOMINO"}, {"DOM4", "DOMINO"}, {"DOM5", "DOMINO"},
            {"DOM8", "DOMINO"}, {"DOM11", "DOMINO"}, {"DOM16", "DOMINO"},
            {"DOM22", "DOMINO"}, {"DOM44", "DOMINO"}, {"DOM88", "DOMINO"},
            {"DOMINOEX", "DOMINO"}, {"DOMINOF", "DOMINO"},
            // DYNAMIC
            {"FREEDATA", "DYNAMIC"}, {"VARA HF", "DYNAMIC"},
            {"VARA SATELLITE", "DYNAMIC"}, {"VARA FM 1200", "DYNAMIC"},
            {"VARA FM 9600", "DYNAMIC"},
            // FSK
            {"SCAMP_FAST", "FSK"}, {"SCAMP_SLOW", "FSK"},
            {"SCAMP_VSLOW", "FSK"},
            // HELL
            {"FMHELL", "HELL"}, {"FSKH105", "HELL"}, {"FSKH245", "HELL"},
            {"FSKHELL", "HELL"}, {"HELL80", "HELL"}, {"HELLX5", "HELL"},
            {"HELLX9", "HELL"}, {"HFSK", "HELL"}, {"PSKHELL", "HELL"},
            {"SLOWHELL", "HELL"},
            // ISCAT
            {"ISCAT-A", "ISCAT"}, {"ISCAT-B", "ISCAT"},
            // JT4
            {"JT4A", "JT4"}, {"JT4B", "JT4"}, {"JT4C", "JT4"}, {"JT4D", "JT4"},
            {"JT4E", "JT4"}, {"JT4F", "JT4"}, {"JT4G", "JT4"},
            // JT9
            {"JT9-1", "JT9"}, {"JT9-2", "JT9"}, {"JT9-5", "JT9"},
            {"JT9-10", "JT9"}, {"JT9-30", "JT9"}, {"JT9A", "JT9"},
            {"JT9B", "JT9"}, {"JT9C", "JT9"}, {"JT9D", "JT9"}, {"JT9E", "JT9"},
            {"JT9E FAST", "JT9"}, {"JT9F", "JT9"}, {"JT9F FAST", "JT9"},
            {"JT9G", "JT9"}, {"JT9G FAST", "JT9"}, {"JT9H", "JT9"},
            {"JT9H FAST", "JT9"},
            // JT65
            {"JT65A", "JT65"}, {"JT65B", "JT65"}, {"JT65B2", "JT65"},
            {"JT65C", "JT65"}, {"JT65C2", "JT65"},
            // MFSK
            {"FSQCALL", "MFSK"}, {"FST4", "MFSK"}, {"FST4W", "MFSK"},
            {"FT2", "MFSK"}, {"FT4", "MFSK"}, {"JS8", "MFSK"}, {"JTMS", "MFSK"},
            {"MFSK4", "MFSK"}, {"MFSK8", "MFSK"}, {"MFSK11", "MFSK"},
            {"MFSK16", "MFSK"}, {"MFSK22", "MFSK"}, {"MFSK31", "MFSK"},
            {"MFSK32", "MFSK"}, {"MFSK64", "MFSK"}, {"MFSK64L", "MFSK"},
            {"MFSK128", "MFSK"}, {"MFSK128L", "MFSK"}, {"Q65", "MFSK"},
            // MTONE
            {"SCAMP_OO", "MTONE"}, {"SCAMP_OO_SLW", "MTONE"},
            // OFDM
            {"RIBBIT_PIX", "OFDM"}, {"RIBBIT_SMS", "OFDM"},
            // OLIVIA
            {"OLIVIA 4/125", "OLIVIA"}, {"OLIVIA 4/250", "OLIVIA"},
            {"OLIVIA 8/250", "OLIVIA"}, {"OLIVIA 8/500", "OLIVIA"},
            {"OLIVIA 16/500", "OLIVIA"}, {"OLIVIA 16/1000", "OLIVIA"},
            {"OLIVIA 32/1000", "OLIVIA"},
            // OPERA
            {"OPERA-BEACON", "OPERA"}, {"OPERA-QSO", "OPERA"},
            // PAC
            {"PAC2", "PAC"}, {"PAC3", "PAC"}, {"PAC4", "PAC"},
            // PAX
            {"PAX2", "PAX"},
            // PSK
            {"8PSK125", "PSK"}, {"8PSK125F", "PSK"}, {"8PSK125FL", "PSK"},
            {"8PSK250", "PSK"}, {"8PSK250F", "PSK"}, {"8PSK250FL", "PSK"},
            {"8PSK500", "PSK"}, {"8PSK500F", "PSK"}, {"8PSK1000", "PSK"},
            {"8PSK1000F", "PSK"}, {"8PSK1200F", "PSK"}, {"FSK31", "PSK"},
            {"PSK10", "PSK"}, {"PSK31", "PSK"}, {"PSK63", "PSK"},
            {"PSK63F", "PSK"}, {"PSK63RC4", "PSK"}, {"PSK63RC5", "PSK"},
            {"PSK63RC10", "PSK"}, {"PSK63RC20", "PSK"}, {"PSK63RC32", "PSK"},
            {"PSK125", "PSK"}, {"PSK125C12", "PSK"}, {"PSK125R", "PSK"},
            {"PSK125RC10", "PSK"}, {"PSK125RC12", "PSK"},
            {"PSK125RC16", "PSK"}, {"PSK125RC4", "PSK"}, {"PSK125RC5", "PSK"},
            {"PSK250", "PSK"}, {"PSK250C6", "PSK"}, {"PSK250R", "PSK"},
            {"PSK250RC2", "PSK"}, {"PSK250RC3", "PSK"}, {"PSK250RC5", "PSK"},
            {"PSK250RC6", "PSK"}, {"PSK250RC7", "PSK"}, {"PSK500", "PSK"},
            {"PSK500C2", "PSK"}, {"PSK500C4", "PSK"}, {"PSK500R", "PSK"},
            {"PSK500RC2", "PSK"}, {"PSK500RC3", "PSK"}, {"PSK500RC4", "PSK"},
            {"PSK800C2", "PSK"}, {"PSK800RC2", "PSK"}, {"PSK1000", "PSK"},
            {"PSK1000C2", "PSK"}, {"PSK1000R", "PSK"}, {"PSK1000RC2", "PSK"},
            {"PSKAM10", "PSK"}, {"PSKAM31", "PSK"}, {"PSKAM50", "PSK"},
            {"PSKFEC31", "PSK"}, {"QPSK31", "PSK"}, {"QPSK63", "PSK"},
            {"QPSK125", "PSK"}, {"QPSK250", "PSK"}, {"QPSK500", "PSK"},
            {"SIM31", "PSK"},
            // QRA64
            {"QRA64A", "QRA64"}, {"QRA64B", "QRA64"}, {"QRA64C", "QRA64"},
            {"QRA64D", "QRA64"}, {"QRA64E", "QRA64"},
            // ROS
            {"ROS-EME", "ROS"}, {"ROS-HF", "ROS"}, {"ROS-MF", "ROS"},
            // RTTY
            {"ASCI", "RTTY"},
            // SSB
            {"LSB", "SSB"}, {"USB", "SSB"},
            // THOR
            {"THOR-M", "THOR"}, {"THOR4", "THOR"}, {"THOR5", "THOR"},
            {"THOR8", "THOR"}, {"THOR11", "THOR"}, {"THOR16", "THOR"},
            {"THOR22", "THOR"}, {"THOR25X4", "THOR"}, {"THOR50X1", "THOR"},
            {"THOR50X2", "THOR"}, {"THOR100", "THOR"},
            // THRB
            {"THRBX", "THRB"}, {"THRBX1", "THRB"}, {"THRBX2", "THRB"},
            {"THRBX4", "THRB"}, {"THROB1", "THRB"}, {"THROB2", "THRB"},
            {"THROB4", "THRB"},
            // TOR
            {"AMTORFEC", "TOR"}, {"GTOR", "TOR"}, {"NAVTEX", "TOR"},
            {"SITORB", "TOR"},
        };

        // Normalize a mode name per the ADIF mode enumeration: a valid mode
        // (left column, including the deprecated import-only modes) is kept;
        // a submode (second column) that is not itself a valid mode is
        // replaced by its primary mode (FSKHELL -> HELL, LSB -> SSB); anything
        // else passes through uppercased, so normalize() stays total.
        std::string
        normalize_mode(const std::string& mode)
        {
            const std::string upper = to_upper(mode);
            for (const char* name : kAdifModes) {
                if (upper == name)
                    return upper;
            }
            for (const auto& entry : kSubmodeToMode) {
                if (upper == entry[0])
                    return entry[1];
            }
            return upper;
        }

        // Whether `band` is one of the canonical ADIF band values.  After
        // normalize(), a recognized band is in canonical form, so an
        // unrecognized one shows up here as the lowercased fallthrough.
        bool
        is_valid_band(const std::string& band)
        {
            for (const char* name : kAdifBands) {
                if (band == name)
                    return true;
            }
            return false;
        }

        // Whether `mode` is one of the valid ADIF modes (including the
        // deprecated import-only modes).  After normalize(), a recognized mode
        // is either a valid mode or the primary of a mapped submode, so an
        // unrecognized one shows up here as the uppercased fallthrough.
        bool
        is_valid_mode(const std::string& mode)
        {
            for (const char* name : kAdifModes) {
                if (mode == name)
                    return true;
            }
            return false;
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
        mode_ = normalize_mode(mode_);
        is_normalized_ = true;
    }

    bool
    Qso::validate()
    {
        if (!is_normalized_)
            normalize();
        return is_valid_band(band_) && is_valid_mode(mode_);
    }

    std::vector<Qso::MatchString>
    Qso::match_strings(unsigned int num_buckets, unsigned int minutes_per_bucket)
    {
        if (!is_normalized_)
            normalize();
        const std::vector<int64_t> buckets =
            Timestamp::get_timestamp_buckets(timestamp_, num_buckets, minutes_per_bucket);

        // Both sides of the QSO must sort the callsigns identically for their
        // match strings to collide (proposal.md "Normalization").
        std::string call1 = my_call_;
        std::string call2 = their_call_;
        if (call1 > call2)
            std::swap(call1, call2);

        std::vector<MatchString> result;
        result.reserve(buckets.size());
        for (int64_t b : buckets) {
            result.push_back({call1 + "|" + call2 + "|" + band_ + "|" + mode_ + "|" +
                                  std::to_string(b),
                              b});
        }
        return result;
    }
} // namespace dqvn
