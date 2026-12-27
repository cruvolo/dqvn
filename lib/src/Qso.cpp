// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Qso.h"

#include "Base64.h"
#include "Bytes.h"
#include "HashProfile.h"
#include "Log.h"
#include "Timestamp.h"
#include "crypto/AesGcm.h"
#include "crypto/Hash.h"
#include "crypto/Sha256.h"

#include <regex>
#include <stdexcept>
#include <utility>
#include <string>
#include <string_view>

using dqvn::Log;

namespace dqvn
{
    // Port of normalize_callsign() from dqvn-poc/dqvn_generator.cpp: keep only
    // A-Z, 0-9, '/' and '-', uppercasing letters.  Everything else is dropped
    // (including whitespace and punctuation).  Declared in Qso.h, because the
    // callsign key store has to name its files by the same form.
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

    namespace
    {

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
                } else if ((unsigned char)c <= 127) {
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
                } else if ((unsigned char)c <= 127) {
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

        // Trim leading and trailing whitespace only
        constexpr std::string_view
        trim(std::string_view str) noexcept {
            constexpr std::string_view whitespace = " \t\n\r\f\v";

            const auto first = str.find_first_not_of(whitespace);
            if (first == std::string_view::npos) {
                return {}; // String contains only whitespace
            }

            const auto last = str.find_last_not_of(whitespace);
            return str.substr(first, last - first + 1);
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
            if (band != (canonical.empty() ? clean : canonical))
                Log::debug() << "Normalized " << band << " to " << (canonical.empty() ? clean : canonical);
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
            const std::string clean { trim(to_upper(mode)) };
            for (const char* name : kAdifModes) {
                if (clean == name) {
                    if (mode != clean)
                        Log::debug() << "Normalized " << mode << " to " << clean;
                    return clean;
                }
            }
            for (const auto& entry : kSubmodeToMode) {
                if (clean == entry[0]) {
                    if (mode != entry[1])
                        Log::debug() << "Normalized " << mode << " to " << entry[1];
                    return entry[1];
                }
            }
            if (mode != clean)
                Log::debug() << "Normalized " << mode << " to " << clean;
            return clean;
        }

        // Normalize a satellite name per DQ15: uppercase, keep only A-Z and
        // 0-9.  So AO-91, AO 91 and AO91 all become AO91.  Any input is
        // accepted; the canonical LoTW accepted-name list and alias mapping
        // belong to the M7 ADIF import, not to M5.
        std::string
        normalize_satellite(const std::string& sat)
        {
            std::string result;
            result.reserve(sat.size());
            for (char c : sat) {
                if (c >= 'A' && c <= 'Z') {
                    result.push_back(c);
                } else if (c >= 'a' && c <= 'z') {
                    result.push_back(static_cast<char>(c - ('a' - 'A')));
                } else if (c >= '0' && c <= '9') {
                    result.push_back(c);
                }
            }
            if (sat != result)
                Log::debug() << "Normalized satellite " << sat << " to " << result;
            return result;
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

        // Whether `sat` is already in canonical satellite form: only A-Z and
        // 0-9.  An empty string means "no satellite" and is checked by the
        // caller, which accepts it separately.
        bool
        is_canonical_satellite(const std::string& sat)
        {
            for (char c : sat) {
                if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')))
                    return false;
            }
            return true;
        }
    }

    bool
    is_valid_canonical_callsign(const std::string& callsign)
    {
        // Bound the input before normalize() and std::regex_match().  The
        // regex executor recurses per repeated segment/character in libstdc++,
        // so an unbounded string can exhaust the stack; a callsign is never
        // longer than kMaxCallsignLength (gh issue #119).
        if (callsign.empty() || callsign.size() > kMaxCallsignLength)
            return false;
        if (normalize_callsign(callsign) != callsign)
            return false;
        // The normalized callsign is uppercase ASCII with '/' separators.  The
        // grammar is the adapted form of the callsign regex from T49a:
        // zero or more portable prefixes, optional leading digit, one or two
        // prefix letters, one to four call-area digits, one or more suffix
        // letters, and zero or more portable/qualifier suffixes (for example
        // "K2CR/7" or "W1AW/7/M").  Non-ASCII characters (including the
        // slashed O in the source regex) cannot appear after normalize().
        try {
            static const std::regex pattern(
                "^([A-Z0-9]+/)*[0-9]?[A-Z]{1,2}[0-9]{1,4}[A-Z]+(/[A-Z0-9]+)*$");
            return std::regex_match(callsign, pattern);
        } catch (const std::regex_error& e) {
            Log::error() << "is_valid_canonical_callsign: regex failure: " << e.what();
            return false;
        }
    }

    bool
    is_valid_canonical_band(const std::string& band)
    {
        return is_valid_band(band);
    }

    bool
    is_valid_canonical_mode(const std::string& mode)
    {
        return is_valid_mode(mode);
    }

    bool
    is_valid_canonical_satellite(const std::string& sat)
    {
        return is_canonical_satellite(sat);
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

    const std::string&
    Qso::their_band() const
    {
        return their_band_;
    }

    const std::string&
    Qso::their_mode() const
    {
        return their_mode_;
    }

    const std::string&
    Qso::sat() const
    {
        return sat_;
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
    Qso::set_their_band(const std::string& their_band)
    {
        their_band_ = their_band;
        is_normalized_ = false;
    }

    void
    Qso::set_their_mode(const std::string& their_mode)
    {
        their_mode_ = their_mode;
        is_normalized_ = false;
    }

    void
    Qso::set_sat(const std::string& sat)
    {
        sat_ = sat;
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
        // The other station's band and mode are absent for a same-band or
        // same-mode contact, so after normalization an equal value collapses to
        // the empty field of the match string (DQ15).
        if (!their_band_.empty()) {
            their_band_ = normalize_band(their_band_);
            if (their_band_ == band_)
                their_band_.clear();
        }
        if (!their_mode_.empty()) {
            their_mode_ = normalize_mode(their_mode_);
            if (their_mode_ == mode_)
                their_mode_.clear();
        }
        if (!sat_.empty())
            sat_ = normalize_satellite(sat_);
        is_normalized_ = true;
    }

    bool
    Qso::validate()
    {
        if (!is_normalized_)
            normalize();
        // TODO FIXME:
        // * validate callsigns
        // * validate awards
        // * validate award fields, and that award fields match each other
        const bool band_ok = is_valid_band(band_);
        const bool mode_ok = is_valid_mode(mode_);
        const bool their_band_ok = their_band_.empty() || is_valid_band(their_band_);
        const bool their_mode_ok = their_mode_.empty() || is_valid_mode(their_mode_);
        // normalize() already reduced the satellite name, so this only rejects a
        // value that normalization left non-canonical, which cannot happen
        // today; the accepted-name list is an M7 concern (DQ15).
        const bool sat_ok = sat_.empty() || is_canonical_satellite(sat_);
        const bool result = band_ok && mode_ok && their_band_ok && their_mode_ok && sat_ok;
        if (!result) {
            Log::warn() << "Invalid QSO. band: " << band_ << " mode: " << mode_
                        << " their_band: " << their_band_ << " their_mode: " << their_mode_
                        << " sat: " << sat_;
        }
        return result;
    }

    std::string
    Qso::strip_trailing_pipes(std::string match_string)
    {
        const size_t end = match_string.find_last_not_of('|');
        if (end == std::string::npos)
            match_string.clear();
        else if (end + 1 < match_string.size())
            match_string.erase(end + 1);
        return match_string;
    }

    std::vector<Qso::MatchString>
    Qso::match_strings(unsigned int num_buckets, unsigned int minutes_per_bucket)
    {
        if (!is_normalized_)
            normalize();
        const std::vector<int64_t> buckets =
            Timestamp::get_timestamp_buckets(timestamp_, num_buckets, minutes_per_bucket);

        // Both sides of the QSO must sort the callsigns identically for their
        // match strings to collide (proposal.md "Normalization").  Each
        // station's transmit band and mode go in the slot of its own callsign
        // (DQ15): band1/mode1 are call1's, band2/mode2 are call2's.  An empty
        // their_band/their_mode means the other station used the same value,
        // so both slots would hold that same value; the format instead puts it
        // once in the first slot and leaves the second empty.
        std::string call1 = my_call_;
        std::string call2 = their_call_;
        bool my_call_is_first = true;
        if (call1 > call2) {
            std::swap(call1, call2);
            my_call_is_first = false;
        }
        std::string band1;
        std::string band2;
        std::string mode1;
        std::string mode2;
        if (their_band_.empty()) {
            band1 = band_;
        } else if (my_call_is_first) {
            band1 = band_;
            band2 = their_band_;
        } else {
            band1 = their_band_;
            band2 = band_;
        }
        if (their_mode_.empty()) {
            mode1 = mode_;
        } else if (my_call_is_first) {
            mode1 = mode_;
            mode2 = their_mode_;
        } else {
            mode1 = their_mode_;
            mode2 = mode_;
        }

        std::vector<MatchString> result;
        result.reserve(buckets.size());
        for (int64_t b : buckets) {
            // call1|call2|band1|band2|mode1|mode2|sat|bucket_timestamp
            std::string match_string = call1 + "|" + call2 + "|" + band1 + "|" + band2 +
                "|" + mode1 + "|" + mode2 + "|" + sat_ + "|" + std::to_string(b);
            match_string = strip_trailing_pipes(std::move(match_string));
            result.push_back({std::move(match_string), b});
            Log::debug() << "matchString: " << result.back().match_string;
        }
        return result;
    }

    std::vector<nlohmann::json>
    Qso::create_submissions(const crypto::KeyPair& keypair,
                            unsigned int num_buckets,
                            unsigned int minutes_per_bucket,
                            const std::vector<HashProfile>& profiles)
    {
        // A verify-only keypair cannot sign; fail up front rather than deep in
        // the signer with a less specific error.
        if (!keypair.has_private())
            throw std::invalid_argument(
                "Qso::create_submissions: keypair has no private key");
        if (!is_normalized_)
            normalize();
        if (my_call_.empty() || their_call_.empty())
            throw std::invalid_argument(
                "Qso::create_submissions: callsigns must not be empty");
        if (my_call_ == their_call_)
            throw std::invalid_argument(
                "Qso::create_submissions: my_call must not be the same as their_call");
        if (band_.empty())
            throw std::invalid_argument("Qso::create_submissions: band must not be empty");
        if (mode_.empty())
            throw std::invalid_argument("Qso::create_submissions: mode must not be empty");
        if (!awards_.is_object())
            throw std::invalid_argument(
                "Qso::create_submissions: awards must be a JSON object");
        // An empty profile set is a misconfiguration (a network with no
        // hashProfiles), not "use the defaults": a profile is required for
        // every bucket, so fail with a clear message instead of letting
        // get_for_timestamp() throw an opaque out_of_range below.
        if (profiles.empty())
            throw std::invalid_argument("Qso::create_submissions: no hash profiles configured");

        // TODO: make this message more specific. maybe throw from within validate()
        if (!validate())
            throw std::invalid_argument("Qso::create_submissions: qso data failed validation");

        // The payload each submission encrypts: the two callsigns, the UTC date
        // (never the time -- proposal.md "Blind matching"), the band and mode,
        // the satellite name, and the awards.  The field order matches the POC
        // with sat added for DQ15; nlohmann's default std::map object type
        // sorts keys on dump() regardless, so the serialized bytes are
        // byte-identical to the POC's payload.dump() plus the sat field.
        // their_band/their_mode are not payload fields: the two payloads supply
        // both sides at match time, and M6 cross-checks them.
        nlohmann::json payload;
        payload["my_call"] = my_call_;
        payload["their_call"] = their_call_;
        payload["utc_date"] = Timestamp::get_date_for_timestamp(timestamp_);
        payload["band"] = band_;
        payload["mode"] = mode_;
        payload["sat"] = sat_;
        payload["awards"] = awards_;
        const std::vector<uint8_t> payload_bytes = Bytes::from_string(payload.dump());

        // Sign the exact payload bytes the network will see after decryption.
        const std::vector<uint8_t> signature = keypair.sign(payload_bytes);

        // The QSO submission's version number stamped into each qsoSubmission_v1
        // payload: 0 for the first submission.  A resubmission with different
        // award data carries 1, and so on.
        constexpr int kQsoRevision = 0;

        const std::string signature_b64 = Base64::encode_urlsafe(signature);
        // The callsign signing key is published separately in a
        // callsignSigningKey_v1 message; a submission names it only by the
        // wire fingerprint of its public key.
        const std::string public_key_fingerprint = keypair.fingerprint_wire();

        std::vector<nlohmann::json> submissions;
        const std::vector<MatchString> matches = match_strings(num_buckets, minutes_per_bucket);
        submissions.reserve(matches.size());
        for (const MatchString& ms : matches) {
            // The profile comes from the bucket's own timestamp, so a window
            // that straddles a year boundary hashes each side under that year's
            // salt (the constant that must match between the two stations).
            const HashProfile profile = HashProfile::get_for_timestamp(ms.timestamp, profiles);
            // The 512-bit long_hash returned by crypto::Hash::hash() is split into two parts.  The first part is
            // the match_hash, which will be published.  The second part is the key, which is secret until a match
            // is discovered and the two keyparts can be combined to recover the key.
            const std::vector<uint8_t> long_hash = crypto::Hash::hash(ms.match_string, profile);
            const std::vector<uint8_t> match_hash(long_hash.begin(), long_hash.begin() + 32); // first 256 bits
            const std::vector<uint8_t> key(long_hash.begin() + 32, long_hash.end());          // 2nd half, 256 bits

            const std::string match_hash_b64 = Base64::encode_urlsafe(match_hash);
            Log::debug() << "match hash: " << match_hash_b64;

            const std::string encrypted_payload =
                crypto::AesGcm::encrypt_b64(key, payload_bytes);

            // Split the key: keyfrag1 is the deterministic HMAC of the key
            // under the match string, keyfrag2 its XOR complement, so
            // keyfrag1 XOR keyfrag2 recovers the key on match.  Each side
            // publishes the fragment its callsign position selects.
            const std::vector<uint8_t> keyfrag1 = crypto::Sha256::hmac(
                key, Bytes::from_string("dqvn_keyfrag_v1|" + ms.match_string));
            const std::vector<uint8_t> keyfrag2 = Bytes::xor_bytes(key, keyfrag1);
            const std::vector<uint8_t>& keypart =
                (my_call_ < their_call_) ? keyfrag1 : keyfrag2;

            // A flat qsoSubmission_v1 payload: the per-bucket fields alongside the QSO's
            // signature and callsign key fingerprint (identical in every
            // submission).
            nlohmann::json submission;
            submission["matchHash"] = match_hash_b64;
            submission["revision"] = kQsoRevision;
            submission["payload"] = encrypted_payload;
            submission["keypart"] = Base64::encode_urlsafe(keypart);
            submission["signature"] = signature_b64;
            submission["publicKeyFingerprint"] = public_key_fingerprint;
            submissions.push_back(std::move(submission));
        }

        Log::info() << "QSO: " << my_call_ << " -> " << their_call_ << " -- " << band_
            << " " << mode_ << " " << Timestamp::get_date_for_timestamp(timestamp_)
            << " (their_band: " << their_band_ << " their_mode: " << their_mode_
            << " sat: " << sat_ << ")";

        return submissions;
    }
} // namespace dqvn
