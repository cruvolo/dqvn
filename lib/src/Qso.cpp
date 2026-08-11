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
        // dropping non-ASCII bytes.  Used for band and mode.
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
        band_ = to_upper(band_);
        mode_ = to_upper(mode_);
        if (mode_ == "LSB" || mode_ == "USB")
            mode_ = "SSB";
        is_normalized_ = true;
    }
} // namespace dqvn
