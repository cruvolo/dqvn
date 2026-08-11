// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_QSO_H
#define DQVN_QSO_H

#include <cstdint>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace dqvn
{
    // A QSO (ham-radio contact) as submitted to the network: the two callsigns,
    // band, mode, and UTC timestamp, plus an arbitrary JSON "awards" object
    // carrying awards data (state, county, DXCC, grid, etc.).
    //
    // The timestamp is stored as int64_t unix epoch seconds (negative before
    // 1970).  It can be set directly, or from an ISO 8601 or ADIF string via
    // set_timestamp_iso()/set_timestamp_adif(), which parse through dqvn::
    // Timestamp.
    //
    // is_normalized() tracks whether the callsign/band/mode fields have been
    // run through normalize().  Every setter clears the flag; normalize() sets
    // it again.  QSOs must be normalized before their match string is hashed
    // (proposal.md "Normalization"), so the flag is how a caller knows a QSO is
    // ready to submit.  A freshly constructed QSO is never normalized, even if
    // its inputs already are.
    class Qso
    {
    public:
        // One candidate match string for a QSO: the match string itself and the
        // quantized timestamp bucket it was built from.
        struct MatchString
        {
            std::string match_string;
            int64_t timestamp;
        };

        Qso();
        Qso(const std::string& my_call,
            const std::string& their_call,
            const std::string& band,
            const std::string& mode,
            int64_t timestamp);
        // Convenience form that parses an ISO 8601 timestamp string instead of
        // taking epoch seconds.  Throws std::invalid_argument for a malformed
        // timestamp.
        Qso(const std::string& my_call,
            const std::string& their_call,
            const std::string& band,
            const std::string& mode,
            const std::string& iso_timestamp);

        // Accessors.  None of them affect is_normalized().
        const std::string& my_call() const;
        const std::string& their_call() const;
        const std::string& band() const;
        const std::string& mode() const;
        int64_t timestamp() const;
        // Const accessor, and a mutable accessor for building the awards object
        // up in place.  In-place mutation through the mutable accessor is NOT
        // tracked: it does not clear is_normalized().  Use set_awards() to
        // replace the whole object and have the flag cleared.
        const nlohmann::json& awards() const;
        nlohmann::json& awards();
        bool is_normalized() const;

        // Setters.  Every setter clears is_normalized().
        void set_my_call(const std::string& my_call);
        void set_their_call(const std::string& their_call);
        void set_band(const std::string& band);
        void set_mode(const std::string& mode);
        void set_timestamp(int64_t timestamp);
        // Parse the timestamp from an ISO 8601 or ADIF string; both throw
        // std::invalid_argument on a malformed string.  Each clears
        // is_normalized().
        void set_timestamp_iso(const std::string& iso_timestamp);
        void set_timestamp_adif(const std::string& adif_timestamp);
        void set_awards(const nlohmann::json& awards);

        // Normalize the callsign, band, and mode fields in place, porting the
        // POC's normalize_callsign()/to_upper() (dqvn-poc/dqvn_generator.cpp)
        // per proposal.md "Normalization": callsigns are uppercased and reduced
        // to A-Z, 0-9, '/' and '-'; band is lowercased and mapped onto the ADIF
        // band enumeration (adif.org/317/ADIF_317.htm), with the common aliases
        // 75m -> 80m and 2200m -> 2190m; and mode is uppercased and mapped onto
        // the ADIF mode enumeration (same spec), where a submode that is not
        // itself a valid mode is replaced by its primary mode (FSKHELL -> HELL,
        // LSB -> SSB) while a submode that is also a valid mode (PSK31) is
        // kept.  The timestamp and awards are left untouched.  Sets
        // is_normalized() to true; normalizing twice is a no-op on the
        // already-normalized values.
        void normalize();

        // Validate the QSO's band and mode.  If the QSO is not yet normalized,
        // it is normalized first (in place, as normalize() would).  Returns
        // whether the band is one of the ADIF band values and the mode one of
        // the valid ADIF modes (including the import-only modes): a band or
        // mode that normalize() could not map onto the ADIF enumerations
        // validates false.
        bool validate();

        // Build the QSO's match strings for hashing, one per quantized
        // timestamp bucket in ascending bucket order.  The format follows the
        // POC's generate_match_string() (dqvn-poc/dqvn_generator.cpp) and
        // proposal.md "Hash generation":
        //
        //     "call1|call2|band|mode|<bucket_timestamp>"
        //
        // where call1 and call2 are this QSO's callsigns sorted
        // lexicographically (so both sides of the QSO produce the same
        // string), and band/mode are this QSO's normalized values.  If the QSO
        // is not yet normalized it is normalized first, as validate() does.
        //
        // The buckets come from Timestamp::get_timestamp_buckets() over the
        // QSO timestamp: `num_buckets` (default 3, matching the POC's three
        // hashes per QSO to tolerate clock skew) of `minutes_per_bucket`
        // (default 5).  The same validation applies: num_buckets must be odd
        // and both parameters greater than zero, or std::invalid_argument is
        // thrown.
        std::vector<MatchString> match_strings(
            unsigned int num_buckets = 3,
            unsigned int minutes_per_bucket = 5);

    private:
        std::string my_call_;
        std::string their_call_;
        std::string band_;
        std::string mode_;
        int64_t timestamp_ = 0;
        nlohmann::json awards_ = nlohmann::json::object();
        bool is_normalized_ = false;
    };
}

#endif
