// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_QSO_H
#define DQVN_QSO_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "HashProfile.h"
#include "crypto/KeyPair.h"

namespace dqvn
{
    // Maximum length of a callsign in protocol and stored data.  A real
    // amateur callsign with portable prefixes and qualifiers is far shorter;
    // this bound is small enough that validating it with std::regex cannot
    // exhaust the stack (gh issue #119), and matches the subscription pattern
    // limit.
    constexpr std::size_t kMaxCallsignLength = 64;

    // Normalize a callsign the way Qso::normalize() does: keep only A-Z, 0-9,
    // '/' and '-', uppercasing ASCII letters, and drop everything else
    // (whitespace, punctuation, non-ASCII bytes).  The result is empty when
    // the input holds no callsign character at all.  Ported from the POC's
    // normalize_callsign() (dqvn-poc/dqvn_generator.cpp), which is the form the
    // match string and the payload carry, so it is the callsign the network
    // sees.
    //
    // This is exposed rather than kept inside Qso because a caller that keys
    // something by callsign has to agree with Qso about what the callsign is:
    // the client's callsign key store names its key files by this form
    // (CallsignKeyStore), so every spelling of one callsign -- "w1aw/3",
    // "W1AW/3", " W1AW/3 " -- finds the one key held for it, which is what
    // keeps one callsign to one signing key.
    std::string normalize_callsign(const std::string& callsign);

    // True when `callsign` is already normalized and matches the callsign
    // grammar: zero or more portable prefixes, an optional leading digit, one
    // or two prefix letters, one to four call-area digits, one or more suffix
    // letters, and zero or more portable/qualifier suffixes (for example
    // "K2CR/7" or "W1AW/7/M").  Lowercase letters, spaces, and characters
    // outside the normalized A-Z/0-9/'/' set are refused.  Input longer than
    // kMaxCallsignLength is refused before normalization or regex matching.
    bool is_valid_canonical_callsign(const std::string& callsign);

    // True when `band` is one of the canonical ADIF band values.
    bool is_valid_canonical_band(const std::string& band);

    // True when `mode` is one of the canonical ADIF mode values.
    bool is_valid_canonical_mode(const std::string& mode);

    // True when `sat` is empty or already in canonical satellite form: only
    // A-Z and 0-9.
    bool is_valid_canonical_satellite(const std::string& sat);

    // A QSO (ham-radio contact) as submitted to the network: the two callsigns,
    // band, mode, and UTC timestamp, plus an arbitrary JSON "awards" object
    // carrying awards data (state, county, DXCC, grid, etc.).
    //
    // The local band and mode are this station's transmit values.  A crossband
    // or cross-mode contact also carries the other station's transmit band
    // (their_band()) and mode (their_mode()), and a satellite contact carries
    // the satellite name (sat()).  All three are optional and empty by
    // default: empty means same band, same mode, or not a satellite contact.
    //
    // The timestamp is stored as int64_t unix epoch seconds (negative before
    // 1970).  It can be set directly, or from an ISO 8601 or ADIF string via
    // set_timestamp_iso()/set_timestamp_adif(), which parse through dqvn::
    // Timestamp.
    //
    // is_normalized() tracks whether the callsign/band/mode fields (including
    // the other station's band/mode and the satellite name) have been run
    // through normalize().  Every setter clears the flag; normalize() sets it
    // again.  QSOs must be normalized before their match string is hashed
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
        // The other station's transmit band and mode, empty when the QSO is
        // same-band/same-mode; and the satellite name, empty for a
        // non-satellite contact.  After normalize() all three are in canonical
        // form, and a second band or mode equal to the local one collapses to
        // empty.
        const std::string& their_band() const;
        const std::string& their_mode() const;
        const std::string& sat() const;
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
        // Set the other station's transmit band/mode and the satellite name.
        // Empty means same band/same mode/no satellite.
        void set_their_band(const std::string& their_band);
        void set_their_mode(const std::string& their_mode);
        void set_sat(const std::string& sat);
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
        //
        // The other station's band and mode are normalized the same way, then
        // collapse to empty if they equal the local band/mode.  The satellite
        // name is uppercased and reduced to A-Z/0-9, so AO-91, AO 91 and AO91
        // all become AO91 (docs/plan-milestone-5.md DQ15).
        void normalize();

        // Validate the QSO's band and mode.  If the QSO is not yet normalized,
        // it is normalized first (in place, as normalize() would).  Returns
        // whether the band is one of the ADIF band values and the mode one of
        // the valid ADIF modes (including the import-only modes), and likewise
        // for the other station's band and mode when they are not empty: a band
        // or mode that normalize() could not map onto the ADIF enumerations
        // validates false.  The satellite name validates when it is empty or
        // already canonical; any input is accepted and stripped, as the LoTW
        // accepted-name list is an M7 concern (DQ15).
        bool validate();

        // Build the QSO's match strings for hashing, one per quantized
        // timestamp bucket in ascending bucket order.  The format is the fixed
        // eight-field string from docs/plan-milestone-5.md DQ15:
        //
        //     "call1|call2|band1|band2|mode1|mode2|sat|bucket_timestamp"
        //
        // where call1 and call2 are this QSO's callsigns sorted
        // lexicographically, so both sides of the QSO produce the same string.
        // band1/mode1 are call1's transmit band and mode and band2/mode2 are
        // call2's: each station maps its own values (and the other station's
        // their_band()/their_mode()) onto the slot its callsign occupies.
        // band2 is empty for a same-band contact, mode2 for a same-mode
        // contact, and sat for a non-satellite contact.  All trailing '|'
        // characters are stripped before hashing (a no-op today, since the
        // timestamp is never empty), so a future optional field after the
        // timestamp can be absent or empty and still hash identically.  If the
        // QSO is not yet normalized it is normalized first, as validate()
        // does.
        //
        // The buckets come from Timestamp::get_timestamp_buckets() over the
        // QSO timestamp: `num_buckets` (default 3, matching the POC's three
        // hashes per QSO to tolerate clock skew) of `minutes_per_bucket`
        // (default 5).  The same validation applies: num_buckets must be odd,
        // at most 1001, and both parameters greater than zero, or
        // std::invalid_argument is thrown.
        std::vector<MatchString> match_strings(
            unsigned int num_buckets = 3,
            unsigned int minutes_per_bucket = 5);

        // Strip every trailing '|' from a match string: the canonicalization
        // match_strings() applies before hashing (DQ15, "Trailing-pipe
        // canonicalization").  It is a no-op for today's format, where the
        // last field is the never-empty bucket timestamp.
        static std::string strip_trailing_pipes(std::string match_string);

        // Build the wire-format QSO submissions for this QSO, ported from the
        // POC's create_submission() (dqvn-poc/dqvn_generator.cpp).  Returns one
        // flat JSON object per quantized timestamp bucket from
        // Timestamp::get_timestamp_buckets(); each is a complete qsoSubmission_v1 payload
        // (see QsoSubmissionPayload in Message.h and protocol.md "QSO Submission"), the
        // same shape the network transmits, with no nested variants array.
        //
        // The QSO is normalized first (as match_strings() does) if it is not
        // already.  Each submission carries:
        //
        //   matchHash -- the URL-safe base64 of the Argon2id hash of the
        //       bucket's match string, under the hash profile selected by
        //       HashProfile::get_for_timestamp() for that bucket's timestamp
        //       (not the QSO timestamp, so a bucket window straddling a year
        //       boundary uses each year's own salt);
        //   revision -- the QSO submission's version number: 0 for the first
        //       submission, 1 for the first resubmission with different award
        //       data, and so on;
        //   payload  -- the AES-256-GCM wire payload (AesGcm::encrypt_b64())
        //       encrypting the QSO's my_call, their_call, utc_date, band,
        //       mode, sat, and awards under the key SHA256(matchHash + "|" +
        //       match_string), exactly as in the POC plus the satellite
        //       name.  band and mode are the submitter's own transmit values;
        //       their_band and their_mode are not payload fields, because the
        //       two payloads supply both sides at match time;
        //   keypart  -- the URL-safe base64 of one of the two fragments the
        //       AES key is split into (keyfrag1 = HMAC-SHA256 of the key,
        //       keyfrag2 = key XOR keyfrag1), the one chosen by callsign
        //       order so the two sides of a QSO publish complementary
        //       fragments.
        //
        // The same payload bytes are signed once with `keypair`; every
        // submission carries the same "signature" (the URL-safe base64 of that
        // signature) and "publicKeyFingerprint" (KeyPair::fingerprint_wire()),
        // which names the callsign signing key that lets the other side verify
        // it.  The key itself does not travel here: it is published separately
        // in a callsignSigningKey_v1 message (see
        // CallsignSigningKeyPayload::from_keypair() in Message.h and
        // protocol.md "Callsign signing key distribution"), and a node must
        // already hold it when a submission naming its fingerprint arrives.
        //
        // The hashing context comes from the caller, not from defaults: the
        // bucket size and count (`num_buckets` submissions, one per bucket of
        // `minutes_per_bucket` minutes, validated as in match_strings()) drive
        // Timestamp::get_timestamp_buckets(), and `profiles` is the active
        // network's difficulty-ratchet profile set from which each bucket's
        // Argon2id profile is selected.  None of the three has a default value:
        // every caller must pass the active network's values, so both sides of
        // a QSO hash identically.
        //
        // Throws std::invalid_argument if `keypair` has no private key
        // (KeyPair::has_private()), if a callsign, band, or mode is empty, if
        // the two callsigns are identical (which would make both sides publish
        // the same key fragment), if awards is not a JSON object, or if
        // `profiles` is empty -- an empty profile set is a configuration
        // error, not a signal to fall back to defaults.
        // HashProfile::get_for_timestamp() propagates std::out_of_range when no
        // profile covers a bucket's year.
        std::vector<nlohmann::json> create_submissions(const crypto::KeyPair& keypair,
                                                       unsigned int num_buckets,
                                                       unsigned int minutes_per_bucket,
                                                       const std::vector<HashProfile>& profiles);

    private:
        std::string my_call_;
        std::string their_call_;
        std::string band_;
        std::string mode_;
        std::string their_band_;
        std::string their_mode_;
        std::string sat_;
        int64_t timestamp_ = 0;
        nlohmann::json awards_ = nlohmann::json::object();
        bool is_normalized_ = false;
    };
}

#endif
