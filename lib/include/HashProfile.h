// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_HASHPROFILE_H
#define DQVN_HASHPROFILE_H

#include <cstdint>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace dqvn
{
    // A hash profile describes one step of the difficulty ratchet from
    // proposal.md ("Hash difficulty ratcheting"): the Argon2id parameters a
    // node uses to compute QSO match hashes, the network-wide constant salt
    // for the period, and the inclusive UTC-year range the profile applies to.
    //
    // The class also manages the profile set as a whole.  The planned ratchet
    // is available from defaults(); profiles can be persisted to and loaded
    // from a JSON configuration file in the platform configuration directory
    // (dqvn::Platform::config_directory()); and get_for_date()/get_for_timestamp()
    // select the profile for a QSO's UTC
    // date, throwing std::out_of_range when no profile covers that year
    // (e.g. after 2031, until the ratchet table is extended).
    //
    // Example:
    //   HashProfile p = HashProfile::get_for_date("2027-05-14");
    class HashProfile
    {
    public:
        // Parameters for one ratchet step.
        std::string algorithm;      // hash algorithm, e.g. "argon2id"
        std::string version;        // algorithm version, e.g. "1.3"
        std::string salt;           // network-wide constant salt for this period
        int iterations = 0;         // Argon2 time cost (iterations)
        int memory_mib = 0;         // Argon2 memory cost, in MiB
        int parallelism = 0;        // Argon2 lanes / threads
        int first_year = 0;         // first UTC year (inclusive) this profile applies to
        int last_year = 0;          // last UTC year (inclusive) this profile applies to

        // JSON serialization of a single profile.  Throws
        // std::invalid_argument for a structurally invalid profile.
        nlohmann::json to_json() const;
        static HashProfile from_json(const nlohmann::json& j);

        // The default profile set: the planned difficulty ratchet.
        static std::vector<HashProfile> defaults();

        // Location of the profile configuration file, hashprofiles.json in
        // the platform configuration directory (dqvn::Platform::
        // config_directory()).  Throws std::runtime_error if the platform
        // cannot determine a configuration directory.
        static std::string config_path();

        // Persist the profile set, creating the config directory as needed.
        // Throws std::invalid_argument if any two profiles cover overlapping
        // years (a set that could never be loaded).
        static void save(const std::vector<HashProfile>& profiles,
                         const std::string& path = config_path());
        static void save_defaults(const std::string& path = config_path());
        // Load the profile set.  If the file does not exist yet, returns
        // defaults().  Throws std::runtime_error on a malformed config file
        // or one where two profiles cover overlapping years.
        static std::vector<HashProfile> load(const std::string& path = config_path());

        // The profile whose year range covers the QSO's UTC date.  iso_date
        // is an ISO 8601 date ("YYYY-MM-DD"); "YYYY" and datetime forms are
        // also accepted.  Throws std::invalid_argument for a malformed date.
        static HashProfile get_for_date(const std::string& iso_date,
                                        const std::vector<HashProfile>& profiles = load());
        // The profile whose year range covers the UTC year of `timestamp`
        // (int64_t unix epoch seconds, negative before 1970).  Throws
        // std::out_of_range when no profile covers its year.
        static HashProfile get_for_timestamp(int64_t timestamp,
                                             const std::vector<HashProfile>& profiles = load());
    };
}

#endif
