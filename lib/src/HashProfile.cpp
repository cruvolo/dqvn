// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#include "HashProfile.h"

#include "Platform.h"
#include "Log.h"

#include <cctype>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <stdexcept>

using dqvn::Log;

namespace dqvn
{

// Name of the profile config file, in $HOME/.config/dqvn/.
static const char kConfigFilename[] = "hashprofiles.json";

namespace {

// Extracts the UTC calendar year from an ISO 8601 date string.  Accepts
// "YYYY", "YYYY-MM-DD", and datetime forms such as "YYYY-MM-DDTHH:MM:SSZ".
// Only the leading year matters for profile selection, so the rest of the
// string is not inspected beyond requiring it to begin as a date.
int
year_from_iso(const std::string& iso_date)
{
    if (iso_date.size() < 4)
        throw std::invalid_argument("HashProfile: ISO date too short: \"" + iso_date + "\"");
    for (size_t i = 0; i < 4; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(iso_date[i])))
            throw std::invalid_argument("HashProfile: ISO date must start with a 4-digit year: \"" + iso_date + "\"");
    }
    if (iso_date.size() > 4 && iso_date[4] != '-')
        throw std::invalid_argument("HashProfile: malformed ISO date: \"" + iso_date + "\"");
    return std::stoi(iso_date.substr(0, 4));
}

// Selects the profile whose year range covers the given UTC year, or throws
// std::out_of_range if none does.
const HashProfile&
get_for_year(int year, const std::vector<HashProfile>& profiles)
{
    for (const HashProfile& p : profiles) {
        if (year >= p.first_year && year <= p.last_year) {
            Log::debug() << "Selected hash profile for " << year << " with salt: " << p.salt;
            return p;
        }
    }
    throw std::out_of_range("HashProfile: no profile covers the year " + std::to_string(year));
}

// Throws std::invalid_argument if any two profiles cover overlapping years,
// i.e. if a single year could match more than one profile.
void
check_no_overlap(const std::vector<HashProfile>& profiles)
{
    for (size_t i = 0; i < profiles.size(); ++i) {
        for (size_t j = i + 1; j < profiles.size(); ++j) {
            const HashProfile& a = profiles[i];
            const HashProfile& b = profiles[j];
            if (a.first_year <= b.last_year && b.first_year <= a.last_year) {
                throw std::invalid_argument(
                    "HashProfile: overlapping year ranges: \"" + a.salt + "\" (" +
                    std::to_string(a.first_year) + "-" + std::to_string(a.last_year) + ") and \"" +
                    b.salt + "\" (" + std::to_string(b.first_year) + "-" +
                    std::to_string(b.last_year) + ")");
            }
        }
    }
}

} // namespace

nlohmann::json
HashProfile::to_json() const
{
    nlohmann::json j;
    j["algorithm"] = algorithm;
    j["version"] = version;
    j["salt"] = salt;
    j["iterations"] = iterations;
    j["memory_mib"] = memory_mib;
    j["parallelism"] = parallelism;
    j["first_year"] = first_year;
    j["last_year"] = last_year;
    return j;
}

// j.at() raises nlohmann::json::out_of_range (derived from std::exception,
// not std::out_of_range) for a missing key; callers wrap that with file
// context.
HashProfile
HashProfile::from_json(const nlohmann::json& j)
{
    HashProfile p;
    p.algorithm = j.at("algorithm").get<std::string>();
    p.version = j.at("version").get<std::string>();
    p.salt = j.at("salt").get<std::string>();
    p.iterations = j.at("iterations").get<int>();
    p.memory_mib = j.at("memory_mib").get<int>();
    p.parallelism = j.at("parallelism").get<int>();
    p.first_year = j.at("first_year").get<int>();
    p.last_year = j.at("last_year").get<int>();

    if (p.algorithm.empty() || p.salt.empty())
        throw std::invalid_argument("HashProfile::from_json: algorithm and salt must be non-empty");
    if (p.iterations <= 0 || p.memory_mib <= 0 || p.parallelism <= 0)
        throw std::invalid_argument("HashProfile::from_json: iterations, memory_mib, and parallelism must be positive");
    if (p.first_year > p.last_year)
        throw std::invalid_argument("HashProfile::from_json: first_year must not exceed last_year");
    return p;
}

// The proposed difficulty ratchet (proposal.md "Hash difficulty ratcheting").
// The first profile covers every year up to and including 2026 (open lower
// bound); each following profile applies to exactly one year.  Years after
// 2031 are not covered until the table is extended.
std::vector<HashProfile>
HashProfile::defaults()
{
    auto make = [](const char* salt, int first_year, int last_year, int iterations,
                   int memory_mib, int parallelism) {
        HashProfile p;
        p.algorithm = "argon2id";           // constant
        p.version = "1.3";                  // constant
        p.salt = salt;
        p.first_year = first_year;
        p.last_year = last_year;
        p.iterations = iterations;
        p.memory_mib = memory_mib;
        p.parallelism = parallelism;        // parameter: expected to change after 2031
        return p;
    };
    std::vector<HashProfile> profiles;
    //                      salt                             s_yr  e_yr  i   mem  par
    profiles.push_back(make("SALT_LTE_2026_OsF28YVFuHHpraRI",   0, 2026, 2,  512,   4));
    profiles.push_back(make("SALT_EQ_2027_oc1TA4DMVWazMjFV", 2027, 2027, 3,  512,   4));
    profiles.push_back(make("SALT_EQ_2028_L4sLluSniFYSSCi3", 2028, 2028, 2,  768,   4));
    profiles.push_back(make("SALT_EQ_2029_P4AsLNAuKbyhAaRo", 2029, 2029, 3,  768,   4));
    profiles.push_back(make("SALT_EQ_2030_FxEqCGpc3s8BKx2B", 2030, 2030, 2, 1024,   4));
    profiles.push_back(make("SALT_EQ_2031_tHxq19Alg4dAS5aC", 2031, 2031, 3, 1024,   4));
    check_no_overlap(profiles);             // defensive: the defaults never overlap
    return profiles;
}

std::string
HashProfile::config_path()
{
    return (std::filesystem::path(Platform::instance().config_directory()) /
            kConfigFilename).string();
}

void
HashProfile::save_defaults(const std::string& path)
{
    save(defaults(), path);
}

void
HashProfile::save(const std::vector<HashProfile>& profiles, const std::string& path)
{
    // Refuse to write a set that could never be loaded.
    check_no_overlap(profiles);

    Log::debug() << "Saving HashProfile to " << path;

    const std::filesystem::path fs_path(path);
    // A bare filename has no parent directory to create, and
    // create_directories("") would fail with an error; only create the parent
    // when one actually exists.
    const std::filesystem::path parent = fs_path.parent_path();
    if (!parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parent, ec);
        if (ec)
            throw std::runtime_error("HashProfile::save: cannot create config directory: " + ec.message());
    }

    nlohmann::json j;
    j["hash_profiles"] = nlohmann::json::array();
    for (const HashProfile& p : profiles) {
        j["hash_profiles"].push_back(p.to_json());
    }

    std::ofstream out(path);
    if (!out)
        throw std::runtime_error("HashProfile::save: cannot open " + path + " for writing");
    out << j.dump(2) << '\n';
    if (!out)
        throw std::runtime_error("HashProfile::save: failed to write " + path);
}

std::vector<HashProfile>
HashProfile::load(const std::string& path)
{
    const std::filesystem::path fs_path(path);
    std::error_code ec;
    if (!std::filesystem::exists(fs_path, ec)) {
        if (ec)
            throw std::runtime_error("HashProfile::load: cannot check " + path + ": " + ec.message());
        // No config file yet: fall back to the planned difficulty ratchet.
        return defaults();
    }

    Log::debug() << "Loading HashProfile from " << path;

    std::ifstream in(path);
    if (!in)
        throw std::runtime_error("HashProfile::load: cannot open " + path);

    nlohmann::json j;
    try {
        in >> j;
    } catch (const std::exception& e) {
        throw std::runtime_error("HashProfile::load: cannot parse " + path + ": " + e.what());
    }

    nlohmann::json arr;
    try {
        arr = j.at("hash_profiles");
    } catch (const std::exception& e) {
        throw std::runtime_error("HashProfile::load: \"hash_profiles\" missing from " + path + ": " + e.what());
    }
    if (!arr.is_array())
        throw std::runtime_error("HashProfile::load: \"hash_profiles\" is not an array in " + path);

    std::vector<HashProfile> profiles;
    profiles.reserve(arr.size());
    size_t index = 0;
    for (const nlohmann::json& item : arr) {
        try {
            profiles.push_back(HashProfile::from_json(item));
        } catch (const std::exception& e) {
            throw std::runtime_error("HashProfile::load: bad entry " + std::to_string(index) +
                                     " in " + path + ": " + e.what());
        }
        ++index;
    }
    try {
        check_no_overlap(profiles);
    } catch (const std::exception& e) {
        throw std::runtime_error("HashProfile::load: invalid profile set in " + path + ": " + e.what());
    }
    return profiles;
}

HashProfile
HashProfile::get_for_date(const std::string& iso_date,
                          const std::vector<HashProfile>& profiles)
{
    return get_for_year(year_from_iso(iso_date), profiles);
}

HashProfile
HashProfile::get_for_timestamp(int64_t timestamp,
                               const std::vector<HashProfile>& profiles)
{
    // time_t is 64-bit (static_assert in Platform.h), so this cannot narrow.
    const time_t t = static_cast<time_t>(timestamp);
    struct tm tm_buf;
    if (::gmtime_r(&t, &tm_buf) == nullptr) {
        throw std::runtime_error("HashProfile::get_for_timestamp: cannot convert timestamp to UTC");
    }
    return get_for_year(tm_buf.tm_year + 1900, profiles);
}

} // namespace dqvn
