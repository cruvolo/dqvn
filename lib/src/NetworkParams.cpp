// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "NetworkParams.h"

#include "Platform.h"
#include "Util.h"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace dqvn
{

namespace {

// A profile entry borrowed from the caller's networkParams object, which
// outlives the comparison.
using Profile = const nlohmann::json*;

// How many per-year coverage warnings a single comparison keeps before the rest
// of a run is summarized in one warning.  The years come from the peer, so a
// hello claiming a ratchet table reaching far into the future must not make the
// receiver write a line per year.
constexpr std::size_t kMaxYearWarnings = 32;

std::string
string_field(const nlohmann::json& object, const char* key)
{
    const auto it = object.find(key);
    if (it == object.end() || !it->is_string())
        return std::string();
    return it->get<std::string>();
}

// An integer field as int64, saturating rather than throwing.  The payload
// validator only requires that first_year and last_year be JSON integers, so the
// value may be a uint64 that does not fit in int64; a comparison must never turn
// a peer's odd number into an exception.
int64_t
int64_field(const nlohmann::json& object, const char* key)
{
    const auto it = object.find(key);
    if (it == object.end() || !it->is_number_integer())
        return 0;
    if (it->is_number_unsigned()) {
        const uint64_t value = it->get<uint64_t>();
        if (value > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
            return std::numeric_limits<int64_t>::max();
        return static_cast<int64_t>(value);
    }
    return it->get<int64_t>();
}

nlohmann::json
params_of(Profile profile)
{
    const auto it = profile->find("params");
    if (it == profile->end() || !it->is_object())
        return nlohmann::json::object();
    return *it;
}

int64_t
first_year_of(Profile profile)
{
    return int64_field(*profile, "first_year");
}

int64_t
last_year_of(Profile profile)
{
    return int64_field(*profile, "last_year");
}

// The year after `year`, saturating at INT64_MAX so a profile advertising
// last_year INT64_MAX cannot overflow the exclusive end of its range.
int64_t
year_after(int64_t year)
{
    return year == std::numeric_limits<int64_t>::max() ? year : year + 1;
}

bool
profile_starts_earlier(Profile a, Profile b)
{
    return first_year_of(a) < first_year_of(b);
}

std::vector<Profile>
profiles_of(const nlohmann::json& network_params)
{
    std::vector<Profile> profiles;
    const auto it = network_params.find("hashProfiles");
    if (it == network_params.end() || !it->is_array())
        return profiles;
    for (const nlohmann::json& profile : *it)
        profiles.push_back(&profile);
    return profiles;
}

// The profile covering `year`, or nullptr when none does.
Profile
profile_for_year(const std::vector<Profile>& profiles, int64_t year)
{
    for (Profile profile : profiles) {
        if (year >= first_year_of(profile) && year <= last_year_of(profile))
            return profile;
    }
    return nullptr;
}

// The first hole, overlap, or inverted year range in `profiles`, or "" when the
// set is contiguous.  protocol.md ("Node Hello") requires the ratchet to be
// contiguous: a QSO's UTC year selects exactly one profile, so every year
// between a profile set's first and last years must be covered once, with
// nothing missing and nothing doubled.  `side` names whose list this is, for the
// detail.
std::string
coverage_error(const std::vector<Profile>& profiles, const std::string& side)
{
    std::vector<Profile> sorted(profiles);
    std::sort(sorted.begin(), sorted.end(), profile_starts_earlier);
    for (std::size_t i = 0; i < sorted.size(); ++i) {
        const int64_t first = first_year_of(sorted[i]);
        const int64_t last = last_year_of(sorted[i]);
        if (last < first) {
            return "hashProfile year range is inverted: " + side + " profile covers "
                   + std::to_string(first) + " through " + std::to_string(last);
        }
        if (i == 0)
            continue;
        const int64_t previous_last = last_year_of(sorted[i - 1]);
        if (first <= previous_last) {
            return "hashProfile coverage overlap: " + side + " profiles both cover year "
                   + std::to_string(previous_last);
        }
        if (first != previous_last + 1) {
            return "hashProfile coverage gap: " + side + " has no profile for year "
                   + std::to_string(previous_last + 1);
        }
    }
    return "";
}

void
set_incompatible(NetworkParamsComparison& result, std::string detail)
{
    result.compatible = false;
    result.detail = std::move(detail);
}

// Collects the future-year coverage warnings for one comparison: the years with
// a profile on only one side, which are reported (protocol.md "Node Hello") but
// do not make the hello incompatible.  The first kMaxYearWarnings years are kept
// individually and any remainder is summarized in one warning, so a peer's
// arbitrarily long claimed ratchet cannot cost a log line per year.
class WarningRun
{
public:
    void add(NetworkParamsComparison& result,
             int64_t year,
             uint64_t count,
             bool local_missing,
             Profile present)
    {
        const std::size_t room =
            result.warnings.size() < kMaxYearWarnings
                ? kMaxYearWarnings - result.warnings.size()
                : 0;
        const uint64_t listed = std::min<uint64_t>(count, room);
        for (uint64_t i = 0; i < listed; ++i) {
            NetworkParamsWarning warning;
            warning.year = year + static_cast<int64_t>(i);
            warning.count = 1;
            warning.local_missing = local_missing;
            warning.peer_missing = !local_missing;
            warning.profile = *present;
            result.warnings.push_back(std::move(warning));
        }
        if (count > listed) {
            if (suppressed_count_ == 0) {
                suppressed_first_ = year + static_cast<int64_t>(listed);
                suppressed_local_missing_ = local_missing;
            }
            suppressed_count_ += count - listed;
            suppressed_profile_ = *present;
        }
    }

    void finish(NetworkParamsComparison& result)
    {
        if (suppressed_count_ == 0)
            return;
        NetworkParamsWarning warning;
        warning.year = suppressed_first_;
        warning.count = suppressed_count_;
        warning.local_missing = suppressed_local_missing_;
        warning.peer_missing = !suppressed_local_missing_;
        warning.profile = std::move(suppressed_profile_);
        result.warnings.push_back(std::move(warning));
    }

private:
    uint64_t suppressed_count_ = 0;
    int64_t suppressed_first_ = 0;
    bool suppressed_local_missing_ = false;
    nlohmann::json suppressed_profile_;
};

} // namespace

std::string
NetworkParamsWarning::format() const
{
    std::string line;
    if (count == 1) {
        line = "hashProfile year " + std::to_string(year) + ": ";
    } else {
        line = "hashProfile " + std::to_string(count) + " years from "
               + std::to_string(year) + ": ";
    }
    line += local_missing
                ? "the local network has no profile; the peer's profile is "
                : "the peer has no profile; the local network's profile is ";
    line += profile.dump();
    return line;
}

NetworkParamsComparison
compare_network_params(const nlohmann::json& local,
                       const nlohmann::json& peer,
                       int current_year)
{
    NetworkParamsComparison result;

    if (!local.is_object()) {
        set_incompatible(result, "local networkParams is not a JSON object");
        return result;
    }
    if (!peer.is_object()) {
        set_incompatible(result, "peer networkParams is not a JSON object");
        return result;
    }

    // 1. The network name and the bucket geometry must match exactly: they
    //    decide which bucket a QSO's timestamp falls in, so a difference is a
    //    hash difference.
    const std::string local_name = string_field(local, "name");
    const std::string peer_name = string_field(peer, "name");
    if (local_name != peer_name) {
        set_incompatible(result, "network name mismatch: local=\"" + local_name
                                     + "\", peer=\"" + peer_name + "\"");
        return result;
    }

    const int64_t local_bucket = int64_field(local, "bucketSize_min");
    const int64_t peer_bucket = int64_field(peer, "bucketSize_min");
    if (local_bucket != peer_bucket) {
        set_incompatible(result, "bucketSize_min mismatch: local="
                                     + std::to_string(local_bucket)
                                     + ", peer=" + std::to_string(peer_bucket));
        return result;
    }

    const int64_t local_num = int64_field(local, "numBuckets");
    const int64_t peer_num = int64_field(peer, "numBuckets");
    if (local_num != peer_num) {
        set_incompatible(result, "numBuckets mismatch: local="
                                     + std::to_string(local_num)
                                     + ", peer=" + std::to_string(peer_num));
        return result;
    }

    // 2. The hash ratchet.  The payload validator has already refused an empty
    //    set (a network with no profiles cannot hash anything); a local set that
    //    is empty anyway is this node's configuration problem and is reported
    //    rather than dereferenced.
    const std::vector<Profile> local_profiles = profiles_of(local);
    const std::vector<Profile> peer_profiles = profiles_of(peer);
    if (local_profiles.empty()) {
        set_incompatible(result, "local networkParams has no hashProfiles to compare against");
        return result;
    }
    if (peer_profiles.empty()) {
        set_incompatible(result, "peer networkParams hashProfiles is empty");
        return result;
    }

    // Each side's own coverage must be contiguous before the two are compared,
    // so a hole cannot be mistaken for the end of a list.
    std::string coverage = coverage_error(local_profiles, "local");
    if (!coverage.empty()) {
        set_incompatible(result, std::move(coverage));
        return result;
    }
    coverage = coverage_error(peer_profiles, "peer");
    if (!coverage.empty()) {
        set_incompatible(result, std::move(coverage));
        return result;
    }

    // 3. Walk the year line in ranges rather than years.  A range between two
    //    consecutive profile boundaries has the same covering profile on each
    //    side throughout, so the work is proportional to the number of profiles:
    //    the year values come from the peer, and a claimed last_year of 10^18
    //    must not become a loop of that length.
    std::vector<int64_t> boundaries;
    for (Profile profile : local_profiles) {
        boundaries.push_back(first_year_of(profile));
        boundaries.push_back(year_after(last_year_of(profile)));
    }
    for (Profile profile : peer_profiles) {
        boundaries.push_back(first_year_of(profile));
        boundaries.push_back(year_after(last_year_of(profile)));
    }
    std::sort(boundaries.begin(), boundaries.end());
    boundaries.erase(std::unique(boundaries.begin(), boundaries.end()),
                     boundaries.end());

    WarningRun warnings;

    for (std::size_t i = 0; i + 1 < boundaries.size(); ++i) {
        const int64_t range_first = boundaries[i];
        const int64_t range_end = boundaries[i + 1];
        Profile local_profile = profile_for_year(local_profiles, range_first);
        Profile peer_profile = profile_for_year(peer_profiles, range_first);

        if (local_profile != nullptr && peer_profile != nullptr) {
            // Both sides cover these years: their algorithms and their full
            // params objects must agree.  Comparing params as whole objects
            // avoids naming any algorithm's fields, so an algorithm with
            // different parameter names is compared correctly.
            const std::string local_algo = string_field(*local_profile, "algorithm");
            const std::string peer_algo = string_field(*peer_profile, "algorithm");
            if (local_algo != peer_algo) {
                set_incompatible(result, "hashProfile algorithm mismatch for year "
                                             + std::to_string(range_first)
                                             + ": local=\"" + local_algo
                                             + "\", peer=\"" + peer_algo + "\"");
                return result;
            }
            if (params_of(local_profile) != params_of(peer_profile)) {
                set_incompatible(result, "hashProfile params mismatch for year "
                                             + std::to_string(range_first)
                                             + ": local and peer params differ");
                return result;
            }
            continue;
        }

        if (local_profile == nullptr && peer_profile == nullptr) {
            // Neither side covers these years, yet one side covers a later year,
            // so the ratchet has a hole in it.
            set_incompatible(result, "hashProfile coverage gap: no profile covers year "
                                         + std::to_string(range_first));
            return result;
        }

        // Exactly one side covers these years.  Through the current UTC year
        // that is a mismatch: a QSO from such a year could be submitted now and
        // the side without a profile could not hash it.  After the current year
        // it is reported as a warning instead, because the ratchet has not been
        // reached yet.
        Profile present = local_profile != nullptr ? local_profile : peer_profile;
        const bool local_missing = (local_profile == nullptr);
        if (range_first <= current_year) {
            set_incompatible(result, "hashProfile missing for year "
                                         + std::to_string(range_first)
                                         + (local_missing
                                                ? ": the local network has no profile covering it"
                                                : ": the peer has no profile covering it"));
            return result;
        }

        const uint64_t span = static_cast<uint64_t>(range_end)
                              - static_cast<uint64_t>(range_first);
        warnings.add(result, range_first, span, local_missing, present);
    }

    warnings.finish(result);
    return result;
}

int
utc_year_now()
{
    struct tm utc = {};
    if (!Platform::instance().gmtime(now(), utc))
        throw std::runtime_error(
            "utc_year_now: cannot convert the current time to a UTC calendar time");
    return utc.tm_year + 1900;
}

} // namespace dqvn
