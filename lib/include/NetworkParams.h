// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_NETWORK_PARAMS_H
#define DQVN_NETWORK_PARAMS_H

#include <cstdint>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace dqvn
{
    // A year in which a peer nodeHello_v1's hashProfiles and the local
    // network's cover different ground: exactly one side has a profile for the
    // year, and the year is later than the current UTC year, so no QSO can
    // carry a date in it yet.  These do not change the hash of any QSO either
    // side can already handle, so they are reported for the caller to log (at
    // "warn", as protocol.md "Node Hello" requires) rather than treated as an
    // incompatibility.  One warning covers a run of consecutive years sharing
    // the same profile.
    struct NetworkParamsWarning
    {
        int64_t year = 0;          // first year of the run
        uint64_t count = 1;        // how many consecutive years it covers
        bool local_missing = false;    // the local network has no profile
        bool peer_missing = false;     // the peer has no profile
        nlohmann::json profile;        // the profile that is present

        // A complete log line: the year (or the year and the run's length),
        // which side is missing a profile, and the profile that is present in
        // compact JSON.
        std::string format() const;
    };

    // The outcome of comparing a peer's networkParams against the local
    // network's.  `compatible` is false when the difference would make the two
    // sides compute different match hashes for a QSO the local network can
    // already validate, which is ERR_NETWORK_MISMATCH (200) on the wire;
    // `detail` then names the first difference found.
    struct NetworkParamsComparison
    {
        bool compatible = true;
        std::string detail;
        std::vector<NetworkParamsWarning> warnings;
    };

    // Compare a peer nodeHello_v1's `networkParams` object with the local
    // network's, and report whether the peer would compute the same match hash
    // for every QSO this node can validate.  protocol.md ("Node Hello") is the
    // reference; in outline:
    //
    // - The network name and bucket geometry (bucketSize_min, numBuckets) must
    //   match exactly.
    // - Each side's hashProfiles must cover its years contiguously: every year
    //   from a profile's first_year through its last_year has exactly one
    //   profile (no hole, no overlap), because a QSO's UTC year selects the
    //   profile that hashes it.
    // - For every year from 0 through `current_year`, both sides must have a
    //   profile and the two must agree on `algorithm` and on the profile's
    //   `params` object in full (every element, whatever its name, so an
    //   algorithm with different parameters is compared correctly).
    // - Years after `current_year` are the ratchet's not-yet-reached future: a
    //   year only one side covers is reported in `warnings`, not as a
    //   mismatch, since no QSO can arrive from it yet.  A year both sides
    //   cover must still agree.
    //
    // `current_year` is the UTC year a QSO submitted now would fall in.  It is
    // a parameter so the comparison is testable without a clock.
    NetworkParamsComparison
    compare_network_params(const nlohmann::json& local,
                           const nlohmann::json& peer,
                           int current_year);

    // The current UTC year.  Throws std::runtime_error if the platform layer
    // cannot convert the current time to a UTC calendar time, which cannot
    // happen for a valid system clock.
    int utc_year_now();
}

#endif
