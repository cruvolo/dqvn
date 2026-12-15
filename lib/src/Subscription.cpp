// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Subscription.h"

#include <algorithm>
#include <set>

namespace dqvn
{

SubscriptionComparison
compare_subscriptions(const std::vector<std::string>& requested,
                      const std::vector<std::string>& confirmed)
{
    // Deduplicate both sides through an ordered set: the output lists are then
    // in one deterministic order whatever order the wire carried, which is what
    // a caller's log line and a test's assertion both want.
    const std::set<std::string> requested_set(requested.begin(), requested.end());
    const std::set<std::string> confirmed_set(confirmed.begin(), confirmed.end());

    SubscriptionComparison result;
    result.requested.assign(requested_set.begin(), requested_set.end());
    result.confirmed.assign(confirmed_set.begin(), confirmed_set.end());

    for (const std::string& pattern : confirmed_set) {
        if (requested_set.find(pattern) == requested_set.end())
            result.extra.push_back(pattern);
    }
    for (const std::string& pattern : requested_set) {
        if (confirmed_set.find(pattern) == confirmed_set.end())
            result.missing.push_back(pattern);
    }
    return result;
}

std::string
join_patterns(const std::vector<std::string>& patterns)
{
    if (patterns.empty())
        return "none";

    std::string joined;
    for (std::size_t i = 0; i < patterns.size(); ++i) {
        if (i > 0)
            joined += ", ";
        joined += patterns[i];
    }
    return joined;
}

} // namespace dqvn
