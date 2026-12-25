// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Subscription.h"

#include <algorithm>
#include <set>

#include "Qso.h"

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

bool
is_valid_callsign(const std::string& callsign)
{
    return is_valid_canonical_callsign(callsign);
}

std::string
callsign_pattern_error(const std::string& pattern)
{
    if (pattern.empty())
        return "callsign pattern is empty";
    if (pattern.size() > kMaxSubscriptionPatternLength)
        return "callsign pattern is longer than "
            + std::to_string(kMaxSubscriptionPatternLength) + " characters";

    bool has_wildcard = false;
    std::size_t segment_length = 0;
    for (char c : pattern) {
        if (c == '/') {
            if (segment_length == 0)
                return "callsign pattern has an empty segment";
            segment_length = 0;
            continue;
        }
        if (c == '*') {
            has_wildcard = true;
        } else if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
            return "callsign pattern contains a character other than A-Z, 0-9, '*' or '/'";
        }
        ++segment_length;
    }
    if (segment_length == 0)
        return "callsign pattern has an empty segment";
    if (!has_wildcard && !is_valid_callsign(pattern))
        return "callsign pattern is not a valid callsign";
    return "";
}

bool
is_valid_callsign_pattern(const std::string& pattern)
{
    return callsign_pattern_error(pattern).empty();
}

std::string
validate_callsign_patterns(const std::vector<std::string>& patterns)
{
    if (patterns.size() > kMaxSubscriptionPatterns)
        return "too many callsign patterns (" + std::to_string(patterns.size())
            + " given, maximum " + std::to_string(kMaxSubscriptionPatterns) + ")";
    for (std::size_t i = 0; i < patterns.size(); ++i) {
        const std::string error = callsign_pattern_error(patterns[i]);
        if (!error.empty())
            return "callsigns[" + std::to_string(i) + "]: " + error;
    }
    return "";
}

} // namespace dqvn
