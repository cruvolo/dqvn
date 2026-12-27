// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Subscription.h"

#include <algorithm>
#include <set>
#include <vector>

#include "Qso.h"

namespace dqvn
{

static_assert(kMaxSubscriptionPatternLength == kMaxCallsignLength,
              "subscription pattern limit must cover a maximum-length callsign");

namespace
{

std::vector<std::string>
split_segments(const std::string& text)
{
    std::vector<std::string> segments;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t slash = text.find('/', start);
        const std::size_t end = slash == std::string::npos ? text.size() : slash;
        segments.push_back(text.substr(start, end - start));
        if (slash == std::string::npos)
            break;
        start = slash + 1;
    }
    return segments;
}

bool
segment_matches(const std::string& pattern, const std::string& text)
{
    std::size_t pi = 0;
    std::size_t ti = 0;
    std::size_t star = std::string::npos;
    std::size_t star_text = 0;
    while (ti < text.size()) {
        if (pi < pattern.size() && pattern[pi] == text[ti]) {
            ++pi;
            ++ti;
        } else if (pi < pattern.size() && pattern[pi] == '*') {
            star = pi++;
            star_text = ti;
        } else if (star != std::string::npos) {
            pi = star + 1;
            ti = ++star_text;
        } else {
            return false;
        }
    }
    while (pi < pattern.size() && pattern[pi] == '*')
        ++pi;
    return pi == pattern.size();
}

} // namespace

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

bool
callsign_matches_pattern(const std::string& pattern,
                         const std::string& callsign)
{
    if (pattern.empty() || callsign.empty())
        return false;
    const std::vector<std::string> pattern_segments = split_segments(pattern);
    const std::vector<std::string> call_segments = split_segments(callsign);
    if (pattern_segments.size() != call_segments.size())
        return false;
    for (std::size_t i = 0; i < pattern_segments.size(); ++i) {
        if (!segment_matches(pattern_segments[i], call_segments[i]))
            return false;
    }
    return true;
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
