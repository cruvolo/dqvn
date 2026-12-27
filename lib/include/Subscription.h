// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_SUBSCRIPTION_H
#define DQVN_SUBSCRIPTION_H

#include <cstddef>
#include <string>
#include <vector>

namespace dqvn
{

// ---------------------------------------------------------------------------
// Subscription request and response comparison
// ---------------------------------------------------------------------------
// A subscribeResp_v1 carries no msgId of the request it answers, so the only way
// to tell a fully honored subscription from a partial one is to remember the
// patterns the request asked for and compare the two.  That correlation is the
// client's own application state rather than the connection's (gh issue #36,
// T43): the connection's job is to carry the request and the response, and the
// component above it decides what the answer means.  The comparison lives here
// so the client and its tests share one definition of the outcome.

struct SubscriptionComparison
{
    // The distinct patterns the request asked for, in the comparison's order.
    std::vector<std::string> requested;

    // The distinct patterns the response confirmed, in the comparison's order.
    std::vector<std::string> confirmed;

    // Confirmed patterns that were never requested.
    std::vector<std::string> extra;

    // Requested patterns the response did not confirm.
    std::vector<std::string> missing;
};

// Compare the callsign patterns a subscribeReq_v1 asked for with the patterns a
// subscribeResp_v1 confirmed.  Both lists are deduplicated before the
// comparison: the protocol carries lists, and a repeated pattern says nothing
// more than a single occurrence does.  `extra` and `missing` are both empty
// when the subscription was honored exactly, and an empty `requested` means
// there was no request on record to compare against, which the caller reports
// in its own words.
SubscriptionComparison compare_subscriptions(const std::vector<std::string>& requested,
                                             const std::vector<std::string>& confirmed);

// Render a callsign pattern list for a log line: comma-separated, or "none"
// when the list is empty.
std::string join_patterns(const std::vector<std::string>& patterns);

// ---------------------------------------------------------------------------
// Callsign and subscription pattern grammar
// ---------------------------------------------------------------------------
// A subscribeReq_v1 / subscribeResp_v1 carries 1 to kMaxSubscriptionPatterns
// callsign patterns.  A callsign is the normalized uppercase form accepted by
// is_valid_canonical_callsign(): an optional portable prefix, a base call with
// a digit, and zero or more portable/qualifier suffixes, for example "K2CR",
// "K2CR/7", "KH6/K1ABC", "W1AW/7/M", "3D2AG" or "GB100ABC".
//
// A subscription pattern is one or more non-empty '/' separated segments of
// uppercase letters A-Z, digits 0-9 and the wildcard '*'.  The wildcard may
// appear anywhere in a segment ("*" alone, "CALL/*", "*/CALL", "*/CALL/*",
// "*/*", "A*B" are all legal).  A pattern without any '*' must itself be a
// valid callsign.  Whitespace, control characters, lowercase letters, other
// punctuation and empty segments ("/", "CALL/", "/CALL", "CALL//7") are
// refused.  Each pattern is at most kMaxSubscriptionPatternLength characters
// (64, matching kMaxCallsignLength).
constexpr std::size_t kMaxSubscriptionPatterns = 256;
constexpr std::size_t kMaxSubscriptionPatternLength = 64;

// True when `callsign` is a canonical (normalized uppercase) amateur callsign.
bool is_valid_callsign(const std::string& callsign);

// True when `pattern` obeys the subscription pattern grammar above.
bool is_valid_callsign_pattern(const std::string& pattern);

// Return an empty string when `pattern` is valid, otherwise a descriptive
// reason naming what is wrong with it.
std::string callsign_pattern_error(const std::string& pattern);

// True when normalized `callsign` matches subscription `pattern`.  A pattern
// is matched segment by segment on '/': both must have the same number of
// segments, and '*' in a segment matches any sequence of characters within
// that segment (including none).  Matching is case-sensitive; callers pass
// normalized uppercase callsigns and validated uppercase patterns.
bool callsign_matches_pattern(const std::string& pattern,
                              const std::string& callsign);

// Validate a whole callsign pattern list: at most kMaxSubscriptionPatterns
// entries, each valid.  Returns an empty string when the list is valid,
// otherwise a descriptive reason naming the offending index.  An empty list is
// accepted here; the payload validators decide whether an empty list is
// allowed for their message type.
std::string validate_callsign_patterns(const std::vector<std::string>& patterns);

} // namespace dqvn

#endif // DQVN_SUBSCRIPTION_H
