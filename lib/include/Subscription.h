// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_SUBSCRIPTION_H
#define DQVN_SUBSCRIPTION_H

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

} // namespace dqvn

#endif // DQVN_SUBSCRIPTION_H
