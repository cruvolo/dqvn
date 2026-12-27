// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QslBuilder.h"

#include "Log.h"
#include "Revision.h"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace dqvn
{

namespace
{

struct PreparedEntry
{
    Entry entry;
    uint64_t issued_at = 0;
};

// Rank conflicted entries by descending stored issuedAt, then ascending entry
// id as the deterministic tie-break.
bool
ranked_entry_less(const PreparedEntry& a, const PreparedEntry& b)
{
    if (a.issued_at != b.issued_at)
        return a.issued_at > b.issued_at;
    return a.entry.entry_id < b.entry.entry_id;
}

struct PreparedSide
{
    Hash256 fingerprint;
    std::vector<PreparedEntry> ranked;
    uint64_t max_revision = 0;
    bool conflicted = false;
};

// Build a typed failure result with its diagnostic detail.
QslBuildResult
make_failure(QslBuildReason reason, const std::string& detail)
{
    QslBuildResult result;
    result.reason = reason;
    result.detail = detail;
    return result;
}

// Collapse entries by entry id, keeping each id's greatest stored issuedAt,
// then select the highest revision entries and rank them by descending
// issuedAt with entry id as the deterministic tie-break.
bool
prepare_side(const QslSideGroup& group,
             const std::string& side,
             Hash256& match_hash,
             bool& have_match_hash,
             PreparedSide& out,
             QslBuildResult& result)
{
    if (group.entries.empty()) {
        result = make_failure(QslBuildReason::no_entries,
                              side + " side has no stored entries");
        return false;
    }

    std::map<Hash256, PreparedEntry> by_id;
    for (const Entry& entry : group.entries) {
        if (entry.key_fingerprint != group.fingerprint) {
            result = make_failure(
                QslBuildReason::fingerprint_mismatch,
                side + " entry key fingerprint does not match its side group");
            return false;
        }
        if (entry.revision > static_cast<uint64_t>(kMaxRevision)) {
            result = make_failure(
                QslBuildReason::invalid_entry,
                side + " entry revision " + std::to_string(entry.revision)
                    + " exceeds the maximum " + std::to_string(kMaxRevision));
            return false;
        }
        if (!have_match_hash) {
            match_hash = entry.match_hash;
            have_match_hash = true;
        } else if (entry.match_hash != match_hash) {
            result = make_failure(QslBuildReason::match_hash_mismatch,
                                  side + " side entries do not share one match hash");
            return false;
        }

        uint64_t issued_at = 0;
        try {
            issued_at = entry.stored_issued_at();
        } catch (const std::exception& e) {
            result = make_failure(QslBuildReason::invalid_entry,
                                  side + " entry has no usable issuedAt: " + e.what());
            return false;
        }

        const auto existing = by_id.find(entry.entry_id);
        if (existing == by_id.end()) {
            PreparedEntry prepared;
            prepared.entry = entry;
            prepared.issued_at = issued_at;
            by_id.emplace(entry.entry_id, std::move(prepared));
        } else if (issued_at > existing->second.issued_at) {
            existing->second.entry = entry;
            existing->second.issued_at = issued_at;
        }
    }

    uint64_t max_revision = 0;
    bool have_revision = false;
    for (const auto& item : by_id) {
        const uint64_t revision = item.second.entry.revision;
        if (!have_revision || revision > max_revision) {
            max_revision = revision;
            have_revision = true;
        }
    }

    std::vector<PreparedEntry> ranked;
    for (const auto& item : by_id) {
        if (item.second.entry.revision == max_revision)
            ranked.push_back(item.second);
    }
    std::sort(ranked.begin(), ranked.end(), ranked_entry_less);

    out.fingerprint = group.fingerprint;
    out.ranked = std::move(ranked);
    out.max_revision = max_revision;
    out.conflicted = out.ranked.size() > 1;
    Log::debug() << "QslBuilder: " << side << " side " << out.fingerprint.to_base64()
                 << ": " << by_id.size() << " distinct entries, highest revision "
                 << out.max_revision << " with " << out.ranked.size()
                 << (out.conflicted ? " conflicted candidates" : " candidate");
    return true;
}

// True when the candidate QSL has a lower revision than the existing QSL for
// the same callsign on either side; such a candidate is old and ignored.
bool
candidate_is_stale(const QslBody& candidate, const QslBody& previous)
{
    const QslCall* candidate_calls[] = {&candidate.call1, &candidate.call2};
    const QslCall* previous_calls[] = {&previous.call1, &previous.call2};
    for (const QslCall* candidate_call : candidate_calls) {
        for (const QslCall* previous_call : previous_calls) {
            if (candidate_call->callsign == previous_call->callsign
                && candidate_call->revision < previous_call->revision) {
                return true;
            }
        }
    }
    return false;
}

struct ConflictedSide
{
    std::string callsign;
    int64_t revision = 0;
};

// Order conflicted sides by callsign so advisories follow call1/call2 order.
bool
conflicted_side_less(const ConflictedSide& a, const ConflictedSide& b)
{
    return a.callsign < b.callsign;
}

// Build the revision_conflict advisories for the selected revisions.  Both
// sides conflicted at the same revision merge into one advisory listing both
// callsigns; conflicts at different revisions remain separate advisories.
// Returns false when either side's maximum revision is above the shared
// protocol maximum, so the narrowing cast to int64_t is always in range.
bool
build_advisories(const PreparedSide& side_a,
                 const PreparedSide& side_b,
                 const std::string& callsign_a,
                 const std::string& callsign_b,
                 std::vector<QslAdvisory>& advisories)
{
    if (side_a.max_revision > static_cast<uint64_t>(kMaxRevision)
        || side_b.max_revision > static_cast<uint64_t>(kMaxRevision)) {
        return false;
    }
    std::vector<ConflictedSide> conflicts;
    if (side_a.conflicted) {
        conflicts.push_back({callsign_a, static_cast<int64_t>(side_a.max_revision)});
    }
    if (side_b.conflicted) {
        conflicts.push_back({callsign_b, static_cast<int64_t>(side_b.max_revision)});
    }
    std::sort(conflicts.begin(), conflicts.end(), conflicted_side_less);

    advisories.clear();
    if (conflicts.size() == 2 && conflicts[0].revision == conflicts[1].revision) {
        QslAdvisory advisory;
        advisory.reason = "revision_conflict";
        advisory.resubmit = {conflicts[0].callsign, conflicts[1].callsign};
        advisory.revision = {conflicts[0].revision, conflicts[1].revision};
        advisories.push_back(std::move(advisory));
        return true;
    }
    for (const ConflictedSide& conflict : conflicts) {
        QslAdvisory advisory;
        advisory.reason = "revision_conflict";
        advisory.resubmit = {conflict.callsign};
        advisory.revision = {conflict.revision};
        advisories.push_back(std::move(advisory));
    }
    return true;
}

} // namespace

const char*
qsl_build_reason_name(QslBuildReason reason)
{
    switch (reason) {
        case QslBuildReason::ok: return "ok";
        case QslBuildReason::no_entries: return "no_entries";
        case QslBuildReason::fingerprint_mismatch: return "fingerprint_mismatch";
        case QslBuildReason::match_hash_mismatch: return "match_hash_mismatch";
        case QslBuildReason::invalid_entry: return "invalid_entry";
        case QslBuildReason::no_valid_pair: return "no_valid_pair";
        case QslBuildReason::key_unavailable: return "key_unavailable";
        case QslBuildReason::stale_revision: return "stale_revision";
    }
    return "unknown";
}

std::string
QslBuildResult::message() const
{
    if (ok())
        return std::string();
    std::string text = qsl_build_reason_name(reason);
    if (!detail.empty())
        text += ": " + detail;
    return text;
}

bool
qsl_supersedes(const QslBody& candidate, const QslBody& previous)
{
    if (candidate.call1.callsign != previous.call1.callsign
        || candidate.call2.callsign != previous.call2.callsign) {
        return false;
    }
    if (candidate.qsoDateUtc != previous.qsoDateUtc)
        return false;
    if (candidate.call1.band != previous.call1.band
        || candidate.call1.mode != previous.call1.mode
        || candidate.call2.band != previous.call2.band
        || candidate.call2.mode != previous.call2.mode) {
        return false;
    }
    if (candidate.sat.value_or(std::string()) != previous.sat.value_or(std::string()))
        return false;
    if (candidate.call1.revision < previous.call1.revision
        || candidate.call2.revision < previous.call2.revision) {
        return false;
    }
    return candidate.call1.revision > previous.call1.revision
        || candidate.call2.revision > previous.call2.revision;
}

QslBuildResult
build_qsl(const QslSideGroup& first,
          const QslSideGroup& second,
          const QslBuildContext& context)
{
    if (first.fingerprint == second.fingerprint) {
        QslBuildResult result = make_failure(
            QslBuildReason::fingerprint_mismatch,
            "the two side groups have the same callsign key fingerprint");
        Log::debug() << "QslBuilder: refused: " << result.message();
        return result;
    }

    QslBuildResult result;
    PreparedSide side_a;
    PreparedSide side_b;
    Hash256 match_hash;
    bool have_match_hash = false;
    if (!prepare_side(first, "first", match_hash, have_match_hash, side_a, result)) {
        Log::debug() << "QslBuilder: refused: " << result.message();
        return result;
    }
    if (!prepare_side(second, "second", match_hash, have_match_hash, side_b, result)) {
        Log::debug() << "QslBuilder: refused: " << result.message();
        return result;
    }
    if (side_a.ranked.empty() || side_b.ranked.empty()) {
        result = make_failure(QslBuildReason::no_entries,
                              "one side has no entries at its highest revision");
        Log::debug() << "QslBuilder: refused: " << result.message();
        return result;
    }

    // Canonical side order by fingerprint so ranked combinations are tried in
    // the same order on every node, independent of caller order.
    if (side_b.fingerprint < side_a.fingerprint)
        std::swap(side_a, side_b);

    Log::debug() << "QslBuilder: match hash " << match_hash.to_hex()
                 << ": side " << side_a.fingerprint.to_base64() << " revision "
                 << side_a.max_revision << " (" << side_a.ranked.size()
                 << (side_a.conflicted ? " conflicted entries" : " entry") << "), side "
                 << side_b.fingerprint.to_base64() << " revision "
                 << side_b.max_revision << " (" << side_b.ranked.size()
                 << (side_b.conflicted ? " conflicted entries" : " entry") << ")";

    bool saw_key_unavailable = false;
    bool saw_stale = false;
    for (const PreparedEntry& candidate_a : side_a.ranked) {
        for (const PreparedEntry& candidate_b : side_b.ranked) {
            Log::debug() << "QslBuilder: trying " << candidate_a.entry.entry_id.to_hex()
                         << " (revision " << candidate_a.entry.revision << ", issuedAt "
                         << candidate_a.issued_at << ") with "
                         << candidate_b.entry.entry_id.to_hex() << " (revision "
                         << candidate_b.entry.revision << ", issuedAt "
                         << candidate_b.issued_at << ")";
            QslBuildAttempt attempt;
            attempt.input_a.fingerprint = side_a.fingerprint;
            attempt.input_a.entry_id = candidate_a.entry.entry_id;
            attempt.input_a.revision = candidate_a.entry.revision;
            attempt.input_a.issued_at = candidate_a.issued_at;
            attempt.input_b.fingerprint = side_b.fingerprint;
            attempt.input_b.entry_id = candidate_b.entry.entry_id;
            attempt.input_b.revision = candidate_b.entry.revision;
            attempt.input_b.issued_at = candidate_b.issued_at;

            if (context.attempt_cache) {
                const QslBuildCachedAttempt cached =
                    context.attempt_cache(attempt.input_a, attempt.input_b);
                if (cached.found) {
                    attempt.outcome = cached.outcome;
                    attempt.validation_reason = cached.validation_reason;
                    attempt.validation_detail = cached.validation_detail;
                    if (cached.outcome == QslBuildAttemptOutcome::invalid) {
                        Log::debug() << "QslBuilder: combination refused from result cache: "
                                     << attempt.input_a.entry_id.to_hex() << " + "
                                     << attempt.input_b.entry_id.to_hex()
                                     << (attempt.validation_detail.empty()
                                             ? std::string()
                                             : ": " + attempt.validation_detail);
                        result.last_validation_reason = attempt.validation_reason;
                        result.last_validation_detail = attempt.validation_detail;
                        result.attempts.push_back(std::move(attempt));
                        continue;
                    }
                    if (cached.outcome == QslBuildAttemptOutcome::key_unavailable) {
                        Log::debug() << "QslBuilder: combination key unavailable from result "
                                        "cache: "
                                     << attempt.input_a.entry_id.to_hex() << " + "
                                     << attempt.input_b.entry_id.to_hex();
                        saw_key_unavailable = true;
                        result.last_validation_reason = attempt.validation_reason;
                        result.last_validation_detail = attempt.validation_detail;
                        result.attempts.push_back(std::move(attempt));
                        continue;
                    }
                    if (cached.outcome == QslBuildAttemptOutcome::stale) {
                        Log::debug() << "QslBuilder: combination stale from result cache: "
                                     << attempt.input_a.entry_id.to_hex() << " + "
                                     << attempt.input_b.entry_id.to_hex();
                        saw_stale = true;
                        result.attempts.push_back(std::move(attempt));
                        continue;
                    }
                    if (cached.outcome == QslBuildAttemptOutcome::selected) {
                        attempt.input_a.callsign = cached.callsign_a;
                        attempt.input_b.callsign = cached.callsign_b;
                        if (context.previous_qsl
                            && candidate_is_stale(cached.qsl, *context.previous_qsl)) {
                            attempt.outcome = QslBuildAttemptOutcome::stale;
                            result.attempts.push_back(std::move(attempt));
                            saw_stale = true;
                            continue;
                        }
                        std::vector<QslAdvisory> advisories;
                        if (!build_advisories(side_a, side_b, cached.callsign_a,
                                              cached.callsign_b, advisories)) {
                            result = make_failure(
                                QslBuildReason::invalid_entry,
                                "a side's highest revision exceeds the maximum "
                                    + std::to_string(kMaxRevision));
                            Log::debug() << "QslBuilder: refused: " << result.message();
                            return result;
                        }
                        attempt.outcome = QslBuildAttemptOutcome::selected;
                        result.attempts.push_back(std::move(attempt));
                        result.reason = QslBuildReason::ok;
                        result.qsl = cached.qsl;
                        result.advisories = std::move(advisories);
                        result.input_a.fingerprint = side_a.fingerprint;
                        result.input_a.entry_id = candidate_a.entry.entry_id;
                        result.input_a.revision = candidate_a.entry.revision;
                        result.input_a.issued_at = candidate_a.issued_at;
                        result.input_a.callsign = cached.callsign_a;
                        result.input_b.fingerprint = side_b.fingerprint;
                        result.input_b.entry_id = candidate_b.entry.entry_id;
                        result.input_b.revision = candidate_b.entry.revision;
                        result.input_b.issued_at = candidate_b.issued_at;
                        result.input_b.callsign = cached.callsign_b;
                        result.supersedes_previous = context.previous_qsl.has_value()
                            && qsl_supersedes(result.qsl, *context.previous_qsl);
                        Log::debug() << "QslBuilder: selected cached entries "
                                     << result.input_a.entry_id.to_hex() << " and "
                                     << result.input_b.entry_id.to_hex() << ": qslRecordId="
                                     << qsl_record_id(result.qsl).hex << ", advisories="
                                     << result.advisories.size();
                        return result;
                    }
                }
            }

            QslPairValidationResult validated =
                validate_qsl_pair(candidate_a.entry, candidate_b.entry, context.validator);
            if (!validated.ok()) {
                Log::debug() << "QslBuilder: combination refused: " << validated.message();
                if (validated.reason == QslPairValidationReason::key_unavailable) {
                    saw_key_unavailable = true;
                    attempt.outcome = QslBuildAttemptOutcome::key_unavailable;
                } else {
                    attempt.outcome = QslBuildAttemptOutcome::invalid;
                }
                attempt.validation_reason = validated.reason;
                attempt.validation_detail = validated.message();
                result.attempts.push_back(std::move(attempt));
                result.last_validation_reason = validated.reason;
                result.last_validation_detail = validated.message();
                continue;
            }
            attempt.input_a.callsign = validated.first_callsign;
            attempt.input_b.callsign = validated.second_callsign;
            if (context.previous_qsl
                && candidate_is_stale(validated.qsl, *context.previous_qsl)) {
                Log::debug() << "QslBuilder: skipping stale combination "
                             << candidate_a.entry.entry_id.to_hex() << " + "
                             << candidate_b.entry.entry_id.to_hex()
                             << ": revision is lower than the existing QSL";
                attempt.outcome = QslBuildAttemptOutcome::stale;
                result.attempts.push_back(std::move(attempt));
                saw_stale = true;
                continue;
            }

            std::vector<QslAdvisory> advisories;
            if (!build_advisories(side_a, side_b, validated.first_callsign,
                                  validated.second_callsign, advisories)) {
                result = make_failure(
                    QslBuildReason::invalid_entry,
                    "a side's highest revision exceeds the maximum "
                        + std::to_string(kMaxRevision));
                Log::debug() << "QslBuilder: refused: " << result.message();
                return result;
            }
            attempt.outcome = QslBuildAttemptOutcome::selected;
            result.attempts.push_back(std::move(attempt));
            result.reason = QslBuildReason::ok;
            result.qsl = validated.qsl;
            result.advisories = std::move(advisories);
            result.input_a.fingerprint = side_a.fingerprint;
            result.input_a.entry_id = candidate_a.entry.entry_id;
            result.input_a.revision = candidate_a.entry.revision;
            result.input_a.issued_at = candidate_a.issued_at;
            result.input_a.callsign = validated.first_callsign;
            result.input_b.fingerprint = side_b.fingerprint;
            result.input_b.entry_id = candidate_b.entry.entry_id;
            result.input_b.revision = candidate_b.entry.revision;
            result.input_b.issued_at = candidate_b.issued_at;
            result.input_b.callsign = validated.second_callsign;
            result.supersedes_previous = context.previous_qsl.has_value()
                && qsl_supersedes(result.qsl, *context.previous_qsl);
            Log::debug() << "QslBuilder: selected entries "
                         << result.input_a.entry_id.to_hex() << " and "
                         << result.input_b.entry_id.to_hex() << ": qslRecordId="
                         << qsl_record_id(result.qsl).hex << ", advisories="
                         << result.advisories.size() << ", supersedes="
                         << (result.supersedes_previous ? "yes" : "no");
            for (const QslAdvisory& advisory : result.advisories) {
                Log::debug() << "QslBuilder: advisory reason=" << advisory.reason
                             << " resubmit=" << advisory.resubmit.size()
                             << " revisions=" << advisory.revision.size()
                             << " digest=" << advisory_digest(advisory);
            }
            return result;
        }
    }

    if (saw_stale) {
        result.reason = QslBuildReason::stale_revision;
        result.detail = "highest available revision is lower than the existing QSL";
    } else if (saw_key_unavailable) {
        result.reason = QslBuildReason::key_unavailable;
        result.detail = "a callsign key needed to validate a candidate pair is not available";
    } else {
        result.reason = QslBuildReason::no_valid_pair;
        result.detail = result.last_validation_detail.empty()
            ? std::string("no ranked combination validated")
            : result.last_validation_detail;
    }
    Log::debug() << "QslBuilder: refused: " << result.message();
    return result;
}

} // namespace dqvn
