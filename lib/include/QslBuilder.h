// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Pure QSL revision selection, conflict policy and builder (docs/m6-plan.md
// section 8.2, DQ22, T51).
//
// Given the stored entries for the two callsign key fingerprints under one
// match hash, this selects the highest revision on each side, ranks entries at
// a conflicted revision by each entry's own stored greatest issuedAt with
// entry id as tie-break, tries the ranked combinations through the pure pair
// validator until one validates, and builds the QSL base object plus any
// revision_conflict advisories.  It never writes a store, never logs a payload
// and does not recompute the Argon2id match hash.

#ifndef DQVN_QSLBUILDER_H
#define DQVN_QSLBUILDER_H

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "HashTree.h"
#include "Qsl.h"
#include "QslValidator.h"

namespace dqvn
{

    // All stored entries for one callsign key fingerprint under one match hash.
    struct QslSideGroup
    {
        Hash256 fingerprint;
        std::vector<Entry> entries;
    };

    // Typed reasons the QSL builder can return.
    enum class QslBuildReason
    {
        ok = 0,
        no_entries,
        fingerprint_mismatch,
        match_hash_mismatch,
        invalid_entry,
        no_valid_pair,
        key_unavailable,
        stale_revision
    };

    // Stable lowercase token for a build reason, for logs and tests.
    const char* qsl_build_reason_name(QslBuildReason reason);

    // The selected input on one side of a built QSL.  `fingerprint` and
    // `entry_id` identify the entry; `revision` and `issued_at` are its
    // revision and stored greatest issuedAt.
    struct QslSelectedInput
    {
        Hash256 fingerprint;
        Hash256 entry_id;
        uint64_t revision = 0;
        uint64_t issued_at = 0;
        std::string callsign;
    };

    // What the builder did with one ranked combination it tried.  These are
    // recorded so a caller can cache a result for the exact input pair without
    // repeating the cryptographic work on a later write.
    enum class QslBuildAttemptOutcome
    {
        invalid = 0,        // pair validation failed with all required keys available
        key_unavailable,    // a callsign key was not held yet; retryable
        stale,              // pair validated but its revision is older than previous_qsl
        selected            // pair validated and was selected for the QSL
    };

    // Stable lowercase token for an attempt outcome, for logs and tests.
    const char* qsl_build_attempt_outcome_name(QslBuildAttemptOutcome outcome);

    // One combination tried by build_qsl().  `input_a` and `input_b` are in the
    // builder's canonical fingerprint order.  For `stale` and `selected`, the
    // callsigns are filled from the validated plaintexts; for failures that did
    // not reach both plaintexts they are empty.
    struct QslBuildAttempt
    {
        QslSelectedInput input_a;
        QslSelectedInput input_b;
        QslBuildAttemptOutcome outcome = QslBuildAttemptOutcome::invalid;
        QslPairValidationReason validation_reason = QslPairValidationReason::ok;
        std::string validation_detail;
    };

    // The result of building one QSL from two fingerprint groups.  On success
    // `qsl` is the validated base object, `advisories` holds the unsigned
    // revision_conflict advisories (one per conflicted revision, or one merged
    // advisory when both sides conflict at the same revision), and `input_a`
    // and `input_b` are ordered by ascending fingerprint.  `attempts` holds
    // every ranked combination tried, in order, including the selected one.
    struct QslBuildResult
    {
        QslBuildReason reason = QslBuildReason::ok;
        std::string detail;
        QslBody qsl;
        std::vector<QslAdvisory> advisories;
        QslSelectedInput input_a;
        QslSelectedInput input_b;
        std::vector<QslBuildAttempt> attempts;
        bool supersedes_previous = false;
        QslPairValidationReason last_validation_reason = QslPairValidationReason::ok;
        std::string last_validation_detail;

        bool ok() const noexcept { return reason == QslBuildReason::ok; }
        // Empty when ok; otherwise "<reason>: <detail>".
        std::string message() const;
    };

    // One attempt answered from a caller's result cache instead of being
    // validated again.  `found` false means the builder validates the pair.
    // For outcome `selected`, `qsl` is the already validated QSL and
    // `callsign_a`/`callsign_b` are the callsigns of `input_a`/`input_b`.
    struct QslBuildCachedAttempt
    {
        bool found = false;
        QslBuildAttemptOutcome outcome = QslBuildAttemptOutcome::invalid;
        QslPairValidationReason validation_reason = QslPairValidationReason::ok;
        std::string validation_detail;
        QslBody qsl;
        std::string callsign_a;
        std::string callsign_b;
    };

    // Optional result-cache hook called for each ranked combination before
    // validate_qsl_pair().  A cached `invalid`, `key_unavailable`, `stale` or
    // `selected` attempt is recorded without repeating the cryptographic work.
    using QslBuildAttemptCache =
        std::function<QslBuildCachedAttempt(const QslSelectedInput& input_a,
                                            const QslSelectedInput& input_b)>;

    struct QslBuildContext
    {
        QslPairValidatorContext validator;
        // The QSL currently held for this contact, when one exists.  A
        // candidate whose per-side revision is lower than the existing QSL's
        // revision for that side is ignored as old; a strictly higher revision
        // supersedes it.
        std::optional<QslBody> previous_qsl;
        // Optional per-combination cache consulted before validation.
        QslBuildAttemptCache attempt_cache;
    };

    // True when `candidate` is the same contact as `previous` and both per-side
    // revisions are at least `previous`'s with one strictly higher.  Equal
    // revisions are provisional conflict selections and do not supersede.
    bool qsl_supersedes(const QslBody& candidate, const QslBody& previous);

    // Select and validate one pair from two callsign key fingerprint groups and
    // build the QSL base object and revision-conflict advisories.
    QslBuildResult build_qsl(const QslSideGroup& first,
                             const QslSideGroup& second,
                             const QslBuildContext& context = {});

}
#endif // DQVN_QSLBUILDER_H
