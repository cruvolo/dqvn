// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "MatchCoordinator.h"

#include "Base64.h"
#include "CallsignPubKeyStore.h"
#include "Log.h"
#include "QslBuilder.h"
#include "QslLedger.h"
#include "QslRecordStore.h"
#include "QslValidator.h"
#include "Revision.h"
#include "Util.h"

#include "crypto/KeyPair.h"

#include <algorithm>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace dqvn
{

namespace
{

QslLedgerInput
ledger_input_of(const QslSelectedInput& selected, bool include_callsign)
{
    QslLedgerInput input;
    input.entry_id = selected.entry_id;
    input.revision = selected.revision;
    input.issued_at = selected.issued_at;
    if (include_callsign)
        input.callsign = selected.callsign;
    return input;
}

std::string
validation_reason_token(const QslBuildAttempt& attempt)
{
    if (attempt.validation_reason != QslPairValidationReason::ok)
        return qsl_pair_validation_reason_name(attempt.validation_reason);
    if (!attempt.validation_detail.empty())
        return attempt.validation_detail;
    return "invalid";
}

std::string
ledger_callsign_for_entry(const QslLedgerResult& result, const Hash256& entry_id)
{
    if (result.input_a.entry_id == entry_id)
        return result.input_a.callsign;
    if (result.input_b.entry_id == entry_id)
        return result.input_b.callsign;
    return std::string();
}

bool
same_qsl_contact(const QslBody& first, const QslBody& second)
{
    if (first.call1.callsign != second.call1.callsign
        || first.call2.callsign != second.call2.callsign)
        return false;
    if (first.qsoDateUtc != second.qsoDateUtc)
        return false;
    if (first.sat.value_or(std::string()) != second.sat.value_or(std::string()))
        return false;
    if (first.crossBand != second.crossBand || first.crossMode != second.crossMode)
        return false;
    return first.call1.band == second.call1.band && first.call1.mode == second.call1.mode
        && first.call2.band == second.call2.band && first.call2.mode == second.call2.mode;
}

std::string
signature_key(const char* kind,
              const std::string& qsl_id,
              const std::string& node_id,
              const std::string& fingerprint,
              const std::string& signature,
              const std::string& digest = std::string())
{
    std::string key(kind);
    key += ":";
    key += qsl_id;
    key += ":";
    if (!digest.empty()) {
        key += digest;
        key += ":";
    }
    key += node_id;
    key += ":";
    key += fingerprint;
    key += ":";
    key += signature;
    return key;
}

} // namespace

class MatchCoordinator::Impl
{
public:
    struct AttemptCacheState
    {
        bool used_cached_selected = false;
        bool cached_advisory_only = false;
        std::optional<QslLedgerResult> cached_result;
        std::optional<QslRecord> cached_record;
        std::vector<std::string> missing_advisory_digests;
    };

    struct AttemptCacheFunctor
    {
        Impl* self = nullptr;
        const Hash256* match_hash = nullptr;
        AttemptCacheState* state = nullptr;

        QslBuildCachedAttempt operator()(const QslSelectedInput& input_a,
                                         const QslSelectedInput& input_b) const
        {
            return self->cached_attempt(*match_hash, *state, input_a, input_b);
        }
    };

    struct ProcessOutcome
    {
        bool completed = true;
        bool produced = false;
    };

    struct PersistOutcome
    {
        QslRecord record;
        std::vector<std::string> advisory_digests;
        bool new_attestation = false;
    };

    Impl(HashTree& store,
         CallsignPubKeyStore& callsign_keys,
         QslRecordStore& qsl_store,
         QslLedger& ledger,
         std::string node_id,
         const crypto::KeyPair& node_key)
        : store_(store)
        , callsign_keys_(callsign_keys)
        , qsl_store_(qsl_store)
        , ledger_(ledger)
        , node_id_(std::move(node_id))
        , node_key_(node_key)
    {
    }

    ~Impl()
    {
        try {
            store_.set_change_observer(HashTree::ChangeObserver());
        } catch (const std::exception&) {
        }
    }

    void set_ready_callback(MatchCoordinator::QslReadyCallback callback)
    {
        ready_callback_ = std::move(callback);
    }

    void set_missing_key_callback(
        MatchCoordinator::MissingCallsignKeyCallback callback)
    {
        missing_key_callback_ = std::move(callback);
    }

    void on_store_changes(const std::vector<HashTree::MatchHashChange>& changes);
    void run_startup_reconciliation();
    void on_callsign_key_added(const std::string& fingerprint_wire);
    void request_pending_keys();
    void retry_pending();
    std::size_t pending_retry_count() const;

    const MatchCoordinator::Stats& stats() const { return stats_; }

private:
    std::shared_ptr<const crypto::KeyPair> resolve_callsign_key(const std::string& wire);
    QslBuildCachedAttempt cached_attempt(const Hash256& match_hash,
                                         AttemptCacheState& state,
                                         const QslSelectedInput& input_a,
                                         const QslSelectedInput& input_b);

    void handle_match_hash(const Hash256& match_hash,
                           const std::vector<Hash256>& entry_ids);
    void retry_match_hash(const Hash256& match_hash);
    ProcessOutcome process_match_hash(const Hash256& match_hash);
    ProcessOutcome process_pair(const Hash256& match_hash,
                                const QslSideGroup& first,
                                const QslSideGroup& second);
    void record_attempt_results(const Hash256& match_hash, const QslBuildResult& built);
    void queue_key_retry(const Hash256& match_hash,
                         const std::string& fingerprint_wire);
    void notify_missing_key(const std::string& fingerprint_wire);
    void queue_later(const Hash256& match_hash);

    PersistOutcome ensure_qsl_attestations(
        const std::string& qsl_id,
        const QslBody& qsl,
        const std::vector<QslAdvisory>& required_advisories,
        const std::vector<std::string>& missing_digests);
    bool has_own_qsl_signature(const QslRecord& record) const;
    bool has_own_advisory_signature(const QslRecord& record,
                                    const QslAdvisory& advisory) const;
    std::string sign_text(const std::string& text) const;
    std::vector<std::string> own_signed_advisory_digests(const QslRecord& record) const;
    std::optional<QslRecord> find_stale_previous_qsl(const QslBody& candidate) const;
    void notify_record_publication(const QslRecord& record);
    void requeue_unpublished_local_attestations();
    bool visit_startup_change(std::set<Hash256>* handled,
                              const HashTree::MatchHashChange& change);

    HashTree& store_;
    CallsignPubKeyStore& callsign_keys_;
    QslRecordStore& qsl_store_;
    QslLedger& ledger_;
    std::string node_id_;
    const crypto::KeyPair& node_key_;

    MatchCoordinator::QslReadyCallback ready_callback_;
    MatchCoordinator::MissingCallsignKeyCallback missing_key_callback_;
    std::map<std::string, std::shared_ptr<const crypto::KeyPair>> parsed_keys_;
    // Navigation fingerprint (wire) -> match hashes waiting for that key.
    std::map<std::string, std::set<Hash256>> key_retry_;
    // Match hashes awaiting a transient retry.
    std::set<Hash256> retry_later_;
    // Publication tuples already handed to the ready callback in this process.
    std::set<std::string> notified_publication_keys_;
    MatchCoordinator::Stats stats_;
};

std::shared_ptr<const crypto::KeyPair>
MatchCoordinator::Impl::resolve_callsign_key(const std::string& wire)
{
    const auto cached = parsed_keys_.find(wire);
    if (cached != parsed_keys_.end())
        return cached->second;
    std::optional<std::string> pem;
    try {
        pem = callsign_keys_.find(wire);
    } catch (const std::exception& e) {
        Log::warn() << "MatchCoordinator: cannot look up callsign key " << wire << ": "
                    << e.what();
        return nullptr;
    }
    if (!pem)
        return nullptr;
    try {
        std::unique_ptr<crypto::KeyPair> loaded =
            crypto::KeyPair::load_public_key_pem(*pem);
        std::shared_ptr<const crypto::KeyPair> shared(loaded.release());
        parsed_keys_.emplace(wire, shared);
        return shared;
    } catch (const std::exception& e) {
        Log::warn() << "MatchCoordinator: cannot parse callsign key " << wire << ": "
                    << e.what();
        return nullptr;
    }
}

QslBuildCachedAttempt
MatchCoordinator::Impl::cached_attempt(const Hash256& match_hash,
                                       AttemptCacheState& state,
                                       const QslSelectedInput& input_a,
                                       const QslSelectedInput& input_b)
{
    QslBuildCachedAttempt out;
    const QslLedgerInput first = ledger_input_of(input_a, false);
    const QslLedgerInput second = ledger_input_of(input_b, false);
    QslLedgerSkipDecision decision;
    try {
        decision = ledger_.lookup_skip(
            match_hash, first, second, qsl_store_, node_id_, node_key_);
    } catch (const std::exception& e) {
        Log::warn() << "MatchCoordinator: ledger lookup for match hash "
                    << match_hash.to_hex() << " failed: " << e.what();
        return out;
    }
    const QslLedgerResult& result = decision.result;
    if (decision.action == QslLedgerSkipAction::skip_validation) {
        stats_.validations_skipped++;
        if (result.outcome == QslLedgerOutcome::invalid) {
            out.found = true;
            out.outcome = QslBuildAttemptOutcome::invalid;
            out.validation_detail = result.reason;
            return out;
        }
        if (result.outcome == QslLedgerOutcome::stale) {
            out.found = true;
            out.outcome = QslBuildAttemptOutcome::stale;
            out.validation_detail = result.reason;
            return out;
        }
        if (result.outcome == QslLedgerOutcome::qsl) {
            out.found = true;
            out.outcome = QslBuildAttemptOutcome::selected;
            try {
                const std::optional<QslRecord> record = qsl_store_.load(result.qsl_id);
                if (!record)
                    return QslBuildCachedAttempt();
                out.qsl = record->qsl;
                out.callsign_a = ledger_callsign_for_entry(result, input_a.entry_id);
                out.callsign_b = ledger_callsign_for_entry(result, input_b.entry_id);
                if (out.callsign_a.empty() || out.callsign_b.empty())
                    return QslBuildCachedAttempt();
                state.used_cached_selected = true;
                state.cached_result = result;
                state.cached_record = *record;
                return out;
            } catch (const std::exception& e) {
                Log::warn() << "MatchCoordinator: cannot load cached QSL "
                            << result.qsl_id << ": " << e.what();
                return QslBuildCachedAttempt();
            }
        }
        return QslBuildCachedAttempt();
    }
    if (decision.action == QslLedgerSkipAction::advisory_only
        && result.outcome == QslLedgerOutcome::qsl) {
        stats_.validations_skipped++;
        try {
            const std::optional<QslRecord> record = qsl_store_.load(result.qsl_id);
            if (!record)
                return QslBuildCachedAttempt();
            out.found = true;
            out.outcome = QslBuildAttemptOutcome::selected;
            out.qsl = record->qsl;
            out.callsign_a = ledger_callsign_for_entry(result, input_a.entry_id);
            out.callsign_b = ledger_callsign_for_entry(result, input_b.entry_id);
            if (out.callsign_a.empty() || out.callsign_b.empty())
                return QslBuildCachedAttempt();
            state.used_cached_selected = true;
            state.cached_advisory_only = true;
            state.cached_result = result;
            state.cached_record = *record;
            state.missing_advisory_digests = decision.missing_advisory_digests;
            return out;
        } catch (const std::exception& e) {
            Log::warn() << "MatchCoordinator: cannot load QSL " << result.qsl_id
                        << " for an advisory-only update: " << e.what();
            return QslBuildCachedAttempt();
        }
    }
    if (decision.action == QslLedgerSkipAction::retryable_key
        && result.outcome == QslLedgerOutcome::key_unavailable) {
        // A key arrival invalidates this retryable result; once both candidate
        // keys are present, validate again instead of reusing it.
        const bool have_a =
            resolve_callsign_key(input_a.fingerprint.to_base64()).operator bool();
        const bool have_b =
            resolve_callsign_key(input_b.fingerprint.to_base64()).operator bool();
        if (have_a && have_b)
            return QslBuildCachedAttempt();
        out.found = true;
        out.outcome = QslBuildAttemptOutcome::key_unavailable;
        out.validation_reason = QslPairValidationReason::key_unavailable;
        out.validation_detail = result.reason;
        return out;
    }
    return QslBuildCachedAttempt();
}

void
MatchCoordinator::Impl::queue_key_retry(const Hash256& match_hash,
                                        const std::string& fingerprint_wire)
{
    std::set<Hash256>& hashes = key_retry_[fingerprint_wire];
    if (hashes.insert(match_hash).second)
        stats_.retry_queued++;
    notify_missing_key(fingerprint_wire);
}

void
MatchCoordinator::Impl::notify_missing_key(const std::string& fingerprint_wire)
{
    if (!missing_key_callback_)
        return;
    try {
        missing_key_callback_(fingerprint_wire);
    } catch (const std::exception& e) {
        Log::warn() << "MatchCoordinator: missing-key callback for "
                    << fingerprint_wire << " failed: " << e.what();
        stats_.errors++;
    } catch (...) {
        Log::warn() << "MatchCoordinator: missing-key callback for "
                    << fingerprint_wire << " failed with an unknown exception";
        stats_.errors++;
    }
}

void
MatchCoordinator::Impl::queue_later(const Hash256& match_hash)
{
    if (retry_later_.insert(match_hash).second)
        stats_.retry_queued++;
}

void
MatchCoordinator::Impl::on_store_changes(
    const std::vector<HashTree::MatchHashChange>& changes)
{
    stats_.notifications++;
    for (const HashTree::MatchHashChange& change : changes)
        handle_match_hash(change.match_hash, change.entry_ids);
}

void
MatchCoordinator::Impl::handle_match_hash(const Hash256& match_hash,
                                          const std::vector<Hash256>& entry_ids)
{
    uint64_t attempt = 0;
    try {
        if (!entry_ids.empty())
            attempt = ledger_.record_work(match_hash, entry_ids);
    } catch (const std::exception& e) {
        Log::error() << "MatchCoordinator: cannot record work for match hash "
                     << match_hash.to_hex() << ": " << e.what();
        stats_.errors++;
    }

    ProcessOutcome outcome;
    try {
        outcome = process_match_hash(match_hash);
    } catch (const std::exception& e) {
        Log::error() << "MatchCoordinator: processing match hash "
                     << match_hash.to_hex() << " failed: " << e.what();
        stats_.errors++;
        queue_later(match_hash);
        return;
    }
    if (!outcome.completed) {
        queue_later(match_hash);
        return;
    }
    if (!outcome.produced && attempt != 0) {
        try {
            ledger_.mark_work_done(match_hash, attempt);
        } catch (const std::exception& e) {
            Log::error() << "MatchCoordinator: cannot mark work done for match hash "
                         << match_hash.to_hex() << ": " << e.what();
            stats_.errors++;
        }
    }
}

void
MatchCoordinator::Impl::retry_match_hash(const Hash256& match_hash)
{
    std::vector<Hash256> entry_ids;
    try {
        const HashTree::LookupResult found = store_.lookup(match_hash);
        for (const Entry& entry : found.entries)
            entry_ids.push_back(entry.entry_id);
    } catch (const std::exception& e) {
        Log::warn() << "MatchCoordinator: cannot look up match hash "
                    << match_hash.to_hex() << " for retry: " << e.what();
    }
    handle_match_hash(match_hash, entry_ids);
}

MatchCoordinator::Impl::ProcessOutcome
MatchCoordinator::Impl::process_match_hash(const Hash256& match_hash)
{
    ProcessOutcome total;
    HashTree::LookupResult lookup;
    try {
        lookup = store_.lookup(match_hash);
    } catch (const std::exception& e) {
        Log::error() << "MatchCoordinator: lookup of match hash " << match_hash.to_hex()
                     << " failed: " << e.what();
        stats_.errors++;
        total.completed = false;
        return total;
    }
    if (lookup.damaged_bucket) {
        Log::error() << "MatchCoordinator: bucket for match hash " << match_hash.to_hex()
                     << " is damaged; leaving its work pending";
        stats_.errors++;
        total.completed = false;
        return total;
    }
    stats_.match_hashes_checked++;

    std::map<Hash256, std::vector<Entry>> groups;
    for (const Entry& entry : lookup.entries)
        groups[entry.key_fingerprint].push_back(entry);
    if (groups.size() < 2)
        return total;

    std::vector<QslSideGroup> sides;
    sides.reserve(groups.size());
    for (const auto& group : groups) {
        QslSideGroup side;
        side.fingerprint = group.first;
        side.entries = group.second;
        sides.push_back(std::move(side));
    }
    for (std::size_t i = 0; i < sides.size(); ++i) {
        for (std::size_t j = i + 1; j < sides.size(); ++j) {
            try {
                const ProcessOutcome outcome =
                    process_pair(match_hash, sides[i], sides[j]);
                total.completed = total.completed && outcome.completed;
                total.produced = total.produced || outcome.produced;
            } catch (const std::exception& e) {
                Log::error() << "MatchCoordinator: validating match hash "
                             << match_hash.to_hex() << " failed: " << e.what();
                stats_.errors++;
                total.completed = false;
            }
        }
    }
    return total;
}

void
MatchCoordinator::Impl::record_attempt_results(const Hash256& match_hash,
                                               const QslBuildResult& built)
{
    for (const QslBuildAttempt& attempt : built.attempts) {
        if (attempt.outcome == QslBuildAttemptOutcome::selected)
            continue;
        const QslLedgerInput first = ledger_input_of(attempt.input_a, false);
        const QslLedgerInput second = ledger_input_of(attempt.input_b, false);
        if (attempt.outcome == QslBuildAttemptOutcome::key_unavailable) {
            for (const QslSelectedInput* side : {&attempt.input_a, &attempt.input_b}) {
                const std::string wire = side->fingerprint.to_base64();
                if (!resolve_callsign_key(wire))
                    queue_key_retry(match_hash, wire);
            }
        }
        try {
            const std::optional<QslLedgerResult> existing =
                ledger_.lookup_result(match_hash, first, second);
            if (existing) {
                // A final result is never replaced.  A key_unavailable result
                // is replaced once the keys are present and a final outcome
                // (such as invalid) is known; repeating key_unavailable adds
                // nothing.
                if (existing->final_outcome())
                    continue;
                if (attempt.outcome == QslBuildAttemptOutcome::key_unavailable
                    && existing->outcome == QslLedgerOutcome::key_unavailable)
                    continue;
            }
            QslLedgerResult result;
            result.input_a = first;
            result.input_b = second;
            if (attempt.outcome == QslBuildAttemptOutcome::invalid) {
                result.outcome = QslLedgerOutcome::invalid;
                result.reason = validation_reason_token(attempt);
            } else if (attempt.outcome == QslBuildAttemptOutcome::key_unavailable) {
                result.outcome = QslLedgerOutcome::key_unavailable;
                result.reason = "key_unavailable";
            } else if (attempt.outcome == QslBuildAttemptOutcome::stale) {
                // A cached stale attempt is already in the ledger; a fresh
                // stale result is recorded by process_pair after validation.
                continue;
            } else {
                continue;
            }
            ledger_.record_result(match_hash, result);
        } catch (const std::exception& e) {
            Log::error() << "MatchCoordinator: cannot record attempt result for match hash "
                         << match_hash.to_hex() << ": " << e.what();
            stats_.errors++;
            throw;
        }
    }
}

MatchCoordinator::Impl::ProcessOutcome
MatchCoordinator::Impl::process_pair(const Hash256& match_hash,
                                     const QslSideGroup& first,
                                     const QslSideGroup& second)
{
    ProcessOutcome outcome;
    AttemptCacheState cache_state;
    QslBuildContext context;
    context.validator.resolve_key =
        std::bind(&Impl::resolve_callsign_key, this, std::placeholders::_1);
    AttemptCacheFunctor cache_functor;
    cache_functor.self = this;
    cache_functor.match_hash = &match_hash;
    cache_functor.state = &cache_state;
    context.attempt_cache = cache_functor;

    const QslBuildResult built = build_qsl(first, second, context);
    record_attempt_results(match_hash, built);

    if (!built.ok()) {
        if (built.reason == QslBuildReason::stale_revision
            || built.reason == QslBuildReason::key_unavailable
            || built.reason == QslBuildReason::no_valid_pair) {
            return outcome;
        }
        Log::debug() << "MatchCoordinator: match hash " << match_hash.to_hex()
                     << ": builder refused: " << built.message();
        return outcome;
    }

    if (!cache_state.used_cached_selected) {
        const std::optional<QslRecord> stale = find_stale_previous_qsl(built.qsl);
        if (stale) {
            QslLedgerResult result;
            result.input_a = ledger_input_of(built.input_a, false);
            result.input_b = ledger_input_of(built.input_b, false);
            result.outcome = QslLedgerOutcome::stale;
            result.qsl_id = stale->qslRecordId;
            try {
                ledger_.record_result(match_hash, result);
            } catch (const std::exception& e) {
                Log::error() << "MatchCoordinator: cannot record stale result for match hash "
                             << match_hash.to_hex() << ": " << e.what();
                stats_.errors++;
                throw;
            }
            return outcome;
        }
    }

    const QslRecordId record_id = qsl_record_id(built.qsl);
    std::vector<std::string> missing_digests;
    if (cache_state.used_cached_selected) {
        missing_digests = cache_state.missing_advisory_digests;
    }
    PersistOutcome persisted = ensure_qsl_attestations(
        record_id.hex, built.qsl, built.advisories, missing_digests);

    QslLedgerResult production;
    production.input_a = ledger_input_of(built.input_a, true);
    production.input_b = ledger_input_of(built.input_b, true);
    production.outcome = QslLedgerOutcome::qsl;
    production.qsl_id = persisted.record.qslRecordId;
    production.advisory_digests = persisted.advisory_digests;
    std::sort(production.advisory_digests.begin(), production.advisory_digests.end());
    production.advisory_digests.erase(
        std::unique(production.advisory_digests.begin(), production.advisory_digests.end()),
        production.advisory_digests.end());

    bool need_production_result = true;
    if (cache_state.used_cached_selected && cache_state.cached_result) {
        const QslLedgerResult& cached = *cache_state.cached_result;
        std::vector<std::string> cached_digests = cached.advisory_digests;
        std::sort(cached_digests.begin(), cached_digests.end());
        cached_digests.erase(std::unique(cached_digests.begin(), cached_digests.end()),
                             cached_digests.end());
        need_production_result =
            cached.qsl_id != production.qsl_id
            || cached_digests != production.advisory_digests;
    }
    if (need_production_result) {
        try {
            ledger_.record_production_result(
                match_hash, production, qsl_store_, node_id_, node_key_);
        } catch (const std::exception& e) {
            Log::error() << "MatchCoordinator: cannot record production result for match hash "
                         << match_hash.to_hex() << ": " << e.what();
            stats_.errors++;
            throw;
        }
        if (persisted.new_attestation)
            stats_.qsls_produced++;
        outcome.produced = true;
    } else if (persisted.new_attestation) {
        stats_.qsls_produced++;
    }
    notify_record_publication(persisted.record);
    return outcome;
}

std::string
MatchCoordinator::Impl::sign_text(const std::string& text) const
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    const std::vector<uint8_t> signature = node_key_.sign(data);
    return Base64::encode_urlsafe(signature);
}

bool
MatchCoordinator::Impl::has_own_qsl_signature(const QslRecord& record) const
{
    const std::string fingerprint = node_key_.fingerprint_wire();
    for (const QslSignedByEntry& entry : record.signedBy) {
        if (entry.nodeId != node_id_
            || entry.nodePublicKeyFingerprint != fingerprint)
            continue;
        if (verify_qsl_signature(record.rawQsl, node_key_, entry.signature))
            return true;
    }
    return false;
}

bool
MatchCoordinator::Impl::has_own_advisory_signature(const QslRecord& record,
                                                   const QslAdvisory& advisory) const
{
    const std::string fingerprint = node_key_.fingerprint_wire();
    std::string canonical;
    try {
        canonical = canonical_advisory_bytes(advisory);
    } catch (const std::exception&) {
        return false;
    }
    const std::string wire_id = qsl_record_id(record.qsl).wire;
    for (const QslAdvisoryRecord& advisory_record : record.advisories) {
        std::string held;
        try {
            held = canonical_advisory_bytes(advisory_record.advisory);
        } catch (const std::exception&) {
            continue;
        }
        if (held != canonical)
            continue;
        for (const QslSignedByEntry& entry : advisory_record.signedBy) {
            if (entry.nodeId != node_id_
                || entry.nodePublicKeyFingerprint != fingerprint)
                continue;
            if (verify_advisory_signature(
                    wire_id, advisory_record.advisory, node_key_, entry.signature))
                return true;
        }
    }
    return false;
}

std::vector<std::string>
MatchCoordinator::Impl::own_signed_advisory_digests(const QslRecord& record) const
{
    std::vector<std::string> digests;
    for (const QslAdvisoryRecord& advisory_record : record.advisories) {
        if (has_own_advisory_signature(record, advisory_record.advisory)) {
            try {
                digests.push_back(advisory_digest(advisory_record.advisory));
            } catch (const std::exception&) {
            }
        }
    }
    std::sort(digests.begin(), digests.end());
    digests.erase(std::unique(digests.begin(), digests.end()), digests.end());
    return digests;
}

MatchCoordinator::Impl::PersistOutcome
MatchCoordinator::Impl::ensure_qsl_attestations(
    const std::string& qsl_id,
    const QslBody& qsl,
    const std::vector<QslAdvisory>& required_advisories,
    const std::vector<std::string>& missing_digests)
{
    PersistOutcome out;
    if (!qsl_store_.exists(qsl_id)) {
        QslRecord fresh;
        fresh.recordVersion = QslRecord::kCurrentRecordVersion;
        fresh.qslRecordId = qsl_id;
        fresh.qsl = qsl;
        fresh.rawQsl = canonical_qsl_bytes(qsl);
        fresh.firstSeenAt = now();
        fresh.updatedAt = now();
        qsl_store_.create(fresh);
    }
    const std::optional<QslRecord> loaded = qsl_store_.load(qsl_id);
    if (!loaded)
        throw std::runtime_error("QslRecordStore: record " + qsl_id + " disappeared");
    QslRecord record = *loaded;
    if (record.qslRecordId != qsl_id || qsl_record_id(record.qsl).hex != qsl_id)
        throw std::runtime_error("QslRecordStore: record " + qsl_id +
                                 " no longer matches its qsl content");

    std::map<std::string, QslAdvisory> advisories;
    for (const QslAdvisory& advisory : required_advisories)
        advisories[advisory_digest(advisory)] = advisory;
    for (const std::string& digest : missing_digests) {
        if (advisories.count(digest) != 0)
            continue;
        bool found = false;
        for (const QslAdvisoryRecord& advisory_record : record.advisories) {
            try {
                if (advisory_digest(advisory_record.advisory) == digest) {
                    advisories[digest] = advisory_record.advisory;
                    found = true;
                    break;
                }
            } catch (const std::exception&) {
            }
        }
        if (!found) {
            Log::warn() << "MatchCoordinator: QSL " << qsl_id
                        << " needs advisory digest " << digest
                        << ", which is not present in the record";
        }
    }

    if (!has_own_qsl_signature(record)) {
        QslSignedByEntry entry;
        entry.nodeId = node_id_;
        entry.signature = sign_text(record.rawQsl);
        entry.nodePublicKeyFingerprint = node_key_.fingerprint_wire();
        entry.local = true;
        entry.published = false;
        record = qsl_store_.add_signature(qsl_id, entry, now());
        out.new_attestation = true;
    }

    const std::string wire_id = qsl_record_id(record.qsl).wire;
    for (const auto& item : advisories) {
        if (has_own_advisory_signature(record, item.second))
            continue;
        QslSignedByEntry entry;
        entry.nodeId = node_id_;
        entry.signature = sign_text(
            wire_id + "|" + canonical_advisory_bytes(item.second));
        entry.nodePublicKeyFingerprint = node_key_.fingerprint_wire();
        entry.local = true;
        entry.published = false;
        record = qsl_store_.add_advisory_signature(
            qsl_id, item.second, entry, now());
        out.new_attestation = true;
    }

    out.record = record;
    out.advisory_digests = own_signed_advisory_digests(record);
    return out;
}

std::optional<QslRecord>
MatchCoordinator::Impl::find_stale_previous_qsl(const QslBody& candidate) const
{
    std::set<std::string> ids;
    try {
        for (const std::string& callsign : {candidate.call1.callsign,
                                             candidate.call2.callsign}) {
            const std::vector<std::string> found =
                qsl_store_.qsl_ids_for_callsign(callsign);
            ids.insert(found.begin(), found.end());
        }
    } catch (const std::exception& e) {
        Log::warn() << "MatchCoordinator: cannot search QSL records for a previous "
                       "revision: " << e.what();
        return std::nullopt;
    }
    std::optional<QslRecord> best;
    uint64_t best_sum = 0;
    for (const std::string& id : ids) {
        std::optional<QslRecord> record;
        try {
            record = qsl_store_.load(id);
        } catch (const std::exception& e) {
            Log::warn() << "MatchCoordinator: cannot load QSL record " << id << ": "
                        << e.what();
            continue;
        }
        if (!record || !same_qsl_contact(candidate, record->qsl))
            continue;
        const int64_t rev1 = record->qsl.call1.revision;
        const int64_t rev2 = record->qsl.call2.revision;
        if (rev1 < 0 || rev1 > kMaxRevision || rev2 < 0 || rev2 > kMaxRevision) {
            Log::warn() << "MatchCoordinator: ignoring QSL record "
                        << record->qslRecordId << " with out-of-range revisions "
                        << rev1 << "/" << rev2;
            continue;
        }
        const bool stale = candidate.call1.revision < rev1
            || candidate.call2.revision < rev2;
        if (!stale)
            continue;
        // The revisions are range-checked above, so the unsigned sum cannot
        // overflow (each is at most kMaxRevision).
        const uint64_t sum =
            static_cast<uint64_t>(rev1) + static_cast<uint64_t>(rev2);
        if (!best || sum > best_sum
            || (sum == best_sum && record->qslRecordId < best->qslRecordId)) {
            best = record;
            best_sum = sum;
        }
    }
    return best;
}

void
MatchCoordinator::Impl::notify_record_publication(const QslRecord& record)
{
    if (!ready_callback_)
        return;
    std::vector<std::string> inserted;
    for (const QslSignedByEntry& entry : record.signedBy) {
        if (!entry.local || entry.published)
            continue;
        const std::string key = signature_key("qsl",
                                               record.qslRecordId,
                                               entry.nodeId,
                                               entry.nodePublicKeyFingerprint,
                                               entry.signature);
        if (notified_publication_keys_.insert(key).second)
            inserted.push_back(key);
    }
    for (const QslAdvisoryRecord& advisory_record : record.advisories) {
        std::string digest;
        try {
            digest = advisory_digest(advisory_record.advisory);
        } catch (const std::exception&) {
            continue;
        }
        for (const QslSignedByEntry& entry : advisory_record.signedBy) {
            if (!entry.local || entry.published)
                continue;
            const std::string key = signature_key("advisory",
                                                   record.qslRecordId,
                                                   entry.nodeId,
                                                   entry.nodePublicKeyFingerprint,
                                                   entry.signature,
                                                   digest);
            if (notified_publication_keys_.insert(key).second)
                inserted.push_back(key);
        }
    }
    if (inserted.empty())
        return;
    try {
        ready_callback_(record);
        stats_.publish_notifications++;
    } catch (const std::exception& e) {
        for (const std::string& key : inserted)
            notified_publication_keys_.erase(key);
        stats_.errors++;
        Log::error() << "MatchCoordinator: QSL ready callback for " << record.qslRecordId
                     << " failed: " << e.what();
    } catch (...) {
        for (const std::string& key : inserted)
            notified_publication_keys_.erase(key);
        stats_.errors++;
        Log::error() << "MatchCoordinator: QSL ready callback for " << record.qslRecordId
                     << " failed with an unknown exception";
    }
}

void
MatchCoordinator::Impl::requeue_unpublished_local_attestations()
{
    QslRecordScanResult scan;
    try {
        scan = qsl_store_.scan();
    } catch (const std::exception& e) {
        Log::warn() << "MatchCoordinator: cannot scan QSL records for unpublished "
                       "attestations: " << e.what();
        stats_.errors++;
        return;
    }
    for (const QslRecordScanError& error : scan.corrupt) {
        Log::warn() << "MatchCoordinator: skipping corrupt QSL record " << error.path
                    << ": " << error.message;
    }
    for (const QslRecord& record : scan.records)
        notify_record_publication(record);
}

bool
MatchCoordinator::Impl::visit_startup_change(std::set<Hash256>* handled,
                                             const HashTree::MatchHashChange& change)
{
    if (handled->count(change.match_hash) != 0)
        return true;
    handled->insert(change.match_hash);
    ProcessOutcome outcome;
    try {
        outcome = process_match_hash(change.match_hash);
    } catch (const std::exception& e) {
        Log::error() << "MatchCoordinator: startup reconciliation of "
                     << change.match_hash.to_hex() << " failed: " << e.what();
        stats_.errors++;
        outcome.completed = false;
    }
    if (!outcome.completed)
        queue_later(change.match_hash);
    return true;
}

void
MatchCoordinator::Impl::run_startup_reconciliation()
{
    std::set<Hash256> handled;
    std::vector<QslLedgerWork> pending;
    try {
        pending = ledger_.pending_work();
    } catch (const std::exception& e) {
        Log::error() << "MatchCoordinator: cannot read pending ledger work: " << e.what();
        stats_.errors++;
    }
    for (const QslLedgerWork& work : pending) {
        handled.insert(work.match_hash);
        ProcessOutcome outcome;
        try {
            outcome = process_match_hash(work.match_hash);
        } catch (const std::exception& e) {
            Log::error() << "MatchCoordinator: startup pending-work processing of "
                         << work.match_hash.to_hex() << " failed: " << e.what();
            stats_.errors++;
            queue_later(work.match_hash);
            continue;
        }
        if (outcome.completed && !outcome.produced) {
            try {
                ledger_.mark_work_done(work.match_hash, work.attempt);
            } catch (const std::exception& e) {
                Log::error() << "MatchCoordinator: cannot mark startup work done for "
                             << work.match_hash.to_hex() << ": " << e.what();
                stats_.errors++;
            }
        } else if (!outcome.completed) {
            queue_later(work.match_hash);
        }
    }

    try {
        store_.for_each_match_hash(
            std::bind(&Impl::visit_startup_change, this, &handled,
                      std::placeholders::_1));
    } catch (const std::exception& e) {
        Log::error() << "MatchCoordinator: full-store reconciliation failed: " << e.what();
        stats_.errors++;
    }

    requeue_unpublished_local_attestations();
}

void
MatchCoordinator::Impl::on_callsign_key_added(const std::string& fingerprint_wire)
{
    parsed_keys_.erase(fingerprint_wire);
    std::set<Hash256> hashes;
    const auto found = key_retry_.find(fingerprint_wire);
    if (found != key_retry_.end()) {
        hashes = found->second;
        key_retry_.erase(found);
    }
    for (auto& entry : key_retry_) {
        for (const Hash256& hash : hashes)
            entry.second.erase(hash);
    }
    for (const Hash256& hash : hashes)
        retry_match_hash(hash);
}

void
MatchCoordinator::Impl::request_pending_keys()
{
    std::vector<std::string> fingerprints;
    fingerprints.reserve(key_retry_.size());
    for (const auto& entry : key_retry_)
        fingerprints.push_back(entry.first);
    for (const std::string& fingerprint : fingerprints) {
        if (!resolve_callsign_key(fingerprint))
            notify_missing_key(fingerprint);
    }
}

void
MatchCoordinator::Impl::retry_pending()
{
    std::set<Hash256> hashes;
    hashes.swap(retry_later_);
    for (const Hash256& hash : hashes)
        retry_match_hash(hash);
}

std::size_t
MatchCoordinator::Impl::pending_retry_count() const
{
    std::set<Hash256> unique = retry_later_;
    for (const auto& entry : key_retry_)
        unique.insert(entry.second.begin(), entry.second.end());
    return unique.size();
}

MatchCoordinator::MatchCoordinator(HashTree& store,
                                   CallsignPubKeyStore& callsign_keys,
                                   QslRecordStore& qsl_store,
                                   QslLedger& ledger,
                                   std::string node_id,
                                   const crypto::KeyPair& node_key)
    : impl_(std::make_unique<Impl>(store,
                                   callsign_keys,
                                   qsl_store,
                                   ledger,
                                   std::move(node_id),
                                   node_key))
{
    store.set_change_observer(
        std::bind(&Impl::on_store_changes, impl_.get(), std::placeholders::_1));
}

MatchCoordinator::~MatchCoordinator() = default;

void
MatchCoordinator::set_qsl_ready_callback(QslReadyCallback callback)
{
    impl_->set_ready_callback(std::move(callback));
}

void
MatchCoordinator::set_missing_callsign_key_callback(
    MissingCallsignKeyCallback callback)
{
    impl_->set_missing_key_callback(std::move(callback));
}

void
MatchCoordinator::request_pending_keys()
{
    impl_->request_pending_keys();
}

void
MatchCoordinator::run_startup_reconciliation()
{
    impl_->run_startup_reconciliation();
}

void
MatchCoordinator::on_callsign_key_added(const std::string& fingerprint_wire)
{
    impl_->on_callsign_key_added(fingerprint_wire);
}

void
MatchCoordinator::retry_pending()
{
    impl_->retry_pending();
}

std::size_t
MatchCoordinator::pending_retry_count() const
{
    return impl_->pending_retry_count();
}

const MatchCoordinator::Stats&
MatchCoordinator::stats() const
{
    return impl_->stats();
}

} // namespace dqvn
