// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QslLinker.h"

#include "Log.h"
#include "Qso.h"
#include "QslBuilder.h"
#include "QslReceiver.h"
#include "Revision.h"

#include <algorithm>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn
{

namespace
{

// Apply a whole-record replacement through QsoRecordStore::update().
struct AssignRecordMutation
{
    QsoRecord record;

    void operator()(QsoRecord& target) const
    {
        target = record;
    }
};

bool
same_qsl_ref(const QslRef& a, const QslRef& b)
{
    return a.qslRecordId == b.qslRecordId
        && a.recordedAt == b.recordedAt
        && a.ambiguous == b.ambiguous
        && a.superseded == b.superseded;
}

bool
same_qsl_refs(const std::vector<QslRef>& a, const std::vector<QslRef>& b)
{
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (!same_qsl_ref(a[i], b[i]))
            return false;
    }
    return true;
}

// Cache of loaded linked QSL records for one linking run.  A missing record
// is cached as nullopt; a corrupt record is logged and treated as missing so
// one bad file cannot stop links to the other QSO records being repaired.
class QslCache
{
public:
    explicit QslCache(const QslRecordStore& store)
        : store_(store)
    {
    }

    void seed(const QslRecord& record)
    {
        records_.emplace(record.qslRecordId, record);
    }

    const std::optional<QslRecord>& get(const std::string& qslRecordId)
    {
        const auto existing = records_.find(qslRecordId);
        if (existing != records_.end())
            return existing->second;
        std::optional<QslRecord> loaded;
        try {
            loaded = store_.load(qslRecordId);
        } catch (const std::exception& e) {
            Log::warn() << "QslLinker: cannot load linked QSL " << qslRecordId
                        << ": " << e.what();
        }
        if (loaded) {
            Log::debug() << "QslLinker: loaded linked QSL " << qslRecordId
                         << " revisions=" << loaded->qsl.call1.revision << "/"
                         << loaded->qsl.call2.revision
                         << " advisories=" << loaded->advisories.size()
                         << " updatedAt=" << loaded->updatedAt;
        } else {
            Log::debug() << "QslLinker: linked QSL " << qslRecordId
                         << " is missing or unreadable";
        }
        const auto inserted = records_.emplace(qslRecordId, std::move(loaded));
        return inserted.first->second;
    }

private:
    const QslRecordStore& store_;
    std::map<std::string, std::optional<QslRecord>> records_;
};

// The minimum revision requested by an active (non-superseded) linked QSL's
// known advisories naming the local QSO's myCall.  Unknown advisory reasons
// are ignored without action.
std::optional<int64_t>
required_revision_from_advisories(const QsoRecord& qso,
                                  const std::vector<QslRef>& refs,
                                  const std::vector<const QslRecord*>& records)
{
    const std::string my_call = normalize_callsign(qso.qso.myCall);
    std::optional<int64_t> needed;
    for (std::size_t i = 0; i < refs.size(); ++i) {
        if (refs[i].superseded) {
            Log::debug() << "QslLinker: QSO " << qso.qsoRecordId
                         << " ignoring advisory on superseded QSL "
                         << refs[i].qslRecordId;
            continue;
        }
        if (records[i] == nullptr) {
            Log::debug() << "QslLinker: QSO " << qso.qsoRecordId
                         << " linked QSL " << refs[i].qslRecordId
                         << " is unavailable for advisory checks";
            continue;
        }
        for (const QslAdvisoryRecord& advisory_record : records[i]->advisories) {
            const QslAdvisory& advisory = advisory_record.advisory;
            if (!QslReceiver::is_known_advisory_reason(advisory.reason)) {
                Log::debug() << "QslLinker: QSO " << qso.qsoRecordId
                             << " QSL " << refs[i].qslRecordId
                             << " has unknown advisory reason \""
                             << advisory.reason << "\"; no resubmit action";
                continue;
            }
            if (advisory.resubmit.size() != advisory.revision.size()) {
                Log::warn() << "QslLinker: QSO " << qso.qsoRecordId
                            << " QSL " << refs[i].qslRecordId
                            << " advisory has mismatched resubmit/revision lengths";
                continue;
            }
            for (std::size_t k = 0; k < advisory.resubmit.size(); ++k) {
                if (normalize_callsign(advisory.resubmit[k]) != my_call)
                    continue;
                const int64_t revision = advisory.revision[k];
                // An advisory revision at or above the protocol maximum has
                // no valid successor revision to request.
                if (revision < 0 || revision >= kMaxRevision) {
                    Log::debug() << "QslLinker: QSO " << qso.qsoRecordId
                                 << " ignored out-of-range advisory revision "
                                 << revision << " on QSL "
                                 << refs[i].qslRecordId;
                    continue;
                }
                const int64_t candidate = revision + 1;
                Log::debug() << "QslLinker: QSO " << qso.qsoRecordId
                             << " advisory reason=" << advisory.reason
                             << " on QSL " << refs[i].qslRecordId
                             << " names " << advisory.resubmit[k]
                             << " revision=" << revision
                             << " (candidate minimum=" << candidate << ")";
                if (!needed || candidate > *needed)
                    needed = candidate;
            }
        }
    }
    if (needed) {
        Log::debug() << "QslLinker: QSO " << qso.qsoRecordId
                     << " active advisory minimum revision=" << *needed;
    }
    return needed;
}

// Update one QSO record's qslRefs, per-link supersession and revisionNeeded
// from the matching QSL ids and the already-stored links.  Writes the record
// only when something changed, keeping relinking idempotent.
void
apply_to_qso(QsoRecordStore& qso_store,
             QslCache& cache,
             const QsoRecord& input,
             const std::vector<std::pair<std::string, bool>>& matches,
             int64_t now,
             QslLinkReport& report)
{
    QsoRecord record = input;
    const std::vector<QslRef> old_refs = record.qslRefs;
    const std::optional<int64_t> old_needed = record.revisionNeeded;
    Log::debug() << "QslLinker: applying " << matches.size()
                 << " QSL match(es) to QSO " << record.qsoRecordId
                 << " now=" << now << " existing refs=" << old_refs.size();

    std::vector<QslRef> refs = record.qslRefs;
    for (const auto& match : matches) {
        const std::string& qsl_record_id = match.first;
        const bool ambiguous = match.second;
        bool found = false;
        for (QslRef& ref : refs) {
            if (ref.qslRecordId != qsl_record_id)
                continue;
            if (ref.ambiguous != ambiguous) {
                Log::debug() << "QslLinker: QSO " << record.qsoRecordId
                             << " QSL " << qsl_record_id
                             << " ambiguous " << (ref.ambiguous ? "true" : "false")
                             << " -> " << (ambiguous ? "true" : "false");
                ref.ambiguous = ambiguous;
                report.refs_updated++;
            }
            found = true;
            break;
        }
        if (found)
            continue;
        QslRef ref;
        ref.qslRecordId = qsl_record_id;
        ref.recordedAt = now;
        ref.ambiguous = ambiguous;
        ref.superseded = false;
        refs.push_back(ref);
        report.refs_added++;
        Log::debug() << "QslLinker: QSO " << record.qsoRecordId
                     << " added qslRef " << qsl_record_id
                     << " ambiguous=" << (ambiguous ? "true" : "false")
                     << " recordedAt=" << now;
    }

    std::vector<const QslRecord*> loaded;
    loaded.reserve(refs.size());
    for (const QslRef& ref : refs) {
        const std::optional<QslRecord>& record_opt = cache.get(ref.qslRecordId);
        loaded.push_back(record_opt ? &*record_opt : nullptr);
    }

    for (std::size_t i = 0; i < refs.size(); ++i) {
        if (loaded[i] == nullptr)
            continue;
        bool superseded = false;
        std::string superseded_by;
        for (std::size_t j = 0; j < refs.size(); ++j) {
            if (i == j || loaded[j] == nullptr)
                continue;
            if (qsl_supersedes(loaded[j]->qsl, loaded[i]->qsl)) {
                superseded = true;
                superseded_by = refs[j].qslRecordId;
                break;
            }
        }
        if (refs[i].superseded == superseded)
            continue;
        if (i < old_refs.size()) {
            report.refs_updated++;
            if (superseded)
                report.refs_superseded++;
        }
        refs[i].superseded = superseded;
        if (superseded) {
            Log::debug() << "QslLinker: QSO " << record.qsoRecordId
                         << " QSL " << refs[i].qslRecordId
                         << " marked superseded by linked QSL "
                         << superseded_by;
        } else {
            Log::debug() << "QslLinker: QSO " << record.qsoRecordId
                         << " QSL " << refs[i].qslRecordId
                         << " marked current (not superseded)";
        }
    }

    const std::optional<int64_t> needed =
        required_revision_from_advisories(record, refs, loaded);
    if (needed != old_needed) {
        if (needed) {
            report.resubmit_states_set++;
            Log::info() << "QslLinker: QSO " << record.qsoRecordId
                        << " requires revision " << *needed
                        << " from a linked QSL advisory";
        } else {
            report.resubmit_states_cleared++;
            Log::info() << "QslLinker: QSO " << record.qsoRecordId
                        << " revision requirement cleared";
        }
    }

    if (same_qsl_refs(refs, old_refs) && needed == old_needed) {
        Log::debug() << "QslLinker: QSO " << record.qsoRecordId
                     << " linking unchanged; no write (qslRefs="
                     << old_refs.size() << " revisionNeeded="
                     << (old_needed
                             ? std::to_string(*old_needed)
                             : std::string("none"))
                     << ")";
        return;
    }

    record.qslRefs = std::move(refs);
    record.revisionNeeded = needed;
    const int64_t old_updated_at = record.updatedAt;
    if (now > record.updatedAt)
        record.updatedAt = now;
    AssignRecordMutation mutation;
    mutation.record = record;
    qso_store.update(record.qsoRecordId, mutation);
    Log::debug() << "QslLinker: updated QSO " << record.qsoRecordId
                 << ": qslRefs=" << record.qslRefs.size()
                 << " revisionNeeded="
                 << (record.revisionNeeded
                         ? std::to_string(*record.revisionNeeded)
                         : std::string("none"))
                 << " updatedAt " << old_updated_at << " -> "
                 << record.updatedAt;
    for (const QslRef& ref : record.qslRefs) {
        Log::debug() << "QslLinker: QSO " << record.qsoRecordId
                     << " ref qslRecordId=" << ref.qslRecordId
                     << " recordedAt=" << ref.recordedAt
                     << " ambiguous=" << (ref.ambiguous ? "true" : "false")
                     << " superseded=" << (ref.superseded ? "true" : "false");
    }
}

void
log_corrupt_qsos(const std::vector<QsoRecordScanError>& corrupt)
{
    for (const QsoRecordScanError& error : corrupt) {
        Log::warn() << "QslLinker: skipping corrupt QSO record "
                    << error.path << ": " << error.message;
    }
}

void
log_corrupt_qsls(const std::vector<QslRecordScanError>& corrupt)
{
    for (const QslRecordScanError& error : corrupt) {
        Log::warn() << "QslLinker: skipping corrupt QSL record "
                    << error.path << ": " << error.message;
    }
}

bool
contains_id(const std::vector<std::string>& ids, const std::string& id)
{
    return std::find(ids.begin(), ids.end(), id) != ids.end();
}

void
merge_report(QslLinkReport& total, const QslLinkReport& part)
{
    for (const std::string& id : part.matched_qso_record_ids) {
        if (!contains_id(total.matched_qso_record_ids, id))
            total.matched_qso_record_ids.push_back(id);
    }
    total.refs_added += part.refs_added;
    total.refs_updated += part.refs_updated;
    total.refs_superseded += part.refs_superseded;
    total.resubmit_states_set += part.resubmit_states_set;
    total.resubmit_states_cleared += part.resubmit_states_cleared;
}

} // namespace

bool
qsl_matches_qso(const QslBody& qsl, const QsoRecord& qso)
{
    QslQsoFields fields;
    fields.myCall = qso.qso.myCall;
    fields.theirCall = qso.qso.theirCall;
    fields.band = qso.qso.band;
    fields.theirBand = qso.qso.theirBand;
    fields.mode = qso.qso.mode;
    fields.theirMode = qso.qso.theirMode;
    fields.sat = qso.qso.sat;
    fields.utcDate = qso.qso.utcDate;

    std::vector<QslQsoFields> candidates(1, fields);
    if (match_qsos_in_memory(qsl, candidates).matches.empty())
        return false;

    const std::string my_call = normalize_callsign(qso.qso.myCall);
    const nlohmann::json* side_awards = nullptr;
    if (my_call == qsl.call1.callsign) {
        side_awards = &qsl.call1.awards;
    } else if (my_call == qsl.call2.callsign) {
        side_awards = &qsl.call2.awards;
    } else {
        return false;
    }

    for (const SubmissionRevision& revision : qso.revisions) {
        if (revision.awards == *side_awards)
            return true;
    }
    return false;
}

QslLinker::QslLinker(QsoRecordStore& qso_store, QslRecordStore& qsl_store)
    : qso_store_(qso_store)
    , qsl_store_(qsl_store)
{
}

QslLinkReport
QslLinker::link_qsl(const std::string& qslRecordId, int64_t now)
{
    Log::debug() << "QslLinker::link_qsl: qslRecordId=" << qslRecordId
                 << " now=" << now << " qsosDir=" << qso_store_.directory();
    const std::optional<QslRecord> target = qsl_store_.load(qslRecordId);
    if (!target) {
        throw std::runtime_error(
            "QslLinker::link_qsl: QSL record \"" + qslRecordId + "\" not found");
    }

    std::vector<QsoRecordScanError> corrupt;
    const std::vector<QsoRecord> qsos = qso_store_.list(&corrupt);
    log_corrupt_qsos(corrupt);
    Log::debug() << "QslLinker::link_qsl: scanned " << qsos.size()
                 << " QSO record(s), corrupt=" << corrupt.size();

    std::vector<std::size_t> matching_indexes;
    for (std::size_t i = 0; i < qsos.size(); ++i) {
        if (qsl_matches_qso(target->qsl, qsos[i]))
            matching_indexes.push_back(i);
    }

    QslLinkReport report;
    if (matching_indexes.empty()) {
        Log::debug() << "QslLinker::link_qsl: QSL " << qslRecordId
                     << " matched no local QSO record";
        return report;
    }

    const bool ambiguous = matching_indexes.size() > 1;
    Log::debug() << "QslLinker::link_qsl: QSL " << qslRecordId
                 << " matched " << matching_indexes.size()
                 << " local QSO record(s), ambiguous="
                 << (ambiguous ? "true" : "false");
    for (const std::size_t index : matching_indexes) {
        Log::debug() << "QslLinker::link_qsl: matched QSO "
                     << qsos[index].qsoRecordId
                     << " revisions=" << qsos[index].revisions.size()
                     << " existingRefs=" << qsos[index].qslRefs.size();
    }
    std::vector<std::pair<std::string, bool>> matches;
    matches.push_back({target->qslRecordId, ambiguous});
    QslCache cache(qsl_store_);
    cache.seed(*target);
    for (const std::size_t index : matching_indexes) {
        report.matched_qso_record_ids.push_back(qsos[index].qsoRecordId);
        apply_to_qso(qso_store_, cache, qsos[index], matches, now, report);
    }
    Log::debug() << "QslLinker::link_qsl: done qsl=" << qslRecordId
                 << " matched=" << report.matched_qso_record_ids.size()
                 << " added=" << report.refs_added
                 << " updated=" << report.refs_updated
                 << " superseded=" << report.refs_superseded
                 << " resubmitSet=" << report.resubmit_states_set
                 << " resubmitCleared=" << report.resubmit_states_cleared;
    return report;
}

QslLinkReport
QslLinker::link_qso(const std::string& qsoRecordId, int64_t now)
{
    Log::debug() << "QslLinker::link_qso: qsoRecordId=" << qsoRecordId
                 << " now=" << now << " qslsDir=" << qsl_store_.directory();
    QslLinkReport total;
    const std::optional<QsoRecord> qso = qso_store_.load(qsoRecordId);
    if (!qso) {
        Log::debug() << "QslLinker::link_qso: QSO record " << qsoRecordId
                     << " not found; nothing to link";
        return total;
    }

    std::vector<QslRecordScanError> corrupt;
    const std::vector<QslRecord> qsls = qsl_store_.list(&corrupt);
    log_corrupt_qsls(corrupt);
    Log::debug() << "QslLinker::link_qso: scanned " << qsls.size()
                 << " QSL record(s), corrupt=" << corrupt.size();

    std::vector<std::string> matching_ids;
    for (const QslRecord& qsl_record : qsls) {
        if (!qsl_matches_qso(qsl_record.qsl, *qso))
            continue;
        matching_ids.push_back(qsl_record.qslRecordId);
    }
    if (matching_ids.empty()) {
        Log::debug() << "QslLinker::link_qso: QSO " << qsoRecordId
                     << " matched no stored QSL record";
        return total;
    }
    Log::debug() << "QslLinker::link_qso: QSO " << qsoRecordId
                 << " matched " << matching_ids.size() << " QSL record(s)";
    for (const std::string& qsl_id : matching_ids)
        Log::debug() << "QslLinker::link_qso: matched QSL " << qsl_id;

    for (const std::string& qsl_id : matching_ids) {
        const QslLinkReport report = link_qsl(qsl_id, now);
        merge_report(total, report);
    }
    Log::debug() << "QslLinker::link_qso: done qso=" << qsoRecordId
                 << " matched=" << total.matched_qso_record_ids.size()
                 << " added=" << total.refs_added
                 << " updated=" << total.refs_updated
                 << " superseded=" << total.refs_superseded
                 << " resubmitSet=" << total.resubmit_states_set
                 << " resubmitCleared=" << total.resubmit_states_cleared;
    return total;
}

QslLinkReport
QslLinker::relink_all(int64_t now)
{
    Log::debug() << "QslLinker::relink_all: now=" << now << " qsosDir="
                 << qso_store_.directory() << " qslsDir="
                 << qsl_store_.directory();
    QslLinkReport report;
    const QsoRecordScanResult qso_scan = qso_store_.scan();
    log_corrupt_qsos(qso_scan.corrupt);
    const QslRecordScanResult qsl_scan = qsl_store_.scan();
    log_corrupt_qsls(qsl_scan.corrupt);
    Log::debug() << "QslLinker::relink_all: scanned QSO records="
                 << qso_scan.records.size() << " corrupt="
                 << qso_scan.corrupt.size() << " QSL records="
                 << qsl_scan.records.size() << " corrupt="
                 << qsl_scan.corrupt.size();

    QslCache cache(qsl_store_);
    for (const QslRecord& qsl_record : qsl_scan.records)
        cache.seed(qsl_record);

    std::map<std::string, std::vector<std::string>> matches_by_qso;
    std::map<std::string, std::size_t> match_count_by_qsl;
    for (const QslRecord& qsl_record : qsl_scan.records) {
        for (const QsoRecord& qso : qso_scan.records) {
            if (!qsl_matches_qso(qsl_record.qsl, qso))
                continue;
            matches_by_qso[qso.qsoRecordId].push_back(qsl_record.qslRecordId);
            match_count_by_qsl[qsl_record.qslRecordId]++;
        }
    }
    Log::debug() << "QslLinker::relink_all: matching QSLs="
                 << match_count_by_qsl.size() << " matching QSOs="
                 << matches_by_qso.size();

    for (const QsoRecord& qso : qso_scan.records) {
        const auto it = matches_by_qso.find(qso.qsoRecordId);
        if (it == matches_by_qso.end()) {
            if (!qso.qslRefs.empty() || qso.revisionNeeded) {
                Log::debug() << "QslLinker::relink_all: QSO "
                             << qso.qsoRecordId
                             << " has no matching QSL; refreshing existing refs="
                             << qso.qslRefs.size();
                apply_to_qso(qso_store_, cache, qso,
                             std::vector<std::pair<std::string, bool>>(),
                             now, report);
            }
            continue;
        }
        Log::debug() << "QslLinker::relink_all: QSO " << qso.qsoRecordId
                     << " matched " << it->second.size() << " QSL record(s)";
        std::vector<std::pair<std::string, bool>> matches;
        matches.reserve(it->second.size());
        for (const std::string& qsl_id : it->second) {
            const bool ambiguous = match_count_by_qsl[qsl_id] > 1;
            Log::debug() << "QslLinker::relink_all: QSO " << qso.qsoRecordId
                         << " QSL " << qsl_id
                         << " ambiguous=" << (ambiguous ? "true" : "false");
            matches.push_back({qsl_id, ambiguous});
        }
        report.matched_qso_record_ids.push_back(qso.qsoRecordId);
        apply_to_qso(qso_store_, cache, qso, matches, now, report);
    }
    Log::debug() << "QslLinker::relink_all: done matchedQso="
                 << report.matched_qso_record_ids.size()
                 << " added=" << report.refs_added
                 << " updated=" << report.refs_updated
                 << " superseded=" << report.refs_superseded
                 << " resubmitSet=" << report.resubmit_states_set
                 << " resubmitCleared=" << report.resubmit_states_cleared;
    return report;
}

QslLinkResolution
QslLinker::qsls_for_qso(const QsoRecord& qso, const QslRecordStore& qsl_store)
{
    Log::debug() << "QslLinker::qsls_for_qso: QSO " << qso.qsoRecordId
                 << " refs=" << qso.qslRefs.size();
    QslLinkResolution resolution;
    for (const QslRef& ref : qso.qslRefs) {
        QslLinkedRecord item;
        item.ref = ref;
        if (ref.ambiguous)
            resolution.ambiguous = true;
        try {
            item.record = qsl_store.load(ref.qslRecordId);
            if (!item.record) {
                Log::debug() << "QslLinker::qsls_for_qso: QSL "
                             << ref.qslRecordId << " is missing";
                resolution.missing_qsl_ids.push_back(ref.qslRecordId);
            }
        } catch (const std::exception& e) {
            Log::warn() << "QslLinker::qsls_for_qso: QSL " << ref.qslRecordId
                        << " is corrupt: " << e.what();
            item.error = e.what();
            resolution.corrupt_qsl_ids.push_back(ref.qslRecordId);
        }
        resolution.items.push_back(std::move(item));
    }
    Log::debug() << "QslLinker::qsls_for_qso: QSO " << qso.qsoRecordId
                 << " loaded=" << (resolution.items.size()
                         - resolution.missing_qsl_ids.size()
                         - resolution.corrupt_qsl_ids.size())
                 << " missing=" << resolution.missing_qsl_ids.size()
                 << " corrupt=" << resolution.corrupt_qsl_ids.size()
                 << " ambiguous=" << (resolution.ambiguous ? "true" : "false");
    return resolution;
}

} // namespace dqvn
