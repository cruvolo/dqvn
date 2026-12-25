// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// One-way QSO-to-QSL linking (docs/client-persistence.md section 5.1, IP8;
// docs/m6-plan.md section 10, T59b).
//
// Linking compares a QSL's exposed fields (unordered callsign pair, UTC date,
// each station's transmit band and mode, top-level satellite, and exact side
// awards) against every stored revision of the local QSO records.  It writes
// only the submission records' qslRefs list; the QSL store is read-only and
// never receives a QSO record ID, callsign signing key fingerprint, match hash
// or reverse reference.
//
// Supersession is tracked on each QSO-to-QSL reference, not globally on the
// QSL record.  A newer QSL with both per-side revisions at least the linked
// QSL's and at least one strictly higher supersedes that link.  Equal
// revisions never supersede, so two conflict-selection QSLs remain
// provisional.  Older QSL records stay stored for audit.
//
// A signed advisory's parallel resubmit/revision arrays mark a linked QSO
// record as needing a revision higher than the advisory's revision (stored in
// QsoRecord::revisionNeeded).  The state clears when a higher-revision QSL
// supersedes the advisory-bearing link; choosing and submitting the corrected
// revision is M10 work.

#ifndef DQVN_QSLLINKER_H
#define DQVN_QSLLINKER_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "QslRecordStore.h"
#include "QsoRecordStore.h"

namespace dqvn
{

    // True when `qsl` applies to `qso`: normalized unordered callsign pair,
    // UTC date, each side's transmit band and mode, top-level satellite, and
    // the client's side awards exactly equal to at least one stored revision
    // of `qso`.
    bool qsl_matches_qso(const QslBody& qsl, const QsoRecord& qso);

    // Counts and identities produced by one linking operation.
    struct QslLinkReport
    {
        // Every QSO record the operation applied a QSL match to (ordered,
        // deduplicated by QSO record ID).
        std::vector<std::string> matched_qso_record_ids;
        // New qslRefs entries added.
        std::size_t refs_added = 0;
        // Existing qslRefs entries whose ambiguous or superseded flag changed.
        std::size_t refs_updated = 0;
        // Existing links newly marked superseded.
        std::size_t refs_superseded = 0;
        // QSO records that gained a revisionNeeded requirement.
        std::size_t resubmit_states_set = 0;
        // QSO records whose revisionNeeded requirement was cleared.
        std::size_t resubmit_states_cleared = 0;
    };

    // One resolved QSO-to-QSL reference.
    struct QslLinkedRecord
    {
        QslRef ref;
        std::optional<QslRecord> record;
        // Non-empty when the referenced QSL file exists but is corrupt or
        // unreadable.
        std::string error;
    };

    // The result of resolving a QSO record's qslRefs against the QSL store.
    struct QslLinkResolution
    {
        std::vector<QslLinkedRecord> items;
        bool ambiguous = false;
        std::vector<std::string> missing_qsl_ids;
        std::vector<std::string> corrupt_qsl_ids;
    };

    // Links QSL records to local QSO records through the one-way qslRefs
    // list.  The stores must outlive this object.  Every method writes only
    // QSO records; the QSL store is read-only.
    class QslLinker
    {
    public:
        QslLinker(QsoRecordStore& qso_store, QslRecordStore& qsl_store);

        QslLinker(const QslLinker&) = delete;
        QslLinker& operator=(const QslLinker&) = delete;

        // Link the stored QSL `qslRecordId` to every matching QSO record.
        // Throws std::runtime_error when the QSL record does not exist.
        QslLinkReport link_qsl(const std::string& qslRecordId, int64_t now);

        // Link every stored QSL that matches QSO record `qsoRecordId`.  A
        // missing QSO record is a no-op returning an empty report.  Called
        // after a new submission record is created.
        QslLinkReport link_qso(const std::string& qsoRecordId, int64_t now);

        // Maintenance/repair pass over both stores: adds missing links,
        // refreshes ambiguity, supersession and revisionNeeded, and leaves
        // QSL records untouched.  Idempotent and safe to rerun.
        QslLinkReport relink_all(int64_t now);

        // Resolve a submission record's qslRefs by loading the referenced QSL
        // records.  Writes nothing; the basis for future ADIF export.
        static QslLinkResolution qsls_for_qso(const QsoRecord& qso,
                                              const QslRecordStore& qsl_store);

    private:
        QsoRecordStore& qso_store_;
        QslRecordStore& qsl_store_;
    };

}

#endif // DQVN_QSLLINKER_H
