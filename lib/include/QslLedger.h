// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Node-local QSL verification and production ledger (docs/m6-plan.md section
// 8.3, DQ23, DQ24, T53).
//
// The ledger records two node-local facts beside the submission store, outside
// the Merkle tree and never exported or synchronized:
//
// - pending work for a match hash changed by a submission-store write, and
// - results keyed by the exact input entry pair, revisions and stored issuedAt
//   values, including the QSL record id and advisory digests produced by a
//   successful validation.
//
// Results are the per-input-pair cache and the production record.  A production
// result is appended only after the QSL record and this node's verified
// signature and advisory signatures are durably present in a QslRecordStore.
// The ledger is sharded by the 16-bit bucket of the match hash and stored as
// JSON Lines, with torn-tail repair and atomic compaction.

#ifndef DQVN_QSLLEDGER_H
#define DQVN_QSLLEDGER_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "HashTree.h"

namespace dqvn
{
    class QslRecordStore;
    namespace crypto
    {
        class KeyPair;
    }

    // The outcome of one validation attempt for an exact input pair.
    enum class QslLedgerOutcome
    {
        qsl = 0,          // a valid QSL was produced (production record)
        invalid,          // final validation failure; all required keys were available
        key_unavailable,  // retryable; a callsign key was not held yet
        stale             // a valid pair older than the existing QSL; no new QSL
    };

    // Stable lowercase token for an outcome, for logs and tests.
    const char* qsl_ledger_outcome_name(QslLedgerOutcome outcome);

    // One side of a ledger result.  `callsign` is populated only for outcome
    // qsl; failure and stale results leave it empty.  No callsign signing key
    // fingerprint is stored.
    struct QslLedgerInput
    {
        Hash256 entry_id;
        uint64_t revision = 0;
        uint64_t issued_at = 0;
        std::string callsign;
    };

    // One ledger result for an exact input pair.  `input_a` and `input_b` are
    // canonically ordered by ascending entry id.  `qsl_id` is the lowercase hex
    // local QSL record id: the produced QSL for outcome qsl, or the existing QSL
    // for outcome stale.  `advisory_digests` is the sorted set of advisory
    // identities attached to the QSL, and `reason` is the failure token for
    // invalid/key_unavailable.
    struct QslLedgerResult
    {
        QslLedgerInput input_a;
        QslLedgerInput input_b;
        QslLedgerOutcome outcome = QslLedgerOutcome::invalid;
        std::string qsl_id;
        std::vector<std::string> advisory_digests;
        std::string reason;

        // True when the result is a final statement about this input pair:
        // qsl, invalid and stale.  A key_unavailable result never suppresses a
        // retry.
        bool final_outcome() const noexcept;
    };

    // One pending work item for a match hash.
    struct QslLedgerWork
    {
        Hash256 match_hash;
        std::vector<Hash256> entry_ids;
        uint64_t attempt = 0;
    };

    // What a cached result allows the caller to do.
    enum class QslLedgerSkipAction
    {
        none = 0,          // no usable result; validate the pair
        skip_validation,   // cached result is final and any required QSL is verified
        advisory_only,     // QSL is verified but listed advisories need this node's signature
        retryable_key      // result was computed with a missing key; retry later
    };

    struct QslLedgerSkipDecision
    {
        QslLedgerSkipAction action = QslLedgerSkipAction::none;
        QslLedgerResult result;
        std::vector<std::string> missing_advisory_digests;
        std::string detail;
    };

    // Diagnostic counters accumulated by a QslLedger instance.
    struct QslLedgerStats
    {
        uint64_t buckets_loaded = 0;
        uint64_t results = 0;
        uint64_t pending_work = 0;
        uint64_t repaired_tails = 0;
        uint64_t malformed_lines = 0;
        uint64_t corrupt_headers = 0;
        uint64_t compacted_buckets = 0;
    };

    class QslLedger
    {
    public:
        static constexpr uint32_t kFormatVersion = 1;
        // Longest single JSON Lines record accepted from disk.
        static constexpr std::size_t kMaxLineBytes = 1024u * 1024u;
        // Work entry ids per line; larger work sets are split across lines of
        // the same attempt.
        static constexpr std::size_t kMaxWorkEntryIdsPerLine = 1024u;

        // A ledger rooted at `dir`.  The files live under dir/ledger/.  An
        // empty directory is invalid_argument.  The ledger does not create the
        // directory until its first write; reads of a missing root are empty.
        explicit QslLedger(const std::string& dir);
        ~QslLedger();
        QslLedger(const QslLedger&) = delete;
        QslLedger& operator=(const QslLedger&) = delete;

        const std::string& directory() const;

        // The 16-bit bucket of a match hash and the ledger file path for it:
        // <dir>/ledger/<b0>/<b1>/<b2>/<b3>.jsonl.
        static uint16_t bucket_of(const Hash256& match_hash);
        std::string path_for(const Hash256& match_hash) const;
        std::string path_for_bucket(uint16_t bucket) const;

        // Order two inputs canonically by ascending entry id.  Returns false
        // when the entry ids are equal.
        static bool canonical_input_order(const QslLedgerInput& first,
                                          const QslLedgerInput& second,
                                          QslLedgerInput& input_a,
                                          QslLedgerInput& input_b);

        // Record pending work for `match_hash`, returning its monotonically
        // increasing attempt number.  An empty entry_ids list writes nothing and
        // returns 0.  The line is appended without fsync; losing it costs a
        // recheck through startup reconciliation, never a lost QSL.
        uint64_t record_work(const Hash256& match_hash,
                             const std::vector<Hash256>& entry_ids);

        // Mark work attempts up to `through_attempt` complete for `match_hash`.
        // A zero attempt is a no-op.
        void mark_work_done(const Hash256& match_hash, uint64_t through_attempt);

        // All work lines not yet covered by a done line, one item per match
        // hash with the union of its pending entry ids.
        std::vector<QslLedgerWork> pending_work();

        // Look up the result for an exact input pair.  Both input orders are
        // accepted and canonicalized by entry id.  Equal entry ids are
        // invalid_argument.
        std::optional<QslLedgerResult> lookup_result(const Hash256& match_hash,
                                                     const QslLedgerInput& first,
                                                     const QslLedgerInput& second);

        // Append a non-qsl result (invalid, key_unavailable or stale).  A qsl
        // outcome is refused here; use record_production_result() so the
        // persistence ordering cannot be bypassed.
        void record_result(const Hash256& match_hash, const QslLedgerResult& result);

        // Append a qsl production result only after verifying that the QSL
        // record exists in `qsl_store`, recomputes to result.qsl_id, carries
        // this node's verified signature over its exact qsl bytes, and carries
        // this node's verified signature on every advisory digest in the
        // result.  Throws std::runtime_error when that persistence check fails.
        //
        // After the result is appended, pending work for `match_hash` is
        // complete: if the bucket has pending work for it, the bucket is
        // rewritten atomically (T53a) with that work line removed while other
        // pending work lines and all distinct results are preserved.  A
        // compaction failure is logged and leaves the work pending for a later
        // retry; the production result itself remains recorded.
        void record_production_result(const Hash256& match_hash,
                                      const QslLedgerResult& result,
                                      const QslRecordStore& qsl_store,
                                      const std::string& node_id,
                                      const crypto::KeyPair& node_key);

        // Verify that a qsl result's QSL record and own signatures are present
        // and valid.  Returns true only when the QSL and every listed advisory
        // are verified.  When the QSL itself is valid but some advisories lack
        // this node's signature, returns false and fills
        // `missing_advisory_digests`.  A missing, corrupt or mismatched QSL
        // returns false with `missing_advisory_digests` empty.
        static bool verify_persisted_qsl(const QslLedgerResult& result,
                                         const QslRecordStore& qsl_store,
                                         const std::string& node_id,
                                         const crypto::KeyPair& node_key,
                                         std::vector<std::string>* missing_advisory_digests,
                                         std::string* detail);

        // Decide what a cached result allows, given the current QSL store and
        // node identity.  Does not read the ledger.
        static QslLedgerSkipDecision evaluate_skip(const QslLedgerResult& result,
                                                   const QslRecordStore& qsl_store,
                                                   const std::string& node_id,
                                                   const crypto::KeyPair& node_key);

        // Look up and evaluate in one call.  No result returns action none.
        QslLedgerSkipDecision lookup_skip(const Hash256& match_hash,
                                          const QslLedgerInput& first,
                                          const QslLedgerInput& second,
                                          const QslRecordStore& qsl_store,
                                          const std::string& node_id,
                                          const crypto::KeyPair& node_key);

        // Rewrite one bucket or every existing bucket file with only its live
        // state: one latest result per exact input key and one coalesced
        // pending work line per match hash.  Duplicate results, completed work
        // and done lines are dropped; distinct production results are kept.
        // Rewrites are atomic (temp file plus rename).
        void compact_bucket(const Hash256& match_hash);
        void compact();

        QslLedgerStats stats() const;

    private:
        class Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif // DQVN_QSLLEDGER_H
