// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Match coordinator for the submission store mutator (docs/m6-plan.md section
// 8, DQ23, DQ24, T55).
//
// The coordinator receives the HashTree change observer's batched
// notifications, records durable pending work in the node-local QslLedger,
// selects revision and conflict candidates, invokes the QslBuilder/validator,
// persists the QSL record and this node's signature and advisory signatures,
// records the production result, and only then invokes the publication hook.
// A duplicate, rejected or no-op store write is never reported by HashTree, so
// it causes no work.  An observer exception is contained here and by HashTree,
// so an accepted submission is never failed by QSL work.
//
// Threading: every method runs on the node's io_context thread, which is the
// submission store's single mutator (DQ5).  No lock is taken and none is
// needed.  The HashTree, CallsignPubKeyStore, QslRecordStore, QslLedger and
// node keypair must outlive the coordinator.

#ifndef DQVN_MATCHCOORDINATOR_H
#define DQVN_MATCHCOORDINATOR_H

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "HashTree.h"

namespace dqvn
{
    class CallsignPubKeyStore;
    class QslLedger;
    class QslRecordStore;
    struct QslRecord;
    namespace crypto
    {
        class KeyPair;
    }

    class MatchCoordinator
    {
    public:
        // Called with the stored QSL record once its content, this node's
        // QSL/advisory signatures, and the ledger production result are all
        // durable.  The callback is the publish queue boundary: broadcast and
        // client delivery happen only from here.  Exceptions it throws are
        // logged and contained.
        using QslReadyCallback = std::function<void(const QslRecord& record)>;

        // Called with a callsign signing key fingerprint (wire form) when a
        // candidate pair cannot be validated because that key is not held.  A
        // node uses this to originate a keyReq_v1 for a key referenced by
        // stored submissions that arrived without a triggering wire message
        // (sync, import, startup reconciliation).  Exceptions are logged and
        // contained.
        using MissingCallsignKeyCallback =
            std::function<void(const std::string& fingerprint_wire)>;

        // Diagnostic counters for logs and tests.
        struct Stats
        {
            uint64_t notifications = 0;
            uint64_t match_hashes_checked = 0;
            uint64_t qsls_produced = 0;
            uint64_t validations_skipped = 0;
            uint64_t retry_queued = 0;
            uint64_t publish_notifications = 0;
            uint64_t errors = 0;
        };

        MatchCoordinator(HashTree& store,
                         CallsignPubKeyStore& callsign_keys,
                         QslRecordStore& qsl_store,
                         QslLedger& ledger,
                         std::string node_id,
                         const crypto::KeyPair& node_key);
        ~MatchCoordinator();

        MatchCoordinator(const MatchCoordinator&) = delete;
        MatchCoordinator& operator=(const MatchCoordinator&) = delete;

        // Install the publication hook; an empty function clears it.
        void set_qsl_ready_callback(QslReadyCallback callback);

        // Install the missing-callsign-key hook; an empty function clears it.
        void set_missing_callsign_key_callback(MissingCallsignKeyCallback callback);

        // Ask the missing-callsign-key hook for every fingerprint still
        // waiting in the retry queue.  A node calls this when a node peer
        // connection becomes available so requests deferred while no peer was
        // connected are sent.
        void request_pending_keys();

        // Full startup reconciliation before network traffic (DQ24, T55): drain
        // pending ledger work, visit every stored match hash through the
        // ledger's skip decisions, and finally queue any stored local
        // attestation not yet published.  Safe to call more than once.
        void run_startup_reconciliation();

        // A callsign signing key arrived.  Wake retryable match hashes that
        // were waiting for this fingerprint.
        void on_callsign_key_added(const std::string& fingerprint_wire);

        // Retry match hashes queued after a transient failure.
        void retry_pending();

        // Number of match hashes waiting for a key or a transient retry.
        std::size_t pending_retry_count() const;

        const Stats& stats() const;

    private:
        class Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif // DQVN_MATCHCOORDINATOR_H
