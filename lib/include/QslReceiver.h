// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// qsl_v1 inbound handling for nodes and clients (docs/m6-plan.md sections
// 9.2 and 10, DQ25, DQ28, T57, T57c, T59a): structural validation, canonical
// id recomputation, exact raw QSL signature verification, advisory signature
// verification, all-shard QSL storage, signature/advisory accumulation and
// merging, unknown-reason warnings and gossip-tuple deduplication.  Signatures
// are handled independently: a missing node key or invalid signature skips
// only that signer, leaving other valid signatures in the same frame to be
// stored.  The component queues the original message for the missing keys
// before/alongside this receiver; pending signatures are never persisted in
// QslRecordStore.  A client also requires at least one verified top-level QSL
// signature before accepting a frame into its record store.
//
// The receiver runs in the application layer after the connection has relayed
// the broadcast, the same order as the other broadcast handlers.  Its
// on_qsl_message() return value reports whether the frame produced at least
// one new verified signature or advisory gossip tuple (true), or produced none
// / was whole-frame malformed or invalid (false).  Skipped signers are logged
// at warn level.

#ifndef DQVN_QSLRECEIVER_H
#define DQVN_QSLRECEIVER_H

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace dqvn
{
    class ComponentState;
    class Message;
    class QslRecordStore;
    namespace crypto
    {
        class KeyPair;
    }

    class QslReceiver
    {
    public:
        // Resolve a node identity's public key.  Returns nullptr when the key
        // is not known; that signer's signature is skipped (counted invalid and
        // logged) without rejecting the other signatures in the frame, and is
        // not stored as pending.
        using NodeKeyResolver = std::function<std::shared_ptr<const crypto::KeyPair>(
            const std::string& node_id)>;

        struct Stats
        {
            uint64_t notices_received = 0;
            uint64_t notices_stored = 0;
            uint64_t signatures_verified = 0;
            uint64_t advisories_verified = 0;
            uint64_t signatures_pending = 0;
            uint64_t advisories_pending = 0;
            uint64_t duplicates = 0;
            uint64_t invalid = 0;
            uint64_t new_tuple_frames = 0;
            uint64_t unknown_reason_warnings = 0;
        };

        // Detail about one on_qsl_message() call, for callers that need more
        // than the gossip-tuple return value (the client acceptance decision).
        struct ReceiveReport
        {
            // True when at least one new verified signature or advisory tuple
            // was produced.
            bool new_tuple = false;
            // True when this call created or updated the record.
            bool stored = false;
            // Canonical QSL record id (64 lowercase hex digits) of the record
            // this frame names, when the payload and id were valid.
            std::string qslRecordId;
            // True for a whole-frame failure: malformed payload or advisory,
            // bad id or raw bytes, corrupt stored record, or store I/O error.
            // A frame within the protocol frame-size limit is never rejected
            // merely for carrying many signatures.
            bool whole_frame_rejected = false;
            // True when at least one top-level QSL signature verified (newly
            // or as an already-stored duplicate) during this call.
            bool qsl_signature_verified = false;
            // True when at least one advisory signature verified (newly or as
            // an already-stored duplicate) during this call.
            bool advisory_signature_verified = false;
            // Signers skipped during this call (missing key or bad signature).
            uint64_t invalid_signatures = 0;
        };

        static constexpr std::size_t kDefaultMaxRecentTuples = 4096;

        // `node` supplies the local identity (used for logs and its own key
        // resolver), `store` receives every verified record and must outlive
        // this object.  There is no signature-count bound here: a valid
        // qsl_v1 payload is processed as long as it fits within the protocol
        // frame limit, however many signatures it carries.  `max_recent_tuples`
        // bounds the in-memory seen set for invalid tuples (verified signatures
        // are persisted in the store).  `require_qsl_signature` rejects a frame
        // that has no verified top-level QSL signature (client acceptance rule).
        // `require_updated_at` rejects a frame with no positive payload
        // updatedAt (client local-envelope rule).
        QslReceiver(const ComponentState& node,
                    QslRecordStore& store,
                    NodeKeyResolver resolve_node_key,
                    std::size_t max_recent_tuples = kDefaultMaxRecentTuples,
                    bool require_qsl_signature = false,
                    bool require_updated_at = false);
        ~QslReceiver();

        QslReceiver(const QslReceiver&) = delete;
        QslReceiver& operator=(const QslReceiver&) = delete;

        // Process one validated incoming qsl_v1 message.  Returns true when
        // the frame produced at least one new verified signature or advisory
        // gossip tuple; false when it was wholly malformed or invalid, or its
        // valid entries were all duplicates.  Valid signatures are stored even
        // when other signers in the same frame are skipped.  When `report` is
        // non-null it receives the details of this call.
        bool on_qsl_message(const Message& msg);
        bool on_qsl_message(const Message& msg, ReceiveReport* report);

        const Stats& stats() const;

        // Number of recent invalid gossip tuples currently held.
        std::size_t recent_tuple_count() const;

        // True for advisory reasons this version understands.  An unknown
        // reason is logged at warn level and kept without action.
        static bool is_known_advisory_reason(const std::string& reason);

    private:
        class Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif // DQVN_QSLRECEIVER_H
