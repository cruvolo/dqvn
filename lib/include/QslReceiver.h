// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Node inbound qsl_v1 handling (docs/m6-plan.md section 9.2, DQ25, DQ28,
// T57, T57c): structural validation, canonical id recomputation, exact raw QSL
// signature verification, advisory signature verification, all-shard QSL
// storage, signature/advisory accumulation and merging, unknown-reason
// warnings and gossip-tuple deduplication.  Signatures are handled
// independently: a missing node key or invalid signature skips only that
// signer, leaving other valid signatures in the same frame to be stored.  The
// node queues the original message for the missing keys before/alongside this
// receiver; pending signatures are never persisted in QslRecordStore.
//
// The receiver runs in the node application layer after the connection has
// relayed the broadcast, the same order as the other broadcast handlers.  Its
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

        static constexpr std::size_t kDefaultMaxSignatures = 256;
        static constexpr std::size_t kDefaultMaxRecentTuples = 4096;

        // `node` supplies the local identity (used for logs and its own key
        // resolver), `store` receives every verified record and must outlive
        // this object.  `max_signatures` bounds one payload's total signature
        // count; `max_recent_tuples` bounds the in-memory seen set for invalid
        // tuples (verified signatures are persisted in the store).
        QslReceiver(const ComponentState& node,
                    QslRecordStore& store,
                    NodeKeyResolver resolve_node_key,
                    std::size_t max_signatures = kDefaultMaxSignatures,
                    std::size_t max_recent_tuples = kDefaultMaxRecentTuples);
        ~QslReceiver();

        QslReceiver(const QslReceiver&) = delete;
        QslReceiver& operator=(const QslReceiver&) = delete;

        // Process one validated incoming qsl_v1 message.  Returns true when
        // the frame produced at least one new verified signature or advisory
        // gossip tuple; false when it was wholly malformed or invalid, or its
        // valid entries were all duplicates.  Valid signatures are stored even
        // when other signers in the same frame are skipped.
        bool on_qsl_message(const Message& msg);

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
