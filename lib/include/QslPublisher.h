// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Node QSL publication queue (docs/m6-plan.md section 9.2, T56).
//
// The publisher turns a stored QslRecord into the node's own single-signature
// qsl_v1 notice, hands it to the transport, and marks this node's local
// signatures and advisories published only after the handoff.  Unpublished
// local attestations are durable in the QslRecordStore and are queued again on
// startup; a pending notice whose transport has no peer yet or that failed is
// retried without losing it.  A repeated local signature or advisory produces
// no second notice.

#ifndef DQVN_QSLPUBLISHER_H
#define DQVN_QSLPUBLISHER_H

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include <boost/asio/io_context.hpp>

namespace dqvn
{
    class ComponentState;
    class Message;
    class QslPayload;
    class QslRecordStore;
    struct QslRecord;
    namespace crypto
    {
        class KeyPair;
    }

    class QslPublisher
    {
    public:
        // What the transport did with one notice.
        enum class BroadcastResult
        {
            sent = 0,      // handed to at least one established node peer
            no_peers = 1,  // no node peer is connected yet
            failed = 2     // a transport failure; retry later
        };

        using BroadcastSender = std::function<BroadcastResult(const dqvn::Message&)>;

        struct Stats
        {
            uint64_t notices_sent = 0;
            uint64_t send_failures = 0;
            uint64_t build_errors = 0;
            uint64_t queue_scans = 0;
        };

        // The node supplies identity and keypair; `qsl_store` must outlive the
        // publisher and the publisher runs on the node's io_context mutator
        // thread.  `max_signatures` bounds the total signatures (QSL plus
        // advisory) in one outgoing notice; default 256.  No timer fires until
        // a sender is installed and a notice is pending.
        QslPublisher(boost::asio::io_context& io,
                     const ComponentState& node,
                     QslRecordStore& qsl_store,
                     std::size_t max_signatures = 256);
        ~QslPublisher();

        QslPublisher(const QslPublisher&) = delete;
        QslPublisher& operator=(const QslPublisher&) = delete;

        // Install the transport callback that broadcasts a qsl_v1 message to
        // established node peers.
        void set_broadcast_sender(BroadcastSender sender);

        // Queue the unpublished local attestations of `record`.  Returns true
        // when the record had at least one unpublished local signature or
        // advisory (whether newly queued or already pending).
        bool enqueue(const QslRecord& record);

        // Scan the QSL store and enqueue every record with an unpublished local
        // attestation.  Returns the number of records queued.
        std::size_t queue_unpublished();

        // Attempt to publish every pending notice now.
        void publish_pending();

        // Number of QSL record ids waiting for publication.
        std::size_t pending_count() const;

        const Stats& stats() const;

        // Build the qsl_v1 payload for `record`: only this node's verified
        // signatures, only advisories carrying one of this node's verified
        // signatures, exact raw qsl bytes preserved, and all per-side revisions
        // and advisory arrays included.  Returns nullptr and sets `error` when
        // the record has no usable local QSL signature, is malformed, or would
        // carry more than `max_signatures` total signatures.
        static std::unique_ptr<QslPayload> build_payload(const QslRecord& record,
                                                         const std::string& node_id,
                                                         const crypto::KeyPair& node_key,
                                                         std::string* error,
                                                         std::size_t max_signatures = 256);

    private:
        class Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif // DQVN_QSLPUBLISHER_H
