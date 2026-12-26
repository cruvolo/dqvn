// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// QSL client delivery queue (docs/m6-plan.md sections 9.3 and 9.4, T58).
//
// Turns stored QSL records into local-envelope qsl_v1 frames for subscribed
// client connections, both live after a record change and by catch-up from a
// subscribeReq_v1.after cursor.  Each frame is originated and signed by the
// delivering node with a fresh header issuedAt and the record's stored
// updatedAt carried in the payload.  A record with more signatures than the
// configured maxQslSignatures is split across multiple frames carrying the same
// qsl id, body and updatedAt, so every signature is delivered within the bound.
// Catch-up returns superseded records too, filters inclusively on updatedAt >=
// after, and queues matching records in ascending (updatedAt, qsl id) order
// before live notifications.  Frames are sent one at a time per connection:
// the connection's write completion paces the next frame, applying backpressure
// without dropping middle records.

#ifndef DQVN_QSLDELIVERY_H
#define DQVN_QSLDELIVERY_H

#include <boost/asio/io_context.hpp>
#include <boost/system/error_code.hpp>

#include <WriteQueue.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace dqvn
{
    class ComponentState;
    class Message;
    class QslRecordStore;

    class QslDelivery
    {
    public:
        // Resolve the connection ids whose subscription patterns match one
        // callsign of a changed QSL record.
        using ConnectionLookup = std::function<std::set<uint64_t>(const std::string& callsign)>;

        // Send one frame on `conn_id` and invoke `on_write` when it has been
        // written or dropped.  Returns false when the connection is no longer
        // available (its queued frames are dropped).
        using Sender = std::function<bool(uint64_t conn_id,
                                          const Message& msg,
                                          WriteQueue::WriteCallback on_write)>;

        struct Stats
        {
            uint64_t live_frames_queued = 0;
            uint64_t catchup_frames_queued = 0;
            uint64_t frames_sent = 0;
            uint64_t send_failures = 0;
            uint64_t connections_dropped = 0;
        };

        // `node` supplies the local signing identity; `store` must outlive this
        // object.  `max_signatures` bounds the total signatures (QSL plus
        // advisory) in one delivered qsl_v1 frame; a larger stored record is
        // split across multiple frames preserving every signature.  Default
        // 256.  The delivery queue runs on the node's io_context mutator
        // thread.
        QslDelivery(boost::asio::io_context& io,
                    const ComponentState& node,
                    QslRecordStore& store,
                    ConnectionLookup connections_for_callsign,
                    std::size_t max_signatures = 256);
        ~QslDelivery();

        QslDelivery(const QslDelivery&) = delete;
        QslDelivery& operator=(const QslDelivery&) = delete;

        // Install the transport sender.  Live notifications queued before a
        // sender is installed wait until one is set.
        void set_sender(Sender sender);

        // Queue a live delivery of the stored record `qsl_record_id` to every
        // connection subscribed to either callsign, if the record changed.
        void on_record_changed(const std::string& qsl_record_id);

        // Queue all records matching `patterns` with updatedAt >= after
        // (after <= 0 means no filter) in ascending (updatedAt, qsl id) order.
        // May be followed by live deliveries to the same connection, which are
        // appended after this snapshot.
        void start_catchup(uint64_t conn_id,
                           const std::vector<std::string>& patterns,
                           int64_t after);

        // Drop all frames queued for a disconnected or resubscribed connection.
        void drop_connection(uint64_t conn_id);

        // Number of frames still queued (including one in flight) for a
        // connection.
        std::size_t queued_frame_count(uint64_t conn_id) const;

        const Stats& stats() const;

    private:
        class Impl;
        std::unique_ptr<Impl> impl_;
    };
}

#endif // DQVN_QSLDELIVERY_H
