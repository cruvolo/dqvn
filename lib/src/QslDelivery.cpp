// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QslDelivery.h"

#include "ComponentState.h"
#include "Log.h"
#include "Message.h"
#include "Qsl.h"
#include "QslRecordStore.h"
#include "Subscription.h"

#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <chrono>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <utility>

namespace dqvn
{

namespace
{

constexpr std::size_t kRetryDelayMs = 25;

SignedByEntry
wire_signer(const QslSignedByEntry& entry)
{
    SignedByEntry wire;
    wire.id = entry.nodeId;
    wire.signature = entry.signature;
    wire.publicKeyFingerprint = entry.nodePublicKeyFingerprint;
    return wire;
}

struct DeliveryChunk
{
    std::vector<SignedByEntry> signedBy;
    std::map<std::size_t, std::vector<SignedByEntry>> advisorySignedBy;
    std::size_t signature_count = 0;
};

// Build one or more client-delivery qsl_v1 payloads for `record`, each with at
// most `max_signatures` total QSL and advisory signatures.  Signatures beyond
// the bound are split across additional frames with the same qsl id, qsl body
// and updatedAt; later frames repeat the first QSL signature so every payload
// has a non-empty top-level signedBy array.  Receivers merge the frames by QSL
// id and deduplicate the repeated signature.
std::vector<std::shared_ptr<QslPayload>>
make_delivery_payloads(const QslRecord& record,
                       std::size_t max_signatures,
                       std::string& error)
{
    error.clear();
    if (max_signatures == 0) {
        error = "max signatures must be at least 1";
        return {};
    }
    if (record.rawQsl.empty()) {
        error = "record has no raw qsl bytes";
        return {};
    }
    QslRecordId record_id;
    try {
        record_id = qsl_record_id(record.qsl);
    } catch (const std::exception& e) {
        error = std::string("qsl content is invalid: ") + e.what();
        return {};
    }
    if (record.qslRecordId != record_id.hex) {
        error = "record id does not equal the canonical qsl id";
        return {};
    }
    if (record.signedBy.empty()) {
        error = "record has no verified QSL signatures";
        return {};
    }

    std::vector<DeliveryChunk> chunks;
    for (const QslSignedByEntry& entry : record.signedBy) {
        if (chunks.empty() || chunks.back().signature_count >= max_signatures)
            chunks.emplace_back();
        DeliveryChunk& chunk = chunks.back();
        chunk.signedBy.push_back(wire_signer(entry));
        chunk.signature_count++;
    }
    const SignedByEntry placeholder = chunks.front().signedBy.front();
    for (std::size_t advisory_index = 0;
         advisory_index < record.advisories.size(); ++advisory_index) {
        const QslAdvisoryRecord& advisory_record =
            record.advisories[advisory_index];
        for (const QslSignedByEntry& signer : advisory_record.signedBy) {
            if (chunks.back().signature_count >= max_signatures) {
                if (max_signatures < 2) {
                    error = "maxQslSignatures "
                        + std::to_string(max_signatures)
                        + " is too small to carry an advisory signature";
                    return {};
                }
                chunks.emplace_back();
                DeliveryChunk& fresh = chunks.back();
                fresh.signedBy.push_back(placeholder);
                fresh.signature_count = 1;
            }
            DeliveryChunk& chunk = chunks.back();
            chunk.advisorySignedBy[advisory_index].push_back(
                wire_signer(signer));
            chunk.signature_count++;
        }
    }

    std::vector<std::shared_ptr<QslPayload>> payloads;
    payloads.reserve(chunks.size());
    for (const DeliveryChunk& chunk : chunks) {
        auto payload = std::make_shared<QslPayload>();
        payload->id = record_id.wire;
        payload->qsl = record.qsl;
        payload->raw_qsl_json = record.rawQsl;
        payload->updatedAt = record.updatedAt;
        payload->signedBy = chunk.signedBy;
        for (const auto& item : chunk.advisorySignedBy) {
            if (item.second.empty())
                continue;
            QslAdvisoryEntry entry;
            entry.advisory = record.advisories[item.first].advisory;
            entry.signedBy = item.second;
            payload->advisories.push_back(std::move(entry));
        }
        const std::string validation =
            payload->validate_for_client_delivery();
        if (!validation.empty()) {
            error = validation;
            return {};
        }
        payloads.push_back(std::move(payload));
    }
    return payloads;
}

bool
matches_any_pattern(const std::vector<std::string>& patterns, const QslBody& qsl)
{
    for (const std::string& pattern : patterns) {
        if (callsign_matches_pattern(pattern, qsl.call1.callsign)
            || callsign_matches_pattern(pattern, qsl.call2.callsign)) {
            return true;
        }
    }
    return false;
}

} // namespace

class QslDelivery::Impl
{
public:
    Impl(boost::asio::io_context& io,
         const ComponentState& node,
         QslRecordStore& store,
         ConnectionLookup connections_for_callsign,
         std::size_t max_signatures)
        : io_(io)
        , node_(node)
        , store_(store)
        , connections_for_callsign_(std::move(connections_for_callsign))
        , max_signatures_(max_signatures)
    {
    }

    struct ConnectionQueue
    {
        explicit ConnectionQueue(boost::asio::io_context& io)
            : retry_timer(io)
        {
        }

        std::deque<std::shared_ptr<QslPayload>> frames;
        bool in_flight = false;
        bool retry_waiting = false;
        bool cancelled = false;
        boost::asio::steady_timer retry_timer;
    };

    void on_record_changed(const std::string& qsl_record_id);
    void start_catchup(uint64_t conn_id,
                       const std::vector<std::string>& patterns,
                       int64_t after);
    void drop_connection(uint64_t conn_id);
    std::size_t queued_frame_count(uint64_t conn_id) const;
    void pump_all();
    void pump(uint64_t conn_id, const std::shared_ptr<ConnectionQueue>& queue);
    void on_write(uint64_t conn_id,
                  const std::shared_ptr<ConnectionQueue>& queue,
                  const std::shared_ptr<QslPayload>& frame,
                  const boost::system::error_code& ec);
    void retry_later(uint64_t conn_id,
                     const std::shared_ptr<ConnectionQueue>& queue);
    void clear_queue(uint64_t conn_id,
                     const std::shared_ptr<ConnectionQueue>& queue);

    boost::asio::io_context& io_;
    const ComponentState& node_;
    QslRecordStore& store_;
    ConnectionLookup connections_for_callsign_;
    std::size_t max_signatures_;
    Sender sender_;
    std::map<uint64_t, std::shared_ptr<ConnectionQueue>> queues_;
    Stats stats_;
};

void
QslDelivery::Impl::on_record_changed(const std::string& qsl_record_id)
{
    std::optional<QslRecord> record;
    try {
        record = store_.load(qsl_record_id);
    } catch (const std::exception& e) {
        Log::error() << "QslDelivery: cannot load QSL record " << qsl_record_id
                     << ": " << e.what();
        return;
    }
    if (!record) {
        Log::warn() << "QslDelivery: QSL record " << qsl_record_id
                    << " disappeared before live delivery";
        return;
    }
    std::string error;
    const std::vector<std::shared_ptr<QslPayload>> payloads =
        make_delivery_payloads(*record, max_signatures_, error);
    if (payloads.empty()) {
        Log::error() << "QslDelivery: cannot build client payload for "
                     << qsl_record_id << ": " << error;
        return;
    }
    if (payloads.size() > 1) {
        Log::debug() << "QslDelivery: QSL " << qsl_record_id << " split into "
                     << payloads.size() << " frames of at most "
                     << max_signatures_ << " signature(s)";
    }
    std::set<uint64_t> connections;
    if (connections_for_callsign_) {
        const std::set<uint64_t> first =
            connections_for_callsign_(record->qsl.call1.callsign);
        const std::set<uint64_t> second =
            connections_for_callsign_(record->qsl.call2.callsign);
        connections.insert(first.begin(), first.end());
        connections.insert(second.begin(), second.end());
    }
    for (uint64_t conn_id : connections) {
        auto& queue = queues_[conn_id];
        if (!queue)
            queue = std::make_shared<ConnectionQueue>(io_);
        if (queue->cancelled)
            continue;
        for (const std::shared_ptr<QslPayload>& payload : payloads) {
            queue->frames.push_back(payload);
            stats_.live_frames_queued++;
        }
        pump(conn_id, queue);
    }
}

void
QslDelivery::Impl::start_catchup(uint64_t conn_id,
                                 const std::vector<std::string>& patterns,
                                 int64_t after)
{
    const QslRecordScanResult scan = store_.scan();
    for (const QslRecordScanError& error : scan.corrupt) {
        Log::warn() << "QslDelivery: skipping corrupt QSL record " << error.path
                    << ": " << error.message;
    }
    std::vector<const QslRecord*> matched;
    for (const QslRecord& record : scan.records) {
        if (after > 0 && record.updatedAt < after)
            continue;
        if (!matches_any_pattern(patterns, record.qsl))
            continue;
        matched.push_back(&record);
    }
    std::sort(matched.begin(), matched.end(),
              [](const QslRecord* a, const QslRecord* b) {
                  if (a->updatedAt != b->updatedAt)
                      return a->updatedAt < b->updatedAt;
                  return a->qslRecordId < b->qslRecordId;
              });

    auto& queue = queues_[conn_id];
    if (!queue)
        queue = std::make_shared<ConnectionQueue>(io_);
    if (queue->cancelled)
        return;

    std::size_t queued = 0;
    for (const QslRecord* record : matched) {
        std::string error;
        const std::vector<std::shared_ptr<QslPayload>> payloads =
            make_delivery_payloads(*record, max_signatures_, error);
        if (payloads.empty()) {
            Log::error() << "QslDelivery: cannot build catch-up payload for "
                         << record->qslRecordId << ": " << error;
            continue;
        }
        if (payloads.size() > 1) {
            Log::debug() << "QslDelivery: catch-up QSL " << record->qslRecordId
                         << " split into " << payloads.size()
                         << " frames of at most " << max_signatures_
                         << " signature(s)";
        }
        for (const std::shared_ptr<QslPayload>& payload : payloads) {
            queue->frames.push_back(payload);
            queued++;
        }
    }
    stats_.catchup_frames_queued += queued;
    Log::info() << "QslDelivery: connection " << conn_id << ": queued " << queued
                << " catch-up frame(s)"
                << (after > 0 ? " after " + std::to_string(after)
                              : std::string(" (no time filter)"));
    pump(conn_id, queue);
}

void
QslDelivery::Impl::drop_connection(uint64_t conn_id)
{
    const auto it = queues_.find(conn_id);
    if (it == queues_.end())
        return;
    const std::shared_ptr<ConnectionQueue> queue = it->second;
    queue->cancelled = true;
    queue->frames.clear();
    queue->retry_timer.cancel();
    queues_.erase(it);
    stats_.connections_dropped++;
    Log::debug() << "QslDelivery: dropped queued frames for connection " << conn_id;
}

std::size_t
QslDelivery::Impl::queued_frame_count(uint64_t conn_id) const
{
    const auto it = queues_.find(conn_id);
    if (it == queues_.end())
        return 0;
    return it->second->frames.size();
}

void
QslDelivery::Impl::pump_all()
{
    const std::map<uint64_t, std::shared_ptr<ConnectionQueue>> snapshot = queues_;
    for (const auto& entry : snapshot)
        pump(entry.first, entry.second);
}

void
QslDelivery::Impl::pump(uint64_t conn_id,
                        const std::shared_ptr<ConnectionQueue>& queue)
{
    if (queue->cancelled || queue->in_flight || queue->retry_waiting
        || queue->frames.empty()) {
        return;
    }
    if (!sender_) {
        Log::debug() << "QslDelivery: connection " << conn_id
                     << ": sender not installed; frames wait";
        return;
    }

    std::shared_ptr<QslPayload> frame;
    for (;;) {
        if (queue->frames.empty())
            return;
        frame = queue->frames.front();
        try {
            std::unique_ptr<MsgPayload> clone = frame->clone();
            auto message = std::make_unique<Message>(std::move(clone), node_, "*");
            queue->in_flight = true;
            const bool started = sender_(
                conn_id, *message,
                [this, conn_id, queue, frame](const boost::system::error_code& ec,
                                              std::size_t) {
                    on_write(conn_id, queue, frame, ec);
                });
            if (!started) {
                queue->in_flight = false;
                Log::debug() << "QslDelivery: connection " << conn_id
                             << " is gone; dropping queued frames";
                clear_queue(conn_id, queue);
            }
            return;
        } catch (const std::exception& e) {
            Log::error() << "QslDelivery: cannot build qsl_v1 for connection "
                         << conn_id << ": " << e.what();
            stats_.send_failures++;
            queue->in_flight = false;
            if (!queue->frames.empty() && queue->frames.front() == frame)
                queue->frames.pop_front();
        }
    }
}

void
QslDelivery::Impl::on_write(uint64_t conn_id,
                            const std::shared_ptr<ConnectionQueue>& queue,
                            const std::shared_ptr<QslPayload>& frame,
                            const boost::system::error_code& ec)
{
    queue->in_flight = false;
    if (queue->cancelled)
        return;
    if (!ec) {
        if (!queue->frames.empty() && queue->frames.front() == frame)
            queue->frames.pop_front();
        stats_.frames_sent++;
        pump(conn_id, queue);
        return;
    }
    if (ec == boost::asio::error::no_buffer_space) {
        retry_later(conn_id, queue);
        return;
    }
    Log::debug() << "QslDelivery: connection " << conn_id
                 << ": send failed (" << ec.message() << "); dropping queued frames";
    stats_.send_failures++;
    clear_queue(conn_id, queue);
}

void
QslDelivery::Impl::retry_later(uint64_t conn_id,
                               const std::shared_ptr<ConnectionQueue>& queue)
{
    if (queue->cancelled || queue->retry_waiting)
        return;
    queue->retry_waiting = true;
    queue->retry_timer.expires_after(std::chrono::milliseconds(kRetryDelayMs));
    queue->retry_timer.async_wait(
        [this, conn_id, queue](const boost::system::error_code& ec) {
            queue->retry_waiting = false;
            if (!ec && !queue->cancelled)
                pump(conn_id, queue);
        });
}

void
QslDelivery::Impl::clear_queue(uint64_t conn_id,
                               const std::shared_ptr<ConnectionQueue>& queue)
{
    queue->cancelled = true;
    queue->frames.clear();
    queue->retry_timer.cancel();
    queues_.erase(conn_id);
}

QslDelivery::QslDelivery(boost::asio::io_context& io,
                         const ComponentState& node,
                         QslRecordStore& store,
                         ConnectionLookup connections_for_callsign,
                         std::size_t max_signatures)
    : impl_(std::make_unique<Impl>(io,
                                   node,
                                   store,
                                   std::move(connections_for_callsign),
                                   max_signatures))
{
}

QslDelivery::~QslDelivery() = default;

void
QslDelivery::set_sender(Sender sender)
{
    impl_->sender_ = std::move(sender);
    impl_->pump_all();
}

void
QslDelivery::on_record_changed(const std::string& qsl_record_id)
{
    impl_->on_record_changed(qsl_record_id);
}

void
QslDelivery::start_catchup(uint64_t conn_id,
                           const std::vector<std::string>& patterns,
                           int64_t after)
{
    impl_->start_catchup(conn_id, patterns, after);
}

void
QslDelivery::drop_connection(uint64_t conn_id)
{
    impl_->drop_connection(conn_id);
}

std::size_t
QslDelivery::queued_frame_count(uint64_t conn_id) const
{
    return impl_->queued_frame_count(conn_id);
}

const QslDelivery::Stats&
QslDelivery::stats() const
{
    return impl_->stats_;
}

} // namespace dqvn
