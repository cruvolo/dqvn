// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QslPublisher.h"

#include "ComponentState.h"
#include "Log.h"
#include "Message.h"
#include "Qsl.h"
#include "QslRecordStore.h"

#include "crypto/KeyPair.h"

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <chrono>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace dqvn
{

namespace
{

bool
has_unpublished_local(const QslRecord& record)
{
    for (const QslSignedByEntry& entry : record.signedBy) {
        if (entry.local && !entry.published)
            return true;
    }
    for (const QslAdvisoryRecord& advisory : record.advisories) {
        for (const QslSignedByEntry& entry : advisory.signedBy) {
            if (entry.local && !entry.published)
                return true;
        }
    }
    return false;
}

void
mark_local_published(QslRecord& record)
{
    for (QslSignedByEntry& entry : record.signedBy) {
        if (entry.local)
            entry.published = true;
    }
    for (QslAdvisoryRecord& advisory : record.advisories) {
        for (QslSignedByEntry& entry : advisory.signedBy) {
            if (entry.local)
                entry.published = true;
        }
    }
}

SignedByEntry
wire_signer(const QslSignedByEntry& entry)
{
    SignedByEntry wire;
    wire.id = entry.nodeId;
    wire.signature = entry.signature;
    wire.publicKeyFingerprint = entry.nodePublicKeyFingerprint;
    return wire;
}

} // namespace

class QslPublisher::Impl
{
public:
    Impl(boost::asio::io_context& io,
         const ComponentState& node,
         QslRecordStore& qsl_store,
         std::size_t max_signatures)
        : io_(io)
        , node_(node)
        , qsl_store_(qsl_store)
        , max_signatures_(max_signatures)
        , retry_timer_(io)
    {
    }

    ~Impl()
    {
        try {
            retry_timer_.cancel();
        } catch (const std::exception&) {
        }
    }

    void set_broadcast_sender(QslPublisher::BroadcastSender sender);
    bool enqueue(const QslRecord& record);
    std::size_t queue_unpublished();
    void publish_pending();

    boost::asio::io_context& io_;
    const ComponentState& node_;
    QslRecordStore& qsl_store_;
    std::size_t max_signatures_;
    QslPublisher::BroadcastSender sender_;
    boost::asio::steady_timer retry_timer_;
    bool timer_armed_ = false;
    std::set<std::string> pending_;
    QslPublisher::Stats stats_;

private:
    void attempt_publish();
    void arm_retry_timer();
    void on_retry_timer(const boost::system::error_code& ec);
};

void
QslPublisher::Impl::set_broadcast_sender(QslPublisher::BroadcastSender sender)
{
    sender_ = std::move(sender);
    if (!pending_.empty())
        attempt_publish();
}

bool
QslPublisher::Impl::enqueue(const QslRecord& record)
{
    const std::string& id = record.qslRecordId;
    if (id.empty()) {
        Log::warn() << "QslPublisher: refusing to queue a record with an empty id";
        stats_.build_errors++;
        return false;
    }
    if (pending_.count(id) != 0)
        return true;
    std::optional<QslRecord> stored;
    try {
        stored = qsl_store_.load(id);
    } catch (const std::exception& e) {
        Log::error() << "QslPublisher: cannot load QSL record " << id << ": "
                     << e.what();
        stats_.build_errors++;
        return false;
    }
    if (!stored) {
        Log::error() << "QslPublisher: refusing to queue missing QSL record " << id;
        stats_.build_errors++;
        return false;
    }
    if (!has_unpublished_local(*stored))
        return false;
    pending_.insert(id);
    attempt_publish();
    return true;
}

std::size_t
QslPublisher::Impl::queue_unpublished()
{
    stats_.queue_scans++;
    QslRecordScanResult scan;
    try {
        scan = qsl_store_.scan();
    } catch (const std::exception& e) {
        Log::error() << "QslPublisher: cannot scan the QSL store at "
                     << qsl_store_.directory() << ": " << e.what();
        stats_.build_errors++;
        return 0;
    }
    for (const QslRecordScanError& error : scan.corrupt) {
        Log::warn() << "QslPublisher: skipping corrupt QSL record " << error.path
                    << ": " << error.message;
    }
    std::size_t queued = 0;
    for (const QslRecord& record : scan.records) {
        if (!has_unpublished_local(record))
            continue;
        pending_.insert(record.qslRecordId);
        ++queued;
    }
    if (!pending_.empty())
        attempt_publish();
    return queued;
}

void
QslPublisher::Impl::publish_pending()
{
    attempt_publish();
}

void
QslPublisher::Impl::attempt_publish()
{
    if (pending_.empty()) {
        if (timer_armed_) {
            retry_timer_.cancel();
            timer_armed_ = false;
        }
        return;
    }
    if (!sender_)
        return;
    const std::shared_ptr<crypto::KeyPair> key = node_.keypair();
    if (!key) {
        Log::error() << "QslPublisher: node identity has no keypair; cannot publish";
        stats_.build_errors++;
        return;
    }
    bool retry = false;
    const std::vector<std::string> ids(pending_.begin(), pending_.end());
    for (const std::string& id : ids) {
        if (pending_.count(id) == 0)
            continue;
        std::optional<QslRecord> record;
        try {
            record = qsl_store_.load(id);
        } catch (const std::exception& e) {
            Log::error() << "QslPublisher: cannot load QSL record " << id << ": "
                         << e.what();
            stats_.build_errors++;
            pending_.erase(id);
            continue;
        }
        if (!record) {
            Log::warn() << "QslPublisher: QSL record " << id << " is missing; dropping "
                           "its pending publication";
            pending_.erase(id);
            continue;
        }
        if (!has_unpublished_local(*record)) {
            pending_.erase(id);
            continue;
        }
        std::string error;
        std::unique_ptr<QslPayload> payload =
            build_payload(*record, node_.id(), *key, &error, max_signatures_);
        if (!payload) {
            Log::error() << "QslPublisher: cannot build qsl_v1 for " << id << ": "
                         << error;
            stats_.build_errors++;
            pending_.erase(id);
            continue;
        }
        QslPublisher::BroadcastResult result =
            QslPublisher::BroadcastResult::failed;
        try {
            Message message(std::move(payload), node_);
            result = sender_(message);
        } catch (const std::exception& e) {
            Log::error() << "QslPublisher: cannot send qsl_v1 for " << id << ": "
                         << e.what();
            stats_.send_failures++;
            retry = true;
            continue;
        }
        if (result == QslPublisher::BroadcastResult::sent) {
            try {
                qsl_store_.update(id, mark_local_published);
            } catch (const std::exception& e) {
                Log::error() << "QslPublisher: sent qsl_v1 for " << id
                             << " but cannot record it as published: " << e.what();
                stats_.send_failures++;
                retry = true;
                continue;
            }
            pending_.erase(id);
            stats_.notices_sent++;
            Log::info() << "QslPublisher: sent qsl_v1 " << id;
        } else if (result == QslPublisher::BroadcastResult::no_peers) {
            Log::debug() << "QslPublisher: QSL record " << id
                         << " is waiting for a node peer";
        } else {
            Log::warn() << "QslPublisher: sending qsl_v1 " << id
                        << " failed; it stays queued";
            stats_.send_failures++;
            retry = true;
        }
    }
    if (pending_.empty()) {
        if (timer_armed_) {
            retry_timer_.cancel();
            timer_armed_ = false;
        }
    } else if (retry) {
        arm_retry_timer();
    } else if (timer_armed_) {
        retry_timer_.cancel();
        timer_armed_ = false;
    }
}

void
QslPublisher::Impl::arm_retry_timer()
{
    if (timer_armed_)
        return;
    retry_timer_.expires_after(std::chrono::seconds(1));
    timer_armed_ = true;
    retry_timer_.async_wait(
        std::bind(&Impl::on_retry_timer, this, std::placeholders::_1));
}

void
QslPublisher::Impl::on_retry_timer(const boost::system::error_code& ec)
{
    timer_armed_ = false;
    if (ec)
        return;
    try {
        attempt_publish();
    } catch (const std::exception& e) {
        Log::error() << "QslPublisher: retry failed: " << e.what();
    }
}

std::unique_ptr<QslPayload>
QslPublisher::build_payload(const QslRecord& record,
                            const std::string& node_id,
                            const crypto::KeyPair& node_key,
                            std::string* error,
                            std::size_t max_signatures)
{
    if (error)
        error->clear();
    if (max_signatures == 0) {
        if (error)
            *error = "max signatures must be at least 1";
        return nullptr;
    }
    if (node_id.empty()) {
        if (error)
            *error = "node id is empty";
        return nullptr;
    }
    if (record.rawQsl.empty()) {
        if (error)
            *error = "record has no raw qsl bytes";
        return nullptr;
    }
    QslRecordId record_id;
    try {
        record_id = qsl_record_id(record.qsl);
    } catch (const std::exception& e) {
        if (error)
            *error = std::string("qsl content is invalid: ") + e.what();
        return nullptr;
    }
    if (record.qslRecordId != record_id.hex) {
        if (error)
            *error = "record id does not equal the canonical qsl id";
        return nullptr;
    }

    auto payload = std::make_unique<QslPayload>();
    payload->id = record_id.wire;
    payload->qsl = record.qsl;
    payload->raw_qsl_json = record.rawQsl;

    const std::string node_fingerprint = node_key.fingerprint_wire();
    for (const QslSignedByEntry& entry : record.signedBy) {
        if (!entry.local)
            continue;
        if (entry.nodeId != node_id
            || entry.nodePublicKeyFingerprint != node_fingerprint)
            continue;
        if (!verify_qsl_signature(record.rawQsl, node_key, entry.signature)) {
            Log::warn() << "QslPublisher: ignoring an invalid local QSL signature on "
                        << record.qslRecordId;
            continue;
        }
        payload->signedBy.push_back(wire_signer(entry));
    }
    if (payload->signedBy.empty()) {
        if (error)
            *error = "no verified local QSL signature";
        return nullptr;
    }

    for (const QslAdvisoryRecord& advisory_record : record.advisories) {
        QslAdvisoryEntry entry;
        entry.advisory = advisory_record.advisory;
        for (const QslSignedByEntry& signer : advisory_record.signedBy) {
            if (!signer.local)
                continue;
            if (signer.nodeId != node_id
                || signer.nodePublicKeyFingerprint != node_fingerprint)
                continue;
            if (!verify_advisory_signature(record_id.wire,
                                           advisory_record.advisory,
                                           node_key,
                                           signer.signature)) {
                Log::warn() << "QslPublisher: ignoring an invalid local advisory "
                               "signature on "
                            << record.qslRecordId;
                continue;
            }
            entry.signedBy.push_back(wire_signer(signer));
        }
        if (!entry.signedBy.empty())
            payload->advisories.push_back(std::move(entry));
    }

    std::size_t signature_count = payload->signedBy.size();
    for (const QslAdvisoryEntry& advisory : payload->advisories)
        signature_count += advisory.signedBy.size();
    if (signature_count > max_signatures) {
        if (error) {
            *error = "payload carries " + std::to_string(signature_count)
                + " signatures, above maxQslSignatures "
                + std::to_string(max_signatures);
        }
        return nullptr;
    }

    const std::string validation = payload->validate();
    if (!validation.empty()) {
        if (error)
            *error = validation;
        return nullptr;
    }
    return payload;
}

QslPublisher::QslPublisher(boost::asio::io_context& io,
                           const ComponentState& node,
                           QslRecordStore& qsl_store,
                           std::size_t max_signatures)
    : impl_(std::make_unique<Impl>(io, node, qsl_store, max_signatures))
{
}

QslPublisher::~QslPublisher() = default;

void
QslPublisher::set_broadcast_sender(BroadcastSender sender)
{
    impl_->set_broadcast_sender(std::move(sender));
}

bool
QslPublisher::enqueue(const QslRecord& record)
{
    return impl_->enqueue(record);
}

std::size_t
QslPublisher::queue_unpublished()
{
    return impl_->queue_unpublished();
}

void
QslPublisher::publish_pending()
{
    impl_->publish_pending();
}

std::size_t
QslPublisher::pending_count() const
{
    return impl_->pending_.size();
}

const QslPublisher::Stats&
QslPublisher::stats() const
{
    return impl_->stats_;
}

} // namespace dqvn
