// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QslReceiver.h"

#include "ComponentState.h"
#include "Log.h"
#include "LruMap.h"
#include "Message.h"
#include "Qsl.h"
#include "QslRecordStore.h"
#include "Util.h"

#include "crypto/KeyPair.h"

#include <algorithm>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace dqvn
{

namespace
{

bool
same_signer_tuple(const QslSignedByEntry& a, const QslSignedByEntry& b)
{
    return a.nodeId == b.nodeId
        && a.signature == b.signature
        && a.nodePublicKeyFingerprint == b.nodePublicKeyFingerprint;
}

QslSignedByEntry
from_wire_signer(const SignedByEntry& entry)
{
    QslSignedByEntry out;
    out.nodeId = entry.id;
    out.signature = entry.signature;
    out.nodePublicKeyFingerprint = entry.publicKeyFingerprint;
    out.local = false;
    out.published = false;
    return out;
}

bool
contains_tuple(const std::vector<QslSignedByEntry>& entries,
               const QslSignedByEntry& wanted)
{
    for (const QslSignedByEntry& entry : entries) {
        if (same_signer_tuple(entry, wanted))
            return true;
    }
    return false;
}

bool
contains_notice(const QslRecord& record, const std::string& msg_id)
{
    for (const QslNotice& notice : record.notices) {
        if (notice.msgId == msg_id)
            return true;
    }
    return false;
}

std::size_t
find_advisory_record(const QslRecord& record, const QslAdvisory& advisory)
{
    std::string wanted;
    try {
        wanted = canonical_advisory_bytes(advisory);
    } catch (const std::exception&) {
        return record.advisories.size();
    }
    for (std::size_t i = 0; i < record.advisories.size(); ++i) {
        try {
            if (canonical_advisory_bytes(record.advisories[i].advisory) == wanted)
                return i;
        } catch (const std::exception&) {
        }
    }
    return record.advisories.size();
}

void
merge_verified(std::vector<QslSignedByEntry>& verified,
               std::vector<QslSignedByEntry>& pending,
               const QslSignedByEntry& entry)
{
    for (auto it = pending.begin(); it != pending.end();) {
        if (same_signer_tuple(*it, entry))
            it = pending.erase(it);
        else
            ++it;
    }
    if (!contains_tuple(verified, entry))
        verified.push_back(entry);
}

std::string
qsl_tuple_key(const QslSignedByEntry& entry)
{
    return "q:" + entry.nodeId + "|" + entry.nodePublicKeyFingerprint + "|"
        + entry.signature;
}

std::string
advisory_tuple_key(const std::string& advisory_digest_text,
                   const QslSignedByEntry& entry)
{
    return "a:" + advisory_digest_text + "|" + entry.nodeId + "|"
        + entry.nodePublicKeyFingerprint + "|" + entry.signature;
}

bool
is_known_reason_token(const std::string& reason)
{
    return reason == "revision_conflict";
}

struct RecordAssigner
{
    const QslRecord* source = nullptr;

    void operator()(QslRecord& target) const { target = *source; }
};

} // namespace

class QslReceiver::Impl
{
public:
    Impl(const ComponentState& node,
         QslRecordStore& store,
         QslReceiver::NodeKeyResolver resolve_node_key,
         std::size_t max_signatures,
         std::size_t max_recent_tuples,
         bool require_qsl_signature,
         bool require_updated_at)
        : node_(node)
        , store_(store)
        , resolve_key_(std::move(resolve_node_key))
        , max_signatures_(max_signatures)
        , require_qsl_signature_(require_qsl_signature)
        , require_updated_at_(require_updated_at)
        , recent_tuples_(max_recent_tuples)
    {
    }

    bool on_qsl_message(const Message& msg, QslReceiver::ReceiveReport* report);

    const ComponentState& node_;
    QslRecordStore& store_;
    QslReceiver::NodeKeyResolver resolve_key_;
    std::size_t max_signatures_;
    bool require_qsl_signature_;
    bool require_updated_at_;
    LruMap<std::string, uint8_t> recent_tuples_;
    QslReceiver::Stats stats_;

private:
    void remember_recent(const std::string& key);
    bool finish(QslReceiver::ReceiveReport& local,
                QslReceiver::ReceiveReport* report,
                uint64_t invalid_before,
                bool result);
    void reject(QslReceiver::ReceiveReport& local,
                const std::string& qsl_id,
                const std::string& why);
    void skip_signature(const std::string& qsl_id,
                        const std::string& key,
                        bool remember,
                        const std::string& why);
};

void
QslReceiver::Impl::remember_recent(const std::string& key)
{
    recent_tuples_.insert_or_assign(key, 1);
}

bool
QslReceiver::Impl::finish(QslReceiver::ReceiveReport& local,
                          QslReceiver::ReceiveReport* report,
                          uint64_t invalid_before,
                          bool result)
{
    local.new_tuple = result;
    local.invalid_signatures =
        local.whole_frame_rejected ? 0 : stats_.invalid - invalid_before;
    if (report)
        *report = local;
    return result;
}

void
QslReceiver::Impl::reject(QslReceiver::ReceiveReport& local,
                          const std::string& qsl_id,
                          const std::string& why)
{
    local.whole_frame_rejected = true;
    stats_.invalid++;
    Log::warn() << "QslReceiver: " << node_.id() << ": dropping qsl_v1"
                << (qsl_id.empty() ? std::string() : " " + qsl_id) << ": " << why;
}

void
QslReceiver::Impl::skip_signature(const std::string& qsl_id,
                                  const std::string& key,
                                  bool remember,
                                  const std::string& why)
{
    if (remember)
        remember_recent(key);
    stats_.invalid++;
    Log::warn() << "QslReceiver: " << node_.id()
                << ": skipping signature in qsl_v1"
                << (qsl_id.empty() ? std::string() : " " + qsl_id)
                << ": " << why;
}

bool
QslReceiver::Impl::on_qsl_message(const Message& msg,
                                  QslReceiver::ReceiveReport* report)
{
    const uint64_t invalid_before = stats_.invalid;
    QslReceiver::ReceiveReport local;
    stats_.notices_received++;
    if (msg.header().msgType != "qsl_v1") {
        reject(local, std::string(), "message type is " + msg.header().msgType);
        return finish(local, report, invalid_before, false);
    }
    const auto* typed = dynamic_cast<const QslPayload*>(&msg.payload());
    if (!typed) {
        reject(local, std::string(), "payload is not a QslPayload");
        return finish(local, report, invalid_before, false);
    }
    const QslPayload& payload = *typed;

    const QslValidationResult validation =
        validate_qsl_payload_json(payload.to_json(), require_updated_at_);
    if (!validation.ok()) {
        reject(local, std::string(), "invalid payload: " + validation.message());
        return finish(local, report, invalid_before, false);
    }
    QslRecordId computed;
    try {
        computed = qsl_record_id(payload.qsl);
    } catch (const std::exception& e) {
        reject(local, std::string(), std::string("cannot compute QSL id: ") + e.what());
        return finish(local, report, invalid_before, false);
    }
    if (payload.id != computed.wire) {
        reject(local, computed.hex,
               "transmitted id does not equal the canonical QSL id");
        return finish(local, report, invalid_before, false);
    }
    local.qslRecordId = computed.hex;

    std::string raw_qsl = payload.raw_qsl_json;
    if (raw_qsl.empty()) {
        const std::vector<uint8_t>& bytes = msg.payload_bytes();
        const std::string text(bytes.begin(), bytes.end());
        try {
            raw_qsl = extract_qsl_raw_json(text);
        } catch (const std::exception& e) {
            reject(local, computed.hex,
                   std::string("cannot extract raw qsl bytes: ") + e.what());
            return finish(local, report, invalid_before, false);
        }
    }
    try {
        const nlohmann::json raw_json = nlohmann::json::parse(raw_qsl);
        if (canonical_qsl_bytes(raw_json) != canonical_qsl_bytes(payload.qsl)) {
            reject(local, computed.hex,
                   "raw qsl bytes do not describe the parsed qsl object");
            return finish(local, report, invalid_before, false);
        }
    } catch (const std::exception& e) {
        reject(local, computed.hex,
               std::string("raw qsl bytes are invalid: ") + e.what());
        return finish(local, report, invalid_before, false);
    }

    std::size_t signature_count = payload.signedBy.size();
    for (const QslAdvisoryEntry& advisory : payload.advisories)
        signature_count += advisory.signedBy.size();
    if (signature_count > max_signatures_) {
        reject(local, computed.hex,
               "payload carries " + std::to_string(signature_count)
                   + " signatures, above the bound of "
                   + std::to_string(max_signatures_));
        return finish(local, report, invalid_before, false);
    }

    std::optional<QslRecord> existing;
    try {
        existing = store_.load(computed.hex);
    } catch (const std::exception& e) {
        reject(local, computed.hex,
               std::string("cannot load stored record: ") + e.what());
        return finish(local, report, invalid_before, false);
    }
    if (existing && existing->rawQsl != raw_qsl) {
        reject(local, computed.hex,
               "raw qsl bytes differ from the stored record's raw bytes");
        return finish(local, report, invalid_before, false);
    }

    struct QslOp
    {
        QslSignedByEntry entry;
        bool verified = false;
        bool new_tuple = false;
    };
    struct AdvisoryOp
    {
        QslAdvisory advisory;
        QslSignedByEntry entry;
        bool verified = false;
        bool new_tuple = false;
    };
    std::vector<QslOp> qsl_ops;
    std::vector<AdvisoryOp> advisory_ops;
    bool any_new_tuple = false;
    bool top_level_verified = false;
    bool advisory_verified = false;
    std::set<std::string> frame_seen;

    for (const SignedByEntry& wire : payload.signedBy) {
        const QslSignedByEntry entry = from_wire_signer(wire);
        const std::string key = qsl_tuple_key(entry);
        if (!frame_seen.insert(key).second) {
            stats_.duplicates++;
            continue;
        }
        const bool was_verified = existing
            && contains_tuple(existing->signedBy, entry);
        if (was_verified) {
            top_level_verified = true;
            stats_.duplicates++;
            continue;
        }
        std::shared_ptr<const crypto::KeyPair> key_pair;
        try {
            key_pair = resolve_key_ ? resolve_key_(entry.nodeId) : nullptr;
        } catch (const std::exception& e) {
            Log::warn() << "QslReceiver: node key lookup for " << entry.nodeId
                        << " failed: " << e.what();
            key_pair = nullptr;
        }
        if (!key_pair) {
            skip_signature(computed.hex, key, false,
                           "unknown node key for signer " + entry.nodeId
                               + " (fingerprint "
                               + entry.nodePublicKeyFingerprint + ")");
            continue;
        }
        if (key_pair->fingerprint_wire() != entry.nodePublicKeyFingerprint) {
            skip_signature(computed.hex, key, true,
                           "node " + entry.nodeId + " (fingerprint "
                               + entry.nodePublicKeyFingerprint
                               + ") signature fingerprint does not match the "
                                 "resolved key");
            continue;
        }
        if (!verify_qsl_signature(raw_qsl, *key_pair, entry.signature)) {
            skip_signature(computed.hex, key, true,
                           "invalid QSL signature from node " + entry.nodeId
                               + " (fingerprint "
                               + entry.nodePublicKeyFingerprint + ")");
            continue;
        }
        top_level_verified = true;
        QslOp op;
        op.entry = entry;
        op.verified = true;
        op.new_tuple = !recent_tuples_.contains(key);
        qsl_ops.push_back(op);
        if (op.new_tuple)
            any_new_tuple = true;
        stats_.signatures_verified++;
    }

    for (const QslAdvisoryEntry& advisory_entry : payload.advisories) {
        const QslAdvisory& advisory = advisory_entry.advisory;
        if (!is_known_reason_token(advisory.reason)) {
            stats_.unknown_reason_warnings++;
            Log::warn() << "QslReceiver: qsl " << computed.hex
                        << " carries unknown advisory reason \"" << advisory.reason
                        << "\"; keeping it without action";
        }
        std::string advisory_digest_text;
        try {
            advisory_digest_text = advisory_digest(advisory);
        } catch (const std::exception& e) {
            reject(local, computed.hex,
                   std::string("invalid advisory: ") + e.what());
            return finish(local, report, invalid_before, false);
        }
        const QslAdvisoryRecord* existing_advisory = nullptr;
        if (existing) {
            const std::size_t index = find_advisory_record(*existing, advisory);
            if (index < existing->advisories.size())
                existing_advisory = &existing->advisories[index];
        }
        for (const SignedByEntry& wire : advisory_entry.signedBy) {
            const QslSignedByEntry entry = from_wire_signer(wire);
            const std::string key = advisory_tuple_key(advisory_digest_text, entry);
            if (!frame_seen.insert(key).second) {
                stats_.duplicates++;
                continue;
            }
            const bool was_verified = existing_advisory
                && contains_tuple(existing_advisory->signedBy, entry);
            if (was_verified) {
                advisory_verified = true;
                stats_.duplicates++;
                continue;
            }
            std::shared_ptr<const crypto::KeyPair> key_pair;
            try {
                key_pair = resolve_key_ ? resolve_key_(entry.nodeId) : nullptr;
            } catch (const std::exception& e) {
                Log::warn() << "QslReceiver: node key lookup for " << entry.nodeId
                            << " failed: " << e.what();
                key_pair = nullptr;
            }
            if (!key_pair) {
                skip_signature(computed.hex, key, false,
                               "unknown node key for advisory signer "
                                   + entry.nodeId + " (fingerprint "
                                   + entry.nodePublicKeyFingerprint + ")");
                continue;
            }
            if (key_pair->fingerprint_wire() != entry.nodePublicKeyFingerprint) {
                skip_signature(computed.hex, key, true,
                               "node " + entry.nodeId + " (fingerprint "
                                   + entry.nodePublicKeyFingerprint
                                   + ") advisory signature fingerprint does not "
                                     "match the resolved key");
                continue;
            }
            if (!verify_advisory_signature(
                    computed.wire, advisory, *key_pair, entry.signature)) {
                skip_signature(computed.hex, key, true,
                               "invalid advisory signature from node "
                                   + entry.nodeId + " (fingerprint "
                                   + entry.nodePublicKeyFingerprint + ")");
                continue;
            }
            advisory_verified = true;
            AdvisoryOp op;
            op.advisory = advisory;
            op.entry = entry;
            op.verified = true;
            op.new_tuple = !recent_tuples_.contains(key);
            advisory_ops.push_back(op);
            if (op.new_tuple)
                any_new_tuple = true;
            stats_.advisories_verified++;
        }
    }

    local.qsl_signature_verified = top_level_verified;
    local.advisory_signature_verified = advisory_verified;
    if (require_qsl_signature_ && !top_level_verified) {
        Log::warn() << "QslReceiver: " << node_.id() << ": not accepting qsl_v1 "
                    << msg.header().msgId << " (" << computed.hex
                    << "): no verified QSL signature";
        return finish(local, report, invalid_before, false);
    }
    if (qsl_ops.empty() && advisory_ops.empty()) {
        // Nothing new verified: all entries were duplicates, invalid, or had
        // missing keys.  Do not create or update a record.
        return finish(local, report, invalid_before, false);
    }

    const int64_t received_at = now();
    QslRecord record;
    const bool created = !existing.has_value();
    if (existing)
        record = *existing;
    else {
        record.recordVersion = QslRecord::kCurrentRecordVersion;
        record.qslRecordId = computed.hex;
        record.qsl = payload.qsl;
        record.rawQsl = raw_qsl;
        record.firstSeenAt = received_at;
        record.updatedAt = received_at;
    }

    for (const QslOp& op : qsl_ops) {
        merge_verified(record.signedBy, record.pendingSignedBy, op.entry);
    }
    for (const AdvisoryOp& op : advisory_ops) {
        std::size_t index = find_advisory_record(record, op.advisory);
        if (index == record.advisories.size()) {
            QslAdvisoryRecord fresh;
            fresh.advisory = op.advisory;
            record.advisories.push_back(fresh);
            index = record.advisories.size() - 1;
        }
        QslAdvisoryRecord& advisory_record = record.advisories[index];
        merge_verified(advisory_record.signedBy,
                       advisory_record.pendingSignedBy,
                       op.entry);
    }

    const bool notice_present = existing
        && contains_notice(*existing, msg.header().msgId);
    if (!notice_present) {
        QslNotice notice;
        notice.msgId = msg.header().msgId;
        notice.sourceNodeId = msg.header().src;
        notice.issuedAt = msg.header().issuedAt;
        notice.updatedAt = payload.updatedAt;
        notice.receivedAt = received_at;
        record.notices.push_back(notice);
    }
    if (received_at > record.updatedAt)
        record.updatedAt = received_at;

    try {
        if (created)
            store_.create(record);
        else
            store_.update(computed.hex, RecordAssigner{&record});
    } catch (const std::exception& e) {
        local.whole_frame_rejected = true;
        Log::error() << "QslReceiver: cannot store qsl " << computed.hex << ": "
                     << e.what();
        stats_.invalid++;
        return finish(local, report, invalid_before, false);
    }
    local.stored = true;

    if (!notice_present)
        stats_.notices_stored++;
    const uint64_t skipped = stats_.invalid - invalid_before;
    if (skipped > 0) {
        Log::info() << "QslReceiver: " << node_.id()
                    << ": stored partial qsl " << computed.hex << " ("
                    << qsl_ops.size() << " QSL signature(s), "
                    << advisory_ops.size() << " advisory signature(s); skipped "
                    << skipped << " invalid/missing signature(s))";
    } else {
        Log::debug() << "QslReceiver: " << node_.id() << ": stored qsl "
                     << computed.hex << " (" << qsl_ops.size()
                     << " QSL signature(s), " << advisory_ops.size()
                     << " advisory signature(s))";
    }
    if (any_new_tuple) {
        stats_.new_tuple_frames++;
        return finish(local, report, invalid_before, true);
    }
    return finish(local, report, invalid_before, false);
}

bool
QslReceiver::is_known_advisory_reason(const std::string& reason)
{
    return is_known_reason_token(reason);
}

QslReceiver::QslReceiver(const ComponentState& node,
                         QslRecordStore& store,
                         NodeKeyResolver resolve_node_key,
                         std::size_t max_signatures,
                         std::size_t max_recent_tuples,
                         bool require_qsl_signature,
                         bool require_updated_at)
    : impl_(std::make_unique<Impl>(node,
                                   store,
                                   std::move(resolve_node_key),
                                   max_signatures,
                                   max_recent_tuples,
                                   require_qsl_signature,
                                   require_updated_at))
{
}

QslReceiver::~QslReceiver() = default;

bool
QslReceiver::on_qsl_message(const Message& msg)
{
    return impl_->on_qsl_message(msg, nullptr);
}

bool
QslReceiver::on_qsl_message(const Message& msg, ReceiveReport* report)
{
    return impl_->on_qsl_message(msg, report);
}

const QslReceiver::Stats&
QslReceiver::stats() const
{
    return impl_->stats_;
}

std::size_t
QslReceiver::recent_tuple_count() const
{
    return impl_->recent_tuples_.size();
}

} // namespace dqvn
