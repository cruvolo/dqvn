// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include "ClientKeyRuntime.h"

#include <CallsignKeyStore.h>
#include <ClientCache.h>
#include <ComponentState.h>
#include <Identity.h>
#include <KeyCache.h>
#include <Log.h>
#include <Message.h>
#include <PeerCache.h>
#include <ProtocolErrors.h>
#include <Qsl.h>
#include <QslCursorStore.h>
#include <QslLinker.h>
#include <QslReceiver.h>
#include <QslRecordStore.h>
#include <QsoRecordStore.h>
#include <Util.h>

#include <crypto/KeyPair.h>

#include <algorithm>
#include <exception>
#include <optional>
#include <utility>

namespace dqvn_client
{

namespace
{

std::string
json_compact_for_log(const nlohmann::json& value)
{
    try {
        return value.dump(-1, ' ', false,
                          nlohmann::json::error_handler_t::replace);
    } catch (const std::exception&) {
        return "<unprintable>";
    }
}

std::string
join_keys(const std::vector<dqvn::KeyIdentifier>& keys)
{
    std::string text;
    for (const dqvn::KeyIdentifier& key : keys) {
        if (!text.empty())
            text += ", ";
        text += key.key_string();
    }
    return text;
}

bool
is_key_control_type(const std::string& type)
{
    return type == "keyReq_v1" || type == "keyResp_v1" || type == "error_v1";
}

void
append_missing_key(std::vector<dqvn::KeyIdentifier>& missing,
                   const dqvn::KeyIdentifier& key)
{
    if (!key.is_valid())
        return;
    for (dqvn::KeyIdentifier& existing : missing) {
        if (existing.type != key.type)
            continue;
        const bool same_id =
            !existing.id.empty() && !key.id.empty() && existing.id == key.id;
        const bool same_fingerprint =
            !existing.fingerprint.empty() && !key.fingerprint.empty()
            && existing.fingerprint == key.fingerprint;
        if (!same_id && !same_fingerprint)
            continue;
        if (existing.fingerprint.empty() && !key.fingerprint.empty())
            existing.fingerprint = key.fingerprint;
        if (existing.id.empty() && !key.id.empty())
            existing.id = key.id;
        return;
    }
    missing.push_back(key);
}

}

void
ClientKeyRuntime::KeyNotifier::notify(const std::string& type_name,
                                      const std::string& id,
                                      const std::string& fingerprint)
{
    const std::optional<dqvn::KeyIdentifier::Type> type =
        dqvn::KeyIdentifier::type_from_token(type_name);
    if (!type)
        return;
    dqvn::KeyIdentifier key;
    key.type = *type;
    key.id = id;
    key.fingerprint = fingerprint;
    if (!key.is_valid())
        return;
    dqvn::Log::debug() << "client key query: " << type_name << " key "
                       << key.key_string() << " added from a cache";
    if (suppress || pending == nullptr)
        return;
    const std::size_t resolved = pending->notify_key_available(key);
    if (resolved > 0) {
        dqvn::Log::info() << "client key query: " << type_name << " key "
                          << key.key_string() << " released " << resolved
                          << " pending message(s)";
    }
}

void
ClientKeyRuntime::KeyNotifier::on_node_key_added(const std::string& id,
                                                 const std::string& fingerprint)
{
    notify("node", id, fingerprint);
}

void
ClientKeyRuntime::KeyNotifier::on_client_key_added(const std::string& id,
                                                   const std::string& fingerprint)
{
    notify("client", id, fingerprint);
}

ClientKeyRuntime::ClientKeyRuntime(
    boost::asio::io_context& io,
    const dqvn::ComponentState& self,
    const std::string& network,
    const std::string& qsls_dir,
    const std::string& qsos_dir,
    std::size_t max_messages,
    std::chrono::seconds timeout,
    dqvn::PeerCache& peer_cache,
    dqvn::ClientCache& client_cache,
    dqvn::CallsignKeyStore* callsign_keys,
    dqvn::OutboundConnectionManager& manager,
    LocalHandler local_handler)
    : self_(self)
    , network_(network)
    , peer_cache_(peer_cache)
    , client_cache_(client_cache)
    , manager_(manager)
    , local_handler_(std::move(local_handler))
    , key_handler_(dqvn::KeyQueryHandler::Role::client,
                   self,
                   network,
                   peer_cache,
                   client_cache,
                   nullptr,
                   callsign_keys)
    , pending_(io,
               self,
               std::bind(&ClientKeyRuntime::send_key_request,
                         this,
                         std::placeholders::_1),
               max_messages,
               timeout,
               std::bind(&ClientKeyRuntime::on_pending_dequeue,
                         this,
                         std::placeholders::_1))
{
    qsl_store_ = std::make_unique<dqvn::QslRecordStore>(qsls_dir);
    qso_store_ = std::make_unique<dqvn::QsoRecordStore>(qsos_dir);
    qsl_cursor_store_ = std::make_unique<dqvn::QslCursorStore>(qsls_dir);
    qsl_linker_ =
        std::make_unique<dqvn::QslLinker>(*qso_store_, *qsl_store_);
    qsl_receiver_ = std::make_unique<dqvn::QslReceiver>(
        self_,
        *qsl_store_,
        std::bind(&ClientKeyRuntime::resolve_identity_key,
                  this,
                  std::placeholders::_1),
        true,
        true);

    notifier_.pending = &pending_;
    peer_cache_.set_key_added_callback(
        std::bind(&KeyNotifier::on_node_key_added,
                  &notifier_,
                  std::placeholders::_1,
                  std::placeholders::_2));
    client_cache_.set_key_added_callback(
        std::bind(&KeyNotifier::on_client_key_added,
                  &notifier_,
                  std::placeholders::_1,
                  std::placeholders::_2));
    dqvn::Log::info() << "client key query: pending message queue: up to "
                      << pending_.max_messages() << " messages, timeout "
                      << pending_.timeout().count() << "s";
}

ClientKeyRuntime::~ClientKeyRuntime()
{
    peer_cache_.set_key_added_callback(nullptr);
    client_cache_.set_key_added_callback(nullptr);
}

void
ClientKeyRuntime::on_disconnect(const std::string& reason)
{
    const std::size_t dropped = pending_.clear(reason);
    if (dropped > 0) {
        dqvn::Log::info() << "client key query: dropped " << dropped
                          << " pending message(s) after disconnect: " << reason;
    }
}

std::size_t
ClientKeyRuntime::pending_count() const
{
    return pending_.size();
}

const dqvn::PendingMessageQueue&
ClientKeyRuntime::pending_queue() const
{
    return pending_;
}

void
ClientKeyRuntime::set_qsl_accepted_handler(QslAcceptedHandler handler)
{
    qsl_accepted_handler_ = std::move(handler);
}

bool
ClientKeyRuntime::send_key_request(const dqvn::Message& msg)
{
    try {
        manager_.send_message(msg);
        return true;
    } catch (const std::exception& e) {
        dqvn::Log::error() << "client key query: error sending "
                           << msg.header().msgType << " "
                           << msg.header().msgId << ": "
                           << dqvn::sanitize_utf8(e.what());
        return false;
    } catch (...) {
        dqvn::Log::error() << "client key query: error sending "
                           << msg.header().msgType << " "
                           << msg.header().msgId
                           << ": unknown exception";
        return false;
    }
}

void
ClientKeyRuntime::handle_message(
    const dqvn::Message& msg,
    const dqvn::EstablishedMessageHandler::Reply& reply)
{
    const std::string& type = msg.header().msgType;
    if (type == "keyReq_v1") {
        handle_key_req(msg, reply);
        return;
    }
    if (type == "keyResp_v1") {
        handle_key_resp(msg);
        return;
    }
    if (type == "error_v1") {
        if (!handle_key_query_error(msg))
            local_handler_(msg);
        return;
    }
    process_local_message(msg, false, std::string());
}

void
ClientKeyRuntime::handle_key_req(
    const dqvn::Message& msg,
    const dqvn::EstablishedMessageHandler::Reply& reply)
{
    const auto& request =
        static_cast<const dqvn::KeyReqPayload&>(msg.payload());
    dqvn::KeyQueryHandler::LookupResult result;
    try {
        result = key_handler_.build_key_response(msg.header().msgId, request);
    } catch (const std::exception& e) {
        result.error_num = dqvn::ERR_INTERNAL;
        result.reason = std::string("key lookup failed: ") + e.what();
    }
    if (result.found) {
        auto payload = std::make_unique<dqvn::KeyRespPayload>(result.payload);
        if (!reply.send_routed
            || !reply.send_routed(msg, std::move(payload))) {
            dqvn::Log::warn() << "client: could not send keyResp_v1 for "
                                 "keyReq_v1 " << msg.header().msgId << " from "
                              << msg.header().src;
        } else {
            dqvn::Log::info() << "client: answered keyReq_v1 "
                              << msg.header().msgId << " from "
                              << msg.header().src;
        }
        return;
    }
    const int error_num = result.error_num != 0
        ? result.error_num : dqvn::ERR_KEY_UNAVAILABLE;
    const std::string reason = result.reason.empty()
        ? std::string("key unavailable") : result.reason;
    if (!reply.send_routed_error
        || !reply.send_routed_error(msg, error_num, reason)) {
        dqvn::Log::warn() << "client: could not send error_v1 (err="
                          << error_num << ") for keyReq_v1 "
                          << msg.header().msgId << " from "
                          << msg.header().src;
    } else {
        dqvn::Log::info() << "client: keyReq_v1 " << msg.header().msgId
                          << " from " << msg.header().src
                          << " unavailable (err=" << error_num << "): "
                          << reason;
    }
}

void
ClientKeyRuntime::handle_key_resp(const dqvn::Message& msg)
{
    const bool old_suppress = notifier_.suppress;
    notifier_.suppress = true;
    const dqvn::KeyQueryHandler::ResponseResult result =
        key_handler_.handle_key_response(msg, pending_.key_query_manager());
    notifier_.suppress = old_suppress;
    if (result.status != dqvn::KeyQueryHandler::ResponseStatus::kAccepted)
        return;
    dqvn::Log::debug() << "client: handled keyResp_v1 " << msg.header().msgId
                       << " from " << msg.header().src << " for "
                       << result.key.type_token() << " key "
                       << result.key.key_string();
}

bool
ClientKeyRuntime::handle_key_query_error(const dqvn::Message& msg)
{
    const auto& err = static_cast<const dqvn::ErrorPayload&>(msg.payload());
    if (!pending_.key_query_manager().on_error(err.inResponseTo,
                                                err.errorNum,
                                                err.errorMsg)) {
        return false;
    }
    dqvn::Log::info() << "client key query: error_v1 " << err.inResponseTo
                      << " matched an outstanding keyReq_v1 (err="
                      << err.errorNum << "): "
                      << dqvn::sanitize_utf8(err.errorMsg);
    return true;
}

void
ClientKeyRuntime::on_pending_dequeue(const dqvn::PendingDequeue& event)
{
    const dqvn::Message& msg = event.entry.message;
    dqvn::Log::debug() << "client key query: processing dequeued "
                       << msg.header().msgType << " " << msg.header().msgId;
    process_local_message(msg, event.final_attempt, event.detail);
}

void
ClientKeyRuntime::process_local_message(const dqvn::Message& msg,
                                        bool final_attempt,
                                        const std::string& detail)
{
    const std::string& type = msg.header().msgType;
    if (is_key_control_type(type)) {
        local_handler_(msg);
        return;
    }

    const std::vector<dqvn::KeyIdentifier> missing = scan_missing_keys(msg);
    if (type != "qsl_v1") {
        if (!missing.empty()) {
            if (!final_attempt) {
                enqueue_local_message(msg, missing);
                return;
            }
            std::string why = "missing key(s) " + join_keys(missing);
            if (!detail.empty())
                why += " (" + detail + ")";
            dqvn::Log::warn() << "client: " << type << " "
                              << msg.header().msgId << " from "
                              << msg.header().src
                              << " failed validation: " << why << "; dropped";
            return;
        }
        if (!verify_originator(msg))
            return;
        local_handler_(msg);
        return;
    }

    // A qsl_v1 is handled per signer (T57c, #112).  With missing keys the
    // whole original message is queued for key queries while any signatures
    // already verifiable are stored immediately; the missing signers are
    // skipped and the valid subset stays.  The frame envelope still has to
    // authenticate against its originator before its QSL is ingested.
    const std::string& src = msg.header().src;
    const bool origin_missing = !src.empty() && src != self_.id()
        && resolve_identity_key(src) == nullptr;
    const bool has_missing = !missing.empty();
    if (has_missing && !final_attempt) {
        enqueue_local_message(msg, missing);
        if (origin_missing)
            return;
    }

    if (origin_missing) {
        std::string why = "missing key(s) " + join_keys(missing);
        if (!detail.empty())
            why += " (" + detail + ")";
        dqvn::Log::warn() << "client: qsl_v1 " << msg.header().msgId
                          << " from " << src << " failed validation: " << why
                          << "; dropped";
        return;
    }
    if (!verify_originator(msg))
        return;

    const bool accepted = ingest_qsl_message(msg);
    if (has_missing && final_attempt && !accepted) {
        std::string why = "missing key(s) " + join_keys(missing);
        if (!detail.empty())
            why += " (" + detail + ")";
        dqvn::Log::warn() << "client: qsl_v1 " << msg.header().msgId
                          << " from " << src << " failed validation: " << why
                          << "; dropped";
        return;
    }
    if (accepted)
        local_handler_(msg);
}

void
ClientKeyRuntime::enqueue_local_message(
    const dqvn::Message& msg,
    const std::vector<dqvn::KeyIdentifier>& missing)
{
    dqvn::QueuedMessage queued(msg, 0, false, std::string(), missing);
    const dqvn::PendingMessageQueue::EnqueueResult result =
        pending_.enqueue(std::move(queued));
    if (result == dqvn::PendingMessageQueue::EnqueueResult::kDuplicate) {
        dqvn::Log::debug() << "client: " << msg.header().msgType << " "
                           << msg.header().msgId
                           << " repeats a queued message; not queued twice";
        return;
    }
    if (result == dqvn::PendingMessageQueue::EnqueueResult::kRejected) {
        dqvn::Log::warn() << "client: rejected queued "
                          << msg.header().msgType << " "
                          << msg.header().msgId << " from "
                          << msg.header().src;
        return;
    }
    dqvn::Log::info() << "client: queued " << msg.header().msgType << " "
                      << msg.header().msgId << " from "
                      << msg.header().src << " awaiting " << missing.size()
                      << " key(s): " << join_keys(missing) << "; "
                      << pending_.size() << " message(s) pending";
}

std::vector<dqvn::KeyIdentifier>
ClientKeyRuntime::scan_missing_keys(const dqvn::Message& msg) const
{
    std::vector<dqvn::KeyIdentifier> missing;
    if (is_key_control_type(msg.header().msgType))
        return missing;

    // The originator's identity key is needed to authenticate the frame when
    // it arrived relayed and unverified.  A direct peer's key is normally
    // already known from its hello.
    add_missing_identity_key(missing, msg.header().src, std::string());

    if (msg.header().msgType == "qsl_v1") {
        const auto& payload =
            static_cast<const dqvn::QslPayload&>(msg.payload());
        for (const dqvn::SignedByEntry& entry : payload.signedBy)
            add_missing_identity_key(missing, entry.id,
                                     entry.publicKeyFingerprint);
        for (const dqvn::QslAdvisoryEntry& advisory : payload.advisories) {
            for (const dqvn::SignedByEntry& entry : advisory.signedBy)
                add_missing_identity_key(missing, entry.id,
                                         entry.publicKeyFingerprint);
        }
    }
    // A qsoSubmission_v1 names a callsign signing key.  Clients never request
    // callsign keys, so it is not added to the pending key set here.
    return missing;
}

void
ClientKeyRuntime::add_missing_identity_key(
    std::vector<dqvn::KeyIdentifier>& missing,
    const std::string& id,
    const std::string& fingerprint) const
{
    if (id.empty() || id == self_.id())
        return;
    if (resolve_identity_key(id) != nullptr)
        return;
    const std::optional<dqvn::ConnectionType> kind = dqvn::identity_type(id);
    if (!kind)
        return;
    dqvn::KeyIdentifier key;
    key.type = *kind == dqvn::ConnectionType::client
        ? dqvn::KeyIdentifier::Type::client
        : dqvn::KeyIdentifier::Type::node;
    key.id = id;
    key.fingerprint = fingerprint;
    append_missing_key(missing, key);
}

std::shared_ptr<const dqvn::crypto::KeyPair>
ClientKeyRuntime::resolve_identity_key(const std::string& id) const
{
    if (id.empty())
        return nullptr;
    if (id == self_.id())
        return self_.keypair();
    if (std::shared_ptr<const dqvn::crypto::KeyPair> cached =
            dqvn::KeyCache::instance().get(id)) {
        return cached;
    }
    const std::optional<dqvn::ConnectionType> kind = dqvn::identity_type(id);
    if (!kind)
        return nullptr;
    std::string pem;
    if (*kind == dqvn::ConnectionType::client) {
        const std::optional<dqvn::ClientInfo> info =
            client_cache_.client_info(network_, id);
        if (info)
            pem = info->pubkey;
    } else {
        const std::optional<dqvn::PeerInfo> info =
            peer_cache_.identity_info(network_, id);
        if (info)
            pem = info->pubkey;
    }
    if (pem.empty())
        return nullptr;
    try {
        return dqvn::KeyCache::instance().load(id, pem);
    } catch (const std::exception& e) {
        dqvn::Log::warn() << "client key query: cannot parse the cached key "
                             "for " << id << ": " << e.what();
        return nullptr;
    }
}

bool
ClientKeyRuntime::verify_originator(const dqvn::Message& msg)
{
    const std::string& src = msg.header().src;
    if (src.empty() || src == self_.id())
        return true;
    const std::shared_ptr<const dqvn::crypto::KeyPair> key =
        resolve_identity_key(src);
    if (!key) {
        dqvn::Log::warn() << "client: " << msg.header().msgType << " "
                          << msg.header().msgId << " from " << src
                          << " failed validation: unknown originator key; "
                             "dropped";
        return false;
    }
    bool verified = false;
    try {
        verified = msg.verify(*key);
    } catch (const std::exception& e) {
        dqvn::Log::warn() << "client: verifying " << msg.header().msgType
                          << " " << msg.header().msgId << " from " << src
                          << " threw: " << e.what();
        verified = false;
    }
    if (verified)
        return true;
    evict_identity_key(src, key->fingerprint_wire());
    dqvn::Log::warn() << "client: " << msg.header().msgType << " "
                      << msg.header().msgId << " from " << src
                      << " failed validation: frame signature does not match "
                         "source key; dropped";
    return false;
}

bool
ClientKeyRuntime::ingest_qsl_message(const dqvn::Message& msg)
{
    dqvn::QslReceiver::ReceiveReport report;
    try {
        (void)qsl_receiver_->on_qsl_message(msg, &report);
    } catch (const std::exception& e) {
        dqvn::Log::error() << "client: qsl_v1 " << msg.header().msgId
                           << " ingestion failed: "
                           << dqvn::sanitize_utf8(e.what());
        return false;
    }
    if (report.invalid_signatures > 0)
        evict_invalid_qsl_keys(msg);
    if (report.whole_frame_rejected)
        return false;
    if (!report.qsl_signature_verified)
        return false;
    const auto* payload =
        dynamic_cast<const dqvn::QslPayload*>(&msg.payload());
    if (payload) {
        const dqvn::QslBody& qsl = payload->qsl;
        dqvn::Log::info()
            << "inbound qsl_v1 " << msg.header().msgId << " from "
            << msg.header().src << ": date=" << qsl.qsoDateUtc
            << " call1=" << qsl.call1.callsign
            << " band=" << qsl.call1.band
            << " mode=" << qsl.call1.mode
            << " awards=" << json_compact_for_log(qsl.call1.awards)
            << " call2=" << qsl.call2.callsign
            << " band=" << qsl.call2.band
            << " mode=" << qsl.call2.mode
            << " awards=" << json_compact_for_log(qsl.call2.awards)
            << " verifiedSigners=" << report.verified_signers
            << " skippedSignatures=" << report.invalid_signatures;
    }
    if (report.stored) {
        dqvn::Log::debug() << "client: stored qsl_v1 " << msg.header().msgId
                           << " from " << msg.header().src << " record="
                           << report.qslRecordId
                           << " newTuple="
                           << (report.new_tuple ? "true" : "false")
                           << " qslSignature="
                           << (report.qsl_signature_verified ? "true" : "false")
                           << " advisorySignature="
                           << (report.advisory_signature_verified ? "true" : "false")
                           << " invalidSignatures=" << report.invalid_signatures;
        if (!report.qslRecordId.empty())
            link_stored_qsl(report.qslRecordId);
    } else {
        dqvn::Log::debug() << "client: qsl_v1 " << msg.header().msgId
                           << " from " << msg.header().src
                           << " produced no record change (record="
                           << report.qslRecordId
                           << " qslSignature="
                           << (report.qsl_signature_verified ? "true" : "false")
                           << " advisorySignature="
                           << (report.advisory_signature_verified ? "true" : "false")
                           << "); linking skipped";
    }
    advance_qsl_cursor(msg);
    if (qsl_accepted_handler_) {
        try {
            qsl_accepted_handler_(msg, report.stored);
        } catch (const std::exception& e) {
            dqvn::Log::error() << "client: qsl_v1 received handler threw: "
                               << dqvn::sanitize_utf8(e.what());
        } catch (...) {
            dqvn::Log::error() << "client: qsl_v1 received handler threw an "
                                  "unknown exception";
        }
    }
    return true;
}

void
ClientKeyRuntime::advance_qsl_cursor(const dqvn::Message& msg)
{
    const auto* payload = dynamic_cast<const dqvn::QslPayload*>(&msg.payload());
    if (!payload)
        return;
    if (!payload->updatedAt || *payload->updatedAt <= 0) {
        dqvn::Log::warn() << "client: qsl_v1 " << msg.header().msgId
                          << " has no positive payload updatedAt; cursor "
                             "not advanced";
        return;
    }
    const std::string& node_id = msg.header().src;
    if (!dqvn::is_valid_node_id(node_id)) {
        dqvn::Log::warn() << "client: qsl_v1 " << msg.header().msgId
                          << " source \"" << node_id
                          << "\" is not a node id; cursor not advanced";
        return;
    }
    try {
        const int64_t cursor =
            qsl_cursor_store_->advance_cursor(node_id, *payload->updatedAt);
        dqvn::Log::debug() << "client: qsl_v1 " << msg.header().msgId
                           << " payload updatedAt=" << *payload->updatedAt
                           << " node " << node_id << " cursor=" << cursor;
    } catch (const std::exception& e) {
        dqvn::Log::error() << "client: cannot advance QSL cursor for node "
                           << node_id << ": "
                           << dqvn::sanitize_utf8(e.what());
    }
}

void
ClientKeyRuntime::link_stored_qsl(const std::string& qslRecordId)
{
    dqvn::Log::debug() << "client: linking qsl_v1 " << qslRecordId
                       << " against local QSO store";
    try {
        const dqvn::QslLinkReport report =
            qsl_linker_->link_qsl(qslRecordId, dqvn::now());
        dqvn::Log::info() << "client: linked qsl_v1 " << qslRecordId << " to "
                          << report.matched_qso_record_ids.size()
                          << " local QSO record(s)";
        dqvn::Log::debug() << "client: linking qsl_v1 " << qslRecordId
                           << " result: added=" << report.refs_added
                           << " updated=" << report.refs_updated
                           << " superseded=" << report.refs_superseded
                           << " resubmitSet=" << report.resubmit_states_set
                           << " resubmitCleared="
                           << report.resubmit_states_cleared;
        for (const std::string& qso_id : report.matched_qso_record_ids) {
            dqvn::Log::debug() << "client: qsl_v1 " << qslRecordId
                               << " linked to QSO " << qso_id;
        }
    } catch (const std::exception& e) {
        dqvn::Log::error() << "client: linking qsl_v1 " << qslRecordId
                           << " failed: "
                           << dqvn::sanitize_utf8(e.what());
    }
}

void
ClientKeyRuntime::evict_invalid_qsl_keys(const dqvn::Message& msg)
{
    const auto* payload =
        dynamic_cast<const dqvn::QslPayload*>(&msg.payload());
    if (!payload)
        return;
    std::string raw_qsl = payload->raw_qsl_json;
    if (raw_qsl.empty()) {
        const std::vector<uint8_t>& bytes = msg.payload_bytes();
        try {
            raw_qsl = dqvn::extract_qsl_raw_json(
                std::string(bytes.begin(), bytes.end()));
        } catch (const std::exception&) {
            return;
        }
    }
    for (const dqvn::SignedByEntry& entry : payload->signedBy) {
        const std::shared_ptr<const dqvn::crypto::KeyPair> key =
            resolve_identity_key(entry.id);
        if (!key)
            continue;
        bool verified = false;
        try {
            verified = key->fingerprint_wire() == entry.publicKeyFingerprint
                && dqvn::verify_qsl_signature(raw_qsl, *key, entry.signature);
        } catch (const std::exception&) {
            verified = false;
        }
        if (!verified)
            evict_identity_key(entry.id, entry.publicKeyFingerprint);
    }
    for (const dqvn::QslAdvisoryEntry& advisory_entry : payload->advisories) {
        for (const dqvn::SignedByEntry& entry : advisory_entry.signedBy) {
            const std::shared_ptr<const dqvn::crypto::KeyPair> key =
                resolve_identity_key(entry.id);
            if (!key)
                continue;
            bool verified = false;
            try {
                verified = key->fingerprint_wire() == entry.publicKeyFingerprint
                    && dqvn::verify_advisory_signature(
                        payload->id,
                        advisory_entry.advisory,
                        *key,
                        entry.signature);
            } catch (const std::exception&) {
                verified = false;
            }
            if (!verified)
                evict_identity_key(entry.id, entry.publicKeyFingerprint);
        }
    }
}

void
ClientKeyRuntime::evict_identity_key(const std::string& id,
                                     const std::string& fingerprint)
{
    const std::optional<dqvn::ConnectionType> kind = dqvn::identity_type(id);
    if (!kind)
        return;
    dqvn::KeyIdentifier key;
    key.type = *kind == dqvn::ConnectionType::client
        ? dqvn::KeyIdentifier::Type::client
        : dqvn::KeyIdentifier::Type::node;
    key.id = id;
    key.fingerprint = fingerprint;
    if (key_handler_.evict_key(key)) {
        dqvn::Log::warn() << "client key query: evicted newly cached key for "
                          << id << " after message validation failed";
    }
}

}
