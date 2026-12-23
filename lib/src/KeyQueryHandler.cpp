// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "KeyQueryHandler.h"

#include "CallsignKeyStore.h"
#include "CallsignPubKeyStore.h"
#include "ClientCache.h"
#include "ComponentState.h"
#include "KeyCache.h"
#include "Log.h"
#include "PeerCache.h"
#include "ProtocolErrors.h"
#include "crypto/KeyPair.h"

#include <exception>
#include <utility>

namespace dqvn
{

namespace
{

bool
parse_identity_key(const std::string& pem,
                   std::shared_ptr<const crypto::KeyPair>& key,
                   std::string& why)
{
    if (pem.empty()) {
        why = "public key is empty";
        return false;
    }
    try {
        std::unique_ptr<crypto::KeyPair> raw =
            crypto::KeyPair::load_public_key_pem(pem);
        if (!raw) {
            why = "public key could not be loaded";
            return false;
        }
        if (raw->algorithm() != crypto::kIdentityAlgorithm) {
            why = "public key algorithm is " + raw->algorithm()
                + ", not " + crypto::kIdentityAlgorithm;
            return false;
        }
        key = std::shared_ptr<const crypto::KeyPair>(std::move(raw));
        return true;
    } catch (const std::exception& e) {
        why = std::string("public key is not a valid PEM: ") + e.what();
        return false;
    }
}

std::string
key_fingerprint(const std::shared_ptr<const crypto::KeyPair>& key)
{
    if (!key)
        return std::string();
    try {
        return key->fingerprint_wire();
    } catch (const std::exception&) {
        return std::string();
    }
}

std::string
describe_key(const KeyReqPayload& request)
{
    std::string text = request.type;
    if (!request.reqId.empty())
        text += " id \"" + request.reqId + "\"";
    if (!request.reqFingerprint.empty())
        text += " fingerprint \"" + request.reqFingerprint + "\"";
    return text;
}

std::string
key_id_text(const std::string& id, const std::string& fingerprint)
{
    std::string text;
    if (!id.empty())
        text += "id \"" + id + "\" ";
    if (!fingerprint.empty())
        text += "fingerprint \"" + fingerprint + "\"";
    if (text.empty())
        text = "(no identifier)";
    return text;
}

} // namespace

KeyQueryHandler::KeyQueryHandler(Role role,
                                 const ComponentState& self,
                                 std::string network,
                                 PeerCache& peer_cache,
                                 ClientCache& client_cache,
                                 CallsignPubKeyStore* callsign_pub_keys,
                                 CallsignKeyStore* callsign_keys)
    : role_(role)
    , self_(&self)
    , network_(std::move(network))
    , peer_cache_(peer_cache)
    , client_cache_(client_cache)
    , callsign_pub_keys_(callsign_pub_keys)
    , callsign_keys_(callsign_keys)
{
}

KeyQueryHandler::FoundKey
KeyQueryHandler::find_key(const KeyReqPayload& request) const
{
    FoundKey found;
    const std::optional<KeyIdentifier::Type> parsed_type =
        KeyIdentifier::type_from_token(request.type);
    if (!parsed_type) {
        found.reason = "unknown key type";
        return found;
    }
    found.type = *parsed_type;

    if (found.type == KeyIdentifier::Type::callsign) {
        if (request.reqFingerprint.empty()) {
            found.reason = "callsign key request has no fingerprint";
            return found;
        }
        std::optional<std::string> pem;
        if (role_ == Role::node) {
            if (callsign_pub_keys_)
                pem = callsign_pub_keys_->find(request.reqFingerprint);
        } else {
            if (callsign_keys_)
                pem = callsign_keys_->find_public_pem_by_fingerprint(
                    request.reqFingerprint);
        }
        if (!pem || pem->empty()) {
            found.reason = "no cached callsign key for fingerprint \""
                + request.reqFingerprint + "\"";
            return found;
        }
        std::string why;
        std::shared_ptr<const crypto::KeyPair> key;
        if (!parse_identity_key(*pem, key, why)) {
            found.reason = why;
            return found;
        }
        const std::string computed = key_fingerprint(key);
        if (computed != request.reqFingerprint) {
            found.reason = "stored callsign key does not match the requested fingerprint";
            return found;
        }
        found.found = true;
        found.fingerprint = computed;
        found.pem = key->public_key_pem();
        found.key = key;
        return found;
    }

    // Own identity key, when the request names this component's type and id or
    // its key's fingerprint.
    const bool own_type =
        (role_ == Role::node && found.type == KeyIdentifier::Type::node)
        || (role_ == Role::client && found.type == KeyIdentifier::Type::client);
    if (own_type && self_->keypair()) {
        const std::shared_ptr<const crypto::KeyPair> own = self_->keypair();
        const std::string own_fingerprint = key_fingerprint(own);
        const bool matches_id =
            !request.reqId.empty() && request.reqId == self_->id();
        const bool matches_fp =
            !request.reqFingerprint.empty()
            && request.reqFingerprint == own_fingerprint;
        if (matches_id || matches_fp) {
            found.found = true;
            found.id = self_->id();
            found.fingerprint = own_fingerprint;
            found.pem = own->public_key_pem();
            found.key = own;
            return found;
        }
    }

    if (found.type == KeyIdentifier::Type::node) {
        std::optional<PeerInfo> info;
        if (!request.reqId.empty())
            info = peer_cache_.identity_info(network_, request.reqId);
        else if (!request.reqFingerprint.empty())
            info = peer_cache_.identity_by_fingerprint(network_,
                                                       request.reqFingerprint);
        if (info && !info->id.empty() && !info->pubkey.empty()) {
            std::string why;
            std::shared_ptr<const crypto::KeyPair> key;
            if (parse_identity_key(info->pubkey, key, why)) {
                const std::string computed = key_fingerprint(key);
                if (request.reqFingerprint.empty()
                    || computed == request.reqFingerprint) {
                    found.found = true;
                    found.id = info->id;
                    found.fingerprint = computed;
                    found.pem = key->public_key_pem();
                    found.key = key;
                    return found;
                }
            }
        }
    } else if (found.type == KeyIdentifier::Type::client) {
        std::optional<ClientInfo> info;
        if (!request.reqId.empty())
            info = client_cache_.client_info(network_, request.reqId);
        else if (!request.reqFingerprint.empty())
            info = client_cache_.client_by_fingerprint(network_,
                                                        request.reqFingerprint);
        if (info && !info->id.empty() && !info->pubkey.empty()) {
            std::string why;
            std::shared_ptr<const crypto::KeyPair> key;
            if (parse_identity_key(info->pubkey, key, why)) {
                const std::string computed = key_fingerprint(key);
                if (request.reqFingerprint.empty()
                    || computed == request.reqFingerprint) {
                    found.found = true;
                    found.id = info->id;
                    found.fingerprint = computed;
                    found.pem = key->public_key_pem();
                    found.key = key;
                    return found;
                }
            }
        }
    }

    found.reason = "no cached key for " + describe_key(request);
    return found;
}

KeyQueryHandler::LookupResult
KeyQueryHandler::build_key_response(const std::string& request_msg_id,
                                    const KeyReqPayload& request) const
{
    LookupResult result;
    const std::string request_error = request.validate();
    if (!request_error.empty()) {
        result.error_num = ERR_PAYLOAD_INVALID;
        result.reason = request_error;
        return result;
    }
    Log::debug() << "KeyQueryHandler: " << self_->id() << ": keyReq_v1 "
                 << request_msg_id << " requests " << describe_key(request);
    const FoundKey found = find_key(request);
    if (!found.found) {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": no key for keyReq_v1 " << request_msg_id << ": "
                     << found.reason;
        result.error_num = ERR_KEY_UNAVAILABLE;
        result.reason = found.reason;
        return result;
    }
    KeyRespPayload payload;
    payload.inResponseTo = request_msg_id;
    payload.type = request.type;
    payload.fingerprint = found.fingerprint;
    payload.publicKey = found.pem;
    if (found.type != KeyIdentifier::Type::callsign)
        payload.id = found.id;
    const std::string payload_error = payload.validate();
    if (!payload_error.empty()) {
        result.error_num = ERR_INTERNAL;
        result.reason = "built keyResp_v1 is invalid: " + payload_error;
        return result;
    }
    result.found = true;
    result.payload = std::move(payload);
    Log::debug() << "KeyQueryHandler: " << self_->id() << ": answered keyReq_v1 "
                 << request_msg_id << " with " << request.type << " key "
                 << key_id_text(found.id, found.fingerprint);
    return result;
}

KeyQueryHandler::ResponseResult
KeyQueryHandler::drop(const std::string& detail) const
{
    Log::warn() << "KeyQueryHandler: " << self_->id()
                << ": dropping keyResp_v1: " << detail;
    ResponseResult result;
    result.status = ResponseStatus::kDropped;
    result.detail = detail;
    return result;
}

bool
KeyQueryHandler::cache_node_key(const std::string& id,
                                const std::string& fingerprint,
                                const std::string& pem,
                                const std::shared_ptr<const crypto::KeyPair>& key,
                                CacheReceipt& receipt,
                                std::string& why)
{
    const std::shared_ptr<const crypto::KeyPair> cached =
        KeyCache::instance().peek(id);
    if (cached && key_fingerprint(cached) != fingerprint) {
        why = "response would change the cached key for node " + id;
        return false;
    }
    const std::optional<PeerInfo> existing =
        peer_cache_.identity_info(network_, id);
    Log::debug() << "KeyQueryHandler: " << self_->id() << ": node key cache "
                 << "candidate " << id << " fp " << fingerprint
                 << (existing ? (existing->pubkey.empty() ? " (keyless identity)"
                                                           : " (keyed identity)")
                               : " (new identity)")
                 << (cached ? " (key cache hit)" : " (key cache miss)");
    if (existing && !existing->pubkey.empty()) {
        std::shared_ptr<const crypto::KeyPair> old_key;
        std::string parse_why;
        if (!parse_identity_key(existing->pubkey, old_key, parse_why)) {
            why = "existing cached key for node " + id + " is unusable: "
                + parse_why;
            return false;
        }
        if (key_fingerprint(old_key) != fingerprint) {
            why = "response would change the key for node " + id;
            return false;
        }
    } else if (existing) {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": pinning key for existing keyless node identity " << id;
        if (!peer_cache_.set_identity_pubkey(network_, id, pem)) {
            why = "could not pin the key for node " + id;
            return false;
        }
        receipt.node_pubkey_pinned = true;
    } else {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": creating identity-only PeerCache record for node " << id;
        if (!peer_cache_.add_identity(network_, id, pem)) {
            const std::optional<PeerInfo> after =
                peer_cache_.identity_info(network_, id);
            if (after && after->pubkey.empty()
                && peer_cache_.set_identity_pubkey(network_, id, pem)) {
                receipt.node_pubkey_pinned = true;
            } else {
                why = "could not add the identity for node " + id;
                return false;
            }
        } else {
            receipt.node_identity_added = true;
        }
    }
    if (receipt.node_identity_added || receipt.node_pubkey_pinned) {
        KeyCache::instance().put(id, pem, key);
        receipt.key_cache_added = true;
        Log::debug() << "KeyQueryHandler: " << self_->id() << ": cached node "
                     << id << " key " << fingerprint << " in KeyCache";
    } else if (!cached) {
        KeyCache::instance().put(id, pem, key);
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": loaded existing node key " << id << " into KeyCache";
    } else {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": node key " << id << " already cached, unchanged";
    }
    return true;
}

bool
KeyQueryHandler::cache_client_key(const std::string& id,
                                  const std::string& fingerprint,
                                  const std::string& pem,
                                  const std::shared_ptr<const crypto::KeyPair>& key,
                                  CacheReceipt& receipt,
                                  std::string& why)
{
    const std::shared_ptr<const crypto::KeyPair> cached =
        KeyCache::instance().peek(id);
    if (cached && key_fingerprint(cached) != fingerprint) {
        why = "response would change the cached key for client " + id;
        return false;
    }
    const std::optional<ClientInfo> existing =
        client_cache_.client_info(network_, id);
    Log::debug() << "KeyQueryHandler: " << self_->id() << ": client key cache "
                 << "candidate " << id << " fp " << fingerprint
                 << (existing ? (existing->pubkey.empty() ? " (keyless client)"
                                                           : " (keyed client)")
                               : " (new client)")
                 << (cached ? " (key cache hit)" : " (key cache miss)");
    if (existing && !existing->pubkey.empty()) {
        std::shared_ptr<const crypto::KeyPair> old_key;
        std::string parse_why;
        if (!parse_identity_key(existing->pubkey, old_key, parse_why)) {
            why = "existing cached key for client " + id + " is unusable: "
                + parse_why;
            return false;
        }
        if (key_fingerprint(old_key) != fingerprint) {
            why = "response would change the key for client " + id;
            return false;
        }
    } else if (existing) {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": pinning key for existing keyless client " << id;
        if (!client_cache_.set_pubkey(network_, id, pem)) {
            why = "could not pin the key for client " + id;
            return false;
        }
        receipt.client_pubkey_pinned = true;
    } else {
        ClientInfo info;
        info.id = id;
        info.pubkey = pem;
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": creating identity-only ClientCache record for " << id;
        if (!client_cache_.add(network_, info)) {
            why = "could not add the client entry for " + id;
            return false;
        }
        receipt.client_entry_added = true;
    }
    if (receipt.client_entry_added || receipt.client_pubkey_pinned) {
        KeyCache::instance().put(id, pem, key);
        receipt.key_cache_added = true;
        Log::debug() << "KeyQueryHandler: " << self_->id() << ": cached client "
                     << id << " key " << fingerprint << " in KeyCache";
    } else if (!cached) {
        KeyCache::instance().put(id, pem, key);
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": loaded existing client key " << id << " into KeyCache";
    } else {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": client key " << id << " already cached, unchanged";
    }
    return true;
}

bool
KeyQueryHandler::cache_callsign_key(const std::string& fingerprint,
                                    const std::string& pem,
                                    CacheReceipt& receipt,
                                    std::string& why)
{
    if (!callsign_pub_keys_) {
        why = "no callsign key store is configured";
        return false;
    }
    const std::optional<std::string> existing =
        callsign_pub_keys_->find(fingerprint);
    Log::debug() << "KeyQueryHandler: " << self_->id()
                 << ": callsign key cache check for fingerprint " << fingerprint
                 << (existing && !existing->empty() ? " (already held)"
                                                    : " (not held)");
    if (existing && !existing->empty()) {
        std::shared_ptr<const crypto::KeyPair> old_key;
        std::string parse_why;
        if (!parse_identity_key(*existing, old_key, parse_why)) {
            why = "existing cached callsign key is unusable: " + parse_why;
            return false;
        }
        if (key_fingerprint(old_key) != fingerprint) {
            why = "response would change the callsign key for " + fingerprint;
            return false;
        }
        return true;
    }
    try {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": adding callsign key " << fingerprint
                     << " to CallsignPubKeyStore";
        if (callsign_pub_keys_->add(fingerprint, pem)) {
            receipt.callsign_added = true;
            Log::debug() << "KeyQueryHandler: " << self_->id()
                         << ": cached callsign key " << fingerprint;
        }
    } catch (const std::exception& e) {
        why = std::string("cannot store the callsign key: ") + e.what();
        return false;
    }
    return true;
}

KeyQueryHandler::ResponseResult
KeyQueryHandler::handle_key_response(const Message& msg,
                                     KeyQueryManager& manager)
{
    if (msg.header().msgType != "keyResp_v1") {
        return drop("message type is " + msg.header().msgType);
    }
    const auto* typed = dynamic_cast<const KeyRespPayload*>(&msg.payload());
    if (!typed) {
        return drop("payload is not a KeyRespPayload");
    }
    const KeyRespPayload& payload = *typed;
    Log::debug() << "KeyQueryHandler: " << self_->id()
                 << ": received keyResp_v1 " << msg.header().msgId
                 << " from " << msg.header().src << " inResponseTo \""
                 << payload.inResponseTo << "\" type \"" << payload.type
                 << "\" " << key_id_text(payload.id, payload.fingerprint);

    if (role_ == Role::client && payload.type == "callsign") {
        return drop("clients do not request or accept callsign public keys");
    }
    const std::string payload_error = payload.validate();
    if (!payload_error.empty())
        return drop("invalid payload: " + payload_error);

    const std::optional<KeyQueryManager::RequestInfo> request =
        manager.request_info(payload.inResponseTo);
    if (!request)
        return drop("unsolicited or unknown inResponseTo \""
                    + payload.inResponseTo + "\"");
    Log::debug() << "KeyQueryHandler: " << self_->id()
                 << ": keyResp_v1 " << msg.header().msgId
                 << " matches outstanding keyReq_v1 " << request->msg_id
                 << " for " << request->key.key_string();
    if (payload.type != request->key.type_token())
        return drop("response type \"" + payload.type
                    + "\" does not match the requested type \""
                    + request->key.type_token() + "\"");

    const KeyIdentifier& wanted = request->key;
    if (wanted.type == KeyIdentifier::Type::callsign) {
        if (payload.fingerprint != wanted.fingerprint)
            return drop("response fingerprint does not mirror the request");
    } else {
        if (!wanted.id.empty()) {
            if (payload.id != wanted.id)
                return drop("response id does not mirror the requested id");
        } else if (payload.fingerprint != wanted.fingerprint) {
            return drop("response fingerprint does not mirror the request");
        }
        if (!wanted.fingerprint.empty()
            && payload.fingerprint != wanted.fingerprint) {
            return drop("response fingerprint does not match the requested key");
        }
        if (!wanted.id.empty() && payload.id != wanted.id)
            return drop("response id does not match the requested key");
    }

    std::shared_ptr<const crypto::KeyPair> key;
    std::string parse_why;
    if (!parse_identity_key(payload.publicKey, key, parse_why))
        return drop(parse_why);
    const std::string computed = key_fingerprint(key);
    if (computed != payload.fingerprint)
        return drop("computed fingerprint does not match the response fingerprint");

    // A response that carries the originator's id and key must authenticate
    // the frame itself, so an unknown originator's first key is verified before
    // it is trusted (TOFU).
    if (payload.type != "callsign" && !payload.id.empty()
        && payload.id == msg.header().src) {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": self-validating keyResp_v1 frame from "
                     << msg.header().src << " with returned key";
        bool verified = false;
        try {
            verified = msg.verify(*key);
        } catch (const std::exception& e) {
            Log::warn() << "KeyQueryHandler: " << self_->id()
                        << ": verifying keyResp_v1 against the returned key threw: "
                        << e.what();
            verified = false;
        }
        if (!verified) {
            return drop("frame signature does not verify under the returned key");
        }
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": keyResp_v1 frame signature verified under returned key";
    }

    std::string resolved_id = payload.id;
    if (payload.type != "callsign" && resolved_id.empty()) {
        if (payload.type == "node") {
            const std::optional<PeerInfo> existing =
                peer_cache_.identity_by_fingerprint(network_,
                                                    payload.fingerprint);
            if (existing && !existing->id.empty())
                resolved_id = existing->id;
        } else if (payload.type == "client") {
            const std::optional<ClientInfo> existing =
                client_cache_.client_by_fingerprint(network_,
                                                    payload.fingerprint);
            if (existing && !existing->id.empty())
                resolved_id = existing->id;
        }
        if (resolved_id.empty())
            return drop("node/client key response carries no id");
    }

    KeyIdentifier key_id;
    key_id.type = *KeyIdentifier::type_from_token(payload.type);
    key_id.fingerprint = computed;
    if (key_id.type != KeyIdentifier::Type::callsign)
        key_id.id = resolved_id;

    CacheReceipt receipt;
    receipt.key = key_id;
    std::string cache_why;
    bool cached = true;
    const bool own_key =
        (role_ == Role::node && key_id.type == KeyIdentifier::Type::node
         && resolved_id == self_->id())
        || (role_ == Role::client && key_id.type == KeyIdentifier::Type::client
            && resolved_id == self_->id());
    if (own_key) {
        if (!self_->keypair()
            || key_fingerprint(self_->keypair()) != key_id.fingerprint) {
            return drop("response would change the local component's key");
        }
        cached = true;
    } else if (key_id.type == KeyIdentifier::Type::node) {
        cached = cache_node_key(resolved_id,
                                key_id.fingerprint,
                                key->public_key_pem(),
                                key,
                                receipt,
                                cache_why);
    } else if (key_id.type == KeyIdentifier::Type::client) {
        cached = cache_client_key(resolved_id,
                                  key_id.fingerprint,
                                  key->public_key_pem(),
                                  key,
                                  receipt,
                                  cache_why);
    } else {
        cached = cache_callsign_key(key_id.fingerprint,
                                    key->public_key_pem(),
                                    receipt,
                                    cache_why);
    }
    if (!cached)
        return drop(cache_why);
    Log::debug() << "KeyQueryHandler: " << self_->id() << ": keyResp_v1 "
                 << payload.inResponseTo << " cached " << key_id.type_token()
                 << " key " << key_id.key_string()
                 << " (changed=" << (receipt.changed() ? "yes" : "no") << ")";

    const bool had_receipt = response_receipts_.count(key_id) != 0;
    if (receipt.changed())
        response_receipts_[key_id] = receipt;

    const bool resolved = manager.on_response(payload.inResponseTo);
    if (!resolved) {
        Log::warn() << "KeyQueryHandler: " << self_->id()
                    << ": keyResp_v1 matched request " << payload.inResponseTo
                    << " but the request was no longer outstanding";
    } else {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": completed keyReq_v1 " << payload.inResponseTo;
    }
    const bool evicted =
        (receipt.changed() || had_receipt)
        && response_receipts_.count(key_id) == 0;
    if (!evicted) {
        const std::size_t other =
            manager.notify_key_available(key_id);
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": notified key manager of available key "
                     << key_id.key_string() << " (" << other
                     << " other request(s) completed)";
    } else {
        Log::debug() << "KeyQueryHandler: " << self_->id()
                     << ": key " << key_id.key_string()
                     << " was evicted during processing; skipping notification";
    }

    ResponseResult result;
    result.status = ResponseStatus::kAccepted;
    result.receipt = receipt;
    result.key = key_id;
    result.keypair = key;
    result.detail = receipt.changed() ? "cached" : "already known";
    Log::info() << "KeyQueryHandler: " << self_->id() << ": accepted keyResp_v1 "
                << payload.inResponseTo << " for " << key_id.type_token()
                << " key " << key_id.key_string() << " ("
                << result.detail << ")";
    return result;
}

bool
KeyQueryHandler::evict_key(const CacheReceipt& receipt)
{
    if (!receipt.changed())
        return false;
    const KeyIdentifier& key = receipt.key;
    bool removed = false;
    Log::debug() << "KeyQueryHandler: " << self_->id() << ": evicting "
                 << key.type_token() << " key " << key.key_string()
                 << " (identity_added=" << receipt.node_identity_added
                 << ", pubkey_pinned=" << receipt.node_pubkey_pinned
                 << ", client_added=" << receipt.client_entry_added
                 << ", client_pinned=" << receipt.client_pubkey_pinned
                 << ", callsign_added=" << receipt.callsign_added
                 << ", key_cache_added=" << receipt.key_cache_added << ")";
    if (key.type == KeyIdentifier::Type::node && !key.id.empty()) {
        if (receipt.node_identity_added) {
            removed = peer_cache_.remove_identity(network_, key.id) || removed;
        } else if (receipt.node_pubkey_pinned) {
            removed = peer_cache_.clear_identity_pubkey(network_, key.id)
                || removed;
        }
        if (receipt.key_cache_added && KeyCache::instance().peek(key.id)) {
            KeyCache::instance().erase(key.id);
            removed = true;
        }
    } else if (key.type == KeyIdentifier::Type::client && !key.id.empty()) {
        if (receipt.client_entry_added) {
            removed = client_cache_.remove(network_, key.id) || removed;
        } else if (receipt.client_pubkey_pinned) {
            removed = client_cache_.clear_pubkey(network_, key.id) || removed;
        }
        if (receipt.key_cache_added && KeyCache::instance().peek(key.id)) {
            KeyCache::instance().erase(key.id);
            removed = true;
        }
    } else if (key.type == KeyIdentifier::Type::callsign) {
        if (receipt.callsign_added && callsign_pub_keys_) {
            removed = callsign_pub_keys_->erase(key.fingerprint) || removed;
        }
    }
    if (removed) {
        Log::warn() << "KeyQueryHandler: " << self_->id() << ": evicted "
                    << key.type_token() << " key " << key.key_string()
                    << " after validation failure";
        response_receipts_.erase(key);
    }
    return removed;
}

bool
KeyQueryHandler::evict_key(const KeyIdentifier& key)
{
    const auto exact = response_receipts_.find(key);
    if (exact != response_receipts_.end()) {
        const CacheReceipt receipt = exact->second;
        return evict_key(receipt);
    }
    // A caller may identify the key by only its id or only its fingerprint,
    // while the receipt recorded both; match on either half.
    for (const auto& entry : response_receipts_) {
        if (key_identifiers_match(entry.first, key)) {
            const CacheReceipt receipt = entry.second;
            return evict_key(receipt);
        }
    }
    return false;
}

} // namespace dqvn
