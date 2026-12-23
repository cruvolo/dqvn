// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared key-query lookup, response validation, caching and eviction for nodes
// and clients (T57a3, gh issue #109).  One handler serves a component: it
// answers a keyReq_v1 from the component's own key and caches of the matching
// key type, and validates/caches a keyResp_v1 against an outstanding request
// tracked by KeyQueryManager.

#ifndef DQVN_KEYQUERYHANDLER_H
#define DQVN_KEYQUERYHANDLER_H

#include "KeyQueryManager.h"
#include "Message.h"

#include <map>
#include <memory>
#include <string>

namespace dqvn
{
    class CallsignKeyStore;
    class CallsignPubKeyStore;
    class ClientCache;
    class ComponentState;
    class PeerCache;
    namespace crypto
    {
        class KeyPair;
    }

    class KeyQueryHandler
    {
    public:
        enum class Role
        {
            node,
            client
        };

        // Result of answering a keyReq_v1.  When found, payload is a valid
        // keyResp_v1 carrying the key; otherwise error_num is the protocol
        // error to return (ERR_KEY_UNAVAILABLE when the key is unknown).
        struct LookupResult
        {
            bool found = false;
            KeyRespPayload payload;
            int error_num = 0;
            std::string reason;
        };

        // What a keyResp_v1 added or pinned.  Only the changes made by the
        // response are recorded, so evicting it leaves previously known keys
        // in place.
        struct CacheReceipt
        {
            KeyIdentifier key;
            bool node_identity_added = false;
            bool node_pubkey_pinned = false;
            bool client_entry_added = false;
            bool client_pubkey_pinned = false;
            bool callsign_added = false;
            bool key_cache_added = false;

            bool changed() const
            {
                return node_identity_added || node_pubkey_pinned
                    || client_entry_added || client_pubkey_pinned
                    || callsign_added || key_cache_added;
            }
        };

        enum class ResponseStatus
        {
            kAccepted,
            kDropped
        };

        struct ResponseResult
        {
            ResponseStatus status = ResponseStatus::kDropped;
            CacheReceipt receipt;
            KeyIdentifier key;
            std::string detail;
            std::shared_ptr<const crypto::KeyPair> keypair;
        };

        // `self` supplies the local identity keypair and id and must outlive
        // this object.  `callsign_pub_keys` is used by a node responder and
        // `callsign_keys` by a client responder; either may be null for the
        // other role.
        KeyQueryHandler(Role role,
                        const ComponentState& self,
                        std::string network,
                        PeerCache& peer_cache,
                        ClientCache& client_cache,
                        CallsignPubKeyStore* callsign_pub_keys = nullptr,
                        CallsignKeyStore* callsign_keys = nullptr);

        KeyQueryHandler(const KeyQueryHandler&) = delete;
        KeyQueryHandler& operator=(const KeyQueryHandler&) = delete;

        // Look up the requested key and build the keyResp_v1 payload (or the
        // ERR_KEY_UNAVAILABLE result) for the request frame `request_msg_id`.
        LookupResult build_key_response(const std::string& request_msg_id,
                                        const KeyReqPayload& request) const;

        // Validate a received keyResp_v1 against the outstanding request in
        // `manager`, cache the key, and complete the request.  Unsolicited,
        // mismatched, conflicting or unauthenticated responses are logged at
        // warn level and dropped without changing any cache.
        ResponseResult handle_key_response(const Message& msg,
                                           KeyQueryManager& manager);

        // Drop the key added or pinned by a response, used when a dequeued
        // message later fails validation against it.  The KeyIdentifier form
        // uses the receipt remembered for that key.
        bool evict_key(const CacheReceipt& receipt);
        bool evict_key(const KeyIdentifier& key);

    private:
        struct FoundKey
        {
            bool found = false;
            KeyIdentifier::Type type = KeyIdentifier::Type::node;
            std::string id;
            std::string fingerprint;
            std::string pem;
            std::shared_ptr<const crypto::KeyPair> key;
            std::string reason;
        };

        FoundKey find_key(const KeyReqPayload& request) const;
        ResponseResult drop(const std::string& detail) const;
        bool cache_node_key(const std::string& id,
                            const std::string& fingerprint,
                            const std::string& pem,
                            const std::shared_ptr<const crypto::KeyPair>& key,
                            CacheReceipt& receipt,
                            std::string& why);
        bool cache_client_key(const std::string& id,
                              const std::string& fingerprint,
                              const std::string& pem,
                              const std::shared_ptr<const crypto::KeyPair>& key,
                              CacheReceipt& receipt,
                              std::string& why);
        bool cache_callsign_key(const std::string& fingerprint,
                                const std::string& pem,
                                CacheReceipt& receipt,
                                std::string& why);

        Role role_;
        const ComponentState* self_;
        std::string network_;
        PeerCache& peer_cache_;
        ClientCache& client_cache_;
        CallsignPubKeyStore* callsign_pub_keys_;
        CallsignKeyStore* callsign_keys_;
        std::map<KeyIdentifier, CacheReceipt> response_receipts_;
    };
}

#endif // DQVN_KEYQUERYHANDLER_H
