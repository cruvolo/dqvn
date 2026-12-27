// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Key identifiers, key-request route construction and the direct key query
// manager (T57a2, gh issue #108).  A component asks for one missing public key
// with a source-routed keyReq_v1, addressed to the origin of the message that
// referenced it or to the key's owner when that id is on the message's path.
// Requests for the same key and route are coalesced while outstanding; each
// outgoing request is tracked by its msgId so a keyResp_v1 or error_v1 can be
// matched by inResponseTo.

#ifndef DQVN_KEYQUERYMANAGER_H
#define DQVN_KEYQUERYMANAGER_H

#include "ComponentState.h"
#include "Message.h"

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace dqvn
{
    // One key a queued message needs: a component identity key (node or
    // client, identified by id and/or fingerprint) or a callsign signing key
    // (identified by fingerprint only).
    struct KeyIdentifier
    {
        enum class Type
        {
            node,
            client,
            callsign
        };

        Type type = Type::node;
        std::string id;
        std::string fingerprint;

        const char* type_token() const;
        static std::optional<Type> type_from_token(const std::string& token);

        // True when the fields are consistent for the type: node/client ids in
        // the matching namespace, at least one identifier present, callsign
        // keys by fingerprint only, and every fingerprint in wire form.
        bool is_valid() const;

        // Canonical map key.  Type and identifier alphabets exclude '|'.
        std::string key_string() const;

        bool operator==(const KeyIdentifier& other) const;
        bool operator!=(const KeyIdentifier& other) const;
        bool operator<(const KeyIdentifier& other) const;
    };

    // True when two identifiers name the same key by type and at least one
    // matching id or fingerprint.  Used for cache-arrival notifications where
    // one side may carry only the id or only the fingerprint.
    bool key_identifiers_match(const KeyIdentifier& a, const KeyIdentifier& b);

    // A source-routed keyReq_v1 route: non-empty, next hop first, last entry
    // equals dest.  On failure hops is empty and error describes the reason.
    struct KeyRequestRoute
    {
        std::string dest;
        std::vector<std::string> hops;
        std::string error;

        bool ok() const
        {
            return error.empty() && !hops.empty() && hops.back() == dest;
        }
    };

    // Build the route for a key request triggered by `original`, a message
    // received by `local_id`.  When `owner_id` is non-empty and appears in the
    // original's seenBy, route to that id (reverse of the seenBy suffix ending
    // at it); otherwise route to the message origin (reverse of the full
    // seenBy).  The route must be non-empty, contain only valid, unique ids,
    // exclude the local component, and fit the multihop TTL budget.
    KeyRequestRoute build_key_request_route(const Message& original,
                                            const std::string& owner_id,
                                            const std::string& local_id);

    // Build a direct one-hop source route to the connected peer `peer_id`,
    // used when a key is needed without an originating wire message (for
    // example a submission learnt during sync, import or startup
    // reconciliation).  Fails when peer_id is not a valid id or names the local
    // component.
    KeyRequestRoute build_direct_key_request_route(const std::string& peer_id,
                                                   const std::string& local_id);

    // Sends keyReq_v1 messages and tracks the outstanding requests by msgId.
    // The component state supplies the request's src and signing key; it must
    // outlive this object.  All methods run on the component's io_context
    // thread; the manager is not thread-safe.
    class KeyQueryManager
    {
    public:
        using SendFunction = std::function<bool(const Message&)>;
        // Called for each waiting entry when its request completes (success =
        // a keyResp_v1 for the request, false = an error_v1 for it).  `detail`
        // is diagnostic text for failures.  waiter_id 0 is not notified.
        using ResultFunction = std::function<void(uint64_t waiter_id,
                                                  const KeyIdentifier& key,
                                                  bool success,
                                                  const std::string& detail)>;

        struct RequestInfo
        {
            std::string msg_id;
            KeyIdentifier key;
            std::string dest;
            std::vector<std::string> hops;
        };

        KeyQueryManager(boost::asio::io_context& io,
                        const ComponentState& self,
                        SendFunction send,
                        std::chrono::seconds timeout);
        ~KeyQueryManager();

        KeyQueryManager(const KeyQueryManager&) = delete;
        KeyQueryManager& operator=(const KeyQueryManager&) = delete;

        void set_result_callback(ResultFunction cb);

        // Request `key` on behalf of `waiter_id` (0 = no waiter; request is
        // only to populate the caches).  Sends keyReq_v1 immediately unless an
        // outstanding request for the same key and route is reused.  Returns
        // the outstanding request's msgId, or "" if the request could not be
        // constructed.
        std::string request_key(uint64_t waiter_id,
                                const KeyIdentifier& key,
                                const Message& original);

        // Request `key` over an explicit source route, without an originating
        // Message.  The route is validated like one built by
        // build_key_request_route(): non-empty hops ending at dest, valid
        // unique ids, excluding the local component, within the multihop ttl
        // budget.  Requests for the same key and route are coalesced with any
        // outstanding request, including one started from an original message.
        // Returns the outstanding request's msgId, or "" when the request could
        // not be constructed or the route is invalid.
        std::string request_key_via(uint64_t waiter_id,
                                    const KeyIdentifier& key,
                                    const KeyRequestRoute& route);

        // Stop notifying `waiter_id` for any outstanding request; the request
        // itself remains outstanding until a response or its timeout.
        void remove_waiter(uint64_t waiter_id);

        // Complete every outstanding request whose key matches `key` as
        // available, notifying its waiters.  Returns the number completed.
        std::size_t notify_key_available(const KeyIdentifier& key);

        // Complete the outstanding request named by `in_response_to` as
        // successful (keyResp_v1 validated by the caller) or failed (error_v1).
        // Returns false for an unknown/expired/unsolicited response.
        bool on_response(const std::string& in_response_to);
        bool on_error(const std::string& in_response_to,
                      int error_num,
                      const std::string& error_msg);

        std::optional<RequestInfo> request_info(const std::string& msg_id) const;
        std::size_t outstanding_count() const;
        std::chrono::seconds timeout() const;

        // Drop every outstanding request and cancel the deadline timer, used
        // when the transport that carried the requests has gone away.
        void cancel_all();

    private:
        struct Outstanding
        {
            std::string msg_id;
            KeyIdentifier key;
            std::string dest;
            std::vector<std::string> hops;
            std::string coalesce_key;
            std::vector<uint64_t> waiters;
            std::chrono::steady_clock::time_point deadline;
        };

        void notify_waiters(const Outstanding& request,
                            bool success,
                            const std::string& detail);
        bool complete_request(const std::string& msg_id,
                              bool success,
                              const std::string& detail);
        void expire_due();
        void arm_timer();
        void on_timer(const boost::system::error_code& ec);
        std::string coalesce_key(const KeyIdentifier& key,
                                 const std::vector<std::string>& hops) const;

        const ComponentState* self_;
        SendFunction send_;
        ResultFunction on_result_;
        std::chrono::seconds timeout_;
        std::map<std::string, Outstanding> requests_;
        std::map<std::string, std::string> coalesce_;
        boost::asio::steady_timer timer_;
    };
}

#endif // DQVN_KEYQUERYMANAGER_H
