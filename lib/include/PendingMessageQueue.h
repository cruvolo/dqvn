// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Generic, bounded, in-memory pending-message queue (T57a2, gh issue #108).
// It holds whole original messages whose processing is waiting for missing key
// material, plus the arrival context needed to dispatch them locally and answer
// errors later.  Pending state is lost on restart.
//
// The queue owns a KeyQueryManager.  Enqueueing a message immediately requests
// every missing key through it; a message is dequeued only when all its keys
// have arrived, when any of its key requests fails, or when its deadline or the
// message-count bound removes it.  Timeout, eviction and key-request errors
// invoke the dequeue callback with final_attempt set so the caller performs a
// final local processing attempt and does not re-enqueue the message.

#ifndef DQVN_PENDINGMESSAGEQUEUE_H
#define DQVN_PENDINGMESSAGEQUEUE_H

#include "KeyQueryManager.h"
#include "LruMap.h"
#include "Message.h"

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace dqvn
{
    // One queued message: the whole original frame and its arrival context.
    // `entry_id` is assigned by the queue when the message is enqueued and is
    // used as the key-query waiter id.
    struct QueuedMessage
    {
        QueuedMessage(Message msg,
                      uint64_t connection_id = 0,
                      bool client = false,
                      std::string dedup = std::string(),
                      std::vector<KeyIdentifier> keys = {})
            : message(std::move(msg))
            , conn_id(connection_id)
            , from_client(client)
            , dedup_key(std::move(dedup))
            , missing_keys(std::move(keys))
        {
        }

        uint64_t entry_id = 0;
        Message message;
        uint64_t conn_id = 0;
        bool from_client = false;
        std::string dedup_key;              // empty means no duplicate check
        std::vector<KeyIdentifier> missing_keys;
    };

    enum class PendingDequeueReason
    {
        kKeysResolved,  // all required keys arrived
        kKeyError,      // a key request received an error_v1
        kTimeout,       // the entry's deadline expired
        kEvicted        // the message-count bound evicted the entry
    };

    struct PendingDequeue
    {
        PendingDequeue(const QueuedMessage& queued,
                       PendingDequeueReason why,
                       bool final,
                       const std::string& reason_detail)
            : entry(queued)
            , reason(why)
            , final_attempt(final)
            , detail(reason_detail)
        {
        }

        QueuedMessage entry;
        PendingDequeueReason reason = PendingDequeueReason::kKeysResolved;
        bool final_attempt = false;
        std::string detail;
    };

    class PendingMessageQueue
    {
    public:
        static constexpr std::size_t kDefaultMaxMessages = 256;
        static constexpr int kDefaultTimeoutSec = 30;

        enum class EnqueueResult
        {
            kQueued,
            kDuplicate,
            kRejected
        };

        using DequeueFunction = std::function<void(const PendingDequeue&)>;

        // `self` supplies the identity and signing key for outgoing keyReq_v1
        // frames and must outlive this object.  `send_key_request` sends a
        // source-routed keyReq_v1 on its first hop and returns true when it
        // was handed to a connection.  `max_messages` and `timeout` bound the
        // queue; the config validation keeps both at least 1.  The queue is
        // not thread-safe and runs on the component's io_context thread.
        PendingMessageQueue(boost::asio::io_context& io,
                            const ComponentState& self,
                            KeyQueryManager::SendFunction send_key_request,
                            std::size_t max_messages,
                            std::chrono::seconds timeout,
                            DequeueFunction on_dequeue);
        ~PendingMessageQueue();

        PendingMessageQueue(const PendingMessageQueue&) = delete;
        PendingMessageQueue& operator=(const PendingMessageQueue&) = delete;

        // Queue a message.  An entry with an equal non-empty dedup_key already
        // present returns kDuplicate.  An entry with no missing keys or an
        // invalid key identifier returns kRejected.  When the queue is full,
        // the least recently used entry is dequeued first with kEvicted and a
        // final processing attempt.
        EnqueueResult enqueue(QueuedMessage entry);

        // A key became available from another path (broadcast, cache update,
        // keyResp_v1): complete matching outstanding requests and release any
        // pending entry whose remaining keys are now all present.  Returns the
        // number of entries dequeued as a result.
        std::size_t notify_key_available(const KeyIdentifier& key);

        KeyQueryManager& key_query_manager();
        const KeyQueryManager& key_query_manager() const;

        // Drop every queued message and cancel all outstanding key requests.
        // Used when the client connection that carried them has closed and no
        // response can arrive; returns the number of messages dropped.
        std::size_t clear(const std::string& reason);

        std::size_t size() const;
        bool empty() const;
        std::size_t max_messages() const;
        std::chrono::seconds timeout() const;

    private:
        struct Entry
        {
            QueuedMessage item;
            std::vector<KeyIdentifier> remaining;
            std::chrono::steady_clock::time_point deadline;
        };

        void on_key_result(uint64_t waiter_id,
                           const KeyIdentifier& key,
                           bool success,
                           const std::string& detail);
        void finish_entry(uint64_t entry_id,
                          PendingDequeueReason reason,
                          bool final_attempt,
                          const std::string& detail);
        void evict_oldest();
        void expire_due();
        void arm_timer();
        void on_timer(const boost::system::error_code& ec);

        KeyQueryManager key_manager_;
        std::size_t max_messages_;
        std::chrono::seconds timeout_;
        DequeueFunction on_dequeue_;
        LruMap<uint64_t, Entry> entries_;
        std::unordered_map<std::string, uint64_t> dedup_index_;
        boost::asio::steady_timer timer_;
        uint64_t next_entry_id_ = 1;
    };
}

#endif // DQVN_PENDINGMESSAGEQUEUE_H
