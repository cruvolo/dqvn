// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "PendingMessageQueue.h"

#include "Log.h"

#include <algorithm>
#include <exception>
#include <utility>

namespace dqvn
{

namespace
{

const char*
dequeue_reason_text(PendingDequeueReason reason)
{
    switch (reason) {
    case PendingDequeueReason::kKeysResolved:
        return "keys resolved";
    case PendingDequeueReason::kKeyError:
        return "key error";
    case PendingDequeueReason::kTimeout:
        return "timeout";
    case PendingDequeueReason::kEvicted:
        return "evicted";
    }
    return "unknown";
}

} // namespace

PendingMessageQueue::PendingMessageQueue(
    boost::asio::io_context& io,
    const ComponentState& self,
    KeyQueryManager::SendFunction send_key_request,
    std::size_t max_messages,
    std::chrono::seconds timeout,
    DequeueFunction on_dequeue)
    : key_manager_(io, self, std::move(send_key_request), timeout)
    , max_messages_(max_messages)
    , timeout_(timeout)
    , on_dequeue_(std::move(on_dequeue))
    , entries_(max_messages)
    , timer_(io)
{
    key_manager_.set_result_callback(
        std::bind(&PendingMessageQueue::on_key_result,
                  this,
                  std::placeholders::_1,
                  std::placeholders::_2,
                  std::placeholders::_3,
                  std::placeholders::_4));
}

PendingMessageQueue::~PendingMessageQueue()
{
    timer_.cancel();
}

PendingMessageQueue::EnqueueResult
PendingMessageQueue::enqueue(QueuedMessage entry)
{
    if (max_messages_ == 0 || entry.missing_keys.empty()) {
        Log::debug() << "pending message queue: rejected "
                     << entry.message.header().msgId
                     << ": max_messages=" << max_messages_
                     << " missing_keys=" << entry.missing_keys.size();
        return EnqueueResult::kRejected;
    }

    std::vector<KeyIdentifier> keys;
    for (const KeyIdentifier& key : entry.missing_keys) {
        if (!key.is_valid()) {
            Log::warn() << "pending message queue: rejected "
                        << entry.message.header().msgId
                        << ": invalid key identifier " << key.key_string();
            return EnqueueResult::kRejected;
        }
        if (std::find(keys.begin(), keys.end(), key) == keys.end())
            keys.push_back(key);
    }
    entry.missing_keys = keys;

    if (entry.entry_id != 0) {
        // entry_id is assigned by the queue.  A dequeued entry still carrying
        // its id must not re-enter the pending queue, including after a final
        // processing attempt.
        return EnqueueResult::kRejected;
    }

    if (!entry.dedup_key.empty()) {
        const auto found = dedup_index_.find(entry.dedup_key);
        if (found != dedup_index_.end()) {
            if (entries_.contains(found->second)) {
                Log::debug() << "pending message queue: duplicate "
                             << entry.message.header().msgId << " dedup_key \""
                             << entry.dedup_key << "\" already entry "
                             << found->second;
                return EnqueueResult::kDuplicate;
            }
            dedup_index_.erase(found);
        }
    }

    if (entries_.size() >= max_messages_)
        evict_oldest();

    const uint64_t entry_id = next_entry_id_++;
    if (entry_id == 0)
        return EnqueueResult::kRejected;
    entry.entry_id = entry_id;

    Entry stored{entry, keys,
                 std::chrono::steady_clock::now() + timeout_};
    if (!entries_.insert(entry_id, std::move(stored))) {
        Log::error() << "pending message queue: could not insert entry "
                     << entry_id << " for " << entry.message.header().msgId;
        return EnqueueResult::kRejected;
    }
    if (!entry.dedup_key.empty())
        dedup_index_[entry.dedup_key] = entry_id;
    Log::info() << "pending message queue: queued entry " << entry_id
                << " message " << entry.message.header().msgId
                << " (" << entry.message.header().msgType << " from "
                << entry.message.header().src << ", "
                << entry.missing_keys.size() << " missing key(s), "
                << entries_.size() << "/" << max_messages_ << " held)";
    for (const KeyIdentifier& key : entry.missing_keys) {
        Log::debug() << "pending message queue: entry " << entry_id
                     << " requests key " << key.key_string();
    }
    arm_timer();

    for (const KeyIdentifier& key : keys) {
        if (!entries_.contains(entry_id))
            break;
        const std::string req_id =
            key_manager_.request_key(entry_id, key, entry.message);
        Log::debug() << "pending message queue: entry " << entry_id
                     << " key " << key.key_string() << " request "
                     << (req_id.empty() ? std::string("not sent") : req_id);
    }
    return EnqueueResult::kQueued;
}

void
PendingMessageQueue::on_key_result(uint64_t waiter_id,
                                   const KeyIdentifier& key,
                                   bool success,
                                   const std::string& detail)
{
    Entry* it = entries_.find(waiter_id);
    if (!it)
        return;
    if (!success) {
        // No retry or fallback is attempted; #106 (T57b) adds that and should
        // revise this error path.
        Log::debug() << "pending message queue: entry " << waiter_id
                     << " key " << key.key_string()
                     << " failed: " << detail;
        finish_entry(waiter_id, PendingDequeueReason::kKeyError, true, detail);
        return;
    }
    auto& remaining = it->remaining;
    const auto pos = std::find(remaining.begin(), remaining.end(), key);
    if (pos == remaining.end()) {
        Log::debug() << "pending message queue: entry " << waiter_id
                     << " already resolved key " << key.key_string();
        return;
    }
    remaining.erase(pos);
    Log::debug() << "pending message queue: entry " << waiter_id
                 << " resolved key " << key.key_string() << " ("
                 << remaining.size() << " key(s) remain)";
    if (remaining.empty())
        finish_entry(waiter_id, PendingDequeueReason::kKeysResolved, false,
                     std::string());
}

std::size_t
PendingMessageQueue::notify_key_available(const KeyIdentifier& key)
{
    std::size_t resolved = 0;
    std::vector<uint64_t> ids;
    for (auto it = entries_.begin(); it != entries_.end(); ++it)
        ids.push_back(it->first);
    for (const uint64_t entry_id : ids) {
        Entry* it = entries_.find(entry_id);
        if (!it)
            continue;
        auto& remaining = it->remaining;
        const std::size_t before = remaining.size();
        for (auto rit = remaining.begin(); rit != remaining.end();) {
            if (key_identifiers_match(*rit, key))
                rit = remaining.erase(rit);
            else
                ++rit;
        }
        if (remaining.size() == before)
            continue;
        if (remaining.empty()) {
            finish_entry(entry_id, PendingDequeueReason::kKeysResolved, false,
                         "key available");
            ++resolved;
        }
    }
    (void)key_manager_.notify_key_available(key);
    Log::debug() << "pending message queue: notify key available "
                 << key.key_string() << " resolved " << resolved
                 << " pending entry(ies)";
    return resolved;
}

void
PendingMessageQueue::evict_oldest()
{
    if (entries_.empty())
        return;
    auto it = entries_.end();
    --it;
    const uint64_t entry_id = it->first;
    Entry victim = it->second;
    if (!victim.item.dedup_key.empty()) {
        const auto found = dedup_index_.find(victim.item.dedup_key);
        if (found != dedup_index_.end() && found->second == entry_id)
            dedup_index_.erase(found);
    }
    entries_.erase(entry_id);
    key_manager_.remove_waiter(entry_id);

    PendingDequeue event(victim.item,
                         PendingDequeueReason::kEvicted,
                         true,
                         "queue limit reached");
    Log::info() << "pending message queue: evicted entry " << entry_id
                << " message " << victim.item.message.header().msgId
                << " (queue limit " << max_messages_ << "); dispatching final "
                << "processing attempt";
    if (on_dequeue_) {
        try {
            on_dequeue_(event);
        } catch (const std::exception& e) {
            Log::error() << "pending message queue: eviction callback for "
                         << event.entry.message.header().msgId << " threw: "
                         << e.what();
        } catch (...) {
            Log::error() << "pending message queue: eviction callback for "
                         << event.entry.message.header().msgId
                         << " threw an unknown exception";
        }
    }
}

void
PendingMessageQueue::finish_entry(uint64_t entry_id,
                                  PendingDequeueReason reason,
                                  bool final_attempt,
                                  const std::string& detail)
{
    Entry* it = entries_.find(entry_id);
    if (!it)
        return;
    Entry entry = *it;
    if (!entry.item.dedup_key.empty()) {
        const auto found = dedup_index_.find(entry.item.dedup_key);
        if (found != dedup_index_.end() && found->second == entry_id)
            dedup_index_.erase(found);
    }
    entries_.erase(entry_id);
    key_manager_.remove_waiter(entry_id);
    // The deadline timer is armed for the earliest queued entry.  Once this
    // entry leaves, re-arm it for whatever remains, or cancel it when the
    // queue is empty so an idle io_context with no other work can finish.
    if (entries_.empty())
        timer_.cancel();
    else
        arm_timer();

    PendingDequeue event(entry.item, reason, final_attempt, detail);
    Log::info() << "pending message queue: dequeued entry " << entry_id
                << " message " << entry.item.message.header().msgId
                << " reason " << dequeue_reason_text(reason)
                << (final_attempt ? " (final attempt)" : "")
                << (detail.empty() ? std::string() : " detail: " + detail)
                << "; " << entries_.size() << " entry(ies) remain";
    if (!on_dequeue_)
        return;
    try {
        on_dequeue_(event);
    } catch (const std::exception& e) {
        Log::error() << "pending message queue: dequeue callback for "
                     << event.entry.message.header().msgId << " threw: "
                     << e.what();
    } catch (...) {
        Log::error() << "pending message queue: dequeue callback for "
                     << event.entry.message.header().msgId
                     << " threw an unknown exception";
    }
}

void
PendingMessageQueue::expire_due()
{
    // Expired messages get one final local processing attempt with the keys
    // available now; no retry or fallback is performed.  #106 (T57b) should
    // revise this timeout path when retry/fallback lands.
    const auto now = std::chrono::steady_clock::now();
    for (;;) {
        uint64_t expired_id = 0;
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->second.deadline <= now) {
                expired_id = it->first;
                break;
            }
        }
        if (expired_id == 0)
            break;
        Log::debug() << "pending message queue: entry " << expired_id
                     << " deadline expired";
        finish_entry(expired_id, PendingDequeueReason::kTimeout, true,
                     "timed out");
    }
}

void
PendingMessageQueue::arm_timer()
{
    if (entries_.empty())
        return;
    std::chrono::steady_clock::time_point earliest =
        entries_.begin()->second.deadline;
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (it->second.deadline < earliest)
            earliest = it->second.deadline;
    }
    timer_.expires_at(earliest);
    timer_.async_wait(std::bind(&PendingMessageQueue::on_timer,
                                this,
                                std::placeholders::_1));
}

void
PendingMessageQueue::on_timer(const boost::system::error_code& ec)
{
    if (ec)
        return;
    expire_due();
    arm_timer();
}

KeyQueryManager&
PendingMessageQueue::key_query_manager()
{
    return key_manager_;
}

const KeyQueryManager&
PendingMessageQueue::key_query_manager() const
{
    return key_manager_;
}

std::size_t
PendingMessageQueue::clear(const std::string& reason)
{
    const std::size_t dropped = entries_.size();
    entries_.clear();
    dedup_index_.clear();
    key_manager_.cancel_all();
    timer_.cancel();
    if (dropped > 0) {
        Log::info() << "pending message queue: dropped " << dropped
                    << " pending message(s): " << reason;
    }
    return dropped;
}

std::size_t
PendingMessageQueue::size() const
{
    return entries_.size();
}

bool
PendingMessageQueue::empty() const
{
    return entries_.empty();
}

std::size_t
PendingMessageQueue::max_messages() const
{
    return max_messages_;
}

std::chrono::seconds
PendingMessageQueue::timeout() const
{
    return timeout_;
}

} // namespace dqvn
