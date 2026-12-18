// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include "PendingSubmissionQueue.h"

#include <Log.h>

#include <algorithm>
#include <exception>
#include <utility>

namespace dqvn::node
{

PendingSubmissionQueue::PendingSubmissionQueue(boost::asio::io_context& io,
                                               std::chrono::seconds timeout,
                                               EvictCallback on_evict)
    : entries_(kMaxFrames)
    , timeout_(timeout)
    , on_evict_(std::move(on_evict))
    , timer_(io)
{
}

PendingSubmissionQueue::~PendingSubmissionQueue()
{
    timer_.cancel();
}

std::string
PendingSubmissionQueue::dedup_key(const std::string& fingerprint,
                                  const std::string& match_hash,
                                  int revision)
{
    return fingerprint + "|" + std::to_string(revision) + "|" + match_hash;
}

std::size_t
PendingSubmissionQueue::bytes() const
{
    std::size_t total = 0;
    for (auto it = entries_.begin(); it != entries_.end(); ++it)
        total += it->second.submission.bytes;
    return total;
}

std::size_t
PendingSubmissionQueue::frames_for_fingerprint(const std::string& fingerprint) const
{
    std::size_t count = 0;
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (it->second.submission.fingerprint == fingerprint)
            ++count;
    }
    return count;
}

std::size_t
PendingSubmissionQueue::bytes_for_fingerprint(const std::string& fingerprint) const
{
    std::size_t total = 0;
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (it->second.submission.fingerprint == fingerprint)
            total += it->second.submission.bytes;
    }
    return total;
}

bool
PendingSubmissionQueue::find_lru_for_fingerprint(const std::string& fingerprint,
                                                 std::string& key) const
{
    bool found = false;
    // Iteration is most recently used first, so the final match is the least
    // recently used entry for that fingerprint.
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (it->second.submission.fingerprint == fingerprint) {
            key = it->first;
            found = true;
        }
    }
    return found;
}

std::string
PendingSubmissionQueue::lru_key() const
{
    if (entries_.empty())
        return std::string();
    auto it = entries_.end();
    --it;
    return it->first;
}

void
PendingSubmissionQueue::evict(const std::string& key, const std::string& reason)
{
    const Stored* found = entries_.peek(key);
    if (!found)
        return;
    QueuedSubmission victim = found->submission;
    entries_.erase(key);

    if (!on_evict_)
        return;
    try {
        on_evict_(victim, reason);
    } catch (const std::exception& e) {
        Log::error() << "pending submission queue: eviction callback for "
                     << victim.message.header().msgId << " threw: " << e.what();
    } catch (...) {
        Log::error() << "pending submission queue: eviction callback for "
                     << victim.message.header().msgId
                     << " threw an unknown exception";
    }
}

PendingSubmissionQueue::EnqueueResult
PendingSubmissionQueue::enqueue(QueuedSubmission entry)
{
    if (entries_.contains(entry.dedup_key))
        return EnqueueResult::kDuplicate;
    if (entry.bytes > kMaxBytesPerFingerprint || entry.bytes > kMaxBytes)
        return EnqueueResult::kRejected;

    // Make room under the per-fingerprint bounds first, then the overall ones.
    // Each eviction can remove only one entry, so recompute the totals after
    // each victim rather than tracking them incrementally.
    const std::string fingerprint = entry.fingerprint;
    while (frames_for_fingerprint(fingerprint) >= kMaxFramesPerFingerprint
           || bytes_for_fingerprint(fingerprint) + entry.bytes
                  > kMaxBytesPerFingerprint) {
        std::string key;
        if (!find_lru_for_fingerprint(fingerprint, key))
            break;
        evict(key, "queue limit reached");
    }
    while (entries_.size() >= kMaxFrames
           || bytes() + entry.bytes > kMaxBytes) {
        const std::string key = lru_key();
        if (key.empty())
            break;
        evict(key, "queue limit reached");
    }

    // A single entry that could not fit even after evicting everything is
    // refused rather than allowed to break the bound; the caller answers it
    // ERR_SUBMISSION_UNKNOWN_KEY at once.
    if (entries_.size() >= kMaxFrames || bytes() + entry.bytes > kMaxBytes
        || frames_for_fingerprint(fingerprint) >= kMaxFramesPerFingerprint
        || bytes_for_fingerprint(fingerprint) + entry.bytes
               > kMaxBytesPerFingerprint) {
        return EnqueueResult::kRejected;
    }

    const std::string key = entry.dedup_key;
    const auto deadline = std::chrono::steady_clock::now() + timeout_;
    if (!entries_.insert(key, Stored{std::move(entry), deadline}))
        return EnqueueResult::kDuplicate;
    arm_timer();
    return EnqueueResult::kQueued;
}

std::vector<QueuedSubmission>
PendingSubmissionQueue::take_for_fingerprint(const std::string& fingerprint)
{
    std::vector<QueuedSubmission> result;
    std::vector<std::string> keys;
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (it->second.submission.fingerprint == fingerprint) {
            result.push_back(it->second.submission);
            keys.push_back(it->first);
        }
    }
    for (const std::string& key : keys)
        entries_.erase(key);
    // Iteration is most recently used first; reverse to the queued order.
    std::reverse(result.begin(), result.end());
    return result;
}

void
PendingSubmissionQueue::expire_due()
{
    const auto now = std::chrono::steady_clock::now();
    std::vector<std::string> expired;
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (it->second.deadline <= now)
            expired.push_back(it->first);
    }
    for (const std::string& key : expired)
        evict(key, "timed out");
}

void
PendingSubmissionQueue::arm_timer()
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
    timer_.async_wait(std::bind(&PendingSubmissionQueue::on_timer, this,
                                std::placeholders::_1));
}

void
PendingSubmissionQueue::on_timer(const boost::system::error_code& ec)
{
    if (ec)
        return;
    expire_due();
    arm_timer();
}

} // namespace dqvn::node
