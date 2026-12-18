// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#ifndef DQVN_NODE_PENDINGSUBMISSIONQUEUE_H
#define DQVN_NODE_PENDINGSUBMISSIONQUEUE_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <LruMap.h>
#include <Message.h>

namespace dqvn::node
{

// One qsoSubmission_v1 frame held because its callsign signing key
// (publicKeyFingerprint) has not reached this node yet (T44, gh issue #37).
//
// The frame is kept whole, with the submitting connection's id and peer kind,
// because the node must later run the same handling path a freshly received
// submission takes: structural validation against the now-known key, the shard
// and duplicate rules, the store insert, and the acks/error back to the
// originator over that same connection.  `bytes` is the frame's wire size, used
// for the queue's byte bounds; `dedup_key` is the (matchHash, revision,
// fingerprint) identity that keeps a repeat from being queued twice.
struct QueuedSubmission
{
    dqvn::Message message;
    uint64_t conn_id = 0;
    bool from_client = false;
    std::string fingerprint;
    std::string dedup_key;
    std::size_t bytes = 0;
};

// A bounded waiting room for submissions whose callsign signing key is not
// known yet (T44).  The node is expected to look a submission's key up and,
// when it is absent, hand the frame here instead of refusing it at once; when
// a callsignSigningKey_v1 naming the fingerprint is stored, the node asks for
// the matching entries, runs them through the normal submission path, and
// answers each originator as if the frame had just arrived.
//
// The queue is a dqvn::LruMap keyed by the (matchHash, revision, fingerprint)
// deduplication key, so a repeat of a queued submission is not queued a second
// time and a full queue evicts the least recently used entry.  Four bounds keep
// a peer that names unknown fingerprints from growing the node's memory: at
// most 128 frames and 4 MiB overall, and 64 frames and 1 MiB for one
// fingerprint.  A cap evicts entries (telling each evicted originator
// ERR_SUBMISSION_UNKNOWN_KEY), and a single frame larger than the per-fingerprint
// or overall byte bound is rejected outright.  Each entry also has a deadline
// of the configured pendingSubmissionTimeoutSec; the timer answers an expired
// entry with ERR_SUBMISSION_UNKNOWN_KEY and drops it, so a key that never
// arrives does not hold a connection's submission forever.
//
// The queue is not thread-safe and runs on the node's io_context thread, like
// the connection tables and the key store.  The eviction callback runs on that
// thread either from enqueue() (when a cap evicted an entry) or from the timer
// (when an entry expired); it may send an error back to the originator.
class PendingSubmissionQueue
{
public:
    static constexpr std::size_t kMaxFrames = 128;
    static constexpr std::size_t kMaxBytes = 4 * 1024 * 1024;
    static constexpr std::size_t kMaxFramesPerFingerprint = 64;
    static constexpr std::size_t kMaxBytesPerFingerprint = 1024 * 1024;

    enum class EnqueueResult
    {
        kQueued,     // stored in the queue
        kDuplicate,  // (matchHash, revision, fingerprint) is already queued
        kRejected,   // a single frame exceeds a byte bound; nothing queued
    };

    // Called with an entry the timeout or a queue cap took out of the queue,
    // and the reason ("timed out" or "queue limit reached"), so the node can
    // answer its originator ERR_SUBMISSION_UNKNOWN_KEY.  Exceptions it throws
    // are caught and logged by the queue.
    using EvictCallback = std::function<void(const QueuedSubmission&,
                                             const std::string&)>;

    PendingSubmissionQueue(boost::asio::io_context& io,
                           std::chrono::seconds timeout,
                           EvictCallback on_evict);
    ~PendingSubmissionQueue();

    PendingSubmissionQueue(const PendingSubmissionQueue&) = delete;
    PendingSubmissionQueue& operator=(const PendingSubmissionQueue&) = delete;

    // The deduplication key for a submission's (fingerprint, matchHash,
    // revision) triple.  The fields are base64url/ASCII and contain neither
    // '|' nor the decimal revision's separators, so the joined form is
    // unambiguous.
    static std::string dedup_key(const std::string& fingerprint,
                                 const std::string& match_hash,
                                 int revision);

    // Queue `entry`.  A duplicate returns kDuplicate without changing the
    // existing entry.  When a cap is reached, the least recently used entry
    // (for that fingerprint or overall) is evicted and its callback invoked
    // before the new entry is inserted.  A frame whose `bytes` exceeds a byte
    // bound cannot be queued and returns kRejected.
    EnqueueResult enqueue(QueuedSubmission entry);

    // Remove and return every entry naming `fingerprint`, in the order they
    // were queued (oldest first).  The caller re-activates each one now that
    // the key is known.
    std::vector<QueuedSubmission> take_for_fingerprint(
        const std::string& fingerprint);

    std::size_t size() const { return entries_.size(); }
    std::size_t bytes() const;
    std::size_t frames_for_fingerprint(const std::string& fingerprint) const;
    std::size_t bytes_for_fingerprint(const std::string& fingerprint) const;
    std::chrono::seconds timeout() const { return timeout_; }

private:
    struct Stored
    {
        QueuedSubmission submission;
        std::chrono::steady_clock::time_point deadline;
    };

    // Find the least recently used queued key for `fingerprint`, if any.
    bool find_lru_for_fingerprint(const std::string& fingerprint,
                                  std::string& key) const;

    // The least recently used queued key overall, or "" when empty.
    std::string lru_key() const;

    // Remove `key`, copy its entry, then feed the copy to on_evict_.
    void evict(const std::string& key, const std::string& reason);

    void expire_due();
    void arm_timer();
    void on_timer(const boost::system::error_code& ec);

    LruMap<std::string, Stored> entries_;
    std::chrono::seconds timeout_;
    EvictCallback on_evict_;
    boost::asio::steady_timer timer_;
};

} // namespace dqvn::node

#endif // DQVN_NODE_PENDINGSUBMISSIONQUEUE_H
