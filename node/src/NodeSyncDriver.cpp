// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include "NodeSyncDriver.h"

#include <Base64.h>
#include <Bytes.h>
#include <Log.h>
#include <ProtocolErrors.h>
#include <Util.h>

#include <boost/asio/steady_timer.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <exception>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace dqvn::node
{

namespace
{

// How long the responder waits after a peer's last sync request before
// starting its own reverse pass against that peer.  A new request from the
// peer resets the timer, so this approximates "when the transaction is
// complete" without adding a session-end message.
constexpr int kReverseSyncDebounceMs = 500;

// A compare response that leaves this many nodes queued is a broad
// disagreement; switch to a summary sweep over the shard instead of
// descending each subtree with compares.
constexpr std::size_t kSummaryFanoutThreshold = 8;

// Cap summary rounds within one pass so a peer whose data never converges
// falls back to compare and the no-progress rules rather than looping.
constexpr unsigned kMaxSummaryRounds = 3;

// The compare span for a node at `level`: at most six levels (64 child
// references per response) and never past the leaves.  The span does not depend
// on record counts, so both peers agree on it for a given level.
unsigned
compare_span_for_level(unsigned level)
{
    if (level >= dqvn::HashTree::kDepth)
        return 0;
    return std::min<unsigned>(6, dqvn::HashTree::kDepth - level);
}

// The position of the shard root at its own level (the same shift
// HashTree's shard_position() applies).
uint32_t
shard_root_position(const dqvn::HashTree::ShardMask& shard)
{
    const unsigned depth = shard.depth();
    if (depth == 0)
        return 0;
    if (depth >= dqvn::HashTree::kDepth)
        return shard.value;
    return static_cast<uint32_t>(shard.value) >> (dqvn::HashTree::kDepth - depth);
}

void
fill_request_common(dqvn::SubmissionsSyncReqPayload& req,
                    const dqvn::HashTree& store,
                    const dqvn::HashTree::ShardMask& shard)
{
    req.shardBitmask = shard.bitmask;
    req.shardValue = shard.value;
    req.rootEpoch = store.epoch();
    req.treeSizeRecords = store.stats().records;
}

// Convert one fetched submissionsSyncResp_v1 record to a store Entry.  The
// responder sends the in-memory signed core (with the base64 `payload`
// field); Entry::from_line reads the stored-line shape (payloadStr), so the
// payload is decoded into a string here.  Entry::from_line then validates the
// record exactly as a bucket line is validated and computes the entry id.
dqvn::Entry
entry_from_sync_record(const dqvn::SyncRecord& record)
{
    nlohmann::json line;
    line["hash"] = record.hash;
    line["submitted"] = record.submitted;
    nlohmann::json msg = record.msg;
    const std::string payload_b64 = msg.at("payload").get<std::string>();
    const std::vector<uint8_t> raw = dqvn::Base64::decode(payload_b64);
    msg.erase("payload");
    msg["payloadStr"] = dqvn::Bytes::to_string(raw);
    line["msg"] = std::move(msg);
    return dqvn::Entry::from_line(line);
}

const char*
request_kind_name(int kind)
{
    switch (kind) {
    case 0:
        return "none";
    case 1:
        return "probe";
    case 2:
        return "compare";
    case 3:
        return "fetch";
    case 4:
        return "summary";
    }
    return "unknown";
}

} // namespace

enum class NodeSyncDriver::RequestKind
{
    none,
    probe,
    compare,
    fetch,
    summary
};

struct NodeSyncDriver::PeerState
{
    PeerState(boost::asio::io_context& io,
              const std::string& id,
              uint64_t connection_id,
              uint16_t shard_mask,
              uint16_t shard_val)
        : peer_id(id)
        , conn_id(connection_id)
        , shard_bitmask(shard_mask)
        , shard_value(shard_val)
        , reverse_timer(io)
        , periodic_timer(io)
    {
    }

    std::string peer_id;
    uint64_t conn_id = 0;
    uint16_t shard_bitmask = 0;
    uint16_t shard_value = 0;
    bool same_shard = false;
    bool unavailable = false;

    bool pass_active = false;
    bool pass_pending = false;
    bool propagate_after_pass = false;
    uint64_t pass_records_received = 0;
    uint64_t pass_records_accepted = 0;

    RequestKind waiting = NodeSyncDriver::RequestKind::none;
    std::string outstanding_msg_id;

    // The peer's state from its latest sync response.
    dqvn::Hash256 peer_root;
    uint64_t peer_epoch = 0;

    // The peer's record count from its latest sync request, when one has
    // arrived on this connection.  Used to choose summary catch-up.
    bool peer_records_known = false;
    uint64_t peer_records = 0;

    // Compare descent state: the node the outstanding compare asks about, the
    // pending nodes to ask about, and the leaf buckets a disagreeing compare
    // found whose peer records are to be fetched.
    unsigned cur_level = 0;
    uint32_t cur_pos = 0;
    unsigned cur_span = 0;
    std::deque<std::pair<unsigned, uint32_t>> compare_queue;
    std::map<uint16_t, dqvn::Hash256> pending_buckets;

    // Buckets already fetched in this pass with the peer leaf digest named,
    // so a bucket whose records we already held (we are the superset) is not
    // fetched again for the same peer digest.
    std::map<uint16_t, dqvn::Hash256> attempted_buckets;

    // Summary sweep state: the next bucket range to ask for and the range
    // currently in flight.  The sweep covers the shard in fixed ranges of at
    // most syncMaxBuckets, with no adaptive splitting on an oversized response
    // (a refused summary range falls back to compare).
    bool summary_disabled = false;
    unsigned summary_rounds = 0;
    uint32_t summary_next_bucket = 0;
    uint16_t summary_start = 0;
    uint16_t summary_end = 0;

    // Fetch wave state: the buckets this wave is fetching, the contiguous
    // ranges they were grouped into, the range and cursor in flight, and the
    // records received/accepted in the wave.
    std::map<uint16_t, dqvn::Hash256> wave_buckets;
    std::deque<std::pair<uint16_t, uint16_t>> fetch_ranges;
    uint16_t fetch_start = 0;
    uint16_t fetch_end = 0;
    std::string fetch_cursor;
    uint64_t wave_records_received = 0;
    uint64_t wave_records_accepted = 0;
    int no_progress_rounds = 0;

    // Reverse-sync debounce (responder side).
    bool reverse_needed = false;
    boost::asio::steady_timer reverse_timer;
    boost::asio::steady_timer periodic_timer;
};

NodeSyncDriver::NodeSyncDriver(boost::asio::io_context& io,
                               NodeState& node,
                               dqvn::HashTree& store,
                               int sync_interval_sec,
                               std::size_t max_buckets)
    : io_(io)
    , node_(node)
    , store_(store)
    , sync_interval_sec_(sync_interval_sec > 0 ? sync_interval_sec : 300)
    , max_buckets_(max_buckets > 0 ? max_buckets : 1)
{
}

NodeSyncDriver::~NodeSyncDriver()
{
    stop();
}

void
NodeSyncDriver::set_send_callback(SendToPeer callback)
{
    send_callback_ = std::move(callback);
}

void
NodeSyncDriver::stop()
{
    for (auto& entry : peers_) {
        entry.second->reverse_timer.cancel();
        entry.second->periodic_timer.cancel();
    }
    peers_.clear();
}

void
NodeSyncDriver::on_peer_established(uint64_t conn_id,
                                   const std::string& peer_id,
                                   uint16_t shard_bitmask,
                                   uint16_t shard_value)
{
    if (peer_id.empty())
        return;

    const auto existing = peers_.find(peer_id);
    if (existing != peers_.end()) {
        if (existing->second->conn_id == conn_id && existing->second->same_shard)
            return;
        existing->second->reverse_timer.cancel();
        existing->second->periodic_timer.cancel();
        peers_.erase(existing);
    }

    const dqvn::HashTree::ShardMask local = store_.shard();
    if (shard_bitmask != local.bitmask || shard_value != local.value) {
        Log::debug() << "sync: peer " << peer_id << ": advertised shard mask "
                     << shard_bitmask << " value " << shard_value
                     << " does not match ours (mask " << local.bitmask << " value "
                     << local.value << "); not syncing";
        return;
    }

    auto state = std::make_unique<PeerState>(
        io_, peer_id, conn_id, shard_bitmask, shard_value);
    state->same_shard = true;
    PeerState& ref = *state;
    peers_.emplace(peer_id, std::move(state));
    Log::debug() << "sync: peer " << peer_id << ": established same-shard connection "
                 << "(conn " << conn_id << "); starting sync";
    arm_periodic_timer(ref);
    request_pass(ref);
}

void
NodeSyncDriver::on_peer_closed(uint64_t conn_id, const std::string& peer_id)
{
    const auto it = peers_.find(peer_id);
    if (it == peers_.end())
        return;
    if (conn_id != 0 && it->second->conn_id != conn_id)
        return;  // an older connection of the same peer id closed
    Log::debug() << "sync: peer " << peer_id << ": connection closed; dropping sync state";
    it->second->reverse_timer.cancel();
    it->second->periodic_timer.cancel();
    peers_.erase(it);
}

void
NodeSyncDriver::arm_periodic_timer(PeerState& peer)
{
    if (sync_interval_sec_ <= 0)
        return;
    peer.periodic_timer.expires_after(std::chrono::seconds(sync_interval_sec_));
    peer.periodic_timer.async_wait(
        std::bind(&NodeSyncDriver::on_periodic_timer, this, peer.peer_id,
                  std::placeholders::_1));
}

void
NodeSyncDriver::on_periodic_timer(const std::string& peer_id,
                                  const boost::system::error_code& ec)
{
    if (ec)
        return;
    const auto it = peers_.find(peer_id);
    if (it == peers_.end())
        return;
    PeerState& peer = *it->second;
    arm_periodic_timer(peer);
    Log::debug() << "sync: peer " << peer_id << ": periodic sync";
    request_pass(peer);
}

void
NodeSyncDriver::arm_reverse_timer(PeerState& peer)
{
    peer.reverse_timer.expires_after(std::chrono::milliseconds(kReverseSyncDebounceMs));
    peer.reverse_timer.async_wait(
        std::bind(&NodeSyncDriver::on_reverse_timer, this, peer.peer_id,
                  std::placeholders::_1));
}

void
NodeSyncDriver::on_reverse_timer(const std::string& peer_id,
                                 const boost::system::error_code& ec)
{
    if (ec)
        return;
    const auto it = peers_.find(peer_id);
    if (it == peers_.end())
        return;
    PeerState& peer = *it->second;
    if (!peer.reverse_needed)
        return;
    peer.reverse_needed = false;
    Log::info() << "sync: peer " << peer_id
                << ": peer's sync appeared complete; starting reverse sync";
    if (peer.pass_active)
        peer.pass_pending = true;
    else
        request_pass(peer);
}

void
NodeSyncDriver::on_sync_request_from_peer(const std::string& peer_id,
                                          bool hashes_disagreed,
                                          uint64_t peer_records)
{
    const auto it = peers_.find(peer_id);
    if (it == peers_.end())
        return;
    PeerState& peer = *it->second;
    if (!peer.same_shard)
        return;
    peer.peer_records = peer_records;
    peer.peer_records_known = true;
    if (hashes_disagreed)
        peer.reverse_needed = true;
    if (peer.reverse_needed)
        arm_reverse_timer(peer);
}

void
NodeSyncDriver::on_store_resumed()
{
    Log::info() << "sync: store resumed; querying " << peers_.size()
                << " connected peer(s)";
    std::vector<std::string> ids;
    ids.reserve(peers_.size());
    for (const auto& entry : peers_)
        ids.push_back(entry.first);
    for (const std::string& id : ids) {
        const auto it = peers_.find(id);
        if (it != peers_.end())
            request_pass(*it->second);
    }
}

void
NodeSyncDriver::request_pass(PeerState& peer)
{
    try {
        if (!peer.same_shard || peer.unavailable)
            return;
        if (store_.is_quiesced()) {
            Log::debug() << "sync: peer " << peer.peer_id
                         << ": store quiesced; deferring sync pass";
            return;
        }
        if (peer.pass_active) {
            peer.pass_pending = true;
            return;
        }
        start_pass(peer);
    } catch (const std::exception& e) {
        Log::error() << "sync: peer " << peer.peer_id << ": starting pass failed: "
                     << dqvn::sanitize_log_text(e.what());
        abort_pass(peer, std::string("internal error: ") + e.what());
    }
}

void
NodeSyncDriver::start_pass(PeerState& peer)
{
    peer.pass_active = true;
    peer.pass_pending = false;
    peer.propagate_after_pass = false;
    peer.pass_records_received = 0;
    peer.pass_records_accepted = 0;
    peer.attempted_buckets.clear();
    peer.compare_queue.clear();
    peer.pending_buckets.clear();
    peer.wave_buckets.clear();
    peer.fetch_ranges.clear();
    peer.fetch_cursor.clear();
    peer.no_progress_rounds = 0;
    peer.summary_rounds = 0;
    peer.summary_next_bucket = 0;
    peer.summary_start = 0;
    peer.summary_end = 0;
    peer.waiting = RequestKind::none;
    peer.outstanding_msg_id.clear();
    Log::info() << "sync: peer " << peer.peer_id << ": starting sync pass";
    send_probe(peer);
}

void
NodeSyncDriver::complete_pass(PeerState& peer)
{
    const bool propagate = peer.propagate_after_pass;
    Log::info() << "sync: peer " << peer.peer_id << ": pass complete: "
                << peer.pass_records_received << " record(s) received, "
                << peer.pass_records_accepted << " change(s) applied";
    peer.pass_active = false;
    peer.propagate_after_pass = false;
    peer.waiting = RequestKind::none;
    peer.outstanding_msg_id.clear();
    peer.compare_queue.clear();
    peer.pending_buckets.clear();
    peer.wave_buckets.clear();
    peer.fetch_ranges.clear();
    peer.fetch_cursor.clear();
    peer.summary_next_bucket = 0;
    peer.summary_start = 0;
    peer.summary_end = 0;

    if (propagate) {
        // DQ12: after a sync that changed the store, start a pass with the
        // node's other same-shard peers immediately; synced records are never
        // re-flooded.
        std::vector<std::string> others;
        for (const auto& entry : peers_) {
            if (entry.first != peer.peer_id
                && entry.second->same_shard
                && !entry.second->unavailable)
                others.push_back(entry.first);
        }
        for (const std::string& id : others) {
            const auto it = peers_.find(id);
            if (it != peers_.end())
                request_pass(*it->second);
        }
    }

    if (peer.pass_pending) {
        peer.pass_pending = false;
        request_pass(peer);
    }
}

void
NodeSyncDriver::abort_pass(PeerState& peer,
                           const std::string& reason,
                           bool unavailable)
{
    Log::warn() << "sync: peer " << peer.peer_id << ": pass aborted: "
                << dqvn::sanitize_log_text(reason);
    peer.pass_active = false;
    peer.pass_pending = false;
    peer.propagate_after_pass = false;
    peer.waiting = RequestKind::none;
    peer.outstanding_msg_id.clear();
    peer.compare_queue.clear();
    peer.pending_buckets.clear();
    peer.wave_buckets.clear();
    peer.fetch_ranges.clear();
    peer.fetch_cursor.clear();
    peer.summary_next_bucket = 0;
    peer.summary_start = 0;
    peer.summary_end = 0;
    if (unavailable)
        peer.unavailable = true;
}

bool
NodeSyncDriver::send_request(PeerState& peer,
                             std::unique_ptr<dqvn::MsgPayload> payload,
                             RequestKind kind)
{
    if (!send_callback_)
        return false;
    try {
        dqvn::Message msg(std::move(payload), node_, peer.peer_id, dqvn::now() + 30);
        const std::string msg_id = msg.header().msgId;
        peer.waiting = kind;
        peer.outstanding_msg_id = msg_id;
        Log::debug() << "sync: peer " << peer.peer_id << ": sending "
                     << request_kind_name(static_cast<int>(kind)) << " " << msg_id;
        if (!send_callback_(peer.peer_id, msg)) {
            peer.waiting = RequestKind::none;
            peer.outstanding_msg_id.clear();
            return false;
        }
        return true;
    } catch (const std::exception& e) {
        Log::error() << "sync: peer " << peer.peer_id
                     << ": could not build sync request: "
                     << dqvn::sanitize_log_text(e.what());
        peer.waiting = RequestKind::none;
        peer.outstanding_msg_id.clear();
        return false;
    }
}

void
NodeSyncDriver::send_probe(PeerState& peer)
{
    try {
        const dqvn::HashTree::ShardMask shard = store_.shard();
        auto req = std::make_unique<dqvn::SubmissionsSyncReqPayload>();
        fill_request_common(*req, store_, shard);
        req->syncType = "probe";
        req->rootHash = store_.shard_root().to_base64();
        if (!send_request(peer, std::move(req), RequestKind::probe))
            abort_pass(peer, "could not send probe request");
    } catch (const std::exception& e) {
        abort_pass(peer, std::string("could not build probe request: ") + e.what());
    }
}

bool
NodeSyncDriver::can_use_summary(const PeerState& peer) const
{
    return !peer.summary_disabled && peer.summary_rounds < kMaxSummaryRounds;
}

bool
NodeSyncDriver::should_use_summary(const PeerState& peer) const
{
    if (!can_use_summary(peer))
        return false;
    const uint64_t local_records = store_.stats().records;
    // An empty store has no local subtrees to compare against, so the whole
    // shard has to be discovered.
    if (local_records == 0)
        return true;
    // When the peer's count is known and the local store has less than half as
    // many records, the counts differ by more than 50 percent and a summary
    // sweep finds every differing bucket in one pass over the bucket space.
    if (peer.peer_records_known && local_records < peer.peer_records
        && local_records < peer.peer_records - local_records)
        return true;
    return false;
}

void
NodeSyncDriver::begin_descent(PeerState& peer)
{
    if (should_use_summary(peer))
        begin_summary(peer);
    else
        begin_compare(peer);
}

void
NodeSyncDriver::begin_summary(PeerState& peer)
{
    peer.compare_queue.clear();
    peer.pending_buckets.clear();
    ++peer.summary_rounds;
    peer.summary_next_bucket = store_.shard().first_bucket();
    Log::debug() << "sync: peer " << peer.peer_id
                 << ": starting summary sweep (round " << peer.summary_rounds
                 << ", local records " << store_.stats().records << ")";
    send_summary_next(peer);
}

void
NodeSyncDriver::send_summary_next(PeerState& peer)
{
    try {
        const dqvn::HashTree::ShardMask shard = store_.shard();
        const uint32_t last_bucket = static_cast<uint32_t>(shard.first_bucket())
            + shard.bucket_count() - 1;
        if (peer.summary_next_bucket > last_bucket) {
            if (!peer.pending_buckets.empty())
                start_fetch_wave(peer);
            else
                complete_pass(peer);
            return;
        }
        const uint32_t remaining = last_bucket - peer.summary_next_bucket + 1;
        const uint32_t width = static_cast<uint32_t>(
            std::min<uint64_t>(max_buckets_, remaining));
        const uint32_t start = peer.summary_next_bucket;
        const uint32_t end = start + width - 1;
        peer.summary_start = static_cast<uint16_t>(start);
        peer.summary_end = static_cast<uint16_t>(end);

        const dqvn::HashTree::ShardMask current = store_.shard();
        auto req = std::make_unique<dqvn::SubmissionsSyncReqPayload>();
        fill_request_common(*req, store_, current);
        req->syncType = "summary";
        dqvn::SyncSummaryRequest body;
        body.bucketStart = peer.summary_start;
        body.bucketEnd = peer.summary_end;
        req->summary = std::move(body);
        if (!send_request(peer, std::move(req), RequestKind::summary))
            abort_pass(peer, "could not send summary request");
    } catch (const std::exception& e) {
        abort_pass(peer, std::string("could not build summary request: ") + e.what());
    }
}

void
NodeSyncDriver::handle_summary_response(
    PeerState& peer,
    const dqvn::SubmissionsSyncRespPayload& resp)
{
    if (!resp.summaries) {
        abort_pass(peer, "summary response has no summaries array");
        return;
    }
    std::vector<dqvn::HashTree::BucketSummary> local_rows;
    store_.summaries(peer.summary_start, peer.summary_end, local_rows);
    std::map<uint16_t, dqvn::HashTree::BucketSummary> local_by_bucket;
    for (const dqvn::HashTree::BucketSummary& row : local_rows)
        local_by_bucket.emplace(row.bucket, row);

    for (const dqvn::SyncBucketSummary& row : *resp.summaries) {
        if (row.bucket < peer.summary_start || row.bucket > peer.summary_end) {
            abort_pass(peer,
                       "summary response bucket " + std::to_string(row.bucket)
                           + " is outside the requested range");
            return;
        }
        const dqvn::Hash256 peer_digest = dqvn::Hash256::from_base64(row.leafDigest);
        const auto local_it = local_by_bucket.find(row.bucket);
        if (local_it != local_by_bucket.end()
            && local_it->second.leaf_digest == peer_digest) {
            if (local_it->second.count != row.count) {
                Log::debug() << "sync: peer " << peer.peer_id << ": summary bucket "
                             << row.bucket << " has matching leaf digest but peer "
                             << "count " << row.count << " differs from local "
                             << local_it->second.count;
            }
            continue;
        }
        const auto attempted = peer.attempted_buckets.find(row.bucket);
        if (attempted != peer.attempted_buckets.end()
            && attempted->second == peer_digest)
            continue;
        peer.pending_buckets[row.bucket] = peer_digest;
    }

    peer.summary_next_bucket = static_cast<uint32_t>(peer.summary_end) + 1;
    send_summary_next(peer);
}

void
NodeSyncDriver::begin_compare(PeerState& peer)
{
    peer.compare_queue.clear();
    peer.pending_buckets.clear();
    const dqvn::HashTree::ShardMask shard = store_.shard();
    peer.compare_queue.emplace_back(store_.root_depth(), shard_root_position(shard));
    send_compare_next(peer);
}

void
NodeSyncDriver::send_compare_next(PeerState& peer)
{
    try {
        if (peer.compare_queue.empty()) {
            if (!peer.pending_buckets.empty())
                start_fetch_wave(peer);
            else
                complete_pass(peer);
            return;
        }
        const std::pair<unsigned, uint32_t> node = peer.compare_queue.front();
        peer.compare_queue.pop_front();
        const unsigned level = node.first;
        const uint32_t pos = node.second;

        const unsigned span = compare_span_for_level(level);

        std::vector<dqvn::HashTree::ChildValue> local;
        store_.child_values(level, pos, span, local);
        peer.cur_level = level;
        peer.cur_pos = pos;
        peer.cur_span = span;

        const dqvn::HashTree::ShardMask shard = store_.shard();
        auto req = std::make_unique<dqvn::SubmissionsSyncReqPayload>();
        fill_request_common(*req, store_, shard);
        req->syncType = "compare";
        req->rootHash = store_.shard_root().to_base64();
        dqvn::SyncCompareRequest body;
        body.level = static_cast<uint16_t>(level);
        body.pos = pos;
        body.span = static_cast<uint16_t>(span);
        body.children.reserve(local.size());
        for (const dqvn::HashTree::ChildValue& child : local)
            body.children.push_back(child.index);
        req->compare = std::move(body);
        if (!send_request(peer, std::move(req), RequestKind::compare))
            abort_pass(peer, "could not send compare request");
    } catch (const std::exception& e) {
        abort_pass(peer, std::string("could not build compare request: ") + e.what());
    }
}

void
NodeSyncDriver::handle_compare_response(
    PeerState& peer,
    const dqvn::SubmissionsSyncRespPayload& resp)
{
    if (!resp.childHashes) {
        abort_pass(peer, "compare response has no childHashes");
        return;
    }

    std::map<uint16_t, dqvn::Hash256> peer_children;
    for (const dqvn::SyncChildHash& child : *resp.childHashes)
        peer_children.emplace(child.index, dqvn::Hash256::from_base64(child.hash));

    std::vector<dqvn::HashTree::ChildValue> local_values;
    store_.child_values(peer.cur_level, peer.cur_pos, peer.cur_span, local_values);
    std::map<uint16_t, dqvn::Hash256> local_children;
    for (const dqvn::HashTree::ChildValue& child : local_values)
        local_children.emplace(child.index, child.value);

    if (peer.cur_span == 0) {
        // With span 0 the one reported descendant is the node itself.  Equal
        // or empty on the peer means nothing to descend; a difference at an
        // interior level splits into the node's two children, and at level 16
        // it is a bucket to fetch.
        if (peer_children.empty())
            return;
        const dqvn::Hash256& peer_val = peer_children.begin()->second;
        const auto local_it = local_children.find(0);
        if (local_it != local_children.end() && local_it->second == peer_val)
            return;
        if (peer.cur_level >= dqvn::HashTree::kDepth) {
            const uint16_t bucket = static_cast<uint16_t>(peer.cur_pos);
            const auto attempted = peer.attempted_buckets.find(bucket);
            if (attempted == peer.attempted_buckets.end()
                || attempted->second != peer_val)
                peer.pending_buckets[bucket] = peer_val;
            return;
        }
        const uint32_t left = peer.cur_pos * 2;
        peer.compare_queue.emplace_back(peer.cur_level + 1, left);
        peer.compare_queue.emplace_back(peer.cur_level + 1, left + 1);
        return;
    }

    const unsigned descendant_level = peer.cur_level + peer.cur_span;
    const uint32_t base = peer.cur_pos << peer.cur_span;
    for (const auto& entry : peer_children) {
        const uint16_t index = entry.first;
        const dqvn::Hash256& peer_val = entry.second;
        const auto local_it = local_children.find(index);
        if (local_it != local_children.end() && local_it->second == peer_val)
            continue;
        const uint32_t child_pos = base + index;
        if (descendant_level == dqvn::HashTree::kDepth) {
            const uint16_t bucket = static_cast<uint16_t>(child_pos);
            const auto attempted = peer.attempted_buckets.find(bucket);
            if (attempted == peer.attempted_buckets.end()
                || attempted->second != peer_val)
                peer.pending_buckets[bucket] = peer_val;
        } else {
            peer.compare_queue.emplace_back(descendant_level, child_pos);
        }
    }
}

void
NodeSyncDriver::start_fetch_wave(PeerState& peer)
{
    peer.wave_buckets = std::move(peer.pending_buckets);
    peer.pending_buckets.clear();
    peer.fetch_ranges.clear();
    peer.fetch_cursor.clear();
    peer.wave_records_received = 0;
    peer.wave_records_accepted = 0;

    auto it = peer.wave_buckets.begin();
    while (it != peer.wave_buckets.end()) {
        const uint16_t start = it->first;
        uint16_t end = start;
        std::size_t count = 1;
        auto next = std::next(it);
        while (next != peer.wave_buckets.end()
               && static_cast<uint32_t>(next->first) == static_cast<uint32_t>(end) + 1
               && count < max_buckets_) {
            end = next->first;
            ++count;
            ++next;
        }
        peer.fetch_ranges.emplace_back(start, end);
        it = next;
    }
    if (peer.fetch_ranges.empty()) {
        complete_pass(peer);
        return;
    }
    send_next_fetch_range(peer);
}

void
NodeSyncDriver::send_next_fetch_range(PeerState& peer)
{
    if (peer.fetch_ranges.empty()) {
        finish_fetch_wave(peer);
        return;
    }
    const std::pair<uint16_t, uint16_t> range = peer.fetch_ranges.front();
    peer.fetch_start = range.first;
    peer.fetch_end = range.second;
    peer.fetch_cursor.clear();
    send_fetch_request(peer);
}

void
NodeSyncDriver::send_fetch_request(PeerState& peer)
{
    try {
        const dqvn::HashTree::ShardMask shard = store_.shard();
        auto req = std::make_unique<dqvn::SubmissionsSyncReqPayload>();
        fill_request_common(*req, store_, shard);
        req->syncType = "fetch";
        dqvn::SyncFetchRequest body;
        body.bucketStart = peer.fetch_start;
        body.bucketEnd = peer.fetch_end;
        body.cursor = peer.fetch_cursor;
        req->fetch = std::move(body);
        if (!send_request(peer, std::move(req), RequestKind::fetch))
            abort_pass(peer, "could not send fetch request");
    } catch (const std::exception& e) {
        abort_pass(peer, std::string("could not build fetch request: ") + e.what());
    }
}

void
NodeSyncDriver::handle_fetch_response(
    PeerState& peer,
    const dqvn::SubmissionsSyncRespPayload& resp)
{
    if (!resp.records) {
        abort_pass(peer, "fetch response has no records array");
        return;
    }
    // Apply the response as one batch, so the store observer receives one
    // combined notification for this fetch page rather than one per record.
    std::vector<dqvn::Entry> entries;
    entries.reserve(resp.records->size());
    for (const dqvn::SyncRecord& record : *resp.records) {
        ++peer.wave_records_received;
        ++peer.pass_records_received;
        try {
            entries.push_back(entry_from_sync_record(record));
        } catch (const std::exception& e) {
            Log::warn() << "sync: peer " << peer.peer_id
                        << ": skipping malformed fetched record: "
                        << dqvn::sanitize_log_text(e.what());
        }
    }
    if (!entries.empty()) {
        std::vector<dqvn::HashTree::InsertOutcome> outcomes;
        try {
            store_.insert_batch(entries, outcomes);
        } catch (const std::exception& e) {
            abort_pass(peer, std::string("storing fetched record failed: ") + e.what());
            return;
        }
        for (std::size_t index = 0; index < outcomes.size(); ++index) {
            const dqvn::HashTree::InsertOutcome& outcome = outcomes[index];
            if (outcome.kind == dqvn::HashTree::InsertOutcome::kNewHash
                || outcome.kind == dqvn::HashTree::InsertOutcome::kAppendedHash
                || outcome.kind == dqvn::HashTree::InsertOutcome::kUpdated) {
                ++peer.wave_records_accepted;
                ++peer.pass_records_accepted;
            } else if (outcome.kind == dqvn::HashTree::InsertOutcome::kRejected) {
                Log::warn() << "sync: peer " << peer.peer_id
                            << ": store rejected fetched entry "
                            << entries[index].entry_id.to_hex();
            }
        }
    }

    if (!resp.nextCursor.empty()) {
        peer.fetch_cursor = resp.nextCursor;
        send_fetch_request(peer);
        return;
    }
    peer.fetch_cursor.clear();
    if (!peer.fetch_ranges.empty())
        peer.fetch_ranges.pop_front();
    if (!peer.fetch_ranges.empty()) {
        send_next_fetch_range(peer);
        return;
    }
    finish_fetch_wave(peer);
}

void
NodeSyncDriver::finish_fetch_wave(PeerState& peer)
{
    if (peer.wave_records_received > 0) {
        for (const auto& entry : peer.wave_buckets)
            peer.attempted_buckets[entry.first] = entry.second;
        peer.no_progress_rounds = 0;
    } else {
        ++peer.no_progress_rounds;
        if (peer.no_progress_rounds >= 3) {
            abort_pass(peer,
                       "no progress in three consecutive rounds; peer's hashes do not "
                       "match its data");
            return;
        }
    }
    if (peer.wave_records_accepted > 0)
        peer.propagate_after_pass = true;

    const bool roots_equal = (store_.shard_root() == peer.peer_root);
    if (roots_equal) {
        complete_pass(peer);
        return;
    }
    // Re-run the descent: buckets fetched in this wave are skipped through
    // attempted_buckets when the peer's leaf digest is unchanged, so the next
    // compare or summary only finds what still differs.
    begin_descent(peer);
}

void
NodeSyncDriver::on_sync_response(const std::string& peer_id,
                                 const dqvn::SubmissionsSyncRespPayload& resp)
{
    const auto it = peers_.find(peer_id);
    if (it == peers_.end())
        return;
    PeerState& peer = *it->second;
    if (!peer.pass_active || peer.waiting == RequestKind::none) {
        Log::debug() << "sync: peer " << peer_id
                     << ": unsolicited sync response ignored";
        return;
    }
    try {
        const dqvn::HashTree::ShardMask shard = store_.shard();
        if (resp.shardBitmask != shard.bitmask || resp.shardValue != shard.value) {
            abort_pass(peer, "response names another shard than the one we serve");
            return;
        }
        peer.peer_root = dqvn::Hash256::from_base64(resp.rootHash);
        peer.peer_epoch = resp.rootEpoch;

        const RequestKind waiting = peer.waiting;
        peer.waiting = RequestKind::none;
        peer.outstanding_msg_id.clear();

        if (waiting == RequestKind::probe) {
            if (resp.syncType != "probe") {
                abort_pass(peer, "expected a probe response, got " + resp.syncType);
                return;
            }
            const bool roots_equal = (peer.peer_root == store_.shard_root());
            Log::debug() << "sync: peer " << peer_id << ": probe: "
                         << (roots_equal ? "in sync" : "roots differ")
                         << " (peer root " << resp.rootHash << ", epoch "
                         << resp.rootEpoch << ")";
            if (roots_equal) {
                complete_pass(peer);
                return;
            }
            begin_descent(peer);
            return;
        }

        if (waiting == RequestKind::compare) {
            if (resp.syncType != "compare") {
                abort_pass(peer, "expected a compare response, got " + resp.syncType);
                return;
            }
            handle_compare_response(peer, resp);
            if (!peer.pass_active)
                return;
            if (peer.compare_queue.size() >= kSummaryFanoutThreshold
                && can_use_summary(peer)) {
                Log::debug() << "sync: peer " << peer_id << ": compare fan-out "
                             << peer.compare_queue.size()
                             << " node(s); switching to summary sweep";
                begin_summary(peer);
                return;
            }
            send_compare_next(peer);
            return;
        }

        if (waiting == RequestKind::summary) {
            if (resp.syncType != "summary") {
                abort_pass(peer, "expected a summary response, got " + resp.syncType);
                return;
            }
            handle_summary_response(peer, resp);
            return;
        }

        if (waiting == RequestKind::fetch) {
            if (resp.syncType != "fetch") {
                abort_pass(peer, "expected a fetch response, got " + resp.syncType);
                return;
            }
            handle_fetch_response(peer, resp);
            return;
        }

        abort_pass(peer, "response arrived with no matching request");
    } catch (const std::exception& e) {
        abort_pass(peer, std::string("handling sync response failed: ") + e.what());
    }
}

void
NodeSyncDriver::on_sync_error(const std::string& peer_id,
                              const dqvn::ErrorPayload& err)
{
    const auto it = peers_.find(peer_id);
    if (it == peers_.end())
        return;
    PeerState& peer = *it->second;
    if (!peer.pass_active || err.inResponseTo != peer.outstanding_msg_id)
        return;
    const int error_num = err.errorNum;
    if (peer.waiting == RequestKind::summary
        && error_num == dqvn::ERR_SYNC_RANGE_INVALID) {
        Log::warn() << "sync: peer " << peer_id
                    << ": summary request refused (" << dqvn::sanitize_log_text(err.errorMsg)
                    << "); falling back to compare";
        peer.summary_disabled = true;
        peer.waiting = RequestKind::none;
        peer.outstanding_msg_id.clear();
        begin_compare(peer);
        return;
    }
    if (error_num == dqvn::ERR_SYNC_UNAVAILABLE) {
        abort_pass(peer, "peer does not serve this shard: " + err.errorMsg, true);
    } else if (error_num == dqvn::ERR_SYNC_RANGE_INVALID) {
        abort_pass(peer, "request range or span refused: " + err.errorMsg);
    } else if (error_num == dqvn::ERR_SYNC_DIVERGED) {
        abort_pass(peer, "peer diverged: " + err.errorMsg);
    } else if (error_num == dqvn::ERR_RATE_LIMITED
               || error_num == dqvn::ERR_SYNC_BUSY
               || error_num == dqvn::ERR_STORE_PAUSED) {
        abort_pass(peer, "peer busy or paused (" + std::to_string(error_num)
                             + "): " + err.errorMsg);
    } else {
        abort_pass(peer, "error_v1 (err=" + std::to_string(error_num) + "): "
                             + err.errorMsg);
    }
}

} // namespace dqvn::node
