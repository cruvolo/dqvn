// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The node's submission sync driver (T33, gh issue #29): it runs the three
// phases of docs/hash-storage.md 12.2 against each connected same-shard peer
// over the established application-message path.
//
// A pass starts with a probe, descends the differing subtrees with compare
// requests, and fetches the differing bucket ranges with a cursor, inserting
// received records through HashTree::insert_or_append() (the store's merge by
// entry id and time register; the local DQ2 NACK rule is deliberately not
// applied).  Received records are never re-flooded (DQ12): after a pass that
// changed the store, the driver starts a pass with the node's other same-shard
// peers.
//
// Triggers:
//   - a node-to-node connection becoming established, on both ends of the
//     connection (the node sends its probe immediately, as it sends its
//     nodeDiscoveryReq, without waiting for a discovery response);
//   - the store resuming after a quiesce (StoreControl's resume hook);
//   - a periodic pass every node.syncInterval seconds per connection;
//   - a peer syncing with us and its merkle hashes disagreeing with ours: the
//     responder flags the peer and, after a short idle debounce following the
//     peer's last sync request, starts its own pass against that peer.
//
// Threading: every method runs on the node's io_context thread, the store's
// single mutator (DQ5), so no lock is taken and none is needed.

#ifndef DQVN_NODE_NODESYNCDRIVER_H
#define DQVN_NODE_NODESYNCDRIVER_H

#include <boost/asio/io_context.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>

#include <HashTree.h>
#include <Message.h>

#include "NodeState.h"

namespace dqvn::node
{

class NodeSyncDriver
{
public:
    // Send one prepared one-hop message to the peer named by `peer_id` over
    // the established connection that reaches it.  Returns false when no
    // established connection reaches the peer or the send failed; the driver
    // then aborts the pass and waits for a later trigger.
    using SendToPeer = std::function<bool(
        const std::string& peer_id, const dqvn::Message& msg)>;

    // `store` and `node` must outlive this object.  `sync_interval_sec` is
    // node.syncInterval; `max_buckets` is node.syncMaxBuckets, the widest
    // bucket range the driver puts in one fetch request.
    NodeSyncDriver(boost::asio::io_context& io,
                   NodeState& node,
                   dqvn::HashTree& store,
                   int sync_interval_sec,
                   std::size_t max_buckets);
    ~NodeSyncDriver();

    NodeSyncDriver(const NodeSyncDriver&) = delete;
    NodeSyncDriver& operator=(const NodeSyncDriver&) = delete;

    // Install the transport send callback.  Must be set before any connection
    // event is delivered.
    void set_send_callback(SendToPeer callback);

    // A node-to-node connection has been established, on either end of the
    // link, with the shard the peer advertised in its nodeHello_v1.
    void on_peer_established(uint64_t conn_id,
                             const std::string& peer_id,
                             uint16_t shard_bitmask,
                             uint16_t shard_value);

    // The connection identified by `(conn_id, peer_id)` has closed.  A close
    // for an older connection that presented the same peer id is ignored when
    // a newer connection has already replaced it.
    void on_peer_closed(uint64_t conn_id, const std::string& peer_id);

    // A submissionsSyncResp_v1 arrived from `peer_id`.  It answers the one
    // outstanding request the driver has on that connection, if any.
    void on_sync_response(const std::string& peer_id,
                          const dqvn::SubmissionsSyncRespPayload& resp);

    // An error_v1 arrived from `peer_id`; `err` is acted on only when its
    // inResponseTo names the driver's outstanding request.
    void on_sync_error(const std::string& peer_id,
                       const dqvn::ErrorPayload& err);

    // A submissionsSyncReq_v1 from `peer_id` was answered; `hashes_disagreed`
    // is true when the requester's root hash (probe/compare), count mismatch or
    // served fetch records showed that its tree differed from ours.  Called for
    // every answered sync request so the reverse-sync debounce follows the
    // whole transaction.  `peer_records` is the requester's treeSizeRecords.
    void on_sync_request_from_peer(const std::string& peer_id,
                                   bool hashes_disagreed,
                                   uint64_t peer_records);

    // The store resumed after a quiesce: query every same-shard peer.
    void on_store_resumed();

    // Cancel every timer and forget every peer.  Safe to call more than once;
    // the destructor calls it.
    void stop();

private:
    struct PeerState;
    enum class RequestKind;

    void request_pass(PeerState& peer);
    void start_pass(PeerState& peer);
    void complete_pass(PeerState& peer);
    void abort_pass(PeerState& peer, const std::string& reason,
                    bool unavailable = false);

    void send_probe(PeerState& peer);
    bool can_use_summary(const PeerState& peer) const;
    bool should_use_summary(const PeerState& peer) const;
    void begin_descent(PeerState& peer);
    void begin_summary(PeerState& peer);
    void send_summary_next(PeerState& peer);
    void handle_summary_response(PeerState& peer,
                                 const dqvn::SubmissionsSyncRespPayload& resp);
    void begin_compare(PeerState& peer);
    void send_compare_next(PeerState& peer);
    void handle_compare_response(PeerState& peer,
                                 const dqvn::SubmissionsSyncRespPayload& resp);
    void start_fetch_wave(PeerState& peer);
    void send_next_fetch_range(PeerState& peer);
    void send_fetch_request(PeerState& peer);
    void handle_fetch_response(PeerState& peer,
                               const dqvn::SubmissionsSyncRespPayload& resp);
    void finish_fetch_wave(PeerState& peer);

    // Send one request payload on `peer`, recording its msgId and kind as the
    // outstanding request.  Returns false (leaving the state idle) when the
    // message could not be built or the transport send failed.
    bool send_request(PeerState& peer,
                      std::unique_ptr<dqvn::MsgPayload> payload,
                      RequestKind kind);

    void arm_periodic_timer(PeerState& peer);
    void on_periodic_timer(const std::string& peer_id,
                           const boost::system::error_code& ec);
    void arm_reverse_timer(PeerState& peer);
    void on_reverse_timer(const std::string& peer_id,
                          const boost::system::error_code& ec);

    boost::asio::io_context& io_;
    NodeState& node_;
    dqvn::HashTree& store_;
    int sync_interval_sec_ = 300;
    std::size_t max_buckets_ = 8192;
    SendToPeer send_callback_;
    std::map<std::string, std::unique_ptr<PeerState>> peers_;
};

} // namespace dqvn::node

#endif // DQVN_NODE_NODESYNCDRIVER_H
