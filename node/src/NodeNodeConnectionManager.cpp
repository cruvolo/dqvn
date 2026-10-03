// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include "NodeNodeConnectionManager.h"

#include <Log.h>
#include <Util.h>

#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace dqvn::node
{

NodeNodeConnectionManager::NodeNodeConnectionManager(
    boost::asio::io_context& io,
    NodeState& node,
    dqvn::PeerCache& peer_cache,
    const std::string& network,
    int max_nodes,
    int max_retries,
    int tcp_timeout,
    int max_clock_skew,
    int hello_timeout,
    int peer_discovery_interval,
    int idle_ping_timeout,
    int pong_timeout)
    : io_(io)
    , node_(node)
    , peer_cache_(peer_cache)
    , network_(network)
    , max_nodes_(max_nodes)
    , max_retries_(max_retries)
    , tcp_timeout_(tcp_timeout)
    , max_clock_skew_(max_clock_skew)
    , hello_timeout_(hello_timeout)
    , peer_discovery_interval_(peer_discovery_interval)
    , idle_ping_timeout_(idle_ping_timeout)
    , pong_timeout_(pong_timeout)
    , selection_timer_(io)
{
}

void
NodeNodeConnectionManager::start()
{
    if (running_ || stopped_)
        return;

    running_ = true;
    Log::info() << "node-to-node connection manager: starting"
                << " maxNodes=" << max_nodes_
                << " network=\"" << network_ << "\"";

    // Fire the initial selection immediately.
    select_and_connect();

    // Arm the periodic selection timer (default 300s).
    if (peer_discovery_interval_ > 0) {
        selection_timer_.expires_after(
            std::chrono::seconds(peer_discovery_interval_));
        selection_timer_.async_wait(
            [this](const boost::system::error_code& ec) {
                on_selection_timer(ec);
            });
    }
}

void
NodeNodeConnectionManager::stop()
{
    if (!running_ && stopped_)
        return;

    Log::info() << "node-to-node connection manager: stopping";
    stopped_ = true;
    running_ = false;

    // Cancel the selection timer.
    boost::system::error_code ec;
    selection_timer_.cancel(ec);

    // Stop each OCM, which sends goodbye_v1 and closes the socket.
    for (const OutboundHandle& h : outbound_) {
        Log::debug() << "node-to-node connection manager: "
                     << "stopping outbound connection to "
                     << h.remote_id;
        h.ocm->stop();
    }
    outbound_.clear();
}

void
NodeNodeConnectionManager::select_and_connect()
{
    if (stopped_ || !running_)
        return;

    // Count established inbound node connections.
    int inbound_established = 0;
    for (const Connection& conn : node_.connections()) {
        if (conn.type == ConnectionType::node
            && conn.state == ConnectionState::established) {
            ++inbound_established;
        }
    }

    // Compute available slots.
    const int current_total = inbound_established
                              + static_cast<int>(outbound_.size());
    int available = max_nodes_ - current_total;
    if (available <= 0) {
        Log::debug() << "node-to-node connection manager: "
                     << "at capacity (" << current_total
                     << "/" << max_nodes_ << "), skipping selection";
        return;
    }

    // Get all cached peers for the current network.
    const std::map<Peer, PeerInfo> candidates =
        peer_cache_.peers_with_info(network_);

    if (candidates.empty()) {
        Log::debug() << "node-to-node connection manager: "
                     << "no cached peers for network \""
                     << network_ << "\"";
        return;
    }

    // Build a set of already-connected node ids (both inbound and outbound)
    // so we don't connect to the same node twice.
    std::set<std::string> connected_ids;
    for (const Connection& conn : node_.connections()) {
        if (conn.type == ConnectionType::node
            && (conn.state == ConnectionState::established
                || conn.state == ConnectionState::connecting
                || conn.state == ConnectionState::hello_wait)) {
            if (conn.peer_info && !conn.peer_info->id.empty())
                connected_ids.insert(conn.peer_info->id);
        }
    }
    for (const OutboundHandle& h : outbound_) {
        if (!h.remote_id.empty())
            connected_ids.insert(h.remote_id);
    }

    // Never connect to ourselves.
    const std::string local_id = node_.id();

    // Filter and build a list of connectable peers.
    std::vector<std::pair<Peer, PeerInfo>> eligible;
    eligible.reserve(candidates.size());

    // Also build a retry map from the PeerCache info so we can respect
    // the retry limit.  This is a pass-through to PeerSelection, which
    // uses connectAttemptCount as a proxy for retry count.  Build a
    // temporary retry map keyed by peer for the selection call.
    std::map<Peer, uint32_t> retry_map;
    for (const auto& entry : candidates) {
        const Peer& peer = entry.first;
        const PeerInfo& info = entry.second;

        // Skip self.
        if (info.id == local_id)
            continue;

        // Skip if already connected by id.
        if (!info.id.empty() && connected_ids.count(info.id))
            continue;

        // Skip peers with no address (identity-only records with no
        // listeningOn populated are in the identities_ map, not here).
        // peers_with_info returns only address-keyed entries, so this
        // is always addressable.

        eligible.push_back(entry);
        retry_map[peer] = info.connectAttemptCount;
    }

    if (eligible.empty()) {
        Log::debug() << "node-to-node connection manager: "
                     << "no eligible peers to connect to";
        return;
    }

    // Select up to `available` peers using PeerSelection logic.
    // PeerSelection::select() picks one peer at a time; we call it
    // repeatedly until we have enough or it runs out.
    std::vector<std::pair<Peer, PeerInfo>> selected;
    selected.reserve(static_cast<std::size_t>(available));

    while (static_cast<int>(selected.size()) < available) {
        std::map<Peer, PeerInfo> remaining;
        for (const auto& entry : eligible) {
            // Skip already-selected peers.
            bool already = false;
            for (const auto& s : selected) {
                if (s.first == entry.first) {
                    already = true;
                    break;
                }
            }
            if (!already)
                remaining.insert(entry);
        }

        if (remaining.empty())
            break;

        const auto pick = PeerSelection::select(remaining, retry_map,
                                                 static_cast<uint32_t>(max_retries_));
        if (!pick)
            break;

        selected.push_back(*pick);
    }

    if (selected.empty()) {
        Log::debug() << "node-to-node connection manager: "
                     << "PeerSelection found no candidates";
        return;
    }

    Log::info() << "node-to-node connection manager: connecting to "
                << selected.size() << " peer(s)";

    // Start an OCM for each selected peer.
    for (const auto& entry : selected) {
        const Peer& peer = entry.first;

        // Create the OCM for this peer.
        auto ocm = std::make_shared<OutboundConnectionManager>(
            io_, peer_cache_, network_);

        Log::debug() << "node-to-node connection manager: "
                     << "starting outbound connection to "
                     << dqvn::format_address_port(
                            peer.address.to_string(), peer.port);

        // Capture the peer and ocm reference for the handler.
        ocm->start(
            node_,
            ConnectionType::node,
            NodeState::kUserAgent,
            node_.network_params(),
            max_retries_,
            tcp_timeout_,
            max_clock_skew_,
            hello_timeout_,
            peer_discovery_interval_,
            idle_ping_timeout_,
            pong_timeout_,
            [this, peer, ocm](
                std::shared_ptr<boost::asio::ip::tcp::socket> socket,
                std::string remote_id,
                std::string error_msg)
            {
                on_connection_result(socket, remote_id, error_msg,
                                     peer, ocm);
            });
    }
}

void
NodeNodeConnectionManager::on_connection_result(
    std::shared_ptr<boost::asio::ip::tcp::socket> socket,
    std::string remote_id,
    std::string error_msg,
    const dqvn::Peer& peer,
    std::shared_ptr<OutboundConnectionManager> ocm)
{
    if (stopped_ || !running_)
        return;

    if (!socket || !error_msg.empty()) {
        // The OCM exhausted its retries for this peer.  Log and move on;
        // the selection timer will try again later.
        Log::debug() << "node-to-node connection manager: "
                     << "connection to "
                     << dqvn::format_address_port(
                            peer.address.to_string(), peer.port)
                     << " failed: " << error_msg;
        return;
    }

    Log::info() << "node-to-node connection manager: "
                << "established outbound connection to "
                << dqvn::format_address_port(
                       peer.address.to_string(), peer.port)
                << " (id=" << remote_id << ")";

    // Add the handle to our tracking list.
    OutboundHandle handle;
    handle.ocm = ocm;
    handle.remote_id = remote_id;
    handle.peer = peer;
    outbound_.push_back(std::move(handle));

    // Check for duplicate id across all connections.  If this id is already
    // connected (inbound or outbound), close the older connection.
    std::string desc = dqvn::format_address_port(peer.address.to_string(),
                                                  peer.port)
                       + " (outbound)";
    check_duplicate_id(remote_id, desc);
}

bool
NodeNodeConnectionManager::check_duplicate_id(
    const std::string& remote_id,
    const std::string& our_handle_desc)
{
    if (remote_id.empty())
        return false;

    Log::debug() << "node-to-node connection manager: "
                 << "checking for duplicate id \"" << remote_id
                 << "\" for " << our_handle_desc;

    // Check all connections in NodeState for an established connection
    // with the same remote_id, at a different index from our own.
    std::vector<Connection>& conns = node_.connections();
    for (std::size_t i = 0; i < conns.size(); ++i) {
        if (conns[i].type != ConnectionType::node)
            continue;
        if (conns[i].state != ConnectionState::established)
            continue;
        if (!conns[i].peer_info)
            continue;
        if (conns[i].peer_info->id != remote_id)
            continue;

        // Found a duplicate established inbound connection.
        // Close the older one: ours was just established, so the inbound
        // one is older.  Mark the connection as closed in the state and
        // log.
        Log::info() << "node-to-node connection manager: "
                    << "duplicate node id " << remote_id
                    << " inbound connection at idx " << i
                    << " is older, closing it";
        conns[i].state = ConnectionState::closed;

        // We cannot call PeerConnection::close() from here since we
        // don't have a reference to the PeerConnection object.  The
        // TcpServer's connection list has the weak ref.  Marking the
        // state as closed is enough: the read loop will detect the
        // closed state or the connection will time out.
        // TODO: In a later milestone, add a TcpServer.close_connection()
        // method that signals the PeerConnection directly.
        return true;
    }

    // Also check our own outbound list for an older outbound handle
    // with the same remote_id.
    for (std::size_t i = 0; i < outbound_.size(); ++i) {
        if (outbound_[i].remote_id != remote_id)
            continue;

        // If the outbound handle is at a smaller index than the one
        // we just added (which is at the end), it is older.  But
        // since on_connection_result just pushed the new handle, the
        // older one has a smaller index.
        if (i < outbound_.size() - 1) {
            Log::info() << "node-to-node connection manager: "
                        << "duplicate node id " << remote_id
                        << " outbound connection at idx " << i
                        << " is older, closing it";
            outbound_[i].ocm->stop();
            outbound_.erase(outbound_.begin() + i);
            return true;
        }
    }

    return false;
}

void
NodeNodeConnectionManager::on_selection_timer(
    const boost::system::error_code& ec)
{
    if (ec || stopped_ || !running_)
        return;

    // Try to fill any available slots.
    select_and_connect();

    // Re-arm the timer.
    if (peer_discovery_interval_ > 0) {
        selection_timer_.expires_after(
            std::chrono::seconds(peer_discovery_interval_));
        selection_timer_.async_wait(
            [this](const boost::system::error_code& ec) {
                on_selection_timer(ec);
            });
    }
}

void
NodeNodeConnectionManager::send_to_all(
    const Message& msg,
    const std::set<std::string>& exclude_ids)
{
    if (outbound_.empty())
        return;

    for (const OutboundHandle& h : outbound_) {
        if (exclude_ids.count(h.remote_id))
            continue;
        if (h.remote_id.empty())
            continue;
        h.ocm->send_message(msg);
    }
}

} // namespace dqvn::node