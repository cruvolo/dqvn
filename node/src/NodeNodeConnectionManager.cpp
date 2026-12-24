// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include "NodeNodeConnectionManager.h"

#include <Identity.h>
#include <Log.h>
#include <Util.h>

#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>

namespace dqvn::node
{

namespace
{

// Send `msg` on the dialed connection a resolved ConnectionHandle names.  The
// manager may have ended since the handle was built, in which case the weak
// reference no longer locks and the frame is dropped.
void
send_on_outbound_connection(
    const std::weak_ptr<OutboundConnectionManager>& ocm,
    const Message& msg)
{
    if (const std::shared_ptr<OutboundConnectionManager> locked = ocm.lock())
        locked->send_message(msg);
}

} // namespace

NodeNodeConnectionManager::NodeNodeConnectionManager(
    boost::asio::io_context& io,
    NodeState& node,
    dqvn::PeerCache& peer_cache,
    dqvn::ClientCache& client_cache,
    const std::string& network,
    int max_nodes,
    int max_retries,
    int tcp_timeout,
    int max_clock_skew,
    int hello_timeout,
    int peer_discovery_interval,
    int idle_ping_timeout,
    int pong_timeout,
    int write_queue_max_bytes,
    int write_queue_max_frames)
    : io_(io)
    , node_(node)
    , peer_cache_(peer_cache)
    , client_cache_(client_cache)
    , network_(network)
    , max_nodes_(max_nodes)
    , max_retries_(max_retries)
    , tcp_timeout_(tcp_timeout)
    , max_clock_skew_(max_clock_skew)
    , hello_timeout_(hello_timeout)
    , peer_discovery_interval_(peer_discovery_interval)
    , idle_ping_timeout_(idle_ping_timeout)
    , pong_timeout_(pong_timeout)
    , write_queue_max_bytes_(static_cast<std::size_t>(write_queue_max_bytes))
    , write_queue_max_frames_(static_cast<std::size_t>(write_queue_max_frames))
    , selection_timer_(io)
{
}

NodeNodeConnectionManager::~NodeNodeConnectionManager()
{
    // stop() clears the NodeState teardown callbacks this manager registered,
    // so none of them can outlive the object it captures.
    stop();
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

    // Fire the initial selection immediately; it arms the next timer.
    select_and_connect();
}

void
NodeNodeConnectionManager::select_and_connect()
{
    select_and_connect_pass();
    schedule_selection();
}

void
NodeNodeConnectionManager::schedule_selection()
{
    if (stopped_ || !running_)
        return;

    // Wake for the periodic discovery tick, or sooner if a cached peer's retry
    // backoff elapses first.  A short backoff (e.g. 30s) is then honoured even
    // though the discovery interval (default 300s) is much longer.
    int64_t delay = peer_discovery_interval_;

    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    const std::map<Peer, PeerInfo> candidates =
        peer_cache_.peers_with_info(network_);
    if (const std::optional<int64_t> earliest =
            PeerSelection::earliest_retry_at(candidates, now)) {
        const int64_t due_delay = std::max<int64_t>(1, *earliest - now);
        if (delay <= 0 || due_delay < delay)
            delay = due_delay;
    }

    if (delay <= 0)
        return;

    selection_timer_.expires_after(std::chrono::seconds(delay));
    selection_timer_.async_wait(
        [this](const boost::system::error_code& ec) {
            on_selection_timer(ec);
        });
}

bool
NodeNodeConnectionManager::stop()
{
    if (!running_ && stopped_)
        return false;

    const bool had_connections = !outbound_.empty();
    Log::info() << "node-to-node connection manager: stopping";
    stopped_ = true;
    running_ = false;

    // Cancel the selection timer.
    selection_timer_.cancel();

    // Stop each OCM, which sends goodbye_v1 and closes the socket, and drive
    // its tracked connection to `closed`.  remove_connection() also drops the
    // connection's NodeState teardown callback, which captures this manager and
    // so must not outlive it.  An attempt still mid-handshake when we stop
    // would otherwise be left `connecting`, since only a connection that came
    // up ever reports back through the disconnect callback.
    for (const OutboundHandle& h : outbound_) {
        Log::debug() << "node-to-node connection manager: "
                     << "stopping outbound connection to "
                     << h.remote_id;
        drop_indexed_connection(h.conn_id);
        h.ocm->stop();
        const uint64_t conn_id = node_.find_open_connection_id(h.peer);
        if (conn_id != 0)
            node_.remove_connection(conn_id);
    }
    outbound_.clear();
    return had_connections;
}

void
NodeNodeConnectionManager::select_and_connect_pass()
{
    if (stopped_ || !running_)
        return;

    // Capacity: max_nodes_ bounds the total number of node connections, inbound and outbound, established or still
    // handshaking.  Every tracked connection slot the node holds is counted by NodeState::count_open(): the
    // inbound connections TcpServer tracks, and the outbound connections the outbound managers record in that same
    // list -- each of which creates its slot (connecting, then hello_wait) as the dial starts, before the
    // handshake.  So a slot this manager is already dialing is not free, and a pass cannot start a second dial for
    // it.
    //
    // Counting only established connections (NodeState::count_established(), which the hello-time admission gate
    // uses) would leave every in-flight dial invisible here: each pass would see max_nodes_ free slots and start
    // that many more dials while the previous batch was still connecting, so a cache full of peers that accept TCP
    // but never answer the hello would open a socket per pass, unbounded, until the peers' backoffs came due.
    //
    // Do NOT add outbound_.size() on top: every outbound connection is in the tracked list too, so adding the
    // handles counts each of them twice, understates the free slots, and makes the node dial fewer peers than
    // max_nodes_ allows.
    const int open_total = static_cast<int>(node_.count_open(ConnectionType::node));

    // max_nodes_ <= 0 means unlimited, matching what TcpServer and PeerConnection document for the same limit:
    // dial every eligible peer and let the number of connections be bounded by what the node can actually open.
    // The process's descriptor limit is that bound -- a socket that cannot be opened fails through the ordinary
    // attempt-failure path, so an unlimited node stops opening sockets when the descriptor table is exhausted
    // instead of falling over.
    const bool unlimited = max_nodes_ <= 0;
    const int available = unlimited ? 0 : max_nodes_ - open_total;

    if (!unlimited && available <= 0) {
        Log::debug() << "node-to-node connection manager: at capacity (" << open_total << "/" << max_nodes_
            << "), skipping selection";
        return;
    }

    if (unlimited) {
        Log::debug() << "node-to-node connection manager: " << open_total
                     << " node connections open, unlimited (maxNodes=0)";
    } else {
        Log::debug() << "node-to-node connection manager: " << open_total << "/" << max_nodes_
                     << " node connection slots used, " << available << " available";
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
    // The peers this manager is dialing right now: one outbound attempt per peer at a time.  A pending handle
    // records the peer it was started for but no remote id (that is only known once the connection establishes,
    // see on_connection_result), so the id set above cannot see a dial that is still in flight -- this address set
    // is what does.  The attempt is also recorded in the peer cache when it starts, which keeps the next pass off
    // the peer until the backoff elapses, but that gate is time-based: a dial that outlives its backoff (a
    // helloTimeout longer than the 30s base backoff, say) would otherwise be dialed again on top of itself,
    // leaving two live attempts to one peer and two tracked slots for it, which makes
    // find_open_connection_id(peer) ambiguous for the teardown paths that key off it.
    std::set<Peer> dialing_peers;
    for (const OutboundHandle& h : outbound_) {
        dialing_peers.insert(h.peer);
        if (!h.remote_id.empty())
            connected_ids.insert(h.remote_id);
    }

    // Filter and build a list of connectable peers.
    std::vector<std::pair<Peer, PeerInfo>> eligible;
    eligible.reserve(candidates.size());

    // Eligibility is time-based (PeerSelection checks each peer's nextRetryAt),
    // so a peer that is still serving a backoff from an earlier failure is
    // simply not selected this pass -- it is not removed from the candidate
    // set, and a later pass retries it once its backoff has elapsed.
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    for (const auto& entry : candidates) {
        const Peer& peer = entry.first;
        const PeerInfo& info = entry.second;

        // A peer already marked self (learned on a previous attempt, e.g. by
        // its hello) is never dialed again.
        if (info.self)
            continue;

        // Never connect to ourselves: a candidate that is one of this node's
        // own listening addresses, or whose known id is our id, is the node
        // itself.  This is the single check every outbound source passes
        // through -- IRC, DNS and fallback seeds, nodeDiscoveryResp, and the
        // persisted cache all end up here -- so it covers them all.  The peer
        // is marked self (persisted) so PeerSelection also skips it and it is
        // never retried, while its entry stays in the cache (with its identity)
        // and is still shared in nodeDiscoveryResp.
        if (node_.is_self(peer, info.id)) {
            Log::info() << "node-to-node connection manager: skipping self peer "
                        << dqvn::format_address_port(peer.address.to_string(),
                                                     peer.port)
                        << (info.id.empty() ? "" : " (id=" + info.id + ")");
            peer_cache_.set_peer_self(network_, peer, true);
            continue;
        }

        // Skip if already connected by id.
        if (!info.id.empty() && connected_ids.count(info.id))
            continue;

        // Skip a peer this manager is already dialing: a second attempt to the same peer would race the first
        // one's handshake and leave two tracked slots for one peer.
        if (dialing_peers.count(peer))
            continue;

        // Skip peers with no address (identity-only records with no
        // listeningOn populated are in the identities_ map, not here).
        // peers_with_info returns only address-keyed entries, so this
        // is always addressable.

        eligible.push_back(entry);
    }

    if (eligible.empty()) {
        Log::debug() << "node-to-node connection manager: "
                     << "no eligible peers to connect to";
        return;
    }

    // Select up to `available` peers using PeerSelection logic, or every eligible peer when max_nodes_ is
    // unlimited.  PeerSelection::select() picks one peer at a time; we call it repeatedly until we have enough or
    // it runs out.  The working set shrinks as peers are picked, so a large candidate set -- which an unlimited
    // max_nodes_ makes easy to reach -- is not rebuilt on every pick.
    const std::size_t limit = (unlimited ? eligible.size() : static_cast<std::size_t>(available));

    std::map<Peer, PeerInfo> remaining(eligible.begin(), eligible.end());
    std::vector<std::pair<Peer, PeerInfo>> selected;
    selected.reserve(limit);

    while (selected.size() < limit) {
        if (remaining.empty())
            break;

        const auto pick = PeerSelection::select(remaining, now);
        if (!pick)
            break;

        remaining.erase(pick->first);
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

        // Learn when an established connection ends, so its handle is dropped
        // and the capacity it held is released.  The handle is identified by
        // the manager pointer (a weak reference, so the callback does not keep
        // the manager alive in a cycle); the peer is read from the handle when
        // the disconnect arrives.
        std::weak_ptr<OutboundConnectionManager> weak_ocm = ocm;
        ocm->set_disconnect_handler(
            [this, weak_ocm](const std::string& reason) {
                if (auto locked = weak_ocm.lock())
                    on_outbound_disconnected(locked, reason);
            });

        // A message relayed through this connection is verified against the
        // key of its originator, which the node knows for a client it has
        // seen (TOFU) or a peer in its cache.
        ocm->set_originator_key_lookup(
            [this](const std::string& id) { return originator_pubkey(id); });

        // A cached key that cannot be parsed is corrupt state: drop the
        // identity from whichever cache holds it, keeping any address, and log
        // it prominently.  The manager then stops via its fatal handler.
        ocm->set_originator_key_invalid_handler(
            [this](const std::string& id) {
                const bool removed = dqvn::identity_type(id)
                                             == dqvn::ConnectionType::client
                    ? client_cache_.remove(network_, id)
                    : peer_cache_.demote_identity(network_, id);
                if (!removed) {
                    Log::error() << "node-to-node connection manager: corrupt cached "
                                 << "public key for " << id
                                 << ", but the identity was not in the cache";
                }
            });

        // Forward a broadcast message received on this connection like one
        // received on an accepted connection.
        ocm->set_relay_callback(relay_callback_);

        // Forward a source-routed frame received on this connection to its
        // next hop through the node's forward handler, like one received on an
        // accepted connection (T47c).
        if (forward_callback_)
            ocm->set_forward_callback(forward_callback_);
        if (source_route_forwarded_callback_)
            ocm->set_source_route_forwarded_handler(
                source_route_forwarded_callback_);

        // Hand the application messages this connection receives to the node's
        // handler, exactly as a connection this node accepted does, so a
        // submission a node peer hands over is stored whichever way the link
        // was made (T25, gh issue #20).  The peer is the one this manager chose
        // and told the outbound manager to dial, so it is the key of the
        // tracked connection the message belongs to.
        if (message_handler_) {
            ocm->set_message_handler(
                std::bind(&NodeNodeConnectionManager::forward_application_message,
                          this, peer, std::placeholders::_1,
                          std::placeholders::_2));
        }

        // Bound what may be buffered for a peer that stops reading.
        ocm->set_write_limits(write_queue_max_bytes_,
                              write_queue_max_frames_);

        // Dial the peer this manager selected, not whatever the outbound
        // manager's own selection would pick: this manager filters the cache
        // (self, already connected, out of retries) and records the peer it
        // believes it is talking to, so the attempt has to go where it says.
        ocm->set_target_peer(peer);

        // Advertise our listening addresses in the outbound nodeHello_v1 so
        // the peer can dial us back.  The peer requires a non-empty
        // listeningOn, just as we do for its hello.
        ocm->set_listening_on(node_.listening_on());

        // Advertise this node's shard in our nodeHello_v1, exactly as an
        // accepted connection's PeerConnection does.
        ocm->set_shard_identity(node_.local_shard_bitmask(),
                                node_.local_shard_value());

        // Track the outbound manager from the moment it is created, before it has connected: until it does it
        // lives only inside its own async handlers, so nothing else could stop it, and an attempt that is still
        // dialing (or waiting for a hello) would keep dialing its candidate list after the manager has been
        // stopped.  The handle also keeps the next selection pass from dialing this peer again (see dialing_peers
        // above), and the tracked slot the outbound manager creates for the attempt is what the capacity check
        // counts.  The remote id stays empty until the connection is established, which is also what keeps
        // send_to_all() from relaying to a connection that is not up.
        OutboundHandle pending;
        pending.ocm = ocm;
        pending.peer = peer;
        outbound_.push_back(std::move(pending));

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
        // the selection timer will try again later.  Its handle goes with it:
        // the manager has stopped the attempt, so there is nothing to track.
        Log::debug() << "node-to-node connection manager: "
                     << "connection to "
                     << dqvn::format_address_port(
                            peer.address.to_string(), peer.port)
                     << " failed: " << error_msg;
        outbound_.erase(
            std::remove_if(outbound_.begin(), outbound_.end(),
                           [&ocm](const OutboundHandle& h) {
                               return h.ocm == ocm;
                           }),
            outbound_.end());

        // The peer is now serving a backoff; arm the selection timer for the
        // earliest due time so the retry happens promptly rather than on the
        // fixed discovery tick.
        schedule_selection();
        return;
    }

    // Last line of defence behind the outbound manager's own identity checks
    // (OutboundConnectionManager::parse_hello_response): the id a dialed peer
    // answers with must be the id this node has for the peer it dialed.  It is
    // redundant while those checks hold, which is the point: it is what keeps
    // a future change to the dial path from turning an outbound link into a
    // connection to a node it is not, and it accounts for any identity the
    // cache gains between the hello and here.  Everything this node sends over
    // such a link -- and the identity duplicate resolution acts on -- is
    // addressed by that id.
    const std::optional<PeerInfo> intended = peer_cache_.peer_info(network_,
                                                                   peer);
    if (intended && !intended->id.empty() && intended->id != remote_id) {
        Log::error() << "node-to-node connection manager: dialed "
                     << dqvn::format_address_port(
                            peer.address.to_string(), peer.port)
                     << " expecting " << intended->id
                     << " but the peer answered as " << remote_id
                     << "; closing the connection";
        // TODO: demote the trust in this peer.  It answered a dial for one
        // identity as another, so neither the peer nor the id it presented
        // may be treated as verified.  Trust scoring is future work
        // (proposal.md M8); until it lands the connection is only refused
        // and the conflict logged.
        close_outbound(ocm, peer,
                       "peer identity mismatch: expected " + intended->id
                           + ", hello presented " + remote_id);
        schedule_selection();
        return;
    }

    // The outbound manager dials the peer this manager chose (see
    // set_target_peer), so the peer recorded here is the one the socket
    // reaches.
    const std::optional<Peer> actual = ocm->current_peer();
    const Peer effective_peer = actual ? *actual : peer;

    Log::info() << "node-to-node connection manager: "
                << "established outbound connection to "
                << dqvn::format_address_port(
                       effective_peer.address.to_string(), effective_peer.port)
                << " (id=" << remote_id << ")";

    // Fill in the handle that was tracked when this attempt started, with the
    // peer the outbound manager reports it reached (the one this manager
    // chose and handed to set_target_peer).
    const auto handle_it = std::find_if(
        outbound_.begin(), outbound_.end(),
        [&ocm](const OutboundHandle& h) { return h.ocm == ocm; });
    if (handle_it == outbound_.end()) {
        Log::warn() << "node-to-node connection manager: connected without a "
                    << "tracked handle; not tracking it";
        return;
    }
    handle_it->remote_id = remote_id;
    handle_it->peer = effective_peer;

    // Attach the remote id and a teardown callback to the tracked connection
    // the outbound manager created, so duplicate-id resolution can find this
    // connection and close it whether the decision is made here or by an
    // inbound connection establishing with the same id.
    const uint64_t conn_id = node_.find_open_connection_id(effective_peer);
    if (conn_id == 0) {
        Log::warn() << "node-to-node connection manager: no tracked connection "
                    << "for "
                    << dqvn::format_address_port(
                           effective_peer.address.to_string(), effective_peer.port)
                    << "; duplicate resolution cannot see this connection";
        return;
    }

    Connection* slot = node_.connection_by_id(conn_id);
    if (!slot) {
        Log::warn() << "node-to-node connection manager: tracked connection "
                    << "id " << conn_id << " vanished before it was identified";
        return;
    }
    slot->type = ConnectionType::node;
    slot->peer_shard_bitmask = ocm->peer_shard_bitmask();
    slot->peer_shard_value = ocm->peer_shard_value();
    PeerInfo info;
    info.id = remote_id;
    slot->peer_info = std::move(info);

    // Index the connection by the id its hello established, so a source-routed
    // frame can be sent to this peer alone (T47a, gh issue #59).  The handle
    // keeps a weak reference to the outbound manager, so the index never
    // extends a connection's lifetime.
    handle_it->conn_id = conn_id;
    index_.insert(remote_id, conn_id,
                  std::bind(&send_on_outbound_connection,
                            std::weak_ptr<OutboundConnectionManager>(ocm),
                            std::placeholders::_1));
    Log::debug() << "connection lookup: indexed " << remote_id << " (conn "
                 << conn_id << ")";

    node_.set_connection_closer(
        conn_id,
        [this, ocm, effective_peer](const std::string& reason) {
            close_outbound(ocm, effective_peer, reason);
        });

    // Resolve duplicates: any other established connection with this id
    // (an inbound connection, or an older outbound one) is now the older one
    // and is torn down; this newly established connection wins.
    node_.close_duplicate_node_connections(remote_id, conn_id);

    if (node_established_callback_) {
        node_established_callback_(conn_id, remote_id,
                                   ocm->peer_shard_bitmask(),
                                   ocm->peer_shard_value());
    }
}

void
NodeNodeConnectionManager::close_outbound(
    const std::shared_ptr<OutboundConnectionManager>& ocm,
    const dqvn::Peer& peer,
    const std::string& reason)
{
    Log::info() << "node-to-node connection manager: closing outbound "
                << "connection to "
                << dqvn::format_address_port(peer.address.to_string(), peer.port)
                << " (" << reason << ")";

    // Find the handle before dropping it: the connection id it recorded is what
    // the id index was keyed by, and the slot lookup may no longer resolve once
    // the socket has been closed.
    uint64_t conn_id = 0;
    std::string remote_id;
    const auto handle = std::find_if(
        outbound_.begin(), outbound_.end(),
        [&ocm](const OutboundHandle& h) { return h.ocm == ocm; });
    if (handle != outbound_.end()) {
        conn_id = handle->conn_id;
        remote_id = handle->remote_id;
    }
    if (conn_id == 0)
        conn_id = node_.find_open_connection_id(peer);

    // Drop the id index entry first: nothing may forward to a closing
    // connection.
    drop_indexed_connection(conn_id);

    // Drop the handle: relay_to_all_outbound_nodes() must never reach a
    // closing OCM.
    outbound_.erase(
        std::remove_if(outbound_.begin(), outbound_.end(),
                       [&ocm](const OutboundHandle& h) { return h.ocm == ocm; }),
        outbound_.end());

    // Close with shouldReconnect=false: the peer must not redial a connection
    // we just decided to drop.
    ocm->close_with_goodbye(reason, false);

    // Drive the tracked connection to `closed` (remove_connection also clears
    // the teardown callback registration for it).
    if (conn_id != 0)
        node_.remove_connection(conn_id);
    if (node_closed_callback_)
        node_closed_callback_(conn_id, remote_id);
}

void
NodeNodeConnectionManager::set_relay_callback(RelayCallback cb)
{
    relay_callback_ = std::move(cb);
}

void
NodeNodeConnectionManager::set_forward_callback(ForwardCallback cb)
{
    forward_callback_ = std::move(cb);
}

void
NodeNodeConnectionManager::set_source_route_forwarded_callback(
    SourceRouteForwardedCallback cb)
{
    source_route_forwarded_callback_ = std::move(cb);
}

void
NodeNodeConnectionManager::set_message_handler(MessageHandler cb)
{
    message_handler_ = std::move(cb);
}

void
NodeNodeConnectionManager::set_node_connection_callbacks(
    NodeEstablishedCallback established,
    NodeClosedCallback closed)
{
    node_established_callback_ = std::move(established);
    node_closed_callback_ = std::move(closed);
}

void
NodeNodeConnectionManager::set_message_handler(SimpleMessageHandler cb)
{
    if (!cb) {
        message_handler_ = nullptr;
        return;
    }
    message_handler_ = [cb](uint64_t conn_id, const dqvn::Message& msg,
                            const dqvn::EstablishedMessageHandler::Reply&) {
        cb(conn_id, msg);
    };
}

void
NodeNodeConnectionManager::forward_application_message(
    const dqvn::Peer& peer,
    const dqvn::Message& msg,
    const dqvn::EstablishedMessageHandler::Reply& reply)
{
    if (!message_handler_)
        return;

    // The tracked slot is keyed by the peer this manager dialed, which is the
    // peer the outbound manager was told to reach (set_target_peer), so the id
    // is the connection the message arrived on.  Zero when the connection has
    // already gone, which the handler reads as "no per-connection state".
    message_handler_(node_.find_open_connection_id(peer), msg, reply);
}

std::optional<std::string>
NodeNodeConnectionManager::originator_pubkey(const std::string& id) const
{
    // Dispatch on the id's namespace, not on cache order: a client id is
    // looked up in the client cache and nowhere else, a node id in the peer
    // cache and nowhere else.  An entry filed under an id of the wrong kind
    // is therefore unreachable, and lookup order stops being load-bearing.
    const std::optional<ConnectionType> type = dqvn::identity_type(id);
    if (!type)
        return std::nullopt;

    if (*type == ConnectionType::client) {
        if (const std::optional<dqvn::ClientInfo> client =
                client_cache_.client_info(network_, id)) {
            if (!client->pubkey.empty())
                return client->pubkey;
        }
        return std::nullopt;
    }

    if (const std::optional<PeerInfo> peer =
            peer_cache_.identity_info(network_, id)) {
        if (!peer->pubkey.empty())
            return peer->pubkey;
    }
    return std::nullopt;
}

void
NodeNodeConnectionManager::on_outbound_disconnected(
    const std::shared_ptr<OutboundConnectionManager>& ocm,
    const std::string& reason)
{
    // Find the handle for this connection.  Its recorded peer -- not any peer
    // the manager may have asked for -- is what the tracked slot is keyed by.
    const auto it = std::find_if(
        outbound_.begin(), outbound_.end(),
        [&ocm](const OutboundHandle& h) { return h.ocm == ocm; });
    if (it == outbound_.end())
        return;  // already dropped, e.g. by duplicate-id resolution

    const dqvn::Peer peer = it->peer;
    const std::string remote_id = it->remote_id;
    const uint64_t conn_id =
        it->conn_id != 0 ? it->conn_id
                         : node_.find_open_connection_id(peer);
    outbound_.erase(it);

    drop_indexed_connection(conn_id);

    Log::info() << "node-to-node connection manager: "
                << "outbound connection to "
                << dqvn::format_address_port(peer.address.to_string(), peer.port)
                << " (id=" << remote_id << ") ended: " << reason;

    // Mark the tracked connection closed: the connection is gone, so the
    // capacity it held counts as free again (count_established ignores a closed
    // connection).
    if (conn_id != 0)
        node_.remove_connection(conn_id);
    if (node_closed_callback_)
        node_closed_callback_(conn_id, remote_id);

    // The outbound manager has already stopped itself; fill the slot that just
    // freed up rather than waiting for the next periodic selection pass.
    if (running_ && !stopped_)
        select_and_connect();
}

void
NodeNodeConnectionManager::on_selection_timer(
    const boost::system::error_code& ec)
{
    if (ec || stopped_ || !running_)
        return;

    // Fill any available slots; select_and_connect() re-arms the timer for the
    // sooner of the discovery interval and the earliest peer retry.
    select_and_connect();
}

void
NodeNodeConnectionManager::relay_to_all_outbound_nodes(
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
        try {
            h.ocm->send_message(msg);
        } catch (const std::exception& e) {
            // One peer that throws must not abandon the peers after it in
            // the loop; log it and carry on.
            Log::error() << "relay to outbound node " << h.remote_id
                         << ": " << e.what();
        }
    }
}

ConnectionHandle
NodeNodeConnectionManager::connection_for_id(const std::string& id) const
{
    return index_.find(id);
}

ConnectionHandle
NodeNodeConnectionManager::connection_for_conn_id(uint64_t conn_id) const
{
    return index_.find_by_conn(conn_id);
}

void
NodeNodeConnectionManager::drop_indexed_connection(uint64_t conn_id)
{
    const std::string dropped = index_.erase(conn_id);
    if (!dropped.empty()) {
        Log::debug() << "connection lookup: dropped " << dropped << " (conn "
                     << conn_id << ")";
    }
}

} // namespace dqvn::node
