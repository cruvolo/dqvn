// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include "TcpServer.h"

#include <Log.h>
#include <Message.h>

#include "PeerConnection.h"

#if defined(_WIN32)
#include <winsock2.h>       // SO_EXCLUSIVEADDRUSE, SOL_SOCKET, SOCKET_ERROR
#endif

#include <boost/asio/buffer.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/v6_only.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <string>
#include <utility>

#include <algorithm>

namespace dqvn
{
namespace node
{

struct NodeConnectionCallbacks
{
    TcpServer::NodeEstablishedCallback established;
    TcpServer::NodeClosedCallback closed;
};

namespace
{

// Render a bound listen address for the listener log, bracketing an IPv6
// address ([::], [::1]) so the "host:port" reading is unambiguous; IPv4 and
// the v6 wildcard render without brackets ("0.0.0.0", "127.0.0.1").
std::string
address_string(const boost::asio::ip::address& addr)
{
    const std::string text = addr.to_string();
    if (addr.is_v6() && text.find(':') != std::string::npos)
        return "[" + text + "]";
    return text;
}

// How long the listener waits before re-arming an accept() that failed for
// want of a resource.  The reactor reports the listener readable again while a
// connection is still pending, so an immediate re-arm spins the loop at 100%
// CPU (one warn log per iteration) for as long as the cause lasts; a short
// delay bounds that to a handful of retries per second and still recovers the
// moment the resource is free.
constexpr int kAcceptRetryDelayMs = 100;

// Whether an accept() failure means the listener itself can no longer accept
// (the acceptor is not a usable listening socket): retrying it cannot help, so
// the listener stops rather than spin.
bool
is_permanent_accept_error(const boost::system::error_code& ec)
{
    return ec == boost::asio::error::bad_descriptor
        || ec == boost::asio::error::invalid_argument
        || ec == boost::asio::error::not_socket;
}

// Whether an accept() failure leaves the pending connection in the backlog --
// the descriptor table is exhausted, or a non-blocking listener has nothing to
// take yet.  The reactor keeps the listener readable in that state, which is
// what would spin the loop on an immediate re-arm.  Any other failure (a
// connection aborted in the backlog, a network error reported against it) has
// consumed the connection, so retrying it at once cannot spin.
bool
is_accept_resource_error(const boost::system::error_code& ec)
{
    return ec == boost::asio::error::try_again
        || ec == boost::asio::error::would_block
        || ec == boost::asio::error::no_descriptors
        || ec == boost::system::errc::too_many_files_open_in_system
        || ec == boost::asio::error::no_buffer_space
        || ec == boost::asio::error::no_memory;
}

// Make the listener's bind exclusive so exactly one node owns the port: a
// second dqvn-node must fail to bind, not silently share it.
//
// On POSIX this is SO_REUSEADDR, which lets a restarted node rebind while the
// previous run's connections still sit in TIME_WAIT (2*MSL) and, on Linux,
// nothing more: two active listeners on the same address:port are still
// refused, so the bind stays exclusive.  (On macOS it also permits a
// specific-address bind to shadow a wildcard one, a non-issue for a listener
// bound to the wildcard address.)
//
// Windows is different: the stack imposes no TIME_WAIT bind restriction, so
// the POSIX rationale for SO_REUSEADDR does not apply there, and the option
// instead means "shareable with any other socket that also set it", which
// would let a second node bind the port beside the first.  SO_EXCLUSIVEADDRUSE
// makes the bind exclusive, closing that hole and the wildcard-shadowing the
// default bind allows.  The two options are mutually exclusive on one socket,
// so exactly one is set.
void
make_bind_exclusive(boost::asio::ip::tcp::acceptor& acceptor,
                    boost::system::error_code& ec)
{
#if defined(_WIN32)
    const int exclusive = 1;
    if (::setsockopt(acceptor.native_handle(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                     reinterpret_cast<const char*>(&exclusive),
                     static_cast<int>(sizeof(exclusive))) == SOCKET_ERROR)
        ec.assign(WSAGetLastError(), boost::system::system_category());
#else
    acceptor.set_option(boost::asio::socket_base::reuse_address(true), ec);
#endif
}

// Send `msg` on the accepted connection a resolved ConnectionHandle names.
// The connection may have ended since the handle was built; relay_message()
// also ignores a connection that is no longer established.
void
send_on_peer_connection(const std::weak_ptr<PeerConnection>& conn,
                        const Message& msg)
{
    if (const std::shared_ptr<PeerConnection> locked = conn.lock())
        locked->relay_message(msg);
}

// Index an accepted connection once its hello has established the peer's
// component id (T47a, gh issue #59).  The handle keeps a weak reference, so
// the index never extends a connection's lifetime.
void
index_peer_connection(const std::shared_ptr<ConnectionIndex>& index,
                      uint64_t conn_id,
                      const std::weak_ptr<PeerConnection>& conn,
                      const std::shared_ptr<NodeConnectionCallbacks>& callbacks,
                      const std::string& id)
{
    if (id.empty())
        return;
    index->insert(id, conn_id,
                  std::bind(&send_on_peer_connection, conn,
                            std::placeholders::_1));
    Log::debug() << "connection lookup: indexed " << id << " (conn " << conn_id
                 << ")";
    if (callbacks && callbacks->established) {
        const std::shared_ptr<PeerConnection> locked = conn.lock();
        if (locked && locked->peer_type() == ConnectionType::node) {
            callbacks->established(conn_id, id, locked->peer_shard_bitmask(),
                                   locked->peer_shard_value());
        }
    }
}

// Drop an accepted connection from the id index when it leaves `established`,
// so a lookup never resolves an id to a connection that cannot forward, and
// tell the node's connection lifecycle callback.
void
unindex_peer_connection(const std::shared_ptr<ConnectionIndex>& index,
                        uint64_t conn_id,
                        const std::shared_ptr<NodeConnectionCallbacks>& callbacks)
{
    const std::string dropped = index->erase(conn_id);
    if (!dropped.empty()) {
        Log::debug() << "connection lookup: dropped " << dropped << " (conn "
                     << conn_id << ")";
        if (callbacks && callbacks->closed)
            callbacks->closed(conn_id, dropped);
    }
}

} // namespace

TcpServer::TcpServer(boost::asio::io_context& io,
                     NodeState& node,
                     dqvn::PeerCache& cache,
                     dqvn::ClientCache& client_cache,
                     int hello_timeout,
                     int max_clock_skew,
                     int idle_ping_interval,
                     int idle_ping_timeout,
                     int pong_timeout,
                     int max_nodes,
                     int max_clients,
                     int max_ttl,
                     int write_queue_max_bytes,
                     int write_queue_max_frames,
                     const std::string& bind_addr,
                     uint16_t port)
    : acceptor_(io)
    , accept_retry_timer_(io)
    , node_(node)
    , peer_cache_(cache)
    , client_cache_(client_cache)
    , hello_timeout_(hello_timeout)
    , max_clock_skew_(max_clock_skew)
    , idle_ping_interval_(idle_ping_interval)
    , idle_ping_timeout_(idle_ping_timeout)
    , pong_timeout_(pong_timeout)
    , max_ttl_(max_ttl)
    , max_nodes_(max_nodes)
    , max_clients_(max_clients)
    , write_queue_max_bytes_(static_cast<std::size_t>(write_queue_max_bytes))
    , write_queue_max_frames_(static_cast<std::size_t>(write_queue_max_frames))
    , port_(port)
    , node_callbacks_(std::make_shared<NodeConnectionCallbacks>())
{
    if (bind_addr == "IP_ADDR_ANY") {
        // Dual-stack first: an IPv6 socket with IPV6_V6ONLY cleared accepts
        // both native IPv6 and (as v4-mapped addresses) IPv4 connections on
        // the one port.  If IPv6 is unavailable, or the bind fails, fall back
        // to an IPv4-only listener.
        boost::system::error_code ec;
        const boost::asio::ip::tcp::endpoint v6_endpoint(
            boost::asio::ip::tcp::v6(), port);
        acceptor_.open(v6_endpoint.protocol(), ec);
        if (!ec) {
            make_bind_exclusive(acceptor_, ec);
            if (!ec) {
                acceptor_.set_option(boost::asio::ip::v6_only(false), ec);
                if (!ec) {
                    acceptor_.bind(v6_endpoint, ec);
                    if (!ec) {
                        acceptor_.listen(
                            boost::asio::socket_base::max_listen_connections, ec);
                        if (!ec) {
                            family_note_ = "ipv6 dual-stack";
                            return;
                        }
                    }
                }
            }
        }
        // The v6 attempt failed for some reason; retry as an IPv4-only
        // listener.
        acceptor_.close(ec);
        const boost::asio::ip::tcp::endpoint v4_endpoint(
            boost::asio::ip::tcp::v4(), port);
        acceptor_.open(v4_endpoint.protocol(), ec);
        if (ec)
            throw boost::system::system_error(ec, "open ipv4 acceptor");
        make_bind_exclusive(acceptor_, ec);
        if (ec)
            throw boost::system::system_error(ec, "make ipv4 acceptor bind exclusive");
        acceptor_.bind(v4_endpoint, ec);
        if (ec)
            throw boost::system::system_error(ec, "bind ipv4 acceptor");
        acceptor_.listen(boost::asio::socket_base::max_listen_connections, ec);
        if (ec)
            throw boost::system::system_error(ec, "listen ipv4 acceptor");
        family_note_ = "ipv4 only";
        return;
    }

    // A specific bind address: parse it (make_address throws
    // system_error on an unparseable value), open the matching protocol, and
    // bind only that interface.  There is no dual-stack and no family
    // fallback: a failure at any step throws system_error, which the node's
    // top-level catch turns into a fatal startup error.
    const boost::asio::ip::address addr = boost::asio::ip::make_address(bind_addr);
    boost::system::error_code ec;
    const boost::asio::ip::tcp::endpoint endpoint(addr, port);
    acceptor_.open(endpoint.protocol(), ec);
    if (ec)
        throw boost::system::system_error(ec, "open tcp acceptor " + bind_addr);
    make_bind_exclusive(acceptor_, ec);
    if (ec)
        throw boost::system::system_error(ec, "make tcp acceptor bind exclusive " + bind_addr);
    if (addr.is_v6()) {
        acceptor_.set_option(boost::asio::ip::v6_only(true), ec);
        if (ec)
            throw boost::system::system_error(ec, "set ipv6 v6_only " + bind_addr);
    }
    acceptor_.bind(endpoint, ec);
    if (ec)
        throw boost::system::system_error(ec, "bind tcp acceptor " + bind_addr);
    acceptor_.listen(boost::asio::socket_base::max_listen_connections, ec);
    if (ec)
        throw boost::system::system_error(ec, "listen tcp acceptor " + bind_addr);
    family_note_ = addr.is_v6() ? "ipv6" : "ipv4";
}

void
TcpServer::start()
{
    const std::string addr =
        address_string(acceptor_.local_endpoint().address());
    Log::info() << "tcp listener listening on " << addr << " port " << port_
                << " (" << family_note_ << ")";
    do_accept();
}

bool
TcpServer::close_all(const std::string& reason, bool shouldReconnect)
{
    // Stop accepting: set the closed flag before touching the acceptor and the
    // accept loop is disarmed for good.  A completion that was already queued
    // when this runs sees closed_ and stops instead of building a connection
    // and re-arming on the closed acceptor.
    closed_ = true;
    // A wait in flight is cancelled; its handler sees the abort and returns.
    accept_retry_timer_.cancel();

    boost::system::error_code accept_ec;
    acceptor_.close(accept_ec);

    bool queued_goodbye = false;
    for (auto& weak : connections_) {
        if (auto conn = weak.lock()) {
            conn->send_goodbye_and_close(reason, shouldReconnect);
            queued_goodbye = true;
        }
    }
    connections_.clear();
    return queued_goodbye;
}

void
TcpServer::relay_to_all_inbound_nodes(
    const Message& msg,
    const std::set<std::string>& exclude_ids)
{
    for (auto& weak : connections_) {
        auto conn = weak.lock();
        if (!conn)
            continue;
        // Only node connections take part in the node-to-node flood.  A
        // client connection is not a relay target: a client that subscribed
        // gets its QSL notices from the node's own delivery, not from the
        // relay.
        if (conn->peer_type() != ConnectionType::node)
            continue;
        // A node connection whose identity is not yet known cannot be matched
        // against seenBy, so it cannot be safely excluded from the flood.
        if (conn->remote_id_.empty())
            continue;
        if (exclude_ids.count(conn->remote_id_))
            continue;
        conn->relay_message(msg);
    }
}

ConnectionHandle
TcpServer::connection_for_id(const std::string& id) const
{
    return index_->find(id);
}

ConnectionHandle
TcpServer::connection_for_conn_id(uint64_t conn_id) const
{
    return index_->find_by_conn(conn_id);
}

TcpServer::SendWithCallback
TcpServer::connection_sender_for_conn_id(uint64_t conn_id) const
{
    const auto it = connection_by_conn_.find(conn_id);
    if (it == connection_by_conn_.end())
        return SendWithCallback();
    const std::weak_ptr<PeerConnection> weak = it->second;
    if (weak.expired()) {
        connection_by_conn_.erase(it);
        return SendWithCallback();
    }
    return [weak](const dqvn::Message& msg,
                  dqvn::WriteQueue::WriteCallback on_write) -> bool {
        const std::shared_ptr<PeerConnection> conn = weak.lock();
        if (!conn)
            return false;
        conn->send_message(msg, std::move(on_write));
        return true;
    };
}

void
TcpServer::set_relay_callback(RelayCallback cb)
{
    relay_callback_ = cb;
}

void
TcpServer::set_forward_callback(ForwardCallback cb)
{
    forward_callback_ = std::move(cb);
}

void
TcpServer::set_source_route_forwarded_callback(SourceRouteForwardedCallback cb)
{
    source_route_forwarded_callback_ = std::move(cb);
}

void
TcpServer::set_message_handler(MessageHandler cb)
{
    message_handler_ = std::move(cb);
}

void
TcpServer::set_node_connection_callbacks(NodeEstablishedCallback established,
                                         NodeClosedCallback closed)
{
    node_callbacks_->established = std::move(established);
    node_callbacks_->closed = std::move(closed);
}

void
TcpServer::on_application_message(uint64_t conn_id,
                                  const dqvn::Message& msg,
                                  const ConnectionReply& reply)
{
    message_handler_(conn_id, msg, reply);
}

void
TcpServer::do_accept()
{
    if (closed_)
        return;
    acceptor_.async_accept(
        [this](const boost::system::error_code& ec, boost::asio::ip::tcp::socket socket) {
            if (ec == boost::asio::error::operation_aborted) {
                // Listener shut down as part of io_context stop; do not re-arm.
                return;
            }
            if (closed_ || !acceptor_.is_open()) {
                // A completion queued while close_all() ran: the accept had
                // already completed at the kernel level (or failed) when the
                // listener was closed.  Build nothing -- a connection
                // registered now would land in the list close_all() has just
                // cleared, so it would never be given a goodbye -- and do not
                // re-arm: every re-arm on the closed acceptor fails with
                // bad_descriptor.  Dropping the socket (it closes as this
                // handler returns) is the whole cleanup needed.
                Log::debug() << "accept: completion (" << ec.message()
                             << ") after the listener was closed; dropping it";
                return;
            }
            if (ec) {
                if (is_permanent_accept_error(ec)) {
                    // The listener itself can no longer accept.  Retrying
                    // cannot help and would spin the loop, so log it, close
                    // the acceptor, and stop.
                    Log::error() << "accept failed: " << ec.message()
                                 << "; listener stopped";
                    boost::system::error_code close_ec;
                    acceptor_.close(close_ec);
                    closed_ = true;
                    return;
                }
                if (is_accept_resource_error(ec)) {
                    // A resource failure (e.g. an exhausted descriptor table)
                    // leaves the connection pending, so the listener stays
                    // readable: retry on the backoff timer rather than
                    // immediately, or the loop spins at 100% CPU.  The
                    // listener keeps running, so the node recovers by itself
                    // once the resource is free.
                    Log::warn() << "accept failed: " << ec.message()
                                << "; retrying in " << kAcceptRetryDelayMs << " ms";
                    accept_retry_timer_.expires_after(
                        std::chrono::milliseconds(kAcceptRetryDelayMs));
                    accept_retry_timer_.async_wait(
                        [this](const boost::system::error_code& timer_ec) {
                            if (timer_ec || closed_)
                                return;
                            do_accept();
                        });
                    return;
                }
                // Any other failure consumed the pending connection, so there
                // is nothing left to spin on: retry at once.
                Log::warn() << "accept failed: " << ec.message();
                do_accept();
                return;
            }

            // The per-type capacity limits (node.maxNodes / node.maxClients)
            // are NOT enforced here: at accept time the peer's type is still
            // unknown.  They are checked in PeerConnection once the hello
            // reveals whether the peer is a node or a client, so a node that
            // is full of one type keeps accepting the other.  Every accepted
            // connection is handled, so the listener always re-arms below and
            // a rejected peer never deafens it.

            // Record the accepted socket's remote endpoint in the tracked
            // connection so it carries the real peer address.  A default-
            // constructed Connection would leave peer at 0.0.0.0:0 (the
            // wildcard address), which the diagnostic dump would then print.
            // The id is assigned once the tracking entry exists; a throw
            // before that leaves it 0, so the catch knows what to clean up.
            uint64_t conn_id = 0;
            try {
                dqvn::Connection tracked;
                boost::system::error_code remote_ec;
                const boost::asio::ip::tcp::endpoint remote =
                    socket.remote_endpoint(remote_ec);
                if (!remote_ec) {
                    boost::asio::ip::address addr = remote.address();
                    // Normalize an IPv4-mapped IPv6 address (e.g. ::ffff:1.2.3.4)
                    // to its IPv4 form, matching the peer address the outbound
                    // path records.
                    if (addr.is_v6() && addr.to_v6().is_v4_mapped())
                        addr = boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped,
                                                                addr.to_v6());

                    tracked.peer.address = addr;
                    tracked.peer.port = remote.port();
                }

                // Record the local endpoint too, so the tracked connection carries the full TCP 4-tuple.  A
                // node listening on several addresses sees the same remote host arrive on different local
                // addresses; the local side tells those connections apart, which is what per-host abuse
                // tracking needs.
                boost::system::error_code local_ec;
                const boost::asio::ip::tcp::endpoint local = socket.local_endpoint(local_ec);
                if (!local_ec) {
                    boost::asio::ip::address addr = local.address();
                    if (addr.is_v6() && addr.to_v6().is_v4_mapped())
                        addr = boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6());
                    tracked.local.address = addr;
                    tracked.local.port = local.port();
                }

                // The remote dialed this node: mark the direction so the diagnostic
                // dump can distinguish accepted connections from dialed ones.
                tracked.inbound = true;

                // Until the peer's hello identifies it, treat an accepted
                // connection as a client.  Only a connection that gets a valid
                // nodeHello is a node connection and earns the node retention
                // window; a peer that never sends a usable hello (garbage from a
                // fuzzer, a rejected handshake, an unidentified scanner) must not
                // be held in the tracking table on the assumption that it is a
                // node.  Treated as a client, its entry is reclaimed the moment it
                // closes.  record_peer_identity() sets the real type once the
                // hello validates.
                tracked.type = ConnectionType::client;

                // Allocate a connection id in the node's tracking list, then
                // create and start the PeerConnection handler.  The id is stable
                // for the life of the connection, so it stays valid even after a
                // closed entry has been erased from the table.
                conn_id = node_.add_connection(tracked);
                auto conn = std::make_shared<PeerConnection>(std::move(socket),
                                                             node_, peer_cache_,
                                                             client_cache_,
                                                             conn_id,
                                                             hello_timeout_,
                                                             max_clock_skew_,
                                                             idle_ping_interval_,
                                                             idle_ping_timeout_,
                                                             pong_timeout_,
                                                             max_nodes_,
                                                             max_clients_,
                                                             max_ttl_,
                                                             write_queue_max_bytes_,
                                                             write_queue_max_frames_);

                // Pass the broadcast relay callback so the connection can forward
                // broadcast messages (qsoSubmission_v1, qsl_v1, callsignSigningKey_v1) to other peers.
                if (relay_callback_)
                    conn->set_relay_callback(relay_callback_);

                // Pass the directed forward callback so the connection can
                // forward a source-routed frame to its one next hop (T47c).
                if (forward_callback_)
                    conn->set_forward_callback(forward_callback_);

                if (source_route_forwarded_callback_)
                    conn->set_source_route_forwarded_callback(
                        source_route_forwarded_callback_);

                // Register the teardown callback for this connection so duplicate-id
                // resolution -- decided in NodeState, possibly for a connection
                // this one does not own -- can actually close the socket.  The
                // weak_ptr keeps the callback valid only while the connection
                // lives; remove_connection() clears the registration on teardown.
                std::weak_ptr<PeerConnection> weak_conn = conn;
                node_.set_connection_closer(
                    conn_id,
                    [weak_conn](const std::string& reason) {
                        if (auto locked = weak_conn.lock())
                            locked->graceful_close(reason);
                    });

                // Give the connection the node's application-message handler,
                // with the connection id its per-connection state is keyed by.
                // The reply surface comes from the connection's shared
                // EstablishedMessageHandler, so it reaches this connection and
                // no other; see on_application_message().
                if (message_handler_) {
                    conn->set_message_handler(
                        std::bind(&TcpServer::on_application_message, this,
                                  conn_id, std::placeholders::_1,
                                  std::placeholders::_2));
                }

                // Index the connection by the id its hello establishes, so a
                // source-routed frame can be sent to this peer alone (T47a),
                // and drop it again when the connection leaves `established`.
                // Both callbacks capture the index rather than this server, so
                // a connection that outlives the server cannot reach it.
                const std::shared_ptr<ConnectionIndex> index = index_;
                const std::shared_ptr<NodeConnectionCallbacks> node_callbacks =
                    node_callbacks_;
                conn->set_identified_handler(
                    std::bind(&index_peer_connection, index, conn_id, weak_conn,
                              node_callbacks, std::placeholders::_1));
                conn->set_closed_handler(
                    std::bind(&unindex_peer_connection, index, conn_id,
                              node_callbacks));

                // Register the connection for graceful shutdown.  Expired
                // weak_ptrs from previous closed connections are pruned inline.
                connections_.erase(
                    std::remove_if(connections_.begin(), connections_.end(),
                                   [](const std::weak_ptr<PeerConnection>& w) {
                                       return w.expired();
                                   }),
                    connections_.end());
                connections_.push_back(conn);
                for (auto it = connection_by_conn_.begin();
                     it != connection_by_conn_.end();) {
                    if (it->second.expired())
                        it = connection_by_conn_.erase(it);
                    else
                        ++it;
                }
                connection_by_conn_[conn_id] = conn;

                conn->start();
            } catch (const std::exception& e) {
                // A handler that throws takes the event loop with it; the
                // daemon must keep serving, so drop the half-built entry
                // and re-arm rather than let the throw escape.  The accepted
                // socket is closed either way: it was moved into the
                // PeerConnection, or the local socket closes as the handler
                // returns.  A weak_ptr already pushed onto connections_ is left
                // for the next accept to prune, which is what every reader of
                // that list expects.
                if (conn_id != 0)
                    node_.remove_connection(conn_id);
                Log::error() << "accept: failed to set up connection "
                             << "(tracked id " << conn_id << "): " << e.what();
            }
            do_accept();
        });
}

} // namespace node
} // namespace dqvn
