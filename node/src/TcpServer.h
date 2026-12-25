// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#ifndef DQVN_NODE_TCPSERVER_H
#define DQVN_NODE_TCPSERVER_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <ClientCache.h>
#include <EstablishedMessageHandler.h>
#include <Message.h>
#include <PeerCache.h>
#include <WriteQueue.h>

#include <map>

#include "ConnectionIndex.h"
#include "NodeState.h"

namespace dqvn
{
namespace node
{

class PeerConnection;

// The node's callback payload for accepted-connection lifecycle events; defined
// in TcpServer.cpp.  Held by a shared pointer so a connection's callbacks stay
// valid even if the server object is gone.
struct NodeConnectionCallbacks;

// Asynchronous TCP connection handler for the node daemon.
//
// Binds the configured listen address (the wildcard by default) on one port
// and accepts connections asynchronously.  The wildcard bind is dual-stack: an
// IPv6 socket with IPV6_V6ONLY cleared serves both families on a single
// listener, with a fallback to an IPv4-only listener where IPv6 is
// unavailable.  A specific bind address (e.g. "127.0.0.1" or "::1") binds only
// that interface and family, with no dual-stack.
//
// On each accept a PeerConnection handler is created which sends NodeHello
// and drives the per-connection state machine.  Connections are serviced by
// Boost.Asio's native reactor (epoll on Linux, kqueue on macOS), which blocks
// in the kernel while the loop is idle instead of consuming CPU.  The server
// owns no thread: it is driven by whatever thread calls io_context::run() on
// the context it was constructed with.
class TcpServer
{
public:
    // Port the node listens on for incoming client and node connections.
    static constexpr uint16_t kDefaultPort = 16230;

    // Bind and listen on `port`.  `bind_addr` selects the interface:
    // "IP_ADDR_ANY" (the default, the config-default.jsonc value) binds the
    // wildcard address for both families (IPv6 dual-stack, IPv4-only if IPv6
    // is not available); any other value is parsed as an IP address and binds
    // only that interface and family.  `node` provides the node's identity,
    // keypair, and connection tracking -- it must outlive the io_context
    // this server runs on.  Every failure path (unparseable address, open,
    // bind, listen) throws boost::system::system_error, so a bind failure is
    // fatal to the node.  `max_nodes` and `max_clients` limit the number of
    // established node connections (inbound + outbound) and client
    // connections respectively; 0 means unlimited.  The listener itself
    // enforces neither: the peer's type is unknown until it sends a hello, so
    // each PeerConnection applies the matching limit at hello time and
    // answers an over-capacity peer with error_v1 (ERR_TOO_MANY_NODES /
    // ERR_TOO_MANY_CLIENTS) and a goodbye_v1.  The remaining parameters
    // configure the keepalive controller used by each PeerConnection (see
    // KeepaliveController).
    TcpServer(boost::asio::io_context& io,
              NodeState& node,
              dqvn::PeerCache& cache,
              dqvn::ClientCache& client_cache,
              int hello_timeout,
              int max_clock_skew,
              int idle_ping_interval,
              int idle_ping_timeout,
              int pong_timeout,
              int max_ttl,
              int max_nodes = 0,
              int max_clients = 0,
              int write_queue_max_bytes = 256 * 1024,
              int write_queue_max_frames = 512,
              const std::string& bind_addr = "IP_ADDR_ANY",
              uint16_t port = kDefaultPort);

    // Log the listener and begin accepting connections.  The server accepts
    // until io_context::run() returns on the context it was given.
    void start();

    // Shut the listener down for good: close all tracked connections
    // gracefully by sending a goodbye_v1 to each, then close the listening
    // socket so the pending accept is cancelled and no new connection is
    // taken.  The listener stays shut: an accept completion that was already
    // queued when this runs is dropped rather than turned into a connection,
    // and the accept loop is not re-armed.  The goodbyes are queued for
    // writing and each connection closes itself once its goodbye has gone out,
    // so the caller must keep running the io_context until that work is done
    // rather than stopping it immediately.  `reason` is the disconnection
    // explanation (e.g. "node shutting down (SIGTERM)").  `shouldReconnect`
    // indicates whether peers should attempt to reconnect.  Returns true when
    // at least one live connection was given a goodbye, so a caller knows
    // whether any write work was queued for the event loop to flush.
    bool close_all(const std::string& reason, bool shouldReconnect);

    // Relay `msg` to every established inbound *node* connection whose
    // remote_id is not in `exclude_ids`.  Client connections are not relay
    // targets -- only nodes participate in the node-to-node flood -- so a
    // connection is skipped until a hello has identified it as a node.  The
    // caller passes a message already prepared for the next hop by
    // EstablishedMessageHandler::handle_relayable().
    void relay_to_all_inbound_nodes(const Message& msg,
                                    const std::set<std::string>& exclude_ids);

    // The handle that sends on the established connection this node accepted
    // from the component `id`, or an empty handle when no such connection
    // exists.  This is the directed counterpart of the relay above: a
    // source-routed frame goes to one next hop (T47c), and the final hop of a
    // route reaches the client it names (T47e).  Node and client connections
    // are both indexed, unlike the relay, which excludes clients.
    //
    // The lookup runs on the read path, so absence is an ordinary result rather
    // than an error or an exception.  The index holds only connections that are
    // currently established, so a returned handle never names a dead
    // connection; it is dropped as soon as the connection leaves `established`.
    ConnectionHandle connection_for_id(const std::string& id) const;

    // The handle that sends on the established connection this node accepted
    // with connection id `conn_id`, or an empty handle when that connection is
    // no longer established or was never indexed under a peer id.  Used for a
    // reply sent later than the frame it answers (the pending submission queue,
    // T44), where the original connection -- not whichever connection currently
    // presents the same id -- is the one the reply must leave by.
    ConnectionHandle connection_for_conn_id(uint64_t conn_id) const;

    // Send one message on the established connection `conn_id` and report the
    // write result through `on_write`, or return an empty function when that
    // connection is gone.  Used by QSL delivery to pace catch-up frames and
    // apply backpressure without dropping middle records.
    using SendWithCallback =
        std::function<bool(const dqvn::Message&, dqvn::WriteQueue::WriteCallback)>;
    SendWithCallback connection_sender_for_conn_id(uint64_t conn_id) const;

    // Type for relaying broadcast messages to other peers.  The callback is
    // invoked from PeerConnection's established dispatch for messages that
    // the node should relay (qsoSubmission_v1, qsl_v1, callsignSigningKey_v1); the message has already been
    // prepared for the next hop, so the callback is const and only fans out.
    using RelayCallback = std::function<void(const Message& msg)>;

    // Set the relay callback for outbound broadcast forwarding.  The
    // callback is passed through to each new PeerConnection.
    void set_relay_callback(RelayCallback cb);

    // Callback type for sending a prepared source-routed frame to the one
    // connection that reaches `next_hop` (T47c).  The node installs one
    // forward handler that resolves the hop in both halves of its connections
    // (this server's accepted connections and NodeNodeConnectionManager's
    // dialed ones); false means no established connection reaches the id.
    using ForwardCallback = std::function<bool(const std::string& next_hop,
                                               const dqvn::Message& msg)>;

    // Set the forward callback for source-routed forwarding.  The callback is
    // passed through to each new PeerConnection.
    void set_forward_callback(ForwardCallback cb);

    // Callback invoked for a source-routed frame forwarded onward whose dest
    // is another component.  Used by the node to request missing keys.
    using SourceRouteForwardedCallback = std::function<void(const Message& msg)>;
    void set_source_route_forwarded_callback(SourceRouteForwardedCallback cb);

    // The reply surface handed to an application-message handler: the same
    // EstablishedMessageHandler::Reply the dialing side provides, so an
    // application message is answered identically on accepted and dialed
    // connections.  A source-routed reply travels over the connection the
    // message arrived on, along the return route the shared handler builds.
    using ConnectionReply = dqvn::EstablishedMessageHandler::Reply;

    // Callback invoked for a validated application message received on a
    // connection this node accepted, with the stable connection id that keys
    // its per-connection state (the subscription index, the tracked Connection
    // slot) and the reply surface above.  See PeerConnection::set_message_handler
    // for the types delivered: what each message means is the node's business
    // rather than the connection's (gh issue #36, T43).
    //
    // Must be set before the io_context runs, so no accepted connection is
    // created without it (the relay callback is installed the same way).  With
    // none installed, the types with no connection-level handling are reported
    // to the peer as ERR_UNEXPECTED_MSG_TYPE.
    using MessageHandler = std::function<void(uint64_t conn_id,
                                              const dqvn::Message& msg,
                                              const ConnectionReply& reply)>;

    // Set the callback invoked for the application messages arriving on
    // accepted connections (see MessageHandler).
    void set_message_handler(MessageHandler cb);

    // Callbacks for established node-to-node connections this server accepted.
    // `established` runs once the peer's nodeHello has been validated and the
    // connection indexed, with the peer's advertised shard; `closed` runs when
    // the connection leaves `established`.  Intended for the node's sync driver
    // (T33), which probes a same-shard peer on connect and drops its state on
    // close.  Set before the io_context runs.
    using NodeEstablishedCallback = std::function<void(
        uint64_t conn_id,
        const std::string& id,
        uint16_t shard_bitmask,
        uint16_t shard_value)>;
    using NodeClosedCallback = std::function<void(
        uint64_t conn_id, const std::string& id)>;
    void set_node_connection_callbacks(NodeEstablishedCallback established,
                                       NodeClosedCallback closed);

private:
    void do_accept();

    // Forward one connection's application message to the installed handler,
    // with the reply surface the shared EstablishedMessageHandler supplied.
    // Used as the PeerConnection message callback; PeerConnection contains
    // whatever the handler throws, so nothing escapes into the event loop.
    void on_application_message(uint64_t conn_id,
                                const dqvn::Message& msg,
                                const ConnectionReply& reply);

    boost::asio::ip::tcp::acceptor acceptor_;
    // Delays the re-arm of an accept that failed for want of a resource, so a
    // persistent failure cannot spin the loop (see do_accept).
    boost::asio::steady_timer accept_retry_timer_;
    // Whether the listener has been shut down for good.  Checked before an
    // accept is armed and before a completion turns into a connection, so a
    // completion queued around close_all() is dropped.
    bool closed_ = false;
    NodeState& node_;
    dqvn::PeerCache& peer_cache_;
    dqvn::ClientCache& client_cache_;
    int hello_timeout_ = 10;
    int max_clock_skew_ = 60;
    int idle_ping_interval_ = 60;
    int idle_ping_timeout_ = 90;
    int pong_timeout_ = 30;
    int max_ttl_ = 0;
    int max_nodes_ = 0;
    int max_clients_ = 0;
    std::size_t write_queue_max_bytes_ = 256 * 1024;
    std::size_t write_queue_max_frames_ = 512;
    uint16_t port_ = 0;
    std::string family_note_;   // e.g. "ipv6 dual-stack" or "ipv4 only"

    RelayCallback relay_callback_;
    ForwardCallback forward_callback_;
    SourceRouteForwardedCallback source_route_forwarded_callback_;
    MessageHandler message_handler_;

    // Weak references to all active PeerConnection objects.  Each entry is
    // registered when the connection is accepted and removed (via
    // prune_stale_connections_) when the connection closes and its shared_ptr
    // is destroyed.
    std::vector<std::weak_ptr<PeerConnection>> connections_;

    // id -> the established connection this node accepted that reaches it, for
    // source-route forwarding and delivery (see connection_for_id).  Shared
    // with each connection's identity and close notifications, which capture it
    // so they keep working even if they run after this server is destroyed.
    std::shared_ptr<ConnectionIndex> index_ =
        std::make_shared<ConnectionIndex>();

    // Accepted connections by conn_id, for sends that need the write result
    // callback (QSL client delivery).  Weak references only; expired entries
    // are pruned when the map is touched.
    mutable std::map<uint64_t, std::weak_ptr<PeerConnection>> connection_by_conn_;

    // The connection lifecycle callbacks, shared with each connection's
    // identity and close handlers (see NodeConnectionCallbacks).
    std::shared_ptr<NodeConnectionCallbacks> node_callbacks_;
};

} // namespace node
} // namespace dqvn

#endif
