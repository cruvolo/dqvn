// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#ifndef DQVN_NODE_TCPSERVER_H
#define DQVN_NODE_TCPSERVER_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <ClientCache.h>
#include <PeerCache.h>

#include "NodeState.h"

namespace dqvn
{
namespace node
{

class PeerConnection;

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
    // fatal to the node.  `idle_ping_interval`, `idle_ping_timeout`, and
    // `pong_timeout` configure the keepalive controller used by each
    // PeerConnection (see KeepaliveController).
    TcpServer(boost::asio::io_context& io,
              NodeState& node,
              dqvn::PeerCache& cache,
              dqvn::ClientCache& client_cache,
              int hello_timeout,
              int max_clock_skew,
              int idle_ping_interval,
              int idle_ping_timeout,
              int pong_timeout,
              const std::string& bind_addr = "IP_ADDR_ANY",
              uint16_t port = kDefaultPort);

    // Log the listener and begin accepting connections.  The server accepts
    // until io_context::run() returns on the context it was given.
    void start();

    // Close all tracked connections gracefully: send a goodbye_v1 to each
    // and close the underlying socket.  This is called during signal-driven
    // shutdown before io_context::stop() so each peer receives a notification.
    // `reason` is the disconnection explanation (e.g. "node shutting down
    // (signal SIGTERM)").  `shouldReconnect` indicates whether peers should
    // attempt to reconnect.
    void close_all(const std::string& reason, bool shouldReconnect);

private:
    void do_accept();

    boost::asio::ip::tcp::acceptor acceptor_;
    NodeState& node_;
    dqvn::PeerCache& peer_cache_;
    dqvn::ClientCache& client_cache_;
    int hello_timeout_ = 10;
    int max_clock_skew_ = 60;
    int idle_ping_interval_ = 60;
    int idle_ping_timeout_ = 90;
    int pong_timeout_ = 30;
    uint16_t port_ = 0;
    std::string family_note_;   // e.g. "ipv6 dual-stack" or "ipv4 only"

    // Weak references to all active PeerConnection objects.  Each entry is
    // registered when the connection is accepted and removed (via
    // prune_stale_connections_) when the connection closes and its shared_ptr
    // is destroyed.
    std::vector<std::weak_ptr<PeerConnection>> connections_;
};

} // namespace node
} // namespace dqvn

#endif