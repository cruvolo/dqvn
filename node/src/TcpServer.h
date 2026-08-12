// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#ifndef DQVN_NODE_TCPSERVER_H
#define DQVN_NODE_TCPSERVER_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <cstdint>
#include <string>

namespace dqvn
{
namespace node
{

// Asynchronous TCP connection handler for the node daemon.
//
// Listens on one port for both IPv4 and IPv6 and accepts connections
// asynchronously.  A dual-stack IPv6 socket (IPV6_V6ONLY cleared) serves both
// families on a single listener, with a fallback to an IPv4-only listener
// where IPv6 is unavailable.  All inbound traffic is discarded for now: every
// accepted connection is logged at info with its origin, each chunk of data
// read is logged at debug with the connection and the amount received, and the
// close is logged at info.
//
// Connections are serviced by Boost.Asio's native reactor (epoll on Linux,
// kqueue on macOS), which blocks in the kernel while the loop is idle instead
// of consuming CPU.  The server owns no thread: it is driven by whatever
// thread calls io_context::run() on the context it was constructed with.
class TcpServer
{
public:
    // Port the node listens on for incoming client and node connections.
    static constexpr uint16_t kDefaultPort = 16230;

    // Bind and listen on `port` for both address families (IPv6 dual-stack,
    // IPv4-only if IPv6 is not available).  Throws boost::system::system_error
    // if the listener cannot be created.
    TcpServer(boost::asio::io_context& io, uint16_t port = kDefaultPort);

    // Log the listener and begin accepting connections.  The server accepts
    // until io_context::run() returns on the context it was given.
    void start();

private:
    void do_accept();

    boost::asio::ip::tcp::acceptor acceptor_;
    uint16_t port_ = 0;
    std::string family_note_;   // e.g. "ipv6 dual-stack" or "ipv4 only"
};

} // namespace node
} // namespace dqvn

#endif
