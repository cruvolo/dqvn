// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include "TcpServer.h"

#include <Log.h>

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
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace dqvn
{
namespace node
{

namespace
{

// Render an endpoint as "host:port" for logs, collapsing IPv4-mapped IPv6
// addresses (::ffff:1.2.3.4) back to the plain IPv4 form so that a dual-stack
// listener reports a v4 peer's true origin.
std::string
origin_string(const boost::asio::ip::tcp::endpoint& ep)
{
    const boost::asio::ip::address addr = ep.address();
    std::string host;
    if (addr.is_v6() && addr.to_v6().is_v4_mapped())
        host = addr.to_v6().to_v4().to_string();
    else
        host = addr.to_string();
    return host + ":" + std::to_string(ep.port());
}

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

// One accepted connection.  It holds a shared_ptr to itself for as long as the
// socket is open, so it survives while asynchronous reads are pending and is
// released (and destroyed) when the peer closes or the read fails.
class Connection : public std::enable_shared_from_this<Connection>
{
public:
    explicit Connection(boost::asio::ip::tcp::socket socket)
        : socket_(std::move(socket))
    {
    }

    void start()
    {
        boost::system::error_code ec;
        const boost::asio::ip::tcp::endpoint remote = socket_.remote_endpoint(ec);
        origin_ = ec ? std::string("unknown") : origin_string(remote);
        Log::info() << "connection accepted from " << origin_;
        do_read();
    }

private:
    void do_read()
    {
        auto self = shared_from_this();
        socket_.async_read_some(boost::asio::buffer(buffer_),
            [this, self](const boost::system::error_code& ec, std::size_t n) {
                if (ec) {
                    if (ec == boost::asio::error::eof)
                        Log::info() << "connection " << origin_
                                    << " closed by peer";
                    else
                        Log::info() << "connection " << origin_
                                    << " closed: " << ec.message();
                    Log::debug() << "connection " << origin_ << ": received "
                                 << total_bytes_ << " bytes total";
                    return; // the last shared_ptr (self) drops on return
                }
                total_bytes_ += n;
                // All inbound traffic is discarded for now.
                Log::debug() << "connection " << origin_ << ": discarded " << n
                             << " bytes (total " << total_bytes_ << ")";
                do_read();
            });
    }

    boost::asio::ip::tcp::socket socket_;
    std::string origin_;
    std::uintmax_t total_bytes_ = 0;
    std::array<char, 4096> buffer_;
};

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

} // namespace

TcpServer::TcpServer(boost::asio::io_context& io,
                     const std::string& bind_addr,
                     uint16_t port)
    : acceptor_(io)
    , port_(port)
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
            // Make the bind exclusive: SO_REUSEADDR on POSIX,
            // SO_EXCLUSIVEADDRUSE on Windows (see make_bind_exclusive()).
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
    // Each error context names the requested bind address, so a startup
    // failure reports which interface could not be bound.
    acceptor_.open(endpoint.protocol(), ec);
    if (ec)
        throw boost::system::system_error(ec, "open tcp acceptor " + bind_addr);
    make_bind_exclusive(acceptor_, ec);
    if (ec)
        throw boost::system::system_error(ec, "make tcp acceptor bind exclusive " + bind_addr);
    if (addr.is_v6()) {
        // A specific IPv6 address is not a wildcard listener, so it must not
        // accept v4-mapped connections: no dual-stack on a specific bind.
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
    // Report the bound address rather than the requested one: for the wildcard
    // it is the family's any-address ([::] or 0.0.0.0), for a specific bind
    // the configured address, both read from the actual local endpoint.  The
    // listener is already bound and listening, so local_endpoint() cannot
    // fail; if it somehow does, the throw propagates as a fatal startup error.
    const std::string addr =
        address_string(acceptor_.local_endpoint().address());
    Log::info() << "tcp listener listening on " << addr << " port " << port_
                << " (" << family_note_ << ")";
    do_accept();
}

void
TcpServer::do_accept()
{
    acceptor_.async_accept(
        [this](const boost::system::error_code& ec, boost::asio::ip::tcp::socket socket) {
            if (!ec) {
                std::make_shared<Connection>(std::move(socket))->start();
            } else if (ec != boost::asio::error::operation_aborted) {
                // A transient accept failure (e.g. an exhausted descriptor
                // table) should not kill the listener; log it and keep going.
                Log::warn() << "accept failed: " << ec.message();
            }
            // Re-arm unless the listener was aborted as part of shutdown.
            if (ec != boost::asio::error::operation_aborted)
                do_accept();
        });
}

} // namespace node
} // namespace dqvn
