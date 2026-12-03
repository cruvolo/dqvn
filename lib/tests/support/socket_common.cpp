// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Socket helpers (TcpListener, TcpClient, pick_free_port, ipv6_loopback_available)
// built on Boost.Asio.
//
// Asio's ip::tcp already abstracts the platform socket API: it initializes
// Winsock on Windows, appends MSG_NOSIGNAL on Linux and sets SO_NOSIGPIPE on
// macOS, and reports the same conditions through a typed error_code on every
// platform.  The raw socket calls, MSG_NOSIGNAL, sockaddr_* types, WSAStartup,
// and the int-versus-SOCKET native_handle split in the old tests all disappear
// here.
//
// Sockets are in non-blocking mode, and every wait polls a deadline.  That is
// what gives the helpers their millisecond timeouts without select() or poll();
// a 5 ms step keeps an idle wait cheap without spinning a core.
//
// Each poll step also drains any child process spawned on this thread (see
// drain_active_child() in process_common.cpp).  A test waits on these sockets
// for the reply of a node it spawned, and the node writes its log to a capture
// pipe; a full pipe blocks it inside write() and it stops serving, so the
// wait must keep that pipe empty.  Draining here, in the shared wait, is what
// keeps a test from having to remember to pump around every blocking read.

#include "test_support.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

namespace dqvn_test
{
    namespace
    {
        using tcp = boost::asio::ip::tcp;

        // The poll step while waiting for a socket.  Small enough that a
        // timeout is close, large enough not to spin a core while idle.
        constexpr int kStepMs = 5;

        // How long a blocking send may stall before it is reported as a short
        // write (the peer stopped reading, or went away).
        constexpr int kSendTimeoutMs = 5000;

        // Whether `ec` means "not ready yet, try again" rather than a real
        // failure.  Asio maps EAGAIN and WSAEWOULDBLOCK to the same value.
        bool
        would_block(const boost::system::error_code& ec)
        {
            return ec == boost::asio::error::would_block ||
                   ec == boost::asio::error::try_again;
        }

        boost::asio::ip::address
        loopback_for(int family)
        {
            if (family == AF_INET6)
                return boost::asio::ip::make_address("::1");
            return boost::asio::ip::make_address("127.0.0.1");
        }

        tcp::endpoint
        endpoint_for(int family, uint16_t port)
        {
            return tcp::endpoint(loopback_for(family), port);
        }

        // Connect a socket to the first reachable endpoint.  Retries for a
        // short while so a server that is still binding its listener does not
        // fail the test.  The socket is opened on the caller's io_context, and
        // its executor stays valid for the socket's lifetime.
        void
        connect_socket(tcp::socket& sock, const std::vector<tcp::endpoint>& endpoints)
        {
            constexpr int kAttempts = 40;
            boost::system::error_code last;
            for (int attempt = 0; attempt < kAttempts; ++attempt) {
                for (const tcp::endpoint& ep : endpoints) {
                    boost::system::error_code ec;
                    if (sock.is_open())
                        sock.close(ec);
                    sock.open(ep.protocol(), ec);
                    if (ec) {
                        last = ec;
                        continue;
                    }
                    sock.connect(ep, ec);
                    if (!ec)
                        return;
                    last = ec;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                // The server being dialed may be a child on this thread that is
                // blocked writing to its full capture pipe; keep that pipe
                // empty while retrying, or it will never accept.
                drain_active_child();
            }
            throw std::runtime_error("TcpClient: connect failed: " + last.message());
        }
    } // namespace

    // -----------------------------------------------------------------
    // TcpListener
    // -----------------------------------------------------------------

    class TcpListener::Impl
    {
    public:
        Impl(int family, uint16_t port, int backlog)
            : acceptor(io)
        {
            const tcp::endpoint ep = endpoint_for(family, port);
            boost::system::error_code ec;
            acceptor.open(ep.protocol(), ec);
            if (ec)
                throw std::runtime_error("TcpListener: open failed: " + ec.message());
            acceptor.set_option(boost::asio::socket_base::reuse_address(true), ec);
            if (ec)
                throw std::runtime_error("TcpListener: setsockopt failed: " + ec.message());
            acceptor.bind(ep, ec);
            if (ec)
                throw std::runtime_error("TcpListener: bind failed: " + ec.message());
            acceptor.listen(backlog, ec);
            if (ec)
                throw std::runtime_error("TcpListener: listen failed: " + ec.message());
            acceptor.non_blocking(true, ec);
            if (ec)
                throw std::runtime_error("TcpListener: non-blocking failed: " + ec.message());
            bound_port = acceptor.local_endpoint(ec).port();
            if (ec)
                throw std::runtime_error("TcpListener: local_endpoint failed: " +
                                         ec.message());
        }

        // The accepted socket, or null before accept_one() succeeds.
        tcp::socket&
        connection()
        {
            if (!conn)
                throw std::runtime_error("TcpListener: no accepted connection");
            return *conn;
        }

        boost::asio::io_context io;
        tcp::acceptor acceptor;
        uint16_t bound_port = 0;
        std::unique_ptr<tcp::socket> conn;
        std::string buf;
    };

    TcpListener::TcpListener(int family, uint16_t port, int backlog)
        : impl_(new Impl(family, port, backlog))
    {
    }

    TcpListener::~TcpListener()
    {
        delete impl_;
    }

    uint16_t
    TcpListener::port() const
    {
        return impl_->bound_port;
    }

    bool
    TcpListener::accept_one(int timeout_ms)
    {
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        for (;;) {
            boost::system::error_code ec;
            std::unique_ptr<tcp::socket> sock(new tcp::socket(impl_->io));
            impl_->acceptor.accept(*sock, ec);
            if (!ec) {
                boost::system::error_code nbec;
                sock->non_blocking(true, nbec);
                if (nbec)
                    throw std::runtime_error("TcpListener: non-blocking failed: " +
                                             nbec.message());
                impl_->conn = std::move(sock);
                impl_->buf.clear();
                return true;
            }
            if (!would_block(ec))
                return false;
            if (std::chrono::steady_clock::now() >= deadline)
                return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(kStepMs));
            drain_active_child();
        }
    }

    std::string
    TcpListener::recv_line(int timeout_ms)
    {
        tcp::socket& sock = impl_->connection();
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const std::size_t nl = impl_->buf.find('\n');
            if (nl != std::string::npos) {
                std::string line = impl_->buf.substr(0, nl);
                impl_->buf.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                return line;
            }
            boost::system::error_code ec;
            char chunk[4096];
            const std::size_t n = sock.read_some(boost::asio::buffer(chunk), ec);
            if (!ec) {
                impl_->buf.append(chunk, n);
                continue;
            }
            if (!would_block(ec)) {
                // Name the underlying error (end of file versus a reset, say)
                // and how much of a frame had arrived: a close in the middle of
                // a line looks the same as one between lines to the caller.
                throw std::runtime_error(
                    "TcpListener: connection closed before a line ("
                    + ec.message() + ", "
                    + std::to_string(impl_->buf.size())
                    + " bytes buffered)");
            }
            if (std::chrono::steady_clock::now() >= deadline)
                throw std::runtime_error("TcpListener: timeout waiting for a line");
            std::this_thread::sleep_for(std::chrono::milliseconds(kStepMs));
            drain_active_child();
        }
    }

    std::optional<std::string>
    TcpListener::try_recv_line(int timeout_ms)
    {
        if (!impl_->conn)
            return std::nullopt;
        tcp::socket& sock = *impl_->conn;
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const std::size_t nl = impl_->buf.find('\n');
            if (nl != std::string::npos) {
                std::string line = impl_->buf.substr(0, nl);
                impl_->buf.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                return line;
            }
            boost::system::error_code ec;
            char chunk[4096];
            const std::size_t n = sock.read_some(boost::asio::buffer(chunk), ec);
            if (!ec) {
                impl_->buf.append(chunk, n);
                continue;
            }
            if (!would_block(ec))
                return std::nullopt;
            if (std::chrono::steady_clock::now() >= deadline)
                return std::nullopt;
            std::this_thread::sleep_for(std::chrono::milliseconds(kStepMs));
            drain_active_child();
        }
    }

    void
    TcpListener::send_all(const std::string& data)
    {
        tcp::socket& sock = impl_->connection();
        std::size_t off = 0;
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(kSendTimeoutMs);
        while (off < data.size()) {
            boost::system::error_code ec;
            const std::size_t n = sock.write_some(
                boost::asio::buffer(data.data() + off, data.size() - off), ec);
            off += n;
            if (!ec)
                continue;
            if (!would_block(ec))
                throw std::runtime_error("TcpListener: peer closed during send");
            if (std::chrono::steady_clock::now() >= deadline)
                throw std::runtime_error("TcpListener: send timed out");
            std::this_thread::sleep_for(std::chrono::milliseconds(kStepMs));
            drain_active_child();
        }
    }

    void
    TcpListener::send_line(const std::string& data)
    {
        send_all(data + "\n");
    }

    void
    TcpListener::close_connection()
    {
        impl_->conn.reset();
        impl_->buf.clear();
    }

    void
    TcpListener::close()
    {
        impl_->conn.reset();
        impl_->buf.clear();
        boost::system::error_code ec;
        impl_->acceptor.close(ec);
    }

    // -----------------------------------------------------------------
    // TcpClient
    // -----------------------------------------------------------------

    class TcpClient::Impl
    {
    public:
        explicit Impl(const std::vector<tcp::endpoint>& endpoints)
            : socket(io)
        {
            connect_socket(socket, endpoints);
            boost::system::error_code ec;
            socket.non_blocking(true, ec);
            if (ec)
                throw std::runtime_error("TcpClient: non-blocking failed: " + ec.message());
        }

        boost::asio::io_context io;
        tcp::socket socket;
        std::string buf;
    };

    TcpClient::TcpClient(int family, uint16_t port)
        : impl_(new Impl({endpoint_for(family, port)}))
    {
    }

    TcpClient::TcpClient(const std::string& host, uint16_t port)
    {
        using boost::asio::ip::tcp;
        boost::asio::io_context io;
        tcp::resolver resolver(io);
        boost::system::error_code ec;
        // resolve() replaces getaddrinfo(): it accepts a name, an IPv4 address,
        // or an IPv6 literal and returns every candidate.
        const tcp::resolver::results_type results =
            resolver.resolve(host, std::to_string(port), ec);
        if (ec || results.empty()) {
            throw std::runtime_error("TcpClient: cannot resolve " + host + ": " +
                                     (ec ? ec.message() : std::string("no addresses")));
        }
        std::vector<tcp::endpoint> endpoints;
        for (const auto& entry : results)
            endpoints.push_back(entry.endpoint());
        impl_ = new Impl(endpoints);
    }

    TcpClient::~TcpClient()
    {
        delete impl_;
    }

    void
    TcpClient::send_all(const std::string& data)
    {
        const std::size_t written = try_send_all(data);
        if (written != data.size())
            throw std::runtime_error("TcpClient: peer closed during send");
    }

    void
    TcpClient::send_line(const std::string& data)
    {
        send_all(data + "\n");
    }

    std::size_t
    TcpClient::try_send_all(const std::string& data)
    {
        std::size_t off = 0;
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(kSendTimeoutMs);
        while (off < data.size()) {
            boost::system::error_code ec;
            const std::size_t n = impl_->socket.write_some(
                boost::asio::buffer(data.data() + off, data.size() - off), ec);
            off += n;
            if (!ec)
                continue;
            if (!would_block(ec))
                return off;         // peer closed or connection reset
            if (std::chrono::steady_clock::now() >= deadline)
                return off;
            std::this_thread::sleep_for(std::chrono::milliseconds(kStepMs));
            drain_active_child();
        }
        return off;
    }

    std::string
    TcpClient::read_some(int timeout_ms)
    {
        // Whatever is buffered already, plus one non-blocking read if nothing
        // is.  Returns empty on timeout or close.
        if (!impl_->buf.empty()) {
            std::string chunk = std::move(impl_->buf);
            impl_->buf.clear();
            return chunk;
        }
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        for (;;) {
            boost::system::error_code ec;
            char chunk[65536];
            const std::size_t n = impl_->socket.read_some(boost::asio::buffer(chunk), ec);
            if (!ec)
                return std::string(chunk, n);
            if (!would_block(ec))
                return std::string();
            if (std::chrono::steady_clock::now() >= deadline)
                return std::string();
            std::this_thread::sleep_for(std::chrono::milliseconds(kStepMs));
            drain_active_child();
        }
    }

    std::string
    TcpClient::recv_line(int timeout_ms)
    {
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const std::size_t nl = impl_->buf.find('\n');
            if (nl != std::string::npos) {
                std::string line = impl_->buf.substr(0, nl);
                impl_->buf.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                return line;
            }
            boost::system::error_code ec;
            char chunk[4096];
            const std::size_t n = impl_->socket.read_some(boost::asio::buffer(chunk), ec);
            if (!ec) {
                impl_->buf.append(chunk, n);
                continue;
            }
            if (!would_block(ec))
                throw std::runtime_error("TcpClient: connection closed before a line");
            if (std::chrono::steady_clock::now() >= deadline)
                throw std::runtime_error("TcpClient: timeout waiting for a line");
            std::this_thread::sleep_for(std::chrono::milliseconds(kStepMs));
            drain_active_child();
        }
    }

    std::optional<std::string>
    TcpClient::try_recv_line(int timeout_ms)
    {
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const std::size_t nl = impl_->buf.find('\n');
            if (nl != std::string::npos) {
                std::string line = impl_->buf.substr(0, nl);
                impl_->buf.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                return line;
            }
            boost::system::error_code ec;
            char chunk[4096];
            const std::size_t n = impl_->socket.read_some(boost::asio::buffer(chunk), ec);
            if (!ec) {
                impl_->buf.append(chunk, n);
                continue;
            }
            if (!would_block(ec))
                return std::nullopt;
            if (std::chrono::steady_clock::now() >= deadline)
                return std::nullopt;
            std::this_thread::sleep_for(std::chrono::milliseconds(kStepMs));
            drain_active_child();
        }
    }

    void
    TcpClient::shutdown()
    {
        boost::system::error_code ec;
        impl_->socket.shutdown(tcp::socket::shutdown_both, ec);
    }

    void
    TcpClient::close()
    {
        boost::system::error_code ec;
        impl_->socket.close(ec);
    }

    // -----------------------------------------------------------------
    // Port and address probes
    // -----------------------------------------------------------------

    uint16_t
    pick_free_port()
    {
        boost::asio::io_context io;
        tcp::acceptor acceptor(io);
        boost::system::error_code ec;
        const tcp::endpoint ep = endpoint_for(AF_INET, 0);
        acceptor.open(ep.protocol(), ec);
        if (ec)
            throw std::runtime_error("pick_free_port: open failed: " + ec.message());
        acceptor.bind(ep, ec);
        if (ec)
            throw std::runtime_error("pick_free_port: bind failed: " + ec.message());
        const uint16_t port = acceptor.local_endpoint(ec).port();
        if (ec)
            throw std::runtime_error("pick_free_port: local_endpoint failed: " +
                                     ec.message());
        return port;
    }

    bool
    ipv6_loopback_available()
    {
        boost::asio::io_context io;
        tcp::socket sock(io);
        boost::system::error_code ec;
        const tcp::endpoint ep = endpoint_for(AF_INET6, 7);
        sock.open(ep.protocol(), ec);
        if (ec)
            return false;
        sock.connect(ep, ec);
        // Connection refused (or access denied) means the loopback exists but
        // nothing listens: exactly the state a test connection needs.  Any
        // other error means IPv6 loopback is not usable here.
        return ec == boost::asio::error::connection_refused ||
               ec == boost::asio::error::access_denied;
    }

} // namespace dqvn_test