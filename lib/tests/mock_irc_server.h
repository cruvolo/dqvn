// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// A scripted, single-port IRC server shared by the IRC client test suites.
// It accepts connections (one at a time, re-armed so a reconnect test sees the
// second connection), records every complete line the client sends, and lets
// the test script reactions via on_line.  All I/O is serialized on the
// io_context it shares with the client.  It can speak plain TCP or TLS (for
// the noauth tests, with a generated self-signed certificate).

#ifndef DQVN_MOCK_IRC_SERVER_H
#define DQVN_MOCK_IRC_SERVER_H

#include "test_support.h"

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/socket_base.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

class MockIrcServer
{
public:
    explicit MockIrcServer(boost::asio::io_context& io,
                           const std::string& bind_address = "127.0.0.1")
        : io_(io)
        , acceptor_(io)
        , tls_context_(boost::asio::ssl::context::tls_server)
    {
        boost::system::error_code ec;
        const boost::asio::ip::tcp::endpoint ep(
            boost::asio::ip::make_address(bind_address), 0);
        acceptor_.open(ep.protocol(), ec);
        if (!ec)
            acceptor_.bind(ep, ec);
        if (!ec)
            acceptor_.listen(boost::asio::socket_base::max_listen_connections, ec);
        if (ec)
            throw boost::system::system_error(ec, "mock irc server bind");
    }

    // Configure the server to speak TLS using the given certificate and key.
    // Must be called before the first connection is accepted.
    void enable_tls(const dqvn_test::TestCert& cert)
    {
        tls_context_.use_certificate(boost::asio::buffer(cert.cert_pem),
                                     boost::asio::ssl::context::pem);
        tls_context_.use_private_key(boost::asio::buffer(cert.key_pem),
                                     boost::asio::ssl::context::pem);
        tls_enabled_ = true;
    }

    ~MockIrcServer()
    {
        // Closing a socket only *posts* the pending read/write completion to
        // the io_context; it does not remove it, and on Windows IOCP the kernel
        // delivers it asynchronously after the close.  A completion can
        // therefore run after this object -- and the buffers its handler writes
        // into -- has been destroyed.  Clearing the lifetime token first makes
        // every handler return without touching anything (see Lifetime), so
        // such a completion is harmless.
        //
        // The loop below gives this server's own outstanding operations a
        // chance to retire while the object is still alive, so the next test
        // does not inherit them, and it counts them rather than waiting out a
        // fixed window: the wait ends as soon as the last of this server's
        // completions has run.  It is still bounded, because a completion that
        // never arrives must not hang teardown.  It runs one short slice per
        // iteration instead of running the context to empty, because another
        // MockIrcServer in the same test may hold a permanently pending accept
        // (testMultipleInstances) that a bare io_.run() would wait on forever.
        lifetime_->alive = false;

        boost::system::error_code ec;
        if (socket_)
            socket_->close(ec);
        if (tls_stream_)
            tls_stream_->lowest_layer().close(ec);
        acceptor_.close(ec);

        try {
            const std::chrono::milliseconds deadline(1000);
            const std::chrono::milliseconds slice(1);
            for (std::chrono::milliseconds waited(0);
                 lifetime_->ops_in_flight > 0 && waited < deadline;
                 waited += slice) {
                io_.restart();
                io_.run_for(slice);
                io_.stop();
            }
        } catch (...) {
        }
        io_.stop();
    }

    // The dynamically-assigned port the client should connect to.
    uint16_t port() const { return acceptor_.local_endpoint().port(); }

    // Begin accepting.  The mock must be accepting before the client connects.
    void start() { do_accept(); }

    // Scripted reaction to each complete line the client sends.  May call
    // send()/close_connection().  Called only while the mock is alive.
    std::function<void(const std::string& line)> on_line;

    // Every complete line the client sent, across all connections, in order.
    std::vector<std::string> received;

    // Connections accepted, across all connections.  A test that destroys a
    // client and then runs the handlers left queued for it counts these to
    // prove the destroyed client did not dial again.
    int connections = 0;

    // TLS handshakes completed and failed, for the TLS tests.
    int tls_handshakes = 0;
    bool tls_handshake_failed = false;

    // Set when a read completes with EOF (a clean peer close, including the
    // client's TLS close_notify), and counted when it completes with an error.
    bool eof_seen = false;
    int read_errors = 0;

    // Send a protocol line to the client (CRLF added).  Queued and written
    // serially.
    void send(const std::string& line)
    {
        if (!connection_open())
            return;
        send_queue_.push_back(line + "\r\n");
        if (!writing_)
            do_send();
    }

    // Close the current client connection, as a server going away would.
    void close_connection()
    {
        if (tls_enabled_) {
            if (tls_stream_) {
                boost::system::error_code ec;
                tls_stream_->lowest_layer().close(ec);
            }
            return;
        }
        if (socket_ && socket_->is_open()) {
            boost::system::error_code ec;
            socket_->close(ec);
        }
    }

private:
    bool connection_open() const
    {
        if (tls_enabled_)
            return tls_stream_ && tls_stream_->lowest_layer().is_open();
        return socket_ && socket_->is_open();
    }

    void do_accept()
    {
        std::shared_ptr<Lifetime> life = lifetime_;
        ++life->ops_in_flight;
        acceptor_.async_accept([this, life](const boost::system::error_code& ec,
                                            boost::asio::ip::tcp::socket socket) {
            --life->ops_in_flight;
            if (!life->alive)
                return;
            if (!ec) {
                ++connections;
                if (tls_enabled_) {
                    tls_stream_ = std::make_shared<
                        boost::asio::ssl::stream<boost::asio::ip::tcp::socket>>(
                        std::move(socket), tls_context_);
                    do_handshake();
                } else {
                    socket_ = std::make_shared<boost::asio::ip::tcp::socket>(
                        std::move(socket));
                    do_read();
                }
            }
            if (ec != boost::asio::error::operation_aborted)
                do_accept();
        });
    }

    void do_handshake()
    {
        if (!tls_stream_)
            return;
        std::shared_ptr<Lifetime> life = lifetime_;
        ++life->ops_in_flight;
        std::shared_ptr<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>> stream =
            tls_stream_;
        stream->async_handshake(boost::asio::ssl::stream_base::server,
            [this, life, stream](const boost::system::error_code& ec) {
                (void)stream;  // keeps the stream alive for the operation
                --life->ops_in_flight;
                if (!life->alive)
                    return;
                if (ec) {
                    tls_handshake_failed = true;
                    return;
                }
                ++tls_handshakes;
                do_read();
            });
    }

    void do_read()
    {
        std::shared_ptr<Lifetime> life = lifetime_;
        ++life->ops_in_flight;
        if (tls_enabled_) {
            if (!tls_stream_)
                return;
            std::shared_ptr<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>> stream =
                tls_stream_;
            stream->async_read_some(boost::asio::buffer(chunk_),
                [this, life, stream](const boost::system::error_code& ec, std::size_t n) {
                    (void)stream;  // keeps the stream alive for the operation
                    --life->ops_in_flight;
                    if (!life->alive)
                        return;
                    handle_read(ec, n);
                });
            return;
        }
        if (!socket_)
            return;
        socket_->async_read_some(boost::asio::buffer(chunk_),
            [this, life](const boost::system::error_code& ec, std::size_t n) {
                --life->ops_in_flight;
                if (!life->alive)
                    return;
                handle_read(ec, n);
            });
    }

    void handle_read(const boost::system::error_code& ec, std::size_t n)
    {
        if (ec) {
            if (ec == boost::asio::error::eof) {
                eof_seen = true;
                if (tls_enabled_)
                    close_tls_orderly();
            } else if (ec != boost::asio::error::operation_aborted) {
                ++read_errors;
            }
            return;
        }
        buf_.append(chunk_.data(), n);
        std::size_t pos;
        while ((pos = buf_.find('\n')) != std::string::npos) {
            std::string line = buf_.substr(0, pos);
            buf_.erase(0, pos + 1);
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (line.empty())
                continue;
            received.push_back(line);
            if (on_line)
                on_line(line);
        }
        do_read();
    }

    void close_tls_orderly()
    {
        if (!tls_stream_ || !tls_stream_->lowest_layer().is_open())
            return;
        std::shared_ptr<Lifetime> life = lifetime_;
        ++life->ops_in_flight;
        std::shared_ptr<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>> stream =
            tls_stream_;
        stream->async_shutdown([life, stream](const boost::system::error_code& /*ec*/) {
            --life->ops_in_flight;
            if (!life->alive)
                return;
            boost::system::error_code ignored;
            stream->lowest_layer().close(ignored);
        });
    }

    void do_send()
    {
        if (send_queue_.empty() || !connection_open()) {
            writing_ = false;
            return;
        }
        writing_ = true;
        std::shared_ptr<Lifetime> life = lifetime_;
        ++life->ops_in_flight;
        if (tls_enabled_) {
            std::shared_ptr<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>> stream =
                tls_stream_;
            boost::asio::async_write(*stream, boost::asio::buffer(send_queue_.front()),
                [this, life, stream](const boost::system::error_code& ec, std::size_t /*bytes*/) {
                    (void)stream;  // keeps the stream alive for the operation
                    --life->ops_in_flight;
                    if (!life->alive)
                        return;
                    send_queue_.pop_front();
                    writing_ = false;
                    if (ec)
                        return;
                    if (!send_queue_.empty())
                        do_send();
                });
            return;
        }
        boost::asio::async_write(*socket_, boost::asio::buffer(send_queue_.front()),
            [this, life](const boost::system::error_code& ec, std::size_t /*bytes*/) {
                --life->ops_in_flight;
                if (!life->alive)
                    return;
                send_queue_.pop_front();
                writing_ = false;
                if (ec)
                    return;
                if (!send_queue_.empty())
                    do_send();
            });
    }

    // Lifetime token for asynchronous handlers.  A completion handler the
    // io_context still holds for this server may run after this object is
    // gone: closing a socket only *posts* the pending read/write completion,
    // it does not remove it, and on Windows IOCP the kernel delivers it
    // asynchronously after the close.  Handlers therefore check this flag
    // first and touch nothing when it is clear.
    //
    // The in-flight count lives here, not in a member of the server, for the
    // same reason.  A handler holds this block by value, so its counter is
    // still valid when the handler runs; a counter on the server itself would
    // be written by a completion that lands after the destructor's wait has
    // expired, which is a write to freed memory -- the very failure the token
    // exists to prevent.  With the counter here, a late completion retires
    // harmlessly and the destructor's wait simply stops early.
    struct Lifetime
    {
        bool alive = true;
        int ops_in_flight = 0;
    };
    std::shared_ptr<Lifetime> lifetime_ = std::make_shared<Lifetime>();

    boost::asio::io_context& io_;
    boost::asio::ip::tcp::acceptor acceptor_;
    boost::asio::ssl::context tls_context_;
    bool tls_enabled_ = false;
    std::shared_ptr<boost::asio::ip::tcp::socket> socket_;
    std::shared_ptr<boost::asio::ssl::stream<boost::asio::ip::tcp::socket>> tls_stream_;
    std::array<char, 4096> chunk_{};
    std::string buf_;
    std::deque<std::string> send_queue_;
    bool writing_ = false;
};

// Script the common flow: on NICK the mock sends RPL_WELCOME (001) and the
// MOTD terminator (376); when join_names is set, it answers the client's JOIN
// with a NAMES list (353) for the joined channel and RPL_ENDOFNAMES (366), as
// a real server would only after the JOIN.
inline void
script_registration(MockIrcServer* server, const std::string& nick, bool join_names)
{
    server->on_line = [server, nick, join_names](const std::string& line) {
        if (line.rfind("NICK ", 0) == 0) {
            server->send(":irc.test 001 " + nick + " :Welcome to the Internet Relay Network " + nick);
            server->send(":irc.test 376 " + nick + " :End of MOTD");
        } else if (join_names && line.rfind("JOIN ", 0) == 0 && line.size() > 5) {
            const std::string channel = line.substr(5);
            server->send(":irc.test 353 " + nick + " = " + channel + " :@alice bob +carol");
            server->send(":irc.test 366 " + nick + " " + channel + " :End of /NAMES list.");
        }
    };
}

#endif // DQVN_MOCK_IRC_SERVER_H
