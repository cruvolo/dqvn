// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "IrcStream.h"

#include <Log.h>
#include <Util.h>
#include <WriteQueue.h>

#include <boost/asio/connect.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <algorithm>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn
{

namespace
{

using tcp = boost::asio::ip::tcp;

// Render the whole OpenSSL error stack into a diagnostic string.  A caller
// that expects a failure calls this immediately after the failing
// libssl/libcrypto call, before any other OpenSSL call can modify the stack.
// ERR_get_error() drains the stack as it reads it, so a stale error cannot be
// attributed to the next operation.
std::string
openssl_error_detail()
{
    std::string detail;
    unsigned long err;
    while ((err = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(err, buf, sizeof(buf));
        if (!detail.empty())
            detail += "; ";
        detail += buf;
    }
    return detail;
}

// Canonical text of an IP address, with a v4-mapped IPv6 address unwrapped to
// its IPv4 form so one server yields one address spelling however it was
// reached.
boost::asio::ip::address
canonical_address(boost::asio::ip::address address)
{
    if (address.is_v6() && address.to_v6().is_v4_mapped())
        return boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped,
                                                address.to_v6());
    return address;
}

// Cancel a timer without reporting failure.  Cancellation is cleanup: the
// timer may already have completed, and an exception from a destructor would
// terminate the process.
void
cancel_timer(boost::asio::steady_timer& timer) noexcept
{
    try {
        timer.cancel();
    } catch (...) {
    }
}

// ---------------------------------------------------------------------------
// TcpIrcStream: plain TCP, exactly the behaviour IrcClient had before the
// transport seam existed.
// ---------------------------------------------------------------------------

class TcpIrcStream : public IrcStream,
                     public std::enable_shared_from_this<TcpIrcStream>
{
public:
    TcpIrcStream(boost::asio::io_context& io, const IrcStreamConfig& config)
        : io_(io)
        , config_(config)
        , socket_(std::make_shared<tcp::socket>(io))
        , writes_(std::make_shared<WriteQueue>())
        , connect_timer_(io)
    {
    }

    ~TcpIrcStream() override
    {
        close();
    }

    void async_connect(const boost::asio::ip::tcp::resolver::results_type& endpoints,
                       ConnectHandler on_connect) override
    {
        std::shared_ptr<Attempt> attempt = std::make_shared<Attempt>();
        attempt->on_connect = std::move(on_connect);
        std::shared_ptr<TcpIrcStream> self = shared_from_this();

        if (endpoints.empty()) {
            boost::asio::post(io_, [self, attempt]() {
                self->finish_attempt(attempt, boost::asio::error::host_not_found);
            });
            return;
        }

        attempt_ = attempt;
        connect_timed_out_ = false;

        // Bound the whole attempt, including every endpoint the connect walk
        // tries, so a stalled SYN or a black-holed route cannot hold the
        // client for the operating system's connect timeout.  On expiry close
        // the socket, which aborts the pending connect; its completion then
        // reports timed_out so the client follows the normal disconnect and
        // backoff path.  This mirrors TlsIrcStream's connect_deadline bound.
        const std::chrono::milliseconds bound =
            config_.connect_deadline > std::chrono::milliseconds(0)
                ? config_.connect_deadline
                : std::chrono::milliseconds(1);
        connect_timer_.expires_after(bound);
        connect_timer_.async_wait([self, attempt](const boost::system::error_code& ec) {
            if (ec)
                return;  // cancelled: the connect completed or close() ran
            if (attempt->finished)
                return;
            Log::warn() << "irc: connect to "
                        << format_address_port(self->config_.host, self->config_.port)
                        << " timed out";
            self->connect_timed_out_ = true;
            boost::system::error_code ignored;
            if (self->socket_)
                self->socket_->lowest_layer().close(ignored);
        });

        boost::asio::async_connect(*socket_, endpoints,
            [self, attempt](const boost::system::error_code& ec,
                            const tcp::endpoint& ep) mutable {
                if (attempt->finished)
                    return;
                if (!ec) {
                    // Record the endpoint actually reached for the log line.
                    boost::system::error_code ep_ec;
                    boost::asio::ip::address address = ep.address();
                    uint16_t port = ep.port();
                    const tcp::endpoint remote = self->socket_->remote_endpoint(ep_ec);
                    if (!ep_ec) {
                        address = remote.address();
                        port = remote.port();
                    }
                    self->peer_address_ = format_address_port(
                        canonical_address(address).to_string(), port);
                }
                const boost::system::error_code report =
                    self->connect_timed_out_
                        ? boost::system::error_code(boost::asio::error::timed_out)
                        : ec;
                self->finish_attempt(attempt, report);
            });
    }

    void async_read_some(const boost::asio::mutable_buffer& buffer,
                         IoHandler on_read) override
    {
        std::shared_ptr<TcpIrcStream> self = shared_from_this();
        socket_->async_read_some(buffer,
            [self, on_read = std::move(on_read)](
                const boost::system::error_code& ec,
                std::size_t n) mutable {
                (void)self;  // keeps the stream alive for the operation
                if (on_read)
                    on_read(ec, n);
            });
    }

    void send(std::string frame, IoHandler on_write) override
    {
        writes_->send(socket_, std::move(frame), std::move(on_write));
    }

    void clear_writes() override
    {
        writes_->clear();
    }

    void async_shutdown(ShutdownHandler on_done) override
    {
        // At the transport level plain TCP has nothing to flush.
        if (on_done)
            on_done();
    }

    bool is_open() const override
    {
        return socket_ && socket_->is_open();
    }

    void close() noexcept override
    {
        try {
            if (attempt_) {
                attempt_->finished = true;
                attempt_->on_connect = nullptr;
                attempt_.reset();
            }
            cancel_timer(connect_timer_);
            if (socket_) {
                boost::system::error_code ec;
                socket_->close(ec);
            }
        } catch (...) {
        }
    }

    std::string peer_address() const override
    {
        return peer_address_;
    }

    std::string description() const override
    {
        return std::string();
    }

private:
    // State shared with the connect and timer handlers so the attempt reports
    // exactly once and a close() cancels it without calling the callback.
    struct Attempt
    {
        ConnectHandler on_connect;
        bool finished = false;
    };

    void finish_attempt(const std::shared_ptr<Attempt>& attempt,
                        const boost::system::error_code& ec)
    {
        if (attempt->finished)
            return;
        attempt->finished = true;
        cancel_timer(connect_timer_);
        if (attempt_ == attempt)
            attempt_.reset();
        ConnectHandler handler = std::move(attempt->on_connect);
        if (handler)
            handler(ec);
    }

    boost::asio::io_context& io_;
    IrcStreamConfig config_;
    std::shared_ptr<tcp::socket> socket_;
    std::shared_ptr<WriteQueue> writes_;
    boost::asio::steady_timer connect_timer_;
    std::shared_ptr<Attempt> attempt_;
    std::string peer_address_;
    bool connect_timed_out_ = false;
};

// ---------------------------------------------------------------------------
// TlsIrcStream: TLS in noauth mode -- encryption only, no certificate
// validation and no pinning.  It protects against a passive observer, not an
// active man-in-the-middle; see docs/irc-tls.md.  A TLS failure is never
// retried in plaintext.
// ---------------------------------------------------------------------------

class TlsIrcStream : public IrcStream,
                     public std::enable_shared_from_this<TlsIrcStream>
{
public:
    TlsIrcStream(boost::asio::io_context& io, const IrcStreamConfig& config)
        : io_(io)
        , config_(config)
        , context_(make_context())
        , writes_(std::make_shared<TlsWriteQueue>())
        , attempt_timer_(io)
    {
    }

    ~TlsIrcStream() override
    {
        close();
    }

    void async_connect(const boost::asio::ip::tcp::resolver::results_type& endpoints,
                       ConnectHandler on_connect) override
    {
        std::shared_ptr<Attempt> attempt = std::make_shared<Attempt>();
        for (const auto& entry : endpoints)
            attempt->endpoints.push_back(entry.endpoint());
        attempt->deadline = std::chrono::steady_clock::now() + config_.connect_deadline;
        attempt->on_connect = std::move(on_connect);

        std::shared_ptr<TlsIrcStream> self = shared_from_this();
        if (attempt->endpoints.empty()) {
            boost::asio::post(io_, [self, attempt]() {
                self->finish_attempt(attempt, boost::asio::error::host_not_found);
            });
            return;
        }
        attempt_ = attempt;
        try_next(attempt);
    }

    void async_read_some(const boost::asio::mutable_buffer& buffer,
                         IoHandler on_read) override
    {
        if (!stream_) {
            const boost::system::error_code ec = boost::asio::error::not_connected;
            if (on_read)
                on_read(ec, 0);
            return;
        }
        std::shared_ptr<TlsIrcStream> self = shared_from_this();
        std::shared_ptr<boost::asio::ssl::stream<tcp::socket>> stream = stream_;
        stream->async_read_some(buffer,
            [self, stream, on_read = std::move(on_read)](
                const boost::system::error_code& ec,
                std::size_t n) mutable {
                (void)self;
                (void)stream;  // keep both alive for the operation
                if (on_read)
                    on_read(ec, n);
            });
    }

    void send(std::string frame, IoHandler on_write) override
    {
        writes_->send(stream_, std::move(frame), std::move(on_write));
    }

    void clear_writes() override
    {
        writes_->clear();
    }

    void async_shutdown(ShutdownHandler on_done) override
    {
        if (!stream_ || !handshaked_ || !stream_->lowest_layer().is_open()) {
            if (on_done)
                on_done();
            return;
        }
        std::shared_ptr<TlsIrcStream> self = shared_from_this();
        std::shared_ptr<boost::asio::ssl::stream<tcp::socket>> stream = stream_;
        stream->async_shutdown(
            [self, stream, on_done = std::move(on_done)](
                const boost::system::error_code& ec) mutable {
                (void)self;
                (void)stream;  // keep both alive for the operation
                // An abrupt peer close during shutdown is normal; log it at
                // debug rather than treating it as a connection failure.
                if (ec)
                    Log::debug() << "irc: tls shutdown: " << ec.message();
                if (on_done)
                    on_done();
            });
    }

    bool is_open() const override
    {
        return stream_ && handshaked_ && stream_->lowest_layer().is_open();
    }

    void close() noexcept override
    {
        try {
            if (attempt_) {
                attempt_->finished = true;
                attempt_->on_connect = nullptr;
                attempt_.reset();
            }
            cancel_timer(attempt_timer_);
            if (stream_) {
                boost::system::error_code ec;
                stream_->lowest_layer().close(ec);
            }
            handshaked_ = false;
        } catch (...) {
        }
    }

    std::string peer_address() const override
    {
        return peer_address_;
    }

    std::string description() const override
    {
        if (!stream_ || !handshaked_)
            return std::string();
        std::string out;
        SSL* const ssl = stream_->native_handle();
        const char* const version = SSL_get_version(ssl);
        const char* const cipher = SSL_get_cipher_name(ssl);
        out = version != nullptr ? version : "unknown";
        out += " / ";
        out += cipher != nullptr ? cipher : "unknown";
        X509* const cert = SSL_get1_peer_certificate(ssl);
        if (cert != nullptr) {
            const X509_NAME* const subject = X509_get_subject_name(cert);
            if (subject != nullptr) {
                char buf[512];
                if (X509_NAME_oneline(subject, buf, sizeof(buf)) != nullptr) {
                    out += " / ";
                    out += buf;
                } else {
                    const std::string reason = openssl_error_detail();
                    Log::debug() << "irc: tls peer certificate subject unavailable"
                                 << (reason.empty() ? std::string() : ": " + reason);
                }
            } else {
                ERR_clear_error();
            }
            X509_free(cert);
        }
        return out;
    }

private:
    // State shared across one connect attempt's handlers, so the walk can
    // report exactly once and a superseded completion can return safely.
    struct Attempt
    {
        std::vector<tcp::endpoint> endpoints;
        std::size_t index = 0;
        std::chrono::steady_clock::time_point deadline;
        boost::system::error_code last_error;
        bool finished = false;
        ConnectHandler on_connect;
    };

    static std::shared_ptr<boost::asio::ssl::context> make_context()
    {
        std::shared_ptr<boost::asio::ssl::context> context =
            std::make_shared<boost::asio::ssl::context>(
                boost::asio::ssl::context::tls_client);
        SSL_CTX* const native = context->native_handle();
        if (native == nullptr)
            throw std::runtime_error("IrcStream: ssl context has no native handle");
        ERR_clear_error();
        if (SSL_CTX_set_min_proto_version(native, TLS1_2_VERSION) != 1) {
            const std::string reason = openssl_error_detail();
            throw std::runtime_error("IrcStream: SSL_CTX_set_min_proto_version failed"
                                     + (reason.empty() ? std::string() : ": " + reason));
        }
        return context;
    }

    bool host_is_ip() const
    {
        boost::system::error_code ec;
        (void)boost::asio::ip::make_address(config_.host, ec);
        return !ec;
    }

    void finish_attempt(const std::shared_ptr<Attempt>& attempt,
                        const boost::system::error_code& ec)
    {
        if (attempt->finished)
            return;
        attempt->finished = true;
        cancel_timer(attempt_timer_);
        if (attempt_ == attempt)
            attempt_.reset();
        ConnectHandler handler = std::move(attempt->on_connect);
        if (handler)
            handler(ec);
    }

    void close_current_endpoint(const std::shared_ptr<boost::asio::ssl::stream<tcp::socket>>& stream)
    {
        boost::system::error_code ec;
        stream->lowest_layer().close(ec);
    }

    void advance_endpoint(const std::shared_ptr<Attempt>& attempt,
                          std::size_t index,
                          const std::shared_ptr<boost::asio::ssl::stream<tcp::socket>>& stream,
                          const boost::system::error_code& ec)
    {
        if (attempt->finished || attempt->index != index)
            return;
        attempt->last_error = ec;
        close_current_endpoint(stream);
        ++attempt->index;
        try_next(attempt);
    }

    void try_next(const std::shared_ptr<Attempt>& attempt)
    {
        if (attempt->finished)
            return;
        const std::chrono::steady_clock::time_point now =
            std::chrono::steady_clock::now();
        if (now >= attempt->deadline) {
            finish_attempt(attempt, attempt->last_error
                                        ? attempt->last_error
                                        : boost::system::error_code(
                                              boost::asio::error::timed_out));
            return;
        }
        if (attempt->index >= attempt->endpoints.size()) {
            finish_attempt(attempt, attempt->last_error
                                        ? attempt->last_error
                                        : boost::system::error_code(
                                              boost::asio::error::host_not_found));
            return;
        }

        const std::size_t index = attempt->index;
        std::shared_ptr<TlsIrcStream> self = shared_from_this();
        std::shared_ptr<boost::asio::ssl::stream<tcp::socket>> stream =
            std::make_shared<boost::asio::ssl::stream<tcp::socket>>(io_, *context_);
        stream_ = stream;
        handshaked_ = false;

        // Bound this endpoint by the handshake timeout and by the whole
        // attempt's deadline, whichever comes first.
        const std::chrono::milliseconds remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                attempt->deadline - now);
        const std::chrono::milliseconds bound =
            std::min(remaining, config_.tls_handshake_timeout);
        attempt_timer_.expires_after(bound > std::chrono::milliseconds(0)
                                         ? bound
                                         : std::chrono::milliseconds(1));
        attempt_timer_.async_wait(
            [self, attempt, index, stream](const boost::system::error_code& ec) {
                if (ec)
                    return;  // cancelled: another completion or close handled it
                if (attempt->finished || attempt->index != index)
                    return;
                const std::string where = !self->peer_address_.empty()
                    ? self->peer_address_
                    : format_address_port(self->config_.host, self->config_.port);
                Log::warn() << "irc: tls attempt to " << where << " timed out";
                attempt->last_error = boost::asio::error::timed_out;
                self->close_current_endpoint(stream);
                ++attempt->index;
                self->try_next(attempt);
            });

        const tcp::endpoint ep = attempt->endpoints[index];
        stream->lowest_layer().async_connect(ep,
            [self, attempt, index, stream, ep](
                const boost::system::error_code& ec) mutable {
                if (attempt->finished || attempt->index != index)
                    return;
                if (ec) {
                    Log::debug() << "irc: tls connect to "
                                 << format_address_port(
                                        canonical_address(ep.address()).to_string(),
                                        ep.port())
                                 << " failed: " << ec.message();
                    self->advance_endpoint(attempt, index, stream, ec);
                    return;
                }

                boost::system::error_code ep_ec;
                boost::asio::ip::address address = ep.address();
                uint16_t port = ep.port();
                const tcp::endpoint remote =
                    stream->lowest_layer().remote_endpoint(ep_ec);
                if (!ep_ec) {
                    address = remote.address();
                    port = remote.port();
                }
                self->peer_address_ = format_address_port(
                    canonical_address(address).to_string(), port);

                // noauth: encrypt, but accept any certificate.  The verify
                // mode is set on this stream, not on a shared context.
                boost::system::error_code verify_ec;
                stream->set_verify_mode(boost::asio::ssl::verify_none, verify_ec);
                if (verify_ec) {
                    Log::error() << "irc: tls set_verify_mode failed for "
                                 << self->peer_address_ << ": "
                                 << verify_ec.message();
                    self->advance_endpoint(attempt, index, stream, verify_ec);
                    return;
                }

                // Send SNI for a hostname.  It is a routing hint only, and
                // noauth does not authenticate the name; a failure still fails
                // this endpoint because the handshake setup is incomplete.
                if (!self->host_is_ip()) {
                    ERR_clear_error();
                    if (SSL_set_tlsext_host_name(stream->native_handle(),
                                                 self->config_.host.c_str()) != 1) {
                        const std::string reason = openssl_error_detail();
                        Log::error() << "irc: tls SNI for " << self->config_.host
                                     << " failed"
                                     << (reason.empty() ? std::string()
                                                        : ": " + reason);
                        self->advance_endpoint(attempt, index, stream,
                                               boost::asio::error::invalid_argument);
                        return;
                    }
                }

                stream->async_handshake(boost::asio::ssl::stream_base::client,
                    [self, attempt, index, stream](
                        const boost::system::error_code& hs_ec) mutable {
                        if (attempt->finished || attempt->index != index)
                            return;
                        if (hs_ec) {
                            // Capture the OpenSSL stack before any other
                            // OpenSSL call can change it.
                            const std::string reason = openssl_error_detail();
                            const int verify =
                                SSL_get_verify_result(stream->native_handle());
                            Log::warn() << "irc: tls handshake with "
                                        << self->peer_address_
                                        << " failed: " << hs_ec.message();
                            if (verify != X509_V_OK) {
                                const char* const verify_text =
                                    X509_verify_cert_error_string(verify);
                                Log::warn() << "irc: tls verify result: "
                                            << (verify_text != nullptr
                                                    ? verify_text
                                                    : "unknown verify error");
                            }
                            if (!reason.empty())
                                Log::warn() << "irc: tls openssl: " << reason;
                            self->advance_endpoint(attempt, index, stream, hs_ec);
                            return;
                        }
                        self->handshaked_ = true;
                        Log::debug() << "irc: tls connected to "
                                     << self->peer_address_ << " (" << self->description()
                                     << ")";
                        self->finish_attempt(attempt, boost::system::error_code());
                    });
            });
    }

    boost::asio::io_context& io_;
    IrcStreamConfig config_;
    std::shared_ptr<boost::asio::ssl::context> context_;
    std::shared_ptr<boost::asio::ssl::stream<tcp::socket>> stream_;
    std::shared_ptr<TlsWriteQueue> writes_;
    boost::asio::steady_timer attempt_timer_;
    std::shared_ptr<Attempt> attempt_;
    std::string peer_address_;
    bool handshaked_ = false;
};

} // namespace

std::string
irc_tls_mode_to_string(IrcTlsMode mode)
{
    switch (mode) {
    case IrcTlsMode::off:
        return "off";
    case IrcTlsMode::noauth:
        return "noauth";
    }
    return "invalid";
}

bool
irc_tls_mode_from_string(const std::string& value, IrcTlsMode& mode)
{
    if (value == "off") {
        mode = IrcTlsMode::off;
        return true;
    }
    if (value == "noauth") {
        mode = IrcTlsMode::noauth;
        return true;
    }
    return false;
}

std::shared_ptr<IrcStream>
make_irc_stream(boost::asio::io_context& io, const IrcStreamConfig& config)
{
    switch (config.tls) {
    case IrcTlsMode::off:
        return std::make_shared<TcpIrcStream>(io, config);
    case IrcTlsMode::noauth:
        return std::make_shared<TlsIrcStream>(io, config);
    }
    throw std::runtime_error("IrcStream: unsupported TLS mode");
}

} // namespace dqvn
