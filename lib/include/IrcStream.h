// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_IRCSTREAM_H
#define DQVN_IRCSTREAM_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace dqvn
{

// Transport security for an IRC connection.  Only plain TCP ("off") and TLS
// without certificate validation ("noauth") are implemented; any other value
// in a configuration file is rejected as invalid.  See docs/irc-tls.md.
enum class IrcTlsMode
{
    off,     // plain TCP
    noauth   // TLS encrypted, no certificate validation and no pinning
};

// The configuration spelling of a mode: "off" or "noauth".  Unrecognised
// values render as "invalid" for log lines.
std::string irc_tls_mode_to_string(IrcTlsMode mode);

// Parse "off" or "noauth" exactly.  Returns false for any other value, leaving
// `mode` unchanged.  The caller decides whether that is an error.
bool irc_tls_mode_from_string(const std::string& value, IrcTlsMode& mode);

// One connection's byte stream: a plain TCP socket, or a TLS session over one.
// IrcClient drives every connection through this interface, so its protocol
// code is identical whichever transport is selected; only the type behind it
// changes.
//
// Lifetime rules match the socket it replaced: an implementation is created
// per connection attempt, is captured (by shared_ptr) by each operation in
// flight, and may be destroyed at any time -- everything it owns is kept alive
// by the operations still outstanding (see WriteQueue).
//
// Everything here is asynchronous (see docs/irc-tls.md Section 4.10): no
// method may block, and no completion handler may block.
class IrcStream
{
public:
    // Completion of a connect attempt, including the TLS handshake when the
    // mode is noauth.
    using ConnectHandler = std::function<void(const boost::system::error_code&)>;
    // Completion of one read or one frame write: the error, and the byte count.
    using IoHandler = std::function<void(const boost::system::error_code&, std::size_t)>;
    // Completion of an orderly close.
    using ShutdownHandler = std::function<void()>;

    virtual ~IrcStream() = default;

    // Dial the resolved endpoints until one connects and, for TLS, completes
    // its handshake; the whole attempt is bounded by
    // IrcStreamConfig::connect_deadline and each handshake by
    // IrcStreamConfig::tls_handshake_timeout.  `on_connect` runs exactly once,
    // on the io_context, with the outcome of the attempt: success means the
    // transport is usable (is_open() is true), and a non-zero error means the
    // caller should close and reconnect.
    //
    // An empty endpoint list fails immediately with host_not_found.
    virtual void async_connect(const boost::asio::ip::tcp::resolver::results_type& endpoints,
                               ConnectHandler on_connect) = 0;

    // Read up to buffer.size() bytes into buffer.  Framing is the caller's.
    virtual void async_read_some(const boost::asio::mutable_buffer& buffer,
                                 IoHandler on_read) = 0;

    // Queue `frame` for writing, after every frame queued before it; `on_write`
    // is the WriteQueue callback (see WriteQueue.h for the drop/failure rules).
    virtual void send(std::string frame, IoHandler on_write) = 0;

    // Discard every queued frame (see WriteQueue::clear).
    virtual void clear_writes() = 0;

    // Begin an orderly close: for TLS, send close_notify and wait for the
    // peer's (bounded by the caller's timer); for plain TCP, complete at once.
    // `on_done` runs at most once, on the io_context.
    virtual void async_shutdown(ShutdownHandler on_done) = 0;

    // True once the transport is usable: the socket is open and, for TLS, the
    // handshake has succeeded.
    virtual bool is_open() const = 0;

    // Close the transport now, discarding buffered data.  Never throws; safe to
    // call from a destructor and safe to call twice.
    virtual void close() noexcept = 0;

    // "198.51.100.7:6697" for the log line (Util.h: format_address_port()).
    // Empty when no connection was established.
    virtual std::string peer_address() const = 0;

    // Extra detail for the log line: for TLS, the negotiated protocol, cipher
    // and the peer certificate subject; empty for plain TCP.
    virtual std::string description() const = 0;
};

// Connection parameters, filled in by IrcClient from its Config.
struct IrcStreamConfig
{
    std::string host;                                    // config.server
    uint16_t port = 6667;                                // config.port
    IrcTlsMode tls = IrcTlsMode::off;
    // Bound on one TLS handshake, so a server that accepts the TCP connection
    // and then stalls cannot hold the client forever.
    std::chrono::milliseconds tls_handshake_timeout{15000};
    // Bound on one whole attempt across every resolved endpoint.
    std::chrono::milliseconds connect_deadline{30000};
};

// Create the stream for one connection attempt.  Throws std::runtime_error if
// a TLS stream cannot be built.
std::shared_ptr<IrcStream> make_irc_stream(boost::asio::io_context& io,
                                           const IrcStreamConfig& config);

} // namespace dqvn

#endif // DQVN_IRCSTREAM_H
