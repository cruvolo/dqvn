// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include "PeerConnection.h"

#include <Log.h>
#include <Message.h>
#include <Util.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <cstdint>
#include <istream>
#include <memory>
#include <sstream>
#include <string>
#include <utility>

#include <nlohmann/json.hpp>

namespace dqvn::node
{

PeerConnection::PeerConnection(boost::asio::ip::tcp::socket socket,
                               NodeState& node,
                               size_t conn_idx,
                               int hello_timeout)
    : socket_(std::move(socket))
    , node_(node)
    , conn_idx_(conn_idx)
    , hello_timeout_(hello_timeout)
    , hello_timer_(socket_.get_executor())
{
}

PeerConnection::~PeerConnection()
{
    // Cancel the hello timer so its handler does not fire after destruction.
    boost::system::error_code ec;
    hello_timer_.cancel(ec);

    // If the connection is still open when destroyed, close the socket
    // (e.g. the object was owned by a local that went out of scope).
    socket_.close(ec);
}

void
PeerConnection::set_state(ConnectionState s)
{
    state_ = s;
    node_.update_connection_state(conn_idx_, s);
}

void
PeerConnection::start()
{
    // Resolve the remote endpoint for logging before any async work.
    boost::system::error_code ec;
    const boost::asio::ip::tcp::endpoint remote = socket_.remote_endpoint(ec);
    if (ec) {
        origin_ = "unknown";
    } else {
        const boost::asio::ip::address addr = remote.address();
        std::string host;
        if (addr.is_v6() && addr.to_v6().is_v4_mapped())
            host = addr.to_v6().to_v4().to_string();
        else
            host = addr.to_string();
        origin_ = dqvn::format_address_port(host, remote.port());
    }

    Log::info() << "connection " << origin_ << ": accepted";
    set_state(ConnectionState::connecting);
    send_hello();
}

void
PeerConnection::send_hello()
{
    auto payload = std::make_unique<NodeHelloPayload>();

    // Populate the NodeHello fields from the local node state.
    // The id is the node's own identity, shared across connections.
    payload->id = node_.id();
    payload->userAgent = node_.kUserAgent;

    // The comment from the node configuration, e.g. operator info.
    payload->comment = node_.comment();

    // The active network's hashing parameters so the peer can compute the
    // same match hashes.
    payload->networkParams = node_.network_params();

    // The public key is the PEM of the node's signing keypair, so the
    // peer can verify this node's messages.
    if (node_.keypair())
        payload->publicKey = node_.keypair()->public_key_pem();

    // The listening addresses tell the peer how to connect back.
    payload->listeningOn = node_.listening_on();

    // Build the wire-format message.  The ComponentState (NodeState is-a
    // ComponentState) provides the src id, seenBy, and signing key.
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    Message msg(std::move(payload), node_, "*", now + 30);
    const std::string wire = msg.serialize();

    dqvn::trace_outgoing(origin_, msg);

    Log::info() << "connection " << origin_ << ": sending nodeHello_v1";
    set_state(ConnectionState::hello_wait);

    // Arm the hello-receipt timer: if the peer does not send a valid
    // nodeHello_v1 or clientHello_v1 before this fires, the connection
    // is closed.
    if (hello_timeout_ > 0) {
        auto self = shared_from_this();
        hello_timer_.expires_after(std::chrono::seconds(hello_timeout_));
        hello_timer_.async_wait(
            [this, self](const boost::system::error_code& ec) {
                if (!ec && state_ == ConnectionState::hello_wait) {
                    Log::info() << "connection " << origin_
                                << ": hello timeout";
                    close();
                }
            });
    }

    auto self = shared_from_this();
    boost::asio::async_write(
        socket_, boost::asio::buffer(wire),
        [this, self](const boost::system::error_code& ec, std::size_t /*n*/) {
            if (ec) {
                Log::info() << "connection " << origin_
                            << ": write failed: " << ec.message();
                close();
                return;
            }
            // Write succeeded; start reading the peer's response.
            do_read();
        });
}

void
PeerConnection::do_read()
{
    // Guard against buffer-bloat: if the streambuf already holds more than
    // kMaxFrameSize without a newline, a peer is sending data that never
    // completes a frame.  Reject the oversized accumulation rather than
    // reading more into an unbounded buffer.
    if (read_buf_.size() >= kMaxFrameSize) {
        Log::warn() << "connection " << origin_
                    << ": bad frame from " << (state_ == ConnectionState::connecting
                                                   ? "connecting" : "hello_wait")
                    << ": frame exceeds " << kMaxFrameSize << " bytes";
        close();
        return;
    }

    auto self = shared_from_this();
    boost::asio::async_read_until(
        socket_, read_buf_, '\n',
        [this, self](const boost::system::error_code& ec, std::size_t n) {
            on_read(ec, n);
        });
}

void
PeerConnection::on_read(const boost::system::error_code& ec, std::size_t n)
{
    if (ec) {
        Log::debug() << "connection " << origin_ << ": received "
                     << total_bytes_ << " bytes total";
        close();
        return;
    }

    total_bytes_ += n;
    Log::debug() << "connection " << origin_ << ": received " << n
                 << " bytes (total " << total_bytes_ << ")";

    // Extract one complete line (delimited by '\n') from the streambuf.
    std::istream is(&read_buf_);
    std::string line;
    if (!std::getline(is, line)) {
        // No complete line yet -- shouldn't happen after async_read_until
        // succeeded, but handle defensively.
        do_read();
        return;
    }

    // Strip trailing carriage-return if present (Windows line endings).
    if (!line.empty() && line.back() == '\r')
        line.pop_back();

    handle_frame(line);

    // Re-arm the reader for the next frame.  The streambuf still holds any
    // data beyond the first newline (e.g. multiple frames in one TCP read),
    // so the next async_read_until may complete immediately.
    do_read();
}

void
PeerConnection::handle_frame(const std::string& line)
{
    if (line.empty()) {
        // An empty line is not a valid frame.  In the handshake states
        // this is a protocol error.
        if (state_ == ConnectionState::hello_wait) {
            Log::warn() << "connection " << origin_
                        << ": bad frame from hello_wait: empty line";
            close();
        }
        return;
    }

    // Attempt to deserialize as a DQVN wire-format message.
    std::unique_ptr<Message> parsed;
    try {
        parsed = std::make_unique<Message>(Message::deserialize(line));
    } catch (const nlohmann::json::parse_error& e) {
        if (state_ == ConnectionState::hello_wait) {
            Log::warn() << "connection " << origin_
                        << ": bad frame from hello_wait: "
                        << "json parse error at byte " << e.byte
                        << ": " << e.what();
            close();
        }
        return;
    } catch (const std::invalid_argument& e) {
        if (state_ == ConnectionState::hello_wait) {
            Log::warn() << "connection " << origin_
                        << ": bad frame from hello_wait: "
                        << "message parse error: " << e.what();
            close();
        }
        return;
    }

    dqvn::trace_incoming(origin_, *parsed);

    const std::string& msg_type = parsed->header().msgType;

    if (state_ == ConnectionState::hello_wait) {
        // Only a hello response transitions us to established.  Accept both
        // nodeHello and clientHello so the node works with either peer type.
        if (msg_type == "nodeHello_v1" || msg_type == "clientHello_v1") {
            // Cancel the hello timer -- we got a valid hello.
            boost::system::error_code timer_ec;
            hello_timer_.cancel(timer_ec);

            Log::info() << "connection " << origin_
                        << ": hello_wait -> established (" << msg_type << ")";
            set_state(ConnectionState::established);
        } else {
            // Any other message type in hello_wait is unexpected but not
            // fatal at this stage -- log and continue waiting for a hello.
            Log::warn() << "connection " << origin_
                        << ": unexpected msgType " << msg_type
                        << " in hello_wait, ignoring";
        }
    }
    // For future states (established, etc.) the message would be dispatched
    // to a handler here.  This task only covers the handshake, so we do
    // not process messages in established yet.
}

void
PeerConnection::close()
{
    if (state_ == ConnectionState::closed)
        return;

    // Cancel the hello timer so it does not fire after close.
    boost::system::error_code timer_ec;
    hello_timer_.cancel(timer_ec);

    Log::info() << "connection " << origin_ << ": closed";
    set_state(ConnectionState::closed);
    node_.remove_connection(conn_idx_);

    boost::system::error_code ec;
    // Shut down both send and receive to signal the peer, then close.
    socket_.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
    socket_.close(ec);
}

} // namespace dqvn::node
