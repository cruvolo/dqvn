// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only

#include "PeerConnection.h"

#include <Log.h>
#include <Message.h>
#include <PeerCache.h>
#include <ProtocolErrors.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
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
                               dqvn::PeerCache& cache,
                               size_t conn_idx,
                               int hello_timeout,
                               int max_clock_skew)
    : socket_(std::move(socket))
    , max_clock_skew_(max_clock_skew)
    , node_(node)
    , peer_cache_(cache)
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

    // Do not re-arm the read when the connection is closed.  A goodbye_v1
    // may have been sent synchronously and the socket torn down.
    if (state_ == ConnectionState::closed)
        return;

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
        } else {
            Log::warn() << "connection " << origin_
                        << ": bad frame from established: "
                        << "json parse error at byte " << e.byte
                        << ": " << e.what();
            send_error_and_goodbye_and_close(
                "",
                ERR_BAD_PAYLOAD_JSON,
                "bad frame: json parse error at byte "
                + std::to_string(e.byte) + ": " + e.what(),
                "bad frame: json parse error",
                true);
        }
        return;
    } catch (const dqvn::ProtocolException& e) {
        if (state_ == ConnectionState::hello_wait) {
            Log::warn() << "connection " << origin_
                        << ": bad frame from hello_wait: "
                        << e.what();
            close();
        } else {
            Log::warn() << "connection " << origin_
                        << ": bad frame from established: "
                        << e.what();
            // The JSON was parseable (otherwise we'd be in the
            // json_parse_error catch), so try to extract the msgId
            // from the raw frame to give the peer a useful response.
            std::string msg_id;
            try {
                const nlohmann::json j = nlohmann::json::parse(line);
                if (j.contains("msgId") && j["msgId"].is_string())
                    msg_id = j["msgId"].get<std::string>();
            } catch (...) {}
            send_error_and_goodbye_and_close(
                msg_id,
                e.error_num(),
                e.what(),
                "bad frame: protocol error",
                true);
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

            // Capture the peer's node id from the hello's src field so
            // subsequent messages (e.g. nodeDiscoveryReq) can be dispatched
            // with the peer identity known.
            remote_id_ = parsed->header().src;

            // Capture the peer's public key from the hello payload so
            // incoming messages can be validated (signature, timestamps,
            // etc.) in the established state.
            if (msg_type == "nodeHello_v1") {
                const auto& hello =
                    static_cast<const NodeHelloPayload&>(parsed->payload());
                remote_pubkey_pem_ = hello.publicKey;
            } else {
                const auto& hello =
                    static_cast<const ClientHelloPayload&>(parsed->payload());
                remote_pubkey_pem_ = hello.publicKey;
            }

            Log::info() << "connection " << origin_
                        << ": hello_wait -> established (" << msg_type
                        << ", id=" << remote_id_ << ")";
            set_state(ConnectionState::established);
        } else {
            // Any other message type in hello_wait is unexpected but not
            // fatal at this stage -- log and continue waiting for a hello.
            Log::warn() << "connection " << origin_
                        << ": unexpected msgType " << msg_type
                        << " in hello_wait, ignoring";
        }
    } else if (state_ == ConnectionState::established) {
        // Validate the incoming message (signature, timestamps, TTL,
        // nonce, payload semantics) using the peer's public key captured
        // from the hello handshake.
        // In established state the peer's public key must be present.
        // If it is missing, send an internal error rather than silently
        // skipping validation.
        if (remote_pubkey_pem_.empty()) {
            Log::error() << "connection " << origin_
                         << ": no peer public key in established state";
            send_error_v1(parsed->header().msgId,
                          ERR_INTERNAL,
                          "no peer public key available");
            return;
        }
        try {
            const crypto::Ed25519KeyPair peer_key =
                crypto::Ed25519KeyPair::load_public_key_pem(
                    remote_pubkey_pem_);
            parsed->validate_incoming(peer_key, max_clock_skew_);
        } catch (const ProtocolException& e) {
            Log::warn() << "connection " << origin_
                        << ": message validation failed: "
                        << e.what();
            send_error_v1(parsed->header().msgId,
                          e.error_num(), e.what());
            return;
        } catch (const std::exception& e) {
            Log::warn() << "connection " << origin_
                        << ": message validation error: "
                        << e.what();
            send_error_v1(parsed->header().msgId,
                          ERR_INTERNAL, e.what());
            return;
        }

        // Dispatch messages received in the established state.
        if (msg_type == "nodeDiscoveryReq_v1") {
            try {
                handle_discovery_req(*parsed);
            } catch (const std::exception& e) {
                Log::warn() << "connection " << origin_
                            << ": error handling " << msg_type << ": "
                            << e.what();
                send_error_v1(parsed->header().msgId,
                              ERR_PAYLOAD_INVALID,
                              "error handling " + msg_type + ": "
                              + e.what());
            }
        } else {
            Log::debug() << "connection " << origin_
                         << ": unhandled msgType " << msg_type
                         << " in established, sending error_v1";
            send_error_v1(parsed->header().msgId,
                          ERR_UNKNOWN_MSG_TYPE,
                          "unrecognized message type: " + msg_type);
        }
    }
}

void
PeerConnection::handle_discovery_req(const Message& msg)
{
    // Extract the requested count from the payload.
    const auto& req_payload =
        static_cast<const NodeDiscoveryReqPayload&>(msg.payload());
    const int req_count = req_payload.reqCount;
    if (req_count <= 0)
        return;

    Log::debug() << "connection " << origin_
                 << ": handling nodeDiscoveryReq (count=" << req_count << ")";

    // Get all cached peers for the current network.
    const std::map<Peer, PeerInfo> all_peers =
        peer_cache_.peers_with_info(node_.network());

    // Consolidate entries by id: peers sharing the same id (the same node
    // reachable on multiple addresses) are merged into a single NodeInfo
    // with multiple listeningOn entries.  Anonymous peers (no id) are kept
    // as separate entries.
    struct Consolidated {
        NodeInfo node_info;
        int64_t lastConnect = 0;
    };
    std::map<std::string, Consolidated> consolidated;

    for (const auto& entry : all_peers) {
        const Peer& peer = entry.first;
        const PeerInfo& info = entry.second;

        // Skip the requesting peer itself.
        if (!remote_id_.empty() && info.id == remote_id_)
            continue;

        if (info.id.empty()) {
            // Anonymous peer: create a separate entry keyed by address:port
            // so the same (id-less) peer on multiple ports stays distinct.
            const std::string anon_key =
                dqvn::format_address_port(peer.address.to_string(),
                                          peer.port);
            Consolidated& c = consolidated[anon_key];
            c.node_info.comment = info.comment;
            c.node_info.userAgent = info.userAgent;
            c.node_info.id.clear();
            c.node_info.publicKey = info.pubkey;
            c.node_info.listeningOn.push_back(anon_key);
            if (info.lastConnect > c.lastConnect)
                c.lastConnect = info.lastConnect;
            continue;
        }

        auto [it, inserted] = consolidated.try_emplace(info.id);
        Consolidated& c = it->second;
        if (inserted) {
            c.node_info.id = info.id;
            c.node_info.userAgent = info.userAgent;
            c.node_info.comment = info.comment;
            c.node_info.publicKey = info.pubkey;
        }
        // Append the listening address (may be a duplicate if the same
        // address:port is cached; the protocol consumer handles dedup).
        c.node_info.listeningOn.push_back(
            dqvn::format_address_port(peer.address.to_string(),
                                      peer.port));
        // Track the best lastConnect across all entries for this id.
        if (info.lastConnect > c.lastConnect)
            c.lastConnect = info.lastConnect;
    }

    // Sort by lastConnect descending (most recently connected first).
    // Peers that have never connected (lastConnect == 0) sort to the end.
    std::vector<std::pair<int64_t, std::string>> sorted;
    sorted.reserve(consolidated.size());
    for (const auto& kv : consolidated)
        sorted.emplace_back(kv.second.lastConnect, kv.first);
    std::sort(sorted.begin(), sorted.end(),
        [](const auto& a, const auto& b) {
            if (a.first != b.first)
                return a.first > b.first;
            return a.second < b.second;
        });

    // Take only the requested number.
    const std::size_t count = std::min(
        static_cast<std::size_t>(req_count), sorted.size());
    if (count == 0) {
        Log::debug() << "connection " << origin_
                     << ": no peers to return in nodeDiscoveryResp";
        // Still send a response with an empty nodes list.
    }

    // Build the response payload.
    auto resp = std::make_unique<NodeDiscoveryRespPayload>();
    resp->nodes.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const Consolidated& c = consolidated[sorted[i].second];
        resp->nodes.push_back(c.node_info);
    }

    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    Message response(std::move(resp), node_,
                     msg.header().src, now + 30);
    const std::string wire = response.serialize();

    // Trace-log the outgoing response.
    dqvn::trace_outgoing(origin_, response);

    auto self = shared_from_this();
    boost::asio::async_write(
        socket_, boost::asio::buffer(wire),
        [this, self](const boost::system::error_code& ec, std::size_t /*n*/) {
            if (ec) {
                Log::warn() << "connection " << origin_
                            << ": write discovery response failed: "
                            << ec.message();
            }
        });

    // Update the discovery response timestamp in the connection tracking.
    node_.update_connection_discovery_resp(conn_idx_, now);

    Log::debug() << "connection " << origin_
                 << ": sent nodeDiscoveryResp with " << count << " peers";
}

// Replace non-UTF-8 bytes with '?' so that JSON serialization (nlohmann's
// dump(), which enforces valid UTF-8) does not throw when sending an error
// message that includes part of a malformed frame.
static std::string
sanitize_utf8(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        // Single-byte sequence (0x00-0x7F).  Allow 0x09 (tab), 0x0A (LF),
        // 0x0D (CR) during construction; they will be escaped by dump().
        if (c <= 0x7F) {
            out += s[i];
            ++i;
            continue;
        }
        // Multi-byte UTF-8: validate continuation bytes.
        std::size_t need;
        unsigned char min_val;
        if ((c & 0xE0) == 0xC0) {
            need = 2; min_val = 0xC2;  // 2-byte (starts at U+0080)
        } else if ((c & 0xF0) == 0xE0) {
            need = 3; min_val = 0xE0;  // 3-byte
        } else if ((c & 0xF8) == 0xF0) {
            need = 4; min_val = 0xF0;  // 4-byte
        } else {
            out += '?'; ++i;           // invalid lead byte
            continue;
        }
        if (c < min_val || i + need > s.size()) {
            out += '?'; ++i;
            continue;
        }
        bool ok = true;
        for (std::size_t j = 1; j < need; ++j) {
            if ((static_cast<unsigned char>(s[i + j]) & 0xC0) != 0x80) {
                ok = false;
                break;
            }
        }
        if (ok) {
            out.append(s, i, need);
            i += need;
        } else {
            out += '?';
            ++i;
        }
    }
    return out;
}

void
PeerConnection::send_error_v1(const std::string& in_response_to,
                               int error_num,
                               const std::string& error_msg)
{
    try {
        auto payload = std::make_unique<ErrorPayload>();
        payload->origin = node_.id();
        payload->inResponseTo = in_response_to;
        payload->errorNum = error_num;
        payload->errorMsg = sanitize_utf8(error_msg);

        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        Message msg(std::move(payload), node_, remote_id_, now + 30);
        const std::string wire = msg.serialize();

        Log::info() << "connection " << origin_
                    << ": sending error_v1 (err=" << error_num << " \""
                    << error_msg << "\") in response to " << in_response_to;

        auto self = shared_from_this();
        boost::asio::async_write(
            socket_, boost::asio::buffer(wire),
            [this, self](const boost::system::error_code& ec, std::size_t /*n*/) {
                if (ec) {
                    Log::warn() << "connection " << origin_
                                << ": write error_v1 failed: " << ec.message();
                }
            });
    } catch (const std::exception& e) {
        Log::warn() << "connection " << origin_
                    << ": failed to serialize error_v1: " << e.what();
    }
}

void
PeerConnection::send_error_and_goodbye_and_close(
    const std::string& in_response_to,
    int error_num,
    const std::string& error_msg,
    const std::string& goodbye_reason,
    bool shouldReconnect)
{
    if (state_ == ConnectionState::closing ||
        state_ == ConnectionState::closed)
        return;

    // Write the error_v1 synchronously so both messages arrive in order
    // before the connection is torn down.  Wrap in try-catch because the
    // error message may contain bytes from a malformed frame that survive
    // sanitize_utf8 or slip through other fields.
    try {
        auto payload = std::make_unique<ErrorPayload>();
        payload->origin = node_.id();
        payload->inResponseTo = in_response_to;
        payload->errorNum = error_num;
        payload->errorMsg = sanitize_utf8(error_msg);

        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        Message msg(std::move(payload), node_, remote_id_, now + 30);
        const std::string wire = msg.serialize();

        Log::info() << "connection " << origin_
                    << ": sending error_v1 (err=" << error_num << " \""
                    << error_msg << "\") in response to " << in_response_to;

        boost::system::error_code sync_ec;
        boost::asio::write(socket_, boost::asio::buffer(wire), sync_ec);
        if (sync_ec) {
            Log::warn() << "connection " << origin_
                        << ": write error_v1 failed: " << sync_ec.message();
        }
    } catch (const std::exception& e) {
        Log::warn() << "connection " << origin_
                    << ": failed to serialize error_v1: " << e.what();
    }

    send_goodbye_and_close(goodbye_reason, shouldReconnect, in_response_to);
}

void
PeerConnection::send_goodbye_and_close(const std::string& reason,
                                        bool shouldReconnect,
                                        const std::string& in_response_to)
{
    if (state_ == ConnectionState::closing ||
        state_ == ConnectionState::closed)
        return;

    set_state(ConnectionState::closing);

    Log::info() << "connection " << origin_
                << ": sending goodbye_v1 (shouldReconnect="
                << (shouldReconnect ? "true" : "false")
                << ", reason=\"" << reason << "\")"
                << (in_response_to.empty()
                        ? "" : " in response to " + in_response_to);

    try {
        auto payload = std::make_unique<GoodbyePayload>();
        payload->origin = node_.id();
        payload->inResponseTo = in_response_to;
        payload->reason = reason;
        payload->shouldReconnect = shouldReconnect;

        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        Message msg(std::move(payload), node_, remote_id_, now + 30);
        const std::string wire = msg.serialize();

        // Write the goodbye synchronously so the data reaches the wire before
        // the socket is closed.  Since we are in a handler (the read loop) and
        // about to shut down the connection, a blocking write is acceptable.
        {
            boost::system::error_code sync_ec;
            boost::asio::write(socket_, boost::asio::buffer(wire), sync_ec);
            if (sync_ec) {
                Log::debug() << "connection " << origin_
                            << ": goodbye_v1 write failed: "
                            << sync_ec.message();
            }
        }
    } catch (const std::exception& e) {
        Log::warn() << "connection " << origin_
                    << ": failed to serialize goodbye_v1: " << e.what();
    }

    close();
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
