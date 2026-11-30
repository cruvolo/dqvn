// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include "PeerConnection.h"

#include <ClientCache.h>
#include <Identity.h>
#include <Log.h>
#include <Message.h>
#include <PeerCache.h>
#include <ProtocolErrors.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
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

namespace
{
    // The inResponseTo value to put in a reply: the offending frame's msgId
    // when that is a valid message id, and empty otherwise.  The msgId comes
    // from a peer and may be malformed (a frame refused for its msgId, in
    // particular, carries exactly such a value), and ErrorPayload and
    // GoodbyePayload hold inResponseTo to the same grammar.  Echoing an
    // invalid id would make this node's own reply fail validate_outgoing()
    // -- which is a fatal error -- and would copy the peer's bytes into a
    // payload this node sends.  Empty is always allowed, so the reply still
    // goes out and the peer is told the error number; the grammar problem is
    // already in the error detail.
    std::string
    safe_in_response_to(const std::string& msg_id)
    {
        return dqvn::is_valid_msg_id(msg_id) ? msg_id : std::string();
    }
}

PeerConnection::PeerConnection(boost::asio::ip::tcp::socket socket,
                               NodeState& node,
                               dqvn::PeerCache& cache,
                               dqvn::ClientCache& client_cache,
                               uint64_t conn_id,
                               int hello_timeout,
                               int max_clock_skew,
                               int idle_ping_interval,
                               int idle_ping_timeout,
                               int pong_timeout,
                               int max_nodes,
                               int max_clients,
                               std::size_t write_queue_max_bytes,
                               std::size_t write_queue_max_frames)
    : socket_(std::make_shared<boost::asio::ip::tcp::socket>(
          std::move(socket)))
    , writes_(std::make_shared<dqvn::WriteQueue>(write_queue_max_bytes,
                                                 write_queue_max_frames))
    , max_clock_skew_(max_clock_skew)
    , node_(node)
    , peer_cache_(cache)
    , client_cache_(client_cache)
    , conn_id_(conn_id)
    , hello_timeout_(hello_timeout)
    , max_nodes_(max_nodes)
    , max_clients_(max_clients)
    , hello_timer_(socket_->get_executor())
    , keepalive_timer_(socket_->get_executor())
    , keepalive_(idle_ping_interval, idle_ping_timeout, pong_timeout)
    , closing_timer_(socket_->get_executor())
{
}

PeerConnection::~PeerConnection()
{
    // Cancel the timers so their handlers do not fire after destruction.
    hello_timer_.cancel();
    keepalive_timer_.cancel();
    closing_timer_.cancel();

    // Backstop for the per-connection state: close() normally removes it, but a connection destroyed
    // without close() (an abrupt shutdown, or an owner dropping its last reference) must not leave a
    // subscription, a runtime-state entry, or its tracked Connection slot behind.  All the calls are no-ops
    // when close() already ran.  The tracked slot matters most: it is what NodeState counts for the
    // maxNodes/maxClients gate, so a slot left non-closed would hold capacity for a connection that no
    // longer exists.
    node_.remove_all_client_subscriptions(conn_id_);
    node_.remove_client_runtime_state(conn_id_);
    if (state_ != ConnectionState::closed)
        node_.remove_connection(conn_id_);

    // If the connection is still open when destroyed, close the socket
    // (e.g. the object was owned by a local that went out of scope).  Queued
    // frames are dropped with it.
    writes_->clear();
    boost::system::error_code ec;
    socket_->close(ec);
}

void
PeerConnection::set_state(ConnectionState s)
{
    state_ = s;
    node_.update_connection_state(conn_id_, s);
}

void
PeerConnection::start()
{
    // Resolve the remote endpoint for logging before any async work.  The
    // bare address is kept separately for the client cache; origin_ is the
    // display form.
    boost::system::error_code ec;
    const boost::asio::ip::tcp::endpoint remote =
        socket_->remote_endpoint(ec);
    if (ec) {
        origin_ = "unknown";
        remote_host_ = "unknown";
    } else {
        const boost::asio::ip::address addr = remote.address();
        std::string host;
        if (addr.is_v6() && addr.to_v6().is_v4_mapped())
            host = boost::asio::ip::make_address_v4(boost::asio::ip::v4_mapped, addr.to_v6()).to_string();
        else
            host = addr.to_string();
        origin_ = dqvn::format_address_port(host, remote.port());
        remote_host_ = host;
    }

    Log::info() << "connection " << origin_ << ": accepted";
    set_state(ConnectionState::connecting);
    send_hello();
}

void
PeerConnection::send_hello()
{
    // Building and sending the hello can throw: the payload copies the node's
    // configuration strings and derives a public key, Message's constructor
    // refuses to sign without a keypair and throws when the signature's random
    // bytes cannot be drawn, and serializing it throws on a string field that
    // is not valid UTF-8 (a comment or a network parameter the node was
    // configured with, say).  This runs in the accept handler, and an exception
    // escaping a handler unwinds the io_context and stops the daemon serving,
    // so the failure is contained here: a connection whose hello cannot be
    // built, or written, is closed.
    try {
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
        const auto now = dqvn::now();
        Message msg(std::move(payload), node_, "*", now + 30);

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
        send_message(msg, [this, self](const boost::system::error_code& ec,
                                       std::size_t /*n*/) {
            if (ec) {
                Log::info() << "connection " << origin_
                            << ": write failed: " << ec.message();
                close();
                return;
            }
            // Write succeeded; start reading the peer's response.
            do_read();
        });
    } catch (const std::exception& e) {
        Log::error() << "connection " << origin_
                     << ": could not send nodeHello_v1: " << e.what();
        close();
    }
}

void
PeerConnection::do_read()
{
    // Guard against buffer-bloat: if the streambuf already holds more than
    // kMaxFrameSize without a newline, a peer is sending data that never
    // completes a frame.  Reject the oversized accumulation rather than
    // reading more into an unbounded buffer.  The streambuf's maximum makes
    // this unreachable in practice (async_read_until reports
    // boost::asio::error::not_found first), but the guard must never leave
    // the connection established with no read armed.
    if (read_buf_.size() >= kMaxFrameSize) {
        abort_framing_failure(
            "frame exceeds the maximum of " + std::to_string(kMaxFrameSize)
            + " bytes");
        return;
    }

    auto self = shared_from_this();
    boost::asio::async_read_until(
        *socket_, read_buf_, '\n',
        [this, self](const boost::system::error_code& ec, std::size_t n) {
            on_read(ec, n);
        });
}

void
PeerConnection::abort_framing_failure(const std::string& detail)
{
    Log::error() << "connection " << origin_
                 << ": bad frame: " << dqvn::sanitize_utf8(detail);

    // A framing violation is a connection-level fault (protocol.md,
    // "Framing"): the stream cannot be resynchronized, so stop reading and
    // close.  In established state the peer is addressable and gets the
    // diagnostic error_v1 the protocol asks for, followed by a goodbye_v1
    // that does not invite a reconnect: a peer that could not frame a message
    // is not worth an immediate retry.  In the handshake states
    // send_error_and_goodbye_and_close() closes without a frame because there
    // is no id to address.
    send_error_and_goodbye_and_close("",
                                     ERR_BAD_FRAME,
                                     detail,
                                     "bad frame: " + detail,
                                     false);
}

void
PeerConnection::on_read(const boost::system::error_code& ec, std::size_t n)
{
    if (ec == boost::asio::error::not_found) {
        // async_read_until reports not_found when the streambuf reached its
        // maximum without a delimiter: a peer sent a line longer than the
        // maximum frame size without an LF.  That is a framing violation,
        // not a socket error, so it takes the error_v1 plus goodbye path
        // whenever the peer is addressable.
        abort_framing_failure(
            "line exceeds the maximum frame size of "
            + std::to_string(kMaxFrameSize) + " bytes without a terminating LF");
        return;
    }

    if (ec) {
        // A genuine socket error (reset, EOF) means no write can be expected
        // to land, so close without a frame.
        Log::info() << "connection " << origin_ << ": bad frame; read error: " << ec.message();
        Log::debug() << "connection " << origin_ << ": received " << total_bytes_ << " bytes total";
        close();
        return;
    }

    total_bytes_ += n;
    Log::trace() << "connection " << origin_ << ": received " << n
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
        // Defense in depth, deliberately kept: Message::deserialize() catches
        // every nlohmann exception and reports the frame as
        // ProtocolException(ERR_BAD_FRAME), so this catch cannot fire against
        // the current library and the ProtocolException catch below handles
        // the case.  It stays so that a future nlohmann release that throws
        // where this one does not still takes the framing-violation path
        // rather than escaping as an unhandled exception or as a payload
        // diagnostic.
        abort_framing_failure(
            "json parse error at byte " + std::to_string(e.byte) + ": " + e.what());
        return;
    } catch (const nlohmann::json::exception& e) {
        // As above: unreachable with the current Message::deserialize(), kept
        // as a guard against a future library change.  A frame-level JSON
        // failure is a framing violation, never a payload error.
        abort_framing_failure(std::string("json exception: ") + e.what());
        return;
    } catch (const dqvn::ProtocolException& e) {
        if (e.error() == ERR_BAD_FRAME) {
            // The outer frame did not parse (protocol.md, "Framing").  It is a
            // connection-level fault, so it takes the same path as an
            // oversized frame: in established state an error_v1 with an empty
            // inResponseTo, a goodbye_v1 that does not invite a reconnect, and
            // a close; in the handshake states there is no id to address and
            // abort_framing_failure() closes without a frame.
            abort_framing_failure(e.what());
            return;
        }
        if (state_ == ConnectionState::hello_wait) {
            Log::warn() << "connection " << origin_ << ": bad frame from hello_wait: "
                        << dqvn::sanitize_utf8(e.what());
            close();
        } else {
            Log::warn() << "connection " << origin_ << ": bad frame from established: "
                        << dqvn::sanitize_utf8(e.what());
            // The frame itself parsed (a framing violation would have been
            // ERR_BAD_FRAME, handled above), so try to extract the msgId from
            // the raw frame to give the peer a useful response.
            std::string msg_id;
            try {
                // note: no need to use parse_rejecting_duplicate_keys() here,
                // this is just for error reporting and error_v1 correlation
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
    } catch (const std::exception& e) {
        if (state_ == ConnectionState::hello_wait) {
            Log::warn() << "connection " << origin_ << ": unexpected exception from hello_wait: " << e.what();
            close();
        } else {
            Log::warn() << "connection " << origin_ << ": unexpected exception from established: " << e.what();
            send_error_and_goodbye_and_close(
                "",
                ERR_INTERNAL,
                std::string("bad frame: unexpected exception from established: ") + e.what(),
                "bad frame: unexpected exception from established",
                true);
        }
    } catch (...) {
        if (state_ == ConnectionState::hello_wait) {
            Log::error() << "connection " << origin_ << ": unknown exception from hello_wait.";
            close();
        } else {
            Log::error() << "connection " << origin_ << ": unknown exception from established.";
            send_error_and_goodbye_and_close(
                "",
                ERR_INTERNAL,
                "bad frame: unknown exception from established",
                "bad frame: unknown exception from established",
                true);
        }
    }

    dqvn::trace_incoming(origin_, *parsed);

    const std::string& msg_type = parsed->header().msgType;

    if (state_ == ConnectionState::hello_wait) {
        // Only a hello response transitions us to established.  Accept both
        // nodeHello and clientHello so the node works with either peer type.
        if (msg_type == "nodeHello_v1" || msg_type == "clientHello_v1") {
            // Cancel the hello timer -- we got a valid hello.
            hello_timer_.cancel();

            // Capture the peer's node id from the hello's src field so
            // subsequent messages (e.g. nodeDiscoveryReq) can be dispatched
            // with the peer identity known.
            remote_id_ = parsed->header().src;

            // invalid id
            if (remote_id_.empty()) {
                Log::warn() << "connection " << origin_
                            << ": received " << msg_type
                            << " with an empty/null id; dropping connection";
                close();
                return;
            }

            // A hello presenting this node's own id means the connection
            // leads back to us (we dialed our own address).  Drop it at once:
            // do not record identity, do not establish.  The listening side
            // has already sent its greeting on accept, so there is no second
            // hello to suppress here; the connecting side refuses before it
            // sends its hello, and this is the backstop for the self path it
            // misses.  This applies to any hello, not just nodeHello_v1: a
            // clientHello must not be able to claim this node's id either.
            if (remote_id_ == node_.id()) {
                Log::warn() << "connection " << origin_
                            << ": received " << msg_type << " with this node's own id "
                            << remote_id_ << "; dropping self-connection";
                close();
                return;
            }

            // The id checks run here, in one place, before either per-type
            // branch touches any state.  A refused hello must record no peer
            // identity, leave no client runtime state, and write no cache
            // entry, so these checks cannot live inside the branches below.
            // Validity comes first: an id that is not a valid component id
            // cannot be used as the `dest` of any reply, and send_message()
            // treats an invalid dest as an internal fault that stops the
            // node.  Such a hello gets no error_v1 and no goodbye_v1; it is
            // logged and the connection is closed here, before any sender
            // can run.
            if (!peer_addressable()) {
                Log::warn() << "connection " << origin_
                            << ": " << msg_type << " id \"" << remote_id_
                            << "\" is not a valid component id; closing connection without a response";
                close();
                return;
            }

            // The payload id must agree with the header src (the id the rest
            // of the node keys on), and an id already known in the other
            // namespace is refused outright -- a client may not claim a
            // node's id, nor a node a client's.  The header src is valid and
            // addressable from here on, so the peer can be told why.
            const std::string& payload_id = msg_type == "nodeHello_v1"
                ? static_cast<const NodeHelloPayload&>(parsed->payload()).id
                : static_cast<const ClientHelloPayload&>(parsed->payload()).id;
            if (payload_id != remote_id_) {
                Log::warn() << "connection " << origin_
                            << ": " << msg_type << " payload id \"" << payload_id
                            << "\" does not match header src \"" << remote_id_
                            << "\"; refusing hello";
                send_error_and_goodbye_and_close(
                    parsed->header().msgId,
                    ERR_ID_INVALID,
                    "hello payload id \"" + payload_id
                        + "\" does not match header src \"" + remote_id_ + "\"",
                    "id mismatch: payload id and header src differ",
                    false);
                return;
            }

            const std::string id_network = node_.network();
            // A valid id that names the other kind of component is a type
            // mismatch (ERR_ID_TYPE_MISMATCH).  It is reported distinctly so a
            // peer can tell an id used in the wrong place from a malformed id
            // (refused above without a response).
            if (msg_type == "nodeHello_v1") {
                if (!dqvn::is_valid_node_id(remote_id_)) {
                    Log::warn() << "connection " << origin_
                                << ": nodeHello_v1 id \"" << remote_id_
                                << "\" names a client, not a node; refusing hello";
                    send_error_and_goodbye_and_close(
                        parsed->header().msgId,
                        ERR_ID_TYPE_MISMATCH,
                        "nodeHello_v1 id \"" + remote_id_
                            + "\" names a client, not a node",
                        "id type mismatch: node hello carries a client id",
                        false);
                    return;
                }
                if (client_cache_.client_info(id_network, remote_id_)) {
                    Log::warn() << "connection " << origin_
                                << ": nodeHello_v1 id \"" << remote_id_
                                << "\" is a known client id; refusing hello";
                    send_error_and_goodbye_and_close(
                        parsed->header().msgId,
                        ERR_ID_TYPE_MISMATCH,
                        "nodeHello_v1 id \"" + remote_id_ + "\" is a known client id",
                        "id type mismatch: node id names a client",
                        false);
                    return;
                }
            } else {
                if (!dqvn::is_valid_client_id(remote_id_)) {
                    Log::warn() << "connection " << origin_
                                << ": clientHello_v1 id \"" << remote_id_
                                << "\" names a node, not a client; refusing hello";
                    send_error_and_goodbye_and_close(
                        parsed->header().msgId,
                        ERR_ID_TYPE_MISMATCH,
                        "clientHello_v1 id \"" + remote_id_
                            + "\" names a node, not a client",
                        "id type mismatch: client hello carries a node id",
                        false);
                    return;
                }
                if (peer_cache_.identity_info(id_network, remote_id_)) {
                    Log::warn() << "connection " << origin_
                                << ": clientHello_v1 id \"" << remote_id_
                                << "\" is a known node id; refusing hello";
                    send_error_and_goodbye_and_close(
                        parsed->header().msgId,
                        ERR_ID_TYPE_MISMATCH,
                        "clientHello_v1 id \"" + remote_id_ + "\" is a known node id",
                        "id type mismatch: client id names a node",
                        false);
                    return;
                }
            }

            // Capture the peer's public key from the hello payload so
            // incoming messages can be validated (signature, timestamps,
            // etc.) in the established state.
            if (msg_type == "nodeHello_v1") {
                // The capacity gate runs here, once the hello has revealed the
                // peer type -- the accept path cannot know it yet.  An
                // over-capacity connection is rejected before any state is
                // touched, leaving room for connections of the other type.
                if (!has_capacity(ConnectionType::node, max_nodes_)) {
                    reject_over_capacity(parsed->header().msgId, ERR_TOO_MANY_NODES, "node");
                    return;
                }

                const auto& hello = static_cast<const NodeHelloPayload&>(parsed->payload());

                // Validate the payload before any of its contents is used or
                // any state is touched.  The publicKey check is the load-
                // bearing part: it must run before the PEM is parsed in the
                // signature step below, because a malformed PEM makes the
                // loader throw std::runtime_error, which is not a
                // ProtocolException.  An empty, malformed, or non-Ed25519
                // publicKey is a refused hello, not an internal error: the
                // connection is closed without an error_v1 or goodbye_v1, so a
                // hostile peer cannot make this node allocate a response, and
                // the reason is logged for the operator.  Nothing is pinned,
                // recorded, or established on this path.
                const std::string payload_error = hello.validate();
                if (!payload_error.empty()) {
                    Log::warn() << "connection " << origin_ << ": nodeHello_v1 from \""
                                << remote_id_ << "\" rejected: " << payload_error
                                << "; closing connection without a response";
                    close();
                    return;
                }

                remote_pubkey_pem_ = hello.publicKey;

                // networkParams is required and structurally checked by
                // hello.validate() above: a peer that omits it, or sends one
                // that is missing or mistyping a required field, has already
                // been refused as a bad payload (ERR_PAYLOAD_INVALID) and the
                // connection closed without a response.  What is left here is
                // the comparison against the local network: a well-formed
                // object whose values differ in a way that would change the
                // hash is ERR_NETWORK_MISMATCH.  The object is known to be a
                // non-empty JSON object at this point, so the comparison can
                // read its fields directly.
                if (!validate_peer_network_params(hello.networkParams, parsed->header().msgId)) {
                    return;
                }

                // TOFU: look this node's id up in the persisted peer cache
                // before anything else.  The key pinned on first contact is the
                // only one trusted for the id, so a known id presenting a
                // different key is refused here -- before the signature is even
                // checked -- without touching any connection state.  This is
                // what stops a hostile peer from claiming a known node's id and
                // then having close_duplicate_node_connections() tear down the
                // genuine established connection to that node.  A peer already
                // cached by address (discovered, or dialed outbound) is found
                // by id through the cache's reverse index and checked the same
                // way.
                const std::string network = node_.network();
                const std::optional<PeerInfo> cached = peer_cache_.identity_info(network, remote_id_);
                if (cached && !cached->pubkey.empty() && cached->pubkey != remote_pubkey_pem_) {
                    Log::error() << "connection " << origin_
                                 << ": TOFU violation for node " << remote_id_
                                 << " -- pubkey mismatch, rejecting";
                    send_error_and_goodbye_and_close(
                        parsed->header().msgId,
                        ERR_NODE_AUTH_FAIL,
                        "node authentication failed: public key mismatch",
                        "TOFU violation: public key mismatch",
                        false);
                    return;
                }

                // Validate the hello: its signature must match the key it
                // presents.  A hello carrying a key it cannot sign with is
                // dropped: the "peer" has not proven it holds the key it wants
                // this node to trust.  When the id is already cached the
                // signature is checked against the *cached* key, the trusted
                // copy; otherwise the peer-supplied key is all there is to
                // check against, and the TOFU check above has established that
                // no other key is pinned for the id.
                try {
                    const crypto::Ed25519KeyPair hello_key =
                        crypto::Ed25519KeyPair::load_public_key_pem(
                            cached && !cached->pubkey.empty()
                                ? cached->pubkey
                                : remote_pubkey_pem_);
                    parsed->validate_incoming(hello_key, node_.id(), max_clock_skew_);
                } catch (const ProtocolException& e) {
                    Log::warn() << "connection " << origin_
                                << ": nodeHello_v1 from " << remote_id_
                                << " failed validation: " << e.what()
                                << "; dropping connection";
                    send_error_and_goodbye_and_close(
                        parsed->header().msgId,
                        e.error_num(),
                        e.what(),
                        "hello validation failed",
                        false);
                    return;
                } catch (const std::exception& e) {
                    // Defense in depth: payload validation above has already
                    // refused an empty, malformed, or non-Ed25519 presented
                    // key, so the only way to reach this is a key that cannot
                    // be loaded for one of those reasons on the cached copy --
                    // a corrupted cache entry, say.  That is still a refused
                    // hello, not an internal fault worth a response: log it and
                    // close, exactly as for an invalid presented key.
                    Log::warn() << "connection " << origin_
                                << ": nodeHello_v1 from " << remote_id_
                                << " could not be validated: " << e.what()
                                << "; closing connection without a response";
                    close();
                    return;
                }

                // The hello has passed payload validation and its signature
                // has been verified.  Accept it into the node's message
                // history before any identity is pinned or recorded: a hello
                // is an accepted inbound message like any other, and
                // recording it is what stops a captured hello from being
                // replayed inside the clock-skew window, since the signature
                // still verifies for a replayer who does not hold the key.  A
                // repeat is refused in silence -- no error_v1, no goodbye_v1
                // -- so a hostile peer cannot make the node allocate a reply,
                // and the history is left unchanged.
                if (!remember_hello(*parsed))
                    return;

                // TOFU: pin the id, key, and descriptive fields on first
                // contact.  The id-only form is used because the peer's
                // address:port is not known here -- an inbound peer may be
                // behind NAT or reachable on an address this node cannot dial,
                // so the identity record carries no address.  A peer already
                // cached keeps its entry: the key is never replaced (the
                // mismatch check above has already passed), and only the
                // descriptive fields are refreshed, since those legitimately
                // change between connections while the key must not.  A cached
                // identity that never carried a key (learned from a discovery
                // response without a publicKey) has it pinned here.
                if (!cached) {
                    peer_cache_.add_identity(network,
                                             remote_id_,
                                             remote_pubkey_pem_,
                                             hello.userAgent,
                                             hello.comment);
                    Log::info() << "connection " << origin_
                                << ": first contact for node " << remote_id_
                                << ", trusting pubkey";
                } else {
                    if (cached->pubkey.empty())
                        peer_cache_.set_identity_pubkey(network, remote_id_, remote_pubkey_pem_);
                    peer_cache_.set_identity_userAgent(network, remote_id_, hello.userAgent);
                    peer_cache_.set_identity_comment(network, remote_id_, hello.comment);
                }

                // Record the peer's identity (type and id) so duplicate node
                // ids are detectable across inbound and outbound connections.
                // Only reached once the hello has been validated and its key
                // pinned: an unauthenticated peer must never reach
                // record_peer_identity(), whose recorded id is what duplicate
                // resolution acts on.
                record_peer_identity(ConnectionType::node, hello.userAgent, hello.comment);
            } else {
                // Same capacity gate for clients: a node that is full of
                // clients still accepts node connections, and vice versa.
                if (!has_capacity(ConnectionType::client, max_clients_)) {
                    reject_over_capacity(parsed->header().msgId, ERR_TOO_MANY_CLIENTS, "client");
                    return;
                }

                const auto& hello = static_cast<const ClientHelloPayload&>(parsed->payload());

                // A client hello is held to exactly the validation a node
                // hello gets: the payload must be well formed (including a
                // publicKey that parses as an Ed25519 PEM), and the frame's
                // signature must verify against the key the client is pinned
                // to.  Without this, any peer could claim an unused client id
                // without proving that it holds the key, and an empty or
                // garbage publicKey would be pinned on first contact, locking
                // the genuine client out with ERR_CLIENT_AUTH_FAIL until the
                // entry was removed.
                //
                // Validation runs before any state is touched.  A refused
                // hello is dropped in silence -- no error_v1, no goodbye_v1 --
                // so a hostile peer cannot make this node allocate a response;
                // the reason is logged for the operator.  Nothing is pinned,
                // recorded, or established on this path.
                const std::string payload_error = hello.validate();
                if (!payload_error.empty()) {
                    Log::warn() << "connection " << origin_ << ": clientHello_v1 from \""
                                << remote_id_ << "\" rejected: " << payload_error
                                << "; closing connection without a response";
                    close();
                    return;
                }

                remote_pubkey_pem_ = hello.publicKey;

                const std::string network = node_.network();
                const std::optional<ClientInfo> existing =
                    client_cache_.client_info(network, remote_id_);

                // TOFU: a known client must present the key pinned for it.  An
                // entry with no key is "known id, key not yet pinned" -- the
                // state an earlier release left when it accepted a hello
                // without checking it -- and is repaired by this first
                // validated hello rather than treated as a mismatch, so an
                // already poisoned cache can recover.
                if (existing && !existing->pubkey.empty()
                        && existing->pubkey != remote_pubkey_pem_) {
                    Log::error()
                        << "connection " << origin_
                        << ": TOFU violation for client " << remote_id_
                        << " -- pubkey mismatch, rejecting";
                    send_error_and_goodbye_and_close(
                        parsed->header().msgId,
                        ERR_CLIENT_AUTH_FAIL,
                        "client authentication failed: "
                        "public key mismatch",
                        "TOFU violation: public key mismatch",
                        false);
                    return;
                }

                // Validate the hello: its signature must match the key it
                // presents, which for a known id is the cached key the TOFU
                // check above has just required it to match.  A hello carrying
                // a key it cannot sign with is dropped: the "client" has not
                // proven that it holds the key it wants this node to trust.
                try {
                    const crypto::Ed25519KeyPair hello_key =
                        crypto::Ed25519KeyPair::load_public_key_pem(
                            existing && !existing->pubkey.empty()
                                ? existing->pubkey
                                : remote_pubkey_pem_);
                    parsed->validate_incoming(hello_key, node_.id(), max_clock_skew_);
                } catch (const ProtocolException& e) {
                    Log::warn() << "connection " << origin_
                                << ": clientHello_v1 from " << remote_id_
                                << " failed validation: " << e.what()
                                << "; closing connection without a response";
                    close();
                    return;
                } catch (const std::exception& e) {
                    // Defense in depth: payload validation above has already
                    // refused an empty, malformed, or non-Ed25519 presented
                    // key, so the only way to reach this is a cached key that
                    // cannot be loaded (a corrupted cache entry, say).  That
                    // is still a refused hello, not an internal fault worth a
                    // response: log it and close, exactly as for an invalid
                    // presented key.
                    Log::warn() << "connection " << origin_
                                << ": clientHello_v1 from " << remote_id_
                                << " could not be validated: " << e.what()
                                << "; closing connection without a response";
                    close();
                    return;
                }

                // The client hello has passed payload validation and its
                // signature has been verified.  Accept it into the node's
                // message history before any identity is recorded or any
                // runtime state exists: a hello is an accepted inbound message
                // like any other, and recording it stops a captured hello
                // from being replayed inside the clock-skew window.  A repeat
                // is refused in silence -- no error_v1, no goodbye_v1 -- so a
                // hostile peer cannot make the node allocate a reply, and the
                // history is left unchanged.
                if (!remember_hello(*parsed))
                    return;

                // Only a validated hello is recorded, pinned, and given
                // runtime state: an unauthenticated peer must never reach
                // record_peer_identity(), and the client cache must not gain an
                // entry for a peer that never proved its key.
                record_peer_identity(ConnectionType::client, hello.userAgent, hello.comment);

                // Create runtime state for this client immediately so it
                // exists before any subscribeReq can arrive.  Keyed by this
                // connection, so a second connection presenting the same
                // client id keeps its own state.
                node_.add_client_runtime_state(conn_id_, remote_id_);

                if (existing) {
                    // A known client whose entry has no key yet gets the
                    // validated key pinned now; the TOFU check above refused
                    // any differing key, so this never replaces one.  Its
                    // last-seen fields are refreshed either way.
                    if (existing->pubkey.empty()) {
                        if (client_cache_.set_pubkey(network, remote_id_, remote_pubkey_pem_)) {
                            Log::info() << "connection " << origin_
                                        << ": pinned pubkey for known client "
                                        << remote_id_;
                        }
                    }
                    client_cache_.update_last_seen(network, remote_id_, remote_host_, dqvn::now());
                } else {
                    // First use: trust this validated pubkey and persist it.
                    ClientInfo ci{remote_id_, remote_pubkey_pem_, remote_host_, dqvn::now()};
                    client_cache_.add(network, ci);
                    Log::info()
                        << "connection " << origin_
                        << ": first contact for client " << remote_id_
                        << ", trusting pubkey";
                }
            }

            Log::info() << "connection " << origin_
                        << ": hello_wait -> established (" << msg_type
                        << ", id=" << remote_id_ << ")";
            set_state(ConnectionState::established);

            // Duplicate node id resolution.  This connection just won the
            // race, so any other established node connection (inbound or
            // outbound) with the same remote id is now the older one and is
            // torn down through its registered closer -- the socket actually
            // closes, rather than a state flag being set with no effect.
            if (msg_type == "nodeHello_v1") {
                const std::size_t closed = node_.close_duplicate_node_connections(remote_id_, conn_id_);
                if (closed > 0) {
                    Log::info() << "connection " << origin_
                                << ": closed " << closed
                                << " duplicate node connection(s) for id "
                                << remote_id_;
                }
            }

            // Start the keepalive timer for the established connection.
            // The timer fires periodically (every ~10s) and checks whether
            // a ping should be sent or a pong has timed out.
            start_keepalive_timer();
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
        // A message must come from the peer on this connection, with one
        // exception: a node-to-node link carries broadcast and source-routed
        // messages relayed from a third party, whose src names that
        // originator rather than the relaying node.  Being relayable is a
        // property of the message's semantics -- only a one-hop message is
        // addressed to this peer alone -- so a node-to-node link holds only
        // those to the peer's identity.  A connection with a client at either
        // end is never a relay path and stays strict for every message.
        const bool node_to_node = peer_type() == ConnectionType::node;
        const bool one_hop = parsed->payload().semantics() == MessageSemantics::one_hop;
        const bool from_peer = parsed->header().src == remote_id_;
        if (!from_peer && (!node_to_node || one_hop)) {
            Log::warn() << "connection " << origin_
                        << ": message src \"" << parsed->header().src
                        << "\" is not the peer on this connection (\"" << remote_id_ << "\")";
            send_error_v1(parsed->header().msgId,
                          ERR_SRC_MISMATCH,
                          "message src \"" + parsed->header().src
                              + "\" is not the identity of the peer on this connection");
            return;
        }

        // A relayed message must not claim this node as its originator.  On a
        // relayable type the src above is allowed to name a third party, but
        // it may not name us: we did not originate the frame, and accepting it
        // would let a peer attribute forged data to this node.  It could also
        // end up relayed onward, where send_message() classifies a frame whose
        // src is the local id as locally originated, applies the
        // locally-originated seenBy and clock rules, and can exit the process.
        // ERR_SRC_MISMATCH is the right code: the src is a valid id, it is
        // just not a legitimate one for this path.  The link stays -- a peer
        // may be honestly relaying a forged frame -- and the unverified path
        // is never reached, because the check runs before validation.  The key
        // resolver below also knows the local id, as a second layer.
        if (!from_peer && parsed->header().src == node_.id()) {
            Log::warn() << "connection " << origin_
                        << ": refusing relayed " << msg_type << " " << parsed->header().msgId
                        << " that claims this node's own id as its src";
            send_error_v1(parsed->header().msgId,
                          ERR_SRC_MISMATCH,
                          "relayed message src \"" + parsed->header().src
                              + "\" is this node's own identity");
            return;
        }

        // A message's seenBy must end with the peer that handed it to us; a
        // message whose last hop is someone else -- or whose seenBy was
        // stripped -- cannot be attributed to the connection it arrived on and
        // is refused.  remote_id_ is that peer, established by its hello.  A
        // hello is not relayed, so only the established dispatch checks this.
        try {
            if (from_peer) {
                const crypto::Ed25519KeyPair peer_key =
                    crypto::Ed25519KeyPair::load_public_key_pem(remote_pubkey_pem_);
                parsed->validate_incoming(peer_key, node_.id(), max_clock_skew_, remote_id_);
            } else {
                // Relayed through a node-to-node link: the signature is the
                // originator's, so verify it with the originator's own key.
                const std::optional<std::string> originator_key = originator_pubkey(parsed->header().src);
                if (originator_key) {
                    const crypto::Ed25519KeyPair key =
                        crypto::Ed25519KeyPair::load_public_key_pem(*originator_key);
                    parsed->validate_incoming(key, node_.id(), max_clock_skew_, remote_id_);
                } else {
                    // No key for this originator, so the signature cannot be
                    // checked at all.  Accept the message on the strength of
                    // the relaying hop, which is assumed to have verified it
                    // before forwarding: check everything else about it.
                    Log::info() << "connection " << origin_
                                << ": no public key for originator \"" << parsed->header().src
                                << "\"; accepting the message relayed by " << remote_id_
                                << " unverified";
                    parsed->validate_without_signature(node_.id(), max_clock_skew_, remote_id_);
                }
            }
        } catch (const ProtocolException& e) {
            Log::warn() << "connection " << origin_ << ": message validation failed: " << e.what();
            send_error_v1(parsed->header().msgId, e.error_num(), e.what());
            return;
        } catch (const std::exception& e) {
            Log::warn() << "connection " << origin_ << ": message validation error: " << e.what();
            send_error_v1(parsed->header().msgId, ERR_INTERNAL, e.what());
            return;
        }

        // Refuse a duplicate or replay: a msgId or nonce this node has already
        // accepted must not be processed or relayed a second time.  The
        // history belongs to the node (NodeState), so a repeat that arrives on
        // another connection is refused as well.  An error_v1 is a reply and
        // must never be answered with an error_v1 (each reply is a fresh
        // message and the two nodes would spin), so a repeated one is dropped
        // quietly instead of answered.
        try {
            parsed->remember_as_seen(node_.message_history());
        } catch (const ProtocolException& e) {
            if (msg_type == "error_v1") {
                Log::warn() << "connection " << origin_
                            << ": ignoring duplicate error_v1: " << e.what();
                return;
            }
            Log::warn() << "connection " << origin_ << ": duplicate message refused: "
                        << e.what();
            send_error_v1(parsed->header().msgId, e.error_num(), e.what());
            return;
        }

        // A message whose seenBy already names this node is one that has
        // travelled a loop and come back.  It is dropped rather than processed
        // or relayed again: a loop must not be allowed to circle the network.
        // The duplicate-message check above catches a repeat msgId or nonce,
        // but this check stands on its own and still works when message
        // history is disabled.
        if (parsed->has_seen(node_.id())) {
            Log::warn() << "connection " << origin_
                        << ": dropping " << msg_type
                        << " " << parsed->header().msgId
                        << " from " << parsed->header().src
                        << ": routing loop (seenBy already names this node)";
            return;
        }

        // Dispatch messages received in the established state.
        // Every valid received message resets the keepalive idle timer.
        const int64_t now = dqvn::now();
        keepalive_.notify_received(now);

        // Update the last-message timestamp for client connections.
        const Connection* slot = node_.connection_by_id(conn_id_);
        if (slot && slot->type == ConnectionType::client
            && !remote_id_.empty()) {
            client_cache_.update_last_message(node_.network(), remote_id_, now);
        }

        if (msg_type == "ping_v1") {
            // Respond with pong_v1 carrying the same id.  Building and sending
            // the reply can throw (see send_hello()), and this is the read
            // handler: the failure is contained here, and the peer's ping
            // simply goes unanswered, which its own keepalive reports.
            const auto& ping = static_cast<const PingPayload&>(parsed->payload());
            keepalive_.on_ping_received(now, ping.id);

            try {
                auto pong = std::make_unique<PongPayload>();
                pong->id = ping.id;
                Message resp(std::move(pong), node_, remote_id_, now + 30);
                send_message(resp);
            } catch (const std::exception& e) {
                Log::error() << "connection " << origin_
                             << ": could not answer ping_v1: " << e.what();
            }
        } else if (msg_type == "pong_v1") {
            const auto& pong = static_cast<const PongPayload&>(parsed->payload());
            if (!keepalive_.on_pong_received(pong.id)) {
                Log::warn() << "connection " << origin_ << ": unexpected pong id " << pong.id << ", closing";
                close();
                return;
            }
        } else if (msg_type == "nodeDiscoveryReq_v1") {
            HandlerFailure failure;
            if (run_message_handler(
                    "connection " + origin_ + ": error handling " + msg_type,
                    this,
                    &PeerConnection::handle_discovery_req,
                    *parsed,
                    failure)) {
                send_error_v1(parsed->header().msgId,
                              failure.error_num,
                              "error handling " + msg_type + ": " + failure.message);
            }
        } else if (msg_type == "subscribeReq_v1") {
            // subscribeReq_v1 is one-hop: it is addressed to this node and is
            // handled here, never relayed to other peers.
            HandlerFailure failure;
            if (run_message_handler(
                    "connection " + origin_ + ": error handling " + msg_type,
                    this,
                    &PeerConnection::handle_subscribe_req,
                    *parsed,
                    failure)) {
                send_error_v1(parsed->header().msgId,
                              failure.error_num,
                              "error handling " + msg_type + ": " + failure.message);
            }
        } else if (msg_type == "qso_v1" || msg_type == "qsl_v1") {
            // QSO submissions and QSL notices are flooded across the node
            // mesh: a node that receives one relays it onward to its other
            // node connections so the whole network sees it.  The message
            // may arrive over either kind of inbound connection -- a client
            // submitting its own QSO, or a node flooding one it received --
            // and both are relayed the same way.
            //
            // Local handling is not implemented yet: match-hash storage for
            // qso_v1, and signature accumulation plus delivery to subscribed
            // clients for qsl_v1, arrive with those milestones.
            Log::info() << "connection " << origin_
                        << ": relaying " << msg_type
                        << " from " << parsed->header().src;
            if (relay_callback_) {
                // The relay is the node's own code, fanning the message out to
                // its other connections, and it runs inside this read handler:
                // whatever it throws must not reach the event loop.  The
                // message is not relayed, which is all a failure here can mean.
                try {
                    relay_callback_(*parsed);
                } catch (const std::exception& e) {
                    Log::error() << "connection " << origin_ << ": relaying "
                                 << msg_type << " " << parsed->header().msgId
                                 << " failed: " << e.what();
                }
            }
        } else if (msg_type == "goodbye_v1") {
            const auto& gb = static_cast<const GoodbyePayload&>(parsed->payload());
            Log::info() << "connection " << origin_
                        << ": received goodbye_v1 from " << remote_id_
                        << " (origin=" << gb.origin
                        << ", reason=\"" << gb.reason
                        << "\", shouldReconnect=" << (gb.shouldReconnect ? "true" : "false")
                        << ")";
            close();
        } else if (msg_type == "error_v1") {
            const auto& e = static_cast<const ErrorPayload&>(parsed->payload());
            Log::warn() << "connection " << origin_
                        << ": received error_v1 from " << e.origin
                        << " (via " << remote_id_ << ")"
                        << " (inResponseTo=\"" << e.inResponseTo << "\""
                        << ", errorNum=" << e.errorNum
                        << ", errorMsg=\"" << e.errorMsg << "\")";
            // TODO: source route
        } else {
            Log::warn() << "connection " << origin_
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
    const auto& req_payload = static_cast<const NodeDiscoveryReqPayload&>(msg.payload());
    const int req_count = req_payload.reqCount;
    if (req_count <= 0)
        return;

    Log::debug() << "connection " << origin_ << ": handling nodeDiscoveryReq (count=" << req_count << ")";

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
            const std::string anon_key = dqvn::format_address_port(peer.address.to_string(), peer.port);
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
        // Still send a response with an empty nodes list: an empty list is the
        // valid answer for a node with no peers to offer (protocol.md "Node
        // discovery response"), and suppressing it would leave the requester
        // waiting for a reply it was promised.
    }

    // Build the response payload.
    auto resp = std::make_unique<NodeDiscoveryRespPayload>();
    resp->nodes.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const Consolidated& c = consolidated[sorted[i].second];
        resp->nodes.push_back(c.node_info);
    }

    // A cached entry may be partial: it can carry an id without a key (learned
    // from an address the node has not handshaken with) or a key without an id
    // (an anonymous peer).  The response must never carry half an identity, so
    // normalize every entry here: an identity needs both parts.  Without an
    // id, the key and the descriptive fields go; with an id but no key, the id
    // goes and only the listening address remains.  A full identity is left
    // unchanged.
    for (NodeInfo& node_info : resp->nodes) {
        if (node_info.id.empty()) {
            node_info.publicKey.clear();
            node_info.userAgent.clear();
            node_info.comment.clear();
        } else if (node_info.publicKey.empty()) {
            node_info.id.clear();
            node_info.userAgent.clear();
            node_info.comment.clear();
        }
    }

    const auto now = dqvn::now();

    Message response(std::move(resp), node_,
                     msg.header().src, now + 30);

    send_message(response);

    // Update the discovery response timestamp in the connection tracking.
    node_.update_connection_discovery_resp(conn_id_, now);

    Log::debug() << "connection " << origin_ << ": sent nodeDiscoveryResp with " << count << " peers";
}

void
PeerConnection::set_relay_callback(RelayCallback cb)
{
    relay_callback_ = cb;
}

ConnectionType
PeerConnection::peer_type() const
{
    const Connection* slot = node_.connection_by_id(conn_id_);
    if (!slot)
        return ConnectionType::unknown;
    return slot->type;
}

std::optional<std::string>
PeerConnection::originator_pubkey(const std::string& id) const
{
    // Defense in depth: this node's own id is always known, and its key is
    // this node's key.  The established dispatcher refuses a relayed frame
    // whose src is the local id before it reaches this resolver, but should
    // that check be lost or reordered, returning the local key still keeps
    // such a frame on the verified path: its signature is checked against our
    // own key and fails.  The unverified path must never be taken for
    // ourselves -- it would accept a frame that claims our identity, because
    // the caches hold no entry for the local id.
    if (id == node_.id()) {
        if (const std::shared_ptr<crypto::KeyPair>& local_key = node_.keypair())
            return local_key->public_key_pem();
    }

    // Dispatch on the id's namespace, not on cache order: a client id is
    // looked up in the client cache and nowhere else, a node id in the peer
    // cache and nowhere else.  An entry filed under an id of the wrong kind
    // is therefore unreachable, and lookup order stops being load-bearing.
    const std::optional<ConnectionType> type = dqvn::identity_type(id);
    if (!type)
        return std::nullopt;

    const std::string network = node_.network();

    if (*type == ConnectionType::client) {
        if (const std::optional<dqvn::ClientInfo> client = client_cache_.client_info(network, id)) {
            if (!client->pubkey.empty())
                return client->pubkey;
        }
        return std::nullopt;
    }

    if (const std::optional<PeerInfo> peer = peer_cache_.identity_info(network, id)) {
        if (!peer->pubkey.empty())
            return peer->pubkey;
    }
    return std::nullopt;
}

void
PeerConnection::graceful_close(const std::string& reason)
{
    // shouldReconnect=false: the node is healthy, the peer must not redial
    // immediately (it would only be treated as a duplicate again).
    send_goodbye_and_close(reason, false);
}

void
PeerConnection::record_peer_identity(ConnectionType type,
                                     const std::string& user_agent,
                                     const std::string& comment)
{
    Connection* slot = node_.connection_by_id(conn_id_);
    if (!slot)
        return;

    slot->type = type;
    PeerInfo info;
    info.id = remote_id_;
    info.pubkey = remote_pubkey_pem_;
    info.userAgent = user_agent;
    info.comment = comment;
    slot->peer_info = std::move(info);
}

bool
PeerConnection::has_capacity(ConnectionType type, int max_count) const
{
    // A non-positive limit means unlimited.
    if (max_count <= 0)
        return true;
    return node_.count_established(type) < static_cast<std::size_t>(max_count);
}

void
PeerConnection::reject_over_capacity(const std::string& msg_id,
                                     int error_num,
                                     const std::string& kind)
{
    Log::warn() << "connection " << origin_ << ": rejecting " << kind
                << " connection: at maximum capacity ("
                << node_.count_established(kind == "node"
                                               ? ConnectionType::node
                                               : ConnectionType::client)
                << " established, max="
                << (kind == "node" ? max_nodes_ : max_clients_) << ")";

    // Both message types are sent with shouldReconnect=false: the node is
    // healthy, just full for this connection type, and an immediate redial
    // would only be rejected again.
    send_error_and_goodbye_and_close(
        msg_id,
        error_num,
        kind + " connection limit reached",
        "over capacity: too many " + kind + " connections",
        false);
}

void
PeerConnection::handle_subscribe_req(const Message& msg)
{
    // A subscription belongs to a client, and a client is the only peer that
    // sends subscribeReq_v1.  A node-to-node link never carries one: nodes do
    // not subscribe, and a node that relayed a client's request would be
    // asking this node to deliver that client's notices to the relaying node.
    // Refuse it rather than record a subscription that no client connection
    // owns -- such an entry would never be cleaned up, since teardown only
    // removes the state of a client connection.
    //
    // TODO: other message types are likewise only valid from one kind of
    // peer.  Apply the same ERR_UNEXPECTED_MSG_TYPE refusal to them once each
    // is reviewed.
    if (peer_type() == ConnectionType::node) {
        Log::warn() << "connection " << origin_
                    << ": subscribeReq_v1 from node " << remote_id_
                    << " is not valid on a node-to-node connection; refusing";
        send_error_v1(msg.header().msgId,
                      ERR_UNEXPECTED_MSG_TYPE,
                      "subscribeReq_v1 is not valid on a node-to-node connection");
        return;
    }

    // The subscription belongs to the message's originator.  A subscribeReq
    // is one-hop: the client addresses it to the node it is connected to, so
    // src is the client on this connection.
    const std::string& subscriber = msg.header().src;

    Log::debug() << "connection " << origin_
                 << ": handling subscribeReq_v1 from " << subscriber;

    const auto& sub_req =
        static_cast<const SubscribeReqPayload&>(msg.payload());
    const int64_t now = dqvn::now();

    // Replace this connection's subscription set in the node's index: clear the old globs first, then add each new
    // pattern.  The index is keyed by conn_id, so a second connection presenting the same client id is unaffected.
    node_.remove_all_client_subscriptions(conn_id_);
    for (const std::string& glob : sub_req.callsigns)
        node_.add_client_subscription(conn_id_, glob);

    // Refresh the runtime state of the connected client (created at
    // clientHello).  This cannot normally fail: a message is only handled
    // when its src is the identity this connection established at hello, so a
    // one-hop request always comes from the client whose runtime state
    // exists.  The branch is kept as a defense in depth, and the subscription
    // is recorded in the index above either way.
    if (!node_.set_client_subscriptions(conn_id_, sub_req.callsigns)) {
        Log::warn() << "connection " << origin_
                    << ": subscribeReq_v1 src \"" << subscriber
                    << "\" is not the connected client \""
                    << remote_id_ << "\"";
    }

    // Confirm to the client over this connection.
    auto resp = std::make_unique<SubscribeRespPayload>();
    resp->callsigns = sub_req.callsigns;
    Message response(std::move(resp), node_, subscriber, now + 30);
    send_message(response);

    Log::info() << "connection " << origin_
                << ": client " << subscriber
                << " subscribed to " << sub_req.callsigns.size()
                << " patterns";
}

bool
PeerConnection::validate_peer_network_params(const nlohmann::json& peer_params,
                                              const std::string& msg_id)
{
    const nlohmann::json& local = node_.network_params();

    // Helper: extract a string field or return "".
    auto str_field = [](const nlohmann::json& j, const char* key) -> std::string {
        const auto it = j.find(key);
        if (it == j.end() || !it->is_string())
            return std::string();
        return it->get<std::string>();
    };

    // Helper: extract an int field or return 0.
    auto int_field = [](const nlohmann::json& j, const char* key) -> int {
        const auto it = j.find(key);
        if (it == j.end() || !it->is_number_integer())
            return 0;
        return it->get<int>();
    };

    // 1. Network name must match.
    const std::string local_name = str_field(local, "name");
    const std::string peer_name = str_field(peer_params, "name");
    if (local_name != peer_name) {
        Log::warn() << "connection " << origin_
                    << ": network name mismatch (local=\"" << local_name
                    << "\", peer=\"" << peer_name << "\")";
        send_error_and_goodbye_and_close(
            msg_id, ERR_NETWORK_MISMATCH,
            "network name mismatch: local=\"" + local_name
            + "\", peer=\"" + peer_name + "\"",
            "network mismatch: incompatible network parameters",
            false);
        return false;
    }

    // 2. bucketSize_min must match.
    const int local_bucket = int_field(local, "bucketSize_min");
    const int peer_bucket = int_field(peer_params, "bucketSize_min");
    if (local_bucket != peer_bucket) {
        Log::warn() << "connection " << origin_
                    << ": bucketSize_min mismatch (local=" << local_bucket
                    << ", peer=" << peer_bucket << ")";
        send_error_and_goodbye_and_close(
            msg_id, ERR_NETWORK_MISMATCH,
            "bucketSize_min mismatch: local=" + std::to_string(local_bucket)
            + ", peer=" + std::to_string(peer_bucket),
            "network mismatch: incompatible network parameters",
            false);
        return false;
    }

    // 3. numBuckets must match.
    const int local_num = int_field(local, "numBuckets");
    const int peer_num = int_field(peer_params, "numBuckets");
    if (local_num != peer_num) {
        Log::warn() << "connection " << origin_
                    << ": numBuckets mismatch (local=" << local_num
                    << ", peer=" << peer_num << ")";
        send_error_and_goodbye_and_close(
            msg_id, ERR_NETWORK_MISMATCH,
            "numBuckets mismatch: local=" + std::to_string(local_num)
            + ", peer=" + std::to_string(peer_num),
            "network mismatch: incompatible network parameters",
            false);
        return false;
    }

    // 4. hashProfiles comparison.
    auto profiles_array = [](const nlohmann::json& j) -> nlohmann::json {
        const auto it = j.find("hashProfiles");
        if (it == j.end() || !it->is_array())
            return nlohmann::json::array();
        return *it;
    };

    const nlohmann::json local_profiles = profiles_array(local);
    const nlohmann::json peer_profiles = profiles_array(peer_params);

    // Determine our last configured year.
    int local_last_year = 0;
    for (const nlohmann::json& p : local_profiles) {
        const int ly = int_field(p, "last_year");
        if (ly > local_last_year)
            local_last_year = ly;
    }

    // Determine the peer's last configured year.
    int peer_last_year = 0;
    for (const nlohmann::json& p : peer_profiles) {
        const int ly = int_field(p, "last_year");
        if (ly > peer_last_year)
            peer_last_year = ly;
    }

    // If peer has additional years beyond our last, log at info.
    if (peer_last_year > local_last_year) {
        Log::info() << "connection " << origin_
                    << ": peer has additional hashProfiles (peer last_year="
                    << peer_last_year << ", local last_year="
                    << local_last_year << "); continuing";
    }

    // For each of our profiles, find the overlapping peer profile and check
    // algorithm + params match.
    for (const nlohmann::json& lp : local_profiles) {
        const int l_first = int_field(lp, "first_year");
        const int l_last  = int_field(lp, "last_year");

        // Find the peer profile whose year range overlaps this local profile.
        for (const nlohmann::json& pp : peer_profiles) {
            const int p_first = int_field(pp, "first_year");
            const int p_last  = int_field(pp, "last_year");

            // Check if the year ranges overlap.
            if (l_first > p_last || p_first > l_last)
                continue;   // no overlap

            // Overlapping years: algorithm must match.
            const std::string local_algo = str_field(lp, "algorithm");
            const std::string peer_algo  = str_field(pp, "algorithm");
            if (local_algo != peer_algo) {
                Log::warn() << "connection " << origin_
                            << ": hashProfile algorithm mismatch for years "
                            << std::max(l_first, p_first) << "-"
                            << std::min(l_last, p_last)
                            << " (local=\"" << local_algo
                            << "\", peer=\"" << peer_algo << "\")";
                send_error_and_goodbye_and_close(
                    msg_id, ERR_NETWORK_MISMATCH,
                    "hashProfile algorithm mismatch for overlapping years "
                    + std::to_string(std::max(l_first, p_first))
                    + "-" + std::to_string(std::min(l_last, p_last))
                    + ": local=\"" + local_algo
                    + "\", peer=\"" + peer_algo + "\"",
                    "network mismatch: incompatible hash parameters",
                    false);
                return false;
            }

            // Compare params sub-object.
            const nlohmann::json local_params =
                lp.value("params", nlohmann::json::object());
            const nlohmann::json peer_params_obj =
                pp.value("params", nlohmann::json::object());

            // Flatten params into the profile so we can compare individual
            // fields.  Check the fields that determine hash compatibility:
            // version, iterations, memory_mib, parallelism, salt.
            // The peer may use "mem_mib" as an alias for "memory_mib".
            auto param_str = [](const nlohmann::json& p,
                                const char* key) -> std::string {
                const auto it = p.find(key);
                if (it == p.end() || !it->is_string())
                    return std::string();
                return it->get<std::string>();
            };
            auto param_int = [](const nlohmann::json& p,
                                const char* key) -> int {
                const auto it = p.find(key);
                if (it == p.end() || !it->is_number_integer())
                    return 0;
                return it->get<int>();
            };

            const std::string l_ver  = param_str(local_params, "version");
            const std::string p_ver  = param_str(peer_params_obj, "version");
            const int l_iter = param_int(local_params, "iterations");
            const int p_iter = param_int(peer_params_obj, "iterations");

            // memory_mib: accept "mem_mib" as alias on the peer side.
            int l_mib = param_int(local_params, "memory_mib");
            int p_mib = param_int(peer_params_obj, "memory_mib");
            if (p_mib == 0)
                p_mib = param_int(peer_params_obj, "mem_mib");

            const int l_par = param_int(local_params, "parallelism");
            const int p_par = param_int(peer_params_obj, "parallelism");
            const std::string l_salt = param_str(local_params, "salt");
            const std::string p_salt = param_str(peer_params_obj, "salt");

            if (l_ver != p_ver || l_iter != p_iter || l_mib != p_mib
                || l_par != p_par || l_salt != p_salt) {
                Log::warn() << "connection " << origin_
                            << ": hashProfile params mismatch for years "
                            << std::max(l_first, p_first) << "-"
                            << std::min(l_last, p_last);
                send_error_and_goodbye_and_close(
                    msg_id, ERR_NETWORK_MISMATCH,
                    "hashProfile params mismatch for overlapping years "
                    + std::to_string(std::max(l_first, p_first))
                    + "-" + std::to_string(std::min(l_last, p_last)),
                    "network mismatch: incompatible hash parameters",
                    false);
                return false;
            }
        }
    }

    return true;
}

bool
PeerConnection::peer_addressable() const
{
    // A reply is addressed to the peer, so it can only be sent once the hello
    // has established a syntactically valid component id.  An empty id means
    // no hello has been read; an invalid one means the hello named something
    // that is not a component at all.  Neither can be a message destination:
    // Message::validate_outgoing() refuses it, and send_message() treats that
    // refusal as an internal fault that stops the node.
    return !remote_id_.empty() && dqvn::is_valid_id(remote_id_);
}

bool
PeerConnection::remember_hello(const Message& hello)
{
    // An accepted hello is an accepted inbound message, so its msgId and nonce
    // belong in the node's message history.  Without this a captured hello can
    // be replayed within the clock-skew window: the frame was signed by the
    // genuine peer, so it passes both the signature check and the TOFU check
    // without the replayer holding any private key, and the duplicate node
    // resolution would then tear down the genuine peer's connection.  The
    // history is the node's, not this connection's, so the second copy is
    // recognized even when it arrives on a different connection.
    //
    // A refused hello gets no error_v1 and no goodbye_v1: the connection is
    // closed at once.  The peer already holds a frame this node accepted (or
    // copied one), so it neither needs nor deserves a diagnostic round trip,
    // and a reply would let a hostile peer consume node resources and amplify
    // its traffic.  The reason is logged for the operator instead.  A refused
    // hello leaves the history unchanged, because MessageHistory::record
    // checks both values before recording either.
    try {
        hello.remember_as_seen(node_.message_history());
    } catch (const ProtocolException& e) {
        Log::warn() << "connection " << origin_ << ": "
                    << hello.header().msgType << " from \"" << remote_id_
                    << "\" rejected: " << e.what()
                    << "; closing connection without a response";
        close();
        return false;
    }
    return true;
}

void
PeerConnection::send_error_v1(const std::string& in_response_to,
                               int error_num,
                               const std::string& error_msg)
{
    // A frame is addressed to the peer, so reply only once its hello has
    // established that identity.  Before then `dest` would be empty and there
    // is no id for inResponseTo either: log the detail and suppress the frame
    // rather than write one with a bogus destination.
    if (!peer_addressable()) {
        Log::warn() << "connection " << origin_
                    << ": suppressing error_v1 (err=" << error_num << " \""
                    << dqvn::sanitize_utf8(error_msg)
                    << "\"): peer id not known or not a valid component id";
        return;
    }

    // Echo the peer's msgId only when it is a valid message id; see
    // safe_in_response_to().
    const std::string correlated_id = safe_in_response_to(in_response_to);
    if (correlated_id != in_response_to) {
        Log::warn() << "connection " << origin_
                    << ": dropping malformed inResponseTo msgId for error_v1 (err="
                    << error_num << ")";
    }

    try {
        auto payload = std::make_unique<ErrorPayload>();
        payload->origin = node_.id();
        payload->inResponseTo = correlated_id;
        payload->errorNum = error_num;
        payload->errorMsg = dqvn::sanitize_utf8(error_msg);

        const auto now = dqvn::now();
        Message msg(std::move(payload), node_, remote_id_, now + 30);

        Log::info() << "connection " << origin_
                    << ": sending error_v1 (err=" << error_num << " \""
                    << dqvn::sanitize_utf8(error_msg)
                    << "\") in response to " << correlated_id;

        send_message(msg);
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

    // Both frames are addressed to the peer, so neither can be built before
    // the hello has established a valid component id for it.  Close without a
    // response instead of constructing a Message with an unusable dest.
    if (!peer_addressable()) {
        Log::warn() << "connection " << origin_
                    << ": suppressing error_v1 (err=" << error_num << " \""
                    << dqvn::sanitize_utf8(error_msg)
                    << "\") and goodbye_v1 (reason=\""
                    << dqvn::sanitize_utf8(goodbye_reason)
                    << "\"): peer id not known or not a valid component id";
        close();
        return;
    }

    // Queue the error_v1: the write queue keeps it ahead of the goodbye
    // queued below, so both reach the wire in order before the connection is
    // torn down.  Wrap in try-catch because the error message may contain
    // bytes from a malformed frame that survive sanitize_utf8 or slip through
    // other fields.
    //
    // The msgId is only echoed when it is a valid message id; see
    // safe_in_response_to().  The goodbye below is given the same value.
    const std::string correlated_id = safe_in_response_to(in_response_to);
    if (correlated_id != in_response_to) {
        Log::warn() << "connection " << origin_
                    << ": dropping malformed inResponseTo msgId for the reply (err="
                    << error_num << ")";
    }
    try {
        auto payload = std::make_unique<ErrorPayload>();
        payload->origin = node_.id();
        payload->inResponseTo = correlated_id;
        payload->errorNum = error_num;
        payload->errorMsg = dqvn::sanitize_utf8(error_msg);

        const auto now = dqvn::now();
        Message msg(std::move(payload), node_, remote_id_, now + 30);

        Log::info() << "connection " << origin_
                    << ": sending error_v1 (err=" << error_num << " \""
                    << dqvn::sanitize_utf8(error_msg)
                    << "\") in response to " << correlated_id;

        send_message(msg);
    } catch (const std::exception& e) {
        Log::warn() << "connection " << origin_
                    << ": failed to serialize error_v1: " << e.what();
    }

    send_goodbye_and_close(goodbye_reason, shouldReconnect, correlated_id);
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

    // Leaving `established` stops the keepalive timer (see on_keepalive_timer)
    // and the hello timer only watches hello_wait, so `closing` has no liveness
    // timer of its own: the goodbye's write callback would be the only route to
    // close().  Give the teardown a deadline before the goodbye is queued, so
    // the grace period covers the whole of it.  See arm_closing_timer().
    arm_closing_timer();

    // A goodbye is addressed to the peer, so it can only be sent once the
    // hello has established that identity.  Before then `dest` would be empty
    // and there is no id for inResponseTo: log the reason and close without a
    // frame, rather than writing one with a bogus destination.
    if (!peer_addressable()) {
        Log::warn() << "connection " << origin_
                    << ": suppressing goodbye_v1 (reason=\""
                    << dqvn::sanitize_utf8(reason)
                    << "\"): peer id not known or not a valid component id";
        close();
        return;
    }

    // Echo the peer's msgId only when it is a valid message id; see
    // safe_in_response_to().  A value the caller already sanitized passes
    // through unchanged.
    const std::string correlated_id = safe_in_response_to(in_response_to);
    if (correlated_id != in_response_to) {
        Log::warn() << "connection " << origin_
                    << ": dropping malformed inResponseTo msgId for goodbye_v1"
                    << " (reason=\"" << dqvn::sanitize_utf8(reason) << "\")";
    }

    Log::info() << "connection " << origin_
                << ": sending goodbye_v1 (shouldReconnect="
                << (shouldReconnect ? "true" : "false")
                << ", reason=\"" << dqvn::sanitize_utf8(reason) << "\")"
                << (correlated_id.empty()
                        ? "" : " in response to " + correlated_id);

    try {
        auto payload = std::make_unique<GoodbyePayload>();
        payload->origin = node_.id();
        payload->inResponseTo = correlated_id;
        // The reason may quote bytes from a malformed frame (a framing
        // violation forwards the parser's message, which can carry the bad
        // bytes themselves).  Sanitize before serializing: nlohmann's dump()
        // throws on invalid UTF-8 and the goodbye would never reach the peer.
        payload->reason = dqvn::sanitize_utf8(reason);
        payload->shouldReconnect = shouldReconnect;

        const auto now = dqvn::now();
        Message msg(std::move(payload), node_, remote_id_, now + 30);

        // Queue the goodbye and close the connection once it has been
        // written, so the frame reaches the wire before the socket goes.  The
        // callback runs whether the write succeeded or the frame was dropped,
        // so the connection is always torn down.
        auto self = shared_from_this();
        send_message(msg, [this, self](const boost::system::error_code& ec,
                                       std::size_t /*n*/) {
            if (ec) {
                Log::debug() << "connection " << origin_
                             << ": goodbye_v1 not written: " << ec.message();
            }
            close();
        });
        return;
    } catch (const std::exception& e) {
        Log::warn() << "connection " << origin_
                    << ": failed to serialize goodbye_v1: " << e.what();
    }

    close();
}

void
PeerConnection::send_message(const Message& msg,
                             dqvn::WriteQueue::WriteCallback on_write)
{
    const std::string& msg_type = msg.header().msgType;

    // Validate before any logging, tracing or write: a message this node cannot
    // stand behind must never reach the wire, and the failure is fatal rather
    // than something the dispatch loop's catch handlers may convert into an
    // error_v1 or goodbye.  The signature check needs the key it must verify
    // against: this node's own key for a locally originated message, or the
    // originator's key for a relay when the cache knows it.
    const crypto::KeyPair* signing_key = nullptr;
    std::optional<crypto::Ed25519KeyPair> originator_key;

    if (msg.header().src == node_.id()) {
        signing_key = node_.keypair().get();
    } else {
        const std::optional<std::string> pem =
            originator_pubkey(msg.header().src);
        if (pem) {
            try {
                originator_key =
                    crypto::Ed25519KeyPair::load_public_key_pem(*pem);
            } catch (const std::exception& e) {
                // A cached key that is present but cannot be parsed is corrupt
                // state, not a transient fault.  Remove the identity so it can
                // be re-learned, keeping its address and port, and stop: an
                // outgoing message cannot be checked against a key we cannot
                // read.
                Log::error() << "connection " << origin_
                             << ": cached public key for \"" << msg.header().src
                             << "\" cannot be parsed: " << e.what()
                             << "; removing the corrupt identity (address kept)";
                if (dqvn::identity_type(msg.header().src) ==
                    dqvn::ConnectionType::client) {
                    client_cache_.remove(node_.network(), msg.header().src);
                } else {
                    peer_cache_.demote_identity(node_.network(),
                                                msg.header().src);
                }
                node_.fatal_error("cached public key for \"" +
                                  msg.header().src +
                                  "\" cannot be parsed: " + e.what());
            }
            signing_key = &*originator_key;
        }
    }

    try {
        msg.validate_outgoing(node_.id(), signing_key, max_clock_skew_);

        // The frame-level rules cannot see which peer this connection is
        // talking to; a one-hop message must be addressed to that peer (with
        // the greeting's "*" when it is not known yet).  This is the second
        // layer the dest rule needs, and a failure is as fatal as the rest of
        // this validation: the frame cannot reach the component it names.
        msg.validate_dest_to_peer(remote_id_);
    } catch (const ProtocolException& e) {
        const dqvn::ConnectionType kind = peer_type();
        std::ostringstream diag;
        diag << "outbound message failed validation: component=" << node_.id()
             << " connection=" << origin_
             << " remote=" << remote_id_
             << " kind=" << (kind == dqvn::ConnectionType::client ? "client"
                             : kind == dqvn::ConnectionType::node ? "node"
                             : "unknown")
             << " msgType=" << msg_type
             << " msgId=" << msg.header().msgId
             << " src=" << msg.header().src
             << " dest=" << msg.header().dest
             << " ttl=" << msg.header().ttl
             << ": " << e.what();
        node_.fatal_error(diag.str());
    }

    // Everything from here on serializes the frame (here and in the trace log),
    // and serializing throws on a string field that is not valid UTF-8: a
    // relayed message carries text this node did not write, and a peer's
    // payload passes through it.  send_message() runs inside io handlers all
    // over this class and in the node's relay path, and an exception escaping a
    // handler unwinds the io_context and stops the daemon serving, so a frame
    // that cannot be serialized is dropped here.  The validation above is
    // deliberately outside this: a frame this node cannot stand behind is
    // fatal, not something to swallow.
    try {
        if (msg_type == "ping_v1") {
            const auto& ping =
                static_cast<const PingPayload&>(msg.payload());
            Log::trace() << "connection " << origin_
                         << ": sending ping id=" << ping.id;
        } else if (msg_type == "pong_v1") {
            const auto& pong =
                static_cast<const PongPayload&>(msg.payload());
            Log::trace() << "connection " << origin_
                         << ": sending pong id=" << pong.id;
        } else {
            Log::debug() << "connection " << origin_
                         << ": sending " << msg_type;
        }

        dqvn::trace_outgoing(origin_, msg);

        // Frames go through the write queue: it writes one at a time, in order,
        // and holds each frame until its write completes.  A connection sends from
        // several places -- a relay, a keepalive ping, a handshake reply, an error,
        // a goodbye -- and Boost.Asio permits only one write on a socket at a time.
        // A frame queued for a socket that has gone is dropped, with `on_write`
        // invoked with the error.
        std::string wire = msg.serialize();
        // The frame is moved and the callback is copied: the queue takes both
        // by value, and the catch below has to be able to call the callback
        // even if enqueueing throws, so it must not be the copy that was moved
        // from.  (Moving the frame rather than copying it also keeps a frame
        // from being copied twice on its way to the wire.)
        writes_->send(socket_, std::move(wire), on_write);
    } catch (const std::exception& e) {
        Log::error() << "connection " << origin_ << ": could not send "
                     << msg_type << " " << msg.header().msgId << ": "
                     << e.what();

        // The frame will not be written, so a caller waiting on it is told so,
        // exactly as a frame the queue drops is: a goodbye's teardown runs from
        // that callback.
        if (on_write)
            on_write(boost::asio::error::operation_aborted, 0);
    }
}

void
PeerConnection::relay_message(const Message& msg)
{
    // Only relay on established connections; silently ignore otherwise
    // (the caller is expected to have validated, but the connection may
    // have dropped between check and send).  established is the whole test:
    // an outstanding keepalive pong does not move the connection out of the
    // established state, and there is no pong-wait state to test for (see
    // ConnectionState).
    if (state_ != ConnectionState::established) {
        Log::debug() << "connection " << origin_
                     << ": relay_message skipped (state="
                     << static_cast<int>(state_) << ")";
        return;
    }
    send_message(msg);
}

void
PeerConnection::start_keepalive_timer()
{
    // Arm the keepalive timer for the next poll.  See
    // KeepaliveController::poll_interval_seconds(): ten seconds with the
    // default windows, and the tightest configured window when a deployment
    // (or a test) configures shorter ones.
    keepalive_timer_.expires_after(
        std::chrono::seconds(keepalive_.poll_interval_seconds()));
    keepalive_timer_.async_wait(
        [this, self = shared_from_this()](
            const boost::system::error_code& ec) {
            on_keepalive_timer(ec);
        });
}

void
PeerConnection::on_keepalive_timer(const boost::system::error_code& ec)
{
    if (ec || state_ != ConnectionState::established)
        return;

    const auto now = dqvn::now();

    // Check for pong timeout first -- if the peer hasn't responded to our
    // ping within pong_timeout, the connection is stale.  Close without
    // goodbye (per protocol spec).
    if (keepalive_.is_pong_expired(now)) {
        Log::warn() << "connection " << origin_
                    << ": pong timeout, closing without goodbye";
        close();
        return;
    }

    // Check whether we need to send a ping (idle interval or idle timeout
    // has elapsed).
    const uint64_t ping_id = keepalive_.check_send_ping(now);
    if (ping_id != 0) {
        // Building the ping can throw (see send_hello()), and this is a timer
        // handler: the failure is contained here.  The timer is re-armed below
        // either way, and the peer's own keepalive is what notices our silence.
        try {
            auto ping = std::make_unique<PingPayload>();
            ping->id = ping_id;
            Message msg(std::move(ping), node_, remote_id_, now + 30);
            send_message(msg);
        } catch (const std::exception& e) {
            Log::error() << "connection " << origin_
                         << ": could not build a keepalive ping: " << e.what();
        }
    }

    // Re-arm the timer for the next check.
    start_keepalive_timer();
}

void
PeerConnection::close()
{
    if (state_ == ConnectionState::closed)
        return;

    // Mark the connection closed before dropping queued frames: a dropped
    // frame's callback may call back into close(), which must then be a no-op.
    set_state(ConnectionState::closed);

    // Cancel the timers so they do not fire after close.  Cancelling the
    // closing deadline also releases the reference its handler holds, so a
    // torn-down connection is freed rather than kept alive until the deadline.
    hello_timer_.cancel();
    keepalive_timer_.cancel();
    closing_timer_.cancel();

    // Drop anything still queued for the socket.  A frame already being
    // written completes on its own; its callback closed us if it was the
    // goodbye.
    writes_->clear();

    // A connection that discarded frames had a peer that stopped reading.
    if (writes_->discarded() > 0) {
        Log::warn() << "connection " << origin_ << ": closed with "
                    << writes_->discarded()
                    << " frames discarded (peer was not reading)";
    }

    Log::info() << "connection " << origin_ << ": closed";

    // Clean up this connection's subscription tracking and runtime state.  Both are keyed by conn_id, so this
    // removes exactly this connection's entries and never another connection's, even when two connections present
    // the same client id.  The calls are unconditional: a connection that never subscribed, or never completed a
    // clientHello, has nothing to remove and both are no-ops.  Removing regardless of the recorded peer type also
    // means a subscription that somehow reached the index from a non-client connection cannot outlive it.
    node_.remove_all_client_subscriptions(conn_id_);
    node_.remove_client_runtime_state(conn_id_);

    node_.remove_connection(conn_id_);

    boost::system::error_code ec;
    // Shut down both send and receive to signal the peer, then close.
    socket_->shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
    socket_->close(ec);
}

void
PeerConnection::arm_closing_timer()
{
    // A connection in `closing` has no liveness timer of its own: the keepalive
    // timer stops once the state leaves `established` (on_keepalive_timer
    // returns without re-arming), and the hello timer only watches hello_wait.
    // That leaves the goodbye's write callback as the only route to close(),
    // and a write cannot complete while a peer that stopped reading leaves the
    // socket's send buffer full -- the frame sits in the write queue and the
    // connection, its socket and its write queue stay in `closing` for good.
    // The maxNodes/maxClients gate does not bound that either: it counts only
    // established connections.
    //
    // Arm a deadline for the teardown itself, so a goodbye that cannot be
    // written is abandoned at the end of the grace period instead of pinning
    // the connection.  The handler holds a reference to this connection, so the
    // deadline cannot be dropped before it fires; close() cancels the timer.
    closing_timer_.expires_after(std::chrono::seconds(kClosingGraceSeconds));
    closing_timer_.async_wait(
        [this, self = shared_from_this()](const boost::system::error_code& ec) {
            if (ec || state_ != ConnectionState::closing)
                return;
            Log::warn() << "connection " << origin_
                        << ": goodbye_v1 not written within "
                        << kClosingGraceSeconds
                        << "s (peer stopped reading); closing";
            close();
        });
}

} // namespace dqvn::node
