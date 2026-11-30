// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "OutboundConnectionManager.h"

#include <Base64.h>
#include <Bytes.h>
#include <Identity.h>
#include <Log.h>
#include <Message.h>
#include <ProtocolErrors.h>
#include <Util.h>

#include <PublicIpAddress.h>

#include <crypto/Ed25519KeyPair.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/connect.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/streambuf.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <istream>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace dqvn
{

namespace {

// Render a list of callsign patterns as a comma-separated string, for the log
// lines that report what a subscribeResp_v1 did or did not confirm.  The
// containers passed here are std::set and std::vector of std::string, both
// small (a handful of patterns at most).
template <typename Container>
std::string
join_patterns(const Container& patterns)
{
    std::ostringstream oss;
    bool first = true;
    for (const std::string& pattern : patterns) {
        if (!first)
            oss << ", ";
        oss << pattern;
        first = false;
    }
    return oss.str();
}

// Load the Ed25519 public key a hello presents.  A PEM that does not parse, or
// that holds another algorithm, is the payload's fault and is reported as
// ERR_PAYLOAD_INVALID -- the code the listening node uses for the same frame --
// rather than escaped as the loader's unnumbered standard exception.  Ed25519
// is the only identity algorithm; RSA is for LoTW certificates only.
crypto::Ed25519KeyPair
load_hello_public_key(const std::string& pem, const std::string& from_id)
{
    try {
        return crypto::Ed25519KeyPair::load_public_key_pem(pem);
    } catch (const std::exception& e) {
        throw ProtocolException(ERR_PAYLOAD_INVALID,
            "hello from " + from_id + " has a publicKey that is not a valid "
            "Ed25519 public key PEM: " + e.what());
    }
}

// The inResponseTo value to put in a reply: the offending frame's msgId when
// that is a valid message id, and empty otherwise.  The msgId comes from a
// peer and may be malformed -- a frame refused for its msgId, in particular,
// carries exactly such a value -- and inResponseTo is held to the same
// grammar, so echoing it would make this component's own reply invalid (a
// fatal error) and would copy the peer's bytes into a payload this component
// sends.  An empty inResponseTo is always allowed, so the reply still goes
// out and the peer is told the error number; the grammar problem is already
// in the error detail.
std::string
safe_in_response_to(const std::string& msg_id)
{
    return is_valid_msg_id(msg_id) ? msg_id : std::string();
}

} // namespace

// ---------------------------------------------------------------------------
// PeerSelection
// ---------------------------------------------------------------------------

/*static*/ std::optional<std::pair<Peer, PeerInfo>>
PeerSelection::select(const std::map<Peer, PeerInfo>& candidates,
                      int64_t now)
{
    if (candidates.empty()) {
        // An empty candidate set is a normal condition (e.g. no peers known
        // yet), not an error.  The caller handles the nullopt result and
        // reports the outcome at its own level.
        Log::info("No connection peer candidates found.");
        return std::nullopt;
    }

    // Separate into never-attempted and currently-due groups.
    std::vector<std::pair<Peer, PeerInfo>> never_tried;
    std::vector<std::pair<Peer, PeerInfo>> due;
    never_tried.reserve(candidates.size());
    due.reserve(candidates.size());

    for (const auto& entry : candidates) {
        // A peer marked "self" is this node itself: never dial it.  It stays
        // in the cache (and is still shared in nodeDiscoveryResp) but is not a
        // connection candidate.
        if (entry.second.self)
            continue;
        if (entry.second.connectAttemptCount == 0)
            never_tried.push_back(entry);
        else if (entry.second.nextRetryAt <= now)
            due.push_back(entry);
    }

    if (!never_tried.empty()) {
        // Among never-attempted peers pick the first by deterministic address
        // comparison.  The order within the map is stable across calls, so
        // the first entry suffices.
        return never_tried.front();
    }

    // Every candidate has been attempted and none is past its backoff yet.
    // This is the normal steady state once a peer cache has been worked over,
    // not an error: the caller retries once earliest_retry_at() arrives.
    if (due.empty()) {
        Log::info("No valid connection peer candidates are due.");
        return std::nullopt;
    }

    // Among the peers whose backoff has elapsed, pick the least-recently
    // attempted (smallest lastAttempt) so attempts spread across the set.
    auto it = std::min_element(
        due.begin(), due.end(),
        [](const std::pair<Peer, PeerInfo>& a,
           const std::pair<Peer, PeerInfo>& b) {
            if (a.second.lastAttempt != b.second.lastAttempt)
                return a.second.lastAttempt < b.second.lastAttempt;
            // Tie-break by address comparison.
            return a.first < b.first;
        });

    return *it;
}

/*static*/ std::optional<int64_t>
PeerSelection::earliest_retry_at(const std::map<Peer, PeerInfo>& candidates,
                                 int64_t now)
{
    std::optional<int64_t> earliest;
    for (const auto& entry : candidates) {
        if (entry.second.self)
            continue;
        // A never-attempted peer is due now, so it is not "waiting".
        if (entry.second.connectAttemptCount == 0)
            continue;
        if (entry.second.nextRetryAt > now) {
            if (!earliest || entry.second.nextRetryAt < *earliest)
                earliest = entry.second.nextRetryAt;
        }
    }
    return earliest;
}

// ---------------------------------------------------------------------------
// OutboundConnectionManager
// ---------------------------------------------------------------------------

OutboundConnectionManager::OutboundConnectionManager(
    boost::asio::io_context& io,
    PeerCache& cache,
    const std::string& network)
    : cache_(cache)
    , network_(network)
    , io_(io)
    , socket_(std::make_shared<boost::asio::ip::tcp::socket>(io))
    , writes_(std::make_shared<dqvn::WriteQueue>())
    , hello_timer_(io)
    , tcp_timer_(io)
    , discovery_timer_(io)
    , keepalive_timer_(io)
{
}

void
OutboundConnectionManager::start(ComponentState& state,
                                  ConnectionType type,
                                  const std::string& userAgent,
                                  const nlohmann::json& networkParams,
                                  int maxRetries,
                                  int tcpTimeout,
                                  int maxClockSkew,
                                  int helloTimeout,
                                  int peerDiscoveryInterval,
                                  int idlePingTimeout,
                                  int pongTimeout,
                                  ConnectHandler handler)
{
    if (running_) {
        Log::warn() << "outbound connection manager: start() called while running";
        return;
    }

    // A manager holds one connection at a time, so a start() while one is up
    // cannot begin a pass without abandoning it: the established read, the
    // keepalive, the tracked slot and the identity all belong to that
    // connection.  The owner ends it first, with stop() or
    // close_with_goodbye(), which is also how it hears that the connection
    // went.  (Without this the reset below would clear the state of a live
    // connection and its end would never be reported.)
    if (established_) {
        Log::warn() << "outbound connection manager: start() called with a "
                       "connection established; stop() or close_with_goodbye() "
                       "first";
        return;
    }

    // A start() after a previous connection ended is a fresh pass (the owner
    // may reuse a manager; the node dials a new one per peer).  Everything
    // belonging to the connection that has gone is cleared here, so the new
    // connection is not mistaken for it: a latched `disconnect_notified_` would
    // swallow the new connection's disconnect, a latched `closing_` would stop
    // its established read loop after the first frame, and a stale identity
    // would name the old peer in stop()'s goodbye and in every log line.
    // `read_buf_` is drained by try_next(), which every attempt begins with.
    disconnect_notified_ = false;
    established_ = false;
    closing_ = false;
    current_candidate_.reset();
    remote_id_.clear();
    hello_msg_id_.clear();
    remote_pubkey_pem_.clear();
    remote_type_ = ConnectionType::unknown;
    requested_subscribe_patterns_.clear();

    state_ = &state;
    type_ = type;
    userAgent_ = userAgent;
    network_params_ = networkParams;
    // The budget is at least one attempt (try_next() enforces the floor), so a
    // negative value -- invalid input, which the configuration layer refuses --
    // is one attempt rather than, widened to uint32_t, four billion of them.
    maxRetries_ = (maxRetries > 0) ? static_cast<uint32_t>(maxRetries) : 1u;
    tcpTimeout_ = tcpTimeout;
    maxClockSkew_ = maxClockSkew;
    helloTimeout_ = helloTimeout;
    peerDiscoveryInterval_ = peerDiscoveryInterval;
    idlePingTimeout_ = idlePingTimeout;
    pongTimeout_ = pongTimeout;
    keepalive_ = dqvn::KeepaliveController(0, idlePingTimeout, pongTimeout);
    handler_ = std::move(handler);
    running_ = true;
    stopped_ = false;
    attempts_made_ = 0;

    Log::info() << "outbound connection manager: starting; type="
                << (type_ == ConnectionType::node ? "node" : "client")
                << " network=\"" << network_ << "\""
                << " tcpTimeout=" << tcpTimeout_ << "s"
                << " timeout=" << helloTimeout_ << "s"
                << " maxRetries=" << maxRetries_
                << " clockSkew=" << maxClockSkew_ << "s"
                << " discoveryInterval=" << peerDiscoveryInterval_ << "s";

    try_next();
}

void
OutboundConnectionManager::stop()
{
    // Post-succeed: only the discovery timer may still be active.
    if (!running_ && !stopped_) {
        stopped_ = true;
        // An owner-requested stop is not a disconnect to report back to that
        // same owner.
        disconnect_notified_ = true;
        established_ = false;
        cancel_discovery_timer();
        if (!remote_id_.empty() && socket_) {
            // shouldReconnect is false, as it is in the mid-handshake branch
            // below and in close_with_goodbye(): the owner stops a connection
            // it no longer wants, and telling the peer to dial back invites it
            // to reach a component that is going away (the node's shutdown
            // stops every manager for exactly that reason).
            send_goodbye_and_close("manager stopped",
                                   false);
        } else {
            boost::system::error_code ec;
            if (socket_) {
                socket_->close(ec);
                socket_.reset();
            }
        }
        handler_ = nullptr;
        return;
    }

    if (!running_)
        return;

    Log::info() << "outbound connection manager: stopping";
    stopped_ = true;
    running_ = false;
    disconnect_notified_ = true;
    established_ = false;

    cancel_tcp_timer();
    cancel_hello_timer();
    cancel_discovery_timer();
    cancel_keepalive_timer();

    if (!remote_id_.empty() && socket_) {
        send_goodbye_and_close("manager stopped", false);
    } else {
        boost::system::error_code ec;
        if (socket_) {
            writes_->clear();
            socket_->close(ec);
            socket_.reset();
        }
    }

    // Clear the handler so it is never invoked after stop().
    handler_ = nullptr;
}

std::optional<Peer>
OutboundConnectionManager::current_peer() const
{
    if (!current_candidate_)
        return std::nullopt;
    return current_candidate_->first;
}

void
OutboundConnectionManager::close_with_goodbye(const std::string& reason,
                                              bool shouldReconnect)
{
    if (stopped_)
        return;

    // Nothing established: fall back to a plain stop (closes any socket and
    // cancels the timers without a goodbye).
    if (remote_id_.empty() || !socket_) {
        stop();
        return;
    }

    Log::info() << "outbound connection manager: closing connection to "
                << remote_id_ << " (" << sanitize_utf8(reason) << ")";

    stopped_ = true;
    running_ = false;

    // The owner asked for this close, so it already knows the connection is
    // going: suppress the disconnect callback.
    disconnect_notified_ = true;
    established_ = false;

    cancel_tcp_timer();
    cancel_hello_timer();
    // send_goodbye_and_close() cancels the discovery and keepalive timers,
    // writes the goodbye synchronously, then closes the socket.
    send_goodbye_and_close(reason, shouldReconnect);
    handler_ = nullptr;
}

void
OutboundConnectionManager::set_disconnect_handler(DisconnectHandler handler)
{
    disconnect_handler_ = std::move(handler);
}

void
OutboundConnectionManager::set_write_limits(std::size_t max_bytes,
                                            std::size_t max_frames)
{
    writes_->set_limits(max_bytes, max_frames);
}

void
OutboundConnectionManager::set_target_peer(const Peer& peer)
{
    target_peer_ = peer;
}

void
OutboundConnectionManager::set_listening_on(const std::vector<std::string>& addrs)
{
    listening_on_ = addrs;
}

void
OutboundConnectionManager::set_relay_callback(RelayCallback cb)
{
    relay_callback_ = cb;
}

void
OutboundConnectionManager::set_node_discovery_resp_handler(
    NodeDiscoveryRespHandler handler)
{
    node_discovery_resp_handler_ = std::move(handler);
}

void
OutboundConnectionManager::set_originator_key_lookup(OriginatorKeyLookup lookup)
{
    originator_key_lookup_ = std::move(lookup);
}

void
OutboundConnectionManager::set_originator_key_invalid_handler(OriginatorKeyInvalidHandler handler)
{
    originator_key_invalid_handler_ = std::move(handler);
}

std::optional<std::string>
OutboundConnectionManager::originator_pubkey(const std::string& id) const
{
    if (id.empty())
        return std::nullopt;

    // Defense in depth: this component's own id is always known, and its key
    // is this component's key.  The established dispatcher refuses a relayed
    // frame whose src is the local id before it reaches this resolver, but
    // should that check be lost or reordered, returning the local key still
    // keeps such a frame on the verified path: its signature is checked
    // against our own key and fails.  The unverified path must never be taken
    // for ourselves -- it would accept a frame that claims our identity,
    // because neither the owner's lookup nor the peer cache holds an entry for
    // the local id.
    if (state_ != nullptr && id == state_->id()) {
        if (const std::shared_ptr<crypto::KeyPair>& local_key = state_->keypair())
            return local_key->public_key_pem();
    }

    // The installed lookup is the owner's own resolver (a node covers both its
    // peer and client caches there), so it is the first and only choice when
    // present.
    if (originator_key_lookup_)
        return originator_key_lookup_(id);

    // No lookup installed: the manager's own peer cache is all it has, and
    // that cache holds node identities only.  Dispatch on the id's namespace
    // instead of consulting the cache for whatever id arrived: a client id
    // must not be looked up here at all, and an id that is not valid names
    // nothing.  The old order -- try the cache for any id -- is what let an
    // id of one kind reach an entry of the other in the shared namespace.
    const std::optional<ConnectionType> kind = dqvn::identity_type(id);
    if (!kind || *kind != ConnectionType::node)
        return std::nullopt;

    if (const std::optional<PeerInfo> peer = cache_.identity_info(network_, id)) {
        if (!peer->pubkey.empty())
            return peer->pubkey;
    }
    return std::nullopt;
}

void
OutboundConnectionManager::notify_disconnected(const std::string& reason)
{
    // Only an established connection that has ended is worth reporting, and
    // only once: several teardown paths can run for the same connection.
    if (!established_ || disconnect_notified_)
        return;

    disconnect_notified_ = true;
    established_ = false;

    // The connection is gone; make sure nothing else tries to use it.
    stopped_ = true;
    running_ = false;
    cancel_tcp_timer();
    cancel_hello_timer();
    cancel_discovery_timer();
    cancel_keepalive_timer();

    Log::info() << "outbound connection manager: connection to "
                << (remote_id_.empty() ? std::string("(unknown)") : remote_id_)
                << " ended (" << sanitize_utf8(reason) << ")";

    if (disconnect_handler_) {
        // Copy first: the handler may replace or clear the callback.
        const DisconnectHandler handler = disconnect_handler_;
        // The owner's handler runs inside whatever io handler ended the
        // connection, and what it does is the owner's business: a throw from it
        // must not reach the event loop, which the manager is in the middle of
        // unwinding from as it is.
        try {
            handler(reason);
        } catch (const std::exception& e) {
            Log::error() << "outbound connection manager: the owner's "
                            "disconnect handler threw: " << e.what();
        }
    }
}

void
OutboundConnectionManager::try_next()
{
    if (stopped_)
        return;

    // A new attempt begins here.  Bumping the generation retires every handler
    // still outstanding for the attempt that just ended (see attempt_gen_): its
    // completions are either already queued or are delivered when its socket is
    // closed, and neither may touch this attempt.
    const uint64_t gen = ++attempt_gen_;
    hello_grace_used_ = false;

    // A socket still open here belongs to a connection that is on its way out:
    // stop() and close_with_goodbye() release theirs only once the goodbye has
    // been written, and an owner that stops a connection and starts a new pass
    // does both in the same callback, before that write completes.  Reusing it
    // would call open() on an open socket, which fails and spends this attempt,
    // so it is closed and replaced instead; the goodbye queued for it goes with
    // it, and the peer sees the connection end either way.  (A socket that is
    // null or closed -- every other way an attempt starts -- is reused as it
    // is.)
    if (socket_ && socket_->is_open()) {
        boost::system::error_code close_ec;
        writes_->clear();
        socket_->close(close_ec);
        socket_.reset();
    }

    // Re-create the socket if it was reset after a failed attempt.
    if (!socket_) {
        socket_ = std::make_shared<boost::asio::ip::tcp::socket>(io_);
    }

    // Drop whatever the previous attempt left in the buffer.  A read abandoned
    // by fail_attempt() can have consumed bytes from the peer that failed, and
    // this attempt's hello read would otherwise parse them as its own peer's
    // hello (the read completes from the leftover and getline returns it).
    read_buf_.consume(read_buf_.size());

    // A single selection pass makes at most maxRetries_ attempts.  This is not
    // a per-peer retry limit: a failed peer is skipped only until its
    // nextRetryAt, and the owner dials again on a later pass.
    const uint32_t max_attempts = std::max<uint32_t>(1, maxRetries_);
    if (attempts_made_ >= max_attempts) {
        report_exhausted();
        return;
    }

    const int64_t now = static_cast<int64_t>(std::time(nullptr));

    if (target_peer_) {
        // The caller chose this peer, so dial it and nothing else: it has
        // already filtered the cache (peers that are connected, or still
        // serving a backoff) and its own record of the connection depends on
        // this being the peer we reach.  Its cached entry, when there is one,
        // still supplies the identity the hello is checked against.
        const std::optional<PeerInfo> info = cache_.peer_info(network_,
                                                             *target_peer_);
        // The caller's chosen peer is this node itself: refuse it up front
        // rather than dialing.  The owner is told, and (being stopped) is not
        // asked to retry.
        if (info && info->self) {
            Log::info() << "outbound connection manager: refusing self peer "
                        << dqvn::format_address_port(
                               target_peer_->address.to_string(),
                               target_peer_->port);
            report_failure("refusing to connect to self (peer marked self)");
            return;
        }
        // The first attempt dials the caller's target whatever its backoff
        // (the caller selected it); a repeat attempt waits for the backoff the
        // first failure left behind, which will not have elapsed, so the pass
        // ends and the owner re-dials later.
        if (attempts_made_ > 0 && info && info->nextRetryAt > now) {
            Log::info() << "outbound connection manager: target "
                        << dqvn::format_address_port(
                               target_peer_->address.to_string(),
                               target_peer_->port)
                        << " is not due for retry until "
                        << info->nextRetryAt;
            report_exhausted();
            return;
        }
        current_candidate_ =
            std::make_pair(*target_peer_, info.value_or(PeerInfo{}));
    } else {
        // Select the next peer from the cache.  A failed peer is not due until
        // its nextRetryAt, so this naturally skips it and either picks another
        // due peer or reports that nothing is due.
        const std::map<Peer, PeerInfo> candidates =
            cache_.peers_with_info(network_);

        current_candidate_ = PeerSelection::select(candidates, now);
        if (!current_candidate_) {
            // Nothing is due.  This is the end of the attempt chain, not an
            // error: report it through the handler and stop.  A later
            // selection pass will retry once the peers' backoff has elapsed.
            report_exhausted();
            return;
        }
    }

    const Peer& peer = current_candidate_->first;
    const std::string addr_str = peer.address.to_string();

    Log::info() << "outbound connection manager: attempting "
                << dqvn::format_address_port(addr_str, peer.port);

    // Record the attempt in the cache; this sets the peer's nextRetryAt so it
    // is skipped until its backoff has elapsed.
    cache_.record_attempt(network_, peer);
    ++attempts_made_;

    // Create or update the Connection entry as 'disconnected' before the
    // TCP socket is opened so callers see this peer in the connections()
    // vector throughout the handshake lifecycle.
    set_current_state(ConnectionState::disconnected);

    // Resolve the peer address.
    const boost::asio::ip::tcp::endpoint endpoint(peer.address, peer.port);

    // Open the socket for the correct protocol family.
    boost::system::error_code ec;
    socket_->open(endpoint.protocol(), ec);
    if (ec) {
        Log::warn() << "outbound connection manager: open failed for "
                    << dqvn::format_address_port(addr_str, peer.port)
                    << ": " << ec.message();
        fail_attempt("socket open failed: " + ec.message());
        return;
    }

    set_current_state(ConnectionState::connecting);

    // Arm the TCP connect timer.
    if (tcpTimeout_ > 0) {
        auto self = shared_from_this();
        const uint64_t token = ++tcp_timer_gen_;
        tcp_timer_.expires_after(std::chrono::seconds(tcpTimeout_));
        tcp_timer_.async_wait(
            [this, self, gen, token](const boost::system::error_code& ec) {
                on_tcp_timer(gen, token, ec);
            });
    }

    auto self = shared_from_this();
    socket_->async_connect(endpoint,
        [this, self, gen](const boost::system::error_code& ec) {
            on_connect(gen, ec);
        });
}

void
OutboundConnectionManager::on_connect(uint64_t gen,
                                      const boost::system::error_code& ec)
{
    // The attempt this connect belongs to has been replaced (fail_attempt()
    // reset the socket and dialed the next peer, deferred completions run
    // afterwards) or the manager has stopped.
    if (stopped_ || !is_current_attempt(gen))
        return;

    // The socket was closed under an outstanding connect, which is how every
    // teardown path ends one: the attempt is already finished, so this is not a
    // connect failure to report.
    if (ec == boost::asio::error::operation_aborted)
        return;

    if (ec) {
        Log::info() << "outbound connection manager: connect failed for "
                    << dqvn::format_address_port(
                           current_candidate_->first.address.to_string(),
                           current_candidate_->first.port)
                    << ": " << ec.message();
        fail_attempt("connect failed: " + ec.message());
        return;
    }

    Log::debug() << "outbound connection manager: TCP connected, reading hello";

    // TCP is up; cancel the TCP connect timer -- it is no longer needed.
    cancel_tcp_timer();

    // Connection established at TCP level; now waiting for the peer's hello.
    set_current_state(ConnectionState::hello_wait);

    // Read the peer's hello first.
    read_message();
}

void
OutboundConnectionManager::on_tcp_timer(uint64_t gen,
                                        uint64_t token,
                                        const boost::system::error_code& ec)
{
    // A wait cancelled after the reactor had already queued its completion is
    // delivered with no error, exactly as a genuine expiry: the token, not the
    // error code, is what tells a timeout from a cancelled timeout.
    if (ec || token != tcp_timer_gen_ || stopped_ || !is_current_attempt(gen))
        return;

    // The connect can have completed while its own completion was still queued
    // behind this expiry, which is what a reactor wakeup carrying both of them
    // produces.  A socket that is already connected did not time out: leave the
    // attempt to on_connect(), which cancels this timer as it takes the socket.
    if (socket_ && socket_->is_open()) {
        boost::system::error_code connected_ec;
        (void)socket_->remote_endpoint(connected_ec);
        if (!connected_ec)
            return;
    }

    Log::warn() << "outbound connection manager: TCP connect timeout";

    // Close the socket so the pending async_connect completes, then fail the
    // attempt here rather than leaving it to on_connect(): the completion that
    // close produces is ignored by on_connect() (it is either stale or
    // aborted), so nothing else would end the attempt.
    boost::system::error_code close_ec;
    writes_->clear();
    if (socket_)
        socket_->close(close_ec);

    fail_attempt("TCP connect timeout");
}

void
OutboundConnectionManager::send_hello()
{
    if (stopped_)
        return;

    Log::debug() << "outbound connection manager: building hello (userAgent=\""
                 << userAgent_ << "\")";

    // Building the hello can throw: the payload copies the network parameters
    // and derives a public key, Message's constructor refuses to sign without a
    // keypair and throws when the signature's random bytes cannot be drawn, and
    // serializing it throws on a string field that is not valid UTF-8.  This
    // runs inside the read handler, and an exception escaping a handler unwinds
    // the io_context and takes the component's event loop with it, so the
    // failure is contained here: the handshake cannot continue without our
    // hello, so the attempt fails and the pass moves on.
    auto self = shared_from_this();
    const uint64_t gen = attempt_gen_;
    try {
        std::unique_ptr<MsgPayload> payload;

        if (type_ == ConnectionType::node) {
            auto nh = std::make_unique<NodeHelloPayload>();
            nh->id = state_->id();
            nh->userAgent = userAgent_;
            nh->comment = state_->comment();
            // The active network's parameters, so the peer can confirm we are on
            // the same network and compute the same match hashes.  A nodeHello_v1
            // without them is rejected by the peer.
            nh->networkParams = network_params_;
            // The addresses we listen on, so the peer can dial us back.
            nh->listeningOn = listening_on_;
            if (state_->keypair())
                nh->publicKey = state_->keypair()->public_key_pem();
            payload = std::move(nh);
        } else {
            auto ch = std::make_unique<ClientHelloPayload>();
            ch->id = state_->id();
            ch->userAgent = userAgent_;
            ch->comment = state_->comment();
            if (state_->keypair())
                ch->publicKey = state_->keypair()->public_key_pem();
            payload = std::move(ch);
        }

        const auto now = dqvn::now();
        Message msg(std::move(payload), *state_, remote_id_, now + 30);

        Log::debug() << "outbound connection manager: "
                     << (type_ == ConnectionType::node ? "nodeHello_v1" : "clientHello_v1")
                     << " sent to " << remote_id_;

        send_message(msg, [this, self, gen](const boost::system::error_code& ec,
                                            std::size_t n) {
            on_hello_written(gen, ec, n);
        });
    } catch (const std::exception& e) {
        Log::error() << "outbound connection manager: failed to build or send "
                        "our hello: " << e.what();
        fail_attempt("failed to send hello: " + std::string(e.what()));
    }
}

void
OutboundConnectionManager::on_hello_written(uint64_t gen,
                                            const boost::system::error_code& ec,
                                            std::size_t /*n*/)
{
    if (stopped_ || !is_current_attempt(gen))
        return;

    // Every error ends the attempt, including operation_aborted: with the
    // guards above already passed, an aborted write means our hello was not
    // written while this attempt is still the live one -- the frame could not
    // be built or serialized (send_message() reports that through this
    // callback), or the socket was closed under it by this same attempt's own
    // teardown.  The handshake cannot continue without our hello, and the hello
    // timer that would have caught a silent peer was cancelled when the peer's
    // hello was read, so returning here would leave the attempt with nothing to
    // end it.
    if (ec) {
        Log::warn() << "outbound connection manager: write hello failed: "
                    << ec.message();
        fail_attempt("write hello failed: " + ec.message());
        return;
    }

    Log::debug() << "outbound connection manager: hello written, handshake complete for "
                 << remote_id_;

    // Our hello sent and peer's hello validated; connection is established.
    set_current_state(ConnectionState::established);

    // Start the periodic discovery timer if configured.  Fire the first
    // check immediately (discovery_req_sent_at is 0, so a request will be
    // sent right away), then the timer keeps the interval.
    if (peerDiscoveryInterval_ > 0) {
        Log::debug() << "outbound connection manager: arming discovery timer (interval="
                     << peerDiscoveryInterval_ << "s)";
        on_discovery_timer(gen, boost::system::error_code());
    }

    // Start the keepalive timer.  IdlePingTimeout_ > 0 means the
    // connecting side sends fallback pings; the timer fires every ~10s
    // to check whether a ping is due or a pong has timed out.
    if (idlePingTimeout_ > 0) {
        start_keepalive_timer();
    }

    // Start the continuous read loop for established-state messages so that
    // responses (e.g. nodeDiscoveryResp_v1) are received and trace-logged.
    start_established_read();

    succeed(remote_id_);
}

void
OutboundConnectionManager::read_message()
{
    if (stopped_)
        return;

    const uint64_t gen = attempt_gen_;

    // Start the hello-receipt timer.
    if (helloTimeout_ > 0) {
        auto self = shared_from_this();
        const uint64_t token = ++hello_timer_gen_;
        hello_timer_.expires_after(
            std::chrono::seconds(helloTimeout_));
        hello_timer_.async_wait(
            [this, self, gen, token](const boost::system::error_code& ec) {
                on_hello_timer(gen, token, ec);
            });
    }

    // Guard against buffer bloat.
    if (read_buf_.size() >= kMaxFrameSize) {
        cancel_hello_timer();
        fail_attempt("message exceeds max frame size");
        return;
    }

    auto self = shared_from_this();
    boost::asio::async_read_until(
        *socket_, read_buf_, '\n',
        [this, self, gen](const boost::system::error_code& ec, std::size_t n) {
            on_message_read(gen, ec, n);
        });
}

void
OutboundConnectionManager::on_hello_timer(uint64_t gen,
                                          uint64_t token,
                                          const boost::system::error_code& ec)
{
    // See on_tcp_timer(): a completion the reactor had already queued when the
    // wait was cancelled is delivered with no error, so only the token can tell
    // a timeout from a cancelled timeout.
    if (ec || token != hello_timer_gen_ || stopped_ || !is_current_attempt(gen))
        return;

    // The peer's hello can already have arrived, unread, when this expiry runs:
    // when the read completion and the expiry become ready in the same reactor
    // wakeup, the batch is dispatched in queue order, and this handler can come
    // first.  A peer that has sent something has answered in time, so give the
    // outstanding read one extension to deliver it rather than failing the
    // attempt -- the read itself reports a peer whose frame is unusable.  The
    // extension is granted once per attempt, so a peer that dribbles a byte and
    // stalls cannot hold the attempt open indefinitely.
    if (!hello_grace_used_ && hello_pending()) {
        hello_grace_used_ = true;
        Log::debug() << "outbound connection manager: hello timeout reached with "
                     << "data waiting; extending once";
        auto self = shared_from_this();
        const uint64_t grace_token = ++hello_timer_gen_;
        hello_timer_.expires_after(std::chrono::seconds(kHelloGraceSeconds));
        hello_timer_.async_wait(
            [this, self, gen, grace_token](const boost::system::error_code& ec2) {
                on_hello_timer(gen, grace_token, ec2);
            });
        return;
    }

    Log::warn() << "outbound connection manager: hello timeout";
    fail_attempt("hello timeout");
}

bool
OutboundConnectionManager::hello_pending() const
{
    // Bytes already read into the buffer are part of the peer's answer: the
    // outstanding read is the one that will deliver the rest.
    if (read_buf_.size() > 0)
        return true;

    if (!socket_ || !socket_->is_open())
        return false;

    boost::system::error_code ec;
    return socket_->available(ec) > 0 && !ec;
}

void
OutboundConnectionManager::on_message_read(uint64_t gen,
                                           const boost::system::error_code& ec,
                                           std::size_t /*n*/)
{
    // An abandoned read of an attempt that has been replaced: fail_attempt()
    // closed the socket and try_next() dialed the next peer before this
    // completed, so this is that earlier attempt's read, not this one's.
    if (stopped_ || !is_current_attempt(gen))
        return;

    // The socket was closed under the read, which is how a teardown path ends
    // an attempt: it has already been reported, and must not be failed twice.
    if (ec == boost::asio::error::operation_aborted)
        return;

    // Cancel the hello timer -- we got a message.  The cancel invalidates the
    // armed wait, so a hello expiry the reactor has already queued cannot fail
    // this attempt after the hello has been read.
    cancel_hello_timer();

    if (ec) {
        Log::warn() << "outbound connection manager: read hello failed: " << ec.message();
        fail_attempt("read hello failed: " + ec.message());
        return;
    }

    // Extract the line from the streambuf.
    std::istream is(&read_buf_);
    std::string line;
    if (!std::getline(is, line)) {
        fail_attempt("empty hello message");
        return;
    }

    // Strip trailing CR.
    if (!line.empty() && line.back() == '\r')
        line.pop_back();

    Log::debug() << "outbound connection manager: raw hello ("
                 << line.size() << " bytes)";

    // Parse and validate the peer's hello message.
    try {
        // Trace-log the incoming message header and decoded payload.
        {
            const std::string peer_str = current_candidate_
                ? dqvn::format_address_port(
                      current_candidate_->first.address.to_string(),
                      current_candidate_->first.port)
                : std::string();
            dqvn::trace_incoming(peer_str, line);
        }

        remote_id_ = parse_hello_response(line);
    } catch (const ProtocolException& e) {
        // A semantic hello failure is reported to the peer when the hello
        // named an id this component can address.  A dialer, unlike a
        // listening node, may answer a failed hello with an error_v1 before
        // closing (protocol.md, "Connection sequence"): the reply is 1:1 and
        // tells the peer why, while an id that is missing or malformed cannot
        // be addressed at all and gets no frame -- an unvalidated id must
        // never become a frame's destination.
        //
        // A replayed hello is the one exception: it is refused in silence.
        // The frame is a copy of one the genuine peer sent, so a reply would
        // only reward whoever captured and replayed it, and the genuine peer
        // uses a fresh hello when it reconnects.  The reason is logged and the
        // history is left unchanged (see parse_hello_response).
        const int error_num = e.error_num();
        const bool replayed = error_num == ERR_MESSAGEID_INVALID
                              || error_num == ERR_NONCE_INVALID;
        if (!replayed && is_valid_id(remote_id_)) {
            send_error_v1(hello_msg_id_, error_num, e.what());
        }
        fail_attempt("bad hello: " + std::string(e.what()));
        return;
    } catch (const std::exception& e) {
        Log::warn() << "outbound connection manager: bad hello: "
                    << e.what();
        fail_attempt("bad hello: " + std::string(e.what()));
        return;
    }

    Log::debug() << "outbound connection manager: peer hello validated, id="
                 << remote_id_;

    // A node-to-node peer that presents this component's own identity is this
    // node reaching itself: its own advertised address was cached as a peer.
    // Drop the connection now -- before sending our nodeHello_v1 response --
    // and mark the peer so it is never dialed again.  The client path cannot
    // reach this gate: Identity.h gives nodes and clients disjoint id
    // namespaces, so a client id can never equal a node id.
    if (type_ == ConnectionType::node
        && remote_type_ == ConnectionType::node
        && state_ != nullptr
        && !remote_id_.empty()
        && remote_id_ == state_->id()) {
        Log::warn() << "outbound connection manager: peer " << remote_id_
                    << " is this node itself; dropping the connection";
        if (current_candidate_)
            cache_.set_peer_self(network_, current_candidate_->first, true);
        report_failure("refusing to connect to self "
                       "(peer id matches local id)");
        return;
    }

    // Peer's hello is valid; now send our own hello.
    send_hello();
}

void
OutboundConnectionManager::start_established_read()
{
    if (stopped_)
        return;

    // Guard against buffer bloat.  The streambuf's maximum makes this unreachable
    // in practice (async_read_until reports boost::asio::error::not_found
    // first), but the guard must never leave the connection established with
    // no read armed: it tears the connection down through the same path as an
    // oversized frame from the read itself.
    if (read_buf_.size() >= kMaxFrameSize) {
        abort_framing_failure(
            "frame exceeds the maximum of " + std::to_string(kMaxFrameSize)
            + " bytes");
        return;
    }

    auto self = shared_from_this();
    const uint64_t gen = attempt_gen_;
    boost::asio::async_read_until(
        *socket_, read_buf_, '\n',
        [this, self, gen](const boost::system::error_code& ec, std::size_t n) {
            on_established_read(gen, ec, n);
        });
}

void
OutboundConnectionManager::abort_framing_failure(const std::string& detail)
{
    Log::error() << "outbound connection manager: bad frame: "
                 << sanitize_utf8(detail);

    // A framing violation is a connection-level fault (protocol.md,
    // "Framing").  An established connection has a validated peer id, so the
    // peer is told why: error_v1 with an empty inResponseTo (there is no
    // parseable msgId), then goodbye_v1, then close.  The goodbye does not
    // invite a reconnect: a peer that could not frame a message is not worth
    // an immediate retry.  send_goodbye_and_close() always ends the connection
    // -- the goodbye's write callback closes it, and a goodbye that cannot be
    // built or addressed closes it directly -- so nothing is left established
    // with its read unarmed.
    send_error_v1("", ERR_BAD_FRAME, detail);
    send_goodbye_and_close("bad frame: " + detail, false);
}

void
OutboundConnectionManager::on_established_read(uint64_t gen,
                                               const boost::system::error_code& ec,
                                               std::size_t /*n*/)
{
    // A read left over from a connection that has been replaced must not close
    // the socket of the attempt that replaced it (finish_close() closes
    // whatever socket_ is at the time).
    //
    // Unlike the handshake handlers, an aborted read is not ignored here: the
    // paths that close the socket for their own reasons (the owner's stop() and
    // close_with_goodbye()) have set stopped_ and are caught above, so a read
    // cancelled past that point is one the owner must be told has ended (the
    // established connection also has a caller that may close the socket it was
    // handed).
    if (stopped_ || !is_current_attempt(gen))
        return;

    if (ec == boost::asio::error::not_found) {
        // async_read_until reports not_found when the streambuf reached its
        // maximum without a delimiter: a peer sent a line longer than the
        // maximum frame size without an LF.  That is a framing violation, not
        // a socket error, so it takes the error_v1 plus goodbye path.
        abort_framing_failure(
            "line exceeds the maximum frame size of "
            + std::to_string(kMaxFrameSize) + " bytes without a terminating LF");
        return;
    }

    if (ec) {
        Log::info() << "outbound connection manager: established read error: " << ec.message();
        cancel_discovery_timer();
        // The peer closed the connection (EOF) or the socket broke.  Close
        // our side and tell the owner, so it drops this connection and frees
        // the capacity it held.  No frame can be expected to land, so none is
        // attempted.
        finish_close("connection closed by peer: " + ec.message());
        return;
    }

    // Extract the line from the streambuf.
    std::istream is(&read_buf_);
    std::string line;
    if (!std::getline(is, line)) {
        start_established_read();
        return;
    }

    // Strip trailing CR.
    if (!line.empty() && line.back() == '\r')
        line.pop_back();

    // Trace-log the incoming message.
    {
        const std::string peer_str = current_candidate_
            ? dqvn::format_address_port(
                  current_candidate_->first.address.to_string(),
                  current_candidate_->first.port)
            : std::string();
        dqvn::trace_incoming(peer_str, line);
    }

    // Dispatch by type.  The dispatch runs the owner's callbacks -- the
    // disconnect handler, the relay callback -- and any of them may end this
    // connection, stop the manager, or start a new pass on it, so what the
    // dispatch left behind is what decides whether this read is re-armed.
    dispatch_established(line);

    // Do not re-arm the read when the connection this read belongs to is no
    // longer the one the manager is on:
    //   - a goodbye_v1 is in flight (closing_), so the socket is about to go;
    //   - a teardown ran (stopped_);
    //   - a callback above started a new pass, which replaced this connection
    //     and armed its own read (the generation); re-arming here would put a
    //     second read on the new attempt's socket, and the two would race for
    //     the peer's hello.
    if (closing_ || stopped_ || !established_ || !is_current_attempt(gen))
        return;

    // Re-arm for the next message.
    start_established_read();
}

void
OutboundConnectionManager::dispatch_established(const std::string& line)
{
    // Deserialize the message and dispatch by type.  When deserialization
    // fails we may still be able to extract the msgId from the raw JSON
    // frame, which we then use as inResponseTo so the peer can correlate
    // the error to the offending message.
    std::unique_ptr<Message> msg;
    try {
        msg = std::make_unique<Message>(Message::deserialize(line));
    } catch (const ProtocolException& e) {
        Log::warn() << "outbound connection manager: bad frame in established: "
                     << sanitize_utf8(e.what());
        if (e.error() == ERR_BAD_FRAME) {
            // The outer frame did not parse (protocol.md, "Framing").  It is a
            // connection-level fault, so it takes the same path as an
            // oversized frame: an error_v1 with an empty inResponseTo, a
            // goodbye_v1 that does not invite a reconnect, and a close at the
            // manager's established-read layer.
            abort_framing_failure(e.what());
            return;
        }
        // Try to extract msgId from the raw JSON.  Any other ProtocolException
        // means the frame parsed (the error is semantic, not syntactic), so
        // msgId should be available.
        std::string msg_id;
        try {
            // note: no need to use parse_rejecting_duplicate_keys() here,
            // this is just for error reporting and error_v1 correlation
            const nlohmann::json j = nlohmann::json::parse(line);
            if (j.contains("msgId") && j["msgId"].is_string())
                msg_id = j["msgId"].get<std::string>();
        } catch (...) {}
        send_error_v1(msg_id, e.error_num(), e.what());
        send_goodbye_and_close("bad frame: protocol error", true, msg_id);
        return;
    } catch (const std::exception& e) {
        Log::warn() << "outbound connection manager: bad frame in established: "
                     << e.what();
        // For a generic exception (e.g. an unexpected std::runtime_error
        // from a lower layer) the JSON may or may not be parseable; try
        // to extract msgId either way.
        std::string msg_id;
        try {
            // note: no need to use parse_rejecting_duplicate_keys() here,
            // this is just for error reporting and error_v1 correlation
            const nlohmann::json j = nlohmann::json::parse(line);
            if (j.contains("msgId") && j["msgId"].is_string())
                msg_id = j["msgId"].get<std::string>();
        } catch (...) {}
        send_error_v1(msg_id, ERR_INTERNAL, e.what());
        send_goodbye_and_close("bad frame: internal error", true, msg_id);
        return;
    }

    const std::string& msg_type = msg->header().msgType;

    // Validate the incoming message using the peer's public key stored
    // during the hello handshake.  In established state the key must be
    // present; if it is missing, send an internal error rather than
    // silently skipping validation.
    if (remote_pubkey_pem_.empty()) {
        Log::error() << "outbound connection manager: "
                     << "no peer public key available in established state";
        send_error_v1(msg->header().msgId,
                      ERR_INTERNAL,
                      "no peer public key available");
        send_goodbye_and_close("no peer public key", true,
                               msg->header().msgId);
        return;
    }

    // A message must come from the peer on this connection, with one
    // exception: a node-to-node link carries broadcast and source-routed
    // messages relayed from a third party, whose src names that originator
    // rather than the relaying node.  Being relayable is a property of the
    // message's semantics -- only a one-hop message is addressed to the peer
    // at the other end -- so only those are held to its identity.  A
    // connection with a client at either end is never a relay path and stays
    // strict for every message.
    const bool node_to_node = (type_ == ConnectionType::node)
                              && (remote_type_ == ConnectionType::node);
    const bool one_hop =
        msg->payload().semantics() == MessageSemantics::one_hop;
    const bool from_peer = msg->header().src == remote_id_;
    if (!from_peer && (!node_to_node || one_hop)) {
        Log::warn() << "outbound connection manager: "
                    << "message src \"" << msg->header().src
                    << "\" is not the peer on this connection (\""
                    << remote_id_ << "\")";
        send_error_v1(msg->header().msgId,
                      ERR_SRC_MISMATCH,
                      "message src \"" + msg->header().src
                          + "\" is not the identity of the peer on this "
                          "connection");
        return;
    }

    // A relayed message must not claim this component as its originator.  A
    // relayable type may name a third party in src, but it may not name us: we
    // did not originate the frame, and accepting it would let the peer
    // attribute forged data to this component.  Accepted and relayed onward,
    // it would also be classified by send_message() as locally originated and
    // subject to the locally-originated seenBy and clock rules.  The code is
    // ERR_SRC_MISMATCH: src is a valid id, just not a legitimate one for this
    // path.  The link stays, since the peer may be honestly relaying a forged
    // frame, and the check runs before validation so the unverified path is
    // never considered.  The key resolver below also knows the local id, as a
    // second layer.
    if (!from_peer && state_ != nullptr
            && msg->header().src == state_->id()) {
        Log::warn() << "outbound connection manager: refusing relayed "
                    << msg_type << " " << msg->header().msgId
                    << " that claims this component's own id as its src";
        send_error_v1(msg->header().msgId,
                      ERR_SRC_MISMATCH,
                      "relayed message src \"" + msg->header().src
                          + "\" is this component's own identity");
        return;
    }

    // A message's seenBy must end with the peer that handed it to us; a
    // message whose last hop is someone else -- or whose seenBy was stripped --
    // cannot be attributed to the connection it arrived on and is refused.
    // remote_id_ is that peer, established by its hello.  A hello is not
    // relayed, so only the established dispatch checks this.
    try {
        if (from_peer) {
            const crypto::Ed25519KeyPair peer_key =
                crypto::Ed25519KeyPair::load_public_key_pem(
                    remote_pubkey_pem_);
            msg->validate_incoming(peer_key, state_->id(), maxClockSkew_, remote_id_);
        } else {
            // Relayed through a node-to-node link: the signature is the
            // originator's, so verify it with the originator's own key.
            const std::optional<std::string> originator_key =
                originator_pubkey(msg->header().src);
            if (originator_key) {
                const crypto::Ed25519KeyPair key =
                    crypto::Ed25519KeyPair::load_public_key_pem(
                        *originator_key);
                msg->validate_incoming(key, state_->id(), maxClockSkew_, remote_id_);
            } else {
                // No key for this originator, so the signature cannot be
                // checked at all.  Accept the message on the strength of the
                // relaying peer, which is assumed to have verified it before
                // forwarding: check everything else about it.
                Log::info() << "outbound connection manager: no public key for "
                            << "originator \"" << msg->header().src
                            << "\"; accepting the message relayed by "
                            << remote_id_ << " unverified";
                msg->validate_without_signature(state_->id(), maxClockSkew_, remote_id_);
            }
        }
    } catch (const ProtocolException& e) {
        Log::warn() << "outbound connection manager: "
                    << "message validation failed: " << e.what();
        send_error_v1(msg->header().msgId,
                      e.error_num(), e.what());
        send_goodbye_and_close(
            "message validation failed: " + std::string(e.what()),
            true, msg->header().msgId);
        return;
    } catch (const std::exception& e) {
        Log::warn() << "outbound connection manager: "
                    << "message validation error: " << e.what();
        send_error_v1(msg->header().msgId,
                      ERR_INTERNAL, e.what());
        send_goodbye_and_close("message validation error: "
                               + std::string(e.what()),
                               true, msg->header().msgId);
        return;
    }

    // Refuse a duplicate or replay: a msgId or nonce the component has already
    // accepted must not be processed or relayed a second time.  The history
    // belongs to the component (state_->message_history()), so a repeat that
    // arrives on another connection is refused as well.  An error_v1 is a reply
    // and must never be answered with an error_v1 (each reply is a fresh
    // message and the two nodes would spin), so a repeated one is dropped
    // quietly instead of answered.
    if (state_ != nullptr) {
        try {
            msg->remember_as_seen(state_->message_history());
        } catch (const ProtocolException& e) {
            if (msg_type == "error_v1") {
                Log::warn() << "outbound connection manager: ignoring duplicate error_v1: " << e.what();
                return;
            }
            Log::warn() << "outbound connection manager: duplicate message refused: " << e.what();
            send_error_v1(msg->header().msgId, e.error_num(), e.what());
            return;
        }
    }

    // A message that already names this component has come back around: that is a routing loop, and loops are not
    // allowed.  Drop it rather than handling or relaying it.  Message history catches a repeated msgId or nonce
    // above, but this check is explicit and still works when history is disabled.
    if (state_ != nullptr && msg->has_seen(state_->id())) {
        Log::warn() << "outbound connection manager: dropping " << msg_type << " " << msg->header().msgId
                    << " from " << msg->header().src << ": routing loop (seenBy already names this component)";
        return;
    }

    // A valid message from the peer resets the keepalive idle timer.
    const int64_t now = dqvn::now();
    keepalive_.notify_received(now);

    // log incoming
    if (msg_type == "pong_v1" || msg_type == "ping_v1") {
        Log::trace() << "outbound connection manager: recevied " << msg_type << " from " << msg->header().src;
    } else {
        Log::debug() << "outbound connection manager: recevied " << msg_type << " from " << msg->header().src;
    }

    if (msg_type == "nodeDiscoveryResp_v1") {
        HandlerFailure failure;
        if (run_message_handler(
                "outbound connection manager: error handling " + msg_type,
                this,
                &OutboundConnectionManager::handle_nodeDiscoveryResp,
                *msg,
                failure)) {
            send_error_v1(msg->header().msgId,
                          failure.error_num,
                          "error handling " + msg_type + ": " + failure.message);
        }
    } else if (msg_type == "ping_v1") {
        const auto& ping = static_cast<const PingPayload&>(msg->payload());
        keepalive_.on_ping_received(now, ping.id);
        // Building and sending the reply can throw (see send_hello()); this is
        // an io handler, so the failure is contained here.  The peer's ping
        // simply goes unanswered, which its own keepalive reports.
        try {
            auto pong = std::make_unique<PongPayload>();
            pong->id = ping.id;
            Message resp(std::move(pong), *state_, remote_id_, now + 30);
            send_message(resp);
        } catch (const std::exception& e) {
            Log::error() << "outbound connection manager: failed to answer "
                            "ping_v1 from " << remote_id_ << ": " << e.what();
        }
    } else if (msg_type == "pong_v1") {
        const auto& pong = static_cast<const PongPayload&>(msg->payload());
        if (!keepalive_.on_pong_received(pong.id)) {
            Log::warn() << "outbound connection manager: unexpected pong id " << pong.id << ", closing";
            send_goodbye_and_close("unexpected pong id", true, msg->header().msgId);
            return;
        }
    } else if (msg_type == "goodbye_v1") {
        const auto& gb = static_cast<const GoodbyePayload&>(msg->payload());
        Log::info() << "outbound connection manager: "
                    << "received goodbye_v1 from " << remote_id_
                    << " (origin=" << gb.origin
                    << ", reason=\"" << gb.reason
                    << "\", shouldReconnect="
                    << (gb.shouldReconnect ? "true" : "false")
                    << ")";
        closing_ = true;
        cancel_keepalive_timer();
        cancel_discovery_timer();
        finish_close("received goodbye_v1 from " + remote_id_);
    } else if (msg_type == "subscribeResp_v1") {
        handle_subscribe_resp(*msg);
    } else if (msg_type == "qso_v1" || msg_type == "qsl_v1") {
        // QSO submissions and QSL notices are flooded across the node mesh:
        // a node that receives one relays it onward to its other node
        // connections so the whole network sees it.  This link was dialed
        // rather than accepted, but it is still a node-to-node link and
        // relays the same way.  Local handling is not implemented yet.
        Log::info() << "outbound connection manager: relaying " << msg_type
                    << " from " << msg->header().src;
        if (relay_callback_) {
            // The relay is the owner's code (it fans the message out to other
            // connections), and it runs inside this io handler: whatever it
            // throws must not reach the event loop.  The message is not
            // relayed, which is all a failure here can mean.
            try {
                relay_callback_(*msg);
            } catch (const std::exception& e) {
                Log::error() << "outbound connection manager: relaying "
                             << msg_type << " " << msg->header().msgId
                             << " failed: " << e.what();
            }
        }
    } else if (msg_type == "error_v1") {
        const auto& e = static_cast<const ErrorPayload&>(msg->payload());
        Log::warn() << "outbound connection manager: received error_v1 from " << e.origin
                    << "(via " << remote_id_ << ")"
                    << " (inResponseTo=\"" << e.inResponseTo << "\""
                    << ", errorNum=" << e.errorNum
                    << ", errorMsg=\"" << e.errorMsg << "\")";
        // TODO: source route
    } else {
        Log::warn() << "outbound connection manager: **unhandled** " << msg_type
                    << " from " << msg->header().src;
        send_error_v1(msg->header().msgId,
                      ERR_UNKNOWN_MSG_TYPE,
                      "unrecognized message type: " + msg_type);
    }
}

void
OutboundConnectionManager::handle_nodeDiscoveryResp(const Message& msg)
{
    // Decode and parse the payload.  The message layer has already decoded and
    // parsed these same bytes and checked the payload's semantics before the
    // dispatch, so a failure here is not a bad payload the peer sent: it can
    // only come from an internal fault (allocation, the base64 or JSON
    // machinery itself), which the dispatcher reports as ERR_INTERNAL.  That
    // is why this handler throws no ProtocolException of its own: there is no
    // payload check it can fail that validate() has not already made.
    const std::string payload_json_str = [&]() {
        const std::vector<uint8_t> bytes = Base64::decode(msg.header().payload);
        return Bytes::to_string(bytes);
    }();

    NodeDiscoveryRespPayload resp;
    resp.from_json(nlohmann::json::parse(payload_json_str));

    int added = 0;
    for (const NodeInfo& node : resp.nodes) {
        if (node.listeningOn.empty()) {
            // No address known; store as identity-only if we have an id.
            if (!node.id.empty()) {
                if (cache_.add_identity(network_, node.id,
                                        node.publicKey,
                                        node.userAgent,
                                        node.comment))
                    ++added;
            }
            continue;
        }

        // Parse each listening address and add the peer.
        for (const std::string& addr_str : node.listeningOn) {
            const std::optional<Peer> parsed = parse_advertise_addr(addr_str);
            if (!parsed) {
                Log::warn() << "outbound connection manager: "
                            << "discovery resp has unparseable address \""
                            << addr_str << "\", skipping";
                continue;
            }
            const Peer peer = *parsed;

            // Merge the entry rather than adding it: a peer we already have
            // from an IRC nick, a DNS seed or a fallback seed is cached with
            // no identity at all, and the id and key this response names for
            // its address are what a later dial holds that peer to.  Adding it
            // and skipping the fields when it is already cached (which is what
            // this used to do) left such a peer permanently anonymous.  A
            // claim that contradicts what the cache already holds is logged as
            // a warning by the cache and is not applied.
            if (cache_.add_with_identity(network_, peer, node.id,
                                         node.publicKey, node.userAgent,
                                         node.comment))
                ++added;
        }
    }

    Log::debug() << "outbound connection manager: " << added << " new peers from nodeDiscoveryResp";

    // The merge is done, so an owner that acts on the answer sees the cache in
    // the state the response left it.  This runs inside the read handler that
    // dispatched the message, so what it throws must not reach the event loop:
    // the response is merged and the owner is not told, which is all a failure
    // here can mean.
    if (node_discovery_resp_handler_) {
        try {
            node_discovery_resp_handler_(resp.nodes);
        } catch (const std::exception& e) {
            Log::error() << "outbound connection manager: the owner's "
                            "nodeDiscoveryResp handler threw: " << e.what();
        }
    }
}

void
OutboundConnectionManager::handle_subscribe_resp(const Message& msg)
{
    const auto& resp = static_cast<const SubscribeRespPayload&>(msg.payload());

    // The request a subscribeResp_v1 confirms is the most recent subscribeReq_v1
    // sent over this connection, whose pattern list send_message() recorded.
    // A response can arrive with no request on record -- nothing in the protocol
    // obliges the peer to have answered one -- and every pattern it confirms
    // then counts as unrequested.  Deduplicate both sides: the protocol carries
    // lists, and a repeated pattern says nothing more than one occurrence does.
    const std::set<std::string> requested(requested_subscribe_patterns_.begin(),
                                          requested_subscribe_patterns_.end());
    const std::set<std::string> confirmed(resp.callsigns.begin(),
                                          resp.callsigns.end());

    // Patterns the peer confirms that this component never asked for.
    std::vector<std::string> extra;
    for (const std::string& pattern : confirmed) {
        if (requested.find(pattern) == requested.end())
            extra.push_back(pattern);
    }

    // Patterns this component asked for that the peer did not confirm.
    std::vector<std::string> missing;
    for (const std::string& pattern : requested) {
        if (confirmed.find(pattern) == confirmed.end())
            missing.push_back(pattern);
    }

    if (requested.empty()) {
        // No request to compare against: the peer confirmed a subscription set
        // this component never asked for.  Reported once with that context
        // rather than as a list of unrequested patterns.
        Log::warn() << "outbound connection manager: subscribeResp_v1 from "
                    << remote_id_ << " confirms " << confirmed.size()
                    << " pattern(s) with no subscribeReq_v1 on record on this "
                    << "connection: " << join_patterns(extra);
        return;
    }

    if (extra.empty() && missing.empty()) {
        // Every requested pattern is confirmed: the subscribe request as a
        // whole succeeded.
        Log::info() << "outbound connection manager: " << remote_id_
                    << " confirmed the subscription to " << requested.size()
                    << " pattern(s): " << join_patterns(requested);
        return;
    }

    if (!extra.empty()) {
        Log::warn() << "outbound connection manager: subscribeResp_v1 from "
                    << remote_id_ << " confirmed " << extra.size()
                    << " pattern(s) that were not requested: "
                    << join_patterns(extra);
    }

    if (!missing.empty()) {
        Log::error() << "outbound connection manager: subscribeResp_v1 from "
                     << remote_id_ << " did not confirm " << missing.size()
                     << " requested pattern(s): " << join_patterns(missing);
    }
}

void
OutboundConnectionManager::send_error_v1(const std::string& in_response_to,
                                          int error_num,
                                          const std::string& error_msg)
{
    // A frame is addressed to the peer, so reply only once the hello has named an identity this component
    // can address.  Before that `dest` would be empty; an id that is not valid component id syntax (a hello
    // that named one, say) is no better: it is attacker-supplied and must never be written as a frame's
    // destination.  In either case the error is logged and the frame is suppressed.
    if (!is_valid_id(remote_id_)) {
        Log::warn() << "outbound connection manager: suppressing error_v1 (err=" << error_num << " \""
                    << sanitize_utf8(error_msg) << "\"): peer id "
                    << (remote_id_.empty() ? std::string("not yet known")
                                           : "\"" + remote_id_ + "\" is not a valid component id");
        return;
    }

    // The peer's msgId is only echoed when it is a valid message id; see
    // safe_in_response_to().  A dropped value is logged here, since the peer
    // loses the correlation and the log is the only place it appears.
    const std::string correlated_id = safe_in_response_to(in_response_to);
    if (correlated_id != in_response_to) {
        Log::warn() << "outbound connection manager: dropping malformed inResponseTo msgId for error_v1 (err="
                    << error_num << ")";
    }

    auto payload = std::make_unique<ErrorPayload>();
    payload->origin = state_->id();
    payload->inResponseTo = correlated_id;
    payload->errorNum = error_num;
    payload->errorMsg = sanitize_utf8(error_msg);

    const auto now = dqvn::now();

    try {
        Message msg(std::move(payload), *state_, remote_id_, now + 30);

        Log::info() << "outbound connection manager: sending error_v1 (err="
                    << error_num << " \"" << sanitize_utf8(error_msg)
                    << "\") in response to " << correlated_id;

        send_message(msg);
    } catch (const std::exception& e) {
        Log::error() << "outbound connection manager: "
                     << "failed to send error_v1: " << e.what();
    }
}

void
OutboundConnectionManager::send_goodbye_and_close(
    const std::string& reason,
    bool shouldReconnect,
    const std::string& in_response_to)
{
    // A goodbye is addressed to the peer, so it can only be sent once the hello has established that identity.
    // Before then `dest` would be empty and there is no id for inResponseTo: log the reason and close without a
    // frame, rather than writing one with a bogus destination.
    if (remote_id_.empty()) {
        Log::warn() << "outbound connection manager: suppressing goodbye_v1 (reason=\"" << sanitize_utf8(reason)
                    << "\"): peer id not yet known";
        closing_ = true;
        cancel_discovery_timer();
        cancel_keepalive_timer();
        finish_close(reason);
        return;
    }

    // As in send_error_v1(): echo the peer's msgId only when it is valid.
    const std::string correlated_id = safe_in_response_to(in_response_to);
    if (correlated_id != in_response_to) {
        Log::warn() << "outbound connection manager: dropping malformed inResponseTo msgId for goodbye_v1"
                    << " (reason=\"" << sanitize_utf8(reason) << "\")";
    }

    Log::info() << "outbound connection manager: sending goodbye_v1"
                << " (shouldReconnect=" << (shouldReconnect ? "true" : "false")
                << ", reason=\"" << sanitize_utf8(reason) << "\")"
                << (correlated_id.empty()
                        ? "" : " in response to " + correlated_id);

    auto payload = std::make_unique<GoodbyePayload>();
    payload->origin = state_->id();
    payload->inResponseTo = correlated_id;
    payload->reason = sanitize_utf8(reason);
    payload->shouldReconnect = shouldReconnect;

    const auto now = dqvn::now();

    closing_ = true;
    cancel_discovery_timer();
    cancel_keepalive_timer();

    try {
        Message msg(std::move(payload), *state_, remote_id_, now + 30);

        // Queue the goodbye and close the connection once it has been written,
        // so the frame reaches the wire (or fails) before the socket goes.
        // The callback runs either way, so the connection is always torn down.
        auto self = shared_from_this();
        const uint64_t gen = attempt_gen_;
        send_message(msg,
                     [this, self, gen, reason](const boost::system::error_code& ec,
                                               std::size_t /*n*/) {
                         if (ec) {
                             Log::debug()
                                 << "outbound connection manager: goodbye_v1 "
                                    "not written: " << ec.message();
                         }
                         // A goodbye written for a connection that has since
                         // been replaced must not close the socket that
                         // replaced it: finish_close() shuts down whatever
                         // socket_ is when it runs.  Only the generation says
                         // that: stop() and close_with_goodbye(), the owner's
                         // own teardown, set stopped_ before queueing this
                         // goodbye, and closing the socket is exactly what they
                         // are waiting for.
                         if (!is_current_attempt(gen))
                             return;
                         finish_close(reason);
                     });
        return;
    } catch (const std::exception& e) {
        Log::error() << "outbound connection manager: "
                     << "failed to serialize/send goodbye_v1: " << e.what();
    }

    // The goodbye could not be built: tear the connection down without one.
    finish_close(reason);
}

void
OutboundConnectionManager::finish_close(const std::string& reason)
{
    // Drop anything still queued for the socket; a frame already being
    // written completes on its own.
    writes_->clear();

    // The bytes of this connection's stream go with it.  The connection is
    // over, so what the peer sent and the read loop did not consume means
    // nothing to anyone; dropping it here keeps the buffer's contents tied to
    // the connection they came from rather than to whatever attempt follows
    // (try_next() drains it again for that reason).
    read_buf_.consume(read_buf_.size());

    // A connection that discarded frames had a peer that stopped reading.
    if (writes_->discarded() > 0) {
        Log::warn() << "outbound connection manager: connection to "
                    << (remote_id_.empty() ? std::string("(unknown)")
                                           : remote_id_)
                    << " closed with " << writes_->discarded()
                    << " frames discarded (peer was not reading)";
    }

    boost::system::error_code close_ec;
    if (socket_) {
        // Shut down before closing.  Windows treats a close on a socket with a pending receive -- the
        // established-state read loop leaves one armed -- as an abort, and sends a RST.  A reset discards data the
        // peer has not read yet, including the goodbye_v1 just written, so the peer sees a connection reset
        // instead of the frame and then end-of-stream.  shutdown() sends a FIN after the queued bytes and
        // completes the pending receive; the inbound PeerConnection::close() uses this same order for the same
        // reason.
        (void)socket_->shutdown(boost::asio::ip::tcp::socket::shutdown_both,
                                close_ec);
        socket_->close(close_ec);
        socket_.reset();
    }

    // If this close was the manager's own decision (a protocol error, say),
    // the owner has not been told; report it.  When stop()/close_with_goodbye()
    // initiated the close the notification is already suppressed.
    notify_disconnected(reason);
}

void
OutboundConnectionManager::send_message(const Message& msg,
                                          dqvn::WriteQueue::WriteCallback on_write)
{
    // A send before start() is an internal error: there is no component
    // identity to validate against.  Stop rather than put an unvalidated frame
    // on a socket.
    if (state_ == nullptr) {
        Log::fatal() << "outbound connection manager: send_message() called before start()";
        Log::flush();
        std::_Exit(EXIT_FAILURE);
    }

    const std::string& msg_type = msg.header().msgType;
    const std::string peer_str = current_candidate_
        ? dqvn::format_address_port(current_candidate_->first.address.to_string(),
                                    current_candidate_->first.port)
        : std::string("(unknown)");

    // Resolve the key the signature must verify against.  For a locally originated message that is this
    // component's own key; for a relayed one it is the originator's key when this component knows it, and nullptr
    // (signature presence only) when it does not.
    //
    // The loaded key lives in a local optional so its address stays valid for the validation call below.
    std::optional<crypto::Ed25519KeyPair> loaded_originator_key;
    const crypto::KeyPair* signing_key = nullptr;
    if (msg.header().src == state_->id()) {
        signing_key = state_->keypair().get();
    } else {
        const std::string& originator_id = msg.header().src;
        const std::optional<std::string> pem = originator_pubkey(originator_id);
        if (pem) {
            try {
                loaded_originator_key.emplace(crypto::Ed25519KeyPair::load_public_key_pem(*pem));
            } catch (const std::exception& e) {
                // A cached key that cannot be parsed is corrupt state: drop the identity (keeping its address),
                // then stop.  Sending with an unverifiable key would let a bad frame through.
                Log::error() << "outbound connection manager: cached public key for "
                             << originator_id << " cannot be parsed: " << e.what();
                if (originator_key_invalid_handler_) {
                    originator_key_invalid_handler_(originator_id);
                } else if (dqvn::identity_type(originator_id) == ConnectionType::node) {
                    cache_.demote_identity(network_, originator_id);
                }
                state_->fatal_error("cached public key for originator " + originator_id
                                        + " cannot be parsed: " + e.what());
            }
            signing_key = &*loaded_originator_key;
        }
    }

    // Validate before serializing or touching any connection state: a frame that fails validation must never reach
    // the trace log, the write queue, or the bookkeeping below.  The failure is fatal by design -- see
    // docs/oubound_validation.md -- so it cannot be swallowed by a caller's catch.
    try {
        msg.validate_outgoing(state_->id(), signing_key, maxClockSkew_);

        // The frame-level rules cannot see which peer this connection is
        // talking to; a one-hop message must be addressed to that peer (with
        // the greeting's "*" when it is not known yet).  This is the second
        // layer the dest rule needs, and a failure is as fatal as the rest of
        // this validation: the frame cannot reach the component it names.
        msg.validate_dest_to_peer(remote_id_);
    } catch (const ProtocolException& e) {
        std::ostringstream diag;
        diag << "outbound message failed validation (component " << state_->id() << ", peer " << peer_str
             << " (" << (remote_id_.empty() ? std::string("(unknown)") : remote_id_) << "), connection type "
             << (type_ == ConnectionType::node ? "node" : "client") << "): msgType=" << msg.header().msgType
             << " msgId=" << msg.header().msgId << " src=" << msg.header().src << " dest=" << msg.header().dest
             << " ttl=" << msg.header().ttl << ": " << e.what();
        state_->fatal_error(diag.str());
    }

    // Everything from here on serializes the frame (here and in the trace
    // log), and serializing throws on a string field that is not valid UTF-8:
    // a peer's relayed payload, say, carries text this component did not write.
    // send_message() is called from io handlers all over this class and from
    // the node's relay path, and an exception escaping a handler unwinds the
    // io_context, so a frame that cannot be serialized is dropped here instead.
    // The validation above is deliberately outside this: a frame this component
    // cannot stand behind is fatal, not something to swallow.
    try {
        std::string wire = msg.serialize();

        if (msg_type == "ping_v1") {
            const auto& ping = static_cast<const PingPayload&>(msg.payload());
            Log::trace() << "outbound connection manager: sending ping id=" << ping.id
                << " to " << peer_str << " (" << remote_id_ << ")";
        } else if (msg_type == "pong_v1") {
            const auto& pong = static_cast<const PongPayload&>(msg.payload());
            Log::trace() << "outbound connection manager: sending pong id=" << pong.id
                << " to " << peer_str << " (" << remote_id_ << ")";
        } else {
            Log::debug() << "outbound connection manager: sending " << msg_type << " to " << peer_str
                         << " (" << remote_id_ << ")";
        }

        dqvn::trace_outgoing(peer_str + " (" + remote_id_ + ")", msg);

        // A subscribeReq_v1 sent over this connection defines what a later
        // subscribeResp_v1 is compared against (see handle_subscribe_resp): the
        // response names no request, so the pattern list is remembered here and
        // replaced by each new request.
        if (msg_type == "subscribeReq_v1") {
            const auto& sub = static_cast<const SubscribeReqPayload&>(msg.payload());
            requested_subscribe_patterns_ = sub.callsigns;
        }

        // Frames go through the write queue: it writes one at a time, in order,
        // and holds each frame until its write completes.  The manager sends from
        // several places -- a relay, a keepalive ping, a discovery request, an
        // error, a goodbye -- and Boost.Asio permits only one write on a socket at
        // a time.  A frame queued for a socket that has gone is dropped, with
        // `on_write` invoked with the error.
        // The frame is moved and the callback is copied: the queue takes both
        // by value, and the catch below has to be able to call the callback
        // even if enqueueing throws, so it must not be the copy that was moved
        // from.
        writes_->send(socket_, std::move(wire), on_write);
    } catch (const std::exception& e) {
        Log::error() << "outbound connection manager: could not send "
                     << msg_type << " " << msg.header().msgId << " to "
                     << peer_str << " (" << remote_id_ << "): " << e.what();

        // The frame will not be written, so a caller waiting on it is told so,
        // exactly as a frame the queue drops is: a goodbye's teardown runs from
        // that callback.
        if (on_write)
            on_write(boost::asio::error::operation_aborted, 0);
    }
}

std::string
OutboundConnectionManager::parse_hello_response(const std::string& line)
{
    // Parse the incoming Message frame.  A frame that does not parse has no
    // id to answer, and Message::deserialize() already named the framing or
    // decode error with a ProtocolException; it propagates to the caller,
    // which logs it and closes the attempt without a frame.
    const Message msg = Message::deserialize(line);

    // From here on the frame is well formed, so its msgId can correlate the
    // error_v1 a refused hello is answered with (see on_message_read).
    hello_msg_id_ = msg.header().msgId;

    const std::string& msg_type = msg.header().msgType;

    // Accept both nodeHello_v1 and clientHello_v1.  A different message type
    // is not a hello at all: it has no payload id this side will read, so the
    // peer cannot be addressed and the refusal is reported only in the log.
    if (msg_type != "nodeHello_v1" && msg_type != "clientHello_v1") {
        throw ProtocolException(ERR_ID_TYPE_MISMATCH,
            "expected hello, got " + msg_type);
    }

    // Record what the peer is: with this manager's own type it decides
    // whether the connection is node-to-node, and so whether a relayed
    // message (src naming a third-party originator) may arrive on it.
    remote_type_ = (msg_type == "nodeHello_v1") ? ConnectionType::node
                                                : ConnectionType::client;

    // Decode the payload.
    const std::string payload_json_str = [&]() {
        const std::vector<uint8_t> bytes = Base64::decode(msg.header().payload);
        return Bytes::to_string(bytes);
    }();

    const nlohmann::json payload = nlohmann::json::parse(payload_json_str);
    const std::string remote_id = payload.at("id").get<std::string>();

    // Set remote_id_ early so it's available for send_error_v1() if a
    // ProtocolException is thrown later in this function (e.g. on pubkey
    // mismatch).  fail_attempt() clears it on cleanup.
    remote_id_ = remote_id;

    // A hello carries its identity twice: the payload's "id" and the frame
    // header's "src".  They must name the same component.  A hello that
    // claims two identities has no single identity to trust, and the two ends
    // of a connection must not read the id from different fields.
    const std::string& header_src = msg.header().src;
    if (remote_id != header_src) {
        throw ProtocolException(ERR_ID_INVALID,
            "hello payload id \"" + remote_id
            + "\" does not match header src \"" + header_src + "\"");
    }

    // An id that is not a valid component id at all is refused as malformed;
    // a valid id that names the other kind of component is a type mismatch.
    // The inbound node path draws the same distinction, so a peer sees one
    // error number per rule whichever end refuses it.
    if (!is_valid_id(remote_id)) {
        throw ProtocolException(ERR_ID_INVALID,
            "hello carries id \"" + remote_id
            + "\", which is not a valid component id");
    }

    // The id's namespace must match the hello type: a nodeHello_v1 names a
    // node and a clientHello_v1 names a client.  Without this a client could
    // present a node's id (or a node a client's id) and have it filed in the
    // other kind's cache.
    if (msg_type == "nodeHello_v1") {
        if (!is_valid_node_id(remote_id)) {
            throw ProtocolException(ERR_ID_TYPE_MISMATCH,
                "nodeHello_v1 carries id \"" + remote_id
                + "\", which names a client, not a node");
        }
    } else if (!is_valid_client_id(remote_id)) {
        throw ProtocolException(ERR_ID_TYPE_MISMATCH,
            "clientHello_v1 carries id \"" + remote_id
            + "\", which names a node, not a client");
    }

    // This manager only ever dials a node: both a node and a client dial a
    // node, and a node answers with nodeHello_v1.  A peer that answers with
    // clientHello_v1 is not the kind of component this connection is for.
    if (msg_type == "clientHello_v1") {
        throw ProtocolException(ERR_ID_TYPE_MISMATCH,
            "dialed peer answered with clientHello_v1 (id \"" + remote_id
            + "\"); this manager dials nodes");
    }

    Log::debug() << "outbound connection manager: hello from " << remote_id;

    // Extract the peer's public key from the payload.  All hellos are signed,
    // so a public key must be present.
    const std::string pubkey_pem = [&]() -> std::string {
        if (!payload.contains("publicKey") || payload["publicKey"].is_null())
            return std::string();
        return payload["publicKey"].get<std::string>();
    }();

    if (pubkey_pem.empty()) {
        // The payload's own validate() refuses this too; checking here names
        // the problem before the network checks below can report something
        // else first.
        throw ProtocolException(ERR_PAYLOAD_INVALID,
            "hello from " + remote_id + " has no publicKey");
    }

    // Extract the peer's descriptive comment and user agent, both optional.
    const std::string remote_comment = [&]() -> std::string {
        if (!payload.contains("comment") || payload["comment"].is_null())
            return std::string();
        return payload["comment"].get<std::string>();
    }();

    const std::string remote_userAgent = [&]() -> std::string {
        if (!payload.contains("userAgent") || payload["userAgent"].is_null())
            return std::string();
        return payload["userAgent"].get<std::string>();
    }();

    // Validate the message (signature, timestamps, payload semantics) before
    // any of its contents is compared against the local network parameters.
    // The presented key is loaded first and on its own, so a malformed or
    // non-Ed25519 PEM is reported as the payload error it is (108) and does
    // not escape as an unnumbered loader exception.  Everything
    // msg.validate_incoming() throws already carries the code for the rule it
    // broke -- signature 107, payload semantics 108, timestamps and clock 102-105
    // -- and must keep it: converting those to one code would tell the peer
    // nothing about which check refused it.  Validating first also means
    // NodeHelloPayload::validate() has already refused a missing or malformed
    // networkParams as a payload error (108), so the comparison below reads a
    // well-formed object and reports only genuine differences (200), exactly as
    // the listening node does.
    const crypto::Ed25519KeyPair peer_key = load_hello_public_key(pubkey_pem,
                                                                 remote_id);
    msg.validate_incoming(peer_key, state_->id(), maxClockSkew_);

    // Network parameters validation (nodeHello_v1 only).  When the local
    // network_params_ is populated (non-empty JSON) we validate name,
    // bucketSize_min, numBuckets, and hashProfile year-range compatibility.
    // When only the network name string is known we at least verify the
    // name matches.  If nothing is configured no validation is possible.
    if (msg_type == "nodeHello_v1") {
        // networkParams is required and structurally checked by the payload
        // validator reached through validate_incoming() above, so the field is
        // present and an object here.  What remains is the comparison against
        // the local network's values.
        const nlohmann::json& peer_params = payload.at("networkParams");

        // Helper: extract a string field or return "".
        auto str_field = [](const nlohmann::json& j,
                            const char* key) -> std::string {
            const auto it = j.find(key);
            if (it == j.end() || !it->is_string())
                return std::string();
            return it->get<std::string>();
        };

        // Helper: extract an int field or return 0.
        auto int_field = [](const nlohmann::json& j,
                            const char* key) -> int {
            const auto it = j.find(key);
            if (it == j.end() || !it->is_number_integer())
                return 0;
            return it->get<int>();
        };

        if (!network_params_.empty()) {
            // -- Full parameter validation against local network_params_ --

            // 1. Network name must match.
            const std::string local_name = str_field(network_params_, "name");
            const std::string peer_name = str_field(peer_params, "name");
            if (local_name != peer_name) {
                throw ProtocolException(ERR_NETWORK_MISMATCH,
                    "network name mismatch: local=\""
                    + local_name + "\", peer=\"" + peer_name + "\"");
            }

            // 2. bucketSize_min must match.
            const int local_bucket = int_field(network_params_,
                                               "bucketSize_min");
            const int peer_bucket = int_field(peer_params, "bucketSize_min");
            if (local_bucket != peer_bucket) {
                throw ProtocolException(ERR_NETWORK_MISMATCH,
                    "bucketSize_min mismatch: local="
                    + std::to_string(local_bucket)
                    + ", peer=" + std::to_string(peer_bucket));
            }

            // 3. numBuckets must match.
            const int local_num = int_field(network_params_, "numBuckets");
            const int peer_num = int_field(peer_params, "numBuckets");
            if (local_num != peer_num) {
                throw ProtocolException(ERR_NETWORK_MISMATCH,
                    "numBuckets mismatch: local="
                    + std::to_string(local_num)
                    + ", peer=" + std::to_string(peer_num));
            }

            // 4. hashProfiles: check year-range compatibility.
            auto profiles_array = [](const nlohmann::json& j)
                -> nlohmann::json {
                const auto it = j.find("hashProfiles");
                if (it == j.end() || !it->is_array())
                    return nlohmann::json::array();
                return *it;
            };

            const nlohmann::json local_profiles = profiles_array(
                network_params_);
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
            for (const nlohmann::json& pp : peer_profiles) {
                const int ly = int_field(pp, "last_year");
                if (ly > peer_last_year)
                    peer_last_year = ly;
            }

            // If peer has additional years beyond ours, log a warning.
            if (peer_last_year > local_last_year) {
                Log::warn() << "outbound connection manager: "
                            << "peer has additional hashProfiles "
                            << "(peer last_year=" << peer_last_year
                            << ", local last_year=" << local_last_year
                            << "); continuing";
            }

            // For each of our profiles, find the overlapping peer profile
            // and check algorithm + params match.
            for (const nlohmann::json& lp : local_profiles) {
                const int l_first = int_field(lp, "first_year");
                const int l_last  = int_field(lp, "last_year");

                for (const nlohmann::json& pp : peer_profiles) {
                    const int p_first = int_field(pp, "first_year");
                    const int p_last  = int_field(pp, "last_year");

                    // Check if the year ranges overlap.
                    if (l_first > p_last || p_first > l_last)
                        continue;

                    // Overlapping years: algorithm must match.
                    const std::string local_algo = str_field(lp,
                                                             "algorithm");
                    const std::string peer_algo  = str_field(pp,
                                                             "algorithm");
                    if (local_algo != peer_algo) {
                        throw ProtocolException(ERR_NETWORK_MISMATCH,
                            "hashProfile algorithm mismatch for years "
                            + std::to_string(std::max(l_first, p_first))
                            + "-"
                            + std::to_string(std::min(l_last, p_last))
                            + ": local=\"" + local_algo
                            + "\", peer=\"" + peer_algo + "\"");
                    }

                    // Check params match.
                    const nlohmann::json local_params = [&]() {
                        const auto it = lp.find("params");
                        if (it == lp.end() || !it->is_object())
                            return nlohmann::json::object();
                        return *it;
                    }();
                    const nlohmann::json peer_params_obj = [&]() {
                        const auto it = pp.find("params");
                        if (it == pp.end() || !it->is_object())
                            return nlohmann::json::object();
                        return *it;
                    }();
                    if (local_params != peer_params_obj) {
                        throw ProtocolException(ERR_NETWORK_MISMATCH,
                            "hashProfile params mismatch for years "
                            + std::to_string(std::max(l_first, p_first))
                            + "-"
                            + std::to_string(std::min(l_last, p_last))
                            + ": local and peer params differ");
                    }
                }
            }
        } else if (!network_.empty()) {
            // No full network parameters, but we have the network name
            // string.  At minimum verify the name matches.
            const std::string peer_name = str_field(peer_params, "name");
            if (peer_name != network_) {
                throw ProtocolException(ERR_NETWORK_MISMATCH,
                    "network name mismatch: local=\"" + network_
                    + "\", peer=\"" + peer_name + "\"");
            }
        }
    }

    // Store the peer's public key for use by dispatch_established when
    // validating incoming messages after the handshake is complete.
    remote_pubkey_pem_ = pubkey_pem;

    // The id this hello presents may already be known to us even when the
    // address we dialed is not: the cache binds an id to a public key on first
    // use, and a peer presenting a known id with a different key is not that
    // node, wherever it answers from.  Checking only the candidate's cached
    // entry (below) is not enough -- an address learned from an IRC nick, a
    // DNS seed or a fallback seed carries no identity, so a peer at such an
    // address could otherwise claim the id of a node we already know, or are
    // connected to, and have that identity recorded against its address.  The
    // node's inbound path refuses the same claim (PeerConnection), and this is
    // its mirror on the dial path.
    const std::optional<PeerInfo> known = cache_.identity_info(network_,
                                                               remote_id);
    if (known && !known->pubkey.empty() && known->pubkey != pubkey_pem) {
        throw ProtocolException(ERR_NODE_AUTH_FAIL,
            "peer id \"" + remote_id + "\" presented a public key that "
            "differs from the one cached for that id");
    }

    // An accepted hello is an accepted inbound message, so record its msgId
    // and nonce in the component's message history now that every signature
    // and by-id check has passed.  Without this a captured hello can be
    // replayed inside the clock-skew window: the frame was signed by the
    // genuine peer, so it passes both the signature check and the TOFU check
    // above without the replayer holding any private key.  The history belongs
    // to the component (state_->message_history()), so the repeat is
    // recognized across attempts and connections.
    //
    // Recording happens before the TOFU pin and the cache writes below, so a
    // hello refused by the history check leaves no key, address, or
    // descriptive field behind for the id it claimed.  A repeat is a refused
    // hello: the caller sends no error_v1 and no goodbye_v1 for it (only
    // ERR_NODE_AUTH_FAIL is reported on the wire), logs this reason, and
    // closes the attempt, so a hostile peer cannot consume resources or be
    // amplified through a reply.  The history is left unchanged, because
    // MessageHistory::record checks both values before recording either.
    if (state_ != nullptr) {
        try {
            msg.remember_as_seen(state_->message_history());
        } catch (const ProtocolException& e) {
            Log::warn() << "outbound connection manager: replayed hello from "
                        << remote_id << ": " << e.what()
                        << "; closing connection without a response";
            throw;
        }
    }

    // TOFU: an id known without a key -- one learned from a peer exchange that
    // carried no publicKey -- has the key this hello presents pinned to it
    // here, exactly as the node's inbound path pins it, so both ends of a link
    // bind the id the same way.  The pin is made only once every identity
    // check below has passed: a hello that is refused must not leave a key
    // behind for the id it claimed.
    const bool pin_known_key = known && known->pubkey.empty();

    // Check the peer's identity against the cache entry for the address that
    // was dialed.  If the cache already knows this peer's id or public key,
    // they must match what we received; if it does not yet have them, store
    // them.  The entry is read as it stands now rather than as it stood when
    // the attempt started: the cache can learn the peer's identity while the
    // handshake is in flight (a discovery response arriving on another
    // connection, say), and the hello must be held to what is known now, not
    // have the fresher identity overwritten by what the dial started with.
    if (current_candidate_) {
        const Peer& peer = current_candidate_->first;
        const std::optional<PeerInfo> cached_now = cache_.peer_info(network_,
                                                                   peer);
        const PeerInfo cached = cached_now.value_or(PeerInfo{});

        if (!cached.id.empty() && cached.id != remote_id) {
            // The hello's own id is valid and signed for, but it is not the
            // node the dialed address is known to be.  The id the address is
            // bound to is the trusted one, so the conflict is an id error the
            // peer can be told about.
            throw ProtocolException(ERR_ID_INVALID,
                "peer identity mismatch for "
                + dqvn::format_address_port(peer.address.to_string(), peer.port)
                + ": cache has id \"" + cached.id
                + "\", hello says \"" + remote_id + "\"");
        }

        if (!cached.pubkey.empty() && cached.pubkey != pubkey_pem) {
            throw ProtocolException(ERR_NODE_AUTH_FAIL,
                "peer public key mismatch for "
                + dqvn::format_address_port(peer.address.to_string(), peer.port)
                + ": cache key differs from hello");
        }

        // Store any newly discovered identity information in the cache.
        if (cached.id.empty()) {
            Log::debug() << "outbound connection manager: setting peer id "
                         << remote_id << " for "
                         << dqvn::format_address_port(
                                peer.address.to_string(), peer.port);
            cache_.set_peer_id(network_, peer, remote_id);
        }
        if (cached.pubkey.empty()) {
            Log::debug() << "outbound connection manager: setting peer public key for "
                         << remote_id;
            cache_.set_peer_pubkey(network_, peer, pubkey_pem);
        }

        // Update the peer's descriptive comment when the hello carries one
        // that differs from what is already cached.  Always overwrite so a
        // changed comment propagates.
        if (!remote_comment.empty() && remote_comment != cached.comment) {
            Log::debug() << "outbound connection manager: setting peer comment for "
                         << remote_id << ": \"" << remote_comment << "\"";
            cache_.set_peer_comment(network_, peer, remote_comment);
        }

        // Update the peer's user agent when the hello carries one that differs
        // from what is already cached.  Always overwrite so a changed userAgent
        // propagates.
        if (!remote_userAgent.empty() && remote_userAgent != cached.userAgent) {
            Log::debug() << "outbound connection manager: setting peer userAgent for "
                         << remote_id << ": \"" << remote_userAgent << "\"";
            cache_.set_peer_userAgent(network_, peer, remote_userAgent);
        }
    }

    // Every identity check has passed, so the key this hello presented may be
    // pinned for an id that was known without one (see above).
    if (pin_known_key) {
        Log::debug() << "outbound connection manager: pinning the public key "
                     << "for known id " << remote_id;
        cache_.set_identity_pubkey(network_, remote_id, pubkey_pem);
    }

    return remote_id;
}

void
OutboundConnectionManager::cancel_hello_timer()
{
    // Invalidate the outstanding wait's token as well as cancelling it: a
    // completion the reactor has already queued cannot be recalled by the
    // cancel, and it is delivered with no error, so the handler it reaches
    // would otherwise read as a genuine expiry.
    ++hello_timer_gen_;
    hello_timer_.cancel();
}

void
OutboundConnectionManager::cancel_tcp_timer()
{
    // See cancel_hello_timer(): the token, not the cancel, is what a queued
    // completion is recognised by.
    ++tcp_timer_gen_;
    tcp_timer_.cancel();
}

void
OutboundConnectionManager::cancel_discovery_timer()
{
    discovery_timer_.cancel();
}

void
OutboundConnectionManager::start_discovery_timer()
{
    if (stopped_ || peerDiscoveryInterval_ <= 0)
        return;

    auto self = shared_from_this();
    const uint64_t gen = attempt_gen_;
    discovery_timer_.expires_after(
        std::chrono::seconds(peerDiscoveryInterval_));
    discovery_timer_.async_wait(
        [this, self, gen](const boost::system::error_code& ec) {
            on_discovery_timer(gen, ec);
        });
}

void
OutboundConnectionManager::on_discovery_timer(uint64_t gen,
                                              const boost::system::error_code& ec)
{
    if (ec || stopped_ || !is_current_attempt(gen))
        return;

    // Find the current peer's Connection entry to check the timestamp.
    if (!state_ || !current_candidate_)
        return;

    const auto now = dqvn::now();

    const Peer& peer = current_candidate_->first;
    std::deque<Connection>& conns = state_->connections();
    auto it = std::find_if(conns.begin(), conns.end(),
        [&](const Connection& c) { return c.peer == peer; });

    if (it == conns.end()) {
        // Peer no longer tracked; stop the timer.
        return;
    }

    if (now - it->discovery_req_sent_at >= peerDiscoveryInterval_) {
        // Build and send the discovery request message.  Building it can throw
        // (see send_hello()); this is a timer handler, so the failure is
        // contained here.  A frame this component cannot build is not going to
        // build next interval either, so the timer is stopped, as it is when
        // the request cannot be written.
        try {
            auto payload = std::make_unique<NodeDiscoveryReqPayload>();
            payload->reqCount = 32;

            Message msg(std::move(payload), *state_, remote_id_, now + 30);

            it->discovery_req_sent_at = now;

            auto self = shared_from_this();
            send_message(msg, [this, self, gen](const boost::system::error_code& ec,
                                                std::size_t n) {
                on_discovery_written(gen, ec, n);
            });
        } catch (const std::exception& e) {
            Log::error() << "outbound connection manager: failed to build the "
                            "peer discovery request: " << e.what();
            cancel_discovery_timer();
            return;
        }
    }

    // Re-arm the timer for the next interval.
    start_discovery_timer();
}

void
OutboundConnectionManager::on_discovery_written(uint64_t gen,
                                                const boost::system::error_code& ec,
                                                std::size_t /*n*/)
{
    if (stopped_ || !is_current_attempt(gen))
        return;

    if (ec && ec != boost::asio::error::operation_aborted) {
        Log::warn() << "outbound connection manager: write discovery request failed: "
                    << ec.message();
        cancel_discovery_timer();
    }
}

void
OutboundConnectionManager::start_keepalive_timer()
{
    if (stopped_ || idlePingTimeout_ <= 0)
        return;

    auto self = shared_from_this();
    const uint64_t gen = attempt_gen_;
    keepalive_timer_.expires_after(
        std::chrono::seconds(keepalive_.poll_interval_seconds()));
    keepalive_timer_.async_wait(
        [this, self, gen](const boost::system::error_code& ec) {
            on_keepalive_timer(gen, ec);
        });
}

void
OutboundConnectionManager::on_keepalive_timer(uint64_t gen,
                                              const boost::system::error_code& ec)
{
    if (ec || stopped_ || !is_current_attempt(gen))
        return;

    const auto now = dqvn::now();

    // Check for pong timeout first: if we are waiting for a pong and the
    // timeout has elapsed, close the connection without goodbye.
    if (keepalive_.is_pong_expired(now)) {
        Log::warn() << "outbound connection manager: "
                    << "pong timeout, closing connection";
        cancel_discovery_timer();
        cancel_keepalive_timer();
        finish_close("keepalive pong timeout");
        return;
    }

    // Check whether to send a ping.  The connecting side sends a fallback
    // ping when idlePingTimeout_ seconds have elapsed since the last valid
    // message from the peer.
    if (const uint64_t ping_id = keepalive_.check_send_ping(now)) {
        // Building the ping can throw (see send_hello()); this is a timer
        // handler, so the failure is contained here.  The timer is re-armed
        // below either way: a ping that cannot be built now may build next
        // interval, and the peer's own keepalive is what notices our silence.
        try {
            auto ping = std::make_unique<PingPayload>();
            ping->id = ping_id;
            Message msg(std::move(ping), *state_, remote_id_, now + 30);
            send_message(msg);
        } catch (const std::exception& e) {
            Log::error() << "outbound connection manager: failed to build a "
                            "keepalive ping: " << e.what();
        }
    }

    // Re-arm the timer.
    start_keepalive_timer();
}

void
OutboundConnectionManager::cancel_keepalive_timer()
{
    keepalive_timer_.cancel();
}

void
OutboundConnectionManager::fail_attempt(const std::string& reason)
{
    Log::info() << "outbound connection manager: "
                << (current_candidate_
                        ? dqvn::format_address_port(
                              current_candidate_->first.address.to_string(),
                              current_candidate_->first.port)
                        : std::string())
                << " attempt failed: " << reason;

    // The attempt is over, so drive the tracked slot it created to `closed`.
    // Nothing else does this for an outbound attempt that never established:
    // the disconnect callback only fires for a connection that came up, so
    // without it a refused (or timed-out, or bad-hello) peer stays
    // `connecting` in the diagnostics indefinitely.  set_current_state() keys
    // the slot off the candidate, so this must run before it is reset below.
    set_current_state(ConnectionState::closed);

    cancel_hello_timer();

    cancel_tcp_timer();

    cancel_discovery_timer();

    cancel_keepalive_timer();

    // Close the current socket and release our reference.  The caller may
    // still hold a shared_ptr in their handler; that reference will be the
    // last one to close the socket when they are done.
    boost::system::error_code ec;
    if (socket_) {
        writes_->clear();
        socket_->close(ec);
        socket_.reset();
    }

    current_candidate_.reset();
    remote_id_.clear();
    hello_msg_id_.clear();
    remote_pubkey_pem_.clear();
    remote_type_ = ConnectionType::unknown;

    if (stopped_)
        return;

    // Try the next peer from the cache.
    try_next();
}

void
OutboundConnectionManager::set_current_state(ConnectionState s)
{
    if (!state_ || !current_candidate_)
        return;

    const Peer& peer = current_candidate_->first;

    // The tracked slot for this peer that is not already closed.  A closed slot
    // may be retained for a while, so it must not be reused: the handle this
    // manager would keep for it would collide with the finished connection's.
    Connection* conn = state_->find_open_connection(peer);
    if (!conn) {
        Connection fresh;
        fresh.peer = peer;
        fresh.type = type_;
        fresh.state = s;
        // Record the local endpoint when the socket is up, so the tracked connection carries the full TCP
        // 4-tuple.  Before the connect completes there is no local endpoint yet; it is filled in on the next
        // state update.
        if (socket_ && socket_->is_open()) {
            boost::system::error_code local_ec;
            const boost::asio::ip::tcp::endpoint local = socket_->local_endpoint(local_ec);
            if (!local_ec) {
                fresh.local.address = local.address();
                fresh.local.port = local.port();
            }
        }
        const uint64_t conn_id = state_->add_connection(std::move(fresh));
        conn = state_->connection_by_id(conn_id);
        Log::debug() << "connection state: "
                     << dqvn::format_address_port(peer.address.to_string(),
                                                  peer.port)
                     << " -> " << static_cast<int>(s)
                     << " (new, id=" << conn_id << ")";
    } else {
        Log::debug() << "connection state: "
                     << dqvn::format_address_port(peer.address.to_string(),
                                                  peer.port)
                     << " " << static_cast<int>(conn->state)
                     << " -> " << static_cast<int>(s);
        conn->state = s;
        // The entry was created before the connect completed, so its local endpoint is still unset.  Fill it
        // in now that the socket is bound.
        if (conn->local.port == 0 && socket_ && socket_->is_open()) {
            boost::system::error_code local_ec;
            const boost::asio::ip::tcp::endpoint local = socket_->local_endpoint(local_ec);
            if (!local_ec) {
                conn->local.address = local.address();
                conn->local.port = local.port();
            }
        }
    }

    // The attempt is finished: stamp the close time so the retention purge can
    // erase the slot once its window elapses.  An attempt that never came up
    // has no disconnect callback to take its slot away, so without the stamp it
    // would sit in the table forever.
    if (conn && s == ConnectionState::closed)
        conn->closed_at = dqvn::now();
}

void
OutboundConnectionManager::report_exhausted()
{
    Log::info() << "outbound connection manager: no peers left to try for "
                << "network \"" << network_ << "\"";
    report_failure("no peers to try");
}

void
OutboundConnectionManager::report_failure(const std::string& reason)
{
    running_ = false;
    stopped_ = true;

    // Drive the slot this attempt created to `closed`, as a failed attempt does
    // in fail_attempt(), and before the socket goes (the slot takes its local
    // endpoint from it).  Nothing else retires it: the disconnect callback only
    // fires for a connection that came up, so a peer refused here -- the
    // self-identity path, say -- would otherwise leave a `hello_wait` entry in
    // the owner's shared table for good, counted against its capacity, since
    // only closed entries are ever purged.
    set_current_state(ConnectionState::closed);

    // Nothing will dial again, so the timers are no longer needed.  (The
    // caller may not have armed the hello timer yet; cancelling is harmless.)
    cancel_tcp_timer();
    cancel_hello_timer();
    cancel_discovery_timer();
    cancel_keepalive_timer();

    // Drop the socket (the placeholder try_next() re-created, or one that is
    // still open after a refused hello).
    boost::system::error_code ec;
    if (socket_) {
        writes_->clear();
        socket_->close(ec);
        socket_.reset();
    }

    // Report it exactly as a failed attempt is reported, so the owner has one
    // way to hear about every outcome: a null socket and a reason.  The
    // owner's handler runs inside whatever io handler got here, so what it
    // throws is caught here rather than allowed to reach the event loop.
    auto handler = std::move(handler_);
    if (handler) {
        try {
            handler(nullptr, std::string(), reason);
        } catch (const std::exception& e) {
            Log::error() << "outbound connection manager: the owner's connect "
                            "handler threw: " << e.what();
        }
    }
}

void
OutboundConnectionManager::succeed(const std::string& remote_id)
{
    if (stopped_)
        return;

    cancel_tcp_timer();
    cancel_hello_timer();

    if (!current_candidate_) {
        Log::error() << "outbound connection manager: succeed() with no candidate";
        fail_attempt("internal error");
        return;
    }

    const Peer& peer = current_candidate_->first;
    Log::info() << "outbound connection manager: connected to "
                << dqvn::format_address_port(peer.address.to_string(), peer.port)
                << " (id=" << remote_id << ")";

    // Record the successful connection in the cache.
    cache_.record_connect(network_, peer);

    running_ = false;

    // The connection is up: from here until it ends, an ending is a
    // disconnect the owner must hear about.  Set before the handler runs, so
    // an owner that immediately drops the connection is still handled.
    established_ = true;

    // Hand the shared socket to the caller.  The manager keeps its own
    // shared_ptr for the discovery timer; the caller may read from and
    // write to the socket independently.  As above, the owner's handler runs
    // inside an io handler and what it throws is caught rather than allowed to
    // reach the event loop; the connection it was given stands either way.
    auto handler = std::move(handler_);
    if (handler) {
        try {
            handler(socket_, remote_id, std::string());
        } catch (const std::exception& e) {
            Log::error() << "outbound connection manager: the owner's connect "
                            "handler threw: " << e.what();
        }
    }
}

} // namespace dqvn
