// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_OUTBOUNDCONNECTIONMANAGER_H
#define DQVN_OUTBOUNDCONNECTIONMANAGER_H

#include "ComponentState.h"
#include "EstablishedMessageHandler.h"
#include "KeepaliveController.h"
#include "Message.h"
#include "PeerCache.h"
#include "WriteQueue.h"

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/streambuf.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace dqvn
{

// ---------------------------------------------------------------------------
// PeerSelection
// ---------------------------------------------------------------------------
// Stateless peer-picking logic that selects which peer to attempt an outbound
// connection to next.  Eligibility is time-based: a peer is connectable when
// the current time has reached its nextRetryAt (a never-attempted peer is
// always connectable).  A peer that has just failed is therefore not retried
// until its backoff has elapsed -- but it is never excluded permanently, unlike
// the old per-peer retry counter, which gave up on a peer for good.

class PeerSelection
{
public:
    // Select the best candidate peer from `candidates` at time `now` (unix
    // seconds).  Returns the peer and its info, or nullopt when the map is
    // empty, holds only self peers, or every remaining candidate is still
    // serving a backoff (nothing is due yet).  nullopt therefore means "not
    // yet due", not "never again": the caller retries once the earliest due
    // time arrives.
    //
    // Selection order (first wins):
    //   1. Peers with connectAttemptCount == 0 (never attempted), preferring
    //      those whose address sorts earliest (deterministic tie-break).
    //   2. Peers whose nextRetryAt has been reached, least-recently-attempted
    //      first (oldest lastAttempt).  Ties break by address comparison.
    static std::optional<std::pair<Peer, PeerInfo>>
    select(const std::map<Peer, PeerInfo>& candidates,
           int64_t now);

    // The earliest time at which some candidate in `candidates` becomes due
    // again (> now), or nullopt when none is currently serving a backoff.  Used
    // by owners (the node's selection loop, the client) to arm a timer for the
    // soonest retry instead of polling on a fixed, possibly too-coarse tick.
    // Self peers are ignored.
    static std::optional<int64_t>
    earliest_retry_at(const std::map<Peer, PeerInfo>& candidates,
                      int64_t now);
};

// ---------------------------------------------------------------------------
// OutboundConnectionManager
// ---------------------------------------------------------------------------
// Async outbound connection manager for node and client components.
//
// Selects a peer from the PeerCache (biased toward untried peers), opens a TCP
// connection, reads the peer's hello message and validates it against the peer
// cache identity, then sends the appropriate hello message (nodeHello_v1 for
// node connections, clientHello_v1 for client connections), and finally hands
// the established socket to the caller via a callback.
//
// On connection failure the manager records the attempt (which sets the
// peer's nextRetryAt), selects the next due peer from the cache, and retries
// until no candidate is due or the per-pass attempt budget is spent.  When the
// cache is exhausted the callback is invoked with an empty socket and a
// descriptive error; a peer that failed is only "not yet due" and is dialed
// again on a later pass, never given up on permanently.
//
// The manager lives as a shared_ptr so it survives the async operation chain.
// When a connection is successfully established the manager stops retrying and
// hands control to the caller.  The caller may call stop() to cancel an in-
// progress attempt (e.g. during shutdown).
//
// The manager is not thread-safe.  Every method must be called from one
// thread: the thread that runs the io_context, which is also the thread that
// sets the manager up (start() and the set_*() methods) for a component that
// runs its loop afterwards.  Nothing may call in from another thread, or
// concurrently.  In particular the methods the owner calls while a connection
// is up -- send_message(), stop() and close_with_goodbye() -- read and write
// the manager's state, its socket, its timers and its write queue as they run,
// on the caller's thread.  The node and the client both drive their managers
// from the thread running the io_context.

class OutboundConnectionManager
    : public std::enable_shared_from_this<OutboundConnectionManager>
{
public:
    // Callback invoked when a connection succeeds or the peer cache is
    // exhausted.  On success `socket` is a shared socket for ongoing
    // communication (the manager also holds a reference for periodic
    // discovery messages), `remote_id` carries the id field from the
    // peer's hello response, and `error_msg` is empty.  On failure
    // `socket` is null, `remote_id` is empty, and `error_msg` describes
    // why (e.g. "no peers to try", "all connection attempts failed").
    //
    // The caller and manager share ownership of the socket; the caller
    // may read from and write to it independently.  The manager retains
    // a reference to send periodic discovery messages.
    using ConnectHandler = std::function<void(
        std::shared_ptr<boost::asio::ip::tcp::socket> socket,
        std::string remote_id,
        std::string error_msg)>;

    // Callback invoked once when an established connection ends, so the owner
    // can drop its handle and free the capacity the connection held.  The
    // established connection can end because the peer closed it or sent a
    // goodbye_v1, because a read or keepalive probe failed, or because a
    // protocol error forced the manager to close it.  `reason` is a
    // human-readable explanation.
    //
    // It is NOT invoked when the owner ends the connection itself -- a call to
    // stop() or close_with_goodbye() -- since the owner already knows.  It is
    // also not invoked for an attempt that never established; the
    // ConnectHandler reports that outcome instead.
    using DisconnectHandler = std::function<void(const std::string& reason)>;

    // Callback invoked for an application message received on the established
    // connection that the connection has no further use for, after the manager
    // has validated it as far as the connection can (signature, timestamps,
    // ttl, nonce, payload, routing) and recorded it.  The types delivered are
    // qsoSubmissionAck_v1, error_v1, subscribeResp_v1, qsoSubmission_v1, qsl_v1,
    // callsignSigningKey_v1, submissionsSyncReq_v1 and
    // submissionsSyncResp_v1 (see EstablishedMessageHandler); a message that
    // failed validation never reaches it, and nor does one the by-kind rules
    // refuse for this connection: the manager dialing as a client is refused a
    // subscribeReq_v1, which no node sends, and the sync pair, which no client
    // connection carries.
    // The message is borrowed for the duration of the call.
    //
    // What the message means is the owner's business, not the connection's: a
    // subscribeResp_v1 is compared against what the owner asked for, an ack is
    // correlated with the submission it names, and a broadcast is stored, all in
    // the handler.  It runs on the io_context thread inside the read handler, so
    // it must not block; an exception it throws is caught and logged, and the
    // connection is kept.  Must be set before start(); the default is no
    // callback, in which case qsoSubmissionAck_v1, subscribeResp_v1 and the sync
    // messages are reported to the peer as ERR_UNEXPECTED_MSG_TYPE.
    //
    // The reply surface is the same the listening side supplies from its
    // shared EstablishedMessageHandler.  A dialed node-to-node connection
    // answers a submission exactly as an accepted one does.
    using ReplyMessageHandler = std::function<void(
        const Message& msg, const EstablishedMessageHandler::Reply& reply)>;

    // Construct a manager that will operate on `io` and read peers from
    // `cache` under `network`.  No connection attempts are made until
    // start() is called.
    OutboundConnectionManager(boost::asio::io_context& io,
                              PeerCache& cache,
                              const std::string& network);

    // Begin attempting outbound connections.  The manager selects peers from
    // the cache, opens TCP connections, and performs the hello handshake on
    // behalf of `state` (which provides the local identity, keypair, comment,
    // and a connections vector whose ConnectionState is updated as the
    // handshake progresses).
    //
    // `type` selects which hello variant to send (nodeHello_v1 or
    // clientHello_v1).  `userAgent` is the value sent in the hello payload
    // (the caller reads it from its own identity, e.g. NodeState::kUserAgent).
    // `maxRetries` bounds the number of connection attempts made in this one
    // selection pass (at least one).  It is not a per-peer retry limit: a peer
    // that fails is skipped only until its nextRetryAt, and the owner may dial
    // it again on a later pass, so it is never given up on permanently.  When
    // set_client_retry_policy() is in effect, `maxRetries` is instead the
    // per-peer attempt limit under that policy.
    // `maxClockSkew` is the maximum allowed clock skew in seconds when
    // validating the peer's hello timestamp.  `helloTimeout` is the maximum
    // time in seconds to wait for the peer's hello after the TCP connection
    // is established.
    //
    // `networkParams` is the local network parameters JSON (the same content
    // sent in a nodeHello_v1 networkParams field).  When a nodeHello_v1 is
    // received from the peer its networkParams are validated against this
    // object.  Pass an empty JSON object (or one with only a "name" field)
    // to skip full parameter validation.
    //
    // `idlePingTimeout` and `pongTimeout` configure the keepalive controller
    // for outbound keepalive probes (see KeepaliveController).  The connecting
    // side sends a ping when no valid message has been received for
    // idlePingTimeout seconds, and closes the connection if no matching pong
    // arrives within pongTimeout seconds.
    //
    // When a connection is established (or the cache is exhausted),
    // `handler` is called exactly once.
    //
    // Must not be called while already running, or while a connection is
    // established: this manager holds one connection at a time, so a call then
    // is refused (with a warning) and the live connection is left as it is.
    // stop() or close_with_goodbye() first to end that connection.  A start()
    // once no connection is up begins a fresh pass, dialing as if for the first
    // time.
    void start(ComponentState& state,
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
               ConnectHandler handler);

    // Cancel any in-progress attempt, or end an established connection, on the
    // caller's thread (see the thread rule above the class).  The handler will
    // NOT be called.  Nothing is posted: the timers are cancelled, the socket
    // is closed and the handler is dropped as the call runs.
    void stop();

    // Gracefully close an established connection: send goodbye_v1 carrying
    // `reason` and `shouldReconnect`, then close the socket and stop.  The
    // caller uses this to drop a connection that a higher layer has decided
    // must go (e.g. the node's duplicate-id resolution), where the peer must
    // not immediately redial, so shouldReconnect is usually false.  Equivalent
    // to stop() when no connection is established.
    void close_with_goodbye(const std::string& reason, bool shouldReconnect);

    // Set the callback invoked when an established connection ends (see
    // DisconnectHandler).  Must be set before start(); the default is no
    // callback.
    void set_disconnect_handler(DisconnectHandler handler);

    // Set the callback invoked for the application messages the connection has
    // no further use for (see ReplyMessageHandler).  Must be set before start();
    // the default is no callback.
    void set_message_handler(ReplyMessageHandler handler);

    // Callback type for relaying a broadcast message received on this
    // connection to the node's other connections.  Mirrors the inbound
    // PeerConnection callback: a node that receives a broadcast message on a
    // link it dialed relays it onward just as it does for one it accepted.  The
    // message has already been prepared for the next hop by the shared
    // EstablishedMessageHandler (ttl decremented, this component appended to
    // seenBy, this component popped from the head of sourceRoute), so the
    // callback only fans it out; it is const and must not be retained.
    using RelayCallback = std::function<void(const Message& msg)>;

    // Callback type for sending a prepared source-routed frame to the one
    // connection that reaches `next_hop` (T47c).  Mirrors the inbound
    // PeerConnection callback: the node's forward handler looks the hop up in
    // its connection index and returns false when no established connection
    // reaches that id, which the handler answers with ERR_ROUTE_UNAVAIL.  The
    // message has already had this component's hop consumed and is const,
    // borrowed for the call.
    using ForwardCallback = std::function<bool(const std::string& next_hop,
                                               const Message& msg)>;

    // Set the bound on what may be queued for this connection's socket while
    // a write is in flight (see WriteQueue).  Frames already queued are
    // unaffected.
    void set_write_limits(std::size_t max_bytes, std::size_t max_frames);

    // Enable the client's interactive retry policy.  In this mode `maxRetries`
    // from start() is the maximum number of attempts per peer (at least one),
    // not a budget for the whole pass, and the persisted retry state in the
    // peer cache (`nextRetryAt` and `connectAttemptCount`) is ignored when
    // choosing peers.  Every cached non-self peer is attempted up to that many
    // times: the first attempt is immediate, the next follows a 2 second
    // interval after failure, and later attempts follow a 4 second interval
    // (capped so the interactive client does not stall).  Peers are tried
    // round-robin so all first attempts happen before any retry.  The pass
    // reports exhaustion through the ConnectHandler once every peer has used
    // its attempts.  Attempts are still recorded in the peer cache via
    // record_attempt()/record_connect(), preserving the failure history.
    // The node does not enable this policy and keeps its persisted-backoff
    // selection.  Must be set before start().
    void set_client_retry_policy();

    // Dial exactly `peer` instead of selecting one from the cache.  A manager
    // that tracks peers itself (the node's NodeNodeConnectionManager, which
    // filters out peers that are already connected or still serving a backoff)
    // needs the attempt to go to the peer it chose: with the manager's own
    // selection left in place, the connection -- and every log line and
    // identity it carries -- could belong to a different peer, and the
    // filtering would not apply to the dial at all.  The chosen peer is dialed
    // once per start(); if it fails, the ConnectHandler is called with the
    // failure and the owner re-dials it on a later pass once its backoff has
    // elapsed.  Defaults to selecting from the cache (which is what a client
    // does).  Must be set before start().
    void set_target_peer(const Peer& peer);

    // Set the addresses this component listens on, advertised in the
    // nodeHello_v1 that a node sends when it dials a peer (the peer caches
    // them for dial-back).  A node must set this before start(); a client
    // does not listen and leaves it empty.  The peer requires a non-empty
    // listeningOn in a nodeHello_v1.
    void set_listening_on(const std::vector<std::string>& addrs);

    // The shard this node's store serves (shardBitmask and shardValue),
    // advertised in the nodeHello_v1 this manager sends.  Set before start()
    // for a node; a client leaves it zero.  The peer's own advertised shard,
    // read from its nodeHello_v1, is available through the two getters after
    // the handshake completes.
    void set_shard_identity(uint16_t bitmask, uint16_t value);
    uint16_t peer_shard_bitmask() const { return peer_shard_bitmask_; }
    uint16_t peer_shard_value() const { return peer_shard_value_; }

    // Set the relay callback.  Invoked from the established dispatch for the
    // broadcast messages the node forwards (qsoSubmission_v1, qsl_v1,
    // callsignSigningKey_v1), exactly as the
    // inbound PeerConnection does.  Must be set before start(); with no
    // callback (a client, which does not relay) such a message is handled
    // locally and is not relayed or logged as relaying.
    void set_relay_callback(RelayCallback cb);

    // Set the forward callback.  Invoked from the established dispatch for a
    // source-routed frame this connection received whose dest is elsewhere,
    // with the new head of its route and the prepared copy.  Must be set
    // before start(); with no callback (a client, which does not forward) the
    // handler treats the next hop as unreachable.
    void set_forward_callback(ForwardCallback cb);

    // Set the callback invoked for source-routed messages forwarded onward
    // whose dest is another component.  Used by the node to request missing
    // originator/seenBy keys without queueing the forwarded frame.
    using SourceRouteForwardedHandler = std::function<void(const Message& msg)>;
    void set_source_route_forwarded_handler(SourceRouteForwardedHandler handler);

    // Set the ceiling on the ttl of a relayed message (the node's configured
    // node.maxTtl).  The shared established handler reduces an inbound ttl
    // above this to `ttl - 1` before the message leaves, so a peer running a
    // larger budget cannot flood the mesh.  0 disables the ceiling.  Must be
    // set before start(); the default is 0.
    void set_max_ttl(int ttl);

    // Callback invoked when a nodeDiscoveryResp_v1 has been received on the
    // established connection and its entries have been merged into the peer
    // cache.  `nodes` is the response's entry list as it arrived: each entry
    // names a node the remote knows, with its listening addresses and, when
    // the remote has learned them, its id and public key.
    //
    // The manager merges the response into the peer cache on its own, as it
    // does for the responses its periodic discovery requests elicit, so this
    // callback is for an owner that must act on the answer itself -- the
    // client's show-peers command, which reports where each peer it lists was
    // learned.  It runs inside the read handler that dispatched the message:
    // keep it brief, and an exception that escapes it is caught and logged
    // rather than allowed to reach the event loop.
    //
    // Must be set before start(); the default is no callback.
    using NodeDiscoveryRespHandler =
        std::function<void(const std::vector<NodeInfo>& nodes)>;

    // Set the callback invoked when a nodeDiscoveryResp_v1 has been handled
    // (see NodeDiscoveryRespHandler).
    void set_node_discovery_resp_handler(NodeDiscoveryRespHandler handler);

    // Look up the public key (PEM) known for a message originator, used to
    // verify a message relayed through this connection.  Returns nullopt when
    // the originator's key is not known; such a message cannot be verified and
    // is accepted on the strength of the relaying peer.
    using OriginatorKeyLookup = std::function<std::optional<std::string>(
        const std::string& originator_id)>;

    // Set the originator key lookup.  When unset, only this manager's own peer
    // cache is consulted; a component that also knows client identities (a
    // node, through its client cache) installs a lookup that covers them too.
    // Must be set before start().
    void set_originator_key_lookup(OriginatorKeyLookup lookup);

    // Called when a cached originator key for `originator_id` is present but cannot be parsed. The key is corrupt
    // state; the owner removes it from whatever cache it came from, keeping any address it was cached under.
    using OriginatorKeyInvalidHandler = std::function<void(const std::string& originator_id)>;

    // Set the handler invoked when a cached originator key cannot be parsed (see OriginatorKeyInvalidHandler).
    // When unset, a node identity is demoted in this manager's own peer cache; a client identity has no cache
    // here, so only the fatal stop can be applied.
    void set_originator_key_invalid_handler(OriginatorKeyInvalidHandler handler);

    // The public key (PEM) known for the identity `id`: through the installed
    // OriginatorKeyLookup when one is set, otherwise this manager's own peer
    // cache.  nullopt when the key is not known.  The lookup dispatches on the
    // id's namespace: this manager's cache holds node identities only, so a
    // client id is never looked up there.
    std::optional<std::string> originator_pubkey(const std::string& id) const;

    // The parsed public key for the identity `id`, used by the established
    // handler to verify a relayed message.  This is the form the KeyResolver
    // takes, and it goes through dqvn::KeyCache so a key is parsed once and
    // reused across every frame and connection.  nullptr when the key is not
    // known.  Throws when a cached key is present but cannot be parsed, which
    // the caller treats as corrupt identity state.
    std::shared_ptr<const crypto::KeyPair> originator_key(const std::string& id) const;

    // True when between start() and a successful or exhausted callback.
    bool running() const { return running_; }

    // The peer this manager is connected to (or is currently attempting), or
    // nullopt before a candidate is chosen.  After a successful handshake this
    // is the peer the socket actually reaches, which may differ from any peer
    // the caller had in mind: selection is the manager's own.
    std::optional<Peer> current_peer() const;

    // Send a message over the established socket.  Logs at trace level for
    // ping_v1 and pong_v1 (including the id field), and at debug level for any
    // other message type.  The frame is written after every frame already
    // queued, so the manager may send from anywhere at any time; `on_write`,
    // when given, runs once the frame has been written or dropped.
    void send_message(const Message& msg,
                      dqvn::WriteQueue::WriteCallback on_write = nullptr);

private:
    // Every completion handler below carries `gen`, the attempt generation it
    // was armed under (see attempt_gen_), and acts only while that is still the
    // attempt in progress.  The handshake timers carry their disarm token as
    // well (see tcp_timer_gen_).

    // Pick the next peer and begin a TCP connect.
    void try_next();

    // Client retry policy support (see set_client_retry_policy()).

    // Per-peer retry state tracked in memory for the current pass only.
    struct ClientPeerRetry
    {
        uint32_t attempts = 0;
        std::chrono::steady_clock::time_point nextAttempt{};
    };

    // Pick the next peer under the client retry policy, ignoring the retry
    // fields persisted in the peer cache.  Returns true with current_candidate_
    // set, or false after arming the retry timer (nothing due yet) or reporting
    // exhaustion/refusal.
    bool select_client_candidate();

    // Arm the retry timer to call try_next() at `when`.  The generation token
    // retires a completion queued by an earlier arm or cancel.
    void arm_client_retry_timer(std::chrono::steady_clock::time_point when);

    // Cancel any armed client retry timer and invalidate its completion.
    void cancel_client_retry_timer();

    // Completion handler for the client retry timer.
    void on_client_retry_timer(uint64_t token,
                               const boost::system::error_code& ec);

    // Completion handler for async_connect.
    void on_connect(uint64_t gen,
                    const boost::system::error_code& ec);

    // Completion handler for the TCP connect timer.
    void on_tcp_timer(uint64_t gen,
                      uint64_t token,
                      const boost::system::error_code& ec);

    // After the peer's hello is validated, send our hello message.
    void send_hello();

    // Completion handler for hello async_write.
    void on_hello_written(uint64_t gen,
                          const boost::system::error_code& ec,
                          std::size_t n);

    // Read a message from the peer (the hello).
    void read_message();

    // Completion handler for the async_read_until (hello read).
    void on_message_read(uint64_t gen,
                         const boost::system::error_code& ec,
                         std::size_t n);

    // Completion handler for the hello-receipt timer.
    void on_hello_timer(uint64_t gen,
                        uint64_t token,
                        const boost::system::error_code& ec);

    // Whether the peer has sent something the outstanding hello read will
    // deliver: bytes waiting in the socket, or bytes already read into
    // read_buf_.
    bool hello_pending() const;

    // Read loop for established-state messages (after the hello handshake).
    // Continuously reads and dispatches incoming frames.
    void start_established_read();

    // Completion handler for the established read loop.
    void on_established_read(uint64_t gen,
                             const boost::system::error_code& ec,
                             std::size_t n);

    // Report a framing violation detected at the read layer of an established
    // connection -- an oversized frame, and any other failure to obtain one
    // complete line -- and tear the connection down.  The peer is addressable
    // by then, so an error_v1 (ERR_BAD_FRAME, empty inResponseTo) and a
    // goodbye_v1 are sent before the close, and the connection always ends (no
    // dangling state, no read left unarmed).
    void abort_framing_failure(const std::string& detail);

    // Dispatch an established-state message by type, logging unhandled types
    // at debug level.
    void dispatch_established(const std::string& line);

    // Build the shared EstablishedMessageHandler for this connection once the
    // handshake has completed.  The handler owns the established-state receive
    // pipeline; this class supplies transport callbacks and its role-specific
    // handler (the discovery response).  The application messages go to the
    // owner's message handler (see ReplyMessageHandler).
    void create_established_handler();

    // send_message() without the optional write callback, for use as an
    // EstablishedMessageHandler callback (std::bind cannot apply a default
    // argument).
    void send_message_bound(const Message& msg);

    // Fan a message the shared handler has already prepared for the next hop
    // out through the relay callback.  Used as the EstablishedMessageHandler
    // relay callback.
    void relay_prepared(const Message& msg);

    // Send a prepared source-routed frame to the one connection that reaches
    // `next_hop`, through the forward callback installed by the owner.  Used
    // as the EstablishedMessageHandler forward callback.
    bool forward_prepared(const std::string& next_hop, const Message& msg);

    // Invoke the owner's source-route-forwarded callback, if installed.
    void notify_source_route_forwarded(const Message& msg);

    // Hand an application message the shared handler accepted to the owner's
    // message handler (see ReplyMessageHandler).  Used as the
    // EstablishedMessageHandler application message callback; contains whatever
    // the callback throws so it cannot reach the event loop.
    void deliver_application_message(
        const Message& msg, const EstablishedMessageHandler::Reply& reply);

    // Handle a nodeDiscoveryResp_v1 message: decode the payload and merge peer
    // information into the PeerCache (addressable peers and identity-only
    // records).  An address already cached keeps what it has and gains the
    // identity the response names for it, so a peer first learned as a bare
    // address (an IRC nick, a DNS seed, a fallback seed) stops being anonymous
    // (see PeerCache::add_with_identity).  An installed
    // NodeDiscoveryRespHandler is invoked once the merge is done.
    void handle_nodeDiscoveryResp(const Message& msg);

    // Send an error_v1 message to the connected peer.  `in_response_to` is the
    // msgId of the message that triggered the error; it is left out of the
    // payload when it is not a valid message id (see is_valid_msg_id()), since
    // echoing such a value would make this frame invalid too.  Logs at info
    // level.
    void send_error_v1(const std::string& in_response_to,
                       int error_num,
                       const std::string& error_msg);

    // Send a goodbye_v1 message (async) and then close the socket.  The goodbye
    // is best-effort: the write handler closes the socket regardless of outcome.
    // `reason` is a human-readable explanation.  `shouldReconnect` tells the
    // peer whether to attempt reconnection.  `in_response_to` indicates which
    // incoming message the goodbye correlates to (empty when none, and also
    // when the value is not a valid message id).
    void send_goodbye_and_close(const std::string& reason,
                                bool shouldReconnect,
                                const std::string& in_response_to = "");

    // Parse the peer's hello message and extract the remote id.
    // Validates the message (signature, timestamps, etc.), checks the peer's
    // identity against the cache, and pins the key of an id that is known
    // without one.  The identity checks are the id the hello presents against
    // the key the cache holds for that id (TOFU, mirroring the node's inbound
    // path) and, when the candidate peer is cached, the id and key cached for
    // the address that was dialed.  `peer_label` is the peer identifier used
    // in the trace log; the already-parsed Message is traced after deserialize
    // rather than re-parsing the raw line.  Returns the remote id on success;
    // throws on parse, validation, or identity-mismatch failure.
    std::string parse_hello_response(const std::string& line,
                                     const std::string& peer_label);

    // Update the ConnectionState for the current candidate peer in the
    // caller's ComponentState connections vector.  Creates a Connection entry
    // if none exists yet for this peer.
    void set_current_state(ConnectionState s);

    // Cancel the hello timer if it is armed.  The cancel also invalidates the
    // wait's token, so a completion the reactor has already queued -- which a
    // cancel cannot recall, and which is delivered with no error, exactly as a
    // genuine expiry -- is recognised as cancelled when it runs.
    void cancel_hello_timer();

    // Cancel the TCP connect timer if it is armed (see cancel_hello_timer).
    void cancel_tcp_timer();

    // Cancel the discovery timer if it is armed.
    void cancel_discovery_timer();

    // Start the periodic peer discovery timer.  Called after the connection
    // is established.  On each tick sends a nodeDiscoveryReq_v1 message to
    // the peer and re-arms the timer.  The timer is async (no busy-wait).
    void start_discovery_timer();

    // Completion handler for the discovery timer.  Checks whether a
    // discovery request is due and, if so, builds and sends it.
    void on_discovery_timer(uint64_t gen,
                            const boost::system::error_code& ec);

    // Start the periodic keepalive timer.  Fires every ~10s to check
    // whether a ping should be sent or a pong has timed out.
    void start_keepalive_timer();

    // Completion handler for the keepalive timer.
    void on_keepalive_timer(uint64_t gen,
                            const boost::system::error_code& ec);

    // Cancel the keepalive timer if it is armed.
    void cancel_keepalive_timer();

    // Completion handler for the async_write of the discovery request.
    void on_discovery_written(uint64_t gen,
                              const boost::system::error_code& ec,
                              std::size_t n);

    // Fail the current attempt: close socket, record in cache, try next.
    void fail_attempt(const std::string& reason);

    // Every candidate in the cache has been tried and failed: report that
    // through the ConnectHandler -- exactly once, as the contract documents --
    // and leave the manager idle.  Reached from try_next(), which runs inside
    // io_context handlers (a failed attempt calls it), so it must not throw:
    // an exception escaping a handler takes the process down.
    void report_exhausted();

    // Abandon the current attempt without retrying and report `reason` through
    // the ConnectHandler -- exactly once.  Closes the socket, cancels the
    // timers, and leaves the manager stopped; it deliberately does NOT call
    // try_next(), so the same peer is not dialed again.  Used when the manager
    // refuses a peer outright (e.g. the peer turns out to be this component
    // itself), where retrying or selecting another candidate would be wrong.
    void report_failure(const std::string& reason);

    // Succeed: record the connect in cache, invoke the handler, stop.
    void succeed(const std::string& remote_id);

    // Close the socket, drop anything still queued for it, and report the end
    // of the connection to the owner.  Called once the goodbye queued by
    // send_goodbye_and_close() has been written (or dropped), and from the
    // paths that end a connection without one.
    void finish_close(const std::string& reason);

    // End the established connection: mark the manager stopped, cancel the
    // remaining timers, and invoke the disconnect handler exactly once.
    // Callers close and reset the socket first.  A no-op once the disconnect
    // has been reported, or when the owner ended the connection itself via
    // stop()/close_with_goodbye().
    void notify_disconnected(const std::string& reason);

    PeerCache& cache_;
    std::string network_;
    nlohmann::json network_params_;

    // Addresses advertised in this node's outbound nodeHello_v1 (see
    // set_listening_on).  Empty for a client.
    std::vector<std::string> listening_on_;

    // io_context for re-creating the socket on retry.
    boost::asio::io_context& io_;

    // Set once by start() before any async work; mutable so the manager can
    // update connection state on the caller's ComponentState.
    ComponentState* state_ = nullptr;
    ConnectionType type_ = ConnectionType::unknown;
    ConnectHandler handler_;
    DisconnectHandler disconnect_handler_;
    RelayCallback relay_callback_;
    ForwardCallback forward_callback_;
    SourceRouteForwardedHandler source_route_forwarded_handler_;
    ReplyMessageHandler message_handler_;
    NodeDiscoveryRespHandler node_discovery_resp_handler_;
    OriginatorKeyLookup originator_key_lookup_;
    OriginatorKeyInvalidHandler originator_key_invalid_handler_;
    std::string userAgent_;

    // Upper bound on connection attempts made in one selection pass (see
    // start()).  It no longer gates retries by a per-peer counter: a peer that
    // fails is skipped until its nextRetryAt, and may be attempted again on a
    // later pass, so it is never given up on permanently.
    uint32_t maxRetries_ = 3;
    int tcpTimeout_ = 0;
    int maxClockSkew_ = 0;
    int helloTimeout_ = 0;

    bool running_ = false;
    bool stopped_ = false;
    bool closing_ = false;

    // True once the handshake has completed.  Cleared when the established
    // connection ends.  Distinguishes an established connection that has gone
    // (which the disconnect handler must report) from an attempt that never
    // established (which the ConnectHandler already reported).
    bool established_ = false;

    // Latches once the disconnect has been reported, so the handler runs at
    // most once however many teardown paths end up running.
    bool disconnect_notified_ = false;

    // Maximum frame size for reading the hello message.
    static constexpr std::size_t kMaxFrameSize = 1 * 1024 * 1024;

    // Extension granted to a peer whose hello had already arrived when the
    // hello timer expired (see on_hello_timer).
    static constexpr int kHelloGraceSeconds = 1;

    // Whether `gen` names the attempt in progress.
    bool is_current_attempt(uint64_t gen) const { return gen == attempt_gen_; }

    // Identity of the attempt in progress: bumped by try_next() every time an
    // attempt begins.  Every completion handler armed for an attempt captures
    // the value and ignores itself once it no longer matches, so a completion
    // abandoned by fail_attempt() -- closing the socket completes it with
    // operation_aborted, and the completion is deferred until after try_next()
    // has dialed the next peer -- cannot tear down the attempt that replaced
    // it.  `stopped_` alone cannot do this: fail_attempt() deliberately leaves
    // it false so the rest of the pass can run.  It also keeps every log line
    // and cache record attributed to the peer the handler actually belongs to.
    uint64_t attempt_gen_ = 0;

    // Disarm tokens for the two handshake timers.  A timer's cancel() cannot
    // recall a wait whose completion the reactor has already queued, and such a
    // completion arrives with no error -- indistinguishable from a genuine
    // expiry by its error code alone.  Each arm therefore takes the next token
    // and each cancel invalidates the outstanding one, so a handler whose token
    // no longer matches is a timeout that was cancelled before it ran.  The
    // other two timers do not need a token: their cancels all happen as a
    // connection ends, where `stopped_` and the attempt generation already
    // reject a late expiry.
    uint64_t tcp_timer_gen_ = 0;
    uint64_t hello_timer_gen_ = 0;

    // True once the hello timeout has been extended for a peer whose data had
    // already arrived (see on_hello_timer).  Reset for each attempt, so a peer
    // that dribbles bytes cannot hold an attempt open indefinitely.
    bool hello_grace_used_ = false;

    // Current attempt state
    std::shared_ptr<boost::asio::ip::tcp::socket> socket_;

    // Serialises writes: Boost.Asio allows only one write per socket.
    std::shared_ptr<dqvn::WriteQueue> writes_;
    boost::asio::steady_timer hello_timer_;
    boost::asio::steady_timer tcp_timer_;
    boost::asio::steady_timer discovery_timer_;
    boost::asio::steady_timer keepalive_timer_;
    boost::asio::steady_timer client_retry_timer_;

    // True when set_client_retry_policy() was called: maxRetries_ is a
    // per-peer attempt limit and selection ignores persisted retry state.
    bool client_retry_mode_ = false;

    // Per-peer attempts and due times for the current client pass (keyed by
    // peer).  Cleared by start().  Only used when client_retry_mode_ is true.
    std::map<Peer, ClientPeerRetry> client_retries_;

    // Generation token for the client retry timer (see arm/cancel).
    uint64_t client_retry_timer_gen_ = 0;
    boost::asio::streambuf read_buf_ = boost::asio::basic_streambuf(kMaxFrameSize);
    // Whether an async read is currently outstanding on the socket.  Set when a read starts, cleared by its
    // completion; finish_close() checks it before draining the receive queue, because a synchronous read beside an
    // in-flight async one is undefined.
    bool read_armed_ = false;
    std::optional<std::pair<Peer, PeerInfo>> current_candidate_;

    // The peer to dial, when the caller chose it (see set_target_peer).
    std::optional<Peer> target_peer_;

    // Seconds between peer discovery requests; 0 means disabled.
    int peerDiscoveryInterval_ = 0;

    // Keepalive configuration (see KeepaliveController).
    dqvn::KeepaliveController keepalive_;
    int idlePingTimeout_ = 0;

    // Number of connection attempts made in the current selection pass, capped
    // by maxRetries_.  Reset by start().
    uint32_t attempts_made_ = 0;

    // Remote peer id extracted from the validated hello, stored between
    // on_message_read() and on_hello_written() (where succeed() is called).
    std::string remote_id_;

    // The shard identity this manager advertises in its nodeHello_v1 (zero
    // for a client), and the shard the remote advertised in its hello, read
    // by the node's sync driver once the connection is established.
    uint16_t shard_bitmask_ = 0x0000;
    uint16_t shard_value_ = 0x0000;
    uint16_t peer_shard_bitmask_ = 0x0000;
    uint16_t peer_shard_value_ = 0x0000;

    // The msgId of the hello read for the attempt in progress, from the frame
    // header and set as soon as the frame deserializes.  A refused hello is
    // answered with an error_v1 whose inResponseTo names it, so the peer can
    // correlate the refusal with the frame that caused it (see
    // on_message_read).  Cleared when the attempt ends, with the rest of the
    // attempt's identity.
    std::string hello_msg_id_;

    // What the hello revealed the remote to be (node or client).  With this
    // manager's own `type_` it says whether the connection is node-to-node,
    // which decides whether a message may be relayed through it (see
    // dispatch_established).
    ConnectionType remote_type_ = ConnectionType::unknown;

    // Remote peer's public key PEM captured during hello validation, used
    // for the TOFU comparisons and for re-advertising the identity.
    std::string remote_pubkey_pem_;

    // The parsed form of remote_pubkey_pem_, handed to the established handler
    // so no frame re-parses the PEM (task 34).  Held for the life of the
    // connection so it stays valid even if KeyCache evicts the entry.
    std::shared_ptr<const crypto::KeyPair> remote_key_;

    // Ceiling on a relayed message's ttl (see set_max_ttl); 0 disables it.
    int max_ttl_ = 0;

    // The shared established-state receive pipeline (see
    // EstablishedMessageHandler).  Built once the handshake completes and
    // destroyed when the connection ends; null before and after.
    std::unique_ptr<EstablishedMessageHandler> established_handler_;
};

} // namespace dqvn

#endif // DQVN_OUTBOUNDCONNECTIONMANAGER_H
