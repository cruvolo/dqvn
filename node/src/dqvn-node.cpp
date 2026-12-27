// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>
#include <boost/program_options.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <functional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <CallsignPubKeyStore.h>
#include <ClientCache.h>
#include <Config.h>
#include <HashTree.h>
#include <Identity.h>
#include <IrcClient.h>
#include <JsonParse.h>
#include <KeyCache.h>
#include <KeyQueryHandler.h>
#include <KeyQueryManager.h>
#include <Log.h>
#include <MatchCoordinator.h>
#include <PeerCache.h>
#include <QslDelivery.h>
#include <QslLedger.h>
#include <QslPublisher.h>
#include <QslReceiver.h>
#include <Qsl.h>
#include <QslRecordStore.h>
#include <Platform.h>
#include <PublicIpAddress.h>
#include <StoreSpaceGuard.h>
#include <Util.h>
#include <crypto/KeyPair.h>
#include <libdqvn.h>

#include "node_version.h"
#include "NodeNodeConnectionManager.h"
#include "NodeState.h"
#include "NodeSyncDriver.h"
#include "NodeStoreService.h"
#include <PendingMessageQueue.h>
#include "StoreControl.h"
#include "TcpServer.h"

namespace po = boost::program_options;

using dqvn::Log;

namespace
{

// Minimum seconds between peer/client cache writes.  The node mutates these
// caches in bursts -- a discovery response inserts a peer and then sets several
// identity fields on it, and the client cache is touched for every message on a
// client connection -- and each write is a temp file, an fsync, and a rename,
// so writing every change at once turns one message into a batch of disk
// writes.  Changes within this window coalesce into a single write; the cache
// destructors flush anything still pending when the node exits.
constexpr int kCacheSaveIntervalSeconds = 5;

// The node accepts only global options.  Unlike dqvn-client there is no
// command word: the daemon has a single mode of operation, so the command
// sub-options and the hidden positional "command" key are absent.
po::options_description
options()
{
    po::options_description desc("Options");
    desc.add_options()
        ("help,h", "print this help message and exit")
        ("version", "print version information and exit")
        ("trace", "enable trace-level logging (most verbose)")
        ("debug", "enable debug-level logging")
        ("quiet", "only log warnings and above")
        ("foreground", "run in the foreground instead of daemonizing")
        ("logstderr", "write logs to standard error (requires --foreground)")
        ("logstdout", "write logs to standard output (requires --foreground)")
        ("no-discovery", "disable peer discovery: no IRC clients, no DNS seeding, no fallback seeds")
        ("config", po::value<std::string>(),
         "path to the configuration file (default: config.jsonc in the platform config directory)")
        ("listenAddr", po::value<std::string>(),
         "IP address to bind the TCP listener to (overrides node.listenAddr in the configuration)")
        ("listenPort", po::value<uint16_t>(),
         "TCP port to bind the TCP listener to, 1-65535 (overrides node.listenPort in the configuration)");
    return desc;
}

void
print_usage(std::ostream& os)
{
    os << "Usage: dqvn-node [options]\n"
          "\n"
          "DQVN validation node daemon.\n"
          "\n"
       << options();
}

// Start one IRC peer-discovery client per advertised identity and return them
// so the caller keeps them alive for the life of the io_context.  `self_peers`
// are the identities the node advertises for incoming connections (the
// node.advertiseAddr pairs when configured, otherwise the host's public
// addresses each paired with the listening port) -- so a peer that sees a nick
// in the discovery channel can connect back to the node.  The same clients also
// discover peers: every discovery nick the channel advertises is added to
// `cache` under `network`, except this node's own advertised identities (its
// own nicks are on the channel too), so the node never caches itself.  The
// discovery server, port, channel, and `node_prefix` come from the configured
// network profile's IRC settings.
//
// An empty `self_peers` list means the host's public addresses could not be
// determined (and no advertiseAddr is configured); the caller skips IRC
// discovery in that case, so this function is only reached with a non-empty
// list.
std::vector<std::unique_ptr<dqvn::IrcClient>>
start_irc_discovery(boost::asio::io_context& io,
                    const std::string& network,
                    dqvn::PeerCache& cache,
                    const std::string& server,
                    uint16_t server_port,
                    dqvn::IrcTlsMode tls,
                    const std::string& channel,
                    const std::string& node_prefix,
                    const std::vector<dqvn::Peer>& self_peers)
{
    std::vector<std::unique_ptr<dqvn::IrcClient>> clients;

    for (const dqvn::Peer& self : self_peers) {
        const dqvn::IrcIdentity identity =
            dqvn::irc_identity_from_address(self.address, self.port, node_prefix);
        dqvn::IrcClient::Config config;
        config.server = server;
        config.port = server_port;
        config.tls = tls;
        config.nick = identity.nick;
        config.username = identity.username;
        config.realname = identity.nick;
        config.channel = channel;
        auto client = std::make_unique<dqvn::IrcClient>(io, config);

        // Discover peers from the channel's nick list and from nodes that join
        // while the daemon is connected.  `network` and `self_peers` are copied
        // in: this function returns while the clients live on, but `cache` (a
        // main local) outlives them, so it is captured by reference.  All
        // callbacks run on the io_context thread, so PeerCache::add() is not
        // raced.  add_irc_peers deduplicates, so the several clients (one per
        // identity, all on the same channel) settle on one cache entry; it also
        // skips this node's own identities (address AND advertised port), so
        // the node never caches itself.
        client->set_nicklist_callback(
            [network, &cache, self_peers, node_prefix](
                const std::string&, const std::vector<std::string>& nicks) {
                dqvn::add_irc_peers(cache, network, nicks, true, self_peers, node_prefix);
            });
        client->set_user_join_callback(
            [network, &cache, self_peers, node_prefix](
                const std::string&, const std::string& nick) {
                dqvn::add_irc_peers(cache, network, {nick}, true, self_peers, node_prefix);
            });

        client->start();
        // The log line shows the advertised identity in unambiguous
        // address:port format (bracketed for IPv6).
        std::string display = dqvn::format_address_port(
            self.address.to_string(), self.port);
        Log::info() << "irc peer client for " << display << " as nick "
                    << identity.nick << " joining " << channel;
        clients.push_back(std::move(client));
    }
    return clients;
}

// ---------------------------------------------------------------------------
// Operator-requested diagnostic dump
//
// The node installs a diagnostic trigger (see
// Platform::install_diagnostic_trigger): on POSIX an operator sends SIGUSR1
// and the node logs a snapshot of what it currently knows.  The dump gathers
// in one place the state an operator would otherwise have to reassemble from
// scattered debug lines: the node's identity, the addresses it advertises, its
// connection table, and the sizes of the peer and client caches.
//
// The dump runs on the io_context thread, so it must be brief: the node
// services no sockets while it logs.  It only ever runs on an explicit
// operator request, so that cost is acceptable.
// ---------------------------------------------------------------------------

const char*
connection_state_name(dqvn::ConnectionState state)
{
    switch (state) {
    case dqvn::ConnectionState::disconnected:
        return "disconnected";
    case dqvn::ConnectionState::connecting:
        return "connecting";
    case dqvn::ConnectionState::hello_wait:
        return "hello_wait";
    case dqvn::ConnectionState::established:
        return "established";
    case dqvn::ConnectionState::closing:
        return "closing";
    case dqvn::ConnectionState::closed:
        return "closed";
    }
    return "unknown";
}

const char*
connection_type_name(dqvn::ConnectionType type)
{
    switch (type) {
    case dqvn::ConnectionType::unknown:
        return "unknown";
    case dqvn::ConnectionType::node:
        return "node";
    case dqvn::ConnectionType::client:
        return "client";
    }
    return "unknown";
}

// Commit the store when the node stops.
//
// Every clean stop -- the event loop returning after an operator's SIGINT or
// SIGTERM, the loop returning for any other reason, and an exception escaping
// io.run() -- leaves the store's table staged in the journal.  This writes the
// checkpoint, so the next start loads a table instead of replaying records and
// scanning for the difference (docs/hash-storage.md 8.2).  It runs after the
// io_context has stopped, so no handler is touching the store, and before the
// store itself is destroyed, because it is declared after the store.
//
// A store stopped for an export has already checkpointed and released
// writer.lock, so there is nothing to do and nothing it may write.  The fatal
// error path calls std::_Exit() and bypasses this on purpose: the store is
// crash-consistent, and a stop for manual intervention is reported by the
// journal replay on the next start.
class StoreCheckpointOnExit
{
public:
    explicit StoreCheckpointOnExit(dqvn::HashTree& store)
        : store_(store)
    {
    }

    StoreCheckpointOnExit(const StoreCheckpointOnExit&) = delete;
    StoreCheckpointOnExit& operator=(const StoreCheckpointOnExit&) = delete;

    ~StoreCheckpointOnExit()
    {
        // A destructor must not throw (it would terminate during unwinding),
        // and a failed checkpoint is not a reason to hide the shutdown: the
        // journal still describes the table, and the next start replays it.
        if (store_.is_quiesced())
            return;
        try {
            store_.flush();
            store_.checkpoint();
            Log::info() << "submission store " << store_.store_root()
                        << ": checkpointed at shutdown, epoch " << store_.epoch();
        } catch (const std::exception& e) {
            Log::error() << "submission store " << store_.store_root()
                         << ": checkpoint at shutdown failed: "
                         << dqvn::sanitize_log_text(e.what());
        } catch (...) {
            Log::error() << "submission store " << store_.store_root()
                         << ": checkpoint at shutdown failed (unknown exception type)";
        }
    }

private:
    dqvn::HashTree& store_;
};

// Log the diagnostic snapshot.  `state` is the live node state, the caches are
// the process's peer and client caches, and `store` is the submission store,
// or nullptr before it has been opened.  Every line carries the "diag" prefix
// so an operator can pull the snapshot out of a busy log.
void
dump_diagnostics(const dqvn::node::NodeState& state,
                 const dqvn::PeerCache& peer_cache,
                 const dqvn::ClientCache& client_cache,
                 const dqvn::HashTree* store)
{
    Log::info() << "diag: os " << dqvn::Platform::instance().os_name()
                << ", pid " << dqvn::Platform::instance().pid()
                << ", node id " << state.id()
                << ", network \"" << state.network() << "\"";

    // The identities this node advertises in NodeHello.
    if (state.listening_on().empty()) {
        Log::info() << "diag: listening on (none)";
    } else {
        std::ostringstream oss;
        for (std::size_t i = 0; i < state.listening_on().size(); ++i) {
            if (i != 0)
                oss << ", ";
            oss << state.listening_on()[i];
        }
        Log::info() << "diag: listening on " << oss.str();
    }

    // The connection table, one line per tracked connection, so a socket leak
    // or a handshake stuck in a non-established state is visible without
    // having raised the log level in advance.
    const std::deque<dqvn::Connection>& connections = state.connections();
    Log::info() << "diag: " << connections.size()
                << " tracked connections, "
                << state.count_established(dqvn::ConnectionType::node)
                << " established nodes, "
                << state.count_established(dqvn::ConnectionType::client)
                << " established clients";
    for (const dqvn::Connection& conn : connections) {
        const std::string peer_addr =
            dqvn::format_address_port(conn.peer.address.to_string(), conn.peer.port);
        std::ostringstream oss;
        oss << "diag:   [" << conn.conn_id << "] "
            << (conn.inbound ? "in " : "out ")
            << connection_type_name(conn.type) << " "
            << connection_state_name(conn.state) << " " << peer_addr;
        // The local side of the 4-tuple, when the owner recorded it.  It distinguishes connections from the same
        // remote host that arrived on different local listeners.
        if (conn.local.port != 0) {
            oss << " local=" << dqvn::format_address_port(conn.local.address.to_string(), conn.local.port);
        }
        if (conn.peer_info)
            oss << " id=" << conn.peer_info->id;
        Log::info() << oss.str();
    }

    Log::info() << "diag: peer cache " << peer_cache.size()
                << " peers, " << peer_cache.peers(state.network()).size()
                << " for network \"" << state.network() << "\"";
    Log::info() << "diag: client cache " << client_cache.size()
                << " clients";

    // The submission store: the numbers an operator would otherwise have to
    // reconstruct from the startup line and the control channel.  The counts
    // come from the in-memory table and read no bucket file; the space numbers
    // are the last check's, which is what a refusal would cite.
    if (store == nullptr) {
        Log::info() << "diag: store (not open yet)";
        return;
    }
    const dqvn::HashTree::TreeStats stats = store->stats();
    const dqvn::HashTree::SpaceReport& space = store->space_report();
    Log::info() << "diag: store " << store->store_root() << ": " << stats.records
                << " records in " << stats.buckets_with_records << " buckets, "
                << stats.bytes << " bucket bytes, largest bucket "
                << stats.max_bucket_entries << " entries, " << stats.max_bucket_bytes
                << " bytes";
    Log::info() << "diag: store journal " << store->journal_bytes() << " bytes, epoch "
                << store->epoch() << ", repaired tails " << stats.repaired_tails
                << ", repaired journals " << stats.repaired_journals
                << ", damaged buckets " << stats.damaged_buckets;
    Log::info() << "diag: store space " << dqvn::HashTree::space_state_token(space.state)
                << ": " << space.store_bytes << " of " << space.max_store_bytes
                << " bytes, " << space.free_bytes << " free of " << space.min_free_bytes
                << (store->is_quiesced() ? ", quiesced for export" : "");
}

// Clear the connection lifecycle callbacks the sync driver installed before
// the driver object is destroyed.  Main declares this guard after the driver,
// so it runs first; a connection torn down afterwards cannot then call into a
// destroyed driver.
class SyncCallbackGuard
{
public:
    SyncCallbackGuard(dqvn::node::TcpServer& server,
                      dqvn::node::NodeNodeConnectionManager& outbound)
        : server_(server)
        , outbound_(outbound)
    {
    }

    SyncCallbackGuard(const SyncCallbackGuard&) = delete;
    SyncCallbackGuard& operator=(const SyncCallbackGuard&) = delete;

    ~SyncCallbackGuard()
    {
        try {
            server_.set_node_connection_callbacks(nullptr, nullptr);
            outbound_.set_node_connection_callbacks(nullptr, nullptr);
        } catch (...) {
        }
    }

private:
    dqvn::node::TcpServer& server_;
    dqvn::node::NodeNodeConnectionManager& outbound_;
};

// Answer over the connection a message arrived on.  The reply surface is the
// one EstablishedMessageHandler supplies, identical for an accepted connection
// and one this node dialed; an unset callback is treated as a failed send so
// the no-op case cannot throw out of the read handler.
bool
reply_send(const dqvn::node::TcpServer::ConnectionReply& reply,
           const dqvn::Message& msg)
{
    if (!reply.send)
        return false;
    return reply.send(msg);
}

bool
reply_error(const dqvn::node::TcpServer::ConnectionReply& reply,
            const std::string& in_response_to,
            int error_num,
            const std::string& error_msg)
{
    if (!reply.send_error)
        return false;
    return reply.send_error(in_response_to, error_num, error_msg);
}

// Resolve a connection id to the established connection that carried it, on
// either half of the node's connections.  Used by the pending submission queue
// (T44) for a reply sent later than the frame it answers: the lookup names the
// original connection and never a newer one that may present the same peer id.
struct ConnectionLookup
{
    const dqvn::node::TcpServer* server = nullptr;
    const dqvn::node::NodeNodeConnectionManager* outbound = nullptr;

    dqvn::node::ConnectionHandle operator()(uint64_t conn_id) const
    {
        if (conn_id == 0)
            return dqvn::node::ConnectionHandle();
        if (server) {
            dqvn::node::ConnectionHandle handle =
                server->connection_for_conn_id(conn_id);
            if (handle)
                return handle;
        }
        if (outbound)
            return outbound->connection_for_conn_id(conn_id);
        return dqvn::node::ConnectionHandle();
    }
};

// The error detail for ERR_SUBMISSION_UNKNOWN_KEY, the same wording the
// submission path uses for a key it does not know, with an optional reason
// appended for a queued frame that expired or was evicted (T44).
std::string
unknown_key_detail(const std::string& fingerprint, const char* reason = nullptr)
{
    std::string detail = "qsoSubmission_v1: publicKeyFingerprint \""
        + fingerprint
        + "\" names no callsign signing key known to this node";
    if (reason != nullptr)
        detail += std::string(" (") + reason + ")";
    return detail;
}

// A reply surface for a queued submission re-activated after its callsign
// signing key arrives (T44).  It sends the reply over the same connection the
// original frame arrived on -- looked up by its connection id -- along the
// return route reversed from the frame's seenBy, exactly as the connection's
// EstablishedMessageHandler::Reply would have done while the frame was fresh.
// When the connection has gone, the lookup is empty and the ack or error is
// dropped and logged, the same guard T26 applies to a dead connection.
class QueuedReplySender
{
public:
    QueuedReplySender(const dqvn::node::NodeState& node,
                      const dqvn::Message& original,
                      uint64_t conn_id,
                      const ConnectionLookup& lookup)
        : node_(node)
        , original_(original)
        , conn_id_(conn_id)
        , lookup_(lookup)
    {
    }

    dqvn::node::TcpServer::ConnectionReply reply()
    {
        dqvn::node::TcpServer::ConnectionReply surface;
        surface.send = std::bind(&QueuedReplySender::send_direct_message,
                                 this, std::placeholders::_1);
        surface.send_error = std::bind(&QueuedReplySender::send_direct_error,
                                       this, std::placeholders::_1,
                                       std::placeholders::_2,
                                       std::placeholders::_3);
        surface.send_routed = std::bind(&QueuedReplySender::send_routed_payload,
                                        this, std::placeholders::_1,
                                        std::placeholders::_2);
        surface.send_routed_error =
            std::bind(&QueuedReplySender::send_routed_error, this,
                      std::placeholders::_1, std::placeholders::_2,
                      std::placeholders::_3);
        return surface;
    }

    bool send_routed_payload(const dqvn::Message& /*received*/,
                             std::unique_ptr<dqvn::MsgPayload> payload)
    {
        return send_payload(std::move(payload));
    }

    bool send_direct_message(const dqvn::Message& msg)
    {
        const dqvn::node::ConnectionHandle handle = lookup_(conn_id_);
        if (!handle) {
            Log::warn() << "connection " << conn_id_
                        << ": queued message " << original_.header().msgId
                        << " cannot be answered: the connection is gone";
            return false;
        }
        try {
            handle(msg);
            return true;
        } catch (const std::exception& e) {
            Log::error() << "connection " << conn_id_
                         << ": failed to send direct reply for queued message "
                         << original_.header().msgId << ": "
                         << dqvn::sanitize_log_text(e.what());
            return false;
        }
    }

    bool send_direct_error(const std::string& in_response_to,
                           int error_num,
                           const std::string& error_msg)
    {
        if (dqvn::is_reply_message_type(original_.header().msgType)) {
            Log::warn() << "connection " << conn_id_ << ": not answering "
                        << original_.header().msgType << " "
                        << original_.header().msgId << " with error "
                        << error_num << ": a reply is never answered with an error_v1";
            return false;
        }
        if (original_.header().seenBy.empty()) {
            Log::error() << "connection " << conn_id_
                         << ": cannot address a direct error for queued message "
                         << original_.header().msgId << ": seenBy is empty";
            return false;
        }
        auto payload = std::make_unique<dqvn::ErrorPayload>();
        payload->origin = node_.id();
        payload->inResponseTo = dqvn::is_valid_msg_id(in_response_to)
            ? in_response_to
            : std::string();
        payload->errorNum = error_num;
        payload->errorMsg = dqvn::sanitize_utf8(error_msg);
        try {
            const auto now = dqvn::now();
            dqvn::Message response(std::move(payload), node_,
                                   original_.header().seenBy.back(), now + 30);
            return send_direct_message(response);
        } catch (const std::exception& e) {
            Log::error() << "connection " << conn_id_
                         << ": failed to build direct error for queued message "
                         << original_.header().msgId << ": "
                         << dqvn::sanitize_log_text(e.what());
            return false;
        }
    }

    bool send_routed_error(const dqvn::Message& /*received*/,
                           int error_num,
                           const std::string& error_msg)
    {
        if (dqvn::is_reply_message_type(original_.header().msgType)) {
            Log::warn() << "connection " << conn_id_ << ": not answering "
                        << original_.header().msgType << " "
                        << original_.header().msgId << " with error "
                        << error_num
                        << ": a reply is never answered with an error_v1";
            return false;
        }
        auto payload = std::make_unique<dqvn::ErrorPayload>();
        payload->origin = node_.id();
        payload->inResponseTo = dqvn::is_valid_msg_id(original_.header().msgId)
            ? original_.header().msgId
            : std::string();
        payload->errorNum = error_num;
        payload->errorMsg = dqvn::sanitize_utf8(error_msg);
        return send_payload(std::move(payload));
    }

private:
    bool send_payload(std::unique_ptr<dqvn::MsgPayload> payload)
    {
        if (!payload) {
            Log::error() << "connection " << conn_id_
                         << ": cannot send a null reply for queued "
                            "qsoSubmission_v1 "
                         << original_.header().msgId;
            return false;
        }
        const dqvn::node::ConnectionHandle handle = lookup_(conn_id_);
        if (!handle) {
            Log::warn() << "connection " << conn_id_
                        << ": queued qsoSubmission_v1 "
                        << original_.header().msgId << " from "
                        << original_.header().src
                        << " cannot be answered: the connection is gone";
            return false;
        }

        // Same return route the established handler builds: the frame's seenBy
        // reversed with this node dropped from the head.
        dqvn::Message stamped = original_;
        stamped.header_mutable().seenBy.push_back(node_.id());
        const dqvn::Message::ReturnRoute route =
            dqvn::Message::build_return_route(stamped, node_.id());
        if (!route) {
            Log::error() << "connection " << conn_id_
                         << ": cannot route a reply for queued qsoSubmission_v1 "
                         << original_.header().msgId << " from "
                         << original_.header().src
                         << ": no return route can be built from seenBy";
            return false;
        }

        try {
            const auto now = dqvn::now();
            dqvn::Message response(std::move(payload), node_, route.dest,
                                   now + 30, route.hops);
            handle(response);
            Log::info() << "connection " << conn_id_ << ": sending "
                        << response.header().msgType << " "
                        << response.header().msgId << " to " << route.dest
                        << " via " << route.hops.front()
                        << " for queued qsoSubmission_v1 "
                        << original_.header().msgId;
            return true;
        } catch (const std::exception& e) {
            Log::error() << "connection " << conn_id_
                         << ": failed to send a reply for queued "
                            "qsoSubmission_v1 "
                         << original_.header().msgId << ": "
                         << dqvn::sanitize_log_text(e.what());
            return false;
        }
    }

    const dqvn::node::NodeState& node_;
    const dqvn::Message& original_;
    uint64_t conn_id_;
    const ConnectionLookup& lookup_;
};

// The node's handling of a callsignSigningKey_v1: the key a station signs its
// QSO submissions with, which it publishes ahead of the batch that references it
// (T45, gh issue #38).
//
// The connection has already validated the frame and relayed it to the node's
// peers -- CallsignSigningKeyPayload::validate() refuses a PEM and a fingerprint
// that disagree, and a broadcast is flooded before the node's handler runs -- so
// what is left is the store's own turn.  The key is checked against the DQ8 rules
// again and, when it passes, kept in memory and written to one file per
// fingerprint; a key the store refuses is answered with error_v1 and not stored.
// That refusal is defense in depth: the checks are the same ones the payload
// validator applies a layer earlier, so a frame that reaches this handler has
// normally passed them already, and the answer is what keeps the store's
// contract true for any other caller that feeds it.
//
// Nothing else is done with the key.  Whether a QSO's callsign signature is valid
// cannot be known until a match decrypts the payload (DQ8, M6), and any trust or
// reputation weight for a key is M8: a node that stores a key asserts nothing
// about the station behind it beyond "this is the key that fingerprint names".
void
handle_callsign_signing_key(dqvn::CallsignPubKeyStore& store,
                            dqvn::PendingMessageQueue* pending,
                            uint64_t conn_id,
                            const dqvn::Message& msg,
                            const dqvn::node::TcpServer::ConnectionReply& reply)
{
    const auto& key_payload =
        static_cast<const dqvn::CallsignSigningKeyPayload&>(msg.payload());
    const std::string& fingerprint = key_payload.publicKeyFingerprint;

    bool stored = false;
    try {
        stored = store.add(fingerprint, key_payload.publicKey);
    } catch (const dqvn::ProtocolException& e) {
        // The key itself is wrong: the peer's frame is refused the way any other
        // payload that fails its validation is, and nothing is stored.
        Log::warn() << "connection " << conn_id << ": refused callsignSigningKey_v1 "
                    << msg.header().msgId << " from " << msg.header().src
                    << ": " << dqvn::sanitize_log_text(e.what());
        reply_error(reply, msg.header().msgId, e.error_num(), e.what());
        return;
    } catch (const std::exception& e) {
        // The key is valid and could not be kept: an internal fault rather than
        // the peer's, so the detail goes to the local log and the peer is told
        // the code and a fixed sentence.  The key is not in memory either, so
        // answering the peer the same way twice is honest.
        Log::error() << "connection " << conn_id
                     << ": cannot store the callsign signing key from "
                     << msg.header().src << ": " << dqvn::sanitize_log_text(e.what());
        reply_error(reply, msg.header().msgId, dqvn::ERR_INTERNAL,
                    "the callsign signing key could not be stored");
        return;
    }

    // A key the store already held is not news -- a client publishes its key
    // before every batch of submissions -- so it is logged below info: it
    // changes nothing, and a peer that repeats a key must not be able to fill
    // the node's log with it.
    if (stored) {
        Log::info() << "connection " << conn_id << ": callsign signing key " << fingerprint
                    << " from " << msg.header().src << " stored";
    } else {
        Log::debug() << "connection " << conn_id << ": callsign signing key " << fingerprint
                     << " from " << msg.header().src << " already held";
    }
    if (pending != nullptr) {
        dqvn::KeyIdentifier key;
        key.type = dqvn::KeyIdentifier::Type::callsign;
        key.fingerprint = fingerprint;
        const std::size_t resolved = pending->notify_key_available(key);
        if (resolved > 0) {
            Log::info() << "callsign signing key " << fingerprint << " arrived; "
                        << "re-activating " << resolved
                        << " queued qsoSubmission_v1 frame(s)";
        } else {
            Log::debug() << "connection " << conn_id << ": callsign signing key "
                         << fingerprint << " released 0 pending message(s)";
        }
    }
}

// A bucket id as a log line spells it, matching the store's own lines: the four
// hex digits the bucket's path is built from (docs/hash-storage.md 7).
std::string
bucket_text(uint16_t bucket)
{
    std::ostringstream oss;
    oss << std::hex << std::setw(4) << std::setfill('0') << bucket;
    return oss.str();
}

// A shard as a log line names it, matching the store's own wording: the depth
// the mask implies, the mask and the value.
std::string
shard_text(const dqvn::HashTree::ShardMask& shard)
{
    return "depth " + std::to_string(shard.depth()) + ", mask "
        + bucket_text(shard.bitmask) + ", value " + bucket_text(shard.value);
}

// A `key_known` predicate that answers "known" for every fingerprint.  The
// structural check of T18 (validate_qso_submission_payload) asks two kinds of
// question: whether the payload is shaped as protocol.md requires, and whether
// the callsign signing key it names has been published.  Only the second needs
// the node's key store, so the check is run with this predicate for the shape
// rules and the store is asked separately, which is what lets each refusal
// carry the error number protocol.md gives it (ERR_SUBMISSION_BAD_FORMAT and
// ERR_SUBMISSION_UNKNOWN_KEY).
bool
every_key_known(const std::string& /*fingerprint*/)
{
    return true;
}

// What the node did with one qsoSubmission_v1 frame, and what the ack path
// (T26) answers the submitting client with.  Three of these are DQ2's
// acknowledgement cases -- an ack for a record this node now holds, and a NACK
// carrying `highest_revision` for a repeat of a record already stored -- and
// the other two are answered by nobody: a refusal is an error_v1, and a
// submission for another shard is relayed without an answer (DQ17).
struct SubmissionVerdict
{
    enum class Result
    {
        kStored,         // the record was handed to the store
        kUpdated,        // the same entry id was re-framed with a later time register
        kDuplicate,      // a repeat of a record this node already holds
        kRevisionNeeded, // same revision with different award data
        kQueued,         // held pending its unknown callsign signing key (T44)
        kRefused,        // this node refused the frame: see error_num and detail
        kOtherShard,     // outside this node's shard: relayed, not stored, not acked
    };

    Result result = Result::kRefused;

    // When kRefused: the protocol error the submitting client is told, and the
    // reason.  The detail is the peer-facing text, so an internal failure is
    // logged in full and reported as a fixed sentence, as elsewhere.
    int error_num = 0;
    std::string detail;

    // When kDuplicate, kUpdated or kRevisionNeeded: the highest revision
    // already stored for the submission's (matchHash, publicKeyFingerprint)
    // pair, which is the revision a further submission must exceed to be
    // accepted (DQ2).  All three results are NACKs: the record was already
    // held or the revision conflicts with one that is.
    int highest_revision = 0;

    // When kStored, kUpdated, kDuplicate or kRevisionNeeded: this node's own
    // receipt time for the record, which is the ack's `storedAt` -- never the
    // submission's issuedAt (protocol.md, "QSO Submission Ack").
    int64_t stored_at = 0;

    // Whether the frame arrived from a client, for the handling log line.  It
    // does not decide whether the frame is answered: every node that accepts a
    // submission acknowledges it back to the originator over the return route,
    // whether the frame arrived from the client or from a node peer relaying
    // the broadcast (T26).
    bool from_client = false;
};

// The name a log line gives a verdict, so the line says what happened rather
// than a number.
const char*
submission_result_name(SubmissionVerdict::Result result)
{
    switch (result) {
    case SubmissionVerdict::Result::kStored:
        return "stored (ACK/Success)";
    case SubmissionVerdict::Result::kUpdated:
        return "stored, replacing an older copy (NACK/Refreshed)";
    case SubmissionVerdict::Result::kDuplicate:
        return "already held (NACK/Duplicate)";
    case SubmissionVerdict::Result::kRevisionNeeded:
        return "same revision with different award data (NACK/Revision_needed)";
    case SubmissionVerdict::Result::kQueued:
        return "queued, awaiting callsign signing key";
    case SubmissionVerdict::Result::kRefused:
        return "refused";
    case SubmissionVerdict::Result::kOtherShard:
        return "relayed, not this node's shard";
    }
    return "unknown";
}

// The node's handling of one qsoSubmission_v1 (T25, gh issue #20): the single
// method every submission this node receives passes through, whether it arrived
// from a client on a connection the node accepted, from a node on a connection
// it accepted, or from a node on a connection it dialed.
//
// What a node can check at submission time is exactly DQ8's list, and the
// structural check is the T18 helper.  The callsign signature cannot be verified
// before a match decrypts the payload, the Argon2id ratchet is a client contract
// rather than a node-enforced rule, and the callsigns are inside the ciphertext,
// so a node that stores a submission has stored opacity, not trust: M6 decides
// the rest at match time.
//
// The flood is deliberately not this method's work.  The connection relays a
// broadcast before the node's turn (T43), and that order is the right one: a
// node that cannot validate a submission it is handing on -- because the
// callsign signing key has not reached it yet (T44) -- must still relay it, and
// every node validates the frame for itself.  What is decided here is whether
// *this* node stores the record.
//
// Routing is DQ17.  A submission whose match hash is outside this node's shard
// is relayed by the connection that received it and neither stored nor acked, so
// it returns without touching the store; the nodes of the shard it names hold
// it.
//
// The answer to the submitting client is T26's, built from the verdict this
// returns.  Every node that accepts a submission on its shard answers the
// originator, however the frame reached it: directly from the client or
// relayed by a node peer on an accepted or dialed connection.
SubmissionVerdict
handle_qso_submission(dqvn::HashTree& store,
                      dqvn::CallsignPubKeyStore& callsign_keys,
                      uint64_t conn_id,
                      bool from_client,
                      const dqvn::Message& msg,
                      const char* final_reason = nullptr)
{
    SubmissionVerdict verdict;
    verdict.from_client = from_client;

    const auto& payload =
        static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());

    // Structural validation (T18, DQ8), in the two halves protocol.md names
    // separately.  The helper reports the shape rules and the key check
    // together, so it is run with a predicate that answers "known" and the key
    // store is asked on its own after it; a payload that is both malformed and
    // names an unknown key is reported as malformed, which is the order the
    // helper itself checks in.
    const std::string shape_error =
        dqvn::validate_qso_submission_payload(payload, every_key_known);
    if (!shape_error.empty()) {
        verdict.error_num = dqvn::ERR_SUBMISSION_BAD_FORMAT;
        verdict.detail = shape_error;
        Log::warn() << "connection " << conn_id << ": refused qsoSubmission_v1 "
                    << msg.header().msgId << " from " << msg.header().src << ": "
                    << dqvn::sanitize_log_text(shape_error);
        return verdict;
    }

    // The record the frame carries, in the form the store hashes (6.1).  The
    // structural check above decodes every field this is built from, so a
    // failure here is a defect rather than peer input; it is contained rather
    // than allowed to reach the read handler.
    dqvn::Entry entry;
    try {
        entry = dqvn::Entry::from_submission(msg, payload);
    } catch (const std::exception& e) {
        verdict.error_num = dqvn::ERR_INTERNAL;
        verdict.detail = "the submission could not be read";
        Log::error() << "connection " << conn_id << ": qsoSubmission_v1 "
                     << msg.header().msgId << " from " << msg.header().src
                     << " cannot be turned into a store entry: "
                     << dqvn::sanitize_log_text(e.what());
        return verdict;
    }

    // Routing (DQ17): the bucket is the first 16 bits of the match hash, which
    // is in the clear, so this is a 16-bit comparison rather than a hidden-field
    // problem.  A submission this node does not serve is relayed by the
    // connection that received it, before this handler ran, and is neither
    // stored nor acked here.  This rule runs before the key check so a node
    // outside the shard never queues or answers a frame it is only handing on.
    const uint16_t bucket = dqvn::HashTree::bucket_of(entry.match_hash);
    const dqvn::HashTree::ShardMask shard = store.shard();
    if (!shard.contains(bucket)) {
        verdict.result = SubmissionVerdict::Result::kOtherShard;
        Log::debug() << "connection " << conn_id << ": qsoSubmission_v1 "
                     << msg.header().msgId << " from " << msg.header().src
                     << " is in bucket " << bucket_text(bucket)
                     << ", outside the shard this node serves (" << shard_text(shard)
                     << "); relayed, not stored";
        return verdict;
    }

    // The key's presence is the one check only the receiver can make, and the
    // only rule left once the shape is right: a fingerprint that is not a
    // fingerprint has already been refused above, so the store is only ever
    // asked about a well-formed one.  The node's application layer queues a
    // message with a missing key before reaching this function; a missing key
    // here is the final attempt (timeout, eviction, key error) and is answered
    // with ERR_SUBMISSION_UNKNOWN_KEY like any other validation failure.
    if (!callsign_keys.has(payload.publicKeyFingerprint)) {
        verdict.error_num = dqvn::ERR_SUBMISSION_UNKNOWN_KEY;
        if (final_reason != nullptr) {
            verdict.detail = unknown_key_detail(payload.publicKeyFingerprint,
                                                final_reason);
            Log::warn() << "connection " << conn_id << ": queued qsoSubmission_v1 "
                        << msg.header().msgId << " from " << msg.header().src
                        << " for callsign signing key "
                        << payload.publicKeyFingerprint << " " << final_reason
                        << "; answering error_v1 (err="
                        << dqvn::ERR_SUBMISSION_UNKNOWN_KEY << ")";
        } else {
            verdict.detail = unknown_key_detail(payload.publicKeyFingerprint);
            Log::warn() << "connection " << conn_id << ": refused qsoSubmission_v1 "
                        << msg.header().msgId << " from " << msg.header().src << ": "
                        << dqvn::sanitize_log_text(verdict.detail);
        }
        return verdict;
    }

    // The DQ2 duplicate rule, against this node's own record.  It is not the
    // store's duplicate key: the store dedupes on the entry id of 6.1, which
    // carries the keypart and the callsign signature as well, so a client that
    // re-frames a revision it has already used with different award data would
    // be stored as a second record.  The local submission path refuses that
    // instead, which is the client's signal to bump the revision (DQ2, DQ11).
    // A re-send of the record itself is not refused here: the store's time
    // register decides whether it replaces the stored copy (a later issuedAt,
    // NACK/Refreshed) or leaves the copy as it is (an equal or older one,
    // NACK/Duplicate) (9.4, 9.5).
    const dqvn::HashTree::LookupResult held = store.lookup(entry.match_hash);
    if (held.damaged_bucket) {
        // The bucket cannot be trusted, so this node cannot tell whether it
        // already holds the record, and the store refuses to write a damaged
        // bucket (9.4).  Damage is repaired by a sync with a peer (8.3), not by
        // a submission, so the frame is refused and the operator is told.
        verdict.error_num = dqvn::ERR_INTERNAL;
        verdict.detail = "the submission could not be stored";
        Log::error() << "connection " << conn_id << ": qsoSubmission_v1 "
                     << msg.header().msgId << " cannot be checked against bucket "
                     << bucket_text(bucket) << ", which is damaged; the bucket must be "
                        "repaired from a peer (8.3)";
        return verdict;
    }

    int highest_revision = -1;
    int64_t first_receipt = 0;
    int64_t same_revision_receipt = 0;
    bool same_revision_and_key = false;
    bool same_entry = false;
    for (const dqvn::Entry& stored : held.entries) {
        if (stored.key_fingerprint != entry.key_fingerprint)
            continue;
        // A revision is the non-negative int a submission carries (T18 refuses
        // a negative one), and an entry can only have come from a submission, so
        // narrowing it back to that int is exact and the two are comparable.
        const int stored_revision = static_cast<int>(stored.revision);
        if (stored_revision > highest_revision)
            highest_revision = stored_revision;
        if (stored_revision != static_cast<int>(entry.revision))
            continue;
        same_revision_and_key = true;
        // The ack's storedAt for a duplicate NACK is the stored record's time;
        // keep the newest receipt time among the records held for this
        // revision so a re-framed duplicate reports a real stored time.
        if (static_cast<int64_t>(stored.submitted) > same_revision_receipt)
            same_revision_receipt = static_cast<int64_t>(stored.submitted);
        if (stored.entry_id == entry.entry_id) {
            same_entry = true;
            // The store keeps the receipt time it first recorded for an id it
            // later replaces, so this is the time the record was first held
            // (9.4), which is what the ack reports.
            first_receipt = static_cast<int64_t>(stored.submitted);
        }
    }
    if (same_revision_and_key && !same_entry) {
        verdict.result = SubmissionVerdict::Result::kRevisionNeeded;
        verdict.highest_revision = highest_revision;
        verdict.stored_at =
            same_revision_receipt != 0 ? same_revision_receipt : dqvn::now();
        Log::info() << "connection " << conn_id << ": qsoSubmission_v1 "
                    << msg.header().msgId << " from " << msg.header().src
                    << " re-frames revision " << entry.revision
                    << " with different award data; not stored (a further submission "
                       "must carry a revision greater than " << highest_revision << ")";
        return verdict;
    }

    // Store it.  One frame carries one record -- one timestamp bucket of one
    // side of a QSO -- so the single-entry call is the store's, and it is the
    // documented submission-handler entry point (9.5): it is the batch of one
    // with the full-bucket refusal raised as ERR_BUCKET_FULL.
    dqvn::HashTree::InsertOutcome outcome;
    try {
        store.insert_or_append(entry, outcome);
    } catch (const dqvn::ProtocolException& e) {
        // The store refused the record itself: a bucket at its entry cap
        // (ERR_BUCKET_FULL, 11), or a store paused under its space bounds
        // (ERR_STORE_PAUSED, 7.3).  Both are answers for the submitting client
        // (T26), which is told to retry a paused store later (DQ2).
        verdict.error_num = e.error_num();
        verdict.detail = e.what();
        Log::warn() << "connection " << conn_id << ": refused qsoSubmission_v1 "
                    << msg.header().msgId << " from " << msg.header().src << ": "
                    << dqvn::sanitize_log_text(e.what());
        return verdict;
    } catch (const std::exception& e) {
        // A store that cannot write: a damaged bucket (9.4), or a write that
        // failed.  An internal fault rather than the peer's, so the detail goes
        // to the local log and the peer is told the code and a fixed sentence.
        verdict.error_num = dqvn::ERR_INTERNAL;
        verdict.detail = "the submission could not be stored";
        Log::error() << "connection " << conn_id << ": cannot store qsoSubmission_v1 "
                     << msg.header().msgId << " from " << msg.header().src << ": "
                     << dqvn::sanitize_log_text(e.what());
        return verdict;
    }

    switch (outcome.kind) {
    case dqvn::HashTree::InsertOutcome::kNewHash:
    case dqvn::HashTree::InsertOutcome::kAppendedHash:
        verdict.result = SubmissionVerdict::Result::kStored;
        verdict.stored_at =
            outcome.stored_at != 0 ? static_cast<int64_t>(outcome.stored_at)
                                   : dqvn::now();
        break;
    case dqvn::HashTree::InsertOutcome::kUpdated:
        // The same award, framed later: the stored copy became this one, and
        // the store kept the receipt time it first recorded for the id (9.4).
        // The record was already held, so the client is answered
        // NACK/Refreshed rather than ACK/Success (DQ2).
        verdict.result = SubmissionVerdict::Result::kUpdated;
        verdict.highest_revision = highest_revision >= 0
            ? highest_revision
            : static_cast<int>(entry.revision);
        if (outcome.stored_at != 0)
            verdict.stored_at = static_cast<int64_t>(outcome.stored_at);
        else
            verdict.stored_at = first_receipt != 0 ? first_receipt : dqvn::now();
        break;
    case dqvn::HashTree::InsertOutcome::kDuplicate:
        // A copy of a record this node already holds, with an equal or older
        // time register (9.4): the client is answered NACK/Duplicate, with the
        // highest revision already stored (DQ2).
        verdict.result = SubmissionVerdict::Result::kDuplicate;
        // The lookup above found this entry id stored, so it found the
        // fingerprint too and the revision is known; the fallback is defense in
        // depth.
        verdict.highest_revision = highest_revision >= 0
            ? highest_revision
            : static_cast<int>(entry.revision);
        if (outcome.stored_at != 0)
            verdict.stored_at = static_cast<int64_t>(outcome.stored_at);
        else if (first_receipt != 0)
            verdict.stored_at = first_receipt;
        else if (!outcome.duplicates.empty())
            verdict.stored_at = static_cast<int64_t>(outcome.duplicates.front().submitted);
        else
            verdict.stored_at = dqvn::now();
        break;
    case dqvn::HashTree::InsertOutcome::kRejected:
        // The store refuses an entry it will not hold without an exception
        // (9.5).  The shard rule above has already been applied and the
        // single-entry call raises a full bucket as ERR_BUCKET_FULL, so this is
        // a refusal for a reason this handler does not know: reported as an
        // internal fault rather than guessed at.
        verdict.error_num = dqvn::ERR_INTERNAL;
        verdict.detail = "the submission could not be stored";
        Log::error() << "connection " << conn_id << ": the store refused qsoSubmission_v1 "
                     << msg.header().msgId << " from " << msg.header().src
                     << " without a reason this node understands";
        return verdict;
    }

    Log::info() << "connection " << conn_id << ": qsoSubmission_v1 "
                << msg.header().msgId << " from " << msg.header().src
                << (from_client ? " (client)" : " (node peer)") << " in bucket "
                << bucket_text(bucket) << " (revision " << entry.revision << ") "
                << submission_result_name(verdict.result);
    return verdict;
}

// Answer the submitting client from the verdict handle_qso_submission()
// returned (T26, gh issue #21).  Every node that accepts a submission on its
// shard answers the originator, whether the frame arrived directly from the
// client or was relayed by a node peer on an accepted or dialed connection:
// the connection's shared EstablishedMessageHandler supplies the reply
// surface, which builds the return route from the received frame's seenBy and
// sends it over the connection the frame arrived on (the direct client is the
// one-hop case, where the route holds just the client id).  A submission
// outside this node's shard is relayed without an answer (DQ17).
//
// An accepted submission is answered with qsoSubmissionAck_v1: ACK/Success
// for a newly stored frame, or a NACK with highestRevision (Refreshed,
// Duplicate or Revision_needed) per DQ2.  A refusal is answered with error_v1 carrying the
// verdict's error number and detail; while the store is quiesced that error is
// ERR_STORE_PAUSED rather than a success ack.  A reply the dead connection can
// no longer carry is dropped and logged.
void
answer_qso_submission(const SubmissionVerdict& verdict,
                      const dqvn::Message& msg,
                      uint64_t conn_id,
                      const dqvn::node::TcpServer::ConnectionReply& reply)
{
    if (verdict.result == SubmissionVerdict::Result::kOtherShard
        || verdict.result == SubmissionVerdict::Result::kQueued)
        return;

    const std::string& client_id = msg.header().src;
    const std::string& frame_id = msg.header().msgId;

    if (verdict.result == SubmissionVerdict::Result::kRefused) {
        if (!reply.send_routed_error
            || !reply.send_routed_error(msg, verdict.error_num, verdict.detail)) {
            Log::warn() << "connection " << conn_id << ": could not send "
                           "error_v1 (err="
                        << verdict.error_num << ") for qsoSubmission_v1 "
                        << frame_id << " to " << client_id << "; dropped";
        }
        return;
    }

    // Every outcome but kStored is a NACK naming why the record was not newly
    // accepted (DQ2): Refreshed when a later issuedAt replaced the stored
    // copy, Duplicate for an equal or older repeat, Revision_needed when the
    // same revision carries different award data.
    const char* state = "ACK";
    const char* status = "Success";
    bool nack = false;
    switch (verdict.result) {
    case SubmissionVerdict::Result::kUpdated:
        state = "NACK";
        status = "Refreshed";
        nack = true;
        break;
    case SubmissionVerdict::Result::kDuplicate:
        state = "NACK";
        status = "Duplicate";
        nack = true;
        break;
    case SubmissionVerdict::Result::kRevisionNeeded:
        state = "NACK";
        status = "Revision_needed";
        nack = true;
        break;
    default:
        break;
    }

    if (!reply.send_routed) {
        Log::warn() << "connection " << conn_id << ": no reply surface for "
                    << state << " to qsoSubmission_v1 " << frame_id
                    << " from " << client_id << "; dropped";
        return;
    }

    try {
        const auto& submission =
            static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());

        auto ack = std::make_unique<dqvn::QsoSubmissionAckPayload>();
        ack->inResponseTo = frame_id;
        ack->matchHash = submission.matchHash;
        ack->state = state;
        ack->status = status;
        if (nack)
            ack->highestRevision = verdict.highest_revision;
        ack->storedAt = verdict.stored_at;

        if (!reply.send_routed(msg, std::move(ack))) {
            Log::warn() << "connection " << conn_id << ": could not send "
                        << state << "/" << status << " qsoSubmissionAck_v1 for "
                        << "qsoSubmission_v1 " << frame_id << " to "
                        << client_id << "; dropped";
            return;
        }

        Log::info() << "connection " << conn_id << ": sent qsoSubmissionAck_v1 "
                    << "(" << state << "/" << status
                    << ") for qsoSubmission_v1 " << frame_id << " to "
                    << client_id;
    } catch (const std::exception& e) {
        Log::error() << "connection " << conn_id << ": failed to answer "
                        "qsoSubmission_v1 "
                     << frame_id << " from " << client_id << ": "
                     << dqvn::sanitize_log_text(e.what());
    }
}

// A callsign signing key was stored: take every queued submission naming its
// fingerprint and run it through the normal submission path, as if the frame
// had just arrived (T44).  The reply is sent over the connection it originally
// came on when that connection is still there, and dropped otherwise; the
// record itself is still validated and stored either way.
std::shared_ptr<const dqvn::crypto::KeyPair>
resolve_qsl_node_key(const dqvn::node::NodeState& node,
                     const dqvn::PeerCache& peer_cache,
                     const std::string& network,
                     const std::string& node_id)
{
    if (node_id == node.id())
        return node.keypair();
    if (std::shared_ptr<const dqvn::crypto::KeyPair> cached =
            dqvn::KeyCache::instance().get(node_id)) {
        return cached;
    }
    const std::optional<dqvn::PeerInfo> info =
        peer_cache.identity_info(network, node_id);
    if (!info || info->pubkey.empty())
        return nullptr;
    try {
        return dqvn::KeyCache::instance().load(node_id, info->pubkey);
    } catch (const std::exception& e) {
        Log::warn() << "qsl receiver: cannot parse the cached key for " << node_id
                    << ": " << e.what();
        return nullptr;
    }
}

struct QslBroadcastSender
{
    dqvn::node::TcpServer* server = nullptr;
    dqvn::node::NodeNodeConnectionManager* outbound = nullptr;
    dqvn::node::NodeState* node = nullptr;

    dqvn::QslPublisher::BroadcastResult operator()(const dqvn::Message& msg) const
    {
        if (!node || node->count_established(dqvn::ConnectionType::node) == 0)
            return dqvn::QslPublisher::BroadcastResult::no_peers;
        try {
            const std::set<std::string> exclude;
            if (server)
                server->relay_to_all_inbound_nodes(msg, exclude);
            if (outbound)
                outbound->relay_to_all_outbound_nodes(msg, exclude);
        } catch (const std::exception& e) {
            Log::error() << "qsl publisher: broadcast failed: "
                         << dqvn::sanitize_log_text(e.what());
            return dqvn::QslPublisher::BroadcastResult::failed;
        }
        return dqvn::QslPublisher::BroadcastResult::sent;
    }
};

struct QslConnectionLookup
{
    const dqvn::node::NodeState* node = nullptr;

    std::set<uint64_t> operator()(const std::string& callsign) const
    {
        if (!node)
            return std::set<uint64_t>();
        return node->connections_for_callsign(callsign);
    }
};

struct QslDeliverySender
{
    dqvn::node::TcpServer* server = nullptr;

    bool operator()(uint64_t conn_id,
                    const dqvn::Message& msg,
                    dqvn::WriteQueue::WriteCallback on_write) const
    {
        if (!server)
            return false;
        const dqvn::node::TcpServer::SendWithCallback send =
            server->connection_sender_for_conn_id(conn_id);
        if (!send)
            return false;
        return send(msg, std::move(on_write));
    }
};

// State shared by the node's key-query and pending-message callbacks.  One
// instance lives in main; pointers are set once the objects they name exist,
// before the io_context runs.
struct StoreKeyNotifier
{
    dqvn::PendingMessageQueue* pending = nullptr;
    bool suppress = false;

    void notify(const std::string& type_name,
                const std::string& id,
                const std::string& fingerprint)
    {
        const std::optional<dqvn::KeyIdentifier::Type> type =
            dqvn::KeyIdentifier::type_from_token(type_name);
        if (!type)
            return;
        dqvn::KeyIdentifier key;
        key.type = *type;
        key.id = id;
        key.fingerprint = fingerprint;
        if (!key.is_valid())
            return;
        Log::debug() << "key availability: " << type_name << " key "
                     << key.key_string() << " added from a cache";
        if (suppress || pending == nullptr)
            return;
        const std::size_t resolved = pending->notify_key_available(key);
        if (resolved > 0) {
            Log::info() << "key availability: " << type_name << " key "
                        << key.key_string() << " released " << resolved
                        << " pending message(s)";
        }
    }

    void on_node_key_added(const std::string& id, const std::string& fingerprint)
    {
        notify("node", id, fingerprint);
    }

    void on_client_key_added(const std::string& id, const std::string& fingerprint)
    {
        notify("client", id, fingerprint);
    }
};

struct NodeMessageContext
{
    dqvn::node::NodeState* node = nullptr;
    dqvn::CallsignPubKeyStore* callsign_keys = nullptr;
    dqvn::HashTree* store = nullptr;
    const dqvn::config::Config* cfg = nullptr;
    dqvn::node::NodeSyncDriver* sync_driver = nullptr;
    dqvn::PendingMessageQueue* pending = nullptr;
    dqvn::QslReceiver* qsl_receiver = nullptr;
    dqvn::QslDelivery* qsl_delivery = nullptr;
    dqvn::KeyQueryHandler* key_handler = nullptr;
    dqvn::PeerCache* peer_cache = nullptr;
    dqvn::ClientCache* client_cache = nullptr;
    const ConnectionLookup* lookup = nullptr;
    StoreKeyNotifier* store_notifier = nullptr;
    std::string network;
};

struct DirectionalSender
{
    dqvn::node::TcpServer* server = nullptr;
    dqvn::node::NodeNodeConnectionManager* outbound = nullptr;

    bool send(const dqvn::Message& msg) const
    {
        if (msg.header().sourceRoute.empty()) {
            Log::warn() << "key query: cannot send " << msg.header().msgType << " "
                        << msg.header().msgId << ": sourceRoute is empty";
            return false;
        }
        const std::string& next_hop = msg.header().sourceRoute.front();
        dqvn::node::ConnectionHandle handle;
        if (server)
            handle = server->connection_for_id(next_hop);
        if (!handle && outbound)
            handle = outbound->connection_for_id(next_hop);
        if (!handle) {
            Log::warn() << "key query: no established connection to next hop "
                        << next_hop << " for " << msg.header().msgType << " "
                        << msg.header().msgId;
            return false;
        }
        try {
            handle(msg);
            return true;
        } catch (const std::exception& e) {
            Log::error() << "key query: error sending " << msg.header().msgType
                         << " " << msg.header().msgId << " to " << next_hop
                         << ": " << dqvn::sanitize_log_text(e.what());
            return false;
        }
    }
};

// Requests a callsign signing key the match coordinator found missing while
// validating stored submissions that arrived without a triggering wire message
// (sync, import or startup reconciliation).  The request is a direct one-hop
// source-routed keyReq_v1 to a connected node peer; the peer answers from its
// CallsignPubKeyStore, and the accepted keyResp_v1 caches the key and wakes
// the coordinator through the key-added callback.  Coalescing per key and
// route is provided by KeyQueryManager.  With no connected node peer the
// request is left unsent and the match stays pending in the coordinator.
struct CallsignKeyRequester
{
    const dqvn::node::NodeState* node = nullptr;
    dqvn::PendingMessageQueue* pending = nullptr;

    std::string connected_node_peer() const
    {
        if (!node)
            return std::string();
        std::string chosen;
        uint64_t latest_conn_id = 0;
        for (const dqvn::Connection& conn : node->connections()) {
            if (conn.state != dqvn::ConnectionState::established)
                continue;
            if (conn.type != dqvn::ConnectionType::node)
                continue;
            if (!conn.peer_info || conn.peer_info->id.empty())
                continue;
            if (conn.peer_info->id == node->id())
                continue;
            if (chosen.empty() || conn.conn_id >= latest_conn_id) {
                chosen = conn.peer_info->id;
                latest_conn_id = conn.conn_id;
            }
        }
        return chosen;
    }

    void request(const std::string& fingerprint) const
    {
        if (!node || !pending) {
            Log::warn() << "callsign key request " << fingerprint
                        << ": key query runtime is not configured";
            return;
        }
        dqvn::KeyIdentifier key;
        key.type = dqvn::KeyIdentifier::Type::callsign;
        key.fingerprint = fingerprint;
        if (!key.is_valid()) {
            Log::warn() << "callsign key request: invalid fingerprint \""
                        << fingerprint << "\"";
            return;
        }
        const std::string peer_id = connected_node_peer();
        if (peer_id.empty()) {
            Log::info() << "callsign key request " << fingerprint
                        << ": no connected node peer; leaving match pending";
            return;
        }
        const dqvn::KeyRequestRoute route =
            dqvn::build_direct_key_request_route(peer_id, node->id());
        if (!route.ok()) {
            Log::warn() << "callsign key request " << fingerprint
                        << ": cannot route to " << peer_id << ": " << route.error;
            return;
        }
        const std::string request_id =
            pending->key_query_manager().request_key_via(0, key, route);
        if (request_id.empty()) {
            Log::warn() << "callsign key request " << fingerprint
                        << ": keyReq_v1 not sent to " << peer_id;
        } else {
            Log::info() << "callsign key request " << fingerprint
                        << ": requesting key from " << peer_id
                        << " (keyReq_v1 " << request_id << ")";
        }
    }
};

std::shared_ptr<const dqvn::crypto::KeyPair>
resolve_identity_key(const NodeMessageContext& ctx, const std::string& id)
{
    if (!ctx.node || id.empty())
        return nullptr;
    if (id == ctx.node->id())
        return ctx.node->keypair();
    if (std::shared_ptr<const dqvn::crypto::KeyPair> cached =
            dqvn::KeyCache::instance().get(id)) {
        return cached;
    }
    const std::optional<dqvn::ConnectionType> type = dqvn::identity_type(id);
    if (!type)
        return nullptr;
    std::string pem;
    if (*type == dqvn::ConnectionType::client) {
        if (ctx.client_cache) {
            const std::optional<dqvn::ClientInfo> info =
                ctx.client_cache->client_info(ctx.network, id);
            if (info)
                pem = info->pubkey;
        }
    } else if (ctx.peer_cache) {
        const std::optional<dqvn::PeerInfo> info =
            ctx.peer_cache->identity_info(ctx.network, id);
        if (info)
            pem = info->pubkey;
    }
    if (pem.empty())
        return nullptr;
    try {
        return dqvn::KeyCache::instance().load(id, pem);
    } catch (const std::exception& e) {
        Log::warn() << "key query resolver: cannot parse the cached key for "
                    << id << ": " << e.what();
        return nullptr;
    }
}

void
append_missing_key(std::vector<dqvn::KeyIdentifier>& missing,
                   const dqvn::KeyIdentifier& key)
{
    if (!key.is_valid())
        return;
    if (std::find(missing.begin(), missing.end(), key) != missing.end())
        return;
    missing.push_back(key);
}

void
add_missing_identity_key(std::vector<dqvn::KeyIdentifier>& missing,
                         const NodeMessageContext& ctx,
                         const std::string& id,
                         const std::string& expected_fingerprint)
{
    if (id.empty() || !ctx.node || id == ctx.node->id())
        return;
    if (resolve_identity_key(ctx, id) != nullptr)
        return;
    const std::optional<dqvn::ConnectionType> type = dqvn::identity_type(id);
    if (!type)
        return;
    dqvn::KeyIdentifier key;
    key.type = *type == dqvn::ConnectionType::client
        ? dqvn::KeyIdentifier::Type::client
        : dqvn::KeyIdentifier::Type::node;
    key.id = id;
    key.fingerprint = expected_fingerprint;
    append_missing_key(missing, key);
}

bool
qso_submission_queueable(const NodeMessageContext& ctx, const dqvn::Message& msg)
{
    const auto& payload =
        static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());
    const std::string shape_error =
        dqvn::validate_qso_submission_payload(payload, every_key_known);
    if (!shape_error.empty())
        return false;
    dqvn::Entry entry;
    try {
        entry = dqvn::Entry::from_submission(msg, payload);
    } catch (const std::exception&) {
        return false;
    }
    const uint16_t bucket = dqvn::HashTree::bucket_of(entry.match_hash);
    return ctx.store && ctx.store->shard().contains(bucket);
}

std::vector<dqvn::KeyIdentifier>
scan_local_missing_keys(const NodeMessageContext& ctx, const dqvn::Message& msg)
{
    std::vector<dqvn::KeyIdentifier> missing;
    const std::string& msg_type = msg.header().msgType;
    if (msg_type == "qsoSubmission_v1") {
        if (!qso_submission_queueable(ctx, msg))
            return missing;
        const auto& payload =
            static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());
        if (!ctx.callsign_keys->has(payload.publicKeyFingerprint)) {
            dqvn::KeyIdentifier key;
            key.type = dqvn::KeyIdentifier::Type::callsign;
            key.fingerprint = payload.publicKeyFingerprint;
            append_missing_key(missing, key);
        }
    } else if (msg_type == "qsl_v1") {
        const auto& payload =
            static_cast<const dqvn::QslPayload&>(msg.payload());
        for (const dqvn::SignedByEntry& entry : payload.signedBy)
            add_missing_identity_key(missing, ctx, entry.id,
                                     entry.publicKeyFingerprint);
        for (const dqvn::QslAdvisoryEntry& advisory : payload.advisories) {
            for (const dqvn::SignedByEntry& entry : advisory.signedBy)
                add_missing_identity_key(missing, ctx, entry.id,
                                         entry.publicKeyFingerprint);
        }
    }
    return missing;
}

void
request_seenby_keys(NodeMessageContext& ctx, const dqvn::Message& msg)
{
    if (!ctx.pending)
        return;
    std::vector<dqvn::KeyIdentifier> missing;
    for (const std::string& id : msg.header().seenBy) {
        if (id == msg.header().src)
            continue;
        add_missing_identity_key(missing, ctx, id, std::string());
    }
    for (const dqvn::KeyIdentifier& key : missing) {
        Log::debug() << "local " << msg.header().msgType << " "
                     << msg.header().msgId << ": requesting seenBy "
                     << key.type_token() << " key " << key.key_string()
                     << " (unassociated)";
        (void)ctx.pending->key_query_manager().request_key(0, key, msg);
    }
}

std::vector<dqvn::KeyIdentifier>
scan_forwarded_missing_keys(const NodeMessageContext& ctx,
                            const dqvn::Message& msg)
{
    std::vector<dqvn::KeyIdentifier> missing;
    add_missing_identity_key(missing, ctx, msg.header().src, std::string());
    for (const std::string& id : msg.header().seenBy)
        add_missing_identity_key(missing, ctx, id, std::string());
    return missing;
}

std::string
submission_queue_dedup_key(const dqvn::QsoSubmissionPayload& payload)
{
    return payload.publicKeyFingerprint + "|"
        + std::to_string(payload.revision) + "|" + payload.matchHash;
}

void
enqueue_pending_message(NodeMessageContext& ctx,
                        const dqvn::Message& msg,
                        uint64_t conn_id,
                        bool from_client,
                        const std::vector<dqvn::KeyIdentifier>& missing)
{
    if (!ctx.pending) {
        Log::error() << "pending message: no pending queue for "
                     << msg.header().msgType << " " << msg.header().msgId;
        return;
    }
    std::string dedup_key;
    if (msg.header().msgType == "qsoSubmission_v1") {
        const auto& payload =
            static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());
        dedup_key = submission_queue_dedup_key(payload);
    }
    dqvn::QueuedMessage queued(msg, conn_id, from_client, dedup_key, missing);
    const dqvn::PendingMessageQueue::EnqueueResult result =
        ctx.pending->enqueue(std::move(queued));
    if (result == dqvn::PendingMessageQueue::EnqueueResult::kDuplicate) {
        if (msg.header().msgType == "qsoSubmission_v1") {
            Log::debug() << "connection " << conn_id << ": qsoSubmission_v1 "
                         << msg.header().msgId << " from " << msg.header().src
                         << " repeats a queued (matchHash, revision, fingerprint); "
                            "not queued twice";
        } else {
            Log::debug() << "connection " << conn_id << ": "
                         << msg.header().msgType << " " << msg.header().msgId
                         << " repeats a queued message; not queued twice";
        }
        return;
    }
    if (result == dqvn::PendingMessageQueue::EnqueueResult::kRejected) {
        Log::warn() << "connection " << conn_id << ": rejected queued "
                    << msg.header().msgType << " " << msg.header().msgId
                    << " from " << msg.header().src;
        return;
    }
    if (msg.header().msgType == "qsoSubmission_v1") {
        const auto& payload =
            static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());
        Log::info() << "connection " << conn_id << ": queued qsoSubmission_v1 "
                    << msg.header().msgId << " from " << msg.header().src
                    << (from_client ? " (client)" : " (node peer)")
                    << " naming unknown callsign signing key "
                    << payload.publicKeyFingerprint
                    << " (revision " << payload.revision << "); "
                    << ctx.pending->size() << " frame(s) pending";
    } else {
        Log::info() << "connection " << conn_id << ": queued "
                    << msg.header().msgType << " " << msg.header().msgId
                    << " from " << msg.header().src << " awaiting "
                    << missing.size() << " key(s); "
                    << ctx.pending->size() << " message(s) pending";
        for (const dqvn::KeyIdentifier& key : missing) {
            Log::debug() << "connection " << conn_id << ": queued "
                         << msg.header().msgType << " " << msg.header().msgId
                         << " needs " << key.type_token() << " key "
                         << key.key_string();
        }
    }
}

void
evict_key_for_identity(NodeMessageContext& ctx,
                       const std::string& id,
                       const std::string& fingerprint)
{
    if (!ctx.key_handler || id.empty())
        return;
    const std::optional<dqvn::ConnectionType> type = dqvn::identity_type(id);
    if (!type)
        return;
    dqvn::KeyIdentifier key;
    key.type = *type == dqvn::ConnectionType::client
        ? dqvn::KeyIdentifier::Type::client
        : dqvn::KeyIdentifier::Type::node;
    key.id = id;
    key.fingerprint = fingerprint;
    if (ctx.key_handler->evict_key(key)) {
        Log::warn() << "key query: evicted newly cached key for " << id
                    << " after message validation failed";
    }
}

void
evict_invalid_qsl_keys(NodeMessageContext& ctx, const dqvn::Message& msg)
{
    if (!ctx.key_handler)
        return;
    const auto& payload = static_cast<const dqvn::QslPayload&>(msg.payload());
    std::string raw_qsl = payload.raw_qsl_json;
    if (raw_qsl.empty()) {
        const std::vector<uint8_t>& bytes = msg.payload_bytes();
        try {
            raw_qsl = dqvn::extract_qsl_raw_json(
                std::string(bytes.begin(), bytes.end()));
        } catch (const std::exception&) {
            return;
        }
    }
    for (const dqvn::SignedByEntry& entry : payload.signedBy) {
        const auto key = resolve_identity_key(ctx, entry.id);
        if (!key)
            continue;
        if (key->fingerprint_wire() != entry.publicKeyFingerprint
            || !dqvn::verify_qsl_signature(raw_qsl, *key, entry.signature)) {
            evict_key_for_identity(ctx, entry.id, entry.publicKeyFingerprint);
        }
    }
    for (const dqvn::QslAdvisoryEntry& advisory_entry : payload.advisories) {
        for (const dqvn::SignedByEntry& entry : advisory_entry.signedBy) {
            const auto key = resolve_identity_key(ctx, entry.id);
            if (!key)
                continue;
            if (key->fingerprint_wire() != entry.publicKeyFingerprint
                || !dqvn::verify_advisory_signature(payload.id,
                                                    advisory_entry.advisory,
                                                    *key,
                                                    entry.signature)) {
                evict_key_for_identity(ctx, entry.id,
                                       entry.publicKeyFingerprint);
            }
        }
    }
}

void
handle_qsl_message(NodeMessageContext& ctx,
                   uint64_t conn_id,
                   const dqvn::Message& msg)
{
    if (!ctx.qsl_receiver)
        return;
    const uint64_t invalid_before = ctx.qsl_receiver->stats().invalid;
    dqvn::QslReceiver::ReceiveReport report;
    try {
        const bool new_tuple = ctx.qsl_receiver->on_qsl_message(msg, &report);
        Log::debug() << "connection " << conn_id << ": qsl_v1 "
                     << msg.header().msgId << " from " << msg.header().src
                     << (new_tuple ? ": new gossip tuple"
                                   : ": duplicate or refused gossip tuple");
        if (report.stored && ctx.qsl_delivery && !report.qslRecordId.empty()) {
            try {
                ctx.qsl_delivery->on_record_changed(report.qslRecordId);
            } catch (const std::exception& e) {
                Log::error() << "qsl delivery after storing " << report.qslRecordId
                             << " failed: " << dqvn::sanitize_log_text(e.what());
            }
        }
    } catch (const std::exception& e) {
        Log::error() << "connection " << conn_id
                     << ": qsl_v1 handler failed for "
                     << msg.header().msgId << ": "
                     << dqvn::sanitize_log_text(e.what());
    }
    const uint64_t skipped =
        ctx.qsl_receiver->stats().invalid - invalid_before;
    if (skipped > 0) {
        Log::debug() << "connection " << conn_id << ": qsl_v1 "
                     << msg.header().msgId << " skipped " << skipped
                     << " signature(s); checking newly cached keys";
        evict_invalid_qsl_keys(ctx, msg);
    }
}

void
report_queued_validation_failure(const dqvn::node::TcpServer::ConnectionReply& reply,
                                 const dqvn::Message& msg,
                                 uint64_t conn_id,
                                 int error_num,
                                 const std::string& detail)
{
    if (reply.send_routed_error) {
        if (!reply.send_routed_error(msg, error_num, detail)) {
            Log::warn() << "connection " << conn_id
                        << ": could not send error_v1 (err=" << error_num
                        << ") for invalid queued " << msg.header().msgType << " "
                        << msg.header().msgId << "; dropped";
        }
    } else if (reply.send_error) {
        if (!reply.send_error(msg.header().msgId, error_num, detail)) {
            Log::warn() << "connection " << conn_id
                        << ": could not send direct error_v1 (err=" << error_num
                        << ") for invalid queued " << msg.header().msgType << " "
                        << msg.header().msgId << "; dropped";
        }
    }
}

void
process_local_message(NodeMessageContext& ctx,
                      const dqvn::Message& msg,
                      uint64_t conn_id,
                      bool from_client,
                      const dqvn::node::TcpServer::ConnectionReply& reply,
                      bool from_queue,
                      bool final_attempt,
                      const std::string& final_detail)
{
    const std::string& msg_type = msg.header().msgType;
    const bool key_queued_type =
        msg_type == "qsoSubmission_v1" || msg_type == "qsl_v1"
        || msg_type == "callsignSigningKey_v1";

    if (key_queued_type && !from_queue && !final_attempt) {
        request_seenby_keys(ctx, msg);
        const std::vector<dqvn::KeyIdentifier> missing =
            scan_local_missing_keys(ctx, msg);
        if (!missing.empty()) {
            enqueue_pending_message(ctx, msg, conn_id, from_client, missing);
            // A qsl_v1 may carry several signatures: store the valid subset
            // now while the whole message waits for its missing keys.  The
            // receiver skips the missing signers without rejecting the frame.
            if (msg_type == "qsl_v1")
                handle_qsl_message(ctx, conn_id, msg);
            return;
        }
    }

    if (key_queued_type && from_queue) {
        const std::shared_ptr<const dqvn::crypto::KeyPair> origin_key =
            resolve_identity_key(ctx, msg.header().src);
        if (!origin_key) {
            // The connection accepted this frame structurally when it arrived
            // (a relayed broadcast from an originator whose key was unknown);
            // local processing does not need the frame key when the payload
            // keys it did wait for are now available.
            Log::debug() << "connection " << conn_id << ": queued " << msg_type
                         << " " << msg.header().msgId << " from "
                         << msg.header().src
                         << ": originator key unknown; processing with payload "
                            "validation only";
        } else {
            bool verified = false;
            try {
                verified = msg.verify(*origin_key);
            } catch (const std::exception& e) {
                Log::warn() << "connection " << conn_id << ": verifying queued "
                            << msg_type << " " << msg.header().msgId
                            << " threw: " << dqvn::sanitize_log_text(e.what());
                verified = false;
            }
            if (!verified) {
                Log::warn() << "connection " << conn_id << ": queued " << msg_type
                            << " " << msg.header().msgId << " from "
                            << msg.header().src
                            << " failed frame signature validation";
                evict_key_for_identity(ctx, msg.header().src,
                                       origin_key->fingerprint_wire());
                report_queued_validation_failure(
                    reply, msg, conn_id, dqvn::ERR_SIGNATURE_MISMATCH,
                    "signature does not match source key");
                return;
            }
            Log::debug() << "connection " << conn_id << ": verified frame "
                         << "signature of queued " << msg_type << " "
                         << msg.header().msgId << " from " << msg.header().src;
        }
    }

    if (msg_type == "qsl_v1") {
        handle_qsl_message(ctx, conn_id, msg);
        return;
    }

    if (msg_type == "callsignSigningKey_v1") {
        handle_callsign_signing_key(*ctx.callsign_keys, ctx.pending, conn_id,
                                    msg, reply);
        return;
    }

    if (msg_type == "qsoSubmission_v1") {
        if (from_queue && !final_attempt) {
            const auto& payload =
                static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());
            Log::info() << "connection " << conn_id
                        << ": re-activating queued qsoSubmission_v1 "
                        << msg.header().msgId << " from " << msg.header().src
                        << " for callsign signing key "
                        << payload.publicKeyFingerprint;
        }
        const SubmissionVerdict verdict = handle_qso_submission(
            *ctx.store, *ctx.callsign_keys, conn_id, from_client, msg,
            final_attempt && !final_detail.empty() ? final_detail.c_str()
                                                   : nullptr);
        answer_qso_submission(verdict, msg, conn_id, reply);
        return;
    }
}

void
handle_key_req_message(NodeMessageContext& ctx,
                       uint64_t conn_id,
                       const dqvn::Message& msg,
                       const dqvn::node::TcpServer::ConnectionReply& reply)
{
    const auto& request = static_cast<const dqvn::KeyReqPayload&>(msg.payload());
    dqvn::KeyQueryHandler::LookupResult result;
    if (ctx.key_handler) {
        result = ctx.key_handler->build_key_response(msg.header().msgId,
                                                     request);
    } else {
        result.error_num = dqvn::ERR_INTERNAL;
        result.reason = "key query handler is not configured";
    }
    if (result.found) {
        auto payload = std::make_unique<dqvn::KeyRespPayload>(result.payload);
        if (!reply.send_routed
            || !reply.send_routed(msg, std::move(payload))) {
            Log::warn() << "connection " << conn_id
                        << ": could not send keyResp_v1 for keyReq_v1 "
                        << msg.header().msgId << " from " << msg.header().src;
        } else {
            Log::info() << "connection " << conn_id << ": answered keyReq_v1 "
                        << msg.header().msgId << " from " << msg.header().src;
        }
    } else {
        const int error_num = result.error_num != 0
            ? result.error_num
            : dqvn::ERR_KEY_UNAVAILABLE;
        if (!reply.send_routed_error
            || !reply.send_routed_error(msg, error_num, result.reason)) {
            Log::warn() << "connection " << conn_id
                        << ": could not send error_v1 (err=" << error_num
                        << ") for keyReq_v1 " << msg.header().msgId << " from "
                        << msg.header().src;
        } else {
            Log::info() << "connection " << conn_id << ": keyReq_v1 "
                        << msg.header().msgId << " unavailable (err="
                        << error_num << "): " << result.reason;
        }
    }
}

void
handle_key_resp_message(NodeMessageContext& ctx,
                        uint64_t conn_id,
                        const dqvn::Message& msg)
{
    if (!ctx.key_handler || !ctx.pending) {
        Log::warn() << "connection " << conn_id
                    << ": keyResp_v1 " << msg.header().msgId
                    << " cannot be handled: key query runtime is incomplete";
        return;
    }
    const bool old_suppress =
        ctx.store_notifier != nullptr && ctx.store_notifier->suppress;
    if (ctx.store_notifier)
        ctx.store_notifier->suppress = true;
    const dqvn::KeyQueryHandler::ResponseResult result =
        ctx.key_handler->handle_key_response(msg, ctx.pending->key_query_manager());
    if (ctx.store_notifier)
        ctx.store_notifier->suppress = old_suppress;
    if (result.status != dqvn::KeyQueryHandler::ResponseStatus::kAccepted)
        return;
    Log::debug() << "connection " << conn_id << ": handled keyResp_v1 "
                 << msg.header().msgId << " from " << msg.header().src
                 << " for " << result.key.type_token() << " key "
                 << result.key.key_string();
}

void
handle_error_v1_message(NodeMessageContext& ctx,
                        uint64_t conn_id,
                        const dqvn::Message& msg)
{
    const auto& err = static_cast<const dqvn::ErrorPayload&>(msg.payload());
    Log::debug() << "connection " << conn_id << ": application message error_v1 "
                 << msg.header().msgId << " from " << msg.header().src;
    if (ctx.sync_driver)
        ctx.sync_driver->on_sync_error(msg.header().src, err);
    if (ctx.pending) {
        if (ctx.pending->key_query_manager().on_error(
                err.inResponseTo, err.errorNum, err.errorMsg)) {
            Log::info() << "connection " << conn_id << ": error_v1 "
                        << err.inResponseTo
                        << " matched an outstanding keyReq_v1";
        }
    }
}

void
handle_source_route_forwarded(NodeMessageContext& ctx, const dqvn::Message& msg)
{
    if (!ctx.pending)
        return;
    const std::vector<dqvn::KeyIdentifier> missing =
        scan_forwarded_missing_keys(ctx, msg);
    for (const dqvn::KeyIdentifier& key : missing) {
        Log::debug() << "forwarded source-route " << msg.header().msgType << " "
                     << msg.header().msgId << ": requesting "
                     << key.type_token() << " key " << key.key_string()
                     << " (not queued locally)";
        const std::string request_id =
            ctx.pending->key_query_manager().request_key(0, key, msg);
        Log::debug() << "forwarded source-route " << msg.header().msgId
                     << ": key request "
                     << (request_id.empty() ? std::string("not sent") : request_id);
    }
}

void
handle_pending_dequeue(NodeMessageContext& ctx,
                       const dqvn::PendingDequeue& event)
{
    if (!ctx.node || !ctx.lookup) {
        Log::error() << "pending message: missing node context for dequeued "
                     << event.entry.message.header().msgType << " "
                     << event.entry.message.header().msgId;
        return;
    }
    const dqvn::QueuedMessage& entry = event.entry;
    const dqvn::Message& msg = entry.message;
    Log::info() << "connection " << entry.conn_id << ": dequeued "
                << msg.header().msgType << " " << msg.header().msgId
                << " from " << msg.header().src
                << (event.final_attempt ? " (final attempt: " + event.detail + ")"
                                        : std::string());
    QueuedReplySender sender(*ctx.node, msg, entry.conn_id, *ctx.lookup);
    const dqvn::node::TcpServer::ConnectionReply reply = sender.reply();
    process_local_message(ctx, msg, entry.conn_id, entry.from_client, reply,
                          true, event.final_attempt, event.detail);
}

void
enqueue_qsl_publication(dqvn::QslPublisher& publisher,
                        dqvn::QslDelivery* delivery,
                        const dqvn::QslRecord& record)
{
    if (delivery) {
        try {
            delivery->on_record_changed(record.qslRecordId);
        } catch (const std::exception& e) {
            Log::error() << "qsl delivery for " << record.qslRecordId
                         << " failed: " << dqvn::sanitize_log_text(e.what());
        }
    }
    publisher.enqueue(record);
}

void
on_callsign_key_added(dqvn::MatchCoordinator& coordinator,
                      const std::string& fingerprint)
{
    coordinator.on_callsign_key_added(fingerprint);
}

void
on_node_peer_established(dqvn::node::NodeSyncDriver& sync,
                         dqvn::QslPublisher& publisher,
                         dqvn::MatchCoordinator& coordinator,
                         uint64_t conn_id,
                         const std::string& peer_id,
                         uint16_t shard_bitmask,
                         uint16_t shard_value)
{
    sync.on_peer_established(conn_id, peer_id, shard_bitmask, shard_value);
    publisher.publish_pending();
    coordinator.request_pending_keys();
}

// ---------------------------------------------------------------------------
// Submissions sync responder (T32, gh issue #28)
// ---------------------------------------------------------------------------
//
// The node's answer to submissionsSyncReq_v1 (docs/hash-storage.md 12-13): one
// request type carries the four phases -- probe, compare, fetch and summary --
// and the responder answers each from the store's in-memory table and, for a
// fetch, its bucket files.  Everything runs on the io_context thread, which is
// the store's single mutator (DQ5), so a sync read never races an append.
//
// The response is one hop and one frame.  The per-peer budgets of DQ9
// (node.syncMaxRecords, node.syncMaxBytes) bound a fetch page, and maxBytes is
// additionally clamped so the serialized frame fits the protocol's 1 MiB frame
// limit; a single record over the page budget is still emitted so a large
// record cannot wedge the walk (DQ7).  A record is the store's stored entry:
// the responder sends its stored copy once, and the requester merges by the
// time register of 9.4.

// protocol.md caps a frame at 1 MiB including its LF terminator.
constexpr std::size_t kSyncMaxFrameBytes = 1 * 1024 * 1024;

// Headroom left for the frame header around the base64-encoded payload: a
// one-hop node message header is well under this, and keeping the margin
// generous avoids depending on the exact header length.
constexpr std::size_t kSyncFrameHeaderReserve = 1024;

// The fetch cursor names the last entry of the previous page: four hex digits
// of bucket id, a colon, and the 64 hex digits of the entry id.
constexpr std::size_t kSyncCursorLength = 4 + 1 + dqvn::Hash256::kHexLength;

// The largest response payload JSON (in bytes) whose base64 encoding, which
// costs (bytes * 4 + 2) / 3 characters without padding, leaves room for the
// frame header within `frame_budget` frame bytes.
std::size_t
sync_payload_budget_for_frame(std::size_t frame_budget)
{
    if (frame_budget <= kSyncFrameHeaderReserve)
        return 0;
    const std::size_t encoded_budget = frame_budget - kSyncFrameHeaderReserve;
    return (encoded_budget * 3) / 4;
}

// The span of 12.2 as a function of the responder's record count: min(6,
// max(0, floor(log2(max(records, 1) / 65536)))).
unsigned
sync_span_for_records(uint64_t records)
{
    const uint64_t scaled = std::max<uint64_t>(records, 1) / (uint64_t(1) << 16);
    unsigned span = 0;
    while (span < 6 && (uint64_t(1) << (span + 1)) <= scaled)
        ++span;
    return span;
}

std::string
encode_sync_cursor(uint16_t bucket, const dqvn::Hash256& entry_id)
{
    return bucket_text(bucket) + ":" + entry_id.to_hex();
}

// Decode a fetch cursor.  Returns false for anything that is not one of the
// tokens encode_sync_cursor() produces, so a peer's malformed cursor is
// refused rather than silently treated as the start of the range.
bool
parse_sync_cursor(const std::string& cursor, uint16_t& bucket, dqvn::Hash256& entry_id)
{
    if (cursor.size() != kSyncCursorLength || cursor[4] != ':')
        return false;
    uint16_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        const char c = cursor[i];
        int digit = -1;
        if (c >= '0' && c <= '9')
            digit = c - '0';
        else if (c >= 'a' && c <= 'f')
            digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F')
            digit = c - 'A' + 10;
        else
            return false;
        value = static_cast<uint16_t>((value << 4) | static_cast<uint16_t>(digit));
    }
    try {
        entry_id = dqvn::Hash256::from_hex(cursor.substr(5));
    } catch (const std::exception&) {
        return false;
    }
    bucket = value;
    return true;
}

// Fill the fields every sync response carries: the responder's shard, root
// and epoch, so a requester can check each round against one consistent state.
void
fill_sync_response_base(dqvn::SubmissionsSyncRespPayload& resp,
                        const dqvn::HashTree& store,
                        const dqvn::HashTree::ShardMask& shard)
{
    resp.shardBitmask = shard.bitmask;
    resp.shardValue = shard.value;
    resp.rootHash = store.shard_root().to_base64();
    resp.rootEpoch = store.epoch();
}

// Check a fetch or summary bucket range against the responder's shard and its
// configured per-request bucket cap (node.syncMaxBuckets).  Returns an empty
// string when the range is valid, otherwise the peer-facing refusal detail.
std::string
check_sync_bucket_range(const dqvn::HashTree::ShardMask& shard,
                        uint16_t bucket_start,
                        uint16_t bucket_end,
                        std::size_t max_buckets)
{
    if (bucket_start > bucket_end) {
        return "bucket range " + bucket_text(bucket_start) + ".." + bucket_text(bucket_end)
            + " is reversed";
    }
    const std::size_t count = static_cast<std::size_t>(bucket_end - bucket_start) + 1;
    if (count > max_buckets) {
        return "bucket range " + bucket_text(bucket_start) + ".." + bucket_text(bucket_end)
            + " covers " + std::to_string(count) + " buckets, more than the limit of "
            + std::to_string(max_buckets);
    }
    if (!shard.contains(bucket_start) || !shard.contains(bucket_end)) {
        return "bucket range " + bucket_text(bucket_start) + ".." + bucket_text(bucket_end)
            + " is outside the shard this node serves (" + shard_text(shard) + ")";
    }
    return "";
}

void
send_sync_error(uint64_t conn_id,
                const dqvn::Message& request,
                const dqvn::node::TcpServer::ConnectionReply& reply,
                int error_num,
                const std::string& detail)
{
    Log::warn() << "connection " << conn_id << ": refused submissionsSyncReq_v1 "
                << request.header().msgId << " from " << request.header().src << ": "
                << dqvn::sanitize_log_text(detail);
    if (!reply_error(reply, request.header().msgId, error_num, detail)) {
        Log::warn() << "connection " << conn_id << ": could not send error_v1 (err="
                    << error_num << ") for submissionsSyncReq_v1 " << request.header().msgId
                    << "; dropped";
    }
}

void
send_sync_response(dqvn::node::NodeState& node,
                   uint64_t conn_id,
                   const dqvn::Message& request,
                   const dqvn::node::TcpServer::ConnectionReply& reply,
                   std::unique_ptr<dqvn::MsgPayload> payload)
{
    try {
        dqvn::Message response(
            std::move(payload), node, request.header().src, dqvn::now() + 30);
        if (!reply_send(reply, response)) {
            Log::warn() << "connection " << conn_id
                        << ": could not send submissionsSyncResp_v1 for "
                        << request.header().msgId << " to " << request.header().src
                        << "; dropped";
        }
    } catch (const std::exception& e) {
        Log::error() << "connection " << conn_id
                     << ": failed to send submissionsSyncResp_v1 for "
                     << request.header().msgId << ": "
                     << dqvn::sanitize_log_text(e.what());
    }
}

// The visitor state of one fetch page.  Kept outside the functor because the
// store copies its visitor into a std::function; the visitor holds a pointer
// to this, so the page state lives for the whole lookup_range() call.
struct SyncFetchPageState
{
    uint64_t max_records = 0;
    std::size_t payload_budget = 0;
    std::size_t hard_payload_budget = 0;
    std::size_t payload_len = 0;
    bool have_after = false;
    uint16_t after_bucket = 0;
    dqvn::Hash256 after_id;
    bool have_last = false;
    uint16_t last_bucket = 0;
    dqvn::Hash256 last_id;
    bool have_dedup = false;
    uint16_t dedup_bucket = 0;
    dqvn::Hash256 dedup_id;
    bool stopped = false;
    bool too_large = false;
    std::vector<dqvn::SyncRecord> records;
};

// Collect the entries of a fetch page in the store's fetch order (bucket
// ascending, then entry id ascending), stopping at the record or byte budget
// and leaving the last sent entry as the cursor.  A duplicate entry id in the
// same bucket is skipped (two entries for one id are never both sent).
struct SyncFetchPageVisitor
{
    SyncFetchPageState* state = nullptr;

    bool operator()(const dqvn::Entry& entry);
};

bool
SyncFetchPageVisitor::operator()(const dqvn::Entry& entry)
{
    SyncFetchPageState& s = *state;
    const uint16_t bucket = dqvn::HashTree::bucket_of(entry.match_hash);
    if (s.have_after) {
        if (bucket < s.after_bucket)
            return true;
        if (bucket == s.after_bucket && !(s.after_id < entry.entry_id))
            return true;
    }
    if (s.have_dedup && bucket == s.dedup_bucket && entry.entry_id == s.dedup_id)
        return true;
    if (s.records.size() >= s.max_records) {
        s.stopped = true;
        return false;
    }

    dqvn::SyncRecord record;
    record.hash = entry.match_hash.to_hex();
    record.submitted = entry.submitted;
    record.msg = entry.signed_core;
    const std::size_t record_len = record.to_json().dump().size();
    const std::size_t delta = s.records.empty() ? record_len : 1 + record_len;

    // One record is emitted even if it alone exceeds the page budget, so a
    // large record cannot wedge the walk (DQ7); the hard frame limit is still
    // respected because a frame that cannot fit cannot be sent.
    if (!s.records.empty() && s.payload_len + delta > s.payload_budget) {
        s.stopped = true;
        return false;
    }
    if (s.payload_len + delta > s.hard_payload_budget) {
        if (s.records.empty())
            s.too_large = true;
        else
            s.stopped = true;
        return false;
    }

    s.payload_len += delta;
    s.records.push_back(std::move(record));
    s.have_last = true;
    s.last_bucket = bucket;
    s.last_id = entry.entry_id;
    s.have_dedup = true;
    s.dedup_bucket = bucket;
    s.dedup_id = entry.entry_id;
    return true;
}

// Tell the sync driver that a sync request from `peer_id` was answered, so it
// can run a reverse pass if the peer's tree disagreed with ours once the
// peer's transaction goes idle (T33).
void
notify_sync_peer(dqvn::node::NodeSyncDriver* sync_driver,
                 const std::string& peer_id,
                 bool hashes_disagreed)
{
    if (sync_driver)
        sync_driver->on_sync_request_from_peer(peer_id, hashes_disagreed);
}

// Handle one submissionsSyncReq_v1 on the node's application path.  The
// connection has already validated the payload's shape (including the shard
// encoding, compare level/pos/span and bucket range order); what remains here
// is the responder's own rules: the same-shard rule, the M5 policy fields, the
// span recomputation, the configured limits and the store reads.
void
handle_submissions_sync_req(dqvn::node::NodeState& node,
                            dqvn::HashTree& store,
                            const dqvn::config::Config& cfg,
                            dqvn::node::NodeSyncDriver* sync_driver,
                            uint64_t conn_id,
                            const dqvn::Message& msg,
                            const dqvn::node::TcpServer::ConnectionReply& reply)
{
    const auto& req =
        static_cast<const dqvn::SubmissionsSyncReqPayload&>(msg.payload());
    const dqvn::HashTree::ShardMask shard = store.shard();

    if (req.shardBitmask != shard.bitmask || req.shardValue != shard.value) {
        send_sync_error(
            conn_id,
            msg,
            reply,
            dqvn::ERR_SYNC_UNAVAILABLE,
            "this node serves shard " + shard_text(shard) + ", not mask "
                + bucket_text(req.shardBitmask) + " value " + bucket_text(req.shardValue));
        return;
    }

    // M5 has no eviction cutoff or policy digest (docs/hash-storage.md 13):
    // a request that carries either is refused rather than misread.
    if (req.cutoff || !req.policyDigest.empty()) {
        send_sync_error(conn_id,
                        msg,
                        reply,
                        dqvn::ERR_BAD_FIELD,
                        "cutoff and policyDigest are not supported by this node yet");
        return;
    }

    if (req.syncType == "probe") {
        auto resp = std::make_unique<dqvn::SubmissionsSyncRespPayload>();
        resp->syncType = "probe";
        fill_sync_response_base(*resp, store, shard);
        const dqvn::Hash256 requester_root = dqvn::Hash256::from_base64(req.rootHash);
        resp->inSync = (requester_root == store.shard_root());
        Log::debug() << "connection " << conn_id << ": submissionsSyncReq_v1 "
                     << msg.header().msgId << " probe from " << msg.header().src
                     << ": " << (*resp->inSync ? "in sync" : "roots differ")
                     << " (requester root " << req.rootHash << ", ours "
                     << resp->rootHash << ")";
        const bool disagreed = (requester_root != store.shard_root());
        send_sync_response(node, conn_id, msg, reply, std::move(resp));
        notify_sync_peer(sync_driver, msg.header().src, disagreed);
        return;
    }

    if (req.syncType == "compare") {
        if (!req.compare) {
            send_sync_error(conn_id, msg, reply, dqvn::ERR_BAD_FIELD,
                            "a compare request requires a \"compare\" body");
            return;
        }
        const unsigned level = req.compare->level;
        unsigned expected_span = sync_span_for_records(store.stats().records);
        const unsigned max_span = 16u - level;
        if (expected_span > max_span)
            expected_span = max_span;
        if (req.compare->span != expected_span) {
            send_sync_error(conn_id,
                            msg,
                            reply,
                            dqvn::ERR_SYNC_RANGE_INVALID,
                            "compare span " + std::to_string(req.compare->span)
                                + " does not match the responder's span "
                                + std::to_string(expected_span) + " at level "
                                + std::to_string(level));
            return;
        }
        std::vector<dqvn::HashTree::ChildValue> values;
        try {
            store.child_values(level, req.compare->pos, expected_span, values);
        } catch (const std::exception& e) {
            send_sync_error(conn_id, msg, reply, dqvn::ERR_SYNC_RANGE_INVALID,
                            std::string("compare node is out of range: ") + e.what());
            return;
        }
        auto resp = std::make_unique<dqvn::SubmissionsSyncRespPayload>();
        resp->syncType = "compare";
        fill_sync_response_base(*resp, store, shard);
        resp->childHashes = std::vector<dqvn::SyncChildHash>();
        resp->childHashes->reserve(values.size());
        for (const dqvn::HashTree::ChildValue& value : values) {
            dqvn::SyncChildHash child;
            child.index = value.index;
            child.hash = value.value.to_base64();
            resp->childHashes->push_back(std::move(child));
        }
        Log::debug() << "connection " << conn_id << ": submissionsSyncReq_v1 "
                     << msg.header().msgId << " compare from " << msg.header().src
                     << " at level " << level << " pos " << req.compare->pos << " span "
                     << expected_span << ": " << values.size() << " non-empty child(ren)";
        const bool disagreed =
            (dqvn::Hash256::from_base64(req.rootHash) != store.shard_root());
        send_sync_response(node, conn_id, msg, reply, std::move(resp));
        notify_sync_peer(sync_driver, msg.header().src, disagreed);
        return;
    }

    if (req.syncType == "fetch") {
        if (!req.fetch) {
            send_sync_error(conn_id, msg, reply, dqvn::ERR_BAD_FIELD,
                            "a fetch request requires a \"fetch\" body");
            return;
        }
        const std::size_t max_buckets =
            static_cast<std::size_t>(cfg.node_sync_max_buckets());
        const std::string range_error =
            check_sync_bucket_range(shard,
                                    req.fetch->bucketStart,
                                    req.fetch->bucketEnd,
                                    max_buckets);
        if (!range_error.empty()) {
            send_sync_error(conn_id, msg, reply, dqvn::ERR_SYNC_RANGE_INVALID,
                            range_error);
            return;
        }

        const uint64_t config_max_records =
            static_cast<uint64_t>(cfg.node_sync_max_records());
        const uint64_t config_max_bytes =
            static_cast<uint64_t>(cfg.node_sync_max_bytes());
        const uint64_t requested_records =
            req.maxRecords ? static_cast<uint64_t>(*req.maxRecords) : config_max_records;
        const uint64_t requested_bytes =
            req.maxBytes ? static_cast<uint64_t>(*req.maxBytes) : config_max_bytes;
        const uint64_t applied_records = std::min(requested_records, config_max_records);
        const uint64_t applied_bytes = std::min(
            std::min(requested_bytes, config_max_bytes), uint64_t(kSyncMaxFrameBytes));
        const std::size_t payload_budget = sync_payload_budget_for_frame(applied_bytes);
        const std::size_t hard_payload_budget =
            sync_payload_budget_for_frame(kSyncMaxFrameBytes);

        bool have_after = false;
        uint16_t after_bucket = req.fetch->bucketStart;
        dqvn::Hash256 after_id;
        if (!req.fetch->cursor.empty()) {
            if (!parse_sync_cursor(req.fetch->cursor, after_bucket, after_id)) {
                send_sync_error(conn_id,
                                msg,
                                reply,
                                dqvn::ERR_BAD_FIELD,
                                "fetch cursor is not a valid continuation token");
                return;
            }
            if (after_bucket < req.fetch->bucketStart
                || after_bucket > req.fetch->bucketEnd) {
                send_sync_error(conn_id,
                                msg,
                                reply,
                                dqvn::ERR_SYNC_RANGE_INVALID,
                                "fetch cursor bucket " + bucket_text(after_bucket)
                                    + " is outside the requested range "
                                    + bucket_text(req.fetch->bucketStart) + ".."
                                    + bucket_text(req.fetch->bucketEnd));
                return;
            }
            have_after = true;
        }

        // The response skeleton with an empty records array and a worst-case
        // cursor gives the fixed payload JSON length the records are added to.
        dqvn::SubmissionsSyncRespPayload base_resp;
        base_resp.syncType = "fetch";
        fill_sync_response_base(base_resp, store, shard);
        base_resp.records = std::vector<dqvn::SyncRecord>();
        base_resp.maxRecords = static_cast<uint32_t>(applied_records);
        base_resp.maxBytes = static_cast<uint32_t>(applied_bytes);
        base_resp.nextCursor = std::string(kSyncCursorLength, 'x');
        const std::size_t base_len = base_resp.to_json().dump().size();

        SyncFetchPageState state;
        state.max_records = applied_records;
        state.payload_budget = payload_budget;
        state.hard_payload_budget = hard_payload_budget;
        state.payload_len = base_len;
        state.have_after = have_after;
        state.after_bucket = after_bucket;
        state.after_id = after_id;

        const uint16_t start_bucket =
            have_after ? after_bucket : req.fetch->bucketStart;
        try {
            SyncFetchPageVisitor visitor{&state};
            store.lookup_range(start_bucket, req.fetch->bucketEnd, visitor);
        } catch (const std::exception& e) {
            send_sync_error(conn_id,
                            msg,
                            reply,
                            dqvn::ERR_SYNC_RANGE_INVALID,
                            std::string("fetch range could not be read: ") + e.what());
            return;
        }
        if (state.too_large) {
            send_sync_error(conn_id,
                            msg,
                            reply,
                            dqvn::ERR_INTERNAL,
                            "a stored entry is too large to fit one sync response frame");
            return;
        }

        auto resp = std::make_unique<dqvn::SubmissionsSyncRespPayload>();
        resp->syncType = "fetch";
        fill_sync_response_base(*resp, store, shard);
        resp->records = std::move(state.records);
        resp->maxRecords = static_cast<uint32_t>(applied_records);
        resp->maxBytes = static_cast<uint32_t>(applied_bytes);
        if (state.stopped && state.have_last)
            resp->nextCursor = encode_sync_cursor(state.last_bucket, state.last_id);
        const bool sent_records = !resp->records->empty();
        Log::debug() << "connection " << conn_id << ": submissionsSyncReq_v1 "
                     << msg.header().msgId << " fetch from " << msg.header().src
                     << " buckets " << bucket_text(req.fetch->bucketStart) << ".."
                     << bucket_text(req.fetch->bucketEnd) << ": "
                     << resp->records->size() << " record(s), maxRecords "
                     << applied_records << ", maxBytes " << applied_bytes
                     << (resp->nextCursor.empty() ? ", done" : ", cursor set");
        send_sync_response(node, conn_id, msg, reply, std::move(resp));
        notify_sync_peer(sync_driver, msg.header().src, sent_records);
        return;
    }

    if (req.syncType == "summary") {
        if (!req.summary) {
            send_sync_error(conn_id, msg, reply, dqvn::ERR_BAD_FIELD,
                            "a summary request requires a \"summary\" body");
            return;
        }
        const std::size_t max_buckets =
            static_cast<std::size_t>(cfg.node_sync_max_buckets());
        const std::string range_error =
            check_sync_bucket_range(shard,
                                    req.summary->bucketStart,
                                    req.summary->bucketEnd,
                                    max_buckets);
        if (!range_error.empty()) {
            send_sync_error(conn_id, msg, reply, dqvn::ERR_SYNC_RANGE_INVALID,
                            range_error);
            return;
        }
        std::vector<dqvn::HashTree::BucketSummary> rows;
        try {
            store.summaries(req.summary->bucketStart, req.summary->bucketEnd, rows);
        } catch (const std::exception& e) {
            send_sync_error(conn_id,
                            msg,
                            reply,
                            dqvn::ERR_SYNC_RANGE_INVALID,
                            std::string("summary range could not be read: ") + e.what());
            return;
        }
        auto resp = std::make_unique<dqvn::SubmissionsSyncRespPayload>();
        resp->syncType = "summary";
        fill_sync_response_base(*resp, store, shard);
        resp->summaries = std::vector<dqvn::SyncBucketSummary>();
        resp->summaries->reserve(rows.size());
        for (const dqvn::HashTree::BucketSummary& row : rows) {
            dqvn::SyncBucketSummary summary;
            summary.bucket = row.bucket;
            summary.count = row.count;
            summary.leafDigest = row.leaf_digest.to_base64();
            resp->summaries->push_back(std::move(summary));
        }
        const std::size_t hard_payload_budget =
            sync_payload_budget_for_frame(kSyncMaxFrameBytes);
        const std::size_t body_len = resp->to_json().dump().size();
        if (body_len > hard_payload_budget) {
            send_sync_error(conn_id,
                            msg,
                            reply,
                            dqvn::ERR_SYNC_RANGE_INVALID,
                            "summary response for buckets "
                                + bucket_text(req.summary->bucketStart) + ".."
                                + bucket_text(req.summary->bucketEnd)
                                + " does not fit one frame; request a smaller range");
            return;
        }
        Log::debug() << "connection " << conn_id << ": submissionsSyncReq_v1 "
                     << msg.header().msgId << " summary from " << msg.header().src
                     << " buckets " << bucket_text(req.summary->bucketStart) << ".."
                     << bucket_text(req.summary->bucketEnd) << ": " << rows.size()
                     << " non-empty bucket(s)";
        send_sync_response(node, conn_id, msg, reply, std::move(resp));
        notify_sync_peer(sync_driver, msg.header().src, false);
        return;
    }

    // The payload validator has already restricted syncType to the four names,
    // so this is unreachable defense in depth.
    send_sync_error(conn_id,
                    msg,
                    reply,
                    dqvn::ERR_BAD_FIELD,
                    "syncType \"" + req.syncType + "\" is not one this node handles");
}

// The node's application-message handler: the messages whose meaning belongs to
// the node rather than to the connection (gh issue #36, T43).  The connection
// has already validated the frame, applied the by-kind rules, recorded it and
// relayed it when it is a broadcast; this is the node's own turn, and `reply`
// answers over the connection the message arrived on.
//
// One handler serves every arrival.  A connection this node accepted reaches it
// through TcpServer, a connection it dialed through NodeNodeConnectionManager;
// both supply the reply surface from the shared EstablishedMessageHandler, so
// answers (an ack, a routed error_v1) work the same way on each.  That is what
// makes a qsoSubmission_v1 from a client, from a node on an accepted
// connection and from a node on a dialed connection one code path (T25, T26).
//
// `conn_id` keys the node's per-connection state (the subscription index) and
// is 0 when the connection is no longer tracked; the tracked connection's
// recorded peer type is used only for logging what kind of peer the frame
// arrived from.
//
// The subscription request, the callsign signing key, the submission and the
// sync responder are implemented here.  The rest belong to the tasks that own
// them -- the ack for a submission (T26), the sync driver's response side
// (T33), QSL accumulation (M6) -- and until one of those lands, its message is
// treated as it was before this handler existed: the types the node refused
// are still refused (with 206, which for the sync response is a stand-in for
// "not implemented here yet", since it is valid on a node-to-node connection),
// and a broadcast, which the connection has already relayed, and an error_v1,
// which the connection logs, are left alone.  Each of those tasks removes its
// own types from the refusal.  What the connection refuses on its own account
// -- the by-kind rules of protocol.md, "Message types by connection kind",
// enforced in EstablishedMessageHandler (gh issue #48, T46) -- never reaches
// this handler: a sync frame on a client connection is refused out there, so
// what arrives here as a sync request is a node peer's.
void
handle_application_message(NodeMessageContext& ctx,
                           uint64_t conn_id,
                           const dqvn::Message& msg,
                           const dqvn::node::TcpServer::ConnectionReply& reply)
{
    if (!ctx.node)
        return;
    const std::string& msg_type = msg.header().msgType;

    if (msg_type == "keyReq_v1") {
        handle_key_req_message(ctx, conn_id, msg, reply);
        return;
    }

    if (msg_type == "keyResp_v1") {
        handle_key_resp_message(ctx, conn_id, msg);
        return;
    }

    if (msg_type == "error_v1") {
        handle_error_v1_message(ctx, conn_id, msg);
        return;
    }

    if (msg_type == "qsl_v1" || msg_type == "qsoSubmission_v1"
        || msg_type == "callsignSigningKey_v1") {
        const dqvn::Connection* slot = ctx.node->connection_by_id(conn_id);
        const bool from_client =
            slot != nullptr && slot->type == dqvn::ConnectionType::client;
        process_local_message(ctx, msg, conn_id, from_client, reply, false,
                              false, std::string());
        return;
    }

    if (msg_type == "submissionsSyncResp_v1") {
        if (ctx.sync_driver) {
            const auto& resp =
                static_cast<const dqvn::SubmissionsSyncRespPayload&>(msg.payload());
            ctx.sync_driver->on_sync_response(msg.header().src, resp);
        }
        return;
    }

    if (msg_type == "subscribeReq_v1") {
        const auto& sub_req = static_cast<const dqvn::SubscribeReqPayload&>(msg.payload());
        const std::string& subscriber = msg.header().src;

        if (ctx.qsl_delivery)
            ctx.qsl_delivery->drop_connection(conn_id);
        ctx.node->remove_all_client_subscriptions(conn_id);
        for (const std::string& glob : sub_req.callsigns)
            ctx.node->add_client_subscription(conn_id, glob);

        if (!ctx.node->set_client_subscriptions(conn_id, sub_req.callsigns)) {
            Log::warn() << "connection " << conn_id << ": subscribeReq_v1 src \""
                        << subscriber << "\" is not the connected client";
        }

        try {
            auto resp = std::make_unique<dqvn::SubscribeRespPayload>();
            resp->callsigns = sub_req.callsigns;
            dqvn::Message response(std::move(resp), *ctx.node, subscriber,
                                   dqvn::now() + 30);
            reply_send(reply, response);
        } catch (const std::exception& e) {
            Log::error() << "connection " << conn_id
                         << ": failed to answer subscribeReq_v1 " << msg.header().msgId
                         << ": " << dqvn::sanitize_log_text(e.what());
        }

        if (ctx.qsl_delivery) {
            try {
                ctx.qsl_delivery->start_catchup(conn_id, sub_req.callsigns,
                                                sub_req.after);
            } catch (const std::exception& e) {
                Log::error() << "connection " << conn_id
                             << ": QSL catch-up failed for " << subscriber
                             << ": " << dqvn::sanitize_log_text(e.what());
            }
        }

        Log::info() << "connection " << conn_id << ": client " << subscriber
                    << " subscribed to " << sub_req.callsigns.size() << " patterns";
        return;
    }

    if (msg_type == "submissionsSyncReq_v1") {
        handle_submissions_sync_req(*ctx.node, *ctx.store, *ctx.cfg,
                                    ctx.sync_driver, conn_id, msg, reply);
        return;
    }

    if (msg_type == "qsoSubmissionAck_v1") {
        reply_error(reply, msg.header().msgId,
                    dqvn::ERR_UNEXPECTED_MSG_TYPE,
                    "message type " + msg_type + " is not handled by this node yet");
        return;
    }

    Log::debug() << "connection " << conn_id << ": application message " << msg_type
                 << " " << msg.header().msgId << " has no node handler yet";
}
} // namespace

int
main(int argc, char* argv[])
{
    // The description is bound to a named local for the duration of main; the
    // parsed_options returned below holds a pointer to it.
    const po::options_description desc = options();

    po::variables_map vm;
    po::parsed_options parsed(&desc);
    try {
        parsed = po::command_line_parser(argc, argv).options(desc).run();
        po::store(parsed, vm);
        po::notify(vm);
    } catch (const po::error& e) {
        std::cerr << "error: " << e.what() << "\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    if (vm.count("help")) {
        print_usage(std::cout);
        return EXIT_SUCCESS;
    }
    if (vm.count("version")) {
        std::cout << DQVN_NODE_VER_COMPONENT << " " << DQVN_NODE_VER_VERSION << "\n";
        std::cout << DQVN_NODE_BUILD << "\n";
        std::cout << dqvn::library_build() << "\n";
        return EXIT_SUCCESS;
    }

    // The node accepts no positional arguments.  Program_options numbers any
    // unnamed token (position_key >= 0) and store() silently drops those with
    // no positional mapping, so reject them explicitly rather than let them
    // pass through.
    for (const auto& opt : parsed.options) {
        if (opt.position_key >= 0) {
            std::cerr << "error: unexpected argument \""
                      << opt.original_tokens.front() << "\"\n";
            print_usage(std::cerr);
            return EXIT_FAILURE;
        }
    }

    const bool foreground = vm.count("foreground") != 0;
    const bool log_stderr = vm.count("logstderr") != 0;
    const bool log_stdout = vm.count("logstdout") != 0;
    const bool no_discovery = vm.count("no-discovery") != 0;

    // --logstderr/--logstdout route the log to a terminal, which only makes
    // sense while the node stays in the foreground; the daemon default is a
    // file.  Reject them without --foreground, and reject the two together.
    if (!foreground && (log_stderr || log_stdout)) {
        std::cerr << "error: option --"
                  << (log_stderr ? "logstderr" : "logstdout")
                  << " requires --foreground\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }
    if (log_stderr && log_stdout) {
        std::cerr << "error: options --logstderr and --logstdout are mutually "
                     "exclusive\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    // --listenAddr/--listenPort override the configuration file's listen settings.
    // Validate them here, on the terminal, before any daemonization detaches
    // stderr: a malformed value is a command-line error, not a bind-time
    // surprise in a daemon the operator can no longer see (the same reason a
    // bad --config path is rejected above).  Program_options already rejects a
    // non-numeric or out-of-range --listenPort; only the 0 case slips past it.
    if (vm.count("listenAddr")) {
        boost::system::error_code ec;
        (void)boost::asio::ip::make_address(vm["listenAddr"].as<std::string>(), ec);
        if (ec) {
            std::cerr << "error: --listenAddr is not a valid IP address: \""
                      << vm["listenAddr"].as<std::string>() << "\"\n";
            print_usage(std::cerr);
            return EXIT_FAILURE;
        }
    }
    if (vm.count("listenPort") && vm["listenPort"].as<uint16_t>() == 0) {
        std::cerr << "error: --listenPort must be a port from 1 to 65535\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    // Set immediately before the io_context loop starts, so the catch below can
    // tell a failure while bringing the node up from one a handler raised while
    // it was already serving.  The two need different reporting: after a
    // successful start the node has logged its pid, config and network, so an
    // exception escaping io.run() is a runtime fault, not a startup failure.
    bool startup_complete = false;

    try {
        // The configuration's own info messages are emitted before Log::init
        // installs the real sinks, so the pre-init guard sink writes them to
        // standard error.  --quiet raises the guard's floor to warn, so they
        // are suppressed like any other info record.
        if (vm.count("quiet"))
            Log::set_preinit_min_severity(dqvn::Severity::warn);

        // Load the configuration up front (creating the default on first run)
        // before logging is set up: the log path and listen port come from it,
        // and a bad --config path must be reported on the terminal before any
        // daemonization detaches.
        const std::string config_path = vm.count("config")
            ? vm["config"].as<std::string>()
            : dqvn::config::Config::config_path();
        dqvn::config::Config cfg(config_path);

        // Bound JSON nesting depth for every frame, decoded payload, stored
        // record and synced entry this process parses.  Set before any
        // connection or store is opened (gh issue #118).
        dqvn::set_max_json_depth(
            static_cast<std::size_t>(cfg.node_max_json_depth()));

        // The process-wide key cache retains parsed node/client identity keys
        // so no connection, frame, or relay re-parses a PEM.  Its bound comes
        // from node.lruIdCacheSize.  Set it before the caches below load and
        // before any connection exists (task 34).
        dqvn::KeyCache::instance().set_capacity(
            static_cast<std::size_t>(cfg.node_lru_id_cache_size()));

        // The active network profile drives the listen port, the hashing
        // parameters, and the IRC peer-discovery settings.  A configured
        // network name that matches no profile is a configuration error:
        // fail here, on the terminal, before daemonization detaches.
        const std::optional<dqvn::config::Network> active =
            cfg.network_by_name(cfg.network());
        if (!active)
            throw std::runtime_error(
                "network profile \"" + cfg.network() + "\" not found in configuration");

        // node.advertiseAddr, when configured, overrides the automatically
        // detected public addresses as the identities the node advertises for
        // incoming connections: each entry is an external "address:port" pair
        // (bracketed for IPv6).  A configured but invalid value (an empty list
        // or a malformed entry) is a misconfiguration: fail here, on the
        // terminal, before daemonization detaches, just like a missing network
        // profile.  Duplicate (address, port) pairs would spawn two IRC clients
        // with the same nick (an IRC 433 collision), so exact duplicates are
        // dropped with a warning.
        std::vector<dqvn::Peer> advertise_peers;
        if (cfg.node_has_advertise_addrs()) {
            const std::vector<std::string> advertise = cfg.node_advertise_addrs();
            if (advertise.empty())
                throw std::runtime_error(
                    "node.advertiseAddr must list at least one address:port pair");
            std::set<dqvn::Peer> seen;
            for (const std::string& text : advertise) {
                const std::optional<dqvn::Peer> parsed =
                    dqvn::parse_advertise_addr(text);
                if (!parsed)
                    throw std::runtime_error(
                        "node.advertiseAddr entry \"" + text +
                        "\" is not a valid address:port pair");
                const dqvn::Peer peer{parsed->address, parsed->port};
                if (!seen.insert(peer).second)
                    Log::warn() << "node.advertiseAddr: skipping duplicate "
                                << "address:port pair \"" << text << "\"";
                else
                    advertise_peers.push_back(peer);
            }
        }

        // By default the node logs to a file; --logstderr/--logstdout (which
        // force --foreground) reroute the log to the console instead.  --trace
        // lowers the floor to trace level, --debug to debug; --quiet raises it
        // to warn.  When multiple are given the more restrictive wins.
        // The file's parent directory comes from the configuration, so it is
        // absolute even after daemonize() changes the working directory to "/".
        Log::Config config;
        if (vm.count("quiet"))
            config.min_severity = dqvn::Severity::warn;
        else if (vm.count("debug"))
            config.min_severity = dqvn::Severity::debug;
        else if (vm.count("trace"))
            config.min_severity = dqvn::Severity::trace;
        if (log_stderr)
            config.console = Log::Console::Stderr;
        else if (log_stdout)
            config.console = Log::Console::Stdout;
        else
            config.file = Log::FileSinkConfig{
                (std::filesystem::path(cfg.node_log_dir()) / "dqvn-node.log").string()};

        // Detach from the terminal unless --foreground was given.  This must
        // run before Log::init(): daemonize() closes every file descriptor, so
        // a log file opened first would be closed right back.  On return (or
        // with --foreground) we continue here as the daemon; on POSIX the
        // invoking process has already exited.
        if (!foreground)
            dqvn::Platform::instance().daemonize();

        Log::init(config);

        // On first startup the node has no identity: nodeId and nodeKeyPair are
        // null in the default configuration.  Generate a random alphanumeric ID
        // and an Ed25519 signing keypair, persist them to the config file
        // (preserving comments via save_identity()), and log what was generated.
        // This runs after Log::init() so the log message goes to the configured
        // log sink (file or console), not stderr.
        if (cfg.node_id().empty())
            cfg.generate_node_identity(config_path);

        // After identity generation the node has a stable id and keypair.
        // Construct a NodeState that carries the identity through the rest
        // of the daemon's lifetime.  The shared_ptr is declared before the
        // io_context so the NodeState outlives the event loop and all async
        // handlers that reference it.
        const auto node_state =
            std::make_shared<dqvn::node::NodeState>(cfg.node_id());
        {
            node_state->set_keypair(
                dqvn::crypto::KeyPair::load_private_key_pem(cfg.node_key_pair()));
            node_state->set_network(active->name);
            node_state->set_comment(cfg.node_comment());
            // The node's replay history: remember recently accepted message ids
            // and nonces so a duplicate or replay is refused.  In memory only,
            // so a restart begins empty; 0 in the configuration disables a
            // field.  The history belongs to the node, not to a connection, so
            // a repeat that arrives on another link is caught too.
            node_state->set_message_history_limits(
                cfg.node_num_message_ids_tracked(),
                cfg.node_num_nonces_tracked());
            // Build the networkParams object for NodeHello from the active
            // network profile.  Uses Network::to_json() to capture all fields:
            // name, defaultNodePort, peerDiscoveryDNS, fallbackSeeds, irc,
            // bucketSize_min, numBuckets, and hashProfiles -- matching the
            // full definition in protocol.md.
            {
                node_state->set_network_params(active->to_json());
            }
        }

        // An unrecoverable error -- in practice, a message this node would
        // have put on the wire and its own validator rejects -- must stop the
        // daemon rather than leave it running with state it cannot trust.  The
        // reason has already been logged at fatal severity by fatal_error(),
        // along with everything a person needs to investigate; this handler
        // only records that the node stopped for manual intervention and makes
        // sure the log reaches its sink before the process exits.
        node_state->set_fatal_error_handler([](const std::string& reason) {
            Log::fatal() << "node stopping for manual intervention: " << reason;
            Log::flush();
            std::_Exit(EXIT_FAILURE);
        });

        // The daemon event loop: the TCP listener services incoming
        // connections asynchronously, and the platform's shutdown trigger stops
        // the loop on an operator's or a supervisor's request (SIGINT/SIGTERM
        // on POSIX, the clean-shutdown named event on Windows) so the daemon
        // shuts down cleanly.  io.run() blocks in the native reactor (epoll on
        // Linux, kqueue on macOS) while idle, so the daemon burns no CPU
        // between events.
        //
        // The handler must be installed before the first log line below:
        // whoever reads that line may act on it (e.g. a supervisor sending
        // SIGTERM), and a signal delivered first would hit the default
        // disposition and kill the daemon without cleanup.
        // Heap-allocated on purpose, and deliberately not freed: destroying an
        // io_context joins the resolver service's work thread, and that thread
        // is inside getaddrinfo() for any lookup still in flight -- the IRC
        // discovery clients resolve their server's hostname when they start
        // and again on every reconnect.  On a host whose DNS is slow or
        // unreachable that join outlives the shutdown: the node stops its
        // event loop promptly but then never exits, so a supervisor or test
        // harness ends up killing it (SIGKILL, exit 137).  The process is over
        // either way; the kernel reclaims the memory and the thread.
        boost::asio::io_context& io = *new boost::asio::io_context();
        // The shutdown handler below is created before the TcpServer, the
        // NodeNodeConnectionManager, and the IRC peer clients it acts on, so
        // those three use a pointer pattern.  The IRC client vector itself is
        // declared after the caches further down: locals are destroyed in
        // reverse declaration order, and a discovery callback holds a
        // reference to the peer cache, so the clients must go first.
        std::vector<std::unique_ptr<dqvn::IrcClient>>* irc_clients_ptr = nullptr;
        dqvn::node::TcpServer* server_ptr = nullptr;
        dqvn::node::NodeNodeConnectionManager* outbound_mgr_ptr = nullptr;
        dqvn::PendingMessageQueue* pending_messages_ptr = nullptr;
        // `reason` names what asked for the shutdown: "SIGINT" or "SIGTERM" on
        // POSIX, "shutdown event" on Windows.
        const auto on_shutdown =
            [&io, &irc_clients_ptr, &server_ptr, &outbound_mgr_ptr,
             &pending_messages_ptr]
            (const std::string& reason) {
                Log::info() << "shutdown requested by " << reason
                            << "; shutting down";
                bool flush_queued = false;
                // Send QUIT on each IRC client, then goodbye_v1 on each TCP
                // connection with shouldReconnect=false, then stop the loop.
                // Each step is guarded on its own: a throw in one of them (a
                // frame that cannot be built, say) must not keep the steps
                // after it from running, since stopping the loop is what
                // releases everything they own.
                try {
                    if (irc_clients_ptr) {
                        for (const auto& client : *irc_clients_ptr) {
                            client->quit("node shutting down");
                            flush_queued = true;
                        }
                    }
                } catch (const std::exception& e) {
                    Log::error() << "error sending IRC QUIT during shutdown: "
                                 << e.what();
                }
                try {
                    if (server_ptr) {
                        const bool had_connections = server_ptr->close_all(
                            "node shutting down (" + reason + ")",
                            false);
                        flush_queued = flush_queued || had_connections;
                    }
                } catch (const std::exception& e) {
                    Log::error() << "error closing connections during "
                                    "shutdown: " << e.what();
                }
                try {
                    if (outbound_mgr_ptr) {
                        const bool had_connections = outbound_mgr_ptr->stop();
                        flush_queued = flush_queued || had_connections;
                    }
                } catch (const std::exception& e) {
                    Log::error() << "error stopping the outbound connection "
                                    "manager during shutdown: " << e.what();
                }
                try {
                    if (pending_messages_ptr) {
                        pending_messages_ptr->key_query_manager().cancel_all();
                    }
                } catch (const std::exception& e) {
                    Log::error() << "error cancelling key queries during "
                                    "shutdown: " << e.what();
                }
                // The goodbyes those queued are written asynchronously, and a
                // connection may still have had a frame in flight when the
                // request arrived.  Let the loop run on briefly so the final
                // frames reach the wire before it is stopped.  The wait is
                // bounded: a peer that has stopped reading, or any other
                // operation still outstanding, cannot hold shutdown open.  A
                // node with nothing to flush skips the wait rather than hold
                // its own shutdown open for the drain bound.
                if (flush_queued) {
                    try {
                        io.run_for(std::chrono::milliseconds(200));
                    } catch (const std::exception& e) {
                        // A handler that throws must not stop the node from
                        // shutting down cleanly; the loop is stopped below either
                        // way.  (Successful-startup exceptions are reported by the
                        // catch around io.run().)
                        Log::error() << "error while shutting down: " << e.what();
                    }
                }
                io.stop();
            };
        // The handle is held, never read: it keeps the trigger installed for
        // the life of the node, and destroying it would uninstall the trigger.
        const std::unique_ptr<dqvn::TriggerHandle> shutdown_trigger =
            dqvn::Platform::instance().install_shutdown_trigger(io, on_shutdown);

        // The pid is read after daemonize() above, so in the default (daemon)
        // mode it is the daemon's pid, not that of the process the user
        // launched.
        Log::info() << "dqvn-node starting (pid " << dqvn::Platform::instance().pid() << ")";
        Log::info() << "Using configuration file " << config_path;
        Log::info() << "Using network profile \"" << cfg.network() << "\"";
        if (!log_stdout && !log_stderr)
            Log::info() << "Logging to: " << (std::filesystem::path(cfg.node_log_dir()) / "dqvn-node.log").string();
        Log::debug() << "node debug logging enabled";

        // Load the peer cache, the persisted per-network list of peers to
        // connect to.  It is read here at startup so the node begins with every
        // previously known peer even when IRC discovery is off; nothing
        // consumes it yet (outbound connections arrive in a later milestone).
        //
        // The node mutates these caches in bursts -- a discovery response
        // inserts a peer and then sets up to four identity fields on it, and
        // the client cache is touched for every message on a client connection
        // -- and each write is an fsync(), so the writes are coalesced on the
        // interval below.  The destructors flush whatever is still pending when
        // the io_context loop returns, so a clean shutdown persists everything.
        dqvn::PeerCache peer_cache(dqvn::PeerCache::cache_path(),
                                   kCacheSaveIntervalSeconds);
        const std::set<dqvn::Peer> cached = peer_cache.peers(active->name);
        Log::info() << "Loaded " << peer_cache.size() << " cached peers, "
                    << cached.size() << " for network \"" << active->name << "\"";

        // Load the client identity cache for TOFU enforcement on client
        // connections.  Separate from the peer cache so clients and peers
        // carry independent identity stores.
        dqvn::ClientCache client_cache(dqvn::ClientCache::cache_path(),
                                       kCacheSaveIntervalSeconds);
        Log::info() << "Loaded " << client_cache.size()
                    << " cached clients for network \"" << active->name << "\"";

        // Populate the shared key cache from the persisted caches: clients
        // first, then nodes, each oldest recency first, so the most recently
        // used keys survive the bound and stale clients are evicted before
        // stale nodes.  Then file this node's own key last, so it is the most
        // recently used entry and cannot be pushed out (task 34).
        dqvn::KeyCache::instance().prime(client_cache, peer_cache, active->name);
        if (node_state->keypair()) {
            try {
                dqvn::KeyCache::instance().put(
                    node_state->id(), node_state->keypair()->public_key_pem(),
                    node_state->keypair());
            } catch (const std::exception& e) {
                Log::warn() << "cannot cache the node's own public key: "
                            << e.what();
            }
        }

        // The IRC peer clients are owned here so they live for the life of
        // io_context and are destroyed (closing their sockets) after io.run()
        // returns.  Declared after the caches on purpose: destruction is in
        // reverse declaration order, and each client's discovery callbacks
        // capture `peer_cache` by reference for as long as the client lives,
        // so the clients must be destroyed before the caches they reference.
        std::vector<std::unique_ptr<dqvn::IrcClient>> irc_clients;
        irc_clients_ptr = &irc_clients;

        // Install the operator-requested diagnostic trigger: on POSIX an
        // operator sends SIGUSR1 (`kill -USR1 <pid>`) and the node logs the
        // snapshot that dump_diagnostics() builds.  Installed here, after the
        // caches exist and before any network I/O, so the signal's default
        // disposition (terminate) is replaced before the slow DNS and IRC
        // startup work begins, yet late enough that everything the dump
        // reports is already constructed.  Windows implements the trigger with
        // a named event rather than a signal, so it installs there too; a
        // platform that cannot provide the trigger throws instead, and that is
        // reported at info and otherwise ignored, because a trigger the
        // platform cannot provide must not stop the node from running.  Info
        // rather than warn is deliberate: the absence is a permanent property
        // of the platform, not a condition an operator can act on, and a
        // warning would forever defeat --quiet (which by definition still
        // shows warnings).  The handler swallows exceptions of its own: one
        // escaping it would propagate out of io.run() and end the node.
        std::unique_ptr<dqvn::TriggerHandle> diagnostic_trigger;
        // The trigger is installed before the store is opened, and a dump may
        // arrive during startup: the pointer is set once the store exists, and
        // the dump reports that it is not open until then.  Declared before the
        // handle so it outlives the handler that captures it.
        dqvn::HashTree* submission_store_ptr = nullptr;
        try {
            const auto on_dump =
                [node_state, &peer_cache, &client_cache, &submission_store_ptr] {
                    try {
                        dump_diagnostics(*node_state, peer_cache, client_cache,
                                         submission_store_ptr);
                    } catch (const std::exception& e) {
                        Log::error() << "diagnostic dump failed: " << e.what();
                    }
                };
            diagnostic_trigger =
                dqvn::Platform::instance().install_diagnostic_trigger(io, on_dump);
        } catch (const std::exception& e) {
            Log::info() << "diagnostic dump trigger unavailable: " << e.what();
        }

        // The operator control channel (T17, DQ16, docs/hash-storage.md
        // 22.1): a local endpoint -- <submissionsDir>/control.sock on POSIX, a
        // current-user named pipe on Windows -- that carries one-line JSON
        // commands and their replies, and is what dqvn-node-remote and the
        // store CLI drive.  It is installed here, after the store it serves and
        // before the listener starts and io.run(), so the node is never serving
        // without its operator surface.
        //
        // The endpoint's permission is the authentication (0600, or an ACL
        // admitting the current user alone), so nothing in a request is
        // trusted beyond what the socket already admits.  Installation fails
        // loudly -- the node refuses to start rather than serve without its
        // operator surface -- when the endpoint cannot be created at all: a
        // path that is not a socket is never removed to make room, a name too
        // long, a directory that cannot be made.  Two nodes on one store root
        // are kept apart by the store's writer.lock (T16), not by this
        // endpoint: a live node's socket cannot be told from a stale one, so
        // the second start replaces it.
        const std::string submissions_dir = cfg.node_submissions_dir();

        // The submission store (T16, docs/hash-storage.md 7).  It is opened
        // here, before the control channel and the listener, so that a store
        // the node cannot use is a startup failure with the reason in the log
        // rather than a node that comes up and then cannot hold what it is
        // sent.  Three ways it refuses: a root that is not writable (7.3), and
        // the two space bounds of 7.3 (gh issues #41 and #42) -- a root below
        // node.storeMinFreeMiB, and one at or past node.storeMaxMiB.  The
        // exception carries the key, the value and the shortfall, and the catch
        // at the end of main() reports it as "node failed to start" and exits.
        //
        // The submission handler stores what arrives, and the store-backed
        // control commands `info`, `verify` and export/resume are wired through
        // the service below, so this store is otherwise written to by the space
        // guard and a sync.
        std::unique_ptr<dqvn::HashTree> submission_store;
        try {
            submission_store = dqvn::HashTree::open(submissions_dir, cfg);
        } catch (const std::exception& e) {
            throw std::runtime_error("cannot open the submission store at \""
                                     + submissions_dir + "\": " + e.what());
        }
        submission_store_ptr = submission_store.get();

        // Advertise the shard this store serves in nodeHello_v1 on both sides
        // of every node connection, and check a peer's advertised shard against
        // it in the sync driver (T33).
        {
            const dqvn::HashTree::ShardMask store_shard = submission_store->shard();
            node_state->set_local_shard(store_shard.bitmask, store_shard.value);
        }

        // Commit the table at every clean stop, including the signal path
        // (docs/hash-storage.md 8.2): declared after the store, so it runs
        // before the store is destroyed, and after io.run() returns, so no
        // handler is using the store when it writes.
        StoreCheckpointOnExit checkpoint_on_exit(*submission_store);

        // The periodic re-check of those bounds (StoreSpaceGuard): the store
        // refuses new entries itself, and this is what notices a paused store
        // clearing while nothing is being submitted to it.  Declared after the
        // store, because destructors run in reverse and the guard holds the
        // store; armed below, once the store is known to have opened.
        std::unique_ptr<dqvn::StoreSpaceGuard> space_guard =
            std::make_unique<dqvn::StoreSpaceGuard>(io, *submission_store);

        // The store's half of the control channel (T16c, T27, T42): the object
        // StoreControl dispatches the store-backed commands to.  Declared after
        // the store and before the channel, so it is destroyed after the channel
        // that points at it and before the store it references.
        std::unique_ptr<dqvn::node::NodeStoreService> store_service =
            std::make_unique<dqvn::node::NodeStoreService>(*submission_store);

        dqvn::node::StoreControl store_control(
            io, std::chrono::seconds(cfg.node_quiesce_timeout_sec()));
        store_control.set_store_service(store_service.get());

        // What the store says about itself and about the disk it is on, so that
        // the operator reads the bounds and the room left at every start rather
        // than only when one of them is reached.  The state is what the guard
        // re-checks every ten seconds and what a refusal quotes.
        const dqvn::HashTree::TreeStats store_stats = submission_store->stats();
        const dqvn::HashTree::SpaceReport& space = submission_store->space_report();
        Log::info() << "submission store " << submissions_dir << ": " << store_stats.records
                    << " records in " << store_stats.buckets_with_records << " buckets, "
                    << space.store_bytes << " bytes on disk, " << space.free_bytes
                    << " bytes free (node.storeMinFreeMiB = "
                    << (space.min_free_bytes / (1024 * 1024)) << ", node.storeMaxMiB = "
                    << (space.max_store_bytes / (1024 * 1024)) << ")";
        space_guard->start();

        // Declared after store_control on purpose: the platform's channel
        // holds the handler that references it, and locals are destroyed in
        // reverse order, so the channel goes first.  Both are destroyed after
        // io.run() returns, which is the point the platform's
        // ControlChannelHandle contract asks for.
        std::unique_ptr<dqvn::ControlChannelHandle> control_channel;
        try {
            control_channel = dqvn::Platform::instance().install_control_channel(
                io, submissions_dir,
                [&store_control](const std::string& request) {
                    return store_control.handle_request(request);
                });
        } catch (const std::exception& e) {
            throw std::runtime_error("cannot install the control channel on \""
                                     + submissions_dir + "\": " + e.what());
        }
        Log::info() << "control channel listening at "
                    << dqvn::Platform::instance().control_channel_name(submissions_dir);
        Log::debug() << "store-backed commands: info, verify and export/resume are served by the "
                        "store; compact and evict are outside milestone 5 and report "
                        "ERR_INTERNAL";

        // The store of callsign signing keys (T45, gh issue #38): the keys a
        // station publishes in a callsignSigningKey_v1 broadcast, kept in memory
        // and on disk as one PEM file per fingerprint.  Constructed here, before
        // the listener and before the handler that fills it, so the node is never
        // serving without it; the directory is created when the first key is
        // stored, so a node that is only asked questions for keys leaves nothing
        // behind.  The bound is the configuration's, and the keys it evicts are
        // read back from their files.
        dqvn::CallsignPubKeyStore callsign_keys(
            dqvn::CallsignPubKeyStore::default_directory(),
            static_cast<std::size_t>(cfg.node_callsign_pub_key_cache_size()));
        dqvn::KeyQueryHandler key_query_handler(
            dqvn::KeyQueryHandler::Role::node,
            *node_state,
            active->name,
            peer_cache,
            client_cache,
            &callsign_keys,
            nullptr);
        Log::info() << "callsign signing key store " << callsign_keys.directory()
                    << " (node.callsignPubKeyCacheSize = " << callsign_keys.capacity() << ")";

        // The listen port comes from the active network profile's default node
        // port, unless node.listenPort in the configuration overrides it, and
        // the --listenPort option overrides both.  The active profile was
        // resolved (and required) above; --listenAddr/--listenPort were validated
        // on the terminal up front.  The resolved port also feeds peer
        // discovery below, so the node advertises the port it actually listens
        // on, whichever source it came from.
        uint16_t listen_port = static_cast<uint16_t>(active->default_node_port);
        if (const std::optional<int> explicit_port = cfg.node_listen_port();
            explicit_port)
            listen_port = static_cast<uint16_t>(*explicit_port);
        if (vm.count("listenPort"))
            listen_port = vm["listenPort"].as<uint16_t>();

        // The listen address comes from node.listenAddr in the configuration,
        // unless --listenAddr overrides it.
        std::string listen_addr = cfg.node_listen_addr();
        if (vm.count("listenAddr"))
            listen_addr = vm["listenAddr"].as<std::string>();

        // The identities this node advertises for incoming connections: when
        // advertiseAddr is configured those pairs are used verbatim; otherwise
        // the detected public IP addresses are each paired with the port the
        // node actually listens on.  The same list is the set of addresses that
        // are "self" for outbound filtering, and it drives DNS/fallback seeding
        // and IRC discovery below, so all of them agree on one list and the
        // node never caches or dials itself.
        std::vector<dqvn::Peer> self_peers = advertise_peers;
        if (self_peers.empty()) {
            try {
                const std::vector<std::string> ips =
                    dqvn::Platform::instance().public_ip_addresses();
                for (const std::string& ip : ips) {
                    boost::system::error_code ec;
                    const boost::asio::ip::address addr =
                        boost::asio::ip::make_address(ip, ec);
                    if (ec) {
                        Log::warn() << "cannot parse public address \"" << ip
                                    << "\" for listeningOn: " << ec.message();
                        continue;
                    }
                    self_peers.push_back(dqvn::Peer{addr, listen_port});
                }
            } catch (const std::exception& e) {
                Log::warn() << "cannot determine public IP for listeningOn: "
                            << e.what();
            }
        }

        // The listening addresses the node advertises in NodeHello.
        {
            std::vector<std::string> addrs;
            addrs.reserve(self_peers.size());
            for (const dqvn::Peer& peer : self_peers) {
                addrs.push_back(
                    dqvn::format_address_port(peer.address.to_string(), peer.port));
            }
            node_state->set_listening_on(addrs);
        }

        // nodeHello_v1 requires a signing keypair, a public key, and at least
        // one listening address (NodeHelloPayload::validate() rejects an empty
        // entry), and every node message is signed.  A node that cannot supply
        // both would put an invalid hello on the wire the first time a peer
        // connects, so fail here, before the listener starts, instead of
        // serving frames its own validator rejects.  The keypair is normally
        // present (it is loaded or generated above) and the listening addresses
        // come from node.advertiseAddr or the detected public addresses; this
        // check catches a configuration or environment defect in either.
        if (!node_state->keypair() || node_state->listening_on().empty()) {
            Log::fatal() << "cannot start: nodeHello_v1 requires a signing keypair "
                            "and at least one advertised listening address (keypair "
                         << (node_state->keypair() ? "present" : "missing")
                         << ", " << node_state->listening_on().size()
                         << " listening address(es))";
            std::cerr << "error: nodeHello_v1 requires a signing keypair and at "
                         "least one advertised listening address\n";
            return EXIT_FAILURE;
        }

        // The node's QSL record store, verification ledger, publication queue
        // and match coordinator (T55, T56).  The coordinator is installed as
        // the submission store's observer and runs its full startup
        // reconciliation here, before any network traffic; QSLs produced now
        // are queued for publication until a node peer is available.
        const std::string qsls_dir = cfg.node_qsls_dir();
        std::unique_ptr<dqvn::QslRecordStore> qsl_store;
        std::unique_ptr<dqvn::QslLedger> qsl_ledger;
        std::unique_ptr<dqvn::QslReceiver> qsl_receiver;
        std::unique_ptr<dqvn::QslDelivery> qsl_delivery;
        std::unique_ptr<dqvn::QslPublisher> qsl_publisher;
        CallsignKeyRequester callsign_key_requester;
        std::unique_ptr<dqvn::MatchCoordinator> match_coordinator;
        try {
            qsl_store = std::make_unique<dqvn::QslRecordStore>(qsls_dir);
            qsl_ledger =
                std::make_unique<dqvn::QslLedger>(cfg.node_qsl_state_dir());
            qsl_receiver = std::make_unique<dqvn::QslReceiver>(
                *node_state, *qsl_store,
                std::bind(&resolve_qsl_node_key, std::cref(*node_state),
                          std::cref(peer_cache), std::cref(active->name),
                          std::placeholders::_1));
            QslConnectionLookup qsl_connection_lookup;
            qsl_connection_lookup.node = node_state.get();
            qsl_delivery = std::make_unique<dqvn::QslDelivery>(
                io, *node_state, *qsl_store, qsl_connection_lookup,
                static_cast<std::size_t>(cfg.node_max_qsl_signatures()));
            node_state->set_client_disconnect_callback(
                std::bind(&dqvn::QslDelivery::drop_connection,
                          qsl_delivery.get(), std::placeholders::_1));
            qsl_publisher = std::make_unique<dqvn::QslPublisher>(
                io, *node_state, *qsl_store,
                static_cast<std::size_t>(cfg.node_max_qsl_signatures()));
            match_coordinator = std::make_unique<dqvn::MatchCoordinator>(
                *submission_store, callsign_keys, *qsl_store, *qsl_ledger,
                node_state->id(), *node_state->keypair());
        } catch (const std::exception& e) {
            throw std::runtime_error("cannot initialize the QSL stores at \"" +
                                     qsls_dir + "\": " + e.what());
        }
        match_coordinator->set_qsl_ready_callback(
            std::bind(&enqueue_qsl_publication, std::ref(*qsl_publisher),
                      qsl_delivery.get(), std::placeholders::_1));
        Log::info() << "QSL record store " << qsl_store->directory()
                    << ", verification ledger " << qsl_ledger->directory();
        match_coordinator->run_startup_reconciliation();

        // Seed the peer cache from DNS and fallback seeds before IRC
        // discovery.  Both are best-effort and gated by --no-discovery: DNS
        // and fallback errors are handled internally (logged as warnings,
        // never thrown), with empty config silently skipped.  The node's own
        // advertised identities are passed so a seed name or fallback entry
        // that resolves to this node is not cached as a peer.
        if (!no_discovery) {
            dqvn::seed_peers(
                peer_cache, active->name, active->peer_discovery_dns,
                static_cast<uint16_t>(active->default_node_port),
                active->fallback_seeds, self_peers);
        }

        // How long a closed node-to-node connection stays in the tracked
        // connection table before it is erased.  It is kept briefly so a handle
        // an async handler still holds stays valid; a client connection is
        // always erased as soon as it closes.  Without a retention window the
        // table grows without bound as peers connect and disconnect.
        node_state->set_closed_retention_seconds(
            cfg.node_closed_node_retention());

        dqvn::node::TcpServer server(io, *node_state, peer_cache, client_cache,
                                cfg.node_hello_timeout(),
                                cfg.node_max_clock_skew(),
                                cfg.node_idle_ping_interval(),
                                cfg.node_idle_ping_timeout(),
                                cfg.node_pong_timeout(),
                                cfg.node_max_nodes(),
                                cfg.node_max_clients(),
                                cfg.node_max_ttl(),
                                cfg.node_write_queue_max_bytes(),
                                cfg.node_write_queue_max_frames(),
                                listen_addr, listen_port);
        server_ptr = &server;
        server.start();
        if (!no_discovery) {
            // Peer discovery advertises the node on the configured network's
            // IRC channel using the self_peers identities computed above.  A
            // profile with no IRC block has an empty server and channel, which
            // IrcClient's constructor would reject; an empty self_peers list
            // means the node has no identity to advertise with.  Skip IRC
            // discovery in either case.
            if (active->irc.server_port >= 1 && active->irc.server_port <= 65535
                && !active->irc.server.empty() && !active->irc.channel.empty()) {
                if (self_peers.empty()) {
                    Log::warn() << "no advertised identity available; IRC peer "
                                << "discovery disabled";
                } else {
                    irc_clients = start_irc_discovery(
                        io, active->name, peer_cache, active->irc.server,
                        static_cast<uint16_t>(active->irc.server_port),
                        active->irc.tls,
                        active->irc.channel,
                        active->irc.nick_node_prefix,
                        self_peers);
                }
            } else {
                Log::warn() << "network profile \"" << cfg.network()
                            << "\" has no usable IRC settings; peer discovery disabled";
            }
        }
        // Start the outbound node-to-node connection manager.  This fires the
        // initial peer selection immediately, then re-checks on a periodic
        // timer (peerDiscoveryInterval).  It is started after the TCP server
        // so inbound connections from our outbound attempts can be accepted
        // (and the server is needed for async I/O on the outbound sockets).
        dqvn::node::NodeNodeConnectionManager outbound_mgr(
            io, *node_state, peer_cache, client_cache, active->name,
            cfg.node_max_nodes(),
            cfg.node_max_retries(),
            cfg.node_tcp_timeout(),
            cfg.node_max_clock_skew(),
            cfg.node_hello_timeout(),
            cfg.node_peer_discovery_interval(),
            cfg.node_idle_ping_timeout(),
            cfg.node_pong_timeout(),
            cfg.node_write_queue_max_bytes(),
            cfg.node_write_queue_max_frames());
        outbound_mgr_ptr = &outbound_mgr;

        QslBroadcastSender qsl_broadcast_sender;
        qsl_broadcast_sender.server = &server;
        qsl_broadcast_sender.outbound = &outbound_mgr;
        qsl_broadcast_sender.node = node_state.get();
        qsl_publisher->set_broadcast_sender(qsl_broadcast_sender);
        qsl_publisher->queue_unpublished();

        QslDeliverySender qsl_delivery_sender;
        qsl_delivery_sender.server = &server;
        qsl_delivery->set_sender(qsl_delivery_sender);

        // The submission sync driver (T33): probes same-shard peers on connect,
        // on quiesce resume, on its periodic timer and in reverse after serving
        // a peer whose hashes disagreed with ours, and drives the compare and
        // fetch phases over the established application-message path.
        dqvn::node::NodeSyncDriver sync_driver(
            io, *node_state, *submission_store,
            cfg.node_sync_interval(),
            static_cast<std::size_t>(cfg.node_sync_max_buckets()));

        // Both halves of the node's connections report established node peers
        // and their closing to the sync driver and the QSL publisher, which
        // sends queued notices as soon as a node peer is available.
        server.set_node_connection_callbacks(
            std::bind(&on_node_peer_established, std::ref(sync_driver),
                      std::ref(*qsl_publisher), std::ref(*match_coordinator),
                      std::placeholders::_1, std::placeholders::_2,
                      std::placeholders::_3, std::placeholders::_4),
            std::bind(&dqvn::node::NodeSyncDriver::on_peer_closed,
                      &sync_driver, std::placeholders::_1,
                      std::placeholders::_2));
        outbound_mgr.set_node_connection_callbacks(
            std::bind(&on_node_peer_established, std::ref(sync_driver),
                      std::ref(*qsl_publisher), std::ref(*match_coordinator),
                      std::placeholders::_1, std::placeholders::_2,
                      std::placeholders::_3, std::placeholders::_4),
            std::bind(&dqvn::node::NodeSyncDriver::on_peer_closed,
                      &sync_driver, std::placeholders::_1,
                      std::placeholders::_2));

        // The driver's requests travel over the established connection that
        // reaches the peer, on either half of the node's connections, exactly
        // as a source-routed forward does.
        sync_driver.set_send_callback(
            [&server, &outbound_mgr](const std::string& peer_id,
                                     const dqvn::Message& msg) -> bool {
                dqvn::node::ConnectionHandle handle =
                    server.connection_for_id(peer_id);
                if (!handle)
                    handle = outbound_mgr.connection_for_id(peer_id);
                if (!handle)
                    return false;
                try {
                    handle(msg);
                } catch (const std::exception& e) {
                    Log::error() << "sync: error sending "
                                 << msg.header().msgType << " "
                                 << msg.header().msgId << " to " << peer_id
                                 << ": " << dqvn::sanitize_log_text(e.what());
                    return false;
                }
                return true;
            });

        // A successful quiesce resume asks every same-shard peer for sync.
        store_control.set_resumed_callback(
            std::bind(&dqvn::node::NodeSyncDriver::on_store_resumed,
                      &sync_driver));
        SyncCallbackGuard sync_callback_guard(server, outbound_mgr);

        // Set up the broadcast relay handler so a connection can forward a
        // broadcast message (qsoSubmission_v1, qsl_v1, callsignSigningKey_v1) to the node's other node
        // connections that have not seen it yet, whether the message arrived
        // on a connection this node accepted or one it dialed.  Client
        // connections are not relay targets, and neither is the connection the
        // message arrived on: its peer is in seenBy.
        //
        // The message arrives already prepared for the next hop: the shared
        // EstablishedMessageHandler in the receiving connection has decremented
        // the ttl (clamped to the node's configured ceiling), appended this
        // node's id to seenBy, and dropped any message with no hops left, so
        // this handler only fans it out.  It is const, and the fan-out below
        // only sends it.
        auto relay_handler =
            [&outbound_mgr, &server]
            (const dqvn::Message& msg)
            {
                // Build the exclusion set from seenBy (including the hop the
                // sender just added) so no peer receives the same message
                // twice, and the connection it arrived on is skipped.
                std::set<std::string> exclude;
                for (const auto& id : msg.header().seenBy)
                    exclude.insert(id);

                try {
                    // Relay to the nodes this node accepted connections from.
                    server.relay_to_all_inbound_nodes(msg, exclude);
                    // Relay to the nodes this node dialed.
                    outbound_mgr.relay_to_all_outbound_nodes(msg, exclude);
                } catch (const std::exception& e) {
                    // A throw while relaying must not escape the handler
                    // and take the event loop with it; the message simply
                    // is not relayed.
                    Log::error() << "relay: error relaying "
                                 << msg.header().msgType << " "
                                 << msg.header().msgId << ": " << e.what();
                }
            };

        server.set_relay_callback(relay_handler);
        outbound_mgr.set_relay_callback(relay_handler);

        // Resolve a source-routed frame's next hop to the one connection that
        // reaches it and send the prepared frame there (T47c, DQ19).  The
        // node's connections are split between the listener (accepted) and the
        // outbound manager (dialed); a next hop may be on either half, and
        // client connections are indexed too for the final hop.  This is a
        // directed send, never the broadcast flood.  Returning false means no
        // established connection reaches the hop; the connection's shared
        // handler answers the originator with ERR_ROUTE_UNAVAIL along the
        // return route.
        auto forward_handler =
            [&outbound_mgr, &server]
            (const std::string& next_hop, const dqvn::Message& msg) -> bool
            {
                dqvn::node::ConnectionHandle handle =
                    server.connection_for_id(next_hop);
                if (!handle)
                    handle = outbound_mgr.connection_for_id(next_hop);
                if (!handle)
                    return false;
                try {
                    handle(msg);
                } catch (const std::exception& e) {
                    // A throw while sending must not escape the handler and
                    // take the event loop with it; the frame is not sent, and
                    // the connection existed so this is not a missing route.
                    Log::error() << "forward: error sending "
                                 << msg.header().msgType << " "
                                 << msg.header().msgId << " to next hop "
                                 << next_hop << ": " << e.what();
                }
                return true;
            };

        server.set_forward_callback(forward_handler);
        outbound_mgr.set_forward_callback(forward_handler);

        // The pending submission queue (T44, gh issue #37): a qsoSubmission_v1
        // naming a callsign signing key this node does not know waits here for
        // callsignSigningKey_v1 to publish it, and is then re-activated through
        // the normal submission path.  The queue is bounded in frames, bytes
        // and time; its eviction callback answers an entry a cap or timeout
        // ended with ERR_SUBMISSION_UNKNOWN_KEY over the connection it arrived
        // on, when that connection is still established.
        ConnectionLookup connection_lookup;
        connection_lookup.server = &server;
        connection_lookup.outbound = &outbound_mgr;

        StoreKeyNotifier store_key_notifier;
        NodeMessageContext message_ctx;
        message_ctx.node = node_state.get();
        message_ctx.callsign_keys = &callsign_keys;
        message_ctx.store = submission_store.get();
        message_ctx.cfg = &cfg;
        message_ctx.sync_driver = &sync_driver;
        message_ctx.qsl_receiver = qsl_receiver.get();
        message_ctx.key_handler = &key_query_handler;
        message_ctx.peer_cache = &peer_cache;
        message_ctx.client_cache = &client_cache;
        message_ctx.lookup = &connection_lookup;
        message_ctx.store_notifier = &store_key_notifier;
        message_ctx.network = active->name;

        DirectionalSender key_req_sender;
        key_req_sender.server = &server;
        key_req_sender.outbound = &outbound_mgr;
        dqvn::PendingMessageQueue pending_messages(
            io,
            *node_state,
            std::bind(&DirectionalSender::send, &key_req_sender,
                      std::placeholders::_1),
            static_cast<std::size_t>(cfg.node_pending_message_max()),
            std::chrono::seconds(cfg.node_pending_message_timeout_sec()),
            std::bind(&handle_pending_dequeue, std::ref(message_ctx),
                      std::placeholders::_1));
        message_ctx.pending = &pending_messages;
        message_ctx.qsl_delivery = qsl_delivery.get();
        store_key_notifier.pending = &pending_messages;
        pending_messages_ptr = &pending_messages;
        callsign_key_requester.node = node_state.get();
        callsign_key_requester.pending = &pending_messages;
        match_coordinator->set_missing_callsign_key_callback(
            std::bind(&CallsignKeyRequester::request, &callsign_key_requester,
                      std::placeholders::_1));

        peer_cache.set_key_added_callback(
            std::bind(&StoreKeyNotifier::on_node_key_added, &store_key_notifier,
                      std::placeholders::_1, std::placeholders::_2));
        client_cache.set_key_added_callback(
            std::bind(&StoreKeyNotifier::on_client_key_added,
                      &store_key_notifier, std::placeholders::_1,
                      std::placeholders::_2));
        // The callsign key store's notification feeds the match coordinator;
        // pending messages waiting on a callsign key are woken explicitly by
        // the broadcast handler and by keyResp_v1 handling so the store
        // callback cannot race the response's cache receipt.
        callsign_keys.set_key_added_callback(
            std::bind(&on_callsign_key_added, std::ref(*match_coordinator),
                      std::placeholders::_1));
        Log::info() << "pending message queue: up to "
                    << pending_messages.max_messages()
                    << " messages, timeout " << pending_messages.timeout().count()
                    << "s";

        server.set_source_route_forwarded_callback(
            std::bind(&handle_source_route_forwarded, std::ref(message_ctx),
                      std::placeholders::_1));
        outbound_mgr.set_source_route_forwarded_callback(
            std::bind(&handle_source_route_forwarded, std::ref(message_ctx),
                      std::placeholders::_1));

        // Install the node's application-message handler on both halves of the
        // node's connections: the connections it accepts and the ones it dials.
        // One handler serves both, so an application message is handled in one
        // place whether it came from a client, from a node on an accepted
        // connection, or from a node on a dialed one.
        server.set_message_handler(
            std::bind(handle_application_message, std::ref(message_ctx),
                      std::placeholders::_1, std::placeholders::_2,
                      std::placeholders::_3));
        outbound_mgr.set_message_handler(
            std::bind(handle_application_message, std::ref(message_ctx),
                      std::placeholders::_1, std::placeholders::_2,
                      std::placeholders::_3));

        // Started after the relay callbacks are in place, so even the first
        // connections can relay what they receive.
        outbound_mgr.start();

        // From here the node is up and serving; anything thrown from this point
        // comes out of a handler rather than from startup.
        startup_complete = true;
        io.run();
    } catch (const std::exception& e) {
        // After daemonize() stderr is /dev/null, so also report through the
        // log; a failure here is otherwise invisible to the operator.  The
        // wording distinguishes a node that never came up from one that failed
        // while running, which is what an exception escaping io.run() means
        // once startup is complete: the operator reading the log needs to know
        // whether the node was ever serving peers.
        Log::fatal() << (startup_complete ? "node failed while running: "
                                          : "node failed to start: ")
                     << e.what();
        // stderr is written directly here, outside Log, so the text is made
        // log-safe explicitly: an exception that escaped a handler may carry
        // bytes from a peer's frame, and a console write must not honor them.
        std::cerr << "error: " << dqvn::sanitize_log_text(e.what()) << "\n";
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
