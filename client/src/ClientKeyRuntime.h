// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

// Client-side direct key query runtime (T57a5, gh issue #111).  It carries the
// shared KeyQueryHandler, PendingMessageQueue and cache-arrival notifications
// for one client command, answers incoming keyReq_v1 frames through the
// outbound connection's reply surface, consumes keyResp_v1 frames, and queues
// local application messages whose referenced keys are not yet known.

#ifndef DQVN_CLIENT_KEY_RUNTIME_H
#define DQVN_CLIENT_KEY_RUNTIME_H

#include <KeyQueryHandler.h>
#include <OutboundConnectionManager.h>
#include <PendingMessageQueue.h>

#include <boost/asio/io_context.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace dqvn
{
    class CallsignKeyStore;
    class ClientCache;
    class ComponentState;
    class Message;
    class PeerCache;
    class QslCursorStore;
    class QslLinker;
    class QslReceiver;
    class QslRecordStore;
    class QsoRecordStore;
    struct QslAdvisory;
    struct SignedByEntry;
    namespace crypto
    {
        class KeyPair;
    }
}

namespace dqvn_client
{

// One runtime serves the established connection of a client command.  The
// component state, caches, callsign key store and outbound connection manager
// must outlive it.  All calls happen on the io_context thread.
class ClientKeyRuntime
{
public:
    using LocalHandler = std::function<void(const dqvn::Message& msg)>;
    // Called for every accepted qsl_v1 frame (signature verified, local
    // envelope authenticated), with whether it changed the stored record.
    // The cursor has already advanced when this runs.
    using QslAcceptedHandler =
        std::function<void(const dqvn::Message& msg, bool stored)>;

    ClientKeyRuntime(boost::asio::io_context& io,
                     const dqvn::ComponentState& self,
                     const std::string& network,
                     const std::string& qsls_dir,
                     const std::string& qsos_dir,
                     std::size_t max_messages,
                     std::chrono::seconds timeout,
                     dqvn::PeerCache& peer_cache,
                     dqvn::ClientCache& client_cache,
                     dqvn::CallsignKeyStore* callsign_keys,
                     dqvn::OutboundConnectionManager& manager,
                     LocalHandler local_handler);

    ~ClientKeyRuntime();

    ClientKeyRuntime(const ClientKeyRuntime&) = delete;
    ClientKeyRuntime& operator=(const ClientKeyRuntime&) = delete;

    // Application message handler installed on the outbound connection.  Key
    // control frames are handled here; an error_v1 that answers a keyReq_v1 is
    // consumed by the pending queue; every other local message is scanned for
    // missing keys and queued or dispatched through `local_handler`.
    void handle_message(const dqvn::Message& msg,
                        const dqvn::EstablishedMessageHandler::Reply& reply);

    // The client connection ended: drop pending messages and cancel their key
    // request timers, since no response can arrive on a closed connection.
    void on_disconnect(const std::string& reason);

    std::size_t pending_count() const;
    const dqvn::PendingMessageQueue& pending_queue() const;

    // Install the accepted-QSL observer.  May be called before start(); the
    // handler runs on the io_context thread and must not throw.
    void set_qsl_accepted_handler(QslAcceptedHandler handler);

private:
    struct KeyNotifier
    {
        dqvn::PendingMessageQueue* pending = nullptr;
        bool suppress = false;

        void notify(const std::string& type_name,
                    const std::string& id,
                    const std::string& fingerprint);
        void on_node_key_added(const std::string& id,
                               const std::string& fingerprint);
        void on_client_key_added(const std::string& id,
                                 const std::string& fingerprint);
    };

    bool send_key_request(const dqvn::Message& msg);
    void on_pending_dequeue(const dqvn::PendingDequeue& event);

    void handle_key_req(const dqvn::Message& msg,
                        const dqvn::EstablishedMessageHandler::Reply& reply);
    void handle_key_resp(const dqvn::Message& msg);
    bool handle_key_query_error(const dqvn::Message& msg);

    void process_local_message(const dqvn::Message& msg,
                               bool final_attempt,
                               const std::string& detail);
    void enqueue_local_message(const dqvn::Message& msg,
                               const std::vector<dqvn::KeyIdentifier>& missing);

    std::vector<dqvn::KeyIdentifier>
    scan_missing_keys(const dqvn::Message& msg) const;
    void add_missing_identity_key(std::vector<dqvn::KeyIdentifier>& missing,
                                  const std::string& id,
                                  const std::string& fingerprint) const;
    std::shared_ptr<const dqvn::crypto::KeyPair>
    resolve_identity_key(const std::string& id) const;

    bool verify_originator(const dqvn::Message& msg);
    bool ingest_qsl_message(const dqvn::Message& msg);
    void link_stored_qsl(const std::string& qslRecordId);
    void advance_qsl_cursor(const dqvn::Message& msg);
    void evict_invalid_qsl_keys(const dqvn::Message& msg);
    void evict_identity_key(const std::string& id,
                            const std::string& fingerprint);

    const dqvn::ComponentState& self_;
    std::string network_;
    dqvn::PeerCache& peer_cache_;
    dqvn::ClientCache& client_cache_;
    dqvn::OutboundConnectionManager& manager_;
    LocalHandler local_handler_;
    dqvn::KeyQueryHandler key_handler_;
    KeyNotifier notifier_;
    dqvn::PendingMessageQueue pending_;
    std::unique_ptr<dqvn::QslRecordStore> qsl_store_;
    std::unique_ptr<dqvn::QsoRecordStore> qso_store_;
    std::unique_ptr<dqvn::QslCursorStore> qsl_cursor_store_;
    std::unique_ptr<dqvn::QslLinker> qsl_linker_;
    std::unique_ptr<dqvn::QslReceiver> qsl_receiver_;
    QslAcceptedHandler qsl_accepted_handler_;
};

}

#endif // DQVN_CLIENT_KEY_RUNTIME_H
