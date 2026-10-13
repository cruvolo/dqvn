// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_COMPONENTSTATE_H
#define DQVN_COMPONENTSTATE_H

#include "Peer.h"
#include "PeerCache.h"
#include "crypto/KeyPair.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace dqvn
{

    // Tracks the protocol handshake lifecycle of a single TCP connection.
    //   disconnected -- not yet connected
    //   connecting    -- TCP connect in progress
    //   hello_wait    -- TCP up, waiting for HELLO message
    //   established   -- protocol handshake complete; normal operation
    //   pong_wait     -- sent ping, waiting for PONG
    //   closing       -- initiating shutdown
    //   closed        -- connection fully torn down
    enum class ConnectionState {
        disconnected,
        connecting,
        hello_wait,
        established,
        pong_wait,
        closing,
        closed
    };

    // Whether the remote end of a connection is a DQVN validation node
    // or a DQVN client.
    enum class ConnectionType {
        unknown,
        node,
        client
    };

    // One active or pending TCP connection.  References the remote peer,
    // optional metadata from the peer cache, whether the remote is a node
    // or client, and the current protocol handshake state.  Discovery
    // timestamps track the exchange of nodeDiscoveryReq/Resp messages.
    struct Connection {
        Peer peer;
        std::optional<PeerInfo> peer_info;
        ConnectionType type = ConnectionType::node;
        ConnectionState state = ConnectionState::disconnected;

        // Direction of the connection: true when the remote dialed this
        // component (the connection was accepted by the listener), false when
        // this component dialed the remote.  Set once when the connection is
        // first tracked and never changed; a connection is dialed or accepted,
        // never both.  Defaults to false because every tracked connection that
        // is not an accepted one was dialed by an outbound connection manager.
        bool inbound = false;

        // Unix timestamp when nodeDiscoveryReq was sent over this connection
        // (or 0 if it has not been sent).
        int64_t discovery_req_sent_at = 0;

        // Unix timestamp when nodeDiscoveryResp was received on this
        // connection (or 0 if it has not been received).
        int64_t discovery_resp_received_at = 0;
    };

    // Base class holding identity, keypair, and connection collection for
    // a local component instance (a node or client).  Subclasses add node-
    // or client-specific fields.
    class ComponentState
    {
    public:
        explicit ComponentState(std::string id = std::string());

        // Identity
        const std::string& id() const;
        void set_id(const std::string& id);

        // Keypair (may be null; use std::shared_ptr with no deleter for a
        // stack-allocated keypair that must outlive this object)
        const std::shared_ptr<crypto::KeyPair>& keypair() const;
        void set_keypair(std::shared_ptr<crypto::KeyPair> kp);

        // Connections
        std::vector<Connection>& connections();
        const std::vector<Connection>& connections() const;

        // Active network profile name (e.g. "main", "test", "dev")
        const std::string& network() const;
        void set_network(const std::string& network);

        const std::string& comment() const;
        void set_comment(const std::string& comment);

    protected:
        std::string id_;
        std::shared_ptr<crypto::KeyPair> keypair_;
        std::vector<Connection> connections_;
        std::string network_;
        std::string comment_;
    };

} // namespace dqvn

#endif
