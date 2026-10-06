// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_MESSAGE_H
#define DQVN_MESSAGE_H

#include "ComponentState.h"
#include "crypto/KeyPair.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace dqvn
{

    // How the message should be routed through the network.
    //   ONE_HOP      -- sent directly to one peer, never forwarded
    //   BROADCAST    -- forwarded to every connected peer
    //   SOURCE_ROUTE -- forwarded along the sourceRoute path
    enum class MessageSemantics {
        one_hop,
        broadcast,
        source_route
    };

    // The mutable header every wire-format message carries.  `to_json()` and
    // `from_json()` serialize to / deserialize from the JSON object defined in
    // protocol.md "Framing".
    struct MsgHeader
    {
        std::string msgId;
        std::string msgType;
        std::string src;
        std::string dest;
        std::vector<std::string> sourceRoute;
        std::vector<std::string> seenBy;
        int64_t issuedAt = 0;    // unix timestamp (seconds), required
        int64_t expiresAt = 0;   // unix timestamp (seconds), 0 = absent
        std::string nonce;       // base64 of 16 random bytes, required
        int ttl = 0;
        std::string payload;     // base64-encoded payload JSON
        std::string signature;   // base64-encoded signature

        nlohmann::json to_json() const;
        static MsgHeader from_json(const nlohmann::json& j);
    };

    // Abstract base for every message payload type.  Subclasses implement
    // msg_type() (the wire-format msgType string), semantics() (how the message
    // is routed), and to_json()/from_json() for payload serialization.
    class MsgPayload
    {
    public:
        virtual ~MsgPayload() = default;

        virtual std::string msg_type() const = 0;
        virtual MessageSemantics semantics() const = 0;

        // Serialize the payload fields to a JSON object.
        virtual nlohmann::json to_json() const = 0;

        // Populate the payload fields from a parsed JSON object.  Throws
        // std::invalid_argument (or a nlohmann::json exception) on missing or
        // invalid fields.
        virtual void from_json(const nlohmann::json& j) = 0;

        // Validate that the payload fields are semantically valid for this
        // message type.  Returns an empty string when the payload is well-formed,
        // or a human-readable description of what is missing or invalid.
        virtual std::string validate() const = 0;
    };

    // --- Concrete payload types, one per protocol message type ---

    // nodeHello_v1: sent by a listening node on TCP accept, or by a connecting
    // node after the TCP handshake.  Semantics: one hop.
    class NodeHelloPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "nodeHello_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::string id;
        std::string userAgent;
        std::string comment;
        std::vector<std::string> listeningOn;
        std::string publicKey;
        nlohmann::json networkParams;   // the whole networkParams object
    };

    // clientHello_v1: sent by a client in response to nodeHello_v1.
    // Semantics: one hop.
    class ClientHelloPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "clientHello_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::string id;
        std::string userAgent;
        std::string comment;
        std::string publicKey;
    };

    // ping_v1: keepalive probe.  Semantics: one hop.
    class PingPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "ping_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        uint64_t id = 0;   // non-repeating ping identifier
    };

    // pong_v1: keepalive response.  Semantics: one hop.
    class PongPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "pong_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        uint64_t id = 0;   // must match the ping id
    };

    // error_v1: error response to an invalid request.  Semantics: source route.
    class ErrorPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "error_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::source_route; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::string origin;
        std::string inResponseTo;   // optional, empty when absent (framing/decode errors)
        int errorNum = 0;
        std::string errorMsg;
    };

    // goodbye_v1: sent before disconnecting.  Semantics: one hop.
    class GoodbyePayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "goodbye_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::string origin;
        std::string inResponseTo;   // optional, empty when absent
        std::string reason;
        bool shouldReconnect = true;
    };

    // nodeDiscoveryReq_v1: request for peer node addresses.  Semantics: one hop.
    class NodeDiscoveryReqPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "nodeDiscoveryReq_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        int reqCount = 32;
    };

    // One entry in the nodeDiscoveryResp_v1 payload's "nodes" array.
    struct NodeInfo
    {
        std::string id;
        std::string userAgent;
        std::string comment;
        std::vector<std::string> listeningOn;
        std::string publicKey;

        nlohmann::json to_json() const;
        static NodeInfo from_json(const nlohmann::json& j);
    };

    // nodeDiscoveryResp_v1: response to nodeDiscoveryReq_v1.
    // Semantics: one hop.
    class NodeDiscoveryRespPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "nodeDiscoveryResp_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::vector<NodeInfo> nodes;
    };

    // subscribeReq_v1: client subscription request.  Semantics: one hop.
    class SubscribeReqPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "subscribeReq_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::vector<std::string> callsigns;
        int64_t after = 0;   // unix timestamp, 0 = no filter
    };

    // subscribeResp_v1: response to subscribeReq_v1.  Semantics: one hop.
    class SubscribeRespPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "subscribeResp_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::vector<std::string> callsigns;
    };

    // One entry in the qso_v1 payload's "hashedQsoVariants" array.
    struct HashedQsoVariant
    {
        std::string matchHash;
        int version = 0;
        std::string payload;
        std::string keypart;

        nlohmann::json to_json() const;
        static HashedQsoVariant from_json(const nlohmann::json& j);
    };

    // qso_v1: QSO submission from a client.  Semantics: broadcast.
    class QsoPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "qso_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::broadcast; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::vector<HashedQsoVariant> hashedQsoVariants;
        std::string signature;   // callsign-level signature (not the message signature)
        std::string publicKey;   // callsign public key
    };

    // One entry in the qsl_v1 payload's "signedBy" array.
    struct SignedByEntry
    {
        std::string id;
        std::string signature;
        std::string publicKey;

        nlohmann::json to_json() const;
        static SignedByEntry from_json(const nlohmann::json& j);
    };

    // qsl_v1: QSL confirmation notice.  Semantics: broadcast.
    class QslPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "qsl_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::broadcast; }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        nlohmann::json qsl;                    // the full qsl object
        std::vector<SignedByEntry> signedBy;
    };

    // A complete message (header + payload) ready for serialization onto the
    // wire, or deserialized from a wire-format frame.  Outgoing messages are
    // constructed with a payload, a ComponentState (for src, seenBy, and
    // signing), and an optional destination.  Incoming messages are parsed from
    // a wire-format frame string.
    class Message
    {
    public:
        // Construct an outgoing message.  The payload is moved in; the
        // ComponentState supplies the originator's id (src, seenBy) and keypair
        // (signing).  The default dest ("*") means broadcast.  A non-empty
        // sourceRoute sets the message semantics to source_route; otherwise the
        // semantics come from the payload.
        Message(std::unique_ptr<MsgPayload> payload,
                const ComponentState& state,
                std::string dest = "*",
                int64_t expireTime = 0,
                std::vector<std::string> sourceRoute = {});

        // Parse a wire-format frame (compact JSON + optional trailing LF) and
        // return the decoded Message.  Throws std::invalid_argument on a
        // malformed frame, unknown msgType, bad base64, or missing payload
        // fields.  Does NOT verify the signature -- call verify() separately.
        static Message deserialize(const std::string& frame);

        // Serialize to wire format: compact JSON + LF.
        std::string serialize() const;

        // Verify that the payload signature matches `key`.  Reconstructs the
        // payload JSON from the deserialized payload object (which must produce
        // the same compact JSON as the sender's to_json()/dump()), decodes the
        // signature from base64, and calls key.verify().  Returns true on
        // match, false on mismatch.  Throws on bad base64 in the signature.
        bool verify(const crypto::KeyPair& key) const;

        // Validate the header and payload of a deserialized incoming message.
        // Checks everything validate_without_signature() checks, and that
        // verify() passes for `src_key`.  Throws std::invalid_argument on the
        // first check that fails.
        void validate_incoming(const crypto::KeyPair& src_key,
                               int max_clock_skew) const;

        // Validate the header and payload of a deserialized incoming message
        // without checking its signature: src != dest (when dest is not "*"),
        // ttl > 0, the timestamps and expiry, the nonce, and
        // payload_->validate().  The absolute difference between the current
        // wall clock and issuedAt must not exceed `max_clock_skew` seconds.
        //
        // For a message relayed from a third party whose public key is not
        // known, this is all that can be checked: there is no key to verify
        // the signature against.  The caller is responsible for having decided
        // that the message is acceptable anyway.
        void validate_without_signature(int max_clock_skew) const;

        const MsgHeader& header() const { return header_; }
        MsgHeader& header_mutable() { return header_; }
        const MsgPayload& payload() const { return *payload_; }

        // Prepare the message for relay to the next hop.  When the head of
        // sourceRoute names this node, pops that hop (protocol.md: sourceRoute
        // "must be popped as the message traverses hop to hop"); a route
        // pointing at some other node is left untouched.  Decrements TTL and
        // appends the local node id to seenBy.  Does NOT re-sign: the signature
        // input does not include ttl, seenBy, or sourceRoute (see protocol.md),
        // so the original signature remains valid.
        void prepare_for_relay(const std::string& local_node_id);

    private:
        // Private default constructor: only used by deserialize() when the
        // header and payload are filled in from a wire-format frame.
        Message();

        MsgHeader header_;
        std::unique_ptr<MsgPayload> payload_;

        static std::string generate_msg_id(const std::string& originator_id);
    };

} // namespace dqvn

#endif
