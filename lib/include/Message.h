// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_MESSAGE_H
#define DQVN_MESSAGE_H

#include "ComponentState.h"
#include "MessageHistory.h"
#include "Qsl.h"
#include "Revision.h"
#include "crypto/KeyPair.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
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
        // True when the wire frame carried sourceRoute as an explicit JSON
        // null.  Null is accepted as "no route" for the semantics that never
        // route (one_hop, broadcast), but a source-routed message must carry
        // an array -- an empty array says the message has reached its final
        // recipient -- so validate_dest_and_route() refuses a null there.
        // Never serialized: a parsed null route is re-emitted as absent.
        bool sourceRouteWasNull = false;
        int64_t issuedAt = 0;    // unix timestamp (seconds), required
        int64_t expiresAt = 0;   // unix timestamp (seconds), 0 = absent
        std::string nonce;       // base64 of 16 random bytes, required
        int ttl = 0;
        std::string payload;     // base64-encoded payload JSON
        std::string signature;   // base64-encoded signature

        nlohmann::json to_json() const;
        static MsgHeader from_json(const nlohmann::json& j);
    };

    // The maximum length of a message id in bytes (protocol.md "Header").
    constexpr std::size_t kMsgIdMaxLength = 128;

    // True when `msg_id` is a valid start-of-message id per protocol.md
    // "Header": 1 to kMsgIdMaxLength characters, each a printable ASCII
    // character other than '|'.  The empty id, an over-long id, any control
    // character or non-ASCII byte, a space, and a '|' are all false.
    //
    // The pipe is excluded because msgId is the first field of the
    // pipe-separated signature input (msgId|msgType|src|...): a pipe in the
    // value would make that input ambiguous between two different messages.
    // Printable ASCII is required because msgId is used as a message-history
    // key, written to logs, and echoed in an error_v1's inResponseTo, so a
    // CR/LF or other control character could forge or split a log line.  The
    // rule is deliberately minimal (not a fixed structure such as
    // "originator_timestamp_random") so other implementations' unique-id
    // schemes interoperate; structure may be fixed in a later protocol
    // version.
    bool is_valid_msg_id(const std::string& msg_id);

    // True when `msg_type` names a message that is itself a reply: error_v1
    // and every `*Resp_v*` message type (nodeDiscoveryResp_v1,
    // subscribeResp_v1, submissionsSyncResp_v1, keyResp_v1).  Answering a
    // reply with another error_v1 would let two components trade replies
    // forever, so the established-state handler consults this on every failure
    // path that would otherwise send an error_v1 and drops the frame instead
    // (protocol.md, "Established connection errors").  goodbye_v1 is not a
    // reply in this sense: it ends a connection rather than answering a
    // request.
    bool is_reply_message_type(const std::string& msg_type);

    // Abstract base for every message payload type.  Subclasses implement
    // msg_type() (the wire-format msgType string), semantics() (how the message
    // is routed), is_hello() (for the nodeHello_v1/clientHello_v1 handshake
    // messages), and to_json()/from_json() for payload serialization.
    class MsgPayload
    {
    public:
        virtual ~MsgPayload() = default;

        virtual std::string msg_type() const = 0;
        virtual MessageSemantics semantics() const = 0;

        // True for the two handshake hellos.  A one-hop hello may be addressed
        // to the wildcard dest ("*") because the sending side may not know the
        // peer's id yet; no other one-hop message may.  See Message's dest
        // rules.
        virtual bool is_hello() const { return false; }

        // Deep-copy this payload.  Every concrete payload is copyable, so an
        // override is always std::make_unique<Concrete>(*this).  Message's copy
        // constructor is built on this: the established-state handler takes a
        // copy of a received message to hand to the relay (which mutates header
        // fields only) while keeping the original intact for the error reply.
        virtual std::unique_ptr<MsgPayload> clone() const = 0;

        // Serialize the payload fields to a JSON object.
        virtual nlohmann::json to_json() const = 0;

        // The exact payload JSON bytes placed in header.payload.  The default
        // is to_json().dump().  A payload that retains raw wire bytes (qsl_v1)
        // overrides this so those bytes are preserved when re-emitted.
        virtual std::string serialize_payload() const { return to_json().dump(); }

        // Retain any raw sub-object bytes the payload type needs for signature
        // verification.  Called by deserialize() with the exact decoded payload
        // JSON bytes.  The default does nothing.
        virtual void retain_raw_payload(const std::string& payload_json) { (void)payload_json; }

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
        bool is_hello() const override { return true; }
        std::unique_ptr<MsgPayload> clone() const override { return std::make_unique<NodeHelloPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::string id;
        std::string userAgent;
        std::string comment;
        std::vector<std::string> listeningOn;
        std::string publicKey;
        // The node key's wire fingerprint (KeyPair::fingerprint_wire()).  The
        // validator recomputes it from publicKey and refuses a hello whose two
        // halves disagree, so a peer cannot name a fingerprint that is not its
        // key's.
        std::string publicKeyFingerprint;
        // The shard this node serves, in the same bitmask/value form as the
        // discovery messages.  0x0000/0x0000 covers the whole hash space, which
        // is what a node that does not shard (any release before 2.0)
        // advertises.  Nothing sets or reads the pair yet: it travels so that
        // 2.0 can shard without a wire format change.
        uint16_t shardBitmask = 0x0000;
        uint16_t shardValue = 0x0000;
        nlohmann::json networkParams;   // the whole networkParams object
    };

    // clientHello_v1: sent by a client in response to nodeHello_v1.
    // Semantics: one hop.
    class ClientHelloPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "clientHello_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }
        bool is_hello() const override { return true; }
        std::unique_ptr<MsgPayload> clone() const override { return std::make_unique<ClientHelloPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::string id;
        std::string userAgent;
        std::string comment;
        std::string publicKey;
        // The client key's wire fingerprint (KeyPair::fingerprint_wire()),
        // checked against publicKey exactly as a node hello's is.
        std::string publicKeyFingerprint;
    };

    // ping_v1: keepalive probe.  Semantics: one hop.
    class PingPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "ping_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }
        std::unique_ptr<MsgPayload> clone() const override { return std::make_unique<PingPayload>(*this); }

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
        std::unique_ptr<MsgPayload> clone() const override { return std::make_unique<PongPayload>(*this); }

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
        std::unique_ptr<MsgPayload> clone() const override { return std::make_unique<ErrorPayload>(*this); }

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
        std::unique_ptr<MsgPayload> clone() const override { return std::make_unique<GoodbyePayload>(*this); }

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
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<NodeDiscoveryReqPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        int reqCount = 32;
        // The shard the requester wants nodes from: shardBitmask selects the
        // most significant bits of the match hash and shardValue is what those
        // bits must equal.  0x0000/0x0000 asks for every node (proposal.md
        // "Sharding").
        uint16_t shardBitmask = 0x0000;
        uint16_t shardValue = 0x0000;
    };

    // One entry in the nodeDiscoveryResp_v1 payload's "nodes" array.
    struct NodeInfo
    {
        std::string id;
        std::string userAgent;
        std::string comment;
        std::vector<std::string> listeningOn;
        std::string publicKey;
        // The advertised node key's wire fingerprint
        // (KeyPair::fingerprint_wire()).  Present exactly when publicKey is,
        // and checked against it.
        std::string publicKeyFingerprint;
        // The shard this node serves, in the same bitmask/value form as the
        // request.  0x0000/0x0000 covers the whole hash space, which is what a
        // node that does not shard (any release before 2.0) advertises.
        uint16_t shardBitmask = 0x0000;
        uint16_t shardValue = 0x0000;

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
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<NodeDiscoveryRespPayload>(*this); }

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
        std::unique_ptr<MsgPayload> clone() const override { return std::make_unique<SubscribeReqPayload>(*this); }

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
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<SubscribeRespPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::vector<std::string> callsigns;
    };

    // callsignSigningKey_v1: a client's callsign signing key, published before
    // the qsoSubmission_v1 batch that references it.  Semantics: broadcast.
    //
    // The callsign signing key is not a node or client identity key: it is the
    // key a station uses to sign its QSO submissions, and a node stores it so
    // that a later qsoSubmission_v1 carrying only `publicKeyFingerprint` can be resolved
    // back to the key.  A client sends one of these before each batch of
    // qsoSubmission_v1 messages it plans to send.  The key is referred to elsewhere only
    // by its fingerprint, so a future, larger (for example post-quantum) key
    // type can travel here without changing the qsoSubmission_v1 or qsl_v1 payloads.
    class CallsignSigningKeyPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "callsignSigningKey_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::broadcast; }
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<CallsignSigningKeyPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        // Build the payload for `keypair`'s callsign signing key: the public
        // key as a SubjectPublicKeyInfo PEM and its wire fingerprint
        // (KeyPair::fingerprint_wire()).  Throws std::runtime_error if the key
        // cannot be rendered as a PEM.
        static CallsignSigningKeyPayload from_keypair(const crypto::KeyPair& keypair);

        std::string publicKey;              // callsign signing key, SPKI PEM
        // The key's wire fingerprint: the URL-safe base64 of the SHA-256 of its
        // raw public-key bytes (KeyPair::fingerprint_wire()).  This is the
        // value a qsoSubmission_v1 `publicKeyFingerprint` names.
        std::string publicKeyFingerprint;
    };

    // qsoSubmission_v1: QSO submission from a client.  Semantics: broadcast.
    class QsoSubmissionPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "qsoSubmission_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::broadcast; }
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<QsoSubmissionPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        std::string matchHash;
        // The QSO submission's version number: 0 for the first submission of
        // the QSO, 1 for the first resubmission with different award data, and
        // so on.  A newer revision supersedes an older record for the same
        // match hash.  It is the submission's version, not the message
        // format's.  Valid range: [0, kMaxRevision] (Revision.h).
        int revision = 0;
        std::string payload;
        std::string keypart;
        std::string signature;            // callsign-level P-384 P1363 signature (not the message signature)
        // The callsign signing key's wire fingerprint: the key itself travelled
        // earlier in a callsignSigningKey_v1 message, so only the fingerprint
        // is carried here.
        std::string publicKeyFingerprint;
    };

    // Validate the structure of a decoded qsoSubmission_v1 payload, returning
    // an empty string when it is acceptable or a human-readable rejection
    // reason.  This is the structural check of DQ8 and covers exactly that
    // list: matchHash and keypart each decode to exactly 32 bytes, `payload`
    // is the AES-256-GCM wire form "iv:ciphertext:tag" with a 12-byte IV and a
    // 16-byte tag, publicKeyFingerprint is a well-formed key fingerprint for
    // which `key_known` returns true, `signature` decodes to exactly 96 bytes
    // (the P-384 P1363 r || s form, big-endian and low-S), and `revision` is
    // in [0, kMaxRevision] (Revision.h).  `revision` is the
    // QSO submission's version number -- 0 for the first submission, 1 for
    // the first resubmission with different award data, and so on; the upper
    // bound keeps revision arithmetic (highestRevision + 1) free of signed
    // overflow.
    //
    // `key_known` is the one check only the receiver can make: whether the
    // callsign signing key named by the fingerprint has been published.  It is
    // required, so a caller cannot silently skip it; a client validating its
    // own outgoing submission passes a lookup that knows the key it has just
    // published.
    //
    // The check is structural only.  Whether the callsign signature is valid
    // and whether the Argon2id parameters match the year's ratchet cannot be
    // known until a match decrypts the payload (DQ8).
    std::string validate_qso_submission_payload(
        const QsoSubmissionPayload& payload,
        const std::function<bool(const std::string&)>& key_known);

    // qsoSubmissionAck_v1: a node's acknowledgement of one qsoSubmission_v1
    // frame.  Semantics: source route.
    //
    // Each node that accepts a submission sends one ack per frame (one per
    // timestamp bucket), addressed back to the submitting client.  Rejections
    // other than a duplicate or revision conflict are error_v1 responses; an
    // ack means the frame was accepted (state "ACK", status "Success") or was
    // recognized as a record already held (state "NACK", status "Refreshed",
    // "Duplicate" or "Revision_needed").  The ack confirms that the record
    // was enqueued for storage, not that it reached stable storage: there is no
    // fsync in the submit path, and a node that loses a record repairs it by
    // syncing with a peer.
    class QsoSubmissionAckPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "qsoSubmissionAck_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::source_route; }
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<QsoSubmissionAckPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        // The msgId of the qsoSubmission_v1 frame this answers.
        std::string inResponseTo;
        // Echo of the submission's matchHash (the URL-safe base64 of 32
        // bytes), so a client awaiting three acks can attribute each one to
        // its frame.
        std::string matchHash;
        // "ACK" for an accepted frame, "NACK" for a refused one.  An
        // extensible token rather than a boolean: new states can be added
        // without changing the wire type, and a receiver that does not know
        // one must treat the ack as not understood rather than as success.
        std::string state;
        // "Success" for a newly stored frame; for a NACK, "Refreshed" (same
        // entry re-framed with a later issuedAt), "Duplicate" (repeat of an
        // already-held record), or "Revision_needed" (same revision with
        // different award data).  Extensible exactly as `state` is.
        std::string status;
        // On a NACK, the highest revision already stored for the submission's
        // (matchHash, publicKeyFingerprint) pair.  Absent on ACK/Success.
        // Valid range: [0, kMaxRevision] (Revision.h), so it can be
        // incremented safely.
        std::optional<int> highestRevision;
        // Unix time at which the node stored the record: the receipt time of
        // the new record for an ACK, the stored record's time for a duplicate
        // NACK.  This is the node's own `submitted` value, not the sender's
        // issuedAt.
        int64_t storedAt = 0;
    };

    // One entry in a submissionsSyncReq_v1 "compare" body: which node at
    // `level` is compared, how many levels below it to report, and the
    // ascending indexes of the requester's non-empty children at that level.
    // The node is identified by its `pos` at `level`, in [0, 2^level), within
    // the requester's shard.
    struct SyncCompareRequest
    {
        uint16_t level = 0;   // popcount(shardBitmask)..16: the depth of the node
        uint32_t pos = 0;     // position of the node at `level`, within the shard
        uint16_t span = 0;    // 0..min(6, 16-level)
        std::vector<uint16_t> children;

        nlohmann::json to_json() const;
        static SyncCompareRequest from_json(const nlohmann::json& j);
    };

    // The "fetch" body of a submissionsSyncReq_v1: a range of bucket ids and
    // an opaque continuation token.
    struct SyncFetchRequest
    {
        uint16_t bucketStart = 0;   // first bucket id in the range
        uint16_t bucketEnd = 0;     // last bucket id, inclusive
        std::string cursor;         // empty on the first request of a range

        nlohmann::json to_json() const;
        static SyncFetchRequest from_json(const nlohmann::json& j);
    };

    // The "summary" body of a submissionsSyncReq_v1: the bucket range whose
    // per-bucket counts and leaf digests are wanted.
    struct SyncSummaryRequest
    {
        uint16_t bucketStart = 0;   // first bucket id in the range
        uint16_t bucketEnd = 0;     // last bucket id, inclusive

        nlohmann::json to_json() const;
        static SyncSummaryRequest from_json(const nlohmann::json& j);
    };

    // submissionsSyncReq_v1: one request in the node-to-node submission sync
    // session (probe, compare, fetch or summary).  Semantics: one hop.
    //
    // Sync messages travel only between nodes that serve the same shard, are
    // never relayed, and are valid only on a node-to-node connection.  The
    // bodies below are required exactly for the syncType that names them and
    // absent for the others.  `cutoff` and `policyDigest` are the eviction and
    // disqualification fields of the deletion policy: M5 omits them, and a
    // responder applies its M5 rules when they are absent.
    class SubmissionsSyncReqPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "submissionsSyncReq_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<SubmissionsSyncReqPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        // The shard the requester serves, in the discovery encoding.  The depth
        // of its shard root, rootDepth, is popcount(shardBitmask).
        uint16_t shardBitmask = 0;
        uint16_t shardValue = 0;
        // "probe", "compare", "fetch" or "summary".
        std::string syncType;
        // The requester's checkpoint epoch, for logs and loop detection.
        uint64_t rootEpoch = 0;
        // The requester's root over its shard: required for probe and compare,
        // absent otherwise.
        std::string rootHash;
        // Records in the requester's shard, used to size the exchange.
        uint64_t treeSizeRecords = 0;
        // The requester's fully applied eviction cutoff (deletion policy).
        std::optional<int64_t> cutoff;
        // Digest of the requester's effective policy set (deletion policy).
        std::string policyDigest;
        // Required iff syncType == "compare".
        std::optional<SyncCompareRequest> compare;
        // Required iff syncType == "fetch".
        std::optional<SyncFetchRequest> fetch;
        // Required iff syncType == "summary".
        std::optional<SyncSummaryRequest> summary;
        // Response budgets; the responder clamps both to its own configured
        // maximum.  Absent means "use the responder's default".
        std::optional<uint32_t> maxRecords;
        std::optional<uint32_t> maxBytes;
    };

    // One full entry line in a submissionsSyncResp_v1 "records" array, exactly
    // as the store writes it (docs/hash-storage.md 7.2).
    struct SyncRecord
    {
        std::string hash;        // full match hash, 64 hex digits
        uint64_t submitted = 0;  // the sending node's receipt time (advisory)
        // The signed core of the stored frame: msgId, msgType, src, dest,
        // issuedAt, expiresAt (when present), nonce, payload and signature.
        // The mutable relay fields are stripped before storing.
        nlohmann::json msg;

        nlohmann::json to_json() const;
        static SyncRecord from_json(const nlohmann::json& j);
    };

    // One entry in a submissionsSyncResp_v1 "childHashes" array: a child the
    // requester lacks, in ascending index order.
    struct SyncChildHash
    {
        uint16_t index = 0;
        std::string hash;   // URL-safe base64 of the 32-byte child node value

        nlohmann::json to_json() const;
        static SyncChildHash from_json(const nlohmann::json& j);
    };

    // One entry in a submissionsSyncResp_v1 "summaries" array: a bucket's
    // entry count and leaf digest, in ascending bucket order.
    struct SyncBucketSummary
    {
        uint16_t bucket = 0;
        uint64_t count = 0;
        std::string leafDigest;   // URL-safe base64 of the 32-byte leaf digest

        nlohmann::json to_json() const;
        static SyncBucketSummary from_json(const nlohmann::json& j);
    };

    // submissionsSyncResp_v1: one response in the node-to-node submission sync
    // session.  Semantics: one hop.
    //
    // A response carries at most one of `records` (a fetch page),
    // `childHashes` (a compare answer) and `summaries` (a summary answer), and
    // which one is present is decided by the echoed `syncType`.  Every response
    // carries the responder's shard identity and root, so the requester can
    // check each round against one consistent responder state.
    class SubmissionsSyncRespPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "submissionsSyncResp_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::one_hop; }
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<SubmissionsSyncRespPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        // Echo of the request's syncType, so the requester knows which body is
        // present.
        std::string syncType;
        // Required for a probe response, absent otherwise.  True only if the
        // roots, cutoffs and policy digests all match.
        std::optional<bool> inSync;
        // The responder's shard identity and root.  As in the request, the
        // depth of the shard root is popcount(shardBitmask), not a field.
        uint16_t shardBitmask = 0;
        uint16_t shardValue = 0;
        std::string rootHash;
        uint64_t rootEpoch = 0;
        // The responder's applied eviction cutoff and policy digest (deletion
        // policy).
        std::optional<int64_t> cutoff;
        std::string policyDigest;
        // The bodies, of which at most one is present.
        std::optional<std::vector<SyncRecord>> records;              // fetch
        std::optional<std::vector<SyncChildHash>> childHashes;       // compare
        std::optional<std::vector<SyncBucketSummary>> summaries;     // summary
        // Continuation token for the next fetch; empty means the requested
        // range is exhausted.
        std::string nextCursor;
        // What the responder actually applied, so a requester can adapt its
        // next request.  Absent means the responder's default.
        std::optional<uint32_t> maxRecords;
        std::optional<uint32_t> maxBytes;
    };

    // qsl_v1: QSL confirmation notice.  Semantics: broadcast.
    class QslPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "qsl_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::broadcast; }
        std::unique_ptr<MsgPayload> clone() const override { return std::make_unique<QslPayload>(*this); }

        nlohmann::json to_json() const override;
        std::string serialize_payload() const override;
        void retain_raw_payload(const std::string& payload_json) override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        // Validate for node-to-client delivery, which also requires the
        // top-level updatedAt data timestamp.
        std::string validate_for_client_delivery() const;

        // Top-level qsl_v1 id, outside the signed qsl object.
        std::string id;
        // The signed qsl object.
        QslBody qsl;
        // Optional advisories attached to the QSL record.
        std::vector<QslAdvisoryEntry> advisories;
        // Top-level node signatures over the qsl object.
        std::vector<SignedByEntry> signedBy;
        // Delivering node's stored last-update time, positive Unix seconds.
        // Optional on node-to-node frames; required on client delivery.
        std::optional<int64_t> updatedAt;
        // Exact bytes of the qsl sub-object as received on the wire, when the
        // wire codec retained them (T49).  Empty for locally built payloads.
        std::string raw_qsl_json;
    };

    // keyReq_v1: request for one public key by id or fingerprint.  Semantics:
    // source route.  Sent by a client or node when a received message names a
    // key it does not have cached.  The destination is the origin of that
    // message, reached by reversing the message's seenBy; it may answer for a
    // third-party key it has cached as well as its own key.
    class KeyReqPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "keyReq_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::source_route; }
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<KeyReqPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        // One of "node", "client", "callsign".  Callsign signing keys have no
        // component id, so only type=callsign forbids reqId.
        std::string type;
        // Exactly one of reqFingerprint and reqId is present and non-empty.
        // The fingerprint is the usual wire form (URL-safe base64 of the
        // 32-byte SHA-256 digest).
        std::string reqFingerprint;
        std::string reqId;
    };

    // keyResp_v1: answer to a keyReq_v1 with a public key, or the requester is
    // sent an error_v1 with ERR_KEY_UNAVAILABLE.  Semantics: source route.
    class KeyRespPayload : public MsgPayload
    {
    public:
        std::string msg_type() const override { return "keyResp_v1"; }
        MessageSemantics semantics() const override { return MessageSemantics::source_route; }
        std::unique_ptr<MsgPayload> clone() const override
        { return std::make_unique<KeyRespPayload>(*this); }

        nlohmann::json to_json() const override;
        void from_json(const nlohmann::json& j) override;
        std::string validate() const override;

        // The msgId of the keyReq_v1 frame this answers.
        std::string inResponseTo;
        // Echo of the request's type: "node", "client" or "callsign".
        std::string type;
        // Required, and the wire fingerprint of publicKey.  It is always known
        // once the key is known, so every valid response carries it.
        std::string fingerprint;
        // Populated when known.  Required when the request was by id; absent
        // for a callsign response because callsign keys have no component id.
        std::string id;
        // The public key as a SubjectPublicKeyInfo PEM string.  P-384 is
        // the only identity algorithm; RSA is refused.
        std::string publicKey;
    };

    // A complete message (header + payload) ready for serialization onto the
    // wire, or deserialized from a wire-format frame.  Outgoing messages are
    // constructed with a payload, a ComponentState (for src, seenBy, and
    // signing), and an optional destination.  Incoming messages are parsed from
    // a wire-format frame string.
    //
    // Validation is split by direction.  validate_incoming() and validate_without_signature() check a frame this
    // component received; validate_outgoing() checks one it is about to send.  Both require a non-empty seenBy
    // whose first entry is src (the originator seeds the list) and whose last entry names the peer that handed
    // the message over (incoming) or this component (outgoing); a message that would name a component twice is a
    // routing loop and is not allowed.
    class Message
    {
    public:
        // The multihop ttl budget: the default ttl of a broadcast or
        // source-routed message, and the network's default node.maxTtl.  A
        // relay clamps an inbound ttl above its configured maximum to that
        // maximum before decrementing, so a frame whose remaining sourceRoute
        // is longer than this budget cannot be paid for hop by hop even when
        // the originator set a larger ttl.  Such a frame must not be put on the
        // wire; the sending connection logs a warning and drops it (see
        // route_within_ttl_budget()).
        static constexpr int kMultihopTtl = 30;

        // Construct an outgoing message.  The payload is moved in; the
        // ComponentState supplies the originator's id (src, seenBy) and keypair
        // (signing).  The default dest ("*") means broadcast.  `sourceRoute`,
        // when given, names the remaining hops next hop first and must end at
        // `dest`; it is meaningful only for a payload whose semantics are
        // source_route (error_v1, qsoSubmissionAck_v1, keyReq_v1,
        // keyResp_v1), and validation refuses a route on any other semantics.
        // The ttl is the multihop budget
        // (kMultihopTtl); a route longer than that budget cannot be sent, and
        // the sending connection drops it with a warning rather than putting it
        // on the wire.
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

        // Deep copy.  The header and the decoded payload bytes are copied
        // verbatim and the payload object is cloned, so the copy is
        // independent of the original.  Needed by the established-state
        // handler, which relays a copy of a received message (mutating header
        // fields only) while keeping the original intact for the error reply.
        // The move operations are declared too, because a user-declared copy
        // constructor suppresses the implicit ones and a moved-from message is
        // cheaper to build than a cloned one.
        Message(const Message& other);
        Message& operator=(const Message& other);
        Message(Message&& other) noexcept = default;
        Message& operator=(Message&& other) noexcept = default;

        // Serialize to wire format: compact JSON + LF.
        std::string serialize() const;

        // Verify that the payload signature matches `key`.  The signature
        // covers the payload *bytes* -- on an incoming message the bytes
        // deserialize() decoded from header.payload, on an outgoing one the
        // bytes the constructor encoded into it -- never a re-serialization of
        // the payload object, which need not reproduce the sender's JSON
        // (to_json() and from_json() are not exact inverses).  Decodes the
        // signature from base64 and calls key.verify().  Returns true on
        // match, false on mismatch.  Throws ProtocolException with
        // ERR_SIGNATURE_MISMATCH when the signature field is not valid base64:
        // that field is attacker-controlled, so a value that cannot even be
        // decoded is a signature failure, not an internal error.
        bool verify(const crypto::KeyPair& key) const;

        // Validate the header and payload of a deserialized incoming message.
        // Checks everything validate_without_signature() checks, and that
        // verify() passes for `src_key`.  Throws std::invalid_argument on the
        // first check that fails.
        //
        // `local_id` is this component's own id, the receiver the message was
        // addressed to; see validate_without_signature() for the rules it
        // enables.
        //
        // `received_from_id` is the id of the peer the message arrived from,
        // as the connection's hello established it; it is the value seenBy's
        // last entry must name.  Pass an empty string when the message did not
        // arrive over an established connection (an outgoing message being
        // checked locally, or a hello still in the handshake), which skips the
        // seenBy check.
        void validate_incoming(const crypto::KeyPair& src_key,
                               const std::string& local_id,
                               int max_clock_skew,
                               const std::string& received_from_id = "") const;

        // Validate the header and payload of a deserialized incoming message
        // without checking its signature: src != dest (when dest is not "*"),
        // ttl > 0, the timestamps and expiry, the nonce, payload_->validate(),
        // the dest and sourceRoute rules for the message's semantics, and a
        // seenBy that starts with src (when received_from_id is non-empty, it
        // must also be non-empty and its last entry must name that peer).  The
        // absolute difference between the current wall clock and issuedAt must
        // not exceed `max_clock_skew` seconds.
        //
        // `local_id` is this component's own id: the receiver the message
        // arrived at.  A one-hop message must be addressed to it (a hello may
        // instead use "*", because the sender may not know the peer's id yet),
        // a source-routed message must have this component as the first entry
        // of its remaining sourceRoute (or, when that list is empty, as its
        // dest), and a broadcast must use "*".  See validate_dest_and_route().
        // An empty `local_id` skips the receiver-specific checks; production
        // callers always pass it.
        //
        // The ttl upper bound is deliberately not enforced here: a node that
        // receives an oversized ttl still has to handle the message, and the
        // bound is applied where it matters, when the message is relayed (see
        // prepare_for_relay(), which reduces it to the configured maximum and
        // logs a warning).  A source-routed message is the exception: its ttl
        // must cover the remaining sourceRoute hops, and a ttl that does not
        // is refused with ERR_TTL_INVALID.
        //
        // For a message relayed from a third party whose public key is not
        // known, this is all that can be checked: there is no key to verify
        // the signature against.  The caller is responsible for having decided
        // that the message is acceptable anyway.
        void validate_without_signature(const std::string& local_id,
                                        int max_clock_skew,
                                        const std::string& received_from_id = "") const;

        // Validate the "seenBy" header field: the field must be present and
        // non-empty (the originator stamps its own id on the way out), and its
        // last entry must name the peer that handed the message to this
        // component -- `received_from_id`, the id the connection's hello
        // established.  The message's own src is not a substitute: a message
        // relayed from a third party arrives from the relaying node, not from
        // its originator.  Throws ProtocolException(ERR_SEENBY_INVALID) when
        // the field is absent, empty, or names another peer.  Called from
        // validate_without_signature() and by a relay that stamps a message
        // before forwarding it.
        void validate_seenby(const std::string& received_from_id) const;

        // Validate a message this component is about to send. `local_id` is this component's id. `signing_key` is
        // the key the message's signature must verify against: this component's own key for a locally originated
        // message (src == local_id), or the originator's key when this component knows it for a relayed message.
        // Pass nullptr for a relayed message whose originator key is unknown; the signature is then only checked
        // for presence.  A locally originated message with a null key is an internal error.
        //
        // Both roles require: valid ids, ttl > 0, a nonce that is base64 of exactly 16 bytes, a non-empty
        // signature, a semantically valid payload, a dest and sourceRoute valid for the message's semantics (see
        // validate_dest_and_route()), and a seenBy that is non-empty, starts with src, ends with `local_id`, and
        // names `local_id` exactly once (loops are not allowed).  Locally originated messages additionally get the
        // clock-skew and expiry checks.  Relayed messages skip the wall-clock checks: those describe the
        // originator's clock and were already applied on receipt.
        //
        // Throws ProtocolException on the first failure.  A failure here means this component is about to put
        // bogus data on the wire; the caller treats it as a fatal error, because it indicates wrong logic or
        // broken state.
        void validate_outgoing(const std::string& local_id,
                               const crypto::KeyPair* signing_key,
                               int max_clock_skew = 60) const;

        // Check that a one-hop message is addressed to the component at the other end of the connection it is
        // about to travel on.  The frame-level rules (validate_dest_and_route()) can only see `dest`; the
        // connection knows which peer it is talking to, and a one-hop message terminates at that peer, so its
        // `dest` must name it.  Broadcast and source-routed messages are not constrained here: a broadcast
        // names `*` and a source-routed message names its final recipient, neither of which is the peer at the
        // other end of this link.
        //
        // `peer_id` is the id the connection's hello established.  When it is empty the peer has not identified
        // itself yet, which is the case only for a listening node's greeting hello: it is sent on accept before
        // the peer is known, and it is the one one-hop frame that names the wildcard instead.  Every other
        // one-hop frame is refused unless `dest` equals `peer_id`.
        //
        // Throws ProtocolException(ERR_ID_INVALID) on a mismatch.  Like validate_outgoing(), a failure means
        // this component is about to send a frame the connection cannot deliver to the component it is talking
        // to; the caller treats it as fatal.
        void validate_dest_to_peer(const std::string& peer_id) const;

        // Record this message's id and nonce as seen, so a repeat of either is
        // refused.  A repeat within the tracked window throws
        // ProtocolException(ERR_MESSAGEID_INVALID) or (ERR_NONCE_INVALID)
        // respectively.  The history belongs to the component that accepted
        // the message (see ComponentState::message_history()), so it spans
        // frames and connections; it is in memory only, so a restart forgets
        // what it had seen.  Called once per accepted inbound message, after
        // its signature and header have been validated.  A tracked count of 0
        // disables that field.
        void remember_as_seen(MessageHistory& history) const;

        const MsgHeader& header() const { return header_; }
        MsgHeader& header_mutable() { return header_; }
        const MsgPayload& payload() const { return *payload_; }

        // The payload bytes as they travel on the wire: on the way out, the
        // bytes base64-encoded into header.payload; on the way in, the bytes
        // base64-decoded from it.  The frame signature covers SHA-256 of
        // exactly these bytes, never a re-serialization of payload() (see
        // verify()).
        const std::vector<uint8_t>& payload_bytes() const { return payload_bytes_; }

        // True when `id` appears in the message's seenBy list, which means the component `id` has already handled
        // this message.  A component must not relay a message it has already seen: a repeat is a routing loop, and
        // loops are not allowed (protocol.md "Header").
        bool has_seen(const std::string& id) const;

        // Prepare the message for relay to the next hop.  When the head of
        // sourceRoute names this node, pops that hop (protocol.md: sourceRoute
        // "must be popped as the message traverses hop to hop"); a route
        // pointing at some other node is left untouched.  Decrements TTL and
        // appends the local node id to seenBy.  Does NOT re-sign: the signature
        // input does not include ttl, seenBy, or sourceRoute (see protocol.md),
        // so the original signature remains valid.
        //
        // The local id is appended unconditionally, so seenBy's last entry is always the component that last
        // handled the message.  The caller must check has_seen(local_node_id) first and drop the message instead
        // of relaying it: appending an id already in the list would record a loop as if it were a legitimate hop.
        //
        // A ttl greater than `max_ttl` is first reduced to `max_ttl` (and a
        // WARN is logged) before the decrement for this hop, so an inbound ttl
        // that slipped past validate_without_signature() -- or one stamped by
        // a peer running a larger budget -- leaves here with `max_ttl - 1` and
        // each further hop stays within the configured budget.  A `max_ttl` of
        // 0 disables the clamp.  A ttl of 0 or less is never raised: such a
        // message must not be forwarded at all.
        void prepare_for_relay(const std::string& local_node_id,
                               int max_ttl = 0);

        // True when every remaining sourceRoute hop can be paid for: the route
        // is no longer than the multihop ttl budget (kMultihopTtl) and no
        // longer than the ttl the frame carries.  A message with no route
        // always fits.  A relay clamps a larger inbound ttl to its configured
        // maximum and then decrements, so a route longer than the budget would
        // die partway however large the originator made the ttl; a sending
        // connection checks this before validation and drops a message that
        // fails it with a warning, rather than letting it die in transit.
        bool route_within_ttl_budget() const;

        // Log at warn level that this message is not being sent because its
        // route cannot be completed within the ttl budget (see
        // route_within_ttl_budget()).  `context` names the sending component or
        // connection.  The record carries the message type, id, src, dest, ttl
        // and full route, so an operator can identify the frame whose route was
        // too long.
        void log_ttl_budget_refusal(const std::string& context) const;

        // The route a reply takes back to the originator of `received` (T47b,
        // DQ19).  The triggering frame must carry this component at the end of
        // its seenBy, which it does once this component has stamped the frame
        // it answers (see prepare_for_relay()); the route is that list
        // reversed with this component dropped from the head, and `dest` is
        // the frame's src.
        //
        // Returns an empty result rather than throwing when no route can be
        // built: the frame does not end with this component (its path back
        // from here is unknown), the originator is this component, or the
        // reversed path is not a valid route (empty, ending somewhere other
        // than src, a malformed id, a repeated hop, a hop that is this
        // component, or more hops than the multihop ttl budget).  The caller
        // logs the failure and sends nothing; asking peers for a route to an
        // unknown id is not part of M5.
        struct ReturnRoute
        {
            std::string dest;
            std::vector<std::string> hops;   // next hop first, last entry == dest

            // True when a route was found; an empty `hops` means no route.
            explicit operator bool() const { return !hops.empty(); }
        };

        static ReturnRoute build_return_route(const Message& received,
                                              const std::string& local_id);

    private:
        // Checks shared by the incoming and outgoing validators: the msgId grammar, loopback, id syntax, the
        // seenBy originator rule (a non-empty seenBy must start with src), ttl, issuedAt and expiresAt bounds,
        // the nonce (present, base64, decoding to exactly 16 bytes), and the payload.  `check_clock` adds the
        // wall-clock skew and expiry window, which apply to a message received here and to one this component
        // originated, but not to one it is merely relaying.
        void validate_common(int max_clock_skew, bool check_clock) const;

        // Check `dest` and `sourceRoute` against the message's routing semantics (MsgPayload::semantics()):
        //
        //   broadcast    dest == "*", and no sourceRoute.  A concrete dest is ERR_ID_INVALID.
        //   one_hop      A hello may use dest == "*"; every other one-hop message must name exactly the receiver.
        //                A one-hop message received at this component (`receiving`) must be addressed to
        //                `local_id` -- for a hello, "*" or `local_id`.  A one-hop message this component sends
        //                must not use "*" unless it is a hello.  A violation is ERR_ID_INVALID.
        //   source_route dest names the final recipient and may be a node or a client.  sourceRoute must be an
        //                array, not null (null means "no route" only on the semantics that never route).  When
        //                it is non-empty its last entry must equal dest, no id may appear in it more than once
        //                (a repeat is a loop), its first entry must be this component when the message is
        //                received (the next hop), and its length may not exceed the ttl.  A message received
        //                with an empty sourceRoute must have reached its final recipient, `local_id`.  These are
        //                ERR_ROUTE_INVALID, except the ttl check, which is ERR_TTL_INVALID.
        //
        // A sourceRoute on any other semantics is ERR_ROUTE_INVALID: a route is set by the originator, never
        // added by a relay.  `local_id` is this component's id; an empty value skips the receiver-specific
        // checks (useful for an outgoing message, whose receiver is not known here).
        void validate_dest_and_route(const std::string& local_id, bool receiving) const;

        // Private default constructor: only used by deserialize() when the
        // header and payload are filled in from a wire-format frame.
        Message();

        MsgHeader header_;
        std::unique_ptr<MsgPayload> payload_;

        // The payload bytes as they travel on the wire: on the way out, the
        // bytes base64-encoded into header.payload; on the way in, the bytes
        // base64-decoded from it.  The signature covers hash() of exactly
        // these bytes, never a re-serialization of payload_ (see verify()).
        std::vector<uint8_t> payload_bytes_;

        static std::string generate_msg_id(const std::string& originator_id);
    };

} // namespace dqvn

#endif
