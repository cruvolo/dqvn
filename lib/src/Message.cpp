// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Message.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <initializer_list>
#include <limits>
#include <set>
#include <stdexcept>
#include <type_traits>
#include <utility>

#include <openssl/rand.h>

#include "Base64.h"
#include "Bytes.h"
#include "Identity.h"
#include "JsonParse.h"
#include "Log.h"
#include "ProtocolErrors.h"
#include "Subscription.h"
#include "Util.h"
#include "crypto/KeyPair.h"
#include "crypto/Sha256.h"

namespace dqvn
{

namespace
{

// Convert one JSON number to a C++ integer type, rejecting anything that is
// not an integer stored without loss.
//
// nlohmann's get<T>() is not a checked conversion: for a number_float value it
// performs a bare static_cast to T (detail/conversions/from_json.hpp), which
// silently truncates a fractional value, wraps a negative value converted to an
// unsigned type, and is outright undefined behavior -- UBSan float-cast-overflow
// -- when the double lies outside T's range.  It also throws nothing, so the
// try/catch blocks around the callers never see it: a frame like
// {"issuedAt":1.5} simply parses as 1 and is acted on.
//
// So the type is established first: the value must be a JSON integer (that is
// number_integer or number_unsigned -- never a float, not even an integral one
// such as 1e2), and its stored value must fit T.  A value outside T's range is
// ERR_BAD_FIELD, the same error a wrong-typed field gets: the sender wrote
// something this field cannot hold.
//
// `what` describes the field for the error detail; callers pass a phrase that
// names the message type too when the bare field name would be ambiguous
// ("field \"id\" of the ping_v1 payload").  `absent` is the error for a field
// that is not there at all, which differs by scope: a missing header field is
// ERR_MISSING_HEADER_FIELD, a missing payload field is ERR_BAD_PAYLOAD_JSON
// (the payload the sender encoded does not carry what the type requires).
template <typename T>
T
require_integer(const nlohmann::json& j,
                const char* key,
                const char* what,
                ProtocolError absent)
{
    const auto it = j.find(key);
    if (it == j.end() || it->is_null())
        throw ProtocolException(
            absent,
            std::string("required numeric field \"") + key + "\" is absent");
    if (!it->is_number_integer()) {
        throw ProtocolException(
            ERR_BAD_FIELD,
            std::string(what) + " must be an integer, not a "
            + (it->is_number() ? "floating-point number" : "non-number"));
    }
    if (it->is_number_unsigned()) {
        const uint64_t v = it->get<uint64_t>();
        if (v > static_cast<uint64_t>(std::numeric_limits<T>::max()))
            throw ProtocolException(
                ERR_BAD_FIELD,
                std::string(what) + " is out of range: " + std::to_string(v));
        return static_cast<T>(v);
    }
    const int64_t v = it->get<int64_t>();
    // The bound is compared in the target's own signedness: casting T's
    // limits to int64_t would be wrong for an unsigned T, whose max does not
    // fit -- and a negative value can never satisfy an unsigned field.
    if constexpr (std::is_signed<T>::value) {
        if (v < static_cast<int64_t>(std::numeric_limits<T>::min())
            || v > static_cast<int64_t>(std::numeric_limits<T>::max())) {
            throw ProtocolException(
                ERR_BAD_FIELD,
                std::string(what) + " is out of range: " + std::to_string(v));
        }
    } else if (v < 0) {
        throw ProtocolException(
            ERR_BAD_FIELD,
            std::string(what) + " is out of range: " + std::to_string(v));
    }
    return static_cast<T>(v);
}

// The optional counterpart: absent or null yields `dflt`, present must be a
// range-checked integer (see require_integer()).
template <typename T>
T
opt_integer(const nlohmann::json& j, const char* key, const char* what, T dflt)
{
    const auto it = j.find(key);
    if (it == j.end() || it->is_null())
        return dflt;
    return require_integer<T>(j, key, what, ERR_BAD_FIELD);
}

// Defined with the payload field helpers below.  Declared here because
// MsgHeader::from_json() uses it.  `null_ok` selects how a JSON null is read:
// true treats it as "no entries", which is right for sourceRoute on a
// message that never routes; false refuses it as ERR_BAD_FIELD, which is
// right for seenBy, whose list must never be null.  In both forms an absent
// field means "no entries", and a present value of another type, or an entry
// that is not a string, is ERR_BAD_FIELD naming the field.  A wrong-typed
// field used to be dropped silently, which for sourceRoute turned a
// source-routed frame into a route-less one -- and a source-routed frame with
// no route is treated as having reached its destination.
std::vector<std::string> string_array(const nlohmann::json& j, const char* key, bool null_ok);

// Render a hop list for a log line.  Route and seenBy entries are component
// ids, whose alphabet excludes commas, so comma separation is unambiguous.
std::string
join_hops(const std::vector<std::string>& hops)
{
    std::string text;
    for (const std::string& hop : hops) {
        if (!text.empty())
            text += ',';
        text += hop;
    }
    return text;
}

} // namespace

// ---------------------------------------------------------------------------
// Message ids
// ---------------------------------------------------------------------------

bool
is_valid_msg_id(const std::string& msg_id)
{
    // One to kMsgIdMaxLength characters, each printable ASCII other than '|';
    // see the declaration in Message.h for why the grammar is this shape.
    if (msg_id.empty() || msg_id.size() > kMsgIdMaxLength)
        return false;
    for (const char c : msg_id) {
        if (!(c >= '!' && c <= '~' && c != '|'))
            return false;
    }
    return true;
}

bool
is_reply_message_type(const std::string& msg_type)
{
    // error_v1 and every `*Resp_v*` message type answer a request; see the
    // declaration in Message.h.
    if (msg_type == "error_v1")
        return true;
    const std::string marker = "Resp_v";
    const std::size_t pos = msg_type.find(marker);
    if (pos == std::string::npos || pos == 0)
        return false;
    const std::size_t version_pos = pos + marker.size();
    if (version_pos >= msg_type.size())
        return false;
    for (std::size_t i = version_pos; i < msg_type.size(); ++i) {
        const char c = msg_type[i];
        if (c < '0' || c > '9')
            return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// MsgHeader
// ---------------------------------------------------------------------------

nlohmann::json
MsgHeader::to_json() const
{
    nlohmann::json j;
    j["msgId"] = msgId;
    j["msgType"] = msgType;
    j["src"] = src;
    j["dest"] = dest;
    if (!sourceRoute.empty())
        j["sourceRoute"] = sourceRoute;
    if (!seenBy.empty())
        j["seenBy"] = seenBy;
    j["issuedAt"] = issuedAt;
    if (expiresAt != 0)
        j["expiresAt"] = expiresAt;
    j["nonce"] = nonce;
    j["ttl"] = ttl;
    j["payload"] = payload;
    j["signature"] = signature;
    return j;
}

MsgHeader
MsgHeader::from_json(const nlohmann::json& j)
{
    MsgHeader h;
    try {
        h.msgId = j.at("msgId").get<std::string>();
        h.msgType = j.at("msgType").get<std::string>();
        h.src = j.at("src").get<std::string>();
        h.dest = j.at("dest").get<std::string>();
        // The numeric header fields are range-checked rather than converted:
        // nlohmann's get<int64_t>() would reinterpret a float or an
        // out-of-range value without a word (see require_integer()).  The
        // header is parsed before any signature check, so a peer's bad number
        // must be refused here, not acted on.
        h.issuedAt = require_integer<int64_t>(
            j, "issuedAt", "header field \"issuedAt\"", ERR_MISSING_HEADER_FIELD);
        h.nonce = j.at("nonce").get<std::string>();
        h.ttl = require_integer<int>(
            j, "ttl", "header field \"ttl\"", ERR_MISSING_HEADER_FIELD);
        h.payload = j.at("payload").get<std::string>();
        h.signature = j.at("signature").get<std::string>();
        // sourceRoute is optional, but a present non-null value must be an
        // array of id strings; a null is the same as absent, and the
        // semantics decide whether that is acceptable.  seenBy must never be
        // null: the originator seeds it with its own id, so an explicitly
        // null field is a type error, not an empty list.
        h.sourceRoute = string_array(j, "sourceRoute", true);
        h.sourceRouteWasNull = j.contains("sourceRoute") && j["sourceRoute"].is_null();
        h.seenBy = string_array(j, "seenBy", false);
        if (j.contains("expiresAt") && !j["expiresAt"].is_null())
            h.expiresAt = require_integer<int64_t>(
                j, "expiresAt", "header field \"expiresAt\"", ERR_MISSING_HEADER_FIELD);
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("wrong type on header field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_MISSING_HEADER_FIELD, std::string("missing header field: ") + e.what());
    }
    return h;
}

// ---------------------------------------------------------------------------
// Payload JSON helpers
// ---------------------------------------------------------------------------

namespace
{

// Field access that converts a missing or null value to "" / 0 / false.  The
// protocol payloads are defined with every field present; these defaults make
// from_json robust to hand-edited or omitted fields without throwing on every
// little deviation.  Required structural fields (arrays, nested objects) still
// validate below.

std::string
opt_string(const nlohmann::json& j, const char* key)
{
    const auto it = j.find(key);
    if (it == j.end() || it->is_null())
        return std::string();
    if (!it->is_string())
        throw ProtocolException(ERR_BAD_FIELD, std::string("field \"") + key + "\" must be a string");
    return it->get<std::string>();
}

bool
opt_bool(const nlohmann::json& j, const char* key, bool dflt)
{
    const auto it = j.find(key);
    if (it == j.end() || it->is_null())
        return dflt;
    if (!it->is_boolean())
        throw ProtocolException(ERR_BAD_FIELD, std::string("field \"") + key + "\" must be a boolean");
    return it->get<bool>();
}

std::vector<std::string>
string_array(const nlohmann::json& j, const char* key, bool null_ok)
{
    std::vector<std::string> result;
    const auto it = j.find(key);
    if (it == j.end())
        return result;
    if (it->is_null()) {
        if (null_ok)
            return result;
        throw ProtocolException(ERR_BAD_FIELD,
                                std::string("field \"") + key + "\" must not be null; it is an array of ids");
    }
    if (!it->is_array())
        throw ProtocolException(ERR_BAD_FIELD, std::string("field \"") + key + "\" must be an array");
    result.reserve(it->size());
    for (const nlohmann::json& entry : *it) {
        if (!entry.is_string())
            throw ProtocolException(ERR_BAD_FIELD, std::string("field \"") + key + "\" entries must be strings");
        result.push_back(entry.get<std::string>());
    }
    return result;
}

std::vector<std::string>
opt_string_array(const nlohmann::json& j, const char* key)
{
    return string_array(j, key, true);
}

// A shard bitmask selects a contiguous run of the most significant bits of the
// match hash, so the only masks that name a shard are a run of ones starting at
// the MSB: 0x0000 (no sharding, the whole hash space), 0x8000, 0xC000, ...,
// 0xFFF0, 0xFFF8, 0xFFFC, 0xFFFE and 0xFFFF -- one per shard depth in
// proposal.md "Sharding".  Any other value has a zero bit above a one (0x2000,
// 0x00FF, 0xA000), which would describe a non-contiguous slice of the hash
// space that no shard covers.
bool
is_valid_shard_bitmask(uint16_t bitmask)
{
    for (int dropped = 0; dropped <= 16; ++dropped) {
        if (bitmask == static_cast<uint16_t>(0xFFFFu << dropped))
            return true;
    }
    return false;
}

// Check a shard bitmask/value pair, the pair that appears both in a
// nodeDiscoveryReq_v1 payload and in each node entry of a nodeDiscoveryResp_v1
// payload.  Returns the rejection message (naming the message type in `what`),
// or "" for a valid shard.
//
// The value must stay inside the mask: the mask defines which pieces of the
// hash space exist, and the value names one of them, so a value bit outside the
// mask names a piece the mask does not define.  It would also let one shard be
// spelled two ways (0xC000/0x4000 and 0xC000/0x4001), which two peers could
// then disagree about while both are describing the same shard.
std::string
check_shard_state(const char* what, uint16_t bitmask, uint16_t value)
{
    if (!is_valid_shard_bitmask(bitmask)) {
        return std::string(what)
            + ": shardBitmask invalid; only most significant bits may be 1";
    }
    if ((value & static_cast<uint16_t>(~bitmask)) != 0) {
        return std::string(what)
            + ": shardValue invalid; only bits set in shardBitmask may be 1";
    }
    return "";
}

// The counterpart of require_integer() for a required JSON array of integers:
// every element is range-checked rather than converted, for the same reasons
// (a float, a negative value in an unsigned field, or an out-of-range value is
// refused instead of silently truncated or wrapped).
template <typename T>
std::vector<T>
require_integer_array(const nlohmann::json& j, const char* key, const char* what)
{
    const auto it = j.find(key);
    if (it == j.end() || it->is_null()) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON,
            std::string("required array field \"") + key + "\" is absent");
    }
    if (!it->is_array())
        throw ProtocolException(ERR_BAD_FIELD, std::string(what) + " must be an array");
    std::vector<T> result;
    result.reserve(it->size());
    for (const nlohmann::json& e : *it) {
        if (!e.is_number_integer()) {
            throw ProtocolException(
                ERR_BAD_FIELD,
                std::string(what) + " entries must be integers, not "
                + (e.is_number() ? "floating-point numbers" : "non-numbers"));
        }
        if (e.is_number_unsigned()) {
            const uint64_t v = e.get<uint64_t>();
            if (v > static_cast<uint64_t>(std::numeric_limits<T>::max()))
                throw ProtocolException(
                    ERR_BAD_FIELD, std::string(what) + " entry is out of range: " + std::to_string(v));
            result.push_back(static_cast<T>(v));
            continue;
        }
        const int64_t v = e.get<int64_t>();
        if (v < 0) {
            if constexpr (!std::is_signed<T>::value)
                throw ProtocolException(
                    ERR_BAD_FIELD, std::string(what) + " entry is out of range: " + std::to_string(v));
            else if (v < static_cast<int64_t>(std::numeric_limits<T>::min()))
                throw ProtocolException(
                    ERR_BAD_FIELD, std::string(what) + " entry is out of range: " + std::to_string(v));
        } else if (static_cast<uint64_t>(v) > static_cast<uint64_t>(std::numeric_limits<T>::max())) {
            throw ProtocolException(
                ERR_BAD_FIELD, std::string(what) + " entry is out of range: " + std::to_string(v));
        }
        result.push_back(static_cast<T>(v));
    }
    return result;
}

// The number of set bits in a shard bitmask, which is the depth of the shard
// its node serves (proposal.md "Sharding").
unsigned
popcount16(uint16_t value)
{
    unsigned count = 0;
    for (; value != 0; value = static_cast<uint16_t>(value >> 1))
        count += value & 1u;
    return count;
}

// True for the four submissionsSyncReq_v1 syncType values of
// docs/hash-storage.md section 13.1.
bool
is_sync_type(const std::string& type)
{
    return type == "probe" || type == "compare" || type == "fetch" || type == "summary";
}

// The detail for a field that carries the URL-safe base64 of a 32-byte value:
// a match hash, a shard root hash, a policy digest, a leaf digest or a child
// node value.  Empty is reported as empty; otherwise the value must decode and
// the decode must be exactly 32 bytes.  The checks are the shape check, not a
// proof that the value is a correct hash of anything.
std::string
invalid_hash_value_detail(const char* msg_type, const char* field, const std::string& value)
{
    const std::string label = std::string(msg_type) + ": " + field;
    if (value.empty())
        return label + " is empty";
    try {
        const std::vector<uint8_t> bytes = Base64::decode(value);
        if (bytes.size() != 32)
            return label + " must decode to 32 bytes, got " + std::to_string(bytes.size());
    } catch (const std::exception& e) {
        return label + " is not valid base64: " + e.what();
    }
    return "";
}

// True for a 64-digit hexadecimal string, the form of the full match hash in a
// stored entry line (docs/hash-storage.md 7.2).  Either case is accepted so a
// peer whose hex encoder uppercases still interoperates; the store writes
// lowercase, which is what Bytes::to_hex() produces.
bool
is_hex_sha256(const std::string& value)
{
    if (value.size() != 64)
        return false;
    for (const char c : value) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper)
            return false;
    }
    return true;
}

// True for the token form qsoSubmissionAck_v1 uses for its extensible `state`
// and `status` strings: 1 to 64 letters, digits, '_' or '-'.  The values M5
// defines are "ACK"/"NACK", "Success", and the NACK statuses "Duplicate",
// "Refreshed" and "Revision_needed".  "Revision_needed" is a known status
// string with a space, admitted separately; unknown values are still
// shape-checked as tokens without allowing control bytes or whitespace into a
// logged field.
bool
is_ack_token(const std::string& value)
{
    if (value.empty() || value.size() > 64)
        return false;
    for (const char c : value) {
        const bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        const bool digit = c >= '0' && c <= '9';
        if (!letter && !digit && c != '_' && c != '-')
            return false;
    }
    return true;
}

bool
is_nack_status(const std::string& status)
{
    return status == "Duplicate" || status == "Refreshed"
        || status == "Revision_needed";
}

// The detail for one submissionsSyncResp_v1 record that is not a well-formed
// entry line.  `msg` must be the signed core of the stored frame: the fields
// the wire signature covers, and none of the mutable relay fields that every
// hop rewrites (docs/hash-storage.md 7.2).
std::string
invalid_sync_record_detail(const char* msg_type, std::size_t index, const SyncRecord& record)
{
    const std::string where =
        std::string(msg_type) + ": records[" + std::to_string(index) + "]";
    if (!is_hex_sha256(record.hash))
        return where + " hash must be 64 hexadecimal digits";
    if (!record.msg.is_object())
        return where + " msg must be a JSON object";
    static const char* const core_strings[] = {
        "msgId", "msgType", "src", "dest", "nonce", "payload", "signature",
    };
    for (const char* field : core_strings) {
        const auto it = record.msg.find(field);
        if (it == record.msg.end())
            return where + " msg is missing \"" + field + "\"";
        if (!it->is_string())
            return where + " msg \"" + field + "\" must be a string";
        if (it->get_ref<const std::string&>().empty())
            return where + " msg \"" + field + "\" is empty";
    }
    const auto issued = record.msg.find("issuedAt");
    if (issued == record.msg.end() || !issued->is_number_integer())
        return where + " msg \"issuedAt\" must be an integer";
    const auto expires = record.msg.find("expiresAt");
    if (expires != record.msg.end() && !expires->is_number_integer())
        return where + " msg \"expiresAt\" must be an integer";
    static const char* const mutable_fields[] = {"ttl", "seenBy", "sourceRoute"};
    for (const char* field : mutable_fields) {
        if (record.msg.contains(field))
            return where + " msg must not carry the mutable relay field \"" + field + "\"";
    }
    return "";
}

// Parser callback that refuses an object which repeats a key.
//
// JSON permits a repeated key and implementations resolve it differently:
// nlohmann keeps the last value, others keep the first.  That divergence is
// dangerous for a signed message, because the value a peer acts on can then
// differ from the value this component saw when it checked the signature --
// the frame means one thing here and another there.  So a repeated key is
// refused outright rather than left to each parser's convention.
//
// A key is a duplicate only within the object that directly contains it:
// the same name in two sibling objects, or in two elements of an array,
// is legal and unaffected.  The callback tracks the objects currently open,
// one key set per level, and throws as soon as a key is repeated -- from
// inside the parse, so the rest of the input is abandoned.
//
// The signature matches nlohmann::json::parser_callback_t, which invokes it
// with the depth and value of every parse event.  Returning true alone would
// keep the value; throwing is what stops the parse.
class DuplicateKeyRejector
{
public:
    // Thrown from inside the parse to abandon the input.  Carries the repeated
    // key so the caller can build the protocol error once; it never escapes
    // parse_rejecting_duplicate_keys().
    class Duplicate : public std::exception
    {
    public:
        explicit Duplicate(std::string key)
            : key_(std::move(key))
        {
        }

        const char* what() const noexcept override
        {
            return "duplicate JSON object key";
        }

        const std::string& key() const { return key_; }

    private:
        std::string key_;
    };

    explicit DuplicateKeyRejector(std::size_t max_depth) : max_depth_(max_depth) {}

    bool operator()(int depth, nlohmann::json::parse_event_t event, nlohmann::json& parsed)
    {
        check_json_depth(depth, event, max_depth_);
        switch (event) {
        case nlohmann::json::parse_event_t::object_start:
            keys_by_depth_.emplace_back();
            break;
        case nlohmann::json::parse_event_t::object_end:
            // Every object_start has a matching object_end on the way out of a
            // well-formed document, so the stack does not underflow.  Guard
            // anyway: a parse error can abandon the input mid-object.
            if (!keys_by_depth_.empty())
                keys_by_depth_.pop_back();
            break;
        case nlohmann::json::parse_event_t::key:
            // Only an object key reaches here as a string; an array element
            // that happens to be a string is a value event instead.
            if (parsed.is_string()) {
                const std::string& key = parsed.get_ref<const std::string&>();
                if (!keys_by_depth_.back().insert(key).second)
                    throw Duplicate(key);
            }
            break;
        default:
            break;
        }
        return true;
    }

private:
    // One set of keys per open object, the innermost last.
    std::vector<std::set<std::string>> keys_by_depth_;

    // Maximum nesting depth enforced during the parse.
    std::size_t max_depth_;
};

// Parse `text` as a JSON document, rejecting any object that repeats a key and
// refusing nesting deeper than the configured maximum.  `what` names the text
// for the error detail ("frame", "payload").  Throws the same nlohmann
// exception a plain parse() throws for malformed input (JsonDepthExceeded
// derives from nlohmann::json::exception), and ProtocolException
// (ERR_DUPE_JSON_KEY) for a repeated key.
nlohmann::json
parse_rejecting_duplicate_keys(const std::string& text, const char* what)
{
    DuplicateKeyRejector rejector(max_json_depth());
    try {
        return nlohmann::json::parse(text, std::ref(rejector));
    } catch (const DuplicateKeyRejector::Duplicate& e) {
        throw ProtocolException(
            ERR_DUPE_JSON_KEY,
            std::string(what) + " repeats the key \"" + e.key() + "\"");
    }
}

// The detail for an id that failed validation: names the field, quotes the
// value, and says what an id looks like, so a log or a peer's error report
// says which field was wrong and why.
std::string
invalid_id_detail(const std::string& field, const std::string& value)
{
    return field + " \"" + value + "\" is not a valid component id "
           "(\"N_\" for a node, \"C_\" for a client, then 1-32 alphanumeric characters)";
}

// Render an untrusted value for an error detail.  The detail is logged and
// sent to the peer in error_v1, and the value (a msgId or an error payload's
// origin, say) is attacker-controlled and may hold CR/LF, other control bytes,
// ESC sequences, or arbitrary bytes.  sanitize_log_text() makes it printable
// ASCII, which stops the detail from forging or splitting a log line or
// driving a terminal, and cuts it at `max_show` bytes with "..." appended, so a
// huge value cannot inflate a log entry or an error frame.  The quoted value is
// for diagnosis only: the rest of the detail says what the field should have
// been.
std::string
render_untrusted(const std::string& value, std::size_t max_show = 80)
{
    return sanitize_log_text(value, max_show);
}

// The detail for a msgId that failed validation: the field, the value
// (rendered safely), its length, and the grammar, so a log or a peer's error
// report says which field was wrong and why.  The value may be longer than the
// limit or hold bytes that are not printable ASCII, which is exactly what the
// rendering and the length report exist for.
std::string
invalid_msg_id_detail(const std::string& value)
{
    return "msgId \"" + render_untrusted(value) + "\" (" + std::to_string(value.size())
           + " characters) is not a valid message id "
           "(1-" + std::to_string(kMsgIdMaxLength)
           + " printable ASCII characters other than '|')";
}

// The detail for a payload that carries a public key and its wire fingerprint
// side by side (a hello, a discovery entry, a callsign signing key) and failed
// validation: names the message type and the field at fault, and states the
// algorithm rule, so a log says both what was wrong and what the message must
// carry.
//
// The key and the fingerprint must agree, and the check is the receiver's, not
// the sender's: the PEM is loaded, the key's algorithm is tested, and the
// fingerprint is recomputed from the loaded key and compared with the value on
// the wire.  A key that cannot be loaded, a fingerprint that cannot be computed
// from it, and a mismatch are all refused -- a receiver that trusted the wire
// fingerprint alone would file a peer's key under a name the key does not have,
// and a peer that later presents the real key for that fingerprint would be
// rejected, or worse, a forged fingerprint would shadow a real key.
//
// P-384 is the only identity algorithm: node keys, client keys, and callsign
// keys are all P-384 SPKI PEMs.  RSA keys exist for LoTW certificates only
// and are never an identity key, so an RSA PEM here is as invalid as an empty
// one.  The check parses with the algorithm-agnostic loader the handshake uses
// and tests the parsed key's algorithm() against crypto::kIdentityAlgorithm,
// the shared value that says what may be an identity key, so validation cannot
// accept an algorithm that the signature check would later refuse (task 33).
// The loader throws std::invalid_argument for an algorithm it does not
// implement (including Ed25519) and std::runtime_error for a PEM libcrypto
// cannot parse at all; a well-formed PEM of another implemented algorithm
// (RSA) parses and is refused by the algorithm test instead.
//
// Returns an empty string when the pair is consistent.
std::string
invalid_public_key_fingerprint_detail(const char* msg_type,
                                      const char* key_field,
                                      const char* fingerprint_field,
                                      const std::string& pem,
                                      const std::string& fingerprint)
{
    const std::string field = std::string(msg_type) + ": " + key_field;
    if (pem.empty())
        return field + " is empty";
    const std::string rule = " (P-384 is the only identity algorithm; RSA is "
                             "for LoTW certificates only): ";
    std::unique_ptr<crypto::KeyPair> key;
    try {
        key = crypto::KeyPair::load_public_key_pem(pem);
    } catch (const std::exception& e) {
        return field + " is not a valid P-384 public key PEM" + rule + e.what();
    }
    if (key->algorithm() != crypto::kIdentityAlgorithm)
        return field + " is not a valid P-384 public key PEM" + rule
               + "the key is a " + key->algorithm() + " key";

    const std::string fp_field =
        std::string(msg_type) + ": " + fingerprint_field;
    if (fingerprint.empty())
        return fp_field + " is empty";
    std::string computed;
    try {
        computed = key->fingerprint_wire();
    } catch (const std::exception& e) {
        return fp_field + " cannot be computed from the " + key_field + ": "
               + e.what();
    }
    if (computed != fingerprint)
        return fp_field + " \"" + render_untrusted(fingerprint)
               + "\" does not match the " + key_field + " (its fingerprint is \""
               + render_untrusted(computed) + "\")";
    return "";
}

std::string
invalid_public_key_pair_detail(const char* msg_type,
                               const std::string& pem,
                               const std::string& fingerprint)
{
    return invalid_public_key_fingerprint_detail(
        msg_type, "publicKey", "publicKeyFingerprint", pem, fingerprint);
}

// The detail for a wire `publicKeyFingerprint` field that is not a usable key
// fingerprint: names the message type and field, and reports why the value
// cannot be one.  A fingerprint is the URL-safe base64 of a 32-byte SHA-256
// digest (KeyPair::fingerprint_wire()), the form the protocol's
// `publicKeyFingerprint` fields carry, so the check is the same parse a
// receiver performs when it resolves the fingerprint back to a key.  Empty is
// reported as empty; the parse itself only establishes the shape, not that a
// key with that fingerprint was ever published.
std::string
invalid_fingerprint_detail(const char* msg_type,
                           const char* field,
                           const std::string& fingerprint)
{
    const std::string label = std::string(msg_type) + ": " + field;
    if (fingerprint.empty())
        return label + " is empty";
    try {
        crypto::KeyPair::fingerprint_bytes_from_wire(fingerprint);
    } catch (const std::exception& e) {
        return label + " is not a valid key fingerprint: " + e.what();
    }
    return "";
}

// Reject every field not named in `allowed`.  The key query payloads are
// closed: an extra field has no meaning and must not be ignored, because a
// sender and receiver that disagree about the field set can act on different
// data.  Returns the rejection detail or "" when every field is allowed.
std::string
unknown_payload_field_detail(const char* msg_type,
                             const nlohmann::json& j,
                             std::initializer_list<const char*> allowed)
{
    for (auto it = j.begin(); it != j.end(); ++it) {
        bool known = false;
        for (const char* name : allowed) {
            if (it.key() == name) {
                known = true;
                break;
            }
        }
        if (!known) {
            return std::string(msg_type) + ": unknown field \""
                   + render_untrusted(it.key()) + "\"";
        }
    }
    return "";
}

// True for the three key types keyReq_v1/keyResp_v1 carry.
bool
is_key_type_token(const std::string& type)
{
    return type == "node" || type == "client" || type == "callsign";
}

// The three field checks the networkParams structure rule is built from.  Each
// returns an empty string when the field is fine, otherwise a detail that names
// `where` (the object's path) and the field, so a log or a peer's error report
// says which object and which field were wrong.
std::string
network_params_string_field(const nlohmann::json& obj,
                            const std::string& where,
                            const char* key)
{
    const auto it = obj.find(key);
    if (it == obj.end())
        return where + " is missing \"" + key + "\"";
    if (!it->is_string())
        return where + " \"" + key + "\" is not a string";
    if (it->get_ref<const std::string&>().empty())
        return where + " \"" + key + "\" is empty";
    return "";
}

std::string
network_params_int_field(const nlohmann::json& obj,
                         const std::string& where,
                         const char* key,
                         bool positive)
{
    const auto it = obj.find(key);
    if (it == obj.end())
        return where + " is missing \"" + key + "\"";
    if (!it->is_number_integer())
        return where + " \"" + key + "\" is not an integer";
    if (positive && it->get<int64_t>() <= 0)
        return where + " \"" + key + "\" must be positive";
    return "";
}

std::string
network_params_object_field(const nlohmann::json& obj,
                            const std::string& where,
                            const char* key)
{
    const auto it = obj.find(key);
    if (it == obj.end())
        return where + " is missing \"" + key + "\"";
    if (!it->is_object())
        return where + " \"" + key + "\" is not a JSON object";
    return "";
}

// Validate the structure of a nodeHello_v1 networkParams object, which
// protocol.md ("Node Hello") requires: a name and the bucket geometry
// (bucketSize_min, numBuckets), plus a hashProfiles array with at least one
// profile, each entry giving the years it covers (first_year, last_year), its
// algorithm, and that algorithm's "params" object.  The contents of "params"
// are particular to the algorithm and are not inspected here; the other fields
// are required and type-checked.  Fields beyond these are allowed and ignored.
//
// A hello that omits the object, or sends one that is missing or mistyping a
// required field, is not comparable to the local network at all, so it is a bad
// payload (ERR_PAYLOAD_INVALID) rather than an incompatibility.  A well-formed
// object whose values differ from the local network is the consumer's
// ERR_NETWORK_MISMATCH.  Keeping this rule in the payload validator means every
// consumer is protected and one end cannot accept what another refuses.
//
// Returns an empty string when the object is well formed, otherwise a detail
// naming the first problem found.
std::string
validate_network_params_detail(const nlohmann::json& np)
{
    const std::string field = "nodeHello_v1: networkParams";

    // from_json() leaves the member null when the field is absent or null, so a
    // null here covers both "absent" and "present but null".
    if (np.is_null())
        return field + " is missing";
    if (!np.is_object())
        return field + " is not a JSON object";
    if (np.empty())
        return field + " is empty";

    std::string err = network_params_string_field(np, field, "name");
    if (!err.empty())
        return err;
    err = network_params_int_field(np, field, "bucketSize_min", true);
    if (!err.empty())
        return err;
    err = network_params_int_field(np, field, "numBuckets", true);
    if (!err.empty())
        return err;

    const auto profiles = np.find("hashProfiles");
    if (profiles == np.end())
        return field + " is missing \"hashProfiles\"";
    if (!profiles->is_array())
        return field + " \"hashProfiles\" is not an array";

    // A network with no profiles cannot compute a match hash, so it cannot
    // participate: a node that advertises an empty set describes a network that
    // does not exist.  This is also the case the outgoing validator must refuse
    // (see validate_outgoing()), which is why a node whose configuration omits
    // the profiles is stopped rather than allowed to advertise them.
    if (profiles->empty())
        return field + " \"hashProfiles\" is empty";

    for (std::size_t i = 0; i < profiles->size(); ++i) {
        const nlohmann::json& profile = (*profiles)[i];
        const std::string where =
            field + " hashProfiles[" + std::to_string(i) + "]";
        if (!profile.is_object())
            return where + " is not a JSON object";
        err = network_params_int_field(profile, where, "first_year", false);
        if (!err.empty())
            return err;
        err = network_params_int_field(profile, where, "last_year", false);
        if (!err.empty())
            return err;
        err = network_params_string_field(profile, where, "algorithm");
        if (!err.empty())
            return err;
        err = network_params_object_field(profile, where, "params");
        if (!err.empty())
            return err;
    }
    return "";
}

} // namespace

// ---------------------------------------------------------------------------
// NodeHelloPayload
// ---------------------------------------------------------------------------

nlohmann::json
NodeHelloPayload::to_json() const
{
    nlohmann::json j;
    j["id"] = id;
    j["userAgent"] = userAgent;
    j["comment"] = comment;
    j["listeningOn"] = listeningOn;
    j["publicKey"] = publicKey;
    j["publicKeyFingerprint"] = publicKeyFingerprint;
    j["shardBitmask"] = shardBitmask;
    j["shardValue"] = shardValue;
    if (!networkParams.is_null())
        j["networkParams"] = networkParams;
    return j;
}

void
NodeHelloPayload::from_json(const nlohmann::json& j)
{
    try {
        id = j.at("id").get<std::string>();
        userAgent = j.at("userAgent").get<std::string>();
        comment = opt_string(j, "comment");
        listeningOn = j.at("listeningOn").get<std::vector<std::string>>();
        publicKey = j.at("publicKey").get<std::string>();
        publicKeyFingerprint = j.at("publicKeyFingerprint").get<std::string>();
        shardBitmask = opt_integer<uint16_t>(j,
                                             "shardBitmask",
                                             "nodeHello_v1 payload \"shardBitmask\"",
                                             0x0000);
        shardValue = opt_integer<uint16_t>(j,
                                           "shardValue",
                                           "nodeHello_v1 payload \"shardValue\"",
                                           0x0000);
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("nodeHello_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("nodeHello_v1 payload: ") + e.what());
    }
    const auto it = j.find("networkParams");
    if (it != j.end() && !it->is_null())
        networkParams = *it;
}

std::string
NodeHelloPayload::validate() const
{
    if (id.empty())
        return "nodeHello_v1: id is empty";
    // The shard pair's shape is a cheap integer check; reject an invalid pair
    // before the public-key parse below, which is the expensive step of this
    // validator.
    const std::string shard_error = check_shard_state("nodeHello_v1", shardBitmask, shardValue);
    if (!shard_error.empty())
        return shard_error;
    const std::string key_error =
        invalid_public_key_pair_detail("nodeHello_v1", publicKey, publicKeyFingerprint);
    if (!key_error.empty())
        return key_error;
    if (listeningOn.empty())
        return "nodeHello_v1: listeningOn is empty";
    // A node hello may only claim a node id: the id names the namespace whose
    // cache the peer will be filed in, so a client id here would file a node
    // under a client's name.
    if (!is_valid_node_id(id))
        return "nodeHello_v1: id \"" + id + "\" is not a valid node id "
               "(\"N_\" then 1-32 alphanumeric characters)";
    // networkParams is required, and its structure is checked here rather than
    // only in the consumers, so a caller that validates a hello and then reads
    // the object can rely on it being the object protocol.md defines.  A
    // missing or malformed object is a payload error; a well-formed object that
    // differs from the local network is the consumer's ERR_NETWORK_MISMATCH.
    const std::string params_error = validate_network_params_detail(networkParams);
    if (!params_error.empty())
        return params_error;
    return check_shard_state("nodeHello_v1", shardBitmask, shardValue);
}

// ---------------------------------------------------------------------------
// ClientHelloPayload
// ---------------------------------------------------------------------------

nlohmann::json
ClientHelloPayload::to_json() const
{
    nlohmann::json j;
    j["id"] = id;
    j["userAgent"] = userAgent;
    j["comment"] = comment;
    j["publicKey"] = publicKey;
    j["publicKeyFingerprint"] = publicKeyFingerprint;
    return j;
}

void
ClientHelloPayload::from_json(const nlohmann::json& j)
{
    try {
        id = j.at("id").get<std::string>();
        userAgent = j.at("userAgent").get<std::string>();
        comment = opt_string(j, "comment");
        publicKey = j.at("publicKey").get<std::string>();
        publicKeyFingerprint = j.at("publicKeyFingerprint").get<std::string>();
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("clientHello_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("clientHello_v1 payload: ") + e.what());
    }
}

std::string
ClientHelloPayload::validate() const
{
    if (id.empty())
        return "clientHello_v1: id is empty";
    const std::string key_error =
        invalid_public_key_pair_detail("clientHello_v1", publicKey, publicKeyFingerprint);
    if (!key_error.empty())
        return key_error;
    // A client hello may only claim a client id, for the same reason a node
    // hello may only claim a node id.
    if (!is_valid_client_id(id))
        return "clientHello_v1: id \"" + id + "\" is not a valid client id "
               "(\"C_\" then 1-32 alphanumeric characters)";
    return "";
}

// ---------------------------------------------------------------------------
// PingPayload / PongPayload
// ---------------------------------------------------------------------------

nlohmann::json
PingPayload::to_json() const
{
    nlohmann::json j;
    j["id"] = id;
    return j;
}

void
PingPayload::from_json(const nlohmann::json& j)
{
    try {
        // A ping id is unsigned: read it as one, so a negative or fractional
        // value is refused rather than wrapped into an id no pong can name.
        id = require_integer<uint64_t>(
            j, "id", "ping_v1 payload \"id\"", ERR_BAD_PAYLOAD_JSON);
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("ping_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("ping_v1 payload: ") + e.what());
    }
}

std::string
PingPayload::validate() const
{
    return "";
}

nlohmann::json
PongPayload::to_json() const
{
    nlohmann::json j;
    j["id"] = id;
    return j;
}

void
PongPayload::from_json(const nlohmann::json& j)
{
    try {
        // Unsigned and range-checked: see PingPayload::from_json().
        id = require_integer<uint64_t>(
            j, "id", "pong_v1 payload \"id\"", ERR_BAD_PAYLOAD_JSON);
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("pong_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("pong_v1 payload: ") + e.what());
    }
}

std::string
PongPayload::validate() const
{
    return "";
}

// ---------------------------------------------------------------------------
// ErrorPayload
// ---------------------------------------------------------------------------

nlohmann::json
ErrorPayload::to_json() const
{
    nlohmann::json j;
    j["origin"] = origin;
    if (!inResponseTo.empty())
        j["inResponseTo"] = inResponseTo;
    else
        j["inResponseTo"] = nlohmann::json(nullptr);
    j["errorNum"] = errorNum;
    j["errorMsg"] = errorMsg;
    return j;
}

void
ErrorPayload::from_json(const nlohmann::json& j)
{
    try {
        origin = j.at("origin").get<std::string>();
        inResponseTo = opt_string(j, "inResponseTo");
        errorNum = require_integer<int>(
            j, "errorNum", "error_v1 payload \"errorNum\"", ERR_BAD_PAYLOAD_JSON);
        errorMsg = j.at("errorMsg").get<std::string>();
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("error_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("error_v1 payload: ") + e.what());
    }
}

std::string
ErrorPayload::validate() const
{
    // origin is an id this payload carries on the wire, and it is written to
    // logs and acted on as a peer id, so it must be a valid component id, not
    // merely a non-empty string.
    if (origin.empty())
        return "error_v1: origin is empty";
    if (!is_valid_id(origin))
        return "error_v1: origin \"" + render_untrusted(origin) + "\" is not a valid component id";
    // inResponseTo may be absent (an error with no message to correlate, such
    // as a framing failure), but when present it must satisfy the msgId
    // grammar: it is attacker-supplied and is echoed into logs.
    if (!inResponseTo.empty() && !is_valid_msg_id(inResponseTo)) {
        return "error_v1: inResponseTo \"" + render_untrusted(inResponseTo)
               + "\" is not a valid message id";
    }
    if (errorMsg.empty())
        return "error_v1: errorMsg is empty";
    if (errorNum == 0)
        return "error_v1: errorNum must be non-zero";
    return "";
}

// ---------------------------------------------------------------------------
// GoodbyePayload
// ---------------------------------------------------------------------------

nlohmann::json
GoodbyePayload::to_json() const
{
    nlohmann::json j;
    j["origin"] = origin;
    if (!inResponseTo.empty())
        j["inResponseTo"] = inResponseTo;
    j["reason"] = reason;
    j["shouldReconnect"] = shouldReconnect;
    return j;
}

void
GoodbyePayload::from_json(const nlohmann::json& j)
{
    try {
        origin = j.at("origin").get<std::string>();
        inResponseTo = opt_string(j, "inResponseTo");
        reason = j.at("reason").get<std::string>();
        shouldReconnect = opt_bool(j, "shouldReconnect", true);
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("goodbye_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("goodbye_v1 payload: ") + e.what());
    }
}

std::string
GoodbyePayload::validate() const
{
    // As for error_v1: origin must be a valid component id, and
    // inResponseTo, when present, must satisfy the msgId grammar.
    if (origin.empty())
        return "goodbye_v1: origin is empty";
    if (!is_valid_id(origin))
        return "goodbye_v1: origin \"" + render_untrusted(origin) + "\" is not a valid component id";
    if (!inResponseTo.empty() && !is_valid_msg_id(inResponseTo)) {
        return "goodbye_v1: inResponseTo \"" + render_untrusted(inResponseTo)
               + "\" is not a valid message id";
    }
    return "";
}

// ---------------------------------------------------------------------------
// NodeDiscoveryReqPayload
// ---------------------------------------------------------------------------

nlohmann::json
NodeDiscoveryReqPayload::to_json() const
{
    nlohmann::json j;
    j["reqCount"] = reqCount;
    j["shardBitmask"] = shardBitmask;
    j["shardValue"] = shardValue;
    return j;
}

void
NodeDiscoveryReqPayload::from_json(const nlohmann::json& j)
{
    try {
        reqCount = opt_integer<int>(j, "reqCount", "nodeDiscoveryReq_v1 payload \"reqCount\"", 32);
        shardBitmask = opt_integer<uint16_t>(j,
                                             "shardBitmask",
                                             "nodeDiscoveryReq_v1 payload \"shardBitmask\"",
                                             0x0000);
        shardValue = opt_integer<uint16_t>(j,
                                           "shardValue",
                                           "nodeDiscoveryReq_v1 payload \"shardValue\"",
                                           0x0000);
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("nodeDiscoveryReq_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("nodeDiscoveryReq_v1 payload: ") + e.what());
    }
}

std::string
NodeDiscoveryReqPayload::validate() const
{
    if (reqCount < 1)
        return "nodeDiscoveryReq_v1: reqCount must be >= 1";
    if (reqCount > 256)
        return "nodeDiscoveryReq_v1: reqCount must be <= 256";
    return check_shard_state("nodeDiscoveryReq_v1", shardBitmask, shardValue);
}

// ---------------------------------------------------------------------------
// NodeInfo / NodeDiscoveryRespPayload
// ---------------------------------------------------------------------------

nlohmann::json
NodeInfo::to_json() const
{
    nlohmann::json j;
    j["listeningOn"] = listeningOn;
    if (!id.empty())
        j["id"] = id;
    if (!userAgent.empty())
        j["userAgent"] = userAgent;
    if (!comment.empty())
        j["comment"] = comment;
    if (!publicKey.empty())
        j["publicKey"] = publicKey;
    if (!publicKeyFingerprint.empty())
        j["publicKeyFingerprint"] = publicKeyFingerprint;
    j["shardBitmask"] = shardBitmask;
    j["shardValue"] = shardValue;
    return j;
}

NodeInfo
NodeInfo::from_json(const nlohmann::json& j)
{
    NodeInfo n;
    try {
        n.id = opt_string(j, "id");
        n.userAgent = opt_string(j, "userAgent");
        n.comment = opt_string(j, "comment");
        n.listeningOn = j.at("listeningOn").get<std::vector<std::string>>();
        n.publicKey = opt_string(j, "publicKey");
        n.publicKeyFingerprint = opt_string(j, "publicKeyFingerprint");
        n.shardBitmask = opt_integer<uint16_t>(j,
                                               "shardBitmask",
                                               "nodeDiscoveryResp_v1 node \"shardBitmask\"",
                                               0x0000);
        n.shardValue = opt_integer<uint16_t>(j,
                                             "shardValue",
                                             "nodeDiscoveryResp_v1 node \"shardValue\"",
                                             0x0000);
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("nodeDiscoveryResp_v1 node bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("nodeDiscoveryResp_v1 node: ") + e.what());
    }
    return n;
}

nlohmann::json
NodeDiscoveryRespPayload::to_json() const
{
    nlohmann::json j;
    nlohmann::json arr = nlohmann::json::array();
    for (const NodeInfo& n : nodes)
        arr.push_back(n.to_json());
    j["nodes"] = arr;
    return j;
}

void
NodeDiscoveryRespPayload::from_json(const nlohmann::json& j)
{
    try {
        const nlohmann::json& arr = j.at("nodes");
        if (!arr.is_array())
            throw ProtocolException(ERR_BAD_PAYLOAD_JSON, "nodeDiscoveryResp_v1 payload: \"nodes\" must be an array");
        nodes.clear();
        nodes.reserve(arr.size());
        for (const nlohmann::json& entry : arr)
            nodes.push_back(NodeInfo::from_json(entry));
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("nodeDiscoveryResp_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("nodeDiscoveryResp_v1 payload: ") + e.what());
    }
}

std::string
NodeDiscoveryRespPayload::validate() const
{
    // An empty list is a valid answer: a node with no peers to offer replies with an empty nodes array rather than
    // withholding the response the requester is waiting for (protocol.md "Node discovery response").
    for (const NodeInfo& n : nodes) {
        if (n.listeningOn.empty())
            return "nodeDiscoveryResp_v1: node has no listeningOn addresses";
        if (n.id.empty() && !n.publicKey.empty())
            return "nodeDiscoveryResp_v1: node has publicKey but no id";
        if (!n.id.empty() && n.publicKey.empty())
            return "nodeDiscoveryResp_v1: node has id but no publicKey";
        // The key and its fingerprint travel together: an entry that names a
        // key must name the fingerprint that key has, and one with no key must
        // not name a fingerprint at all.
        if (!n.publicKey.empty()) {
            const std::string pair_error = invalid_public_key_pair_detail(
                "nodeDiscoveryResp_v1", n.publicKey, n.publicKeyFingerprint);
            if (!pair_error.empty())
                return pair_error;
        } else if (!n.publicKeyFingerprint.empty()) {
            return "nodeDiscoveryResp_v1: node has publicKeyFingerprint but no publicKey";
        }
        // A discovery response advertises nodes, so an id it carries must be
        // a node id; a client id here would seed a peer cache with a client.
        if (!n.id.empty() && !is_valid_node_id(n.id))
            return "nodeDiscoveryResp_v1: node id \"" + n.id + "\" is not a valid node id "
                   "(\"N_\" then 1-32 alphanumeric characters)";
        const std::string shard_error =
            check_shard_state("nodeDiscoveryResp_v1", n.shardBitmask, n.shardValue);
        if (!shard_error.empty())
            return shard_error;
    }
    return "";
}

// ---------------------------------------------------------------------------
// SubscribeReqPayload / SubscribeRespPayload
// ---------------------------------------------------------------------------

nlohmann::json
SubscribeReqPayload::to_json() const
{
    nlohmann::json j;
    j["callsigns"] = callsigns;
    j["after"] = after;
    return j;
}

void
SubscribeReqPayload::from_json(const nlohmann::json& j)
{
    try {
        callsigns = opt_string_array(j, "callsigns");
        // after is a unix timestamp, so it is read at full width: through an
        // int it would silently narrow a value past 2038.
        after = opt_integer<int64_t>(j, "after", "subscribeReq_v1 payload \"after\"", 0);
    } catch (const ProtocolException&) {
        // Already a protocol error with the right code (ERR_BAD_FIELD, or
        // ERR_BAD_PAYLOAD_JSON from a field reader); rethrow it unchanged
        // rather than letting the std::invalid_argument base class below
        // rewrite its code.
        throw;
    } catch (const std::invalid_argument& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("subscribeReq_v1 payload: ") + e.what());
    }
}

std::string
SubscribeReqPayload::validate() const
{
    if (callsigns.empty())
        return "subscribeReq_v1: callsigns array is empty";
    const std::string patterns_error = validate_callsign_patterns(callsigns);
    if (!patterns_error.empty())
        return "subscribeReq_v1: " + patterns_error;
    if (after < 0)
        return "subscribeReq_v1: after must be non-negative (0 means no filter)";
    return "";
}

nlohmann::json
SubscribeRespPayload::to_json() const
{
    nlohmann::json j;
    j["callsigns"] = callsigns;
    return j;
}

void
SubscribeRespPayload::from_json(const nlohmann::json& j)
{
    try {
        callsigns = opt_string_array(j, "callsigns");
    } catch (const ProtocolException&) {
        // A field reader already reported the right protocol error; rethrow it,
        // rather than let the std::invalid_argument base class below rewrite
        // its code to ERR_BAD_PAYLOAD_JSON.
        throw;
    } catch (const std::invalid_argument& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("subscribeResp_v1 payload: ") + e.what());
    }
}

std::string
SubscribeRespPayload::validate() const
{
    if (callsigns.empty())
        return "subscribeResp_v1: callsigns array is empty";
    const std::string patterns_error = validate_callsign_patterns(callsigns);
    if (!patterns_error.empty())
        return "subscribeResp_v1: " + patterns_error;
    return "";
}

// ---------------------------------------------------------------------------
// CallsignSigningKeyPayload
// ---------------------------------------------------------------------------

nlohmann::json
CallsignSigningKeyPayload::to_json() const
{
    nlohmann::json j;
    j["publicKey"] = publicKey;
    j["publicKeyFingerprint"] = publicKeyFingerprint;
    return j;
}

void
CallsignSigningKeyPayload::from_json(const nlohmann::json& j)
{
    try {
        publicKey = j.at("publicKey").get<std::string>();
        publicKeyFingerprint = j.at("publicKeyFingerprint").get<std::string>();
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD,
                                std::string("callsignSigningKey_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON,
                                std::string("callsignSigningKey_v1 payload: ") + e.what());
    }
}

std::string
CallsignSigningKeyPayload::validate() const
{
    // The key and its fingerprint must agree, exactly as in a hello: the PEM is
    // loaded, and the fingerprint is recomputed from the loaded key and
    // compared with the value on the wire.
    return invalid_public_key_pair_detail("callsignSigningKey_v1", publicKey,
                                          publicKeyFingerprint);
}

CallsignSigningKeyPayload
CallsignSigningKeyPayload::from_keypair(const crypto::KeyPair& keypair)
{
    CallsignSigningKeyPayload payload;
    payload.publicKey = keypair.public_key_pem();
    payload.publicKeyFingerprint = keypair.fingerprint_wire();
    return payload;
}

// ---------------------------------------------------------------------------
// QsoSubmissionPayload
// ---------------------------------------------------------------------------


nlohmann::json
QsoSubmissionPayload::to_json() const
{
    nlohmann::json j;
    j["matchHash"] = matchHash;
    j["revision"] = revision;
    j["payload"] = payload;
    j["keypart"] = keypart;
    j["signature"] = signature;
    j["publicKeyFingerprint"] = publicKeyFingerprint;
    return j;
}

void
QsoSubmissionPayload::from_json(const nlohmann::json& j)
{
    try {
        matchHash = j.at("matchHash").get<std::string>();
        revision = opt_integer<int>(j, "revision", "qsoSubmission_v1 payload: \"revision\"", 0);
        payload = j.at("payload").get<std::string>();
        keypart = j.at("keypart").get<std::string>();
        signature = j.at("signature").get<std::string>();
        publicKeyFingerprint = j.at("publicKeyFingerprint").get<std::string>();
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("qsoSubmission_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("qsoSubmission_v1 payload: ") + e.what());
    }
}

std::string
QsoSubmissionPayload::validate() const
{
    // structure validation:
    if (matchHash.empty())
        return "qsoSubmission_v1: matchHash is empty";
    if (payload.empty())
        return "qsoSubmission_v1: payload is empty";
    if (keypart.empty())
        return "qsoSubmission_v1: keypart is empty";
    if (signature.empty())
        return "qsoSubmission_v1: signature is empty";
    if (publicKeyFingerprint.empty())
        return "qsoSubmission_v1: publicKeyFingerprint is empty";
    if (revision < 0 || revision > kMaxRevision) {
        return "qsoSubmission_v1: revision " + std::to_string(revision)
            + " is not a valid submission revision";
    }
    // This is only the field-presence and fingerprint-shape check the Message
    // layer applies to every frame.  The full DQ8 structural validation (hash,
    // keypart, ciphertext, signature and revision, plus the key lookup) is
    // validate_qso_submission_payload(), which the node and client call when
    // they handle a submission.
    return invalid_fingerprint_detail("qsoSubmission_v1", "publicKeyFingerprint", publicKeyFingerprint);
}

namespace
{

// Decode one base64 field of a qsoSubmission_v1 payload.  On failure `error`
// carries a rejection detail that names the field; on success `bytes` holds
// the decoded value.  Returns false only for invalid base64; the caller checks
// the decoded length.
bool
decode_submission_field(const char* field,
                        const std::string& value,
                        std::vector<uint8_t>& bytes,
                        std::string& error)
{
    try {
        bytes = Base64::decode(value);
    } catch (const std::exception& e) {
        error = std::string("qsoSubmission_v1: ") + field + " is not valid base64: " + e.what();
        return false;
    }
    return true;
}

} // namespace

std::string
validate_qso_submission_payload(const QsoSubmissionPayload& payload,
                                const std::function<bool(const std::string&)>& key_known)
{
    const std::string prefix = "qsoSubmission_v1: ";

    // matchHash: the URL-safe base64 of the 32-byte Argon2id match hash.
    if (payload.matchHash.empty())
        return prefix + "matchHash is empty";
    std::vector<uint8_t> bytes;
    std::string error;
    if (!decode_submission_field("matchHash", payload.matchHash, bytes, error))
        return error;
    if (bytes.size() != 32)
        return prefix + "matchHash must decode to 32 bytes, got " + std::to_string(bytes.size());

    // keypart: one 32-byte AES key fragment.
    if (payload.keypart.empty())
        return prefix + "keypart is empty";
    if (!decode_submission_field("keypart", payload.keypart, bytes, error))
        return error;
    if (bytes.size() != 32)
        return prefix + "keypart must decode to 32 bytes, got " + std::to_string(bytes.size());

    // payload: base64url(iv) ":" base64url(ciphertext) ":" base64url(tag),
    // with the 12-byte IV and 16-byte tag this scheme fixes.  The ciphertext
    // is the encrypted QSO JSON, so it is never empty.
    if (payload.payload.empty())
        return prefix + "payload is empty";
    const std::size_t first = payload.payload.find(':');
    const std::size_t second = (first == std::string::npos)
        ? std::string::npos
        : payload.payload.find(':', first + 1);
    if (first == std::string::npos || second == std::string::npos ||
        payload.payload.find(':', second + 1) != std::string::npos)
        return prefix + "payload is not \"iv:ciphertext:tag\"";

    if (!decode_submission_field("payload IV", payload.payload.substr(0, first), bytes, error))
        return error;
    if (bytes.size() != 12)
        return prefix + "payload IV must decode to 12 bytes, got " + std::to_string(bytes.size());

    const std::string ciphertext_b64 = payload.payload.substr(first + 1, second - first - 1);
    if (!decode_submission_field("payload ciphertext", ciphertext_b64, bytes, error))
        return error;
    if (bytes.empty())
        return prefix + "payload ciphertext is empty";

    if (!decode_submission_field("payload tag", payload.payload.substr(second + 1), bytes, error))
        return error;
    if (bytes.size() != 16)
        return prefix + "payload tag must decode to 16 bytes, got " + std::to_string(bytes.size());

    // publicKeyFingerprint: a 32-byte digest that must name a key the receiver
    // already holds.  The shape check comes first, so a malformed value is
    // reported as such rather than as an unknown key.  An empty lookup answers
    // "not known" rather than being skipped: the check is never optional.
    const std::string fingerprint_error =
        invalid_fingerprint_detail("qsoSubmission_v1", "publicKeyFingerprint",
                                   payload.publicKeyFingerprint);
    if (!fingerprint_error.empty())
        return fingerprint_error;
    if (!key_known || !key_known(payload.publicKeyFingerprint)) {
        return prefix + "publicKeyFingerprint \""
            + render_untrusted(payload.publicKeyFingerprint)
            + "\" names no callsign signing key known to this node";
    }

    // signature: a P-384 callsign signature (P1363 r || s), always 96 bytes.
    if (payload.signature.empty())
        return prefix + "signature is empty";
    if (!decode_submission_field("signature", payload.signature, bytes, error))
        return error;
    if (bytes.size() != 96)
        return prefix + "signature must decode to 96 bytes, got " + std::to_string(bytes.size());

    // revision: the QSO submission's version number.  It starts at 0 and is
    // incremented for a resubmission with different award data; it must stay
    // within [0, kMaxRevision] so the next revision (revision + 1, or a NACK's
    // highestRevision + 1) cannot overflow a signed int.
    if (payload.revision < 0 || payload.revision > kMaxRevision) {
        return prefix + "revision " + std::to_string(payload.revision)
            + " is not a valid submission revision";
    }

    return "";
}

// ---------------------------------------------------------------------------
// QsoSubmissionAckPayload
// ---------------------------------------------------------------------------

nlohmann::json
QsoSubmissionAckPayload::to_json() const
{
    nlohmann::json j;
    j["inResponseTo"] = inResponseTo;
    j["matchHash"] = matchHash;
    j["state"] = state;
    j["status"] = status;
    if (highestRevision)
        j["highestRevision"] = *highestRevision;
    j["storedAt"] = storedAt;
    return j;
}

void
QsoSubmissionAckPayload::from_json(const nlohmann::json& j)
{
    try {
        inResponseTo = j.at("inResponseTo").get<std::string>();
        matchHash = j.at("matchHash").get<std::string>();
        state = j.at("state").get<std::string>();
        status = j.at("status").get<std::string>();
        // Optional fields are reset first so a reused object does not carry a
        // value the new payload does not have.
        highestRevision.reset();
        const auto revision = j.find("highestRevision");
        if (revision != j.end() && !revision->is_null()) {
            highestRevision = require_integer<int>(
                j,
                "highestRevision",
                "qsoSubmissionAck_v1 payload \"highestRevision\"",
                ERR_BAD_FIELD);
        }
        storedAt = require_integer<int64_t>(
            j, "storedAt", "qsoSubmissionAck_v1 payload \"storedAt\"", ERR_BAD_PAYLOAD_JSON);
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("qsoSubmissionAck_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("qsoSubmissionAck_v1 payload: ") + e.what());
    }
}

std::string
QsoSubmissionAckPayload::validate() const
{
    const char* const type = "qsoSubmissionAck_v1";
    if (inResponseTo.empty())
        return std::string(type) + ": inResponseTo is empty";
    if (!is_valid_msg_id(inResponseTo)) {
        return std::string(type) + ": inResponseTo \"" + render_untrusted(inResponseTo)
               + "\" is not a valid message id";
    }
    const std::string match_hash_error =
        invalid_hash_value_detail(type, "matchHash", matchHash);
    if (!match_hash_error.empty())
        return match_hash_error;
    if (!is_ack_token(state)) {
        return std::string(type) + ": state \"" + render_untrusted(state)
               + "\" is not a token of 1-64 letters, digits, '_' or '-'";
    }
    if (!is_ack_token(status) && status != "Revision_needed") {
        return std::string(type) + ": status \"" + render_untrusted(status)
               + "\" is not a known status or a token of 1-64 letters, digits, '_' or '-'";
    }

    // M5 defines ACK/Success plus the NACK statuses Duplicate, Refreshed and
    // Revision_needed.  A NACK that reports Success, or an ACK that reports a
    // NACK status, cannot be classified, so it is refused.  A state or status
    // this release does not know is left to the receiver, which must not read
    // an unknown value as acceptance.
    if (state == "ACK" && is_nack_status(status))
        return std::string(type) + ": an ACK cannot carry status \"" + status + "\"";
    if (state == "NACK" && status == "Success")
        return std::string(type) + ": a NACK cannot carry status \"Success\"";
    if (is_nack_status(status)) {
        if (state != "NACK")
            return std::string(type) + ": status \"" + status + "\" requires state \"NACK\"";
        if (!highestRevision) {
            return std::string(type) + ": a NACK with status \"" + status
                + "\" must carry highestRevision so the client can resubmit";
        }
    }
    if (highestRevision && *highestRevision < 0) {
        return std::string(type) + ": highestRevision " + std::to_string(*highestRevision)
               + " is negative";
    }
    if (highestRevision && *highestRevision > kMaxRevision) {
        return std::string(type) + ": highestRevision " + std::to_string(*highestRevision)
               + " exceeds the maximum revision " + std::to_string(kMaxRevision);
    }
    if (storedAt <= 0)
        return std::string(type) + ": storedAt must be a positive unix time";
    return "";
}

// ---------------------------------------------------------------------------
// SubmissionsSyncReqPayload bodies
// ---------------------------------------------------------------------------

nlohmann::json
SyncCompareRequest::to_json() const
{
    nlohmann::json j;
    j["level"] = level;
    j["pos"] = pos;
    j["span"] = span;
    j["children"] = children;
    return j;
}

SyncCompareRequest
SyncCompareRequest::from_json(const nlohmann::json& j)
{
    SyncCompareRequest c;
    try {
        c.level = require_integer<uint16_t>(
            j,
            "level",
            "submissionsSyncReq_v1 compare \"level\"",
            ERR_BAD_PAYLOAD_JSON);
        c.pos = require_integer<uint32_t>(
            j,
            "pos",
            "submissionsSyncReq_v1 compare \"pos\"",
            ERR_BAD_PAYLOAD_JSON);
        c.span = require_integer<uint16_t>(
            j,
            "span",
            "submissionsSyncReq_v1 compare \"span\"",
            ERR_BAD_PAYLOAD_JSON);
        c.children = require_integer_array<uint16_t>(
            j, "children", "submissionsSyncReq_v1 compare \"children\"");
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("submissionsSyncReq_v1 compare bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("submissionsSyncReq_v1 compare: ") + e.what());
    }
    return c;
}

nlohmann::json
SyncFetchRequest::to_json() const
{
    nlohmann::json j;
    j["bucketStart"] = bucketStart;
    j["bucketEnd"] = bucketEnd;
    if (!cursor.empty())
        j["cursor"] = cursor;
    return j;
}

SyncFetchRequest
SyncFetchRequest::from_json(const nlohmann::json& j)
{
    SyncFetchRequest f;
    try {
        f.bucketStart = require_integer<uint16_t>(
            j,
            "bucketStart",
            "submissionsSyncReq_v1 fetch \"bucketStart\"",
            ERR_BAD_PAYLOAD_JSON);
        f.bucketEnd = require_integer<uint16_t>(
            j,
            "bucketEnd",
            "submissionsSyncReq_v1 fetch \"bucketEnd\"",
            ERR_BAD_PAYLOAD_JSON);
        f.cursor = opt_string(j, "cursor");
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("submissionsSyncReq_v1 fetch bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("submissionsSyncReq_v1 fetch: ") + e.what());
    }
    return f;
}

nlohmann::json
SyncSummaryRequest::to_json() const
{
    nlohmann::json j;
    j["bucketStart"] = bucketStart;
    j["bucketEnd"] = bucketEnd;
    return j;
}

SyncSummaryRequest
SyncSummaryRequest::from_json(const nlohmann::json& j)
{
    SyncSummaryRequest s;
    try {
        s.bucketStart = require_integer<uint16_t>(
            j,
            "bucketStart",
            "submissionsSyncReq_v1 summary \"bucketStart\"",
            ERR_BAD_PAYLOAD_JSON);
        s.bucketEnd = require_integer<uint16_t>(
            j,
            "bucketEnd",
            "submissionsSyncReq_v1 summary \"bucketEnd\"",
            ERR_BAD_PAYLOAD_JSON);
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("submissionsSyncReq_v1 summary bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("submissionsSyncReq_v1 summary: ") + e.what());
    }
    return s;
}

// ---------------------------------------------------------------------------
// SubmissionsSyncReqPayload
// ---------------------------------------------------------------------------

nlohmann::json
SubmissionsSyncReqPayload::to_json() const
{
    nlohmann::json j;
    j["shardBitmask"] = shardBitmask;
    j["shardValue"] = shardValue;
    j["syncType"] = syncType;
    j["rootEpoch"] = rootEpoch;
    if (!rootHash.empty())
        j["rootHash"] = rootHash;
    j["treeSizeRecords"] = treeSizeRecords;
    if (cutoff)
        j["cutoff"] = *cutoff;
    if (!policyDigest.empty())
        j["policyDigest"] = policyDigest;
    if (compare)
        j["compare"] = compare->to_json();
    if (fetch)
        j["fetch"] = fetch->to_json();
    if (summary)
        j["summary"] = summary->to_json();
    if (maxRecords)
        j["maxRecords"] = *maxRecords;
    if (maxBytes)
        j["maxBytes"] = *maxBytes;
    return j;
}

void
SubmissionsSyncReqPayload::from_json(const nlohmann::json& j)
{
    try {
        shardBitmask = require_integer<uint16_t>(
            j,
            "shardBitmask",
            "submissionsSyncReq_v1 payload \"shardBitmask\"",
            ERR_BAD_PAYLOAD_JSON);
        shardValue = require_integer<uint16_t>(
            j,
            "shardValue",
            "submissionsSyncReq_v1 payload \"shardValue\"",
            ERR_BAD_PAYLOAD_JSON);
        syncType = j.at("syncType").get<std::string>();
        rootEpoch = require_integer<uint64_t>(
            j, "rootEpoch", "submissionsSyncReq_v1 payload \"rootEpoch\"", ERR_BAD_PAYLOAD_JSON);
        rootHash = opt_string(j, "rootHash");
        treeSizeRecords = require_integer<uint64_t>(
            j,
            "treeSizeRecords",
            "submissionsSyncReq_v1 payload \"treeSizeRecords\"",
            ERR_BAD_PAYLOAD_JSON);
        // Optional fields are reset first so a reused object does not carry a
        // body or budget the new payload does not have.
        cutoff.reset();
        compare.reset();
        fetch.reset();
        summary.reset();
        maxRecords.reset();
        maxBytes.reset();
        if (j.contains("cutoff") && !j["cutoff"].is_null()) {
            cutoff = require_integer<int64_t>(
                j, "cutoff", "submissionsSyncReq_v1 payload \"cutoff\"", ERR_BAD_FIELD);
        }
        policyDigest = opt_string(j, "policyDigest");

        if (j.contains("compare") && !j["compare"].is_null()) {
            if (!j["compare"].is_object()) {
                throw ProtocolException(
                    ERR_BAD_FIELD, "submissionsSyncReq_v1 payload: \"compare\" must be an object");
            }
            compare = SyncCompareRequest::from_json(j["compare"]);
        }
        if (j.contains("fetch") && !j["fetch"].is_null()) {
            if (!j["fetch"].is_object()) {
                throw ProtocolException(
                    ERR_BAD_FIELD, "submissionsSyncReq_v1 payload: \"fetch\" must be an object");
            }
            fetch = SyncFetchRequest::from_json(j["fetch"]);
        }
        if (j.contains("summary") && !j["summary"].is_null()) {
            if (!j["summary"].is_object()) {
                throw ProtocolException(
                    ERR_BAD_FIELD, "submissionsSyncReq_v1 payload: \"summary\" must be an object");
            }
            summary = SyncSummaryRequest::from_json(j["summary"]);
        }

        if (j.contains("maxRecords") && !j["maxRecords"].is_null()) {
            maxRecords = require_integer<uint32_t>(
                j, "maxRecords", "submissionsSyncReq_v1 payload \"maxRecords\"", ERR_BAD_FIELD);
        }
        if (j.contains("maxBytes") && !j["maxBytes"].is_null()) {
            maxBytes = require_integer<uint32_t>(
                j, "maxBytes", "submissionsSyncReq_v1 payload \"maxBytes\"", ERR_BAD_FIELD);
        }
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("submissionsSyncReq_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("submissionsSyncReq_v1 payload: ") + e.what());
    }
}

std::string
SubmissionsSyncReqPayload::validate() const
{
    const char* const type = "submissionsSyncReq_v1";
    if (!is_sync_type(syncType)) {
        return std::string(type) + ": syncType \"" + render_untrusted(syncType)
               + "\" is not one of probe, compare, fetch, summary";
    }
    const std::string shard_error = check_shard_state(type, shardBitmask, shardValue);
    if (!shard_error.empty())
        return shard_error;
    // The depth of the requester's shard root is popcount(shardBitmask), which
    // check_shard_state has just established is one of the tree's shards.
    const unsigned depth = popcount16(shardBitmask);

    const bool root_required = syncType == "probe" || syncType == "compare";
    if (root_required) {
        const std::string root_error = invalid_hash_value_detail(type, "rootHash", rootHash);
        if (!root_error.empty())
            return root_error;
    } else if (!rootHash.empty()) {
        return std::string(type) + ": rootHash must be absent for syncType \"" + syncType + "\"";
    }

    if (syncType == "compare") {
        if (!compare)
            return std::string(type) + ": a compare request requires a \"compare\" body";
        if (compare->level < depth || compare->level > 16) {
            return std::string(type) + ": compare level " + std::to_string(compare->level)
                   + " must be in " + std::to_string(depth) + "..16, the levels at and below "
                   + "the requester's shard root";
        }
        const uint32_t level_width = uint32_t(1) << compare->level;
        if (compare->pos >= level_width) {
            return std::string(type) + ": compare pos " + std::to_string(compare->pos)
                   + " is outside 0.." + std::to_string(level_width - 1)
                   + " at level " + std::to_string(compare->level);
        }
        const uint32_t shard_first =
            static_cast<uint32_t>(shardValue) >> (16u - compare->level);
        const uint32_t shard_width = uint32_t(1) << (compare->level - depth);
        if (compare->pos < shard_first || compare->pos - shard_first >= shard_width) {
            return std::string(type) + ": compare pos " + std::to_string(compare->pos)
                   + " at level " + std::to_string(compare->level)
                   + " is outside the requester's shard";
        }
        const unsigned max_span = std::min<unsigned>(6, 16u - compare->level);
        if (compare->span > max_span) {
            return std::string(type) + ": compare span " + std::to_string(compare->span)
                   + " must be at most " + std::to_string(max_span) + " at level "
                   + std::to_string(compare->level);
        }
        const unsigned child_limit = 1u << compare->span;
        unsigned previous = 0;
        for (std::size_t i = 0; i < compare->children.size(); ++i) {
            const unsigned child = compare->children[i];
            if (child >= child_limit) {
                return std::string(type) + ": compare child " + std::to_string(child)
                       + " is outside 0.." + std::to_string(child_limit - 1)
                       + " for span " + std::to_string(compare->span);
            }
            if (i != 0 && child <= previous) {
                return std::string(type) + ": compare children must be strictly ascending, but "
                       + std::to_string(previous) + " is followed by " + std::to_string(child);
            }
            previous = child;
        }
    } else if (compare) {
        return std::string(type) + ": a \"compare\" body is only valid for syncType \"compare\"";
    }

    if (syncType == "fetch") {
        if (!fetch)
            return std::string(type) + ": a fetch request requires a \"fetch\" body";
        if (fetch->bucketStart > fetch->bucketEnd) {
            return std::string(type) + ": fetch bucketStart " + std::to_string(fetch->bucketStart)
                   + " is after bucketEnd " + std::to_string(fetch->bucketEnd);
        }
    } else if (fetch) {
        return std::string(type) + ": a \"fetch\" body is only valid for syncType \"fetch\"";
    }

    if (syncType == "summary") {
        if (!summary)
            return std::string(type) + ": a summary request requires a \"summary\" body";
        if (summary->bucketStart > summary->bucketEnd) {
            return std::string(type) + ": summary bucketStart "
                   + std::to_string(summary->bucketStart) + " is after bucketEnd "
                   + std::to_string(summary->bucketEnd);
        }
    } else if (summary) {
        return std::string(type) + ": a \"summary\" body is only valid for syncType \"summary\"";
    }

    if (cutoff && *cutoff < 0)
        return std::string(type) + ": cutoff " + std::to_string(*cutoff) + " is negative";
    if (!policyDigest.empty()) {
        const std::string digest_error =
            invalid_hash_value_detail(type, "policyDigest", policyDigest);
        if (!digest_error.empty())
            return digest_error;
    }
    if (maxRecords && *maxRecords == 0)
        return std::string(type) + ": maxRecords must be at least 1";
    if (maxBytes && *maxBytes == 0)
        return std::string(type) + ": maxBytes must be at least 1";
    return "";
}

// ---------------------------------------------------------------------------
// SubmissionsSyncRespPayload bodies
// ---------------------------------------------------------------------------

nlohmann::json
SyncRecord::to_json() const
{
    nlohmann::json j;
    j["hash"] = hash;
    j["submitted"] = submitted;
    j["msg"] = msg;
    return j;
}

SyncRecord
SyncRecord::from_json(const nlohmann::json& j)
{
    SyncRecord r;
    try {
        r.hash = j.at("hash").get<std::string>();
        r.submitted = require_integer<uint64_t>(
            j, "submitted", "submissionsSyncResp_v1 record \"submitted\"", ERR_BAD_PAYLOAD_JSON);
        r.msg = j.at("msg");
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("submissionsSyncResp_v1 record bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("submissionsSyncResp_v1 record: ") + e.what());
    }
    return r;
}

nlohmann::json
SyncChildHash::to_json() const
{
    nlohmann::json j;
    j["index"] = index;
    j["hash"] = hash;
    return j;
}

SyncChildHash
SyncChildHash::from_json(const nlohmann::json& j)
{
    SyncChildHash c;
    try {
        c.index = require_integer<uint16_t>(
            j, "index", "submissionsSyncResp_v1 childHashes \"index\"", ERR_BAD_PAYLOAD_JSON);
        c.hash = j.at("hash").get<std::string>();
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("submissionsSyncResp_v1 childHashes bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("submissionsSyncResp_v1 childHashes: ") + e.what());
    }
    return c;
}

nlohmann::json
SyncBucketSummary::to_json() const
{
    nlohmann::json j;
    j["bucket"] = bucket;
    j["count"] = count;
    j["leafDigest"] = leafDigest;
    return j;
}

SyncBucketSummary
SyncBucketSummary::from_json(const nlohmann::json& j)
{
    SyncBucketSummary s;
    try {
        s.bucket = require_integer<uint16_t>(
            j, "bucket", "submissionsSyncResp_v1 summaries \"bucket\"", ERR_BAD_PAYLOAD_JSON);
        s.count = require_integer<uint64_t>(
            j, "count", "submissionsSyncResp_v1 summaries \"count\"", ERR_BAD_PAYLOAD_JSON);
        s.leafDigest = j.at("leafDigest").get<std::string>();
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("submissionsSyncResp_v1 summaries bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("submissionsSyncResp_v1 summaries: ") + e.what());
    }
    return s;
}

// ---------------------------------------------------------------------------
// SubmissionsSyncRespPayload
// ---------------------------------------------------------------------------

nlohmann::json
SubmissionsSyncRespPayload::to_json() const
{
    nlohmann::json j;
    j["syncType"] = syncType;
    if (inSync)
        j["inSync"] = *inSync;
    j["shardBitmask"] = shardBitmask;
    j["shardValue"] = shardValue;
    j["rootHash"] = rootHash;
    j["rootEpoch"] = rootEpoch;
    if (cutoff)
        j["cutoff"] = *cutoff;
    if (!policyDigest.empty())
        j["policyDigest"] = policyDigest;
    if (records) {
        nlohmann::json arr = nlohmann::json::array();
        for (const SyncRecord& r : *records)
            arr.push_back(r.to_json());
        j["records"] = arr;
    }
    if (childHashes) {
        nlohmann::json arr = nlohmann::json::array();
        for (const SyncChildHash& c : *childHashes)
            arr.push_back(c.to_json());
        j["childHashes"] = arr;
    }
    if (summaries) {
        nlohmann::json arr = nlohmann::json::array();
        for (const SyncBucketSummary& s : *summaries)
            arr.push_back(s.to_json());
        j["summaries"] = arr;
    }
    if (!nextCursor.empty())
        j["nextCursor"] = nextCursor;
    if (maxRecords)
        j["maxRecords"] = *maxRecords;
    if (maxBytes)
        j["maxBytes"] = *maxBytes;
    return j;
}

void
SubmissionsSyncRespPayload::from_json(const nlohmann::json& j)
{
    try {
        syncType = j.at("syncType").get<std::string>();
        // Optional fields are reset first so a reused object does not carry a
        // body, budget or probe answer the new payload does not have.
        inSync.reset();
        cutoff.reset();
        records.reset();
        childHashes.reset();
        summaries.reset();
        maxRecords.reset();
        maxBytes.reset();
        if (j.contains("inSync") && !j["inSync"].is_null()) {
            if (!j["inSync"].is_boolean())
                throw ProtocolException(
                    ERR_BAD_FIELD, "submissionsSyncResp_v1 payload: \"inSync\" must be a boolean");
            inSync = j["inSync"].get<bool>();
        }
        shardBitmask = require_integer<uint16_t>(
            j,
            "shardBitmask",
            "submissionsSyncResp_v1 payload \"shardBitmask\"",
            ERR_BAD_PAYLOAD_JSON);
        shardValue = require_integer<uint16_t>(
            j,
            "shardValue",
            "submissionsSyncResp_v1 payload \"shardValue\"",
            ERR_BAD_PAYLOAD_JSON);
        rootHash = j.at("rootHash").get<std::string>();
        rootEpoch = require_integer<uint64_t>(
            j, "rootEpoch", "submissionsSyncResp_v1 payload \"rootEpoch\"", ERR_BAD_PAYLOAD_JSON);
        if (j.contains("cutoff") && !j["cutoff"].is_null()) {
            cutoff = require_integer<int64_t>(
                j, "cutoff", "submissionsSyncResp_v1 payload \"cutoff\"", ERR_BAD_FIELD);
        }
        policyDigest = opt_string(j, "policyDigest");

        if (j.contains("records") && !j["records"].is_null()) {
            const nlohmann::json& arr = j["records"];
            if (!arr.is_array())
                throw ProtocolException(
                    ERR_BAD_FIELD, "submissionsSyncResp_v1 payload: \"records\" must be an array");
            std::vector<SyncRecord> values;
            values.reserve(arr.size());
            for (const nlohmann::json& entry : arr) {
                if (!entry.is_object()) {
                    throw ProtocolException(
                        ERR_BAD_FIELD,
                        "submissionsSyncResp_v1 payload: \"records\" entries must be objects");
                }
                values.push_back(SyncRecord::from_json(entry));
            }
            records = std::move(values);
        }
        if (j.contains("childHashes") && !j["childHashes"].is_null()) {
            const nlohmann::json& arr = j["childHashes"];
            if (!arr.is_array()) {
                throw ProtocolException(
                    ERR_BAD_FIELD,
                    "submissionsSyncResp_v1 payload: \"childHashes\" must be an array");
            }
            std::vector<SyncChildHash> values;
            values.reserve(arr.size());
            for (const nlohmann::json& entry : arr) {
                if (!entry.is_object()) {
                    throw ProtocolException(
                        ERR_BAD_FIELD,
                        "submissionsSyncResp_v1 payload: \"childHashes\" entries must be objects");
                }
                values.push_back(SyncChildHash::from_json(entry));
            }
            childHashes = std::move(values);
        }
        if (j.contains("summaries") && !j["summaries"].is_null()) {
            const nlohmann::json& arr = j["summaries"];
            if (!arr.is_array()) {
                throw ProtocolException(
                    ERR_BAD_FIELD,
                    "submissionsSyncResp_v1 payload: \"summaries\" must be an array");
            }
            std::vector<SyncBucketSummary> values;
            values.reserve(arr.size());
            for (const nlohmann::json& entry : arr) {
                if (!entry.is_object()) {
                    throw ProtocolException(
                        ERR_BAD_FIELD,
                        "submissionsSyncResp_v1 payload: \"summaries\" entries must be objects");
                }
                values.push_back(SyncBucketSummary::from_json(entry));
            }
            summaries = std::move(values);
        }
        nextCursor = opt_string(j, "nextCursor");
        if (j.contains("maxRecords") && !j["maxRecords"].is_null()) {
            maxRecords = require_integer<uint32_t>(
                j, "maxRecords", "submissionsSyncResp_v1 payload \"maxRecords\"", ERR_BAD_FIELD);
        }
        if (j.contains("maxBytes") && !j["maxBytes"].is_null()) {
            maxBytes = require_integer<uint32_t>(
                j, "maxBytes", "submissionsSyncResp_v1 payload \"maxBytes\"", ERR_BAD_FIELD);
        }
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("submissionsSyncResp_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("submissionsSyncResp_v1 payload: ") + e.what());
    }
}

std::string
SubmissionsSyncRespPayload::validate() const
{
    const char* const type = "submissionsSyncResp_v1";
    if (!is_sync_type(syncType)) {
        return std::string(type) + ": syncType \"" + render_untrusted(syncType)
               + "\" is not one of probe, compare, fetch, summary";
    }
    const std::string shard_error = check_shard_state(type, shardBitmask, shardValue);
    if (!shard_error.empty())
        return shard_error;
    const std::string root_error = invalid_hash_value_detail(type, "rootHash", rootHash);
    if (!root_error.empty())
        return root_error;

    const bool is_probe = syncType == "probe";
    if (is_probe && !inSync)
        return std::string(type) + ": a probe response requires \"inSync\"";
    if (!is_probe && inSync)
        return std::string(type) + ": \"inSync\" is only valid in a probe response";

    if (syncType == "fetch") {
        if (!records)
            return std::string(type) + ": a fetch response requires a \"records\" array";
        for (std::size_t i = 0; i < records->size(); ++i) {
            const std::string record_error =
                invalid_sync_record_detail(type, i, (*records)[i]);
            if (!record_error.empty())
                return record_error;
        }
    } else if (records) {
        return std::string(type) + ": a \"records\" array is only valid for syncType \"fetch\"";
    }

    if (syncType == "compare") {
        if (!childHashes)
            return std::string(type) + ": a compare response requires a \"childHashes\" array";
        for (std::size_t i = 0; i < childHashes->size(); ++i) {
            const SyncChildHash& child = (*childHashes)[i];
            if (i != 0 && child.index <= (*childHashes)[i - 1].index) {
                return std::string(type) + ": childHashes must be in strictly ascending index "
                       "order, but " + std::to_string((*childHashes)[i - 1].index)
                       + " is followed by " + std::to_string(child.index);
            }
            const std::string hash_error =
                invalid_hash_value_detail(type, "childHashes hash", child.hash);
            if (!hash_error.empty())
                return hash_error;
        }
    } else if (childHashes) {
        return std::string(type)
               + ": a \"childHashes\" array is only valid for syncType \"compare\"";
    }

    if (syncType == "summary") {
        if (!summaries)
            return std::string(type) + ": a summary response requires a \"summaries\" array";
        for (std::size_t i = 0; i < summaries->size(); ++i) {
            const SyncBucketSummary& s = (*summaries)[i];
            if (i != 0 && s.bucket <= (*summaries)[i - 1].bucket) {
                return std::string(type) + ": summaries must be in strictly ascending bucket "
                       "order, but " + std::to_string((*summaries)[i - 1].bucket)
                       + " is followed by " + std::to_string(s.bucket);
            }
            const std::string digest_error =
                invalid_hash_value_detail(type, "summaries leafDigest", s.leafDigest);
            if (!digest_error.empty())
                return digest_error;
        }
    } else if (summaries) {
        return std::string(type) + ": a \"summaries\" array is only valid for syncType \"summary\"";
    }

    if (syncType != "fetch" && !nextCursor.empty()) {
        return std::string(type) + ": nextCursor is only valid in a fetch response";
    }
    if (cutoff && *cutoff < 0)
        return std::string(type) + ": cutoff " + std::to_string(*cutoff) + " is negative";
    if (!policyDigest.empty()) {
        const std::string digest_error =
            invalid_hash_value_detail(type, "policyDigest", policyDigest);
        if (!digest_error.empty())
            return digest_error;
    }
    if (maxRecords && *maxRecords == 0)
        return std::string(type) + ": maxRecords must be at least 1";
    if (maxBytes && *maxBytes == 0)
        return std::string(type) + ": maxBytes must be at least 1";
    return "";
}

// ---------------------------------------------------------------------------
// QslPayload
// ---------------------------------------------------------------------------

namespace
{

int64_t
qsl_json_revision(const nlohmann::json& j)
{
    if (j.is_number_unsigned()) {
        const uint64_t v = j.get<uint64_t>();
        if (v > static_cast<uint64_t>(kMaxRevision)) {
            throw ProtocolException(
                ERR_BAD_PAYLOAD_JSON,
                "qsl_v1 payload: revision " + std::to_string(v)
                    + " exceeds the maximum revision " + std::to_string(kMaxRevision));
        }
        return static_cast<int64_t>(v);
    }
    const int64_t v = j.get<int64_t>();
    if (v < 0 || v > kMaxRevision) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON,
            "qsl_v1 payload: revision " + std::to_string(v)
                + " is outside the valid revision range");
    }
    return v;
}

QslCall
qsl_call_from_json(const nlohmann::json& j)
{
    QslCall call;
    call.callsign = j.at("callsign").get<std::string>();
    call.band = j.at("band").get<std::string>();
    call.mode = j.at("mode").get<std::string>();
    call.revision = qsl_json_revision(j.at("revision"));
    call.awards = j.at("awards");
    return call;
}

} // namespace

nlohmann::json
QslPayload::to_json() const
{
    nlohmann::json j;
    j["id"] = id;
    j["qsl"] = qsl.to_json();
    if (!advisories.empty()) {
        nlohmann::json adv = nlohmann::json::array();
        for (const QslAdvisoryEntry& entry : advisories)
            adv.push_back(entry.to_json());
        j["advisories"] = adv;
    }
    nlohmann::json arr = nlohmann::json::array();
    for (const SignedByEntry& e : signedBy)
        arr.push_back(e.to_json());
    j["signedBy"] = arr;
    if (updatedAt.has_value())
        j["updatedAt"] = *updatedAt;
    return j;
}

std::string
QslPayload::serialize_payload() const
{
    if (raw_qsl_json.empty())
        return to_json().dump();

    // Preserve the exact qsl sub-object bytes the node signatures cover while
    // emitting the rest of the payload compactly.  Field order matches
    // nlohmann's alphabetical object order.
    std::string out = "{";
    if (!advisories.empty()) {
        nlohmann::json adv = nlohmann::json::array();
        for (const QslAdvisoryEntry& entry : advisories)
            adv.push_back(entry.to_json());
        out += "\"advisories\":" + adv.dump() + ",";
    }
    out += "\"id\":" + nlohmann::json(id).dump() + ",";
    out += "\"qsl\":" + raw_qsl_json + ",";
    nlohmann::json arr = nlohmann::json::array();
    for (const SignedByEntry& e : signedBy)
        arr.push_back(e.to_json());
    out += "\"signedBy\":" + arr.dump();
    if (updatedAt.has_value())
        out += ",\"updatedAt\":" + nlohmann::json(*updatedAt).dump();
    out += "}";
    return out;
}

void
QslPayload::retain_raw_payload(const std::string& payload_json)
{
    try {
        raw_qsl_json = extract_qsl_raw_json(payload_json);
    } catch (const std::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON,
                                std::string("qsl_v1 payload: ") + e.what());
    }
}

void
QslPayload::from_json(const nlohmann::json& j)
{
    const QslValidationResult result = validate_qsl_payload_json(j);
    if (!result.ok()) {
        if (result.reason == QslValidationReason::wrong_type)
            throw ProtocolException(ERR_BAD_FIELD, result.message());
        if (result.reason == QslValidationReason::invalid_updated_at)
            throw ProtocolException(ERR_PAYLOAD_INVALID, result.message());
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, result.message());
    }
    try {
        id = j.at("id").get<std::string>();
        const nlohmann::json& qsl_json = j.at("qsl");
        qsl = QslBody();
        qsl.qsoDateUtc = qsl_json.at("qsoDateUtc").get<std::string>();
        const auto sat_it = qsl_json.find("sat");
        if (sat_it != qsl_json.end() && sat_it->is_string()) {
            const std::string sat = sat_it->get<std::string>();
            if (!sat.empty())
                qsl.sat = sat;
        }
        qsl.crossBand = qsl_json.contains("crossBand") && qsl_json.at("crossBand").get<bool>();
        qsl.crossMode = qsl_json.contains("crossMode") && qsl_json.at("crossMode").get<bool>();
        qsl.call1 = qsl_call_from_json(qsl_json.at("call1"));
        qsl.call2 = qsl_call_from_json(qsl_json.at("call2"));

        advisories.clear();
        const auto advisories_it = j.find("advisories");
        if (advisories_it != j.end()) {
            advisories.reserve(advisories_it->size());
            for (const nlohmann::json& entry_json : *advisories_it) {
                QslAdvisoryEntry entry;
                const nlohmann::json& adv_json = entry_json.at("advisory");
                entry.advisory.reason = adv_json.at("reason").get<std::string>();
                entry.advisory.resubmit = adv_json.at("resubmit").get<std::vector<std::string>>();
                for (const nlohmann::json& rev : adv_json.at("revision"))
                    entry.advisory.revision.push_back(qsl_json_revision(rev));
                for (const nlohmann::json& signer : entry_json.at("signedBy"))
                    entry.signedBy.push_back(SignedByEntry::from_json(signer));
                advisories.push_back(entry);
            }
        }

        signedBy.clear();
        const nlohmann::json& arr = j.at("signedBy");
        signedBy.reserve(arr.size());
        for (const nlohmann::json& entry : arr)
            signedBy.push_back(SignedByEntry::from_json(entry));

        updatedAt.reset();
        const auto updated_it = j.find("updatedAt");
        if (updated_it != j.end()) {
            if (updated_it->is_number_unsigned())
                updatedAt = static_cast<int64_t>(updated_it->get<uint64_t>());
            else
                updatedAt = updated_it->get<int64_t>();
        }
        raw_qsl_json.clear();
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(ERR_BAD_FIELD, std::string("qsl_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("qsl_v1 payload: ") + e.what());
    }
}

std::string
QslPayload::validate() const
{
    const QslValidationResult result = validate_qsl_payload_json(to_json());
    if (result.ok())
        return "";
    return "qsl_v1: " + result.message();
}

std::string
QslPayload::validate_for_client_delivery() const
{
    const QslValidationResult result = validate_qsl_payload_json(to_json(), true);
    if (result.ok())
        return "";
    return "qsl_v1: " + result.message();
}

// ---------------------------------------------------------------------------
// KeyReqPayload
// ---------------------------------------------------------------------------

nlohmann::json
KeyReqPayload::to_json() const
{
    nlohmann::json j;
    j["type"] = type;
    if (!reqFingerprint.empty())
        j["reqFingerprint"] = reqFingerprint;
    if (!reqId.empty())
        j["reqId"] = reqId;
    return j;
}

void
KeyReqPayload::from_json(const nlohmann::json& j)
{
    const std::string unknown = unknown_payload_field_detail(
        "keyReq_v1", j, {"type", "reqFingerprint", "reqId"});
    if (!unknown.empty())
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, unknown);
    try {
        type = j.at("type").get<std::string>();
        reqFingerprint = opt_string(j, "reqFingerprint");
        reqId = opt_string(j, "reqId");
    } catch (const ProtocolException&) {
        throw;
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("keyReq_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("keyReq_v1 payload: ") + e.what());
    }
}

std::string
KeyReqPayload::validate() const
{
    const char* const msg_type = "keyReq_v1";
    if (!is_key_type_token(type)) {
        return std::string(msg_type) + ": type \"" + render_untrusted(type)
               + "\" is not node, client or callsign";
    }
    if (reqFingerprint.empty() == reqId.empty()) {
        return std::string(msg_type)
               + ": exactly one of reqFingerprint or reqId must be present and non-empty";
    }
    if (type == "callsign") {
        if (!reqId.empty()) {
            return std::string(msg_type)
                   + ": a callsign key must be requested by reqFingerprint, not reqId";
        }
        return invalid_fingerprint_detail(msg_type, "reqFingerprint", reqFingerprint);
    }
    if (!reqId.empty()) {
        if (type == "node" && !is_valid_node_id(reqId)) {
            return std::string(msg_type) + ": reqId \"" + render_untrusted(reqId)
                   + "\" is not a valid node id (\"N_\" then 1-32 alphanumeric characters)";
        }
        if (type == "client" && !is_valid_client_id(reqId)) {
            return std::string(msg_type) + ": reqId \"" + render_untrusted(reqId)
                   + "\" is not a valid client id (\"C_\" then 1-32 alphanumeric characters)";
        }
        return "";
    }
    return invalid_fingerprint_detail(msg_type, "reqFingerprint", reqFingerprint);
}

// ---------------------------------------------------------------------------
// KeyRespPayload
// ---------------------------------------------------------------------------

nlohmann::json
KeyRespPayload::to_json() const
{
    nlohmann::json j;
    j["inResponseTo"] = inResponseTo;
    j["type"] = type;
    if (!fingerprint.empty())
        j["fingerprint"] = fingerprint;
    if (!id.empty())
        j["id"] = id;
    j["publicKey"] = publicKey;
    return j;
}

void
KeyRespPayload::from_json(const nlohmann::json& j)
{
    const std::string unknown = unknown_payload_field_detail(
        "keyResp_v1",
        j,
        {"inResponseTo", "type", "fingerprint", "id", "publicKey"});
    if (!unknown.empty())
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, unknown);
    try {
        inResponseTo = j.at("inResponseTo").get<std::string>();
        type = j.at("type").get<std::string>();
        fingerprint = opt_string(j, "fingerprint");
        id = opt_string(j, "id");
        publicKey = j.at("publicKey").get<std::string>();
    } catch (const ProtocolException&) {
        throw;
    } catch (const nlohmann::json::type_error& e) {
        throw ProtocolException(
            ERR_BAD_FIELD, std::string("keyResp_v1 payload bad field: ") + e.what());
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(
            ERR_BAD_PAYLOAD_JSON, std::string("keyResp_v1 payload: ") + e.what());
    }
}

std::string
KeyRespPayload::validate() const
{
    const char* const msg_type = "keyResp_v1";
    if (inResponseTo.empty())
        return std::string(msg_type) + ": inResponseTo is empty";
    if (!is_valid_msg_id(inResponseTo)) {
        return std::string(msg_type) + ": inResponseTo \""
               + render_untrusted(inResponseTo) + "\" is not a valid message id";
    }
    if (!is_key_type_token(type)) {
        return std::string(msg_type) + ": type \"" + render_untrusted(type)
               + "\" is not node, client or callsign";
    }
    if (type == "callsign" && !id.empty()) {
        return std::string(msg_type)
               + ": a callsign key response must not carry id";
    }
    if (type == "node" && !id.empty() && !is_valid_node_id(id)) {
        return std::string(msg_type) + ": id \"" + render_untrusted(id)
               + "\" is not a valid node id (\"N_\" then 1-32 alphanumeric characters)";
    }
    if (type == "client" && !id.empty() && !is_valid_client_id(id)) {
        return std::string(msg_type) + ": id \"" + render_untrusted(id)
               + "\" is not a valid client id (\"C_\" then 1-32 alphanumeric characters)";
    }
    return invalid_public_key_fingerprint_detail(
        msg_type, "publicKey", "fingerprint", publicKey, fingerprint);
}

// ---------------------------------------------------------------------------
// Payload factory
// ---------------------------------------------------------------------------

namespace
{

// Create the concrete MsgPayload subclass for a wire-format msgType string.
// Throws std::invalid_argument for an unknown message type.
std::unique_ptr<MsgPayload>
payload_factory(const std::string& msg_type)
{
    if (msg_type == "nodeHello_v1")
        return std::make_unique<NodeHelloPayload>();
    if (msg_type == "clientHello_v1")
        return std::make_unique<ClientHelloPayload>();
    if (msg_type == "ping_v1")
        return std::make_unique<PingPayload>();
    if (msg_type == "pong_v1")
        return std::make_unique<PongPayload>();
    if (msg_type == "error_v1")
        return std::make_unique<ErrorPayload>();
    if (msg_type == "goodbye_v1")
        return std::make_unique<GoodbyePayload>();
    if (msg_type == "nodeDiscoveryReq_v1")
        return std::make_unique<NodeDiscoveryReqPayload>();
    if (msg_type == "nodeDiscoveryResp_v1")
        return std::make_unique<NodeDiscoveryRespPayload>();
    if (msg_type == "subscribeReq_v1")
        return std::make_unique<SubscribeReqPayload>();
    if (msg_type == "subscribeResp_v1")
        return std::make_unique<SubscribeRespPayload>();
    if (msg_type == "callsignSigningKey_v1")
        return std::make_unique<CallsignSigningKeyPayload>();
    if (msg_type == "qsoSubmission_v1")
        return std::make_unique<QsoSubmissionPayload>();
    if (msg_type == "qsoSubmissionAck_v1")
        return std::make_unique<QsoSubmissionAckPayload>();
    if (msg_type == "submissionsSyncReq_v1")
        return std::make_unique<SubmissionsSyncReqPayload>();
    if (msg_type == "submissionsSyncResp_v1")
        return std::make_unique<SubmissionsSyncRespPayload>();
    if (msg_type == "qsl_v1")
        return std::make_unique<QslPayload>();
    if (msg_type == "keyReq_v1")
        return std::make_unique<KeyReqPayload>();
    if (msg_type == "keyResp_v1")
        return std::make_unique<KeyRespPayload>();
    throw ProtocolException(ERR_UNKNOWN_MSG_TYPE, std::string("unknown msgType \"") + msg_type + "\"");
}

} // namespace

// ---------------------------------------------------------------------------
// Message
// ---------------------------------------------------------------------------

Message::Message() = default;

Message::Message(const Message& other)
    : header_(other.header_),
      payload_(other.payload_ ? other.payload_->clone() : nullptr),
      payload_bytes_(other.payload_bytes_)
{
}

Message&
Message::operator=(const Message& other)
{
    if (this == &other)
        return *this;
    header_ = other.header_;
    payload_ = other.payload_ ? other.payload_->clone() : nullptr;
    payload_bytes_ = other.payload_bytes_;
    return *this;
}

std::string
Message::generate_msg_id(const std::string& originator_id)
{
    // <originator>_<millis>_<random>.  The originator ID guarantees the id is
    // unique network-wide (two components never share an id); the millisecond
    // timestamp plus a random alphanumeric suffix make reuse within one origin
    // astronomically unlikely.  There is no cross-origin reuse either, since
    // the originator ID is unique.
    const auto now = std::chrono::system_clock::now();
    const auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(
                            now.time_since_epoch())
                            .count();
    return originator_id + "_" + std::to_string(millis) + "_"
           + random_alphanumeric(8);
}

Message::Message(std::unique_ptr<MsgPayload> payload,
                 const ComponentState& state,
                 std::string dest,
                 int64_t expireTime,
                 std::vector<std::string> sourceRoute)
    : payload_(std::move(payload))
{
    if (!payload_)
        throw ProtocolException(ERR_INTERNAL, "payload must not be null");

    header_.msgId = generate_msg_id(state.id());
    header_.msgType = payload_->msg_type();
    header_.src = state.id();
    header_.dest = std::move(dest);
    header_.sourceRoute = std::move(sourceRoute);
    header_.seenBy.push_back(state.id());

    // Timestamps for the signature: issuedAt is the current unix epoch
    // second; expiresAt defaults to 0 (absent).
    header_.issuedAt = dqvn::now();
    header_.expiresAt = expireTime;

    // Nonce: 16 cryptographically random bytes, base64-urlsafe encoded.
    {
        std::vector<uint8_t> nonce_bytes(16);
        if (RAND_bytes(nonce_bytes.data(), static_cast<int>(nonce_bytes.size())) != 1)
            throw std::runtime_error("Message: RAND_bytes failed for nonce");
        header_.nonce = Base64::encode_urlsafe(nonce_bytes);
    }

    // One-hop messages terminate at the next peer; everything else broadcasts
    // or is source-routed, so it gets the multihop ttl budget.  The budget is
    // deliberately not raised to cover a longer route: a relay clamps an
    // inbound ttl above its configured maximum (the same budget by default) and
    // then decrements, so a route longer than the budget would be dropped
    // partway however large the originator made the ttl.  The sending
    // connection refuses such a frame with a warning (see
    // route_within_ttl_budget()).
    const MessageSemantics s = payload_->semantics();
    header_.ttl = (s == MessageSemantics::one_hop) ? 1 : kMultihopTtl;

    // The payload is serialized to JSON, base64-encoded into header.payload.
    // These are the exact bytes that travel on the wire, and the signature
    // below covers them -- not a re-serialization of the payload object.
    const std::string payload_json = payload_->serialize_payload();
    payload_bytes_ = Bytes::from_string(payload_json);
    header_.payload = Base64::encode_urlsafe(payload_bytes_);

    // Compute SHA-256 hash of the transported payload bytes for inclusion in
    // the signature input.
    const std::vector<uint8_t> payload_hash =
        crypto::Sha256::hash(payload_bytes_);
    const std::string payload_hash_b64 = Base64::encode_urlsafe(payload_hash);

    // Per protocol.md: the signature is computed over the fields
    // msgId|msgType|src|dest|issuedAt|expiresAt|nonce|hash(payload), where
    // hash(payload) is the SHA-256 over the transported payload bytes (the
    // same bytes base64-encoded into header.payload).
    const std::string sig_input =
        header_.msgId + "|" + header_.msgType + "|" +
        header_.src + "|" + header_.dest + "|" +
        std::to_string(header_.issuedAt) + "|" +
        std::to_string(header_.expiresAt) + "|" +
        header_.nonce + "|" + payload_hash_b64;

    if (!state.keypair()) {
        throw std::runtime_error("Message: cannot sign without a keypair");
    }
    const std::vector<uint8_t> signature =
        state.keypair()->sign(Bytes::from_string(sig_input));
    header_.signature = Base64::encode_urlsafe(signature);
}

Message
Message::deserialize(const std::string& frame)
{
    // A single message is one compact JSON object; a trailing LF is tolerated.
    // An object that repeats a key is refused: see parse_rejecting_duplicate_keys().
    //
    // A frame that is not one valid JSON object is a framing violation and is
    // reported as ERR_BAD_FRAME, not ERR_BAD_PAYLOAD_JSON: the outer frame
    // could not be read, which is what the peer needs to know, while code 3 is
    // reserved for the decoded payload (protocol.md, "Framing").  This covers
    // input that is not JSON at all, truncated JSON, invalid UTF-8, a document
    // that is not an object, and trailing data after the object.  A repeated
    // key is not a framing violation: parse_rejecting_duplicate_keys() reports
    // it as ERR_DUPE_JSON_KEY and that exception passes through the catch
    // below untouched (ProtocolException is not a nlohmann::json::exception).
    nlohmann::json parsed;
    try {
        parsed = parse_rejecting_duplicate_keys(frame, "frame");
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_FRAME, std::string("cannot parse frame: ") + e.what());
    }
    if (!parsed.is_object())
        throw ProtocolException(ERR_BAD_FRAME, "frame must be a JSON object");

    MsgHeader header = MsgHeader::from_json(parsed);

    // Instantiate the payload subclass for this message type.
    std::unique_ptr<MsgPayload> payload = payload_factory(header.msgType);

    // Decode the base64 payload JSON and populate the payload object.  The
    // decoded bytes are kept: they are the bytes the signature covers.
    std::vector<uint8_t> payload_bytes;
    try {
        payload_bytes = Base64::decode(header.payload);
    } catch (const std::exception& e) {
        // Base64::decode() throws std::invalid_argument for malformed input and
        // std::runtime_error on an internal failure.  Catch both: a
        // std::runtime_error left uncaught would escape deserialize() as an
        // unnumbered standard exception instead of the ERR_BAD_PAYLOAD_ENCODING
        // this field reports.
        throw ProtocolException(ERR_BAD_PAYLOAD_ENCODING,
                                std::string("payload is not valid base64: ") + e.what());
    }

    nlohmann::json payload_doc;
    try {
        payload_doc = parse_rejecting_duplicate_keys(Bytes::to_string(payload_bytes), "payload");
        // Every payload type is a JSON object with named fields.  A document
        // of another shape (an array, a string, a number, null, or a boolean)
        // is refused here with the payload code: handing it to from_json()
        // would fail at the first field read and report ERR_BAD_FIELD (5),
        // implying one field's type was wrong when the whole document was not
        // a payload.  The duplicate-key parse runs first so a repeated key
        // keeps its own error, and this check precedes from_json() so no
        // payload class has to defend against a non-object document itself.
        if (!payload_doc.is_object())
            throw ProtocolException(ERR_BAD_PAYLOAD_JSON, "payload document is not a JSON object");
        payload->from_json(payload_doc);
        payload->retain_raw_payload(Bytes::to_string(payload_bytes));
    } catch (const nlohmann::json::exception& e) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON, std::string("payload is not valid JSON: ") + e.what());
    }

    Message msg;
    msg.header_ = std::move(header);
    msg.payload_ = std::move(payload);
    msg.payload_bytes_ = std::move(payload_bytes);
    return msg;
}

std::string
Message::serialize() const
{
    return header_.to_json().dump() + "\n";
}

bool
Message::verify(const crypto::KeyPair& key) const
{
    // Reconstruct the signature input per protocol.md:
    //   msgId|msgType|src|dest|issuedAt|expiresAt|nonce|hash(payload)
    // where hash(payload) is the base64-encoded SHA-256 of the payload bytes
    // as they travel on the wire -- the bytes deserialize() decoded from
    // header.payload (or the constructor base64-encoded into it).  The hash
    // deliberately is NOT taken over a re-serialization of payload_: to_json()
    // and from_json() are not exact inverses (an omitted optional field, a
    // forced null, an added default, or a different key order all change the
    // JSON), so hashing a re-serialization would reject legitimate messages
    // from any implementation that lays its JSON out differently.
    const std::vector<uint8_t> payload_hash =
        crypto::Sha256::hash(payload_bytes_);
    const std::string payload_hash_b64 = Base64::encode_urlsafe(payload_hash);

    const std::string sig_input =
        header_.msgId + "|" + header_.msgType + "|" +
        header_.src + "|" + header_.dest + "|" +
        std::to_string(header_.issuedAt) + "|" +
        std::to_string(header_.expiresAt) + "|" +
        header_.nonce + "|" + payload_hash_b64;

    // The signature field arrives directly off the wire, so it is hostile
    // input.  Base64::decode() throws std::invalid_argument for malformed
    // input (and std::runtime_error on an internal failure); left uncaught
    // either escapes verify() as an unnumbered standard exception and the
    // caller reports ERR_INTERNAL for what is the sender's fault.  Report a
    // signature that cannot be decoded as the numbered protocol error a bad
    // signature deserves, matching validate_outgoing()'s handling of the same
    // field.
    std::vector<uint8_t> sig_bytes;
    try {
        sig_bytes = Base64::decode(header_.signature);
    } catch (const std::exception& e) {
        throw ProtocolException(ERR_SIGNATURE_MISMATCH,
                                std::string("signature is not valid base64: ") + e.what());
    }
    return key.verify(sig_bytes, Bytes::from_string(sig_input));
}

void
Message::validate_incoming(const crypto::KeyPair& src_key,
                            const std::string& local_id,
                            int max_clock_skew,
                            const std::string& received_from_id) const
{
    validate_without_signature(local_id, max_clock_skew, received_from_id);

    // The signature must match the claimed origin.
    if (!verify(src_key)) {
        throw ProtocolException(ERR_SIGNATURE_MISMATCH, "signature does not match source key");
    }
}

void
Message::validate_without_signature(const std::string& local_id,
                                    int max_clock_skew,
                                    const std::string& received_from_id) const
{
    validate_common(max_clock_skew, true);

    // dest and sourceRoute are only meaningful once the semantics are known,
    // and the receiver half needs the local id: a one-hop message is addressed
    // to this component and a source-routed one names it as the next hop.
    validate_dest_and_route(local_id, true);

    // seenBy names the hops the message has traversed, ending with the peer that handed it to us.  It cannot be
    // trusted on its own (it is not signed), but it can be held to the connection the message arrived on; skipping
    // the check when no peer id is supplied covers a hello or a locally built message.
    if (!received_from_id.empty())
        validate_seenby(received_from_id);
}

void
Message::validate_outgoing(const std::string& local_id,
                           const crypto::KeyPair* signing_key,
                           int max_clock_skew) const
{
    const bool locally_originated = header_.src == local_id;

    // A one-hop message is addressed to the peer at the other end of the
    // connection and terminates there: nothing may relay it, so nothing but
    // this component may have written it.  A frame claiming another
    // component's id therefore cannot belong on this path, and that is checked
    // before the id grammar: a malformed src is not this component either.  On
    // the receive side the connection reports the same code for a one-hop
    // frame whose src is not its peer, so both ends of a link agree.
    //
    // Refusing it here also closes the one gap the relay path leaves open: a
    // relayed message whose originator key is unknown has its signature taken
    // on the peer's word, which must never be true of a one-hop message.
    // Broadcast and source-routed messages are relayed by design and keep the
    // src their originator signed.  The value is rendered, not logged raw: on
    // the refused path it came from a peer.
    if (payload_->semantics() == MessageSemantics::one_hop && !locally_originated) {
        throw ProtocolException(
            ERR_SRC_MISMATCH,
            "a " + payload_->msg_type() + " one-hop message must name the sending "
            "component \"" + local_id + "\" as src, not \""
                + render_untrusted(header_.src)
                + "\"; a one-hop message is never relayed");
    }

    // The structural checks every message must pass.  The wall-clock checks apply to a message this component
    // originated but not to a relayed one: the latter's timestamps describe the originator's clock and were
    // already checked on receipt, and re-checking them here would create a race that could stop a healthy node for
    // forwarding a message it was entitled to forward.
    validate_common(max_clock_skew, locally_originated);

    // dest and the route have to match the message's semantics, and a route must be complete enough to reach its
    // destination within the ttl left.  This applies to both a message this component originated and one it is
    // relaying: a relay is a sender too, and must not forward a frame it cannot route.
    validate_dest_and_route(local_id, false);

    // seenBy must end with this component and name it exactly once.  A repeat means the message has come back
    // around, which is a routing loop, and loops are not allowed.
    if (header_.seenBy.empty()) {
        throw ProtocolException(ERR_SEENBY_INVALID,
                                "seenBy is absent or empty; a sent message must name this component as its last "
                                    "handler");
    }
    if (header_.seenBy.back() != local_id) {
        throw ProtocolException(ERR_SEENBY_INVALID,
                                "seenBy names \"" + header_.seenBy.back() + "\" as the last handler, but this "
                                    "component is \"" + local_id + "\"");
    }
    if (std::count(header_.seenBy.begin(), header_.seenBy.end(), local_id) != 1) {
        throw ProtocolException(ERR_SEENBY_INVALID,
                                "seenBy names this component " + std::to_string(std::count(header_.seenBy.begin(),
                                                                                           header_.seenBy.end(),
                                                                                           local_id))
                                    + " times; a message must not loop back through a component");
    }

    if (header_.signature.empty()) {
        throw ProtocolException(ERR_SIGNATURE_MISMATCH, "signature is empty");
    }

    if (signing_key == nullptr) {
        if (locally_originated) {
            throw ProtocolException(ERR_INTERNAL,
                                    "cannot validate a locally originated message without its signing key");
        }
        // A relayed message whose originator key is unknown: incoming validation could not check the signature
        // either, so presence is the most that can be checked here.
        return;
    }

    try {
        if (!verify(*signing_key)) {
            throw ProtocolException(ERR_SIGNATURE_MISMATCH,
                                    std::string("signature does not match the ")
                                        + (locally_originated ? "local" : "originator's") + " key");
        }
    } catch (const ProtocolException&) {
        throw;
    } catch (const std::exception& e) {
        // verify() decodes the base64 signature; a malformed one must be
        // reported as a validation failure, not escape as a different type.
        throw ProtocolException(ERR_SIGNATURE_MISMATCH, std::string("signature is not valid base64: ") + e.what());
    }
}

void
Message::validate_common(int max_clock_skew, bool check_clock) const
{
    // msgId must satisfy the grammar protocol.md "Header" defines.  It is the
    // first field of the pipe-separated signature input, so a '|' in the value
    // would make that input ambiguous; it is also a message-history key, a log
    // field, and the value an error_v1 echoes in inResponseTo, so a control
    // character could forge a log line.  Refuse it here, before any of those
    // uses, for every inbound and outgoing message.
    if (!is_valid_msg_id(header_.msgId)) {
        throw ProtocolException(ERR_MESSAGEID_INVALID, invalid_msg_id_detail(header_.msgId));
    }

    // The message must not be addressed to itself (loopback), unless the
    // destination is the broadcast wildcard.
    if (header_.dest != "*" && header_.src == header_.dest) {
        throw ProtocolException(ERR_SRC_DEST_LOOPBACK, "src and dest are identical");
    }

    // Every id-bearing header field must be a syntactically valid component
    // id.  An id is used as a cache key and written to logs, so a malformed
    // one must be refused here, before it can reach either as an unvalidated
    // string.  src and dest may name either kind of component; so may a
    // sourceRoute entry (its last hop may be a client) and a seenBy entry
    // (its first is the originator, which may be a client).
    if (!is_valid_id(header_.src)) {
        throw ProtocolException(ERR_ID_INVALID, invalid_id_detail("src", header_.src));
    }
    if (header_.dest != "*" && !is_valid_id(header_.dest)) {
        throw ProtocolException(ERR_ID_INVALID, invalid_id_detail("dest", header_.dest));
    }
    for (std::size_t i = 0; i < header_.sourceRoute.size(); ++i) {
        if (!is_valid_id(header_.sourceRoute[i])) {
            throw ProtocolException(
                ERR_ID_INVALID,
                invalid_id_detail("sourceRoute[" + std::to_string(i) + "]",
                                  header_.sourceRoute[i]));
        }
    }
    for (std::size_t i = 0; i < header_.seenBy.size(); ++i) {
        if (!is_valid_id(header_.seenBy[i])) {
            throw ProtocolException(
                ERR_ID_INVALID,
                invalid_id_detail("seenBy[" + std::to_string(i) + "]", header_.seenBy[i]));
        }
    }

    // seenBy begins with the message's originator: the sender seeds the list
    // with its own id and each hop appends its own, so the first entry must be
    // src.  A list that starts elsewhere contradicts the header's claim about
    // where the message came from (a relay may rewrite seenBy, but a genuine
    // frame keeps its originator first).  An empty list has no first entry to
    // check here: validate_seenby() refuses it on the receive path and
    // validate_outgoing() refuses it on the send path.
    if (!header_.seenBy.empty() && header_.seenBy.front() != header_.src) {
        throw ProtocolException(ERR_SEENBY_INVALID,
                                "seenBy starts with \"" + header_.seenBy.front()
                                    + "\", not the originator \"" + header_.src + "\"");
    }

    // A zero or negative TTL could not have been set by a well-behaved
    // originator.
    if (header_.ttl <= 0) {
        throw ProtocolException(ERR_TTL_INVALID, "ttl must be positive");
    }

    // issuedAt must be a positive unix timestamp.
    if (header_.issuedAt <= 0) {
        throw ProtocolException(ERR_ISSUEDAT_INVALID, "issuedAt must be a positive unix timestamp");
    }

    // if expiresAt is defined (non-zero), expiresAt must not be negative, and
    // must be greater than issuedAt
    if (header_.expiresAt != 0 && (header_.expiresAt < -1 || header_.expiresAt <= header_.issuedAt)) {
        throw ProtocolException(ERR_EXPIRESAT_INVALID, "expiresAt must be non-negative and greater than issuedAt");
    }

    // (1<<32)-1 == 4294967295 == 2106-02-07 06:28:15 -- 80 years in the future
    if (header_.expiresAt != 0 && (header_.expiresAt > ((((int64_t)1) << 32) - 1))) {
        throw ProtocolException(ERR_EXPIRESAT_INVALID, "expiresAt out of bounds");
    }
    // TODO: configurable expiresAt maximum relative to current time?

    const int64_t now_sec = dqvn::now();
    const int64_t diff = std::abs(now_sec - header_.issuedAt);

    if (check_clock) {
        // Check that |now - issuedAt| does not exceed the max_clock_skew limit.  This prevents messages from the
        // distant future or the far past (clock skew or replay attacks).
        if (diff > static_cast<int64_t>(max_clock_skew)) {
            throw ProtocolException(ERR_CLOCK_SKEW_EXCEEDED,
                                    "clock skew exceeds " + std::to_string(max_clock_skew)
                                        + " seconds (diff=" + std::to_string(diff) + ")");
        }

        // allowing for clock skew, is the message expired?
        if (header_.expiresAt != 0 && header_.expiresAt + max_clock_skew < now_sec) {
            throw ProtocolException(ERR_MESSAGE_EXPIRED,
                                    "expired at " + std::to_string(header_.expiresAt)
                                        + " seconds (diff=" + std::to_string(diff) + ")");
        }
    }

    // nonce must be present (non-empty).
    if (header_.nonce.empty()) {
        throw ProtocolException(ERR_NONCE_MISSING, "nonce must not be empty");
    }

    // nonce must be base64 encoding exactly 16 random bytes.  Decoding uses the
    // permissive rules of every other base64 field here (url-safe or standard
    // alphabet, padding optional, ASCII whitespace ignored), so only the
    // decoded length is checked; see MessageHistory, which keys nonces by the
    // decoded bytes so that every accepted spelling is the same history entry.
    std::vector<uint8_t> nonce_bytes;
    try {
        nonce_bytes = Base64::decode(header_.nonce);
    } catch (const std::exception& e) {
        throw ProtocolException(ERR_NONCE_INVALID, std::string("nonce is not valid base64: ") + e.what());
    }
    if (nonce_bytes.size() != 16) {
        throw ProtocolException(ERR_NONCE_INVALID,
                                "nonce must decode to 16 bytes, got " + std::to_string(nonce_bytes.size()));
    }

    // The payload must be semantically well-formed.
    const std::string verr = payload_->validate();
    if (!verr.empty()) {
        throw ProtocolException(ERR_PAYLOAD_INVALID, verr);
    }
}

void
Message::validate_dest_to_peer(const std::string& peer_id) const
{
    if (payload_->semantics() != MessageSemantics::one_hop)
        return;

    // A one-hop message terminates at the peer this connection is talking to,
    // so dest must name it.  The frame-level check (validate_dest_and_route())
    // cannot know which peer that is; it only refuses the wildcard and, on
    // receipt, a dest that is not the receiver.  This is the layer that knows
    // both ends.
    //
    // A listening node sends its greeting on accept before the peer has read
    // (or even sent) a hello, so it does not know the peer's id: that frame,
    // and only that frame, names the wildcard.  `peer_id` is empty in exactly
    // that case, and the wildcard is the only dest it may use.
    const std::string expected = peer_id.empty() ? std::string("*") : peer_id;
    if (header_.dest != expected) {
        throw ProtocolException(
            ERR_ID_INVALID,
            "one-hop " + payload_->msg_type() + " has dest \""
                + render_untrusted(header_.dest)
                + "\" but is being sent on a connection to "
                + (peer_id.empty()
                       ? std::string("\"*\" (the peer is not yet known)")
                       : "\"" + peer_id + "\""));
    }
}

void
Message::validate_dest_and_route(const std::string& local_id, bool receiving) const
{
    const MessageSemantics semantics = payload_->semantics();
    const bool hello = payload_->is_hello();

    // A sourceRoute is defined only for a source-routed message.  On any other semantics it is a header field
    // with no meaning, and a relay that adds one is forging a route the originator did not choose: a route must
    // originate with the message itself.
    if (semantics != MessageSemantics::source_route && !header_.sourceRoute.empty()) {
        throw ProtocolException(ERR_ROUTE_INVALID,
                                "a " + payload_->msg_type() + " message must not carry a sourceRoute");
    }

    // A concrete destination on a broadcast would silently narrow it to one recipient, which the sender did not
    // ask for.  The wildcard is the only valid broadcast dest, whatever the direction.
    if (semantics == MessageSemantics::broadcast) {
        if (header_.dest != "*") {
            throw ProtocolException(ERR_ID_INVALID,
                                    "a broadcast " + payload_->msg_type() + " message must have dest \"*\", not \""
                                        + header_.dest + "\"");
        }
        return;
    }

    if (semantics == MessageSemantics::one_hop) {
        if (receiving && !local_id.empty()) {
            // A hello may name the wildcard because the sending side may not know the peer's id yet: a listening
            // node sends its hello on accept, before it has read the peer's hello.  Every other one-hop message
            // is addressed to the component that handles it, so a ping addressed elsewhere is not ours to answer.
            const bool addressed_here = hello
                                            ? (header_.dest == "*" || header_.dest == local_id)
                                            : header_.dest == local_id;
            if (!addressed_here) {
                throw ProtocolException(ERR_ID_INVALID,
                                        "one-hop " + payload_->msg_type() + " addressed to \"" + header_.dest
                                            + "\" arrived at \"" + local_id + "\"");
            }
        } else if (!hello && header_.dest == "*") {
            // Sending side (or no receiver context): only a hello may go out with the wildcard dest, since a
            // one-hop message has no meaning when it names no recipient.
            throw ProtocolException(ERR_ID_INVALID,
                                    "one-hop " + payload_->msg_type() + " must not use dest \"*\"");
        }
        return;
    }

    // source_route.  dest names the final recipient; sourceRoute names the hops still to be traversed, next hop
    // first.  dest may be a node or a client.
    if (header_.dest == "*") {
        throw ProtocolException(ERR_ROUTE_INVALID,
                                "a source-routed " + payload_->msg_type()
                                    + " message must name its final recipient in dest, not \"*\"");
    }

    // A source-routed message carries its route as an array.  Null is only
    // tolerated on the semantics that never route, where it means the same as
    // an absent field; here an array is required, and an empty one has its own
    // meaning (the message has reached its final recipient).
    if (header_.sourceRouteWasNull) {
        throw ProtocolException(ERR_ROUTE_INVALID,
                                "a source-routed " + payload_->msg_type()
                                    + " message must carry sourceRoute as an array, not null");
    }

    // The key query messages always travel along a route (protocol.md: an
    // empty sourceRoute is not legal for keyReq_v1/keyResp_v1), even though a
    // generic source-routed frame may reach its final recipient with an empty
    // route.
    if ((payload_->msg_type() == "keyReq_v1" || payload_->msg_type() == "keyResp_v1")
        && header_.sourceRoute.empty()) {
        throw ProtocolException(ERR_ROUTE_INVALID,
                                "a source-routed " + payload_->msg_type()
                                    + " message must carry a non-empty sourceRoute");
    }

    if (!header_.sourceRoute.empty()) {
        // The route must end at the message's destination, or the frame would be delivered somewhere it was not
        // addressed to.  Every node checks this, so a route truncated or extended in transit is caught.
        if (header_.sourceRoute.back() != header_.dest) {
            throw ProtocolException(ERR_ROUTE_INVALID,
                                    "the last entry of sourceRoute (\"" + header_.sourceRoute.back()
                                        + "\") does not name dest (\"" + header_.dest + "\")");
        }

        // No id may appear more than once: a repeated hop is a loop, and the message would circle the network.
        // Sorting a copy makes the duplicate obvious without caring where in the route it sits.
        std::vector<std::string> sorted_route = header_.sourceRoute;
        std::sort(sorted_route.begin(), sorted_route.end());
        for (std::size_t i = 1; i < sorted_route.size(); ++i) {
            if (sorted_route[i] == sorted_route[i - 1]) {
                throw ProtocolException(ERR_ROUTE_INVALID,
                                        "sourceRoute names \"" + sorted_route[i]
                                            + "\" more than once; a route must not loop");
            }
        }

        // The route may not lead back through a component the message has already visited either.  sourceRoute
        // names the hops still to come and seenBy the hops already traversed (including the peer that handed the
        // message over), so an id in both is a loop just like a repeated route entry, caught here across the two
        // fields instead of within one.  checked_seen is built once so the route walk does not rescan the list.
        const std::set<std::string> checked_seen(header_.seenBy.begin(), header_.seenBy.end());
        for (const std::string& hop : header_.sourceRoute) {
            if (checked_seen.count(hop) != 0) {
                throw ProtocolException(ERR_ROUTE_INVALID,
                                        "sourceRoute names \"" + hop
                                            + "\", which the message has already traversed (seenBy)");
            }
        }

        // Each remaining entry is one hop, and every hop consumes one unit of ttl.  A route that cannot be
        // completed within the ttl would be dropped partway, so the frame is already invalid here.
        if (header_.ttl < static_cast<int>(header_.sourceRoute.size())) {
            throw ProtocolException(ERR_TTL_INVALID,
                                    "ttl " + std::to_string(header_.ttl)
                                        + " is not sufficient for a sourceRoute of "
                                        + std::to_string(header_.sourceRoute.size()) + " remaining hop(s)");
        }

        // A received source-routed message names the next hop first, and this component must be that hop: it
        // either consumes the message (when it is also the final recipient) or forwards it along the route.  At
        // an intermediate node neither src nor dest match this component, but the head of the route does.
        if (receiving && !local_id.empty() && header_.sourceRoute.front() != local_id) {
            throw ProtocolException(ERR_ROUTE_INVALID,
                                    "sourceRoute's next hop is \"" + header_.sourceRoute.front()
                                        + "\", not this component \"" + local_id + "\"");
        }
    } else if (receiving && !local_id.empty() && header_.dest != local_id) {
        // With no remaining hops the message has reached the end of its route, which must be here.  A
        // source-routed frame addressed elsewhere and carrying no route cannot be delivered from this node.
        throw ProtocolException(ERR_ROUTE_INVALID,
                                "source-routed " + payload_->msg_type()
                                    + " with an empty sourceRoute is addressed to \"" + header_.dest
                                    + "\", not this component \"" + local_id + "\"");
    }
}

void
Message::validate_seenby(const std::string& received_from_id) const
{
    // seenBy is not signed, so it cannot be trusted on its own; what it can be
    // checked against is the connection the message actually arrived on.  The
    // originator seeds the list with its own id, and each hop appends its own,
    // so a message this component is handed by peer P must end with P.
    if (header_.seenBy.empty()) {
        throw ProtocolException(
            ERR_SEENBY_INVALID,
            "seenBy is absent or empty; a message must name the hop that "
            "handed it to this peer");
    }
    const std::string& last = header_.seenBy.back();
    if (last != received_from_id) {
        throw ProtocolException(
            ERR_SEENBY_INVALID,
            "seenBy names \"" + last + "\" as the last hop, but the message "
            "arrived from \"" + received_from_id + "\"");
    }
}

void
Message::remember_as_seen(MessageHistory& history) const
{
    // The history is the accepting component's, not this object's: a Message
    // lives only as long as the frame that produced it, so only the component
    // can recognize a repeat that arrives later or on another connection.  It
    // refuses a repeat of the id or the nonce within its tracked window.
    history.record(header_.msgId, header_.nonce);
}

bool
Message::has_seen(const std::string& id) const
{
    return std::find(header_.seenBy.begin(), header_.seenBy.end(), id) != header_.seenBy.end();
}

bool
Message::route_within_ttl_budget() const
{
    const std::size_t hops = header_.sourceRoute.size();
    if (hops == 0)
        return true;
    if (hops > static_cast<std::size_t>(kMultihopTtl))
        return false;
    return header_.ttl > 0 && hops <= static_cast<std::size_t>(header_.ttl);
}

void
Message::log_ttl_budget_refusal(const std::string& context) const
{
    Log::warn() << context << ": not sending " << header_.msgType << " "
                << header_.msgId << " from " << header_.src << " to "
                << header_.dest << ": sourceRoute of "
                << header_.sourceRoute.size() << " hop(s) cannot be paid for "
                << "within the " << kMultihopTtl << "-hop ttl budget (ttl "
                << header_.ttl << "); route=" << join_hops(header_.sourceRoute);
}

void
Message::prepare_for_relay(const std::string& local_node_id,
                           int max_ttl)
{
    // A source-routed message names its remaining hops in sourceRoute, next
    // hop first.  When this node is that next hop, consume it so the message
    // advances along the route.  A sourceRoute whose head names some other
    // node is left intact: the message is being flooded toward that node and
    // this node is only passing it along.
    if (!header_.sourceRoute.empty()
        && header_.sourceRoute.front() == local_node_id) {
        header_.sourceRoute.erase(header_.sourceRoute.begin());
    }

    // An inbound ttl above the configured budget is reduced to the budget
    // before the decrement for this hop, so the message leaves here with
    // max_ttl - 1 and every further hop stays within the budget.  Validation
    // deliberately accepts an oversized ttl (the message still has to be
    // handled), so this is where the bound is applied: a peer running a larger
    // budget, or a forged ttl, cannot flood the mesh.  A max_ttl of 0 disables
    // the clamp.  A ttl of 0 or less is never raised: a message with no hops
    // left must not be forwarded at all.
    if (max_ttl > 0 && header_.ttl > max_ttl) {
        Log::warn() << "Message: relayed " << header_.msgType << " " << header_.msgId
                    << " from peer " << header_.src << " has ttl " << header_.ttl
                    << ", above the configured maximum of " << max_ttl
                    << "; relaying it with ttl " << (max_ttl - 1);
        header_.ttl = max_ttl;
    }

    // Decrement TTL, clamping at 0 so a zero-TTL relayed message is not
    // forwarded further by the next hop (but can still be consumed locally).
    if (header_.ttl > 0)
        --header_.ttl;

    // Append the local node's id to seenBy unconditionally: the last entry must name the component that last
    // handled the message.  A caller that finds the local id already present has a loop on its hands and must drop
    // the message instead of relaying it (see has_seen()).
    header_.seenBy.push_back(local_node_id);

    // No re-signing needed: ttl and seenBy are NOT part of the signature
    // input per protocol.md (see Message constructor for the canonicalized
    // field list).
}

Message::ReturnRoute
Message::build_return_route(const Message& received, const std::string& local_id)
{
    ReturnRoute result;

    // The helper answers a frame this component has handled, so the frame's
    // seenBy must end with this component.  A list that stops at some other
    // component says nothing about the path from here back to the originator
    // (this component was not the last handler), so no route can be built.
    const MsgHeader& header = received.header();
    if (header.seenBy.empty() || header.seenBy.back() != local_id)
        return result;

    // Reverse the path: the last handler becomes the next hop and the
    // originator becomes the last entry.  The head is this component itself,
    // which the reply leaves out because it starts here.
    result.hops.assign(header.seenBy.rbegin(), header.seenBy.rend());
    result.hops.erase(result.hops.begin());

    // The route must reach the component whose frame is being answered, and
    // every hop must be a usable id; the reply's own seenBy already names this
    // component, so a route through it would be a loop.
    result.dest = header.src;
    if (result.hops.empty() || result.hops.back() != result.dest)
        return ReturnRoute();
    if (!is_valid_id(result.dest))
        return ReturnRoute();

    std::set<std::string> seen;
    for (const std::string& hop : result.hops) {
        if (!is_valid_id(hop) || hop == local_id || !seen.insert(hop).second)
            return ReturnRoute();
    }

    // A reply whose route is longer than the multihop ttl budget would be
    // clamped by the first relay and die partway, so it is no route at all.
    // Say which reply was not originated and why, with the path that was too
    // long; the caller sends nothing.
    if (result.hops.size() > static_cast<std::size_t>(kMultihopTtl)) {
        Log::warn() << "Message: not originating a reply to " << result.dest
                    << ": return route of " << result.hops.size()
                    << " hop(s) exceeds the " << kMultihopTtl
                    << "-hop ttl budget; triggering " << header.msgType << " "
                    << header.msgId << "; route=" << join_hops(result.hops);
        return ReturnRoute();
    }
    return result;
}

} // namespace dqvn
