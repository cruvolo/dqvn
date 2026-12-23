// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Protocol error numbers for error_v1 payloads, the canonical English
// error messages associated with each number, and a ProtocolException class
// that pairs an error number with a human-readable detail message for
// local debugging.
//
// Per protocol.md, a framing violation (line too long, not valid JSON, extra
// garbage) is a connection-level fault: close the connection.  If the error
// prevents parsing a msgId, send an error_v1 with inResponseTo empty/null
// before closing.  These error numbers are for both framing/decode errors and
// *semantic* errors on well-formed messages that have a parseable msgId --
// the error is sent back as an error_v1 response to the originator.
//
// Every error number is > 0; 0 is reserved for "no error" / unset.

#ifndef DQVN_PROTOCOLERRORS_H
#define DQVN_PROTOCOLERRORS_H

#include "Log.h"

#include <functional>
#include <stdexcept>
#include <string>

namespace dqvn
{

// ---------------------------------------------------------------------------
// Protocol error numbers
// ---------------------------------------------------------------------------

enum ProtocolError : int {
    // --- Frame / content errors (1-99) ---
    // ERR_BAD_FRAME reports that the outer frame itself could not be read or
    // parsed.  The rest report that the frame is structurally valid JSON but
    // its content is incorrect: an unknown msgType, bad base64 in the payload
    // field, or missing required header fields.

    ERR_UNKNOWN_MSG_TYPE = 1,         // msgType is not a known protocol type
    ERR_BAD_PAYLOAD_ENCODING = 2,     // payload field is not valid base64
    ERR_BAD_PAYLOAD_JSON = 3,         // decoded payload is not valid JSON or is not a JSON object
    ERR_MISSING_HEADER_FIELD = 4,     // a required header field is absent
    ERR_BAD_FIELD = 5,                // a field does not have the type expected
    ERR_DUPE_JSON_KEY = 6,            // a JSON object repeats a key
    ERR_BAD_FRAME = 7,                // framing violation: the outer frame could not be read or parsed

    // --- Message validation errors (100-199) ---
    // The message passes framing checks but fails validation of its header
    // fields: routing, timestamps, cryptographic integrity, or payload
    // semantics.

    ERR_SRC_DEST_LOOPBACK = 100,      // src and dest are identical for non-*
    ERR_TTL_INVALID = 101,            // TTL is zero or negative, or TTL is insufficient for source route
    ERR_ISSUEDAT_INVALID = 102,       // issuedAt is not a positive timestamp
    ERR_EXPIRESAT_INVALID = 103,      // expiresAt is negative or <= issuedAt
    ERR_CLOCK_SKEW_EXCEEDED = 104,    // |now - issuedAt| > max_clock_skew
    ERR_MESSAGE_EXPIRED = 105,        // message has expired (expiresAt < now)
    ERR_NONCE_MISSING = 106,          // nonce field is empty or absent
    ERR_SIGNATURE_MISMATCH = 107,     // signature does not match source key
    ERR_PAYLOAD_INVALID = 108,        // payload semantic validation failed
    ERR_SRC_MISMATCH = 109,           // src is not the peer on the connection, or a relayed
                                      // message names the local id
    ERR_MESSAGEID_INVALID = 110,      // message ID is malformed or was reused
    ERR_NONCE_INVALID = 111,          // nonce is not base64 of 16 bytes, or was reused
    ERR_SEENBY_INVALID = 112,         // seenBy is absent, empty, does not start with src, or its last
                                      // entry is not the peer the message arrived from
    ERR_ID_INVALID = 113,             // an id is malformed, or a hello's payload id and header src disagree
    ERR_ID_TYPE_MISMATCH = 114,       // a valid id names the wrong kind of component here
    ERR_ROUTE_INVALID = 115,          // source route has a loop, last entry doesn't match dest, or is
                                      // null on a source-routed message
    ERR_ROUTE_UNAVAIL = 116,          // the next peer in the source route is not available from this node

    // --- Protocol-level semantic errors (200-299) ---
    // Higher-level protocol negotiation errors that occur when two peers
    // cannot agree on network parameters, protocol versions, etc.

    ERR_NETWORK_MISMATCH = 200,       // networkParams incompatible differences
    ERR_HELLO_TIMEOUT = 201,          // no valid hello received within timeout
    ERR_CLIENT_AUTH_FAIL = 202,       // client public key does not match stored TOFU identity
    ERR_NODE_AUTH_FAIL = 203,         // node public key does not match stored TOFU identity
    ERR_TOO_MANY_NODES = 204,         // node connection limit (node.maxNodes) reached
    ERR_TOO_MANY_CLIENTS = 205,       // client connection limit (node.maxClients) reached
    ERR_UNEXPECTED_MSG_TYPE = 206,    // message type is not valid on this kind of connection
    ERR_SUBMISSION_BAD_FORMAT = 207,  // qsoSubmission_v1 payload failed structural validation
    ERR_SUBMISSION_UNKNOWN_KEY = 208, // publicKeyFingerprint names no published callsign signing key
    ERR_SYNC_RANGE_INVALID = 209,     // bucket range, level or span out of bounds for the tree depth
    ERR_SYNC_UNAVAILABLE = 210,       // responder does not serve this shard or has no slot
    ERR_KEY_UNAVAILABLE = 211,        // the requested key is unknown or otherwise unavailable

    // --- Internal / resource errors (300-399) ---
    // The recipient encountered an internal condition (not the sender's
    // fault) that prevents processing the message.

    ERR_INTERNAL = 300,               // unspecified internal error
    ERR_RATE_LIMITED = 301,           // too many requests / rate limited
    ERR_SYNC_BUSY = 302,              // responder is mid-checkpoint or compaction; retry
    ERR_SYNC_DIVERGED = 303,          // no progress in three rounds; hashes do not match data
    ERR_BUCKET_FULL = 304,            // per-bucket entry cap reached; submission refused
    ERR_STORE_PAUSED = 305,           // node is quiesced for maintenance or disk pressure; retry later
};

// ---------------------------------------------------------------------------
// ProtocolException
// ---------------------------------------------------------------------------
// Exception thrown when a protocol-level operation (message deserialization,
// validation, or payload parsing) fails.  Pairs a ProtocolError constant with
// a human-readable detail string that includes the specific field, value, or
// context that caused the failure.
//
// The what() string is formatted as:
//   "[{error_num}] {canonical_message}: {detail}"
// or, when detail is empty:
//   "[{error_num}] {canonical_message}"
//
// This inherits std::invalid_argument so existing catch blocks that handle
// protocol errors via that type continue to work, while code that needs the
// specific error number can catch by reference to ProtocolException and call
// error() or error_num().

class ProtocolException : public std::invalid_argument
{
public:
    // Construct a protocol exception.  The `what()` string is built from
    // the canonical message for `err` (via protocol_error_message()) plus
    // the optional `detail`, so callers do not need to prefix the detail
    // with the error number or canonical message.
    ProtocolException(ProtocolError err, const std::string& detail = "");

    // The ProtocolError constant that identifies this error.
    ProtocolError error() const { return err_; }

    // The numeric value of the ProtocolError, suitable for use as errorNum
    // in an error_v1 payload.
    int error_num() const { return static_cast<int>(err_); }

private:
    ProtocolError err_;
};

// ---------------------------------------------------------------------------
// Protocol error messages
// ---------------------------------------------------------------------------

// Return the canonical English error message for `err`.  The message is a
// static string suitable for use as the errorMsg field in an error_v1
// payload.  Returns an empty string when `err` is not a known protocol error
// constant.
//
// Callers that need a parameterized message (e.g. "clock skew exceeds 60
// seconds (diff=12345)") should format the string themselves using the
// error number and the relevant runtime values, or use ProtocolException
// which composes the canonical message with a detail string automatically.
std::string protocol_error_message(int err);

// Return the symbolic ERR_* token for `err` (e.g. "ERR_SUBMISSION_BAD_FORMAT"),
// matching the constant names in ProtocolErrors.h and the table in protocol.md.
// Returns "ERR_UNKNOWN" when `err` is not a known protocol error constant.
// This is the token used in logs, while the numeric errorNum is what travels on
// the wire.
std::string protocol_error_name(int err);

// ---------------------------------------------------------------------------
// Handler failure classification
// ---------------------------------------------------------------------------
// A message-type handler (the code that acts on a message once it has been
// deserialized and validated and dispatch has selected its type) runs inside
// a connection's read handler.  Whatever it throws must not reach the event
// loop, and the error_v1 the peer receives must say what actually happened:
//
//  - A ProtocolException means the handler proved the message itself is at
//    fault (a semantic check it alone could make).  Its code -- usually
//    ERR_PAYLOAD_INVALID -- is the honest answer and is preserved.
//  - Any other exception (cache I/O, allocation, a state bug, a callback the
//    handler invoked) is an internal fault, not the peer's.  It is reported
//    as ERR_INTERNAL: answering ERR_PAYLOAD_INVALID (108) would tell the peer
//    to change a payload that may be perfectly good and hide the fault.
//
// run_message_handler() makes that classification in one place, logs the full
// exception locally, and leaves the caller only to send the error_v1.

// The error_v1 reply owed to the peer when a handler throws.
struct HandlerFailure
{
    int error_num = ERR_INTERNAL;  // the code to put in the error_v1
    std::string message;           // the detail text from the exception
};

class Message;

// Run `handler` (one of the class's per-type handle_*() functions) on `msg`.
// Return false when it returns normally, true when it throws; on a throw
// `failure` is filled in and the exception is logged in full under `context`
// (a prefix such as "connection 1.2.3.4:5000: error handling subscribeReq_v1").
//
// The handler is named as a pointer to member rather than a lambda so the
// call site reads as the plain handler call it is and a debugger steps
// straight into the handler.
template <typename HandlerClass>
bool
run_message_handler(const std::string& context,
                    HandlerClass* object,
                    void (HandlerClass::*handler)(const Message&),
                    const Message& msg,
                    HandlerFailure& failure)
{
    try {
        (object->*handler)(msg);
    } catch (const ProtocolException& e) {
        // The handler named the code itself; keep it.
        Log::warn() << context << ": handler reported a protocol error: " << e.what();
        failure.error_num = e.error_num();
        failure.message = e.what();
        return true;
    } catch (const std::exception& e) {
        Log::error() << context << ": handler failed (internal error): " << e.what();
        failure.error_num = ERR_INTERNAL;
        failure.message = e.what();
        return true;
    } catch (...) {
        Log::error() << context << ": handler failed (unknown exception type)";
        failure.error_num = ERR_INTERNAL;
        failure.message = "unknown exception in message handler";
        return true;
    }
    return false;
}

// Overload for a handler held as a std::function rather than a pointer to
// member.  The established-state handler stores its per-type handlers this way
// (the two roles live in different libraries, so they cannot be one class's
// virtual methods), and classifies their exceptions by the same rule.  A
// default-constructed (empty) handler is never called through this: the caller
// checks for that and reports ERR_UNEXPECTED_MSG_TYPE instead.
inline bool
run_message_handler(const std::string& context,
                    const std::function<void(const Message&)>& handler,
                    const Message& msg,
                    HandlerFailure& failure)
{
    try {
        handler(msg);
    } catch (const ProtocolException& e) {
        // The handler named the code itself; keep it.
        Log::warn() << context << ": handler reported a protocol error: " << e.what();
        failure.error_num = e.error_num();
        failure.message = e.what();
        return true;
    } catch (const std::exception& e) {
        Log::error() << context << ": handler failed (internal error): " << e.what();
        failure.error_num = ERR_INTERNAL;
        failure.message = e.what();
        return true;
    } catch (...) {
        Log::error() << context << ": handler failed (unknown exception type)";
        failure.error_num = ERR_INTERNAL;
        failure.message = "unknown exception in message handler";
        return true;
    }
    return false;
}

} // namespace dqvn

#endif // DQVN_PROTOCOLERRORS_H
