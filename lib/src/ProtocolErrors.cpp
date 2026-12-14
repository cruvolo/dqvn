// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "ProtocolErrors.h"

#include <sstream>
#include <unordered_map>

namespace dqvn
{

// ---------------------------------------------------------------------------
// ProtocolException
// ---------------------------------------------------------------------------

ProtocolException::ProtocolException(ProtocolError err, const std::string& detail)
    : std::invalid_argument([&]() -> std::string {
          // Build the what() string as "[N] canonical: detail".
          const std::string canonical = protocol_error_message(
              static_cast<int>(err));
          if (detail.empty())
              return "[" + std::to_string(static_cast<int>(err)) + "] "
                     + canonical;
          return "[" + std::to_string(static_cast<int>(err)) + "] "
                 + canonical + ": " + detail;
      }())
    , err_(err)
{
}

// ---------------------------------------------------------------------------
// Protocol error messages
// ---------------------------------------------------------------------------

std::string
protocol_error_message(int err)
{
    // Map of error numbers to canonical English descriptions.
    // Parameterization (replacing %1, %2, etc.) is the caller's
    // responsibility.
    static const std::unordered_map<int, std::string> messages = {
        // Frame / content errors
        {ERR_UNKNOWN_MSG_TYPE,      "Unknown message type"},
        {ERR_BAD_PAYLOAD_ENCODING,  "Payload is not valid base64"},
        {ERR_BAD_PAYLOAD_JSON,      "Decoded payload is not valid JSON or is not a JSON object"},
        {ERR_MISSING_HEADER_FIELD,  "Required header field is missing"},
        {ERR_DUPE_JSON_KEY,         "JSON object contains a duplicate key"},
        {ERR_BAD_FRAME,             "Frame cannot be parsed as one JSON object "
                                    "or exceeds the maximum frame size"},

        // Message validation errors
        {ERR_SRC_DEST_LOOPBACK,     "Source and destination are identical"},
        {ERR_TTL_INVALID,           "TTL must be positive and sufficient for source route"},
        {ERR_ISSUEDAT_INVALID,      "issuedAt must be a positive Unix timestamp"},
        {ERR_EXPIRESAT_INVALID,     "expiresAt must be non-negative and greater than issuedAt"},
        {ERR_CLOCK_SKEW_EXCEEDED,   "Clock skew exceeds maximum"},
        {ERR_MESSAGE_EXPIRED,       "Message has expired"},
        {ERR_NONCE_MISSING,         "nonce field is empty"},
        {ERR_SIGNATURE_MISMATCH,    "Signature does not match source key"},
        {ERR_PAYLOAD_INVALID,       "Payload semantic validation failed"},
        {ERR_SRC_MISMATCH,          "Source is not the peer on this connection or names the local id"},
        {ERR_MESSAGEID_INVALID,     "Message ID is malformed or was already seen"},
        {ERR_NONCE_INVALID,         "Nonce is not base64 of 16 bytes or was already seen"},
        {ERR_SEENBY_INVALID,        "seenBy is absent, empty, does not start with src, "
                                    "or does not name the peer the message arrived from"},
        {ERR_ID_INVALID,            "Component id is malformed or does not match the message identity"},
        {ERR_ID_TYPE_MISMATCH,      "Component id names the wrong kind of component"},
        {ERR_ROUTE_INVALID,         "Source route has a loop, last entry doesn't match dest, "
                                    "or is null on a source-routed message"},
        {ERR_ROUTE_UNAVAIL,         "Next peer in the source route is not available from this node"},

        // Protocol-level semantic errors
        {ERR_NETWORK_MISMATCH,      "Network parameters differ from local configuration"},
        {ERR_HELLO_TIMEOUT,         "No valid hello received within timeout"},
        {ERR_CLIENT_AUTH_FAIL,      "Client authentication failed: public key mismatch"},
        {ERR_NODE_AUTH_FAIL,        "Node authentication failed: public key mismatch"},
        {ERR_TOO_MANY_NODES,        "Node connection limit reached"},
        {ERR_TOO_MANY_CLIENTS,      "Client connection limit reached"},
        {ERR_UNEXPECTED_MSG_TYPE,   "Message type is not valid on this connection"},

        // Submission and sync errors
        {ERR_SUBMISSION_BAD_FORMAT,  "Submission payload failed structural validation"},
        {ERR_SUBMISSION_UNKNOWN_KEY, "Submission names an unknown callsign signing key"},
        {ERR_SYNC_RANGE_INVALID,     "Sync bucket range, level or span is out of bounds"},
        {ERR_SYNC_UNAVAILABLE,       "Sync responder does not serve this shard or has no slot"},

        // Internal / resource errors
        {ERR_INTERNAL,              "Internal server error"},
        {ERR_RATE_LIMITED,          "Rate limited; too many requests"},
        {ERR_SYNC_BUSY,             "Sync responder is busy; retry"},
        {ERR_SYNC_DIVERGED,         "Sync diverged: hashes do not match data after three rounds"},
        {ERR_BUCKET_FULL,           "Bucket entry limit reached; submission refused"},
        {ERR_STORE_PAUSED,          "Store is paused for maintenance or disk pressure; retry later"},
    };

    const auto it = messages.find(err);
    if (it != messages.end())
        return it->second;
    char buf[64] = {0};
    snprintf(buf, 63, "unknown error: %u", err);
    return std::string(buf);
}

} // namespace dqvn
