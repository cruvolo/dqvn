// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared QSL model and schema validation for the qsl_v1 wire object.
//
// The qsl_v1 payload has a top-level id, a signed qsl object, a signedBy
// array, an optional advisories array, and an optional updatedAt data
// timestamp.  The qsl object carries each station's transmit band and mode,
// each side's revision, an optional top-level satellite, and explicit
// crossBand/crossMode flags that are present only when true.  Advisories carry
// a reason, parallel resubmit and revision arrays, and their own signedBy
// array.

#ifndef DQVN_QSL_H
#define DQVN_QSL_H

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "Revision.h"
#include "crypto/KeyPair.h"

namespace dqvn
{

    // One entry in a qsl_v1 payload's "signedBy" array (top-level or inside an
    // advisory).
    struct SignedByEntry
    {
        std::string id;
        std::string signature;
        // The signing node's public key fingerprint, naming the node key it
        // published in nodeHello_v1 / nodeDiscoveryResp_v1.
        std::string publicKeyFingerprint;

        nlohmann::json to_json() const;
        static SignedByEntry from_json(const nlohmann::json& j);
    };

    // One side of a QSL: the station's callsign, its transmit band and mode,
    // the submission revision that produced the match, and its awards object.
    // `revision` is in [0, kMaxRevision] (Revision.h).
    struct QslCall
    {
        std::string callsign;
        std::string band;
        std::string mode;
        int64_t revision = 0;
        nlohmann::json awards = nlohmann::json::object();

        nlohmann::json to_json() const;
        static QslCall from_json(const nlohmann::json& j);
    };

    // The signed qsl sub-object.
    struct QslBody
    {
        std::string qsoDateUtc;
        // Absent, null and empty all mean no satellite and are omitted from
        // the canonical form.
        std::optional<std::string> sat;
        bool crossBand = false;
        bool crossMode = false;
        QslCall call1;
        QslCall call2;

        nlohmann::json to_json() const;
        static QslBody from_json(const nlohmann::json& j);
    };

    // The advisory object: a stable reason token, the callsigns that should
    // resubmit, and the parallel revisions that conflicted.  Each revision is
    // in [0, kMaxRevision] (Revision.h).
    struct QslAdvisory
    {
        std::string reason;
        std::vector<std::string> resubmit;
        std::vector<int64_t> revision;

        nlohmann::json to_json() const;
        static QslAdvisory from_json(const nlohmann::json& j);
    };

    // One advisory entry: the advisory and its own signature set.
    struct QslAdvisoryEntry
    {
        QslAdvisory advisory;
        std::vector<SignedByEntry> signedBy;

        nlohmann::json to_json() const;
    };

    // Typed schema validation failure reasons for qsl_v1 and its qsl object.
    enum class QslValidationReason
    {
        ok = 0,
        missing_field,
        unknown_field,
        wrong_type,
        invalid_value,
        invalid_id,
        invalid_date,
        invalid_callsign,
        callsign_order,
        invalid_band,
        invalid_mode,
        invalid_revision,
        invalid_updated_at,
        invalid_awards,
        invalid_sat,
        cross_flag_false,
        cross_flag_mismatch,
        signed_by_empty,
        invalid_signer_id,
        invalid_signature,
        invalid_fingerprint,
        advisory_reason_invalid,
        advisory_resubmit_empty,
        advisory_length_mismatch,
        advisory_callsign_not_member,
        advisory_callsign_duplicate,
        advisory_revision_mismatch,
        advisory_signed_by_empty
    };

    // Stable lowercase token for a validation reason, for logs and tests.
    const char* qsl_validation_reason_name(QslValidationReason reason);

    // The result of validating a qsl_v1 payload or qsl body.  `path` names the
    // failing field (for example "qsl.call1.band") and `detail` explains the
    // failure.  `ok()` is true only for reason == ok.
    struct QslValidationResult
    {
        QslValidationReason reason = QslValidationReason::ok;
        std::string path;
        std::string detail;

        bool ok() const noexcept { return reason == QslValidationReason::ok; }
        // Empty when ok; otherwise "<reason>: <path>: <detail>".
        std::string message() const;
    };

    // Validate a complete decoded qsl_v1 payload JSON object against the wire
    // schema: required fields, types, normalized content, cross-flag
    // consistency, callsign membership, advisory array lengths, optional
    // top-level updatedAt, and that the top-level id equals the computed qsl
    // record id.  When require_updated_at is true (node-to-client delivery),
    // updatedAt is required.  Signature verification is separate and is not
    // performed here.
    QslValidationResult validate_qsl_payload_json(const nlohmann::json& payload,
                                                  bool require_updated_at = false);

    // Validate only the qsl sub-object (the object the id and node signatures
    // cover).
    QslValidationResult validate_qsl_body_json(const nlohmann::json& qsl);

    // The ASCII domain prefix hashed with the canonical qsl bytes for the QSL
    // record id.
    extern const char* const kQslIdDomain;

    // Canonical qsl bytes: compact alphabetical UTF-8 JSON with no whitespace.
    // Null, missing and empty `sat` are omitted.  Present false cross flags and
    // floating-point values in awards are rejected, as are other schema errors.
    // Throws std::invalid_argument for an invalid qsl object.
    std::string canonical_qsl_bytes(const QslBody& qsl);
    std::string canonical_qsl_bytes(const nlohmann::json& qsl);

    // The QSL record id: SHA-256 of "dqvn-qsl-v1|" followed by canonical qsl
    // bytes.  `bytes` is the 32-byte digest; `wire` is the URL-safe base64
    // rendering used in qsl_v1.id; `hex` is the lowercase hexadecimal rendering
    // used in local qslRecordId fields and paths.
    struct QslRecordId
    {
        std::array<uint8_t, 32> bytes{};
        std::string wire;
        std::string hex;
    };

    QslRecordId qsl_record_id(const QslBody& qsl);
    QslRecordId qsl_record_id(const nlohmann::json& qsl);

    // True when `wire_id` equals the URL-safe base64 rendering of the computed
    // qsl record id.  Throws std::invalid_argument for an invalid qsl object.
    bool qsl_wire_id_matches(const std::string& wire_id, const QslBody& qsl);
    bool qsl_wire_id_matches(const std::string& wire_id, const nlohmann::json& qsl);

    // Canonical advisory bytes: compact alphabetical UTF-8 JSON of the advisory
    // object (reason, resubmit, revision) with no whitespace.  Signatures are
    // excluded: an advisory entry's signedBy array is not part of its identity.
    // The json overload rejects unknown fields and accepts only the advisory
    // fields.  Throws std::invalid_argument for an invalid advisory object.
    std::string canonical_advisory_bytes(const QslAdvisory& advisory);
    std::string canonical_advisory_bytes(const QslAdvisoryEntry& entry);
    std::string canonical_advisory_bytes(const nlohmann::json& advisory);

    // Lowercase hex SHA-256 of canonical advisory bytes.  This is the advisory
    // identity used for deduplication and gossip suppression.
    std::string advisory_digest(const QslAdvisory& advisory);
    std::string advisory_digest(const QslAdvisoryEntry& entry);
    std::string advisory_digest(const nlohmann::json& advisory);

    // Verify a node signature over the exact bytes of the qsl sub-object as
    // transmitted in the wire message (no prefix, no re-canonicalization).
    // The vector overload requires exactly 96 bytes (the P-384 P1363 r || s
    // form) and returns false for any other length.  The string signature
    // overload decodes wire base64 and returns false for malformed base64 or a
    // wrong-length signature.
    bool verify_qsl_signature(const std::string& raw_qsl,
                              const crypto::KeyPair& node_public_key,
                              const std::vector<uint8_t>& signature);
    bool verify_qsl_signature(const std::string& raw_qsl,
                              const crypto::KeyPair& node_public_key,
                              const std::string& signature_b64);

    // Verify a node advisory signature over
    // wire_qsl_id + "|" + canonical_advisory_bytes(advisory), with no domain
    // prefix.  `wire_qsl_id` is the top-level qsl_v1.id URL-safe base64 string.
    // The vector overload requires exactly 96 bytes (P-384 P1363 r || s) and
    // returns false for any other length; the string overload additionally
    // returns false for malformed base64.
    bool verify_advisory_signature(const std::string& wire_qsl_id,
                                   const QslAdvisory& advisory,
                                   const crypto::KeyPair& node_public_key,
                                   const std::vector<uint8_t>& signature);
    bool verify_advisory_signature(const std::string& wire_qsl_id,
                                   const QslAdvisory& advisory,
                                   const crypto::KeyPair& node_public_key,
                                   const std::string& signature_b64);
    bool verify_advisory_signature(const std::string& wire_qsl_id,
                                   const nlohmann::json& advisory,
                                   const crypto::KeyPair& node_public_key,
                                   const std::string& signature_b64);

    // Extract the exact raw bytes of the top-level "qsl" member value from a
    // valid payload JSON string, preserving key order and whitespace for
    // signature verification.  Throws std::invalid_argument when the payload
    // is not a JSON object or has no qsl member.
    std::string extract_qsl_raw_json(const std::string& payload_json);

}
#endif // DQVN_QSL_H
