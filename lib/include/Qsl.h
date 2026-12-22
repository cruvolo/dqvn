// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared QSL model and schema validation for the qsl_v1 wire object.
//
// The qsl_v1 payload has a top-level id, a signed qsl object, a signedBy
// array, and an optional advisories array.  The qsl object carries each
// station's transmit band and mode, each side's revision, an optional
// top-level satellite, and explicit crossBand/crossMode flags that are present
// only when true.  Advisories carry a reason, parallel resubmit and revision
// arrays, and their own signedBy array.

#ifndef DQVN_QSL_H
#define DQVN_QSL_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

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
    struct QslCall
    {
        std::string callsign;
        std::string band;
        std::string mode;
        int64_t revision = 0;
        nlohmann::json awards = nlohmann::json::object();

        nlohmann::json to_json() const;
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
    };

    // The advisory object: a stable reason token, the callsigns that should
    // resubmit, and the parallel revisions that conflicted.
    struct QslAdvisory
    {
        std::string reason;
        std::vector<std::string> resubmit;
        std::vector<int64_t> revision;

        nlohmann::json to_json() const;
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
    // consistency, callsign membership and advisory array lengths.  The
    // cryptographic id recomputation and signature verification are separate
    // (T49) and are not performed here.
    QslValidationResult validate_qsl_payload_json(const nlohmann::json& payload);

    // Validate only the qsl sub-object (the object the id and node signatures
    // cover).
    QslValidationResult validate_qsl_body_json(const nlohmann::json& qsl);

}
#endif // DQVN_QSL_H
