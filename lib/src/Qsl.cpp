// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Qsl.h"

#include <cstdint>
#include <initializer_list>
#include <limits>
#include <string>
#include <vector>

#include "Base64.h"
#include "Identity.h"
#include "ProtocolErrors.h"
#include "Qso.h"
#include "crypto/KeyPair.h"

namespace dqvn
{

namespace
{

QslValidationResult
ok_result()
{
    return QslValidationResult();
}

QslValidationResult
fail(QslValidationReason reason, const std::string& path, const std::string& detail)
{
    QslValidationResult result;
    result.reason = reason;
    result.path = path;
    result.detail = detail;
    return result;
}

bool
key_allowed(const std::string& key, std::initializer_list<const char*> allowed)
{
    for (const char* name : allowed) {
        if (key == name)
            return true;
    }
    return false;
}

// Reject any floating-point value anywhere in an awards object.  Awards are
// extensible: keys and values are otherwise unrestricted.
bool
find_float(const nlohmann::json& value, const std::string& path, std::string& bad_path)
{
    if (value.is_number_float()) {
        bad_path = path;
        return true;
    }
    if (value.is_object()) {
        for (auto it = value.begin(); it != value.end(); ++it) {
            const std::string child = path.empty() ? it.key() : path + "." + it.key();
            if (find_float(it.value(), child, bad_path))
                return true;
        }
    } else if (value.is_array()) {
        for (std::size_t i = 0; i < value.size(); ++i) {
            const std::string child = path + "[" + std::to_string(i) + "]";
            if (find_float(value[i], child, bad_path))
                return true;
        }
    }
    return false;
}

// Validate one call object.  On success fills `callsign` and `revision` for
// the advisory membership and revision checks.
QslValidationResult
validate_call(const nlohmann::json& call,
              const std::string& path,
              std::string& callsign,
              int64_t& revision)
{
    if (!call.is_object())
        return fail(QslValidationReason::wrong_type, path, "call must be a JSON object");

    for (auto it = call.begin(); it != call.end(); ++it) {
        if (!key_allowed(it.key(), {"callsign", "band", "mode", "revision", "awards"})) {
            return fail(QslValidationReason::unknown_field, path + "." + it.key(),
                        "unknown field \"" + it.key() + "\"");
        }
    }

    const char* const required[] = {"callsign", "band", "mode", "revision", "awards"};
    for (const char* field : required) {
        if (call.find(field) == call.end())
            return fail(QslValidationReason::missing_field, path + "." + field,
                        std::string("missing required field \"") + field + "\"");
    }

    const nlohmann::json& call_value = call.at("callsign");
    if (!call_value.is_string()) {
        return fail(QslValidationReason::wrong_type, path + ".callsign",
                    "callsign must be a string");
    }
    callsign = call_value.get<std::string>();
    if (!is_valid_canonical_callsign(callsign)) {
        return fail(QslValidationReason::invalid_callsign, path + ".callsign",
                    "callsign must be a normalized valid callsign");
    }

    const nlohmann::json& band_value = call.at("band");
    if (!band_value.is_string())
        return fail(QslValidationReason::wrong_type, path + ".band", "band must be a string");
    if (!is_valid_canonical_band(band_value.get<std::string>())) {
        return fail(QslValidationReason::invalid_band, path + ".band",
                    "band must be a canonical ADIF band value");
    }

    const nlohmann::json& mode_value = call.at("mode");
    if (!mode_value.is_string())
        return fail(QslValidationReason::wrong_type, path + ".mode", "mode must be a string");
    if (!is_valid_canonical_mode(mode_value.get<std::string>())) {
        return fail(QslValidationReason::invalid_mode, path + ".mode",
                    "mode must be a canonical ADIF mode value");
    }

    const nlohmann::json& rev_value = call.at("revision");
    if (!rev_value.is_number_integer()) {
        return fail(QslValidationReason::wrong_type, path + ".revision",
                    "revision must be an integer");
    }
    if (rev_value.is_number_unsigned()) {
        const uint64_t v = rev_value.get<uint64_t>();
        if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            return fail(QslValidationReason::invalid_revision, path + ".revision",
                        "revision is out of range");
        }
        revision = static_cast<int64_t>(v);
    } else {
        revision = rev_value.get<int64_t>();
    }
    if (revision < 0) {
        return fail(QslValidationReason::invalid_revision, path + ".revision",
                    "revision must not be negative");
    }

    const nlohmann::json& awards_value = call.at("awards");
    if (!awards_value.is_object()) {
        return fail(QslValidationReason::invalid_awards, path + ".awards",
                    "awards must be a JSON object");
    }
    std::string bad_path;
    if (find_float(awards_value, path + ".awards", bad_path)) {
        return fail(QslValidationReason::invalid_awards, bad_path,
                    "awards must not contain floating-point values; use a string");
    }

    return ok_result();
}

QslValidationResult
validate_qsl_body_impl(const nlohmann::json& qsl,
                       const std::string& path,
                       std::string& call1_callsign,
                       std::string& call2_callsign,
                       int64_t& call1_revision,
                       int64_t& call2_revision)
{
    if (!qsl.is_object())
        return fail(QslValidationReason::wrong_type, path, "qsl must be a JSON object");

    for (auto it = qsl.begin(); it != qsl.end(); ++it) {
        if (!key_allowed(it.key(), {"qsoDateUtc", "sat", "crossBand", "crossMode", "call1", "call2"})) {
            return fail(QslValidationReason::unknown_field, path + "." + it.key(),
                        "unknown field \"" + it.key() + "\"");
        }
    }

    const char* const required[] = {"qsoDateUtc", "call1", "call2"};
    for (const char* field : required) {
        if (qsl.find(field) == qsl.end())
            return fail(QslValidationReason::missing_field, path + "." + field,
                        std::string("missing required field \"") + field + "\"");
    }

    const nlohmann::json& date_value = qsl.at("qsoDateUtc");
    if (!date_value.is_string()) {
        return fail(QslValidationReason::wrong_type, path + ".qsoDateUtc",
                    "qsoDateUtc must be a string");
    }
    const std::string date = date_value.get<std::string>();
    bool date_ok = date.size() == 10 && date[4] == '-' && date[7] == '-';
    if (date_ok) {
        for (std::size_t i = 0; i < date.size(); ++i) {
            if (i == 4 || i == 7)
                continue;
            if (date[i] < '0' || date[i] > '9') {
                date_ok = false;
                break;
            }
        }
    }
    if (date_ok) {
        const int month = (date[5] - '0') * 10 + (date[6] - '0');
        const int day = (date[8] - '0') * 10 + (date[9] - '0');
        date_ok = month >= 1 && month <= 12 && day >= 1 && day <= 31;
    }
    if (!date_ok) {
        return fail(QslValidationReason::invalid_date, path + ".qsoDateUtc",
                    "qsoDateUtc must be a YYYY-MM-DD date");
    }

    QslValidationResult call1_result = validate_call(qsl.at("call1"), path + ".call1",
                                                     call1_callsign, call1_revision);
    if (!call1_result.ok())
        return call1_result;
    QslValidationResult call2_result = validate_call(qsl.at("call2"), path + ".call2",
                                                     call2_callsign, call2_revision);
    if (!call2_result.ok())
        return call2_result;

    if (call1_callsign == call2_callsign || !(call1_callsign < call2_callsign)) {
        return fail(QslValidationReason::callsign_order, path + ".call1.callsign",
                    "call1.callsign must be distinct from and sort before call2.callsign");
    }

    if (qsl.find("sat") != qsl.end() && !qsl.at("sat").is_null()) {
        const nlohmann::json& sat_value = qsl.at("sat");
        if (!sat_value.is_string()) {
            return fail(QslValidationReason::wrong_type, path + ".sat",
                        "sat must be a string, null or absent");
        }
        const std::string sat = sat_value.get<std::string>();
        if (!sat.empty() && !is_valid_canonical_satellite(sat)) {
            return fail(QslValidationReason::invalid_sat, path + ".sat",
                        "sat must be a canonical satellite name (A-Z and 0-9)");
        }
    }

    bool cross_band = false;
    if (qsl.find("crossBand") != qsl.end()) {
        const nlohmann::json& flag = qsl.at("crossBand");
        if (!flag.is_boolean()) {
            return fail(QslValidationReason::wrong_type, path + ".crossBand",
                        "crossBand must be a boolean");
        }
        if (!flag.get<bool>()) {
            return fail(QslValidationReason::cross_flag_false, path + ".crossBand",
                        "crossBand must be omitted when false");
        }
        cross_band = true;
    }
    bool cross_mode = false;
    if (qsl.find("crossMode") != qsl.end()) {
        const nlohmann::json& flag = qsl.at("crossMode");
        if (!flag.is_boolean()) {
            return fail(QslValidationReason::wrong_type, path + ".crossMode",
                        "crossMode must be a boolean");
        }
        if (!flag.get<bool>()) {
            return fail(QslValidationReason::cross_flag_false, path + ".crossMode",
                        "crossMode must be omitted when false");
        }
        cross_mode = true;
    }

    const std::string band1 = qsl.at("call1").at("band").get<std::string>();
    const std::string band2 = qsl.at("call2").at("band").get<std::string>();
    const std::string mode1 = qsl.at("call1").at("mode").get<std::string>();
    const std::string mode2 = qsl.at("call2").at("mode").get<std::string>();
    if (cross_band != (band1 != band2)) {
        return fail(QslValidationReason::cross_flag_mismatch, path + ".crossBand",
                    cross_band ? "crossBand is true but both calls use the same band"
                               : "bands differ but crossBand is absent");
    }
    if (cross_mode != (mode1 != mode2)) {
        return fail(QslValidationReason::cross_flag_mismatch, path + ".crossMode",
                    cross_mode ? "crossMode is true but both calls use the same mode"
                               : "modes differ but crossMode is absent");
    }

    return ok_result();
}

QslValidationResult
validate_signed_by_array(const nlohmann::json& arr,
                         const std::string& path,
                         QslValidationReason empty_reason)
{
    if (!arr.is_array())
        return fail(QslValidationReason::wrong_type, path, "signedBy must be an array");
    if (arr.empty())
        return fail(empty_reason, path, "signedBy array is empty");

    for (std::size_t i = 0; i < arr.size(); ++i) {
        const std::string entry_path = path + "[" + std::to_string(i) + "]";
        const nlohmann::json& entry = arr[i];
        if (!entry.is_object())
            return fail(QslValidationReason::wrong_type, entry_path,
                        "signedBy entry must be a JSON object");

        for (auto it = entry.begin(); it != entry.end(); ++it) {
            if (!key_allowed(it.key(), {"id", "signature", "publicKeyFingerprint"})) {
                return fail(QslValidationReason::unknown_field, entry_path + "." + it.key(),
                            "unknown field \"" + it.key() + "\"");
            }
        }
        const char* const required[] = {"id", "signature", "publicKeyFingerprint"};
        for (const char* field : required) {
            if (entry.find(field) == entry.end())
                return fail(QslValidationReason::missing_field, entry_path + "." + field,
                            std::string("missing required field \"") + field + "\"");
        }

        const nlohmann::json& id_value = entry.at("id");
        if (!id_value.is_string())
            return fail(QslValidationReason::wrong_type, entry_path + ".id", "id must be a string");
        if (!is_valid_node_id(id_value.get<std::string>())) {
            return fail(QslValidationReason::invalid_signer_id, entry_path + ".id",
                        "signedBy id must be a valid node id (N_...)");
        }

        const nlohmann::json& sig_value = entry.at("signature");
        if (!sig_value.is_string()) {
            return fail(QslValidationReason::wrong_type, entry_path + ".signature",
                        "signature must be a string");
        }
        if (sig_value.get<std::string>().empty()) {
            return fail(QslValidationReason::invalid_signature, entry_path + ".signature",
                        "signature must not be empty");
        }

        const nlohmann::json& fp_value = entry.at("publicKeyFingerprint");
        if (!fp_value.is_string()) {
            return fail(QslValidationReason::wrong_type, entry_path + ".publicKeyFingerprint",
                        "publicKeyFingerprint must be a string");
        }
        try {
            crypto::KeyPair::fingerprint_bytes_from_wire(fp_value.get<std::string>());
        } catch (const std::exception& e) {
            return fail(QslValidationReason::invalid_fingerprint,
                        entry_path + ".publicKeyFingerprint",
                        std::string("publicKeyFingerprint is not valid: ") + e.what());
        }
    }

    return ok_result();
}

QslValidationResult
validate_advisory(const nlohmann::json& advisory,
                  const std::string& path,
                  const std::string& call1_callsign,
                  const std::string& call2_callsign,
                  int64_t call1_revision,
                  int64_t call2_revision)
{
    if (!advisory.is_object())
        return fail(QslValidationReason::wrong_type, path, "advisory must be a JSON object");

    for (auto it = advisory.begin(); it != advisory.end(); ++it) {
        if (!key_allowed(it.key(), {"reason", "resubmit", "revision"})) {
            return fail(QslValidationReason::unknown_field, path + "." + it.key(),
                        "unknown field \"" + it.key() + "\"");
        }
    }
    const char* const required[] = {"reason", "resubmit", "revision"};
    for (const char* field : required) {
        if (advisory.find(field) == advisory.end())
            return fail(QslValidationReason::missing_field, path + "." + field,
                        std::string("missing required field \"") + field + "\"");
    }

    const nlohmann::json& reason_value = advisory.at("reason");
    if (!reason_value.is_string()) {
        return fail(QslValidationReason::wrong_type, path + ".reason", "reason must be a string");
    }
    if (reason_value.get<std::string>().empty()) {
        return fail(QslValidationReason::advisory_reason_invalid, path + ".reason",
                    "reason must not be empty");
    }

    const nlohmann::json& resubmit_value = advisory.at("resubmit");
    if (!resubmit_value.is_array())
        return fail(QslValidationReason::wrong_type, path + ".resubmit", "resubmit must be an array");
    if (resubmit_value.empty()) {
        return fail(QslValidationReason::advisory_resubmit_empty, path + ".resubmit",
                    "resubmit must not be empty");
    }

    const nlohmann::json& revision_value = advisory.at("revision");
    if (!revision_value.is_array()) {
        return fail(QslValidationReason::wrong_type, path + ".revision",
                    "revision must be an array");
    }
    if (revision_value.size() != resubmit_value.size()) {
        return fail(QslValidationReason::advisory_length_mismatch, path + ".revision",
                    "revision array length must equal resubmit array length");
    }

    std::vector<std::string> callsigns;
    callsigns.reserve(resubmit_value.size());
    for (std::size_t i = 0; i < resubmit_value.size(); ++i) {
        const std::string entry_path = path + ".resubmit[" + std::to_string(i) + "]";
        if (!resubmit_value[i].is_string()) {
            return fail(QslValidationReason::wrong_type, entry_path,
                        "resubmit entry must be a string");
        }
        const std::string callsign = resubmit_value[i].get<std::string>();
        if (!is_valid_canonical_callsign(callsign)) {
            return fail(QslValidationReason::invalid_callsign, entry_path,
                        "resubmit entry must be a normalized valid callsign");
        }
        callsigns.push_back(callsign);
    }

    std::vector<int64_t> revisions;
    revisions.reserve(revision_value.size());
    for (std::size_t i = 0; i < revision_value.size(); ++i) {
        const std::string entry_path = path + ".revision[" + std::to_string(i) + "]";
        const nlohmann::json& rev = revision_value[i];
        if (!rev.is_number_integer()) {
            return fail(QslValidationReason::wrong_type, entry_path,
                        "revision entry must be an integer");
        }
        int64_t value = 0;
        if (rev.is_number_unsigned()) {
            const uint64_t v = rev.get<uint64_t>();
            if (v > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                return fail(QslValidationReason::invalid_revision, entry_path,
                            "revision is out of range");
            }
            value = static_cast<int64_t>(v);
        } else {
            value = rev.get<int64_t>();
        }
        if (value < 0) {
            return fail(QslValidationReason::invalid_revision, entry_path,
                        "revision must not be negative");
        }
        revisions.push_back(value);
    }

    for (std::size_t i = 0; i < callsigns.size(); ++i) {
        const std::string& callsign = callsigns[i];
        for (std::size_t j = 0; j < i; ++j) {
            if (callsigns[j] == callsign) {
                return fail(QslValidationReason::advisory_callsign_duplicate,
                            path + ".resubmit[" + std::to_string(i) + "]",
                            "resubmit callsign \"" + callsign + "\" is repeated");
            }
        }
        int64_t expected = 0;
        if (callsign == call1_callsign) {
            expected = call1_revision;
        } else if (callsign == call2_callsign) {
            expected = call2_revision;
        } else {
            return fail(QslValidationReason::advisory_callsign_not_member,
                        path + ".resubmit[" + std::to_string(i) + "]",
                        "resubmit callsign \"" + callsign + "\" is not in qsl.call1 or qsl.call2");
        }
        if (revisions[i] != expected) {
            return fail(QslValidationReason::advisory_revision_mismatch,
                        path + ".revision[" + std::to_string(i) + "]",
                        "revision does not match the qsl revision for \"" + callsign + "\"");
        }
    }

    return ok_result();
}

} // namespace

// ---------------------------------------------------------------------------
// SignedByEntry and QSL model serialization
// ---------------------------------------------------------------------------

nlohmann::json
SignedByEntry::to_json() const
{
    nlohmann::json j;
    j["id"] = id;
    j["signature"] = signature;
    j["publicKeyFingerprint"] = publicKeyFingerprint;
    return j;
}

SignedByEntry
SignedByEntry::from_json(const nlohmann::json& j)
{
    SignedByEntry e;
    try {
        e.id = j.at("id").get<std::string>();
        e.signature = j.at("signature").get<std::string>();
        e.publicKeyFingerprint = j.at("publicKeyFingerprint").get<std::string>();
    } catch (const nlohmann::json::type_error& ex) {
        throw ProtocolException(ERR_BAD_FIELD,
                                std::string("qsl_v1 signedBy entry bad field: ") + ex.what());
    } catch (const nlohmann::json::exception& ex) {
        throw ProtocolException(ERR_BAD_PAYLOAD_JSON,
                                std::string("qsl_v1 signedBy entry: ") + ex.what());
    }
    return e;
}

nlohmann::json
QslCall::to_json() const
{
    nlohmann::json j;
    j["callsign"] = callsign;
    j["band"] = band;
    j["mode"] = mode;
    j["revision"] = revision;
    j["awards"] = awards;
    return j;
}

nlohmann::json
QslBody::to_json() const
{
    nlohmann::json j;
    j["qsoDateUtc"] = qsoDateUtc;
    if (sat && !sat->empty())
        j["sat"] = *sat;
    if (crossBand)
        j["crossBand"] = true;
    if (crossMode)
        j["crossMode"] = true;
    j["call1"] = call1.to_json();
    j["call2"] = call2.to_json();
    return j;
}

nlohmann::json
QslAdvisory::to_json() const
{
    nlohmann::json j;
    j["reason"] = reason;
    j["resubmit"] = resubmit;
    j["revision"] = revision;
    return j;
}

nlohmann::json
QslAdvisoryEntry::to_json() const
{
    nlohmann::json j;
    j["advisory"] = advisory.to_json();
    nlohmann::json arr = nlohmann::json::array();
    for (const SignedByEntry& entry : signedBy)
        arr.push_back(entry.to_json());
    j["signedBy"] = arr;
    return j;
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

const char*
qsl_validation_reason_name(QslValidationReason reason)
{
    switch (reason) {
        case QslValidationReason::ok: return "ok";
        case QslValidationReason::missing_field: return "missing_field";
        case QslValidationReason::unknown_field: return "unknown_field";
        case QslValidationReason::wrong_type: return "wrong_type";
        case QslValidationReason::invalid_value: return "invalid_value";
        case QslValidationReason::invalid_id: return "invalid_id";
        case QslValidationReason::invalid_date: return "invalid_date";
        case QslValidationReason::invalid_callsign: return "invalid_callsign";
        case QslValidationReason::callsign_order: return "callsign_order";
        case QslValidationReason::invalid_band: return "invalid_band";
        case QslValidationReason::invalid_mode: return "invalid_mode";
        case QslValidationReason::invalid_revision: return "invalid_revision";
        case QslValidationReason::invalid_awards: return "invalid_awards";
        case QslValidationReason::invalid_sat: return "invalid_sat";
        case QslValidationReason::cross_flag_false: return "cross_flag_false";
        case QslValidationReason::cross_flag_mismatch: return "cross_flag_mismatch";
        case QslValidationReason::signed_by_empty: return "signed_by_empty";
        case QslValidationReason::invalid_signer_id: return "invalid_signer_id";
        case QslValidationReason::invalid_signature: return "invalid_signature";
        case QslValidationReason::invalid_fingerprint: return "invalid_fingerprint";
        case QslValidationReason::advisory_reason_invalid: return "advisory_reason_invalid";
        case QslValidationReason::advisory_resubmit_empty: return "advisory_resubmit_empty";
        case QslValidationReason::advisory_length_mismatch: return "advisory_length_mismatch";
        case QslValidationReason::advisory_callsign_not_member: return "advisory_callsign_not_member";
        case QslValidationReason::advisory_callsign_duplicate: return "advisory_callsign_duplicate";
        case QslValidationReason::advisory_revision_mismatch: return "advisory_revision_mismatch";
        case QslValidationReason::advisory_signed_by_empty: return "advisory_signed_by_empty";
    }
    return "unknown";
}

std::string
QslValidationResult::message() const
{
    if (ok())
        return std::string();
    std::string text = qsl_validation_reason_name(reason);
    if (!path.empty())
        text += ": " + path;
    if (!detail.empty())
        text += ": " + detail;
    return text;
}

QslValidationResult
validate_qsl_body_json(const nlohmann::json& qsl)
{
    std::string call1_callsign;
    std::string call2_callsign;
    int64_t call1_revision = 0;
    int64_t call2_revision = 0;
    return validate_qsl_body_impl(qsl, "qsl", call1_callsign, call2_callsign,
                                  call1_revision, call2_revision);
}

QslValidationResult
validate_qsl_payload_json(const nlohmann::json& payload)
{
    if (!payload.is_object()) {
        return fail(QslValidationReason::wrong_type, "qsl_v1",
                    "payload must be a JSON object");
    }

    for (auto it = payload.begin(); it != payload.end(); ++it) {
        if (!key_allowed(it.key(), {"id", "qsl", "signedBy", "advisories"})) {
            return fail(QslValidationReason::unknown_field, it.key(),
                        "unknown field \"" + it.key() + "\" in qsl_v1 payload");
        }
    }

    const char* const required[] = {"id", "qsl", "signedBy"};
    for (const char* field : required) {
        if (payload.find(field) == payload.end())
            return fail(QslValidationReason::missing_field, field,
                        std::string("missing required field \"") + field + "\"");
    }

    const nlohmann::json& id_value = payload.at("id");
    if (!id_value.is_string())
        return fail(QslValidationReason::wrong_type, "id", "id must be a string");
    const std::string id = id_value.get<std::string>();
    if (id.empty())
        return fail(QslValidationReason::invalid_id, "id", "id must not be empty");
    try {
        const std::vector<uint8_t> id_bytes = Base64::decode(id);
        if (id_bytes.size() != 32) {
            return fail(QslValidationReason::invalid_id, "id",
                        "id must decode to 32 bytes, got " + std::to_string(id_bytes.size()));
        }
    } catch (const std::exception& e) {
        return fail(QslValidationReason::invalid_id, "id",
                    std::string("id is not valid base64: ") + e.what());
    }

    const nlohmann::json& qsl_value = payload.at("qsl");
    if (!qsl_value.is_object())
        return fail(QslValidationReason::wrong_type, "qsl", "qsl must be a JSON object");
    std::string call1_callsign;
    std::string call2_callsign;
    int64_t call1_revision = 0;
    int64_t call2_revision = 0;
    QslValidationResult body_result = validate_qsl_body_impl(
        qsl_value, "qsl", call1_callsign, call2_callsign, call1_revision, call2_revision);
    if (!body_result.ok())
        return body_result;

    QslValidationResult signed_result = validate_signed_by_array(
        payload.at("signedBy"), "signedBy", QslValidationReason::signed_by_empty);
    if (!signed_result.ok())
        return signed_result;

    const auto advisories_it = payload.find("advisories");
    if (advisories_it != payload.end()) {
        if (!advisories_it->is_array()) {
            return fail(QslValidationReason::wrong_type, "advisories",
                        "advisories must be an array");
        }
        for (std::size_t i = 0; i < advisories_it->size(); ++i) {
            const std::string path = "advisories[" + std::to_string(i) + "]";
            const nlohmann::json& entry = (*advisories_it)[i];
            if (!entry.is_object())
                return fail(QslValidationReason::wrong_type, path,
                            "advisory entry must be a JSON object");
            for (auto it = entry.begin(); it != entry.end(); ++it) {
                if (!key_allowed(it.key(), {"advisory", "signedBy"})) {
                    return fail(QslValidationReason::unknown_field, path + "." + it.key(),
                                "unknown field \"" + it.key() + "\"");
                }
            }
            const char* const advisory_required[] = {"advisory", "signedBy"};
            for (const char* field : advisory_required) {
                if (entry.find(field) == entry.end())
                    return fail(QslValidationReason::missing_field, path + "." + field,
                                std::string("missing required field \"") + field + "\"");
            }
            QslValidationResult advisory_result = validate_advisory(
                entry.at("advisory"), path + ".advisory",
                call1_callsign, call2_callsign, call1_revision, call2_revision);
            if (!advisory_result.ok())
                return advisory_result;
            QslValidationResult advisory_signed_result = validate_signed_by_array(
                entry.at("signedBy"), path + ".signedBy",
                QslValidationReason::advisory_signed_by_empty);
            if (!advisory_signed_result.ok())
                return advisory_signed_result;
        }
    }

    return ok_result();
}

} // namespace dqvn
