// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Qsl.h"

#include <cstdint>
#include <initializer_list>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "Identity.h"
#include "JsonParse.h"
#include "ProtocolErrors.h"
#include "Qso.h"
#include "crypto/KeyPair.h"
#include "crypto/Sha256.h"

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
        if (v > static_cast<uint64_t>(kMaxRevision)) {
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
    if (revision > kMaxRevision) {
        return fail(QslValidationReason::invalid_revision, path + ".revision",
                    "revision exceeds the maximum " + std::to_string(kMaxRevision));
    }

    const nlohmann::json& awards_value = call.at("awards");
    if (!awards_value.is_object()) {
        return fail(QslValidationReason::invalid_awards, path + ".awards",
                    "awards must be a JSON object");
    }
    std::string bad_path;
    if (find_float_in_json(awards_value, path + ".awards", bad_path)) {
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
            if (v > static_cast<uint64_t>(kMaxRevision)) {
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
        if (value > kMaxRevision) {
            return fail(QslValidationReason::invalid_revision, entry_path,
                        "revision exceeds the maximum " + std::to_string(kMaxRevision));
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

namespace
{
QslAdvisory advisory_from_canonical_json(const nlohmann::json& advisory);
} // namespace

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

QslCall
QslCall::from_json(const nlohmann::json& j)
{
    QslCall call;
    call.callsign = j.at("callsign").get<std::string>();
    call.band = j.at("band").get<std::string>();
    call.mode = j.at("mode").get<std::string>();
    const nlohmann::json& rev = j.at("revision");
    if (rev.is_number_unsigned()) {
        const uint64_t v = rev.get<uint64_t>();
        if (v > static_cast<uint64_t>(kMaxRevision)) {
            throw std::invalid_argument(
                "QslCall::from_json: revision " + std::to_string(v)
                + " exceeds the maximum " + std::to_string(kMaxRevision));
        }
        call.revision = static_cast<int64_t>(v);
    } else {
        const int64_t v = rev.get<int64_t>();
        if (v < 0 || v > kMaxRevision) {
            throw std::invalid_argument(
                "QslCall::from_json: revision " + std::to_string(v)
                + " is outside the valid revision range");
        }
        call.revision = v;
    }
    call.awards = j.at("awards");
    return call;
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

QslBody
QslBody::from_json(const nlohmann::json& j)
{
    const QslValidationResult result = validate_qsl_body_json(j);
    if (!result.ok())
        throw std::invalid_argument(std::string("QslBody::from_json: ") + result.message());
    QslBody body;
    body.qsoDateUtc = j.at("qsoDateUtc").get<std::string>();
    const auto sat_it = j.find("sat");
    if (sat_it != j.end() && sat_it->is_string()) {
        const std::string sat = sat_it->get<std::string>();
        if (!sat.empty())
            body.sat = sat;
    }
    body.crossBand = j.contains("crossBand") && j.at("crossBand").get<bool>();
    body.crossMode = j.contains("crossMode") && j.at("crossMode").get<bool>();
    body.call1 = QslCall::from_json(j.at("call1"));
    body.call2 = QslCall::from_json(j.at("call2"));
    return body;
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

QslAdvisory
QslAdvisory::from_json(const nlohmann::json& j)
{
    return advisory_from_canonical_json(j);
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
        case QslValidationReason::invalid_updated_at: return "invalid_updated_at";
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
validate_qsl_payload_json(const nlohmann::json& payload, bool require_updated_at)
{
    if (!payload.is_object()) {
        return fail(QslValidationReason::wrong_type, "qsl_v1",
                    "payload must be a JSON object");
    }

    for (auto it = payload.begin(); it != payload.end(); ++it) {
        if (!key_allowed(it.key(), {"id", "qsl", "signedBy", "advisories", "updatedAt"})) {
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

    const auto updated_it = payload.find("updatedAt");
    if (updated_it == payload.end()) {
        if (require_updated_at) {
            return fail(QslValidationReason::missing_field, "updatedAt",
                        "missing required field \"updatedAt\"");
        }
    } else {
        const nlohmann::json& updated_value = *updated_it;
        if (!updated_value.is_number_integer()) {
            return fail(QslValidationReason::wrong_type, "updatedAt",
                        "updatedAt must be an integer");
        }
        if (updated_value.is_number_unsigned()) {
            const uint64_t value = updated_value.get<uint64_t>();
            if (value > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                return fail(QslValidationReason::invalid_updated_at, "updatedAt",
                            "updatedAt is out of range");
            }
            if (value == 0) {
                return fail(QslValidationReason::invalid_updated_at, "updatedAt",
                            "updatedAt must be positive");
            }
        } else if (updated_value.get<int64_t>() <= 0) {
            return fail(QslValidationReason::invalid_updated_at, "updatedAt",
                        "updatedAt must be positive");
        }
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

    const QslRecordId computed_id = qsl_record_id(qsl_value);
    if (computed_id.wire != id) {
        return fail(QslValidationReason::invalid_id, "id",
                    "id does not equal the computed qsl record id");
    }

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


// ---------------------------------------------------------------------------
// Canonical QSL bytes, record id and signatures (T49)
// ---------------------------------------------------------------------------

const char* const kQslIdDomain = "dqvn-qsl-v1|";

namespace
{

// Advance `pos` past JSON whitespace (space, tab, LF, CR), stopping at the
// first non-whitespace byte or the end of `text`.
void
skip_json_whitespace(const std::string& text, std::size_t& pos)
{
    while (pos < text.size()) {
        const char c = text[pos];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            break;
        ++pos;
    }
}

// Scan one JSON string starting at `pos` (which must point at the opening
// double quote), leaving `pos` immediately after the closing quote.  Escaped
// characters are skipped, including the four hex digits of a \u escape.  Returns
// false when the string is unterminated or malformed.
bool
scan_json_string(const std::string& text, std::size_t& pos)
{
    if (pos >= text.size() || text[pos] != '"')
        return false;
    ++pos;
    while (pos < text.size()) {
        const char c = text[pos++];
        if (c == '"')
            return true;
        if (c == '\\') {
            if (pos >= text.size())
                return false;
            const char esc = text[pos++];
            if (esc == 'u') {
                if (pos + 4 > text.size())
                    return false;
                pos += 4;
            }
        }
    }
    return false;
}

// Scan one complete JSON value starting at `pos`, leaving `pos` just after the
// value.  Handles strings, objects, arrays, true/false/null and numbers, and
// rejects nesting deeper than the configured maximum JSON depth.  The input
// has normally already been parsed by nlohmann; this scanner exists only to
// recover the exact byte span of the value without re-serializing it.  Returns
// false on malformed input.
bool
scan_json_value(const std::string& text, std::size_t& pos, int depth)
{
    skip_json_whitespace(text, pos);
    if (pos >= text.size())
        return false;
    const char c = text[pos];
    if (c == '"')
        return scan_json_string(text, pos);
    if (c == '{' || c == '[') {
        if (static_cast<std::size_t>(depth) >= max_json_depth())
            return false;
        const char close = (c == '{') ? '}' : ']';
        const bool is_object = (c == '{');
        ++pos;
        skip_json_whitespace(text, pos);
        if (pos < text.size() && text[pos] == close) {
            ++pos;
            return true;
        }
        while (pos < text.size()) {
            skip_json_whitespace(text, pos);
            if (is_object) {
                if (!scan_json_string(text, pos))
                    return false;
                skip_json_whitespace(text, pos);
                if (pos >= text.size() || text[pos] != ':')
                    return false;
                ++pos;
                skip_json_whitespace(text, pos);
            }
            if (!scan_json_value(text, pos, depth + 1))
                return false;
            skip_json_whitespace(text, pos);
            if (pos >= text.size())
                return false;
            if (text[pos] == ',') {
                ++pos;
                continue;
            }
            if (text[pos] == close) {
                ++pos;
                return true;
            }
            return false;
        }
        return false;
    }
    if (c == 't' && text.compare(pos, 4, "true") == 0) {
        pos += 4;
        return true;
    }
    if (c == 'f' && text.compare(pos, 5, "false") == 0) {
        pos += 5;
        return true;
    }
    if (c == 'n' && text.compare(pos, 4, "null") == 0) {
        pos += 4;
        return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        while (pos < text.size()) {
            const char n = text[pos];
            if ((n >= '0' && n <= '9') || n == '-' || n == '+' || n == '.'
                || n == 'e' || n == 'E') {
                ++pos;
            } else {
                break;
            }
        }
        return true;
    }
    return false;
}

// Validate and convert a parsed advisory JSON object into the typed
// QslAdvisory used for canonical advisory bytes.  Only the advisory object
// itself is accepted: reason, resubmit and revision are required, unknown
// fields and non-integer/negative revisions are rejected, and resubmit must be
// non-empty with equal-length parallel revision.  Signatures are deliberately
// outside this object and are not part of the advisory identity.
QslAdvisory
advisory_from_canonical_json(const nlohmann::json& advisory)
{
    if (!advisory.is_object())
        throw std::invalid_argument("advisory must be a JSON object");
    for (auto it = advisory.begin(); it != advisory.end(); ++it) {
        if (!key_allowed(it.key(), {"reason", "resubmit", "revision"})) {
            throw std::invalid_argument("advisory has unknown field \"" + it.key() + "\"");
        }
    }
    const char* const required[] = {"reason", "resubmit", "revision"};
    for (const char* field : required) {
        if (advisory.find(field) == advisory.end())
            throw std::invalid_argument(std::string("advisory is missing field \"") + field + "\"");
    }
    QslAdvisory result;
    if (!advisory.at("reason").is_string())
        throw std::invalid_argument("advisory reason must be a string");
    result.reason = advisory.at("reason").get<std::string>();
    if (result.reason.empty())
        throw std::invalid_argument("advisory reason must not be empty");

    const nlohmann::json& resubmit = advisory.at("resubmit");
    if (!resubmit.is_array())
        throw std::invalid_argument("advisory resubmit must be an array");
    if (resubmit.empty())
        throw std::invalid_argument("advisory resubmit must not be empty");
    for (const nlohmann::json& entry : resubmit) {
        if (!entry.is_string())
            throw std::invalid_argument("advisory resubmit entries must be strings");
        result.resubmit.push_back(entry.get<std::string>());
    }

    const nlohmann::json& revision = advisory.at("revision");
    if (!revision.is_array())
        throw std::invalid_argument("advisory revision must be an array");
    if (revision.size() != result.resubmit.size())
        throw std::invalid_argument("advisory revision length must equal resubmit length");
    for (const nlohmann::json& entry : revision) {
        if (!entry.is_number_integer())
            throw std::invalid_argument("advisory revision entries must be integers");
        int64_t value = 0;
        if (entry.is_number_unsigned()) {
            const uint64_t v = entry.get<uint64_t>();
            if (v > static_cast<uint64_t>(kMaxRevision))
                throw std::invalid_argument("advisory revision is out of range");
            value = static_cast<int64_t>(v);
        } else {
            value = entry.get<int64_t>();
        }
        if (value < 0)
            throw std::invalid_argument("advisory revision must not be negative");
        if (value > kMaxRevision)
            throw std::invalid_argument("advisory revision exceeds the maximum "
                                        + std::to_string(kMaxRevision));
        result.revision.push_back(value);
    }
    return result;
}

// Decode a wire base64 signature into `out` and require the 96-byte P-384
// P1363 signature length.  Returns false for invalid base64 or a wrong length;
// callers treat that as a failed signature verification rather than an error.
bool
decode_signature_b64(const std::string& signature_b64, std::vector<uint8_t>& out)
{
    try {
        out = Base64::decode(signature_b64);
    } catch (const std::exception&) {
        return false;
    }
    return out.size() == 96;
}

// Build the exact advisory signature input:
//   wire_qsl_id + "|" + canonical_advisory
// with no domain prefix and no trailing newline.
std::string
signature_input_for_advisory(const std::string& wire_qsl_id,
                             const std::string& canonical_advisory)
{
    std::string input;
    input.reserve(wire_qsl_id.size() + 1 + canonical_advisory.size());
    input += wire_qsl_id;
    input += '|';
    input += canonical_advisory;
    return input;
}

} // namespace

std::string
canonical_qsl_bytes(const QslBody& qsl)
{
    return canonical_qsl_bytes(qsl.to_json());
}

std::string
canonical_qsl_bytes(const nlohmann::json& qsl)
{
    const QslValidationResult result = validate_qsl_body_json(qsl);
    if (!result.ok())
        throw std::invalid_argument(std::string("canonical_qsl_bytes: ") + result.message());
    nlohmann::json canonical = qsl;
    const auto sat_it = canonical.find("sat");
    if (sat_it != canonical.end()) {
        const bool omit_sat = sat_it->is_null()
            || (sat_it->is_string() && sat_it->get<std::string>().empty());
        if (omit_sat)
            canonical.erase(sat_it);
    }
    return canonical.dump();
}

QslRecordId
qsl_record_id(const QslBody& qsl)
{
    return qsl_record_id(qsl.to_json());
}

QslRecordId
qsl_record_id(const nlohmann::json& qsl)
{
    const std::string canonical = canonical_qsl_bytes(qsl);
    const std::string input = std::string(kQslIdDomain) + canonical;
    const std::vector<uint8_t> input_bytes = Bytes::from_string(input);
    const std::vector<uint8_t> digest = crypto::Sha256::hash(input_bytes);
    QslRecordId result;
    for (std::size_t i = 0; i < result.bytes.size(); ++i)
        result.bytes[i] = digest[i];
    result.wire = Base64::encode_urlsafe(digest);
    result.hex = Bytes::to_hex(digest);
    return result;
}

bool
qsl_wire_id_matches(const std::string& wire_id, const QslBody& qsl)
{
    return qsl_wire_id_matches(wire_id, qsl.to_json());
}

bool
qsl_wire_id_matches(const std::string& wire_id, const nlohmann::json& qsl)
{
    return wire_id == qsl_record_id(qsl).wire;
}

std::string
canonical_advisory_bytes(const QslAdvisory& advisory)
{
    if (advisory.reason.empty())
        throw std::invalid_argument("canonical_advisory_bytes: advisory reason is empty");
    if (advisory.resubmit.empty())
        throw std::invalid_argument("canonical_advisory_bytes: advisory resubmit is empty");
    if (advisory.resubmit.size() != advisory.revision.size())
        throw std::invalid_argument("canonical_advisory_bytes: resubmit and revision lengths differ");
    for (const int64_t rev : advisory.revision) {
        if (rev < 0)
            throw std::invalid_argument("canonical_advisory_bytes: revision is negative");
    }
    return advisory.to_json().dump();
}

std::string
canonical_advisory_bytes(const QslAdvisoryEntry& entry)
{
    return canonical_advisory_bytes(entry.advisory);
}

std::string
canonical_advisory_bytes(const nlohmann::json& advisory)
{
    return canonical_advisory_bytes(advisory_from_canonical_json(advisory));
}

std::string
advisory_digest(const QslAdvisory& advisory)
{
    const std::string canonical = canonical_advisory_bytes(advisory);
    return Bytes::to_hex(crypto::Sha256::hash(Bytes::from_string(canonical)));
}

std::string
advisory_digest(const QslAdvisoryEntry& entry)
{
    return advisory_digest(entry.advisory);
}

std::string
advisory_digest(const nlohmann::json& advisory)
{
    return Bytes::to_hex(crypto::Sha256::hash(
        Bytes::from_string(canonical_advisory_bytes(advisory))));
}

bool
verify_qsl_signature(const std::string& raw_qsl,
                     const crypto::KeyPair& node_public_key,
                     const std::vector<uint8_t>& signature)
{
    if (signature.size() != 96)
        return false;
    return node_public_key.verify(signature, Bytes::from_string(raw_qsl));
}

bool
verify_qsl_signature(const std::string& raw_qsl,
                     const crypto::KeyPair& node_public_key,
                     const std::string& signature_b64)
{
    std::vector<uint8_t> signature;
    if (!decode_signature_b64(signature_b64, signature))
        return false;
    return verify_qsl_signature(raw_qsl, node_public_key, signature);
}

bool
verify_advisory_signature(const std::string& wire_qsl_id,
                          const QslAdvisory& advisory,
                          const crypto::KeyPair& node_public_key,
                          const std::vector<uint8_t>& signature)
{
    if (signature.size() != 96)
        return false;
    const std::string input = signature_input_for_advisory(
        wire_qsl_id, canonical_advisory_bytes(advisory));
    return node_public_key.verify(signature, Bytes::from_string(input));
}

bool
verify_advisory_signature(const std::string& wire_qsl_id,
                          const QslAdvisory& advisory,
                          const crypto::KeyPair& node_public_key,
                          const std::string& signature_b64)
{
    std::vector<uint8_t> signature;
    if (!decode_signature_b64(signature_b64, signature))
        return false;
    return verify_advisory_signature(wire_qsl_id, advisory, node_public_key, signature);
}

bool
verify_advisory_signature(const std::string& wire_qsl_id,
                          const nlohmann::json& advisory,
                          const crypto::KeyPair& node_public_key,
                          const std::string& signature_b64)
{
    std::vector<uint8_t> signature;
    if (!decode_signature_b64(signature_b64, signature))
        return false;
    const std::string input = signature_input_for_advisory(
        wire_qsl_id, canonical_advisory_bytes(advisory));
    return node_public_key.verify(signature, Bytes::from_string(input));
}

// Walk the top-level members of `payload_json` and return the exact source
// substring of the "qsl" member's value, preserving the original key order,
// whitespace and escaping.  The member name is decoded so an escaped spelling
// such as "q\u0073l" still finds the qsl value.  Throws std::invalid_argument
// when the payload is not an object, is malformed, or has no qsl member; the
// caller has normally already parsed and validated the payload.
std::string
extract_qsl_raw_json(const std::string& payload_json)
{
    std::size_t pos = 0;
    skip_json_whitespace(payload_json, pos);
    if (pos >= payload_json.size() || payload_json[pos] != '{')
        throw std::invalid_argument("payload is not a JSON object");
    ++pos;
    while (pos < payload_json.size()) {
        skip_json_whitespace(payload_json, pos);
        if (pos >= payload_json.size())
            throw std::invalid_argument("payload object is truncated");
        if (payload_json[pos] == '}')
            break;
        if (payload_json[pos] != '"')
            throw std::invalid_argument("payload object member name is not a string");
        const std::size_t key_start = pos;
        if (!scan_json_string(payload_json, pos))
            throw std::invalid_argument("payload object member name is malformed");
        const std::size_t key_end = pos;
        std::string key;
        try {
            key = parse_json_bounded(
                payload_json.substr(key_start, key_end - key_start)).get<std::string>();
        } catch (const std::exception& e) {
            throw std::invalid_argument(std::string("payload member name is invalid: ") + e.what());
        }
        skip_json_whitespace(payload_json, pos);
        if (pos >= payload_json.size() || payload_json[pos] != ':')
            throw std::invalid_argument("payload object member is missing ':'");
        ++pos;
        skip_json_whitespace(payload_json, pos);
        const std::size_t value_start = pos;
        // The member's value sits inside the payload's top-level object, so
        // start its container count at 1 to match parse_json_bounded()'s root
        // being depth 1.
        if (!scan_json_value(payload_json, pos, 1))
            throw std::invalid_argument("payload object member value is malformed");
        const std::size_t value_end = pos;
        if (key == "qsl")
            return payload_json.substr(value_start, value_end - value_start);
        skip_json_whitespace(payload_json, pos);
        if (pos >= payload_json.size())
            throw std::invalid_argument("payload object is truncated");
        if (payload_json[pos] == ',') {
            ++pos;
            continue;
        }
        if (payload_json[pos] == '}')
            break;
        throw std::invalid_argument("payload object member separator is malformed");
    }
    throw std::invalid_argument("payload has no qsl member");
}

} // namespace dqvn
