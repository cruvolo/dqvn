// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QslValidator.h"

#include "Base64.h"
#include "Bytes.h"
#include "Log.h"
#include "Qso.h"
#include "crypto/AesGcm.h"

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn
{

namespace
{

// Build a typed failure result with its field path and diagnostic detail.
QslPairValidationResult
make_failure(QslPairValidationReason reason,
             const std::string& path,
             const std::string& detail)
{
    QslPairValidationResult result;
    result.reason = reason;
    result.path = path;
    result.detail = detail;
    return result;
}

// Replace `result` with a failure and return false, for helpers that report
// through an out-parameter.
bool
fail(QslPairValidationResult& result,
     QslPairValidationReason reason,
     const std::string& path,
     const std::string& detail)
{
    result = make_failure(reason, path, detail);
    return false;
}

// True when `key` is one of the allowed plaintext field names.
bool
key_allowed(const std::string& key, std::initializer_list<const char*> allowed)
{
    for (const char* name : allowed) {
        if (key == name)
            return true;
    }
    return false;
}

// Validate the plaintext's UTC date as a YYYY-MM-DD calendar date.
bool
is_valid_utc_date(const std::string& date)
{
    if (date.size() != 10 || date[4] != '-' || date[7] != '-')
        return false;
    for (std::size_t i = 0; i < date.size(); ++i) {
        if (i == 4 || i == 7)
            continue;
        if (date[i] < '0' || date[i] > '9')
            return false;
    }
    const int month = (date[5] - '0') * 10 + (date[6] - '0');
    const int day = (date[8] - '0') * 10 + (date[9] - '0');
    return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

// True when any floating-point value appears anywhere in an awards value;
// `bad_path` receives the path of the first offending value.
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

// Copy a Hash256 into the byte-vector form the crypto helpers use.
std::vector<uint8_t>
hash_bytes(const Hash256& value)
{
    return std::vector<uint8_t>(value.bytes().begin(), value.bytes().end());
}

// Read the encrypted QSO-detail payload string from an entry's signed core.
// The signed core's `payload` is the base64 of the qsoSubmission_v1 payload
// JSON; the encrypted detail string is that payload's own `payload` field.
// Read the encrypted QSO-detail payload string from an entry's signed core.
// The signed core's `payload` is the base64 of the qsoSubmission_v1 payload
// JSON; the encrypted detail string is that payload's own `payload` field.
bool
extract_encrypted_payload(const Entry& entry,
                          const std::string& side,
                          std::string& encrypted,
                          QslPairValidationResult& result)
{
    if (!entry.signed_core.is_object()) {
        return fail(result, QslPairValidationReason::invalid_entry_payload,
                    side + ".signed_core", "signed core must be a JSON object");
    }
    const auto core_payload = entry.signed_core.find("payload");
    if (core_payload == entry.signed_core.end() || !core_payload->is_string()) {
        return fail(result, QslPairValidationReason::invalid_entry_payload,
                    side + ".signed_core.payload",
                    "signed core has no string \"payload\" field");
    }

    std::vector<uint8_t> payload_bytes;
    try {
        payload_bytes = Base64::decode(core_payload->get<std::string>());
    } catch (const std::exception& e) {
        return fail(result, QslPairValidationReason::invalid_entry_payload,
                    side + ".signed_core.payload",
                    std::string("signed core payload is not valid base64: ") + e.what());
    }

    nlohmann::json payload_json;
    try {
        payload_json = nlohmann::json::parse(Bytes::to_string(payload_bytes));
    } catch (const nlohmann::json::exception& e) {
        return fail(result, QslPairValidationReason::invalid_entry_payload,
                    side + ".signed_core.payload",
                    std::string("signed core payload is not valid JSON: ") + e.what());
    }
    if (!payload_json.is_object()) {
        return fail(result, QslPairValidationReason::invalid_entry_payload,
                    side + ".signed_core.payload",
                    "signed core payload is not a JSON object");
    }
    const auto encrypted_it = payload_json.find("payload");
    if (encrypted_it == payload_json.end() || !encrypted_it->is_string()) {
        return fail(result, QslPairValidationReason::invalid_entry_payload,
                    side + ".payload",
                    "submission payload has no string \"payload\" field");
    }
    encrypted = encrypted_it->get<std::string>();
    return true;
}

// Resolve one callsign public key through the context resolver.  A missing
// key returns the retryable key_unavailable result.
bool
resolve_key(const Hash256& fingerprint,
            const QslPairValidatorContext& context,
            const std::string& side,
            std::shared_ptr<const crypto::KeyPair>& key,
            QslPairValidationResult& result)
{
    const std::string wire = fingerprint.to_base64();
    if (!context.resolve_key) {
        return fail(result, QslPairValidationReason::key_unavailable,
                    side + ".publicKeyFingerprint",
                    "no callsign key resolver is available");
    }
    try {
        key = context.resolve_key(wire);
    } catch (const std::exception& e) {
        return fail(result, QslPairValidationReason::invalid_key,
                    side + ".publicKeyFingerprint",
                    std::string("callsign key resolver failed: ") + e.what());
    }
    if (!key) {
        return fail(result, QslPairValidationReason::key_unavailable,
                    side + ".publicKeyFingerprint",
                    "callsign signing key is not available yet");
    }
    if (key->algorithm() != crypto::kIdentityAlgorithm) {
        return fail(result, QslPairValidationReason::invalid_key,
                    side + ".publicKeyFingerprint",
                    "callsign signing key is not an Ed25519 key");
    }
    return true;
}

// Extract and decrypt one entry's AES-GCM payload.  A malformed wire payload
// and an authentication failure are reported as distinct reasons.
bool
decrypt_payload(const Entry& entry,
                const std::vector<uint8_t>& key,
                const std::string& side,
                std::vector<uint8_t>& plaintext,
                QslPairValidationResult& result)
{
    std::string encrypted;
    if (!extract_encrypted_payload(entry, side, encrypted, result))
        return false;
    try {
        plaintext = crypto::AesGcm::decrypt_b64(key, encrypted);
    } catch (const std::invalid_argument& e) {
        return fail(result, QslPairValidationReason::invalid_encrypted_payload,
                    side + ".payload", e.what());
    } catch (const std::exception& e) {
        return fail(result, QslPairValidationReason::decryption_failed,
                    side + ".payload", e.what());
    }
    return true;
}

// Verify one entry's callsign signature over the exact decrypted plaintext
// bytes, before any JSON parsing or re-serialization.
bool
verify_signature(const Entry& entry,
                 const std::vector<uint8_t>& plaintext,
                 const crypto::KeyPair& key,
                 const std::string& side,
                 QslPairValidationResult& result)
{
    const std::vector<uint8_t> signature(entry.signature.begin(), entry.signature.end());
    bool verified = false;
    try {
        verified = key.verify(signature, plaintext);
    } catch (const std::exception& e) {
        return fail(result, QslPairValidationReason::invalid_key,
                    side + ".signature", e.what());
    }
    if (!verified) {
        return fail(result, QslPairValidationReason::signature_invalid,
                    side + ".signature",
                    "callsign signature does not match the decrypted plaintext");
    }
    return true;
}

struct ParsedPlaintext
{
    std::string my_call;
    std::string their_call;
    std::string utc_date;
    std::string band;
    std::string mode;
    std::string sat;
    nlohmann::json awards = nlohmann::json::object();
};

// Read one required string field from the parsed plaintext, reporting a
// missing field and a wrong type as separate reasons.
bool
read_required_string(const nlohmann::json& object,
                     const char* field,
                     const std::string& side,
                     std::string& out,
                     QslPairValidationResult& result)
{
    const auto it = object.find(field);
    if (it == object.end()) {
        return fail(result, QslPairValidationReason::missing_field,
                    side + "." + field,
                    std::string("missing required field \"") + field + "\"");
    }
    if (!it->is_string()) {
        return fail(result, QslPairValidationReason::wrong_type,
                    side + "." + field,
                    std::string("field \"") + field + "\" must be a string");
    }
    out = it->get<std::string>();
    return true;
}

// Parse and validate one decrypted plaintext within the context size bound:
// exact known fields, expected types, normalized content, valid ADIF values,
// and an extensible awards object with no floating-point values.
bool
parse_plaintext(const std::vector<uint8_t>& bytes,
                const std::string& side,
                const QslPairValidatorContext& context,
                ParsedPlaintext& out,
                QslPairValidationResult& result)
{
    if (bytes.size() > context.max_plaintext_bytes) {
        return fail(result, QslPairValidationReason::plaintext_too_large,
                    side + ".plaintext",
                    "decrypted plaintext exceeds the configured limit of "
                    + std::to_string(context.max_plaintext_bytes) + " bytes");
    }

    nlohmann::json json;
    try {
        json = nlohmann::json::parse(Bytes::to_string(bytes));
    } catch (const nlohmann::json::exception& e) {
        return fail(result, QslPairValidationReason::malformed_plaintext_json,
                    side + ".plaintext", e.what());
    }
    if (!json.is_object()) {
        return fail(result, QslPairValidationReason::plaintext_not_object,
                    side + ".plaintext", "plaintext must be a JSON object");
    }

    for (auto it = json.begin(); it != json.end(); ++it) {
        if (!key_allowed(it.key(), {"my_call", "their_call", "utc_date", "band",
                                    "mode", "sat", "awards"})) {
            return fail(result, QslPairValidationReason::unknown_field,
                        side + "." + it.key(),
                        "unknown field \"" + it.key() + "\" in QSO plaintext");
        }
    }

    if (!read_required_string(json, "my_call", side, out.my_call, result))
        return false;
    if (!read_required_string(json, "their_call", side, out.their_call, result))
        return false;
    if (!read_required_string(json, "utc_date", side, out.utc_date, result))
        return false;
    if (!read_required_string(json, "band", side, out.band, result))
        return false;
    if (!read_required_string(json, "mode", side, out.mode, result))
        return false;

    const auto sat_it = json.find("sat");
    if (sat_it != json.end() && !sat_it->is_null()) {
        if (!sat_it->is_string()) {
            return fail(result, QslPairValidationReason::wrong_type, side + ".sat",
                        "field \"sat\" must be a string, null or absent");
        }
        out.sat = sat_it->get<std::string>();
    }

    const auto awards_it = json.find("awards");
    if (awards_it == json.end()) {
        return fail(result, QslPairValidationReason::missing_field, side + ".awards",
                    "missing required field \"awards\"");
    }
    if (!awards_it->is_object()) {
        return fail(result, QslPairValidationReason::invalid_awards, side + ".awards",
                    "awards must be a JSON object");
    }
    std::string bad_path;
    if (find_float(*awards_it, side + ".awards", bad_path)) {
        return fail(result, QslPairValidationReason::invalid_awards, bad_path,
                    "awards must not contain floating-point values; use a string");
    }
    out.awards = *awards_it;

    if (!is_valid_canonical_callsign(out.my_call)) {
        return fail(result, QslPairValidationReason::invalid_callsign, side + ".my_call",
                    "my_call must be a normalized valid callsign");
    }
    if (!is_valid_canonical_callsign(out.their_call)) {
        return fail(result, QslPairValidationReason::invalid_callsign, side + ".their_call",
                    "their_call must be a normalized valid callsign");
    }
    if (!is_valid_utc_date(out.utc_date)) {
        return fail(result, QslPairValidationReason::invalid_date, side + ".utc_date",
                    "utc_date must be a YYYY-MM-DD date");
    }
    if (!is_valid_canonical_band(out.band)) {
        return fail(result, QslPairValidationReason::invalid_band, side + ".band",
                    "band must be a canonical ADIF band value");
    }
    if (!is_valid_canonical_mode(out.mode)) {
        return fail(result, QslPairValidationReason::invalid_mode, side + ".mode",
                    "mode must be a canonical ADIF mode value");
    }
    if (!out.sat.empty() && !is_valid_canonical_satellite(out.sat)) {
        return fail(result, QslPairValidationReason::invalid_satellite, side + ".sat",
                    "sat must be a canonical satellite name (A-Z and 0-9)");
    }
    return true;
}

// Build one call object from a validated payload and its selected entry's
// revision.
QslCall
make_call(const ParsedPlaintext& payload, const Entry& entry)
{
    QslCall call;
    call.callsign = payload.my_call;
    call.band = payload.band;
    call.mode = payload.mode;
    call.revision = static_cast<int64_t>(entry.revision);
    call.awards = payload.awards;
    return call;
}

} // namespace

const char*
qsl_pair_validation_reason_name(QslPairValidationReason reason)
{
    switch (reason) {
        case QslPairValidationReason::ok: return "ok";
        case QslPairValidationReason::match_hash_mismatch: return "match_hash_mismatch";
        case QslPairValidationReason::same_key_fingerprint: return "same_key_fingerprint";
        case QslPairValidationReason::key_unavailable: return "key_unavailable";
        case QslPairValidationReason::invalid_key: return "invalid_key";
        case QslPairValidationReason::identical_keyparts: return "identical_keyparts";
        case QslPairValidationReason::zero_match_key: return "zero_match_key";
        case QslPairValidationReason::invalid_entry_payload: return "invalid_entry_payload";
        case QslPairValidationReason::invalid_encrypted_payload:
            return "invalid_encrypted_payload";
        case QslPairValidationReason::decryption_failed: return "decryption_failed";
        case QslPairValidationReason::signature_invalid: return "signature_invalid";
        case QslPairValidationReason::plaintext_too_large: return "plaintext_too_large";
        case QslPairValidationReason::malformed_plaintext_json:
            return "malformed_plaintext_json";
        case QslPairValidationReason::plaintext_not_object: return "plaintext_not_object";
        case QslPairValidationReason::missing_field: return "missing_field";
        case QslPairValidationReason::unknown_field: return "unknown_field";
        case QslPairValidationReason::wrong_type: return "wrong_type";
        case QslPairValidationReason::invalid_callsign: return "invalid_callsign";
        case QslPairValidationReason::invalid_date: return "invalid_date";
        case QslPairValidationReason::invalid_band: return "invalid_band";
        case QslPairValidationReason::invalid_mode: return "invalid_mode";
        case QslPairValidationReason::invalid_satellite: return "invalid_satellite";
        case QslPairValidationReason::invalid_awards: return "invalid_awards";
        case QslPairValidationReason::same_callsign: return "same_callsign";
        case QslPairValidationReason::orientation_mismatch: return "orientation_mismatch";
        case QslPairValidationReason::date_mismatch: return "date_mismatch";
        case QslPairValidationReason::satellite_mismatch: return "satellite_mismatch";
    }
    return "unknown";
}

std::string
QslPairValidationResult::message() const
{
    if (ok())
        return std::string();
    std::string text = qsl_pair_validation_reason_name(reason);
    if (!path.empty())
        text += ": " + path;
    if (!detail.empty())
        text += ": " + detail;
    return text;
}

namespace
{

QslPairValidationResult
validate_qsl_pair_impl(const Entry& first,
                       const Entry& second,
                       const QslPairValidatorContext& context)
{
    QslPairValidationResult result;
    if (first.match_hash != second.match_hash) {
        fail(result, QslPairValidationReason::match_hash_mismatch, "match_hash",
             "entries do not share the same full match hash");
        return result;
    }
    if (first.key_fingerprint == second.key_fingerprint) {
        fail(result, QslPairValidationReason::same_key_fingerprint, "key_fingerprint",
             "both entries name the same callsign key fingerprint");
        return result;
    }

    std::shared_ptr<const crypto::KeyPair> first_key;
    if (!resolve_key(first.key_fingerprint, context, "first", first_key, result))
        return result;
    std::shared_ptr<const crypto::KeyPair> second_key;
    if (!resolve_key(second.key_fingerprint, context, "second", second_key, result))
        return result;

    if (first.keypart == second.keypart) {
        bool keypart_zero = true;
        for (const uint8_t byte : first.keypart.bytes()) {
            if (byte != 0) {
                keypart_zero = false;
                break;
            }
        }
        if (keypart_zero) {
            fail(result, QslPairValidationReason::zero_match_key, "keypart",
                 "the recovered match key is all zero");
        } else {
            fail(result, QslPairValidationReason::identical_keyparts, "keypart",
                 "the two keyparts are identical");
        }
        return result;
    }
    const std::vector<uint8_t> key =
        Bytes::xor_bytes(hash_bytes(first.keypart), hash_bytes(second.keypart));
    bool all_zero = true;
    for (const uint8_t byte : key) {
        if (byte != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) {
        fail(result, QslPairValidationReason::zero_match_key, "keypart",
             "the recovered match key is all zero");
        return result;
    }

    std::vector<uint8_t> first_plaintext;
    if (!decrypt_payload(first, key, "first", first_plaintext, result))
        return result;
    std::vector<uint8_t> second_plaintext;
    if (!decrypt_payload(second, key, "second", second_plaintext, result))
        return result;

    if (!verify_signature(first, first_plaintext, *first_key, "first", result))
        return result;
    if (!verify_signature(second, second_plaintext, *second_key, "second", result))
        return result;

    ParsedPlaintext first_payload;
    if (!parse_plaintext(first_plaintext, "first", context, first_payload, result))
        return result;
    ParsedPlaintext second_payload;
    if (!parse_plaintext(second_plaintext, "second", context, second_payload, result))
        return result;

    if (first_payload.my_call == first_payload.their_call
        || second_payload.my_call == second_payload.their_call) {
        fail(result, QslPairValidationReason::same_callsign, "callsign",
             "the two sides of the QSO must be distinct callsigns");
        return result;
    }
    if (first_payload.my_call != second_payload.their_call
        || first_payload.their_call != second_payload.my_call) {
        fail(result, QslPairValidationReason::orientation_mismatch, "callsign",
             "the two plaintexts do not describe opposite sides of one QSO");
        return result;
    }
    if (first_payload.utc_date != second_payload.utc_date) {
        fail(result, QslPairValidationReason::date_mismatch, "utc_date",
             "the two plaintexts disagree on the UTC date");
        return result;
    }
    if (first_payload.sat != second_payload.sat) {
        fail(result, QslPairValidationReason::satellite_mismatch, "sat",
             "the two plaintexts disagree on the satellite name");
        return result;
    }

    const QslCall first_call = make_call(first_payload, first);
    const QslCall second_call = make_call(second_payload, second);
    QslBody qsl;
    qsl.qsoDateUtc = first_payload.utc_date;
    if (!first_payload.sat.empty())
        qsl.sat = first_payload.sat;
    if (first_payload.my_call < second_payload.my_call) {
        qsl.call1 = first_call;
        qsl.call2 = second_call;
    } else {
        qsl.call1 = second_call;
        qsl.call2 = first_call;
    }
    qsl.crossBand = qsl.call1.band != qsl.call2.band;
    qsl.crossMode = qsl.call1.mode != qsl.call2.mode;
    result.qsl = std::move(qsl);
    return result;
}

} // namespace

QslPairValidationResult
validate_qsl_pair(const Entry& first,
                  const Entry& second,
                  const QslPairValidatorContext& context)
{
    Log::debug() << "QslValidator: validating entries " << first.entry_id.to_hex()
                 << " (revision " << first.revision << ") and "
                 << second.entry_id.to_hex() << " (revision " << second.revision
                 << ") under match hash " << first.match_hash.to_hex();
    QslPairValidationResult result = validate_qsl_pair_impl(first, second, context);
    if (result.ok()) {
        Log::debug() << "QslValidator: accepted pair " << first.entry_id.to_hex()
                     << " + " << second.entry_id.to_hex()
                     << ": qslRecordId=" << qsl_record_id(result.qsl).hex;
    } else {
        Log::debug() << "QslValidator: refused pair " << first.entry_id.to_hex()
                     << " + " << second.entry_id.to_hex()
                     << ": reason=" << qsl_pair_validation_reason_name(result.reason)
                     << " path=" << result.path << ": " << result.detail;
    }
    return result;
}

} // namespace dqvn
