// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QslLedger.h"

#include "JsonParse.h"
#include "Log.h"
#include "Platform.h"
#include "Qsl.h"
#include "QslRecordStore.h"
#include "Qso.h"
#include "crypto/KeyPair.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace fs = std::filesystem;

namespace dqvn
{

namespace
{

const char* const kLedgerFormat = "dqvn-qsl-ledger";
const char* const kLedgerDirName = "ledger";
const char* const kLedgerSuffix = ".jsonl";

bool
is_lower_hex_string(const std::string& text, std::size_t expected_length)
{
    if (text.size() != expected_length)
        return false;
    for (const char c : text) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        if (!digit && !lower)
            return false;
    }
    return true;
}

std::string
bucket_hex(uint16_t bucket)
{
    static const char kDigits[] = "0123456789abcdef";
    std::string text;
    text.push_back(kDigits[(bucket >> 12) & 0x0f]);
    text.push_back(kDigits[(bucket >> 8) & 0x0f]);
    text.push_back(kDigits[(bucket >> 4) & 0x0f]);
    text.push_back(kDigits[bucket & 0x0f]);
    return text;
}

std::string
header_line(uint16_t bucket)
{
    nlohmann::json j;
    j["format"] = kLedgerFormat;
    j["version"] = static_cast<int64_t>(QslLedger::kFormatVersion);
    j["bucket"] = bucket_hex(bucket);
    return j.dump() + "\n";
}

struct ResultKey
{
    Hash256 entry_a;
    uint64_t revision_a = 0;
    uint64_t issued_at_a = 0;
    Hash256 entry_b;
    uint64_t revision_b = 0;
    uint64_t issued_at_b = 0;

    bool operator<(const ResultKey& other) const
    {
        if (entry_a != other.entry_a)
            return entry_a < other.entry_a;
        if (revision_a != other.revision_a)
            return revision_a < other.revision_a;
        if (issued_at_a != other.issued_at_a)
            return issued_at_a < other.issued_at_a;
        if (entry_b != other.entry_b)
            return entry_b < other.entry_b;
        if (revision_b != other.revision_b)
            return revision_b < other.revision_b;
        return issued_at_b < other.issued_at_b;
    }
};

ResultKey
result_key_of(const QslLedgerResult& result)
{
    ResultKey key;
    key.entry_a = result.input_a.entry_id;
    key.revision_a = result.input_a.revision;
    key.issued_at_a = result.input_a.issued_at;
    key.entry_b = result.input_b.entry_id;
    key.revision_b = result.input_b.revision;
    key.issued_at_b = result.input_b.issued_at;
    return key;
}

struct WorkState
{
    uint64_t max_attempt = 0;
    // attempt -> entry ids recorded for that attempt and not yet cleared.
    std::map<uint64_t, std::set<Hash256>> pending;
};

struct BucketState
{
    bool loaded = false;
    bool exists = false;
    bool needs_rewrite = false;
    uint64_t file_size = 0;
    std::map<ResultKey, QslLedgerResult> results;
    std::map<Hash256, WorkState> works;
};

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

const nlohmann::json&
require_object(const nlohmann::json& j, const std::string& ctx)
{
    if (!j.is_object())
        throw std::runtime_error(ctx + ": expected a JSON object");
    return j;
}

const nlohmann::json&
require_field(const nlohmann::json& j, const char* field, const std::string& ctx)
{
    require_object(j, ctx);
    const auto it = j.find(field);
    if (it == j.end())
        throw std::runtime_error(ctx + ": missing field \"" + field + "\"");
    return *it;
}

void
require_known_fields(const nlohmann::json& j,
                     const std::string& ctx,
                     std::initializer_list<const char*> allowed)
{
    require_object(j, ctx);
    for (auto it = j.begin(); it != j.end(); ++it) {
        bool found = false;
        for (const char* name : allowed) {
            if (it.key() == name) {
                found = true;
                break;
            }
        }
        if (!found)
            throw std::runtime_error(ctx + ": unknown field \"" + it.key() + "\"");
    }
}

std::string
require_string(const nlohmann::json& j,
               const char* field,
               const std::string& ctx)
{
    const nlohmann::json& value = require_field(j, field, ctx);
    if (!value.is_string())
        throw std::runtime_error(ctx + ": field \"" + field + "\" must be a string");
    return value.get<std::string>();
}

std::optional<std::string>
optional_string(const nlohmann::json& j,
                const char* field,
                const std::string& ctx)
{
    const auto it = j.find(field);
    if (it == j.end())
        return std::nullopt;
    if (!it->is_string())
        throw std::runtime_error(ctx + ": field \"" + field + "\" must be a string");
    return it->get<std::string>();
}

uint64_t
require_uint64(const nlohmann::json& j,
               const char* field,
               const std::string& ctx)
{
    const nlohmann::json& value = require_field(j, field, ctx);
    if (value.is_number_unsigned())
        return value.get<uint64_t>();
    if (value.is_number_integer()) {
        const int64_t signed_value = value.get<int64_t>();
        if (signed_value < 0)
            throw std::runtime_error(
                ctx + ": field \"" + field + "\" must be non-negative");
        return static_cast<uint64_t>(signed_value);
    }
    throw std::runtime_error(ctx + ": field \"" + field + "\" must be an integer");
}

Hash256
require_hash(const nlohmann::json& j,
             const char* field,
             const std::string& ctx)
{
    const std::string text = require_string(j, field, ctx);
    if (!is_lower_hex_string(text, Hash256::kHexLength))
        throw std::runtime_error(
            ctx + ": field \"" + field + "\" must be 64 lowercase hex digits");
    return Hash256::from_hex(text);
}

nlohmann::json
input_to_json(const QslLedgerInput& input)
{
    nlohmann::json j;
    j["entryId"] = input.entry_id.to_hex();
    j["revision"] = input.revision;
    j["issuedAt"] = input.issued_at;
    if (!input.callsign.empty())
        j["callsign"] = input.callsign;
    return j;
}

std::string
work_line(const Hash256& match_hash,
          const std::vector<Hash256>& entry_ids,
          uint64_t attempt)
{
    nlohmann::json j;
    j["type"] = "work";
    j["matchHash"] = match_hash.to_hex();
    j["attempt"] = attempt;
    nlohmann::json ids = nlohmann::json::array();
    for (const Hash256& id : entry_ids)
        ids.push_back(id.to_hex());
    j["entryIds"] = ids;
    return j.dump() + "\n";
}

std::string
work_lines(const Hash256& match_hash,
           const std::vector<Hash256>& sorted_ids,
           uint64_t attempt)
{
    std::string text;
    for (std::size_t offset = 0; offset < sorted_ids.size();
         offset += QslLedger::kMaxWorkEntryIdsPerLine) {
        const std::size_t count =
            std::min(QslLedger::kMaxWorkEntryIdsPerLine, sorted_ids.size() - offset);
        std::vector<Hash256> chunk(sorted_ids.begin() + static_cast<std::ptrdiff_t>(offset),
                                   sorted_ids.begin()
                                       + static_cast<std::ptrdiff_t>(offset + count));
        text += work_line(match_hash, chunk, attempt);
    }
    return text;
}

std::string
done_line(const Hash256& match_hash, uint64_t through_attempt)
{
    nlohmann::json j;
    j["type"] = "done";
    j["matchHash"] = match_hash.to_hex();
    j["throughAttempt"] = through_attempt;
    return j.dump() + "\n";
}

std::string
result_line(const QslLedgerResult& result)
{
    nlohmann::json j;
    j["type"] = "result";
    j["outcome"] = qsl_ledger_outcome_name(result.outcome);
    j["inputA"] = input_to_json(result.input_a);
    j["inputB"] = input_to_json(result.input_b);
    if (!result.qsl_id.empty())
        j["qslId"] = result.qsl_id;
    if (!result.advisory_digests.empty()) {
        nlohmann::json digests = nlohmann::json::array();
        for (const std::string& digest : result.advisory_digests)
            digests.push_back(digest);
        j["advisoryDigests"] = digests;
    }
    if (!result.reason.empty())
        j["reason"] = result.reason;
    return j.dump() + "\n";
}

// Validate and canonicalize a result in place.  Shared by record_result() and
// the line parser so a value that could be written is also one that can be
// read back.
void
normalize_result(QslLedgerResult& result, const std::string& ctx)
{
    QslLedgerInput first = result.input_a;
    QslLedgerInput second = result.input_b;
    if (!QslLedger::canonical_input_order(first, second, result.input_a, result.input_b))
        throw std::runtime_error(ctx + ": input entry ids must differ");

    if (result.input_a.entry_id == Hash256() || result.input_b.entry_id == Hash256())
        throw std::runtime_error(ctx + ": input entry id must not be all zero");

    std::sort(result.advisory_digests.begin(), result.advisory_digests.end());
    result.advisory_digests.erase(
        std::unique(result.advisory_digests.begin(), result.advisory_digests.end()),
        result.advisory_digests.end());
    for (const std::string& digest : result.advisory_digests) {
        if (!is_lower_hex_string(digest, 64))
            throw std::runtime_error(
                ctx + ": advisory digest must be 64 lowercase hex digits");
    }

    switch (result.outcome) {
        case QslLedgerOutcome::qsl:
            if (!is_lower_hex_string(result.qsl_id, 64))
                throw std::runtime_error(
                    ctx + ": qsl outcome requires a 64 lowercase hex qslId");
            if (!is_valid_canonical_callsign(result.input_a.callsign)
                || !is_valid_canonical_callsign(result.input_b.callsign)) {
                throw std::runtime_error(
                    ctx + ": qsl outcome requires canonical callsigns on both inputs");
            }
            if (result.input_a.callsign == result.input_b.callsign)
                throw std::runtime_error(
                    ctx + ": qsl outcome requires two distinct callsigns");
            break;
        case QslLedgerOutcome::invalid:
        case QslLedgerOutcome::key_unavailable:
            if (!result.qsl_id.empty())
                throw std::runtime_error(ctx + ": this outcome must not carry qslId");
            if (!result.advisory_digests.empty())
                throw std::runtime_error(
                    ctx + ": this outcome must not carry advisoryDigests");
            if (!result.input_a.callsign.empty() || !result.input_b.callsign.empty())
                throw std::runtime_error(
                    ctx + ": this outcome must not carry callsigns");
            if (result.reason.empty())
                throw std::runtime_error(ctx + ": this outcome requires a reason");
            break;
        case QslLedgerOutcome::stale:
            if (!is_lower_hex_string(result.qsl_id, 64))
                throw std::runtime_error(
                    ctx + ": stale outcome requires the existing QSL id");
            if (!result.advisory_digests.empty())
                throw std::runtime_error(
                    ctx + ": stale outcome must not carry advisoryDigests");
            if (!result.input_a.callsign.empty() || !result.input_b.callsign.empty())
                throw std::runtime_error(
                    ctx + ": stale outcome must not carry callsigns");
            break;
    }
}

QslLedgerInput
parse_input(const nlohmann::json& j, const std::string& ctx)
{
    require_known_fields(j, ctx, {"entryId", "revision", "issuedAt", "callsign"});
    QslLedgerInput input;
    input.entry_id = require_hash(j, "entryId", ctx);
    input.revision = require_uint64(j, "revision", ctx);
    input.issued_at = require_uint64(j, "issuedAt", ctx);
    const std::optional<std::string> callsign = optional_string(j, "callsign", ctx);
    if (callsign)
        input.callsign = *callsign;
    return input;
}

QslLedgerResult
parse_result(const nlohmann::json& j, const std::string& ctx)
{
    require_known_fields(
        j, ctx, {"type", "outcome", "inputA", "inputB", "qslId", "advisoryDigests", "reason"});
    QslLedgerResult result;
    const std::string outcome = require_string(j, "outcome", ctx);
    if (outcome == "qsl") {
        result.outcome = QslLedgerOutcome::qsl;
    } else if (outcome == "invalid") {
        result.outcome = QslLedgerOutcome::invalid;
    } else if (outcome == "key_unavailable") {
        result.outcome = QslLedgerOutcome::key_unavailable;
    } else if (outcome == "stale") {
        result.outcome = QslLedgerOutcome::stale;
    } else {
        throw std::runtime_error(ctx + ": unknown outcome \"" + outcome + "\"");
    }

    const nlohmann::json& input_a = require_field(j, "inputA", ctx);
    const nlohmann::json& input_b = require_field(j, "inputB", ctx);
    result.input_a = parse_input(input_a, ctx + ".inputA");
    result.input_b = parse_input(input_b, ctx + ".inputB");

    const auto qsl_it = j.find("qslId");
    if (qsl_it != j.end()) {
        if (!qsl_it->is_string())
            throw std::runtime_error(ctx + ": field \"qslId\" must be a string");
        result.qsl_id = qsl_it->get<std::string>();
    }
    const auto adv_it = j.find("advisoryDigests");
    if (adv_it != j.end()) {
        if (!adv_it->is_array())
            throw std::runtime_error(
                ctx + ": field \"advisoryDigests\" must be an array");
        for (std::size_t i = 0; i < adv_it->size(); ++i) {
            if (!(*adv_it)[i].is_string())
                throw std::runtime_error(
                    ctx + ": advisoryDigests entries must be strings");
            result.advisory_digests.push_back((*adv_it)[i].get<std::string>());
        }
    }
    const auto reason_it = j.find("reason");
    if (reason_it != j.end()) {
        if (!reason_it->is_string())
            throw std::runtime_error(ctx + ": field \"reason\" must be a string");
        result.reason = reason_it->get<std::string>();
    }
    normalize_result(result, ctx);
    return result;
}

// ---------------------------------------------------------------------------
// Verification helpers
// ---------------------------------------------------------------------------

bool
own_qsl_signature_present(const QslRecord& record,
                          const std::string& node_id,
                          const crypto::KeyPair& node_key)
{
    const std::string fingerprint = node_key.fingerprint_wire();
    for (const QslSignedByEntry& entry : record.signedBy) {
        if (entry.nodeId != node_id
            || entry.nodePublicKeyFingerprint != fingerprint)
            continue;
        if (verify_qsl_signature(record.rawQsl, node_key, entry.signature))
            return true;
    }
    return false;
}

bool
own_advisory_signature_present(const QslRecord& record,
                               const QslAdvisoryRecord& advisory_record,
                               const std::string& node_id,
                               const crypto::KeyPair& node_key)
{
    const std::string fingerprint = node_key.fingerprint_wire();
    const std::string wire_id = qsl_record_id(record.qsl).wire;
    for (const QslSignedByEntry& entry : advisory_record.signedBy) {
        if (entry.nodeId != node_id
            || entry.nodePublicKeyFingerprint != fingerprint)
            continue;
        if (verify_advisory_signature(
                wire_id, advisory_record.advisory, node_key, entry.signature)) {
            return true;
        }
    }
    return false;
}

bool
load_and_verify_qsl_record(const std::string& qsl_id,
                           const QslRecordStore& qsl_store,
                           const std::string& node_id,
                           const crypto::KeyPair& node_key,
                           QslRecord& record,
                           std::string& detail)
{
    if (!is_lower_hex_string(qsl_id, 64)) {
        detail = "qsl id is not 64 lowercase hex digits";
        return false;
    }
    try {
        const std::optional<QslRecord> loaded = qsl_store.load(qsl_id);
        if (!loaded) {
            detail = "QSL record " + qsl_id + " is not present";
            return false;
        }
        record = *loaded;
    } catch (const std::exception& e) {
        detail = std::string("cannot load QSL record: ") + e.what();
        return false;
    }
    if (record.qslRecordId != qsl_id) {
        detail = "stored qslRecordId does not equal " + qsl_id;
        return false;
    }
    try {
        if (qsl_record_id(record.qsl).hex != qsl_id) {
            detail = "QSL content does not hash to " + qsl_id;
            return false;
        }
    } catch (const std::exception& e) {
        detail = std::string("cannot recompute QSL id: ") + e.what();
        return false;
    }
    if (!own_qsl_signature_present(record, node_id, node_key)) {
        detail = "QSL record lacks this node's verified signature";
        return false;
    }
    return true;
}

bool
result_calls_match_qsl(const QslLedgerResult& result, const QslBody& qsl)
{
    if (qsl.call1.revision < 0 || qsl.call2.revision < 0)
        return false;
    const uint64_t rev1 = static_cast<uint64_t>(qsl.call1.revision);
    const uint64_t rev2 = static_cast<uint64_t>(qsl.call2.revision);
    const QslLedgerInput& a = result.input_a;
    const QslLedgerInput& b = result.input_b;
    const bool direct = a.callsign == qsl.call1.callsign && a.revision == rev1
        && b.callsign == qsl.call2.callsign && b.revision == rev2;
    const bool reversed = a.callsign == qsl.call2.callsign && a.revision == rev2
        && b.callsign == qsl.call1.callsign && b.revision == rev1;
    return direct || reversed;
}

std::set<uint16_t>
scan_ledger_buckets(const fs::path& ledger_root)
{
    std::set<uint16_t> buckets;
    std::error_code ec;
    if (!fs::exists(ledger_root, ec) || ec)
        return buckets;
    fs::recursive_directory_iterator it(ledger_root, ec);
    if (ec)
        throw std::runtime_error(
            "QslLedger: cannot scan " + ledger_root.string() + ": " + ec.message());
    const fs::recursive_directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec)
            throw std::runtime_error(
                "QslLedger: cannot scan " + ledger_root.string() + ": " + ec.message());
        const fs::directory_entry entry = *it;
        if (entry.is_symlink() || !entry.is_regular_file())
            continue;
        const fs::path path = entry.path();
        const std::string name = path.filename().string();
        const std::string suffix = kLedgerSuffix;
        if (name.size() != 1 + suffix.size()
            || name.compare(1, suffix.size(), suffix) != 0) {
            continue;
        }
        const std::string nibble = name.substr(0, 1);
        if (!is_lower_hex_string(nibble, 1))
            continue;
        const fs::path relative = path.lexically_relative(ledger_root);
        std::vector<std::string> parts;
        for (const fs::path& part : relative)
            parts.push_back(part.string());
        if (parts.size() != 4)
            continue;
        bool ok = true;
        for (std::size_t i = 0; i < 3; ++i) {
            if (parts[i].size() != 1 || !is_lower_hex_string(parts[i], 1)) {
                ok = false;
                break;
            }
        }
        if (!ok)
            continue;
        const std::string hex = parts[0] + parts[1] + parts[2] + nibble;
        const uint16_t bucket = static_cast<uint16_t>(
            std::stoul(hex, nullptr, 16) & 0xffffu);
        buckets.insert(bucket);
    }
    return buckets;
}

std::string
read_text_file(const std::string& path)
{
    std::error_code ec;
    const fs::file_status status = fs::status(path, ec);
    if (status.type() == fs::file_type::not_found)
        return std::string();
    if (ec)
        throw std::runtime_error(
            "QslLedger: cannot stat " + path + ": " + ec.message());
    if (!fs::is_regular_file(status))
        throw std::runtime_error("QslLedger: not a regular file: " + path);
    std::ifstream in(path, std::ios::binary);
    if (!in)
        throw std::runtime_error("QslLedger: cannot open " + path + " for reading");
    std::string text((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    if (in.bad())
        throw std::runtime_error("QslLedger: read failed on " + path);
    return text;
}

} // namespace

const char*
qsl_ledger_outcome_name(QslLedgerOutcome outcome)
{
    switch (outcome) {
        case QslLedgerOutcome::qsl: return "qsl";
        case QslLedgerOutcome::invalid: return "invalid";
        case QslLedgerOutcome::key_unavailable: return "key_unavailable";
        case QslLedgerOutcome::stale: return "stale";
    }
    return "unknown";
}

bool
QslLedgerResult::final_outcome() const noexcept
{
    return outcome != QslLedgerOutcome::key_unavailable;
}

// ---------------------------------------------------------------------------
// Impl
// ---------------------------------------------------------------------------

class QslLedger::Impl
{
public:
    explicit Impl(const std::string& dir)
        : dir_(dir)
    {
    }

    const std::string& directory() const { return dir_; }

    uint16_t bucket_of(const Hash256& match_hash) const
    {
        return QslLedger::bucket_of(match_hash);
    }

    std::string path_for_bucket(uint16_t bucket) const
    {
        const std::string hex = bucket_hex(bucket);
        fs::path path(dir_);
        path /= kLedgerDirName;
        path /= hex.substr(0, 1);
        path /= hex.substr(1, 1);
        path /= hex.substr(2, 1);
        path /= hex.substr(3, 1) + std::string(kLedgerSuffix);
        return path.string();
    }

    std::string path_for(const Hash256& match_hash) const
    {
        return path_for_bucket(bucket_of(match_hash));
    }

    void ensure_bucket_dirs(uint16_t bucket) const
    {
        const Platform& platform = Platform::instance();
        const std::string hex = bucket_hex(bucket);
        fs::path dir(dir_);
        platform.create_private_directory(dir.string());
        dir /= kLedgerDirName;
        platform.create_private_directory(dir.string());
        dir /= hex.substr(0, 1);
        platform.create_private_directory(dir.string());
        dir /= hex.substr(1, 1);
        platform.create_private_directory(dir.string());
        dir /= hex.substr(2, 1);
        platform.create_private_directory(dir.string());
    }

    BucketState& load_bucket(uint16_t bucket)
    {
        auto found = buckets_.find(bucket);
        if (found != buckets_.end() && found->second.loaded)
            return found->second;

        BucketState& state = buckets_[bucket];
        state.loaded = true;
        const std::string path = path_for_bucket(bucket);
        std::error_code ec;
        const fs::file_status status = fs::status(path, ec);
        if (status.type() == fs::file_type::not_found) {
            state.exists = false;
            return state;
        }
        if (ec)
            throw std::runtime_error(
                "QslLedger: cannot stat " + path + ": " + ec.message());
        if (!fs::is_regular_file(status))
            throw std::runtime_error("QslLedger: not a regular file: " + path);

        std::string text = read_text_file(path);
        state.exists = true;
        if (!text.empty() && text.back() != '\n') {
            const std::size_t newline = text.rfind('\n');
            const std::size_t usable = newline == std::string::npos ? 0 : newline + 1;
            const uint64_t discarded = static_cast<uint64_t>(text.size() - usable);
            Log::warn() << "QslLedger: " << path << ": repaired a torn tail, discarding "
                        << discarded << " bytes";
            fs::resize_file(path, usable, ec);
            if (ec) {
                throw std::runtime_error(
                    "QslLedger: cannot truncate " + path + ": " + ec.message());
            }
            ++stats_.repaired_tails;
            text.resize(usable);
        }
        state.file_size = text.size();
        if (text.empty()) {
            state.needs_rewrite = true;
            ++stats_.buckets_loaded;
            return state;
        }

        std::size_t offset = 0;
        const std::size_t first_newline = text.find('\n');
        const std::string header = text.substr(0, first_newline);
        offset = first_newline + 1;
        bool header_ok = true;
        std::string header_problem;
        try {
            const nlohmann::json j = parse_json_bounded(header);
            require_known_fields(j, path + " header", {"format", "version", "bucket"});
            if (require_string(j, "format", path + " header") != kLedgerFormat)
                throw std::runtime_error("unexpected format");
            const uint64_t version = require_uint64(j, "version", path + " header");
            if (version != QslLedger::kFormatVersion)
                throw std::runtime_error("unsupported format version");
            if (require_string(j, "bucket", path + " header") != bucket_hex(bucket))
                throw std::runtime_error("bucket does not match file path");
        } catch (const std::exception& e) {
            header_ok = false;
            header_problem = e.what();
        }
        if (!header_ok) {
            Log::error() << "QslLedger: " << path << ": invalid header: " << header_problem
                         << "; treating bucket as empty";
            ++stats_.corrupt_headers;
            state.results.clear();
            state.works.clear();
            state.needs_rewrite = true;
            ++stats_.buckets_loaded;
            return state;
        }

        std::size_t line_number = 1;
        while (offset < text.size()) {
            const std::size_t newline = text.find('\n', offset);
            if (newline == std::string::npos)
                break;
            const std::string line = text.substr(offset, newline - offset);
            offset = newline + 1;
            ++line_number;
            if (line.empty())
                continue;
            if (line.size() > QslLedger::kMaxLineBytes) {
                Log::error() << "QslLedger: " << path << ": line " << line_number
                             << " exceeds " << QslLedger::kMaxLineBytes
                             << " bytes; ignoring";
                ++stats_.malformed_lines;
                continue;
            }
            try {
                const nlohmann::json j = parse_json_bounded(line);
                require_object(j, path + ": line " + std::to_string(line_number));
                const std::string type = require_string(
                    j, "type", path + ": line " + std::to_string(line_number));
                const std::string ctx = path + ": line " + std::to_string(line_number);
                if (type == "work") {
                    require_known_fields(j, ctx, {"type", "matchHash", "entryIds", "attempt"});
                    const Hash256 match_hash = require_hash(j, "matchHash", ctx);
                    if (bucket_of(match_hash) != bucket)
                        throw std::runtime_error("match hash is not in this bucket");
                    const uint64_t attempt = require_uint64(j, "attempt", ctx);
                    if (attempt == 0)
                        throw std::runtime_error("attempt must be positive");
                    const nlohmann::json& ids_json = require_field(j, "entryIds", ctx);
                    if (!ids_json.is_array())
                        throw std::runtime_error("entryIds must be an array");
                    WorkState& work = state.works[match_hash];
                    if (attempt > work.max_attempt)
                        work.max_attempt = attempt;
                    std::set<Hash256>& pending = work.pending[attempt];
                    for (const nlohmann::json& id_json : ids_json) {
                        if (!id_json.is_string()
                            || !is_lower_hex_string(id_json.get<std::string>(), 64)) {
                            throw std::runtime_error(
                                "entryIds entries must be 64 lowercase hex digits");
                        }
                        pending.insert(Hash256::from_hex(id_json.get<std::string>()));
                    }
                } else if (type == "done") {
                    require_known_fields(j, ctx, {"type", "matchHash", "throughAttempt"});
                    const Hash256 match_hash = require_hash(j, "matchHash", ctx);
                    if (bucket_of(match_hash) != bucket)
                        throw std::runtime_error("match hash is not in this bucket");
                    const uint64_t through = require_uint64(j, "throughAttempt", ctx);
                    if (through == 0)
                        throw std::runtime_error("throughAttempt must be positive");
                    WorkState& work = state.works[match_hash];
                    if (through > work.max_attempt)
                        work.max_attempt = through;
                    for (auto it = work.pending.begin(); it != work.pending.end();) {
                        if (it->first <= through)
                            it = work.pending.erase(it);
                        else
                            ++it;
                    }
                } else if (type == "result") {
                    const QslLedgerResult result = parse_result(j, ctx);
                    state.results[result_key_of(result)] = result;
                } else {
                    throw std::runtime_error("unknown line type \"" + type + "\"");
                }
            } catch (const std::exception& e) {
                Log::error() << "QslLedger: " << path << ": malformed line "
                             << line_number << ": " << e.what();
                ++stats_.malformed_lines;
            }
        }
        ++stats_.buckets_loaded;
        return state;
    }

    void append_text(uint16_t bucket,
                     BucketState& state,
                     const std::string& text)
    {
        const std::string path = path_for_bucket(bucket);
        if (!state.exists || state.needs_rewrite || state.file_size == 0) {
            ensure_bucket_dirs(bucket);
            const std::string content = header_line(bucket) + text;
            Platform::instance().write_file_atomic(path, content);
            state.exists = true;
            state.needs_rewrite = false;
            state.file_size = content.size();
            return;
        }

        std::error_code ec;
        const uintmax_t actual = fs::file_size(path, ec);
        if (ec)
            throw std::runtime_error(
                "QslLedger: cannot stat " + path + ": " + ec.message());
        if (actual > state.file_size) {
            const uint64_t discarded = static_cast<uint64_t>(actual - state.file_size);
            Log::warn() << "QslLedger: " << path << ": repaired a torn tail before append, "
                        << "discarding " << discarded << " bytes";
            fs::resize_file(path, state.file_size, ec);
            if (ec) {
                throw std::runtime_error(
                    "QslLedger: cannot truncate " + path + ": " + ec.message());
            }
            ++stats_.repaired_tails;
        } else if (actual < state.file_size) {
            throw std::runtime_error(
                "QslLedger: " + path + " shrank from " + std::to_string(state.file_size)
                + " to " + std::to_string(actual) + " bytes while in use");
        }

        Platform& platform = Platform::instance();
        if (!platform.file_is_private(path)) {
            if (!platform.make_file_private(path)) {
                throw std::runtime_error(
                    "QslLedger: cannot restrict " + path + " to owner-only access");
            }
        }
        std::ofstream out(path, std::ios::binary | std::ios::app);
        if (!out)
            throw std::runtime_error("QslLedger: cannot open " + path + " for append");
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        out.flush();
        if (!out) {
            throw std::runtime_error("QslLedger: append failed on " + path);
        }
        out.close();
        if (!out) {
            throw std::runtime_error("QslLedger: close failed on " + path);
        }
        state.file_size += text.size();
    }

    uint64_t record_work(const Hash256& match_hash,
                         const std::vector<Hash256>& entry_ids)
    {
        if (entry_ids.empty())
            return 0;
        std::vector<Hash256> sorted = entry_ids;
        std::sort(sorted.begin(), sorted.end());
        sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());

        const uint16_t bucket = bucket_of(match_hash);
        BucketState& state = load_bucket(bucket);
        const auto found = state.works.find(match_hash);
        const uint64_t previous =
            found == state.works.end() ? 0 : found->second.max_attempt;
        const uint64_t attempt = previous + 1;
        const std::string text = work_lines(match_hash, sorted, attempt);
        append_text(bucket, state, text);

        WorkState& work = state.works[match_hash];
        work.max_attempt = attempt;
        std::set<Hash256>& pending = work.pending[attempt];
        for (const Hash256& id : sorted)
            pending.insert(id);
        Log::debug() << "QslLedger: " << dir_ << ": work " << match_hash.to_hex()
                     << " attempt " << attempt << ": " << sorted.size()
                     << " changed entries";
        return attempt;
    }

    void mark_work_done(const Hash256& match_hash, uint64_t through_attempt)
    {
        if (through_attempt == 0)
            return;
        const uint16_t bucket = bucket_of(match_hash);
        BucketState& state = load_bucket(bucket);
        const std::string text = done_line(match_hash, through_attempt);
        append_text(bucket, state, text);

        WorkState& work = state.works[match_hash];
        if (through_attempt > work.max_attempt)
            work.max_attempt = through_attempt;
        for (auto it = work.pending.begin(); it != work.pending.end();) {
            if (it->first <= through_attempt)
                it = work.pending.erase(it);
            else
                ++it;
        }
        Log::debug() << "QslLedger: " << dir_ << ": work done " << match_hash.to_hex()
                     << " through attempt " << through_attempt;
    }

    std::vector<QslLedgerWork> pending_work()
    {
        const fs::path ledger_root = fs::path(dir_) / kLedgerDirName;
        const std::set<uint16_t> existing = scan_ledger_buckets(ledger_root);
        for (const uint16_t bucket : existing)
            (void)load_bucket(bucket);

        std::vector<QslLedgerWork> out;
        for (const auto& bucket_entry : buckets_) {
            const BucketState& state = bucket_entry.second;
            for (const auto& work_entry : state.works) {
                const WorkState& work = work_entry.second;
                std::set<Hash256> ids;
                for (const auto& pending : work.pending) {
                    ids.insert(pending.second.begin(), pending.second.end());
                }
                if (ids.empty())
                    continue;
                QslLedgerWork item;
                item.match_hash = work_entry.first;
                item.entry_ids.assign(ids.begin(), ids.end());
                item.attempt = work.max_attempt;
                out.push_back(std::move(item));
            }
        }
        for (std::size_t i = 0; i < out.size(); ++i) {
            for (std::size_t j = i + 1; j < out.size(); ++j) {
                if (out[j].match_hash < out[i].match_hash)
                    std::swap(out[i], out[j]);
            }
        }
        return out;
    }

    std::optional<QslLedgerResult> lookup_result(const Hash256& match_hash,
                                                 const QslLedgerInput& first,
                                                 const QslLedgerInput& second)
    {
        QslLedgerResult probe;
        if (!QslLedger::canonical_input_order(first, second, probe.input_a, probe.input_b))
            throw std::invalid_argument(
                "QslLedger::lookup_result: input entry ids must differ");
        const uint16_t bucket = bucket_of(match_hash);
        BucketState& state = load_bucket(bucket);
        const auto found = state.results.find(result_key_of(probe));
        if (found == state.results.end())
            return std::nullopt;
        return found->second;
    }

    void append_result(uint16_t bucket, BucketState& state, QslLedgerResult result)
    {
        normalize_result(result, "QslLedger::record_result");
        const std::string text = result_line(result);
        append_text(bucket, state, text);
        state.results[result_key_of(result)] = std::move(result);
    }

    void record_result(const Hash256& match_hash, const QslLedgerResult& result)
    {
        if (result.outcome == QslLedgerOutcome::qsl) {
            throw std::invalid_argument(
                "QslLedger::record_result: qsl outcome requires record_production_result");
        }
        const uint16_t bucket = bucket_of(match_hash);
        BucketState& state = load_bucket(bucket);
        append_result(bucket, state, result);
        Log::debug() << "QslLedger: " << dir_ << ": result " << match_hash.to_hex()
                     << " outcome " << qsl_ledger_outcome_name(result.outcome)
                     << (result.reason.empty() ? std::string() : " reason " + result.reason);
    }

    void record_production_result(const Hash256& match_hash,
                                  const QslLedgerResult& input,
                                  const QslRecordStore& qsl_store,
                                  const std::string& node_id,
                                  const crypto::KeyPair& node_key)
    {
        if (input.outcome != QslLedgerOutcome::qsl) {
            throw std::invalid_argument(
                "QslLedger::record_production_result: result outcome must be qsl");
        }
        QslLedgerResult result = input;
        normalize_result(result, "QslLedger::record_production_result");
        std::vector<std::string> missing;
        std::string detail;
        if (!QslLedger::verify_persisted_qsl(
                result, qsl_store, node_id, node_key, &missing, &detail)) {
            throw std::runtime_error(
                "QslLedger::record_production_result: refusing production result before "
                "QSL persistence: " + detail);
        }
        const uint16_t bucket = bucket_of(match_hash);
        BucketState& state = load_bucket(bucket);
        append_result(bucket, state, std::move(result));
        Log::debug() << "QslLedger: " << dir_ << ": production result "
                     << match_hash.to_hex() << " qsl " << input.qsl_id << " with "
                     << input.advisory_digests.size() << " advisories";

        const auto work_it = state.works.find(match_hash);
        if (work_it == state.works.end() || work_it->second.pending.empty())
            return;
        try {
            compact_bucket(bucket, &match_hash);
            Log::debug() << "QslLedger: " << dir_ << ": compacted completed work for "
                         << match_hash.to_hex() << " after production result";
        } catch (const std::exception& e) {
            Log::error() << "QslLedger: " << dir_ << ": production result for "
                         << match_hash.to_hex()
                         << " recorded, but immediate work compaction failed: " << e.what();
        }
    }

    void compact_bucket(uint16_t bucket, const Hash256* drop_work_match = nullptr)
    {
        BucketState& state = load_bucket(bucket);
        if (!state.exists)
            return;
        std::string content = header_line(bucket);
        for (const auto& work_entry : state.works) {
            if (drop_work_match && work_entry.first == *drop_work_match)
                continue;
            const WorkState& work = work_entry.second;
            std::set<Hash256> ids;
            for (const auto& pending : work.pending)
                ids.insert(pending.second.begin(), pending.second.end());
            if (ids.empty())
                continue;
            std::vector<Hash256> sorted(ids.begin(), ids.end());
            content += work_lines(work_entry.first, sorted, work.max_attempt);
        }
        for (const auto& result_entry : state.results)
            content += result_line(result_entry.second);

        const std::string path = path_for_bucket(bucket);
        ensure_bucket_dirs(bucket);
        Platform::instance().write_file_atomic(path, content);
        state.exists = true;
        state.needs_rewrite = false;
        state.file_size = content.size();
        if (drop_work_match) {
            const auto work_it = state.works.find(*drop_work_match);
            if (work_it != state.works.end())
                work_it->second.pending.clear();
        }
        ++stats_.compacted_buckets;
        Log::debug() << "QslLedger: " << dir_ << ": compacted bucket "
                     << bucket_hex(bucket) << " to " << content.size() << " bytes, "
                     << state.results.size() << " results";
    }

    void compact()
    {
        const fs::path ledger_root = fs::path(dir_) / kLedgerDirName;
        const std::set<uint16_t> existing = scan_ledger_buckets(ledger_root);
        for (const uint16_t bucket : existing)
            compact_bucket(bucket);
    }

    QslLedgerStats stats() const
    {
        QslLedgerStats out = stats_;
        out.buckets_loaded = buckets_.size();
        out.results = 0;
        out.pending_work = 0;
        for (const auto& bucket_entry : buckets_) {
            const BucketState& state = bucket_entry.second;
            out.results += state.results.size();
            for (const auto& work_entry : state.works) {
                bool any = false;
                for (const auto& pending : work_entry.second.pending) {
                    if (!pending.second.empty()) {
                        any = true;
                        break;
                    }
                }
                if (any)
                    ++out.pending_work;
            }
        }
        return out;
    }

    std::string dir_;
    std::map<uint16_t, BucketState> buckets_;
    QslLedgerStats stats_;
};

// ---------------------------------------------------------------------------
// QslLedger
// ---------------------------------------------------------------------------

QslLedger::QslLedger(const std::string& dir)
    : impl_(std::make_unique<Impl>(dir))
{
    if (dir.empty()) {
        throw std::invalid_argument(
            "QslLedger: empty state directory would put ledger files in the working "
            "directory");
    }
}

QslLedger::~QslLedger() = default;

const std::string&
QslLedger::directory() const
{
    return impl_->directory();
}

uint16_t
QslLedger::bucket_of(const Hash256& match_hash)
{
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(match_hash.bytes()[0]) << 8)
        | static_cast<uint16_t>(match_hash.bytes()[1]));
}

std::string
QslLedger::path_for_bucket(uint16_t bucket) const
{
    return impl_->path_for_bucket(bucket);
}

std::string
QslLedger::path_for(const Hash256& match_hash) const
{
    return impl_->path_for(match_hash);
}

bool
QslLedger::canonical_input_order(const QslLedgerInput& first,
                                 const QslLedgerInput& second,
                                 QslLedgerInput& input_a,
                                 QslLedgerInput& input_b)
{
    if (first.entry_id == second.entry_id)
        return false;
    if (first.entry_id < second.entry_id) {
        input_a = first;
        input_b = second;
    } else {
        input_a = second;
        input_b = first;
    }
    return true;
}

uint64_t
QslLedger::record_work(const Hash256& match_hash,
                       const std::vector<Hash256>& entry_ids)
{
    return impl_->record_work(match_hash, entry_ids);
}

void
QslLedger::mark_work_done(const Hash256& match_hash, uint64_t through_attempt)
{
    impl_->mark_work_done(match_hash, through_attempt);
}

std::vector<QslLedgerWork>
QslLedger::pending_work()
{
    return impl_->pending_work();
}

std::optional<QslLedgerResult>
QslLedger::lookup_result(const Hash256& match_hash,
                         const QslLedgerInput& first,
                         const QslLedgerInput& second)
{
    return impl_->lookup_result(match_hash, first, second);
}

void
QslLedger::record_result(const Hash256& match_hash, const QslLedgerResult& result)
{
    impl_->record_result(match_hash, result);
}

void
QslLedger::record_production_result(const Hash256& match_hash,
                                    const QslLedgerResult& result,
                                    const QslRecordStore& qsl_store,
                                    const std::string& node_id,
                                    const crypto::KeyPair& node_key)
{
    impl_->record_production_result(match_hash, result, qsl_store, node_id, node_key);
}

bool
QslLedger::verify_persisted_qsl(const QslLedgerResult& input,
                                const QslRecordStore& qsl_store,
                                const std::string& node_id,
                                const crypto::KeyPair& node_key,
                                std::vector<std::string>* missing_advisory_digests,
                                std::string* detail)
{
    if (missing_advisory_digests)
        missing_advisory_digests->clear();
    if (detail)
        detail->clear();

    if (input.outcome != QslLedgerOutcome::qsl) {
        if (detail)
            *detail = "result is not a qsl outcome";
        return false;
    }
    QslLedgerResult result = input;
    try {
        normalize_result(result, "QslLedger::verify_persisted_qsl");
    } catch (const std::exception& e) {
        if (detail)
            *detail = e.what();
        return false;
    }

    QslRecord record;
    std::string problem;
    if (!load_and_verify_qsl_record(
            result.qsl_id, qsl_store, node_id, node_key, record, problem)) {
        if (detail)
            *detail = problem;
        return false;
    }
    if (!result_calls_match_qsl(result, record.qsl)) {
        if (detail)
            *detail = "ledger result callsigns/revisions do not match the QSL";
        return false;
    }

    std::vector<std::string> missing;
    for (const std::string& digest : result.advisory_digests) {
        bool found = false;
        for (const QslAdvisoryRecord& advisory_record : record.advisories) {
            std::string actual;
            try {
                actual = advisory_digest(advisory_record.advisory);
            } catch (const std::exception&) {
                continue;
            }
            if (actual != digest)
                continue;
            if (own_advisory_signature_present(
                    record, advisory_record, node_id, node_key)) {
                found = true;
            }
            break;
        }
        if (!found)
            missing.push_back(digest);
    }
    if (!missing.empty()) {
        if (missing_advisory_digests)
            *missing_advisory_digests = missing;
        if (detail)
            *detail = "QSL record lacks this node's verified advisory signature";
        return false;
    }
    return true;
}

QslLedgerSkipDecision
QslLedger::evaluate_skip(const QslLedgerResult& input,
                         const QslRecordStore& qsl_store,
                         const std::string& node_id,
                         const crypto::KeyPair& node_key)
{
    QslLedgerSkipDecision decision;
    decision.result = input;
    switch (input.outcome) {
        case QslLedgerOutcome::key_unavailable:
            decision.action = QslLedgerSkipAction::retryable_key;
            decision.detail = "key_unavailable result does not suppress retry";
            return decision;
        case QslLedgerOutcome::invalid:
            decision.action = QslLedgerSkipAction::skip_validation;
            decision.detail = "final invalid result";
            return decision;
        case QslLedgerOutcome::stale: {
            QslRecord record;
            std::string problem;
            if (load_and_verify_qsl_record(
                    input.qsl_id, qsl_store, node_id, node_key, record, problem)) {
                decision.action = QslLedgerSkipAction::skip_validation;
                decision.detail = "stale result with existing QSL verified";
            } else {
                decision.action = QslLedgerSkipAction::none;
                decision.detail = problem;
            }
            return decision;
        }
        case QslLedgerOutcome::qsl: {
            std::vector<std::string> missing;
            std::string problem;
            if (verify_persisted_qsl(
                    input, qsl_store, node_id, node_key, &missing, &problem)) {
                decision.action = QslLedgerSkipAction::skip_validation;
                decision.detail = "QSL and own signatures verified";
            } else if (!missing.empty()) {
                decision.action = QslLedgerSkipAction::advisory_only;
                decision.missing_advisory_digests = missing;
                decision.detail = problem;
            } else {
                decision.action = QslLedgerSkipAction::none;
                decision.detail = problem;
            }
            return decision;
        }
    }
    return decision;
}

QslLedgerSkipDecision
QslLedger::lookup_skip(const Hash256& match_hash,
                       const QslLedgerInput& first,
                       const QslLedgerInput& second,
                       const QslRecordStore& qsl_store,
                       const std::string& node_id,
                       const crypto::KeyPair& node_key)
{
    QslLedgerSkipDecision decision;
    const std::optional<QslLedgerResult> result =
        lookup_result(match_hash, first, second);
    if (!result) {
        decision.action = QslLedgerSkipAction::none;
        decision.detail = "no ledger result for this input pair";
        return decision;
    }
    return evaluate_skip(*result, qsl_store, node_id, node_key);
}

void
QslLedger::compact_bucket(const Hash256& match_hash)
{
    impl_->compact_bucket(bucket_of(match_hash));
}

void
QslLedger::compact()
{
    impl_->compact();
}

QslLedgerStats
QslLedger::stats() const
{
    return impl_->stats();
}

} // namespace dqvn
