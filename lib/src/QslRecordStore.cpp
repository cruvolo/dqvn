// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QslRecordStore.h"

#include "ClientRecordFile.h"
#include "Identity.h"
#include "Log.h"
#include "Message.h"
#include "Platform.h"
#include "Qso.h"
#include "crypto/KeyPair.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace dqvn
{
namespace
{

// The error context for a codec entry point: the file path when supplied,
// otherwise the type name.
std::string
base_context(const std::string& path, const char* type_name)
{
    return path.empty() ? std::string(type_name) : path;
}

// Qualify a nested field context with its parent.
std::string
child_context(const std::string& parent, const std::string& child)
{
    return parent + ": " + child;
}

// Render "field[index]" for an array element in error messages.
std::string
indexed_field(const char* field, std::size_t index)
{
    return std::string(field) + "[" + std::to_string(index) + "]";
}

// Throw a std::runtime_error naming the context, field and detail.
[[noreturn]] void
fail(const std::string& ctx, const std::string& field, const std::string& detail)
{
    throw std::runtime_error(ctx + ": field \"" + field + "\" " + detail);
}

bool
is_lower_hex_digit(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

// Reconstruct the QSL record ID a store path encodes:
// <root>/<d0>/<d1>/<d2>/<d3..63>.json -> d0+d1+d2+d3..63.  Throws naming the
// path when the layout is malformed.
std::string
id_from_record_path(const std::string& root, const std::string& path)
{
    const fs::path relative = fs::path(path).lexically_relative(fs::path(root));
    std::vector<std::string> parts;
    for (const fs::path& part : relative)
        parts.push_back(part.string());
    if (parts.size() != 4) {
        throw std::runtime_error(
            path + ": record path has " + std::to_string(parts.size())
            + " components, expected 4 (three nibble directories and a .json file)");
    }
    for (std::size_t i = 0; i < 3; ++i) {
        if (parts[i].size() != 1 || !is_lower_hex_digit(parts[i][0])) {
            throw std::runtime_error(
                path + ": record path component \"" + parts[i]
                + "\" is not a single lowercase hex nibble");
        }
    }
    const std::string& name = parts[3];
    const std::string suffix = ".json";
    if (name.size() != 61 + suffix.size()
        || name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
        throw std::runtime_error(
            path + ": record file name must be 61 lowercase hex digits plus .json");
    }
    const std::string stem = name.substr(0, 61);
    for (const char c : stem) {
        if (!is_lower_hex_digit(c)) {
            throw std::runtime_error(
                path + ": record file name \"" + name + "\" is not lowercase hexadecimal");
        }
    }
    const std::string id = parts[0] + parts[1] + parts[2] + stem;
    client_record::require_hex_digest(id);
    return id;
}

// True when two signature entries name the same tuple; local/published flags
// are local metadata and do not change signature identity.
bool
same_signer(const QslSignedByEntry& a, const QslSignedByEntry& b)
{
    return a.nodeId == b.nodeId
        && a.signature == b.signature
        && a.nodePublicKeyFingerprint == b.nodePublicKeyFingerprint;
}

// True when two notice metadata entries are identical.
bool
same_notice(const QslNotice& a, const QslNotice& b)
{
    return a.msgId == b.msgId
        && a.sourceNodeId == b.sourceNodeId
        && a.issuedAt == b.issuedAt
        && a.updatedAt == b.updatedAt
        && a.receivedAt == b.receivedAt;
}

// True when `entry` is already present in `entries` by signature tuple.
bool
contains_signer(const std::vector<QslSignedByEntry>& entries,
                const QslSignedByEntry& entry)
{
    for (const QslSignedByEntry& existing : entries) {
        if (same_signer(existing, entry))
            return true;
    }
    return false;
}

// Validate one signature entry: node id shape, non-empty signature, valid
// node key fingerprint, and the local/published relationship.
void
validate_signer_entry(const QslSignedByEntry& entry,
                      const std::string& ctx,
                      const std::string& field)
{
    if (!is_valid_node_id(entry.nodeId))
        fail(ctx, field + ".nodeId", "must be a valid node id (N_...)");
    if (entry.signature.empty())
        fail(ctx, field + ".signature", "must not be empty");
    try {
        crypto::KeyPair::fingerprint_bytes_from_wire(entry.nodePublicKeyFingerprint);
    } catch (const std::exception& e) {
        fail(ctx, field + ".nodePublicKeyFingerprint",
             std::string("is not a valid key fingerprint: ") + e.what());
    }
    if (entry.published && !entry.local)
        fail(ctx, field + ".published", "must not be set without local");
}

// Validate a list of signatures and reject duplicate tuples.
void
validate_signer_list(const std::vector<QslSignedByEntry>& entries,
                     const std::string& ctx,
                     const std::string& field)
{
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const std::string entry_field = indexed_field(field.c_str(), i);
        validate_signer_entry(entries[i], ctx, entry_field);
        for (std::size_t j = 0; j < i; ++j) {
            if (same_signer(entries[i], entries[j])) {
                fail(ctx, entry_field,
                     "duplicates an earlier signature entry");
            }
        }
    }
}

// Validate one advisory record: canonical advisory shape, resubmit callsigns
// and revisions matching the qsl calls, and verified/pending signature lists.
void
validate_advisory_record(const QslAdvisoryRecord& entry,
                         const QslBody& qsl,
                         const std::string& ctx,
                         const std::string& field)
{
    std::string canonical;
    try {
        canonical = canonical_advisory_bytes(entry.advisory);
    } catch (const std::exception& e) {
        fail(ctx, field + ".advisory", std::string("is invalid: ") + e.what());
    }
    (void)canonical;

    for (std::size_t i = 0; i < entry.advisory.resubmit.size(); ++i) {
        const std::string& callsign = entry.advisory.resubmit[i];
        int64_t expected = 0;
        if (callsign == qsl.call1.callsign) {
            expected = qsl.call1.revision;
        } else if (callsign == qsl.call2.callsign) {
            expected = qsl.call2.revision;
        } else {
            fail(ctx, field + ".advisory.resubmit[" + std::to_string(i) + "]",
                 "callsign is not in qsl.call1 or qsl.call2");
        }
        if (entry.advisory.revision[i] != expected) {
            fail(ctx, field + ".advisory.revision[" + std::to_string(i) + "]",
                 "does not match the qsl revision for \"" + callsign + "\"");
        }
    }

    validate_signer_list(entry.signedBy, ctx, field + ".signedBy");
    validate_signer_list(entry.pendingSignedBy, ctx, field + ".pendingSignedBy");
    for (const QslSignedByEntry& pending : entry.pendingSignedBy) {
        if (contains_signer(entry.signedBy, pending)) {
            fail(ctx, field + ".pendingSignedBy",
                 "contains a signature that is also verified");
        }
    }
}

// The record-level invariants shared by validate() and from_json(): version,
// id, raw qsl agreement, signature/advisory uniqueness and notices.
void
validate_record_fields(const QslRecord& record, const std::string& ctx)
{
    if (record.recordVersion != QslRecord::kCurrentRecordVersion) {
        fail(ctx, "recordVersion",
             "must be " + std::to_string(QslRecord::kCurrentRecordVersion)
             + " (got " + std::to_string(record.recordVersion)
             + "); unsupported record version");
    }
    if (!client_record::is_hex_digest(record.qslRecordId))
        fail(ctx, "qslRecordId", "must be exactly 64 lowercase hexadecimal digits");

    const QslValidationResult body_result = validate_qsl_body_json(record.qsl.to_json());
    if (!body_result.ok())
        fail(ctx, "qsl", body_result.message());

    const QslRecordId computed = qsl_record_id(record.qsl);
    if (record.qslRecordId != computed.hex) {
        fail(ctx, "qslRecordId",
             "does not equal the computed qsl record id \"" + computed.hex + "\"");
    }

    if (record.rawQsl.empty())
        fail(ctx, "rawQsl", "must not be empty");
    nlohmann::json raw_json;
    try {
        raw_json = nlohmann::json::parse(record.rawQsl);
    } catch (const nlohmann::json::exception& e) {
        fail(ctx, "rawQsl", std::string("is not valid JSON: ") + e.what());
    }
    if (!raw_json.is_object())
        fail(ctx, "rawQsl", "must be a JSON object");
    std::string raw_canonical;
    try {
        raw_canonical = canonical_qsl_bytes(raw_json);
    } catch (const std::exception& e) {
        fail(ctx, "rawQsl", std::string("is not a valid qsl object: ") + e.what());
    }
    if (raw_canonical != canonical_qsl_bytes(record.qsl))
        fail(ctx, "rawQsl", "does not match the parsed qsl content");

    validate_signer_list(record.signedBy, ctx, "signedBy");
    validate_signer_list(record.pendingSignedBy, ctx, "pendingSignedBy");
    for (const QslSignedByEntry& pending : record.pendingSignedBy) {
        if (contains_signer(record.signedBy, pending))
            fail(ctx, "pendingSignedBy", "contains a signature that is also verified");
    }

    std::set<std::string> advisory_identities;
    for (std::size_t i = 0; i < record.advisories.size(); ++i) {
        const std::string field = indexed_field("advisories", i);
        validate_advisory_record(record.advisories[i], record.qsl, ctx, field);
        std::string identity;
        try {
            identity = canonical_advisory_bytes(record.advisories[i].advisory);
        } catch (const std::exception&) {
            identity.clear();
        }
        if (!identity.empty() && !advisory_identities.insert(identity).second) {
            fail(ctx, field + ".advisory",
                 "duplicates an earlier advisory identity");
        }
    }

    for (std::size_t i = 0; i < record.notices.size(); ++i) {
        const std::string field = indexed_field("notices", i);
        const QslNotice& notice = record.notices[i];
        if (notice.msgId.empty())
            fail(ctx, field + ".msgId", "must not be empty");
        if (!is_valid_node_id(notice.sourceNodeId))
            fail(ctx, field + ".sourceNodeId", "must be a valid node id (N_...)");
        if (notice.issuedAt < 0)
            fail(ctx, field + ".issuedAt", "must not be negative");
        if (notice.updatedAt && *notice.updatedAt <= 0) {
            fail(ctx, field + ".updatedAt",
                 "must be a positive timestamp when present");
        }
        if (notice.receivedAt < 0)
            fail(ctx, field + ".receivedAt", "must not be negative");
    }

    if (record.firstSeenAt < 0)
        fail(ctx, "firstSeenAt", "must not be negative");
    if (record.updatedAt < 0)
        fail(ctx, "updatedAt", "must not be negative");
}

// Read, parse and validate one record file, then recover the exact raw qsl
// bytes from the file text so the signatures over that object remain verifiable.
QslRecord
load_record_at(const std::string& path, const std::string& expected_id)
{
    const std::string text = client_record::read_file_bounded(path);
    const nlohmann::json j = client_record::parse_json(text, path);
    QslRecord record;
    try {
        record = QslRecord::from_json(j, path);
    } catch (const std::exception& e) {
        throw std::runtime_error(std::string(e.what()));
    }
    if (record.qslRecordId != expected_id) {
        throw std::runtime_error(
            path + ": qslRecordId \"" + record.qslRecordId
            + "\" does not match the requested record ID \"" + expected_id + "\"");
    }
    try {
        record.rawQsl = extract_qsl_raw_json(text);
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }
    try {
        record.validate();
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }
    Log::debug() << "QslRecordStore: loaded " << record.qslRecordId << " from " << path
                 << " (" << record.rawQsl.size() << " raw qsl bytes, "
                 << record.signedBy.size() << " verified signatures, "
                 << record.pendingSignedBy.size() << " pending signatures, "
                 << record.advisories.size() << " advisories, "
                 << record.notices.size() << " notices)";
    return record;
}

// The store's persisted store-wide monotonic updatedAt clock.  The file is
// not a record: its name does not end in ".json", so the record scan ignores
// it.  A missing clock file is initialized from the greatest updatedAt among
// existing valid records, so an older store never regresses on upgrade.
constexpr const char* kClockFileName = "qsl-clock";
constexpr std::size_t kMaxClockFileBytes = 4096;

std::string
clock_file_path(const std::string& dir)
{
    return (fs::path(dir) / kClockFileName).string();
}

struct StoreClockState
{
    int64_t lastAssigned = 0;
    bool persisted = false;
};

StoreClockState
load_store_clock_locked(const std::string& dir)
{
    const std::string path = clock_file_path(dir);
    std::error_code ec;
    const fs::file_status status = fs::status(path, ec);
    if (status.type() == fs::file_type::not_found) {
        StoreClockState state;
        for (const std::string& record_path : client_record::scan_record_files(dir)) {
            try {
                const std::string id = id_from_record_path(dir, record_path);
                const QslRecord record = load_record_at(record_path, id);
                state.lastAssigned = std::max(state.lastAssigned, record.updatedAt);
            } catch (const std::exception&) {
                // A corrupt record is reported when it is loaded or written;
                // it contributes nothing to the clock baseline.
            }
        }
        return state;
    }
    if (ec)
        throw std::runtime_error("QslRecordStore: cannot stat " + path + ": " + ec.message());
    if (!fs::is_regular_file(status))
        throw std::runtime_error(path + ": not a regular file");
    const nlohmann::json j = client_record::read_json_file(path, kMaxClockFileBytes);
    if (!j.is_object())
        throw std::runtime_error(path + ": expected a JSON object");
    const int64_t value =
        client_record::require_integer_field(j, "lastAssignedUpdatedAt", path);
    if (value < 0)
        throw std::runtime_error(path + ": field \"lastAssignedUpdatedAt\" must not be negative");
    StoreClockState state;
    state.lastAssigned = value;
    state.persisted = true;
    return state;
}

void
write_store_clock_locked(const std::string& dir, int64_t value)
{
    const std::string path = clock_file_path(dir);
    Platform::instance().create_private_directory(dir);
    nlohmann::json j;
    j["lastAssignedUpdatedAt"] = value;
    Platform::instance().write_file_atomic(path, client_record::compact_json(j));
}

int64_t
assign_store_updated_at_locked(const std::string& dir, int64_t requested)
{
    if (requested < 0)
        return requested;
    const StoreClockState clock = load_store_clock_locked(dir);
    const int64_t assigned = std::max(requested, clock.lastAssigned);
    if (!clock.persisted || assigned != clock.lastAssigned)
        write_store_clock_locked(dir, assigned);
    return assigned;
}

bool
same_signer_sequence(const std::vector<QslSignedByEntry>& a,
                     const std::vector<QslSignedByEntry>& b)
{
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (!same_signer(a[i], b[i]))
            return false;
    }
    return true;
}

// Compare record content while ignoring local-only flags and notice metadata.
// A content change advances updatedAt; marking a signature published does not.
bool
record_content_changed(const QslRecord& before, const QslRecord& after)
{
    if (before.qslRecordId != after.qslRecordId || before.rawQsl != after.rawQsl)
        return true;
    if (!same_signer_sequence(before.signedBy, after.signedBy))
        return true;
    if (!same_signer_sequence(before.pendingSignedBy, after.pendingSignedBy))
        return true;
    if (before.advisories.size() != after.advisories.size())
        return true;
    for (std::size_t i = 0; i < before.advisories.size(); ++i) {
        std::string before_identity;
        std::string after_identity;
        try {
            before_identity = canonical_advisory_bytes(before.advisories[i].advisory);
            after_identity = canonical_advisory_bytes(after.advisories[i].advisory);
        } catch (const std::exception&) {
            return true;
        }
        if (before_identity != after_identity)
            return true;
        if (!same_signer_sequence(before.advisories[i].signedBy,
                                  after.advisories[i].signedBy))
            return true;
        if (!same_signer_sequence(before.advisories[i].pendingSignedBy,
                                  after.advisories[i].pendingSignedBy))
            return true;
    }
    return false;
}

// Append one member to a compact JSON object string, preserving key order.
void
append_member(std::string& out, bool& first, const char* key, const std::string& value_json)
{
    if (!first)
        out += ",";
    first = false;
    out += nlohmann::json(key).dump();
    out += ":";
    out += value_json;
}

// Serialize a record to its compact file text, embedding rawQsl verbatim so
// the exact signed qsl bytes survive the round trip.
std::string
serialize_record_text(const QslRecord& record)
{
    record.validate();

    nlohmann::json advisories = nlohmann::json::array();
    for (const QslAdvisoryRecord& entry : record.advisories)
        advisories.push_back(entry.to_json());

    nlohmann::json notices = nlohmann::json::array();
    for (const QslNotice& notice : record.notices)
        notices.push_back(notice.to_json());

    nlohmann::json signed_by = nlohmann::json::array();
    for (const QslSignedByEntry& entry : record.signedBy)
        signed_by.push_back(entry.to_json());

    nlohmann::json pending_signed_by = nlohmann::json::array();
    for (const QslSignedByEntry& entry : record.pendingSignedBy)
        pending_signed_by.push_back(entry.to_json());

    std::string out = "{";
    bool first = true;
    if (!record.advisories.empty())
        append_member(out, first, "advisories", advisories.dump());
    append_member(out, first, "firstSeenAt", nlohmann::json(record.firstSeenAt).dump());
    append_member(out, first, "notices", notices.dump());
    if (!record.pendingSignedBy.empty())
        append_member(out, first, "pendingSignedBy", pending_signed_by.dump());
    append_member(out, first, "qsl", record.rawQsl);
    append_member(out, first, "qslRecordId", nlohmann::json(record.qslRecordId).dump());
    append_member(out, first, "recordVersion", nlohmann::json(record.recordVersion).dump());
    append_member(out, first, "signedBy", signed_by.dump());
    append_member(out, first, "updatedAt", nlohmann::json(record.updatedAt).dump());
    out += "}";
    return out;
}

// Convert a wire SignedByEntry into the store's signature entry.
QslSignedByEntry
signed_by_from_wire(const SignedByEntry& entry)
{
    QslSignedByEntry result;
    result.nodeId = entry.id;
    result.signature = entry.signature;
    result.nodePublicKeyFingerprint = entry.publicKeyFingerprint;
    return result;
}

// Find an advisory by its canonical identity, or record.advisories.size()
// when it is not present.
std::size_t
find_advisory_index(const QslRecord& record, const QslAdvisory& advisory)
{
    const std::string incoming = canonical_advisory_bytes(advisory);
    for (std::size_t i = 0; i < record.advisories.size(); ++i) {
        if (canonical_advisory_bytes(record.advisories[i].advisory) == incoming)
            return i;
    }
    return record.advisories.size();
}

// Merge a verified QSL signature, removing a matching pending entry and
// reporting whether the verified set changed.
void
merge_verified_signer(QslRecord& record,
                      const QslSignedByEntry& entry,
                      bool& added)
{
    if (contains_signer(record.signedBy, entry))
        return;
    for (auto it = record.pendingSignedBy.begin(); it != record.pendingSignedBy.end();) {
        if (same_signer(*it, entry))
            it = record.pendingSignedBy.erase(it);
        else
            ++it;
    }
    record.signedBy.push_back(entry);
    added = true;
}

// Merge a verified advisory signature, removing a matching pending entry and
// reporting whether the verified set changed.
void
merge_verified_advisory_signer(QslAdvisoryRecord& advisory_record,
                               const QslSignedByEntry& entry,
                               bool& added)
{
    if (contains_signer(advisory_record.signedBy, entry))
        return;
    for (auto it = advisory_record.pendingSignedBy.begin();
         it != advisory_record.pendingSignedBy.end();) {
        if (same_signer(*it, entry))
            it = advisory_record.pendingSignedBy.erase(it);
        else
            ++it;
    }
    advisory_record.signedBy.push_back(entry);
    added = true;
}

} // namespace

// ---------------------------------------------------------------------------
// Codec structs
// ---------------------------------------------------------------------------

nlohmann::json
QslSignedByEntry::to_json() const
{
    nlohmann::json j;
    j["nodeId"] = nodeId;
    j["signature"] = signature;
    j["nodePublicKeyFingerprint"] = nodePublicKeyFingerprint;
    if (local)
        j["local"] = true;
    if (published)
        j["published"] = true;
    return j;
}

QslSignedByEntry
QslSignedByEntry::from_json(const nlohmann::json& j, const std::string& path)
{
    const std::string ctx = base_context(path, "QslSignedByEntry");
    if (!j.is_object())
        throw std::runtime_error(ctx + ": expected a JSON object");
    QslSignedByEntry entry;
    entry.nodeId = client_record::require_string_field(j, "nodeId", ctx);
    entry.signature = client_record::require_string_field(j, "signature", ctx);
    entry.nodePublicKeyFingerprint =
        client_record::require_string_field(j, "nodePublicKeyFingerprint", ctx);
    const auto local_it = j.find("local");
    if (local_it != j.end())
        entry.local = client_record::require_bool_value(*local_it, "local", ctx);
    const auto published_it = j.find("published");
    if (published_it != j.end())
        entry.published = client_record::require_bool_value(*published_it, "published", ctx);
    return entry;
}

nlohmann::json
QslNotice::to_json() const
{
    nlohmann::json j;
    j["msgId"] = msgId;
    j["sourceNodeId"] = sourceNodeId;
    j["issuedAt"] = issuedAt;
    if (updatedAt)
        j["updatedAt"] = *updatedAt;
    j["receivedAt"] = receivedAt;
    return j;
}

QslNotice
QslNotice::from_json(const nlohmann::json& j, const std::string& path)
{
    const std::string ctx = base_context(path, "QslNotice");
    if (!j.is_object())
        throw std::runtime_error(ctx + ": expected a JSON object");
    QslNotice notice;
    notice.msgId = client_record::require_string_field(j, "msgId", ctx);
    notice.sourceNodeId = client_record::require_string_field(j, "sourceNodeId", ctx);
    notice.issuedAt = client_record::require_integer_field(j, "issuedAt", ctx);
    const std::optional<int64_t> updated =
        client_record::optional_integer_field(j, "updatedAt", ctx);
    if (updated) {
        if (*updated <= 0)
            fail(ctx, "updatedAt", "must be a positive timestamp when present");
        notice.updatedAt = *updated;
    }
    notice.receivedAt = client_record::require_integer_field(j, "receivedAt", ctx);
    return notice;
}

nlohmann::json
QslAdvisoryRecord::to_json() const
{
    nlohmann::json j;
    j["advisory"] = advisory.to_json();
    nlohmann::json verified = nlohmann::json::array();
    for (const QslSignedByEntry& entry : signedBy)
        verified.push_back(entry.to_json());
    j["signedBy"] = verified;
    if (!pendingSignedBy.empty()) {
        nlohmann::json pending = nlohmann::json::array();
        for (const QslSignedByEntry& entry : pendingSignedBy)
            pending.push_back(entry.to_json());
        j["pendingSignedBy"] = pending;
    }
    return j;
}

QslAdvisoryRecord
QslAdvisoryRecord::from_json(const nlohmann::json& j, const std::string& path)
{
    const std::string ctx = base_context(path, "QslAdvisoryRecord");
    if (!j.is_object())
        throw std::runtime_error(ctx + ": expected a JSON object");
    QslAdvisoryRecord record;
    const nlohmann::json& advisory_json =
        client_record::require_object_field(j, "advisory", ctx);
    try {
        record.advisory = QslAdvisory::from_json(advisory_json);
    } catch (const std::exception& e) {
        throw std::runtime_error(ctx + ": field \"advisory\": " + e.what());
    }

    const nlohmann::json& verified = client_record::require_array_field(j, "signedBy", ctx);
    for (std::size_t i = 0; i < verified.size(); ++i) {
        const std::string field = indexed_field("signedBy", i);
        const nlohmann::json& elem =
            client_record::require_object_value(verified[i], field.c_str(), ctx);
        record.signedBy.push_back(
            QslSignedByEntry::from_json(elem, child_context(ctx, field)));
    }
    const auto pending_it = j.find("pendingSignedBy");
    if (pending_it != j.end()) {
        if (!pending_it->is_array())
            fail(ctx, "pendingSignedBy", "must be an array");
        for (std::size_t i = 0; i < pending_it->size(); ++i) {
            const std::string field = indexed_field("pendingSignedBy", i);
            const nlohmann::json& elem =
                client_record::require_object_value((*pending_it)[i], field.c_str(), ctx);
            record.pendingSignedBy.push_back(
                QslSignedByEntry::from_json(elem, child_context(ctx, field)));
        }
    }
    return record;
}

void
QslRecord::validate() const
{
    validate_record_fields(*this, "QslRecord");
}

nlohmann::json
QslRecord::to_json() const
{
    validate();
    nlohmann::json j;
    j["recordVersion"] = recordVersion;
    j["qslRecordId"] = qslRecordId;
    j["qsl"] = qsl.to_json();
    nlohmann::json verified = nlohmann::json::array();
    for (const QslSignedByEntry& entry : signedBy)
        verified.push_back(entry.to_json());
    j["signedBy"] = verified;
    if (!pendingSignedBy.empty()) {
        nlohmann::json pending = nlohmann::json::array();
        for (const QslSignedByEntry& entry : pendingSignedBy)
            pending.push_back(entry.to_json());
        j["pendingSignedBy"] = pending;
    }
    if (!advisories.empty()) {
        nlohmann::json advisory_array = nlohmann::json::array();
        for (const QslAdvisoryRecord& entry : advisories)
            advisory_array.push_back(entry.to_json());
        j["advisories"] = advisory_array;
    }
    nlohmann::json notice_array = nlohmann::json::array();
    for (const QslNotice& notice : notices)
        notice_array.push_back(notice.to_json());
    j["notices"] = notice_array;
    j["firstSeenAt"] = firstSeenAt;
    j["updatedAt"] = updatedAt;
    return j;
}

QslRecord
QslRecord::from_json(const nlohmann::json& j, const std::string& path)
{
    const std::string ctx = base_context(path, "QslRecord");
    if (!j.is_object())
        throw std::runtime_error(ctx + ": expected a JSON object");

    QslRecord record;
    const int64_t version = client_record::require_integer_field(j, "recordVersion", ctx);
    if (version != QslRecord::kCurrentRecordVersion) {
        fail(ctx, "recordVersion",
             "must be " + std::to_string(QslRecord::kCurrentRecordVersion)
             + " (got " + std::to_string(version) + "); unsupported record version");
    }
    record.recordVersion = static_cast<int>(version);
    record.qslRecordId = client_record::require_string_field(j, "qslRecordId", ctx);

    const nlohmann::json& qsl_json = client_record::require_object_field(j, "qsl", ctx);
    try {
        record.qsl = QslBody::from_json(qsl_json);
    } catch (const std::exception& e) {
        throw std::runtime_error(ctx + ": field \"qsl\": " + e.what());
    }
    record.rawQsl = canonical_qsl_bytes(record.qsl);

    const nlohmann::json& verified = client_record::require_array_field(j, "signedBy", ctx);
    for (std::size_t i = 0; i < verified.size(); ++i) {
        const std::string field = indexed_field("signedBy", i);
        const nlohmann::json& elem =
            client_record::require_object_value(verified[i], field.c_str(), ctx);
        record.signedBy.push_back(
            QslSignedByEntry::from_json(elem, child_context(ctx, field)));
    }
    const auto pending_it = j.find("pendingSignedBy");
    if (pending_it != j.end()) {
        if (!pending_it->is_array())
            fail(ctx, "pendingSignedBy", "must be an array");
        for (std::size_t i = 0; i < pending_it->size(); ++i) {
            const std::string field = indexed_field("pendingSignedBy", i);
            const nlohmann::json& elem =
                client_record::require_object_value((*pending_it)[i], field.c_str(), ctx);
            record.pendingSignedBy.push_back(
                QslSignedByEntry::from_json(elem, child_context(ctx, field)));
        }
    }

    const auto advisories_it = j.find("advisories");
    if (advisories_it != j.end()) {
        if (!advisories_it->is_array())
            fail(ctx, "advisories", "must be an array");
        for (std::size_t i = 0; i < advisories_it->size(); ++i) {
            const std::string field = indexed_field("advisories", i);
            const nlohmann::json& elem =
                client_record::require_object_value((*advisories_it)[i], field.c_str(), ctx);
            record.advisories.push_back(
                QslAdvisoryRecord::from_json(elem, child_context(ctx, field)));
        }
    }

    const nlohmann::json& notices = client_record::require_array_field(j, "notices", ctx);
    for (std::size_t i = 0; i < notices.size(); ++i) {
        const std::string field = indexed_field("notices", i);
        const nlohmann::json& elem =
            client_record::require_object_value(notices[i], field.c_str(), ctx);
        record.notices.push_back(
            QslNotice::from_json(elem, child_context(ctx, field)));
    }

    const auto first_it = j.find("firstSeenAt");
    if (first_it != j.end())
        record.firstSeenAt = client_record::require_integer_value(*first_it, "firstSeenAt", ctx);
    const auto updated_it = j.find("updatedAt");
    if (updated_it != j.end())
        record.updatedAt = client_record::require_integer_value(*updated_it, "updatedAt", ctx);

    validate_record_fields(record, ctx);
    return record;
}

// ---------------------------------------------------------------------------
// Pure matching helper
// ---------------------------------------------------------------------------

QslMatchResult
match_qsos_in_memory(const QslBody& qsl, const std::vector<QslQsoFields>& candidates)
{
    QslMatchResult result;
    const std::string qsl_sat = qsl.sat.value_or(std::string());
    for (std::size_t i = 0; i < candidates.size(); ++i) {
        const QslQsoFields& candidate = candidates[i];
        const std::string my_call = normalize_callsign(candidate.myCall);
        const std::string their_call = normalize_callsign(candidate.theirCall);
        if (my_call.empty() || their_call.empty() || my_call == their_call)
            continue;
        if (candidate.utcDate != qsl.qsoDateUtc)
            continue;

        const std::string my_band = candidate.band;
        const std::string their_band =
            candidate.theirBand.empty() ? candidate.band : candidate.theirBand;
        const std::string my_mode = candidate.mode;
        const std::string their_mode =
            candidate.theirMode.empty() ? candidate.mode : candidate.theirMode;

        bool orientation_ok = false;
        const nlohmann::json* my_awards = nullptr;
        if (my_call == qsl.call1.callsign && their_call == qsl.call2.callsign) {
            orientation_ok = my_band == qsl.call1.band
                && my_mode == qsl.call1.mode
                && their_band == qsl.call2.band
                && their_mode == qsl.call2.mode;
            my_awards = &qsl.call1.awards;
        } else if (my_call == qsl.call2.callsign && their_call == qsl.call1.callsign) {
            orientation_ok = my_band == qsl.call2.band
                && my_mode == qsl.call2.mode
                && their_band == qsl.call1.band
                && their_mode == qsl.call1.mode;
            my_awards = &qsl.call2.awards;
        }
        if (!orientation_ok)
            continue;

        if (candidate.sat != qsl_sat)
            continue;
        if (candidate.awards && *candidate.awards != *my_awards)
            continue;
        result.matches.push_back(i);
    }
    result.ambiguous = result.matches.size() > 1;
    return result;
}

// ---------------------------------------------------------------------------
// QslRecordStore
// ---------------------------------------------------------------------------

QslRecordStore::QslRecordStore(const std::string& dir)
    : dir_(dir)
{
    if (dir_.empty()) {
        throw std::invalid_argument(
            "QslRecordStore: no store directory: an empty directory would put records "
            "in the working directory");
    }
}

const std::string&
QslRecordStore::directory() const
{
    return dir_;
}

std::string
QslRecordStore::path_for(const std::string& qslRecordId) const
{
    try {
        return client_record::record_path(dir_, qslRecordId);
    } catch (const std::invalid_argument& e) {
        throw std::invalid_argument(std::string("QslRecordStore: ") + e.what());
    }
}

std::string
QslRecordStore::path_for_qsl(const QslBody& qsl) const
{
    return path_for(qsl_record_id(qsl).hex);
}

std::string
QslRecordStore::path_for_qsl(const nlohmann::json& qsl) const
{
    return path_for(qsl_record_id(qsl).hex);
}

bool
QslRecordStore::exists(const std::string& qslRecordId) const
{
    const std::string path = path_for(qslRecordId);
    std::error_code ec;
    const bool present = fs::exists(path, ec);
    if (ec) {
        throw std::runtime_error(
            "QslRecordStore: cannot check " + path + ": " + ec.message());
    }
    return present;
}

std::optional<QslRecord>
QslRecordStore::load(const std::string& qslRecordId) const
{
    const std::string path = path_for(qslRecordId);
    std::error_code ec;
    const fs::file_status status = fs::status(path, ec);
    if (status.type() == fs::file_type::not_found)
        return std::nullopt;
    if (ec) {
        throw std::runtime_error(
            "QslRecordStore: cannot stat " + path + ": " + ec.message());
    }
    if (!fs::is_regular_file(status))
        throw std::runtime_error(path + ": not a regular file");
    return load_record_at(path, qslRecordId);
}

void
QslRecordStore::create(const QslRecord& input)
{
    QslRecord record = input;
    const std::string path = path_for(record.qslRecordId);
    std::string text;
    try {
        if (record.rawQsl.empty())
            record.rawQsl = canonical_qsl_bytes(record.qsl);
        text = serialize_record_text(record);
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }

    client_record::RecordStoreLock lock(dir_);
    std::error_code ec;
    const bool present = fs::exists(path, ec);
    if (ec) {
        throw std::runtime_error(path + ": cannot check existence: " + ec.message());
    }
    if (present)
        throw std::runtime_error(path + ": record already exists; refusing to overwrite");
    const int64_t assigned = assign_store_updated_at_locked(dir_, record.updatedAt);
    if (assigned != record.updatedAt) {
        record.updatedAt = assigned;
        try {
            text = serialize_record_text(record);
        } catch (const std::exception& e) {
            throw std::runtime_error(path + ": " + e.what());
        }
    }
    client_record::write_record_file(dir_, record.qslRecordId, text);
    update_index_record(record);
    Log::debug() << "QslRecordStore: created " << record.qslRecordId << " at " << path
                 << " (" << record.signedBy.size() << " verified signatures, "
                 << record.advisories.size() << " advisories, "
                 << record.notices.size() << " notices)";
}

QslRecord
QslRecordStore::update(const std::string& qslRecordId, const Mutation& mutation)
{
    const std::string path = path_for(qslRecordId);
    std::error_code ec;
    const fs::file_status status = fs::status(path, ec);
    if (status.type() == fs::file_type::not_found)
        throw std::runtime_error(path + ": record does not exist");
    if (ec)
        throw std::runtime_error(path + ": cannot stat record: " + ec.message());

    client_record::RecordStoreLock lock(dir_);
    QslRecord record = load_record_at(path, qslRecordId);
    const QslRecord before = record;
    mutation(record);
    if (record.qslRecordId != qslRecordId) {
        throw std::runtime_error(
            path + ": mutation changed qslRecordId from \"" + qslRecordId
            + "\" to \"" + record.qslRecordId + "\"");
    }
    if (record_content_changed(before, record) || record.updatedAt != before.updatedAt) {
        record.updatedAt = assign_store_updated_at_locked(dir_, record.updatedAt);
    }
    std::string text;
    try {
        text = serialize_record_text(record);
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }
    client_record::write_record_file(dir_, qslRecordId, text);
    update_index_record(record);
    Log::debug() << "QslRecordStore: updated " << qslRecordId << " at " << path
                 << " (" << record.signedBy.size() << " verified signatures, "
                 << record.pendingSignedBy.size() << " pending signatures, "
                 << record.advisories.size() << " advisories)";
    return record;
}

QslRecordScanResult
QslRecordStore::scan() const
{
    QslRecordScanResult result;
    const std::vector<std::string> paths = client_record::scan_record_files(dir_);
    for (const std::string& path : paths) {
        try {
            const std::string expected_id = id_from_record_path(dir_, path);
            result.records.push_back(load_record_at(path, expected_id));
        } catch (const std::exception& e) {
            result.corrupt.push_back({path, e.what()});
        }
    }
    Log::debug() << "QslRecordStore: scanned " << dir_ << ": " << result.records.size()
                 << " records, " << result.corrupt.size() << " corrupt";
    return result;
}

void
QslRecordStore::scan(
    const std::function<void(const QslRecord&)>& on_record,
    const std::function<void(const std::string& path,
                             const std::string& message)>& on_corrupt) const
{
    const QslRecordScanResult result = scan();
    for (const QslRecord& record : result.records) {
        if (on_record)
            on_record(record);
    }
    for (const QslRecordScanError& error : result.corrupt) {
        if (on_corrupt)
            on_corrupt(error.path, error.message);
        else
            throw std::runtime_error(error.message);
    }
}

void
QslRecordStore::scan(const std::function<void(const QslRecord&)>& on_record) const
{
    scan(on_record, nullptr);
}

std::vector<QslRecord>
QslRecordStore::list(std::vector<QslRecordScanError>* corrupt) const
{
    QslRecordScanResult result = scan();
    if (corrupt) {
        *corrupt = result.corrupt;
    } else if (!result.corrupt.empty()) {
        throw std::runtime_error(result.corrupt.front().message);
    }
    return result.records;
}

bool
QslRecordStore::remove(const std::string& qslRecordId)
{
    const std::string path = path_for(qslRecordId);
    std::error_code ec;
    const bool present = fs::exists(path, ec);
    if (ec)
        throw std::runtime_error(path + ": cannot check existence: " + ec.message());
    if (!present)
        return false;
    client_record::RecordStoreLock lock(dir_);
    const bool removed = client_record::remove_record_file(dir_, qslRecordId);
    if (removed) {
        remove_index_record(qslRecordId);
        Log::debug() << "QslRecordStore: removed " << qslRecordId << " at " << path;
    }
    return removed;
}

QslRecord
QslRecordStore::upsert_notice(const QslPayload& payload, const QslNotice& notice)
{
    const QslRecordId computed = qsl_record_id(payload.qsl);
    if (computed.wire != payload.id) {
        throw std::invalid_argument(
            "QslRecordStore::upsert_notice: payload id does not equal the computed qsl record id");
    }
    const std::string raw_qsl = payload.raw_qsl_json.empty()
        ? canonical_qsl_bytes(payload.qsl)
        : payload.raw_qsl_json;
    const std::string qslRecordId = computed.hex;
    const std::string path = path_for(qslRecordId);

    client_record::RecordStoreLock lock(dir_);
    std::error_code ec;
    const bool present = fs::exists(path, ec);
    if (ec)
        throw std::runtime_error(path + ": cannot check existence: " + ec.message());

    QslRecord record;
    bool new_record = false;
    if (present) {
        record = load_record_at(path, qslRecordId);
    } else {
        new_record = true;
        record.recordVersion = QslRecord::kCurrentRecordVersion;
        record.qslRecordId = qslRecordId;
        record.qsl = payload.qsl;
        record.rawQsl = raw_qsl;
        record.firstSeenAt = notice.receivedAt;
        record.updatedAt = notice.receivedAt;
    }

    bool added_signature = false;
    for (const SignedByEntry& entry : payload.signedBy) {
        merge_verified_signer(record, signed_by_from_wire(entry), added_signature);
    }

    bool added_advisory = false;
    for (const QslAdvisoryEntry& entry : payload.advisories) {
        const std::size_t index = find_advisory_index(record, entry.advisory);
        if (index == record.advisories.size()) {
            QslAdvisoryRecord advisory_record;
            advisory_record.advisory = entry.advisory;
            for (const SignedByEntry& signer : entry.signedBy)
                merge_verified_advisory_signer(advisory_record,
                                               signed_by_from_wire(signer),
                                               added_advisory);
            record.advisories.push_back(advisory_record);
            added_advisory = true;
        } else {
            for (const SignedByEntry& signer : entry.signedBy) {
                merge_verified_advisory_signer(record.advisories[index],
                                               signed_by_from_wire(signer),
                                               added_advisory);
            }
        }
    }

    bool notice_present = false;
    for (const QslNotice& existing : record.notices) {
        if (same_notice(existing, notice)) {
            notice_present = true;
            break;
        }
    }
    if (!notice_present)
        record.notices.push_back(notice);

    if (new_record) {
        record.updatedAt = assign_store_updated_at_locked(dir_, record.updatedAt);
    } else if (added_signature || added_advisory) {
        const int64_t requested = std::max(notice.receivedAt, record.updatedAt);
        record.updatedAt = assign_store_updated_at_locked(dir_, requested);
    }

    std::string text;
    try {
        text = serialize_record_text(record);
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }
    client_record::write_record_file(dir_, qslRecordId, text);
    update_index_record(record);
    Log::debug() << "QslRecordStore: upserted " << qslRecordId
                 << (new_record ? " (new record)" : " (merge)")
                 << " from notice " << notice.msgId << " source " << notice.sourceNodeId
                 << ": signature=" << (added_signature ? "added" : "unchanged")
                 << " advisory=" << (added_advisory ? "added" : "unchanged")
                 << " notice=" << (notice_present ? "duplicate" : "appended")
                 << " verified=" << record.signedBy.size()
                 << " pending=" << record.pendingSignedBy.size()
                 << " advisories=" << record.advisories.size()
                 << " updatedAt=" << record.updatedAt;
    return record;
}

QslRecord
QslRecordStore::add_signature(const std::string& qslRecordId,
                              const QslSignedByEntry& entry,
                              SignatureState state,
                              int64_t updatedAt)
{
    const std::string path = path_for(qslRecordId);
    client_record::RecordStoreLock lock(dir_);
    QslRecord record = load_record_at(path, qslRecordId);
    bool added = false;
    if (state == SignatureState::verified) {
        merge_verified_signer(record, entry, added);
        if (added)
            record.updatedAt = assign_store_updated_at_locked(
                dir_, std::max(updatedAt, record.updatedAt));
    } else {
        if (!contains_signer(record.signedBy, entry)
            && !contains_signer(record.pendingSignedBy, entry)) {
            record.pendingSignedBy.push_back(entry);
            added = true;
        }
    }
    Log::debug() << "QslRecordStore: signature " << entry.nodeId << " on " << qslRecordId
                 << ": " << (added ? "added" : "duplicate")
                 << " (" << (state == SignatureState::verified ? "verified" : "pending")
                 << "), verified=" << record.signedBy.size()
                 << " pending=" << record.pendingSignedBy.size();
    std::string text;
    try {
        text = serialize_record_text(record);
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }
    client_record::write_record_file(dir_, qslRecordId, text);
    update_index_record(record);
    return record;
}

QslRecord
QslRecordStore::add_advisory_signature(const std::string& qslRecordId,
                                       const QslAdvisory& advisory,
                                       const QslSignedByEntry& entry,
                                       SignatureState state,
                                       int64_t updatedAt)
{
    const std::string path = path_for(qslRecordId);
    client_record::RecordStoreLock lock(dir_);
    QslRecord record = load_record_at(path, qslRecordId);
    std::size_t index = find_advisory_index(record, advisory);
    if (index == record.advisories.size()) {
        QslAdvisoryRecord advisory_record;
        advisory_record.advisory = advisory;
        record.advisories.push_back(advisory_record);
        index = record.advisories.size() - 1;
    }
    QslAdvisoryRecord& advisory_record = record.advisories[index];
    bool added = false;
    if (state == SignatureState::verified) {
        merge_verified_advisory_signer(advisory_record, entry, added);
        if (added)
            record.updatedAt = assign_store_updated_at_locked(
                dir_, std::max(updatedAt, record.updatedAt));
    } else {
        if (!contains_signer(advisory_record.signedBy, entry)
            && !contains_signer(advisory_record.pendingSignedBy, entry)) {
            advisory_record.pendingSignedBy.push_back(entry);
            added = true;
        }
    }
    Log::debug() << "QslRecordStore: advisory signature " << entry.nodeId << " on "
                 << qslRecordId << " reason " << advisory.reason << ": "
                 << (added ? "added" : "duplicate")
                 << " (" << (state == SignatureState::verified ? "verified" : "pending")
                 << "), advisories=" << record.advisories.size();
    std::string text;
    try {
        text = serialize_record_text(record);
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }
    client_record::write_record_file(dir_, qslRecordId, text);
    update_index_record(record);
    return record;
}

QslRecord
QslRecordStore::resolve_pending_signature(const std::string& qslRecordId,
                                          const QslSignedByEntry& entry,
                                          bool verified,
                                          int64_t updatedAt)
{
    const std::string path = path_for(qslRecordId);
    client_record::RecordStoreLock lock(dir_);
    QslRecord record = load_record_at(path, qslRecordId);
    bool found = false;
    for (auto it = record.pendingSignedBy.begin(); it != record.pendingSignedBy.end();) {
        if (same_signer(*it, entry)) {
            it = record.pendingSignedBy.erase(it);
            found = true;
        } else {
            ++it;
        }
    }
    if (!found)
        throw std::runtime_error(path + ": pending signature not found");
    if (verified) {
        bool added = false;
        merge_verified_signer(record, entry, added);
        if (added)
            record.updatedAt = assign_store_updated_at_locked(
                dir_, std::max(updatedAt, record.updatedAt));
    }
    Log::debug() << "QslRecordStore: resolved pending signature " << entry.nodeId
                 << " on " << qslRecordId << ": "
                 << (verified ? "verified" : "dropped")
                 << ", verified=" << record.signedBy.size()
                 << " pending=" << record.pendingSignedBy.size();
    std::string text;
    try {
        text = serialize_record_text(record);
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }
    client_record::write_record_file(dir_, qslRecordId, text);
    update_index_record(record);
    return record;
}

QslRecord
QslRecordStore::resolve_pending_advisory_signature(
    const std::string& qslRecordId,
    const QslAdvisory& advisory,
    const QslSignedByEntry& entry,
    bool verified,
    int64_t updatedAt)
{
    const std::string path = path_for(qslRecordId);
    client_record::RecordStoreLock lock(dir_);
    QslRecord record = load_record_at(path, qslRecordId);
    const std::size_t index = find_advisory_index(record, advisory);
    if (index == record.advisories.size())
        throw std::runtime_error(path + ": advisory not found");
    QslAdvisoryRecord& advisory_record = record.advisories[index];
    bool found = false;
    for (auto it = advisory_record.pendingSignedBy.begin();
         it != advisory_record.pendingSignedBy.end();) {
        if (same_signer(*it, entry)) {
            it = advisory_record.pendingSignedBy.erase(it);
            found = true;
        } else {
            ++it;
        }
    }
    if (!found)
        throw std::runtime_error(path + ": pending advisory signature not found");
    if (verified) {
        bool added = false;
        merge_verified_advisory_signer(advisory_record, entry, added);
        if (added)
            record.updatedAt = assign_store_updated_at_locked(
                dir_, std::max(updatedAt, record.updatedAt));
    }
    Log::debug() << "QslRecordStore: resolved pending advisory signature "
                 << entry.nodeId << " on " << qslRecordId << " reason " << advisory.reason
                 << ": " << (verified ? "verified" : "dropped")
                 << ", verified=" << advisory_record.signedBy.size()
                 << " pending=" << advisory_record.pendingSignedBy.size();
    std::string text;
    try {
        text = serialize_record_text(record);
    } catch (const std::exception& e) {
        throw std::runtime_error(path + ": " + e.what());
    }
    client_record::write_record_file(dir_, qslRecordId, text);
    update_index_record(record);
    return record;
}

void
QslRecordStore::rebuild_index() const
{
    const QslRecordScanResult result = scan();
    std::map<std::string, std::map<std::string, int64_t>> built;
    for (const QslRecord& record : result.records) {
        built[record.qsl.call1.callsign][record.qslRecordId] = record.updatedAt;
        built[record.qsl.call2.callsign][record.qslRecordId] = record.updatedAt;
    }
    std::lock_guard<std::mutex> lock(index_mutex_);
    index_ = std::move(built);
    indexBuilt_ = true;
    Log::debug() << "QslRecordStore: rebuilt index for " << dir_ << ": "
                 << result.records.size() << " records, " << index_.size()
                 << " callsigns";
}

void
QslRecordStore::update_index_record(const QslRecord& record)
{
    std::lock_guard<std::mutex> lock(index_mutex_);
    if (!indexBuilt_)
        return;
    for (auto& callsign_entry : index_) {
        callsign_entry.second.erase(record.qslRecordId);
    }
    index_[record.qsl.call1.callsign][record.qslRecordId] = record.updatedAt;
    index_[record.qsl.call2.callsign][record.qslRecordId] = record.updatedAt;
}

void
QslRecordStore::remove_index_record(const std::string& qslRecordId)
{
    std::lock_guard<std::mutex> lock(index_mutex_);
    if (!indexBuilt_)
        return;
    for (auto& callsign_entry : index_)
        callsign_entry.second.erase(qslRecordId);
}

std::vector<std::string>
QslRecordStore::qsl_ids_for_callsign(const std::string& callsign) const
{
    const std::string normalized = normalize_callsign(callsign);
    if (normalized.empty())
        return std::vector<std::string>();
    {
        std::lock_guard<std::mutex> lock(index_mutex_);
        if (indexBuilt_) {
            const auto it = index_.find(normalized);
            if (it == index_.end())
                return std::vector<std::string>();
            std::vector<std::string> ids;
            ids.reserve(it->second.size());
            for (const auto& entry : it->second)
                ids.push_back(entry.first);
            return ids;
        }
    }
    rebuild_index();
    std::lock_guard<std::mutex> lock(index_mutex_);
    const auto it = index_.find(normalized);
    if (it == index_.end())
        return std::vector<std::string>();
    std::vector<std::string> ids;
    ids.reserve(it->second.size());
    for (const auto& entry : it->second)
        ids.push_back(entry.first);
    return ids;
}

std::optional<int64_t>
QslRecordStore::latest_updated_at_for_callsign(const std::string& callsign) const
{
    const std::string normalized = normalize_callsign(callsign);
    if (normalized.empty())
        return std::nullopt;
    {
        std::lock_guard<std::mutex> lock(index_mutex_);
        if (indexBuilt_) {
            const auto it = index_.find(normalized);
            if (it == index_.end() || it->second.empty())
                return std::nullopt;
            int64_t latest = 0;
            bool have = false;
            for (const auto& entry : it->second) {
                if (!have || entry.second > latest) {
                    latest = entry.second;
                    have = true;
                }
            }
            return latest;
        }
    }
    rebuild_index();
    std::lock_guard<std::mutex> lock(index_mutex_);
    const auto it = index_.find(normalized);
    if (it == index_.end() || it->second.empty())
        return std::nullopt;
    int64_t latest = 0;
    bool have = false;
    for (const auto& entry : it->second) {
        if (!have || entry.second > latest) {
            latest = entry.second;
            have = true;
        }
    }
    return latest;
}

} // namespace dqvn
