// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QsoRecordStore.h"

#include "ClientRecordFile.h"
#include "Log.h"
#include "Timestamp.h"

#include <algorithm>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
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
        // The error context for a codec entry point: the file path when the
        // caller supplied one, otherwise the type name.
        std::string
        base_context(const std::string& path, const char* type_name)
        {
            return path.empty() ? std::string(type_name) : path;
        }

        std::string
        child_context(const std::string& parent, const std::string& child)
        {
            return parent + ": " + child;
        }

        std::string
        indexed_field(const char* field, std::size_t index)
        {
            return std::string(field) + "[" + std::to_string(index) + "]";
        }

        [[noreturn]] void
        fail(const std::string& ctx, const std::string& field, const std::string& detail)
        {
            throw std::runtime_error(ctx + ": field \"" + field + "\" " + detail);
        }

        const nlohmann::json&
        require_object_root(const nlohmann::json& j, const std::string& ctx)
        {
            if (!j.is_object())
                throw std::runtime_error(ctx + ": expected a JSON object");
            return j;
        }

        int
        checked_int(int64_t value, const std::string& ctx, const std::string& field)
        {
            if (value < static_cast<int64_t>(INT_MIN)
                || value > static_cast<int64_t>(INT_MAX)) {
                fail(ctx, field, "is out of range for a 32-bit integer");
            }
            return static_cast<int>(value);
        }

        int
        checked_revision(int64_t value, const std::string& ctx, const std::string& field)
        {
            if (value < 0 || value > kMaxRevision) {
                fail(ctx, field,
                     "must be between 0 and " + std::to_string(kMaxRevision));
            }
            return static_cast<int>(value);
        }

        bool
        is_utc_date(const std::string& date)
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

        // Canonical QSO identifier fields: normalized callsigns, canonical ADIF
        // band/mode values, collapsed theirBand/theirMode, canonical satellite,
        // a non-empty network, and a YYYY-MM-DD utcDate.
        void
        validate_qso_identifier_fields(const QsoIdentifier& id, const std::string& ctx)
        {
            if (id.network.empty())
                fail(ctx, "network", "must not be empty");
            if (id.myCall.empty())
                fail(ctx, "myCall", "must not be empty");
            if (id.theirCall.empty())
                fail(ctx, "theirCall", "must not be empty");

            Qso qso(id.myCall, id.theirCall, id.band, id.mode, id.qsoTimestamp);
            qso.set_their_band(id.theirBand);
            qso.set_their_mode(id.theirMode);
            qso.set_sat(id.sat);
            if (!qso.validate()) {
                throw std::runtime_error(
                    ctx + ": invalid QSO identifier fields: band, mode, theirBand, "
                    "theirMode or sat is not a valid canonical ADIF value");
            }
            if (qso.my_call() != id.myCall)
                fail(ctx, "myCall", "must be in canonical normalized form");
            if (qso.their_call() != id.theirCall)
                fail(ctx, "theirCall", "must be in canonical normalized form");
            if (qso.band() != id.band)
                fail(ctx, "band", "must be a canonical normalized ADIF band");
            if (qso.their_band() != id.theirBand)
                fail(ctx, "theirBand",
                     "must be canonical normalized, and empty when equal to band");
            if (qso.mode() != id.mode)
                fail(ctx, "mode", "must be a canonical normalized ADIF mode");
            if (qso.their_mode() != id.theirMode)
                fail(ctx, "theirMode",
                     "must be canonical normalized, and empty when equal to mode");
            if (qso.sat() != id.sat)
                fail(ctx, "sat", "must be in canonical normalized form");
            if (!is_utc_date(id.utcDate))
                fail(ctx, "utcDate", "must be a YYYY-MM-DD date");
        }

        // The record-level invariants shared by validate() and from_json().
        void
        validate_record_fields(const QsoRecord& record, const std::string& ctx)
        {
            if (record.recordVersion != QsoRecord::kCurrentRecordVersion) {
                fail(ctx, "recordVersion",
                     "must be " + std::to_string(QsoRecord::kCurrentRecordVersion)
                     + " (got " + std::to_string(record.recordVersion)
                     + "); unsupported record version");
            }
            if (!client_record::is_hex_digest(record.qsoRecordId)) {
                fail(ctx, "qsoRecordId",
                     "must be exactly 64 lowercase hexadecimal digits");
            }
            validate_qso_identifier_fields(record.qso, ctx);

            for (std::size_t i = 0; i < record.buckets.size(); ++i) {
                if (i > 0
                    && record.buckets[i].bucketTimestamp
                           <= record.buckets[i - 1].bucketTimestamp) {
                    fail(ctx, indexed_field("buckets", i),
                         "must be in strictly ascending bucketTimestamp order");
                }
            }

            for (std::size_t i = 0; i < record.revisions.size(); ++i) {
                const SubmissionRevision& rev = record.revisions[i];
                const std::string rfield = indexed_field("revisions", i);
                if (rev.revision < 0 || rev.revision > kMaxRevision) {
                    fail(ctx, rfield + ".revision",
                         "must be between 0 and " + std::to_string(kMaxRevision));
                }
                if (i > 0 && rev.revision <= record.revisions[i - 1].revision) {
                    fail(ctx, rfield + ".revision",
                         "must be in strictly ascending revision order");
                }
                if (!rev.awards.is_object())
                    fail(ctx, rfield + ".awards", "must be a JSON object");

                if (rev.frames.size() != record.buckets.size()) {
                    fail(ctx, rfield + ".frames",
                         "must contain one frame per record bucket");
                }
                for (std::size_t j = 0; j < rev.frames.size(); ++j) {
                    const SubmissionFrame& frame = rev.frames[j];
                    const std::string ffield = rfield + ".frames[" + std::to_string(j) + "]";
                    if (frame.bucketTimestamp != record.buckets[j].bucketTimestamp
                        || frame.matchHash != record.buckets[j].matchHash) {
                        fail(ctx, ffield,
                             "must pair with the record bucket at the same position "
                             "(bucketTimestamp and matchHash)");
                    }
                    if (frame.attempts < 0)
                        fail(ctx, ffield + ".attempts", "must not be negative");
                    for (std::size_t k = 0; k < frame.acks.size(); ++k) {
                        const SubmissionAck& ack = frame.acks[k];
                        if (ack.highestRevision
                            && (*ack.highestRevision < 0
                                || *ack.highestRevision > kMaxRevision)) {
                            fail(ctx,
                                 ffield + ".acks[" + std::to_string(k) + "].highestRevision",
                                 "must be between 0 and " + std::to_string(kMaxRevision));
                        }
                    }
                }
            }

            std::set<std::string> seen_qsl_ids;
            for (std::size_t i = 0; i < record.qslRefs.size(); ++i) {
                const QslRef& ref = record.qslRefs[i];
                const std::string qfield = indexed_field("qslRefs", i);
                if (!client_record::is_hex_digest(ref.qslRecordId)) {
                    fail(ctx, qfield + ".qslRecordId",
                         "must be exactly 64 lowercase hexadecimal digits");
                }
                if (!seen_qsl_ids.insert(ref.qslRecordId).second) {
                    fail(ctx, qfield + ".qslRecordId",
                         "duplicates an earlier qslRefs entry");
                }
            }

            if (record.revisionNeeded
                && (*record.revisionNeeded < 1 || *record.revisionNeeded > kMaxRevision)) {
                fail(ctx, "revisionNeeded",
                     "must be between 1 and " + std::to_string(kMaxRevision)
                     + " when present");
            }
        }

        bool
        is_holding_ack(const SubmissionAck& ack)
        {
            if (ack.state == "ACK" && ack.status == "Success")
                return true;
            if (ack.state == "NACK"
                && (ack.status == "Duplicate" || ack.status == "Refreshed")) {
                return true;
            }
            return false;
        }

        bool
        is_revision_needed_ack(const SubmissionAck& ack)
        {
            return ack.state == "NACK" && ack.status == "Revision_needed";
        }
    }

    // -----------------------------------------------------------------------
    // QsoIdentifier
    // -----------------------------------------------------------------------

    nlohmann::json
    QsoIdentifier::to_json() const
    {
        nlohmann::json j;
        j["network"] = network;
        j["myCall"] = myCall;
        j["theirCall"] = theirCall;
        j["band"] = band;
        j["theirBand"] = theirBand;
        j["mode"] = mode;
        j["theirMode"] = theirMode;
        j["sat"] = sat;
        j["qsoTimestamp"] = qsoTimestamp;
        j["utcDate"] = utcDate;
        return j;
    }

    QsoIdentifier
    QsoIdentifier::from_json(const nlohmann::json& j, const std::string& path)
    {
        const std::string ctx = base_context(path, "QsoIdentifier");
        require_object_root(j, ctx);

        QsoIdentifier id;
        id.network = client_record::require_string_field(j, "network", ctx);
        id.myCall = client_record::require_string_field(j, "myCall", ctx);
        id.theirCall = client_record::require_string_field(j, "theirCall", ctx);
        id.band = client_record::require_string_field(j, "band", ctx);
        id.theirBand = client_record::require_string_field(j, "theirBand", ctx);
        id.mode = client_record::require_string_field(j, "mode", ctx);
        id.theirMode = client_record::require_string_field(j, "theirMode", ctx);
        id.sat = client_record::require_string_field(j, "sat", ctx);
        id.qsoTimestamp = client_record::require_integer_field(j, "qsoTimestamp", ctx);
        id.utcDate = client_record::require_string_field(j, "utcDate", ctx);
        validate_qso_identifier_fields(id, ctx);
        return id;
    }

    // -----------------------------------------------------------------------
    // QslRef
    // -----------------------------------------------------------------------

    nlohmann::json
    QslRef::to_json() const
    {
        nlohmann::json j;
        j["qslRecordId"] = qslRecordId;
        j["recordedAt"] = recordedAt;
        j["ambiguous"] = ambiguous;
        j["superseded"] = superseded;
        return j;
    }

    QslRef
    QslRef::from_json(const nlohmann::json& j, const std::string& path)
    {
        const std::string ctx = base_context(path, "QslRef");
        require_object_root(j, ctx);

        QslRef ref;
        ref.qslRecordId = client_record::require_string_field(j, "qslRecordId", ctx);
        if (!client_record::is_hex_digest(ref.qslRecordId)) {
            fail(ctx, "qslRecordId", "must be exactly 64 lowercase hexadecimal digits");
        }
        ref.recordedAt = client_record::require_integer_field(j, "recordedAt", ctx);
        ref.ambiguous = client_record::require_bool_field(j, "ambiguous", ctx);
        // Older records written before per-link supersession lack the field;
        // an absent flag means the link is current.
        const auto superseded_it = j.find("superseded");
        if (superseded_it != j.end()) {
            ref.superseded =
                client_record::require_bool_value(*superseded_it, "superseded", ctx);
        }
        return ref;
    }

    // -----------------------------------------------------------------------
    // SubmissionBucket
    // -----------------------------------------------------------------------

    nlohmann::json
    SubmissionBucket::to_json() const
    {
        nlohmann::json j;
        j["bucketTimestamp"] = bucketTimestamp;
        j["matchHash"] = matchHash;
        return j;
    }

    SubmissionBucket
    SubmissionBucket::from_json(const nlohmann::json& j, const std::string& path)
    {
        const std::string ctx = base_context(path, "SubmissionBucket");
        require_object_root(j, ctx);

        SubmissionBucket bucket;
        bucket.bucketTimestamp =
            client_record::require_integer_field(j, "bucketTimestamp", ctx);
        bucket.matchHash = client_record::require_string_field(j, "matchHash", ctx);
        return bucket;
    }

    // -----------------------------------------------------------------------
    // SubmissionAck
    // -----------------------------------------------------------------------

    nlohmann::json
    SubmissionAck::to_json() const
    {
        nlohmann::json j;
        j["msgId"] = msgId;
        j["nodeId"] = nodeId;
        j["state"] = state;
        j["status"] = status;
        if (highestRevision)
            j["highestRevision"] = *highestRevision;
        j["storedAt"] = storedAt;
        j["receivedAt"] = receivedAt;
        return j;
    }

    SubmissionAck
    SubmissionAck::from_json(const nlohmann::json& j, const std::string& path)
    {
        const std::string ctx = base_context(path, "SubmissionAck");
        require_object_root(j, ctx);

        SubmissionAck ack;
        ack.msgId = client_record::require_string_field(j, "msgId", ctx);
        ack.nodeId = client_record::require_string_field(j, "nodeId", ctx);
        ack.state = client_record::require_string_field(j, "state", ctx);
        ack.status = client_record::require_string_field(j, "status", ctx);
        const std::optional<int64_t> highest =
            client_record::optional_integer_field(j, "highestRevision", ctx);
        if (highest) {
            ack.highestRevision = checked_revision(*highest, ctx, "highestRevision");
        }
        ack.storedAt = client_record::require_integer_field(j, "storedAt", ctx);
        ack.receivedAt = client_record::require_integer_field(j, "receivedAt", ctx);
        return ack;
    }

    // -----------------------------------------------------------------------
    // SubmissionError
    // -----------------------------------------------------------------------

    nlohmann::json
    SubmissionError::to_json() const
    {
        nlohmann::json j;
        j["msgId"] = msgId;
        j["nodeId"] = nodeId;
        j["errorNum"] = errorNum;
        j["errorName"] = errorName;
        j["errorMsg"] = errorMsg;
        j["receivedAt"] = receivedAt;
        return j;
    }

    SubmissionError
    SubmissionError::from_json(const nlohmann::json& j, const std::string& path)
    {
        const std::string ctx = base_context(path, "SubmissionError");
        require_object_root(j, ctx);

        SubmissionError error;
        error.msgId = client_record::require_string_field(j, "msgId", ctx);
        error.nodeId = client_record::require_string_field(j, "nodeId", ctx);
        error.errorNum = checked_int(
            client_record::require_integer_field(j, "errorNum", ctx), ctx, "errorNum");
        error.errorName = client_record::require_string_field(j, "errorName", ctx);
        error.errorMsg = client_record::require_string_field(j, "errorMsg", ctx);
        error.receivedAt = client_record::require_integer_field(j, "receivedAt", ctx);
        return error;
    }

    // -----------------------------------------------------------------------
    // SubmissionFrame
    // -----------------------------------------------------------------------

    nlohmann::json
    SubmissionFrame::to_json() const
    {
        nlohmann::json j;
        j["bucketTimestamp"] = bucketTimestamp;
        j["matchHash"] = matchHash;
        j["payload"] = payload;
        j["keypart"] = keypart;
        j["signature"] = signature;
        j["msgId"] = msgId;
        j["issuedAt"] = issuedAt;
        j["expiresAt"] = expiresAt;
        j["sentAt"] = sentAt;
        j["attempts"] = attempts;
        nlohmann::json ack_array = nlohmann::json::array();
        for (const SubmissionAck& ack : acks)
            ack_array.push_back(ack.to_json());
        j["acks"] = std::move(ack_array);
        nlohmann::json error_array = nlohmann::json::array();
        for (const SubmissionError& error : errors)
            error_array.push_back(error.to_json());
        j["errors"] = std::move(error_array);
        return j;
    }

    SubmissionFrame
    SubmissionFrame::from_json(const nlohmann::json& j, const std::string& path)
    {
        const std::string ctx = base_context(path, "SubmissionFrame");
        require_object_root(j, ctx);

        SubmissionFrame frame;
        frame.bucketTimestamp =
            client_record::require_integer_field(j, "bucketTimestamp", ctx);
        frame.matchHash = client_record::require_string_field(j, "matchHash", ctx);
        frame.payload = client_record::require_string_field(j, "payload", ctx);
        frame.keypart = client_record::require_string_field(j, "keypart", ctx);
        frame.signature = client_record::require_string_field(j, "signature", ctx);
        frame.msgId = client_record::require_string_field(j, "msgId", ctx);
        frame.issuedAt = client_record::require_integer_field(j, "issuedAt", ctx);
        frame.expiresAt = client_record::require_integer_field(j, "expiresAt", ctx);
        frame.sentAt = client_record::require_integer_field(j, "sentAt", ctx);
        const int64_t attempts =
            client_record::require_integer_field(j, "attempts", ctx);
        if (attempts < 0)
            fail(ctx, "attempts", "must not be negative");
        frame.attempts = checked_int(attempts, ctx, "attempts");

        const nlohmann::json& acks =
            client_record::require_array_field(j, "acks", ctx);
        for (std::size_t i = 0; i < acks.size(); ++i) {
            const std::string field = indexed_field("acks", i);
            const nlohmann::json& elem =
                client_record::require_object_value(acks[i], field.c_str(), ctx);
            frame.acks.push_back(
                SubmissionAck::from_json(elem, child_context(ctx, field)));
        }

        const nlohmann::json& errors =
            client_record::require_array_field(j, "errors", ctx);
        for (std::size_t i = 0; i < errors.size(); ++i) {
            const std::string field = indexed_field("errors", i);
            const nlohmann::json& elem =
                client_record::require_object_value(errors[i], field.c_str(), ctx);
            frame.errors.push_back(
                SubmissionError::from_json(elem, child_context(ctx, field)));
        }
        return frame;
    }

    // -----------------------------------------------------------------------
    // SubmissionRevision
    // -----------------------------------------------------------------------

    nlohmann::json
    SubmissionRevision::to_json() const
    {
        nlohmann::json j;
        j["revision"] = revision;
        j["awards"] = awards;
        j["callsignSigningKeyFingerprint"] = callsignSigningKeyFingerprint;
        j["submittedAt"] = submittedAt;
        j["lastSubmittedAt"] = lastSubmittedAt;
        if (acceptedAt)
            j["acceptedAt"] = *acceptedAt;
        else
            j["acceptedAt"] = nullptr;
        nlohmann::json frame_array = nlohmann::json::array();
        for (const SubmissionFrame& frame : frames)
            frame_array.push_back(frame.to_json());
        j["frames"] = std::move(frame_array);
        return j;
    }

    SubmissionRevision
    SubmissionRevision::from_json(const nlohmann::json& j, const std::string& path)
    {
        const std::string ctx = base_context(path, "SubmissionRevision");
        require_object_root(j, ctx);

        SubmissionRevision rev;
        const int64_t revision = client_record::require_integer_field(j, "revision", ctx);
        rev.revision = checked_revision(revision, ctx, "revision");
        rev.awards = client_record::require_object_field(j, "awards", ctx);
        rev.callsignSigningKeyFingerprint =
            client_record::require_string_field(j, "callsignSigningKeyFingerprint", ctx);
        rev.submittedAt = client_record::require_integer_field(j, "submittedAt", ctx);
        rev.lastSubmittedAt =
            client_record::require_integer_field(j, "lastSubmittedAt", ctx);
        if (!j.contains("acceptedAt"))
            fail(ctx, "acceptedAt", "is missing");
        const nlohmann::json& accepted = j.at("acceptedAt");
        if (accepted.is_null()) {
            rev.acceptedAt = std::nullopt;
        } else {
            rev.acceptedAt =
                client_record::require_integer_value(accepted, "acceptedAt", ctx);
        }

        const nlohmann::json& frames =
            client_record::require_array_field(j, "frames", ctx);
        for (std::size_t i = 0; i < frames.size(); ++i) {
            const std::string field = indexed_field("frames", i);
            const nlohmann::json& elem =
                client_record::require_object_value(frames[i], field.c_str(), ctx);
            rev.frames.push_back(
                SubmissionFrame::from_json(elem, child_context(ctx, field)));
        }
        return rev;
    }

    // -----------------------------------------------------------------------
    // QsoRecord
    // -----------------------------------------------------------------------

    void
    QsoRecord::validate() const
    {
        validate_record_fields(*this, "QsoRecord");
    }

    nlohmann::json
    QsoRecord::to_json() const
    {
        validate();

        nlohmann::json j;
        j["recordVersion"] = recordVersion;
        j["qsoRecordId"] = qsoRecordId;
        j["network"] = qso.network;
        nlohmann::json qso_object = qso.to_json();
        qso_object.erase("network");
        j["qso"] = std::move(qso_object);
        j["createdAt"] = createdAt;
        j["updatedAt"] = updatedAt;

        nlohmann::json bucket_array = nlohmann::json::array();
        for (const SubmissionBucket& bucket : buckets)
            bucket_array.push_back(bucket.to_json());
        j["buckets"] = std::move(bucket_array);

        nlohmann::json revision_array = nlohmann::json::array();
        for (const SubmissionRevision& revision : revisions)
            revision_array.push_back(revision.to_json());
        j["revisions"] = std::move(revision_array);

        nlohmann::json qsl_ref_array = nlohmann::json::array();
        for (const QslRef& ref : qslRefs)
            qsl_ref_array.push_back(ref.to_json());
        j["qslRefs"] = std::move(qsl_ref_array);
        if (revisionNeeded)
            j["revisionNeeded"] = *revisionNeeded;
        return j;
    }

    QsoRecord
    QsoRecord::from_json(const nlohmann::json& j, const std::string& path)
    {
        const std::string ctx = base_context(path, "QsoRecord");
        require_object_root(j, ctx);

        QsoRecord record;
        const int64_t version =
            client_record::require_integer_field(j, "recordVersion", ctx);
        if (version != QsoRecord::kCurrentRecordVersion) {
            fail(ctx, "recordVersion",
                 "must be " + std::to_string(QsoRecord::kCurrentRecordVersion)
                 + " (got " + std::to_string(version) + "); unsupported record version");
        }
        record.recordVersion = static_cast<int>(version);
        record.qsoRecordId = client_record::require_string_field(j, "qsoRecordId", ctx);
        if (!client_record::is_hex_digest(record.qsoRecordId)) {
            fail(ctx, "qsoRecordId",
                 "must be exactly 64 lowercase hexadecimal digits");
        }

        const std::string network = client_record::require_string_field(j, "network", ctx);
        nlohmann::json qso_object = client_record::require_object_field(j, "qso", ctx);
        qso_object["network"] = network;
        record.qso =
            QsoIdentifier::from_json(qso_object, child_context(ctx, "qso"));

        record.createdAt = client_record::require_integer_field(j, "createdAt", ctx);
        record.updatedAt = client_record::require_integer_field(j, "updatedAt", ctx);

        const nlohmann::json& buckets =
            client_record::require_array_field(j, "buckets", ctx);
        for (std::size_t i = 0; i < buckets.size(); ++i) {
            const std::string field = indexed_field("buckets", i);
            const nlohmann::json& elem =
                client_record::require_object_value(buckets[i], field.c_str(), ctx);
            record.buckets.push_back(
                SubmissionBucket::from_json(elem, child_context(ctx, field)));
        }

        const nlohmann::json& revisions =
            client_record::require_array_field(j, "revisions", ctx);
        for (std::size_t i = 0; i < revisions.size(); ++i) {
            const std::string field = indexed_field("revisions", i);
            const nlohmann::json& elem =
                client_record::require_object_value(revisions[i], field.c_str(), ctx);
            record.revisions.push_back(
                SubmissionRevision::from_json(elem, child_context(ctx, field)));
        }

        const nlohmann::json& refs =
            client_record::require_array_field(j, "qslRefs", ctx);
        for (std::size_t i = 0; i < refs.size(); ++i) {
            const std::string field = indexed_field("qslRefs", i);
            const nlohmann::json& elem =
                client_record::require_object_value(refs[i], field.c_str(), ctx);
            record.qslRefs.push_back(
                QslRef::from_json(elem, child_context(ctx, field)));
        }

        const std::optional<int64_t> revision_needed =
            client_record::optional_integer_field(j, "revisionNeeded", ctx);
        if (revision_needed) {
            if (*revision_needed < 1 || *revision_needed > kMaxRevision) {
                fail(ctx, "revisionNeeded",
                     "must be between 1 and " + std::to_string(kMaxRevision)
                     + " when present");
            }
            record.revisionNeeded = *revision_needed;
        }

        validate_record_fields(record, ctx);
        return record;
    }

    // -----------------------------------------------------------------------
    // Record ID and derived predicates
    // -----------------------------------------------------------------------

    QsoIdentifier
    qso_identifier_from_qso(const Qso& qso, const std::string& network)
    {
        if (network.empty()) {
            throw std::invalid_argument(
                "qso_identifier_from_qso: network must not be empty");
        }
        Qso normalized = qso;
        normalized.normalize();
        if (normalized.my_call().empty() || normalized.their_call().empty()) {
            throw std::invalid_argument(
                "qso_identifier_from_qso: callsigns must not be empty");
        }
        if (!normalized.validate()) {
            throw std::invalid_argument(
                "qso_identifier_from_qso: QSO band, mode or satellite failed validation");
        }

        QsoIdentifier id;
        id.network = network;
        id.myCall = normalized.my_call();
        id.theirCall = normalized.their_call();
        id.band = normalized.band();
        id.theirBand = normalized.their_band();
        id.mode = normalized.mode();
        id.theirMode = normalized.their_mode();
        id.sat = normalized.sat();
        id.qsoTimestamp = normalized.timestamp();
        id.utcDate = Timestamp::get_date_for_timestamp(id.qsoTimestamp);
        return id;
    }

    std::string
    qso_record_id(const QsoIdentifier& identifier)
    {
        validate_qso_identifier_fields(identifier, "QsoIdentifier");
        nlohmann::json identifier_array = nlohmann::json::array();
        identifier_array.push_back("dqvn-client-qso-v1");
        identifier_array.push_back(identifier.network);
        identifier_array.push_back(identifier.myCall);
        identifier_array.push_back(identifier.theirCall);
        identifier_array.push_back(identifier.band);
        identifier_array.push_back(identifier.theirBand);
        identifier_array.push_back(identifier.mode);
        identifier_array.push_back(identifier.theirMode);
        identifier_array.push_back(identifier.sat);
        identifier_array.push_back(identifier.qsoTimestamp);
        return client_record::sha256_hex(
            client_record::compact_json(identifier_array));
    }

    std::string
    qso_record_id(const Qso& qso, const std::string& network)
    {
        return qso_record_id(qso_identifier_from_qso(qso, network));
    }

    bool
    bucket_held(const SubmissionFrame& frame)
    {
        return std::any_of(frame.acks.begin(), frame.acks.end(), is_holding_ack);
    }

    bool
    bucket_revision_needed(const SubmissionFrame& frame)
    {
        return std::any_of(frame.acks.begin(), frame.acks.end(),
                           is_revision_needed_ack);
    }

    bool
    bucket_pending(const SubmissionFrame& frame)
    {
        return frame.acks.empty() && frame.errors.empty();
    }

    bool
    revision_held(const SubmissionRevision& revision)
    {
        if (revision.frames.empty())
            return false;
        return std::all_of(revision.frames.begin(), revision.frames.end(),
                           bucket_held);
    }

    std::optional<int>
    next_required_revision(const SubmissionRevision& revision)
    {
        std::optional<int> next;
        for (const SubmissionFrame& frame : revision.frames) {
            for (const SubmissionAck& ack : frame.acks) {
                if (!is_revision_needed_ack(ack))
                    continue;
                // Compute in a wider type so even a malformed in-memory value
                // (highestRevision == INT_MAX) cannot overflow; a base at or
                // above the protocol maximum has no valid successor.
                const int64_t base = ack.highestRevision
                    ? static_cast<int64_t>(*ack.highestRevision)
                    : static_cast<int64_t>(revision.revision);
                if (base < 0 || base >= kMaxRevision)
                    continue;
                const int candidate = static_cast<int>(base + 1);
                if (!next || candidate < *next)
                    next = candidate;
            }
        }
        return next;
    }

    namespace
    {
        // Load and validate the record file at `path`, and require its stored
        // qsoRecordId to equal `expected_id`.
        QsoRecord
        load_record_at(const std::string& path, const std::string& expected_id)
        {
            const nlohmann::json j = client_record::read_json_file(path);
            QsoRecord record = QsoRecord::from_json(j, path);
            if (record.qsoRecordId != expected_id) {
                throw std::runtime_error(
                    path + ": qsoRecordId \"" + record.qsoRecordId
                    + "\" does not match the requested record ID \"" + expected_id + "\"");
            }
            return record;
        }

        bool
        is_lower_hex_digit(char c)
        {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        }

        // Reconstruct the record ID a store path encodes:
        // <root>/<d0>/<d1>/<d2>/<d3..63>.json -> d0+d1+d2+d3..63.  Throws
        // naming the path when the layout is malformed.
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
                        path + ": record file name \"" + name
                        + "\" is not lowercase hexadecimal");
                }
            }
            const std::string id = parts[0] + parts[1] + parts[2] + stem;
            client_record::require_hex_digest(id);
            return id;
        }

        SubmissionRevision&
        find_revision_mut(QsoRecord& record, int revision, const std::string& path)
        {
            for (SubmissionRevision& rev : record.revisions) {
                if (rev.revision == revision)
                    return rev;
            }
            throw std::runtime_error(
                path + ": revision " + std::to_string(revision)
                + " not found in record");
        }

        SubmissionFrame&
        find_frame_mut(SubmissionRevision& rev, int64_t bucket_timestamp,
                       const std::string& path)
        {
            for (SubmissionFrame& frame : rev.frames) {
                if (frame.bucketTimestamp == bucket_timestamp)
                    return frame;
            }
            throw std::runtime_error(
                path + ": frame for bucket " + std::to_string(bucket_timestamp)
                + " not found in revision " + std::to_string(rev.revision));
        }

        struct FrameFramedMutation
        {
            std::string path;
            int revision = 0;
            int64_t bucketTimestamp = 0;
            std::string msgId;
            int64_t issuedAt = 0;
            int64_t expiresAt = 0;

            void operator()(QsoRecord& record) const
            {
                SubmissionRevision& rev =
                    find_revision_mut(record, revision, path);
                SubmissionFrame& frame =
                    find_frame_mut(rev, bucketTimestamp, path);
                frame.msgId = msgId;
                frame.issuedAt = issuedAt;
                frame.expiresAt = expiresAt;
                if (issuedAt > record.updatedAt)
                    record.updatedAt = issuedAt;
            }
        };

        struct FrameSentMutation
        {
            std::string path;
            int revision = 0;
            int64_t bucketTimestamp = 0;
            std::string msgId;
            int64_t issuedAt = 0;
            int64_t expiresAt = 0;
            int64_t sentAt = 0;

            void operator()(QsoRecord& record) const
            {
                SubmissionRevision& rev =
                    find_revision_mut(record, revision, path);
                SubmissionFrame& frame =
                    find_frame_mut(rev, bucketTimestamp, path);
                frame.msgId = msgId;
                frame.issuedAt = issuedAt;
                frame.expiresAt = expiresAt;
                frame.sentAt = sentAt;
                frame.attempts += 1;
                if (rev.submittedAt == 0)
                    rev.submittedAt = sentAt;
                if (rev.lastSubmittedAt == 0 || sentAt > rev.lastSubmittedAt)
                    rev.lastSubmittedAt = sentAt;
                if (sentAt > record.updatedAt)
                    record.updatedAt = sentAt;
            }
        };

        struct RecordAckMutation
        {
            std::string path;
            int revision = 0;
            int64_t bucketTimestamp = 0;
            SubmissionAck ack;

            void operator()(QsoRecord& record) const
            {
                SubmissionRevision& rev =
                    find_revision_mut(record, revision, path);
                SubmissionFrame& frame =
                    find_frame_mut(rev, bucketTimestamp, path);
                frame.acks.push_back(ack);
                if (!rev.acceptedAt && is_holding_ack(ack))
                    rev.acceptedAt = ack.receivedAt;
                if (ack.receivedAt > record.updatedAt)
                    record.updatedAt = ack.receivedAt;
            }
        };

        struct RecordErrorMutation
        {
            std::string path;
            int revision = 0;
            int64_t bucketTimestamp = 0;
            SubmissionError error;

            void operator()(QsoRecord& record) const
            {
                SubmissionRevision& rev =
                    find_revision_mut(record, revision, path);
                SubmissionFrame& frame =
                    find_frame_mut(rev, bucketTimestamp, path);
                frame.errors.push_back(error);
                if (error.receivedAt > record.updatedAt)
                    record.updatedAt = error.receivedAt;
            }
        };

        struct AddRevisionMutation
        {
            std::string path;
            SubmissionRevision revision;

            void operator()(QsoRecord& record) const
            {
                if (!record.revisions.empty()
                    && revision.revision <= record.revisions.back().revision) {
                    throw std::runtime_error(
                        path + ": new revision " + std::to_string(revision.revision)
                        + " must be greater than existing revision "
                        + std::to_string(record.revisions.back().revision));
                }
                const int64_t updated = revision.submittedAt;
                record.revisions.push_back(revision);
                if (updated > record.updatedAt)
                    record.updatedAt = updated;
            }
        };

        struct AutoAddRevisionMutation
        {
            std::string path;
            nlohmann::json awards;
            std::string callsignSigningKeyFingerprint;
            std::vector<SubmissionFrame> frames;
            int64_t submittedAt = 0;

            void operator()(QsoRecord& record) const
            {
                SubmissionRevision rev;
                if (record.revisions.empty()) {
                    rev.revision = 0;
                } else {
                    const int64_t base = record.revisions.back().revision;
                    if (base < 0 || base >= kMaxRevision) {
                        throw std::runtime_error(
                            path + ": cannot add a revision after revision "
                            + std::to_string(base) + " (maximum "
                            + std::to_string(kMaxRevision) + ")");
                    }
                    rev.revision = static_cast<int>(base + 1);
                }
                rev.awards = awards;
                rev.callsignSigningKeyFingerprint = callsignSigningKeyFingerprint;
                rev.submittedAt = submittedAt;
                rev.lastSubmittedAt = submittedAt;
                rev.frames = frames;
                record.revisions.push_back(rev);
                if (submittedAt > record.updatedAt)
                    record.updatedAt = submittedAt;
            }
        };

        struct UpsertQslRefMutation
        {
            std::string qslRecordId;
            bool ambiguous = false;
            int64_t recordedAt = 0;

            void operator()(QsoRecord& record) const
            {
                for (QslRef& ref : record.qslRefs) {
                    if (ref.qslRecordId == qslRecordId) {
                        ref.ambiguous = ambiguous;
                        if (recordedAt > record.updatedAt)
                            record.updatedAt = recordedAt;
                        return;
                    }
                }
                record.qslRefs.push_back(
                    {qslRecordId, recordedAt, ambiguous, false});
                if (recordedAt > record.updatedAt)
                    record.updatedAt = recordedAt;
            }
        };

        struct RemoveQslRefMutation
        {
            std::string qslRecordId;

            void operator()(QsoRecord& record) const
            {
                for (auto it = record.qslRefs.begin(); it != record.qslRefs.end();) {
                    if (it->qslRecordId == qslRecordId)
                        it = record.qslRefs.erase(it);
                    else
                        ++it;
                }
            }
        };

        bool
        refresh_less(const std::pair<int64_t, QsoRecord>& a,
                     const std::pair<int64_t, QsoRecord>& b)
        {
            return a.first < b.first;
        }
    }

    // -----------------------------------------------------------------------
    // QsoRecordStore
    // -----------------------------------------------------------------------

    QsoRecordStore::QsoRecordStore(const std::string& dir)
        : dir_(dir)
    {
        if (dir_.empty()) {
            throw std::invalid_argument(
                "QsoRecordStore: no store directory: an empty directory would put records "
                "in the working directory");
        }
    }

    const std::string&
    QsoRecordStore::directory() const
    {
        return dir_;
    }

    std::string
    QsoRecordStore::path_for(const std::string& qsoRecordId) const
    {
        try {
            return client_record::record_path(dir_, qsoRecordId);
        } catch (const std::invalid_argument& e) {
            throw std::invalid_argument(std::string("QsoRecordStore: ") + e.what());
        }
    }

    bool
    QsoRecordStore::exists(const std::string& qsoRecordId) const
    {
        const std::string path = path_for(qsoRecordId);
        std::error_code ec;
        const bool present = fs::exists(path, ec);
        if (ec) {
            throw std::runtime_error(
                "QsoRecordStore: cannot check " + path + ": " + ec.message());
        }
        return present;
    }

    std::optional<QsoRecord>
    QsoRecordStore::load(const std::string& qsoRecordId) const
    {
        const std::string path = path_for(qsoRecordId);
        std::error_code ec;
        const fs::file_status status = fs::status(path, ec);
        if (status.type() == fs::file_type::not_found)
            return std::nullopt;
        if (ec) {
            throw std::runtime_error(
                "QsoRecordStore: cannot stat " + path + ": " + ec.message());
        }
        if (!fs::is_regular_file(status))
            throw std::runtime_error(path + ": not a regular file");
        return load_record_at(path, qsoRecordId);
    }

    std::optional<QsoRecord>
    QsoRecordStore::load(const Qso& qso, const std::string& network) const
    {
        const QsoIdentifier identifier = qso_identifier_from_qso(qso, network);
        const std::string id = qso_record_id(identifier);
        std::optional<QsoRecord> loaded = load(id);
        if (!loaded)
            return loaded;
        if (loaded->qso.to_json() != identifier.to_json()) {
            throw std::runtime_error(
                path_for(id)
                + ": stored QSO identifier fields do not match the requested QSO");
        }
        return loaded;
    }

    void
    QsoRecordStore::create(const QsoRecord& record)
    {
        const std::string path = path_for(record.qsoRecordId);
        nlohmann::json j;
        try {
            record.validate();
            j = record.to_json();
        } catch (const std::exception& e) {
            throw std::runtime_error(path + ": " + e.what());
        }

        client_record::RecordStoreLock lock(dir_);
        std::error_code ec;
        const bool present = fs::exists(path, ec);
        if (ec) {
            throw std::runtime_error(
                path + ": cannot check existence: " + ec.message());
        }
        if (present)
            throw std::runtime_error(path + ": record already exists; refusing to overwrite");
        client_record::write_record_file(dir_, record.qsoRecordId,
                                         client_record::compact_json(j));
    }

    QsoRecord
    QsoRecordStore::update(const std::string& qsoRecordId, const Mutation& mutation)
    {
        const std::string path = path_for(qsoRecordId);

        // Refuse a missing record before taking the lock so an update does not
        // create the store root for a record that is not there.
        std::error_code ec;
        const fs::file_status status = fs::status(path, ec);
        if (status.type() == fs::file_type::not_found)
            throw std::runtime_error(path + ": record does not exist");
        if (ec) {
            throw std::runtime_error(
                path + ": cannot stat record: " + ec.message());
        }

        client_record::RecordStoreLock lock(dir_);
        QsoRecord record = load_record_at(path, qsoRecordId);
        mutation(record);
        if (record.qsoRecordId != qsoRecordId) {
            throw std::runtime_error(
                path + ": mutation changed qsoRecordId from \"" + qsoRecordId
                + "\" to \"" + record.qsoRecordId + "\"");
        }
        nlohmann::json j;
        try {
            record.validate();
            j = record.to_json();
        } catch (const std::exception& e) {
            throw std::runtime_error(path + ": " + e.what());
        }
        client_record::write_record_file(dir_, qsoRecordId,
                                         client_record::compact_json(j));
        return record;
    }

    QsoRecordScanResult
    QsoRecordStore::scan() const
    {
        QsoRecordScanResult result;
        const std::vector<std::string> paths =
            client_record::scan_record_files(dir_);
        for (const std::string& path : paths) {
            try {
                const std::string expected_id = id_from_record_path(dir_, path);
                result.records.push_back(load_record_at(path, expected_id));
            } catch (const std::exception& e) {
                result.corrupt.push_back({path, e.what()});
            }
        }
        return result;
    }

    void
    QsoRecordStore::scan(
        const std::function<void(const QsoRecord&)>& on_record,
        const std::function<void(const std::string& path,
                                 const std::string& message)>& on_corrupt) const
    {
        const QsoRecordScanResult result = scan();
        for (const QsoRecord& record : result.records) {
            if (on_record)
                on_record(record);
        }
        for (const QsoRecordScanError& error : result.corrupt) {
            if (on_corrupt)
                on_corrupt(error.path, error.message);
            else
                throw std::runtime_error(error.message);
        }
    }

    void
    QsoRecordStore::scan(
        const std::function<void(const QsoRecord&)>& on_record) const
    {
        scan(on_record, nullptr);
    }

    std::vector<QsoRecord>
    QsoRecordStore::list(std::vector<QsoRecordScanError>* corrupt) const
    {
        QsoRecordScanResult result = scan();
        if (corrupt) {
            *corrupt = result.corrupt;
        } else if (!result.corrupt.empty()) {
            throw std::runtime_error(result.corrupt.front().message);
        }
        return result.records;
    }

    bool
    QsoRecordStore::remove(const std::string& qsoRecordId)
    {
        const std::string path = path_for(qsoRecordId);
        std::error_code ec;
        const bool present = fs::exists(path, ec);
        if (ec) {
            throw std::runtime_error(
                path + ": cannot check existence: " + ec.message());
        }
        if (!present)
            return false;
        client_record::RecordStoreLock lock(dir_);
        return client_record::remove_record_file(dir_, qsoRecordId);
    }

    SubmissionDecision
    QsoRecordStore::should_skip(const Qso& qso,
                                const std::string& network,
                                const nlohmann::json& awards,
                                const std::string& callsignSigningKeyFingerprint) const
    {
        if (!awards.is_object()) {
            throw std::invalid_argument(
                "QsoRecordStore::should_skip: awards must be a JSON object");
        }
        const QsoIdentifier identifier = qso_identifier_from_qso(qso, network);
        SubmissionDecision decision;
        decision.qsoRecordId = qso_record_id(identifier);

        std::optional<QsoRecord> loaded = load(decision.qsoRecordId);
        if (!loaded) {
            decision.kind = SubmissionDecisionKind::new_record;
            decision.detail = "no existing record for QSO " + decision.qsoRecordId;
            return decision;
        }
        decision.record = loaded;
        const QsoRecord& record = *loaded;

        if (record.revisions.empty()) {
            decision.kind = SubmissionDecisionKind::new_record;
            decision.detail = "record has no revisions";
            return decision;
        }

        const SubmissionRevision& latest = record.revisions.back();
        if (latest.callsignSigningKeyFingerprint != callsignSigningKeyFingerprint) {
            decision.kind = SubmissionDecisionKind::key_mismatch;
            decision.detail =
                "callsign signing key fingerprint differs from the record's revision "
                + std::to_string(latest.revision);
            return decision;
        }

        const std::optional<int> required = next_required_revision(latest);
        if (required) {
            decision.kind = SubmissionDecisionKind::revision_needed;
            decision.nextRevision = required;
            decision.detail =
                "revision " + std::to_string(latest.revision)
                + " was refused with Revision_needed; revision "
                + std::to_string(*required) + " is required";
            return decision;
        }
        if (std::any_of(latest.frames.begin(), latest.frames.end(),
                        bucket_revision_needed)) {
            decision.kind = SubmissionDecisionKind::revision_needed;
            decision.detail =
                "revision " + std::to_string(latest.revision)
                + " was refused with Revision_needed; no higher revision is permitted";
            return decision;
        }

        if (client_record::compact_json(awards)
            != client_record::compact_json(latest.awards)) {
            decision.kind = SubmissionDecisionKind::revision_needed;
            if (latest.revision >= kMaxRevision) {
                decision.detail =
                    "awards differ from submitted revision "
                    + std::to_string(latest.revision)
                    + "; no higher revision is permitted";
                return decision;
            }
            decision.nextRevision = latest.revision + 1;
            decision.detail =
                "awards differ from submitted revision "
                + std::to_string(latest.revision) + "; a new revision is required";
            return decision;
        }

        for (const SubmissionFrame& frame : latest.frames) {
            if (!bucket_held(frame)) {
                decision.pendingFrames.push_back(frame);
                decision.pendingBuckets.push_back(frame.bucketTimestamp);
            }
        }
        if (decision.pendingFrames.empty() && revision_held(latest)) {
            decision.kind = SubmissionDecisionKind::skip;
            decision.detail =
                "all buckets are held for revision " + std::to_string(latest.revision);
            return decision;
        }
        decision.kind = SubmissionDecisionKind::resume;
        decision.detail =
            std::to_string(decision.pendingFrames.size()) + " of "
            + std::to_string(latest.frames.size())
            + " frames are not held for revision "
            + std::to_string(latest.revision);
        return decision;
    }

    QsoRecord
    QsoRecordStore::begin_submission(const Qso& qso,
                                     const std::string& network,
                                     int revision,
                                     const nlohmann::json& awards,
                                     const std::string& callsignSigningKeyFingerprint,
                                     const std::vector<SubmissionBucket>& buckets,
                                     const std::vector<SubmissionFrame>& frames,
                                     int64_t now)
    {
        if (!awards.is_object()) {
            throw std::invalid_argument(
                "QsoRecordStore::begin_submission: awards must be a JSON object");
        }
        QsoRecord record;
        record.recordVersion = QsoRecord::kCurrentRecordVersion;
        record.qso = qso_identifier_from_qso(qso, network);
        record.qsoRecordId = qso_record_id(record.qso);
        record.createdAt = now;
        record.updatedAt = now;
        record.buckets = buckets;

        SubmissionRevision rev;
        rev.revision = revision;
        rev.awards = awards;
        rev.callsignSigningKeyFingerprint = callsignSigningKeyFingerprint;
        rev.submittedAt = 0;
        rev.lastSubmittedAt = 0;
        rev.acceptedAt = std::nullopt;
        rev.frames = frames;
        record.revisions.push_back(rev);

        create(record);
        return record;
    }

    QsoRecord
    QsoRecordStore::record_frame_framed(const std::string& qsoRecordId,
                                        int revision,
                                        int64_t bucketTimestamp,
                                        const std::string& msgId,
                                        int64_t issuedAt,
                                        int64_t expiresAt)
    {
        FrameFramedMutation mutation;
        mutation.path = path_for(qsoRecordId);
        mutation.revision = revision;
        mutation.bucketTimestamp = bucketTimestamp;
        mutation.msgId = msgId;
        mutation.issuedAt = issuedAt;
        mutation.expiresAt = expiresAt;
        return update(qsoRecordId, mutation);
    }

    QsoRecord
    QsoRecordStore::record_frame_sent(const std::string& qsoRecordId,
                                      int revision,
                                      int64_t bucketTimestamp,
                                      const std::string& msgId,
                                      int64_t issuedAt,
                                      int64_t expiresAt,
                                      int64_t sentAt)
    {
        FrameSentMutation mutation;
        mutation.path = path_for(qsoRecordId);
        mutation.revision = revision;
        mutation.bucketTimestamp = bucketTimestamp;
        mutation.msgId = msgId;
        mutation.issuedAt = issuedAt;
        mutation.expiresAt = expiresAt;
        mutation.sentAt = sentAt;
        return update(qsoRecordId, mutation);
    }

    QsoRecord
    QsoRecordStore::record_ack(const std::string& qsoRecordId,
                               int revision,
                               int64_t bucketTimestamp,
                               const SubmissionAck& ack)
    {
        RecordAckMutation mutation;
        mutation.path = path_for(qsoRecordId);
        mutation.revision = revision;
        mutation.bucketTimestamp = bucketTimestamp;
        mutation.ack = ack;
        return update(qsoRecordId, mutation);
    }

    QsoRecord
    QsoRecordStore::record_error(const std::string& qsoRecordId,
                                 int revision,
                                 int64_t bucketTimestamp,
                                 const SubmissionError& error)
    {
        RecordErrorMutation mutation;
        mutation.path = path_for(qsoRecordId);
        mutation.revision = revision;
        mutation.bucketTimestamp = bucketTimestamp;
        mutation.error = error;
        return update(qsoRecordId, mutation);
    }

    QsoRecord
    QsoRecordStore::add_revision(const std::string& qsoRecordId,
                                 const SubmissionRevision& revision)
    {
        AddRevisionMutation mutation;
        mutation.path = path_for(qsoRecordId);
        mutation.revision = revision;
        return update(qsoRecordId, mutation);
    }

    QsoRecord
    QsoRecordStore::add_revision(const std::string& qsoRecordId,
                                 int revision,
                                 const nlohmann::json& awards,
                                 const std::string& callsignSigningKeyFingerprint,
                                 const std::vector<SubmissionFrame>& frames,
                                 int64_t submittedAt)
    {
        SubmissionRevision rev;
        rev.revision = revision;
        rev.awards = awards;
        rev.callsignSigningKeyFingerprint = callsignSigningKeyFingerprint;
        rev.submittedAt = submittedAt;
        rev.lastSubmittedAt = submittedAt;
        rev.acceptedAt = std::nullopt;
        rev.frames = frames;
        return add_revision(qsoRecordId, rev);
    }

    QsoRecord
    QsoRecordStore::add_revision(const std::string& qsoRecordId,
                                 const nlohmann::json& awards,
                                 const std::string& callsignSigningKeyFingerprint,
                                 const std::vector<SubmissionFrame>& frames,
                                 int64_t submittedAt)
    {
        AutoAddRevisionMutation mutation;
        mutation.path = path_for(qsoRecordId);
        mutation.awards = awards;
        mutation.callsignSigningKeyFingerprint = callsignSigningKeyFingerprint;
        mutation.frames = frames;
        mutation.submittedAt = submittedAt;
        return update(qsoRecordId, mutation);
    }

    std::vector<QsoRecord>
    QsoRecordStore::find_pending() const
    {
        std::vector<QsoRecord> result;
        for (const QsoRecord& record : list()) {
            if (record.revisions.empty())
                continue;
            const SubmissionRevision& latest = record.revisions.back();
            bool any_pending = false;
            for (const SubmissionFrame& frame : latest.frames) {
                if (bucket_pending(frame)) {
                    any_pending = true;
                    break;
                }
            }
            if (any_pending)
                result.push_back(record);
        }
        return result;
    }

    std::vector<QsoRecord>
    QsoRecordStore::find_refresh_candidates(int64_t now, int64_t retention) const
    {
        if (retention < 0) {
            throw std::invalid_argument(
                "QsoRecordStore::find_refresh_candidates: retention must not be negative");
        }
        std::vector<std::pair<int64_t, QsoRecord>> candidates;
        for (const QsoRecord& record : list()) {
            if (record.revisions.empty())
                continue;
            const SubmissionRevision& latest = record.revisions.back();
            if (!revision_held(latest))
                continue;
            bool have_accepted = false;
            int64_t last_accepted_issued_at = 0;
            for (const SubmissionFrame& frame : latest.frames) {
                if (!bucket_held(frame))
                    continue;
                if (!have_accepted || frame.issuedAt > last_accepted_issued_at) {
                    last_accepted_issued_at = frame.issuedAt;
                    have_accepted = true;
                }
            }
            if (!have_accepted)
                continue;
            if (now >= last_accepted_issued_at
                && now - last_accepted_issued_at >= retention) {
                candidates.emplace_back(last_accepted_issued_at, record);
            }
        }
        std::stable_sort(candidates.begin(), candidates.end(), refresh_less);
        std::vector<QsoRecord> result;
        result.reserve(candidates.size());
        for (const auto& candidate : candidates)
            result.push_back(candidate.second);
        return result;
    }

    QsoRecord
    QsoRecordStore::upsert_qsl_ref(const std::string& qsoRecordId,
                                   const std::string& qslRecordId,
                                   bool ambiguous,
                                   int64_t recordedAt)
    {
        if (!client_record::is_hex_digest(qslRecordId)) {
            throw std::invalid_argument(
                "QsoRecordStore::upsert_qsl_ref: invalid QSL record ID \"" + qslRecordId
                + "\": expected exactly 64 lowercase hexadecimal digits");
        }
        UpsertQslRefMutation mutation;
        mutation.qslRecordId = qslRecordId;
        mutation.ambiguous = ambiguous;
        mutation.recordedAt = recordedAt;
        Log::debug() << "QsoRecordStore: upsert qslRef " << qslRecordId
                     << " on QSO " << qsoRecordId
                     << " ambiguous=" << (ambiguous ? "true" : "false")
                     << " recordedAt=" << recordedAt;
        return update(qsoRecordId, mutation);
    }

    QsoRecord
    QsoRecordStore::remove_qsl_ref(const std::string& qsoRecordId,
                                   const std::string& qslRecordId)
    {
        if (!client_record::is_hex_digest(qslRecordId)) {
            throw std::invalid_argument(
                "QsoRecordStore::remove_qsl_ref: invalid QSL record ID \"" + qslRecordId
                + "\": expected exactly 64 lowercase hexadecimal digits");
        }
        RemoveQslRefMutation mutation;
        mutation.qslRecordId = qslRecordId;
        Log::debug() << "QsoRecordStore: remove qslRef " << qslRecordId
                     << " from QSO " << qsoRecordId;
        return update(qsoRecordId, mutation);
    }
}
