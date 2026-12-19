// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "QsoRecordStore.h"

#include "ClientRecordFile.h"
#include "Timestamp.h"

#include <algorithm>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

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
                if (rev.revision < 0)
                    fail(ctx, rfield + ".revision", "must not be negative");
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
                        if (ack.highestRevision && *ack.highestRevision < 0) {
                            fail(ctx,
                                 ffield + ".acks[" + std::to_string(k) + "].highestRevision",
                                 "must not be negative");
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
            if (*highest < 0)
                fail(ctx, "highestRevision", "must not be negative");
            ack.highestRevision = checked_int(*highest, ctx, "highestRevision");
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
        if (revision < 0)
            fail(ctx, "revision", "must not be negative");
        rev.revision = checked_int(revision, ctx, "revision");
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
                const int candidate =
                    ack.highestRevision ? *ack.highestRevision + 1 : revision.revision + 1;
                if (!next || candidate < *next)
                    next = candidate;
            }
        }
        return next;
    }
}
