// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_QSORECORDSTORE_H
#define DQVN_QSORECORDSTORE_H

// Local QSO submission record model and JSON codec for the client's record
// store (docs/client-persistence.md, sections 3 and 4, IP3).
//
// A QsoRecord is the per-QSO local record the client keeps of its submission
// attempts: the normalized QSO identifier, the match-hash buckets generated for
// it, one entry per submitted revision (awards, callsign signing key
// fingerprint, frames, acknowledgements and errors), and the one-way qslRefs
// links to stored QSL records.  Nothing derived from these entries (held,
// revision-needed, pending, error) is persisted: it is recomputed from the
// recorded acks and errors by the predicates below.
//
// qso_record_id() computes the content-derived QSO record ID before any
// Argon2id work: the lowercase hex SHA-256 of the compact JSON array
//
//   ["dqvn-client-qso-v1", network, my_call, their_call,
//    band, their_band, mode, their_mode, sat, qso_timestamp]
//
// with the normalized fields oriented as submitted.  qslRefs holds only QSL
// record IDs, never QSL content or reverse references.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "Qso.h"

namespace dqvn
{
    // The normalized QSO identifier fields and the network name.  The fields
    // are canonical after Qso::normalize(); `utcDate` is the derived UTC date
    // "YYYY-MM-DD" convenience field.
    struct QsoIdentifier
    {
        std::string network;
        std::string myCall;
        std::string theirCall;
        std::string band;
        std::string theirBand;      // empty means same as band
        std::string mode;
        std::string theirMode;      // empty means same as mode
        std::string sat;            // empty means no satellite
        int64_t qsoTimestamp = 0;   // exact contact UTC unix epoch seconds
        std::string utcDate;

        nlohmann::json to_json() const;
        static QsoIdentifier from_json(const nlohmann::json& j,
                                       const std::string& path = std::string());
    };

    // One one-way reference from this submission record to a QSL record.
    struct QslRef
    {
        std::string qslRecordId;    // 64 lowercase hex QSL record ID
        int64_t recordedAt = 0;
        bool ambiguous = false;

        nlohmann::json to_json() const;
        static QslRef from_json(const nlohmann::json& j,
                                const std::string& path = std::string());
    };

    // A match-hash bucket generated for the QSO (independent of revision).
    struct SubmissionBucket
    {
        int64_t bucketTimestamp = 0;
        std::string matchHash;      // URL-safe base64 of the 32-byte hash

        nlohmann::json to_json() const;
        static SubmissionBucket from_json(const nlohmann::json& j,
                                          const std::string& path = std::string());
    };

    // One acknowledgement received for a frame.  `state` and `status` are
    // extensible wire tokens preserved verbatim as strings; unknown values are
    // never treated as a holding answer.
    struct SubmissionAck
    {
        std::string msgId;
        std::string nodeId;         // node ID of the ack sender (wire header src)
        std::string state;          // ACK | NACK | unknown
        std::string status;         // Success | Refreshed | Duplicate | Revision_needed | unknown
        std::optional<int> highestRevision; // omitted from JSON when absent
        int64_t storedAt = 0;       // node clock, from the ack
        int64_t receivedAt = 0;     // client clock

        nlohmann::json to_json() const;
        static SubmissionAck from_json(const nlohmann::json& j,
                                       const std::string& path = std::string());
    };

    // One error_v1 answering a frame.
    struct SubmissionError
    {
        std::string msgId;
        std::string nodeId;         // node ID of the error sender
        int errorNum = 0;
        std::string errorName;
        std::string errorMsg;
        int64_t receivedAt = 0;

        nlohmann::json to_json() const;
        static SubmissionError from_json(const nlohmann::json& j,
                                         const std::string& path = std::string());
    };

    // One framed submission for one bucket of one revision.  The callsign
    // signing key fingerprint lives on the enclosing revision, not here.
    struct SubmissionFrame
    {
        int64_t bucketTimestamp = 0;
        std::string matchHash;
        std::string payload;
        std::string keypart;
        std::string signature;
        std::string msgId;          // latest frame msgId
        int64_t issuedAt = 0;       // signed frame header time
        int64_t expiresAt = 0;      // frame header expiry
        int64_t sentAt = 0;         // client clock of last write
        int attempts = 0;
        std::vector<SubmissionAck> acks;
        std::vector<SubmissionError> errors;

        nlohmann::json to_json() const;
        static SubmissionFrame from_json(const nlohmann::json& j,
                                         const std::string& path = std::string());
    };

    // One submitted revision of a QSO.  `awards` is the exact JSON object
    // submitted for the revision; `acceptedAt` is null until the first holding
    // answer arrives.
    struct SubmissionRevision
    {
        int revision = 0;
        nlohmann::json awards = nlohmann::json::object();
        std::string callsignSigningKeyFingerprint;
        int64_t submittedAt = 0;
        int64_t lastSubmittedAt = 0;
        std::optional<int64_t> acceptedAt;
        std::vector<SubmissionFrame> frames;

        nlohmann::json to_json() const;
        static SubmissionRevision from_json(const nlohmann::json& j,
                                            const std::string& path = std::string());
    };

    // One local QSO submission record (section 4).
    struct QsoRecord
    {
        static constexpr int kCurrentRecordVersion = 1;

        int recordVersion = kCurrentRecordVersion;
        std::string qsoRecordId;
        QsoIdentifier qso;
        int64_t createdAt = 0;
        int64_t updatedAt = 0;
        std::vector<SubmissionBucket> buckets;
        std::vector<SubmissionRevision> revisions;
        std::vector<QslRef> qslRefs;

        // Check the record's invariants: recordVersion == 1, a valid
        // qsoRecordId, canonical QSO identifier fields, buckets in strictly
        // ascending order, revisions in strictly ascending order with one
        // frame per bucket in bucket order, and valid unique qslRefs.  Throws
        // std::runtime_error naming the offending field.
        void validate() const;

        nlohmann::json to_json() const;
        static QsoRecord from_json(const nlohmann::json& j,
                                   const std::string& path = std::string());
    };

    // Build the canonical QsoIdentifier from `qso` on `network`.  A copy of
    // `qso` is normalized and validated; std::invalid_argument is thrown for an
    // empty network, empty callsigns, or an invalid band/mode/satellite.
    QsoIdentifier qso_identifier_from_qso(const Qso& qso, const std::string& network);

    // The QSO record ID of a canonical QsoIdentifier: the lowercase hex SHA-256
    // of its canonical identifier JSON array.  Throws std::runtime_error if the
    // identifier is not a valid canonical identifier.
    std::string qso_record_id(const QsoIdentifier& identifier);

    // qso_identifier_from_qso() followed by qso_record_id(); the QSO is
    // normalized and validated on a copy, and no Argon2id work is done.
    std::string qso_record_id(const Qso& qso, const std::string& network);

    // Derived dispositions, recomputed from the recorded acks and errors.
    //
    // A frame is held when any ack in it is ACK/Success, NACK/Duplicate or
    // NACK/Refreshed.  It needs a new revision when any ack is
    // NACK/Revision_needed.  It is pending when it has no acks and no errors
    // (an answered frame, including one with an error or an unknown token, is
    // not pending).  A revision is held when every one of its frames is held.
    bool bucket_held(const SubmissionFrame& frame);
    bool bucket_revision_needed(const SubmissionFrame& frame);
    bool bucket_pending(const SubmissionFrame& frame);
    bool revision_held(const SubmissionRevision& revision);

    // The minimum next revision required by any NACK/Revision_needed ack in
    // `revision`: highestRevision + 1 when the ack carried highestRevision,
    // otherwise revision.revision + 1.  std::nullopt when there is no such ack.
    std::optional<int> next_required_revision(const SubmissionRevision& revision);
}

#endif
