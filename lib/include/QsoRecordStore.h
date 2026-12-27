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
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "Qso.h"
#include "Revision.h"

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
    // `ambiguous` is true when several local QSO records matched the QSL;
    // `superseded` is true when another linked QSL for the same contact has
    // both per-side revisions at least as high and one strictly higher.
    struct QslRef
    {
        std::string qslRecordId;    // 64 lowercase hex QSL record ID
        int64_t recordedAt = 0;
        bool ambiguous = false;
        bool superseded = false;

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
        // Omitted from JSON when absent.  Valid range: [0, kMaxRevision]
        // (Revision.h), so the next revision (highestRevision + 1) is safe.
        std::optional<int> highestRevision;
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
    // answer arrives.  `revision` is in [0, kMaxRevision] (Revision.h).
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
        // When set, a linked QSL advisory requests a revision higher than the
        // advisory's revision; this is the minimum revision to submit (at
        // least 1 and at most kMaxRevision).  Absent when no active advisory applies.  Derived from
        // the linked QSL records by QslLinker and cleared when a higher
        // revision QSL supersedes the advisory-bearing link.
        std::optional<int64_t> revisionNeeded;

        // Check the record's invariants: recordVersion == 1, a valid
        // qsoRecordId, canonical QSO identifier fields, buckets in strictly
        // ascending order, revisions in strictly ascending order with one
        // frame per bucket in bucket order, valid unique qslRefs, and a
        // positive revisionNeeded when present.  Throws std::runtime_error
        // naming the offending field.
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
    // otherwise revision.revision + 1.  std::nullopt when there is no such ack
    // or when the only such acks name a revision at kMaxRevision, which has no
    // valid successor.  The arithmetic is done in a wider type and never
    // overflows on an out-of-range value.
    std::optional<int> next_required_revision(const SubmissionRevision& revision);

    // One corrupt record file found by a scan: the path and why it was
    // rejected.
    struct QsoRecordScanError
    {
        std::string path;
        std::string message;
    };

    // The complete result of a scan: every valid record plus every corrupt file
    // reported separately.
    struct QsoRecordScanResult
    {
        std::vector<QsoRecord> records;
        std::vector<QsoRecordScanError> corrupt;
    };

    // The outcome of the pre-hash should_skip() decision for a QSO.
    enum class SubmissionDecisionKind
    {
        new_record,        // no usable record: caller hashes and creates one
        skip,              // all buckets held, same awards and key
        resume,            // same awards and key; some buckets are not held
        revision_needed,   // Revision_needed NACK or awards changed
        key_mismatch       // callsign signing key fingerprint differs
    };

    struct SubmissionDecision
    {
        SubmissionDecisionKind kind = SubmissionDecisionKind::new_record;
        std::string qsoRecordId;
        std::optional<QsoRecord> record;
        // For resume: the frames in the latest revision that are not held (the
        // stored payload/keypart/signature/matchHash are reused with a fresh
        // frame header) and their bucket timestamps.
        std::vector<SubmissionFrame> pendingFrames;
        std::vector<int64_t> pendingBuckets;
        // For revision_needed: the minimum next revision to submit, when one
        // can be named.
        std::optional<int> nextRevision;
        std::string detail;
    };

    // The client's local store of QSO submission records: one JSON file per
    // QSO record under a nibble-sharded directory tree, written atomically and
    // owner-only (docs/client-persistence.md, section 6 and IP4).
    //
    // Readers (exists, load, scan, list, find_pending, find_refresh_candidates)
    // take no lock because a record file is replaced atomically.  Mutations
    // (create, update, remove, the record_* helpers, add_revision, and the
    // qslRefs operations) take the advisory store lock <root>/writer.lock so
    // concurrent client commands cannot lose an update.  A read on a missing
    // store root returns "no record" and never creates directories.
    class QsoRecordStore
    {
    public:
        // A store rooted at `dir`.  An empty directory is a
        // std::invalid_argument: it would put records in the working directory.
        explicit QsoRecordStore(const std::string& dir);

        const std::string& directory() const;

        // The file path of record `qsoRecordId` under this store's root.
        // Throws std::invalid_argument if the ID is not 64 lowercase hex digits.
        std::string path_for(const std::string& qsoRecordId) const;

        // True when the record file exists.  Never creates the store root.
        bool exists(const std::string& qsoRecordId) const;

        // Load the record `qsoRecordId`.  Returns std::nullopt when the store
        // or record is missing.  A corrupt file, unsupported recordVersion, or
        // a stored qsoRecordId that does not equal the requested ID throws
        // std::runtime_error naming the path.
        std::optional<QsoRecord> load(const std::string& qsoRecordId) const;

        // Load the record for `qso` on `network`, verifying that the stored
        // QSO identifier fields match the requested normalized QSO as well as
        // the record ID.  A mismatch throws std::runtime_error naming the path.
        std::optional<QsoRecord> load(const Qso& qso, const std::string& network) const;

        // Insert a new record atomically.  Refuses to overwrite an existing
        // record, throwing std::runtime_error naming the path.  Holds the store
        // lock and creates the nibble directories owner-only.
        void create(const QsoRecord& record);

        using Mutation = std::function<void(QsoRecord&)>;

        // Read-modify-write one existing record under the store lock: load,
        // apply `mutation`, validate, and replace the file atomically.  The
        // mutated record must keep the requested qsoRecordId.  Throws
        // std::runtime_error naming the path when the record is missing,
        // corrupt, or invalid after the mutation.
        QsoRecord update(const std::string& qsoRecordId, const Mutation& mutation);

        // Walk the nibble tree and load every record.  `scan()` returns all
        // valid records and all corrupt paths separately.  The two-callback
        // form invokes on_record per record and on_corrupt per corrupt file (or
        // throws the corrupt error when on_corrupt is empty).  Order is the
        // sorted path order.
        QsoRecordScanResult scan() const;
        void scan(const std::function<void(const QsoRecord&)>& on_record,
                  const std::function<void(const std::string& path,
                                           const std::string& message)>& on_corrupt) const;
        // As the two-callback form with no corrupt callback: the first corrupt
        // file is thrown rather than skipped silently.
        void scan(const std::function<void(const QsoRecord&)>& on_record) const;

        // Every valid record.  When `corrupt` is non-null it receives the
        // corrupt files; when it is null and any corrupt file exists, the first
        // one is thrown rather than silently skipped.
        std::vector<QsoRecord> list(std::vector<QsoRecordScanError>* corrupt = nullptr) const;

        // Remove the record `qsoRecordId`.  Deleting a missing record is not an
        // error; returns true when a file was removed.
        bool remove(const std::string& qsoRecordId);

        // Pre-hash decision for a QSO, before any Argon2id work (section 6).
        // The QSO is normalized and validated on a copy; `awards` must be a
        // JSON object.
        SubmissionDecision should_skip(const Qso& qso,
                                       const std::string& network,
                                       const nlohmann::json& awards,
                                       const std::string& callsignSigningKeyFingerprint) const;

        // Create the initial record (or revision 0) for a fresh submission:
        // builds the canonical QsoIdentifier, stores `buckets` and one
        // revision (`revision`, `awards`, `callsignSigningKeyFingerprint`)
        // carrying `frames`, and writes it with create().  Returns the record.
        QsoRecord begin_submission(const Qso& qso,
                                   const std::string& network,
                                   int revision,
                                   const nlohmann::json& awards,
                                   const std::string& callsignSigningKeyFingerprint,
                                   const std::vector<SubmissionBucket>& buckets,
                                   const std::vector<SubmissionFrame>& frames,
                                   int64_t now);

        // Record a freshly framed header for one frame (msgId, issuedAt,
        // expiresAt), leaving the sent/attempt fields unchanged.
        QsoRecord record_frame_framed(const std::string& qsoRecordId,
                                      int revision,
                                      int64_t bucketTimestamp,
                                      const std::string& msgId,
                                      int64_t issuedAt,
                                      int64_t expiresAt);

        // Record a frame written to the wire: sets its framing fields, sentAt,
        // increments attempts, and advances the revision's submittedAt (first
        // send) and lastSubmittedAt.
        QsoRecord record_frame_sent(const std::string& qsoRecordId,
                                    int revision,
                                    int64_t bucketTimestamp,
                                    const std::string& msgId,
                                    int64_t issuedAt,
                                    int64_t expiresAt,
                                    int64_t sentAt);

        // Append an ack to one frame.  If it is a holding answer and the
        // revision's acceptedAt is unset, acceptedAt is set to ack.receivedAt.
        QsoRecord record_ack(const std::string& qsoRecordId,
                             int revision,
                             int64_t bucketTimestamp,
                             const SubmissionAck& ack);

        // Append an error_v1 to one frame.
        QsoRecord record_error(const std::string& qsoRecordId,
                               int revision,
                               int64_t bucketTimestamp,
                               const SubmissionError& error);

        // Append a revision to an existing record.  Revision numbers must be
        // greater than any already present.  The revision's frames must pair
        // with the record's buckets.
        QsoRecord add_revision(const std::string& qsoRecordId,
                               const SubmissionRevision& revision);

        // Append a revision with explicit number `revision`.
        QsoRecord add_revision(const std::string& qsoRecordId,
                               int revision,
                               const nlohmann::json& awards,
                               const std::string& callsignSigningKeyFingerprint,
                               const std::vector<SubmissionFrame>& frames,
                               int64_t submittedAt);

        // Append a new revision numbered after the latest existing one (0 when
        // the record has none), with the given awards, callsign signing key
        // fingerprint and frames.
        QsoRecord add_revision(const std::string& qsoRecordId,
                               const nlohmann::json& awards,
                               const std::string& callsignSigningKeyFingerprint,
                               const std::vector<SubmissionFrame>& frames,
                               int64_t submittedAt);

        // Records whose latest revision has at least one pending frame (a frame
        // with no acks and no errors).
        std::vector<QsoRecord> find_pending() const;

        // Fully held records whose last accepted frame's issuedAt is at least
        // `retention` seconds before `now`, oldest first.  `storedAt` is
        // advisory and is not used for age.
        std::vector<QsoRecord> find_refresh_candidates(int64_t now, int64_t retention) const;

        // One-way QSO-to-QSL references: add or update a reference in the
        // record's qslRefs (deduplicated by qslRecordId; an existing entry's
        // ambiguous flag is updated, its recordedAt kept), or remove it.
        QsoRecord upsert_qsl_ref(const std::string& qsoRecordId,
                                 const std::string& qslRecordId,
                                 bool ambiguous,
                                 int64_t recordedAt);

        QsoRecord remove_qsl_ref(const std::string& qsoRecordId,
                                 const std::string& qslRecordId);

    private:
        std::string dir_;
    };
}

#endif
