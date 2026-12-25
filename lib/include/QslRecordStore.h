// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_QSLRECORDSTORE_H
#define DQVN_QSLRECORDSTORE_H

// Shared QSL record model and local store for nodes and clients
// (docs/client-persistence.md section 5, IP5; docs/m6-plan.md T52).
//
// A QslRecord is one verified QSL content identified by the canonical QSL
// record ID.  It preserves the exact received qsl bytes the node signatures
// cover, the per-side revisions carried in the qsl object, verified and pending
// node signatures, separately signed advisories merged by canonical advisory
// identity and retained forever, and the notice metadata for each delivery.
// The record file contains no callsign signing key fingerprint, no match hash,
// no QSO record ID, no QSO timestamp, and no reverse submission reference.
//
// The store assigns record update times from a persisted store-wide monotonic
// clock (<root>/qsl-clock): every new or merged record gets
// updatedAt = max(requested time, last assigned), so update times never
// regress across records when the system clock steps backward.

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "Qsl.h"

namespace dqvn
{
    class QslPayload;

    // One node signature over a QSL (top-level or inside an advisory).  The
    // wire fields map to nodeId, signature and nodePublicKeyFingerprint.  The
    // local/published flags are node-local state for a signature this node
    // originated; they are omitted from the file when false.
    struct QslSignedByEntry
    {
        std::string nodeId;
        std::string signature;
        std::string nodePublicKeyFingerprint;
        bool local = false;
        bool published = false;

        nlohmann::json to_json() const;
        static QslSignedByEntry from_json(const nlohmann::json& j,
                                          const std::string& path = std::string());
    };

    // Metadata for one qsl_v1 delivery.  `updatedAt` is the delivering node's
    // payload updatedAt data timestamp when the frame carried one (required on
    // client local-envelope frames, optional on node-to-node frames); it is
    // the value the client catch-up cursor advances from.
    struct QslNotice
    {
        std::string msgId;
        std::string sourceNodeId;
        int64_t issuedAt = 0;
        std::optional<int64_t> updatedAt;
        int64_t receivedAt = 0;

        nlohmann::json to_json() const;
        static QslNotice from_json(const nlohmann::json& j,
                                   const std::string& path = std::string());
    };

    // One advisory attached to a QSL, keyed by the canonical advisory identity
    // (signatures excluded).  Verified and pending signatures are kept apart.
    struct QslAdvisoryRecord
    {
        QslAdvisory advisory;
        std::vector<QslSignedByEntry> signedBy;
        std::vector<QslSignedByEntry> pendingSignedBy;

        nlohmann::json to_json() const;
        static QslAdvisoryRecord from_json(const nlohmann::json& j,
                                           const std::string& path = std::string());
    };

    // One stored QSL record (section 5, extended with the node-required state).
    struct QslRecord
    {
        static constexpr int kCurrentRecordVersion = 1;

        int recordVersion = kCurrentRecordVersion;
        std::string qslRecordId;        // 64 lowercase hex digits
        QslBody qsl;                    // parsed qsl object, including per-side revisions
        std::string rawQsl;             // exact qsl bytes the signatures cover
        std::vector<QslSignedByEntry> signedBy;         // verified QSL signatures
        std::vector<QslSignedByEntry> pendingSignedBy;  // unverified QSL signatures
        std::vector<QslAdvisoryRecord> advisories;      // retained forever
        std::vector<QslNotice> notices;
        int64_t firstSeenAt = 0;
        int64_t updatedAt = 0;

        // Check recordVersion, qslRecordId (against the canonical qsl bytes),
        // rawQsl, qsl schema, signature/advisory uniqueness and notice fields.
        // Throws std::runtime_error naming the offending field.
        void validate() const;

        nlohmann::json to_json() const;
        static QslRecord from_json(const nlohmann::json& j,
                                   const std::string& path = std::string());
    };

    // One corrupt record file found by a scan: the path and why it was rejected.
    struct QslRecordScanError
    {
        std::string path;
        std::string message;
    };

    // The complete result of a scan: every valid record plus every corrupt file.
    struct QslRecordScanResult
    {
        std::vector<QslRecord> records;
        std::vector<QslRecordScanError> corrupt;
    };

    // Candidate local QSO identifier fields for the pure matching helper.  The
    // callsign pair is unordered; band/mode are myCall's transmit values and
    // theirBand/theirMode are empty when equal to band/mode.  When `awards` is
    // set it must equal the QSL awards object for myCall's side exactly.
    struct QslQsoFields
    {
        std::string myCall;
        std::string theirCall;
        std::string band;
        std::string theirBand;
        std::string mode;
        std::string theirMode;
        std::string sat;
        std::string utcDate;
        std::optional<nlohmann::json> awards;
    };

    // The result of matching candidates against one QSL: the indexes into the
    // candidate vector that match, and whether more than one matched.
    struct QslMatchResult
    {
        std::vector<std::size_t> matches;
        bool ambiguous = false;
    };

    // Pure matching helper: filters candidate QSO fields by the QSL's exposed
    // fields (unordered callsign pair, UTC date, each side's band and mode,
    // top-level satellite, and optional exact awards).  It writes nothing.
    QslMatchResult match_qsos_in_memory(const QslBody& qsl,
                                        const std::vector<QslQsoFields>& candidates);

    // Local store of QSL records: one JSON file per QSL record under a
    // nibble-sharded directory tree, written atomically and owner-only.  The
    // same class serves clients (client.qslsDir) and nodes (node.qslsDir).
    class QslRecordStore
    {
    public:
        // A store rooted at `dir`.  An empty directory is invalid_argument.
        explicit QslRecordStore(const std::string& dir);

        const std::string& directory() const;

        // The file path of record `qslRecordId` under this store's root.
        // Throws std::invalid_argument if the ID is not 64 lowercase hex digits.
        std::string path_for(const std::string& qslRecordId) const;

        // The file path for the QSL content in `qsl`.
        std::string path_for_qsl(const QslBody& qsl) const;
        std::string path_for_qsl(const nlohmann::json& qsl) const;

        // True when the record file exists.  Never creates the store root.
        bool exists(const std::string& qslRecordId) const;

        // Load one record.  Returns std::nullopt when the store or record is
        // missing.  A corrupt file, unsupported recordVersion, or stored ID
        // mismatch throws std::runtime_error naming the path.
        std::optional<QslRecord> load(const std::string& qslRecordId) const;

        // Insert a new record atomically, refusing to overwrite an existing
        // one.  Its updatedAt is clamped to the store-wide monotonic clock.
        void create(const QslRecord& record);

        using Mutation = std::function<void(QslRecord&)>;

        // Read-modify-write one existing record under the store lock.  A
        // content change or updatedAt change advances the clamp clock; a local
        // metadata-only change such as marking a signature published does not.
        QslRecord update(const std::string& qslRecordId, const Mutation& mutation);

        // Walk the nibble tree and load every record.
        QslRecordScanResult scan() const;
        void scan(const std::function<void(const QslRecord&)>& on_record,
                  const std::function<void(const std::string& path,
                                           const std::string& message)>& on_corrupt) const;
        void scan(const std::function<void(const QslRecord&)>& on_record) const;
        std::vector<QslRecord> list(std::vector<QslRecordScanError>* corrupt = nullptr) const;

        // Remove the record.  Deleting a missing record returns false.
        bool remove(const std::string& qslRecordId);

        // Merge one qsl_v1 payload and its notice metadata into the record for
        // its canonical QSL id, creating the record if needed.  The payload's
        // top-level signedBy entries and advisory signatures are merged as
        // verified; identical signatures and identical advisories merge,
        // differing advisories stay separate, and the exact qsl bytes are
        // preserved.  Repeated signatures/advisories are deduplicated.  A new
        // record or a new verified signature/advisory assigns updatedAt through
        // the store-wide monotonic clock.  Returns the resulting record.
        QslRecord upsert_notice(const QslPayload& payload, const QslNotice& notice);

        // Signature state for merge operations below.
        enum class SignatureState
        {
            verified,
            pending
        };

        // Merge one QSL signature into the verified or pending set.  The
        // record must already exist.  A new verified signature advances
        // updatedAt to `max(updatedAt, store clock)`; a pending signature does
        // not change updatedAt.
        QslRecord add_signature(const std::string& qslRecordId,
                                const QslSignedByEntry& entry,
                                SignatureState state,
                                int64_t updatedAt);

        // Merge one signature into the advisory entry identified by the
        // canonical advisory bytes, creating the advisory if it is new.  A new
        // verified advisory signature advances updatedAt through the store-wide
        // monotonic clock; a pending signature does not change updatedAt.
        QslRecord add_advisory_signature(const std::string& qslRecordId,
                                         const QslAdvisory& advisory,
                                         const QslSignedByEntry& entry,
                                         SignatureState state,
                                         int64_t updatedAt);

        // Resolve a pending signature after its node key is learned: when
        // `verified` is true move it to the verified set, otherwise drop it.
        QslRecord resolve_pending_signature(const std::string& qslRecordId,
                                            const QslSignedByEntry& entry,
                                            bool verified,
                                            int64_t updatedAt);

        // Resolve a pending advisory signature: move to verified or drop it.
        QslRecord resolve_pending_advisory_signature(const std::string& qslRecordId,
                                                     const QslAdvisory& advisory,
                                                     const QslSignedByEntry& entry,
                                                     bool verified,
                                                     int64_t updatedAt);

        // Secondary callsign index: normalized callsign -> QSL ids and the
        // largest updatedAt for each.  Rebuilt lazily or explicitly from the
        // record files; the files remain the authority.
        void rebuild_index() const;
        std::vector<std::string> qsl_ids_for_callsign(const std::string& callsign) const;
        std::optional<int64_t> latest_updated_at_for_callsign(const std::string& callsign) const;

    private:
        std::string dir_;

        // Index state protected by index_mutex_.  The value maps QSL id to its
        // updatedAt for one normalized callsign.
        mutable std::mutex index_mutex_;
        mutable bool indexBuilt_ = false;
        mutable std::map<std::string, std::map<std::string, int64_t>> index_;

        void update_index_record(const QslRecord& record);
        void remove_index_record(const std::string& qslRecordId);
    };
}

#endif // DQVN_QSLRECORDSTORE_H
