// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CLIENTRECORDFILE_H
#define DQVN_CLIENTRECORDFILE_H

// Shared helpers for the client's two local record stores: QSO submission
// records and QSL records (docs/client-persistence.md, section 8 IP2).  This is
// an internal header used by the stores' implementations; it is not part of
// the public libdqvn API.
//
// The stores are nibble-sharded directories of one JSON file per record.  A
// record ID is the lowercase hex SHA-256 of the record's canonical content (64
// characters); the file lives at
//
//     <root>/<id[0]>/<id[1]>/<id[2]>/<id[3:64]>.json
//
// Every store directory the helpers create is owner-only (0700 on POSIX via
// Platform::create_private_directory()), and every record file is written
// atomically and owner-only (0600 on POSIX via Platform::write_file_atomic()).
// Readers take no lock because a record file is replaced atomically; writers
// serialize read-modify-write and create operations with the advisory lock
// <root>/writer.lock held through RecordStoreLock.

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "Platform.h"

namespace dqvn
{
    namespace client_record
    {
        // Upper bound on a record file read by default.  Record files hold QSO
        // and QSL metadata plus submission frames; a file past this is
        // malformed or hostile and is refused rather than loaded without limit.
        constexpr std::size_t kMaxRecordFileBytes = 4u * 1024u * 1024u;

        // True when `digest` is exactly 64 lowercase hexadecimal digits, the
        // form of a QSO record ID or QSL record ID.
        bool is_hex_digest(const std::string& digest);

        // As is_hex_digest(), throwing std::invalid_argument when `digest` is
        // not a valid record ID.  Every path helper validates through this.
        void require_hex_digest(const std::string& digest);

        // Lowercase hex SHA-256 of `data`, via crypto::Sha256.
        std::string sha256_hex(const std::string& data);

        // The nibble-sharded relative path of a record:
        // "<id[0]>/<id[1]>/<id[2]>/<id[3:64]>.json", with the platform's
        // separator.  Throws std::invalid_argument if `digest` is not a valid
        // record ID.
        std::string record_relative_path(const std::string& digest);

        // The absolute or relative path of the record `digest` under `root`,
        // built as root / record_relative_path(digest) with the platform's
        // separator.  Throws std::invalid_argument on an empty `root` or an
        // invalid `digest`.
        std::string record_path(const std::string& root, const std::string& digest);

        // Create `root` and the record's three nibble directories owner-only.
        // Existing directories are restricted to the private mode as well.
        // Throws std::invalid_argument on an empty `root` or an invalid
        // `digest`, and std::runtime_error on a filesystem failure.
        void ensure_record_directory(const std::string& root, const std::string& digest);

        // Write `text` atomically as the record `digest` under `root`, creating
        // the directory tree owner-only first.  Existing records are replaced;
        // callers that must not clobber use record existence under the store
        // lock before calling.  Throws std::invalid_argument on an empty `root`
        // or an invalid `digest`, and std::runtime_error on a filesystem
        // failure.
        void write_record_file(const std::string& root,
                               const std::string& digest,
                               const std::string& text);

        // As write_record_file(), serializing `value` as deterministic compact
        // JSON (see compact_json()).
        void write_json_record(const std::string& root,
                               const std::string& digest,
                               const nlohmann::json& value);

        // Remove the record `digest` under `root`.  Returns true when a file
        // was removed and false when the record was already missing.  Throws
        // std::invalid_argument on an empty `root` or an invalid `digest`, and
        // std::runtime_error on a filesystem failure other than a missing file.
        bool remove_record_file(const std::string& root, const std::string& digest);

        // Deterministic compact JSON: UTF-8, no whitespace, object keys sorted
        // (nlohmann::json's default object ordering).  This is the form used
        // for record files and for the canonical bytes that record IDs hash.
        std::string compact_json(const nlohmann::json& value);

        // Parse `text` as strict JSON (comments are not accepted in record
        // files).  Any parse failure is reported as std::runtime_error naming
        // `path`.
        nlohmann::json parse_json(const std::string& text, const std::string& path);

        // Read the complete contents of the regular file at `path`, refusing a
        // file larger than `max_bytes`.  Throws std::runtime_error naming the
        // path when the file is missing, is not a regular file, cannot be read,
        // or exceeds the bound.
        std::string read_file_bounded(const std::string& path,
                                      std::size_t max_bytes = kMaxRecordFileBytes);

        // Read and parse the JSON record file at `path`, bounded as
        // read_file_bounded() and strict as parse_json().  Throws
        // std::runtime_error naming the path.
        nlohmann::json read_json_file(const std::string& path,
                                      std::size_t max_bytes = kMaxRecordFileBytes);

        // Walk the record tree under `root` with std::filesystem::directory_iterator
        // and return the paths of all record data files, sorted.  Only regular
        // files whose names end in ".json" and do not begin with '.' are
        // returned; temporary files and other non-record files are ignored, and
        // symbolic links are not followed.  A missing `root` yields an empty
        // list (a read of a store that has never been written is "no records",
        // not an error).  Throws std::runtime_error naming `root` when it is
        // not a directory or cannot be scanned.
        std::vector<std::string> scan_record_files(const std::string& root);

        // Strict JSON field readers.  Each takes the containing object, the
        // field name (for messages; callers may qualify it with a path such as
        // "qso.band" or "revisions[0].revision") and the file path.  A missing
        // field, a wrong type, or a null where a value is required throws
        // std::runtime_error naming the file path and the field.  The
        // *_value() forms read a value the caller already selected, such as an
        // array element; `field` names it in any error message.
        const nlohmann::json& require_object_value(const nlohmann::json& value,
                                                   const char* field,
                                                   const std::string& path);
        std::string require_string_value(const nlohmann::json& value,
                                         const char* field,
                                         const std::string& path);
        int64_t require_integer_value(const nlohmann::json& value,
                                      const char* field,
                                      const std::string& path);
        bool require_bool_value(const nlohmann::json& value,
                                const char* field,
                                const std::string& path);

        const nlohmann::json& require_object_field(const nlohmann::json& parent,
                                                   const char* field,
                                                   const std::string& path);
        const nlohmann::json& require_array_field(const nlohmann::json& parent,
                                                  const char* field,
                                                  const std::string& path);
        std::string require_string_field(const nlohmann::json& parent,
                                         const char* field,
                                         const std::string& path);
        int64_t require_integer_field(const nlohmann::json& parent,
                                      const char* field,
                                      const std::string& path);
        bool require_bool_field(const nlohmann::json& parent,
                                const char* field,
                                const std::string& path);

        // Optional forms: an absent field or an explicit null yields
        // std::nullopt; a present value of the wrong type throws
        // std::runtime_error naming the path and field.
        std::optional<std::string> optional_string_field(const nlohmann::json& parent,
                                                         const char* field,
                                                         const std::string& path);
        std::optional<int64_t> optional_integer_field(const nlohmann::json& parent,
                                                      const char* field,
                                                      const std::string& path);

        // Holds the advisory store lock <root>/writer.lock for the duration of
        // a read-modify-write or create: the constructor creates `root`
        // owner-only if needed, opens writer.lock through
        // Platform::open_for_append() and blocks in PlatformFile::lock().  The
        // destructor releases the lock.  Not copyable or movable, so the lock
        // cannot be dropped by accident; scope it around the mutation.
        class RecordStoreLock
        {
        public:
            explicit RecordStoreLock(const std::string& root);
            ~RecordStoreLock();

            RecordStoreLock(const RecordStoreLock&) = delete;
            RecordStoreLock& operator=(const RecordStoreLock&) = delete;
            RecordStoreLock(RecordStoreLock&&) = delete;
            RecordStoreLock& operator=(RecordStoreLock&&) = delete;

        private:
            std::string lock_path_;
            std::unique_ptr<PlatformFile> file_;
        };
    }
}

#endif
