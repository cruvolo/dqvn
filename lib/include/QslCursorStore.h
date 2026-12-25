// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Persisted per-node QSL catch-up cursors (docs/m6-plan.md sections 9.4 and
// 10, DQ27, T60).
//
// A cursor is the greatest payload qsl_v1.updatedAt the client has processed
// from a delivering node, never header issuedAt and never moving backward.
// Cursors are tracked per node id because updatedAt comes from that node's
// clock.  The store is one JSON file, <qslsDir>/qsl-cursors, in the client's
// QSL store root; the file has no .json suffix so QslRecordStore's record scan
// ignores it.  It is written atomically and owner-only and never contains
// anything but node ids and cursor timestamps.

#ifndef DQVN_QLSCURSORSTORE_H
#define DQVN_QLSCURSORSTORE_H

#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace dqvn
{
    class QslCursorStore
    {
    public:
        static constexpr const char* kFileName = "qsl-cursors";
        static constexpr const char* kFormat = "dqvn-qsl-cursors";
        static constexpr int kVersion = 1;

        // A store rooted at the client's qslsDir.  An empty directory is a
        // std::invalid_argument.
        explicit QslCursorStore(const std::string& qsls_dir);

        const std::string& directory() const;
        std::string path() const;

        // The saved cursor for `node_id`, or std::nullopt when none has been
        // recorded.  Never creates the directory or file.  A corrupt file
        // throws std::runtime_error naming the path.
        std::optional<int64_t> cursor_for_node(const std::string& node_id) const;

        // Every saved cursor, keyed by node id.
        std::map<std::string, int64_t> all_cursors() const;

        // Advance the cursor for `node_id` to max(current, updated_at) and
        // return the resulting value.  updated_at must be positive.  A value
        // not greater than the saved cursor makes no write.  Throws
        // std::invalid_argument for an invalid node id or non-positive
        // timestamp, and std::runtime_error on a corrupt file or a filesystem
        // failure.
        int64_t advance_cursor(const std::string& node_id, int64_t updated_at);

    private:
        std::string dir_;
    };
}

#endif // DQVN_QLSCURSORSTORE_H
