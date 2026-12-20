// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Copying a consistent snapshot of a submission store root (docs/hash-storage.md
// 22, 22.1).  This is the copy half of `store-export`: the running node has
// quiesced its store (checkpointed, closed the journal and released
// writer.lock), and the operator tool copies the snapshot files into a fresh
// destination root.  The same copy stages an export for `store-restore` in
// dqvn-node-store.
//
// What a snapshot is: meta.dqvn, nodes.dqvn, the bucket files under buckets/,
// and the dqnv/ policy directory when it exists.  It deliberately leaves out
// runtime and derived files that are not part of the snapshot: journal.dqvn
// (empty after the quiesce checkpoint), tmp/, writer.lock and control.sock.
// While the copy runs, the destination is built as a store layout -- root,
// buckets/, tmp/ and an empty writer.lock -- and locked so a node cannot start
// on a half-written export; the lock is released and both tmp/ and writer.lock
// are removed before copy_snapshot() returns on success.
//
// Every file is copied through PlatformFile, the same handle the store uses:
// the source open refuses symbolic links, and the destination open creates
// files 0644 and directories through Platform::create_directories() (0755 on
// POSIX), so the snapshot keeps the store's permissions (7.3).

#ifndef DQVN_NODE_STORESNAPSHOT_H
#define DQVN_NODE_STORESNAPSHOT_H

#include <cstdint>
#include <string>

namespace dqvn::node
{
    // What copy_snapshot() copied: the number of files and their bytes.
    struct SnapshotCopyResult
    {
        std::uint64_t files = 0;
        std::uint64_t bytes = 0;
    };

    // Check that `source_root` can be copied to `dest_root`: both are non-empty,
    // they are not the same path or nested inside each other, the source is an
    // existing directory with a buckets/ directory, and the destination is
    // either absent or an existing empty directory.  Throws std::invalid_argument
    // for a path problem and std::runtime_error when the filesystem cannot be
    // read or the destination is not empty.  This is separate from
    // copy_snapshot() so the online export can refuse an obviously bad path
    // before it quiesces the node.
    void validate_snapshot_paths(const std::string& source_root,
                                 const std::string& dest_root);

    // Copy the snapshot of the store at `source_root` into `dest_root`.  The
    // destination must pass validate_snapshot_paths(); it is created if absent.
    // The destination's writer.lock is taken for the copy and released when
    // this returns, and a destination created by this call is removed if the
    // copy fails.  Throws std::runtime_error when a file cannot be read or
    // written or the source tree contains an unsupported entry.
    SnapshotCopyResult copy_snapshot(const std::string& source_root,
                                     const std::string& dest_root);
}

#endif // DQVN_NODE_STORESNAPSHOT_H
