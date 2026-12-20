// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// A consistent snapshot copy of a submission store root; see StoreSnapshot.h
// for what a snapshot contains and why.

#include "StoreSnapshot.h"

#include <Log.h>
#include <Platform.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn::node
{
    namespace
    {
        // Copy reads and writes in chunks rather than reading a whole bucket
        // file into memory: a compacted bucket may be up to node.maxBucketBytes
        // (64 MiB by default), and the copy should not need that much RAM.
        constexpr std::size_t kCopyChunkBytes = 1024 * 1024;

        // Whether `child` is `parent` or lies below it, compared as paths rather
        // than as strings, so a snapshot is never copied into its own tree.
        bool
        path_is_within(const std::filesystem::path& parent,
                       const std::filesystem::path& child)
        {
            std::error_code outer_error;
            const std::filesystem::path outer =
                std::filesystem::weakly_canonical(parent, outer_error);
            std::error_code inner_error;
            const std::filesystem::path inner =
                std::filesystem::weakly_canonical(child, inner_error);
            if (outer_error || inner_error)
                return false;

            std::filesystem::path::const_iterator outer_it = outer.begin();
            std::filesystem::path::const_iterator inner_it = inner.begin();
            for (; outer_it != outer.end(); ++outer_it, ++inner_it) {
                if (inner_it == inner.end() || *outer_it != *inner_it)
                    return false;
            }
            return true;
        }

        // True when `path` exists, including a broken symbolic link.
        bool
        path_exists(const std::filesystem::path& path)
        {
            std::error_code ec;
            const std::filesystem::file_status status =
                std::filesystem::symlink_status(path, ec);
            return !ec && status.type() != std::filesystem::file_type::not_found;
        }

        // Copy one regular file through PlatformFile, so the source open
        // refuses a symbolic link (7.3) and the destination is created with
        // the store's 0644 mode.  Returns the number of bytes copied.
        std::uint64_t
        copy_file_through_platform(const std::filesystem::path& source,
                                   const std::filesystem::path& dest)
        {
            dqvn::Platform& platform = dqvn::Platform::instance();
            std::unique_ptr<dqvn::PlatformFile> input =
                platform.open_for_append(source.string(), false);
            std::unique_ptr<dqvn::PlatformFile> output =
                platform.open_for_append(dest.string(), false);
            output->truncate(0);

            const std::uint64_t total = input->size();
            std::uint64_t offset = 0;
            std::string buffer;
            while (offset < total) {
                const std::uint64_t remaining = total - offset;
                const std::size_t want = static_cast<std::size_t>(
                    std::min<std::uint64_t>(remaining, kCopyChunkBytes));
                buffer.assign(want, '\0');
                const std::size_t got = input->read_at(offset, &buffer[0], want);
                if (got == 0) {
                    throw std::runtime_error(
                        "StoreSnapshot: short read of " + source.string() + " at byte "
                        + std::to_string(offset) + " of " + std::to_string(total));
                }
                buffer.resize(got);
                output->append(buffer);
                offset += got;
            }
            return total;
        }

        // Copy the regular files of a directory tree `source_dir` into
        // `dest_dir`, creating the destination directories with the ordinary
        // store mode.  A symbolic link or other special entry is refused rather
        // than followed or skipped silently.
        void
        copy_directory_tree(const std::filesystem::path& source_dir,
                            const std::filesystem::path& dest_dir,
                            SnapshotCopyResult& result)
        {
            dqvn::Platform& platform = dqvn::Platform::instance();
            std::error_code ec;
            const std::filesystem::file_status source_status =
                std::filesystem::symlink_status(source_dir, ec);
            if (ec || !std::filesystem::is_directory(source_status)) {
                throw std::runtime_error("StoreSnapshot: " + source_dir.string()
                                         + " is not a directory");
            }
            if (std::filesystem::is_symlink(source_status)) {
                throw std::runtime_error("StoreSnapshot: refusing to follow symbolic link "
                                         + source_dir.string());
            }
            platform.create_directories(dest_dir.string());

            std::vector<std::filesystem::path> entries;
            for (std::filesystem::directory_iterator it(source_dir, ec), end;
                 !ec && it != end; it.increment(ec)) {
                entries.push_back(it->path());
            }
            if (ec) {
                throw std::runtime_error("StoreSnapshot: cannot read " + source_dir.string()
                                         + ": " + ec.message());
            }
            std::sort(entries.begin(), entries.end());

            for (const std::filesystem::path& entry : entries) {
                std::error_code status_error;
                const std::filesystem::file_status status =
                    std::filesystem::symlink_status(entry, status_error);
                if (status_error) {
                    throw std::runtime_error("StoreSnapshot: cannot examine " + entry.string()
                                             + ": " + status_error.message());
                }
                if (std::filesystem::is_symlink(status)) {
                    throw std::runtime_error(
                        "StoreSnapshot: refusing to copy symbolic link " + entry.string());
                }

                std::error_code relative_error;
                const std::filesystem::path relative =
                    std::filesystem::relative(entry, source_dir, relative_error);
                if (relative_error || relative.empty()) {
                    throw std::runtime_error("StoreSnapshot: cannot derive the relative path of "
                                             + entry.string() + ": " + relative_error.message());
                }
                const std::filesystem::path dest = dest_dir / relative;

                if (std::filesystem::is_directory(status)) {
                    copy_directory_tree(entry, dest, result);
                } else if (std::filesystem::is_regular_file(status)) {
                    platform.create_directories(dest.parent_path().string());
                    result.bytes += copy_file_through_platform(entry, dest);
                    ++result.files;
                } else {
                    throw std::runtime_error("StoreSnapshot: refusing unsupported file type at "
                                             + entry.string());
                }
            }
        }

        // Remove the destination's runtime files after the copy and its lock
        // release.  The writer.lock and tmp/ are created to guard the
        // half-written snapshot while it is built, but they are not part of a
        // snapshot (22.1, 7.3), so the completed destination must not keep them.
        void
        remove_destination_runtime_files(const std::filesystem::path& dest)
        {
            std::error_code ec;
            const std::filesystem::path lock_path = dest / "writer.lock";
            std::filesystem::remove(lock_path, ec);
            if (ec) {
                throw std::runtime_error("StoreSnapshot: cannot remove " + lock_path.string()
                                         + ": " + ec.message());
            }
            const std::filesystem::path tmp_dir = dest / "tmp";
            std::filesystem::remove(tmp_dir, ec);
            if (ec) {
                throw std::runtime_error("StoreSnapshot: cannot remove " + tmp_dir.string()
                                         + ": " + ec.message());
            }
        }

        // Copy one optional file at the root of the store (meta.dqvn,
        // nodes.dqvn).  Absence is allowed -- a raw node root or a bucket-only
        // backup is rebuilt from its bucket files -- but a symbolic link is
        // refused.
        void
        copy_optional_root_file(const std::filesystem::path& source_root,
                                const std::filesystem::path& dest_root,
                                const char* name,
                                SnapshotCopyResult& result)
        {
            const std::filesystem::path source = source_root / name;
            if (!path_exists(source))
                return;
            std::error_code ec;
            const std::filesystem::file_status status =
                std::filesystem::symlink_status(source, ec);
            if (ec || !std::filesystem::is_regular_file(status)) {
                throw std::runtime_error("StoreSnapshot: " + source.string()
                                         + " is not a regular file");
            }
            result.bytes += copy_file_through_platform(source, dest_root / name);
            ++result.files;
        }
    }

    void
    validate_snapshot_paths(const std::string& source_root,
                            const std::string& dest_root)
    {
        if (source_root.empty())
            throw std::invalid_argument("StoreSnapshot: the source root is empty");
        if (dest_root.empty())
            throw std::invalid_argument("StoreSnapshot: the destination root is empty");

        const std::filesystem::path source(source_root);
        const std::filesystem::path dest(dest_root);
        if (source_root == dest_root || path_is_within(source, dest)
            || path_is_within(dest, source)) {
            throw std::invalid_argument(
                "StoreSnapshot: the destination " + dest_root
                + " is the source root or lies inside or around it");
        }

        std::error_code ec;
        const std::filesystem::file_status source_status =
            std::filesystem::symlink_status(source, ec);
        if (ec || !std::filesystem::is_directory(source_status)) {
            throw std::runtime_error("StoreSnapshot: the source " + source_root
                                     + " is not a directory");
        }
        const std::filesystem::file_status buckets_status =
            std::filesystem::symlink_status(source / "buckets", ec);
        if (ec || !std::filesystem::is_directory(buckets_status)) {
            throw std::runtime_error("StoreSnapshot: the source " + source_root
                                     + " is not a store root: it has no buckets directory");
        }

        if (path_exists(dest)) {
            const std::filesystem::file_status dest_status =
                std::filesystem::symlink_status(dest, ec);
            if (ec || !std::filesystem::is_directory(dest_status)) {
                throw std::runtime_error("StoreSnapshot: the destination " + dest_root
                                         + " exists and is not a directory");
            }
            if (std::filesystem::is_symlink(dest_status)) {
                throw std::runtime_error("StoreSnapshot: refusing to use symbolic link "
                                         + dest_root + " as a destination");
            }
            std::filesystem::directory_iterator first(dest, ec);
            if (ec) {
                throw std::runtime_error("StoreSnapshot: cannot read the destination "
                                         + dest_root + ": " + ec.message());
            }
            if (first != std::filesystem::directory_iterator()) {
                throw std::runtime_error("StoreSnapshot: the destination " + dest_root
                                         + " is not empty, so it already holds a store or files "
                                           "that would be overwritten");
            }
        }
    }

    SnapshotCopyResult
    copy_snapshot(const std::string& source_root, const std::string& dest_root)
    {
        validate_snapshot_paths(source_root, dest_root);

        const std::filesystem::path source(source_root);
        const std::filesystem::path dest(dest_root);
        const bool dest_was_created = !path_exists(dest);

        dqvn::Platform& platform = dqvn::Platform::instance();
        platform.create_directories(dest_root);
        platform.create_directories((dest / "buckets").string());
        platform.create_directories((dest / "tmp").string());

        // Hold the destination's writer.lock for the copy, so a node cannot
        // start on a half-written snapshot (22.1).  It is released when this
        // function returns.
        std::unique_ptr<dqvn::PlatformFile> dest_lock;
        SnapshotCopyResult result;
        try {
            dest_lock = platform.open_for_append((dest / "writer.lock").string(), false);
            if (!dest_lock->try_lock()) {
                throw std::runtime_error("StoreSnapshot: another process holds "
                                         + (dest / "writer.lock").string()
                                         + ", so the destination " + dest_root
                                         + " is in use");
            }

            copy_optional_root_file(source, dest, "meta.dqvn", result);
            copy_optional_root_file(source, dest, "nodes.dqvn", result);
            copy_directory_tree(source / "buckets", dest / "buckets", result);
            if (path_exists(source / "dqnv")) {
                copy_directory_tree(source / "dqnv", dest / "dqnv", result);
            }
            dest_lock.reset();
            remove_destination_runtime_files(dest);
        } catch (...) {
            dest_lock.reset();
            if (dest_was_created) {
                std::error_code remove_error;
                std::filesystem::remove_all(dest, remove_error);
            }
            throw;
        }

        dqvn::Log::info() << "StoreSnapshot: copied " << result.files << " files, "
                          << result.bytes << " bytes from " << source_root << " to " << dest_root;
        return result;
    }
}
