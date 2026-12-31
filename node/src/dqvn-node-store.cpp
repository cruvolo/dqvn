// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// dqvn-node-store: offline and stopped-store operator commands for a dqvn-node
// submission store (docs/hash-storage.md 22, T42).  This tool acts on the
// store's files directly rather than through a running node's control channel,
// so it is the companion of dqvn-node-remote, which carries the online
// commands:
//
//   import PATH       build, repair and verify the store root at PATH from an
//                     export or a previous node's submission root, with no node
//                     running on it.  With --root DEST, PATH is the source and
//                     DEST is the destination root, and the source's records
//                     are merged into DEST.
//   restore PATH      replace the configured submissions root (or --root DEST)
//                     with the export at PATH.  The node must be stopped; the
//                     destination's writer.lock is the check that it is.  The
//                     export is staged, rebuilt and verified before the swap, so
//                     a bad export leaves the served root untouched.
//
// Both commands refuse to touch a root another process holds writer.lock on,
// which is the node's own single-writer check (docs/hash-storage.md 19.1).
// The result is one JSON line on standard output; failures are written to
// standard error and exit non-zero.

#include <boost/program_options.hpp>

#include <cstdint>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

#include <Config.h>
#include <HashTree.h>
#include <JsonParse.h>
#include <Log.h>
#include <Platform.h>
#include <Util.h>
#include <libdqvn.h>
#include <nlohmann/json.hpp>

#include "StoreSnapshot.h"
#include "node_store_version.h"

namespace po = boost::program_options;

using dqvn::Log;

namespace
{
    po::options_description
    options()
    {
        po::options_description desc("Options");
        desc.add_options()
            ("help,h", "print this help message and exit")
            ("version", "print version information and exit")
            ("trace", "enable trace-level logging (most verbose)")
            ("debug", "enable debug-level logging")
            ("config", po::value<std::string>(),
             "path to the node's configuration file (default: config.jsonc in the "
             "platform config directory)")
            ("root", po::value<std::string>(),
             "restore: the submissions directory to replace (default: node.submissionsDir); "
             "import: the destination root to merge PATH into, instead of building PATH "
             "in place");
        return desc;
    }

    po::options_description
    parser_options()
    {
        po::options_description desc = options();
        desc.add_options()
            ("command", po::value<std::string>(), "the command to run")
            ("path", po::value<std::string>(), "the store root or export path");
        return desc;
    }

    void
    print_usage(std::ostream& os)
    {
        os << "Usage: dqvn-node-store [options] <command> [PATH]\n"
              "\n"
              "Offline and stopped-store commands for a dqvn-node submission store.\n"
              "These act on the store's files directly; a node must not be running on\n"
              "the destination root.  Online commands are in dqvn-node-remote.\n"
              "\n"
           << options() << "\n"
              "Commands:\n"
              "  import PATH   build, repair and verify the store root at PATH\n"
              "                (with --root DEST: merge PATH into DEST and verify it)\n"
              "  restore PATH  replace the configured root (or --root DEST) with the\n"
              "                export at PATH, staging and verifying it first\n";
    }

    int
    version_command()
    {
        std::cout << DQVN_NODE_STORE_VER_COMPONENT << " "
                  << DQVN_NODE_STORE_VER_VERSION << "\n";
        std::cout << DQVN_NODE_STORE_BUILD << "\n";
        std::cout << dqvn::library_build() << "\n";
        std::cout << dqvn::external_library_versions();
        return EXIT_SUCCESS;
    }

    // Whether `child` is `parent` or lies below it, compared as canonical
    // paths, so restore never tries to move a root into or out of itself.
    bool
    path_is_within(const std::filesystem::path& parent,
                   const std::filesystem::path& child)
    {
        std::error_code parent_error;
        const std::filesystem::path outer =
            std::filesystem::weakly_canonical(parent, parent_error);
        std::error_code child_error;
        const std::filesystem::path inner =
            std::filesystem::weakly_canonical(child, child_error);
        if (parent_error || child_error)
            return false;

        std::filesystem::path::const_iterator outer_it = outer.begin();
        std::filesystem::path::const_iterator inner_it = inner.begin();
        for (; outer_it != outer.end(); ++outer_it, ++inner_it) {
            if (inner_it == inner.end() || *outer_it != *inner_it)
                return false;
        }
        return true;
    }

    // A path that names a store root: an existing directory holding buckets/.
    bool
    is_store_root(const std::filesystem::path& path, std::string& why)
    {
        std::error_code ec;
        const std::filesystem::file_status status =
            std::filesystem::symlink_status(path, ec);
        if (ec || !std::filesystem::is_directory(status)) {
            why = path.string() + " is not a directory";
            return false;
        }
        const std::filesystem::file_status buckets =
            std::filesystem::symlink_status(path / "buckets", ec);
        if (ec || !std::filesystem::is_directory(buckets)) {
            why = path.string() + " has no buckets directory";
            return false;
        }
        return true;
    }

    std::string
    bucket_hex(std::uint16_t bucket)
    {
        static const char kDigits[] = "0123456789abcdef";
        std::string text;
        text.push_back(kDigits[(bucket >> 12) & 0x0f]);
        text.push_back(kDigits[(bucket >> 8) & 0x0f]);
        text.push_back(kDigits[(bucket >> 4) & 0x0f]);
        text.push_back(kDigits[bucket & 0x0f]);
        return text;
    }

    // The report shared by import and restore: the same fields the control
    // channel's verify returns (NodeStoreService), so a script can read either
    // tool's output the same way.
    nlohmann::json
    verify_report(const dqvn::HashTree& store,
                  const dqvn::HashTree::VerifyResult& result)
    {
        const dqvn::HashTree::ShardMask shard = store.shard();
        nlohmann::json damaged = nlohmann::json::array();
        for (const dqvn::HashTree::VerifyResult::DamagedBucket& bucket :
             result.damaged_buckets) {
            damaged.push_back(nlohmann::json{{"bucket", bucket_hex(bucket.bucket)},
                                             {"problem", bucket.problem}});
        }

        nlohmann::json out{
            {"ok", true},
            {"clean", result.clean()},
            {"deep", true},
            {"root", store.root().to_hex()},
            {"rootDepth", store.root_depth()},
            {"shardBitmask", shard.bitmask},
            {"shardValue", shard.value},
            {"interiorConsistent", result.interior_consistent},
            {"damagedBuckets", damaged},
            {"epoch", result.stats.epoch},
            {"records", result.stats.records},
            {"bucketsWithRecords", result.stats.buckets_with_records},
            {"bucketBytes", result.stats.bytes},
            {"maxBucketEntries", result.stats.max_bucket_entries},
            {"maxBucketBytes", result.stats.max_bucket_bytes},
            {"journalBytes", result.journal_bytes},
            {"repairedTails", result.stats.repaired_tails},
            {"repairedJournals", result.stats.repaired_journals},
            {"tableDamagedBuckets", result.stats.damaged_buckets},
            {"bucketsChecked", result.buckets_checked},
            {"bucketsRead", result.buckets_read},
            {"tornTails", result.torn_tails},
        };
        if (!result.interior_problem.empty())
            out["interiorProblem"] = result.interior_problem;
        return out;
    }

    // A path sibling to `base` that does not exist yet, for the restore
    // staging and old-root directories.  `suffix` names the purpose and the
    // pid keeps two runs apart; a counter covers a leftover from a killed run.
    std::string
    unique_sibling(const std::filesystem::path& base, const char* suffix)
    {
        const std::filesystem::path parent = base.parent_path();
        const std::string stem = base.filename().string() + suffix
                                 + std::to_string(dqvn::Platform::instance().pid());
        for (int counter = 0; counter < 1000; ++counter) {
            const std::string name =
                counter == 0 ? stem : stem + "-" + std::to_string(counter);
            const std::filesystem::path candidate = parent / name;
            std::error_code ec;
            if (!std::filesystem::exists(candidate, ec)) {
                if (!ec)
                    return candidate.string();
                throw std::runtime_error("cannot check " + candidate.string() + ": "
                                         + ec.message());
            }
        }
        throw std::runtime_error("cannot find a free staging path beside "
                                 + base.string());
    }

    // `import PATH`: build/verify PATH in place, or merge PATH into --root DEST.
    int
    run_import(const dqvn::config::Config& cfg,
               const std::string& path,
               const std::string& root_arg)
    {
        if (path.empty()) {
            std::cerr << "error: import requires a store root or export path\n";
            return EXIT_FAILURE;
        }
        std::string why;
        if (!is_store_root(path, why)) {
            std::cerr << "error: cannot import " << dqvn::sanitize_log_text(path)
                      << ": " << dqvn::sanitize_log_text(why) << "\n";
            return EXIT_FAILURE;
        }

        try {
            const bool merge = !root_arg.empty();
            const std::string dest = merge ? root_arg : path;
            if (merge && (dest == path || path_is_within(path, dest)
                          || path_is_within(dest, path))) {
                throw std::invalid_argument(
                    "the destination " + dest + " is the source or lies inside or around it");
            }

            std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(dest, cfg);
            if (merge)
                store->import_store(path);
            const dqvn::HashTree::VerifyResult result = store->verify(true);

            nlohmann::json out = verify_report(*store, result);
            out["command"] = "import";
            if (merge) {
                out["root"] = dest;
                out["source"] = path;
            } else {
                out["root"] = path;
            }
            std::cout << out.dump() << "\n";
            return result.clean() ? EXIT_SUCCESS : EXIT_FAILURE;
        } catch (const std::exception& e) {
            std::cerr << "error: " << dqvn::sanitize_log_text(e.what()) << "\n";
            return EXIT_FAILURE;
        }
    }

    // `restore PATH`: swap the configured or --root root for the export at PATH.
    int
    run_restore(const dqvn::config::Config& cfg,
                const std::string& path,
                const std::string& root_arg)
    {
        if (path.empty()) {
            std::cerr << "error: restore requires an export path\n";
            return EXIT_FAILURE;
        }
        const std::string dest = root_arg.empty() ? cfg.node_submissions_dir() : root_arg;
        if (dest.empty()) {
            std::cerr << "error: node.submissionsDir is not configured and --root was not given\n";
            return EXIT_FAILURE;
        }

        std::string why;
        if (!is_store_root(path, why)) {
            std::cerr << "error: cannot restore from " << dqvn::sanitize_log_text(path)
                      << ": " << dqvn::sanitize_log_text(why) << "\n";
            return EXIT_FAILURE;
        }
        if (path == dest || path_is_within(path, dest) || path_is_within(dest, path)) {
            std::cerr << "error: the destination " << dqvn::sanitize_log_text(dest)
                      << " is the export or lies inside or around it\n";
            return EXIT_FAILURE;
        }

        dqvn::Platform& platform = dqvn::Platform::instance();
        std::unique_ptr<dqvn::PlatformFile> dest_lock;
        std::unique_ptr<dqvn::PlatformFile> staging_lock;
        std::string staging;
        std::string backup;
        try {
            const std::filesystem::path dest_path(dest);
            const std::filesystem::path parent = dest_path.parent_path();
            if (!parent.empty())
                platform.create_directories(parent.string());

            std::error_code exists_error;
            const bool dest_exists = std::filesystem::exists(dest_path, exists_error);
            if (exists_error) {
                throw std::runtime_error("cannot examine " + dest + ": "
                                         + exists_error.message());
            }
            if (dest_exists) {
                std::error_code status_error;
                const std::filesystem::file_status status =
                    std::filesystem::symlink_status(dest_path, status_error);
                if (status_error || !std::filesystem::is_directory(status)) {
                    throw std::runtime_error("the destination " + dest
                                             + " exists and is not a directory");
                }
                // The destination's writer.lock is held by a running node.  If
                // another process has it, the node was not stopped and the
                // restore must not proceed.
                dest_lock = platform.open_for_append(dest + "/writer.lock", false);
                if (!dest_lock->try_lock()) {
                    throw std::runtime_error(
                        "another process holds " + dest + "/writer.lock; stop the node on "
                        + dest + " before restoring it");
                }
            }

            // Stage the export beside the destination on the same filesystem,
            // verify the staged copy, and only then swap it into place.
            staging = unique_sibling(dest_path, ".restore-");
            const dqvn::node::SnapshotCopyResult copied =
                dqvn::node::copy_snapshot(path, staging);
            (void)copied;

            nlohmann::json staged_report;
            {
                std::unique_ptr<dqvn::HashTree> staged = dqvn::HashTree::open(staging, cfg);
                const dqvn::HashTree::VerifyResult result = staged->verify(true);
                staged_report = verify_report(*staged, result);
                if (!result.clean()) {
                    throw std::runtime_error("the export at " + path
                                             + " does not verify clean; refusing to restore it");
                }
            }

            // Hold the staged root's writer.lock across the swap, so the lock
            // stays on the new dest root until this function is done.
            staging_lock = platform.open_for_append(staging + "/writer.lock", false);
            if (!staging_lock->try_lock()) {
                throw std::runtime_error("cannot lock the staged root " + staging);
            }

            // On Windows an open file inside a directory blocks renaming the
            // directory itself, and the two locks just taken are handles on
            // writer.lock inside the roots being swapped.  Release them across
            // the renames; below, the new destination's lock is taken again so
            // it is held for the rest of the restore.  POSIX renames a
            // directory independently of open files, so there the locks stay
            // held throughout.
            const bool release_locks = platform.directory_rename_requires_closed_files();
            if (release_locks && staging_lock) {
                staging_lock->unlock();
                staging_lock.reset();
            }
            if (release_locks && dest_lock) {
                dest_lock->unlock();
                dest_lock.reset();
            }

            if (dest_exists) {
                backup = unique_sibling(dest_path, ".restore-old-");
                std::error_code rename_error;
                std::filesystem::rename(dest_path, backup, rename_error);
                if (rename_error) {
                    throw std::runtime_error("cannot move the old root aside: "
                                             + rename_error.message());
                }
            }
            {
                std::error_code rename_error;
                std::filesystem::rename(staging, dest_path, rename_error);
                if (rename_error) {
                    if (!backup.empty()) {
                        std::error_code rollback_error;
                        std::filesystem::rename(backup, dest_path, rollback_error);
                    }
                    throw std::runtime_error("cannot move the staged store into place: "
                                             + rename_error.message());
                }
                staging.clear();
            }

            if (!staging_lock) {
                // The staged root is now the destination; take its writer.lock
                // again so a node cannot open the restored root while the old
                // root is being removed.  Another process winning the lock in
                // the moment it was released is only possible if a node was
                // started against a restore in progress; say so and finish the
                // cleanup with the lock left to that process.
                staging_lock = platform.open_for_append(dest + "/writer.lock", false);
                if (!staging_lock->try_lock()) {
                    Log::warn() << "dqvn-node-store: restored " << dest
                                << " but another process holds its writer.lock";
                    staging_lock.reset();
                }
            }
            if (staging_lock)
                staging_lock->unlock();
            staging_lock.reset();
            dest_lock.reset();
            if (!backup.empty()) {
                std::error_code remove_error;
                std::filesystem::remove_all(backup, remove_error);
                if (remove_error) {
                    Log::warn() << "dqvn-node-store: removed the restored root but could not "
                                   "delete the old root backup at "
                                << backup << ": " << remove_error.message();
                } else {
                    backup.clear();
                }
            }

            staged_report["command"] = "restore";
            staged_report["root"] = dest;
            staged_report["source"] = path;
            std::cout << staged_report.dump() << "\n";
            return EXIT_SUCCESS;
        } catch (const std::exception& e) {
            staging_lock.reset();
            dest_lock.reset();
            if (!staging.empty()) {
                std::error_code remove_error;
                std::filesystem::remove_all(staging, remove_error);
            }
            if (!backup.empty()) {
                // A failed swap after the old root was moved aside: put it back
                // if the destination is missing.
                std::error_code exists_error;
                if (!std::filesystem::exists(dest, exists_error)
                    && std::filesystem::exists(backup)) {
                    std::error_code rollback_error;
                    std::filesystem::rename(backup, dest, rollback_error);
                }
            }
            std::cerr << "error: " << dqvn::sanitize_log_text(e.what()) << "\n";
            return EXIT_FAILURE;
        }
    }
}

int
main(int argc, char* argv[])
{
    const po::options_description desc = parser_options();

    po::positional_options_description positional;
    positional.add("command", 1);
    positional.add("path", 1);

    po::variables_map vm;
    try {
        po::store(po::command_line_parser(argc, argv)
                      .options(desc)
                      .positional(positional)
                      .run(),
                  vm);
        po::notify(vm);
    } catch (const po::error& e) {
        std::cerr << "error: " << e.what() << "\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    if (vm.count("help") && !vm.count("command")) {
        print_usage(std::cout);
        return EXIT_SUCCESS;
    }
    if (vm.count("version"))
        return version_command();

    if (!vm.count("command")) {
        std::cerr << "error: no command specified\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    // Accept both the bare command word and the full `store-import` spelling a
    // script reading docs/hash-storage.md may use.
    std::string command = vm["command"].as<std::string>();
    if (command == "store-import")
        command = "import";
    else if (command == "store-restore")
        command = "restore";

    if (command != "import" && command != "restore") {
        std::cerr << "error: unknown command \""
                  << dqvn::sanitize_log_text(command) << "\"\n";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    if (vm.count("trace"))
        Log::set_preinit_min_severity(dqvn::Severity::trace);
    else if (vm.count("debug"))
        Log::set_preinit_min_severity(dqvn::Severity::debug);
    else
        Log::set_preinit_min_severity(dqvn::Severity::warn);

    const std::string path = vm.count("path") ? vm["path"].as<std::string>()
                                               : std::string();
    const std::string root_arg = vm.count("root") ? vm["root"].as<std::string>()
                                                   : std::string();
    if (vm.count("root") && root_arg.empty()) {
        std::cerr << "error: --root must not be empty\n";
        return EXIT_FAILURE;
    }

    const std::string config_path = vm.count("config")
        ? vm["config"].as<std::string>()
        : dqvn::config::Config::config_path();
    std::unique_ptr<dqvn::config::Config> cfg;
    try {
        cfg = std::make_unique<dqvn::config::Config>(config_path);
        dqvn::set_max_json_depth(
            static_cast<std::size_t>(cfg->node_max_json_depth()));
    } catch (const std::exception& e) {
        std::cerr << "error: " << dqvn::sanitize_log_text(e.what()) << "\n";
        return EXIT_FAILURE;
    }

    if (command == "import")
        return run_import(*cfg, path, root_arg);
    return run_restore(*cfg, path, root_arg);
}
