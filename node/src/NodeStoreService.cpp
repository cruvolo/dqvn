// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The store half of the node's control channel; see NodeStoreService.h for what
// it is and which commands it serves today.

#include "NodeStoreService.h"

#include <Log.h>
#include <ProtocolErrors.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dqvn::node
{
    namespace
    {
        // A bucket id as the four hexadecimal digits the store spells it with
        // everywhere: its path (7), the shard mask of the wire protocol, the
        // "bk" field of the bucket header (7.1).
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

        // The reason a command this release does not wire is refused: the
        // operator's tool prints the text, so it names the task that owns the
        // command rather than saying only "not available".
        ProtocolException
        not_wired(const char* command, const char* owner)
        {
            return ProtocolException(ERR_INTERNAL,
                                     std::string(command) + " is not wired to the store yet (" +
                                         owner + ")");
        }
    }

    NodeStoreService::NodeStoreService(dqvn::HashTree& store)
        : store_(store)
    {
    }

    nlohmann::json
    NodeStoreService::info()
    {
        // Everything here comes from the in-memory table and the last space
        // check: no bucket file is read, so the command is cheap enough to
        // answer on the io_context thread.  The space numbers are the ones the
        // last check measured, which the operator documentation allows to be
        // seconds stale (22); the store itself re-measures before it accepts an
        // entry.
        const dqvn::HashTree::TreeStats stats = store_.stats();
        const dqvn::HashTree::SpaceReport& space = store_.space_report();
        const dqvn::HashTree::ShardMask shard = store_.shard();

        nlohmann::json out{
            {"root", store_.root().to_hex()},
            // The shard the store serves.  The depth is derivable from the
            // mask and is deliberately not repeated here (ShardMask::depth()).
            {"shardBitmask", shard.bitmask},
            {"shardValue", shard.value},
            // The store's format and the geometry this build implements (7, 5.1).
            {"formatVersion", dqvn::HashTree::kFormatVersion},
            {"depth", dqvn::HashTree::kDepth},
            {"bucketCount", dqvn::HashTree::kBucketCount},
            // The counts and counters of section 17, from the metadata array.
            {"records", stats.records},
            {"bucketsWithRecords", stats.buckets_with_records},
            {"bucketBytes", stats.bytes},
            {"maxBucketEntries", stats.max_bucket_entries},
            {"maxBucketBytes", stats.max_bucket_bytes},
            // What a restart would replay, and the epoch that names the table.
            {"journalBytes", store_.journal_bytes()},
            {"epoch", stats.epoch},
            // What the store repaired or found damaged since it was opened.
            {"repairedTails", stats.repaired_tails},
            {"repairedJournals", stats.repaired_journals},
            {"damagedBuckets", stats.damaged_buckets},
            // The space bounds of 7.3 as the last check measured them, so an
            // operator sees the numbers a refusal would cite.
            {"storeBytes", space.store_bytes},
            {"freeBytes", space.free_bytes},
            {"minFreeBytes", space.min_free_bytes},
            {"maxStoreBytes", space.max_store_bytes},
            {"spaceState", dqvn::HashTree::space_state_token(space.state)},
            // Whether the store is stopped for an export (22.1).
            {"quiesced", store_.is_quiesced()},
        };

        Log::info() << "control channel: info of the store at " << store_.store_root() << ": "
                    << stats.records << " records, " << stats.buckets_with_records
                    << " buckets, " << stats.bytes << " bucket bytes, journal "
                    << store_.journal_bytes() << " bytes, epoch " << stats.epoch << ", "
                    << dqvn::HashTree::space_state_token(space.state)
                    << (store_.is_quiesced() ? ", quiesced" : "");
        return out;
    }

    nlohmann::json
    NodeStoreService::verify(bool deep)
    {
        // The store's own consistency check (8.4): invariant 2 at both depths,
        // and with `deep` invariant 1 and invariant 4 for every bucket file.  It
        // reads the table and the files as a backup would, takes no lock, and
        // changes nothing (17).  A deep check reads every bucket of the shard,
        // so it is timed: the command runs on the io_context thread, and an
        // operator reading a log where an export or a resume waited needs to
        // see how long this held it (22.1).
        const auto started = std::chrono::steady_clock::now();
        const dqvn::HashTree::VerifyResult result = store_.verify(deep);
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started).count();

        const dqvn::HashTree::ShardMask shard = store_.shard();
        nlohmann::json damaged = nlohmann::json::array();
        for (const dqvn::HashTree::VerifyResult::DamagedBucket& bucket : result.damaged_buckets) {
            damaged.push_back(nlohmann::json{{"bucket", bucket_hex(bucket.bucket)},
                                             {"problem", bucket.problem}});
        }

        nlohmann::json out{
            // The verdict first: a script reads this and nothing else.
            {"clean", result.clean()},
            {"deep", deep},
            // The scope of the check, so a log line or a report says which store
            // it came from.
            {"root", store_.root().to_hex()},
            {"rootDepth", store_.root_depth()},
            {"shardBitmask", shard.bitmask},
            {"shardValue", shard.value},
            // Invariant 2 of 8.4, checked at both depths.
            {"interiorConsistent", result.interior_consistent},
            // Invariant 1 and invariant 4 of 8.4, checked per bucket by a deep
            // verify and empty for a shallow one.
            {"damagedBuckets", damaged},
            // The counts and counters of section 17.
            {"epoch", result.stats.epoch},
            {"records", result.stats.records},
            {"bucketsWithRecords", result.stats.buckets_with_records},
            {"bucketBytes", result.stats.bytes},
            {"maxBucketEntries", result.stats.max_bucket_entries},
            {"maxBucketBytes", result.stats.max_bucket_bytes},
            {"journalBytes", result.journal_bytes},
            {"repairedTails", result.stats.repaired_tails},
            {"repairedJournals", result.stats.repaired_journals},
            // The buckets the table itself already flags damaged, which is not
            // the same list as this check's findings: the flag is set by a read
            // that found a disagreement (8.3, 9.1).
            {"tableDamagedBuckets", result.stats.damaged_buckets},
        };
        if (!result.interior_problem.empty())
            out["interiorProblem"] = result.interior_problem;
        if (deep) {
            out["bucketsChecked"] = result.buckets_checked;
            out["bucketsRead"] = result.buckets_read;
            // A torn tail is a crash mid-append, not damage: informational, and
            // reported so an operator can tell it from a clean store (8.4).
            out["tornTails"] = result.torn_tails;
        }

        Log::info() << "control channel: verify (" << (deep ? "deep" : "shallow")
                    << ") of the store at " << store_.store_root() << ": "
                    << (result.clean() ? "clean" : "inconsistent") << ", "
                    << result.stats.records << " records, "
                    << result.damaged_buckets.size() << " damaged buckets found, took "
                    << elapsed_ms << " ms";
        return out;
    }

    nlohmann::json
    NodeStoreService::compact(const std::vector<std::uint16_t>& buckets)
    {
        // T42 owns store-compact: the command's result shape, the bucket
        // selection and the refusal cases are its design.  The store's own
        // compaction (16.5) is what it will call.
        (void)buckets;
        throw not_wired("compact", "T42");
    }

    nlohmann::json
    NodeStoreService::evict(int older_than_days)
    {
        // Eviction is the certificate machinery of 16.2, which is M8/M14;
        // StoreControl refuses the command before dispatch for the same reason,
        // and this is the same refusal for a caller that reaches the service
        // directly.
        (void)older_than_days;
        throw ProtocolException(ERR_INTERNAL, "evict is not available in this release");
    }

    void
    NodeStoreService::quiesce()
    {
        // The export handshake of 22.1: the store checkpoints, closes its
        // journal and releases writer.lock, and from then until resume() every
        // mutating call is refused with ERR_STORE_PAUSED.  A throw leaves the
        // store running and StoreControl says the export could not start.
        store_.quiesce();
    }

    void
    NodeStoreService::resume()
    {
        // The counterpart of quiesce(): reacquire writer.lock, reopen the
        // journal, and accept writes again.  A throw -- the export tool still
        // holds the lock, or another process wrote to the store -- leaves it
        // quiesced, and the operator sees the reason.
        store_.resume();
    }
}
