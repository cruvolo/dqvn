// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The store half of the node's control channel; see NodeStoreService.h for what
// it is and which commands it serves today.

#include "NodeStoreService.h"

#include <Log.h>
#include <ProtocolErrors.h>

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
        // T27 owns store-info: it reads meta.dqvn, the checkpoint and the
        // directory stats, and the store does not hand those back yet.  Until
        // then the command is refused rather than answered with a partial
        // picture an operator might act on.
        throw not_wired("info", "T27");
    }

    nlohmann::json
    NodeStoreService::verify(bool deep)
    {
        // The store's own consistency check (8.4): invariant 2 at both depths,
        // and with `deep` invariant 1 and invariant 4 for every bucket file.  It
        // reads the table and the files as a backup would, takes no lock, and
        // changes nothing (17).
        const dqvn::HashTree::VerifyResult result = store_.verify(deep);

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
                    << result.damaged_buckets.size() << " damaged buckets found";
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
        // The export handshake of 22.1 is meant to stop the store's writing and
        // release writer.lock.  The store cannot do either yet: it holds the
        // lock from open() until it is destroyed (19.1), and it exposes no way
        // to stop and restart.  The node's half of the handshake -- the state
        // its own commands read -- is all there is, so a copy taken while the
        // store is "quiesced" is not protected by the lock, and this says so
        // rather than letting the tool report a quiesce it did not get.  The
        // store's half is T27's.
        Log::warn() << "control channel: the store at " << store_.store_root()
                    << " is not stopped: quiescing a live store for an export (22.1) is T27's "
                       "work, and writer.lock is still held";
    }

    void
    NodeStoreService::resume()
    {
        // The counterpart of quiesce(): nothing was stopped, so there is nothing
        // to restart.  This is at info rather than warn, because the fact an
        // operator needs -- that the store was never stopped -- is what quiesce()
        // already said; repeating it here would turn every ordinary
        // export/resume pair into two warnings.
        Log::info() << "control channel: the store at " << store_.store_root()
                    << " was never stopped, so there is nothing to resume";
    }
}
