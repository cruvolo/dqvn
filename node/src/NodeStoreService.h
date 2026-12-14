// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The store half of the node's control channel (docs/hash-storage.md 22, T16c,
// T42): the object StoreControl dispatches the store-backed commands to, over
// the HashTree the node opens at startup.
//
// What is wired here today is `verify`, the read-only consistency check of 8.4:
// `dqvn-node-remote verify [--deep]` reaches HashTree::verify() through the
// control channel and the node's io_context thread, which is the store's single
// mutator (19.1, DQ5), so a verify neither races an append nor takes
// writer.lock.  The remaining commands belong to other tasks and are refused
// with a message naming the one that owns them: `info` and the store's
// connection to the submission path are T27's, and `compact` and the rest of
// the `store-*` vocabulary are T42's.  `evict` is M8/M14 and StoreControl
// refuses it before dispatch.
//
// Threading: every method runs on the node's io_context thread, which is what
// the control channel's handler and the store's mutator share, so no lock is
// taken here and none is needed (StoreControl.h).

#ifndef DQVN_NODE_NODESTORESERVICE_H
#define DQVN_NODE_NODESTORESERVICE_H

#include <cstdint>
#include <vector>

#include <nlohmann/json.hpp>

#include "HashTree.h"
#include "StoreControl.h"

namespace dqvn::node
{
    // StoreService over a HashTree the node owns.  The store outlives this
    // object: the node declares the store first and destroys it last, so the
    // reference below is valid for this object's whole life.
    class NodeStoreService : public StoreService
    {
    public:
        explicit NodeStoreService(dqvn::HashTree& store);

        NodeStoreService(const NodeStoreService&) = delete;
        NodeStoreService& operator=(const NodeStoreService&) = delete;

        // See StoreService in StoreControl.h for the contract of each command.
        // verify() reports what the store found, as the JSON the control channel
        // carries back to the tool; the commands this release does not wire
        // throw ProtocolException(ERR_INTERNAL) naming the task that owns them.
        nlohmann::json info() override;
        nlohmann::json verify(bool deep) override;
        nlohmann::json compact(const std::vector<std::uint16_t>& buckets) override;
        nlohmann::json evict(int older_than_days) override;
        void quiesce() override;
        void resume() override;

    private:
        dqvn::HashTree& store_;
    };
}

#endif // DQVN_NODE_NODESTORESERVICE_H
