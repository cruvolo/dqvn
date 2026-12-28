// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The node's submissionsSyncReq_v1 responder (T32, gh issue #28;
// docs/hash-storage.md 12-13): probe, compare, fetch, summary, pagination and
// the responder's refusals.
//
// These are black-box tests: each prepares a store with synthetic entries,
// spawns the built node against that store, connects as a node peer over TCP,
// and checks the frames the node answers with.  They are the responder half of
// the sync exchange; the driver is T33 and the two-node convergence suite T34.

#include "test_node_common.h"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <Base64.h>
#include <Bytes.h>
#include <ComponentState.h>
#include <Config.h>
#include <HashTree.h>
#include <Message.h>
#include <ProtocolErrors.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    using Ed25519KeyPair = dqvn::crypto::Ed25519KeyPair;

    const char* const kPeerId = "N_syncpeer1";
    const std::uint64_t kIssuedAt = 1765000000;

    // --- synthetic entries, as test_hash_tree_sync.cpp builds them ---

    dqvn::Hash256
    hash_in_bucket(std::uint16_t bucket, std::uint8_t tag)
    {
        std::vector<std::uint8_t> bytes(dqvn::Hash256::kSize, 0);
        bytes[0] = static_cast<std::uint8_t>(bucket >> 8);
        bytes[1] = static_cast<std::uint8_t>(bucket & 0xff);
        bytes[2] = tag;
        return dqvn::Hash256::from_bytes(bytes);
    }

    dqvn::Hash256
    value_with_tag(std::uint8_t first, std::uint8_t tag)
    {
        std::vector<std::uint8_t> bytes(dqvn::Hash256::kSize, 0);
        bytes[0] = first;
        bytes[1] = tag;
        return dqvn::Hash256::from_bytes(bytes);
    }

    dqvn::PayloadSignature
    signature_with_tag(std::uint8_t tag)
    {
        dqvn::PayloadSignature signature{};
        for (std::size_t i = 0; i < signature.size(); ++i)
            signature[i] = static_cast<std::uint8_t>(tag + i);
        return signature;
    }

    nlohmann::json
    signed_core_of(const nlohmann::json& payload, std::uint64_t issued_at, const std::string& msg_id)
    {
        const std::string text = payload.dump();
        nlohmann::json core;
        core["msgId"] = msg_id;
        core["msgType"] = "qsoSubmission_v1";
        core["src"] = "C_testsender";
        core["dest"] = "*";
        core["issuedAt"] = static_cast<std::int64_t>(issued_at);
        core["nonce"] = dqvn::Base64::encode_std_padded(std::vector<std::uint8_t>(16, 0x5a));
        core["payload"] = dqvn::Base64::encode_urlsafe(
            std::vector<std::uint8_t>(text.begin(), text.end()));
        core["signature"] = dqvn::Base64::encode_std_padded(std::vector<std::uint8_t>(64, 0x11));
        return core;
    }

    nlohmann::json
    submission_payload(const dqvn::Hash256& match_hash,
                       const dqvn::Hash256& keypart,
                       const dqvn::Hash256& fingerprint,
                       const dqvn::PayloadSignature& signature,
                       std::uint64_t revision)
    {
        nlohmann::json payload;
        payload["matchHash"] = match_hash.to_base64();
        payload["revision"] = static_cast<std::int64_t>(revision);
        payload["payload"] = "AAAAAAAAAAAAAAAA:BBBBBBBB:CCCCCCCCCCCCCCCC";
        payload["keypart"] = keypart.to_base64();
        payload["signature"] = dqvn::Base64::encode_urlsafe(
            std::vector<std::uint8_t>(signature.begin(), signature.end()));
        payload["publicKeyFingerprint"] = fingerprint.to_base64();
        return payload;
    }

    dqvn::Entry
    make_entry(const dqvn::Hash256& match_hash,
               const dqvn::Hash256& keypart,
               const dqvn::Hash256& fingerprint,
               const dqvn::PayloadSignature& signature,
               std::uint64_t revision,
               std::uint64_t issued_at,
               const std::string& msg_id)
    {
        dqvn::Entry entry;
        entry.match_hash = match_hash;
        entry.revision = revision;
        entry.keypart = keypart;
        entry.key_fingerprint = fingerprint;
        entry.signature = signature;
        entry.signed_core = signed_core_of(
            submission_payload(match_hash, keypart, fingerprint, signature, revision),
            issued_at,
            msg_id);
        entry.entry_id = dqvn::HashTree::entry_id(
            match_hash, revision, fingerprint, keypart, signature);
        return entry;
    }

    dqvn::Entry
    entry_in_bucket(std::uint16_t bucket,
                    std::uint8_t tag,
                    std::uint64_t issued_at = kIssuedAt)
    {
        return make_entry(hash_in_bucket(bucket, tag),
                          value_with_tag(0x40, tag),
                          value_with_tag(0x20, tag),
                          signature_with_tag(tag),
                          0,
                          issued_at,
                          "msg-" + std::to_string(bucket) + "-" + std::to_string(tag));
    }

    // --- the node's configuration for a sync test ---

    std::string
    write_sync_config(const TempConfigHome& home,
                      int max_records,
                      int64_t max_bytes,
                      int max_buckets)
    {
        const std::string config_path = home.path() + "/sync-config.jsonc";
        nlohmann::json config;
        config["network"] = "test";
        config["node"] = {
            {"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
            {"storeMinFreeMiB", 0},
            {"submissionsDir", home.path() + "/submissions"},
            {"syncMaxRecords", max_records},
            {"syncMaxBytes", max_bytes},
            {"syncMaxBuckets", max_buckets},
        };
        config["networks"] = nlohmann::json::array({test_network_params()});
        write_file(config_path, config.dump(2) + "\n");
        return config_path;
    }

    NodeProcess
    start_node(const TempConfigHome& home, const std::string& config_path)
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        return proc;
    }

    std::string
    join_node_peer(TcpClient& peer,
                   NodeProcess& proc,
                   const std::string& id,
                   const std::shared_ptr<Ed25519KeyPair>& kp,
                   std::size_t established_before = 0)
    {
        const std::string hello = peer.recv_line_raw(3000);
        const nlohmann::json header = nlohmann::json::parse(hello);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             header.at("msgType").get<std::string>());
        const std::string node_id = header.at("src").get<std::string>();
        peer.send_line(make_node_hello_as(id, kp));
        CPPUNIT_ASSERT(wait_for_output_count(
            proc, "hello_wait -> established", established_before + 1, 3000));
        // The sync driver (T33) sends its own probe immediately on connect;
        // drain it so the responder tests see only their own exchange.
        const std::string initial = peer.recv_line_raw(3000);
        const nlohmann::json initial_header = nlohmann::json::parse(initial);
        CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncReq_v1"),
                             initial_header.at("msgType").get<std::string>());
        return node_id;
    }

    std::string
    make_sync_request(const std::string& peer_id,
                      const std::shared_ptr<Ed25519KeyPair>& kp,
                      const std::string& node_id,
                      const dqvn::SubmissionsSyncReqPayload& req)
    {
        dqvn::ComponentState peer(peer_id);
        peer.set_keypair(kp);
        dqvn::Message msg(
            std::make_unique<dqvn::SubmissionsSyncReqPayload>(req), peer, node_id);
        std::string wire = msg.serialize();
        if (!wire.empty() && wire.back() == '\n')
            wire.pop_back();
        return wire;
    }

    nlohmann::json
    decode_payload_json(const std::string& line)
    {
        const nlohmann::json header = nlohmann::json::parse(line);
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(header.at("payload").get<std::string>());
        return nlohmann::json::parse(
            std::string(reinterpret_cast<const char*>(raw.data()), raw.size()));
    }

    struct SyncReply
    {
        std::string msg_type;
        std::string raw;
        nlohmann::json payload;
    };

    SyncReply
    recv_sync_reply(TcpClient& peer)
    {
        SyncReply reply;
        reply.raw = peer.recv_line_raw(3000);
        const nlohmann::json header = nlohmann::json::parse(reply.raw);
        reply.msg_type = header.at("msgType").get<std::string>();
        reply.payload = decode_payload_json(reply.raw);
        return reply;
    }

    dqvn::SubmissionsSyncReqPayload
    base_request(const std::string& sync_type)
    {
        dqvn::SubmissionsSyncReqPayload req;
        req.shardBitmask = 0;
        req.shardValue = 0;
        req.syncType = sync_type;
        req.rootEpoch = 1;
        req.treeSizeRecords = 0;
        if (sync_type == "probe" || sync_type == "compare")
            req.rootHash = dqvn::Hash256().to_base64();
        return req;
    }

    void
    assert_sync_error(const SyncReply& reply, int expected_error)
    {
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), reply.msg_type);
        CPPUNIT_ASSERT_EQUAL(expected_error,
                             reply.payload.at("errorNum").get<int>());
    }

    // Collect the store's entries in fetch order for the comparison facts.
    struct OrderVisitor
    {
        std::vector<std::pair<std::string, std::string>>* out = nullptr;

        bool operator()(const dqvn::Entry& entry)
        {
            out->emplace_back(entry.match_hash.to_hex(),
                              entry.signed_core.at("msgId").get<std::string>());
            return true;
        }
    };

    // Open the store at home/submissions, insert `entries`, and capture the
    // facts the test compares against before the node takes the store over.
    struct StoreFacts
    {
        std::string root_b64;
        uint64_t epoch = 0;
        uint64_t records = 0;
        std::vector<std::pair<std::string, std::string>> records_by_order; // hash, msgId
        std::vector<dqvn::HashTree::BucketSummary> summaries;
    };

    StoreFacts
    prepare_store(const TempConfigHome& home,
                  const std::string& config_path,
                  const std::vector<dqvn::Entry>& entries,
                  bool capture_range = true,
                  uint16_t range_start = 0,
                  uint16_t range_end = 0xffff)
    {
        dqvn::config::Config cfg(config_path);
        const std::string root = home.path() + "/submissions";
        StoreFacts facts;
        {
            std::unique_ptr<dqvn::HashTree> tree =
                dqvn::HashTree::open(root, cfg);
            for (const dqvn::Entry& entry : entries) {
                dqvn::HashTree::InsertOutcome outcome;
                tree->insert_or_append(entry, outcome);
            }
            tree->flush();
            tree->checkpoint();
            facts.root_b64 = tree->shard_root().to_base64();
            facts.epoch = tree->epoch();
            facts.records = tree->stats().records;
            tree->summaries(range_start, range_end, facts.summaries);
            if (capture_range) {
                OrderVisitor visitor{&facts.records_by_order};
                tree->lookup_range(range_start, range_end, visitor);
            }
        }
        return facts;
    }


    // --- T33 driver test helpers ---

    std::string
    make_node_hello_with_shard(const std::string& node_id,
                               const std::shared_ptr<Ed25519KeyPair>& kp,
                               uint16_t shard_bitmask,
                               uint16_t shard_value)
    {
        dqvn::ComponentState state(node_id);
        state.set_keypair(kp);
        auto nh = std::make_unique<dqvn::NodeHelloPayload>();
        nh->id = node_id;
        nh->userAgent = std::string("dqvn-test ") + dqvn::library_version();
        nh->publicKey = kp->public_key_pem();
        nh->publicKeyFingerprint = kp->fingerprint_wire();
        nh->listeningOn.push_back("127.0.0.1:16230");
        nh->networkParams = test_network_params();
        nh->shardBitmask = shard_bitmask;
        nh->shardValue = shard_value;
        dqvn::Message msg(std::move(nh), state);
        std::string wire = msg.serialize();
        if (!wire.empty() && wire.back() == '\n')
            wire.pop_back();
        return wire;
    }

    std::string
    join_node_peer_raw(TcpClient& peer,
                       NodeProcess& proc,
                       const std::string& id,
                       const std::shared_ptr<Ed25519KeyPair>& kp)
    {
        const std::string hello = peer.recv_line_raw(3000);
        const nlohmann::json header = nlohmann::json::parse(hello);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             header.at("msgType").get<std::string>());
        const std::string node_id = header.at("src").get<std::string>();
        peer.send_line(make_node_hello_as(id, kp));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established", 3000));
        return node_id;
    }

    std::string
    make_sync_response(const std::string& peer_id,
                       const std::shared_ptr<Ed25519KeyPair>& kp,
                       const std::string& node_id,
                       const dqvn::SubmissionsSyncRespPayload& resp)
    {
        dqvn::ComponentState peer(peer_id);
        peer.set_keypair(kp);
        dqvn::Message msg(
            std::make_unique<dqvn::SubmissionsSyncRespPayload>(resp), peer, node_id);
        std::string wire = msg.serialize();
        if (!wire.empty() && wire.back() == '\n')
            wire.pop_back();
        return wire;
    }

    dqvn::SubmissionsSyncRespPayload
    sync_response_base(const std::string& root_b64, uint64_t epoch = 1)
    {
        dqvn::SubmissionsSyncRespPayload resp;
        resp.shardBitmask = 0;
        resp.shardValue = 0;
        resp.rootHash = root_b64;
        resp.rootEpoch = epoch;
        return resp;
    }

    std::string
    probe_response_for(const std::string& peer_id,
                       const std::shared_ptr<Ed25519KeyPair>& kp,
                       const std::string& node_id,
                       const nlohmann::json& probe_request)
    {
        dqvn::SubmissionsSyncRespPayload resp = sync_response_base(
            probe_request.at("rootHash").get<std::string>(),
            probe_request.at("rootEpoch").get<uint64_t>());
        resp.syncType = "probe";
        resp.inSync = true;
        return make_sync_response(peer_id, kp, node_id, resp);
    }

    struct ScratchFacts
    {
        std::string root_b64;
        std::string leaf_digest_b64;
    };

    ScratchFacts
    scratch_store(const TempConfigHome& home,
                  const std::string& config_path,
                  const std::string& name,
                  const std::vector<dqvn::Entry>& entries,
                  uint16_t leaf_bucket)
    {
        dqvn::config::Config cfg(config_path);
        const std::string root = home.path() + "/" + name;
        ScratchFacts facts;
        {
            std::unique_ptr<dqvn::HashTree> tree =
                dqvn::HashTree::open(root, cfg);
            for (const dqvn::Entry& entry : entries) {
                dqvn::HashTree::InsertOutcome outcome;
                tree->insert_or_append(entry, outcome);
            }
            tree->flush();
            tree->checkpoint();
            facts.root_b64 = tree->shard_root().to_base64();
            std::vector<dqvn::HashTree::ChildValue> leaves;
            tree->child_values(16, leaf_bucket, 0, leaves);
            facts.leaf_digest_b64 = leaves.empty()
                ? dqvn::Hash256().to_base64()
                : leaves[0].value.to_base64();
        }
        return facts;
    }

    bool
    subtree_contains_bucket(unsigned level, uint32_t pos, uint16_t bucket)
    {
        if (level == 0)
            return true;
        if (level >= 16)
            return pos == bucket;
        return (static_cast<uint32_t>(bucket) >> (16 - level)) == pos;
    }

    std::string
    interior_value_b64()
    {
        return dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x5a));
    }

    std::vector<dqvn::SyncChildHash>
    compare_child_hashes(unsigned level,
                         uint32_t pos,
                         unsigned span,
                         uint16_t target_bucket,
                         const std::string& leaf_b64)
    {
        std::vector<dqvn::SyncChildHash> children;
        if (!subtree_contains_bucket(level, pos, target_bucket))
            return children;
        const unsigned descendant_level = level + span;
        const uint32_t base = pos << span;
        uint32_t descendant_pos = 0;
        if (descendant_level >= 16)
            descendant_pos = target_bucket;
        else
            descendant_pos =
                static_cast<uint32_t>(target_bucket) >> (16 - descendant_level);
        if (descendant_pos < base || descendant_pos - base >= (uint32_t(1) << span))
            return children;
        dqvn::SyncChildHash child;
        child.index = static_cast<uint16_t>(descendant_pos - base);
        child.hash = descendant_level >= 16 ? leaf_b64 : interior_value_b64();
        children.push_back(child);
        return children;
    }

    dqvn::SyncRecord
    sync_record_of(const dqvn::Entry& entry)
    {
        dqvn::SyncRecord record;
        record.hash = entry.match_hash.to_hex();
        record.submitted = 1765000000;
        record.msg = entry.signed_core;
        return record;
    }

    std::string
    control_call(const std::string& submissions_dir,
                 const std::string& command,
                 int timeout_ms = 5000)
    {
        nlohmann::json request;
        request["protocol"] = 1;
        request["cmd"] = command;
        return dqvn::Platform::instance().request_control(
            submissions_dir, request.dump(), timeout_ms);
    }

    // --- T34 two-node helper functions ---

    bool
    query_store_info(const std::string& submissions_dir,
                     std::string& root,
                     uint64_t& records,
                     int timeout_ms = 5000)
    {
        try {
            const nlohmann::json reply = nlohmann::json::parse(
                control_call(submissions_dir, "info", timeout_ms));
            if (!reply.at("ok").get<bool>())
                return false;
            const nlohmann::json& result = reply.at("result");
            root = result.at("root").get<std::string>();
            records = result.at("records").get<uint64_t>();
            return true;
        } catch (const std::exception&) {
            return false;
        }
    }

    // How long wait_for_converged() pumps each node's capture pipes, and how
    // long it allows a control request to wait for an answer.  The nodes run
    // with --debug, and on Windows the capture pipe is 8 KiB: a node that fills
    // it blocks inside a log write and cannot answer the control channel until
    // the test drains it.  A request that crawls while the test is not pumping
    // therefore times out; the short timeout bounds that stall and returns the
    // loop to pump(), and the request is retried once the pipes are clear.
    constexpr int kPumpMs = 100;
    constexpr int kControlQueryTimeoutMs = 100;

    // Poll both nodes through the control channel (pumping their capture pipes
    // each round so debug output cannot block a large sync) until they report
    // the same root and the expected record counts, or timeout_ms elapses.
    bool
    wait_for_converged(NodeProcess& proc_a,
                       const std::string& dir_a,
                       NodeProcess& proc_b,
                       const std::string& dir_b,
                       uint64_t expected_records,
                       int timeout_ms)
    {
        const auto deadline = std::chrono::steady_clock::now()
            + std::chrono::milliseconds(timeout_ms);
        while (std::chrono::steady_clock::now() < deadline) {
            proc_a.pump(kPumpMs);
            proc_b.pump(kPumpMs);
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (remaining <= 0)
                break;
            const int query_timeout_ms = static_cast<int>(
                std::min<int64_t>(remaining, kControlQueryTimeoutMs));
            std::string root_a;
            std::string root_b;
            uint64_t records_a = 0;
            uint64_t records_b = 0;
            if (query_store_info(dir_a, root_a, records_a, query_timeout_ms)
                && query_store_info(dir_b, root_b, records_b, query_timeout_ms)
                && root_a == root_b
                && records_a == expected_records
                && records_b == expected_records) {
                return true;
            }
        }
        return false;
    }

    void
    write_peer_cache_pointing_at(const TempConfigHome& home, uint16_t port)
    {
        std::filesystem::create_directories(home.path());
        write_file(home.path() + "/peer-cache.json",
                   "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                       + std::to_string(port) + " } ] }\n");
    }

    NodeProcess
    start_node_on_port(const TempConfigHome& home,
                       const std::string& config_path,
                       uint16_t port)
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(port)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(port), 3000));
        return proc;
    }

    std::vector<dqvn::Entry>
    entries_in_range(uint16_t start_bucket, std::size_t count)
    {
        std::vector<dqvn::Entry> entries;
        entries.reserve(count);
        for (std::size_t i = 0; i < count; ++i) {
            entries.push_back(entry_in_bucket(
                static_cast<uint16_t>(start_bucket + i),
                static_cast<uint8_t>((i % 250) + 1)));
        }
        return entries;
    }

    std::vector<dqvn::Entry>
    entries_clustered(uint16_t start_bucket,
                      std::size_t bucket_count,
                      std::size_t per_bucket)
    {
        std::vector<dqvn::Entry> entries;
        entries.reserve(bucket_count * per_bucket);
        for (std::size_t b = 0; b < bucket_count; ++b) {
            const uint16_t bucket = static_cast<uint16_t>(start_bucket + b);
            for (std::size_t i = 0; i < per_bucket; ++i) {
                entries.push_back(entry_in_bucket(
                    bucket, static_cast<uint8_t>(i + 1)));
            }
        }
        return entries;
    }

    std::size_t
    count_substring(const std::string& text, const std::string& needle)
    {
        std::size_t count = 0;
        for (std::size_t pos = text.find(needle); pos != std::string::npos;
             pos = text.find(needle, pos + needle.size())) {
            ++count;
        }
        return count;
    }

    // Entry lines in one bucket file: every complete line after the header.
    std::size_t
    bucket_entry_lines(const std::string& path)
    {
        const std::string text = read_file(path);
        if (text.empty())
            return 0;
        const std::size_t newlines =
            static_cast<std::size_t>(std::count(text.begin(), text.end(), '\n'));
        return newlines > 0 ? newlines - 1 : 0;
    }

    std::size_t
    total_entry_lines(const std::string& store_root,
                      uint16_t start_bucket,
                      std::size_t count)
    {
        std::size_t total = 0;
        for (std::size_t i = 0; i < count; ++i) {
            const uint16_t bucket = static_cast<uint16_t>(start_bucket + i);
            total += bucket_entry_lines(dqvn::HashTree::bucket_file_path(
                store_root, bucket).string());
        }
        return total;
    }

    dqvn::Entry
    later_copy_of(const dqvn::Entry& earlier,
                  std::uint64_t issued_at,
                  const std::string& msg_id)
    {
        dqvn::Entry later = earlier;
        later.signed_core = signed_core_of(
            submission_payload(earlier.match_hash,
                               earlier.keypart,
                               earlier.key_fingerprint,
                               earlier.signature,
                               earlier.revision),
            issued_at,
            msg_id);
        return later;
    }
}

class NodeSyncSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeSyncSuite);
    CPPUNIT_TEST(testProbeComparesRoots);
    CPPUNIT_TEST(testProbeRefusesOtherShardAndM5PolicyFields);
    CPPUNIT_TEST(testCompareReturnsChildValues);
    CPPUNIT_TEST(testCompareRefusesOutOfRangeSpanAndBadNode);
    CPPUNIT_TEST(testFetchPaginatesWithCursor);
    CPPUNIT_TEST(testFetchBudgetClampingAndOversizeRecord);
    CPPUNIT_TEST(testFetchSendsStoredCopyWithGreatestIssuedAt);
    CPPUNIT_TEST(testSummaryReturnsCountsAndDigests);
    CPPUNIT_TEST(testSummaryRefusesRangeOverLimit);
    CPPUNIT_TEST_SUITE_END();

public:
    void testProbeComparesRoots();
    void testProbeRefusesOtherShardAndM5PolicyFields();
    void testCompareReturnsChildValues();
    void testCompareRefusesOutOfRangeSpanAndBadNode();
    void testFetchPaginatesWithCursor();
    void testFetchBudgetClampingAndOversizeRecord();
    void testFetchSendsStoredCopyWithGreatestIssuedAt();
    void testSummaryReturnsCountsAndDigests();
    void testSummaryRefusesRangeOverLimit();
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeSyncSuite);

void
NodeSyncSuite::testProbeComparesRoots()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 972800, 8192);
    const StoreFacts facts = prepare_store(
        home, config_path, {entry_in_bucket(0x1234, 1)}, false);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), facts.records);

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    // Matching root: inSync true, with the responder's root and shard named.
    dqvn::SubmissionsSyncReqPayload req = base_request("probe");
    req.rootHash = facts.root_b64;
    req.rootEpoch = 77;
    req.treeSizeRecords = facts.records;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    SyncReply reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    const nlohmann::json& p = reply.payload;
    CPPUNIT_ASSERT_EQUAL(std::string("probe"), p.at("syncType").get<std::string>());
    CPPUNIT_ASSERT(p.at("inSync").get<bool>());
    CPPUNIT_ASSERT_EQUAL(facts.root_b64, p.at("rootHash").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(facts.epoch),
                         p.at("rootEpoch").get<uint64_t>());
    CPPUNIT_ASSERT_EQUAL(0, p.at("shardBitmask").get<int>());
    CPPUNIT_ASSERT_EQUAL(0, p.at("shardValue").get<int>());
    CPPUNIT_ASSERT(!p.contains("records"));
    CPPUNIT_ASSERT(!p.contains("childHashes"));
    CPPUNIT_ASSERT(!p.contains("summaries"));
    CPPUNIT_ASSERT(!p.contains("cutoff"));
    CPPUNIT_ASSERT(!p.contains("policyDigest"));

    // A different root: inSync false, still with the responder's root.
    req.rootHash = dqvn::Hash256().to_base64();
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    CPPUNIT_ASSERT(!reply.payload.at("inSync").get<bool>());
    CPPUNIT_ASSERT_EQUAL(facts.root_b64,
                         reply.payload.at("rootHash").get<std::string>());

    peer.close();
    proc.stop(2000);
}

void
NodeSyncSuite::testProbeRefusesOtherShardAndM5PolicyFields()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 972800, 8192);
    const StoreFacts facts = prepare_store(
        home, config_path, {entry_in_bucket(0x1234, 1)}, false);

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    // A request naming another shard is ERR_SYNC_UNAVAILABLE, not malformed.
    dqvn::SubmissionsSyncReqPayload req = base_request("probe");
    req.rootHash = facts.root_b64;
    req.shardBitmask = 0xF000;
    req.shardValue = 0x4000;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_SYNC_UNAVAILABLE);

    // M5 has no cutoff or policy digest: carrying either is ERR_BAD_FIELD.
    req = base_request("probe");
    req.rootHash = facts.root_b64;
    req.cutoff = 1764800000;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_BAD_FIELD);

    req = base_request("probe");
    req.rootHash = facts.root_b64;
    req.policyDigest = dqvn::Hash256().to_base64();
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_BAD_FIELD);

    peer.close();
    proc.stop(2000);
}

void
NodeSyncSuite::testCompareReturnsChildValues()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 972800, 8192);
    const std::string root = home.path() + "/submissions";
    const uint16_t bucket = 0x1234;
    const unsigned level = 6;
    const uint32_t pos = bucket >> (16 - level);
    std::string expected_node_value;
    std::string expected_leaf_digest;
    uint16_t expected_level6_index = 0;
    std::string expected_level6_value;
    {
        dqvn::config::Config cfg(config_path);
        std::unique_ptr<dqvn::HashTree> tree = dqvn::HashTree::open(root, cfg);
        dqvn::HashTree::InsertOutcome outcome;
        tree->insert_or_append(entry_in_bucket(bucket, 1), outcome);
        std::vector<dqvn::HashTree::ChildValue> children;
        tree->child_values(level, pos, 0, children);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), children.size());
        expected_node_value = children[0].value.to_base64();
        children.clear();
        tree->child_values(16, bucket, 0, children);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), children.size());
        expected_leaf_digest = children[0].value.to_base64();
        children.clear();
        tree->child_values(0, 0, 6, children);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), children.size());
        expected_level6_index = children[0].index;
        expected_level6_value = children[0].value.to_base64();
        tree->flush();
        tree->checkpoint();
    }

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    // The requester's children list does not hide a shared child: the
    // responder returns all its non-empty descendants at that node.
    dqvn::SubmissionsSyncReqPayload req = base_request("compare");
    req.compare = dqvn::SyncCompareRequest{};
    req.compare->level = level;
    req.compare->pos = pos;
    req.compare->span = 0;
    req.compare->children = {0};
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    SyncReply reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(std::string("compare"),
                         reply.payload.at("syncType").get<std::string>());
    CPPUNIT_ASSERT(!reply.payload.contains("inSync"));
    const nlohmann::json& hashes = reply.payload.at("childHashes");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), hashes.size());
    CPPUNIT_ASSERT_EQUAL(0, hashes.at(0).at("index").get<int>());
    CPPUNIT_ASSERT_EQUAL(expected_node_value,
                         hashes.at(0).at("hash").get<std::string>());

    // At the leaf level, span 0 reports the leaf digest itself.
    req.compare->level = 16;
    req.compare->pos = bucket;
    req.compare->span = 0;
    req.compare->children = {0};
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), reply.payload.at("childHashes").size());
    CPPUNIT_ASSERT_EQUAL(expected_leaf_digest,
                         reply.payload.at("childHashes").at(0).at("hash").get<std::string>());

    // An empty bucket has no non-empty descendant, so childHashes is empty.
    req.compare->pos = bucket + 1;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), reply.payload.at("childHashes").size());

    // A span of 6 is honored even with one record in the store, reporting the
    // non-empty descendant at level 6 and its index within the span.
    req.compare->level = 0;
    req.compare->pos = 0;
    req.compare->span = 6;
    req.compare->children = {expected_level6_index};
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    const nlohmann::json& wide = reply.payload.at("childHashes");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), wide.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(expected_level6_index),
                         wide.at(0).at("index").get<int>());
    CPPUNIT_ASSERT_EQUAL(expected_level6_value,
                         wide.at(0).at("hash").get<std::string>());

    peer.close();
    proc.stop(2000);
}

void
NodeSyncSuite::testCompareRefusesOutOfRangeSpanAndBadNode()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 972800, 8192);
    prepare_store(home, config_path, {entry_in_bucket(0x1234, 1)}, false);

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    // A valid span is honored regardless of the store's record count.  The
    // bucket 0x1234 is under level-7 position 9 (base 8, index 1 of span 1).
    dqvn::SubmissionsSyncReqPayload req = base_request("compare");
    req.compare = dqvn::SyncCompareRequest{};
    req.compare->level = 6;
    req.compare->pos = 4;
    req.compare->span = 1;
    req.compare->children = {1};
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    SyncReply reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    const nlohmann::json& hashes = reply.payload.at("childHashes");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), hashes.size());
    CPPUNIT_ASSERT_EQUAL(1, hashes.at(0).at("index").get<int>());

    // A span past min(6, 16 - level) is refused at validation.
    req.compare->span = 7;
    req.compare->level = 6;
    req.compare->pos = 4;
    req.compare->children = {};
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_PAYLOAD_INVALID);

    // A pos past its level is refused at validation, before the handler.
    req.compare->span = 0;
    req.compare->level = 4;
    req.compare->pos = 16;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_PAYLOAD_INVALID);

    peer.close();
    proc.stop(2000);
}

void
NodeSyncSuite::testFetchPaginatesWithCursor()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 2, 20000, 16);
    std::vector<dqvn::Entry> entries;
    entries.push_back(entry_in_bucket(0x2000, 1));
    entries.push_back(entry_in_bucket(0x2000, 2));
    entries.push_back(entry_in_bucket(0x2001, 3));
    entries.push_back(entry_in_bucket(0x2001, 4));
    entries.push_back(entry_in_bucket(0x2002, 5));
    const StoreFacts facts = prepare_store(
        home, config_path, entries, true, 0x2000, 0x2002);
    CPPUNIT_ASSERT_EQUAL(std::size_t(5), facts.records_by_order.size());

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    dqvn::SubmissionsSyncReqPayload req = base_request("fetch");
    req.fetch = dqvn::SyncFetchRequest{};
    req.fetch->bucketStart = 0x2000;
    req.fetch->bucketEnd = 0x2002;
    req.maxRecords = 999;   // clamped to node.syncMaxRecords (2)
    req.maxBytes = 10000000; // clamped to node.syncMaxBytes (20000)

    std::vector<std::pair<std::string, std::string>> fetched;
    std::size_t pages = 0;
    for (;;) {
        peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
        SyncReply reply = recv_sync_reply(peer);
        CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
        CPPUNIT_ASSERT_EQUAL(std::string("fetch"),
                             reply.payload.at("syncType").get<std::string>());
        const nlohmann::json& records = reply.payload.at("records");
        CPPUNIT_ASSERT(!records.empty());
        CPPUNIT_ASSERT(records.size() <= 2);
        CPPUNIT_ASSERT_EQUAL(2, reply.payload.at("maxRecords").get<int>());
        CPPUNIT_ASSERT_EQUAL(20000, reply.payload.at("maxBytes").get<int>());
        // The frame, including its LF, stays within the applied byte budget.
        CPPUNIT_ASSERT(reply.raw.size() + 1 <= 20000);
        for (const nlohmann::json& record : records) {
            fetched.emplace_back(record.at("hash").get<std::string>(),
                                 record.at("msg").at("msgId").get<std::string>());
        }
        ++pages;
        if (!reply.payload.contains("nextCursor"))
            break;
        req.fetch->cursor = reply.payload.at("nextCursor").get<std::string>();
        CPPUNIT_ASSERT(pages < 10);
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), pages);
    CPPUNIT_ASSERT(fetched == facts.records_by_order);

    peer.close();
    proc.stop(2000);
}

void
NodeSyncSuite::testFetchBudgetClampingAndOversizeRecord()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 5000, 16);
    std::vector<dqvn::Entry> entries;
    entries.push_back(entry_in_bucket(0x2100, 1));
    entries.push_back(entry_in_bucket(0x2100, 2));
    entries.push_back(entry_in_bucket(0x2101, 3));
    const StoreFacts facts = prepare_store(
        home, config_path, entries, true, 0x2100, 0x2101);

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    // A maxBytes of 1 cannot hold even one record, yet one record per page is
    // still sent and the walk reaches the end (DQ7).
    dqvn::SubmissionsSyncReqPayload req = base_request("fetch");
    req.fetch = dqvn::SyncFetchRequest{};
    req.fetch->bucketStart = 0x2100;
    req.fetch->bucketEnd = 0x2101;
    req.maxRecords = 1000000;   // clamped to node.syncMaxRecords (250)
    req.maxBytes = 1;

    std::vector<std::pair<std::string, std::string>> fetched;
    std::size_t pages = 0;
    for (;;) {
        peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
        SyncReply reply = recv_sync_reply(peer);
        CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
        CPPUNIT_ASSERT_EQUAL(1, reply.payload.at("maxBytes").get<int>());
        CPPUNIT_ASSERT_EQUAL(250, reply.payload.at("maxRecords").get<int>());
        const nlohmann::json& records = reply.payload.at("records");
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), records.size());
        fetched.emplace_back(records.at(0).at("hash").get<std::string>(),
                             records.at(0).at("msg").at("msgId").get<std::string>());
        ++pages;
        if (!reply.payload.contains("nextCursor"))
            break;
        req.fetch->cursor = reply.payload.at("nextCursor").get<std::string>();
        CPPUNIT_ASSERT(pages < 10);
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), pages);
    CPPUNIT_ASSERT(fetched == facts.records_by_order);

    // A malformed cursor is a bad field; a cursor outside the range is a bad
    // range.
    req.maxBytes.reset();
    req.fetch->cursor = "not-a-cursor";
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_BAD_FIELD);

    req.fetch->cursor = "ffff:" + dqvn::Hash256().to_hex();
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_SYNC_RANGE_INVALID);

    // A range wider than node.syncMaxBuckets is refused.
    req.fetch->cursor.clear();
    req.fetch->bucketStart = 0x0000;
    req.fetch->bucketEnd = 0xffff;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_SYNC_RANGE_INVALID);

    peer.close();
    proc.stop(2000);
}

void
NodeSyncSuite::testFetchSendsStoredCopyWithGreatestIssuedAt()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 16);

    // Two framings of the same entry id: the store keeps the later signed
    // issuedAt, and a fetch sends that stored copy once, never both.
    dqvn::Entry first = entry_in_bucket(0x2200, 7, kIssuedAt);
    dqvn::Entry second = first;
    second.signed_core = signed_core_of(
        submission_payload(first.match_hash,
                           first.keypart,
                           first.key_fingerprint,
                           first.signature,
                           first.revision),
        kIssuedAt + 50,
        "msg-0x2200-7-later");
    CPPUNIT_ASSERT(first.entry_id == second.entry_id);
    const StoreFacts facts = prepare_store(
        home, config_path, {first, second}, true, 0x2200, 0x2200);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), facts.records_by_order.size());

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    dqvn::SubmissionsSyncReqPayload req = base_request("fetch");
    req.fetch = dqvn::SyncFetchRequest{};
    req.fetch->bucketStart = 0x2200;
    req.fetch->bucketEnd = 0x2200;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    SyncReply reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    const nlohmann::json& records = reply.payload.at("records");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), records.size());
    CPPUNIT_ASSERT_EQUAL(std::string("msg-0x2200-7-later"),
                         records.at(0).at("msg").at("msgId").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(kIssuedAt + 50),
                         records.at(0).at("msg").at("issuedAt").get<int64_t>());
    CPPUNIT_ASSERT(!reply.payload.contains("nextCursor"));

    peer.close();
    proc.stop(2000);
}

void
NodeSyncSuite::testSummaryReturnsCountsAndDigests()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 32);
    std::vector<dqvn::Entry> entries;
    entries.push_back(entry_in_bucket(0x3000, 1));
    entries.push_back(entry_in_bucket(0x3000, 2));
    entries.push_back(entry_in_bucket(0x3010, 3));
    const StoreFacts facts = prepare_store(
        home, config_path, entries, false, 0x3000, 0x3010);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), facts.summaries.size());

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    dqvn::SubmissionsSyncReqPayload req = base_request("summary");
    req.summary = dqvn::SyncSummaryRequest{};
    req.summary->bucketStart = 0x3000;
    req.summary->bucketEnd = 0x3010;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    SyncReply reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(std::string("summary"),
                         reply.payload.at("syncType").get<std::string>());
    const nlohmann::json& summaries = reply.payload.at("summaries");
    CPPUNIT_ASSERT_EQUAL(facts.summaries.size(), summaries.size());
    for (std::size_t i = 0; i < facts.summaries.size(); ++i) {
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(facts.summaries[i].bucket),
                             summaries.at(i).at("bucket").get<int>());
        CPPUNIT_ASSERT_EQUAL(facts.summaries[i].count,
                             summaries.at(i).at("count").get<uint64_t>());
        CPPUNIT_ASSERT_EQUAL(facts.summaries[i].leaf_digest.to_base64(),
                             summaries.at(i).at("leafDigest").get<std::string>());
    }

    // A range of empty buckets within the cap is an empty summaries array.
    req.summary->bucketStart = 0x4000;
    req.summary->bucketEnd = 0x4003;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), reply.payload.at("summaries").size());

    peer.close();
    proc.stop(2000);
}

void
NodeSyncSuite::testSummaryRefusesRangeOverLimit()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 32);
    prepare_store(home, config_path, {entry_in_bucket(0x3000, 1)}, false);

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    dqvn::SubmissionsSyncReqPayload req = base_request("summary");
    req.summary = dqvn::SyncSummaryRequest{};
    req.summary->bucketStart = 0x3000;
    req.summary->bucketEnd = 0x3020;   // 33 buckets, over the limit of 32
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_SYNC_RANGE_INVALID);

    peer.close();
    proc.stop(2000);
}


class NodeSyncDriverSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeSyncDriverSuite);
    CPPUNIT_TEST(testProbeOnConnectAndFetchConverges);
    CPPUNIT_TEST(testSkipsPeerAdvertisingAnotherShard);
    CPPUNIT_TEST(testPeriodicProbe);
    CPPUNIT_TEST(testQuiesceResumeProbesPeers);
    CPPUNIT_TEST(testReverseSyncAfterServingDisagreeingPeer);
    CPPUNIT_TEST(testFetchMergeReplacesOlderCopy);
    CPPUNIT_TEST(testOutboundConnectProbesPeer);
    CPPUNIT_TEST(testTwoNodesConverge);
    CPPUNIT_TEST(testSummaryUsedWhenPeerCountFarLarger);
    CPPUNIT_TEST_SUITE_END();

public:
    void testProbeOnConnectAndFetchConverges();
    void testSkipsPeerAdvertisingAnotherShard();
    void testPeriodicProbe();
    void testQuiesceResumeProbesPeers();
    void testReverseSyncAfterServingDisagreeingPeer();
    void testFetchMergeReplacesOlderCopy();
    void testOutboundConnectProbesPeer();
    void testTwoNodesConverge();
    void testSummaryUsedWhenPeerCountFarLarger();
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeSyncDriverSuite);

void
NodeSyncDriverSuite::testProbeOnConnectAndFetchConverges()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 8192);
    const uint16_t bucket = 0x2300;
    const std::vector<dqvn::Entry> entries = {
        entry_in_bucket(bucket, 1), entry_in_bucket(bucket, 2)};
    const ScratchFacts facts = scratch_store(
        home, config_path, "scratch", entries, bucket);

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer_raw(
        peer, proc, kPeerId, test_keypair());

    const std::string probe_line = peer.recv_line_raw(3000);
    const nlohmann::json probe_hdr = nlohmann::json::parse(probe_line);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncReq_v1"),
                         probe_hdr.at("msgType").get<std::string>());
    const nlohmann::json probe = decode_payload_json(probe_line);
    CPPUNIT_ASSERT_EQUAL(std::string("probe"),
                         probe.at("syncType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(0, probe.at("shardBitmask").get<int>());
    CPPUNIT_ASSERT_EQUAL(0, probe.at("shardValue").get<int>());
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), probe.at("treeSizeRecords").get<uint64_t>());
    CPPUNIT_ASSERT_EQUAL(std::size_t(32),
                         dqvn::Base64::decode(
                             probe.at("rootHash").get<std::string>()).size());

    dqvn::SubmissionsSyncRespPayload probe_resp =
        sync_response_base(facts.root_b64, 2);
    probe_resp.syncType = "probe";
    probe_resp.inSync = false;
    peer.send_line(make_sync_response(
        kPeerId, test_keypair(), node_id, probe_resp));

    bool sent_second_page = false;
    std::size_t summary_requests = 0;
    uint32_t next_summary_bucket = 0;
    for (int step = 0; step < 200; ++step) {
        const std::string line = peer.recv_line_raw(3000);
        const nlohmann::json hdr = nlohmann::json::parse(line);
        CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncReq_v1"),
                             hdr.at("msgType").get<std::string>());
        const nlohmann::json req = decode_payload_json(line);
        const std::string type = req.at("syncType").get<std::string>();
        if (type == "summary") {
            const nlohmann::json& body = req.at("summary");
            const uint32_t start = static_cast<uint32_t>(body.at("bucketStart").get<int>());
            const uint32_t end = static_cast<uint32_t>(body.at("bucketEnd").get<int>());
            CPPUNIT_ASSERT_EQUAL(next_summary_bucket, start);
            CPPUNIT_ASSERT(end >= start);
            CPPUNIT_ASSERT(end - start + 1 <= 8192);
            next_summary_bucket = end + 1;
            ++summary_requests;
            dqvn::SubmissionsSyncRespPayload resp =
                sync_response_base(facts.root_b64, 2);
            resp.syncType = "summary";
            resp.summaries = std::vector<dqvn::SyncBucketSummary>();
            if (start <= bucket && bucket <= end) {
                dqvn::SyncBucketSummary row;
                row.bucket = bucket;
                row.count = 2;
                row.leafDigest = facts.leaf_digest_b64;
                resp.summaries->push_back(row);
            }
            peer.send_line(make_sync_response(
                kPeerId, test_keypair(), node_id, resp));
            continue;
        }
        if (type == "compare") {
            const nlohmann::json& body = req.at("compare");
            const unsigned level = body.at("level").get<unsigned>();
            const uint32_t pos = body.at("pos").get<uint32_t>();
            const unsigned span = body.at("span").get<unsigned>();
            CPPUNIT_ASSERT_EQUAL(std::min<unsigned>(6, 16 - level), span);
            dqvn::SubmissionsSyncRespPayload resp =
                sync_response_base(facts.root_b64, 2);
            resp.syncType = "compare";
            resp.childHashes = compare_child_hashes(
                level, pos, span, bucket, facts.leaf_digest_b64);
            peer.send_line(make_sync_response(
                kPeerId, test_keypair(), node_id, resp));
            continue;
        }
        if (type == "fetch") {
            const nlohmann::json& body = req.at("fetch");
            const uint16_t start = static_cast<uint16_t>(
                body.at("bucketStart").get<int>());
            const uint16_t end = static_cast<uint16_t>(
                body.at("bucketEnd").get<int>());
            CPPUNIT_ASSERT(start <= bucket && bucket <= end);
            dqvn::SubmissionsSyncRespPayload resp =
                sync_response_base(facts.root_b64, 2);
            resp.syncType = "fetch";
            resp.records = std::vector<dqvn::SyncRecord>();
            if (!body.contains("cursor")) {
                resp.records->push_back(sync_record_of(entries[0]));
                resp.nextCursor = "next";
            } else {
                CPPUNIT_ASSERT_EQUAL(std::string("next"),
                                     body.at("cursor").get<std::string>());
                resp.records->push_back(sync_record_of(entries[1]));
                sent_second_page = true;
            }
            peer.send_line(make_sync_response(
                kPeerId, test_keypair(), node_id, resp));
            if (sent_second_page)
                break;
            continue;
        }
        CPPUNIT_FAIL("unexpected sync request type " + type);
    }
    CPPUNIT_ASSERT(sent_second_page);
    CPPUNIT_ASSERT_EQUAL(std::size_t(8), summary_requests);
    CPPUNIT_ASSERT_EQUAL(uint32_t(65536), next_summary_bucket);
    CPPUNIT_ASSERT(proc.wait_for_output("2 record(s) received, 2 change(s) applied", 3000));
    const std::string bucket_path = dqvn::HashTree::bucket_file_path(
        home.path() + "/submissions", bucket).string();
    const std::string file = read_file(bucket_path);
    CPPUNIT_ASSERT(file.find(entries[0].match_hash.to_hex()) != std::string::npos);
    CPPUNIT_ASSERT(file.find(entries[1].match_hash.to_hex()) != std::string::npos);

    peer.close();
    proc.stop(2000);
}

void
NodeSyncDriverSuite::testSkipsPeerAdvertisingAnotherShard()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 8192);
    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string hello = peer.recv_line_raw(3000);
    const nlohmann::json hello_hdr = nlohmann::json::parse(hello);
    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                         hello_hdr.at("msgType").get<std::string>());
    peer.send_line(make_node_hello_with_shard(
        kPeerId, test_keypair(), 0xF000, 0x4000));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output("does not match ours", 3000));
    CPPUNIT_ASSERT_MESSAGE("the driver sent a sync request to another shard",
                           !peer.try_recv_line(400));
    peer.close();
    proc.stop(2000);
}

void
NodeSyncDriverSuite::testPeriodicProbe()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 8192);
    // The config helper does not set syncInterval; rewrite with 1 second.
    {
        nlohmann::json config = nlohmann::json::parse(read_file(config_path));
        config["node"]["syncInterval"] = 1;
        write_file(config_path, config.dump(2) + "\n");
    }
    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer_raw(
        peer, proc, kPeerId, test_keypair());

    const std::string probe_line = peer.recv_line_raw(3000);
    const nlohmann::json probe = decode_payload_json(probe_line);
    CPPUNIT_ASSERT_EQUAL(std::string("probe"),
                         probe.at("syncType").get<std::string>());
    peer.send_line(probe_response_for(
        kPeerId, test_keypair(), node_id, probe));
    CPPUNIT_ASSERT(proc.wait_for_output("pass complete", 3000));

    const std::string periodic_line = peer.recv_line_raw(4000);
    const nlohmann::json periodic_hdr = nlohmann::json::parse(periodic_line);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncReq_v1"),
                         periodic_hdr.at("msgType").get<std::string>());
    const nlohmann::json periodic = decode_payload_json(periodic_line);
    CPPUNIT_ASSERT_EQUAL(std::string("probe"),
                         periodic.at("syncType").get<std::string>());

    peer.close();
    proc.stop(2000);
}

void
NodeSyncDriverSuite::testQuiesceResumeProbesPeers()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 8192);
    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer_raw(
        peer, proc, kPeerId, test_keypair());

    const std::string probe_line = peer.recv_line_raw(3000);
    const nlohmann::json probe = decode_payload_json(probe_line);
    peer.send_line(probe_response_for(
        kPeerId, test_keypair(), node_id, probe));
    CPPUNIT_ASSERT(proc.wait_for_output("pass complete", 3000));

    const std::string submissions_dir = home.path() + "/submissions";
    const nlohmann::json exported =
        nlohmann::json::parse(control_call(submissions_dir, "export"));
    CPPUNIT_ASSERT(exported.at("ok").get<bool>());
    const nlohmann::json resumed =
        nlohmann::json::parse(control_call(submissions_dir, "resume"));
    CPPUNIT_ASSERT(resumed.at("ok").get<bool>());
    CPPUNIT_ASSERT(proc.wait_for_output("store resumed", 3000));

    const std::string probe_after = peer.recv_line_raw(3000);
    const nlohmann::json hdr = nlohmann::json::parse(probe_after);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncReq_v1"),
                         hdr.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("probe"),
                         decode_payload_json(probe_after).at("syncType")
                             .get<std::string>());

    peer.close();
    proc.stop(2000);
}

void
NodeSyncDriverSuite::testReverseSyncAfterServingDisagreeingPeer()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 8192);
    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer_raw(
        peer, proc, kPeerId, test_keypair());

    const std::string probe_line = peer.recv_line_raw(3000);
    const nlohmann::json probe = decode_payload_json(probe_line);
    peer.send_line(probe_response_for(
        kPeerId, test_keypair(), node_id, probe));
    CPPUNIT_ASSERT(proc.wait_for_output("pass complete", 3000));

    // The peer probes with another root; the node answers and then, after the
    // idle debounce, starts its own reverse pass.
    dqvn::SubmissionsSyncReqPayload req = base_request("probe");
    req.rootHash = dqvn::Hash256().to_base64();
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    const SyncReply reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"), reply.msg_type);
    CPPUNIT_ASSERT(!reply.payload.at("inSync").get<bool>());

    const std::string reverse_line = peer.recv_line_raw(3000);
    const nlohmann::json hdr = nlohmann::json::parse(reverse_line);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncReq_v1"),
                         hdr.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("probe"),
                         decode_payload_json(reverse_line).at("syncType")
                             .get<std::string>());

    peer.close();
    proc.stop(2000);
}

void
NodeSyncDriverSuite::testFetchMergeReplacesOlderCopy()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 8192);
    const uint16_t bucket = 0x2400;
    const dqvn::Entry earlier = entry_in_bucket(bucket, 9, kIssuedAt);
    dqvn::Entry later = earlier;
    later.signed_core = signed_core_of(
        submission_payload(earlier.match_hash,
                           earlier.keypart,
                           earlier.key_fingerprint,
                           earlier.signature,
                           earlier.revision),
        kIssuedAt + 25,
        "msg-0x2400-9-later");
    const ScratchFacts facts = scratch_store(
        home, config_path, "scratch", {later}, bucket);
    prepare_store(home, config_path, {earlier}, false);

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer_raw(
        peer, proc, kPeerId, test_keypair());

    const std::string probe_line = peer.recv_line_raw(3000);
    const nlohmann::json probe = decode_payload_json(probe_line);
    dqvn::SubmissionsSyncRespPayload probe_resp =
        sync_response_base(facts.root_b64, 2);
    probe_resp.syncType = "probe";
    probe_resp.inSync = false;
    peer.send_line(make_sync_response(
        kPeerId, test_keypair(), node_id, probe_resp));

    for (int step = 0; step < 200; ++step) {
        const std::string line = peer.recv_line_raw(3000);
        const nlohmann::json req = decode_payload_json(line);
        const std::string type = req.at("syncType").get<std::string>();
        if (type == "compare") {
            const nlohmann::json& body = req.at("compare");
            dqvn::SubmissionsSyncRespPayload resp =
                sync_response_base(facts.root_b64, 2);
            resp.syncType = "compare";
            resp.childHashes = compare_child_hashes(
                body.at("level").get<unsigned>(),
                body.at("pos").get<uint32_t>(),
                body.at("span").get<unsigned>(),
                bucket,
                facts.leaf_digest_b64);
            peer.send_line(make_sync_response(
                kPeerId, test_keypair(), node_id, resp));
            continue;
        }
        if (type == "fetch") {
            dqvn::SubmissionsSyncRespPayload resp =
                sync_response_base(facts.root_b64, 2);
            resp.syncType = "fetch";
            resp.records = std::vector<dqvn::SyncRecord>{sync_record_of(later)};
            peer.send_line(make_sync_response(
                kPeerId, test_keypair(), node_id, resp));
            break;
        }
        CPPUNIT_FAIL("unexpected sync request type " + type);
    }
    CPPUNIT_ASSERT(proc.wait_for_output("1 record(s) received, 1 change(s) applied", 3000));
    const std::string bucket_path = dqvn::HashTree::bucket_file_path(
        home.path() + "/submissions", bucket).string();
    const std::string file = read_file(bucket_path);
    CPPUNIT_ASSERT(file.find("msg-0x2400-9-later") != std::string::npos);
    // Header line plus exactly one entry line: the update replaced the copy.
    CPPUNIT_ASSERT_EQUAL(std::ptrdiff_t(2),
                         std::count(file.begin(), file.end(), '\n'));

    peer.close();
    proc.stop(2000);
}


void
NodeSyncDriverSuite::testOutboundConnectProbesPeer()
{
    const uint16_t fake_port = pick_free_port();
    FakePeerServer peer(fake_port);

    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 8192);
    std::filesystem::create_directories(home.path());
    write_file(home.path() + "/peer-cache.json",
               "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                   + std::to_string(fake_port) + " } ] }\n");

    NodeProcess proc = start_node(home, config_path);
    CPPUNIT_ASSERT(peer.accept_one(10000));

    // The dialer waits for our hello before sending its own.
    peer.send_all(make_node_hello_as(kPeerId, test_keypair()) + "\n");
    const std::string node_hello = peer.recv_line_raw(5000);
    const nlohmann::json hello_hdr = nlohmann::json::parse(node_hello);
    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                         hello_hdr.at("msgType").get<std::string>());
    const std::string node_id = hello_hdr.at("src").get<std::string>();

    // The driver's probe travels over the dialed connection (possibly after
    // the outbound manager's immediate discovery request).
    nlohmann::json probe;
    bool got_probe = false;
    for (int attempt = 0; attempt < 6; ++attempt) {
        const std::string line = peer.recv_line_raw(5000);
        const nlohmann::json hdr = nlohmann::json::parse(line);
        if (hdr.at("msgType").get<std::string>() == "submissionsSyncReq_v1") {
            probe = decode_payload_json(line);
            got_probe = true;
            break;
        }
    }
    CPPUNIT_ASSERT_MESSAGE("no sync probe arrived over the dialed connection",
                           got_probe);
    CPPUNIT_ASSERT_EQUAL(std::string("probe"),
                         probe.at("syncType").get<std::string>());

    peer.send_all(probe_response_for(
        kPeerId, test_keypair(), node_id, probe) + "\n");
    CPPUNIT_ASSERT(proc.wait_for_output("pass complete", 3000));

    peer.close();
    proc.stop(2000);
}


void
NodeSyncDriverSuite::testTwoNodesConverge()
{
    const uint16_t port_b = pick_free_port();

    TempConfigHome home_a;
    TempConfigHome home_b;
    const std::string config_a = write_sync_config(home_a, 250, 20000, 8192);
    const std::string config_b = write_sync_config(home_b, 250, 20000, 8192);
    const uint16_t bucket_a = 0x2500;
    const uint16_t bucket_b = 0x2501;
    const dqvn::Entry entry_a = entry_in_bucket(bucket_a, 1);
    const dqvn::Entry entry_b = entry_in_bucket(bucket_b, 2);
    prepare_store(home_a, config_a, {entry_a}, false);
    prepare_store(home_b, config_b, {entry_b}, false);

    // B's peer cache points at A, so B dials A as soon as it starts.
    std::filesystem::create_directories(home_b.path());
    write_file(home_b.path() + "/peer-cache.json",
               "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                   + std::to_string(kTestPort) + " } ] }\n");

    NodeProcess proc_a = start_node(home_a, config_a);
    NodeProcess proc_b = spawn_node_with_config_home(
        {"--config", config_b, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(port_b)},
        home_b.path());
    CPPUNIT_ASSERT(proc_b.wait_for_output(
        " port " + std::to_string(port_b), 3000));

    // Each node should end with both records: B fetches A's record and A
    // fetches B's record (the reverse-sync trigger completes convergence).
    CPPUNIT_ASSERT(wait_for_file_contains(
        dqvn::HashTree::bucket_file_path(
            home_b.path() + "/submissions", bucket_a).string(),
        entry_a.match_hash.to_hex(), 10000));
    CPPUNIT_ASSERT(wait_for_file_contains(
        dqvn::HashTree::bucket_file_path(
            home_a.path() + "/submissions", bucket_b).string(),
        entry_b.match_hash.to_hex(), 10000));

    proc_b.stop(2000);
    proc_a.stop(2000);
}


// The peer's probe records a much larger record count than the local store.
// The local store is non-empty, so only the count-gap trigger selects summary.
void
NodeSyncDriverSuite::testSummaryUsedWhenPeerCountFarLarger()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 20000, 8192);
    prepare_store(home, config_path, {entry_in_bucket(0x1000, 1)}, false);

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer_raw(
        peer, proc, kPeerId, test_keypair());

    const std::string probe_line = peer.recv_line_raw(3000);
    const nlohmann::json probe = decode_payload_json(probe_line);
    CPPUNIT_ASSERT_EQUAL(std::string("probe"),
                         probe.at("syncType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), probe.at("treeSizeRecords").get<uint64_t>());

    dqvn::SubmissionsSyncReqPayload peer_probe = base_request("probe");
    peer_probe.treeSizeRecords = 1000;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, peer_probe));
    const SyncReply probe_reply = recv_sync_reply(peer);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncResp_v1"),
                         probe_reply.msg_type);

    dqvn::SubmissionsSyncRespPayload probe_resp =
        sync_response_base(dqvn::Hash256().to_base64(), 2);
    probe_resp.syncType = "probe";
    probe_resp.inSync = false;
    peer.send_line(make_sync_response(kPeerId, test_keypair(), node_id, probe_resp));

    for (std::size_t i = 0; i < 8; ++i) {
        const std::string line = peer.recv_line_raw(3000);
        const nlohmann::json req = decode_payload_json(line);
        CPPUNIT_ASSERT_EQUAL(std::string("summary"),
                             req.at("syncType").get<std::string>());
        dqvn::SubmissionsSyncRespPayload resp =
            sync_response_base(dqvn::Hash256().to_base64(), 2);
        resp.syncType = "summary";
        resp.summaries = std::vector<dqvn::SyncBucketSummary>();
        peer.send_line(make_sync_response(kPeerId, test_keypair(), node_id, resp));
    }
    CPPUNIT_ASSERT(proc.wait_for_output("pass complete", 3000));

    peer.close();
    proc.stop(2000);
}

class NodeSyncT34Suite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeSyncT34Suite);
    CPPUNIT_TEST(testLargeNewNodeSync);
    CPPUNIT_TEST(testLargeMutualSync);
    CPPUNIT_TEST(testRestartDoesNotDuplicateRecords);
    CPPUNIT_TEST(testLostRecordRestoredOnNextPass);
    CPPUNIT_TEST(testDifferenceLocalizedToOneSubtree);
    CPPUNIT_TEST(testSameIdMergeKeepsGreaterIssuedAt);
    CPPUNIT_TEST(testSummaryRangeRefusalFallsBackToCompare);
    CPPUNIT_TEST(testSummarySwitchesOnHighCompareFanout);
    CPPUNIT_TEST_SUITE_END();

public:
    void testLargeNewNodeSync();
    void testLargeMutualSync();
    void testRestartDoesNotDuplicateRecords();
    void testLostRecordRestoredOnNextPass();
    void testDifferenceLocalizedToOneSubtree();
    void testSameIdMergeKeepsGreaterIssuedAt();
    void testSummaryRangeRefusalFallsBackToCompare();
    void testSummarySwitchesOnHighCompareFanout();
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeSyncT34Suite);

// T34: node B starts empty, connects to A, and ends with exactly A's records
// and root.  The source is a large multi-record store spread across many
// contiguous buckets, and B's syncMaxRecords forces the fetch into several
// cursor pages.
void
NodeSyncT34Suite::testLargeNewNodeSync()
{
    const uint16_t port_b = pick_free_port();
    TempConfigHome home_a;
    TempConfigHome home_b;
    const std::string config_a = write_sync_config(home_a, 250, 20000, 8192);
    const std::string config_b = write_sync_config(home_b, 8, 20000, 8192);
    const uint16_t start_bucket = 0x4000;
    const std::size_t count = 96;
    const std::vector<dqvn::Entry> entries = entries_in_range(start_bucket, count);
    prepare_store(home_a, config_a, entries, false);
    prepare_store(home_b, config_b, {}, false);
    write_peer_cache_pointing_at(home_b, kTestPort);

    NodeProcess proc_a = start_node(home_a, config_a);
    NodeProcess proc_b = start_node_on_port(home_b, config_b, port_b);
    const std::string dir_a = home_a.path() + "/submissions";
    const std::string dir_b = home_b.path() + "/submissions";
    CPPUNIT_ASSERT_MESSAGE("new node did not converge on A's records and root",
                           wait_for_converged(proc_a, dir_a, proc_b, dir_b,
                                              count, 20000));
    CPPUNIT_ASSERT_EQUAL(count, total_entry_lines(dir_b, start_bucket, count));

    proc_b.stop(2000);
    proc_a.stop(2000);

    // An empty node uses the summary sweep: eight 8192-bucket ranges cover the
    // shard, and the compare count stays small.
    const std::size_t compares_a = count_substring(proc_a.err(), "sending compare");
    const std::size_t compares_b = count_substring(proc_b.err(), "sending compare");
    const std::size_t summaries_b = count_substring(proc_b.err(), "sending summary");
    CPPUNIT_ASSERT_MESSAGE(
        "empty-node sync used too many compare requests: "
            + std::to_string(compares_a) + " + " + std::to_string(compares_b),
        compares_a + compares_b <= 12);
    CPPUNIT_ASSERT_MESSAGE("empty-node sync did not use summary catch-up",
                           summaries_b > 0);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("empty-node summary sweep did not cover the shard",
                                 std::size_t(8), summaries_b);
}

// T34: the two pre-populated stores model nodes that accepted different
// submissions while partitioned and then reconnect.  Each holds 96 distinct
// records across four buckets in its own bucket range; both converge on the
// 192-record union and one root.
void
NodeSyncT34Suite::testLargeMutualSync()
{
    const uint16_t port_b = pick_free_port();
    TempConfigHome home_a;
    TempConfigHome home_b;
    const std::string config_a = write_sync_config(home_a, 8, 20000, 8192);
    const std::string config_b = write_sync_config(home_b, 8, 20000, 8192);
    const uint16_t start_a = 0x5000;
    const uint16_t start_b = 0x6000;
    const std::size_t buckets_each = 4;
    const std::size_t per_bucket = 24;
    const std::size_t each = buckets_each * per_bucket;
    const std::vector<dqvn::Entry> entries_a =
        entries_clustered(start_a, buckets_each, per_bucket);
    const std::vector<dqvn::Entry> entries_b =
        entries_clustered(start_b, buckets_each, per_bucket);
    prepare_store(home_a, config_a, entries_a, false);
    prepare_store(home_b, config_b, entries_b, false);
    write_peer_cache_pointing_at(home_b, kTestPort);

    NodeProcess proc_a = start_node(home_a, config_a);
    NodeProcess proc_b = start_node_on_port(home_b, config_b, port_b);
    const std::string dir_a = home_a.path() + "/submissions";
    const std::string dir_b = home_b.path() + "/submissions";
    const std::size_t total = each * 2;
    CPPUNIT_ASSERT_MESSAGE("partitioned nodes did not converge on the union",
                           wait_for_converged(proc_a, dir_a, proc_b, dir_b,
                                              total, 30000));
    CPPUNIT_ASSERT_EQUAL(each, total_entry_lines(dir_a, start_a, buckets_each));
    CPPUNIT_ASSERT_EQUAL(each, total_entry_lines(dir_a, start_b, buckets_each));
    CPPUNIT_ASSERT_EQUAL(each, total_entry_lines(dir_b, start_a, buckets_each));
    CPPUNIT_ASSERT_EQUAL(each, total_entry_lines(dir_b, start_b, buckets_each));

    proc_b.stop(2000);
    proc_a.stop(2000);
}

// T34: after B has synced A's records, stopping and restarting B reconnects and
// finds equal roots, without duplicating any stored line.
void
NodeSyncT34Suite::testRestartDoesNotDuplicateRecords()
{
    const uint16_t port_b = pick_free_port();
    TempConfigHome home_a;
    TempConfigHome home_b;
    const std::string config_a = write_sync_config(home_a, 16, 20000, 8192);
    const std::string config_b = write_sync_config(home_b, 16, 20000, 8192);
    const uint16_t start_bucket = 0x4800;
    const std::size_t count = 32;
    const std::vector<dqvn::Entry> entries = entries_in_range(start_bucket, count);
    prepare_store(home_a, config_a, entries, false);
    prepare_store(home_b, config_b, {}, false);
    write_peer_cache_pointing_at(home_b, kTestPort);

    NodeProcess proc_a = start_node(home_a, config_a);
    const std::string dir_a = home_a.path() + "/submissions";
    const std::string dir_b = home_b.path() + "/submissions";
    {
        NodeProcess proc_b = start_node_on_port(home_b, config_b, port_b);
        CPPUNIT_ASSERT(wait_for_converged(proc_a, dir_a, proc_b, dir_b,
                                          count, 20000));
        proc_b.stop(2000);
    }
    CPPUNIT_ASSERT_EQUAL(count, total_entry_lines(dir_b, start_bucket, count));

    NodeProcess proc_b2 = start_node_on_port(home_b, config_b, port_b);
    CPPUNIT_ASSERT(wait_for_converged(proc_a, dir_a, proc_b2, dir_b,
                                      count, 20000));
    CPPUNIT_ASSERT_EQUAL(count, total_entry_lines(dir_b, start_bucket, count));

    proc_b2.stop(2000);
    proc_a.stop(2000);
}

// T34: a record lost from B's bucket file while B is stopped is repaired by
// the next sync pass after B restarts and reconnects to A.
void
NodeSyncT34Suite::testLostRecordRestoredOnNextPass()
{
    const uint16_t port_b = pick_free_port();
    TempConfigHome home_a;
    TempConfigHome home_b;
    const std::string config_a = write_sync_config(home_a, 8, 20000, 8192);
    const std::string config_b = write_sync_config(home_b, 8, 20000, 8192);
    const uint16_t start_bucket = 0x4900;
    const std::size_t count = 20;
    const std::vector<dqvn::Entry> entries = entries_in_range(start_bucket, count);
    prepare_store(home_a, config_a, entries, false);
    prepare_store(home_b, config_b, {}, false);
    write_peer_cache_pointing_at(home_b, kTestPort);

    NodeProcess proc_a = start_node(home_a, config_a);
    const std::string dir_a = home_a.path() + "/submissions";
    const std::string dir_b = home_b.path() + "/submissions";
    {
        NodeProcess proc_b = start_node_on_port(home_b, config_b, port_b);
        CPPUNIT_ASSERT(wait_for_converged(proc_a, dir_a, proc_b, dir_b,
                                          count, 20000));
        proc_b.stop(2000);
    }

    // Simulate loss of one bucket's record by cutting its file back to the
    // header line.  On the next open the store rescans the shorter bucket and
    // recomputes its leaf as empty.
    const std::size_t lost_index = 7;
    const uint16_t lost_bucket = static_cast<uint16_t>(start_bucket + lost_index);
    const std::string lost_path = dqvn::HashTree::bucket_file_path(
        dir_b, lost_bucket).string();
    const std::string before = read_file(lost_path);
    const std::size_t header_end = before.find('\n');
    CPPUNIT_ASSERT(header_end != std::string::npos);
    write_file(lost_path, before.substr(0, header_end + 1));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), bucket_entry_lines(lost_path));

    NodeProcess proc_b2 = start_node_on_port(home_b, config_b, port_b);
    CPPUNIT_ASSERT_MESSAGE("lost record was not restored by sync",
                           wait_for_converged(proc_a, dir_a, proc_b2, dir_b,
                                              count, 20000));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), bucket_entry_lines(lost_path));
    CPPUNIT_ASSERT(read_file(lost_path).find(entries[lost_index].match_hash.to_hex())
                   != std::string::npos);

    proc_b2.stop(2000);
    proc_a.stop(2000);
}

// T34: a one-record difference in a 100-record store is found by descending
// only the subtree that contains it, not by walking the rest of the store.
void
NodeSyncT34Suite::testDifferenceLocalizedToOneSubtree()
{
    const uint16_t port_b = pick_free_port();
    TempConfigHome home_a;
    TempConfigHome home_b;
    const std::string config_a = write_sync_config(home_a, 250, 20000, 8192);
    const std::string config_b = write_sync_config(home_b, 250, 20000, 8192);
    const uint16_t start_bucket = 0x4100;
    const std::size_t count = 100;
    const std::vector<dqvn::Entry> entries = entries_in_range(start_bucket, count);
    std::vector<dqvn::Entry> missing_one = entries;
    missing_one.erase(missing_one.begin() + 50);
    prepare_store(home_a, config_a, entries, false);
    prepare_store(home_b, config_b, missing_one, false);
    write_peer_cache_pointing_at(home_b, kTestPort);

    NodeProcess proc_a = start_node(home_a, config_a);
    NodeProcess proc_b = start_node_on_port(home_b, config_b, port_b);
    const std::string dir_a = home_a.path() + "/submissions";
    const std::string dir_b = home_b.path() + "/submissions";
    CPPUNIT_ASSERT(wait_for_converged(proc_a, dir_a, proc_b, dir_b,
                                      count, 20000));
    proc_b.stop(2000);
    proc_a.stop(2000);

    // With span 6 each pass descends the single differing path in three
    // compares (levels 0, 6 and 12 to the leaves), so about six in total.
    const std::size_t compares_a = count_substring(proc_a.err(), "sending compare");
    const std::size_t compares_b = count_substring(proc_b.err(), "sending compare");
    const std::size_t summaries_a = count_substring(proc_a.err(), "sending summary");
    const std::size_t summaries_b = count_substring(proc_b.err(), "sending summary");
    CPPUNIT_ASSERT_MESSAGE("localized sync sent no compare requests",
                           compares_a + compares_b > 0);
    CPPUNIT_ASSERT_MESSAGE(
        "a one-record difference walked too much of the tree: "
            + std::to_string(compares_a) + " + " + std::to_string(compares_b),
        compares_a + compares_b <= 10);
    CPPUNIT_ASSERT_MESSAGE("localized difference triggered a summary sweep",
                           summaries_a + summaries_b == 0);
}

// T34: two nodes holding the same entry id with different issuedAt values
// merge to the greater issuedAt and converge on that copy's root.
void
NodeSyncT34Suite::testSameIdMergeKeepsGreaterIssuedAt()
{
    const uint16_t port_b = pick_free_port();
    TempConfigHome home_a;
    TempConfigHome home_b;
    const std::string config_a = write_sync_config(home_a, 250, 20000, 8192);
    const std::string config_b = write_sync_config(home_b, 250, 20000, 8192);
    const uint16_t bucket = 0x2a00;
    const dqvn::Entry earlier = entry_in_bucket(bucket, 5, kIssuedAt);
    const dqvn::Entry later = later_copy_of(earlier, kIssuedAt + 100,
                                            "msg-merge-later");
    prepare_store(home_a, config_a, {earlier}, false);
    prepare_store(home_b, config_b, {later}, false);
    write_peer_cache_pointing_at(home_b, kTestPort);

    NodeProcess proc_a = start_node(home_a, config_a);
    NodeProcess proc_b = start_node_on_port(home_b, config_b, port_b);
    const std::string dir_a = home_a.path() + "/submissions";
    const std::string dir_b = home_b.path() + "/submissions";
    CPPUNIT_ASSERT(wait_for_converged(proc_a, dir_a, proc_b, dir_b, 1, 20000));

    for (const std::string& root : {dir_a, dir_b}) {
        const std::string path = dqvn::HashTree::bucket_file_path(root, bucket).string();
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), bucket_entry_lines(path));
        const std::string file = read_file(path);
        CPPUNIT_ASSERT(file.find("msg-merge-later") != std::string::npos);
    }

    proc_b.stop(2000);
    proc_a.stop(2000);
}

// A requester whose syncMaxBuckets is wider than the responder's gets
// ERR_SYNC_RANGE_INVALID for its summary range and falls back to compare
// instead of aborting the pass.
void
NodeSyncT34Suite::testSummaryRangeRefusalFallsBackToCompare()
{
    const uint16_t port_b = pick_free_port();
    TempConfigHome home_a;
    TempConfigHome home_b;
    const std::string config_a = write_sync_config(home_a, 250, 20000, 512);
    const std::string config_b = write_sync_config(home_b, 8, 20000, 8192);
    const uint16_t start_bucket = 0x4400;
    const std::size_t count = 24;
    const std::vector<dqvn::Entry> entries = entries_in_range(start_bucket, count);
    prepare_store(home_a, config_a, entries, false);
    prepare_store(home_b, config_b, {}, false);
    write_peer_cache_pointing_at(home_b, kTestPort);

    NodeProcess proc_a = start_node(home_a, config_a);
    NodeProcess proc_b = start_node_on_port(home_b, config_b, port_b);
    const std::string dir_a = home_a.path() + "/submissions";
    const std::string dir_b = home_b.path() + "/submissions";
    CPPUNIT_ASSERT_MESSAGE("fallback after summary refusal did not converge",
                           wait_for_converged(proc_a, dir_a, proc_b, dir_b,
                                              count, 20000));
    proc_b.stop(2000);
    proc_a.stop(2000);

    CPPUNIT_ASSERT(proc_b.err().find("falling back to compare") != std::string::npos);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         count_substring(proc_b.err(), "sending summary"));
}

// Equal-ish record counts but broadly different bucket sets: the first compare
// response queues many differing subtrees and switches the pass to summary.
void
NodeSyncT34Suite::testSummarySwitchesOnHighCompareFanout()
{
    const uint16_t port_b = pick_free_port();
    TempConfigHome home_a;
    TempConfigHome home_b;
    const std::string config_a = write_sync_config(home_a, 250, 20000, 8192);
    const std::string config_b = write_sync_config(home_b, 250, 20000, 8192);
    std::vector<dqvn::Entry> entries_a;
    std::vector<dqvn::Entry> entries_b;
    for (std::size_t i = 0; i < 12; ++i) {
        const uint16_t bucket = static_cast<uint16_t>(0x0400 + i * 0x1000);
        entries_a.push_back(entry_in_bucket(bucket, 1));
    }
    for (std::size_t i = 0; i < 10; ++i) {
        const uint16_t bucket = static_cast<uint16_t>(i * 0x1000);
        entries_b.push_back(entry_in_bucket(bucket, 1));
    }
    prepare_store(home_a, config_a, entries_a, false);
    prepare_store(home_b, config_b, entries_b, false);
    write_peer_cache_pointing_at(home_b, kTestPort);

    NodeProcess proc_a = start_node(home_a, config_a);
    NodeProcess proc_b = start_node_on_port(home_b, config_b, port_b);
    const std::string dir_a = home_a.path() + "/submissions";
    const std::string dir_b = home_b.path() + "/submissions";
    const std::size_t total = entries_a.size() + entries_b.size();
    CPPUNIT_ASSERT_MESSAGE("broad difference did not converge",
                           wait_for_converged(proc_a, dir_a, proc_b, dir_b,
                                              total, 30000));
    proc_b.stop(2000);
    proc_a.stop(2000);

    const std::size_t summaries_a = count_substring(proc_a.err(), "sending summary");
    const std::size_t summaries_b = count_substring(proc_b.err(), "sending summary");
    CPPUNIT_ASSERT_MESSAGE("high compare fan-out did not switch to summary",
                           summaries_a + summaries_b > 0);
    const std::size_t compares_a = count_substring(proc_a.err(), "sending compare");
    const std::size_t compares_b = count_substring(proc_b.err(), "sending compare");
    CPPUNIT_ASSERT_MESSAGE(
        "high compare fan-out kept sending many compares: "
            + std::to_string(compares_a) + " + " + std::to_string(compares_b),
        compares_a + compares_b <= 8);
}
