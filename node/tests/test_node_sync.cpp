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
        const std::string hello = peer.recv_line();
        const nlohmann::json header = nlohmann::json::parse(hello);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             header.at("msgType").get<std::string>());
        const std::string node_id = header.at("src").get<std::string>();
        peer.send_line(make_node_hello_as(id, kp));
        CPPUNIT_ASSERT(wait_for_output_count(
            proc, "hello_wait -> established", established_before + 1, 3000));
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
        reply.raw = peer.recv_line(3000);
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

}

class NodeSyncSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeSyncSuite);
    CPPUNIT_TEST(testProbeComparesRoots);
    CPPUNIT_TEST(testProbeRefusesOtherShardAndM5PolicyFields);
    CPPUNIT_TEST(testCompareReturnsChildValues);
    CPPUNIT_TEST(testCompareRefusesSpanMismatchAndBadNode);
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
    void testCompareRefusesSpanMismatchAndBadNode();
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
    const std::string config_path = write_sync_config(home, 250, 972800, 512);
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
    const std::string config_path = write_sync_config(home, 250, 972800, 512);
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
    const std::string config_path = write_sync_config(home, 250, 972800, 512);
    const std::string root = home.path() + "/submissions";
    const uint16_t bucket = 0x1234;
    const unsigned level = 6;
    const uint32_t pos = bucket >> (16 - level);
    std::string expected_node_value;
    std::string expected_leaf_digest;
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

    peer.close();
    proc.stop(2000);
}

void
NodeSyncSuite::testCompareRefusesSpanMismatchAndBadNode()
{
    TempConfigHome home;
    const std::string config_path = write_sync_config(home, 250, 972800, 512);
    prepare_store(home, config_path, {entry_in_bucket(0x1234, 1)}, false);

    NodeProcess proc = start_node(home, config_path);
    TcpClient peer(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(peer, proc, kPeerId, test_keypair());

    // With one record the responder derives span 0; a span of 1 is refused.
    dqvn::SubmissionsSyncReqPayload req = base_request("compare");
    req.compare = dqvn::SyncCompareRequest{};
    req.compare->level = 6;
    req.compare->pos = 4;
    req.compare->span = 1;
    peer.send_line(make_sync_request(kPeerId, test_keypair(), node_id, req));
    assert_sync_error(recv_sync_reply(peer), dqvn::ERR_SYNC_RANGE_INVALID);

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
