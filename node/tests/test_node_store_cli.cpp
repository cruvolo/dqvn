// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The node's operator control channel and its quiesce plumbing (T17, DQ16,
// docs/hash-storage.md 22.1), plus the dqvn-node-remote tool that drives it.
//
// The tests are black-box: each spawns the built node with a private
// configuration home and a store root of its own, waits for the control
// channel to be installed, and then either sends a request through
// Platform::request_control() (the same interface the tool uses) or runs the
// tool itself.  What they check is the channel's end-to-end behavior: the
// request and response shapes, the refusals for a malformed request, the
// export/resume handshake and the timeout that is its safety net, the endpoint
// the node installs (its permission and its removal at shutdown), and the
// tool's exit codes and output.
//
// The store's part of the channel is wired for `info` and `verify` (T27, T16c):
// `info` reports the store's format, geometry, counts and space state, and
// `verify` is the read-only consistency check of 8.4.  The export/resume pair
// stops the store, releasing writer.lock, and starts it again, so the tests
// probe the lock itself as well as the reply; `export PATH` on the remote tool
// copies a consistent snapshot and resumes in one command.  The offline
// commands `import` and `restore` belong to the standalone dqvn-node-store tool
// (T42) and are covered in StoreToolSuite below; `compact` and `evict` remain
// out of M5 and are refused.

#include "test_node_common.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include <Base64.h>
#include <Config.h>
#include <HashTree.h>
#include <Platform.h>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    // The exit codes dqvn-node-remote uses: 0 when the node carried the
    // command out, 1 when it refused or the channel could not be reached.
    constexpr int kToolOk = 0;
    constexpr int kToolRefused = 1;

    // Send one request line to the control channel of the node running on
    // `root` and return its parsed reply.  Throws (from request_control) when
    // no node is listening, and on a reply that is not a JSON object.
    nlohmann::json
    control_request(const std::string& root, const std::string& request)
    {
        const std::string reply =
            dqvn::Platform::instance().request_control(root, request, 5000);
        return nlohmann::json::parse(reply);
    }

    // A request line for `cmd`, with `params` beside it, exactly as the tool
    // builds one.  Returned without a trailing newline: the platform's
    // exchange adds it.
    std::string
    request_line(const std::string& cmd,
                 const nlohmann::json& params = nlohmann::json::object())
    {
        nlohmann::json request = params;
        request["protocol"] = 1;
        request["cmd"] = cmd;
        return request.dump();
    }

    // Write the control-channel configuration into `home` and return its path.
    // The store root is `home` itself: it is a private temporary directory that
    // nothing else in the test uses, so the endpoint the node installs there
    // (<root>/control.sock) and the submission store it opens there (T16b) are
    // the only things a run leaves in it, and the tests need no other path.
    // `store_min_free_mib` is node.storeMinFreeMiB for the run; 0, the default,
    // disables the free-space guard, so a control-channel test does not depend
    // on how full the test host's filesystem is.
    std::string
    write_control_config(const TempConfigHome& home,
                         int quiesce_timeout_sec,
                         int store_min_free_mib = 0)
    {
        const std::string config_path = home.path() + "/control-config.jsonc";
        write_file(config_path,
                   store_control_config_text(home.path(), quiesce_timeout_sec,
                                             store_min_free_mib));
        return config_path;
    }

    // The node's arguments for a control-channel test: a private config home
    // (passed by the caller), an explicit configuration file, foreground
    // console logging so the test can wait for startup lines, no discovery so
    // nothing reaches the network, and the shared test port.
    std::vector<std::string>
    node_args(const std::string& config_path)
    {
        return {"--config", config_path, "--foreground", "--logstderr",
                "--no-discovery", "--listenPort", std::to_string(kTestPort)};
    }

    // Start a node for a control-channel test and wait until its control
    // channel is installed.  `home` must outlive the returned process.
    NodeProcess
    start_node(const TempConfigHome& home,
               const std::string& config_path,
               const std::map<std::string, std::string>& extra_env = {})
    {
        NodeProcess proc =
            spawn_node_with_config_home(node_args(config_path), home.path(), extra_env);
        CPPUNIT_ASSERT(proc.wait_for_output("control channel listening at", 3000));
        return proc;
    }

    // Write a bucket file the running node's table does not describe, under the
    // store root at `store_root` (the root the control-channel configuration
    // points the node at).  The file is well formed -- header and all -- so a
    // reader accepts it: what disagrees is its committed length against the
    // baseline the table holds for a bucket it believes empty, which is the
    // damage a deep verify exists to find (8.3, 8.4 invariant 1).  It is
    // written while the node runs on purpose: a start would reconcile the file
    // into the table instead of reporting it.
    void
    plant_bucket_file(const std::string& store_root, std::uint16_t bucket)
    {
        static const char kDigits[] = "0123456789abcdef";
        std::string hex;
        for (int shift = 12; shift >= 0; shift -= 4)
            hex.push_back(kDigits[(bucket >> shift) & 0x0f]);

        const std::filesystem::path dir = std::filesystem::path(store_root) / "buckets" /
                                          std::string(1, hex[0]) / std::string(1, hex[1]) /
                                          std::string(1, hex[2]);
        std::filesystem::create_directories(dir);

        nlohmann::json header{{"bk", hex}, {"v", 1}, {"n", 0}};
        header["d"] = dqvn::Base64::encode_std_padded(std::vector<std::uint8_t>(32, 0));
        header["s"] = dqvn::Base64::encode_std_padded(std::vector<std::uint8_t>(8, 0));
        write_file((dir / (std::string(1, hex[3]) + ".dqvn")).string(),
                   header.dump() + "\n");
    }

    // Whether the store's writer.lock is available to another process.  The
    // node takes it for as long as its store is active and releases it while
    // quiesced for an export (docs/hash-storage.md 19.1, 22.1), so this probes
    // the state the export handshake produces rather than trusting a reply.
    bool
    writer_lock_is_free(const std::string& root)
    {
        std::unique_ptr<dqvn::PlatformFile> lock =
            dqvn::Platform::instance().open_for_append(root + "/writer.lock");
        const bool free = lock->try_lock();
        if (free)
            lock->unlock();
        return free;
    }

    // The synthetic entry helpers below are the ones the store's own tests use
    // (lib/tests/test_hash_tree_ops.cpp): a submission payload with the same
    // base64 fields a real one carries, wrapped in a signed core with the same
    // field set.  The store never verifies a signature, so the callsign
    // signature and the ciphertext are opaque bytes here.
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
    signed_core_of(const nlohmann::json& payload,
                   std::uint64_t issued_at,
                   const std::string& msg_id)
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
            issued_at, msg_id);
        entry.entry_id = dqvn::HashTree::entry_id(
            match_hash, revision, fingerprint, keypart, signature);
        return entry;
    }

    // Put one entry in the store at `root` and return its match hash.  The
    // store is opened with the node's own configuration and closed without a
    // checkpoint, so the entry is staged in journal.dqvn: that is the state a
    // clean shutdown has to turn into a checkpoint.
    dqvn::Hash256
    seed_store(const std::string& root, const std::string& config_path)
    {
        const dqvn::config::Config cfg(config_path);
        std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(root, cfg);
        const dqvn::Hash256 hash = hash_in_bucket(0xa12f, 0x41);
        const dqvn::Entry entry = make_entry(hash,
                                             value_with_tag(0x40, 0x42),
                                             value_with_tag(0x20, 0x43),
                                             signature_with_tag(0x44),
                                             0,
                                             1765000000,
                                             "msg-seed-1");
        dqvn::HashTree::InsertOutcome outcome;
        store->insert_or_append(entry, outcome);
        if (outcome.kind != dqvn::HashTree::InsertOutcome::kNewHash)
            throw std::runtime_error("test: the seeded entry was not stored");
        return hash;
    }

    std::uint64_t
    file_size_bytes(const std::string& path)
    {
        std::error_code ec;
        const std::uintmax_t size = std::filesystem::file_size(path, ec);
        return ec ? 0 : static_cast<std::uint64_t>(size);
    }
}

// ---------------------------------------------------------------------------
// StoreControlSuite: the channel's protocol and the quiesce handshake
// ---------------------------------------------------------------------------
class StoreControlSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(StoreControlSuite);
    CPPUNIT_TEST(testExportResumeRoundTrip);
    CPPUNIT_TEST(testExportReleasesAndResumeReacquiresTheLock);
    CPPUNIT_TEST(testResumeRefusedWhileTheLockIsHeld);
    CPPUNIT_TEST(testInfoReportsTheStore);
    CPPUNIT_TEST(testDiagnosticsReportTheStore);
    CPPUNIT_TEST(testVerifyIsServedByTheStore);
    CPPUNIT_TEST(testUnwiredStoreCommandsRefused);
    CPPUNIT_TEST(testQuiesceRefusesMutatingCommands);
    CPPUNIT_TEST(testQuiesceTimeoutResumes);
    CPPUNIT_TEST(testMalformedRequestsRefused);
    CPPUNIT_TEST(testEndpointOwnerOnlyAndRemovedOnStop);
    CPPUNIT_TEST(testNonSocketEndpointRefusedAtStartup);
    CPPUNIT_TEST_SUITE_END();

public:
    void testExportResumeRoundTrip()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        // An export stops the store and answers with the state, which is the
        // readiness signal the operator's copy waits for.
        const nlohmann::json exported =
            control_request(home.path(), request_line("export"));
        CPPUNIT_ASSERT_EQUAL(true, exported.at("ok").get<bool>());
        CPPUNIT_ASSERT_EQUAL(std::string("quiesced"),
                             exported.at("state").get<std::string>());

        // A second export while the first is still in effect asks for a state
        // the store is already in, so it succeeds and does not extend the
        // deadline.
        const nlohmann::json again =
            control_request(home.path(), request_line("export"));
        CPPUNIT_ASSERT_EQUAL(true, again.at("ok").get<bool>());
        CPPUNIT_ASSERT_EQUAL(std::string("quiesced"),
                             again.at("state").get<std::string>());

        // Resume starts it again, and a resume with nothing to resume is still
        // a success: the state the caller asked for is the state it is in.
        const nlohmann::json resumed =
            control_request(home.path(), request_line("resume"));
        CPPUNIT_ASSERT_EQUAL(true, resumed.at("ok").get<bool>());
        CPPUNIT_ASSERT_EQUAL(std::string("active"),
                             resumed.at("state").get<std::string>());
        const nlohmann::json resumed_again =
            control_request(home.path(), request_line("resume"));
        CPPUNIT_ASSERT_EQUAL(true, resumed_again.at("ok").get<bool>());

        proc.stop();
    }

    // 22.1: the export releases writer.lock and the resume takes it back.  The
    // probe is the lock itself rather than the reply, so a store that reported
    // "quiesced" without stopping would fail here.
    void testExportReleasesAndResumeReacquiresTheLock()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        CPPUNIT_ASSERT_MESSAGE("the node's store holds writer.lock while it is active",
                               !writer_lock_is_free(home.path()));

        const nlohmann::json exported =
            control_request(home.path(), request_line("export"));
        CPPUNIT_ASSERT_EQUAL(true, exported.at("ok").get<bool>());
        CPPUNIT_ASSERT_MESSAGE("an export must release writer.lock for the copy",
                               writer_lock_is_free(home.path()));
        const nlohmann::json stopped_info =
            control_request(home.path(), request_line("info"));
        CPPUNIT_ASSERT_EQUAL(true, stopped_info.at("result").at("quiesced").get<bool>());
        // A read-only command served while stopped says so in the log, which is
        // what explains a deadline that was late behind a long command (22.1).
        CPPUNIT_ASSERT_MESSAGE("serving a command while quiesced must be visible in the log",
                               proc.wait_for_output("while the store is quiesced", 3000));

        const nlohmann::json resumed =
            control_request(home.path(), request_line("resume"));
        CPPUNIT_ASSERT_EQUAL(true, resumed.at("ok").get<bool>());
        CPPUNIT_ASSERT_MESSAGE("a resume must take writer.lock back",
                               !writer_lock_is_free(home.path()));
        const nlohmann::json active_info =
            control_request(home.path(), request_line("info"));
        CPPUNIT_ASSERT_EQUAL(false, active_info.at("result").at("quiesced").get<bool>());

        proc.stop();
    }

    // 22.1: a resume that cannot take writer.lock leaves the store quiesced
    // and tells the operator why, rather than reporting an active store that
    // cannot write.
    void testResumeRefusedWhileTheLockIsHeld()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        const nlohmann::json exported =
            control_request(home.path(), request_line("export"));
        CPPUNIT_ASSERT_EQUAL(true, exported.at("ok").get<bool>());

        std::unique_ptr<dqvn::PlatformFile> held =
            dqvn::Platform::instance().open_for_append(home.path() + "/writer.lock");
        CPPUNIT_ASSERT(held->try_lock());

        const nlohmann::json refused =
            control_request(home.path(), request_line("resume"));
        CPPUNIT_ASSERT_MESSAGE("a resume without the lock must be refused",
                               !refused.at("ok").get<bool>());
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_INTERNAL),
                             refused.at("errorNum").get<int>());
        const nlohmann::json still_stopped =
            control_request(home.path(), request_line("info"));
        CPPUNIT_ASSERT_MESSAGE("the store must stay quiesced after a failed resume",
                               still_stopped.at("result").at("quiesced").get<bool>());

        held->unlock();
        held.reset();
        const nlohmann::json resumed =
            control_request(home.path(), request_line("resume"));
        CPPUNIT_ASSERT_EQUAL(true, resumed.at("ok").get<bool>());
        const nlohmann::json active_info =
            control_request(home.path(), request_line("info"));
        CPPUNIT_ASSERT_EQUAL(false, active_info.at("result").at("quiesced").get<bool>());

        proc.stop();
    }

    // `info` reports the store's format, geometry, counts and space state from
    // the in-memory table (T27).  The shard depth is derivable from the mask,
    // so it is not repeated as a field.
    void testInfoReportsTheStore()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        const nlohmann::json reply =
            control_request(home.path(), request_line("info"));
        CPPUNIT_ASSERT_EQUAL(true, reply.at("ok").get<bool>());
        const nlohmann::json& info = reply.at("result");

        CPPUNIT_ASSERT(!info.at("root").get<std::string>().empty());
        CPPUNIT_ASSERT_EQUAL(0, info.at("shardBitmask").get<int>());
        CPPUNIT_ASSERT_EQUAL(0, info.at("shardValue").get<int>());
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned>(dqvn::HashTree::kFormatVersion),
                             info.at("formatVersion").get<unsigned>());
        CPPUNIT_ASSERT_EQUAL(static_cast<unsigned>(dqvn::HashTree::kDepth),
                             info.at("depth").get<unsigned>());
        CPPUNIT_ASSERT_EQUAL(dqvn::HashTree::kBucketCount,
                             info.at("bucketCount").get<std::uint32_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), info.at("records").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0),
                             info.at("bucketsWithRecords").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), info.at("bucketBytes").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint32_t(0),
                             info.at("maxBucketEntries").get<std::uint32_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint32_t(0),
                             info.at("maxBucketBytes").get<std::uint32_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), info.at("journalBytes").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0), info.at("epoch").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), info.at("repairedTails").get<std::uint32_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint32_t(0),
                             info.at("repairedJournals").get<std::uint32_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint32_t(0), info.at("damagedBuckets").get<std::uint32_t>());
        CPPUNIT_ASSERT_EQUAL(std::string("ok"),
                             info.at("spaceState").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(false, info.at("quiesced").get<bool>());
        CPPUNIT_ASSERT_MESSAGE("rootDepth is derivable from shardBitmask and is not reported",
                               !info.contains("rootDepth"));
        // The sizes are the last space check's, and even an empty store has a
        // metadata file and a checkpoint on disk.
        CPPUNIT_ASSERT(info.at("storeBytes").get<std::uint64_t>() > 0);
        CPPUNIT_ASSERT(info.contains("freeBytes"));
        CPPUNIT_ASSERT(info.contains("minFreeBytes"));
        CPPUNIT_ASSERT(info.contains("maxStoreBytes"));

        proc.stop();
    }

    // 17: the operator's diagnostic dump carries the store's numbers, which is
    // what T27 adds to it.  The dump is requested through the platform, so the
    // same test works for the POSIX signal and the Windows named event.
    void testDiagnosticsReportTheStore()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        CPPUNIT_ASSERT(dqvn::Platform::instance().request_diagnostic_dump(proc.pid()));
        CPPUNIT_ASSERT(proc.wait_for_output("diag: store ", 5000));
        CPPUNIT_ASSERT_MESSAGE("the dump must report the record and bucket counts",
                               proc.output_contains("diag: store ") &&
                                   proc.output_contains("0 records in 0 buckets"));
        CPPUNIT_ASSERT_MESSAGE("the dump must report the journal and epoch",
                               proc.output_contains("diag: store journal 0 bytes, epoch 0"));
        CPPUNIT_ASSERT_MESSAGE("the dump must report the space state",
                               proc.output_contains("diag: store space ok:"));

        proc.stop();
    }

    // The store's read-only verify is wired to the channel: an empty store is
    // clean, the shallow check reads no bucket file, and the deep one examines
    // every bucket of the tree (8.4, 17).
    void testVerifyIsServedByTheStore()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        const nlohmann::json shallow =
            control_request(home.path(), request_line("verify"));
        CPPUNIT_ASSERT_EQUAL(true, shallow.at("ok").get<bool>());
        const nlohmann::json& shallow_result = shallow.at("result");
        CPPUNIT_ASSERT_EQUAL(true, shallow_result.at("clean").get<bool>());
        CPPUNIT_ASSERT_EQUAL(false, shallow_result.at("deep").get<bool>());
        CPPUNIT_ASSERT_EQUAL(true, shallow_result.at("interiorConsistent").get<bool>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0),
                             shallow_result.at("records").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                             shallow_result.at("damagedBuckets").size());
        // Only a deep check examines buckets, so the shallow reply carries none
        // of the bucket counts.
        CPPUNIT_ASSERT(!shallow_result.contains("bucketsChecked"));
        CPPUNIT_ASSERT(!shallow_result.contains("tornTails"));

        const nlohmann::json deep =
            control_request(home.path(), request_line("verify", {{"deep", true}}));
        CPPUNIT_ASSERT_EQUAL(true, deep.at("ok").get<bool>());
        const nlohmann::json& deep_result = deep.at("result");
        CPPUNIT_ASSERT_EQUAL(true, deep_result.at("clean").get<bool>());
        CPPUNIT_ASSERT_EQUAL(true, deep_result.at("deep").get<bool>());
        CPPUNIT_ASSERT_EQUAL(true, deep_result.at("interiorConsistent").get<bool>());
        // The whole tree is one shard here, so every bucket is examined and none
        // has a file.
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(65536),
                             deep_result.at("bucketsChecked").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0),
                             deep_result.at("bucketsRead").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(0),
                             deep_result.at("tornTails").get<std::uint64_t>());

        // A verify reports how long it held the io thread, which is what says
        // how long the quiesce deadline and every other handler waited (22.1).
        CPPUNIT_ASSERT_MESSAGE("a verify must log how long it took",
                               proc.wait_for_output("damaged buckets found, took ", 3000));

        proc.stop();
    }

    // The commands the store does not serve yet are refused by the service with
    // ERR_INTERNAL and a message naming the task that owns them: `compact` is
    // T42's, and `evict` is M8/M14.  The channel answers them rather than
    // leaving the operator with no reply.
    void testUnwiredStoreCommandsRefused()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        const std::vector<std::pair<std::string, nlohmann::json>> commands{
            {"compact", {{"buckets", {0, 65535}}}},
            {"evict", {{"olderThanDays", 30}}},
        };
        for (const auto& entry : commands) {
            const std::string request = request_line(entry.first, entry.second);
            const nlohmann::json reply = control_request(home.path(), request);
            CPPUNIT_ASSERT_MESSAGE("expected a refusal for " + request,
                                   !reply.at("ok").get<bool>());
            CPPUNIT_ASSERT_EQUAL_MESSAGE("expected ERR_INTERNAL for " + request,
                                         static_cast<int>(dqvn::ERR_INTERNAL),
                                         reply.at("errorNum").get<int>());
            CPPUNIT_ASSERT(!reply.at("errorMsg").get<std::string>().empty());
        }

        proc.stop();
    }

    void testQuiesceRefusesMutatingCommands()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        (void)control_request(home.path(), request_line("export"));

        // While the store is stopped for an export, a command that would touch
        // it is answered ERR_STORE_PAUSED -- the same answer a submission gets
        // -- so the operator's copy is not raced by another command.
        const std::vector<std::pair<std::string, nlohmann::json>> paused_commands{
            {"compact", {{"buckets", {1}}}},
            {"evict", {{"olderThanDays", 30}}},
        };
        for (const auto& entry : paused_commands) {
            const nlohmann::json reply =
                control_request(home.path(), request_line(entry.first, entry.second));
            CPPUNIT_ASSERT_MESSAGE("expected a refusal for " + entry.first,
                                   !reply.at("ok").get<bool>());
            CPPUNIT_ASSERT_EQUAL_MESSAGE("expected ERR_STORE_PAUSED for " + entry.first,
                                         static_cast<int>(dqvn::ERR_STORE_PAUSED),
                                         reply.at("errorNum").get<int>());
        }

        // The read-only commands are still served: they do not touch the
        // mutator or writer.lock, and an operator checking the store during an
        // export gets an answer rather than ERR_STORE_PAUSED.  The store's
        // consistency check is one of them (17).
        const nlohmann::json verified =
            control_request(home.path(), request_line("verify"));
        CPPUNIT_ASSERT_EQUAL(true, verified.at("ok").get<bool>());
        CPPUNIT_ASSERT_EQUAL(true, verified.at("result").at("clean").get<bool>());

        (void)control_request(home.path(), request_line("resume"));

        // With the store running again the mutating commands reach the store
        // rather than being paused out; compact is still T42's, so the refusal
        // is now the store's own.
        const nlohmann::json compacted =
            control_request(home.path(), request_line("compact", {{"buckets", {1}}}));
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_INTERNAL),
                             compacted.at("errorNum").get<int>());

        proc.stop();
    }

    void testQuiesceTimeoutResumes()
    {
        TempConfigHome home;
        // A one-second safety net, so the test does not wait out the real
        // default.  The timeout is armed when the export stops the store.
        const std::string config_path = write_control_config(home, 1);
        NodeProcess proc = start_node(home, config_path);

        const nlohmann::json exported =
            control_request(home.path(), request_line("export"));
        CPPUNIT_ASSERT_EQUAL(std::string("quiesced"),
                             exported.at("state").get<std::string>());

        // The operator's tool is gone and no resume is coming: the deadline
        // starts the store again, and logs that it did.
        CPPUNIT_ASSERT(proc.wait_for_output(
            "the export did not complete", 5000));

        // The store is running again, so the mutating command is no longer
        // answered ERR_STORE_PAUSED.
        const nlohmann::json compacted =
            control_request(home.path(), request_line("compact"));
        CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_INTERNAL),
                             compacted.at("errorNum").get<int>());

        proc.stop();
    }

    void testMalformedRequestsRefused()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        struct Case
        {
            std::string request;
            int expected_error;
            const char* why;
        };
        const std::vector<Case> cases{
            {"not json at all", dqvn::ERR_BAD_FRAME, "not JSON"},
            {"[1,2,3]", dqvn::ERR_BAD_FRAME, "not a JSON object"},
            {"{\"cmd\":\"info\"}", dqvn::ERR_MISSING_HEADER_FIELD,
             "protocol absent"},
            {"{\"protocol\":1}", dqvn::ERR_MISSING_HEADER_FIELD, "cmd absent"},
            {"{\"protocol\":1,\"cmd\":\"bogus\"}", dqvn::ERR_UNKNOWN_MSG_TYPE,
             "unknown command"},
            {"{\"protocol\":2,\"cmd\":\"info\"}", dqvn::ERR_BAD_FIELD,
             "unsupported protocol version"},
            {"{\"protocol\":\"1\",\"cmd\":\"info\"}", dqvn::ERR_BAD_FIELD,
             "protocol of the wrong type"},
            {"{\"protocol\":1,\"cmd\":\"info\",\"deep\":true}", dqvn::ERR_BAD_FIELD,
             "parameter the command does not take"},
            {"{\"protocol\":1,\"cmd\":\"verify\",\"deep\":\"yes\"}", dqvn::ERR_BAD_FIELD,
             "parameter of the wrong type"},
            {"{\"protocol\":1,\"cmd\":\"compact\",\"buckets\":70000}", dqvn::ERR_BAD_FIELD,
             "buckets that is not an array"},
            {"{\"protocol\":1,\"cmd\":\"compact\",\"buckets\":[70000]}", dqvn::ERR_BAD_FIELD,
             "bucket id out of range"},
            {"{\"protocol\":1,\"cmd\":\"evict\"}", dqvn::ERR_MISSING_HEADER_FIELD,
             "missing olderThanDays"},
            {"{\"protocol\":1,\"cmd\":\"evict\",\"olderThanDays\":0}", dqvn::ERR_BAD_FIELD,
             "non-positive olderThanDays"},
        };

        for (const Case& c : cases) {
            const nlohmann::json reply = control_request(home.path(), c.request);
            CPPUNIT_ASSERT_MESSAGE(std::string("expected a refusal for ") + c.why,
                                   !reply.at("ok").get<bool>());
            CPPUNIT_ASSERT_EQUAL_MESSAGE(std::string("error number for ") + c.why,
                                         c.expected_error,
                                         reply.at("errorNum").get<int>());
            CPPUNIT_ASSERT_MESSAGE(std::string("expected a message for ") + c.why,
                                   !reply.at("errorMsg").get<std::string>().empty());
            // A refused request does not take the channel down with it: the
            // next command is answered normally.
            const nlohmann::json after =
                control_request(home.path(), request_line("resume"));
            CPPUNIT_ASSERT_EQUAL(true, after.at("ok").get<bool>());
        }

        proc.stop();
    }

    void testEndpointOwnerOnlyAndRemovedOnStop()
    {
        if (!dqvn_test::has_posix_file_modes()) {
            dqvn_test::skip("the control endpoint is not a file on this platform");
            return;
        }

        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        // The endpoint is where the platform derives it from the store root --
        // a socket file inside the root for an ordinary one, or a short
        // derived name in /tmp when the root is too deep for a Unix socket
        // path, which the platform's own tests cover -- and 0600 is what
        // refuses a second user: the permission is the authentication, so
        // nothing in a request is trusted beyond what it already allows.
        const std::string endpoint =
            dqvn::Platform::instance().control_channel_name(home.path());
        CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(endpoint));

        proc.stop();

        // The endpoint goes away with the node rather than being left for the
        // next start to trip over, and a client that finds nothing there says
        // so instead of waiting.
        CPPUNIT_ASSERT(!std::filesystem::exists(endpoint));
        CPPUNIT_ASSERT_THROW(
            dqvn::Platform::instance().request_control(home.path(),
                                                       request_line("info"),
                                                       2000),
            std::runtime_error);
    }

    void testNonSocketEndpointRefusedAtStartup()
    {
        if (!dqvn_test::has_posix_file_modes()) {
            dqvn_test::skip("the control endpoint is not a file on this platform");
            return;
        }

        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        // Somebody's file where the endpoint belongs.  The platform decides
        // where that is -- inside the store root for an ordinary one, in /tmp
        // for a root too deep for a Unix socket path -- so the file is planted
        // at the derived name and the node must refuse to start: it may not
        // serve without its operator surface, and it may not delete a file it
        // did not create to make room.
        const std::string endpoint =
            dqvn::Platform::instance().control_channel_name(home.path());
        write_file(endpoint, "not a socket\n");

        const CommandResult r =
            run_node_with_config_home(node_args(config_path), home.path());
        CPPUNIT_ASSERT_EQUAL(EXIT_FAILURE, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE("the failure must name the control channel",
                               contains(r.err, "control channel"));
        CPPUNIT_ASSERT_MESSAGE("the failure must name the path it refused",
                               contains(r.err, endpoint));
        // The file it refused to remove is still there.  It is removed here by
        // the test: when the root is deep the endpoint is outside the temp
        // home, so nothing else would clean it up.
        CPPUNIT_ASSERT_EQUAL(std::string("not a socket\n"), read_file(endpoint));
        CPPUNIT_ASSERT(std::filesystem::remove(endpoint));
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(StoreControlSuite);

// ---------------------------------------------------------------------------
// RemoteToolSuite: dqvn-node-remote
// ---------------------------------------------------------------------------
// The tool is the operator's half of the channel: it builds the request from
// its arguments, sends it through Platform::request_control(), prints the
// reply, and reports the node's answer in its exit code.
class RemoteToolSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(RemoteToolSuite);
    CPPUNIT_TEST(testHelpListsCommands);
    CPPUNIT_TEST(testVersionOption);
    CPPUNIT_TEST(testExportAndResumeAgainstLiveNode);
    CPPUNIT_TEST(testExportSnapshotToPath);
    CPPUNIT_TEST(testExportRefusesNonEmptyDestination);
    CPPUNIT_TEST(testVerifyAgainstLiveNode);
    CPPUNIT_TEST(testVerifyReportsADamagedBucket);
    CPPUNIT_TEST(testRefusalReportedAndFails);
    CPPUNIT_TEST(testRootFromDefaultConfiguration);
    CPPUNIT_TEST(testUnknownCommandAndForeignOptionRefused);
    CPPUNIT_TEST(testNoNodeReportsFailure);
    CPPUNIT_TEST_SUITE_END();

public:
    void testHelpListsCommands()
    {
        const CommandResult r = run_remote({"--help"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "Usage: dqvn-node-remote"));
        for (const char* cmd : {"info", "verify", "export", "resume"})
            CPPUNIT_ASSERT_MESSAGE(std::string("help omits ") + cmd, contains(r.out, cmd));
        CPPUNIT_ASSERT_MESSAGE("help should point at the offline store tool",
                               contains(r.out, "dqvn-node-store"));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testVersionOption()
    {
        const CommandResult r = run_remote({"--version"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "dqvn-node-remote"));
        CPPUNIT_ASSERT(contains(r.out, "external libraries:"));
        CPPUNIT_ASSERT(contains(r.out, "zlib: compiled against "));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testExportAndResumeAgainstLiveNode()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        // The tool finds the endpoint from the same configuration file the
        // node loaded, so an operator names no root at all.
        const CommandResult exported =
            run_remote({"--config", config_path, "export"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, exported.exit_code);
        CPPUNIT_ASSERT(contains(exported.out, "\"ok\":true"));
        CPPUNIT_ASSERT(contains(exported.out, "\"state\":\"quiesced\""));

        const CommandResult resumed =
            run_remote({"--config", config_path, "resume"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, resumed.exit_code);
        CPPUNIT_ASSERT(contains(resumed.out, "\"state\":\"active\""));

        proc.stop();
    }

    // `export PATH` drives the quiesce/copy/resume handshake in one command:
    // the snapshot is a complete store root with the committed records, and
    // the node is active again when the tool returns.
    void testExportSnapshotToPath()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        const dqvn::Hash256 seeded = seed_store(home.path(), config_path);
        NodeProcess proc = start_node(home, config_path);

        dqvn_test::TempDir scratch("dqvn-export-");
        const std::string dest = (scratch.path() / "snapshot").string();
        const CommandResult r = run_remote({"--config", config_path, "export", dest});
        CPPUNIT_ASSERT_EQUAL_MESSAGE("export failed: " + r.err, kToolOk, r.exit_code);
        const nlohmann::json out = nlohmann::json::parse(r.out);
        CPPUNIT_ASSERT_EQUAL(true, out.at("ok").get<bool>());
        CPPUNIT_ASSERT_EQUAL(std::string("active"), out.at("state").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(dest, out.at("path").get<std::string>());
        CPPUNIT_ASSERT(out.at("files").get<std::uint64_t>() >= 3);
        CPPUNIT_ASSERT(out.at("bytes").get<std::uint64_t>() > 0);
        CPPUNIT_ASSERT(r.err.empty());

        // The node resumed after the copy.
        const nlohmann::json info = control_request(home.path(), request_line("info"));
        CPPUNIT_ASSERT_EQUAL(true, info.at("ok").get<bool>());
        CPPUNIT_ASSERT_EQUAL(false, info.at("result").at("quiesced").get<bool>());

        // The snapshot is a store root: the metadata, checkpoint and bucket
        // file are there, and the runtime/derived files are not copied.
        const std::filesystem::path snapshot(dest);
        CPPUNIT_ASSERT(std::filesystem::exists(snapshot / "meta.dqvn"));
        CPPUNIT_ASSERT(std::filesystem::exists(snapshot / "nodes.dqvn"));
        CPPUNIT_ASSERT(std::filesystem::exists(snapshot / "buckets" / "a" / "1" / "2"
                                               / "f.dqvn"));
        CPPUNIT_ASSERT(!std::filesystem::exists(snapshot / "journal.dqvn"));
        CPPUNIT_ASSERT(!std::filesystem::exists(snapshot / "control.sock"));
        CPPUNIT_ASSERT_MESSAGE("the export snapshot must not keep tmp/",
                               !std::filesystem::exists(snapshot / "tmp"));
        CPPUNIT_ASSERT_MESSAGE("the export snapshot must not keep writer.lock",
                               !std::filesystem::exists(snapshot / "writer.lock"));
        std::vector<std::string> root_entries;
        for (const auto& entry : std::filesystem::directory_iterator(snapshot))
            root_entries.push_back(entry.path().filename().string());
        std::sort(root_entries.begin(), root_entries.end());
        CPPUNIT_ASSERT_EQUAL(3, static_cast<int>(root_entries.size()));
        CPPUNIT_ASSERT_EQUAL(std::string("buckets"), root_entries[0]);
        CPPUNIT_ASSERT_EQUAL(std::string("meta.dqvn"), root_entries[1]);
        CPPUNIT_ASSERT_EQUAL(std::string("nodes.dqvn"), root_entries[2]);

        // The copied root opens as a store and holds the committed record.
        const dqvn::config::Config cfg(config_path);
        std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(dest, cfg);
        const dqvn::HashTree::LookupResult found = store->lookup(seeded);
        CPPUNIT_ASSERT(found.found);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
        CPPUNIT_ASSERT(store->verify(false).clean());
        store.reset();

        proc.stop();
    }

    // A bad destination is refused before the node is quiesced, so the store
    // keeps running and an existing directory is never written over.
    void testExportRefusesNonEmptyDestination()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        dqvn_test::TempDir scratch("dqvn-export-");
        const std::string dest = (scratch.path() / "occupied").string();
        std::filesystem::create_directories(dest);
        write_file(dest + "/keep.txt", "keep\n");

        const CommandResult r = run_remote({"--config", config_path, "export", dest});
        CPPUNIT_ASSERT_EQUAL(kToolRefused, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE("a local validation failure prints no node reply",
                               r.out.empty());
        CPPUNIT_ASSERT(contains(r.err, "not empty"));
        CPPUNIT_ASSERT_EQUAL(std::string("keep\n"), read_file(dest + "/keep.txt"));

        const nlohmann::json info = control_request(home.path(), request_line("info"));
        CPPUNIT_ASSERT_EQUAL(true, info.at("ok").get<bool>());
        CPPUNIT_ASSERT_MESSAGE("a refused export must not leave the store quiesced",
                               !info.at("result").at("quiesced").get<bool>());

        proc.stop();
    }

    // `verify` is the one store-backed command the tool carries end to end
    // today (T16c): the tool builds the request, the node's control channel
    // dispatches it to the store's own check of 8.4, and the reply is the
    // report.  The shallow form reads no bucket file, and --deep reads them all.
    void testVerifyAgainstLiveNode()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        const CommandResult shallow = run_remote({"--config", config_path, "verify"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, shallow.exit_code);
        CPPUNIT_ASSERT(contains(shallow.out, "\"ok\":true"));
        CPPUNIT_ASSERT(contains(shallow.out, "\"clean\":true"));
        CPPUNIT_ASSERT(contains(shallow.out, "\"deep\":false"));
        CPPUNIT_ASSERT(shallow.err.empty());

        const CommandResult deep =
            run_remote({"--config", config_path, "verify", "--deep"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, deep.exit_code);
        CPPUNIT_ASSERT(contains(deep.out, "\"clean\":true"));
        CPPUNIT_ASSERT(contains(deep.out, "\"deep\":true"));
        // Every bucket of an unsharded store is examined by the deep check.
        CPPUNIT_ASSERT(contains(deep.out, "\"bucketsChecked\":65536"));

        proc.stop();
    }

    // The whole point of --deep: a bucket file the node's table does not
    // describe is damage, reported by name and reason.  The shallow check reads
    // no file and calls the same store clean, which is the difference between
    // the two forms (8.4).
    void testVerifyReportsADamagedBucket()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);
        plant_bucket_file(home.path(), 0x0022);

        const CommandResult shallow = run_remote({"--config", config_path, "verify"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, shallow.exit_code);
        CPPUNIT_ASSERT_MESSAGE("a shallow verify reads no bucket file",
                               contains(shallow.out, "\"clean\":true"));

        const CommandResult deep =
            run_remote({"--config", config_path, "verify", "--deep"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, deep.exit_code);
        CPPUNIT_ASSERT(contains(deep.out, "\"clean\":false"));
        CPPUNIT_ASSERT(contains(deep.out, "\"bucket\":\"0022\""));
        CPPUNIT_ASSERT_MESSAGE("the report must say what is wrong with the bucket",
                               contains(deep.out, "\"problem\":"));

        proc.stop();
    }

    void testRefusalReportedAndFails()
    {
        TempConfigHome home;
        const std::string config_path = write_control_config(home, 600);
        NodeProcess proc = start_node(home, config_path);

        // A resume while another process holds writer.lock is refused by the
        // node: the reply is printed for a script, the reason is printed for a
        // person, and the exit code says the command did not happen.
        const nlohmann::json exported =
            control_request(home.path(), request_line("export"));
        CPPUNIT_ASSERT_EQUAL(true, exported.at("ok").get<bool>());
        std::unique_ptr<dqvn::PlatformFile> held =
            dqvn::Platform::instance().open_for_append(home.path() + "/writer.lock");
        CPPUNIT_ASSERT(held->try_lock());

        const CommandResult refused =
            run_remote({"--config", config_path, "resume"});
        CPPUNIT_ASSERT_EQUAL(kToolRefused, refused.exit_code);
        CPPUNIT_ASSERT_MESSAGE("the reply must be printed",
                               contains(refused.out, "\"ok\":false"));
        CPPUNIT_ASSERT_MESSAGE("the refusal must name the error number",
                               contains(refused.out,
                                        "\"errorNum\":" + std::to_string(dqvn::ERR_INTERNAL)));
        CPPUNIT_ASSERT(contains(refused.err, "error:"));

        held->unlock();
        held.reset();
        const nlohmann::json resumed =
            control_request(home.path(), request_line("resume"));
        CPPUNIT_ASSERT_EQUAL(true, resumed.at("ok").get<bool>());
        proc.stop();
    }

    void testRootFromDefaultConfiguration()
    {
        TempConfigHome home;
        // The operator's plain invocation names no root and no config file, so
        // the tool reads the default one: <config dir>/config.jsonc, which is
        // where the node it is talking to read its own settings from.
        const std::string config_dir = home.path();
        const std::string config_path = config_dir + "/config.jsonc";
        std::filesystem::create_directories(config_dir);
        write_file(config_path, store_control_config_text(home.path(), 600));
        NodeProcess proc = start_node(home, config_path);

        const CommandResult routed =
            run_remote({"export"}, {{"DQVN_CONFIG_HOME", home.path()}});
        CPPUNIT_ASSERT_EQUAL(kToolOk, routed.exit_code);
        CPPUNIT_ASSERT(contains(routed.out, "\"state\":\"quiesced\""));

        proc.stop();
    }

    void testUnknownCommandAndForeignOptionRefused()
    {
        // Both are refused before the configuration is loaded, so these runs
        // never touch the operator's config directory.
        const CommandResult unknown = run_remote({"bogus"});
        CPPUNIT_ASSERT_EQUAL(kToolRefused, unknown.exit_code);
        CPPUNIT_ASSERT(contains(unknown.err, "unknown command"));

        const CommandResult foreign = run_remote({"info", "--deep"});
        CPPUNIT_ASSERT_EQUAL(kToolRefused, foreign.exit_code);
        CPPUNIT_ASSERT(contains(foreign.err, "not valid for"));

        const CommandResult no_command = run_remote({});
        CPPUNIT_ASSERT_EQUAL(kToolRefused, no_command.exit_code);
        CPPUNIT_ASSERT(contains(no_command.err, "no command specified"));
    }

    void testNoNodeReportsFailure()
    {
        // A root with no node on it: the tool says so, naming the endpoint it
        // tried, rather than waiting out its timeout.  The endpoint is
        // whatever the platform derives from the root -- inside it for an
        // ordinary one, a short name in /tmp for one too deep for a Unix
        // socket path -- so the test asks the platform rather than assuming.
        dqvn_test::TempDir scratch("dqvn-remote-none-");
        const std::string root = scratch.path().string();
        const std::string endpoint =
            dqvn::Platform::instance().control_channel_name(root);

        const CommandResult r = run_remote({"--root", root, "info", "--timeout", "2"});
        CPPUNIT_ASSERT_EQUAL(kToolRefused, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE("the failure must name the endpoint it tried",
                               contains(r.err, endpoint));
        CPPUNIT_ASSERT(r.out.empty());
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(RemoteToolSuite);

// ---------------------------------------------------------------------------
// StoreToolSuite: dqvn-node-store, the offline and stopped-store commands
// ---------------------------------------------------------------------------
// `import` builds, repairs and verifies a root from its bucket files with no
// node on it; `restore` stages, verifies and swaps an export into the served
// root.  Both refuse a root another process holds writer.lock on.
class StoreToolSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(StoreToolSuite);
    CPPUNIT_TEST(testHelpAndVersion);
    CPPUNIT_TEST(testImportBuildsAndVerifiesInPlace);
    CPPUNIT_TEST(testImportMergesIntoNewRoot);
    CPPUNIT_TEST(testImportRefusesWhileNodeHoldsStore);
    CPPUNIT_TEST(testRestoreReplacesRoot);
    CPPUNIT_TEST(testRestoreRefusesWhileNodeRunning);
    CPPUNIT_TEST(testRestoreRefusesDamagedExportAndLeavesDestination);
    CPPUNIT_TEST_SUITE_END();

public:
    // Build a config file at `config_path` for a store rooted at `store_root`.
    static std::string
    write_tool_config(const std::string& config_path, const std::string& store_root)
    {
        write_file(config_path, store_control_config_text(store_root, 600));
        return config_path;
    }

    // Export a seeded store from a live node to `dest` and stop the node.
    static dqvn::Hash256
    export_seeded_store(const TempConfigHome& home,
                        const std::string& config_path,
                        const std::string& store_root,
                        const std::string& dest)
    {
        const dqvn::Hash256 seeded = seed_store(store_root, config_path);
        NodeProcess proc = start_node(home, config_path);
        const CommandResult r = run_remote({"--config", config_path, "export", dest});
        if (r.exit_code != kToolOk)
            throw std::runtime_error("test: export failed: " + r.err);
        proc.stop();
        return seeded;
    }

    // Put a distinct record in a store root that is not being served.
    static void
    seed_other_entry(const std::string& root, const std::string& config_path)
    {
        const dqvn::config::Config cfg(config_path);
        std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(root, cfg);
        const dqvn::Entry entry = make_entry(hash_in_bucket(0x0001, 0x51),
                                             value_with_tag(0x40, 0x52),
                                             value_with_tag(0x20, 0x53),
                                             signature_with_tag(0x54),
                                             0,
                                             1765000001,
                                             "msg-other");
        dqvn::HashTree::InsertOutcome outcome;
        store->insert_or_append(entry, outcome);
        if (outcome.kind != dqvn::HashTree::InsertOutcome::kNewHash)
            throw std::runtime_error("test: the other entry was not stored");
    }

    void testHelpAndVersion()
    {
        const CommandResult help = run_store_tool({"--help"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, help.exit_code);
        CPPUNIT_ASSERT(contains(help.out, "Usage: dqvn-node-store"));
        CPPUNIT_ASSERT(contains(help.out, "import"));
        CPPUNIT_ASSERT(contains(help.out, "restore"));
        CPPUNIT_ASSERT(help.err.empty());

        const CommandResult version = run_store_tool({"--version"});
        CPPUNIT_ASSERT_EQUAL(kToolOk, version.exit_code);
        CPPUNIT_ASSERT(contains(version.out, "dqvn-node-store"));
        CPPUNIT_ASSERT(contains(version.out, "external libraries:"));
        CPPUNIT_ASSERT(contains(version.out, "expat: compiled against "));
        CPPUNIT_ASSERT(version.err.empty());
    }

    // A raw bucket backup (no metadata or checkpoint) is rebuilt in place and
    // verified: the import command creates the derived files and reports the
    // record clean.
    void testImportBuildsAndVerifiesInPlace()
    {
        TempConfigHome home;
        const std::string config_path = write_tool_config(home.path() + "/config.jsonc",
                                                          home.path());
        dqvn_test::TempDir scratch("dqvn-import-");
        const std::string export_path = (scratch.path() / "export").string();
        const dqvn::Hash256 seeded =
            export_seeded_store(home, config_path, home.path(), export_path);

        // Leave only the authority: the bucket files.
        CPPUNIT_ASSERT(std::filesystem::remove(std::filesystem::path(export_path)
                                               / "meta.dqvn"));
        CPPUNIT_ASSERT(std::filesystem::remove(std::filesystem::path(export_path)
                                               / "nodes.dqvn"));
        CPPUNIT_ASSERT(!std::filesystem::exists(std::filesystem::path(export_path)
                                                / "nodes.dqvn"));

        const CommandResult imported =
            run_store_tool({"--config", config_path, "import", export_path},
                           {{"DQVN_CONFIG_HOME", home.path()}});
        CPPUNIT_ASSERT_EQUAL_MESSAGE("import failed: " + imported.err, kToolOk,
                                     imported.exit_code);
        // Rebuilding the table from the bucket files warns about each bucket it
        // recovers, which is the repair report the command is for; the run
        // itself succeeded.
        CPPUNIT_ASSERT_MESSAGE("import reported an error: " + imported.err,
                               !contains(imported.err, "error:"));
        const nlohmann::json out = nlohmann::json::parse(imported.out);
        CPPUNIT_ASSERT_EQUAL(true, out.at("ok").get<bool>());
        CPPUNIT_ASSERT_EQUAL(std::string("import"), out.at("command").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(export_path, out.at("root").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(true, out.at("clean").get<bool>());
        CPPUNIT_ASSERT_EQUAL(true, out.at("deep").get<bool>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), out.at("records").get<std::uint64_t>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1),
                             out.at("bucketsWithRecords").get<std::uint64_t>());
        CPPUNIT_ASSERT(std::filesystem::exists(std::filesystem::path(export_path)
                                               / "meta.dqvn"));
        CPPUNIT_ASSERT(std::filesystem::exists(std::filesystem::path(export_path)
                                               / "nodes.dqvn"));

        const dqvn::config::Config cfg(config_path);
        std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(export_path, cfg);
        const dqvn::HashTree::LookupResult found = store->lookup(seeded);
        CPPUNIT_ASSERT(found.found);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
        CPPUNIT_ASSERT(store->verify(true).clean());
    }

    // `--root DEST` makes PATH the source and DEST the new root: the records
    // are merged and the new root takes the export's shard and root hash.
    void testImportMergesIntoNewRoot()
    {
        TempConfigHome home;
        const std::string config_path = write_tool_config(home.path() + "/config.jsonc",
                                                          home.path());
        dqvn_test::TempDir scratch("dqvn-import-");
        const std::string export_path = (scratch.path() / "export").string();
        const std::string dest = (scratch.path() / "fresh").string();
        const dqvn::Hash256 seeded =
            export_seeded_store(home, config_path, home.path(), export_path);

        const CommandResult imported =
            run_store_tool({"--config", config_path, "--root", dest, "import", export_path},
                           {{"DQVN_CONFIG_HOME", home.path()}});
        CPPUNIT_ASSERT_EQUAL_MESSAGE("import --root failed: " + imported.err, kToolOk,
                                     imported.exit_code);
        const nlohmann::json out = nlohmann::json::parse(imported.out);
        CPPUNIT_ASSERT_EQUAL(true, out.at("clean").get<bool>());
        CPPUNIT_ASSERT_EQUAL(dest, out.at("root").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(export_path, out.at("source").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), out.at("records").get<std::uint64_t>());

        const dqvn::config::Config cfg(config_path);
        std::unique_ptr<dqvn::HashTree> source = dqvn::HashTree::open(export_path, cfg);
        const std::string source_root = source->root().to_hex();
        source.reset();
        std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(dest, cfg);
        CPPUNIT_ASSERT_EQUAL(source_root, store->root().to_hex());
        const dqvn::HashTree::LookupResult found = store->lookup(seeded);
        CPPUNIT_ASSERT(found.found);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
    }

    // The store's writer.lock is what says a node is running on a root; an
    // import must refuse rather than open a second store on it.
    void testImportRefusesWhileNodeHoldsStore()
    {
        TempConfigHome home;
        const std::string config_path = write_tool_config(home.path() + "/config.jsonc",
                                                          home.path());
        seed_store(home.path(), config_path);
        NodeProcess proc = start_node(home, config_path);

        const CommandResult imported =
            run_store_tool({"--config", config_path, "import", home.path()},
                           {{"DQVN_CONFIG_HOME", home.path()}});
        CPPUNIT_ASSERT_EQUAL(kToolRefused, imported.exit_code);
        CPPUNIT_ASSERT_MESSAGE("the refusal must name writer.lock: " + imported.err,
                               contains(imported.err, "writer.lock"));
        CPPUNIT_ASSERT(imported.out.empty());

        // The running node still owns the store and answers its operator.
        const nlohmann::json info = control_request(home.path(), request_line("info"));
        CPPUNIT_ASSERT_EQUAL(true, info.at("ok").get<bool>());
        proc.stop();
    }

    // A restore swaps the export into the served root, replacing the old
    // records; the staged copy is verified first and the writer.lock is free
    // again when the tool exits.
    void testRestoreReplacesRoot()
    {
        TempConfigHome home;
        const std::string config_path = home.path() + "/config.jsonc";
        const std::string source_root = home.path() + "/source-store";
        const std::string dest_root = home.path() + "/dest-store";
        write_tool_config(config_path, source_root);
        dqvn_test::TempDir scratch("dqvn-restore-");
        const std::string export_path = (scratch.path() / "export").string();
        const dqvn::Hash256 seeded =
            export_seeded_store(home, config_path, source_root, export_path);

        seed_other_entry(dest_root, config_path);
        const dqvn::config::Config cfg(config_path);
        {
            std::unique_ptr<dqvn::HashTree> old = dqvn::HashTree::open(dest_root, cfg);
            CPPUNIT_ASSERT(old->lookup(hash_in_bucket(0x0001, 0x51)).found);
        }

        const CommandResult restored =
            run_store_tool({"--config", config_path, "--root", dest_root, "restore",
                            export_path},
                           {{"DQVN_CONFIG_HOME", home.path()}});
        CPPUNIT_ASSERT_EQUAL_MESSAGE("restore failed: " + restored.err, kToolOk,
                                     restored.exit_code);
        CPPUNIT_ASSERT(restored.err.empty());
        const nlohmann::json out = nlohmann::json::parse(restored.out);
        CPPUNIT_ASSERT_EQUAL(true, out.at("ok").get<bool>());
        CPPUNIT_ASSERT_EQUAL(std::string("restore"), out.at("command").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(dest_root, out.at("root").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(export_path, out.at("source").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(true, out.at("clean").get<bool>());
        CPPUNIT_ASSERT_EQUAL(std::uint64_t(1), out.at("records").get<std::uint64_t>());
        CPPUNIT_ASSERT_MESSAGE("restore must not leave the destination locked",
                               writer_lock_is_free(dest_root));

        std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(dest_root, cfg);
        CPPUNIT_ASSERT(store->verify(true).clean());
        const dqvn::HashTree::LookupResult found = store->lookup(seeded);
        CPPUNIT_ASSERT(found.found);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
        // The old record is gone: the root was replaced, not merged.
        CPPUNIT_ASSERT(!store->lookup(hash_in_bucket(0x0001, 0x51)).found);

        // No staging or backup directories are left behind beside the root.
        for (std::filesystem::directory_iterator it(home.path()), end;
             it != end; ++it) {
            const std::string name = it->path().filename().string();
            CPPUNIT_ASSERT_MESSAGE("leftover restore directory " + name,
                                   !contains(name, ".restore-"));
        }
    }

    // A node running on the destination holds writer.lock, so restore refuses
    // and the node keeps serving its store.
    void testRestoreRefusesWhileNodeRunning()
    {
        TempConfigHome home;
        const std::string config_path = write_tool_config(home.path() + "/config.jsonc",
                                                          home.path());
        dqvn_test::TempDir scratch("dqvn-restore-");
        const std::string export_path = (scratch.path() / "export").string();
        const dqvn::Hash256 seeded =
            seed_store(home.path(), config_path);
        NodeProcess proc = start_node(home, config_path);

        const CommandResult exported =
            run_remote({"--config", config_path, "export", export_path});
        CPPUNIT_ASSERT_EQUAL_MESSAGE("export failed: " + exported.err, kToolOk,
                                     exported.exit_code);

        const CommandResult restored =
            run_store_tool({"--config", config_path, "--root", home.path(), "restore",
                            export_path},
                           {{"DQVN_CONFIG_HOME", home.path()}});
        CPPUNIT_ASSERT_EQUAL(kToolRefused, restored.exit_code);
        CPPUNIT_ASSERT_MESSAGE("the refusal must name writer.lock: " + restored.err,
                               contains(restored.err, "writer.lock"));
        CPPUNIT_ASSERT(restored.out.empty());

        const nlohmann::json info = control_request(home.path(), request_line("info"));
        CPPUNIT_ASSERT_EQUAL(true, info.at("ok").get<bool>());
        proc.stop();
        const dqvn::config::Config cfg(config_path);
        std::unique_ptr<dqvn::HashTree> still = dqvn::HashTree::open(home.path(), cfg);
        CPPUNIT_ASSERT(still->lookup(seeded).found);
    }

    // Restore verifies the staged export before swapping anything: a damaged
    // export fails the restore and leaves the destination untouched.
    void testRestoreRefusesDamagedExportAndLeavesDestination()
    {
        TempConfigHome home;
        const std::string config_path = home.path() + "/config.jsonc";
        const std::string source_root = home.path() + "/source-store";
        const std::string dest_root = home.path() + "/dest-store";
        write_tool_config(config_path, source_root);
        dqvn_test::TempDir scratch("dqvn-restore-");
        const std::string export_path = (scratch.path() / "export").string();
        (void)export_seeded_store(home, config_path, source_root, export_path);

        seed_other_entry(dest_root, config_path);

        // Damage the exported bucket file: shorter than the checkpoint says.
        write_file((std::filesystem::path(export_path) / "buckets" / "a" / "1" / "2"
                    / "f.dqvn").string(),
                   "");

        const CommandResult restored =
            run_store_tool({"--config", config_path, "--root", dest_root, "restore",
                            export_path},
                           {{"DQVN_CONFIG_HOME", home.path()}});
        CPPUNIT_ASSERT_EQUAL(kToolRefused, restored.exit_code);
        CPPUNIT_ASSERT_MESSAGE("the failure must be reported: " + restored.err,
                               contains(restored.err, "error:"));
        CPPUNIT_ASSERT(restored.out.empty());

        // The destination is the old store, untouched.
        const dqvn::config::Config cfg(config_path);
        std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(dest_root, cfg);
        CPPUNIT_ASSERT(store->lookup(hash_in_bucket(0x0001, 0x51)).found);
        for (std::filesystem::directory_iterator it(home.path()), end;
             it != end; ++it) {
            const std::string name = it->path().filename().string();
            CPPUNIT_ASSERT_MESSAGE("leftover restore directory " + name,
                                   !contains(name, ".restore-"));
        }
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(StoreToolSuite);

// ---------------------------------------------------------------------------
// StoreStartupSuite: the submission store at a node's startup (T16b,
// docs/hash-storage.md 7.3; gh issues #41 and #42)
// ---------------------------------------------------------------------------
//
// The node opens the store (T16, wired in here by T27) before it installs its
// control channel or binds its listener, so a store it cannot use is a startup
// failure with the reason in the log rather than a node that comes up and then
// cannot hold what it is sent.  These cases are the two ways that happens, plus
// the ordinary start that shows the store is there, and the clean stop that
// turns a staged journal into a checkpoint (8.2).
class StoreStartupSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(StoreStartupSuite);
    CPPUNIT_TEST(testNodeOpensTheStoreAndReportsIt);
    CPPUNIT_TEST(testRefusesToStartBelowTheFreeFloor);
    CPPUNIT_TEST(testRefusesToStartOnAStoreAnotherNodeHolds);
    CPPUNIT_TEST(testShutdownCheckpointsTheStore);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeOpensTheStoreAndReportsIt();
    void testRefusesToStartBelowTheFreeFloor();
    void testRefusesToStartOnAStoreAnotherNodeHolds();
    void testShutdownCheckpointsTheStore();
};

CPPUNIT_TEST_SUITE_REGISTRATION(StoreStartupSuite);

void
StoreStartupSuite::testNodeOpensTheStoreAndReportsIt()
{
    TempConfigHome home;
    // A floor the run clears, so this is the ordinary case: the free space the
    // guard sees is the override below, not whatever the test host's
    // filesystem happens to have.
    const std::string config_path = write_control_config(home, 600, 1);
    NodeProcess proc = start_node(
        home, config_path, {{"DQVN_TEST_FREE_SPACE_BYTES", "1073741824"}});

    // The store's layout is created at the root the configuration names, which
    // for these tests is the config home itself.
    const std::filesystem::path root(home.path());
    CPPUNIT_ASSERT(std::filesystem::exists(root / "meta.dqvn"));
    CPPUNIT_ASSERT(std::filesystem::is_directory(root / "buckets"));

    // And the node states the store's numbers at startup, so an operator reads
    // the bounds and the room left without a debugger: 1 GiB free from the
    // override, against the floor of 1 MiB and the default 10 GiB cap.
    CPPUNIT_ASSERT(proc.wait_for_output("submission store ", 3000));
    CPPUNIT_ASSERT(proc.output_contains("1073741824 bytes free"));
    CPPUNIT_ASSERT(proc.output_contains("node.storeMinFreeMiB = 1"));
    CPPUNIT_ASSERT(proc.output_contains("node.storeMaxMiB = 10240"));
    proc.stop(2000);
}

void
StoreStartupSuite::testRefusesToStartBelowTheFreeFloor()
{
    TempConfigHome home;
    const std::string config_path = write_control_config(home, 600, 128);
    // 1 MiB free against a floor of 128 MiB: the node must not start, and what
    // it says must name the key, the value it is set to, what the filesystem
    // reported and the shortfall (127 MiB), which is what an operator needs to
    // act on.
    const CommandResult r = run_node_with_config_home(
        node_args(config_path), home.path(),
        {{"DQVN_TEST_FREE_SPACE_BYTES", "1048576"}});
    CPPUNIT_ASSERT_EQUAL(EXIT_FAILURE, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the failure must be a startup failure: " + r.err,
                           contains(r.err, "node failed to start"));
    CPPUNIT_ASSERT_MESSAGE("the failure must name the store: " + r.err,
                           contains(r.err, "submission store"));
    CPPUNIT_ASSERT_MESSAGE("the failure must name the key: " + r.err,
                           contains(r.err, "node.storeMinFreeMiB"));
    CPPUNIT_ASSERT_MESSAGE("the failure must state the shortfall: " + r.err,
                           contains(r.err, "133169152"));
}

void
StoreStartupSuite::testRefusesToStartOnAStoreAnotherNodeHolds()
{
    TempConfigHome home;
    const std::string config_path = write_control_config(home, 600);
    NodeProcess first = start_node(home, config_path);

    // A second node on the same store root is refused by the store's
    // single-writer lock (19.1) rather than by the port: one root, one node,
    // whatever else the second one would have done.
    const CommandResult second =
        run_node_with_config_home(node_args(config_path), home.path());
    CPPUNIT_ASSERT_EQUAL(EXIT_FAILURE, second.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the refusal must name the lock: " + second.err,
                           contains(second.err, "writer.lock"));
    CPPUNIT_ASSERT_MESSAGE("the refusal must name the store: " + second.err,
                           contains(second.err, "submission store"));

    // The first node kept its store and is still answering its operator.
    const nlohmann::json reply = control_request(home.path(), request_line("resume"));
    CPPUNIT_ASSERT_EQUAL(true, reply.at("ok").get<bool>());
    first.stop(2000);
}

// T27, 8.2: a clean stop commits the table.  The store is seeded with one
// entry and closed without a checkpoint, so the journal is the only record of
// it; the node replays that journal at open, and its shutdown must turn the
// replay into a checkpoint and truncate the journal.  The stop goes through
// request_shutdown(), which is the signal path an operator or a supervisor
// uses on both platforms, so this is the path T27 has to cover.
void
StoreStartupSuite::testShutdownCheckpointsTheStore()
{
    TempConfigHome home;
    const std::string config_path = write_control_config(home, 600);
    const dqvn::Hash256 seeded = seed_store(home.path(), config_path);

    const std::string journal = home.path() + "/journal.dqvn";
    CPPUNIT_ASSERT_MESSAGE("the seeded entry must be staged in the journal",
                           file_size_bytes(journal) > 0);

    NodeProcess proc = start_node(home, config_path);
    proc.stop(4000);

    CPPUNIT_ASSERT_EQUAL_MESSAGE("a clean stop must checkpoint and truncate the journal",
                                 std::uint64_t(0), file_size_bytes(journal));

    // The record survived the handoff: the checkpoint the node wrote names the
    // bucket and the file that holds the entry.
    const dqvn::config::Config cfg(config_path);
    std::unique_ptr<dqvn::HashTree> store = dqvn::HashTree::open(home.path(), cfg);
    const dqvn::HashTree::LookupResult found = store->lookup(seeded);
    CPPUNIT_ASSERT(found.found);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), found.entries.size());
}
