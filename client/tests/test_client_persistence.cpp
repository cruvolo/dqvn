// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

// Black-box tests for the client submission command's local QSO record
// (docs/client-persistence.md, IP6): the record written under client.qsosDir,
// the repeat-submission skip before Argon2id, partial resume, recorded
// acks/NACKs/errors, dry-run isolation, configured paths, and precondition
// failures that must not dial a node.

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test_client_common.h"
#include "test_support.h"

#include <Message.h>
#include <Platform.h>
#include <Qsl.h>
#include <QslRecordStore.h>
#include <Qso.h>
#include <QsoRecordStore.h>
#include <Timestamp.h>
#include <crypto/Ed25519KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

namespace
{

using namespace dqvn_client_test;

struct RunFrames
{
    std::atomic<bool> greeted{false};
    std::string hello;
    std::vector<std::string> frames;

    std::vector<std::string> of_type(const std::string& msg_type) const
    {
        return frames_of_type(frames, msg_type);
    }
};

struct FakePlan
{
    enum class Mode
    {
        AckAll,
        AckFirstOnly,
        NackDuplicateAll,
        NackRefreshedAll,
        NackRevisionNeededAll,
        UnknownAckAll,
        ErrorAll,
        None,
    };
    Mode mode = Mode::AckAll;
    std::string network_name = "test";
    int highest_revision = 7;
    std::string error_detail = "matchHash is not 32 bytes";
    // When set, the server overwrites this record file with malformed JSON
    // after reading the first submission, so the client's next record update
    // fails (C8).
    std::string corrupt_record_path;
};

// True when the file at `path` contains `needle`.  A missing or unreadable
// file is treated as not containing it.
bool
file_contains(const std::string& path, const std::string& needle)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return false;
    const std::string contents((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
    return contents.find(needle) != std::string::npos;
}

// Poll until the file at `path` contains `needle`, or `timeout_ms` elapses.
bool
wait_for_file_to_contain(const std::string& path,
                         const std::string& needle,
                         int timeout_ms)
{
    for (int waited = 0; waited < timeout_ms; waited += 10) {
        if (file_contains(path, needle))
            return true;
        dqvn_test::sleep_ms(10);
    }
    return file_contains(path, needle);
}

dqvn::Message
make_ack_frame(const dqvn::ComponentState& node_state,
               const std::string& client_id,
               const std::string& in_response_to,
               const std::string& match_hash,
               const std::string& state,
               const std::string& status,
               const std::optional<int>& highest_revision)
{
    auto ack = std::make_unique<dqvn::QsoSubmissionAckPayload>();
    ack->inResponseTo = in_response_to;
    ack->matchHash = match_hash;
    ack->state = state;
    ack->status = status;
    if (highest_revision)
        ack->highestRevision = *highest_revision;
    ack->storedAt = dqvn::now();
    return dqvn::Message(std::move(ack), node_state, client_id,
                         dqvn::now() + 30, {client_id});
}

dqvn::Message
make_error_frame(const dqvn::ComponentState& node_state,
                 const std::string& client_id,
                 const std::string& in_response_to,
                 int error_num,
                 const std::string& error_msg)
{
    auto err = std::make_unique<dqvn::ErrorPayload>();
    err->origin = node_state.id();
    err->inResponseTo = in_response_to;
    err->errorNum = error_num;
    err->errorMsg = error_msg;
    return dqvn::Message(std::move(err), node_state, client_id,
                         dqvn::now() + 30, {client_id});
}

void
serve_run(dqvn_test::TcpListener& listener,
          const std::string& fake_node_id,
          uint16_t fake_port,
          const dqvn::crypto::Ed25519KeyPair& node_key,
          RunFrames& run,
          FakePlan plan)
{
    dqvn::ComponentState server_state(fake_node_id);
    const std::string hello = greet_client(listener, server_state, fake_port,
                                          node_key, plan.network_name);
    if (hello.empty())
        return;
    run.greeted.store(true);
    run.hello = hello;
    const std::string client_id = dqvn::Message::deserialize(hello).header().src;

    int submission_index = 0;
    std::vector<std::pair<std::string, std::string>> deferred_acks;
    for (int i = 0; i < 16; ++i) {
        const std::optional<std::string> line = listener.try_recv_line(5000);
        if (!line)
            break;
        run.frames.push_back(*line);
        try {
            const dqvn::Message msg = dqvn::Message::deserialize(*line);
            if (msg.header().msgType != "qsoSubmission_v1")
                continue;
            const auto& sub =
                static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());
            const int ordinal = submission_index++;
            if (!plan.corrupt_record_path.empty()) {
                deferred_acks.emplace_back(msg.header().msgId, sub.matchHash);
                if (ordinal == 2) {
                    // Wait until the client has recorded the last frame it
                    // sent, so its record write cannot overwrite the
                    // corruption on a slow filesystem; after this the client
                    // only waits for the acks below.
                    wait_for_file_to_contain(plan.corrupt_record_path,
                                             msg.header().msgId,
                                             10000);
                    {
                        std::ofstream out(plan.corrupt_record_path, std::ios::binary);
                        out << "{broken";
                    }
                    for (const auto& pending_ack : deferred_acks) {
                        listener.send_all(
                            make_ack_frame(server_state, client_id, pending_ack.first,
                                           pending_ack.second, "ACK", "Success",
                                           std::nullopt)
                                .serialize());
                    }
                    deferred_acks.clear();
                }
                continue;
            }
            if (plan.mode == FakePlan::Mode::None)
                continue;
            if (plan.mode == FakePlan::Mode::AckFirstOnly && ordinal != 0)
                continue;
            if (plan.mode == FakePlan::Mode::AckAll
                || plan.mode == FakePlan::Mode::AckFirstOnly) {
                listener.send_all(make_ack_frame(server_state, client_id,
                                                 msg.header().msgId, sub.matchHash,
                                                 "ACK", "Success", std::nullopt)
                                      .serialize());
            } else if (plan.mode == FakePlan::Mode::NackDuplicateAll) {
                listener.send_all(make_ack_frame(server_state, client_id,
                                                 msg.header().msgId, sub.matchHash,
                                                 "NACK", "Duplicate",
                                                 plan.highest_revision)
                                      .serialize());
            } else if (plan.mode == FakePlan::Mode::NackRefreshedAll) {
                listener.send_all(make_ack_frame(server_state, client_id,
                                                 msg.header().msgId, sub.matchHash,
                                                 "NACK", "Refreshed",
                                                 plan.highest_revision)
                                      .serialize());
            } else if (plan.mode == FakePlan::Mode::NackRevisionNeededAll) {
                listener.send_all(make_ack_frame(server_state, client_id,
                                                 msg.header().msgId, sub.matchHash,
                                                 "NACK", "Revision_needed",
                                                 plan.highest_revision)
                                      .serialize());
            } else if (plan.mode == FakePlan::Mode::UnknownAckAll) {
                listener.send_all(make_ack_frame(server_state, client_id,
                                                 msg.header().msgId, sub.matchHash,
                                                 "WAIT", "Pending", std::nullopt)
                                      .serialize());
            } else if (plan.mode == FakePlan::Mode::ErrorAll) {
                listener.send_all(make_error_frame(server_state, client_id,
                                                   msg.header().msgId,
                                                   dqvn::ERR_SUBMISSION_BAD_FORMAT,
                                                   plan.error_detail)
                                      .serialize());
            }
        } catch (...) {
            // A frame that does not parse is only recorded.
        }
    }
    listener.close_connection();
}

dqvn::QsoSubmissionPayload
submission_payload_of(const std::string& frame)
{
    const dqvn::Message msg = dqvn::Message::deserialize(frame);
    return static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());
}

dqvn::Qso
cli_qso()
{
    return dqvn::Qso("K1ABC", "W2DEF", "20M", "SSB", "2026-04-10T12:01:00Z");
}

std::string
expected_record_id()
{
    return dqvn::qso_record_id(cli_qso(), "test");
}

fs::path
default_store_root(const std::string& home)
{
    return fs::path(home) / "client" / "qsos";
}

fs::path
default_qsls_root(const std::string& home)
{
    return fs::path(home) / "client" / "qsls";
}

dqvn::QslRecord
make_cli_qsl_record()
{
    dqvn::QslBody body;
    body.qsoDateUtc = "2026-04-10";
    body.call1.callsign = "K1ABC";
    body.call1.band = "20m";
    body.call1.mode = "SSB";
    body.call1.revision = 0;
    body.call1.awards = nlohmann::json::object();
    body.call2.callsign = "W2DEF";
    body.call2.band = "20m";
    body.call2.mode = "SSB";
    body.call2.revision = 0;
    body.call2.awards = nlohmann::json::object();

    dqvn::QslRecord record;
    record.recordVersion = dqvn::QslRecord::kCurrentRecordVersion;
    record.qslRecordId = dqvn::qsl_record_id(body).hex;
    record.qsl = body;
    record.rawQsl = dqvn::canonical_qsl_bytes(body);
    record.firstSeenAt = 100;
    record.updatedAt = 100;
    return record;
}

fs::path
configured_store_root(const std::string& home, const std::string& relative)
{
    return fs::path(home) / relative;
}

std::vector<std::string>
submission_args(const std::string& config_path,
                const std::vector<std::string>& extra = {})
{
    std::vector<std::string> args = {
        "submission", "--no-discovery", "--quiet",
        "--mycall", "K1ABC",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
        "--ack-timeout", "1",
        "--config", config_path,
    };
    args.insert(args.end(), extra.begin(), extra.end());
    return args;
}

std::string
read_text(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

void
write_text(const fs::path& path, const std::string& text)
{
    std::ofstream out(path, std::ios::binary);
    out << text;
}

std::string
two_network_config(const std::string& active_network)
{
    const std::string test_profile =
        "    { \"name\": \"test\", \"defaultNodePort\": 16230,"
        " \"bucketSize_min\": 5, \"numBuckets\": 3,\n"
        "      \"hashProfiles\": [ { \"first_year\": 0, \"last_year\": 2026,"
        " \"algorithm\": \"argon2id\",\n"
        "        \"params\": { \"version\": \"1.3\", \"iterations\": "
        + std::to_string(kTestHashIterations) + ","
        " \"memory_mib\": " + std::to_string(kTestHashMemoryMib)
        + ", \"parallelism\": " + std::to_string(kTestHashParallelism) + ",\n"
        "                     \"salt\": \"" + std::string(kStandardSalt2026)
        + "\" } } ] },\n";
    const std::string dev_profile =
        "    { \"name\": \"dev\", \"defaultNodePort\": 16220,"
        " \"bucketSize_min\": 5, \"numBuckets\": 3,\n"
        "      \"hashProfiles\": [ { \"first_year\": 0, \"last_year\": 2026,"
        " \"algorithm\": \"argon2id\",\n"
        "        \"params\": { \"version\": \"1.3\", \"iterations\": "
        + std::to_string(kTestHashIterations) + ","
        " \"memory_mib\": " + std::to_string(kTestHashMemoryMib)
        + ", \"parallelism\": " + std::to_string(kTestHashParallelism) + ",\n"
        "                     \"salt\": \"" + std::string(kStandardSalt2026)
        + "\" } } ] }\n";
    std::string s;
    s += "{\n";
    s += "  \"network\": \"" + active_network + "\",\n";
    s += "  \"networks\": [\n";
    s += test_profile;
    s += dev_profile;
    s += "  ]\n}\n";
    return s;
}

std::string
config_without_2026_profile()
{
    std::string text = network_config(5, 3, kStandardSalt2026);
    const std::string needle = "\"last_year\": 2026";
    const std::size_t pos = text.find(needle);
    CPPUNIT_ASSERT(pos != std::string::npos);
    text.replace(pos, needle.size(), "\"last_year\": 2020");
    return text;
}

} // namespace

class ClientPersistenceSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientPersistenceSuite);
    CPPUNIT_TEST(testSubmissionCreatesRecord);
    CPPUNIT_TEST(testRepeatSubmissionSkipsBeforeHashing);
    CPPUNIT_TEST(testPartialResume);
    CPPUNIT_TEST(testAckNackAndErrorRecorded);
    CPPUNIT_TEST(testDryRunTouchesNoStore);
    CPPUNIT_TEST(testConfiguredQsosDirOverride);
    CPPUNIT_TEST(testPreconditionFailuresDoNotDial);
    CPPUNIT_TEST(testForceSendOverridesSkip);
    CPPUNIT_TEST(testDebugShowsQsoIdLookupAndDecision);
    CPPUNIT_TEST(testAckRecordWriteFailureExitsFailure);
    CPPUNIT_TEST(testRefreshedAndRevisionNeededRecorded);
    CPPUNIT_TEST(testDifferentNetworkKeepsSeparateRecord);
    CPPUNIT_TEST(testQsoCreatedLinksExistingQsl);
    CPPUNIT_TEST(testOutOfRangeRevisionRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubmissionCreatesRecord();
    void testRepeatSubmissionSkipsBeforeHashing();
    void testPartialResume();
    void testAckNackAndErrorRecorded();
    void testDryRunTouchesNoStore();
    void testConfiguredQsosDirOverride();
    void testPreconditionFailuresDoNotDial();
    void testForceSendOverridesSkip();
    void testDebugShowsQsoIdLookupAndDecision();
    void testAckRecordWriteFailureExitsFailure();
    void testRefreshedAndRevisionNeededRecorded();
    void testDifferentNetworkKeepsSeparateRecord();
    void testQsoCreatedLinksExistingQsl();
    void testOutOfRangeRevisionRejected();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientPersistenceSuite);

void
ClientPersistenceSuite::testSubmissionCreatesRecord()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    RunFrames run;
    std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                       fake_port, std::cref(node_key), std::ref(run), FakePlan());

    const dqvn::crypto::Ed25519KeyPair callsign_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", callsign_key);
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(
        home.path(), submission_args(cfg.path()));
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT(run.greeted.load());
    const std::string id = expected_record_id();
    dqvn::QsoRecordStore store(default_store_root(home.path()).string());
    CPPUNIT_ASSERT(store.exists(id));
    CPPUNIT_ASSERT(fs::exists(store.path_for(id)));
    CPPUNIT_ASSERT_MESSAGE("the node submissions store was touched",
                           !fs::exists(fs::path(home.path()) / "submissions"));

    if (dqvn_test::has_posix_file_modes()) {
        CPPUNIT_ASSERT_EQUAL(0700UL, dqvn_test::file_mode_bits(default_store_root(home.path())));
        CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(store.path_for(id)));
    }

    const std::optional<dqvn::QsoRecord> loaded = store.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    const dqvn::QsoRecord& record = *loaded;
    CPPUNIT_ASSERT_EQUAL(1, record.recordVersion);
    CPPUNIT_ASSERT_EQUAL(id, record.qsoRecordId);
    CPPUNIT_ASSERT_EQUAL(std::string("test"), record.qso.network);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), record.qso.myCall);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), record.qso.theirCall);
    CPPUNIT_ASSERT_EQUAL(std::string("20m"), record.qso.band);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), record.qso.mode);
    CPPUNIT_ASSERT_EQUAL(std::string("2026-04-10"), record.qso.utcDate);
    CPPUNIT_ASSERT_EQUAL(dqvn::Timestamp::parse_iso("2026-04-10T12:01:00Z"),
                         record.qso.qsoTimestamp);

    const std::vector<std::string> wire_subs = run.of_type("qsoSubmission_v1");
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), wire_subs.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), record.buckets.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.revisions.size());
    const dqvn::SubmissionRevision& rev = record.revisions[0];
    CPPUNIT_ASSERT_EQUAL(0, rev.revision);
    CPPUNIT_ASSERT(rev.awards.is_object());
    CPPUNIT_ASSERT(rev.awards.empty());
    CPPUNIT_ASSERT_EQUAL(callsign_key.fingerprint_wire(),
                         rev.callsignSigningKeyFingerprint);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), rev.frames.size());
    CPPUNIT_ASSERT(rev.acceptedAt.has_value());
    CPPUNIT_ASSERT(rev.submittedAt > 0);
    CPPUNIT_ASSERT(rev.lastSubmittedAt >= rev.submittedAt);

    for (std::size_t i = 0; i < wire_subs.size(); ++i) {
        const dqvn::Message wire_msg = dqvn::Message::deserialize(wire_subs[i]);
        const dqvn::QsoSubmissionPayload wire_sub = submission_payload_of(wire_subs[i]);
        const dqvn::SubmissionBucket& bucket = record.buckets[i];
        const dqvn::SubmissionFrame& frame = rev.frames[i];
        CPPUNIT_ASSERT_EQUAL(wire_sub.matchHash, bucket.matchHash);
        CPPUNIT_ASSERT_EQUAL(bucket.bucketTimestamp, frame.bucketTimestamp);
        CPPUNIT_ASSERT_EQUAL(wire_sub.matchHash, frame.matchHash);
        CPPUNIT_ASSERT_EQUAL(wire_sub.payload, frame.payload);
        CPPUNIT_ASSERT_EQUAL(wire_sub.keypart, frame.keypart);
        CPPUNIT_ASSERT_EQUAL(wire_sub.signature, frame.signature);
        CPPUNIT_ASSERT_EQUAL(wire_msg.header().msgId, frame.msgId);
        CPPUNIT_ASSERT_EQUAL(wire_msg.header().issuedAt, frame.issuedAt);
        CPPUNIT_ASSERT_EQUAL(wire_msg.header().expiresAt, frame.expiresAt);
        CPPUNIT_ASSERT_EQUAL(1, frame.attempts);
        CPPUNIT_ASSERT(frame.sentAt > 0);
        CPPUNIT_ASSERT_EQUAL(std::size_t(1), frame.acks.size());
        const dqvn::SubmissionAck& ack = frame.acks[0];
        CPPUNIT_ASSERT_EQUAL(std::string("ACK"), ack.state);
        CPPUNIT_ASSERT_EQUAL(std::string("Success"), ack.status);
        CPPUNIT_ASSERT_EQUAL(fake_node_id, ack.nodeId);
        CPPUNIT_ASSERT(!ack.msgId.empty());
        CPPUNIT_ASSERT(ack.storedAt > 0);
        CPPUNIT_ASSERT(ack.receivedAt > 0);
        CPPUNIT_ASSERT(!ack.highestRevision.has_value());
        CPPUNIT_ASSERT(frame.errors.empty());
    }
    for (std::size_t i = 1; i < record.buckets.size(); ++i) {
        CPPUNIT_ASSERT(record.buckets[i - 1].bucketTimestamp
                       < record.buckets[i].bucketTimestamp);
    }
}

void
ClientPersistenceSuite::testRepeatSubmissionSkipsBeforeHashing()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    RunFrames run;
    std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                       fake_port, std::cref(node_key), std::ref(run), FakePlan());

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult first = run_client_in_config_home(
        home.path(), submission_args(cfg.path()));
    server.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(first.err + first.out, 0, first.exit_code);

    const std::string id = expected_record_id();
    dqvn::QsoRecordStore store(default_store_root(home.path()).string());
    const std::string before = read_text(store.path_for(id));

    // Point the peer cache at a quiet listener: a run that dialed would show.
    dqvn_test::TcpListener quiet(AF_INET);
    seed_loopback_peer(home.path(), quiet.port());

    // The second config has no hash profile covering 2026, so it would throw
    // if the command attempted to hash; the skip must happen before Argon2id.
    const TempConfigFile no_hash_cfg(config_without_2026_profile());
    const CommandResult second = run_client_in_config_home(
        home.path(), submission_args(no_hash_cfg.path()));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(second.err + second.out, 0, second.exit_code);
    CPPUNIT_ASSERT_MESSAGE("a skipped QSO still dialed a node",
                           !quiet.accept_one(50));
    CPPUNIT_ASSERT_EQUAL(before, read_text(store.path_for(id)));
}

void
ClientPersistenceSuite::testPartialResume()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const std::string id = expected_record_id();

    // First run: only the first submission is ACKed; the other two are left
    // unanswered.
    dqvn_test::TcpListener listener1(AF_INET);
    const uint16_t port1 = listener1.port();
    const std::string node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    RunFrames run1;
    FakePlan plan1;
    plan1.mode = FakePlan::Mode::AckFirstOnly;
    std::thread server1(serve_run, std::ref(listener1), std::cref(node_id),
                        port1, std::cref(node_key), std::ref(run1), plan1);
    seed_loopback_peer(home.path(), port1);
    const CommandResult first = run_client_in_config_home(
        home.path(), submission_args(cfg.path()));
    server1.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(first.err + first.out, 0, first.exit_code);

    dqvn::QsoRecordStore store(default_store_root(home.path()).string());
    const std::optional<dqvn::QsoRecord> after_first = store.load(id);
    CPPUNIT_ASSERT(after_first.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         after_first->revisions[0].frames[0].acks.size());
    CPPUNIT_ASSERT(after_first->revisions[0].frames[1].acks.empty());
    CPPUNIT_ASSERT(after_first->revisions[0].frames[2].acks.empty());
    const std::string held_msg_id = after_first->revisions[0].frames[0].msgId;
    const std::string pending_msg_id_1 = after_first->revisions[0].frames[1].msgId;
    const std::string pending_msg_id_2 = after_first->revisions[0].frames[2].msgId;
    const std::string payload1 = after_first->revisions[0].frames[1].payload;
    const std::string keypart1 = after_first->revisions[0].frames[1].keypart;
    const std::string sig1 = after_first->revisions[0].frames[1].signature;
    const std::string hash1 = after_first->revisions[0].frames[1].matchHash;
    const std::string hash2 = after_first->revisions[0].frames[2].matchHash;
    const std::string hash0 = after_first->revisions[0].frames[0].matchHash;
    const int64_t accepted_at = *after_first->revisions[0].acceptedAt;

    const std::vector<std::string> first_wire = run1.of_type("qsoSubmission_v1");
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), first_wire.size());

    // Second run: a fresh node ACKs the two pending buckets; the held bucket
    // is not resent.
    dqvn_test::TcpListener listener2(AF_INET);
    const uint16_t port2 = listener2.port();
    RunFrames run2;
    FakePlan plan2;
    plan2.mode = FakePlan::Mode::AckAll;
    std::thread server2(serve_run, std::ref(listener2), std::cref(node_id),
                        port2, std::cref(node_key), std::ref(run2), plan2);
    seed_loopback_peer(home.path(), port2);
    const CommandResult second = run_client_in_config_home(
        home.path(), submission_args(cfg.path()));
    server2.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(second.err + second.out, 0, second.exit_code);

    const std::vector<std::string> key_frames2 = run2.of_type("callsignSigningKey_v1");
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), key_frames2.size());
    CPPUNIT_ASSERT_EQUAL(std::string("callsignSigningKey_v1"),
                         dqvn::Message::deserialize(run2.frames.front()).header().msgType);

    const std::vector<std::string> wire2 = run2.of_type("qsoSubmission_v1");
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), wire2.size());
    std::set<std::string> resent_hashes;
    std::set<std::string> resent_msg_ids;
    for (const std::string& frame : wire2) {
        const dqvn::QsoSubmissionPayload sub = submission_payload_of(frame);
        resent_hashes.insert(sub.matchHash);
        resent_msg_ids.insert(dqvn::Message::deserialize(frame).header().msgId);
        if (sub.matchHash == hash1) {
            CPPUNIT_ASSERT_EQUAL(payload1, sub.payload);
            CPPUNIT_ASSERT_EQUAL(keypart1, sub.keypart);
            CPPUNIT_ASSERT_EQUAL(sig1, sub.signature);
        }
    }
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), resent_hashes.size());
    CPPUNIT_ASSERT(resent_hashes.find(hash0) == resent_hashes.end());
    CPPUNIT_ASSERT(resent_hashes.count(hash1) == 1);
    CPPUNIT_ASSERT(resent_hashes.count(hash2) == 1);

    const std::optional<dqvn::QsoRecord> after_second = store.load(id);
    CPPUNIT_ASSERT(after_second.has_value());
    const dqvn::SubmissionRevision& rev = after_second->revisions[0];
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), rev.frames[0].acks.size());
    CPPUNIT_ASSERT_EQUAL(1, rev.frames[0].attempts);
    CPPUNIT_ASSERT_EQUAL(held_msg_id, rev.frames[0].msgId);
    CPPUNIT_ASSERT_EQUAL(accepted_at, *rev.acceptedAt);

    CPPUNIT_ASSERT_EQUAL(std::size_t(1), rev.frames[1].acks.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), rev.frames[2].acks.size());
    CPPUNIT_ASSERT_EQUAL(2, rev.frames[1].attempts);
    CPPUNIT_ASSERT_EQUAL(2, rev.frames[2].attempts);
    CPPUNIT_ASSERT(rev.frames[1].msgId != pending_msg_id_1);
    CPPUNIT_ASSERT(rev.frames[2].msgId != pending_msg_id_2);
    CPPUNIT_ASSERT(resent_msg_ids.count(rev.frames[1].msgId) == 1);
    CPPUNIT_ASSERT(resent_msg_ids.count(rev.frames[2].msgId) == 1);
    CPPUNIT_ASSERT(rev.frames[1].sentAt > 0);
    CPPUNIT_ASSERT(rev.frames[1].sentAt >= rev.frames[1].issuedAt);
}

void
ClientPersistenceSuite::testAckNackAndErrorRecorded()
{
    // NACK Duplicate with highestRevision.
    {
        dqvn_test::TcpListener listener(AF_INET);
        const uint16_t fake_port = listener.port();
        const std::string fake_node_id = "N_fakenode";
        const dqvn::crypto::Ed25519KeyPair node_key =
            dqvn::crypto::Ed25519KeyPair::generate();
        RunFrames run;
        FakePlan plan;
        plan.mode = FakePlan::Mode::NackDuplicateAll;
        plan.highest_revision = 7;
        std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                           fake_port, std::cref(node_key), std::ref(run), plan);

        const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
        const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
        seed_loopback_peer(home.path(), fake_port);
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);

        dqvn::QsoRecordStore store(default_store_root(home.path()).string());
        const std::optional<dqvn::QsoRecord> loaded = store.load(expected_record_id());
        CPPUNIT_ASSERT(loaded.has_value());
        const dqvn::SubmissionRevision& rev = loaded->revisions[0];
        CPPUNIT_ASSERT(rev.acceptedAt.has_value());
        for (const dqvn::SubmissionFrame& frame : rev.frames) {
            CPPUNIT_ASSERT_EQUAL(std::size_t(1), frame.acks.size());
            CPPUNIT_ASSERT_EQUAL(std::string("NACK"), frame.acks[0].state);
            CPPUNIT_ASSERT_EQUAL(std::string("Duplicate"), frame.acks[0].status);
            CPPUNIT_ASSERT(frame.acks[0].highestRevision.has_value());
            CPPUNIT_ASSERT_EQUAL(7, *frame.acks[0].highestRevision);
            CPPUNIT_ASSERT_EQUAL(fake_node_id, frame.acks[0].nodeId);
            CPPUNIT_ASSERT(frame.acks[0].storedAt > 0);
        }
    }

    // error_v1 answering each submission.
    {
        dqvn_test::TcpListener listener(AF_INET);
        const uint16_t fake_port = listener.port();
        const std::string fake_node_id = "N_fakenode";
        const dqvn::crypto::Ed25519KeyPair node_key =
            dqvn::crypto::Ed25519KeyPair::generate();
        RunFrames run;
        FakePlan plan;
        plan.mode = FakePlan::Mode::ErrorAll;
        plan.error_detail = "matchHash is not 32 bytes";
        std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                           fake_port, std::cref(node_key), std::ref(run), plan);

        const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
        const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
        seed_loopback_peer(home.path(), fake_port);
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);

        dqvn::QsoRecordStore store(default_store_root(home.path()).string());
        const std::optional<dqvn::QsoRecord> loaded = store.load(expected_record_id());
        CPPUNIT_ASSERT(loaded.has_value());
        const dqvn::SubmissionRevision& rev = loaded->revisions[0];
        CPPUNIT_ASSERT(!rev.acceptedAt.has_value());
        for (const dqvn::SubmissionFrame& frame : rev.frames) {
            CPPUNIT_ASSERT(frame.acks.empty());
            CPPUNIT_ASSERT_EQUAL(std::size_t(1), frame.errors.size());
            const dqvn::SubmissionError& error = frame.errors[0];
            CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_SUBMISSION_BAD_FORMAT),
                             error.errorNum);
            CPPUNIT_ASSERT_EQUAL(std::string("ERR_SUBMISSION_BAD_FORMAT"),
                                 error.errorName);
            CPPUNIT_ASSERT_EQUAL(std::string("matchHash is not 32 bytes"),
                                 error.errorMsg);
            CPPUNIT_ASSERT_EQUAL(fake_node_id, error.nodeId);
            CPPUNIT_ASSERT(error.receivedAt > 0);
        }
    }

    // An unknown ack state/status is recorded verbatim and never treated as
    // held.
    {
        dqvn_test::TcpListener listener(AF_INET);
        const uint16_t fake_port = listener.port();
        const std::string fake_node_id = "N_fakenode";
        const dqvn::crypto::Ed25519KeyPair node_key =
            dqvn::crypto::Ed25519KeyPair::generate();
        RunFrames run;
        FakePlan plan;
        plan.mode = FakePlan::Mode::UnknownAckAll;
        std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                           fake_port, std::cref(node_key), std::ref(run), plan);

        const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
        const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
        seed_loopback_peer(home.path(), fake_port);
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);

        dqvn::QsoRecordStore store(default_store_root(home.path()).string());
        const std::optional<dqvn::QsoRecord> loaded = store.load(expected_record_id());
        CPPUNIT_ASSERT(loaded.has_value());
        const dqvn::SubmissionRevision& rev = loaded->revisions[0];
        CPPUNIT_ASSERT(!rev.acceptedAt.has_value());
        for (const dqvn::SubmissionFrame& frame : rev.frames) {
            CPPUNIT_ASSERT_EQUAL(std::size_t(1), frame.acks.size());
            CPPUNIT_ASSERT_EQUAL(std::string("WAIT"), frame.acks[0].state);
            CPPUNIT_ASSERT_EQUAL(std::string("Pending"), frame.acks[0].status);
            CPPUNIT_ASSERT(!frame.acks[0].highestRevision.has_value());
            CPPUNIT_ASSERT(!dqvn::bucket_held(frame));
        }
    }
}

void
ClientPersistenceSuite::testDryRunTouchesNoStore()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());

    std::vector<std::string> args = submission_args(cfg.path(), {"--dry-run"});
    const CommandResult r = run_client_in_config_home(home.path(), args);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("--dry-run created the client record store",
                           !fs::exists(fs::path(home.path()) / "client"));
}

void
ClientPersistenceSuite::testConfiguredQsosDirOverride()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    RunFrames run;
    std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                       fake_port, std::cref(node_key), std::ref(run), FakePlan());

    const TempConfigFile cfg(network_config(
        5, 3, kStandardSalt2026,
        R"({ "qsosDir": "%%CONFIGDIR%%/custom/qsos" })"));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(
        home.path(), submission_args(cfg.path()));
    server.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);

    const std::string id = expected_record_id();
    dqvn::QsoRecordStore custom(
        configured_store_root(home.path(), "custom/qsos").string());
    CPPUNIT_ASSERT(custom.exists(id));
    CPPUNIT_ASSERT_MESSAGE("the default client store was used despite the override",
                           !fs::exists(default_store_root(home.path())));
    CPPUNIT_ASSERT_MESSAGE("the node submissions store was touched",
                           !fs::exists(fs::path(home.path()) / "submissions"));
}

void
ClientPersistenceSuite::testPreconditionFailuresDoNotDial()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const std::string id = expected_record_id();

    // Establish a held record.
    {
        dqvn_test::TcpListener listener(AF_INET);
        const uint16_t fake_port = listener.port();
        const std::string fake_node_id = "N_fakenode";
        const dqvn::crypto::Ed25519KeyPair node_key =
            dqvn::crypto::Ed25519KeyPair::generate();
        RunFrames run;
        std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                           fake_port, std::cref(node_key), std::ref(run), FakePlan());
        seed_loopback_peer(home.path(), fake_port);
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    }

    dqvn_test::TcpListener quiet(AF_INET);
    seed_loopback_peer(home.path(), quiet.port());

    // Changed awards require a new revision: fail without dialing.
    {
        const CommandResult r = run_client_in_config_home(
            home.path(),
            submission_args(cfg.path(), {"--awards", R"({"state":"CT"})"}));
        CPPUNIT_ASSERT(r.exit_code != 0);
        CPPUNIT_ASSERT_MESSAGE("missing revision diagnostic: " + r.out + r.err,
                               contains(r.out + r.err, "new revision is required"));
        CPPUNIT_ASSERT_MESSAGE("precondition failure dialed a node",
                               !quiet.accept_one(50));
    }

    // Changed signing key for the callsign: fail without dialing.
    {
        seed_callsign_key(home.path(), "K1ABC",
                          dqvn::crypto::Ed25519KeyPair::generate());
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        CPPUNIT_ASSERT(r.exit_code != 0);
        CPPUNIT_ASSERT_MESSAGE("missing key diagnostic: " + r.out + r.err,
                               contains(r.out + r.err, "fingerprint"));
        CPPUNIT_ASSERT_MESSAGE("key mismatch dialed a node",
                               !quiet.accept_one(50));
    }

    // A corrupt record file is reported with its path, without dialing.
    {
        dqvn::QsoRecordStore store(default_store_root(home.path()).string());
        const fs::path record_path = store.path_for(id);
        write_text(record_path, "{not valid json");
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        CPPUNIT_ASSERT(r.exit_code != 0);
        CPPUNIT_ASSERT_MESSAGE("corrupt record path missing from error: " + r.out + r.err,
                               contains(r.out + r.err, record_path.string()));
        CPPUNIT_ASSERT_MESSAGE("corrupt record dialed a node",
                               !quiet.accept_one(50));
    }

    // An unwritable store (the root path is a regular file) aborts before send.
    {
        const TempKeyHome blocked_home("K1ABC",
                                       dqvn::crypto::Ed25519KeyPair::generate());
        fs::create_directories(fs::path(blocked_home.path()) / "client");
        write_text(default_store_root(blocked_home.path()), "not a directory");
        dqvn_test::TcpListener quiet2(AF_INET);
        seed_loopback_peer(blocked_home.path(), quiet2.port());
        const CommandResult r = run_client_in_config_home(
            blocked_home.path(), submission_args(cfg.path()));
        CPPUNIT_ASSERT(r.exit_code != 0);
        CPPUNIT_ASSERT_MESSAGE("store failure dialed a node",
                               !quiet2.accept_one(50));
    }
}

void
ClientPersistenceSuite::testForceSendOverridesSkip()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const std::string id = expected_record_id();
    const std::string node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    // First run: ACK all three buckets.
    dqvn_test::TcpListener listener1(AF_INET);
    RunFrames run1;
    std::thread server1(serve_run, std::ref(listener1), std::cref(node_id),
                        listener1.port(), std::cref(node_key), std::ref(run1),
                        FakePlan());
    seed_loopback_peer(home.path(), listener1.port());
    const CommandResult first = run_client_in_config_home(
        home.path(), submission_args(cfg.path()));
    server1.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(first.err + first.out, 0, first.exit_code);

    dqvn::QsoRecordStore store(default_store_root(home.path()).string());
    const std::optional<dqvn::QsoRecord> before = store.load(id);
    CPPUNIT_ASSERT(before.has_value());
    const int64_t accepted_at = *before->revisions[0].acceptedAt;
    std::set<std::string> original_hashes;
    for (const std::string& frame : run1.of_type("qsoSubmission_v1"))
        original_hashes.insert(submission_payload_of(frame).matchHash);

    // Second run with --force-send: the already-submitted skip is overridden
    // and the stored frames are sent again.
    dqvn_test::TcpListener listener2(AF_INET);
    RunFrames run2;
    std::thread server2(serve_run, std::ref(listener2), std::cref(node_id),
                        listener2.port(), std::cref(node_key), std::ref(run2),
                        FakePlan());
    seed_loopback_peer(home.path(), listener2.port());
    const CommandResult second = run_client_in_config_home(
        home.path(), submission_args(cfg.path(), {"--force-send"}));
    server2.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(second.err + second.out, 0, second.exit_code);
    CPPUNIT_ASSERT(run2.greeted.load());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), run2.of_type("callsignSigningKey_v1").size());
    const std::vector<std::string> wire2 = run2.of_type("qsoSubmission_v1");
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), wire2.size());
    for (const std::string& frame : wire2)
        CPPUNIT_ASSERT(original_hashes.count(submission_payload_of(frame).matchHash) == 1);

    const std::optional<dqvn::QsoRecord> after = store.load(id);
    CPPUNIT_ASSERT(after.has_value());
    const dqvn::SubmissionRevision& rev = after->revisions[0];
    CPPUNIT_ASSERT_EQUAL(accepted_at, *rev.acceptedAt);
    for (const dqvn::SubmissionFrame& frame : rev.frames) {
        CPPUNIT_ASSERT_EQUAL(2, frame.attempts);
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), frame.acks.size());
    }
}

void
ClientPersistenceSuite::testDebugShowsQsoIdLookupAndDecision()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const std::string id = expected_record_id();
    const std::string node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    // --debug instead of --quiet for the first run: the QSO ID details, the
    // store lookup and the decision are logged.
    dqvn_test::TcpListener listener(AF_INET);
    RunFrames run;
    std::thread server(serve_run, std::ref(listener), std::cref(node_id),
                       listener.port(), std::cref(node_key), std::ref(run),
                       FakePlan());
    seed_loopback_peer(home.path(), listener.port());
    std::vector<std::string> args = submission_args(cfg.path());
    std::replace(args.begin(), args.end(), std::string("--quiet"),
                 std::string("--debug"));
    const CommandResult first = run_client_in_config_home(home.path(), args);
    server.join();
    const std::string out1 = first.out + first.err;
    CPPUNIT_ASSERT_EQUAL_MESSAGE(out1, 0, first.exit_code);
    CPPUNIT_ASSERT_MESSAGE("QSO record ID missing from --debug output: " + out1,
                           contains(out1, "QSO record ID " + id));
    CPPUNIT_ASSERT(contains(out1, "myCall=K1ABC"));
    CPPUNIT_ASSERT(contains(out1, "theirCall=W2DEF"));
    CPPUNIT_ASSERT(contains(out1, "utcDate=2026-04-10"));
    CPPUNIT_ASSERT(contains(out1, "store lookup"));
    CPPUNIT_ASSERT(contains(out1, default_store_root(home.path()).string()));
    CPPUNIT_ASSERT(contains(out1, "no record"));
    CPPUNIT_ASSERT(contains(out1, "action=new_record"));
    CPPUNIT_ASSERT(contains(out1, "creating local record " + id));
    CPPUNIT_ASSERT(contains(out1, "local record updated: frame sent"));
    CPPUNIT_ASSERT(contains(out1, "local record updated: ack"));

    // Second run skips: the debug output shows the found record and the skip
    // decision.
    const CommandResult second = run_client_in_config_home(home.path(), args);
    const std::string out2 = second.out + second.err;
    CPPUNIT_ASSERT_EQUAL_MESSAGE(out2, 0, second.exit_code);
    CPPUNIT_ASSERT(contains(out2, "record found"));
    CPPUNIT_ASSERT(contains(out2, "action=skip"));
    CPPUNIT_ASSERT(contains(out2, "latest revision 0"));
    CPPUNIT_ASSERT(contains(out2, "held=yes"));
    CPPUNIT_ASSERT(contains(out2, "already submitted"));
}

void
ClientPersistenceSuite::testAckRecordWriteFailureExitsFailure()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const std::string id = expected_record_id();
    dqvn::QsoRecordStore store(default_store_root(home.path()).string());
    const std::string record_path = store.path_for(id);

    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    RunFrames run;
    FakePlan plan;
    plan.mode = FakePlan::Mode::AckAll;
    plan.corrupt_record_path = record_path;
    std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                       fake_port, std::cref(node_key), std::ref(run), plan);
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(
        home.path(), submission_args(cfg.path()));
    server.join();

    // The frames still went out and the wait ran to its end, but the record
    // update failure is logged and makes the command exit failure.
    CPPUNIT_ASSERT(r.exit_code != 0);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), run.of_type("qsoSubmission_v1").size());
    const std::string output = r.out + r.err;
    CPPUNIT_ASSERT_MESSAGE("record update failure was not logged: " + output,
                           contains(output, "cannot record"));
    CPPUNIT_ASSERT_MESSAGE("final record-failure line missing: " + output,
                           contains(output, "could not be updated completely"));
}

void
ClientPersistenceSuite::testRefreshedAndRevisionNeededRecorded()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const std::string id = expected_record_id();

    // NACK/Refreshed records with highestRevision and counts as held.
    {
        dqvn_test::TcpListener listener(AF_INET);
        const uint16_t fake_port = listener.port();
        const std::string fake_node_id = "N_fakenode";
        const dqvn::crypto::Ed25519KeyPair node_key =
            dqvn::crypto::Ed25519KeyPair::generate();
        RunFrames run;
        FakePlan plan;
        plan.mode = FakePlan::Mode::NackRefreshedAll;
        plan.highest_revision = 7;
        std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                           fake_port, std::cref(node_key), std::ref(run), plan);
        const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
        seed_loopback_peer(home.path(), fake_port);
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);

        dqvn::QsoRecordStore store(default_store_root(home.path()).string());
        const std::optional<dqvn::QsoRecord> loaded = store.load(id);
        CPPUNIT_ASSERT(loaded.has_value());
        const dqvn::SubmissionRevision& rev = loaded->revisions[0];
        CPPUNIT_ASSERT(rev.acceptedAt.has_value());
        for (const dqvn::SubmissionFrame& frame : rev.frames) {
            CPPUNIT_ASSERT_EQUAL(std::size_t(1), frame.acks.size());
            CPPUNIT_ASSERT_EQUAL(std::string("NACK"), frame.acks[0].state);
            CPPUNIT_ASSERT_EQUAL(std::string("Refreshed"), frame.acks[0].status);
            CPPUNIT_ASSERT(frame.acks[0].highestRevision.has_value());
            CPPUNIT_ASSERT_EQUAL(7, *frame.acks[0].highestRevision);
            CPPUNIT_ASSERT(dqvn::bucket_held(frame));
        }
        // A repeat is skipped.
        dqvn_test::TcpListener quiet(AF_INET);
        seed_loopback_peer(home.path(), quiet.port());
        const CommandResult again = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        CPPUNIT_ASSERT_EQUAL_MESSAGE(again.err + again.out, 0, again.exit_code);
        CPPUNIT_ASSERT(!quiet.accept_one(50));
    }

    // NACK/Revision_needed records highestRevision, is not held, and blocks
    // same-revision resubmission with the required next revision.
    {
        dqvn_test::TcpListener listener(AF_INET);
        const uint16_t fake_port = listener.port();
        const std::string fake_node_id = "N_fakenode";
        const dqvn::crypto::Ed25519KeyPair node_key =
            dqvn::crypto::Ed25519KeyPair::generate();
        RunFrames run;
        FakePlan plan;
        plan.mode = FakePlan::Mode::NackRevisionNeededAll;
        plan.highest_revision = 7;
        std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                           fake_port, std::cref(node_key), std::ref(run), plan);
        const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
        seed_loopback_peer(home.path(), fake_port);
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);

        dqvn::QsoRecordStore store(default_store_root(home.path()).string());
        const std::optional<dqvn::QsoRecord> loaded = store.load(id);
        CPPUNIT_ASSERT(loaded.has_value());
        const dqvn::SubmissionRevision& rev = loaded->revisions[0];
        CPPUNIT_ASSERT(!rev.acceptedAt.has_value());
        for (const dqvn::SubmissionFrame& frame : rev.frames) {
            CPPUNIT_ASSERT_EQUAL(std::size_t(1), frame.acks.size());
            CPPUNIT_ASSERT_EQUAL(std::string("NACK"), frame.acks[0].state);
            CPPUNIT_ASSERT_EQUAL(std::string("Revision_needed"),
                                 frame.acks[0].status);
            CPPUNIT_ASSERT(frame.acks[0].highestRevision.has_value());
            CPPUNIT_ASSERT_EQUAL(7, *frame.acks[0].highestRevision);
            CPPUNIT_ASSERT(!dqvn::bucket_held(frame));
            CPPUNIT_ASSERT(dqvn::bucket_revision_needed(frame));
        }

        dqvn_test::TcpListener quiet(AF_INET);
        seed_loopback_peer(home.path(), quiet.port());
        const CommandResult again = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        CPPUNIT_ASSERT(again.exit_code != 0);
        const std::string output = again.out + again.err;
        CPPUNIT_ASSERT_MESSAGE("missing Revision_needed diagnostic: " + output,
                               contains(output, "Revision_needed"));
        CPPUNIT_ASSERT_MESSAGE("missing next revision diagnostic: " + output,
                               contains(output, "revision 8 is required"));
        CPPUNIT_ASSERT_MESSAGE("Revision_needed precondition dialed a node",
                               !quiet.accept_one(50));
    }
}

void
ClientPersistenceSuite::testDifferentNetworkKeepsSeparateRecord()
{
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const TempConfigFile test_cfg(two_network_config("test"));
    const TempConfigFile dev_cfg(two_network_config("dev"));
    const std::string node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    const std::string test_id = dqvn::qso_record_id(cli_qso(), "test");
    const std::string dev_id = dqvn::qso_record_id(cli_qso(), "dev");
    CPPUNIT_ASSERT(test_id != dev_id);

    // First network: held record under the test network.
    {
        dqvn_test::TcpListener listener(AF_INET);
        RunFrames run;
        std::thread server(serve_run, std::ref(listener), std::cref(node_id),
                           listener.port(), std::cref(node_key), std::ref(run),
                           FakePlan());
        seed_loopback_peer(home.path(), listener.port());
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(test_cfg.path()));
        server.join();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
        CPPUNIT_ASSERT(run.greeted.load());
    }

    // Same QSO on dev is a different record: not skipped by the test ACK.
    {
        dqvn_test::TcpListener listener(AF_INET);
        RunFrames run;
        FakePlan plan;
        plan.network_name = "dev";
        std::thread server(serve_run, std::ref(listener), std::cref(node_id),
                           listener.port(), std::cref(node_key), std::ref(run),
                           plan);
        seed_loopback_peer(home.path(), listener.port(), "dev");
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(dev_cfg.path()));
        server.join();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
        CPPUNIT_ASSERT(run.greeted.load());
        CPPUNIT_ASSERT_EQUAL(std::size_t(3), run.of_type("qsoSubmission_v1").size());
    }

    dqvn::QsoRecordStore store(default_store_root(home.path()).string());
    const std::optional<dqvn::QsoRecord> test_record = store.load(test_id);
    const std::optional<dqvn::QsoRecord> dev_record = store.load(dev_id);
    CPPUNIT_ASSERT(test_record.has_value());
    CPPUNIT_ASSERT(dev_record.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("test"), test_record->qso.network);
    CPPUNIT_ASSERT_EQUAL(std::string("dev"), dev_record->qso.network);
    CPPUNIT_ASSERT_EQUAL(1, test_record->revisions[0].frames[0].attempts);
    CPPUNIT_ASSERT_EQUAL(1, dev_record->revisions[0].frames[0].attempts);
}

void
ClientPersistenceSuite::testQsoCreatedLinksExistingQsl()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());

    // A QSL matching the QSO this run will submit is already in the client's
    // QSL store before the local QSO record exists.
    dqvn::QslRecordStore qsl_store(default_qsls_root(home.path()).string());
    const dqvn::QslRecord qsl = make_cli_qsl_record();
    qsl_store.create(qsl);
    const std::string qsl_path = qsl_store.path_for(qsl.qslRecordId);
    const std::string qsl_before = read_text(qsl_path);

    dqvn_test::TcpListener listener(AF_INET);
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    RunFrames run;
    std::thread server(serve_run, std::ref(listener), std::cref(fake_node_id),
                       listener.port(), std::cref(node_key), std::ref(run),
                       FakePlan());
    seed_loopback_peer(home.path(), listener.port());
    const CommandResult r = run_client_in_config_home(
        home.path(), submission_args(cfg.path()));
    server.join();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);

    const std::string id = expected_record_id();
    dqvn::QsoRecordStore store(default_store_root(home.path()).string());
    const std::optional<dqvn::QsoRecord> loaded = store.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), loaded->qslRefs.size());
    CPPUNIT_ASSERT_EQUAL(qsl.qslRecordId, loaded->qslRefs[0].qslRecordId);
    CPPUNIT_ASSERT(!loaded->qslRefs[0].ambiguous);
    CPPUNIT_ASSERT(!loaded->qslRefs[0].superseded);
    CPPUNIT_ASSERT(loaded->qslRefs[0].recordedAt > 0);
    CPPUNIT_ASSERT(!loaded->revisionNeeded.has_value());

    // The QSL file is untouched by linking and holds no reverse reference.
    CPPUNIT_ASSERT_EQUAL(qsl_before, read_text(qsl_path));
    CPPUNIT_ASSERT(qsl_before.find("qsoRecordId") == std::string::npos);
    CPPUNIT_ASSERT(qsl_before.find("qslRefs") == std::string::npos);
}

void
ClientPersistenceSuite::testOutOfRangeRevisionRejected()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    const std::string id = expected_record_id();
    const std::string node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    // A normal run creates a held local record.
    {
        dqvn_test::TcpListener listener(AF_INET);
        RunFrames run;
        std::thread server(serve_run, std::ref(listener), std::cref(node_id),
                           listener.port(), std::cref(node_key), std::ref(run),
                           FakePlan());
        seed_loopback_peer(home.path(), listener.port());
        const CommandResult r = run_client_in_config_home(
            home.path(), submission_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    }

    dqvn::QsoRecordStore store(default_store_root(home.path()).string());
    const fs::path record_path = store.path_for(id);
    const std::optional<dqvn::QsoRecord> loaded = store.load(id);
    CPPUNIT_ASSERT(loaded.has_value());
    const dqvn::QsoRecord& record = *loaded;
    const int64_t bucket = record.buckets[0].bucketTimestamp;
    const std::string before = read_text(record_path);

    // An ack carrying highestRevision INT_MAX is refused by record_ack() and
    // leaves the record untouched; should_skip() still decides cleanly.
    dqvn::SubmissionAck bad;
    bad.msgId = "M_bad";
    bad.nodeId = node_id;
    bad.state = "NACK";
    bad.status = "Revision_needed";
    bad.highestRevision = std::numeric_limits<int>::max();
    bad.storedAt = 200;
    bad.receivedAt = 200;
    CPPUNIT_ASSERT_THROW(store.record_ack(id, 0, bucket, bad), std::runtime_error);
    CPPUNIT_ASSERT_EQUAL(before, read_text(record_path));

    const dqvn::SubmissionDecision unchanged = store.should_skip(
        cli_qso(), "test", record.revisions[0].awards,
        record.revisions[0].callsignSigningKeyFingerprint);
    CPPUNIT_ASSERT(unchanged.kind == dqvn::SubmissionDecisionKind::skip);

    // highestRevision INT_MAX - 1 (the shared protocol maximum) is accepted;
    // the resulting decision requests a higher revision but names none.
    bad.msgId = "M_max";
    bad.highestRevision = std::numeric_limits<int>::max() - 1;
    const dqvn::QsoRecord updated = store.record_ack(id, 0, bucket, bad);
    CPPUNIT_ASSERT_EQUAL(
        std::numeric_limits<int>::max() - 1,
        *updated.revisions[0].frames[0].acks.back().highestRevision);
    const dqvn::SubmissionDecision at_max = store.should_skip(
        cli_qso(), "test", record.revisions[0].awards,
        record.revisions[0].callsignSigningKeyFingerprint);
    CPPUNIT_ASSERT(at_max.kind == dqvn::SubmissionDecisionKind::revision_needed);
    CPPUNIT_ASSERT(!at_max.nextRevision.has_value());

    // A malformed locally loaded record carrying highestRevision INT_MAX is
    // reported before dialing, rather than overflowing later.
    nlohmann::json malformed = nlohmann::json::parse(before);
    malformed["revisions"][0]["frames"][0]["acks"].push_back(
        {{"msgId", "M_bad"},
         {"nodeId", node_id},
         {"state", "NACK"},
         {"status", "Revision_needed"},
         {"highestRevision", std::numeric_limits<int>::max()},
         {"storedAt", 200},
         {"receivedAt", 200}});
    write_text(record_path, malformed.dump());

    dqvn_test::TcpListener quiet(AF_INET);
    seed_loopback_peer(home.path(), quiet.port());
    const CommandResult r = run_client_in_config_home(
        home.path(), submission_args(cfg.path()));
    CPPUNIT_ASSERT(r.exit_code != 0);
    const std::string output = r.out + r.err;
    CPPUNIT_ASSERT_MESSAGE("out-of-range revision missing from error: " + output,
                           contains(output, "highestRevision"));
    CPPUNIT_ASSERT_MESSAGE("out-of-range revision dialed a node",
                           !quiet.accept_one(50));
}
