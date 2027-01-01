// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Black-box tests for the client's submission path: the callsign signing key
// it publishes to a node, and the qsoSubmission_v1 frames it sends after it (gh
// issues #53, #56).  The command under test is `submission`, run against a fake
// node that completes the handshake, so the frames the client sends can be read
// and checked field by field.
//
// The client's own key store, and which key the command selects for --mycall,
// are covered in test_client_keys.cpp; what is checked here is the frames built
// from that key: the key message's type, destination, ttl, signature and
// anonymity, the submissions that follow it, and that --dry-run prints every
// frame and contacts no node.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "test_client_common.h"
#include "test_support.h"

#include <Base64.h>
#include <HashProfile.h>
#include <Message.h>
#include <QslCursorStore.h>
#include <Timestamp.h>
#include <crypto/P384KeyPair.h>
#include <crypto/Hash.h>
#include <crypto/KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace
{

using namespace dqvn_client_test;

// What one run of the command sent, as the fake node read it.
struct RunFrames
{
    std::atomic<bool> greeted{false};
    // The clientHello_v1 frame, which carries the client's identity key.
    std::string hello;
    // Every frame the client sent, in arrival order.
    std::vector<std::string> frames;

    // The frames of one message type, in arrival order.
    std::vector<std::string> of_type(const std::string& msg_type) const
    {
        return frames_of_type(frames, msg_type);
    }
};

// How the fake node answers each qsoSubmission_v1 frame it reads.  The default
// is an ACK/Success from the fake node; the other modes exercise the NACK and
// error_v1 logging and the wait timing out without an answer.
enum class FakeReply
{
    Ack,
    NackDuplicate,
    Mixed,
    ErrorBadFormat,
    None,
};

struct FakeNodeBehavior
{
    FakeReply reply = FakeReply::Ack;
    int highest_revision = 3;
    std::string error_detail = "matchHash is not 32 bytes";
};

// A qsoSubmissionAck_v1 frame the fake node sends back to the client: a
// source-routed reply addressed to the submitting client, signed with the fake
// node's identity key, with the one-hop route consisting of the client itself.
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

// An error_v1 frame the fake node answers a submission with.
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

// The fake node's side of one run: greet the client, capture the clientHello_v1
// frame, and read every frame the client sends until it closes the connection,
// answering each qsoSubmission_v1 frame according to `behavior`.  A run that
// sends nothing leaves `frames` empty rather than failing here, so a test
// asserts on what did and did not arrive.
void
serve_submission_run_with_behavior(dqvn_test::TcpListener& listener,
                                   const std::string& fake_node_id,
                                   uint16_t fake_port,
                                   const dqvn::crypto::P384KeyPair& node_key,
                                   RunFrames& run,
                                   const FakeNodeBehavior& behavior)
{
    dqvn::ComponentState server_state(fake_node_id);
    const std::string hello = greet_client(listener, server_state, fake_port, node_key);
    if (hello.empty())
        return;
    run.greeted.store(true);
    run.hello = hello;
    const std::string client_id = dqvn::Message::deserialize(hello).header().src;

    int submission_index = 0;
    for (int i = 0; i < 16; ++i) {
        const std::optional<std::string> line = listener.try_recv_line(5000);
        if (!line)
            break;
        run.frames.push_back(*line);
        try {
            const dqvn::Message msg = dqvn::Message::deserialize(*line);
            if (msg.header().msgType == "subscribeReq_v1") {
                const auto& req =
                    static_cast<const dqvn::SubscribeReqPayload&>(msg.payload());
                auto resp = std::make_unique<dqvn::SubscribeRespPayload>();
                resp->callsigns = req.callsigns;
                dqvn::Message response(std::move(resp), server_state, client_id,
                                       dqvn::now() + 30);
                listener.send_all(response.serialize());
                continue;
            }
            if (msg.header().msgType != "qsoSubmission_v1")
                continue;
            const auto& sub =
                static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());
            FakeReply reply = behavior.reply;
            if (reply == FakeReply::Mixed) {
                if (submission_index == 0)
                    reply = FakeReply::Ack;
                else if (submission_index == 1)
                    reply = FakeReply::NackDuplicate;
                else
                    reply = FakeReply::ErrorBadFormat;
            }
            ++submission_index;
            if (reply == FakeReply::Ack) {
                listener.send_all(make_ack_frame(server_state, client_id,
                                                 msg.header().msgId, sub.matchHash,
                                                 "ACK", "Success", std::nullopt)
                                      .serialize());
            } else if (reply == FakeReply::NackDuplicate) {
                listener.send_all(make_ack_frame(server_state, client_id,
                                                 msg.header().msgId, sub.matchHash,
                                                 "NACK", "Duplicate",
                                                 behavior.highest_revision)
                                      .serialize());
            } else if (reply == FakeReply::ErrorBadFormat) {
                listener.send_all(make_error_frame(server_state, client_id,
                                                   msg.header().msgId,
                                                   dqvn::ERR_SUBMISSION_BAD_FORMAT,
                                                   behavior.error_detail)
                                      .serialize());
            }
        } catch (...) {
            // A frame that does not parse is just recorded for the test.
        }
    }
    listener.close_connection();
}

void
serve_submission_run(dqvn_test::TcpListener& listener,
                     const std::string& fake_node_id,
                     uint16_t fake_port,
                     const dqvn::crypto::P384KeyPair& node_key,
                     RunFrames& run)
{
    serve_submission_run_with_behavior(listener, fake_node_id, fake_port, node_key,
                                       run, FakeNodeBehavior());
}

// Serve one run with a behavior other than the default ACK.
void
serve_submission_run_reply(dqvn_test::TcpListener& listener,
                           const std::string& fake_node_id,
                           uint16_t fake_port,
                           const dqvn::crypto::P384KeyPair& node_key,
                           RunFrames& run,
                           const FakeNodeBehavior& behavior)
{
    serve_submission_run_with_behavior(listener, fake_node_id, fake_port, node_key,
                                       run, behavior);
}

// The identity key the client greeted with, parsed from its clientHello_v1
// frame: what a node verifies the client's later frames against.
std::shared_ptr<const dqvn::crypto::KeyPair>
client_identity_key(const std::string& hello_frame)
{
    const dqvn::Message hello = dqvn::Message::deserialize(hello_frame);
    const auto& payload =
        static_cast<const dqvn::ClientHelloPayload&>(hello.payload());
    return dqvn::crypto::KeyPair::load_public_key_pem(payload.publicKey);
}

// The decoded callsignSigningKey_v1 payload of a frame.
dqvn::CallsignSigningKeyPayload
key_payload_of(const std::string& frame)
{
    const dqvn::Message msg = dqvn::Message::deserialize(frame);
    return static_cast<const dqvn::CallsignSigningKeyPayload&>(msg.payload());
}

// How many lines of `text` contain `needle`.
std::size_t
count_lines_containing(const std::string& text, const std::string& needle)
{
    std::istringstream in(text);
    std::string line;
    std::size_t count = 0;
    while (std::getline(in, line)) {
        if (line.find(needle) != std::string::npos)
            ++count;
    }
    return count;
}

// The message types of a run's frames, in arrival order, as one string: what a
// test asserts the whole run against, and what a failure prints.
std::string
type_list(const std::vector<std::string>& frames)
{
    std::string joined;
    for (const std::string& frame : frames) {
        if (!joined.empty())
            joined += ", ";
        joined += dqvn::Message::deserialize(frame).header().msgType;
    }
    return joined;
}

// The decoded qsoSubmission_v1 payload of a frame.
dqvn::QsoSubmissionPayload
submission_payload_of(const std::string& frame)
{
    const dqvn::Message msg = dqvn::Message::deserialize(frame);
    return static_cast<const dqvn::QsoSubmissionPayload&>(msg.payload());
}

// The decoded subscribeReq_v1 payload of a frame.
dqvn::SubscribeReqPayload
subscribe_payload_of(const std::string& frame)
{
    const dqvn::Message msg = dqvn::Message::deserialize(frame);
    return static_cast<const dqvn::SubscribeReqPayload&>(msg.payload());
}

// The key lookup the node applies to a submission (validate_qso_submission_
// payload's `key_known`): true for the fingerprint the run published, false for
// any other, which is what makes an unknown key a rejection.
class KnownKeyLookup
{
public:
    explicit KnownKeyLookup(std::string fingerprint)
        : fingerprint_(std::move(fingerprint))
    {
    }

    bool operator()(const std::string& fingerprint) const
    {
        return fingerprint == fingerprint_;
    }

private:
    std::string fingerprint_;
};

// The arguments every run in this file uses, minus the config file: one QSO on
// 20m SSB, submitted as `mycall` against W2DEF, at `verbosity`.  The default
// verbosity is --quiet, so standard output carries the run's own result and not
// the log (--dry-run shares that stream with the log otherwise); the test that
// inspects the log asks for --trace instead.
// Most runs give --ack-timeout 1 so a test does not wait the 25-second default
// acknowledgement window (the wait runs its full length even after an answer);
// `ack_timeout` "" leaves the option off.
std::vector<std::string> submission_args(const std::string& mycall = "K1ABC",
                                         const std::string& verbosity = "--quiet",
                                         const std::string& ack_timeout = "1")
{
    std::vector<std::string> args = {
        "submission",
        "--no-discovery",
        verbosity,
        "--mycall", mycall,
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
    };
    if (!ack_timeout.empty()) {
        args.push_back("--ack-timeout");
        args.push_back(ack_timeout);
    }
    return args;
}

// The 2026 hash profile network_config() configures for the test network,
// mirrored here so a test can hash a literal DQ15 match string and compare it
// with the matchHash the client published.
dqvn::HashProfile
standard_2026_profile()
{
    dqvn::HashProfile profile;
    profile.algorithm = "argon2id";
    profile.version = "1.3";
    profile.salt = kStandardSalt2026;
    profile.iterations = kTestHashIterations;
    profile.memory_mib = kTestHashMemoryMib;
    profile.parallelism = kTestHashParallelism;
    profile.first_year = 0;
    profile.last_year = 2026;
    return profile;
}

// The URL-safe base64 matchHash of a literal DQ15 match string: the first 32
// bytes of its Argon2id long hash under the standard 2026 profile, which is
// what Qso::create_submissions() publishes as matchHash (the second half is
// the AES key).
std::string
expected_match_hash(const std::string& match_string)
{
    const std::vector<uint8_t> long_hash =
        dqvn::crypto::Hash::hash(match_string, standard_2026_profile());
    return dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(long_hash.begin(), long_hash.begin() + 32));
}

// The single bucket of a one-bucket, 5-minute test network that contains
// `utc_time`.
int64_t
bucket_for(const std::string& utc_time)
{
    const std::vector<int64_t> buckets = dqvn::Timestamp::get_timestamp_buckets(
        dqvn::Timestamp::parse_iso(utc_time), 1, 5);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), buckets.size());
    return buckets.at(0);
}

// The QSO field options for one dry-run submission at `utctime`, with any
// optional flags (`--their-band`, `--their-mode`, `--sat`) appended.
std::vector<std::string>
one_bucket_qso_args(const std::string& mycall,
                    const std::string& theircall,
                    const std::string& band,
                    const std::string& mode,
                    const std::string& utctime = "2026-04-10T12:01:00Z",
                    const std::vector<std::string>& extra = {})
{
    std::vector<std::string> args = {
        "--mycall", mycall,
        "--theircall", theircall,
        "--utctime", utctime,
        "--band", band,
        "--mode", mode,
    };
    args.insert(args.end(), extra.begin(), extra.end());
    return args;
}

// Run `submission --dry-run` with a one-bucket test network and return the
// matchHash of each printed submission.
std::vector<std::string>
dry_run_match_hashes(const std::string& home,
                     const std::string& cfg_path,
                     const std::vector<std::string>& qso_args)
{
    std::vector<std::string> args = {
        "submission", "--dry-run", "--no-discovery", "--quiet",
        "--config", cfg_path,
    };
    args.insert(args.end(), qso_args.begin(), qso_args.end());
    const CommandResult r = run_client_in_config_home(home, args);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE(r.err, r.err.empty());
    const nlohmann::json printed = nlohmann::json::parse(r.out);
    CPPUNIT_ASSERT(printed.is_array());
    CPPUNIT_ASSERT(printed.size() >= 2);
    std::vector<std::string> hashes;
    for (std::size_t i = 1; i < printed.size(); ++i) {
        CPPUNIT_ASSERT(printed[i].contains("matchHash"));
        hashes.push_back(printed[i]["matchHash"].get<std::string>());
    }
    return hashes;
}

// A loopback listener that accepts every connection and closes it at once, so
// the client's attempt fails immediately after the TCP connect (on the hello
// read) rather than at connect.  A refused loopback connect is immediate on
// POSIX but takes over a second per attempt on Windows while the stack
// retransmits the SYN, which would swamp the retry-backoff timing a test
// measures.  The serving thread is stopped and joined on destruction, so an
// assertion failure cannot leave a joinable thread behind (std::terminate) or
// block the join waiting for connections that never come.
class ImmediateCloseServer
{
public:
    ImmediateCloseServer()
        : listener_(AF_INET)
    {
        thread_ = std::thread(&ImmediateCloseServer::serve, this);
    }

    ~ImmediateCloseServer()
    {
        stop_.store(true);
        if (thread_.joinable())
            thread_.join();
    }

    ImmediateCloseServer(const ImmediateCloseServer&) = delete;
    ImmediateCloseServer& operator=(const ImmediateCloseServer&) = delete;

    uint16_t
    port() const
    {
        return listener_.port();
    }

private:
    void
    serve()
    {
        while (!stop_.load()) {
            if (listener_.accept_one(20))
                listener_.close_connection();
        }
    }

    // Declared before the thread that uses them, so they outlive it.
    dqvn_test::TcpListener listener_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

} // namespace

// Suite for the frames the client sends when it submits a QSO.
class ClientSubmitSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientSubmitSuite);
    CPPUNIT_TEST(testPublishesTheCallsignSigningKey);
    CPPUNIT_TEST(testSendsOneSubmissionPerBucketAfterTheKey);
    CPPUNIT_TEST(testSubscribeRequestPrecedesTheKey);
    CPPUNIT_TEST(testSubscribeRequestUsesSavedCursor);
    CPPUNIT_TEST(testSubscribeOptionOnSubmissionExpandsPatterns);
    CPPUNIT_TEST(testSubmissionsPassTheNodeStructuralCheck);
    CPPUNIT_TEST(testPublishedKeySignatureAndAnonymity);
    CPPUNIT_TEST(testConfiguredTtlReachesTheWire);
    CPPUNIT_TEST(testDryRunPrintsEveryFrameAndContactsNoNode);
    CPPUNIT_TEST(testTraceLogsThePublishedKey);
    CPPUNIT_TEST(testAckLogsTheNodeId);
    CPPUNIT_TEST(testNackLogsReasonAndHighestRevision);
    CPPUNIT_TEST(testErrorLogsErrorTypeAndDetail);
    CPPUNIT_TEST(testWaitTimesOutWithoutAck);
    CPPUNIT_TEST(testWaitCompleteSummaryReportsAllAnswered);
    CPPUNIT_TEST(testMixedAckSummaryCountsAllAnswers);
    CPPUNIT_TEST(testAckTimeoutOptionCanSetWaitAndRejectsZero);
    CPPUNIT_TEST(testCallsignKeyCommandBroadcastsKey);
    CPPUNIT_TEST(testCallsignKeyCommandGeneratesAndBroadcasts);
    CPPUNIT_TEST(testCallsignKeySendAttemptsEveryPeerOnEachRun);
    CPPUNIT_TEST(testOptionalFieldsReachMatchString);
    CPPUNIT_TEST(testSatelliteSpellingsHashAsCanonicalName);
    CPPUNIT_TEST(testOppositePerspectivesProduceIdenticalHashes);
    CPPUNIT_TEST(testInvalidOtherStationFieldsAreRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPublishesTheCallsignSigningKey();
    void testSendsOneSubmissionPerBucketAfterTheKey();
    void testSubscribeRequestPrecedesTheKey();
    void testSubscribeRequestUsesSavedCursor();
    void testSubscribeOptionOnSubmissionExpandsPatterns();
    void testSubmissionsPassTheNodeStructuralCheck();
    void testPublishedKeySignatureAndAnonymity();
    void testConfiguredTtlReachesTheWire();
    void testDryRunPrintsEveryFrameAndContactsNoNode();
    void testTraceLogsThePublishedKey();
    void testAckLogsTheNodeId();
    void testNackLogsReasonAndHighestRevision();
    void testErrorLogsErrorTypeAndDetail();
    void testWaitTimesOutWithoutAck();
    void testWaitCompleteSummaryReportsAllAnswered();
    void testMixedAckSummaryCountsAllAnswers();
    void testAckTimeoutOptionCanSetWaitAndRejectsZero();
    void testCallsignKeyCommandBroadcastsKey();
    void testCallsignKeyCommandGeneratesAndBroadcasts();
    void testCallsignKeySendAttemptsEveryPeerOnEachRun();
    void testOptionalFieldsReachMatchString();
    void testSatelliteSpellingsHashAsCanonicalName();
    void testOppositePerspectivesProduceIdenticalHashes();
    void testInvalidOtherStationFieldsAreRejected();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientSubmitSuite);

// The run's shape: the client dials the fake node, greets it, and sends a
// callsignSigningKey_v1 naming the key the submissions are signed under -- the
// key the store holds for --mycall, by fingerprint, with dest "*" so the node
// relays it to its peers.
void
ClientSubmitSuite::testPublishesTheCallsignSigningKey()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const dqvn::crypto::P384KeyPair callsign_key =
        dqvn::crypto::P384KeyPair::generate();
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", callsign_key);
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args();
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", run.greeted.load());

    const std::vector<std::string> key_frames = run.of_type("callsignSigningKey_v1");
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the callsignSigningKey_v1 frame never arrived",
                                 static_cast<std::size_t>(1), key_frames.size());

    const dqvn::Message msg = dqvn::Message::deserialize(key_frames[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("callsignSigningKey_v1"), msg.header().msgType);
    // A broadcast: the node keeps the key and relays the frame onward, so one
    // node is enough to publish it.
    CPPUNIT_ASSERT_EQUAL(std::string("*"), msg.header().dest);
    // The client's own id originates the frame, and the shipped
    // client.initialTtlMultihop gives it the full budget.
    CPPUNIT_ASSERT_EQUAL(std::string("C_"), msg.header().src.substr(0, 2));
    CPPUNIT_ASSERT_EQUAL(30, msg.header().ttl);

    // The payload names the callsign key the store holds, by PEM and by
    // fingerprint, and nothing else.
    const dqvn::CallsignSigningKeyPayload payload = key_payload_of(key_frames[0]);
    CPPUNIT_ASSERT_EQUAL(callsign_key.public_key_pem(), payload.publicKey);
    CPPUNIT_ASSERT_EQUAL(callsign_key.fingerprint_wire(),
                         payload.publicKeyFingerprint);
    CPPUNIT_ASSERT(payload.validate().empty());

    // The published key is the one the submissions name, which is what makes
    // the pair usable: a node holds the key the submissions reference.
    const std::vector<std::string> submissions = run.of_type("qsoSubmission_v1");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), submissions.size());
    for (const std::string& frame : submissions) {
        CPPUNIT_ASSERT_EQUAL(callsign_key.fingerprint_wire(),
                             submission_payload_of(frame).publicKeyFingerprint);
    }
}

// One submission per timestamp bucket, sent after the key and before the
// goodbye, each a broadcast the node keeps: the frames the command used to
// print, now on the wire, in the order protocol.md requires.
void
ClientSubmitSuite::testSendsOneSubmissionPerBucketAfterTheKey()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args();
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", run.greeted.load());

    // The whole run: the key message, one submission per bucket (three, for
    // this network's numBuckets), and the goodbye that ends it.  The key has to
    // be first: a submission names it by fingerprint alone.
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the run sent other frames, or sent them out of order",
                                 std::string("callsignSigningKey_v1, qsoSubmission_v1, "
                                             "qsoSubmission_v1, qsoSubmission_v1, "
                                             "goodbye_v1"),
                                 type_list(run.frames));

    // Every submission is a broadcast with the configured ttl, and its match
    // hash is the one for its own bucket: three buckets are three hashes, which
    // is what tolerates the clock skew between the two stations.
    std::vector<std::string> match_hashes;
    for (const std::string& frame : run.of_type("qsoSubmission_v1")) {
        const dqvn::Message msg = dqvn::Message::deserialize(frame);
        CPPUNIT_ASSERT_EQUAL(std::string("*"), msg.header().dest);
        CPPUNIT_ASSERT_EQUAL(30, msg.header().ttl);
        match_hashes.push_back(submission_payload_of(frame).matchHash);
    }
    std::vector<std::string> sorted = match_hashes;
    std::sort(sorted.begin(), sorted.end());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3),
                         static_cast<std::size_t>(std::unique(sorted.begin(), sorted.end())
                                                  - sorted.begin()));

    // The frames are sent, not printed: standard output carries no submission
    // document.  --dry-run is the mode that prints them.
    CPPUNIT_ASSERT_MESSAGE("the run printed a submission document: " + r.out,
                           !contains(r.out, "matchHash"));
}

// A configured subscription is requested on the submission connection before
// the callsign signing key is published: subscribeReq_v1 is one-hop and names
// the connected node, and the node only delivers qsl_v1 to a subscribed client.
void
ClientSubmitSuite::testSubscribeRequestPrecedesTheKey()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const TempConfigFile cfg(network_config(
        5, 3, kStandardSalt2026, R"({"subscribe": ["K1ABC"]})"));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args("K1ABC", "--debug");
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", run.greeted.load());
    CPPUNIT_ASSERT_MESSAGE("the subscribe response was not handled: " + r.out,
                           contains(r.out, "inbound subscribeResp_v1"));
    CPPUNIT_ASSERT(contains(r.out, "subscription to 1 pattern(s) confirmed"));

    CPPUNIT_ASSERT_EQUAL_MESSAGE("subscribeReq_v1 did not come before the key",
                                 std::string("subscribeReq_v1, callsignSigningKey_v1, "
                                             "qsoSubmission_v1, qsoSubmission_v1, "
                                             "qsoSubmission_v1, goodbye_v1"),
                                 type_list(run.frames));

    const std::vector<std::string> requests = run.of_type("subscribeReq_v1");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), requests.size());
    const dqvn::Message req_msg = dqvn::Message::deserialize(requests[0]);
    // One-hop: addressed to the connected node, not broadcast.
    CPPUNIT_ASSERT_EQUAL(fake_node_id, req_msg.header().dest);
    CPPUNIT_ASSERT_EQUAL(1, req_msg.header().ttl);
    const dqvn::SubscribeReqPayload req = subscribe_payload_of(requests[0]);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), req.callsigns.size());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), req.callsigns[0]);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), req.after);
}

// The subscription catch-up cursor is shared with the subscribe command: a
// saved cursor for the node (minus the configured skew) becomes `after`.
void
ClientSubmitSuite::testSubscribeRequestUsesSavedCursor()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const TempConfigFile cfg(network_config(
        5, 3, kStandardSalt2026,
        R"({"qslCursorSkewSec": 100, "subscribe": ["K1ABC"]})"));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);
    dqvn::QslCursorStore cursors(home.path() + "/client/qsls");
    cursors.advance_cursor(fake_node_id, 5000);

    std::vector<std::string> args = submission_args();
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    const std::vector<std::string> requests = run.of_type("subscribeReq_v1");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), requests.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(4900), subscribe_payload_of(requests[0]).after);
}

// --subscribe on the submission command expands each callsign to the four
// standard glob patterns and the request carries all of them.
void
ClientSubmitSuite::testSubscribeOptionOnSubmissionExpandsPatterns()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args();
    args.push_back("--config");
    args.push_back(cfg.path());
    args.push_back("--subscribe");
    args.push_back("K1ABC");
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    const std::vector<std::string> requests = run.of_type("subscribeReq_v1");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), requests.size());
    const dqvn::SubscribeReqPayload req = subscribe_payload_of(requests[0]);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(4), req.callsigns.size());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), req.callsigns[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC/*"), req.callsigns[1]);
    CPPUNIT_ASSERT_EQUAL(std::string("*/K1ABC"), req.callsigns[2]);
    CPPUNIT_ASSERT_EQUAL(std::string("*/K1ABC/*"), req.callsigns[3]);
    const std::string types = type_list(run.frames);
    CPPUNIT_ASSERT_MESSAGE("subscribeReq_v1 did not come before the key: " + types,
                           types.compare(0, std::string("subscribeReq_v1, ").size(),
                                         "subscribeReq_v1, ") == 0);
}

// The frames a node has to accept: each submission passes the structural check
// the node applies before storing one (DQ8, T18), with the key the run
// published as the key it names.
void
ClientSubmitSuite::testSubmissionsPassTheNodeStructuralCheck()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const dqvn::crypto::P384KeyPair callsign_key =
        dqvn::crypto::P384KeyPair::generate();
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", callsign_key);
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args();
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);

    const std::vector<std::string> submissions = run.of_type("qsoSubmission_v1");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), submissions.size());

    for (const std::string& frame : submissions) {
        const dqvn::QsoSubmissionPayload payload = submission_payload_of(frame);
        // The key the run published is the key the submission names, so the
        // lookup a node resolves it with succeeds.  A submission naming a key
        // no node holds is one a node must refuse.
        const std::string reason = dqvn::validate_qso_submission_payload(
            payload, KnownKeyLookup(callsign_key.fingerprint_wire()));
        CPPUNIT_ASSERT_EQUAL_MESSAGE("the node must refuse a submission this run sent: "
                                         + reason,
                                     std::string(), reason);
    }
}

// The frame a node actually validates: the client's identity signature over
// the payload, and the callsign's absence.  protocol.md is explicit that the
// callsign, and the identity of its holder, must not appear in the message --
// the key is referenced by fingerprint alone, so publishing it reveals nothing
// about who holds it.
void
ClientSubmitSuite::testPublishedKeySignatureAndAnonymity()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("W1AW/3", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args("W1AW/3");
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", run.greeted.load());

    const std::vector<std::string> key_frames = run.of_type("callsignSigningKey_v1");
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the callsignSigningKey_v1 frame never arrived",
                                 static_cast<std::size_t>(1), key_frames.size());

    // The signature is the client's own identity signature, over the payload
    // bytes as they travel: the same two checks a node applies to the frame.
    const dqvn::Message msg = dqvn::Message::deserialize(key_frames[0]);
    CPPUNIT_ASSERT(msg.verify(*client_identity_key(run.hello)));

    // Neither spelling of the callsign, nor the file the key is stored in,
    // appears anywhere in the frame -- and neither does the client's own id in
    // the payload, which carries only the key and its fingerprint.
    for (const char* secret : {"W1AW", "w1aw", "W1AW/3", "W1AW_3"}) {
        CPPUNIT_ASSERT_MESSAGE(std::string("the frame leaks \"") + secret + "\"",
                               !contains(key_frames[0], secret));
    }
}

// The ttl every frame carries is the operator's client.initialTtlMultihop, not
// a value baked into the client: a network with a smaller hop budget gets
// frames that fit it, which is what makes the setting meaningful.
void
ClientSubmitSuite::testConfiguredTtlReachesTheWire()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            R"({ "initialTtlMultihop": 7 })"));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args();
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);

    // Every frame the run sends carries it, the key message included: the
    // submissions are the frames a node relays, and the key message is relayed
    // with them.
    std::size_t counted = 0;
    for (const std::string& frame : run.frames) {
        const dqvn::Message msg = dqvn::Message::deserialize(frame);
        if (msg.header().msgType == "goodbye_v1")
            continue;
        CPPUNIT_ASSERT_EQUAL_MESSAGE(msg.header().msgType + " carries another ttl",
                                     7, msg.header().ttl);
        ++counted;
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(4), counted);
}

// --dry-run is the offline mode: every frame the client would send is printed,
// the callsignSigningKey_v1 message first and the submissions after it, and no
// node is contacted at all.
void
ClientSubmitSuite::testDryRunPrintsEveryFrameAndContactsNoNode()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();

    // The configuration is the one the fake node advertises, so a run that did
    // dial would complete its handshake rather than fail it.
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    // The peer cache holds the fake node, so a run that dialed would reach it
    // and this test would see the connection.
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args();
    args.push_back("--dry-run");
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);

    // The client has exited by now, so an accepted connection would have had to
    // happen before this call.  A run that dialed leaves one waiting.
    CPPUNIT_ASSERT_MESSAGE("--dry-run contacted the fake node",
                           !listener.accept_one(50));

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, 0, r.exit_code);
    const nlohmann::json printed = nlohmann::json::parse(r.out);
    // One key frame and three submissions, in the order they would be sent.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(4), printed.size());
    CPPUNIT_ASSERT(printed[0].contains("publicKey"));
    CPPUNIT_ASSERT(printed[0].contains("publicKeyFingerprint"));
    CPPUNIT_ASSERT(!printed[0].contains("matchHash"));
    for (std::size_t i = 1; i < printed.size(); ++i) {
        CPPUNIT_ASSERT(printed[i].contains("matchHash"));
        CPPUNIT_ASSERT_EQUAL(printed[0]["publicKeyFingerprint"].get<std::string>(),
                             printed[i]["publicKeyFingerprint"].get<std::string>());
    }
}

// --trace shows every message with the existing logging: the frames the client
// sent are printed in full by the connection layer, which is how a run is
// inspected on the wire.
void
ClientSubmitSuite::testTraceLogsThePublishedKey()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const dqvn::crypto::P384KeyPair callsign_key =
        dqvn::crypto::P384KeyPair::generate();
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", callsign_key);
    seed_loopback_peer(home.path(), fake_port);

    // --trace instead of --quiet: this test is about the log.
    std::vector<std::string> args = submission_args("K1ABC", "--trace");
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", run.greeted.load());
    // The trace of the outgoing frames: the message types, and the key the
    // published one carries.
    CPPUNIT_ASSERT_MESSAGE("--trace did not log the outgoing key message",
                           contains(r.out, "Outgoing message to"));
    CPPUNIT_ASSERT(contains(r.out, "callsignSigningKey_v1"));
    CPPUNIT_ASSERT(contains(r.out, "qsoSubmission_v1"));
    CPPUNIT_ASSERT(contains(r.out, callsign_key.fingerprint_wire()));

    // The run's own report of what it published and sent, naming the node it
    // sent to.
    CPPUNIT_ASSERT(contains(r.out, "published the callsign signing key"));
    CPPUNIT_ASSERT_MESSAGE("the publish line names no node: " + r.out,
                           contains(r.out, "to N_fakenode"));
    CPPUNIT_ASSERT(contains(r.out, "4 frame(s) sent to N_fakenode"));
}

// Each ACK the client receives is logged with the ID of the node that sent it:
// the header src of the qsoSubmissionAck_v1 frame, and the frame it answers.
void
ClientSubmitSuite::testAckLogsTheNodeId()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run_reply,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run),
                       FakeNodeBehavior{FakeReply::Ack, 0, ""});

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args("K1ABC", "--trace");
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the ACK was not logged with the node id: " + r.out,
                           contains(r.out, "submission: ACK from N_fakenode"));
    CPPUNIT_ASSERT_MESSAGE("the ACK did not name the submission it answers: " + r.out,
                           contains(r.out, "inResponseTo="));
    CPPUNIT_ASSERT_MESSAGE("the ACK did not carry the matchHash: " + r.out,
                           contains(r.out, "matchHash="));
}

// A NACK is logged with the node that sent it, the reason (status) and the
// highest revision the node already holds.
void
ClientSubmitSuite::testNackLogsReasonAndHighestRevision()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    FakeNodeBehavior behavior;
    behavior.reply = FakeReply::NackDuplicate;
    behavior.highest_revision = 7;
    std::thread server(serve_submission_run_reply,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run),
                       behavior);

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args();
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the NACK was not logged with the node id: " + r.out,
                           contains(r.out, "submission: NACK from N_fakenode"));
    CPPUNIT_ASSERT_MESSAGE("the NACK did not show the reason: " + r.out,
                           contains(r.out, "reason=Duplicate"));
    CPPUNIT_ASSERT_MESSAGE("the NACK did not show the highest revision: " + r.out,
                           contains(r.out, "highestRevision=7"));
}

// An error_v1 answering a submission is logged as an ERROR line with the ERR_*
// symbolic name and the detailed message from the node.
void
ClientSubmitSuite::testErrorLogsErrorTypeAndDetail()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    FakeNodeBehavior behavior;
    behavior.reply = FakeReply::ErrorBadFormat;
    behavior.error_detail = "matchHash is not 32 bytes";
    std::thread server(serve_submission_run_reply,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run),
                       behavior);

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args();
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the error_v1 was not logged as an ERROR line: " + r.out,
                           contains(r.out, "submission: ERROR from N_fakenode"));
    CPPUNIT_ASSERT_MESSAGE("the ERROR line did not carry the ERR_* type: " + r.out,
                           contains(r.out, "ERR_SUBMISSION_BAD_FORMAT"));
    CPPUNIT_ASSERT_MESSAGE("the ERROR line did not carry the detailed message: " + r.out,
                           contains(r.out, "matchHash is not 32 bytes"));
}

// With no answer from the node the wait ends at the ack timeout and reports
// how many submission frames were answered.
void
ClientSubmitSuite::testWaitTimesOutWithoutAck()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    FakeNodeBehavior behavior;
    behavior.reply = FakeReply::None;
    std::thread server(serve_submission_run_reply,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run),
                       behavior);

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args();
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the timeout was not logged: " + r.out,
                           contains(r.out, "timed out after 1s waiting for acknowledgements"));
    CPPUNIT_ASSERT_MESSAGE("the timeout did not report the unanswered frames: " + r.out,
                           contains(r.out, "0 of 3 submission frame(s) answered"));
}

// When every submission frame has been answered, the wait reports the
// complete summary and counts.
void
ClientSubmitSuite::testWaitCompleteSummaryReportsAllAnswered()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args("K1ABC", "--trace");
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE(
        "the successful wait summary was not logged: " + r.out,
        contains(r.out, "wait complete after 1s; all 3 submission frame(s) "
                        "answered (3 ACK(s), 0 NACK(s), 0 error(s))"));
}

// A mix of ACK, NACK and error_v1 answers is correlated per frame and counted
// in the complete summary.
void
ClientSubmitSuite::testMixedAckSummaryCountsAllAnswers()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    FakeNodeBehavior behavior;
    behavior.reply = FakeReply::Mixed;
    behavior.highest_revision = 4;
    std::thread server(serve_submission_run_reply,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run),
                       behavior);

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    std::vector<std::string> args = submission_args("K1ABC", "--trace");
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("ACK line missing: " + r.out,
                           contains(r.out, "submission: ACK from N_fakenode"));
    CPPUNIT_ASSERT_MESSAGE("NACK line missing: " + r.out,
                           contains(r.out, "submission: NACK from N_fakenode"));
    CPPUNIT_ASSERT_MESSAGE("ERROR line missing: " + r.out,
                           contains(r.out, "submission: ERROR from N_fakenode"));
    CPPUNIT_ASSERT_MESSAGE(
        "the mixed-answer summary was not logged: " + r.out,
        contains(r.out, "wait complete after 1s; all 3 submission frame(s) "
                        "answered (1 ACK(s), 1 NACK(s), 1 error(s))"));
}

// --ack-timeout sets the wait for one run and must be positive; --dry-run
// still rejects a bad value without contacting a node.
void
ClientSubmitSuite::testAckTimeoutOptionCanSetWaitAndRejectsZero()
{
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());

    std::vector<std::string> args = submission_args("K1ABC", "--quiet", "");
    args.push_back("--dry-run");
    args.push_back("--ack-timeout");
    args.push_back("0");
    args.push_back("--config");
    args.push_back(cfg.path());
    const CommandResult r = run_client_in_config_home(home.path(), args);

    CPPUNIT_ASSERT_MESSAGE("--ack-timeout 0 was accepted", r.exit_code != 0);
    CPPUNIT_ASSERT_MESSAGE("no diagnostic for --ack-timeout 0: " + r.out + r.err,
                           contains(r.out + r.err,
                                    "ack-timeout must be at least 1 second"));
}

// The callsign-key command's --send: one callsignSigningKey_v1 frame, carrying
// the configured ttl, broadcast to a node, followed by the goodbye and nothing
// else.  The key is the one the store holds for the CALLSIGN argument.
void
ClientSubmitSuite::testCallsignKeyCommandBroadcastsKey()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const dqvn::crypto::P384KeyPair callsign_key =
        dqvn::crypto::P384KeyPair::generate();
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            "{\"initialTtlMultihop\": 12}"));
    const TempKeyHome home("K1ABC", callsign_key);
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"callsign-key", "--no-discovery", "--quiet",
         "--send", "K1ABC", "--config", cfg.path()});
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, EXIT_SUCCESS, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", run.greeted.load());
    CPPUNIT_ASSERT_EQUAL(std::string("callsignSigningKey_v1, goodbye_v1"),
                         type_list(run.frames));

    const std::vector<std::string> key_frames = run.of_type("callsignSigningKey_v1");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), key_frames.size());
    const dqvn::Message msg = dqvn::Message::deserialize(key_frames[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("*"), msg.header().dest);
    CPPUNIT_ASSERT_EQUAL(std::string("C_"), msg.header().src.substr(0, 2));
    CPPUNIT_ASSERT_EQUAL(12, msg.header().ttl);

    const dqvn::CallsignSigningKeyPayload payload = key_payload_of(key_frames[0]);
    CPPUNIT_ASSERT_EQUAL(callsign_key.public_key_pem(), payload.publicKey);
    CPPUNIT_ASSERT_EQUAL(callsign_key.fingerprint_wire(),
                         payload.publicKeyFingerprint);
    CPPUNIT_ASSERT(payload.validate().empty());

    CPPUNIT_ASSERT(contains(r.out, "callsign: K1ABC"));
    CPPUNIT_ASSERT(contains(r.out, callsign_key.fingerprint_wire()));
}

// --generate combined with --send stores a fresh key for the callsign and
// broadcasts it in the same run: what the node receives is the key the store
// now holds.
void
ClientSubmitSuite::testCallsignKeyCommandGeneratesAndBroadcasts()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::P384KeyPair node_key =
        dqvn::crypto::P384KeyPair::generate();

    RunFrames run;
    std::thread server(serve_submission_run,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(run));

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempConfigHome home;
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"callsign-key", "--no-discovery", "--quiet",
         "--send", "--generate", "K1ABC", "--config", cfg.path()});
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, EXIT_SUCCESS, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", run.greeted.load());
    CPPUNIT_ASSERT_EQUAL(std::string("callsignSigningKey_v1, goodbye_v1"),
                         type_list(run.frames));

    const std::string key_path =
        (key_store_dir(home.path()) / "K1ABC.pem").string();
    const std::unique_ptr<dqvn::crypto::KeyPair> stored =
        dqvn::crypto::KeyPair::load_private_key_pem(read_file(key_path));
    const std::vector<std::string> key_frames = run.of_type("callsignSigningKey_v1");
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), key_frames.size());
    const dqvn::CallsignSigningKeyPayload payload = key_payload_of(key_frames[0]);
    CPPUNIT_ASSERT_EQUAL(stored->fingerprint_wire(), payload.publicKeyFingerprint);
    CPPUNIT_ASSERT_EQUAL(stored->public_key_pem(), payload.publicKey);
    CPPUNIT_ASSERT(contains(r.out, stored->fingerprint_wire()));
}

// The client's interactive retry policy: every cached peer is tried up to
// client.maxRetries (3 by default) per run, with a 2 second wait before the
// second attempt and 4 seconds before the third.  The persisted retry state
// (nextRetryAt and a high connectAttemptCount) is ignored by the client but
// failed attempts are still recorded in the peer cache, and a second run makes
// fresh attempts too.
void
ClientSubmitSuite::testCallsignKeySendAttemptsEveryPeerOnEachRun()
{
    // Four distinct loopback listeners that close every accepted connection
    // immediately, so every attempt fails quickly on any platform.
    std::vector<std::unique_ptr<ImmediateCloseServer>> servers;
    std::vector<uint16_t> ports;
    for (int i = 0; i < 4; ++i) {
        servers.push_back(std::make_unique<ImmediateCloseServer>());
        ports.push_back(servers.back()->port());
    }

    // Persisted retry state from the node's point of view: a future nextRetryAt
    // and a high attempt count.  The client must ignore both when selecting
    // peers, while still recording the new failed attempts on top.
    nlohmann::json cache = nlohmann::json::object();
    cache["test"] = nlohmann::json::array();
    for (const uint16_t port : ports) {
        cache["test"].push_back({
            {"address", "127.0.0.1"},
            {"port", port},
            {"connectAttemptCount", 5},
            {"lastAttempt", 100},
            {"nextRetryAt", 4102444800LL},
        });
    }

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::P384KeyPair::generate());
    std::filesystem::create_directories(home.path());
    {
        std::ofstream out(home.path() + "/peer-cache.json");
        out << cache.dump(2) << "\n";
    }

    const std::vector<std::string> args = {
        "callsign-key", "--no-discovery", "--send", "K1ABC",
        "--config", cfg.path()};

    constexpr int kMaxRetries = 3;
    int expected_attempt_count = 5;
    for (int run = 0; run < 2; ++run) {
        const auto started = std::chrono::steady_clock::now();
        const CommandResult r = run_client_in_config_home(home.path(), args);
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started);
        const std::string output = r.out + r.err;
        const std::string run_label = "run " + std::to_string(run + 1);

        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            run_label + " should fail with no reachable peer: " + output,
            1, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(
            run_label + " should reach fatal after every peer is exhausted: "
                + output,
            output.find("[fatal]") != std::string::npos);

        // Each of the four peers gets all three attempts.
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            run_label + " should make 12 attempts: " + output,
            static_cast<std::size_t>(4 * kMaxRetries),
            count_lines_containing(output,
                                   "outbound connection manager: attempting "));
        for (const uint16_t port : ports) {
            const std::string needle =
                "outbound connection manager: attempting 127.0.0.1:"
                + std::to_string(port);
            CPPUNIT_ASSERT_EQUAL_MESSAGE(
                run_label + " should attempt 127.0.0.1:" + std::to_string(port)
                    + " three times: " + output,
                static_cast<std::size_t>(kMaxRetries),
                count_lines_containing(output, needle));
        }

        // 2s + 4s of backoff, not one long stall per peer: the run is
        // interactive (well under the 24s a sequential per-peer retry would
        // take) but still honours the two waits.
        CPPUNIT_ASSERT_MESSAGE(
            run_label + " finished too quickly (" + std::to_string(elapsed.count())
                + "ms); the client backoff was not honoured",
            elapsed >= std::chrono::seconds(5));
        CPPUNIT_ASSERT_MESSAGE(
            run_label + " took too long (" + std::to_string(elapsed.count())
                + "ms); peers were not retried in parallel rounds",
            elapsed < std::chrono::seconds(20));

        // The failed attempts are recorded in the cache rather than cleared:
        // each peer gained one attempt per try.
        expected_attempt_count += kMaxRetries;
        const nlohmann::json persisted =
            nlohmann::json::parse(read_file(home.path() + "/peer-cache.json"));
        CPPUNIT_ASSERT(persisted["test"].is_array());
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(4),
                             persisted["test"].size());
        for (const nlohmann::json& entry : persisted["test"]) {
            CPPUNIT_ASSERT_MESSAGE(
                "expected connectAttemptCount " + std::to_string(expected_attempt_count)
                    + ", got " + entry.dump(),
                entry.at("connectAttemptCount").get<int>() == expected_attempt_count);
            CPPUNIT_ASSERT(entry.at("lastAttempt").get<int64_t>() > 100);
        }
    }
}

// T40: the optional --their-band, --their-mode and --sat options feed the
// crossband, cross-mode and satellite slots of the DQ15 match string.  Each
// shape is checked against the hash of its literal eight-field match string,
// so an option the client dropped would change the hash and fail.
void
ClientSubmitSuite::testOptionalFieldsReachMatchString()
{
    const TempConfigFile cfg(network_config(5, 1, kStandardSalt2026));
    const TempConfigHome home;
    const std::string utc_time = "2026-04-10T12:01:00Z";
    const int64_t bucket = bucket_for(utc_time);
    const std::string b = std::to_string(bucket);

    struct Case
    {
        const char* label;
        std::vector<std::string> args;
        std::string match_string;
    };
    const std::vector<Case> cases = {
        {"ordinary",
         one_bucket_qso_args("K1ABC", "W2DEF", "20m", "SSB", utc_time),
         "K1ABC|W2DEF|20m||SSB|||" + b},
        {"crossband",
         one_bucket_qso_args("AB1C", "W1AW", "160m", "SSB", utc_time,
                             {"--their-band", "80m"}),
         "AB1C|W1AW|160m|80m|SSB|||" + b},
        {"cross-mode",
         one_bucket_qso_args("K2CR", "NE1C", "2m", "SSB", utc_time,
                             {"--their-mode", "CW"}),
         "K2CR|NE1C|2m||SSB|CW||" + b},
        {"satellite",
         one_bucket_qso_args("AB1C", "W1AW", "70cm", "FM", utc_time,
                             {"--sat", "AO-91"}),
         "AB1C|W1AW|70cm||FM||AO91|" + b},
        {"crossband-cross-mode-satellite",
         one_bucket_qso_args("AB1C", "W1AW", "2m", "SSB", utc_time,
                             {"--their-band", "70cm", "--their-mode", "FM",
                              "--sat", "AO 91"}),
         "AB1C|W1AW|2m|70cm|SSB|FM|AO91|" + b},
    };

    for (const Case& c : cases) {
        const std::vector<std::string> hashes =
            dry_run_match_hashes(home.path(), cfg.path(), c.args);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(c.label, static_cast<std::size_t>(1),
                                     hashes.size());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(c.label, expected_match_hash(c.match_string),
                                     hashes.at(0));
    }
}

// DQ15 satellite canonicalization reaches the hash: every M5 spelling of the
// same satellite name normalizes to AO91 and produces the same matchHash.
void
ClientSubmitSuite::testSatelliteSpellingsHashAsCanonicalName()
{
    const TempConfigFile cfg(network_config(5, 1, kStandardSalt2026));
    const TempConfigHome home;
    const std::string utc_time = "2026-04-10T12:01:00Z";
    const std::string expected = expected_match_hash(
        "AB1C|W1AW|70cm||FM||AO91|" + std::to_string(bucket_for(utc_time)));

    for (const char* spelling : {"AO-91", "AO 91", "ao91"}) {
        const std::vector<std::string> hashes = dry_run_match_hashes(
            home.path(), cfg.path(),
            one_bucket_qso_args("AB1C", "W1AW", "70cm", "FM", utc_time,
                                {"--sat", spelling}));
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), hashes.size());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(spelling, expected, hashes.at(0));
    }
}

// A crossband, cross-mode satellite contact logged from both sides through
// the CLI produces identical matchHashes: each station's own values and the
// other station's given values land in the sorted callsign slots (DQ15).
void
ClientSubmitSuite::testOppositePerspectivesProduceIdenticalHashes()
{
    const TempConfigFile cfg(network_config(5, 1, kStandardSalt2026));
    const TempConfigHome home;
    // 12:02 and 12:04 floor to the same 12:00 five-minute bucket.
    const std::string utc_a = "2026-04-10T12:02:00Z";
    const std::string utc_b = "2026-04-10T12:04:00Z";
    const std::string expected = expected_match_hash(
        "AB1C|W1AW|2m|70cm|SSB|FM|AO91|" + std::to_string(bucket_for(utc_a)));

    const std::vector<std::string> side_a = dry_run_match_hashes(
        home.path(), cfg.path(),
        one_bucket_qso_args("AB1C", "W1AW", "2m", "SSB", utc_a,
                            {"--their-band", "70cm", "--their-mode", "FM",
                             "--sat", "AO-91"}));
    const std::vector<std::string> side_b = dry_run_match_hashes(
        home.path(), cfg.path(),
        one_bucket_qso_args("W1AW", "AB1C", "70cm", "FM", utc_b,
                            {"--their-band", "2m", "--their-mode", "SSB",
                             "--sat", "ao 91"}));

    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), side_a.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), side_b.size());
    CPPUNIT_ASSERT_EQUAL(side_a.at(0), side_b.at(0));
    CPPUNIT_ASSERT_EQUAL(expected, side_a.at(0));
}

// A --their-band or --their-mode that the ADIF enumerations do not cover is
// refused by the library's validation before any submission is built.
void
ClientSubmitSuite::testInvalidOtherStationFieldsAreRejected()
{
    const TempConfigFile cfg(network_config(5, 1, kStandardSalt2026));
    const TempConfigHome home;
    const std::vector<std::vector<std::string>> invalid = {
        {"--their-band", "5MHz"},
        {"--their-mode", "FOOBAR"},
    };

    for (const std::vector<std::string>& bad : invalid) {
        std::vector<std::string> args = {
            "submission", "--dry-run", "--no-discovery", "--quiet",
            "--config", cfg.path(),
        };
        const std::vector<std::string> qso = one_bucket_qso_args(
            "K1ABC", "W2DEF", "20m", "SSB", "2026-04-10T12:01:00Z", bad);
        args.insert(args.end(), qso.begin(), qso.end());
        const CommandResult r = run_client_in_config_home(home.path(), args);
        CPPUNIT_ASSERT_MESSAGE(bad.at(1) + " was accepted", r.exit_code != 0);
        CPPUNIT_ASSERT_MESSAGE("no validation diagnostic: " + r.out + r.err,
                               contains(r.out + r.err, "failed validation"));
    }
}
