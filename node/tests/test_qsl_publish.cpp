// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

// Tests for node QSL generation, signing and publication (T56, issue #96):
// the single-signature qsl_v1 payload, persistent published state, the
// unpublished queue after restart, advisory publication, transport retry and
// duplicate suppression, plus a node-level submission driven publication.

#include "test_node_common.h"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <Base64.h>
#include <Bytes.h>
#include <ComponentState.h>
#include <Config.h>
#include <HashProfile.h>
#include <HashTree.h>
#include <Message.h>
#include <Qsl.h>
#include <QslPublisher.h>
#include <QslRecordStore.h>
#include <Qso.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

using namespace dqvn_node_test;

namespace
{

using Ed25519KeyPair = dqvn::crypto::Ed25519KeyPair;

std::string
sign_text(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    return dqvn::Base64::encode_urlsafe(key.sign(data));
}

dqvn::QslBody
make_body(int64_t rev1 = 0, int64_t rev2 = 2)
{
    dqvn::QslBody qsl;
    qsl.qsoDateUtc = "2026-04-10";
    qsl.call1.callsign = "K1ABC";
    qsl.call1.band = "80m";
    qsl.call1.mode = "SSB";
    qsl.call1.revision = rev1;
    qsl.call1.awards = {{"usState", "CT"}};
    qsl.call2.callsign = "W2DEF";
    qsl.call2.band = "80m";
    qsl.call2.mode = "SSB";
    qsl.call2.revision = rev2;
    qsl.call2.awards = {{"usState", "NY"}};
    return qsl;
}

dqvn::QslAdvisory
make_advisory(int64_t revision = 0)
{
    dqvn::QslAdvisory advisory;
    advisory.reason = "revision_conflict";
    advisory.resubmit = {"K1ABC"};
    advisory.revision = {revision};
    return advisory;
}

dqvn::QslSignedByEntry
make_signer(const dqvn::crypto::KeyPair& key,
            const std::string& node_id,
            const std::string& signed_text,
            bool local,
            bool published)
{
    dqvn::QslSignedByEntry entry;
    entry.nodeId = node_id;
    entry.signature = sign_text(key, signed_text);
    entry.nodePublicKeyFingerprint = key.fingerprint_wire();
    entry.local = local;
    entry.published = published;
    return entry;
}

dqvn::QslRecord
make_record(const dqvn::crypto::KeyPair& node_key,
            const std::string& node_id,
            bool with_peer_signature,
            bool with_advisory,
            bool qsl_signature_published,
            bool advisory_signature_published)
{
    dqvn::QslRecord record;
    record.recordVersion = dqvn::QslRecord::kCurrentRecordVersion;
    record.qsl = make_body();
    const dqvn::QslRecordId id = dqvn::qsl_record_id(record.qsl);
    record.qslRecordId = id.hex;
    record.rawQsl = dqvn::canonical_qsl_bytes(record.qsl);
    record.firstSeenAt = 100;
    record.updatedAt = 100;
    record.signedBy.push_back(make_signer(node_key,
                                          node_id,
                                          record.rawQsl,
                                          true,
                                          qsl_signature_published));
    if (with_peer_signature) {
        const Ed25519KeyPair peer_key = Ed25519KeyPair::generate();
        record.signedBy.push_back(make_signer(peer_key,
                                              "N_peernode1",
                                              record.rawQsl,
                                              false,
                                              false));
    }
    if (with_advisory) {
        dqvn::QslAdvisoryRecord advisory_record;
        advisory_record.advisory = make_advisory(record.qsl.call1.revision);
        const std::string text =
            id.wire + "|" + dqvn::canonical_advisory_bytes(advisory_record.advisory);
        advisory_record.signedBy.push_back(make_signer(node_key,
                                                       node_id,
                                                       text,
                                                       true,
                                                       advisory_signature_published));
        if (with_peer_signature) {
            const Ed25519KeyPair peer_key = Ed25519KeyPair::generate();
            advisory_record.signedBy.push_back(make_signer(peer_key,
                                                           "N_peernode1",
                                                           text,
                                                           false,
                                                           false));
        }
        record.advisories.push_back(advisory_record);
    }
    return record;
}

std::shared_ptr<Ed25519KeyPair>
make_shared_key()
{
    return std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
}

struct RecordingSender
{
    dqvn::QslPublisher::BroadcastResult result =
        dqvn::QslPublisher::BroadcastResult::sent;
    std::vector<dqvn::Message> messages;

    dqvn::QslPublisher::BroadcastResult operator()(const dqvn::Message& msg)
    {
        messages.push_back(msg);
        return result;
    }
};

std::string
decode_payload(const std::string& frame)
{
    const nlohmann::json header = nlohmann::json::parse(frame);
    const std::vector<uint8_t> raw =
        dqvn::Base64::decode(header.at("payload").get<std::string>());
    return std::string(raw.begin(), raw.end());
}

std::string
make_callsign_key_frame(const Ed25519KeyPair& signing_key)
{
    dqvn::ComponentState client(kTestClientId);
    client.set_keypair(test_keypair());
    auto payload = std::make_unique<dqvn::CallsignSigningKeyPayload>(
        dqvn::CallsignSigningKeyPayload::from_keypair(signing_key));
    dqvn::Message msg(std::move(payload), client);
    return msg.serialize();
}

std::string
make_submission_wire(const nlohmann::json& submission)
{
    dqvn::ComponentState client(kTestClientId);
    client.set_keypair(test_keypair());
    auto payload = std::make_unique<dqvn::QsoSubmissionPayload>();
    payload->matchHash = submission.at("matchHash").get<std::string>();
    payload->revision = submission.at("revision").get<int>();
    payload->payload = submission.at("payload").get<std::string>();
    payload->keypart = submission.at("keypart").get<std::string>();
    payload->signature = submission.at("signature").get<std::string>();
    payload->publicKeyFingerprint =
        submission.at("publicKeyFingerprint").get<std::string>();
    dqvn::Message msg(std::move(payload), client);
    return msg.serialize();
}

std::string
write_qsl_config(const TempConfigHome& home)
{
    const std::string config_path = home.path() + "/qsl-publish-config.jsonc";
    nlohmann::json config;
    config["network"] = "test";
    config["node"] = {
        {"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
        {"storeMinFreeMiB", 0},
        {"pendingMessageTimeoutSec", 60},
        {"submissionsDir", home.path() + "/submissions"},
        {"qslStateDir", home.path() + "/qsl-state"},
        {"qslsDir", home.path() + "/qsls"},
    };
    config["networks"] = nlohmann::json::array({test_network_params()});
    write_file(config_path, config.dump(2) + "\n");
    return config_path;
}

std::vector<dqvn::HashProfile>
test_profiles(const std::string& config_path)
{
    dqvn::config::Config cfg(config_path);
    const std::optional<dqvn::config::Network> active =
        cfg.network_by_name("test");
    if (!active)
        throw std::runtime_error("test: config has no test network profile");
    return active->hash_profiles;
}

struct PeerJoinResult
{
    std::string node_id;
    std::shared_ptr<const dqvn::crypto::KeyPair> node_key;
};

PeerJoinResult
join_node_peer(TcpClient& peer,
               NodeProcess& proc,
               const std::string& peer_id,
               const std::shared_ptr<Ed25519KeyPair>& peer_key,
               std::size_t established_before)
{
    const std::string hello = peer.recv_line_raw(3000);
    const nlohmann::json header = nlohmann::json::parse(hello);
    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                         header.at("msgType").get<std::string>());
    PeerJoinResult joined;
    joined.node_id = header.at("src").get<std::string>();
    const std::string hello_payload = decode_payload(hello);
    const nlohmann::json hello_json = nlohmann::json::parse(hello_payload);
    joined.node_key = std::shared_ptr<const dqvn::crypto::KeyPair>(
        dqvn::crypto::KeyPair::load_public_key_pem(
            hello_json.at("publicKey").get<std::string>())
            .release());
    peer.send_line(make_node_hello_as(peer_id, peer_key));
    CPPUNIT_ASSERT(wait_for_output_count(
        proc, "hello_wait -> established", established_before + 1, 3000));
    // The sync driver sends its initial probe on connect.
    const std::string initial = peer.recv_line_raw(3000);
    CPPUNIT_ASSERT_EQUAL(std::string("submissionsSyncReq_v1"),
                         nlohmann::json::parse(initial).at("msgType").get<std::string>());
    return joined;
}

std::optional<std::string>
wait_for_qsl_v1(TcpClient& peer, int timeout_ms)
{
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const long remaining = static_cast<long>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count());
        if (remaining <= 0)
            return std::nullopt;
        const std::optional<std::string> line =
            peer.try_recv_line_raw(static_cast<int>(remaining));
        if (!line)
            return std::nullopt;
        const nlohmann::json header = nlohmann::json::parse(*line);
        if (header.value("msgType", std::string()) == "qsl_v1")
            return line;
    }
}

} // namespace

class QslPublisherSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslPublisherSuite);
    CPPUNIT_TEST(testBuildPayloadOnlyLocalAttestations);
    CPPUNIT_TEST(testPublishMarksPublishedAndSuppressesDuplicate);
    CPPUNIT_TEST(testNoPeersAndFailureRetry);
    CPPUNIT_TEST(testStartupQueueUnpublishedAndAdvisoryOnly);
    CPPUNIT_TEST(testBuildRejectsRecordWithoutVerifiedLocalSignature);
    CPPUNIT_TEST(testBuildEnforcesMaxSignatures);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testBuildPayloadOnlyLocalAttestations();
    void testPublishMarksPublishedAndSuppressesDuplicate();
    void testNoPeersAndFailureRetry();
    void testStartupQueueUnpublishedAndAdvisoryOnly();
    void testBuildRejectsRecordWithoutVerifiedLocalSignature();
    void testBuildEnforcesMaxSignatures();

private:
    fs::path qsls_dir() const { return dir_->path() / "qsls"; }
    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslPublisherSuite);

void
QslPublisherSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-qsl-publisher-");
}

void
QslPublisherSuite::tearDown()
{
    dir_.reset();
}

void
QslPublisherSuite::testBuildPayloadOnlyLocalAttestations()
{
    const std::shared_ptr<Ed25519KeyPair> node_key = make_shared_key();
    const dqvn::QslRecord record =
        make_record(*node_key, "N_pubnode1", true, true, false, false);
    std::string error;
    const std::unique_ptr<dqvn::QslPayload> payload =
        dqvn::QslPublisher::build_payload(record, "N_pubnode1", *node_key, &error);
    CPPUNIT_ASSERT_MESSAGE(error, payload != nullptr);
    CPPUNIT_ASSERT_EQUAL(dqvn::qsl_record_id(record.qsl).wire, payload->id);
    CPPUNIT_ASSERT_EQUAL(record.rawQsl, payload->raw_qsl_json);
    CPPUNIT_ASSERT_EQUAL(record.qsl.call1.revision, payload->qsl.call1.revision);
    CPPUNIT_ASSERT_EQUAL(record.qsl.call2.revision, payload->qsl.call2.revision);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_pubnode1"), payload->signedBy[0].id);
    CPPUNIT_ASSERT_EQUAL(node_key->fingerprint_wire(),
                         payload->signedBy[0].publicKeyFingerprint);
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(
        record.rawQsl, *node_key, payload->signedBy[0].signature));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload->advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload->advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_pubnode1"),
                         payload->advisories[0].signedBy[0].id);
    CPPUNIT_ASSERT(dqvn::verify_advisory_signature(
        payload->id,
        payload->advisories[0].advisory,
        *node_key,
        payload->advisories[0].signedBy[0].signature));
    CPPUNIT_ASSERT_EQUAL(std::string("revision_conflict"),
                         payload->advisories[0].advisory.reason);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         payload->advisories[0].advisory.resubmit.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(0),
                         payload->advisories[0].advisory.revision[0]);
    CPPUNIT_ASSERT_EQUAL(std::string(), payload->validate());
}

void
QslPublisherSuite::testPublishMarksPublishedAndSuppressesDuplicate()
{
    const std::shared_ptr<Ed25519KeyPair> node_key = make_shared_key();
    dqvn::ComponentState node("N_pubnode1");
    node.set_keypair(node_key);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    const dqvn::QslRecord record =
        make_record(*node_key, "N_pubnode1", true, true, false, false);
    qsls.create(record);

    boost::asio::io_context io;
    dqvn::QslPublisher publisher(io, node, qsls);
    RecordingSender sender;
    publisher.set_broadcast_sender(std::ref(sender));

    CPPUNIT_ASSERT(publisher.enqueue(record));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), publisher.pending_count());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sender.messages.size());
    const dqvn::Message& msg = sender.messages[0];
    CPPUNIT_ASSERT_EQUAL(std::string("qsl_v1"), msg.header().msgType);
    CPPUNIT_ASSERT_EQUAL(std::string("N_pubnode1"), msg.header().src);
    CPPUNIT_ASSERT_EQUAL(std::string("*"), msg.header().dest);
    msg.validate_outgoing("N_pubnode1", node_key.get(), 60);
    const auto& payload = static_cast<const dqvn::QslPayload&>(msg.payload());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_pubnode1"), payload.signedBy[0].id);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         payload.advisories[0].signedBy.size());

    const dqvn::QslRecord stored = *qsls.load(record.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.signedBy.size());
    CPPUNIT_ASSERT(stored.signedBy[0].local);
    CPPUNIT_ASSERT(stored.signedBy[0].published);
    CPPUNIT_ASSERT(!stored.signedBy[1].local);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.advisories[0].signedBy.size());
    CPPUNIT_ASSERT(stored.advisories[0].signedBy[0].published);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), publisher.stats().notices_sent);

    // A stale snapshot, a repeated enqueue and a store scan send nothing.
    CPPUNIT_ASSERT(!publisher.enqueue(record));
    publisher.publish_pending();
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), publisher.queue_unpublished());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sender.messages.size());

    // A fresh publisher over the same store also sees nothing unpublished.
    boost::asio::io_context io2;
    dqvn::QslPublisher second(io2, node, qsls);
    RecordingSender sender2;
    second.set_broadcast_sender(std::ref(sender2));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), second.queue_unpublished());
    CPPUNIT_ASSERT(sender2.messages.empty());
}

void
QslPublisherSuite::testNoPeersAndFailureRetry()
{
    const std::shared_ptr<Ed25519KeyPair> node_key = make_shared_key();
    dqvn::ComponentState node("N_pubnode1");
    node.set_keypair(node_key);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    const dqvn::QslRecord record =
        make_record(*node_key, "N_pubnode1", false, false, false, false);
    qsls.create(record);

    boost::asio::io_context io;
    dqvn::QslPublisher publisher(io, node, qsls);
    RecordingSender sender;
    sender.result = dqvn::QslPublisher::BroadcastResult::no_peers;
    publisher.set_broadcast_sender(std::ref(sender));

    CPPUNIT_ASSERT(publisher.enqueue(record));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.pending_count());
    CPPUNIT_ASSERT(!qsls.load(record.qslRecordId)->signedBy[0].published);
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), publisher.stats().notices_sent);

    sender.result = dqvn::QslPublisher::BroadcastResult::sent;
    publisher.publish_pending();
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), publisher.pending_count());
    CPPUNIT_ASSERT(qsls.load(record.qslRecordId)->signedBy[0].published);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), publisher.stats().notices_sent);

    dqvn::QslRecord second_record =
        make_record(*node_key, "N_pubnode1", false, false, false, false);
    second_record.qsl.call1.revision = 1;
    second_record.qslRecordId = dqvn::qsl_record_id(second_record.qsl).hex;
    second_record.rawQsl = dqvn::canonical_qsl_bytes(second_record.qsl);
    second_record.signedBy.clear();
    second_record.advisories.clear();
    second_record.signedBy.push_back(make_signer(*node_key,
                                                 "N_pubnode1",
                                                 second_record.rawQsl,
                                                 true,
                                                 false));
    qsls.create(second_record);
    RecordingSender failing;
    failing.result = dqvn::QslPublisher::BroadcastResult::failed;
    publisher.set_broadcast_sender(std::ref(failing));
    CPPUNIT_ASSERT(publisher.enqueue(second_record));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.pending_count());
    CPPUNIT_ASSERT(!qsls.load(second_record.qslRecordId)->signedBy[0].published);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), publisher.stats().send_failures);
}

void
QslPublisherSuite::testStartupQueueUnpublishedAndAdvisoryOnly()
{
    const std::shared_ptr<Ed25519KeyPair> node_key = make_shared_key();
    dqvn::ComponentState node("N_pubnode1");
    node.set_keypair(node_key);
    dqvn::QslRecordStore qsls(qsls_dir().string());
    const dqvn::QslRecord record =
        make_record(*node_key, "N_pubnode1", false, true, true, false);
    qsls.create(record);

    boost::asio::io_context io;
    dqvn::QslPublisher publisher(io, node, qsls);
    RecordingSender sender;
    publisher.set_broadcast_sender(std::ref(sender));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), publisher.queue_unpublished());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), sender.messages.size());
    const auto& payload =
        static_cast<const dqvn::QslPayload&>(sender.messages[0].payload());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload.advisories.size());
    const dqvn::QslRecord stored = *qsls.load(record.qslRecordId);
    CPPUNIT_ASSERT(stored.signedBy[0].published);
    CPPUNIT_ASSERT(stored.advisories[0].signedBy[0].published);
    CPPUNIT_ASSERT_EQUAL(std::size_t(0), publisher.queue_unpublished());
}

void
QslPublisherSuite::testBuildRejectsRecordWithoutVerifiedLocalSignature()
{
    const std::shared_ptr<Ed25519KeyPair> node_key = make_shared_key();
    dqvn::QslRecord record =
        make_record(*node_key, "N_pubnode1", false, false, false, false);
    record.signedBy[0].local = false;
    std::string error;
    CPPUNIT_ASSERT(!dqvn::QslPublisher::build_payload(
        record, "N_pubnode1", *node_key, &error));
    CPPUNIT_ASSERT(!error.empty());

    record.signedBy[0].local = true;
    record.signedBy[0].signature = "AAAA";
    error.clear();
    CPPUNIT_ASSERT(!dqvn::QslPublisher::build_payload(
        record, "N_pubnode1", *node_key, &error));
    CPPUNIT_ASSERT(!error.empty());
}

class NodeQslPublishSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeQslPublishSuite);
    CPPUNIT_TEST(testSubmissionsPublishOneQslBroadcast);
    CPPUNIT_TEST(testUnpublishedRecordPublishedAfterRestart);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubmissionsPublishOneQslBroadcast();
    void testUnpublishedRecordPublishedAfterRestart();
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeQslPublishSuite);

void
NodeQslPublishSuite::testSubmissionsPublishOneQslBroadcast()
{
    TempConfigHome home;
    const std::string config_path = write_qsl_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const std::shared_ptr<Ed25519KeyPair> peer_key = make_shared_key();
    TcpClient peer(AF_INET, kTestPort);
    const PeerJoinResult joined =
        join_node_peer(peer, proc, "N_peer1", peer_key, 0);

    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT_EQUAL(joined.node_id,
                         answer_hello(client, "clientHello_v1"));
    CPPUNIT_ASSERT(wait_for_output_count(
        proc, "hello_wait -> established", 2, 3000));

    const Ed25519KeyPair key1 = Ed25519KeyPair::generate();
    const Ed25519KeyPair key2 = Ed25519KeyPair::generate();
    for (const Ed25519KeyPair* key : {&key1, &key2}) {
        client.send_all(make_callsign_key_frame(*key));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "callsign signing key " + key->fingerprint_wire() + " from "
                + std::string(kTestClientId) + " stored",
            5000));
    }

    const std::vector<dqvn::HashProfile> profiles = test_profiles(config_path);
    dqvn::Qso q1("K1ABC", "W2DEF", "80m", "SSB",
                 std::string("2026-04-10T12:01:00Z"));
    q1.set_awards({{"usState", "CT"}});
    q1.normalize();
    dqvn::Qso q2("W2DEF", "K1ABC", "80m", "SSB",
                 std::string("2026-04-10T12:01:00Z"));
    q2.set_awards({{"usState", "NY"}});
    q2.normalize();
    const std::vector<nlohmann::json> subs1 = q1.create_submissions(key1, 3, 5, profiles);
    const std::vector<nlohmann::json> subs2 = q2.create_submissions(key2, 3, 5, profiles);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), subs1.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), subs2.size());
    for (const nlohmann::json& sub : subs1)
        client.send_all(make_submission_wire(sub));
    for (const nlohmann::json& sub : subs2)
        client.send_all(make_submission_wire(sub));

    const std::optional<std::string> qsl_line = wait_for_qsl_v1(peer, 10000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), qsl_line.has_value());
    const nlohmann::json header = nlohmann::json::parse(*qsl_line);
    CPPUNIT_ASSERT_EQUAL(std::string("qsl_v1"),
                         header.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(joined.node_id, header.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("*"), header.at("dest").get<std::string>());
    const std::string payload_text = decode_payload(*qsl_line);
    const nlohmann::json payload = nlohmann::json::parse(payload_text);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"),
                         payload.at("qsl").at("call1").at("callsign").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"),
                         payload.at("qsl").at("call2").at("callsign").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(int64_t(0),
                         payload.at("qsl").at("call1").at("revision").get<int64_t>());
    CPPUNIT_ASSERT_EQUAL(int64_t(0),
                         payload.at("qsl").at("call2").at("revision").get<int64_t>());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), payload.at("signedBy").size());
    CPPUNIT_ASSERT_EQUAL(joined.node_id,
                         payload.at("signedBy")[0].at("id").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(joined.node_key->fingerprint_wire(),
                         payload.at("signedBy")[0]
                             .at("publicKeyFingerprint").get<std::string>());
    const std::string raw_qsl = dqvn::extract_qsl_raw_json(payload_text);
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(
        raw_qsl, *joined.node_key,
        payload.at("signedBy")[0].at("signature").get<std::string>()));
    const dqvn::QslBody qsl_body = dqvn::QslBody::from_json(payload.at("qsl"));
    const dqvn::QslRecordId qsl_id = dqvn::qsl_record_id(qsl_body);
    CPPUNIT_ASSERT_EQUAL(qsl_id.wire, payload.at("id").get<std::string>());
    CPPUNIT_ASSERT(!payload.contains("advisories"));

    const dqvn::QslRecordStore qsls(home.path() + "/qsls");
    const std::optional<dqvn::QslRecord> stored = qsls.load(qsl_id.hex);
    CPPUNIT_ASSERT(stored.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored->signedBy.size());
    CPPUNIT_ASSERT(stored->signedBy[0].local);
    CPPUNIT_ASSERT(stored->signedBy[0].published);
    CPPUNIT_ASSERT(stored->advisories.empty());

    // Three matching buckets all produce the same QSL id, so only one notice
    // is broadcast.
    const std::optional<std::string> duplicate = wait_for_qsl_v1(peer, 700);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), !duplicate.has_value());
    proc.stop();
}

void
NodeQslPublishSuite::testUnpublishedRecordPublishedAfterRestart()
{
    TempConfigHome home;
    const std::string config_path = write_qsl_config(home);
    const std::shared_ptr<Ed25519KeyPair> node_key = make_shared_key();
    const std::string node_id = "N_pubnode1";

    nlohmann::json config = nlohmann::json::parse(read_file(config_path));
    config["node"]["nodeId"] = node_id;
    config["node"]["nodeKeyPair"] = node_key->private_key_pem();
    write_file(config_path, config.dump(2) + "\n");

    const dqvn::QslRecord record =
        make_record(*node_key, node_id, false, false, false, false);
    dqvn::QslRecordStore qsls(home.path() + "/qsls");
    qsls.create(record);
    CPPUNIT_ASSERT(!qsls.load(record.qslRecordId)->signedBy[0].published);

    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const std::shared_ptr<Ed25519KeyPair> peer_key = make_shared_key();
    TcpClient peer(AF_INET, kTestPort);
    const PeerJoinResult joined =
        join_node_peer(peer, proc, "N_peer1", peer_key, 0);
    CPPUNIT_ASSERT_EQUAL(node_id, joined.node_id);

    const std::optional<std::string> qsl_line = wait_for_qsl_v1(peer, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), qsl_line.has_value());
    const nlohmann::json payload = nlohmann::json::parse(decode_payload(*qsl_line));
    CPPUNIT_ASSERT_EQUAL(record.qslRecordId, dqvn::qsl_record_id(
        dqvn::QslBody::from_json(payload.at("qsl"))).hex);
    CPPUNIT_ASSERT(qsls.load(record.qslRecordId)->signedBy[0].published);
    proc.stop();
}

void
QslPublisherSuite::testBuildEnforcesMaxSignatures()
{
    const std::shared_ptr<Ed25519KeyPair> node_key = make_shared_key();
    const dqvn::QslRecord record =
        make_record(*node_key, "N_pubnode1", false, true, false, false);
    std::string error;
    const std::unique_ptr<dqvn::QslPayload> too_small =
        dqvn::QslPublisher::build_payload(record, "N_pubnode1", *node_key,
                                          &error, 1);
    CPPUNIT_ASSERT(too_small == nullptr);
    CPPUNIT_ASSERT(error.find("maxQslSignatures") != std::string::npos);
    const std::unique_ptr<dqvn::QslPayload> exact =
        dqvn::QslPublisher::build_payload(record, "N_pubnode1", *node_key,
                                          &error, 2);
    CPPUNIT_ASSERT_MESSAGE(error, exact != nullptr);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2),
                         exact->signedBy.size()
                             + exact->advisories.at(0).signedBy.size());
}
