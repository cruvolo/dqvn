// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The node's answer to a qsoSubmission_v1 (T26, gh issue #21): an accepted
// frame is acknowledged over the connection the submission arrived on with a
// source-routed qsoSubmissionAck_v1 addressed to the submitting client, a
// repeat of a stored record is answered NACK with Refreshed, Duplicate or
// Revision_needed carrying the stored record's highestRevision and storedAt,
// and a refused submission is answered
// with error_v1 carrying the verdict's error number and detail on the link,
// which stays open.
//
// Every test starts a node with a private configuration home and shares the
// test port, with randomized scratch paths, so two users on one host can run
// the suite at the same time.

#include "test_node_common.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <Base64.h>
#include <Bytes.h>
#include <ComponentState.h>
#include <Message.h>
#include <ProtocolErrors.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <crypto/Sha256.h>

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    using Ed25519KeyPair = dqvn::crypto::Ed25519KeyPair;

    struct SubmissionFrame
    {
        std::string wire;
        std::string msg_id;
        std::string match_hash;
        std::string fingerprint;
    };

    NodeProcess
    start_node(const TempConfigHome& home)
    {
        return spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
    }

    std::string
    decode_payload(const std::string& frame)
    {
        // Returned as text only where needed; the callers mostly parse JSON.
        const nlohmann::json header = nlohmann::json::parse(frame);
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(header.at("payload").get<std::string>());
        return std::string(raw.begin(), raw.end());
    }

    nlohmann::json
    decode_payload_json(const std::string& frame)
    {
        return nlohmann::json::parse(decode_payload(frame));
    }

    // A callsignSigningKey_v1 broadcast that publishes `signing_key` from
    // `client_id` (signed with `client_kp`).  When `relay_id` is non-empty the
    // frame is stamped as if relayed by that node: seenBy gains the relay and
    // ttl is decremented.
    std::string
    make_callsign_key_frame_for(
        const std::string& client_id,
        const std::shared_ptr<Ed25519KeyPair>& client_kp,
        const Ed25519KeyPair& signing_key,
        const std::string& relay_id = "")
    {
        dqvn::ComponentState client(client_id);
        client.set_keypair(client_kp);

        auto payload = std::make_unique<dqvn::CallsignSigningKeyPayload>(
            dqvn::CallsignSigningKeyPayload::from_keypair(signing_key));
        dqvn::Message msg(std::move(payload), client);
        if (!relay_id.empty())
            msg.prepare_for_relay(relay_id);
        return msg.serialize();
    }

    // The shared test client identity's publication of `signing_key`.
    std::string
    make_callsign_key_frame(const Ed25519KeyPair& signing_key)
    {
        return make_callsign_key_frame_for(kTestClientId, test_keypair(),
                                           signing_key);
    }

    // Build a qsoSubmission_v1 broadcast from `client_id` (signed with
    // `client_kp`).  `match_hash_bytes` is the decoded match hash (32 bytes for
    // a valid submission, or shorter to build the malformed shape T18
    // refuses); `award_marker` changes the ciphertext and thus the entry id
    // while leaving match hash, revision and fingerprint fixed, which is how a
    // re-framed duplicate is built.  Every frame gets a fresh Message, so its
    // msgId and nonce are new even when the payload fields repeat.  When
    // `relay_id` is non-empty the frame is stamped as if relayed by that node.
    SubmissionFrame
    make_submission_frame_for(
        const std::string& client_id,
        const std::shared_ptr<Ed25519KeyPair>& client_kp,
        const std::string& fingerprint,
        const std::vector<uint8_t>& match_hash_bytes,
        int revision,
        uint8_t award_marker,
        const std::string& relay_id = "")
    {
        dqvn::ComponentState client(client_id);
        client.set_keypair(client_kp);

        const std::string match_hash =
            dqvn::Base64::encode_urlsafe(match_hash_bytes);
        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash = match_hash;
        qso->revision = revision;
        qso->payload =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(12, 0x01)) + ":"
            + dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>{award_marker, 0x02, 0x03})
            + ":"
            + dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x04));
        qso->keypart =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x05));
        // The entry id (docs/hash-storage.md 6.1) commits to the callsign
        // signature, not the ciphertext, so a re-framed award with a different
        // entry id changes this field too.
        std::vector<uint8_t> signature(64, 0x06);
        signature[0] = award_marker;
        qso->signature = dqvn::Base64::encode_urlsafe(signature);
        qso->publicKeyFingerprint = fingerprint;

        dqvn::Message msg(std::move(qso), client);
        if (!relay_id.empty())
            msg.prepare_for_relay(relay_id);

        SubmissionFrame frame;
        frame.wire = msg.serialize();
        frame.msg_id = msg.header().msgId;
        frame.match_hash = match_hash;
        frame.fingerprint = fingerprint;
        return frame;
    }

    // The shared test client identity's submission.
    SubmissionFrame
    make_submission_frame(const std::string& fingerprint,
                          const std::vector<uint8_t>& match_hash_bytes,
                          int revision,
                          uint8_t award_marker)
    {
        return make_submission_frame_for(kTestClientId, test_keypair(),
                                         fingerprint, match_hash_bytes,
                                         revision, award_marker);
    }

    int64_t
    frame_issued_at(const SubmissionFrame& frame)
    {
        return nlohmann::json::parse(frame.wire).at("issuedAt").get<int64_t>();
    }

    // Return `frame` re-signed with its issuedAt replaced by `issued_at`, so
    // tests can set the time register deterministically without sleeping.
    std::string
    reissue_submission_at(const SubmissionFrame& frame, int64_t issued_at)
    {
        nlohmann::json header = nlohmann::json::parse(frame.wire);
        header["issuedAt"] = issued_at;
        const std::vector<uint8_t> payload_bytes =
            dqvn::Base64::decode(header.at("payload").get<std::string>());
        const std::string payload_hash_b64 = dqvn::Base64::encode_urlsafe(
            dqvn::crypto::Sha256::hash(payload_bytes));
        const int64_t expires_at =
            header.value("expiresAt", static_cast<int64_t>(0));
        const std::string sig_input =
            header.at("msgId").get<std::string>() + "|"
            + header.at("msgType").get<std::string>() + "|"
            + header.at("src").get<std::string>() + "|"
            + header.at("dest").get<std::string>() + "|"
            + std::to_string(issued_at) + "|"
            + std::to_string(expires_at) + "|"
            + header.at("nonce").get<std::string>() + "|"
            + payload_hash_b64;
        header["signature"] = dqvn::Base64::encode_urlsafe(
            test_keypair()->sign(dqvn::Bytes::from_string(sig_input)));
        return header.dump() + "\n";
    }

    // A 32-byte match hash whose first two bytes give the bucket so tests can
    // use distinct buckets, and whose remaining bytes keep two frames apart
    // when that is wanted.
    std::vector<uint8_t>
    match_hash_for_bucket(uint16_t bucket, uint8_t salt = 0)
    {
        std::vector<uint8_t> bytes(32, static_cast<uint8_t>(0x30 + salt));
        bytes[0] = static_cast<uint8_t>((bucket >> 8) & 0xff);
        bytes[1] = static_cast<uint8_t>(bucket & 0xff);
        return bytes;
    }

    // Connect a client, answer the node's greeting, wait for the handshake to
    // complete and return the node's id.
    std::string
    join_client(TcpClient& client, NodeProcess& proc)
    {
        const std::string node_id = answer_hello(client, "clientHello_v1");
        CPPUNIT_ASSERT(wait_for_output_count(
            proc, "hello_wait -> established", 1, 3000));
        return node_id;
    }

    void
    publish_callsign_key(TcpClient& client,
                         NodeProcess& proc,
                         const Ed25519KeyPair& signing_key)
    {
        const std::string fingerprint = signing_key.fingerprint_wire();
        client.send_all(make_callsign_key_frame(signing_key));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "callsign signing key " + fingerprint + " from "
                + std::string(kTestClientId) + " stored",
            3000));
    }

    // Assert the header of one qsoSubmissionAck_v1 that the node sent back
    // along `route` (next hop first, last entry the client) over the connection
    // the submission arrived on.
    void
    check_ack_header(const nlohmann::json& header,
                     const std::string& node_id,
                     const std::string& client_id,
                     const std::vector<std::string>& route = {})
    {
        CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"),
                             header.at("msgType").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(node_id, header.at("src").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(client_id, header.at("dest").get<std::string>());
        const std::vector<std::string> expected_route =
            route.empty() ? std::vector<std::string>{client_id} : route;
        CPPUNIT_ASSERT(header.at("sourceRoute").get<std::vector<std::string>>()
                       == expected_route);
        const std::vector<std::string> expected_seen = {node_id};
        CPPUNIT_ASSERT(header.at("seenBy").get<std::vector<std::string>>()
                       == expected_seen);
        CPPUNIT_ASSERT_EQUAL(
            static_cast<int>(dqvn::Message::kMultihopTtl),
            header.at("ttl").get<int>());
    }

    // Seed the node's persisted client cache with a client identity key so a
    // relayed frame from a client not directly connected is accepted without a
    // key query.
    void
    seed_cached_client(const TempConfigHome& home,
                       const std::string& client_id,
                       const std::shared_ptr<Ed25519KeyPair>& kp)
    {
        const std::string dir = home.path() + "/dqvn";
        std::filesystem::create_directories(dir);
        nlohmann::json entry;
        entry["id"] = client_id;
        entry["pubkey"] = kp->public_key_pem();
        nlohmann::json doc;
        doc["test"] = nlohmann::json::array({entry});
        write_file(dir + "/client-info.json", doc.dump(2) + "\n");
    }

    // Connect as a node peer, answer the greeting with nodeHello_v1 presenting
    // `id` and `kp`, and return the node under test's own id.
    std::string
    join_node(TcpClient& peer,
              NodeProcess& proc,
              const std::string& id,
              const std::shared_ptr<Ed25519KeyPair>& kp)
    {
        const std::string hello = peer.recv_line();
        const nlohmann::json header = nlohmann::json::parse(hello);
        CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                             header.at("msgType").get<std::string>());
        const std::string node_id = header.at("src").get<std::string>();
        peer.send_line(make_node_hello_as(id, kp));
        CPPUNIT_ASSERT(wait_for_output_count(
            proc, "hello_wait -> established", 1, 3000));
        return node_id;
    }
}

class SubmissionAckSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SubmissionAckSuite);
    CPPUNIT_TEST(testAcceptedSubmissionGetsSuccessAck);
    CPPUNIT_TEST(testDuplicateSubmissionGetsDuplicateNack);
    CPPUNIT_TEST(testRetimedRepeatGetsRefreshedNack);
    CPPUNIT_TEST(testReframedRevisionGetsRevisionNeededNack);
    CPPUNIT_TEST(testRejectedSubmissionGetsErrorV1);
    CPPUNIT_TEST(testRelayedSubmissionOverInboundNodeLinkIsAcked);
    CPPUNIT_TEST(testRelayedSubmissionOverOutboundNodeLinkIsAcked);
    CPPUNIT_TEST_SUITE_END();

public:
    void testAcceptedSubmissionGetsSuccessAck();
    void testDuplicateSubmissionGetsDuplicateNack();
    void testRetimedRepeatGetsRefreshedNack();
    void testReframedRevisionGetsRevisionNeededNack();
    void testRejectedSubmissionGetsErrorV1();
    void testRelayedSubmissionOverInboundNodeLinkIsAcked();
    void testRelayedSubmissionOverOutboundNodeLinkIsAcked();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SubmissionAckSuite);

// One accepted frame produces one ACK/Success frame, addressed back to the
// submitting client with the client as its one remaining source-route hop, and
// carries the submission's matchHash, its msgId as inResponseTo, and the
// node's receipt time as storedAt.
void
SubmissionAckSuite::testAcceptedSubmissionGetsSuccessAck()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    publish_callsign_key(client, proc, signing_key);

    const int64_t before = dqvn::now();
    const std::vector<uint16_t> buckets = {0x0010, 0x0020, 0x0030};
    for (std::size_t i = 0; i < buckets.size(); ++i) {
        const SubmissionFrame frame = make_submission_frame(
            signing_key.fingerprint_wire(),
            match_hash_for_bucket(buckets[i], static_cast<uint8_t>(i)),
            0, 0x10);
        client.send_all(frame.wire);

        const std::string line = client.recv_line(3000);
        const nlohmann::json header = nlohmann::json::parse(line);
        check_ack_header(header, node_id, kTestClientId);

        const nlohmann::json payload = decode_payload_json(line);
        CPPUNIT_ASSERT_EQUAL(frame.msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(frame.match_hash,
                             payload.at("matchHash").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                             payload.at("state").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                             payload.at("status").get<std::string>());
        CPPUNIT_ASSERT_MESSAGE("a Success ACK must not carry highestRevision",
                               !payload.contains("highestRevision"));
        CPPUNIT_ASSERT(payload.at("storedAt").get<int64_t>() >= before);
    }
    CPPUNIT_ASSERT(proc.wait_for_output(
        "sent qsoSubmissionAck_v1", 3000));
    CPPUNIT_ASSERT_MESSAGE("the node sent an extra frame after the acks",
                           !client.try_recv_line(300));

    client.close();
    proc.stop(2000);
}

// The same record re-sent with an equal or older issuedAt (a lost ack, a
// resumed batch) is not an error and not a new record: the node answers
// NACK/Duplicate with the stored revision and receipt time, and adds no line.
void
SubmissionAckSuite::testDuplicateSubmissionGetsDuplicateNack()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    publish_callsign_key(client, proc, signing_key);

    const std::vector<uint8_t> hash = match_hash_for_bucket(0x0142);
    // The first framing is accepted with ACK/Success.
    const SubmissionFrame first = make_submission_frame(
        signing_key.fingerprint_wire(), hash, 0, 0x20);
    client.send_all(first.wire);
    const std::string first_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(first_line), node_id, kTestClientId);
    const nlohmann::json first_ack = decode_payload_json(first_line);
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         first_ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         first_ack.at("status").get<std::string>());
    const int64_t first_stored_at = first_ack.at("storedAt").get<int64_t>();

    // A fresh frame (new msgId and nonce) carrying the same record, with an
    // issuedAt one second older than the stored copy.
    const SubmissionFrame second = make_submission_frame(
        signing_key.fingerprint_wire(), hash, 0, 0x20);
    CPPUNIT_ASSERT(second.msg_id != first.msg_id);
    client.send_all(reissue_submission_at(second, frame_issued_at(first) - 1));

    const std::string duplicate_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(duplicate_line), node_id,
                     kTestClientId);
    const nlohmann::json duplicate_ack = decode_payload_json(duplicate_line);
    CPPUNIT_ASSERT_EQUAL(second.msg_id,
                         duplicate_ack.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(second.match_hash,
                         duplicate_ack.at("matchHash").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NACK"),
                         duplicate_ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Duplicate"),
                         duplicate_ack.at("status").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(0, duplicate_ack.at("highestRevision").get<int>());
    CPPUNIT_ASSERT_EQUAL(first_stored_at,
                         duplicate_ack.at("storedAt").get<int64_t>());
    CPPUNIT_ASSERT(proc.wait_for_output("already held (NACK/Duplicate)", 3000));

    CPPUNIT_ASSERT_MESSAGE("the node sent an extra frame after the NACK",
                           !client.try_recv_line(300));

    client.close();
    proc.stop(2000);
}

// A repeat that signs a later issuedAt (the same submission run again in a
// later second) advances the store's time register for the entry, but the
// record was already held: the client gets NACK/Refreshed with the original
// receipt time, not an ACK/Success that would look like a new acceptance.
void
SubmissionAckSuite::testRetimedRepeatGetsRefreshedNack()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    publish_callsign_key(client, proc, signing_key);

    const std::vector<uint8_t> hash = match_hash_for_bucket(0x0342);
    const SubmissionFrame first = make_submission_frame(
        signing_key.fingerprint_wire(), hash, 0, 0x40);
    client.send_all(first.wire);
    const std::string first_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(first_line), node_id, kTestClientId);
    const nlohmann::json first_ack = decode_payload_json(first_line);
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         first_ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         first_ack.at("status").get<std::string>());
    const int64_t first_stored_at = first_ack.at("storedAt").get<int64_t>();

    // A strictly greater signed issuedAt reaches the store's kUpdated path.
    const SubmissionFrame second = make_submission_frame(
        signing_key.fingerprint_wire(), hash, 0, 0x40);
    CPPUNIT_ASSERT(second.msg_id != first.msg_id);
    client.send_all(reissue_submission_at(second, frame_issued_at(first) + 1));

    const std::string duplicate_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(duplicate_line), node_id,
                     kTestClientId);
    const nlohmann::json duplicate_ack = decode_payload_json(duplicate_line);
    CPPUNIT_ASSERT_EQUAL(second.msg_id,
                         duplicate_ack.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(second.match_hash,
                         duplicate_ack.at("matchHash").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NACK"),
                         duplicate_ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Refreshed"),
                         duplicate_ack.at("status").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(0, duplicate_ack.at("highestRevision").get<int>());
    CPPUNIT_ASSERT_EQUAL(first_stored_at,
                         duplicate_ack.at("storedAt").get<int64_t>());
    CPPUNIT_ASSERT(proc.wait_for_output("NACK/Refreshed", 3000));

    CPPUNIT_ASSERT_MESSAGE("the node sent an extra frame after the NACK",
                           !client.try_recv_line(300));

    client.close();
    proc.stop(2000);
}

// A different framing of a revision already stored -- different award data
// under the same (matchHash, revision, fingerprint) -- is refused
// NACK/Revision_needed with the highestRevision already held, and the stored
// record stays as it was.
void
SubmissionAckSuite::testReframedRevisionGetsRevisionNeededNack()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    publish_callsign_key(client, proc, signing_key);

    const std::vector<uint8_t> hash = match_hash_for_bucket(0x0242);
    const SubmissionFrame first = make_submission_frame(
        signing_key.fingerprint_wire(), hash, 0, 0x30);
    client.send_all(first.wire);
    const std::string first_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(first_line), node_id, kTestClientId);
    const nlohmann::json first_ack = decode_payload_json(first_line);
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         first_ack.at("state").get<std::string>());
    const int64_t first_stored_at = first_ack.at("storedAt").get<int64_t>();

    // Same match hash, revision and fingerprint, different award ciphertext:
    // the entry id differs, so the node's DQ2 rule refuses it as a repeat.
    const SubmissionFrame reframed = make_submission_frame(
        signing_key.fingerprint_wire(), hash, 0, 0x31);
    client.send_all(reframed.wire);

    const std::string reply_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(reply_line), node_id,
                     kTestClientId);
    const nlohmann::json reply = decode_payload_json(reply_line);
    CPPUNIT_ASSERT_EQUAL(reframed.msg_id,
                         reply.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NACK"),
                         reply.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Revision_needed"),
                         reply.at("status").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(0, reply.at("highestRevision").get<int>());
    CPPUNIT_ASSERT_EQUAL(first_stored_at, reply.at("storedAt").get<int64_t>());
    CPPUNIT_ASSERT(proc.wait_for_output(
        "re-frames revision 0 with different award data", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output("NACK/Revision_needed", 3000));

    CPPUNIT_ASSERT_MESSAGE("the node sent an extra frame after the NACK",
                           !client.try_recv_line(300));

    client.close();
    proc.stop(2000);
}

// A submission this node refuses is answered with error_v1 on the connection
// it arrived on, carrying the submission's msgId as inResponseTo and the
// verdict's error number and detail.  The link stays open for the next frame.
void
SubmissionAckSuite::testRejectedSubmissionGetsErrorV1()
{
    TempConfigHome home;
    NodeProcess proc = start_node(home);
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    publish_callsign_key(client, proc, signing_key);

    // A structurally malformed submission: matchHash decodes to 8 bytes, not
    // the 32 the DQ8 shape check requires.  Message-level validation accepts
    // the field, so the refusal belongs to the submission handler (207).
    const SubmissionFrame malformed = make_submission_frame(
        signing_key.fingerprint_wire(),
        std::vector<uint8_t>(8, 0x11),
        0, 0x40);
    client.send_all(malformed.wire);

    const std::string malformed_line = client.recv_line(3000);
    const nlohmann::json malformed_header = nlohmann::json::parse(malformed_line);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         malformed_header.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_id,
                         malformed_header.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string(kTestClientId),
                         malformed_header.at("dest").get<std::string>());
    const std::vector<std::string> malformed_route = {kTestClientId};
    CPPUNIT_ASSERT(malformed_header.at("sourceRoute")
                       .get<std::vector<std::string>>() == malformed_route);
    const nlohmann::json malformed_error = decode_payload_json(malformed_line);
    CPPUNIT_ASSERT_EQUAL(node_id,
                         malformed_error.at("origin").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(malformed.msg_id,
                         malformed_error.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_SUBMISSION_BAD_FORMAT),
        malformed_error.at("errorNum").get<int>());
    CPPUNIT_ASSERT(std::string(malformed_error.at("errorMsg").get<std::string>())
                       .find("matchHash") != std::string::npos);

    // The link is still up: a well-shaped submission naming a fingerprint the
    // node has never seen is queued (T44), not refused at once, and its ack
    // arrives when the matching callsignSigningKey_v1 is published.
    const Ed25519KeyPair unknown_key = Ed25519KeyPair::generate();
    const SubmissionFrame unknown = make_submission_frame(
        unknown_key.fingerprint_wire(),
        match_hash_for_bucket(0x0342),
        0, 0x41);
    client.send_all(unknown.wire);

    const std::string rejected_key_req = client.recv_line(3000);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "the node sends one keyReq_v1 for the unknown callsign key",
        std::string("keyReq_v1"),
        nlohmann::json::parse(rejected_key_req).at("msgType").get<std::string>());
    CPPUNIT_ASSERT_MESSAGE("the node refused a submission before its key arrived",
                           !client.try_recv_line(200));

    publish_callsign_key(client, proc, unknown_key);

    const std::string unknown_line = client.recv_line(3000);
    const nlohmann::json unknown_header = nlohmann::json::parse(unknown_line);
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"),
                         unknown_header.at("msgType").get<std::string>());
    const nlohmann::json unknown_ack = decode_payload_json(unknown_line);
    CPPUNIT_ASSERT_EQUAL(unknown.msg_id,
                         unknown_ack.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         unknown_ack.at("state").get<std::string>());

    CPPUNIT_ASSERT_MESSAGE("the node sent an extra frame after the ack",
                           !client.try_recv_line(300));

    client.close();
    proc.stop(2000);
}

// A submission relayed to this node by a node peer over a connection the node
// accepted is stored and acked to its originating client along the return
// route: the ack's sourceRoute starts at the relaying peer and ends at the
// client, and it leaves over the node connection the submission arrived on.
// A refused relayed submission is answered the same way with error_v1.
void
SubmissionAckSuite::testRelayedSubmissionOverInboundNodeLinkIsAcked()
{
    TempConfigHome home;
    const auto origin_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::string origin_id = "C_remoteclientinbound1";
    seed_cached_client(home, origin_id, origin_kp);
    NodeProcess proc = start_node(home);
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const auto relay_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::string relay_id = "N_inboundrelay1";
    TcpClient relay(AF_INET, kTestPort);
    const std::string node_id =
        join_node(relay, proc, relay_id, relay_kp);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();

    relay.send_all(make_callsign_key_frame_for(
        origin_id, origin_kp, signing_key, relay_id));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "callsign signing key " + fingerprint + " from " + origin_id
            + " stored",
        3000));

    const SubmissionFrame frame = make_submission_frame_for(
        origin_id, origin_kp, fingerprint, match_hash_for_bucket(0x0456), 0,
        0x50, relay_id);
    relay.send_all(frame.wire);

    const std::string line = relay.recv_line(3000);
    const nlohmann::json header = nlohmann::json::parse(line);
    const std::vector<std::string> expected_route = {relay_id, origin_id};
    check_ack_header(header, node_id, origin_id, expected_route);

    const nlohmann::json payload = decode_payload_json(line);
    CPPUNIT_ASSERT_EQUAL(frame.msg_id,
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(frame.match_hash,
                         payload.at("matchHash").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         payload.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         payload.at("status").get<std::string>());
    CPPUNIT_ASSERT(payload.at("storedAt").get<int64_t>() > 0);
    CPPUNIT_ASSERT(proc.wait_for_output("sent qsoSubmissionAck_v1", 3000));

    // A malformed relayed submission is refused with error_v1 routed back to
    // the originator along the same return path.
    const SubmissionFrame malformed = make_submission_frame_for(
        origin_id, origin_kp, fingerprint, std::vector<uint8_t>(8, 0x11), 0,
        0x51, relay_id);
    relay.send_all(malformed.wire);

    const std::string error_line = relay.recv_line(3000);
    const nlohmann::json error_header = nlohmann::json::parse(error_line);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         error_header.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_id,
                         error_header.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(origin_id,
                         error_header.at("dest").get<std::string>());
    CPPUNIT_ASSERT(error_header.at("sourceRoute")
                       .get<std::vector<std::string>>() == expected_route);
    const nlohmann::json error_payload = decode_payload_json(error_line);
    CPPUNIT_ASSERT_EQUAL(malformed.msg_id,
                         error_payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_SUBMISSION_BAD_FORMAT),
        error_payload.at("errorNum").get<int>());

    CPPUNIT_ASSERT_MESSAGE("the node sent an extra frame to the relaying peer",
                           !relay.try_recv_line(300));

    relay.close();
    proc.stop(2000);
}

// A submission relayed to this node by a node peer over a connection this node
// dialed is handled exactly the same way: stored and acked to the originating
// client along the return route, sent back over the dialed connection.
void
SubmissionAckSuite::testRelayedSubmissionOverOutboundNodeLinkIsAcked()
{
    const uint16_t fake_port = pick_free_port();
    FakePeerServer peer(fake_port);

    TempConfigHome home;
    std::filesystem::create_directories(home.path() + "/dqvn");
    write_file(home.path() + "/dqvn/peer-cache.json",
               "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
                   + std::to_string(fake_port) + " } ] }\n");

    const auto peer_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::string peer_id = "N_outboundpeer1";
    const auto origin_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::string origin_id = "C_remoteclientoutbound1";
    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    seed_cached_client(home, origin_id, origin_kp);

    // Filled by the fake peer thread and read only after it joins.
    std::string node_hello_line;
    std::string ack_line;
    SubmissionFrame submission;

    JoiningThread peer_thread([&]() {
        if (!peer.accept_one(10000))
            return;
        peer.send_all(make_node_hello_as(peer_id, peer_kp) + "\n");
        try {
            // The node's own greeting, whose src is the node under test.
            node_hello_line = peer.recv_line(5000);
        } catch (const std::exception&) {
            return;
        }
        peer.send_all(make_callsign_key_frame_for(
            origin_id, origin_kp, signing_key, peer_id));
        submission = make_submission_frame_for(
            origin_id, origin_kp, fingerprint, match_hash_for_bucket(0x0567),
            0, 0x60, peer_id);
        peer.send_all(submission.wire);
        try {
            // The node may send its own discovery request on the new link
            // before processing the submission; read past it to the ack.
            for (int i = 0; i < 5; ++i) {
                const std::string line = peer.recv_line(5000);
                const std::string msg_type =
                    nlohmann::json::parse(line).at("msgType").get<std::string>();
                if (msg_type == "qsoSubmissionAck_v1") {
                    ack_line = line;
                    break;
                }
            }
        } catch (const std::exception&) {
        }
    });

    NodeProcess proc = start_node(home);
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "established outbound connection to 127.0.0.1:"
            + std::to_string(fake_port),
        10000));
    peer_thread.join();

    CPPUNIT_ASSERT_MESSAGE("the node did not send its greeting to the dialed peer",
                           !node_hello_line.empty());
    const std::string node_id =
        nlohmann::json::parse(node_hello_line).at("src").get<std::string>();
    CPPUNIT_ASSERT_MESSAGE("the dialed peer received no ack", !ack_line.empty());

    const nlohmann::json header = nlohmann::json::parse(ack_line);
    const std::vector<std::string> expected_route = {peer_id, origin_id};
    check_ack_header(header, node_id, origin_id, expected_route);

    const nlohmann::json payload = decode_payload_json(ack_line);
    CPPUNIT_ASSERT_EQUAL(submission.msg_id,
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(submission.match_hash,
                         payload.at("matchHash").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         payload.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         payload.at("status").get<std::string>());
    CPPUNIT_ASSERT(payload.at("storedAt").get<int64_t>() > 0);
    CPPUNIT_ASSERT(proc.wait_for_output("sent qsoSubmissionAck_v1", 3000));

    peer.close();
    proc.stop(2000);
}
