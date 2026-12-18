// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The node's pending submission queue (T44, gh issue #37): a qsoSubmission_v1
// naming a callsign signing key the node has not seen is queued instead of
// refused, and is re-activated through the normal validation, store and reply
// path when callsignSigningKey_v1 publishing the key arrives.  A queued entry
// that never gets its key is answered ERR_SUBMISSION_UNKNOWN_KEY on timeout or
// when a queue cap evicts it; a repeat of a queued (matchHash, revision,
// fingerprint) is not queued twice; and a client that disconnects while its
// submission waits still has the record stored when the key later arrives.
//
// These are black-box tests: each spawns the built node with a private
// configuration home and randomized port, drives it over TCP, and checks the
// frames, store file and log lines the node produced.

#include "test_node_common.h"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include <Base64.h>
#include <ComponentState.h>
#include <Message.h>
#include <ProtocolErrors.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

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
        std::vector<uint8_t> match_hash_bytes;
    };

    // The configuration for a node whose pending queue the test drives: the
    // built-in "test" network profile, an advertised address so startup does not
    // probe the host, and the pending queue's timeout.
    std::string
    write_queue_config(const TempConfigHome& home, int timeout_sec)
    {
        const std::string config_path = home.path() + "/pending-submission-config.jsonc";
        nlohmann::json config;
        config["network"] = "test";
        config["node"] = {
            {"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
            {"pendingSubmissionTimeoutSec", timeout_sec},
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
    decode_payload(const std::string& frame)
    {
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

    SubmissionFrame
    make_submission_frame(const std::string& client_id,
                          const std::string& fingerprint,
                          const std::vector<uint8_t>& match_hash_bytes,
                          int revision,
                          uint8_t award_marker)
    {
        dqvn::ComponentState client(client_id);
        client.set_keypair(test_keypair());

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
        std::vector<uint8_t> signature(64, 0x06);
        signature[0] = award_marker;
        qso->signature = dqvn::Base64::encode_urlsafe(signature);
        qso->publicKeyFingerprint = fingerprint;

        dqvn::Message msg(std::move(qso), client);
        SubmissionFrame frame;
        frame.wire = msg.serialize();
        frame.msg_id = msg.header().msgId;
        frame.match_hash = match_hash;
        frame.fingerprint = fingerprint;
        frame.match_hash_bytes = match_hash_bytes;
        return frame;
    }

    std::vector<uint8_t>
    match_hash_for_bucket(uint16_t bucket, uint32_t salt)
    {
        std::vector<uint8_t> bytes(32, 0x30);
        bytes[0] = static_cast<uint8_t>((bucket >> 8) & 0xff);
        bytes[1] = static_cast<uint8_t>(bucket & 0xff);
        bytes[2] = static_cast<uint8_t>((salt >> 24) & 0xff);
        bytes[3] = static_cast<uint8_t>((salt >> 16) & 0xff);
        bytes[4] = static_cast<uint8_t>((salt >> 8) & 0xff);
        bytes[5] = static_cast<uint8_t>(salt & 0xff);
        return bytes;
    }

    std::string
    join_client(TcpClient& client, NodeProcess& proc, std::size_t established_before = 0)
    {
        const std::string node_id = answer_hello(client, "clientHello_v1");
        CPPUNIT_ASSERT(wait_for_output_count(
            proc, "hello_wait -> established", established_before + 1, 3000));
        return node_id;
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

    void
    publish_key(TcpClient& client,
                NodeProcess& proc,
                const Ed25519KeyPair& signing_key,
                const std::string& client_id = kTestClientId)
    {
        const std::string fingerprint = signing_key.fingerprint_wire();
        client.send_all(make_callsign_key_frame(signing_key));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "callsign signing key " + fingerprint + " from " + client_id
                + " stored",
            3000));
    }

    void
    check_ack_header(const nlohmann::json& header,
                     const std::string& node_id,
                     const std::string& client_id)
    {
        CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"),
                             header.at("msgType").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(node_id, header.at("src").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(client_id, header.at("dest").get<std::string>());
        CPPUNIT_ASSERT(header.at("sourceRoute").get<std::vector<std::string>>()
                       == std::vector<std::string>{client_id});
        CPPUNIT_ASSERT(header.at("seenBy").get<std::vector<std::string>>()
                       == std::vector<std::string>{node_id});
        CPPUNIT_ASSERT_EQUAL(
            static_cast<int>(dqvn::Message::kMultihopTtl),
            header.at("ttl").get<int>());
    }

    void
    check_error_header(const nlohmann::json& header,
                       const std::string& node_id,
                       const std::string& client_id)
    {
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                             header.at("msgType").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(node_id, header.at("src").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(client_id, header.at("dest").get<std::string>());
        CPPUNIT_ASSERT(header.at("sourceRoute").get<std::vector<std::string>>()
                       == std::vector<std::string>{client_id});
    }

    // The store path of a bucket: buckets/<n>/<n>/<n>/<n>.dqvn.
    fs::path
    bucket_file_path(const TempConfigHome& home,
                     const std::vector<uint8_t>& match_hash_bytes)
    {
        const uint16_t bucket =
            static_cast<uint16_t>((static_cast<uint16_t>(match_hash_bytes[0]) << 8)
                                  | match_hash_bytes[1]);
        static const char kDigits[] = "0123456789abcdef";
        fs::path path = fs::path(home.path()) / "dqvn" / "submissions" / "buckets";
        path /= std::string(1, kDigits[(bucket >> 12) & 0x0f]);
        path /= std::string(1, kDigits[(bucket >> 8) & 0x0f]);
        path /= std::string(1, kDigits[(bucket >> 4) & 0x0f]);
        path /= std::string(1, kDigits[bucket & 0x0f]) + ".dqvn";
        return path;
    }

    std::string
    hex_of(const std::vector<uint8_t>& bytes)
    {
        static const char kDigits[] = "0123456789abcdef";
        std::string text;
        text.reserve(bytes.size() * 2);
        for (uint8_t b : bytes) {
            text.push_back(kDigits[(b >> 4) & 0x0f]);
            text.push_back(kDigits[b & 0x0f]);
        }
        return text;
    }
}

class SubmissionQueueSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SubmissionQueueSuite);
    CPPUNIT_TEST(testSubmissionQueuedUntilKeyArrives);
    CPPUNIT_TEST(testDuplicateWhileQueuedNotQueuedTwice);
    CPPUNIT_TEST(testTimeoutAnswersUnknownKey);
    CPPUNIT_TEST(testQueueCapEvictsLeastRecentlyUsed);
    CPPUNIT_TEST(testPerFingerprintCapEvictsLeastRecentlyUsed);
    CPPUNIT_TEST(testClientDisconnectStillStoresAfterKey);
    CPPUNIT_TEST(testQueuedSubmissionStillRelayedToNodePeer);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubmissionQueuedUntilKeyArrives();
    void testDuplicateWhileQueuedNotQueuedTwice();
    void testTimeoutAnswersUnknownKey();
    void testQueueCapEvictsLeastRecentlyUsed();
    void testPerFingerprintCapEvictsLeastRecentlyUsed();
    void testClientDisconnectStillStoresAfterKey();
    void testQueuedSubmissionStillRelayedToNodePeer();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SubmissionQueueSuite);

// A submission naming an unknown callsign signing key is held, not refused; the
// callsignSigningKey_v1 that arrives afterwards drains it, and the node then
// stores the record and sends the ack it would have sent for a fresh frame.
void
SubmissionQueueSuite::testSubmissionQueuedUntilKeyArrives()
{
    TempConfigHome home;
    const std::string config_path = write_queue_config(home, 60);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    const std::vector<uint8_t> hash = match_hash_for_bucket(0x0111, 1);
    const SubmissionFrame frame = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x10);

    client.send_all(frame.wire);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "unknown callsign signing key " + fingerprint, 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "queued qsoSubmission_v1 " + frame.msg_id, 3000));

    CPPUNIT_ASSERT_MESSAGE("the node answered a queued submission before its key arrived",
                           !client.try_recv_line(300));

    client.send_all(make_callsign_key_frame(signing_key));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "callsign signing key " + fingerprint + " from "
            + std::string(kTestClientId) + " stored",
        3000));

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

    CPPUNIT_ASSERT(proc.wait_for_output(
        "re-activating queued qsoSubmission_v1 " + frame.msg_id, 3000));
    CPPUNIT_ASSERT_MESSAGE("the node sent an extra frame after the ack",
                           !client.try_recv_line(300));

    CPPUNIT_ASSERT(wait_for_file_contains(
        bucket_file_path(home, hash).string(), hex_of(hash), 3000));

    client.close();
    proc.stop(2000);
}

// A repeat while queued of the same (matchHash, revision, fingerprint) -- even
// with a new frame id and different award ciphertext -- is not queued a second
// time, so the key drains one entry and one ack is produced.
void
SubmissionQueueSuite::testDuplicateWhileQueuedNotQueuedTwice()
{
    TempConfigHome home;
    const std::string config_path = write_queue_config(home, 60);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    const std::vector<uint8_t> hash = match_hash_for_bucket(0x0222, 2);
    const SubmissionFrame first = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x20);
    const SubmissionFrame second = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x21);
    CPPUNIT_ASSERT(first.msg_id != second.msg_id);

    client.send_all(first.wire);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "queued qsoSubmission_v1 " + first.msg_id, 3000));
    client.send_all(second.wire);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "qsoSubmission_v1 " + second.msg_id, 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "repeats a queued (matchHash, revision, fingerprint); not queued twice",
        3000));

    publish_key(client, proc, signing_key);

    const std::string line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(line), node_id, kTestClientId);
    const nlohmann::json payload = decode_payload_json(line);
    CPPUNIT_ASSERT_EQUAL(first.msg_id,
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         payload.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         payload.at("status").get<std::string>());
    CPPUNIT_ASSERT(proc.wait_for_output(
        "re-activating 1 queued qsoSubmission_v1 frame(s)", 3000));
    CPPUNIT_ASSERT_MESSAGE("the duplicate produced a second reply",
                           !client.try_recv_line(300));

    client.close();
    proc.stop(2000);
}

// A queued submission whose key never arrives is answered
// ERR_SUBMISSION_UNKNOWN_KEY when its timeout expires, over the connection it
// came in on, with the reason in the detail.
void
SubmissionQueueSuite::testTimeoutAnswersUnknownKey()
{
    TempConfigHome home;
    const std::string config_path = write_queue_config(home, 1);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    const std::vector<uint8_t> hash = match_hash_for_bucket(0x0333, 3);
    const SubmissionFrame frame = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x30);

    client.send_all(frame.wire);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "queued qsoSubmission_v1 " + frame.msg_id, 3000));
    CPPUNIT_ASSERT_MESSAGE("the node answered before the timeout expired",
                           !client.try_recv_line(300));

    const std::string line = client.recv_line(3000);
    const nlohmann::json header = nlohmann::json::parse(line);
    check_error_header(header, node_id, kTestClientId);
    const nlohmann::json payload = decode_payload_json(line);
    CPPUNIT_ASSERT_EQUAL(frame.msg_id,
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_SUBMISSION_UNKNOWN_KEY),
        payload.at("errorNum").get<int>());
    const std::string error_msg = payload.at("errorMsg").get<std::string>();
    CPPUNIT_ASSERT(error_msg.find(fingerprint) != std::string::npos);
    CPPUNIT_ASSERT(error_msg.find("timed out") != std::string::npos);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "for callsign signing key " + fingerprint + " timed out", 3000));
    CPPUNIT_ASSERT_MESSAGE("the connection was closed instead of kept",
                           !client.try_recv_line(300));

    client.close();
    proc.stop(2000);
}

// The queue holds 128 frames: the 129th evicts the least recently used (the
// first) and answers that originator ERR_SUBMISSION_UNKNOWN_KEY with the queue
// cap reason, while the second entry remains queued and is stored once its key
// arrives.
void
SubmissionQueueSuite::testQueueCapEvictsLeastRecentlyUsed()
{
    TempConfigHome home;
    const std::string config_path = write_queue_config(home, 60);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const std::size_t count = 129;
    std::vector<Ed25519KeyPair> keys;
    keys.reserve(count);
    std::vector<SubmissionFrame> frames;
    frames.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        keys.push_back(Ed25519KeyPair::generate());
        const std::string fingerprint = keys.back().fingerprint_wire();
        const std::vector<uint8_t> hash = match_hash_for_bucket(
            0x0444, static_cast<uint32_t>(i + 1));
        frames.push_back(make_submission_frame(
            kTestClientId, fingerprint, hash, 0,
            static_cast<uint8_t>(0x40 + (i & 0x1f))));
        client.send_all(frames.back().wire);
    }

    const std::string line = client.recv_line(3000);
    const nlohmann::json header = nlohmann::json::parse(line);
    check_error_header(header, node_id, kTestClientId);
    const nlohmann::json payload = decode_payload_json(line);
    CPPUNIT_ASSERT_EQUAL(frames[0].msg_id,
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_SUBMISSION_UNKNOWN_KEY),
        payload.at("errorNum").get<int>());
    const std::string error_msg = payload.at("errorMsg").get<std::string>();
    CPPUNIT_ASSERT(error_msg.find(frames[0].fingerprint) != std::string::npos);
    CPPUNIT_ASSERT(error_msg.find("queue limit reached") != std::string::npos);
    CPPUNIT_ASSERT(proc.wait_for_output("queue limit reached", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "queued qsoSubmission_v1 " + frames[1].msg_id, 3000));

    // The second entry was not evicted: publishing its key gets its ack.
    publish_key(client, proc, keys[1]);
    const std::string ack_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(ack_line), node_id, kTestClientId);
    const nlohmann::json ack = decode_payload_json(ack_line);
    CPPUNIT_ASSERT_EQUAL(frames[1].msg_id,
                         ack.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         ack.at("status").get<std::string>());

    client.close();
    proc.stop(2000);
}

// The per-fingerprint bound holds 64 frames: a 65th for the same unknown key
// evicts that fingerprint's least recently used entry (the first) with the same
// ERR_SUBMISSION_UNKNOWN_KEY answer, even though the overall queue is not full.
void
SubmissionQueueSuite::testPerFingerprintCapEvictsLeastRecentlyUsed()
{
    TempConfigHome home;
    const std::string config_path = write_queue_config(home, 60);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    const std::size_t count = 65;
    std::vector<SubmissionFrame> frames;
    frames.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        frames.push_back(make_submission_frame(
            kTestClientId, fingerprint,
            match_hash_for_bucket(0x0666, static_cast<uint32_t>(i + 1)), 0,
            static_cast<uint8_t>(0x60 + (i & 0x1f))));
        client.send_all(frames.back().wire);
    }

    const std::string line = client.recv_line(3000);
    const nlohmann::json header = nlohmann::json::parse(line);
    check_error_header(header, node_id, kTestClientId);
    const nlohmann::json payload = decode_payload_json(line);
    CPPUNIT_ASSERT_EQUAL(frames[0].msg_id,
                         payload.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_SUBMISSION_UNKNOWN_KEY),
        payload.at("errorNum").get<int>());
    CPPUNIT_ASSERT(std::string(payload.at("errorMsg").get<std::string>())
                       .find("queue limit reached") != std::string::npos);

    client.close();
    proc.stop(2000);
}

// A client whose submission is waiting may disconnect before its key arrives.
// The key still drains the entry and the record is stored, while the ack has no
// connection to leave by and is dropped and logged.
void
SubmissionQueueSuite::testClientDisconnectStillStoresAfterKey()
{
    TempConfigHome home;
    const std::string config_path = write_queue_config(home, 60);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    const std::vector<uint8_t> hash = match_hash_for_bucket(0x0555, 5);
    const SubmissionFrame frame = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x50);

    client.send_all(frame.wire);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "queued qsoSubmission_v1 " + frame.msg_id, 3000));
    client.close();
    CPPUNIT_ASSERT(proc.wait_for_output(
        "connection lookup: dropped " + std::string(kTestClientId), 3000));

    TcpClient publisher(AF_INET, kTestPort);
    join_client(publisher, proc, 1);
    publish_key(publisher, proc, signing_key);

    CPPUNIT_ASSERT(proc.wait_for_output(
        "re-activating queued qsoSubmission_v1 " + frame.msg_id, 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "cannot be answered: the connection is gone", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "could not send ACK/Success qsoSubmissionAck_v1", 3000));
    CPPUNIT_ASSERT(wait_for_file_contains(
        bucket_file_path(home, hash).string(), hex_of(hash), 3000));
    CPPUNIT_ASSERT_MESSAGE("the publisher was sent the dropped client's ack",
                           !publisher.try_recv_line(300));

    publisher.close();
    proc.stop(2000);
}

// Relay is unaffected by the pending queue: the broadcast is flooded to node
// peers by the connection before the node's handler queues it, so a node peer
// sees the frame even though this node is still waiting for the key.
void
SubmissionQueueSuite::testQueuedSubmissionStillRelayedToNodePeer()
{
    TempConfigHome home;
    const std::string config_path = write_queue_config(home, 60);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const auto peer_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::string peer_id = "N_queuerelay1";
    TcpClient peer(AF_INET, kTestPort);
    join_node_peer(peer, proc, peer_id, peer_kp, 1);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    const SubmissionFrame frame = make_submission_frame(
        kTestClientId, fingerprint, match_hash_for_bucket(0x0777, 7), 0,
        0x70);
    client.send_all(frame.wire);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "queued qsoSubmission_v1 " + frame.msg_id, 3000));

    const std::string relayed = peer.recv_line(3000);
    const nlohmann::json header = nlohmann::json::parse(relayed);
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmission_v1"),
                         header.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(frame.msg_id, header.at("msgId").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(frame.match_hash,
                         decode_payload_json(relayed).at("matchHash").get<std::string>());
    CPPUNIT_ASSERT(header.at("seenBy").get<std::vector<std::string>>()
                   == (std::vector<std::string>{kTestClientId, node_id}));
    CPPUNIT_ASSERT_EQUAL(29, header.at("ttl").get<int>());
    CPPUNIT_ASSERT_MESSAGE("the submitting client was answered while the frame was queued",
                           !client.try_recv_line(300));

    peer.close();
    client.close();
    proc.stop(2000);
}
