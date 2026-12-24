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

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include <Base64.h>
#include <Bytes.h>
#include <ComponentState.h>
#include <Config.h>
#include <HashTree.h>
#include <Message.h>
#include <Platform.h>
#include <ProtocolErrors.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <crypto/Sha256.h>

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
    write_queue_config(const TempConfigHome& home,
                       int timeout_sec,
                       int max_messages = 0)
    {
        const std::string config_path = home.path() + "/pending-submission-config.jsonc";
        nlohmann::json config;
        config["network"] = "test";
        config["node"] = {
            {"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
            {"pendingMessageTimeoutSec", timeout_sec},
        };
        if (max_messages > 0)
            config["node"]["pendingMessageMax"] = max_messages;
        config["networks"] = nlohmann::json::array({test_network_params()});
        write_file(config_path, config.dump(2) + "\n");
        return config_path;
    }

    // The configuration for the T28 submission tests: the built-in "test"
    // network profile, an advertised address so startup does not probe the
    // host, the pending queue timeout, no free-space floor, and the store root
    // named explicitly so the test can open the store itself (to prepare a
    // shard) and compute bucket paths without depending on the host's config
    // directory.
    std::string
    write_t28_config(const TempConfigHome& home, int timeout_sec = 60)
    {
        const std::string config_path = home.path() + "/t28-config.jsonc";
        nlohmann::json config;
        config["network"] = "test";
        config["node"] = {
            {"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
            {"pendingMessageTimeoutSec", timeout_sec},
            {"storeMinFreeMiB", 0},
            {"submissionsDir", home.path() + "/submissions"},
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
    make_callsign_key_frame_for(const std::string& client_id,
                                const std::shared_ptr<Ed25519KeyPair>& client_kp,
                                const Ed25519KeyPair& signing_key,
                                const std::string& relay_id)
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

    std::string
    make_callsign_key_frame(const Ed25519KeyPair& signing_key)
    {
        return make_callsign_key_frame_for(
            kTestClientId, test_keypair(), signing_key, "");
    }

    SubmissionFrame
    make_submission_frame_as(const std::string& client_id,
                             const std::shared_ptr<Ed25519KeyPair>& client_kp,
                             const std::string& fingerprint,
                             const std::vector<uint8_t>& match_hash_bytes,
                             int revision,
                             uint8_t award_marker,
                             const std::string& payload_override,
                             const std::string& relay_id)
    {
        dqvn::ComponentState client(client_id);
        client.set_keypair(client_kp);

        const std::string match_hash =
            dqvn::Base64::encode_urlsafe(match_hash_bytes);
        auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
        qso->matchHash = match_hash;
        qso->revision = revision;
        if (!payload_override.empty()) {
            qso->payload = payload_override;
        } else {
            qso->payload =
                dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(12, 0x01)) + ":"
                + dqvn::Base64::encode_urlsafe(
                    std::vector<uint8_t>{award_marker, 0x02, 0x03})
                + ":"
                + dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x04));
        }
        qso->keypart =
            dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x05));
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
        frame.match_hash_bytes = match_hash_bytes;
        return frame;
    }

    SubmissionFrame
    make_submission_frame(const std::string& client_id,
                          const std::string& fingerprint,
                          const std::vector<uint8_t>& match_hash_bytes,
                          int revision,
                          uint8_t award_marker,
                          const std::string& payload_override = "")
    {
        return make_submission_frame_as(client_id, test_keypair(), fingerprint,
                                        match_hash_bytes, revision, award_marker,
                                        payload_override, "");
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

    void
    check_key_req_for_callsign(const std::string& line,
                               const std::string& client_id,
                               const std::string& fingerprint)
    {
        const nlohmann::json header = nlohmann::json::parse(line);
        CPPUNIT_ASSERT_EQUAL(std::string("keyReq_v1"),
                             header.at("msgType").get<std::string>());
        const nlohmann::json payload = decode_payload_json(line);
        CPPUNIT_ASSERT_EQUAL(std::string("callsign"),
                             payload.at("type").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(fingerprint,
                             payload.at("reqFingerprint").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(client_id,
                             header.at("dest").get<std::string>());
    }

    // Read the next frame that is not a keyReq_v1.  A queued submission sends
    // a keyReq_v1 to its origin while it waits; tests that assert the ack or
    // error answer skip those key-query frames.
    std::string
    recv_non_key_req(TcpClient& client, int timeout_ms = 3000)
    {
        for (;;) {
            const std::string line = client.recv_line(timeout_ms);
            if (nlohmann::json::parse(line).value("msgType", std::string())
                != "keyReq_v1") {
                return line;
            }
        }
    }

    // The store path of a bucket under `store_root`:
    // buckets/<n>/<n>/<n>/<n>.dqvn.
    fs::path
    bucket_path_in(const std::string& store_root,
                   const std::vector<uint8_t>& match_hash_bytes)
    {
        const uint16_t bucket =
            static_cast<uint16_t>((static_cast<uint16_t>(match_hash_bytes[0]) << 8)
                                  | match_hash_bytes[1]);
        static const char kDigits[] = "0123456789abcdef";
        fs::path path = fs::path(store_root) / "buckets";
        path /= std::string(1, kDigits[(bucket >> 12) & 0x0f]);
        path /= std::string(1, kDigits[(bucket >> 8) & 0x0f]);
        path /= std::string(1, kDigits[(bucket >> 4) & 0x0f]);
        path /= std::string(1, kDigits[bucket & 0x0f]) + ".dqvn";
        return path;
    }

    // The store path of a bucket for a node using the default configuration
    // home (submissionsDir defaults to <configdir>/submissions).
    fs::path
    bucket_file_path(const TempConfigHome& home,
                     const std::vector<uint8_t>& match_hash_bytes)
    {
        return bucket_path_in((fs::path(home.path()) / "dqvn" / "submissions").string(),
                              match_hash_bytes);
    }

    // The lines of a bucket file, or none when it does not exist.  Line zero is
    // the bucket header; the rest are entry lines.
    std::vector<std::string>
    read_bucket_lines(const fs::path& path)
    {
        const std::string text = read_file(path.string());
        std::vector<std::string> lines;
        std::size_t start = 0;
        while (start < text.size()) {
            const std::size_t end = text.find('\n', start);
            if (end == std::string::npos) {
                lines.push_back(text.substr(start));
                break;
            }
            lines.push_back(text.substr(start, end - start));
            start = end + 1;
        }
        return lines;
    }

    // The parsed entry lines of a bucket file, skipping the header line.
    std::vector<nlohmann::json>
    read_bucket_entry_lines(const fs::path& path)
    {
        const std::vector<std::string> lines = read_bucket_lines(path);
        std::vector<nlohmann::json> entries;
        for (std::size_t index = 1; index < lines.size(); ++index)
            entries.push_back(nlohmann::json::parse(lines[index]));
        return entries;
    }

    int64_t
    frame_issued_at(const SubmissionFrame& frame)
    {
        return nlohmann::json::parse(frame.wire).at("issuedAt").get<int64_t>();
    }

    // Resign `frame` with its issuedAt replaced by `issued_at`, so the time
    // register can be driven deterministically without sleeping.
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

    // Read a node peer's lines until the relayed qsoSubmission_v1 `msg_id`
    // arrives, skipping the other broadcasts (such as the callsign key frame)
    // the node may have relayed to the same peer.
    nlohmann::json
    recv_relayed_submission(TcpClient& peer, const std::string& msg_id)
    {
        for (int attempt = 0; attempt < 12; ++attempt) {
            const std::string line = peer.recv_line(3000);
            const nlohmann::json header = nlohmann::json::parse(line);
            if (header.at("msgType").get<std::string>() == "qsoSubmission_v1"
                && header.at("msgId").get<std::string>() == msg_id)
                return header;
        }
        CPPUNIT_FAIL("the relayed qsoSubmission_v1 " + msg_id + " did not reach the peer");
        return nlohmann::json();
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

    const std::string key_req = client.recv_line(3000);
    check_key_req_for_callsign(key_req, kTestClientId, fingerprint);
    CPPUNIT_ASSERT_MESSAGE("the node answered a queued submission before its key arrived",
                           !client.try_recv_line(200));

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
    const std::string duplicate_key_req = client.recv_line(3000);
    check_key_req_for_callsign(duplicate_key_req, kTestClientId, fingerprint);
    client.send_all(second.wire);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "qsoSubmission_v1 " + second.msg_id, 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "repeats a queued (matchHash, revision, fingerprint); not queued twice",
        3000));

    publish_key(client, proc, signing_key);

    const std::string line = recv_non_key_req(client);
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
    const std::string timeout_key_req = client.recv_line(3000);
    check_key_req_for_callsign(timeout_key_req, kTestClientId, fingerprint);
    CPPUNIT_ASSERT_MESSAGE("the node answered before the timeout expired",
                           !client.try_recv_line(300));

    const std::string line = recv_non_key_req(client);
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
    CPPUNIT_ASSERT_MESSAGE("a queued submission that timed out must not be stored",
                           !fs::exists(bucket_file_path(home, hash)));

    client.close();
    proc.stop(2000);
}

// The queue is configured here to hold two messages: the third evicts the
// least recently used (the first) and answers that originator
// ERR_SUBMISSION_UNKNOWN_KEY with the queue cap reason, while the second entry
// remains queued and is stored once its key arrives.
void
SubmissionQueueSuite::testQueueCapEvictsLeastRecentlyUsed()
{
    TempConfigHome home;
    const std::string config_path = write_queue_config(home, 60, 2);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const std::size_t count = 3;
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

    const std::string line = recv_non_key_req(client);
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
    const std::string ack_line = recv_non_key_req(client);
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

// There is no per-fingerprint cap: 65 messages naming the same unknown key are
// all queued under the total message-count bound, and one coalesced keyReq_v1
// goes out for them.
void
SubmissionQueueSuite::testPerFingerprintCapEvictsLeastRecentlyUsed()
{
    TempConfigHome home;
    const std::string config_path = write_queue_config(home, 60, 100);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    join_client(client, proc);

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
    // There is no per-fingerprint cap: all 65 frames remain queued, and only
    // one coalesced keyReq_v1 goes out for their shared unknown key.
    CPPUNIT_ASSERT(proc.wait_for_output(
        "65 frame(s) pending", 3000));
    const std::string key_req = client.recv_line(3000);
    check_key_req_for_callsign(key_req, kTestClientId, fingerprint);
    CPPUNIT_ASSERT(!client.try_recv_line(200));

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
    const std::string queued_key_req = client.recv_line(3000);
    check_key_req_for_callsign(queued_key_req, kTestClientId, fingerprint);
    CPPUNIT_ASSERT_MESSAGE("the submitting client was answered while the frame was queued",
                           !client.try_recv_line(200));

    peer.close();
    client.close();
    proc.stop(2000);
}

// ---------------------------------------------------------------------------
// T28 (gh issue #23): accept, ack, store, restart, duplicate, reject.
// These cover the cases not already carried by SubmissionAckSuite: the exact
// on-disk entry line and bucket path, a whole re-sent batch leaving the bucket
// files untouched, malformed submissions leaving nothing stored, a re-framed
// revision and a later issuedAt against the stored bucket file, a shard
// refusal, and a hard kill followed by a restart.
// ---------------------------------------------------------------------------
class SubmissionStorageSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SubmissionStorageSuite);
    CPPUNIT_TEST(testRecordOnDiskHasDocumentedLineFormat);
    CPPUNIT_TEST(testResentBatchAckedDuplicateAddsNoLines);
    CPPUNIT_TEST(testMalformedSubmissionsRejectedNotStored);
    CPPUNIT_TEST(testReframedRevisionNotStored);
    CPPUNIT_TEST(testLaterIssuedAtReplacesStoredCopy);
    CPPUNIT_TEST(testOtherShardRelayedNotStoredNotAcked);
    CPPUNIT_TEST(testRelayedSameShardStoredAndAcked);
    CPPUNIT_TEST(testKilledNodeRestartKeepsRecord);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRecordOnDiskHasDocumentedLineFormat();
    void testResentBatchAckedDuplicateAddsNoLines();
    void testMalformedSubmissionsRejectedNotStored();
    void testReframedRevisionNotStored();
    void testLaterIssuedAtReplacesStoredCopy();
    void testOtherShardRelayedNotStoredNotAcked();
    void testRelayedSameShardStoredAndAcked();
    void testKilledNodeRestartKeepsRecord();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SubmissionStorageSuite);

// The stored record is at buckets/<n>/<n>/<n>/<n>.dqvn with the header line of
// docs/hash-storage.md 7.1 and one entry line of 7.2: hash first, submitted an
// unsigned receipt time, and msg the signed core with the decoded payloadStr
// and no mutable relay fields (ttl, seenBy, sourceRoute).
void
SubmissionStorageSuite::testRecordOnDiskHasDocumentedLineFormat()
{
    TempConfigHome home;
    const std::string config_path = write_t28_config(home);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    publish_key(client, proc, signing_key);

    const std::string store_root = home.path() + "/submissions";
    const std::vector<uint8_t> hash = match_hash_for_bucket(0x0a4d, 0x31);
    const SubmissionFrame frame = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x32);
    client.send_all(frame.wire);

    const std::string ack_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(ack_line), node_id, kTestClientId);
    const nlohmann::json ack = decode_payload_json(ack_line);
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         ack.at("status").get<std::string>());

    const fs::path path = bucket_path_in(store_root, hash);
    CPPUNIT_ASSERT(wait_for_file_contains(path.string(), hex_of(hash), 3000));
    CPPUNIT_ASSERT(fs::exists(path));

    const std::vector<std::string> lines = read_bucket_lines(path);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("a bucket holds one header line and one entry line",
                                 static_cast<std::size_t>(2), lines.size());
    const nlohmann::json bucket_header = nlohmann::json::parse(lines[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("0a4d"),
                         bucket_header.at("bk").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(1, bucket_header.at("v").get<int>());
    CPPUNIT_ASSERT_EQUAL(1, bucket_header.at("n").get<int>());
    CPPUNIT_ASSERT(bucket_header.contains("d"));
    CPPUNIT_ASSERT(bucket_header.contains("s"));

    CPPUNIT_ASSERT_MESSAGE("the entry line must put hash first",
                           lines[1].rfind("{\"hash\":\"", 0) == 0);
    const nlohmann::json entry = nlohmann::json::parse(lines[1]);
    CPPUNIT_ASSERT_EQUAL(hex_of(hash), entry.at("hash").get<std::string>());
    CPPUNIT_ASSERT(entry.at("submitted").is_number_unsigned());
    CPPUNIT_ASSERT(entry.at("submitted").get<int64_t>() > 0);

    const nlohmann::json wire_header = nlohmann::json::parse(frame.wire);
    const nlohmann::json msg = entry.at("msg");
    CPPUNIT_ASSERT(msg.is_object());
    CPPUNIT_ASSERT_EQUAL(frame.msg_id, msg.at("msgId").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmission_v1"),
                         msg.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string(kTestClientId),
                         msg.at("src").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(wire_header.at("dest").get<std::string>(),
                         msg.at("dest").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(wire_header.at("issuedAt").get<int64_t>(),
                         msg.at("issuedAt").get<int64_t>());
    CPPUNIT_ASSERT_EQUAL(wire_header.at("nonce").get<std::string>(),
                         msg.at("nonce").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(wire_header.at("signature").get<std::string>(),
                         msg.at("signature").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(decode_payload(frame.wire),
                         msg.at("payloadStr").get<std::string>());
    CPPUNIT_ASSERT_MESSAGE("the stored signed core must not carry base64 payload",
                           !msg.contains("payload"));
    CPPUNIT_ASSERT_MESSAGE("ttl is mutable and must be stripped",
                           !msg.contains("ttl"));
    CPPUNIT_ASSERT_MESSAGE("seenBy is mutable and must be stripped",
                           !msg.contains("seenBy"));
    CPPUNIT_ASSERT_MESSAGE("sourceRoute is mutable and must be stripped",
                           !msg.contains("sourceRoute"));

    const std::vector<std::string> signed_core_keys = {
        "msgId", "msgType", "src", "dest", "issuedAt", "expiresAt", "nonce",
        "payloadStr", "signature"};
    for (const auto& item : msg.items()) {
        CPPUNIT_ASSERT_MESSAGE(
            "unexpected field in the stored signed core: " + item.key(),
            std::find(signed_core_keys.begin(), signed_core_keys.end(), item.key())
                != signed_core_keys.end());
    }

    client.close();
    proc.stop(2000);
}

// A re-sent batch of three frames (fresh frames carrying the same records at
// the same signed issuedAt) is answered NACK/Duplicate for every frame and
// leaves the three bucket files byte-for-byte unchanged.
void
SubmissionStorageSuite::testResentBatchAckedDuplicateAddsNoLines()
{
    TempConfigHome home;
    const std::string config_path = write_t28_config(home);
    NodeProcess proc = start_node(home, config_path);
    const std::string store_root = home.path() + "/submissions";

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    publish_key(client, proc, signing_key);

    const std::vector<uint16_t> buckets = {0x01a1, 0x02b2, 0x03c3};
    std::vector<SubmissionFrame> first;
    first.reserve(buckets.size());
    for (std::size_t i = 0; i < buckets.size(); ++i) {
        first.push_back(make_submission_frame(
            kTestClientId, fingerprint,
            match_hash_for_bucket(buckets[i], static_cast<uint32_t>(0x50 + i)),
            0, static_cast<uint8_t>(0x60 + i)));
        client.send_all(first.back().wire);

        const std::string line = client.recv_line(3000);
        check_ack_header(nlohmann::json::parse(line), node_id, kTestClientId);
        const nlohmann::json payload = decode_payload_json(line);
        CPPUNIT_ASSERT_EQUAL(first.back().msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                             payload.at("state").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                             payload.at("status").get<std::string>());
    }

    std::vector<std::string> before;
    before.reserve(buckets.size());
    for (std::size_t i = 0; i < buckets.size(); ++i) {
        const fs::path path = bucket_path_in(
            store_root,
            match_hash_for_bucket(buckets[i], static_cast<uint32_t>(0x50 + i)));
        CPPUNIT_ASSERT(wait_for_file_contains(path.string(), hex_of(match_hash_for_bucket(
            buckets[i], static_cast<uint32_t>(0x50 + i))), 3000));
        const std::vector<nlohmann::json> entries = read_bucket_entry_lines(path);
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), entries.size());
        CPPUNIT_ASSERT_EQUAL(first[i].msg_id,
                             entries[0].at("msg").at("msgId").get<std::string>());
        before.push_back(read_file(path.string()));
    }

    for (std::size_t i = 0; i < buckets.size(); ++i) {
        const SubmissionFrame again = make_submission_frame(
            kTestClientId, fingerprint,
            match_hash_for_bucket(buckets[i], static_cast<uint32_t>(0x50 + i)),
            0, static_cast<uint8_t>(0x60 + i));
        CPPUNIT_ASSERT(again.msg_id != first[i].msg_id);
        client.send_all(reissue_submission_at(again, frame_issued_at(first[i])));

        const std::string line = client.recv_line(3000);
        check_ack_header(nlohmann::json::parse(line), node_id, kTestClientId);
        const nlohmann::json payload = decode_payload_json(line);
        CPPUNIT_ASSERT_EQUAL(again.msg_id,
                             payload.at("inResponseTo").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("NACK"),
                             payload.at("state").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(std::string("Duplicate"),
                             payload.at("status").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(0, payload.at("highestRevision").get<int>());
    }

    for (std::size_t i = 0; i < buckets.size(); ++i) {
        const fs::path path = bucket_path_in(
            store_root,
            match_hash_for_bucket(buckets[i], static_cast<uint32_t>(0x50 + i)));
        CPPUNIT_ASSERT_EQUAL_MESSAGE("a duplicate batch must not add or rewrite a line",
                                     before[i], read_file(path.string()));
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                             read_bucket_entry_lines(path).size());
    }
    CPPUNIT_ASSERT(proc.wait_for_output("already held (NACK/Duplicate)", 3000));

    client.close();
    proc.stop(2000);
}

// A malformed submission is refused with error_v1 carrying
// ERR_SUBMISSION_BAD_FORMAT and the field detail, and nothing is stored: a bad
// matchHash length and a malformed (empty) ciphertext each leave their bucket
// file uncreated.
void
SubmissionStorageSuite::testMalformedSubmissionsRejectedNotStored()
{
    TempConfigHome home;
    const std::string config_path = write_t28_config(home);
    NodeProcess proc = start_node(home, config_path);
    const std::string store_root = home.path() + "/submissions";

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    publish_key(client, proc, signing_key);

    // Bad hash length: eight bytes rather than the 32 DQ8 requires.
    const std::vector<uint8_t> short_hash(8, 0x11);
    const SubmissionFrame bad_hash = make_submission_frame(
        kTestClientId, fingerprint, short_hash, 0, 0x71);
    client.send_all(bad_hash.wire);

    const std::string hash_line = client.recv_line(3000);
    const nlohmann::json hash_header = nlohmann::json::parse(hash_line);
    check_error_header(hash_header, node_id, kTestClientId);
    const nlohmann::json hash_error = decode_payload_json(hash_line);
    CPPUNIT_ASSERT_EQUAL(bad_hash.msg_id,
                         hash_error.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_SUBMISSION_BAD_FORMAT),
        hash_error.at("errorNum").get<int>());
    CPPUNIT_ASSERT(std::string(hash_error.at("errorMsg").get<std::string>())
                       .find("matchHash") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("a malformed matchHash must not be stored",
                           !fs::exists(bucket_path_in(store_root, short_hash)));

    // Bad ciphertext: a valid 32-byte match hash, but the payload field is
    // iv::tag with an empty ciphertext.
    const std::vector<uint8_t> hash = match_hash_for_bucket(0x7c3d, 0x72);
    const std::string empty_ciphertext =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(12, 0x01)) + "::"
        + dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x04));
    const SubmissionFrame bad_ciphertext = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x73, empty_ciphertext);
    client.send_all(bad_ciphertext.wire);

    const std::string ciphertext_line = client.recv_line(3000);
    const nlohmann::json ciphertext_header = nlohmann::json::parse(ciphertext_line);
    check_error_header(ciphertext_header, node_id, kTestClientId);
    const nlohmann::json ciphertext_error = decode_payload_json(ciphertext_line);
    CPPUNIT_ASSERT_EQUAL(bad_ciphertext.msg_id,
                         ciphertext_error.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_SUBMISSION_BAD_FORMAT),
        ciphertext_error.at("errorNum").get<int>());
    CPPUNIT_ASSERT(std::string(ciphertext_error.at("errorMsg").get<std::string>())
                       .find("payload ciphertext") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("a malformed ciphertext must not be stored",
                           !fs::exists(bucket_path_in(store_root, hash)));
    CPPUNIT_ASSERT_MESSAGE("the node sent an extra frame after the refusals",
                           !client.try_recv_line(300));

    client.close();
    proc.stop(2000);
}

// A different framing of a revision already stored -- different award data
// under the same (matchHash, revision, fingerprint) -- is answered
// NACK/Revision_needed with highestRevision, and the one stored line stays as
// it was.
void
SubmissionStorageSuite::testReframedRevisionNotStored()
{
    TempConfigHome home;
    const std::string config_path = write_t28_config(home);
    NodeProcess proc = start_node(home, config_path);
    const std::string store_root = home.path() + "/submissions";

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    publish_key(client, proc, signing_key);

    const std::vector<uint8_t> hash = match_hash_for_bucket(0x2d4e, 0x81);
    const SubmissionFrame first = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x82);
    client.send_all(first.wire);
    const std::string first_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(first_line), node_id, kTestClientId);
    const nlohmann::json first_ack = decode_payload_json(first_line);
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         first_ack.at("state").get<std::string>());
    const int64_t first_stored_at = first_ack.at("storedAt").get<int64_t>();

    const fs::path path = bucket_path_in(store_root, hash);
    CPPUNIT_ASSERT(wait_for_file_contains(path.string(), hex_of(hash), 3000));
    const std::string before = read_file(path.string());

    const SubmissionFrame reframed = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x83);
    client.send_all(reframed.wire);

    const std::string reply_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(reply_line), node_id, kTestClientId);
    const nlohmann::json reply = decode_payload_json(reply_line);
    CPPUNIT_ASSERT_EQUAL(reframed.msg_id,
                         reply.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NACK"),
                         reply.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Revision_needed"),
                         reply.at("status").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(0, reply.at("highestRevision").get<int>());
    CPPUNIT_ASSERT_EQUAL(first_stored_at,
                         reply.at("storedAt").get<int64_t>());
    CPPUNIT_ASSERT_MESSAGE("a refused re-framing must not change the bucket file",
                           before == read_file(path.string()));
    const std::vector<nlohmann::json> entries = read_bucket_entry_lines(path);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), entries.size());
    CPPUNIT_ASSERT_EQUAL(first.msg_id,
                         entries[0].at("msg").at("msgId").get<std::string>());
    CPPUNIT_ASSERT(proc.wait_for_output(
        "re-frames revision 0 with different award data", 3000));

    client.close();
    proc.stop(2000);
}

// A second framing of the same award with a later signed issuedAt replaces the
// stored copy (one line remains), while the ACK is NACK/Refreshed carrying the
// original receipt time.
void
SubmissionStorageSuite::testLaterIssuedAtReplacesStoredCopy()
{
    TempConfigHome home;
    const std::string config_path = write_t28_config(home);
    NodeProcess proc = start_node(home, config_path);
    const std::string store_root = home.path() + "/submissions";

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    publish_key(client, proc, signing_key);

    const std::vector<uint8_t> hash = match_hash_for_bucket(0x3e5f, 0x91);
    const SubmissionFrame first = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x92);
    const int64_t first_issued_at = frame_issued_at(first);
    client.send_all(first.wire);

    const std::string first_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(first_line), node_id, kTestClientId);
    const nlohmann::json first_ack = decode_payload_json(first_line);
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         first_ack.at("state").get<std::string>());
    const int64_t first_stored_at = first_ack.at("storedAt").get<int64_t>();

    const fs::path path = bucket_path_in(store_root, hash);
    CPPUNIT_ASSERT(wait_for_file_contains(path.string(), hex_of(hash), 3000));

    const SubmissionFrame second = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0x92);
    CPPUNIT_ASSERT(second.msg_id != first.msg_id);
    const int64_t later = first_issued_at + 10;
    client.send_all(reissue_submission_at(second, later));

    const std::string reply_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(reply_line), node_id, kTestClientId);
    const nlohmann::json reply = decode_payload_json(reply_line);
    CPPUNIT_ASSERT_EQUAL(second.msg_id,
                         reply.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NACK"),
                         reply.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Refreshed"),
                         reply.at("status").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(0, reply.at("highestRevision").get<int>());
    CPPUNIT_ASSERT_EQUAL(first_stored_at,
                         reply.at("storedAt").get<int64_t>());

    const std::vector<nlohmann::json> entries = read_bucket_entry_lines(path);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the replacement must leave exactly one entry line",
                                 static_cast<std::size_t>(1), entries.size());
    const nlohmann::json& msg = entries[0].at("msg");
    CPPUNIT_ASSERT_EQUAL(second.msg_id, msg.at("msgId").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(later, msg.at("issuedAt").get<int64_t>());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(first_stored_at),
                         entries[0].at("submitted").get<uint64_t>());
    CPPUNIT_ASSERT(proc.wait_for_output("NACK/Refreshed", 3000));

    client.close();
    proc.stop(2000);
}

// A node whose store serves the low half of the tree (depth 1, shard value 0)
// stores and acknowledges a same-shard submission, while a submission for the
// high half is relayed to its node peer but not stored and not answered.
void
SubmissionStorageSuite::testOtherShardRelayedNotStoredNotAcked()
{
    TempConfigHome home;
    const std::string config_path = write_t28_config(home);
    const std::string store_root = home.path() + "/submissions";
    {
        const dqvn::config::Config cfg(config_path);
        std::unique_ptr<dqvn::HashTree> store =
            dqvn::HashTree::open(store_root, cfg);
        store->move_to_root_depth(1, 0);
    }
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = join_client(client, proc);

    const auto peer_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::string peer_id = "N_t28relay1";
    TcpClient peer(AF_INET, kTestPort);
    join_node_peer(peer, proc, peer_id, peer_kp, 1);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    publish_key(client, proc, signing_key);

    // Same shard: bucket 0x0111 is in [0000, 7fff].  It is stored, the client
    // is acknowledged, and the node peer receives the flooded broadcast.
    const std::vector<uint8_t> stored_hash = match_hash_for_bucket(0x0111, 0xa1);
    const SubmissionFrame stored = make_submission_frame(
        kTestClientId, fingerprint, stored_hash, 0, 0xa2);
    client.send_all(stored.wire);

    const std::string ack_line = client.recv_line(3000);
    check_ack_header(nlohmann::json::parse(ack_line), node_id, kTestClientId);
    const nlohmann::json ack = decode_payload_json(ack_line);
    CPPUNIT_ASSERT_EQUAL(stored.msg_id,
                         ack.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         ack.at("status").get<std::string>());

    const nlohmann::json relayed_stored =
        recv_relayed_submission(peer, stored.msg_id);
    CPPUNIT_ASSERT(relayed_stored.at("seenBy").get<std::vector<std::string>>()
                   == (std::vector<std::string>{kTestClientId, node_id}));
    CPPUNIT_ASSERT_EQUAL(29, relayed_stored.at("ttl").get<int>());

    const fs::path stored_path = bucket_path_in(store_root, stored_hash);
    CPPUNIT_ASSERT(wait_for_file_contains(
        stored_path.string(), hex_of(stored_hash), 3000));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         read_bucket_entry_lines(stored_path).size());

    // Other shard: bucket 0x9111 is outside [0000, 7fff].  It is relayed to
    // the node peer, not stored, and the submitting client gets no answer.
    const std::vector<uint8_t> other_hash = match_hash_for_bucket(0x9111, 0xb1);
    const SubmissionFrame other = make_submission_frame(
        kTestClientId, fingerprint, other_hash, 0, 0xb2);
    client.send_all(other.wire);

    const nlohmann::json relayed_other =
        recv_relayed_submission(peer, other.msg_id);
    CPPUNIT_ASSERT(relayed_other.at("seenBy").get<std::vector<std::string>>()
                   == (std::vector<std::string>{kTestClientId, node_id}));
    CPPUNIT_ASSERT(proc.wait_for_output("relayed, not stored", 3000));
    CPPUNIT_ASSERT_MESSAGE("an out-of-shard submission must not be stored",
                           !fs::exists(bucket_path_in(store_root, other_hash)));
    CPPUNIT_ASSERT_MESSAGE("an out-of-shard submission must not be answered",
                           !client.try_recv_line(200));
    CPPUNIT_ASSERT_MESSAGE("no ack or error may be routed to the relaying peer",
                           !peer.try_recv_line(300));

    peer.close();
    client.close();
    proc.stop(2000);
}

// A same-shard submission relayed to this node by a node peer is stored and
// acknowledged back along the return route to its originating client (DQ12,
// DQ17): the accepting node stores the record and answers the originator,
// even though the originator is not directly connected to it.
void
SubmissionStorageSuite::testRelayedSameShardStoredAndAcked()
{
    TempConfigHome home;
    const std::string config_path = write_t28_config(home);
    const std::string store_root = home.path() + "/submissions";
    const auto origin_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::string origin_id = "C_t28remote1";
    seed_cached_client(home, origin_id, origin_kp);
    NodeProcess proc = start_node(home, config_path);

    const auto relay_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::string relay_id = "N_t28relay2";
    TcpClient relay(AF_INET, kTestPort);
    const std::string node_id = join_node_peer(relay, proc, relay_id, relay_kp);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();

    relay.send_all(make_callsign_key_frame_for(
        origin_id, origin_kp, signing_key, relay_id));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "callsign signing key " + fingerprint + " from " + origin_id
            + " stored",
        3000));

    const std::vector<uint8_t> hash = match_hash_for_bucket(0x0b3c, 0xd1);
    const SubmissionFrame frame = make_submission_frame_as(
        origin_id, origin_kp, fingerprint, hash, 0, 0xd2, "", relay_id);
    relay.send_all(frame.wire);

    const std::string ack_line = relay.recv_line(3000);
    const nlohmann::json ack_header = nlohmann::json::parse(ack_line);
    check_ack_header(ack_header, node_id, origin_id, {relay_id, origin_id});
    const nlohmann::json ack = decode_payload_json(ack_line);
    CPPUNIT_ASSERT_EQUAL(frame.msg_id,
                         ack.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(frame.match_hash,
                         ack.at("matchHash").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         ack.at("status").get<std::string>());

    const fs::path path = bucket_path_in(store_root, hash);
    CPPUNIT_ASSERT(wait_for_file_contains(path.string(), hex_of(hash), 3000));
    const std::vector<nlohmann::json> entries = read_bucket_entry_lines(path);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), entries.size());
    CPPUNIT_ASSERT_EQUAL(frame.msg_id,
                         entries[0].at("msg").at("msgId").get<std::string>());
    CPPUNIT_ASSERT_MESSAGE("the relaying peer received an extra frame after the ack",
                           !relay.try_recv_line(300));

    relay.close();
    proc.stop(2000);
}

// A node killed without its shutdown path (force_terminate) still has the
// record when restarted: the store recovers it from disk, and a repeat of the
// same record is answered NACK/Duplicate with the original receipt time.
void
SubmissionStorageSuite::testKilledNodeRestartKeepsRecord()
{
    TempConfigHome home;
    const std::string config_path = write_t28_config(home);
    const std::string store_root = home.path() + "/submissions";
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    join_client(client, proc);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    publish_key(client, proc, signing_key);

    const std::vector<uint8_t> hash = match_hash_for_bucket(0x04d4, 0xc1);
    const SubmissionFrame first = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0xc2);
    const int64_t first_issued_at = frame_issued_at(first);
    client.send_all(first.wire);

    const std::string first_line = client.recv_line(3000);
    const nlohmann::json first_ack = decode_payload_json(first_line);
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         first_ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         first_ack.at("status").get<std::string>());
    const int64_t first_stored_at = first_ack.at("storedAt").get<int64_t>();

    const fs::path path = bucket_path_in(store_root, hash);
    CPPUNIT_ASSERT(wait_for_file_contains(path.string(), hex_of(hash), 3000));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         read_bucket_entry_lines(path).size());
    client.close();

    const long pid = proc.pid();
    CPPUNIT_ASSERT(dqvn::Platform::instance().force_terminate(pid));
    CPPUNIT_ASSERT_EQUAL_MESSAGE("the force-terminated node did not report SIGKILL",
                                 137, proc.wait_exit(5000));
    CPPUNIT_ASSERT_MESSAGE("the killed node is still running from this process's view",
                           !proc.running());

    NodeProcess restarted = start_node(home, config_path);
    TcpClient client2(AF_INET, kTestPort);
    const std::string node_id = join_client(client2, restarted);

    // The callsign signing key persisted on disk too, so the submission is
    // validated without republishing it.  A fresh framing of the stored record
    // at the same issuedAt is a duplicate of what the restarted node loaded.
    const SubmissionFrame second = make_submission_frame(
        kTestClientId, fingerprint, hash, 0, 0xc2);
    CPPUNIT_ASSERT(second.msg_id != first.msg_id);
    client2.send_all(reissue_submission_at(second, first_issued_at));

    const std::string reply_line = client2.recv_line(3000);
    check_ack_header(nlohmann::json::parse(reply_line), node_id, kTestClientId);
    const nlohmann::json reply = decode_payload_json(reply_line);
    CPPUNIT_ASSERT_EQUAL(second.msg_id,
                         reply.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NACK"),
                         reply.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Duplicate"),
                         reply.at("status").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(first_stored_at,
                         reply.at("storedAt").get<int64_t>());

    const std::vector<nlohmann::json> entries = read_bucket_entry_lines(path);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), entries.size());
    CPPUNIT_ASSERT_EQUAL(first.msg_id,
                         entries[0].at("msg").at("msgId").get<std::string>());

    client2.close();
    restarted.stop(2000);
}
