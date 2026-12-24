// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

// Node integration tests for direct key queries (T57a4, gh issue #110):
// keyReq_v1/keyResp_v1 handling, queued QSL and submission processing, error
// correlation and forwarded source-route key requests.

#include "test_node_common.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <Base64.h>
#include <ComponentState.h>
#include <Config.h>
#include <Message.h>
#include <Qsl.h>
#include <QslRecordStore.h>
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
write_key_query_config(const TempConfigHome& home, int timeout_sec = 5)
{
    const std::string config_path = home.path() + "/key-query-config.jsonc";
    nlohmann::json config;
    config["network"] = "test";
    config["node"] = {
        {"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
        {"storeMinFreeMiB", 0},
        {"submissionsDir", home.path() + "/submissions"},
        {"qslStateDir", home.path() + "/qsl-state"},
        {"qslsDir", home.path() + "/qsls"},
        {"pendingMessageTimeoutSec", timeout_sec},
    };
    config["networks"] = nlohmann::json::array({test_network_params()});
    write_file(config_path, config.dump(2) + "\n");
    return config_path;
}

std::string
sign_text(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    return dqvn::Base64::encode_urlsafe(key.sign(data));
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
join_node_capture(TcpClient& peer,
                  NodeProcess& proc,
                  const std::string& id,
                  const std::shared_ptr<Ed25519KeyPair>& kp,
                  std::size_t established_before,
                  std::string& node_id,
                  std::string& node_pubkey_fingerprint)
{
    const std::string hello = peer.recv_line(3000);
    const nlohmann::json header = nlohmann::json::parse(hello);
    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                         header.at("msgType").get<std::string>());
    node_id = header.at("src").get<std::string>();
    node_pubkey_fingerprint =
        header.at("payload").get<std::string>();   // placeholder, replaced below
    const nlohmann::json payload = decode_payload_json(hello);
    node_pubkey_fingerprint =
        payload.at("publicKeyFingerprint").get<std::string>();
    peer.send_line(make_node_hello_as(id, kp));
    CPPUNIT_ASSERT(wait_for_output_count(
        proc, "hello_wait -> established", established_before + 1, 3000));
    return node_id;
}

std::string
join_client_as(TcpClient& client,
               NodeProcess& proc,
               const std::string& id,
               const std::shared_ptr<Ed25519KeyPair>& kp,
               std::size_t established_before = 0)
{
    const std::string hello = client.recv_line(3000);
    const nlohmann::json header = nlohmann::json::parse(hello);
    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                         header.at("msgType").get<std::string>());
    const std::string node_id = header.at("src").get<std::string>();
    client.send_line(make_client_hello_as(id, kp));
    CPPUNIT_ASSERT(wait_for_output_count(
        proc, "hello_wait -> established", established_before + 1, 3000));
    return node_id;
}

dqvn::QslBody
make_qsl_body()
{
    dqvn::QslBody qsl;
    qsl.qsoDateUtc = "2026-04-10";
    qsl.call1.callsign = "K1ABC";
    qsl.call1.band = "80m";
    qsl.call1.mode = "SSB";
    qsl.call1.revision = 0;
    qsl.call1.awards = {{"usState", "CT"}};
    qsl.call2.callsign = "W2DEF";
    qsl.call2.band = "80m";
    qsl.call2.mode = "SSB";
    qsl.call2.revision = 0;
    qsl.call2.awards = {{"usState", "NY"}};
    return qsl;
}

std::unique_ptr<dqvn::QslPayload>
make_qsl_payload(const dqvn::QslBody& body,
                 const std::string& signer_id,
                 const Ed25519KeyPair& signer_key)
{
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    auto payload = std::make_unique<dqvn::QslPayload>();
    payload->id = dqvn::qsl_record_id(body).wire;
    payload->qsl = body;
    payload->raw_qsl_json = raw;
    dqvn::SignedByEntry entry;
    entry.id = signer_id;
    entry.signature = sign_text(signer_key, raw);
    entry.publicKeyFingerprint = signer_key.fingerprint_wire();
    payload->signedBy.push_back(entry);
    return payload;
}

struct SubmissionFrame
{
    std::string wire;
    std::string msg_id;
    std::string fingerprint;
};

SubmissionFrame
make_submission_frame(const std::string& client_id,
                      const std::shared_ptr<Ed25519KeyPair>& client_kp,
                      const std::string& fingerprint,
                      uint8_t award_marker)
{
    dqvn::ComponentState client(client_id);
    client.set_keypair(client_kp);
    std::vector<uint8_t> hash(32, 0x30);
    hash[0] = 0x04;
    hash[1] = 0x56;
    hash[2] = award_marker;
    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = dqvn::Base64::encode_urlsafe(hash);
    qso->revision = 0;
    qso->payload =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(12, 0x01)) + ":"
        + dqvn::Base64::encode_urlsafe(std::vector<uint8_t>{award_marker, 2, 3})
        + ":"
        + dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x04));
    qso->keypart = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x05));
    qso->signature =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(64, 0x06));
    qso->publicKeyFingerprint = fingerprint;
    dqvn::Message msg(std::move(qso), client);
    SubmissionFrame frame;
    frame.wire = msg.serialize();
    frame.msg_id = msg.header().msgId;
    frame.fingerprint = fingerprint;
    return frame;
}

std::optional<dqvn::QslRecord>
wait_for_qsl_record(const dqvn::QslRecordStore& store,
                    const std::string& id)
{
    std::optional<dqvn::QslRecord> record;
    for (int i = 0; i < 100 && !record; ++i) {
        record = store.load(id);
        if (!record)
            dqvn_test::sleep_ms(20);
    }
    return record;
}

std::string
make_key_req_frame(const dqvn::ComponentState& sender,
                   const std::string& dest,
                   std::unique_ptr<dqvn::KeyReqPayload> payload)
{
    dqvn::Message msg(std::move(payload), sender, dest, 0, {dest});
    return msg.serialize();
}

std::string
make_key_resp_frame(const dqvn::ComponentState& sender,
                    const std::string& dest,
                    std::unique_ptr<dqvn::KeyRespPayload> payload)
{
    dqvn::Message msg(std::move(payload), sender, dest, 0, {dest});
    return msg.serialize();
}

} // namespace

class NodeKeyQuerySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeKeyQuerySuite);
    CPPUNIT_TEST(testKeyReqResponderReturnsKeyAndUnavailable);
    CPPUNIT_TEST(testKeyRespUnblocksQueuedQsl);
    CPPUNIT_TEST(testKeyRespCallsignWakesQueuedSubmission);
    CPPUNIT_TEST(testKeyReqErrorDequeuesAndFailsSubmission);
    CPPUNIT_TEST(testForwardedSourceRouteRequestsKeysWithoutQueueing);
    CPPUNIT_TEST_SUITE_END();

public:
    void testKeyReqResponderReturnsKeyAndUnavailable();
    void testKeyRespUnblocksQueuedQsl();
    void testKeyRespCallsignWakesQueuedSubmission();
    void testKeyReqErrorDequeuesAndFailsSubmission();
    void testForwardedSourceRouteRequestsKeysWithoutQueueing();
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeKeyQuerySuite);

void
NodeKeyQuerySuite::testKeyReqResponderReturnsKeyAndUnavailable()
{
    TempConfigHome home;
    const std::string config_path = write_key_query_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const auto requester_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    dqvn::ComponentState requester("N_requester1");
    requester.set_keypair(requester_kp);
    TcpClient peer(AF_INET, kTestPort);
    std::string node_id;
    std::string node_fingerprint;
    join_node_capture(peer, proc, "N_requester1", requester_kp, 0,
                      node_id, node_fingerprint);

    auto req = std::make_unique<dqvn::KeyReqPayload>();
    req->type = "node";
    req->reqId = node_id;
    const std::string req_frame = make_key_req_frame(
        requester, node_id, std::move(req));
    const nlohmann::json req_header = nlohmann::json::parse(req_frame);
    peer.send_all(req_frame);

    const std::string resp_line = peer.recv_line(3000);
    const nlohmann::json resp_header = nlohmann::json::parse(resp_line);
    CPPUNIT_ASSERT_EQUAL(std::string("keyResp_v1"),
                         resp_header.at("msgType").get<std::string>());
    const nlohmann::json resp = decode_payload_json(resp_line);
    CPPUNIT_ASSERT_EQUAL(req_header.at("msgId").get<std::string>(),
                         resp.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("node"), resp.at("type").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_id, resp.at("id").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(node_fingerprint,
                         resp.at("fingerprint").get<std::string>());

    auto missing = std::make_unique<dqvn::KeyReqPayload>();
    missing->type = "node";
    missing->reqId = "N_missing1";
    const std::string missing_frame = make_key_req_frame(
        requester, node_id, std::move(missing));
    const nlohmann::json missing_header = nlohmann::json::parse(missing_frame);
    peer.send_all(missing_frame);
    const std::string err_line = peer.recv_line(3000);
    const nlohmann::json err_header = nlohmann::json::parse(err_line);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         err_header.at("msgType").get<std::string>());
    const nlohmann::json err = decode_payload_json(err_line);
    CPPUNIT_ASSERT_EQUAL(missing_header.at("msgId").get<std::string>(),
                         err.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_KEY_UNAVAILABLE),
                         err.at("errorNum").get<int>());

    peer.close();
    proc.stop(2000);
}

void
NodeKeyQuerySuite::testKeyRespUnblocksQueuedQsl()
{
    TempConfigHome home;
    const std::string config_path = write_key_query_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const auto sender_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    dqvn::ComponentState sender_state("N_senderqsl1");
    sender_state.set_keypair(sender_kp);
    TcpClient sender(AF_INET, kTestPort);
    std::string node_id;
    std::string node_fingerprint;
    join_node_capture(sender, proc, "N_senderqsl1", sender_kp, 0,
                      node_id, node_fingerprint);

    const auto unknown_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    dqvn::QslBody body = make_qsl_body();
    const dqvn::QslRecordId qsl_id = dqvn::qsl_record_id(body);
    std::unique_ptr<dqvn::QslPayload> payload =
        make_qsl_payload(body, "N_unknown1", *unknown_key);
    dqvn::Message qsl_msg(std::move(payload), sender_state);
    sender.send_all(qsl_msg.serialize());
    CPPUNIT_ASSERT(proc.wait_for_output("queued qsl_v1 ", 3000));

    const std::string key_req_line = sender.recv_line(3000);
    const nlohmann::json key_req_header = nlohmann::json::parse(key_req_line);
    CPPUNIT_ASSERT_EQUAL(std::string("keyReq_v1"),
                         key_req_header.at("msgType").get<std::string>());
    const nlohmann::json key_req = decode_payload_json(key_req_line);
    CPPUNIT_ASSERT_EQUAL(std::string("node"),
                         key_req.at("type").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("N_unknown1"),
                         key_req.at("reqId").get<std::string>());

    auto resp = std::make_unique<dqvn::KeyRespPayload>();
    resp->inResponseTo = key_req_header.at("msgId").get<std::string>();
    resp->type = "node";
    resp->id = "N_unknown1";
    resp->fingerprint = unknown_key->fingerprint_wire();
    resp->publicKey = unknown_key->public_key_pem();
    sender.send_all(make_key_resp_frame(sender_state, node_id, std::move(resp)));

    const dqvn::QslRecordStore store(home.path() + "/qsls");
    const std::optional<dqvn::QslRecord> stored =
        wait_for_qsl_record(store, qsl_id.hex);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), stored.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_unknown1"),
                         stored->signedBy[0].nodeId);
    CPPUNIT_ASSERT(stored->pendingSignedBy.empty());

    sender.close();
    proc.stop(2000);
}

void
NodeKeyQuerySuite::testKeyRespCallsignWakesQueuedSubmission()
{
    TempConfigHome home;
    const std::string config_path = write_key_query_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const auto client_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    dqvn::ComponentState client_state("C_keyclient1");
    client_state.set_keypair(client_kp);
    TcpClient client(AF_INET, kTestPort);
    const std::string node_id =
        join_client_as(client, proc, "C_keyclient1", client_kp);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const std::string fingerprint = signing_key.fingerprint_wire();
    const SubmissionFrame frame = make_submission_frame(
        "C_keyclient1", client_kp, fingerprint, 0x21);
    client.send_all(frame.wire);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "queued qsoSubmission_v1 " + frame.msg_id, 3000));

    const std::string key_req_line = client.recv_line(3000);
    const nlohmann::json key_req_header = nlohmann::json::parse(key_req_line);
    CPPUNIT_ASSERT_EQUAL(std::string("keyReq_v1"),
                         key_req_header.at("msgType").get<std::string>());
    const nlohmann::json key_req = decode_payload_json(key_req_line);
    CPPUNIT_ASSERT_EQUAL(std::string("callsign"),
                         key_req.at("type").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(fingerprint,
                         key_req.at("reqFingerprint").get<std::string>());

    auto resp = std::make_unique<dqvn::KeyRespPayload>();
    resp->inResponseTo = key_req_header.at("msgId").get<std::string>();
    resp->type = "callsign";
    resp->fingerprint = fingerprint;
    resp->publicKey = signing_key.public_key_pem();
    client.send_all(make_key_resp_frame(client_state, node_id, std::move(resp)));

    const std::string ack_line = client.recv_line(3000);
    const nlohmann::json ack_header = nlohmann::json::parse(ack_line);
    CPPUNIT_ASSERT_EQUAL(std::string("qsoSubmissionAck_v1"),
                         ack_header.at("msgType").get<std::string>());
    const nlohmann::json ack = decode_payload_json(ack_line);
    CPPUNIT_ASSERT_EQUAL(frame.msg_id,
                         ack.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("ACK"),
                         ack.at("state").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("Success"),
                         ack.at("status").get<std::string>());

    client.close();
    proc.stop(2000);
}

void
NodeKeyQuerySuite::testKeyReqErrorDequeuesAndFailsSubmission()
{
    TempConfigHome home;
    const std::string config_path = write_key_query_config(home, 60);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const auto client_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    dqvn::ComponentState client_state("C_errclient1");
    client_state.set_keypair(client_kp);
    TcpClient client(AF_INET, kTestPort);
    const std::string node_id =
        join_client_as(client, proc, "C_errclient1", client_kp);

    const Ed25519KeyPair signing_key = Ed25519KeyPair::generate();
    const SubmissionFrame frame = make_submission_frame(
        "C_errclient1", client_kp, signing_key.fingerprint_wire(), 0x31);
    client.send_all(frame.wire);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "queued qsoSubmission_v1 " + frame.msg_id, 3000));

    const std::string key_req_line = client.recv_line(3000);
    const nlohmann::json key_req_header = nlohmann::json::parse(key_req_line);
    CPPUNIT_ASSERT_EQUAL(std::string("keyReq_v1"),
                         key_req_header.at("msgType").get<std::string>());

    auto err = std::make_unique<dqvn::ErrorPayload>();
    err->origin = "C_errclient1";
    err->inResponseTo = key_req_header.at("msgId").get<std::string>();
    err->errorNum = dqvn::ERR_KEY_UNAVAILABLE;
    err->errorMsg = "no such callsign key";
    dqvn::Message err_msg(std::move(err), client_state, node_id, 0, {node_id});
    client.send_all(err_msg.serialize());

    const std::string reply_line = client.recv_line(3000);
    const nlohmann::json reply_header = nlohmann::json::parse(reply_line);
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         reply_header.at("msgType").get<std::string>());
    const nlohmann::json reply = decode_payload_json(reply_line);
    CPPUNIT_ASSERT_EQUAL(frame.msg_id,
                         reply.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(
        static_cast<int>(dqvn::ERR_SUBMISSION_UNKNOWN_KEY),
        reply.at("errorNum").get<int>());
    CPPUNIT_ASSERT(std::string(reply.at("errorMsg").get<std::string>())
                       .find("no such callsign key") != std::string::npos);

    client.close();
    proc.stop(2000);
}

void
NodeKeyQuerySuite::testForwardedSourceRouteRequestsKeysWithoutQueueing()
{
    TempConfigHome home;
    const std::string config_path = write_key_query_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const auto sender_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    dqvn::ComponentState sender_state("N_sendernode1");
    sender_state.set_keypair(sender_kp);
    TcpClient sender(AF_INET, kTestPort);
    std::string node_id;
    std::string node_fingerprint;
    join_node_capture(sender, proc, "N_sendernode1", sender_kp, 0,
                      node_id, node_fingerprint);

    const auto unknown_kp =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    dqvn::ComponentState origin_state("C_originclient1");
    origin_state.set_keypair(unknown_kp);
    auto payload = std::make_unique<dqvn::QsoSubmissionAckPayload>();
    payload->inResponseTo = "req-1";
    payload->matchHash = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x11));
    payload->state = "ACK";
    payload->status = "Success";
    payload->storedAt = dqvn::now();
    // A source-routed frame addressed elsewhere: seenBy names the unknown
    // origin client, an unknown intermediate, and the direct peer.
    dqvn::Message msg(std::move(payload), origin_state, "C_targetclient1",
                      0, {node_id, "N_missingnext1", "C_targetclient1"});
    msg.header_mutable().seenBy = {
        "C_originclient1", "N_unknownhop1", "N_sendernode1"};
    sender.send_all(msg.serialize());

    CPPUNIT_ASSERT(proc.wait_for_output(
        "requesting node key", 3000));
    bool saw_origin_req = false;
    bool saw_hop_req = false;
    bool saw_error = false;
    for (int i = 0; i < 6; ++i) {
        const std::optional<std::string> line = sender.try_recv_line(1000);
        if (!line)
            break;
        const nlohmann::json header = nlohmann::json::parse(*line);
        const std::string msg_type = header.at("msgType").get<std::string>();
        if (msg_type == "keyReq_v1") {
            const nlohmann::json req = decode_payload_json(*line);
            const std::string dest = header.at("dest").get<std::string>();
            if (dest == "C_originclient1")
                saw_origin_req = true;
            if (dest == "N_unknownhop1") {
                saw_hop_req = true;
                CPPUNIT_ASSERT(header.at("sourceRoute").get<std::vector<std::string>>()
                               == (std::vector<std::string>{"N_sendernode1",
                                                            "N_unknownhop1"}));
                CPPUNIT_ASSERT_EQUAL(std::string("node"),
                                     req.at("type").get<std::string>());
            }
        } else if (msg_type == "error_v1") {
            saw_error = true;
        }
    }
    CPPUNIT_ASSERT(saw_error);
    CPPUNIT_ASSERT(saw_origin_req);
    CPPUNIT_ASSERT(saw_hop_req);
    CPPUNIT_ASSERT(!proc.output_contains("queued qsoSubmissionAck_v1"));

    sender.close();
    proc.stop(2000);
}
