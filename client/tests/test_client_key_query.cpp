// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Client-side direct key query tests (T57a5, gh issue #111).  Each test runs
// the built client binary against a mock node over loopback: the mock node
// plays the connected node, sends keyReq_v1 / keyResp_v1 / qsl_v1 frames, and
// observes the frames the client sends back.  Tests cover the responder lookup
// matrix, pending queue resolution/error/timeout/eviction, cache pinning,
// eviction, self-validation, callsign request suppression and restart state
// loss.

#include "test_client_common.h"
#include "test_support.h"

#include <Base64.h>
#include <Bytes.h>
#include <CallsignKeyStore.h>
#include <ClientCache.h>
#include <ComponentState.h>
#include <Message.h>
#include <ProtocolErrors.h>
#include <Qsl.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

using dqvn_client_test::CommandResult;
using dqvn_client_test::TempConfigFile;
using dqvn_client_test::TempConfigHome;
using dqvn_client_test::kStandardSalt2026;
using dqvn_client_test::network_config;
using dqvn_client_test::run_client_in_config_home;
using dqvn_client_test::seed_loopback_peer;

using dqvn::crypto::Ed25519KeyPair;

namespace
{

struct ThreadJoiner
{
    explicit ThreadJoiner(std::thread thread)
        : thread_(std::move(thread))
    {
    }

    ~ThreadJoiner()
    {
        if (thread_.joinable())
            thread_.join();
    }

    ThreadJoiner(const ThreadJoiner&) = delete;
    ThreadJoiner& operator=(const ThreadJoiner&) = delete;

    void join()
    {
        if (thread_.joinable())
            thread_.join();
    }

private:
    std::thread thread_;
};

struct KeyReqInfo
{
    std::string frame;
    std::string msg_id;
    std::string src;
    std::string dest;
    std::vector<std::string> source_route;
    std::string type;
    std::string req_id;
    std::string req_fingerprint;
};

struct ServerCapture
{
    std::vector<std::string> frames;
    std::vector<KeyReqInfo> key_reqs;
    std::vector<std::pair<std::string, std::string>> exchanges;
    std::string hello;
    std::string error;
};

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
sign_text(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    return dqvn::Base64::encode_urlsafe(key.sign(data));
}

std::string
client_hello_public_key(const std::string& hello_frame)
{
    const dqvn::Message hello = dqvn::Message::deserialize(hello_frame);
    const auto& payload =
        static_cast<const dqvn::ClientHelloPayload&>(hello.payload());
    return payload.publicKey;
}

std::string
client_id_from_hello(const std::string& hello_frame)
{
    return dqvn::Message::deserialize(hello_frame).header().src;
}

dqvn::Message
make_key_req_message(const dqvn::ComponentState& sender,
                     const std::string& dest,
                     const std::string& type,
                     const std::string& req_id,
                     const std::string& req_fingerprint)
{
    auto req = std::make_unique<dqvn::KeyReqPayload>();
    req->type = type;
    if (!req_id.empty())
        req->reqId = req_id;
    if (!req_fingerprint.empty())
        req->reqFingerprint = req_fingerprint;
    return dqvn::Message(std::move(req), sender, dest, dqvn::now() + 30,
                         {dest});
}

dqvn::Message
make_key_resp_message(const dqvn::ComponentState& sender,
                      const std::string& dest,
                      const std::string& in_response_to,
                      const std::string& type,
                      const std::string& id,
                      const dqvn::crypto::KeyPair& key)
{
    auto resp = std::make_unique<dqvn::KeyRespPayload>();
    resp->inResponseTo = in_response_to;
    resp->type = type;
    resp->fingerprint = key.fingerprint_wire();
    if (type != "callsign")
        resp->id = id;
    resp->publicKey = key.public_key_pem();
    return dqvn::Message(std::move(resp), sender, dest, dqvn::now() + 30,
                         {dest});
}

dqvn::Message
make_error_message(const dqvn::ComponentState& sender,
                   const std::string& dest,
                   const std::string& in_response_to,
                   int error_num,
                   const std::string& error_msg)
{
    auto err = std::make_unique<dqvn::ErrorPayload>();
    err->origin = sender.id();
    err->inResponseTo = in_response_to;
    err->errorNum = error_num;
    err->errorMsg = error_msg;
    return dqvn::Message(std::move(err), sender, dest, dqvn::now() + 30,
                         {dest});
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

struct QslSigner
{
    std::string id;
    std::shared_ptr<Ed25519KeyPair> key;
    bool bad_signature = false;
};

dqvn::Message
make_qsl_message(const dqvn::ComponentState& sender,
                 const std::vector<QslSigner>& signers,
                 const std::string& seen_by_append = "")
{
    const dqvn::QslBody body = make_qsl_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    auto payload = std::make_unique<dqvn::QslPayload>();
    payload->id = dqvn::qsl_record_id(body).wire;
    payload->qsl = body;
    payload->raw_qsl_json = raw;
    payload->updatedAt = 2000;
    for (const QslSigner& signer : signers) {
        dqvn::SignedByEntry entry;
        entry.id = signer.id;
        entry.publicKeyFingerprint = signer.key->fingerprint_wire();
        entry.signature = sign_text(*signer.key,
                                    signer.bad_signature ? raw + "x" : raw);
        payload->signedBy.push_back(entry);
    }
    dqvn::Message msg(std::move(payload), sender, "*", dqvn::now() + 30);
    if (!seen_by_append.empty())
        msg.header_mutable().seenBy.push_back(seen_by_append);
    return msg;
}

dqvn::Message
make_relayed_ack(const dqvn::ComponentState& origin,
                 const std::string& dest,
                 const std::string& relay_id)
{
    auto ack = std::make_unique<dqvn::QsoSubmissionAckPayload>();
    ack->inResponseTo = "C_remote1_1_aaaaaaaa";
    ack->matchHash =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x33));
    ack->state = "ACK";
    ack->status = "Success";
    ack->storedAt = dqvn::now();
    dqvn::Message msg(std::move(ack), origin, dest, dqvn::now() + 30,
                      {dest});
    msg.header_mutable().seenBy.push_back(relay_id);
    return msg;
}

std::string
make_submission_frame(const dqvn::ComponentState& sender,
                      const std::string& callsign_fp)
{
    std::vector<uint8_t> hash(32, 0x30);
    hash[0] = 0x04;
    hash[1] = 0x56;
    hash[2] = 0x77;
    auto qso = std::make_unique<dqvn::QsoSubmissionPayload>();
    qso->matchHash = dqvn::Base64::encode_urlsafe(hash);
    qso->revision = 0;
    qso->payload =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(12, 0x01)) + ":"
        + dqvn::Base64::encode_urlsafe(
            std::vector<uint8_t>{0x77, 0x02, 0x03})
        + ":"
        + dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x04));
    qso->keypart =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x05));
    qso->signature =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(64, 0x06));
    qso->publicKeyFingerprint = callsign_fp;
    return dqvn::Message(std::move(qso), sender, "*",
                         dqvn::now() + 30).serialize();
}

bool
parse_key_req(const std::string& line, KeyReqInfo& info)
{
    try {
        const dqvn::Message msg = dqvn::Message::deserialize(line);
        if (msg.header().msgType != "keyReq_v1")
            return false;
        const auto& req =
            static_cast<const dqvn::KeyReqPayload&>(msg.payload());
        info.frame = line;
        info.msg_id = msg.header().msgId;
        info.src = msg.header().src;
        info.dest = msg.header().dest;
        info.source_route = msg.header().sourceRoute;
        info.type = req.type;
        info.req_id = req.reqId;
        info.req_fingerprint = req.reqFingerprint;
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool
read_next_key_req(dqvn_test::TcpListener& listener,
                  ServerCapture& capture,
                  KeyReqInfo& info,
                  int timeout_ms = 5000)
{
    for (int i = 0; i < 8; ++i) {
        const std::optional<std::string> line =
            listener.try_recv_line(timeout_ms);
        if (!line)
            return false;
        capture.frames.push_back(*line);
        if (parse_key_req(*line, info)) {
            capture.key_reqs.push_back(info);
            return true;
        }
    }
    return false;
}

std::string
read_next_response(dqvn_test::TcpListener& listener,
                   ServerCapture& capture,
                   int timeout_ms = 5000)
{
    for (int i = 0; i < 8; ++i) {
        const std::optional<std::string> line =
            listener.try_recv_line(timeout_ms);
        if (!line)
            return std::string();
        capture.frames.push_back(*line);
        try {
            const dqvn::Message msg = dqvn::Message::deserialize(*line);
            if (msg.header().msgType == "keyResp_v1"
                || msg.header().msgType == "error_v1")
                return *line;
        } catch (const std::exception&) {
        }
    }
    return std::string();
}

std::string
config_json(int max_messages, int timeout_sec)
{
    nlohmann::json client = nlohmann::json::object();
    if (max_messages > 0)
        client["pendingMessageMax"] = max_messages;
    if (timeout_sec > 0)
        client["pendingMessageTimeoutSec"] = timeout_sec;
    return client.dump();
}

void
write_client_cache_entry(const TempConfigHome& home,
                         const std::string& id,
                         const std::string& pubkey)
{
    fs::create_directories(fs::path(home.path()) / "dqvn");
    dqvn::ClientCache cache(
        (fs::path(home.path()) / "dqvn" / "client-info.json").string());
    dqvn::ClientInfo info;
    info.id = id;
    info.pubkey = pubkey;
    cache.add("test", info);
}

std::string
file_contents(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return std::string();
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

}

class ClientKeyQuerySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientKeyQuerySuite);
    CPPUNIT_TEST(testResponderLookupMatrix);
    CPPUNIT_TEST(testMultipleKeysQueueAndDequeueQsl);
    CPPUNIT_TEST(testKeyReqErrorFinalAttempt);
    CPPUNIT_TEST(testPendingTimeoutFinalAttempt);
    CPPUNIT_TEST(testPendingQueueEvictionFinalAttempt);
    CPPUNIT_TEST(testCachePinningNodeAndClientKeys);
    CPPUNIT_TEST(testSelfValidationForUnknownOrigin);
    CPPUNIT_TEST(testInvalidQslSignatureEvictsKey);
    CPPUNIT_TEST(testCallsignRequestSuppressionAndResponseDrop);
    CPPUNIT_TEST(testMismatchedKeyResponseDropped);
    CPPUNIT_TEST(testPendingStateLostAcrossRestart);
    CPPUNIT_TEST_SUITE_END();

public:
    void testResponderLookupMatrix();
    void testMultipleKeysQueueAndDequeueQsl();
    void testKeyReqErrorFinalAttempt();
    void testPendingTimeoutFinalAttempt();
    void testPendingQueueEvictionFinalAttempt();
    void testCachePinningNodeAndClientKeys();
    void testSelfValidationForUnknownOrigin();
    void testInvalidQslSignatureEvictsKey();
    void testCallsignRequestSuppressionAndResponseDrop();
    void testMismatchedKeyResponseDropped();
    void testPendingStateLostAcrossRestart();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientKeyQuerySuite);

namespace
{

void
serve_responder_matrix(dqvn_test::TcpListener& listener,
                       const std::string& node_id,
                       uint16_t port,
                       const Ed25519KeyPair& node_key,
                       const std::string& callsign_fp,
                       ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::string client_id = client_id_from_hello(hello);

        struct RequestSpec
        {
            std::string type;
            std::string req_id;
            std::string req_fp;
        };
        const std::vector<RequestSpec> specs = {
            {"client", client_id, ""},
            {"node", node_id, ""},
            {"client", "C_cachedclient1", ""},
            {"callsign", "", callsign_fp},
            {"node", "N_missing1", ""},
            {"callsign", "",
             dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x77))},
        };
        for (const RequestSpec& spec : specs) {
            const dqvn::Message req = make_key_req_message(
                server_state, client_id, spec.type, spec.req_id, spec.req_fp);
            const std::string req_frame = req.serialize();
            listener.send_all(req_frame);
            const std::string resp = read_next_response(listener, *capture);
            capture->exchanges.emplace_back(req_frame, resp);
        }
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_multi_key_qsl(dqvn_test::TcpListener& listener,
                    const std::string& node_id,
                    uint16_t port,
                    const Ed25519KeyPair& node_key,
                    const std::shared_ptr<Ed25519KeyPair>& signer_a,
                    const std::shared_ptr<Ed25519KeyPair>& signer_b,
                    ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::string client_id = client_id_from_hello(hello);
        const dqvn::Message qsl = make_qsl_message(
            server_state, {{"N_signera1", signer_a, false},
                           {"N_signerb1", signer_b, false}});
        listener.send_all(qsl.serialize());

        KeyReqInfo first;
        KeyReqInfo second;
        if (read_next_key_req(listener, *capture, first)
            && read_next_key_req(listener, *capture, second)) {
            const dqvn::Message resp_a = make_key_resp_message(
                server_state, client_id, first.msg_id, "node",
                first.req_id,
                first.req_id == "N_signera1" ? *signer_a : *signer_b);
            const dqvn::Message resp_b = make_key_resp_message(
                server_state, client_id, second.msg_id, "node",
                second.req_id,
                second.req_id == "N_signera1" ? *signer_a : *signer_b);
            listener.send_all(resp_a.serialize());
            listener.send_all(resp_b.serialize());
        }
        dqvn_test::sleep_ms(200);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_key_error(dqvn_test::TcpListener& listener,
                const std::string& node_id,
                uint16_t port,
                const Ed25519KeyPair& node_key,
                const std::shared_ptr<Ed25519KeyPair>& signer,
                ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::string client_id = client_id_from_hello(hello);
        listener.send_all(
            make_qsl_message(server_state,
                             {{"N_signera1", signer, false}}).serialize());
        KeyReqInfo req;
        if (read_next_key_req(listener, *capture, req)) {
            const dqvn::Message err = make_error_message(
                server_state, client_id, req.msg_id,
                dqvn::ERR_KEY_UNAVAILABLE, "no such key");
            listener.send_all(err.serialize());
            dqvn_test::sleep_ms(200);
            std::optional<std::string> extra = listener.try_recv_line(300);
            if (extra)
                capture->frames.push_back(*extra);
        }
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_timeout(dqvn_test::TcpListener& listener,
              const std::string& node_id,
              uint16_t port,
              const Ed25519KeyPair& node_key,
              const std::shared_ptr<Ed25519KeyPair>& signer,
              ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        listener.send_all(
            make_qsl_message(server_state,
                             {{"N_signera1", signer, false}}).serialize());
        KeyReqInfo req;
        if (read_next_key_req(listener, *capture, req)) {
            dqvn_test::sleep_ms(1500);
            const std::optional<std::string> extra =
                listener.try_recv_line(200);
            if (extra)
                capture->frames.push_back(*extra);
        }
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_eviction(dqvn_test::TcpListener& listener,
               const std::string& node_id,
               uint16_t port,
               const Ed25519KeyPair& node_key,
               const std::shared_ptr<Ed25519KeyPair>& signer_a,
               const std::shared_ptr<Ed25519KeyPair>& signer_b,
               const std::shared_ptr<Ed25519KeyPair>& signer_c,
               ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        listener.send_all(
            make_qsl_message(server_state,
                             {{"N_signera1", signer_a, false}}).serialize());
        listener.send_all(
            make_qsl_message(server_state,
                             {{"N_signerb1", signer_b, false}}).serialize());
        listener.send_all(
            make_qsl_message(server_state,
                             {{"N_signerc1", signer_c, false}}).serialize());
        KeyReqInfo req;
        for (int i = 0; i < 3; ++i) {
            if (!read_next_key_req(listener, *capture, req))
                break;
        }
        dqvn_test::sleep_ms(100);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_cache_pinning(dqvn_test::TcpListener& listener,
                    const std::string& node_id,
                    uint16_t port,
                    const Ed25519KeyPair& node_key,
                    const std::shared_ptr<Ed25519KeyPair>& cached_node_key,
                    const std::shared_ptr<Ed25519KeyPair>& remote_client_key,
                    ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::string client_id = client_id_from_hello(hello);

        listener.send_all(
            make_qsl_message(server_state,
                             {{"N_cached1", cached_node_key, false}})
                .serialize());
        KeyReqInfo qsl_req;
        if (read_next_key_req(listener, *capture, qsl_req)) {
            listener.send_all(
                make_key_resp_message(server_state, client_id,
                                      qsl_req.msg_id, "node", "N_cached1",
                                      *cached_node_key)
                    .serialize());
        }
        dqvn_test::sleep_ms(150);

        const dqvn::Message node_query = make_key_req_message(
            server_state, client_id, "node", "N_cached1", "");
        listener.send_all(node_query.serialize());
        const std::string node_resp =
            read_next_response(listener, *capture);
        capture->exchanges.emplace_back(node_query.serialize(), node_resp);

        auto remote_state = std::make_shared<dqvn::ComponentState>("C_remote1");
        remote_state->set_keypair(remote_client_key);
        const dqvn::Message ack =
            make_relayed_ack(*remote_state, client_id, node_id);
        listener.send_all(ack.serialize());
        KeyReqInfo ack_req;
        if (read_next_key_req(listener, *capture, ack_req)) {
            listener.send_all(
                make_key_resp_message(server_state, client_id, ack_req.msg_id,
                                      "client", "C_remote1",
                                      *remote_client_key)
                    .serialize());
        }
        dqvn_test::sleep_ms(150);

        const dqvn::Message client_query = make_key_req_message(
            server_state, client_id, "client", "C_remote1", "");
        listener.send_all(client_query.serialize());
        const std::string client_resp =
            read_next_response(listener, *capture);
        capture->exchanges.emplace_back(client_query.serialize(), client_resp);
        dqvn_test::sleep_ms(100);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_self_validation(dqvn_test::TcpListener& listener,
                      const std::string& node_id,
                      uint16_t port,
                      const Ed25519KeyPair& node_key,
                      const std::shared_ptr<Ed25519KeyPair>& origin_key,
                      ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::string client_id = client_id_from_hello(hello);
        auto origin_state = std::make_shared<dqvn::ComponentState>("N_origin1");
        origin_state->set_keypair(origin_key);

        listener.send_all(
            make_qsl_message(*origin_state,
                             {{"N_origin1", origin_key, false}}, node_id)
                .serialize());
        KeyReqInfo req;
        if (read_next_key_req(listener, *capture, req)) {
            dqvn::Message resp = make_key_resp_message(
                *origin_state, client_id, req.msg_id, "node", "N_origin1",
                *origin_key);
            resp.header_mutable().seenBy.push_back(node_id);
            listener.send_all(resp.serialize());
        }
        dqvn_test::sleep_ms(200);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_eviction_invalid_signature(
    dqvn_test::TcpListener& listener,
    const std::string& node_id,
    uint16_t port,
    const Ed25519KeyPair& node_key,
    const std::shared_ptr<Ed25519KeyPair>& signer,
    ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::string client_id = client_id_from_hello(hello);
        const QslSigner bad{"N_badsigner1", signer, true};
        listener.send_all(
            make_qsl_message(server_state, {bad}).serialize());
        KeyReqInfo req;
        if (read_next_key_req(listener, *capture, req)) {
            listener.send_all(
                make_key_resp_message(server_state, client_id, req.msg_id,
                                      "node", "N_badsigner1", *signer)
                    .serialize());
        }
        dqvn_test::sleep_ms(300);
        listener.send_all(
            make_qsl_message(server_state, {bad}).serialize());
        KeyReqInfo again;
        read_next_key_req(listener, *capture, again);
        dqvn_test::sleep_ms(100);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_callsign_suppression(dqvn_test::TcpListener& listener,
                           const std::string& node_id,
                           uint16_t port,
                           const Ed25519KeyPair& node_key,
                           const std::string& callsign_fp,
                           ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::string client_id = client_id_from_hello(hello);
        listener.send_all(
            make_submission_frame(server_state, callsign_fp));
        // An unsolicited callsign keyResp must be dropped with a warning.
        auto resp = std::make_unique<dqvn::KeyRespPayload>();
        resp->inResponseTo = "C_someclient_1_aaaaaaaa";
        resp->type = "callsign";
        resp->fingerprint = node_key.fingerprint_wire();
        resp->publicKey = node_key.public_key_pem();
        listener.send_all(
            dqvn::Message(std::move(resp), server_state, client_id,
                          dqvn::now() + 30, {client_id}).serialize());
        dqvn_test::sleep_ms(300);
        const std::optional<std::string> extra =
            listener.try_recv_line(300);
        if (extra)
            capture->frames.push_back(*extra);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_mismatched_key_response(dqvn_test::TcpListener& listener,
                              const std::string& node_id,
                              uint16_t port,
                              const Ed25519KeyPair& node_key,
                              const std::shared_ptr<Ed25519KeyPair>& signer,
                              const std::shared_ptr<Ed25519KeyPair>& other,
                              ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::string client_id = client_id_from_hello(hello);
        listener.send_all(
            make_qsl_message(server_state,
                             {{"N_signera1", signer, false}}).serialize());
        KeyReqInfo req;
        if (read_next_key_req(listener, *capture, req)) {
            // The requested key is N_signera1 with signer's fingerprint; the
            // response carries other's key under the requested id, so the
            // fingerprint check must reject it without caching anything.
            listener.send_all(
                make_key_resp_message(server_state, client_id, req.msg_id,
                                      "node", "N_signera1", *other)
                    .serialize());
        }
        dqvn_test::sleep_ms(200);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_pending_restart_run1(dqvn_test::TcpListener& listener,
                           const std::string& node_id,
                           uint16_t port,
                           const Ed25519KeyPair& node_key,
                           const std::shared_ptr<Ed25519KeyPair>& signer,
                           ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        listener.send_all(
            make_qsl_message(server_state,
                             {{"N_persist1", signer, false}}).serialize());
        KeyReqInfo req;
        read_next_key_req(listener, *capture, req);
        dqvn_test::sleep_ms(100);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_pending_restart_run2(dqvn_test::TcpListener& listener,
                           const std::string& node_id,
                           uint16_t port,
                           const Ed25519KeyPair& node_key,
                           ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello =
            dqvn_client_test::greet_client(listener, server_state, port,
                                           node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::optional<std::string> extra =
            listener.try_recv_line(800);
        if (extra)
            capture->frames.push_back(*extra);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

}

void
ClientKeyQuerySuite::testResponderLookupMatrix()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));

    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto cached_client_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    write_client_cache_entry(home, "C_cachedclient1",
                             cached_client_key->public_key_pem());
    {
        dqvn::CallsignKeyStore store(
            (fs::path(home.path()) / "dqvn" / "callsignKeys").string());
        store.key_for_callsign("K2CR");
    }
    // Use the stored callsign key's fingerprint for the callsign request.
    const dqvn::CallsignKeyStore store_check(
        (fs::path(home.path()) / "dqvn" / "callsignKeys").string());
    const std::shared_ptr<const dqvn::crypto::KeyPair> stored_callsign =
        store_check.find("K2CR");
    const std::string stored_fp = stored_callsign->fingerprint_wire();

    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_responder_matrix, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(stored_fp), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(6),
                         capture.exchanges.size());

    const std::string client_id = client_id_from_hello(capture.hello);
    const std::string client_pem = client_hello_public_key(capture.hello);
    const std::unique_ptr<dqvn::crypto::KeyPair> client_key =
        dqvn::crypto::KeyPair::load_public_key_pem(client_pem);
    CPPUNIT_ASSERT(client_key != nullptr);

    struct Expected
    {
        std::string msg_type;
        std::string type;
        std::string id;
        std::string public_key;
        std::string fingerprint;
    };
    std::vector<Expected> expected = {
        {"keyResp_v1", "client", client_id, client_pem,
         client_key->fingerprint_wire()},
        {"keyResp_v1", "node", node_id, node_key.public_key_pem(),
         node_key.fingerprint_wire()},
        {"keyResp_v1", "client", "C_cachedclient1",
         cached_client_key->public_key_pem(),
         cached_client_key->fingerprint_wire()},
        {"keyResp_v1", "callsign", "",
         stored_callsign->public_key_pem(), stored_fp},
        {"error_v1", "", "", "", ""},
        {"error_v1", "", "", "", ""},
    };
    for (std::size_t i = 0; i < expected.size(); ++i) {
        const std::string& req_frame = capture.exchanges[i].first;
        const std::string& resp_frame = capture.exchanges[i].second;
        CPPUNIT_ASSERT_MESSAGE("no response for request " + std::to_string(i),
                               !resp_frame.empty());
        const nlohmann::json req_header = nlohmann::json::parse(req_frame);
        const dqvn::Message resp = dqvn::Message::deserialize(resp_frame);
        CPPUNIT_ASSERT_EQUAL(expected[i].msg_type,
                             resp.header().msgType);
        CPPUNIT_ASSERT_EQUAL(client_id, resp.header().src);
        CPPUNIT_ASSERT_EQUAL(node_id, resp.header().dest);
        CPPUNIT_ASSERT(
            (std::vector<std::string>{node_id}) == resp.header().sourceRoute);
        CPPUNIT_ASSERT(resp.verify(*client_key));
        const nlohmann::json payload = decode_payload_json(resp_frame);
        CPPUNIT_ASSERT_EQUAL(req_header.at("msgId").get<std::string>(),
                             payload.at("inResponseTo").get<std::string>());
        if (expected[i].msg_type == "error_v1") {
            CPPUNIT_ASSERT_EQUAL(
                static_cast<int>(dqvn::ERR_KEY_UNAVAILABLE),
                payload.at("errorNum").get<int>());
            continue;
        }
        CPPUNIT_ASSERT_EQUAL(expected[i].type,
                             payload.at("type").get<std::string>());
        if (expected[i].type == "callsign") {
            CPPUNIT_ASSERT(!payload.contains("id"));
        } else {
            CPPUNIT_ASSERT_EQUAL(expected[i].id,
                                 payload.at("id").get<std::string>());
        }
        CPPUNIT_ASSERT_EQUAL(expected[i].fingerprint,
                             payload.at("fingerprint").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(expected[i].public_key,
                             payload.at("publicKey").get<std::string>());
    }
}

void
ClientKeyQuerySuite::testMultipleKeysQueueAndDequeueQsl()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(8, 5)));

    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer_a = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    auto signer_b = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_multi_key_qsl, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(signer_a), std::cref(signer_b),
        &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         capture.key_reqs.size());
    CPPUNIT_ASSERT_EQUAL(std::string("node"), capture.key_reqs[0].type);
    CPPUNIT_ASSERT_EQUAL(std::string("N_signera1"),
                         capture.key_reqs[0].req_id);
    CPPUNIT_ASSERT_EQUAL(std::string("node"), capture.key_reqs[1].type);
    CPPUNIT_ASSERT_EQUAL(std::string("N_signerb1"),
                         capture.key_reqs[1].req_id);
    for (const KeyReqInfo& req : capture.key_reqs) {
        CPPUNIT_ASSERT(
            (std::vector<std::string>{node_id}) == req.source_route);
        CPPUNIT_ASSERT_EQUAL(node_id, req.dest);
    }
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("queued qsl_v1") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("dequeued entry") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("reason keys resolved") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("inbound qsl_v1") != std::string::npos);
}

void
ClientKeyQuerySuite::testKeyReqErrorFinalAttempt()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(8, 5)));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_key_error, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(signer), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         capture.key_reqs.size());
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("reason key error") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("final attempt") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("failed validation") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("inbound qsl_v1") == std::string::npos);
}

void
ClientKeyQuerySuite::testPendingTimeoutFinalAttempt()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(8, 1)));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_timeout, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(signer), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         capture.key_reqs.size());
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("reason timeout") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("final attempt") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("failed validation") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("inbound qsl_v1") == std::string::npos);
}

void
ClientKeyQuerySuite::testPendingQueueEvictionFinalAttempt()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(2, 5)));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer_a = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    auto signer_b = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    auto signer_c = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_eviction, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(signer_a), std::cref(signer_b),
        std::cref(signer_c), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3),
                         capture.key_reqs.size());
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("evicted entry") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("queue limit reached") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("failed validation") != std::string::npos);
}

void
ClientKeyQuerySuite::testCachePinningNodeAndClientKeys()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(8, 5)));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto cached_node_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    auto remote_client_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_cache_pinning, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(cached_node_key),
        std::cref(remote_client_key), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         capture.key_reqs.size());
    CPPUNIT_ASSERT_EQUAL(std::string("node"), capture.key_reqs[0].type);
    CPPUNIT_ASSERT_EQUAL(std::string("N_cached1"),
                         capture.key_reqs[0].req_id);
    CPPUNIT_ASSERT_EQUAL(std::string("client"), capture.key_reqs[1].type);
    CPPUNIT_ASSERT_EQUAL(std::string("C_remote1"),
                         capture.key_reqs[1].req_id);
    CPPUNIT_ASSERT(
        (std::vector<std::string>{node_id, "C_remote1"})
            == capture.key_reqs[1].source_route);
    CPPUNIT_ASSERT_EQUAL(std::string("C_remote1"),
                         capture.key_reqs[1].dest);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         capture.exchanges.size());

    const nlohmann::json node_resp =
        decode_payload_json(capture.exchanges[0].second);
    CPPUNIT_ASSERT_EQUAL(std::string("N_cached1"),
                         node_resp.at("id").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(cached_node_key->public_key_pem(),
                         node_resp.at("publicKey").get<std::string>());
    const nlohmann::json client_resp =
        decode_payload_json(capture.exchanges[1].second);
    CPPUNIT_ASSERT_EQUAL(std::string("C_remote1"),
                         client_resp.at("id").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(remote_client_key->public_key_pem(),
                         client_resp.at("publicKey").get<std::string>());
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("inbound qsoSubmissionAck_v1")
                                      != std::string::npos);

    const std::string peer_cache =
        file_contents((fs::path(home.path()) / "dqvn" / "peer-cache.json")
                          .string());
    CPPUNIT_ASSERT(peer_cache.find("N_cached1") != std::string::npos);
    const std::string cached_pem_json =
        nlohmann::json(cached_node_key->public_key_pem()).dump();
    CPPUNIT_ASSERT(peer_cache.find(cached_pem_json) != std::string::npos);
    const std::string client_cache =
        file_contents((fs::path(home.path()) / "dqvn" / "client-info.json")
                          .string());
    CPPUNIT_ASSERT(client_cache.find("C_remote1") != std::string::npos);
    const std::string remote_pem_json =
        nlohmann::json(remote_client_key->public_key_pem()).dump();
    CPPUNIT_ASSERT(client_cache.find(remote_pem_json) != std::string::npos);
}

void
ClientKeyQuerySuite::testSelfValidationForUnknownOrigin()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(8, 5)));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto origin_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_self_validation, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(origin_key), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         capture.key_reqs.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_origin1"),
                         capture.key_reqs[0].dest);
    CPPUNIT_ASSERT(
        (std::vector<std::string>{node_id, "N_origin1"})
            == capture.key_reqs[0].source_route);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("self-validating") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("inbound qsl_v1") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("failed validation") == std::string::npos);
}

void
ClientKeyQuerySuite::testInvalidQslSignatureEvictsKey()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(8, 5)));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_eviction_invalid_signature, std::ref(listener),
        std::cref(node_id), port, std::cref(node_key), std::cref(signer),
        &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         capture.key_reqs.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_badsigner1"),
                         capture.key_reqs[0].req_id);
    CPPUNIT_ASSERT_EQUAL(std::string("N_badsigner1"),
                         capture.key_reqs[1].req_id);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("invalid QSL signature")
                                      != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("evicted newly cached key")
                                      != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("inbound qsl_v1") == std::string::npos);
}

void
ClientKeyQuerySuite::testCallsignRequestSuppressionAndResponseDrop()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(8, 5)));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    const std::string callsign_fp =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x44));
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_callsign_suppression, std::ref(listener), std::cref(node_id),
        port, std::cref(node_key), std::cref(callsign_fp), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT(capture.key_reqs.empty());
    for (const std::string& frame : capture.frames) {
        const nlohmann::json header = nlohmann::json::parse(frame);
        CPPUNIT_ASSERT(header.at("msgType").get<std::string>() != "keyReq_v1");
    }
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("dropping keyResp_v1")
                                      != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("clients do not request or accept")
                                      != std::string::npos);
}

void
ClientKeyQuerySuite::testMismatchedKeyResponseDropped()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(8, 5)));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    auto other = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_mismatched_key_response, std::ref(listener), std::cref(node_id),
        port, std::cref(node_key), std::cref(signer), std::cref(other),
        &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--debug"});
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         capture.key_reqs.size());
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("dropping keyResp_v1")
                                      != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("does not match the requested key")
                                      != std::string::npos);
    const std::string peer_cache =
        file_contents((fs::path(home.path()) / "dqvn" / "peer-cache.json")
                          .string());
    CPPUNIT_ASSERT(peer_cache.find("N_signera1") == std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("inbound qsl_v1") == std::string::npos);
}

void
ClientKeyQuerySuite::testPendingStateLostAcrossRestart()
{
    const TempConfigHome home;
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026,
                                            config_json(8, 10)));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer = std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());

    // Run 1: queue a qsl_v1 that never gets its key, then disconnect.
    {
        dqvn_test::TcpListener listener(AF_INET);
        const uint16_t port = listener.port();
        seed_loopback_peer(home.path(), port);
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_pending_restart_run1, std::ref(listener),
            std::cref(node_id), port, std::cref(node_key), std::cref(signer),
            &capture));
        const CommandResult r = run_client_in_config_home(
            home.path(),
            {"test-connection", "--config", cfg.path(), "--no-discovery",
             "--debug"});
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                             capture.key_reqs.size());
        CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("queued qsl_v1")
                                          != std::string::npos);
    }

    // Run 2: a fresh process must not re-request the key from run 1.
    {
        dqvn_test::TcpListener listener(AF_INET);
        const uint16_t port = listener.port();
        seed_loopback_peer(home.path(), port);
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_pending_restart_run2, std::ref(listener),
            std::cref(node_id), port, std::cref(node_key), &capture));
        const CommandResult r = run_client_in_config_home(
            home.path(),
            {"test-connection", "--config", cfg.path(), "--no-discovery",
             "--debug"});
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
        CPPUNIT_ASSERT(capture.key_reqs.empty());
        CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("keyReq_v1")
                                          == std::string::npos);
    }
}
