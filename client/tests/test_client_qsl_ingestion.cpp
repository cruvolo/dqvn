// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Client QSL ingestion tests (T59a, gh issue #79 / IP7): a fake node sends
// qsl_v1 frames over loopback and the client stores verified signatures and
// advisories through QslRecordStore under client.qslsDir.  Covers raw QSL
// byte preservation, per-signer partial acceptance with missing and invalid
// signers, advisory merging, unknown advisory reasons, idempotent notices and
// rejection of a frame with no verified QSL signature.

#include "test_client_common.h"
#include "test_support.h"

#include <Base64.h>
#include <ComponentState.h>
#include <Message.h>
#include <ProtocolErrors.h>
#include <Qsl.h>
#include <QslRecordStore.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <filesystem>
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

struct ServerCapture
{
    std::string error;
    std::string hello;
    std::string qsl_msg_id;
    std::string key_req_id;
    std::string key_req_fp;
};

struct KeyReqInfo
{
    std::string msg_id;
    std::string type;
    std::string req_id;
    std::string req_fingerprint;
};

std::string
sign_text(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    return dqvn::Base64::encode_urlsafe(key.sign(data));
}

std::string
client_id_from_hello(const std::string& hello_frame)
{
    return dqvn::Message::deserialize(hello_frame).header().src;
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

dqvn::QslAdvisory
make_advisory(const std::string& reason,
              const std::string& callsign,
              int64_t revision)
{
    dqvn::QslAdvisory advisory;
    advisory.reason = reason;
    advisory.resubmit = {callsign};
    advisory.revision = {revision};
    return advisory;
}

struct QslSigner
{
    std::string id;
    std::shared_ptr<Ed25519KeyPair> key;
    bool bad_signature = false;
};

struct AdvisorySpec
{
    dqvn::QslAdvisory advisory;
    std::vector<QslSigner> signers;
};

dqvn::Message
make_qsl_message(const dqvn::ComponentState& sender,
                 const std::vector<QslSigner>& signers,
                 const std::vector<AdvisorySpec>& advisories = {},
                 const std::string& raw_override = std::string())
{
    const dqvn::QslBody body = make_qsl_body();
    const std::string raw = raw_override.empty()
        ? dqvn::canonical_qsl_bytes(body)
        : raw_override;
    auto payload = std::make_unique<dqvn::QslPayload>();
    payload->id = dqvn::qsl_record_id(body).wire;
    payload->qsl = body;
    payload->raw_qsl_json = raw;
    for (const QslSigner& signer : signers) {
        dqvn::SignedByEntry entry;
        entry.id = signer.id;
        entry.publicKeyFingerprint = signer.key->fingerprint_wire();
        entry.signature = sign_text(*signer.key,
                                    signer.bad_signature ? raw + "x" : raw);
        payload->signedBy.push_back(entry);
    }
    for (const AdvisorySpec& spec : advisories) {
        dqvn::QslAdvisoryEntry advisory_entry;
        advisory_entry.advisory = spec.advisory;
        const std::string text =
            payload->id + "|" + dqvn::canonical_advisory_bytes(spec.advisory);
        for (const QslSigner& signer : spec.signers) {
            dqvn::SignedByEntry entry;
            entry.id = signer.id;
            entry.publicKeyFingerprint = signer.key->fingerprint_wire();
            entry.signature = sign_text(*signer.key,
                                        signer.bad_signature ? text + "x"
                                                             : text);
            advisory_entry.signedBy.push_back(entry);
        }
        payload->advisories.push_back(advisory_entry);
    }
    return dqvn::Message(std::move(payload), sender, "*", dqvn::now() + 30);
}

dqvn::Message
make_key_resp_message(const dqvn::ComponentState& sender,
                      const std::string& dest,
                      const std::string& in_response_to,
                      const std::string& id,
                      const dqvn::crypto::KeyPair& key)
{
    auto resp = std::make_unique<dqvn::KeyRespPayload>();
    resp->inResponseTo = in_response_to;
    resp->type = "node";
    resp->id = id;
    resp->fingerprint = key.fingerprint_wire();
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

bool
parse_key_req(const std::string& line, KeyReqInfo& info)
{
    try {
        const dqvn::Message msg = dqvn::Message::deserialize(line);
        if (msg.header().msgType != "keyReq_v1")
            return false;
        const auto& req =
            static_cast<const dqvn::KeyReqPayload&>(msg.payload());
        info.msg_id = msg.header().msgId;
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
    for (int i = 0; i < 12; ++i) {
        const std::optional<std::string> line =
            listener.try_recv_line(timeout_ms);
        if (!line)
            return false;
        if (parse_key_req(*line, info)) {
            capture.key_req_id = info.req_id;
            capture.key_req_fp = info.req_fingerprint;
            return true;
        }
    }
    return false;
}

fs::path
default_qsls_root(const std::string& home)
{
    return fs::path(home) / "dqvn" / "client" / "qsls";
}

std::vector<std::string>
connection_args(const std::string& config_path)
{
    return {"test-connection", "--config", config_path, "--no-discovery",
            "--debug"};
}

void
serve_valid_qsl(dqvn_test::TcpListener& listener,
                const std::string& node_id,
                uint16_t port,
                const Ed25519KeyPair& node_key,
                const std::string& raw_override,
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
        auto node_shared = std::make_shared<Ed25519KeyPair>(node_key);
        const dqvn::Message qsl = make_qsl_message(
            server_state,
            {{node_id, node_shared, false}},
            {},
            raw_override);
        capture->qsl_msg_id = qsl.header().msgId;
        listener.send_all(qsl.serialize());
        dqvn_test::sleep_ms(400);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_partial_with_key(dqvn_test::TcpListener& listener,
                       const std::string& node_id,
                       uint16_t port,
                       const Ed25519KeyPair& node_key,
                       const std::shared_ptr<Ed25519KeyPair>& signer_b,
                       bool send_key,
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
        auto node_shared = std::make_shared<Ed25519KeyPair>(node_key);
        const dqvn::Message qsl = make_qsl_message(
            server_state,
            {{node_id, node_shared, false},
             {"N_signerb1", signer_b, false}});
        capture->qsl_msg_id = qsl.header().msgId;
        listener.send_all(qsl.serialize());
        KeyReqInfo req;
        if (read_next_key_req(listener, *capture, req)) {
            if (send_key) {
                const dqvn::Message resp = make_key_resp_message(
                    server_state, client_id, req.msg_id, "N_signerb1",
                    *signer_b);
                listener.send_all(resp.serialize());
            }
        }
        dqvn_test::sleep_ms(500);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_advisory_merge(dqvn_test::TcpListener& listener,
                     const std::string& node_id,
                     uint16_t port,
                     const Ed25519KeyPair& node_key,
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
        auto node_shared = std::make_shared<Ed25519KeyPair>(node_key);
        const dqvn::QslAdvisory conflict =
            make_advisory("revision_conflict", "K1ABC", 0);
        const dqvn::QslAdvisory unknown =
            make_advisory("future_reason", "W2DEF", 0);
        const dqvn::Message qsl = make_qsl_message(
            server_state,
            {{node_id, node_shared, false}},
            {{conflict,
              {{node_id, node_shared, false},
               {"N_signerb1", signer_b, false}}},
             {unknown, {{node_id, node_shared, false}}}});
        capture->qsl_msg_id = qsl.header().msgId;
        listener.send_all(qsl.serialize());
        KeyReqInfo req;
        if (read_next_key_req(listener, *capture, req)) {
            const dqvn::Message resp = make_key_resp_message(
                server_state, client_id, req.msg_id, "N_signerb1", *signer_b);
            listener.send_all(resp.serialize());
        }
        dqvn_test::sleep_ms(500);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

void
serve_no_verified_qsl(dqvn_test::TcpListener& listener,
                      const std::string& node_id,
                      uint16_t port,
                      const Ed25519KeyPair& node_key,
                      const std::shared_ptr<Ed25519KeyPair>& unknown_key,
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
        auto node_shared = std::make_shared<Ed25519KeyPair>(node_key);
        const dqvn::QslAdvisory advisory =
            make_advisory("revision_conflict", "K1ABC", 0);
        const dqvn::Message qsl = make_qsl_message(
            server_state,
            {{"N_unknown1", unknown_key, false}},
            {{advisory, {{node_id, node_shared, false}}}});
        capture->qsl_msg_id = qsl.header().msgId;
        listener.send_all(qsl.serialize());
        KeyReqInfo req;
        if (read_next_key_req(listener, *capture, req)) {
            const dqvn::Message err = make_error_message(
                server_state, client_id, req.msg_id,
                dqvn::ERR_KEY_UNAVAILABLE, "no such key");
            listener.send_all(err.serialize());
        }
        dqvn_test::sleep_ms(400);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

}

class ClientQslIngestionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientQslIngestionSuite);
    CPPUNIT_TEST(testValidQslStoredWithRawBytes);
    CPPUNIT_TEST(testPartialMissingKeyAddsSignature);
    CPPUNIT_TEST(testPartialValidSubsetRetainedWithoutKey);
    CPPUNIT_TEST(testAdvisoryMergeAndUnknownReason);
    CPPUNIT_TEST(testNoVerifiedQslSignatureNotStored);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidQslStoredWithRawBytes();
    void testPartialMissingKeyAddsSignature();
    void testPartialValidSubsetRetainedWithoutKey();
    void testAdvisoryMergeAndUnknownReason();
    void testNoVerifiedQslSignatureNotStored();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientQslIngestionSuite);

void
ClientQslIngestionSuite::testValidQslStoredWithRawBytes()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();

    // Non-canonical wire bytes (pretty-printed JSON) must be retained exactly
    // as the signatures cover them.
    const dqvn::QslBody body = make_qsl_body();
    const std::string raw = body.to_json().dump(2);

    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_valid_qsl, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(raw), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(), connection_args(cfg.path()));
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("inbound qsl_v1") != std::string::npos);

    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    dqvn::QslRecordStore store(default_qsls_root(home.path()).string());
    CPPUNIT_ASSERT(store.exists(id.hex));
    const dqvn::QslRecord record = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(raw, record.rawQsl);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(node_id, record.signedBy[0].nodeId);
    CPPUNIT_ASSERT(record.pendingSignedBy.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.notices.size());
    CPPUNIT_ASSERT_EQUAL(capture.qsl_msg_id, record.notices[0].msgId);
    CPPUNIT_ASSERT_EQUAL(node_id, record.notices[0].sourceNodeId);
}

void
ClientQslIngestionSuite::testPartialMissingKeyAddsSignature()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer_b =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());

    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_partial_with_key, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(signer_b), true, &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(), connection_args(cfg.path()));
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(std::string("N_signerb1"), capture.key_req_id);
    // A node key request is identified by node id; reqFingerprint is optional.
    CPPUNIT_ASSERT(capture.key_req_fp.empty());
    CPPUNIT_ASSERT_MESSAGE(r.out,
        r.out.find("queued qsl_v1") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out, r.out.find("inbound qsl_v1") != std::string::npos);

    const dqvn::QslRecordId id = dqvn::qsl_record_id(make_qsl_body());
    dqvn::QslRecordStore store(default_qsls_root(home.path()).string());
    const dqvn::QslRecord record = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(node_id, record.signedBy[0].nodeId);
    CPPUNIT_ASSERT_EQUAL(std::string("N_signerb1"), record.signedBy[1].nodeId);
    CPPUNIT_ASSERT(record.pendingSignedBy.empty());
    // Reprocessing the same queued message must not append a second notice.
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.notices.size());
    CPPUNIT_ASSERT_EQUAL(capture.qsl_msg_id, record.notices[0].msgId);
}

void
ClientQslIngestionSuite::testPartialValidSubsetRetainedWithoutKey()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer_b =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());

    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_partial_with_key, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(signer_b), false, &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(), connection_args(cfg.path()));
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_EQUAL(std::string("N_signerb1"), capture.key_req_id);

    const dqvn::QslRecordId id = dqvn::qsl_record_id(make_qsl_body());
    dqvn::QslRecordStore store(default_qsls_root(home.path()).string());
    const dqvn::QslRecord record = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(node_id, record.signedBy[0].nodeId);
    CPPUNIT_ASSERT(record.pendingSignedBy.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.notices.size());
}

void
ClientQslIngestionSuite::testAdvisoryMergeAndUnknownReason()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto signer_b =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());

    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_advisory_merge, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(signer_b), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(), connection_args(cfg.path()));
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE(r.out,
        r.out.find("unknown advisory reason \"future_reason\"")
            != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out,
        r.out.find("keeping it without action") != std::string::npos);

    const dqvn::QslRecordId id = dqvn::qsl_record_id(make_qsl_body());
    dqvn::QslRecordStore store(default_qsls_root(home.path()).string());
    const dqvn::QslRecord record = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), record.advisories.size());
    const dqvn::QslAdvisoryRecord* conflict = nullptr;
    const dqvn::QslAdvisoryRecord* future = nullptr;
    for (const dqvn::QslAdvisoryRecord& entry : record.advisories) {
        if (entry.advisory.reason == "revision_conflict")
            conflict = &entry;
        if (entry.advisory.reason == "future_reason")
            future = &entry;
    }
    CPPUNIT_ASSERT(conflict != nullptr);
    CPPUNIT_ASSERT(future != nullptr);
    // The identical advisory merged the late-arriving second signer.
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), conflict->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(node_id, conflict->signedBy[0].nodeId);
    CPPUNIT_ASSERT_EQUAL(std::string("N_signerb1"),
                         conflict->signedBy[1].nodeId);
    CPPUNIT_ASSERT(conflict->pendingSignedBy.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), future->signedBy.size());
    CPPUNIT_ASSERT(future->pendingSignedBy.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), record.notices.size());
}

void
ClientQslIngestionSuite::testNoVerifiedQslSignatureNotStored()
{
    const TempConfigHome home;
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const std::string node_id = "N_fakenode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    auto unknown_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());

    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_no_verified_qsl, std::ref(listener), std::cref(node_id), port,
        std::cref(node_key), std::cref(unknown_key), &capture));

    const CommandResult r = run_client_in_config_home(
        home.path(), connection_args(cfg.path()));
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE(r.out,
        r.out.find("no verified QSL signature") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE(r.out,
        r.out.find("inbound qsl_v1") == std::string::npos);

    const dqvn::QslRecordId id = dqvn::qsl_record_id(make_qsl_body());
    dqvn::QslRecordStore store(default_qsls_root(home.path()).string());
    CPPUNIT_ASSERT(!store.exists(id.hex));
}
