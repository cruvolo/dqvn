// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

// Tests for node inbound qsl_v1 handling (T57, issue #97): structural and id
// validation, exact raw-byte signature verification, advisory verification and
// merging, unknown-reason warnings, gossip tuple deduplication, bad-frame
// non-relay, pending unknown-node-key signatures and all-shard storage.

#include "test_node_common.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <Base64.h>
#include <ComponentState.h>
#include <Config.h>
#include <HashTree.h>
#include <Message.h>
#include <Qsl.h>
#include <QslReceiver.h>
#include <QslRecordStore.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <crypto/P384KeyPair.h>

#include "p384_signature_fixtures.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

using namespace dqvn_node_test;

namespace
{

using Ed25519KeyPair = dqvn::crypto::Ed25519KeyPair;

std::shared_ptr<dqvn::crypto::KeyPair>
generate_key()
{
    return std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
}

std::shared_ptr<dqvn::crypto::KeyPair>
generate_p384_key()
{
    return std::make_shared<dqvn::crypto::P384KeyPair>(
        dqvn::crypto::P384KeyPair::generate());
}

std::string
sign_text(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    return dqvn::Base64::encode_urlsafe(key.sign(data));
}

dqvn::QslBody
make_body(int64_t rev1 = 0, int64_t rev2 = 0)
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
make_advisory(const std::string& reason, const std::string& callsign, int64_t revision)
{
    dqvn::QslAdvisory advisory;
    advisory.reason = reason;
    advisory.resubmit = {callsign};
    advisory.revision = {revision};
    return advisory;
}

struct Signer
{
    std::string node_id;
    std::shared_ptr<const dqvn::crypto::KeyPair> key;
};

std::unique_ptr<dqvn::QslPayload>
make_payload(const dqvn::QslBody& body,
             const std::string& raw,
             const std::vector<Signer>& qsl_signers,
             const std::vector<std::pair<dqvn::QslAdvisory, std::vector<Signer>>>&
                 advisories = {})
{
    auto payload = std::make_unique<dqvn::QslPayload>();
    payload->id = dqvn::qsl_record_id(body).wire;
    payload->qsl = body;
    payload->raw_qsl_json = raw;
    for (const Signer& signer : qsl_signers) {
        dqvn::SignedByEntry entry;
        entry.id = signer.node_id;
        entry.signature = sign_text(*signer.key, raw);
        entry.publicKeyFingerprint = signer.key->fingerprint_wire();
        payload->signedBy.push_back(entry);
    }
    for (const auto& item : advisories) {
        dqvn::QslAdvisoryEntry advisory_entry;
        advisory_entry.advisory = item.first;
        const std::string text =
            payload->id + "|" + dqvn::canonical_advisory_bytes(item.first);
        for (const Signer& signer : item.second) {
            dqvn::SignedByEntry entry;
            entry.id = signer.node_id;
            entry.signature = sign_text(*signer.key, text);
            entry.publicKeyFingerprint = signer.key->fingerprint_wire();
            advisory_entry.signedBy.push_back(entry);
        }
        payload->advisories.push_back(advisory_entry);
    }
    return payload;
}

struct KeyTable
{
    std::map<std::string, std::shared_ptr<const dqvn::crypto::KeyPair>> keys;

    std::shared_ptr<const dqvn::crypto::KeyPair>
    operator()(const std::string& node_id) const
    {
        const auto it = keys.find(node_id);
        return it == keys.end() ? nullptr : it->second;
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

void
send_qsl_message(TcpClient& sender,
                 const std::string& sender_id,
                 const std::shared_ptr<const dqvn::crypto::KeyPair>& sender_key,
                 std::unique_ptr<dqvn::QslPayload> payload)
{
    dqvn::ComponentState frame_sender(sender_id);
    frame_sender.set_keypair(
        std::const_pointer_cast<dqvn::crypto::KeyPair>(sender_key));
    dqvn::Message msg(std::move(payload), frame_sender);
    sender.send_all(msg.serialize());
}

std::string
write_qsl_receive_config(const TempConfigHome& home,
                         int pending_timeout_sec = 0)
{
    const std::string config_path = home.path() + "/qsl-receive-config.jsonc";
    nlohmann::json config;
    config["network"] = "test";
    config["node"] = {
        {"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
        {"storeMinFreeMiB", 0},
        {"submissionsDir", home.path() + "/submissions"},
        {"qslStateDir", home.path() + "/qsl-state"},
        {"qslsDir", home.path() + "/qsls"},
    };
    if (pending_timeout_sec > 0)
        config["node"]["pendingMessageTimeoutSec"] = pending_timeout_sec;
    config["networks"] = nlohmann::json::array({test_network_params()});
    write_file(config_path, config.dump(2) + "\n");
    return config_path;
}

std::string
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
    const std::string node_id = header.at("src").get<std::string>();
    peer.send_line(make_node_hello_as(peer_id, peer_key));
    CPPUNIT_ASSERT(wait_for_output_count(
        proc, "hello_wait -> established", established_before + 1, 3000));
    return node_id;
}

std::optional<dqvn::QslRecord>
wait_for_stored_qsl(const dqvn::QslRecordStore& store,
                    const std::string& qsl_record_id)
{
    // The connection relays a broadcast before the node's application handler
    // stores it, so the observer can receive the relayed frame before the
    // record file exists.  Poll briefly rather than racing the handler.
    std::optional<dqvn::QslRecord> record;
    for (int i = 0; i < 100 && !record; ++i) {
        record = store.load(qsl_record_id);
        if (!record)
            dqvn_test::sleep_ms(20);
    }
    return record;
}

std::optional<dqvn::QslRecord>
wait_for_stored_signed_count(const dqvn::QslRecordStore& store,
                             const std::string& qsl_record_id,
                             std::size_t count,
                             int timeout_ms = 5000)
{
    dqvn::QslRecord record;
    bool found = false;
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        const std::optional<dqvn::QslRecord> loaded = store.load(qsl_record_id);
        if (loaded) {
            record = *loaded;
            found = true;
            if (record.signedBy.size() >= count)
                return record;
        }
        dqvn_test::sleep_ms(20);
    }
    return found ? std::optional<dqvn::QslRecord>(record) : std::nullopt;
}

struct KeyReqFrame
{
    std::string msg_id;
    std::string type;
    std::string req_id;
    std::string req_fingerprint;
};

std::optional<KeyReqFrame>
wait_for_key_req(TcpClient& peer, int timeout_ms)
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
        try {
            const nlohmann::json header = nlohmann::json::parse(*line);
            if (header.value("msgType", std::string()) != "keyReq_v1")
                continue;
            const nlohmann::json payload =
                nlohmann::json::parse(decode_payload(*line));
            KeyReqFrame req;
            req.msg_id = header.at("msgId").get<std::string>();
            req.type = payload.at("type").get<std::string>();
            req.req_id = payload.value("reqId", std::string());
            req.req_fingerprint =
                payload.value("reqFingerprint", std::string());
            return req;
        } catch (const std::exception&) {
            continue;
        }
    }
}

void
send_key_resp(TcpClient& peer,
              const std::string& sender_id,
              const std::shared_ptr<Ed25519KeyPair>& sender_key,
              const std::string& node_id,
              const KeyReqFrame& req,
              const std::shared_ptr<const dqvn::crypto::KeyPair>& key)
{
    dqvn::ComponentState sender_state(sender_id);
    std::shared_ptr<dqvn::crypto::KeyPair> mutable_sender = sender_key;
    sender_state.set_keypair(mutable_sender);
    auto resp = std::make_unique<dqvn::KeyRespPayload>();
    resp->inResponseTo = req.msg_id;
    resp->type = req.type;
    resp->fingerprint = key->fingerprint_wire();
    if (req.type != "callsign")
        resp->id = req.req_id;
    resp->publicKey = key->public_key_pem();
    dqvn::Message msg(std::move(resp), sender_state, node_id,
                      dqvn::now() + 30, {node_id});
    peer.send_all(msg.serialize());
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

class QslReceiverSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslReceiverSuite);
    CPPUNIT_TEST(testValidRawNoncanonicalSignatureStored);
    CPPUNIT_TEST(testInvalidSignatureDropped);
    CPPUNIT_TEST(testIdMismatchDropped);
    CPPUNIT_TEST(testGossipTupleDedupAndNewSignatureMerge);
    CPPUNIT_TEST(testMalleatedHighSSignatureRejected);
    CPPUNIT_TEST(testAdvisoryMergeAndUnknownReason);
    CPPUNIT_TEST(testUnknownNodeKeyQueuedPending);
    CPPUNIT_TEST(testAdvisoryUnknownKeySkippedPartialStored);
    CPPUNIT_TEST(testPartialValidAndInvalidSignaturesStored);
    CPPUNIT_TEST(testPartialMissingKeyThenKeyArrivesAddsToSameRecord);
    CPPUNIT_TEST(testAllInvalidOrMissingNoRecord);
    CPPUNIT_TEST(testAdvisoryPartialAndZeroValidSigners);
    CPPUNIT_TEST(testMalformedPayload);
    CPPUNIT_TEST(testLargeSignatureCountAccepted);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testValidRawNoncanonicalSignatureStored();
    void testInvalidSignatureDropped();
    void testIdMismatchDropped();
    void testGossipTupleDedupAndNewSignatureMerge();
    void testMalleatedHighSSignatureRejected();
    void testAdvisoryMergeAndUnknownReason();
    void testUnknownNodeKeyQueuedPending();
    void testAdvisoryUnknownKeySkippedPartialStored();
    void testPartialValidAndInvalidSignaturesStored();
    void testPartialMissingKeyThenKeyArrivesAddsToSameRecord();
    void testAllInvalidOrMissingNoRecord();
    void testAdvisoryPartialAndZeroValidSigners();
    void testMalformedPayload();
    void testLargeSignatureCountAccepted();

private:
    fs::path qsls_dir() const { return dir_->path() / "qsls"; }
    std::unique_ptr<dqvn_test::TempDir> dir_;
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslReceiverSuite);

void
QslReceiverSuite::setUp()
{
    dir_ = std::make_unique<dqvn_test::TempDir>("dqvn-qsl-receiver-");
}

void
QslReceiverSuite::tearDown()
{
    dir_.reset();
}

void
QslReceiverSuite::testValidRawNoncanonicalSignatureStored()
{
    const std::shared_ptr<dqvn::crypto::KeyPair> node_key = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer_key = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = body.to_json().dump(2);
    KeyTable keys;
    keys.keys["N_signer1"] = signer_key;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));

    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(node_key);
    dqvn::Message msg(
        make_payload(body, raw, {{"N_signer1", signer_key}}), sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(msg));
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().signatures_verified);
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    const std::optional<dqvn::QslRecord> stored = store.load(id.hex);
    CPPUNIT_ASSERT(stored.has_value());
    CPPUNIT_ASSERT_EQUAL(raw, stored->rawQsl);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_signer1"), stored->signedBy[0].nodeId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored->notices.size());
}

void
QslReceiverSuite::testInvalidSignatureDropped()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer_key = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_signer1"] = signer_key;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));

    std::unique_ptr<dqvn::QslPayload> payload =
        make_payload(body, raw, {{"N_signer1", signer_key}});
    payload->signedBy[0].signature = sign_text(*signer_key, raw + "x");
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());
    dqvn::Message msg(std::move(payload), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(msg));
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().invalid);
    CPPUNIT_ASSERT(!store.exists(dqvn::qsl_record_id(body).hex));

    // A mismatched fingerprint for a known node id is also refused.
    std::unique_ptr<dqvn::QslPayload> wrong_fp =
        make_payload(body, raw, {{"N_signer1", signer_key}});
    wrong_fp->signedBy[0].publicKeyFingerprint =
        generate_key()->fingerprint_wire();
    dqvn::Message wrong_fp_msg(std::move(wrong_fp), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(wrong_fp_msg));
    CPPUNIT_ASSERT(!store.exists(dqvn::qsl_record_id(body).hex));
}

void
QslReceiverSuite::testIdMismatchDropped()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer_key = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_signer1"] = signer_key;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));

    std::unique_ptr<dqvn::QslPayload> payload =
        make_payload(body, raw, {{"N_signer1", signer_key}});
    payload->id = generate_key()->fingerprint_wire();
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());
    dqvn::Message msg(std::move(payload), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(msg));
    CPPUNIT_ASSERT(!store.exists(dqvn::qsl_record_id(body).hex));
}

void
QslReceiverSuite::testGossipTupleDedupAndNewSignatureMerge()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer1 = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer2 = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_signer1"] = signer1;
    keys.keys["N_signer2"] = signer2;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());

    dqvn::Message first(
        make_payload(body, raw, {{"N_signer1", signer1}}), sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(first));
    dqvn::Message repeated(
        make_payload(body, raw, {{"N_signer1", signer1}}), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(repeated));
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.load(id.hex)->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.load(id.hex)->notices.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().duplicates);

    dqvn::Message second(
        make_payload(body, raw, {{"N_signer2", signer2}}), sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(second));
    const dqvn::QslRecord stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(2), qsl_receiver.stats().signatures_verified);
    dqvn::Message second_again(
        make_payload(body, raw, {{"N_signer2", signer2}}), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(second_again));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), store.load(id.hex)->signedBy.size());
}

void
QslReceiverSuite::testMalleatedHighSSignatureRejected()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer =
        generate_p384_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_signer1"] = signer;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_p384_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_p384_key());
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);

    // Re-signing the same raw QSL with the same P-384 key produces identical
    // 96-byte P1363 signature text, so the signer tuple is stable.
    std::unique_ptr<dqvn::QslPayload> first_payload =
        make_payload(body, raw, {{"N_signer1", signer}});
    std::unique_ptr<dqvn::QslPayload> resigned_payload =
        make_payload(body, raw, {{"N_signer1", signer}});
    CPPUNIT_ASSERT_EQUAL(first_payload->signedBy[0].signature,
                         resigned_payload->signedBy[0].signature);
    const std::vector<uint8_t> first_bytes =
        dqvn::Base64::decode(first_payload->signedBy[0].signature);
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), first_bytes.size());

    dqvn::Message first(std::move(first_payload), sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(first));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.load(id.hex)->signedBy.size());

    dqvn::Message repeated(std::move(resigned_payload), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(repeated));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.load(id.hex)->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().duplicates);

    // The malleated (r, n - s) form is high-S: it is rejected as an invalid
    // signature and never becomes a second signer tuple or a changed record.
    std::unique_ptr<dqvn::QslPayload> malleated_payload =
        make_payload(body, raw, {{"N_signer1", signer}});
    malleated_payload->signedBy[0].signature = dqvn::Base64::encode_urlsafe(
        dqvn_test::p384_high_s_variant(first_bytes));
    CPPUNIT_ASSERT(malleated_payload->signedBy[0].signature
                   != dqvn::Base64::encode_urlsafe(first_bytes));
    dqvn::Message malleated(std::move(malleated_payload), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(malleated));
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().invalid);
    const dqvn::QslRecord stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(dqvn::Base64::encode_urlsafe(first_bytes),
                         stored.signedBy[0].signature);

    // A frame carrying only a high-S signature creates no record.
    dqvn::QslRecordStore empty_store((qsls_dir() / "empty").string());
    dqvn::QslReceiver empty_receiver(receiver, empty_store, std::ref(keys));
    std::unique_ptr<dqvn::QslPayload> only_high_s =
        make_payload(body, raw, {{"N_signer1", signer}});
    only_high_s->signedBy[0].signature = dqvn::Base64::encode_urlsafe(
        dqvn_test::p384_high_s_variant(first_bytes));
    dqvn::Message only_high_s_msg(std::move(only_high_s), sender);
    CPPUNIT_ASSERT(!empty_receiver.on_qsl_message(only_high_s_msg));
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), empty_receiver.stats().invalid);
    CPPUNIT_ASSERT(!empty_store.exists(id.hex));

    // The advisory signature path rejects the same malleated encoding.
    const dqvn::QslAdvisory advisory =
        make_advisory("revision_conflict", "K1ABC", 0);
    std::unique_ptr<dqvn::QslPayload> with_advisory =
        make_payload(body, raw, {{"N_signer1", signer}},
                     {{advisory, {{"N_signer1", signer}}}});
    const std::string advisory_sig = with_advisory->advisories[0].signedBy[0].signature;
    const std::vector<uint8_t> advisory_bytes = dqvn::Base64::decode(advisory_sig);
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), advisory_bytes.size());
    dqvn::Message advisory_msg(std::move(with_advisory), sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(advisory_msg));
    CPPUNIT_ASSERT_EQUAL(
        std::size_t(1),
        store.load(id.hex)->advisories[0].signedBy.size());

    std::unique_ptr<dqvn::QslPayload> malleated_advisory =
        make_payload(body, raw, {{"N_signer1", signer}},
                     {{advisory, {{"N_signer1", signer}}}});
    malleated_advisory->advisories[0].signedBy[0].signature =
        dqvn::Base64::encode_urlsafe(
            dqvn_test::p384_high_s_variant(advisory_bytes));
    const uint64_t invalid_before = qsl_receiver.stats().invalid;
    dqvn::Message malleated_advisory_msg(std::move(malleated_advisory), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(malleated_advisory_msg));
    CPPUNIT_ASSERT_EQUAL(invalid_before + 1, qsl_receiver.stats().invalid);
    CPPUNIT_ASSERT_EQUAL(
        std::size_t(1),
        store.load(id.hex)->advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(
        advisory_sig,
        store.load(id.hex)->advisories[0].signedBy[0].signature);
}

void
QslReceiverSuite::testAdvisoryMergeAndUnknownReason()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer1 = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer2 = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_signer1"] = signer1;
    keys.keys["N_signer2"] = signer2;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());

    const dqvn::QslAdvisory advisory =
        make_advisory("revision_conflict", "K1ABC", 0);
    dqvn::Message first(
        make_payload(body, raw, {{"N_signer1", signer1}},
                     {{advisory, {{"N_signer1", signer1}}}}),
        sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(first));
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    dqvn::QslRecord stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.advisories[0].signedBy.size());

    // The same advisory signed by another node merges into the one advisory.
    dqvn::Message second(
        make_payload(body, raw, {{"N_signer1", signer1}},
                     {{advisory, {{"N_signer2", signer2}}}}),
        sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(second));
    stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.advisories[0].signedBy.size());

    // A differing advisory stays separate and the unknown reason warns.
    const dqvn::QslAdvisory other =
        make_advisory("future_reason", "W2DEF", 0);
    dqvn::Message third(
        make_payload(body, raw, {{"N_signer1", signer1}},
                     {{other, {{"N_signer1", signer1}}}}),
        sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(third));
    stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.advisories.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1),
                         qsl_receiver.stats().unknown_reason_warnings);

    dqvn::Message duplicate(
        make_payload(body, raw, {{"N_signer1", signer1}},
                     {{other, {{"N_signer1", signer1}}}}),
        sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(duplicate));
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), store.load(id.hex)->advisories.size());
}

void
QslReceiverSuite::testUnknownNodeKeyQueuedPending()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> unknown_key = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());

    dqvn::Message msg(
        make_payload(body, raw, {{"N_unknown1", unknown_key}}), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(msg));
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    CPPUNIT_ASSERT(!store.exists(id.hex));
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().invalid);
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), qsl_receiver.stats().notices_stored);

    dqvn::Message repeated(
        make_payload(body, raw, {{"N_unknown1", unknown_key}}), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(repeated));
    CPPUNIT_ASSERT(!store.exists(id.hex));
    CPPUNIT_ASSERT_EQUAL(uint64_t(2), qsl_receiver.stats().invalid);
}

void
QslReceiverSuite::testAdvisoryUnknownKeySkippedPartialStored()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> known = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> unknown_key = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_known1"] = known;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());
    const dqvn::QslAdvisory advisory =
        make_advisory("revision_conflict", "K1ABC", 0);
    dqvn::Message msg(
        make_payload(body, raw, {{"N_known1", known}},
                     {{advisory, {{"N_unknown1", unknown_key}}}}),
        sender);
    // The top-level known signature is stored immediately; the advisory
    // signer with a missing key is skipped and creates no advisory record.
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(msg));
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    dqvn::QslRecord stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_known1"), stored.signedBy[0].nodeId);
    CPPUNIT_ASSERT(stored.advisories.empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.notices.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().invalid);

    // Once the key arrives, reprocessing the same queued message adds the
    // advisory signature without duplicating the verified signature or notice.
    keys.keys["N_unknown1"] = unknown_key;
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(msg));
    stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         stored.advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_unknown1"),
                         stored.advisories[0].signedBy[0].nodeId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.notices.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(1),
                         qsl_receiver.stats().advisories_verified);
}

void
QslReceiverSuite::testPartialValidAndInvalidSignaturesStored()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer1 = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer2 = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer3 = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_signer1"] = signer1;
    keys.keys["N_signer2"] = signer2;
    keys.keys["N_signer3"] = signer3;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());

    std::unique_ptr<dqvn::QslPayload> payload =
        make_payload(body, raw, {{"N_signer1", signer1},
                                 {"N_signer2", signer2},
                                 {"N_signer3", signer3}});
    payload->signedBy[1].signature = sign_text(*signer2, raw + "bad");
    dqvn::Message msg(std::move(payload), sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(msg));

    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    const dqvn::QslRecord stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_signer1"), stored.signedBy[0].nodeId);
    CPPUNIT_ASSERT_EQUAL(std::string("N_signer3"), stored.signedBy[1].nodeId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.notices.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(2), qsl_receiver.stats().signatures_verified);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().invalid);
}

void
QslReceiverSuite::testPartialMissingKeyThenKeyArrivesAddsToSameRecord()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer1 = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer2 = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> signer3 = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_signer1"] = signer1;
    keys.keys["N_signer2"] = signer2;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());

    dqvn::Message msg(
        make_payload(body, raw, {{"N_signer1", signer1},
                                 {"N_signer2", signer2},
                                 {"N_unknown3", signer3}}),
        sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(msg));
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    dqvn::QslRecord stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.notices.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(2), qsl_receiver.stats().signatures_verified);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().invalid);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().notices_stored);

    keys.keys["N_unknown3"] = signer3;
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(msg));
    stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_unknown3"),
                         stored.signedBy[2].nodeId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.notices.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(3), qsl_receiver.stats().signatures_verified);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().invalid);
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().notices_stored);

    // Reprocessing the same message again adds nothing and keeps one notice.
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(msg));
    stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.notices.size());
}

void
QslReceiverSuite::testAllInvalidOrMissingNoRecord()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> known = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> unknown_key = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_known1"] = known;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());

    std::unique_ptr<dqvn::QslPayload> payload =
        make_payload(body, raw, {{"N_known1", known},
                                 {"N_unknown1", unknown_key}});
    payload->signedBy[0].signature = sign_text(*known, raw + "bad");
    dqvn::Message msg(std::move(payload), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(msg));
    CPPUNIT_ASSERT(!store.exists(dqvn::qsl_record_id(body).hex));
    CPPUNIT_ASSERT_EQUAL(uint64_t(2), qsl_receiver.stats().invalid);
    CPPUNIT_ASSERT_EQUAL(uint64_t(0), qsl_receiver.stats().notices_stored);
}

void
QslReceiverSuite::testAdvisoryPartialAndZeroValidSigners()
{
    const std::shared_ptr<const dqvn::crypto::KeyPair> known1 = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> known2 = generate_key();
    const std::shared_ptr<const dqvn::crypto::KeyPair> unknown3 = generate_key();
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    keys.keys["N_known1"] = known1;
    keys.keys["N_known2"] = known2;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());

    const dqvn::QslAdvisory advisory_a =
        make_advisory("revision_conflict", "K1ABC", 0);
    const dqvn::QslAdvisory advisory_b =
        make_advisory("revision_conflict", "W2DEF", 0);
    std::unique_ptr<dqvn::QslPayload> payload = make_payload(
        body, raw, {{"N_known1", known1}},
        {{advisory_a,
          {{"N_known1", known1},
           {"N_known2", known2},
           {"N_unknown3", unknown3}}},
         {advisory_b, {{"N_unknown3", unknown3}}}});
    // Invalidate the known2 advisory signature.
    payload->advisories[0].signedBy[1].signature =
        sign_text(*known2, "bad");
    dqvn::Message msg(std::move(payload), sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(msg));

    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    dqvn::QslRecord stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_known1"),
                         stored.advisories[0].signedBy[0].nodeId);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.notices.size());
    // known2 invalid, unknown3 missing in advisory_a, unknown3 missing in
    // advisory_b: three skipped signers.
    CPPUNIT_ASSERT_EQUAL(uint64_t(3), qsl_receiver.stats().invalid);

    // With the key known, reprocessing adds the advisory signatures; the
    // zero-valid advisory_b is now created with that valid signer.
    keys.keys["N_unknown3"] = unknown3;
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(msg));
    stored = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.advisories[0].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.advisories[1].signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.notices.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(3), qsl_receiver.stats().advisories_verified);
    // The known2 invalid signature is skipped again on reprocessing.
    CPPUNIT_ASSERT_EQUAL(uint64_t(4), qsl_receiver.stats().invalid);
}

void
QslReceiverSuite::testMalformedPayload()
{
    const dqvn::QslBody body = make_body();
    KeyTable keys;
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());

    // Structural validation refuses a payload whose qsl body is incomplete.
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::QslBody broken = body;
    broken.qsoDateUtc.clear();
    auto malformed = std::make_unique<dqvn::QslPayload>();
    malformed->id = dqvn::qsl_record_id(body).wire;
    malformed->qsl = broken;
    malformed->raw_qsl_json = broken.to_json().dump();
    dqvn::Message malformed_msg(std::move(malformed), sender);
    CPPUNIT_ASSERT(!qsl_receiver.on_qsl_message(malformed_msg));
    CPPUNIT_ASSERT_EQUAL(uint64_t(1), qsl_receiver.stats().invalid);
    CPPUNIT_ASSERT(!store.exists(dqvn::qsl_record_id(body).hex));
}

void
QslReceiverSuite::testLargeSignatureCountAccepted()
{
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    KeyTable keys;
    std::vector<Signer> signers;
    for (int i = 0; i < 260; ++i) {
        const std::string node_id = "N_signer" + std::to_string(i);
        const std::shared_ptr<const dqvn::crypto::KeyPair> key = generate_key();
        keys.keys[node_id] = key;
        signers.push_back(Signer{node_id, key});
    }
    dqvn::QslRecordStore store(qsls_dir().string());
    dqvn::ComponentState receiver("N_receiver1");
    receiver.set_keypair(generate_key());
    dqvn::QslReceiver qsl_receiver(receiver, store, std::ref(keys));
    dqvn::ComponentState sender("N_sender1");
    sender.set_keypair(generate_key());

    dqvn::Message msg(make_payload(body, raw, signers), sender);
    CPPUNIT_ASSERT(qsl_receiver.on_qsl_message(msg));
    const std::optional<dqvn::QslRecord> stored =
        store.load(dqvn::qsl_record_id(body).hex);
    CPPUNIT_ASSERT(stored.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(260), stored->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(uint64_t(260),
                         qsl_receiver.stats().signatures_verified);
}

class NodeQslReceiveSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeQslReceiveSuite);
    CPPUNIT_TEST(testReceiveRelayMergeAndDedup);
    CPPUNIT_TEST(testInvalidDroppedAndUnknownKeyPending);
    CPPUNIT_TEST(testAllShardAndAdvisoryWarning);
    CPPUNIT_TEST(testPartialStoredImmediatelyThenKeyAddsSignature);
    CPPUNIT_TEST(testInvalidSkippedValidStoredAndKeyEvicted);
    CPPUNIT_TEST(testQueuedPartialTimeoutKeepsValidSubset);
    CPPUNIT_TEST_SUITE_END();

public:
    void testReceiveRelayMergeAndDedup();
    void testInvalidDroppedAndUnknownKeyPending();
    void testAllShardAndAdvisoryWarning();
    void testPartialStoredImmediatelyThenKeyAddsSignature();
    void testInvalidSkippedValidStoredAndKeyEvicted();
    void testQueuedPartialTimeoutKeepsValidSubset();
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeQslReceiveSuite);

void
NodeQslReceiveSuite::testReceiveRelayMergeAndDedup()
{
    TempConfigHome home;
    const std::string config_path = write_qsl_receive_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const std::shared_ptr<Ed25519KeyPair> sender_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::shared_ptr<Ed25519KeyPair> observer_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    TcpClient sender(AF_INET, kTestPort);
    join_node_peer(sender, proc, "N_peersender1", sender_key, 0);
    TcpClient observer(AF_INET, kTestPort);
    join_node_peer(observer, proc, "N_peerobserver1", observer_key, 1);

    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    send_qsl_message(sender, "N_peersender1", sender_key,
                     make_payload(body, raw, {{"N_peersender1", sender_key}}));
    const std::optional<std::string> relayed = wait_for_qsl_v1(observer, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), relayed.has_value());
    const std::string relayed_payload = decode_payload(*relayed);
    CPPUNIT_ASSERT_EQUAL(dqvn::qsl_record_id(body).wire,
                         nlohmann::json::parse(relayed_payload).at("id").get<std::string>());

    const dqvn::QslRecordStore store(home.path() + "/qsls");
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    const std::optional<dqvn::QslRecord> stored = wait_for_stored_qsl(store, id.hex);
    CPPUNIT_ASSERT(stored.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::string("N_peersender1"),
                         stored->signedBy[0].nodeId);

    // The connection relays a re-framed broadcast before the node handler
    // runs, so the duplicate frame is forwarded, but the receiver writes
    // nothing for an already-seen signature tuple.
    send_qsl_message(sender, "N_peersender1", sender_key,
                     make_payload(body, raw, {{"N_peersender1", sender_key}}));
    const std::optional<std::string> duplicate = wait_for_qsl_v1(observer, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), duplicate.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.load(id.hex)->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), store.load(id.hex)->notices.size());

    // A new advisory signature is merged once; a repeated frame is relayed by
    // the connection but adds nothing to the record.
    const dqvn::QslAdvisory advisory =
        make_advisory("revision_conflict", "K1ABC", 0);
    for (int i = 0; i < 2; ++i) {
        send_qsl_message(
            sender, "N_peersender1", sender_key,
            make_payload(body, raw, {{"N_peersender1", sender_key}},
                         {{advisory, {{"N_peersender1", sender_key}}}}));
    }
    const std::optional<std::string> advisory_relay =
        wait_for_qsl_v1(observer, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), advisory_relay.has_value());
    const std::optional<std::string> advisory_dup = wait_for_qsl_v1(observer, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), advisory_dup.has_value());
    const dqvn::QslRecord with_advisory = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), with_advisory.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1),
                         with_advisory.advisories[0].signedBy.size());
    proc.stop();
}

void
NodeQslReceiveSuite::testInvalidDroppedAndUnknownKeyPending()
{
    TempConfigHome home;
    const std::string config_path = write_qsl_receive_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const std::shared_ptr<Ed25519KeyPair> sender_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::shared_ptr<Ed25519KeyPair> observer_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    TcpClient sender(AF_INET, kTestPort);
    join_node_peer(sender, proc, "N_peersender1", sender_key, 0);
    TcpClient observer(AF_INET, kTestPort);
    join_node_peer(observer, proc, "N_peerobserver1", observer_key, 1);

    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);

    // Corrupted inner signature: the connection relays the broadcast before
    // the node handler runs, but the receiver drops it without storing.
    std::unique_ptr<dqvn::QslPayload> invalid =
        make_payload(body, raw, {{"N_peersender1", sender_key}});
    invalid->signedBy[0].signature = sign_text(*sender_key, raw + "bad");
    send_qsl_message(sender, "N_peersender1", sender_key, std::move(invalid));
    const std::optional<std::string> relayed_invalid =
        wait_for_qsl_v1(observer, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), relayed_invalid.has_value());
    const dqvn::QslRecordStore store(home.path() + "/qsls");
    CPPUNIT_ASSERT(!store.exists(dqvn::qsl_record_id(body).hex));

    // Unknown node key: the message is queued pending a key query, never
    // stored with an unverified signature.
    const std::shared_ptr<Ed25519KeyPair> unknown_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    send_qsl_message(sender, "N_peersender1", sender_key,
                     make_payload(body, raw, {{"N_unknown1", unknown_key}}));
    const std::optional<std::string> relayed = wait_for_qsl_v1(observer, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), relayed.has_value());
    CPPUNIT_ASSERT(proc.wait_for_output("queued qsl_v1 ", 3000));
    dqvn_test::sleep_ms(100);
    CPPUNIT_ASSERT(!store.exists(dqvn::qsl_record_id(body).hex));
    proc.stop();
}

void
NodeQslReceiveSuite::testAllShardAndAdvisoryWarning()
{
    TempConfigHome home;
    const std::string config_path = write_qsl_receive_config(home);

    // Move the submission store to one shard before the node opens it; the QSL
    // store is independent and accepts a QSL regardless of that shard.
    {
        dqvn::config::Config cfg(home.path() + "/store-config.jsonc");
        cfg.set_node_checkpoint_journal_mib(64);
        cfg.set_node_checkpoint_interval_sec(86400);
        std::unique_ptr<dqvn::HashTree> tree =
            dqvn::HashTree::open(home.path() + "/submissions", cfg);
        tree->move_to_root_depth(1, 0);
        tree->checkpoint(true);
    }

    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const std::shared_ptr<Ed25519KeyPair> sender_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    TcpClient sender(AF_INET, kTestPort);
    join_node_peer(sender, proc, "N_peersender1", sender_key, 0);
    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    const dqvn::QslAdvisory advisory =
        make_advisory("weird_future_reason", "K1ABC", 0);
    send_qsl_message(
        sender, "N_peersender1", sender_key,
        make_payload(body, raw, {{"N_peersender1", sender_key}},
                     {{advisory, {{"N_peersender1", sender_key}}}}));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "unknown advisory reason \"weird_future_reason\"", 5000));
    const dqvn::QslRecordStore store(home.path() + "/qsls");
    std::optional<dqvn::QslRecord> stored;
    for (int i = 0; i < 100 && !stored; ++i) {
        stored = store.load(dqvn::qsl_record_id(body).hex);
        if (!stored)
            dqvn_test::sleep_ms(20);
    }
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), stored.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored->advisories.size());
    proc.stop();
}

void
NodeQslReceiveSuite::testPartialStoredImmediatelyThenKeyAddsSignature()
{
    TempConfigHome home;
    const std::string config_path = write_qsl_receive_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const std::shared_ptr<Ed25519KeyPair> sender_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::shared_ptr<Ed25519KeyPair> observer_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::shared_ptr<Ed25519KeyPair> unknown_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    TcpClient sender(AF_INET, kTestPort);
    const std::string node_id =
        join_node_peer(sender, proc, "N_peersender1", sender_key, 0);
    TcpClient observer(AF_INET, kTestPort);
    join_node_peer(observer, proc, "N_peerobserver1", observer_key, 1);

    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    send_qsl_message(
        sender, "N_peersender1", sender_key,
        make_payload(body, raw, {{"N_peersender1", sender_key},
                                 {"N_peerobserver1", observer_key},
                                 {"N_unknown1", unknown_key}}));
    CPPUNIT_ASSERT(proc.wait_for_output("queued qsl_v1 ", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output("stored partial qsl", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "unknown node key for signer N_unknown1", 3000));

    const dqvn::QslRecordStore store(home.path() + "/qsls");
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    dqvn::QslRecord stored = *wait_for_stored_qsl(store, id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stored.notices.size());

    const std::optional<KeyReqFrame> req = wait_for_key_req(sender, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), req.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("node"), req->type);
    CPPUNIT_ASSERT_EQUAL(std::string("N_unknown1"), req->req_id);
    send_key_resp(sender, "N_peersender1", sender_key, node_id, *req,
                  unknown_key);

    const std::optional<dqvn::QslRecord> updated =
        wait_for_stored_signed_count(store, id.hex, 3);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), updated.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), updated->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), updated->notices.size());
    bool saw_unknown = false;
    for (const dqvn::QslSignedByEntry& entry : updated->signedBy) {
        if (entry.nodeId == "N_unknown1")
            saw_unknown = true;
    }
    CPPUNIT_ASSERT(saw_unknown);
    proc.stop();
}

void
NodeQslReceiveSuite::testInvalidSkippedValidStoredAndKeyEvicted()
{
    TempConfigHome home;
    const std::string config_path = write_qsl_receive_config(home);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const std::shared_ptr<Ed25519KeyPair> sender_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::shared_ptr<Ed25519KeyPair> observer_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::shared_ptr<Ed25519KeyPair> bad_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    TcpClient sender(AF_INET, kTestPort);
    const std::string node_id =
        join_node_peer(sender, proc, "N_peersender1", sender_key, 0);
    TcpClient observer(AF_INET, kTestPort);
    join_node_peer(observer, proc, "N_peerobserver1", observer_key, 1);

    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    const dqvn::QslRecordStore store(home.path() + "/qsls");

    // First learn bad_key from a keyResp_v1 so the receipt tracks it.
    send_qsl_message(
        sender, "N_peersender1", sender_key,
        make_payload(body, raw, {{"N_peersender1", sender_key},
                                 {"N_badsigner1", bad_key}}));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "unknown node key for signer N_badsigner1", 3000));
    const std::optional<KeyReqFrame> req = wait_for_key_req(sender, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), req.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_badsigner1"), req->req_id);
    send_key_resp(sender, "N_peersender1", sender_key, node_id, *req,
                  bad_key);
    CPPUNIT_ASSERT(wait_for_stored_signed_count(store, id.hex, 2)
                       .has_value());

    // A later frame carries a valid new observer signature and an invalid
    // signature under the newly cached bad key.  The valid signature is
    // stored, the invalid one is skipped, and the bad key is evicted.
    std::unique_ptr<dqvn::QslPayload> mixed =
        make_payload(body, raw, {{"N_peersender1", sender_key},
                                 {"N_peerobserver1", observer_key},
                                 {"N_badsigner1", bad_key}});
    for (dqvn::SignedByEntry& entry : mixed->signedBy) {
        if (entry.id == "N_badsigner1")
            entry.signature = sign_text(*bad_key, raw + "bad");
    }
    send_qsl_message(sender, "N_peersender1", sender_key, std::move(mixed));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "invalid QSL signature from node N_badsigner1", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "evicted newly cached key for N_badsigner1", 3000));

    const std::optional<dqvn::QslRecord> stored =
        wait_for_stored_signed_count(store, id.hex, 3);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), stored.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(3), stored->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), stored->notices.size());

    // Because the bad key was evicted, another qsl_v1 naming it requests the
    // key again.
    send_qsl_message(
        sender, "N_peersender1", sender_key,
        make_payload(body, raw, {{"N_badsigner1", bad_key}}));
    const std::optional<KeyReqFrame> again = wait_for_key_req(sender, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), again.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_badsigner1"), again->req_id);
    proc.stop();
}

void
NodeQslReceiveSuite::testQueuedPartialTimeoutKeepsValidSubset()
{
    TempConfigHome home;
    const std::string config_path = write_qsl_receive_config(home, 1);
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    const std::shared_ptr<Ed25519KeyPair> sender_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::shared_ptr<Ed25519KeyPair> observer_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    const std::shared_ptr<Ed25519KeyPair> missing_key =
        std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
    TcpClient sender(AF_INET, kTestPort);
    join_node_peer(sender, proc, "N_peersender1", sender_key, 0);
    TcpClient observer(AF_INET, kTestPort);
    join_node_peer(observer, proc, "N_peerobserver1", observer_key, 1);

    const dqvn::QslBody body = make_body();
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    const dqvn::QslRecordStore store(home.path() + "/qsls");
    send_qsl_message(
        sender, "N_peersender1", sender_key,
        make_payload(body, raw, {{"N_peersender1", sender_key},
                                 {"N_peerobserver1", observer_key},
                                 {"N_never1", missing_key}}));
    CPPUNIT_ASSERT(proc.wait_for_output("queued qsl_v1 ", 3000));
    const std::optional<dqvn::QslRecord> partial =
        wait_for_stored_qsl(store, id.hex);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), partial.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), partial->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), partial->notices.size());

    const std::optional<KeyReqFrame> req = wait_for_key_req(sender, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc.out() + proc.err(), req.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("N_never1"), req->req_id);

    CPPUNIT_ASSERT(proc.wait_for_output("reason timeout", 4000));
    dqvn_test::sleep_ms(100);
    const dqvn::QslRecord after = *store.load(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), after.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), after.notices.size());
    proc.stop();
}
