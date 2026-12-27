// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// End-to-end M6 catch-up, cursor and key query tests (T63, gh issue #103).
// Real nodes serve real clients over loopback TCP: mixed old/new records in
// ascending data-time order with fresh header issuedAt and old payload
// updatedAt, multi-frame delivery split by maxQslSignatures merged by the
// client through a direct key query, the negative unknown-key response, an
// interrupted catch-up resumed with the skew-overlapped cursor, per-node
// cursor switching, and the node's store-wide monotonic updatedAt clamp when
// the system clock is behind the stored clock.

#include "test_qsl_e2e_common.h"

#include <Qsl.h>
#include <QslCursorStore.h>
#include <QslRecordStore.h>
#include <Message.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace dqvn_e2e_test;
using dqvn_node_test::contains;
using dqvn_test::TempDir;

namespace
{

using Ed25519KeyPair = dqvn::crypto::Ed25519KeyPair;

std::shared_ptr<Ed25519KeyPair>
generate_key()
{
    return std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
}

std::string
joined(const CommandResult& result)
{
    return result.out + result.err;
}

std::string
node_qsls_dir(const std::string& home)
{
    return home + "/qsls";
}

const dqvn::QslRecord*
find_record(const std::vector<dqvn::QslRecord>& records,
            const std::string& qsl_record_id)
{
    for (const dqvn::QslRecord& record : records) {
        if (record.qslRecordId == qsl_record_id)
            return &record;
    }
    return nullptr;
}

struct HasBodyDate
{
    std::string date;

    bool operator()(const std::vector<dqvn::QslRecord>& records) const
    {
        for (const dqvn::QslRecord& record : records) {
            if (record.qsl.qsoDateUtc == date)
                return true;
        }
        return false;
    }
};

struct RawQslFrame
{
    std::string wire;
    nlohmann::json header;
    nlohmann::json payload;
};

struct RawSubscriptionResult
{
    std::vector<RawQslFrame> frames;
    bool saw_response = false;
    std::vector<std::string> response_callsigns;
};

RawSubscriptionResult
raw_subscribe_and_collect(uint16_t port,
                          const std::string& node_id,
                          const Ed25519KeyPair& node_key,
                          const std::vector<std::string>& patterns,
                          int64_t after,
                          int timeout_ms)
{
    TcpClient client(AF_INET, port);
    const std::string hello = client.recv_line();
    const nlohmann::json hello_header = nlohmann::json::parse(hello);
    if (hello_header.value("msgType", std::string()) != "nodeHello_v1")
        throw std::runtime_error("expected nodeHello_v1");
    if (hello_header.at("src").get<std::string>() != node_id)
        throw std::runtime_error("node id mismatch in nodeHello_v1");
    client.send_line(dqvn_node_test::make_client_hello_as(
        dqvn_node_test::kTestClientId, dqvn_node_test::test_keypair()));

    dqvn::ComponentState client_state(dqvn_node_test::kTestClientId);
    client_state.set_keypair(dqvn_node_test::test_keypair());
    auto sub = std::make_unique<dqvn::SubscribeReqPayload>();
    sub->callsigns = patterns;
    sub->after = after;
    dqvn::Message request(std::move(sub), client_state, node_id);
    client.send_all(request.serialize());

    RawSubscriptionResult result;
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        const std::optional<std::string> line = client.try_recv_line(300);
        if (!line)
            break;
        const nlohmann::json header = nlohmann::json::parse(*line);
        const std::string type = header.value("msgType", std::string());
        if (type == "subscribeResp_v1") {
            dqvn::Message message = dqvn::Message::deserialize(*line);
            message.validate_incoming(node_key, dqvn_node_test::kTestClientId,
                                      60, node_id);
            const nlohmann::json payload = decode_frame_payload_json(*line);
            result.saw_response = true;
            result.response_callsigns =
                payload.at("callsigns").get<std::vector<std::string>>();
        } else if (type == "qsl_v1") {
            dqvn::Message message = dqvn::Message::deserialize(*line);
            message.validate_incoming(node_key, dqvn_node_test::kTestClientId,
                                      60, node_id);
            result.frames.push_back(
                {*line, header, decode_frame_payload_json(*line)});
        }
    }
    client.close();
    return result;
}

struct SubscribeProxySpec
{
    int qsl_frames_to_forward = 1;
};

struct SubscribeProxyCapture
{
    std::string error;
    bool saw_response = false;
    int qsl_forwarded = 0;
    int64_t after = -1;
    std::vector<std::string> callsigns;
};

void
run_subscribe_proxy(dqvn_test::TcpListener& listener,
                    uint16_t upstream_port,
                    const SubscribeProxySpec& spec,
                    SubscribeProxyCapture* capture)
{
    try {
        if (!listener.accept_one(10000)) {
            capture->error = "proxy accept timed out";
            return;
        }
        dqvn_test::TcpClient upstream("127.0.0.1", upstream_port);

        // Node hello to client.
        listener.send_line(upstream.recv_line(5000));
        // Client hello to node.
        upstream.send_line(listener.recv_line(5000));

        // Forward client frames until the subscribe request, capturing its
        // after cursor.
        for (int i = 0; i < 16; ++i) {
            const std::string line = listener.recv_line(5000);
            const nlohmann::json header = nlohmann::json::parse(line);
            const std::string type = header.value("msgType", std::string());
            if (type == "subscribeReq_v1") {
                const nlohmann::json payload = decode_frame_payload_json(line);
                capture->after = payload.value("after", int64_t(0));
                capture->callsigns =
                    payload.at("callsigns").get<std::vector<std::string>>();
                upstream.send_line(line);
                break;
            }
            upstream.send_line(line);
        }

        // Forward node frames through the configured number of qsl_v1 frames.
        int forwarded = 0;
        for (int i = 0; i < 128; ++i) {
            const std::optional<std::string> line = upstream.try_recv_line(5000);
            if (!line)
                break;
            listener.send_line(*line);
            const nlohmann::json header = nlohmann::json::parse(*line);
            const std::string type = header.value("msgType", std::string());
            if (type == "subscribeResp_v1")
                capture->saw_response = true;
            if (type == "qsl_v1") {
                ++forwarded;
                capture->qsl_forwarded = forwarded;
                if (forwarded >= spec.qsl_frames_to_forward)
                    break;
            }
        }
        dqvn_test::sleep_ms(150);
        upstream.close();
        listener.close_connection();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

} // namespace

class QslCatchupEndToEndSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslCatchupEndToEndSuite);
    CPPUNIT_TEST(testMixedOrderFreshIssuedAtMultiFrameAndKeyQuery);
    CPPUNIT_TEST(testKeyQueryUnavailableDropsUnknownSigner);
    CPPUNIT_TEST(testInterruptedCatchupResumeAndSkewCursor);
    CPPUNIT_TEST(testPerNodeCursorSwitch);
    CPPUNIT_TEST(testBackwardNodeClockMonotonicClamp);
    CPPUNIT_TEST_SUITE_END();

public:
    void testMixedOrderFreshIssuedAtMultiFrameAndKeyQuery();
    void testKeyQueryUnavailableDropsUnknownSigner();
    void testInterruptedCatchupResumeAndSkewCursor();
    void testPerNodeCursorSwitch();
    void testBackwardNodeClockMonotonicClamp();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslCatchupEndToEndSuite);

void
QslCatchupEndToEndSuite::testMixedOrderFreshIssuedAtMultiFrameAndKeyQuery()
{
    TempDir home_a("dqvn-e2e-catcha-");
    TempDir home_c("dqvn-e2e-catchc-");
    const std::string path_a = home_a.path().string();
    const std::string path_c = home_c.path().string();
    const std::string id_a = "N_e2ecatch";
    const std::string id_c = "N_e2esplitc";
    const auto key_a = generate_key();
    const auto key_c = generate_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();

    const dqvn::QslBody old_body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-10");
    const dqvn::QslBody new_body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-11");
    const std::string old_raw = dqvn::canonical_qsl_bytes(old_body);
    const std::string new_raw = dqvn::canonical_qsl_bytes(new_body);
    const dqvn::QslRecordId old_id = dqvn::qsl_record_id(old_body);
    const dqvn::QslRecordId new_id = dqvn::qsl_record_id(new_body);

    {
        dqvn::QslRecordStore store(node_qsls_dir(path_a));
        store.create(make_qsl_record(
            old_body, 1000,
            {make_qsl_signer(*key_a, id_a, old_raw),
             make_qsl_signer(*key_c, id_c, old_raw)}));
        store.create(make_qsl_record(
            new_body, 2000, {make_qsl_signer(*key_a, id_a, new_raw)}));
    }
    dqvn_node_test::write_identity_peer_cache(
        path_a, id_c, key_c->public_key_pem(), "split-frame signer");

    const std::string cfg_a = write_node_config(
        path_a, id_a, key_a, port_a, {{"maxQslSignatures", 1}});
    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);

    // Raw subscriber checks wire order and fresh header issuedAt against stale
    // payload updatedAt.
    const RawSubscriptionResult raw = raw_subscribe_and_collect(
        port_a, id_a, *key_a, {"K1ABC"}, 0, 4000);
    CPPUNIT_ASSERT(raw.saw_response);
    CPPUNIT_ASSERT((std::vector<std::string>{"K1ABC"}) == raw.response_callsigns);
    const std::vector<RawQslFrame>& frames = raw.frames;
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), frames.size());
    CPPUNIT_ASSERT_EQUAL(old_id.wire,
                         frames[0].payload.at("id").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(old_id.wire,
                         frames[1].payload.at("id").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(new_id.wire,
                         frames[2].payload.at("id").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         frames[0].payload.at("updatedAt").get<int64_t>());
    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         frames[1].payload.at("updatedAt").get<int64_t>());
    CPPUNIT_ASSERT_EQUAL(int64_t(2000),
                         frames[2].payload.at("updatedAt").get<int64_t>());
    const int64_t now = dqvn::now();
    for (const RawQslFrame& frame : frames) {
        const int64_t issued_at = frame.header.at("issuedAt").get<int64_t>();
        CPPUNIT_ASSERT(std::llabs(issued_at - now) <= 60);
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                             frame.payload.at("signedBy").size());
    }
    const std::set<std::string> old_frame_signers = {
        frames[0].payload.at("signedBy")[0].at("id").get<std::string>(),
        frames[1].payload.at("signedBy")[0].at("id").get<std::string>()};
    CPPUNIT_ASSERT((std::set<std::string>{id_a, id_c}) == old_frame_signers);
    CPPUNIT_ASSERT_EQUAL(id_a,
                         frames[2].payload.at("signedBy")[0]
                             .at("id").get<std::string>());

    // The real client subscribes: it merges the split old record after
    // querying the missing split signer key from the connected node.
    const std::string cfg_c = write_client_config(
        path_c, {{"subscribe", nlohmann::json::array({"K1ABC"})},
                 {"qslCursorSkewSec", 100}});
    write_peer_cache(path_c, port_a);
    const CommandResult r = run_subscribe(
        path_c, cfg_c, {{"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS", "1200"}});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r), 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined(r),
                           contains(joined(r), "stored updates for"));
    CPPUNIT_ASSERT_MESSAGE(joined(r),
                           contains(joined(r), "from 3 frame(s)"));
    CPPUNIT_ASSERT_MESSAGE(joined(r),
                           contains(joined(r), "sending keyReq_v1"));
    CPPUNIT_ASSERT_MESSAGE(proc_a.err(),
                           contains(proc_a.out() + proc_a.err(),
                                    "answered keyReq_v1"));

    const std::vector<dqvn::QslRecord> records =
        scan_qsls(client_qsls_dir(path_c));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), records.size());
    const dqvn::QslRecord* old_record =
        find_record(records, old_id.hex);
    CPPUNIT_ASSERT(old_record != nullptr);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         old_record->signedBy.size());
    std::set<std::string> old_signers;
    for (const dqvn::QslSignedByEntry& entry : old_record->signedBy) {
        old_signers.insert(entry.nodeId);
        const dqvn::crypto::KeyPair* key =
            entry.nodeId == id_a ? key_a.get() : key_c.get();
        CPPUNIT_ASSERT_EQUAL(key->fingerprint_wire(),
                             entry.nodePublicKeyFingerprint);
        CPPUNIT_ASSERT(dqvn::verify_qsl_signature(old_record->rawQsl, *key,
                                                   entry.signature));
    }
    CPPUNIT_ASSERT(old_signers == (std::set<std::string>{id_a, id_c}));
    CPPUNIT_ASSERT(!old_record->notices.empty());
    for (const dqvn::QslNotice& notice : old_record->notices) {
        CPPUNIT_ASSERT(notice.updatedAt.has_value());
        CPPUNIT_ASSERT_EQUAL(int64_t(1000), *notice.updatedAt);
        CPPUNIT_ASSERT(std::llabs(notice.issuedAt - now) <= 60);
    }

    const dqvn::QslRecord* new_record =
        find_record(records, new_id.hex);
    CPPUNIT_ASSERT(new_record != nullptr);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         new_record->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(key_a->fingerprint_wire(),
                         new_record->signedBy[0].nodePublicKeyFingerprint);
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(
        new_record->rawQsl, *key_a, new_record->signedBy[0].signature));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         new_record->notices.size());
    CPPUNIT_ASSERT(new_record->notices[0].updatedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(2000),
                         *new_record->notices[0].updatedAt);
    CPPUNIT_ASSERT(std::llabs(new_record->notices[0].issuedAt - now) <= 60);

    dqvn::QslCursorStore cursors(client_qsls_dir(path_c));
    const std::optional<int64_t> cursor = cursors.cursor_for_node(id_a);
    CPPUNIT_ASSERT(cursor.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(2000), *cursor);

    proc_a.stop(2000);
}

void
QslCatchupEndToEndSuite::testKeyQueryUnavailableDropsUnknownSigner()
{
    TempDir home_a("dqvn-e2e-kna-");
    TempDir home_c("dqvn-e2e-knc-");
    const std::string path_a = home_a.path().string();
    const std::string path_c = home_c.path().string();
    const std::string id_a = "N_e2ekna";
    const std::string id_unknown = "N_e2eunknown1";
    const auto key_a = generate_key();
    const auto unknown_key = generate_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();

    const dqvn::QslBody body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-10");
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    {
        dqvn::QslRecordStore store(node_qsls_dir(path_a));
        store.create(make_qsl_record(
            body, 1500,
            {make_qsl_signer(*key_a, id_a, raw),
             make_qsl_signer(*unknown_key, id_unknown, raw)}));
    }

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);

    const std::string cfg_c = write_client_config(
        path_c, {{"subscribe", nlohmann::json::array({"K1ABC"})},
                 {"qslCursorSkewSec", 100}});
    write_peer_cache(path_c, port_a);
    const CommandResult r = run_subscribe(
        path_c, cfg_c, {{"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS", "1000"}});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r), 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined(r),
                           contains(joined(r), "sending keyReq_v1"));
    CPPUNIT_ASSERT_MESSAGE(joined(r),
                           contains(joined(r),
                                    "client key query: error_v1"));
    CPPUNIT_ASSERT_MESSAGE(joined(r),
                           contains(joined(r),
                                    "matched an outstanding keyReq_v1 (err=211)"));

    const std::vector<dqvn::QslRecord> records =
        scan_qsls(client_qsls_dir(path_c));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), records.size());
    const dqvn::QslRecord* stored = find_record(records, id.hex);
    CPPUNIT_ASSERT(stored != nullptr);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         stored->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(id_a, stored->signedBy[0].nodeId);
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(stored->rawQsl, *key_a,
                                              stored->signedBy[0].signature));
    for (const dqvn::QslSignedByEntry& entry : stored->signedBy)
        CPPUNIT_ASSERT(entry.nodeId != id_unknown);

    dqvn::QslCursorStore cursors(client_qsls_dir(path_c));
    const std::optional<int64_t> cursor = cursors.cursor_for_node(id_a);
    CPPUNIT_ASSERT(cursor.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(1500), *cursor);

    proc_a.stop(2000);
}

void
QslCatchupEndToEndSuite::testInterruptedCatchupResumeAndSkewCursor()
{
    TempDir home_a("dqvn-e2e-resuma-");
    TempDir home_c("dqvn-e2e-resumc-");
    const std::string path_a = home_a.path().string();
    const std::string path_c = home_c.path().string();
    const std::string id_a = "N_e2eresume";
    const auto key_a = generate_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();

    const dqvn::QslBody first_body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-10");
    const dqvn::QslBody second_body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-11");
    const dqvn::QslRecordId first_id = dqvn::qsl_record_id(first_body);
    const dqvn::QslRecordId second_id = dqvn::qsl_record_id(second_body);
    {
        dqvn::QslRecordStore store(node_qsls_dir(path_a));
        store.create(make_qsl_record(
            first_body, 1000,
            {make_qsl_signer(*key_a, id_a,
                             dqvn::canonical_qsl_bytes(first_body))}));
        store.create(make_qsl_record(
            second_body, 2000,
            {make_qsl_signer(*key_a, id_a,
                             dqvn::canonical_qsl_bytes(second_body))}));
    }

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    const std::string cfg_c = write_client_config(
        path_c, {{"subscribe", nlohmann::json::array({"K1ABC"})},
                 {"qslCursorSkewSec", 100}});

    // Run 1: the proxy forwards only the first qsl_v1 frame and closes the
    // connection, interrupting catch-up after record 1.
    {
        dqvn_test::TcpListener listener(AF_INET);
        write_peer_cache(path_c, listener.port());
        SubscribeProxySpec spec;
        spec.qsl_frames_to_forward = 1;
        SubscribeProxyCapture capture;
        dqvn_node_test::JoiningThread proxy(std::thread(
            run_subscribe_proxy, std::ref(listener), port_a,
            std::cref(spec), &capture));
        const CommandResult r = run_subscribe(
            path_c, cfg_c, {{"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS", "1000"}});
        proxy.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT(capture.saw_response);
        CPPUNIT_ASSERT_EQUAL(int64_t(0), capture.after);
        CPPUNIT_ASSERT_EQUAL(1, capture.qsl_forwarded);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r), 0, r.exit_code);
    }
    const std::vector<dqvn::QslRecord> after_first =
        scan_qsls(client_qsls_dir(path_c));
    CPPUNIT_ASSERT(find_record(after_first, first_id.hex) != nullptr);
    CPPUNIT_ASSERT(find_record(after_first, second_id.hex) == nullptr);
    dqvn::QslCursorStore cursors(client_qsls_dir(path_c));
    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         *cursors.cursor_for_node(id_a));

    // Run 2: the client resumes with after = cursor - skew = 900, receives
    // the overlapping first frame and the remaining second record.
    {
        dqvn_test::TcpListener listener(AF_INET);
        write_peer_cache(path_c, listener.port());
        SubscribeProxySpec spec;
        spec.qsl_frames_to_forward = 2;
        SubscribeProxyCapture capture;
        dqvn_node_test::JoiningThread proxy(std::thread(
            run_subscribe_proxy, std::ref(listener), port_a,
            std::cref(spec), &capture));
        const CommandResult r = run_subscribe(
            path_c, cfg_c, {{"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS", "1000"}});
        proxy.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT(capture.saw_response);
        CPPUNIT_ASSERT_EQUAL(int64_t(900), capture.after);
        CPPUNIT_ASSERT_EQUAL(2, capture.qsl_forwarded);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r), 0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(
            joined(r),
            contains(joined(r),
                     "stored updates for 1 QSL record(s) from 2 frame(s)"));
    }
    const std::vector<dqvn::QslRecord> after_second =
        scan_qsls(client_qsls_dir(path_c));
    const dqvn::QslRecord* resumed_first =
        find_record(after_second, first_id.hex);
    const dqvn::QslRecord* resumed_second =
        find_record(after_second, second_id.hex);
    CPPUNIT_ASSERT(resumed_first != nullptr);
    CPPUNIT_ASSERT(resumed_second != nullptr);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         resumed_first->notices.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         resumed_second->notices.size());
    CPPUNIT_ASSERT_EQUAL(int64_t(2000),
                         *cursors.cursor_for_node(id_a));

    proc_a.stop(2000);
}

void
QslCatchupEndToEndSuite::testPerNodeCursorSwitch()
{
    TempDir home_a("dqvn-e2e-cura-");
    TempDir home_b("dqvn-e2e-curb-");
    TempDir home_c("dqvn-e2e-curc-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string path_c = home_c.path().string();
    const std::string id_a = "N_e2ecursora";
    const std::string id_b = "N_e2ecursorb";
    const auto key_a = generate_key();
    const auto key_b = generate_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const uint16_t port_b = dqvn_node_test::pick_free_port();

    const dqvn::QslBody ra1_body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-10");
    const dqvn::QslBody ra2_body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-11");
    const dqvn::QslBody rb_body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-12");
    const dqvn::QslRecordId ra1_id = dqvn::qsl_record_id(ra1_body);
    const dqvn::QslRecordId ra2_id = dqvn::qsl_record_id(ra2_body);
    const dqvn::QslRecordId rb_id = dqvn::qsl_record_id(rb_body);
    {
        dqvn::QslRecordStore store(node_qsls_dir(path_a));
        store.create(make_qsl_record(
            ra1_body, 1000,
            {make_qsl_signer(*key_a, id_a,
                             dqvn::canonical_qsl_bytes(ra1_body))}));
    }
    {
        dqvn::QslRecordStore store(node_qsls_dir(path_b));
        store.create(make_qsl_record(
            rb_body, 2000,
            {make_qsl_signer(*key_b, id_b,
                             dqvn::canonical_qsl_bytes(rb_body))}));
    }

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    const std::string cfg_b = write_node_config(path_b, id_b, key_b, port_b);
    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);

    const std::string cfg_c = write_client_config(
        path_c, {{"subscribe", nlohmann::json::array({"K1ABC"})},
                 {"qslCursorSkewSec", 100}});
    dqvn::QslCursorStore cursors(client_qsls_dir(path_c));

    // Node A: save cursor 1000.
    write_peer_cache(path_c, port_a);
    const CommandResult ra = run_subscribe(path_c, cfg_c);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(ra), 0, ra.exit_code);
    CPPUNIT_ASSERT_MESSAGE(
        joined(ra),
        contains(joined(ra), "subscribeReq_v1 sent to " + id_a
                                 + " (1 pattern(s), after=0)"));
    CPPUNIT_ASSERT_EQUAL(int64_t(1000), *cursors.cursor_for_node(id_a));
    CPPUNIT_ASSERT(!cursors.cursor_for_node(id_b).has_value());

    // Stop A, add a later record, and restart it on the same port.
    proc_a.stop(2000);
    {
        dqvn::QslRecordStore store(node_qsls_dir(path_a));
        store.create(make_qsl_record(
            ra2_body, 1400,
            {make_qsl_signer(*key_a, id_a,
                             dqvn::canonical_qsl_bytes(ra2_body))}));
    }
    proc_a = start_node(path_a, cfg_a, port_a);

    // Node B is unseen, so after=0 delivers its record and saves its cursor.
    write_peer_cache(path_c, port_b);
    const CommandResult rb = run_subscribe(path_c, cfg_c);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(rb), 0, rb.exit_code);
    CPPUNIT_ASSERT_MESSAGE(
        joined(rb),
        contains(joined(rb), "subscribeReq_v1 sent to " + id_b
                                 + " (1 pattern(s), after=0)"));
    CPPUNIT_ASSERT_EQUAL(int64_t(2000), *cursors.cursor_for_node(id_b));
    CPPUNIT_ASSERT_EQUAL(int64_t(1000), *cursors.cursor_for_node(id_a));

    // Switch back to A: its own cursor 1000 (minus skew) is used, not B's
    // 2000, so the 1400 record still arrives.
    write_peer_cache(path_c, port_a);
    const CommandResult ra2 = run_subscribe(path_c, cfg_c);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(ra2), 0, ra2.exit_code);
    CPPUNIT_ASSERT_MESSAGE(
        joined(ra2),
        contains(joined(ra2), "subscribeReq_v1 sent to " + id_a
                                  + " (1 pattern(s), after=900)"));
    CPPUNIT_ASSERT_EQUAL(int64_t(1400), *cursors.cursor_for_node(id_a));
    CPPUNIT_ASSERT_EQUAL(int64_t(2000), *cursors.cursor_for_node(id_b));
    const std::vector<dqvn::QslRecord> records =
        scan_qsls(client_qsls_dir(path_c));
    CPPUNIT_ASSERT(find_record(records, ra1_id.hex) != nullptr);
    CPPUNIT_ASSERT(find_record(records, ra2_id.hex) != nullptr);
    CPPUNIT_ASSERT(find_record(records, rb_id.hex) != nullptr);

    proc_b.stop(2000);
    proc_a.stop(2000);
}

void
QslCatchupEndToEndSuite::testBackwardNodeClockMonotonicClamp()
{
    TempDir home_a("dqvn-e2e-clocka-");
    const std::string path_a = home_a.path().string();
    const std::string id_a = "N_e2eclock";
    const auto key_a = generate_key();
    const auto peer_key = generate_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const int64_t future_time = dqvn::now() + 86400;

    const dqvn::QslBody future_body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-10");
    {
        dqvn::QslRecordStore store(node_qsls_dir(path_a));
        store.create(make_qsl_record(
            future_body, future_time,
            {make_qsl_signer(*key_a, id_a,
                             dqvn::canonical_qsl_bytes(future_body))}));
        const std::optional<dqvn::QslRecord> stored =
            store.load(dqvn::qsl_record_id(future_body).hex);
        CPPUNIT_ASSERT(stored.has_value());
        CPPUNIT_ASSERT_EQUAL(future_time, stored->updatedAt);
    }

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);

    const std::string peer_id = "N_e2eclocksign";
    TcpClient peer(AF_INET, port_a);
    join_raw_node_peer(peer, proc_a, peer_id, peer_key);

    const dqvn::QslBody new_body =
        make_qsl_body("K1ABC", "W2DEF", "2026-04-11");
    dqvn::ComponentState peer_state(peer_id);
    peer_state.set_keypair(peer_key);
    const std::shared_ptr<const dqvn::crypto::KeyPair> peer_pub = peer_key;
    const std::string wire = make_qsl_broadcast_wire(
        peer_state, new_body, {{peer_id, peer_pub}});
    peer.send_all(wire);

    std::vector<dqvn::QslRecord> records;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_qsls(node_qsls_dir(path_a), HasBodyDate{"2026-04-11"},
                      10000, &records));
    const dqvn::QslRecord* new_record =
        find_record(records, dqvn::qsl_record_id(new_body).hex);
    CPPUNIT_ASSERT(new_record != nullptr);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         new_record->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(peer_id, new_record->signedBy[0].nodeId);
    CPPUNIT_ASSERT_EQUAL(peer_key->fingerprint_wire(),
                         new_record->signedBy[0].nodePublicKeyFingerprint);
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(
        new_record->rawQsl, *peer_key, new_record->signedBy[0].signature));
    CPPUNIT_ASSERT_MESSAGE("backward clock was not clamped to the store clock",
                           new_record->updatedAt >= future_time);
    const dqvn::QslRecord* future_record =
        find_record(records, dqvn::qsl_record_id(future_body).hex);
    CPPUNIT_ASSERT(future_record != nullptr);
    CPPUNIT_ASSERT_EQUAL(future_time, future_record->updatedAt);

    peer.close();
    proc_a.stop(2000);
}
