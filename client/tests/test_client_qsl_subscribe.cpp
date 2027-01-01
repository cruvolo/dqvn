// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Client QSL subscription/catch-up tests (T60, gh issue #100): per-node
// payload-updatedAt cursor and skew overlap, --since override, multi-frame
// catch-up with duplicate suppression and idle completion, interrupted
// catch-up resume, resubmit-needed reporting and clearing, failure reporting
// distinct from "no new QSLs", and client.subscribe persistence.

#include "test_client_common.h"
#include "test_support.h"

#include <Base64.h>
#include <Bytes.h>
#include <ComponentState.h>
#include <Message.h>
#include <ProtocolErrors.h>
#include <Qsl.h>
#include <QslCursorStore.h>
#include <QslRecordStore.h>
#include <Qso.h>
#include <QsoRecordStore.h>
#include <Timestamp.h>
#include <Util.h>
#include <crypto/P384KeyPair.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <map>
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
using dqvn_client_test::seed_loopback_peer;

using dqvn::crypto::P384KeyPair;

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

struct QslFrameSpec
{
    dqvn::QslBody body;
    int64_t updated_at = 1000;
    bool omit_updated_at = false;
    std::vector<dqvn::QslAdvisory> advisories;
};

struct SubscribeServerSpec
{
    bool send_response = true;
    bool confirm_all = true;
    bool close_before_response = false;
    std::vector<QslFrameSpec> frames;
    int frame_delay_ms = 0;
    int hold_ms = 0;
};

struct ServerCapture
{
    std::string error;
    std::string hello;
    bool subscribe_seen = false;
    std::string subscribe_dest;
    std::string subscribe_payload_json;
    int64_t after = -1;
    std::vector<std::string> callsigns;
};

std::string
sign_text(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    return dqvn::Base64::encode_urlsafe(key.sign(data));
}

dqvn::QslBody
make_qsl_body(
    const std::string& date = "2026-04-10",
    int64_t call1_revision = 0,
    const nlohmann::json& call1_awards = nlohmann::json{{"usState", "CT"}})
{
    dqvn::QslBody qsl;
    qsl.qsoDateUtc = date;
    qsl.call1.callsign = "K1ABC";
    qsl.call1.band = "80m";
    qsl.call1.mode = "SSB";
    qsl.call1.revision = call1_revision;
    qsl.call1.awards = call1_awards;
    qsl.call2.callsign = "W2DEF";
    qsl.call2.band = "80m";
    qsl.call2.mode = "SSB";
    qsl.call2.revision = 0;
    qsl.call2.awards = {{"usState", "NY"}};
    return qsl;
}

dqvn::QslAdvisory
make_advisory(
    const std::string& reason,
    const std::string& callsign,
    int64_t revision)
{
    dqvn::QslAdvisory advisory;
    advisory.reason = reason;
    advisory.resubmit = {callsign};
    advisory.revision = {revision};
    return advisory;
}

dqvn::Message
make_qsl_frame(const dqvn::ComponentState& node,
               const P384KeyPair& node_key,
               const QslFrameSpec& spec)
{
    const std::string raw = dqvn::canonical_qsl_bytes(spec.body);
    auto payload = std::make_unique<dqvn::QslPayload>();
    payload->id = dqvn::qsl_record_id(spec.body).wire;
    payload->qsl = spec.body;
    payload->raw_qsl_json = raw;
    if (!spec.omit_updated_at)
        payload->updatedAt = spec.updated_at;
    dqvn::SignedByEntry signer;
    signer.id = node.id();
    signer.publicKeyFingerprint = node_key.fingerprint_wire();
    signer.signature = sign_text(node_key, raw);
    payload->signedBy.push_back(signer);
    for (const dqvn::QslAdvisory& advisory : spec.advisories) {
        dqvn::QslAdvisoryEntry entry;
        entry.advisory = advisory;
        const std::string text =
            payload->id + "|" + dqvn::canonical_advisory_bytes(advisory);
        dqvn::SignedByEntry advisory_signer;
        advisory_signer.id = node.id();
        advisory_signer.publicKeyFingerprint = node_key.fingerprint_wire();
        advisory_signer.signature = sign_text(node_key, text);
        entry.signedBy.push_back(advisory_signer);
        payload->advisories.push_back(entry);
    }
    return dqvn::Message(std::move(payload), node, "*", dqvn::now() + 30);
}

void
serve_subscription(dqvn_test::TcpListener& listener,
                   std::string node_id,
                   uint16_t port,
                   const P384KeyPair& node_key,
                   SubscribeServerSpec spec,
                   ServerCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello = dqvn_client_test::greet_client(
            listener, server_state, port, node_key);
        if (hello.empty())
            return;
        capture->hello = hello;
        const std::string client_id =
            dqvn::Message::deserialize(hello).header().src;

        const std::string request =
            dqvn_client_test::read_until_frame(listener, "subscribeReq_v1");
        if (request.empty())
            return;
        const dqvn::Message req = dqvn::Message::deserialize(request);
        capture->subscribe_seen = true;
        capture->subscribe_dest = req.header().dest;
        const auto& req_payload =
            static_cast<const dqvn::SubscribeReqPayload&>(req.payload());
        capture->after = req_payload.after;
        capture->callsigns = req_payload.callsigns;
        capture->subscribe_payload_json =
            dqvn::Bytes::to_string(dqvn::Base64::decode(
                req.header().payload));

        if (spec.close_before_response) {
            dqvn_test::sleep_ms(50);
            listener.close();
            return;
        }
        if (spec.send_response) {
            auto resp = std::make_unique<dqvn::SubscribeRespPayload>();
            if (spec.confirm_all) {
                resp->callsigns = req_payload.callsigns;
            } else if (!req_payload.callsigns.empty()) {
                resp->callsigns = {req_payload.callsigns.front()};
            }
            dqvn::Message response(std::move(resp), server_state, client_id,
                                   dqvn::now() + 30);
            listener.send_all(response.serialize());
        }
        for (const QslFrameSpec& frame_spec : spec.frames) {
            const dqvn::Message qsl =
                make_qsl_frame(server_state, node_key, frame_spec);
            listener.send_all(qsl.serialize());
            if (spec.frame_delay_ms > 0)
                dqvn_test::sleep_ms(spec.frame_delay_ms);
        }
        if (spec.hold_ms > 0)
            dqvn_test::sleep_ms(spec.hold_ms);
        listener.close();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

CommandResult
run_subscribe(const std::string& home,
              const std::vector<std::string>& args,
              int idle_timeout_ms = 100,
              int response_timeout_ms = 1000)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_CLIENT_BIN);
    argv.insert(argv.end(), args.begin(), args.end());
    const std::map<std::string, std::string> env = {
        {"DQVN_CONFIG_HOME", home},
        {"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS",
         std::to_string(idle_timeout_ms)},
        {"DQVN_TEST_SUBSCRIBE_RESPONSE_TIMEOUT_MS",
         std::to_string(response_timeout_ms)},
    };
    return dqvn_test::run_command(argv, 30000, env);
}

std::vector<std::string>
subscribe_args(const std::string& config_path,
               const std::vector<std::string>& extra = {})
{
    std::vector<std::string> args = {
        "subscribe",
        "--config",
        config_path,
        "--no-discovery",
    };
    args.insert(args.end(), extra.begin(), extra.end());
    return args;
}

fs::path
qsls_root(const std::string& home)
{
    return fs::path(home) / "client" / "qsls";
}

fs::path
qsos_root(const std::string& home)
{
    return fs::path(home) / "client" / "qsos";
}

std::string
seed_matching_qso(const std::string& home)
{
    const int64_t epoch =
        dqvn::Timestamp::parse_iso("2026-04-10T12:01:00Z");
    dqvn::Qso qso("K1ABC", "W2DEF", "80m", "SSB", epoch);
    qso.normalize();

    dqvn::QsoRecord record;
    record.recordVersion = dqvn::QsoRecord::kCurrentRecordVersion;
    record.qso = dqvn::qso_identifier_from_qso(qso, "test");
    record.qsoRecordId = dqvn::qso_record_id(record.qso);
    record.createdAt = 100;
    record.updatedAt = 100;

    dqvn::SubmissionBucket bucket;
    bucket.bucketTimestamp = (epoch / 300) * 300;
    bucket.matchHash = "hash-seeded";
    record.buckets.push_back(bucket);

    dqvn::SubmissionRevision rev;
    rev.revision = 0;
    rev.awards = {{"usState", "CT"}};
    rev.callsignSigningKeyFingerprint = "fp-seeded";
    rev.submittedAt = 100;
    rev.lastSubmittedAt = 100;
    dqvn::SubmissionFrame frame;
    frame.bucketTimestamp = bucket.bucketTimestamp;
    frame.matchHash = bucket.matchHash;
    frame.payload = "payload";
    frame.keypart = "keypart";
    frame.signature = "signature";
    rev.frames.push_back(frame);
    record.revisions.push_back(rev);

    dqvn::QsoRecordStore store(qsos_root(home).string());
    store.create(record);
    return record.qsoRecordId;
}

} // namespace

class ClientQslSubscribeSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientQslSubscribeSuite);
    CPPUNIT_TEST(testCursorAdvanceSkewAndNoNew);
    CPPUNIT_TEST(testSinceOverrideAndPerNodeCursor);
    CPPUNIT_TEST(testMultiFrameDedupAndIdleCompletion);
    CPPUNIT_TEST(testInterruptedCatchupResume);
    CPPUNIT_TEST(testResubmitStateReportedAndCleared);
    CPPUNIT_TEST(testFailureReportingDistinctFromNoNew);
    CPPUNIT_TEST(testNoPatternsFails);
    CPPUNIT_TEST_SUITE_END();

public:
    void testCursorAdvanceSkewAndNoNew();
    void testSinceOverrideAndPerNodeCursor();
    void testMultiFrameDedupAndIdleCompletion();
    void testInterruptedCatchupResume();
    void testResubmitStateReportedAndCleared();
    void testFailureReportingDistinctFromNoNew();
    void testNoPatternsFails();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientQslSubscribeSuite);

void
ClientQslSubscribeSuite::testCursorAdvanceSkewAndNoNew()
{
    const TempConfigHome home;
    const TempConfigFile cfg(network_config(
        5, 3, kStandardSalt2026,
        R"({"qslCursorSkewSec": 100, "catchupIdleTimeoutSec": 2, "catchupTimeoutSec": 5})"));
    const std::string node_id = "N_subnode1";
    const P384KeyPair node_key = P384KeyPair::generate();

    // Run 1: --subscribe-strict persists the pattern; unseen node starts at
    // after=0; two QSL frames advance the cursor to the greatest updatedAt.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        QslFrameSpec first;
        first.body = make_qsl_body("2026-04-10");
        first.updated_at = 1000;
        QslFrameSpec second;
        second.body = make_qsl_body("2026-04-11");
        second.updated_at = 2000;
        spec.frames = {first, second};
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::cref(node_id),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r = run_subscribe(
            home.path(),
            subscribe_args(cfg.path(), {"--subscribe-strict", "K1ABC"}));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err, capture.subscribe_seen);
        CPPUNIT_ASSERT_EQUAL(int64_t(0), capture.after);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.out,
            r.out.find("stored updates for 2 QSL record(s) from 2 frame(s)")
                != std::string::npos);
        // A client is not a relay: received QSL broadcasts are not relayed.
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("relaying qsl_v1") == std::string::npos);
        CPPUNIT_ASSERT_MESSAGE(r.out,
            r.out.find("date=2026-04-10 call1=K1ABC band=80m mode=SSB "
                       "awards={\"usState\":\"CT\"} call2=W2DEF band=80m "
                       "mode=SSB awards={\"usState\":\"NY\"} verifiedSigners=1")
                != std::string::npos);
    }

    dqvn::QslCursorStore cursors(qsls_root(home.path()).string());
    CPPUNIT_ASSERT_EQUAL(int64_t(2000),
                         *cursors.cursor_for_node(node_id));
    dqvn::QslRecordStore qsls(qsls_root(home.path()).string());
    const dqvn::QslRecordId id1 =
        dqvn::qsl_record_id(make_qsl_body("2026-04-10"));
    const dqvn::QslRecordId id2 =
        dqvn::qsl_record_id(make_qsl_body("2026-04-11"));
    const std::optional<dqvn::QslRecord> rec1 = qsls.load(id1.hex);
    const std::optional<dqvn::QslRecord> rec2 = qsls.load(id2.hex);
    CPPUNIT_ASSERT(rec1.has_value());
    CPPUNIT_ASSERT(rec2.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(1000), *rec1->notices[0].updatedAt);
    CPPUNIT_ASSERT_EQUAL(int64_t(2000), *rec2->notices[0].updatedAt);

    // Run 2: the persisted pattern is used, after = cursor - skew, and no
    // delivered QSLs is reported as "no new QSLs".
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::cref(node_id),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT(capture.subscribe_seen);
        CPPUNIT_ASSERT_EQUAL(int64_t(1900), capture.after);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.out,
            r.out.find("no new QSLs") != std::string::npos);
    }
    CPPUNIT_ASSERT_EQUAL(int64_t(2000),
                         *cursors.cursor_for_node(node_id));
}

void
ClientQslSubscribeSuite::testSinceOverrideAndPerNodeCursor()
{
    const TempConfigHome home;
    const TempConfigFile cfg(network_config(
        5, 3, kStandardSalt2026,
        R"({"qslCursorSkewSec": 100, "catchupIdleTimeoutSec": 2,
            "catchupTimeoutSec": 5, "subscribe": ["K1ABC"]})"));
    const P384KeyPair node_key = P384KeyPair::generate();

    // Pre-seed a saved cursor for node A.
    dqvn::QslCursorStore cursors(qsls_root(home.path()).string());
    cursors.advance_cursor("N_nodeA1", 5000);

    // --since overrides the saved cursor directly (no skew subtraction).
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::string("N_nodeA1"),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r = run_subscribe(
            home.path(), subscribe_args(cfg.path(), {"--since", "1234"}));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL(int64_t(1234), capture.after);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    }

    // --since 0 forces a full resync even with a saved cursor.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::string("N_nodeA1"),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r = run_subscribe(
            home.path(), subscribe_args(cfg.path(), {"--since", "0"}));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL(int64_t(0), capture.after);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    }

    // A different node with no saved cursor starts at after=0.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::string("N_nodeB1"),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL(int64_t(0), capture.after);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    }

    // Switching back to node A uses node A's own saved cursor minus skew.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::string("N_nodeA1"),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL(int64_t(4900), capture.after);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    }
}

void
ClientQslSubscribeSuite::testMultiFrameDedupAndIdleCompletion()
{
    const TempConfigHome home;
    const TempConfigFile cfg(network_config(
        5, 3, kStandardSalt2026,
        R"({"qslCursorSkewSec": 100, "subscribe": ["K1ABC"]})"));
    const std::string node_id = "N_multinode1";
    const P384KeyPair node_key = P384KeyPair::generate();

    dqvn_test::TcpListener listener(AF_INET);
    seed_loopback_peer(home.path(), listener.port());
    SubscribeServerSpec spec;
    QslFrameSpec first;
    first.body = make_qsl_body("2026-04-10");
    first.updated_at = 100;
    QslFrameSpec second;
    second.body = make_qsl_body("2026-04-11");
    second.updated_at = 200;
    // A reframed duplicate of the first frame: same QSL and signature with a
    // new message id (the server builds a fresh Message for each entry).
    spec.frames = {first, second, first};
    spec.hold_ms = 500;
    ServerCapture capture;
    ThreadJoiner server(std::thread(
        serve_subscription, std::ref(listener), std::cref(node_id),
        listener.port(), std::cref(node_key), spec, &capture));
    const CommandResult r = run_subscribe(
        home.path(), subscribe_args(cfg.path()), 80, 1000);
    server.join();
    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE(r.out,
        r.out.find("stored updates for 2 QSL record(s) from 3 frame(s)")
            != std::string::npos);

    dqvn::QslRecordStore qsls(qsls_root(home.path()).string());
    const dqvn::QslRecordId id1 =
        dqvn::qsl_record_id(make_qsl_body("2026-04-10"));
    const dqvn::QslRecordId id2 =
        dqvn::qsl_record_id(make_qsl_body("2026-04-11"));
    const std::optional<dqvn::QslRecord> rec1 = qsls.load(id1.hex);
    const std::optional<dqvn::QslRecord> rec2 = qsls.load(id2.hex);
    CPPUNIT_ASSERT(rec1.has_value());
    CPPUNIT_ASSERT(rec2.has_value());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), rec1->notices.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), rec2->notices.size());
    dqvn::QslCursorStore cursors(qsls_root(home.path()).string());
    // The duplicate's older updatedAt never moved the cursor backward.
    CPPUNIT_ASSERT_EQUAL(int64_t(200),
                         *cursors.cursor_for_node(node_id));
}

void
ClientQslSubscribeSuite::testInterruptedCatchupResume()
{
    const TempConfigHome home;
    const TempConfigFile cfg(network_config(
        5, 3, kStandardSalt2026,
        R"({"qslCursorSkewSec": 100, "subscribe": ["K1ABC"]})"));
    const std::string node_id = "N_resumen1";
    const P384KeyPair node_key = P384KeyPair::generate();

    // Run 1: one frame is processed, then the node disconnects mid-catch-up.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        QslFrameSpec first;
        first.body = make_qsl_body("2026-04-10");
        first.updated_at = 1000;
        spec.frames = {first};
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::cref(node_id),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    }
    dqvn::QslCursorStore cursors(qsls_root(home.path()).string());
    CPPUNIT_ASSERT_EQUAL(int64_t(1000),
                         *cursors.cursor_for_node(node_id));

    // Run 2: after = cursor - skew; the overlapping first frame is resent and
    // deduplicated, and the second frame advances the cursor.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        QslFrameSpec first;
        first.body = make_qsl_body("2026-04-10");
        first.updated_at = 1000;
        QslFrameSpec second;
        second.body = make_qsl_body("2026-04-11");
        second.updated_at = 2000;
        spec.frames = {first, second};
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::cref(node_id),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL(int64_t(900), capture.after);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.out,
            r.out.find("stored updates for 1 QSL record(s) from 2 frame(s)")
                != std::string::npos);
    }
    CPPUNIT_ASSERT_EQUAL(int64_t(2000),
                         *cursors.cursor_for_node(node_id));
}

void
ClientQslSubscribeSuite::testResubmitStateReportedAndCleared()
{
    const TempConfigHome home;
    const std::string qso_id = seed_matching_qso(home.path());
    const TempConfigFile cfg(network_config(
        5, 3, kStandardSalt2026,
        R"({"qslCursorSkewSec": 100, "subscribe": ["K1ABC"]})"));
    const std::string node_id = "N_advisnode1";
    const P384KeyPair node_key = P384KeyPair::generate();

    // Run 1: rev 0 QSL with a revision_conflict advisory marks the linked QSO
    // as needing revision 1 and the command reports it.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        QslFrameSpec frame;
        frame.body = make_qsl_body("2026-04-10", 0);
        frame.updated_at = 1000;
        frame.advisories = {
            make_advisory("revision_conflict", "K1ABC", 0)};
        spec.frames = {frame};
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::cref(node_id),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.out,
            r.out.find("needs revision 1") != std::string::npos);
        CPPUNIT_ASSERT_MESSAGE(r.out,
            r.out.find("1 QSO record(s) need a new revision")
                != std::string::npos);
    }
    dqvn::QsoRecordStore qso_store(qsos_root(home.path()).string());
    std::optional<dqvn::QsoRecord> qso = qso_store.load(qso_id);
    CPPUNIT_ASSERT(qso.has_value());
    CPPUNIT_ASSERT(qso->revisionNeeded.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(1), *qso->revisionNeeded);

    // Run 2: a higher-revision QSL clears the state.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        QslFrameSpec frame;
        frame.body = make_qsl_body("2026-04-10", 1);
        frame.updated_at = 2000;
        spec.frames = {frame};
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::cref(node_id),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("needs revision") == std::string::npos);
    }
    qso = qso_store.load(qso_id);
    CPPUNIT_ASSERT(qso.has_value());
    CPPUNIT_ASSERT(!qso->revisionNeeded.has_value());
    bool old_superseded = false;
    bool new_current = false;
    const std::string old_id =
        dqvn::qsl_record_id(make_qsl_body("2026-04-10", 0)).hex;
    const std::string new_id =
        dqvn::qsl_record_id(make_qsl_body("2026-04-10", 1)).hex;
    for (const dqvn::QslRef& ref : qso->qslRefs) {
        if (ref.qslRecordId == old_id)
            old_superseded = ref.superseded;
        if (ref.qslRecordId == new_id)
            new_current = !ref.superseded;
    }
    CPPUNIT_ASSERT(old_superseded);
    CPPUNIT_ASSERT(new_current);
}

void
ClientQslSubscribeSuite::testFailureReportingDistinctFromNoNew()
{
    const TempConfigHome home;
    const TempConfigFile cfg(network_config(
        5, 3, kStandardSalt2026,
        R"({"subscribe": ["K1ABC", "W2DEF"]})"));
    const P384KeyPair node_key = P384KeyPair::generate();

    // Connection failure: no peers.
    {
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("no new QSLs") == std::string::npos);
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("no peer in the cache") != std::string::npos);
    }

    // No response: the node accepts the request but stays silent past the
    // response timeout.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        spec.send_response = false;
        spec.hold_ms = 400;
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::string("N_silent1"),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r = run_subscribe(
            home.path(), subscribe_args(cfg.path()), 50, 80);
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("timed out waiting for subscribeResp_v1")
                != std::string::npos);
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("no new QSLs") == std::string::npos);
    }

    // Disconnect before the response is a subscription failure, not no-new.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        spec.close_before_response = true;
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::string("N_closenode1"),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("connection ended before subscribeResp_v1")
                != std::string::npos);
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("no new QSLs") == std::string::npos);
    }

    // A partial subscription response is a failure, distinct from no-new.
    {
        dqvn_test::TcpListener listener(AF_INET);
        seed_loopback_peer(home.path(), listener.port());
        SubscribeServerSpec spec;
        spec.confirm_all = false;
        ServerCapture capture;
        ThreadJoiner server(std::thread(
            serve_subscription, std::ref(listener), std::string("N_partial1"),
            listener.port(), std::cref(node_key), spec, &capture));
        const CommandResult r =
            run_subscribe(home.path(), subscribe_args(cfg.path()));
        server.join();
        CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("not fully confirmed") != std::string::npos);
        CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
            r.out.find("no new QSLs") == std::string::npos);
    }
}

void
ClientQslSubscribeSuite::testNoPatternsFails()
{
    const TempConfigHome home;
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const CommandResult r =
        run_subscribe(home.path(), subscribe_args(cfg.path()));
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE(r.out + r.err,
        r.out.find("no subscription patterns configured") != std::string::npos);
}
