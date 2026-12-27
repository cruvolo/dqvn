// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// End-to-end M6 crash matrix (T63, gh issue #103): a real node is stopped
// with the durable state left at each boundary between the submission write,
// QSL persistence, ledger append, publication and restart, then reopened from
// disk.  The states are constructed by removing the artifacts that had not
// reached disk before the simulated crash, and the final stage uses an abrupt
// force_terminate to check the published state across a hard crash.

#include "test_qsl_e2e_common.h"

#include <Message.h>
#include <Platform.h>
#include <Qsl.h>
#include <QslRecordStore.h>
#include <crypto/Ed25519KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

using namespace dqvn_e2e_test;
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

std::size_t
count_occurrences(const std::string& haystack, const std::string& needle)
{
    std::size_t count = 0;
    for (std::size_t pos = haystack.find(needle); pos != std::string::npos;
         pos = haystack.find(needle, pos + needle.size()))
        ++count;
    return count;
}

std::string
node_qsls_dir(const std::string& home)
{
    return home + "/qsls";
}

std::string
node_qsl_state_dir(const std::string& home)
{
    return home + "/qsl-state";
}

struct RecordState
{
    std::size_t expected_signers = 1;
    bool expect_local = true;
    bool expect_published = false;

    bool operator()(const std::vector<dqvn::QslRecord>& records) const
    {
        if (records.size() != 1)
            return false;
        const dqvn::QslRecord& record = records[0];
        if (record.signedBy.size() != expected_signers)
            return false;
        bool local = false;
        bool published = false;
        for (const dqvn::QslSignedByEntry& entry : record.signedBy) {
            if (entry.local)
                local = true;
            if (entry.published)
                published = true;
        }
        if (expect_local && !local)
            return false;
        return published == expect_published;
    }
};

ClientQso
make_qso(const std::string& mycall,
         const std::string& theircall,
         const nlohmann::json& awards)
{
    ClientQso qso;
    qso.mycall = mycall;
    qso.theircall = theircall;
    qso.band = "80m";
    qso.mode = "SSB";
    qso.awards = awards;
    return qso;
}

void
assert_single_qsl_record(const std::vector<dqvn::QslRecord>& records,
                         const std::string& node_id,
                         const Ed25519KeyPair& node_key,
                         const std::string& expected_qsl_id,
                         bool expected_published)
{
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), records.size());
    const dqvn::QslRecord& record = records[0];
    CPPUNIT_ASSERT_EQUAL(expected_qsl_id, record.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(node_id, record.signedBy[0].nodeId);
    CPPUNIT_ASSERT(record.signedBy[0].local);
    CPPUNIT_ASSERT_EQUAL(expected_published, record.signedBy[0].published);
    CPPUNIT_ASSERT_EQUAL(node_key.fingerprint_wire(),
                         record.signedBy[0].nodePublicKeyFingerprint);
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(
        record.rawQsl, node_key, record.signedBy[0].signature));
}

void
remove_required(const std::string& path)
{
    std::error_code ec;
    fs::remove_all(path, ec);
    CPPUNIT_ASSERT_MESSAGE("cannot remove " + path + ": " + ec.message(), !ec);
    CPPUNIT_ASSERT_MESSAGE("still present after removal: " + path,
                           !fs::exists(path, ec));
    CPPUNIT_ASSERT_MESSAGE("cannot check removal of " + path + ": " + ec.message(),
                           !ec);
}

void
assert_no_qsl_broadcast(TcpClient& peer,
                        NodeProcess& proc,
                        const std::string& node_id,
                        const std::string& peer_id,
                        const std::shared_ptr<Ed25519KeyPair>& peer_key,
                        std::size_t expected_publisher_logs)
{
    dqvn::ComponentState state(peer_id);
    state.set_keypair(peer_key);
    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 1;
    dqvn::Message message(std::move(ping), state, node_id);
    peer.send_all(message.serialize());

    bool saw_pong = false;
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(5000);
    while (std::chrono::steady_clock::now() < deadline) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0)
            break;
        const std::optional<std::string> line =
            peer.try_recv_line(static_cast<int>(remaining));
        if (!line)
            break;
        const nlohmann::json header = nlohmann::json::parse(*line);
        const std::string type = header.value("msgType", std::string());
        if (type == "qsl_v1")
            CPPUNIT_FAIL("unexpected qsl_v1 broadcast before pong: " + *line);
        if (type == "pong_v1") {
            saw_pong = true;
            break;
        }
    }
    CPPUNIT_ASSERT_MESSAGE(
        "node did not answer ping after peer establishment",
        saw_pong);
    const std::string output = proc.out() + proc.err();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "unexpected QslPublisher send log after recovery: " + output,
        expected_publisher_logs,
        count_occurrences(output, "QslPublisher: sent qsl_v1"));
}

} // namespace

class QslCrashEndToEndSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslCrashEndToEndSuite);
    CPPUNIT_TEST(testCrashMatrixAcrossPersistenceStages);
    CPPUNIT_TEST_SUITE_END();

public:
    void testCrashMatrixAcrossPersistenceStages();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslCrashEndToEndSuite);

void
QslCrashEndToEndSuite::testCrashMatrixAcrossPersistenceStages()
{
    TempDir home_a("dqvn-e2e-crasha-");
    TempDir home_c1("dqvn-e2e-crashc1-");
    TempDir home_c2("dqvn-e2e-crashc2-");
    const std::string path_a = home_a.path().string();
    const std::string path_c1 = home_c1.path().string();
    const std::string path_c2 = home_c2.path().string();
    const std::string node_id = "N_e2ecrash";
    const auto node_key = generate_key();
    const auto peer_key = generate_key();
    const std::string peer_id = "N_e2ecrashpeer";
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const std::string cfg_a = write_node_config(path_a, node_id, node_key, port_a);
    const std::string cfg_c1 = write_client_config(path_c1);
    const std::string cfg_c2 = write_client_config(path_c2);
    write_peer_cache(path_c1, port_a);
    write_peer_cache(path_c2, port_a);
    const std::string expected_qsl_id =
        dqvn::qsl_record_id(make_qsl_body("K1ABC", "W2DEF", "2026-04-10")).hex;

    // Stage 1: submissions, QSL record and ledger persist, but no node peer
    // exists yet, so the notice is still unpublished.  This is the state
    // after the QSL/ledger writes and before publication.
    std::string qsl_record_id;
    {
        NodeProcess proc = start_node(path_a, cfg_a, port_a);
        const CommandResult r1 = run_submission(
            path_c1, cfg_c1, make_qso("K1ABC", "W2DEF", {{"usState", "CT"}}));
        CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r1), 0, r1.exit_code);
        const CommandResult r2 = run_submission(
            path_c2, cfg_c2, make_qso("W2DEF", "K1ABC", {{"usState", "NY"}}));
        CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r2), 0, r2.exit_code);
        std::vector<dqvn::QslRecord> records;
        CPPUNIT_ASSERT_MESSAGE(
            proc.err(),
            wait_for_qsls(node_qsls_dir(path_a),
                          RecordState{1, true, false}, 15000, &records));
        assert_single_qsl_record(records, node_id, *node_key, expected_qsl_id,
                                 false);
        qsl_record_id = records[0].qslRecordId;
        CPPUNIT_ASSERT(wait_for_ledger_results(
            node_qsl_state_dir(path_a), "qsl", 1, 5000));
        proc.stop(2000);
    }

    // Stage 2: crash between QSL persistence and the ledger append.  The QSL
    // record is durable but unpublished and the ledger is gone.  Startup
    // reconciliation rebuilds the production result and the queued notice is
    // sent once when a peer connects.
    remove_required(node_qsl_state_dir(path_a));
    {
        NodeProcess proc = start_node(path_a, cfg_a, port_a);
        TcpClient peer(AF_INET, port_a);
        const std::string joined_id =
            join_raw_node_peer(peer, proc, peer_id, peer_key);
        CPPUNIT_ASSERT_EQUAL(node_id, joined_id);
        const std::optional<std::string> frame =
            wait_for_qsl_v1_frame(peer, 8000);
        CPPUNIT_ASSERT_MESSAGE(proc.err(), frame.has_value());
        const nlohmann::json payload = decode_frame_payload_json(*frame);
        CPPUNIT_ASSERT_EQUAL(
            expected_qsl_id,
            dqvn::qsl_record_id(dqvn::QslBody::from_json(payload.at("qsl")))
                .hex);
        std::vector<dqvn::QslRecord> records;
        CPPUNIT_ASSERT_MESSAGE(
            proc.err(),
            wait_for_qsls(node_qsls_dir(path_a),
                          RecordState{1, true, true}, 5000, &records));
        assert_single_qsl_record(records, node_id, *node_key, expected_qsl_id,
                                 true);
        CPPUNIT_ASSERT(wait_for_ledger_results(
            node_qsl_state_dir(path_a), "qsl", 1, 5000));
        assert_no_qsl_broadcast(peer, proc, node_id, peer_id, peer_key, 1);
        peer.close();
        proc.stop(2000);
    }

    // Stage 3: published record with a lost ledger.  Startup reconciliation
    // records the production result but does not duplicate the signature or
    // broadcast the notice again.
    remove_required(node_qsl_state_dir(path_a));
    {
        NodeProcess proc = start_node(path_a, cfg_a, port_a);
        TcpClient peer(AF_INET, port_a);
        const std::string joined_id =
            join_raw_node_peer(peer, proc, peer_id, peer_key);
        CPPUNIT_ASSERT_EQUAL(node_id, joined_id);
        assert_no_qsl_broadcast(peer, proc, node_id, peer_id, peer_key, 0);
        CPPUNIT_ASSERT(wait_for_ledger_results(
            node_qsl_state_dir(path_a), "qsl", 1, 5000));
        const std::vector<dqvn::QslRecord> records =
            scan_qsls(node_qsls_dir(path_a));
        assert_single_qsl_record(records, node_id, *node_key, qsl_record_id,
                                 true);
        peer.close();
        proc.stop(2000);
    }

    // Stage 4: crash after the submission write but before the QSL was
    // persisted or the ledger appended.  Removing both regenerated artifacts
    // leaves the submissions; startup reconciliation rebuilds the QSL and
    // records the production result, and the unpublished notice is sent once
    // a peer connects.  A hard kill follows publication.
    remove_required(node_qsls_dir(path_a));
    remove_required(node_qsl_state_dir(path_a));
    {
        NodeProcess proc = start_node(path_a, cfg_a, port_a);
        TcpClient peer(AF_INET, port_a);
        const std::string joined_id =
            join_raw_node_peer(peer, proc, peer_id, peer_key);
        CPPUNIT_ASSERT_EQUAL(node_id, joined_id);
        const std::optional<std::string> frame =
            wait_for_qsl_v1_frame(peer, 8000);
        CPPUNIT_ASSERT_MESSAGE(proc.err(), frame.has_value());
        const nlohmann::json payload = decode_frame_payload_json(*frame);
        CPPUNIT_ASSERT_EQUAL(
            expected_qsl_id,
            dqvn::qsl_record_id(dqvn::QslBody::from_json(payload.at("qsl")))
                .hex);
        std::vector<dqvn::QslRecord> records;
        CPPUNIT_ASSERT_MESSAGE(
            proc.err(),
            wait_for_qsls(node_qsls_dir(path_a),
                          RecordState{1, true, true}, 5000, &records));
        assert_single_qsl_record(records, node_id, *node_key, expected_qsl_id,
                                 true);
        CPPUNIT_ASSERT(wait_for_ledger_results(
            node_qsl_state_dir(path_a), "qsl", 1, 5000));
        peer.close();

        long pid = proc.pid();
        CPPUNIT_ASSERT(dqvn::Platform::instance().force_terminate(pid));
        CPPUNIT_ASSERT_EQUAL(137, proc.wait_exit(5000));
        CPPUNIT_ASSERT_MESSAGE("the force-terminated node is still running",
                               !proc.running());
    }

    // Stage 5: restart after the abrupt crash that followed publication.  The
    // published marker survives, so the notice is not sent again and the
    // signature is not duplicated.
    {
        NodeProcess proc = start_node(path_a, cfg_a, port_a);
        TcpClient peer(AF_INET, port_a);
        const std::string joined_id =
            join_raw_node_peer(peer, proc, peer_id, peer_key);
        CPPUNIT_ASSERT_EQUAL(node_id, joined_id);
        assert_no_qsl_broadcast(peer, proc, node_id, peer_id, peer_key, 0);
        const std::vector<dqvn::QslRecord> records =
            scan_qsls(node_qsls_dir(path_a));
        assert_single_qsl_record(records, node_id, *node_key, qsl_record_id,
                                 true);
        peer.close();
        proc.stop(2000);
    }
}
