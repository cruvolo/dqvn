// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// End-to-end M6 revision conflict, advisory and supersession test (T63, gh
// issue #103).  Two clients with the same callsign signing key submit
// conflicting revision 0 award data to two disconnected nodes; the nodes then
// connect and sync, so both hold the conflict.  The opposite side arrives
// later, both nodes select the greater-issuedAt entry with a signed advisory,
// an offline subscribed client catches the advisory and marks its local QSO as
// needing a revision, and a strictly higher revision submission produces a
// superseding QSL that clears the advisory state.

#include "test_qsl_e2e_common.h"

#include <Qsl.h>
#include <QslRecordStore.h>
#include <QsoRecordStore.h>
#include <crypto/Ed25519KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <string>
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

std::string
node_submissions_dir(const std::string& home)
{
    return home + "/submissions";
}

std::set<std::string>
record_signer_ids(const dqvn::QslRecord& record)
{
    std::set<std::string> ids;
    for (const dqvn::QslSignedByEntry& entry : record.signedBy)
        ids.insert(entry.nodeId);
    return ids;
}

std::set<std::string>
advisory_signer_ids(const dqvn::QslAdvisoryRecord& advisory)
{
    std::set<std::string> ids;
    for (const dqvn::QslSignedByEntry& entry : advisory.signedBy)
        ids.insert(entry.nodeId);
    return ids;
}

struct ConflictMerged
{
    std::string node_id_a;
    std::string node_id_b;

    bool operator()(const std::vector<dqvn::QslRecord>& records) const
    {
        for (const dqvn::QslRecord& record : records) {
            if (record.qsl.call1.awards.value("usState", std::string()) != "MA")
                continue;
            if (record.signedBy.size() != 2 || record.advisories.size() != 1)
                continue;
            if (record.advisories[0].signedBy.size() != 2)
                continue;
            const std::set<std::string> expected = {node_id_a, node_id_b};
            if (record_signer_ids(record) != expected)
                continue;
            if (advisory_signer_ids(record.advisories[0]) != expected)
                continue;
            return true;
        }
        return false;
    }
};

struct RevisionOneMerged
{
    std::string node_id_a;
    std::string node_id_b;

    bool operator()(const std::vector<dqvn::QslRecord>& records) const
    {
        for (const dqvn::QslRecord& record : records) {
            if (record.qsl.call1.revision != 1)
                continue;
            if (record.qsl.call1.awards.value("usState", std::string()) != "MA")
                continue;
            if (!record.advisories.empty() || record.signedBy.size() != 2)
                continue;
            const std::set<std::string> expected = {node_id_a, node_id_b};
            if (record_signer_ids(record) != expected)
                continue;
            return true;
        }
        return false;
    }
};

const dqvn::QslRecord*
find_by_id(const std::vector<dqvn::QslRecord>& records,
           const std::string& qsl_record_id)
{
    for (const dqvn::QslRecord& record : records) {
        if (record.qslRecordId == qsl_record_id)
            return &record;
    }
    return nullptr;
}

const dqvn::QslRecord*
find_revision(const std::vector<dqvn::QslRecord>& records, int64_t revision)
{
    for (const dqvn::QslRecord& record : records) {
        if (record.qsl.call1.revision == revision)
            return &record;
    }
    return nullptr;
}

bool
wait_for_client_buckets_synced(const std::string& client_home,
                               const std::vector<std::string>& node_homes,
                               std::size_t want,
                               int timeout_ms)
{
    dqvn::QsoRecordStore store(client_qsos_dir(client_home));
    const std::vector<dqvn::QsoRecord> records = store.list();
    if (records.empty())
        return false;
    for (const dqvn::SubmissionBucket& bucket : records[0].buckets) {
        for (const std::string& home : node_homes) {
            if (!wait_for_bucket_entries(node_submissions_dir(home),
                                         bucket.matchHash, want, timeout_ms))
                return false;
        }
    }
    return true;
}

void
assert_qsl_and_advisory_signatures(
    const dqvn::QslRecord& record,
    const std::map<std::string, std::shared_ptr<Ed25519KeyPair>>& keys)
{
    std::set<std::string> tuples;
    for (const dqvn::QslSignedByEntry& entry : record.signedBy) {
        const std::string tuple = entry.nodeId + "|"
            + entry.nodePublicKeyFingerprint + "|" + entry.signature;
        CPPUNIT_ASSERT_MESSAGE("duplicate QSL signer tuple",
                               tuples.insert(tuple).second);
        const auto found = keys.find(entry.nodeId);
        CPPUNIT_ASSERT(found != keys.end());
        CPPUNIT_ASSERT_EQUAL(found->second->fingerprint_wire(),
                             entry.nodePublicKeyFingerprint);
        CPPUNIT_ASSERT(dqvn::verify_qsl_signature(record.rawQsl, *found->second,
                                                   entry.signature));
    }
    const std::string wire_id = dqvn::qsl_record_id(record.qsl).wire;
    for (const dqvn::QslAdvisoryRecord& advisory_record : record.advisories) {
        std::set<std::string> advisory_tuples;
        for (const dqvn::QslSignedByEntry& entry : advisory_record.signedBy) {
            const std::string tuple = entry.nodeId + "|"
                + entry.nodePublicKeyFingerprint + "|" + entry.signature;
            CPPUNIT_ASSERT_MESSAGE("duplicate advisory signer tuple",
                                   advisory_tuples.insert(tuple).second);
            const auto found = keys.find(entry.nodeId);
            CPPUNIT_ASSERT(found != keys.end());
            CPPUNIT_ASSERT_EQUAL(found->second->fingerprint_wire(),
                                 entry.nodePublicKeyFingerprint);
            CPPUNIT_ASSERT(dqvn::verify_advisory_signature(
                wire_id, advisory_record.advisory, *found->second,
                entry.signature));
        }
    }
}

} // namespace

class QslConflictEndToEndSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslConflictEndToEndSuite);
    CPPUNIT_TEST(testRevisionConflictAdvisoryAndSupersession);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRevisionConflictAdvisoryAndSupersession();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslConflictEndToEndSuite);

void
QslConflictEndToEndSuite::testRevisionConflictAdvisoryAndSupersession()
{
    TempDir home_a("dqvn-e2e-cnodea-");
    TempDir home_b("dqvn-e2e-cnodeb-");
    TempDir home_k1a("dqvn-e2e-ck1a-");
    TempDir home_k1b("dqvn-e2e-ck1b-");
    TempDir home_w2("dqvn-e2e-cw2-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string path_k1a = home_k1a.path().string();
    const std::string path_k1b = home_k1b.path().string();
    const std::string path_w2 = home_w2.path().string();
    const std::string id_a = "N_e2eca";
    const std::string id_b = "N_e2ecb";
    const auto node_key_a = generate_key();
    const auto node_key_b = generate_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const uint16_t port_b = dqvn_node_test::pick_free_port();

    const std::string cfg_a = write_node_config(path_a, id_a, node_key_a, port_a);
    const std::string cfg_b = write_node_config(path_b, id_b, node_key_b, port_b);
    const std::string cfg_k1a = write_client_config(path_k1a);
    const std::string cfg_k1b = write_client_config(
        path_k1b, {{"subscribe", nlohmann::json::array({"K1ABC"})}});
    const std::string cfg_w2 = write_client_config(path_w2);
    write_peer_cache(path_k1a, port_a);
    write_peer_cache(path_k1b, port_b);
    write_peer_cache(path_w2, port_a);

    // Both K1ABC stations sign with the same callsign key; only their award
    // data differs, so they produce distinct entries at the same revision and
    // fingerprint.
    const Ed25519KeyPair k1_key = Ed25519KeyPair::generate();
    seed_callsign_key(path_k1a, "K1ABC", k1_key);
    seed_callsign_key(path_k1b, "K1ABC", k1_key);

    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);

    ClientQso k1_ct;
    k1_ct.mycall = "K1ABC";
    k1_ct.theircall = "W2DEF";
    k1_ct.awards = {{"usState", "CT"}};
    ClientQso k1_ma = k1_ct;
    k1_ma.awards = {{"usState", "MA"}};
    ClientQso w2_ny;
    w2_ny.mycall = "W2DEF";
    w2_ny.theircall = "K1ABC";
    w2_ny.awards = {{"usState", "NY"}};

    const CommandResult r_ct = run_submission(path_k1a, cfg_k1a, k1_ct);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r_ct), 0, r_ct.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined(r_ct),
                           contains(joined(r_ct), "submission: ACK from"));
    // Make the second revision 0 entry's frame issuedAt strictly later; the
    // conflict ranking prefers the stored greatest issuedAt.
    dqvn_test::sleep_ms(1100);
    const CommandResult r_ma = run_submission(path_k1b, cfg_k1b, k1_ma);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r_ma), 0, r_ma.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined(r_ma),
                           contains(joined(r_ma), "submission: ACK from"));

    // Connect the nodes only after each holds its own conflicting entry, so
    // the entries arrive through sync rather than the local submission path.
    proc_b.stop(2000);
    write_peer_cache(path_b, port_a);
    NodeProcess proc_b2 = start_node(path_b, cfg_b, port_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_b2.err(),
        proc_b2.wait_for_output("(id=" + id_a + ")", 10000));
    const std::vector<std::string> node_homes = {path_a, path_b};
    CPPUNIT_ASSERT_MESSAGE(proc_a.err(),
                           wait_for_client_buckets_synced(path_k1a, node_homes,
                                                          2, 15000));

    const CommandResult r_w2 = run_submission(path_w2, cfg_w2, w2_ny);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r_w2), 0, r_w2.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined(r_w2),
                           contains(joined(r_w2), "submission: ACK from"));

    const ConflictMerged conflict_predicate{id_a, id_b};
    std::vector<dqvn::QslRecord> records_a;
    std::vector<dqvn::QslRecord> records_b;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_qsls(node_qsls_dir(path_a), conflict_predicate, 15000,
                      &records_a));
    CPPUNIT_ASSERT_MESSAGE(
        proc_b2.err(),
        wait_for_qsls(node_qsls_dir(path_b), conflict_predicate, 15000,
                      &records_b));

    const dqvn::QslRecord* conflict_a =
        find_revision(records_a, 0);
    const dqvn::QslRecord* conflict_b =
        find_revision(records_b, 0);
    CPPUNIT_ASSERT(conflict_a != nullptr);
    CPPUNIT_ASSERT(conflict_b != nullptr);
    CPPUNIT_ASSERT_EQUAL(conflict_a->qslRecordId, conflict_b->qslRecordId);
    CPPUNIT_ASSERT_EQUAL(std::string("MA"),
                         conflict_a->qsl.call1.awards.at("usState")
                             .get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NY"),
                         conflict_a->qsl.call2.awards.at("usState")
                             .get<std::string>());
    CPPUNIT_ASSERT_EQUAL(int64_t(0), conflict_a->qsl.call1.revision);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), conflict_a->qsl.call2.revision);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         conflict_a->advisories.size());
    const dqvn::QslAdvisoryRecord& advisory = conflict_a->advisories[0];
    CPPUNIT_ASSERT_EQUAL(std::string("revision_conflict"),
                         advisory.advisory.reason);
    CPPUNIT_ASSERT((std::vector<std::string>{"K1ABC"}) == (advisory.advisory.resubmit));
    CPPUNIT_ASSERT((std::vector<int64_t>{0}) == (advisory.advisory.revision));
    CPPUNIT_ASSERT((std::set<std::string>{id_a, id_b}) == (record_signer_ids(*conflict_a)));
    CPPUNIT_ASSERT((std::set<std::string>{id_a, id_b}) == (advisory_signer_ids(advisory)));

    const std::map<std::string, std::shared_ptr<Ed25519KeyPair>> node_keys = {
        {id_a, node_key_a}, {id_b, node_key_b}};
    assert_qsl_and_advisory_signatures(*conflict_a, node_keys);
    assert_qsl_and_advisory_signatures(*conflict_b, node_keys);

    // K1ABC's client catches up from node A: the advisory marks its linked QSO
    // as needing revision 1.
    write_peer_cache(path_k1b, port_a);
    const CommandResult r_catch = run_subscribe(
        path_k1b, cfg_k1b, {{"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS", "1000"}});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r_catch), 0, r_catch.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined(r_catch),
                           contains(joined(r_catch), "stored updates for"));
    CPPUNIT_ASSERT_MESSAGE(joined(r_catch),
                           contains(joined(r_catch), "needs revision 1"));

    dqvn::QsoRecordStore k1_qso_store(client_qsos_dir(path_k1b));
    const std::vector<dqvn::QsoRecord> k1_qsos = k1_qso_store.list();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), k1_qsos.size());
    const std::string k1_qso_id = k1_qsos[0].qsoRecordId;
    CPPUNIT_ASSERT(k1_qsos[0].revisionNeeded.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(1), *k1_qsos[0].revisionNeeded);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         k1_qsos[0].qslRefs.size());
    CPPUNIT_ASSERT_EQUAL(conflict_a->qslRecordId,
                         k1_qsos[0].qslRefs[0].qslRecordId);
    CPPUNIT_ASSERT(!k1_qsos[0].qslRefs[0].superseded);

    const std::vector<dqvn::QslRecord> client_qsls =
        scan_qsls(client_qsls_dir(path_k1b));
    const dqvn::QslRecord* client_conflict =
        find_by_id(client_qsls, conflict_a->qslRecordId);
    CPPUNIT_ASSERT(client_conflict != nullptr);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         client_conflict->signedBy.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         client_conflict->advisories.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         client_conflict->advisories[0].signedBy.size());
    assert_qsl_and_advisory_signatures(*client_conflict, node_keys);

    // Send an unambiguous revision 1 from the K1ABC station over real TCP.
    // The callsign signing key is already known to both nodes.
    TcpClient raw_client(AF_INET, port_a);
    join_raw_client(raw_client, proc_a);
    dqvn::ComponentState raw_sender(dqvn_node_test::kTestClientId);
    raw_sender.set_keypair(dqvn_node_test::test_keypair());
    const std::vector<std::string> rev1_frames = make_submission_wire_frames(
        raw_sender, k1_ma, k1_key, 1);
    for (const std::string& frame : rev1_frames)
        raw_client.send_all(frame);

    const RevisionOneMerged rev1_predicate{id_a, id_b};
    std::vector<dqvn::QslRecord> records_a_after;
    std::vector<dqvn::QslRecord> records_b_after;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_qsls(node_qsls_dir(path_a), rev1_predicate, 15000,
                      &records_a_after));
    CPPUNIT_ASSERT_MESSAGE(
        proc_b2.err(),
        wait_for_qsls(node_qsls_dir(path_b), rev1_predicate, 15000,
                      &records_b_after));
    raw_client.close();

    const dqvn::QslRecord* rev1_a = find_revision(records_a_after, 1);
    const dqvn::QslRecord* rev1_b = find_revision(records_b_after, 1);
    CPPUNIT_ASSERT(rev1_a != nullptr);
    CPPUNIT_ASSERT(rev1_b != nullptr);
    CPPUNIT_ASSERT_EQUAL(rev1_a->qslRecordId, rev1_b->qslRecordId);
    CPPUNIT_ASSERT(rev1_a->qslRecordId != conflict_a->qslRecordId);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), rev1_a->qsl.call2.revision);
    CPPUNIT_ASSERT_EQUAL(std::string("NY"),
                         rev1_a->qsl.call2.awards.at("usState")
                             .get<std::string>());
    CPPUNIT_ASSERT(rev1_a->advisories.empty());
    CPPUNIT_ASSERT((std::set<std::string>{id_a, id_b}) == (record_signer_ids(*rev1_a)));
    assert_qsl_and_advisory_signatures(*rev1_a, node_keys);
    // The older conflicting QSL remains stored for audit.
    CPPUNIT_ASSERT(find_by_id(records_a_after, conflict_a->qslRecordId)
                   != nullptr);
    CPPUNIT_ASSERT(find_by_id(records_b_after, conflict_a->qslRecordId)
                   != nullptr);

    // The client catches up again: the revision 1 QSL supersedes its link
    // and clears the revision-needed state, while the old QSL remains stored.
    const CommandResult r_after = run_subscribe(
        path_k1b, cfg_k1b, {{"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS", "1000"}});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined(r_after), 0, r_after.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined(r_after),
                           contains(joined(r_after), "stored updates for"));

    const std::vector<dqvn::QslRecord> client_after =
        scan_qsls(client_qsls_dir(path_k1b));
    CPPUNIT_ASSERT(find_by_id(client_after, conflict_a->qslRecordId)
                   != nullptr);
    const dqvn::QslRecord* client_rev1 =
        find_by_id(client_after, rev1_a->qslRecordId);
    CPPUNIT_ASSERT(client_rev1 != nullptr);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         client_rev1->signedBy.size());
    CPPUNIT_ASSERT(client_rev1->advisories.empty());
    assert_qsl_and_advisory_signatures(*client_rev1, node_keys);

    const std::optional<dqvn::QsoRecord> k1_qso = k1_qso_store.load(k1_qso_id);
    CPPUNIT_ASSERT(k1_qso.has_value());
    CPPUNIT_ASSERT(!k1_qso->revisionNeeded.has_value());
    bool old_superseded = false;
    bool rev1_current = false;
    for (const dqvn::QslRef& ref : k1_qso->qslRefs) {
        if (ref.qslRecordId == conflict_a->qslRecordId)
            old_superseded = ref.superseded;
        if (ref.qslRecordId == rev1_a->qslRecordId)
            rev1_current = !ref.superseded;
    }
    CPPUNIT_ASSERT(old_superseded);
    CPPUNIT_ASSERT(rev1_current);

    proc_b2.stop(2000);
    proc_a.stop(2000);
}
