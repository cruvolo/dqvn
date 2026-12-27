// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// End-to-end M6 import regeneration tests (T63 follow-up, gh issue #114): a
// new node imports another node's exported submission store and generates its
// own QSL signature from the imported records, without copying any QSL record
// or ledger state.  Positive and negative cases run real node, client and
// store tool binaries over loopback TCP with randomized ports and temporary
// paths.

#include "test_qsl_e2e_common.h"

#include <Base64.h>
#include <Bytes.h>
#include <ComponentState.h>
#include <Message.h>
#include <Qsl.h>
#include <QslRecordStore.h>
#include <QsoRecordStore.h>
#include <crypto/AesGcm.h>
#include <crypto/Ed25519KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

using namespace dqvn_e2e_test;
using dqvn_node_test::contains;
using dqvn_test::TempDir;

namespace
{

namespace fs = std::filesystem;

using Ed25519KeyPair = dqvn::crypto::Ed25519KeyPair;

std::shared_ptr<Ed25519KeyPair>
generate_node_key()
{
    return std::make_shared<Ed25519KeyPair>(Ed25519KeyPair::generate());
}

std::string
joined_output(const CommandResult& result)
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

std::string
node_qsl_state_dir(const std::string& home)
{
    return home + "/qsl-state";
}

std::size_t
count_occurrences(const std::string& haystack, const std::string& needle)
{
    if (needle.empty())
        return 0;
    std::size_t count = 0;
    for (std::size_t pos = haystack.find(needle); pos != std::string::npos;
         pos = haystack.find(needle, pos + needle.size())) {
        ++count;
    }
    return count;
}

bool
directory_is_empty(const std::string& path)
{
    std::error_code ec;
    const bool exists = fs::exists(path, ec);
    if (ec)
        throw std::runtime_error("cannot check " + path + ": " + ec.message());
    if (!exists)
        return true;
    const bool is_dir = fs::is_directory(path, ec);
    if (ec)
        throw std::runtime_error("cannot check " + path + ": " + ec.message());
    if (!is_dir)
        throw std::runtime_error(path + " is not a directory");
    fs::directory_iterator it(path, ec);
    if (ec)
        throw std::runtime_error("cannot read " + path + ": " + ec.message());
    return it == fs::directory_iterator();
}

struct PublishedSingleSigner
{
    std::string node_id;

    bool operator()(const std::vector<dqvn::QslRecord>& records) const
    {
        if (records.size() != 1)
            return false;
        const dqvn::QslRecord& record = records[0];
        if (record.signedBy.size() != 1)
            return false;
        const dqvn::QslSignedByEntry& signer = record.signedBy[0];
        return signer.nodeId == node_id && signer.local && signer.published;
    }
};

struct SignedByCount
{
    std::size_t count = 0;

    bool operator()(const std::vector<dqvn::QslRecord>& records) const
    {
        for (const dqvn::QslRecord& record : records) {
            if (record.signedBy.size() == count)
                return true;
        }
        return false;
    }
};

const dqvn::QslRecord&
single_record(const std::vector<dqvn::QslRecord>& records)
{
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), records.size());
    return records[0];
}

std::set<std::string>
signer_ids(const dqvn::QslRecord& record)
{
    std::set<std::string> ids;
    for (const dqvn::QslSignedByEntry& entry : record.signedBy)
        ids.insert(entry.nodeId);
    return ids;
}

void
assert_signer_set(const dqvn::QslRecord& record,
                  const std::set<std::string>& expected)
{
    CPPUNIT_ASSERT_EQUAL_MESSAGE("unexpected QSL signer count",
                                 expected.size(), record.signedBy.size());
    CPPUNIT_ASSERT_EQUAL_MESSAGE("duplicate QSL signer id",
                                 expected.size(), signer_ids(record).size());
    CPPUNIT_ASSERT((expected == signer_ids(record)));
}

void
assert_signatures_verify(const dqvn::QslRecord& record,
                         const std::map<std::string,
                                        std::shared_ptr<Ed25519KeyPair>>& keys)
{
    std::set<std::string> tuples;
    for (const dqvn::QslSignedByEntry& entry : record.signedBy) {
        const std::string tuple = entry.nodeId + "|"
            + entry.nodePublicKeyFingerprint + "|" + entry.signature;
        CPPUNIT_ASSERT_MESSAGE("duplicate QSL signer tuple for " + entry.nodeId,
                               tuples.insert(tuple).second);
        const auto found = keys.find(entry.nodeId);
        CPPUNIT_ASSERT_MESSAGE("unknown signer " + entry.nodeId,
                               found != keys.end());
        CPPUNIT_ASSERT_EQUAL(found->second->fingerprint_wire(),
                             entry.nodePublicKeyFingerprint);
        CPPUNIT_ASSERT_MESSAGE("QSL signature does not verify for "
                                   + entry.nodeId,
                               dqvn::verify_qsl_signature(record.rawQsl,
                                                          *found->second,
                                                          entry.signature));
    }
}

ClientQso
simple_qso(const std::string& mycall,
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

std::string
first_bucket_match_hash(const std::string& client_home)
{
    dqvn::QsoRecordStore store(client_qsos_dir(client_home));
    const std::vector<dqvn::QsoRecord> records = store.list();
    if (records.empty() || records[0].buckets.empty())
        throw std::runtime_error("client has no submission bucket");
    return records[0].buckets[0].matchHash;
}

void
assert_export_has_no_qsl_state(const std::string& export_path)
{
    const fs::path root(export_path);
    CPPUNIT_ASSERT_MESSAGE("export is missing its bucket directory",
                           fs::exists(root / "buckets"));
    CPPUNIT_ASSERT_MESSAGE("export is missing its checkpoint",
                           fs::exists(root / "meta.dqvn"));
    for (const char* name : {"qsls", "qsl-state"}) {
        std::error_code ec;
        const bool present = fs::exists(root / name, ec);
        CPPUNIT_ASSERT_MESSAGE(std::string("cannot check export for ") + name
                                   + ": " + ec.message(),
                               !ec);
        CPPUNIT_ASSERT_MESSAGE(std::string("export must not contain ") + name,
                               !present);
    }
}

void
assert_new_node_has_no_qsl_state(const std::string& home)
{
    CPPUNIT_ASSERT_MESSAGE("new node QSL store is not empty before start",
                           scan_qsls(node_qsls_dir(home)).empty());
    CPPUNIT_ASSERT_MESSAGE("new node ledger directory is not empty before start",
                           directory_is_empty(node_qsl_state_dir(home)));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                         ledger_result_count(node_qsl_state_dir(home), "qsl"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                         ledger_result_count(node_qsl_state_dir(home), "invalid"));
}

nlohmann::json
export_submission_store(const std::string& home,
                        const std::string& config_path,
                        const std::string& dest)
{
    const dqvn_node_test::CommandResult r = dqvn_node_test::run_remote(
        {"--config", config_path, "export", dest},
        {{"DQVN_CONFIG_HOME", home}});
    CPPUNIT_ASSERT_EQUAL_MESSAGE("export failed: " + r.err, 0, r.exit_code);
    return nlohmann::json::parse(r.out);
}

nlohmann::json
import_submission_store(const std::string& home,
                        const std::string& config_path,
                        const std::string& dest,
                        const std::string& source)
{
    const dqvn_node_test::CommandResult r = dqvn_node_test::run_store_tool(
        {"--config", config_path, "--root", dest, "import", source},
        {{"DQVN_CONFIG_HOME", home}});
    CPPUNIT_ASSERT_EQUAL_MESSAGE("import failed: " + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("import reported an error: " + r.err,
                           !contains(r.err, "error:"));
    return nlohmann::json::parse(r.out);
}

void
tamper_submission_ciphertext(nlohmann::json& submission)
{
    std::string payload = submission.at("payload").get<std::string>();
    const std::size_t first = payload.find(':');
    const std::size_t second = first == std::string::npos
        ? std::string::npos : payload.find(':', first + 1);
    if (first == std::string::npos || second == std::string::npos)
        throw std::runtime_error("submission payload is not iv:ciphertext:tag");
    const std::string iv = payload.substr(0, first);
    const std::string tag = payload.substr(second + 1);
    std::vector<uint8_t> ciphertext =
        dqvn::Base64::decode(payload.substr(first + 1, second - first - 1));
    if (ciphertext.empty())
        throw std::runtime_error("submission ciphertext is empty");
    ciphertext[0] ^= 0x01;
    submission["payload"] = iv + ":"
        + dqvn::Base64::encode_urlsafe(ciphertext) + ":" + tag;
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
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(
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
            CPPUNIT_FAIL("unexpected qsl_v1 broadcast after publication: " + *line);
        if (type == "pong_v1") {
            saw_pong = true;
            break;
        }
    }
    CPPUNIT_ASSERT_MESSAGE("node did not answer ping after peer establishment",
                           saw_pong);
    const std::string output = proc.out() + proc.err();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "unexpected QslPublisher send log count: " + output,
        expected_publisher_logs,
        count_occurrences(output, "QslPublisher: sent qsl_v1"));
}

} // namespace

class QslImportEndToEndSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslImportEndToEndSuite);
    CPPUNIT_TEST(testImportNewNodeRegeneratesQsl);
    CPPUNIT_TEST(testImportUnpairedSubmissionsProduceNoQsl);
    CPPUNIT_TEST(testImportInvalidPairProducesNoQsl);
    CPPUNIT_TEST_SUITE_END();

public:
    void testImportNewNodeRegeneratesQsl();
    void testImportUnpairedSubmissionsProduceNoQsl();
    void testImportInvalidPairProducesNoQsl();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslImportEndToEndSuite);

void
QslImportEndToEndSuite::testImportNewNodeRegeneratesQsl()
{
    TempDir home_a("dqvn-e2e-inodea-");
    TempDir home_b("dqvn-e2e-inodeb-");
    TempDir home_c1("dqvn-e2e-iclient1-");
    TempDir home_c2("dqvn-e2e-iclient2-");
    TempDir scratch("dqvn-e2e-import-export-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string path_c1 = home_c1.path().string();
    const std::string path_c2 = home_c2.path().string();
    const std::string id_a = "N_e2iimpa";
    const std::string id_b = "N_e2iimpb";
    const auto key_a = generate_node_key();
    const auto key_b = generate_node_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const uint16_t port_b = dqvn_node_test::pick_free_port();

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    const std::string cfg_b = write_node_config(path_b, id_b, key_b, port_b);
    const std::string cfg_c1 = write_client_config(path_c1);
    const std::string cfg_c2 = write_client_config(path_c2);
    write_peer_cache(path_c1, port_a);
    write_peer_cache(path_c2, port_a);

    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    // A raw node peer attached before the match lets node A publish its QSL
    // and mark it published, so it is not sent when node B later connects.
    const auto peer_key = generate_node_key();
    TcpClient peer(AF_INET, port_a);
    const std::string node_a_id =
        join_raw_node_peer(peer, proc_a, "N_e2iimppeer", peer_key);
    CPPUNIT_ASSERT_EQUAL(id_a, node_a_id);

    const CommandResult r1 = run_submission(
        path_c1, cfg_c1, simple_qso("K1ABC", "W2DEF", {{"usState", "CT"}}));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r1), 0, r1.exit_code);
    const CommandResult r2 = run_submission(
        path_c2, cfg_c2, simple_qso("W2DEF", "K1ABC", {{"usState", "NY"}}));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r2), 0, r2.exit_code);

    std::vector<dqvn::QslRecord> records_a;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_qsls(node_qsls_dir(path_a), PublishedSingleSigner{id_a},
                      15000, &records_a));
    const dqvn::QslRecord& rec_a = single_record(records_a);
    CPPUNIT_ASSERT_EQUAL(id_a, rec_a.signedBy[0].nodeId);
    CPPUNIT_ASSERT(rec_a.signedBy[0].local);
    CPPUNIT_ASSERT(rec_a.signedBy[0].published);
    assert_signer_set(rec_a, {id_a});
    assert_signatures_verify(rec_a, {{id_a, key_a}});

    const std::optional<std::string> published_frame =
        wait_for_qsl_v1_frame(peer, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc_a.err(), published_frame.has_value());
    const nlohmann::json published_payload =
        decode_frame_payload_json(*published_frame);
    const dqvn::QslBody published_body =
        dqvn::QslBody::from_json(published_payload.at("qsl"));
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId,
                         dqvn::qsl_record_id(published_body).hex);
    CPPUNIT_ASSERT_EQUAL(dqvn::qsl_record_id(published_body).wire,
                         published_payload.at("id").get<std::string>());
    peer.close();

    const std::string match_hash = first_bucket_match_hash(path_c1);
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_bucket_entries(node_submissions_dir(path_a), match_hash, 2,
                                5000));
    CPPUNIT_ASSERT(wait_for_ledger_results(
        node_qsl_state_dir(path_a), "qsl", 1, 5000));

    // Export node A's submission store while it runs.  Only submissions are
    // exported; A's QSL record and ledger stay in its own state directories.
    const std::string export_path = (scratch.path() / "export").string();
    const nlohmann::json exported =
        export_submission_store(path_a, cfg_a, export_path);
    CPPUNIT_ASSERT_EQUAL(true, exported.at("ok").get<bool>());
    CPPUNIT_ASSERT_EQUAL(std::string("active"),
                         exported.at("state").get<std::string>());
    assert_export_has_no_qsl_state(export_path);

    // Node B starts with fresh, empty submission, QSL and ledger roots.
    assert_new_node_has_no_qsl_state(path_b);
    const std::string b_submissions = node_submissions_dir(path_b);
    const nlohmann::json imported =
        import_submission_store(path_b, cfg_b, b_submissions, export_path);
    CPPUNIT_ASSERT_EQUAL(true, imported.at("ok").get<bool>());
    CPPUNIT_ASSERT_EQUAL(true, imported.at("clean").get<bool>());
    CPPUNIT_ASSERT_EQUAL(b_submissions,
                         imported.at("root").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(export_path,
                         imported.at("source").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6),
                         imported.at("records").get<std::uint64_t>());
    CPPUNIT_ASSERT_MESSAGE(
        "import did not place the paired entries in node B's store",
        wait_for_bucket_entries(b_submissions, match_hash, 2, 5000));
    assert_new_node_has_no_qsl_state(path_b);

    // Node B obtains the callsign signing keys from node A through the direct
    // key query path added for #113; no callsign key files or QSL state are
    // copied from A.
    write_peer_cache(path_b, port_a);
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        proc_b.wait_for_output("requesting key from " + id_a, 10000));
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        proc_a.wait_for_output("answered keyReq_v1", 10000));

    std::vector<dqvn::QslRecord> records_b;
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        wait_for_qsls(node_qsls_dir(path_b), PublishedSingleSigner{id_b},
                      15000, &records_b));
    const dqvn::QslRecord& rec_b = single_record(records_b);
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId, rec_b.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), rec_b.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(id_b, rec_b.signedBy[0].nodeId);
    CPPUNIT_ASSERT(rec_b.signedBy[0].local);
    CPPUNIT_ASSERT(rec_b.signedBy[0].published);
    CPPUNIT_ASSERT_EQUAL(key_b->fingerprint_wire(),
                         rec_b.signedBy[0].nodePublicKeyFingerprint);
    assert_signer_set(rec_b, {id_b});
    assert_signatures_verify(rec_b, {{id_b, key_b}});
    CPPUNIT_ASSERT(wait_for_ledger_results(
        node_qsl_state_dir(path_b), "qsl", 1, 5000));
    const std::vector<nlohmann::json> b_results =
        ledger_results(node_qsl_state_dir(path_b), "qsl");
    CPPUNIT_ASSERT(!b_results.empty());
    for (const nlohmann::json& result : b_results) {
        CPPUNIT_ASSERT_EQUAL(rec_b.qslRecordId,
                             result.value("qslId", std::string()));
    }

    // B published its own notice to A once, and A merged B's signature into
    // its record.  B still has only its own signature: A's QSL record and
    // ledger were never carried between the stores.
    std::vector<dqvn::QslRecord> records_a_merged;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_qsls(node_qsls_dir(path_a), SignedByCount{2}, 10000,
                      &records_a_merged));
    const dqvn::QslRecord& rec_a_merged = single_record(records_a_merged);
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId, rec_a_merged.qslRecordId);
    const std::map<std::string, std::shared_ptr<Ed25519KeyPair>> node_keys = {
        {id_a, key_a}, {id_b, key_b}};
    assert_signer_set(rec_a_merged, {id_a, id_b});
    assert_signatures_verify(rec_a_merged, node_keys);

    const std::string b_output = proc_b.out() + proc_b.err();
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "unexpected QslPublisher send log count: " + b_output,
        std::size_t(1),
        count_occurrences(b_output, "QslPublisher: sent qsl_v1"));
    CPPUNIT_ASSERT_MESSAGE(
        "node B did not log publication of the expected QSL id: " + b_output,
        contains(b_output, "QslPublisher: sent qsl_v1 " + rec_b.qslRecordId));

    // A raw peer attached after publication sees no further qsl_v1 frame, and
    // the publisher sends the notice only once.
    const auto extra_peer_key = generate_node_key();
    TcpClient extra_peer(AF_INET, port_b);
    const std::string b_text_before = proc_b.out() + proc_b.err();
    const std::size_t established_before =
        count_occurrences(b_text_before, "hello_wait -> established");
    const std::string node_b_id = join_raw_node_peer(
        extra_peer, proc_b, "N_e2iimppeer2", extra_peer_key, established_before);
    CPPUNIT_ASSERT_EQUAL(id_b, node_b_id);
    assert_no_qsl_broadcast(extra_peer, proc_b, id_b, "N_e2iimppeer2",
                            extra_peer_key, 1);
    extra_peer.close();

    proc_b.stop(2000);
    proc_a.stop(2000);
}

void
QslImportEndToEndSuite::testImportUnpairedSubmissionsProduceNoQsl()
{
    TempDir home_a("dqvn-e2e-inodea2-");
    TempDir home_b("dqvn-e2e-inodeb2-");
    TempDir home_c1("dqvn-e2e-iclient12-");
    TempDir home_c2("dqvn-e2e-iclient22-");
    TempDir scratch("dqvn-e2e-import-export2-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string path_c1 = home_c1.path().string();
    const std::string path_c2 = home_c2.path().string();
    const std::string id_a = "N_e2iunpa";
    const std::string id_b = "N_e2iunpb";
    const auto key_a = generate_node_key();
    const auto key_b = generate_node_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const uint16_t port_b = dqvn_node_test::pick_free_port();

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    const std::string cfg_b = write_node_config(path_b, id_b, key_b, port_b);
    const std::string cfg_c1 = write_client_config(path_c1);
    const std::string cfg_c2 = write_client_config(path_c2);
    write_peer_cache(path_c1, port_a);
    write_peer_cache(path_c2, port_a);

    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    const CommandResult r1 = run_submission(
        path_c1, cfg_c1, simple_qso("K1ABC", "W2DEF", {{"usState", "CT"}}));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r1), 0, r1.exit_code);
    ClientQso other = simple_qso("W2DEF", "K1ABC", {{"usState", "NY"}});
    other.band = "40m";
    const CommandResult r2 = run_submission(path_c2, cfg_c2, other);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r2), 0, r2.exit_code);

    const std::string match_hash_a = first_bucket_match_hash(path_c1);
    const std::string match_hash_b = first_bucket_match_hash(path_c2);
    CPPUNIT_ASSERT(match_hash_a != match_hash_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_bucket_entries(node_submissions_dir(path_a), match_hash_a, 1,
                                5000));
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_bucket_entries(node_submissions_dir(path_a), match_hash_b, 1,
                                5000));
    proc_a.pump(500);
    CPPUNIT_ASSERT(scan_qsls(node_qsls_dir(path_a)).empty());

    const std::string export_path = (scratch.path() / "export").string();
    const nlohmann::json exported =
        export_submission_store(path_a, cfg_a, export_path);
    CPPUNIT_ASSERT_EQUAL(true, exported.at("ok").get<bool>());
    assert_export_has_no_qsl_state(export_path);

    assert_new_node_has_no_qsl_state(path_b);
    const std::string b_submissions = node_submissions_dir(path_b);
    const nlohmann::json imported =
        import_submission_store(path_b, cfg_b, b_submissions, export_path);
    CPPUNIT_ASSERT_EQUAL(true, imported.at("ok").get<bool>());
    CPPUNIT_ASSERT_EQUAL(true, imported.at("clean").get<bool>());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6),
                         imported.at("records").get<std::uint64_t>());
    CPPUNIT_ASSERT_MESSAGE(
        "import did not place the first unpaired entry in node B's store",
        wait_for_bucket_entries(b_submissions, match_hash_a, 1, 5000));
    CPPUNIT_ASSERT_MESSAGE(
        "import did not place the second unpaired entry in node B's store",
        wait_for_bucket_entries(b_submissions, match_hash_b, 1, 5000));
    proc_a.stop(2000);

    // Node B runs an isolated startup reconciliation over the imported store.
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);
    proc_b.pump(700);
    CPPUNIT_ASSERT_MESSAGE(
        "unpaired submissions must not produce a QSL",
        scan_qsls(node_qsls_dir(path_b)).empty());
    CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                         ledger_result_count(node_qsl_state_dir(path_b), "qsl"));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                         ledger_result_count(node_qsl_state_dir(path_b),
                                             "invalid"));
    proc_b.stop(2000);
}

void
QslImportEndToEndSuite::testImportInvalidPairProducesNoQsl()
{
    TempDir home_a("dqvn-e2e-inodea3-");
    TempDir home_b("dqvn-e2e-inodeb3-");
    TempDir scratch("dqvn-e2e-import-export3-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string id_a = "N_e2iibada";
    const std::string id_b = "N_e2iibadb";
    const auto key_a = generate_node_key();
    const auto key_b = generate_node_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const uint16_t port_b = dqvn_node_test::pick_free_port();

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    const std::string cfg_b = write_node_config(path_b, id_b, key_b, port_b);
    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);

    const auto client1_key = generate_node_key();
    const auto client2_key = generate_node_key();
    const Ed25519KeyPair k1_key = Ed25519KeyPair::generate();
    const Ed25519KeyPair w2_key = Ed25519KeyPair::generate();

    TcpClient valid_client(AF_INET, port_a);
    TcpClient tampered_client(AF_INET, port_a);
    const std::string first_node_id = join_raw_client_as(
        valid_client, proc_a, "C_e2iimpbad1", client1_key);
    const std::string second_node_id = join_raw_client_as(
        tampered_client, proc_a, "C_e2iimpbad2", client2_key, 1);
    CPPUNIT_ASSERT_EQUAL(id_a, first_node_id);
    CPPUNIT_ASSERT_EQUAL(id_a, second_node_id);

    dqvn::ComponentState valid_state("C_e2iimpbad1");
    valid_state.set_keypair(client1_key);
    dqvn::ComponentState tampered_state("C_e2iimpbad2");
    tampered_state.set_keypair(client2_key);
    valid_client.send_all(make_callsign_key_wire(valid_state, k1_key));
    tampered_client.send_all(make_callsign_key_wire(tampered_state, w2_key));
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        proc_a.wait_for_output(
            "callsign signing key " + k1_key.fingerprint_wire()
                + " from C_e2iimpbad1 stored", 5000));
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        proc_a.wait_for_output(
            "callsign signing key " + w2_key.fingerprint_wire()
                + " from C_e2iimpbad2 stored", 5000));

    const ClientQso k1_qso =
        simple_qso("K1ABC", "W2DEF", {{"usState", "CT"}});
    const ClientQso w2_qso =
        simple_qso("W2DEF", "K1ABC", {{"usState", "NY"}});
    const std::vector<nlohmann::json> valid_submissions =
        make_submission_json(k1_qso, k1_key);
    std::vector<nlohmann::json> tampered_submissions =
        make_submission_json(w2_qso, w2_key);
    CPPUNIT_ASSERT_EQUAL(valid_submissions.size(), tampered_submissions.size());
    for (std::size_t i = 0; i < valid_submissions.size(); ++i) {
        CPPUNIT_ASSERT_EQUAL(
            valid_submissions[i].at("matchHash").get<std::string>(),
            tampered_submissions[i].at("matchHash").get<std::string>());
        tamper_submission_ciphertext(tampered_submissions[i]);
        valid_client.send_all(
            make_submission_frame_from_json(valid_state, valid_submissions[i]));
        tampered_client.send_all(make_submission_frame_from_json(
            tampered_state, tampered_submissions[i]));
    }
    const std::size_t expected_invalid = valid_submissions.size();
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_ledger_results(node_qsl_state_dir(path_a), "invalid",
                                expected_invalid, 15000));
    CPPUNIT_ASSERT(scan_qsls(node_qsls_dir(path_a)).empty());
    valid_client.close();
    tampered_client.close();

    const std::string export_path = (scratch.path() / "export").string();
    const nlohmann::json exported =
        export_submission_store(path_a, cfg_a, export_path);
    CPPUNIT_ASSERT_EQUAL(true, exported.at("ok").get<bool>());
    CPPUNIT_ASSERT_EQUAL(std::string("active"),
                         exported.at("state").get<std::string>());
    assert_export_has_no_qsl_state(export_path);

    assert_new_node_has_no_qsl_state(path_b);
    const std::string b_submissions = node_submissions_dir(path_b);
    const nlohmann::json imported =
        import_submission_store(path_b, cfg_b, b_submissions, export_path);
    CPPUNIT_ASSERT_EQUAL(true, imported.at("ok").get<bool>());
    CPPUNIT_ASSERT_EQUAL(true, imported.at("clean").get<bool>());
    CPPUNIT_ASSERT_EQUAL(std::uint64_t(6),
                         imported.at("records").get<std::uint64_t>());

    // B requests the missing callsign keys from A, validates the imported
    // pair, records it as invalid and produces no QSL.
    write_peer_cache(path_b, port_a);
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        proc_b.wait_for_output("requesting key from " + id_a, 10000));
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        proc_a.wait_for_output("answered keyReq_v1", 10000));
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        wait_for_ledger_results(node_qsl_state_dir(path_b), "invalid",
                                expected_invalid, 15000));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                         ledger_result_count(node_qsl_state_dir(path_b), "qsl"));
    CPPUNIT_ASSERT_MESSAGE(
        "an invalid imported pair must not produce a QSL",
        scan_qsls(node_qsls_dir(path_b)).empty());
    const std::vector<nlohmann::json> invalid_results =
        ledger_results(node_qsl_state_dir(path_b), "invalid");
    CPPUNIT_ASSERT_EQUAL(expected_invalid, invalid_results.size());
    for (const nlohmann::json& result : invalid_results) {
        CPPUNIT_ASSERT_EQUAL(std::string("invalid"),
                             result.value("outcome", std::string()));
        CPPUNIT_ASSERT(!result.contains("qslId"));
        CPPUNIT_ASSERT_MESSAGE(
            "expected an authentication failure reason, got "
                + result.value("reason", std::string()),
            result.value("reason", std::string()).find("decryption_failed")
                != std::string::npos);
    }

    proc_b.stop(2000);
    proc_a.stop(2000);
}
