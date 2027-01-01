// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// End-to-end M6 tests (T63, gh issue #103): two clients and two nodes over
// real loopback TCP with randomized ports and throwaway config homes.  Covers
// an opposite-side submission match with QSL signatures from both nodes, a
// third subscribed client catching up after disconnecting and linking its
// local QSO, a cross-band/cross-mode satellite exchange, a node restart
// between the two submissions, a new node regenerating its own signature from
// synced submissions, and the negative mismatched-contact case.

#include "test_qsl_e2e_common.h"

#include <Base64.h>
#include <Bytes.h>
#include <HashTree.h>
#include <Qsl.h>
#include <crypto/AesGcm.h>
#include <QslRecordStore.h>
#include <QsoRecordStore.h>
#include <crypto/P384KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include <algorithm>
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

using P384KeyPair = dqvn::crypto::P384KeyPair;

std::shared_ptr<P384KeyPair>
generate_node_key()
{
    return std::make_shared<P384KeyPair>(P384KeyPair::generate());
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

struct HasSignedByCount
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

struct HasSignerCountAndId
{
    std::string node_id;
    std::size_t count = 1;

    bool operator()(const std::vector<dqvn::QslRecord>& records) const
    {
        for (const dqvn::QslRecord& record : records) {
            if (record.signedBy.size() != count)
                continue;
            if (!record.signedBy.empty()
                && record.signedBy[0].nodeId == node_id)
                return true;
        }
        return false;
    }
};

struct PublishedWithCount
{
    std::size_t count = 1;

    bool operator()(const std::vector<dqvn::QslRecord>& records) const
    {
        for (const dqvn::QslRecord& record : records) {
            if (record.signedBy.size() != count)
                continue;
            bool published = false;
            for (const dqvn::QslSignedByEntry& entry : record.signedBy) {
                if (entry.local && entry.published)
                    published = true;
            }
            if (published)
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
                                        std::shared_ptr<P384KeyPair>>& keys)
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
        // Every QSL signer entry carries a 96-byte P-384 P1363 signature.
        const std::vector<uint8_t> signature_der =
            dqvn::Base64::decode(entry.signature);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("QSL signature is not 96 bytes for "
                                         + entry.nodeId,
                                     static_cast<std::size_t>(96),
                                     signature_der.size());
        CPPUNIT_ASSERT_MESSAGE("QSL signature does not verify for "
                                   + entry.nodeId,
                               dqvn::verify_qsl_signature(record.rawQsl,
                                                          *found->second,
                                                          entry.signature));
    }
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
tamper_submission_signature(nlohmann::json& submission)
{
    std::vector<uint8_t> signature =
        dqvn::Base64::decode(submission.at("signature").get<std::string>());
    if (signature.empty())
        throw std::runtime_error("submission signature is empty");
    signature[0] ^= 0x01;
    submission["signature"] = dqvn::Base64::encode_urlsafe(signature);
}

std::size_t
send_tampered_same_match_hash_case(
    TcpClient& valid_client,
    const dqvn::ComponentState& valid_state,
    const dqvn::crypto::KeyPair& valid_signing_key,
    TcpClient& tampered_client,
    const dqvn::ComponentState& tampered_state,
    const dqvn::crypto::KeyPair& tampered_signing_key,
    const ClientQso& valid_qso,
    const ClientQso& tampered_qso,
    bool tamper_ciphertext)
{
    const std::vector<nlohmann::json> valid_submissions =
        make_submission_json(valid_qso, valid_signing_key);
    std::vector<nlohmann::json> tampered_submissions =
        make_submission_json(tampered_qso, tampered_signing_key);
    CPPUNIT_ASSERT_EQUAL(valid_submissions.size(), tampered_submissions.size());
    for (std::size_t i = 0; i < valid_submissions.size(); ++i) {
        CPPUNIT_ASSERT_EQUAL(
            valid_submissions[i].at("matchHash").get<std::string>(),
            tampered_submissions[i].at("matchHash").get<std::string>());
        if (tamper_ciphertext)
            tamper_submission_ciphertext(tampered_submissions[i]);
        else
            tamper_submission_signature(tampered_submissions[i]);
    }
    for (const nlohmann::json& sub : valid_submissions)
        valid_client.send_all(make_submission_frame_from_json(valid_state, sub));
    for (const nlohmann::json& sub : tampered_submissions)
        tampered_client.send_all(make_submission_frame_from_json(tampered_state, sub));
    return valid_submissions.size();
}

std::size_t
send_mismatched_plaintext_same_match_hash_case(
    TcpClient& valid_client,
    const dqvn::ComponentState& valid_state,
    const dqvn::crypto::KeyPair& valid_signing_key,
    TcpClient& crafted_client,
    const dqvn::ComponentState& crafted_state,
    const dqvn::crypto::KeyPair& crafted_signing_key,
    const ClientQso& valid_qso,
    const ClientQso& paired_qso,
    const nlohmann::json& crafted_plaintext)
{
    const std::vector<nlohmann::json> valid_submissions =
        make_submission_json(valid_qso, valid_signing_key);
    const std::vector<nlohmann::json> paired_submissions =
        make_submission_json(paired_qso, crafted_signing_key);
    CPPUNIT_ASSERT_EQUAL(valid_submissions.size(), paired_submissions.size());
    const std::string plaintext_text = crafted_plaintext.dump();
    const std::vector<uint8_t> plaintext_bytes =
        dqvn::Bytes::from_string(plaintext_text);
    const std::string crafted_signature =
        sign_text(crafted_signing_key, plaintext_text);

    for (std::size_t i = 0; i < valid_submissions.size(); ++i) {
        const nlohmann::json& valid = valid_submissions[i];
        const nlohmann::json& paired = paired_submissions[i];
        CPPUNIT_ASSERT_EQUAL(valid.at("matchHash").get<std::string>(),
                             paired.at("matchHash").get<std::string>());

        const std::vector<uint8_t> key = dqvn::Bytes::xor_bytes(
            dqvn::Base64::decode(valid.at("keypart").get<std::string>()),
            dqvn::Base64::decode(paired.at("keypart").get<std::string>()));
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(32), key.size());

        // Confirm the recovered key really decrypts the original paired
        // payload before reusing it for the crafted JSON.
        const std::vector<uint8_t> original_plaintext =
            dqvn::crypto::AesGcm::decrypt_b64(
                key, paired.at("payload").get<std::string>());
        CPPUNIT_ASSERT(!original_plaintext.empty());

        nlohmann::json crafted = paired;
        crafted["payload"] = dqvn::crypto::AesGcm::encrypt_b64(
            key, plaintext_bytes);
        crafted["signature"] = crafted_signature;
        CPPUNIT_ASSERT(plaintext_bytes
                       == dqvn::crypto::AesGcm::decrypt_b64(
                              key, crafted.at("payload").get<std::string>()));
        CPPUNIT_ASSERT_EQUAL(
            crafted_signing_key.fingerprint_wire(),
            crafted.at("publicKeyFingerprint").get<std::string>());

        valid_client.send_all(
            make_submission_frame_from_json(valid_state, valid));
        crafted_client.send_all(
            make_submission_frame_from_json(crafted_state, crafted));
    }
    return valid_submissions.size();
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

} // namespace

// Read the node's stored bucket entries for `match_hash_b64` and check that
// each stored submission's payloadStr holds a 96-byte P-384 P1363 signature,
// that Entry::from_line decodes the same 96 bytes, and that the entry id
// commits to that signature.
void
assert_stored_submission_signatures_are_96(const std::string& store_root,
                                           const std::string& match_hash_b64)
{
    const std::vector<uint8_t> bytes =
        dqvn::Base64::decode(match_hash_b64);
    CPPUNIT_ASSERT(bytes.size() >= 2);
    const uint16_t bucket = static_cast<uint16_t>(
        (static_cast<uint16_t>(bytes[0]) << 8) | bytes[1]);
    const std::string path =
        dqvn::HashTree::bucket_file_path(store_root, bucket).string();
    const std::string text = dqvn_node_test::read_file(path);
    CPPUNIT_ASSERT_MESSAGE("stored bucket file is empty: " + path,
                           !text.empty());

    std::size_t count = 0;
    bool header = true;
    std::size_t start = 0;
    while (start < text.size()) {
        const std::size_t end = text.find('\n', start);
        const std::string line = end == std::string::npos
            ? text.substr(start) : text.substr(start, end - start);
        start = end == std::string::npos ? text.size() : end + 1;
        if (line.empty())
            continue;
        if (header) {
            header = false;
            continue;
        }
        const nlohmann::json entry_line = nlohmann::json::parse(line);
        const nlohmann::json payload = nlohmann::json::parse(
            entry_line.at("msg").at("payloadStr").get<std::string>());
        const std::vector<uint8_t> signature = dqvn::Base64::decode(
            payload.at("signature").get<std::string>());
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(96), signature.size());

        const dqvn::Entry entry = dqvn::Entry::from_line(entry_line);
        CPPUNIT_ASSERT(std::equal(signature.begin(),
                                  signature.end(),
                                  entry.signature.begin()));
        CPPUNIT_ASSERT(entry.entry_id
                       == dqvn::HashTree::entry_id(entry.match_hash,
                                                   entry.revision,
                                                   entry.key_fingerprint,
                                                   entry.keypart,
                                                   entry.signature));
        ++count;
    }
    CPPUNIT_ASSERT_MESSAGE("no stored entry for " + match_hash_b64,
                           count > 0);
}

class QslEndToEndSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslEndToEndSuite);
    CPPUNIT_TEST(testTwoClientsTwoNodesMatchCatchupAndLink);
    CPPUNIT_TEST(testCrossBandCrossModeSatellite);
    CPPUNIT_TEST(testRestartBetweenSubmissionAndMatch);
    CPPUNIT_TEST(testSyncImportNewNodeRegeneratesQsl);
    CPPUNIT_TEST(testDifferentMatchHashesProduceNoQsl);
    CPPUNIT_TEST(testSameMatchHashTamperedPayloadProducesNoQsl);
    CPPUNIT_TEST_SUITE_END();

public:
    void testTwoClientsTwoNodesMatchCatchupAndLink();
    void testCrossBandCrossModeSatellite();
    void testRestartBetweenSubmissionAndMatch();
    void testSyncImportNewNodeRegeneratesQsl();
    void testDifferentMatchHashesProduceNoQsl();
    void testSameMatchHashTamperedPayloadProducesNoQsl();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslEndToEndSuite);

void
QslEndToEndSuite::testTwoClientsTwoNodesMatchCatchupAndLink()
{
    TempDir home_a("dqvn-e2e-nodea-");
    TempDir home_b("dqvn-e2e-nodeb-");
    TempDir home_c1("dqvn-e2e-client1-");
    TempDir home_c2("dqvn-e2e-client2-");
    TempDir home_obs("dqvn-e2e-observer-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string path_c1 = home_c1.path().string();
    const std::string path_c2 = home_c2.path().string();
    const std::string path_obs = home_obs.path().string();
    const std::string id_a = "N_e2enodea";
    const std::string id_b = "N_e2enodeb";
    const auto key_a = generate_node_key();
    const auto key_b = generate_node_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const uint16_t port_b = dqvn_node_test::pick_free_port();

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    const std::string cfg_b = write_node_config(path_b, id_b, key_b, port_b);
    write_peer_cache(path_b, port_a);
    const std::string cfg_c1 = write_client_config(path_c1);
    const std::string cfg_c2 = write_client_config(path_c2);
    write_peer_cache(path_c1, port_a);
    write_peer_cache(path_c2, port_b);
    const std::string cfg_obs = write_client_config(
        path_obs, {{"subscribe", nlohmann::json::array({"K1ABC"})}});
    write_peer_cache(path_obs, port_a);

    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        proc_b.wait_for_output("(id=" + id_a + ")", 10000));

    // The third client has a matching local QSO record.  It subscribes before
    // any match exists, receives nothing, and disconnects.
    seed_local_qso(path_obs, "K1ABC", "W2DEF", "80m", "SSB",
                   "2026-04-10T12:01:00Z", {{"usState", "CT"}});
    {
        const CommandResult r = run_subscribe(path_obs, cfg_obs);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r), 0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(joined_output(r),
                               contains(joined_output(r), "no new QSLs"));
    }
    CPPUNIT_ASSERT(scan_qsls(client_qsls_dir(path_obs)).empty());

    // Each station submits its own side to a different node.
    const CommandResult r1 = run_submission(
        path_c1, cfg_c1, simple_qso("K1ABC", "W2DEF", {{"usState", "CT"}}));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r1), 0, r1.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined_output(r1),
                           contains(joined_output(r1), "submission: ACK from"));
    const CommandResult r2 = run_submission(
        path_c2, cfg_c2, simple_qso("W2DEF", "K1ABC", {{"usState", "NY"}}));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r2), 0, r2.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined_output(r2),
                           contains(joined_output(r2), "submission: ACK from"));

    std::vector<dqvn::QslRecord> records_a;
    std::vector<dqvn::QslRecord> records_b;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_qsls(node_qsls_dir(path_a), HasSignedByCount{2}, 15000,
                      &records_a));
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        wait_for_qsls(node_qsls_dir(path_b), HasSignedByCount{2}, 15000,
                      &records_b));

    const dqvn::QslRecord& rec_a = single_record(records_a);
    const dqvn::QslRecord& rec_b = single_record(records_b);
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId, rec_b.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(dqvn::qsl_record_id(rec_a.qsl).hex,
                         rec_a.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), rec_a.qsl.call1.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), rec_a.qsl.call2.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("80m"), rec_a.qsl.call1.band);
    CPPUNIT_ASSERT_EQUAL(std::string("80m"), rec_a.qsl.call2.band);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), rec_a.qsl.call1.mode);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), rec_a.qsl.call2.mode);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), rec_a.qsl.call1.revision);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), rec_a.qsl.call2.revision);
    CPPUNIT_ASSERT(!rec_a.qsl.crossBand);
    CPPUNIT_ASSERT(!rec_a.qsl.crossMode);
    CPPUNIT_ASSERT(!rec_a.qsl.sat.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("CT"),
                         rec_a.qsl.call1.awards.at("usState").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NY"),
                         rec_a.qsl.call2.awards.at("usState").get<std::string>());
    CPPUNIT_ASSERT((std::set<std::string>{id_a, id_b}) == (signer_ids(rec_a)));
    CPPUNIT_ASSERT(signer_ids(rec_a) == signer_ids(rec_b));

    const std::map<std::string, std::shared_ptr<P384KeyPair>> node_keys = {
        {id_a, key_a}, {id_b, key_b}};
    const std::set<std::string> both_signers = {id_a, id_b};
    assert_signer_set(rec_a, both_signers);
    assert_signer_set(rec_b, both_signers);
    assert_signatures_verify(rec_a, node_keys);
    assert_signatures_verify(rec_b, node_keys);

    // The offline subscribed client reconnects and catches up.  The record it
    // receives carries the second node's signature too; the client does not
    // know that node key yet, so it resolves it with a direct key query.
    const CommandResult r3 = run_subscribe(
        path_obs, cfg_obs, {{"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS", "1000"}});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r3), 0, r3.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined_output(r3),
                           contains(joined_output(r3), "sending keyReq_v1"));
    CPPUNIT_ASSERT_MESSAGE(joined_output(r3),
                           contains(joined_output(r3), "stored updates for"));

    std::vector<dqvn::QslRecord> client_records;
    CPPUNIT_ASSERT(wait_for_qsls(client_qsls_dir(path_obs),
                                 HasSignedByCount{2}, 5000, &client_records));
    const dqvn::QslRecord& client_rec = single_record(client_records);
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId, client_rec.qslRecordId);
    assert_signer_set(client_rec, both_signers);
    assert_signatures_verify(client_rec, node_keys);

    dqvn::QsoRecordStore qso_store(client_qsos_dir(path_obs));
    const std::vector<dqvn::QsoRecord> qso_records = qso_store.list();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), qso_records.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         qso_records[0].qslRefs.size());
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId,
                         qso_records[0].qslRefs[0].qslRecordId);
    CPPUNIT_ASSERT(!qso_records[0].qslRefs[0].superseded);
    CPPUNIT_ASSERT(!qso_records[0].qslRefs[0].ambiguous);

    // The node submission stores hold the 96-byte callsign signatures at the
    // store layer too, and the entry ids commit to them.
    assert_stored_submission_signatures_are_96(node_submissions_dir(path_a),
                                               first_bucket_match_hash(path_c1));
    assert_stored_submission_signatures_are_96(node_submissions_dir(path_b),
                                               first_bucket_match_hash(path_c2));

    proc_b.stop(2000);
    proc_a.stop(2000);
}

void
QslEndToEndSuite::testCrossBandCrossModeSatellite()
{
    TempDir home_a("dqvn-e2e-xnodea-");
    TempDir home_b("dqvn-e2e-xnodeb-");
    TempDir home_c1("dqvn-e2e-xclient1-");
    TempDir home_c2("dqvn-e2e-xclient2-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string path_c1 = home_c1.path().string();
    const std::string path_c2 = home_c2.path().string();
    const std::string id_a = "N_e2exa";
    const std::string id_b = "N_e2exb";
    const auto key_a = generate_node_key();
    const auto key_b = generate_node_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const uint16_t port_b = dqvn_node_test::pick_free_port();

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    const std::string cfg_b = write_node_config(path_b, id_b, key_b, port_b);
    write_peer_cache(path_b, port_a);
    const std::string cfg_c1 = write_client_config(
        path_c1, {{"subscribe", nlohmann::json::array({"K1ABC"})}});
    const std::string cfg_c2 = write_client_config(path_c2);
    write_peer_cache(path_c1, port_a);
    write_peer_cache(path_c2, port_b);

    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        proc_b.wait_for_output("(id=" + id_a + ")", 10000));

    ClientQso qso1;
    qso1.mycall = "K1ABC";
    qso1.theircall = "W2DEF";
    qso1.band = "2m";
    qso1.mode = "SSB";
    qso1.their_band = "70cm";
    qso1.their_mode = "FM";
    qso1.sat = "AO-91";
    qso1.awards = {{"usState", "CT"}};
    ClientQso qso2;
    qso2.mycall = "W2DEF";
    qso2.theircall = "K1ABC";
    qso2.band = "70cm";
    qso2.mode = "FM";
    qso2.their_band = "2m";
    qso2.their_mode = "SSB";
    qso2.sat = "AO-91";
    qso2.awards = {{"usState", "NY"}};

    const CommandResult r1 = run_submission(path_c1, cfg_c1, qso1);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r1), 0, r1.exit_code);
    const CommandResult r2 = run_submission(path_c2, cfg_c2, qso2);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r2), 0, r2.exit_code);

    std::vector<dqvn::QslRecord> records_a;
    std::vector<dqvn::QslRecord> records_b;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_qsls(node_qsls_dir(path_a), HasSignedByCount{2}, 15000,
                      &records_a));
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        wait_for_qsls(node_qsls_dir(path_b), HasSignedByCount{2}, 15000,
                      &records_b));
    const dqvn::QslRecord& rec_a = single_record(records_a);
    const dqvn::QslRecord& rec_b = single_record(records_b);
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId, rec_b.qslRecordId);

    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), rec_a.qsl.call1.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("2m"), rec_a.qsl.call1.band);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), rec_a.qsl.call1.mode);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), rec_a.qsl.call2.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("70cm"), rec_a.qsl.call2.band);
    CPPUNIT_ASSERT_EQUAL(std::string("FM"), rec_a.qsl.call2.mode);
    CPPUNIT_ASSERT(rec_a.qsl.sat.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), *rec_a.qsl.sat);
    CPPUNIT_ASSERT(rec_a.qsl.crossBand);
    CPPUNIT_ASSERT(rec_a.qsl.crossMode);
    CPPUNIT_ASSERT_EQUAL(std::string("CT"),
                         rec_a.qsl.call1.awards.at("usState").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NY"),
                         rec_a.qsl.call2.awards.at("usState").get<std::string>());

    const std::map<std::string, std::shared_ptr<P384KeyPair>> node_keys = {
        {id_a, key_a}, {id_b, key_b}};
    const std::set<std::string> both_signers = {id_a, id_b};
    assert_signer_set(rec_a, both_signers);
    assert_signer_set(rec_b, both_signers);
    assert_signatures_verify(rec_a, node_keys);
    assert_signatures_verify(rec_b, node_keys);

    // The submitting client receives the confirmed cross-band/cross-mode
    // satellite QSL and links it to its local QSO record.
    const CommandResult r3 = run_subscribe(
        path_c1, cfg_c1, {{"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS", "1000"}});
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r3), 0, r3.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined_output(r3),
                           contains(joined_output(r3), "stored updates for"));

    std::vector<dqvn::QslRecord> client_records;
    CPPUNIT_ASSERT(wait_for_qsls(client_qsls_dir(path_c1),
                                 HasSignedByCount{2}, 5000, &client_records));
    const dqvn::QslRecord& client_rec = single_record(client_records);
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId, client_rec.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(std::string("2m"), client_rec.qsl.call1.band);
    CPPUNIT_ASSERT_EQUAL(std::string("70cm"), client_rec.qsl.call2.band);
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), *client_rec.qsl.sat);
    assert_signer_set(client_rec, both_signers);
    assert_signatures_verify(client_rec, node_keys);

    dqvn::QsoRecordStore qso_store(client_qsos_dir(path_c1));
    const std::vector<dqvn::QsoRecord> qso_records = qso_store.list();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), qso_records.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         qso_records[0].qslRefs.size());
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId,
                         qso_records[0].qslRefs[0].qslRecordId);

    proc_b.stop(2000);
    proc_a.stop(2000);
}

void
QslEndToEndSuite::testRestartBetweenSubmissionAndMatch()
{
    TempDir home_a("dqvn-e2e-rnodea-");
    TempDir home_b("dqvn-e2e-rnodeb-");
    TempDir home_c1("dqvn-e2e-rclient1-");
    TempDir home_c2("dqvn-e2e-rclient2-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string path_c1 = home_c1.path().string();
    const std::string path_c2 = home_c2.path().string();
    const std::string id_a = "N_e2era";
    const std::string id_b = "N_e2erb";
    const auto key_a = generate_node_key();
    const auto key_b = generate_node_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const uint16_t port_b = dqvn_node_test::pick_free_port();

    const std::string cfg_a = write_node_config(path_a, id_a, key_a, port_a);
    const std::string cfg_b = write_node_config(path_b, id_b, key_b, port_b);
    const std::string cfg_c1 = write_client_config(path_c1);
    const std::string cfg_c2 = write_client_config(path_c2);
    write_peer_cache(path_c1, port_a);
    write_peer_cache(path_c2, port_b);

    NodeProcess first_a = start_node(path_a, cfg_a, port_a);
    const CommandResult r1 = run_submission(
        path_c1, cfg_c1, simple_qso("K1ABC", "W2DEF", {{"usState", "CT"}}));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r1), 0, r1.exit_code);
    const std::string match_hash = first_bucket_match_hash(path_c1);
    CPPUNIT_ASSERT_MESSAGE(
        first_a.err(),
        wait_for_bucket_entries(node_submissions_dir(path_a), match_hash, 1,
                                5000));
    first_a.stop(2000);

    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    // Submissions arrive only by sync; node B requests the missing callsign
    // signing key from node A through the key query path.
    write_peer_cache(path_b, port_a);
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        proc_b.wait_for_output("(id=" + id_a + ")", 10000));

    const CommandResult r2 = run_submission(
        path_c2, cfg_c2, simple_qso("W2DEF", "K1ABC", {{"usState", "NY"}}));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r2), 0, r2.exit_code);

    std::vector<dqvn::QslRecord> records_a;
    std::vector<dqvn::QslRecord> records_b;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_qsls(node_qsls_dir(path_a), HasSignedByCount{2}, 15000,
                      &records_a));
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        wait_for_qsls(node_qsls_dir(path_b), HasSignedByCount{2}, 15000,
                      &records_b));
    const dqvn::QslRecord& rec_a = single_record(records_a);
    const dqvn::QslRecord& rec_b = single_record(records_b);
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId, rec_b.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), rec_a.qsl.call1.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), rec_a.qsl.call2.callsign);
    const std::map<std::string, std::shared_ptr<P384KeyPair>> node_keys = {
        {id_a, key_a}, {id_b, key_b}};
    const std::set<std::string> both_signers = {id_a, id_b};
    assert_signer_set(rec_a, both_signers);
    assert_signer_set(rec_b, both_signers);
    assert_signatures_verify(rec_a, node_keys);
    assert_signatures_verify(rec_b, node_keys);

    proc_b.stop(2000);
    proc_a.stop(2000);
}

void
QslEndToEndSuite::testSyncImportNewNodeRegeneratesQsl()
{
    TempDir home_a("dqvn-e2e-snodea-");
    TempDir home_b("dqvn-e2e-snodeb-");
    TempDir home_c1("dqvn-e2e-sclient1-");
    TempDir home_c2("dqvn-e2e-sclient2-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string path_c1 = home_c1.path().string();
    const std::string path_c2 = home_c2.path().string();
    const std::string id_a = "N_e2esa";
    const std::string id_b = "N_e2esb";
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
    // A raw node peer connected before the match lets node A publish its QSL
    // and mark it published, so it will not be sent when node B connects.
    const auto peer_key = generate_node_key();
    TcpClient peer(AF_INET, port_a);
    const std::string node_a_id =
        join_raw_node_peer(peer, proc_a, "N_e2espeer", peer_key);

    const CommandResult r1 = run_submission(
        path_c1, cfg_c1, simple_qso("K1ABC", "W2DEF", {{"usState", "CT"}}));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r1), 0, r1.exit_code);
    const CommandResult r2 = run_submission(
        path_c2, cfg_c2, simple_qso("W2DEF", "K1ABC", {{"usState", "NY"}}));
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r2), 0, r2.exit_code);

    std::vector<dqvn::QslRecord> records_a;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_qsls(node_qsls_dir(path_a), PublishedWithCount{1}, 15000,
                      &records_a));
    const dqvn::QslRecord& rec_a = single_record(records_a);
    CPPUNIT_ASSERT_EQUAL(id_a, rec_a.signedBy[0].nodeId);
    assert_signer_set(rec_a, {id_a});
    assert_signatures_verify(rec_a, {{id_a, key_a}});
    const std::optional<std::string> published_frame =
        wait_for_qsl_v1_frame(peer, 5000);
    CPPUNIT_ASSERT_MESSAGE(proc_a.err(), published_frame.has_value());
    peer.close();

    // Node B receives only the submissions (by sync); it does not receive A's
    // QSL record and requests the missing callsign keys from A.
    write_peer_cache(path_b, port_a);
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        proc_b.wait_for_output("(id=" + id_a + ")", 10000));

    std::vector<dqvn::QslRecord> records_b;
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        wait_for_qsls(node_qsls_dir(path_b), HasSignerCountAndId{id_b, 1},
                      15000, &records_b));
    const dqvn::QslRecord& rec_b = single_record(records_b);
    CPPUNIT_ASSERT_EQUAL(rec_a.qslRecordId, rec_b.qslRecordId);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), rec_b.signedBy.size());
    CPPUNIT_ASSERT_EQUAL(id_b, rec_b.signedBy[0].nodeId);
    CPPUNIT_ASSERT(rec_b.signedBy[0].local);
    CPPUNIT_ASSERT_EQUAL(key_b->fingerprint_wire(),
                         rec_b.signedBy[0].nodePublicKeyFingerprint);
    assert_signer_set(rec_b, {id_b});
    assert_signatures_verify(rec_b, {{id_b, key_b}});
    CPPUNIT_ASSERT_EQUAL(node_a_id, id_a);

    proc_b.stop(2000);
    proc_a.stop(2000);
}

void
QslEndToEndSuite::testDifferentMatchHashesProduceNoQsl()
{
    TempDir home_a("dqvn-e2e-nnodea-");
    TempDir home_b("dqvn-e2e-nnodeb-");
    TempDir home_c1("dqvn-e2e-nclient1-");
    TempDir home_c2("dqvn-e2e-nclient2-");
    const std::string path_a = home_a.path().string();
    const std::string path_b = home_b.path().string();
    const std::string path_c1 = home_c1.path().string();
    const std::string path_c2 = home_c2.path().string();
    const auto key_a = generate_node_key();
    const auto key_b = generate_node_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const uint16_t port_b = dqvn_node_test::pick_free_port();

    const std::string cfg_a = write_node_config(path_a, "N_e2ena", key_a, port_a);
    const std::string cfg_b = write_node_config(path_b, "N_e2enb", key_b, port_b);
    write_peer_cache(path_b, port_a);
    const std::string cfg_c1 = write_client_config(path_c1);
    const std::string cfg_c2 = write_client_config(path_c2);
    write_peer_cache(path_c1, port_a);
    write_peer_cache(path_c2, port_b);

    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    NodeProcess proc_b = start_node(path_b, cfg_b, port_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        proc_b.wait_for_output("(id=N_e2ena)", 10000));

    ClientQso qso1 = simple_qso("K1ABC", "W2DEF", {{"usState", "CT"}});
    ClientQso qso2 = simple_qso("W2DEF", "K1ABC", {{"usState", "NY"}});
    // The two sides disagree on the band, so their match hashes differ.
    qso2.band = "40m";
    const CommandResult r1 = run_submission(path_c1, cfg_c1, qso1);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r1), 0, r1.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined_output(r1),
                           contains(joined_output(r1), "submission: ACK from"));
    const CommandResult r2 = run_submission(path_c2, cfg_c2, qso2);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(joined_output(r2), 0, r2.exit_code);
    CPPUNIT_ASSERT_MESSAGE(joined_output(r2),
                           contains(joined_output(r2), "submission: ACK from"));

    // Both submissions were accepted into different match-hash buckets, but
    // no QSL is produced because no two entries share a match hash.
    const std::string match_hash_a = first_bucket_match_hash(path_c1);
    const std::string match_hash_b = first_bucket_match_hash(path_c2);
    CPPUNIT_ASSERT(match_hash_a != match_hash_b);
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_bucket_entries(node_submissions_dir(path_a), match_hash_a, 1,
                                5000));
    CPPUNIT_ASSERT_MESSAGE(
        proc_b.err(),
        wait_for_bucket_entries(node_submissions_dir(path_b), match_hash_b, 1,
                                5000));
    proc_a.pump(600);
    proc_b.pump(600);
    CPPUNIT_ASSERT(scan_qsls(node_qsls_dir(path_a)).empty());
    CPPUNIT_ASSERT(scan_qsls(node_qsls_dir(path_b)).empty());

    proc_b.stop(2000);
    proc_a.stop(2000);
}

void
QslEndToEndSuite::testSameMatchHashTamperedPayloadProducesNoQsl()
{
    TempDir home_a("dqvn-e2e-neg-a-");
    const std::string path_a = home_a.path().string();
    const std::string id_a = "N_e2eneg";
    const auto node_key = generate_node_key();
    const uint16_t port_a = dqvn_node_test::pick_free_port();
    const std::string cfg_a = write_node_config(path_a, id_a, node_key, port_a);

    NodeProcess proc_a = start_node(path_a, cfg_a, port_a);
    const auto client1_key = generate_node_key();
    const auto client2_key = generate_node_key();
    const P384KeyPair k1_key = P384KeyPair::generate();
    const P384KeyPair w2_key = P384KeyPair::generate();

    TcpClient valid_client(AF_INET, port_a);
    TcpClient tampered_client(AF_INET, port_a);
    const std::string first_node_id = join_raw_client_as(
        valid_client, proc_a, "C_e2eneg1", client1_key);
    const std::string second_node_id = join_raw_client_as(
        tampered_client, proc_a, "C_e2eneg2", client2_key, 1);
    CPPUNIT_ASSERT_EQUAL(id_a, first_node_id);
    CPPUNIT_ASSERT_EQUAL(id_a, second_node_id);

    dqvn::ComponentState valid_state("C_e2eneg1");
    valid_state.set_keypair(client1_key);
    dqvn::ComponentState tampered_state("C_e2eneg2");
    tampered_state.set_keypair(client2_key);
    valid_client.send_all(make_callsign_key_wire(valid_state, k1_key));
    tampered_client.send_all(make_callsign_key_wire(tampered_state, w2_key));
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        proc_a.wait_for_output(
            "callsign signing key " + k1_key.fingerprint_wire()
                + " from C_e2eneg1 stored", 5000));
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        proc_a.wait_for_output(
            "callsign signing key " + w2_key.fingerprint_wire()
                + " from C_e2eneg2 stored", 5000));

    ClientQso k1_qso;
    k1_qso.mycall = "K1ABC";
    k1_qso.theircall = "W2DEF";
    k1_qso.awards = {{"usState", "CT"}};
    ClientQso w2_qso;
    w2_qso.mycall = "W2DEF";
    w2_qso.theircall = "K1ABC";
    w2_qso.awards = {{"usState", "NY"}};

    // Case 1: the match hashes are equal, but the encrypted payload on one
    // side is doctored so AES-GCM authentication fails.
    const std::size_t case1_frames = send_tampered_same_match_hash_case(
        valid_client, valid_state, k1_key,
        tampered_client, tampered_state, w2_key,
        k1_qso, w2_qso, true);

    // Case 2: same match hashes, but the doctored side's callsign signature
    // does not verify over the decrypted plaintext.
    ClientQso k1_qso_next = k1_qso;
    ClientQso w2_qso_next = w2_qso;
    k1_qso_next.utctime = "2026-04-11T12:01:00Z";
    w2_qso_next.utctime = "2026-04-11T12:01:00Z";
    const std::size_t case2_frames = send_tampered_same_match_hash_case(
        valid_client, valid_state, k1_key,
        tampered_client, tampered_state, w2_key,
        k1_qso_next, w2_qso_next, false);

    // Case 3: the match hashes and keyparts recover the correct key, both
    // payloads decrypt to valid JSON, and both callsign signatures verify, but
    // the doctored side's plaintext names a different UTC date than the other
    // side.  The pair must still be rejected.
    ClientQso k1_qso_mismatch = k1_qso;
    ClientQso w2_qso_mismatch = w2_qso;
    k1_qso_mismatch.utctime = "2026-04-12T12:01:00Z";
    w2_qso_mismatch.utctime = "2026-04-12T12:01:00Z";
    const nlohmann::json mismatch_plaintext = {
        {"my_call", "W2DEF"},
        {"their_call", "K1ABC"},
        {"utc_date", "2026-04-13"},
        {"band", "80m"},
        {"mode", "SSB"},
        {"sat", ""},
        {"awards", {{"usState", "NY"}}},
    };
    const std::size_t case3_frames =
        send_mismatched_plaintext_same_match_hash_case(
            valid_client, valid_state, k1_key,
            tampered_client, tampered_state, w2_key,
            k1_qso_mismatch, w2_qso_mismatch, mismatch_plaintext);

    const std::size_t expected_invalid =
        case1_frames + case2_frames + case3_frames;
    CPPUNIT_ASSERT_MESSAGE(
        proc_a.err(),
        wait_for_ledger_results(node_qsl_state_dir(path_a), "invalid",
                                expected_invalid, 15000));
    CPPUNIT_ASSERT_EQUAL(std::size_t(0),
                         ledger_result_count(node_qsl_state_dir(path_a), "qsl"));
    const std::vector<nlohmann::json> invalid_results =
        ledger_results(node_qsl_state_dir(path_a), "invalid");
    CPPUNIT_ASSERT_EQUAL(expected_invalid, invalid_results.size());
    std::size_t decryption_failures = 0;
    std::size_t signature_failures = 0;
    std::size_t date_mismatches = 0;
    for (const nlohmann::json& result : invalid_results) {
        CPPUNIT_ASSERT_EQUAL(std::string("invalid"),
                             result.value("outcome", std::string()));
        CPPUNIT_ASSERT(!result.contains("qslId"));
        const std::string reason = result.value("reason", std::string());
        if (reason.find("decryption_failed") != std::string::npos)
            ++decryption_failures;
        if (reason.find("signature_invalid") != std::string::npos)
            ++signature_failures;
        if (reason.find("date_mismatch") != std::string::npos)
            ++date_mismatches;
    }
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "unexpected decryption_failed ledger reason count",
        case1_frames, decryption_failures);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "unexpected signature_invalid ledger reason count",
        case2_frames, signature_failures);
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "unexpected date_mismatch ledger reason count",
        case3_frames, date_mismatches);
    CPPUNIT_ASSERT(scan_qsls(node_qsls_dir(path_a)).empty());

    valid_client.close();
    tampered_client.close();
    proc_a.stop(2000);
}
