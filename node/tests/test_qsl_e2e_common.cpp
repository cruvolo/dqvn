// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Shared helpers for the M6 end-to-end QSL tests; see test_qsl_e2e_common.h.

#include "test_qsl_e2e_common.h"

#include <Base64.h>
#include <CallsignKeyStore.h>
#include <ComponentState.h>
#include <HashTree.h>
#include <Message.h>
#include <Platform.h>
#include <Timestamp.h>
#include <Util.h>
#include <crypto/P384KeyPair.h>

#include <cppunit/extensions/HelperMacros.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <thread>

namespace fs = std::filesystem;

namespace dqvn_e2e_test
{

namespace
{

std::string
strip_line_ending(std::string frame)
{
    if (!frame.empty() && frame.back() == '\n')
        frame.pop_back();
    return frame;
}

} // namespace

nlohmann::json
fast_network_params()
{
    nlohmann::json np;
    np["name"] = "test";
    np["defaultNodePort"] = 16230;
    np["peerDiscoveryDNS"] = "seeds-test.dqvn.org";
    np["bucketSize_min"] = 5;
    np["numBuckets"] = 3;
    nlohmann::json profile;
    profile["first_year"] = 0;
    profile["last_year"] = 2026;
    profile["algorithm"] = "argon2id";
    profile["params"] = {
        {"version", "1.3"},
        {"iterations", kTestHashIterations},
        {"memory_mib", kTestHashMemoryMib},
        {"parallelism", kTestHashParallelism},
        {"salt", kStandardSalt2026},
    };
    np["hashProfiles"] = nlohmann::json::array({profile});
    return np;
}

dqvn::HashProfile
fast_hash_profile()
{
    dqvn::HashProfile profile;
    profile.algorithm = "argon2id";
    profile.version = "1.3";
    profile.salt = kStandardSalt2026;
    profile.iterations = kTestHashIterations;
    profile.memory_mib = kTestHashMemoryMib;
    profile.parallelism = kTestHashParallelism;
    profile.first_year = 0;
    profile.last_year = 2026;
    return profile;
}

std::string
write_node_config(const std::string& home,
                  const std::string& node_id,
                  const std::shared_ptr<P384KeyPair>& node_key,
                  uint16_t port,
                  const nlohmann::json& extra_node)
{
    const std::string config_path = home + "/config.jsonc";
    nlohmann::json config;
    config["network"] = "test";
    nlohmann::json node = {
        {"nodeId", node_id},
        {"nodeKeyPair", node_key->private_key_pem()},
        {"advertiseAddr", nlohmann::json::array({"127.0.0.1:" + std::to_string(port)})},
        {"storeMinFreeMiB", 0},
        {"submissionsDir", home + "/submissions"},
        {"qslStateDir", home + "/qsl-state"},
        {"qslsDir", home + "/qsls"},
        {"pendingMessageTimeoutSec", 5},
    };
    if (extra_node.is_object()) {
        for (const auto& item : extra_node.items())
            node[item.key()] = item.value();
    }
    config["node"] = node;
    config["networks"] = nlohmann::json::array({fast_network_params()});
    dqvn_node_test::write_file(config_path, config.dump(2) + "\n");
    return config_path;
}

std::string
write_client_config(const std::string& home, const nlohmann::json& extra_client)
{
    const std::string config_path = home + "/config.jsonc";
    nlohmann::json config;
    config["network"] = "test";
    nlohmann::json client = {
        {"catchupTimeoutSec", 5},
        {"catchupIdleTimeoutSec", 1},
        {"qslCursorSkewSec", 100},
    };
    if (extra_client.is_object()) {
        for (const auto& item : extra_client.items())
            client[item.key()] = item.value();
    }
    config["client"] = client;
    config["networks"] = nlohmann::json::array({fast_network_params()});
    dqvn_node_test::write_file(config_path, config.dump(2) + "\n");
    return config_path;
}

void
write_peer_cache(const std::string& home, uint16_t port)
{
    fs::create_directories(home);
    dqvn_node_test::write_file(
        home + "/peer-cache.json",
        "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
            + std::to_string(port) + " } ] }\n");
}

NodeProcess
start_node(const std::string& home,
           const std::string& config_path,
           uint16_t port)
{
    NodeProcess proc = dqvn_node_test::spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr",
         "--no-discovery", "--listenPort", std::to_string(port)},
        home);
    if (!proc.wait_for_output(" port " + std::to_string(port), 5000))
        throw std::runtime_error("node did not start listening on port "
                                 + std::to_string(port));
    return proc;
}

std::string
client_qsls_dir(const std::string& home)
{
    return home + "/client/qsls";
}

std::string
client_qsos_dir(const std::string& home)
{
    return home + "/client/qsos";
}

void
seed_callsign_key(const std::string& home,
                  const std::string& callsign,
                  const P384KeyPair& keypair)
{
    dqvn::CallsignKeyStore store(home + "/callsignKeys");
    dqvn::Platform::instance().write_file_atomic(
        store.key_path(callsign), keypair.private_key_pem());
}

CommandResult
run_client(const std::string& home,
           const std::vector<std::string>& args,
           const std::map<std::string, std::string>& extra_env)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_CLIENT_BIN);
    argv.insert(argv.end(), args.begin(), args.end());
    std::map<std::string, std::string> env = {{"DQVN_CONFIG_HOME", home}};
    for (const auto& item : extra_env)
        env[item.first] = item.second;
    return dqvn_test::run_command(argv, 30000, env);
}

CommandResult
run_submission(const std::string& home,
               const std::string& config_path,
               const ClientQso& qso)
{
    std::vector<std::string> args = {
        "submission",
        "--config", config_path,
        "--no-discovery",
        "--debug",
        "--mycall", qso.mycall,
        "--theircall", qso.theircall,
        "--utctime", qso.utctime,
        "--band", qso.band,
        "--mode", qso.mode,
        "--awards", qso.awards.dump(),
        "--ack-timeout", "1",
    };
    if (!qso.their_band.empty()) {
        args.push_back("--their-band");
        args.push_back(qso.their_band);
    }
    if (!qso.their_mode.empty()) {
        args.push_back("--their-mode");
        args.push_back(qso.their_mode);
    }
    if (!qso.sat.empty()) {
        args.push_back("--sat");
        args.push_back(qso.sat);
    }
    return run_client(home, args);
}

CommandResult
run_subscribe(const std::string& home,
              const std::string& config_path,
              const std::map<std::string, std::string>& extra_env,
              const std::vector<std::string>& extra_args)
{
    std::vector<std::string> args = {
        "subscribe",
        "--config", config_path,
        "--no-discovery",
        "--debug",
    };
    args.insert(args.end(), extra_args.begin(), extra_args.end());
    std::map<std::string, std::string> env = {
        {"DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS", "600"},
        {"DQVN_TEST_SUBSCRIBE_RESPONSE_TIMEOUT_MS", "5000"},
    };
    for (const auto& item : extra_env)
        env[item.first] = item.second;
    return run_client(home, args, env);
}

std::string
seed_local_qso(const std::string& home,
               const std::string& mycall,
               const std::string& theircall,
               const std::string& band,
               const std::string& mode,
               const std::string& iso_timestamp,
               const nlohmann::json& awards)
{
    const int64_t epoch = dqvn::Timestamp::parse_iso(iso_timestamp);
    dqvn::Qso qso(mycall, theircall, band, mode, epoch);
    qso.normalize();

    dqvn::QsoRecord record;
    record.recordVersion = dqvn::QsoRecord::kCurrentRecordVersion;
    record.qso = dqvn::qso_identifier_from_qso(qso, "test");
    record.qsoRecordId = dqvn::qso_record_id(record.qso);
    record.createdAt = 100;
    record.updatedAt = 100;

    dqvn::SubmissionBucket bucket;
    bucket.bucketTimestamp = (epoch / 300) * 300;
    bucket.matchHash = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x11));
    record.buckets.push_back(bucket);

    dqvn::SubmissionRevision rev;
    rev.revision = 0;
    rev.awards = awards;
    rev.callsignSigningKeyFingerprint =
        dqvn::crypto::P384KeyPair::generate().fingerprint_wire();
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

    dqvn::QsoRecordStore store(client_qsos_dir(home));
    store.create(record);
    return record.qsoRecordId;
}

dqvn::QslBody
make_qsl_body(const std::string& call1,
              const std::string& call2,
              const std::string& date,
              int64_t rev1,
              int64_t rev2)
{
    dqvn::QslBody qsl;
    qsl.qsoDateUtc = date;
    qsl.call1.callsign = call1;
    qsl.call1.band = "80m";
    qsl.call1.mode = "SSB";
    qsl.call1.revision = rev1;
    qsl.call1.awards = {{"usState", "CT"}};
    qsl.call2.callsign = call2;
    qsl.call2.band = "80m";
    qsl.call2.mode = "SSB";
    qsl.call2.revision = rev2;
    qsl.call2.awards = {{"usState", "NY"}};
    return qsl;
}

std::string
sign_text(const dqvn::crypto::KeyPair& key, const std::string& text)
{
    const std::vector<uint8_t> data(text.begin(), text.end());
    const std::vector<uint8_t> signature = key.sign(data);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(96), signature.size());
    return dqvn::Base64::encode_urlsafe(signature);
}

dqvn::QslSignedByEntry
make_qsl_signer(const dqvn::crypto::KeyPair& key,
                const std::string& node_id,
                const std::string& signed_text,
                bool local,
                bool published)
{
    dqvn::QslSignedByEntry entry;
    entry.nodeId = node_id;
    entry.signature = sign_text(key, signed_text);
    entry.nodePublicKeyFingerprint = key.fingerprint_wire();
    entry.local = local;
    entry.published = published;
    return entry;
}

dqvn::QslRecord
make_qsl_record(const dqvn::QslBody& body,
                int64_t updated_at,
                const std::vector<dqvn::QslSignedByEntry>& signers,
                const std::vector<dqvn::QslAdvisoryRecord>& advisories)
{
    dqvn::QslRecord record;
    record.recordVersion = dqvn::QslRecord::kCurrentRecordVersion;
    record.qsl = body;
    record.qslRecordId = dqvn::qsl_record_id(body).hex;
    record.rawQsl = dqvn::canonical_qsl_bytes(body);
    record.signedBy = signers;
    record.advisories = advisories;
    record.firstSeenAt = updated_at;
    record.updatedAt = updated_at;
    return record;
}

std::vector<dqvn::QslRecord>
scan_qsls(const std::string& dir)
{
    if (dir.empty())
        return {};
    std::error_code ec;
    if (!fs::exists(dir, ec)) {
        if (ec)
            throw std::runtime_error("cannot check QSL store " + dir + ": " + ec.message());
        return {};
    }
    dqvn::QslRecordStore store(dir);
    dqvn::QslRecordScanResult result = store.scan();
    if (!result.corrupt.empty()) {
        throw std::runtime_error("corrupt QSL record " + result.corrupt.front().path
                                 + ": " + result.corrupt.front().message);
    }
    return result.records;
}

bool
wait_for_qsls(const std::string& dir,
              const std::function<bool(const std::vector<dqvn::QslRecord>&)>& predicate,
              int timeout_ms,
              std::vector<dqvn::QslRecord>* result)
{
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const std::vector<dqvn::QslRecord> records = scan_qsls(dir);
        if (predicate(records)) {
            if (result)
                *result = records;
            return true;
        }
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        dqvn_test::drain_active_child();
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
}

std::size_t
bucket_entry_lines(const std::string& path)
{
    const std::string text = dqvn_node_test::read_file(path);
    if (text.empty())
        return 0;
    const std::size_t newlines =
        static_cast<std::size_t>(std::count(text.begin(), text.end(), '\n'));
    return newlines > 0 ? newlines - 1 : 0;
}

bool
wait_for_bucket_entries(const std::string& store_root,
                        const std::string& match_hash_b64,
                        std::size_t want,
                        int timeout_ms)
{
    const std::vector<uint8_t> bytes = dqvn::Base64::decode(match_hash_b64);
    if (bytes.size() < 2)
        return false;
    const uint16_t bucket = static_cast<uint16_t>(
        (static_cast<uint16_t>(bytes[0]) << 8) | bytes[1]);
    const std::string path =
        dqvn::HashTree::bucket_file_path(store_root, bucket).string();
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        if (bucket_entry_lines(path) >= want)
            return true;
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        dqvn_test::drain_active_child();
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
}

std::string
make_fast_node_hello_as(const std::string& node_id,
                        const std::shared_ptr<P384KeyPair>& kp)
{
    std::shared_ptr<P384KeyPair> key = kp;
    if (!key)
        key = dqvn_node_test::test_keypair();
    dqvn::ComponentState state(node_id);
    state.set_keypair(key);

    auto nh = std::make_unique<dqvn::NodeHelloPayload>();
    nh->id = node_id;
    nh->userAgent = std::string("dqvn-test ") + dqvn::library_version();
    nh->publicKey = key->public_key_pem();
    nh->publicKeyFingerprint = key->fingerprint_wire();
    nh->listeningOn.push_back("127.0.0.1:16230");
    nh->networkParams = fast_network_params();

    dqvn::Message msg(std::move(nh), state);
    return strip_line_ending(msg.serialize());
}

std::string
join_raw_node_peer(TcpClient& peer,
                   NodeProcess& proc,
                   const std::string& peer_id,
                   const std::shared_ptr<P384KeyPair>& peer_key,
                   std::size_t established_before)
{
    const std::string hello = peer.recv_line();
    const nlohmann::json header = nlohmann::json::parse(hello);
    if (header.value("msgType", std::string()) != "nodeHello_v1")
        throw std::runtime_error("expected nodeHello_v1, got " + hello);
    const std::string node_id = header.at("src").get<std::string>();
    peer.send_line(make_fast_node_hello_as(peer_id, peer_key));
    if (!dqvn_node_test::wait_for_output_count(
            proc, "hello_wait -> established", established_before + 1, 5000))
        throw std::runtime_error("node did not establish the raw node peer");
    return node_id;
}

std::string
join_raw_client(TcpClient& client,
                NodeProcess& proc,
                std::size_t established_before)
{
    return join_raw_client_as(client, proc, dqvn_node_test::kTestClientId,
                              dqvn_node_test::test_keypair(), established_before);
}

std::string
join_raw_client_as(TcpClient& client,
                   NodeProcess& proc,
                   const std::string& client_id,
                   const std::shared_ptr<P384KeyPair>& client_key,
                   std::size_t established_before)
{
    const std::string hello = client.recv_line();
    const nlohmann::json header = nlohmann::json::parse(hello);
    if (header.value("msgType", std::string()) != "nodeHello_v1")
        throw std::runtime_error("expected nodeHello_v1, got " + hello);
    const std::string node_id = header.at("src").get<std::string>();
    client.send_line(dqvn_node_test::make_client_hello_as(client_id, client_key));
    if (!dqvn_node_test::wait_for_output_count(
            proc, "hello_wait -> established", established_before + 1, 5000))
        throw std::runtime_error("node did not establish the raw client");
    return node_id;
}

std::string
make_callsign_key_wire(const dqvn::ComponentState& sender,
                       const dqvn::crypto::KeyPair& signing_key)
{
    auto payload = std::make_unique<dqvn::CallsignSigningKeyPayload>(
        dqvn::CallsignSigningKeyPayload::from_keypair(signing_key));
    dqvn::Message msg(std::move(payload), sender);
    return msg.serialize();
}

std::vector<nlohmann::json>
make_submission_json(const ClientQso& qso,
                     const dqvn::crypto::KeyPair& signing_key,
                     int revision)
{
    dqvn::Qso normalized(qso.mycall, qso.theircall, qso.band, qso.mode, qso.utctime);
    if (!qso.their_band.empty())
        normalized.set_their_band(qso.their_band);
    if (!qso.their_mode.empty())
        normalized.set_their_mode(qso.their_mode);
    if (!qso.sat.empty())
        normalized.set_sat(qso.sat);
    normalized.set_awards(qso.awards);
    normalized.normalize();

    std::vector<nlohmann::json> submissions = normalized.create_submissions(
        signing_key, 3, 5, {fast_hash_profile()});
    for (nlohmann::json& sub : submissions) {
        sub["revision"] = revision;
        // Every submission carries the fixed 96-byte P-384 P1363 callsign
        // signature (128 base64url characters).
        const std::string signature_b64 = sub.at("signature").get<std::string>();
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(128),
                             signature_b64.size());
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(96),
                             dqvn::Base64::decode(signature_b64).size());
    }
    return submissions;
}

std::string
make_submission_frame_from_json(const dqvn::ComponentState& sender,
                                const nlohmann::json& submission)
{
    auto payload = std::make_unique<dqvn::QsoSubmissionPayload>();
    payload->from_json(submission);
    dqvn::Message msg(std::move(payload), sender);
    return msg.serialize();
}

std::vector<std::string>
make_submission_wire_frames(const dqvn::ComponentState& sender,
                            const ClientQso& qso,
                            const dqvn::crypto::KeyPair& signing_key,
                            int revision)
{
    const std::vector<nlohmann::json> submissions =
        make_submission_json(qso, signing_key, revision);
    std::vector<std::string> frames;
    frames.reserve(submissions.size());
    for (const nlohmann::json& sub : submissions)
        frames.push_back(make_submission_frame_from_json(sender, sub));
    return frames;
}

std::string
make_qsl_broadcast_wire(
    const dqvn::ComponentState& sender,
    const dqvn::QslBody& body,
    const std::vector<std::pair<std::string, std::shared_ptr<const dqvn::crypto::KeyPair>>>&
        signers)
{
    const std::string raw = dqvn::canonical_qsl_bytes(body);
    auto payload = std::make_unique<dqvn::QslPayload>();
    payload->id = dqvn::qsl_record_id(body).wire;
    payload->qsl = body;
    payload->raw_qsl_json = raw;
    for (const auto& item : signers) {
        dqvn::SignedByEntry entry;
        entry.id = item.first;
        entry.signature = sign_text(*item.second, raw);
        entry.publicKeyFingerprint = item.second->fingerprint_wire();
        payload->signedBy.push_back(entry);
    }
    dqvn::Message msg(std::move(payload), sender);
    return msg.serialize();
}

std::optional<std::string>
wait_for_qsl_v1_frame(TcpClient& peer, int timeout_ms)
{
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0)
            return std::nullopt;
        const std::optional<std::string> line =
            peer.try_recv_line(static_cast<int>(remaining));
        if (!line)
            return std::nullopt;
        try {
            const nlohmann::json header = nlohmann::json::parse(*line);
            if (header.value("msgType", std::string()) == "qsl_v1")
                return line;
        } catch (const std::exception&) {
            // Ignore a frame that does not parse.
        }
    }
}

std::string
decode_frame_payload(const std::string& frame)
{
    const nlohmann::json header = nlohmann::json::parse(frame);
    const std::vector<uint8_t> raw =
        dqvn::Base64::decode(header.at("payload").get<std::string>());
    return std::string(raw.begin(), raw.end());
}

nlohmann::json
decode_frame_payload_json(const std::string& frame)
{
    return nlohmann::json::parse(decode_frame_payload(frame));
}

std::vector<nlohmann::json>
ledger_results(const std::string& qsl_state_dir,
               const std::string& outcome)
{
    std::vector<nlohmann::json> matches;
    const fs::path ledger_root = fs::path(qsl_state_dir) / "ledger";
    std::error_code ec;
    if (!fs::exists(ledger_root, ec)) {
        if (ec)
            throw std::runtime_error("cannot check ledger " + ledger_root.string()
                                     + ": " + ec.message());
        return matches;
    }
    for (fs::recursive_directory_iterator it(ledger_root, ec), end;
         !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec))
            continue;
        if (it->path().extension() != ".jsonl")
            continue;
        std::ifstream in(it->path(), std::ios::binary);
        if (!in)
            continue;
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty())
                continue;
            nlohmann::json entry;
            try {
                entry = nlohmann::json::parse(line);
            } catch (const std::exception&) {
                continue;   // torn tail or malformed line
            }
            if (!entry.is_object())
                continue;
            if (entry.value("type", std::string()) != "result")
                continue;
            if (entry.value("outcome", std::string()) != outcome)
                continue;
            matches.push_back(std::move(entry));
        }
    }
    if (ec)
        throw std::runtime_error("cannot walk ledger " + ledger_root.string()
                                 + ": " + ec.message());
    return matches;
}

std::size_t
ledger_result_count(const std::string& qsl_state_dir,
                    const std::string& outcome)
{
    return ledger_results(qsl_state_dir, outcome).size();
}

bool
wait_for_ledger_results(const std::string& qsl_state_dir,
                        const std::string& outcome,
                        std::size_t want,
                        int timeout_ms)
{
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        if (ledger_result_count(qsl_state_dir, outcome) >= want)
            return true;
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        dqvn_test::drain_active_child();
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
}

} // namespace dqvn_e2e_test
