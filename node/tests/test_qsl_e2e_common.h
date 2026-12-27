// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Shared helpers for the M6 end-to-end QSL tests (T63, gh issue #103).  The
// suites spawn real node and client binaries in throwaway config homes over
// loopback TCP with randomized ports and temporary paths.  This header holds
// the setup pieces the suites share: the detuned "test" network profile (the
// same one the client tests use), node and client configuration writers, the
// client submission and subscription runners, QSL fixture builders, raw TCP
// peer helpers, and polling helpers for the stores the node writes.

#ifndef DQVN_TEST_QSL_E2E_COMMON_H
#define DQVN_TEST_QSL_E2E_COMMON_H

#include "test_node_common.h"

#include <Qsl.h>
#include <QslRecordStore.h>
#include <Qso.h>
#include <QsoRecordStore.h>
#include <HashProfile.h>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace dqvn_e2e_test
{

using Ed25519KeyPair = dqvn::crypto::Ed25519KeyPair;
using dqvn_node_test::NodeProcess;
using dqvn_node_test::TcpClient;
using dqvn_test::CommandResult;

// The standard 2026 ratchet salt the client tests configure, so the node and
// client computations agree on the match hashes.
inline constexpr const char* kStandardSalt2026 = "SALT_LTE_2026_OsF28YVFuHHpraRI";

// Detuned Argon2 costs matching the client tests' network_config(): fast
// enough for end-to-end runs, same profile on both node and client.
inline constexpr int kTestHashIterations = 1;
inline constexpr int kTestHashMemoryMib = 32;
inline constexpr int kTestHashParallelism = 1;

// The "test" network entry for a node or client configuration: five-minute
// buckets, three buckets, and the 2026 profile with the detuned costs.
nlohmann::json fast_network_params();

// The same profile in HashProfile form, for building raw submissions.
dqvn::HashProfile fast_hash_profile();

// Write a node configuration into `home/config.jsonc` with an explicit node
// identity, store roots under `home`, and `extra_node` merged over the
// defaults.  Returns the config path.
std::string write_node_config(const std::string& home,
                              const std::string& node_id,
                              const std::shared_ptr<Ed25519KeyPair>& node_key,
                              uint16_t port,
                              const nlohmann::json& extra_node = nlohmann::json::object());

// Write a client configuration into `home/config.jsonc` with the detuned test
// network and `extra_client` merged into the client object.  Returns the path.
std::string write_client_config(const std::string& home,
                                const nlohmann::json& extra_client = nlohmann::json::object());

// Point the peer cache in `home` at a node on 127.0.0.1:`port`.
void write_peer_cache(const std::string& home, uint16_t port);

// Spawn the node binary against `config_path` in `home` on `port` and wait for
// its listener line.
NodeProcess start_node(const std::string& home,
                       const std::string& config_path,
                       uint16_t port);

// Client configuration home paths derived from the default layout.
std::string client_qsls_dir(const std::string& home);
std::string client_qsos_dir(const std::string& home);

// Seed the callsign signing key for `callsign` in the client home's key store.
void seed_callsign_key(const std::string& home,
                       const std::string& callsign,
                       const Ed25519KeyPair& keypair);

// One QSO submission's user-facing fields.
struct ClientQso
{
    std::string mycall;
    std::string theircall;
    std::string utctime = "2026-04-10T12:01:00Z";
    std::string band = "80m";
    std::string mode = "SSB";
    std::string their_band;
    std::string their_mode;
    std::string sat;
    nlohmann::json awards = nlohmann::json::object();
};

// Run the client binary in `home` with `args`, inheriting the given extra
// environment entries over DQVN_CONFIG_HOME.
CommandResult run_client(const std::string& home,
                         const std::vector<std::string>& args,
                         const std::map<std::string, std::string>& extra_env = {});

// Run `submission` for `qso` against `config_path` in `home` with a one second
// acknowledgement wait.
CommandResult run_submission(const std::string& home,
                             const std::string& config_path,
                             const ClientQso& qso);

// Run `subscribe` in `home` against `config_path` with short test timeouts.
// `extra_env` overrides the default idle/response timeouts when non-empty.
CommandResult run_subscribe(const std::string& home,
                            const std::string& config_path,
                            const std::map<std::string, std::string>& extra_env = {},
                            const std::vector<std::string>& extra_args = {});

// Seed one local QSO record in the client home's QSO store, matching a future
// QSL for this contact and awards exactly.  Returns the qsoRecordId.
std::string seed_local_qso(const std::string& home,
                           const std::string& mycall,
                           const std::string& theircall,
                           const std::string& band,
                           const std::string& mode,
                           const std::string& iso_timestamp,
                           const nlohmann::json& awards);

// A plain same-band/same-mode QSL body for fixtures.
dqvn::QslBody make_qsl_body(const std::string& call1,
                            const std::string& call2,
                            const std::string& date,
                            int64_t rev1 = 0,
                            int64_t rev2 = 0);

// Base64url Ed25519 signature over `text`.
std::string sign_text(const dqvn::crypto::KeyPair& key, const std::string& text);

// One wire-format signer entry over `signed_text`.
dqvn::QslSignedByEntry make_qsl_signer(const dqvn::crypto::KeyPair& key,
                                       const std::string& node_id,
                                       const std::string& signed_text,
                                       bool local = false,
                                       bool published = false);

// Build a store-ready QSL record from a body, updatedAt, and verified signers.
dqvn::QslRecord make_qsl_record(
    const dqvn::QslBody& body,
    int64_t updated_at,
    const std::vector<dqvn::QslSignedByEntry>& signers,
    const std::vector<dqvn::QslAdvisoryRecord>& advisories = {});

// Read every valid record in a QSL store, returning an empty list when the
// store directory does not exist yet.
std::vector<dqvn::QslRecord> scan_qsls(const std::string& dir);

// Poll a QSL store until `predicate` accepts its valid records or timeout_ms
// elapses.  When `result` is non-null it receives the last scan result.
bool wait_for_qsls(const std::string& dir,
                   const std::function<bool(const std::vector<dqvn::QslRecord>&)>& predicate,
                   int timeout_ms,
                   std::vector<dqvn::QslRecord>* result = nullptr);

// Count entry lines (excluding the header) in a submission bucket file.
std::size_t bucket_entry_lines(const std::string& path);

// Wait until the bucket holding `match_hash_b64` in `store_root` has at least
// `want` entry lines.  Used to observe sync convergence.
bool wait_for_bucket_entries(const std::string& store_root,
                             const std::string& match_hash_b64,
                             std::size_t want,
                             int timeout_ms);

// Build a nodeHello_v1 frame compatible with `fast_network_params()`.
std::string make_fast_node_hello_as(const std::string& node_id,
                                    const std::shared_ptr<Ed25519KeyPair>& kp);

// Connect a raw TCP client as a node peer, complete the hello exchange, and
// wait for the node to log the established transition.  Returns the node id.
std::string join_raw_node_peer(TcpClient& peer,
                               NodeProcess& proc,
                               const std::string& peer_id,
                               const std::shared_ptr<Ed25519KeyPair>& peer_key,
                               std::size_t established_before = 0);

// Connect a raw TCP client as kTestClientId and complete the client hello.
// Returns the node id.
std::string join_raw_client(TcpClient& client,
                            NodeProcess& proc,
                            std::size_t established_before = 0);

// Connect a raw TCP client with an explicit client id and key pair, complete
// the client hello, and wait for the node to log the established transition.
// Returns the node id.
std::string join_raw_client_as(TcpClient& client,
                               NodeProcess& proc,
                               const std::string& client_id,
                               const std::shared_ptr<Ed25519KeyPair>& client_key,
                               std::size_t established_before = 0);

// A callsignSigningKey_v1 broadcast frame from `sender`.
std::string make_callsign_key_wire(const dqvn::ComponentState& sender,
                                   const dqvn::crypto::KeyPair& signing_key);

// qsoSubmission_v1 payload JSON objects for one QSO at `revision`, built with
// fast_hash_profile() and signed by `signing_key`.
std::vector<nlohmann::json> make_submission_json(const ClientQso& qso,
                                                 const dqvn::crypto::KeyPair& signing_key,
                                                 int revision = 0);

// One qsoSubmission_v1 broadcast frame from a submission payload JSON object.
std::string make_submission_frame_from_json(const dqvn::ComponentState& sender,
                                            const nlohmann::json& submission);

// qsoSubmission_v1 broadcast frames for one QSO at `revision`, built with
// fast_hash_profile() and signed by `signing_key`.
std::vector<std::string> make_submission_wire_frames(const dqvn::ComponentState& sender,
                                                     const ClientQso& qso,
                                                     const dqvn::crypto::KeyPair& signing_key,
                                                     int revision = 0);

// A qsl_v1 broadcast frame for `body` with the given signers.
std::string make_qsl_broadcast_wire(
    const dqvn::ComponentState& sender,
    const dqvn::QslBody& body,
    const std::vector<std::pair<std::string, std::shared_ptr<const dqvn::crypto::KeyPair>>>&
        signers);

// Wait for the next qsl_v1 frame from `peer`, skipping other frame types,
// within timeout_ms.
std::optional<std::string> wait_for_qsl_v1_frame(TcpClient& peer, int timeout_ms);

// Decode a frame's payload bytes and JSON.
std::string decode_frame_payload(const std::string& frame);
nlohmann::json decode_frame_payload_json(const std::string& frame);

// Count result lines with outcome `outcome` in the node verification ledger
// under `qsl_state_dir`.  Each file is parsed as JSON Lines; incomplete or
// unparseable lines (a torn append) are skipped.
std::size_t ledger_result_count(const std::string& qsl_state_dir,
                                const std::string& outcome);

// Wait until the ledger under `qsl_state_dir` holds at least `want` result
// lines with outcome `outcome`.
bool wait_for_ledger_results(const std::string& qsl_state_dir,
                             const std::string& outcome,
                             std::size_t want,
                             int timeout_ms);

// Wait until the ledger under `qsl_state_dir` holds at least `want` result
// lines with outcome `outcome` in whatever order they appear, and return the
// matching result objects.
std::vector<nlohmann::json> ledger_results(const std::string& qsl_state_dir,
                                          const std::string& outcome);

} // namespace dqvn_e2e_test

#endif // DQVN_TEST_QSL_E2E_COMMON_H
