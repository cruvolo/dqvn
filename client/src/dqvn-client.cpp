// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/program_options.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <CallsignKeyStore.h>
#include <ClientCache.h>
#include <Config.h>
#include <ComponentState.h>
#include <IrcClient.h>
#include <JsonParse.h>
#include <KeyCache.h>
#include <Message.h>
#include <OutboundConnectionManager.h>
#include <PeerCache.h>
#include <Platform.h>
#include <PublicIpAddress.h>
#include <Qsl.h>
#include <QslCursorStore.h>
#include <QslLinker.h>
#include <QslRecordStore.h>
#include <Qso.h>
#include <QsoRecordStore.h>
#include <Subscription.h>
#include <Timestamp.h>
#include <Util.h>
#include <crypto/KeyPair.h>
#include <libdqvn.h>
#include <Log.h>
#include <nlohmann/json.hpp>

#include "ClientKeyRuntime.h"
#include "client_version.h"

namespace po = boost::program_options;

using dqvn::Log;

namespace
{

// TEST SEAM: a positive integer in the environment variable named by
// `variable` replaces `fallback` for that timeout, in milliseconds.  The
// client's tests run many subprocesses that wait out an acknowledgement or a
// silent-peer exchange, and their subjects are the frame exchange and the
// state around it rather than the wall-clock length of the wait; a test sets
// the variable to keep those waits short.  An unset, empty, zero or
// unparseable value keeps the production timeout.
std::chrono::milliseconds
test_timed_wait_override(const char* variable,
                         std::chrono::milliseconds fallback)
{
    const char* text = std::getenv(variable);
    if (text == nullptr || *text == '\0')
        return fallback;
    for (const char* p = text; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9')
            return fallback;
    }
    const long long value = std::strtoll(text, nullptr, 10);
    if (value <= 0)
        return fallback;
    return std::chrono::milliseconds(value);
}

// Open the client's callsign signing key store for answering keyReq_v1
// requests.  A failure here leaves the key query responder without callsign
// keys rather than stopping a command that does not otherwise need them.
std::unique_ptr<dqvn::CallsignKeyStore>
open_key_query_callsign_store(const dqvn::config::Config& cfg,
                              const std::string& command)
{
    try {
        return std::make_unique<dqvn::CallsignKeyStore>(
            cfg.client_callsign_key_dir());
    } catch (const std::exception& e) {
        Log::warn() << command << ": callsign key store unavailable for key "
                       "queries: " << e.what();
        return nullptr;
    }
}

// The options accepted before the command word.  Parsing is intentionally
// lenient about unrecognized tokens here: anything not consumed by these
// options is assumed to belong to the command that follows and is re-parsed
// by that command's own options below.
po::options_description
global_options()
{
    po::options_description desc("Global options");
    desc.add_options()
        ("help,h", "print this help message and exit")
        ("version", "print version information and exit")
        ("trace", "enable trace-level logging (most verbose)")
        ("debug", "enable debug-level logging")
        ("quiet", "only log warnings and above")
        ("no-discovery", "disable peer discovery: no IRC channel join, no DNS seeding, no fallback seeds; use peers in the cache")
        ("subscribe", po::value<std::string>(),
         "subscribe to one or more callsigns (comma-separated) with standard "
         "glob variants: CALL, CALL/*, */CALL, */CALL/*")
        ("subscribe-strict", po::value<std::string>(),
         "subscribe to one or more exact callsigns (comma-separated) without "
         "glob expansion")
        ("since", po::value<std::string>(),
         "QSL subscription catch-up lower bound: Unix seconds or an ISO 8601 "
         "UTC timestamp; 0 forces a full resync")
        ("config", po::value<std::string>(),
         "path to the configuration file (default: config.jsonc in the platform config directory)");
    return desc;
}

// The options used for actual parsing: global_options() plus the "command"
// key that the first positional argument maps to.  Program_options refuses
// to store a positional whose key is not a declared option (store() throws
// unknown_option for it), so the key has to be registered even though it is
// never meant to appear in help output.  Keeping it in a separate description
// that only feeds the parser means --help does not advertise "--command" as a
// global flag; help prints global_options() instead.
po::options_description
command_line_options()
{
    po::options_description desc = global_options();
    desc.add_options()
        ("command", po::value<std::string>(), "the command to run")
        // The callsign argument of callsign-key's --show, --generate and
        // --send, registered so the second positional maps to it.  The key is
        // deliberately not "callsign": that would make --callsign a valid
        // option name, and the command takes the callsign positionally.
        ("positional_callsign", po::value<std::string>(),
         "the callsign argument of callsign-key");
    return desc;
}

void
print_usage(std::ostream& os)
{
    os << "Usage: dqvn-client [global options] <command> [command options]\n"
          "\n"
       << global_options() << "\n"
          "Commands:\n"
          "  version          print version information\n"
          "  test-connection  connect to a peer from the cache\n"
          "  subscribe        fetch new QSLs from a node by subscription\n"
          "  submission       build a QSO submission and send it to a node\n"
          "  callsign-key     list, show, generate or broadcast a callsign signing key\n"
          "  show-peers       report the known peers and where each was learned\n";
}

// The "version" command and the --version alias: prints the client name and
// the library version.  The command accepts no options; main() rejects any
// that are given, and the option form needs no command word.
int
version_command()
{
    std::cout << DQVN_CLIENT_VER_COMPONENT << " " << DQVN_CLIENT_VER_VERSION << "\n";
    std::cout << DQVN_CLIENT_BUILD << "\n";
    std::cout << dqvn::library_build() << "\n";
    std::cout << dqvn::external_library_versions();
    return EXIT_SUCCESS;
}

// The options accepted by the "submission" command: the QSO fields, the
// optional awards JSON, and the dry-run switch.  Every option takes a value
// except --dry-run.  The signing key is not an option: it is the key the
// client's callsign key store holds for --mycall, and is generated on first use
// when the store holds none.
po::options_description
submission_options()
{
    po::options_description desc("submission options");
    desc.add_options()
        ("mycall", po::value<std::string>(), "your callsign (the key store is keyed by it)")
        ("theircall", po::value<std::string>(), "the other station's callsign")
        ("utctime", po::value<std::string>(), "QSO time in ISO 8601 format (T and Z optional)")
        ("mode", po::value<std::string>(), "radio mode (e.g. CW, FT8, SSB)")
        ("band", po::value<std::string>(), "band (e.g. 20m, 40m)")
        ("their-band", po::value<std::string>(),
         "the other station's transmit band for a crossband QSO (default same band)")
        ("their-mode", po::value<std::string>(),
         "the other station's transmit mode for a cross-mode QSO (default same mode)")
        ("sat", po::value<std::string>(),
         "satellite name for a satellite QSO (default none)")
        ("awards", po::value<std::string>(), "JSON object with awards data for the QSO (default {})")
        ("ack-timeout", po::value<int>(),
         "seconds to listen for acknowledgements of the submissions from any node (default "
         "client.submitAckTimeout)")
        ("force-send",
         "send the submissions even when the local record says they are already submitted")
        ("dry-run", "print every frame the client would send and contact no node");
    return desc;
}

void
print_submission_usage(std::ostream& os)
{
    os << "Usage: dqvn-client submission [options]\n"
          "\n"
          "Build one QSO submission per timestamp bucket, publish the callsign\n"
          "signing key they are signed under to a node, and send the\n"
          "submissions to that node after it.\n"
          "\n"
          "The submission is signed with the callsign signing key held for\n"
          "--mycall in the client's key store (client.callsignKeyDir, by\n"
          "default callsignKeys in the configuration directory): a key is\n"
          "generated and stored the first time a callsign is used, and reused\n"
          "for every submission afterwards, so one callsign keeps one key.\n"
          "The key itself is published to a node in a callsignSigningKey_v1\n"
          "message before any submission that names it: a submission carries\n"
          "only the key's fingerprint, so a node must already hold the key.\n"
          "\n"
          "When client.subscribe patterns are configured (by --subscribe,\n"
          "--subscribe-strict or the configuration), a one-hop subscribeReq_v1\n"
          "for them is sent to the node before the callsignSigningKey_v1\n"
          "message, so the node delivers qsl_v1 records while the submission\n"
          "runs and during the acknowledgement wait.\n"
          "\n"
          "Sending needs a node, so the command runs peer discovery and dials\n"
          "one unless --no-discovery is given; a run that cannot reach a node\n"
          "fails.  Every frame is a broadcast (dest \"*\"), so the node this\n"
          "client is connected to keeps it and relays it to its peers.  The\n"
          "ttl is client.initialTtlMultihop.\n"
          "\n"
          "After the frames are sent the client listens for acknowledgements\n"
          "for the acknowledgement wait (client.submitAckTimeout, 25 seconds\n"
          "by default; --ack-timeout overrides it for this run).  The wait\n"
          "always runs its full length, even after the node this client dialed\n"
          "has answered every frame: every node that accepts a submission\n"
          "sends its own ACK or NACK, one per bucket per node, so a single QSO\n"
          "can collect answers from many nodes (up to 21 ACKs from 7 nodes for\n"
          "a three-bucket QSO).  Each answer is logged with the node that sent\n"
          "it, and the client records every answer it receives.\n"
          "\n"
          "The optional --their-band, --their-mode and --sat options supply the\n"
          "other station's transmit band and mode (a crossband or cross-mode\n"
          "contact) and the satellite name (a satellite contact).  Omitting\n"
          "--their-band or --their-mode means the same band or mode as --band\n"
          "or --mode; omitting --sat means a non-satellite contact.  --sat\n"
          "accepts any spelling: the name is uppercased and stripped to A-Z\n"
          "and 0-9, so AO-91, AO 91 and AO91 all become AO91.\n"
          "\n"
          "With --dry-run no node is contacted and every frame the client\n"
          "would send is printed instead, the callsignSigningKey_v1 message\n"
          "first and the submissions after it.\n"
          "\n"
          "By default a QSO whose local record shows every bucket already\n"
          "held (an ACK or duplicate/refreshed NACK) is skipped before any\n"
          "hashing.  --force-send overrides that check and sends the stored\n"
          "submission frames again.\n"
          "\n"
          "--trace logs every message sent and received in full, which is how\n"
          "the frames are seen as they go on the wire.\n"
          "\n"
       << submission_options()
       << "  --help               print this help message and exit\n";
}

// The option keys the "submission" command accepts, so main can reject an
// option that belongs to a different command (e.g. "version --mycall").
std::set<std::string>
submission_option_names()
{
    std::set<std::string> names;
    // Bind the description to a named local: options() returns a reference to a
    // member of the description, which would dangle past the full-expression
    // if iterated on a temporary.
    const po::options_description desc = submission_options();
    for (const auto& opt : desc.options())
        names.insert(opt->long_name());
    return names;
}

// The options accepted by the "callsign-key" command.  The callsign is the
// command's positional argument for --show, --generate and --send; --list
// takes none.  --generate and --send may be combined with one callsign, to
// generate a new key and publish it at once.
po::options_description
callsign_key_options()
{
    po::options_description desc("callsign-key options");
    desc.add_options()
        ("list", "list the callsign signing keys in the store")
        ("show", "show the path and fingerprint of CALLSIGN's key")
        ("generate", "generate and store a new key for CALLSIGN (fatal if one exists)")
        ("send", "broadcast CALLSIGN's signing key to the network");
    return desc;
}

void
print_callsign_key_usage(std::ostream& os)
{
    os << "Usage: dqvn-client callsign-key --list\n"
          "       dqvn-client callsign-key --show CALLSIGN\n"
          "       dqvn-client callsign-key --generate CALLSIGN\n"
          "       dqvn-client callsign-key --send CALLSIGN\n"
          "       dqvn-client callsign-key --send --generate CALLSIGN\n"
          "\n"
          "Manage the client's store of callsign signing keys, one private key\n"
          "PEM file per callsign in client.callsignKeyDir (by default\n"
          "callsignKeys in the configuration directory).  A callsign containing\n"
          "'/' is stored under a name with '_' in its place: W1AW/3 is the file\n"
          "W1AW_3.pem.\n"
          "\n"
          "  --list              list every key in the store as a callsign and\n"
          "                      its wire fingerprint\n"
          "  --show CALLSIGN     show the path and fingerprint of CALLSIGN's key\n"
          "  --generate CALLSIGN generate and store a new key for CALLSIGN; a key\n"
          "                      already present is a fatal error and is not\n"
          "                      replaced\n"
          "  --send CALLSIGN     broadcast CALLSIGN's key in a\n"
          "                      callsignSigningKey_v1 frame.  The key must already\n"
          "                      exist unless --generate is given in the same run,\n"
          "                      in which case the new key is broadcast.  Sending\n"
          "                      dials a node (running peer discovery unless\n"
          "                      --no-discovery is given) and uses\n"
          "                      client.initialTtlMultihop as the frame's ttl.\n"
          "\n"
       << callsign_key_options()
       << "  --help              print this help message and exit\n";
}

// The option keys the "callsign-key" command accepts, so main can reject an
// option that belongs to a different command.
std::set<std::string>
callsign_key_option_names()
{
    std::set<std::string> names;
    const po::options_description desc = callsign_key_options();
    for (const auto& opt : desc.options())
        names.insert(opt->long_name());
    // The positional callsign argument (see command_line_options()).
    names.insert("positional_callsign");
    return names;
}

// Print the callsign, path and wire fingerprint of one key: the output --show,
// --generate and --send report, so a caller sees the same fields whichever
// action produced the key.
void
print_callsign_key_record(const std::string& callsign,
                          const std::string& path,
                          const std::string& fingerprint)
{
    std::cout << "callsign: " << callsign << "\n"
              << "path: " << path << "\n"
              << "fingerprint: " << fingerprint << "\n";
}

// The callsign a ".pem" key file name maps back to: the inverse of
// CallsignKeyStore::key_file_name(), which replaces each '/' with '_' and adds
// the extension.  A normalized callsign cannot contain '_' or '.', so the
// transform is unambiguous.
std::string
callsign_from_key_file_name(const std::string& name)
{
    std::string callsign = name;
    if (callsign.size() >= 4 && callsign.compare(callsign.size() - 4, 4, ".pem") == 0)
        callsign.resize(callsign.size() - 4);
    for (char& c : callsign) {
        if (c == '_')
            c = '/';
    }
    return callsign;
}

// List the store's keys, one line per key file: the callsign derived from the
// file name and the key's wire fingerprint (the form a qsoSubmission_v1 names).
// Only files whose name is one the store itself would give that callsign are
// listed.  A key file that cannot be loaded is reported and makes the command
// fail, while the remaining keys are still listed.
int
list_callsign_keys(const dqvn::CallsignKeyStore& store)
{
    const std::string& dir = store.directory();

    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) {
        Log::info() << "callsign-key: no key directory at " << dir
                    << "; 0 key(s)";
        return EXIT_SUCCESS;
    }

    std::vector<std::pair<std::string, std::string>> entries;
    std::filesystem::directory_iterator it(dir, ec);
    if (ec) {
        Log::fatal() << "callsign-key: cannot read the key directory " << dir
                     << ": " << ec.message();
        return EXIT_FAILURE;
    }
    for (const std::filesystem::directory_entry& entry : it) {
        std::error_code entry_ec;
        if (!entry.is_regular_file(entry_ec))
            continue;
        const std::string filename = entry.path().filename().string();
        if (entry.path().extension().string() != ".pem")
            continue;

        const std::string callsign = callsign_from_key_file_name(filename);
        std::string canonical;
        try {
            canonical = dqvn::CallsignKeyStore::key_file_name(callsign);
        } catch (const std::exception&) {
            Log::warn() << "callsign-key: ignoring key file " << entry.path().string()
                        << ": its name is not a callsign key file name";
            continue;
        }
        if (canonical != filename) {
            Log::warn() << "callsign-key: ignoring key file " << entry.path().string()
                        << ": its name is not the canonical name " << canonical;
            continue;
        }
        entries.emplace_back(callsign, entry.path().string());
    }
    std::sort(entries.begin(), entries.end());

    bool ok = true;
    for (const auto& entry : entries) {
        try {
            const std::shared_ptr<const dqvn::crypto::KeyPair> key =
                store.find(entry.first);
            if (!key) {
                Log::error() << "callsign-key: key file " << entry.second
                             << " disappeared while listing";
                ok = false;
                continue;
            }
            std::cout << entry.first << " " << key->fingerprint_wire() << "\n";
        } catch (const std::exception& e) {
            Log::error() << "callsign-key: " << e.what();
            ok = false;
        }
    }

    Log::info() << "callsign-key: " << entries.size() << " key(s) in " << dir;
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

// The "callsign-key" command: --list walks the key store; --show reports a
// stored key's path and wire fingerprint; --generate makes and stores a new key
// and refuses to replace one already held for the callsign; --send broadcasts a
// key to the network, and may be combined with --generate to broadcast a key
// just made.  The key store's directory comes from client.callsignKeyDir.
bool send_callsign_key(const po::variables_map& vm,
                       dqvn::PeerCache& peer_cache,
                       dqvn::ClientCache& client_cache,
                       const dqvn::config::Config& cfg,
                       const dqvn::config::Network& network,
                       const dqvn::crypto::KeyPair& keypair,
                       int ttl);

int
callsign_key_command(const po::variables_map& vm,
                     dqvn::PeerCache& peer_cache,
                     dqvn::ClientCache& client_cache,
                     const dqvn::config::Config& cfg,
                     const std::optional<dqvn::config::Network>& active)
{
    const bool list = vm.count("list") > 0;
    const bool show = vm.count("show") > 0;
    const bool generate = vm.count("generate") > 0;
    const bool send = vm.count("send") > 0;

    if (!list && !show && !generate && !send) {
        Log::fatal() << "error: callsign-key needs one of --list, --show, --generate "
                        "or --send";
        return EXIT_FAILURE;
    }
    if (list && (show || generate || send || vm.count("positional_callsign"))) {
        Log::fatal() << "error: --list takes no callsign and cannot be combined with "
                        "--show, --generate or --send";
        return EXIT_FAILURE;
    }
    if (show && (generate || send)) {
        Log::fatal() << "error: --show cannot be combined with --generate or --send";
        return EXIT_FAILURE;
    }
    if (!list && !vm.count("positional_callsign")) {
        Log::fatal() << "error: --show, --generate and --send need a CALLSIGN "
                        "argument";
        return EXIT_FAILURE;
    }

    try {
        dqvn::CallsignKeyStore key_store(cfg.client_callsign_key_dir());
        if (list)
            return list_callsign_keys(key_store);

        const std::string callsign = vm["positional_callsign"].as<std::string>();
        const std::string normalized = dqvn::normalize_callsign(callsign);
        const std::string path = key_store.key_path(callsign);

        if (generate && key_store.has(callsign)) {
            Log::fatal() << "error: a callsign signing key for " << normalized
                         << " already exists at " << path
                         << "; refusing to replace an existing key";
            return EXIT_FAILURE;
        }

        std::shared_ptr<const dqvn::crypto::KeyPair> key;
        if (generate) {
            key = key_store.key_for_callsign(callsign);
            Log::info() << "callsign-key: generated a new key for " << normalized
                        << " at " << path;
            print_callsign_key_record(normalized, path, key->fingerprint_wire());
        } else if (show) {
            key = key_store.find(callsign);
            if (!key) {
                Log::fatal() << "error: no callsign signing key for " << normalized
                             << " in " << key_store.directory();
                return EXIT_FAILURE;
            }
            print_callsign_key_record(normalized, path, key->fingerprint_wire());
            return EXIT_SUCCESS;
        } else {
            // --send without --generate: broadcast the key already stored.
            key = key_store.find(callsign);
            if (!key) {
                Log::fatal() << "error: no callsign signing key for " << normalized
                             << " in " << key_store.directory()
                             << "; run --generate first";
                return EXIT_FAILURE;
            }
        }

        if (send) {
            if (!active)
                throw std::runtime_error(
                    "network profile \"" + cfg.network()
                    + "\" not found in configuration");
            const int ttl = cfg.client_initial_ttl_multihop();
            if (ttl < 1)
                throw std::invalid_argument(
                    "client.initialTtlMultihop must be at least 1 to send the callsign "
                    "signing key");
            if (!send_callsign_key(vm, peer_cache, client_cache, cfg, *active, *key, ttl))
                return EXIT_FAILURE;
            if (!generate)
                print_callsign_key_record(normalized, path, key->fingerprint_wire());
        }
        return EXIT_SUCCESS;
    } catch (const std::exception& e) {
        Log::fatal() << "error: " << e.what();
        return EXIT_FAILURE;
    }
}

// The "submission" command: build a QSO from the command-line fields, sign and
// encrypt it into one submission per timestamp bucket
// (Qso::create_submissions), and send the resulting frames to a node: the
// callsignSigningKey_v1 message that publishes the signing key first, then the
// submissions.  When the client has subscription patterns configured, the
// connection also sends a one-hop subscribeReq_v1 to the node before the key.
// --dry-run prints the frames instead and contacts no node.
//
// The options were already parsed by main() into the shared variables_map.  The
// active network profile from the loaded configuration supplies the hashing
// context (bucket geometry and hash profiles) that create_submissions requires,
// and the client's callsign key store supplies the signing key for --mycall.
// The peer cache and network profile are the connection the frames are sent on,
// which --dry-run skips.
//
const char*
decision_kind_name(dqvn::SubmissionDecisionKind kind)
{
    switch (kind) {
    case dqvn::SubmissionDecisionKind::new_record:
        return "new_record";
    case dqvn::SubmissionDecisionKind::skip:
        return "skip";
    case dqvn::SubmissionDecisionKind::resume:
        return "resume";
    case dqvn::SubmissionDecisionKind::revision_needed:
        return "revision_needed";
    case dqvn::SubmissionDecisionKind::key_mismatch:
        return "key_mismatch";
    }
    return "unknown";
}

// The local submission record being updated by one run of the submission
// command.  The SubmissionRun callbacks call these methods when a frame is
// written or an ack/error arrives; each catches its own store error, logs it
// and sets `failed` so the run still finishes and the command exits failure at
// the end (docs/client-persistence.md IP6).
struct SubmissionRecordContext
{
    dqvn::QsoRecordStore* store = nullptr;
    std::string qsoRecordId;
    int revision = 0;
    // Maps a submission frame's matchHash to its bucket timestamp in the record.
    std::map<std::string, int64_t> bucketByMatchHash;
    bool failed = false;

    int64_t bucket_for(const std::string& match_hash) const
    {
        const auto it = bucketByMatchHash.find(match_hash);
        if (it == bucketByMatchHash.end()) {
            throw std::runtime_error("no bucket recorded for matchHash " + match_hash);
        }
        return it->second;
    }

    void record_frame_written(const dqvn::Message& frame, int64_t sent_at)
    {
        if (!store)
            return;
        try {
            const auto& sub =
                static_cast<const dqvn::QsoSubmissionPayload&>(frame.payload());
            const int64_t bucket = bucket_for(sub.matchHash);
            store->record_frame_sent(qsoRecordId, revision, bucket,
                                     frame.header().msgId,
                                     frame.header().issuedAt,
                                     frame.header().expiresAt,
                                     sent_at);
            Log::debug() << "submission: local record updated: frame sent qsoRecordId="
                         << qsoRecordId
                         << " revision=" << revision
                         << " bucket=" << bucket
                         << " msgId=" << frame.header().msgId
                         << " matchHash=" << sub.matchHash
                         << " sentAt=" << sent_at;
        } catch (const std::exception& e) {
            failed = true;
            Log::error() << "submission: cannot record sent frame in the local record: "
                         << e.what();
        }
    }

    void record_ack_response(const dqvn::Message& msg,
                             const dqvn::QsoSubmissionAckPayload& ack,
                             const std::string& match_hash,
                             int64_t received_at)
    {
        if (!store)
            return;
        try {
            dqvn::SubmissionAck record;
            record.msgId = msg.header().msgId;
            record.nodeId = msg.header().src;
            record.state = ack.state;
            record.status = ack.status;
            record.highestRevision = ack.highestRevision;
            record.storedAt = ack.storedAt;
            record.receivedAt = received_at;
            const int64_t bucket = bucket_for(match_hash);
            store->record_ack(qsoRecordId, revision, bucket, record);
            Log::debug() << "submission: local record updated: ack qsoRecordId="
                         << qsoRecordId
                         << " revision=" << revision
                         << " bucket=" << bucket
                         << " nodeId=" << record.nodeId
                         << " state=" << record.state
                         << " status=" << record.status
                         << " receivedAt=" << record.receivedAt;
        } catch (const std::exception& e) {
            failed = true;
            Log::error() << "submission: cannot record ack in the local record: "
                         << e.what();
        }
    }

    void record_error_response(const dqvn::Message& msg,
                               const dqvn::ErrorPayload& err,
                               const std::string& match_hash,
                               int64_t received_at)
    {
        if (!store)
            return;
        try {
            dqvn::SubmissionError record;
            record.msgId = msg.header().msgId;
            record.nodeId = msg.header().src;
            record.errorNum = err.errorNum;
            record.errorName = dqvn::protocol_error_name(err.errorNum);
            record.errorMsg = dqvn::sanitize_utf8(err.errorMsg);
            record.receivedAt = received_at;
            const int64_t bucket = bucket_for(match_hash);
            store->record_error(qsoRecordId, revision, bucket, record);
            Log::debug() << "submission: local record updated: error qsoRecordId="
                         << qsoRecordId
                         << " revision=" << revision
                         << " bucket=" << bucket
                         << " nodeId=" << record.nodeId
                         << " errorNum=" << record.errorNum
                         << " errorName=" << record.errorName
                         << " receivedAt=" << record.receivedAt;
        } catch (const std::exception& e) {
            failed = true;
            Log::error() << "submission: cannot record error in the local record: "
                         << e.what();
        }
    }
};

// send_submissions() is defined with the other commands that dial a node, below
// the peer-discovery helpers it uses.
bool send_submissions(const po::variables_map& vm,
                      dqvn::PeerCache& peer_cache,
                      dqvn::ClientCache& client_cache,
                      const dqvn::config::Config& cfg,
                      const dqvn::config::Network& network,
                      const dqvn::crypto::KeyPair& keypair,
                      const std::vector<nlohmann::json>& submissions,
                      int ttl,
                      int ack_timeout_seconds,
                      SubmissionRecordContext& record_ctx);

// After a new submission record is created, run the one-way linking pass so
// QSLs received before the QSO was submitted get their qslRefs entries.  A
// linking failure is logged and repair can be done by relink_all; it never
// stops the submission from being sent.
void
link_new_qso_record(const dqvn::config::Config& cfg,
                    dqvn::QsoRecordStore& record_store,
                    const std::string& qsoRecordId)
{
    Log::debug() << "submission: linking QSO " << qsoRecordId
                 << " against qslsDir=" << cfg.client_qsls_dir();
    try {
        dqvn::QslRecordStore qsl_store(cfg.client_qsls_dir());
        dqvn::QslLinker linker(record_store, qsl_store);
        const dqvn::QslLinkReport report =
            linker.link_qso(qsoRecordId, dqvn::now());
        Log::debug() << "submission: linking QSO " << qsoRecordId
                     << " result: matched=" << report.matched_qso_record_ids.size()
                     << " added=" << report.refs_added
                     << " updated=" << report.refs_updated
                     << " superseded=" << report.refs_superseded
                     << " resubmitSet=" << report.resubmit_states_set
                     << " resubmitCleared=" << report.resubmit_states_cleared;
        if (!report.matched_qso_record_ids.empty()) {
            Log::info() << "submission: linked stored QSLs to QSO "
                        << qsoRecordId;
        }
        const std::optional<dqvn::QsoRecord> loaded =
            record_store.load(qsoRecordId);
        if (loaded) {
            Log::debug() << "submission: QSO " << qsoRecordId
                         << " after linking: qslRefs="
                         << loaded->qslRefs.size() << " revisionNeeded="
                         << (loaded->revisionNeeded
                                 ? std::to_string(*loaded->revisionNeeded)
                                 : std::string("none"));
            for (const dqvn::QslRef& ref : loaded->qslRefs) {
                Log::debug() << "submission: QSO " << qsoRecordId
                             << " qslRef " << ref.qslRecordId
                             << " recordedAt=" << ref.recordedAt
                             << " ambiguous="
                             << (ref.ambiguous ? "true" : "false")
                             << " superseded="
                             << (ref.superseded ? "true" : "false");
            }
        }
        if (loaded && loaded->revisionNeeded) {
            Log::info() << "submission: QSO " << qsoRecordId
                        << " has a linked QSL advisory requesting revision "
                        << *loaded->revisionNeeded;
        }
    } catch (const std::exception& e) {
        Log::error() << "submission: linking stored QSLs to " << qsoRecordId
                     << " failed: " << e.what();
    }
}

int
submission_command(const po::variables_map& vm,
                   dqvn::PeerCache& peer_cache,
                   dqvn::ClientCache& client_cache,
                   const dqvn::config::Config& cfg,
                   const std::optional<dqvn::config::Network>& active)
{
    // The QSO fields are all required; only --awards may be omitted, in which
    // case it defaults to an empty JSON object.
    const char* required_options[] = {
        "mycall", "theircall", "utctime", "mode", "band"
    };
    for (const char* name : required_options) {
        if (!vm.count(name)) {
            Log::fatal() << "error: missing required option --" << name;
            return EXIT_FAILURE;
        }
    }

    try {
        const std::string mycall = vm["mycall"].as<std::string>();

        // How long to wait for submission acknowledgements after the frames
        // are sent: the configured client.submitAckTimeout unless --ack-timeout
        // overrides it for this run.
        int ack_timeout_seconds = cfg.client_submit_ack_timeout();
        if (vm.count("ack-timeout")) {
            ack_timeout_seconds = vm["ack-timeout"].as<int>();
            if (ack_timeout_seconds < 1)
                throw std::invalid_argument("--ack-timeout must be at least 1 second");
        }

        // The signing key is the callsign signing key this client keeps for
        // --mycall: the key stored from an earlier run, or a new one generated
        // and stored now, so one callsign always signs with the same key (see
        // CallsignKeyStore).  The store's directory comes from the
        // configuration, so a client run against another configuration keeps
        // its keys beside that configuration.  The key is whatever algorithm an
        // identity key is today, so it is held as the abstract crypto::KeyPair.
        dqvn::CallsignKeyStore key_store(cfg.client_callsign_key_dir());
        const std::shared_ptr<const dqvn::crypto::KeyPair> keypair =
            key_store.key_for_callsign(mycall);
        Log::info() << "submission: signing as " << dqvn::normalize_callsign(mycall)
                    << " with the key at " << key_store.key_path(mycall)
                    << " (" << keypair->fingerprint() << ")";

        // Optional awards JSON snippet; an empty object when omitted.
        nlohmann::json awards = nlohmann::json::object();
        if (vm.count("awards")) {
            try {
                awards = nlohmann::json::parse(vm["awards"].as<std::string>());
            } catch (const nlohmann::json::parse_error& e) {
                throw std::invalid_argument("--awards is not valid JSON: " +
                                            std::string(e.what()));
            }
        }

        dqvn::Qso qso(vm["mycall"].as<std::string>(),
                      vm["theircall"].as<std::string>(),
                      vm["band"].as<std::string>(),
                      vm["mode"].as<std::string>(),
                      vm["utctime"].as<std::string>());
        if (vm.count("their-band"))
            qso.set_their_band(vm["their-band"].as<std::string>());
        if (vm.count("their-mode"))
            qso.set_their_mode(vm["their-mode"].as<std::string>());
        if (vm.count("sat"))
            qso.set_sat(vm["sat"].as<std::string>());
        qso.set_awards(awards);

        // The hashing context comes from the active network profile: its
        // bucket geometry (numBuckets buckets of bucketSize_min minutes) and
        // its difficulty-ratchet hash profiles.  A configured network name
        // that matches no profile is a configuration error, not a best-effort
        // warning: unlike peer discovery, the hashing parameters are not
        // optional, and both sides of a QSO must hash identically.
        if (!active)
            throw std::runtime_error(
                "network profile \"" + cfg.network() + "\" not found in configuration");

        // Normalize and validate before any local record lookup (IP6 step 2).
        qso.normalize();
        if (!qso.validate())
            throw std::invalid_argument("submission: qso data failed validation");

        if (vm.count("dry-run")) {
            // create_submissions() hashes (Argon2id), signs, and encrypts the
            // QSO into the wire-format submissions, one per timestamp bucket.
            const std::vector<nlohmann::json> submissions = qso.create_submissions(
                *keypair, static_cast<unsigned>(active->num_buckets),
                static_cast<unsigned>(active->bucket_size_min),
                active->hash_profiles);

            // The callsignSigningKey_v1 payload that publishes the key these
            // submissions are signed under: the public key and its fingerprint,
            // and nothing else.  Neither the callsign nor its holder appears in
            // the message (protocol.md, "Callsign signing key distribution").
            const dqvn::CallsignSigningKeyPayload key_payload =
                dqvn::CallsignSigningKeyPayload::from_keypair(*keypair);

            // Every frame the client would send, in the order it would send
            // them: the key message first, then one submission per bucket.  The
            // key message is not a submission and has no matchHash, so a reader
            // tells the two apart by their fields.  --dry-run touches no store.
            nlohmann::json frames = nlohmann::json::array();
            frames.push_back(key_payload.to_json());
            for (const nlohmann::json& submission : submissions)
                frames.push_back(submission);
            std::cout << frames.dump(2) << "\n";
            Log::info() << "submission: --dry-run: " << frames.size()
                        << " frame(s) printed, no node contacted";
            return EXIT_SUCCESS;
        }

        // The ttl every frame of this run carries, from
        // client.initialTtlMultihop (proposal.md M5).  A ttl must be positive
        // for a frame to be valid on the wire, so a configured 0 is a
        // configuration error reported here rather than a frame every node
        // must refuse.
        const int ttl = cfg.client_initial_ttl_multihop();
        if (ttl < 1)
            throw std::invalid_argument(
                "client.initialTtlMultihop must be at least 1 to send a submission");

        // The local QSO record store and the pre-hash skip/resume decision
        // (IP6; docs/client-persistence.md section 6).  A skipped QSO never
        // reaches create_submissions() and so never pays Argon2id.
        const dqvn::QsoIdentifier identifier =
            dqvn::qso_identifier_from_qso(qso, cfg.network());
        const std::string qso_record_id = dqvn::qso_record_id(identifier);
        Log::debug() << "submission: QSO record ID " << qso_record_id
                     << " details: network=" << identifier.network
                     << " myCall=" << identifier.myCall
                     << " theirCall=" << identifier.theirCall
                     << " band=" << identifier.band
                     << " theirBand=" << identifier.theirBand
                     << " mode=" << identifier.mode
                     << " theirMode=" << identifier.theirMode
                     << " sat=" << identifier.sat
                     << " qsoTimestamp=" << identifier.qsoTimestamp
                     << " utcDate=" << identifier.utcDate;

        const std::string store_dir = cfg.client_qsos_dir();
        dqvn::QsoRecordStore record_store(store_dir);
        const std::string record_path = record_store.path_for(qso_record_id);
        Log::debug() << "submission: store lookup: dir=" << store_dir
                     << " qsoRecordId=" << qso_record_id
                     << " path=" << record_path;

        const std::string fingerprint = keypair->fingerprint_wire();
        dqvn::SubmissionDecision decision =
            record_store.should_skip(qso, cfg.network(), qso.awards(), fingerprint);
        Log::debug() << "submission: store lookup result: "
                     << (decision.record ? "record found" : "no record")
                     << " action=" << decision_kind_name(decision.kind)
                     << " detail=" << decision.detail;
        if (decision.record) {
            const dqvn::QsoRecord& existing = *decision.record;
            Log::debug() << "submission: existing record " << existing.qsoRecordId
                         << " recordVersion=" << existing.recordVersion
                         << " createdAt=" << existing.createdAt
                         << " updatedAt=" << existing.updatedAt
                         << " buckets=" << existing.buckets.size()
                         << " revisions=" << existing.revisions.size()
                         << " qslRefs=" << existing.qslRefs.size();
            for (const dqvn::QslRef& ref : existing.qslRefs) {
                Log::debug() << "submission: existing qslRef " << ref.qslRecordId
                             << " recordedAt=" << ref.recordedAt
                             << " ambiguous="
                             << (ref.ambiguous ? "true" : "false")
                             << " superseded="
                             << (ref.superseded ? "true" : "false");
            }
            if (!existing.revisions.empty()) {
                const dqvn::SubmissionRevision& latest = existing.revisions.back();
                Log::debug() << "submission: latest revision " << latest.revision
                             << " callsignSigningKeyFingerprint="
                             << latest.callsignSigningKeyFingerprint
                             << " awards=" << latest.awards.dump()
                             << " submittedAt=" << latest.submittedAt
                             << " lastSubmittedAt=" << latest.lastSubmittedAt;
                if (latest.acceptedAt) {
                    Log::debug() << "submission: latest revision acceptedAt="
                                 << *latest.acceptedAt;
                } else {
                    Log::debug() << "submission: latest revision acceptedAt=null";
                }
                for (const dqvn::SubmissionFrame& frame : latest.frames) {
                    Log::debug() << "submission: record frame revision="
                                 << latest.revision
                                 << " bucket=" << frame.bucketTimestamp
                                 << " matchHash=" << frame.matchHash
                                 << " held=" << (dqvn::bucket_held(frame) ? "yes" : "no")
                                 << " revisionNeeded="
                                 << (dqvn::bucket_revision_needed(frame) ? "yes" : "no")
                                 << " pending="
                                 << (dqvn::bucket_pending(frame) ? "yes" : "no")
                                 << " attempts=" << frame.attempts
                                 << " msgId=" << frame.msgId
                                 << " acks=" << frame.acks.size()
                                 << " errors=" << frame.errors.size();
                }
            }
        }
        if (decision.nextRevision) {
            Log::debug() << "submission: decision nextRevision="
                         << *decision.nextRevision;
        }
        if (decision.record && decision.record->revisionNeeded) {
            Log::debug() << "submission: existing record revisionNeeded="
                         << *decision.record->revisionNeeded;
        }

        const bool force_send = vm.count("force-send") > 0;
        if (decision.kind == dqvn::SubmissionDecisionKind::skip) {
            if (!force_send) {
                Log::info() << "submission: skipping QSO " << decision.qsoRecordId
                            << ": already submitted (" << decision.detail << ")";
                return EXIT_SUCCESS;
            }
            if (!decision.record || decision.record->revisions.empty()) {
                throw std::runtime_error(
                    "submission: --force-send with an empty stored record");
            }
            const dqvn::SubmissionRevision& latest =
                decision.record->revisions.back();
            decision.kind = dqvn::SubmissionDecisionKind::resume;
            decision.pendingFrames = latest.frames;
            decision.pendingBuckets.clear();
            for (const dqvn::SubmissionFrame& frame : latest.frames)
                decision.pendingBuckets.push_back(frame.bucketTimestamp);
            decision.detail = "--force-send overrides the already-submitted skip";
            Log::info() << "submission: --force-send: sending QSO "
                        << decision.qsoRecordId
                        << " even though the local record says it was already submitted";
            Log::debug() << "submission: --force-send decision: action=resume revision="
                         << latest.revision
                         << " frames=" << decision.pendingFrames.size();
        }
        if (decision.kind == dqvn::SubmissionDecisionKind::revision_needed
            || decision.kind == dqvn::SubmissionDecisionKind::key_mismatch) {
            throw std::runtime_error(decision.detail);
        }
        for (const int64_t bucket : decision.pendingBuckets) {
            Log::debug() << "submission: pending bucket " << bucket;
        }

        std::vector<nlohmann::json> submissions;
        std::map<std::string, int64_t> bucket_by_match_hash;
        int revision = 0;

        if (decision.kind == dqvn::SubmissionDecisionKind::new_record) {
            // Fresh submission: hash, sign and encrypt once, then write the
            // pending record before the first frame is sent (IP6 step 6/8).
            submissions = qso.create_submissions(
                *keypair, static_cast<unsigned>(active->num_buckets),
                static_cast<unsigned>(active->bucket_size_min), active->hash_profiles);
            const std::vector<int64_t> bucket_timestamps =
                dqvn::Timestamp::get_timestamp_buckets(
                    qso.timestamp(), static_cast<unsigned>(active->num_buckets),
                    static_cast<unsigned>(active->bucket_size_min));
            if (bucket_timestamps.size() != submissions.size()) {
                throw std::runtime_error(
                    "submission: bucket count does not match the generated submissions");
            }
            if (!submissions.empty())
                revision = submissions[0].value("revision", 0);

            std::vector<dqvn::SubmissionBucket> buckets;
            std::vector<dqvn::SubmissionFrame> frames;
            buckets.reserve(submissions.size());
            frames.reserve(submissions.size());
            for (std::size_t i = 0; i < submissions.size(); ++i) {
                const nlohmann::json& sub = submissions[i];
                const std::string match_hash =
                    sub.at("matchHash").get<std::string>();
                dqvn::SubmissionBucket bucket;
                bucket.bucketTimestamp = bucket_timestamps[i];
                bucket.matchHash = match_hash;
                buckets.push_back(bucket);

                dqvn::SubmissionFrame frame;
                frame.bucketTimestamp = bucket_timestamps[i];
                frame.matchHash = match_hash;
                frame.payload = sub.at("payload").get<std::string>();
                frame.keypart = sub.at("keypart").get<std::string>();
                frame.signature = sub.at("signature").get<std::string>();
                frames.push_back(frame);

                bucket_by_match_hash[match_hash] = bucket_timestamps[i];
            }
            Log::debug() << "submission: creating local record " << decision.qsoRecordId
                         << " path=" << record_path
                         << " revision=" << revision
                         << " buckets=" << buckets.size()
                         << " frames=" << frames.size();
            record_store.begin_submission(
                qso, cfg.network(), revision, qso.awards(), fingerprint, buckets,
                frames, dqvn::now());
            Log::debug() << "submission: local record " << decision.qsoRecordId
                         << " created with " << frames.size() << " pending frame(s)";
            link_new_qso_record(cfg, record_store, decision.qsoRecordId);
        } else {
            // Resume: reuse the stored payload/keypart/signature for every
            // bucket whose frame is not held, with a fresh wire frame header.
            if (!decision.record || decision.record->revisions.empty()) {
                throw std::runtime_error(
                    "submission: resume decision without a stored revision");
            }
            const dqvn::SubmissionRevision& latest =
                decision.record->revisions.back();
            revision = latest.revision;
            Log::debug() << "submission: resuming local record "
                         << decision.qsoRecordId << " revision=" << revision
                         << " pendingFrames=" << decision.pendingFrames.size();
            submissions.reserve(decision.pendingFrames.size());
            for (const dqvn::SubmissionFrame& frame : decision.pendingFrames) {
                nlohmann::json sub;
                sub["matchHash"] = frame.matchHash;
                sub["revision"] = revision;
                sub["payload"] = frame.payload;
                sub["keypart"] = frame.keypart;
                sub["signature"] = frame.signature;
                sub["publicKeyFingerprint"] =
                    latest.callsignSigningKeyFingerprint;
                submissions.push_back(std::move(sub));
                bucket_by_match_hash[frame.matchHash] = frame.bucketTimestamp;
            }
        }

        SubmissionRecordContext record_ctx;
        record_ctx.store = &record_store;
        record_ctx.qsoRecordId = decision.qsoRecordId;
        record_ctx.revision = revision;
        record_ctx.bucketByMatchHash = std::move(bucket_by_match_hash);

        // The frames go to a node: the key message first, then the submissions
        // that name it by fingerprint (protocol.md, "Callsign signing key
        // distribution").
        if (!send_submissions(vm, peer_cache, client_cache, cfg, *active,
                              *keypair, submissions, ttl,
                              ack_timeout_seconds, record_ctx))
            return EXIT_FAILURE;
        if (record_ctx.failed) {
            Log::error() << "submission: the submission ran, but the local QSO record "
                            "could not be updated completely";
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    } catch (const std::exception& e) {
        Log::fatal() << "error: " << e.what();
        return EXIT_FAILURE;
    }
}

// ---------------------------------------------------------------------------
// Helpers shared by the commands that dial a node
// ---------------------------------------------------------------------------

// Fill `state` with the identity this client connects as: the configured
// client id, the active network, the message-history limits that turn away a
// duplicated or replayed message, and the signing keypair.  Every DQVN client
// message is signed and clientHello_v1 carries the client's public key, so a
// client with no usable signing keypair would send a hello the node must
// reject: both an absent keypair and one that cannot be loaded are
// configuration errors, reported here (returning false) rather than warned
// about after a connection attempt.  `command` names the calling command in
// those messages.
bool
build_client_state(dqvn::ComponentState& state,
                   const dqvn::config::Config& cfg,
                   const dqvn::config::Network& network,
                   const std::string& command)
{
    // Unrecoverable validation failures must stop the process instead of unwinding through Asio
    // handlers, which would swallow the exception and keep running with invalid state.
    state.set_fatal_error_handler([](const std::string& reason) {
        Log::fatal() << "client stopping: " << reason;
        Log::flush();
        std::_Exit(EXIT_FAILURE);
    });
    state.set_network(network.name);
    // The configured comment, with %%CALLSIGN%% expanded, is carried in
    // clientHello_v1 just as the node's comment is carried in nodeHello_v1.
    state.set_comment(cfg.client_comment());
    // Remember recently accepted message ids and nonces so a duplicate or
    // replay from the node is refused.  In memory only; 0 disables a field.
    state.set_message_history_limits(cfg.client_num_message_ids_tracked(),
                                     cfg.client_num_nonces_tracked());
    if (cfg.client_key_pair().empty()) {
        Log::fatal() << command
                     << ": no client keypair configured; clientHello_v1 requires a signing keypair";
        return false;
    }
    try {
        state.set_keypair(
            dqvn::crypto::KeyPair::load_private_key_pem(cfg.client_key_pair()));
    } catch (const std::exception& e) {
        Log::fatal() << command << ": failed to load client keypair: " << e.what();
        return false;
    }
    // File this client's own key in the shared cache so the outbound manager's
    // originator-key lookup finds it without a parse (task 34).
    if (state.keypair() && !cfg.client_id().empty()) {
        try {
            dqvn::KeyCache::instance().put(
                cfg.client_id(), state.keypair()->public_key_pem(),
                state.keypair());
        } catch (const std::exception& e) {
            Log::warn() << command << ": cannot cache the client's own public key: "
                        << e.what();
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Per-method peer discovery helpers
// ---------------------------------------------------------------------------

// Join the IRC peer-discovery channel, add the nodes found there to `cache`
// under `network`, then disconnect and return so the caller can continue with
// the command.  The server, port, and channel come from the configured network
// profile's IRC settings.  Discovery is best-effort: an unreachable server is
// given up on after a timeout rather than allowed to hang the client.
void
discovery_irc_join(const std::string& network, dqvn::PeerCache& cache,
                   const std::string& server, uint16_t server_port,
                   dqvn::IrcTlsMode tls,
                   const std::string& channel,
                   const std::string& client_prefix,
                   const std::string& node_prefix)
{
    static constexpr std::chrono::seconds kDiscoveryTimeout(10);

    boost::asio::io_context io;
    dqvn::IrcClient::Config config;
    config.server = server;
    config.port = server_port;
    config.tls = tls;
    if (!client_prefix.empty())
        config.nick = client_prefix + dqvn::random_alphanumeric(
            // Keep the total nick within IRC limits: prefix + rand(12) is
            // safe for prefixes up to about 16 characters.
            12);
    else
        config.nick = dqvn::random_alphanumeric(16);
    config.username = dqvn::random_alphanumeric(8);
    config.realname = config.nick;
    config.channel = channel;

    dqvn::IrcClient client(io, config);

    // The channel's nick list ends the exchange: add every peer the discovery
    // nicks advertise to the cache, then quit and let the caller continue.  No
    // self-exclusion applies: for the client a co-located node (the host's own
    // address and listening port) is a valid connection target, not itself.
    bool got_names = false;
    client.set_nicklist_callback(
        [&, node_prefix](const std::string&, const std::vector<std::string>& nicks) {
            dqvn::add_irc_peers(cache, network, nicks, false, {}, node_prefix);
            got_names = true;
            client.quit("peer discovery complete");
        });

    client.start();

    // Drive the exchange until the nick list arrives or the deadline passes.
    // While disconnected the IrcClient keeps rescheduling reconnect timers, so
    // io_context::run_for() slices the loop; the callback above sets
    // got_names and quits the client, which leaves no work for the loop.
    const std::chrono::steady_clock::time_point start =
        std::chrono::steady_clock::now();
    while (!got_names &&
           std::chrono::steady_clock::now() - start < kDiscoveryTimeout) {
        io.run_for(std::chrono::milliseconds(100));
    }

    if (!got_names) {
        Log::warn() << "peer discovery timed out after "
                    << kDiscoveryTimeout.count()
                    << "s; continuing without peers";
        client.quit("peer discovery timeout");
        // Abandon any in-flight connect/read so io.run() returns now; the
        // IrcClient is destroyed (closing the socket) at scope end.
        io.stop();
        return;
    }

    // The callback quit the client; drain the QUIT and the socket close so the
    // disconnect completes cleanly before the io_context is destroyed.
    io.run();
}

// Join the configured network profile's IRC channel, log the nodes found
// there, then disconnect.  Best-effort: a failure must not stop the caller
// from proceeding.
void
discovery_irc(dqvn::PeerCache& cache,
               const dqvn::config::Network& network)
{
    // A profile with no IRC block has an empty server and channel, which
    // IrcClient's constructor would reject; skip discovery instead.
    if (network.irc.server_port < 1 || network.irc.server_port > 65535
        || network.irc.server.empty() || network.irc.channel.empty()) {
        Log::warn() << "network profile \"" << network.name
                    << "\" has no usable IRC settings; peer discovery skipped";
        return;
    }
    try {
        discovery_irc_join(network.name, cache,
                           network.irc.server,
                           static_cast<uint16_t>(network.irc.server_port),
                           network.irc.tls,
                           network.irc.channel,
                           network.irc.nick_client_prefix,
                           network.irc.nick_node_prefix);
    } catch (const std::exception& e) {
        Log::warn() << "peer discovery failed: " << e.what();
    }
}

// Run all three peer discovery methods (DNS, fallback seeds, IRC) to prime
// the peer cache.  Each method is best-effort: a failure in one does not
// stop the others from running.  Callers that need to gate discovery on
// their own conditions (--no-discovery, cache state, etc.) do so before
// calling this function.
void
run_peer_discovery(dqvn::PeerCache& cache,
                    const dqvn::config::Network& network)
{
    // Seed from DNS and fallback seeds first (best-effort, already
    // handles empty config and all errors internally).
    dqvn::seed_peers(cache, network.name,
                     network.peer_discovery_dns,
                     static_cast<uint16_t>(network.default_node_port),
                     network.fallback_seeds);

    // Startup peer discovery: join the configured network profile's IRC
    // channel, log the nodes found there, then disconnect and run the
    // command.  Best-effort; a failure must not stop the client from
    // proceeding.
    discovery_irc(cache, network);
}

// ---------------------------------------------------------------------------
// "test-connection" command
// ---------------------------------------------------------------------------

// The options accepted by the "test-connection" command.
po::options_description
test_connection_options()
{
    po::options_description desc("test-connection options");
    desc.add_options()
        ("discovery",
         "always run peer discovery, even if the cache has successful connections");
    return desc;
}

void
print_test_connection_usage(std::ostream& os)
{
    os << "Usage: dqvn-client test-connection [options]\n"
          "\n"
          "Connect to a peer from the peer cache.  If no peer has been\n"
          "successfully connected before (or --discovery is given), run\n"
          "DNS seeding, fallback seeding, and IRC peer discovery first.\n"
          "\n"
       << test_connection_options()
       << "  --help               print this help message and exit\n";
}

// The option keys the "test-connection" command accepts.
std::set<std::string>
test_connection_option_names()
{
    std::set<std::string> names;
    const po::options_description desc = test_connection_options();
    for (const auto& opt : desc.options())
        names.insert(opt->long_name());
    return names;
}

void
print_subscribe_usage(std::ostream& os)
{
    os << "Usage: dqvn-client subscribe [global options]\n"
          "\n"
          "Fetch new QSLs for the configured client.subscribe patterns from one\n"
          "node.  Reuses the per-node payload-updatedAt cursor (minus\n"
          "client.qslCursorSkewSec) as subscribeReq_v1.after, consumes the\n"
          "response and all queued qsl_v1 frames, and stores them through the\n"
          "client QSL store.  --since sets an explicit after lower bound.\n"
          "\n"
       << global_options();
}

// ---------------------------------------------------------------------------
// Inbound application messages
// ---------------------------------------------------------------------------
// The connection manager hands the client every validated application message
// the connection itself has no use for (see
// OutboundConnectionManager::set_message_handler).  One handler per message
// type the client expects to receive lives here, and handle_inbound_message()
// is the dispatcher installed on the manager.
//
// The submission command's own run correlates qsoSubmissionAck_v1 and
// error_v1 frames with the submissions it sent and logs them per answer (see
// SubmissionRun); the handlers here are the fallback for anything the
// connection delivers outside such a run, and log what arrived so a run shows
// the message reached its handler.  The local submission record of DQ11 is
// still future work.

void
handle_qso_submission_ack(const dqvn::Message& msg)
{
    const auto& ack = static_cast<const dqvn::QsoSubmissionAckPayload&>(msg.payload());
    Log::info() << "inbound qsoSubmissionAck_v1 " << msg.header().msgId
                << ": state=" << ack.state << " status=" << ack.status
                << " inResponseTo=" << ack.inResponseTo
                << " matchHash=" << ack.matchHash;
}

// An error_v1 is the node's refusal of a request -- a submission per DQ2, and
// whatever T23 defines after it.  Report it to the operator; when it answers a
// submission in a submission run, SubmissionRun logs it with the symbolic
// ERR_* name and the detail instead of this fallback.
void
handle_error(const dqvn::Message& msg)
{
    const auto& err = static_cast<const dqvn::ErrorPayload&>(msg.payload());
    Log::warn() << "inbound error_v1 " << msg.header().msgId
                << ": errorNum=" << err.errorNum
                << " inResponseTo=" << err.inResponseTo
                << " errorMsg=\"" << dqvn::sanitize_utf8(err.errorMsg) << "\"";
}

// The callsign patterns the most recent subscribeReq_v1 asked for, so a
// subscribeResp_v1 can be checked against them.  A response names no request it
// answers, so remembering the request is the only way to tell a fully honored
// subscription from a partial one, and that correlation belongs to the client
// rather than to the connection that carried the pair (gh issue #36, T43).  A
// client runs one command per process and connects to one node at a time, so
// one list is the whole of the state; set where the request is sent, read by
// handle_subscribe_resp().
std::vector<std::string> requested_subscribe_patterns;

// Report the outcome of a subscribeResp_v1 against the request this client made
// on the connection.  A response that arrives with no request on record is
// reported as such rather than as a list of unrequested patterns.
void
handle_subscribe_resp(const dqvn::Message& msg)
{
    const auto& resp = static_cast<const dqvn::SubscribeRespPayload&>(msg.payload());
    const dqvn::SubscriptionComparison result =
        dqvn::compare_subscriptions(requested_subscribe_patterns, resp.callsigns);

    if (result.requested.empty()) {
        Log::warn() << "inbound subscribeResp_v1 " << msg.header().msgId << ": "
                    << result.confirmed.size()
                    << " pattern(s) confirmed with no subscribeReq_v1 on record: "
                    << dqvn::join_patterns(result.confirmed);
        return;
    }

    if (result.extra.empty() && result.missing.empty()) {
        Log::info() << "inbound subscribeResp_v1 " << msg.header().msgId << ": "
                    << "subscription to " << result.requested.size()
                    << " pattern(s) confirmed: " << dqvn::join_patterns(result.requested);
        return;
    }

    Log::info() << "inbound subscribeResp_v1 " << msg.header().msgId << ": "
                << result.requested.size() << " pattern(s) requested, "
                << result.confirmed.size() << " confirmed";

    if (!result.extra.empty()) {
        Log::warn() << "subscribeResp_v1 confirmed " << result.extra.size()
                    << " pattern(s) that were not requested: "
                    << dqvn::join_patterns(result.extra);
    }
    if (!result.missing.empty()) {
        Log::error() << "subscribeResp_v1 did not confirm " << result.missing.size()
                     << " requested pattern(s): " << dqvn::join_patterns(result.missing);
    }
}

// A qsl_v1 is the match notice the subscription exists for.  The client key
// runtime has already validated and stored any verified signatures and
// advisories through QslRecordStore before dispatching here; this handler logs
// the accepted notice.
void
handle_qsl(const dqvn::Message& msg)
{
    Log::info() << "inbound qsl_v1 " << msg.header().msgId << " from "
                << msg.header().src;
}

// TODO: cache a callsign signing key the client learns (a peer's, or its own
// echoed back) so a later qsoSubmission_v1 or qsl_v1 can be resolved to the key
// it names.
void
handle_callsign_signing_key(const dqvn::Message& msg)
{
    Log::info() << "inbound callsignSigningKey_v1 " << msg.header().msgId
                << " from " << msg.header().src;
}

// Dispatch one inbound application message by type.  A type the client does not
// expect is logged and dropped: the connection manager refuses at the wire
// level the types that are wrong for this kind of connection, so this can only
// be a type this client version does not handle.
void
handle_inbound_message(const dqvn::Message& msg)
{
    const std::string& type = msg.header().msgType;
    if (type == "qsoSubmissionAck_v1") {
        handle_qso_submission_ack(msg);
    } else if (type == "error_v1") {
        handle_error(msg);
    } else if (type == "subscribeResp_v1") {
        handle_subscribe_resp(msg);
    } else if (type == "qsl_v1") {
        handle_qsl(msg);
    } else if (type == "callsignSigningKey_v1") {
        handle_callsign_signing_key(msg);
    } else {
        Log::debug() << "client: unhandled inbound message type " << type
                     << " " << msg.header().msgId;
    }
}

// ---------------------------------------------------------------------------
// Sending a submission run to a node (gh issues #53, #56)
// ---------------------------------------------------------------------------

// The frames one submission run sends, in order: the callsignSigningKey_v1
// message that publishes the signing key, and then one qsoSubmission_v1 frame
// per timestamp bucket.
//
// The key message must come first (protocol.md, "Callsign signing key
// distribution"): a submission names its callsign signing key by fingerprint
// alone, so a node that receives one must already hold the key.  Every frame is
// a broadcast (dest "*"), so the node this client is connected to keeps it and
// relays it to its peers.
//
// `submissions` is the JSON payload of each frame, as
// Qso::create_submissions() produced it; the payload is decoded back into a
// QsoSubmissionPayload so the frame carries exactly the fields that were
// signed and encrypted, and the frame's signature then covers those bytes.
//
// The ttl is `ttl` on every frame: the Message constructor's own default for a
// broadcast is the same value the shipped client.initialTtlMultihop carries,
// but a configured value must reach the wire as the operator set it.
std::vector<dqvn::Message>
build_submission_frames(const dqvn::ComponentState& state,
                        const dqvn::crypto::KeyPair& keypair,
                        const std::vector<nlohmann::json>& submissions,
                        int ttl)
{
    const int64_t expires_at = dqvn::now() + 30;

    std::vector<dqvn::Message> frames;
    frames.reserve(submissions.size() + 1);

    frames.emplace_back(
        std::make_unique<dqvn::CallsignSigningKeyPayload>(
            dqvn::CallsignSigningKeyPayload::from_keypair(keypair)),
        state,
        "*",
        expires_at);

    for (const nlohmann::json& submission : submissions) {
        auto payload = std::make_unique<dqvn::QsoSubmissionPayload>();
        payload->from_json(submission);
        frames.emplace_back(std::move(payload), state, "*", expires_at);
    }

    for (dqvn::Message& frame : frames)
        frame.header_mutable().ttl = ttl;

    return frames;
}

// Sends the frames of one submission run over an established connection, in
// order, then waits for the answers to the submissions and closes the
// connection once the wait is over.
//
// When the client has subscription patterns configured, the connection first
// sends a one-hop subscribeReq_v1 to the node it dialed, before the
// callsignSigningKey_v1 frame.  The subscribe request can only be built once
// the node's id is known from its hello, so it is inserted ahead of the key
// frame at that point; the node then treats the connection as a subscribed
// client and delivers qsl_v1 records (catch-up and live) while the submission
// frames are sent and answered.
//
// One frame is queued at a time: each write completion queues the next, so a
// frame that fails to write stops the run instead of being followed by frames
// the node cannot use.  A submission whose key message never arrived is one a
// node must refuse, and a submission that was never written is not a submission
// at all, so stopping is the honest outcome; the frames already written stay
// written, and the node answers each of them on its own.
//
// After the last frame is written the connection stays open for the full
// acknowledgement wait: for all of `ack_timeout_seconds` every
// qsoSubmissionAck_v1 (ACK or NACK) and error_v1 answering a frame of the run
// is logged with the node that sent it and recorded in the local QSO record.
// The wait is deliberately not cut short when the node this client dialed has
// answered every frame: every node that accepts a submission sends its own ack
// (one per bucket per node), so a QSO in a multi-node network can collect
// answers from many nodes, and those later answers are what the window is for.
// When the wait ends the connection closes with a goodbye, which
// OutboundConnectionManager writes after the frames.
class SubmissionRun
{
public:
    SubmissionRun(dqvn::OutboundConnectionManager& manager,
                  boost::asio::io_context& io,
                  std::vector<dqvn::Message> frames,
                  int ack_timeout_seconds,
                  SubmissionRecordContext* record_ctx)
        : manager_(manager),
          frames_(std::move(frames)),
          ack_timeout_seconds_(ack_timeout_seconds),
          record_ctx_(record_ctx),
          timer_(io)
    {
        for (const dqvn::Message& frame : frames_) {
            sent_ids_.insert(frame.header().msgId);
            if (frame.header().msgType == "qsoSubmission_v1") {
                const auto& sub =
                    static_cast<const dqvn::QsoSubmissionPayload&>(frame.payload());
                submissions_[frame.header().msgId] = sub.matchHash;
                pending_.insert(frame.header().msgId);
            }
        }
    }

    SubmissionRun(const SubmissionRun&) = delete;
    SubmissionRun& operator=(const SubmissionRun&) = delete;

    // Send the first frame.  The rest follow from the write completions, so the
    // caller runs the io_context until they have all run.
    void start();

    // The id the peer announced in its hello, used in the send logs.
    void set_remote_id(const std::string& remote_id) { remote_id_ = remote_id; }

    // Queue a one-hop subscribeReq_v1 ahead of the key and submission frames.
    // The request names the connected node as its destination, so it is built
    // after the hello and inserted here rather than in the constructor.
    void set_subscribe_request(dqvn::Message frame);

    // Handle one validated inbound application message.  Messages that answer a
    // frame of this run are logged and counted here; the rest go to the usual
    // client dispatch.
    void on_message(const dqvn::Message& msg);

    // The connection ended before the run closed it (the peer closed, a read
    // or keepalive failed, or a protocol error closed it).  Stop the wait so the
    // io_context can finish.
    void on_disconnect(const std::string& reason);

    // How many frames have been written.
    std::size_t sent() const { return sent_; }

    // True when every frame has been written.
    bool complete() const { return sent_ == frames_.size(); }

    // Why the run stopped early, or "" when it did not.
    const std::string& failure() const { return failure_; }

private:
    void send_next();
    void on_written(const boost::system::error_code& ec);
    void log_sent(const dqvn::Message& frame) const;
    void start_wait();
    void on_wait_timeout(const boost::system::error_code& ec);
    void handle_ack(const dqvn::Message& msg);
    void handle_error(const dqvn::Message& msg);
    std::size_t answered() const { return submissions_.size() - pending_.size(); }

    dqvn::OutboundConnectionManager& manager_;
    std::vector<dqvn::Message> frames_;
    std::string remote_id_;
    std::size_t sent_ = 0;
    std::string failure_;
    int ack_timeout_seconds_ = 0;
    SubmissionRecordContext* record_ctx_ = nullptr;
    boost::asio::steady_timer timer_;
    bool waiting_ = false;
    // Every msgId the run sent (the key message and the submissions), so an
    // error_v1 answering any of them is recognized as related to the run.
    std::set<std::string> sent_ids_;
    // The qsoSubmission_v1 frames by msgId, with the match hash each carries.
    std::map<std::string, std::string> submissions_;
    // The submission frames that have not yet been answered by an ack or error.
    std::set<std::string> pending_;
    std::size_t acks_received_ = 0;
    std::size_t nacks_received_ = 0;
    std::size_t errors_received_ = 0;
};

void
SubmissionRun::start()
{
    send_next();
}

void
SubmissionRun::set_subscribe_request(dqvn::Message frame)
{
    frames_.insert(frames_.begin(), std::move(frame));
}

void
SubmissionRun::send_next()
{
    if (sent_ >= frames_.size()) {
        // Every frame is written.  Wait for the answers, which arrive on the
        // read side of the same connection.
        start_wait();
        return;
    }

    const dqvn::Message& frame = frames_[sent_];
    manager_.send_message(frame,
                          [this](const boost::system::error_code& ec,
                                 std::size_t /*written*/) {
                              on_written(ec);
                          });
}

void
SubmissionRun::start_wait()
{
    Log::info() << "submission: sent " << frames_.size()
                << " frame(s); waiting " << ack_timeout_seconds_
                << "s for acknowledgements of " << pending_.size()
                << " submission frame(s)";
    waiting_ = true;
    // The timer is the only thing that ends the wait.  pending_ emptying means
    // every submission has some answer (ACK, NACK, or error_v1), not that every
    // node that will answer has done so yet; the full window collects the rest.
    timer_.expires_after(test_timed_wait_override(
        "DQVN_TEST_SUBMIT_ACK_TIMEOUT_MS",
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::seconds(ack_timeout_seconds_))));
    timer_.async_wait(std::bind(&SubmissionRun::on_wait_timeout, this,
                                std::placeholders::_1));
}

void
SubmissionRun::on_written(const boost::system::error_code& ec)
{
    if (ec) {
        failure_ = frames_[sent_].header().msgType + " "
                   + frames_[sent_].header().msgId + " could not be written: "
                   + ec.message();
        Log::error() << "submission: " << failure_ << "; stopped after " << sent_
                     << " frame(s)";
        return;
    }

    log_sent(frames_[sent_]);
    if (record_ctx_ && frames_[sent_].header().msgType == "qsoSubmission_v1")
        record_ctx_->record_frame_written(frames_[sent_], dqvn::now());
    ++sent_;
    send_next();
}

// Report one written frame.  The key message and a submission are reported
// differently because the operator is looking for different things in each: the
// key's fingerprint, which every submission of the run names, and a
// submission's match hash, which is what a node's acknowledgement will carry.
void
SubmissionRun::log_sent(const dqvn::Message& frame) const
{
    const std::string& type = frame.header().msgType;

    if (type == "subscribeReq_v1") {
        const auto& req =
            static_cast<const dqvn::SubscribeReqPayload&>(frame.payload());
        Log::info() << "submission: subscribeReq_v1 sent to " << remote_id_
                    << " (" << req.callsigns.size() << " pattern(s), after="
                    << req.after << ")";
        return;
    }

    if (type == "callsignSigningKey_v1") {
        const auto& key =
            static_cast<const dqvn::CallsignSigningKeyPayload&>(frame.payload());
        Log::info() << "submission: published the callsign signing key ("
                    << key.publicKeyFingerprint << ") to " << remote_id_;
        return;
    }

    if (type == "qsoSubmission_v1") {
        const auto& sub =
            static_cast<const dqvn::QsoSubmissionPayload&>(frame.payload());
        Log::info() << "submission: sent qsoSubmission_v1 " << frame.header().msgId
                    << " matchHash=" << sub.matchHash << " to " << remote_id_;
        return;
    }

    Log::info() << "submission: sent " << type << " " << frame.header().msgId
                << " to " << remote_id_;
}

void
SubmissionRun::on_message(const dqvn::Message& msg)
{
    const std::string& type = msg.header().msgType;
    if (type == "qsoSubmissionAck_v1") {
        handle_ack(msg);
        return;
    }
    if (type == "error_v1") {
        handle_error(msg);
        return;
    }
    handle_inbound_message(msg);
}

void
SubmissionRun::handle_ack(const dqvn::Message& msg)
{
    const auto& ack = static_cast<const dqvn::QsoSubmissionAckPayload&>(msg.payload());
    const auto submission_it = submissions_.find(ack.inResponseTo);
    if (submission_it == submissions_.end()) {
        // Not an answer to a submission of this run; report it the usual way.
        handle_inbound_message(msg);
        return;
    }
    if (record_ctx_) {
        record_ctx_->record_ack_response(msg, ack, submission_it->second, dqvn::now());
    }

    const std::string& node_id = msg.header().src;
    if (ack.state == "ACK") {
        ++acks_received_;
        Log::info() << "submission: ACK from " << node_id
                    << " inResponseTo=" << ack.inResponseTo
                    << " matchHash=" << ack.matchHash
                    << " status=" << ack.status
                    << " storedAt=" << ack.storedAt;
    } else if (ack.state == "NACK") {
        ++nacks_received_;
        const std::string highest =
            ack.highestRevision ? std::to_string(*ack.highestRevision) : "none";
        Log::warn() << "submission: NACK from " << node_id
                    << " inResponseTo=" << ack.inResponseTo
                    << " matchHash=" << ack.matchHash
                    << " reason=" << ack.status
                    << " highestRevision=" << highest
                    << " storedAt=" << ack.storedAt;
    } else {
        // An unknown state must not be read as acceptance; report it and keep
        // waiting for a state this client understands.
        Log::warn() << "submission: unrecognized qsoSubmissionAck_v1 state \""
                    << ack.state << "\" from " << node_id
                    << " inResponseTo=" << ack.inResponseTo
                    << " status=" << ack.status;
        return;
    }

    pending_.erase(ack.inResponseTo);
}

void
SubmissionRun::handle_error(const dqvn::Message& msg)
{
    const auto& err = static_cast<const dqvn::ErrorPayload&>(msg.payload());
    if (sent_ids_.find(err.inResponseTo) == sent_ids_.end()) {
        handle_inbound_message(msg);
        return;
    }
    if (record_ctx_) {
        const auto submission_it = submissions_.find(err.inResponseTo);
        if (submission_it != submissions_.end()) {
            record_ctx_->record_error_response(msg, err, submission_it->second,
                                               dqvn::now());
        }
    }

    ++errors_received_;
    Log::error() << "submission: ERROR from " << msg.header().src
                 << " inResponseTo=" << err.inResponseTo
                 << " " << dqvn::protocol_error_name(err.errorNum)
                 << " (" << err.errorNum << "): "
                 << dqvn::sanitize_utf8(err.errorMsg);

    pending_.erase(err.inResponseTo);
}

void
SubmissionRun::on_wait_timeout(const boost::system::error_code& ec)
{
    if (ec || !waiting_)
        return;
    waiting_ = false;
    if (pending_.empty()) {
        Log::info() << "submission: wait complete after " << ack_timeout_seconds_
                    << "s; all " << submissions_.size()
                    << " submission frame(s) answered (" << acks_received_
                    << " ACK(s), " << nacks_received_ << " NACK(s), "
                    << errors_received_ << " error(s))";
    } else {
        Log::warn() << "submission: timed out after " << ack_timeout_seconds_
                    << "s waiting for acknowledgements; " << answered() << " of "
                    << submissions_.size() << " submission frame(s) answered ("
                    << acks_received_ << " ACK(s), " << nacks_received_
                    << " NACK(s), " << errors_received_ << " error(s))";
    }
    manager_.close_with_goodbye("submissions sent", false);
}

void
SubmissionRun::on_disconnect(const std::string& reason)
{
    if (waiting_) {
        waiting_ = false;
        timer_.cancel();
        Log::warn() << "submission: connection ended while waiting for "
                       "acknowledgements: " << reason;
        return;
    }
    if (!complete() && failure_.empty())
        failure_ = "connection ended: " + reason;
}

// The client connection ended during a submission run: discard any pending
// key queries and tell the run, so its wait state is cleaned up too.
void
on_submission_disconnect(dqvn_client::ClientKeyRuntime& key_runtime,
                         SubmissionRun& run,
                         const std::string& reason)
{
    key_runtime.on_disconnect(reason);
    run.on_disconnect(reason);
}

struct SubscribeAfter
{
    int64_t after = 0;
    std::optional<int64_t> saved_cursor;
};

bool
compute_subscribe_after(dqvn::QslCursorStore& cursor_store,
                        const std::string& node_id,
                        const std::optional<int64_t>& since,
                        int skew_seconds,
                        SubscribeAfter& result,
                        std::string& error)
{
    result = SubscribeAfter();
    if (since) {
        result.after = *since;
        return true;
    }
    try {
        result.saved_cursor = cursor_store.cursor_for_node(node_id);
    } catch (const std::exception& e) {
        error = e.what();
        return false;
    }
    if (!result.saved_cursor)
        return true;
    const int64_t skew = skew_seconds > 0 ? skew_seconds : 0;
    result.after = *result.saved_cursor > skew
        ? *result.saved_cursor - skew
        : 0;
    return true;
}

// The one-hop subscribeReq_v1 frame built for a connected node, with the
// catch-up state it was built from.  A cursor read failure leaves `after` at 0
// so the frame is still built (`cursor_ok` false, `cursor_error` set), letting
// the caller either subscribe from the beginning or fail the command; a frame
// build failure (signing) is reported separately in `build_error` and leaves
// `frame` empty.
struct SubscribeRequestBuild
{
    std::optional<dqvn::Message> frame;
    SubscribeAfter selected;
    bool cursor_ok = true;
    std::string cursor_error;
    std::string build_error;
};

// Compute the catch-up position for `node_id` (saved cursor minus skew, or
// `since` when set) and build the subscribeReq_v1 frame that requests
// `patterns` from that position.  subscribeReq_v1 is one-hop: addressed to the
// connected node and never relayed onward.
SubscribeRequestBuild
build_subscribe_request(const dqvn::ComponentState& client_state,
                        dqvn::QslCursorStore& cursor_store,
                        const std::string& node_id,
                        const std::vector<std::string>& patterns,
                        const std::optional<int64_t>& since,
                        int skew_seconds)
{
    SubscribeRequestBuild result;
    result.cursor_ok = compute_subscribe_after(cursor_store, node_id, since,
                                               skew_seconds, result.selected,
                                               result.cursor_error);
    try {
        auto payload = std::make_unique<dqvn::SubscribeReqPayload>();
        payload->callsigns = patterns;
        payload->after = result.selected.after;
        result.frame.emplace(std::move(payload), client_state, node_id,
                             dqvn::now() + 30);
    } catch (const std::exception& e) {
        result.build_error = e.what();
    }
    return result;
}

struct SubmissionConnectContext
{
    const dqvn::ComponentState* client_state = nullptr;
    dqvn::OutboundConnectionManager* manager = nullptr;
    SubmissionRun* run = nullptr;
    dqvn::QslCursorStore* cursors = nullptr;
    const std::vector<std::string>* patterns = nullptr;
    int skew_seconds = 0;
    std::string* remote_id = nullptr;
    std::string* failure = nullptr;
};

// Handle the connection outcome of one submission run.  On failure the reason
// is recorded for the caller; on success the subscription request (when
// patterns are configured) is built and queued ahead of the key and submission
// frames, then the run starts sending.
void
on_submission_connect(SubmissionConnectContext& ctx,
                      std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                      std::string peer_id,
                      std::string error_msg)
{
    if (!error_msg.empty()) {
        if (ctx.failure)
            *ctx.failure = error_msg;
        return;
    }

    if (ctx.remote_id)
        *ctx.remote_id = peer_id;
    Log::info() << "submission: connected to " << peer_id;
    ctx.run->set_remote_id(peer_id);

    if (ctx.patterns && !ctx.patterns->empty()) {
        SubscribeRequestBuild prep = build_subscribe_request(
            *ctx.client_state, *ctx.cursors, peer_id, *ctx.patterns,
            std::nullopt, ctx.skew_seconds);
        if (!prep.cursor_ok) {
            Log::warn() << "submission: cannot read QSL cursor for " << peer_id
                        << ": " << prep.cursor_error
                        << "; subscribing with after=0";
        }
        if (!prep.frame) {
            const std::string reason =
                "failed to build subscribeReq_v1: " + prep.build_error;
            if (ctx.failure)
                *ctx.failure = reason;
            Log::error() << "submission: " << reason;
            ctx.manager->close_with_goodbye(reason, false);
            return;
        }
        requested_subscribe_patterns = *ctx.patterns;
        ctx.run->set_subscribe_request(std::move(*prep.frame));
    }
    ctx.run->start();
}

// Send `submissions` -- the qsoSubmission_v1 payloads for one QSO, one per
// timestamp bucket -- to a node, after publishing the callsign signing key they
// are signed under.  This is the "submission" command's caller of
// submission_command().
//
// Every key and submission frame is a broadcast, so reaching one node is
// enough: that node keeps the key and the submissions and relays them to its
// peers.  When the client has subscription patterns configured, the connection
// first sends a one-hop subscribeReq_v1 to the dialed node, before the key
// frame, so the node treats the connection as a subscribed client and delivers
// qsl_v1 records while the submission runs.  The run is test-connection's: run
// peer discovery unless --no-discovery says otherwise (and unless a peer has
// already been reached, in which case the cache is enough), dial a node, send
// the frames on the established connection, listen for `ack_timeout_seconds` --
// the full window, not cut short when every frame has an answer -- for the
// answers any node sends to the submissions, and close with a goodbye.  `ttl`
// is the ttl every broadcast frame carries; the caller has already held it to
// the value a frame may carry.
//
// Returns true once every frame has been written, false when no node could be
// reached or a write failed, in which case the reason is logged.
bool
send_submissions(const po::variables_map& vm,
                 dqvn::PeerCache& peer_cache,
                 dqvn::ClientCache& client_cache,
                 const dqvn::config::Config& cfg,
                 const dqvn::config::Network& network,
                 const dqvn::crypto::KeyPair& keypair,
                 const std::vector<nlohmann::json>& submissions,
                 int ttl,
                 int ack_timeout_seconds,
                 SubmissionRecordContext& record_ctx)
{
    // -----------------------------------------------------------------------
    // 1. Peer discovery (if needed)
    // -----------------------------------------------------------------------
    const bool discovery_disabled = vm.count("no-discovery") > 0;
    bool has_success = false;
    for (const auto& entry : peer_cache.peers_with_info(network.name)) {
        if (entry.second.connectSuccessCount > 0) {
            has_success = true;
            break;
        }
    }

    if (!discovery_disabled && !has_success) {
        Log::info() << "submission: no successful connections found, running peer discovery";
        run_peer_discovery(peer_cache, network);
    }

    if (peer_cache.peers_with_info(network.name).empty()) {
        Log::error() << "submission: no peer in the cache for network \""
                     << network.name << "\" to send the submissions to";
        return false;
    }

    // -----------------------------------------------------------------------
    // 2. Dial a node, send the frames and wait for the answers
    // -----------------------------------------------------------------------
    dqvn::ComponentState client_state(cfg.client_id());
    if (!build_client_state(client_state, cfg, network, "submission"))
        return false;

    boost::asio::io_context io;
    auto mgr = std::make_shared<dqvn::OutboundConnectionManager>(
        io, peer_cache, network.name);
    const std::vector<std::string> subscribe_patterns = cfg.client_subscribe();
    dqvn::QslCursorStore cursor_store(cfg.client_qsls_dir());
    mgr->set_write_limits(
        static_cast<std::size_t>(cfg.client_write_queue_max_bytes()),
        static_cast<std::size_t>(cfg.client_write_queue_max_frames()));
    mgr->set_client_retry_policy();

    // The frames are built from the local identity alone, so the run exists
    // before the connection is dialed and can receive the node's answers as
    // soon as they arrive.
    std::unique_ptr<SubmissionRun> run;
    try {
        run = std::make_unique<SubmissionRun>(
            *mgr,
            io,
            build_submission_frames(client_state, keypair, submissions, ttl),
            ack_timeout_seconds,
            &record_ctx);
    } catch (const std::exception& e) {
        Log::fatal() << "submission: the frames could not be built: " << e.what();
        return false;
    }

    // Inbound application messages are the client's to act on.  The key query
    // runtime answers keyReq_v1, consumes keyResp_v1, and queues local
    // messages that need key material; everything else goes to the submission
    // run, which matches answers to the frames it sent.
    auto command_key_store = open_key_query_callsign_store(cfg, "submission");
    dqvn_client::ClientKeyRuntime key_runtime(
        io,
        client_state,
        network.name,
        cfg.client_qsls_dir(),
        cfg.client_qsos_dir(),
        static_cast<std::size_t>(cfg.client_pending_message_max()),
        std::chrono::seconds(cfg.client_pending_message_timeout_sec()),
        peer_cache,
        client_cache,
        command_key_store.get(),
        *mgr,
        std::bind(&SubmissionRun::on_message, run.get(),
                  std::placeholders::_1));
    mgr->set_message_handler(
        std::bind(&dqvn_client::ClientKeyRuntime::handle_message,
                  &key_runtime,
                  std::placeholders::_1,
                  std::placeholders::_2));
    mgr->set_disconnect_handler(
        std::bind(&on_submission_disconnect, std::ref(key_runtime),
                  std::ref(*run), std::placeholders::_1));

    std::string remote_id;
    std::string failure;

    SubmissionConnectContext connect_ctx;
    connect_ctx.client_state = &client_state;
    connect_ctx.manager = mgr.get();
    connect_ctx.run = run.get();
    connect_ctx.cursors = &cursor_store;
    connect_ctx.patterns = &subscribe_patterns;
    connect_ctx.skew_seconds = cfg.client_qsl_cursor_skew_sec();
    connect_ctx.remote_id = &remote_id;
    connect_ctx.failure = &failure;

    mgr->start(client_state,
               dqvn::ConnectionType::client,
               "dqvn-client-submission",
               network.to_json(),
               static_cast<uint32_t>(cfg.client_max_retries()),
               cfg.client_tcp_timeout(),
               cfg.client_max_clock_skew(),
               cfg.client_hello_timeout(),
               // No periodic discovery: this run sends the frames it has to send
               // and waits for their answers, so exactly one exchange happens on
               // the connection.
               0,
               cfg.client_idle_ping_timeout(),
               cfg.client_pong_timeout(),
               std::bind(&on_submission_connect, std::ref(connect_ctx),
                         std::placeholders::_1, std::placeholders::_2,
                         std::placeholders::_3));

    // Run until every frame is written, the acknowledgement wait ends and the
    // goodbye drains, or until the manager gives up on reaching a node.
    io.run();

    if (!run->complete()) {
        std::string reason;
        if (!run->failure().empty())
            reason = run->failure();
        else if (!failure.empty())
            reason = failure;
        else
            reason = "no node could be reached";
        Log::fatal() << "submission: the submissions were not sent: " << reason;
        return false;
    }

    Log::info() << "submission: " << run->sent() << " frame(s) sent to " << remote_id;
    return true;
}

// Sends one callsign signing key broadcast over an established connection and
// closes the connection with a goodbye once the frame is written.  There is no
// acknowledgement to wait for: callsignSigningKey_v1 is a one-way broadcast
// (protocol.md, "Callsign signing key distribution").
class KeyBroadcastRun
{
public:
    KeyBroadcastRun(dqvn::OutboundConnectionManager& manager,
                    dqvn::Message frame)
        : manager_(manager),
          frame_(std::move(frame))
    {
    }

    KeyBroadcastRun(const KeyBroadcastRun&) = delete;
    KeyBroadcastRun& operator=(const KeyBroadcastRun&) = delete;

    // Send the frame.  The write completion closes the connection with a
    // goodbye, so the caller runs the io_context until it finishes.
    void start();

    // The id the peer announced in its hello, used in the send log.
    void set_remote_id(const std::string& remote_id) { remote_id_ = remote_id; }

    // The connection ended before the frame was written (the peer closed, a
    // read or keepalive failed, or a protocol error closed it).
    void on_disconnect(const std::string& reason);

    // True when the frame has been written.
    bool complete() const { return sent_; }

    // Why the run stopped early, or "" when it did not.
    const std::string& failure() const { return failure_; }

private:
    void on_written(const boost::system::error_code& ec);

    dqvn::OutboundConnectionManager& manager_;
    dqvn::Message frame_;
    std::string remote_id_;
    bool sent_ = false;
    std::string failure_;
};

void
KeyBroadcastRun::start()
{
    manager_.send_message(frame_,
                          [this](const boost::system::error_code& ec,
                                 std::size_t /*written*/) {
                              on_written(ec);
                          });
}

void
KeyBroadcastRun::on_written(const boost::system::error_code& ec)
{
    if (ec) {
        failure_ = frame_.header().msgType + " " + frame_.header().msgId
                   + " could not be written: " + ec.message();
        Log::error() << "callsign-key: " << failure_;
        return;
    }

    const auto& key =
        static_cast<const dqvn::CallsignSigningKeyPayload&>(frame_.payload());
    sent_ = true;
    Log::info() << "callsign-key: published the callsign signing key ("
                << key.publicKeyFingerprint << ") to " << remote_id_;
    manager_.close_with_goodbye("callsign signing key broadcast", false);
}

void
KeyBroadcastRun::on_disconnect(const std::string& reason)
{
    if (!sent_ && failure_.empty())
        failure_ = "connection ended: " + reason;
}

// The client connection ended during a callsign key broadcast.  Discard
// pending key queries and let the broadcast run report the ended connection.
void
on_key_broadcast_disconnect(dqvn_client::ClientKeyRuntime& key_runtime,
                            KeyBroadcastRun& run,
                            const std::string& reason)
{
    key_runtime.on_disconnect(reason);
    run.on_disconnect(reason);
}

// Broadcast `keypair`'s callsign signing key to the network in one
// callsignSigningKey_v1 frame.  The frame is a broadcast (dest "*") carrying
// `ttl`, so reaching one node is enough; the run is send_submissions' without
// any submission and without an acknowledgement wait: run peer discovery unless
// --no-discovery says otherwise, dial a node, write the frame, and close with a
// goodbye.  Returns true once the frame has been written, false when no node
// could be reached or the write failed, in which case the reason is logged.
bool
send_callsign_key(const po::variables_map& vm,
                  dqvn::PeerCache& peer_cache,
                  dqvn::ClientCache& client_cache,
                  const dqvn::config::Config& cfg,
                  const dqvn::config::Network& network,
                  const dqvn::crypto::KeyPair& keypair,
                  int ttl)
{
    // -----------------------------------------------------------------------
    // 1. Peer discovery (if needed)
    // -----------------------------------------------------------------------
    const bool discovery_disabled = vm.count("no-discovery") > 0;
    bool has_success = false;
    for (const auto& entry : peer_cache.peers_with_info(network.name)) {
        if (entry.second.connectSuccessCount > 0) {
            has_success = true;
            break;
        }
    }

    if (!discovery_disabled && !has_success) {
        Log::info() << "callsign-key: no successful connections found, running "
                       "peer discovery";
        run_peer_discovery(peer_cache, network);
    }

    if (peer_cache.peers_with_info(network.name).empty()) {
        Log::error() << "callsign-key: no peer in the cache for network \""
                     << network.name << "\" to send the callsign signing key to";
        return false;
    }

    // -----------------------------------------------------------------------
    // 2. Dial a node and send the key frame
    // -----------------------------------------------------------------------
    dqvn::ComponentState client_state(cfg.client_id());
    if (!build_client_state(client_state, cfg, network, "callsign-key"))
        return false;

    boost::asio::io_context io;
    auto mgr = std::make_shared<dqvn::OutboundConnectionManager>(
        io, peer_cache, network.name);
    mgr->set_write_limits(
        static_cast<std::size_t>(cfg.client_write_queue_max_bytes()),
        static_cast<std::size_t>(cfg.client_write_queue_max_frames()));
    mgr->set_client_retry_policy();

    std::unique_ptr<KeyBroadcastRun> run;
    try {
        dqvn::Message frame(
            std::make_unique<dqvn::CallsignSigningKeyPayload>(
                dqvn::CallsignSigningKeyPayload::from_keypair(keypair)),
            client_state,
            "*",
            dqvn::now() + 30);
        frame.header_mutable().ttl = ttl;
        run = std::make_unique<KeyBroadcastRun>(*mgr, std::move(frame));
    } catch (const std::exception& e) {
        Log::fatal() << "callsign-key: the key frame could not be built: " << e.what();
        return false;
    }

    auto command_key_store = open_key_query_callsign_store(cfg, "callsign-key");
    dqvn_client::ClientKeyRuntime key_runtime(
        io,
        client_state,
        network.name,
        cfg.client_qsls_dir(),
        cfg.client_qsos_dir(),
        static_cast<std::size_t>(cfg.client_pending_message_max()),
        std::chrono::seconds(cfg.client_pending_message_timeout_sec()),
        peer_cache,
        client_cache,
        command_key_store.get(),
        *mgr,
        std::bind(handle_inbound_message, std::placeholders::_1));
    mgr->set_message_handler(
        std::bind(&dqvn_client::ClientKeyRuntime::handle_message,
                  &key_runtime,
                  std::placeholders::_1,
                  std::placeholders::_2));
    mgr->set_disconnect_handler(
        std::bind(&on_key_broadcast_disconnect, std::ref(key_runtime),
                  std::ref(*run), std::placeholders::_1));

    std::string remote_id;
    std::string failure;

    mgr->start(client_state,
               dqvn::ConnectionType::client,
               "dqvn-client-callsign-key",
               network.to_json(),
               static_cast<uint32_t>(cfg.client_max_retries()),
               cfg.client_tcp_timeout(),
               cfg.client_max_clock_skew(),
               cfg.client_hello_timeout(),
               // No periodic discovery: this run sends one frame and closes.
               0,
               cfg.client_idle_ping_timeout(),
               cfg.client_pong_timeout(),
               [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                   std::string peer_id,
                   std::string error_msg) {
                   if (!error_msg.empty()) {
                       failure = error_msg;
                       return;
                   }

                   remote_id = peer_id;
                   Log::info() << "callsign-key: connected to " << peer_id;
                   run->set_remote_id(peer_id);
                   run->start();
               });

    io.run();

    if (!run->complete()) {
        std::string reason;
        if (!run->failure().empty())
            reason = run->failure();
        else if (!failure.empty())
            reason = failure;
        else
            reason = "no node could be reached";
        Log::fatal() << "callsign-key: the callsign signing key was not sent: "
                     << reason;
        return false;
    }

    Log::info() << "callsign-key: key frame sent to " << remote_id;
    return true;
}

// One-shot QSL subscription/catch-up state (T60).  After subscribeReq_v1 is
// sent, waits for subscribeResp_v1 within the response timeout and then keeps
// the connection open until no qsl_v1 frame has arrived for the idle timeout,
// or the peer closes the connection.  Accepted frames advance the cursor in
// ClientKeyRuntime before on_qsl_accepted() runs.
class SubscriptionRun
{
public:
    SubscriptionRun(boost::asio::io_context& io,
                    dqvn::OutboundConnectionManager& manager,
                    std::chrono::milliseconds response_timeout,
                    std::chrono::milliseconds idle_timeout)
        : manager_(manager)
        , response_timer_(io)
        , idle_timer_(io)
        , response_timeout_(response_timeout)
        , idle_timeout_(idle_timeout)
    {
    }

    ~SubscriptionRun()
    {
        cancel_timers();
    }

    SubscriptionRun(const SubscriptionRun&) = delete;
    SubscriptionRun& operator=(const SubscriptionRun&) = delete;

    void set_finish_callback(std::function<void(const std::string&)> callback)
    {
        finish_callback_ = std::move(callback);
    }

    void start(const std::string& node_id)
    {
        node_id_ = node_id;
        started_ = true;
        Log::debug() << "subscribe: waiting up to " << response_timeout_.count()
                     << "ms for subscribeResp_v1 from " << node_id
                     << ", idle timeout " << idle_timeout_.count() << "ms";
        arm_response_timer();
    }

    void on_response(bool confirmed)
    {
        if (finished_ || response_received_)
            return;
        response_received_ = true;
        response_confirmed_ = confirmed;
        response_timer_.cancel();
        Log::debug() << "subscribe: response received from " << node_id_
                     << " confirmed=" << (confirmed ? "true" : "false");
        arm_idle_timer();
    }

    void on_error(const std::string& detail)
    {
        if (finished_)
            return;
        fail("subscription failed: " + detail);
    }

    void on_qsl_accepted(const dqvn::Message& msg, bool stored)
    {
        if (finished_)
            return;
        qsl_frames_++;
        if (stored)
            qsl_new_++;
        const auto* payload =
            dynamic_cast<const dqvn::QslPayload*>(&msg.payload());
        if (payload && payload->updatedAt) {
            if (!max_updated_at_ || *payload->updatedAt > *max_updated_at_)
                max_updated_at_ = *payload->updatedAt;
        }
        Log::debug() << "subscribe: processed qsl_v1 " << msg.header().msgId
                     << " from " << msg.header().src
                     << " stored=" << (stored ? "true" : "false")
                     << " frames=" << qsl_frames_ << " new=" << qsl_new_
                     << " maxUpdatedAt="
                     << (max_updated_at_
                             ? std::to_string(*max_updated_at_)
                             : std::string("none"));
        if (response_received_)
            arm_idle_timer();
    }

    void on_disconnect(const std::string& reason)
    {
        if (finished_)
            return;
        cancel_timers();
        finished_ = true;
        if (!response_received_ && failure_.empty()) {
            failure_ = "connection ended before subscribeResp_v1 (" + reason + ")";
            Log::warn() << "subscribe: " << failure_;
        } else {
            Log::debug() << "subscribe: connection ended after response ("
                         << reason << "); frames=" << qsl_frames_
                         << " new=" << qsl_new_;
        }
    }

    void fail(const std::string& detail)
    {
        if (finished_)
            return;
        failure_ = detail;
        finish("subscription failed");
    }

    bool started() const { return started_; }
    bool finished() const { return finished_; }
    bool response_received() const { return response_received_; }
    bool response_confirmed() const { return response_confirmed_; }
    const std::string& failure() const { return failure_; }
    const std::string& node_id() const { return node_id_; }
    std::size_t qsl_frames() const { return qsl_frames_; }
    std::size_t qsl_new() const { return qsl_new_; }
    std::optional<int64_t> max_updated_at() const { return max_updated_at_; }

private:
    void arm_response_timer()
    {
        response_timer_.expires_after(response_timeout_);
        response_timer_.async_wait(
            std::bind(&SubscriptionRun::on_response_timeout, this,
                      std::placeholders::_1));
    }

    void on_response_timeout(const boost::system::error_code& ec)
    {
        if (ec || finished_ || response_received_)
            return;
        failure_ = "timed out waiting for subscribeResp_v1";
        finish("subscribe response timed out");
    }

    void arm_idle_timer()
    {
        idle_timer_.cancel();
        idle_timer_.expires_after(idle_timeout_);
        idle_timer_.async_wait(
            std::bind(&SubscriptionRun::on_idle_timeout, this,
                      std::placeholders::_1));
    }

    void on_idle_timeout(const boost::system::error_code& ec)
    {
        if (ec || finished_)
            return;
        Log::debug() << "subscribe: catch-up idle timeout after "
                     << idle_timeout_.count() << "ms; frames=" << qsl_frames_
                     << " new=" << qsl_new_;
        finish("subscription catch-up complete");
    }

    void cancel_timers()
    {
        response_timer_.cancel();
        idle_timer_.cancel();
    }

    void finish(const std::string& reason)
    {
        if (finished_)
            return;
        finished_ = true;
        cancel_timers();
        if (finish_callback_)
            finish_callback_(reason);
        else
            manager_.close_with_goodbye(reason, false);
    }

    dqvn::OutboundConnectionManager& manager_;
    boost::asio::steady_timer response_timer_;
    boost::asio::steady_timer idle_timer_;
    std::chrono::milliseconds response_timeout_;
    std::chrono::milliseconds idle_timeout_;
    std::function<void(const std::string&)> finish_callback_;
    std::string node_id_;
    bool started_ = false;
    bool finished_ = false;
    bool response_received_ = false;
    bool response_confirmed_ = false;
    std::size_t qsl_frames_ = 0;
    std::size_t qsl_new_ = 0;
    std::optional<int64_t> max_updated_at_;
    std::string failure_;
};

void
finish_subscription_run(dqvn_client::ClientKeyRuntime& key_runtime,
                        dqvn::OutboundConnectionManager& manager,
                        const std::string& reason)
{
    key_runtime.on_disconnect(reason);
    manager.close_with_goodbye(reason, false);
}

void
on_subscription_disconnect(dqvn_client::ClientKeyRuntime& key_runtime,
                           SubscriptionRun& run,
                           const std::string& reason)
{
    key_runtime.on_disconnect(reason);
    run.on_disconnect(reason);
}

bool
parse_since_option(const po::variables_map& vm,
                   std::optional<int64_t>& since)
{
    since.reset();
    if (!vm.count("since"))
        return true;
    const std::string raw = vm["since"].as<std::string>();
    if (raw.empty()) {
        Log::fatal() << "error: --since requires a timestamp";
        return false;
    }
    bool digits = true;
    for (const char c : raw) {
        if (c < '0' || c > '9') {
            digits = false;
            break;
        }
    }
    if (digits) {
        int64_t value = 0;
        for (const char c : raw) {
            const int digit = c - '0';
            if (value > (std::numeric_limits<int64_t>::max() - digit) / 10) {
                Log::fatal() << "error: --since: timestamp is out of range";
                return false;
            }
            value = value * 10 + digit;
        }
        since = value;
        return true;
    }
    try {
        const int64_t value = dqvn::Timestamp::parse_iso(raw);
        if (value < 0) {
            Log::fatal() << "error: --since: timestamp must not be before 1970: "
                         << raw;
            return false;
        }
        since = value;
        return true;
    } catch (const std::exception& e) {
        Log::fatal() << "error: --since: invalid timestamp \"" << raw << "\": "
                     << e.what();
        return false;
    }
}

void
handle_subscription_message(SubscriptionRun& run,
                            const dqvn::Message& msg)
{
    const std::string& type = msg.header().msgType;
    if (type == "subscribeResp_v1") {
        const auto& resp =
            static_cast<const dqvn::SubscribeRespPayload&>(msg.payload());
        const dqvn::SubscriptionComparison comparison =
            dqvn::compare_subscriptions(requested_subscribe_patterns,
                                        resp.callsigns);
        const bool confirmed = !resp.callsigns.empty()
            && comparison.missing.empty() && comparison.extra.empty();
        Log::debug() << "subscribe: subscribeResp_v1 " << msg.header().msgId
                     << " from " << msg.header().src << ": confirmed="
                     << (confirmed ? "true" : "false")
                     << " responsePatterns=" << resp.callsigns.size()
                     << " requestedPatterns="
                     << requested_subscribe_patterns.size();
        run.on_response(confirmed);
    } else if (type == "error_v1") {
        const auto& err =
            static_cast<const dqvn::ErrorPayload&>(msg.payload());
        run.on_error("error_v1 " + std::to_string(err.errorNum) + ": "
                     + dqvn::sanitize_utf8(err.errorMsg));
    }
    handle_inbound_message(msg);
}

struct SubscribeConnectContext
{
    const dqvn::ComponentState* client_state = nullptr;
    dqvn::OutboundConnectionManager* manager = nullptr;
    SubscriptionRun* run = nullptr;
    dqvn::QslCursorStore* cursors = nullptr;
    const std::vector<std::string>* patterns = nullptr;
    const std::optional<int64_t>* since = nullptr;
    int skew_seconds = 0;
    bool* connected = nullptr;
    std::string* connect_failure = nullptr;
    std::string command;
};

struct SubscribeConnectHandler
{
    SubscribeConnectContext* context = nullptr;

    void operator()(std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                    std::string remote_id,
                    std::string error_msg) const
    {
        SubscribeConnectContext& ctx = *context;
        if (!error_msg.empty()) {
            Log::info() << ctx.command << ": failed: " << error_msg;
            if (ctx.connect_failure)
                *ctx.connect_failure = error_msg;
            return;
        }
        Log::info() << ctx.command << ": connected to " << remote_id;
        if (ctx.connected)
            *ctx.connected = true;
        if (!ctx.patterns || ctx.patterns->empty())
            return;

        SubscribeRequestBuild prep = build_subscribe_request(
            *ctx.client_state, *ctx.cursors, remote_id, *ctx.patterns,
            *ctx.since, ctx.skew_seconds);
        if (!prep.cursor_ok) {
            Log::error() << ctx.command << ": cannot read QSL cursor for "
                         << remote_id << ": " << prep.cursor_error;
            ctx.run->fail("cannot read QSL cursor for " + remote_id + ": "
                          + prep.cursor_error);
            return;
        }
        const SubscribeAfter& selected = prep.selected;
        Log::debug() << ctx.command << ": QSL catch-up for " << remote_id
                     << ": savedCursor="
                     << (selected.saved_cursor
                             ? std::to_string(*selected.saved_cursor)
                             : std::string("none"))
                     << " skew=" << ctx.skew_seconds
                     << " sinceOverride="
                     << (ctx.since && ctx.since->has_value()
                             ? std::to_string(ctx.since->value())
                             : std::string("none"))
                     << " after=" << selected.after;
        if (!prep.frame) {
            Log::warn() << ctx.command
                        << ": failed to send subscribeReq_v1: "
                        << prep.build_error;
            ctx.run->fail(std::string("failed to send subscribeReq_v1: ")
                          + prep.build_error);
            return;
        }
        try {
            requested_subscribe_patterns = *ctx.patterns;
            ctx.manager->send_message(*prep.frame);
            ctx.run->start(remote_id);
            Log::info() << ctx.command << ": subscribeReq_v1 sent to "
                        << remote_id << " (" << ctx.patterns->size()
                        << " pattern(s), after=" << selected.after << ")";
        } catch (const std::exception& e) {
            Log::warn() << ctx.command
                        << ": failed to send subscribeReq_v1: " << e.what();
            ctx.run->fail(std::string("failed to send subscribeReq_v1: ")
                          + e.what());
        }
    }
};

// The "test-connection" command: check the peer cache for a successful
// connection; if none exists (or --discovery is given), run all three peer
// discovery sources (DNS, fallback seeds, IRC) to prime the cache, then use
// OutboundConnectionManager to connect to a peer.
int
test_connection_command(const po::variables_map& vm,
                         dqvn::PeerCache& peer_cache,
                         dqvn::ClientCache& client_cache,
                         const dqvn::config::Config& cfg,
                         const std::optional<dqvn::config::Network>& active)
{
    std::optional<int64_t> since;
    if (!parse_since_option(vm, since))
        return EXIT_FAILURE;

    // -----------------------------------------------------------------------
    // 1. Peer discovery (if needed)
    // -----------------------------------------------------------------------
    const bool force_discovery = vm.count("discovery") > 0;
    const bool discovery_disabled = vm.count("no-discovery") > 0;

    if (force_discovery && discovery_disabled) {
        Log::fatal() << "cannot use --no-discovery and --discovery options together";
        return EXIT_FAILURE;
    }

    // Check whether any peer has a successful connection.
    bool has_success = false;
    if (active) {
        const std::map<dqvn::Peer, dqvn::PeerInfo> all =
            peer_cache.peers_with_info(active->name);
        for (const auto& entry : all) {
            if (entry.second.connectSuccessCount > 0) {
                has_success = true;
                break;
            }
        }
    }

    if (active && !discovery_disabled && (force_discovery || !has_success)) {
        if (force_discovery)
            Log::info() << "test-connection: --discovery set, forcing peer discovery";
        else
            Log::info() << "test-connection: no successful connections found, running peer discovery";

        run_peer_discovery(peer_cache, *active);
    }

    // -----------------------------------------------------------------------
    // 2. Connect to a peer
    // -----------------------------------------------------------------------
    if (!active) {
        Log::fatal() << "error: no active network profile";
        return EXIT_FAILURE;
    }

    // There must be at least one peer to try.
    {
        const std::map<dqvn::Peer, dqvn::PeerInfo> all =
            peer_cache.peers_with_info(active->name);
        if (all.empty()) {
            Log::fatal() << "error: no peers in cache for network \"" << active->name << "\"";
            return EXIT_FAILURE;
        }
        Log::info() << "test-connection: " << all.size() << " peers in cache";
    }

    // Build the client's ComponentState from the config identity.
    dqvn::ComponentState client_state(cfg.client_id());
    if (!build_client_state(client_state, cfg, *active, "test-connection"))
        return EXIT_FAILURE;

    // Create an io_context and run the outbound connection manager.
    boost::asio::io_context io;

    auto mgr = std::make_shared<dqvn::OutboundConnectionManager>(
        io, peer_cache, active->name);

    // Bound what may be buffered for the node while a write is in flight.
    mgr->set_write_limits(
        static_cast<std::size_t>(cfg.client_write_queue_max_bytes()),
        static_cast<std::size_t>(cfg.client_write_queue_max_frames()));
    mgr->set_client_retry_policy();

    const std::vector<std::string> subscribe_patterns = cfg.client_subscribe();
    dqvn::QslCursorStore cursor_store(cfg.client_qsls_dir());
    const auto response_timeout = test_timed_wait_override(
        "DQVN_TEST_SUBSCRIBE_RESPONSE_TIMEOUT_MS",
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::seconds(cfg.client_catchup_timeout_sec())));
    const auto idle_timeout = test_timed_wait_override(
        "DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS",
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::seconds(cfg.client_catchup_idle_timeout_sec())));
    SubscriptionRun subscription_run(io, *mgr, response_timeout, idle_timeout);

    // Inbound application messages (acks, errors, subscription responses) are
    // the client's to act on; the key query runtime handles key control and
    // pending messages first, then dispatches the rest.
    auto command_key_store =
        open_key_query_callsign_store(cfg, "test-connection");
    dqvn_client::ClientKeyRuntime key_runtime(
        io,
        client_state,
        active->name,
        cfg.client_qsls_dir(),
        cfg.client_qsos_dir(),
        static_cast<std::size_t>(cfg.client_pending_message_max()),
        std::chrono::seconds(cfg.client_pending_message_timeout_sec()),
        peer_cache,
        client_cache,
        command_key_store.get(),
        *mgr,
        std::bind(handle_subscription_message, std::ref(subscription_run),
                  std::placeholders::_1));
    key_runtime.set_qsl_accepted_handler(
        std::bind(&SubscriptionRun::on_qsl_accepted, &subscription_run,
                  std::placeholders::_1, std::placeholders::_2));
    subscription_run.set_finish_callback(
        std::bind(finish_subscription_run, std::ref(key_runtime),
                  std::ref(*mgr), std::placeholders::_1));
    mgr->set_message_handler(
        std::bind(&dqvn_client::ClientKeyRuntime::handle_message,
                  &key_runtime,
                  std::placeholders::_1,
                  std::placeholders::_2));
    mgr->set_disconnect_handler(
        std::bind(on_subscription_disconnect, std::ref(key_runtime),
                  std::ref(subscription_run), std::placeholders::_1));

    const int tcp_timeout = cfg.client_tcp_timeout();
    const int max_clock_skew = cfg.client_max_clock_skew();
    const int hello_timeout = cfg.client_hello_timeout();
    const int discovery_interval = cfg.client_peer_discovery_interval();
    const std::string user_agent = "dqvn-client-test-connection";

    bool connected = false;
    std::string connect_failure;
    SubscribeConnectContext connect_ctx;
    connect_ctx.client_state = &client_state;
    connect_ctx.manager = mgr.get();
    connect_ctx.run = &subscription_run;
    connect_ctx.cursors = &cursor_store;
    connect_ctx.patterns = &subscribe_patterns;
    connect_ctx.since = &since;
    connect_ctx.skew_seconds = cfg.client_qsl_cursor_skew_sec();
    connect_ctx.connected = &connected;
    connect_ctx.connect_failure = &connect_failure;
    connect_ctx.command = "test-connection";
    SubscribeConnectHandler connect_handler;
    connect_handler.context = &connect_ctx;
    mgr->start(client_state,
               dqvn::ConnectionType::client,
               user_agent,
               active->to_json(),
               static_cast<uint32_t>(cfg.client_max_retries()),
               tcp_timeout,
               max_clock_skew,
               hello_timeout,
               discovery_interval,
               cfg.client_idle_ping_timeout(),
               cfg.client_pong_timeout(),
               connect_handler);

    // Run until the manager completes (success or exhaustion).
    io.run();

    if (!connected)
        return EXIT_FAILURE;
    if (subscription_run.started() && !subscription_run.failure().empty()) {
        Log::debug() << "test-connection: subscription session ended: "
                     << subscription_run.failure();
    }
    return EXIT_SUCCESS;
}

// ---------------------------------------------------------------------------
// "subscribe" command (T60)
// ---------------------------------------------------------------------------

// Fetch new QSLs for the configured subscription patterns from one node,
// using and updating the per-node payload-updatedAt cursor.  Exit status is 0
// only when a subscription response was received and confirmed; "no new QSLs"
// is a successful outcome distinct from connection or subscription failure.
int
subscribe_command(const po::variables_map& vm,
                  dqvn::PeerCache& peer_cache,
                  dqvn::ClientCache& client_cache,
                  const dqvn::config::Config& cfg,
                  const std::optional<dqvn::config::Network>& active)
{
    std::optional<int64_t> since;
    if (!parse_since_option(vm, since))
        return EXIT_FAILURE;

    const std::vector<std::string> subscribe_patterns = cfg.client_subscribe();
    if (subscribe_patterns.empty()) {
        Log::fatal() << "error: subscribe: no subscription patterns configured; "
                        "use --subscribe or --subscribe-strict";
        return EXIT_FAILURE;
    }
    if (!active) {
        Log::fatal() << "error: no active network profile";
        return EXIT_FAILURE;
    }

    const bool discovery_disabled = vm.count("no-discovery") > 0;
    bool has_success = false;
    for (const auto& entry : peer_cache.peers_with_info(active->name)) {
        if (entry.second.connectSuccessCount > 0) {
            has_success = true;
            break;
        }
    }
    if (!discovery_disabled && !has_success) {
        Log::info() << "subscribe: no successful connections found, running "
                       "peer discovery";
        run_peer_discovery(peer_cache, *active);
    }
    if (peer_cache.peers_with_info(active->name).empty()) {
        Log::error() << "subscribe: no peer in the cache for network \""
                     << active->name << "\"";
        return EXIT_FAILURE;
    }

    dqvn::ComponentState client_state(cfg.client_id());
    if (!build_client_state(client_state, cfg, *active, "subscribe"))
        return EXIT_FAILURE;

    boost::asio::io_context io;
    auto mgr = std::make_shared<dqvn::OutboundConnectionManager>(
        io, peer_cache, active->name);
    mgr->set_write_limits(
        static_cast<std::size_t>(cfg.client_write_queue_max_bytes()),
        static_cast<std::size_t>(cfg.client_write_queue_max_frames()));
    mgr->set_client_retry_policy();

    dqvn::QslCursorStore cursor_store(cfg.client_qsls_dir());
    const auto response_timeout = test_timed_wait_override(
        "DQVN_TEST_SUBSCRIBE_RESPONSE_TIMEOUT_MS",
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::seconds(cfg.client_catchup_timeout_sec())));
    const auto idle_timeout = test_timed_wait_override(
        "DQVN_TEST_SUBSCRIBE_IDLE_TIMEOUT_MS",
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::seconds(cfg.client_catchup_idle_timeout_sec())));
    SubscriptionRun run(io, *mgr, response_timeout, idle_timeout);

    auto command_key_store = open_key_query_callsign_store(cfg, "subscribe");
    dqvn_client::ClientKeyRuntime key_runtime(
        io,
        client_state,
        active->name,
        cfg.client_qsls_dir(),
        cfg.client_qsos_dir(),
        static_cast<std::size_t>(cfg.client_pending_message_max()),
        std::chrono::seconds(cfg.client_pending_message_timeout_sec()),
        peer_cache,
        client_cache,
        command_key_store.get(),
        *mgr,
        std::bind(handle_subscription_message, std::ref(run),
                  std::placeholders::_1));
    key_runtime.set_qsl_accepted_handler(
        std::bind(&SubscriptionRun::on_qsl_accepted, &run,
                  std::placeholders::_1, std::placeholders::_2));
    run.set_finish_callback(
        std::bind(finish_subscription_run, std::ref(key_runtime),
                  std::ref(*mgr), std::placeholders::_1));
    mgr->set_message_handler(
        std::bind(&dqvn_client::ClientKeyRuntime::handle_message,
                  &key_runtime,
                  std::placeholders::_1,
                  std::placeholders::_2));
    mgr->set_disconnect_handler(
        std::bind(on_subscription_disconnect, std::ref(key_runtime),
                  std::ref(run), std::placeholders::_1));

    bool connected = false;
    std::string connect_failure;
    SubscribeConnectContext connect_ctx;
    connect_ctx.client_state = &client_state;
    connect_ctx.manager = mgr.get();
    connect_ctx.run = &run;
    connect_ctx.cursors = &cursor_store;
    connect_ctx.patterns = &subscribe_patterns;
    connect_ctx.since = &since;
    connect_ctx.skew_seconds = cfg.client_qsl_cursor_skew_sec();
    connect_ctx.connected = &connected;
    connect_ctx.connect_failure = &connect_failure;
    connect_ctx.command = "subscribe";
    SubscribeConnectHandler connect_handler;
    connect_handler.context = &connect_ctx;
    mgr->start(client_state,
               dqvn::ConnectionType::client,
               "dqvn-client-subscribe",
               active->to_json(),
               static_cast<uint32_t>(cfg.client_max_retries()),
               cfg.client_tcp_timeout(),
               cfg.client_max_clock_skew(),
               cfg.client_hello_timeout(),
               0,
               cfg.client_idle_ping_timeout(),
               cfg.client_pong_timeout(),
               connect_handler);

    io.run();

    if (!connected) {
        if (!connect_failure.empty() && run.failure().empty())
            Log::error() << "subscribe: failed: " << connect_failure;
        return EXIT_FAILURE;
    }
    if (!run.failure().empty()) {
        Log::error() << "subscribe: failed: " << run.failure();
        return EXIT_FAILURE;
    }
    if (!run.response_received()) {
        Log::error() << "subscribe: failed: no subscribeResp_v1 received";
        return EXIT_FAILURE;
    }
    if (!run.response_confirmed()) {
        Log::error() << "subscribe: failed: subscription was not fully "
                        "confirmed by the node";
        return EXIT_FAILURE;
    }

    const std::string& node_id = run.node_id();
    Log::info() << "subscribe: response received from " << node_id
                << " for " << subscribe_patterns.size() << " pattern(s)";
    if (run.qsl_new() == 0) {
        Log::info() << "subscribe: no new QSLs (received "
                    << run.qsl_frames() << " qsl_v1 frame(s))";
    } else {
        Log::info() << "subscribe: stored updates for " << run.qsl_new()
                    << " QSL record(s) from " << run.qsl_frames()
                    << " frame(s)";
    }
    try {
        const std::optional<int64_t> cursor =
            cursor_store.cursor_for_node(node_id);
        Log::info() << "subscribe: node " << node_id << " cursor="
                    << (cursor ? std::to_string(*cursor)
                               : std::string("none"));
    } catch (const std::exception& e) {
        Log::error() << "subscribe: cannot read cursor for " << node_id
                     << ": " << e.what();
    }
    if (run.max_updated_at()) {
        Log::debug() << "subscribe: greatest payload updatedAt processed from "
                     << node_id << " is " << *run.max_updated_at();
    }

    // Report resubmit-needed state linked from received QSL advisories.
    try {
        dqvn::QsoRecordStore qso_store(cfg.client_qsos_dir());
        std::vector<dqvn::QsoRecordScanError> corrupt;
        const std::vector<dqvn::QsoRecord> records =
            qso_store.list(&corrupt);
        for (const dqvn::QsoRecordScanError& error : corrupt) {
            Log::warn() << "subscribe: skipping corrupt QSO record "
                        << error.path << ": " << error.message;
        }
        std::size_t needing = 0;
        for (const dqvn::QsoRecord& record : records) {
            if (!record.revisionNeeded)
                continue;
            needing++;
            Log::info() << "subscribe: QSO " << record.qsoRecordId
                        << " needs revision " << *record.revisionNeeded;
        }
        if (needing > 0) {
            Log::info() << "subscribe: " << needing
                        << " QSO record(s) need a new revision";
        } else {
            Log::debug() << "subscribe: no QSO records need a new revision";
        }
    } catch (const std::exception& e) {
        Log::error() << "subscribe: cannot report resubmit-needed state: "
                     << e.what();
    }

    return EXIT_SUCCESS;
}

// ---------------------------------------------------------------------------
// "show-peers" command
// ---------------------------------------------------------------------------

// How a peer was learned during this run.  Every source the report can name is
// listed here, and the label each one prints is spelled once, in
// peer_source_name():
//
//   cache     loaded from the peer cache on disk
//   dns       newly discovered from DNS on this run
//   fallback  newly discovered from the config's fallback seeds on this run
//   irc       newly discovered on the IRC discovery channel on this run
//   node      newly learned from the node's nodeDiscoveryResp_v1 on this run
enum class PeerSource {
    cache,
    dns,
    fallback,
    irc,
    node
};

// The label a source is reported under, in the table's SOURCE column and in
// the JSON "source" field.
const char*
peer_source_name(PeerSource source)
{
    switch (source) {
    case PeerSource::cache:    return "cache";
    case PeerSource::dns:      return "dns";
    case PeerSource::fallback: return "fallback";
    case PeerSource::irc:      return "irc";
    case PeerSource::node:     return "node";
    }
    // Unreachable: every enumerator is covered above.  Kept to satisfy the
    // compiler's return-value check.
    return "unknown";
}

// The source of every peer and identity the peer cache has been seen to hold
// during this run, keyed the way the cache keys its entries: address and port
// for a peer, id for an identity-only record (a node whose id is known but
// whose listening address is not).
struct PeerSources
{
    std::map<dqvn::Peer, PeerSource> peers;
    std::map<std::string, PeerSource> identities;
};

// Label everything in `cache` that carries no label yet with `source`.  Called
// once before discovery runs and again after each step of it, so the first
// step to produce a peer owns its label: a peer both DNS and IRC yield is
// reported as "dns", and a peer the cache was loaded with stays "cache".  No
// label is ever replaced, which is what makes the order of those calls the
// rule.
void
label_new_peers(const dqvn::PeerCache& cache, const std::string& network,
                PeerSource source, PeerSources& sources)
{
    for (const auto& entry : cache.peers_with_info(network))
        sources.peers.emplace(entry.first, source);
    for (const auto& entry : cache.identities(network))
        sources.identities.emplace(entry.first, source);
}

// The source recorded for `key`.  A key the last label pass did not see is
// reported as "cache": every peer the cache holds has been labelled by then,
// and that label is the closest thing to the truth if one ever is not.
template <typename Key>
PeerSource
source_of(const std::map<Key, PeerSource>& sources, const Key& key)
{
    const auto it = sources.find(key);
    return it != sources.end() ? it->second : PeerSource::cache;
}

// One peer as the command reports it: where to reach it (both null for an
// identity-only record), its node id when known, whether a public key is
// cached for it, where it was learned during this run, and whether a
// connection to it has ever succeeded.
struct PeerRow
{
    std::optional<std::string> ip;
    std::optional<uint16_t> port;
    std::optional<std::string> id;
    bool has_key = false;
    PeerSource source = PeerSource::cache;
    bool success = false;
};

// The peers to report, in cache order: every address-keyed peer by ascending
// address and port, then every identity-only record by ascending id.
std::vector<PeerRow>
collect_peer_rows(const dqvn::PeerCache& cache, const std::string& network,
                  const PeerSources& sources)
{
    const std::map<dqvn::Peer, dqvn::PeerInfo> peers =
        cache.peers_with_info(network);
    const std::map<std::string, dqvn::PeerInfo> identities =
        cache.identities(network);

    // The ids already reported at an address, so the identity pass below does
    // not name the same node a second time as an identity-only record.
    std::set<std::string> addressed_ids;
    for (const auto& entry : peers) {
        if (!entry.second.id.empty())
            addressed_ids.insert(entry.second.id);
    }

    std::vector<PeerRow> rows;
    rows.reserve(peers.size() + identities.size());
    for (const auto& entry : peers) {
        const dqvn::PeerInfo& info = entry.second;
        PeerRow row;
        row.ip = entry.first.address.to_string();
        row.port = entry.first.port;
        if (!info.id.empty())
            row.id = info.id;
        row.has_key = !info.pubkey.empty();
        row.source = source_of(sources.peers, entry.first);
        row.success = info.connectSuccessCount > 0;
        rows.push_back(std::move(row));
    }
    for (const auto& entry : identities) {
        if (addressed_ids.count(entry.first) != 0)
            continue;
        const dqvn::PeerInfo& info = entry.second;
        PeerRow row;
        if (!info.id.empty())
            row.id = info.id;
        row.has_key = !info.pubkey.empty();
        row.source = source_of(sources.identities, entry.first);
        row.success = info.connectSuccessCount > 0;
        rows.push_back(std::move(row));
    }
    return rows;
}

// Write the "+---+---+" rule that opens, separates and closes a table's rows,
// one dash-run per column: its content width plus one space of padding on
// either side.
void
write_table_rule(std::ostream& os, const std::vector<std::size_t>& widths)
{
    os << '+';
    for (const std::size_t width : widths)
        os << std::string(width + 2, '-') << '+';
    os << '\n';
}

// Write one table row: each cell padded out to its column's width and
// separated by '|'.
void
write_table_row(std::ostream& os, const std::vector<std::string>& cells,
                const std::vector<std::size_t>& widths)
{
    os << '|';
    for (std::size_t i = 0; i < cells.size(); ++i)
        os << ' ' << cells[i] << std::string(widths[i] - cells[i].size(), ' ')
           << " |";
    os << '\n';
}

// Print `rows` as an ASCII table, one line per peer, with the columns IP,
// PORT, ID, SOURCE, HASKEY and SUCCESS.  A value that is not known -- the
// address of an identity-only record, the id of a peer that has not been
// identified -- is printed as "-", so that no cell is empty and every column
// keeps its width.
void
print_peer_table(std::ostream& os, const std::vector<PeerRow>& rows)
{
    static const char* const kHeaders[] = {
        "IP", "PORT", "ID", "SOURCE", "HASKEY", "SUCCESS"
    };
    constexpr std::size_t kColumns = sizeof(kHeaders) / sizeof(kHeaders[0]);

    std::vector<std::vector<std::string>> cells;
    cells.reserve(rows.size() + 1);
    cells.emplace_back(kHeaders, kHeaders + kColumns);
    for (const PeerRow& row : rows) {
        cells.push_back({
            row.ip.value_or("-"),
            row.port ? std::to_string(*row.port) : std::string("-"),
            row.id.value_or("-"),
            peer_source_name(row.source),
            row.has_key ? "yes" : "no",
            row.success ? "yes" : "no",
        });
    }

    // A column is as wide as its widest cell (the header included).
    std::vector<std::size_t> widths(kColumns, 0);
    for (const std::vector<std::string>& cells_row : cells) {
        for (std::size_t i = 0; i < kColumns; ++i)
            widths[i] = std::max(widths[i], cells_row[i].size());
    }

    write_table_rule(os, widths);
    write_table_row(os, cells[0], widths);
    write_table_rule(os, widths);
    for (std::size_t i = 1; i < cells.size(); ++i)
        write_table_row(os, cells[i], widths);
    write_table_rule(os, widths);
}

// Print `rows` as the JSON array of peer objects, each with the fields ip,
// port, id, source, hasKey and success.  A value that is not known is null
// (never an empty string), and port is a number, so a consumer can tell
// "unknown" from a value.  The field order matches the table's column order,
// and the array is empty when no peer is known.
void
print_peer_json(std::ostream& os, const std::vector<PeerRow>& rows)
{
    nlohmann::ordered_json array = nlohmann::ordered_json::array();
    for (const PeerRow& row : rows) {
        nlohmann::ordered_json entry;
        entry["ip"] = row.ip ? nlohmann::ordered_json(*row.ip)
                             : nlohmann::ordered_json(nullptr);
        entry["port"] = row.port ? nlohmann::ordered_json(*row.port)
                                 : nlohmann::ordered_json(nullptr);
        entry["id"] = row.id ? nlohmann::ordered_json(*row.id)
                             : nlohmann::ordered_json(nullptr);
        entry["source"] = peer_source_name(row.source);
        entry["hasKey"] = row.has_key;
        entry["success"] = row.success;
        array.push_back(std::move(entry));
    }
    os << array.dump(2) << "\n";
}

// The first peer in `peers` that is not this component itself, in cache order
// (ascending address and port), or nullopt when the map is empty or holds only
// self peers.
std::optional<dqvn::Peer>
first_dialable_peer(const std::map<dqvn::Peer, dqvn::PeerInfo>& peers)
{
    for (const auto& entry : peers) {
        if (!entry.second.self)
            return entry.first;
    }
    return std::nullopt;
}

// The options accepted by the "show-peers" command: the two output-mode
// overrides, which are mutually exclusive.
po::options_description
show_peers_options()
{
    po::options_description desc("show-peers options");
    desc.add_options()
        ("json", "print the peers as JSON (the default when standard output is not a terminal)")
        ("table", "print the peers as a table (the default when standard output is a terminal)");
    return desc;
}

void
print_show_peers_usage(std::ostream& os)
{
    os << "Usage: dqvn-client show-peers [options]\n"
          "\n"
          "Run peer discovery (DNS, fallback seeds, IRC), connect to a node,\n"
          "ask it for the peers it knows, and report every peer known: the ones\n"
          "just discovered, the ones loaded from the peer cache, and the ones\n"
          "the node named.  Each peer is reported with its address, port, node\n"
          "id when known, how it was learned, whether a key is cached for it,\n"
          "and whether a connection to it has ever succeeded.\n"
          "\n"
          "The cached peers are tried in turn until one answers: a peer that\n"
          "cannot be connected to, or that accepts the connection and then says\n"
          "nothing, is left for the next one.\n"
          "\n"
          "The report goes to standard output and the run's log to standard error,\n"
          "so the report alone can be piped to a program.  The report is a table\n"
          "when standard output is a terminal and JSON otherwise, unless --table\n"
          "or --json forces one.  A value that is not known -- the address of a\n"
          "node known only by id, the id of a peer that has not been identified --\n"
          "is null in the JSON and \"-\" in the table.\n"
          "\n"
          "The exit status is non-zero when no node could be reached and asked,\n"
          "though the peers known locally are then reported all the same.\n"
          "\n"
       << show_peers_options()
       << "  --help               print this help message and exit\n";
}

// The option keys the "show-peers" command accepts.
std::set<std::string>
show_peers_option_names()
{
    std::set<std::string> names;
    const po::options_description desc = show_peers_options();
    for (const auto& opt : desc.options())
        names.insert(opt->long_name());
    return names;
}

// How long one peer gets in the "show-peers" sweep: dialing it (whose own
// timeouts the manager enforces from the configuration) and then waiting for
// its nodeDiscoveryResp_v1.  A peer that accepts a connection and then says
// nothing costs this much before the next peer is tried.
constexpr std::chrono::seconds kPeerExchangeTimeout(10);

// The ceiling on the whole sweep over the cached peers: however many are tried,
// the command reports what it has and exits once this much time has passed.
constexpr std::chrono::seconds kNodeExchangeTimeout(60);

// The next peer to dial out of `remaining`, the peers the sweep has not tried
// yet: the manager's own choice among them when it has one (it prefers a peer
// that has never been attempted), otherwise the first in cache order.  The
// fallback covers the peers a recent failure's backoff is holding back -- the
// sweep is trying to reach a node now, so a peer is not passed over for a delay
// it is serving -- and a peer this component marked as itself is never picked,
// which is what the nullopt answers when only self peers remain.
std::optional<dqvn::Peer>
next_peer_to_try(const std::map<dqvn::Peer, dqvn::PeerInfo>& remaining)
{
    // Try peers in deterministic cache order without consulting the node's
    // persisted retry state (nextRetryAt): the client ignores that field.
    return first_dialable_peer(remaining);
}

// End whatever connection `mgr` holds -- a goodbye_v1 when one is established,
// nothing when the manager is between attempts -- and drain the write and the
// socket close, so the teardown finishes before the manager is used again.  The
// io_context is restarted first: a run loop that ran out of work leaves it
// stopped, and the "show-peers" sweep, which closes a connection between every
// pair of peers it tries, drives the one context throughout.
void
close_and_drain(dqvn::OutboundConnectionManager& mgr,
                boost::asio::io_context& io)
{
    mgr.close_with_goodbye("peer list requested", false);
    io.restart();
    io.run();
}

// The "show-peers" command: report the peers the client knows and where each
// was learned.  The run is: label what the peer cache holds, run peer
// discovery (unless --no-discovery), dial the cached peers in turn until one
// answers with the peers it knows (nodeDiscoveryReq_v1/nodeDiscoveryResp_v1),
// label what that response added, then print the result.  Every step is
// best-effort and the report is printed whatever happened, so a network that is
// down still shows what is known locally and why the rest is missing.
int
show_peers_command(const po::variables_map& vm,
                   dqvn::PeerCache& peer_cache,
                   dqvn::ClientCache& client_cache,
                   const dqvn::config::Config& cfg,
                   const std::optional<dqvn::config::Network>& active)
{
    // -----------------------------------------------------------------------
    // 1. Choose the output mode
    // -----------------------------------------------------------------------
    if (vm.count("json") && vm.count("table")) {
        Log::fatal() << "cannot use --json and --table options together";
        return EXIT_FAILURE;
    }
    // With neither option the mode follows standard output: a terminal gets the
    // table, a pipe or a file (a program reading the command's output, or a
    // test capturing it) the JSON.  main() has already pointed the log at
    // standard error, so the report written below is the only thing on standard
    // output.
    const bool as_json = vm.count("json") ? true
                       : vm.count("table") ? false
                       : !dqvn::Platform::instance().stdout_is_terminal();

    if (!active) {
        Log::fatal() << "show-peers: no active network profile";
        return EXIT_FAILURE;
    }

    const std::string network = active->name;

    // -----------------------------------------------------------------------
    // 2. What the cache holds, then peer discovery
    // -----------------------------------------------------------------------
    // Every cached peer is labelled "cache" first, then each discovery step
    // labels only what it added, so a peer keeps the label of the first source
    // that produced it in this run (see label_new_peers).
    PeerSources sources;
    label_new_peers(peer_cache, network, PeerSource::cache, sources);

    const bool discovery_disabled = vm.count("no-discovery") > 0;
    if (discovery_disabled) {
        Log::info() << "show-peers: peer discovery disabled (--no-discovery)";
    } else {
        Log::info() << "show-peers: running peer discovery (DNS, fallback seeds, IRC)";

        // The three methods run in the order run_peer_discovery() uses, each
        // best-effort and each gated on its settings being present at all, as
        // dqvn::seed_peers() gates the first two.
        if (!active->peer_discovery_dns.empty()) {
            dqvn::add_dns_peers(peer_cache, network, active->peer_discovery_dns,
                                static_cast<uint16_t>(active->default_node_port));
        }
        label_new_peers(peer_cache, network, PeerSource::dns, sources);

        if (!active->fallback_seeds.empty())
            dqvn::add_fallback_seeds(peer_cache, network, active->fallback_seeds);
        label_new_peers(peer_cache, network, PeerSource::fallback, sources);

        discovery_irc(peer_cache, *active);
        label_new_peers(peer_cache, network, PeerSource::irc, sources);
    }

    // -----------------------------------------------------------------------
    // 3. Dial the cached peers until one answers
    // -----------------------------------------------------------------------
    // A node exchange that does not complete leaves the report short of
    // whatever a node knows, which the exit status has to say.
    std::string node_error;

    // The peers to try, keyed as the cache keys them.  A peer the cache marks
    // as this component itself is never dialed, so a cache holding only self
    // peers leaves nothing to ask (see next_peer_to_try).
    std::map<dqvn::Peer, dqvn::PeerInfo> remaining =
        peer_cache.peers_with_info(network);

    if (!next_peer_to_try(remaining)) {
        Log::warn() << "show-peers: no peer to ask for the peers it knows";
        node_error = "no peer to connect to";
    } else {
        dqvn::ComponentState client_state(cfg.client_id());
        if (!build_client_state(client_state, cfg, *active, "show-peers"))
            return EXIT_FAILURE;

        boost::asio::io_context io;
        auto mgr = std::make_shared<dqvn::OutboundConnectionManager>(
            io, peer_cache, network);
        mgr->set_write_limits(
            static_cast<std::size_t>(cfg.client_write_queue_max_bytes()),
            static_cast<std::size_t>(cfg.client_write_queue_max_frames()));

        auto command_key_store =
            open_key_query_callsign_store(cfg, "show-peers");
        dqvn_client::ClientKeyRuntime key_runtime(
            io,
            client_state,
            network,
            cfg.client_qsls_dir(),
            cfg.client_qsos_dir(),
            static_cast<std::size_t>(cfg.client_pending_message_max()),
            std::chrono::seconds(cfg.client_pending_message_timeout_sec()),
            peer_cache,
            client_cache,
            command_key_store.get(),
            *mgr,
            std::bind(handle_inbound_message, std::placeholders::_1));
        mgr->set_message_handler(
            std::bind(&dqvn_client::ClientKeyRuntime::handle_message,
                      &key_runtime,
                      std::placeholders::_1,
                      std::placeholders::_2));

        // The manager merges the response into the peer cache before calling
        // this, so everything the cache gained since the last label pass came
        // from the node.  The response also ends the attempt it arrived on.
        bool got_response = false;
        mgr->set_node_discovery_resp_handler(
            [&](const std::vector<dqvn::NodeInfo>& nodes) {
                label_new_peers(peer_cache, network, PeerSource::node, sources);
                Log::info() << "show-peers: node reported " << nodes.size()
                            << " peer entries";
                got_response = true;
            });

        // The sweep's state.  The peers it has still to try, and what the
        // attempt in progress has done so far -- which the handlers below read
        // and write while the wait between them drives the io_context.
        const std::chrono::steady_clock::time_point sweep_deadline =
            std::chrono::steady_clock::now() + kNodeExchangeTimeout;
        std::string target_str;       // the peer being tried, for the log
        bool attempt_over = false;    // it cannot answer now
        bool connected = false;       // its connection came up

        // A connection that ends on its own -- the peer hung up, or a keepalive
        // probe failed -- cannot answer either, so the attempt is over then too.
        // A connection this command ends itself does not call this: the owner
        // already knows (see DisconnectHandler).
        mgr->set_disconnect_handler([&](const std::string& reason) {
            Log::info() << "show-peers: connection to " << target_str
                        << " ended: " << reason;
            key_runtime.on_disconnect(reason);
            attempt_over = true;
        });

        // Sweep the cached peers until one answers.  A peer that cannot be
        // connected to is done with at once; a peer that accepts the connection
        // and then says nothing is given kPeerExchangeTimeout and then left for
        // the next one.  The sweep ends when a response arrives, when no peer is
        // left to try, or when its budget is spent, so the command always
        // reports and exits.  The manager is reused across the attempts: a
        // start() after the previous one ended is a fresh pass, and each pass
        // dials the peer chosen here (set_target_peer) and no other.
        int tried = 0;
        bool any_connected = false;

        while (!got_response && !remaining.empty()
               && std::chrono::steady_clock::now() < sweep_deadline) {
            const std::optional<dqvn::Peer> target = next_peer_to_try(remaining);
            if (!target)
                break;  // nothing left but this component's own identities
            remaining.erase(*target);
            ++tried;

            target_str = dqvn::format_address_port(target->address.to_string(),
                                                   target->port);
            attempt_over = false;
            connected = false;
            Log::info() << "show-peers: trying " << target_str;

            mgr->set_target_peer(*target);
            // The sweep tries each peer once and moves on, so this start is
            // one attempt; the manager's target-peer retry backoff (which
            // reads nextRetryAt) is never consulted.
            mgr->start(client_state,
                       dqvn::ConnectionType::client,
                       "dqvn-client-show-peers",
                       active->to_json(),
                       1,
                       cfg.client_tcp_timeout(),
                       cfg.client_max_clock_skew(),
                       cfg.client_hello_timeout(),
                       // No periodic discovery: this command sends the one
                       // request it waits for itself, so exactly one exchange
                       // happens per connection.
                       0,
                       cfg.client_idle_ping_timeout(),
                       cfg.client_pong_timeout(),
                       [&](std::shared_ptr<boost::asio::ip::tcp::socket> /*socket*/,
                           const std::string remote_id,
                           const std::string error_msg) {
                           if (!error_msg.empty()) {
                               // The manager has logged why the peer was not
                               // reached; this attempt is simply over.
                               attempt_over = true;
                               return;
                           }
                           connected = true;
                           Log::info() << "show-peers: connected to " << remote_id;

                           // Ask for the peers the node knows.
                           // nodeDiscoveryReq_v1 is one-hop: it is addressed to
                           // the node this client is connected to, not to the
                           // broadcast wildcard, and is never relayed onward.
                           // reqCount matches what the manager's own periodic
                           // discovery asks for.
                           try {
                               auto payload =
                                   std::make_unique<dqvn::NodeDiscoveryReqPayload>();
                               payload->reqCount = 32;

                               dqvn::Message msg(
                                   std::move(payload),
                                   client_state,
                                   remote_id,
                                   dqvn::now() + 30);

                               mgr->send_message(msg);
                               Log::info() << "show-peers: nodeDiscoveryReq_v1 sent to "
                                           << remote_id;
                           } catch (const std::exception& e) {
                               Log::error() << "show-peers: failed to send nodeDiscoveryReq_v1: "
                                            << e.what();
                               attempt_over = true;
                           }
                       });

            // Drive this attempt until it answers, is known not to be going to,
            // or runs out of its own time (or the sweep's).  The io_context is
            // restarted first: a run loop that ran out of work -- which is how a
            // failed attempt ends -- leaves it stopped, and this sweep drives
            // the one context across every peer it tries.
            io.restart();
            const std::chrono::steady_clock::time_point peer_deadline =
                std::chrono::steady_clock::now()
                + test_timed_wait_override(
                    "DQVN_TEST_PEER_EXCHANGE_TIMEOUT_MS",
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        kPeerExchangeTimeout));
            while (!got_response && !attempt_over
                   && std::chrono::steady_clock::now() < peer_deadline
                   && std::chrono::steady_clock::now() < sweep_deadline) {
                io.run_for(std::chrono::milliseconds(100));
            }

            if (got_response)
                break;

            if (connected)
                any_connected = true;

            // The attempt did not end on its own -- no failure to connect, no
            // goodbye from the peer -- so the wait ended it.  Say which deadline
            // did it; a peer that accepted the connection and then said nothing
            // is the common case by far.
            if (!attempt_over) {
                if (std::chrono::steady_clock::now() >= peer_deadline)
                    Log::warn() << "show-peers: no answer from " << target_str
                                << " within " << kPeerExchangeTimeout.count() << "s";
                else
                    Log::warn() << "show-peers: no answer from " << target_str
                                << ": the sweep ran out of time";
            }

            // End this attempt -- a goodbye when the connection came up -- and
            // drain the teardown before the next peer is dialed on the manager.
            close_and_drain(*mgr, io);
        }

        if (got_response) {
            // The connection that answered is still up: end it politely.
            close_and_drain(*mgr, io);
        } else {
            if (any_connected)
                node_error = "no node answered";
            else if (tried > 0)
                node_error = "no peer could be connected to";
            else
                node_error = "no peer to connect to";

            Log::warn() << "show-peers: no node answered after " << tried
                        << " peer" << (tried == 1 ? "" : "s");
        }
    }

    // -----------------------------------------------------------------------
    // 4. Report
    // -----------------------------------------------------------------------
    const std::vector<PeerRow> rows = collect_peer_rows(peer_cache, network, sources);
    if (as_json)
        print_peer_json(std::cout, rows);
    else
        print_peer_table(std::cout, rows);

    Log::info() << "show-peers: " << rows.size() << " peer" << (rows.size() == 1 ? "" : "s")
                << " reported";

    if (!node_error.empty()) {
        Log::warn() << "show-peers: incomplete report: " << node_error;
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

} // namespace

int
main(int argc, char* argv[])
{
    // The parse description carries every option the client knows: the global
    // options, the hidden "command" key the first positional maps to, and each
    // command's own options.  A command's options are registered up front so
    // their values are consumed as option values rather than positionals; the
    // command word is the only positional.  main() rejects an option that
    // belongs to a different command after dispatch.
    po::options_description opts = command_line_options();
    opts.add(submission_options());
    opts.add(callsign_key_options());
    opts.add(test_connection_options());
    opts.add(show_peers_options());

    po::positional_options_description pos;
    pos.add("command", 1);
    pos.add("positional_callsign", 1);

    po::variables_map vm;
    try {
        po::store(po::command_line_parser(argc, argv)
                      .options(opts)
                      .positional(pos)
                      .run(),
                  vm);
        po::notify(vm);
    } catch (const po::error& e) {
        Log::fatal() << "error: " << e.what();
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    if (vm.count("help") && !vm.count("command")) {
        print_usage(std::cout);
        return EXIT_SUCCESS;
    }

    // --version is the global alias for the "version" command.  Like --help it
    // needs no command word, so it is handled before the "no command" error
    // below; and like the version command it returns before the configuration
    // is loaded or peer discovery starts.
    if (vm.count("version"))
        return version_command();

    if (!vm.count("command")) {
        Log::fatal() << "error: no command specified";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    const std::string command = vm["command"].as<std::string>();

    // --help with a command shows that command's own options (global usage for
    // commands that take none).  --help is a global option, so it is parsed no
    // matter where it appears on the line and is routed to the command here.
    if (vm.count("help")) {
        if (command == "test-connection")
            print_test_connection_usage(std::cout);
        else if (command == "subscribe")
            print_subscribe_usage(std::cout);
        else if (command == "submission")
            print_submission_usage(std::cout);
        else if (command == "callsign-key")
            print_callsign_key_usage(std::cout);
        else if (command == "show-peers")
            print_show_peers_usage(std::cout);
        else
            print_usage(std::cout);
        return EXIT_SUCCESS;
    }

    // Reject an option that belongs to a different command: version accepts no
    // options, and a submission option passed to another command is a mistake
    // rather than something to silently ignore.
    const std::set<std::string> allowed_sub = submission_option_names();
    const std::set<std::string> allowed_ck = callsign_key_option_names();
    const std::set<std::string> allowed_tc = test_connection_option_names();
    const std::set<std::string> allowed_sp = show_peers_option_names();
    for (const auto& entry : vm) {
        const std::string& key = entry.first;
        if (key == "command" || key == "help" || key == "version"
            || key == "trace" || key == "debug" || key == "quiet"
            || key == "no-discovery" || key == "subscribe"
            || key == "subscribe-strict" || key == "since"
            || key == "config")
            continue;
        const bool valid =
            (command == "submission" && allowed_sub.count(key)) ||
            (command == "callsign-key" && allowed_ck.count(key)) ||
            (command == "test-connection" && allowed_tc.count(key)) ||
            (command == "show-peers" && allowed_sp.count(key));
        if (!valid) {
            Log::fatal() << "error: option --" << key << " is not valid for the \""
                      << command << "\" command";
            return EXIT_FAILURE;
        }
    }

    // Reject an unknown command before peer discovery runs, so a typo fails
    // fast instead of first spending up to the discovery timeout on the
    // network.
    if (command != "version" && command != "submission"
        && command != "callsign-key" && command != "test-connection"
        && command != "subscribe" && command != "show-peers") {
        Log::fatal() << "error: unknown command \"" << command << "\"";
        print_usage(std::cerr);
        return EXIT_FAILURE;
    }

    // The "version" command is network-free: it prints the version and exits
    // before the configuration is loaded (which would otherwise create the
    // default file on first run) or peer discovery starts.
    if (command == "version")
        return version_command();

    // Load the configuration (creating the default on first run) before
    // logging is set up: its info messages reach the pre-init guard sink,
    // which writes them to standard error so they do not pollute the
    // command's stdout, and a bad --config path is reported on stderr.  An
    // optional guards the load so the error path returns here instead of
    // running any further code with no configuration.  --quiet raises the
    // guard's floor to warn, so the config messages are suppressed like any
    // other info record.
    if (vm.count("quiet"))
        Log::set_preinit_min_severity(dqvn::Severity::warn);
    const std::string config_path = vm.count("config")
        ? vm["config"].as<std::string>()
        : dqvn::config::Config::config_path();
    std::optional<dqvn::config::Config> cfg;
    try {
        cfg.emplace(config_path);
    } catch (const std::exception& e) {
        Log::fatal() << "error: " << e.what();
        return EXIT_FAILURE;
    }

    // Bound JSON nesting depth for every frame, decoded payload, stored record
    // and synced entry this process parses.  Set before any connection is
    // opened or any stored file is read (gh issue #118).
    try {
        dqvn::set_max_json_depth(
            static_cast<std::size_t>(cfg->client_max_json_depth()));
    } catch (const std::exception& e) {
        Log::fatal() << "error: " << e.what();
        return EXIT_FAILURE;
    }

    // The process-wide key cache retains parsed identity keys so no connection,
    // frame, or relay re-parses a PEM.  The client's bound comes from
    // client.lruIdCacheSize, which may differ from the node's bound in the same
    // configuration document.  Set it before the peer cache is primed below
    // (task 34).
    dqvn::KeyCache::instance().set_capacity(
        static_cast<std::size_t>(cfg->client_lru_id_cache_size()));

    // Resolve the active network profile up front: it drives peer discovery
    // and the peer cache's per-network set.  A configured network name that
    // matches no profile leaves it empty, and discovery (best-effort) warns
    // about that below.
    const std::optional<dqvn::config::Network> active =
        cfg->network_by_name(cfg->network());

    // Load the peer cache, the persisted per-network list of peers to connect
    // to, so cached peers are known at startup even when IRC discovery is
    // skipped.  Nothing writes to it yet: discovered peers are logged only
    // until outbound connections (a later milestone) consume the cache.  This
    // runs before Log::init so its diagnostics go to the pre-init guard sink
    // (stderr) like the configuration's own, keeping the command's stdout pure
    // for its result.
    dqvn::PeerCache peer_cache;
    dqvn::ClientCache client_cache;
    if (active) {
        const std::set<dqvn::Peer> cached = peer_cache.peers(active->name);
        Log::info() << "Loaded " << peer_cache.size() << " cached peers, "
                    << cached.size() << " for network \"" << active->name << "\"";
        // Populate the shared key cache with the client identities and peer
        // identities already known, so the outbound manager can verify a
        // relayed frame and answer key queries without parsing a PEM.
        dqvn::KeyCache::instance().prime(client_cache, peer_cache,
                                         active->name);
    }

    // Restore the default logging setup: records at info level and above go to
    // standard output.  The global --trace, --debug, and --quiet options move
    // the floor down to trace, debug, or up to warn respectively.  When
    // multiple are given, the more restrictive level wins.  show-peers and
    // callsign-key print a result of their own on standard output (the peer
    // report, and the key records): their logs go to standard error, so the
    // result is never interleaved with them.
    Log::Config config;
    config.console = (command == "show-peers" || command == "callsign-key")
                         ? Log::Console::Stderr
                         : Log::Console::Stdout;
    if (vm.count("quiet"))
        config.min_severity = dqvn::Severity::warn;
    else if (vm.count("debug"))
        config.min_severity = dqvn::Severity::debug;
    else if (vm.count("trace"))
        config.min_severity = dqvn::Severity::trace;
    Log::init(config);

    // On first startup the client has no identity: clientId and clientKeyPair
    // are null in the default configuration.  Generate a random alphanumeric ID
    // and a P-384 signing keypair, persist them to the config file
    // (preserving comments via save_identity()), and log what was generated.
    // This runs after Log::init() so the log message goes to the configured
    // log sink (stdout by default), not stderr.
    if (cfg->client_id().empty())
        cfg->generate_client_identity(config_path);

    // ---------------------------------------------------------------------------
    // Process --subscribe / --subscribe-strict: generate the callsign glob list,
    // set client.subscribe in the config, and persist to the config file using
    // text-level patching so comments and other values are preserved.
    // ---------------------------------------------------------------------------
    {
        std::vector<std::string> subscribe_patterns;
        std::vector<std::string> original_callsigns;
        bool have_subscribe = false;
        std::string raw;  // capture the raw input for logging

        if (vm.count("subscribe")) {
            // Parse the comma-separated callsign list.
            raw = vm["subscribe"].as<std::string>();
            std::istringstream stream(raw);
            std::string token;
            while (std::getline(stream, token, ',')) {
                // Trim whitespace around each token.
                const std::string::size_type s =
                    token.find_first_not_of(" \t");
                const std::string::size_type e =
                    token.find_last_not_of(" \t");
                if (s != std::string::npos)
                    token = token.substr(s, e - s + 1);
                if (!token.empty()) {
                    if (!dqvn::is_valid_callsign(token)) {
                        const std::string pattern_error =
                            dqvn::callsign_pattern_error(token);
                        Log::fatal() << "error: --subscribe: invalid callsign \""
                                     << token << "\": "
                                     << (pattern_error.empty()
                                             ? std::string("wildcards are not allowed")
                                             : pattern_error);
                        return EXIT_FAILURE;
                    }
                    original_callsigns.push_back(token);
                    // Standard glob variants: exact, as wildcard right, as
                    // wildcard left, as wildcard both sides.
                    subscribe_patterns.push_back(token);
                    subscribe_patterns.push_back(token + "/*");
                    subscribe_patterns.push_back("*/" + token);
                    subscribe_patterns.push_back("*/" + token + "/*");
                }
            }
            have_subscribe = true;
        } else if (vm.count("subscribe-strict")) {
            // Parse the comma-separated callsign list, use as-is.
            raw = vm["subscribe-strict"].as<std::string>();
            std::istringstream stream(raw);
            std::string token;
            while (std::getline(stream, token, ',')) {
                const std::string::size_type s =
                    token.find_first_not_of(" \t");
                const std::string::size_type e =
                    token.find_last_not_of(" \t");
                if (s != std::string::npos)
                    token = token.substr(s, e - s + 1);
                if (!token.empty()) {
                    const std::string pattern_error =
                        dqvn::callsign_pattern_error(token);
                    if (!pattern_error.empty()) {
                        Log::fatal() << "error: --subscribe-strict: invalid callsign pattern \""
                                     << token << "\": " << pattern_error;
                        return EXIT_FAILURE;
                    }
                    original_callsigns.push_back(token);
                    subscribe_patterns.push_back(token);
                }
            }
            have_subscribe = true;
        }

        if (have_subscribe) {
            if (subscribe_patterns.size() > dqvn::kMaxSubscriptionPatterns) {
                Log::fatal() << "error: subscription has " << subscribe_patterns.size()
                             << " patterns; the maximum is "
                             << dqvn::kMaxSubscriptionPatterns;
                return EXIT_FAILURE;
            }
            if (!subscribe_patterns.empty()) {
                // Log the option used and enumerate all callsigns.
                if (vm.count("subscribe")) {
                    Log::info() << "--subscribe: " << raw;
                    for (const std::string& call : original_callsigns) {
                        Log::info() << "  " << call << " -> "
                            << call << ", " << call << "/*"
                            << ", */" << call << ", */" << call << "/*";
                    }
                } else {
                    Log::info() << "--subscribe-strict: " << raw;
                    for (const std::string& call : original_callsigns)
                        Log::info() << "  " << call;
                }
                Log::info() << "setting client.subscribe: "
                            << subscribe_patterns.size() << " pattern(s)";
            }
            cfg->set_client_subscribe(subscribe_patterns);
            cfg->save_subscribe(config_path);
        }
    }

    if (command == "test-connection")
        return test_connection_command(vm, peer_cache, client_cache, *cfg,
                                       active);
    if (command == "subscribe")
        return subscribe_command(vm, peer_cache, client_cache, *cfg, active);
    if (command == "callsign-key")
        return callsign_key_command(vm, peer_cache, client_cache, *cfg, active);
    if (command == "show-peers")
        return show_peers_command(vm, peer_cache, client_cache, *cfg, active);

    return submission_command(vm, peer_cache, client_cache, *cfg, active);
}
