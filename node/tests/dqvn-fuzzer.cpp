// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// dqvn-fuzzer -- TCP fuzzer for the DQVN validation node.
//
// Continuously connects to a running DQVN node and sends randomized
// malformed traffic, verifying that the node stays alive and properly
// handles each connection.  Runs for a specified duration, cycling
// through randomized test categories.  On failure (node dies or an
// unexpected condition is reached), prints full test details for
// reproduction and exits with code 1.
//
// The categories cover framing, JSON, base64, hello content, hello replay,
// established-state policy, and multi-step established sessions.  The
// hello and established categories build validly signed frames from the
// fuzzer's own throwaway identities, so a mutation is the only defect in a
// frame the node would otherwise accept.  Policy assertions check the wire
// response (errorNum and goodbye_v1) as well as the node's liveness.
//
// Usage:
//   dqvn-fuzzer [--seed <n>] [--keep-going] <duration_seconds> <host:port>
//
//   --seed <n>      reproduce a run from the seed it printed
//   --keep-going    record each failing iteration and continue; the exit
//                   code is 1 if any iteration failed
//
// Examples:
//   dqvn-fuzzer 60 127.0.0.1:16230
//   dqvn-fuzzer --seed 12345 60 127.0.0.1:16230
//   dqvn-fuzzer --seed 12345 --keep-going 300 127.0.0.1:16230
//
// Build:
//   Linked against libdqvn for Message/crypto classes used to construct
//   validly signed hello and established-state frames.
//
// The node under test should be started with a private config home, so its
// TOFU caches and message history are empty at the start of the run (for
// example: DQVN_CONFIG_HOME=$(mktemp -d) dqvn-node --foreground --logstderr
// --debug --no-discovery --listenPort <port>).  The fuzzer's identities are
// generated per process: a second run against the same node that did not
// restart the node would present new keys for ids already pinned, and the
// established categories would fail at the handshake.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "qsl_fixtures.h"
#include "test_support.h"

#include <Base64.h>
#include <Bytes.h>
#include <ComponentState.h>
#include <Message.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <crypto/RsaKeyPair.h>
#include <crypto/Sha256.h>
#include <libdqvn.h>

#include <nlohmann/json.hpp>

// ---------------------------------------------------------------------------
// Global RNG seeded once at startup.  The seed is printed so any run can be
// reproduced.
// ---------------------------------------------------------------------------
static std::mt19937 rng;

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

struct ParsedTarget {
    std::string host;
    uint16_t port;
};

// Result of one fuzz test iteration.
struct TestResult {
    bool passed;
    std::string category;
    std::string description;
    std::string data_sent;        // first 256 bytes for reproduction
    std::string observed;         // what we saw on the wire
    std::string error_details;    // what went wrong
};

// ---------------------------------------------------------------------------
// Random helpers
// ---------------------------------------------------------------------------

static uint8_t
rand_byte()
{
    return static_cast<uint8_t>(rng() & 0xFF);
}

static std::string
rand_bytes(std::size_t len)
{
    std::string s;
    s.reserve(len);
    for (std::size_t i = 0; i < len; ++i)
        s.push_back(static_cast<char>(rand_byte()));
    return s;
}

static std::string
rand_alphanum(std::size_t len)
{
    static const char chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    std::uniform_int_distribution<std::size_t> dist(0, sizeof(chars) - 2);
    std::string s;
    s.reserve(len);
    for (std::size_t i = 0; i < len; ++i)
        s.push_back(chars[dist(rng)]);
    return s;
}

static std::string
rand_printable_ascii(std::size_t len)
{
    std::uniform_int_distribution<int> dist(0x20, 0x7E);
    std::string s;
    s.reserve(len);
    for (std::size_t i = 0; i < len; ++i)
        s.push_back(static_cast<char>(dist(rng)));
    return s;
}

static std::string
rand_base64(std::size_t len)
{
    static const char chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::uniform_int_distribution<std::size_t> dist(0, sizeof(chars) - 2);
    std::string s;
    s.reserve(len);
    for (std::size_t i = 0; i < len; ++i)
        s.push_back(chars[dist(rng)]);
    return s;
}

// Generate a random integer in [lo, hi].
static int
rand_int(int lo, int hi)
{
    std::uniform_int_distribution<int> dist(lo, hi);
    return dist(rng);
}

// Pick a random element from a vector.
template <typename T>
static const T&
rand_pick(const std::vector<T>& choices)
{
    std::uniform_int_distribution<std::size_t> dist(0, choices.size() - 1);
    return choices[dist(rng)];
}

// ---------------------------------------------------------------------------
// Target parsing and socket helpers
// ---------------------------------------------------------------------------

// Parse "host:port" (or "host" with default port).  Handles IPv6 literals in
// brackets, e.g. "[::1]:16230".
static ParsedTarget
parse_target(const std::string& s, uint16_t default_port = 16230)
{
    ParsedTarget t;
    t.port = default_port;

    if (s.empty())
        throw std::runtime_error("empty target");

    if (s[0] == '[') {
        // IPv6 literal: [addr]:port
        const std::size_t close = s.find(']');
        if (close == std::string::npos)
            throw std::runtime_error("unclosed '[' in target: " + s);
        t.host = s.substr(1, close - 1);
        std::size_t rest = close + 1;
        if (rest < s.size() && s[rest] == ':')
            t.port = static_cast<uint16_t>(
                std::stoul(s.substr(rest + 1)));
        else if (rest < s.size())
            throw std::runtime_error("trailing data after ]: " + s);
    } else {
        std::size_t colon = s.find(':');
        if (colon != std::string::npos) {
            t.host = s.substr(0, colon);
            t.port = static_cast<uint16_t>(
                std::stoul(s.substr(colon + 1)));
        } else {
            t.host = s;
        }
    }
    return t;
}

// Connected TCP clients are heap-allocated behind a unique_ptr: the support
// client owns its socket and is neither copyable nor movable, so a pointer is
// what lets a test close and replace one mid-iteration.
using Connection = std::unique_ptr<dqvn_test::TcpClient>;

// Connect to the target.  dqvn_test::TcpClient resolves the host (a name, an
// IPv4 address, or an IPv6 literal), tries each address in turn, and retries
// briefly on connection-refused before giving up with std::runtime_error.
static Connection
tcp_connect(const ParsedTarget& target)
{
    return std::make_unique<dqvn_test::TcpClient>(target.host, target.port);
}

// Send all bytes.  Returns the number of bytes actually written; a short write
// means the peer closed, which is not an error while fuzzing (malformed input
// makes the node close the connection).
static std::size_t
send_all(dqvn_test::TcpClient& client, const std::string& data)
{
    return client.try_send_all(data);
}

// Send data followed by '\n'.
static void
send_line(dqvn_test::TcpClient& client, const std::string& data)
{
    send_all(client, data);
    send_all(client, "\n");
}

// Read whatever arrives within `timeout_ms`, or an empty string on timeout or
// when the peer closes.
static std::string
read_some(dqvn_test::TcpClient& client, int timeout_ms)
{
    return client.read_some(timeout_ms);
}

// Read everything until the connection closes or timeout expires.
static std::string
drain_all(dqvn_test::TcpClient& client, int timeout_ms)
{
    std::string result;
    const int step = 100;
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += step) {
        std::string chunk = read_some(client, step);
        if (chunk.empty())
            break;
        result += chunk;
    }
    return result;
}

// Check whether the node is still alive by attempting a quick TCP connect
// and close.  Returns true if connect succeeds.
static bool
node_is_alive(const ParsedTarget& target)
{
    try {
        Connection conn = tcp_connect(target);
        conn->close();
        return true;
    } catch (...) {
        return false;
    }
}

// Removed: read_json_line was unused.

// Escapes a byte string for safe display (printable ASCII only,
// non-printable as hex).
static std::string
escape_for_display(const std::string& raw, std::size_t max_len = 256)
{
    std::ostringstream oss;
    const std::size_t len = std::min(raw.size(), max_len);
    for (std::size_t i = 0; i < len; ++i) {
        const unsigned char c = static_cast<unsigned char>(raw[i]);
        if (c >= 0x20 && c < 0x7F && c != '\\')
            oss << static_cast<char>(c);
        else
            oss << "\\x" << std::hex << std::setw(2) << std::setfill('0')
                << static_cast<int>(c);
    }
    if (raw.size() > max_len)
        oss << "... (" << (raw.size() - max_len) << " more bytes)";
    return oss.str();
}

// ---------------------------------------------------------------------------
// Test fixtures: components the fuzzer speaks as
// ---------------------------------------------------------------------------
//
// A fixture is one component identity: a valid id in the right namespace plus
// the Ed25519 keypair that id is pinned to.  The node caches the key on first
// contact, so a fixture reused across iterations keeps its key and every fresh
// hello (new msgId and nonce) is accepted; a fresh keypair for a reused id
// would be refused as a trust-on-first-use mismatch.  Each iteration that
// needs a clean history or cache entry makes a fresh fixture instead.

struct Identity {
    std::string id;
    std::shared_ptr<dqvn::crypto::Ed25519KeyPair> keypair;
};

static Identity
make_identity(bool node)
{
    Identity who;
    who.id = std::string(node ? "N_fz" : "C_fz") + rand_alphanum(10);
    who.keypair = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    return who;
}

// A second, independent Ed25519 key.  Used to present a publicKey the frame is
// not signed by (the forged-key case).
static std::shared_ptr<dqvn::crypto::Ed25519KeyPair>
other_ed25519_key()
{
    static std::shared_ptr<dqvn::crypto::Ed25519KeyPair> key;
    if (!key)
        key = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate());
    return key;
}

// A valid RSA SPKI public-key PEM.  RSA is not an identity algorithm (it is
// for LoTW certificates only), so a hello presenting one must be refused.  The
// key is generated once; it is public key material only and never used to
// sign.
static const std::string&
rsa_public_key_pem()
{
    static std::string pem;
    if (pem.empty())
        pem = dqvn::crypto::RsaKeyPair::generate(2048).public_key_pem();
    return pem;
}

// The networkParams JSON the node under test advertises for its default "test"
// network, matching the "test" entry of lib/src/config/config-default.jsonc (and
// node/tests/test_node_common.cpp:test_network_params()) so a hello built from
// it passes the node's compatibility check.  The salts are per-network and per
// year: a peer that sends another network's salts (the "main" network differs)
// is refused with ERR_NETWORK_MISMATCH (200).
static nlohmann::json
fuzzer_network_params()
{
    nlohmann::json np;
    np["name"] = "test";
    np["defaultNodePort"] = 16230;
    np["peerDiscoveryDNS"] = "seeds-test.dqvn.org";
    np["bucketSize_min"] = 5;
    np["numBuckets"] = 3;

    nlohmann::json profiles = nlohmann::json::array();

    nlohmann::json p1;
    p1["first_year"] = 0;
    p1["last_year"] = 2026;
    p1["algorithm"] = "argon2id";
    nlohmann::json p1p;
    p1p["version"] = "1.3";
    p1p["iterations"] = 2;
    p1p["memory_mib"] = 512;
    p1p["parallelism"] = 4;
    p1p["salt"] = "SALT_LTE_2026_D11lQMfGSF22fbAU";
    p1["params"] = p1p;
    profiles.push_back(p1);

    nlohmann::json p2;
    p2["first_year"] = 2027;
    p2["last_year"] = 2027;
    p2["algorithm"] = "argon2id";
    nlohmann::json p2p;
    p2p["version"] = "1.3";
    p2p["iterations"] = 3;
    p2p["memory_mib"] = 512;
    p2p["parallelism"] = 4;
    p2p["salt"] = "SALT_EQ_2027_RepokpPuEqrbBn63";
    p2["params"] = p2p;
    profiles.push_back(p2);

    np["hashProfiles"] = profiles;
    return np;
}

// The wire fingerprint of a public-key PEM, or an empty string when the PEM
// cannot be loaded.  A hello's validator recomputes the fingerprint from the
// key it presents and refuses a payload whose two halves disagree, so a "fully
// valid" hello here must publish the presented key's fingerprint.
static std::string
fingerprint_of_pem(const std::string& pem)
{
    try {
        return dqvn::crypto::KeyPair::load_public_key_pem(pem)->fingerprint_wire();
    } catch (const std::exception&) {
        return std::string();
    }
}

// The payload of a fully valid nodeHello_v1 for `id` presenting `public_key`.
// A mutation case edits one value of this object before the frame is signed.
static nlohmann::json
base_node_hello_payload(const std::string& id, const std::string& public_key)
{
    nlohmann::json p;
    p["id"] = id;
    p["userAgent"] = std::string("dqvn-fuzzer ") + dqvn::library_version();
    p["comment"] = "fuzz testing node";
    p["listeningOn"] = nlohmann::json::array({ "127.0.0.1:16230" });
    p["publicKey"] = public_key;
    p["publicKeyFingerprint"] = fingerprint_of_pem(public_key);
    p["shardBitmask"] = 0;
    p["shardValue"] = 0;
    p["networkParams"] = fuzzer_network_params();
    return p;
}

// As base_node_hello_payload(), for a clientHello_v1.
static nlohmann::json
base_client_hello_payload(const std::string& id, const std::string& public_key)
{
    nlohmann::json p;
    p["id"] = id;
    p["userAgent"] = std::string("dqvn-fuzzer ") + dqvn::library_version();
    p["comment"] = "fuzz testing client";
    p["publicKey"] = public_key;
    p["publicKeyFingerprint"] = fingerprint_of_pem(public_key);
    return p;
}

// Recompute a wire header's signature with `kp`, the key the header's payload
// presents.  The signature input is msgId|msgType|src|dest|issuedAt|expiresAt|
// nonce|hash(payload), where hash(payload) covers the bytes decoded from
// header.payload.  Used to build a frame whose one defect is the header value
// under test: without re-signing, the node would refuse it at the signature
// check before reaching the rule the case exercises.
static std::string
resign_header(nlohmann::json& hdr, const dqvn::crypto::Ed25519KeyPair& kp)
{
    const std::vector<uint8_t> payload_bytes =
        dqvn::Base64::decode(hdr.at("payload").get<std::string>());
    const std::string payload_hash_b64 = dqvn::Base64::encode_urlsafe(
        dqvn::crypto::Sha256::hash(payload_bytes));

    const int64_t expires_at =
        hdr.contains("expiresAt") && !hdr["expiresAt"].is_null()
            ? hdr.at("expiresAt").get<int64_t>()
            : 0;
    const std::string sig_input =
        hdr.at("msgId").get<std::string>() + "|"
        + hdr.at("msgType").get<std::string>() + "|"
        + hdr.at("src").get<std::string>() + "|"
        + hdr.at("dest").get<std::string>() + "|"
        + std::to_string(hdr.at("issuedAt").get<int64_t>()) + "|"
        + std::to_string(expires_at) + "|"
        + hdr.at("nonce").get<std::string>() + "|"
        + payload_hash_b64;
    return dqvn::Base64::encode_urlsafe(
        kp.sign(dqvn::Bytes::from_string(sig_input)));
}

// Build a signed wire frame from an explicit header object and payload object.
// `hdr` must already carry msgId, msgType, src, dest, issuedAt, nonce and ttl;
// this fills payload and signature.  Returns the frame without a trailing LF.
static std::string
build_signed_frame(nlohmann::json hdr, const nlohmann::json& payload,
                   const dqvn::crypto::Ed25519KeyPair& kp)
{
    if (!hdr.contains("expiresAt"))
        hdr["expiresAt"] = 0;
    hdr["payload"] = dqvn::Base64::encode_urlsafe(dqvn::Bytes::from_string(
        payload.dump()));
    hdr["signature"] = resign_header(hdr, kp);
    hdr.erase("expiresAt");
    return hdr.dump();
}

// A fresh signed hello frame (no trailing LF) for `who`.  The msgId and nonce
// are new every call, so the node's replay history accepts it while the id and
// key stay pinned.  `payload` may be overridden by a mutation case.  `dest` is
// the wildcard by default: a listening node sends its greeting before it knows
// the peer's id, so "*" is the one legal non-specific dest (protocol.md
// "Routing semantics and dest").  A caller may override it to exercise the rule
// that every other dest on a one-hop message is refused.
static std::string
build_hello_frame(const std::string& msg_type,
                  const Identity& who,
                  const nlohmann::json& payload,
                  const std::string& dest = "*")
{
    nlohmann::json hdr;
    hdr["msgId"] = msg_type + "_" + rand_alphanum(16);
    hdr["msgType"] = msg_type;
    hdr["src"] = who.id;
    hdr["dest"] = dest;
    hdr["seenBy"] = nlohmann::json::array({ who.id });
    hdr["issuedAt"] = dqvn::now();
    hdr["ttl"] = 1;
    std::vector<uint8_t> nonce(16);
    for (std::size_t i = 0; i < nonce.size(); ++i)
        nonce[i] = rand_byte();
    hdr["nonce"] = dqvn::Base64::encode_urlsafe(nonce);
    return build_signed_frame(std::move(hdr), payload, *who.keypair);
}

static std::string
make_hello_frame_for(const std::string& msg_type, const Identity& who)
{
    const std::string pem = who.keypair->public_key_pem();
    const nlohmann::json payload = msg_type == "nodeHello_v1"
        ? base_node_hello_payload(who.id, pem)
        : base_client_hello_payload(who.id, pem);
    return build_hello_frame(msg_type, who, payload);
}

// A valid signed frame of `msg_type` from `who` to `dest` (scope: after the
// handshake).  `payload` is the typed payload's JSON.  Generated msgId and
// nonce are fresh, so each call is accepted once.
static std::string
build_established_frame(const std::string& msg_type, const Identity& who,
                        const std::string& dest, const nlohmann::json& payload)
{
    nlohmann::json hdr;
    hdr["msgId"] = msg_type + "_" + rand_alphanum(16);
    hdr["msgType"] = msg_type;
    hdr["src"] = who.id;
    hdr["dest"] = dest;
    hdr["seenBy"] = nlohmann::json::array({ who.id });
    hdr["issuedAt"] = dqvn::now();
    hdr["ttl"] = 1;
    std::vector<uint8_t> nonce(16);
    for (std::size_t i = 0; i < nonce.size(); ++i)
        nonce[i] = rand_byte();
    hdr["nonce"] = dqvn::Base64::encode_urlsafe(nonce);
    return build_signed_frame(std::move(hdr), payload, *who.keypair);
}

// A valid signed ping_v1 frame from `who`, without trailing LF.
static std::string
make_ping_frame(const Identity& who, uint64_t ping_id,
                const std::string& dest)
{
    return build_established_frame("ping_v1", who, dest,
                                   nlohmann::json{ { "id", ping_id } });
}

// Remove the trailing LF Message::serialize() adds, for senders that add their
// own frame terminator.
static std::string
strip_lf(std::string s)
{
    if (!s.empty() && s.back() == '\n')
        s.pop_back();
    return s;
}

// A valid signed qsoSubmission_v1 frame (broadcast semantics) from `who` addressed to
// `dest`.  The payload is structurally valid; the enclosed crypto is dummy
// material, which qso validation does not check yet.
static std::string
make_qso_frame(const Identity& who, const std::string& dest)
{
    nlohmann::json p;
    p["matchHash"] = "fuzzhash";
    p["revision"] = 1;
    p["payload"] = "fuzzpayload";
    p["keypart"] = "fuzzkeypart";
    p["signature"] = "fuzzsignature";
    p["publicKeyFingerprint"] = who.keypair->fingerprint_wire();
    return build_established_frame("qsoSubmission_v1", who, dest, p);
}

// ---------------------------------------------------------------------------
// Reading and parsing frames the node sends
// ---------------------------------------------------------------------------

// One parsed wire frame.  `payload` is the decoded payload object, or null when
// the payload could not be decoded (rare for the node's own replies).
struct WireResponse {
    std::string msg_type;
    nlohmann::json header;
    nlohmann::json payload;
    std::string raw;
};

// A buffered word of line-delimited frames from one connection.  The buffer
// persists between calls, so bytes that arrived after one frame's LF are not
// lost; create one per connection immediately after it connects.
class FrameStream {
public:
    explicit FrameStream(dqvn_test::TcpClient& client) : client_(client) {}

    // The id the node greeted this connection with.  A one-hop message sent
    // here must name it as dest; an empty value means the greeting was not
    // read, so the builders fall back to the wildcard.
    void set_node_id(const std::string& id) { node_id_ = id; }
    const std::string& node_id() const { return node_id_; }

    // The next frame, or nullopt on timeout or close.
    std::optional<WireResponse> next(int timeout_ms)
    {
        const auto deadline = std::chrono::steady_clock::now()
            + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            const std::size_t nl = buf_.find('\n');
            if (nl != std::string::npos) {
                std::string line = buf_.substr(0, nl);
                buf_.erase(0, nl + 1);
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                return parse(line);
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
                return std::nullopt;
            const auto remain = std::chrono::duration_cast<
                std::chrono::milliseconds>(deadline - now).count();
            std::string chunk = client_.read_some(
                static_cast<int>(std::max<long long>(1, std::min<long long>(remain, 250))));
            if (chunk.empty()) {
                dqvn_test::sleep_ms(10);
                continue;
            }
            buf_ += chunk;
        }
    }

    // Send `line` followed by LF; returns the number of bytes written.  A
    // short return means the peer closed.
    std::size_t send_line(const std::string& line)
    {
        const std::size_t first = client_.try_send_all(line);
        if (first != line.size())
            return first;
        return first + client_.try_send_all("\n");
    }

    // Send bytes verbatim; returns the number written.
    std::size_t send_all(const std::string& data)
    {
        return client_.try_send_all(data);
    }

private:
    std::string node_id_;

    WireResponse parse(const std::string& line)
    {
        WireResponse r;
        r.raw = line;
        try {
            r.header = nlohmann::json::parse(line);
        } catch (const std::exception&) {
            return r;
        }
        if (!r.header.is_object())
            return r;
        r.msg_type = r.header.value("msgType", "");
        if (r.header.contains("payload") && r.header["payload"].is_string()) {
            try {
                const std::vector<uint8_t> raw =
                    dqvn::Base64::decode(r.header["payload"].get<std::string>());
                if (!raw.empty()) {
                    const std::string text(
                        reinterpret_cast<const char*>(raw.data()), raw.size());
                    r.payload = nlohmann::json::parse(text);
                }
            } catch (const std::exception&) {
                r.payload = nlohmann::json();
            }
        }
        return r;
    }

    dqvn_test::TcpClient& client_;
    std::string buf_;
};

// Read frames until one has the given msgType, or the deadline passes.  Every
// frame read is appended to `seen`, so a caller can inspect what else arrived.
static std::optional<WireResponse>
wait_for_type(FrameStream& stream, const std::string& msg_type,
              int timeout_ms, std::vector<WireResponse>* seen = nullptr)
{
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return std::nullopt;
        const auto remain = std::chrono::duration_cast<
            std::chrono::milliseconds>(deadline - now).count();
        std::optional<WireResponse> frame =
            stream.next(static_cast<int>(std::max<long long>(1, remain)));
        if (!frame)
            return std::nullopt;
        const bool match = frame->msg_type == msg_type;
        if (seen)
            seen->push_back(*frame);
        if (match)
            return frame;
    }
}

// Read whatever arrives in the window, up to `max_frames`.
static std::vector<WireResponse>
collect_frames(FrameStream& stream, int timeout_ms, std::size_t max_frames = 8)
{
    std::vector<WireResponse> frames;
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::milliseconds(timeout_ms);
    while (frames.size() < max_frames) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            break;
        const auto remain = std::chrono::duration_cast<
            std::chrono::milliseconds>(deadline - now).count();
        std::optional<WireResponse> frame =
            stream.next(static_cast<int>(std::max<long long>(1, remain)));
        if (!frame)
            break;
        frames.push_back(*frame);
    }
    return frames;
}

static std::string
describe_frames(const std::vector<WireResponse>& frames)
{
    if (frames.empty())
        return "(no frames)";
    std::ostringstream oss;
    for (std::size_t i = 0; i < frames.size(); ++i) {
        if (i != 0)
            oss << " | ";
        oss << (frames[i].msg_type.empty() ? "<unparseable>" : frames[i].msg_type);
        if (frames[i].payload.is_object() && frames[i].payload.contains("errorNum"))
            oss << " errorNum=" << frames[i].payload["errorNum"].dump();
    }
    return oss.str();
}

// The errorNum of the first error_v1 among `frames`, or -1 when there is none.
static int
first_error_num(const std::vector<WireResponse>& frames)
{
    for (const WireResponse& f : frames) {
        if (f.msg_type == "error_v1" && f.payload.is_object()) {
            const auto it = f.payload.find("errorNum");
            if (it != f.payload.end() && it->is_number_integer())
                return it->get<int>();
        }
    }
    return -1;
}

static bool
first_error_in(const std::vector<WireResponse>& frames,
               const std::set<int>& codes)
{
    const int num = first_error_num(frames);
    return num >= 0 && codes.count(num) != 0;
}

// A ping id unique within this fuzzer run, so a pong can be matched to the
// ping that asked for it.
static uint64_t
next_ping_id()
{
    static uint64_t next = 1;
    return next++;
}

// True when `frames` holds a pong carrying `ping_id`.
static bool
answered_with_pong(const std::vector<WireResponse>& frames, uint64_t ping_id)
{
    for (const WireResponse& f : frames) {
        if (f.msg_type == "pong_v1" && f.payload.is_object()
                && f.payload.value("id", (uint64_t)0) == ping_id)
            return true;
    }
    return false;
}

// Send a valid signed ping over an established connection and wait for its
// pong.  This is the liveness proof: a connection the node has closed, or one
// still in hello_wait, does not answer.  `why`, when non-null, receives a
// diagnostic on failure.
//
// The ping must name the id the node greeted with as its dest: a one-hop
// message addressed to the wildcard is refused with ERR_ID_INVALID (113).  An
// empty recorded id therefore means the greeting was never read, which is a
// fuzzer fault, not a dead link; fail rather than send a ping the node can only
// refuse, so the report names the real cause.
static bool
link_answers_ping(FrameStream& stream, const Identity& who,
                  uint64_t ping_id, int timeout_ms = 900,
                  std::string* why = nullptr)
{
    if (stream.node_id().empty()) {
        if (why)
            *why = "no node id recorded for this connection: the greeting was "
                   "not read, so a ping would be addressed to the wildcard "
                   "(dest \"*\") and refused with ERR_ID_INVALID";
        return false;
    }
    const std::string dest = stream.node_id();
    const std::string frame = make_ping_frame(who, ping_id, dest);
    if (stream.send_line(frame) != frame.size() + 1)
        return false;
    const std::optional<WireResponse> pong =
        wait_for_type(stream, "pong_v1", timeout_ms);
    if (!pong || !pong->payload.is_object())
        return false;
    try {
        return pong->payload.at("id").get<uint64_t>() == ping_id;
    } catch (const std::exception&) {
        return false;
    }
}

// Read and dispose of the node's greeting on accept, recording the id it
// greets with.  Every one-hop message this connection sends must name that id
// as dest (protocol.md "Routing semantics and dest"), so a connection that
// skips this step cannot address a ping and its liveness probe would be
// refused for the wrong reason.  FrameStream is the only reader created for the
// connection, so it keeps any bytes after the greeting.
static std::optional<WireResponse>
read_node_hello(FrameStream& stream)
{
    const std::optional<WireResponse> hello =
        wait_for_type(stream, "nodeHello_v1", 2000);
    if (hello && hello->payload.is_object()) {
        const std::string id = hello->payload.value("id", "");
        if (!id.empty())
            stream.set_node_id(id);
    }
    return hello;
}

// The stable client and node identities the established-state categories
// speak as.  The key is generated once per fuzzer process, so the node's
// trust-on-first-use cache keeps it across iterations; every session presents a
// fresh hello (new msgId and nonce) for the same id.
static const Identity&
stable_client_identity()
{
    static const Identity who = make_identity(false);
    return who;
}

static const Identity&
stable_node_identity()
{
    static const Identity who = make_identity(true);
    return who;
}

// ---------------------------------------------------------------------------
// Fuzz test categories.  Each returns a TestResult.
// ---------------------------------------------------------------------------

// Pick a random test category.  Weighted toward categories that exercise
// parsers more heavily.
enum FuzzCategory : int {
    CAT_BINARY_GARBAGE = 0,
    CAT_VALID_JSON_NOT_DQVN = 1,
    CAT_OVERSIZED_FRAMES = 2,
    CAT_ALMOST_VALID_HELLO = 3,
    CAT_ESTABLISHED_ATTACK = 4,
    CAT_JSON_TOXICITY = 5,
    CAT_PROTOCOL_EDGE = 6,
    CAT_CONNECTION_ABUSE = 7,
    CAT_MULTI_FRAME = 8,
    CAT_FRAME_VIOLATIONS = 9,
    CAT_MALFORMED_BASE64 = 10,
    CAT_UTF8_ENCODING    = 11,
    CAT_FIELD_MUTATION   = 12,
    CAT_NODEHELLO_MUTATION = 13,
    CAT_HELLO_CONTENT_MUTATION = 14,
    CAT_HELLO_REPLAY     = 15,
    CAT_ESTABLISHED_POLICY = 16,
    CAT_MULTI_STEP       = 17,
    CAT_COUNT            = 18
};

// Weighted category selection: prefer parser-exercising categories.
static const int kCategoryWeights[CAT_COUNT] = {
    3,  // CAT_BINARY_GARBAGE
    2,  // CAT_VALID_JSON_NOT_DQVN
    1,  // CAT_OVERSIZED_FRAMES
    4,  // CAT_ALMOST_VALID_HELLO
    4,  // CAT_ESTABLISHED_ATTACK
    3,  // CAT_JSON_TOXICITY
    2,  // CAT_PROTOCOL_EDGE
    1,  // CAT_CONNECTION_ABUSE
    2,  // CAT_MULTI_FRAME
    2,  // CAT_FRAME_VIOLATIONS
    3,  // CAT_MALFORMED_BASE64
    2,  // CAT_UTF8_ENCODING
    3,  // CAT_FIELD_MUTATION
    3,  // CAT_NODEHELLO_MUTATION
    5,  // CAT_HELLO_CONTENT_MUTATION
    3,  // CAT_HELLO_REPLAY
    4,  // CAT_ESTABLISHED_POLICY
    3,  // CAT_MULTI_STEP
};

// Names for the per-category statistics, in FuzzCategory order.
static const char* const kCategoryNames[CAT_COUNT] = {
    "binary_garbage",
    "valid_json_not_dqvn",
    "oversized_frames",
    "almost_valid_hello",
    "established_attack",
    "json_toxicity",
    "protocol_edge",
    "connection_abuse",
    "multi_frame",
    "frame_violations",
    "malformed_base64",
    "utf8_encoding",
    "field_mutation",
    "nodehello_type_mutation",
    "hello_content_mutation",
    "hello_replay",
    "established_policy",
    "multi_step",
};

static int
pick_category()
{
    int total = 0;
    for (int i = 0; i < CAT_COUNT; ++i)
        total += kCategoryWeights[i];
    int r = rand_int(0, total - 1);
    for (int i = 0; i < CAT_COUNT; ++i) {
        r -= kCategoryWeights[i];
        if (r < 0)
            return i;
    }
    return 0;
}

// Safely close a connection (ignore errors).  The FIN is sent first, as the
// raw-socket version did, then the client releases the socket.
static void
safe_close(Connection& conn)
{
    if (conn) {
        conn->shutdown();
        conn.reset();
    }
}

// ---------------------------------------------------------------------------
// Category helpers
// ---------------------------------------------------------------------------

// Consume the node's NodeHello (sent immediately on accept).  This prevents
// back-pressure on the node's TCP send buffer.
static void
consume_node_hello(dqvn_test::TcpClient& client)
{
    // The NodeHello is a single JSON line ending with '\n'.  It's typically
    // a few KB at most.  Read with a short timeout.
    std::string data;
    const int step = 50;
    for (int elapsed = 0; elapsed < 2000; elapsed += step) {
        std::string chunk = read_some(client, step);
        if (!chunk.empty()) {
            data += chunk;
            if (data.find('\n') != std::string::npos)
                return;
        }
    }
    // If we didn't get a newline, the connection may already be closed or
    // the node never sent a hello.  That's fine -- continue anyway.
}

// ---------------------------------------------------------------------------
// Category 0: Binary garbage
// ---------------------------------------------------------------------------
static TestResult
test_binary_garbage(const ParsedTarget& target)
{
    std::uniform_int_distribution<std::size_t> len_dist(1, 1024 * 100);
    std::uniform_int_distribution<int> style_dist(0, 4);

    const std::size_t len = len_dist(rng);
    const int style = style_dist(rng);

    std::string payload;
    switch (style) {
        case 0: // Random bytes
            payload = rand_bytes(len);
            break;
        case 1: // All nulls
            payload = std::string(len, '\0');
            break;
        case 2: // Alternating 0xFF and 0x00
            payload.reserve(len);
            for (std::size_t i = 0; i < len; ++i)
                payload.push_back((i & 1) ? '\xFF' : '\0');
            break;
        case 3: // High-bit bytes only (0x80-0xFF)
            payload.reserve(len);
            for (std::size_t i = 0; i < len; ++i)
                payload.push_back(static_cast<char>(0x80 + (rand_byte() & 0x7F)));
            break;
        case 4: // All 0xFF
            payload = std::string(len, '\xFF');
            break;
    }

    // Sometimes append a newline to test the frame parser, sometimes not.
    if (rand_int(0, 1))
        payload.push_back('\n');

    TestResult r;
    r.category = "binary_garbage";
    r.description = style == 0 ? "random bytes" :
                    style == 1 ? "null bytes" :
                    style == 2 ? "alternating 0xFF/0x00" :
                    style == 3 ? "high-bit bytes" :
                                 "all 0xFF";
    r.data_sent = escape_for_display(payload);

    Connection conn;
    try {
        conn = tcp_connect(target);
        dqvn_test::sleep_ms(200); // Let node set up read handler
        send_all(*conn, payload);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 1: Valid JSON that is not a DQVN message
// ---------------------------------------------------------------------------
static TestResult
test_valid_json_not_dqvn(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 7);
    const int v = variant(rng);

    std::string json;
    std::string desc;

    switch (v) {
        case 0: // JSON array
            json = "[" + std::to_string(rand_int(0, 9999)) + "," +
                   std::to_string(rand_int(0, 9999)) + "," +
                   "\"" + rand_alphanum(rand_int(0, 20)) + "\"]";
            desc = "JSON array";
            break;
        case 1: // JSON number
            json = std::to_string(rand_int(-100000, 100000));
            desc = "bare number";
            break;
        case 2: // Bare string
            json = "\"" + rand_alphanum(rand_int(0, 30)) + "\"";
            desc = "bare string";
            break;
        case 3: // null / true / false
            json = rand_pick<std::string>({"null", "true", "false"});
            desc = "literal " + json;
            break;
        case 4: // Empty object
            json = "{}";
            desc = "empty object";
            break;
        case 5: // Object with wrong top-level types
            json = "{\"msgId\":123,\"msgType\":" +
                   std::to_string(rand_int(0, 999)) + "}";
            desc = "numeric msgId/msgType";
            break;
        case 6: // Object missing required fields
            json = "{\"foo\":\"bar\",\"baz\":123}";
            desc = "no DQVN fields";
            break;
        case 7: { // Object with msgType but no other fields
            std::vector<std::string> types = {"nodeHello_v1", "clientHello_v1",
                "ping_v1", "error_v1", "nodeDiscoveryReq_v1", "subscribeReq_v1",
                "qsoSubmission_v1", "callsignSigningKey_v1", "completely_fake_type", ""};
            json = "{\"msgType\":\"" + rand_pick(types) + "\"}";
            desc = "msgType only, no other fields";
            break;
        }
    }

    TestResult r;
    r.category = "valid_json_not_dqvn";
    r.description = desc;
    r.data_sent = escape_for_display(json);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_line(*conn, json);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 2: Oversized frames (> 1 MiB)
// ---------------------------------------------------------------------------
static TestResult
test_oversized_frame(const ParsedTarget& target)
{
    std::uniform_int_distribution<std::size_t> extra(0, 512 * 1024);
    std::uniform_int_distribution<int> variant(0, 3);

    // Frame must exceed 1,048,576 bytes.  Use 1.2 MiB as a minimum, up to
    // about 2 MiB.
    const std::size_t len = 1200000 + extra(rng);
    const int v = variant(rng);

    std::string payload;
    std::string desc;

    switch (v) {
        case 0:
            payload = std::string(len, 'A') + "\n";
            desc = std::to_string(len) + " bytes of 'A' + LF";
            break;
        case 1:
            payload = std::string(len, '\0');
            desc = std::to_string(len) + " null bytes, no LF";
            break;
        case 2:
            payload = rand_bytes(len);
            desc = std::to_string(len) + " random bytes, no LF";
            break;
        case 3:
            // JSON-like oversized payload
            payload = "{\"data\":\"" + std::string(len - 20, 'x') + "\"}\n";
            desc = std::to_string(len) + " bytes JSON with huge string";
            break;
    }

    TestResult r;
    r.category = "oversized_frame";
    r.description = desc;
    r.data_sent = "[truncated: " + std::to_string(payload.size()) + " bytes]";

    Connection conn;
    try {
        conn = tcp_connect(target);
        dqvn_test::sleep_ms(200);
        send_all(*conn, payload);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 3: Almost-valid hello messages (in hello_wait state)
// ---------------------------------------------------------------------------
static TestResult
test_almost_valid_hello(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 14);
    const int v = variant(rng);

    std::string frame;
    std::string desc;

    // Build a base hello-like message template, then mutate it.
    const std::string base_id = "fuzzer-" + rand_alphanum(8);
    const std::string now = std::to_string(dqvn::now());
    const std::string nonce = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(16, 0));

    // Core structure: we'll mutate various parts.
    // msgType can be nodeHello_v1, clientHello_v1, or others.
    const std::vector<std::string> hello_types = {"nodeHello_v1", "clientHello_v1"};

    switch (v) {
        case 0: { // Wrong msgType (valid structure, unexpected type)
            frame = "{\"msgId\":\"" + base_id + "\",\"msgType\":\"ping_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"expiresAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "valid structure, wrong msgType (ping_v1)";
            break;
        }
        case 1: { // Valid nodeHello_v1 with next-to-minimal fields
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "valid JSON nodeHello_v1 but payload not decodable";
            break;
        }
        case 2: { // Valid clientHello_v1 with bad base64 payload
            std::string bad_b64 = rand_base64(rand_int(1, 200));
            if (rand_int(0, 1))
                bad_b64 += "!!!invalid-base64!!!";
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"" + bad_b64 + "\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "clientHello_v1 with malformed base64 payload";
            break;
        }
        case 3: { // Missing required header fields
            frame = "{\"msgType\":\"clientHello_v1\",\"dest\":\"*\"}";
            desc = "clientHello_v1 missing src/issuedAt/nonce/payload/signature";
            break;
        }
        case 4: { // Extra-long id field
            std::string long_id = rand_alphanum(rand_int(1000, 10000));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + long_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "extremely long id field (" + std::to_string(long_id.size()) + " chars)";
            break;
        }
        case 5: { // Fields with wrong data types
            frame = "{\"msgId\":12345,"
                    "\"msgType\":[\"clientHello_v1\",\"extra\"],"
                    "\"src\":null,\"dest\":42,"
                    "\"issuedAt\":\"not-a-timestamp\","
                    "\"ttl\":\"ten\","
                    "\"nonce\":true,"
                    "\"payload\":false,"
                    "\"signature\":{}}";
            desc = "wrong data types for all fields";
            break;
        }
        case 6: { // Hello with dest != "*"
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"" +
                    rand_alphanum(rand_int(1, 50)) + "\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "clientHello_v1 with dest != *";
            break;
        }
        case 7: { // Empty payload field
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"\",\"signature\":\"e30=\"}";
            desc = "empty payload string";
            break;
        }
        case 8: { // Negative timestamps
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":-1,\"expiresAt\":-1,\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "negative issuedAt/expiresAt";
            break;
        }
        case 9: { // Huge timestamps (overflow edge)
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":999999999999,\"expiresAt\":999999999999,"
                    "\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "very large timestamps";
            break;
        }
        case 10: { // Extremely long msgType
            std::string long_type = "clientHello_v1" + rand_alphanum(rand_int(50, 500));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"" + long_type + "\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "very long msgType (" + std::to_string(long_type.size()) + " chars)";
            break;
        }
        case 11: { // Valid structure but payload decodes to non-JSON
            const std::string raw = rand_bytes(rand_int(1, 100));
            std::string b64 = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(raw.begin(), raw.end()));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"" + b64 + "\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "payload decodes to non-JSON binary";
            break;
        }
        case 12: { // Extremely long nonce
            std::string long_nonce = rand_base64(rand_int(1000, 10000));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + long_nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "extremely long nonce (" + std::to_string(long_nonce.size()) + " chars)";
            break;
        }
        case 13: { // TTL = 0
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":0,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "TTL=0";
            break;
        }
        case 14: { // Null byte in msgType
            std::string bad_type = "clientHello_v1";
            bad_type.push_back('\0');
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"" + bad_type + "\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "null byte in msgType";
            break;
        }
    }

    TestResult r;
    r.category = "almost_valid_hello";
    r.description = desc;
    r.data_sent = escape_for_display(frame);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_line(*conn, frame);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// A JSON value of `depth` nested arrays around a scalar, built without
// recursion.
static std::string
fuzz_nested_arrays(int depth)
{
    return std::string(static_cast<std::size_t>(depth), '[') + "0"
           + std::string(static_cast<std::size_t>(depth), ']');
}

// URL-safe base64 of `text`, for embedding a decoded payload in a frame.
static std::string
fuzz_base64_text(const std::string& text)
{
    return dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(text.begin(), text.end()));
}

// A frame with a fresh header carrying `payload` as its decoded payload.
static std::string
fuzz_frame_with_payload(const std::string& msg_type,
                        const std::string& payload)
{
    const std::string nonce = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(16, 0));
    return "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
           "\"msgType\":\"" + msg_type + "\","
           "\"src\":\"fuzzer-src\",\"dest\":\"*\","
           "\"issuedAt\":" + std::to_string(dqvn::now()) + ",\"ttl\":10,"
           "\"nonce\":\"" + nonce + "\","
           "\"payload\":\"" + fuzz_base64_text(payload) + "\","
           "\"signature\":\"e30=\"}";
}

// ---------------------------------------------------------------------------
// Category 4: Established-state attacks
// ---------------------------------------------------------------------------
static TestResult
test_established_attack(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 15);
    const int v = variant(rng);

    const std::string now = std::to_string(dqvn::now());
    std::string frame;
    std::string desc;

    // For established-state tests, we need a valid fixture to construct
    // properly signed messages.
    const Identity& who = stable_client_identity();

    switch (v) {
        case 0: { // Valid ping_v1 in established (node answers pong)
            dqvn::ComponentState state(who.id);
            state.set_keypair(who.keypair);
            auto ping = std::make_unique<dqvn::PingPayload>();
            ping->id = rand_int(1, 999999);
            dqvn::Message msg(std::move(ping), state);
            frame = strip_lf(msg.serialize());
            desc = "ping_v1 in established (valid; node answers pong)";
            break;
        }
        case 1: { // nodeDiscoveryReq_v1 but with negative reqCount
            dqvn::ComponentState state(who.id);
            state.set_keypair(who.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            const int req_count = rand_int(-100, 0);
            nd->reqCount = req_count;
            dqvn::Message msg(std::move(nd), state);
            frame = strip_lf(msg.serialize());
            desc = "nodeDiscoveryReq_v1 with reqCount=" +
                   std::to_string(req_count);
            break;
        }
        case 2: { // nodeDiscoveryReq_v1 with huge reqCount
            dqvn::ComponentState state(who.id);
            state.set_keypair(who.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            const int req_count = rand_int(100000, 1000000);
            nd->reqCount = req_count;
            dqvn::Message msg(std::move(nd), state);
            frame = strip_lf(msg.serialize());
            desc = "nodeDiscoveryReq_v1 with huge reqCount=" +
                   std::to_string(req_count);
            break;
        }
        case 3: { // Message with TTL=0 (should fail validate_incoming)
            // The Message constructor does not expose TTL, so build the JSON
            // manually.  The signature is not valid, but validate_common()
            // rejects TTL before the signature is checked.
            const std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"" + who.id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":0,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"eyJxZXFDbnVudENRb2VudENRYW50iOjIxMDALCg==\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "nodeDiscoveryReq_v1 with TTL=0 (should fail validation)";
            break;
        }
        case 4: { // src = dest loopback
            const std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"" + who.id + "\",\"dest\":\"" + who.id + "\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"eyJxZXFDbnVudENRb2VudENRYW50iOjIxMDALCg==\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "src=dest loopback";
            break;
        }
        case 5: { // Wrong signature (valid key, mismatched data)
            // Build a valid message with fixture, then corrupt the signature.
            dqvn::ComponentState state(who.id);
            state.set_keypair(who.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            nd->reqCount = rand_int(1, 100);
            dqvn::Message msg(std::move(nd), state);
            frame = strip_lf(msg.serialize());
            // Replace the last 5 base64 chars of the signature.
            std::size_t sig_pos = frame.rfind("\"signature\":\"");
            if (sig_pos != std::string::npos) {
                std::size_t val_start = sig_pos + 13;
                std::size_t val_end = frame.find('"', val_start);
                if (val_end != std::string::npos) {
                    frame.replace(val_start, val_end - val_start,
                                  rand_base64(rand_int(10, 50)));
                }
            }
            desc = "nodeDiscoveryReq with corrupted signature";
            break;
        }
        case 6: { // Wrong keypair (valid signature from different key)
            auto other_kp = dqvn::crypto::Ed25519KeyPair::generate();
            dqvn::ComponentState state(who.id);
            state.set_keypair(std::make_shared<dqvn::crypto::Ed25519KeyPair>(other_kp));
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            nd->reqCount = rand_int(1, 100);
            dqvn::Message msg(std::move(nd), state);
            frame = strip_lf(msg.serialize());
            desc = "validly signed but with different keypair";
            break;
        }
        case 7: { // Malformed JSON in established state
            frame = rand_pick<std::string>({
                "{\"msgId\":\"t\",\"msgType\":\"nodeDiscoveryReq_v1\"",
                "{invalid json here}",
                "{\"msgId\":}",
                "[1,2,3]",
                "null",
                "{\"msgId\":\"x\",\"msgType\":\"nodeDiscoveryReq_v1\",\"payload\":\"!!!not-base64!!!\"}",
            });
            desc = "malformed JSON in established state";
            break;
        }
        case 8: { // Extra-long header field in established
            std::string long_src = "fuzzer-" + rand_alphanum(rand_int(500, 5000));
            std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            frame = "{\"msgId\":\"" + rand_alphanum(16) + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"" + long_src + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"eyJxZXFDbnVudENRb2VudENRYW50iOjIxMDALCg==\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "very long src field in established (" +
                   std::to_string(long_src.size()) + " chars)";
            break;
        }
        case 9: { // Empty nonce
            dqvn::ComponentState state(who.id);
            state.set_keypair(who.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            nd->reqCount = rand_int(1, 100);
            dqvn::Message msg(std::move(nd), state);
            frame = strip_lf(msg.serialize());
            // Remove nonce from the JSON.
            std::size_t npos = frame.find("\"nonce\":\"");
            if (npos != std::string::npos) {
                std::size_t end = frame.find('"', npos + 9);
                if (end != std::string::npos)
                    frame.replace(npos, end - npos + 1, "\"nonce\":\"\"");
            }
            desc = "empty nonce in established";
            break;
        }
        case 10: { // Clock-skewed message (far in the past)
            std::string past = std::to_string(dqvn::now() - 3600);
            std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"" + who.id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + past + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"eyJxZXFDbnVudENRb2VudENRYW50iOjIxMDALCg==\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "clock-skewed (1 hour in the past)";
            break;
        }
        case 11: { // Very long payload base64 (without decoding to valid JSON)
            std::string huge_b64 = rand_base64(rand_int(50000, 200000));
            std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"" + who.id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"" + huge_b64 + "\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "very large payload base64 (" +
                   std::to_string(huge_b64.size()) + " chars)";
            break;
        }
        case 12: { // Valid structure but expiresAt < issuedAt
            std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"" + who.id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"expiresAt\":1,\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"eyJxZXFDbnVudENRb2VudENRYW50iOjIxMDALCg==\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "expiresAt < issuedAt";
            break;
        }
        case 13: { // Duplicate msgId (replay simulation)
            std::string shared_id = "f-" + rand_alphanum(12);
            std::string nonce1 = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            std::string nonce2 = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 1));
            frame = "{\"msgId\":\"" + shared_id + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"" + who.id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"expiresAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce1 + "\","
                    "\"payload\":\"eyJxZXFDbnVudENRb2VudENRYW50iOjIxMDALCg==\","
                    "\"signature\":\"" + nonce2 + "\","
                    // Send the message body twice
                    + ",\"duplicate\":true}";
            desc = "replay attempt (duplicate msgId)";
            break;
        }
        case 14: { // Binary garbage after valid establishment
            std::string garbage = rand_bytes(rand_int(1, 5000));
            frame = garbage;
            desc = "binary garbage (" + std::to_string(garbage.size())
                   + " bytes) after establishment";
            break;
        }
        case 15: { // Over-depth frame in established state, exercising the
                   // raw-frame trace path before deserialization
            const int depth = rand_int(65, 500);
            const std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"" + who.id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"eyJxZXFDbnVudENRb2VudENRYW50iOjIxMDALCg==\","
                    "\"signature\":\"" + nonce + "\","
                    "\"extra\":" + fuzz_nested_arrays(depth) + "}";
            desc = "established frame unknown field nested depth="
                   + std::to_string(depth);
            break;
        }
    }

    TestResult r;
    r.category = "established_attack";
    r.description = desc;
    r.data_sent = escape_for_display(frame);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(200);

        // Send a valid ClientHello to transition to established.
        send_all(*conn, make_hello_frame_for("clientHello_v1", who) + "\n");
        dqvn_test::sleep_ms(300);

        // Now send the attack payload.
        send_line(*conn, frame);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 5: JSON toxicity
// ---------------------------------------------------------------------------

static TestResult
test_json_toxicity(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 16);
    const int v = variant(rng);

    std::string json;
    std::string desc;

    switch (v) {
        case 0: { // Deeply nested JSON
            int depth = rand_int(50, 500);
            json = "{\"a\":";
            for (int i = 0; i < depth - 1; ++i)
                json += "{\"a\":";
            json += "\"bottom\"";
            for (int i = 0; i < depth; ++i)
                json += "}";
            desc = "deep nesting (depth=" + std::to_string(depth) + ")";
            break;
        }
        case 1: { // JSON with duplicate keys
            json = "{\"msgId\":\"first\",\"msgId\":\"second\","
                   "\"msgType\":\"nodeHello_v1\",\"msgType\":\"clientHello_v1\"}";
            desc = "duplicate keys in JSON";
            break;
        }
        case 2: { // Extremely long string value
            std::string long_str = rand_printable_ascii(rand_int(50000, 200000));
            json = "{\"msgId\":\"" + long_str + "\","
                   "\"msgType\":\"clientHello_v1\"}";
            desc = "very long string value (" +
                   std::to_string(long_str.size()) + " chars)";
            break;
        }
        case 3: { // Unicode escapes in strings
            json = "{\"msgId\":\"\\u0000\\u0001\\u001F\\u007F\\u0080\\u00FF\""
                   "\"msgType\":\"nodeHello_v1\"}";
            desc = "unicode escape sequences in msgId";
            break;
        }
        case 4: { // Number overflow exposure
            json = "{\"msgId\":\"t1\",\"msgType\":\"nodeHello_v1\","
                   "\"issuedAt\":99999999999999999999999999999999999,"
                   "\"ttl\":-9999999999999999999999999999}";
            desc = "extremely large/small numbers (overflow)";
            break;
        }
        case 5: { // JSON with many fields
            json = "{\"msgId\":\"t1\",\"msgType\":\"nodeHello_v1\"";
            int n = rand_int(100, 1000);
            for (int i = 0; i < n; ++i)
                json += ",\"f" + std::to_string(i) + "\":" +
                        std::to_string(rand_int(0, 9999));
            json += "}";
            desc = "many fields (n=" + std::to_string(n) + ")";
            break;
        }
        case 6: { // Mixed encoding edge cases
            json = "{\"msgId\":\"t1\",\"msgType\":\"nodeHello_v1\","
                   "\"value\":1.0e+9999999999999999999}";
            desc = "floating point overflow exponent";
            break;
        }
        case 7: { // Strings with escape sequences
            json = "{\"msgId\":\"test\\nwith\\t\\rescapes\\\\and\\\"quotes\\\"\","
                   "\"msgType\":\"nodeHello_v1\"}";
            desc = "escape sequences in string";
            break;
        }
        case 8: { // Very deeply nested arrays
            int depth = rand_int(50, 300);
            json = "[";
            for (int i = 0; i < depth - 1; ++i)
                json += "[";
            json += "null";
            for (int i = 0; i < depth; ++i)
                json += "]";
            desc = "deeply nested array (depth=" + std::to_string(depth) + ")";
            break;
        }
        case 9: { // Very long randomized field names
            int n_fields = rand_int(2, 6);
            json = "{\"" + rand_alphanum(rand_int(1000, 10000)) + "\":\"val0\"";
            for (int i = 1; i < n_fields; ++i) {
                json += ",\"" + rand_alphanum(rand_int(1000, 10000))
                     +  "\":\"val" + std::to_string(i) + "\"";
            }
            json += "}";
            desc = "very long field names (" + std::to_string(n_fields)
                 + " fields, " + std::to_string(json.size())
                 + " bytes total)";
            break;
        }
        case 10: { // Frame with an over-depth unknown field
            const int depth = rand_int(65, 500);
            const std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            json = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                   "\"msgType\":\"ping_v1\","
                   "\"src\":\"fuzzer-src\",\"dest\":\"*\","
                   "\"issuedAt\":" + std::to_string(dqvn::now()) + ",\"ttl\":10,"
                   "\"nonce\":\"" + nonce + "\","
                   "\"payload\":\"e30=\",\"signature\":\"e30=\","
                   "\"extra\":" + fuzz_nested_arrays(depth) + "}";
            desc = "frame unknown field nested depth=" + std::to_string(depth);
            break;
        }
        case 11: { // Frame with an over-depth known header field
            const int depth = rand_int(65, 500);
            const std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            json = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                   "\"msgType\":\"ping_v1\","
                   "\"src\":\"fuzzer-src\",\"dest\":\"*\","
                   "\"issuedAt\":" + std::to_string(dqvn::now()) + ",\"ttl\":10,"
                   "\"nonce\":\"" + nonce + "\","
                   "\"payload\":\"e30=\",\"signature\":\"e30=\","
                   "\"seenBy\":" + fuzz_nested_arrays(depth) + "}";
            desc = "frame seenBy nested depth=" + std::to_string(depth);
            break;
        }
        case 12: { // Over-depth qsl_v1 payload awards (gh issue #118)
            const int depth = rand_int(65, 500);
            const std::string deep = fuzz_nested_arrays(depth);
            const std::string payload =
                "{\"id\":\"x\",\"qsl\":{\"qsoDateUtc\":\"2026-04-10\","
                "\"call1\":{\"callsign\":\"K1ABC\",\"band\":\"80m\","
                "\"mode\":\"SSB\",\"revision\":0,\"awards\":{\"x\":"
                + deep + "}},"
                "\"call2\":{\"callsign\":\"W2DEF\",\"band\":\"80m\","
                "\"mode\":\"SSB\",\"revision\":0,\"awards\":{}}},"
                "\"signedBy\":[]}";
            json = fuzz_frame_with_payload("qsl_v1", payload);
            desc = "qsl_v1 payload awards nested depth=" + std::to_string(depth);
            break;
        }
        case 13: { // Over-depth nodeHello_v1 networkParams payload
            const int depth = rand_int(65, 500);
            const std::string payload =
                "{\"networkParams\":{\"extra\":"
                + fuzz_nested_arrays(depth) + "}}";
            json = fuzz_frame_with_payload("nodeHello_v1", payload);
            desc = "nodeHello_v1 networkParams nested depth="
                   + std::to_string(depth);
            break;
        }
        case 14: { // Over-depth generic decoded payload
            const int depth = rand_int(65, 500);
            const std::string payload =
                "{\"x\":" + fuzz_nested_arrays(depth) + "}";
            json = fuzz_frame_with_payload("ping_v1", payload);
            desc = "decoded payload nested depth=" + std::to_string(depth);
            break;
        }
        case 15: { // Payload just at the default limit of 64 levels
            const std::string payload =
                "{\"x\":" + fuzz_nested_arrays(63) + "}";
            json = fuzz_frame_with_payload("ping_v1", payload);
            desc = "decoded payload at default depth limit (64)";
            break;
        }
        case 16: { // qsl_v1 payload with an overlong callsign (gh issue #119)
            std::string call1;
            call1.reserve(24002);
            for (int i = 0; i < 12000; ++i)
                call1 += "A/";
            call1 += "1";
            const std::string id = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(32, 0));
            const std::string payload =
                "{\"id\":\"" + id + "\",\"qsl\":{\"qsoDateUtc\":\"2026-04-10\","
                "\"call1\":{\"callsign\":\"" + call1 + "\","
                "\"band\":\"40m\",\"mode\":\"FT8\",\"revision\":0,"
                "\"awards\":{}},\"call2\":{\"callsign\":\"K1ABC\","
                "\"band\":\"40m\",\"mode\":\"FT8\",\"revision\":0,"
                "\"awards\":{}}},\"signedBy\":[]}";
            json = fuzz_frame_with_payload("qsl_v1", payload);
            desc = "qsl_v1 payload with overlong callsign (24002 chars)";
            break;
        }
    }

    TestResult r;
    r.category = "json_toxicity";
    r.description = desc;
    r.data_sent = escape_for_display(json);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_line(*conn, json);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 6: Protocol edge cases
// ---------------------------------------------------------------------------
static TestResult
test_protocol_edge(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 9);
    const int v = variant(rng);

    std::string frame;
    std::string desc;

    const std::string now = std::to_string(dqvn::now());
    const std::string nonce = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(16, 0));
    const std::string base_id = "fz-" + rand_alphanum(8);

    switch (v) {
        case 0: { // Multiple newlines before data
            frame = "\n\n\n\n{\"msgId\":\"t\",\"msgType\":\"nodeHello_v1\"}";
            desc = "leading newlines before JSON";
            break;
        }
        case 1: { // CR-only line endings
            std::string payload = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\"}\r";
            frame = payload;
            desc = "CR-only line ending (no LF)";
            break;
        }
        case 2: { // Tab characters in JSON
            frame = "\t{\t\"msgId\":\t\"t1\",\t\"msgType\":\t\"nodeHello_v1\"\t}";
            desc = "tab characters in JSON";
            break;
        }
        case 3: { // Non-UTF-8 bytes in JSON
            frame = "{\"msgId\":\"\xFF\xFE\x00\x01\x1F\x7F\",\"msgType\":\"nodeHello_v1\"}";
            desc = "non-UTF-8 bytes in string";
            break;
        }
        case 4: { // Whitespace padding
            frame = "    {\"msgId\":\"t1\",\"msgType\":\"nodeHello_v1\"}    ";
            desc = "whitespace before/after JSON object";
            break;
        }
        case 5: { // Null bytes before message
            frame = std::string(rand_int(1, 100), '\0') +
                    "{\"msgId\":\"t1\",\"msgType\":\"nodeHello_v1\"}";
            desc = "null bytes before JSON";
            break;
        }
        case 6: { // Bogus signature (not valid base64)
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\","
                    "\"signature\":\"!!!not-valid-base64-characters!!!\"}";
            desc = "signature with invalid base64 chars";
            break;
        }
        case 7: { // Huge TTL
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":999999999,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "very large TTL";
            break;
        }
        case 8: { // Nonce with non-base64 characters
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"clientHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + rand_printable_ascii(rand_int(1, 30))
                                 + "!!!\","  // ensure non-base64
                    "\"payload\":\"e30=\",\"signature\":\"e30=\"}";
            desc = "nonce with non-base64 characters";
            break;
        }
        case 9: { // Very long field name
            std::string long_field = rand_alphanum(rand_int(500, 10000));
            frame = "{\"" + long_field + "\":\"value\"}";
            desc = "very long field name (" +
                   std::to_string(long_field.size()) + " chars)";
            break;
        }
    }

    TestResult r;
    r.category = "protocol_edge";
    r.description = desc;
    r.data_sent = escape_for_display(frame);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_line(*conn, frame);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 7: Connection-level abuse
// ---------------------------------------------------------------------------
static TestResult
test_connection_abuse(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 5);
    const int v = variant(rng);

    TestResult r;
    r.category = "connection_abuse";
    Connection conn;

    try {
        switch (v) {
            case 0: { // Connect and immediately close (no data sent)
                conn = tcp_connect(target);
                dqvn_test::sleep_ms(100);
                r.description = "connect and immediately close";
                r.passed = true;
                break;
            }
            case 1: { // Slow drip: one byte at a time with delays
                std::uniform_int_distribution<std::size_t> len_dist(10, 200);
                std::string data = rand_printable_ascii(len_dist(rng));
                conn = tcp_connect(target);
                consume_node_hello(*conn);
                dqvn_test::sleep_ms(100);
                for (char c : data) {
                    send_all(*conn, std::string(1, c));
                    dqvn_test::sleep_ms(rand_int(1, 50));
                }
                dqvn_test::sleep_ms(500);
                r.description = "slow drip one byte at a time";
                r.passed = true;
                break;
            }
            case 2: { // Partial frame (no newline), then close
                std::string partial = "{\"msgId\":\"test\"";
                conn = tcp_connect(target);
                consume_node_hello(*conn);
                dqvn_test::sleep_ms(100);
                send_all(*conn, partial);
                dqvn_test::sleep_ms(500);
                r.description = "partial frame without newline";
                r.passed = true;
                break;
            }
            case 3: { // Two rapid connections in sequence
                for (int i = 0; i < 2; ++i) {
                    Connection f2 = tcp_connect(target);
                    dqvn_test::sleep_ms(50);
                    f2->shutdown();
                    f2.reset();
                }
                r.description = "two rapid connections";
                r.passed = true;
                break;
            }
            case 4: { // Send empty line
                conn = tcp_connect(target);
                consume_node_hello(*conn);
                dqvn_test::sleep_ms(100);
                send_line(*conn, "");
                dqvn_test::sleep_ms(500);
                r.description = "empty line";
                r.passed = true;
                break;
            }
            case 5: { // Send only LF
                conn = tcp_connect(target);
                consume_node_hello(*conn);
                dqvn_test::sleep_ms(100);
                send_all(*conn, "\n");
                dqvn_test::sleep_ms(500);
                r.description = "bare LF";
                r.passed = true;
                break;
            }
        }
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 8: Multi-frame and pipelined messages
// ---------------------------------------------------------------------------
static TestResult
test_multi_frame(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 5);
    const int v = variant(rng);

    std::string payload;
    std::string desc;

    switch (v) {
        case 0: { // Multiple valid JSON messages at once (pipelining)
            std::string msg1 = "{\"msgId\":\"f1-" + rand_alphanum(8)
                               + "\",\"msgType\":\"nodeHello_v1\"}";
            std::string msg2 = "{\"msgId\":\"f2-" + rand_alphanum(8)
                               + "\",\"msgType\":\"clientHello_v1\"}";
            std::string msg3 = "{\"msgId\":\"f3-" + rand_alphanum(8)
                               + "\",\"msgType\":\"ping_v1\"}";
            payload = msg1 + "\n" + msg2 + "\n" + msg3 + "\n";
            desc = "three pipelined messages";
            break;
        }
        case 1: { // Valid structure followed by garbage on same connection
            std::string valid = "{\"msgId\":\"v-" + rand_alphanum(8)
                                + "\",\"msgType\":\"clientHello_v1\"}";
            std::string garbage = rand_bytes(rand_int(10, 1000));
            payload = valid + "\n" + garbage + "\n";
            desc = "valid JSON then garbage";
            break;
        }
        case 2: { // Line split across TCP segments (already naturally tested
            // by the kernel, but send in two explicit halves)
            std::string part1 = "{\"msgId\":\"split-";
            std::string part2 = rand_alphanum(8) +
                                "\",\"msgType\":\"clientHello_v1\"}\n";
            payload = part1;
            desc = "JSON split across two sends (msgId split)";
            // We'll handle the two-part send in the test body.
            Connection conn;
            try {
                conn = tcp_connect(target);
                consume_node_hello(*conn);
                dqvn_test::sleep_ms(100);
                send_all(*conn, part1);
                dqvn_test::sleep_ms(rand_int(10, 500));
                send_all(*conn, part2);
                dqvn_test::sleep_ms(500);
            } catch (const std::exception& e) {
                TestResult r2;
                r2.category = "multi_frame";
                r2.description = desc;
                r2.passed = false;
                r2.error_details = e.what();
                safe_close(conn);
                return r2;
            }
            safe_close(conn);

            TestResult r2;
            r2.category = "multi_frame";
            r2.description = desc;
            r2.data_sent = escape_for_display(part1) + " + "
                           + escape_for_display(part2);
            r2.passed = true;
            return r2;
        }
        case 3: { // Many blank lines then one message
            std::string blanks;
            int n = rand_int(5, 50);
            for (int i = 0; i < n; ++i)
                blanks += "\n";
            payload = blanks + "{\"msgId\":\"b-" + rand_alphanum(8)
                      + "\",\"msgType\":\"clientHello_v1\"}\n";
            desc = std::to_string(n) + " blank lines then a message";
            break;
        }
        case 4: { // Two messages sharing one newline at end
            payload = "{\"msgId\":\"a" + rand_alphanum(8) + "\"}"
                      "{\"msgId\":\"b" + rand_alphanum(8) + "\"}\n";
            desc = "two JSON objects sharing one LF";
            break;
        }
        case 5: { // CRLF line ending
            payload = "{\"msgId\":\"crlf-" + rand_alphanum(8)
                      + "\",\"msgType\":\"clientHello_v1\"}\r\n";
            desc = "CRLF line ending";
            break;
        }
    }

    // For variant 2, we already handled the split send above.  For others
    // (0, 1, 3, 4, 5), use the standard flow.
    if (v == 2)
        return test_multi_frame(target); // already returned above

    TestResult r;
    r.category = "multi_frame";
    r.description = desc;
    r.data_sent = escape_for_display(payload);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_all(*conn, payload);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 9: Frame violations (protocol.md framing rules)
// ---------------------------------------------------------------------------
static TestResult
test_frame_violations(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 6);
    const int v = variant(rng);

    std::string frame;
    std::string desc;

    switch (v) {
        case 0: { // Line that looks like two JSON objects (no separator)
            frame = "{\"msgId\":\"a\"}{\"msgId\":\"b\"}\n";
            desc = "concatenated JSON objects without separator";
            break;
        }
        case 1: { // JSON object with raw newline inside string
            // JSON spec forbids raw newlines in strings, but we'll try
            // sending one anyway to see if the parser handles it.
            frame = "{\"msgId\":\"line1\nline2\"}\n";
            desc = "raw newline inside JSON string";
            break;
        }
        case 2: { // Just a bare newline (empty frame)
            frame = "\n";
            desc = "bare newline (empty frame)";
            break;
        }
        case 3: { // Frame with only whitespace before LF
            frame = "   \t   \n";
            desc = "whitespace-only frame";
            break;
        }
        case 4: { // Binary data that happens to include LF inside
            std::string data = rand_bytes(rand_int(10, 500));
            // Ensure it contains at least one 0x0A byte.
            if (data.find('\n') == std::string::npos)
                data[data.size() / 2] = '\n';
            frame = data;
            desc = "binary data with embedded LF";
            break;
        }
        case 5: { // JSON terminated by CRLF where CR is part of the value
            // The node strips trailing CR -- test if that corrupts a value
            // that legitimately ends in \r.
            frame = "{\"msgId\":\"ends-in-\\r\"}\r\n";
            desc = "CR before LF where value ends in \\r escape";
            break;
        }
        case 6: { // Extremely long single token
            std::string long_token = rand_alphanum(rand_int(50000, 200000));
            frame = "{\"msgId\":\"" + long_token + "\"}\n";
            desc = "very long token in JSON (" +
                   std::to_string(long_token.size()) + " chars)";
            break;
        }
    }

    TestResult r;
    r.category = "frame_violations";
    r.description = desc;
    r.data_sent = escape_for_display(frame);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_all(*conn, frame);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 10: Malformed base64 encodings
// ---------------------------------------------------------------------------
static TestResult
test_malformed_base64(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 11);
    const int v = variant(rng);

    const std::string now = std::to_string(dqvn::now());

    std::vector<uint8_t> raw_nonce(16);
    std::vector<uint8_t> raw_payload(16);
    std::vector<uint8_t> raw_sig(32);
    for (std::size_t i = 0; i < raw_nonce.size(); ++i)
        raw_nonce[i] = rand_byte();
    for (std::size_t i = 0; i < raw_payload.size(); ++i)
        raw_payload[i] = rand_byte();
    for (std::size_t i = 0; i < raw_sig.size(); ++i)
        raw_sig[i] = rand_byte();

    const std::string b64_nonce_std   = dqvn::Base64::encode_std_padded(raw_nonce);
    const std::string b64_nonce_url   = dqvn::Base64::encode_urlsafe(raw_nonce);
    const std::string b64_payload_std = dqvn::Base64::encode_std_padded(raw_payload);
    const std::string b64_payload_url = dqvn::Base64::encode_urlsafe(raw_payload);
    const std::string b64_sig_std     = dqvn::Base64::encode_std_padded(raw_sig);
    const std::string b64_sig_url     = dqvn::Base64::encode_urlsafe(raw_sig);
    const std::string base_id         = "fz-" + rand_alphanum(8);

    std::string frame;
    std::string desc;

    switch (v) {
        case 0: { // URL-safe vs standard
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_url + "\","
                    "\"payload\":\"" + b64_payload_url + "\","
                    "\"signature\":\"" + b64_sig_std + "\"}";
            desc = "URL-safe base64 for payload/nonce (expects standard)";
            break;
        }
        case 1: { // Extra ==== padding on payload
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + b64_payload_std + "===\""
                    ",\"signature\":\"" + b64_sig_std + "\"}";
            desc = "extra === padding on payload base64";
            break;
        }
        case 2: { // Missing == padding on payload
            std::string short_payload = b64_payload_std;
            if (short_payload.size() >= 2
                && short_payload.substr(short_payload.size() - 2) == "==")
                short_payload = short_payload.substr(0, short_payload.size() - 2);
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + short_payload + "\","
                    "\"signature\":\"" + b64_sig_std + "\"}";
            desc = "missing == padding on payload base64";
            break;
        }
        case 3: { // Whitespace embedded in base64 payload
            std::string spaced = b64_payload_std;
            spaced.insert(spaced.size() / 2, "\n\t ");
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + spaced + "\","
                    "\"signature\":\"" + b64_sig_std + "\"}";
            desc = "newlines and spaces embedded in payload base64";
            break;
        }
        case 4: { // Invalid base64 chars in signature
            std::string bad_sig = b64_sig_std;
            if (bad_sig.size() > 4)
                bad_sig.replace(bad_sig.size() / 2, 4, "!@#$");
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + b64_payload_std + "\","
                    "\"signature\":\"" + bad_sig + "\"}";
            desc = "invalid base64 chars (!@#$) in signature field";
            break;
        }
        case 5: { // Nonce with URL-unsafe characters (+/)
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + b64_payload_url + "\","
                    "\"signature\":\"" + b64_sig_url + "\"}";
            desc = "nonce with +/ chars (standard base64 vs URL-safe)";
            break;
        }
        case 6: { // Truncated base64 payload
            std::string trunc = b64_payload_std;
            if (trunc.size() > 4)
                trunc = trunc.substr(0, trunc.size() - 4);
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + trunc + "\","
                    "\"signature\":\"" + b64_sig_std + "\"}";
            desc = "truncated base64 payload (last 4 chars removed)";
            break;
        }
        case 7: { // Padding in wrong position (mid-string '=')
            std::string mispad = b64_payload_std;
            if (mispad.size() > 8) {
                mispad.insert(mispad.size() / 2, "=");
            }
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + mispad + "\","
                    "\"signature\":\"" + b64_sig_std + "\"}";
            desc = "base64 padding char '=' in middle of payload";
            break;
        }
        case 8: { // Empty base64 vs base64-of-empty in signature
            std::string sig_val = (rand_int(0, 1))
                ? ""
                : "e30=";
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + b64_payload_std + "\","
                    "\"signature\":\"" + sig_val + "\"}";
            desc = "empty base64 vs e30= (base64-of-empty) for signature";
            break;
        }
        case 9: { // Very short base64 (1-3 chars) for payload
            std::string short_b64 = rand_base64(rand_int(1, 3));
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + short_b64 + "\","
                    "\"signature\":\"" + b64_sig_std + "\"}";
            desc = "very short base64 (" + std::to_string(short_b64.size())
                   + " chars) for payload";
            break;
        }
        case 10: { // Mixed padding: URL-safe payload, standard nonce
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce_std + "\","
                    "\"payload\":\"" + b64_payload_url + "\","
                    "\"signature\":\"" + b64_sig_url + "\"}";
            desc = "mixed padding: standard nonce, URL-safe payload/sig";
            break;
        }
        case 11: { // Base64 with only padding chars
            std::string pad_only = "====";
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + pad_only + "\","
                    "\"payload\":\"" + pad_only + "\","
                    "\"signature\":\"" + pad_only + "\"}";
            desc = "base64 fields contain only padding chars ====";
            break;
        }
    }

    TestResult r;
    r.category = "malformed_base64";
    r.description = desc;
    r.data_sent = escape_for_display(frame);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_line(*conn, frame);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 11: UTF-8 encoding edge cases
// ---------------------------------------------------------------------------
static TestResult
test_utf8_encoding(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 9);
    const int v = variant(rng);

    std::string frame;
    std::string desc;

    switch (v) {
        case 0: { // Lone UTF-8 surrogate in msgId
            frame = "{\"msgId\":\"\xED\xA0\x80\","
                    "\"msgType\":\"nodeHello_v1\"}";
            desc = "lone UTF-8 surrogate (U+D800) in msgId";
            break;
        }
        case 1: { // Overlong 2-byte encoding of ASCII NUL
            frame = "{\"msgId\":\"\xC0\x80\","
                    "\"msgType\":\"nodeHello_v1\"}";
            desc = "overlong 2-byte encoding of NUL in msgId";
            break;
        }
        case 2: { // Overlong 3-byte encoding of ASCII NUL
            frame = "{\"msgId\":\"\xE0\x80\x80\","
                    "\"msgType\":\"nodeHello_v1\"}";
            desc = "overlong 3-byte encoding of NUL in msgId";
            break;
        }
        case 3: { // Truncated multi-byte (no continuation)
            frame = "{\"msgId\":\"\xC0\","
                    "\"msgType\":\"nodeHello_v1\"}";
            desc = "truncated multi-byte start (0xC0 without continuation)";
            break;
        }
        case 4: { // Invalid continuation byte without start
            frame = "{\"msgId\":\"\x80\xBF\","
                    "\"msgType\":\"nodeHello_v1\"}";
            desc = "lone continuation bytes without start byte";
            break;
        }
        case 5: { // UTF-8 BOM at start of msgId
            frame = "{\"msgId\":\"\xEF\xBB\xBF" "msgId-value\","
                    "\"msgType\":\"nodeHello_v1\"}";
            desc = "UTF-8 BOM at start of msgId string";
            break;
        }
        case 6: { // 0xFE / 0xFF invalid start bytes
            frame = "{\"msgId\":\"\xFE\xFF" "invalid\","
                    "\"msgType\":\"nodeHello_v1\"}";
            desc = "invalid UTF-8 start bytes 0xFE 0xFF in msgId";
            break;
        }
        case 7: { // UTF-16BE BOM in string
            frame = "{\"msgId\":\"\xFE\xFF\x00\x61\","
                    "\"msgType\":\"nodeHello_v1\"}";
            desc = "UTF-16BE BOM in string (misidentified encoding)";
            break;
        }
        case 8: { // Mixed valid and invalid UTF-8 sequences
            frame = "{\"msgId\":\"valid-\xC0\x80" "-invalid-\xFE\xFF" "-end\","
                    "\"msgType\":\"nodeHello_v1\"}";
            desc = "mixed valid and invalid UTF-8 sequences";
            break;
        }
        case 9: { // Maximal invalid sequences (repeating start bytes)
            std::string raw;
            raw.reserve(128);
            raw += "{\"msgId\":\"";
            for (int i = 0; i < 32; ++i)
                raw += static_cast<char>(0xC0 + i);
            raw += "\",\"msgType\":\"nodeHello_v1\"}";
            frame = raw;
            desc = "all 0xC0-0xDF start bytes as invalid sequences";
            break;
        }
    }

    TestResult r;
    r.category = "utf8_encoding";
    r.description = desc;
    r.data_sent = escape_for_display(frame);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_line(*conn, frame);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 12: Field mutation from a valid NodeHello
// ---------------------------------------------------------------------------
static TestResult
test_field_mutation(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 9);
    const int v = variant(rng);

    const std::string now = std::to_string(dqvn::now());

    std::vector<uint8_t> raw_nonce(16);
    std::vector<uint8_t> raw_sig(32);
    for (std::size_t i = 0; i < raw_nonce.size(); ++i)
        raw_nonce[i] = rand_byte();
    for (std::size_t i = 0; i < raw_sig.size(); ++i)
        raw_sig[i] = rand_byte();

    const std::string b64_nonce = dqvn::Base64::encode_urlsafe(raw_nonce);
    const std::string b64_sig   = dqvn::Base64::encode_urlsafe(raw_sig);
    const std::string b64_empty = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(0));
    const std::string base_id   = "fz-" + rand_alphanum(8);

    std::string frame;
    std::string desc;

    switch (v) {
        case 0: { // Swap msgType and dest values
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"*\","
                    "\"src\":\"" + base_id + "\","
                    "\"dest\":\"nodeHello_v1\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce + "\","
                    "\"payload\":\"" + b64_empty + "\","
                    "\"signature\":\"" + b64_sig + "\"}";
            desc = "msgType value swapped with dest";
            break;
        }
        case 1: { // Nest issuedAt inside an object
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":{\"nested\":" + now + "},\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce + "\","
                    "\"payload\":\"" + b64_empty + "\","
                    "\"signature\":\"" + b64_sig + "\"}";
            desc = "issuedAt wrapped in nested object";
            break;
        }
        case 2: { // Array as ttl value
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":[10,20,30],"
                    "\"nonce\":\"" + b64_nonce + "\","
                    "\"payload\":\"" + b64_empty + "\","
                    "\"signature\":\"" + b64_sig + "\"}";
            desc = "array sent as ttl value";
            break;
        }
        case 3: { // Duplicate msgId with different values
            frame = "{\"msgId\":\"" + base_id + "-first\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"msgId\":\"" + base_id + "-second\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce + "\","
                    "\"payload\":\"" + b64_empty + "\","
                    "\"signature\":\"" + b64_sig + "\"}";
            desc = "duplicate msgId fields with different values";
            break;
        }
        case 4: { // Remove msgId entirely
            frame = "{\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce + "\","
                    "\"payload\":\"" + b64_empty + "\","
                    "\"signature\":\"" + b64_sig + "\"}";
            desc = "msgId field removed entirely";
            break;
        }
        case 5: { // payload as empty object
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce + "\","
                    "\"payload\":{},\"signature\":\"" + b64_sig + "\"}";
            desc = "payload field as empty object {}";
            break;
        }
        case 6: { // nonce as a number
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":12345,"
                    "\"payload\":\"" + b64_empty + "\","
                    "\"signature\":\"" + b64_sig + "\"}";
            desc = "nonce replaced with a number";
            break;
        }
        case 7: { // payload as JSON null
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce + "\","
                    "\"payload\":null,\"signature\":\"" + b64_sig + "\"}";
            desc = "payload field set to JSON null";
            break;
        }
        case 8: { // Remove signature field
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce + "\","
                    "\"payload\":\"" + b64_empty + "\"}";
            desc = "signature field removed entirely";
            break;
        }
        case 9: { // Add unknown deeply-nested field
            frame = "{\"msgId\":\"" + base_id + "\","
                    "\"msgType\":\"nodeHello_v1\","
                    "\"src\":\"" + base_id + "\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + b64_nonce + "\","
                    "\"payload\":\"" + b64_empty + "\","
                    "\"signature\":\"" + b64_sig + "\","
                    "\"extra\":{\"nested\":{\"deeply\":"
                    "{\"field\":\"value\"}}}}";
            desc = "unknown deeply-nested extra field";
            break;
        }
    }

    TestResult r;
    r.category = "field_mutation";
    r.description = desc;
    r.data_sent = escape_for_display(frame);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_line(*conn, frame);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 13: NodeHello field type confusion
//
// Start from a valid nodeHello_v1 frame (all optional header fields and all
// optional payload fields present), then pick one field at random -- header
// or payload -- and give it a different value of a different JSON type.
// Examples: ttl = "somestring", comment = 80085.
// ---------------------------------------------------------------------------

enum NodeHelloFieldKind : int {
    NH_HEADER       = 0,  // field in the message header
    NH_PAYLOAD      = 1,  // field in the base64-encoded payload object
    NH_PAYLOAD_SLOT = 2,  // the header "payload" field itself
};

struct NodeHelloField {
    std::string name;
    std::string value;    // valid JSON literal
    int kind;
};

// Classify a JSON literal by its first character: s)tring, d)ecimal number,
// o)bject, a)rray, l)iteral (null/true/false).
static char
json_value_type(const std::string& literal)
{
    if (literal.empty())
        return 'l';
    switch (literal[0]) {
        case '"': return 's';
        case '{': return 'o';
        case '[': return 'a';
        case 't':
        case 'f':
        case 'n': return 'l';
        default:  return 'd';
    }
}

// Produce a JSON literal whose type differs from `valid_literal`'s type.
static std::string
mutate_to_different_type(const std::string& valid_literal)
{
    const char valid_type = json_value_type(valid_literal);

    std::vector<char> choices;
    for (char t : {'s', 'd', 'o', 'a', 'l'}) {
        if (t != valid_type)
            choices.push_back(t);
    }

    switch (rand_pick(choices)) {
        case 's':
            return "\"" + rand_alphanum(rand_int(1, 20)) + "\"";
        case 'd':
            return std::to_string(rand_int(-100000, 100000));
        case 'o':
            return "{\"wrong\":\"type\"}";
        case 'a':
            return "[" + std::to_string(rand_int(0, 99)) + ",true,null]";
        default:
            return rand_pick<std::string>({"null", "true", "false"});
    }
}

// Assemble the frame.  The NH_PAYLOAD fields are serialized into the payload
// object and base64 encoded into the header "payload" field -- unless that
// field itself was the one mutated to a non-string type.
static std::string
build_node_hello_frame(const std::vector<NodeHelloField>& fields,
                       bool payload_slot_mutated)
{
    std::string payload_json = "{";
    bool first = true;
    for (const auto& f : fields) {
        if (f.kind != NH_PAYLOAD)
            continue;
        if (!first)
            payload_json += ",";
        first = false;
        payload_json += "\"" + f.name + "\":" + f.value;
    }
    payload_json += "}";

    const std::string payload_b64 = dqvn::Base64::encode_std_padded(
        std::vector<uint8_t>(payload_json.begin(), payload_json.end()));

    std::string frame = "{";
    first = true;
    for (const auto& f : fields) {
        if (f.kind == NH_PAYLOAD)
            continue;
        if (!first)
            frame += ",";
        first = false;
        frame += "\"" + f.name + "\":";
        if (f.kind == NH_PAYLOAD_SLOT && !payload_slot_mutated)
            frame += "\"" + payload_b64 + "\"";
        else
            frame += f.value;
    }
    frame += "}";
    return frame;
}

static TestResult
test_node_hello_type_mutation(const ParsedTarget& target)
{
    const std::string now = std::to_string(dqvn::now());
    const std::string expires_at = std::to_string(dqvn::now() + 3600);
    const std::string node_id = "N_fznode" + rand_alphanum(8);

    std::vector<uint8_t> raw_nonce(16);
    for (std::size_t i = 0; i < raw_nonce.size(); ++i)
        raw_nonce[i] = rand_byte();
    std::vector<uint8_t> raw_sig(32);
    for (std::size_t i = 0; i < raw_sig.size(); ++i)
        raw_sig[i] = rand_byte();

    const std::string b64_nonce = dqvn::Base64::encode_std_padded(raw_nonce);
    const std::string b64_sig   = dqvn::Base64::encode_std_padded(raw_sig);

    // PEM text; the newlines are escaped in the JSON string.
    const std::string pem =
        "-----BEGIN PUBLIC KEY-----\\n"
        "MCowBQYDK2VwAyEAgm7f1Xf3gZc9w1WpKQ2mV0k7dJq4cR8yLb5nHs6tUvA=\\n"
        "-----END PUBLIC KEY-----\\n";

    // A well-formed wire fingerprint, so the type-mutation table below has a
    // valid value for the field to compare against.
    const std::string fp =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(32, 0x11));

    // networkParams from protocol.md, all fields present.
    const std::string network_params =
        "{\"name\":\"test\","
        "\"defaultNodePort\":16230,"
        "\"peerDiscoveryDNS\":\"seeds-test.dqvn.org\","
        "\"fallbackSeeds\":[ \"159.203.162.152:16230\" ],"
        "\"irc\":{\"server\":\"irc.geekshed.net\",\"serverPort\":6667,"
        "\"channel\":\"#dqvn-peers-test\",\"nickNodePrefix\":\"dq__\","
        "\"nickClientPrefix\":\"dq_\"},"
        "\"bucketSize_min\":5,"
        "\"numBuckets\":3,"
        "\"hashProfiles\":["
        "{\"first_year\":0,\"last_year\":2026,\"algorithm\":\"argon2id\","
        "\"params\":{\"version\":\"1.3\",\"iterations\":2,\"memory_mib\":512,"
        "\"parallelism\":4,\"salt\":\"SALT_LTE_2026_OsF28YVFuHHpraRI\"}},"
        "{\"first_year\":2027,\"last_year\":2027,\"algorithm\":\"argon2id\","
        "\"params\":{\"version\":\"1.3\",\"iterations\":3,\"memory_mib\":512,"
        "\"parallelism\":4,\"salt\":\"SALT_EQ_2027_oc1TA4DMVWazMjFV\"}}"
        "]}";

    // Header fields in wire order, then the payload fields.  "payload" is a
    // placeholder: its value is filled in from the payload object below.
    std::vector<NodeHelloField> fields = {
        { "msgId",         "\"f-" + rand_alphanum(12) + "\"", NH_HEADER },
        { "msgType",       "\"nodeHello_v1\"",                NH_HEADER },
        { "src",           "\"" + node_id + "\"",             NH_HEADER },
        { "dest",          "\"*\"",                           NH_HEADER },
        { "sourceRoute",   "[ \"node-a\", \"node-b\" ]",      NH_HEADER },
        { "seenBy",        "[ \"node-c\", \"node-d\" ]",      NH_HEADER },
        { "issuedAt",      now,                               NH_HEADER },
        { "expiresAt",     expires_at,                        NH_HEADER },
        { "ttl",           "10",                              NH_HEADER },
        { "nonce",         "\"" + b64_nonce + "\"",           NH_HEADER },
        { "payload",       "",                                NH_PAYLOAD_SLOT },
        { "signature",     "\"" + b64_sig + "\"",             NH_HEADER },
        { "id",            "\"" + node_id + "\"",             NH_PAYLOAD },
        { "userAgent",     "\"dqvn-node v0.0.1\"",            NH_PAYLOAD },
        { "comment",       "\"Welcome to DQVN node\"",        NH_PAYLOAD },
        { "listeningOn",   "[ \"127.0.0.1:16230\" ]",         NH_PAYLOAD },
        { "publicKey",     "\"" + pem + "\"",                 NH_PAYLOAD },
        { "publicKeyFingerprint", "\"" + fp + "\"",           NH_PAYLOAD },
        { "networkParams", network_params,                    NH_PAYLOAD },
    };

    // Pick one field and replace its value with a different type.
    std::uniform_int_distribution<std::size_t> idx_dist(0, fields.size() - 1);
    const std::size_t idx = idx_dist(rng);

    const bool payload_slot_mutated = (fields[idx].kind == NH_PAYLOAD_SLOT);
    const char valid_type = json_value_type(fields[idx].value);
    fields[idx].value = mutate_to_different_type(fields[idx].value);

    const std::string frame = build_node_hello_frame(fields,
                                                     payload_slot_mutated);

    const std::string where = fields[idx].kind == NH_PAYLOAD ? "payload"
                                                             : "header";
    std::string desc = "nodeHello_v1 " + where + " field \"" +
                       fields[idx].name + "\" type " + valid_type +
                       " -> " + fields[idx].value;

    TestResult r;
    r.category = "nodehello_type_mutation";
    r.description = desc;
    r.data_sent = escape_for_display(frame);

    Connection conn;
    try {
        conn = tcp_connect(target);
        consume_node_hello(*conn);
        dqvn_test::sleep_ms(100);
        send_line(*conn, frame);
        std::string resp = drain_all(*conn, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 14: Hello content mutation (valid hello, one mutated payload value)
// ---------------------------------------------------------------------------

enum HelloExpectKind : int {
    HE_SILENT = 0,   // refused with no frame at all; connection not usable
    HE_ERROR  = 1,   // error_v1 with one of the listed codes, goodbye, closed
    HE_ACCEPT = 2    // accepted; a signed ping is answered with a pong
};

struct HelloMutationCase {
    const char* name;
    const char* msg_type;   // "" = node or client hello, chosen at random
    HelloExpectKind expect;
    int code1;              // expected errorNum, or -1
    int code2;              // second acceptable errorNum, or -1
    const char* dest = nullptr;   // header dest override; nullptr keeps "*"
};

// Expectations follow protocol.md and the decisions recorded for tasks 1-4: a
// hello the listener refuses is closed without an error_v1 or goodbye_v1.  The
// one exception is a well-formed networkParams object whose values differ from
// the node's network, which protocol.md ("Node Hello") reports with
// ERR_NETWORK_MISMATCH (200) before closing.  A case whose code is not yet
// decided accepts either candidate, so the fuzzer asserts refusal without
// pinning a design that is still open.
static const HelloMutationCase kHelloMutations[] = {
    { "publicKey empty",                 "", HE_SILENT, -1, -1 },
    { "publicKey whitespace",            "", HE_SILENT, -1, -1 },
    { "publicKey \"x\"",                 "", HE_SILENT, -1, -1 },
    { "publicKey random printable",      "", HE_SILENT, -1, -1 },
    { "publicKey corrupted PEM body",    "", HE_SILENT, -1, -1 },
    { "publicKey valid Ed25519, other key", "", HE_SILENT, -1, -1 },
    { "publicKey valid RSA SPKI PEM",    "", HE_SILENT, -1, -1 },
    { "id missing prefix",               "", HE_SILENT, -1, -1 },
    { "id empty body",                   "", HE_SILENT, -1, -1 },
    { "id 40 alnum body",                "", HE_SILENT, -1, -1 },
    { "id hyphen in body",               "", HE_SILENT, -1, -1 },
    { "id underscore in body",           "", HE_SILENT, -1, -1 },
    { "id embedded NUL",                 "", HE_SILENT, -1, -1 },
    { "id 10000 chars",                  "", HE_SILENT, -1, -1 },
    { "node id in clientHello",          "clientHello_v1", HE_SILENT, -1, -1 },
    { "client id in nodeHello",          "nodeHello_v1",   HE_SILENT, -1, -1 },
    { "publicKey absent",                "", HE_SILENT, -1, -1 },
    { "publicKey null",                  "", HE_SILENT, -1, -1 },
    { "publicKey number",                "", HE_SILENT, -1, -1 },
    { "publicKey array",                 "", HE_SILENT, -1, -1 },
    { "publicKey object",                "", HE_SILENT, -1, -1 },
    // A networkParams object that is missing or not an object is a payload the
    // protocol does not define, so it is refused like any other bad payload: the
    // listening node closes in silence (ERR_PAYLOAD_INVALID is the code the
    // dialer would report).  Only a well-formed object whose values differ from
    // the node's network draws the 200-and-goodbye path below.
    { "networkParams absent",            "nodeHello_v1", HE_SILENT, -1, -1 },
    { "networkParams null",              "nodeHello_v1", HE_SILENT, -1, -1 },
    { "networkParams empty object",      "nodeHello_v1", HE_SILENT, -1, -1 },
    { "networkParams string",            "nodeHello_v1", HE_SILENT, -1, -1 },
    { "networkParams incompatible name", "nodeHello_v1", HE_ERROR, 200, -1 },
    { "networkParams bucketSize_min",    "nodeHello_v1", HE_ERROR, 200, -1 },
    { "networkParams numBuckets",        "nodeHello_v1", HE_ERROR, 200, -1 },
    { "hashProfile algorithm",           "nodeHello_v1", HE_ERROR, 200, -1 },
    { "hashProfile version",             "nodeHello_v1", HE_ERROR, 200, -1 },
    { "hashProfile iterations",          "nodeHello_v1", HE_ERROR, 200, -1 },
    { "hashProfile memory_mib",          "nodeHello_v1", HE_ERROR, 200, -1 },
    { "hashProfile parallelism",         "nodeHello_v1", HE_ERROR, 200, -1 },
    { "hashProfile salt",                "nodeHello_v1", HE_ERROR, 200, -1 },
    // Year coverage is part of the ratchet, not a detail of a shared range: a
    // QSO's UTC year selects the profile that hashes it, so every year through
    // the current UTC year must be covered identically by both sides, and each
    // side's own set must have no hole.  Narrowing last_year leaves the recent
    // past uncovered, and moving first_year forward leaves the earlier years
    // uncovered; each is ERR_NETWORK_MISMATCH (200).  A future year only one
    // side covers is not a mismatch (it is logged; see protocol.md "Node
    // Hello"), so it has no row here.
    { "hashProfile first_year",          "nodeHello_v1", HE_ERROR, 200, -1 },
    { "hashProfile last_year",           "nodeHello_v1", HE_ERROR, 200, -1 },
    { "networkParams extra nested fields", "nodeHello_v1", HE_ACCEPT, -1, -1 },
    { "listeningOn empty array",         "nodeHello_v1", HE_SILENT, -1, -1 },
    { "listeningOn string",              "nodeHello_v1", HE_SILENT, -1, -1 },
    { "listeningOn non-string entry",    "nodeHello_v1", HE_SILENT, -1, -1 },
    { "listeningOn 5000 entries",        "nodeHello_v1", HE_ACCEPT, -1, -1 },
    { "listeningOn very long address",   "nodeHello_v1", HE_ACCEPT, -1, -1 },
    // A hello whose payload names a key it is not signed by is refused with no
    // response on both dispatch paths: the listener closes in silence on any
    // hello it refuses (protocol.md "Connection sequence"), so neither row
    // expects a code on the wire.
    { "publicKey other Ed25519 key (nodeHello)", "nodeHello_v1", HE_SILENT, -1, -1 },
    { "publicKey other Ed25519 key (clientHello)", "clientHello_v1", HE_SILENT, -1, -1 },
    // dest on a hello: the greeting is the one message a listener may address
    // to the wildcard, because it is sent before the peer's id is known.  A
    // hello that is addressed elsewhere is refused without a response, like any
    // other hello the listener refuses; these two rows draw that contrast.
    { "dest \"*\" (greeting exception)",  "nodeHello_v1", HE_ACCEPT, -1, -1, "*" },
    { "dest names a third party",         "nodeHello_v1", HE_SILENT, -1, -1, "N_thirdparty0001" },
};

static const int kHelloMutationCount =
    static_cast<int>(sizeof(kHelloMutations) / sizeof(kHelloMutations[0]));

// Apply mutation `idx` to `payload`, updating `who.id` when the case mutates
// the identity too (header src and payload id must stay equal, as the node
// requires).
static void
apply_hello_mutation(int idx, Identity& who, nlohmann::json& payload)
{
    const std::string prefix =
        (!who.id.empty() && who.id[0] == 'N') ? "N_" : "C_";

    switch (idx) {
        case 0:
            payload["publicKey"] = "";
            break;
        case 1:
            payload["publicKey"] = "   \t  ";
            break;
        case 2:
            payload["publicKey"] = "x";
            break;
        case 3:
            payload["publicKey"] = rand_printable_ascii(rand_int(1, 64));
            break;
        case 4:
            payload["publicKey"] =
                "-----BEGIN PUBLIC KEY-----\n"
                + rand_alphanum(rand_int(20, 60))
                + "\n-----END PUBLIC KEY-----\n";
            break;
        case 5:
            payload["publicKey"] = other_ed25519_key()->public_key_pem();
            break;
        case 6:
            payload["publicKey"] = rsa_public_key_pem();
            break;
        case 7:
            who.id = who.id.substr(2);
            payload["id"] = who.id;
            break;
        case 8:
            who.id = prefix;
            payload["id"] = who.id;
            break;
        case 9:
            who.id = prefix + rand_alphanum(40);
            payload["id"] = who.id;
            break;
        case 10:
            who.id = prefix + "abc-def";
            payload["id"] = who.id;
            break;
        case 11:
            who.id = prefix + "abc_def";
            payload["id"] = who.id;
            break;
        case 12:
            who.id = prefix + std::string("abc") + '\0' + "def";
            payload["id"] = who.id;
            break;
        case 13:
            who.id = prefix + rand_alphanum(10000);
            payload["id"] = who.id;
            break;
        case 14:
            who.id = "N_" + rand_alphanum(8);
            payload["id"] = who.id;
            break;
        case 15:
            who.id = "C_" + rand_alphanum(8);
            payload["id"] = who.id;
            break;
        case 16:
            payload.erase("publicKey");
            break;
        case 17:
            payload["publicKey"] = nullptr;
            break;
        case 18:
            payload["publicKey"] = rand_int(0, 9999);
            break;
        case 19:
            payload["publicKey"] = nlohmann::json::array({ 1, 2, 3 });
            break;
        case 20:
            payload["publicKey"] = nlohmann::json{ { "x", 1 } };
            break;
        case 21:
            payload.erase("networkParams");
            break;
        case 22:
            payload["networkParams"] = nullptr;
            break;
        case 23:
            payload["networkParams"] = nlohmann::json::object();
            break;
        case 24:
            payload["networkParams"] = "not an object";
            break;
        case 25:
            payload["networkParams"]["name"] = "fuzz-incompatible";
            break;
        case 26:
            payload["networkParams"]["bucketSize_min"] = 7;
            break;
        case 27:
            payload["networkParams"]["numBuckets"] = 9;
            break;
        case 28:
            payload["networkParams"]["hashProfiles"][0]["algorithm"] = "argon2d";
            break;
        case 29:
            payload["networkParams"]["hashProfiles"][0]["params"]["version"] = "1.4";
            break;
        case 30:
            payload["networkParams"]["hashProfiles"][0]["params"]["iterations"] = 9;
            break;
        case 31:
            payload["networkParams"]["hashProfiles"][0]["params"]["memory_mib"] = 64;
            break;
        case 32:
            payload["networkParams"]["hashProfiles"][0]["params"]["parallelism"] = 1;
            break;
        case 33:
            payload["networkParams"]["hashProfiles"][0]["params"]["salt"] = "SALT_OTHER";
            break;
        case 34:
            payload["networkParams"]["hashProfiles"][0]["first_year"] = 2025;
            break;
        case 35:
            payload["networkParams"]["hashProfiles"][0]["last_year"] = 2020;
            break;
        case 36:
            payload["networkParams"]["extra"] =
                nlohmann::json{ { "deeply", { { "nested", { { "field", "value" } } } } } };
            break;
        case 37:
            payload["listeningOn"] = nlohmann::json::array();
            break;
        case 38:
            payload["listeningOn"] = "not an array";
            break;
        case 39:
            payload["listeningOn"] = nlohmann::json::array({ "127.0.0.1:16230", 42 });
            break;
        case 40: {
            nlohmann::json addresses = nlohmann::json::array();
            for (int i = 0; i < 5000; ++i)
                addresses.push_back("10.0." + std::to_string(i / 250)
                                    + "." + std::to_string(i % 250) + ":16230");
            payload["listeningOn"] = addresses;
            break;
        }
        case 41:
            payload["listeningOn"] =
                nlohmann::json::array({ std::string(8000, 'a') + ":16230" });
            break;
        case 42:
        case 43:
            payload["publicKey"] = other_ed25519_key()->public_key_pem();
            break;
    }
}

// The node refuses a hello that fails validation by closing the connection
// without a frame (protocol.md "Connection sequence"), so the check is "no
// frame at all, and a later ping is not answered".
static bool
hello_rejected_silently(FrameStream& stream, const Identity& who,
                        std::string& why)
{
    const std::vector<WireResponse> frames = collect_frames(stream, 800);
    if (!frames.empty()) {
        why = "answered with " + describe_frames(frames);
        return false;
    }
    if (link_answers_ping(stream, who, next_ping_id(), 700, &why)) {
        why = "connection stayed usable after a refused hello";
        return false;
    }
    return true;
}

// The node refuses the hello with an error_v1 carrying one of `codes`,
// followed by a goodbye_v1 that does not ask for an immediate reconnect, then
// closes.
static bool
hello_rejected_with_error(FrameStream& stream, const Identity& who,
                          const std::set<int>& codes, std::string& why)
{
    std::vector<WireResponse> seen;
    const std::optional<WireResponse> err =
        wait_for_type(stream, "error_v1", 1500, &seen);
    if (!err) {
        // Say whether the hello was accepted instead, so the report
        // distinguishes "refused silently" from "not refused at all".
        const bool established = link_answers_ping(stream, who,
                                                   next_ping_id(), 700, &why);
        why = established
            ? "hello was accepted and the connection established"
            : "no error_v1 and not established; observed "
              + describe_frames(seen);
        return false;
    }
    const int num = first_error_num(seen);
    if (codes.count(num) == 0) {
        why = "errorNum " + std::to_string(num)
            + " not in the expected set; observed " + describe_frames(seen);
        return false;
    }
    const std::optional<WireResponse> goodbye =
        wait_for_type(stream, "goodbye_v1", 1000, &seen);
    if (!goodbye) {
        why = "error_v1 without a goodbye_v1; observed " + describe_frames(seen);
        return false;
    }
    bool reconnect = true;
    try {
        reconnect = goodbye->payload.value("shouldReconnect", true);
    } catch (const std::exception&) {
    }
    if (reconnect) {
        why = "goodbye_v1 asked the refused peer to reconnect";
        return false;
    }
    if (link_answers_ping(stream, who, next_ping_id(), 700, &why)) {
        why = "connection stayed usable after a refused hello";
        return false;
    }
    return true;
}

// The node accepts the hello and the connection reaches established state.
static bool
hello_accepted(FrameStream& stream, const Identity& who, std::string& why)
{
    const std::vector<WireResponse> early = collect_frames(stream, 400);
    for (const WireResponse& f : early) {
        if (f.msg_type == "error_v1" || f.msg_type == "goodbye_v1") {
            why = "hello refused; observed " + describe_frames(early);
            return false;
        }
    }
    if (!link_answers_ping(stream, who, next_ping_id(), 1000, &why)) {
        why = "accepted hello did not establish: no pong";
        return false;
    }
    return true;
}

static TestResult
test_hello_content_mutation(const ParsedTarget& target)
{
    const int idx = rand_int(0, kHelloMutationCount - 1);
    const HelloMutationCase& c = kHelloMutations[idx];

    std::string msg_type;
    if (c.msg_type && c.msg_type[0] != '\0')
        msg_type = c.msg_type;
    else
        msg_type = (rand_int(0, 1) != 0) ? "nodeHello_v1" : "clientHello_v1";
    const bool node = msg_type == "nodeHello_v1";

    Identity who = make_identity(node);
    nlohmann::json payload = node
        ? base_node_hello_payload(who.id, who.keypair->public_key_pem())
        : base_client_hello_payload(who.id, who.keypair->public_key_pem());
    apply_hello_mutation(idx, who, payload);
    // c.dest overrides the header dest (the greeting wildcard by default), so a
    // case can exercise the one-hop addressing rule at hello time.
    const std::string dest = (c.dest && c.dest[0] != '\0') ? c.dest : "*";
    const std::string frame = build_hello_frame(msg_type, who, payload, dest);

    TestResult r;
    r.category = "hello_content_mutation";
    r.description = std::string(msg_type) + " " + c.name;
    r.data_sent = escape_for_display(frame);

    Connection conn;
    try {
        conn = tcp_connect(target);
        FrameStream stream(*conn);
        if (!read_node_hello(stream)) {
            r.passed = false;
            r.error_details = "no nodeHello_v1 on connect";
            safe_close(conn);
            return r;
        }
        const std::size_t written = stream.send_line(frame);
        if (written != frame.size() + 1) {
            r.passed = false;
            r.error_details = "short write on hello: " + std::to_string(written)
                              + " of " + std::to_string(frame.size() + 1);
            safe_close(conn);
            return r;
        }

        std::string why;
        bool ok = false;
        switch (c.expect) {
            case HE_SILENT:
                ok = hello_rejected_silently(stream, who, why);
                break;
            case HE_ERROR: {
                std::set<int> codes;
                if (c.code1 >= 0)
                    codes.insert(c.code1);
                if (c.code2 >= 0)
                    codes.insert(c.code2);
                ok = hello_rejected_with_error(stream, who, codes, why);
                break;
            }
            case HE_ACCEPT:
                ok = hello_accepted(stream, who, why);
                break;
        }
        r.passed = ok;
        if (!ok) {
            r.observed = why;
            r.error_details = "expected " + std::string(
                c.expect == HE_SILENT ? "silent close" :
                c.expect == HE_ERROR ? "error+goodbye+close" : "established")
                + ": " + why;
        }
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 15: Hello replay
// ---------------------------------------------------------------------------

static TestResult
test_hello_replay(const ParsedTarget& target)
{
    const bool node = rand_int(0, 1) != 0;
    const bool nonce_variant = rand_int(0, 1) != 0;
    const std::string msg_type = node ? "nodeHello_v1" : "clientHello_v1";
    const Identity who = make_identity(node);

    const std::string hello = make_hello_frame_for(msg_type, who);
    std::string replay = hello;
    if (nonce_variant) {
        // Same nonce, fresh msgId, re-signed: only the nonce identifies it as
        // a replay.
        nlohmann::json hdr = nlohmann::json::parse(hello);
        hdr["msgId"] = msg_type + "_nonce_" + rand_alphanum(12);
        hdr["signature"] = resign_header(hdr, *who.keypair);
        replay = hdr.dump();
    }

    TestResult r;
    r.category = "hello_replay";
    r.description = std::string(node ? "node" : "client")
        + (nonce_variant ? " hello: same nonce, new msgId"
                         : " hello: verbatim replay");
    r.data_sent = escape_for_display(replay);

    Connection a;
    Connection b;
    try {
        a = tcp_connect(target);
        FrameStream a_stream(*a);
        if (!read_node_hello(a_stream)) {
            r.passed = false;
            r.error_details = "no nodeHello_v1 on connection A";
            safe_close(a);
            return r;
        }
        if (a_stream.send_line(hello) != hello.size() + 1) {
            r.passed = false;
            r.error_details = "short write on connection A";
            safe_close(a);
            return r;
        }
        if (!link_answers_ping(a_stream, who, next_ping_id(), 1200)) {
            r.passed = false;
            r.error_details = "first hello did not establish on connection A";
            safe_close(a);
            return r;
        }

        b = tcp_connect(target);
        FrameStream b_stream(*b);
        if (!read_node_hello(b_stream)) {
            r.passed = false;
            r.error_details = "no nodeHello_v1 on connection B";
            safe_close(a);
            safe_close(b);
            return r;
        }
        b_stream.send_line(replay);

        std::string why;
        if (!hello_rejected_silently(b_stream, who, why)) {
            r.passed = false;
            r.observed = why;
            r.error_details = "replay was not refused silently: " + why;
            safe_close(a);
            safe_close(b);
            return r;
        }

        // The genuine connection must survive the replay; a duplicate node
        // resolution would have torn it down.
        if (!link_answers_ping(a_stream, who, next_ping_id(), 1200)) {
            r.passed = false;
            r.error_details = "replayed hello closed the genuine connection";
            safe_close(a);
            safe_close(b);
            return r;
        }
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(a);
    safe_close(b);
    return r;
}

// ---------------------------------------------------------------------------
// Category 16: Established-state policy cases
// ---------------------------------------------------------------------------

enum SessionKind : int {
    SK_CLIENT = 0,
    SK_NODE   = 1
};

// Open a connection, complete the handshake as `who`, and prove the link is
// established with a ping/pong.  `node_id`, when non-null, receives the id the
// node presented in its greeting.  The FrameStream that carried the greeting is
// returned to the caller so any bytes after it are not lost.
static bool
establish_session(const ParsedTarget& target, SessionKind kind,
                  const Identity& who, Connection& conn,
                  std::unique_ptr<FrameStream>& stream,
                  std::string* node_id, std::string& why)
{
    const std::string msg_type =
        kind == SK_NODE ? "nodeHello_v1" : "clientHello_v1";
    try {
        conn = tcp_connect(target);
    } catch (const std::exception& e) {
        why = std::string("connect failed: ") + e.what();
        return false;
    }
    stream = std::make_unique<FrameStream>(*conn);
    const std::optional<WireResponse> greeting = read_node_hello(*stream);
    if (!greeting) {
        why = "no nodeHello_v1 on connect";
        return false;
    }
    // read_node_hello() recorded the greeted id on the stream; hand it back so
    // the caller can address later one-hop messages.
    const std::string greeting_id = stream->node_id();
    if (greeting_id.empty()) {
        why = "nodeHello_v1 carried no id; the greeting could not be parsed";
        return false;
    }
    if (node_id)
        *node_id = greeting_id;

    const std::string hello = make_hello_frame_for(msg_type, who);
    if (stream->send_line(hello) != hello.size() + 1) {
        why = "short write on hello";
        return false;
    }

    const std::vector<WireResponse> early = collect_frames(*stream, 250);
    for (const WireResponse& f : early) {
        if (f.msg_type == "error_v1" || f.msg_type == "goodbye_v1") {
            why = "hello refused; observed " + describe_frames(early);
            return false;
        }
    }
    if (!link_answers_ping(*stream, who, next_ping_id(), 1200, &why)) {
        why = "hello did not establish: no pong";
        return false;
    }
    return true;
}

// Send a frame and assert the node answers no error_v1 or goodbye_v1, keeping
// the link usable.  Used for a received reply that must never be answered with
// an error_v1 (protocol.md "Error"), and for a message that is dropped.
static bool
expect_no_reply_keep_link(FrameStream& stream, const Identity& who,
                          std::string& why)
{
    const std::vector<WireResponse> frames = collect_frames(stream, 900);
    for (const WireResponse& f : frames) {
        if (f.msg_type == "error_v1" || f.msg_type == "goodbye_v1") {
            why = "answered with " + describe_frames(frames);
            return false;
        }
    }
    if (!link_answers_ping(stream, who, next_ping_id(), 900, &why)) {
        why = "link did not answer a ping after the message";
        return false;
    }
    return true;
}

// Send a frame and assert the node answers with an error_v1 whose errorNum is
// one of `codes`, then keeps the link (semantic validation failure on a
// well-formed message, protocol.md / task 6).
static bool
expect_error_keep_link(FrameStream& stream, const Identity& who,
                       const std::set<int>& codes, std::string& why)
{
    std::vector<WireResponse> seen;
    const std::optional<WireResponse> err =
        wait_for_type(stream, "error_v1", 1500, &seen);
    if (!err) {
        why = "no error_v1; observed " + describe_frames(seen);
        return false;
    }
    const int num = first_error_num(seen);
    if (codes.count(num) == 0) {
        why = "errorNum " + std::to_string(num)
            + " not in the expected set; observed " + describe_frames(seen);
        return false;
    }
    if (!link_answers_ping(stream, who, next_ping_id(), 900, &why)) {
        why = "link did not answer a ping after errorNum "
            + std::to_string(num);
        return false;
    }
    return true;
}

// As expect_error_keep_link(), but the error_v1 must also correlate with the
// offending frame: its inResponseTo must echo `msg_id`.  The one-hop
// addressing rule refuses a frame the receiver was not addressed by, and the
// reply still has to name the message it refuses (protocol.md "Error").
static bool
expect_error_keep_link_for(FrameStream& stream, const Identity& who,
                           const std::set<int>& codes,
                           const std::string& msg_id, std::string& why)
{
    std::vector<WireResponse> seen;
    const std::optional<WireResponse> err =
        wait_for_type(stream, "error_v1", 1500, &seen);
    if (!err) {
        why = "no error_v1; observed " + describe_frames(seen);
        return false;
    }
    const int num = first_error_num(seen);
    if (codes.count(num) == 0) {
        why = "errorNum " + std::to_string(num)
            + " not in the expected set; observed " + describe_frames(seen);
        return false;
    }
    std::string correlated;
    try {
        correlated = err->payload.value("inResponseTo", "");
    } catch (const std::exception&) {
        correlated.clear();
    }
    if (correlated != msg_id) {
        why = "error_v1 inResponseTo \"" + correlated
            + "\" does not name the refused frame \"" + msg_id + "\"";
        return false;
    }
    if (!link_answers_ping(stream, who, next_ping_id(), 900, &why)) {
        why = "link did not answer a ping after errorNum "
            + std::to_string(num);
        return false;
    }
    return true;
}

// Send a frame and assert the node answers with an error_v1 whose errorNum is
// one of `codes`, then a goodbye_v1, then closes.  `should_reconnect` is the
// flag the goodbye must carry: a framing violation (ERR_BAD_FRAME) is not the
// peer's to fix and does not invite a reconnect, while the other decode codes
// (unknown type, bad base64, a mistyped header field, and so on) are, so the
// goodbye asks the peer to dial again (protocol.md "Established connection
// errors").
static bool
expect_error_then_close(FrameStream& stream, const Identity& who,
                        const std::set<int>& codes, bool should_reconnect,
                        std::string& why)
{
    std::vector<WireResponse> seen;
    const std::optional<WireResponse> err =
        wait_for_type(stream, "error_v1", 2000, &seen);
    if (!err) {
        why = "no error_v1; observed " + describe_frames(seen);
        return false;
    }
    const int num = first_error_num(seen);
    if (codes.count(num) == 0) {
        why = "errorNum " + std::to_string(num)
            + " not in the expected set; observed " + describe_frames(seen);
        return false;
    }
    const std::optional<WireResponse> goodbye =
        wait_for_type(stream, "goodbye_v1", 1000, &seen);
    if (!goodbye) {
        why = "error_v1 without a goodbye_v1; observed " + describe_frames(seen);
        return false;
    }
    bool reconnect = !should_reconnect;
    try {
        reconnect = goodbye->payload.value("shouldReconnect", true);
    } catch (const std::exception&) {
    }
    if (reconnect != should_reconnect) {
        why = "goodbye_v1 shouldReconnect="
            + std::string(reconnect ? "true" : "false") + ", expected "
            + std::string(should_reconnect ? "true" : "false");
        return false;
    }
    if (link_answers_ping(stream, who, next_ping_id(), 700, &why)) {
        why = "connection stayed usable after a framing violation";
        return false;
    }
    return true;
}

// Send a frame and assert the node answers no error_v1 at all (an error_v1 is
// itself a reply and is never answered with one, protocol.md "Established
// connection errors"), but a goodbye_v1 carrying `should_reconnect`, then
// closes.  This is the shared "the peer is not who it claims to be" and
// "unexpected pong" shape: the failure ends the connection, but replying to an
// error with an error is what the rule forbids.
static bool
expect_goodbye_only_close(FrameStream& stream, const Identity& who,
                          bool should_reconnect, std::string& why)
{
    std::vector<WireResponse> seen;
    const std::optional<WireResponse> goodbye =
        wait_for_type(stream, "goodbye_v1", 1500, &seen);
    if (first_error_num(seen) >= 0) {
        why = "answered with " + describe_frames(seen);
        return false;
    }
    if (!goodbye) {
        why = "no goodbye_v1; observed " + describe_frames(seen);
        return false;
    }
    bool reconnect = !should_reconnect;
    try {
        reconnect = goodbye->payload.value("shouldReconnect", true);
    } catch (const std::exception&) {
    }
    if (reconnect != should_reconnect) {
        why = "goodbye_v1 shouldReconnect="
            + std::string(reconnect ? "true" : "false") + ", expected "
            + std::string(should_reconnect ? "true" : "false");
        return false;
    }
    if (link_answers_ping(stream, who, next_ping_id(), 700, &why)) {
        why = "connection stayed usable after the failure";
        return false;
    }
    return true;
}

// Replace a header field of a serialized frame and re-sign it.  `frame` is
// without a trailing LF.  Used to make the named field the only defect: the
// signature still covers the frame that travels.
static std::string
frame_with_header_field(const std::string& frame, const std::string& field,
                        const nlohmann::json& value,
                        const dqvn::crypto::Ed25519KeyPair& kp)
{
    nlohmann::json hdr = nlohmann::json::parse(frame);
    hdr[field] = value;
    hdr["signature"] = resign_header(hdr, kp);
    return hdr.dump();
}

// Replace several header fields at once and re-sign.  A value of JSON null is
// written as an explicit null, which is how the source-route cases exercise a
// field that is present but null; sourceRoute itself is not signed, but dest
// and the other routing fields are, so re-signing keeps the frame valid apart
// from the rule under test.
static std::string
frame_with_header_fields(const std::string& frame,
                         const nlohmann::json& overrides,
                         const dqvn::crypto::Ed25519KeyPair& kp)
{
    nlohmann::json hdr = nlohmann::json::parse(frame);
    for (auto it = overrides.begin(); it != overrides.end(); ++it)
        hdr[it.key()] = it.value();
    hdr["signature"] = resign_header(hdr, kp);
    return hdr.dump();
}

// Set a nonce that is not the canonical 16 random bytes, and re-sign, so the
// nonce is the only defect in an otherwise valid message.
static std::string
frame_with_nonce(const std::string& frame, const std::string& nonce,
                 const dqvn::crypto::Ed25519KeyPair& kp)
{
    return frame_with_header_field(frame, "nonce", nonce, kp);
}

// A signed error_v1 from `who`, addressed to `dest`, with `overrides` applied
// to the header and the frame re-signed.  error_v1 is the source-routed type,
// so this is the builder the source-route cases share: dest, sourceRoute and
// ttl together decide which route rule fires.
static std::string
make_source_routed_error(const Identity& who, const std::string& dest,
                         const nlohmann::json& overrides)
{
    nlohmann::json p;
    p["origin"] = who.id;
    p["inResponseTo"] = "fuzz_" + rand_alphanum(10);
    p["errorNum"] = 28;
    p["errorMsg"] = "fuzz";
    const std::string base = build_established_frame("error_v1", who, dest, p);
    return frame_with_header_fields(base, overrides, *who.keypair);
}

// Send a frame the node is expected to accept and assert the ping it carries is
// answered with a pong, then the link still works.  Used where a frame that
// looks malformed to a naive reader is in fact valid (a nonce whose base64
// spelling carries whitespace, task 15): the assertion is that it is accepted,
// not merely that no error came back.
static bool
expect_pong_keep_link(FrameStream& stream, const Identity& who,
                      uint64_t ping_id, std::string& why)
{
    std::vector<WireResponse> seen;
    const std::optional<WireResponse> pong =
        wait_for_type(stream, "pong_v1", 1500, &seen);
    if (first_error_num(seen) >= 0) {
        why = "answered with " + describe_frames(seen);
        return false;
    }
    bool matched = false;
    try {
        matched = pong && pong->payload.is_object()
            && pong->payload.value("id", (uint64_t)0) == ping_id;
    } catch (const std::exception&) {
        matched = false;
    }
    if (!matched) {
        why = "ping was not answered with a pong; observed "
            + describe_frames(seen);
        return false;
    }
    if (!link_answers_ping(stream, who, next_ping_id(), 900, &why))
        return false;
    return true;
}

// The number of established-state policy variants below.  Kept as one constant
// so the draw, and any future extension, cannot drift from the switch arms.
static const int kEstablishedVariantCount = 31;

static TestResult
test_established_policy(const ParsedTarget& target)
{
    const int variant = rand_int(0, kEstablishedVariantCount - 1);

    // Some cases are only meaningful on a client-to-node link; every other
    // case chooses a role at random so both dispatch paths are covered.
    SessionKind kind = (variant == 2 || variant == 16)
        ? SK_CLIENT
        : (rand_int(0, 1) != 0 ? SK_NODE : SK_CLIENT);
    const Identity& who =
        kind == SK_NODE ? stable_node_identity() : stable_client_identity();

    const std::string err_msg_id = "fuzz_" + rand_alphanum(12);

    TestResult r;
    r.category = "established_policy";

    Connection conn;
    std::unique_ptr<FrameStream> stream;
    std::string node_id;
    std::string why;

    try {
        if (!establish_session(target, kind, who, conn, stream, &node_id, why)) {
            r.passed = false;
            r.error_details = "could not establish: " + why;
            safe_close(conn);
            return r;
        }
        why.clear();

        bool ok = false;
        std::string sent;
        switch (variant) {
            case 0: { // Empty frame: LF and CRLF
                const bool crlf = rand_int(0, 1) != 0;
                if (crlf) {
                    sent = "\\r\\n";
                    stream->send_all("\r\n");
                } else {
                    sent = "\\n";
                    stream->send_line("");
                }
                r.description = "empty frame (" + sent + ")";
                ok = expect_error_then_close(*stream, who, { 3, 7 }, false, why);
                break;
            }
            case 1: { // error_v1 with a corrupted signature: no error_v1 reply
                nlohmann::json p;
                p["origin"] = who.id;
                p["inResponseTo"] = err_msg_id;
                p["errorNum"] = 28;
                p["errorMsg"] = "fuzz";
                std::string frame = build_established_frame(
                    "error_v1", who, node_id, p);
                nlohmann::json hdr = nlohmann::json::parse(frame);
                hdr["signature"] = dqvn::Base64::encode_urlsafe(
                    std::vector<uint8_t>(64, 0x5A));
                sent = hdr.dump();
                stream->send_line(sent);
                r.description = "error_v1 with corrupted signature";
                // The frame parses, so the "never answer a reply" rule
                // applies: no error_v1 comes back.  The bad signature still
                // means the peer is not who it claims to be, so the link ends
                // with a goodbye that does not invite a reconnect (task 7).
                ok = expect_goodbye_only_close(*stream, who, false, why);
                break;
            }
            case 2: { // error_v1 whose src is not the peer: no error_v1 reply
                Identity other = make_identity(false);
                nlohmann::json p;
                p["origin"] = other.id;
                p["inResponseTo"] = err_msg_id;
                p["errorNum"] = 28;
                p["errorMsg"] = "fuzz";
                std::string frame = build_established_frame(
                    "error_v1", other, node_id, p);
                nlohmann::json hdr = nlohmann::json::parse(frame);
                // seenBy is unsigned; name the relaying peer last so a
                // node-to-node link would accept the frame as relayed.
                hdr["seenBy"] = nlohmann::json::array({ other.id, who.id });
                sent = hdr.dump();
                stream->send_line(sent);
                r.description = "error_v1 whose src is not the peer";
                ok = expect_goodbye_only_close(*stream, who, false, why);
                break;
            }
            case 3: { // Unexpected pong id
                nlohmann::json p;
                p["id"] = rand_int(1000000, 9999999);
                sent = build_established_frame("pong_v1", who, node_id, p);
                stream->send_line(sent);
                r.description = "pong_v1 with an unexpected id";
                // Task 5 chose goodbye plus close for an unexpected pong, with
                // shouldReconnect true: the peer's keepalive state is out of
                // sync, and a fresh connection resets it.
                ok = expect_goodbye_only_close(*stream, who, true, why);
                break;
            }
            case 4: { // Known message type in the wrong context
                const int pick = rand_int(0, 2);
                if (pick == 0) {
                    sent = build_established_frame("nodeDiscoveryResp_v1", who,
                                                   node_id,
                                                   nlohmann::json{ { "nodes", nlohmann::json::array() } });
                    r.description = "nodeDiscoveryResp_v1 on an established "
                                    "link";
                } else if (pick == 1) {
                    sent = build_established_frame("subscribeResp_v1", who, node_id,
                                                   nlohmann::json{ { "callsigns", { "K2CR" } } });
                    r.description = "subscribeResp_v1 on an established link";
                } else {
                    sent = make_hello_frame_for(
                        kind == SK_NODE ? "nodeHello_v1" : "clientHello_v1",
                        who);
                    r.description = "second hello on an established link";
                }
                stream->send_line(sent);
                ok = expect_error_keep_link(*stream, who, { 206 }, why);
                break;
            }
            case 5: { // Frame over the 1 MiB maximum, terminated by LF
                sent = std::string(1200000, 'A') + "\n";
                const std::size_t written = stream->send_all(sent);
                r.description = "oversized frame (" +
                    std::to_string(sent.size()) + " bytes) with LF";
                if (written != sent.size()) {
                    why = "node closed before the whole frame was written ("
                        + std::to_string(written) + " of "
                        + std::to_string(sent.size()) + " bytes)";
                    ok = false;
                } else {
                    ok = expect_error_then_close(*stream, who, { 7 }, false, why);
                }
                break;
            }
            case 6: { // seenBy as a non-array (task 25)
                sent = make_ping_frame(who, next_ping_id(), node_id);
                nlohmann::json hdr = nlohmann::json::parse(sent);
                hdr["seenBy"] = "not-an-array";
                sent = hdr.dump();
                stream->send_line(sent);
                r.description = "seenBy is a string, not an array";
                // A wrong-typed seenBy fails MsgHeader::from_json(), that is,
                // deserialize(), so it is a decode violation rather than a
                // semantic one: ERR_BAD_FIELD with a goodbye, and a reconnect
                // is invited because the peer's serializer is the fault.
                ok = expect_error_then_close(*stream, who, { 5 }, true, why);
                break;
            }
            case 7: { // sourceRoute as a non-array (task 25)
                sent = make_ping_frame(who, next_ping_id(), node_id);
                nlohmann::json hdr = nlohmann::json::parse(sent);
                hdr["sourceRoute"] = nlohmann::json{ { "not", "an array" } };
                sent = hdr.dump();
                stream->send_line(sent);
                r.description = "sourceRoute is an object, not an array";
                ok = expect_error_then_close(*stream, who, { 5 }, true, why);
                break;
            }
            case 8: // Nonce empty (ERR_NONCE_MISSING)
            case 9:  // Nonce 1 byte
            case 10: // Nonce 15 bytes
            case 11: // Nonce 17 bytes
            case 12: { // Nonce not base64
                std::string base = make_ping_frame(who, next_ping_id(), node_id);
                std::string nonce;
                std::set<int> codes;
                std::string desc;
                switch (variant) {
                    case 8:
                        nonce = "";
                        codes = { 106 };
                        desc = "nonce empty";
                        break;
                    case 9: {
                        // Random content, so a repeat of this case is not
                        // refused as a replay before the length rule is
                        // reached.
                        std::vector<uint8_t> bytes(1);
                        bytes[0] = rand_byte();
                        nonce = dqvn::Base64::encode_urlsafe(bytes);
                        codes = { 5, 111 };
                        desc = "nonce 1 byte";
                        break;
                    }
                    case 10: {
                        std::vector<uint8_t> bytes(15);
                        for (std::size_t i = 0; i < bytes.size(); ++i)
                            bytes[i] = rand_byte();
                        nonce = dqvn::Base64::encode_urlsafe(bytes);
                        codes = { 5, 111 };
                        desc = "nonce 15 bytes";
                        break;
                    }
                    case 11: {
                        std::vector<uint8_t> bytes(17);
                        for (std::size_t i = 0; i < bytes.size(); ++i)
                            bytes[i] = rand_byte();
                        nonce = dqvn::Base64::encode_urlsafe(bytes);
                        codes = { 5, 111 };
                        desc = "nonce 17 bytes";
                        break;
                    }
                    default:
                        nonce = "!!!" + rand_alphanum(20) + "!!!";
                        codes = { 5, 111 };
                        desc = "nonce is not base64";
                        break;
                }
                sent = frame_with_nonce(base, nonce, *who.keypair);
                stream->send_line(sent);
                r.description = desc;
                ok = expect_error_keep_link(*stream, who, codes, why);
                break;
            }
            case 13: { // Nonce with whitespace padding (task 15)
                // Base64 decoders ignore ASCII whitespace, so a nonce whose
                // spelling carries a space still decodes to the canonical 16
                // bytes and is valid; the node de-duplicates by decoded bytes,
                // not by spelling.  Assert acceptance first, then that the same
                // decoded nonce under a fresh msgId is refused as a replay
                // (ERR_NONCE_INVALID), so the acceptance is not simply "the
                // nonce was never recorded".
                const uint64_t ping_id = next_ping_id();
                std::string base = make_ping_frame(who, ping_id, node_id);
                std::vector<uint8_t> bytes(16);
                for (std::size_t i = 0; i < bytes.size(); ++i)
                    bytes[i] = rand_byte();
                const std::string canonical =
                    dqvn::Base64::encode_urlsafe(bytes);
                const std::string padded =
                    canonical.substr(0, 8) + " " + canonical.substr(8);
                sent = frame_with_nonce(base, padded, *who.keypair);
                stream->send_line(sent);
                r.description = "nonce has whitespace padding (decodes to 16 "
                                "bytes), then a repeat of the same nonce";
                ok = expect_pong_keep_link(*stream, who, ping_id, why);
                if (ok) {
                    // Re-send the same padded nonce under a new msgId: only the
                    // nonce can make the second frame a replay.
                    const std::string replay = frame_with_header_fields(
                        frame_with_nonce(base, padded, *who.keypair),
                        nlohmann::json{ { "msgId", "fuzz_nonce_" + rand_alphanum(10) } },
                        *who.keypair);
                    stream->send_line(replay);
                    ok = expect_error_keep_link(*stream, who, { 111 }, why);
                }
                break;
            }
            case 14: { // Malformed msgId (task 16)
                // The grammar is 1-128 printable ASCII characters other than
                // '|' (protocol.md "Header"), and a violation is reported as
                // ERR_MESSAGEID_INVALID (110).  The signature is rebuilt over
                // the chosen id, so the grammar is the only defect.
                std::string msg_id;
                switch (rand_int(0, 5)) {
                    case 0:
                        msg_id = "";
                        r.description = "empty msgId";
                        break;
                    case 1:
                        msg_id = "fuzz|pipe|" + rand_alphanum(8);
                        r.description = "msgId containing '|'";
                        break;
                    case 2:
                        msg_id = std::string(dqvn::kMsgIdMaxLength + 1, 'a');
                        r.description = "msgId over the 128-character limit";
                        break;
                    case 3:
                        msg_id = "fuzz\nline" + rand_alphanum(4);
                        r.description = "msgId containing LF";
                        break;
                    case 4:
                        msg_id = "fuzz id " + rand_alphanum(4);
                        r.description = "msgId containing a space";
                        break;
                    default:
                        msg_id = "\xc3\xa9" "fuzz" + rand_alphanum(4);
                        r.description = "msgId with a non-ASCII character";
                        break;
                }
                sent = frame_with_header_field(
                    make_ping_frame(who, next_ping_id(), node_id), "msgId", msg_id, *who.keypair);
                stream->send_line(sent);
                ok = expect_error_keep_link(*stream, who, { 110 }, why);
                break;
            }
            case 15: { // Broadcast with a concrete dest (task 17)
                const std::string other_id =
                    "N_othernode" + rand_alphanum(6);
                sent = make_qso_frame(who, other_id);
                stream->send_line(sent);
                r.description = "broadcast qsoSubmission_v1 with dest " + other_id;
                ok = expect_error_keep_link(*stream, who, { 5, 109, 113 }, why);
                break;
            }
            case 16: { // Task 8 seenBy poisoning of the history
                const uint64_t ping_id = static_cast<uint64_t>(
                    rand_int(100000, 999999));
                const std::string genuine = make_ping_frame(who, ping_id, node_id);
                nlohmann::json hdr = nlohmann::json::parse(genuine);
                // Splice the local id into the middle of seenBy, not at the
                // front: validate_common() requires seenBy.front() == src and
                // seenBy.back() == the peer the frame arrived from, so a
                // poisoned list that breaks either rule is refused with
                // ERR_SEENBY_INVALID before the loop check ever runs, and the
                // test would pass for the wrong reason.  With the local id in
                // the middle the frame validates and the loop check is what
                // drops it (task 8).
                hdr["seenBy"] = nlohmann::json::array({ who.id, node_id, who.id });
                const std::string poisoned = hdr.dump();
                sent = poisoned;
                stream->send_line(poisoned);
                r.description = "seenBy poisoned with the node's id in the "
                                 "middle, then the genuine frame";
                const std::vector<WireResponse> after_poison =
                    collect_frames(*stream, 600);
                if (answered_with_pong(after_poison, ping_id)) {
                    why = "poisoned frame was processed as a ping";
                    ok = false;
                } else {
                    // The genuine frame has the same msgId and nonce.  A loop
                    // drop must not have consumed them.
                    stream->send_line(genuine);
                    const std::optional<WireResponse> pong =
                        wait_for_type(*stream, "pong_v1", 1200);
                    if (!pong || !pong->payload.is_object()
                            || pong->payload.value("id", (uint64_t)0) != ping_id) {
                        why = "genuine frame after a loop-dropped copy was "
                              "not answered with a pong";
                        ok = false;
                    } else {
                        // A true duplicate is still refused.
                        stream->send_line(genuine);
                        std::vector<WireResponse> seen;
                        wait_for_type(*stream, "error_v1", 1200, &seen);
                        if (!first_error_in(seen, { 110 })) {
                            why = "true duplicate was not refused with 110; "
                                  "observed " + describe_frames(seen);
                            ok = false;
                        } else if (!link_answers_ping(*stream, who,
                                                      next_ping_id(), 900, &why)) {
                            why = "link did not answer a ping after the "
                                  "duplicate refusal";
                            ok = false;
                        } else {
                            ok = true;
                        }
                    }
                }
                break;
            }
            case 17: { // Non-object JSON frame in established state (task 22)
                const std::vector<std::string> docs = {
                    "[]", "[1,2,3]", "\"fuzz\"", "12345", "null", "true"
                };
                sent = docs[static_cast<std::size_t>(
                    rand_int(0, static_cast<int>(docs.size()) - 1))];
                r.description =
                    "non-object JSON frame in established state: " + sent;
                stream->send_line(sent);
                ok = expect_error_then_close(*stream, who, { 7 }, false, why);
                break;
            }
            case 18: { // Frame-level parse failure in established state (task 22)
                std::string frame;
                switch (rand_int(0, 3)) {
                    case 0:
                        frame = "{\"msgId\":\"fuzz\"}garbage";
                        r.description = "trailing data after a JSON object";
                        break;
                    case 1:
                        frame = "garbage{\"msgId\":\"fuzz\"}";
                        r.description = "leading data before a JSON object";
                        break;
                    case 2:
                        frame = "{\"msgId\":\"fuzz\"";
                        r.description = "truncated JSON object";
                        break;
                    default:
                        frame = std::string("{\"msgId\":\"\xFF\xFE\"}");
                        r.description = "invalid UTF-8 in a JSON string";
                        break;
                }
                sent = frame;
                stream->send_line(frame);
                ok = expect_error_then_close(*stream, who, { 7 }, false, why);
                break;
            }
            // ---------------------------------------------------------------
            // Routing semantics and dest (task 17).  The cases above pin the
            // builders' routing fields rather than varying them, so none of
            // these rules was covered on the wire: build_established_frame()
            // always used node_id as dest and no case ever set a sourceRoute.
            //
            // The one-hop rules are observable: the frame is a ping or a
            // subscribeReq, so the refusal comes back as an error_v1 and the
            // case asserts the code and the inResponseTo correlation.  The
            // source-route rules are not: error_v1 is the only source-routed
            // type, and an error_v1 is never answered with an error_v1
            // (task 7), so an invalid route can only be observed as "no reply,
            // link kept".  Those cases name the code they expect in the
            // description and the node logs it; the code itself is pinned by
            // the lib-level message suites.
            // ---------------------------------------------------------------
            case 19: { // One-hop ping addressed to another component
                const std::string other = "N_other" + rand_alphanum(8);
                sent = make_ping_frame(who, next_ping_id(), other);
                const std::string mid = nlohmann::json::parse(sent)
                                            .at("msgId").get<std::string>();
                stream->send_line(sent);
                r.description = "one-hop ping_v1 addressed to " + other;
                ok = expect_error_keep_link_for(*stream, who, { 113 }, mid, why);
                break;
            }
            case 20: { // One-hop ping addressed to the wildcard
                sent = make_ping_frame(who, next_ping_id(), "*");
                const std::string mid = nlohmann::json::parse(sent)
                                            .at("msgId").get<std::string>();
                stream->send_line(sent);
                r.description = "one-hop ping_v1 addressed to \"*\"";
                ok = expect_error_keep_link_for(*stream, who, { 113 }, mid, why);
                break;
            }
            case 21: { // One-hop subscribeReq addressed to another component
                const std::string other = "N_other" + rand_alphanum(8);
                sent = build_established_frame(
                    "subscribeReq_v1", who, other,
                    nlohmann::json{ { "callsigns", { "K2CR" } }, { "after", 0 } });
                const std::string mid = nlohmann::json::parse(sent)
                                            .at("msgId").get<std::string>();
                stream->send_line(sent);
                r.description = "one-hop subscribeReq_v1 addressed to " + other;
                ok = expect_error_keep_link_for(*stream, who, { 113 }, mid, why);
                break;
            }
            case 22: { // sourceRoute on a message whose semantics never route
                sent = frame_with_header_fields(
                    make_ping_frame(who, next_ping_id(), node_id),
                    nlohmann::json{ { "sourceRoute",
                                      nlohmann::json::array({ node_id }) } },
                    *who.keypair);
                stream->send_line(sent);
                r.description = "sourceRoute on a one-hop ping_v1 (115)";
                ok = expect_error_keep_link(*stream, who, { 115 }, why);
                break;
            }
            case 23: { // Route whose last entry is not dest (115)
                const std::string other = "N_other" + rand_alphanum(8);
                sent = make_source_routed_error(
                    who, node_id,
                    nlohmann::json{ { "sourceRoute",
                                      nlohmann::json::array({ node_id, other }) },
                                    { "ttl", 2 } });
                stream->send_line(sent);
                r.description = "error_v1 whose sourceRoute ends at " + other
                                + " but names dest " + node_id + " (115)";
                ok = expect_no_reply_keep_link(*stream, who, why);
                break;
            }
            case 24: { // Route naming the same id twice (115)
                const std::string other = "N_other" + rand_alphanum(8);
                sent = make_source_routed_error(
                    who, other,
                    nlohmann::json{ { "sourceRoute",
                                      nlohmann::json::array({ node_id, other, other }) },
                                    { "ttl", 3 } });
                stream->send_line(sent);
                r.description = "error_v1 whose sourceRoute names " + other
                                + " twice (115)";
                ok = expect_no_reply_keep_link(*stream, who, why);
                break;
            }
            case 25: { // Route naming an id already in seenBy (115)
                // seenBy must still start at src and end at the peer, so the
                // repeated id sits in the middle: {who, other, who}.  dest must
                // differ from src, or ERR_SRC_DEST_LOOPBACK (100) fires first.
                const std::string other = "N_other" + rand_alphanum(8);
                sent = make_source_routed_error(
                    who, other,
                    nlohmann::json{
                        { "sourceRoute", nlohmann::json::array({ node_id, other }) },
                        { "seenBy", nlohmann::json::array({ who.id, other, who.id }) },
                        { "ttl", 2 } });
                stream->send_line(sent);
                r.description = "error_v1 whose sourceRoute names " + other
                                + ", which is already in seenBy (115)";
                ok = expect_no_reply_keep_link(*stream, who, why);
                break;
            }
            case 26: { // Route longer than ttl (101)
                const std::string other = "N_other" + rand_alphanum(8);
                sent = make_source_routed_error(
                    who, other,
                    nlohmann::json{ { "sourceRoute",
                                      nlohmann::json::array({ node_id, other }) },
                                    { "ttl", 1 } });
                stream->send_line(sent);
                r.description = "error_v1 with a two-hop sourceRoute and ttl 1 "
                                "(101)";
                ok = expect_no_reply_keep_link(*stream, who, why);
                break;
            }
            case 27: { // sourceRoute present but null on a source-routed message
                sent = make_source_routed_error(
                    who, node_id,
                    nlohmann::json{ { "sourceRoute", nullptr }, { "ttl", 1 } });
                stream->send_line(sent);
                r.description = "error_v1 with sourceRoute explicitly null (115)";
                ok = expect_no_reply_keep_link(*stream, who, why);
                break;
            }
            case 28: { // Route received at a component that is not its head (115)
                const std::string other = "N_other" + rand_alphanum(8);
                sent = make_source_routed_error(
                    who, node_id,
                    nlohmann::json{ { "sourceRoute",
                                      nlohmann::json::array({ other, node_id }) },
                                    { "ttl", 2 } });
                stream->send_line(sent);
                r.description = "error_v1 whose sourceRoute's next hop is "
                                + other + ", not this node (115)";
                ok = expect_no_reply_keep_link(*stream, who, why);
                break;
            }
            case 29: { // Empty route addressed elsewhere (115)
                const std::string other = "N_other" + rand_alphanum(8);
                sent = make_source_routed_error(
                    who, other,
                    nlohmann::json{ { "sourceRoute", nlohmann::json::array() },
                                    { "ttl", 1 } });
                stream->send_line(sent);
                r.description = "error_v1 with an empty sourceRoute addressed "
                                "to " + other + " (115)";
                ok = expect_no_reply_keep_link(*stream, who, why);
                break;
            }
            case 30: { // The "deliver to yourself" shape
                // A route of exactly [node_id] with dest == node_id is the state
                // task 18(b)'s popping scheme leaves at the final node: the head
                // is the local component and dest names the same component, so
                // the frame is delivered locally (task 18 decision 3); it is
                // not a loop and must not be refused.  Delivered locally, an
                // error_v1 is logged and draws no reply, so the wire shows only
                // that the link survives -- but a refusal here would be the
                // same silence, and the lib suite is where acceptance is
                // pinned.
                sent = make_source_routed_error(
                    who, node_id,
                    nlohmann::json{ { "sourceRoute",
                                      nlohmann::json::array({ node_id }) },
                                    { "ttl", 1 } });
                stream->send_line(sent);
                r.description = "source-routed error_v1 delivered locally "
                                "(sourceRoute [node_id], dest node_id)";
                ok = expect_no_reply_keep_link(*stream, who, why);
                break;
            }
        }
        r.passed = ok;
        r.data_sent = escape_for_display(sent);
        if (!ok) {
            if (why.empty())
                why = "unexpected outcome";
            r.observed = why;
            r.error_details = why;
        }
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Category 17: Multi-step established sessions
// ---------------------------------------------------------------------------
//
// Establish a client or node connection, then keep sending messages of
// changing types, each mutated by one or more of the mutation kinds the
// single-frame categories use.  The session continues until the node sends a
// goodbye_v1, closes the socket, or the message budget runs out; the node must
// survive every step.  This is the test that catches a state-dependent fault a
// single message cannot reach.

// A frame mutated into a state the node must survive, with the description of
// what was done.  `terminated` is false for a mutation that deliberately sends
// no LF, leaving the frame incomplete.
struct MutatedFrame {
    std::string data;
    bool terminated = true;
    std::string description;
};

// Pick one random key from a parsed header object.
static std::string
random_json_key(const nlohmann::json& obj)
{
    std::vector<std::string> keys;
    for (auto it = obj.begin(); it != obj.end(); ++it)
        keys.push_back(it.key());
    if (keys.empty())
        return "";
    return rand_pick(keys);
}

static MutatedFrame
mutate_frame_once(const std::string& base, int op)
{
    MutatedFrame m;
    m.data = base;

    switch (op) {
        case 0: { // Flip one byte
            if (!m.data.empty())
                m.data[rand_int(0, static_cast<int>(m.data.size()) - 1)] =
                    static_cast<char>(rand_byte());
            m.description = "byte flip";
            break;
        }
        case 1: { // Delete a span
            if (m.data.size() > 2) {
                const std::size_t start = static_cast<std::size_t>(
                    rand_int(0, static_cast<int>(m.data.size()) - 2));
                const std::size_t len = static_cast<std::size_t>(
                    rand_int(1, static_cast<int>(m.data.size() - start)));
                m.data.erase(start, len);
            }
            m.description = "delete span";
            break;
        }
        case 2: { // Insert random bytes
            const std::size_t pos = m.data.empty() ? 0
                : static_cast<std::size_t>(
                    rand_int(0, static_cast<int>(m.data.size())));
            m.data.insert(pos, rand_bytes(rand_int(1, 64)));
            m.description = "insert random bytes";
            break;
        }
        case 3: { // Truncate
            if (!m.data.empty())
                m.data = m.data.substr(0, static_cast<std::size_t>(
                    rand_int(0, static_cast<int>(m.data.size()) - 1)));
            m.description = "truncate";
            break;
        }
        case 4: // Replace with binary garbage
            m.data = rand_bytes(rand_int(1, 4096));
            m.description = "replace with binary garbage";
            break;
        case 5: { // Give a random header field a different-typed value
            try {
                nlohmann::json hdr = nlohmann::json::parse(m.data);
                const std::string key = random_json_key(hdr);
                if (!key.empty()) {
                    switch (rand_int(0, 4)) {
                        case 0:
                            hdr[key] = rand_int(-100000, 100000);
                            break;
                        case 1:
                            hdr[key] = rand_alphanum(rand_int(1, 40));
                            break;
                        case 2:
                            hdr[key] = nullptr;
                            break;
                        case 3:
                            hdr[key] = nlohmann::json::array({ 1, 2, 3 });
                            break;
                        default:
                            hdr[key] = nlohmann::json{ { "wrong", "type" } };
                            break;
                    }
                    m.data = hdr.dump();
                }
                m.description = "mutate header field \"" + key + "\"";
            } catch (const std::exception&) {
                m.data = rand_bytes(rand_int(1, 512));
                m.description = "mutate field (unparseable base)";
            }
            break;
        }
        case 6: { // Remove a random header field
            try {
                nlohmann::json hdr = nlohmann::json::parse(m.data);
                const std::string key = random_json_key(hdr);
                if (!key.empty()) {
                    hdr.erase(key);
                    m.data = hdr.dump();
                }
                m.description = "remove header field \"" + key + "\"";
            } catch (const std::exception&) {
                m.data = rand_bytes(rand_int(1, 512));
                m.description = "remove field (unparseable base)";
            }
            break;
        }
        case 7: { // Duplicate a header key (repeated JSON key)
            try {
                nlohmann::json hdr = nlohmann::json::parse(m.data);
                const std::string key = random_json_key(hdr);
                if (!key.empty()) {
                    const std::string token = "\"" + key + "\":"
                        + hdr[key].dump();
                    const std::size_t brace = m.data.rfind('}');
                    if (brace != std::string::npos)
                        m.data.insert(brace, "," + token);
                }
                m.description = "duplicate header key \"" + key + "\"";
            } catch (const std::exception&) {
                m.data = rand_bytes(rand_int(1, 512));
                m.description = "duplicate key (unparseable base)";
            }
            break;
        }
        case 8: { // Corrupt the payload base64
            try {
                nlohmann::json hdr = nlohmann::json::parse(m.data);
                hdr["payload"] = rand_pick<std::string>(
                    { "!!!!", "e30", "====", rand_base64(rand_int(1, 40)) });
                m.data = hdr.dump();
                m.description = "corrupt payload base64";
            } catch (const std::exception&) {
                m.data = rand_bytes(rand_int(1, 512));
                m.description = "corrupt payload (unparseable base)";
            }
            break;
        }
        case 9: { // Empty msgId
            try {
                nlohmann::json hdr = nlohmann::json::parse(m.data);
                hdr["msgId"] = "";
                m.data = hdr.dump();
                m.description = "empty msgId";
            } catch (const std::exception&) {
                m.data = rand_bytes(rand_int(1, 512));
                m.description = "empty msgId (unparseable base)";
            }
            break;
        }
        case 10: { // Empty nonce
            try {
                nlohmann::json hdr = nlohmann::json::parse(m.data);
                hdr["nonce"] = "";
                m.data = hdr.dump();
                m.description = "empty nonce";
            } catch (const std::exception&) {
                m.data = rand_bytes(rand_int(1, 512));
                m.description = "empty nonce (unparseable base)";
            }
            break;
        }
        case 11: { // Change msgType to another known type
            try {
                nlohmann::json hdr = nlohmann::json::parse(m.data);
                hdr["msgType"] = rand_pick<std::string>(
                    { "ping_v1", "pong_v1", "error_v1", "goodbye_v1",
                      "nodeHello_v1", "clientHello_v1",
                      "nodeDiscoveryReq_v1", "nodeDiscoveryResp_v1",
                      "subscribeReq_v1", "subscribeResp_v1", "qsoSubmission_v1",
                      "qsl_v1", "callsignSigningKey_v1" });
                m.data = hdr.dump();
                m.description = "change msgType to " + hdr["msgType"].get<std::string>();
            } catch (const std::exception&) {
                m.data = rand_bytes(rand_int(1, 512));
                m.description = "change msgType (unparseable base)";
            }
            break;
        }
        case 12: { // Change msgType to an unknown type
            try {
                nlohmann::json hdr = nlohmann::json::parse(m.data);
                hdr["msgType"] = "bogus_" + rand_alphanum(rand_int(1, 20));
                m.data = hdr.dump();
                m.description = "change msgType to an unknown type";
            } catch (const std::exception&) {
                m.data = rand_bytes(rand_int(1, 512));
                m.description = "unknown msgType (unparseable base)";
            }
            break;
        }
        case 13: { // Swap src and dest
            try {
                nlohmann::json hdr = nlohmann::json::parse(m.data);
                const nlohmann::json src = hdr["src"];
                hdr["src"] = hdr["dest"];
                hdr["dest"] = src;
                m.data = hdr.dump();
                m.description = "swap src and dest";
            } catch (const std::exception&) {
                m.data = rand_bytes(rand_int(1, 512));
                m.description = "swap src/dest (unparseable base)";
            }
            break;
        }
        case 14: // Empty frame first, then the message
            m.data = "\n" + base;
            m.description = "leading empty frame";
            break;
        case 15: // CRLF terminator
            m.data = base + "\r";
            m.description = "CRLF terminator";
            break;
        case 16: // Trailing garbage after the JSON object
            m.data = base + rand_printable_ascii(rand_int(1, 80));
            m.description = "trailing garbage";
            break;
        case 17: { // Invalid UTF-8 inside a string value
            m.data = base;
            const std::size_t pos = m.data.empty() ? 0
                : static_cast<std::size_t>(rand_int(0, static_cast<int>(m.data.size())));
            m.data.insert(pos, std::string("\xC0\x80\xFE\xFF", 4));
            m.description = "invalid UTF-8 bytes";
            break;
        }
        case 18: // Empty frame
            m.data = "";
            m.description = "empty frame";
            break;
        case 19: // Whitespace-only frame
            m.data = "   \t   ";
            m.description = "whitespace-only frame";
            break;
        case 20: // Incomplete frame, no LF
            m.data = base.substr(0, base.size() / 2);
            m.terminated = false;
            m.description = "incomplete frame without LF";
            break;
        default: { // Combined: two byte-level mutations
            m.data = base;
            const int first = rand_int(0, 4);
            MutatedFrame a = mutate_frame_once(m.data, first);
            m.data = a.data;
            const std::string second = rand_bytes(rand_int(1, 8));
            const std::size_t pos = m.data.empty() ? 0
                : static_cast<std::size_t>(rand_int(0, static_cast<int>(m.data.size())));
            m.data.insert(pos, second);
            m.description = "combined mutation";
            break;
        }
    }
    return m;
}

// A valid message of a randomly chosen type, appropriate to an established
// session of `kind`.  The types are the ones the node knows; some are legal
// here and some are known-but-unexpected, which is the point.
static std::string
random_base_message(const Identity& who, const std::string& node_id)
{
    switch (rand_int(0, 8)) {
        case 0:
            return make_ping_frame(who, static_cast<uint64_t>(
                rand_int(1, 1000000)), node_id);
        case 1:
            return build_established_frame("pong_v1", who, node_id,
                nlohmann::json{ { "id", rand_int(1, 1000000) } });
        case 2:
            return build_established_frame("nodeDiscoveryReq_v1", who, node_id,
                nlohmann::json{ { "reqCount", rand_int(1, 8) },
                                { "shardBitmask", 0 },
                                { "shardValue", 0 } });
        case 3:
            return build_established_frame("subscribeReq_v1", who, node_id,
                nlohmann::json{ { "callsigns", { "K2CR" } }, { "after", 0 } });
        case 4: {
            nlohmann::json p;
            p["origin"] = who.id;
            p["inResponseTo"] = "fuzz_" + rand_alphanum(10);
            p["errorNum"] = 28;
            p["errorMsg"] = "fuzz";
            return build_established_frame("error_v1", who, node_id, p);
        }
        case 5:
            return build_established_frame("nodeDiscoveryResp_v1", who, node_id,
                nlohmann::json{ { "nodes", nlohmann::json::array() } });
        case 6:
            return build_established_frame("subscribeResp_v1", who, node_id,
                nlohmann::json{ { "callsigns", { "K2CR" } } });
        case 7:
            return build_established_frame("qsl_v1", who, "*",
                dqvn_test::qsl_fixture_same_band_payload());
        default: {
            nlohmann::json p;
            p["matchHash"] = "fuzzhash";
            p["revision"] = 1;
            p["payload"] = "fuzzpayload";
            p["keypart"] = "fuzzkeypart";
            p["signature"] = "fuzzsignature";
            p["publicKeyFingerprint"] = who.keypair->fingerprint_wire();
            return build_established_frame("qsoSubmission_v1", who, "*", p);
        }
    }
}

static TestResult
test_multi_step_session(const ParsedTarget& target)
{
    const SessionKind kind = rand_int(0, 1) != 0 ? SK_NODE : SK_CLIENT;
    const Identity& who =
        kind == SK_NODE ? stable_node_identity() : stable_client_identity();
    const int message_budget = rand_int(3, 10);

    TestResult r;
    r.category = "multi_step";
    r.description = std::string(kind == SK_NODE ? "node" : "client")
        + " session, up to " + std::to_string(message_budget) + " messages";

    Connection conn;
    std::unique_ptr<FrameStream> stream;
    std::string why;
    try {
        if (!establish_session(target, kind, who, conn, stream, nullptr, why)) {
            r.passed = false;
            r.error_details = "could not establish: " + why;
            safe_close(conn);
            return r;
        }

        std::ostringstream log;
        for (int i = 0; i < message_budget; ++i) {
            const std::string base = random_base_message(who, stream->node_id());
            const int op = rand_int(0, 21);
            MutatedFrame m = mutate_frame_once(base, op);
            if (rand_int(0, 4) == 0)
                m = mutate_frame_once(m.data, rand_int(0, 4));

            std::size_t written = 0;
            if (m.terminated)
                written = stream->send_line(m.data);
            else
                written = stream->send_all(m.data);
            if (i != 0)
                log << "; ";
            log << m.description;
            if (written < m.data.size()) {
                log << " (peer closed after " << written << " bytes)";
                break;
            }

            // Give the node a moment to act; a goodbye ends the session.
            const std::vector<WireResponse> frames =
                collect_frames(*stream, 60, 3);
            bool goodbye = false;
            for (const WireResponse& f : frames) {
                if (f.msg_type == "goodbye_v1")
                    goodbye = true;
            }
            if (goodbye)
                break;
        }
        r.passed = true;
        r.data_sent = log.str();
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(conn);
    return r;
}

// ---------------------------------------------------------------------------
// Main fuzz loop
// ---------------------------------------------------------------------------
// Print the full detail of one failing iteration, in the form needed to
// reproduce it.
static void
print_failure(const TestResult& result, unsigned int seed, int duration_sec,
              const std::string& target_spec, int total)
{
    std::cerr << "\nFAILURE after " << total << " tests\n";
    std::cerr << "seed=" << seed
              << " (reproduce: dqvn-fuzzer --seed " << seed
              << " " << duration_sec
              << " " << target_spec << ")\n";
    std::cerr << "\n--- Test Details ---\n";
    std::cerr << "  category:    " << result.category << "\n";
    std::cerr << "  description: " << result.description << "\n";
    std::cerr << "  data_sent:   " << result.data_sent << "\n";
    std::cerr << "  observed:    " << result.observed << "\n";
    if (!result.error_details.empty())
        std::cerr << "  error:       " << result.error_details << "\n";
    std::cerr << std::endl;
}

int
main(int argc, char** argv)
{
    unsigned int seed = 0;
    bool seed_provided = false;
    bool keep_going = false;
    int arg_idx = 1;

    for (; arg_idx < argc; ++arg_idx) {
        const std::string arg = argv[arg_idx];
        if (arg == "--seed") {
            if (arg_idx + 1 >= argc) {
                std::cerr << "--seed requires a value\n";
                return 1;
            }
            try {
                seed = static_cast<unsigned int>(std::stoul(argv[++arg_idx]));
            } catch (const std::exception&) {
                std::cerr << "--seed value is not a number\n";
                return 1;
            }
            seed_provided = true;
        } else if (arg == "--keep-going") {
            keep_going = true;
        } else if (arg == "-h" || arg == "--help") {
            std::cerr
                << "Usage: dqvn-fuzzer [--seed <n>] [--keep-going] "
                   "<duration_seconds> <host:port>\n"
                << "  --seed <n>      reproduce a run from its printed seed\n"
                << "  --keep-going    record each failure and continue; "
                   "exit 1 at the end\n"
                << "Example: dqvn-fuzzer 60 127.0.0.1:16230\n"
                << "         dqvn-fuzzer --seed 12345 60 127.0.0.1:16230\n";
            return 0;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "unknown option: " << arg << "\n"
                      << "Usage: dqvn-fuzzer [--seed <n>] [--keep-going] "
                         "<duration_seconds> <host:port>\n";
            return 1;
        } else {
            break;
        }
    }

    if (argc - arg_idx != 2) {
        std::cerr << "Usage: dqvn-fuzzer [--seed <n>] [--keep-going] "
                     "<duration_seconds> <host:port>\n"
                  << "Example: dqvn-fuzzer 60 127.0.0.1:16230\n"
                  << "         dqvn-fuzzer --seed 12345 60 127.0.0.1:16230\n";
        return 1;
    }

    int duration_sec = 0;
    try {
        duration_sec = std::stoi(argv[arg_idx]);
    } catch (const std::exception&) {
        std::cerr << "duration must be a number\n";
        return 1;
    }
    if (duration_sec <= 0) {
        std::cerr << "duration must be positive\n";
        return 1;
    }

    const std::string target_spec = argv[arg_idx + 1];
    const ParsedTarget target = parse_target(target_spec);

    // Seed the RNG.  Use the provided seed or generate one from the clock.
    if (!seed_provided) {
        seed = static_cast<unsigned int>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
    }
    rng = std::mt19937(seed);
    std::cerr << "seed=" << seed << " target="
              << target.host << ":" << target.port
              << " duration=" << duration_sec << "s"
              << (keep_going ? " keep-going" : "") << "\n";
    std::cerr << "reproduce: dqvn-fuzzer --seed " << seed
              << (keep_going ? " --keep-going " : " ")
              << duration_sec << " " << target_spec << "\n";

    // Verify the node is alive before starting.
    std::cerr << "checking node...";
    if (!node_is_alive(target)) {
        std::cerr << " FAILED\n";
        std::cerr << "FATAL: node at " << target.host << ":"
                  << target.port << " is not accepting connections.\n";
        return 1;
    }
    std::cerr << " OK\n";
    std::cerr << "fuzzing...\n";

    const auto start_time = std::chrono::steady_clock::now();
    const auto end_time = start_time +
        std::chrono::seconds(duration_sec);

    // Category statistics
    int category_counts[CAT_COUNT] = {0};
    int category_passes[CAT_COUNT] = {0};
    int total = 0;
    int failures = 0;

    // Main fuzz loop.
    while (std::chrono::steady_clock::now() < end_time) {
        const int cat = pick_category();
        TestResult result;

        // Run the selected category.
        switch (cat) {
            case CAT_BINARY_GARBAGE:
                result = test_binary_garbage(target);
                break;
            case CAT_VALID_JSON_NOT_DQVN:
                result = test_valid_json_not_dqvn(target);
                break;
            case CAT_OVERSIZED_FRAMES:
                result = test_oversized_frame(target);
                break;
            case CAT_ALMOST_VALID_HELLO:
                result = test_almost_valid_hello(target);
                break;
            case CAT_ESTABLISHED_ATTACK:
                result = test_established_attack(target);
                break;
            case CAT_JSON_TOXICITY:
                result = test_json_toxicity(target);
                break;
            case CAT_PROTOCOL_EDGE:
                result = test_protocol_edge(target);
                break;
            case CAT_CONNECTION_ABUSE:
                result = test_connection_abuse(target);
                break;
            case CAT_MULTI_FRAME:
                result = test_multi_frame(target);
                break;
            case CAT_FRAME_VIOLATIONS:
                result = test_frame_violations(target);
                break;
            case CAT_MALFORMED_BASE64:
                result = test_malformed_base64(target);
                break;
            case CAT_UTF8_ENCODING:
                result = test_utf8_encoding(target);
                break;
            case CAT_FIELD_MUTATION:
                result = test_field_mutation(target);
                break;
            case CAT_NODEHELLO_MUTATION:
                result = test_node_hello_type_mutation(target);
                break;
            case CAT_HELLO_CONTENT_MUTATION:
                result = test_hello_content_mutation(target);
                break;
            case CAT_HELLO_REPLAY:
                result = test_hello_replay(target);
                break;
            case CAT_ESTABLISHED_POLICY:
                result = test_established_policy(target);
                break;
            case CAT_MULTI_STEP:
                result = test_multi_step_session(target);
                break;
            default:
                continue;
        }

        ++total;
        ++category_counts[cat];
        if (result.passed)
            ++category_passes[cat];

        // A dead node is always fatal: every later result would be noise.
        if (!node_is_alive(target)) {
            print_failure(result, seed, duration_sec, target_spec, total);
            std::cerr << "  node_status: DEAD (not accepting connections)\n";
            return 1;
        }

        if (!result.passed) {
            ++failures;
            print_failure(result, seed, duration_sec, target_spec, total);
            std::cerr << "  category failures: " << failures << "\n";
            if (!keep_going)
                return 1;
        }

        std::cerr << "\r  tests: " << total << "  failures: " << failures;
        std::cerr.flush();
    }

    // Print final summary.
    const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - start_time).count();
    std::cerr << "\n\n=== Fuzzer Report ===\n";
    std::cerr << "seed: " << seed << "\n";
    std::cerr << "Duration: " << elapsed << "s\n";
    std::cerr << "Total tests: " << total << "\n";
    std::cerr << "Failures: " << failures << "\n";
    std::cerr << "\n";
    for (int i = 0; i < CAT_COUNT; ++i) {
        std::cerr << "  " << kCategoryNames[i] << ": "
                  << category_passes[i] << "/" << category_counts[i]
                  << "  (failures: " << (category_counts[i]
                                          - category_passes[i]) << ")\n";
    }
    std::cerr << "\n";

    return failures == 0 ? 0 : 1;
}
