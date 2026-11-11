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
// Usage:
//   dqvn-fuzzer [--seed <n>] <duration_seconds> <host:port>
//
// Example:
//   dqvn-fuzzer 60 127.0.0.1:16230
//   dqvn-fuzzer --seed 12345 60 127.0.0.1:16230
//
// Build:
//   Linked against libdqvn for Message/crypto classes used to construct
//   valid ClientHello frames during established-state tests.

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <Base64.h>
#include <ComponentState.h>
#include <Message.h>
#include <Util.h>
#include <crypto/Ed25519KeyPair.h>
#include <libdqvn.h>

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

// Copy of one resolved address, safe to use after freeaddrinfo.
struct ResolvedAddr {
    int family;
    int socktype;
    int protocol;
    struct sockaddr_storage addr;
    socklen_t addrlen;
};

// Resolve host to a list of address candidates.
static std::vector<ResolvedAddr>
resolve(const std::string& host, uint16_t port)
{
    struct addrinfo hints;
    ::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* ai = nullptr;
    const int rc = ::getaddrinfo(host.c_str(),
                                 std::to_string(port).c_str(),
                                 &hints, &ai);
    if (rc != 0 || !ai)
        throw std::runtime_error("resolve(" + host + "): " +
                                 ::gai_strerror(rc));

    std::vector<ResolvedAddr> result;
    for (struct addrinfo* p = ai; p != nullptr; p = p->ai_next) {
        ResolvedAddr ra;
        ra.family = p->ai_family;
        ra.socktype = p->ai_socktype;
        ra.protocol = p->ai_protocol;
        ra.addrlen = std::min(static_cast<socklen_t>(sizeof(struct sockaddr_storage)),
                              p->ai_addrlen);
        ::memcpy(&ra.addr, p->ai_addr, ra.addrlen);
        result.push_back(ra);
    }
    ::freeaddrinfo(ai);
    return result;
}

// Create a TCP socket and connect.  Tries each resolved address in turn.
static int
tcp_connect(const ParsedTarget& target)
{
    const auto addrs = resolve(target.host, target.port);
    int last_err = 0;

    for (const auto& ra : addrs) {
        const int fd = ::socket(ra.family, ra.socktype, ra.protocol);
        if (fd < 0) {
            last_err = errno;
            continue;
        }
        if (::connect(fd, reinterpret_cast<const struct sockaddr*>(&ra.addr),
                      ra.addrlen) == 0) {
            return fd;
        }
        last_err = errno;
        ::close(fd);
    }

    throw std::runtime_error("connect(" + target.host + ":" +
                             std::to_string(target.port) +
                             "): " + std::strerror(last_err));
}

// Send all bytes (with MSG_NOSIGNAL to avoid SIGPIPE on closed sockets).
// Returns the number of bytes actually sent.  A short write due to EPIPE
// or ECONNRESET is not an error: those just mean the peer closed the
// connection (expected behavior for malformed input during fuzzing).
static std::size_t
send_all(int fd, const std::string& data)
{
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::send(fd, data.data() + off,
                                  data.size() - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EPIPE || errno == ECONNRESET)
                break;
            throw std::runtime_error(std::string("send: ") +
                                     std::strerror(errno));
        }
        off += static_cast<std::size_t>(n);
    }
    return off;
}

// Send data followed by '\n'.
static void
send_line(int fd, const std::string& data)
{
    send_all(fd, data);
    send_all(fd, "\n");
}

// Read up to `len` bytes.  Returns the data read, or empty string on
// EOF/error.  Uses poll() with a timeout so it does not hang.
static std::string
read_some(int fd, int timeout_ms)
{
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    const int pret = ::poll(&pfd, 1, timeout_ms);
    if (pret <= 0)
        return {};
    char buf[65536];
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n <= 0)
        return {};
    return std::string(buf, static_cast<std::size_t>(n));
}

// Read everything until the connection closes or timeout expires.
static std::string
drain_all(int fd, int timeout_ms)
{
    std::string result;
    const int step = 100;
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += step) {
        std::string chunk = read_some(fd, step);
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
        int fd = tcp_connect(target);
        ::close(fd);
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
// Test helper: build a valid ClientHello frame for established-state tests
// ---------------------------------------------------------------------------

struct EstablishedFixture {
    std::string client_hello_frame;
    std::shared_ptr<dqvn::crypto::Ed25519KeyPair> keypair;
};

static EstablishedFixture
make_established_fixture()
{
    auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    dqvn::ComponentState state("C_fuzzerclientid");
    state.set_keypair(kp);

    auto ch = std::make_unique<dqvn::ClientHelloPayload>();
    ch->id = "C_fuzzerclientid";
    ch->userAgent = std::string("dqvn-fuzzer ") + dqvn::library_version();
    ch->comment = "fuzz testing client";
    ch->publicKey = kp->public_key_pem();

    dqvn::Message msg(std::move(ch), state);
    return {msg.serialize(), kp};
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
    CAT_COUNT            = 14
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

// Safely close a connection (ignore errors).
static void
safe_close(int& fd)
{
    if (fd >= 0) {
        ::shutdown(fd, SHUT_RDWR);
        ::close(fd);
        fd = -1;
    }
}

// ---------------------------------------------------------------------------
// Category helpers
// ---------------------------------------------------------------------------

// Consume the node's NodeHello (sent immediately on accept).  This prevents
// back-pressure on the node's TCP send buffer.
static void
consume_node_hello(int fd)
{
    // The NodeHello is a single JSON line ending with '\n'.  It's typically
    // a few KB at most.  Read with a short timeout.
    std::string data;
    const int step = 50;
    for (int elapsed = 0; elapsed < 2000; elapsed += step) {
        std::string chunk = read_some(fd, step);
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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        ::usleep(200 * 1000); // Let node set up read handler
        send_all(fd, payload);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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
                "qso_v1", "completely_fake_type", ""};
            json = "{\"msgType\":\"" + rand_pick(types) + "\"}";
            desc = "msgType only, no other fields";
            break;
        }
    }

    TestResult r;
    r.category = "valid_json_not_dqvn";
    r.description = desc;
    r.data_sent = escape_for_display(json);

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_line(fd, json);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        ::usleep(200 * 1000);
        send_all(fd, payload);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_line(fd, frame);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
    return r;
}

// ---------------------------------------------------------------------------
// Category 4: Established-state attacks
// ---------------------------------------------------------------------------
static TestResult
test_established_attack(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 14);
    const int v = variant(rng);

    const std::string now = std::to_string(dqvn::now());
    std::string frame;
    std::string desc;

    // For established-state tests, we need a valid fixture to construct
    // properly signed messages.
    EstablishedFixture fixture = make_established_fixture();

    switch (v) {
        case 0: { // Unknown msgType
            dqvn::ComponentState state("C_fuzzerclientid");
            state.set_keypair(fixture.keypair);
            auto pong = std::make_unique<dqvn::PingPayload>();
            pong->id = rand_int(1, 999999);
            dqvn::Message msg(std::move(pong), state);
            frame = msg.serialize();
            desc = "ping_v1 in established (unknown to node)";
            break;
        }
        case 1: { // nodeDiscoveryReq_v1 but with negative reqCount
            dqvn::ComponentState state("C_fuzzerclientid");
            state.set_keypair(fixture.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            const int req_count = rand_int(-100, 0);
            nd->reqCount = req_count;
            dqvn::Message msg(std::move(nd), state);
            frame = msg.serialize();
            desc = "nodeDiscoveryReq_v1 with reqCount=" +
                   std::to_string(req_count);
            break;
        }
        case 2: { // nodeDiscoveryReq_v1 with huge reqCount
            dqvn::ComponentState state("C_fuzzerclientid");
            state.set_keypair(fixture.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            const int req_count = rand_int(100000, 1000000);
            nd->reqCount = req_count;
            dqvn::Message msg(std::move(nd), state);
            frame = msg.serialize();
            desc = "nodeDiscoveryReq_v1 with huge reqCount=" +
                   std::to_string(req_count);
            break;
        }
        case 3: { // Message with TTL=0 (should fail validate_incoming)
            dqvn::ComponentState state("C_fuzzerclientid");
            state.set_keypair(fixture.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            nd->reqCount = 5;
            // We need to manually construct a message with TTL=0, but the
            // Message constructor doesn't expose TTL directly.  Instead,
            // build the JSON manually with a valid signature.  Since we
            // control the key, we can sign arbitrary content.
            // For now, use a simpler approach: build JSON manually.
            const std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"C_fuzzerclientid\",\"dest\":\"*\","
                    "\"issuedAt\":" + now + ",\"ttl\":0,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"eyJxZXFDbnVudENRb2VudENRYW50iOjIxMDALCg==\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "nodeDiscoveryReq_v1 with TTL=0 (should fail validation)";
            break;
        }
        case 4: { // src = dest loopback
            dqvn::ComponentState state("C_fuzzerclientid");
            state.set_keypair(fixture.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            nd->reqCount = 5;
            dqvn::Message msg(std::move(nd), state);
            // Serialize, then hack the dest to match src.
            std::string serialized = msg.serialize();
            // Find {"msgId"... and add/modify dest.  Easiest: rebuild.
            // Better approach: use JSON manipulation.
            const std::string nonce = dqvn::Base64::encode_urlsafe(
                std::vector<uint8_t>(16, 0));
            frame = "{\"msgId\":\"f-" + rand_alphanum(12) + "\","
                    "\"msgType\":\"nodeDiscoveryReq_v1\","
                    "\"src\":\"C_fuzzerclientid\",\"dest\":\"C_fuzzerclientid\","
                    "\"issuedAt\":" + now + ",\"ttl\":10,"
                    "\"nonce\":\"" + nonce + "\","
                    "\"payload\":\"eyJxZXFDbnVudENRb2VudENRYW50iOjIxMDALCg==\","
                    "\"signature\":\"" + nonce + "\"}";
            desc = "src=dest loopback";
            break;
        }
        case 5: { // Wrong signature (valid key, mismatched data)
            // Build a valid message with fixture, then corrupt the signature.
            dqvn::ComponentState state("C_fuzzerclientid");
            state.set_keypair(fixture.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            nd->reqCount = rand_int(1, 100);
            dqvn::Message msg(std::move(nd), state);
            frame = msg.serialize();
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
            dqvn::ComponentState state("C_fuzzerclientid");
            state.set_keypair(std::make_shared<dqvn::crypto::Ed25519KeyPair>(other_kp));
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            nd->reqCount = rand_int(1, 100);
            dqvn::Message msg(std::move(nd), state);
            frame = msg.serialize();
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
            dqvn::ComponentState state("C_fuzzerclientid");
            state.set_keypair(fixture.keypair);
            auto nd = std::make_unique<dqvn::NodeDiscoveryReqPayload>();
            nd->reqCount = rand_int(1, 100);
            dqvn::Message msg(std::move(nd), state);
            frame = msg.serialize();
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
                    "\"src\":\"C_fuzzerclientid\",\"dest\":\"*\","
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
                    "\"src\":\"C_fuzzerclientid\",\"dest\":\"*\","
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
                    "\"src\":\"C_fuzzerclientid\",\"dest\":\"*\","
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
                    "\"src\":\"C_fuzzerclientid\",\"dest\":\"*\","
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
    }

    TestResult r;
    r.category = "established_attack";
    r.description = desc;
    r.data_sent = escape_for_display(frame);

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(200 * 1000);

        // Send a valid ClientHello to transition to established.
        send_all(fd, fixture.client_hello_frame);
        ::usleep(300 * 1000);

        // Now send the attack payload.
        send_line(fd, frame);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
    return r;
}

// ---------------------------------------------------------------------------
// Category 5: JSON toxicity
// ---------------------------------------------------------------------------
static TestResult
test_json_toxicity(const ParsedTarget& target)
{
    std::uniform_int_distribution<int> variant(0, 9);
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
    }

    TestResult r;
    r.category = "json_toxicity";
    r.description = desc;
    r.data_sent = escape_for_display(json);

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_line(fd, json);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_line(fd, frame);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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
    int fd = -1;

    try {
        switch (v) {
            case 0: { // Connect and immediately close (no data sent)
                fd = tcp_connect(target);
                ::usleep(100 * 1000);
                r.description = "connect and immediately close";
                r.passed = true;
                break;
            }
            case 1: { // Slow drip: one byte at a time with delays
                std::uniform_int_distribution<std::size_t> len_dist(10, 200);
                std::string data = rand_printable_ascii(len_dist(rng));
                fd = tcp_connect(target);
                consume_node_hello(fd);
                ::usleep(100 * 1000);
                for (char c : data) {
                    ::send(fd, &c, 1, MSG_NOSIGNAL);
                    ::usleep(static_cast<useconds_t>(rand_int(1000, 50000)));
                }
                ::usleep(500 * 1000);
                r.description = "slow drip one byte at a time";
                r.passed = true;
                break;
            }
            case 2: { // Partial frame (no newline), then close
                std::string partial = "{\"msgId\":\"test\"";
                fd = tcp_connect(target);
                consume_node_hello(fd);
                ::usleep(100 * 1000);
                send_all(fd, partial);
                ::usleep(500 * 1000);
                r.description = "partial frame without newline";
                r.passed = true;
                break;
            }
            case 3: { // Two rapid connections in sequence
                for (int i = 0; i < 2; ++i) {
                    int f2 = tcp_connect(target);
                    ::usleep(50 * 1000);
                    ::shutdown(f2, SHUT_RDWR);
                    ::close(f2);
                }
                r.description = "two rapid connections";
                r.passed = true;
                break;
            }
            case 4: { // Send empty line
                fd = tcp_connect(target);
                consume_node_hello(fd);
                ::usleep(100 * 1000);
                send_line(fd, "");
                ::usleep(500 * 1000);
                r.description = "empty line";
                r.passed = true;
                break;
            }
            case 5: { // Send only LF
                fd = tcp_connect(target);
                consume_node_hello(fd);
                ::usleep(100 * 1000);
                send_all(fd, "\n");
                ::usleep(500 * 1000);
                r.description = "bare LF";
                r.passed = true;
                break;
            }
        }
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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
            int fd = -1;
            try {
                fd = tcp_connect(target);
                consume_node_hello(fd);
                ::usleep(100 * 1000);
                send_all(fd, part1);
                ::usleep(rand_int(10, 500) * 1000);
                send_all(fd, part2);
                ::usleep(500 * 1000);
            } catch (const std::exception& e) {
                TestResult r2;
                r2.category = "multi_frame";
                r2.description = desc;
                r2.passed = false;
                r2.error_details = e.what();
                safe_close(fd);
                return r2;
            }
            safe_close(fd);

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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_all(fd, payload);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_all(fd, frame);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_line(fd, frame);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_line(fd, frame);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_line(fd, frame);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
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

    int fd = -1;
    try {
        fd = tcp_connect(target);
        consume_node_hello(fd);
        ::usleep(100 * 1000);
        send_line(fd, frame);
        std::string resp = drain_all(fd, 3000);
        r.observed = escape_for_display(resp);
        r.passed = true;
    } catch (const std::exception& e) {
        r.passed = false;
        r.error_details = e.what();
    }
    safe_close(fd);
    return r;
}

// ---------------------------------------------------------------------------
// Main fuzz loop
// ---------------------------------------------------------------------------
int
main(int argc, char** argv)
{
    // Parse optional --seed argument.
    unsigned int seed = 0;
    bool seed_provided = false;
    int arg_idx = 1;

    if (argc >= 3 && std::string("--seed") == argv[1]) {
        if (argc < 5) {
            std::cerr << "Usage: dqvn-fuzzer [--seed <n>] <duration_seconds> <host:port>\n";
            std::cerr << "Example: dqvn-fuzzer 60 127.0.0.1:16230\n";
            std::cerr << "         dqvn-fuzzer --seed 12345 60 127.0.0.1:16230\n";
            return 1;
        }
        seed = static_cast<unsigned int>(std::stoul(argv[2]));
        seed_provided = true;
        arg_idx = 3;
    }

    if (argc != arg_idx + 2) {
        std::cerr << "Usage: dqvn-fuzzer [--seed <n>] <duration_seconds> <host:port>\n";
        std::cerr << "Example: dqvn-fuzzer 60 127.0.0.1:16230\n";
        std::cerr << "         dqvn-fuzzer --seed 12345 60 127.0.0.1:16230\n";
        return 1;
    }

    const int duration_sec = std::stoi(argv[arg_idx]);
    if (duration_sec <= 0) {
        std::cerr << "duration must be positive\n";
        return 1;
    }

    const ParsedTarget target = parse_target(argv[arg_idx + 1]);

    // Seed the RNG.  Use the provided seed or generate one from the clock.
    if (!seed_provided) {
        seed = static_cast<unsigned int>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
    }
    rng = std::mt19937(seed);
    std::cerr << "seed=" << seed << " target="
              << target.host << ":" << target.port
              << " duration=" << duration_sec << "s\n";

    // Verify the node is alive before starting.
    std::cerr << "checking node...";
    if (!node_is_alive(target)) {
        std::cerr << " FAILED\n";
        std::cerr << "FATAL: node at " << target.host << ":"
                  << target.port << " is not accepting connections.\n";
        return 1;
    }
    std::cerr << " OK\n";

    // Allocate the one fixture we'll reuse for established-state tests
    // (re-creating each call is fine too, random overhead).
    std::cerr << "fuzzing...\n";

    const auto start_time = std::chrono::steady_clock::now();
    const auto end_time = start_time +
        std::chrono::seconds(duration_sec);

    // Category statistics
    int category_counts[CAT_COUNT] = {0};
    int category_passes[CAT_COUNT] = {0};
    int total = 0;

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
            default:
                continue;
        }

        ++total;
        ++category_counts[cat];
        if (result.passed)
            ++category_passes[cat];

        // Check if the node is still alive after each test.
        if (!result.passed || !node_is_alive(target)) {
            // Node is dead or test failed -- print full details.
            std::cerr << "\nFAILURE after " << total << " tests\n";
            std::cerr << "seed=" << seed
                      << " (reproduce: dqvn-fuzzer --seed " << seed
                      << " " << duration_sec
                      << " " << argv[arg_idx + 1] << ")\n";
            std::cerr << "\n--- Last Test Details ---\n";
            std::cerr << "  category:    " << result.category << "\n";
            std::cerr << "  description: " << result.description << "\n";
            std::cerr << "  data_sent:   " << result.data_sent << "\n";
            std::cerr << "  observed:    " << result.observed << "\n";
            if (!result.passed)
                std::cerr << "  error:       "
                          << result.error_details << "\n";
            if (!node_is_alive(target))
                std::cerr << "  node_status: DEAD (not accepting connections)\n";
            std::cerr << std::endl;
            return 1;
        }

        // Print running count using \r so it overwrites.
        std::cerr << "\r  tests: " << total
                  << " (B:" << category_counts[CAT_BINARY_GARBAGE]
                  << " J:" << category_counts[CAT_VALID_JSON_NOT_DQVN]
                  << " O:" << category_counts[CAT_OVERSIZED_FRAMES]
                  << " H:" << category_counts[CAT_ALMOST_VALID_HELLO]
                  << " E:" << category_counts[CAT_ESTABLISHED_ATTACK]
                  << " T:" << category_counts[CAT_JSON_TOXICITY]
                  << " P:" << category_counts[CAT_PROTOCOL_EDGE]
                  << " C:" << category_counts[CAT_CONNECTION_ABUSE]
                  << " M:" << category_counts[CAT_MULTI_FRAME]
                  << " F:" << category_counts[CAT_FRAME_VIOLATIONS]
                  << " M:" << category_counts[CAT_MALFORMED_BASE64]
                  << " U:" << category_counts[CAT_UTF8_ENCODING]
                  << " K:" << category_counts[CAT_FIELD_MUTATION]
                  << " N:" << category_counts[CAT_NODEHELLO_MUTATION]
                  << " )";
        std::cerr.flush();
    }

    // Print final summary.
    const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - start_time).count();
    std::cerr << "\n\n=== Fuzzer Report ===\n";
    std::cerr << "Duration: " << elapsed << "s\n";
    std::cerr << "Total tests: " << total << "\n";
    std::cerr << "\n";
    std::cerr << "  binary_garbage:      "
              << category_passes[CAT_BINARY_GARBAGE] << "/"
              << category_counts[CAT_BINARY_GARBAGE] << "\n";
    std::cerr << "  valid_json_not_dqvn: "
              << category_passes[CAT_VALID_JSON_NOT_DQVN] << "/"
              << category_counts[CAT_VALID_JSON_NOT_DQVN] << "\n";
    std::cerr << "  oversized_frames:    "
              << category_passes[CAT_OVERSIZED_FRAMES] << "/"
              << category_counts[CAT_OVERSIZED_FRAMES] << "\n";
    std::cerr << "  almost_valid_hello:  "
              << category_passes[CAT_ALMOST_VALID_HELLO] << "/"
              << category_counts[CAT_ALMOST_VALID_HELLO] << "\n";
    std::cerr << "  established_attack:  "
              << category_passes[CAT_ESTABLISHED_ATTACK] << "/"
              << category_counts[CAT_ESTABLISHED_ATTACK] << "\n";
    std::cerr << "  json_toxicity:       "
              << category_passes[CAT_JSON_TOXICITY] << "/"
              << category_counts[CAT_JSON_TOXICITY] << "\n";
    std::cerr << "  protocol_edge:       "
              << category_passes[CAT_PROTOCOL_EDGE] << "/"
              << category_counts[CAT_PROTOCOL_EDGE] << "\n";
    std::cerr << "  connection_abuse:    "
              << category_passes[CAT_CONNECTION_ABUSE] << "/"
              << category_counts[CAT_CONNECTION_ABUSE] << "\n";
    std::cerr << "  multi_frame:         "
              << category_passes[CAT_MULTI_FRAME] << "/"
              << category_counts[CAT_MULTI_FRAME] << "\n";
    std::cerr << "  frame_violations:    "
              << category_passes[CAT_FRAME_VIOLATIONS] << "/"
              << category_counts[CAT_FRAME_VIOLATIONS] << "\n";
    std::cerr << "  malformed_base64:    "
              << category_passes[CAT_MALFORMED_BASE64] << "/"
              << category_counts[CAT_MALFORMED_BASE64] << "\n";
    std::cerr << "  utf8_encoding:       "
              << category_passes[CAT_UTF8_ENCODING] << "/"
              << category_counts[CAT_UTF8_ENCODING] << "\n";
    std::cerr << "  field_mutation:      "
              << category_passes[CAT_FIELD_MUTATION] << "/"
              << category_counts[CAT_FIELD_MUTATION] << "\n";
    std::cerr << "  nodehello_type_mutation: "
              << category_passes[CAT_NODEHELLO_MUTATION] << "/"
              << category_counts[CAT_NODEHELLO_MUTATION] << "\n";

    return 0;
}
