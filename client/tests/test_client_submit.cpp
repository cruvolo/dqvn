// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Black-box tests for the client's submission path: the callsign signing key
// it publishes to a node, and the frames it prints instead of sending (gh issue
// #53).  The command under test is `test-submission`, run against a fake node
// that completes the handshake, so the frame the client sends can be read and
// checked field by field.
//
// The client's own key store, and which key the command selects for --mycall,
// are covered in test_client_keys.cpp; what is checked here is the message
// built from that key: its type, destination, ttl, signature, and that it
// carries neither the callsign nor its holder (protocol.md requires the key
// publish to be anonymous).  Sending the submissions themselves is the next
// step of the milestone and is not implemented yet, so what the command prints
// is asserted to be exactly the submissions, unsent.

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "test_client_common.h"
#include "test_support.h"

#include <Message.h>
#include <crypto/Ed25519KeyPair.h>
#include <crypto/KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace
{

using namespace dqvn_client_test;

// The fake node serves one client: greet it, capture the clientHello_v1 frame
// (which carries the client's identity key), and then read frames until the
// callsignSigningKey_v1 arrives.  Results are written through pointers the
// caller holds, so the caller can assert on what did and did not arrive.
void
serve_key_publish(dqvn_test::TcpListener& listener,
                  const std::string& fake_node_id,
                  uint16_t fake_port,
                  const dqvn::crypto::Ed25519KeyPair& node_key,
                  std::atomic<bool>& greeted,
                  std::string* hello_frame,
                  std::string* key_frame)
{
    dqvn::ComponentState server_state(fake_node_id);
    const std::string hello = greet_client(listener, server_state, fake_port, node_key);
    if (hello.empty())
        return;
    greeted.store(true);
    *hello_frame = hello;
    *key_frame = read_until_frame(listener, "callsignSigningKey_v1");
    listener.close_connection();
}

// The identity key the client greeted with, parsed from its clientHello_v1
// frame: what a node verifies the client's later frames against.
std::shared_ptr<const dqvn::crypto::KeyPair>
client_identity_key(const std::string& hello_frame)
{
    const dqvn::Message hello = dqvn::Message::deserialize(hello_frame);
    const auto& payload =
        static_cast<const dqvn::ClientHelloPayload&>(hello.payload());
    return dqvn::crypto::KeyPair::load_public_key_pem(payload.publicKey);
}

// The decoded callsignSigningKey_v1 payload of a frame.
dqvn::CallsignSigningKeyPayload
key_payload_of(const std::string& frame)
{
    const dqvn::Message msg = dqvn::Message::deserialize(frame);
    return static_cast<const dqvn::CallsignSigningKeyPayload&>(msg.payload());
}

} // namespace

// Suite for the frame the client publishes before it submits anything.
class ClientSubmitSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientSubmitSuite);
    CPPUNIT_TEST(testPublishesTheCallsignSigningKey);
    CPPUNIT_TEST(testPublishedKeySignatureAndAnonymity);
    CPPUNIT_TEST(testPrintsTheSubmissionsUnsent);
    CPPUNIT_TEST(testDryRunPrintsEveryFrameAndContactsNoNode);
    CPPUNIT_TEST(testTraceLogsThePublishedKey);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPublishesTheCallsignSigningKey();
    void testPublishedKeySignatureAndAnonymity();
    void testPrintsTheSubmissionsUnsent();
    void testDryRunPrintsEveryFrameAndContactsNoNode();
    void testTraceLogsThePublishedKey();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientSubmitSuite);

// The run's shape: the client dials the fake node, greets it, and sends a
// callsignSigningKey_v1 naming the key the submissions are signed under -- the
// key the store holds for --mycall, by fingerprint, with dest "*" so the node
// relays it to its peers.
void
ClientSubmitSuite::testPublishesTheCallsignSigningKey()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    std::atomic<bool> greeted(false);
    std::string hello_frame;
    std::string key_frame;
    std::thread server(serve_key_publish,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(greeted),
                       &hello_frame,
                       &key_frame);

    const dqvn::crypto::Ed25519KeyPair callsign_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", callsign_key);
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(home.path(), {
        "test-submission",
        "--config", cfg.path(),
        "--no-discovery",
        // Quiet, so standard output is the submission document alone and the
        // test can parse it: the log shares that stream by default.
        "--quiet",
        "--mycall", "K1ABC",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
    });
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err + r.out, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", greeted.load());
    CPPUNIT_ASSERT_MESSAGE("the callsignSigningKey_v1 frame never arrived",
                           !key_frame.empty());

    const dqvn::Message msg = dqvn::Message::deserialize(key_frame);
    CPPUNIT_ASSERT_EQUAL(std::string("callsignSigningKey_v1"), msg.header().msgType);
    // A broadcast: the node keeps the key and relays the frame onward, so one
    // node is enough to publish it.
    CPPUNIT_ASSERT_EQUAL(std::string("*"), msg.header().dest);
    // The client's own id originates the frame, and the broadcast default ttl
    // (also the shipped client.initialTtlMultihop) gives it the full budget.
    CPPUNIT_ASSERT_EQUAL(std::string("C_"), msg.header().src.substr(0, 2));
    CPPUNIT_ASSERT_EQUAL(30, msg.header().ttl);

    // The payload names the callsign key the store holds, by PEM and by
    // fingerprint, and nothing else.
    const dqvn::CallsignSigningKeyPayload payload = key_payload_of(key_frame);
    CPPUNIT_ASSERT_EQUAL(callsign_key.public_key_pem(), payload.publicKey);
    CPPUNIT_ASSERT_EQUAL(callsign_key.fingerprint_wire(),
                         payload.publicKeyFingerprint);
    CPPUNIT_ASSERT(payload.validate().empty());

    // The published key is the one the submissions name, which is what makes
    // the pair usable: a node holds the key the submissions reference.
    const nlohmann::json submissions = nlohmann::json::parse(r.out);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), submissions.size());
    for (const nlohmann::json& submission : submissions) {
        CPPUNIT_ASSERT_EQUAL(callsign_key.fingerprint_wire(),
                             submission["publicKeyFingerprint"].get<std::string>());
    }
}

// The frame a node actually validates: the client's identity signature over
// the payload, and the callsign's absence.  protocol.md is explicit that the
// callsign, and the identity of its holder, must not appear in the message --
// the key is referenced by fingerprint alone, so publishing it reveals nothing
// about who holds it.
void
ClientSubmitSuite::testPublishedKeySignatureAndAnonymity()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    std::atomic<bool> greeted(false);
    std::string hello_frame;
    std::string key_frame;
    std::thread server(serve_key_publish,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(greeted),
                       &hello_frame,
                       &key_frame);

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("W1AW/3", dqvn::crypto::Ed25519KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(home.path(), {
        "test-submission",
        "--config", cfg.path(),
        "--no-discovery",
        "--quiet",
        "--mycall", "W1AW/3",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
    });
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", greeted.load());
    CPPUNIT_ASSERT_MESSAGE("the callsignSigningKey_v1 frame never arrived",
                           !key_frame.empty());

    // The signature is the client's own identity signature, over the payload
    // bytes as they travel: the same two checks a node applies to the frame.
    const dqvn::Message msg = dqvn::Message::deserialize(key_frame);
    CPPUNIT_ASSERT(msg.verify(*client_identity_key(hello_frame)));

    // Neither spelling of the callsign, nor the file the key is stored in,
    // appears anywhere in the frame -- and neither does the client's own id in
    // the payload, which carries only the key and its fingerprint.
    for (const char* secret : {"W1AW", "w1aw", "W1AW/3", "W1AW_3"}) {
        CPPUNIT_ASSERT_MESSAGE(std::string("the frame leaks \"") + secret + "\"",
                               !contains(key_frame, secret));
    }
}

// A plain run prints the submissions it built, and only those: sending them is
// the next step of the milestone, so the operator gets the frames the run did
// not send.
void
ClientSubmitSuite::testPrintsTheSubmissionsUnsent()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    std::atomic<bool> greeted(false);
    std::string hello_frame;
    std::string key_frame;
    std::thread server(serve_key_publish,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(greeted),
                       &hello_frame,
                       &key_frame);

    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(home.path(), {
        "test-submission",
        "--config", cfg.path(),
        "--no-discovery",
        "--quiet",
        "--mycall", "K1ABC",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
    });
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, 0, r.exit_code);
    const nlohmann::json printed = nlohmann::json::parse(r.out);
    CPPUNIT_ASSERT(printed.is_array());
    // Three submissions, one per timestamp bucket, and no key frame: the key
    // frame is what the run published, not something it prints.  --dry-run
    // prints every frame instead.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3), printed.size());
    for (const nlohmann::json& submission : printed) {
        CPPUNIT_ASSERT(submission.contains("matchHash"));
        CPPUNIT_ASSERT(submission.contains("publicKeyFingerprint"));
        CPPUNIT_ASSERT(!submission.contains("publicKey"));
    }
}

// --dry-run is the offline mode: every frame the client would send is printed,
// the callsignSigningKey_v1 message first and the submissions after it, and no
// node is contacted at all.
void
ClientSubmitSuite::testDryRunPrintsEveryFrameAndContactsNoNode()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();

    // The configuration is the one the fake node advertises, so a run that did
    // dial would complete its handshake rather than fail it.
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", dqvn::crypto::Ed25519KeyPair::generate());
    // The peer cache holds the fake node, so a run that dialed would reach it
    // and this test would see the connection.
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(home.path(), {
        "test-submission",
        "--dry-run",
        "--config", cfg.path(),
        "--no-discovery",
        "--quiet",
        "--mycall", "K1ABC",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
    });

    // The client has exited by now, so an accepted connection would have had to
    // happen before this call.  A run that dialed leaves one waiting.
    CPPUNIT_ASSERT_MESSAGE("--dry-run contacted the fake node",
                           !listener.accept_one(2000));

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, 0, r.exit_code);
    const nlohmann::json printed = nlohmann::json::parse(r.out);
    // One key frame and three submissions, in the order they would be sent.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(4), printed.size());
    CPPUNIT_ASSERT(printed[0].contains("publicKey"));
    CPPUNIT_ASSERT(printed[0].contains("publicKeyFingerprint"));
    CPPUNIT_ASSERT(!printed[0].contains("matchHash"));
    for (std::size_t i = 1; i < printed.size(); ++i) {
        CPPUNIT_ASSERT(printed[i].contains("matchHash"));
        CPPUNIT_ASSERT_EQUAL(printed[0]["publicKeyFingerprint"].get<std::string>(),
                             printed[i]["publicKeyFingerprint"].get<std::string>());
    }
}

// --trace shows every message with the existing logging: the frame the client
// sent is printed in full by the connection layer, which is how the published
// key is inspected on a real run, where the command prints only the submissions.
void
ClientSubmitSuite::testTraceLogsThePublishedKey()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t fake_port = listener.port();
    const std::string fake_node_id = "N_fakenode";
    const dqvn::crypto::Ed25519KeyPair node_key =
        dqvn::crypto::Ed25519KeyPair::generate();

    std::atomic<bool> greeted(false);
    std::string hello_frame;
    std::string key_frame;
    std::thread server(serve_key_publish,
                       std::ref(listener),
                       std::cref(fake_node_id),
                       fake_port,
                       std::cref(node_key),
                       std::ref(greeted),
                       &hello_frame,
                       &key_frame);

    const dqvn::crypto::Ed25519KeyPair callsign_key =
        dqvn::crypto::Ed25519KeyPair::generate();
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));
    const TempKeyHome home("K1ABC", callsign_key);
    seed_loopback_peer(home.path(), fake_port);

    const CommandResult r = run_client_in_config_home(home.path(), {
        "test-submission",
        "--trace",
        "--config", cfg.path(),
        "--no-discovery",
        "--mycall", "K1ABC",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
    });
    server.join();

    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not greet the fake node", greeted.load());
    // The trace of the outgoing frame: the message type, and the key it carries.
    CPPUNIT_ASSERT_MESSAGE("--trace did not log the outgoing key message",
                           contains(r.out, "Outgoing message to"));
    CPPUNIT_ASSERT(contains(r.out, "callsignSigningKey_v1"));
    CPPUNIT_ASSERT(contains(r.out, callsign_key.fingerprint_wire()));

    // The run's own report of what it published, naming the node it published
    // to.  (This is a report check, not a guard on how the id reaches the
    // completion: a capture that outlives its parameter reads freed memory,
    // which a black-box test cannot force.)
    CPPUNIT_ASSERT(contains(r.out, "published the callsign signing key"));
    CPPUNIT_ASSERT_MESSAGE("the publish line names no node: " + r.out,
                           contains(r.out, "to N_fakenode"));
}
