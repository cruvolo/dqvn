// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Hello replay regression tests.
//
// A hello is an accepted inbound message, so its msgId and nonce belong in the
// node's message history.  Without that a captured hello can be replayed
// inside the clock-skew window: the frame was signed by the genuine peer, so
// it passes both the signature check and the trust-on-first-use check without
// the replayer holding any private key, and the duplicate node resolution then
// tears down the genuine peer's established connection.
//
// The expected behavior for a replay is a refused hello: the second connection
// is closed immediately, with no error_v1 and no goodbye_v1, the reason is
// logged, the history is left unchanged, and the first connection keeps
// working.  A hello refused for any other reason (a bad signature, say) must
// not enter the history either, so a corrected copy with the same msgId and
// nonce is still accepted.

#include "test_node_common.h"

#include <Bytes.h>
#include <crypto/Sha256.h>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    // Rewrite one header field of a serialized frame and re-sign the result
    // with `kp`, whose key must be the one the frame presents.  Returns the
    // frame with no trailing newline; callers add one with send_line().
    //
    // This is how the tests build a frame whose msgId differs from the frame it
    // was derived from (a replay with a fresh msgId and the original nonce),
    // or that carries a particular msgId and nonce, while the signature still
    // covers exactly the header that travels.  The input signature is rebuilt
    // the way Message::verify() computes it: the fields
    // msgId|msgType|src|dest|issuedAt|expiresAt|nonce|hash(payload), where
    // hash(payload) is the SHA-256 of the bytes decoded from header.payload.
    std::string
    resign_with_header_field(
        const std::string& frame,
        const std::string& field,
        const std::string& value,
        const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp)
    {
        nlohmann::json hdr = nlohmann::json::parse(frame);
        hdr[field] = value;

        const std::vector<uint8_t> payload_bytes =
            dqvn::Base64::decode(hdr.at("payload").get<std::string>());
        const std::string payload_hash_b64 = dqvn::Base64::encode_urlsafe(
            dqvn::crypto::Sha256::hash(payload_bytes));

        const int64_t expires_at = hdr.contains("expiresAt") && !hdr["expiresAt"].is_null()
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
        hdr["signature"] = dqvn::Base64::encode_urlsafe(
            kp->sign(dqvn::Bytes::from_string(sig_input)));
        return hdr.dump();
    }
}

// Suite for the message-history side of the hello exchange.  Every case spawns
// a node with a private config home, completes a first handshake, then presents
// a second hello, and asserts on what the node does with it.
class HelloReplaySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(HelloReplaySuite);
    CPPUNIT_TEST(testNodeHelloReplayRefused);
    CPPUNIT_TEST(testClientHelloReplayRefused);
    CPPUNIT_TEST(testHelloNonceReplayRefused);
    CPPUNIT_TEST(testRejectedHelloDoesNotEnterHistory);
    CPPUNIT_TEST(testDistinctHellosStillAccepted);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeHelloReplayRefused();
    void testClientHelloReplayRefused();
    void testHelloNonceReplayRefused();
    void testRejectedHelloDoesNotEnterHistory();
    void testDistinctHellosStillAccepted();

private:
    // Spawn a node with `home` as its private config home and wait for its
    // listener.  `home` must outlive the returned process.
    NodeProcess spawn(const TempConfigHome& home)
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--foreground", "--logstderr", "--debug", "--no-discovery",
             "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        return proc;
    }

    // Send a signed ping_v1 over an established connection and assert the
    // node answers with a pong carrying the same id.  This is what proves a
    // refused hello did not tear down the established connection: the
    // duplicate-node resolution would have closed it.
    void assert_connection_usable(
        TcpClient& client,
        const std::string& id,
        const std::string& node_id,
        const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp,
        int ping_id)
    {
        dqvn::ComponentState state(id);
        state.set_keypair(kp);

        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = ping_id;
        dqvn::Message ping_msg(std::move(ping), state, node_id);
        client.send_all(ping_msg.serialize());

        const nlohmann::json response =
            nlohmann::json::parse(client.recv_line());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "the established connection was not answered after a refused hello",
            std::string("pong_v1"),
            response.at("msgType").get<std::string>());
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(response.at("payload").get<std::string>());
        const nlohmann::json pong = nlohmann::json::parse(
            std::string(reinterpret_cast<const char*>(raw.data()), raw.size()));
        CPPUNIT_ASSERT_EQUAL(ping_id, pong.at("id").get<int>());
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(HelloReplaySuite);

void
HelloReplaySuite::testNodeHelloReplayRefused()
{
    // A captured nodeHello_v1 is replayed verbatim on a second connection
    // while the genuine connection is established.  The second connection is
    // part of the same node, so its replay must not close the genuine one.
    TempConfigHome home;
    NodeProcess proc = spawn(home);

    const auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    const std::string hello = make_hello_frame("nodeHello_v1", kp);

    TcpClient genuine(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string node_id = recv_node_id(genuine);
    genuine.send_line(hello);
    CPPUNIT_ASSERT(proc.wait_for_output(
        std::string("hello_wait -> established (nodeHello_v1, id=")
            + kTestNodeId + ")", 3000));

    // The same frame, byte for byte, on a second connection.
    TcpClient replay(AF_INET, kTestPort);
    CPPUNIT_ASSERT(wait_for_output_count(proc, ": accepted", 2, 3000));
    replay.recv_line();
    replay.send_line(hello);

    // Refused as a duplicate: the msgId was accepted once already.
    CPPUNIT_ASSERT(proc.wait_for_output("rejected: [110]", 3000));
    CPPUNIT_ASSERT(proc.wait_for_output("was already seen", 3000));

    // The replay gets no frame at all: no error_v1, no goodbye_v1, just a
    // closed connection.  A reply would be amplification for a hostile peer.
    CPPUNIT_ASSERT_MESSAGE(
        "a replayed hello was answered with a frame",
        !replay.try_recv_line(200).has_value());

    // The genuine connection still works, and it was not resolved away as a
    // duplicate node connection.
    assert_connection_usable(genuine, kTestNodeId, node_id, kp, 4242);
    CPPUNIT_ASSERT_MESSAGE(
        "the replayed hello closed the genuine connection",
        !proc.output_contains("duplicate node connection(s)"));
    CPPUNIT_ASSERT_MESSAGE("the node stopped serving", proc.running());

    genuine.close();
    replay.close();
    proc.stop(2000);
}

void
HelloReplaySuite::testClientHelloReplayRefused()
{
    // The same replay check applies to a clientHello_v1.  Multiple client
    // connections with one id are otherwise legal, so the refusal here is the
    // history and nothing else.
    TempConfigHome home;
    NodeProcess proc = spawn(home);

    const auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    const std::string hello = make_hello_frame("clientHello_v1", kp);

    TcpClient genuine(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string node_id = recv_node_id(genuine);
    genuine.send_line(hello);
    CPPUNIT_ASSERT(proc.wait_for_output(
        std::string("hello_wait -> established (clientHello_v1, id=")
            + kTestClientId + ")", 3000));

    TcpClient replay(AF_INET, kTestPort);
    CPPUNIT_ASSERT(wait_for_output_count(proc, ": accepted", 2, 3000));
    replay.recv_line();
    replay.send_line(hello);

    CPPUNIT_ASSERT(proc.wait_for_output("rejected: [110]", 3000));
    CPPUNIT_ASSERT_MESSAGE(
        "a replayed client hello was answered with a frame",
        !replay.try_recv_line(200).has_value());

    assert_connection_usable(genuine, kTestClientId, node_id, kp, 777);
    CPPUNIT_ASSERT_MESSAGE("the node stopped serving", proc.running());

    genuine.close();
    replay.close();
    proc.stop(2000);
}

void
HelloReplaySuite::testHelloNonceReplayRefused()
{
    // A replayer who holds the signing key (or one of the same id's
    // legitimate connections) can put a fresh msgId on an old hello.  The
    // nonce still identifies it as a replay, so the nonce window, not only the
    // msgId window, must be consulted for a hello.
    TempConfigHome home;
    NodeProcess proc = spawn(home);

    const auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    const std::string hello = make_hello_frame("nodeHello_v1", kp);
    const std::string nonce_replay = resign_with_header_field(
        hello,
        "msgId",
        std::string(kTestNodeId) + "_noncereplay_0001",
        kp);

    TcpClient genuine(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string node_id = recv_node_id(genuine);
    genuine.send_line(hello);
    CPPUNIT_ASSERT(proc.wait_for_output(
        std::string("hello_wait -> established (nodeHello_v1, id=")
            + kTestNodeId + ")", 3000));

    TcpClient replay(AF_INET, kTestPort);
    CPPUNIT_ASSERT(wait_for_output_count(proc, ": accepted", 2, 3000));
    replay.recv_line();
    replay.send_line(nonce_replay);

    CPPUNIT_ASSERT(proc.wait_for_output("rejected: [111]", 3000));
    CPPUNIT_ASSERT_MESSAGE(
        "a hello replaying a nonce was answered with a frame",
        !replay.try_recv_line(200).has_value());

    assert_connection_usable(genuine, kTestNodeId, node_id, kp, 4243);
    CPPUNIT_ASSERT_MESSAGE("the node stopped serving", proc.running());

    genuine.close();
    replay.close();
    proc.stop(2000);
}

void
HelloReplaySuite::testRejectedHelloDoesNotEnterHistory()
{
    // A hello refused for a bad signature must not consume its msgId or nonce.
    // The node refuses the forged copy, then the genuine frame with the same
    // msgId and nonce must still be accepted: if the refusal had recorded the
    // identifiers, this corrected copy would be refused as a replay and a
    // legitimate peer would be locked out by an attacker who merely copied its
    // frame and damaged the signature.
    TempConfigHome home;
    NodeProcess proc = spawn(home);

    const auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    const auto other_kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    const std::string genuine_hello = make_node_hello_as("N_nonpollute1", kp);

    // The presented key no longer matches the signature over the payload.  The
    // fingerprint is rewritten with it, so the payload stays well formed and
    // the stale signature is what refuses the frame (a fingerprint left behind
    // would make the payload itself invalid and test the wrong rule).
    const std::string key_swapped = rewrite_payload_field(
        genuine_hello, "publicKey", other_kp->public_key_pem());
    const std::string forged_hello = rewrite_payload_field(
        key_swapped, "publicKeyFingerprint", other_kp->fingerprint_wire());

    TcpClient forged(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    forged.recv_line();
    forged.send_line(forged_hello);
    // The forged copy is refused in silence -- the failed signature validation
    // is the logged reason -- so it consumes neither the msgId nor the nonce.
    expect_silent_close(forged, proc, "failed validation");

    // The genuine frame carries the same msgId and nonce.  It is accepted.
    TcpClient genuine(AF_INET, kTestPort);
    CPPUNIT_ASSERT(wait_for_output_count(proc, ": accepted", 2, 3000));
    const std::string node_id = recv_node_id(genuine);
    genuine.send_line(genuine_hello);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "hello_wait -> established (nodeHello_v1, id=N_nonpollute1)", 3000));

    assert_connection_usable(genuine, "N_nonpollute1", node_id, kp, 4244);
    CPPUNIT_ASSERT_MESSAGE("the node stopped serving", proc.running());

    forged.close();
    genuine.close();
    proc.stop(2000);
}

void
HelloReplaySuite::testDistinctHellosStillAccepted()
{
    // Recording hellos must not swallow fresh ones: two distinct hellos on two
    // connections both establish.  (Two hellos for the same id would be
    // resolved as duplicates of each other, so the second presents a different
    // id.)
    TempConfigHome home;
    NodeProcess proc = spawn(home);

    const auto kp = std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
    const std::string first_hello = make_node_hello_as("N_distinct1", kp);
    const std::string second_hello = make_node_hello_as("N_distinct2", kp);

    TcpClient first(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
    const std::string node_id = recv_node_id(first);
    first.send_line(first_hello);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "hello_wait -> established (nodeHello_v1, id=N_distinct1)", 3000));

    TcpClient second(AF_INET, kTestPort);
    CPPUNIT_ASSERT(wait_for_output_count(proc, ": accepted", 2, 3000));
    second.recv_line();
    second.send_line(second_hello);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "hello_wait -> established (nodeHello_v1, id=N_distinct2)", 3000));

    assert_connection_usable(first, "N_distinct1", node_id, kp, 4245);
    assert_connection_usable(second, "N_distinct2", node_id, kp, 4246);

    first.close();
    second.close();
    proc.stop(2000);
}