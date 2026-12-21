// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The node's callsign signing key store as the wire reaches it (T45, gh issue
// #38): a callsignSigningKey_v1 that a client publishes is validated, relayed,
// kept in memory and written to one PEM file per fingerprint, nested four
// directories deep under <config dir>/node-callsignPubKeys, a key the node
// refuses is answered with error_v1 and stored nowhere, and a key message that
// arrives a second time (a broadcast reaching the node by another route) is
// dropped in silence (gh issue #57).
//
// These are black-box tests: each spawns the built node with a private
// configuration home, connects a client, publishes a key over the wire and then
// asserts what the node did -- the file it wrote and what the file holds, the
// frames it sent back, the lines it logged, and what it forwarded to a node
// peer.  What a lookup does for a fingerprint that is not in memory -- the disk
// read, the bound on the memory, the change notification a waiting consumer
// gets -- is unit-tested where the store lives, in
// lib/tests/test_callsign_pub_key_store.cpp; what is left here is the part only
// the node can show: that the store is actually fed, and how a frame that feeds
// it is answered.
//
// Every test uses a randomized port and a scratch configuration home, so two
// users on one host can run the suite at the same time.

#include "test_node_common.h"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include <CallsignPubKeyStore.h>
#include <Message.h>
#include <ProtocolErrors.h>
#include <crypto/Ed25519KeyPair.h>
#include <crypto/KeyPair.h>

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

namespace fs = std::filesystem;

using namespace dqvn_node_test;

namespace
{
    // The directory the node keeps its callsign signing keys in, under the
    // configuration directory a spawned node is given: the platform's
    // configuration directory is "<DQVN_CONFIG_HOME>/dqvn", and the store's
    // default is "node-callsignPubKeys" inside it.
    fs::path
    key_store_dir(const TempConfigHome& home)
    {
        return fs::path(home.path()) / "dqvn" / "node-callsignPubKeys";
    }

    // Where the node must keep `fingerprint`'s key file: four directories inside
    // the store directory, one hexadecimal digit of the fingerprint's top 16 bits
    // each and most significant nibble first, then the file named for the whole
    // fingerprint.  Derived here from the fingerprint, so the expectation is not
    // the node's own answer (see CallsignPubKeyStore::key_relative_path()).
    fs::path
    key_file_path(const TempConfigHome& home, const std::string& fingerprint)
    {
        const std::vector<uint8_t> digest = dqvn::Base64::decode(fingerprint);
        CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(32), digest.size());

        static const char kHexDigits[] = "0123456789abcdef";
        fs::path path = key_store_dir(home);
        for (std::size_t i = 0; i < 2; ++i) {
            path /= std::string(1, kHexDigits[(digest[i] >> 4) & 0x0f]);
            path /= std::string(1, kHexDigits[digest[i] & 0x0f]);
        }
        return path / (fingerprint + ".pem");
    }

    // The configuration for a node whose key store the test drives: the built-in
    // "test" network profile, an advertised address (so the node starts without
    // probing the host for a public IP), and the key cache bound the test wants.
    // Returns the path of the file.
    std::string
    write_key_store_config(const TempConfigHome& home, int cache_size)
    {
        const std::string config_path = home.path() + "/callsign-key-config.jsonc";

        nlohmann::json config;
        config["network"] = "test";
        config["node"] = {
            {"advertiseAddr", nlohmann::json::array({"203.0.113.9:16230"})},
            {"callsignPubKeyCacheSize", cache_size},
        };
        config["networks"] = nlohmann::json::array({test_network_params()});
        write_file(config_path, config.dump(2) + "\n");
        return config_path;
    }

    // Start the node on the shared test port with its configuration home
    // pointed at `home`, and wait until it is listening.
    NodeProcess
    start_node(const TempConfigHome& home, const std::string& config_path)
    {
        NodeProcess proc = spawn_node_with_config_home(
            {"--config", config_path, "--foreground", "--logstderr", "--debug",
             "--no-discovery", "--listenPort", std::to_string(kTestPort)},
            home.path());
        CPPUNIT_ASSERT(proc.wait_for_output(
            " port " + std::to_string(kTestPort), 3000));
        return proc;
    }

    // A valid, signed callsignSigningKey_v1 frame as a client publishes it: the
    // shared test client identity signs the header, and the payload carries
    // `public_key_pem` under `fingerprint`.  A test that wants a key the node
    // must refuse passes a PEM and a fingerprint that do not belong together;
    // the frame itself stays valid, so the payload is the only thing wrong with
    // it.
    std::string
    make_callsign_key_frame(const std::string& public_key_pem,
                            const std::string& fingerprint)
    {
        dqvn::ComponentState client(kTestClientId);
        client.set_keypair(test_keypair());

        auto payload = std::make_unique<dqvn::CallsignSigningKeyPayload>();
        payload->publicKey = public_key_pem;
        payload->publicKeyFingerprint = fingerprint;

        // The default dest ("*") is the broadcast a key message is, which is
        // also what makes the node relay it.
        dqvn::Message msg(std::move(payload), client);
        return msg.serialize();
    }

    // The decoded payload of a wire frame: the header's base64 payload field,
    // as the JSON the sender's payload type serialized to.  The header itself
    // is what nlohmann::json::parse() gives of the frame; the payload object
    // comes from the header's `payload` field and is where a payload's own
    // fields (errorNum, publicKeyFingerprint, ...) live.
    nlohmann::json
    decode_payload(const std::string& frame)
    {
        const nlohmann::json header = nlohmann::json::parse(frame);
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(header.at("payload").get<std::string>());
        return nlohmann::json::parse(std::string(raw.begin(), raw.end()));
    }
}

class CallsignSigningKeySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CallsignSigningKeySuite);
    CPPUNIT_TEST(testPublishesAKeyAndStoresItOnDisk);
    CPPUNIT_TEST(testKeyMessageIsNotAnswered);
    CPPUNIT_TEST(testKeyIsRelayedToAnotherNodeConnection);
    CPPUNIT_TEST(testDuplicatedKeyMessageIsNotAnswered);
    CPPUNIT_TEST(testFingerprintMismatchRefusedWithAnError);
    CPPUNIT_TEST(testUnparseableKeyRefusedWithAnError);
    CPPUNIT_TEST(testKeyAlreadyOnDiskIsNotANewArrival);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPublishesAKeyAndStoresItOnDisk();
    void testKeyMessageIsNotAnswered();
    void testKeyIsRelayedToAnotherNodeConnection();
    void testDuplicatedKeyMessageIsNotAnswered();
    void testFingerprintMismatchRefusedWithAnError();
    void testUnparseableKeyRefusedWithAnError();
    void testKeyAlreadyOnDiskIsNotANewArrival();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CallsignSigningKeySuite);

// The path a client's key takes: published over the wire, validated, kept, and
// written to one PEM file named for the fingerprint it is held under, holding
// the public key that fingerprint names.  Nothing is created before the first
// key arrives.
void
CallsignSigningKeySuite::testPublishesAKeyAndStoresItOnDisk()
{
    TempConfigHome home;
    const std::string config_path = write_key_store_config(home, 4);
    NodeProcess proc = start_node(home, config_path);

    // A node that has stored no key has no store directory: it is created with
    // the first key, not at startup.
    CPPUNIT_ASSERT(!fs::exists(key_store_dir(home)));

    TcpClient client(AF_INET, kTestPort);
    answer_hello(client, "clientHello_v1");
    CPPUNIT_ASSERT(wait_for_output_count(proc, "hello_wait -> established", 1, 3000));

    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    client.send_all(make_callsign_key_frame(key.public_key_pem(),
                                            key.fingerprint_wire()));

    // The node logs the arrival against the connection it came in on, and
    // writes the key where a later qsoSubmission_v1 naming the fingerprint will
    // find it.
    CPPUNIT_ASSERT(proc.wait_for_output(
        "callsign signing key " + key.fingerprint_wire() + " from " + kTestClientId
            + " stored",
        3000));

    const fs::path path = key_file_path(home, key.fingerprint_wire());
    CPPUNIT_ASSERT(wait_for_file_contains(path.string(), "BEGIN PUBLIC KEY", 3000));
    const std::unique_ptr<dqvn::crypto::KeyPair> stored =
        dqvn::crypto::KeyPair::load_public_key_pem(read_file(path.string()));
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(), stored->fingerprint_wire());

    // A callsign signing key is public material, so the file the node writes is
    // readable by others rather than owner-only: an operator or another
    // component running as a different user can read the key it published.
    CPPUNIT_ASSERT(!dqvn::Platform::instance().file_is_private(path.string()));
    if (dqvn_test::has_posix_file_modes())
        CPPUNIT_ASSERT_EQUAL(0644UL, dqvn_test::file_mode_bits(path));

    client.close();
    proc.stop(2000);
}

// A key message is a broadcast that asks nothing of the node, so the node
// answers the client nothing: there is no ack type for it (protocol.md), and a
// node that answered one would leave a client waiting for a reply that the
// protocol does not define.
void
CallsignSigningKeySuite::testKeyMessageIsNotAnswered()
{
    TempConfigHome home;
    const std::string config_path = write_key_store_config(home, 4);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    answer_hello(client, "clientHello_v1");
    CPPUNIT_ASSERT(wait_for_output_count(proc, "hello_wait -> established", 1, 3000));

    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    client.send_all(make_callsign_key_frame(key.public_key_pem(),
                                            key.fingerprint_wire()));
    // The wait for the log line makes the negative assertion a fact about a
    // point the node has passed rather than about a moment it may not have
    // reached: the key has been handled, and no frame came back for it.
    CPPUNIT_ASSERT(proc.wait_for_output(
        "callsign signing key " + key.fingerprint_wire() + " from", 3000));
    CPPUNIT_ASSERT_MESSAGE("the node answered a callsignSigningKey_v1",
                           !client.try_recv_line(200));

    client.close();
    proc.stop(2000);
}

// The key is a broadcast, so the node floods it to its other node connections:
// one node in the network holding the key is not enough, and the nodes the
// frame reaches are the ones a submission naming that fingerprint will arrive
// at.
void
CallsignSigningKeySuite::testKeyIsRelayedToAnotherNodeConnection()
{
    TempConfigHome home;
    const std::string config_path = write_key_store_config(home, 4);
    NodeProcess proc = start_node(home, config_path);

    // The client that publishes the key, and a node peer that must receive it.
    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = answer_hello(client, "clientHello_v1");
    TcpClient other_node(AF_INET, kTestPort);
    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                         nlohmann::json::parse(other_node.recv_line())
                             .at("msgType").get<std::string>());
    other_node.send_line(make_node_hello_as("N_node2", test_keypair()));
    CPPUNIT_ASSERT(wait_for_output_count(proc, "hello_wait -> established", 2, 3000));

    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    client.send_all(make_callsign_key_frame(key.public_key_pem(),
                                            key.fingerprint_wire()));

    // The peer receives the frame the node prepared for the next hop: the same
    // key under the same fingerprint, with this node in seenBy and one hop
    // fewer of ttl.
    const std::string frame = other_node.recv_line();
    const nlohmann::json relayed = nlohmann::json::parse(frame);
    CPPUNIT_ASSERT_EQUAL(std::string("callsignSigningKey_v1"),
                         relayed.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string(kTestClientId), relayed.at("src").get<std::string>());
    const std::vector<std::string> seen_by =
        relayed.at("seenBy").get<std::vector<std::string>>();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), seen_by.size());
    CPPUNIT_ASSERT_EQUAL(node_id, seen_by.back());
    CPPUNIT_ASSERT(relayed.at("ttl").get<int>() < 30);

    const nlohmann::json payload = decode_payload(frame);
    CPPUNIT_ASSERT_EQUAL(key.fingerprint_wire(),
                         payload.at("publicKeyFingerprint").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(key.public_key_pem(),
                         payload.at("publicKey").get<std::string>());

    // The node also kept the key it relayed.
    CPPUNIT_ASSERT(proc.wait_for_output(
        "callsign signing key " + key.fingerprint_wire() + " from", 3000));

    client.close();
    other_node.close();
    proc.stop(2000);
}

// A broadcast can reach a node twice when the network has more than one route
// to a peer: the copies travel by different routes and converge on the node
// (gh issue #57).  The later copy must be dropped in silence -- no error_v1
// back to the peer that handed it over, which did nothing wrong, and no second
// relay, which would double the flood at every node it passed through.  The
// same frame sent twice on one connection is the simplest such duplicate: the
// second copy repeats the msgId and the nonce the component's history holds.
void
CallsignSigningKeySuite::testDuplicatedKeyMessageIsNotAnswered()
{
    TempConfigHome home;
    const std::string config_path = write_key_store_config(home, 4);
    NodeProcess proc = start_node(home, config_path);

    // A client to publish the key, and a node peer the node relays it to.
    TcpClient client(AF_INET, kTestPort);
    answer_hello(client, "clientHello_v1");
    TcpClient other_node(AF_INET, kTestPort);
    CPPUNIT_ASSERT_EQUAL(std::string("nodeHello_v1"),
                         nlohmann::json::parse(other_node.recv_line())
                             .at("msgType").get<std::string>());
    other_node.send_line(make_node_hello_as("N_node2", test_keypair()));
    CPPUNIT_ASSERT(wait_for_output_count(proc, "hello_wait -> established", 2, 3000));

    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string frame = make_callsign_key_frame(key.public_key_pem(),
                                                      key.fingerprint_wire());

    client.send_all(frame);
    CPPUNIT_ASSERT(proc.wait_for_output(
        "callsign signing key " + key.fingerprint_wire() + " from", 3000));
    const std::string relayed = other_node.recv_line();
    CPPUNIT_ASSERT_EQUAL(std::string("callsignSigningKey_v1"),
                         nlohmann::json::parse(relayed).at("msgType").get<std::string>());

    // The same frame again: the copy the other route would have delivered.
    client.send_all(frame);

    // The node handles the duplicate -- it logs the drop -- and neither answers
    // the client nor relays the copy onward.  Both waits are what make the
    // negative assertions facts about a point the node has passed rather than
    // about a moment it may not have reached.
    CPPUNIT_ASSERT(proc.wait_for_output("already handled; dropped without an error reply", 3000));
    CPPUNIT_ASSERT_MESSAGE("the node answered a duplicate broadcast with a frame",
                           !client.try_recv_line(200));
    CPPUNIT_ASSERT_MESSAGE("the node relayed a duplicate broadcast onward",
                           !other_node.try_recv_line(200));

    client.close();
    other_node.close();
    proc.stop(2000);
}

// The DQ8 check as the node's store applies it, over the wire: a key whose PEM
// and fingerprint disagree is refused with error_v1 (ERR_PAYLOAD_INVALID) and
// stored nowhere, so a node can never resolve a fingerprint to a key that is not
// the one the station published.
void
CallsignSigningKeySuite::testFingerprintMismatchRefusedWithAnError()
{
    TempConfigHome home;
    const std::string config_path = write_key_store_config(home, 4);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    answer_hello(client, "clientHello_v1");
    CPPUNIT_ASSERT(wait_for_output_count(proc, "hello_wait -> established", 1, 3000));

    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const dqvn::crypto::Ed25519KeyPair other = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string frame =
        make_callsign_key_frame(key.public_key_pem(), other.fingerprint_wire());
    const std::string msg_id =
        nlohmann::json::parse(frame).at("msgId").get<std::string>();
    client.send_all(frame);

    // The refusal is an error_v1 addressed to the frame that caused it, naming
    // ERR_PAYLOAD_INVALID, and the link stays up.
    const std::string reply = client.recv_line();
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         nlohmann::json::parse(reply).at("msgType").get<std::string>());
    const nlohmann::json error = decode_payload(reply);
    CPPUNIT_ASSERT_EQUAL(msg_id, error.at("inResponseTo").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
                         error.at("errorNum").get<int>());
    // The peer is told which check failed, not just a number.
    CPPUNIT_ASSERT(std::string(error.at("errorMsg").get<std::string>())
                       .find("does not match the publicKey") != std::string::npos);
    CPPUNIT_ASSERT(proc.wait_for_output("message validation failed", 3000));

    // Neither key is held: not the one the frame carried, and not the
    // fingerprint it claimed.
    CPPUNIT_ASSERT(!fs::exists(key_file_path(home, other.fingerprint_wire())));
    CPPUNIT_ASSERT(!fs::exists(key_file_path(home, key.fingerprint_wire())));

    client.close();
    proc.stop(2000);
}

// A payload that is not a public key at all is refused the same way, and the
// file it would have been stored in is never created.
void
CallsignSigningKeySuite::testUnparseableKeyRefusedWithAnError()
{
    TempConfigHome home;
    const std::string config_path = write_key_store_config(home, 4);
    NodeProcess proc = start_node(home, config_path);

    TcpClient client(AF_INET, kTestPort);
    answer_hello(client, "clientHello_v1");
    CPPUNIT_ASSERT(wait_for_output_count(proc, "hello_wait -> established", 1, 3000));

    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    client.send_all(make_callsign_key_frame("this is not a public key",
                                            key.fingerprint_wire()));

    const std::string reply = client.recv_line();
    CPPUNIT_ASSERT_EQUAL(std::string("error_v1"),
                         nlohmann::json::parse(reply).at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<int>(dqvn::ERR_PAYLOAD_INVALID),
                         decode_payload(reply).at("errorNum").get<int>());
    CPPUNIT_ASSERT(!fs::exists(key_store_dir(home)));

    client.close();
    proc.stop(2000);
}

// The disk is the store and the memory is only a cache over it: a node that
// restarts with the keys still on disk already holds the key, so the next time
// the same key is published the node reports it as held rather than storing it
// again.  This is the restart requirement of the issue, seen from the wire.
void
CallsignSigningKeySuite::testKeyAlreadyOnDiskIsNotANewArrival()
{
    TempConfigHome home;
    const std::string config_path = write_key_store_config(home, 4);
    const dqvn::crypto::Ed25519KeyPair key = dqvn::crypto::Ed25519KeyPair::generate();
    const std::string fingerprint = key.fingerprint_wire();

    {
        NodeProcess proc = start_node(home, config_path);
        TcpClient client(AF_INET, kTestPort);
        answer_hello(client, "clientHello_v1");
        CPPUNIT_ASSERT(wait_for_output_count(proc, "hello_wait -> established", 1, 3000));
        client.send_all(make_callsign_key_frame(key.public_key_pem(), fingerprint));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "callsign signing key " + fingerprint + " from " + kTestClientId
                + " stored",
            3000));
        client.close();
        proc.stop(2000);
    }

    // The key file outlives the node that wrote it.
    const fs::path path = key_file_path(home, fingerprint);
    CPPUNIT_ASSERT(fs::exists(path));
    const std::string written = read_file(path.string());

    // A second node, same configuration home: an empty cache and the file on
    // disk.  The key it is offered is already held, so it is not stored again
    // and the file is left as the first node wrote it.
    NodeProcess proc = start_node(home, config_path);
    TcpClient client(AF_INET, kTestPort);
    answer_hello(client, "clientHello_v1");
    CPPUNIT_ASSERT(wait_for_output_count(proc, "hello_wait -> established", 1, 3000));
    client.send_all(make_callsign_key_frame(key.public_key_pem(), fingerprint));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "callsign signing key " + fingerprint + " from " + kTestClientId
            + " already held",
        3000));

    // The file is the one the first node wrote, unchanged.
    CPPUNIT_ASSERT_EQUAL(written, read_file(path.string()));

    client.close();
    proc.stop(2000);
}
