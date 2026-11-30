// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The networkParams object a nodeHello_v1 requires, as the listening node
// enforces it: a hello that omits the field or sends a malformed one is
// refused as a bad payload, in silence, with the reason logged, and the node
// keeps serving.  The other hello validation suites live in
// test_node_peer.cpp (public key, id grammar, TOFU) and test_node_header_type.cpp.

#include "test_node_common.h"

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

// ---------------------------------------------------------------------------
// NodeHelloNetworkParamsSuite: the networkParams object a nodeHello_v1 requires
// ---------------------------------------------------------------------------
// protocol.md ("Node Hello") requires every nodeHello_v1 to carry a
// networkParams object, and requires the object to have a shape the receiver
// can compare against its own network: a name, the bucket geometry
// (bucketSize_min, numBuckets), and hashProfiles entries with first_year,
// last_year, algorithm, and a "params" object.  The rule lives in
// NodeHelloPayload::validate(), so a hello that omits the field or sends a
// malformed one is refused as a payload error (ERR_PAYLOAD_INVALID) before any
// consumer reads it.  This suite pins the listener's side of that: the
// connection is closed in silence (the hello refusal policy, so a hostile peer
// cannot buy a response), the reason is logged, nothing is pinned or
// established, and the node keeps serving.
//
// A well-formed object whose values differ from the local network is a
// different outcome -- ERR_NETWORK_MISMATCH (200) with an error_v1 and a
// goodbye -- which do_network_mismatch_test() covers above.  The two must not
// be confused: before this rule existed, a missing or wrong-typed object drew
// the 200 path, telling the peer its network differed when its payload was not
// even readable.
class NodeHelloNetworkParamsSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeHelloNetworkParamsSuite);
    CPPUNIT_TEST(testAbsentNetworkParamsRejected);
    CPPUNIT_TEST(testEmptyObjectRejected);
    CPPUNIT_TEST(testNonObjectRejected);
    CPPUNIT_TEST(testMissingFieldRejected);
    CPPUNIT_TEST(testEmptyHashProfilesRejected);
    CPPUNIT_TEST(testMalformedProfileRejected);
    CPPUNIT_TEST(testWellFormedParamsAccepted);
    CPPUNIT_TEST_SUITE_END();

public:
    void testAbsentNetworkParamsRejected();
    void testEmptyObjectRejected();
    void testNonObjectRejected();
    void testMissingFieldRejected();
    void testEmptyHashProfilesRejected();
    void testMalformedProfileRejected();
    void testWellFormedParamsAccepted();

private:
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

    // Connect, read the node's greeting, and return the networkParams it
    // advertises.  Building the test peer's hello from this keeps the test
    // independent of which salts the configured network uses: the object the
    // node advertises is the one it accepts, by construction.
    nlohmann::json greeting_params(NodeProcess& proc, TcpClient& client)
    {
        CPPUNIT_ASSERT(proc.wait_for_output("sending nodeHello_v1", 3000));
        const std::string line = client.recv_line(3000);
        CPPUNIT_ASSERT(!line.empty());
        const dqvn::Message hello = dqvn::Message::deserialize(line);
        const auto& payload =
            static_cast<const dqvn::NodeHelloPayload&>(hello.payload());
        CPPUNIT_ASSERT(payload.networkParams.is_object());
        return payload.networkParams;
    }

    // Send a nodeHello_v1 carrying `network_params` and assert the whole
    // refusal: no response frame, the logged reason, a closed connection, no
    // pin or established state, and a node still serving.  `log_detail` is the
    // part of the payload validation message that names what was wrong.
    void expect_params_rejected(const nlohmann::json& network_params,
                                const std::string& log_detail)
    {
        TempConfigHome home;
        NodeProcess proc = spawn(home);

        TcpClient client(AF_INET, kTestPort);
        const nlohmann::json advertised = greeting_params(proc, client);

        client.send_line(make_node_hello_with_network(network_params, nullptr));

        // A refused hello is dropped in silence: no error_v1, no goodbye_v1.
        // The frame would arrive well inside the 500 ms wait if it were sent.
        const std::optional<std::string> reply = client.try_recv_line(500);
        CPPUNIT_ASSERT_MESSAGE(
            "a refused hello was answered: "
                + (reply ? *reply : std::string()),
            !reply);

        // The reason appears in the log, and the connection is closed.
        CPPUNIT_ASSERT(proc.wait_for_output(log_detail, 3000));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "closing connection without a response", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output(": closed", 3000));

        // Nothing was established, and no identity was pinned.
        CPPUNIT_ASSERT_MESSAGE(
            "the refused hello established",
            !contains(proc.err(),
                      "hello_wait -> established (nodeHello_v1, id="
                          + std::string(kTestNodeId) + ")"));
        const std::string cache =
            read_file(home.path() + "/dqvn/peer-cache.json");
        CPPUNIT_ASSERT_MESSAGE("the refused peer was pinned: " + cache,
                               !contains(cache, kTestNodeId));

        // The node kept serving: a fresh connection with a valid hello
        // establishes.
        TcpClient second(AF_INET, kTestPort);
        second.recv_line(3000);
        second.send_line(make_node_hello_with_network(advertised, test_keypair()));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (nodeHello_v1, id="
                + std::string(kTestNodeId) + ")",
            3000));

        client.close();
        second.close();
        proc.stop(2000);
    }
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeHelloNetworkParamsSuite);

void
NodeHelloNetworkParamsSuite::testAbsentNetworkParamsRejected()
{
    // A null value is what the builder emits when the field is omitted
    // entirely, which is the case protocol.md forbids.
    expect_params_rejected(nlohmann::json(),
                           "networkParams is missing");
}

void
NodeHelloNetworkParamsSuite::testEmptyObjectRejected()
{
    expect_params_rejected(nlohmann::json::object(),
                           "networkParams is empty");
}

void
NodeHelloNetworkParamsSuite::testNonObjectRejected()
{
    // A present value of another type is a shape error, not an
    // incompatibility: the object cannot be read at all.
    expect_params_rejected(nlohmann::json("test"), "is not a JSON object");
    expect_params_rejected(nlohmann::json::array({"test"}),
                           "is not a JSON object");
    expect_params_rejected(nlohmann::json(7), "is not a JSON object");
}

void
NodeHelloNetworkParamsSuite::testMissingFieldRejected()
{
    {
        nlohmann::json np = test_network_params();
        np.erase("name");
        expect_params_rejected(np, "is missing \"name\"");
    }
    {
        nlohmann::json np = test_network_params();
        np.erase("bucketSize_min");
        expect_params_rejected(np, "is missing \"bucketSize_min\"");
    }
    {
        nlohmann::json np = test_network_params();
        np.erase("numBuckets");
        expect_params_rejected(np, "is missing \"numBuckets\"");
    }
    {
        nlohmann::json np = test_network_params();
        np.erase("hashProfiles");
        expect_params_rejected(np, "is missing \"hashProfiles\"");
    }
    {
        nlohmann::json np = test_network_params();
        np["numBuckets"] = "3";
        expect_params_rejected(np, "\"numBuckets\" is not an integer");
    }
}

void
NodeHelloNetworkParamsSuite::testEmptyHashProfilesRejected()
{
    // A network with no profiles cannot compute a match hash, so a hello that
    // advertises an empty set describes a network that does not exist.  It is
    // refused as a bad payload, the same as a missing field: a node has nothing
    // to advertise when its configuration carries no profiles, and the same
    // rule stops it from sending such a hello (validate_outgoing()).
    nlohmann::json np = test_network_params();
    np["hashProfiles"] = nlohmann::json::array();
    expect_params_rejected(np, "\"hashProfiles\" is empty");
}

void
NodeHelloNetworkParamsSuite::testMalformedProfileRejected()
{
    {
        nlohmann::json np = test_network_params();
        np["hashProfiles"][0].erase("algorithm");
        expect_params_rejected(np, "is missing \"algorithm\"");
    }
    {
        nlohmann::json np = test_network_params();
        np["hashProfiles"][0]["params"] = "1.3";
        expect_params_rejected(np, "\"params\" is not a JSON object");
    }
    {
        nlohmann::json np = test_network_params();
        np["hashProfiles"][0] = "argon2id";
        expect_params_rejected(np, "hashProfiles[0] is not a JSON object");
    }
}

void
NodeHelloNetworkParamsSuite::testWellFormedParamsAccepted()
{
    // The negative cases above are only meaningful if a well-formed object
    // establishes, so send the object the node itself advertises and require
    // the connection to come up.
    TempConfigHome home;
    NodeProcess proc = spawn(home);

    TcpClient client(AF_INET, kTestPort);
    const nlohmann::json advertised = greeting_params(proc, client);

    client.send_line(make_node_hello_with_network(advertised, test_keypair()));
    CPPUNIT_ASSERT(proc.wait_for_output(
        "hello_wait -> established (nodeHello_v1, id="
            + std::string(kTestNodeId) + ")",
        3000));

    client.close();
    proc.stop(2000);
}

