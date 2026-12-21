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
    CPPUNIT_TEST(testPeerNarrowedPastCoverageRejected);
    CPPUNIT_TEST(testPeerMovedFirstYearForwardRejected);
    CPPUNIT_TEST(testPeerCoverageGapRejected);
    CPPUNIT_TEST(testLocalFutureYearWarnedAndAccepted);
    CPPUNIT_TEST_SUITE_END();

public:
    void testAbsentNetworkParamsRejected();
    void testEmptyObjectRejected();
    void testNonObjectRejected();
    void testMissingFieldRejected();
    void testEmptyHashProfilesRejected();
    void testMalformedProfileRejected();
    void testWellFormedParamsAccepted();
    void testPeerNarrowedPastCoverageRejected();
    void testPeerMovedFirstYearForwardRejected();
    void testPeerCoverageGapRejected();
    void testLocalFutureYearWarnedAndAccepted();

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
        const std::optional<std::string> reply = client.try_recv_line(200);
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

    // A hash profile with the given year range, for building a peer's
    // hashProfiles set in the year-coverage tests.
    static nlohmann::json coverage_profile(int first_year, int last_year)
    {
        nlohmann::json profile;
        profile["first_year"] = first_year;
        profile["last_year"] = last_year;
        profile["algorithm"] = "argon2id";
        profile["params"] = {{"version", "1.3"},
                             {"iterations", 2},
                             {"memory_mib", 512},
                             {"parallelism", 4},
                             {"salt", "SALT_COVERAGE_TEST"}};
        return profile;
    }

    // Send a nodeHello_v1 carrying `network_params` and assert the node answers
    // with error_v1 (200, ERR_NETWORK_MISMATCH) followed by a goodbye, naming
    // `detail_fragment` in the error text, and keeps serving.  `network_params`
    // is a modified copy of the object the node advertises, so the values that
    // are not under test match by construction.
    void expect_network_mismatch(const nlohmann::json& network_params,
                                 const std::string& detail_fragment)
    {
        TempConfigHome home;
        NodeProcess proc = spawn(home);

        TcpClient client(AF_INET, kTestPort);
        greeting_params(proc, client);
        client.send_line(make_node_hello_with_network(network_params, nullptr));

        nlohmann::json err_payload;
        try {
            err_payload = recv_error_and_goodbye(client);
        } catch (const std::exception& e) {
            CPPUNIT_FAIL(std::string("expected error_v1+goodbye_v1, got: ")
                         + e.what());
        }
        CPPUNIT_ASSERT_EQUAL(200, err_payload.at("errorNum").get<int>());
        const std::string error_msg = err_payload.at("errorMsg").get<std::string>();
        CPPUNIT_ASSERT_MESSAGE("errorMsg was: " + error_msg,
                               contains(error_msg, detail_fragment));

        client.close();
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

void
NodeHelloNetworkParamsSuite::testPeerNarrowedPastCoverageRejected()
{
    // The peer's ratchet is contiguous but stops years before the current one.
    // A QSO from a dropped year can be submitted now, and the peer could not
    // hash it, so the hello is refused with ERR_NETWORK_MISMATCH (200) and a
    // goodbye rather than establishing a connection that cannot validate those
    // QSOs.
    nlohmann::json np = test_network_params();
    np["hashProfiles"] = nlohmann::json::array({np["hashProfiles"][0]});
    np["hashProfiles"][0]["last_year"] = 2020;

    expect_network_mismatch(np, "hashProfile missing for year 2021");
    expect_network_mismatch(np, "the peer has no profile covering it");
}

void
NodeHelloNetworkParamsSuite::testPeerMovedFirstYearForwardRejected()
{
    // Moving first_year forward is the other way to shrink coverage: the peer's
    // ratchet stays contiguous but the early years are gone.
    nlohmann::json np = test_network_params();
    np["hashProfiles"][0]["first_year"] = np["hashProfiles"][0]["last_year"].get<int>();

    expect_network_mismatch(np, "hashProfile missing for year 0");
}

void
NodeHelloNetworkParamsSuite::testPeerCoverageGapRejected()
{
    // A hole in the peer's ratchet: its first profile ends at 2026 and the next
    // starts at 2028, so no profile covers 2027.  Whether a year is missing in
    // the past or the future, a hole means a QSO dated in it cannot be hashed,
    // so it is a mismatch.
    nlohmann::json np = test_network_params();
    const int first_last = np["hashProfiles"][0]["last_year"].get<int>();
    np["hashProfiles"] = nlohmann::json::array(
        {np["hashProfiles"][0], coverage_profile(first_last + 2, first_last + 2)});

    expect_network_mismatch(np, "hashProfile coverage gap");
    expect_network_mismatch(np, "peer has no profile for year "
                                    + std::to_string(first_last + 1));
}

void
NodeHelloNetworkParamsSuite::testLocalFutureYearWarnedAndAccepted()
{
    // The local network has planned a year the peer has not adopted yet.  The
    // year is in the future, so no QSO can carry its date: the hello is
    // accepted, with a warn line naming the year and the profile the peer is
    // missing (protocol.md "Node Hello").
    TempConfigHome home;
    NodeProcess proc = spawn(home);

    TcpClient client(AF_INET, kTestPort);
    nlohmann::json np = greeting_params(proc, client);
    CPPUNIT_ASSERT_MESSAGE("the node advertises more than one hashProfile",
                           np["hashProfiles"].size() > 1);

    int last_year = 0;
    for (const nlohmann::json& profile : np["hashProfiles"])
        last_year = std::max(last_year, profile["last_year"].get<int>());

    // Drop the final profile, leaving a contiguous set that stops one year
    // earlier than the local network's.
    nlohmann::json trimmed = nlohmann::json::array();
    for (const nlohmann::json& profile : np["hashProfiles"]) {
        if (profile["last_year"].get<int>() != last_year)
            trimmed.push_back(profile);
    }
    np["hashProfiles"] = trimmed;

    client.send_line(make_node_hello_with_network(np, nullptr));

    CPPUNIT_ASSERT(proc.wait_for_output(
        "hello_wait -> established (nodeHello_v1, id="
            + std::string(kTestNodeId) + ")",
        3000));
    CPPUNIT_ASSERT(contains(proc.err(),
                            "hashProfile year " + std::to_string(last_year)));
    CPPUNIT_ASSERT(contains(proc.err(), "the peer has no profile"));

    client.close();
    proc.stop(2000);
}

