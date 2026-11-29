// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// The types of the relay-mutable header fields at the node's wire boundary.
//
// seenBy and sourceRoute are not part of the signature, so a frame may
// legitimately rewrite them in transit and the signature still verifies.  The
// parser must nevertheless hold them to the types protocol.md "Header" gives
// them: a present non-array seenBy (including null) is ERR_BAD_FIELD, not an
// empty list that the receiver later reports as ERR_SEENBY_INVALID, and a
// wrong-typed sourceRoute is ERR_BAD_FIELD rather than a silently dropped
// route.  A null sourceRoute is legal on a one-hop message, where it means
// "no route".
//
// Each bad value is sent on a fresh connection: a header parse failure makes
// the node answer with error_v1 and then close the link (the established-state
// link policy is task 6, not this test), so one connection could not carry
// several cases.

#include "test_node_common.h"

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    // Reparse `msg`'s wire frame with one header field replaced.  seenBy and
    // sourceRoute are not part of the signature, so the frame still verifies.
    std::string
    frame_with_header_value(const dqvn::Message& msg,
                            const std::string& field,
                            const nlohmann::json& value)
    {
        nlohmann::json frame = nlohmann::json::parse(msg.serialize());
        frame[field] = value;
        return frame.dump() + "\n";
    }

    // Open one client connection to the node, complete the client hello, and
    // return the node's id.  The returned connection is the caller's to close.
    std::string
    connect_client(TcpClient& client)
    {
        const std::string node_id = recv_node_id(client);
        client.send_line(make_hello_frame("clientHello_v1"));
        return node_id;
    }

    struct BadValue
    {
        const char* what;
        nlohmann::json value;
    };
}

class InboundHeaderTypeSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(InboundHeaderTypeSuite);
    CPPUNIT_TEST(testWrongTypedSeenByRefused);
    CPPUNIT_TEST(testWrongTypedSourceRouteRefused);
    CPPUNIT_TEST(testNullSourceRouteAcceptedOnOneHop);
    CPPUNIT_TEST_SUITE_END();

public:
    void testWrongTypedSeenByRefused();
    void testWrongTypedSourceRouteRefused();
    void testNullSourceRouteAcceptedOnOneHop();
};

CPPUNIT_TEST_SUITE_REGISTRATION(InboundHeaderTypeSuite);

void
InboundHeaderTypeSuite::testWrongTypedSeenByRefused()
{
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
         std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    dqvn::ComponentState state(kTestClientId);
    state.set_keypair(test_keypair());

    const std::vector<BadValue> bad = {
        { "string",                   "N_origin" },
        { "object",                   nlohmann::json{{"hop", "N_origin"}} },
        { "number",                   7 },
        { "boolean",                  true },
        { "null",                     nullptr },
        { "array with a number entry", nlohmann::json::array({"N_origin", 7}) },
    };
    int ping_id = 3000;
    for (const BadValue& c : bad) {
        TcpClient client(AF_INET, kTestPort);
        const std::string node_id = connect_client(client);

        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = ping_id++;
        dqvn::Message msg(std::move(ping), state, node_id);
        const std::string msg_id = msg.header().msgId;
        client.send_all(frame_with_header_value(msg, "seenBy", c.value));

        const nlohmann::json error = recv_and_decode_payload(client);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(std::string("seenBy as a ") + c.what,
                                     static_cast<int>(dqvn::ERR_BAD_FIELD),
                                     error.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(msg_id, error.at("inResponseTo").get<std::string>());

        client.close();
    }

    CPPUNIT_ASSERT_MESSAGE("the node must stay alive", proc.running());
    proc.stop(2000);
}

void
InboundHeaderTypeSuite::testWrongTypedSourceRouteRefused()
{
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
         std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    dqvn::ComponentState state(kTestClientId);
    state.set_keypair(test_keypair());

    const std::vector<BadValue> bad = {
        { "string",                   "N_hop" },
        { "object",                   nlohmann::json{{"not", "an array"}} },
        { "number",                   7 },
        { "boolean",                  false },
        { "array with a number entry", nlohmann::json::array({"N_hop", 7}) },
    };
    int ping_id = 4000;
    for (const BadValue& c : bad) {
        TcpClient client(AF_INET, kTestPort);
        const std::string node_id = connect_client(client);

        auto ping = std::make_unique<dqvn::PingPayload>();
        ping->id = ping_id++;
        dqvn::Message msg(std::move(ping), state, node_id);
        const std::string msg_id = msg.header().msgId;
        client.send_all(frame_with_header_value(msg, "sourceRoute", c.value));

        const nlohmann::json error = recv_and_decode_payload(client);
        CPPUNIT_ASSERT_EQUAL_MESSAGE(std::string("sourceRoute as a ") + c.what,
                                     static_cast<int>(dqvn::ERR_BAD_FIELD),
                                     error.at("errorNum").get<int>());
        CPPUNIT_ASSERT_EQUAL(msg_id, error.at("inResponseTo").get<std::string>());

        client.close();
    }

    CPPUNIT_ASSERT_MESSAGE("the node must stay alive", proc.running());
    proc.stop(2000);
}

void
InboundHeaderTypeSuite::testNullSourceRouteAcceptedOnOneHop()
{
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
         std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    TcpClient client(AF_INET, kTestPort);
    const std::string node_id = connect_client(client);

    dqvn::ComponentState state(kTestClientId);
    state.set_keypair(test_keypair());

    // A one-hop message never carries a route, so a null sourceRoute is the
    // same as an absent one and the ping is answered.
    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 5678;
    dqvn::Message msg(std::move(ping), state, node_id);
    client.send_all(frame_with_header_value(msg, "sourceRoute", nullptr));

    const nlohmann::json pong = recv_and_decode_payload(client);
    CPPUNIT_ASSERT_EQUAL_MESSAGE("a null sourceRoute on a one-hop message must be accepted",
                                 static_cast<int>(5678), pong.at("id").get<int>());

    client.close();
    proc.stop(2000);
}