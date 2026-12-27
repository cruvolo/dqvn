// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only

// Tests for the clientHello_v1 and nodeHello_v1 descriptive fields: the
// client's configured comment (with %%CALLSIGN%% expanded) must travel in
// clientHello_v1, and the client must log the node's userAgent and comment
// from the node hello in sanitized form.

#include "test_client_common.h"
#include "test_support.h"

#include <Message.h>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <utility>

#include <cppunit/extensions/HelperMacros.h>

namespace
{

using namespace dqvn_client_test;
using dqvn::crypto::Ed25519KeyPair;

struct HelloCapture
{
    std::string client_hello;
    std::string error;
};

// Play the node for one client run: greet the client with a nodeHello_v1
// carrying `node_user_agent` and `node_comment`, capture the client's
// clientHello_v1, wait for the subscribe request so the run finishes cleanly,
// then close.
void
serve_client_hello(dqvn_test::TcpListener& listener,
                   const std::string& node_id,
                   uint16_t client_node_port,
                   const Ed25519KeyPair& node_key,
                   const std::string& node_user_agent,
                   const std::string& node_comment,
                   HelloCapture* capture)
{
    try {
        dqvn::ComponentState server_state(node_id);
        const std::string hello = greet_client(listener, server_state,
                                               client_node_port, node_key,
                                               "test", node_user_agent,
                                               node_comment);
        if (hello.empty())
            return;
        capture->client_hello = hello;
        read_until_frame(listener, "subscribeReq_v1");
        listener.close_connection();
    } catch (const std::exception& e) {
        capture->error = e.what();
    }
}

// A configuration whose client comment carries the %%CALLSIGN%% placeholder,
// with the top-level callsign set so the client expands it.
std::string
config_with_client_comment(const std::string& raw_comment)
{
    const std::string client_json =
        "{\"comment\": " + nlohmann::json(raw_comment).dump() + "}";
    std::string text = network_config(5, 3, kStandardSalt2026, client_json);
    return "{\n  \"callsign\": \"K2CR\",\n" + text.substr(2);
}

} // namespace

class ClientHelloTextSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ClientHelloTextSuite);
    CPPUNIT_TEST(testClientCommentSentInHello);
    CPPUNIT_TEST(testClientLogsNodeHelloTextSanitized);
    CPPUNIT_TEST_SUITE_END();

public:
    void testClientCommentSentInHello();
    void testClientLogsNodeHelloTextSanitized();
};

CPPUNIT_TEST_SUITE_REGISTRATION(ClientHelloTextSuite);

void
ClientHelloTextSuite::testClientCommentSentInHello()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();

    const TempConfigHome home;
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(
        config_with_client_comment("client %%CALLSIGN%% here"));

    const std::string node_id = "N_hellonode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    HelloCapture capture;
    std::thread server(serve_client_hello, std::ref(listener),
                       std::cref(node_id), port, std::cref(node_key),
                       std::string("fake-node"), std::string(), &capture);

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--subscribe", "K2CR"});
    server.join();

    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);
    CPPUNIT_ASSERT_MESSAGE("the client did not send a clientHello_v1",
                           !capture.client_hello.empty());

    const dqvn::Message hello = dqvn::Message::deserialize(capture.client_hello);
    CPPUNIT_ASSERT_EQUAL(std::string("clientHello_v1"),
                         hello.header().msgType);
    const auto& payload =
        static_cast<const dqvn::ClientHelloPayload&>(hello.payload());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "clientHello_v1 must carry the configured comment with callsign expanded",
        std::string("client K2CR here"), payload.comment);
}

void
ClientHelloTextSuite::testClientLogsNodeHelloTextSanitized()
{
    dqvn_test::TcpListener listener(AF_INET);
    const uint16_t port = listener.port();

    const TempConfigHome home;
    seed_loopback_peer(home.path(), port);
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));

    const std::string node_id = "N_hellonode1";
    const Ed25519KeyPair node_key = Ed25519KeyPair::generate();
    const std::string raw_user_agent =
        std::string("node/1\r\nfake\x1b[31m");
    const std::string raw_comment =
        std::string("node comment\r\nforged\x1b[0m");

    HelloCapture capture;
    std::thread server(serve_client_hello, std::ref(listener),
                       std::cref(node_id), port, std::cref(node_key),
                       std::cref(raw_user_agent), std::cref(raw_comment),
                       &capture);

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--subscribe", "K2CR"});
    server.join();

    CPPUNIT_ASSERT_MESSAGE(capture.error, capture.error.empty());
    CPPUNIT_ASSERT_EQUAL_MESSAGE(r.out + r.err, 0, r.exit_code);

    const std::string expected =
        "hello from " + node_id
        + " (userAgent=\"node/1??fake?[31m\", "
          "comment=\"node comment??forged?[0m\")";
    CPPUNIT_ASSERT_MESSAGE(
        "the client did not log the node hello text sanitized: " + r.out,
        contains(r.out, expected));
    CPPUNIT_ASSERT_MESSAGE("raw ESC reached the client log: " + r.out,
                           !contains(r.out, "\x1b"));
    CPPUNIT_ASSERT_MESSAGE("raw CR reached the client log: " + r.out,
                           !contains(r.out, "\r"));
}
