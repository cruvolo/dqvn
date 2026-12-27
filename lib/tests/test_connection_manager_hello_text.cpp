// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Tests that the dialer logs and stores the node's userAgent and comment from
// the nodeHello_v1 it receives, sanitized because the values come from an
// untrusted peer.  Control characters, CR/LF and ESC sequences must not reach
// the log or the peer cache raw, and an oversized value is bounded.

#include "test_connection_manager_common.h"

#include <cppunit/extensions/HelperMacros.h>

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace dqvn_ocm_test;

namespace
{
    // Send a nodeHello_v1 carrying `user_agent` and `comment`, then wait for
    // the dialer's reply so the handshake completes before the socket closes.
    bool
    send_node_hello_with_text(boost::asio::ip::tcp::socket& sock,
                              dqvn::ComponentState& state,
                              const std::string& user_agent,
                              const std::string& comment,
                              const std::vector<std::string>& listening_on)
    {
        using namespace dqvn;

        auto nh = std::make_unique<NodeHelloPayload>();
        nh->id = state.id();
        nh->userAgent = user_agent;
        nh->comment = comment;
        nh->publicKey = state.keypair()->public_key_pem();
        nh->publicKeyFingerprint = state.keypair()->fingerprint_wire();
        nh->listeningOn = listening_on;
        nh->networkParams = test_network_params();

        boost::system::error_code ec;
        Message msg(std::move(nh), state, "*", dqvn::now() + 30);
        boost::asio::write(sock, boost::asio::buffer(msg.serialize()), ec);
        if (ec)
            return false;

        boost::asio::streambuf buf;
        boost::asio::read_until(sock, buf, '\n', ec);
        return !ec;
    }
}

class OutboundHelloTextSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(OutboundHelloTextSuite);
    CPPUNIT_TEST(testNodeHelloTextLoggedAndStoredSanitized);
    CPPUNIT_TEST(testPeerTextLogSanitizationAndBound);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeHelloTextLoggedAndStoredSanitized();
    void testPeerTextLogSanitizationAndBound();
};

CPPUNIT_TEST_SUITE_REGISTRATION(OutboundHelloTextSuite);

void
OutboundHelloTextSuite::testNodeHelloTextLoggedAndStoredSanitized()
{
    using namespace dqvn;

    LoopbackListener listener;
    ComponentState server_state = make_state("N_textnode1");

    // Values a hostile node might send: CR/LF could split or forge a log
    // entry, and ESC could drive a terminal.
    const std::string raw_user_agent = std::string("node/1\r\nfake\x1b[31m");
    const std::string raw_comment =
        std::string("client-visible\r\nline2\x1b[0m");
    const std::string safe_user_agent = "node/1??fake?[31m";
    const std::string safe_comment = "client-visible??line2?[0m";

    JoiningThread server_thread([&listener, &server_state, &raw_user_agent,
                                 &raw_comment]() {
        boost::asio::ip::tcp::socket sock(listener.io());
        if (!accept_with_deadline(listener.acceptor(), sock, 10000))
            return;
        send_node_hello_with_text(sock, server_state, raw_user_agent,
                                  raw_comment, {listener.address()});
    });

    ScratchPeerCache scratch("dqvn-ocm-hello-text-test");
    scratch.cache().add("test", listener.peer());

    ComponentState state = make_state("C_textclient1");

    // Leaked on purpose: Windows IOCP timer teardown can fault; see
    // io_context_for_test().
    boost::asio::io_context& io = dqvn_test::io_context_for_test();
    auto mgr = std::make_shared<OutboundConnectionManager>(
        io, scratch.cache(), "test");

    ConnectionTestGuard guard;
    guard.add(*mgr);
    guard.add(listener.acceptor());

    LogCapture log(Severity::info);
    bool handler_called = false;
    std::string handler_error;

    mgr->start(state,
               ConnectionType::client,
               "dqvn-ocm-hello-text-client",
               nlohmann::json::object(),
               0,       // maxRetries
               0,       // tcpTimeout
               60,      // maxClockSkew
               10,      // helloTimeout
               0,       // peerDiscoveryInterval
               0,       // idlePingTimeout
               0,       // pongTimeout
               [&handler_called, &handler_error](
                   std::shared_ptr<boost::asio::ip::tcp::socket>,
                   std::string,
                   std::string error) {
                   handler_called = true;
                   handler_error = std::move(error);
               });

    io.run_for(std::chrono::seconds(20));
    server_thread.join();

    CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
    CPPUNIT_ASSERT_MESSAGE("handshake failed: " + handler_error,
                           handler_error.empty());

    const std::string log_text = log.text();
    const std::string expected =
        "hello from N_textnode1 (userAgent=\"" + safe_user_agent
        + "\", comment=\"" + safe_comment + "\")";
    CPPUNIT_ASSERT_MESSAGE("log should carry the sanitized hello text: "
                               + log_text,
                           log_text.find(expected) != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("raw ESC reached the log: " + log_text,
                           log_text.find('\x1b') == std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("raw CR reached the log: " + log_text,
                           log_text.find('\r') == std::string::npos);

    const std::optional<PeerInfo> info =
        scratch.cache().peer_info("test", listener.peer());
    CPPUNIT_ASSERT_MESSAGE("peer cache entry missing", info.has_value());
    CPPUNIT_ASSERT_EQUAL(safe_user_agent, info->userAgent);
    CPPUNIT_ASSERT_EQUAL(safe_comment, info->comment);
}

void
OutboundHelloTextSuite::testPeerTextLogSanitizationAndBound()
{
    using namespace dqvn;

    CPPUNIT_ASSERT_EQUAL(
        std::string("plain text 123"),
        sanitize_log_text("plain text 123", kMaxPeerTextLength));
    CPPUNIT_ASSERT_EQUAL(
        std::string("a??b?c"),
        sanitize_log_text("a\r\nb\x1b" "c", kMaxPeerTextLength));

    const std::string long_text(300, 'x');
    const std::string bounded =
        sanitize_log_text(long_text, kMaxPeerTextLength);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(kMaxPeerTextLength + 3),
                         bounded.size());
    CPPUNIT_ASSERT_EQUAL(std::string(kMaxPeerTextLength, 'x') + "...",
                         bounded);
}
