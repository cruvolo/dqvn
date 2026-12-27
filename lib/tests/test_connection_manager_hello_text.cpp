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
#include <fstream>
#include <functional>
#include <iterator>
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
    CPPUNIT_TEST(testHelloTraceUsesParsedMessage);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNodeHelloTextLoggedAndStoredSanitized();
    void testPeerTextLogSanitizationAndBound();
    void testHelloTraceUsesParsedMessage();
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

// A handshake frame is traced from the Message the dialer already parsed, not
// by re-parsing the raw line, and while trace logging is disabled the trace
// path does no formatting at all (gh issue #121).  The hello carries a large
// comment field so a disabled path that formatted would be doing real work.
void
OutboundHelloTextSuite::testHelloTraceUsesParsedMessage()
{
    using namespace dqvn;

    dqvn_test::TempDir log_dir("dqvn-ocm-hello-trace-");
    const std::string log_path = (log_dir.path() / "hello.log").string();
    const std::string large_comment(65536, 'c');

    // Run one complete handshake with the log configured by `init_log`.
    auto run_handshake = [&](std::function<void()> init_log) {
        LoopbackListener listener;
        ComponentState server_state = make_state("N_tracenode1");
        JoiningThread server_thread([&]() {
            boost::asio::ip::tcp::socket sock(listener.io());
            if (!accept_with_deadline(listener.acceptor(), sock, 10000))
                return;
            send_node_hello_with_text(sock, server_state, "trace-node",
                                      large_comment, {listener.address()});
        });

        ScratchPeerCache scratch("dqvn-ocm-hello-trace-test");
        scratch.cache().add("test", listener.peer());
        ComponentState state = make_state("C_traceclient1");

        boost::asio::io_context& io = dqvn_test::io_context_for_test();
        auto mgr = std::make_shared<OutboundConnectionManager>(
            io, scratch.cache(), "test");
        ConnectionTestGuard guard;
        guard.add(*mgr);
        guard.add(listener.acceptor());

        init_log();
        dqvn::reset_trace_counters_for_test();

        bool handler_called = false;
        std::string handler_error;
        mgr->start(state,
                   ConnectionType::client,
                   "dqvn-ocm-hello-trace-client",
                   nlohmann::json::object(),
                   0,
                   0,
                   60,
                   10,
                   0,
                   0,
                   0,
                   [&handler_called, &handler_error](
                       std::shared_ptr<boost::asio::ip::tcp::socket>,
                       std::string,
                       std::string error) {
                       handler_called = true;
                       handler_error = std::move(error);
                   });
        io.run_for(std::chrono::seconds(20));
        server_thread.join();
        mgr->stop();
        listener.acceptor().close();

        CPPUNIT_ASSERT_MESSAGE("handler should have been called", handler_called);
        CPPUNIT_ASSERT_MESSAGE("handshake failed: " + handler_error,
                               handler_error.empty());
    };

    // With trace disabled (info floor), neither the incoming hello nor the
    // outgoing frames are formatted or raw-parsed.
    run_handshake([&log_path]() {
        Log::Config config;
        config.iso_timestamps = false;
        config.min_severity = Severity::info;
        Log::FileSinkConfig file;
        file.path = log_path;
        config.file = file;
        Log::init(config);
    });
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(0),
                         dqvn::trace_format_count_for_test());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(0),
                         dqvn::trace_raw_parse_count_for_test());
    Log::reset();

    // With trace enabled, the incoming hello is traced from the parsed Message
    // (no raw re-parse) and its header and payload appear in the log.
    run_handshake([&log_path]() {
        Log::Config config;
        config.iso_timestamps = false;
        config.min_severity = Severity::trace;
        Log::FileSinkConfig file;
        file.path = log_path;
        config.file = file;
        Log::init(config);
    });
    const std::uint64_t formats = dqvn::trace_format_count_for_test();
    const std::uint64_t raw_parses = dqvn::trace_raw_parse_count_for_test();
    Log::reset();
    CPPUNIT_ASSERT(formats >= 1);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(0), raw_parses);

    std::ifstream in(log_path, std::ios::binary);
    const std::string contents((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
    CPPUNIT_ASSERT_MESSAGE("incoming hello trace missing",
                           contents.find("Incoming message from") != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("incoming hello header missing",
                           contents.find("\"msgType\": \"nodeHello_v1\"")
                           != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("outgoing frame trace missing",
                           contents.find("Outgoing message to") != std::string::npos);
}
