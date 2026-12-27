// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the trace-logging early guard (gh issue #121): Log's
// severity-enabled query, the no-work behavior of trace_incoming() and
// trace_outgoing() when trace logging is disabled, and the trace output when
// it is enabled.

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

#include "ComponentState.h"
#include "EstablishedMessageHandler.h"
#include "KeepaliveController.h"
#include "Log.h"
#include "Message.h"
#include "Util.h"
#include "crypto/Ed25519KeyPair.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    using dqvn::Log;
    using dqvn::Severity;

    // A ComponentState with a fresh Ed25519 keypair.
    dqvn::ComponentState
    make_state(const std::string& id)
    {
        dqvn::ComponentState state(id);
        state.set_keypair(std::make_shared<dqvn::crypto::Ed25519KeyPair>(
            dqvn::crypto::Ed25519KeyPair::generate()));
        return state;
    }

    // A JSON array nested `depth` deep, built iteratively so the test itself
    // does not recurse.
    std::string
    nested_arrays_text(std::size_t depth)
    {
        std::string text;
        text.reserve(depth * 2 + 1);
        for (std::size_t i = 0; i < depth; ++i)
            text += '[';
        text += '0';
        for (std::size_t i = 0; i < depth; ++i)
            text += ']';
        return text;
    }

    // Read a log file and normalize the platform's line endings to LF so the
    // assertions are about the record's content.
    std::string
    read_log_file(const std::string& path)
    {
        std::ifstream in(path, std::ios::binary);
        const std::string raw((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
        std::string out;
        out.reserve(raw.size());
        for (std::size_t i = 0; i < raw.size(); ++i) {
            if (raw[i] == '\r' && i + 1 < raw.size() && raw[i + 1] == '\n')
                continue;
            out += raw[i];
        }
        return out;
    }

    // A Log::init with a file sink at `severity`, restored by the destructor
    // even if an assertion throws.
    class LogFileScope
    {
    public:
        LogFileScope(const std::string& path, Severity severity)
        {
            Log::Config config;
            config.iso_timestamps = false;
            config.min_severity = severity;
            Log::FileSinkConfig file;
            file.path = path;
            config.file = file;
            Log::init(config);
        }

        ~LogFileScope()
        {
            Log::reset();
        }

        LogFileScope(const LogFileScope&) = delete;
        LogFileScope& operator=(const LogFileScope&) = delete;
    };
}

class TraceLoggingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(TraceLoggingSuite);
    CPPUNIT_TEST(testIsEnabledFollowsPreinitFloor);
    CPPUNIT_TEST(testIsEnabledFollowsConfiguredSink);
    CPPUNIT_TEST(testDisabledTraceDoesNoFormatting);
    CPPUNIT_TEST(testEnabledTraceOutputIsSanitized);
    CPPUNIT_TEST(testEstablishedHandlerTracesParsedMessageNotRaw);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void tearDown() override;

    void testIsEnabledFollowsPreinitFloor();
    void testIsEnabledFollowsConfiguredSink();
    void testDisabledTraceDoesNoFormatting();
    void testEnabledTraceOutputIsSanitized();
    void testEstablishedHandlerTracesParsedMessageNotRaw();
};

CPPUNIT_TEST_SUITE_REGISTRATION(TraceLoggingSuite);

void
TraceLoggingSuite::setUp()
{
    Log::reset();
    Log::set_preinit_min_severity(Severity::warn);
}

void
TraceLoggingSuite::tearDown()
{
    Log::reset();
    Log::set_preinit_min_severity(Severity::warn);
    dqvn::reset_trace_counters_for_test();
}

void
TraceLoggingSuite::testIsEnabledFollowsPreinitFloor()
{
    Log::reset();
    Log::set_preinit_min_severity(Severity::warn);
    CPPUNIT_ASSERT(!Log::is_enabled(Severity::trace));
    CPPUNIT_ASSERT(!Log::is_enabled(Severity::debug));
    CPPUNIT_ASSERT(!Log::is_enabled(Severity::info));
    CPPUNIT_ASSERT(Log::is_enabled(Severity::warn));
    CPPUNIT_ASSERT(Log::is_enabled(Severity::error));
    CPPUNIT_ASSERT(Log::is_enabled(Severity::fatal));

    Log::set_preinit_min_severity(Severity::info);
    CPPUNIT_ASSERT(!Log::is_enabled(Severity::debug));
    CPPUNIT_ASSERT(Log::is_enabled(Severity::info));

    Log::set_preinit_min_severity(Severity::trace);
    CPPUNIT_ASSERT(Log::is_enabled(Severity::trace));

    Log::set_preinit_min_severity(Severity::warn);
    CPPUNIT_ASSERT(!Log::is_enabled(Severity::info));
}

void
TraceLoggingSuite::testIsEnabledFollowsConfiguredSink()
{
    dqvn_test::TempDir dir("dqvn-trace-enabled-");
    const std::string path = (dir.path() / "filter.log").string();

    Log::set_preinit_min_severity(Severity::warn);
    {
        LogFileScope log(path, Severity::info);
        CPPUNIT_ASSERT(!Log::is_enabled(Severity::trace));
        CPPUNIT_ASSERT(!Log::is_enabled(Severity::debug));
        CPPUNIT_ASSERT(Log::is_enabled(Severity::info));

        // Changing the pre-init floor while configured sinks are active must
        // not change the effective minimum.
        Log::set_preinit_min_severity(Severity::trace);
        CPPUNIT_ASSERT(!Log::is_enabled(Severity::trace));
        CPPUNIT_ASSERT(Log::is_enabled(Severity::info));
    }

    // After reset() the guard sink is back and the pre-init floor governs.
    CPPUNIT_ASSERT(Log::is_enabled(Severity::trace));

    // An init() with no console or file sink keeps the guard sink, so the
    // pre-init floor still governs there too.
    Log::set_preinit_min_severity(Severity::info);
    Log::Config config;
    config.min_severity = Severity::warn;
    Log::init(config);
    CPPUNIT_ASSERT(!Log::is_enabled(Severity::debug));
    CPPUNIT_ASSERT(Log::is_enabled(Severity::info));
    Log::reset();
}

void
TraceLoggingSuite::testDisabledTraceDoesNoFormatting()
{
    dqvn_test::TempDir dir("dqvn-trace-disabled-");
    const std::string path = (dir.path() / "quiet.log").string();

    LogFileScope log(path, Severity::info);
    dqvn::reset_trace_counters_for_test();

    const dqvn::ComponentState state = make_state("N_tracetest1");
    auto error = std::make_unique<dqvn::ErrorPayload>();
    error->origin = state.id();
    error->inResponseTo = "request-1";
    error->errorNum = 1;
    error->errorMsg = std::string(65536, 'x');
    dqvn::Message msg(std::move(error), state, "*");
    const std::string raw_frame = msg.serialize();

    // Every trace entry point is called with a large payload and with a deeply
    // nested raw frame.  At an info floor none of them may parse or format.
    const std::string deep_frame =
        "{\"extra\":" + nested_arrays_text(2000) + "}";
    dqvn::trace_incoming("127.0.0.1:1", msg);
    dqvn::trace_outgoing("127.0.0.1:1", msg);
    dqvn::trace_incoming("127.0.0.1:1", raw_frame);
    dqvn::trace_incoming("127.0.0.1:1", deep_frame);

    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(0),
                         dqvn::trace_format_count_for_test());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(0),
                         dqvn::trace_raw_parse_count_for_test());

    Log::flush();
    CPPUNIT_ASSERT(read_log_file(path).empty());
}

void
TraceLoggingSuite::testEnabledTraceOutputIsSanitized()
{
    dqvn_test::TempDir dir("dqvn-trace-output-");
    const std::string path = (dir.path() / "trace.log").string();

    LogFileScope log(path, Severity::trace);
    dqvn::reset_trace_counters_for_test();

    const dqvn::ComponentState state = make_state("N_tracetest1");
    auto error = std::make_unique<dqvn::ErrorPayload>();
    error->origin = state.id();
    error->inResponseTo = "req-1";
    error->errorNum = 1;
    error->errorMsg = "line one\r\nline two\x1b[31m";
    dqvn::Message msg(std::move(error), state, "*");
    const std::string raw_frame = msg.serialize();

    // The peer labels carry control characters of their own, which the Log
    // sanitizer must replace; the JSON pretty-printer escapes the payload's
    // control characters itself.
    dqvn::trace_incoming("peer\r\n\x1b[31m", msg);
    dqvn::trace_outgoing("peer2", msg);
    dqvn::trace_incoming("raw\rpeer", "not json");

    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(3),
                         dqvn::trace_format_count_for_test());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(1),
                         dqvn::trace_raw_parse_count_for_test());

    Log::flush();
    const std::string contents = read_log_file(path);

    const std::string expected_payload =
        "Payload:\n"
        "{\n"
        "    \"errorMsg\": \"line one\\r\\nline two\\u001b[31m\",\n"
        "    \"errorNum\": 1,\n"
        "    \"inResponseTo\": \"req-1\",\n"
        "    \"origin\": \"N_tracetest1\"\n"
        "}\n";
    // The sanitizer replaces CR and ESC; LF is kept because multiline trace
    // records deliberately preserve line breaks.
    CPPUNIT_ASSERT_MESSAGE("incoming trace missing or changed: " + contents,
                           contents.find("Incoming message from peer?\n?[31m:\n")
                           != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("incoming trace header missing: " + contents,
                           contents.find("\"msgType\": \"error_v1\"")
                           != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("incoming payload formatting changed: " + contents,
                           contents.find(expected_payload) != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("outgoing trace missing or changed: " + contents,
                           contents.find("Outgoing message to peer2:\n")
                           != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("raw parse-error trace missing: " + contents,
                           contents.find("Incoming message from raw?peer: "
                                         "<parse error on raw frame>\n")
                           != std::string::npos);

    // No raw CR or ESC from the peer labels reached the log.
    CPPUNIT_ASSERT(contents.find('\r') == std::string::npos);
    CPPUNIT_ASSERT(contents.find('\x1b') == std::string::npos);

    // With trace enabled, the raw-frame overload parses and renders a valid
    // frame too.
    dqvn::reset_trace_counters_for_test();
    dqvn::trace_incoming("rawpeer", raw_frame);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(1),
                         dqvn::trace_format_count_for_test());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(1),
                         dqvn::trace_raw_parse_count_for_test());
}

void
TraceLoggingSuite::testEstablishedHandlerTracesParsedMessageNotRaw()
{
    dqvn_test::TempDir dir("dqvn-trace-handler-");
    const std::string path = (dir.path() / "handler.log").string();

    LogFileScope log(path, Severity::trace);
    dqvn::reset_trace_counters_for_test();

    dqvn::ComponentState local = make_state("N_localtrace1");
    local.set_message_history_limits(256, 256);
    dqvn::ComponentState peer = make_state("N_peertrace1");
    const std::shared_ptr<const dqvn::crypto::KeyPair> peer_key(
        dqvn::crypto::KeyPair::load_public_key_pem(
            peer.keypair()->public_key_pem()));

    dqvn::KeepaliveController keepalive(0, 0, 0);
    dqvn::EstablishedMessageHandler::Callbacks callbacks;
    dqvn::EstablishedMessageHandler handler(
        local,
        "trace test connection",
        peer.id(),
        peer_key,
        dqvn::connection_kind(dqvn::ConnectionType::node,
                              dqvn::ConnectionType::node),
        60,
        30,
        keepalive,
        callbacks);

    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 7;
    dqvn::Message msg(std::move(ping), peer, local.id());
    std::string frame = msg.serialize();
    if (!frame.empty() && frame.back() == '\n')
        frame.pop_back();

    CPPUNIT_ASSERT_EQUAL(dqvn::FrameDisposition::keep_open,
                         handler.handle_frame(frame));
    // The valid frame is traced from the already-parsed Message: one format,
    // no raw-frame parse.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(1),
                         dqvn::trace_format_count_for_test());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(0),
                         dqvn::trace_raw_parse_count_for_test());

    // A frame that fails deserialization falls back to tracing the raw frame,
    // which is the only path that parses it.
    CPPUNIT_ASSERT_EQUAL(dqvn::FrameDisposition::close,
                         handler.handle_frame("not json"));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(2),
                         dqvn::trace_format_count_for_test());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(1),
                         dqvn::trace_raw_parse_count_for_test());

    Log::flush();
    const std::string contents = read_log_file(path);
    CPPUNIT_ASSERT_MESSAGE("handler trace missing: " + contents,
                           contents.find("Incoming message from trace test connection:\n")
                           != std::string::npos);
    CPPUNIT_ASSERT_MESSAGE("handler trace payload missing: " + contents,
                           contents.find("\"msgType\": \"ping_v1\"")
                           != std::string::npos);
}
