// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Framing violations on an established connection: a peer that sends a line
// longer than the maximum frame size without a terminating LF, a line that is
// not JSON at all, or a line that is JSON but not an object must be answered
// with error_v1 (ERR_BAD_FRAME, empty inResponseTo) and goodbye_v1 before the
// node closes the connection (tasks 14 and 22).  The node must survive, with no
// connection left established and no read left unarmed.

#include "test_node_common.h"

#include <Util.h>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    // One byte more than PeerConnection::kMaxFrameSize (1 MiB).  The node's
    // streambuf cannot hold this much without a delimiter, so async_read_until
    // completes with boost::asio::error::not_found.
    const std::size_t kOversizedFrameBytes = 1 * 1024 * 1024 + 1;

    // Decode the JSON payload of a wire-frame line.
    nlohmann::json decode_payload(const std::string& line)
    {
        const nlohmann::json frame = nlohmann::json::parse(line);
        const std::vector<uint8_t> raw =
            dqvn::Base64::decode(frame.at("payload").get<std::string>());
        return nlohmann::json::parse(std::string(raw.begin(), raw.end()));
    }

    // Print a failed case's name and the node's captured output to stdout, where the `make test` transcript shows
    // it, then let the caller rethrow so cppunit still records the failure.  The node's own lines are what say
    // whether it reached its framing-abort path and whether it stayed alive; without them a CI log shows only the
    // client's exception.
    void
    dump_failure(const std::string& test_name, NodeProcess& proc)
    {
        // Give the node a moment to finish writing what it was writing when the failure happened, so the log below
        // includes the lines that explain it rather than stopping just before them.
        proc.pump(500);
        std::cout << "\n[diagnostic] " << test_name << " failed\n"
                  << "[diagnostic] node stdout:\n"
                  << proc.out() << "\n"
                  << "[diagnostic] node stderr:\n"
                  << proc.err() << "\n"
                  << std::flush;
    }
}

class TcpFramingSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(TcpFramingSuite);
    CPPUNIT_TEST(testOversizedFrameWithoutLfSendsErrorV1);
    CPPUNIT_TEST(testOversizedFrameWithLfSendsErrorV1);
    CPPUNIT_TEST(testUnparseableFrameSendsErrorV1);
    CPPUNIT_TEST(testNonObjectFrameSendsErrorV1);
    CPPUNIT_TEST(testOverDepthQslPayloadInHelloWaitRejected);
    CPPUNIT_TEST(testOverlongCallsignQslPayloadInHelloWaitRejected);
    CPPUNIT_TEST(testConfiguredMaxJsonDepthEnforced);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOversizedFrameWithoutLfSendsErrorV1();
    void testOversizedFrameWithLfSendsErrorV1();
    void testUnparseableFrameSendsErrorV1();
    void testNonObjectFrameSendsErrorV1();
    void testOverDepthQslPayloadInHelloWaitRejected();
    void testOverlongCallsignQslPayloadInHelloWaitRejected();
    void testConfiguredMaxJsonDepthEnforced();

private:
    // Build a qsl_v1 frame whose decoded payload carries `array_depth` nested
    // arrays inside call1.awards.  No signature is needed: the parse fails
    // before validation.
    std::string deep_qsl_frame(std::size_t array_depth) const;

    // Build a qsl_v1 frame whose decoded payload has `call1` as the first
    // callsign.  No signature is needed: validation refuses the callsign
    // before any signature check.
    std::string qsl_frame_with_call1(const std::string& call1) const;

    // Drive one oversized-frame case.  `tail` is what follows the oversized
    // run: empty (no terminator at all) or a single LF (a terminator the node
    // can never reach, because it stops reading at the buffer maximum first).
    void run_oversized_frame_case(const std::string& test_name, const std::string& tail);

    // Drive one frame-parse case: a complete established-state line that is
    // not a single JSON object.  `detail` is a fragment the error's message
    // must name, so the node has to identify which rule the frame broke.
    void run_bad_frame_case(const std::string& test_name, const std::string& line, const std::string& detail);
};

CPPUNIT_TEST_SUITE_REGISTRATION(TcpFramingSuite);

void
TcpFramingSuite::run_oversized_frame_case(const std::string& test_name, const std::string& tail)
{
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
         std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    try {
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        const std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // The node stops reading once its buffer holds the maximum frame size,
        // so it closes while the client may still be writing: a short write is
        // the expected outcome, not a failure.
        const std::string oversized(kOversizedFrameBytes, 'x');
        (void)client.try_send_all(oversized + tail);

        CPPUNIT_ASSERT(proc.wait_for_output("line exceeds the maximum frame size", 5000));

        // error_v1 first: ERR_BAD_FRAME with an empty inResponseTo, because no
        // frame was parsed and so there is no msgId to correlate.
        const std::string error_line = client.recv_line(5000);
        const nlohmann::json error_frame = nlohmann::json::parse(error_line);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), error_frame.at("msgType").get<std::string>());
        const nlohmann::json error_payload = decode_payload(error_line);
        CPPUNIT_ASSERT(error_payload.at("inResponseTo").is_null());
        // ERR_BAD_FRAME
        CPPUNIT_ASSERT_EQUAL(7, error_payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(error_payload.at("errorMsg").get<std::string>(), "maximum frame size"));

        // Then goodbye_v1, and the connection closes.
        const std::string goodbye_line = client.recv_line(5000);
        const nlohmann::json goodbye_frame = nlohmann::json::parse(goodbye_line);
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"), goodbye_frame.at("msgType").get<std::string>());
        const nlohmann::json goodbye_payload = decode_payload(goodbye_line);
        CPPUNIT_ASSERT(contains(goodbye_payload.at("reason").get<std::string>(), "bad frame"));
        // A peer that could not frame a message is not invited to reconnect at
        // once.
        CPPUNIT_ASSERT_EQUAL(false, goodbye_payload.at("shouldReconnect").get<bool>());

        // Nothing more comes, and the node has closed its side.
        CPPUNIT_ASSERT(!client.try_recv_line(3000));

        // The node survives the framing violation and still accepts
        // connections.
        CPPUNIT_ASSERT(proc.running());
        TcpClient again(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(contains(again.recv_line(), "nodeHello_v1"));
        again.close();

        client.close();
    } catch (const std::exception&) {
        dump_failure(test_name, proc);
        throw;
    } catch (...) {
        dump_failure(test_name, proc);
        throw;
    }
    proc.stop(2000);
}

void
TcpFramingSuite::testOversizedFrameWithoutLfSendsErrorV1()
{
    run_oversized_frame_case("TcpFramingSuite::testOversizedFrameWithoutLfSendsErrorV1", "");
}

void
TcpFramingSuite::testOversizedFrameWithLfSendsErrorV1()
{
    run_oversized_frame_case("TcpFramingSuite::testOversizedFrameWithLfSendsErrorV1", "\n");
}

void
TcpFramingSuite::run_bad_frame_case(const std::string& test_name,
                                    const std::string& line,
                                    const std::string& detail)
{
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));

    try {
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

        const std::string hello = client.recv_line();
        CPPUNIT_ASSERT(contains(hello, "nodeHello_v1"));
        client.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

        // One complete line that is not a single JSON object.  It is a framing
        // violation, not a malformed payload.
        client.send_line(line);
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame", 5000));

        // error_v1 first: ERR_BAD_FRAME with an empty inResponseTo, because no
        // frame was parsed and so there is no msgId to correlate.
        const std::string error_line = client.recv_line(5000);
        const nlohmann::json error_frame = nlohmann::json::parse(error_line);
        CPPUNIT_ASSERT_EQUAL(std::string("error_v1"), error_frame.at("msgType").get<std::string>());
        const nlohmann::json error_payload = decode_payload(error_line);
        CPPUNIT_ASSERT(error_payload.at("inResponseTo").is_null());
        // ERR_BAD_FRAME
        CPPUNIT_ASSERT_EQUAL(7, error_payload.at("errorNum").get<int>());
        CPPUNIT_ASSERT(contains(error_payload.at("errorMsg").get<std::string>(), detail));

        // Then goodbye_v1, and the connection closes.
        const std::string goodbye_line = client.recv_line(5000);
        const nlohmann::json goodbye_frame = nlohmann::json::parse(goodbye_line);
        CPPUNIT_ASSERT_EQUAL(std::string("goodbye_v1"), goodbye_frame.at("msgType").get<std::string>());
        const nlohmann::json goodbye_payload = decode_payload(goodbye_line);
        CPPUNIT_ASSERT(contains(goodbye_payload.at("reason").get<std::string>(), "bad frame"));
        CPPUNIT_ASSERT_EQUAL(false, goodbye_payload.at("shouldReconnect").get<bool>());

        // Nothing more comes, and the node has closed its side.
        CPPUNIT_ASSERT(!client.try_recv_line(3000));

        // The node survives the framing violation and still accepts
        // connections.
        CPPUNIT_ASSERT(proc.running());
        TcpClient again(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(contains(again.recv_line(), "nodeHello_v1"));
        again.close();

        client.close();
    } catch (const std::exception&) {
        dump_failure(test_name, proc);
        throw;
    } catch (...) {
        dump_failure(test_name, proc);
        throw;
    }
    proc.stop(2000);
}

void
TcpFramingSuite::testUnparseableFrameSendsErrorV1()
{
    // Not JSON at all: there is no outer frame to act on.
    run_bad_frame_case("TcpFramingSuite::testUnparseableFrameSendsErrorV1",
                       "not json",
                       "cannot parse frame");
}

void
TcpFramingSuite::testNonObjectFrameSendsErrorV1()
{
    // Valid JSON, but a message is a single JSON object.
    run_bad_frame_case("TcpFramingSuite::testNonObjectFrameSendsErrorV1",
                       "[1,2,3]",
                       "frame must be a JSON object");
}

std::string
TcpFramingSuite::deep_qsl_frame(std::size_t array_depth) const
{
    const std::string deep =
        std::string(array_depth, '[') + "0" + std::string(array_depth, ']');
    const std::string payload =
        std::string("{\"id\":\"x\",\"qsl\":{\"qsoDateUtc\":\"2026-04-10\",")
        + "\"call1\":{\"callsign\":\"K1ABC\",\"band\":\"80m\","
          "\"mode\":\"SSB\",\"revision\":0,\"awards\":{\"x\":"
        + deep + "}},"
          "\"call2\":{\"callsign\":\"W2DEF\",\"band\":\"80m\","
          "\"mode\":\"SSB\",\"revision\":0,\"awards\":{}}},"
          "\"signedBy\":[]}";

    nlohmann::json frame;
    frame["msgId"] = "deep-qsl";
    frame["msgType"] = "qsl_v1";
    frame["src"] = kTestNodeId;
    frame["dest"] = "*";
    frame["seenBy"] = nlohmann::json::array({ kTestNodeId });
    frame["issuedAt"] = dqvn::now();
    frame["nonce"] = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x5a));
    frame["ttl"] = 1;
    frame["payload"] = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(payload.begin(), payload.end()));
    frame["signature"] = "e30=";
    return frame.dump();
}

void
TcpFramingSuite::testOverDepthQslPayloadInHelloWaitRejected()
{
    // An unauthenticated peer in hello_wait sends a qsl_v1 frame whose decoded
    // payload nests arrays far past the configured limit.  The node reports
    // the depth refusal through the normal bad-frame close path and keeps
    // serving; gh issue #118's reproduction is this exact shape.
    const std::string test_name =
        "TcpFramingSuite::testOverDepthQslPayloadInHelloWaitRejected";
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    try {
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(contains(client.recv_line(3000), "nodeHello_v1"));

        client.send_line(deep_qsl_frame(5000));
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame from hello_wait", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("nesting depth", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));

        // The listener is closed in silence in hello_wait and the node is
        // still alive to accept a fresh connection.
        CPPUNIT_ASSERT(!client.try_recv_line(1000));
        CPPUNIT_ASSERT_MESSAGE("the node died on an over-depth frame",
                               proc.running());
        TcpClient again(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(contains(again.recv_line(3000), "nodeHello_v1"));
        again.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1, id=" + std::string(kTestClientId) + ")",
            3000));
        again.close();
        client.close();
    } catch (const std::exception&) {
        dump_failure(test_name, proc);
        throw;
    } catch (...) {
        dump_failure(test_name, proc);
        throw;
    }
    proc.stop(2000);
}

std::string
TcpFramingSuite::qsl_frame_with_call1(const std::string& call1) const
{
    const std::string id = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(32, 0));
    const std::string payload =
        "{\"id\":\"" + id + "\",\"qsl\":{\"qsoDateUtc\":\"2026-04-10\","
        "\"call1\":{\"callsign\":\"" + call1 + "\","
        "\"band\":\"40m\",\"mode\":\"FT8\",\"revision\":0,"
        "\"awards\":{}},"
        "\"call2\":{\"callsign\":\"K1ABC\",\"band\":\"40m\","
        "\"mode\":\"FT8\",\"revision\":0,\"awards\":{}}},"
        "\"signedBy\":[]}";

    nlohmann::json frame;
    frame["msgId"] = "overlong-callsign-qsl";
    frame["msgType"] = "qsl_v1";
    frame["src"] = kTestNodeId;
    frame["dest"] = "*";
    frame["seenBy"] = nlohmann::json::array({ kTestNodeId });
    frame["issuedAt"] = dqvn::now();
    frame["nonce"] = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x5b));
    frame["ttl"] = 1;
    frame["payload"] = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(payload.begin(), payload.end()));
    frame["signature"] = "e30=";
    return frame.dump();
}

void
TcpFramingSuite::testOverlongCallsignQslPayloadInHelloWaitRejected()
{
    // An unauthenticated peer in hello_wait sends a qsl_v1 frame whose
    // call1.callsign is 12,000 repeated "A/" segments.  Before the bound
    // (gh issue #119) std::regex_match() overflowed the stack and killed the
    // node; it must now fail validation through the normal bad-frame path and
    // keep serving.
    const std::string test_name =
        "TcpFramingSuite::testOverlongCallsignQslPayloadInHelloWaitRejected";
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery",
         "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    try {
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(contains(client.recv_line(3000), "nodeHello_v1"));

        std::string overlong;
        overlong.reserve(24002);
        for (int i = 0; i < 12000; ++i)
            overlong += "A/";
        overlong += "1";

        client.send_line(qsl_frame_with_call1(overlong));
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame from hello_wait", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("invalid_callsign", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("closed", 3000));
        CPPUNIT_ASSERT(!client.try_recv_line(1000));
        CPPUNIT_ASSERT_MESSAGE("the node died on an overlong callsign",
                               proc.running());

        // The node still accepts a fresh connection and completes a handshake.
        TcpClient again(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(contains(again.recv_line(3000), "nodeHello_v1"));
        again.send_line(make_hello_frame("clientHello_v1"));
        CPPUNIT_ASSERT(proc.wait_for_output(
            "hello_wait -> established (clientHello_v1, id="
                + std::string(kTestClientId) + ")",
            3000));
        again.close();
        client.close();
    } catch (const std::exception&) {
        dump_failure(test_name, proc);
        throw;
    } catch (...) {
        dump_failure(test_name, proc);
        throw;
    }
    proc.stop(2000);
}

void
TcpFramingSuite::testConfiguredMaxJsonDepthEnforced()
{
    // node.maxJsonDepth is applied to the library parser at startup: a payload
    // 9 levels deep is refused under a configured limit of 8, and the log
    // names the configured maximum rather than the default 64.
    const std::string test_name =
        "TcpFramingSuite::testConfiguredMaxJsonDepthEnforced";
    TempConfigHome home;
    const std::string config_path = home.path() + "/depth-limit.jsonc";
    write_file(config_path,
               "{ \"network\": \"test\", \"node\": { \"maxJsonDepth\": 8 } }\n");
    NodeProcess proc = spawn_node_with_config_home(
        {"--config", config_path, "--foreground", "--logstderr", "--debug",
         "--no-discovery", "--listenPort", std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(
        " port " + std::to_string(kTestPort), 3000));

    try {
        TcpClient client(AF_INET, kTestPort);
        CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));
        CPPUNIT_ASSERT(contains(client.recv_line(3000), "nodeHello_v1"));

        // Payload root 1, qsl 2, call1 3, awards 4, plus 5 arrays = level 9.
        client.send_line(deep_qsl_frame(5));
        CPPUNIT_ASSERT(proc.wait_for_output("bad frame from hello_wait", 3000));
        CPPUNIT_ASSERT(proc.wait_for_output("maximum 8", 3000));
        CPPUNIT_ASSERT_MESSAGE("the node died on an over-depth frame",
                               proc.running());
        client.close();
    } catch (const std::exception&) {
        dump_failure(test_name, proc);
        throw;
    } catch (...) {
        dump_failure(test_name, proc);
        throw;
    }
    proc.stop(2000);
}
