// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// msgId validation on the wire.  A frame whose msgId does not satisfy the protocol.md "Header" grammar (1-128
// printable ASCII characters other than '|') must be refused with ERR_MESSAGEID_INVALID (110), the frame must
// not be processed, the connection must stay usable, and the node must survive.  The reply must not echo the
// malformed id in inResponseTo: that field is held to the same grammar, so the node leaves it empty (null on
// the wire) rather than put back into the payload a value its own validator refuses.

#include "test_node_common.h"

#include <Bytes.h>
#include <Util.h>
#include <crypto/Sha256.h>

#include <cppunit/extensions/HelperMacros.h>

using namespace dqvn_node_test;

namespace
{
    // Build a ping_v1 frame whose msgId is exactly `msg_id`, signed by `kp` over the header it carries.
    // Message::verify() rebuilds the signature input as
    // msgId|msgType|src|dest|issuedAt|expiresAt|nonce|hash(payload) (protocol.md "Header"), and this does the
    // same with the chosen msgId, so the msgId's grammar is the only defect in the frame.  Returns the frame
    // without a trailing newline; callers add one with send_line().
    std::string
    make_signed_ping_with_msg_id(const std::string& msg_id,
                                 const std::string& client_id,
                                 const std::string& node_id,
                                 const std::shared_ptr<dqvn::crypto::Ed25519KeyPair>& kp,
                                 uint64_t ping_id)
    {
        const std::string payload_json = R"({"id":)" + std::to_string(ping_id) + "}";
        const std::vector<uint8_t> payload_bytes = dqvn::Bytes::from_string(payload_json);
        const std::string payload_hash_b64 = dqvn::Base64::encode_urlsafe(
            dqvn::crypto::Sha256::hash(payload_bytes));
        // A nonce no hello in these tests uses, so the duplicate check (which
        // runs after validation) can never be what answers a frame.
        const std::string nonce = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x37));
        const int64_t issued_at = dqvn::now();

        const std::string sig_input =
            msg_id + "|ping_v1|" + client_id + "|" + node_id + "|"
            + std::to_string(issued_at) + "|0|" + nonce + "|" + payload_hash_b64;

        nlohmann::json frame;
        frame["msgId"] = msg_id;
        frame["msgType"] = "ping_v1";
        frame["src"] = client_id;
        frame["dest"] = node_id;
        frame["seenBy"] = nlohmann::json::array({ client_id });
        frame["issuedAt"] = issued_at;
        frame["nonce"] = nonce;
        frame["ttl"] = 1;
        frame["payload"] = dqvn::Base64::encode_urlsafe(payload_bytes);
        frame["signature"] = dqvn::Base64::encode_urlsafe(kp->sign(dqvn::Bytes::from_string(sig_input)));
        return frame.dump();
    }

    // Decode the JSON payload of a wire-frame line.
    nlohmann::json
    decode_payload(const std::string& line)
    {
        const nlohmann::json frame = nlohmann::json::parse(line);
        const std::vector<uint8_t> raw = dqvn::Base64::decode(frame.at("payload").get<std::string>());
        return nlohmann::json::parse(std::string(raw.begin(), raw.end()));
    }
}

// Suite for msgId validation at the node's wire boundary.  Every case spawns a node with a private config
// home, completes a client handshake, then sends signed established-state frames.
class NodeMsgIdSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(NodeMsgIdSuite);
    CPPUNIT_TEST(testMalformedMsgIdRefusedAndLinkKept);
    CPPUNIT_TEST_SUITE_END();

public:
    void testMalformedMsgIdRefusedAndLinkKept();
};

CPPUNIT_TEST_SUITE_REGISTRATION(NodeMsgIdSuite);

void
NodeMsgIdSuite::testMalformedMsgIdRefusedAndLinkKept()
{
    const auto kp = test_keypair();
    TempConfigHome home;
    NodeProcess proc = spawn_node_with_config_home(
        {"--foreground", "--logstderr", "--debug", "--no-discovery", "--listenPort",
         std::to_string(kTestPort)},
        home.path());
    CPPUNIT_ASSERT(proc.wait_for_output(" port " + std::to_string(kTestPort), 3000));
    TcpClient client(AF_INET, kTestPort);
    CPPUNIT_ASSERT(proc.wait_for_output(": accepted", 3000));

    const std::string node_id = recv_node_id(client);
    client.send_line(make_hello_frame("clientHello_v1", kp));
    CPPUNIT_ASSERT(proc.wait_for_output("hello_wait -> established", 3000));

    // Every frame below is signed over the msgId it carries, so the grammar is the only defect.  The set
    // covers the empty id, a pipe (which would make the signature input ambiguous), a control character
    // (which could forge a log line), a space, a non-ASCII character, and one byte over the length limit.
    const std::string with_nul("bad\0id", 6);
    const std::vector<std::pair<std::string, std::string>> cases = {
        { "",                                         "empty" },
        { "bad|pipe",                                 "pipe" },
        { "bad\nid",                                  "LF" },
        { with_nul,                                   "NUL" },
        { "bad id",                                   "space" },
        { "\xc3\xa9",                                 "non-ASCII" },
        { std::string(dqvn::kMsgIdMaxLength + 1, 'a'), "over-long" },
    };

    uint64_t ping_id = 10;
    for (const auto& c : cases) {
        const std::string frame =
            make_signed_ping_with_msg_id(c.first, kTestClientId, node_id, kp, ping_id++);
        client.send_line(frame);

        const std::string response = client.recv_line();
        CPPUNIT_ASSERT_MESSAGE("no reply to a frame with a " + c.second + " msgId", !response.empty());
        const nlohmann::json hdr = nlohmann::json::parse(response);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("reply type for a " + c.second + " msgId",
                                     std::string("error_v1"),
                                     hdr.at("msgType").get<std::string>());
        const nlohmann::json payload = decode_payload(response);
        CPPUNIT_ASSERT_EQUAL_MESSAGE("errorNum for a " + c.second + " msgId",
                                     110, payload.at("errorNum").get<int>());
        // The malformed id must not be echoed: inResponseTo is empty, which to_json() writes as null.
        CPPUNIT_ASSERT_MESSAGE("inResponseTo echoed for a " + c.second + " msgId",
                               payload.at("inResponseTo").is_null());
    }

    // The connection stays usable: a well-formed ping is answered with a pong, and the node is still running.
    auto ping = std::make_unique<dqvn::PingPayload>();
    ping->id = 99;
    dqvn::ComponentState state(kTestClientId);
    state.set_keypair(kp);
    const dqvn::Message ping_msg(std::move(ping), state, node_id);
    // send_line() appends the LF, and serialize() already ended with one:
    // strip it so the frame is a single line.
    std::string ping_frame = ping_msg.serialize();
    if (!ping_frame.empty() && ping_frame.back() == '\n')
        ping_frame.pop_back();
    client.send_line(ping_frame);

    const std::string pong = client.recv_line();
    const nlohmann::json pong_hdr = nlohmann::json::parse(pong);
    CPPUNIT_ASSERT_EQUAL(std::string("pong_v1"),    pong_hdr.at("msgType").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(99), decode_payload(pong).at("id").get<uint64_t>());
    CPPUNIT_ASSERT(proc.running());

    client.close();
    proc.stop(2000);
}
