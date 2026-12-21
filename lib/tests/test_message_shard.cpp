// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shard-field tests for the three messages that carry the pair: nodeHello_v1
// and the two node discovery messages, nodeDiscoveryReq_v1 and
// nodeDiscoveryResp_v1.
//
// Shard state is a bitmask selecting a contiguous run of the most significant
// bits of the match hash, plus the value those bits carry (proposal.md
// "Sharding"); protocol.md puts the pair in the node hello payload, in the
// discovery request payload, and in each node entry of the discovery response.
// Sharding itself is a 2.0 feature and no node sets, advertises or filters on a
// shard yet, so these tests cover what exists now: the pair survives the wire at
// full 16-bit width, a mask or a mask/value pair the proposal's table does not
// list is refused, and a message that leaves the pair out means 0x0000/0x0000
// (all nodes).
//
// What the fields share with every other numeric field -- a float or an
// out-of-range value is refused rather than truncated, and an absent field
// takes its default -- is covered in test_message_numeric.cpp.  The wire-format
// and validation suites for the remaining payloads are in test_dqvn.cpp.

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "ComponentState.h"
#include "Message.h"
#include "ProtocolErrors.h"

#include <nlohmann/json.hpp>

#include <cppunit/extensions/HelperMacros.h>

#include "test_message_common.h"
#include "test_support.h"

using dqvn_test::make_signed_frame;
using dqvn_test::make_test_state;

class MessageShardSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(MessageShardSuite);
    CPPUNIT_TEST(testShardRoundTrip);
    CPPUNIT_TEST(testShardMaskValidation);
    CPPUNIT_TEST(testShardValueWithinMask);
    CPPUNIT_TEST(testInvalidShardRefusedOnTheWire);
    CPPUNIT_TEST_SUITE_END();

public:
    void testShardRoundTrip();
    void testShardMaskValidation();
    void testShardValueWithinMask();
    void testInvalidShardRefusedOnTheWire();
};

CPPUNIT_TEST_SUITE_REGISTRATION(MessageShardSuite);

// The shard masks proposal.md "Sharding" allows: a run of ones starting at the
// most significant bit, one entry per split depth, from "no sharding" (0x0000,
// the whole hash space) to a full 16 bits (0xFFFF, one shard per hash value).
static const uint16_t kValidShardMasks[] = {
    0x0000, 0x8000, 0xC000, 0xE000, 0xF000, 0xF800, 0xFC00, 0xFE00, 0xFF00,
    0xFF80, 0xFFC0, 0xFFE0, 0xFFF0, 0xFFF8, 0xFFFC, 0xFFFE, 0xFFFF,
};

static bool
is_valid_shard_mask(uint16_t mask)
{
    for (const uint16_t valid : kValidShardMasks) {
        if (mask == valid)
            return true;
    }
    return false;
}

// A discovery response holding one node entry that carries `mask`/`value`,
// which is where the response-side shard validation lives.
static dqvn::NodeDiscoveryRespPayload
make_shard_node_resp(uint16_t mask, uint16_t value)
{
    dqvn::NodeDiscoveryRespPayload p;
    dqvn::NodeInfo n;
    n.listeningOn.push_back("tcp://5.6.7.8:16230");
    n.shardBitmask = mask;
    n.shardValue = value;
    p.nodes.push_back(n);
    return p;
}

// A node hello carrying `mask`/`value`.  The other fields are filled in so that
// the shard pair is the only thing validate() can object to.  The fixed fields
// come from one template built once, so the exhaustive mask and value sweeps
// do not rebuild the profile JSON on every iteration.
static dqvn::NodeHelloPayload
make_shard_node_hello(uint16_t mask, uint16_t value)
{
    static const dqvn::NodeHelloPayload base = []() {
        dqvn::NodeHelloPayload p;
        p.id = "N_nodeshardhello";
        p.userAgent = "dqvn-node v0.0.1";
        p.listeningOn.push_back("tcp://5.6.7.8:16230");
        p.publicKey = dqvn_test::test_public_key_pem();
        p.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        p.networkParams = dqvn_test::test_network_params();
        return p;
    }();
    dqvn::NodeHelloPayload p = base;
    p.shardBitmask = mask;
    p.shardValue = value;
    return p;
}

void
MessageShardSuite::testShardRoundTrip()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeshardtrip");

    // Request: mask 0xFFF0, value 0xFFF0 -- the last of the 4096 pieces of a
    // twelve-bit split, and the deepest pair that leaves any bits unset.
    {
        auto p = std::make_unique<NodeDiscoveryReqPayload>();
        p->reqCount = 16;
        p->shardBitmask = 0xFFF0;
        p->shardValue = 0xFFF0;
        const Message msg(std::move(p), state, dqvn_test::test_receiver_id());

        // The pair travels in the payload JSON, not merely in the struct.
        const nlohmann::json sent = nlohmann::json::parse(
            Bytes::to_string(Base64::decode(msg.header().payload)));
        CPPUNIT_ASSERT_EQUAL(65520, sent.at("shardBitmask").get<int>());
        CPPUNIT_ASSERT_EQUAL(65520, sent.at("shardValue").get<int>());

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& np = dynamic_cast<const NodeDiscoveryReqPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(16, np.reqCount);
        CPPUNIT_ASSERT_EQUAL(0xFFF0u, static_cast<unsigned>(np.shardBitmask));
        CPPUNIT_ASSERT_EQUAL(0xFFF0u, static_cast<unsigned>(np.shardValue));
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        CPPUNIT_ASSERT_NO_THROW(parsed.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600));
    }

    // Response: two nodes serving different pieces of the same 0xC000 split.
    {
        auto p = std::make_unique<NodeDiscoveryRespPayload>();
        NodeInfo n1;
        n1.id = "N_nodesharda";
        n1.publicKey = dqvn_test::test_public_key_pem();
        n1.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        n1.listeningOn = {"tcp://5.6.7.8:16230"};
        n1.shardBitmask = 0xC000;
        n1.shardValue = 0x4000;
        p->nodes.push_back(n1);
        NodeInfo n2;
        n2.id = "N_nodeshardb";
        n2.publicKey = dqvn_test::test_public_key_pem();
        n2.publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        n2.listeningOn = {"tcp://5.6.7.9:16230"};
        n2.shardBitmask = 0xC000;
        n2.shardValue = 0xC000;
        p->nodes.push_back(n2);
        const Message msg(std::move(p), state, dqvn_test::test_receiver_id());

        const nlohmann::json sent = nlohmann::json::parse(
            Bytes::to_string(Base64::decode(msg.header().payload)));
        CPPUNIT_ASSERT_EQUAL(16384, sent.at("nodes").at(0).at("shardValue").get<int>());
        CPPUNIT_ASSERT_EQUAL(49152, sent.at("nodes").at(1).at("shardValue").get<int>());

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& np = dynamic_cast<const NodeDiscoveryRespPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(std::size_t(2), np.nodes.size());
        CPPUNIT_ASSERT_EQUAL(0xC000u, static_cast<unsigned>(np.nodes[0].shardBitmask));
        CPPUNIT_ASSERT_EQUAL(0x4000u, static_cast<unsigned>(np.nodes[0].shardValue));
        CPPUNIT_ASSERT_EQUAL(0xC000u, static_cast<unsigned>(np.nodes[1].shardBitmask));
        CPPUNIT_ASSERT_EQUAL(0xC000u, static_cast<unsigned>(np.nodes[1].shardValue));
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        CPPUNIT_ASSERT_NO_THROW(parsed.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600));
    }

    // Node hello: mask 0xF000, value 0x4000 -- one of the sixteen pieces of the
    // split protocol.md shows for this message.
    {
        auto p = std::make_unique<NodeHelloPayload>();
        p->id = "N_nodeshardhello";
        p->userAgent = "dqvn-node v0.0.1";
        p->comment = "administered by CALLSIGN";
        p->listeningOn = {"tcp://5.6.7.8:16230"};
        p->publicKey = dqvn_test::test_public_key_pem();
        p->publicKeyFingerprint = dqvn_test::test_public_key_fingerprint();
        p->shardBitmask = 0xF000;
        p->shardValue = 0x4000;
        p->networkParams = dqvn_test::test_network_params();
        const Message msg(std::move(p), state, dqvn_test::test_receiver_id());

        const nlohmann::json sent = nlohmann::json::parse(
            Bytes::to_string(Base64::decode(msg.header().payload)));
        CPPUNIT_ASSERT_EQUAL(61440, sent.at("shardBitmask").get<int>());
        CPPUNIT_ASSERT_EQUAL(16384, sent.at("shardValue").get<int>());
        // The pair travels alongside networkParams, which is still there.
        CPPUNIT_ASSERT_EQUAL(std::string("test"),
                             sent.at("networkParams").at("name").get<std::string>());

        const Message parsed = Message::deserialize(msg.serialize());
        const auto& hp = dynamic_cast<const NodeHelloPayload&>(parsed.payload());
        CPPUNIT_ASSERT_EQUAL(0xF000u, static_cast<unsigned>(hp.shardBitmask));
        CPPUNIT_ASSERT_EQUAL(0x4000u, static_cast<unsigned>(hp.shardValue));
        // Nothing acts on the pair yet, so the rest of the payload is unaffected
        // by carrying it.
        CPPUNIT_ASSERT_EQUAL(std::string("N_nodeshardhello"), hp.id);
        CPPUNIT_ASSERT_EQUAL(std::string("tcp://5.6.7.8:16230"), hp.listeningOn[0]);
        CPPUNIT_ASSERT_EQUAL(std::string("test"),
                             hp.networkParams.at("name").get<std::string>());
        CPPUNIT_ASSERT(parsed.verify(*state.keypair()));
        CPPUNIT_ASSERT_NO_THROW(parsed.validate_incoming(*state.keypair(), dqvn_test::test_receiver_id(), 3600));
    }
}

// A mask has to select a contiguous run of the most significant hash bits: a
// mask with a gap between its set bits (0x2000, 0x00F0, 0xA000) would describe
// a slice of the hash space that no shard covers, so it is refused -- in the
// node hello, in the request, and in a response node alike.  The deepest masks,
// where only the low bits of the hash are left free, are valid all the same.
void
MessageShardSuite::testShardMaskValidation()
{
    using namespace dqvn;

#if defined(_WIN32)
    // The node hello check in the sweep parses an Ed25519 public key on every
    // one of the 65536 iterations.  Windows CI runs the tests with full page
    // heap, where that parse costs milliseconds and the sweep takes minutes
    // (measured at 275 s, against 5 s on Linux), so it is skipped there.  The
    // rule is still covered on Windows by testInvalidShardRefusedOnTheWire;
    // the exhaustive sweep runs on Linux and macOS.
    // TODO FIXME -- may want to run this test if 'full page heap' is skipped in the windows build
    dqvn_test::skip("the per-mask public-key parse takes minutes under Windows CI");
    return;
#endif

    // Every possible mask value in all three messages.  The valid list is the
    // proposal's table written out, so it states the rule independently of the
    // implementation rather than restating it.
    for (int m = 0; m <= 0xFFFF; ++m) {
        const uint16_t mask = static_cast<uint16_t>(m);
        const bool listed = is_valid_shard_mask(mask);
        const std::string label = "shardBitmask " + std::to_string(m);

        NodeDiscoveryReqPayload req;
        req.reqCount = 8;
        req.shardBitmask = mask;
        req.shardValue = mask;   // inside the mask, so only the mask is under test
        const std::string req_err = req.validate();
        if (listed) {
            CPPUNIT_ASSERT_EQUAL_MESSAGE(label + " rejected in the request: " + req_err,
                                         std::string(), req_err);
        } else {
            CPPUNIT_ASSERT_MESSAGE(label + " accepted in the request", !req_err.empty());
            CPPUNIT_ASSERT(req_err.find("shardBitmask") != std::string::npos);
        }

        const NodeDiscoveryRespPayload resp = make_shard_node_resp(mask, mask);
        const std::string resp_err = resp.validate();
        if (listed) {
            CPPUNIT_ASSERT_EQUAL_MESSAGE(label + " rejected in a response node: " + resp_err,
                                         std::string(), resp_err);
        } else {
            CPPUNIT_ASSERT_MESSAGE(label + " accepted in a response node", !resp_err.empty());
            CPPUNIT_ASSERT(resp_err.find("shardBitmask") != std::string::npos);
        }

        const NodeHelloPayload hello = make_shard_node_hello(mask, mask);
        const std::string hello_err = hello.validate();
        if (listed) {
            CPPUNIT_ASSERT_EQUAL_MESSAGE(label + " rejected in a node hello: " + hello_err,
                                         std::string(), hello_err);
        } else {
            CPPUNIT_ASSERT_MESSAGE(label + " accepted in a node hello", !hello_err.empty());
            CPPUNIT_ASSERT(hello_err.find("shardBitmask") != std::string::npos);
        }
    }

    // The deep end, named: 0xFFF0 is the twelve-bit split into 4096 pieces that
    // the widened 16-bit fields exist for, and the sweep above must not have
    // refused it.  One bit lower (0xFFF1: bit 15 clear, bit 0 set) is not a run
    // from the MSB and must be refused, so the rule cannot be counting set bits
    // or looking only at the high bits.
    {
        NodeDiscoveryReqPayload req;
        req.reqCount = 8;
        req.shardBitmask = 0xFFF0;
        req.shardValue = 0xFFF0;
        CPPUNIT_ASSERT_MESSAGE("0xFFF0 rejected: " + req.validate(), req.validate().empty());
        CPPUNIT_ASSERT_MESSAGE("0xFFF0 rejected in a response node",
                               make_shard_node_resp(0xFFF0, 0xFFF0).validate().empty());
        CPPUNIT_ASSERT_MESSAGE("0xFFF0 rejected in a node hello",
                               make_shard_node_hello(0xFFF0, 0xFFF0).validate().empty());

        req.shardBitmask = 0xFFF1;
        req.shardValue = 0xFFF0;
        CPPUNIT_ASSERT_MESSAGE("0xFFF1 accepted", !req.validate().empty());
        CPPUNIT_ASSERT(!make_shard_node_resp(0xFFF1, 0xFFF0).validate().empty());
        CPPUNIT_ASSERT(!make_shard_node_hello(0xFFF1, 0xFFF0).validate().empty());
    }

    // 0x0000/0x0000 is a valid shard -- the whole hash space, which is what a
    // node that does not shard serves -- so validation must not require
    // sharding.
    NodeDiscoveryReqPayload plain;
    plain.reqCount = 8;
    CPPUNIT_ASSERT_MESSAGE(plain.validate(), plain.validate().empty());
}

// The value may only set bits the mask selects.  Under 0xC000 those are the four
// pieces of the proposal's table, 0x0000/0x4000/0x8000/0xC000; under 0x0000 (no
// sharding) only 0x0000 is; under 0xFFFF every value is one of its 65536
// pieces.
void
MessageShardSuite::testShardValueWithinMask()
{
    using namespace dqvn;

#if defined(_WIN32)
    // As in testShardMaskValidation: the node hello check parses a public key
    // once per iteration (twice for a refused value), which is minutes under
    // the Windows CI page heap (measured at 514 s) and seconds elsewhere.
    // TODO FIXME -- may want to run this test if 'full page heap' is skipped in the windows build
    dqvn_test::skip("the per-value public-key parse takes minutes under Windows CI");
    return;
#endif

    for (int v = 0; v <= 0xFFFF; ++v) {
        const uint16_t value = static_cast<uint16_t>(v);

        NodeDiscoveryReqPayload req;
        req.reqCount = 8;
        req.shardBitmask = 0xC000;
        req.shardValue = value;
        const std::string err = req.validate();
        const bool expected = value == 0x0000 || value == 0x4000
            || value == 0x8000 || value == 0xC000;
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "shardValue " + std::to_string(v) + " under shardBitmask 49152",
            expected, err.empty());
        if (!expected) {
            // The mask is valid here, so the refusal must be the value check
            // and not the mask check.
            CPPUNIT_ASSERT(err.find("shardValue invalid") != std::string::npos);
            CPPUNIT_ASSERT(err.find("shardBitmask invalid") == std::string::npos);

            // The same pair is refused in a response node and in a node hello.
            const NodeDiscoveryRespPayload resp = make_shard_node_resp(0xC000, value);
            CPPUNIT_ASSERT(!resp.validate().empty());
            CPPUNIT_ASSERT(!make_shard_node_hello(0xC000, value).validate().empty());
        }

        req.shardBitmask = 0x0000;
        CPPUNIT_ASSERT_EQUAL_MESSAGE("0/0 is the whole hash space",
                                     value == 0x0000, req.validate().empty());

        req.shardBitmask = 0xFFFF;
        CPPUNIT_ASSERT_MESSAGE(
            "shardValue " + std::to_string(v) + " under shardBitmask 65535: "
            + req.validate(), req.validate().empty());

        // The node hello is validated by the same rule, so it agrees with the
        // request on every value.
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "node hello shardValue " + std::to_string(v) + " under shardBitmask 0xC000",
            expected, make_shard_node_hello(0xC000, value).validate().empty());
    }

    // The deep end, named: 0xFFF0 selects all but the low four bits of the hash,
    // so that split has 4096 pieces and 0xFFF0 is one of them.  A value that
    // sets a bit below the mask (0xFFF1, 0x000F) names no piece of it.
    struct ValueCase
    {
        uint16_t value;
        bool valid;
    };
    const ValueCase deep[] = {
        {0x0000, true},
        {0x0010, true},
        {0x1230, true},
        {0xFFF0, true},
        {0x0001, false},
        {0x000F, false},
        {0xFFF1, false},
        {0xFFFE, false},
    };
    for (const ValueCase& c : deep) {
        NodeDiscoveryReqPayload req;
        req.reqCount = 8;
        req.shardBitmask = 0xFFF0;
        req.shardValue = c.value;
        const std::string err = req.validate();
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "shardValue " + std::to_string(c.value) + " under shardBitmask 65520",
            c.valid, err.empty());

        // The node hello agrees, in the request and in a response node.
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "node hello shardValue " + std::to_string(c.value)
            + " under shardBitmask 65520",
            c.valid, make_shard_node_hello(0xFFF0, c.value).validate().empty());
        CPPUNIT_ASSERT_EQUAL_MESSAGE(
            "response node shardValue " + std::to_string(c.value)
            + " under shardBitmask 65520",
            c.valid, make_shard_node_resp(0xFFF0, c.value).validate().empty());
    }
}

// The same rules on the wire, where a peer reads them: the values are integers
// in range, so from_json() reads them without complaint and validate() is what
// refuses the shard when the message is checked.  A shard the proposal allows,
// and a message that omits the pair entirely, both pass.
void
MessageShardSuite::testInvalidShardRefusedOnTheWire()
{
    using namespace dqvn;

    const ComponentState state = make_test_state("N_nodeshardwire");

    // A real identity key for the node hello frames below, rendered as a JSON
    // string literal, because the payload validator parses publicKey.
    const std::string pem_json =
        nlohmann::json(dqvn_test::test_public_key_pem()).dump();
    const std::string fp_json =
        nlohmann::json(dqvn_test::test_public_key_fingerprint()).dump();

    struct FrameCase
    {
        const char* msg_type;
        std::string json;
        const char* field;    // named in the error detail
    };
    const FrameCase bad_frames[] = {
        // A mask with a gap: bits 7 to 4 are set and bit 15 is not.
        {"nodeDiscoveryReq_v1",
         R"({"reqCount":8,"shardBitmask":240,"shardValue":240})",
         "shardBitmask"},
        // A value outside its mask: 0x2000 is not one of 0xC000's four pieces.
        {"nodeDiscoveryReq_v1",
         R"({"reqCount":8,"shardBitmask":49152,"shardValue":8192})",
         "shardValue"},
        {"nodeDiscoveryResp_v1",
         R"({"nodes":[{"listeningOn":["tcp://1.2.3.4:16230"],)"
         R"("shardBitmask":49152,"shardValue":8192}]})",
         "shardValue"},
        // One bit below the deepest mask, which is not a run from the MSB.
        {"nodeDiscoveryResp_v1",
         R"({"nodes":[{"listeningOn":["tcp://1.2.3.4:16230"],)"
         R"("shardBitmask":65521,"shardValue":65520}]})",
         "shardBitmask"},
        // A node hello whose value sets bits the mask does not select: under
        // 0xF000 the pieces are 0x0000, 0x1000, ... 0xF000, not 0x0F00.
        {"nodeHello_v1",
         R"({"id":"N_n","userAgent":"ua","listeningOn":["tcp://1.2.3.4:16230"],)"
         R"("publicKey":)" + pem_json
             + R"(,"publicKeyFingerprint":)" + fp_json
             + R"(,"networkParams":)" + dqvn_test::test_network_params().dump()
             + R"(,"shardBitmask":61440,"shardValue":3840})",
         "shardValue"},
    };
    for (const FrameCase& c : bad_frames) {
        const Message parsed = Message::deserialize(
            make_signed_frame(state, "shard-bad", c.msg_type, c.json));
        try {
            parsed.validate_without_signature(dqvn_test::test_receiver_id(), 3600);
            CPPUNIT_FAIL(std::string(c.msg_type) + " carrying an invalid shard ("
                         + c.json + ") was accepted");
        } catch (const ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(ERR_PAYLOAD_INVALID, e.error());
            CPPUNIT_ASSERT_EQUAL(108, e.error_num());
            CPPUNIT_ASSERT(std::string(e.what()).find(c.field) != std::string::npos);
        }
    }

    // The same messages carrying a shard the proposal allows are accepted, so
    // the rejections above are about the shard and not about the frames.  Two
    // cases carry no shard fields at all, as a peer written before them would:
    // that is the 0x0000/0x0000 pair, and it must be accepted -- for a node
    // hello in particular, since a hello goes to peers that predate the fields.
    const FrameCase ok_frames[] = {
        {"nodeDiscoveryReq_v1",
         R"({"reqCount":8,"shardBitmask":65520,"shardValue":65520})",
         "shardBitmask"},
        {"nodeDiscoveryReq_v1", R"({"reqCount":8})", "shardBitmask"},
        {"nodeHello_v1",
         R"({"id":"N_n","userAgent":"ua","listeningOn":["tcp://1.2.3.4:16230"],)"
         R"("publicKey":)" + pem_json
             + R"(,"publicKeyFingerprint":)" + fp_json
             + R"(,"networkParams":)" + dqvn_test::test_network_params().dump()
             + R"(,"shardBitmask":61440,"shardValue":16384})",
         "shardBitmask"},
        {"nodeHello_v1",
         R"({"id":"N_n","userAgent":"ua","listeningOn":["tcp://1.2.3.4:16230"],)"
         R"("publicKey":)" + pem_json
             + R"(,"publicKeyFingerprint":)" + fp_json
             + R"(,"networkParams":)" + dqvn_test::test_network_params().dump()
             + R"(})",
         "shardBitmask"},
        {"nodeDiscoveryResp_v1",
         R"({"nodes":[{"listeningOn":["tcp://1.2.3.4:16230"],)"
         R"("shardBitmask":49152,"shardValue":49152}]})",
         "shardBitmask"},
    };
    for (const FrameCase& c : ok_frames) {
        const Message parsed = Message::deserialize(
            make_signed_frame(state, "shard-ok", c.msg_type, c.json));
        CPPUNIT_ASSERT_NO_THROW(parsed.validate_without_signature(dqvn_test::test_receiver_id(), 3600));
    }
}
