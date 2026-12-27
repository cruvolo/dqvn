// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Regression tests for the JSON nesting depth bound (gh issue #118).
//
// The frame-size cap bounds bytes, not nesting depth: a deeply nested document
// can overflow the stack when the parsed tree is walked, copied, or dumped.
// These tests build nested JSON just below and just above the configured
// limit (64 by default) for the outer frame, decoded payloads, stored payload
// strings, and the pair validator's decrypted plaintext, and check that the
// boundary is exact and that over-depth input fails through the normal error
// path rather than crashing.

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "ComponentState.h"
#include "Config.h"
#include "HashTree.h"
#include "JsonParse.h"
#include "Log.h"
#include "Message.h"
#include "ProtocolErrors.h"
#include "Qsl.h"
#include "QslValidator.h"
#include "Qso.h"
#include "Util.h"
#include "crypto/AesGcm.h"
#include "crypto/Ed25519KeyPair.h"

#include "qsl_fixtures.h"
#include "test_message_common.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>
#include <nlohmann/json.hpp>

namespace fs = std::filesystem;

namespace
{

// Restore the process-wide JSON depth limit when a test leaves scope, even if
// an assertion throws.
class MaxDepthScope
{
public:
    explicit MaxDepthScope(std::size_t depth)
        : previous_(dqvn::max_json_depth())
    {
        dqvn::set_max_json_depth(depth);
    }

    ~MaxDepthScope()
    {
        dqvn::set_max_json_depth(previous_);
    }

    MaxDepthScope(const MaxDepthScope&) = delete;
    MaxDepthScope& operator=(const MaxDepthScope&) = delete;

private:
    std::size_t previous_;
};

// A JSON value nested `depth` containers deep, built iteratively so the test
// itself does not recurse.
nlohmann::json
deep_json(std::size_t depth, bool objects)
{
    nlohmann::json value = 0;
    for (std::size_t i = 0; i < depth; ++i) {
        if (objects) {
            nlohmann::json object = nlohmann::json::object();
            object["a"] = std::move(value);
            value = std::move(object);
        } else {
            nlohmann::json array = nlohmann::json::array();
            array.push_back(std::move(value));
            value = std::move(array);
        }
    }
    return value;
}

// A JSON text of `depth` nested arrays around a scalar, for cases where a
// string is wanted directly.
std::string
nested_arrays_text(std::size_t depth)
{
    return std::string(depth, '[') + "0" + std::string(depth, ']');
}

// A qsl_v1 payload document with `awards` set to the supplied v1's call1
// awards and the id recomputed to match.  `award_depth` is the number of
// containers below the awards object; the payload root is level 1, qsl is 2,
// call1 is 3, awards is 4, so the deepest container is level 4 + award_depth.
std::string
qsl_payload_with_deep_awards(std::size_t award_depth, bool objects)
{
    nlohmann::json payload = dqvn_test::qsl_fixture_same_band_payload();
    payload["qsl"]["call1"]["awards"]["deep"] = deep_json(award_depth, objects);
    payload["id"] = dqvn::qsl_record_id(payload["qsl"]).wire;
    return payload.dump();
}

nlohmann::json
node_hello_payload_with_deep_params(std::size_t depth, bool objects)
{
    nlohmann::json payload;
    payload["id"] = "N_hellodepth";
    payload["userAgent"] = "depth-test";
    payload["comment"] = "";
    payload["listeningOn"] = nlohmann::json::array({"127.0.0.1:16230"});
    payload["publicKey"] = dqvn_test::test_public_key_pem();
    payload["publicKeyFingerprint"] = dqvn_test::test_public_key_fingerprint();
    payload["shardBitmask"] = 0;
    payload["shardValue"] = 0;
    payload["networkParams"] = dqvn_test::test_network_params();
    payload["networkParams"]["extra"] = deep_json(depth, objects);
    return payload;
}

std::string
ping_frame_with_extra(const std::string& state_id,
                      const std::string& msg_id,
                      std::size_t extra_depth)
{
    const dqvn::ComponentState state = dqvn_test::make_test_state(state_id);
    const std::string base = dqvn_test::make_signed_frame(
        state, msg_id, "ping_v1", R"({"id":7})");
    nlohmann::json frame = nlohmann::json::parse(base);
    frame["extra"] = deep_json(extra_depth, false);
    return frame.dump();
}

nlohmann::json
stored_line_with_deep_payload(const dqvn::Hash256& match_hash,
                              const dqvn::Hash256& keypart,
                              const dqvn::Hash256& fingerprint,
                              std::size_t extra_depth)
{
    nlohmann::json payload;
    payload["matchHash"] = match_hash.to_base64();
    payload["revision"] = 0;
    payload["payload"] = "opaque";
    payload["keypart"] = keypart.to_base64();
    payload["signature"] = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(64, 0x11));
    payload["publicKeyFingerprint"] = fingerprint.to_base64();
    payload["extra"] = deep_json(extra_depth, false);

    nlohmann::json line;
    line["hash"] = match_hash.to_hex();
    line["submitted"] = static_cast<uint64_t>(1);
    line["msg"]["msgType"] = "qsoSubmission_v1";
    line["msg"]["issuedAt"] = 1765000000;
    line["msg"]["payloadStr"] = payload.dump();
    return line;
}

// --- Pair validator helpers (T50), kept local so this file stays compact ---

dqvn::Hash256
hash_with_tag(uint8_t tag)
{
    std::vector<uint8_t> bytes(dqvn::Hash256::kSize, 0x55);
    bytes[0] = tag;
    return dqvn::Hash256::from_bytes(bytes);
}

std::shared_ptr<const dqvn::crypto::KeyPair>
make_callsign_key()
{
    return std::make_shared<dqvn::crypto::Ed25519KeyPair>(
        dqvn::crypto::Ed25519KeyPair::generate());
}

dqvn::Hash256
fingerprint_of(const dqvn::crypto::KeyPair& key)
{
    return dqvn::Hash256::from_bytes(key.fingerprint_bytes());
}

nlohmann::json
qso_plaintext(const std::string& my_call,
              const std::string& their_call,
              const std::string& band,
              const std::string& mode,
              const nlohmann::json& awards)
{
    nlohmann::json j;
    j["my_call"] = my_call;
    j["their_call"] = their_call;
    j["utc_date"] = "2026-04-10";
    j["band"] = band;
    j["mode"] = mode;
    j["sat"] = "";
    j["awards"] = awards;
    return j;
}

dqvn::Entry
build_entry(const dqvn::Hash256& match_hash,
            uint64_t revision,
            const dqvn::Hash256& fingerprint,
            const dqvn::Hash256& keypart,
            const std::string& plaintext,
            const dqvn::crypto::KeyPair& signer,
            const std::string& encrypted,
            uint64_t issued_at = 1765000000)
{
    const std::vector<uint8_t> signature =
        signer.sign(dqvn::Bytes::from_string(plaintext));
    dqvn::PayloadSignature payload_signature{};
    std::copy(signature.begin(), signature.end(), payload_signature.begin());

    nlohmann::json submission;
    submission["matchHash"] = match_hash.to_base64();
    submission["revision"] = static_cast<int64_t>(revision);
    submission["payload"] = encrypted;
    submission["keypart"] = keypart.to_base64();
    submission["signature"] = dqvn::Base64::encode_urlsafe(signature);
    submission["publicKeyFingerprint"] = fingerprint.to_base64();

    dqvn::Entry entry;
    entry.match_hash = match_hash;
    entry.revision = revision;
    entry.key_fingerprint = fingerprint;
    entry.keypart = keypart;
    entry.signature = payload_signature;
    entry.signed_core["msgId"] = "M_pair";
    entry.signed_core["msgType"] = "qsoSubmission_v1";
    entry.signed_core["src"] = "C_testsender";
    entry.signed_core["dest"] = "*";
    entry.signed_core["issuedAt"] = static_cast<int64_t>(issued_at);
    entry.signed_core["nonce"] = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(16, 0x5a));
    entry.signed_core["payload"] = dqvn::Base64::encode_urlsafe(
        dqvn::Bytes::from_string(submission.dump()));
    entry.signed_core["signature"] = dqvn::Base64::encode_urlsafe(
        std::vector<uint8_t>(64, 0x11));
    entry.entry_id = dqvn::HashTree::entry_id(
        match_hash, revision, fingerprint, keypart, payload_signature);
    return entry;
}

struct TestKeyResolver
{
    std::map<std::string, std::shared_ptr<const dqvn::crypto::KeyPair>> keys;

    std::shared_ptr<const dqvn::crypto::KeyPair>
    operator()(const std::string& fingerprint_wire) const
    {
        const auto it = keys.find(fingerprint_wire);
        return it == keys.end() ? nullptr : it->second;
    }
};

struct PairData
{
    std::shared_ptr<const dqvn::crypto::KeyPair> key1;
    std::shared_ptr<const dqvn::crypto::KeyPair> key2;
    dqvn::Entry first;
    dqvn::Entry second;
    dqvn::QslPairValidatorContext context;
};

PairData
make_pair_raw(const std::string& raw1, const std::string& raw2)
{
    PairData data;
    data.key1 = make_callsign_key();
    data.key2 = make_callsign_key();
    const dqvn::Hash256 match_hash = hash_with_tag(0xa5);
    const dqvn::Hash256 fp1 = fingerprint_of(*data.key1);
    const dqvn::Hash256 fp2 = fingerprint_of(*data.key2);

    std::vector<uint8_t> match_key(32);
    for (std::size_t i = 0; i < match_key.size(); ++i)
        match_key[i] = static_cast<uint8_t>(i + 1);
    std::vector<uint8_t> kp1_bytes(32, 0x40);
    for (std::size_t i = 0; i < kp1_bytes.size(); ++i)
        kp1_bytes[i] = static_cast<uint8_t>(0x80 + i);
    const std::vector<uint8_t> kp2_bytes =
        dqvn::Bytes::xor_bytes(match_key, kp1_bytes);
    const dqvn::Hash256 kp1 = dqvn::Hash256::from_bytes(kp1_bytes);
    const dqvn::Hash256 kp2 = dqvn::Hash256::from_bytes(kp2_bytes);

    const std::string encrypted1 = dqvn::crypto::AesGcm::encrypt_b64(
        match_key, dqvn::Bytes::from_string(raw1));
    const std::string encrypted2 = dqvn::crypto::AesGcm::encrypt_b64(
        match_key, dqvn::Bytes::from_string(raw2));
    data.first = build_entry(match_hash, 0, fp1, kp1, raw1, *data.key1,
                             encrypted1);
    data.second = build_entry(match_hash, 0, fp2, kp2, raw2, *data.key2,
                              encrypted2);

    TestKeyResolver resolver;
    resolver.keys[fp1.to_base64()] = data.key1;
    resolver.keys[fp2.to_base64()] = data.key2;
    data.context.resolve_key = resolver;
    return data;
}

} // namespace

class JsonDepthSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(JsonDepthSuite);
    CPPUNIT_TEST(testDefaultLimit);
    CPPUNIT_TEST(testParserBoundary);
    CPPUNIT_TEST(testConfigurableLimit);
    CPPUNIT_TEST(testOuterFrameDepthBoundary);
    CPPUNIT_TEST(testQslPayloadAwardsDepthBoundary);
    CPPUNIT_TEST(testNodeHelloNetworkParamsDepthBoundary);
    CPPUNIT_TEST(testExtractQslRawJsonDepthBoundary);
    CPPUNIT_TEST(testStoredPayloadStrDepthBoundary);
    CPPUNIT_TEST(testQslValidatorPlaintextDepthBoundary);
    CPPUNIT_TEST(testQslValidatorSignedCorePayloadDepth);
    CPPUNIT_TEST(testFindFloatIterative);
    CPPUNIT_TEST(testTraceIncomingDeepFrame);
    CPPUNIT_TEST_SUITE_END();

public:
    void testDefaultLimit();
    void testParserBoundary();
    void testConfigurableLimit();
    void testOuterFrameDepthBoundary();
    void testQslPayloadAwardsDepthBoundary();
    void testNodeHelloNetworkParamsDepthBoundary();
    void testExtractQslRawJsonDepthBoundary();
    void testStoredPayloadStrDepthBoundary();
    void testQslValidatorPlaintextDepthBoundary();
    void testQslValidatorSignedCorePayloadDepth();
    void testFindFloatIterative();
    void testTraceIncomingDeepFrame();
};

CPPUNIT_TEST_SUITE_REGISTRATION(JsonDepthSuite);

void
JsonDepthSuite::testDefaultLimit()
{
    // The library default and the shipped node/client configuration defaults
    // must agree, so a component that forgets to apply its config still gets
    // the documented value.
    const dqvn_test::TempDir dir("dqvn-json-depth-config-");
    dqvn::config::Config cfg((dir.path() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(std::size_t(64), dqvn::kDefaultMaxJsonDepth);
    CPPUNIT_ASSERT_EQUAL(64, cfg.node_max_json_depth());
    CPPUNIT_ASSERT_EQUAL(64, cfg.client_max_json_depth());

    cfg.set_node_max_json_depth(16);
    cfg.set_client_max_json_depth(32);
    CPPUNIT_ASSERT_EQUAL(16, cfg.node_max_json_depth());
    CPPUNIT_ASSERT_EQUAL(32, cfg.client_max_json_depth());
    cfg.save((dir.path() / "config.jsonc").string());
    dqvn::config::Config loaded((dir.path() / "config.jsonc").string());
    CPPUNIT_ASSERT_EQUAL(16, loaded.node_max_json_depth());
    CPPUNIT_ASSERT_EQUAL(32, loaded.client_max_json_depth());

    for (const char* bad : {
             "{ \"node\": { \"maxJsonDepth\": 0 } }",
             "{ \"node\": { \"maxJsonDepth\": -1 } }",
             "{ \"node\": { \"maxJsonDepth\": \"64\" } }",
             "{ \"client\": { \"maxJsonDepth\": 0 } }",
             "{ \"client\": { \"maxJsonDepth\": -1 } }",
             "{ \"client\": { \"maxJsonDepth\": \"64\" } }",
         }) {
        const fs::path path = dir.path() / "bad.jsonc";
        std::ofstream out(path);
        out << bad;
        out.close();
        CPPUNIT_ASSERT_THROW(dqvn::config::Config(path.string()),
                             std::runtime_error);
    }
}

void
JsonDepthSuite::testParserBoundary()
{
    const MaxDepthScope scope(5);
    // A root container is depth 1: five nested arrays are accepted, six are
    // refused.
    CPPUNIT_ASSERT_NO_THROW(dqvn::parse_json_bounded(nested_arrays_text(5)));
    CPPUNIT_ASSERT_THROW(dqvn::parse_json_bounded(nested_arrays_text(6)),
                         nlohmann::json::exception);
    CPPUNIT_ASSERT_THROW(dqvn::parse_json_bounded(nested_arrays_text(6)),
                         dqvn::JsonDepthExceeded);
    CPPUNIT_ASSERT_THROW(dqvn::set_max_json_depth(0), std::invalid_argument);
}

void
JsonDepthSuite::testConfigurableLimit()
{
    const MaxDepthScope scope(8);
    // With the limit lowered to 8, a frame whose extra field has 8 containers
    // (root + 8 = 9) is refused even though it is well below the default 64.
    CPPUNIT_ASSERT_NO_THROW(dqvn::Message::deserialize(
        ping_frame_with_extra("N_depth8a", "depth-ok", 7)));
    try {
        dqvn::Message::deserialize(
            ping_frame_with_extra("N_depth8b", "depth-bad", 8));
        CPPUNIT_FAIL("over-depth frame was accepted under a limit of 8");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(int(dqvn::ERR_BAD_FRAME), e.error_num());
        CPPUNIT_ASSERT(std::string(e.what()).find("nesting depth") != std::string::npos);
    }
}

void
JsonDepthSuite::testOuterFrameDepthBoundary()
{
    // Root frame object is level 1, so 63 nested arrays inside an unknown field
    // reach level 64 and are accepted; 64 arrays reach level 65 and are
    // refused with the frame error.
    const dqvn::Message accepted = dqvn::Message::deserialize(
        ping_frame_with_extra("N_outerok", "outer-ok", 63));
    CPPUNIT_ASSERT_EQUAL(std::string("ping_v1"), accepted.header().msgType);
    try {
        dqvn::Message::deserialize(
            ping_frame_with_extra("N_outerbad", "outer-bad", 64));
        CPPUNIT_FAIL("frame nested past the limit was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(int(dqvn::ERR_BAD_FRAME), e.error_num());
        CPPUNIT_ASSERT(std::string(e.what()).find("nesting depth") != std::string::npos);
    }

    // A known header field nested past the limit is a depth error before any
    // field-type error: the parse never completes.
    const dqvn::ComponentState state =
        dqvn_test::make_test_state("N_knownfield");
    nlohmann::json frame = nlohmann::json::parse(
        dqvn_test::make_signed_frame(state, "known-field", "ping_v1", R"({"id":7})"));
    frame["seenBy"] = deep_json(64, false);
    try {
        dqvn::Message::deserialize(frame.dump());
        CPPUNIT_FAIL("deep known header field was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(int(dqvn::ERR_BAD_FRAME), e.error_num());
    }
}

void
JsonDepthSuite::testQslPayloadAwardsDepthBoundary()
{
    const dqvn::ComponentState state =
        dqvn_test::make_test_state("N_qsldepth");

    for (const bool objects : {false, true}) {
        // Payload level 1, qsl 2, call1 3, awards 4: 60 more containers reach
        // level 64 and are accepted; 61 reach level 65 and are refused with
        // the payload error, never the frame error.
        const std::string accepted_payload = qsl_payload_with_deep_awards(60, objects);
        const std::string accepted_frame = dqvn_test::make_signed_frame(
            state, "qsl-depth-ok", "qsl_v1", accepted_payload);
        const dqvn::Message message = dqvn::Message::deserialize(accepted_frame);
        const auto* payload = dynamic_cast<const dqvn::QslPayload*>(&message.payload());
        CPPUNIT_ASSERT(payload != nullptr);
        CPPUNIT_ASSERT(payload->qsl.call1.awards.contains("deep"));

        const std::string over_payload = qsl_payload_with_deep_awards(61, objects);
        const std::string over_frame = dqvn_test::make_signed_frame(
            state, "qsl-depth-bad", "qsl_v1", over_payload);
        try {
            dqvn::Message::deserialize(over_frame);
            CPPUNIT_FAIL("over-depth qsl_v1 awards were accepted");
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(int(dqvn::ERR_BAD_PAYLOAD_JSON), e.error_num());
            CPPUNIT_ASSERT(std::string(e.what()).find("nesting depth")
                           != std::string::npos);
        }
    }
}

void
JsonDepthSuite::testNodeHelloNetworkParamsDepthBoundary()
{
    const dqvn::ComponentState state =
        dqvn_test::make_test_state("N_hellodepth");

    for (const bool objects : {false, true}) {
        // Payload level 1, networkParams 2: 62 more containers reach level 64
        // and are accepted; 63 reach level 65 and are refused.
        const std::string accepted_frame = dqvn_test::make_signed_frame(
            state, "hello-depth-ok", "nodeHello_v1",
            node_hello_payload_with_deep_params(62, objects).dump());
        const dqvn::Message message = dqvn::Message::deserialize(accepted_frame);
        const auto* payload =
            dynamic_cast<const dqvn::NodeHelloPayload*>(&message.payload());
        CPPUNIT_ASSERT(payload != nullptr);
        CPPUNIT_ASSERT(payload->networkParams.contains("extra"));
        CPPUNIT_ASSERT_EQUAL(std::string(), payload->validate());

        const std::string over_frame = dqvn_test::make_signed_frame(
            state, "hello-depth-bad", "nodeHello_v1",
            node_hello_payload_with_deep_params(63, objects).dump());
        try {
            dqvn::Message::deserialize(over_frame);
            CPPUNIT_FAIL("over-depth networkParams were accepted");
        } catch (const dqvn::ProtocolException& e) {
            CPPUNIT_ASSERT_EQUAL(int(dqvn::ERR_BAD_PAYLOAD_JSON), e.error_num());
            CPPUNIT_ASSERT(std::string(e.what()).find("nesting depth")
                           != std::string::npos);
        }
    }
}

void
JsonDepthSuite::testExtractQslRawJsonDepthBoundary()
{
    // The raw-span scanner used to cap at a literal 512; it now enforces the
    // configured limit.  The qsl member is the second payload container.
    const std::string ok = qsl_payload_with_deep_awards(60, false);
    const std::string raw = dqvn::extract_qsl_raw_json(ok);
    CPPUNIT_ASSERT(raw.find("\"deep\"") != std::string::npos);

    const std::string over = qsl_payload_with_deep_awards(61, false);
    CPPUNIT_ASSERT_THROW(dqvn::extract_qsl_raw_json(over), std::invalid_argument);

    // Lowering the limit is honoured by the scanner as well.
    const MaxDepthScope scope(8);
    const std::string over_small = qsl_payload_with_deep_awards(5, false);
    CPPUNIT_ASSERT_THROW(dqvn::extract_qsl_raw_json(over_small),
                         std::invalid_argument);
}

void
JsonDepthSuite::testStoredPayloadStrDepthBoundary()
{
    const dqvn::Hash256 match_hash = hash_with_tag(0x33);
    const dqvn::Hash256 keypart = hash_with_tag(0x44);
    const dqvn::Hash256 fingerprint = hash_with_tag(0x55);

    // payloadStr root is level 1; 63 nested arrays reach level 64 and parse;
    // 64 reach level 65 and are refused.  Either way the parser must not
    // overflow the stack.
    const dqvn::Entry accepted = dqvn::Entry::from_line(
        stored_line_with_deep_payload(match_hash, keypart, fingerprint, 63));
    CPPUNIT_ASSERT(accepted.match_hash == match_hash);
    CPPUNIT_ASSERT_THROW(
        dqvn::Entry::from_line(
            stored_line_with_deep_payload(match_hash, keypart, fingerprint, 64)),
        std::invalid_argument);
}

void
JsonDepthSuite::testQslValidatorPlaintextDepthBoundary()
{
    const nlohmann::json plaintext_a = qso_plaintext(
        "K1ABC", "W2DEF", "80m", "SSB", {{"usState", "CT"}});
    const nlohmann::json plaintext_b = qso_plaintext(
        "W2DEF", "K1ABC", "80m", "SSB", {{"usState", "NY"}});

    // Plaintext root 1, awards 2: 62 more containers reach level 64 and the
    // pair validates; 63 reach level 65 and the decrypted plaintext is
    // refused as malformed JSON.
    nlohmann::json ok_a = plaintext_a;
    ok_a["awards"]["deep"] = deep_json(62, false);
    PairData ok = make_pair_raw(ok_a.dump(), plaintext_b.dump());
    const dqvn::QslPairValidationResult ok_result =
        dqvn::validate_qsl_pair(ok.first, ok.second, ok.context);
    CPPUNIT_ASSERT_MESSAGE(ok_result.message(), ok_result.ok());

    nlohmann::json bad_a = plaintext_a;
    bad_a["awards"]["deep"] = deep_json(63, false);
    PairData bad = make_pair_raw(bad_a.dump(), plaintext_b.dump());
    const dqvn::QslPairValidationResult bad_result =
        dqvn::validate_qsl_pair(bad.first, bad.second, bad.context);
    CPPUNIT_ASSERT(!bad_result.ok());
    CPPUNIT_ASSERT_EQUAL(dqvn::QslPairValidationReason::malformed_plaintext_json,
                         bad_result.reason);
    CPPUNIT_ASSERT(bad_result.path.find("first.plaintext") != std::string::npos);
}

void
JsonDepthSuite::testQslValidatorSignedCorePayloadDepth()
{
    const nlohmann::json plaintext_a = qso_plaintext(
        "K1ABC", "W2DEF", "80m", "SSB", {{"usState", "CT"}});
    const nlohmann::json plaintext_b = qso_plaintext(
        "W2DEF", "K1ABC", "80m", "SSB", {{"usState", "NY"}});
    PairData data = make_pair_raw(plaintext_a.dump(), plaintext_b.dump());

    // The signed core's payload is a base64 JSON document of its own; nesting
    // it past the limit is refused as an invalid entry payload.
    data.first.signed_core["payload"] = dqvn::Base64::encode_urlsafe(
        dqvn::Bytes::from_string(nested_arrays_text(65)));
    const dqvn::QslPairValidationResult result =
        dqvn::validate_qsl_pair(data.first, data.second, data.context);
    CPPUNIT_ASSERT(!result.ok());
    CPPUNIT_ASSERT_EQUAL(dqvn::QslPairValidationReason::invalid_entry_payload,
                         result.reason);
    CPPUNIT_ASSERT(result.path.find("first.signed_core.payload") != std::string::npos);
}

void
JsonDepthSuite::testFindFloatIterative()
{
    nlohmann::json value;
    value["z"] = nlohmann::json::array({deep_json(60, false)});
    value["a"] = {{"b", nlohmann::json::array({1, 2.5})}};
    std::string bad_path;
    CPPUNIT_ASSERT(dqvn::find_float_in_json(value, "awards", bad_path));
    CPPUNIT_ASSERT_EQUAL(std::string("awards.a.b[1]"), bad_path);

    nlohmann::json no_float;
    no_float["deep"] = deep_json(60, true);
    bad_path.clear();
    CPPUNIT_ASSERT(!dqvn::find_float_in_json(no_float, "awards", bad_path));
    CPPUNIT_ASSERT(bad_path.empty());
}

void
JsonDepthSuite::testTraceIncomingDeepFrame()
{
    // The raw-frame trace path parses before validation; bounded parsing must
    // turn deep input into a logged parse error rather than a crash.  Trace
    // logging has to be enabled or the early guard skips the parsing entirely,
    // so the two calls go to a scratch file sink at trace severity.
    dqvn_test::TempDir dir("dqvn-json-depth-trace-");
    dqvn::Log::Config config;
    config.iso_timestamps = false;
    config.min_severity = dqvn::Severity::trace;
    dqvn::Log::FileSinkConfig file;
    file.path = (dir.path() / "trace.log").string();
    config.file = file;
    dqvn::Log::init(config);
    dqvn::reset_trace_counters_for_test();

    const std::string deep_frame =
        "{\"extra\":" + nested_arrays_text(2000) + "}";
    try {
        CPPUNIT_ASSERT_NO_THROW(dqvn::trace_incoming("127.0.0.1:1", deep_frame));

        const std::string deep_payload = nested_arrays_text(2000);
        nlohmann::json frame;
        frame["payload"] = dqvn::Base64::encode_urlsafe(
            dqvn::Bytes::from_string(deep_payload));
        CPPUNIT_ASSERT_NO_THROW(
            dqvn::trace_incoming("127.0.0.1:1", frame.dump()));
    } catch (...) {
        dqvn::Log::reset();
        throw;
    }
    dqvn::Log::reset();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(2),
                         dqvn::trace_format_count_for_test());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(2),
                         dqvn::trace_raw_parse_count_for_test());
}
