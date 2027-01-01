// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared QSL identity and signature helper tests (T49): canonical bytes, QSL
// record id renderings, advisory canonical identity, exact-byte signature
// verification, and raw qsl span retention in the message codec.

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "ComponentState.h"
#include "Message.h"
#include "Qsl.h"

#include "crypto/P384KeyPair.h"

#include "p384_signature_fixtures.h"
#include "qsl_fixtures.h"
#include "test_message_common.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{

dqvn::QslBody
fixture_body()
{
    dqvn::QslPayload payload;
    payload.from_json(dqvn_test::qsl_fixture_same_band_payload());
    return payload.qsl;
}

dqvn::QslAdvisory
fixture_advisory()
{
    dqvn::QslAdvisory advisory;
    advisory.reason = "revision_conflict";
    advisory.resubmit = {"K1ABC"};
    advisory.revision = {0};
    return advisory;
}

std::string
noncanonical_raw_qsl()
{
    return
        "{ \"sat\": null,\n"
        "  \"call2\": { \"awards\": { \"usState\": \"NY\", \"grid6\": \"FN23tq\" },"
        " \"revision\": 0, \"mode\": \"SSB\", \"band\": \"80m\", \"callsign\": \"W2DEF\" },"
        "  \"qsoDateUtc\": \"2026-04-10\","
        "  \"call1\": { \"awards\": { \"usState\": \"CT\", \"dxccNum\": 291,"
        " \"dxccName\": \"United States of America\" },"
        " \"revision\": 0, \"mode\": \"SSB\", \"band\": \"80m\", \"callsign\": \"K1ABC\" } }";
}

} // namespace

class QslIdentitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslIdentitySuite);
    CPPUNIT_TEST(testCanonicalBytesKnownAnswer);
    CPPUNIT_TEST(testCanonicalBytesOmitsSatAndRejectsInvalid);
    CPPUNIT_TEST(testQslRecordIdKnownAnswer);
    CPPUNIT_TEST(testAdvisoryCanonicalIdentity);
    CPPUNIT_TEST(testVerifyQslSignature);
    CPPUNIT_TEST(testVerifyAdvisorySignature);
    CPPUNIT_TEST(testRawQslSpanRetainedAndReemitted);
    CPPUNIT_TEST(testExtractQslRawJsonEdgeCases);
    CPPUNIT_TEST_SUITE_END();

public:
    void testCanonicalBytesKnownAnswer();
    void testCanonicalBytesOmitsSatAndRejectsInvalid();
    void testQslRecordIdKnownAnswer();
    void testAdvisoryCanonicalIdentity();
    void testVerifyQslSignature();
    void testVerifyAdvisorySignature();
    void testRawQslSpanRetainedAndReemitted();
    void testExtractQslRawJsonEdgeCases();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslIdentitySuite);

void
QslIdentitySuite::testCanonicalBytesKnownAnswer()
{
    const dqvn::QslBody body = fixture_body();
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(),
                         dqvn::canonical_qsl_bytes(body));
    const nlohmann::json qsl_json = dqvn_test::qsl_fixture_same_band_qsl();
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(),
                         dqvn::canonical_qsl_bytes(qsl_json));
    CPPUNIT_ASSERT_EQUAL(std::string("dqvn-qsl-v1|"), std::string(dqvn::kQslIdDomain));
}

void
QslIdentitySuite::testCanonicalBytesOmitsSatAndRejectsInvalid()
{
    nlohmann::json qsl = dqvn_test::qsl_fixture_same_band_qsl();
    qsl["sat"] = nullptr;
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(),
                         dqvn::canonical_qsl_bytes(qsl));
    qsl["sat"] = "";
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(),
                         dqvn::canonical_qsl_bytes(qsl));
    qsl.erase("sat");
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(),
                         dqvn::canonical_qsl_bytes(qsl));

    // Present false cross flags are rejected.
    qsl = dqvn_test::qsl_fixture_same_band_qsl();
    qsl["crossBand"] = false;
    CPPUNIT_ASSERT_THROW(dqvn::canonical_qsl_bytes(qsl), std::invalid_argument);
    qsl = dqvn_test::qsl_fixture_same_band_qsl();
    qsl["crossMode"] = false;
    CPPUNIT_ASSERT_THROW(dqvn::canonical_qsl_bytes(qsl), std::invalid_argument);

    // Floating-point awards are rejected; the same value as a string is valid.
    qsl = dqvn_test::qsl_fixture_same_band_qsl();
    qsl["call1"]["awards"]["flt"] = 1.25;
    CPPUNIT_ASSERT_THROW(dqvn::canonical_qsl_bytes(qsl), std::invalid_argument);
    qsl["call1"]["awards"]["flt"] = "1.25";
    CPPUNIT_ASSERT_NO_THROW(dqvn::canonical_qsl_bytes(qsl));

    // Key order and whitespace do not change canonical bytes.
    const std::string reordered =
        "{ \"qsoDateUtc\": \"2026-04-10\", \"call2\": { \"callsign\": \"W2DEF\", "
        "\"band\": \"80m\", \"mode\": \"SSB\", \"revision\": 0, \"awards\": "
        "{ \"usState\": \"NY\", \"grid6\": \"FN23tq\" } }, \"call1\": { "
        "\"callsign\": \"K1ABC\", \"band\": \"80m\", \"mode\": \"SSB\", "
        "\"revision\": 0, \"awards\": { \"dxccName\": \"United States of America\", "
        "\"dxccNum\": 291, \"usState\": \"CT\" } } }";
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(),
                         dqvn::canonical_qsl_bytes(nlohmann::json::parse(reordered)));
    CPPUNIT_ASSERT_THROW(dqvn::canonical_qsl_bytes(nlohmann::json::array()),
                         std::invalid_argument);
}

void
QslIdentitySuite::testQslRecordIdKnownAnswer()
{
    const dqvn::QslBody body = fixture_body();
    const dqvn::QslRecordId id = dqvn::qsl_record_id(body);
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_id(), id.wire);
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_id_hex(), id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(32), id.bytes.size());

    const std::vector<uint8_t> from_wire = dqvn::Base64::decode(id.wire);
    const std::vector<uint8_t> from_hex = dqvn::Bytes::from_hex(id.hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(32), from_wire.size());
    for (std::size_t i = 0; i < 32; ++i) {
        CPPUNIT_ASSERT_EQUAL(int(id.bytes[i]), int(from_wire[i]));
        CPPUNIT_ASSERT_EQUAL(int(id.bytes[i]), int(from_hex[i]));
    }

    const dqvn::QslRecordId from_json = dqvn::qsl_record_id(
        dqvn_test::qsl_fixture_same_band_qsl());
    CPPUNIT_ASSERT_EQUAL(id.wire, from_json.wire);
    CPPUNIT_ASSERT_EQUAL(id.hex, from_json.hex);

    dqvn::QslPayload revisions;
    revisions.from_json(dqvn_test::qsl_fixture_revisions_payload());
    const dqvn::QslRecordId rev_id = dqvn::qsl_record_id(revisions.qsl);
    CPPUNIT_ASSERT_EQUAL(std::string("EtKXew84N2DlzaC305z-UfbVGu7N1a7YeX5i-CnEArs"),
                         rev_id.wire);

    dqvn::QslBody changed = body;
    changed.call1.revision = 1;
    const dqvn::QslRecordId changed_id = dqvn::qsl_record_id(changed);
    CPPUNIT_ASSERT(changed_id.wire != id.wire);
    CPPUNIT_ASSERT(changed_id.hex != id.hex);

    CPPUNIT_ASSERT(dqvn::qsl_wire_id_matches(id.wire, body));
    CPPUNIT_ASSERT(!dqvn::qsl_wire_id_matches("wrong", body));
    CPPUNIT_ASSERT(dqvn::qsl_wire_id_matches(id.wire, dqvn_test::qsl_fixture_same_band_qsl()));
}

void
QslIdentitySuite::testAdvisoryCanonicalIdentity()
{
    const dqvn::QslAdvisory advisory = fixture_advisory();
    const std::string expected =
        "{\"reason\":\"revision_conflict\",\"resubmit\":[\"K1ABC\"],\"revision\":[0]}";
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::canonical_advisory_bytes(advisory));
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::canonical_advisory_bytes(advisory.to_json()));

    // The json overload ignores key order and accepts the advisory object.
    const nlohmann::json reordered = {
        {"revision", nlohmann::json::array({0})},
        {"reason", "revision_conflict"},
        {"resubmit", nlohmann::json::array({"K1ABC"})}
    };
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::canonical_advisory_bytes(reordered));

    // An entry's signatures are not part of the advisory canonical identity.
    dqvn::QslAdvisoryEntry entry;
    entry.advisory = advisory;
    entry.signedBy.push_back(dqvn::SignedByEntry{
        dqvn_test::qsl_fixture_signer_id1(),
        "c2lnbmF0dXJlMQ",
        dqvn_test::qsl_fixture_fingerprint1()
    });
    CPPUNIT_ASSERT_EQUAL(expected, dqvn::canonical_advisory_bytes(entry));
    CPPUNIT_ASSERT_EQUAL(
        std::string("c9581709eba870ec95c2d0b9bc2ac73ceaf0f8c47e23b8daa61952282149a0df"),
        dqvn::advisory_digest(advisory));
    CPPUNIT_ASSERT_EQUAL(dqvn::advisory_digest(advisory), dqvn::advisory_digest(entry));

    entry.signedBy.push_back(dqvn::SignedByEntry{
        dqvn_test::qsl_fixture_signer_id2(),
        "c2lnbmF0dXJlMg",
        dqvn_test::qsl_fixture_fingerprint2()
    });
    CPPUNIT_ASSERT_EQUAL(dqvn::advisory_digest(advisory), dqvn::advisory_digest(entry));

    dqvn::QslAdvisory different = advisory;
    different.reason = "another_reason";
    CPPUNIT_ASSERT(dqvn::advisory_digest(different) != dqvn::advisory_digest(advisory));

    nlohmann::json bad = advisory.to_json();
    bad["extra"] = 1;
    CPPUNIT_ASSERT_THROW(dqvn::canonical_advisory_bytes(bad), std::invalid_argument);

    dqvn::QslAdvisory mismatch = advisory;
    mismatch.revision.push_back(1);
    CPPUNIT_ASSERT_THROW(dqvn::canonical_advisory_bytes(mismatch), std::invalid_argument);
}

void
QslIdentitySuite::testVerifyQslSignature()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const dqvn::crypto::P384KeyPair other =
        dqvn::crypto::P384KeyPair::generate();
    const std::string raw = noncanonical_raw_qsl();
    const std::vector<uint8_t> signature =
        key.sign(dqvn::Bytes::from_string(raw));
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), signature.size());
    const std::string signature_b64 = dqvn::Base64::encode_urlsafe(signature);

    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(raw, key, signature));
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(raw, key, signature_b64));
    CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(raw, other, signature_b64));
    CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(raw + " ", key, signature_b64));
    CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(raw, key, "!!!!"));
    CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(
        raw, key, dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(10, 0x11))));
    // Only the fixed 96-byte P-384 P1363 length is accepted: the old 64-byte
    // length and off-by-one lengths fail through both overloads.
    for (const std::size_t length : {std::size_t(64), std::size_t(95),
                                     std::size_t(97)}) {
        const std::vector<uint8_t> wrong_length(length, 0x11);
        CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(raw, key, wrong_length));
        CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(
            raw, key, dqvn::Base64::encode_urlsafe(wrong_length)));
    }

    // Verification is over the exact received bytes, not a canonical
    // re-serialization.
    const nlohmann::json qsl_json = nlohmann::json::parse(raw);
    const std::string canonical = dqvn::canonical_qsl_bytes(qsl_json);
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(), canonical);
    CPPUNIT_ASSERT(canonical != raw);
    CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(canonical, key, signature_b64));

    // A signature over canonical bytes does not verify over the noncanonical
    // wire bytes either.
    const std::vector<uint8_t> canonical_sig =
        key.sign(dqvn::Bytes::from_string(canonical));
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(
        canonical, key, dqvn::Base64::encode_urlsafe(canonical_sig)));
    CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(
        raw, key, dqvn::Base64::encode_urlsafe(canonical_sig)));

    // P-384 signing is deterministic: the same input yields the same 96-byte
    // P1363 signature.
    CPPUNIT_ASSERT(signature == key.sign(dqvn::Bytes::from_string(raw)));

    // The malleated (r, n - s) encoding is high-S and must be rejected by
    // both overloads rather than verifying as a second valid signature.
    const std::vector<uint8_t> high_s =
        dqvn_test::p384_high_s_variant(signature);
    CPPUNIT_ASSERT(high_s != signature);
    CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(raw, key, high_s));
    CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(
        raw, key, dqvn::Base64::encode_urlsafe(high_s)));
}

void
QslIdentitySuite::testVerifyAdvisorySignature()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const dqvn::crypto::P384KeyPair other =
        dqvn::crypto::P384KeyPair::generate();
    const std::string wire_id = dqvn_test::qsl_fixture_same_band_id();
    const dqvn::QslAdvisory advisory = fixture_advisory();
    const std::string input = wire_id + "|" + dqvn::canonical_advisory_bytes(advisory);
    const std::vector<uint8_t> signature = key.sign(dqvn::Bytes::from_string(input));
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), signature.size());
    const std::string signature_b64 = dqvn::Base64::encode_urlsafe(signature);

    CPPUNIT_ASSERT(dqvn::verify_advisory_signature(wire_id, advisory, key, signature));
    CPPUNIT_ASSERT(dqvn::verify_advisory_signature(wire_id, advisory, key, signature_b64));
    CPPUNIT_ASSERT(dqvn::verify_advisory_signature(
        wire_id, advisory.to_json(), key, signature_b64));
    CPPUNIT_ASSERT(!dqvn::verify_advisory_signature(wire_id, advisory, other, signature_b64));

    // Changing the qsl id or transplanting to another advisory fails.
    CPPUNIT_ASSERT(!dqvn::verify_advisory_signature(
        dqvn_test::qsl_fixture_same_band_id() + "x", advisory, key, signature_b64));
    dqvn::QslAdvisory other_advisory = advisory;
    other_advisory.reason = "another_reason";
    CPPUNIT_ASSERT(!dqvn::verify_advisory_signature(
        wire_id, other_advisory, key, signature_b64));

    // The advisory signature is over the tuple, not the advisory bytes alone
    // and not the qsl bytes alone.
    const std::vector<uint8_t> bare_signature =
        key.sign(dqvn::Bytes::from_string(dqvn::canonical_advisory_bytes(advisory)));
    CPPUNIT_ASSERT(!dqvn::verify_advisory_signature(
        wire_id, advisory, key, dqvn::Base64::encode_urlsafe(bare_signature)));
    CPPUNIT_ASSERT(!dqvn::verify_qsl_signature(
        dqvn::canonical_advisory_bytes(advisory), key, signature_b64));

    // An advisory entry with signatures still verifies over the same tuple.
    dqvn::QslAdvisoryEntry entry;
    entry.advisory = advisory;
    entry.signedBy.push_back(dqvn::SignedByEntry{
        dqvn_test::qsl_fixture_signer_id1(),
        signature_b64,
        dqvn_test::qsl_fixture_fingerprint1()
    });
    CPPUNIT_ASSERT(dqvn::verify_advisory_signature(
        wire_id, entry.advisory, key, signature_b64));
    CPPUNIT_ASSERT(!dqvn::verify_advisory_signature(wire_id, advisory, key, "!!!!"));
    for (const std::size_t length : {std::size_t(64), std::size_t(95),
                                     std::size_t(97)}) {
        const std::vector<uint8_t> wrong_length(length, 0x11);
        CPPUNIT_ASSERT(!dqvn::verify_advisory_signature(
            wire_id, advisory, key, wrong_length));
        CPPUNIT_ASSERT(!dqvn::verify_advisory_signature(
            wire_id, advisory, key, dqvn::Base64::encode_urlsafe(wrong_length)));
    }

    // Deterministic re-signing yields the same signature, and the malleated
    // high-S form is rejected.
    CPPUNIT_ASSERT(
        signature == key.sign(dqvn::Bytes::from_string(input)));
    const std::vector<uint8_t> high_s =
        dqvn_test::p384_high_s_variant(signature);
    CPPUNIT_ASSERT(high_s != signature);
    CPPUNIT_ASSERT(!dqvn::verify_advisory_signature(
        wire_id, advisory, key, high_s));
    CPPUNIT_ASSERT(!dqvn::verify_advisory_signature(
        wire_id, advisory, key, dqvn::Base64::encode_urlsafe(high_s)));
}

void
QslIdentitySuite::testRawQslSpanRetainedAndReemitted()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::string raw_qsl = noncanonical_raw_qsl();
    const std::string raw_sig_b64 = dqvn::Base64::encode_urlsafe(
        key.sign(dqvn::Bytes::from_string(raw_qsl)));
    const nlohmann::json signer = dqvn_test::qsl_fixture_signer1();
    const std::string payload_json =
        "{\"signedBy\":[" + signer.dump() + "],\"id\":\""
        + dqvn_test::qsl_fixture_same_band_id() + "\",\"qsl\":" + raw_qsl
        + ",\"updatedAt\":1796918050}";

    const dqvn::ComponentState state = dqvn_test::make_test_state("N_node1");
    const std::string frame = dqvn_test::make_signed_frame(
        state, "qsl-raw-span", "qsl_v1", payload_json, "*");
    const dqvn::Message message = dqvn::Message::deserialize(frame);
    const auto* payload = dynamic_cast<const dqvn::QslPayload*>(&message.payload());
    CPPUNIT_ASSERT(payload != nullptr);
    CPPUNIT_ASSERT_EQUAL(raw_qsl, payload->raw_qsl_json);
    CPPUNIT_ASSERT(payload->updatedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(1796918050), *payload->updatedAt);
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(payload->raw_qsl_json, key, raw_sig_b64));
    CPPUNIT_ASSERT(dqvn::qsl_wire_id_matches(payload->id, payload->qsl));
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(),
                         dqvn::canonical_qsl_bytes(payload->qsl));

    // Re-emitting a payload built from the stored record preserves the raw
    // qsl bytes the signatures cover, even though the parsed qsl is canonical.
    std::unique_ptr<dqvn::MsgPayload> copy = payload->clone();
    const dqvn::Message outgoing(std::move(copy), state, "*");
    const dqvn::Message reparsed = dqvn::Message::deserialize(outgoing.serialize());
    const auto* payload2 = dynamic_cast<const dqvn::QslPayload*>(&reparsed.payload());
    CPPUNIT_ASSERT(payload2 != nullptr);
    CPPUNIT_ASSERT_EQUAL(raw_qsl, payload2->raw_qsl_json);
    CPPUNIT_ASSERT(payload2->updatedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(1796918050), *payload2->updatedAt);
    CPPUNIT_ASSERT(dqvn::verify_qsl_signature(payload2->raw_qsl_json, key, raw_sig_b64));
}

void
QslIdentitySuite::testExtractQslRawJsonEdgeCases()
{
    const std::string payload =
        R"({"id":"x","qsl":{"a":"}","b":[1,2,{"c":true}]},"signedBy":[]})";
    CPPUNIT_ASSERT_EQUAL(
        std::string(R"({"a":"}","b":[1,2,{"c":true}]})"),
        dqvn::extract_qsl_raw_json(payload));

    // An escaped member name still names the qsl object.
    CPPUNIT_ASSERT_EQUAL(
        std::string(R"({"a":1})"),
        dqvn::extract_qsl_raw_json(R"({"qsl":{"a":1}})"));
    CPPUNIT_ASSERT_EQUAL(
        std::string(R"({ "a" : 1 })"),
        dqvn::extract_qsl_raw_json(R"({"id":"x","qsl": { "a" : 1 } })"));
    CPPUNIT_ASSERT_THROW(dqvn::extract_qsl_raw_json("[]"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::extract_qsl_raw_json("{}"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(dqvn::extract_qsl_raw_json(R"({"id":"x"})"),
                         std::invalid_argument);
}
