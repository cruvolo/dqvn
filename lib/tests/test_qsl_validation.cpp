// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Schema and model tests for the shared qsl_v1 object (T49a).  Fixtures come
// from qsl_fixtures.h with ids and canonical bytes computed independently.

#include <cstdint>
#include <string>
#include <vector>

#include "Message.h"
#include "ProtocolErrors.h"
#include "Qsl.h"
#include "Qso.h"

#include "qsl_fixtures.h"
#include "test_message_common.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{

void
expect_payload_failure(const nlohmann::json& payload,
                       dqvn::QslValidationReason reason,
                       const std::string& path_part)
{
    const dqvn::QslValidationResult result = dqvn::validate_qsl_payload_json(payload);
    CPPUNIT_ASSERT_MESSAGE("payload was accepted", !result.ok());
    CPPUNIT_ASSERT_MESSAGE(result.message(),
                           result.reason == reason);
    if (!path_part.empty()) {
        CPPUNIT_ASSERT_MESSAGE("path \"" + result.path + "\" does not contain \""
                                   + path_part + "\"",
                               result.path.find(path_part) != std::string::npos);
    }
}

void
expect_body_failure(const nlohmann::json& qsl,
                    dqvn::QslValidationReason reason,
                    const std::string& path_part)
{
    const dqvn::QslValidationResult result = dqvn::validate_qsl_body_json(qsl);
    CPPUNIT_ASSERT_MESSAGE("qsl body was accepted", !result.ok());
    CPPUNIT_ASSERT_MESSAGE(result.message(),
                           result.reason == reason);
    if (!path_part.empty()) {
        CPPUNIT_ASSERT_MESSAGE("path \"" + result.path + "\" does not contain \""
                                   + path_part + "\"",
                               result.path.find(path_part) != std::string::npos);
    }
}

// Recompute the top-level id after a valid mutation of the qsl object.
void
refresh_payload_id(nlohmann::json& payload)
{
    payload["id"] = dqvn::qsl_record_id(payload["qsl"]).wire;
}

} // namespace

class QslValidationSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslValidationSuite);
    CPPUNIT_TEST(testValidFixturesAccepted);
    CPPUNIT_TEST(testRequiredFieldsMissing);
    CPPUNIT_TEST(testUnknownFieldsRejected);
    CPPUNIT_TEST(testAwardsExtensibleAndNoFloats);
    CPPUNIT_TEST(testCallsignValidation);
    CPPUNIT_TEST(testBandModeAndSatValidation);
    CPPUNIT_TEST(testCrossFlagConsistency);
    CPPUNIT_TEST(testSignedByValidation);
    CPPUNIT_TEST(testAdvisoryValidation);
    CPPUNIT_TEST(testIdShape);
    CPPUNIT_TEST(testOptionalSerialization);
    CPPUNIT_TEST(testNonCanonicalWireAccepted);
    CPPUNIT_TEST(testFromJsonErrorCodes);
    CPPUNIT_TEST(testReasonNames);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidFixturesAccepted();
    void testRequiredFieldsMissing();
    void testUnknownFieldsRejected();
    void testAwardsExtensibleAndNoFloats();
    void testCallsignValidation();
    void testBandModeAndSatValidation();
    void testCrossFlagConsistency();
    void testSignedByValidation();
    void testAdvisoryValidation();
    void testIdShape();
    void testOptionalSerialization();
    void testNonCanonicalWireAccepted();
    void testFromJsonErrorCodes();
    void testReasonNames();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslValidationSuite);

void
QslValidationSuite::testValidFixturesAccepted()
{
    const std::vector<nlohmann::json> fixtures = {
        dqvn_test::qsl_fixture_same_band_payload(),
        dqvn_test::qsl_fixture_cross_band_payload(),
        dqvn_test::qsl_fixture_cross_mode_payload(),
        dqvn_test::qsl_fixture_satellite_payload(),
        dqvn_test::qsl_fixture_revisions_payload(),
        dqvn_test::qsl_fixture_advisory_payload(),
        dqvn_test::qsl_fixture_both_advisory_payload()
    };
    for (const nlohmann::json& payload : fixtures) {
        const dqvn::QslValidationResult result = dqvn::validate_qsl_payload_json(payload);
        CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());

        dqvn::QslPayload parsed;
        parsed.from_json(payload);
        CPPUNIT_ASSERT_MESSAGE(parsed.validate(), parsed.validate().empty());
        CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(parsed.to_json()).ok());
    }

    dqvn::QslPayload same_band;
    same_band.from_json(dqvn_test::qsl_fixture_same_band_payload());
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_id(), same_band.id);
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(),
                         same_band.qsl.to_json().dump());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), same_band.qsl.call1.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), same_band.qsl.call2.callsign);

    dqvn::QslPayload revisions;
    revisions.from_json(dqvn_test::qsl_fixture_revisions_payload());
    CPPUNIT_ASSERT_EQUAL(int64_t(0), revisions.qsl.call1.revision);
    CPPUNIT_ASSERT_EQUAL(int64_t(3), revisions.qsl.call2.revision);

    dqvn::QslPayload satellite;
    satellite.from_json(dqvn_test::qsl_fixture_satellite_payload());
    CPPUNIT_ASSERT(satellite.qsl.sat.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), *satellite.qsl.sat);
    CPPUNIT_ASSERT(satellite.qsl.crossBand);
    CPPUNIT_ASSERT(satellite.qsl.crossMode);

    dqvn::QslPayload advisory;
    advisory.from_json(dqvn_test::qsl_fixture_advisory_payload());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), advisory.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::string("revision_conflict"), advisory.advisories[0].advisory.reason);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), advisory.advisories[0].advisory.resubmit.size());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), advisory.advisories[0].advisory.resubmit[0]);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), advisory.advisories[0].advisory.revision[0]);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), advisory.advisories[0].signedBy.size());
}

void
QslValidationSuite::testRequiredFieldsMissing()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p.erase("id");
    expect_payload_failure(p, dqvn::QslValidationReason::missing_field, "id");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p.erase("qsl");
    expect_payload_failure(p, dqvn::QslValidationReason::missing_field, "qsl");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p.erase("signedBy");
    expect_payload_failure(p, dqvn::QslValidationReason::missing_field, "signedBy");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"].erase("qsoDateUtc");
    expect_payload_failure(p, dqvn::QslValidationReason::missing_field, "qsl.qsoDateUtc");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"].erase("call1");
    expect_payload_failure(p, dqvn::QslValidationReason::missing_field, "qsl.call1");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"].erase("call2");
    expect_payload_failure(p, dqvn::QslValidationReason::missing_field, "qsl.call2");

    const char* const call_fields[] = {"callsign", "band", "mode", "revision", "awards"};
    for (const char* field : call_fields) {
        p = dqvn_test::qsl_fixture_same_band_payload();
        p["qsl"]["call1"].erase(field);
        expect_payload_failure(p, dqvn::QslValidationReason::missing_field,
                               std::string("qsl.call1.") + field);
    }

    const char* const signer_fields[] = {"id", "signature", "publicKeyFingerprint"};
    for (const char* field : signer_fields) {
        p = dqvn_test::qsl_fixture_same_band_payload();
        p["signedBy"][0].erase(field);
        expect_payload_failure(p, dqvn::QslValidationReason::missing_field,
                               std::string("signedBy[0].") + field);
    }

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0].erase("advisory");
    expect_payload_failure(p, dqvn::QslValidationReason::missing_field,
                           "advisories[0].advisory");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0].erase("signedBy");
    expect_payload_failure(p, dqvn::QslValidationReason::missing_field,
                           "advisories[0].signedBy");

    const char* const advisory_fields[] = {"reason", "resubmit", "revision"};
    for (const char* field : advisory_fields) {
        p = dqvn_test::qsl_fixture_advisory_payload();
        p["advisories"][0]["advisory"].erase(field);
        expect_payload_failure(p, dqvn::QslValidationReason::missing_field,
                               std::string("advisories[0].advisory.") + field);
    }
}

void
QslValidationSuite::testUnknownFieldsRejected()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p["extra"] = "x";
    expect_payload_failure(p, dqvn::QslValidationReason::unknown_field, "extra");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["extra"] = "x";
    expect_payload_failure(p, dqvn::QslValidationReason::unknown_field, "qsl.extra");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["extra"] = "x";
    expect_payload_failure(p, dqvn::QslValidationReason::unknown_field,
                           "qsl.call1.extra");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["signedBy"][0]["extra"] = "x";
    expect_payload_failure(p, dqvn::QslValidationReason::unknown_field,
                           "signedBy[0].extra");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["extra"] = "x";
    expect_payload_failure(p, dqvn::QslValidationReason::unknown_field,
                           "advisories[0].extra");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["extra"] = "x";
    expect_payload_failure(p, dqvn::QslValidationReason::unknown_field,
                           "advisories[0].advisory.extra");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["signedBy"][0]["extra"] = "x";
    expect_payload_failure(p, dqvn::QslValidationReason::unknown_field,
                           "advisories[0].signedBy[0].extra");
}

void
QslValidationSuite::testAwardsExtensibleAndNoFloats()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["awards"]["custom_award"] = {{"nested", "value"}, {"count", 2}};
    refresh_payload_id(p);
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());

    p["qsl"]["call1"]["awards"]["custom_award"] = 1.5;
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_awards,
                           "qsl.call1.awards.custom_award");

    p["qsl"]["call1"]["awards"]["custom_award"] = nlohmann::json::array({1, 2.0});
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_awards,
                           "qsl.call1.awards.custom_award[1]");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["awards"] = "not an object";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_awards,
                           "qsl.call1.awards");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["awards"]["float_as_string"] = "1.5";
    refresh_payload_id(p);
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());
}

void
QslValidationSuite::testCallsignValidation()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["callsign"] = "k1abc";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_callsign,
                           "qsl.call1.callsign");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["callsign"] = "K1";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_callsign,
                           "qsl.call1.callsign");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["callsign"] = "K 1ABC";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_callsign,
                           "qsl.call1.callsign");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call2"]["callsign"] = "K1ABC";
    expect_payload_failure(p, dqvn::QslValidationReason::callsign_order,
                           "qsl.call1.callsign");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["callsign"] = "W2DEF";
    p["qsl"]["call2"]["callsign"] = "K1ABC";
    expect_payload_failure(p, dqvn::QslValidationReason::callsign_order,
                           "qsl.call1.callsign");

    // Valid normalized callsign forms, including portable prefixes/suffixes.
    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["callsign"] = "KH6/K1ABC";
    p["qsl"]["call2"]["callsign"] = "W1AW/3";
    refresh_payload_id(p);
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["resubmit"][0] = "k1abc";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_callsign,
                           "advisories[0].advisory.resubmit[0]");
}

void
QslValidationSuite::testBandModeAndSatValidation()
{
    nlohmann::json body = dqvn_test::qsl_fixture_same_band_qsl();
    CPPUNIT_ASSERT(dqvn::validate_qsl_body_json(body).ok());
    body["call1"]["band"] = "20M";
    expect_body_failure(body, dqvn::QslValidationReason::invalid_band,
                        "qsl.call1.band");

    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["band"] = "20M";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_band,
                           "qsl.call1.band");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["mode"] = "lsb";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_mode,
                           "qsl.call1.mode");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["mode"] = "NOTAMODE";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_mode,
                           "qsl.call1.mode");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["sat"] = "AO-91";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_sat, "qsl.sat");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["sat"] = nlohmann::json(nullptr);
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());
    p["qsl"]["sat"] = "";
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["sat"] = 91;
    expect_payload_failure(p, dqvn::QslValidationReason::wrong_type, "qsl.sat");
}

void
QslValidationSuite::testCrossFlagConsistency()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["crossBand"] = false;
    expect_payload_failure(p, dqvn::QslValidationReason::cross_flag_false,
                           "qsl.crossBand");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["crossMode"] = false;
    expect_payload_failure(p, dqvn::QslValidationReason::cross_flag_false,
                           "qsl.crossMode");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["crossBand"] = true;
    expect_payload_failure(p, dqvn::QslValidationReason::cross_flag_mismatch,
                           "qsl.crossBand");

    p = dqvn_test::qsl_fixture_cross_band_payload();
    p["qsl"].erase("crossBand");
    expect_payload_failure(p, dqvn::QslValidationReason::cross_flag_mismatch,
                           "qsl.crossBand");

    p = dqvn_test::qsl_fixture_cross_mode_payload();
    p["qsl"].erase("crossMode");
    expect_payload_failure(p, dqvn::QslValidationReason::cross_flag_mismatch,
                           "qsl.crossMode");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["mode"] = "CW";
    p["qsl"]["crossMode"] = true;
    refresh_payload_id(p);
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());
}

void
QslValidationSuite::testSignedByValidation()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p["signedBy"] = nlohmann::json::array();
    expect_payload_failure(p, dqvn::QslValidationReason::signed_by_empty, "signedBy");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["signedBy"][0]["id"] = "C_client1";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_signer_id,
                           "signedBy[0].id");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["signedBy"][0]["id"] = "N_";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_signer_id,
                           "signedBy[0].id");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["signedBy"][0]["signature"] = "";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_signature,
                           "signedBy[0].signature");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["signedBy"][0]["publicKeyFingerprint"] = "not a fingerprint";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_fingerprint,
                           "signedBy[0].publicKeyFingerprint");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["signedBy"][0]["signature"] = 7;
    expect_payload_failure(p, dqvn::QslValidationReason::wrong_type,
                           "signedBy[0].signature");
}

void
QslValidationSuite::testAdvisoryValidation()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p["advisories"] = nlohmann::json::array();
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["reason"] = "";
    expect_payload_failure(p, dqvn::QslValidationReason::advisory_reason_invalid,
                           "advisories[0].advisory.reason");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["reason"] = "some_future_reason";
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["resubmit"] = nlohmann::json::array();
    p["advisories"][0]["advisory"]["revision"] = nlohmann::json::array();
    expect_payload_failure(p, dqvn::QslValidationReason::advisory_resubmit_empty,
                           "advisories[0].advisory.resubmit");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["revision"] = nlohmann::json::array({0, 0});
    expect_payload_failure(p, dqvn::QslValidationReason::advisory_length_mismatch,
                           "advisories[0].advisory.revision");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["resubmit"] = nlohmann::json::array({"K4XYZ"});
    expect_payload_failure(p, dqvn::QslValidationReason::advisory_callsign_not_member,
                           "advisories[0].advisory.resubmit[0]");

    p = dqvn_test::qsl_fixture_both_advisory_payload();
    p["advisories"][0]["advisory"]["resubmit"] = nlohmann::json::array({"K1ABC", "K1ABC"});
    p["advisories"][0]["advisory"]["revision"] = nlohmann::json::array({0, 0});
    expect_payload_failure(p, dqvn::QslValidationReason::advisory_callsign_duplicate,
                           "advisories[0].advisory.resubmit[1]");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["revision"] = nlohmann::json::array({1});
    expect_payload_failure(p, dqvn::QslValidationReason::advisory_revision_mismatch,
                           "advisories[0].advisory.revision[0]");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["revision"] = nlohmann::json::array({-1});
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_revision,
                           "advisories[0].advisory.revision[0]");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["signedBy"] = nlohmann::json::array();
    expect_payload_failure(p, dqvn::QslValidationReason::advisory_signed_by_empty,
                           "advisories[0].signedBy");

    p = dqvn_test::qsl_fixture_both_advisory_payload();
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());

    // Multiple differing advisories remain separate.
    p = dqvn_test::qsl_fixture_advisory_payload();
    nlohmann::json second = p["advisories"][0];
    second["advisory"]["reason"] = "another_reason";
    second["advisory"]["resubmit"] = nlohmann::json::array({"W2DEF"});
    p["advisories"].push_back(second);
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());
}

void
QslValidationSuite::testIdShape()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p["id"] = "";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_id, "id");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["id"] = "!!!!";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_id, "id");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["id"] = "AAAA";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_id, "id");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["id"] = 123;
    expect_payload_failure(p, dqvn::QslValidationReason::wrong_type, "id");

    // A well-formed 32-byte base64url id that does not equal the computed id is
    // rejected; changing only the top-level id leaves the qsl bytes unchanged
    // but is caught by recomputation.
    p = dqvn_test::qsl_fixture_same_band_payload();
    p["id"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_id, "id");

    p = dqvn_test::qsl_fixture_same_band_payload();
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());
}

void
QslValidationSuite::testOptionalSerialization()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    dqvn::QslPayload payload;
    payload.from_json(p);
    CPPUNIT_ASSERT(!payload.qsl.sat.has_value());
    CPPUNIT_ASSERT(!payload.qsl.crossBand);
    CPPUNIT_ASSERT(!payload.qsl.crossMode);
    nlohmann::json body = payload.qsl.to_json();
    CPPUNIT_ASSERT(body.find("sat") == body.end());
    CPPUNIT_ASSERT(body.find("crossBand") == body.end());
    CPPUNIT_ASSERT(body.find("crossMode") == body.end());

    p["qsl"]["sat"] = nlohmann::json(nullptr);
    payload.from_json(p);
    CPPUNIT_ASSERT(!payload.qsl.sat.has_value());
    nlohmann::json null_body = payload.qsl.to_json();
    CPPUNIT_ASSERT(null_body.find("sat") == null_body.end());

    p["qsl"]["sat"] = "";
    payload.from_json(p);
    CPPUNIT_ASSERT(!payload.qsl.sat.has_value());

    dqvn::QslPayload sat;
    sat.from_json(dqvn_test::qsl_fixture_satellite_payload());
    nlohmann::json sat_body = sat.qsl.to_json();
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), sat_body.at("sat").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(true, sat_body.at("crossBand").get<bool>());
    CPPUNIT_ASSERT_EQUAL(true, sat_body.at("crossMode").get<bool>());
}

void
QslValidationSuite::testNonCanonicalWireAccepted()
{
    // Non-canonical key order and whitespace in the payload are accepted for
    // schema validation and parsing; T49 owns exact-byte signature checks.
    const std::string raw =
        "{ \"signedBy\" : [ { \"publicKeyFingerprint\" : \""
        + dqvn_test::qsl_fixture_fingerprint1()
        + "\" , \"signature\" : \"c2lnbmF0dXJlMQ\" , \"id\" : \""
        + dqvn_test::qsl_fixture_signer_id1()
        + "\" } ] , \"qsl\" : { \"call2\" : { \"awards\" : { \"usState\" : \"NY\" , "
        "\"grid6\" : \"FN23tq\" } , \"revision\" : 0 , \"mode\" : \"SSB\" , "
        "\"band\" : \"80m\" , \"callsign\" : \"W2DEF\" } , \"call1\" : { "
        "\"awards\" : { \"usState\" : \"CT\" , \"dxccNum\" : 291 , \"dxccName\" : "
        "\"United States of America\" } , \"revision\" : 0 , \"mode\" : \"SSB\" , "
        "\"band\" : \"80m\" , \"callsign\" : \"K1ABC\" } , \"qsoDateUtc\" : "
        "\"2026-04-10\" } , \"id\" : \""
        + dqvn_test::qsl_fixture_same_band_id() + "\" }";
    nlohmann::json parsed = nlohmann::json::parse(raw);
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(parsed).ok());
    dqvn::QslPayload payload;
    payload.from_json(parsed);
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_id(), payload.id);
    CPPUNIT_ASSERT(payload.validate().empty());
}

void
QslValidationSuite::testFromJsonErrorCodes()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p.erase("id");
    dqvn::QslPayload payload;
    try {
        payload.from_json(p);
        CPPUNIT_FAIL("missing id was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_PAYLOAD_JSON, e.error());
    }

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["revision"] = "zero";
    try {
        payload.from_json(p);
        CPPUNIT_FAIL("wrong-typed revision was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_FIELD, e.error());
    }
}

void
QslValidationSuite::testReasonNames()
{
    CPPUNIT_ASSERT_EQUAL(std::string("ok"),
                         std::string(dqvn::qsl_validation_reason_name(
                             dqvn::QslValidationReason::ok)));
    CPPUNIT_ASSERT_EQUAL(std::string("cross_flag_false"),
                         std::string(dqvn::qsl_validation_reason_name(
                             dqvn::QslValidationReason::cross_flag_false)));
    CPPUNIT_ASSERT_EQUAL(std::string("advisory_revision_mismatch"),
                         std::string(dqvn::qsl_validation_reason_name(
                             dqvn::QslValidationReason::advisory_revision_mismatch)));
}
