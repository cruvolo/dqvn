// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Schema and model tests for the shared qsl_v1 object (T49a).  Fixtures come
// from qsl_fixtures.h with ids and canonical bytes computed independently.

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "HashTree.h"
#include "Message.h"
#include "ProtocolErrors.h"
#include "Qsl.h"
#include "QslBuilder.h"
#include "QslValidator.h"
#include "Qso.h"

#include "crypto/AesGcm.h"
#include "crypto/P384KeyPair.h"
#include "crypto/RsaKeyPair.h"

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
    CPPUNIT_TEST(testUpdatedAtValidation);
    CPPUNIT_TEST(testIdShape);
    CPPUNIT_TEST(testOptionalSerialization);
    CPPUNIT_TEST(testNonCanonicalWireAccepted);
    CPPUNIT_TEST(testFromJsonErrorCodes);
    CPPUNIT_TEST(testRevisionBounds);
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
    void testUpdatedAtValidation();
    void testIdShape();
    void testOptionalSerialization();
    void testNonCanonicalWireAccepted();
    void testFromJsonErrorCodes();
    void testRevisionBounds();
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
    CPPUNIT_ASSERT(same_band.updatedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_updated_at(), *same_band.updatedAt);
    CPPUNIT_ASSERT(same_band.validate_for_client_delivery().empty());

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

    // 64 characters is the callsign limit (gh issue #119); the 64-character
    // grammar-valid form is accepted and the 65-character form is refused.
    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["callsign"] = "K1" + std::string(62, 'A');
    refresh_payload_id(p);
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["callsign"] = "K1" + std::string(63, 'A');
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

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["resubmit"][0] = "K1" + std::string(63, 'A');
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
QslValidationSuite::testUpdatedAtValidation()
{
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p, true).ok());

    // Optional on the shared wire schema, required for client delivery.
    p.erase("updatedAt");
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());
    const dqvn::QslValidationResult missing =
        dqvn::validate_qsl_payload_json(p, true);
    CPPUNIT_ASSERT(!missing.ok());
    CPPUNIT_ASSERT(missing.reason == dqvn::QslValidationReason::missing_field);
    CPPUNIT_ASSERT(missing.path.find("updatedAt") != std::string::npos);
    dqvn::QslPayload absent;
    absent.from_json(p);
    CPPUNIT_ASSERT(!absent.updatedAt.has_value());
    CPPUNIT_ASSERT(absent.validate().empty());
    CPPUNIT_ASSERT(!absent.validate_for_client_delivery().empty());
    const nlohmann::json absent_json = absent.to_json();
    CPPUNIT_ASSERT(absent_json.find("updatedAt") == absent_json.end());

    const nlohmann::json bad_types[] = {
        "1796918050", true, 1.5, nullptr, nlohmann::json::array(), nlohmann::json::object()
    };
    for (const nlohmann::json& bad : bad_types) {
        p = dqvn_test::qsl_fixture_same_band_payload();
        p["updatedAt"] = bad;
        expect_payload_failure(p, dqvn::QslValidationReason::wrong_type, "updatedAt");
    }

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["updatedAt"] = 0;
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_updated_at, "updatedAt");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["updatedAt"] = -1;
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_updated_at, "updatedAt");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["updatedAt"] = std::numeric_limits<uint64_t>::max();
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_updated_at, "updatedAt");

    // A positive unsigned integer is accepted, and updatedAt does not change
    // the QSL id or the signed qsl bytes.
    p = dqvn_test::qsl_fixture_same_band_payload();
    p["updatedAt"] = uint64_t(1796918051);
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p).ok());
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(p, true).ok());
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_id(), p["id"].get<std::string>());
    dqvn::QslPayload parsed;
    parsed.from_json(p);
    CPPUNIT_ASSERT(parsed.updatedAt.has_value());
    CPPUNIT_ASSERT_EQUAL(int64_t(1796918051), *parsed.updatedAt);
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_id(), parsed.id);
    const nlohmann::json reserialized = parsed.to_json();
    CPPUNIT_ASSERT_EQUAL(int64_t(1796918051), reserialized.at("updatedAt").get<int64_t>());
    CPPUNIT_ASSERT_EQUAL(dqvn_test::qsl_fixture_same_band_canonical(),
                         parsed.qsl.to_json().dump());
    CPPUNIT_ASSERT(dqvn::validate_qsl_payload_json(reserialized).ok());
    CPPUNIT_ASSERT(parsed.validate_for_client_delivery().empty());

    // from_json reports ERR_BAD_FIELD for a wrong type and ERR_PAYLOAD_INVALID
    // for a non-positive value.
    p = dqvn_test::qsl_fixture_same_band_payload();
    p["updatedAt"] = "123";
    try {
        parsed.from_json(p);
        CPPUNIT_FAIL("wrong-typed updatedAt was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_BAD_FIELD, e.error());
    }

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["updatedAt"] = 0;
    try {
        parsed.from_json(p);
        CPPUNIT_FAIL("zero updatedAt was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_PAYLOAD_INVALID, e.error());
    }

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["updatedAt"] = -5;
    try {
        parsed.from_json(p);
        CPPUNIT_FAIL("negative updatedAt was accepted");
    } catch (const dqvn::ProtocolException& e) {
        CPPUNIT_ASSERT_EQUAL(dqvn::ERR_PAYLOAD_INVALID, e.error());
    }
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

    p.erase("updatedAt");
    payload.from_json(p);
    CPPUNIT_ASSERT(!payload.updatedAt.has_value());
    const nlohmann::json no_updated_json = payload.to_json();
    CPPUNIT_ASSERT(no_updated_json.find("updatedAt") == no_updated_json.end());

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
QslValidationSuite::testRevisionBounds()
{
    // A call revision at the shared protocol maximum is accepted and parsed.
    nlohmann::json p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["revision"] = static_cast<int64_t>(dqvn::kMaxRevision);
    refresh_payload_id(p);
    CPPUNIT_ASSERT_MESSAGE(dqvn::validate_qsl_payload_json(p).message(),
                           dqvn::validate_qsl_payload_json(p).ok());
    dqvn::QslPayload parsed;
    parsed.from_json(p);
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(dqvn::kMaxRevision),
                         parsed.qsl.call1.revision);

    // One above the maximum is invalid rather than wrapped; the same holds
    // for values above INT64_MAX and huge unsigned JSON integers.
    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["revision"] = static_cast<int64_t>(dqvn::kMaxRevision) + 1;
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_revision,
                           "qsl.call1.revision");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call1"]["revision"] =
        static_cast<int64_t>(std::numeric_limits<int64_t>::max());
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_revision,
                           "qsl.call1.revision");

    p = dqvn_test::qsl_fixture_same_band_payload();
    p["qsl"]["call2"]["revision"] = std::numeric_limits<uint64_t>::max();
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_revision,
                           "qsl.call2.revision");

    // The standalone call parser also refuses out-of-range values instead of
    // casting them to a negative revision.
    {
        nlohmann::json call = dqvn_test::qsl_fixture_same_band_payload()["qsl"]["call1"];
        call["revision"] = std::numeric_limits<uint64_t>::max();
        CPPUNIT_ASSERT_THROW(dqvn::QslCall::from_json(call), std::invalid_argument);
        call["revision"] = static_cast<int64_t>(dqvn::kMaxRevision) + 1;
        CPPUNIT_ASSERT_THROW(dqvn::QslCall::from_json(call), std::invalid_argument);
    }

    // Advisory revisions share the same bound.
    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["revision"] = nlohmann::json::array(
        {static_cast<int64_t>(dqvn::kMaxRevision) + 1});
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_revision,
                           "advisories[0].advisory.revision[0]");

    p = dqvn_test::qsl_fixture_advisory_payload();
    p["advisories"][0]["advisory"]["revision"] =
        nlohmann::json::array({std::numeric_limits<uint64_t>::max()});
    expect_payload_failure(p, dqvn::QslValidationReason::invalid_revision,
                           "advisories[0].advisory.revision[0]");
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


// ---------------------------------------------------------------------------
// Pair validator tests (T50)
// ---------------------------------------------------------------------------

namespace
{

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
    return std::make_shared<dqvn::crypto::P384KeyPair>(
        dqvn::crypto::P384KeyPair::generate());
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
              const std::string& sat,
              const nlohmann::json& awards,
              const std::string& date = "2026-04-10")
{
    nlohmann::json j;
    j["my_call"] = my_call;
    j["their_call"] = their_call;
    j["utc_date"] = date;
    j["band"] = band;
    j["mode"] = mode;
    j["sat"] = sat;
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
    entry.signed_core["nonce"] = dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(16, 0x5a));
    entry.signed_core["payload"] = dqvn::Base64::encode_urlsafe(
        dqvn::Bytes::from_string(submission.dump()));
    entry.signed_core["signature"] =
        dqvn::Base64::encode_urlsafe(std::vector<uint8_t>(96, 0x11));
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
    dqvn::Hash256 match_hash;
    dqvn::Hash256 fp1;
    dqvn::Hash256 fp2;
    dqvn::Hash256 kp1;
    dqvn::Hash256 kp2;
    std::vector<uint8_t> match_key;
    std::string raw1;
    std::string raw2;
    std::string encrypted1;
    std::string encrypted2;
    dqvn::Entry first;
    dqvn::Entry second;
    dqvn::QslPairValidatorContext context;
};

PairData
make_pair_raw(const std::string& raw1,
              const std::string& raw2,
              uint64_t rev1 = 0,
              uint64_t rev2 = 0)
{
    PairData data;
    data.key1 = make_callsign_key();
    data.key2 = make_callsign_key();
    data.match_hash = hash_with_tag(0xa5);
    data.fp1 = fingerprint_of(*data.key1);
    data.fp2 = fingerprint_of(*data.key2);
    data.raw1 = raw1;
    data.raw2 = raw2;

    data.match_key.resize(32);
    for (std::size_t i = 0; i < data.match_key.size(); ++i)
        data.match_key[i] = static_cast<uint8_t>(i + 1);
    std::vector<uint8_t> kp1_bytes(32, 0x40);
    for (std::size_t i = 0; i < kp1_bytes.size(); ++i)
        kp1_bytes[i] = static_cast<uint8_t>(0x80 + i);
    const std::vector<uint8_t> kp2_bytes =
        dqvn::Bytes::xor_bytes(data.match_key, kp1_bytes);
    data.kp1 = dqvn::Hash256::from_bytes(kp1_bytes);
    data.kp2 = dqvn::Hash256::from_bytes(kp2_bytes);

    data.encrypted1 = dqvn::crypto::AesGcm::encrypt_b64(
        data.match_key, dqvn::Bytes::from_string(raw1));
    data.encrypted2 = dqvn::crypto::AesGcm::encrypt_b64(
        data.match_key, dqvn::Bytes::from_string(raw2));
    data.first = build_entry(data.match_hash, rev1, data.fp1, data.kp1,
                             raw1, *data.key1, data.encrypted1);
    data.second = build_entry(data.match_hash, rev2, data.fp2, data.kp2,
                              raw2, *data.key2, data.encrypted2);

    TestKeyResolver resolver;
    resolver.keys[data.fp1.to_base64()] = data.key1;
    resolver.keys[data.fp2.to_base64()] = data.key2;
    data.context.resolve_key = resolver;
    return data;
}

PairData
make_pair_data(const nlohmann::json& first_plaintext,
          const nlohmann::json& second_plaintext,
          uint64_t rev1 = 0,
          uint64_t rev2 = 0)
{
    return make_pair_raw(first_plaintext.dump(), second_plaintext.dump(), rev1, rev2);
}

PairData
make_default_pair(uint64_t rev1 = 0, uint64_t rev2 = 0)
{
    return make_pair_data(
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}}),
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}}),
        rev1,
        rev2);
}

void
expect_pair_failure(const PairData& data,
                    dqvn::QslPairValidationReason reason,
                    const std::string& path_part = std::string())
{
    const dqvn::QslPairValidationResult result =
        dqvn::validate_qsl_pair(data.first, data.second, data.context);
    CPPUNIT_ASSERT_MESSAGE("pair was accepted", !result.ok());
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.reason == reason);
    if (!path_part.empty()) {
        CPPUNIT_ASSERT_MESSAGE("path \"" + result.path + "\" does not contain \""
                                   + path_part + "\"",
                               result.path.find(path_part) != std::string::npos);
    }
}

std::string
tamper_encrypted_field(const std::string& encrypted, int field)
{
    const std::size_t first = encrypted.find(':');
    const std::size_t second = encrypted.find(':', first + 1);
    std::string parts[3] = {
        encrypted.substr(0, first),
        encrypted.substr(first + 1, second - first - 1),
        encrypted.substr(second + 1)
    };
    std::vector<uint8_t> bytes = dqvn::Base64::decode(parts[field]);
    CPPUNIT_ASSERT(!bytes.empty());
    bytes[0] ^= 0x01;
    parts[field] = dqvn::Base64::encode_urlsafe(bytes);
    return parts[0] + ":" + parts[1] + ":" + parts[2];
}

void
replace_entry_signature(dqvn::Entry& entry,
                        const dqvn::crypto::KeyPair& key,
                        const std::string& signed_bytes)
{
    const std::vector<uint8_t> signature =
        key.sign(dqvn::Bytes::from_string(signed_bytes));
    std::copy(signature.begin(), signature.end(), entry.signature.begin());
}

} // namespace

class QslPairValidatorSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslPairValidatorSuite);
    CPPUNIT_TEST(testAcceptsBasicPairAndBuildsQsl);
    CPPUNIT_TEST(testCrossBandCrossModeAndSatellite);
    CPPUNIT_TEST(testPerSideRevisionsAndArbitraryMatchHash);
    CPPUNIT_TEST(testTamperCrypto);
    CPPUNIT_TEST(testKeyHandling);
    CPPUNIT_TEST(testPlaintextSchemaAndValues);
    CPPUNIT_TEST(testOrientationDateAndSatelliteAgreement);
    CPPUNIT_TEST(testExactBytesSignatureAndLimits);
    CPPUNIT_TEST(testRevisionBounds);
    CPPUNIT_TEST(testReasonNames);
    CPPUNIT_TEST_SUITE_END();

public:
    void testAcceptsBasicPairAndBuildsQsl();
    void testCrossBandCrossModeAndSatellite();
    void testPerSideRevisionsAndArbitraryMatchHash();
    void testTamperCrypto();
    void testKeyHandling();
    void testPlaintextSchemaAndValues();
    void testOrientationDateAndSatelliteAgreement();
    void testExactBytesSignatureAndLimits();
    void testRevisionBounds();
    void testReasonNames();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslPairValidatorSuite);

void
QslPairValidatorSuite::testAcceptsBasicPairAndBuildsQsl()
{
    const PairData data = make_default_pair();
    const dqvn::QslPairValidationResult result =
        dqvn::validate_qsl_pair(data.first, data.second, data.context);
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
    CPPUNIT_ASSERT_EQUAL(std::string("2026-04-10"), result.qsl.qsoDateUtc);
    CPPUNIT_ASSERT(!result.qsl.sat.has_value());
    CPPUNIT_ASSERT(!result.qsl.crossBand);
    CPPUNIT_ASSERT(!result.qsl.crossMode);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), result.qsl.call1.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("80m"), result.qsl.call1.band);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), result.qsl.call1.mode);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), result.qsl.call2.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("80m"), result.qsl.call2.band);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), result.qsl.call2.mode);
    CPPUNIT_ASSERT_EQUAL(std::string("CT"),
                         result.qsl.call1.awards.at("usState").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NY"),
                         result.qsl.call2.awards.at("usState").get<std::string>());
}

void
QslPairValidatorSuite::testCrossBandCrossModeAndSatellite()
{
    PairData cross_band = make_pair_data(
        qso_plaintext("K1ABC", "W2DEF", "2m", "SSB", "", {{"usState", "CT"}}),
        qso_plaintext("W2DEF", "K1ABC", "70cm", "SSB", "", {{"usState", "NY"}}));
    dqvn::QslPairValidationResult result =
        dqvn::validate_qsl_pair(cross_band.first, cross_band.second, cross_band.context);
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
    CPPUNIT_ASSERT(result.qsl.crossBand);
    CPPUNIT_ASSERT(!result.qsl.crossMode);
    CPPUNIT_ASSERT_EQUAL(std::string("2m"), result.qsl.call1.band);
    CPPUNIT_ASSERT_EQUAL(std::string("70cm"), result.qsl.call2.band);

    PairData cross_mode = make_pair_data(
        qso_plaintext("K1ABC", "W2DEF", "2m", "CW", "", {{"usState", "CT"}}),
        qso_plaintext("W2DEF", "K1ABC", "2m", "SSB", "", {{"usState", "NY"}}));
    result = dqvn::validate_qsl_pair(cross_mode.first, cross_mode.second,
                                     cross_mode.context);
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
    CPPUNIT_ASSERT(!result.qsl.crossBand);
    CPPUNIT_ASSERT(result.qsl.crossMode);
    CPPUNIT_ASSERT_EQUAL(std::string("CW"), result.qsl.call1.mode);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), result.qsl.call2.mode);

    PairData satellite = make_pair_data(
        qso_plaintext("K1ABC", "W2DEF", "2m", "SSB", "AO91", {{"usState", "CT"}}),
        qso_plaintext("W2DEF", "K1ABC", "70cm", "FM", "AO91", {{"usState", "NY"}}));
    result = dqvn::validate_qsl_pair(satellite.first, satellite.second,
                                     satellite.context);
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
    CPPUNIT_ASSERT(result.qsl.sat.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), *result.qsl.sat);
    CPPUNIT_ASSERT(result.qsl.crossBand);
    CPPUNIT_ASSERT(result.qsl.crossMode);
}

void
QslPairValidatorSuite::testPerSideRevisionsAndArbitraryMatchHash()
{
    // The first entry is the larger callsign and carries revision 3; call1 is
    // the sorted-smaller callsign from the second entry at revision 0.
    PairData data = make_pair_data(
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}}),
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}}),
        3,
        0);
    data.match_hash = hash_with_tag(0x37);
    data.first = build_entry(data.match_hash, data.first.revision, data.fp1, data.kp1,
                             data.raw1, *data.key1, data.encrypted1);
    data.second = build_entry(data.match_hash, data.second.revision, data.fp2, data.kp2,
                              data.raw2, *data.key2, data.encrypted2);

    const dqvn::QslPairValidationResult result =
        dqvn::validate_qsl_pair(data.first, data.second, data.context);
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), result.qsl.call1.callsign);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), result.qsl.call1.revision);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), result.qsl.call2.callsign);
    CPPUNIT_ASSERT_EQUAL(int64_t(3), result.qsl.call2.revision);
    CPPUNIT_ASSERT_EQUAL(std::string("CT"),
                         result.qsl.call1.awards.at("usState").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::string("NY"),
                         result.qsl.call2.awards.at("usState").get<std::string>());
}

void
QslPairValidatorSuite::testTamperCrypto()
{
    const PairData base = make_default_pair();

    for (int field = 0; field < 3; ++field) {
        PairData data = base;
        const std::string tampered = tamper_encrypted_field(data.encrypted1, field);
        data.first = build_entry(data.match_hash, data.first.revision, data.fp1,
                                 data.kp1, data.raw1, *data.key1, tampered);
        expect_pair_failure(data, dqvn::QslPairValidationReason::decryption_failed,
                            "first.payload");
    }

    // Tampering the keypart changes the recovered key.
    {
        PairData data = base;
        std::vector<uint8_t> kp = std::vector<uint8_t>(data.kp1.bytes().begin(),
                                                       data.kp1.bytes().end());
        kp[0] ^= 0x01;
        data.kp1 = dqvn::Hash256::from_bytes(kp);
        data.first = build_entry(data.match_hash, data.first.revision, data.fp1,
                                 data.kp1, data.raw1, *data.key1, data.encrypted1);
        expect_pair_failure(data, dqvn::QslPairValidationReason::decryption_failed,
                            "first.payload");
    }

    // Tampering the callsign signature is refused after decryption.
    {
        PairData data = base;
        data.first.signature[0] ^= 0xff;
        expect_pair_failure(data, dqvn::QslPairValidationReason::signature_invalid,
                            "first.signature");
    }

    // Malformed encrypted payload format is distinguished from auth failure.
    {
        PairData data = base;
        data.first = build_entry(data.match_hash, data.first.revision, data.fp1,
                                 data.kp1, data.raw1, *data.key1, "not-a-valid-payload");
        expect_pair_failure(data, dqvn::QslPairValidationReason::invalid_encrypted_payload,
                            "first.payload");
    }

    // A missing signed-core payload is an invalid entry.
    {
        PairData data = base;
        data.first.signed_core.erase("payload");
        expect_pair_failure(data, dqvn::QslPairValidationReason::invalid_entry_payload,
                            "first.signed_core.payload");
    }
}

void
QslPairValidatorSuite::testKeyHandling()
{
    const PairData base = make_default_pair();

    {
        PairData data = base;
        data.second.match_hash = hash_with_tag(0x99);
        expect_pair_failure(data, dqvn::QslPairValidationReason::match_hash_mismatch,
                            "match_hash");
    }

    {
        PairData data = base;
        data.second.key_fingerprint = data.first.key_fingerprint;
        expect_pair_failure(data, dqvn::QslPairValidationReason::same_key_fingerprint,
                            "key_fingerprint");
    }

    // Missing callsign key is retryable and succeeds once the key is supplied.
    {
        PairData data = base;
        TestKeyResolver partial;
        partial.keys[data.fp1.to_base64()] = data.key1;
        data.context.resolve_key = partial;
        expect_pair_failure(data, dqvn::QslPairValidationReason::key_unavailable,
                            "second.publicKeyFingerprint");

        TestKeyResolver full;
        full.keys[data.fp1.to_base64()] = data.key1;
        full.keys[data.fp2.to_base64()] = data.key2;
        data.context.resolve_key = full;
        CPPUNIT_ASSERT(dqvn::validate_qsl_pair(data.first, data.second, data.context).ok());
    }

    {
        PairData data = base;
        data.second.keypart = data.first.keypart;
        expect_pair_failure(data, dqvn::QslPairValidationReason::identical_keyparts,
                            "keypart");
    }

    {
        PairData data = base;
        const dqvn::Hash256 zero = dqvn::Hash256();
        data.first.keypart = zero;
        data.second.keypart = zero;
        expect_pair_failure(data, dqvn::QslPairValidationReason::zero_match_key,
                            "keypart");
    }

    // A resolved key that does not match the signature is invalid.
    {
        PairData data = base;
        TestKeyResolver wrong;
        wrong.keys[data.fp1.to_base64()] = data.key2;
        wrong.keys[data.fp2.to_base64()] = data.key2;
        data.context.resolve_key = wrong;
        // The resolver returns the other side's valid P-384 key for this
        // fingerprint; the key parses but the signature check fails.
        expect_pair_failure(data, dqvn::QslPairValidationReason::signature_invalid,
                            "first.signature");
    }

    // A resolved RSA key is refused by the identity algorithm gate, naming
    // P-384; RSA is for LoTW certificates only.
    {
        PairData data = base;
        TestKeyResolver rsa_resolver;
        rsa_resolver.keys[data.fp1.to_base64()] =
            std::make_shared<dqvn::crypto::RsaKeyPair>(
                dqvn::crypto::RsaKeyPair::generate(2048));
        rsa_resolver.keys[data.fp2.to_base64()] = data.key2;
        data.context.resolve_key = rsa_resolver;
        const dqvn::QslPairValidationResult result =
            dqvn::validate_qsl_pair(data.first, data.second, data.context);
        CPPUNIT_ASSERT(!result.ok());
        CPPUNIT_ASSERT(result.reason
                       == dqvn::QslPairValidationReason::invalid_key);
        CPPUNIT_ASSERT_MESSAGE(result.message(),
                               result.message().find("not a P-384 key")
                                   != std::string::npos);
        CPPUNIT_ASSERT(result.path.find("first.publicKeyFingerprint")
                       != std::string::npos);
    }
}

void
QslPairValidatorSuite::testPlaintextSchemaAndValues()
{
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});

    {
        nlohmann::json bad = p1;
        bad.erase("band");
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::missing_field,
                            "first.band");
    }
    {
        nlohmann::json bad = p1;
        bad["extra"] = 1;
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::unknown_field,
                            "first.extra");
    }
    {
        nlohmann::json bad = p1;
        bad["band"] = 80;
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::wrong_type,
                            "first.band");
    }
    {
        nlohmann::json bad = p1;
        bad["my_call"] = "k1abc";
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::invalid_callsign,
                            "first.my_call");
    }
    {
        nlohmann::json bad = p1;
        bad["their_call"] = "K1";
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::invalid_callsign,
                            "first.their_call");
    }
    {
        nlohmann::json bad = p1;
        bad["my_call"] = "K1" + std::string(63, 'A');
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::invalid_callsign,
                            "first.my_call");
    }
    {
        nlohmann::json bad = p1;
        bad["their_call"] = "W2" + std::string(63, 'A');
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::invalid_callsign,
                            "first.their_call");
    }
    {
        nlohmann::json bad = p1;
        bad["utc_date"] = "2026-4-10";
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::invalid_date,
                            "first.utc_date");
    }
    {
        nlohmann::json bad = p1;
        bad["band"] = "20M";
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::invalid_band,
                            "first.band");
    }
    {
        nlohmann::json bad = p1;
        bad["mode"] = "ssb";
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::invalid_mode,
                            "first.mode");
    }
    {
        nlohmann::json bad = p1;
        bad["awards"] = "not an object";
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::invalid_awards,
                            "first.awards");
    }
    {
        nlohmann::json bad = p1;
        bad["awards"] = {{"flt", 1.5}};
        expect_pair_failure(make_pair_data(bad, p2),
                            dqvn::QslPairValidationReason::invalid_awards,
                            "first.awards.flt");
    }
    {
        nlohmann::json good = p1;
        good["awards"] = {{"flt", "1.5"}};
        const PairData data = make_pair_data(good, p2);
        CPPUNIT_ASSERT(dqvn::validate_qsl_pair(data.first, data.second, data.context).ok());
    }
}

void
QslPairValidatorSuite::testOrientationDateAndSatelliteAgreement()
{
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});

    // Same orientation on both sides.
    {
        const nlohmann::json same_orientation =
            qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "NY"}});
        expect_pair_failure(make_pair_data(p1, same_orientation),
                            dqvn::QslPairValidationReason::orientation_mismatch,
                            "callsign");
    }
    {
        const nlohmann::json same_call =
            qso_plaintext("K1ABC", "K1ABC", "80m", "SSB", "", nlohmann::json::object());
        expect_pair_failure(make_pair_data(same_call, same_call),
                            dqvn::QslPairValidationReason::same_callsign,
                            "callsign");
    }
    {
        nlohmann::json other_date = p2;
        other_date["utc_date"] = "2026-04-11";
        expect_pair_failure(make_pair_data(p1, other_date),
                            dqvn::QslPairValidationReason::date_mismatch,
                            "utc_date");
    }
    {
        nlohmann::json one_sat =
            qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "AO91", {{"usState", "NY"}});
        expect_pair_failure(make_pair_data(p1, one_sat),
                            dqvn::QslPairValidationReason::satellite_mismatch,
                            "sat");
    }

    // Non-normalized satellite aliases are rejected, not silently normalized.
    const char* const aliases[] = {"AO-91", "AO 91", "ao91", "AO_91"};
    for (const char* alias : aliases) {
        const nlohmann::json bad =
            qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", alias, {{"usState", "CT"}});
        const nlohmann::json bad2 =
            qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", alias, {{"usState", "NY"}});
        expect_pair_failure(make_pair_data(bad, bad2),
                            dqvn::QslPairValidationReason::invalid_satellite,
                            "first.sat");
    }

    // Missing, null and empty satellite values all mean a terrestrial contact.
    {
        nlohmann::json missing = p1;
        missing.erase("sat");
        nlohmann::json null_sat = p2;
        null_sat["sat"] = nullptr;
        const PairData data = make_pair_data(missing, null_sat);
        const dqvn::QslPairValidationResult result =
            dqvn::validate_qsl_pair(data.first, data.second, data.context);
        CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
        CPPUNIT_ASSERT(!result.qsl.sat.has_value());
    }
    {
        nlohmann::json empty = p2;
        empty["sat"] = "";
        const PairData data = make_pair_data(p1, empty);
        const dqvn::QslPairValidationResult result =
            dqvn::validate_qsl_pair(data.first, data.second, data.context);
        CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
        CPPUNIT_ASSERT(!result.qsl.sat.has_value());
    }
}

void
QslPairValidatorSuite::testExactBytesSignatureAndLimits()
{
    const std::string raw1 =
        "{ \"sat\": \"\", \"awards\": { \"usState\": \"CT\" }, \"mode\": \"SSB\", "
        "\"band\": \"80m\", \"utc_date\": \"2026-04-10\", "
        "\"their_call\": \"W2DEF\", \"my_call\": \"K1ABC\" }";
    const std::string raw2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}}).dump();

    {
        const PairData data = make_pair_raw(raw1, raw2);
        const dqvn::QslPairValidationResult result =
            dqvn::validate_qsl_pair(data.first, data.second, data.context);
        CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
        CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), result.qsl.call1.callsign);
    }

    // A signature over the re-serialized canonical JSON is not over the exact
    // received plaintext bytes and is rejected.
    {
        PairData data = make_pair_raw(raw1, raw2);
        const nlohmann::json parsed = nlohmann::json::parse(raw1);
        replace_entry_signature(data.first, *data.key1, parsed.dump());
        expect_pair_failure(data, dqvn::QslPairValidationReason::signature_invalid,
                            "first.signature");
    }

    // Malformed plaintext JSON and non-object plaintext.
    {
        PairData data = make_pair_raw("not json", raw2);
        expect_pair_failure(data, dqvn::QslPairValidationReason::malformed_plaintext_json,
                            "first.plaintext");
    }
    {
        PairData data = make_pair_raw("[]", raw2);
        expect_pair_failure(data, dqvn::QslPairValidationReason::plaintext_not_object,
                            "first.plaintext");
    }

    // Bounded plaintext size.
    {
        PairData data = make_pair_raw(raw1, raw2);
        data.context.max_plaintext_bytes = 10;
        expect_pair_failure(data, dqvn::QslPairValidationReason::plaintext_too_large,
                            "first.plaintext");
    }
}

void
QslPairValidatorSuite::testRevisionBounds()
{
    // A pair whose entry revision is at the shared protocol maximum is valid.
    {
        const PairData data = make_default_pair(
            static_cast<uint64_t>(dqvn::kMaxRevision), 0);
        const dqvn::QslPairValidationResult result =
            dqvn::validate_qsl_pair(data.first, data.second, data.context);
        CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
        CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(dqvn::kMaxRevision),
                             result.qsl.call1.revision);
        CPPUNIT_ASSERT_EQUAL(int64_t(0), result.qsl.call2.revision);
    }

    // Entry revisions above the maximum are a validation failure, never an
    // implementation-defined negative QslCall revision.
    {
        PairData data = make_default_pair(
            static_cast<uint64_t>(dqvn::kMaxRevision) + 1, 0);
        expect_pair_failure(data, dqvn::QslPairValidationReason::invalid_revision,
                            "first.revision");
    }
    {
        PairData data = make_default_pair(
            0, static_cast<uint64_t>(dqvn::kMaxRevision) + 1);
        expect_pair_failure(data, dqvn::QslPairValidationReason::invalid_revision,
                            "second.revision");
    }
    {
        PairData data = make_default_pair(
            static_cast<uint64_t>(std::numeric_limits<int64_t>::max()), 0);
        expect_pair_failure(data, dqvn::QslPairValidationReason::invalid_revision,
                            "first.revision");
    }
}

void
QslPairValidatorSuite::testReasonNames()
{
    CPPUNIT_ASSERT_EQUAL(std::string("ok"),
                         std::string(dqvn::qsl_pair_validation_reason_name(
                             dqvn::QslPairValidationReason::ok)));
    CPPUNIT_ASSERT_EQUAL(std::string("key_unavailable"),
                         std::string(dqvn::qsl_pair_validation_reason_name(
                             dqvn::QslPairValidationReason::key_unavailable)));
    CPPUNIT_ASSERT_EQUAL(std::string("satellite_mismatch"),
                         std::string(dqvn::qsl_pair_validation_reason_name(
                             dqvn::QslPairValidationReason::satellite_mismatch)));
    CPPUNIT_ASSERT_EQUAL(std::string("invalid_revision"),
                         std::string(dqvn::qsl_pair_validation_reason_name(
                             dqvn::QslPairValidationReason::invalid_revision)));
}


// ---------------------------------------------------------------------------
// QSL builder, revision selection and conflict policy tests (T51)
// ---------------------------------------------------------------------------

namespace
{

struct GroupFixture
{
    dqvn::Hash256 match_hash;
    dqvn::Hash256 fp1;
    dqvn::Hash256 fp2;
    dqvn::Hash256 kp1;
    dqvn::Hash256 kp2;
    std::shared_ptr<const dqvn::crypto::KeyPair> key1;
    std::shared_ptr<const dqvn::crypto::KeyPair> key2;
    std::vector<uint8_t> match_key;
    dqvn::QslPairValidatorContext validator;
};

GroupFixture
make_group_fixture()
{
    GroupFixture f;
    f.key1 = make_callsign_key();
    f.key2 = make_callsign_key();
    f.match_hash = hash_with_tag(0x5a);
    f.fp1 = fingerprint_of(*f.key1);
    f.fp2 = fingerprint_of(*f.key2);
    f.match_key.resize(32);
    for (std::size_t i = 0; i < f.match_key.size(); ++i)
        f.match_key[i] = static_cast<uint8_t>(0x20 + i);
    std::vector<uint8_t> kp1_bytes(32);
    for (std::size_t i = 0; i < kp1_bytes.size(); ++i)
        kp1_bytes[i] = static_cast<uint8_t>(0x60 + i);
    f.kp1 = dqvn::Hash256::from_bytes(kp1_bytes);
    f.kp2 = dqvn::Hash256::from_bytes(
        dqvn::Bytes::xor_bytes(f.match_key, kp1_bytes));
    TestKeyResolver resolver;
    resolver.keys[f.fp1.to_base64()] = f.key1;
    resolver.keys[f.fp2.to_base64()] = f.key2;
    f.validator.resolve_key = resolver;
    return f;
}

dqvn::Entry
make_group_entry(const GroupFixture& f,
                 int side,
                 uint64_t revision,
                 const nlohmann::json& plaintext,
                 uint64_t issued_at)
{
    const std::string raw = plaintext.dump();
    const std::string encrypted = dqvn::crypto::AesGcm::encrypt_b64(
        f.match_key, dqvn::Bytes::from_string(raw));
    if (side == 1) {
        return build_entry(f.match_hash, revision, f.fp1, f.kp1, raw,
                           *f.key1, encrypted, issued_at);
    }
    return build_entry(f.match_hash, revision, f.fp2, f.kp2, raw,
                       *f.key2, encrypted, issued_at);
}

dqvn::QslBuildResult
build_with_groups(const GroupFixture& f,
                  const std::vector<dqvn::Entry>& side1,
                  const std::vector<dqvn::Entry>& side2,
                  const std::optional<dqvn::QslBody>& previous = std::nullopt)
{
    dqvn::QslBuildContext context;
    context.validator = f.validator;
    context.previous_qsl = previous;
    dqvn::QslSideGroup first{f.fp1, side1};
    dqvn::QslSideGroup second{f.fp2, side2};
    return dqvn::build_qsl(first, second, context);
}

bool
selected_entry_is(const dqvn::QslBuildResult& result, const dqvn::Entry& entry)
{
    return result.input_a.entry_id == entry.entry_id
        || result.input_b.entry_id == entry.entry_id;
}

} // namespace

class QslBuilderSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(QslBuilderSuite);
    CPPUNIT_TEST(testFreshPairAndCrossFields);
    CPPUNIT_TEST(testConflictedSideRanksByIssuedAt);
    CPPUNIT_TEST(testBothSidesConflicted);
    CPPUNIT_TEST(testInvalidCombinationFallsToNextRanked);
    CPPUNIT_TEST(testNoDowngradeAndSupersession);
    CPPUNIT_TEST(testSameRevisionLaterIssuedAt);
    CPPUNIT_TEST(testStaleKeyUnavailableAndGroupErrors);
    CPPUNIT_TEST(testAttemptsExposeCombinations);
    CPPUNIT_TEST(testSupersedesHelper);
    CPPUNIT_TEST(testRevisionBounds);
    CPPUNIT_TEST(testReasonNames);
    CPPUNIT_TEST_SUITE_END();

public:
    void testFreshPairAndCrossFields();
    void testConflictedSideRanksByIssuedAt();
    void testBothSidesConflicted();
    void testInvalidCombinationFallsToNextRanked();
    void testNoDowngradeAndSupersession();
    void testSameRevisionLaterIssuedAt();
    void testStaleKeyUnavailableAndGroupErrors();
    void testAttemptsExposeCombinations();
    void testSupersedesHelper();
    void testRevisionBounds();
    void testReasonNames();
};

CPPUNIT_TEST_SUITE_REGISTRATION(QslBuilderSuite);

void
QslBuilderSuite::testFreshPairAndCrossFields()
{
    const GroupFixture f = make_group_fixture();
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "2m", "SSB", "AO91", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "70cm", "FM", "AO91", {{"usState", "NY"}});
    const dqvn::Entry e1 = make_group_entry(f, 1, 0, p1, 100);
    const dqvn::Entry e2 = make_group_entry(f, 2, 0, p2, 100);
    const dqvn::QslBuildResult result = build_with_groups(f, {e1}, {e2});
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
    CPPUNIT_ASSERT(result.advisories.empty());
    CPPUNIT_ASSERT(!result.supersedes_previous);
    CPPUNIT_ASSERT(result.qsl.sat.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("AO91"), *result.qsl.sat);
    CPPUNIT_ASSERT(result.qsl.crossBand);
    CPPUNIT_ASSERT(result.qsl.crossMode);
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), result.qsl.call1.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("2m"), result.qsl.call1.band);
    CPPUNIT_ASSERT_EQUAL(std::string("SSB"), result.qsl.call1.mode);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), result.qsl.call2.callsign);
    CPPUNIT_ASSERT_EQUAL(std::string("70cm"), result.qsl.call2.band);
    CPPUNIT_ASSERT_EQUAL(std::string("FM"), result.qsl.call2.mode);
    CPPUNIT_ASSERT(selected_entry_is(result, e1));
    CPPUNIT_ASSERT(selected_entry_is(result, e2));
}

void
QslBuilderSuite::testConflictedSideRanksByIssuedAt()
{
    const GroupFixture f = make_group_fixture();
    const nlohmann::json low =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json high =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json other =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry e_low = make_group_entry(f, 1, 0, low, 100);
    const dqvn::Entry e_high = make_group_entry(f, 1, 0, high, 200);
    const dqvn::Entry e_other = make_group_entry(f, 2, 0, other, 50);

    const dqvn::QslBuildResult result =
        build_with_groups(f, {e_low, e_high}, {e_other});
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
    CPPUNIT_ASSERT(selected_entry_is(result, e_high));
    CPPUNIT_ASSERT_EQUAL(std::string("MA"),
                         result.qsl.call1.awards.at("usState").get<std::string>());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), result.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::string("revision_conflict"), result.advisories[0].reason);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), result.advisories[0].resubmit.size());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), result.advisories[0].resubmit[0]);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), result.advisories[0].revision[0]);

    // Equal issuedAt uses entry id as the deterministic tie-break.
    const dqvn::Entry e_a = make_group_entry(f, 1, 0, low, 300);
    const dqvn::Entry e_b = make_group_entry(f, 1, 0, high, 300);
    const dqvn::Entry expected =
        e_a.entry_id < e_b.entry_id ? e_a : e_b;
    const dqvn::QslBuildResult tie =
        build_with_groups(f, {e_a, e_b}, {e_other});
    CPPUNIT_ASSERT_MESSAGE(tie.message(), tie.ok());
    CPPUNIT_ASSERT(selected_entry_is(tie, expected));
}

void
QslBuilderSuite::testBothSidesConflicted()
{
    const GroupFixture f = make_group_fixture();
    const nlohmann::json a1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json a2 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json b1 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const nlohmann::json b2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "TX"}});

    const dqvn::Entry ea1 = make_group_entry(f, 1, 0, a1, 100);
    const dqvn::Entry ea2 = make_group_entry(f, 1, 0, a2, 200);
    const dqvn::Entry eb1 = make_group_entry(f, 2, 0, b1, 100);
    const dqvn::Entry eb2 = make_group_entry(f, 2, 0, b2, 200);

    const dqvn::QslBuildResult same =
        build_with_groups(f, {ea1, ea2}, {eb1, eb2});
    CPPUNIT_ASSERT_MESSAGE(same.message(), same.ok());
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), same.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), same.advisories[0].resubmit.size());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), same.advisories[0].resubmit[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), same.advisories[0].resubmit[1]);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), same.advisories[0].revision[0]);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), same.advisories[0].revision[1]);
    CPPUNIT_ASSERT(selected_entry_is(same, ea2));
    CPPUNIT_ASSERT(selected_entry_is(same, eb2));

    // The same conflict state produces an identical advisory identity.
    const dqvn::QslBuildResult again =
        build_with_groups(f, {ea1, ea2}, {eb1, eb2});
    CPPUNIT_ASSERT_EQUAL(dqvn::canonical_advisory_bytes(same.advisories[0]),
                         dqvn::canonical_advisory_bytes(again.advisories[0]));
    CPPUNIT_ASSERT_EQUAL(dqvn::advisory_digest(same.advisories[0]),
                         dqvn::advisory_digest(again.advisories[0]));

    // Conflicts at different revisions remain separate advisories.
    const dqvn::Entry ra1 = make_group_entry(f, 1, 1, a1, 100);
    const dqvn::Entry ra2 = make_group_entry(f, 1, 1, a2, 200);
    const dqvn::QslBuildResult different =
        build_with_groups(f, {ra1, ra2}, {eb1, eb2});
    CPPUNIT_ASSERT_MESSAGE(different.message(), different.ok());
    CPPUNIT_ASSERT_EQUAL(int64_t(1), different.qsl.call1.revision);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), different.qsl.call2.revision);
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), different.advisories.size());
    CPPUNIT_ASSERT_EQUAL(std::string("K1ABC"), different.advisories[0].resubmit[0]);
    CPPUNIT_ASSERT_EQUAL(int64_t(1), different.advisories[0].revision[0]);
    CPPUNIT_ASSERT_EQUAL(std::string("W2DEF"), different.advisories[1].resubmit[0]);
    CPPUNIT_ASSERT_EQUAL(int64_t(0), different.advisories[1].revision[0]);
    CPPUNIT_ASSERT(dqvn::advisory_digest(different.advisories[0])
                   != dqvn::advisory_digest(different.advisories[1]));
}

void
QslBuilderSuite::testInvalidCombinationFallsToNextRanked()
{
    const GroupFixture f = make_group_fixture();
    const nlohmann::json valid1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json invalid1 =
        qso_plaintext("K1ABC", "W2DEF", "20M", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json valid2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});

    const dqvn::Entry e_invalid = make_group_entry(f, 1, 0, invalid1, 300);
    const dqvn::Entry e_valid = make_group_entry(f, 1, 0, valid1, 200);
    const dqvn::Entry e_other = make_group_entry(f, 2, 0, valid2, 100);

    const dqvn::QslBuildResult result =
        build_with_groups(f, {e_invalid, e_valid}, {e_other});
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
    CPPUNIT_ASSERT(selected_entry_is(result, e_valid));
    CPPUNIT_ASSERT(!selected_entry_is(result, e_invalid));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), result.advisories.size());
}

void
QslBuilderSuite::testNoDowngradeAndSupersession()
{
    const GroupFixture f = make_group_fixture();
    const nlohmann::json a1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json a1_bad =
        qso_plaintext("K1ABC", "W2DEF", "20M", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json b1 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});

    const dqvn::Entry rev0 = make_group_entry(f, 1, 0, a1, 100);
    const dqvn::Entry rev0_other = make_group_entry(f, 2, 0, b1, 100);
    const dqvn::QslBuildResult previous = build_with_groups(f, {rev0}, {rev0_other});
    CPPUNIT_ASSERT_MESSAGE(previous.message(), previous.ok());

    // An invalid higher revision produces no QSL and does not fall back to
    // revision 0.
    const dqvn::Entry rev1_bad = make_group_entry(f, 1, 1, a1_bad, 200);
    const dqvn::QslBuildResult failed =
        build_with_groups(f, {rev0, rev1_bad}, {rev0_other}, previous.qsl);
    CPPUNIT_ASSERT(!failed.ok());
    CPPUNIT_ASSERT(failed.reason == dqvn::QslBuildReason::no_valid_pair);
    CPPUNIT_ASSERT(failed.last_validation_reason
                   == dqvn::QslPairValidationReason::invalid_band);
    CPPUNIT_ASSERT(!failed.supersedes_previous);

    // A valid higher revision builds a new QSL and supersedes the old one.
    const nlohmann::json a1_rev1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "MA"}});
    const dqvn::Entry rev1 = make_group_entry(f, 1, 1, a1_rev1, 200);
    const dqvn::QslBuildResult higher =
        build_with_groups(f, {rev0, rev1}, {rev0_other}, previous.qsl);
    CPPUNIT_ASSERT_MESSAGE(higher.message(), higher.ok());
    CPPUNIT_ASSERT(higher.advisories.empty());
    CPPUNIT_ASSERT(higher.supersedes_previous);
    CPPUNIT_ASSERT_EQUAL(int64_t(1), higher.qsl.call1.revision);
    CPPUNIT_ASSERT(dqvn::qsl_record_id(higher.qsl).hex
                   != dqvn::qsl_record_id(previous.qsl).hex);

    // Even unchanged awards produce a new QSL id at a higher revision.
    const dqvn::Entry rev1_same_awards = make_group_entry(f, 1, 1, a1, 200);
    const dqvn::QslBuildResult same_awards =
        build_with_groups(f, {rev0, rev1_same_awards}, {rev0_other}, previous.qsl);
    CPPUNIT_ASSERT_MESSAGE(same_awards.message(), same_awards.ok());
    CPPUNIT_ASSERT(same_awards.supersedes_previous);
    CPPUNIT_ASSERT(dqvn::qsl_record_id(same_awards.qsl).hex
                   != dqvn::qsl_record_id(previous.qsl).hex);
}

void
QslBuilderSuite::testSameRevisionLaterIssuedAt()
{
    const GroupFixture f = make_group_fixture();
    const nlohmann::json a1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json a2 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json b1 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});

    const dqvn::Entry ea_old = make_group_entry(f, 1, 0, a1, 100);
    const dqvn::Entry ea_new = make_group_entry(f, 1, 0, a2, 200);
    const dqvn::Entry eb = make_group_entry(f, 2, 0, b1, 100);

    const dqvn::QslBuildResult first = build_with_groups(f, {ea_old}, {eb});
    CPPUNIT_ASSERT_MESSAGE(first.message(), first.ok());
    CPPUNIT_ASSERT(first.advisories.empty());

    const dqvn::QslBuildResult second =
        build_with_groups(f, {ea_old, ea_new}, {eb}, first.qsl);
    CPPUNIT_ASSERT_MESSAGE(second.message(), second.ok());
    CPPUNIT_ASSERT(selected_entry_is(second, ea_new));
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), second.advisories.size());
    CPPUNIT_ASSERT(!second.supersedes_previous);
    CPPUNIT_ASSERT(dqvn::qsl_record_id(second.qsl).hex
                   != dqvn::qsl_record_id(first.qsl).hex);
    CPPUNIT_ASSERT_EQUAL(std::string("MA"),
                         second.qsl.call1.awards.at("usState").get<std::string>());
}

void
QslBuilderSuite::testStaleKeyUnavailableAndGroupErrors()
{
    const GroupFixture f = make_group_fixture();
    const nlohmann::json a1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json b1 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});
    const dqvn::Entry rev0 = make_group_entry(f, 1, 0, a1, 100);
    const dqvn::Entry rev1 = make_group_entry(f, 1, 1, a1, 200);
    const dqvn::Entry other = make_group_entry(f, 2, 0, b1, 100);

    const dqvn::QslBuildResult previous = build_with_groups(f, {rev1}, {other});
    CPPUNIT_ASSERT_MESSAGE(previous.message(), previous.ok());
    const dqvn::QslBuildResult stale =
        build_with_groups(f, {rev0}, {other}, previous.qsl);
    CPPUNIT_ASSERT(!stale.ok());
    CPPUNIT_ASSERT(stale.reason == dqvn::QslBuildReason::stale_revision);

    // Missing key is retryable, not a final no_valid_pair.
    {
        GroupFixture missing = f;
        TestKeyResolver partial;
        partial.keys[f.fp1.to_base64()] = f.key1;
        missing.validator.resolve_key = partial;
        const dqvn::QslBuildResult result =
            build_with_groups(missing, {rev0}, {other});
        CPPUNIT_ASSERT(!result.ok());
        CPPUNIT_ASSERT(result.reason == dqvn::QslBuildReason::key_unavailable);
    }

    // Group validation errors.
    {
        const dqvn::QslBuildResult result = build_with_groups(f, {}, {other});
        CPPUNIT_ASSERT(result.reason == dqvn::QslBuildReason::no_entries);
    }
    {
        dqvn::QslSideGroup first{f.fp1, {rev0}};
        dqvn::QslSideGroup second{f.fp1, {other}};
        dqvn::QslBuildContext context;
        context.validator = f.validator;
        const dqvn::QslBuildResult result = dqvn::build_qsl(first, second, context);
        CPPUNIT_ASSERT(result.reason == dqvn::QslBuildReason::fingerprint_mismatch);
    }
    {
        dqvn::Entry wrong = rev0;
        wrong.key_fingerprint = f.fp2;
        const dqvn::QslBuildResult result = build_with_groups(f, {wrong}, {other});
        CPPUNIT_ASSERT(result.reason == dqvn::QslBuildReason::fingerprint_mismatch);
    }
    {
        dqvn::Entry other_hash = rev0;
        other_hash.match_hash = hash_with_tag(0x99);
        const dqvn::QslBuildResult result =
            build_with_groups(f, {other_hash}, {other});
        CPPUNIT_ASSERT(result.reason == dqvn::QslBuildReason::match_hash_mismatch);
    }
    {
        dqvn::Entry no_issued = rev0;
        no_issued.signed_core.erase("issuedAt");
        const dqvn::QslBuildResult result =
            build_with_groups(f, {no_issued}, {other});
        CPPUNIT_ASSERT(result.reason == dqvn::QslBuildReason::invalid_entry);
    }
}

void
QslBuilderSuite::testAttemptsExposeCombinations()
{
    const GroupFixture f = make_group_fixture();
    const nlohmann::json valid =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json invalid =
        qso_plaintext("K1ABC", "W2DEF", "20M", "SSB", "", {{"usState", "MA"}});
    const nlohmann::json other =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});

    const dqvn::Entry e_invalid = make_group_entry(f, 1, 0, invalid, 300);
    const dqvn::Entry e_valid = make_group_entry(f, 1, 0, valid, 200);
    const dqvn::Entry e_other = make_group_entry(f, 2, 0, other, 100);
    const dqvn::QslBuildResult result =
        build_with_groups(f, {e_invalid, e_valid}, {e_other});
    CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
    CPPUNIT_ASSERT_EQUAL(std::size_t(2), result.attempts.size());
    const dqvn::QslBuildAttempt& first_attempt = result.attempts[0];
    CPPUNIT_ASSERT(first_attempt.outcome == dqvn::QslBuildAttemptOutcome::invalid);
    CPPUNIT_ASSERT(first_attempt.validation_reason
                   == dqvn::QslPairValidationReason::invalid_band);
    CPPUNIT_ASSERT(first_attempt.input_a.callsign.empty());
    CPPUNIT_ASSERT(first_attempt.input_b.callsign.empty());
    CPPUNIT_ASSERT(first_attempt.input_a.entry_id == e_invalid.entry_id
                   || first_attempt.input_a.entry_id == e_other.entry_id);
    const dqvn::QslBuildAttempt& selected = result.attempts[1];
    CPPUNIT_ASSERT(selected.outcome == dqvn::QslBuildAttemptOutcome::selected);
    CPPUNIT_ASSERT(selected.validation_reason == dqvn::QslPairValidationReason::ok);
    CPPUNIT_ASSERT(!selected.input_a.callsign.empty());
    CPPUNIT_ASSERT(!selected.input_b.callsign.empty());
    CPPUNIT_ASSERT(selected.input_a.entry_id == result.input_a.entry_id);
    CPPUNIT_ASSERT(selected.input_b.entry_id == result.input_b.entry_id);

    // A stale combination and a selected one each appear in order.
    const nlohmann::json rev1_plain =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "MA"}});
    const dqvn::Entry e_stale = make_group_entry(f, 1, 0, valid, 100);
    const dqvn::Entry e_rev1 = make_group_entry(f, 1, 1, rev1_plain, 200);
    const dqvn::QslBuildResult previous = build_with_groups(f, {e_rev1}, {e_other});
    CPPUNIT_ASSERT_MESSAGE(previous.message(), previous.ok());
    const dqvn::QslBuildResult stale =
        build_with_groups(f, {e_stale}, {e_other}, previous.qsl);
    CPPUNIT_ASSERT(stale.reason == dqvn::QslBuildReason::stale_revision);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), stale.attempts.size());
    CPPUNIT_ASSERT(stale.attempts[0].outcome
                   == dqvn::QslBuildAttemptOutcome::stale);
    CPPUNIT_ASSERT(!stale.attempts[0].input_a.callsign.empty());

    // A missing key is reported as its own retryable attempt.
    GroupFixture missing = f;
    TestKeyResolver partial;
    partial.keys[f.fp1.to_base64()] = f.key1;
    missing.validator.resolve_key = partial;
    const dqvn::QslBuildResult unavailable =
        build_with_groups(missing, {e_valid}, {e_other});
    CPPUNIT_ASSERT(unavailable.reason == dqvn::QslBuildReason::key_unavailable);
    CPPUNIT_ASSERT_EQUAL(std::size_t(1), unavailable.attempts.size());
    CPPUNIT_ASSERT(unavailable.attempts[0].outcome
                   == dqvn::QslBuildAttemptOutcome::key_unavailable);
    CPPUNIT_ASSERT(unavailable.attempts[0].validation_reason
                   == dqvn::QslPairValidationReason::key_unavailable);

    // Group errors have no attempts.
    const dqvn::QslBuildResult no_entries = build_with_groups(f, {}, {e_other});
    CPPUNIT_ASSERT(no_entries.attempts.empty());
}

void
QslBuilderSuite::testSupersedesHelper()
{
    dqvn::QslBody base;
    base.qsoDateUtc = "2026-04-10";
    base.call1.callsign = "K1ABC";
    base.call1.band = "80m";
    base.call1.mode = "SSB";
    base.call1.revision = 0;
    base.call2.callsign = "W2DEF";
    base.call2.band = "80m";
    base.call2.mode = "SSB";
    base.call2.revision = 0;

    dqvn::QslBody candidate = base;
    candidate.call1.revision = 1;
    CPPUNIT_ASSERT(dqvn::qsl_supersedes(candidate, base));

    candidate = base;
    candidate.call2.revision = 1;
    CPPUNIT_ASSERT(dqvn::qsl_supersedes(candidate, base));

    candidate = base;
    CPPUNIT_ASSERT(!dqvn::qsl_supersedes(candidate, base));

    candidate = base;
    candidate.call1.revision = 1;
    candidate.call2.revision = -1;
    CPPUNIT_ASSERT(!dqvn::qsl_supersedes(candidate, base));

    candidate = base;
    candidate.call1.revision = 1;
    candidate.qsoDateUtc = "2026-04-11";
    CPPUNIT_ASSERT(!dqvn::qsl_supersedes(candidate, base));

    candidate = base;
    candidate.call1.revision = 1;
    candidate.call1.callsign = "K4XYZ";
    CPPUNIT_ASSERT(!dqvn::qsl_supersedes(candidate, base));

    candidate = base;
    candidate.call1.revision = 1;
    candidate.call2.band = "40m";
    CPPUNIT_ASSERT(!dqvn::qsl_supersedes(candidate, base));

    candidate = base;
    candidate.call1.revision = 1;
    candidate.sat = "AO91";
    CPPUNIT_ASSERT(!dqvn::qsl_supersedes(candidate, base));
}

void
QslBuilderSuite::testRevisionBounds()
{
    const GroupFixture f = make_group_fixture();
    const nlohmann::json p1 =
        qso_plaintext("K1ABC", "W2DEF", "80m", "SSB", "", {{"usState", "CT"}});
    const nlohmann::json p2 =
        qso_plaintext("W2DEF", "K1ABC", "80m", "SSB", "", {{"usState", "NY"}});

    // An entry revision at the protocol maximum builds a QSL at that revision.
    {
        const dqvn::Entry e1 = make_group_entry(
            f, 1, static_cast<uint64_t>(dqvn::kMaxRevision), p1, 100);
        const dqvn::Entry e2 = make_group_entry(f, 2, 0, p2, 100);
        const dqvn::QslBuildResult result = build_with_groups(f, {e1}, {e2});
        CPPUNIT_ASSERT_MESSAGE(result.message(), result.ok());
        CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(dqvn::kMaxRevision),
                             result.qsl.call1.revision);
    }

    // An entry above the maximum is refused as an invalid entry rather than
    // ranked or narrowed to int64_t.
    {
        const dqvn::Entry e1 = make_group_entry(
            f, 1, static_cast<uint64_t>(dqvn::kMaxRevision) + 1, p1, 100);
        const dqvn::Entry e2 = make_group_entry(f, 2, 0, p2, 100);
        const dqvn::QslBuildResult result = build_with_groups(f, {e1}, {e2});
        CPPUNIT_ASSERT(!result.ok());
        CPPUNIT_ASSERT(result.reason == dqvn::QslBuildReason::invalid_entry);
    }
}

void
QslBuilderSuite::testReasonNames()
{
    CPPUNIT_ASSERT_EQUAL(std::string("ok"),
                         std::string(dqvn::qsl_build_reason_name(
                             dqvn::QslBuildReason::ok)));
    CPPUNIT_ASSERT_EQUAL(std::string("stale_revision"),
                         std::string(dqvn::qsl_build_reason_name(
                             dqvn::QslBuildReason::stale_revision)));
    CPPUNIT_ASSERT_EQUAL(std::string("key_unavailable"),
                         std::string(dqvn::qsl_build_reason_name(
                             dqvn::QslBuildReason::key_unavailable)));
}
