// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::lotw certificate profile helpers: LoTW OID extension
// text parsing, strict QSO date parsing, canonical callsign handling
// (including portable suffixes and CN not being the callsign), dxccEntity
// bounds, supercededCertificate markers, Basic Constraints CA status, and
// PEM bundle classification.  All certificates are generated in memory with
// libcrypto through the test support helpers.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "Bytes.h"
#include "crypto/X509Certificate.h"
#include "lotw/LotwProfile.h"
#include "lotw_cert_fixtures.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

using dqvn::crypto::X509Certificate;
using dqvn::lotw::CaStatus;
using dqvn::lotw::LotwCaProfileError;
using dqvn::lotw::LotwCaProfileResult;
using dqvn::lotw::LotwCertificateBundle;
using dqvn::lotw::LotwChainLoadError;
using dqvn::lotw::LotwChainLoadResult;
using dqvn::lotw::LotwCertificateRole;
using dqvn::lotw::LotwDate;
using dqvn::lotw::LotwExtensionStatus;
using dqvn::lotw::LotwExtensionText;
using dqvn::lotw::LotwProfileError;
using dqvn::lotw::LotwProfileExpectations;
using dqvn::lotw::LotwProfileResult;
using dqvn::lotw::LotwSupersededMarkerResult;
using dqvn::lotw::LotwSupersededMarkerStatus;
using dqvn::lotw::canonical_callsign;
using dqvn::lotw::callsigns_equal;
using dqvn::lotw::certificate_ca_status;
using dqvn::lotw::classify_lotw_certificate;
using dqvn::lotw::is_certificate_superseded;
using dqvn::lotw::load_lotw_chain_bundle;
using dqvn::lotw::load_lotw_chain_bundle_file;
using dqvn::lotw::load_lotw_pem_bundle;
using dqvn::lotw::load_lotw_pem_bundle_file;
using dqvn::lotw::parse_leaf_profile;
using dqvn::lotw::parse_lotw_date;
using dqvn::lotw::parse_lotw_dxcc;
using dqvn::lotw::read_lotw_extension_text;
using dqvn::lotw::read_superseded_marker;
using dqvn::lotw::validate_ca_profile;
using dqvn::lotw::validate_leaf_profile;

namespace
{
    constexpr int64_t k2024Jan22 = 1705881600;    // 2024-01-22T00:00:00Z
    constexpr int64_t k2027Jan21 = 1800489600;    // 2027-01-21T00:00:00Z
    constexpr int64_t k2033Jun25 = 2003270400;    // 2033-06-25T00:00:00Z

    dqvn_test::TestCertOptions
    leaf_options()
    {
        dqvn_test::TestCertOptions options;
        options.common_name = "Chris Ruvolo";
        options.subject_attributes = {
            {dqvn::lotw::kOidAroCallsign, "K2CR/3"},
        };
        options.extensions = {
            {dqvn::lotw::kOidQsoNotBefore, false, "2023-01-20"},
            {dqvn::lotw::kOidQsoNotAfter, false, "2027-01-19"},
            {dqvn::lotw::kOidDxccEntity, false, "291"},
        };
        options.not_before = k2024Jan22;
        options.not_after = k2027Jan21;
        options.basic_constraints = "CA:FALSE";
        options.key_usage = "critical,digitalSignature";
        options.add_ski = true;
        options.add_aki = true;
        return options;
    }

    dqvn_test::TestCertOptions
    ca_options(const dqvn_test::TestCert* issuer)
    {
        dqvn_test::TestCertOptions options;
        options.common_name = "Logbook of the World Production CA";
        options.subject_attributes = {
            {"2.5.4.6", "US"},
            {"2.5.4.8", "CT"},
            {"2.5.4.10", "American Radio Relay League"},
            {"2.5.4.11", "Logbook of the World"},
        };
        options.not_before = k2024Jan22;
        options.not_after = k2033Jun25;
        options.basic_constraints = "critical,CA:TRUE";
        options.add_ski = true;
        options.add_aki = true;
        if (issuer != nullptr) {
            options.issuer_cert_pem = issuer->cert_pem;
            options.issuer_key_pem = issuer->key_pem;
        }
        return options;
    }

    void
    set_extension(dqvn_test::TestCertOptions& options,
                  const std::string& oid,
                  const std::string& value,
                  bool critical = false)
    {
        for (dqvn_test::TestCertExtension& ext : options.extensions) {
            if (ext.oid == oid) {
                ext.value = value;
                ext.critical = critical;
                return;
            }
        }
        dqvn_test::TestCertExtension ext;
        ext.oid = oid;
        ext.critical = critical;
        ext.value = value;
        options.extensions.push_back(ext);
    }

    void
    remove_extension(dqvn_test::TestCertOptions& options, const std::string& oid)
    {
        std::vector<dqvn_test::TestCertExtension> kept;
        for (const dqvn_test::TestCertExtension& ext : options.extensions) {
            if (ext.oid != oid)
                kept.push_back(ext);
        }
        options.extensions = kept;
    }

    void
    remove_subject_attribute(dqvn_test::TestCertOptions& options,
                             const std::string& oid)
    {
        std::vector<std::pair<std::string, std::string>> kept;
        for (const auto& attribute : options.subject_attributes) {
            if (attribute.first != oid)
                kept.push_back(attribute);
        }
        options.subject_attributes = kept;
    }

    X509Certificate
    build(const dqvn_test::TestCertOptions& options)
    {
        const dqvn_test::TestCert cert =
            dqvn_test::make_test_certificate(options);
        return X509Certificate::load_pem(cert.cert_pem);
    }

    std::string
    unique_file(const dqvn_test::TempDir& dir,
                const std::string& prefix,
                const std::string& suffix)
    {
        std::filesystem::path path;
        CPPUNIT_ASSERT(dqvn_test::create_unique_file(dir.path(), prefix, suffix, path));
        return path.string();
    }

    void
    write_text_file(const std::string& path, const std::string& text)
    {
        std::ofstream out(path, std::ios::out | std::ios::binary | std::ios::trunc);
        CPPUNIT_ASSERT(out.is_open());
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
        CPPUNIT_ASSERT(out.good());
    }
}

class LotwProfileSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(LotwProfileSuite);
    CPPUNIT_TEST(testOidConstants);
    CPPUNIT_TEST(testDateParsingAndComparison);
    CPPUNIT_TEST(testCanonicalCallsignComparison);
    CPPUNIT_TEST(testExtensionTextBounds);
    CPPUNIT_TEST(testValidLeafProfile);
    CPPUNIT_TEST(testCommonNameIsNotCallsign);
    CPPUNIT_TEST(testMissingAndMalformedExtensions);
    CPPUNIT_TEST(testQsoWindowAndExpectations);
    CPPUNIT_TEST(testQsoDateBeforeCertificateValidityAccepted);
    CPPUNIT_TEST(testDxccOptionalAndMismatch);
    CPPUNIT_TEST(testSupersededMarker);
    CPPUNIT_TEST(testCaStatusAndLeafNonCa);
    CPPUNIT_TEST(testBundleClassificationAndLoading);
    CPPUNIT_TEST(testLongSerialExposedAsBytes);
    CPPUNIT_TEST(testSupersededMarkerMatching);
    CPPUNIT_TEST(testSupersededMarkerMatchesRealLotwLeaf);
    CPPUNIT_TEST(testCaProfileValidation);
    CPPUNIT_TEST(testChainBundleLoading);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOidConstants();
    void testDateParsingAndComparison();
    void testCanonicalCallsignComparison();
    void testExtensionTextBounds();
    void testValidLeafProfile();
    void testCommonNameIsNotCallsign();
    void testMissingAndMalformedExtensions();
    void testQsoWindowAndExpectations();
    void testQsoDateBeforeCertificateValidityAccepted();
    void testDxccOptionalAndMismatch();
    void testSupersededMarker();
    void testCaStatusAndLeafNonCa();
    void testBundleClassificationAndLoading();
    void testLongSerialExposedAsBytes();
    void testSupersededMarkerMatching();
    void testSupersededMarkerMatchesRealLotwLeaf();
    void testCaProfileValidation();
    void testChainBundleLoading();
};

CPPUNIT_TEST_SUITE_REGISTRATION(LotwProfileSuite);

void
LotwProfileSuite::testOidConstants()
{
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.1"),
                         std::string(dqvn::lotw::kOidAroCallsign));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.2"),
                         std::string(dqvn::lotw::kOidQsoNotBefore));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.3"),
                         std::string(dqvn::lotw::kOidQsoNotAfter));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.4"),
                         std::string(dqvn::lotw::kOidDxccEntity));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.5"),
                         std::string(dqvn::lotw::kOidSupercededCertificate));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.6"),
                         std::string(dqvn::lotw::kOidCrqIssuerOrganization));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.7"),
                         std::string(dqvn::lotw::kOidCrqIssuerOrganizationalUnit));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.8"),
                         std::string(dqvn::lotw::kOidCrqEmail));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.9"),
                         std::string(dqvn::lotw::kOidCrqAddress1));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.10"),
                         std::string(dqvn::lotw::kOidCrqAddress2));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.11"),
                         std::string(dqvn::lotw::kOidCrqCity));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.12"),
                         std::string(dqvn::lotw::kOidCrqState));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.13"),
                         std::string(dqvn::lotw::kOidCrqPostal));
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.14"),
                         std::string(dqvn::lotw::kOidCrqCountry));
}

void
LotwProfileSuite::testDateParsingAndComparison()
{
    const std::optional<LotwDate> compact = parse_lotw_date("20230120");
    const std::optional<LotwDate> dashed = parse_lotw_date("2023-01-20");
    CPPUNIT_ASSERT(compact.has_value());
    CPPUNIT_ASSERT(dashed.has_value());
    CPPUNIT_ASSERT(*compact == *dashed);
    CPPUNIT_ASSERT_EQUAL(2023, compact->year);
    CPPUNIT_ASSERT_EQUAL(1, compact->month);
    CPPUNIT_ASSERT_EQUAL(20, compact->day);

    CPPUNIT_ASSERT(parse_lotw_date("2024-02-29").has_value());
    CPPUNIT_ASSERT(parse_lotw_date("2000-02-29").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("1900-02-29").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2023-02-29").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2021-02-31").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2023-04-31").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2023-13-01").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2023-00-01").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2023-01-00").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2023-1-20").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2023012").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("202301200").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2023/01/20").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("0000-01-01").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("10000-01-01").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("2023-01-2a").has_value());
    CPPUNIT_ASSERT(!parse_lotw_date("").has_value());

    const LotwDate d1{2023, 1, 20};
    const LotwDate d2{2023, 1, 21};
    const LotwDate d3{2023, 2, 1};
    const LotwDate d4{2024, 1, 1};
    CPPUNIT_ASSERT(d1 != d2);
    CPPUNIT_ASSERT(d1 < d2);
    CPPUNIT_ASSERT(d2 < d3);
    CPPUNIT_ASSERT(d3 < d4);
    CPPUNIT_ASSERT(d1 <= d1);
    CPPUNIT_ASSERT(d2 > d1);
    CPPUNIT_ASSERT(d4 >= d3);
}

void
LotwProfileSuite::testCanonicalCallsignComparison()
{
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR/3"), canonical_callsign("  k2cr/3\t"));
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR/3"), canonical_callsign("K2CR/3"));
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW/4"), canonical_callsign("w1aw/4"));
    CPPUNIT_ASSERT_EQUAL(std::string(""), canonical_callsign(" \t\n"));
    CPPUNIT_ASSERT(callsigns_equal("k2cr/3", " K2CR/3 "));
    CPPUNIT_ASSERT(!callsigns_equal("K2CR/3", "K2CR"));
    CPPUNIT_ASSERT(!callsigns_equal("K2CR/3", "K2CR/4"));
}

void
LotwProfileSuite::testExtensionTextBounds()
{
    dqvn_test::TestCertOptions options = leaf_options();
    set_extension(options, "1.3.6.1.4.1.12348.1.9", "plain ascii");
    set_extension(options,
                  "1.3.6.1.4.1.12348.1.10",
                  std::string(255, 'A'));
    set_extension(options,
                  "1.3.6.1.4.1.12348.1.11",
                  std::string(256, 'B'));
    set_extension(options,
                  "1.3.6.1.4.1.12348.1.12",
                  std::string("abc\0def", 7));
    set_extension(options,
                  "1.3.6.1.4.1.12348.1.13",
                  std::string("bad\x80", 4));
    const X509Certificate cert = build(options);

    const LotwExtensionText present =
        read_lotw_extension_text(cert, "1.3.6.1.4.1.12348.1.9");
    CPPUNIT_ASSERT((present.status) == (LotwExtensionStatus::present));
    CPPUNIT_ASSERT(present.present());
    CPPUNIT_ASSERT_EQUAL(std::string("plain ascii"), present.value);

    const LotwExtensionText max_len =
        read_lotw_extension_text(cert, "1.3.6.1.4.1.12348.1.10");
    CPPUNIT_ASSERT((max_len.status) == (LotwExtensionStatus::present));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(255), max_len.value.size());

    const LotwExtensionText too_long =
        read_lotw_extension_text(cert, "1.3.6.1.4.1.12348.1.11");
    CPPUNIT_ASSERT((too_long.status) == (LotwExtensionStatus::too_long));

    const LotwExtensionText nul =
        read_lotw_extension_text(cert, "1.3.6.1.4.1.12348.1.12");
    CPPUNIT_ASSERT((nul.status) == (LotwExtensionStatus::not_ascii));

    const LotwExtensionText high =
        read_lotw_extension_text(cert, "1.3.6.1.4.1.12348.1.13");
    CPPUNIT_ASSERT((high.status) == (LotwExtensionStatus::not_ascii));

    const LotwExtensionText absent =
        read_lotw_extension_text(cert, "1.3.6.1.4.1.12348.1.99");
    CPPUNIT_ASSERT((absent.status) == (LotwExtensionStatus::absent));

    // A caller-supplied smaller bound rejects an otherwise valid value.
    const LotwExtensionText small_bound =
        read_lotw_extension_text(cert, "1.3.6.1.4.1.12348.1.9", 4);
    CPPUNIT_ASSERT((small_bound.status) == (LotwExtensionStatus::too_long));
}

void
LotwProfileSuite::testValidLeafProfile()
{
    dqvn_test::TestCertOptions options = leaf_options();
    // Canonicalization applies to the certificate's AROcallsign value too.
    options.subject_attributes = {
        {dqvn::lotw::kOidAroCallsign, "  k2cr/3 "},
    };
    const LotwProfileResult result = parse_leaf_profile(build(options));
    CPPUNIT_ASSERT(result.valid);
    CPPUNIT_ASSERT((result.error) == (LotwProfileError::none));
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR/3"), result.profile.callsign);
    CPPUNIT_ASSERT((result.profile.qso_not_before == LotwDate{2023, 1, 20}));
    CPPUNIT_ASSERT((result.profile.qso_not_after == LotwDate{2027, 1, 19}));
    CPPUNIT_ASSERT(result.profile.dxcc_entity.has_value());
    CPPUNIT_ASSERT_EQUAL(291, *result.profile.dxcc_entity);
    CPPUNIT_ASSERT(!result.profile.superseded_marker.has_value());

    // The compact YYYYMMDD date form is accepted as well.
    dqvn_test::TestCertOptions compact = leaf_options();
    set_extension(compact, dqvn::lotw::kOidQsoNotBefore, "20230120");
    set_extension(compact, dqvn::lotw::kOidQsoNotAfter, "20270119");
    const LotwProfileResult compact_result = parse_leaf_profile(build(compact));
    CPPUNIT_ASSERT(compact_result.valid);
    CPPUNIT_ASSERT((compact_result.profile.qso_not_before == LotwDate{2023, 1, 20}));
    CPPUNIT_ASSERT((compact_result.profile.qso_not_after == LotwDate{2027, 1, 19}));
}

void
LotwProfileSuite::testCommonNameIsNotCallsign()
{
    // The subject CN is a holder/club name, not the callsign.  Even when the
    // CN matches a callsign, only AROcallsign is used.
    dqvn_test::TestCertOptions options = leaf_options();
    options.common_name = "K2CR/3";
    options.subject_attributes = {
        {dqvn::lotw::kOidAroCallsign, "W1AW/4"},
    };
    const X509Certificate cert = build(options);

    const LotwProfileResult parsed = parse_leaf_profile(cert);
    CPPUNIT_ASSERT(parsed.valid);
    CPPUNIT_ASSERT_EQUAL(std::string("W1AW/4"), parsed.profile.callsign);

    LotwProfileExpectations expectations;
    expectations.claimed_callsign = "W1AW/4";
    CPPUNIT_ASSERT(validate_leaf_profile(cert, expectations).valid);

    expectations.claimed_callsign = "K2CR/3";
    const LotwProfileResult mismatch =
        validate_leaf_profile(cert, expectations);
    CPPUNIT_ASSERT(!mismatch.valid);
    CPPUNIT_ASSERT((mismatch.error) == (LotwProfileError::callsign_mismatch));

    // Absent AROcallsign is missing_callsign even if the CN looks like one.
    dqvn_test::TestCertOptions no_attribute = leaf_options();
    no_attribute.common_name = "W1AW/4";
    remove_subject_attribute(no_attribute, dqvn::lotw::kOidAroCallsign);
    const LotwProfileResult missing =
        parse_leaf_profile(build(no_attribute));
    CPPUNIT_ASSERT(!missing.valid);
    CPPUNIT_ASSERT((missing.error) == (LotwProfileError::missing_callsign));
}

void
LotwProfileSuite::testMissingAndMalformedExtensions()
{
    {
        dqvn_test::TestCertOptions options = leaf_options();
        options.subject_attributes = {
            {dqvn::lotw::kOidAroCallsign, "   "},
        };
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_callsign));
    }
    {
        dqvn_test::TestCertOptions options = leaf_options();
        remove_extension(options, dqvn::lotw::kOidQsoNotBefore);
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::missing_qso_not_before));
    }
    {
        dqvn_test::TestCertOptions options = leaf_options();
        remove_extension(options, dqvn::lotw::kOidQsoNotAfter);
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::missing_qso_not_after));
    }
    {
        dqvn_test::TestCertOptions options = leaf_options();
        set_extension(options, dqvn::lotw::kOidQsoNotBefore, "2023-02-29");
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_qso_not_before));
    }
    {
        dqvn_test::TestCertOptions options = leaf_options();
        set_extension(options, dqvn::lotw::kOidQsoNotAfter, "not-a-date");
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_qso_not_after));
    }
    {
        dqvn_test::TestCertOptions options = leaf_options();
        set_extension(options,
                      dqvn::lotw::kOidQsoNotBefore,
                      std::string("2023\x80", 5));
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_qso_not_before));
    }
    {
        dqvn_test::TestCertOptions options = leaf_options();
        set_extension(options, dqvn::lotw::kOidQsoNotBefore, "2025-01-01");
        set_extension(options, dqvn::lotw::kOidQsoNotAfter, "2024-01-01");
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::qso_window_inverted));
    }
    {
        dqvn_test::TestCertOptions options = leaf_options();
        set_extension(options, dqvn::lotw::kOidDxccEntity, "0");
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_dxcc));
    }
    {
        dqvn_test::TestCertOptions options = leaf_options();
        set_extension(options, dqvn::lotw::kOidDxccEntity, "abc");
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_dxcc));
    }
    {
        dqvn_test::TestCertOptions options = leaf_options();
        set_extension(options, dqvn::lotw::kOidDxccEntity, "10000");
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_dxcc));
    }
    {
        // dxccEntity is optional on the certificate.
        dqvn_test::TestCertOptions options = leaf_options();
        remove_extension(options, dqvn::lotw::kOidDxccEntity);
        const LotwProfileResult result = parse_leaf_profile(build(options));
        CPPUNIT_ASSERT(result.valid);
        CPPUNIT_ASSERT(!result.profile.dxcc_entity.has_value());
    }
}

void
LotwProfileSuite::testQsoWindowAndExpectations()
{
    const X509Certificate cert = build(leaf_options());

    LotwProfileExpectations expectations;
    expectations.claimed_callsign = " k2cr/3 ";
    expectations.qso_date = LotwDate{2023, 1, 20};    // inclusive start
    expectations.dxcc_entity = 291;
    const LotwProfileResult start = validate_leaf_profile(cert, expectations);
    CPPUNIT_ASSERT(start.valid);

    expectations.qso_date = LotwDate{2027, 1, 19};    // inclusive end
    CPPUNIT_ASSERT(validate_leaf_profile(cert, expectations).valid);

    expectations.qso_date = LotwDate{2023, 1, 19};
    const LotwProfileResult before = validate_leaf_profile(cert, expectations);
    CPPUNIT_ASSERT(!before.valid);
    CPPUNIT_ASSERT((before.error) == (LotwProfileError::qso_date_outside_window));

    expectations.qso_date = LotwDate{2027, 1, 20};
    const LotwProfileResult after = validate_leaf_profile(cert, expectations);
    CPPUNIT_ASSERT(!after.valid);
    CPPUNIT_ASSERT((after.error) == (LotwProfileError::qso_date_outside_window));

    expectations.qso_date = LotwDate{2024, 2, 1};
    expectations.claimed_callsign = "W1AW/4";
    const LotwProfileResult wrong_call =
        validate_leaf_profile(cert, expectations);
    CPPUNIT_ASSERT(!wrong_call.valid);
    CPPUNIT_ASSERT((wrong_call.error) == (LotwProfileError::callsign_mismatch));
}

void
LotwProfileSuite::testQsoDateBeforeCertificateValidityAccepted()
{
    // Observed K2CR/3 shape: the QSO window starts 2023-01-20, before the
    // leaf (2024-01-22), CA (2023-06-29), and 2023 root (2023-06-28)
    // notBefore dates.  The profile accepts QSO eligibility in that window
    // because it does not consult X.509 validity at all.
    LotwProfileExpectations expectations;
    expectations.qso_date = LotwDate{2023, 1, 20};
    const X509Certificate cert = build(leaf_options());
    CPPUNIT_ASSERT_EQUAL(k2024Jan22, cert.not_before());
    const LotwProfileResult result = validate_leaf_profile(cert, expectations);
    CPPUNIT_ASSERT(result.valid);
    CPPUNIT_ASSERT((result.error) == (LotwProfileError::none));
}

void
LotwProfileSuite::testDxccOptionalAndMismatch()
{
    const X509Certificate cert = build(leaf_options());
    LotwProfileExpectations expectations;
    expectations.claimed_callsign = "K2CR/3";
    expectations.dxcc_entity = 291;
    CPPUNIT_ASSERT(validate_leaf_profile(cert, expectations).valid);

    expectations.dxcc_entity = 292;
    const LotwProfileResult mismatch =
        validate_leaf_profile(cert, expectations);
    CPPUNIT_ASSERT(!mismatch.valid);
    CPPUNIT_ASSERT((mismatch.error) == (LotwProfileError::dxcc_mismatch));

    dqvn_test::TestCertOptions no_dxcc = leaf_options();
    remove_extension(no_dxcc, dqvn::lotw::kOidDxccEntity);
    expectations.dxcc_entity = 291;
    const LotwProfileResult absent =
        validate_leaf_profile(build(no_dxcc), expectations);
    CPPUNIT_ASSERT(!absent.valid);
    CPPUNIT_ASSERT((absent.error) == (LotwProfileError::dxcc_mismatch));

    CPPUNIT_ASSERT(!parse_lotw_dxcc("0").has_value());
    CPPUNIT_ASSERT(!parse_lotw_dxcc("10000").has_value());
    CPPUNIT_ASSERT(!parse_lotw_dxcc("-1").has_value());
    CPPUNIT_ASSERT(!parse_lotw_dxcc("abc").has_value());
    CPPUNIT_ASSERT(!parse_lotw_dxcc("291x").has_value());
    CPPUNIT_ASSERT(!parse_lotw_dxcc("").has_value());
    CPPUNIT_ASSERT(parse_lotw_dxcc("1").has_value());
    CPPUNIT_ASSERT_EQUAL(1, *parse_lotw_dxcc("1"));
    CPPUNIT_ASSERT_EQUAL(9999, *parse_lotw_dxcc("9999"));
    CPPUNIT_ASSERT_EQUAL(291, *parse_lotw_dxcc("291"));
}

void
LotwProfileSuite::testSupersededMarker()
{
    dqvn_test::TestCertOptions options = leaf_options();
    set_extension(options,
                  dqvn::lotw::kOidSupercededCertificate,
                  "/C=US/O=American Radio Relay League"
                  "/CN=Logbook of the World Production CA;777660");
    const X509Certificate cert = build(options);
    const LotwProfileResult profile = parse_leaf_profile(cert);
    CPPUNIT_ASSERT(profile.valid);
    CPPUNIT_ASSERT(profile.profile.superseded_marker.has_value());
    CPPUNIT_ASSERT_EQUAL(
        std::string("/C=US/O=American Radio Relay League"
                    "/CN=Logbook of the World Production CA"),
        profile.profile.superseded_marker->issuer);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uint64_t>(777660),
                         profile.profile.superseded_marker->serial);

    const LotwSupersededMarkerResult direct = read_superseded_marker(cert);
    CPPUNIT_ASSERT((direct.status) == (LotwSupersededMarkerStatus::present));

    {
        dqvn_test::TestCertOptions bad = leaf_options();
        set_extension(bad, dqvn::lotw::kOidSupercededCertificate,
                      "no-semicolon-here");
        const LotwProfileResult result = parse_leaf_profile(build(bad));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_superseded_marker));
    }
    {
        dqvn_test::TestCertOptions bad = leaf_options();
        set_extension(bad, dqvn::lotw::kOidSupercededCertificate, "/CN=x;abc");
        const LotwProfileResult result = parse_leaf_profile(build(bad));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_superseded_marker));
    }
    {
        dqvn_test::TestCertOptions bad = leaf_options();
        set_extension(bad, dqvn::lotw::kOidSupercededCertificate, "/CN=x;");
        const LotwProfileResult result = parse_leaf_profile(build(bad));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_superseded_marker));
    }
    {
        dqvn_test::TestCertOptions bad = leaf_options();
        set_extension(bad,
                      dqvn::lotw::kOidSupercededCertificate,
                      std::string(256, 'A') + ";1");
        const LotwProfileResult result = parse_leaf_profile(build(bad));
        CPPUNIT_ASSERT(!result.valid);
        CPPUNIT_ASSERT((result.error) == (LotwProfileError::malformed_superseded_marker));
    }
}

void
LotwProfileSuite::testCaStatusAndLeafNonCa()
{
    const dqvn_test::TestCert root_cert =
        dqvn_test::make_test_certificate(ca_options(nullptr));
    const X509Certificate root = X509Certificate::load_pem(root_cert.cert_pem);
    CPPUNIT_ASSERT((certificate_ca_status(root)) == (CaStatus::ca));
    CPPUNIT_ASSERT((classify_lotw_certificate(root)) == (LotwCertificateRole::root));

    dqvn_test::TestCertOptions ca = ca_options(&root_cert);
    const X509Certificate ca_cert = build(ca);
    CPPUNIT_ASSERT((certificate_ca_status(ca_cert)) == (CaStatus::ca));
    CPPUNIT_ASSERT((classify_lotw_certificate(ca_cert)) == (LotwCertificateRole::authority));

    const X509Certificate leaf = build(leaf_options());
    CPPUNIT_ASSERT((certificate_ca_status(leaf)) == (CaStatus::not_ca));
    CPPUNIT_ASSERT((classify_lotw_certificate(leaf)) == (LotwCertificateRole::leaf));

    dqvn_test::TestCertOptions absent = leaf_options();
    absent.basic_constraints.clear();
    const X509Certificate no_bc = build(absent);
    CPPUNIT_ASSERT((certificate_ca_status(no_bc)) == (CaStatus::absent));
    // A leaf with no Basic Constraints extension is still non-CA.
    CPPUNIT_ASSERT(parse_leaf_profile(no_bc).valid);

    dqvn_test::TestCertOptions malformed = leaf_options();
    malformed.basic_constraints.clear();
    malformed.extensions.push_back(
        {"2.5.29.19", false, std::string("\x30\x01", 2)});
    const X509Certificate bad_bc = build(malformed);
    CPPUNIT_ASSERT((certificate_ca_status(bad_bc)) == (CaStatus::malformed));
    CPPUNIT_ASSERT((classify_lotw_certificate(bad_bc)) == (LotwCertificateRole::unknown));
    const LotwProfileResult bad_profile = parse_leaf_profile(bad_bc);
    CPPUNIT_ASSERT(!bad_profile.valid);
    CPPUNIT_ASSERT((bad_profile.error) == (LotwProfileError::malformed_basic_constraints));

    dqvn_test::TestCertOptions leaf_ca = leaf_options();
    leaf_ca.basic_constraints = "critical,CA:TRUE";
    const LotwProfileResult leaf_is_ca = parse_leaf_profile(build(leaf_ca));
    CPPUNIT_ASSERT(!leaf_is_ca.valid);
    CPPUNIT_ASSERT((leaf_is_ca.error) == (LotwProfileError::leaf_is_ca));
}

void
LotwProfileSuite::testBundleClassificationAndLoading()
{
    const dqvn_test::TestCert root_cert =
        dqvn_test::make_test_certificate(ca_options(nullptr));
    const dqvn_test::TestCert ca_cert =
        dqvn_test::make_test_certificate(ca_options(&root_cert));

    dqvn_test::TestCertOptions leaf_options_value = leaf_options();
    leaf_options_value.issuer_cert_pem = ca_cert.cert_pem;
    leaf_options_value.issuer_key_pem = ca_cert.key_pem;
    const dqvn_test::TestCert leaf_cert =
        dqvn_test::make_test_certificate(leaf_options_value);

    dqvn_test::TestCertOptions other_options = ca_options(&root_cert);
    other_options.common_name = "Not a LoTW leaf";
    other_options.basic_constraints = "CA:FALSE";
    remove_subject_attribute(other_options, dqvn::lotw::kOidAroCallsign);
    const dqvn_test::TestCert other_cert =
        dqvn_test::make_test_certificate(other_options);

    const std::string bundle_pem = root_cert.cert_pem + ca_cert.cert_pem
        + leaf_cert.cert_pem + other_cert.cert_pem;
    const LotwCertificateBundle bundle = load_lotw_pem_bundle(bundle_pem);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), bundle.roots.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         bundle.authorities.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), bundle.leaves.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), bundle.unknown.size());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(root_cert.cert_der),
                         dqvn::Bytes::to_hex(bundle.roots[0].der()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(ca_cert.cert_der),
                         dqvn::Bytes::to_hex(bundle.authorities[0].der()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(leaf_cert.cert_der),
                         dqvn::Bytes::to_hex(bundle.leaves[0].der()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(other_cert.cert_der),
                         dqvn::Bytes::to_hex(bundle.unknown[0].der()));

    const dqvn_test::TempDir dir("dqvn-lotw-bundle-");
    const std::string path = unique_file(dir, "certs-", ".pem");
    write_text_file(path, bundle_pem);
    const LotwCertificateBundle file_bundle = load_lotw_pem_bundle_file(path);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         file_bundle.roots.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         file_bundle.authorities.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         file_bundle.leaves.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         file_bundle.unknown.size());

    CPPUNIT_ASSERT_THROW(load_lotw_pem_bundle(""), std::invalid_argument);
}

void
LotwProfileSuite::testLongSerialExposedAsBytes()
{
    // LoTW CA serials are wider than 64 bits; the profile must retain the
    // full serial magnitude and not truncate it to a signed long.
    dqvn_test::TestCertOptions options = leaf_options();
    const std::vector<uint8_t> serial = dqvn::Bytes::from_hex(
        "f123456789abcdef0123456789abcdef01234567");
    options.serial = serial;
    const X509Certificate cert = build(options);
    CPPUNIT_ASSERT(cert.serial_bytes() == serial);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(serial), cert.serial_hex());
    CPPUNIT_ASSERT(cert.serial_bytes().size() > 8);
    const LotwProfileResult profile = parse_leaf_profile(cert);
    CPPUNIT_ASSERT(profile.valid);
}

void
LotwProfileSuite::testSupersededMarkerMatching()
{
    dqvn_test::TestCertOptions ca_options_value;
    ca_options_value.common_name = "Test Production CA";
    ca_options_value.basic_constraints = "critical,CA:TRUE";
    ca_options_value.add_ski = true;
    ca_options_value.add_aki = true;
    const dqvn_test::TestCert ca =
        dqvn_test::make_test_certificate(ca_options_value);

    dqvn_test::TestCertOptions old_options = leaf_options();
    old_options.issuer_cert_pem = ca.cert_pem;
    old_options.issuer_key_pem = ca.key_pem;
    old_options.serial = dqvn::Bytes::from_hex("0bddbc");    // 777660
    const X509Certificate old_leaf = build(old_options);

    dqvn_test::TestCertOptions replacement_options = leaf_options();
    replacement_options.issuer_cert_pem = ca.cert_pem;
    replacement_options.issuer_key_pem = ca.key_pem;
    replacement_options.subject_attributes = {
        {dqvn::lotw::kOidAroCallsign, "K2CR/4"},
    };
    set_extension(replacement_options,
                  dqvn::lotw::kOidSupercededCertificate,
                  "/CN=Test Production CA;777660");
    const X509Certificate replacement = build(replacement_options);

    CPPUNIT_ASSERT(!is_certificate_superseded(old_leaf, {old_leaf}));
    CPPUNIT_ASSERT(is_certificate_superseded(old_leaf, {replacement}));
    CPPUNIT_ASSERT(is_certificate_superseded(old_leaf,
                                              {old_leaf, replacement}));

    dqvn_test::TestCertOptions wrong_serial_options = replacement_options;
    set_extension(wrong_serial_options,
                  dqvn::lotw::kOidSupercededCertificate,
                  "/CN=Test Production CA;777661");
    CPPUNIT_ASSERT(!is_certificate_superseded(
        old_leaf, {build(wrong_serial_options)}));

    dqvn_test::TestCertOptions wrong_issuer_options = replacement_options;
    set_extension(wrong_issuer_options,
                  dqvn::lotw::kOidSupercededCertificate,
                  "/CN=Other Production CA;777660");
    CPPUNIT_ASSERT(!is_certificate_superseded(
        old_leaf, {build(wrong_issuer_options)}));

    // tqsl accepts both "/emailAddress" and the "/Email" spelling ARRL emits.
    dqvn_test::TestCertOptions email_ca_options;
    email_ca_options.common_name = "Mail Production CA";
    email_ca_options.subject_attributes = {
        {"1.2.840.113549.1.9.1", "lotw@arrl.org"},
    };
    email_ca_options.basic_constraints = "critical,CA:TRUE";
    email_ca_options.add_ski = true;
    email_ca_options.add_aki = true;
    const dqvn_test::TestCert email_ca =
        dqvn_test::make_test_certificate(email_ca_options);

    dqvn_test::TestCertOptions email_old_options = leaf_options();
    email_old_options.issuer_cert_pem = email_ca.cert_pem;
    email_old_options.issuer_key_pem = email_ca.key_pem;
    email_old_options.serial = dqvn::Bytes::from_hex("0bddbc");
    const X509Certificate email_old = build(email_old_options);

    dqvn_test::TestCertOptions email_replacement_options = leaf_options();
    email_replacement_options.issuer_cert_pem = email_ca.cert_pem;
    email_replacement_options.issuer_key_pem = email_ca.key_pem;
    email_replacement_options.subject_attributes = {
        {dqvn::lotw::kOidAroCallsign, "K2CR/4"},
    };
    set_extension(email_replacement_options,
                  dqvn::lotw::kOidSupercededCertificate,
                  "/CN=Mail Production CA/Email=lotw@arrl.org;777660");
    const X509Certificate email_replacement =
        build(email_replacement_options);
    CPPUNIT_ASSERT(is_certificate_superseded(email_old,
                                              {email_replacement}));
}

void
LotwProfileSuite::testSupersededMarkerMatchesRealLotwLeaf()
{
    // Use a real ARRL callsign leaf as the superseded target and real
    // Production CA oneline issuer text in the marker, including the
    // "/Email" spelling ARRL emits and the "/emailAddress" spelling tqsl
    // normalizes to.
    const X509Certificate real_leaf =
        X509Certificate::load_pem(dqvn_test::lotw_leaf_k2cr_3_pem);
    CPPUNIT_ASSERT_EQUAL(std::string("0bddbc"), real_leaf.serial_hex());
    const LotwProfileResult profile = parse_leaf_profile(real_leaf);
    CPPUNIT_ASSERT(profile.valid);
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR/3"), profile.profile.callsign);
    CPPUNIT_ASSERT(!is_certificate_superseded(real_leaf, {real_leaf}));

    dqvn_test::TestCertOptions marker_options = leaf_options();
    marker_options.subject_attributes = {
        {dqvn::lotw::kOidAroCallsign, "K2CR/4"},
    };
    set_extension(marker_options,
                  dqvn::lotw::kOidSupercededCertificate,
                  "/C=US/ST=CT/L=Newington/O=American Radio Relay League"
                  "/OU=Logbook of the World"
                  "/CN=Logbook of the World Production CA"
                  "/DC=arrl.org/Email=lotw@arrl.org;777660");
    const X509Certificate marker_cert = build(marker_options);
    CPPUNIT_ASSERT(is_certificate_superseded(real_leaf, {marker_cert}));

    marker_options.extensions = leaf_options().extensions;
    set_extension(marker_options,
                  dqvn::lotw::kOidSupercededCertificate,
                  "/C=US/ST=CT/L=Newington/O=American Radio Relay League"
                  "/OU=Logbook of the World"
                  "/CN=Logbook of the World Production CA"
                  "/DC=arrl.org/emailAddress=lotw@arrl.org;777660");
    const X509Certificate normalized_marker = build(marker_options);
    CPPUNIT_ASSERT(is_certificate_superseded(real_leaf, {normalized_marker}));

    // A wrong serial does not match the real leaf.
    marker_options.extensions = leaf_options().extensions;
    set_extension(marker_options,
                  dqvn::lotw::kOidSupercededCertificate,
                  "/C=US/ST=CT/L=Newington/O=American Radio Relay League"
                  "/OU=Logbook of the World"
                  "/CN=Logbook of the World Production CA"
                  "/DC=arrl.org/Email=lotw@arrl.org;777661");
    CPPUNIT_ASSERT(!is_certificate_superseded(
        real_leaf, {build(marker_options)}));
}

void
LotwProfileSuite::testCaProfileValidation()
{
    dqvn_test::TestCertOptions options;
    options.common_name = "Test CA";
    options.basic_constraints = "critical,CA:TRUE";
    options.add_ski = true;
    options.add_aki = true;

    LotwCaProfileResult result =
        validate_ca_profile(build(options));
    CPPUNIT_ASSERT(result.valid);
    CPPUNIT_ASSERT(result.error == LotwCaProfileError::none);

    dqvn_test::TestCertOptions with_ku = options;
    with_ku.key_usage = "critical,keyCertSign,cRLSign";
    result = validate_ca_profile(build(with_ku));
    CPPUNIT_ASSERT(result.valid);

    dqvn_test::TestCertOptions bad_ku = options;
    bad_ku.key_usage = "critical,digitalSignature";
    result = validate_ca_profile(build(bad_ku));
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwCaProfileError::key_usage_not_ca);

    dqvn_test::TestCertOptions not_ca = options;
    not_ca.basic_constraints = "critical,CA:FALSE";
    result = validate_ca_profile(build(not_ca));
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwCaProfileError::not_a_ca);

    dqvn_test::TestCertOptions absent_bc = options;
    absent_bc.basic_constraints.clear();
    result = validate_ca_profile(build(absent_bc));
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwCaProfileError::not_a_ca);

    dqvn_test::TestCertOptions malformed_bc = options;
    malformed_bc.basic_constraints.clear();
    malformed_bc.extensions.push_back(
        {"2.5.29.19", false, std::string("\x30\x01", 2)});
    result = validate_ca_profile(build(malformed_bc));
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error
                   == LotwCaProfileError::malformed_basic_constraints);

    dqvn_test::TestCertOptions malformed_ku = options;
    malformed_ku.extensions.push_back(
        {"2.5.29.15", false, std::string("\x30\x00", 2)});
    result = validate_ca_profile(build(malformed_ku));
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwCaProfileError::malformed_key_usage);
}

void
LotwProfileSuite::testChainBundleLoading()
{
    dqvn_test::TestCertOptions root_options = ca_options(nullptr);
    root_options.common_name = "Logbook of the World Root CA";
    const dqvn_test::TestCert root =
        dqvn_test::make_test_certificate(root_options);
    const dqvn_test::TestCert ca =
        dqvn_test::make_test_certificate(ca_options(&root));

    dqvn_test::TestCertOptions leaf_options_value = leaf_options();
    leaf_options_value.issuer_cert_pem = ca.cert_pem;
    leaf_options_value.issuer_key_pem = ca.key_pem;
    const dqvn_test::TestCert leaf =
        dqvn_test::make_test_certificate(leaf_options_value);

    const std::string valid_pem =
        leaf.cert_pem + ca.cert_pem + root.cert_pem;
    LotwChainLoadResult result = load_lotw_chain_bundle(valid_pem);
    CPPUNIT_ASSERT(result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::none);
    CPPUNIT_ASSERT(result.detail.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         result.bundle.leaves.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         result.bundle.authorities.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         result.bundle.roots.size());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0),
                         result.bundle.unknown.size());
    CPPUNIT_ASSERT(result.bundle.leaves[0].der() == leaf.cert_der);
    CPPUNIT_ASSERT(result.bundle.authorities[0].der() == ca.cert_der);
    CPPUNIT_ASSERT(result.bundle.roots[0].der() == root.cert_der);

    const dqvn_test::TempDir dir("dqvn-lotw-chain-");
    const std::string path = unique_file(dir, "chain-", ".pem");
    write_text_file(path, valid_pem);
    result = load_lotw_chain_bundle_file(path);
    CPPUNIT_ASSERT(result.valid);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1),
                         result.bundle.leaves.size());

    result = load_lotw_chain_bundle(root.cert_pem + ca.cert_pem);
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::missing_leaf);

    result = load_lotw_chain_bundle(valid_pem + leaf.cert_pem);
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::multiple_leaves);

    result = load_lotw_chain_bundle(root.cert_pem + leaf.cert_pem);
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::missing_authority);

    result = load_lotw_chain_bundle(ca.cert_pem + leaf.cert_pem);
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::missing_root);

    dqvn_test::TestCertOptions other_options = ca_options(&ca);
    other_options.common_name = "Unrelated Certificate";
    other_options.basic_constraints = "CA:FALSE";
    other_options.key_usage = "critical,digitalSignature";
    const dqvn_test::TestCert other =
        dqvn_test::make_test_certificate(other_options);
    result = load_lotw_chain_bundle(valid_pem + other.cert_pem);
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::unknown_component);

    dqvn_test::TestCertOptions bad_leaf_options = leaf_options_value;
    remove_extension(bad_leaf_options, dqvn::lotw::kOidQsoNotBefore);
    const dqvn_test::TestCert bad_leaf =
        dqvn_test::make_test_certificate(bad_leaf_options);
    result = load_lotw_chain_bundle(
        bad_leaf.cert_pem + ca.cert_pem + root.cert_pem);
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::invalid_leaf_profile);
    CPPUNIT_ASSERT(!result.detail.empty());

    dqvn_test::TestCertOptions bad_root_options = root_options;
    bad_root_options.key_usage = "critical,digitalSignature";
    const dqvn_test::TestCert bad_root =
        dqvn_test::make_test_certificate(bad_root_options);
    result = load_lotw_chain_bundle(
        leaf.cert_pem + ca.cert_pem + bad_root.cert_pem);
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::invalid_ca_profile);
    CPPUNIT_ASSERT(!result.detail.empty());

    result = load_lotw_chain_bundle("");
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::invalid_input);

    result = load_lotw_chain_bundle(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::invalid_input);
    CPPUNIT_ASSERT(!result.detail.empty());

    const std::string missing_path = (dir.path() / "missing.pem").string();
    result = load_lotw_chain_bundle_file(missing_path);
    CPPUNIT_ASSERT(!result.valid);
    CPPUNIT_ASSERT(result.error == LotwChainLoadError::invalid_input);
    CPPUNIT_ASSERT(!result.detail.empty());
}
