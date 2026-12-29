// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::lotw pinned-root trust policy: the embedded 2015 and
// 2023 LoTW roots, a real ARRL 2019 Production CA supplied under the 2015
// root, duplicate root Subject DN resolution, current timed validation versus
// explicit historical mode, QSO eligibility separated from X.509 validity,
// leaves outliving their issuer, unpinned/pre-2015 root rejection, and legacy
// certificate signature rejection.  Synthetic chains are generated in memory
// with libcrypto; the one real CA fixture is the public ARRL certificate
// embedded in the tqsl source tree.

#include <cstdint>
#include <string>
#include <vector>

#include "Bytes.h"
#include "crypto/CertificateChain.h"
#include "crypto/X509Certificate.h"
#include "lotw/LotwProfile.h"
#include "lotw/LotwTrust.h"
#include "lotw_cert_fixtures.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

using dqvn::crypto::CertificateValidity;
using dqvn::crypto::ChainError;
using dqvn::crypto::ChainVerifyResult;
using dqvn::crypto::TrustStore;
using dqvn::crypto::X509Certificate;
using dqvn::lotw::CaStatus;
using dqvn::lotw::LotwDate;
using dqvn::lotw::LotwProfileError;
using dqvn::lotw::LotwProfileExpectations;
using dqvn::lotw::LotwTrustPolicy;
using dqvn::lotw::LotwTrustResult;
using dqvn::lotw::LotwValidationMode;
using dqvn::lotw::certificate_ca_status;
using dqvn::lotw::is_pinned_lotw_root;
using dqvn::lotw::pinned_lotw_roots;
using dqvn::lotw::pinned_lotw_trust_store;

namespace
{
    constexpr int64_t k2010Jan = 1262304000;    // 2010-01-01T00:00:00Z
    constexpr int64_t k2012Jan = 1325376000;    // 2012-01-01T00:00:00Z
    constexpr int64_t k2015Jan = 1420070400;    // 2015-01-01T00:00:00Z
    constexpr int64_t k2019Jan = 1546300800;    // 2019-01-01T00:00:00Z
    constexpr int64_t k2020Jan = 1577836800;    // 2020-01-01T00:00:00Z
    constexpr int64_t k2021Jan = 1609459200;    // 2021-01-01T00:00:00Z
    constexpr int64_t k2021Sep1 = 1630454400;   // 2021-09-01T00:00:00Z
    constexpr int64_t k2022Jan = 1640995200;    // 2022-01-01T00:00:00Z
    constexpr int64_t k2022Jun20 = 1655683200;  // 2022-06-20T00:00:00Z
    constexpr int64_t k2023Jan20 = 1674172800;  // 2023-01-20T00:00:00Z
    constexpr int64_t k2023Feb1 = 1675209600;   // 2023-02-01T00:00:00Z
    constexpr int64_t k2023Jun19 = 1687132800;  // 2023-06-19T00:00:00Z
    constexpr int64_t k2023Jun28 = 1687910400;  // 2023-06-28T00:00:00Z
    constexpr int64_t k2023Jun29 = 1687996800;  // 2023-06-29T00:00:00Z
    constexpr int64_t k2024Jan1 = 1704067200;   // 2024-01-01T00:00:00Z
    constexpr int64_t k2024Jan22 = 1705881600;  // 2024-01-22T00:00:00Z
    constexpr int64_t k2024Aug31 = 1725062400;  // 2024-08-31T00:00:00Z
    constexpr int64_t k2025Jan = 1735689600;    // 2025-01-01T00:00:00Z
    constexpr int64_t k2026Dec29 = 1798502400;  // 2026-12-29T00:00:00Z
    constexpr int64_t k2027Jan21 = 1800489600;  // 2027-01-21T00:00:00Z
    constexpr int64_t k2028Jan = 1830297600;    // 2028-01-01T00:00:00Z
    constexpr int64_t k2027Jun29 = 1814227200;  // 2027-06-29T00:00:00Z
    constexpr int64_t k2030Jan = 1893456000;    // 2030-01-01T00:00:00Z
    constexpr int64_t k2033Jun25 = 2003270400;  // 2033-06-25T00:00:00Z
    constexpr int64_t k2034Jan = 2019686400;    // 2034-01-01T00:00:00Z

    dqvn_test::TestCertOptions
    ca_options_raw(const dqvn_test::TestCert* issuer,
                   const std::string& common_name,
                   int64_t not_before,
                   int64_t not_after,
                   dqvn_test::TestCertDigest digest)
    {
        dqvn_test::TestCertOptions options;
        options.common_name = common_name;
        options.not_before = not_before;
        options.not_after = not_after;
        options.basic_constraints = "critical,CA:TRUE";
        options.digest = digest;
        options.add_ski = true;
        options.add_aki = true;
        if (issuer != nullptr) {
            options.issuer_cert_pem = issuer->cert_pem;
            options.issuer_key_pem = issuer->key_pem;
        }
        return options;
    }

    dqvn_test::TestCert
    make_root(const std::string& common_name,
              int64_t not_before,
              int64_t not_after,
              dqvn_test::TestCertDigest digest =
                  dqvn_test::TestCertDigest::sha256)
    {
        return dqvn_test::make_test_certificate(
            ca_options_raw(nullptr,
                           common_name,
                           not_before,
                           not_after,
                           digest));
    }

    dqvn_test::TestCert
    make_ca(const dqvn_test::TestCert& issuer,
            const std::string& common_name,
            int64_t not_before,
            int64_t not_after,
            dqvn_test::TestCertDigest digest =
                dqvn_test::TestCertDigest::sha256)
    {
        return dqvn_test::make_test_certificate(
            ca_options_raw(&issuer,
                           common_name,
                           not_before,
                           not_after,
                           digest));
    }

    dqvn_test::TestCertOptions
    leaf_options(const dqvn_test::TestCert& issuer,
                 const std::string& callsign,
                 const std::string& qso_not_before,
                 const std::string& qso_not_after,
                 int64_t not_before,
                 int64_t not_after,
                 dqvn_test::TestCertDigest digest)
    {
        dqvn_test::TestCertOptions options;
        options.common_name = "Test Holder";
        options.subject_attributes = {
            {dqvn::lotw::kOidAroCallsign, callsign},
        };
        options.extensions = {
            {dqvn::lotw::kOidQsoNotBefore, false, qso_not_before},
            {dqvn::lotw::kOidQsoNotAfter, false, qso_not_after},
            {dqvn::lotw::kOidDxccEntity, false, "291"},
        };
        options.not_before = not_before;
        options.not_after = not_after;
        options.basic_constraints = "CA:FALSE";
        options.key_usage = "critical,digitalSignature";
        options.digest = digest;
        options.add_ski = true;
        options.add_aki = true;
        options.issuer_cert_pem = issuer.cert_pem;
        options.issuer_key_pem = issuer.key_pem;
        return options;
    }

    dqvn_test::TestCert
    make_leaf(const dqvn_test::TestCert& issuer,
              const std::string& callsign,
              const std::string& qso_not_before,
              const std::string& qso_not_after,
              int64_t not_before,
              int64_t not_after,
              dqvn_test::TestCertDigest digest =
                  dqvn_test::TestCertDigest::sha256)
    {
        return dqvn_test::make_test_certificate(
            leaf_options(issuer,
                         callsign,
                         qso_not_before,
                         qso_not_after,
                         not_before,
                         not_after,
                         digest));
    }

    X509Certificate
    parse(const dqvn_test::TestCert& cert)
    {
        return X509Certificate::load_pem(cert.cert_pem);
    }

    void
    build_standard_chain(dqvn_test::TestCert& root,
                         dqvn_test::TestCert& ca,
                         dqvn_test::TestCert& leaf)
    {
        // Root valid 2020-2030, CA valid 2021-2025, leaf valid 2022-2028.
        root = make_root("Logbook of the World Root CA",
                         k2020Jan,
                         k2030Jan);
        ca = make_ca(root,
                     "Logbook of the World Production CA",
                     k2021Jan,
                     k2025Jan);
        leaf = make_leaf(ca,
                         "K2CR/3",
                         "2023-01-20",
                         "2027-01-19",
                         k2022Jan,
                         k2028Jan);
    }

    LotwProfileExpectations
    standard_expectations()
    {
        LotwProfileExpectations expectations;
        expectations.claimed_callsign = "K2CR/3";
        expectations.qso_date = LotwDate{2024, 2, 1};
        expectations.dxcc_entity = 291;
        return expectations;
    }
}

class LotwTrustSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(LotwTrustSuite);
    CPPUNIT_TEST(testPinnedRootsAreOnly2015And2023);
    CPPUNIT_TEST(testPinnedRootsTimedAndHistorical);
    CPPUNIT_TEST(testReal2019ProductionCaUnder2015Root);
    CPPUNIT_TEST(testUnpinnedAndPre2015RootRejected);
    CPPUNIT_TEST(testSyntheticCurrentChainAndProfile);
    CPPUNIT_TEST(testQsoWindowBeforeCertificateValidity);
    CPPUNIT_TEST(testLeafOutlivesIssuer);
    CPPUNIT_TEST(testHistoricalModeRecordsExpiry);
    CPPUNIT_TEST(testDuplicateRootSubjectDnResolution);
    CPPUNIT_TEST(testLegacyCertificateSignaturesRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testPinnedRootsAreOnly2015And2023();
    void testPinnedRootsTimedAndHistorical();
    void testReal2019ProductionCaUnder2015Root();
    void testUnpinnedAndPre2015RootRejected();
    void testSyntheticCurrentChainAndProfile();
    void testQsoWindowBeforeCertificateValidity();
    void testLeafOutlivesIssuer();
    void testHistoricalModeRecordsExpiry();
    void testDuplicateRootSubjectDnResolution();
    void testLegacyCertificateSignaturesRejected();
};

CPPUNIT_TEST_SUITE_REGISTRATION(LotwTrustSuite);

void
LotwTrustSuite::testPinnedRootsAreOnly2015And2023()
{
    const std::vector<X509Certificate>& roots = pinned_lotw_roots();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), roots.size());
    CPPUNIT_ASSERT_EQUAL(std::string("83ff0d4bede0cb43"),
                         roots[0].serial_hex());
    CPPUNIT_ASSERT_EQUAL(std::string("b6dc0911164d9c51"),
                         roots[1].serial_hex());

    // Both roots share one Subject DN and differ only by key/signature/serial.
    CPPUNIT_ASSERT_EQUAL(roots[0].subject_name(), roots[1].subject_name());
    CPPUNIT_ASSERT(roots[0].is_self_signed());
    CPPUNIT_ASSERT(roots[1].is_self_signed());
    CPPUNIT_ASSERT(roots[0].verify_signed_by(roots[0]));
    CPPUNIT_ASSERT(roots[1].verify_signed_by(roots[1]));
    CPPUNIT_ASSERT(!roots[0].verify_signed_by(roots[1]));
    CPPUNIT_ASSERT(!roots[1].verify_signed_by(roots[0]));
    CPPUNIT_ASSERT(roots[0].fingerprint() != roots[1].fingerprint());
    CPPUNIT_ASSERT(certificate_ca_status(roots[0]) == CaStatus::ca);
    CPPUNIT_ASSERT(certificate_ca_status(roots[1]) == CaStatus::ca);

    // Neither pre-2015 root is pinned.
    CPPUNIT_ASSERT(roots[0].serial_hex() != "00");
    CPPUNIT_ASSERT(roots[0].serial_hex() != "9db7d4b48240c3f5");
    CPPUNIT_ASSERT(roots[0].serial_hex() != "e7b27ba978517c65");
    CPPUNIT_ASSERT(is_pinned_lotw_root(roots[0]));
    CPPUNIT_ASSERT(is_pinned_lotw_root(roots[1]));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2),
                         pinned_lotw_trust_store().anchor_count());
}

void
LotwTrustSuite::testPinnedRootsTimedAndHistorical()
{
    const std::vector<X509Certificate>& roots = pinned_lotw_roots();
    const X509Certificate& root2015 = roots[0];
    const X509Certificate& root2023 = roots[1];
    const TrustStore& store = pinned_lotw_trust_store();

    // 2015 root is valid at 2024-01-01 and expired at 2026-12-29.
    ChainVerifyResult result = store.verify(root2015, k2024Jan1);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(!result.expired);
    CPPUNIT_ASSERT(!result.not_yet_valid);
    CPPUNIT_ASSERT(result.valid_at_issuance);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), result.chain.size());

    result = store.verify(root2015, k2026Dec29);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::expired);
    CPPUNIT_ASSERT(result.expired);

    result = store.verify(root2015, k2015Jan);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::not_yet_valid);
    CPPUNIT_ASSERT(result.not_yet_valid);

    // Historical mode keeps the expired 2015 root usable structurally and
    // records the expiry outcome instead of rejecting the path.
    result = store.verify_historical(root2015, k2026Dec29);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(result.expired);
    CPPUNIT_ASSERT(!result.not_yet_valid);
    CPPUNIT_ASSERT(result.error == ChainError::none);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), result.validity.size());
    CPPUNIT_ASSERT(result.validity[0] == CertificateValidity::expired);
    CPPUNIT_ASSERT(result.valid_at_issuance);

    // 2023 root is current at 2026-12-29 and expires after 2033-06-25.
    result = store.verify(root2023, k2026Dec29);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(!result.expired);
    CPPUNIT_ASSERT(!result.not_yet_valid);

    result = store.verify(root2023, k2034Jan);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::expired);

    result = store.verify_historical(root2023, k2034Jan);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(result.expired);
}

void
LotwTrustSuite::testReal2019ProductionCaUnder2015Root()
{
    const X509Certificate ca =
        X509Certificate::load_pem(dqvn_test::lotw_ca_2019_789_pem);
    CPPUNIT_ASSERT_EQUAL(
        std::string("577d40a73374699002690b7b146076e8cbb9b789"),
        ca.serial_hex());
    CPPUNIT_ASSERT(certificate_ca_status(ca) == CaStatus::ca);

    const std::vector<X509Certificate>& roots = pinned_lotw_roots();
    const TrustStore& store = pinned_lotw_trust_store();

    // The CA is supplied as an untrusted certificate; the verifier resolves
    // the 2015 root among two anchors sharing the same Subject DN.
    ChainVerifyResult result = store.verify(ca, k2022Jun20);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(!result.expired);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), result.chain.size());
    CPPUNIT_ASSERT(result.chain[0].der() == ca.der());
    CPPUNIT_ASSERT(result.chain[1].der() == roots[0].der());
    CPPUNIT_ASSERT(result.chain[1].serial_hex() == roots[0].serial_hex());
    CPPUNIT_ASSERT(result.chain[1].der() != roots[1].der());

    // The 2019 CA expired 2023-06-19: timed validation rejects it in 2024.
    result = store.verify(ca, k2024Jan1);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::expired);
    CPPUNIT_ASSERT(result.expired);

    // Historical mode records the CA expiry rather than ignoring it silently.
    result = store.verify_historical(ca, k2024Jan1);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(result.expired);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), result.validity.size());
    CPPUNIT_ASSERT(result.validity[0] == CertificateValidity::expired);
    CPPUNIT_ASSERT(result.validity[1] == CertificateValidity::valid);
}

void
LotwTrustSuite::testUnpinnedAndPre2015RootRejected()
{
    const TrustStore& store = pinned_lotw_trust_store();

    // A generic self-signed root is not pinned.
    const dqvn_test::TestCert generic_root =
        make_root("Unrelated Self-Signed Root", k2020Jan, k2030Jan);
    const X509Certificate generic_root_cert = parse(generic_root);
    CPPUNIT_ASSERT(!is_pinned_lotw_root(generic_root_cert));
    ChainVerifyResult result = store.verify(generic_root_cert, k2024Jan1);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::untrusted_root);

    // A pre-2015 LoTW-shaped root with the same Subject DN as the pinned
    // roots is still not trusted: the pinned store has only 2015/2023.
    dqvn_test::TestCertOptions old_options =
        ca_options_raw(nullptr,
                       "Logbook of the World Root CA",
                       k2010Jan,
                       k2020Jan,
                       dqvn_test::TestCertDigest::sha256);
    old_options.serial = dqvn::Bytes::from_hex("e7b27ba978517c65");
    const dqvn_test::TestCert old_root =
        dqvn_test::make_test_certificate(old_options);
    const X509Certificate old_root_cert = parse(old_root);
    CPPUNIT_ASSERT(!is_pinned_lotw_root(old_root_cert));
    result = store.verify(old_root_cert, k2015Jan);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::untrusted_root);

    // A leaf signed by that old root is rejected even when the old root is
    // supplied alongside it, and the production policy reports it.
    const dqvn_test::TestCert old_leaf =
        make_leaf(old_root,
                  "W1AW",
                  "2012-01-01",
                  "2018-12-31",
                  k2012Jan,
                  k2019Jan);
    LotwProfileExpectations expectations;
    expectations.claimed_callsign = "W1AW";
    expectations.qso_date = LotwDate{2015, 6, 1};
    const LotwTrustResult policy_result =
        LotwTrustPolicy::pinned().verify_current(parse(old_leaf),
                                                 {old_root_cert},
                                                 k2015Jan,
                                                 expectations);
    CPPUNIT_ASSERT(!policy_result.verified);
    CPPUNIT_ASSERT(policy_result.chain.error == ChainError::untrusted_root);
    CPPUNIT_ASSERT(policy_result.profile.valid);
}

void
LotwTrustSuite::testSyntheticCurrentChainAndProfile()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_standard_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);

    const LotwTrustPolicy policy(
        std::vector<X509Certificate>{root_cert});
    const LotwProfileExpectations expectations = standard_expectations();

    LotwTrustResult result = policy.verify_current(leaf_cert,
                                                   {ca_cert},
                                                   k2024Jan1,
                                                   expectations);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(result.mode == LotwValidationMode::current);
    CPPUNIT_ASSERT(result.detail.empty());
    CPPUNIT_ASSERT(result.chain.verified);
    CPPUNIT_ASSERT(result.profile.valid);
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR/3"),
                         result.profile.profile.callsign);
    CPPUNIT_ASSERT(!result.expired);
    CPPUNIT_ASSERT(!result.not_yet_valid);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3),
                         result.chain.chain.size());

    // The supplied Production CA is required: without it the issuer is not
    // found even though the root anchor is present.
    result = policy.verify_current(leaf_cert, {}, k2024Jan1, expectations);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.chain.error == ChainError::issuer_not_found);

    LotwProfileExpectations wrong_call = expectations;
    wrong_call.claimed_callsign = "W1AW/4";
    result = policy.verify_current(leaf_cert,
                                   {ca_cert},
                                   k2024Jan1,
                                   wrong_call);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.chain.verified);
    CPPUNIT_ASSERT(!result.profile.valid);
    CPPUNIT_ASSERT(result.profile.error == LotwProfileError::callsign_mismatch);
    CPPUNIT_ASSERT(!result.detail.empty());

    LotwProfileExpectations wrong_dxcc = expectations;
    wrong_dxcc.dxcc_entity = 292;
    result = policy.verify_current(leaf_cert,
                                   {ca_cert},
                                   k2024Jan1,
                                   wrong_dxcc);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.profile.error == LotwProfileError::dxcc_mismatch);

    LotwProfileExpectations outside = expectations;
    outside.qso_date = LotwDate{2022, 1, 1};
    result = policy.verify_current(leaf_cert,
                                   {ca_cert},
                                   k2024Jan1,
                                   outside);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.profile.error
                   == LotwProfileError::qso_date_outside_window);
}

void
LotwTrustSuite::testQsoWindowBeforeCertificateValidity()
{
    // K2CR/3 shape: the QSO window opens 2023-01-20, before the leaf
    // (2024-01-22), CA (2023-06-29), and root (2023-06-28) notBefore dates.
    const dqvn_test::TestCert root =
        make_root("Logbook of the World Root CA",
                  k2023Jun28,
                  k2033Jun25);
    const dqvn_test::TestCert ca =
        make_ca(root,
                "Logbook of the World Production CA",
                k2023Jun29,
                k2027Jun29);
    const dqvn_test::TestCert leaf =
        make_leaf(ca,
                  "K2CR/3",
                  "2023-01-20",
                  "2027-01-19",
                  k2024Jan22,
                  k2027Jan21);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);

    const LotwTrustPolicy policy(
        std::vector<X509Certificate>{root_cert});
    LotwProfileExpectations expectations;
    expectations.claimed_callsign = "K2CR/3";
    expectations.qso_date = LotwDate{2023, 1, 20};
    expectations.dxcc_entity = 291;

    // Current validation at 2026-12-29: the QSO date predates the chain's
    // validity but eligibility is checked only against the QSO window.
    LotwTrustResult result = policy.verify_current(leaf_cert,
                                                   {ca_cert},
                                                   k2026Dec29,
                                                   expectations);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(!result.expired);
    CPPUNIT_ASSERT(!result.not_yet_valid);
    CPPUNIT_ASSERT(result.profile.valid);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3),
                         result.chain.chain.size());

    // Passing the QSO date as the X.509 validation time fails because the
    // chain did not exist yet; callers must supply the attestation/import time.
    result = policy.verify_current(leaf_cert,
                                   {ca_cert},
                                   k2023Jan20,
                                   expectations);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.chain.error == ChainError::not_yet_valid);
    CPPUNIT_ASSERT(result.chain.not_yet_valid);
    CPPUNIT_ASSERT(result.profile.valid);

    // Historical mode records not-yet-valid at 2023-02-01 without rejecting
    // the structurally valid chain or the QSO eligibility.
    result = policy.verify_historical(leaf_cert,
                                      {ca_cert},
                                      k2023Feb1,
                                      expectations);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(result.mode == LotwValidationMode::historical);
    CPPUNIT_ASSERT(result.chain.verified);
    CPPUNIT_ASSERT(result.chain.not_yet_valid);
    CPPUNIT_ASSERT(!result.chain.expired);
    CPPUNIT_ASSERT(result.profile.valid);
    CPPUNIT_ASSERT(result.valid_at_issuance);
    CPPUNIT_ASSERT(result.detail.empty());
}

void
LotwTrustSuite::testLeafOutlivesIssuer()
{
    // N2J shape: leaf notAfter 2024-08-31 outlives its issuing CA, which
    // expired 2023-06-19.
    const dqvn_test::TestCert root =
        make_root("Logbook of the World Root CA",
                  k2020Jan,
                  k2030Jan);
    const dqvn_test::TestCert ca =
        make_ca(root,
                "Logbook of the World Production CA",
                k2020Jan,
                k2023Jun19);
    const dqvn_test::TestCert leaf =
        make_leaf(ca,
                  "N2J",
                  "2021-09-17",
                  "2021-09-20",
                  k2021Sep1,
                  k2024Aug31);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);

    const LotwTrustPolicy policy(
        std::vector<X509Certificate>{root_cert});
    LotwProfileExpectations expectations;
    expectations.claimed_callsign = "N2J";
    expectations.qso_date = LotwDate{2021, 9, 18};
    expectations.dxcc_entity = 291;

    // At 2022-01-01 the whole path is valid and the QSO is inside its window.
    LotwTrustResult result = policy.verify_current(leaf_cert,
                                                   {ca_cert},
                                                   k2022Jan,
                                                   expectations);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(!result.expired);
    CPPUNIT_ASSERT(result.profile.valid);
    CPPUNIT_ASSERT(result.valid_at_issuance);

    // At 2024-01-01 the leaf's own dates still pass but the issuer expired.
    result = policy.verify_current(leaf_cert,
                                   {ca_cert},
                                   k2024Jan1,
                                   expectations);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.chain.error == ChainError::expired);
    CPPUNIT_ASSERT(result.chain.expired);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3),
                         result.chain.chain.size());
    CPPUNIT_ASSERT(result.chain.validity[0] == CertificateValidity::valid);
    CPPUNIT_ASSERT(result.chain.validity[1] == CertificateValidity::expired);
    CPPUNIT_ASSERT(result.profile.valid);

    // Historical mode verifies structurally and records the expired issuer.
    result = policy.verify_historical(leaf_cert,
                                      {ca_cert},
                                      k2024Jan1,
                                      expectations);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(result.chain.verified);
    CPPUNIT_ASSERT(result.chain.expired);
    CPPUNIT_ASSERT(!result.chain.not_yet_valid);
    CPPUNIT_ASSERT(result.profile.valid);
    CPPUNIT_ASSERT(result.valid_at_issuance);
    CPPUNIT_ASSERT(result.detail.empty());
}

void
LotwTrustSuite::testHistoricalModeRecordsExpiry()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_standard_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);

    const LotwTrustPolicy policy(
        std::vector<X509Certificate>{root_cert});
    const LotwProfileExpectations expectations = standard_expectations();

    // By 2034 every certificate in the standard chain has expired.  Current
    // validation rejects; historical mode verifies structure and records the
    // expiry of every certificate.
    LotwTrustResult result = policy.verify_current(leaf_cert,
                                                   {ca_cert},
                                                   k2034Jan,
                                                   expectations);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.chain.error == ChainError::expired);
    CPPUNIT_ASSERT(result.chain.expired);

    result = policy.verify_historical(leaf_cert,
                                      {ca_cert},
                                      k2034Jan,
                                      expectations);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(result.chain.verified);
    CPPUNIT_ASSERT(result.expired);
    CPPUNIT_ASSERT(!result.not_yet_valid);
    CPPUNIT_ASSERT(result.profile.valid);
    CPPUNIT_ASSERT(result.valid_at_issuance);
    CPPUNIT_ASSERT(result.detail.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3),
                         result.chain.validity.size());
    for (const CertificateValidity validity : result.chain.validity) {
        CPPUNIT_ASSERT(validity == CertificateValidity::expired);
    }
}

void
LotwTrustSuite::testDuplicateRootSubjectDnResolution()
{
    // Two roots with identical Subject DN and serial but different keys: the
    // issuer must be resolved by AKI/SKI and signature.
    const dqvn_test::TestCert root_a =
        make_root("Logbook of the World Root CA", k2020Jan, k2030Jan);
    const dqvn_test::TestCert root_b =
        make_root("Logbook of the World Root CA", k2020Jan, k2030Jan);
    const X509Certificate root_a_cert = parse(root_a);
    const X509Certificate root_b_cert = parse(root_b);
    CPPUNIT_ASSERT_EQUAL(root_a_cert.subject_name(),
                         root_b_cert.subject_name());
    CPPUNIT_ASSERT(root_a_cert.der() != root_b_cert.der());

    const dqvn_test::TestCert ca =
        make_ca(root_b,
                "Logbook of the World Production CA",
                k2021Jan,
                k2025Jan);
    const dqvn_test::TestCert leaf =
        make_leaf(ca,
                  "K2CR/3",
                  "2023-01-20",
                  "2027-01-19",
                  k2022Jan,
                  k2028Jan);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);

    const LotwTrustPolicy policy(
        std::vector<X509Certificate>{root_a_cert, root_b_cert});
    const LotwTrustResult result = policy.verify_current(
        leaf_cert,
        {ca_cert},
        k2024Jan1,
        standard_expectations());
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(3),
                         result.chain.chain.size());
    CPPUNIT_ASSERT(result.chain.chain.back().der() == root_b_cert.der());
    CPPUNIT_ASSERT(result.chain.chain.back().der() != root_a_cert.der());
}

void
LotwTrustSuite::testLegacyCertificateSignaturesRejected()
{
    // SHA-1-signed root certificate chain is rejected as unsupported.
    {
        const dqvn_test::TestCert root =
            make_root("SHA1 Root",
                      k2020Jan,
                      k2030Jan,
                      dqvn_test::TestCertDigest::sha1);
        const dqvn_test::TestCert ca =
            make_ca(root,
                    "Logbook of the World Production CA",
                    k2021Jan,
                    k2025Jan);
        const dqvn_test::TestCert leaf =
            make_leaf(ca,
                      "K2CR/3",
                      "2023-01-20",
                      "2027-01-19",
                      k2022Jan,
                      k2028Jan);
        const X509Certificate root_cert = parse(root);
        const X509Certificate ca_cert = parse(ca);
        const X509Certificate leaf_cert = parse(leaf);
        const LotwTrustPolicy policy(
            std::vector<X509Certificate>{root_cert});
        const LotwTrustResult result = policy.verify_current(
            leaf_cert,
            {ca_cert},
            k2024Jan1,
            standard_expectations());
        CPPUNIT_ASSERT(!result.verified);
        CPPUNIT_ASSERT(result.chain.error
                       == ChainError::unsupported_signature_algorithm);
        CPPUNIT_ASSERT(result.profile.valid);
    }

    // MD5-signed leaf certificate is rejected as unsupported.
    {
        const dqvn_test::TestCert root =
            make_root("MD5 Leaf Root", k2020Jan, k2030Jan);
        const dqvn_test::TestCert ca =
            make_ca(root,
                    "Logbook of the World Production CA",
                    k2021Jan,
                    k2025Jan);
        const dqvn_test::TestCert leaf =
            make_leaf(ca,
                      "K2CR/3",
                      "2023-01-20",
                      "2027-01-19",
                      k2022Jan,
                      k2028Jan,
                      dqvn_test::TestCertDigest::md5);
        const X509Certificate root_cert = parse(root);
        const X509Certificate ca_cert = parse(ca);
        const X509Certificate leaf_cert = parse(leaf);
        const LotwTrustPolicy policy(
            std::vector<X509Certificate>{root_cert});
        const LotwTrustResult result = policy.verify_current(
            leaf_cert,
            {ca_cert},
            k2024Jan1,
            standard_expectations());
        CPPUNIT_ASSERT(!result.verified);
        CPPUNIT_ASSERT(result.chain.error
                       == ChainError::unsupported_signature_algorithm);
        CPPUNIT_ASSERT(result.profile.valid);
    }
}