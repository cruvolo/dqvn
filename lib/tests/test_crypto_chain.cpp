// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::crypto::TrustStore and chain verification: timed
// validation, historical/structural mode with issuance validity and expiry
// recording, AKI/signature issuer resolution, duplicate Subject DN handling,
// constraints, malformed chains, and legacy signature algorithm rejection.
// All certificates are generated in memory through the test support helpers.

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include "Bytes.h"
#include "crypto/CertificateChain.h"
#include "crypto/X509Certificate.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

using dqvn::crypto::CertificateValidity;
using dqvn::crypto::ChainError;
using dqvn::crypto::ChainVerifyResult;
using dqvn::crypto::TrustStore;
using dqvn::crypto::X509Certificate;

namespace
{
    constexpr int64_t k2020Jan = 1577836800;    // 2020-01-01T00:00:00Z
    constexpr int64_t k2021Jan = 1609459200;    // 2021-01-01T00:00:00Z
    constexpr int64_t k2022Jan = 1640995200;    // 2022-01-01T00:00:00Z
    constexpr int64_t k2023Jan = 1672531200;    // 2023-01-01T00:00:00Z
    constexpr int64_t k2024Jan = 1704067200;    // 2024-01-01T00:00:00Z
    constexpr int64_t k2025Jan = 1735689600;    // 2025-01-01T00:00:00Z
    constexpr int64_t k2026Jan = 1767225600;    // 2026-01-01T00:00:00Z
    constexpr int64_t k2027Jan = 1798761600;    // 2027-01-01T00:00:00Z
    constexpr int64_t k2028Jan = 1830297600;    // 2028-01-01T00:00:00Z
    constexpr int64_t k2030Jan = 1893456000;    // 2030-01-01T00:00:00Z
    constexpr int64_t k2031Jan = 1924992000;    // 2031-01-01T00:00:00Z
    constexpr int64_t k2035Jan = 2051222400;    // 2035-01-01T00:00:00Z

    // Default chain: root valid 2020-2030, CA valid 2021-2025, leaf valid
    // 2022-2028.  The leaf outlives its issuing CA, while the whole chain was
    // valid at the leaf's notBefore (2022-01-01).
    constexpr int64_t kRootNotBefore = k2020Jan;
    constexpr int64_t kRootNotAfter = k2030Jan;
    constexpr int64_t kCaNotBefore = k2021Jan;
    constexpr int64_t kCaNotAfter = k2025Jan;
    constexpr int64_t kLeafNotBefore = k2022Jan;
    constexpr int64_t kLeafNotAfter = k2028Jan;

    dqvn_test::TestCertOptions
    make_ca_options(const dqvn_test::TestCert* issuer,
                    const std::string& common_name,
                    int64_t not_before,
                    int64_t not_after,
                    const std::string& basic_constraints,
                    const std::string& key_usage,
                    dqvn_test::TestCertDigest digest)
    {
        dqvn_test::TestCertOptions options;
        options.common_name = common_name;
        options.not_before = not_before;
        options.not_after = not_after;
        options.basic_constraints = basic_constraints;
        options.key_usage = key_usage;
        options.add_ski = true;
        options.add_aki = true;
        options.digest = digest;
        if (issuer != nullptr) {
            options.issuer_cert_pem = issuer->cert_pem;
            options.issuer_key_pem = issuer->key_pem;
        }
        return options;
    }

    dqvn_test::TestCert
    make_ca(const dqvn_test::TestCert* issuer,
            const std::string& common_name,
            int64_t not_before,
            int64_t not_after,
            const std::string& basic_constraints = "critical,CA:TRUE",
            const std::string& key_usage = "",
            dqvn_test::TestCertDigest digest = dqvn_test::TestCertDigest::sha256)
    {
        return dqvn_test::make_test_certificate(
            make_ca_options(issuer,
                            common_name,
                            not_before,
                            not_after,
                            basic_constraints,
                            key_usage,
                            digest));
    }

    dqvn_test::TestCertOptions
    make_leaf_options(const dqvn_test::TestCert& issuer,
                      const std::string& common_name,
                      int64_t not_before,
                      int64_t not_after,
                      const std::string& basic_constraints,
                      const std::string& key_usage,
                      dqvn_test::TestCertDigest digest)
    {
        dqvn_test::TestCertOptions options;
        options.common_name = common_name;
        options.not_before = not_before;
        options.not_after = not_after;
        options.basic_constraints = basic_constraints;
        options.key_usage = key_usage;
        options.add_ski = true;
        options.add_aki = true;
        options.digest = digest;
        options.issuer_cert_pem = issuer.cert_pem;
        options.issuer_key_pem = issuer.key_pem;
        return options;
    }

    dqvn_test::TestCert
    make_leaf(const dqvn_test::TestCert& issuer,
              const std::string& common_name,
              int64_t not_before,
              int64_t not_after,
              const std::string& basic_constraints = "CA:FALSE",
              const std::string& key_usage = "critical,digitalSignature",
              dqvn_test::TestCertDigest digest = dqvn_test::TestCertDigest::sha256)
    {
        return dqvn_test::make_test_certificate(
            make_leaf_options(issuer,
                              common_name,
                              not_before,
                              not_after,
                              basic_constraints,
                              key_usage,
                              digest));
    }

    void
    build_default_chain(dqvn_test::TestCert& root,
                        dqvn_test::TestCert& ca,
                        dqvn_test::TestCert& leaf)
    {
        root = make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
        ca = make_ca(&root, "Test Production CA", kCaNotBefore, kCaNotAfter);
        leaf = make_leaf(ca, "Test Leaf", kLeafNotBefore, kLeafNotAfter);
    }

    X509Certificate
    parse(const dqvn_test::TestCert& cert)
    {
        return X509Certificate::load_pem(cert.cert_pem);
    }

    std::string
    der_hex(const X509Certificate& cert)
    {
        return dqvn::Bytes::to_hex(cert.der());
    }

    std::vector<X509Certificate>
    intermediates(const X509Certificate& cert)
    {
        return std::vector<X509Certificate>{cert};
    }

    TrustStore
    store_with(const X509Certificate& anchor)
    {
        TrustStore store;
        store.add_anchor(anchor);
        return store;
    }
}

class CertificateChainSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(CertificateChainSuite);
    CPPUNIT_TEST(testValidChainAtValidationTime);
    CPPUNIT_TEST(testPinnedRootVerifiedAsLeaf);
    CPPUNIT_TEST(testPinnedIntermediateAnchor);
    CPPUNIT_TEST(testEmptyTrustStoreRejects);
    CPPUNIT_TEST(testAnchorDeduplication);
    CPPUNIT_TEST(testMissingIntermediateFails);
    CPPUNIT_TEST(testExpiryAtValidationTime);
    CPPUNIT_TEST(testLeafOutlivingIssuerHistorical);
    CPPUNIT_TEST(testOverlapWithoutValidAtIssuance);
    CPPUNIT_TEST(testChainNotValidAtIssuance);
    CPPUNIT_TEST(testWrongAuthorityKeyId);
    CPPUNIT_TEST(testWrongSignature);
    CPPUNIT_TEST(testUnpinnedRootRejected);
    CPPUNIT_TEST(testDuplicateSubjectDnCAs);
    CPPUNIT_TEST(testDuplicateSubjectDnRoots);
    CPPUNIT_TEST(testNotACaIssuerRejected);
    CPPUNIT_TEST(testKeyUsagePolicy);
    CPPUNIT_TEST(testPathLengthConstraint);
    CPPUNIT_TEST(testMalformedExtensionsRejected);
    CPPUNIT_TEST(testLegacySignatureAlgorithmsRejected);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidChainAtValidationTime();
    void testPinnedRootVerifiedAsLeaf();
    void testPinnedIntermediateAnchor();
    void testEmptyTrustStoreRejects();
    void testAnchorDeduplication();
    void testMissingIntermediateFails();
    void testExpiryAtValidationTime();
    void testLeafOutlivingIssuerHistorical();
    void testOverlapWithoutValidAtIssuance();
    void testChainNotValidAtIssuance();
    void testWrongAuthorityKeyId();
    void testWrongSignature();
    void testUnpinnedRootRejected();
    void testDuplicateSubjectDnCAs();
    void testDuplicateSubjectDnRoots();
    void testNotACaIssuerRejected();
    void testKeyUsagePolicy();
    void testPathLengthConstraint();
    void testMalformedExtensionsRejected();
    void testLegacySignatureAlgorithmsRejected();
};

CPPUNIT_TEST_SUITE_REGISTRATION(CertificateChainSuite);

void
CertificateChainSuite::testValidChainAtValidationTime()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);

    const TrustStore store = store_with(root_cert);
    const ChainVerifyResult result =
        store.verify(leaf_cert, intermediates(ca_cert), k2023Jan);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::none);
    CPPUNIT_ASSERT(result.detail.empty());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), result.chain.size());
    CPPUNIT_ASSERT_EQUAL(der_hex(leaf_cert), der_hex(result.chain[0]));
    CPPUNIT_ASSERT_EQUAL(der_hex(ca_cert), der_hex(result.chain[1]));
    CPPUNIT_ASSERT_EQUAL(der_hex(root_cert), der_hex(result.chain[2]));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), result.validity.size());
    CPPUNIT_ASSERT(result.validity[0] == CertificateValidity::valid);
    CPPUNIT_ASSERT(result.validity[1] == CertificateValidity::valid);
    CPPUNIT_ASSERT(result.validity[2] == CertificateValidity::valid);
    CPPUNIT_ASSERT(!result.expired);
    CPPUNIT_ASSERT(!result.not_yet_valid);
    CPPUNIT_ASSERT_EQUAL(kLeafNotBefore, result.common_not_before);
    CPPUNIT_ASSERT_EQUAL(kCaNotAfter, result.common_not_after);
    CPPUNIT_ASSERT(result.validity_overlap);
    CPPUNIT_ASSERT(result.valid_at_issuance);

    // Without the supplied CA the chain cannot be built.
    const ChainVerifyResult missing = store.verify(leaf_cert, k2023Jan);
    CPPUNIT_ASSERT(!missing.verified);
    CPPUNIT_ASSERT(missing.error == ChainError::issuer_not_found);
    CPPUNIT_ASSERT(!missing.detail.empty());
}

void
CertificateChainSuite::testPinnedRootVerifiedAsLeaf()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);

    const TrustStore store = store_with(root_cert);
    const ChainVerifyResult result = store.verify(root_cert, k2023Jan);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::none);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), result.chain.size());
    CPPUNIT_ASSERT_EQUAL(der_hex(root_cert), der_hex(result.chain[0]));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), result.validity.size());
    CPPUNIT_ASSERT(result.validity[0] == CertificateValidity::valid);
    CPPUNIT_ASSERT(result.valid_at_issuance);
    CPPUNIT_ASSERT(result.validity_overlap);

    // An empty store must reject the same self-signed root as unpinned.
    const TrustStore empty;
    const ChainVerifyResult unpinned = empty.verify(root_cert, k2023Jan);
    CPPUNIT_ASSERT(!unpinned.verified);
    CPPUNIT_ASSERT(unpinned.error == ChainError::untrusted_root);

    // Timed mode rejects an expired root; historical mode records expiry.
    const ChainVerifyResult expired_now = store.verify(root_cert, k2031Jan);
    CPPUNIT_ASSERT(!expired_now.verified);
    CPPUNIT_ASSERT(expired_now.error == ChainError::expired);
    CPPUNIT_ASSERT(expired_now.expired);

    const ChainVerifyResult historical =
        store.verify_historical(root_cert, k2031Jan);
    CPPUNIT_ASSERT(historical.verified);
    CPPUNIT_ASSERT(historical.error == ChainError::none);
    CPPUNIT_ASSERT(historical.expired);
    CPPUNIT_ASSERT(historical.valid_at_issuance);
}

void
CertificateChainSuite::testPinnedIntermediateAnchor()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);

    // Pinning the intermediate CA as an explicit trust anchor terminates the
    // chain there; the root is not needed.
    const TrustStore store = store_with(ca_cert);
    const ChainVerifyResult result = store.verify(leaf_cert, k2023Jan);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), result.chain.size());
    CPPUNIT_ASSERT_EQUAL(der_hex(leaf_cert), der_hex(result.chain[0]));
    CPPUNIT_ASSERT_EQUAL(der_hex(ca_cert), der_hex(result.chain[1]));
    CPPUNIT_ASSERT(result.valid_at_issuance);
}

void
CertificateChainSuite::testEmptyTrustStoreRejects()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);

    const TrustStore empty;
    const ChainVerifyResult no_root =
        empty.verify(leaf_cert, intermediates(ca_cert), k2023Jan);
    CPPUNIT_ASSERT(!no_root.verified);
    CPPUNIT_ASSERT(no_root.error == ChainError::issuer_not_found);

    // Supplying the root as an untrusted intermediate still does not pin it.
    std::vector<X509Certificate> chain_input;
    chain_input.push_back(ca_cert);
    chain_input.push_back(root_cert);
    const ChainVerifyResult untrusted =
        empty.verify(leaf_cert, chain_input, k2023Jan);
    CPPUNIT_ASSERT(!untrusted.verified);
    CPPUNIT_ASSERT(untrusted.error == ChainError::untrusted_root);
}

void
CertificateChainSuite::testAnchorDeduplication()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);

    dqvn_test::TestCert other_root =
        make_ca(nullptr, "Other Root", kRootNotBefore, kRootNotAfter);
    const X509Certificate other_cert = parse(other_root);

    TrustStore store;
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(0), store.anchor_count());
    store.add_anchor(root_cert);
    store.add_anchor(root_cert);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), store.anchor_count());
    store.add_anchor(other_cert);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), store.anchor_count());
    CPPUNIT_ASSERT(store.is_anchor(root_cert));
    CPPUNIT_ASSERT(store.is_anchor(other_cert));
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), store.anchors().size());
    CPPUNIT_ASSERT_EQUAL(der_hex(root_cert), der_hex(store.anchors()[0]));
    CPPUNIT_ASSERT_EQUAL(der_hex(other_cert), der_hex(store.anchors()[1]));
}

void
CertificateChainSuite::testMissingIntermediateFails()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);
    const X509Certificate leaf_cert = parse(leaf);

    const TrustStore store = store_with(root_cert);
    const ChainVerifyResult result = store.verify(leaf_cert, k2023Jan);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::issuer_not_found);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), result.chain.size());
    CPPUNIT_ASSERT_EQUAL(der_hex(leaf_cert), der_hex(result.chain[0]));
}

void
CertificateChainSuite::testExpiryAtValidationTime()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);
    const TrustStore store = store_with(root_cert);
    const std::vector<X509Certificate> ca_list = intermediates(ca_cert);

    // Validity bounds are inclusive at both ends.
    const ChainVerifyResult at_leaf_start =
        store.verify(leaf_cert, ca_list, kLeafNotBefore);
    CPPUNIT_ASSERT(at_leaf_start.verified);
    const ChainVerifyResult at_ca_end =
        store.verify(leaf_cert, ca_list, kCaNotAfter);
    CPPUNIT_ASSERT(at_ca_end.verified);

    // One second before leaf notBefore: leaf is not yet valid.
    const ChainVerifyResult too_early =
        store.verify(leaf_cert, ca_list, kLeafNotBefore - 1);
    CPPUNIT_ASSERT(!too_early.verified);
    CPPUNIT_ASSERT(too_early.error == ChainError::not_yet_valid);
    CPPUNIT_ASSERT(too_early.not_yet_valid);
    CPPUNIT_ASSERT(!too_early.expired);
    CPPUNIT_ASSERT(too_early.validity[0] == CertificateValidity::not_yet_valid);

    // One second after CA notAfter: the issuer is expired while leaf and root
    // are still valid.
    const ChainVerifyResult ca_expired =
        store.verify(leaf_cert, ca_list, kCaNotAfter + 1);
    CPPUNIT_ASSERT(!ca_expired.verified);
    CPPUNIT_ASSERT(ca_expired.error == ChainError::expired);
    CPPUNIT_ASSERT(ca_expired.expired);
    CPPUNIT_ASSERT(ca_expired.validity[0] == CertificateValidity::valid);
    CPPUNIT_ASSERT(ca_expired.validity[1] == CertificateValidity::expired);
    CPPUNIT_ASSERT(ca_expired.validity[2] == CertificateValidity::valid);

    // A root that expires before the leaf/CA must also be rejected.
    dqvn_test::TestCert short_root =
        make_ca(nullptr, "Short Root", kRootNotBefore, k2024Jan);
    dqvn_test::TestCert long_ca =
        make_ca(&short_root, "Long CA", kCaNotBefore, k2026Jan);
    dqvn_test::TestCert long_leaf =
        make_leaf(long_ca, "Long Leaf", kLeafNotBefore, kLeafNotAfter);
    const X509Certificate short_root_cert = parse(short_root);
    const X509Certificate long_ca_cert = parse(long_ca);
    const X509Certificate long_leaf_cert = parse(long_leaf);
    const TrustStore short_store = store_with(short_root_cert);
    const ChainVerifyResult root_expired =
        short_store.verify(long_leaf_cert, intermediates(long_ca_cert), k2025Jan);
    CPPUNIT_ASSERT(!root_expired.verified);
    CPPUNIT_ASSERT(root_expired.error == ChainError::expired);
    CPPUNIT_ASSERT(root_expired.validity[0] == CertificateValidity::valid);
    CPPUNIT_ASSERT(root_expired.validity[1] == CertificateValidity::valid);
    CPPUNIT_ASSERT(root_expired.validity[2] == CertificateValidity::expired);
}

void
CertificateChainSuite::testLeafOutlivingIssuerHistorical()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);
    const TrustStore store = store_with(root_cert);
    const std::vector<X509Certificate> ca_list = intermediates(ca_cert);

    // After the CA expired (2026) but while leaf and root are valid, timed
    // validation rejects the path.
    const ChainVerifyResult timed =
        store.verify(leaf_cert, ca_list, k2026Jan);
    CPPUNIT_ASSERT(!timed.verified);
    CPPUNIT_ASSERT(timed.error == ChainError::expired);

    // Validating at the leaf's issuance time still succeeds in timed mode.
    const ChainVerifyResult at_issuance =
        store.verify(leaf_cert, ca_list, kLeafNotBefore);
    CPPUNIT_ASSERT(at_issuance.verified);

    // Historical mode verifies the chain structurally and records that it was
    // valid at issuance, even though the CA is now expired.
    const ChainVerifyResult historical =
        store.verify_historical(leaf_cert, ca_list, k2026Jan);
    CPPUNIT_ASSERT(historical.verified);
    CPPUNIT_ASSERT(historical.error == ChainError::none);
    CPPUNIT_ASSERT(historical.expired);
    CPPUNIT_ASSERT(!historical.not_yet_valid);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), historical.validity.size());
    CPPUNIT_ASSERT(historical.validity[0] == CertificateValidity::valid);
    CPPUNIT_ASSERT(historical.validity[1] == CertificateValidity::expired);
    CPPUNIT_ASSERT(historical.validity[2] == CertificateValidity::valid);
    CPPUNIT_ASSERT_EQUAL(kLeafNotBefore, historical.common_not_before);
    CPPUNIT_ASSERT_EQUAL(kCaNotAfter, historical.common_not_after);
    CPPUNIT_ASSERT(historical.validity_overlap);
    CPPUNIT_ASSERT(historical.valid_at_issuance);

    // During the common validity window nothing is expired.
    const ChainVerifyResult during =
        store.verify_historical(leaf_cert, ca_list, k2023Jan);
    CPPUNIT_ASSERT(during.verified);
    CPPUNIT_ASSERT(!during.expired);
    CPPUNIT_ASSERT(during.valid_at_issuance);

    // After every certificate has expired historical mode still verifies the
    // structure and records valid_at_issuance.
    const ChainVerifyResult all_expired =
        store.verify_historical(leaf_cert, ca_list, k2035Jan);
    CPPUNIT_ASSERT(all_expired.verified);
    CPPUNIT_ASSERT(all_expired.expired);
    CPPUNIT_ASSERT(all_expired.validity[0] == CertificateValidity::expired);
    CPPUNIT_ASSERT(all_expired.validity[1] == CertificateValidity::expired);
    CPPUNIT_ASSERT(all_expired.validity[2] == CertificateValidity::expired);
    CPPUNIT_ASSERT(all_expired.valid_at_issuance);
}

void
CertificateChainSuite::testOverlapWithoutValidAtIssuance()
{
    dqvn_test::TestCert root =
        make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
    dqvn_test::TestCert ca =
        make_ca(&root, "Test Production CA", kCaNotBefore, kCaNotAfter);

    // Leaf notBefore predates the CA: the chain is valid in 2021-2024 but not
    // at the leaf's asserted issuance time (2020).
    dqvn_test::TestCert leaf =
        make_leaf(ca, "Backdated Leaf", k2020Jan, k2024Jan);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);
    const TrustStore store = store_with(root_cert);
    const std::vector<X509Certificate> ca_list = intermediates(ca_cert);

    const ChainVerifyResult historical =
        store.verify_historical(leaf_cert, ca_list, k2022Jan);
    CPPUNIT_ASSERT(historical.verified);
    CPPUNIT_ASSERT(!historical.expired);
    CPPUNIT_ASSERT(!historical.valid_at_issuance);
    CPPUNIT_ASSERT(historical.validity_overlap);
    CPPUNIT_ASSERT_EQUAL(kCaNotBefore, historical.common_not_before);
    CPPUNIT_ASSERT_EQUAL(k2024Jan, historical.common_not_after);

    // Timed validation at leaf.notBefore sees the CA is not yet valid.
    const ChainVerifyResult timed =
        store.verify(leaf_cert, ca_list, leaf_cert.not_before());
    CPPUNIT_ASSERT(!timed.verified);
    CPPUNIT_ASSERT(timed.error == ChainError::not_yet_valid);
    CPPUNIT_ASSERT(timed.validity[0] == CertificateValidity::valid);
    CPPUNIT_ASSERT(timed.validity[1] == CertificateValidity::not_yet_valid);
}

void
CertificateChainSuite::testChainNotValidAtIssuance()
{
    dqvn_test::TestCert root =
        make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
    dqvn_test::TestCert ca =
        make_ca(&root, "Test Production CA", kCaNotBefore, kCaNotAfter);

    // Leaf issued after its CA expired: the common validity window is empty.
    dqvn_test::TestCert leaf =
        make_leaf(ca, "Late Leaf", k2026Jan, k2028Jan);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);
    const TrustStore store = store_with(root_cert);
    const std::vector<X509Certificate> ca_list = intermediates(ca_cert);

    const ChainVerifyResult historical =
        store.verify_historical(leaf_cert, ca_list, k2027Jan);
    CPPUNIT_ASSERT(historical.verified);
    CPPUNIT_ASSERT(historical.expired);
    CPPUNIT_ASSERT(!historical.valid_at_issuance);
    CPPUNIT_ASSERT(!historical.validity_overlap);
    CPPUNIT_ASSERT_EQUAL(k2026Jan, historical.common_not_before);
    CPPUNIT_ASSERT_EQUAL(kCaNotAfter, historical.common_not_after);

    const ChainVerifyResult timed =
        store.verify(leaf_cert, ca_list, leaf_cert.not_before());
    CPPUNIT_ASSERT(!timed.verified);
    CPPUNIT_ASSERT(timed.error == ChainError::expired);
}

void
CertificateChainSuite::testWrongAuthorityKeyId()
{
    dqvn_test::TestCert root =
        make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
    dqvn_test::TestCert ca =
        make_ca(&root, "Test Production CA", kCaNotBefore, kCaNotAfter);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);

    dqvn_test::TestCertOptions options =
        make_leaf_options(ca,
                          "Wrong AKI Leaf",
                          kLeafNotBefore,
                          kLeafNotAfter,
                          "CA:FALSE",
                          "critical,digitalSignature",
                          dqvn_test::TestCertDigest::sha256);
    options.aki_keyid_override.assign(20, 0xab);
    dqvn_test::TestCert leaf = dqvn_test::make_test_certificate(options);
    const X509Certificate leaf_cert = parse(leaf);

    const TrustStore store = store_with(root_cert);
    const ChainVerifyResult result =
        store.verify(leaf_cert, intermediates(ca_cert), k2023Jan);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::authority_key_id_mismatch);
    CPPUNIT_ASSERT(!result.detail.empty());
}

void
CertificateChainSuite::testWrongSignature()
{
    dqvn_test::TestCert root =
        make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
    dqvn_test::TestCert ca =
        make_ca(&root, "Test Production CA", kCaNotBefore, kCaNotAfter);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const TrustStore store = store_with(root_cert);
    const std::vector<X509Certificate> ca_list = intermediates(ca_cert);

    // The leaf names the CA as issuer (and carries the CA's AKI), but is
    // signed by an unrelated key.
    dqvn_test::TestCert unrelated =
        make_ca(nullptr, "Unrelated Key", kRootNotBefore, kRootNotAfter);
    dqvn_test::TestCertOptions options =
        make_leaf_options(ca,
                          "Badly Signed Leaf",
                          kLeafNotBefore,
                          kLeafNotAfter,
                          "CA:FALSE",
                          "critical,digitalSignature",
                          dqvn_test::TestCertDigest::sha256);
    options.issuer_key_pem = unrelated.key_pem;
    dqvn_test::TestCert leaf = dqvn_test::make_test_certificate(options);
    const X509Certificate leaf_cert = parse(leaf);

    const ChainVerifyResult result =
        store.verify(leaf_cert, ca_list, k2023Jan);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::signature_invalid);

    // A tampered leaf DER also fails signature verification.
    dqvn_test::TestCert good_leaf =
        make_leaf(ca, "Tampered Leaf", kLeafNotBefore, kLeafNotAfter);
    std::vector<uint8_t> tampered = good_leaf.cert_der;
    CPPUNIT_ASSERT(!tampered.empty());
    tampered.back() ^= 0x01;
    const X509Certificate tampered_cert =
        X509Certificate::from_der(tampered);
    const ChainVerifyResult tampered_result =
        store.verify(tampered_cert, ca_list, k2023Jan);
    CPPUNIT_ASSERT(!tampered_result.verified);
    CPPUNIT_ASSERT(tampered_result.error == ChainError::signature_invalid);
}

void
CertificateChainSuite::testUnpinnedRootRejected()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);

    // Passing the unpinned root as an untrusted intermediate does not make it
    // trusted.
    std::vector<X509Certificate> chain_input;
    chain_input.push_back(ca_cert);
    chain_input.push_back(root_cert);
    const TrustStore empty;
    const ChainVerifyResult untrusted =
        empty.verify(leaf_cert, chain_input, k2023Jan);
    CPPUNIT_ASSERT(!untrusted.verified);
    CPPUNIT_ASSERT(untrusted.error == ChainError::untrusted_root);

    // A different pinned root with the same Subject DN and validity still
    // rejects the chain (its key/AKI does not match).
    dqvn_test::TestCert other_root =
        make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
    const X509Certificate other_cert = parse(other_root);
    const TrustStore other_store = store_with(other_cert);
    const ChainVerifyResult wrong_root =
        other_store.verify(leaf_cert, intermediates(ca_cert), k2023Jan);
    CPPUNIT_ASSERT(!wrong_root.verified);
    CPPUNIT_ASSERT(wrong_root.error == ChainError::authority_key_id_mismatch);
}

void
CertificateChainSuite::testDuplicateSubjectDnCAs()
{
    dqvn_test::TestCert root =
        make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
    dqvn_test::TestCert ca1 =
        make_ca(&root, "Duplicate CA", kCaNotBefore, kCaNotAfter);
    dqvn_test::TestCert ca2 =
        make_ca(&root, "Duplicate CA", kCaNotBefore, kCaNotAfter);

    // Same Subject DN and identical validity, but different keys and thus
    // different SKI/AKI/signatures.
    CPPUNIT_ASSERT(ca1.cert_der != ca2.cert_der);

    dqvn_test::TestCert leaf1 =
        make_leaf(ca1, "Leaf From CA1", kLeafNotBefore, kLeafNotAfter);
    dqvn_test::TestCert leaf2 =
        make_leaf(ca2, "Leaf From CA2", kLeafNotBefore, kLeafNotAfter);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca1_cert = parse(ca1);
    const X509Certificate ca2_cert = parse(ca2);
    const X509Certificate leaf1_cert = parse(leaf1);
    const X509Certificate leaf2_cert = parse(leaf2);
    const TrustStore store = store_with(root_cert);

    std::vector<X509Certificate> both;
    both.push_back(ca1_cert);
    both.push_back(ca2_cert);

    const ChainVerifyResult result2 =
        store.verify(leaf2_cert, both, k2023Jan);
    CPPUNIT_ASSERT(result2.verified);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), result2.chain.size());
    CPPUNIT_ASSERT_EQUAL(der_hex(ca2_cert), der_hex(result2.chain[1]));
    CPPUNIT_ASSERT_EQUAL(der_hex(root_cert), der_hex(result2.chain[2]));

    std::vector<X509Certificate> reversed;
    reversed.push_back(ca2_cert);
    reversed.push_back(ca1_cert);
    const ChainVerifyResult result1 =
        store.verify(leaf1_cert, reversed, k2023Jan);
    CPPUNIT_ASSERT(result1.verified);
    CPPUNIT_ASSERT_EQUAL(der_hex(ca1_cert), der_hex(result1.chain[1]));

    // Supplying only the wrong CA fails on AKI before signatures are tried.
    const ChainVerifyResult wrong =
        store.verify(leaf2_cert, intermediates(ca1_cert), k2023Jan);
    CPPUNIT_ASSERT(!wrong.verified);
    CPPUNIT_ASSERT(wrong.error == ChainError::authority_key_id_mismatch);
}

void
CertificateChainSuite::testDuplicateSubjectDnRoots()
{
    dqvn_test::TestCert root1 =
        make_ca(nullptr, "Duplicate Root", kRootNotBefore, kRootNotAfter);
    dqvn_test::TestCert root2 =
        make_ca(nullptr, "Duplicate Root", kRootNotBefore, kRootNotAfter);
    dqvn_test::TestCert leaf =
        make_leaf(root2, "Leaf From Root2", kLeafNotBefore, kLeafNotAfter);
    const X509Certificate root1_cert = parse(root1);
    const X509Certificate root2_cert = parse(root2);
    const X509Certificate leaf_cert = parse(leaf);

    TrustStore store;
    store.add_anchor(root1_cert);
    store.add_anchor(root2_cert);
    const ChainVerifyResult result = store.verify(leaf_cert, k2023Jan);
    CPPUNIT_ASSERT(result.verified);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), result.chain.size());
    CPPUNIT_ASSERT_EQUAL(der_hex(root2_cert), der_hex(result.chain[1]));

    const TrustStore only_one = store_with(root1_cert);
    const ChainVerifyResult wrong_root = only_one.verify(leaf_cert, k2023Jan);
    CPPUNIT_ASSERT(!wrong_root.verified);
    CPPUNIT_ASSERT(wrong_root.error == ChainError::authority_key_id_mismatch);
}

void
CertificateChainSuite::testNotACaIssuerRejected()
{
    dqvn_test::TestCert root =
        make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
    const X509Certificate root_cert = parse(root);
    const TrustStore store = store_with(root_cert);

    // An issuer with Basic Constraints CA:FALSE must not sign a chain.
    dqvn_test::TestCert not_ca =
        make_ca(&root, "Not A CA", kCaNotBefore, kCaNotAfter, "CA:FALSE");
    dqvn_test::TestCert leaf =
        make_leaf(not_ca, "Leaf Under Not CA", kLeafNotBefore, kLeafNotAfter);
    const X509Certificate not_ca_cert = parse(not_ca);
    const X509Certificate leaf_cert = parse(leaf);
    const ChainVerifyResult result =
        store.verify(leaf_cert, intermediates(not_ca_cert), k2023Jan);
    CPPUNIT_ASSERT(!result.verified);
    CPPUNIT_ASSERT(result.error == ChainError::not_a_ca);

    // An issuer without any Basic Constraints extension is also not a CA.
    dqvn_test::TestCert no_bc =
        make_ca(&root, "No BC CA", kCaNotBefore, kCaNotAfter, "");
    dqvn_test::TestCert leaf_no_bc =
        make_leaf(no_bc, "Leaf Under No BC", kLeafNotBefore, kLeafNotAfter);
    const X509Certificate no_bc_cert = parse(no_bc);
    const X509Certificate leaf_no_bc_cert = parse(leaf_no_bc);
    const ChainVerifyResult result_no_bc =
        store.verify(leaf_no_bc_cert, intermediates(no_bc_cert), k2023Jan);
    CPPUNIT_ASSERT(!result_no_bc.verified);
    CPPUNIT_ASSERT(result_no_bc.error == ChainError::not_a_ca);
}

void
CertificateChainSuite::testKeyUsagePolicy()
{
    dqvn_test::TestCert root =
        make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
    const X509Certificate root_cert = parse(root);
    const TrustStore store = store_with(root_cert);

    // Key Usage with keyCertSign present is accepted on a CA.
    dqvn_test::TestCert good_ca =
        make_ca(&root,
                "Key Cert Sign CA",
                kCaNotBefore,
                kCaNotAfter,
                "critical,CA:TRUE",
                "critical,keyCertSign,cRLSign");
    dqvn_test::TestCert leaf =
        make_leaf(good_ca, "Leaf", kLeafNotBefore, kLeafNotAfter);
    const X509Certificate good_ca_cert = parse(good_ca);
    const X509Certificate leaf_cert = parse(leaf);
    const ChainVerifyResult good =
        store.verify(leaf_cert, intermediates(good_ca_cert), k2023Jan);
    CPPUNIT_ASSERT(good.verified);

    // Key Usage without keyCertSign is rejected on a CA.
    dqvn_test::TestCert bad_ca =
        make_ca(&root,
                "No Key Cert Sign CA",
                kCaNotBefore,
                kCaNotAfter,
                "critical,CA:TRUE",
                "critical,digitalSignature");
    dqvn_test::TestCert bad_leaf =
        make_leaf(bad_ca, "Leaf Bad KU", kLeafNotBefore, kLeafNotAfter);
    const X509Certificate bad_ca_cert = parse(bad_ca);
    const X509Certificate bad_leaf_cert = parse(bad_leaf);
    const ChainVerifyResult bad =
        store.verify(bad_leaf_cert, intermediates(bad_ca_cert), k2023Jan);
    CPPUNIT_ASSERT(!bad.verified);
    CPPUNIT_ASSERT(bad.error == ChainError::key_usage_not_ca);

    // The same rule applies to a root/anchor with Key Usage.
    dqvn_test::TestCert bad_root =
        make_ca(nullptr,
                "Bad KU Root",
                kRootNotBefore,
                kRootNotAfter,
                "critical,CA:TRUE",
                "critical,digitalSignature");
    dqvn_test::TestCert ca_under_bad_root =
        make_ca(&bad_root,
                "CA Under Bad Root",
                kCaNotBefore,
                kCaNotAfter);
    dqvn_test::TestCert leaf_under_bad_root =
        make_leaf(ca_under_bad_root,
                  "Leaf Under Bad Root",
                  kLeafNotBefore,
                  kLeafNotAfter);
    const X509Certificate bad_root_cert = parse(bad_root);
    const X509Certificate ca_under_bad_root_cert = parse(ca_under_bad_root);
    const X509Certificate leaf_under_bad_root_cert = parse(leaf_under_bad_root);
    const TrustStore bad_root_store = store_with(bad_root_cert);
    const ChainVerifyResult bad_root_result =
        bad_root_store.verify(leaf_under_bad_root_cert,
                              intermediates(ca_under_bad_root_cert),
                              k2023Jan);
    CPPUNIT_ASSERT(!bad_root_result.verified);
    CPPUNIT_ASSERT(bad_root_result.error == ChainError::key_usage_not_ca);
}

void
CertificateChainSuite::testPathLengthConstraint()
{
    // pathlen:0 permits only a leaf directly under the root; a CA in between
    // violates the constraint.
    dqvn_test::TestCert root0 =
        make_ca(nullptr,
                "Pathlen0 Root",
                kRootNotBefore,
                kRootNotAfter,
                "critical,CA:TRUE,pathlen:0");
    dqvn_test::TestCert ca =
        make_ca(&root0, "Intermediate CA", kCaNotBefore, kCaNotAfter);
    dqvn_test::TestCert leaf =
        make_leaf(ca, "Leaf", kLeafNotBefore, kLeafNotAfter);
    const X509Certificate root0_cert = parse(root0);
    const X509Certificate ca_cert = parse(ca);
    const X509Certificate leaf_cert = parse(leaf);
    const TrustStore store0 = store_with(root0_cert);
    const ChainVerifyResult violated =
        store0.verify(leaf_cert, intermediates(ca_cert), k2023Jan);
    CPPUNIT_ASSERT(!violated.verified);
    CPPUNIT_ASSERT(violated.error == ChainError::path_length_exceeded);

    // pathlen:1 allows one intermediate CA.
    dqvn_test::TestCert root1 =
        make_ca(nullptr,
                "Pathlen1 Root",
                kRootNotBefore,
                kRootNotAfter,
                "critical,CA:TRUE,pathlen:1");
    dqvn_test::TestCert ca1 =
        make_ca(&root1, "Intermediate CA", kCaNotBefore, kCaNotAfter);
    dqvn_test::TestCert leaf1 =
        make_leaf(ca1, "Leaf", kLeafNotBefore, kLeafNotAfter);
    const X509Certificate root1_cert = parse(root1);
    const X509Certificate ca1_cert = parse(ca1);
    const X509Certificate leaf1_cert = parse(leaf1);
    const TrustStore store1 = store_with(root1_cert);
    const ChainVerifyResult allowed =
        store1.verify(leaf1_cert, intermediates(ca1_cert), k2023Jan);
    CPPUNIT_ASSERT(allowed.verified);
}

void
CertificateChainSuite::testMalformedExtensionsRejected()
{
    dqvn_test::TestCert root =
        make_ca(nullptr, "Test Root", kRootNotBefore, kRootNotAfter);
    dqvn_test::TestCert ca =
        make_ca(&root, "Test Production CA", kCaNotBefore, kCaNotAfter);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const TrustStore store = store_with(root_cert);
    const std::vector<X509Certificate> ca_list = intermediates(ca_cert);

    // A malformed Basic Constraints extension on the leaf.
    dqvn_test::TestCertOptions bad_bc =
        make_leaf_options(ca,
                          "Bad BC Leaf",
                          kLeafNotBefore,
                          kLeafNotAfter,
                          "",
                          "critical,digitalSignature",
                          dqvn_test::TestCertDigest::sha256);
    bad_bc.extensions.push_back(
        dqvn_test::TestCertExtension{"2.5.29.19", false, std::string("\x30\x01", 2)});
    dqvn_test::TestCert bad_bc_leaf = dqvn_test::make_test_certificate(bad_bc);
    const X509Certificate bad_bc_cert = parse(bad_bc_leaf);
    const ChainVerifyResult bc_result =
        store.verify(bad_bc_cert, ca_list, k2023Jan);
    CPPUNIT_ASSERT(!bc_result.verified);
    CPPUNIT_ASSERT(bc_result.error == ChainError::malformed_extension);

    // A malformed Authority Key Identifier extension on the leaf.
    dqvn_test::TestCertOptions bad_aki =
        make_leaf_options(ca,
                          "Bad AKI Leaf",
                          kLeafNotBefore,
                          kLeafNotAfter,
                          "CA:FALSE",
                          "critical,digitalSignature",
                          dqvn_test::TestCertDigest::sha256);
    bad_aki.add_aki = false;
    // The malformed value is longer than two bytes: OpenSSL 4.1's
    // X509_add_ext() treats any two-byte AKID value starting with 0x30 or
    // 0x04 as an empty key identifier and silently drops the extension, which
    // would remove the malformed extension before the verifier sees it.
    bad_aki.extensions.push_back(
        dqvn_test::TestCertExtension{"2.5.29.35",
                                     false,
                                     std::string("\x30\x02\x80", 3)});
    dqvn_test::TestCert bad_aki_leaf = dqvn_test::make_test_certificate(bad_aki);
    const X509Certificate bad_aki_cert = parse(bad_aki_leaf);
    const ChainVerifyResult aki_result =
        store.verify(bad_aki_cert, ca_list, k2023Jan);
    CPPUNIT_ASSERT(!aki_result.verified);
    CPPUNIT_ASSERT(aki_result.error == ChainError::malformed_extension);
}

void
CertificateChainSuite::testLegacySignatureAlgorithmsRejected()
{
    dqvn_test::TestCert root;
    dqvn_test::TestCert ca;
    dqvn_test::TestCert leaf;
    build_default_chain(root, ca, leaf);
    const X509Certificate root_cert = parse(root);
    const X509Certificate ca_cert = parse(ca);
    const TrustStore store = store_with(root_cert);
    const std::vector<X509Certificate> ca_list = intermediates(ca_cert);

    // SHA-1-signed leaf: rejected even if the signature itself would verify.
    dqvn_test::TestCert sha1_leaf =
        make_leaf(ca,
                  "SHA1 Leaf",
                  kLeafNotBefore,
                  kLeafNotAfter,
                  "CA:FALSE",
                  "critical,digitalSignature",
                  dqvn_test::TestCertDigest::sha1);
    const X509Certificate sha1_leaf_cert = parse(sha1_leaf);
    const ChainVerifyResult sha1_leaf_result =
        store.verify(sha1_leaf_cert, ca_list, k2023Jan);
    CPPUNIT_ASSERT(!sha1_leaf_result.verified);
    CPPUNIT_ASSERT(sha1_leaf_result.error
                   == ChainError::unsupported_signature_algorithm);

    // SHA-1-signed CA: rejected when the CA itself enters the path.
    dqvn_test::TestCert sha1_ca =
        make_ca(&root,
                "SHA1 CA",
                kCaNotBefore,
                kCaNotAfter,
                "critical,CA:TRUE",
                "",
                dqvn_test::TestCertDigest::sha1);
    dqvn_test::TestCert leaf_under_sha1_ca =
        make_leaf(sha1_ca,
                  "Leaf Under SHA1 CA",
                  kLeafNotBefore,
                  kLeafNotAfter);
    const X509Certificate sha1_ca_cert = parse(sha1_ca);
    const X509Certificate leaf_under_sha1_ca_cert = parse(leaf_under_sha1_ca);
    const ChainVerifyResult sha1_ca_result =
        store.verify(leaf_under_sha1_ca_cert,
                     intermediates(sha1_ca_cert),
                     k2023Jan);
    CPPUNIT_ASSERT(!sha1_ca_result.verified);
    CPPUNIT_ASSERT(sha1_ca_result.error
                   == ChainError::unsupported_signature_algorithm);

    // SHA-1-signed root: rejected by the final algorithm check on the anchor.
    dqvn_test::TestCert sha1_root =
        make_ca(nullptr,
                "SHA1 Root",
                kRootNotBefore,
                kRootNotAfter,
                "critical,CA:TRUE",
                "",
                dqvn_test::TestCertDigest::sha1);
    dqvn_test::TestCert ca_under_sha1_root =
        make_ca(&sha1_root,
                "CA Under SHA1 Root",
                kCaNotBefore,
                kCaNotAfter);
    dqvn_test::TestCert leaf_under_sha1_root =
        make_leaf(ca_under_sha1_root,
                  "Leaf Under SHA1 Root",
                  kLeafNotBefore,
                  kLeafNotAfter);
    const X509Certificate sha1_root_cert = parse(sha1_root);
    const X509Certificate ca_under_sha1_root_cert = parse(ca_under_sha1_root);
    const X509Certificate leaf_under_sha1_root_cert = parse(leaf_under_sha1_root);
    const TrustStore sha1_store = store_with(sha1_root_cert);
    const ChainVerifyResult sha1_root_result =
        sha1_store.verify(leaf_under_sha1_root_cert,
                          intermediates(ca_under_sha1_root_cert),
                          k2023Jan);
    CPPUNIT_ASSERT(!sha1_root_result.verified);
    CPPUNIT_ASSERT(sha1_root_result.error
                   == ChainError::unsupported_signature_algorithm);

    // MD5-signed leaf is rejected the same way.
    dqvn_test::TestCert md5_leaf =
        make_leaf(ca,
                  "MD5 Leaf",
                  kLeafNotBefore,
                  kLeafNotAfter,
                  "CA:FALSE",
                  "critical,digitalSignature",
                  dqvn_test::TestCertDigest::md5);
    const X509Certificate md5_leaf_cert = parse(md5_leaf);
    const ChainVerifyResult md5_leaf_result =
        store.verify(md5_leaf_cert, ca_list, k2023Jan);
    CPPUNIT_ASSERT(!md5_leaf_result.verified);
    CPPUNIT_ASSERT(md5_leaf_result.error
                   == ChainError::unsupported_signature_algorithm);
}