// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for dqvn::crypto::X509Certificate: DER/PEM/bundle parsing from
// string, stream, and file, input bounds, malformed input, accessors
// (names, commonName, subject attributes by OID, serials, validity, public
// key, extensions, fingerprints), and signature verification.  All
// certificates are generated in memory with libcrypto through the test
// support helpers; no real keys or external certificate files are used.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "Base64.h"
#include "Bytes.h"
#include "crypto/RsaKeyPair.h"
#include "crypto/Sha256.h"
#include "crypto/X509Certificate.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

using dqvn::crypto::X509Certificate;

namespace
{
    dqvn_test::TestCertOptions
    basic_options(const std::string& common_name)
    {
        dqvn_test::TestCertOptions options;
        options.common_name = common_name;
        return options;
    }

    dqvn_test::TestCertOptions
    lotw_like_options()
    {
        dqvn_test::TestCertOptions options;
        options.common_name = "Chris Ruvolo";
        options.subject_attributes = {
            {"1.3.6.1.4.1.12348.1.1", "K2CR/3"},
            {"2.5.4.10", "American Radio Relay League"},
        };
        options.extensions = {
            {"1.3.6.1.4.1.12348.1.2", false, "20230120"},
            {"1.3.6.1.4.1.12348.1.3", false, "20270119"},
            {"1.3.6.1.4.1.12348.1.4", false, "291"},
            {"1.3.6.1.4.1.12348.1.5", true,
             std::string("\x30\x03\x01\x01\xff", 5)},
        };
        options.serial =
            dqvn::Bytes::from_hex("577d40a73374699002690b7b146076e8cbb9b789");
        options.not_before = 1705881600;    // 2024-01-22T00:00:00Z
        options.not_after = 1800489600;     // 2027-01-21T00:00:00Z
        return options;
    }

    std::string
    bytes_to_string(const std::vector<uint8_t>& bytes)
    {
        return std::string(bytes.begin(), bytes.end());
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
    write_binary_file(const std::string& path, const std::vector<uint8_t>& bytes)
    {
        std::ofstream out(path, std::ios::out | std::ios::binary | std::ios::trunc);
        CPPUNIT_ASSERT(out.is_open());
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
        CPPUNIT_ASSERT(out.good());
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

class X509CertificateParseSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(X509CertificateParseSuite);
    CPPUNIT_TEST(testParseDerFromVector);
    CPPUNIT_TEST(testParseDerFromString);
    CPPUNIT_TEST(testParseDerFromStream);
    CPPUNIT_TEST(testParseDerFromFile);
    CPPUNIT_TEST(testParsePemFromString);
    CPPUNIT_TEST(testParsePemFromStream);
    CPPUNIT_TEST(testParsePemFromFile);
    CPPUNIT_TEST(testParsePemBundleFromString);
    CPPUNIT_TEST(testParsePemBundleFromStream);
    CPPUNIT_TEST(testParsePemBundleFromFile);
    CPPUNIT_TEST(testSinglePemRejectsMultipleCertificates);
    CPPUNIT_TEST(testEmptyInputRejected);
    CPPUNIT_TEST(testMalformedDerRejected);
    CPPUNIT_TEST(testDerTrailingBytesRejected);
    CPPUNIT_TEST(testMalformedPemRejected);
    CPPUNIT_TEST(testOversizedInputRejected);
    CPPUNIT_TEST(testMissingFileThrows);
    CPPUNIT_TEST_SUITE_END();

public:
    void testParseDerFromVector();
    void testParseDerFromString();
    void testParseDerFromStream();
    void testParseDerFromFile();
    void testParsePemFromString();
    void testParsePemFromStream();
    void testParsePemFromFile();
    void testParsePemBundleFromString();
    void testParsePemBundleFromStream();
    void testParsePemBundleFromFile();
    void testSinglePemRejectsMultipleCertificates();
    void testEmptyInputRejected();
    void testMalformedDerRejected();
    void testDerTrailingBytesRejected();
    void testMalformedPemRejected();
    void testOversizedInputRejected();
    void testMissingFileThrows();
};

CPPUNIT_TEST_SUITE_REGISTRATION(X509CertificateParseSuite);

void
X509CertificateParseSuite::testParseDerFromVector()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Test Cert"));
    const X509Certificate parsed = X509Certificate::from_der(cert.cert_der);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(cert.cert_der),
                         dqvn::Bytes::to_hex(parsed.der()));
    CPPUNIT_ASSERT(parsed.common_name().has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("Test Cert"), *parsed.common_name());
    CPPUNIT_ASSERT_EQUAL(std::string("CN=Test Cert"), parsed.subject_name());
}

void
X509CertificateParseSuite::testParseDerFromString()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Der String"));
    const std::string der = bytes_to_string(cert.cert_der);
    const X509Certificate parsed = X509Certificate::from_der(der);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(cert.cert_der),
                         dqvn::Bytes::to_hex(parsed.der()));
    CPPUNIT_ASSERT(parsed.common_name().has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("Der String"), *parsed.common_name());
}

void
X509CertificateParseSuite::testParseDerFromStream()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Der Stream"));
    std::istringstream in(bytes_to_string(cert.cert_der));
    const X509Certificate parsed = X509Certificate::from_der(in);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(cert.cert_der),
                         dqvn::Bytes::to_hex(parsed.der()));
    CPPUNIT_ASSERT(parsed.common_name().has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("Der Stream"), *parsed.common_name());
}

void
X509CertificateParseSuite::testParseDerFromFile()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Der File"));
    const dqvn_test::TempDir dir("dqvn-x509-der-");
    const std::string path = unique_file(dir, "cert-", ".der");
    write_binary_file(path, cert.cert_der);

    const X509Certificate parsed = X509Certificate::from_der_file(path);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(cert.cert_der),
                         dqvn::Bytes::to_hex(parsed.der()));
    CPPUNIT_ASSERT(parsed.common_name().has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("Der File"), *parsed.common_name());
}

void
X509CertificateParseSuite::testParsePemFromString()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Pem String"));
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(cert.cert_der),
                         dqvn::Bytes::to_hex(parsed.der()));
    CPPUNIT_ASSERT(parsed.common_name().has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("Pem String"), *parsed.common_name());
}

void
X509CertificateParseSuite::testParsePemFromStream()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Pem Stream"));
    std::istringstream in(cert.cert_pem);
    const X509Certificate parsed = X509Certificate::load_pem(in);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(cert.cert_der),
                         dqvn::Bytes::to_hex(parsed.der()));
    CPPUNIT_ASSERT(parsed.common_name().has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("Pem Stream"), *parsed.common_name());
}

void
X509CertificateParseSuite::testParsePemFromFile()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Pem File"));
    const dqvn_test::TempDir dir("dqvn-x509-pem-");
    const std::string path = unique_file(dir, "cert-", ".pem");
    write_text_file(path, cert.cert_pem);

    const X509Certificate parsed = X509Certificate::load_pem_file(path);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(cert.cert_der),
                         dqvn::Bytes::to_hex(parsed.der()));
    CPPUNIT_ASSERT(parsed.common_name().has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("Pem File"), *parsed.common_name());
}

static std::string
make_bundle(const dqvn_test::TestCert& first, const dqvn_test::TestCert& second)
{
    return first.cert_pem + second.cert_pem;
}

void
X509CertificateParseSuite::testParsePemBundleFromString()
{
    const dqvn_test::TestCert first =
        dqvn_test::make_test_certificate(basic_options("Bundle One"));
    const dqvn_test::TestCert second =
        dqvn_test::make_test_certificate(basic_options("Bundle Two"));
    const std::string bundle = make_bundle(first, second);

    const std::vector<X509Certificate> parsed =
        X509Certificate::load_pem_bundle(bundle);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), parsed.size());
    CPPUNIT_ASSERT_EQUAL(std::string("Bundle One"), *parsed[0].common_name());
    CPPUNIT_ASSERT_EQUAL(std::string("Bundle Two"), *parsed[1].common_name());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(first.cert_der),
                         dqvn::Bytes::to_hex(parsed[0].der()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(second.cert_der),
                         dqvn::Bytes::to_hex(parsed[1].der()));

    // A bundle holding one certificate is still a one-element bundle.
    const std::vector<X509Certificate> single =
        X509Certificate::load_pem_bundle(first.cert_pem);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), single.size());
    CPPUNIT_ASSERT_EQUAL(std::string("Bundle One"), *single[0].common_name());
}

void
X509CertificateParseSuite::testParsePemBundleFromStream()
{
    const dqvn_test::TestCert first =
        dqvn_test::make_test_certificate(basic_options("Stream One"));
    const dqvn_test::TestCert second =
        dqvn_test::make_test_certificate(basic_options("Stream Two"));
    std::istringstream in(make_bundle(first, second));
    const std::vector<X509Certificate> parsed =
        X509Certificate::load_pem_bundle(in);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), parsed.size());
    CPPUNIT_ASSERT_EQUAL(std::string("Stream One"), *parsed[0].common_name());
    CPPUNIT_ASSERT_EQUAL(std::string("Stream Two"), *parsed[1].common_name());
}

void
X509CertificateParseSuite::testParsePemBundleFromFile()
{
    const dqvn_test::TestCert first =
        dqvn_test::make_test_certificate(basic_options("File One"));
    const dqvn_test::TestCert second =
        dqvn_test::make_test_certificate(basic_options("File Two"));
    const dqvn_test::TempDir dir("dqvn-x509-bundle-");
    const std::string path = unique_file(dir, "bundle-", ".pem");
    write_text_file(path, make_bundle(first, second));

    const std::vector<X509Certificate> parsed =
        X509Certificate::load_pem_bundle_file(path);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), parsed.size());
    CPPUNIT_ASSERT_EQUAL(std::string("File One"), *parsed[0].common_name());
    CPPUNIT_ASSERT_EQUAL(std::string("File Two"), *parsed[1].common_name());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(second.cert_der),
                         dqvn::Bytes::to_hex(parsed[1].der()));
}

void
X509CertificateParseSuite::testSinglePemRejectsMultipleCertificates()
{
    const dqvn_test::TestCert first =
        dqvn_test::make_test_certificate(basic_options("Single One"));
    const dqvn_test::TestCert second =
        dqvn_test::make_test_certificate(basic_options("Single Two"));
    const std::string bundle = make_bundle(first, second);
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem(bundle), std::invalid_argument);
    std::istringstream in(bundle);
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem(in), std::invalid_argument);
}

void
X509CertificateParseSuite::testEmptyInputRejected()
{
    const std::vector<uint8_t> empty;
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der(empty), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der(std::string()),
                         std::invalid_argument);
    std::istringstream der_in;
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der(der_in), std::invalid_argument);

    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem(""), std::invalid_argument);
    std::istringstream pem_in;
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem(pem_in), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem_bundle(""),
                         std::invalid_argument);
}

void
X509CertificateParseSuite::testMalformedDerRejected()
{
    // Random bytes are not DER at all: libcrypto rejects them.
    const std::vector<uint8_t> garbage = {0x00, 0x01, 0x02, 0x03};
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der(garbage), std::runtime_error);

    // A truncated DER certificate fails to decode as well.
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Truncated"));
    std::vector<uint8_t> truncated = cert.cert_der;
    truncated.pop_back();
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der(truncated), std::runtime_error);
}

void
X509CertificateParseSuite::testDerTrailingBytesRejected()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Trailing"));
    std::vector<uint8_t> with_byte = cert.cert_der;
    with_byte.push_back(0x00);
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der(with_byte), std::invalid_argument);

    // A second concatenated DER certificate is trailing data too.
    std::vector<uint8_t> two = cert.cert_der;
    two.insert(two.end(), cert.cert_der.begin(), cert.cert_der.end());
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der(two), std::invalid_argument);
}

void
X509CertificateParseSuite::testMalformedPemRejected()
{
    // Text with no PEM certificate block is rejected as invalid input.
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem("not a pem"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem_bundle("not a pem"),
                         std::invalid_argument);

    // A private-key PEM holds no certificate.
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Malformed"));
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem(cert.key_pem),
                         std::invalid_argument);

    // A certificate PEM block whose base64 decodes to garbage DER fails in
    // libcrypto and reports std::runtime_error.
    const std::vector<uint8_t> garbage = {0x00, 0x01, 0x02, 0x03};
    const std::string bad =
        "-----BEGIN CERTIFICATE-----\n"
        + dqvn::Base64::encode_std_padded(garbage)
        + "\n-----END CERTIFICATE-----\n";
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem(bad), std::runtime_error);
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem_bundle(bad),
                         std::runtime_error);
}

void
X509CertificateParseSuite::testOversizedInputRejected()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Bounded"));

    // At the exact bound the input parses...
    const X509Certificate at_bound =
        X509Certificate::from_der(cert.cert_der, cert.cert_der.size());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(cert.cert_der),
                         dqvn::Bytes::to_hex(at_bound.der()));
    const X509Certificate pem_at_bound =
        X509Certificate::load_pem(cert.cert_pem, cert.cert_pem.size());
    CPPUNIT_ASSERT(pem_at_bound.common_name().has_value());

    // ...and one byte below the bound it is rejected in every input form.
    const std::size_t der_bound = cert.cert_der.size() - 1;
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der(cert.cert_der, der_bound),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(
        X509Certificate::from_der(bytes_to_string(cert.cert_der), der_bound),
        std::invalid_argument);
    {
        std::istringstream in(bytes_to_string(cert.cert_der));
        CPPUNIT_ASSERT_THROW(X509Certificate::from_der(in, der_bound),
                             std::invalid_argument);
    }
    {
        const dqvn_test::TempDir dir("dqvn-x509-big-der-");
        const std::string path = unique_file(dir, "cert-", ".der");
        write_binary_file(path, cert.cert_der);
        CPPUNIT_ASSERT_THROW(X509Certificate::from_der_file(path, der_bound),
                             std::invalid_argument);
    }

    const std::size_t pem_bound = cert.cert_pem.size() - 1;
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem(cert.cert_pem, pem_bound),
                         std::invalid_argument);
    {
        std::istringstream in(cert.cert_pem);
        CPPUNIT_ASSERT_THROW(X509Certificate::load_pem(in, pem_bound),
                             std::invalid_argument);
    }
    {
        const dqvn_test::TempDir dir("dqvn-x509-big-pem-");
        const std::string path = unique_file(dir, "cert-", ".pem");
        write_text_file(path, cert.cert_pem);
        CPPUNIT_ASSERT_THROW(X509Certificate::load_pem_file(path, pem_bound),
                             std::invalid_argument);
    }
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem_bundle(cert.cert_pem, pem_bound),
                         std::invalid_argument);

    // The default cap rejects an unboundedly large input before parsing.
    const std::vector<uint8_t> too_big(X509Certificate::kMaxDerBytes + 1, 0x00);
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der(too_big),
                         std::invalid_argument);
}

void
X509CertificateParseSuite::testMissingFileThrows()
{
    const dqvn_test::TempDir dir("dqvn-x509-missing-");
    const std::string missing = (dir.path() / "missing.pem").string();
    CPPUNIT_ASSERT_THROW(X509Certificate::from_der_file(missing),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem_file(missing),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(X509Certificate::load_pem_bundle_file(missing),
                         std::runtime_error);
}

class X509CertificateAccessorSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(X509CertificateAccessorSuite);
    CPPUNIT_TEST(testSubjectAndIssuerNames);
    CPPUNIT_TEST(testCommonName);
    CPPUNIT_TEST(testSubjectAttributeByOid);
    CPPUNIT_TEST(testSerialBytesAndHex);
    CPPUNIT_TEST(testLongSerialRoundTrip);
    CPPUNIT_TEST(testValidityTimes);
    CPPUNIT_TEST(testPublicKeyDerAndRsaKeyPair);
    CPPUNIT_TEST(testRsaPublicKeyRejectsNonRsa);
    CPPUNIT_TEST(testFingerprints);
    CPPUNIT_TEST(testExtensionLookup);
    CPPUNIT_TEST(testExtensionAbsentAndInvalidOid);
    CPPUNIT_TEST(testCopyPreservesData);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubjectAndIssuerNames();
    void testCommonName();
    void testSubjectAttributeByOid();
    void testSerialBytesAndHex();
    void testLongSerialRoundTrip();
    void testValidityTimes();
    void testPublicKeyDerAndRsaKeyPair();
    void testRsaPublicKeyRejectsNonRsa();
    void testFingerprints();
    void testExtensionLookup();
    void testExtensionAbsentAndInvalidOid();
    void testCopyPreservesData();
};

CPPUNIT_TEST_SUITE_REGISTRATION(X509CertificateAccessorSuite);

void
X509CertificateAccessorSuite::testSubjectAndIssuerNames()
{
    dqvn_test::TestCertOptions options = basic_options("Chris Ruvolo");
    options.subject_attributes = {
        {"2.5.4.10", "American Radio Relay League"},
        {"2.5.4.11", "Logbook of the World"},
    };
    const dqvn_test::TestCert cert = dqvn_test::make_test_certificate(options);
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);
    const std::string expected =
        "OU=Logbook of the World,O=American Radio Relay League,CN=Chris Ruvolo";
    CPPUNIT_ASSERT_EQUAL(expected, parsed.subject_name());
    CPPUNIT_ASSERT_EQUAL(expected, parsed.issuer_name());

    // A leaf signed by a CA carries the CA's subject as its issuer name.
    const dqvn_test::TestCert ca =
        dqvn_test::make_test_certificate(basic_options("Test Root CA"));
    dqvn_test::TestCertOptions leaf_options = basic_options("Test Leaf");
    leaf_options.issuer_cert_pem = ca.cert_pem;
    leaf_options.issuer_key_pem = ca.key_pem;
    const dqvn_test::TestCert leaf = dqvn_test::make_test_certificate(leaf_options);
    const X509Certificate parsed_leaf = X509Certificate::load_pem(leaf.cert_pem);
    CPPUNIT_ASSERT_EQUAL(std::string("CN=Test Leaf"), parsed_leaf.subject_name());
    CPPUNIT_ASSERT_EQUAL(std::string("CN=Test Root CA"), parsed_leaf.issuer_name());
    CPPUNIT_ASSERT(parsed_leaf.subject_name() != parsed_leaf.issuer_name());
}

void
X509CertificateAccessorSuite::testCommonName()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(lotw_like_options());
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);
    CPPUNIT_ASSERT(parsed.common_name().has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("Chris Ruvolo"), *parsed.common_name());

    // A subject with only a custom attribute has no commonName.
    dqvn_test::TestCertOptions options;
    options.subject_attributes = {
        {"1.3.6.1.4.1.12348.1.1", "K2CR/3"},
    };
    const dqvn_test::TestCert no_cn = dqvn_test::make_test_certificate(options);
    const X509Certificate parsed_no_cn = X509Certificate::load_pem(no_cn.cert_pem);
    CPPUNIT_ASSERT(!parsed_no_cn.common_name().has_value());
}

void
X509CertificateAccessorSuite::testSubjectAttributeByOid()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(lotw_like_options());
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);

    const std::optional<std::string> callsign =
        parsed.subject_attribute("1.3.6.1.4.1.12348.1.1");
    CPPUNIT_ASSERT(callsign.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("K2CR/3"), *callsign);

    const std::optional<std::string> cn = parsed.subject_attribute("2.5.4.3");
    CPPUNIT_ASSERT(cn.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("Chris Ruvolo"), *cn);

    const std::optional<std::string> org = parsed.subject_attribute("2.5.4.10");
    CPPUNIT_ASSERT(org.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("American Radio Relay League"), *org);

    CPPUNIT_ASSERT(!parsed.subject_attribute("1.3.6.1.4.1.12348.1.9").has_value());

    CPPUNIT_ASSERT_THROW(parsed.subject_attribute(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(parsed.subject_attribute("CN"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(parsed.subject_attribute("not.an.oid"),
                         std::invalid_argument);
    CPPUNIT_ASSERT_THROW(parsed.subject_attribute("1.2.3.4."),
                         std::invalid_argument);
}

void
X509CertificateAccessorSuite::testSerialBytesAndHex()
{
    dqvn_test::TestCertOptions ten = basic_options("Serial Ten");
    ten.serial = {0x0a};
    const dqvn_test::TestCert cert_ten = dqvn_test::make_test_certificate(ten);
    const X509Certificate parsed_ten = X509Certificate::load_pem(cert_ten.cert_pem);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), parsed_ten.serial_bytes().size());
    CPPUNIT_ASSERT_EQUAL(int(0x0a), int(parsed_ten.serial_bytes()[0]));
    CPPUNIT_ASSERT_EQUAL(std::string("0a"), parsed_ten.serial_hex());

    dqvn_test::TestCertOptions zero = basic_options("Serial Zero");
    zero.serial = {0x00};
    const dqvn_test::TestCert cert_zero = dqvn_test::make_test_certificate(zero);
    const X509Certificate parsed_zero =
        X509Certificate::load_pem(cert_zero.cert_pem);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), parsed_zero.serial_bytes().size());
    CPPUNIT_ASSERT_EQUAL(int(0x00), int(parsed_zero.serial_bytes()[0]));
    CPPUNIT_ASSERT_EQUAL(std::string("00"), parsed_zero.serial_hex());
}

void
X509CertificateAccessorSuite::testLongSerialRoundTrip()
{
    // A 20-byte LoTW CA-style serial: wider than any signed 64-bit integer and
    // emitted in DER with leading zeros stripped.
    const std::string long_hex = "577d40a73374699002690b7b146076e8cbb9b789";
    const std::vector<uint8_t> long_serial = dqvn::Bytes::from_hex(long_hex);
    dqvn_test::TestCertOptions long_options = basic_options("Long Serial");
    long_options.serial = long_serial;
    const dqvn_test::TestCert cert_long =
        dqvn_test::make_test_certificate(long_options);
    const X509Certificate parsed_long =
        X509Certificate::load_pem(cert_long.cert_pem);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(20), parsed_long.serial_bytes().size());
    CPPUNIT_ASSERT_EQUAL(long_hex, parsed_long.serial_hex());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(long_serial),
                         dqvn::Bytes::to_hex(parsed_long.serial_bytes()));

    // A serial whose high bit is set gets a DER sign-padding byte; the
    // accessor must return the original unsigned magnitude without it.
    const std::string high_hex = "b6dc0911164d9c51";
    const std::vector<uint8_t> high_serial = dqvn::Bytes::from_hex(high_hex);
    dqvn_test::TestCertOptions high_options = basic_options("High Serial");
    high_options.serial = high_serial;
    const dqvn_test::TestCert cert_high =
        dqvn_test::make_test_certificate(high_options);
    const X509Certificate parsed_high =
        X509Certificate::load_pem(cert_high.cert_pem);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(8), parsed_high.serial_bytes().size());
    CPPUNIT_ASSERT_EQUAL(high_hex, parsed_high.serial_hex());
}

void
X509CertificateAccessorSuite::testValidityTimes()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(lotw_like_options());
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1705881600),
                         parsed.not_before());
    CPPUNIT_ASSERT_EQUAL(static_cast<int64_t>(1800489600),
                         parsed.not_after());
    // The other parsing paths extract the same UTC instants.
    const X509Certificate from_der = X509Certificate::from_der(cert.cert_der);
    CPPUNIT_ASSERT_EQUAL(parsed.not_before(), from_der.not_before());
    CPPUNIT_ASSERT_EQUAL(parsed.not_after(), from_der.not_after());
}

void
X509CertificateAccessorSuite::testPublicKeyDerAndRsaKeyPair()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("RSA Key"));
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);
    CPPUNIT_ASSERT(!parsed.public_key_der().empty());

    const dqvn::crypto::RsaKeyPair private_key =
        dqvn::crypto::RsaKeyPair::load_private_key_pem(cert.key_pem);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(private_key.public_key()),
                         dqvn::Bytes::to_hex(parsed.public_key_der()));

    const dqvn::crypto::RsaKeyPair public_key = parsed.rsa_public_key();
    CPPUNIT_ASSERT(!public_key.has_private());
    CPPUNIT_ASSERT_EQUAL(1024u, public_key.bits());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(parsed.public_key_der()),
                         dqvn::Bytes::to_hex(public_key.public_key()));

    const std::vector<uint8_t> message =
        dqvn::Bytes::from_string("K2CR|W1AW|20M|SSB|1767225600");
    const std::vector<uint8_t> signature = private_key.sign(message);
    CPPUNIT_ASSERT(public_key.verify(signature, message));
}

void
X509CertificateAccessorSuite::testRsaPublicKeyRejectsNonRsa()
{
    // The generic test-certificate helper uses an EC P-256 key: SPKI DER is
    // still available, but converting to RsaKeyPair must be rejected.
    const dqvn_test::TestCert ec =
        dqvn_test::make_self_signed_cert("ec.test", {}, {});
    const X509Certificate parsed = X509Certificate::load_pem(ec.cert_pem);
    CPPUNIT_ASSERT(!parsed.public_key_der().empty());
    CPPUNIT_ASSERT_THROW(parsed.rsa_public_key(), std::invalid_argument);
}

void
X509CertificateAccessorSuite::testFingerprints()
{
    const dqvn_test::TestCert first =
        dqvn_test::make_test_certificate(basic_options("Fingerprint One"));
    const dqvn_test::TestCert second =
        dqvn_test::make_test_certificate(basic_options("Fingerprint Two"));
    const X509Certificate parsed_first = X509Certificate::load_pem(first.cert_pem);
    const X509Certificate parsed_second =
        X509Certificate::load_pem(second.cert_pem);

    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(32),
                         parsed_first.fingerprint().size());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(32),
                         parsed_first.public_key_fingerprint().size());
    CPPUNIT_ASSERT_EQUAL(
        dqvn::Bytes::to_hex(dqvn::crypto::Sha256::hash(parsed_first.der())),
        dqvn::Bytes::to_hex(parsed_first.fingerprint()));
    CPPUNIT_ASSERT_EQUAL(
        dqvn::Bytes::to_hex(
            dqvn::crypto::Sha256::hash(parsed_first.public_key_der())),
        dqvn::Bytes::to_hex(parsed_first.public_key_fingerprint()));

    // Distinct certificates and keys produce distinct fingerprints.
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(parsed_first.fingerprint())
                   != dqvn::Bytes::to_hex(parsed_second.fingerprint()));
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(parsed_first.public_key_fingerprint())
                   != dqvn::Bytes::to_hex(parsed_second.public_key_fingerprint()));
    CPPUNIT_ASSERT(dqvn::Bytes::to_hex(parsed_first.fingerprint())
                   != dqvn::Bytes::to_hex(parsed_first.public_key_fingerprint()));
}

void
X509CertificateAccessorSuite::testExtensionLookup()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(lotw_like_options());
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);

    const std::optional<X509Certificate::Extension> not_before_ext =
        parsed.extension("1.3.6.1.4.1.12348.1.2");
    CPPUNIT_ASSERT(not_before_ext.has_value());
    CPPUNIT_ASSERT_EQUAL(std::string("1.3.6.1.4.1.12348.1.2"),
                         not_before_ext->oid);
    CPPUNIT_ASSERT(!not_before_ext->critical);
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(dqvn::Bytes::from_string("20230120")),
                         dqvn::Bytes::to_hex(not_before_ext->value));

    const std::optional<X509Certificate::Extension> critical_ext =
        parsed.extension("1.3.6.1.4.1.12348.1.5");
    CPPUNIT_ASSERT(critical_ext.has_value());
    CPPUNIT_ASSERT(critical_ext->critical);
    CPPUNIT_ASSERT_EQUAL(std::string("30030101ff"),
                         dqvn::Bytes::to_hex(critical_ext->value));
}

void
X509CertificateAccessorSuite::testExtensionAbsentAndInvalidOid()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(lotw_like_options());
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);
    CPPUNIT_ASSERT(!parsed.extension("1.2.3.4.5").has_value());
    CPPUNIT_ASSERT_THROW(parsed.extension(""), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(parsed.extension("CN"), std::invalid_argument);
    CPPUNIT_ASSERT_THROW(parsed.extension("1.2.3..4"), std::invalid_argument);
}

void
X509CertificateAccessorSuite::testCopyPreservesData()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(lotw_like_options());
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);
    const X509Certificate copy = parsed;
    CPPUNIT_ASSERT_EQUAL(parsed.subject_name(), copy.subject_name());
    CPPUNIT_ASSERT_EQUAL(parsed.issuer_name(), copy.issuer_name());
    CPPUNIT_ASSERT_EQUAL(parsed.serial_hex(), copy.serial_hex());
    CPPUNIT_ASSERT_EQUAL(parsed.not_before(), copy.not_before());
    CPPUNIT_ASSERT_EQUAL(parsed.not_after(), copy.not_after());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(parsed.der()),
                         dqvn::Bytes::to_hex(copy.der()));
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(parsed.public_key_der()),
                         dqvn::Bytes::to_hex(copy.public_key_der()));
    const std::optional<X509Certificate::Extension> original_ext =
        parsed.extension("1.3.6.1.4.1.12348.1.2");
    const std::optional<X509Certificate::Extension> copy_ext =
        copy.extension("1.3.6.1.4.1.12348.1.2");
    CPPUNIT_ASSERT(original_ext.has_value());
    CPPUNIT_ASSERT(copy_ext.has_value());
    CPPUNIT_ASSERT_EQUAL(dqvn::Bytes::to_hex(original_ext->value),
                         dqvn::Bytes::to_hex(copy_ext->value));
}

class X509CertificateSignatureSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(X509CertificateSignatureSuite);
    CPPUNIT_TEST(testSelfSignedVerification);
    CPPUNIT_TEST(testChainSignatureVerification);
    CPPUNIT_TEST(testTamperedCertificateFailsVerification);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSelfSignedVerification();
    void testChainSignatureVerification();
    void testTamperedCertificateFailsVerification();
};

CPPUNIT_TEST_SUITE_REGISTRATION(X509CertificateSignatureSuite);

void
X509CertificateSignatureSuite::testSelfSignedVerification()
{
    const dqvn_test::TestCert cert =
        dqvn_test::make_test_certificate(basic_options("Self Signed"));
    const X509Certificate parsed = X509Certificate::load_pem(cert.cert_pem);
    CPPUNIT_ASSERT(parsed.is_self_signed());
    CPPUNIT_ASSERT(parsed.verify_signed_by(parsed));

    const dqvn_test::TestCert other =
        dqvn_test::make_test_certificate(basic_options("Other Self Signed"));
    const X509Certificate parsed_other = X509Certificate::load_pem(other.cert_pem);
    CPPUNIT_ASSERT(parsed_other.is_self_signed());
    CPPUNIT_ASSERT(!parsed.verify_signed_by(parsed_other));
}

void
X509CertificateSignatureSuite::testChainSignatureVerification()
{
    const dqvn_test::TestCert ca =
        dqvn_test::make_test_certificate(basic_options("Test Root CA"));
    dqvn_test::TestCertOptions leaf_options = basic_options("Test Leaf");
    leaf_options.issuer_cert_pem = ca.cert_pem;
    leaf_options.issuer_key_pem = ca.key_pem;
    const dqvn_test::TestCert leaf = dqvn_test::make_test_certificate(leaf_options);

    const X509Certificate parsed_ca = X509Certificate::load_pem(ca.cert_pem);
    const X509Certificate parsed_leaf = X509Certificate::load_pem(leaf.cert_pem);

    CPPUNIT_ASSERT(parsed_ca.is_self_signed());
    CPPUNIT_ASSERT(!parsed_leaf.is_self_signed());
    CPPUNIT_ASSERT(parsed_leaf.verify_signed_by(parsed_ca));
    CPPUNIT_ASSERT(!parsed_leaf.verify_signed_by(parsed_leaf));
    CPPUNIT_ASSERT(!parsed_ca.verify_signed_by(parsed_leaf));

    const dqvn_test::TestCert other_ca =
        dqvn_test::make_test_certificate(basic_options("Other Root CA"));
    const X509Certificate parsed_other_ca =
        X509Certificate::load_pem(other_ca.cert_pem);
    CPPUNIT_ASSERT(!parsed_leaf.verify_signed_by(parsed_other_ca));
}

void
X509CertificateSignatureSuite::testTamperedCertificateFailsVerification()
{
    const dqvn_test::TestCert ca =
        dqvn_test::make_test_certificate(basic_options("Tamper CA"));
    dqvn_test::TestCertOptions leaf_options = basic_options("Tamper Leaf");
    leaf_options.issuer_cert_pem = ca.cert_pem;
    leaf_options.issuer_key_pem = ca.key_pem;
    const dqvn_test::TestCert leaf = dqvn_test::make_test_certificate(leaf_options);

    const X509Certificate parsed_ca = X509Certificate::load_pem(ca.cert_pem);
    const X509Certificate parsed_leaf = X509Certificate::load_pem(leaf.cert_pem);
    CPPUNIT_ASSERT(parsed_leaf.verify_signed_by(parsed_ca));

    // Flip a bit in the signature at the end of the DER certificate.  The
    // structure still parses, but the signature no longer verifies.
    std::vector<uint8_t> tampered = leaf.cert_der;
    CPPUNIT_ASSERT(!tampered.empty());
    tampered.back() ^= 0x01;
    const X509Certificate parsed_tampered = X509Certificate::from_der(tampered);
    CPPUNIT_ASSERT(!parsed_tampered.verify_signed_by(parsed_ca));
}