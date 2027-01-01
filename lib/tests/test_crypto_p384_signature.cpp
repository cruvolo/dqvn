// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Known-answer and behavior tests for P-384 signing and verification.
//
// Signatures are the fixed 96-byte IEEE P1363 form: 48-byte big-endian r
// followed by 48-byte big-endian s, zero-padded, with s low-S normalized
// (s <= n/2).  Signing is deterministic via OpenSSL nonce-type:1 and SHA-384
// (the ECDSA message digest for P-384).  This is separate from the key
// fingerprint, which is SHA-256 over the 49-byte SEC1 compressed point.
//
// The golden vectors are from RFC 6979, Appendix A.2.6 ("ECDSA, 384 Bits
// (Prime Field)"), which publishes the NIST P-384 private key x, public key U,
// and deterministic ECDSA values for SHA-384 with messages "sample" and
// "test".  OpenSSL's nonce-type:1 reproduces RFC 6979's r and s byte for byte.
// The RFC's published s values are high-S (s > n/2), so the expected P1363
// signatures below use the low-S value s' = n - s, where n is the published
// secp384r1 order.  The private key DER below is the traditional ECPrivateKey
// form built from the published x and the named curve; it is a public test
// vector, not a secret.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>

#include "Base64.h"
#include "Bytes.h"
#include "crypto/P384KeyPair.h"

#include <cppunit/extensions/HelperMacros.h>

namespace
{
    // RFC 6979 A.2.6 NIST P-384 private key x.
    const char* const kRfc6979PrivateKeyHex =
        "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8"
        "96D5724E4C70A825F872C9EA60D2EDF5";

    // The secp384r1 curve order n (FIPS 186-4/186-5, SEC 2 v2).
    const char* const kP384OrderHex =
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
        "581A0DB248B0A77AECEC196ACCC52973";

    // RFC 6979 A.2.6 SHA-384 message "sample":
    //   r     = 94EDBB92...80FABE46
    //   s     = 99EF4AEB...38628AC8 (high-S)
    //   n - s = 6610B514...54629EAB (low-S)
    const char* const kSampleP1363Hex =
        "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C"
        "81A648152E44ACF96E36DD1E80FABE466610B514EA0E87315E01BF24D9FCEC70"
        "ECF18BF5E69DBAD9A727EA302393848FB4F04C6CD0423FDC7169525094629EAB";
    const char* const kSampleHighSP1363Hex =
        "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C"
        "81A648152E44ACF96E36DD1E80FABE4699EF4AEB15F178CEA1FE40DB2603138F"
        "130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8";

    // RFC 6979 A.2.6 SHA-384 message "test":
    //   r     = 8203B63D...CF023DB
    //   s     = DDD07604...46BAA5A5 (high-S)
    //   n - s = 222F89FB...60A83CE (low-S)
    const char* const kTestP1363Hex =
        "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB"
        "0542A7F0812998DA8F1DD3CA3CF023DB222F89FBB72BD275BC50BA507C9031B2"
        "1741F94B7A1649E444E71E6EDCFE09FEEDA66EAE426701132DB096E8860A83CE";

    std::vector<uint8_t>
    bytes_of(const std::string& text)
    {
        return std::vector<uint8_t>(text.begin(), text.end());
    }

    // SEC1 ECPrivateKey DER for the RFC 6979 private scalar with the named
    // secp384r1 curve, built from the published x.  The full encoding is 64
    // bytes: SEQUENCE { INTEGER 1, OCTET STRING x, [0] secp384r1 OID }.
    std::vector<uint8_t>
    rfc6979_private_key_der()
    {
        static const uint8_t kPrefix[] = {
            0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30,
        };
        static const uint8_t kSuffix[] = {
            0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
        };
        const std::vector<uint8_t> x =
            dqvn::Bytes::from_hex(kRfc6979PrivateKeyHex);
        if (x.size() != 48)
            throw std::runtime_error("test: RFC 6979 private key is not 48 bytes");
        std::vector<uint8_t> der;
        der.reserve(sizeof(kPrefix) + x.size() + sizeof(kSuffix));
        der.insert(der.end(), kPrefix, kPrefix + sizeof(kPrefix));
        der.insert(der.end(), x.begin(), x.end());
        der.insert(der.end(), kSuffix, kSuffix + sizeof(kSuffix));
        return der;
    }

    std::string
    pem_from_der(const std::vector<uint8_t>& der, const std::string& label)
    {
        const std::string b64 = dqvn::Base64::encode_std_padded(der);
        std::string pem = "-----BEGIN " + label + "-----\n";
        for (std::size_t i = 0; i < b64.size(); i += 64)
            pem += b64.substr(i, 64) + "\n";
        pem += "-----END " + label + "-----\n";
        return pem;
    }

    struct BignumDeleter
    {
        void operator()(BIGNUM* bn) const
        {
            BN_free(bn);
        }
    };
    using BignumPtr = std::unique_ptr<BIGNUM, BignumDeleter>;

    BignumPtr
    bn_from_bytes(const std::vector<uint8_t>& bytes)
    {
        BIGNUM* raw = BN_bin2bn(bytes.data(),
                                static_cast<int>(bytes.size()),
                                nullptr);
        if (raw == nullptr)
            throw std::runtime_error("test: BN_bin2bn failed");
        return BignumPtr(raw);
    }

    BignumPtr
    p384_half_order()
    {
        BignumPtr half(BN_new());
        if (half == nullptr)
            throw std::runtime_error("test: BN_new failed");
        const BignumPtr order =
            bn_from_bytes(dqvn::Bytes::from_hex(kP384OrderHex));
        if (BN_rshift1(half.get(), order.get()) != 1)
            throw std::runtime_error("test: BN_rshift1 failed");
        return half;
    }

    bool
    in_range_and_low_s(const std::vector<uint8_t>& signature)
    {
        if (signature.size() != 96)
            return false;
        const std::vector<uint8_t> r_bytes(signature.begin(),
                                           signature.begin() + 48);
        const std::vector<uint8_t> s_bytes(signature.begin() + 48,
                                           signature.end());
        const BignumPtr r = bn_from_bytes(r_bytes);
        const BignumPtr s = bn_from_bytes(s_bytes);
        const BignumPtr order =
            bn_from_bytes(dqvn::Bytes::from_hex(kP384OrderHex));
        const BignumPtr half = p384_half_order();
        return !BN_is_zero(r.get()) && BN_cmp(r.get(), order.get()) < 0
            && !BN_is_zero(s.get()) && BN_cmp(s.get(), order.get()) < 0
            && BN_cmp(s.get(), half.get()) <= 0;
    }

    // Re-encode a 96-byte P1363 signature as an OpenSSL DER ECDSA_SIG, for
    // checking that the DER form (the internal encoding) is not accepted on
    // the wire.
    std::vector<uint8_t>
    p1363_as_der(const std::vector<uint8_t>& signature)
    {
        if (signature.size() != 96)
            throw std::invalid_argument("test: signature is not 96 bytes");
        const std::vector<uint8_t> r_bytes(signature.begin(),
                                           signature.begin() + 48);
        const std::vector<uint8_t> s_bytes(signature.begin() + 48,
                                           signature.end());
        BignumPtr r = bn_from_bytes(r_bytes);
        BignumPtr s = bn_from_bytes(s_bytes);
        std::unique_ptr<ECDSA_SIG, void (*)(ECDSA_SIG*)> sig(
            ECDSA_SIG_new(), ECDSA_SIG_free);
        if (!sig)
            throw std::runtime_error("test: ECDSA_SIG_new failed");
        if (ECDSA_SIG_set0(sig.get(), r.get(), s.get()) != 1)
            throw std::runtime_error("test: ECDSA_SIG_set0 failed");
        r.release();
        s.release();
        unsigned char* der = nullptr;
        const int len = i2d_ECDSA_SIG(sig.get(), &der);
        if (len <= 0 || der == nullptr) {
            if (der != nullptr)
                OPENSSL_free(der);
            throw std::runtime_error("test: i2d_ECDSA_SIG failed");
        }
        std::vector<uint8_t> out(der, der + len);
        OPENSSL_free(der);
        return out;
    }

    // Return the malleated high-S form (r, n - s) of a 96-byte signature.
    std::vector<uint8_t>
    high_s_variant(const std::vector<uint8_t>& signature)
    {
        if (signature.size() != 96)
            throw std::invalid_argument("test: signature is not 96 bytes");
        const std::vector<uint8_t> s_bytes(signature.begin() + 48,
                                           signature.end());
        const BignumPtr s = bn_from_bytes(s_bytes);
        const BignumPtr order =
            bn_from_bytes(dqvn::Bytes::from_hex(kP384OrderHex));
        BignumPtr high(BN_new());
        if (high == nullptr)
            throw std::runtime_error("test: BN_new failed");
        if (BN_sub(high.get(), order.get(), s.get()) != 1)
            throw std::runtime_error("test: BN_sub failed");
        std::vector<uint8_t> out = signature;
        if (BN_bn2binpad(high.get(), out.data() + 48, 48) != 48)
            throw std::runtime_error("test: BN_bn2binpad failed");
        return out;
    }
}

class P384SignatureSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(P384SignatureSuite);
    CPPUNIT_TEST(testRfc6979GoldenSignatures);
    CPPUNIT_TEST(testRfc6979HighSRejected);
    CPPUNIT_TEST(testGeneratedSignatureDeterministicLowSAndVerifiable);
    CPPUNIT_TEST(testFixedWidthZeroPaddedCoordinates);
    CPPUNIT_TEST(testRejectsMalformedAndOutOfRange);
    CPPUNIT_TEST(testRejectsDerEncodingAndWrongKey);
    CPPUNIT_TEST(testSignContractErrors);
    CPPUNIT_TEST_SUITE_END();

public:
    void testRfc6979GoldenSignatures();
    void testRfc6979HighSRejected();
    void testGeneratedSignatureDeterministicLowSAndVerifiable();
    void testFixedWidthZeroPaddedCoordinates();
    void testRejectsMalformedAndOutOfRange();
    void testRejectsDerEncodingAndWrongKey();
    void testSignContractErrors();
};

CPPUNIT_TEST_SUITE_REGISTRATION(P384SignatureSuite);

void
P384SignatureSuite::testRfc6979GoldenSignatures()
{
    const std::vector<uint8_t> der = rfc6979_private_key_der();
    const dqvn::crypto::P384KeyPair key(der);
    const dqvn::crypto::P384KeyPair pem_key =
        dqvn::crypto::P384KeyPair::load_private_key_pem(
            pem_from_der(der, "EC PRIVATE KEY"));

    const std::vector<uint8_t> sample = bytes_of("sample");
    const std::vector<uint8_t> test = bytes_of("test");
    const std::vector<uint8_t> expected_sample =
        dqvn::Bytes::from_hex(kSampleP1363Hex);
    const std::vector<uint8_t> expected_test =
        dqvn::Bytes::from_hex(kTestP1363Hex);
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), expected_sample.size());
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), expected_test.size());

    const std::vector<uint8_t> sig_sample = key.sign(sample);
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), sig_sample.size());
    CPPUNIT_ASSERT(sig_sample == expected_sample);
    CPPUNIT_ASSERT(key.sign(sample) == expected_sample);
    CPPUNIT_ASSERT(pem_key.sign(sample) == expected_sample);

    const std::vector<uint8_t> sig_test = key.sign(test);
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), sig_test.size());
    CPPUNIT_ASSERT(sig_test == expected_test);
    CPPUNIT_ASSERT(key.sign(test) == expected_test);

    CPPUNIT_ASSERT(key.verify(expected_sample, sample));
    CPPUNIT_ASSERT(key.verify(expected_test, test));
    CPPUNIT_ASSERT(!key.verify(expected_test, sample));
    CPPUNIT_ASSERT(!key.verify(expected_sample, test));

    // Verification must not require the private key.
    const dqvn::crypto::P384KeyPair public_only =
        dqvn::crypto::P384KeyPair::from_public_key(key.public_key());
    CPPUNIT_ASSERT(!public_only.has_private());
    CPPUNIT_ASSERT(public_only.verify(expected_sample, sample));
    CPPUNIT_ASSERT(public_only.verify(expected_test, test));
}

void
P384SignatureSuite::testRfc6979HighSRejected()
{
    const dqvn::crypto::P384KeyPair key(rfc6979_private_key_der());
    const std::vector<uint8_t> sample = bytes_of("sample");
    const std::vector<uint8_t> low_s =
        dqvn::Bytes::from_hex(kSampleP1363Hex);
    const std::vector<uint8_t> high_s =
        dqvn::Bytes::from_hex(kSampleHighSP1363Hex);

    CPPUNIT_ASSERT_EQUAL(std::size_t(96), high_s.size());
    CPPUNIT_ASSERT(low_s != high_s);
    CPPUNIT_ASSERT(key.verify(low_s, sample));
    CPPUNIT_ASSERT(!key.verify(high_s, sample));

    // The "test" digest is also low-S; transforming any valid signature to
    // (r, n - s) must be rejected as high-S.
    const std::vector<uint8_t> test = bytes_of("test");
    const std::vector<uint8_t> test_low_s =
        dqvn::Bytes::from_hex(kTestP1363Hex);
    CPPUNIT_ASSERT(key.verify(test_low_s, test));
    CPPUNIT_ASSERT(!key.verify(high_s_variant(test_low_s), test));
}

void
P384SignatureSuite::testGeneratedSignatureDeterministicLowSAndVerifiable()
{
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    const std::vector<uint8_t> data = bytes_of("DQVN P-384 signature test");

    const std::vector<uint8_t> signature = key.sign(data);
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), signature.size());
    CPPUNIT_ASSERT(signature == key.sign(data));
    CPPUNIT_ASSERT(in_range_and_low_s(signature));
    CPPUNIT_ASSERT(key.verify(signature, data));
    CPPUNIT_ASSERT(!key.verify(signature, bytes_of("DQVN P-384 signature test!")));

    const dqvn::crypto::P384KeyPair public_only =
        dqvn::crypto::P384KeyPair::from_public_key(key.public_key());
    CPPUNIT_ASSERT(public_only.verify(signature, data));

    // Flipping a bit in r or s must fail verification.
    std::vector<uint8_t> tampered = signature;
    tampered[0] ^= 0x01;
    CPPUNIT_ASSERT(!key.verify(tampered, data));
    tampered = signature;
    tampered[95] ^= 0x01;
    CPPUNIT_ASSERT(!key.verify(tampered, data));

    // The malleated (r, n - s) form is high-S and must be rejected.
    const std::vector<uint8_t> high_s = high_s_variant(signature);
    CPPUNIT_ASSERT(high_s != signature);
    CPPUNIT_ASSERT(!key.verify(high_s, data));
}

void
P384SignatureSuite::testRejectsMalformedAndOutOfRange()
{
    const dqvn::crypto::P384KeyPair key(rfc6979_private_key_der());
    const std::vector<uint8_t> data = bytes_of("sample");
    const std::vector<uint8_t> valid =
        dqvn::Bytes::from_hex(kSampleP1363Hex);
    const std::vector<uint8_t> order =
        dqvn::Bytes::from_hex(kP384OrderHex);
    CPPUNIT_ASSERT(key.verify(valid, data));

    // Wrong lengths: empty, the old 64-byte signature length, 95 and 97
    // around the fixed 96 bytes, and DER-length vectors (100-104).
    CPPUNIT_ASSERT(!key.verify(std::vector<uint8_t>(), data));
    CPPUNIT_ASSERT(!key.verify(std::vector<uint8_t>(64, 0x00), data));
    CPPUNIT_ASSERT(!key.verify(std::vector<uint8_t>(95, 0x00), data));
    CPPUNIT_ASSERT(!key.verify(std::vector<uint8_t>(97, 0x00), data));
    CPPUNIT_ASSERT(!key.verify(
        std::vector<uint8_t>(valid.begin(), valid.end() - 1), data));
    std::vector<uint8_t> longer = valid;
    longer.push_back(0x00);
    CPPUNIT_ASSERT(!key.verify(longer, data));
    for (std::size_t len : {std::size_t(100), std::size_t(101),
                            std::size_t(102), std::size_t(103),
                            std::size_t(104)})
        CPPUNIT_ASSERT(!key.verify(std::vector<uint8_t>(len, 0x30), data));

    // Zero r or zero s.
    std::vector<uint8_t> bad = valid;
    std::fill(bad.begin(), bad.begin() + 48, 0);
    CPPUNIT_ASSERT(!key.verify(bad, data));
    bad = valid;
    std::fill(bad.begin() + 48, bad.end(), 0);
    CPPUNIT_ASSERT(!key.verify(bad, data));

    // r = n or s = n is outside [1, n - 1].
    bad = valid;
    std::copy(order.begin(), order.end(), bad.begin());
    CPPUNIT_ASSERT(!key.verify(bad, data));
    bad = valid;
    std::copy(order.begin(), order.end(), bad.begin() + 48);
    CPPUNIT_ASSERT(!key.verify(bad, data));

    // All-zero and all-0xFF signatures.
    CPPUNIT_ASSERT(!key.verify(std::vector<uint8_t>(96, 0x00), data));
    CPPUNIT_ASSERT(!key.verify(std::vector<uint8_t>(96, 0xFF), data));

    // Tampered r or s with otherwise valid lengths.
    bad = valid;
    bad[47] ^= 0x01;
    CPPUNIT_ASSERT(!key.verify(bad, data));
    bad = valid;
    bad[48] ^= 0x01;
    CPPUNIT_ASSERT(!key.verify(bad, data));
}

void
P384SignatureSuite::testFixedWidthZeroPaddedCoordinates()
{
    // Every signature is 96 bytes with r and s each zero-padded to 48 bytes,
    // big-endian.  Search deterministic messages until a signature has a
    // leading zero byte in r and one has it in s, which exercises the
    // BN_bn2binpad() fixed-width padding and the DER conversion both ways for
    // short integer values.  Both must exist within the bounded search.
    const dqvn::crypto::P384KeyPair key =
        dqvn::crypto::P384KeyPair::generate();
    std::vector<uint8_t> r_padded;
    std::vector<uint8_t> s_padded;
    std::vector<uint8_t> r_message;
    std::vector<uint8_t> s_message;
    for (unsigned int i = 0; i < 4096 && (r_padded.empty() || s_padded.empty());
         ++i) {
        const std::vector<uint8_t> message = bytes_of(
            "padding-probe-" + std::to_string(i));
        const std::vector<uint8_t> signature = key.sign(message);
        CPPUNIT_ASSERT_EQUAL(std::size_t(96), signature.size());
        CPPUNIT_ASSERT(in_range_and_low_s(signature));
        if (r_padded.empty() && signature[0] == 0x00) {
            r_padded = signature;
            r_message = message;
        }
        if (s_padded.empty() && signature[48] == 0x00) {
            s_padded = signature;
            s_message = message;
        }
    }
    CPPUNIT_ASSERT_MESSAGE("no signature with a zero-padded r found",
                           !r_padded.empty());
    CPPUNIT_ASSERT_MESSAGE("no signature with a zero-padded s found",
                           !s_padded.empty());
    CPPUNIT_ASSERT_EQUAL(0, static_cast<int>(r_padded[0]));
    CPPUNIT_ASSERT_EQUAL(0, static_cast<int>(s_padded[48]));
    CPPUNIT_ASSERT(key.verify(r_padded, r_message));
    CPPUNIT_ASSERT(key.verify(s_padded, s_message));
    CPPUNIT_ASSERT(r_padded == key.sign(r_message));
    CPPUNIT_ASSERT(s_padded == key.sign(s_message));
}

void
P384SignatureSuite::testRejectsDerEncodingAndWrongKey()
{
    const dqvn::crypto::P384KeyPair key(rfc6979_private_key_der());
    const dqvn::crypto::P384KeyPair other =
        dqvn::crypto::P384KeyPair::generate();
    const std::vector<uint8_t> sample = bytes_of("sample");
    const std::vector<uint8_t> expected =
        dqvn::Bytes::from_hex(kSampleP1363Hex);
    CPPUNIT_ASSERT(key.verify(expected, sample));

    // The same signature in DER (OpenSSL's internal encoding) is not the
    // wire form and must be rejected by length before any parse.
    const std::vector<uint8_t> der = p1363_as_der(expected);
    CPPUNIT_ASSERT(der.size() >= 100);
    CPPUNIT_ASSERT(der.size() != 96);
    CPPUNIT_ASSERT(!key.verify(der, sample));

    // A signature from a different key of the same curve is rejected.
    const std::vector<uint8_t> other_sig = other.sign(sample);
    CPPUNIT_ASSERT_EQUAL(std::size_t(96), other_sig.size());
    CPPUNIT_ASSERT(other.verify(other_sig, sample));
    CPPUNIT_ASSERT(!key.verify(other_sig, sample));
    CPPUNIT_ASSERT(!other.verify(expected, sample));
}

void
P384SignatureSuite::testSignContractErrors()
{
    const dqvn::crypto::P384KeyPair key(rfc6979_private_key_der());
    const dqvn::crypto::P384KeyPair public_only =
        dqvn::crypto::P384KeyPair::from_public_key(key.public_key());

    CPPUNIT_ASSERT_THROW(public_only.sign(bytes_of("x")),
                         std::runtime_error);
    CPPUNIT_ASSERT_THROW(key.sign(std::vector<uint8_t>()),
                         std::invalid_argument);
}