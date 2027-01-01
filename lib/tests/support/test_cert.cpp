// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// In-memory test certificates: self-signed certificate generation with
// libcrypto, so TLS tests need no openssl binary and no certificate files.

#include "test_support.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <climits>
#include <ctime>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn_test
{
namespace
{
    struct X509Deleter
    {
        void operator()(X509* p) const noexcept { X509_free(p); }
    };
    struct PkeyDeleter
    {
        void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
    };
    struct BioDeleter
    {
        void operator()(BIO* p) const noexcept { BIO_free(p); }
    };
    struct ExtDeleter
    {
        void operator()(X509_EXTENSION* p) const noexcept { X509_EXTENSION_free(p); }
    };
    struct PkeyCtxDeleter
    {
        void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
    };
    struct BignumDeleter
    {
        void operator()(BIGNUM* p) const noexcept { BN_free(p); }
    };
    struct Asn1ObjectDeleter
    {
        void operator()(ASN1_OBJECT* p) const noexcept { ASN1_OBJECT_free(p); }
    };
    struct OctetStringDeleter
    {
        void operator()(ASN1_OCTET_STRING* p) const noexcept
        {
            ASN1_OCTET_STRING_free(p);
        }
    };
    struct AuthorityKeyIdDeleter
    {
        void operator()(AUTHORITY_KEYID* p) const noexcept
        {
            AUTHORITY_KEYID_free(p);
        }
    };

    std::string
    openssl_detail(const std::string& what)
    {
        std::string detail;
        unsigned long err;
        while ((err = ERR_get_error()) != 0) {
            char buf[256];
            ERR_error_string_n(err, buf, sizeof(buf));
            if (!detail.empty())
                detail += "; ";
            detail += buf;
        }
        if (detail.empty())
            return what + " failed";
        return what + ": " + detail;
    }

    void
    set_asn1_string_data(ASN1_STRING* str, const uint8_t* data, std::size_t len,
                         const char* what)
    {
#if OPENSSL_VERSION_PREREQ(4, 1)
        if (ASN1_STRING_set1_data(str, data, len) != 1)
            throw std::runtime_error(openssl_detail(what));
#else
        if (len > static_cast<std::size_t>(INT_MAX))
            throw std::runtime_error(std::string(what) + ": data is too long");
        if (ASN1_STRING_set(str, data, static_cast<int>(len)) != 1)
            throw std::runtime_error(openssl_detail(what));
#endif
    }

    void
    add_extension(X509* cert, int nid, const std::string& value)
    {
        std::unique_ptr<X509_EXTENSION, ExtDeleter> ext(
            X509V3_EXT_conf_nid(nullptr, nullptr, nid,
                                const_cast<char*>(value.c_str())));
        if (!ext)
            throw std::runtime_error(openssl_detail("test_cert: X509V3_EXT_conf_nid"));
        if (X509_add_ext(cert, ext.get(), -1) != 1)
            throw std::runtime_error(openssl_detail("test_cert: X509_add_ext"));
    }

    std::string
    bio_string(BIO* bio)
    {
        BUF_MEM* mem = nullptr;
        if (BIO_get_mem_ptr(bio, &mem) <= 0 || mem == nullptr)
            throw std::runtime_error(openssl_detail("test_cert: BIO_get_mem_ptr"));
        return std::string(mem->data, mem->length);
    }

    std::unique_ptr<EVP_PKEY, PkeyDeleter>
    generate_rsa_key(int bits)
    {
        std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx(
            EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
        if (!ctx)
            throw std::runtime_error(openssl_detail("test_cert: EVP_PKEY_CTX_new_id"));
        if (EVP_PKEY_keygen_init(ctx.get()) <= 0)
            throw std::runtime_error(openssl_detail("test_cert: EVP_PKEY_keygen_init"));
        if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) <= 0) {
            throw std::runtime_error(
                openssl_detail("test_cert: EVP_PKEY_CTX_set_rsa_keygen_bits"));
        }
        EVP_PKEY* raw = nullptr;
        if (EVP_PKEY_keygen(ctx.get(), &raw) <= 0) {
            if (raw != nullptr)
                EVP_PKEY_free(raw);
            throw std::runtime_error(openssl_detail("test_cert: EVP_PKEY_keygen"));
        }
        return std::unique_ptr<EVP_PKEY, PkeyDeleter>(raw);
    }

    std::unique_ptr<EVP_PKEY, PkeyDeleter>
    generate_ec_key(const std::string& curve)
    {
        EVP_PKEY* raw = EVP_PKEY_Q_keygen(
            nullptr, nullptr, "EC", curve.c_str());
        if (raw == nullptr) {
            throw std::runtime_error(openssl_detail(
                "test_cert: EVP_PKEY_Q_keygen for " + curve));
        }
        return std::unique_ptr<EVP_PKEY, PkeyDeleter>(raw);
    }

    std::unique_ptr<X509, X509Deleter>
    load_cert_pem(const std::string& pem)
    {
        if (pem.size() > static_cast<std::size_t>(INT_MAX))
            throw std::runtime_error("test_cert: issuer certificate PEM is too large");
        std::unique_ptr<BIO, BioDeleter> bio(
            BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
        if (!bio)
            throw std::runtime_error(openssl_detail("test_cert: BIO_new_mem_buf"));
        std::unique_ptr<X509, X509Deleter> cert(
            PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
        if (!cert)
            throw std::runtime_error(openssl_detail("test_cert: PEM_read_bio_X509"));
        return cert;
    }

    std::unique_ptr<EVP_PKEY, PkeyDeleter>
    load_key_pem(const std::string& pem)
    {
        if (pem.size() > static_cast<std::size_t>(INT_MAX))
            throw std::runtime_error("test_cert: issuer key PEM is too large");
        std::unique_ptr<BIO, BioDeleter> bio(
            BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
        if (!bio)
            throw std::runtime_error(openssl_detail("test_cert: BIO_new_mem_buf"));
        std::unique_ptr<EVP_PKEY, PkeyDeleter> key(
            PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
        if (!key)
            throw std::runtime_error(
                openssl_detail("test_cert: PEM_read_bio_PrivateKey"));
        return key;
    }

    void
    add_raw_extension(X509* cert, const std::string& oid, bool critical,
                      const std::string& value)
    {
        if (value.size() > static_cast<std::size_t>(INT_MAX))
            throw std::runtime_error("test_cert: extension value is too long");
        std::unique_ptr<ASN1_OBJECT, Asn1ObjectDeleter> object(
            OBJ_txt2obj(oid.c_str(), 1));
        if (!object) {
            throw std::runtime_error(
                openssl_detail("test_cert: OBJ_txt2obj for '" + oid + "'"));
        }
        std::unique_ptr<ASN1_OCTET_STRING, OctetStringDeleter> octets(
            ASN1_OCTET_STRING_new());
        if (!octets) {
            throw std::runtime_error(
                openssl_detail("test_cert: ASN1_OCTET_STRING_new"));
        }
        const unsigned char* const data = reinterpret_cast<const unsigned char*>(
            value.empty() ? "" : value.data());
        set_asn1_string_data(octets.get(), data, value.size(),
                             "test_cert: ASN1_STRING_set");
        std::unique_ptr<X509_EXTENSION, ExtDeleter> ext(
            X509_EXTENSION_create_by_OBJ(nullptr,
                                         object.get(),
                                         critical ? 1 : 0,
                                         octets.get()));
        if (!ext) {
            throw std::runtime_error(
                openssl_detail("test_cert: X509_EXTENSION_create_by_OBJ"));
        }
        const int before = X509_get_ext_count(cert);
        if (X509_add_ext(cert, ext.get(), -1) != 1)
            throw std::runtime_error(openssl_detail("test_cert: X509_add_ext"));
        // OpenSSL 4.1 silently drops two-byte SKID/AKID extension values that
        // have a SEQUENCE or OCTET STRING tag.  Fail loudly rather than return
        // a certificate missing an extension the test asked for.
        if (X509_get_ext_count(cert) != before + 1) {
            throw std::runtime_error(
                "test_cert: X509_add_ext silently dropped extension '" + oid
                + "'");
        }
    }

    std::vector<uint8_t>
    subject_key_id(X509* cert)
    {
        unsigned char md[EVP_MAX_MD_SIZE];
        unsigned int md_len = 0;
        if (X509_pubkey_digest(cert, EVP_sha1(), md, &md_len) != 1)
            throw std::runtime_error(openssl_detail("test_cert: X509_pubkey_digest"));
        if (md_len == 0)
            throw std::runtime_error("test_cert: empty public key digest");
        return std::vector<uint8_t>(md, md + md_len);
    }

    void
    add_ski_extension(X509* cert)
    {
        const std::vector<uint8_t> keyid = subject_key_id(cert);
        std::unique_ptr<ASN1_OCTET_STRING, OctetStringDeleter> octets(
            ASN1_OCTET_STRING_new());
        if (!octets) {
            throw std::runtime_error(
                openssl_detail("test_cert: ASN1_OCTET_STRING_new"));
        }
        set_asn1_string_data(octets.get(), keyid.data(), keyid.size(),
                             "test_cert: ASN1_STRING_set");
        unsigned char* der = nullptr;
        const int len = i2d_ASN1_OCTET_STRING(octets.get(), &der);
        if (len <= 0) {
            if (der != nullptr)
                OPENSSL_free(der);
            throw std::runtime_error(
                openssl_detail("test_cert: i2d_ASN1_OCTET_STRING"));
        }
        const std::string value(reinterpret_cast<const char*>(der),
                                static_cast<std::size_t>(len));
        OPENSSL_free(der);
        add_raw_extension(cert, "2.5.29.14", false, value);
    }

    void
    add_aki_extension(X509* cert, X509* issuer,
                      const std::vector<uint8_t>& override_keyid)
    {
        std::unique_ptr<AUTHORITY_KEYID, AuthorityKeyIdDeleter> aki(
            AUTHORITY_KEYID_new());
        if (!aki) {
            throw std::runtime_error(
                openssl_detail("test_cert: AUTHORITY_KEYID_new"));
        }
        const std::vector<uint8_t> keyid = override_keyid.empty()
            ? subject_key_id(issuer) : override_keyid;
        aki->keyid = ASN1_OCTET_STRING_new();
        if (aki->keyid == nullptr) {
            throw std::runtime_error(
                openssl_detail("test_cert: ASN1_OCTET_STRING_new"));
        }
        set_asn1_string_data(aki->keyid, keyid.data(), keyid.size(),
                             "test_cert: ASN1_STRING_set");
        const ASN1_INTEGER* const issuer_serial = X509_get0_serialNumber(issuer);
        if (issuer_serial == nullptr) {
            throw std::runtime_error(
                openssl_detail("test_cert: X509_get0_serialNumber"));
        }
        std::unique_ptr<BIGNUM, BignumDeleter> bn(
            ASN1_INTEGER_to_BN(issuer_serial, nullptr));
        if (!bn) {
            throw std::runtime_error(
                openssl_detail("test_cert: ASN1_INTEGER_to_BN"));
        }
        aki->serial = ASN1_INTEGER_new();
        if (aki->serial == nullptr) {
            throw std::runtime_error(openssl_detail("test_cert: ASN1_INTEGER_new"));
        }
        if (BN_to_ASN1_INTEGER(bn.get(), aki->serial) == nullptr) {
            throw std::runtime_error(
                openssl_detail("test_cert: BN_to_ASN1_INTEGER"));
        }
        unsigned char* der = nullptr;
        const int len = i2d_AUTHORITY_KEYID(aki.get(), &der);
        if (len <= 0) {
            if (der != nullptr)
                OPENSSL_free(der);
            throw std::runtime_error(
                openssl_detail("test_cert: i2d_AUTHORITY_KEYID"));
        }
        const std::string value(reinterpret_cast<const char*>(der),
                                static_cast<std::size_t>(len));
        OPENSSL_free(der);
        add_raw_extension(cert, "2.5.29.35", false, value);
    }

    const EVP_MD*
    test_digest(TestCertDigest digest)
    {
        switch (digest) {
        case TestCertDigest::sha256:
            return EVP_sha256();
        case TestCertDigest::sha1:
            return EVP_sha1();
        case TestCertDigest::md5:
            return EVP_md5();
        }
        throw std::runtime_error("test_cert: unknown digest");
    }
} // namespace

TestCert
make_self_signed_cert(const std::string& common_name,
                      const std::vector<std::string>& dns_sans,
                      const std::vector<std::string>& ip_sans,
                      int days)
{
    std::unique_ptr<EVP_PKEY, PkeyDeleter> pkey(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"));
    if (!pkey)
        throw std::runtime_error(openssl_detail("test_cert: EVP_PKEY_Q_keygen"));

    std::unique_ptr<X509, X509Deleter> cert(X509_new());
    if (!cert)
        throw std::runtime_error(openssl_detail("test_cert: X509_new"));

    if (X509_set_version(cert.get(), 2) != 1)
        throw std::runtime_error(openssl_detail("test_cert: X509_set_version"));
    ASN1_INTEGER* const serial = X509_get_serialNumber(cert.get());
    if (serial == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: X509_get_serialNumber"));
    if (ASN1_INTEGER_set(serial, 1) != 1)
        throw std::runtime_error(openssl_detail("test_cert: ASN1_INTEGER_set"));

    long not_before;
    long not_after;
    if (days >= 0) {
        not_before = -300;
        not_after = static_cast<long>(days) * 86400L;
    } else {
        not_after = static_cast<long>(days) * 86400L;
        not_before = not_after - 300;
    }
    ASN1_TIME* const not_before_time = X509_getm_notBefore(cert.get());
    if (not_before_time == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: X509_getm_notBefore"));
    if (X509_gmtime_adj(not_before_time, not_before) == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: notBefore"));
    ASN1_TIME* const not_after_time = X509_getm_notAfter(cert.get());
    if (not_after_time == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: X509_getm_notAfter"));
    if (X509_gmtime_adj(not_after_time, not_after) == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: notAfter"));

    if (X509_set_pubkey(cert.get(), pkey.get()) != 1)
        throw std::runtime_error(openssl_detail("test_cert: X509_set_pubkey"));

    const X509_NAME* const name = X509_get_subject_name(cert.get());
    if (name == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: X509_get_subject_name"));
    if (X509_NAME_add_entry_by_txt(const_cast<X509_NAME*>(name), "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(common_name.c_str()),
                                   -1, -1, 0) != 1)
        throw std::runtime_error(openssl_detail("test_cert: X509_NAME_add_entry_by_txt"));
    if (X509_set_issuer_name(cert.get(), name) != 1)
        throw std::runtime_error(openssl_detail("test_cert: X509_set_issuer_name"));

    add_extension(cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    add_extension(cert.get(), NID_key_usage, "critical,digitalSignature");
    add_extension(cert.get(), NID_ext_key_usage, "serverAuth");

    std::string san;
    for (const std::string& dns : dns_sans) {
        if (!san.empty())
            san += ",";
        san += "DNS:" + dns;
    }
    for (const std::string& ip : ip_sans) {
        if (!san.empty())
            san += ",";
        san += "IP:" + ip;
    }
    if (!san.empty())
        add_extension(cert.get(), NID_subject_alt_name, san);

    if (X509_sign(cert.get(), pkey.get(), EVP_sha256()) <= 0)
        throw std::runtime_error(openssl_detail("test_cert: X509_sign"));

    unsigned char* der = nullptr;
    const int der_len = i2d_X509(cert.get(), &der);
    if (der_len <= 0) {
        if (der != nullptr)
            OPENSSL_free(der);
        throw std::runtime_error(openssl_detail("test_cert: i2d_X509"));
    }
    std::vector<uint8_t> cert_der(der, der + der_len);
    OPENSSL_free(der);

    std::unique_ptr<BIO, BioDeleter> cert_bio(BIO_new(BIO_s_mem()));
    if (!cert_bio)
        throw std::runtime_error(openssl_detail("test_cert: BIO_new cert"));
    if (PEM_write_bio_X509(cert_bio.get(), cert.get()) != 1)
        throw std::runtime_error(openssl_detail("test_cert: PEM_write_bio_X509"));

    std::unique_ptr<BIO, BioDeleter> key_bio(BIO_new(BIO_s_mem()));
    if (!key_bio)
        throw std::runtime_error(openssl_detail("test_cert: BIO_new key"));
    if (PEM_write_bio_PrivateKey(key_bio.get(), pkey.get(), nullptr, nullptr, 0,
                                 nullptr, nullptr) != 1)
        throw std::runtime_error(openssl_detail("test_cert: PEM_write_bio_PrivateKey"));

    TestCert result;
    result.cert_pem = bio_string(cert_bio.get());
    result.key_pem = bio_string(key_bio.get());
    result.cert_der = std::move(cert_der);
    return result;
}

TestCert
make_test_certificate(const TestCertOptions& options)
{
    if (options.issuer_cert_pem.empty() != options.issuer_key_pem.empty()) {
        throw std::runtime_error(
            "test_cert: issuer_cert_pem and issuer_key_pem must be supplied together");
    }

    std::unique_ptr<EVP_PKEY, PkeyDeleter> subject_key =
        options.ec_curve.empty()
            ? generate_rsa_key(options.key_bits)
            : generate_ec_key(options.ec_curve);

    std::unique_ptr<X509, X509Deleter> cert(X509_new());
    if (!cert)
        throw std::runtime_error(openssl_detail("test_cert: X509_new"));
    if (X509_set_version(cert.get(), 2) != 1)
        throw std::runtime_error(openssl_detail("test_cert: X509_set_version"));

    // The serial is an unsigned big-endian magnitude: BN_bin2bn() strips
    // leading zero bytes and BN_to_ASN1_INTEGER() adds the DER sign-padding
    // byte when the high bit is set.
    std::vector<uint8_t> serial_bytes = options.serial;
    if (serial_bytes.empty())
        serial_bytes.push_back(1);
    if (serial_bytes.size() > static_cast<std::size_t>(INT_MAX))
        throw std::runtime_error("test_cert: serial is too long");
    std::unique_ptr<BIGNUM, BignumDeleter> bn(
        BN_bin2bn(serial_bytes.data(),
                  static_cast<int>(serial_bytes.size()),
                  nullptr));
    if (!bn)
        throw std::runtime_error(openssl_detail("test_cert: BN_bin2bn"));
    ASN1_INTEGER* const serial = X509_get_serialNumber(cert.get());
    if (serial == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: X509_get_serialNumber"));
    if (BN_to_ASN1_INTEGER(bn.get(), serial) == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: BN_to_ASN1_INTEGER"));

    ASN1_TIME* const not_before = X509_getm_notBefore(cert.get());
    if (not_before == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: X509_getm_notBefore"));
    if (ASN1_TIME_set(not_before, static_cast<time_t>(options.not_before)) == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: notBefore"));
    ASN1_TIME* const not_after = X509_getm_notAfter(cert.get());
    if (not_after == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: X509_getm_notAfter"));
    if (ASN1_TIME_set(not_after, static_cast<time_t>(options.not_after)) == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: notAfter"));

    if (X509_set_pubkey(cert.get(), subject_key.get()) != 1)
        throw std::runtime_error(openssl_detail("test_cert: X509_set_pubkey"));

    const X509_NAME* const subject = X509_get_subject_name(cert.get());
    if (subject == nullptr)
        throw std::runtime_error(openssl_detail("test_cert: X509_get_subject_name"));
    if (!options.common_name.empty()) {
        if (options.common_name.size() > static_cast<std::size_t>(INT_MAX))
            throw std::runtime_error("test_cert: common name is too long");
        if (X509_NAME_add_entry_by_txt(
                const_cast<X509_NAME*>(subject),
                "CN",
                MBSTRING_UTF8,
                reinterpret_cast<const unsigned char*>(options.common_name.data()),
                static_cast<int>(options.common_name.size()),
                -1,
                0) != 1) {
            throw std::runtime_error(openssl_detail("test_cert: add CN"));
        }
    }
    for (const auto& attribute : options.subject_attributes) {
        std::unique_ptr<ASN1_OBJECT, Asn1ObjectDeleter> object(
            OBJ_txt2obj(attribute.first.c_str(), 1));
        if (!object) {
            throw std::runtime_error(openssl_detail(
                "test_cert: OBJ_txt2obj for '" + attribute.first + "'"));
        }
        if (attribute.second.size() > static_cast<std::size_t>(INT_MAX))
            throw std::runtime_error("test_cert: subject attribute is too long");
        const unsigned char* const bytes =
            reinterpret_cast<const unsigned char*>(
                attribute.second.empty() ? "" : attribute.second.data());
        if (X509_NAME_add_entry_by_OBJ(
                const_cast<X509_NAME*>(subject),
                object.get(),
                MBSTRING_UTF8,
                bytes,
                static_cast<int>(attribute.second.size()),
                -1,
                0) != 1) {
            throw std::runtime_error(
                openssl_detail("test_cert: X509_NAME_add_entry_by_OBJ"));
        }
    }
    // X509_get_subject_name() returns the certificate's own subject name
    // structure, which the entries above modified in place; it is already
    // installed as the subject, so there is no need to re-set it (and setting
    // it would free the pointer still held in `subject`).
    std::unique_ptr<X509, X509Deleter> issuer_cert;
    std::unique_ptr<EVP_PKEY, PkeyDeleter> issuer_key;
    if (!options.issuer_cert_pem.empty()) {
        issuer_cert = load_cert_pem(options.issuer_cert_pem);
        issuer_key = load_key_pem(options.issuer_key_pem);
        const X509_NAME* const issuer_name =
            X509_get_subject_name(issuer_cert.get());
        if (issuer_name == nullptr) {
            throw std::runtime_error(
                openssl_detail("test_cert: X509_get_subject_name(issuer)"));
        }
        if (X509_set_issuer_name(cert.get(), issuer_name) != 1)
            throw std::runtime_error(openssl_detail("test_cert: X509_set_issuer_name"));
    } else {
        if (X509_set_issuer_name(cert.get(), subject) != 1)
            throw std::runtime_error(openssl_detail("test_cert: X509_set_issuer_name"));
    }

    if (!options.basic_constraints.empty()) {
        add_extension(cert.get(), NID_basic_constraints,
                      options.basic_constraints);
    }
    if (!options.key_usage.empty())
        add_extension(cert.get(), NID_key_usage, options.key_usage);

    for (const TestCertExtension& extension : options.extensions)
        add_raw_extension(cert.get(), extension.oid, extension.critical, extension.value);

    if (options.add_ski)
        add_ski_extension(cert.get());
    if (options.add_aki) {
        X509* const aki_issuer = issuer_cert ? issuer_cert.get() : cert.get();
        add_aki_extension(cert.get(), aki_issuer, options.aki_keyid_override);
    }

    EVP_PKEY* const signer = issuer_key ? issuer_key.get() : subject_key.get();
    const EVP_MD* const digest = test_digest(options.digest);
    if (X509_sign(cert.get(), signer, digest) <= 0)
        throw std::runtime_error(openssl_detail("test_cert: X509_sign"));

    unsigned char* der = nullptr;
    const int der_len = i2d_X509(cert.get(), &der);
    if (der_len <= 0) {
        if (der != nullptr)
            OPENSSL_free(der);
        throw std::runtime_error(openssl_detail("test_cert: i2d_X509"));
    }
    std::vector<uint8_t> cert_der(der, der + der_len);
    OPENSSL_free(der);

    std::unique_ptr<BIO, BioDeleter> cert_bio(BIO_new(BIO_s_mem()));
    if (!cert_bio)
        throw std::runtime_error(openssl_detail("test_cert: BIO_new cert"));
    if (PEM_write_bio_X509(cert_bio.get(), cert.get()) != 1)
        throw std::runtime_error(openssl_detail("test_cert: PEM_write_bio_X509"));

    std::unique_ptr<BIO, BioDeleter> key_bio(BIO_new(BIO_s_mem()));
    if (!key_bio)
        throw std::runtime_error(openssl_detail("test_cert: BIO_new key"));
    if (PEM_write_bio_PrivateKey(key_bio.get(),
                                 subject_key.get(),
                                 nullptr,
                                 nullptr,
                                 0,
                                 nullptr,
                                 nullptr) != 1) {
        throw std::runtime_error(
            openssl_detail("test_cert: PEM_write_bio_PrivateKey"));
    }

    TestCert result;
    result.cert_pem = bio_string(cert_bio.get());
    result.key_pem = bio_string(key_bio.get());
    result.cert_der = std::move(cert_der);
    return result;
}

} // namespace dqvn_test
