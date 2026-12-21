// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// In-memory test certificates: self-signed certificate generation with
// libcrypto, so TLS tests need no openssl binary and no certificate files.

#include "test_support.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <memory>
#include <stdexcept>
#include <string>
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
    return result;
}

} // namespace dqvn_test
