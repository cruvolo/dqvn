// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Internal RAII wrappers for the libcrypto objects the crypto module owns.
// Each wrapper is a std::unique_ptr with the matching OpenSSL free function,
// so every owned handle has one owner and is released on every exit path.
// Borrowed handles (for example a name inside an X509) are never wrapped:
// duplicate them with the _dup function first.

#ifndef DQVN_CRYPTO_OPENSSLRAII_H
#define DQVN_CRYPTO_OPENSSLRAII_H

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <memory>

namespace dqvn::crypto::detail
{
    // ASN1_STRING_length() is deprecated in OpenSSL 4.1 in favor of
    // ASN1_STRING_get_length().  Use the newer accessor when the headers
    // provide it and keep working with OpenSSL 3.x.
    inline int
    asn1_string_length(const ASN1_STRING* value)
    {
#if OPENSSL_VERSION_PREREQ(4, 1)
        return ASN1_STRING_get_length(value);
#else
        return ASN1_STRING_length(value);
#endif
    }

    struct BioDeleter
    {
        void operator()(BIO* p) const noexcept { BIO_free(p); }
    };
    using BioPtr = std::unique_ptr<BIO, BioDeleter>;

    struct X509Deleter
    {
        void operator()(X509* p) const noexcept { X509_free(p); }
    };
    using X509Ptr = std::unique_ptr<X509, X509Deleter>;

    struct X509ExtensionDeleter
    {
        void operator()(X509_EXTENSION* p) const noexcept { X509_EXTENSION_free(p); }
    };
    using X509ExtensionPtr = std::unique_ptr<X509_EXTENSION, X509ExtensionDeleter>;

    struct X509NameDeleter
    {
        void operator()(X509_NAME* p) const noexcept { X509_NAME_free(p); }
    };
    using X509NamePtr = std::unique_ptr<X509_NAME, X509NameDeleter>;

    struct EvpPkeyDeleter
    {
        void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
    };
    using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

    struct BignumDeleter
    {
        void operator()(BIGNUM* p) const noexcept { BN_free(p); }
    };
    using BignumPtr = std::unique_ptr<BIGNUM, BignumDeleter>;

    struct Asn1ObjectDeleter
    {
        void operator()(ASN1_OBJECT* p) const noexcept { ASN1_OBJECT_free(p); }
    };
    using Asn1ObjectPtr = std::unique_ptr<ASN1_OBJECT, Asn1ObjectDeleter>;

    struct BasicConstraintsDeleter
    {
        void operator()(BASIC_CONSTRAINTS* p) const noexcept
        {
            BASIC_CONSTRAINTS_free(p);
        }
    };
    using BasicConstraintsPtr =
        std::unique_ptr<BASIC_CONSTRAINTS, BasicConstraintsDeleter>;

    struct AuthorityKeyIdDeleter
    {
        void operator()(AUTHORITY_KEYID* p) const noexcept
        {
            AUTHORITY_KEYID_free(p);
        }
    };
    using AuthorityKeyIdPtr =
        std::unique_ptr<AUTHORITY_KEYID, AuthorityKeyIdDeleter>;

    struct Asn1OctetStringDeleter
    {
        void operator()(ASN1_OCTET_STRING* p) const noexcept
        {
            ASN1_OCTET_STRING_free(p);
        }
    };
    using Asn1OctetStringPtr =
        std::unique_ptr<ASN1_OCTET_STRING, Asn1OctetStringDeleter>;

    struct Asn1BitStringDeleter
    {
        void operator()(ASN1_BIT_STRING* p) const noexcept
        {
            ASN1_BIT_STRING_free(p);
        }
    };
    using Asn1BitStringPtr =
        std::unique_ptr<ASN1_BIT_STRING, Asn1BitStringDeleter>;
}

#endif