// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_X509CERTIFICATE_H
#define DQVN_CRYPTO_X509CERTIFICATE_H

#include "crypto/RsaKeyPair.h"

#include <cstddef>
#include <cstdint>
#include <istream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// Opaque libcrypto type, forward-declared so this header needs no OpenSSL
// includes.
typedef struct x509_st X509;

namespace dqvn::crypto
{
    // A parsed X.509 certificate, retained as its raw DER along with the
    // fields extracted from it.  The object is an immutable value type:
    // parsing produces a value and copies share the same data.  It never
    // writes to disk, prompts, or uses the legacy OpenSSL error-ignoring
    // callbacks.
    //
    // Input is bounded before any libcrypto parser sees it.  Every loader
    // takes a `max_bytes` bound on the total input (DER bytes for from_der*(),
    // PEM text for load_pem*()); the default bounds are kMaxDerBytes and
    // kMaxPemBytes.  Input larger than the bound throws std::invalid_argument.
    //
    // Parsing contract:
    //  * Empty input, oversized input, invalid or non-numeric OID strings,
    //    a single-certificate PEM holding more than one certificate, and DER
    //    with trailing bytes throw std::invalid_argument.
    //  * A libcrypto parse or conversion failure (malformed DER, malformed PEM
    //    with a certificate header) throws std::runtime_error carrying
    //    ERR_error_string(ERR_get_error()) for the failed call; a negative
    //    serial throws std::runtime_error as well.
    //  * A PEM bundle that contains no certificate throws std::invalid_argument.
    //  * A missing or unreadable file throws std::runtime_error.
    //
    // No trust decisions are made here: this class parses and exposes data.
    // Pinned-root and chain validation policy belongs to the trust-store layer.
    class X509Certificate
    {
    public:
        // Default input caps: 1 MiB is far larger than any single X.509
        // certificate, and 4 MiB covers a PEM bundle of many certificates while
        // still bounding untrusted input.
        static constexpr std::size_t kMaxDerBytes = 1024 * 1024;
        static constexpr std::size_t kMaxPemBytes = 4 * 1024 * 1024;

        // An X.509 extension as stored in the certificate.  `oid` is the
        // canonical numeric dotted form ("2.5.29.19", "1.3.6.1.4.1.12348.1.2"),
        // `value` is the raw extnValue OCTET STRING content with no inner
        // ASN.1 decoding (LoTW custom extension values are plain ASCII text,
        // while standard extensions hold DER), and `critical` is the extension's
        // critical flag.
        struct Extension
        {
            std::string oid;
            bool critical = false;
            std::vector<uint8_t> value;
        };

        // Parse a single DER certificate from a byte vector, a binary string,
        // a stream, or a file.  The input must be exactly one DER X.509
        // certificate with no trailing bytes; the raw input DER is retained
        // verbatim by der().
        static X509Certificate from_der(const std::vector<uint8_t>& der,
                                        std::size_t max_bytes = kMaxDerBytes);
        static X509Certificate from_der(const std::string& der,
                                        std::size_t max_bytes = kMaxDerBytes);
        static X509Certificate from_der(std::istream& in,
                                        std::size_t max_bytes = kMaxDerBytes);
        static X509Certificate from_der_file(const std::string& path,
                                             std::size_t max_bytes = kMaxDerBytes);

        // Parse a single PEM certificate from a string, stream, or file.
        // Exactly one certificate must be present: PEM holding zero
        // certificates throws std::invalid_argument, as does PEM holding more
        // than one certificate (use load_pem_bundle() for a bundle).  The
        // retained DER is libcrypto's encoding of the parsed certificate.
        static X509Certificate load_pem(const std::string& pem,
                                        std::size_t max_bytes = kMaxPemBytes);
        static X509Certificate load_pem(std::istream& in,
                                        std::size_t max_bytes = kMaxPemBytes);
        static X509Certificate load_pem_file(const std::string& path,
                                             std::size_t max_bytes = kMaxPemBytes);

        // Parse every certificate in a PEM bundle from a string, stream, or
        // file, in bundle order.  The input must hold at least one
        // certificate and may hold several concatenated PEM blocks (as tqsl's
        // certs/root and certs/authorities files do).  Any non-certificate text
        // before or between certificates that libcrypto skips is ignored, but a
        // malformed certificate block throws std::runtime_error.
        static std::vector<X509Certificate> load_pem_bundle(
            const std::string& pem,
            std::size_t max_bytes = kMaxPemBytes);
        static std::vector<X509Certificate> load_pem_bundle(
            std::istream& in,
            std::size_t max_bytes = kMaxPemBytes);
        static std::vector<X509Certificate> load_pem_bundle_file(
            const std::string& path,
            std::size_t max_bytes = kMaxPemBytes);

        // The raw DER encoding of the certificate.
        const std::vector<uint8_t>& der() const;

        // Subject and issuer distinguished names rendered in RFC 2253 form
        // (X509_NAME_print_ex() with XN_FLAG_RFC2253), for example
        // "CN=Chris Ruvolo" or "O=American Radio Relay League,CN=Chris Ruvolo".
        const std::string& subject_name() const;
        const std::string& issuer_name() const;

        // The first commonName (OID 2.5.4.3) attribute of the subject, or
        // std::nullopt when the subject has none.  LoTW leaf certificates use
        // the holder's name here, not the callsign; the callsign lives in the
        // AROcallsign subject attribute.
        std::optional<std::string> common_name() const;

        // The first subject attribute with the given numeric OID, or
        // std::nullopt when absent.  The OID must be numeric dotted form (for
        // example "1.3.6.1.4.1.12348.1.1" for LoTW's AROcallsign); a named OID
        // such as "CN" or any other invalid OID string throws
        // std::invalid_argument.
        std::optional<std::string> subject_attribute(const std::string& oid) const;

        // The certificate serial number as an unsigned big-endian magnitude
        // with no sign-padding byte: the encoding is minimal, and serial zero
        // is the single byte 0x00.  No signed long conversion is performed, so
        // serials wider than 64 bits (such as LoTW's 20-byte CA serials) are
        // returned intact.  serial_hex() renders the same bytes as lowercase
        // hexadecimal with no leading zeros (except "00" for zero).
        const std::vector<uint8_t>& serial_bytes() const;
        std::string serial_hex() const;

        // Validity bounds as UTC unix epoch seconds (seconds since
        // 1970-01-01T00:00:00Z), negative for dates before 1970.
        int64_t not_before() const;
        int64_t not_after() const;

        // The subject public key as a DER SubjectPublicKeyInfo (SPKI), for any
        // key algorithm.
        const std::vector<uint8_t>& public_key_der() const;

        // The subject public key converted to an RSA keypair (verify-only).
        // Throws std::invalid_argument when the certificate's key is not RSA or
        // its modulus is outside RsaKeyPair's supported 1024..4096-bit range.
        RsaKeyPair rsa_public_key() const;

        // Look up the first extension with the given numeric dotted OID,
        // returning its critical flag and raw value, or std::nullopt when the
        // certificate has no such extension.  An invalid OID string throws
        // std::invalid_argument.
        std::optional<Extension> extension(const std::string& oid) const;

        // SHA-256 fingerprint of the DER-encoded certificate (the standard
        // X.509 certificate fingerprint), and of the SPKI DER public key (the
        // subject public key fingerprint).  Both are 32-byte digests.
        const std::vector<uint8_t>& fingerprint() const;
        const std::vector<uint8_t>& public_key_fingerprint() const;

        // Verify this certificate's signature with `issuer`'s public key.
        // Returns true for a valid signature and false for a mismatch; throws
        // std::runtime_error only when libcrypto reports an internal failure.
        bool verify_signed_by(const X509Certificate& issuer) const;

        // True when the certificate is self-signed: subject and issuer names
        // are identical and the signature verifies under the certificate's own
        // public key.  Returns false otherwise; throws std::runtime_error only
        // when libcrypto reports an internal failure.
        bool is_self_signed() const;

    private:
        // Build the parsed value from a libcrypto certificate.  `cert` is
        // borrowed for the duration of the constructor; the caller retains
        // ownership through its RAII wrapper.
        X509Certificate(std::vector<uint8_t> der, X509* cert);

        std::vector<uint8_t> der_;
        std::string subject_name_;
        std::string issuer_name_;
        std::vector<std::pair<std::string, std::string>> subject_attributes_;
        std::vector<uint8_t> serial_bytes_;
        int64_t not_before_ = 0;
        int64_t not_after_ = 0;
        std::vector<uint8_t> public_key_der_;
        std::vector<Extension> extensions_;
        std::vector<uint8_t> fingerprint_;
        std::vector<uint8_t> public_key_fingerprint_;
    };
}

#endif