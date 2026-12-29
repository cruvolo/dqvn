// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_LOTW_LOTWPROFILE_H
#define DQVN_LOTW_LOTWPROFILE_H

#include "crypto/X509Certificate.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace dqvn::lotw
{
    // ARRL LoTW custom OIDs under 1.3.6.1.4.1.12348.1 (see tqsl
    // src/tqsllib.cpp and docs/m7-tqsl-research.md Section 6).  The
    // AROcallsign attribute lives in the subject DN; the other four are
    // certificate extensions whose raw extnValue content is ASCII text.
    inline constexpr const char* kOidAroCallsign = "1.3.6.1.4.1.12348.1.1";
    inline constexpr const char* kOidQsoNotBefore = "1.3.6.1.4.1.12348.1.2";
    inline constexpr const char* kOidQsoNotAfter = "1.3.6.1.4.1.12348.1.3";
    inline constexpr const char* kOidDxccEntity = "1.3.6.1.4.1.12348.1.4";
    inline constexpr const char* kOidSupercededCertificate =
        "1.3.6.1.4.1.12348.1.5";

    // Bounds applied to LoTW extension text.  tqsl reads these values into
    // 256-byte buffers (255 characters plus NUL), so anything longer is not
    // a value tqsl itself could have produced or consumed.
    inline constexpr std::size_t kMaxLotwExtensionBytes = 255;

    // DXCC entity numbers are small positive integers ("291" for the United
    // States).  The upper bound is deliberately generous but still bounded
    // so a malformed decimal string is rejected as non-numeric data.
    inline constexpr int kDxccEntityMin = 1;
    inline constexpr int kDxccEntityMax = 9999;

    // A date-only value as used by the LoTW QSO window extensions and the
    // ADIF/LoTW date fields.  Unlike a unix timestamp it has no time of day
    // and is completely independent of X.509 notBefore/notAfter.
    struct LotwDate
    {
        int year = 0;
        int month = 0;
        int day = 0;
    };

    bool operator==(const LotwDate& lhs, const LotwDate& rhs);
    bool operator!=(const LotwDate& lhs, const LotwDate& rhs);
    bool operator<(const LotwDate& lhs, const LotwDate& rhs);
    bool operator<=(const LotwDate& lhs, const LotwDate& rhs);
    bool operator>(const LotwDate& lhs, const LotwDate& rhs);
    bool operator>=(const LotwDate& lhs, const LotwDate& rhs);

    // Strict parser for the two LoTW date forms, YYYYMMDD and YYYY-MM-DD.
    // Returns std::nullopt for a wrong shape, a non-digit, a year outside
    // 1..9999, a month outside 1..12, or an impossible calendar day such as
    // 2021-02-31 or 2023-02-29.  (tqsl's tqsl_initDate() accepts those
    // impossible days, so this parser is deliberately stricter.)
    std::optional<LotwDate> parse_lotw_date(const std::string& text);

    // Canonical callsign form used for all LoTW callsign comparisons: trim
    // leading and trailing ASCII whitespace and uppercase ASCII 'a'..'z'.
    // Portable suffixes such as "K2CR/3" are preserved; callsigns are never
    // assumed to be alphanumeric.  Comparison is then exact equality.
    std::string canonical_callsign(const std::string& callsign);
    bool callsigns_equal(const std::string& lhs, const std::string& rhs);

    // Result of reading a LoTW extension as bounded printable ASCII text.
    enum class LotwExtensionStatus
    {
        present,
        absent,
        not_ascii,
        too_long,
    };

    struct LotwExtensionText
    {
        LotwExtensionStatus status = LotwExtensionStatus::absent;
        std::string value;

        bool present() const
        {
            return status == LotwExtensionStatus::present;
        }
    };

    // Read a LoTW custom extension's raw extnValue content as ASCII text.
    // LoTW extension values are plain ASCII (tqsl's tqsl_get_cert_ext() copies
    // the OCTET STRING bytes without ASN.1-decoding them); bytes outside
    // 0x20..0x7e, including NUL, are reported as not_ascii.
    LotwExtensionText read_lotw_extension_text(
        const dqvn::crypto::X509Certificate& cert,
        const std::string& oid,
        std::size_t max_bytes = kMaxLotwExtensionBytes);

    // Strict decimal parser for dxccEntity with kDxccEntityMin..Max bounds.
    std::optional<int> parse_lotw_dxcc(const std::string& text);

    // The supercededCertificate extension value is "<issuer>;<serial>", where
    // issuer is an X.509 oneline name and serial is a decimal integer.  It is
    // carried by a newer certificate and names the older certificate it
    // supersedes (tqsl openssl_cert.cpp:1056).
    struct LotwSupersededMarker
    {
        std::string issuer;
        std::uint64_t serial = 0;
    };

    enum class LotwSupersededMarkerStatus
    {
        present,
        absent,
        malformed,
        not_ascii,
        too_long,
    };

    struct LotwSupersededMarkerResult
    {
        LotwSupersededMarkerStatus status = LotwSupersededMarkerStatus::absent;
        LotwSupersededMarker marker;
        std::string detail;
    };

    LotwSupersededMarkerResult read_superseded_marker(
        const dqvn::crypto::X509Certificate& cert);

    // Basic Constraints CA flag.  LoTW CAs and roots carry CA:TRUE; LoTW
    // callsign leaves are non-CA.  A missing Basic Constraints extension is
    // reported separately from malformed DER.
    enum class CaStatus
    {
        ca,
        not_ca,
        absent,
        malformed,
    };

    CaStatus certificate_ca_status(const dqvn::crypto::X509Certificate& cert);

    // Parsed LoTW callsign-certificate profile.  The QSO window is the
    // callsign/license eligibility period and is independent of the
    // certificate's X.509 notBefore/notAfter.
    struct LotwLeafProfile
    {
        std::string callsign;  // canonical AROcallsign
        LotwDate qso_not_before;
        LotwDate qso_not_after;
        std::optional<int> dxcc_entity;
        std::optional<LotwSupersededMarker> superseded_marker;
    };

    enum class LotwProfileError
    {
        none,
        missing_callsign,
        malformed_callsign,
        missing_qso_not_before,
        malformed_qso_not_before,
        missing_qso_not_after,
        malformed_qso_not_after,
        qso_window_inverted,
        malformed_dxcc,
        malformed_superseded_marker,
        malformed_basic_constraints,
        leaf_is_ca,
        callsign_mismatch,
        qso_date_outside_window,
        dxcc_mismatch,
    };

    struct LotwProfileResult
    {
        bool valid = false;
        LotwProfileError error = LotwProfileError::none;
        std::string detail;
        LotwLeafProfile profile;
    };

    // Lowercase stable name for a LotwProfileError, used in debug logging.
    const char* lotw_profile_error_name(LotwProfileError error);

    // Parse the LoTW profile fields from a callsign (leaf) certificate:
    // AROcallsign (never CN), QSONotBeforeDate, QSONotAfterDate, optional
    // dxccEntity, optional supercededCertificate marker, and a non-CA Basic
    // Constraints check.  This makes no X.509 validity or chain-trust
    // decision; see dqvn::lotw::LotwTrustPolicy for that.
    LotwProfileResult parse_leaf_profile(
        const dqvn::crypto::X509Certificate& leaf);

    // Caller expectations for a QSO using an LoTW callsign certificate.  Each
    // field is optional and checked only when supplied.  qso_date is compared
    // only against the QSO date-range extensions, never against X.509
    // notBefore/notAfter.
    struct LotwProfileExpectations
    {
        std::optional<std::string> claimed_callsign;
        std::optional<LotwDate> qso_date;
        std::optional<int> dxcc_entity;
    };

    // Parse the leaf profile and apply the supplied expectations.
    LotwProfileResult validate_leaf_profile(
        const dqvn::crypto::X509Certificate& leaf,
        const LotwProfileExpectations& expectations = {});

    // Role classification for LoTW PEM material.  Classification never
    // establishes trust; it only identifies what a certificate appears to be.
    enum class LotwCertificateRole
    {
        root,       // self-signed CA:TRUE
        authority,  // CA:TRUE but not self-signed
        leaf,       // non-CA with an AROcallsign subject attribute
        unknown,    // anything else, including malformed constraints
    };

    LotwCertificateRole classify_lotw_certificate(
        const dqvn::crypto::X509Certificate& cert);

    struct LotwCertificateBundle
    {
        std::vector<dqvn::crypto::X509Certificate> roots;
        std::vector<dqvn::crypto::X509Certificate> authorities;
        std::vector<dqvn::crypto::X509Certificate> leaves;
        std::vector<dqvn::crypto::X509Certificate> unknown;
    };

    // Load and classify every certificate in a concatenated PEM bundle, as
    // stored by tqsl's certs/root, certs/authorities, and certs/user files.
    // The loader throws the same actionable errors as X509Certificate for
    // empty, missing, or malformed input; it never trusts an embedded root.
    LotwCertificateBundle load_lotw_pem_bundle(const std::string& pem);
    LotwCertificateBundle load_lotw_pem_bundle_file(const std::string& path);
}

#endif