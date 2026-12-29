// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "lotw/LotwProfile.h"

#include "Log.h"

#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace dqvn::lotw
{
    namespace
    {
        constexpr const char* kBasicConstraintsOid = "2.5.29.19";
        constexpr const char* kKeyUsageOid = "2.5.29.15";
        constexpr int kKeyUsageBitKeyCertSign = 5;

        bool
        is_ascii_digit(char c)
        {
            return c >= '0' && c <= '9';
        }

        bool
        is_ascii_space(unsigned char c)
        {
            return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
                || c == '\v';
        }

        bool
        is_printable_ascii(const std::string& value)
        {
            for (unsigned char c : value) {
                if (c < 0x20 || c > 0x7e)
                    return false;
            }
            return true;
        }

        bool
        is_leap_year(int year)
        {
            if (year % 400 == 0)
                return true;
            if (year % 100 == 0)
                return false;
            return year % 4 == 0;
        }

        int
        days_in_month(int year, int month)
        {
            switch (month) {
            case 1:
            case 3:
            case 5:
            case 7:
            case 8:
            case 10:
            case 12:
                return 31;
            case 4:
            case 6:
            case 9:
            case 11:
                return 30;
            case 2:
                return is_leap_year(year) ? 29 : 28;
            default:
                return 0;
            }
        }

        int
        parse_digits(const std::string& text, std::size_t start, std::size_t len)
        {
            int value = 0;
            for (std::size_t i = start; i < start + len; ++i) {
                value = value * 10 + (text[i] - '0');
            }
            return value;
        }

        std::string
        format_date(const LotwDate& date)
        {
            std::string year = std::to_string(date.year);
            while (year.size() < 4)
                year.insert(0, "0");
            std::string month = std::to_string(date.month);
            if (month.size() < 2)
                month.insert(0, "0");
            std::string day = std::to_string(date.day);
            if (day.size() < 2)
                day.insert(0, "0");
            return year + "-" + month + "-" + day;
        }

        void
        set_error(LotwProfileResult& result,
                  LotwProfileError error,
                  const std::string& detail)
        {
            result.valid = false;
            result.error = error;
            result.detail = detail;
        }

        LotwProfileResult
        parse_required_date(const dqvn::crypto::X509Certificate& leaf,
                            const std::string& oid,
                            const std::string& field_name,
                            LotwProfileError missing_error,
                            LotwProfileError malformed_error,
                            LotwDate& out)
        {
            LotwProfileResult result;
            const LotwExtensionText text = read_lotw_extension_text(leaf, oid);
            if (text.status == LotwExtensionStatus::absent) {
                set_error(result,
                          missing_error,
                          "LoTW certificate lacks the " + field_name
                              + " extension (" + oid + ")");
                return result;
            }
            if (text.status == LotwExtensionStatus::not_ascii) {
                set_error(result,
                          malformed_error,
                          "LoTW " + field_name + " extension (" + oid
                              + ") is not printable ASCII");
                return result;
            }
            if (text.status == LotwExtensionStatus::too_long) {
                set_error(result,
                          malformed_error,
                          "LoTW " + field_name + " extension (" + oid
                              + ") exceeds "
                              + std::to_string(kMaxLotwExtensionBytes)
                              + " bytes");
                return result;
            }
            const std::optional<LotwDate> parsed = parse_lotw_date(text.value);
            if (!parsed.has_value()) {
                set_error(result,
                          malformed_error,
                          "LoTW " + field_name + " extension (" + oid
                              + ") has invalid date '" + text.value + "'");
                return result;
            }
            out = *parsed;
            result.valid = true;
            return result;
        }

        std::string
        ascii_lower(std::string value)
        {
            for (char& c : value) {
                if (c >= 'A' && c <= 'Z')
                    c = static_cast<char>(c - ('A' - 'a'));
            }
            return value;
        }

        bool
        normalize_dn_component(const std::string& component, std::string& out)
        {
            const std::size_t eq = component.find('=');
            if (eq == std::string::npos || eq == 0)
                return false;
            std::string type = ascii_lower(component.substr(0, eq));
            if (type == "email")
                type = "emailaddress";
            if (type.empty())
                return false;
            out = type + "=" + ascii_lower(component.substr(eq + 1));
            return true;
        }

        std::vector<std::string>
        parse_oneline_dn_components(const std::string& text)
        {
            std::vector<std::string> components;
            if (text.empty() || text[0] != '/')
                return components;
            std::string component;
            for (std::size_t i = 1; i < text.size(); ++i) {
                const char c = text[i];
                if (c == '\\' && i + 1 < text.size()) {
                    component.push_back(text[++i]);
                } else if (c == '/') {
                    if (!component.empty())
                        components.push_back(component);
                    component.clear();
                } else {
                    component.push_back(c);
                }
            }
            if (!component.empty())
                components.push_back(component);
            return components;
        }

        std::vector<std::string>
        parse_rfc2253_dn_components(const std::string& text)
        {
            std::vector<std::string> components;
            std::string component;
            bool quoted = false;
            for (std::size_t i = 0; i < text.size(); ++i) {
                const char c = text[i];
                if (quoted) {
                    if (c == '"') {
                        if (i + 1 < text.size() && text[i + 1] == '"') {
                            component.push_back('"');
                            ++i;
                        } else {
                            quoted = false;
                        }
                    } else if (c == '\\' && i + 1 < text.size()) {
                        component.push_back(text[++i]);
                    } else {
                        component.push_back(c);
                    }
                    continue;
                }
                if (c == '\\' && i + 1 < text.size()) {
                    component.push_back(text[++i]);
                } else if (c == '"') {
                    quoted = true;
                } else if (c == ',') {
                    if (!component.empty())
                        components.push_back(component);
                    component.clear();
                } else {
                    component.push_back(c);
                }
            }
            if (!component.empty())
                components.push_back(component);
            return components;
        }

        bool
        issuer_matches_marker(const dqvn::crypto::X509Certificate& cert,
                              const std::string& issuer_text)
        {
            const std::vector<std::string> marker_components =
                parse_oneline_dn_components(issuer_text);
            const std::vector<std::string> cert_components =
                parse_rfc2253_dn_components(cert.issuer_name());
            if (marker_components.empty()
                || marker_components.size() != cert_components.size()) {
                return false;
            }
            std::vector<std::string> normalized_marker;
            std::vector<std::string> normalized_cert;
            normalized_marker.reserve(marker_components.size());
            normalized_cert.reserve(cert_components.size());
            for (const std::string& component : marker_components) {
                std::string normalized;
                if (!normalize_dn_component(component, normalized))
                    return false;
                normalized_marker.push_back(std::move(normalized));
            }
            for (const std::string& component : cert_components) {
                std::string normalized;
                if (!normalize_dn_component(component, normalized))
                    return false;
                normalized_cert.push_back(std::move(normalized));
            }
            std::sort(normalized_marker.begin(), normalized_marker.end());
            std::sort(normalized_cert.begin(), normalized_cert.end());
            return normalized_marker == normalized_cert;
        }

        bool
        serial_to_uint64(const std::vector<std::uint8_t>& serial,
                         std::uint64_t& out)
        {
            if (serial.size() > sizeof(std::uint64_t))
                return false;
            std::uint64_t value = 0;
            for (std::uint8_t byte : serial)
                value = (value << 8) | static_cast<std::uint64_t>(byte);
            out = value;
            return true;
        }

        const char*
        role_name(LotwCertificateRole role)
        {
            switch (role) {
            case LotwCertificateRole::root:
                return "root";
            case LotwCertificateRole::authority:
                return "authority";
            case LotwCertificateRole::leaf:
                return "leaf";
            case LotwCertificateRole::unknown:
                return "unknown";
            }
            return "unknown";
        }

        void
        fail_profile(LotwProfileResult& result,
                     const dqvn::crypto::X509Certificate& leaf,
                     LotwProfileError error,
                     const std::string& detail)
        {
            set_error(result, error, detail);
            dqvn::Log::debug()
                << "LotwProfile: leaf serial=" << leaf.serial_hex()
                << " rejected: error=" << lotw_profile_error_name(error)
                << " detail=\"" << detail << "\"";
        }
    }

    const char*
    lotw_profile_error_name(LotwProfileError error)
    {
        switch (error) {
        case LotwProfileError::none:
            return "none";
        case LotwProfileError::missing_callsign:
            return "missing_callsign";
        case LotwProfileError::malformed_callsign:
            return "malformed_callsign";
        case LotwProfileError::missing_qso_not_before:
            return "missing_qso_not_before";
        case LotwProfileError::malformed_qso_not_before:
            return "malformed_qso_not_before";
        case LotwProfileError::missing_qso_not_after:
            return "missing_qso_not_after";
        case LotwProfileError::malformed_qso_not_after:
            return "malformed_qso_not_after";
        case LotwProfileError::qso_window_inverted:
            return "qso_window_inverted";
        case LotwProfileError::malformed_dxcc:
            return "malformed_dxcc";
        case LotwProfileError::malformed_superseded_marker:
            return "malformed_superseded_marker";
        case LotwProfileError::malformed_basic_constraints:
            return "malformed_basic_constraints";
        case LotwProfileError::leaf_is_ca:
            return "leaf_is_ca";
        case LotwProfileError::callsign_mismatch:
            return "callsign_mismatch";
        case LotwProfileError::qso_date_outside_window:
            return "qso_date_outside_window";
        case LotwProfileError::dxcc_mismatch:
            return "dxcc_mismatch";
        }
        return "unknown";
    }

    const char*
    lotw_chain_load_error_name(LotwChainLoadError error)
    {
        switch (error) {
        case LotwChainLoadError::none:
            return "none";
        case LotwChainLoadError::invalid_input:
            return "invalid_input";
        case LotwChainLoadError::unknown_component:
            return "unknown_component";
        case LotwChainLoadError::missing_leaf:
            return "missing_leaf";
        case LotwChainLoadError::multiple_leaves:
            return "multiple_leaves";
        case LotwChainLoadError::missing_authority:
            return "missing_authority";
        case LotwChainLoadError::missing_root:
            return "missing_root";
        case LotwChainLoadError::invalid_leaf_profile:
            return "invalid_leaf_profile";
        case LotwChainLoadError::invalid_ca_profile:
            return "invalid_ca_profile";
        }
        return "unknown";
    }

    bool
    operator==(const LotwDate& lhs, const LotwDate& rhs)
    {
        return lhs.year == rhs.year && lhs.month == rhs.month
            && lhs.day == rhs.day;
    }

    bool
    operator!=(const LotwDate& lhs, const LotwDate& rhs)
    {
        return !(lhs == rhs);
    }

    bool
    operator<(const LotwDate& lhs, const LotwDate& rhs)
    {
        if (lhs.year != rhs.year)
            return lhs.year < rhs.year;
        if (lhs.month != rhs.month)
            return lhs.month < rhs.month;
        return lhs.day < rhs.day;
    }

    bool
    operator<=(const LotwDate& lhs, const LotwDate& rhs)
    {
        return !(rhs < lhs);
    }

    bool
    operator>(const LotwDate& lhs, const LotwDate& rhs)
    {
        return rhs < lhs;
    }

    bool
    operator>=(const LotwDate& lhs, const LotwDate& rhs)
    {
        return !(lhs < rhs);
    }

    std::optional<LotwDate>
    parse_lotw_date(const std::string& text)
    {
        std::string digits;
        if (text.size() == 8) {
            digits = text;
        } else if (text.size() == 10 && text[4] == '-' && text[7] == '-') {
            digits = text.substr(0, 4) + text.substr(5, 2) + text.substr(8, 2);
        } else {
            return std::nullopt;
        }
        for (char c : digits) {
            if (!is_ascii_digit(c))
                return std::nullopt;
        }

        const int year = parse_digits(digits, 0, 4);
        const int month = parse_digits(digits, 4, 2);
        const int day = parse_digits(digits, 6, 2);
        if (year < 1 || year > 9999)
            return std::nullopt;
        if (month < 1 || month > 12)
            return std::nullopt;
        if (day < 1 || day > days_in_month(year, month))
            return std::nullopt;
        LotwDate date;
        date.year = year;
        date.month = month;
        date.day = day;
        return date;
    }

    std::string
    canonical_callsign(const std::string& callsign)
    {
        std::size_t begin = 0;
        std::size_t end = callsign.size();
        while (begin < end
               && is_ascii_space(static_cast<unsigned char>(callsign[begin]))) {
            ++begin;
        }
        while (end > begin
               && is_ascii_space(static_cast<unsigned char>(callsign[end - 1]))) {
            --end;
        }
        std::string result;
        result.reserve(end - begin);
        for (std::size_t i = begin; i < end; ++i) {
            char c = callsign[i];
            if (c >= 'a' && c <= 'z')
                c = static_cast<char>(c - ('a' - 'A'));
            result.push_back(c);
        }
        return result;
    }

    bool
    callsigns_equal(const std::string& lhs, const std::string& rhs)
    {
        return canonical_callsign(lhs) == canonical_callsign(rhs);
    }

    LotwExtensionText
    read_lotw_extension_text(const dqvn::crypto::X509Certificate& cert,
                             const std::string& oid,
                             std::size_t max_bytes)
    {
        LotwExtensionText result;
        const std::optional<dqvn::crypto::X509Certificate::Extension> ext =
            cert.extension(oid);
        if (!ext.has_value()) {
            result.status = LotwExtensionStatus::absent;
            return result;
        }
        if (ext->value.size() > max_bytes) {
            result.status = LotwExtensionStatus::too_long;
            dqvn::Log::debug() << "LotwProfile: extension " << oid
                               << " length " << ext->value.size()
                               << " exceeds bound " << max_bytes;
            return result;
        }
        const std::string value(ext->value.begin(), ext->value.end());
        if (!is_printable_ascii(value)) {
            result.status = LotwExtensionStatus::not_ascii;
            dqvn::Log::debug() << "LotwProfile: extension " << oid
                               << " contains non-printable bytes";
            return result;
        }
        result.status = LotwExtensionStatus::present;
        result.value = value;
        return result;
    }

    std::optional<int>
    parse_lotw_dxcc(const std::string& text)
    {
        if (text.empty())
            return std::nullopt;
        std::uint64_t value = 0;
        for (char c : text) {
            if (!is_ascii_digit(c))
                return std::nullopt;
            // Reject values that would overflow before the range check below.
            if (value > static_cast<std::uint64_t>(kDxccEntityMax)) {
                return std::nullopt;
            }
            value = value * 10 + static_cast<std::uint64_t>(c - '0');
        }
        if (value < static_cast<std::uint64_t>(kDxccEntityMin)
            || value > static_cast<std::uint64_t>(kDxccEntityMax)) {
            return std::nullopt;
        }
        return static_cast<int>(value);
    }

    LotwSupersededMarkerResult
    read_superseded_marker(const dqvn::crypto::X509Certificate& cert)
    {
        LotwSupersededMarkerResult result;
        const LotwExtensionText text =
            read_lotw_extension_text(cert, kOidSupercededCertificate);
        if (text.status == LotwExtensionStatus::absent) {
            result.status = LotwSupersededMarkerStatus::absent;
            return result;
        }
        if (text.status == LotwExtensionStatus::not_ascii) {
            result.status = LotwSupersededMarkerStatus::not_ascii;
            result.detail = "LoTW supercededCertificate extension is not printable ASCII";
            return result;
        }
        if (text.status == LotwExtensionStatus::too_long) {
            result.status = LotwSupersededMarkerStatus::too_long;
            result.detail = "LoTW supercededCertificate extension exceeds "
                + std::to_string(kMaxLotwExtensionBytes) + " bytes";
            return result;
        }

        const std::string& value = text.value;
        const std::size_t semicolon = value.rfind(';');
        if (semicolon == std::string::npos || semicolon == 0
            || semicolon + 1 >= value.size()) {
            result.status = LotwSupersededMarkerStatus::malformed;
            result.detail = "LoTW supercededCertificate extension is not "
                "'<issuer>;<serial>'";
            return result;
        }
        const std::string issuer = value.substr(0, semicolon);
        const std::string serial_text = value.substr(semicolon + 1);
        std::uint64_t serial = 0;
        for (char c : serial_text) {
            if (!is_ascii_digit(c)) {
                result.status = LotwSupersededMarkerStatus::malformed;
                result.detail = "LoTW supercededCertificate serial is not decimal";
                return result;
            }
            const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
            if (serial > (UINT64_MAX - digit) / 10) {
                result.status = LotwSupersededMarkerStatus::malformed;
                result.detail = "LoTW supercededCertificate serial overflows";
                return result;
            }
            serial = serial * 10 + digit;
        }
        result.status = LotwSupersededMarkerStatus::present;
        result.marker.issuer = issuer;
        result.marker.serial = serial;
        return result;
    }

    bool
    is_certificate_superseded(
        const dqvn::crypto::X509Certificate& cert,
        const std::vector<dqvn::crypto::X509Certificate>& certificates)
    {
        std::uint64_t serial = 0;
        if (!serial_to_uint64(cert.serial_bytes(), serial))
            return false;
        for (const dqvn::crypto::X509Certificate& candidate : certificates) {
            const LotwSupersededMarkerResult marker =
                read_superseded_marker(candidate);
            if (marker.status == LotwSupersededMarkerStatus::absent)
                continue;
            if (marker.status != LotwSupersededMarkerStatus::present) {
                dqvn::Log::debug()
                    << "LotwProfile: ignoring malformed supercededCertificate "
                       "marker on certificate serial="
                    << candidate.serial_hex() << ": " << marker.detail;
                continue;
            }
            if (marker.marker.serial != serial)
                continue;
            if (issuer_matches_marker(cert, marker.marker.issuer)) {
                dqvn::Log::debug()
                    << "LotwProfile: certificate serial=" << cert.serial_hex()
                    << " is superseded by marker on certificate serial="
                    << candidate.serial_hex();
                return true;
            }
        }
        return false;
    }

    CaStatus
    certificate_ca_status(const dqvn::crypto::X509Certificate& cert)
    {
        const std::optional<dqvn::crypto::X509Certificate::Extension> ext =
            cert.extension(kBasicConstraintsOid);
        if (!ext.has_value())
            return CaStatus::absent;
        if (ext->value.empty()
            || ext->value.size() > static_cast<std::size_t>(LONG_MAX)) {
            return CaStatus::malformed;
        }
        const unsigned char* p = ext->value.data();
        BASIC_CONSTRAINTS* raw = d2i_BASIC_CONSTRAINTS(
            nullptr, &p, static_cast<long>(ext->value.size()));
        if (raw == nullptr || p != ext->value.data() + ext->value.size()) {
            if (raw != nullptr)
                BASIC_CONSTRAINTS_free(raw);
            ERR_clear_error();
            return CaStatus::malformed;
        }
        const bool is_ca = raw->ca != 0;
        BASIC_CONSTRAINTS_free(raw);
        return is_ca ? CaStatus::ca : CaStatus::not_ca;
    }

    const char*
    lotw_ca_profile_error_name(LotwCaProfileError error)
    {
        switch (error) {
        case LotwCaProfileError::none:
            return "none";
        case LotwCaProfileError::not_a_ca:
            return "not_a_ca";
        case LotwCaProfileError::malformed_basic_constraints:
            return "malformed_basic_constraints";
        case LotwCaProfileError::malformed_key_usage:
            return "malformed_key_usage";
        case LotwCaProfileError::key_usage_not_ca:
            return "key_usage_not_ca";
        }
        return "unknown";
    }

    LotwCaProfileResult
    validate_ca_profile(const dqvn::crypto::X509Certificate& cert)
    {
        LotwCaProfileResult result;
        const CaStatus ca_status = certificate_ca_status(cert);
        if (ca_status == CaStatus::malformed) {
            result.valid = false;
            result.error = LotwCaProfileError::malformed_basic_constraints;
            result.detail = "CA certificate has malformed Basic Constraints";
        } else if (ca_status != CaStatus::ca) {
            result.valid = false;
            result.error = LotwCaProfileError::not_a_ca;
            result.detail = ca_status == CaStatus::absent
                ? "CA certificate lacks Basic Constraints (CA:TRUE required)"
                : "CA certificate has Basic Constraints CA:FALSE";
        } else {
            const std::optional<dqvn::crypto::X509Certificate::Extension> ku =
                cert.extension(kKeyUsageOid);
            if (!ku.has_value()) {
                result.valid = true;
                result.error = LotwCaProfileError::none;
            } else if (ku->value.empty()
                       || ku->value.size()
                           > static_cast<std::size_t>(LONG_MAX)) {
                result.valid = false;
                result.error = LotwCaProfileError::malformed_key_usage;
                result.detail =
                    "CA certificate has malformed or empty Key Usage";
            } else {
                const unsigned char* p = ku->value.data();
                ASN1_BIT_STRING* bits = d2i_ASN1_BIT_STRING(
                    nullptr, &p, static_cast<long>(ku->value.size()));
                if (bits == nullptr
                    || p != ku->value.data() + ku->value.size()) {
                    if (bits != nullptr)
                        ASN1_BIT_STRING_free(bits);
                    ERR_clear_error();
                    result.valid = false;
                    result.error = LotwCaProfileError::malformed_key_usage;
                    result.detail = "CA certificate has malformed Key Usage";
                } else {
                    const int bit = ASN1_BIT_STRING_get_bit(
                        bits, kKeyUsageBitKeyCertSign);
                    ASN1_BIT_STRING_free(bits);
                    if (bit < 0) {
                        ERR_clear_error();
                        result.valid = false;
                        result.error =
                            LotwCaProfileError::malformed_key_usage;
                        result.detail =
                            "CA certificate has malformed Key Usage";
                    } else if (bit == 0) {
                        result.valid = false;
                        result.error = LotwCaProfileError::key_usage_not_ca;
                        result.detail =
                            "CA certificate Key Usage lacks keyCertSign";
                    } else {
                        result.valid = true;
                        result.error = LotwCaProfileError::none;
                    }
                }
            }
        }
        if (result.valid) {
            dqvn::Log::debug() << "LotwProfile: CA profile valid serial="
                               << cert.serial_hex();
        } else {
            dqvn::Log::debug()
                << "LotwProfile: CA profile rejected serial="
                << cert.serial_hex() << ": error="
                << lotw_ca_profile_error_name(result.error)
                << " detail=\"" << result.detail << "\"";
        }
        return result;
    }

    LotwProfileResult
    parse_leaf_profile(const dqvn::crypto::X509Certificate& leaf)
    {
        LotwProfileResult result;
        dqvn::Log::debug() << "LotwProfile: parsing leaf serial="
                           << leaf.serial_hex()
                           << " not_before=" << leaf.not_before()
                           << " not_after=" << leaf.not_after();

        const std::optional<std::string> callsign_attr =
            leaf.subject_attribute(kOidAroCallsign);
        if (!callsign_attr.has_value()) {
            fail_profile(result, leaf,
                      LotwProfileError::missing_callsign,
                      "LoTW leaf certificate subject lacks AROcallsign ("
                          + std::string(kOidAroCallsign) + ")");
            return result;
        }
        if (callsign_attr->size() > kMaxLotwExtensionBytes
            || !is_printable_ascii(*callsign_attr)) {
            fail_profile(result, leaf,
                      LotwProfileError::malformed_callsign,
                      "LoTW leaf certificate AROcallsign is not bounded printable ASCII");
            return result;
        }
        const std::string callsign = canonical_callsign(*callsign_attr);
        if (callsign.empty()) {
            fail_profile(result, leaf,
                      LotwProfileError::malformed_callsign,
                      "LoTW leaf certificate AROcallsign is empty");
            return result;
        }

        const CaStatus ca_status = certificate_ca_status(leaf);
        if (ca_status == CaStatus::malformed) {
            fail_profile(result, leaf,
                      LotwProfileError::malformed_basic_constraints,
                      "LoTW leaf certificate has malformed Basic Constraints");
            return result;
        }
        if (ca_status == CaStatus::ca) {
            fail_profile(result, leaf,
                      LotwProfileError::leaf_is_ca,
                      "LoTW callsign certificate has Basic Constraints CA:TRUE");
            return result;
        }

        LotwDate qso_not_before;
        const LotwProfileResult not_before =
            parse_required_date(leaf,
                                kOidQsoNotBefore,
                                "QSONotBeforeDate",
                                LotwProfileError::missing_qso_not_before,
                                LotwProfileError::malformed_qso_not_before,
                                qso_not_before);
        if (!not_before.valid) {
            dqvn::Log::debug()
                << "LotwProfile: leaf serial=" << leaf.serial_hex()
                << " rejected: error="
                << lotw_profile_error_name(not_before.error)
                << " detail=\"" << not_before.detail << "\"";
            return not_before;
        }

        LotwDate qso_not_after;
        const LotwProfileResult not_after =
            parse_required_date(leaf,
                                kOidQsoNotAfter,
                                "QSONotAfterDate",
                                LotwProfileError::missing_qso_not_after,
                                LotwProfileError::malformed_qso_not_after,
                                qso_not_after);
        if (!not_after.valid) {
            dqvn::Log::debug()
                << "LotwProfile: leaf serial=" << leaf.serial_hex()
                << " rejected: error="
                << lotw_profile_error_name(not_after.error)
                << " detail=\"" << not_after.detail << "\"";
            return not_after;
        }

        if (qso_not_after < qso_not_before) {
            fail_profile(result, leaf,
                      LotwProfileError::qso_window_inverted,
                      "LoTW QSO window is inverted: "
                          + format_date(qso_not_before) + " to "
                          + format_date(qso_not_after));
            return result;
        }

        std::optional<int> dxcc_entity;
        const LotwExtensionText dxcc_text =
            read_lotw_extension_text(leaf, kOidDxccEntity);
        if (dxcc_text.status != LotwExtensionStatus::absent) {
            if (dxcc_text.status == LotwExtensionStatus::not_ascii) {
                fail_profile(result, leaf,
                          LotwProfileError::malformed_dxcc,
                          "LoTW dxccEntity extension is not printable ASCII");
                return result;
            }
            if (dxcc_text.status == LotwExtensionStatus::too_long) {
                fail_profile(result, leaf,
                          LotwProfileError::malformed_dxcc,
                          "LoTW dxccEntity extension exceeds "
                              + std::to_string(kMaxLotwExtensionBytes)
                              + " bytes");
                return result;
            }
            const std::optional<int> parsed_dxcc =
                parse_lotw_dxcc(dxcc_text.value);
            if (!parsed_dxcc.has_value()) {
                fail_profile(result, leaf,
                          LotwProfileError::malformed_dxcc,
                          "LoTW dxccEntity extension has invalid entity '"
                              + dxcc_text.value + "'");
                return result;
            }
            dxcc_entity = *parsed_dxcc;
        }

        std::optional<LotwSupersededMarker> marker;
        const LotwSupersededMarkerResult marker_result =
            read_superseded_marker(leaf);
        if (marker_result.status == LotwSupersededMarkerStatus::present) {
            marker = marker_result.marker;
        } else if (marker_result.status != LotwSupersededMarkerStatus::absent) {
            fail_profile(result, leaf,
                      LotwProfileError::malformed_superseded_marker,
                      marker_result.detail);
            return result;
        }

        result.profile.callsign = callsign;
        result.profile.qso_not_before = qso_not_before;
        result.profile.qso_not_after = qso_not_after;
        result.profile.dxcc_entity = dxcc_entity;
        result.profile.superseded_marker = marker;
        result.valid = true;
        result.error = LotwProfileError::none;
        dqvn::Log::debug()
            << "LotwProfile: leaf serial=" << leaf.serial_hex()
            << " parsed callsign=" << result.profile.callsign
            << " qso_window=" << format_date(result.profile.qso_not_before)
            << " to " << format_date(result.profile.qso_not_after)
            << " dxcc="
            << (result.profile.dxcc_entity.has_value()
                    ? std::to_string(*result.profile.dxcc_entity)
                    : std::string("absent"))
            << " superseded_marker="
            << (result.profile.superseded_marker.has_value() ? "present"
                                                             : "absent");
        return result;
    }

    LotwProfileResult
    validate_leaf_profile(const dqvn::crypto::X509Certificate& leaf,
                          const LotwProfileExpectations& expectations)
    {
        if (dqvn::Log::is_enabled(dqvn::Severity::debug)) {
            dqvn::Log::debug()
                << "LotwProfile: validating leaf serial=" << leaf.serial_hex()
                << " claimed_callsign="
                << (expectations.claimed_callsign.has_value()
                        ? *expectations.claimed_callsign
                        : std::string("<none>"))
                << " qso_date="
                << (expectations.qso_date.has_value()
                        ? format_date(*expectations.qso_date)
                        : std::string("<none>"))
                << " dxcc="
                << (expectations.dxcc_entity.has_value()
                        ? std::to_string(*expectations.dxcc_entity)
                        : std::string("<none>"));
        }
        LotwProfileResult result = parse_leaf_profile(leaf);
        if (!result.valid)
            return result;

        if (expectations.claimed_callsign.has_value()) {
            const std::string claimed =
                canonical_callsign(*expectations.claimed_callsign);
            if (!callsigns_equal(claimed, result.profile.callsign)) {
                fail_profile(result, leaf,
                          LotwProfileError::callsign_mismatch,
                          "LoTW certificate callsign '"
                              + result.profile.callsign
                              + "' does not match claimed callsign '"
                              + claimed + "'");
                return result;
            }
        }

        if (expectations.qso_date.has_value()) {
            const LotwDate& qso_date = *expectations.qso_date;
            if (qso_date < result.profile.qso_not_before
                    || qso_date > result.profile.qso_not_after) {
                fail_profile(result, leaf,
                          LotwProfileError::qso_date_outside_window,
                          "QSO date " + format_date(qso_date)
                              + " is outside the certificate QSO window "
                              + format_date(result.profile.qso_not_before)
                              + " to "
                              + format_date(result.profile.qso_not_after));
                return result;
            }
        }

        if (expectations.dxcc_entity.has_value()) {
            if (!result.profile.dxcc_entity.has_value()) {
                fail_profile(result, leaf,
                          LotwProfileError::dxcc_mismatch,
                          "LoTW certificate has no dxccEntity extension; "
                          "claimed DXCC entity "
                              + std::to_string(*expectations.dxcc_entity)
                              + " cannot be matched");
                return result;
            }
            if (*result.profile.dxcc_entity != *expectations.dxcc_entity) {
                fail_profile(result, leaf,
                          LotwProfileError::dxcc_mismatch,
                          "LoTW certificate DXCC entity "
                              + std::to_string(*result.profile.dxcc_entity)
                              + " does not match claimed DXCC entity "
                              + std::to_string(*expectations.dxcc_entity));
                return result;
            }
        }

        result.valid = true;
        result.error = LotwProfileError::none;
        dqvn::Log::debug() << "LotwProfile: leaf serial="
                           << leaf.serial_hex() << " validation passed";
        return result;
    }

    LotwCertificateRole
    classify_lotw_certificate(const dqvn::crypto::X509Certificate& cert)
    {
        const CaStatus ca_status = certificate_ca_status(cert);
        if (ca_status == CaStatus::ca) {
            if (cert.is_self_signed())
                return LotwCertificateRole::root;
            return LotwCertificateRole::authority;
        }
        if (ca_status == CaStatus::not_ca || ca_status == CaStatus::absent) {
            if (cert.subject_attribute(kOidAroCallsign).has_value())
                return LotwCertificateRole::leaf;
        }
        return LotwCertificateRole::unknown;
    }

    namespace
    {
        LotwCertificateBundle
        classify_bundle(
            const std::vector<dqvn::crypto::X509Certificate>& certs,
            const std::string& source)
        {
            LotwCertificateBundle bundle;
            for (const dqvn::crypto::X509Certificate& cert : certs) {
                const LotwCertificateRole role = classify_lotw_certificate(cert);
                dqvn::Log::debug()
                    << "LotwProfile: bundle " << source << " cert serial="
                    << cert.serial_hex() << " role=" << role_name(role)
                    << " subject=\"" << cert.subject_name() << "\"";
                switch (role) {
                case LotwCertificateRole::root:
                    bundle.roots.push_back(cert);
                    break;
                case LotwCertificateRole::authority:
                    bundle.authorities.push_back(cert);
                    break;
                case LotwCertificateRole::leaf:
                    bundle.leaves.push_back(cert);
                    break;
                case LotwCertificateRole::unknown:
                    bundle.unknown.push_back(cert);
                    break;
                }
            }
            dqvn::Log::debug()
                << "LotwProfile: loaded bundle " << source << ": roots="
                << bundle.roots.size() << " authorities="
                << bundle.authorities.size() << " leaves="
                << bundle.leaves.size() << " unknown="
                << bundle.unknown.size();
            return bundle;
        }

        LotwChainLoadResult
        chain_load_failure(LotwChainLoadError error, const std::string& detail)
        {
            LotwChainLoadResult result;
            result.valid = false;
            result.error = error;
            result.detail = detail;
            dqvn::Log::debug()
                << "LotwProfile: chain bundle rejected: error="
                << lotw_chain_load_error_name(error) << " detail=\""
                << detail << "\"";
            return result;
        }

        LotwChainLoadResult
        validate_chain_certs(
            const std::vector<dqvn::crypto::X509Certificate>& certs,
            const std::string& source)
        {
            LotwChainLoadResult result;
            if (certs.empty()) {
                return chain_load_failure(LotwChainLoadError::invalid_input,
                                          "no certificates in " + source);
            }
            result.bundle = classify_bundle(certs, source);
            if (!result.bundle.unknown.empty()) {
                const dqvn::crypto::X509Certificate& bad =
                    result.bundle.unknown.front();
                return chain_load_failure(
                    LotwChainLoadError::unknown_component,
                    "certificate serial=" + bad.serial_hex() + " subject=\""
                        + bad.subject_name() + "\" in " + source
                        + " is not a LoTW root, Production CA, or callsign "
                          "certificate");
            }
            if (result.bundle.leaves.empty()) {
                return chain_load_failure(
                    LotwChainLoadError::missing_leaf,
                    "no LoTW callsign (leaf) certificate in " + source);
            }
            if (result.bundle.leaves.size() > 1) {
                return chain_load_failure(
                    LotwChainLoadError::multiple_leaves,
                    "expected one LoTW callsign certificate in " + source
                        + ", found "
                        + std::to_string(result.bundle.leaves.size()));
            }
            if (result.bundle.authorities.empty()) {
                return chain_load_failure(
                    LotwChainLoadError::missing_authority,
                    "no LoTW Production CA certificate in " + source);
            }
            if (result.bundle.roots.empty()) {
                return chain_load_failure(
                    LotwChainLoadError::missing_root,
                    "no LoTW root certificate in " + source);
            }
            const LotwProfileResult leaf_profile =
                parse_leaf_profile(result.bundle.leaves.front());
            if (!leaf_profile.valid) {
                return chain_load_failure(
                    LotwChainLoadError::invalid_leaf_profile,
                    "leaf certificate serial="
                        + result.bundle.leaves.front().serial_hex() + ": "
                        + leaf_profile.detail);
            }
            for (const dqvn::crypto::X509Certificate& authority :
                 result.bundle.authorities) {
                const LotwCaProfileResult ca_profile =
                    validate_ca_profile(authority);
                if (!ca_profile.valid) {
                    return chain_load_failure(
                        LotwChainLoadError::invalid_ca_profile,
                        "authority serial=" + authority.serial_hex() + ": "
                            + ca_profile.detail);
                }
            }
            for (const dqvn::crypto::X509Certificate& root :
                 result.bundle.roots) {
                const LotwCaProfileResult ca_profile =
                    validate_ca_profile(root);
                if (!ca_profile.valid) {
                    return chain_load_failure(
                        LotwChainLoadError::invalid_ca_profile,
                        "root serial=" + root.serial_hex() + ": "
                            + ca_profile.detail);
                }
            }
            result.valid = true;
            result.error = LotwChainLoadError::none;
            dqvn::Log::debug()
                << "LotwProfile: chain bundle valid source=" << source
                << " leaf_serial=" << result.bundle.leaves.front().serial_hex()
                << " authorities=" << result.bundle.authorities.size()
                << " roots=" << result.bundle.roots.size();
            return result;
        }
    }

    LotwCertificateBundle
    load_lotw_pem_bundle(const std::string& pem)
    {
        const std::vector<dqvn::crypto::X509Certificate> certs =
            dqvn::crypto::X509Certificate::load_pem_bundle(pem);
        return classify_bundle(certs, "pem");
    }

    LotwCertificateBundle
    load_lotw_pem_bundle_file(const std::string& path)
    {
        const std::vector<dqvn::crypto::X509Certificate> certs =
            dqvn::crypto::X509Certificate::load_pem_bundle_file(path);
        return classify_bundle(certs, "file " + path);
    }

    LotwChainLoadResult
    load_lotw_chain_bundle(const std::string& pem)
    {
        try {
            const std::vector<dqvn::crypto::X509Certificate> certs =
                dqvn::crypto::X509Certificate::load_pem_bundle(pem);
            return validate_chain_certs(certs, "pem");
        } catch (const std::exception& e) {
            return chain_load_failure(
                LotwChainLoadError::invalid_input,
                std::string("cannot load LoTW chain bundle: ") + e.what());
        }
    }

    LotwChainLoadResult
    load_lotw_chain_bundle_file(const std::string& path)
    {
        try {
            const std::vector<dqvn::crypto::X509Certificate> certs =
                dqvn::crypto::X509Certificate::load_pem_bundle_file(path);
            return validate_chain_certs(certs, "file " + path);
        } catch (const std::exception& e) {
            return chain_load_failure(
                LotwChainLoadError::invalid_input,
                "cannot load LoTW chain bundle from '" + path + "': "
                    + e.what());
        }
    }
}
