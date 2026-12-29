// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/CertificateChain.h"

#include "OpenSslRaii.h"
#include "crypto/KeyPair.h"

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <climits>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn::crypto
{
    namespace
    {
        // Maximum number of certificates on a path, counting the leaf and the
        // trust anchor.  A path longer than this is a misconfiguration or an
        // attempted cycle; the cap bounds both work and recursion.
        constexpr std::size_t kMaxChainLength = 16;

        constexpr const char* kBasicConstraintsOid = "2.5.29.19";
        constexpr const char* kKeyUsageOid = "2.5.29.15";
        constexpr const char* kSubjectKeyIdOid = "2.5.29.14";
        constexpr const char* kAuthorityKeyIdOid = "2.5.29.35";

        // KeyUsage bit index of keyCertSign (RFC 5280 section 4.2.1.3).
        constexpr int kKeyUsageBitKeyCertSign = 5;

        // Internal structured-failure control flow.  Thrown only for expected
        // path-validation failures, caught in verify_internal() and turned into
        // a ChainVerifyResult.
        struct ChainFailure
        {
            ChainError error;
            std::string detail;
        };

        [[noreturn]] void
        fail(ChainError error, const std::string& detail)
        {
            throw ChainFailure{error, detail};
        }

        std::string
        openssl_error(const std::string& what)
        {
            return what + ": " + ERR_error_string(ERR_get_error(), nullptr);
        }

        struct CertMetadata
        {
            bool bc_present = false;
            bool bc_ca = false;
            bool bc_has_path_len = false;
            std::uint64_t bc_path_len = 0;
            bool bc_malformed = false;

            bool ku_present = false;
            bool ku_key_cert_sign = false;
            bool ku_malformed = false;

            bool ski_present = false;
            std::vector<uint8_t> ski;
            bool ski_malformed = false;

            bool aki_present = false;
            bool aki_has_keyid = false;
            std::vector<uint8_t> aki_keyid;
            bool aki_has_serial = false;
            std::vector<uint8_t> aki_serial;
            bool aki_malformed = false;
        };

        struct ParsedCert
        {
            const X509Certificate* cert = nullptr;
            detail::X509Ptr x509;
            bool is_anchor = false;
            std::size_t order = 0;
            CertMetadata meta;
        };

        bool
        asn1_integer_bytes(const ASN1_INTEGER* integer, std::vector<uint8_t>& out)
        {
            detail::BignumPtr bn(ASN1_INTEGER_to_BN(integer, nullptr));
            if (!bn) {
                ERR_clear_error();
                return false;
            }
            if (BN_is_negative(bn.get()))
                return false;
            if (BN_is_zero(bn.get())) {
                out.assign(1, 0x00);
                return true;
            }
            const int len = BN_num_bytes(bn.get());
            if (len <= 0) {
                ERR_clear_error();
                return false;
            }
            out.resize(static_cast<std::size_t>(len));
            if (BN_bn2bin(bn.get(), out.data()) != len) {
                ERR_clear_error();
                return false;
            }
            return true;
        }

        void
        parse_basic_constraints(const std::vector<uint8_t>& value,
                                CertMetadata& meta)
        {
            if (value.size() > static_cast<std::size_t>(LONG_MAX)) {
                meta.bc_malformed = true;
                return;
            }
            const unsigned char* p = value.data();
            detail::BasicConstraintsPtr bc(
                d2i_BASIC_CONSTRAINTS(nullptr, &p, static_cast<long>(value.size())));
            if (!bc || p != value.data() + value.size()) {
                ERR_clear_error();
                meta.bc_malformed = true;
                return;
            }
            meta.bc_ca = bc->ca != 0;
            if (bc->pathlen != nullptr) {
                std::uint64_t path_len = 0;
                if (ASN1_INTEGER_get_uint64(&path_len, bc->pathlen) != 1) {
                    ERR_clear_error();
                    meta.bc_malformed = true;
                    return;
                }
                meta.bc_has_path_len = true;
                meta.bc_path_len = path_len;
            }
        }

        void
        parse_key_usage(const std::vector<uint8_t>& value, CertMetadata& meta)
        {
            if (value.size() > static_cast<std::size_t>(LONG_MAX)) {
                meta.ku_malformed = true;
                return;
            }
            const unsigned char* p = value.data();
            detail::Asn1BitStringPtr bits(
                d2i_ASN1_BIT_STRING(nullptr, &p, static_cast<long>(value.size())));
            if (!bits || p != value.data() + value.size()) {
                ERR_clear_error();
                meta.ku_malformed = true;
                return;
            }
            const int bit =
                ASN1_BIT_STRING_get_bit(bits.get(), kKeyUsageBitKeyCertSign);
            if (bit < 0) {
                meta.ku_malformed = true;
                return;
            }
            meta.ku_key_cert_sign = bit != 0;
        }

        void
        parse_ski(const std::vector<uint8_t>& value, CertMetadata& meta)
        {
            if (value.size() > static_cast<std::size_t>(LONG_MAX)) {
                meta.ski_malformed = true;
                return;
            }
            const unsigned char* p = value.data();
            detail::Asn1OctetStringPtr octets(
                d2i_ASN1_OCTET_STRING(nullptr, &p, static_cast<long>(value.size())));
            if (!octets || p != value.data() + value.size()) {
                ERR_clear_error();
                meta.ski_malformed = true;
                return;
            }
            const int len = detail::asn1_string_length(octets.get());
            const unsigned char* const data = ASN1_STRING_get0_data(octets.get());
            if (len <= 0 || data == nullptr) {
                meta.ski_malformed = true;
                return;
            }
            meta.ski_present = true;
            meta.ski.assign(data, data + len);
        }

        void
        parse_aki(const std::vector<uint8_t>& value, CertMetadata& meta)
        {
            if (value.size() > static_cast<std::size_t>(LONG_MAX)) {
                meta.aki_malformed = true;
                return;
            }
            const unsigned char* p = value.data();
            detail::AuthorityKeyIdPtr aki(
                d2i_AUTHORITY_KEYID(nullptr, &p, static_cast<long>(value.size())));
            if (!aki || p != value.data() + value.size()) {
                ERR_clear_error();
                meta.aki_malformed = true;
                return;
            }
            if (aki->keyid != nullptr) {
                const int len = detail::asn1_string_length(aki->keyid);
                const unsigned char* const data = ASN1_STRING_get0_data(aki->keyid);
                if (len <= 0 || data == nullptr) {
                    meta.aki_malformed = true;
                    return;
                }
                meta.aki_has_keyid = true;
                meta.aki_keyid.assign(data, data + len);
            }
            if (aki->serial != nullptr) {
                std::vector<uint8_t> bytes;
                if (!asn1_integer_bytes(aki->serial, bytes)) {
                    meta.aki_malformed = true;
                    return;
                }
                meta.aki_has_serial = true;
                meta.aki_serial = std::move(bytes);
            }
        }

        CertMetadata
        parse_metadata(const X509Certificate& cert)
        {
            CertMetadata meta;
            const std::optional<X509Certificate::Extension> bc =
                cert.extension(kBasicConstraintsOid);
            if (bc.has_value()) {
                meta.bc_present = true;
                parse_basic_constraints(bc->value, meta);
            }
            const std::optional<X509Certificate::Extension> ku =
                cert.extension(kKeyUsageOid);
            if (ku.has_value()) {
                meta.ku_present = true;
                parse_key_usage(ku->value, meta);
            }
            const std::optional<X509Certificate::Extension> ski =
                cert.extension(kSubjectKeyIdOid);
            if (ski.has_value())
                parse_ski(ski->value, meta);
            const std::optional<X509Certificate::Extension> aki =
                cert.extension(kAuthorityKeyIdOid);
            if (aki.has_value()) {
                meta.aki_present = true;
                parse_aki(aki->value, meta);
            }
            return meta;
        }

        detail::X509Ptr
        decode_x509(const X509Certificate& cert)
        {
            const std::vector<uint8_t>& der = cert.der();
            if (der.empty() || der.size() > static_cast<std::size_t>(LONG_MAX)) {
                throw std::runtime_error(
                    "crypto::TrustStore: certificate DER is empty or too large");
            }
            ERR_clear_error();
            const unsigned char* p = der.data();
            detail::X509Ptr x509(
                d2i_X509(nullptr, &p, static_cast<long>(der.size())));
            if (!x509) {
                throw std::runtime_error(
                    openssl_error("crypto::TrustStore: d2i_X509 failed"));
            }
            if (p != der.data() + der.size()) {
                throw std::runtime_error(
                    "crypto::TrustStore: trailing data after certificate DER");
            }
            return x509;
        }

        ParsedCert
        make_parsed(const X509Certificate* cert, bool is_anchor, std::size_t order)
        {
            ParsedCert view;
            view.cert = cert;
            view.x509 = decode_x509(*cert);
            view.is_anchor = is_anchor;
            view.order = order;
            view.meta = parse_metadata(*cert);
            return view;
        }

        const X509_NAME*
        subject_of(const ParsedCert& view)
        {
            const X509_NAME* const name = X509_get_subject_name(view.x509.get());
            if (name == nullptr) {
                throw std::runtime_error(openssl_error(
                    "crypto::TrustStore: X509_get_subject_name failed"));
            }
            return name;
        }

        const X509_NAME*
        issuer_of(const ParsedCert& view)
        {
            const X509_NAME* const name = X509_get_issuer_name(view.x509.get());
            if (name == nullptr) {
                throw std::runtime_error(openssl_error(
                    "crypto::TrustStore: X509_get_issuer_name failed"));
            }
            return name;
        }

        bool
        is_self_issued(const ParsedCert& view)
        {
            return X509_NAME_cmp(subject_of(view), issuer_of(view)) == 0;
        }

        bool
        names_equal(const X509_NAME* a, const X509_NAME* b)
        {
            return X509_NAME_cmp(a, b) == 0;
        }

        std::string
        certificate_label(const ParsedCert& view)
        {
            return "certificate '" + view.cert->subject_name() + "'";
        }

        std::string
        describe(const ParsedCert& view, const std::string& what)
        {
            return certificate_label(view) + ": " + what;
        }

        std::string
        describe_at(const std::vector<const ParsedCert*>& path,
                    std::size_t index,
                    const std::string& what)
        {
            return "chain index " + std::to_string(index) + " ("
                + certificate_label(*path[index]) + "): " + what;
        }

        bool
        has_malformed_metadata(const CertMetadata& meta)
        {
            return meta.bc_malformed || meta.ku_malformed || meta.ski_malformed
                || meta.aki_malformed;
        }

        std::string
        algorithm_name(int nid)
        {
            const char* const sn = OBJ_nid2sn(nid);
            if (sn != nullptr)
                return std::string(sn);
            return "nid " + std::to_string(nid);
        }

        // Modern certificate signature algorithms only.  MD5 and SHA-1
        // certificate signatures (and any unknown algorithm) are rejected;
        // there is deliberately no legacy digest opt-in.
        bool
        signature_algorithm_supported(const ParsedCert& view, std::string& name)
        {
            const int nid = X509_get_signature_nid(view.x509.get());
            name = algorithm_name(nid);
            switch (nid) {
            case NID_sha256WithRSAEncryption:
            case NID_sha384WithRSAEncryption:
            case NID_sha512WithRSAEncryption:
            case NID_ecdsa_with_SHA256:
            case NID_ecdsa_with_SHA384:
            case NID_ecdsa_with_SHA512:
            case NID_ED25519:
            case NID_ED448:
                return true;
            case NID_rsassaPss: {
                int md_nid = NID_undef;
                int pkey_nid = NID_undef;
                int secbits = 0;
                std::uint32_t flags = 0;
                if (X509_get_signature_info(view.x509.get(),
                                            &md_nid,
                                            &pkey_nid,
                                            &secbits,
                                            &flags) != 1) {
                    ERR_clear_error();
                    return false;
                }
                return md_nid == NID_sha256 || md_nid == NID_sha384
                    || md_nid == NID_sha512;
            }
            default:
                return false;
            }
        }

        bool
        verify_signature(X509* child, X509* issuer)
        {
            detail::EvpPkeyPtr pkey(X509_get_pubkey(issuer));
            if (!pkey) {
                throw std::runtime_error(openssl_error(
                    "crypto::TrustStore: X509_get_pubkey failed"));
            }
            const int result = X509_verify(child, pkey.get());
            if (result < 0) {
                throw std::runtime_error(openssl_error(
                    "crypto::TrustStore: X509_verify failed"));
            }
            if (result == 0) {
                ERR_clear_error();
                return false;
            }
            return true;
        }

        bool
        verify_self_signature(const ParsedCert& view)
        {
            return verify_signature(view.x509.get(), view.x509.get());
        }

        // CA constraints required both when selecting an issuer candidate and
        // for every CA/root certificate on the final path.  Leaf constraints
        // are handled separately by the final validation pass.
        ChainError
        check_ca_constraints(const ParsedCert& view, std::string& detail)
        {
            if (has_malformed_metadata(view.meta)) {
                detail = describe(view, "malformed certificate extension");
                return ChainError::malformed_extension;
            }
            if (!view.meta.bc_present || !view.meta.bc_ca) {
                detail = describe(view, "CA certificate lacks Basic Constraints CA:TRUE");
                return ChainError::not_a_ca;
            }
            if (view.meta.ku_present && !view.meta.ku_key_cert_sign) {
                detail = describe(view, "CA Key Usage lacks keyCertSign");
                return ChainError::key_usage_not_ca;
            }
            return ChainError::none;
        }

        void
        validate_path(const std::vector<const ParsedCert*>& path)
        {
            // Every certificate on the path must have well-formed constraints
            // and a supported modern signature algorithm.
            for (std::size_t i = 0; i < path.size(); ++i) {
                const ParsedCert& view = *path[i];
                if (has_malformed_metadata(view.meta)) {
                    fail(ChainError::malformed_extension,
                         describe_at(path, i, "malformed certificate extension"));
                }
                std::string alg;
                if (!signature_algorithm_supported(view, alg)) {
                    fail(ChainError::unsupported_signature_algorithm,
                         describe_at(path,
                                     i,
                                     "unsupported certificate signature algorithm "
                                     + alg));
                }
            }

            // CAs (everything except a non-anchor leaf) must be CA:TRUE and,
            // when Key Usage is present, include keyCertSign.
            for (std::size_t i = 0; i < path.size(); ++i) {
                const ParsedCert& view = *path[i];
                const bool must_be_ca = (i > 0) || view.is_anchor;
                if (!must_be_ca)
                    continue;
                if (!view.meta.bc_present || !view.meta.bc_ca) {
                    fail(ChainError::not_a_ca,
                         describe_at(path,
                                     i,
                                     "CA certificate lacks Basic Constraints CA:TRUE"));
                }
                if (view.meta.ku_present && !view.meta.ku_key_cert_sign) {
                    fail(ChainError::key_usage_not_ca,
                         describe_at(path,
                                     i,
                                     "CA Key Usage lacks keyCertSign"));
                }
            }

            // Basic Constraints pathLenConstraint limits the number of
            // non-self-issued intermediate CA certificates below a CA.
            for (std::size_t i = 0; i < path.size(); ++i) {
                const ParsedCert& view = *path[i];
                const bool must_be_ca = (i > 0) || view.is_anchor;
                if (!must_be_ca || !view.meta.bc_has_path_len)
                    continue;
                std::uint64_t intermediates = 0;
                for (std::size_t j = 1; j < i; ++j) {
                    if (!is_self_issued(*path[j]))
                        ++intermediates;
                }
                if (view.meta.bc_path_len < intermediates) {
                    fail(ChainError::path_length_exceeded,
                         describe_at(path,
                                     i,
                                     "Basic Constraints pathLenConstraint is "
                                     + std::to_string(view.meta.bc_path_len)
                                     + " but path has "
                                     + std::to_string(intermediates)
                                     + " intermediate CA certificate(s)"));
                }
            }

            const ParsedCert& anchor = *path.back();
            if (!anchor.is_anchor) {
                throw std::runtime_error(
                    "crypto::TrustStore: chain did not terminate at a pinned anchor");
            }
            // A self-issued trust anchor must carry a valid self-signature.
            // A pinned non-self-issued intermediate anchor is trusted by
            // configuration and has no parent to check against.
            if (is_self_issued(anchor) && !verify_self_signature(anchor)) {
                fail(ChainError::signature_invalid,
                     describe_at(path,
                                 path.size() - 1,
                                 "trust anchor self-signature does not verify"));
            }
        }

        void
        fill_chain_fields(ChainVerifyResult& result,
                          const std::vector<const ParsedCert*>& path,
                          int64_t time)
        {
            result.chain.clear();
            result.validity.clear();
            result.expired = false;
            result.not_yet_valid = false;
            result.common_not_before = 0;
            result.common_not_after = 0;
            result.validity_overlap = false;
            result.valid_at_issuance = false;
            if (path.empty())
                return;

            const int64_t leaf_not_before = path.front()->cert->not_before();
            int64_t max_not_before = path.front()->cert->not_before();
            int64_t min_not_after = path.front()->cert->not_after();
            bool issuance_valid = true;
            for (const ParsedCert* view : path) {
                const X509Certificate& cert = *view->cert;
                result.chain.push_back(cert);
                const int64_t not_before = cert.not_before();
                const int64_t not_after = cert.not_after();
                if (time < not_before) {
                    result.validity.push_back(CertificateValidity::not_yet_valid);
                    result.not_yet_valid = true;
                } else if (time > not_after) {
                    result.validity.push_back(CertificateValidity::expired);
                    result.expired = true;
                } else {
                    result.validity.push_back(CertificateValidity::valid);
                }
                if (not_before > max_not_before)
                    max_not_before = not_before;
                if (not_after < min_not_after)
                    min_not_after = not_after;
                if (leaf_not_before < not_before || leaf_not_before > not_after)
                    issuance_valid = false;
            }
            result.common_not_before = max_not_before;
            result.common_not_after = min_not_after;
            result.validity_overlap = max_not_before <= min_not_after;
            result.valid_at_issuance = issuance_valid;
        }

        void
        check_timed_validity(const ChainVerifyResult& result,
                             const std::vector<const ParsedCert*>& path)
        {
            for (std::size_t i = 0; i < path.size(); ++i) {
                if (result.validity[i] == CertificateValidity::not_yet_valid) {
                    fail(ChainError::not_yet_valid,
                         describe_at(path,
                                     i,
                                     "certificate is not yet valid at validation time"));
                }
                if (result.validity[i] == CertificateValidity::expired) {
                    fail(ChainError::expired,
                         describe_at(path,
                                     i,
                                     "certificate is expired at validation time"));
                }
            }
        }

        ChainVerifyResult
        verify_internal(const std::vector<X509Certificate>& anchors,
                        const X509Certificate& leaf,
                        const std::vector<X509Certificate>& intermediates,
                        int64_t time,
                        bool historical)
        {
            ChainVerifyResult result;
            std::vector<const ParsedCert*> path;

            std::vector<ParsedCert> pool;
            pool.reserve(anchors.size() + intermediates.size());
            std::size_t order = 0;
            for (const X509Certificate& anchor : anchors) {
                bool duplicate = false;
                for (const ParsedCert& existing : pool) {
                    if (existing.cert->der() == anchor.der()) {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate)
                    pool.push_back(make_parsed(&anchor, true, order++));
            }
            for (const X509Certificate& intermediate : intermediates) {
                bool duplicate = false;
                for (const ParsedCert& existing : pool) {
                    if (existing.cert->der() == intermediate.der()) {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate)
                    pool.push_back(make_parsed(&intermediate, false, order++));
            }
            ParsedCert leaf_view = make_parsed(&leaf, false, order++);

            try {
                const ParsedCert* start = &leaf_view;
                for (const ParsedCert& candidate : pool) {
                    if (candidate.is_anchor
                            && candidate.cert->der() == leaf.der()) {
                        start = &candidate;
                        break;
                    }
                }
                path.push_back(start);

                for (;;) {
                    const ParsedCert& current = *path.back();
                    if (current.is_anchor)
                        break;

                    if (has_malformed_metadata(current.meta)) {
                        fail(ChainError::malformed_extension,
                             describe(current, "malformed certificate extension"));
                    }
                    std::string current_alg;
                    if (!signature_algorithm_supported(current, current_alg)) {
                        fail(ChainError::unsupported_signature_algorithm,
                             describe(current,
                                      "unsupported certificate signature algorithm "
                                      + current_alg));
                    }

                    const X509_NAME* const issuer_name = issuer_of(current);
                    std::size_t name_matches = 0;
                    bool any_aki_pass = false;
                    std::vector<const ParsedCert*> signers;
                    for (const ParsedCert& candidate : pool) {
                        if (candidate.cert->der() == current.cert->der())
                            continue;
                        if (!names_equal(subject_of(candidate), issuer_name))
                            continue;
                        ++name_matches;

                        bool aki_ok = true;
                        if (current.meta.aki_has_keyid) {
                            if (!candidate.meta.ski_malformed
                                    && candidate.meta.ski_present
                                    && candidate.meta.ski
                                           != current.meta.aki_keyid) {
                                aki_ok = false;
                            }
                        }
                        if (aki_ok && current.meta.aki_has_serial
                                && candidate.cert->serial_bytes()
                                       != current.meta.aki_serial) {
                            aki_ok = false;
                        }
                        if (!aki_ok)
                            continue;
                        any_aki_pass = true;
                        if (verify_signature(current.x509.get(),
                                             candidate.x509.get())) {
                            signers.push_back(&candidate);
                        }
                    }

                    if (signers.empty()) {
                        if (is_self_issued(current)) {
                            if (verify_self_signature(current)) {
                                fail(ChainError::untrusted_root,
                                     describe(current,
                                              "self-signed root is not pinned in "
                                              "the trust store"));
                            }
                            if (name_matches == 0) {
                                fail(ChainError::signature_invalid,
                                     describe(current,
                                              "self-signature does not verify"));
                            }
                        }
                        if (name_matches == 0) {
                            fail(ChainError::issuer_not_found,
                                 describe(current,
                                          "issuer certificate not found"));
                        }
                        if (!any_aki_pass) {
                            fail(ChainError::authority_key_id_mismatch,
                                 describe(current,
                                          "issuer candidates do not match "
                                          "AKI/SKI or serial"));
                        }
                        fail(ChainError::signature_invalid,
                             describe(current,
                                      "no issuer candidate verifies the "
                                      "certificate signature"));
                    }

                    const ParsedCert* chosen = nullptr;
                    ChainError constraint_error = ChainError::none;
                    std::string constraint_detail;
                    for (const ParsedCert* candidate : signers) {
                        std::string candidate_detail;
                        const ChainError candidate_error =
                            check_ca_constraints(*candidate, candidate_detail);
                        if (candidate_error != ChainError::none) {
                            if (constraint_error == ChainError::none) {
                                constraint_error = candidate_error;
                                constraint_detail = std::move(candidate_detail);
                            }
                            continue;
                        }
                        if (chosen == nullptr
                                || (candidate->is_anchor && !chosen->is_anchor)
                                || (candidate->is_anchor == chosen->is_anchor
                                    && candidate->order < chosen->order)) {
                            chosen = candidate;
                        }
                    }
                    if (chosen == nullptr) {
                        fail(constraint_error,
                             constraint_detail.empty()
                                 ? "issuer candidate failed CA constraints"
                                 : constraint_detail);
                    }

                    for (const ParsedCert* existing : path) {
                        if (existing->cert->der() == chosen->cert->der()) {
                            fail(ChainError::certificate_cycle,
                                 "certificate chain contains a cycle");
                        }
                    }
                    if (path.size() >= kMaxChainLength) {
                        fail(ChainError::chain_too_long,
                             "certificate chain exceeds maximum length of "
                             + std::to_string(kMaxChainLength));
                    }
                    path.push_back(chosen);
                    if (chosen->is_anchor)
                        break;
                }

                validate_path(path);
                fill_chain_fields(result, path, time);
                if (!historical)
                    check_timed_validity(result, path);

                result.verified = true;
                result.error = ChainError::none;
                result.detail.clear();
            } catch (const ChainFailure& failure) {
                result.verified = false;
                result.error = failure.error;
                result.detail = failure.detail;
                fill_chain_fields(result, path, time);
            }
            return result;
        }
    }

    void
    TrustStore::add_anchor(const X509Certificate& cert)
    {
        for (const X509Certificate& existing : anchors_) {
            if (existing.der() == cert.der())
                return;
        }
        anchors_.push_back(cert);
    }

    std::size_t
    TrustStore::anchor_count() const
    {
        return anchors_.size();
    }

    bool
    TrustStore::is_anchor(const X509Certificate& cert) const
    {
        for (const X509Certificate& existing : anchors_) {
            if (existing.der() == cert.der())
                return true;
        }
        return false;
    }

    const std::vector<X509Certificate>&
    TrustStore::anchors() const
    {
        return anchors_;
    }

    ChainVerifyResult
    TrustStore::verify(const X509Certificate& leaf,
                       const std::vector<X509Certificate>& intermediates,
                       int64_t validation_time) const
    {
        return verify_internal(anchors_,
                               leaf,
                               intermediates,
                               validation_time,
                               false);
    }

    ChainVerifyResult
    TrustStore::verify(const X509Certificate& leaf,
                       int64_t validation_time) const
    {
        const std::vector<X509Certificate> no_intermediates;
        return verify(leaf, no_intermediates, validation_time);
    }

    ChainVerifyResult
    TrustStore::verify_historical(const X509Certificate& leaf,
                                  const std::vector<X509Certificate>& intermediates,
                                  int64_t evaluation_time) const
    {
        return verify_internal(anchors_,
                               leaf,
                               intermediates,
                               evaluation_time,
                               true);
    }

    ChainVerifyResult
    TrustStore::verify_historical(const X509Certificate& leaf,
                                  int64_t evaluation_time) const
    {
        const std::vector<X509Certificate> no_intermediates;
        return verify_historical(leaf, no_intermediates, evaluation_time);
    }
}