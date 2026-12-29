// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "lotw/LotwTrust.h"

#include "Log.h"

#include <cstddef>
#include <string>
#include <vector>

namespace dqvn::lotw
{
    namespace
    {
        const char*
        validity_name(dqvn::crypto::CertificateValidity validity)
        {
            switch (validity) {
            case dqvn::crypto::CertificateValidity::valid:
                return "valid";
            case dqvn::crypto::CertificateValidity::not_yet_valid:
                return "not_yet_valid";
            case dqvn::crypto::CertificateValidity::expired:
                return "expired";
            }
            return "unknown";
        }

        const char*
        chain_error_name(dqvn::crypto::ChainError error)
        {
            switch (error) {
            case dqvn::crypto::ChainError::none:
                return "none";
            case dqvn::crypto::ChainError::issuer_not_found:
                return "issuer_not_found";
            case dqvn::crypto::ChainError::authority_key_id_mismatch:
                return "authority_key_id_mismatch";
            case dqvn::crypto::ChainError::signature_invalid:
                return "signature_invalid";
            case dqvn::crypto::ChainError::unsupported_signature_algorithm:
                return "unsupported_signature_algorithm";
            case dqvn::crypto::ChainError::not_a_ca:
                return "not_a_ca";
            case dqvn::crypto::ChainError::key_usage_not_ca:
                return "key_usage_not_ca";
            case dqvn::crypto::ChainError::path_length_exceeded:
                return "path_length_exceeded";
            case dqvn::crypto::ChainError::malformed_extension:
                return "malformed_extension";
            case dqvn::crypto::ChainError::untrusted_root:
                return "untrusted_root";
            case dqvn::crypto::ChainError::certificate_cycle:
                return "certificate_cycle";
            case dqvn::crypto::ChainError::chain_too_long:
                return "chain_too_long";
            case dqvn::crypto::ChainError::not_yet_valid:
                return "not_yet_valid";
            case dqvn::crypto::ChainError::expired:
                return "expired";
            }
            return "unknown";
        }

        dqvn::crypto::TrustStore
        build_pinned_store()
        {
            dqvn::crypto::TrustStore store;
            for (const dqvn::crypto::X509Certificate& root : pinned_lotw_roots()) {
                store.add_anchor(root);
                dqvn::Log::debug()
                    << "LotwTrust: pinned root serial=" << root.serial_hex()
                    << " subject=\"" << root.subject_name() << "\"";
            }
            dqvn::Log::debug() << "LotwTrust: pinned trust store has "
                               << store.anchor_count() << " anchors";
            return store;
        }

        void
        log_verify_attempt(
            const dqvn::crypto::TrustStore& store,
            bool historical,
            const dqvn::crypto::X509Certificate& leaf,
            const std::vector<dqvn::crypto::X509Certificate>& intermediates,
            int64_t time,
            const LotwProfileExpectations& expectations)
        {
            dqvn::Log::debug()
                << "LotwTrust: verify leaf serial=" << leaf.serial_hex()
                << " mode=" << (historical ? "historical" : "current")
                << " time=" << time << " intermediates="
                << intermediates.size() << " anchors="
                << store.anchor_count();
            for (const dqvn::crypto::X509Certificate& intermediate : intermediates) {
                dqvn::Log::debug()
                    << "LotwTrust: supplied intermediate serial="
                    << intermediate.serial_hex() << " subject=\""
                    << intermediate.subject_name() << "\"";
            }
            if (expectations.claimed_callsign.has_value()) {
                dqvn::Log::debug() << "LotwTrust: expected callsign="
                                   << *expectations.claimed_callsign;
            }
            if (expectations.qso_date.has_value()) {
                dqvn::Log::debug()
                    << "LotwTrust: expected QSO date="
                    << expectations.qso_date->year << "-"
                    << expectations.qso_date->month << "-"
                    << expectations.qso_date->day;
            }
            if (expectations.dxcc_entity.has_value()) {
                dqvn::Log::debug() << "LotwTrust: expected DXCC entity="
                                   << *expectations.dxcc_entity;
            }
        }

        void
        log_verify_result(const dqvn::crypto::X509Certificate& leaf,
                          const LotwTrustResult& result)
        {
            dqvn::Log::debug()
                << "LotwTrust: result leaf serial=" << leaf.serial_hex()
                << " mode="
                << (result.mode == LotwValidationMode::historical
                        ? "historical"
                        : "current")
                << " verified=" << (result.verified ? "true" : "false")
                << " chain_verified="
                << (result.chain.verified ? "true" : "false")
                << " chain_error=" << chain_error_name(result.chain.error)
                << " chain_len=" << result.chain.chain.size()
                << " expired=" << (result.expired ? "true" : "false")
                << " not_yet_valid="
                << (result.not_yet_valid ? "true" : "false")
                << " valid_at_issuance="
                << (result.valid_at_issuance ? "true" : "false")
                << " profile_valid="
                << (result.profile.valid ? "true" : "false")
                << " profile_error="
                << lotw_profile_error_name(result.profile.error)
                << " detail=\"" << result.detail << "\"";
            if (dqvn::Log::is_enabled(dqvn::Severity::debug)) {
                for (std::size_t i = 0; i < result.chain.chain.size(); ++i) {
                    const char* const validity = i < result.chain.validity.size()
                        ? validity_name(result.chain.validity[i])
                        : "unknown";
                    dqvn::Log::debug()
                        << "LotwTrust: path [" << i << "] serial="
                        << result.chain.chain[i].serial_hex()
                        << " validity=" << validity << " subject=\""
                        << result.chain.chain[i].subject_name() << "\"";
                }
            }
        }

        LotwTrustResult
        verify_with_store(
            const dqvn::crypto::TrustStore& store,
            bool historical,
            const dqvn::crypto::X509Certificate& leaf,
            const std::vector<dqvn::crypto::X509Certificate>& intermediates,
            int64_t time,
            const LotwProfileExpectations& expectations)
        {
            if (dqvn::Log::is_enabled(dqvn::Severity::debug)) {
                log_verify_attempt(store,
                                   historical,
                                   leaf,
                                   intermediates,
                                   time,
                                   expectations);
            }
            LotwTrustResult result;
            result.mode = historical ? LotwValidationMode::historical
                                     : LotwValidationMode::current;
            result.profile = validate_leaf_profile(leaf, expectations);
            if (historical) {
                result.chain =
                    store.verify_historical(leaf, intermediates, time);
            } else {
                result.chain = store.verify(leaf, intermediates, time);
            }
            result.expired = result.chain.expired;
            result.not_yet_valid = result.chain.not_yet_valid;
            result.valid_at_issuance = result.chain.valid_at_issuance;
            result.verified = result.chain.verified && result.profile.valid;
            if (!result.chain.verified) {
                result.detail = result.chain.detail.empty()
                    ? "LoTW certificate chain verification failed"
                    : result.chain.detail;
            } else if (!result.profile.valid) {
                result.detail = result.profile.detail.empty()
                    ? "LoTW certificate profile validation failed"
                    : result.profile.detail;
            } else {
                result.detail.clear();
            }
            if (dqvn::Log::is_enabled(dqvn::Severity::debug)) {
                log_verify_result(leaf, result);
            }
            return result;
        }
    }

    const dqvn::crypto::TrustStore&
    pinned_lotw_trust_store()
    {
        static const dqvn::crypto::TrustStore store = build_pinned_store();
        return store;
    }

    bool
    is_pinned_lotw_root(const dqvn::crypto::X509Certificate& cert)
    {
        return pinned_lotw_trust_store().is_anchor(cert);
    }

    const LotwTrustPolicy&
    LotwTrustPolicy::pinned()
    {
        static const LotwTrustPolicy policy(pinned_lotw_trust_store());
        return policy;
    }

    LotwTrustPolicy::LotwTrustPolicy(const dqvn::crypto::TrustStore& trust_store)
        : trust_store_(trust_store)
    {
    }

    LotwTrustPolicy::LotwTrustPolicy(
        const std::vector<dqvn::crypto::X509Certificate>& anchors)
    {
        for (const dqvn::crypto::X509Certificate& anchor : anchors) {
            trust_store_.add_anchor(anchor);
        }
    }

    const dqvn::crypto::TrustStore&
    LotwTrustPolicy::trust_store() const
    {
        return trust_store_;
    }

    LotwTrustResult
    LotwTrustPolicy::verify_current(
        const dqvn::crypto::X509Certificate& leaf,
        const std::vector<dqvn::crypto::X509Certificate>& intermediates,
        int64_t validation_time,
        const LotwProfileExpectations& expectations) const
    {
        return verify_with_store(trust_store_,
                                 false,
                                 leaf,
                                 intermediates,
                                 validation_time,
                                 expectations);
    }

    LotwTrustResult
    LotwTrustPolicy::verify_historical(
        const dqvn::crypto::X509Certificate& leaf,
        const std::vector<dqvn::crypto::X509Certificate>& intermediates,
        int64_t evaluation_time,
        const LotwProfileExpectations& expectations) const
    {
        return verify_with_store(trust_store_,
                                 true,
                                 leaf,
                                 intermediates,
                                 evaluation_time,
                                 expectations);
    }
}