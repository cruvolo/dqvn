// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_LOTW_LOTWTRUST_H
#define DQVN_LOTW_LOTWTRUST_H

#include "crypto/CertificateChain.h"
#include "crypto/X509Certificate.h"
#include "lotw/LotwProfile.h"

#include <cstdint>
#include <string>
#include <vector>

namespace dqvn::lotw
{
    // The pinned LoTW trust anchors: only the roots from 2015 onward, the
    // 2015 root (serial 83FF0D4BEDE0CB43) and the 2023 root (serial
    // B6DC0911164D9C51), both embedded in lib/src/lotw.  Roots older than
    // 2015 are deliberately not pinned, and Production CA certificates are
    // never pinned: CAs travel with callsign certificates and are supplied
    // to the verifier as untrusted intermediates.
    //
    // Trust updates are explicit source changes.  Never add roots or CAs
    // from a .tq6, .p12, .tbk, or live tqsl store automatically.
    const std::vector<dqvn::crypto::X509Certificate>& pinned_lotw_roots();
    const dqvn::crypto::TrustStore& pinned_lotw_trust_store();
    bool is_pinned_lotw_root(const dqvn::crypto::X509Certificate& cert);

    enum class LotwValidationMode
    {
        // Timed path validation at the caller-supplied attestation/import
        // time.  Every certificate in the path must be valid at that time.
        current,
        // Explicit historical/structural mode.  Signatures, pinning,
        // constraints, and algorithms are still verified, while expiry and
        // not-yet-valid outcomes are recorded instead of rejecting the path.
        historical,
    };

    // Outcome of LoTW chain + profile validation.  `verified` means the
    // pinned-root chain checks and the LoTW leaf profile checks passed; in
    // historical mode it does not imply the path is time-valid, so callers
    // must inspect expired/not_yet_valid (also present in `chain`).
    struct LotwTrustResult
    {
        bool verified = false;
        LotwValidationMode mode = LotwValidationMode::current;
        dqvn::crypto::ChainVerifyResult chain;
        LotwProfileResult profile;
        std::string detail;
        bool expired = false;
        bool not_yet_valid = false;
        bool valid_at_issuance = false;
    };

    // LoTW trust policy over an explicit set of trust anchors.  The
    // production policy is LotwTrustPolicy::pinned(), which pins only the
    // embedded 2015 and 2023 LoTW roots.  The constructor exists so tests
    // and explicit configuration can supply anchors; it never consults
    // system trust stores or certificates carried in user submissions.
    class LotwTrustPolicy
    {
    public:
        static const LotwTrustPolicy& pinned();

        explicit LotwTrustPolicy(const dqvn::crypto::TrustStore& trust_store);
        explicit LotwTrustPolicy(
            const std::vector<dqvn::crypto::X509Certificate>& anchors);

        const dqvn::crypto::TrustStore& trust_store() const;

        // Current-chain validation: build a path from `leaf` through the
        // supplied Production CA intermediates to a pinned root and require
        // every certificate to be valid at `validation_time` (UTC unix epoch
        // seconds).  `validation_time` is the attestation/import time, never
        // a LoTW QSO date.  Profile checks use the QSO window extensions only;
        // the QSO date is never compared with X.509 notBefore/notAfter.
        LotwTrustResult verify_current(
            const dqvn::crypto::X509Certificate& leaf,
            const std::vector<dqvn::crypto::X509Certificate>& intermediates,
            int64_t validation_time,
            const LotwProfileExpectations& expectations = {}) const;

        // Historical/structural validation at `evaluation_time`.  Performs
        // the same chain, signature, pinning, constraint, algorithm, and
        // profile checks, but does not reject on expiry or future validity;
        // the outcome is recorded in expired/not_yet_valid/chain.validity.
        // Never pass a LoTW QSO date as evaluation_time expecting it to be
        // validated as an X.509 instant.
        LotwTrustResult verify_historical(
            const dqvn::crypto::X509Certificate& leaf,
            const std::vector<dqvn::crypto::X509Certificate>& intermediates,
            int64_t evaluation_time,
            const LotwProfileExpectations& expectations = {}) const;

    private:
        dqvn::crypto::TrustStore trust_store_;
    };
}

#endif