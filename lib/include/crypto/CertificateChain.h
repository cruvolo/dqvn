// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_CERTIFICATECHAIN_H
#define DQVN_CRYPTO_CERTIFICATECHAIN_H

#include "crypto/X509Certificate.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dqvn::crypto
{
    // Structured outcome of certificate chain verification.  Structural
    // failures are reported as a ChainError code plus a descriptive detail
    // string; std::runtime_error is reserved for genuine libcrypto failures.
    enum class ChainError
    {
        none,
        issuer_not_found,                  // no issuer candidate with matching name
        authority_key_id_mismatch,         // candidates rejected by AKI/SKI/serial
        signature_invalid,                 // candidate matched but signature failed
        unsupported_signature_algorithm,   // MD5/SHA-1 or unknown signature algorithm
        not_a_ca,                          // CA/root lacks Basic Constraints CA:TRUE
        key_usage_not_ca,                  // CA Key Usage present without keyCertSign
        path_length_exceeded,              // Basic Constraints pathLenConstraint
        malformed_extension,               // malformed BC/KU/AKI/SKI extension DER
        untrusted_root,                    // self-signed root not pinned in the store
        certificate_cycle,                 // chain loops back to an earlier certificate
        chain_too_long,                    // chain exceeds the maximum path length
        not_yet_valid,                     // timed mode: cert not valid yet at time
        expired,                           // timed mode: cert expired at time
    };

    // Validity of one certificate at the validation or evaluation time.
    enum class CertificateValidity
    {
        valid,
        not_yet_valid,
        expired,
    };

    struct ChainVerifyResult
    {
        // True when structural, signature, pinning, constraint, and algorithm
        // checks passed.  In timed mode this also requires every path
        // certificate to be valid at the requested time; in historical mode
        // expiry is recorded in the fields below instead of failing.
        bool verified = false;

        // Structured failure code and human-readable detail naming the
        // offending certificate when a check fails.
        ChainError error = ChainError::none;
        std::string detail;

        // The built path, leaf first and pinned trust anchor last.  On a
        // structural failure this holds the successfully built prefix (at
        // least the leaf) when available.
        std::vector<X509Certificate> chain;

        // Per-certificate validity at the validation time (verify) or
        // evaluation time (verify_historical), aligned with `chain`.
        std::vector<CertificateValidity> validity;

        // Aggregate validity flags at that same time.
        bool expired = false;
        bool not_yet_valid = false;

        // Common validity window of the built path: max(notBefore) and
        // min(notAfter) over all certificates in `chain`.
        int64_t common_not_before = 0;
        int64_t common_not_after = 0;
        bool validity_overlap = false;  // common_not_before <= common_not_after

        // True when every certificate in the built path was valid at the
        // leaf's notBefore() (the leaf's asserted issuance time).  This is
        // independent of the evaluation time: a leaf whose chain was valid at
        // issuance remains historically valid after the issuer and/or root
        // have expired.
        bool valid_at_issuance = false;
    };

    // A set of explicitly pinned X.509 trust-anchor certificates.  Anchors are
    // matched by exact DER equality, never by Subject DN alone; no system or
    // default trust paths are consulted.  Untrusted intermediate certificates
    // are supplied per verification call and never become trusted by being
    // supplied.
    //
    // A configured TrustStore is read-only during verification and may be
    // shared by concurrent verifications once its anchors are configured.
    class TrustStore
    {
    public:
        TrustStore() = default;

        // Pin `cert` as a trust anchor (normally a self-signed root; a caller
        // may also pin an intermediate CA as an explicit trust anchor).  Exact
        // duplicate DER certificates are ignored.
        void add_anchor(const X509Certificate& cert);

        std::size_t anchor_count() const;
        bool is_anchor(const X509Certificate& cert) const;
        const std::vector<X509Certificate>& anchors() const;

        // Timed path validation: build a path from `leaf` through the supplied
        // untrusted `intermediates` to a pinned anchor, and require every
        // certificate on that path (leaf, intermediates, and anchor) to be
        // valid at `validation_time` (UTC unix epoch seconds, inclusive).
        //
        // IMPORTANT: validation_time is the attestation, import, or other
        // chosen X.509 validation instant -- never a LoTW QSO date.  A LoTW
        // QSO date window is independent of X.509 certificate validity; see
        // docs/m7-tqsl-research.md Section 6.  To validate a chain as of the
        // leaf's asserted issuance time, pass leaf.not_before().
        //
        // Issuers are resolved by AKI/SKI and certificate serial first, then
        // by cryptographic signature verification, never by Subject DN alone.
        // CA and anchor certificates must have Basic Constraints CA:TRUE; a
        // Key Usage extension, if present on a CA, must include keyCertSign.
        // Absent Key Usage on a CA is accepted.  Leaf Key Usage requirements
        // are left to caller/profile policy.  Only modern certificate signature
        // algorithms are accepted (SHA-2 with RSA/ECDSA, RSA-PSS with SHA-2,
        // Ed25519/Ed448); MD5 and SHA-1 certificate signatures are rejected
        // with unsupported_signature_algorithm and there is no legacy opt-in.
        ChainVerifyResult verify(const X509Certificate& leaf,
                                 const std::vector<X509Certificate>& intermediates,
                                 int64_t validation_time) const;
        ChainVerifyResult verify(const X509Certificate& leaf,
                                 int64_t validation_time) const;

        // Explicit historical/structural mode.  Performs the same path
        // building, signature, pinning, Basic Constraints, Key Usage,
        // path-length, and signature-algorithm checks as verify(), but does
        // NOT reject a path because a certificate is expired or not yet valid.
        // The expiry outcome is recorded instead:
        //  * `validity`, `expired`, and `not_yet_valid` describe each path
        //    certificate at `evaluation_time`;
        //  * `common_not_before`, `common_not_after`, and `validity_overlap`
        //    describe the path's common validity window;
        //  * `valid_at_issuance` records whether the full path was valid at the
        //    leaf's notBefore().
        // `evaluation_time` is used only to classify expiry status, never as a
        // path validity constraint and never as a LoTW QSO date.
        ChainVerifyResult verify_historical(const X509Certificate& leaf,
                                            const std::vector<X509Certificate>& intermediates,
                                            int64_t evaluation_time) const;
        ChainVerifyResult verify_historical(const X509Certificate& leaf,
                                            int64_t evaluation_time) const;

    private:
        std::vector<X509Certificate> anchors_;
    };
}

#endif