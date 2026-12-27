// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Pure pair validator for two stored submission entries under one match hash
// (docs/m6-plan.md section 7, T50).
//
// The validator resolves the two callsign public keys, recovers the match key
// from the two keyparts, decrypts and authenticates both AES-GCM payloads,
// verifies both callsign signatures over the exact decrypted plaintext bytes,
// parses the bounded plaintext JSON without normalizing any value, checks that
// the two signed payloads describe opposite sides of one QSO, and builds the
// validated QSL base object with each side's transmit band/mode, revision and
// awards.  It never writes a store, never logs a payload, and does not
// recompute the Argon2id match hash.  Throws only for programming errors or
// allocation failures.

#ifndef DQVN_QSLVALIDATOR_H
#define DQVN_QSLVALIDATOR_H

#include <cstddef>
#include <functional>
#include <memory>
#include <string>

#include "HashTree.h"
#include "Qsl.h"
#include "crypto/KeyPair.h"

namespace dqvn
{

    // Typed reasons the pair validator can refuse a pair.
    enum class QslPairValidationReason
    {
        ok = 0,
        match_hash_mismatch,
        same_key_fingerprint,
        key_unavailable,
        invalid_key,
        identical_keyparts,
        zero_match_key,
        invalid_entry_payload,
        invalid_encrypted_payload,
        decryption_failed,
        signature_invalid,
        plaintext_too_large,
        malformed_plaintext_json,
        plaintext_not_object,
        missing_field,
        unknown_field,
        wrong_type,
        invalid_callsign,
        invalid_date,
        invalid_band,
        invalid_mode,
        invalid_satellite,
        invalid_awards,
        same_callsign,
        orientation_mismatch,
        date_mismatch,
        satellite_mismatch,
        invalid_revision
    };

    // Stable lowercase token for a pair validation reason, for logs and tests.
    const char* qsl_pair_validation_reason_name(QslPairValidationReason reason);

    // The result of validating one pair.  `path` names the failing side/field
    // (for example "first.my_call" or "second.awards") and `detail` explains
    // the failure.  On success `qsl` is the validated base object.
    struct QslPairValidationResult
    {
        QslPairValidationReason reason = QslPairValidationReason::ok;
        std::string path;
        std::string detail;
        QslBody qsl;
        // The callsign each validated entry belongs to, in the order the
        // entries were passed to validate_qsl_pair().
        std::string first_callsign;
        std::string second_callsign;

        bool ok() const noexcept { return reason == QslPairValidationReason::ok; }
        // Empty when ok; otherwise "<reason>: <path>: <detail>".
        std::string message() const;
    };

    // Resolve a callsign signing key by its wire fingerprint (URL-safe base64
    // of the 32-byte fingerprint).  Returns nullptr when the key is not held
    // yet; that is the retryable key_unavailable result, never a permanent
    // validation failure.
    using QslCallsignKeyResolver =
        std::function<std::shared_ptr<const crypto::KeyPair>(const std::string& fingerprint_wire)>;

    // Small validation context: the plaintext size bound and the callsign key
    // resolver.
    struct QslPairValidatorContext
    {
        std::size_t max_plaintext_bytes = 1024u * 1024u;
        QslCallsignKeyResolver resolve_key;
    };

    // Validate two stored entries as the two sides of one QSO.  Checks run in
    // the order of docs/m6-plan.md section 7, stopping at the first failure:
    // match hash and fingerprint, key resolution, keyparts, decryption,
    // callsign signatures over the exact plaintext bytes, bounded plaintext
    // parsing, orientation/date/satellite agreement, and QSL base construction.
    QslPairValidationResult validate_qsl_pair(const Entry& first,
                                              const Entry& second,
                                              const QslPairValidatorContext& context = {});

}
#endif // DQVN_QSLVALIDATOR_H
