// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_AESGCM_H
#define DQVN_CRYPTO_AESGCM_H

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace dqvn::crypto
{
    // AES-256-GCM authenticated encryption, wrapping OpenSSL libcrypto.  This
    // is the library port of generate_iv(), aes_gcm_encrypt(), and the core of
    // decrypt() from the proof of concept (dqvn-poc/dqvn_generator.cpp and
    // dqvn-poc/dqvn_validator.cpp), minus the POC's base64/string parsing and
    // key-fragment XOR.  The scheme is the one the protocol uses to hide QSO
    // payloads: a 256-bit key, a 96-bit IV, and a 128-bit authentication tag.
    //
    // Every method validates its inputs and throws std::invalid_argument on a
    // malformed parameter and std::overflow_error on an input too large to pass
    // to libcrypto; every libcrypto failure is reported as std::runtime_error
    // carrying ERR_error_string()'s description.
    //
    // The *_b64 methods are convenience wrappers for the wire format the POC
    // uses to publish an encrypted submission: the URL-safe base64 without
    // padding (RFC 4648 section 5) of the IV, ciphertext, and tag, joined by
    // ':'.
    class AesGcm
    {
    public:
        // Generate a fresh 96-bit (12-byte) IV from the libcrypto RNG, as the
        // POC's generate_iv() does.  Throws std::runtime_error if RAND_bytes
        // fails.
        static std::vector<uint8_t> generate_iv();

        // AES-256-GCM encrypt `plaintext` under `key` with `iv`, returning the
        // ciphertext and 128-bit authentication tag as a pair.
        //
        // `key` must be 32 bytes (AES-256) and `iv` 12 bytes (96-bit GCM IV).
        // GCM is a stream mode, so the ciphertext is the same length as the
        // plaintext; an empty plaintext yields an empty ciphertext plus a valid
        // tag.
        static std::pair<std::vector<uint8_t>, std::vector<uint8_t>> encrypt(
            const std::vector<uint8_t>& key,
            const std::vector<uint8_t>& iv,
            const std::vector<uint8_t>& plaintext);

        // AES-256-GCM decrypt `ciphertext` under `key` with `iv`, verifying the
        // 128-bit `tag`.  Returns the plaintext, which is the same length as
        // the ciphertext.  Throws std::runtime_error when the tag does not
        // authenticate the ciphertext (tampered ciphertext, wrong key, wrong
        // IV, or wrong tag).
        //
        // `key` must be 32 bytes, `iv` 12 bytes, and `tag` 16 bytes.
        static std::vector<uint8_t> decrypt(
            const std::vector<uint8_t>& key,
            const std::vector<uint8_t>& iv,
            const std::vector<uint8_t>& ciphertext,
            const std::vector<uint8_t>& tag);

        // Encrypt `plaintext` under `key` with a freshly generated IV, then
        // render the components in the POC's wire format: URL-safe base64
        // without padding of the IV, ciphertext, and tag, joined by ':'.
        //
        //     base64url(iv) + ":" + base64url(ciphertext) + ":" + base64url(tag)
        //
        // This is the string decrypt_b64() parses and the same format as the
        // POC's "encrypted_payload" (dqvn-poc/dqvn_generator.cpp).  Throws
        // std::invalid_argument if `key` is not 32 bytes or `plaintext` is too
        // large, and std::runtime_error if the RNG or libcrypto fails.
        static std::string encrypt_b64(const std::vector<uint8_t>& key,
                                       const std::vector<uint8_t>& plaintext);

        // Parse a payload string in the format produced by encrypt_b64() and
        // decrypt it under `key`, verifying the tag.  Returns the plaintext.
        //
        // Throws std::invalid_argument if the string is not exactly three
        // colon-separated base64 fields, or if the IV/tag fields do not decode
        // to the required 12/16 bytes (the ciphertext field may be empty, for
        // an empty plaintext), and std::runtime_error if the tag does not
        // authenticate the ciphertext.
        static std::vector<uint8_t> decrypt_b64(const std::vector<uint8_t>& key,
                                                const std::string& payload);
    };
}

#endif
