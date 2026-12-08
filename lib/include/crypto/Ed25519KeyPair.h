// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_ED25519KEYPAIR_H
#define DQVN_CRYPTO_ED25519KEYPAIR_H

#include "crypto/KeyPair.h"

#include <cstdint>
#include <istream>
#include <string>
#include <vector>

namespace dqvn::crypto
{
    // An Ed25519 keypair.  Keys are the raw 32-byte form used throughout the
    // POC (dqvn-poc/dqvn_generator.cpp): generate_keypair() and sign_data()
    // operate on raw keys, and get_public_key() derives the public key from
    // the private one.  The single-argument constructor and from_public_key()
    // accept those same raw bytes; the PEM loaders accept standard PKCS#8 /
    // SPKI PEM.
    class Ed25519KeyPair : public KeyPair
    {
    public:
        // Generate a fresh keypair (POC generate_keypair()).
        static Ed25519KeyPair generate();

        // Construct from a raw 32-byte public key (verify-only).  Throws
        // std::invalid_argument if the length is not 32.  Note that libcrypto
        // does not validate Ed25519 raw public-key points at construction
        // (EVP_PKEY_new_raw_public_key accepts any 32 bytes and the public
        // checks are no-ops), so an off-curve key is accepted here and only
        // fails verification: verify() returns false for it.
        static Ed25519KeyPair from_public_key(const std::vector<uint8_t>& public_key);

        // Construct from a raw 32-byte private key, deriving the public key as
        // the POC's get_public_key() does.  Throws std::invalid_argument if
        // the length is not 32.
        explicit Ed25519KeyPair(const std::vector<uint8_t>& private_key);

        // Load a private- or public-key PEM (PKCS#8 / SPKI) from a string, an
        // istream, or a file.  The public-key loaders produce a verify-only
        // keypair.  Throws std::invalid_argument if the PEM holds a different
        // algorithm and std::runtime_error on a malformed or missing input.
        static Ed25519KeyPair load_private_key_pem(const std::string& pem);
        static Ed25519KeyPair load_private_key_pem(std::istream& in);
        static Ed25519KeyPair load_private_key_pem_file(const std::string& path);
        static Ed25519KeyPair load_public_key_pem(const std::string& pem);
        static Ed25519KeyPair load_public_key_pem(std::istream& in);
        static Ed25519KeyPair load_public_key_pem_file(const std::string& path);

        std::string algorithm() const override;
        bool has_private() const override;
        unsigned int bits() const override;
        std::vector<uint8_t> public_key() const override;
        std::vector<uint8_t> private_key() const override;
        // Standard SPKI PEM (see KeyPair::public_key_pem()).  For Ed25519 the
        // PEM body is the base64 of the 44-byte SPKI DER wrapping the raw
        // 32-byte public key, byte-identical to the POC's hand-built publicKey
        // field.
        std::string public_key_pem() const override;

        // The private key as a PKCS#8 PEM string, the inverse of
        // load_private_key_pem().  Throws std::runtime_error if no private key
        // is present or if libcrypto fails to render the key.
        std::string private_key_pem() const override;
        std::vector<uint8_t> sign(const std::vector<uint8_t>& data) const override;
        bool verify(const std::vector<uint8_t>& signature,
                    const std::vector<uint8_t>& data) const override;

        // The full SHA-256 fingerprint of the raw public key (see
        // KeyPair::fingerprint_bytes()).  The raw 32-byte form is hashed
        // directly; the rendering and the integer prefix are the base class'.
        std::vector<uint8_t> fingerprint_bytes() const override;

    private:
        // Full constructor used by generate(), the raw-key constructor, and
        // the loaders.  `private_bytes` is empty for a verify-only keypair.
        Ed25519KeyPair(bool has_private,
                       std::vector<uint8_t> private_bytes,
                       std::vector<uint8_t> public_bytes);

        bool private_present_ = false;
        std::vector<uint8_t> private_bytes_;
        std::vector<uint8_t> public_bytes_;
    };
}

#endif
