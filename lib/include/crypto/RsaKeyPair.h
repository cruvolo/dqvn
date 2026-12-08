// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_RSAKEYPAIR_H
#define DQVN_CRYPTO_RSAKEYPAIR_H

#include "crypto/KeyPair.h"

#include <cstdint>
#include <istream>
#include <string>
#include <vector>

namespace dqvn::crypto
{
    // An RSA keypair.  Generation requires 2048..4096 bits; the DER constructors
    // and PEM loaders accept 1024..4096, because third-party 1024-bit keys exist
    // and must remain importable -- 1024 bits is below current guidance, so the
    // lower ingest floor is a deliberate interop concession, not an oversight.
    // Neither path accepts a 512-bit or an oversized key.  Unlike the Ed25519
    // keys (which the POC carries as raw 32-byte strings), an RSA key has no
    // single raw form, so the byte representation here is DER: the public key is
    // a SubjectPublicKeyInfo and the private key a traditional (PKCS#1)
    // RSAPrivateKey, as i2d_PrivateKey() emits.  The single-argument constructor
    // and from_public_key() accept those encodings; the PEM loaders accept both
    // the traditional and the PKCS#8 PEM forms.
    //
    // Signatures are RSASSA-PKCS1-v1_5 with SHA-256 (OpenSSL's EVP default for
    // RSA), via the same EVP one-shot plumbing the POC uses for Ed25519.
    class RsaKeyPair : public KeyPair
    {
    public:
        // Generate a fresh keypair of `bits` bits (default 2048).  Throws
        // std::invalid_argument unless 2048 <= bits <= 4096.
        static RsaKeyPair generate(int bits = 2048);

        // Construct from a DER-encoded public key (SPKI; verify-only).  Throws
        // std::invalid_argument if the DER is not an RSA public key or its
        // modulus is outside 1024..4096 bits.
        static RsaKeyPair from_public_key(const std::vector<uint8_t>& public_key_der);

        // Construct from a DER-encoded private key (PKCS#8).  Throws
        // std::invalid_argument if the DER is not an RSA private key or its
        // modulus is outside 1024..4096 bits.
        explicit RsaKeyPair(const std::vector<uint8_t>& private_key_der);

        // Load a private- or public-key PEM from a string, an istream, or a
        // file.  The public-key loaders produce a verify-only keypair.  Throws
        // std::invalid_argument if the PEM holds a different algorithm or its
        // modulus is outside 1024..4096 bits, and std::runtime_error on a
        // malformed or missing input.
        static RsaKeyPair load_private_key_pem(const std::string& pem);
        static RsaKeyPair load_private_key_pem(std::istream& in);
        static RsaKeyPair load_private_key_pem_file(const std::string& path);
        static RsaKeyPair load_public_key_pem(const std::string& pem);
        static RsaKeyPair load_public_key_pem(std::istream& in);
        static RsaKeyPair load_public_key_pem_file(const std::string& path);

        std::string algorithm() const override;
        bool has_private() const override;
        unsigned int bits() const override;
        std::vector<uint8_t> public_key() const override;
        std::vector<uint8_t> private_key() const override;
        // Standard SPKI PEM (see KeyPair::public_key_pem()).
        std::string public_key_pem() const override;

        // Standard PKCS#8 PEM (see KeyPair::private_key_pem()).
        std::string private_key_pem() const override;
        std::vector<uint8_t> sign(const std::vector<uint8_t>& data) const override;
        bool verify(const std::vector<uint8_t>& signature,
                    const std::vector<uint8_t>& data) const override;

        // The full SHA-256 fingerprint of the raw public key modulus (see
        // KeyPair::fingerprint_bytes()).  The rendering and the integer prefix
        // are the base class'.
        std::vector<uint8_t> fingerprint_bytes() const override;

    private:
        // Full constructor used by generate(), the DER constructor, and the
        // loaders.  `private_der` is empty for a verify-only keypair; `bits`
        // is the RSA modulus size in bits.
        RsaKeyPair(bool has_private,
                   std::vector<uint8_t> private_der,
                   std::vector<uint8_t> public_der,
                   unsigned int bits);

        bool private_present_ = false;
        std::vector<uint8_t> private_der_;
        std::vector<uint8_t> public_der_;
        unsigned int bits_ = 0;
    };
}

#endif
