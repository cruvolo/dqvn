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
    class X509Certificate;

    // Digest selection for the explicit-digest RSA PKCS#1 v1.5 sign/verify
    // methods.  SHA-256 is the normal DQVN signature digest and is what the
    // KeyPair sign()/verify() overrides use.  SHA-1 exists only for LoTW
    // QSO/CRQ compatibility (#128); it is never an identity-key digest.  MD5
    // is deliberately not offered.
    enum class RsaDigest
    {
        sha1,
        sha256,
    };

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
    // Signatures are RSASSA-PKCS1-v1_5.  The KeyPair sign()/verify() overrides
    // use SHA-256 (OpenSSL's EVP default for RSA), via the same EVP one-shot
    // plumbing the POC uses for Ed25519; the explicit-digest overloads accept
    // SHA-256 or SHA-1 (SHA-1 only for LoTW-format signatures).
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

        // Construct from the RSA public key in an X.509 certificate's SPKI
        // (verify-only).  Equivalent to from_public_key(cert.public_key_der());
        // preserves the 1024..4096-bit ingest range, so LoTW 1024-bit leaf
        // keys import, and throws std::invalid_argument for a non-RSA key or
        // an out-of-range modulus.
        static RsaKeyPair from_certificate(const X509Certificate& cert);

        // Construct from a DER-encoded private key (PKCS#8).  Throws
        // std::invalid_argument if the DER is not an RSA private key or its
        // modulus is outside 1024..4096 bits.
        explicit RsaKeyPair(const std::vector<uint8_t>& private_key_der);

        // Load a private- or public-key PEM from a string, an istream, or a
        // file.  The public-key loaders produce a verify-only keypair.  Throws
        // std::invalid_argument if the PEM holds a different algorithm or its
        // modulus is outside 1024..4096 bits, and std::runtime_error on a
        // malformed or missing input.  The no-passphrase private-key loaders
        // accept unencrypted keys only and never prompt on stdin: an encrypted
        // key fails with std::runtime_error (use a passphrase-aware loader).
        static RsaKeyPair load_private_key_pem(const std::string& pem);
        static RsaKeyPair load_private_key_pem(std::istream& in);
        static RsaKeyPair load_private_key_pem_file(const std::string& path);
        static RsaKeyPair load_public_key_pem(const std::string& pem);
        static RsaKeyPair load_public_key_pem(std::istream& in);
        static RsaKeyPair load_public_key_pem_file(const std::string& path);

        // Passphrase-aware private-key loaders.  Accept unencrypted PKCS#8 or
        // PKCS#1 PEM, encrypted PKCS#8 (PBES2/PBKDF2), and legacy DEK-Info
        // "RSA PRIVATE KEY" PEM (including 3DES, loading OpenSSL 3's legacy
        // provider when available).  They never prompt on stdin.  The parsing,
        // passphrase handling, and secret clearing are implemented by
        // KeyPair's algorithm-agnostic passphrase loaders; these concrete
        // overloads require the decrypted key to be RSA.
        //
        // The string overload copies the passphrase into an internal buffer
        // that is cleared with OPENSSL_cleanse() before returning (success or
        // failure); the caller's original string is not modified.  The
        // callback overload calls the callback at most once, only when the key
        // is encrypted, and clears its returned copy the same way.  Exceptions
        // thrown by the callback propagate to the caller.
        static RsaKeyPair load_private_key_pem(const std::string& pem,
                                               const std::string& passphrase);
        static RsaKeyPair load_private_key_pem(std::istream& in,
                                               const std::string& passphrase);
        static RsaKeyPair load_private_key_pem_file(const std::string& path,
                                                    const std::string& passphrase);
        static RsaKeyPair load_private_key_pem(
            const std::string& pem,
            const KeyPair::PassphraseCallback& callback);
        static RsaKeyPair load_private_key_pem(
            std::istream& in,
            const KeyPair::PassphraseCallback& callback);
        static RsaKeyPair load_private_key_pem_file(
            const std::string& path,
            const KeyPair::PassphraseCallback& callback);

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

        // Explicit-digest RSASSA-PKCS1-v1_5 sign/verify.  Throws
        // std::invalid_argument for an unsupported digest value; sign()
        // without a private key throws std::runtime_error.
        std::vector<uint8_t> sign(const std::vector<uint8_t>& data,
                                  RsaDigest digest) const;
        bool verify(const std::vector<uint8_t>& signature,
                    const std::vector<uint8_t>& data,
                    RsaDigest digest) const;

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

        // Recover the concrete RsaKeyPair from a KeyPair generic loader result;
        // throws std::invalid_argument when the loaded key is not RSA.
        static RsaKeyPair take_rsa_key(std::unique_ptr<KeyPair> key);

        bool private_present_ = false;
        std::vector<uint8_t> private_der_;
        std::vector<uint8_t> public_der_;
        unsigned int bits_ = 0;
    };
}

#endif
