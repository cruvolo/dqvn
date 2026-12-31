// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_P384KEYPAIR_H
#define DQVN_CRYPTO_P384KEYPAIR_H

#include "crypto/KeyPair.h"

#include <cstdint>
#include <istream>
#include <string>
#include <vector>

namespace dqvn::crypto
{
    class X509Certificate;

    // A P-384 (secp384r1) keypair, the DQVN identity key algorithm.
    //
    // Curve pinning is mandatory on every path that accepts key material: the
    // key must be an EC key whose group is exactly secp384r1 (384 bits).  A
    // wrong EC curve -- P-256, secp256k1, Brainpool, and every other curve --
    // is rejected with std::invalid_argument naming the curve.  Checking
    // EVP_PKEY_id() alone is not sufficient, because it returns EVP_PKEY_EC
    // for every elliptic curve.  Malformed DER/PEM throws std::runtime_error.
    // Each loaded public point is also verified to be on secp384r1.
    //
    // Key storage is DER, modeled on RsaKeyPair: the public key is a
    // SubjectPublicKeyInfo (i2d_PUBKEY / d2i_PUBKEY) and the private key is an
    // auto-decoded EC private key DER (i2d_PrivateKey emits the traditional
    // ECPrivateKey form; d2i_AutoPrivateKey accepts it and PKCS#8).  The PEM
    // forms are the standard SPKI public-key PEM and PKCS#8 private-key PEM.
    //
    // Fingerprints: the canonical raw public-key form for a P-384 fingerprint
    // (T3) is the 49-byte SEC1 compressed point, 0x02 or 0x03 followed by the
    // 48-byte big-endian X coordinate, normalized from the loaded key
    // regardless of whether its PEM/SPKI carries the compressed or
    // uncompressed point.  The SPKI DER stored by public_key() is key storage,
    // not fingerprint input, and must never be hashed for a fingerprint.
    //
    // Signatures: the protocol form is the fixed 96-byte IEEE P1363 r||s
    // encoding, big-endian, zero-padded to 48 bytes each, low-S canonicalized,
    // and produced deterministically with OpenSSL nonce-type:1.  The ECDSA
    // message digest is SHA-384; this is separate from the fingerprint, which
    // is SHA-256 over the 49-byte SEC1 compressed point.  OpenSSL's internal
    // DER signature is converted inside this class and is never exposed on
    // the wire or in storage.  verify() accepts only the 96-byte P1363 form
    // and rejects high-S, out-of-range, and malformed signatures.
    class P384KeyPair : public KeyPair
    {
    public:
        // Generate a fresh secp384r1 keypair through EVP_PKEY_CTX
        // (ec_paramgen_curve:secp384r1).
        static P384KeyPair generate();

        // Construct from a DER-encoded public key (SPKI; verify-only).  Throws
        // std::invalid_argument if the DER is not a secp384r1 public key, and
        // std::runtime_error on malformed DER.
        static P384KeyPair from_public_key(const std::vector<uint8_t>& public_key_der);

        // Construct from the public key in an X.509 certificate's SPKI
        // (verify-only).  Equivalent to
        // from_public_key(cert.public_key_der()); throws std::invalid_argument
        // for a non-secp384r1 key and std::runtime_error on malformed DER.
        static P384KeyPair from_certificate(const X509Certificate& cert);

        // Construct from a DER-encoded private key (PKCS#8 or traditional EC
        // private key, auto-decoded).  Throws std::invalid_argument if the DER
        // is not a secp384r1 private key, and std::runtime_error on malformed
        // DER.
        explicit P384KeyPair(const std::vector<uint8_t>& private_key_der);

        // Load a private- or public-key PEM from a string, an istream, or a
        // file.  The public-key loaders produce a verify-only keypair.  Throws
        // std::invalid_argument if the PEM holds a different algorithm or
        // curve, and std::runtime_error on a malformed or missing input.  The
        // no-passphrase private-key loaders accept unencrypted keys only and
        // never prompt on stdin: an encrypted key fails with
        // std::runtime_error (use a passphrase-aware loader).
        static P384KeyPair load_private_key_pem(const std::string& pem);
        static P384KeyPair load_private_key_pem(std::istream& in);
        static P384KeyPair load_private_key_pem_file(const std::string& path);
        static P384KeyPair load_public_key_pem(const std::string& pem);
        static P384KeyPair load_public_key_pem(std::istream& in);
        static P384KeyPair load_public_key_pem_file(const std::string& path);

        // Passphrase-aware private-key loaders.  Parsing, passphrase handling,
        // and secret clearing are delegated to KeyPair's algorithm-agnostic
        // passphrase loaders; the decrypted key must be secp384r1 or the load
        // throws std::invalid_argument.  They never prompt on stdin.
        //
        // The string overload copies the passphrase into an internal buffer
        // that is cleared with OPENSSL_cleanse() before returning (success or
        // failure); the caller's original string is not modified.  The
        // callback overload calls the callback at most once, only when the key
        // is encrypted, and clears its returned copy the same way.  Exceptions
        // thrown by the callback propagate to the caller.
        static P384KeyPair load_private_key_pem(const std::string& pem,
                                                const std::string& passphrase);
        static P384KeyPair load_private_key_pem(std::istream& in,
                                                const std::string& passphrase);
        static P384KeyPair load_private_key_pem_file(const std::string& path,
                                                     const std::string& passphrase);
        static P384KeyPair load_private_key_pem(
            const std::string& pem,
            const KeyPair::PassphraseCallback& callback);
        static P384KeyPair load_private_key_pem(
            std::istream& in,
            const KeyPair::PassphraseCallback& callback);
        static P384KeyPair load_private_key_pem_file(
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
        // Sign `data` as deterministic P-384 ECDSA over SHA-384 (nonce-type:1)
        // and return the 96-byte IEEE P1363 r||s signature, low-S normalized.
        // Throws std::invalid_argument for empty data and std::runtime_error
        // when no private key is held or libcrypto fails.
        std::vector<uint8_t> sign(const std::vector<uint8_t>& data) const override;

        // Verify a 96-byte P1363 signature.  Returns false for a wrong length,
        // out-of-range r or s, high-S s, or non-matching signature; throws
        // std::runtime_error only on a genuine libcrypto failure.
        bool verify(const std::vector<uint8_t>& signature,
                    const std::vector<uint8_t>& data) const override;

        // The full SHA-256 fingerprint of the key's normalized 49-byte SEC1
        // compressed public point (see KeyPair::fingerprint_bytes()).  The
        // compressed point is computed from the loaded key, so compressed and
        // uncompressed PEM/SPKI inputs yield the same digest; SPKI DER and the
        // 97-byte uncompressed point are never hashed.
        std::vector<uint8_t> fingerprint_bytes() const override;

    private:
        // Full constructor used by generate(), the DER constructors, and the
        // loaders.  `private_der` is empty for a verify-only keypair; `bits`
        // is 384.
        P384KeyPair(bool has_private,
                    std::vector<uint8_t> private_der,
                    std::vector<uint8_t> public_der,
                    unsigned int bits);

        // Recover the concrete P384KeyPair from a KeyPair generic loader
        // result; throws std::invalid_argument when the loaded key is not
        // P-384.
        static P384KeyPair take_p384_key(std::unique_ptr<KeyPair> key);

        bool private_present_ = false;
        std::vector<uint8_t> private_der_;
        std::vector<uint8_t> public_der_;
        unsigned int bits_ = 0;
    };
}

#endif