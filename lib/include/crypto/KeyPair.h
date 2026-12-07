// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_KEYPAIR_H
#define DQVN_CRYPTO_KEYPAIR_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

// Opaque libcrypto types, forward-declared so this header needs no OpenSSL
// includes.
typedef struct evp_md_st EVP_MD;
typedef struct evp_pkey_st EVP_PKEY;

namespace dqvn::crypto
{
    // The algorithm() string of the only identity algorithm.  Node keys,
    // client keys, and callsign keys are all Ed25519; RSA is for LoTW
    // certificates only and is never an identity key.  A caller that holds a
    // key of an unspecified make (the hello validator, the handshake loaders)
    // tests KeyPair::algorithm() against this value, so every check agrees on
    // what may be an identity key.  A separate decision would widen the rule;
    // until then there is one algorithm and one value.
    constexpr const char* kIdentityAlgorithm = "ed25519";

    // A public/private keypair, the base of the library's signing identities.
    // The concrete subclasses are Ed25519KeyPair (raw 32-byte keys, as used
    // throughout the POC) and RsaKeyPair (DER-encoded keys).  A keypair may
    // hold only the public key (as loaded from a public-key PEM): such an
    // object can verify signatures but sign() throws std::runtime_error.
    //
    // Subclasses provide key generation, PEM loading, and construction from
    // raw key bytes; this base supplies the shared one-shot EVP sign/verify
    // plumbing, ported from the POC's sign_data() (dqvn-poc/dqvn_generator.cpp)
    // and validate_decrypted_string() (dqvn-poc/dqvn_validator.cpp).  It also
    // supplies algorithm-agnostic PEM loaders, for a caller that holds a key
    // of an unspecified make (a peer or trust-store key, say) and cannot know
    // whether it is Ed25519 or RSA beforehand.
    class KeyPair
    {
    public:
        virtual ~KeyPair() = default;

        // Algorithm identifier: "ed25519" or "rsa".
        virtual std::string algorithm() const = 0;

        // True if a private key is present (i.e. this object can sign).
        virtual bool has_private() const = 0;

        // The size of the key in bits, matching libcrypto's EVP_PKEY_bits():
        // 256 for Ed25519, the RSA modulus size (2048..4096 as generated,
        // 1024..4096 when loaded) for RSA.
        virtual unsigned int bits() const = 0;

        // The public key, and the private key if present.  The byte
        // representation is subclass-specific: raw 32-byte keys for Ed25519,
        // DER (SPKI for the public, PKCS#8 for the private) for RSA.
        // private_key() throws std::runtime_error when only the public key is
        // held.
        virtual std::vector<uint8_t> public_key() const = 0;
        virtual std::vector<uint8_t> private_key() const = 0;

        // The public key as a PEM string: a "-----BEGIN PUBLIC KEY-----"
        // SubjectPublicKeyInfo block as libcrypto's PEM_write_bio_PUBKEY()
        // emits.  This is the form the POC publishes in a submission's
        // "publicKey" field (dqvn-poc/dqvn_generator.cpp) and the form the
        // load_public_key_pem() loaders accept, so public_key_pem()
        // round-trips through them.  Unlike public_key(), whose byte form is
        // subclass-specific, the PEM format is uniform across algorithms.
        // Throws std::runtime_error if libcrypto fails to render the key.
        virtual std::string public_key_pem() const = 0;

        // The private key as a PKCS#8 PEM string.  This is the inverse of the
        // load_private_key_pem() loaders: private_key_pem() round-trips through
        // them.  Throws std::runtime_error if no private key is held or if
        // libcrypto fails to render the key.
        virtual std::string private_key_pem() const = 0;

        // Sign `data` and return the signature, or verify that `signature` is
        // a valid signature of `data` under this keypair's public key.
        // verify() returns false for a signature that does not match and
        // throws only on a genuine libcrypto failure (as in the POC).  sign()
        // throws std::invalid_argument for empty data and std::runtime_error
        // when no private key is held.
        virtual std::vector<uint8_t> sign(const std::vector<uint8_t>& data) const = 0;
        virtual bool verify(const std::vector<uint8_t>& signature,
                            const std::vector<uint8_t>& data) const = 0;

        // --- algorithm-agnostic PEM loaders ----------------------------------

        // Load a key from a PEM string without knowing its algorithm: the
        // type is read from the PEM and dispatched to the matching subclass,
        // so the result is an Ed25519KeyPair or an RsaKeyPair (returned as the
        // abstract base).  The public-key loader produces a verify-only
        // keypair, the private-key loader one that can sign.  These are the
        // subclass loaders' counterparts for a caller that does not already
        // know what it holds; an algorithm these classes do not implement
        // throws std::invalid_argument.  A malformed PEM throws
        // std::runtime_error; an RSA key whose modulus is outside the loader
        // policy throws std::invalid_argument, as RsaKeyPair's own loaders do.
        static std::unique_ptr<KeyPair> load_public_key_pem(const std::string& pem);
        static std::unique_ptr<KeyPair> load_private_key_pem(const std::string& pem);

        // --- shared low-level helpers (public; usable from subclass
        //     anonymous-namespace helpers and external code) ----------------

        // Format an OpenSSL error string with the operation name, matching
        // the POC's ERR_error_string()/ERR_get_error() idiom.
        static std::string openssl_error(const char* what);

        // Parse a PEM string as a private key, verify its algorithm matches
        // `expected_pkey_id`, and return the EVP_PKEY.  The caller takes
        // ownership (must free with EVP_PKEY_free).  Throws
        // std::invalid_argument if the PEM holds a different algorithm and
        // std::runtime_error on any other libcrypto failure.
        static EVP_PKEY* pem_read_private_key(const std::string& pem,
                                              int expected_pkey_id);

        // Same as pem_read_private_key() but reads a public-key PEM via
        // PEM_read_bio_PUBKEY().
        static EVP_PKEY* pem_read_public_key(const std::string& pem,
                                             int expected_pkey_id);

    protected:
        // One-shot EVP sign/verify, shared by the subclasses.  `md` is the
        // digest for hashed schemes (RSA passes EVP_sha256()); Ed25519 signs
        // directly and passes nullptr, as in the POC.  Both throw
        // std::runtime_error (with the OpenSSL error string) on any libcrypto
        // failure; evp_verify() returns false for a non-matching signature.
        static std::vector<uint8_t> evp_sign(EVP_PKEY* pkey,
                                             const std::vector<uint8_t>& data,
                                             const EVP_MD* md);
        static bool evp_verify(EVP_PKEY* pkey,
                               const std::vector<uint8_t>& signature,
                               const std::vector<uint8_t>& data,
                               const EVP_MD* md);

        // Render `pkey`'s public key as a PEM SubjectPublicKeyInfo string via
        // PEM_write_bio_PUBKEY(), the inverse of the load_public_key_pem()
        // path.  Shared by the subclasses' public_key_pem() overrides.  Throws
        // std::runtime_error (with the OpenSSL error string) on any libcrypto
        // failure.
        static std::string pem_public_key(EVP_PKEY* pkey);

        // Render `pkey`'s private key as a PKCS#8 PEM string via
        // PEM_write_bio_PKCS8PrivateKey(), the inverse of the
        // load_private_key_pem() path.  Shared by the subclasses'
        // private_key_pem() overrides.  Throws std::runtime_error (with the
        // OpenSSL error string) on any libcrypto failure.
        static std::string pem_private_key(EVP_PKEY* pkey);
    };
}

#endif
