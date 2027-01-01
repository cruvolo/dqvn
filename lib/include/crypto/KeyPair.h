// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_CRYPTO_KEYPAIR_H
#define DQVN_CRYPTO_KEYPAIR_H

#include <cstdint>
#include <functional>
#include <istream>
#include <memory>
#include <string>
#include <vector>

// Opaque libcrypto types, forward-declared so this header needs no OpenSSL
// includes.
typedef struct evp_md_st EVP_MD;
typedef struct evp_pkey_st EVP_PKEY;

namespace dqvn::crypto
{
    class X509Certificate;

    // The algorithm() string of the only identity algorithm.  Node keys,
    // client keys, and callsign keys are all P-384; RSA is for LoTW
    // certificates only and is never an identity key.  A caller that holds a
    // key of an unspecified make (the hello validator, the handshake loaders)
    // tests KeyPair::algorithm() against this value, so every check agrees on
    // what may be an identity key.  A separate decision would widen the rule;
    // until then there is one algorithm and one value.
    constexpr const char* kIdentityAlgorithm = "p384";

    // A public/private keypair, the base of the library's signing identities.
    // The concrete subclasses are P384KeyPair (the identity algorithm,
    // DER-encoded secp384r1 keys), RsaKeyPair (DER-encoded LoTW keys), and the
    // legacy Ed25519KeyPair (raw 32-byte keys, pending removal).  A keypair may
    // hold only the public key (as loaded from a public-key PEM): such an
    // object can verify signatures but sign() throws std::runtime_error.
    //
    // Subclasses provide key generation, PEM loading, and construction from
    // raw key bytes; this base supplies the shared one-shot EVP sign/verify
    // plumbing, ported from the POC's sign_data() (dqvn-poc/dqvn_generator.cpp)
    // and validate_decrypted_string() (dqvn-poc/dqvn_validator.cpp).  It also
    // supplies algorithm-agnostic PEM loaders (including passphrase-aware
    // private-key loading) and generic SPKI/certificate public-key loading,
    // for a caller that holds a key of an unspecified make (a peer or
    // trust-store key, say) and cannot know whether it is P-384 or RSA
    // beforehand.
    class KeyPair
    {
    public:
        virtual ~KeyPair() = default;
        KeyPair() = default;
        KeyPair(const KeyPair&) = default;
        KeyPair& operator=(const KeyPair&) = default;

        // Algorithm identifier: "p384" for the identity algorithm, "rsa" for LoTW,
        // and "ed25519" only on the legacy Ed25519KeyPair.
        virtual std::string algorithm() const = 0;

        // True if a private key is present (i.e. this object can sign).
        virtual bool has_private() const = 0;

        // The size of the key in bits, matching libcrypto's EVP_PKEY_bits():
        // 384 for P-384, the RSA modulus size (2048..4096 as generated,
        // 1024..4096 when loaded) for RSA.
        virtual unsigned int bits() const = 0;

        // The public key, and the private key if present.  The byte
        // representation is subclass-specific: DER for P-384 and RSA (SPKI for
        // the public key and the subclass's private-key DER), raw 32-byte keys
        // for the legacy Ed25519KeyPair.  private_key() throws
        // std::runtime_error when only the public key is held.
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

        // --- fingerprint -----------------------------------------------------

        // SHA-256 of the key's raw public-key byte form: the normalized 49-byte SEC1
        // compressed point for P-384, the raw 32-byte key for Ed25519, the raw
        // modulus for RSA.  The byte form that is hashed differs per subclass,
        // so the digest differs per subclass by construction, but all are taken
        // from public key material only and none needs the private key.
        //
        // fingerprint_bytes() is the full 256-bit digest.  fingerprint_int() is
        // its first 64 bits, and fingerprint() renders those 64 bits.  The
        // integer is a convenience key for an in-memory cache (the key id to
        // KeyPair map), not a security identifier: a peer that can choose keys
        // can find two keys sharing a 64-bit fingerprint in about 2^32
        // evaluations (a birthday collision over the truncated output), or grind
        // one that matches a particular fingerprint in about 2^64.  That is a
        // limit of the truncation, not of SHA-256, which keeps its full strength
        // in fingerprint_bytes(); a caller that keys a cache on the integer must
        // still verify the full public key before trusting an entry.
        //
        // Both the full digest and the integer are computed once and cached: a
        // keypair is immutable.
        //
        // fingerprint() renders the integer as lowercase hexadecimal in four
        // groups of four digits, e.g. "1a2b 3c4d 5e6f 7081"; fingerprint_long()
        // renders the full digest in the same style, sixteen groups.  The
        // integer is a view of the first four groups, so a caller can parse a
        // fingerprint string back to the value that hashes to itself:
        //
        //     key >> 32  is the first four bytes of the digest
        //     key & 0xffffffff  is the next four
        std::string fingerprint() const;
        std::string fingerprint_long() const;
        uint64_t fingerprint_int() const;

        // The full fingerprint as it travels on the wire: the URL-safe base64
        // (RFC 4648 section 5, no padding) of fingerprint_bytes(), 43
        // characters.  This is the form the protocol's `publicKeyFingerprint`
        // fields carry (protocol.md), and it is the same encoding matchHash
        // uses for its 32-byte digest, so a fingerprint and a match hash read
        // alike on the wire.  fingerprint() and fingerprint_long() remain the
        // human-readable hex renderings for logs and cache keys; only this one
        // is a wire format, so a change to it is a protocol change.
        std::string fingerprint_wire() const;

        // The full SHA-256 fingerprint as a 32-byte buffer.  Each subclass
        // hashes its own raw public-key form and caches the result.
        virtual std::vector<uint8_t> fingerprint_bytes() const = 0;

        // Parse `fingerprint` ("1a2b 3c4d 5e6f 7081" in the fingerprint() form;
        // whitespace anywhere is optional and hex digits are case-insensitive)
        // into the uint64_t fingerprint_int() returns.  Used by callers that
        // carry a fingerprint string where a KeyPair is not at hand, so a
        // fingerprint can be reconstructed for a lookup in a cache keyed by
        // KeyPair.  Throws std::invalid_argument when the text is too long, too
        // short, or not hexadecimal; an empty string is too short.
        //
        // Exposed here for the same reason the fingerprint itself is: it is
        // crypto-agnostic, and a caller sorting or comparing key ids should not
        // have to pick a subclass to do it.
        static uint64_t fingerprint_from_string(const std::string& fingerprint);

        // Parse `fingerprint` ("1a2b 3c4d 5e6f 7081 2345 6789 abcd ef01 ..."
        // in the fingerprint_long() form; whitespace anywhere is optional and
        // hex digits are case-insensitive) into the full 32-byte value that
        // fingerprint_bytes() returns.  The inverse of fingerprint_long().
        // Throws std::invalid_argument when the text is too long, too short, or
        // not hexadecimal; an empty string is too short.
        static std::vector<uint8_t> fingerprint_bytes_from_string(const std::string& fingerprint);

        // Parse a fingerprint_wire() string (the URL-safe base64 of the full
        // digest, 43 characters) back to the 32-byte value that
        // fingerprint_bytes() returns.  The inverse of fingerprint_wire(), and
        // the check a receiver applies to a wire `publicKeyFingerprint` field.
        // Throws std::invalid_argument when the text is not base64 or does not
        // decode to exactly 32 bytes.
        static std::vector<uint8_t> fingerprint_bytes_from_wire(const std::string& fingerprint);

        // --- algorithm-agnostic PEM loaders ----------------------------------

        // Load a key from a PEM string without knowing its algorithm: the
        // type is read from the PEM and dispatched to the matching subclass,
        // so the result is a P384KeyPair or an RsaKeyPair (returned as the
        // abstract base).  The public-key loader produces a verify-only
        // keypair, the private-key loader one that can sign.  These are the
        // subclass loaders' counterparts for a caller that does not already
        // know what it holds; an EC key on any curve other than secp384r1 and
        // every other unsupported algorithm throws std::invalid_argument.  A
        // malformed PEM or an encrypted private key throws std::runtime_error
        // (the private-key loader never prompts on stdin); an RSA key whose
        // modulus is outside the loader policy throws std::invalid_argument, as
        // RsaKeyPair's own loaders do.
        static std::unique_ptr<KeyPair> load_public_key_pem(const std::string& pem);
        static std::unique_ptr<KeyPair> load_private_key_pem(const std::string& pem);

        // Passphrase-aware algorithm-agnostic private-key loaders.  Accept
        // unencrypted PKCS#8 or PKCS#1 PEM, encrypted PKCS#8 (PBES2/PBKDF2),
        // and legacy DEK-Info private-key PEM (including 3DES, loading OpenSSL
        // 3's legacy provider when available).  They never prompt on stdin and
        // dispatch the decrypted key to P384KeyPair or RsaKeyPair by its
        // algorithm; EC keys on any curve other than secp384r1 and every other
        // unsupported algorithm throw std::invalid_argument, and
        // malformed/missing input throws std::runtime_error.
        //
        // The string overload copies the passphrase into an internal buffer
        // that is cleared with OPENSSL_cleanse() before returning (success or
        // failure); the caller's original string is not modified.  The callback
        // overload calls the callback at most once, only when the key is
        // encrypted, and clears its returned copy the same way.  Exceptions
        // thrown by the callback propagate to the caller.
        using PassphraseCallback = std::function<std::string()>;

        static std::unique_ptr<KeyPair> load_private_key_pem(
            const std::string& pem,
            const std::string& passphrase);
        static std::unique_ptr<KeyPair> load_private_key_pem(
            std::istream& in,
            const std::string& passphrase);
        static std::unique_ptr<KeyPair> load_private_key_pem_file(
            const std::string& path,
            const std::string& passphrase);
        static std::unique_ptr<KeyPair> load_private_key_pem(
            const std::string& pem,
            const PassphraseCallback& callback);
        static std::unique_ptr<KeyPair> load_private_key_pem(
            std::istream& in,
            const PassphraseCallback& callback);
        static std::unique_ptr<KeyPair> load_private_key_pem_file(
            const std::string& path,
            const PassphraseCallback& callback);

        // Construct a verify-only keypair from a DER SubjectPublicKeyInfo,
        // dispatching on its algorithm: RSA becomes an RsaKeyPair (preserving
        // the 1024..4096-bit ingest range), secp384r1 EC becomes a
        // P384KeyPair, and any other EC curve or algorithm is unsupported and
        // throws std::invalid_argument; malformed DER throws
        // std::runtime_error.
        static std::unique_ptr<KeyPair> from_public_key_spki(
            const std::vector<uint8_t>& spki_der);

        // Construct a verify-only keypair from an X.509 certificate's SPKI.
        // Equivalent to from_public_key_spki(cert.public_key_der()).
        static std::unique_ptr<KeyPair> from_certificate(
            const X509Certificate& cert);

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
        // digest for hashed schemes (RSA passes EVP_sha256(), P-384 passes
        // EVP_sha384()); Ed25519 signs directly and passes nullptr, as in the
        // POC.  Both throw std::runtime_error (with the OpenSSL error string) on
        // any libcrypto failure; evp_verify() returns false for a non-matching
        // signature.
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

        // SHA-256 of `raw_public_key`, cached on the keypair.  The subclasses'
        // fingerprint_bytes() call this with their algorithm's raw public-key
        // form, so the hashing and caching are shared while the input that
        // differs per algorithm stays in the subclass.  Throws
        // std::runtime_error when libcrypto fails or when the digest is shorter
        // than the full fingerprint.
        std::vector<uint8_t> fingerprint_sha256_cached(
            const std::vector<uint8_t>& raw_public_key) const;

        // The fingerprint cache.  Both the full digest and the integer derived
        // from it are mutable because a keypair is immutable: they are pure
        // functions of the public key, so computing them from a const method
        // changes nothing a caller can observe.  A caller that copies or moves a
        // keypair carries the cache with it.
        mutable bool fingerprint_bytes_cached_ = false;
        mutable std::vector<uint8_t> fingerprint_bytes_;
        mutable bool fingerprint_int_cached_ = false;
        mutable uint64_t fingerprint_int_ = 0;
    };
}

#endif
