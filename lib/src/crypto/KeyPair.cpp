// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/KeyPair.h"

#include "Base64.h"
#include "Bytes.h"
#include "Util.h"
#include "crypto/Ed25519KeyPair.h"
#include "crypto/P384KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "crypto/Sha256.h"
#include "crypto/X509Certificate.h"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include <climits>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iterator>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn::crypto
{
    namespace
    {
        // Callback that always refuses to supply a passphrase.  Passing this to
        // PEM_read_bio_PrivateKey() instead of a null callback prevents libcrypto
        // from falling back to a stdin/TTY prompt when it meets an encrypted
        // PEM; the no-passphrase loaders accept unencrypted keys only.
        int
        reject_passphrase_cb(char* buf, int size, int rwflag, void* userdata)
        {
            (void)buf;
            (void)size;
            (void)rwflag;
            (void)userdata;
            return -1;
        }

        // Load OpenSSL 3's legacy provider once, for legacy 3DES encrypted PEM
        // keys and other old algorithms.  The provider remains loaded for the
        // process lifetime: OSSL_PROVIDER_load() returns a handle that keeps
        // the provider referenced, so the handle is intentionally not unloaded.
        // A missing legacy provider is not fatal here (default-provider
        // algorithms still work); a key that actually needs 3DES then fails
        // with the normal libcrypto decode error.
        std::once_flag legacy_provider_once;
        OSSL_PROVIDER* legacy_provider_handle = nullptr;

        void
        load_legacy_provider()
        {
            legacy_provider_handle = OSSL_PROVIDER_load(nullptr, "legacy");
            if (legacy_provider_handle == nullptr)
                ERR_clear_error();
        }

        void
        ensure_legacy_provider()
        {
            std::call_once(legacy_provider_once, load_legacy_provider);
        }

        void
        cleanse_bytes(std::vector<uint8_t>& bytes)
        {
            if (!bytes.empty())
                OPENSSL_cleanse(bytes.data(), bytes.size());
            bytes.clear();
        }

        void
        cleanse_string(std::string& text)
        {
            if (!text.empty())
                OPENSSL_cleanse(&text[0], text.size());
            text.clear();
        }

        // Owns the passphrase copy used by the PEM password callback.  The
        // buffer is cleared with OPENSSL_cleanse() in the destructor on every
        // exit path, including exceptions.
        struct PassphraseSource
        {
            explicit PassphraseSource(const std::string& passphrase)
                : value(passphrase), resolved(true)
            {
            }
            explicit PassphraseSource(const KeyPair::PassphraseCallback& provider)
                : callback(&provider)
            {
            }
            PassphraseSource(const PassphraseSource&) = delete;
            PassphraseSource& operator=(const PassphraseSource&) = delete;
            ~PassphraseSource()
            {
                cleanse_string(value);
            }

            const KeyPair::PassphraseCallback* callback = nullptr;
            std::string value;
            bool resolved = false;
            std::exception_ptr callback_exception;
        };

        // OpenSSL PEM password callback.  It is always supplied (never null),
        // so libcrypto never falls back to a stdin/TTY prompt.  The callback
        // provider (if any) is invoked once; exceptions are saved and
        // rethrown by the loader after OpenSSL returns.
        int
        pem_passphrase_cb(char* buf, int size, int rwflag, void* userdata)
        {
            (void)rwflag;
            if (buf == nullptr || size <= 0 || userdata == nullptr)
                return -1;
            PassphraseSource* const source =
                static_cast<PassphraseSource*>(userdata);
            if (!source->resolved) {
                if (source->callback == nullptr)
                    return -1;
                try {
                    source->value = (*source->callback)();
                } catch (...) {
                    source->callback_exception = std::current_exception();
                    return -1;
                }
                source->resolved = true;
            }
            if (source->value.size() >= static_cast<std::size_t>(size))
                return 0;
            if (!source->value.empty()) {
                std::memcpy(buf, source->value.data(), source->value.size());
            }
            buf[source->value.size()] = '\0';
            return static_cast<int>(source->value.size());
        }

        // Parse a public- or private-key PEM into an EVP_PKEY without
        // constraining its algorithm.  The caller takes ownership and must
        // free the result with EVP_PKEY_free().  Shared by the
        // algorithm-checked pem_read_*() helpers and the algorithm-agnostic
        // load_*_key_pem() dispatchers.  Throws std::invalid_argument if the
        // PEM is too large for BIO_new_mem_buf() and std::runtime_error if
        // libcrypto cannot parse it.
        EVP_PKEY*
        parse_pem_key(const std::string& pem, bool is_private)
        {
            // BIO_new_mem_buf() takes an int length: a PEM larger than INT_MAX
            // would truncate, or (once the cast goes negative) be treated as a
            // NUL-terminated string and read past the end.  PEM keys are a few
            // hundred bytes, so reject anything that large outright.
            if (pem.size() > static_cast<size_t>(INT_MAX))
                throw std::invalid_argument(
                    "crypto::KeyPair: PEM is too large");
            BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
            if (bio == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::KeyPair: BIO_new_mem_buf failed"));

            EVP_PKEY* pkey = is_private
                ? PEM_read_bio_PrivateKey(bio,
                                          nullptr,
                                          reject_passphrase_cb,
                                          nullptr)
                : PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
            BIO_free(bio);
            if (pkey == nullptr) {
                throw std::runtime_error(KeyPair::openssl_error(
                    is_private
                        ? "crypto::KeyPair: PEM_read_bio_PrivateKey failed"
                        : "crypto::KeyPair: PEM_read_bio_PUBKEY failed"));
            }
            return pkey;
        }

        // The algorithm libcrypto reports for a parsed key, for error
        // messages: the short name ("ED25519", "RSA", "X25519"), or the
        // numeric type id when there is none (EVP_PKEY_id() returns -1 for a
        // type it does not know).
        std::string
        key_algorithm_name(int id)
        {
            const char* const sn = OBJ_nid2sn(id);
            return sn != nullptr ? std::string(sn) : "type id " + std::to_string(id);
        }

        // Parse a private-key PEM with the explicit passphrase source into an
        // EVP_PKEY.  Never prompts on stdin: the passphrase callback above is
        // always supplied.  Throws std::invalid_argument if the PEM is too
        // large, std::runtime_error on libcrypto failure or a missing callback
        // passphrase, and rethrows an exception from the callback provider.
        EVP_PKEY*
        parse_private_key_pem_with_passphrase(const std::string& pem,
                                              PassphraseSource& passphrase_source)
        {
            ensure_legacy_provider();
            if (pem.size() > static_cast<std::size_t>(INT_MAX))
                throw std::invalid_argument(
                    "crypto::KeyPair: PEM is too large");
            BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
            if (bio == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::KeyPair: BIO_new_mem_buf failed"));
            EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio,
                                                     nullptr,
                                                     pem_passphrase_cb,
                                                     &passphrase_source);
            BIO_free(bio);
            if (pkey == nullptr) {
                if (passphrase_source.callback_exception)
                    std::rethrow_exception(passphrase_source.callback_exception);
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::KeyPair: PEM_read_bio_PrivateKey failed"));
            }
            return pkey;
        }

        // Convert a parsed private EVP_PKEY into the matching KeyPair
        // subclass.  RSA keys go through RsaKeyPair's DER constructor, which
        // enforces the 1024..4096-bit ingest range; EC keys go through
        // P384KeyPair's DER constructor, which pins the curve to secp384r1;
        // Ed25519 keys are passed to the raw-key constructor, which validates
        // the 32-byte length.
        std::unique_ptr<KeyPair>
        key_pair_from_private_pkey(EVP_PKEY* pkey)
        {
            const int id = EVP_PKEY_id(pkey);
            if (id == EVP_PKEY_EC) {
                unsigned char* der = nullptr;
                const int len = i2d_PrivateKey(pkey, &der);
                if (len <= 0 || der == nullptr) {
                    if (der != nullptr)
                        OPENSSL_free(der);
                    EVP_PKEY_free(pkey);
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::KeyPair: i2d_PrivateKey failed"));
                }
                std::vector<uint8_t> priv;
                try {
                    priv.assign(der, der + len);
                } catch (...) {
                    OPENSSL_free(der);
                    EVP_PKEY_free(pkey);
                    throw;
                }
                OPENSSL_free(der);
                EVP_PKEY_free(pkey);
                try {
                    std::unique_ptr<KeyPair> key =
                        std::make_unique<P384KeyPair>(priv);
                    cleanse_bytes(priv);
                    return key;
                } catch (...) {
                    cleanse_bytes(priv);
                    throw;
                }
            }
            if (id == EVP_PKEY_ED25519) {
                std::size_t len = 0;
                if (EVP_PKEY_get_raw_private_key(pkey, nullptr, &len) <= 0) {
                    EVP_PKEY_free(pkey);
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::KeyPair: query raw private key length failed"));
                }
                std::vector<uint8_t> raw(len);
                if (EVP_PKEY_get_raw_private_key(pkey, raw.data(), &len) <= 0) {
                    EVP_PKEY_free(pkey);
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::KeyPair: extract raw private key failed"));
                }
                raw.resize(len);
                EVP_PKEY_free(pkey);
                try {
                    std::unique_ptr<KeyPair> key =
                        std::make_unique<Ed25519KeyPair>(raw);
                    cleanse_bytes(raw);
                    return key;
                } catch (...) {
                    cleanse_bytes(raw);
                    throw;
                }
            }
            if (id == EVP_PKEY_RSA) {
                unsigned char* der = nullptr;
                const int len = i2d_PrivateKey(pkey, &der);
                if (len <= 0) {
                    if (der != nullptr)
                        OPENSSL_free(der);
                    EVP_PKEY_free(pkey);
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::KeyPair: i2d_PrivateKey failed"));
                }
                std::vector<uint8_t> priv(der, der + len);
                OPENSSL_free(der);
                EVP_PKEY_free(pkey);
                try {
                    std::unique_ptr<KeyPair> key =
                        std::make_unique<RsaKeyPair>(priv);
                    cleanse_bytes(priv);
                    return key;
                } catch (...) {
                    cleanse_bytes(priv);
                    throw;
                }
            }
            EVP_PKEY_free(pkey);
            throw std::invalid_argument(
                "crypto::KeyPair::load_private_key_pem: unsupported key algorithm "
                + key_algorithm_name(id) + " (supported: ed25519, p384, rsa)");
        }

        // Extract a raw Ed25519 public key from a parsed EVP_PKEY for generic
        // SPKI dispatch.
        std::vector<uint8_t>
        raw_ed25519_public_key(EVP_PKEY* pkey)
        {
            std::size_t len = 0;
            if (EVP_PKEY_get_raw_public_key(pkey, nullptr, &len) <= 0) {
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::KeyPair: query raw public key length failed"));
            }
            std::vector<uint8_t> raw(len);
            if (EVP_PKEY_get_raw_public_key(pkey, raw.data(), &len) <= 0) {
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::KeyPair: extract raw public key failed"));
            }
            raw.resize(len);
            return raw;
        }

        // The SHA-256 digest size in bytes (the full fingerprint), and the number of
        // its leading bytes the integer fingerprint keeps.
        constexpr size_t kFingerprintBytes = 32;
        constexpr size_t kFingerprintIntBytes = 8;

        // Strip ASCII whitespace and fold hex digits to lowercase, or throw
        // std::invalid_argument (naming `what`) when a character is not a hex
        // digit.  Shared by the two fingerprint parsers so they accept the same
        // spellings.
        std::string
        canonical_fingerprint(const std::string& text, const char* what)
        {
            std::string canonical;
            canonical.reserve(text.size());
            for (const char c : text) {
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v'
                        || c == '\f')
                    continue;
                const char lower = static_cast<char>(
                    std::tolower(static_cast<unsigned char>(c)));
                if (!((lower >= '0' && lower <= '9') || (lower >= 'a' && lower <= 'f')))
                    throw std::invalid_argument(
                        std::string(what) + ": fingerprint is not hexadecimal");
                canonical += lower;
            }
            return canonical;
        }

        // Render `hex` in groups of four digits separated by spaces, the form
        // fingerprint() and fingerprint_long() emit.
        std::string
        spaced_hex(const std::string& hex)
        {
            std::string out;
            out.reserve(hex.size() + hex.size() / 4);
            for (size_t i = 0; i < hex.size(); i += 4) {
                if (i != 0)
                    out += ' ';
                out.append(hex, i, 4);
            }
            return out;
        }
    }

    // -- fingerprint ----------------------------------------------------------

    std::vector<uint8_t>
    KeyPair::fingerprint_sha256_cached(const std::vector<uint8_t>& raw_public_key) const
    {
        if (!fingerprint_bytes_cached_) {
            fingerprint_bytes_ = Sha256::hash(raw_public_key);
            if (fingerprint_bytes_.size() < kFingerprintBytes)
                throw std::runtime_error(
                    "crypto::KeyPair: SHA-256 digest is shorter than the fingerprint");
            fingerprint_bytes_cached_ = true;
        }
        return fingerprint_bytes_;
    }

    std::vector<uint8_t>
    KeyPair::fingerprint_bytes_from_string(const std::string& fingerprint)
    {
        const std::string canonical = canonical_fingerprint(
            fingerprint, "crypto::KeyPair::fingerprint_bytes_from_string");
        if (canonical.size() != kFingerprintBytes * 2)
            throw std::invalid_argument(
                "crypto::KeyPair::fingerprint_bytes_from_string: "
                "fingerprint must hold 64 hexadecimal digits, not "
                + std::to_string(canonical.size()));
        return Bytes::from_hex(canonical);
    }

    std::vector<uint8_t>
    KeyPair::fingerprint_bytes_from_wire(const std::string& fingerprint)
    {
        // decode() accepts the URL-safe alphabet and tolerates missing
        // padding, so the 43-character form fingerprint_wire() emits parses.
        // A malformed value is the caller's input error (invalid_argument); a
        // libcrypto failure is not and is left to propagate as itself.
        std::vector<uint8_t> bytes;
        try {
            bytes = Base64::decode(fingerprint);
        } catch (const std::invalid_argument& e) {
            throw std::invalid_argument(
                std::string("crypto::KeyPair::fingerprint_bytes_from_wire: ") + e.what());
        }
        if (bytes.size() != kFingerprintBytes)
            throw std::invalid_argument(
                "crypto::KeyPair::fingerprint_bytes_from_wire: fingerprint must "
                "decode to " + std::to_string(kFingerprintBytes)
                + " bytes, not " + std::to_string(bytes.size()));
        return bytes;
    }

    uint64_t
    KeyPair::fingerprint_int() const
    {
        if (!fingerprint_int_cached_) {
            // The integer fingerprint is the first 64 bits of the full digest,
            // read big-endian.  fingerprint_bytes() is virtual: each subclass
            // hashes its own raw public-key form and caches it.
            const std::vector<uint8_t> bytes = fingerprint_bytes();
            if (bytes.size() < kFingerprintIntBytes)
                throw std::runtime_error(
                    "crypto::KeyPair: fingerprint is shorter than the integer fingerprint");

            uint64_t value = 0;
            for (size_t i = 0; i < kFingerprintIntBytes; ++i)
                value = (value << 8) | bytes[i];
            fingerprint_int_ = value;
            fingerprint_int_cached_ = true;
        }
        return fingerprint_int_;
    }

    std::string
    KeyPair::fingerprint() const
    {
        // Render the integer fingerprint, the first four groups of the full
        // digest's rendering, in the same style fingerprint_long() uses.
        const uint64_t value = fingerprint_int();
        std::vector<uint8_t> bytes(kFingerprintIntBytes);
        for (size_t i = 0; i < kFingerprintIntBytes; ++i)
            bytes[i] = static_cast<uint8_t>(
                value >> (8 * (kFingerprintIntBytes - 1 - i)));
        return spaced_hex(Bytes::to_hex(bytes));
    }

    std::string
    KeyPair::fingerprint_long() const
    {
        // The full 256-bit digest, rendered like fingerprint() but with all
        // sixteen groups.
        return spaced_hex(Bytes::to_hex(fingerprint_bytes()));
    }

    std::string
    KeyPair::fingerprint_wire() const
    {
        // The full 256-bit digest in the wire form the protocol's
        // `publicKeyFingerprint` fields carry: URL-safe base64 without
        // padding, the same encoding matchHash uses for its 32-byte digest.
        return Base64::encode_urlsafe(fingerprint_bytes());
    }

    uint64_t
    KeyPair::fingerprint_from_string(const std::string& fingerprint)
    {
        // Accept the form fingerprint() renders ("1a2b 3c4d 5e6f 7081") with the
        // whitespace anywhere and lowercase or uppercase digits.  Build the
        // canonical 16-digit lowercase string first, then parse it with
        // Bytes::from_hex() rather than reinventing hexadecimal here.  Leading
        // zeros are lost by the integer round-trip but not by this parser, so a
        // fingerprint whose first byte is 00 still parses.
        const std::string canonical = canonical_fingerprint(
            fingerprint, "crypto::KeyPair::fingerprint_from_string");
        if (canonical.size() != kFingerprintIntBytes * 2)
            throw std::invalid_argument(
                "crypto::KeyPair::fingerprint_from_string: "
                "fingerprint must hold 16 hexadecimal digits, not "
                + std::to_string(canonical.size()));

        const std::vector<uint8_t> raw = Bytes::from_hex(canonical);
        uint64_t value = 0;
        for (const uint8_t b : raw)
            value = (value << 8) | b;
        return value;
    }

    // -- shared helpers -------------------------------------------------------

    std::string
    KeyPair::openssl_error(const char* what)
    {
        return std::string(what) + ": " + ERR_error_string(ERR_get_error(), nullptr);
    }

    // -- PEM reading ----------------------------------------------------------

    EVP_PKEY*
    KeyPair::pem_read_private_key(const std::string& pem, int expected_pkey_id)
    {
        EVP_PKEY* pkey = parse_pem_key(pem, true);
        if (EVP_PKEY_id(pkey) != expected_pkey_id) {
            EVP_PKEY_free(pkey);
            throw std::invalid_argument(
                "crypto::KeyPair: PEM is not a private key of the expected type");
        }
        return pkey;
    }

    EVP_PKEY*
    KeyPair::pem_read_public_key(const std::string& pem, int expected_pkey_id)
    {
        EVP_PKEY* pkey = parse_pem_key(pem, false);
        if (EVP_PKEY_id(pkey) != expected_pkey_id) {
            EVP_PKEY_free(pkey);
            throw std::invalid_argument(
                "crypto::KeyPair: PEM is not a public key of the expected type");
        }
        return pkey;
    }

    // -- algorithm-agnostic PEM loading ---------------------------------------

    std::unique_ptr<KeyPair>
    KeyPair::load_public_key_pem(const std::string& pem)
    {
        // Read the type from the PEM, then delegate to the subclass loader
        // that owns that algorithm.  The intermediate EVP_PKEY is freed before
        // the dispatch, so a failure in either branch cannot leak it.
        EVP_PKEY* pkey = parse_pem_key(pem, false);
        const int id = EVP_PKEY_id(pkey);
        EVP_PKEY_free(pkey);

        switch (id) {
        case EVP_PKEY_ED25519:
            return std::make_unique<Ed25519KeyPair>(
                Ed25519KeyPair::load_public_key_pem(pem));
        case EVP_PKEY_RSA:
            return std::make_unique<RsaKeyPair>(
                RsaKeyPair::load_public_key_pem(pem));
        default:
            throw std::invalid_argument(
                "crypto::KeyPair::load_public_key_pem: unsupported key algorithm "
                + key_algorithm_name(id) + " (supported: ed25519, rsa)");
        }
    }

    std::unique_ptr<KeyPair>
    KeyPair::load_private_key_pem(const std::string& pem)
    {
        EVP_PKEY* pkey = parse_pem_key(pem, true);
        const int id = EVP_PKEY_id(pkey);
        EVP_PKEY_free(pkey);

        switch (id) {
        case EVP_PKEY_ED25519:
            return std::make_unique<Ed25519KeyPair>(
                Ed25519KeyPair::load_private_key_pem(pem));
        case EVP_PKEY_RSA:
            return std::make_unique<RsaKeyPair>(
                RsaKeyPair::load_private_key_pem(pem));
        default:
            throw std::invalid_argument(
                "crypto::KeyPair::load_private_key_pem: unsupported key algorithm "
                + key_algorithm_name(id) + " (supported: ed25519, rsa)");
        }
    }

    std::unique_ptr<KeyPair>
    KeyPair::load_private_key_pem(const std::string& pem,
                                  const std::string& passphrase)
    {
        PassphraseSource source(passphrase);
        EVP_PKEY* const pkey =
            parse_private_key_pem_with_passphrase(pem, source);
        return key_pair_from_private_pkey(pkey);
    }

    std::unique_ptr<KeyPair>
    KeyPair::load_private_key_pem(const std::string& pem,
                                  const PassphraseCallback& callback)
    {
        PassphraseSource source(callback);
        EVP_PKEY* const pkey =
            parse_private_key_pem_with_passphrase(pem, source);
        return key_pair_from_private_pkey(pkey);
    }

    std::unique_ptr<KeyPair>
    KeyPair::load_private_key_pem(std::istream& in,
                                  const std::string& passphrase)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_private_key_pem(pem, passphrase);
    }

    std::unique_ptr<KeyPair>
    KeyPair::load_private_key_pem(std::istream& in,
                                  const PassphraseCallback& callback)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_private_key_pem(pem, callback);
    }

    std::unique_ptr<KeyPair>
    KeyPair::load_private_key_pem_file(const std::string& path,
                                       const std::string& passphrase)
    {
        return load_private_key_pem(dqvn::read_file(path), passphrase);
    }

    std::unique_ptr<KeyPair>
    KeyPair::load_private_key_pem_file(const std::string& path,
                                       const PassphraseCallback& callback)
    {
        return load_private_key_pem(dqvn::read_file(path), callback);
    }

    // -- algorithm-agnostic SPKI / certificate public-key loading -------------

    std::unique_ptr<KeyPair>
    KeyPair::from_public_key_spki(const std::vector<uint8_t>& spki_der)
    {
        if (spki_der.empty())
            throw std::invalid_argument(
                "crypto::KeyPair::from_public_key_spki: SPKI DER is empty");
        if (spki_der.size() > static_cast<size_t>(LONG_MAX))
            throw std::invalid_argument(
                "crypto::KeyPair::from_public_key_spki: SPKI DER is too large");

        const unsigned char* p = spki_der.data();
        EVP_PKEY* pkey =
            d2i_PUBKEY(nullptr, &p, static_cast<long>(spki_der.size()));
        if (pkey == nullptr) {
            throw std::runtime_error(openssl_error(
                "crypto::KeyPair::from_public_key_spki: d2i_PUBKEY failed"));
        }
        const bool trailing = (p != spki_der.data() + spki_der.size());
        const int id = EVP_PKEY_id(pkey);
        if (!trailing && id == EVP_PKEY_ED25519) {
            try {
                std::vector<uint8_t> raw = raw_ed25519_public_key(pkey);
                EVP_PKEY_free(pkey);
                pkey = nullptr;
                return std::make_unique<Ed25519KeyPair>(
                    Ed25519KeyPair::from_public_key(raw));
            } catch (...) {
                if (pkey != nullptr)
                    EVP_PKEY_free(pkey);
                throw;
            }
        }
        EVP_PKEY_free(pkey);
        pkey = nullptr;
        if (trailing) {
            throw std::invalid_argument(
                "crypto::KeyPair::from_public_key_spki: trailing data after "
                "SPKI DER");
        }
        switch (id) {
        case EVP_PKEY_RSA:
            return std::make_unique<RsaKeyPair>(
                RsaKeyPair::from_public_key(spki_der));
        default:
            throw std::invalid_argument(
                "crypto::KeyPair::from_public_key_spki: unsupported key algorithm "
                + key_algorithm_name(id) + " (supported: ed25519, rsa)");
        }
    }

    std::unique_ptr<KeyPair>
    KeyPair::from_certificate(const X509Certificate& cert)
    {
        return from_public_key_spki(cert.public_key_der());
    }

    // -- EVP sign / verify ----------------------------------------------------

    std::vector<uint8_t>
    KeyPair::evp_sign(EVP_PKEY* pkey, const std::vector<uint8_t>& data, const EVP_MD* md)
    {
        if (data.empty())
            throw std::invalid_argument("crypto::KeyPair::evp_sign: data to sign is empty");

        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (ctx == nullptr)
            throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_MD_CTX_new failed"));

        try {
            // A null md selects a digest-free scheme (Ed25519); RSA passes
            // EVP_sha256().
            if (EVP_DigestSignInit(ctx, nullptr, md, nullptr, pkey) <= 0)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestSignInit failed"));

            // Two-pass call, as in the POC: query the signature length, then
            // produce the signature.
            size_t sig_len = 0;
            if (EVP_DigestSign(ctx, nullptr, &sig_len, data.data(), data.size()) <= 0)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestSign #1 failed"));

            std::vector<uint8_t> signature(sig_len);
            if (EVP_DigestSign(ctx, signature.data(), &sig_len, data.data(), data.size()) <= 0)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestSign #2 failed"));

            signature.resize(sig_len);
            EVP_MD_CTX_free(ctx);
            return signature;
        } catch (...) {
            EVP_MD_CTX_free(ctx);
            throw;
        }
    }

    bool
    KeyPair::evp_verify(EVP_PKEY* pkey, const std::vector<uint8_t>& signature,
                        const std::vector<uint8_t>& data, const EVP_MD* md)
    {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (ctx == nullptr)
            throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_MD_CTX_new failed"));

        try {
            if (EVP_DigestVerifyInit(ctx, nullptr, md, nullptr, pkey) != 1)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestVerifyInit failed"));

            // 1 = valid signature, 0 = does not match, -1 = error.  As in the
            // POC, a genuine failure throws; a non-matching signature is
            // simply a false result.
            int ret = EVP_DigestVerify(ctx, signature.data(), signature.size(),
                                       data.data(), data.size());
            if (ret < 0)
                throw std::runtime_error(openssl_error("crypto::KeyPair: EVP_DigestVerify failed"));

            EVP_MD_CTX_free(ctx);
            return ret == 1;
        } catch (...) {
            EVP_MD_CTX_free(ctx);
            throw;
        }
    }

    std::string
    KeyPair::pem_public_key(EVP_PKEY* pkey)
    {
        // Render the public key as a PEM SubjectPublicKeyInfo block, the
        // inverse of the load_public_key_pem() loaders.  The PEM body is
        // captured from the memory BIO before it is freed.
        BIO* bio = BIO_new(BIO_s_mem());
        if (bio == nullptr)
            throw std::runtime_error(openssl_error("crypto::KeyPair: BIO_new failed"));

        if (PEM_write_bio_PUBKEY(bio, pkey) != 1) {
            BIO_free(bio);
            throw std::runtime_error(openssl_error("crypto::KeyPair: PEM_write_bio_PUBKEY failed"));
        }

        char* data = nullptr;
        const long len = BIO_get_mem_data(bio, &data);
        if (len < 0) {
            BIO_free(bio);
            throw std::runtime_error(openssl_error("crypto::KeyPair: BIO_get_mem_data failed"));
        }
        std::string pem(data, static_cast<size_t>(len));
        BIO_free(bio);
        return pem;
    }

    std::string
    KeyPair::pem_private_key(EVP_PKEY* pkey)
    {
        // Render the private key as a PKCS#8 PEM block, the inverse of the
        // load_private_key_pem() loaders.  The PEM body is captured from the
        // memory BIO before it is freed.
        BIO* bio = BIO_new(BIO_s_mem());
        if (bio == nullptr)
            throw std::runtime_error(openssl_error("crypto::KeyPair: BIO_new failed"));

        if (PEM_write_bio_PKCS8PrivateKey(bio, pkey, nullptr, nullptr, 0,
                                          nullptr, nullptr) != 1) {
            BIO_free(bio);
            throw std::runtime_error(openssl_error(
                "crypto::KeyPair: PEM_write_bio_PKCS8PrivateKey failed"));
        }

        char* data = nullptr;
        const long len = BIO_get_mem_data(bio, &data);
        if (len < 0) {
            BIO_free(bio);
            throw std::runtime_error(openssl_error("crypto::KeyPair: BIO_get_mem_data failed"));
        }
        std::string pem(data, static_cast<size_t>(len));
        BIO_free(bio);
        return pem;
    }
}
