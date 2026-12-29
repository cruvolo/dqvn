// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/KeyPair.h"

#include "Base64.h"
#include "Bytes.h"
#include "crypto/Ed25519KeyPair.h"
#include "crypto/RsaKeyPair.h"
#include "crypto/Sha256.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>

#include <climits>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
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
