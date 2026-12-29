// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/RsaKeyPair.h"

#include "Util.h"
#include "crypto/X509Certificate.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <climits>
#include <cstring>
#include <exception>
#include <iterator>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn::crypto
{
    namespace
    {
        // Generation and ingest have different floors.  generate() makes a
        // fresh key for this codebase, so it requires 2048 bits; the DER
        // constructors and PEM loaders must accept 1024-bit keys because
        // third-party keys of that size exist and have to remain importable.
        constexpr int kMinRsaGenerateBits = 2048;
        constexpr int kMinRsaLoadBits = 1024;
        constexpr int kMaxRsaBits = 4096;

        unsigned int checked_rsa_bits(EVP_PKEY* pkey);
        std::vector<uint8_t> der_encode(EVP_PKEY* pkey, bool is_private);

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
            explicit PassphraseSource(const RsaKeyPair::PassphraseCallback& provider)
                : callback(&provider)
            {
            }
            PassphraseSource(const PassphraseSource&) = delete;
            PassphraseSource& operator=(const PassphraseSource&) = delete;
            ~PassphraseSource()
            {
                cleanse_string(value);
            }

            const RsaKeyPair::PassphraseCallback* callback = nullptr;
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

        const EVP_MD*
        digest_algorithm(RsaDigest digest)
        {
            const EVP_MD* md = nullptr;
            switch (digest) {
            case RsaDigest::sha1:
                md = EVP_sha1();
                break;
            case RsaDigest::sha256:
                md = EVP_sha256();
                break;
            default:
                throw std::invalid_argument(
                    "crypto::RsaKeyPair: unsupported digest");
            }
            if (md == nullptr) {
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::RsaKeyPair: digest algorithm unavailable"));
            }
            return md;
        }

        struct RsaPrivateParts
        {
            std::vector<uint8_t> private_der;
            std::vector<uint8_t> public_der;
            unsigned int bits = 0;
        };

        // Parse a private-key PEM with the explicit passphrase source into the
        // DER components RsaKeyPair stores.  Never prompts on stdin: the
        // passphrase callback above is always supplied.
        RsaPrivateParts
        load_rsa_private_pem_parts(const std::string& pem,
                                   PassphraseSource& passphrase_source)
        {
            ensure_legacy_provider();
            if (pem.size() > static_cast<std::size_t>(INT_MAX)) {
                throw std::invalid_argument(
                    "crypto::RsaKeyPair: PEM is too large");
            }
            BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
            if (bio == nullptr) {
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::RsaKeyPair: BIO_new_mem_buf failed"));
            }
            EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio,
                                                     nullptr,
                                                     pem_passphrase_cb,
                                                     &passphrase_source);
            BIO_free(bio);
            if (pkey == nullptr) {
                if (passphrase_source.callback_exception)
                    std::rethrow_exception(passphrase_source.callback_exception);
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::RsaKeyPair: PEM_read_bio_PrivateKey failed"));
            }
            try {
                if (EVP_PKEY_id(pkey) != EVP_PKEY_RSA) {
                    throw std::invalid_argument(
                        "crypto::RsaKeyPair: PEM is not an RSA private key");
                }
                RsaPrivateParts parts;
                parts.private_der = der_encode(pkey, true);
                parts.public_der = der_encode(pkey, false);
                parts.bits = checked_rsa_bits(pkey);
                EVP_PKEY_free(pkey);
                return parts;
            } catch (...) {
                EVP_PKEY_free(pkey);
                throw;
            }
        }

        // The modulus size of an already-decoded key, validated against the
        // ingest range.  Every path that obtains a key from outside this
        // translation unit -- DER construction and PEM loading -- goes through
        // here, so a caller cannot be handed a key outside the policy: a
        // 512-bit modulus is forgeable, while an oversized one makes every
        // verify that much more expensive.  The floor is kMinRsaLoadBits (1024),
        // not generate()'s 2048, so third-party 1024-bit keys stay importable;
        // that is a deliberate interop concession, not an endorsement of the
        // size.  Throws std::runtime_error when libcrypto cannot report the
        // size and std::invalid_argument when it is outside
        // kMinRsaLoadBits..kMaxRsaBits.
        unsigned int
        checked_rsa_bits(EVP_PKEY* pkey)
        {
            const int nbits = EVP_PKEY_bits(pkey);
            if (nbits <= 0)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_bits failed"));
            if (nbits < kMinRsaLoadBits || nbits > kMaxRsaBits)
                throw std::invalid_argument(
                    "crypto::RsaKeyPair: RSA key size " + std::to_string(nbits)
                    + " bits is outside the supported range "
                    + std::to_string(kMinRsaLoadBits) + ".." + std::to_string(kMaxRsaBits)
                    + " bits");
            return static_cast<unsigned int>(nbits);
        }

        // DER-encode an EVP_PKEY: the traditional (PKCS#1) RSAPrivateKey form
        // for a private key, as i2d_PrivateKey() emits, and a
        // SubjectPublicKeyInfo for a public key.
        std::vector<uint8_t>
        der_encode(EVP_PKEY* pkey, bool is_private)
        {
            unsigned char* der = nullptr;
            const int len = is_private ? i2d_PrivateKey(pkey, &der) : i2d_PUBKEY(pkey, &der);
            if (len <= 0) {
                if (der != nullptr)
                    OPENSSL_free(der);
                throw std::runtime_error(KeyPair::KeyPair::openssl_error(
                    "crypto::RsaKeyPair: DER encode failed"));
            }
            std::vector<uint8_t> out(der, der + len);
            OPENSSL_free(der);
            return out;
        }

        // Decode a PKCS#8 (or traditional) DER private key into an EVP_PKEY.
        EVP_PKEY*
        decode_private_der(const std::vector<uint8_t>& der)
        {
            const unsigned char* p = der.data();
            EVP_PKEY* pkey = d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der.size()));
            if (pkey == nullptr)
                throw std::runtime_error(KeyPair::KeyPair::openssl_error(
                    "crypto::RsaKeyPair: d2i_AutoPrivateKey failed"));
            return pkey;
        }

        // Decode an SPKI DER public key into an EVP_PKEY.
        EVP_PKEY*
        decode_public_der(const std::vector<uint8_t>& der)
        {
            const unsigned char* p = der.data();
            EVP_PKEY* pkey = d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
            if (pkey == nullptr)
                throw std::runtime_error(KeyPair::KeyPair::openssl_error(
                    "crypto::RsaKeyPair: d2i_PUBKEY failed"));
            return pkey;
        }

        // The raw modulus of `pkey`, as a big-endian buffer of at least
        // `bits`/8 bytes.  The fingerprint hashes this rather than DER or PEM:
        // the DER carries algorithm metadata and the PEM is a base64 wrapper
        // around it, so both would change a fingerprint whenever an encoding
        // detail changed, while two keys with the same modulus are the same
        // key.  BN_bn2binpad() left-pads to the requested length, so the
        // fingerprint does not depend on whether the modulus happens to have a
        // leading zero byte.  Throws std::runtime_error (with the OpenSSL error
        // string) when libcrypto reports a failure.
        std::vector<uint8_t>
        rsa_n_raw(EVP_PKEY* pkey, unsigned int bits)
        {
            BIGNUM* n = nullptr;
            if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n) != 1) {
                // On failure the output is not set, but free defensively so a
                // partially filled BIGNUM cannot leak.
                if (n != nullptr)
                    BN_free(n);
                throw std::runtime_error(KeyPair::KeyPair::openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_get_bn_param(RSA_N) failed"));
            }

            const int len = static_cast<int>((bits + 7) / 8);
            std::vector<uint8_t> raw(len);
            const int written = BN_bn2binpad(n, raw.data(), len);
            BN_free(n);
            if (written != len)
                throw std::runtime_error(KeyPair::KeyPair::openssl_error(
                    "crypto::RsaKeyPair: BN_bn2binpad failed"));
            return raw;
        }
    }

    RsaKeyPair::RsaKeyPair(bool has_private,
                           std::vector<uint8_t> private_der,
                           std::vector<uint8_t> public_der,
                           unsigned int bits)
        : private_present_(has_private),
          private_der_(std::move(private_der)),
          public_der_(std::move(public_der)),
          bits_(bits)
    {
    }

    RsaKeyPair::RsaKeyPair(const std::vector<uint8_t>& private_key_der)
    {
        if (private_key_der.empty())
            throw std::invalid_argument("crypto::RsaKeyPair: private key DER is empty");

        EVP_PKEY* pkey = decode_private_der(private_key_der);
        try {
            if (EVP_PKEY_id(pkey) != EVP_PKEY_RSA)
                throw std::invalid_argument(
                    "crypto::RsaKeyPair: DER is not an RSA private key");

            private_der_ = private_key_der;
            public_der_ = der_encode(pkey, false);
            private_present_ = true;
            // Ingest floor is 1024 bits, not generate()'s 2048: third-party
            // keys of that size must remain importable (see checked_rsa_bits()).
            bits_ = checked_rsa_bits(pkey);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    RsaKeyPair
    RsaKeyPair::from_public_key(const std::vector<uint8_t>& public_key_der)
    {
        if (public_key_der.empty())
            throw std::invalid_argument("crypto::RsaKeyPair: public key DER is empty");

        EVP_PKEY* pkey = decode_public_der(public_key_der);
        unsigned int bits = 0;
        try {
            if (EVP_PKEY_id(pkey) != EVP_PKEY_RSA)
                throw std::invalid_argument(
                    "crypto::RsaKeyPair: DER is not an RSA public key");
            // Ingest floor is 1024 bits, not generate()'s 2048: third-party
            // keys of that size must remain importable (see checked_rsa_bits()).
            bits = checked_rsa_bits(pkey);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }

        return RsaKeyPair(false, std::vector<uint8_t>(), public_key_der, bits);
    }

    RsaKeyPair
    RsaKeyPair::from_certificate(const X509Certificate& cert)
    {
        return from_public_key(cert.public_key_der());
    }

    RsaKeyPair
    RsaKeyPair::generate(int bits)
    {
        if (bits < kMinRsaGenerateBits || bits > kMaxRsaBits)
            throw std::invalid_argument(
                "crypto::RsaKeyPair::generate: bits must be in the range 2048..4096");

        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        if (ctx == nullptr)
            throw std::runtime_error(KeyPair::openssl_error(
                "crypto::RsaKeyPair: EVP_PKEY_CTX_new_id failed"));

        EVP_PKEY* pkey = nullptr;
        try {
            if (EVP_PKEY_keygen_init(ctx) <= 0)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_keygen_init failed"));
            if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_CTX_set_rsa_keygen_bits failed"));
            if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::RsaKeyPair: EVP_PKEY_keygen failed"));

            std::vector<uint8_t> priv = der_encode(pkey, true);
            std::vector<uint8_t> pub = der_encode(pkey, false);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            EVP_PKEY_CTX_free(ctx);
            ctx = nullptr;
            return RsaKeyPair(true, std::move(priv), std::move(pub), bits);
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            if (ctx)
                EVP_PKEY_CTX_free(ctx);
            throw;
        }
    }

    std::string
    RsaKeyPair::algorithm() const
    {
        return "rsa";
    }

    bool
    RsaKeyPair::has_private() const
    {
        return private_present_;
    }

    unsigned int
    RsaKeyPair::bits() const
    {
        return bits_;
    }

    std::vector<uint8_t>
    RsaKeyPair::public_key() const
    {
        return public_der_;
    }

    std::vector<uint8_t>
    RsaKeyPair::private_key() const
    {
        if (!private_present_)
            throw std::runtime_error("crypto::RsaKeyPair::private_key: no private key");
        return private_der_;
    }

    std::string
    RsaKeyPair::public_key_pem() const
    {
        EVP_PKEY* pkey = decode_public_der(public_der_);
        try {
            std::string pem = KeyPair::pem_public_key(pkey);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return pem;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    std::string
    RsaKeyPair::private_key_pem() const
    {
        if (!private_present_)
            throw std::runtime_error(
                "crypto::RsaKeyPair::private_key_pem: no private key");

        EVP_PKEY* pkey = decode_private_der(private_der_);
        try {
            std::string pem = KeyPair::pem_private_key(pkey);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return pem;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    std::vector<uint8_t>
    RsaKeyPair::sign(const std::vector<uint8_t>& data) const
    {
        return sign(data, RsaDigest::sha256);
    }

    std::vector<uint8_t>
    RsaKeyPair::sign(const std::vector<uint8_t>& data, RsaDigest digest) const
    {
        if (!private_present_)
            throw std::runtime_error("crypto::RsaKeyPair::sign: no private key");
        const EVP_MD* const md = digest_algorithm(digest);

        EVP_PKEY* pkey = decode_private_der(private_der_);
        try {
            // RSASSA-PKCS1-v1_5 with the selected digest (OpenSSL's default
            // padding for EVP RSA signing when a digest is supplied).
            std::vector<uint8_t> signature =
                KeyPair::evp_sign(pkey, data, md);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return signature;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    bool
    RsaKeyPair::verify(const std::vector<uint8_t>& signature,
                       const std::vector<uint8_t>& data) const
    {
        return verify(signature, data, RsaDigest::sha256);
    }

    bool
    RsaKeyPair::verify(const std::vector<uint8_t>& signature,
                       const std::vector<uint8_t>& data,
                       RsaDigest digest) const
    {
        const EVP_MD* const md = digest_algorithm(digest);
        EVP_PKEY* pkey = decode_public_der(public_der_);
        try {
            bool ok = KeyPair::evp_verify(pkey, signature, data, md);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return ok;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    std::vector<uint8_t>
    RsaKeyPair::fingerprint_bytes() const
    {
        // The fingerprint hashes the raw modulus, not the DER: the DER carries
        // algorithm metadata, so it would change a fingerprint whenever an
        // encoding detail changed, while two keys with the same modulus are the
        // same key.  Extracting the modulus means decoding the public DER, so
        // the cache is checked first: a keypair is immutable, and the second and
        // later calls must not repeat that work.
        if (fingerprint_bytes_cached_)
            return fingerprint_bytes_;

        EVP_PKEY* pkey = decode_public_der(public_der_);
        try {
            const std::vector<uint8_t> raw = rsa_n_raw(pkey, bits_);
            const std::vector<uint8_t> bytes = fingerprint_sha256_cached(raw);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return bytes;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem(const std::string& pem)
    {
        EVP_PKEY* pkey = KeyPair::pem_read_private_key(pem, EVP_PKEY_RSA);
        try {
            std::vector<uint8_t> priv = der_encode(pkey, true);
            std::vector<uint8_t> pub = der_encode(pkey, false);
            // checked_rsa_bits() enforces the ingest size range (1024..4096);
            // the 1024 floor is deliberate interop, not generate()'s 2048,
            // because third-party keys of that size must remain importable.
            // It throws before pkey is nulled, leaving the free to the
            // enclosing catch().
            const unsigned int bits = checked_rsa_bits(pkey);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return RsaKeyPair(true, std::move(priv), std::move(pub), bits);
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem(std::istream& in)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_private_key_pem(pem);
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem_file(const std::string& path)
    {
        return load_private_key_pem(dqvn::read_file(path));
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem(const std::string& pem,
                                     const std::string& passphrase)
    {
        PassphraseSource source(passphrase);
        RsaPrivateParts parts = load_rsa_private_pem_parts(pem, source);
        return RsaKeyPair(true,
                          std::move(parts.private_der),
                          std::move(parts.public_der),
                          parts.bits);
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem(const std::string& pem,
                                     const PassphraseCallback& callback)
    {
        PassphraseSource source(callback);
        RsaPrivateParts parts = load_rsa_private_pem_parts(pem, source);
        return RsaKeyPair(true,
                          std::move(parts.private_der),
                          std::move(parts.public_der),
                          parts.bits);
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem(std::istream& in,
                                     const std::string& passphrase)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_private_key_pem(pem, passphrase);
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem(std::istream& in,
                                     const PassphraseCallback& callback)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_private_key_pem(pem, callback);
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem_file(const std::string& path,
                                          const std::string& passphrase)
    {
        return load_private_key_pem(dqvn::read_file(path), passphrase);
    }

    RsaKeyPair
    RsaKeyPair::load_private_key_pem_file(const std::string& path,
                                          const PassphraseCallback& callback)
    {
        return load_private_key_pem(dqvn::read_file(path), callback);
    }

    RsaKeyPair
    RsaKeyPair::load_public_key_pem(const std::string& pem)
    {
        EVP_PKEY* pkey = KeyPair::pem_read_public_key(pem, EVP_PKEY_RSA);
        try {
            std::vector<uint8_t> pub = der_encode(pkey, false);
            // checked_rsa_bits() bounds a public-key PEM from an untrusted
            // source: 512 bits is forgeable and an oversized key is costly to
            // verify.  The 1024-bit floor is a deliberate interop concession so
            // third-party keys still import, not generate()'s 2048.  It throws
            // before pkey is nulled, leaving the free to the enclosing catch().
            const unsigned int bits = checked_rsa_bits(pkey);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return RsaKeyPair(false, std::vector<uint8_t>(), std::move(pub), bits);
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    RsaKeyPair
    RsaKeyPair::load_public_key_pem(std::istream& in)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_public_key_pem(pem);
    }

    RsaKeyPair
    RsaKeyPair::load_public_key_pem_file(const std::string& path)
    {
        return load_public_key_pem(dqvn::read_file(path));
    }
}
