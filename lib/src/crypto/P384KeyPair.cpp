// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/P384KeyPair.h"

#include "Util.h"
#include "crypto/X509Certificate.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#include <climits>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn::crypto
{
    namespace
    {
        constexpr const char* kP384CurveName = "secp384r1";
        constexpr unsigned int kP384Bits = 384;
        // The SEC1 single-byte point prefixes: 0x02/0x03 select the parity of
        // Y in the compressed form; 0x04 marks the uncompressed form.
        constexpr size_t kP384CoordinateBytes = 48;
        constexpr size_t kP384CompressedPointBytes = 1 + kP384CoordinateBytes;
        constexpr size_t kP384UncompressedPointBytes = 1 + 2 * kP384CoordinateBytes;
        // IEEE P1363 fixed-length signature: 48-byte big-endian r followed by
        // 48-byte big-endian s, each zero-padded, 96 bytes total.
        constexpr size_t kP384SignatureBytes = 2 * kP384CoordinateBytes;

        // The algorithm libcrypto reports for a parsed key, for error
        // messages: the short name ("RSA", "ED25519") or the numeric type id
        // when there is none.
        std::string
        key_algorithm_name(int id)
        {
            const char* const sn = OBJ_nid2sn(id);
            return sn != nullptr ? std::string(sn) : "type id " + std::to_string(id);
        }

        // Pin the curve of an already-decoded key.  EVP_PKEY_id() returns
        // EVP_PKEY_EC for every elliptic curve, so it is not enough: the group
        // name must be exactly secp384r1 and the key size must be 384 bits.
        // Throws std::invalid_argument naming the algorithm or curve for a
        // key of another type or curve, and std::runtime_error when libcrypto
        // fails to report the group or size.
        unsigned int
        checked_p384_curve(EVP_PKEY* pkey, const char* what)
        {
            const int id = EVP_PKEY_id(pkey);
            if (id != EVP_PKEY_EC) {
                throw std::invalid_argument(
                    std::string(what) + ": key algorithm " + key_algorithm_name(id)
                    + " is not an EC key on " + kP384CurveName);
            }

            char group[64] = {};
            size_t group_len = 0;
            if (EVP_PKEY_get_group_name(pkey, group, sizeof(group), &group_len) != 1) {
                const std::string msg =
                    std::string(what) + ": EVP_PKEY_get_group_name failed";
                throw std::runtime_error(KeyPair::openssl_error(msg.c_str()));
            }
            if (group_len >= sizeof(group)) {
                throw std::invalid_argument(
                    std::string(what) + ": EC key group name is too long to be "
                    + kP384CurveName);
            }
            const std::string curve(group, group_len);
            if (curve != kP384CurveName) {
                throw std::invalid_argument(
                    std::string(what) + ": EC curve " + curve + " is not "
                    + kP384CurveName);
            }

            const int nbits = EVP_PKEY_bits(pkey);
            if (nbits <= 0) {
                const std::string msg =
                    std::string(what) + ": EVP_PKEY_bits failed";
                throw std::runtime_error(KeyPair::openssl_error(msg.c_str()));
            }
            if (static_cast<unsigned int>(nbits) != kP384Bits) {
                throw std::invalid_argument(
                    std::string(what) + ": EC key size " + std::to_string(nbits)
                    + " bits is not " + kP384CurveName);
            }
            return static_cast<unsigned int>(nbits);
        }

        // Extract the public point of an already-decoded key in libcrypto's
        // uncompressed SEC1 encoding: 0x04 followed by 48-byte big-endian X
        // and 48-byte big-endian Y, 97 bytes total.  This is the form
        // EVP_PKEY_get1_encoded_public_key() always returns, whatever point
        // encoding the key was loaded with.  Throws std::runtime_error on a
        // libcrypto failure and std::invalid_argument on an unexpected
        // encoding.
        std::vector<uint8_t>
        encoded_p384_public_point(EVP_PKEY* pkey, const char* what)
        {
            unsigned char* encoded = nullptr;
            const size_t encoded_len =
                EVP_PKEY_get1_encoded_public_key(pkey, &encoded);
            if (encoded_len == 0 || encoded == nullptr) {
                if (encoded != nullptr)
                    OPENSSL_free(encoded);
                const std::string msg = std::string(what)
                    + ": EVP_PKEY_get1_encoded_public_key failed";
                throw std::runtime_error(KeyPair::openssl_error(msg.c_str()));
            }

            if (encoded_len != kP384UncompressedPointBytes
                    || encoded[0] != 0x04) {
                OPENSSL_free(encoded);
                throw std::invalid_argument(
                    std::string(what)
                    + ": unexpected EC public point encoding ("
                    + std::to_string(encoded_len) + " bytes)");
            }

            std::vector<uint8_t> point;
            try {
                point.assign(encoded, encoded + encoded_len);
            } catch (...) {
                OPENSSL_free(encoded);
                throw;
            }
            OPENSSL_free(encoded);
            return point;
        }

        // Verify that the key's public point is a valid point on secp384r1.
        // libcrypto's decoders reject an off-curve point on current releases,
        // but this explicit check keeps the guarantee on every supported
        // release and mirrors the requirement that an off-curve key is
        // rejected at load rather than failing later like a signature problem.
        void
        checked_p384_public_point(EVP_PKEY* pkey, const char* what)
        {
            const std::vector<uint8_t> encoded =
                encoded_p384_public_point(pkey, what);

            EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp384r1);
            if (group == nullptr) {
                const std::string msg =
                    std::string(what) + ": EC_GROUP_new_by_curve_name failed";
                throw std::runtime_error(KeyPair::openssl_error(msg.c_str()));
            }
            EC_POINT* point = EC_POINT_new(group);
            if (point == nullptr) {
                EC_GROUP_free(group);
                const std::string msg =
                    std::string(what) + ": EC_POINT_new failed";
                throw std::runtime_error(KeyPair::openssl_error(msg.c_str()));
            }

            const int parsed = EC_POINT_oct2point(group,
                                                  point,
                                                  encoded.data(),
                                                  encoded.size(),
                                                  nullptr);
            if (parsed != 1) {
                const std::string detail =
                    KeyPair::openssl_error("EC_POINT_oct2point failed");
                EC_POINT_free(point);
                EC_GROUP_free(group);
                throw std::runtime_error(
                    std::string(what) + ": public key point is not a valid "
                    + kP384CurveName + " point: " + detail);
            }

            const int on_curve = EC_POINT_is_on_curve(group, point, nullptr);
            if (on_curve < 0) {
                const std::string detail =
                    KeyPair::openssl_error("EC_POINT_is_on_curve failed");
                EC_POINT_free(point);
                EC_GROUP_free(group);
                throw std::runtime_error(
                    std::string(what) + ": EC_POINT_is_on_curve failed: "
                    + detail);
            }
            if (on_curve == 0) {
                EC_POINT_free(point);
                EC_GROUP_free(group);
                throw std::invalid_argument(
                    std::string(what) + ": public key point is not on "
                    + kP384CurveName);
            }

            EC_POINT_free(point);
            EC_GROUP_free(group);
        }

        // Normalize a P-384 public key to the canonical 49-byte SEC1
        // compressed point, 0x02 or 0x03 followed by the 48-byte big-endian X
        // coordinate.  The encoding is computed from the uncompressed point
        // with the odd/even rule on Y, with no curve arithmetic and without
        // relying on any API-retained point form; this ensures a key loaded
        // from a compressed or uncompressed PEM/SPKI yields the same bytes.
        // The result length is checked and any other length is an internal
        // error.
        std::vector<uint8_t>
        p384_compressed_public_point(EVP_PKEY* pkey, const char* what)
        {
            const std::vector<uint8_t> uncompressed =
                encoded_p384_public_point(pkey, what);
            const size_t x_offset = 1;
            const size_t y_last_offset = kP384UncompressedPointBytes - 1;
            const uint8_t prefix =
                (uncompressed[y_last_offset] & 1) != 0 ? 0x03 : 0x02;

            std::vector<uint8_t> compressed;
            compressed.reserve(kP384CompressedPointBytes);
            compressed.push_back(prefix);
            compressed.insert(compressed.end(),
                              uncompressed.begin() + x_offset,
                              uncompressed.begin() + x_offset
                                  + kP384CoordinateBytes);
            if (compressed.size() != kP384CompressedPointBytes) {
                throw std::runtime_error(
                    std::string(what)
                    + ": normalized P-384 compressed point has "
                    + std::to_string(compressed.size())
                    + " bytes, expected "
                    + std::to_string(kP384CompressedPointBytes));
            }
            return compressed;
        }

        // Pin the curve and validate the public point of a decoded key; the
        // single check every loading and construction path runs.
        unsigned int
        checked_p384_key(EVP_PKEY* pkey, const char* what)
        {
            const unsigned int bits = checked_p384_curve(pkey, what);
            checked_p384_public_point(pkey, what);
            return bits;
        }

        // The ECDSA message digest for P-384 signing is SHA-384.  This is
        // independent of the key fingerprint, which is SHA-256 over the
        // 49-byte SEC1 compressed public point.
        const EVP_MD*
        p384_digest()
        {
            const EVP_MD* const md = EVP_sha384();
            if (md == nullptr) {
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: EVP_sha384 failed"));
            }
            return md;
        }

        struct BignumDeleter
        {
            void operator()(BIGNUM* bn) const
            {
                BN_free(bn);
            }
        };
        using BignumPtr = std::unique_ptr<BIGNUM, BignumDeleter>;

        struct EcdsaSigDeleter
        {
            void operator()(ECDSA_SIG* sig) const
            {
                ECDSA_SIG_free(sig);
            }
        };
        using EcdsaSigPtr = std::unique_ptr<ECDSA_SIG, EcdsaSigDeleter>;

        // Read the secp384r1 order n from the key for the low-S comparisons.
        BignumPtr
        p384_curve_order(EVP_PKEY* pkey, const char* what)
        {
            BIGNUM* raw = nullptr;
            if (EVP_PKEY_get_bn_param(pkey,
                                      OSSL_PKEY_PARAM_EC_ORDER,
                                      &raw) != 1) {
                if (raw != nullptr)
                    BN_free(raw);
                const std::string msg = std::string(what)
                    + ": EVP_PKEY_get_bn_param(EC_ORDER) failed";
                throw std::runtime_error(KeyPair::openssl_error(msg.c_str()));
            }
            if (raw == nullptr) {
                throw std::runtime_error(
                    std::string(what) + ": EC order is null");
            }
            return BignumPtr(raw);
        }

        // Deterministic P-384 ECDSA over SHA-384.  Signs `data` with
        // nonce-type:1 set unconditionally on the EVP_PKEY_CTX returned by
        // EVP_DigestSignInit(), and returns OpenSSL's internal DER signature.
        // The caller converts it to the P1363 form immediately; DER never
        // leaves P384KeyPair.
        std::vector<uint8_t>
        p384_evp_sign_der(EVP_PKEY* pkey, const std::vector<uint8_t>& data)
        {
            const EVP_MD* const md = p384_digest();
            EVP_MD_CTX* ctx = EVP_MD_CTX_new();
            if (ctx == nullptr) {
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: EVP_MD_CTX_new failed"));
            }
            try {
                EVP_PKEY_CTX* pctx = nullptr;
                if (EVP_DigestSignInit(ctx, &pctx, md, nullptr, pkey) != 1)
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::P384KeyPair: EVP_DigestSignInit failed"));
                if (pctx == nullptr) {
                    throw std::runtime_error(
                        "crypto::P384KeyPair: EVP_DigestSignInit returned no "
                        "EVP_PKEY_CTX");
                }

                // nonce-type must be set on the EVP_PKEY_CTX returned by
                // EVP_DigestSignInit(); EVP_MD_CTX_set_params() fails
                // silently.  There is no random-nonce path.
                int nonce_type = 1;
                OSSL_PARAM params[] = {
                    OSSL_PARAM_construct_int(
                        OSSL_SIGNATURE_PARAM_NONCE_TYPE, &nonce_type),
                    OSSL_PARAM_construct_end(),
                };
                if (EVP_PKEY_CTX_set_params(pctx, params) != 1)
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::P384KeyPair: setting nonce-type failed"));

                size_t sig_len = 0;
                if (EVP_DigestSign(ctx,
                                   nullptr,
                                   &sig_len,
                                   data.data(),
                                   data.size()) != 1)
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::P384KeyPair: EVP_DigestSign #1 failed"));
                std::vector<uint8_t> der(sig_len);
                if (EVP_DigestSign(ctx,
                                   der.data(),
                                   &sig_len,
                                   data.data(),
                                   data.size()) != 1)
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::P384KeyPair: EVP_DigestSign #2 failed"));
                der.resize(sig_len);
                EVP_MD_CTX_free(ctx);
                ctx = nullptr;
                return der;
            } catch (...) {
                if (ctx != nullptr)
                    EVP_MD_CTX_free(ctx);
                throw;
            }
        }

        // Convert OpenSSL's DER ECDSA signature to the 96-byte P1363 form,
        // normalizing s to low-S (s <= n/2, replacing s with n - s when it is
        // larger).  r and s are each serialized as 48 big-endian zero-padded
        // bytes with BN_bn2binpad().  Any DER parse or conversion failure is a
        // libcrypto or internal error and throws std::runtime_error.
        std::vector<uint8_t>
        ecdsa_der_to_p1363_low_s(EVP_PKEY* pkey,
                                 const std::vector<uint8_t>& der)
        {
            if (der.size() > static_cast<size_t>(LONG_MAX))
                throw std::runtime_error(
                    "crypto::P384KeyPair: ECDSA signature DER is too large");
            const unsigned char* p = der.data();
            EcdsaSigPtr sig(d2i_ECDSA_SIG(
                nullptr, &p, static_cast<long>(der.size())));
            if (sig == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: d2i_ECDSA_SIG failed"));
            if (p != der.data() + der.size())
                throw std::runtime_error(
                    "crypto::P384KeyPair: trailing data after ECDSA "
                    "signature DER");

            const BIGNUM* r = nullptr;
            const BIGNUM* s = nullptr;
            ECDSA_SIG_get0(sig.get(), &r, &s);
            if (r == nullptr || s == nullptr) {
                throw std::runtime_error(
                    "crypto::P384KeyPair: ECDSA_SIG_get0 returned null r or s");
            }

            const BignumPtr order = p384_curve_order(
                pkey, "crypto::P384KeyPair::sign");
            if (BN_is_zero(r) || BN_is_negative(r)
                    || BN_is_zero(s) || BN_is_negative(s)
                    || BN_cmp(r, order.get()) >= 0
                    || BN_cmp(s, order.get()) >= 0) {
                throw std::runtime_error(
                    "crypto::P384KeyPair: ECDSA sign produced an "
                    "out-of-range r or s");
            }

            BignumPtr half(BN_new());
            if (half == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: BN_new failed"));
            if (BN_rshift1(half.get(), order.get()) != 1)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: BN_rshift1 failed"));

            BignumPtr s_norm;
            if (BN_cmp(s, half.get()) > 0) {
                BignumPtr low(BN_new());
                if (low == nullptr)
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::P384KeyPair: BN_new failed"));
                if (BN_sub(low.get(), order.get(), s) != 1)
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::P384KeyPair: BN_sub failed"));
                if (BN_is_zero(low.get()) || BN_is_negative(low.get())
                        || BN_cmp(low.get(), half.get()) > 0) {
                    throw std::runtime_error(
                        "crypto::P384KeyPair: low-S normalization produced "
                        "an invalid s");
                }
                s_norm = std::move(low);
            } else {
                s_norm.reset(BN_dup(s));
                if (s_norm == nullptr)
                    throw std::runtime_error(KeyPair::openssl_error(
                        "crypto::P384KeyPair: BN_dup failed"));
            }

            std::vector<uint8_t> out(kP384SignatureBytes);
            const int r_written = BN_bn2binpad(r,
                                                out.data(),
                                                static_cast<int>(kP384CoordinateBytes));
            if (r_written != static_cast<int>(kP384CoordinateBytes))
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: BN_bn2binpad(r) failed"));
            const int s_written = BN_bn2binpad(
                s_norm.get(),
                out.data() + kP384CoordinateBytes,
                static_cast<int>(kP384CoordinateBytes));
            if (s_written != static_cast<int>(kP384CoordinateBytes))
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: BN_bn2binpad(s) failed"));
            return out;
        }

        // Validate a 96-byte P1363 signature and convert it to the DER form
        // the shared EVP verify path consumes.  Returns false for a wrong
        // length, an out-of-range r or s, or a high-S signature; throws
        // std::runtime_error only on a genuine libcrypto failure.
        bool
        p1363_to_der_low_s(EVP_PKEY* pkey,
                           const std::vector<uint8_t>& signature,
                           std::vector<uint8_t>& der_out,
                           const char* what)
        {
            if (signature.size() != kP384SignatureBytes)
                return false;

            BignumPtr r(BN_bin2bn(signature.data(),
                                  static_cast<int>(kP384CoordinateBytes),
                                  nullptr));
            if (r == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: BN_bin2bn(r) failed"));
            BignumPtr s(BN_bin2bn(signature.data() + kP384CoordinateBytes,
                                  static_cast<int>(kP384CoordinateBytes),
                                  nullptr));
            if (s == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: BN_bin2bn(s) failed"));

            const BignumPtr order = p384_curve_order(pkey, what);
            if (BN_is_zero(r.get()) || BN_is_negative(r.get())
                    || BN_cmp(r.get(), order.get()) >= 0
                    || BN_is_zero(s.get()) || BN_is_negative(s.get())
                    || BN_cmp(s.get(), order.get()) >= 0) {
                return false;
            }

            BignumPtr half(BN_new());
            if (half == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: BN_new failed"));
            if (BN_rshift1(half.get(), order.get()) != 1)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: BN_rshift1 failed"));
            if (BN_cmp(s.get(), half.get()) > 0)
                return false;

            EcdsaSigPtr sig(ECDSA_SIG_new());
            if (sig == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: ECDSA_SIG_new failed"));
            if (ECDSA_SIG_set0(sig.get(), r.get(), s.get()) != 1)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: ECDSA_SIG_set0 failed"));
            // Ownership of r and s passed to the ECDSA_SIG on success.
            r.release();
            s.release();

            unsigned char* der = nullptr;
            const int der_len = i2d_ECDSA_SIG(sig.get(), &der);
            if (der_len <= 0 || der == nullptr) {
                if (der != nullptr)
                    OPENSSL_free(der);
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: i2d_ECDSA_SIG failed"));
            }
            std::vector<uint8_t> out;
            try {
                out.assign(der, der + der_len);
            } catch (...) {
                OPENSSL_free(der);
                throw;
            }
            OPENSSL_free(der);
            der_out = std::move(out);
            return true;
        }

        // DER-encode an EVP_PKEY: the traditional ECPrivateKey form for a
        // private key, as i2d_PrivateKey() emits, and a SubjectPublicKeyInfo
        // for a public key.  Both are key storage encodings, not fingerprint
        // input: the fingerprint uses the normalized 49-byte SEC1 compressed
        // point (T3).
        std::vector<uint8_t>
        der_encode(EVP_PKEY* pkey, bool is_private)
        {
            unsigned char* der = nullptr;
            const int len =
                is_private ? i2d_PrivateKey(pkey, &der) : i2d_PUBKEY(pkey, &der);
            if (len <= 0 || der == nullptr) {
                if (der != nullptr)
                    OPENSSL_free(der);
                const std::string msg = is_private
                    ? "crypto::P384KeyPair: i2d_PrivateKey failed"
                    : "crypto::P384KeyPair: i2d_PUBKEY failed";
                throw std::runtime_error(KeyPair::openssl_error(msg.c_str()));
            }
            std::vector<uint8_t> out;
            try {
                out.assign(der, der + len);
            } catch (...) {
                OPENSSL_free(der);
                throw;
            }
            OPENSSL_free(der);
            return out;
        }

        // Decode a PKCS#8 or traditional EC private-key DER into an EVP_PKEY.
        EVP_PKEY*
        decode_private_der(const std::vector<uint8_t>& der)
        {
            if (der.size() > static_cast<size_t>(LONG_MAX))
                throw std::invalid_argument(
                    "crypto::P384KeyPair: private key DER is too large");
            const unsigned char* p = der.data();
            EVP_PKEY* pkey =
                d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der.size()));
            if (pkey == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: d2i_AutoPrivateKey failed"));
            if (p != der.data() + der.size()) {
                EVP_PKEY_free(pkey);
                throw std::invalid_argument(
                    "crypto::P384KeyPair: trailing data after private key DER");
            }
            return pkey;
        }

        // Decode an SPKI DER public key into an EVP_PKEY.
        EVP_PKEY*
        decode_public_der(const std::vector<uint8_t>& der)
        {
            if (der.size() > static_cast<size_t>(LONG_MAX))
                throw std::invalid_argument(
                    "crypto::P384KeyPair: public key DER is too large");
            const unsigned char* p = der.data();
            EVP_PKEY* pkey =
                d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
            if (pkey == nullptr)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: d2i_PUBKEY failed"));
            if (p != der.data() + der.size()) {
                EVP_PKEY_free(pkey);
                throw std::invalid_argument(
                    "crypto::P384KeyPair: trailing data after SPKI DER");
            }
            return pkey;
        }
    }

    P384KeyPair::P384KeyPair(bool has_private,
                             std::vector<uint8_t> private_der,
                             std::vector<uint8_t> public_der,
                             unsigned int bits)
        : private_present_(has_private),
          private_der_(std::move(private_der)),
          public_der_(std::move(public_der)),
          bits_(bits)
    {
    }

    P384KeyPair::P384KeyPair(const std::vector<uint8_t>& private_key_der)
    {
        if (private_key_der.empty())
            throw std::invalid_argument(
                "crypto::P384KeyPair: private key DER is empty");

        EVP_PKEY* pkey = decode_private_der(private_key_der);
        try {
            const unsigned int bits =
                checked_p384_key(pkey, "crypto::P384KeyPair");
            std::vector<uint8_t> public_der = der_encode(pkey, false);
            private_der_ = private_key_der;
            public_der_ = std::move(public_der);
            private_present_ = true;
            bits_ = bits;
            EVP_PKEY_free(pkey);
            pkey = nullptr;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    P384KeyPair
    P384KeyPair::from_public_key(const std::vector<uint8_t>& public_key_der)
    {
        if (public_key_der.empty())
            throw std::invalid_argument(
                "crypto::P384KeyPair: public key DER is empty");

        EVP_PKEY* pkey = decode_public_der(public_key_der);
        unsigned int bits = 0;
        try {
            bits = checked_p384_key(pkey, "crypto::P384KeyPair::from_public_key");
            EVP_PKEY_free(pkey);
            pkey = nullptr;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }

        return P384KeyPair(false,
                           std::vector<uint8_t>(),
                           public_key_der,
                           bits);
    }

    P384KeyPair
    P384KeyPair::from_certificate(const X509Certificate& cert)
    {
        return from_public_key(cert.public_key_der());
    }

    P384KeyPair
    P384KeyPair::generate()
    {
        // Generate a secp384r1 key through the EVP_PKEY_CTX keygen interface;
        // EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1) is the C
        // equivalent of the `ec_paramgen_curve:secp384r1` keygen parameter.
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
        if (ctx == nullptr)
            throw std::runtime_error(KeyPair::openssl_error(
                "crypto::P384KeyPair: EVP_PKEY_CTX_new_id failed"));

        EVP_PKEY* pkey = nullptr;
        try {
            if (EVP_PKEY_keygen_init(ctx) <= 0)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: EVP_PKEY_keygen_init failed"));
            if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1) <= 0)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: "
                    "EVP_PKEY_CTX_set_ec_paramgen_curve_nid failed"));
            if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
                throw std::runtime_error(KeyPair::openssl_error(
                    "crypto::P384KeyPair: EVP_PKEY_keygen failed"));

            const unsigned int bits =
                checked_p384_key(pkey, "crypto::P384KeyPair::generate");
            std::vector<uint8_t> priv = der_encode(pkey, true);
            std::vector<uint8_t> pub = der_encode(pkey, false);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            EVP_PKEY_CTX_free(ctx);
            ctx = nullptr;
            return P384KeyPair(true,
                               std::move(priv),
                               std::move(pub),
                               bits);
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            if (ctx)
                EVP_PKEY_CTX_free(ctx);
            throw;
        }
    }

    std::string
    P384KeyPair::algorithm() const
    {
        return "p384";
    }

    bool
    P384KeyPair::has_private() const
    {
        return private_present_;
    }

    unsigned int
    P384KeyPair::bits() const
    {
        return bits_;
    }

    std::vector<uint8_t>
    P384KeyPair::public_key() const
    {
        // DER SubjectPublicKeyInfo.  This is the stored key encoding, not the
        // raw public-key form hashed by the fingerprint (the 49-byte SEC1
        // compressed point, T3).
        return public_der_;
    }

    std::vector<uint8_t>
    P384KeyPair::private_key() const
    {
        if (!private_present_)
            throw std::runtime_error(
                "crypto::P384KeyPair::private_key: no private key");
        return private_der_;
    }

    std::string
    P384KeyPair::public_key_pem() const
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
    P384KeyPair::private_key_pem() const
    {
        if (!private_present_)
            throw std::runtime_error(
                "crypto::P384KeyPair::private_key_pem: no private key");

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
    P384KeyPair::sign(const std::vector<uint8_t>& data) const
    {
        if (!private_present_)
            throw std::runtime_error(
                "crypto::P384KeyPair::sign: no private key");
        if (data.empty())
            throw std::invalid_argument(
                "crypto::P384KeyPair::sign: data to sign is empty");

        EVP_PKEY* pkey = decode_private_der(private_der_);
        try {
            // OpenSSL signs deterministic ECDSA over SHA-384 with
            // nonce-type:1 and emits DER internally; convert it immediately
            // to the fixed 96-byte P1363 low-S form.  DER never leaves this
            // class.
            const std::vector<uint8_t> der = p384_evp_sign_der(pkey, data);
            const std::vector<uint8_t> p1363 =
                ecdsa_der_to_p1363_low_s(pkey, der);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return p1363;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    bool
    P384KeyPair::verify(const std::vector<uint8_t>& signature,
                        const std::vector<uint8_t>& data) const
    {
        // Only the fixed 96-byte P1363 form is accepted; DER or any other
        // length is a failed verification, not an exception.
        if (signature.size() != kP384SignatureBytes)
            return false;

        EVP_PKEY* pkey = decode_public_der(public_der_);
        try {
            std::vector<uint8_t> der;
            if (!p1363_to_der_low_s(pkey,
                                    signature,
                                    der,
                                    "crypto::P384KeyPair::verify")) {
                EVP_PKEY_free(pkey);
                pkey = nullptr;
                return false;
            }
            const bool ok =
                KeyPair::evp_verify(pkey, der, data, p384_digest());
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
    P384KeyPair::fingerprint_bytes() const
    {
        // The P-384 fingerprint hashes only the key's normalized 49-byte SEC1
        // compressed point (0x02/0x03 || X), never the SPKI DER returned by
        // public_key(), the 97-byte uncompressed point, or any API-retained
        // encoding.  Normalizing the loaded key makes a compressed-point PEM
        // and an uncompressed-point PEM for the same key produce the same
        // fingerprint.  The immutable key's cache is checked first so a
        // second call does not decode or normalize again.
        if (fingerprint_bytes_cached_)
            return fingerprint_bytes_;

        EVP_PKEY* pkey = decode_public_der(public_der_);
        try {
            const std::vector<uint8_t> compressed =
                p384_compressed_public_point(
                    pkey, "crypto::P384KeyPair::fingerprint_bytes");
            const std::vector<uint8_t> bytes =
                fingerprint_sha256_cached(compressed);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return bytes;
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    P384KeyPair
    P384KeyPair::take_p384_key(std::unique_ptr<KeyPair> key)
    {
        P384KeyPair* const p384 = dynamic_cast<P384KeyPair*>(key.get());
        if (p384 == nullptr) {
            throw std::invalid_argument(
                "crypto::P384KeyPair: loaded key is not P-384");
        }
        return std::move(*p384);
    }

    P384KeyPair
    P384KeyPair::load_private_key_pem(const std::string& pem)
    {
        EVP_PKEY* pkey = KeyPair::pem_read_private_key(pem, EVP_PKEY_EC);
        try {
            const unsigned int bits = checked_p384_key(
                pkey, "crypto::P384KeyPair::load_private_key_pem");
            std::vector<uint8_t> priv = der_encode(pkey, true);
            std::vector<uint8_t> pub = der_encode(pkey, false);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return P384KeyPair(true,
                               std::move(priv),
                               std::move(pub),
                               bits);
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    P384KeyPair
    P384KeyPair::load_private_key_pem(std::istream& in)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_private_key_pem(pem);
    }

    P384KeyPair
    P384KeyPair::load_private_key_pem_file(const std::string& path)
    {
        return load_private_key_pem(dqvn::read_file(path));
    }

    P384KeyPair
    P384KeyPair::load_private_key_pem(const std::string& pem,
                                      const std::string& passphrase)
    {
        return take_p384_key(
            KeyPair::load_private_key_pem(pem, passphrase));
    }

    P384KeyPair
    P384KeyPair::load_private_key_pem(
        const std::string& pem,
        const KeyPair::PassphraseCallback& callback)
    {
        return take_p384_key(
            KeyPair::load_private_key_pem(pem, callback));
    }

    P384KeyPair
    P384KeyPair::load_private_key_pem(std::istream& in,
                                      const std::string& passphrase)
    {
        return take_p384_key(
            KeyPair::load_private_key_pem(in, passphrase));
    }

    P384KeyPair
    P384KeyPair::load_private_key_pem(
        std::istream& in,
        const KeyPair::PassphraseCallback& callback)
    {
        return take_p384_key(
            KeyPair::load_private_key_pem(in, callback));
    }

    P384KeyPair
    P384KeyPair::load_private_key_pem_file(const std::string& path,
                                           const std::string& passphrase)
    {
        return take_p384_key(
            KeyPair::load_private_key_pem_file(path, passphrase));
    }

    P384KeyPair
    P384KeyPair::load_private_key_pem_file(
        const std::string& path,
        const KeyPair::PassphraseCallback& callback)
    {
        return take_p384_key(
            KeyPair::load_private_key_pem_file(path, callback));
    }

    P384KeyPair
    P384KeyPair::load_public_key_pem(const std::string& pem)
    {
        EVP_PKEY* pkey = KeyPair::pem_read_public_key(pem, EVP_PKEY_EC);
        try {
            const unsigned int bits = checked_p384_key(
                pkey, "crypto::P384KeyPair::load_public_key_pem");
            std::vector<uint8_t> pub = der_encode(pkey, false);
            EVP_PKEY_free(pkey);
            pkey = nullptr;
            return P384KeyPair(false,
                               std::vector<uint8_t>(),
                               std::move(pub),
                               bits);
        } catch (...) {
            if (pkey)
                EVP_PKEY_free(pkey);
            throw;
        }
    }

    P384KeyPair
    P384KeyPair::load_public_key_pem(std::istream& in)
    {
        std::string pem((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
        return load_public_key_pem(pem);
    }

    P384KeyPair
    P384KeyPair::load_public_key_pem_file(const std::string& path)
    {
        return load_public_key_pem(dqvn::read_file(path));
    }
}