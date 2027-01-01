// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared key fixtures for the P-384 key/fingerprint/cache path tests.
//
// p384_compressed_public_pem() turns a generated P-384 keypair into the same
// key encoded with a compressed SEC1 point, so tests can pass compressed and
// uncompressed SPKI PEMs for one key through the network and store paths.  The
// helper builds the SPKI DER directly from the uncompressed point and checks
// every length, so it does not depend on libcrypto's point-encoding choices.

#ifndef DQVN_TEST_P384_KEY_FIXTURES_H
#define DQVN_TEST_P384_KEY_FIXTURES_H

#include "Base64.h"
#include "Bytes.h"
#include "crypto/P384KeyPair.h"
#include "crypto/Sha256.h"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn_test
{

inline std::string
p384_compressed_public_pem(const dqvn::crypto::P384KeyPair& key)
{
    const std::vector<uint8_t> der = key.public_key();
    // A P-384 uncompressed SPKI DER is 120 bytes: 23 bytes of header and the
    // 97-byte 0x04 || X || Y point.
    constexpr std::size_t kUncompressedPointBytes = 97;
    constexpr std::size_t kUncompressedSpkiBytes = 23 + kUncompressedPointBytes;
    if (der.size() != kUncompressedSpkiBytes)
        throw std::runtime_error(
            "test: P-384 public key DER is not 120 bytes");
    const std::size_t point_offset = der.size() - kUncompressedPointBytes;
    if (der[point_offset] != 0x04)
        throw std::runtime_error(
            "test: P-384 public key DER does not hold an uncompressed point");

    std::vector<uint8_t> compressed;
    compressed.reserve(49);
    compressed.push_back(
        (der[point_offset + kUncompressedPointBytes - 1] & 1) != 0
            ? 0x03 : 0x02);
    compressed.insert(compressed.end(),
                      der.begin() + point_offset + 1,
                      der.begin() + point_offset + 1 + 48);

    // SubjectPublicKeyInfo with id-ecPublicKey and secp384r1.
    static const uint8_t kAlgorithmIdentifier[] = {
        0x30, 0x10,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
    };
    std::vector<uint8_t> spki;
    spki.reserve(2 + sizeof(kAlgorithmIdentifier) + 3 + compressed.size());
    spki.push_back(0x30);
    spki.push_back(static_cast<uint8_t>(
        sizeof(kAlgorithmIdentifier) + 3 + compressed.size()));
    spki.insert(spki.end(),
                kAlgorithmIdentifier,
                kAlgorithmIdentifier + sizeof(kAlgorithmIdentifier));
    spki.push_back(0x03);
    spki.push_back(static_cast<uint8_t>(compressed.size() + 1));
    spki.push_back(0x00);
    spki.insert(spki.end(), compressed.begin(), compressed.end());

    const std::string b64 = dqvn::Base64::encode_std_padded(spki);
    std::string pem = "-----BEGIN PUBLIC KEY-----\n";
    for (std::size_t i = 0; i < b64.size(); i += 64)
        pem += b64.substr(i, 64) + "\n";
    pem += "-----END PUBLIC KEY-----\n";
    return pem;
}

// A well-formed X25519 public key PEM, an algorithm the library implements no
// KeyPair for.  It is not an identity algorithm and must be refused by every
// identity key path; tests use it as the unsupported input.
inline const char*
unsupported_x25519_public_pem()
{
    return
        "-----BEGIN PUBLIC KEY-----\n"
        "MCowBQYDK2VuAyEA+ZPPRYUymQWze4efQrLpZXx4u569AKL5fnJnV2ky0Ck=\n"
        "-----END PUBLIC KEY-----\n";
}

// The matching X25519 private key PEM (PKCS#8).
inline const char*
unsupported_x25519_private_pem()
{
    return
        "-----BEGIN PRIVATE KEY-----\n"
        "MC4CAQAwBQYDK2VuBCIEIEBCxi8CodjQaEZNxiKrt/tqpO42e9pspT/hOJIJ3y9C\n"
        "-----END PRIVATE KEY-----\n";
}

// A fingerprint computed over the X25519 public key's raw 32 bytes.  The
// generic loader refuses the key, so no KeyPair path computes this value.
inline std::string
unsupported_x25519_public_fingerprint()
{
    const std::vector<uint8_t> raw = dqvn::Bytes::from_hex(
        "f993cf4585329905b37b879f42b2e9657c78bb9ebd00a2f97e7267576932d029");
    return dqvn::Base64::encode_urlsafe(dqvn::crypto::Sha256::hash(raw));
}

} // namespace dqvn_test

#endif // DQVN_TEST_P384_KEY_FIXTURES_H