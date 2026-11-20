// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Base64.h"

#include <algorithm>
#include <cstddef>
#include <stdexcept>
#include <string>
#include <vector>
#include <climits>

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/err.h>
#include <openssl/evp.h>

namespace dqvn
{

// Standard base64 encoding, not URL-safe, with padding.
// Using libcrypto/OpenSSL.
std::string
Base64::encode_std_padded(const std::vector<uint8_t>& data)
{
    BIO *bmem = nullptr;
    BIO *b64 = nullptr;
    BUF_MEM *bptr;
    std::string result;

    // BIO_write() takes an int length: a buffer larger than INT_MAX would be
    // truncated by the implicit conversion, silently encoding only part of the
    // input.  Reject anything that large outright; crypto::KeyPair (PEM) and
    // crypto::Sha256 (HMAC key) guard the same pattern.
    if (data.size() > static_cast<size_t>(INT_MAX))
        throw std::invalid_argument("Base64::encode_std_padded: data is too large");

    try {
        b64 = BIO_new(BIO_f_base64());
        if (b64 == nullptr)
            throw std::runtime_error("Base64::encode_std_padded: BIO_new failed");

        BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL); // Disable newlines for continuous string

        bmem = BIO_new(BIO_s_mem());
        if (bmem == nullptr)
            throw std::runtime_error("Base64::encode_std_padded: BIO_new failed");

        b64 = BIO_push(b64, bmem);

        // BIO_write() returns the number of input bytes it consumed.  A short
        // write means the chained memory BIO could not accept the whole buffer,
        // which would silently truncate the encoded output, so require the full
        // length rather than only rejecting the negative error return.
        int r = BIO_write(b64, data.data(), static_cast<int>(data.size()));
        if (r < 0 || static_cast<size_t>(r) != data.size())
            throw std::runtime_error("Base64::encode_std_padded: BIO_write failed");

        r = BIO_flush(b64);
        if (r <= 0)
            throw std::runtime_error("Base64::encode_std_padded: BIO_flush failed");

        r = BIO_get_mem_ptr(b64, &bptr);
        if (r <= 0)
            throw std::runtime_error("Base64::encode_std_padded: BIO_get_mem_ptr failed");

        result = std::string(bptr->data, bptr->length);
    } catch (const std::exception& e) {
        if (b64 != NULL)
            BIO_free_all(b64);
        throw std::runtime_error(std::string(e.what()) + ": " + ERR_error_string(ERR_get_error(), NULL));
    }

    BIO_free_all(b64);

    return result;
}

// Base64 URL-safe encoding without padding.
std::string
Base64::encode_urlsafe(const std::vector<uint8_t>& data)
{
    std::string s = encode_std_padded(data);

    std::replace(s.begin(), s.end(), '+', '-');
    std::replace(s.begin(), s.end(), '/', '_');
    s.erase(std::remove(s.begin(), s.end(), '='), s.end());
    return s;
}

// Standard or URL-safe base64 decoding.  Optional padding with '='.
// ASCII whitespace is ignored (RFC 4648): it is stripped before decoding and
// never triggers an error.  Input is otherwise validated before decoding:
// characters outside the base64 alphabets, misplaced or oversized '=' padding,
// and a final group too short to encode a whole byte all throw
// std::invalid_argument.  libcrypto's decoder would silently ignore such
// junk, so it is rejected here instead.
std::vector<uint8_t>
Base64::decode(const std::string& input)
{
    BIO *b64 = nullptr;
    BIO *bmem = nullptr;
    std::vector<uint8_t> result;

    std::string in = input;

    // RFC 4648: implementations may ignore whitespace when decoding.  Strip
    // ASCII whitespace so line-wrapped or stray-whitespace input decodes
    // cleanly and a whitespace char never trips the character-set validation.
    in.erase(std::remove_if(in.begin(), in.end(),
                            [](unsigned char c) {
                                return c == ' ' || c == '\f' || c == '\n' ||
                                       c == '\r' || c == '\t' || c == '\v';
                            }),
             in.end());

    std::replace(in.begin(), in.end(), '-', '+');
    std::replace(in.begin(), in.end(), '_', '/');

    // Split the string into data characters and trailing '=' padding.
    size_t last_data = in.find_last_not_of('=');
    size_t data_len = (last_data == std::string::npos) ? 0 : last_data + 1;
    size_t pad_count = in.size() - data_len;

    static const char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    if (pad_count > 2)
        throw std::invalid_argument("Base64::decode: more than two '=' padding characters");
    if (pad_count > 0 && (data_len + pad_count) % 4 != 0)
        throw std::invalid_argument("Base64::decode: '=' padding does not complete a 4-character group");
    if (in.find_first_not_of(kAlphabet) < data_len)
        throw std::invalid_argument("Base64::decode: invalid character in input");
    if (data_len % 4 == 1)
        throw std::invalid_argument("Base64::decode: final group is too short to encode a byte");

    // Re-pad to a multiple of four so the decoder sees a well-formed string.
    // This is a no-op for already-padded input.  The count is computed before
    // the loop so it does not drift as the string grows.
    size_t pad_to_add = (4 - in.size() % 4) % 4;
    for (size_t i = 0; i < pad_to_add; i++)
        in.push_back('=');

    // BIO_new_mem_buf() and BIO_read() below both take an int length: a buffer
    // larger than INT_MAX would truncate, or (once the cast goes negative) be
    // treated as a NUL-terminated string and read past the end.  in.size() is a
    // multiple of four at this point, so bounding it also bounds result.size(),
    // which is the length handed to BIO_read().  Reject anything that large
    // outright; crypto::KeyPair and crypto::Sha256 guard the same pattern.
    if (in.size() > static_cast<size_t>(INT_MAX))
        throw std::invalid_argument("Base64::decode: input is too large");

    result.resize(in.length());

    try {
        b64 = BIO_new(BIO_f_base64());
        if (b64 == nullptr)
            throw std::runtime_error("Base64::decode: BIO_new failed");
        bmem = BIO_new_mem_buf(in.data(), in.length());
        if (bmem == nullptr)
            throw std::runtime_error("Base64::decode: BIO_new_mem_buf failed");
        // BIO_push() never fails: it appends the source to the filter and
        // returns the new top of the chain (the filter), so bmem now names the
        // whole chain and BIO_free_all(bmem) below frees both BIOs.
        bmem = BIO_push(b64, bmem);
        if (bmem == nullptr)    // this should never happen, but be defensive anyway
            throw std::runtime_error("Base64::decode: BIO_push failed");

        BIO_set_flags(bmem, BIO_FLAGS_BASE64_NO_NL); // returns void, nothing to check
        if (BIO_set_close(bmem, BIO_CLOSE) != 1)
            throw std::runtime_error("Base64::decode: BIO_set_close failed");

        int decoded_size = BIO_read(bmem, result.data(), result.size());
        if (decoded_size < 0)
            throw std::runtime_error("Base64::decode: BIO_read failed");
        result.resize(decoded_size);

        BIO_free_all(bmem);
        bmem = nullptr;
    } catch (const std::exception& e) {
        if (bmem != nullptr)
            BIO_free_all(bmem);
        else if (b64 != nullptr)
            BIO_free(b64);
        throw std::runtime_error(std::string(e.what()) + ": " + ERR_error_string(ERR_get_error(), NULL));
    }

    return result;
}

} // namespace dqvn
