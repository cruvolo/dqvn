// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "crypto/X509Certificate.h"

#include "Bytes.h"
#include "OpenSslRaii.h"
#include "Platform.h"
#include "crypto/KeyPair.h"
#include "crypto/Sha256.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/pemerr.h>
#include <openssl/x509.h>

#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace dqvn::crypto
{
    namespace
    {
        constexpr std::size_t kFingerprintBytes = 32;

        // Format a libcrypto failure with the operation name and the current
        // error queue entry, matching KeyPair::openssl_error().
        std::string
        openssl_error(const std::string& what)
        {
            return what + ": " + ERR_error_string(ERR_get_error(), nullptr);
        }

        void
        check_bound(std::size_t size, std::size_t max_bytes, const std::string& what)
        {
            if (size > max_bytes) {
                throw std::invalid_argument(
                    what + ": input exceeds maximum size of "
                    + std::to_string(max_bytes) + " bytes");
            }
        }

        // Read a stream with a hard cap on the number of bytes consumed.
        // Reading stops with std::invalid_argument as soon as the input would
        // exceed max_bytes, so an oversized untrusted stream is never buffered
        // in full.
        std::vector<uint8_t>
        read_bounded(std::istream& in, std::size_t max_bytes, const std::string& what)
        {
            std::vector<uint8_t> data;
            char buffer[4096];
            while (in) {
                in.read(buffer, static_cast<std::streamsize>(sizeof(buffer)));
                const std::streamsize got = in.gcount();
                if (got > 0) {
                    check_bound(data.size() + static_cast<std::size_t>(got),
                                max_bytes,
                                what);
                    const unsigned char* const bytes =
                        reinterpret_cast<const unsigned char*>(buffer);
                    data.insert(data.end(),
                                bytes,
                                bytes + static_cast<std::size_t>(got));
                }
                if (in.eof())
                    break;
                if (!in)
                    throw std::runtime_error(what + ": stream read failed");
            }
            return data;
        }

        std::vector<uint8_t>
        read_bounded_file(const std::string& path,
                          std::size_t max_bytes,
                          const std::string& what)
        {
            std::ifstream in(path, std::ios::in | std::ios::binary);
            if (!in.is_open())
                throw std::runtime_error(what + ": cannot open file '" + path + "'");
            return read_bounded(in, max_bytes, what);
        }

        std::string
        bytes_to_string(const std::vector<uint8_t>& bytes)
        {
            return std::string(bytes.begin(), bytes.end());
        }

        // Convert an ASN1_OBJECT to its canonical numeric dotted form.
        // OBJ_obj2txt() with no_name=1 never prints a short name, so the result
        // is the numeric OID regardless of whether OpenSSL knows the object.
        std::string
        oid_to_numeric(const ASN1_OBJECT* object, const std::string& what)
        {
            if (object == nullptr)
                throw std::runtime_error(what + ": OID object is null");
            const int needed = OBJ_obj2txt(nullptr, 0, object, 1);
            if (needed <= 0 || needed >= INT_MAX)
                throw std::runtime_error(openssl_error(what + ": OBJ_obj2txt failed"));
            // OBJ_obj2txt() writes a trailing NUL; reserve one extra byte and
            // check that the second call reports the same length.
            std::string text(static_cast<std::size_t>(needed) + 1, '\0');
            const int written = OBJ_obj2txt(&text[0],
                                            static_cast<int>(text.size()),
                                            object,
                                            1);
            if (written != needed)
                throw std::runtime_error(openssl_error(what + ": OBJ_obj2txt failed"));
            text.resize(static_cast<std::size_t>(needed));
            return text;
        }

        // Lexical check for a numeric dotted OID.  OBJ_txt2obj() is too lenient
        // for an accessor API: it accepts a trailing dot ("1.2.3.4.") and an
        // empty component ("1.2.3..4" becomes 1.2.3.0.4), and it folds leading
        // zeros.  Require digits-only components with no leading zero and at
        // least two arcs before handing the text to libcrypto.
        bool
        valid_numeric_oid(const std::string& oid)
        {
            if (oid.empty())
                return false;
            bool have_dot = false;
            std::size_t start = 0;
            for (;;) {
                const std::size_t dot = oid.find('.', start);
                const std::size_t end =
                    (dot == std::string::npos) ? oid.size() : dot;
                if (end == start)
                    return false;
                if (end - start > 1 && oid[start] == '0')
                    return false;
                for (std::size_t i = start; i < end; ++i) {
                    if (oid[i] < '0' || oid[i] > '9')
                        return false;
                }
                if (dot == std::string::npos)
                    break;
                have_dot = true;
                start = dot + 1;
            }
            return have_dot;
        }

        // Parse a numeric dotted OID string strictly.  no_name=1 makes
        // OBJ_txt2obj() reject a symbolic name such as "CN": only the numeric
        // form is accepted, so a caller cannot silently resolve a different
        // attribute than the numeric OID it named.
        detail::Asn1ObjectPtr
        parse_numeric_oid(const std::string& oid, const std::string& what)
        {
            if (oid.empty())
                throw std::invalid_argument(what + ": OID is empty");
            if (oid.size() > static_cast<std::size_t>(INT_MAX))
                throw std::invalid_argument(what + ": OID is too long");
            if (!valid_numeric_oid(oid)) {
                throw std::invalid_argument(
                    what + ": invalid numeric OID '" + oid + "'");
            }
            ERR_clear_error();
            detail::Asn1ObjectPtr object(OBJ_txt2obj(oid.c_str(), 1));
            if (!object) {
                ERR_clear_error();
                throw std::invalid_argument(
                    what + ": invalid numeric OID '" + oid + "'");
            }
            return object;
        }

        // Strict DER decoding of one certificate: trailing bytes are rejected
        // rather than ignored, so concatenated DER input cannot hide a second
        // certificate from the caller.
        detail::X509Ptr
        decode_der(const std::vector<uint8_t>& der)
        {
            if (der.empty())
                throw std::invalid_argument(
                    "crypto::X509Certificate: DER input is empty");
            if (der.size() > static_cast<std::size_t>(LONG_MAX))
                throw std::invalid_argument(
                    "crypto::X509Certificate: DER input is too large");
            ERR_clear_error();
            const unsigned char* p = der.data();
            detail::X509Ptr cert(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
            if (!cert)
                throw std::runtime_error(
                    openssl_error("crypto::X509Certificate: d2i_X509 failed"));
            if (p != der.data() + der.size())
                throw std::invalid_argument(
                    "crypto::X509Certificate: trailing data after DER certificate");
            return cert;
        }

        // Decode one or more PEM certificates from memory.  When `single` is
        // true, a second certificate is an error; when false, all certificates
        // are returned in bundle order.  At end of input libcrypto reports
        // PEM_R_NO_START_LINE, which is the normal stop condition and is cleared
        // from the error queue; any other failure is a malformed PEM block.
        std::vector<detail::X509Ptr>
        decode_pem(const std::string& pem, bool single)
        {
            if (pem.empty())
                throw std::invalid_argument(
                    "crypto::X509Certificate: PEM input is empty");
            if (pem.size() > static_cast<std::size_t>(INT_MAX))
                throw std::invalid_argument(
                    "crypto::X509Certificate: PEM input is too large");
            detail::BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
            if (!bio)
                throw std::runtime_error(
                    openssl_error("crypto::X509Certificate: BIO_new_mem_buf failed"));
            ERR_clear_error();
            std::vector<detail::X509Ptr> certs;
            for (;;) {
                X509* const raw =
                    PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
                if (raw == nullptr) {
                    const unsigned long err = ERR_peek_last_error();
                    if (err == 0
                            || (ERR_GET_LIB(err) == ERR_LIB_PEM
                                && ERR_GET_REASON(err) == PEM_R_NO_START_LINE)) {
                        ERR_clear_error();
                        break;
                    }
                    throw std::runtime_error(
                        openssl_error("crypto::X509Certificate: "
                                      "PEM_read_bio_X509 failed"));
                }
                detail::X509Ptr cert(raw);
                if (single && !certs.empty()) {
                    throw std::invalid_argument(
                        "crypto::X509Certificate: PEM contains more than one "
                        "certificate; use load_pem_bundle()");
                }
                certs.push_back(std::move(cert));
            }
            if (certs.empty()) {
                throw std::invalid_argument(
                    "crypto::X509Certificate: PEM input contains no certificate");
            }
            return certs;
        }

        std::vector<uint8_t>
        encode_der(X509* cert, const char* what)
        {
            unsigned char* der = nullptr;
            const int len = i2d_X509(cert, &der);
            if (len <= 0) {
                if (der != nullptr)
                    OPENSSL_free(der);
                throw std::runtime_error(openssl_error(what));
            }
            if (der == nullptr)
                throw std::runtime_error(std::string(what) + ": null DER buffer");
            std::vector<uint8_t> out(der, der + len);
            OPENSSL_free(der);
            return out;
        }

        std::string
        name_to_string(const X509_NAME* name)
        {
            detail::BioPtr bio(BIO_new(BIO_s_mem()));
            if (!bio) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: BIO_new for name rendering failed"));
            }
            const int written = X509_NAME_print_ex(bio.get(), name, 0, XN_FLAG_RFC2253);
            if (written < 0) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: X509_NAME_print_ex failed"));
            }
            char* data = nullptr;
            const long len = BIO_get_mem_data(bio.get(), &data);
            if (len < 0) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: BIO_get_mem_data failed"));
            }
            if (len > 0 && data == nullptr) {
                throw std::runtime_error(
                    "crypto::X509Certificate: BIO memory data is null");
            }
            if (len == 0)
                return std::string();
            return std::string(data, static_cast<std::size_t>(len));
        }

        void
        extract_attributes(
            const X509_NAME* name,
            std::vector<std::pair<std::string, std::string>>& out)
        {
            const int count = X509_NAME_entry_count(name);
            if (count < 0) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: X509_NAME_entry_count failed"));
            }
            out.reserve(static_cast<std::size_t>(count));
            for (int i = 0; i < count; ++i) {
                const X509_NAME_ENTRY* const entry = X509_NAME_get_entry(name, i);
                if (entry == nullptr) {
                    throw std::runtime_error(openssl_error(
                        "crypto::X509Certificate: X509_NAME_get_entry failed"));
                }
                const ASN1_OBJECT* const object = X509_NAME_ENTRY_get_object(entry);
                if (object == nullptr) {
                    throw std::runtime_error(openssl_error(
                        "crypto::X509Certificate: "
                        "X509_NAME_ENTRY_get_object failed"));
                }
                const std::string oid = oid_to_numeric(
                    object,
                    "crypto::X509Certificate: subject attribute OID");
                const ASN1_STRING* const data = X509_NAME_ENTRY_get_data(entry);
                if (data == nullptr) {
                    throw std::runtime_error(openssl_error(
                        "crypto::X509Certificate: X509_NAME_ENTRY_get_data failed"));
                }
                unsigned char* utf8 = nullptr;
                const int len = ASN1_STRING_to_UTF8(&utf8, data);
                if (len < 0) {
                    if (utf8 != nullptr)
                        OPENSSL_free(utf8);
                    throw std::runtime_error(openssl_error(
                        "crypto::X509Certificate: ASN1_STRING_to_UTF8 failed"));
                }
                std::string value;
                if (len > 0) {
                    if (utf8 == nullptr) {
                        throw std::runtime_error(
                            "crypto::X509Certificate: UTF-8 attribute data is null");
                    }
                    value.assign(reinterpret_cast<const char*>(utf8),
                                 static_cast<std::size_t>(len));
                }
                if (utf8 != nullptr)
                    OPENSSL_free(utf8);
                out.emplace_back(oid, std::move(value));
            }
        }

        std::vector<uint8_t>
        serial_number_bytes(X509* cert)
        {
            const ASN1_INTEGER* const serial = X509_get0_serialNumber(cert);
            if (serial == nullptr) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: X509_get0_serialNumber failed"));
            }
            detail::BignumPtr bn(ASN1_INTEGER_to_BN(serial, nullptr));
            if (!bn) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: ASN1_INTEGER_to_BN failed"));
            }
            if (BN_is_negative(bn.get())) {
                throw std::runtime_error(
                    "crypto::X509Certificate: certificate serial number is negative");
            }
            if (BN_is_zero(bn.get()))
                return std::vector<uint8_t>{0x00};
            const int len = BN_num_bytes(bn.get());
            if (len <= 0) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: BN_num_bytes failed"));
            }
            std::vector<uint8_t> out(static_cast<std::size_t>(len));
            if (BN_bn2bin(bn.get(), out.data()) != len) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: BN_bn2bin failed"));
            }
            return out;
        }

        int64_t
        validity_time(const ASN1_TIME* time, const char* which)
        {
            if (time == nullptr) {
                throw std::runtime_error(openssl_error(
                    std::string("crypto::X509Certificate: ") + which + " is missing"));
            }
            struct tm tm = {};
            if (ASN1_TIME_to_tm(time, &tm) != 1) {
                throw std::runtime_error(openssl_error(
                    std::string("crypto::X509Certificate: ASN1_TIME_to_tm(")
                    + which + ") failed"));
            }
            errno = 0;
            const time_t epoch = Platform::instance().timegm(tm);
            if (epoch == static_cast<time_t>(-1) && errno != 0) {
                throw std::runtime_error(
                    std::string("crypto::X509Certificate: timegm(")
                    + which + ") failed");
            }
            return static_cast<int64_t>(epoch);
        }

        std::vector<uint8_t>
        spki_der(X509* cert)
        {
            detail::EvpPkeyPtr pkey(X509_get_pubkey(cert));
            if (!pkey) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: X509_get_pubkey failed"));
            }
            unsigned char* der = nullptr;
            const int len = i2d_PUBKEY(pkey.get(), &der);
            if (len <= 0) {
                if (der != nullptr)
                    OPENSSL_free(der);
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: i2d_PUBKEY failed"));
            }
            if (der == nullptr) {
                throw std::runtime_error(
                    "crypto::X509Certificate: i2d_PUBKEY returned null data");
            }
            std::vector<uint8_t> out(der, der + len);
            OPENSSL_free(der);
            return out;
        }

        std::vector<X509Certificate::Extension>
        extension_list(X509* cert)
        {
            const int count = X509_get_ext_count(cert);
            if (count < 0) {
                throw std::runtime_error(openssl_error(
                    "crypto::X509Certificate: X509_get_ext_count failed"));
            }
            std::vector<X509Certificate::Extension> out;
            out.reserve(static_cast<std::size_t>(count));
            for (int i = 0; i < count; ++i) {
                const X509_EXTENSION* const borrowed = X509_get_ext(cert, i);
                if (borrowed == nullptr) {
                    throw std::runtime_error(openssl_error(
                        "crypto::X509Certificate: X509_get_ext failed"));
                }
                detail::X509ExtensionPtr ext(X509_EXTENSION_dup(borrowed));
                if (!ext) {
                    throw std::runtime_error(openssl_error(
                        "crypto::X509Certificate: X509_EXTENSION_dup failed"));
                }
                const ASN1_OBJECT* const object = X509_EXTENSION_get_object(ext.get());
                if (object == nullptr) {
                    throw std::runtime_error(openssl_error(
                        "crypto::X509Certificate: X509_EXTENSION_get_object failed"));
                }
                const ASN1_OCTET_STRING* const data = X509_EXTENSION_get_data(ext.get());
                if (data == nullptr) {
                    throw std::runtime_error(openssl_error(
                        "crypto::X509Certificate: X509_EXTENSION_get_data failed"));
                }
                const int len = detail::asn1_string_length(data);
                if (len < 0) {
                    throw std::runtime_error(openssl_error(
                        "crypto::X509Certificate: ASN1_STRING_length failed"));
                }
                const unsigned char* const bytes = ASN1_STRING_get0_data(data);
                if (len > 0 && bytes == nullptr) {
                    throw std::runtime_error(
                        "crypto::X509Certificate: extension value data is null");
                }
                X509Certificate::Extension extension;
                extension.oid = oid_to_numeric(
                    object,
                    "crypto::X509Certificate: extension OID");
                extension.critical =
                    X509_EXTENSION_get_critical(ext.get()) != 0;
                if (len > 0)
                    extension.value.assign(bytes, bytes + len);
                out.push_back(std::move(extension));
            }
            return out;
        }
    }

    X509Certificate::X509Certificate(std::vector<uint8_t> der, X509* cert)
        : der_(std::move(der))
    {
        if (cert == nullptr) {
            throw std::invalid_argument(
                "crypto::X509Certificate: parsed certificate is null");
        }

        const X509_NAME* const subject = X509_get_subject_name(cert);
        if (subject == nullptr) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate: X509_get_subject_name failed"));
        }
        const X509_NAME* const issuer = X509_get_issuer_name(cert);
        if (issuer == nullptr) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate: X509_get_issuer_name failed"));
        }
        detail::X509NamePtr subject_dup(X509_NAME_dup(subject));
        if (!subject_dup) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate: X509_NAME_dup(subject) failed"));
        }
        detail::X509NamePtr issuer_dup(X509_NAME_dup(issuer));
        if (!issuer_dup) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate: X509_NAME_dup(issuer) failed"));
        }

        subject_name_ = name_to_string(subject_dup.get());
        issuer_name_ = name_to_string(issuer_dup.get());
        extract_attributes(subject_dup.get(), subject_attributes_);

        serial_bytes_ = serial_number_bytes(cert);
        not_before_ = validity_time(X509_get0_notBefore(cert), "notBefore");
        not_after_ = validity_time(X509_get0_notAfter(cert), "notAfter");
        public_key_der_ = spki_der(cert);
        extensions_ = extension_list(cert);

        fingerprint_ = Sha256::hash(der_);
        if (fingerprint_.size() != kFingerprintBytes) {
            throw std::runtime_error(
                "crypto::X509Certificate: SHA-256 certificate fingerprint has "
                "the wrong length");
        }
        public_key_fingerprint_ = Sha256::hash(public_key_der_);
        if (public_key_fingerprint_.size() != kFingerprintBytes) {
            throw std::runtime_error(
                "crypto::X509Certificate: SHA-256 public key fingerprint has "
                "the wrong length");
        }
    }

    X509Certificate
    X509Certificate::from_der(const std::vector<uint8_t>& der, std::size_t max_bytes)
    {
        check_bound(der.size(), max_bytes, "crypto::X509Certificate: DER input");
        detail::X509Ptr cert = decode_der(der);
        return X509Certificate(der, cert.get());
    }

    X509Certificate
    X509Certificate::from_der(const std::string& der, std::size_t max_bytes)
    {
        check_bound(der.size(), max_bytes, "crypto::X509Certificate: DER input");
        std::vector<uint8_t> bytes(der.begin(), der.end());
        detail::X509Ptr cert = decode_der(bytes);
        return X509Certificate(std::move(bytes), cert.get());
    }

    X509Certificate
    X509Certificate::from_der(std::istream& in, std::size_t max_bytes)
    {
        std::vector<uint8_t> bytes =
            read_bounded(in,
                         max_bytes,
                         "crypto::X509Certificate: DER input");
        detail::X509Ptr cert = decode_der(bytes);
        return X509Certificate(std::move(bytes), cert.get());
    }

    X509Certificate
    X509Certificate::from_der_file(const std::string& path, std::size_t max_bytes)
    {
        std::vector<uint8_t> bytes =
            read_bounded_file(path,
                              max_bytes,
                              "crypto::X509Certificate: DER file");
        detail::X509Ptr cert = decode_der(bytes);
        return X509Certificate(std::move(bytes), cert.get());
    }

    X509Certificate
    X509Certificate::load_pem(const std::string& pem, std::size_t max_bytes)
    {
        check_bound(pem.size(), max_bytes, "crypto::X509Certificate: PEM input");
        std::vector<detail::X509Ptr> certs = decode_pem(pem, true);
        std::vector<uint8_t> der =
            encode_der(certs.front().get(),
                       "crypto::X509Certificate: i2d_X509 failed");
        return X509Certificate(std::move(der), certs.front().get());
    }

    X509Certificate
    X509Certificate::load_pem(std::istream& in, std::size_t max_bytes)
    {
        const std::vector<uint8_t> bytes =
            read_bounded(in,
                         max_bytes,
                         "crypto::X509Certificate: PEM input");
        return load_pem(bytes_to_string(bytes), max_bytes);
    }

    X509Certificate
    X509Certificate::load_pem_file(const std::string& path, std::size_t max_bytes)
    {
        const std::vector<uint8_t> bytes =
            read_bounded_file(path,
                              max_bytes,
                              "crypto::X509Certificate: PEM file");
        return load_pem(bytes_to_string(bytes), max_bytes);
    }

    std::vector<X509Certificate>
    X509Certificate::load_pem_bundle(const std::string& pem, std::size_t max_bytes)
    {
        check_bound(pem.size(), max_bytes, "crypto::X509Certificate: PEM input");
        std::vector<detail::X509Ptr> certs = decode_pem(pem, false);
        std::vector<X509Certificate> out;
        out.reserve(certs.size());
        for (const detail::X509Ptr& cert : certs) {
            std::vector<uint8_t> der =
                encode_der(cert.get(),
                           "crypto::X509Certificate: i2d_X509 failed");
            out.push_back(X509Certificate(std::move(der), cert.get()));
        }
        return out;
    }

    std::vector<X509Certificate>
    X509Certificate::load_pem_bundle(std::istream& in, std::size_t max_bytes)
    {
        const std::vector<uint8_t> bytes =
            read_bounded(in,
                         max_bytes,
                         "crypto::X509Certificate: PEM input");
        return load_pem_bundle(bytes_to_string(bytes), max_bytes);
    }

    std::vector<X509Certificate>
    X509Certificate::load_pem_bundle_file(const std::string& path,
                                          std::size_t max_bytes)
    {
        const std::vector<uint8_t> bytes =
            read_bounded_file(path,
                              max_bytes,
                              "crypto::X509Certificate: PEM file");
        return load_pem_bundle(bytes_to_string(bytes), max_bytes);
    }

    const std::vector<uint8_t>&
    X509Certificate::der() const
    {
        return der_;
    }

    const std::string&
    X509Certificate::subject_name() const
    {
        return subject_name_;
    }

    const std::string&
    X509Certificate::issuer_name() const
    {
        return issuer_name_;
    }

    std::optional<std::string>
    X509Certificate::common_name() const
    {
        for (const auto& attribute : subject_attributes_) {
            if (attribute.first == "2.5.4.3")
                return attribute.second;
        }
        return std::nullopt;
    }

    std::optional<std::string>
    X509Certificate::subject_attribute(const std::string& oid) const
    {
        const detail::Asn1ObjectPtr object =
            parse_numeric_oid(oid,
                              "crypto::X509Certificate::subject_attribute");
        const std::string canonical =
            oid_to_numeric(object.get(),
                           "crypto::X509Certificate::subject_attribute");
        for (const auto& attribute : subject_attributes_) {
            if (attribute.first == canonical)
                return attribute.second;
        }
        return std::nullopt;
    }

    const std::vector<uint8_t>&
    X509Certificate::serial_bytes() const
    {
        return serial_bytes_;
    }

    std::string
    X509Certificate::serial_hex() const
    {
        return Bytes::to_hex(serial_bytes_);
    }

    int64_t
    X509Certificate::not_before() const
    {
        return not_before_;
    }

    int64_t
    X509Certificate::not_after() const
    {
        return not_after_;
    }

    const std::vector<uint8_t>&
    X509Certificate::public_key_der() const
    {
        return public_key_der_;
    }

    RsaKeyPair
    X509Certificate::rsa_public_key() const
    {
        return RsaKeyPair::from_public_key(public_key_der_);
    }

    std::optional<X509Certificate::Extension>
    X509Certificate::extension(const std::string& oid) const
    {
        const detail::Asn1ObjectPtr object =
            parse_numeric_oid(oid, "crypto::X509Certificate::extension");
        const std::string canonical =
            oid_to_numeric(object.get(),
                           "crypto::X509Certificate::extension");
        for (const Extension& ext : extensions_) {
            if (ext.oid == canonical)
                return ext;
        }
        return std::nullopt;
    }

    const std::vector<uint8_t>&
    X509Certificate::fingerprint() const
    {
        return fingerprint_;
    }

    const std::vector<uint8_t>&
    X509Certificate::public_key_fingerprint() const
    {
        return public_key_fingerprint_;
    }

    bool
    X509Certificate::verify_signed_by(const X509Certificate& issuer) const
    {
        const detail::X509Ptr cert = decode_der(der_);
        const detail::X509Ptr issuer_cert = decode_der(issuer.der_);
        detail::EvpPkeyPtr pkey(X509_get_pubkey(issuer_cert.get()));
        if (!pkey) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate::verify_signed_by: "
                "X509_get_pubkey failed"));
        }
        const int ok = X509_verify(cert.get(), pkey.get());
        if (ok < 0) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate::verify_signed_by: X509_verify failed"));
        }
        if (ok == 0) {
            ERR_clear_error();
            return false;
        }
        return true;
    }

    bool
    X509Certificate::is_self_signed() const
    {
        const detail::X509Ptr cert = decode_der(der_);
        const X509_NAME* const subject = X509_get_subject_name(cert.get());
        if (subject == nullptr) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate::is_self_signed: "
                "X509_get_subject_name failed"));
        }
        const X509_NAME* const issuer = X509_get_issuer_name(cert.get());
        if (issuer == nullptr) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate::is_self_signed: "
                "X509_get_issuer_name failed"));
        }
        if (X509_NAME_cmp(subject, issuer) != 0)
            return false;
        detail::EvpPkeyPtr pkey(X509_get_pubkey(cert.get()));
        if (!pkey) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate::is_self_signed: "
                "X509_get_pubkey failed"));
        }
        const int ok = X509_verify(cert.get(), pkey.get());
        if (ok < 0) {
            throw std::runtime_error(openssl_error(
                "crypto::X509Certificate::is_self_signed: X509_verify failed"));
        }
        if (ok == 0) {
            ERR_clear_error();
            return false;
        }
        return true;
    }
}