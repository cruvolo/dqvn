// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "LinuxPlatform.h"

#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <ctime>

namespace dqvn
{
    namespace
    {
        // Render the head of the current OpenSSL error stack as text.  The
        // caller captures it immediately after the failing call, before any
        // other OpenSSL call can clear or alter the stack (irc-tls.md
        // Section 4.11).
        std::string
        openssl_error_text()
        {
            const unsigned long err = ERR_get_error();
            if (err == 0)
                return "no OpenSSL error recorded";
            char buffer[256];
            ERR_error_string_n(err, buffer, sizeof(buffer));
            return buffer;
        }

        // Frees the store on every path, including an exception thrown while
        // collecting or encoding the certificates.
        struct X509StoreGuard
        {
            X509_STORE* store;

            explicit X509StoreGuard(X509_STORE* s) : store(s) {}
            ~X509StoreGuard()
            {
                if (store != nullptr)
                    X509_STORE_free(store);
            }
            X509StoreGuard(const X509StoreGuard&) = delete;
            X509StoreGuard& operator=(const X509StoreGuard&) = delete;
        };
    }

    // This is the platform implementation exercised by CI and the unit tests.
    std::string
    LinuxPlatform::os_name() const
    {
        return "linux";
    }

    std::string
    LinuxPlatform::config_directory() const
    {
        // The dqvn-specific override wins over every per-OS convention.
        const std::string override_dir = config_directory_override();
        if (!override_dir.empty())
            return override_dir;
        // XDG Base Directory Specification: $XDG_CONFIG_HOME/dqvn, falling back
        // to $HOME/.config/dqvn.
        const char* xdg = std::getenv("XDG_CONFIG_HOME");
        if (xdg != nullptr && *xdg != '\0') {
            return (std::filesystem::path(xdg) / "dqvn").string();
        }
        const char* home = std::getenv("HOME");
        if (home == nullptr)
            throw std::runtime_error("LinuxPlatform::config_directory: neither XDG_CONFIG_HOME nor HOME is set");
        return (std::filesystem::path(home) / ".config" / "dqvn").string();
    }

    // ::strptime returns a pointer just past the last converted character, or
    // NULL on the first mismatch (including an out-of-range field value, which
    // POSIX requires to fail the whole parse).  Both glibc and macOS libc
    // provide it, but the macOS version is broken.
    size_t
    LinuxPlatform::strptime(const std::string& input,
                            const std::string& format,
                            struct tm& result) const
    {
        char* end = ::strptime(input.c_str(), format.c_str(), &result);
        if (end == nullptr)
            return 0;
        return static_cast<size_t>(end - input.c_str());
    }

    std::vector<std::vector<uint8_t>>
    LinuxPlatform::system_ca_certificates() const
    {
        // Ask OpenSSL for its own default locations rather than hard-coding
        // distribution paths.  On every Linux distribution OpenSSL's compiled-in
        // paths point at the OS package's bundle (/etc/ssl/certs/ca-certificates.crt
        // on Debian/Ubuntu, /etc/pki/tls/certs/ca-bundle.crt on RHEL/Fedora), and
        // X509_STORE_set_default_paths() honours SSL_CERT_FILE and SSL_CERT_DIR,
        // which operators and test harnesses use to override the store.
        ERR_clear_error();
        X509_STORE* raw_store = X509_STORE_new();
        if (raw_store == nullptr) {
            throw std::runtime_error("LinuxPlatform::system_ca_certificates: X509_STORE_new failed: "
                                     + openssl_error_text());
        }
        const X509StoreGuard store(raw_store);
        if (X509_STORE_set_default_paths(store.store) != 1) {
            const std::string reason = openssl_error_text();
            throw std::runtime_error("LinuxPlatform::system_ca_certificates: "
                                     "X509_STORE_set_default_paths failed: " + reason);
        }

        std::vector<std::vector<uint8_t>> result;
        // Walk the store's objects.  Both the stack and its count are checked:
        // a NULL stack is possible and sk_X509_OBJECT_num() returns a negative
        // value for it.
        STACK_OF(X509_OBJECT)* objects = X509_STORE_get0_objects(store.store);
        if (objects == nullptr) {
            throw std::runtime_error("LinuxPlatform::system_ca_certificates: "
                                     "X509_STORE_get0_objects returned NULL");
        }
        const int count = sk_X509_OBJECT_num(objects);
        if (count < 0) {
            throw std::runtime_error("LinuxPlatform::system_ca_certificates: "
                                     "sk_X509_OBJECT_num returned a negative count");
        }
        for (int i = 0; i < count; ++i) {
            X509_OBJECT* object = sk_X509_OBJECT_value(objects, i);
            if (object == nullptr || X509_OBJECT_get_type(object) != X509_LU_X509)
                continue;
            X509* cert = X509_OBJECT_get0_X509(object);
            if (cert == nullptr)
                continue;
            const int len = i2d_X509(cert, nullptr);
            if (len <= 0) {
                ERR_clear_error();
                continue;
            }
            std::vector<uint8_t> der(static_cast<size_t>(len));
            unsigned char* p = der.data();
            if (i2d_X509(cert, &p) != len) {
                ERR_clear_error();
                continue;
            }
            result.push_back(std::move(der));
        }
        return result;
    }
}
