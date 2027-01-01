// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// UNTESTED: this implementation is only built on macOS, which the Linux dev
// environment and CI never do; its methods are not verified by the unit tests.

#include "MacOSPlatform.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <ctime>
#include <algorithm>

namespace dqvn
{
    namespace
    {
        // Releases a CoreFoundation object on every path, including an
        // exception thrown while collecting the certificates.
        struct CFRef
        {
            CFTypeRef ref;

            explicit CFRef(CFTypeRef r) : ref(r) {}
            ~CFRef()
            {
                if (ref != nullptr)
                    CFRelease(ref);
            }
            CFRef(const CFRef&) = delete;
            CFRef& operator=(const CFRef&) = delete;
        };
    }

    std::string
    MacOSPlatform::os_name() const
    {
        return "macos";
    }

    std::string
    MacOSPlatform::config_directory() const
    {
        // The dqvn-specific override applies to every platform, so a caller
        // that sets it gets the same location on macOS as elsewhere.
        // $XDG_CONFIG_HOME is not a macOS convention and is not consulted here.
        const std::string override_dir = config_directory_override();
        if (!override_dir.empty())
            return override_dir;
        // Apple's convention for per-user application data.
        const char* home = std::getenv("HOME");
        if (home == nullptr)
            throw std::runtime_error("MacOSPlatform::config_directory: HOME is not set");
        return (std::filesystem::path(home) / "Library" / "Application Support" / "dqvn").string();
    }

    // ::strptime returns a pointer just past the last converted character, or NULL on the first
    // mismatch (including an out-of-range field value, which POSIX requires to fail the whole
    // parse).  Both glibc and macOS libc provide strptime, but the macOS version is broken.  On
    // macOS, if the input string is exhausted, parsing stops and there is no error reported.  This
    // implementation tries to work around that by comparing strptime() and strftime(), which should
    // be inverse operations when complete and correct.
    size_t
    MacOSPlatform::strptime(const std::string& input,
                            const std::string& format,
                            struct tm& result) const
    {
        char* end = ::strptime(input.c_str(), format.c_str(), &result);
        if (end == nullptr) {
            return 0;
        }
        size_t ret = static_cast<size_t>(end - input.c_str());
        std::string parsed_portion = input.substr(0, ret);

        // We do a strftime on the result from strptime, as it should be the inverse operation.
        // Except that posix allows a space character to match 0 or more spaces, so spaces are
        // stripped before the comparison.  If the string is correct and inverse, then the two
        // values should be the same.
        std::string f_result(input.length()*5, '\0');
        size_t r = ::strftime(f_result.data(), f_result.size(), format.c_str(), &result);
        if (r == 0) {
            return 0; // strftime failed, so we bail
        }
        // strip nulls and spaces
        f_result.erase(std::remove(f_result.begin(), f_result.end(), '\0'), f_result.end());
        f_result.erase(std::remove(f_result.begin(), f_result.end(), ' '), f_result.end());
        parsed_portion.erase(std::remove(parsed_portion.begin(), parsed_portion.end(), ' '), parsed_portion.end());

        if (parsed_portion == f_result) {
            // correct result
            return ret;
        } else {
            // bogus result, strptime() should have returned null
            return 0;
        }
    }

    std::vector<std::vector<uint8_t>>
    MacOSPlatform::system_ca_certificates() const
    {
        // SecTrustCopyAnchorCertificates() is the documented API for the
        // system's trust anchors (it is not marked deprecated in Apple's
        // current documentation: https://developer.apple.com/documentation/
        // security/sectrustcopyanchorcertificates(_:)).  The debug build uses
        // -Werror, so if a future SDK marks it deprecated the warning has to be
        // handled here deliberately rather than appearing as a build break.
        CFArrayRef anchors = nullptr;
        const OSStatus status = SecTrustCopyAnchorCertificates(&anchors);
        const CFRef anchors_guard(anchors);
        if (status != errSecSuccess || anchors == nullptr) {
            throw std::runtime_error(
                "MacOSPlatform::system_ca_certificates: "
                "SecTrustCopyAnchorCertificates failed (OSStatus "
                + std::to_string(status) + ")");
        }

        std::vector<std::vector<uint8_t>> result;
        const CFIndex count = CFArrayGetCount(anchors);
        if (count > 0)
            result.reserve(static_cast<size_t>(count));
        for (CFIndex i = 0; i < count; ++i) {
            const void* element = CFArrayGetValueAtIndex(anchors, i);
            if (element == nullptr)
                continue;
            SecCertificateRef cert =
                static_cast<SecCertificateRef>(const_cast<void*>(element));
            // SecCertificateCopyData() returns a +1 CFDataRef owning the
            // certificate's DER encoding; NULL indicates a failure.
            CFDataRef der = SecCertificateCopyData(cert);
            if (der == nullptr) {
                throw std::runtime_error(
                    "MacOSPlatform::system_ca_certificates: "
                    "SecCertificateCopyData returned NULL");
            }
            const CFRef der_guard(der);
            const UInt8* bytes = CFDataGetBytePtr(der);
            const CFIndex len = CFDataGetLength(der);
            if (bytes != nullptr && len > 0)
                result.emplace_back(bytes, bytes + len);
        }
        return result;
    }
}
