// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "LotwRootCert_2015.h"
#include "LotwRootCert_2023.h"

#include "Base64.h"
#include "Bytes.h"
#include "Log.h"
#include "crypto/X509Certificate.h"
#include "lotw/LotwTrust.h"

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace dqvn::lotw
{
    namespace
    {
        std::string
        decode_root_pem(const std::string& encoded, const char* root_name)
        {
            const std::vector<std::uint8_t> bytes =
                dqvn::Base64::decode(encoded);
            if (bytes.empty()) {
                throw std::runtime_error(
                    std::string("lotw: embedded ") + root_name
                    + " root certificate is empty");
            }
            return std::string(bytes.begin(), bytes.end());
        }

        std::vector<dqvn::crypto::X509Certificate>
        load_pinned_roots()
        {
            const std::string pem_2015 =
                decode_root_pem(root_cert_2015, "2015");
            const std::string pem_2023 =
                decode_root_pem(root_cert_2023, "2023");
            std::vector<dqvn::crypto::X509Certificate> roots;
            roots.push_back(dqvn::crypto::X509Certificate::load_pem(pem_2015));
            roots.push_back(dqvn::crypto::X509Certificate::load_pem(pem_2023));
            if (dqvn::Log::is_enabled(dqvn::Severity::debug)) {
                for (const dqvn::crypto::X509Certificate& root : roots) {
                    dqvn::Log::debug()
                        << "Lotw: loaded pinned root serial=" << root.serial_hex()
                        << " not_before=" << root.not_before()
                        << " not_after=" << root.not_after()
                        << " fingerprint="
                        << dqvn::Bytes::to_hex(root.fingerprint())
                        << " subject=\"" << root.subject_name() << "\"";
                }
            }
            return roots;
        }
    }

    const std::vector<dqvn::crypto::X509Certificate>&
    pinned_lotw_roots()
    {
        static const std::vector<dqvn::crypto::X509Certificate> roots =
            load_pinned_roots();
        return roots;
    }
}
