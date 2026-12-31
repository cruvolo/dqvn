// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Compile-time and runtime versions of the external libraries libdqvn uses.
// The compile-time side comes from the headers this translation unit is built
// against; the runtime side asks the shared library that the dynamic loader
// resolved, which can differ from the headers (for example an OpenSSL runtime
// newer than the compile-time headers).

#include "libdqvn.h"

#include <argon2.h>
#include <boost/version.hpp>
#include <expat.h>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <zlib.h>

#include <string>
#include <vector>

#ifndef DQVN_ARGON2_VERSION
#define DQVN_ARGON2_VERSION "unknown"
#endif

namespace
{
    struct LibraryVersion
    {
        std::string name;
        std::string compiled;
        std::string linked;
    };

    // OpenSSL reports a full text such as "OpenSSL 3.5.9 29 Sep 2026" or
    // "OpenSSL 1.1.1f 31 Mar 2020"; reduce it to the version token.
    std::string
    openssl_version_token(const char* text)
    {
        if (text == nullptr)
            return std::string();
        std::string token(text);
        const std::string prefix = "OpenSSL ";
        if (token.compare(0, prefix.size(), prefix) == 0)
            token.erase(0, prefix.size());
        const std::size_t space = token.find(' ');
        if (space != std::string::npos)
            token.erase(space);
        return token;
    }

    std::string
    boost_version_string()
    {
        return std::to_string(BOOST_VERSION / 100000) + "."
            + std::to_string((BOOST_VERSION / 100) % 1000) + "."
            + std::to_string(BOOST_VERSION % 100);
    }

    std::string
    nlohmann_json_version_string()
    {
        return std::to_string(NLOHMANN_JSON_VERSION_MAJOR) + "."
            + std::to_string(NLOHMANN_JSON_VERSION_MINOR) + "."
            + std::to_string(NLOHMANN_JSON_VERSION_PATCH);
    }

    std::string
    expat_version_string(int major, int minor, int micro)
    {
        return std::to_string(major) + "." + std::to_string(minor) + "."
            + std::to_string(micro);
    }

    std::vector<LibraryVersion>
    collect_library_versions()
    {
        const XML_Expat_Version expat_runtime = XML_ExpatVersionInfo();

        std::vector<LibraryVersion> versions;
        // libargon2 exposes no runtime version query.
        versions.push_back({"argon2", DQVN_ARGON2_VERSION, ""});
        // Boost's compiled libraries expose no runtime version query either.
        versions.push_back({"boost", boost_version_string(), ""});
        versions.push_back({"expat",
                            expat_version_string(XML_MAJOR_VERSION,
                                                 XML_MINOR_VERSION,
                                                 XML_MICRO_VERSION),
                            expat_version_string(expat_runtime.major,
                                                 expat_runtime.minor,
                                                 expat_runtime.micro)});
        // nlohmann_json is header-only, so there is nothing linked to report.
        versions.push_back({"nlohmann_json", nlohmann_json_version_string(), ""});
        versions.push_back({"openssl",
                            openssl_version_token(OPENSSL_VERSION_TEXT),
                            openssl_version_token(OpenSSL_version(OPENSSL_VERSION))});
        versions.push_back({"zlib", ZLIB_VERSION, zlibVersion()});
        return versions;
    }
}

namespace dqvn
{
    std::string
    external_library_versions()
    {
        const std::vector<LibraryVersion> versions = collect_library_versions();
        std::string out = "external libraries:\n";
        for (const LibraryVersion& version : versions) {
            out += "  " + version.name + ": compiled against " + version.compiled;
            if (!version.linked.empty())
                out += ", linked against " + version.linked;
            out += "\n";
        }
        return out;
    }
}
