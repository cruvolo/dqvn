// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_MACOSPLATFORM_H
#define DQVN_MACOSPLATFORM_H

#include "PosixPlatform.h"

namespace dqvn
{
    // macOS implementation of the platform layer.
    //
    // UNTESTED: this header is only compiled on macOS, which the Linux dev
    // environment and CI never do; its methods are not verified by tests.
    // The POSIX-shared operations (hostname, pid, timegm, gmtime,
    // daemonize) are inherited from PosixPlatform; only the macOS-specific
    // parts live here.
    //
    // This header must stay free of OS-specific includes: Platform.cpp
    // includes it unconditionally.  OS headers belong in MacOSPlatform.cpp.
    class MacOSPlatform : public PosixPlatform
    {
    public:
        std::string os_name() const override;
        std::string config_directory() const override;
        size_t strptime(const std::string& input,
                        const std::string& format,
                        struct tm& result) const override;
        std::vector<std::vector<uint8_t>> system_ca_certificates() const override;
    };
}

#endif
