// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_LINUXPLATFORM_H
#define DQVN_LINUXPLATFORM_H

#include "PosixPlatform.h"

namespace dqvn
{
    // Linux implementation of the platform layer.  This is the implementation
    // exercised by CI and the unit tests; the macOS and Windows ones are not.
    // The POSIX-shared operations (hostname, pid, timegm, gmtime,
    // daemonize) are inherited from PosixPlatform; only the Linux-specific
    // parts live here.
    //
    // This header must stay free of OS-specific includes: Platform.cpp
    // includes it unconditionally.  OS headers belong in LinuxPlatform.cpp.
    class LinuxPlatform : public PosixPlatform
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
