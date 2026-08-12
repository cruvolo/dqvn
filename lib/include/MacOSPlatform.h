// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_MACOSPLATFORM_H
#define DQVN_MACOSPLATFORM_H

#include "PosixPlatform.h"

namespace dqvn
{
    // macOS implementation of the platform layer.
    //
    // UNTESTED: this header is only compiled on macOS, which the Linux dev
    // environment and CI never do; its methods are not verified by tests.
    // The POSIX-shared operations (hostname, pid, strptime, timegm, gmtime,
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
    };
}

#endif
