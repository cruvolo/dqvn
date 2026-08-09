// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_LINUXPLATFORM_H
#define DQVN_LINUXPLATFORM_H

#include "Platform.h"

namespace dqvn
{
    // Linux implementation of the platform layer.
    //
    // This header must stay free of OS-specific includes: Platform.cpp
    // includes it unconditionally.  OS headers belong in LinuxPlatform.cpp.
    class LinuxPlatform : public Platform
    {
    public:
        std::string os_name() const override;
        std::string hostname() const override;
        int64_t pid() const override;
    };
}

#endif
