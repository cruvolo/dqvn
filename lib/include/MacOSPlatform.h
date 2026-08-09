// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_MACOSPLATFORM_H
#define DQVN_MACOSPLATFORM_H

#include "Platform.h"

namespace dqvn
{
    // macOS implementation of the platform layer.
    //
    // This header must stay free of OS-specific includes: Platform.cpp
    // includes it unconditionally.  OS headers belong in MacOSPlatform.cpp.
    class MacOSPlatform : public Platform
    {
    public:
        std::string os_name() const override;
        std::string hostname() const override;
        int64_t pid() const override;
    };
}

#endif
