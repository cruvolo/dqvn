// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only

#ifndef DQVN_LINUXPLATFORM_H
#define DQVN_LINUXPLATFORM_H

#include "Platform.h"

namespace dqvn
{
    // Linux implementation of the platform layer.  This is the implementation
    // exercised by CI and the unit tests; the macOS and Windows ones are not.
    //
    // This header must stay free of OS-specific includes: Platform.cpp
    // includes it unconditionally.  OS headers belong in LinuxPlatform.cpp.
    class LinuxPlatform : public Platform
    {
    public:
        std::string os_name() const override;
        std::string hostname() const override;
        int64_t pid() const override;
        std::string config_directory() const override;
        size_t strptime(const std::string& input,
                        const std::string& format,
                        struct tm& result) const override;
        time_t timegm(struct tm& tm) const override;
        bool gmtime(int64_t timestamp, struct tm& result) const override;
        void daemonize() const override;
    };
}

#endif
