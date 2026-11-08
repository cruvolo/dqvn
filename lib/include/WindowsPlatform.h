// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_WINDOWSPLATFORM_H
#define DQVN_WINDOWSPLATFORM_H

#include "Platform.h"

namespace dqvn
{
    // Windows implementation of the platform layer.
    //
    // UNTESTED: this header is only compiled by the wsl build (mingw64
    // cross-compiler) for Windows-native targets, which the Linux dev
    // environment and CI never do; its methods are not verified by tests.
    //
    // This header must stay free of OS-specific includes: Platform.cpp
    // includes it unconditionally.  OS headers belong in WindowsPlatform.cpp.
    class WindowsPlatform : public Platform
    {
    public:
        std::string os_name() const override;
        std::string hostname() const override;
        int64_t pid() const override;
        std::string config_directory() const override;
        void create_directories(const std::string& dir) const override;
        void write_file_atomic(const std::string& path,
                               const std::string& text) const override;
        bool make_file_private(const std::string& path) const override;
        bool file_is_private(const std::string& path) const override;
        bool is_root() const override;
        size_t strptime(const std::string& input,
                        const std::string& format,
                        struct tm& result) const override;
        time_t timegm(struct tm& tm) const override;
        bool gmtime(int64_t timestamp, struct tm& result) const override;
        std::vector<std::string> public_ip_addresses() const override;
        std::vector<boost::asio::ip::address> resolve_dns(
            const std::string& hostname) const override;
        void daemonize() const override;
        std::unique_ptr<DiagnosticTrigger>
        install_diagnostic_trigger(boost::asio::io_context& io,
                                   std::function<void()> handler) const override;
    };
}

#endif
