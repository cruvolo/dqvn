// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_POSIXPLATFORM_H
#define DQVN_POSIXPLATFORM_H

#include "Platform.h"

namespace dqvn
{
    // Shared parent of the Linux and macOS platform implementations.  The two
    // systems expose the same POSIX interface for the operations in this class
    // (gethostname, getpid, strptime, timegm, gmtime_r, and the classic
    // double-fork daemonization recipe), so their implementations were
    // identical and now live here once.  The operations that genuinely differ
    // per system -- os_name() and config_directory() -- are inherited pure
    // virtual from Platform and remain unimplemented here, so PosixPlatform is
    // still abstract and the child classes implement only those two.
    //
    // This header must stay free of OS-specific includes: Platform.cpp
    // includes the child headers (which include this one) unconditionally.  OS
    // headers belong in PosixPlatform.cpp.
    class PosixPlatform : public Platform
    {
    public:
        std::string hostname() const override;
        int64_t pid() const override;
        void create_directories(const std::string& dir) const override;
        void create_private_directory(const std::string& dir) const override;
        std::unique_ptr<PlatformFile>
        open_for_append(const std::string& path, bool allow_symlinks) const override;
        void rename_file(const std::string& source,
                         const std::string& destination) const override;
        bool directory_rename_requires_closed_files() const override;
        void sync_directory(const std::string& path) const override;
        uint64_t free_space_bytes(const std::string& path) const override;
        void write_file_atomic(const std::string& path,
                               const std::string& text) const override;
        bool make_file_private(const std::string& path) const override;
        bool file_is_private(const std::string& path) const override;
        bool make_file_public(const std::string& path) const override;
        bool is_root() const override;
        bool stdout_is_terminal() const override;
        time_t timegm(struct tm& tm) const override;
        bool gmtime(int64_t timestamp, struct tm& result) const override;
        std::vector<std::string> public_ip_addresses() const override;
        std::vector<boost::asio::ip::address> resolve_dns(
            const std::string& hostname) const override;
        void daemonize() const override;
        std::unique_ptr<TriggerHandle>
        install_diagnostic_trigger(boost::asio::io_context& io,
                                   std::function<void()> handler) const override;
        bool request_diagnostic_dump(int64_t target_pid) const override;
        std::unique_ptr<TriggerHandle>
        install_shutdown_trigger(
            boost::asio::io_context& io,
            std::function<void(const std::string& reason)> handler) const override;
        bool request_shutdown(int64_t target_pid) const override;
        bool force_terminate(int64_t target_pid) const override;
        std::string control_channel_name(const std::string& root) const override;
        std::unique_ptr<ControlChannelHandle>
        install_control_channel(
            boost::asio::io_context& io,
            const std::string& root,
            std::function<std::string(const std::string& request)> handler) const override;
        std::string request_control(const std::string& root,
                                    const std::string& request,
                                    int timeout_ms) const override;
    };
}

#endif
