// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_WINDOWSPLATFORM_H
#define DQVN_WINDOWSPLATFORM_H

#include "Platform.h"

namespace dqvn
{
    // Windows implementation of the platform layer.
    //
    // Compiled only for the Windows target (the native MSYS2 build or the
    // mingw64 cross build); the Linux dev environment does not compile it.
    // The Windows CI run exercises it with the library tests.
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
        std::string read_file_bounded(const std::string& path,
                                      std::size_t max_bytes,
                                      const char* caller) const override;
        bool make_file_private(const std::string& path) const override;
        bool file_is_private(const std::string& path) const override;
        bool make_file_public(const std::string& path) const override;
        bool is_root() const override;
        bool stdout_is_terminal() const override;
        size_t strptime(const std::string& input,
                        const std::string& format,
                        struct tm& result) const override;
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
        std::vector<std::vector<uint8_t>> system_ca_certificates() const override;

        // The bare name (without the "Local\" namespace prefix) of the named
        // event for `trigger` in process `pid`: "dqvn-node-<trigger>-<pid>".
        // Each trigger kind has its own event object, so the diagnostic, the
        // clean-shutdown, and any future triggers can be installed in one
        // process at the same time; only a second installation of the same
        // kind collides.  A caller asks a running daemon for a trigger by
        // constructing a WindowsNamedEvent with Scope::Local and raising this
        // name.  Throws std::invalid_argument if `trigger` is empty or
        // contains a path separator.
        static std::string trigger_event_name(const std::string& trigger,
                                              int64_t pid);

        // Trigger identifiers for trigger_event_name() and
        // install_named_trigger(), each the Windows analog of a POSIX signal.
        // Add a constant when a new trigger is introduced, rather than
        // repeating the string at the installer and the raising side.
        static constexpr const char* kTriggerDiagnosticDump = "dump";       // SIGUSR1
        static constexpr const char* kTriggerCleanShutdown = "shutdown";    // SIGTERM
        static constexpr const char* kTriggerConfigReload = "reload";       // SIGHUP (future)

        // Install a named trigger: register the event named by
        // trigger_event_name(trigger, pid()) and run `handler` on an io thread
        // each time another process raises it.  Each call owns one event
        // object, so triggers with different names coexist; the platform's
        // install_* trigger methods (such as install_diagnostic_trigger())
        // are thin wrappers that pass the matching trigger identifier and
        // adapt the caller's handler to the trigger's own shape.
        // Throws std::invalid_argument for an empty handler or a malformed
        // trigger identifier, and std::runtime_error if the event cannot be
        // registered (including a second trigger of the same kind).
        std::unique_ptr<TriggerHandle>
        install_named_trigger(const std::string& trigger,
                              boost::asio::io_context& io,
                              std::function<void()> handler) const;

    private:
        // Raise the event named by trigger_event_name(trigger, target_pid),
        // with the outcomes both request_* methods document: false when nothing
        // with that pid registered it, std::runtime_error when an event that
        // exists cannot be signalled, and std::invalid_argument (from
        // check_pid_argument) for a pid that cannot name one process.  `caller`
        // names the public method for the error messages.
        bool raise_named_trigger(const char* trigger, int64_t target_pid,
                                 const char* caller) const;
    };
}

#endif
