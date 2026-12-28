// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "Platform.h"

#include "LinuxPlatform.h"
#include "MacOSPlatform.h"
#include "WindowsPlatform.h"

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>

namespace dqvn
{
    std::optional<uint64_t>
    Platform::free_space_bytes_override()
    {
        // The tests' seam for the store's free-space guard (Platform.h): a
        // genuinely full filesystem cannot be arranged in CI, so a test names
        // the free space to report.  An unset, empty or unparseable value means
        // "no override", and so does a value with a sign or a trailing
        // character: strtoull() would otherwise accept " 12" and "12abc", and
        // silently reporting a number the operator did not write is worse than
        // ignoring the variable.
        const char* text = std::getenv("DQVN_TEST_FREE_SPACE_BYTES");
        if (text == nullptr || *text == '\0')
            return std::nullopt;
        for (const char* p = text; *p != '\0'; ++p) {
            if (*p < '0' || *p > '9')
                return std::nullopt;
        }
        errno = 0;
        const unsigned long long value = std::strtoull(text, nullptr, 10);
        if (errno != 0)
            return std::nullopt;
        return static_cast<uint64_t>(value);
    }

    bool
    Platform::sync_disabled_for_test()
    {
        const char* text = std::getenv("DQVN_TEST_DISABLE_FSYNC");
        if (text == nullptr || *text == '\0')
            return false;
        return std::string(text) != "0";
    }

    std::string
    Platform::config_directory_override()
    {
        // $DQVN_CONFIG_HOME names the dqvn configuration directory directly.
        // An empty value counts as unset rather than naming the current
        // directory, which would put dqvn's state in the working directory.
        const char* home = std::getenv("DQVN_CONFIG_HOME");
        if (home == nullptr || *home == '\0')
            return std::string();
        return std::string(home);
    }

    std::string
    Platform::read_file_bounded(const std::string& path,
                                std::size_t max_bytes,
                                const char* caller) const
    {
        std::error_code ec;
        const std::filesystem::file_status status =
            std::filesystem::status(path, ec);
        if (status.type() == std::filesystem::file_type::not_found) {
            throw std::runtime_error(
                std::string(caller) + ": cannot open " + path + " for reading");
        }
        if (ec) {
            throw std::runtime_error(
                std::string(caller) + ": cannot stat " + path + ": " + ec.message());
        }
        if (!std::filesystem::is_regular_file(status)) {
            throw std::runtime_error(
                std::string(caller) + ": not a regular file: " + path);
        }

        std::ifstream in(path, std::ios::binary);
        if (!in) {
            throw std::runtime_error(
                std::string(caller) + ": cannot open " + path + " for reading");
        }

        std::string contents;
        char buffer[4096];
        while (in.read(buffer, static_cast<std::streamsize>(sizeof(buffer)))) {
            const std::size_t got = static_cast<std::size_t>(in.gcount());
            if (got > max_bytes - contents.size()) {
                throw std::runtime_error(
                    std::string(caller) + ": " + path + " exceeds the "
                    + std::to_string(max_bytes) + "-byte read limit");
            }
            contents.append(buffer, got);
        }
        const std::size_t got = static_cast<std::size_t>(in.gcount());
        if (got > max_bytes - contents.size()) {
            throw std::runtime_error(
                std::string(caller) + ": " + path + " exceeds the "
                + std::to_string(max_bytes) + "-byte read limit");
        }
        contents.append(buffer, got);
        if (in.bad() || (in.fail() && !in.eof())) {
            throw std::runtime_error(
                std::string(caller) + ": failed to read " + path);
        }
        return contents;
    }

    int64_t
    Platform::self_pid()
    {
        // The instance's own pid, reached through the singleton: a default
        // argument is evaluated where the function is called, and that context
        // has no object for a member function call (see the declaration).
        return instance().pid();
    }

    Platform&
    Platform::instance()
    {
        // Select the implementation for the compile-time operating system.
        // All three child headers are included above so the concrete types are
        // complete here; that is why the child headers must stay free of
        // OS-specific includes.  These #ifdefs are the only ones in the
        // platform hierarchy: the build selects the matching .cpp for the
        // current OS (see lib/src/Makefile).  The wsl build runs on Linux but
        // targets native win64 with the mingw64 cross-compiler, which defines
        // _WIN32, so WindowsPlatform is selected there too.
#ifdef __linux__
        static LinuxPlatform platform;
#elif defined(__APPLE__)
        static MacOSPlatform platform;
#elif defined(_WIN32)
        static WindowsPlatform platform;
#else
# error "Platform::instance: unsupported compile-time operating system"
#endif
        return platform;
    }
}
