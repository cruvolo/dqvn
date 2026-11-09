// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// A unique scratch directory for a unit test, removed when it goes out of
// scope.
//
// The project requires tests to allow two users on the same host (or two test
// runs) to execute at once without stepping on each other, so scratch paths
// must be randomized.  mkdtemp() makes the directory atomically and uniquely:
// the template's trailing XXXXXX is replaced in place and the directory is
// created with the caller's umask applied.  Tests that only need a file can
// use mkstemps() directly; this class is for the tests that want a directory
// (several files, a directory creation check, ...).

#ifndef DQVN_TEST_TEMP_DIR_H
#define DQVN_TEST_TEMP_DIR_H

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>
// mkdtemp() is in stdlib.h but not cstdlib on BSD systems
#include <stdlib.h>

namespace dqvn_test
{
    class TempDir
    {
    public:
        // Create a directory beneath the system temp directory whose name
        // starts with `prefix` followed by a unique suffix.  Throws
        // std::runtime_error if mkdtemp() fails.
        explicit TempDir(const std::string& prefix)
        {
            std::string tmpl = std::string(P_tmpdir) + "/" + prefix + "XXXXXX";
            std::vector<char> buf(tmpl.begin(), tmpl.end());
            buf.push_back('\0');
            if (::mkdtemp(buf.data()) == nullptr)
                throw std::runtime_error("TempDir: mkdtemp failed");
            path_ = buf.data();
        }

        ~TempDir()
        {
            std::error_code ec;
            std::filesystem::remove_all(path_, ec);
        }

        TempDir(const TempDir&) = delete;
        TempDir& operator=(const TempDir&) = delete;

        const std::filesystem::path& path() const
        {
            return path_;
        }

    private:
        std::filesystem::path path_;
    };
}

#endif
