// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// File mode policy for the tests.  POSIX implementation.
//
// The library tests assert on POSIX mode bits (0600, 0644, 0755, ...).  Windows
// has no mode bits, so those assertions are skipped there (the has_posix_file_modes()
// guard in the tests).  These helpers wrap stat()/chmod() so the test bodies
// stay free of <sys/stat.h> and <unistd.h>.

#include "test_support.h"

#include <filesystem>
#include <sys/stat.h>

namespace dqvn_test
{
    bool
    has_posix_file_modes()
    {
        return true;
    }

    unsigned long
    file_mode_bits(const std::filesystem::path& path)
    {
        struct stat st {};
        if (::stat(path.string().c_str(), &st) != 0)
            return 07777;       // the "could not inspect" sentinel
        return static_cast<unsigned long>(st.st_mode & 07777);
    }

    bool
    set_file_mode(const std::filesystem::path& path, unsigned long mode)
    {
        return ::chmod(path.string().c_str(), static_cast<mode_t>(mode)) == 0;
    }

    bool
    make_file_shared(const std::filesystem::path& path)
    {
        return ::chmod(path.string().c_str(), 0644) == 0;
    }

} // namespace dqvn_test