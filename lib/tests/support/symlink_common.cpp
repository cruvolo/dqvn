// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// create_symlink() -- see test_support.h.  std::filesystem covers every
// supported platform, so there is no per-OS file here.  The error_code
// overload is used because a Windows host without SeCreateSymbolicLinkPrivilege
// (or Developer Mode) refuses the call, which the tests report as a skip.

#include "test_support.h"

#include <filesystem>
#include <system_error>

namespace dqvn_test
{
    bool
    create_symlink(const std::filesystem::path& target, const std::filesystem::path& link_path)
    {
        // Windows records whether a link is to a file or to a directory when
        // the link is made, and a file link to a directory does not resolve as
        // a directory.  POSIX has one form, so the two calls are the same
        // there.  A target that does not exist (the dangling link case) cannot
        // be tested for directory-ness and takes the file form, which is what
        // Windows wants for a link to a path it cannot see.
        std::error_code ec;
        const bool target_is_directory = std::filesystem::is_directory(target, ec);
        ec.clear();

        if (target_is_directory)
            std::filesystem::create_directory_symlink(target, link_path, ec);
        else
            std::filesystem::create_symlink(target, link_path, ec);

        return !ec;
    }
} // namespace dqvn_test
