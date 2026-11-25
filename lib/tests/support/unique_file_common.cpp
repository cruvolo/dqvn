// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// create_unique_file() -- see test_support.h.  The portable stand-in for
// mkstemps(), which is not available on every supported platform.
//
// The name is built by hand (prefix + random token + suffix) and the file is
// opened with O_CREAT|O_EXCL, so the create-and-retry loop is the same
// collision test TempDir uses for its directory: the open fails when the name
// is taken and the next token is tried.  The alternative, opening a name and
// then checking it afterwards, has a race between the check and the open that
// two simultaneous test runs would eventually lose.
//
// tmpfile()-style deletion on close is deliberately not used: the tests hand
// the path to another process or to a loader, and a file that vanishes when
// its creator's handle closes cannot be read that way.  TempDir removes the
// containing directory instead.

#include "test_support.h"
#include "temp_internal.h"

#include <cerrno>
#include <filesystem>
#include <string>

#if defined(_WIN32)
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace dqvn_test
{
    namespace
    {
        // Open `file` for writing, creating it only if it does not exist.
        // Returns the descriptor, or -1 with errno set (EEXIST when the name is
        // taken).  On POSIX the new file is 0600; on Windows it takes the
        // parent directory's default ACL.
        int
        open_exclusive(const std::filesystem::path& file)
        {
#if defined(_WIN32)
            return ::_wopen(file.c_str(),
                            _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY,
                            _S_IREAD | _S_IWRITE);
#else
            return ::open(file.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
#endif
        }

        void
        close_fd(int fd)
        {
#if defined(_WIN32)
            ::_close(fd);
#else
            ::close(fd);
#endif
        }
    } // namespace

    bool
    create_unique_file(const std::filesystem::path& directory,
                       const std::string& prefix,
                       const std::string& suffix,
                       std::filesystem::path& path)
    {
        for (int attempt = 0; attempt < 32; ++attempt) {
            const std::filesystem::path candidate =
                directory / (prefix + detail::random_token() + suffix);
            const int fd = open_exclusive(candidate);
            if (fd >= 0) {
                close_fd(fd);
                path = candidate;
                return true;
            }
            // The name was taken; try another.  Any other failure (a missing
            // directory, a permission problem) will not fix itself on retry,
            // but the loop is bounded and the caller reports the false.
            if (errno != EEXIST)
                return false;
        }
        return false;
    }

} // namespace dqvn_test