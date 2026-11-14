// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// File mode policy for the tests.  Windows implementation.
//
// Windows access is governed by the ACL a file inherits from its directory, not
// by POSIX mode bits, so the mode assertions cannot be evaluated and the tests
// skip them behind has_posix_file_modes().  The helpers keep the same signatures
// so the test sources compile unchanged on every platform: file_mode_bits()
// reports the "cannot inspect" sentinel and set_file_mode() reports failure, so
// a stray call cannot silently pass an assertion.

#include "test_support.h"

#include <filesystem>

namespace dqvn_test
{
    bool
    has_posix_file_modes()
    {
        return false;
    }

    unsigned long
    file_mode_bits(const std::filesystem::path&)
    {
        return 07777;
    }

    bool
    set_file_mode(const std::filesystem::path&, unsigned long)
    {
        return false;
    }

} // namespace dqvn_test