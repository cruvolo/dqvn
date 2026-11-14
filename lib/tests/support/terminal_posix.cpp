// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Terminal detection.  POSIX implementation: isatty(fileno(stdout)).

#include "test_support.h"

#include <cstdio>
#include <unistd.h>

namespace dqvn_test
{
    bool
    stdout_is_tty()
    {
        return ::isatty(::fileno(stdout)) != 0;
    }

} // namespace dqvn_test
