// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Terminal detection.  Windows implementation: _isatty(_fileno(stdout)).

#include "test_support.h"

#include <cstdio>
#include <io.h>

namespace dqvn_test
{
    bool
    stdout_is_tty()
    {
        return ::_isatty(::_fileno(stdout)) != 0;
    }

} // namespace dqvn_test
