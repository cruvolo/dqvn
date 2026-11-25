// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// skip()/take_skip_reason() -- see test_support.h.  The state is process-wide
// rather than per-test because the runners here execute one test at a time;
// take_skip_reason() is what clears it, in the listener's endTest().

#include "test_support.h"

#include <optional>
#include <string>
#include <utility>

namespace dqvn_test
{
namespace
{
    std::optional<std::string> g_skip_reason;
} // namespace

    void
    skip(const std::string& reason)
    {
        g_skip_reason = reason;
    }

    bool
    take_skip_reason(std::string& reason)
    {
        if (!g_skip_reason)
            return false;
        reason = std::move(*g_skip_reason);
        g_skip_reason.reset();
        return true;
    }
} // namespace dqvn_test