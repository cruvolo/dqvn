// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Environment access for the tests.  POSIX implementation: setenv/unsetenv.
//
// Boost.Process's environment overlay already covers the child environment for
// spawns; these helpers are for the tests that must mutate the calling
// process's own environment (Platform::config_directory reads it, and the
// timegm test sets TZ).

#include "test_support.h"

#include <cstdlib>
#include <optional>
#include <string>

namespace dqvn_test
{
    std::optional<std::string>
    env_get(const char* name)
    {
        const char* value = std::getenv(name);
        if (value == nullptr)
            return std::nullopt;
        return std::string(value);
    }

    bool
    env_set(const char* name, const std::string& value)
    {
        return ::setenv(name, value.c_str(), 1) == 0;
    }

    bool
    env_unset(const char* name)
    {
        return ::unsetenv(name) == 0;
    }

} // namespace dqvn_test
