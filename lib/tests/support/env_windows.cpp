// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Environment access for the tests.  Windows implementation: _putenv_s.
//
// Windows has no unsetenv(); setting a variable to the empty string removes it
// from the environment, which is what _putenv_s(name, "") does.  env_get()
// therefore cannot distinguish an empty value from an unset one, but no test
// relies on that distinction on Windows: Platform::config_directory treats an
// empty DQVN_CONFIG_HOME as unset, matching the POSIX reading.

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
        return ::_putenv_s(name, value.c_str()) == 0;
    }

    bool
    env_unset(const char* name)
    {
        // An empty string removes the variable.
        return ::_putenv_s(name, "") == 0;
    }

} // namespace dqvn_test
