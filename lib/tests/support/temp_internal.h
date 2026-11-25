// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Shared pieces of the temporary-path helpers (temp_dir.cpp and
// unique_file_common.cpp), not part of the public test_support.h surface.

#ifndef DQVN_TEST_TEMP_INTERNAL_H
#define DQVN_TEST_TEMP_INTERNAL_H

#include <string>

namespace dqvn_test
{
    namespace detail
    {
        // A random 12-character lowercase-hex token, from a per-call random
        // device seeded both from std::random_device and the clock so a
        // fork-heavy test loop does not repeat a name across processes.
        std::string random_token();
    }
} // namespace dqvn_test

#endif // DQVN_TEST_TEMP_INTERNAL_H