// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Private interface between the portable process code (process_common.cpp) and
// the per-OS implementation (process_posix.cpp / process_windows.cpp).  Not
// installed and not included by any test; test_support.h is the public surface.

#ifndef DQVN_TEST_PROCESS_INTERNAL_H
#define DQVN_TEST_PROCESS_INTERNAL_H

#include <string>

namespace dqvn_test
{
    namespace detail
    {
        // A stable empty string for the accessors of a moved-from
        // ChildProcess, which has no implementation behind it.
        const std::string& empty_string_impl();

        // This process's id.
        long process_id_impl();

        // Stop `pid` unconditionally (SIGKILL on POSIX, TerminateProcess on
        // Windows).  The graceful request is not here: it goes through
        // dqvn::Platform::request_shutdown(), which is the product's own path
        // and works on both platforms, so the tests exercise what a daemon
        // actually receives.
        void hard_kill(long pid);

        // Whether `pid` can still run.  A POSIX zombie counts as terminated.
        bool process_exists_impl(long pid);

        // Raise the diagnostic trigger in `pid` (SIGUSR1 on POSIX).  Returns
        // false when the platform has no equivalent (Windows).
        bool raise_diagnostic_trigger_impl(long pid);

        // Whether raise_diagnostic_trigger_impl() does anything on this
        // platform.  The graceful shutdown no longer depends on this: it goes
        // through dqvn::Platform::request_shutdown(), which every platform
        // implements.  What remains signal-only is the diagnostic trigger,
        // because the product has no platform method for it yet.
        bool supports_process_signals_impl();

        // Convert Boost's native exit status into the code the tests expect: a
        // normal exit code on both platforms, and 128 + signal number on POSIX
        // when a signal stopped the child (Boost reports only the signal
        // number).
        int normalize_exit_code_impl(int native_exit_code);
    } // namespace detail
} // namespace dqvn_test

#endif // DQVN_TEST_PROCESS_INTERNAL_H