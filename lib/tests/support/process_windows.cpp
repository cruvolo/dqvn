// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Test-support process operations that Boost.Process cannot provide: liveness
// of a process the test did not spawn (the daemonized node) and the diagnostic
// trigger.  The Windows implementation.
//
// Stopping a process is not here: both the graceful request and the hard kill
// go through dqvn::Platform, so the tests drive what the product does rather
// than a second mechanism that could drift from it.

#include "process_internal.h"

#include <stdexcept>
#include <string>

// winsock2.h must precede windows.h, which otherwise pulls in the older
// winsock.h and conflicts on the shared type names.
#include <winsock2.h>
#include <windows.h>

namespace dqvn_test
{
    namespace detail
    {
        long
        process_id_impl()
        {
            return static_cast<long>(::GetCurrentProcessId());
        }

        bool
        process_exists_impl(long pid)
        {
            // OpenProcess with SYNCHRONIZE plus a zero-time wait distinguishes
            // "running" (timeout) from "exited" (signalled).  PROCESS_QUERY_LIMITED_INFORMATION
            // lets GetExitCodeProcess report STILL_ACTIVE for a process whose
            // handle cannot be waited on.
            HANDLE process = ::OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                           FALSE, static_cast<DWORD>(pid));
            if (process == nullptr)
                return false;   // gone, or not ours
            const DWORD waited = ::WaitForSingleObject(process, 0);
            ::CloseHandle(process);
            return waited == WAIT_TIMEOUT;
        }

        bool
        raise_diagnostic_trigger_impl(long)
        {
            // No user-defined signal on Windows.  The node's diagnostic dump
            // awaits the named-event design, so the diagnostic tests skip.
            return false;
        }

        bool
        supports_process_signals_impl()
        {
            return false;
        }

        int
        normalize_exit_code_impl(int native_exit_code)
        {
            // GetExitCodeProcess() already reports the process's exit code.
            return native_exit_code;
        }
    } // namespace detail
} // namespace dqvn_test
