// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Test-support process operations that Boost.Process cannot provide: liveness
// of a process the test did not spawn (the daemonized node), a graceful stop
// request, and the SIGUSR1 diagnostic trigger.  The POSIX implementation.

#include "process_internal.h"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace dqvn_test
{
    namespace detail
    {
        long
        process_id_impl()
        {
            return static_cast<long>(::getpid());
        }

        bool
        request_graceful_stop(long pid)
        {
            // SIGTERM is what the node's signal handler turns into a clean
            // shutdown (goodbye_v1 on each connection, log flush).
            return ::kill(static_cast<pid_t>(pid), SIGTERM) == 0;
        }

        void
        hard_kill(long pid)
        {
            (void)::kill(static_cast<pid_t>(pid), SIGKILL);
        }

        bool
        process_exists_impl(long pid)
        {
            // A process this test spawned but has not reaped is a zombie:
            // kill(pid, 0) still succeeds, so the /proc state must distinguish
            // it.  A zombie can no longer run, which is what the callers mean
            // by "gone".  On a non-Linux POSIX (macOS) /proc does not exist;
            // there a signal of 0 that succeeds means the process is alive (a
            // zombie is rare because the test reaps its own children).
            if (::kill(static_cast<pid_t>(pid), 0) != 0)
                return errno != ESRCH;

            std::ifstream in("/proc/" + std::to_string(pid) + "/stat");
            std::string line;
            if (!std::getline(in, line))
                return true;    // no /proc (macOS): alive
            // Format: "pid (comm) state ...".  comm is in parentheses and may
            // contain spaces, so the state char is the one after the last ')'.
            const std::size_t close_paren = line.rfind(')');
            if (close_paren == std::string::npos || close_paren + 2 >= line.size())
                return true;
            return line[close_paren + 2] != 'Z';
        }

        bool
        raise_diagnostic_trigger_impl(long pid)
        {
            return ::kill(static_cast<pid_t>(pid), SIGUSR1) == 0;
        }

        bool
        supports_process_signals_impl()
        {
            return true;
        }

        int
        normalize_exit_code_impl(int native_exit_code)
        {
            // Boost.Process reports a signal-stopped child as its signal
            // number; the tests want the shell convention of 128 + signal.
            if (WIFEXITED(native_exit_code))
                return WEXITSTATUS(native_exit_code);
            if (WIFSIGNALED(native_exit_code))
                return 128 + WTERMSIG(native_exit_code);
            return native_exit_code;
        }
    } // namespace detail
} // namespace dqvn_test