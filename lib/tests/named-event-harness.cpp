// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Windows-only test harness for named-event lifetime.  It installs one named
// kernel event (through dqvn::WindowsNamedEvent, the primitive behind the
// platform's named triggers), prints "ready" so the test knows the event
// exists, and then blocks.  The test spawns this process, raises the event to
// prove it is visible cross-process, force-terminates this process, and then
// checks that the kernel event object went away with it -- that is, that a
// named event does not outlive the process that installed it.
//
// Built as a Windows EXE only (`EXES_windows`): named events are a Windows
// concept, and the library's WindowsNamedEvent implementation exists only in
// the Windows build.  The test passes the event name on the command line.
//
//     named-event-harness <event-name>

#include "WindowsNamedEvent.h"

#include <chrono>
#include <exception>
#include <iostream>
#include <string>
#include <thread>

namespace
{
    // The registered callback is never meant to do anything here: the point is
    // that the event exists and holds its process alive, not that a signal
    // runs a handler.
    void
    ignore_event()
    {
    }
}

int
main(int argc, char* argv[])
{
    if (argc != 2) {
        std::cerr << "usage: named-event-harness <event-name>" << std::endl;
        return 2;
    }

    // The manager owns the named-event registration and must stay alive until
    // the process is terminated; the loop below blocks, so it never leaves
    // scope.
    dqvn::WindowsNamedEvent events(dqvn::WindowsNamedEvent::Scope::Local);
    try {
        events.register_event(std::string(argv[1]), ignore_event);
    } catch (const std::exception& ex) {
        std::cerr << "named-event-harness: cannot register event: " << ex.what() << std::endl;
        return 1;
    }

    // std::endl flushes, so the parent sees the line without waiting for the
    // stream buffer to fill.  Only after this line is the event guaranteed to
    // exist, which is what the parent waits for.
    std::cout << "ready" << std::endl;

    // Block until the parent force-terminates this process.
    for (;;)
        std::this_thread::sleep_for(std::chrono::hours(1));
}