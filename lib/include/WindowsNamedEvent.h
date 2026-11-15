// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_WINDOWSNEVENT_H
#define DQVN_WINDOWSNEVENT_H

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace dqvn
{
    // Windows-only manager for named kernel events: the cross-process
    // notification channel that stands in for POSIX signals on Windows, where
    // a process cannot be sent SIGUSR1 or a cross-process SIGTERM.  One
    // instance owns a set of registered names.  A caller registers a name
    // together with a callback that runs when this or another process raises
    // that name, and can raise and deregister names in turn.
    //
    // The expected use is the Windows analog of SIGUSR1 (a diagnostic dump)
    // and SIGTERM (a clean shutdown), but this class is only the mechanism
    // and does not install either trigger.
    //
    // Registration creates a named, auto-reset Win32 event object in the
    // Local\ (current logon session) or Global\ (whole machine) kernel object
    // namespace, with an access control list that grants the current user
    // alone access to it.  Another user can then neither raise the event nor
    // even open it.  Raising a name opens the event and sets it; the event
    // may have been created by this process or by another one, so a
    // command-line tool can signal a running daemon.  An auto-reset event
    // delivers one signal per wait, and two signals that arrive while the
    // waiter is busy with a callback coalesce into one delivery, which suits a
    // "dump now" or "shut down now" request.
    //
    // Each registered event has one dedicated waiter thread, and the callback
    // runs on that thread, not on the registering thread.  An exception that
    // escapes the callback is logged at error level and the waiter thread
    // keeps waiting, so one failed callback does not stop later signals.  A
    // callback must not call register_event(), deregister_event(), or destroy
    // this object: those wait for the callback's own thread to finish, so
    // doing so from inside a callback deadlocks.  Other threads may register,
    // deregister, and raise events concurrently with a running callback.
    //
    // The implementation is compiled only in the Windows build
    // (WindowsNamedEvent.cpp), so on any other platform these methods are
    // declared but not defined.  Like every other lib/include header, this
    // one stays free of OS-specific includes and hides the Win32 handles
    // behind a pimpl.
    class WindowsNamedEvent
    {
    public:
        // Which kernel object namespace registered names live in.
        enum class Scope {
            Local,   // "Local\": visible within the current logon session
            Global   // "Global\": visible to every session (e.g. a service)
        };

        // `scope` selects the namespace for every name this instance
        // registers and raises.  It should match between the process that
        // registers an event and the process that raises it.
        explicit WindowsNamedEvent(Scope scope = Scope::Local);

        // Deregister every event still registered, stopping and joining each
        // waiter thread.  Blocks until any callback currently running returns.
        ~WindowsNamedEvent();

        WindowsNamedEvent(const WindowsNamedEvent&) = delete;
        WindowsNamedEvent& operator=(const WindowsNamedEvent&) = delete;

        // Register `name` and start a waiter thread that runs `callback` each
        // time the event is signalled.  `name` is a bare name; the scope's
        // namespace prefix ("Local\" or "Global\") is added here, and a name
        // containing a backslash or a forward slash is rejected because
        // Windows would read it as a namespace path.  Throws
        // std::invalid_argument for an empty, malformed, duplicate, or
        // already registered name, and std::runtime_error if the event object
        // or its waiter thread cannot be created.  If an event with that name
        // already exists (another instance of this program is running), the
        // registration fails rather than attaching to that other process's
        // event, whose access control list this call did not set.
        void register_event(const std::string& name,
                            std::function<void()> callback);

        // Stop and join the waiter thread for `name`, close its event, and
        // forget the registration.  Blocks until a callback currently running
        // returns.  Returns false when `name` was not registered, so a caller
        // can deregister unconditionally.
        bool deregister_event(const std::string& name);

        // True when `name` is registered on this instance.
        bool is_registered(const std::string& name) const;

        // The names registered on this instance, in name order.
        std::vector<std::string> registered_events() const;

        // Raise (signal) the event named `name`, whether it is registered on
        // this instance or was created by another process.  Returns true when
        // the event was signalled.  Returns false when no event with that
        // name exists in the scope's namespace, which means nothing is
        // listening and is not an error.  Throws std::invalid_argument for a
        // malformed name, and std::runtime_error if the event exists but
        // cannot be opened or signalled (for example, it belongs to another
        // user).
        bool raise_event(const std::string& name) const;

    private:
        struct Impl;
        std::unique_ptr<Impl> impl_;
        Scope scope_;
    };
}

#endif