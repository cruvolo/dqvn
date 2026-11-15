// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// This implementation is compiled only by the Windows build (native MSYS2 or
// the mingw64 cross build); the Linux dev environment does not compile it.
// The Windows CI run exercises it through the diagnostic trigger tests.  See
// WindowsNamedEvent.h for the contract.

#include "WindowsNamedEvent.h"

#include "Log.h"

#include <aclapi.h>
#include <windows.h>

#include <chrono>
#include <cstddef>
#include <exception>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace dqvn
{
    namespace
    {
        // The security identifier of the user this process is running as: the
        // token's TokenUser SID, copied out so it outlives the token handle.
        // Throws std::runtime_error if the token cannot be queried.
        //
        // This mirrors WindowsPlatform.cpp's helper of the same name, which is
        // private to its translation unit.  Both apply the same "owner only"
        // policy: one access-allowed entry for the current user.
        std::vector<BYTE>
        current_user_sid()
        {
            HANDLE token = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
                throw std::runtime_error("WindowsNamedEvent: OpenProcessToken failed: error "
                                            + std::to_string(static_cast<unsigned long>(::GetLastError())));
            }

            DWORD size = 0;
            (void)::GetTokenInformation(token, TokenUser, nullptr, 0, &size);
            std::vector<BYTE> info(size);
            if (!::GetTokenInformation(token, TokenUser, info.data(), size, &size)) {
                const DWORD error = ::GetLastError();
                ::CloseHandle(token);
                throw std::runtime_error("WindowsNamedEvent: GetTokenInformation(TokenUser) failed: error "
                                            + std::to_string(static_cast<unsigned long>(error)));
            }
            ::CloseHandle(token);

            const TOKEN_USER* user = reinterpret_cast<const TOKEN_USER*>(info.data());
            const DWORD sid_length = ::GetLengthSid(const_cast<PSID>(user->User.Sid));
            std::vector<BYTE> sid(sid_length);
            if (!::CopySid(sid_length, sid.data(), user->User.Sid)) {
                throw std::runtime_error("WindowsNamedEvent: CopySid failed: error "
                                            + std::to_string(static_cast<unsigned long>(::GetLastError())));
            }
            return sid;
        }

        // Point one EXPLICIT_ACCESS entry at `sid`.
        void
        allow_sid(EXPLICIT_ACCESS_A& access, PSID sid, DWORD mask)
        {
            access = EXPLICIT_ACCESS_A{};
            access.grfAccessPermissions = mask;
            access.grfAccessMode = SET_ACCESS;
            access.grfInheritance = NO_INHERITANCE;
            access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            access.Trustee.TrusteeType = TRUSTEE_IS_USER;
            access.Trustee.ptstrName = static_cast<LPSTR>(sid);
        }

        // A SECURITY_DESCRIPTOR whose DACL grants full access to the current
        // user and to no one else, for CreateEvent's SECURITY_ATTRIBUTES.
        // EVENT_ALL_ACCESS includes EVENT_MODIFY_STATE (raise) and SYNCHRONIZE
        // (wait), which is everything a registered caller needs.
        class OwnerOnlySecurity
        {
        public:
            OwnerOnlySecurity()
            {
                std::vector<BYTE> sid = current_user_sid();

                EXPLICIT_ACCESS_A access{};
                allow_sid(access, sid.data(), EVENT_ALL_ACCESS);

                if (::SetEntriesInAclA(1, &access, nullptr, &acl_) != ERROR_SUCCESS) {
                    throw std::runtime_error("WindowsNamedEvent: SetEntriesInAcl failed: error "
                                                + std::to_string(static_cast<unsigned long>(::GetLastError())));
                }
                if (!::InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION)) {
                    const DWORD error = ::GetLastError();
                    ::LocalFree(acl_);
                    acl_ = nullptr;
                    throw std::runtime_error("WindowsNamedEvent: InitializeSecurityDescriptor failed: error "
                                                + std::to_string(static_cast<unsigned long>(error)));
                }
                if (!::SetSecurityDescriptorDacl(&descriptor_, TRUE, acl_, FALSE)) {
                    const DWORD error = ::GetLastError();
                    ::LocalFree(acl_);
                    acl_ = nullptr;
                    throw std::runtime_error("WindowsNamedEvent: SetSecurityDescriptorDacl failed: error "
                                                + std::to_string(static_cast<unsigned long>(error)));
                }

                attributes_.nLength = sizeof(attributes_);
                attributes_.lpSecurityDescriptor = &descriptor_;
                attributes_.bInheritHandle = FALSE;
            }

            ~OwnerOnlySecurity()
            {
                if (acl_ != nullptr)
                    ::LocalFree(acl_);
            }

            OwnerOnlySecurity(const OwnerOnlySecurity&) = delete;
            OwnerOnlySecurity& operator=(const OwnerOnlySecurity&) = delete;

            SECURITY_ATTRIBUTES* attributes()
            {
                return &attributes_;
            }

        private:
            SECURITY_DESCRIPTOR descriptor_{};
            SECURITY_ATTRIBUTES attributes_{};
            PACL acl_ = nullptr;
        };

        // Reject a name Windows would read as a namespace path, and a name
        // with no text.  This class owns the namespace prefix, so the caller
        // supplies a bare name.
        void
        validate_name(const std::string& name)
        {
            if (name.empty()) {
                throw std::invalid_argument("WindowsNamedEvent: event name is empty");
            }
            if (name.find('\\') != std::string::npos ||
                name.find('/') != std::string::npos) {
                throw std::invalid_argument("WindowsNamedEvent: event name \"" + name
                                                + "\" must not contain a path separator");
            }
        }

        // The kernel object name: the scope's namespace prefix plus the bare
        // name the caller supplied.  Local\ is per logon session, which is
        // where an interactive operator runs a node; Global\ is for a service
        // that must be reachable from other sessions (and needs the privilege
        // to create a global object).
        std::string
        qualify_name(WindowsNamedEvent::Scope scope, const std::string& name)
        {
            return (scope == WindowsNamedEvent::Scope::Global ? "Global\\" : "Local\\") + name;
        }

        std::string
        error_text(DWORD error)
        {
            return std::to_string(static_cast<unsigned long>(error));
        }

        // Diagnostic clock: monotonic milliseconds, so records from the
        // waiter thread can be ordered against the test's own marks.  The
        // pre-init log sink adds no timestamp of its own.
        long long
        diag_ms()
        {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now().time_since_epoch())
                .count();
        }
    } // namespace

    // One registered event: the named, auto-reset event object a raiser opens
    // and sets, plus the unnamed stop event and waiter thread used to end the
    // wait.  The destructor wakes the waiter, joins it, and closes both
    // handles, so a registration is cleaned up on every path (a failure part
    // way through register_event included).  It blocks until a callback
    // currently running returns.
    struct WindowsNamedEvent::Impl
    {
        struct Registration
        {
            HANDLE event = nullptr;
            HANDLE stop = nullptr;
            std::thread thread;

            ~Registration()
            {
                if (stop != nullptr && !::SetEvent(stop)) {
                    Log::error() << "WindowsNamedEvent: cannot signal the stop event: error "
                                 << static_cast<unsigned long>(::GetLastError());
                }
                if (thread.joinable())
                    thread.join();
                if (event != nullptr)
                    ::CloseHandle(event);
                if (stop != nullptr)
                    ::CloseHandle(stop);
            }

            Registration(const Registration&) = delete;
            Registration& operator=(const Registration&) = delete;
            Registration() = default;
        };

        // Wait for either the registered event (deliver the callback) or the
        // stop event (return).  The event is auto-reset, so each successful
        // wait consumes one signal.  Failure means one of the handles became
        // invalid, which should not happen while the registration is alive;
        // log it and stop waiting rather than spinning.
        static void wait_loop(Registration* registration, std::function<void()> callback)
        {
            HANDLE handles[2] = {registration->event, registration->stop};
            for (;;) {
                const DWORD status = ::WaitForMultipleObjects(2, handles, FALSE, INFINITE);
                // Diagnostic: which waiter woke, and when.  Debug level: this
                // runs for every signal, so it must not appear in normal logs.
                Log::debug() << "WindowsNamedEvent waiter t=" << diag_ms()
                             << "ms status=" << static_cast<unsigned long>(status)
                             << " thread=" << std::this_thread::get_id();
                if (status == WAIT_OBJECT_0) {
                    try {
                        callback();
                    } catch (const std::exception& ex) {
                        Log::error() << "WindowsNamedEvent: callback threw: " << ex.what();
                    } catch (...) {
                        Log::error() << "WindowsNamedEvent: callback threw a non-standard exception";
                    }
                } else if (status == WAIT_OBJECT_0 + 1) {
                    return;                     // stop event: deregistered
                } else if (status == WAIT_FAILED) {
                    Log::error() << "WindowsNamedEvent: WaitForMultipleObjects failed: error "
                                 << static_cast<unsigned long>(::GetLastError());
                    return;
                } else {
                    Log::error() << "WindowsNamedEvent: WaitForMultipleObjects returned "
                                 << static_cast<unsigned long>(status);
                    return;
                }
            }
        }

        std::map<std::string, std::unique_ptr<Registration>> events;
        std::mutex mutex;
    };

    WindowsNamedEvent::WindowsNamedEvent(Scope scope)
        : impl_(new Impl)
        , scope_(scope)
    {
    }

    // Take every registration out of the map, then destroy each one outside
    // the lock: each destructor stops and joins its waiter thread, which can
    // take as long as a running callback.
    WindowsNamedEvent::~WindowsNamedEvent()
    {
        std::map<std::string, std::unique_ptr<Impl::Registration>> registrations;
        {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            registrations.swap(impl_->events);
        }
        // Destruction of the map entries runs the Registration destructors.
    }

    void
    WindowsNamedEvent::register_event(const std::string& name,
                                      std::function<void()> callback)
    {
        validate_name(name);
        if (!callback) {
            throw std::invalid_argument("WindowsNamedEvent::register_event: empty callback for \"" + name + "\"");
        }

        std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->events.find(name) != impl_->events.end()) {
            throw std::invalid_argument("WindowsNamedEvent::register_event: \"" + name
                                            + "\" is already registered on this instance");
        }

        const std::string full_name = qualify_name(scope_, name);
        OwnerOnlySecurity security;

        // An auto-reset event, created not signalled, with a DACL for the
        // current user alone.  The registration owns each handle as soon as it
        // is created, so every failure path below closes it.
        std::unique_ptr<Impl::Registration> registration(new Impl::Registration);

        // CreateEvent returns a handle to the existing object (and leaves this
        // call's security descriptor unapplied) when the name is already
        // taken, so that case is rejected: the event belongs to a live process
        // that owns its own security descriptor.
        registration->event = ::CreateEventA(security.attributes(), FALSE, FALSE, full_name.c_str());
        const DWORD create_error = ::GetLastError();
        if (registration->event == nullptr) {
            throw std::runtime_error("WindowsNamedEvent::register_event: CreateEvent(\"" + full_name
                                        + "\") failed: error " + error_text(create_error));
        }
        if (create_error == ERROR_ALREADY_EXISTS) {
            throw std::runtime_error("WindowsNamedEvent::register_event: event \"" + full_name
                                        + "\" already exists; another process owns it");
        }

        // An unnamed, auto-reset event used only to wake the waiter on
        // deregistration.
        registration->stop = ::CreateEventA(nullptr, FALSE, FALSE, nullptr);
        if (registration->stop == nullptr) {
            const DWORD stop_error = ::GetLastError();
            throw std::runtime_error("WindowsNamedEvent::register_event: cannot create the stop event: error "
                                        + error_text(stop_error));
        }

        // The Registration owns both handles, so a failing thread constructor
        // or map insertion cleans up through its destructor.
        registration->thread = std::thread(&Impl::wait_loop, registration.get(), std::move(callback));
        impl_->events.emplace(name, std::move(registration));
    }

    bool
    WindowsNamedEvent::deregister_event(const std::string& name)
    {
        std::unique_ptr<Impl::Registration> registration;
        {
            std::lock_guard<std::mutex> lock(impl_->mutex);
            auto found = impl_->events.find(name);
            if (found == impl_->events.end())
                return false;
            registration = std::move(found->second);
            impl_->events.erase(found);
        }
        // Destroyed outside the lock: stops and joins the waiter thread.
        registration.reset();
        return true;
    }

    bool
    WindowsNamedEvent::is_registered(const std::string& name) const
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        return impl_->events.find(name) != impl_->events.end();
    }

    std::vector<std::string>
    WindowsNamedEvent::registered_events() const
    {
        std::lock_guard<std::mutex> lock(impl_->mutex);
        std::vector<std::string> names;
        names.reserve(impl_->events.size());
        for (const auto& entry : impl_->events)
            names.push_back(entry.first);
        return names;
    }

    // OpenEvent needs EVENT_MODIFY_STATE to SetEvent; the handle is not
    // inherited by child processes.  A missing object is the ordinary
    // "nothing is listening" case; every other failure is reported.
    bool
    WindowsNamedEvent::raise_event(const std::string& name) const
    {
        validate_name(name);
        const std::string full_name = qualify_name(scope_, name);

        HANDLE event = ::OpenEventA(EVENT_MODIFY_STATE, FALSE, full_name.c_str());
        if (event == nullptr) {
            const DWORD error = ::GetLastError();
            if (error == ERROR_FILE_NOT_FOUND)
                return false;               // no process has registered it
            throw std::runtime_error(
                "WindowsNamedEvent::raise_event: OpenEvent(\"" + full_name +
                "\") failed: error " + error_text(error));
        }

        const BOOL signalled = ::SetEvent(event);
        const DWORD signal_error = signalled ? 0 : ::GetLastError();
        ::CloseHandle(event);
        if (!signalled) {
            throw std::runtime_error(
                "WindowsNamedEvent::raise_event: SetEvent(\"" + full_name +
                "\") failed: error " + error_text(signal_error));
        }
        return true;
    }
}
