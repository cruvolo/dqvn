// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Process helpers (run_command, ChildProcess) built on Boost.Process v2.
//
// This file is the whole implementation for both operating systems: Boost
// selects its POSIX or Windows launcher at compile time, so the mechanics
// (spawn, capture pipe, wait, terminate) need no per-OS branch.  The graceful
// stop request is not one of them either: it goes through
// dqvn::Platform::request_shutdown(), the product's own path, so a test asks a
// daemon to stop exactly the way an operator's tool does.  What remains in
// process_posix.cpp and process_windows.cpp is what Boost cannot provide for a
// process this process did not spawn: pid liveness, a hard kill, and the
// diagnostic trigger.
//
// Boost.Process v2 became a compiled library in Boost 1.86; the build detects
// the installed version (tools/boost_version.sh) and adds the matching
// -lboost_process flag, so the same source works with the 1.83 floor, where v2
// is header-only, and with MSYS2's newer Boost.
//
// The old v1 tests captured child output with async_pipe.  v2's process_stdio
// accepts boost::asio::readable_pipe directly, which is the pipe type the two
// capture loops below drain.

#include "test_support.h"

#include "process_internal.h"

#include "Platform.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/readable_pipe.hpp>
#include <boost/process/v2/environment.hpp>
#include <boost/process/v2/process.hpp>
#include <boost/process/v2/stdio.hpp>
#include <boost/system/error_code.hpp>
#include <boost/version.hpp>

namespace bp = boost::process::v2;

namespace dqvn_test
{
    namespace detail
    {
        // Defined here because both per-OS files need it and it is the same on
        // each.
        const std::string&
        empty_string_impl()
        {
            static const std::string empty;
            return empty;
        }
    } // namespace detail

    namespace
    {
        // The interval between io_context slices while waiting.  Short enough
        // that a timeout is honoured closely, long enough not to spin a core.
        constexpr int kSliceMs = 10;

        // Ask the platform to shut `pid` down cleanly, which is what an
        // operator's tool or a supervisor does: SIGTERM on POSIX, and the
        // clean-shutdown named event on Windows.  Both callers are teardown
        // paths, one of them a destructor, so a refusal -- a process belonging
        // to another user, which a test cannot hit for a process it spawned --
        // is not raised here: the hard kill that follows stops the process
        // either way, and a request that quietly did not land shows up as the
        // exit code the process reports (a killed process, not one that shut
        // down).
        bool
        request_shutdown_of(long pid)
        {
            try {
                return dqvn::Platform::instance().request_shutdown(pid);
            } catch (const std::exception&) {
                return false;
            }
        }

        // Stop `pid` outright, the escalation for a process that did not act on
        // the request.  A refusal (a process belonging to another user, which a
        // test cannot hit for a process it spawned) is not raised here for the
        // same reason request_shutdown_of() does not raise one: this is a
        // teardown path, and the liveness poll that follows reports whether the
        // process actually went away.
        void
        force_terminate_of(long pid)
        {
            try {
                (void)dqvn::Platform::instance().force_terminate(pid);
            } catch (const std::exception&) {
            }
        }

        // Normalize CRLF to LF in captured output.  On Windows the CRT text
        // mode of the child can emit \r\n for a plain \n, and several tests
        // compare exact lines.
        void
        normalize_newlines(std::string& text)
        {
            std::string cleaned;
            cleaned.reserve(text.size());
            for (std::size_t i = 0; i < text.size(); ++i) {
                if (text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n')
                    continue;       // drop the CR, the LF is appended below
                cleaned.push_back(text[i]);
            }
            text.swap(cleaned);
        }

#if BOOST_VERSION >= 108600
        // The child's environment: the parent's variables with `env` overlaid.
        // v2's process_environment replaces the whole environment rather than
        // merging into it, so the parent's entries are copied in explicitly and
        // the overridden ones are skipped (an environment with duplicate keys
        // would leave the first, not the override, visible to getenv()).
        //
        // This is only available from Boost 1.86: before that the environment
        // initializer's on_setup() is declared but defined only in the
        // separate-compilation source, so the header-only build has no
        // definition for it.
        std::vector<bp::environment::key_value_pair>
        build_child_environment(const std::map<std::string, std::string>& env)
        {
            std::vector<bp::environment::key_value_pair> entries;
            for (const auto& current : bp::environment::current()) {
                const std::string name = current.key().string();
                if (env.find(name) == env.end())
                    entries.emplace_back(current);
            }
            for (const auto& kv : env)
                entries.emplace_back(kv.first + "=" + kv.second);
            return entries;
        }
#else
        // Set the calling process's environment for the duration of a spawn and
        // put it back afterwards.  The child captures its environment at exec,
        // so the parent's variables are restored as soon as the spawn returns.
        // Boost 1.83 has no usable environment initializer in the header-only
        // build (see above), and its parent does not carry the compiled
        // library, so this is the portable way to overlay variables there.
        class ScopedEnvironmentOverlay
        {
        public:
            explicit ScopedEnvironmentOverlay(const std::map<std::string, std::string>& env)
            {
                for (const auto& kv : env) {
                    saved_.emplace_back(kv.first, env_get(kv.first.c_str()));
                    env_set(kv.first.c_str(), kv.second);
                }
            }

            ~ScopedEnvironmentOverlay()
            {
                for (const auto& saved : saved_) {
                    if (saved.second)
                        env_set(saved.first.c_str(), *saved.second);
                    else
                        env_unset(saved.first.c_str());
                }
            }

            ScopedEnvironmentOverlay(const ScopedEnvironmentOverlay&) = delete;
            ScopedEnvironmentOverlay& operator=(const ScopedEnvironmentOverlay&) = delete;

        private:
            std::vector<std::pair<std::string, std::optional<std::string>>> saved_;
        };
#endif
    } // namespace

    // The child processes spawned on this thread, each of which owns capture
    // pipes that must be drained for the child not to block writing to them.
    //
    // A thread_local rather than a global: a ChildProcess's io_context and
    // pipes are driven only by the thread that spawned it.  A test that runs a
    // peer on a second thread (JoiningThread) and touches a socket there is
    // then not drained through the wrong thread -- that thread's list is empty,
    // and its socket waits simply do not drain.  Registration happens in the
    // Impl constructor and is undone in its destructor, both on the spawning
    // thread, so every entry refers to a live Impl.
    //
    // The list is heap-allocated and deliberately leaked: a test main thread
    // may have a live ChildProcess when the thread exits, and a container
    // destroyed as part of thread_local teardown would be freed before that
    // ChildProcess's destructor runs and unregisters from it.  Leaking it means
    // the vector outlives every Impl, and its entries carry no ownership.
    namespace
    {
        struct ActiveChild
        {
            const void* key = nullptr;
            std::function<void()> drain;
        };

        std::vector<ActiveChild>&
        active_children()
        {
            static thread_local std::vector<ActiveChild>* const list =
                new std::vector<ActiveChild>();
            return *list;
        }

        // Whether `entry` is the registration for `key`.
        bool
        is_active_child(const void* key, const ActiveChild& entry)
        {
            return entry.key == key;
        }

        void
        register_active_child(const void* key, std::function<void()> drain)
        {
            std::vector<ActiveChild>& list = active_children();
            list.erase(std::remove_if(list.begin(), list.end(),
                                      std::bind(is_active_child, key, std::placeholders::_1)),
                       list.end());
            ActiveChild entry;
            entry.key = key;
            entry.drain = std::move(drain);
            list.push_back(std::move(entry));
        }

        void
        unregister_active_child(const void* key)
        {
            std::vector<ActiveChild>& list = active_children();
            list.erase(std::remove_if(list.begin(), list.end(),
                                      std::bind(is_active_child, key, std::placeholders::_1)),
                       list.end());
        }
    } // namespace

    // The capture state shared by run_command() and ChildProcess.  Boost's
    // readable_pipe drives both streams over one io_context: two read loops
    // drain whatever the child writes, and the pipes report end-of-file once
    // the child closes them (which is how "all output captured" is detected).
    class ChildProcess::Impl
    {
    public:
        explicit Impl(const std::vector<std::string>& argv,
                      const std::map<std::string, std::string>& env)
            : out_(io_)
            , err_(io_)
        {
            if (argv.empty())
                throw std::runtime_error("ChildProcess: empty argv");

            // Boost takes the executable separately from its arguments; the
            // first element of argv is the program, the rest its arguments
            // (argv[0] is not repeated as an argument).
            std::vector<std::string> args(argv.begin() + 1, argv.end());

            // process_stdio inherits the parent's stdin, and the two readable
            // pipes receive the child's stdout and stderr.  The aggregate is
            // initialized positionally: v2 provides no constructor so that
            // designated initializers work on C++20.
            bp::process_stdio stdio{ {}, out_, err_ };

            try {
#if BOOST_VERSION >= 108600
                if (env.empty()) {
                    // No overrides: let the child inherit the parent's
                    // environment rather than rebuilding it.
                    proc_.emplace(io_, argv.front(), args, stdio);
                } else {
                    // The rebuilt environment must outlive the spawn.  Boost's
                    // POSIX process_environment keeps pointers to the
                    // key_value_pair objects it is constructed from (its
                    // build_env() pushes each object's c_str() into the env
                    // array) rather than copying them, so constructing it from
                    // a temporary -- process_environment(build_child_environment(...))
                    // -- would leave the array dangling once the statement ends.
                    // The child would then exec with a corrupt or empty
                    // environment, losing PATH, HOME, and the loader search path
                    // (LD_LIBRARY_PATH/DYLD_LIBRARY_PATH) that the test rule
                    // sets, so it could not find libdqvn and would abort at
                    // startup.  Binding the vector to a named local keeps it
                    // alive across the proc_.emplace() below, which is where
                    // Boost reads the environment into the child.
                    const std::vector<bp::environment::key_value_pair> entries =
                        build_child_environment(env);
                    bp::process_environment child_env(entries);
                    proc_.emplace(io_, argv.front(), args, stdio, child_env);
                }
#else
                const ScopedEnvironmentOverlay overlay(env);
                proc_.emplace(io_, argv.front(), args, stdio);
#endif
            } catch (const std::exception& e) {
                throw std::runtime_error("ChildProcess: cannot spawn " +
                                         argv.front() + ": " + e.what());
            }

            start_read(out_, out_buf_, out_open_, out_text_);
            start_read(err_, err_buf_, err_open_, err_text_);

            // So a socket wait on this thread drains this child while it waits
            // (see drain_active_child()).  std::bind rather than a lambda: the
            // registry only calls the std::function it is handed, and the
            // member function keeps the callback debuggable by name.
            register_active_child(this, std::bind(&Impl::drain, this));
        }

        ~Impl()
        {
            // Unregister before anything else: the registry's callback captures
            // `this`, and a later drain must never reach a destroyed Impl.
            unregister_active_child(this);

            // A ChildProcess that goes out of scope must not leave the program
            // running (the node serves forever).  terminate() is the same path
            // the tests call explicitly, so a well-behaved test has already
            // stopped the child and this is a no-op.
            try {
                terminate(2000);
            } catch (...) {
                // A destructor must not throw.
            }
        }

        // Read until `needle` appears in stdout+stderr, or the deadline.
        bool
        wait_for_output(const std::string& needle, int timeout_ms)
        {
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(timeout_ms);
            for (;;) {
                run_for(kSliceMs);
                if (out_text_.find(needle) != std::string::npos ||
                    err_text_.find(needle) != std::string::npos)
                    return true;
                if (std::chrono::steady_clock::now() >= deadline)
                    return false;
            }
        }

        // Wait for exit and both pipes to reach EOF.  Returns the exit code,
        // or -1 if the deadline passed first.
        int
        wait_exit(int timeout_ms)
        {
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(timeout_ms);
            while (running_) {
                poll_exit();
                if (!running_)
                    break;
                if (std::chrono::steady_clock::now() >= deadline)
                    return -1;
                run_for(kSliceMs);
                if (!running_)
                    break;
            }
            // Drain whatever remains once the process has gone: both reads
            // complete with end-of-file, and the loop stops.
            const auto drain_deadline = std::chrono::steady_clock::now() +
                                        std::chrono::milliseconds(timeout_ms);
            while ((out_open_ || err_open_) &&
                   std::chrono::steady_clock::now() < drain_deadline) {
                run_for(kSliceMs);
            }
            return exit_code_;
        }

        int
        terminate(int timeout_ms)
        {
            if (!running_) {
                pump(timeout_ms);
                return exit_code_;
            }

            // A graceful stop first: the platform's own request, which is
            // SIGTERM on POSIX and the clean-shutdown named event on Windows,
            // so the child runs the shutdown path the product wires up
            // (goodbye_v1, log flush, cache flush) when it installed the
            // trigger.  A child that did not install one -- a harness, or a
            // process that is not a dqvn daemon -- has nothing listening, and
            // the hard kill below is what stops it.
            if (request_shutdown_of(static_cast<long>(proc_->id()))) {
                const auto deadline = std::chrono::steady_clock::now() +
                                      std::chrono::milliseconds(timeout_ms);
                while (running_ && std::chrono::steady_clock::now() < deadline) {
                    poll_exit();
                    if (!running_)
                        break;
                    run_for(kSliceMs);
                }
            }

            if (running_) {
                // The escalation an operator's tool performs, and the same one
                // on both platforms: the child cannot refuse it, and whatever
                // it reports afterwards is 137 rather than a code of its own
                // (see Platform::force_terminate).  Boost's own terminate() is
                // deliberately not used: it would report 260 on Windows instead
                // of the platform's code, so a process stopped under a test and
                // one stopped by the tool would look different.
                force_terminate_of(static_cast<long>(proc_->id()));
                // The stop is asynchronous; poll the handle until the exit is
                // observed (which also reaps the child).
                const auto deadline = std::chrono::steady_clock::now() +
                                      std::chrono::milliseconds(2000);
                while (running_ && std::chrono::steady_clock::now() < deadline) {
                    poll_exit();
                    if (!running_)
                        break;
                    run_for(kSliceMs);
                }
            }
            // Collect the trailing output the child wrote before it stopped,
            // bounded so a grandchild that keeps the pipes open (a daemon that
            // did not close its inherited descriptors) cannot stall the caller.
            pump(1000);
            return exit_code_;
        }

        void
        pump(int timeout_ms)
        {
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(timeout_ms);
            while ((out_open_ || err_open_) &&
                   std::chrono::steady_clock::now() < deadline) {
                run_for(kSliceMs);
            }
            poll_exit();
        }

        // Append whatever the child has written so far without waiting for more, and
        // check once for exit.  Cheap enough to call on every step of a poll
        // loop; this is what drain_active_child() calls for a spawn on this
        // thread.
        //
        // poll() rather than run_for(0ms): run_for() with a zero duration
        // returns before polling any descriptor, so an already-ready read never
        // completes and nothing is drained (verified directly: a ready pipe
        // read gives 0 bytes at run_for(0) and 6 bytes at 1 ms).  poll() runs
        // the ready handlers and returns at once, with no wait and no timer.
        void
        drain()
        {
            run_asio_poll();
            poll_exit();
        }

        void
        poll_exit()
        {
            if (!running_)
                return;
            boost::system::error_code ec;
            // v2's running() reaps an exited child and stores its native exit
            // status, so exit_code() is meaningful once this returns false.
            if (!proc_->running(ec) && !ec) {
                running_ = false;
                exit_code_ = detail::normalize_exit_code_impl(
                    static_cast<int>(proc_->native_exit_code()));
            } else {
                // Still running (or still being torn down); drain as the
                // caller's poll for liveness.  poll(), not run_for(0), which
                // would not poll a descriptor at all; see drain().
                run_asio_poll();
            }
        }

        bool running() const { return running_; }
        long pid() const { return static_cast<long>(proc_->id()); }
        int exit_code() const { return exit_code_; }
        std::string& out() { return out_text_; }
        std::string& err() { return err_text_; }

    private:
        // Drive the io_context for one slice, restarting it so it can be run
        // again (Asio leaves it stopped once it empties).  Also drain every
        // other child spawned on this thread: a wait on one child (for example
        // run_command() waiting for a client) would otherwise leave a sibling
        // node's capture pipe full, blocking the node inside a log write and
        // stalling the very exchange the wait is for.  This is the same
        // cooperative drain the socket waits perform, so a test does not have
        // to remember to pump.
        void
        run_for(int ms)
        {
            io_.run_for(std::chrono::milliseconds(ms));
            if (io_.stopped())
                io_.restart();
            drain_active_child();
        }

        // Run whatever the io_context already has ready and return, waiting for
        // nothing.  This is the one-turn drain (poll() does not block); it still
        // restarts the context afterwards, as run_for() does.
        void
        run_asio_poll()
        {
            io_.poll();
            if (io_.stopped())
                io_.restart();
        }

        // Start an asynchronous read loop on one pipe.  Each completion appends
        // to the buffer and posts the next read; the loop ends at end-of-file
        // or error, which is when the corresponding open flag clears.
        void
        start_read(boost::asio::readable_pipe& pipe, std::array<char, 4096>& buf,
                   bool& open, std::string& text)
        {
            if (!open)
                return;
            pipe.async_read_some(
                boost::asio::buffer(buf.data(), buf.size()),
                [this, &pipe, &buf, &open, &text](const boost::system::error_code& ec,
                                                  std::size_t n) {
                    if (ec) {
                        open = false;
                        return;
                    }
                    text.append(buf.data(), n);
                    normalize_newlines(text);
                    start_read(pipe, buf, open, text);
                });
        }

        // The pipes must outlive the process handle, and the io_context must
        // outlive the pipes: declared first, destroyed last.
        boost::asio::io_context io_;
        boost::asio::readable_pipe out_;
        boost::asio::readable_pipe err_;
        // Optional because Boost 1.86 and later delete basic_process's default
        // constructor (its handle type has none); the value is constructed in
        // the constructor body once the pipes are in place.
        std::optional<bp::process> proc_;
        std::array<char, 4096> out_buf_{};
        std::array<char, 4096> err_buf_{};
        bool out_open_ = true;
        bool err_open_ = true;
        bool running_ = true;
        int exit_code_ = -1;
        std::string out_text_;
        std::string err_text_;
    };

    CommandResult
    run_command(const std::vector<std::string>& argv,
                int timeout_ms,
                const std::map<std::string, std::string>& env)
    {
        ChildProcess proc(argv, env);
        const int code = proc.wait_exit(timeout_ms);
        if (code < 0)
            throw std::runtime_error("run_command: " + argv.front() +
                                     " did not exit within " +
                                     std::to_string(timeout_ms) + " ms");
        CommandResult result;
        result.exit_code = code;
        result.out = proc.out();
        result.err = proc.err();
        return result;
    }

    ChildProcess::ChildProcess(const std::vector<std::string>& argv,
                               const std::map<std::string, std::string>& env)
        : impl_(new Impl(argv, env))
    {
    }

    ChildProcess::~ChildProcess()
    {
        delete impl_;
    }

    ChildProcess::ChildProcess(ChildProcess&& other) noexcept
        : impl_(other.impl_)
    {
        other.impl_ = nullptr;
    }

    ChildProcess&
    ChildProcess::operator=(ChildProcess&& other) noexcept
    {
        if (this != &other) {
            delete impl_;
            impl_ = other.impl_;
            other.impl_ = nullptr;
        }
        return *this;
    }

    bool
    ChildProcess::wait_for_output(const std::string& needle, int timeout_ms)
    {
        return impl_ != nullptr && impl_->wait_for_output(needle, timeout_ms);
    }

    int
    ChildProcess::wait_exit(int timeout_ms)
    {
        return impl_ != nullptr ? impl_->wait_exit(timeout_ms) : -1;
    }

    int
    ChildProcess::terminate(int timeout_ms)
    {
        return impl_ != nullptr ? impl_->terminate(timeout_ms) : -1;
    }

    void
    ChildProcess::pump(int timeout_ms)
    {
        if (impl_ != nullptr)
            impl_->pump(timeout_ms);
    }

    void
    ChildProcess::poll_exit()
    {
        if (impl_ != nullptr)
            impl_->poll_exit();
    }

    void
    ChildProcess::drain()
    {
        if (impl_ != nullptr)
            impl_->drain();
    }

    bool
    ChildProcess::running() const
    {
        return impl_ != nullptr && impl_->running();
    }

    long
    ChildProcess::pid() const
    {
        return impl_ != nullptr ? impl_->pid() : -1;
    }

    int
    ChildProcess::exit_code() const
    {
        return impl_ != nullptr ? impl_->exit_code() : -1;
    }

    const std::string&
    ChildProcess::out()
    {
        if (impl_ == nullptr)
            return detail::empty_string_impl();
        impl_->drain();
        return impl_->out();
    }

    const std::string&
    ChildProcess::err()
    {
        if (impl_ == nullptr)
            return detail::empty_string_impl();
        impl_->drain();
        return impl_->err();
    }

    void
    drain_active_child()
    {
        // Copy the list first: a drain pumps the io_context, and a completion
        // handler could in principle destroy a ChildProcess (a test that closes
        // one from inside a callback), which would unregister while we iterate.
        // The copied std::functions keep their Impl alive for the duration of
        // the call, so a drain that runs just before an unregistration on the
        // same thread is still defined.
        const std::vector<ActiveChild> snapshot = active_children();
        for (const ActiveChild& child : snapshot)
            child.drain();
    }

    void
    sleep_ms(int ms)
    {
        if (ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(ms));
        }
    }

    long
    process_id()
    {
        return detail::process_id_impl();
    }

    bool
    process_exists(long pid)
    {
        return detail::process_exists_impl(pid);
    }

    bool
    terminate_process(long pid, int timeout_ms)
    {
        if (!detail::process_exists_impl(pid))
            return true;

        // The platform's graceful request, then the platform's hard kill if the
        // process is still there: the same escalation an operator's tool
        // performs, in the same order, so a node that takes the request exits
        // cleanly while one that does not is stopped outright.
        request_shutdown_of(pid);

        constexpr int kStepMs = 25;
        for (int elapsed = 0; elapsed < timeout_ms; elapsed += kStepMs) {
            if (!detail::process_exists_impl(pid))
                return true;
            sleep_ms(kStepMs);
        }

        force_terminate_of(pid);
        for (int elapsed = 0; elapsed < 1000; elapsed += kStepMs) {
            if (!detail::process_exists_impl(pid))
                return true;
            sleep_ms(kStepMs);
        }
        return !detail::process_exists_impl(pid);
    }

} // namespace dqvn_test