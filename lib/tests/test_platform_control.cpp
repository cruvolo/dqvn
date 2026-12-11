// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the platform control channel (DQ16, docs/hash-storage.md
// 22.1): Platform::install_control_channel(), Platform::request_control(), and
// the endpoint name derivation.
//
// The channel is an AF_UNIX socket with mode 0600 on POSIX and a named pipe
// whose ACL admits the current user alone on Windows.  Both halves are
// exercised through the platform interface, never through a platform header,
// so the same tests run on every OS.  The permission checks are the one
// platform-specific part: the POSIX test asserts the socket's mode bits, and
// the Windows test reads the pipe's DACL.

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "Platform.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#define DQVN_TEST_HAS_UNIX_SOCKET 1
#endif

#if defined(_WIN32)
#include <windows.h>
#include <aclapi.h>
#endif

namespace fs = std::filesystem;

namespace
{
    // An installed channel whose io_context runs on its own thread, torn down
    // in the order the interface requires: stop the context, join the thread,
    // and only then destroy the handle.
    class ChannelRunner
    {
    public:
        ChannelRunner(
            const fs::path& root,
            std::function<std::string(const std::string& request)> handler)
            : io_(dqvn_test::io_context_for_test())
            , channel_(dqvn::Platform::instance().install_control_channel(
                  io_, root.string(), std::move(handler)))
            , thread_([this]() { io_.run(); })
        {
        }

        ~ChannelRunner()
        {
            io_.stop();
            if (thread_.joinable())
                thread_.join();
            channel_.reset();
        }

        ChannelRunner(const ChannelRunner&) = delete;
        ChannelRunner& operator=(const ChannelRunner&) = delete;

        dqvn::Platform& platform() const
        {
            return dqvn::Platform::instance();
        }

    private:
        boost::asio::io_context& io_;
        std::unique_ptr<dqvn::ControlChannelHandle> channel_;
        std::thread thread_;
    };
}

class PlatformControlSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PlatformControlSuite);
    CPPUNIT_TEST(testNameDerivedFromRoot);
    CPPUNIT_TEST(testRequestRoundTrip);
    CPPUNIT_TEST(testRequestLineStripped);
    CPPUNIT_TEST(testHandlerExceptionGivesNoResponse);
    CPPUNIT_TEST(testNoChannelThrows);
    CPPUNIT_TEST(testChannelRemovedOnDestroy);
    CPPUNIT_TEST(testRequestTimeout);
    CPPUNIT_TEST(testOversizedRequestRefused);
    CPPUNIT_TEST(testSocketModeOwnerOnly);
    CPPUNIT_TEST(testDeepRootGetsShortEndpoint);
    CPPUNIT_TEST(testStaleSocketReplaced);
    CPPUNIT_TEST(testNonSocketPathRefused);
    CPPUNIT_TEST(testPipeAclOwnerOnly);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNameDerivedFromRoot();
    void testRequestRoundTrip();
    void testRequestLineStripped();
    void testHandlerExceptionGivesNoResponse();
    void testNoChannelThrows();
    void testChannelRemovedOnDestroy();
    void testRequestTimeout();
    void testOversizedRequestRefused();
    void testSocketModeOwnerOnly();
    void testDeepRootGetsShortEndpoint();
    void testStaleSocketReplaced();
    void testNonSocketPathRefused();
    void testPipeAclOwnerOnly();
};

CPPUNIT_TEST_SUITE_REGISTRATION(PlatformControlSuite);

void
PlatformControlSuite::testNameDerivedFromRoot()
{
    // The name must be a pure function of the root, so the node and a client
    // that knows only the root agree on the endpoint.
    const std::string first =
        dqvn::Platform::instance().control_channel_name("/tmp/a");
    const std::string second =
        dqvn::Platform::instance().control_channel_name("/tmp/a");
    CPPUNIT_ASSERT_EQUAL(first, second);
    CPPUNIT_ASSERT(!first.empty());

    // The root is part of the name: two roots do not share an endpoint.
    CPPUNIT_ASSERT(
        first != dqvn::Platform::instance().control_channel_name("/tmp/b"));
}

void
PlatformControlSuite::testRequestRoundTrip()
{
    dqvn_test::TempDir scratch("dqvn-control-");
    const std::string request = "{\"protocol\":1,\"cmd\":\"info\"}";

    ChannelRunner runner(scratch.path(),
                         [](const std::string& in) { return "reply:" + in; });
    const std::string response =
        runner.platform().request_control(scratch.path().string(), request);
    CPPUNIT_ASSERT_EQUAL(std::string("reply:") + request, response);
}

void
PlatformControlSuite::testRequestLineStripped()
{
    dqvn_test::TempDir scratch("dqvn-control-");
    std::string seen;

    ChannelRunner runner(scratch.path(),
                         [&seen](const std::string& in) {
                             seen = in;
                             return std::string("ok");
                         });
    (void)runner.platform().request_control(scratch.path().string(), "line");

    // The handler receives the line with the protocol's LF removed; an
    // embedded LF would make a one-line command look like two.
    CPPUNIT_ASSERT_EQUAL(std::string("line"), seen);
}

void
PlatformControlSuite::testHandlerExceptionGivesNoResponse()
{
    dqvn_test::TempDir scratch("dqvn-control-");

    ChannelRunner runner(scratch.path(),
                         [](const std::string&) -> std::string {
                             throw std::runtime_error("handler failed");
                         });
    // The platform closes the connection without a response rather than
    // letting the exception escape into io_context::run().
    CPPUNIT_ASSERT_THROW(
        runner.platform().request_control(scratch.path().string(), "boom"),
        std::runtime_error);
}

void
PlatformControlSuite::testNoChannelThrows()
{
    dqvn_test::TempDir scratch("dqvn-control-");

    // Nothing is listening for this root: a client must report that rather
    // than wait for the timeout.
    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().request_control(scratch.path().string(),
                                                   "{\"cmd\":\"info\"}", 2000),
        std::runtime_error);
}

void
PlatformControlSuite::testChannelRemovedOnDestroy()
{
    dqvn_test::TempDir scratch("dqvn-control-");
    const std::string root = scratch.path().string();

    {
        ChannelRunner runner(scratch.path(),
                             [](const std::string&) { return std::string("ok"); });
        CPPUNIT_ASSERT_EQUAL(std::string("ok"),
                             runner.platform().request_control(root, "x"));
    }

    // The endpoint went away with the handle.
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().request_control(root, "x", 2000),
                         std::runtime_error);
}

void
PlatformControlSuite::testRequestTimeout()
{
    dqvn_test::TempDir scratch("dqvn-control-");

    // A handler that outlasts the caller's timeout: the client gives up at
    // its deadline instead of waiting for the answer.
    ChannelRunner runner(scratch.path(),
                         [](const std::string&) {
                             std::this_thread::sleep_for(
                                 std::chrono::milliseconds(400));
                             return std::string("late");
                         });
    CPPUNIT_ASSERT_THROW(
        runner.platform().request_control(scratch.path().string(), "slow", 50),
        std::runtime_error);
}

void
PlatformControlSuite::testOversizedRequestRefused()
{
    dqvn_test::TempDir scratch("dqvn-control-");
    std::atomic<bool> handler_called{false};

    ChannelRunner runner(scratch.path(),
                         [&handler_called](const std::string&) {
                             handler_called.store(true);
                             return std::string("ok");
                         });

    // A request past the size bound is refused -- no response, and the handler
    // never sees it -- rather than growing the server's buffer without limit.
    // Which side reports the failure first is the platform's business (the
    // server closes, so the client may see the close or a failed write), so
    // the assertion is only that the caller is told.
    const std::string oversized(1024 * 1024 + 1, 'x');
    CPPUNIT_ASSERT_THROW(
        runner.platform().request_control(scratch.path().string(), oversized,
                                          5000),
        std::runtime_error);
    CPPUNIT_ASSERT(!handler_called.load());

    // The refusal is that connection's, not the endpoint's: the next request
    // is served normally.
    CPPUNIT_ASSERT_EQUAL(std::string("ok"),
                         runner.platform().request_control(scratch.path().string(),
                                                           "small"));
    CPPUNIT_ASSERT(handler_called.load());
}

void
PlatformControlSuite::testSocketModeOwnerOnly()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file modes on this platform");
        return;
    }

    dqvn_test::TempDir scratch("dqvn-control-");
    ChannelRunner runner(scratch.path(),
                         [](const std::string&) { return std::string("ok"); });

    const std::string endpoint =
        runner.platform().control_channel_name(scratch.path().string());
    // 0600 is what refuses a second user: the endpoint is the authentication.
    CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(endpoint));
}

void
PlatformControlSuite::testDeepRootGetsShortEndpoint()
{
#if !defined(DQVN_TEST_HAS_UNIX_SOCKET)
    dqvn_test::skip("the Windows endpoint is already named by a hash of the root");
    return;
#else
    dqvn_test::TempDir scratch("dqvn-control-");
    const std::size_t path_max = sizeof(sockaddr_un::sun_path) - 1;

    // An ordinary root keeps the documented endpoint, a socket file inside it.
    // A short fixed path stands in for one: this is a name derivation, so
    // nothing is created, and the test's own scratch directory may itself be
    // deeper than the limit when TMPDIR is.
    CPPUNIT_ASSERT_EQUAL(std::string("/tmp/a/control.sock"),
                         dqvn::Platform::instance().control_channel_name("/tmp/a"));

    // A store root deeper than an AF_UNIX path allows: it exists on disk, and
    // <root>/control.sock cannot be bound there on any platform (the limit is
    // 103 bytes on macOS, 107 on Linux).  A node whose store root is under a
    // system temporary directory has one of these, so the derivation has to
    // produce a name it can bind.
    std::filesystem::path deep = scratch.path();
    while (deep.string().size() + std::strlen("/control.sock") <= 200)
        deep /= "0123456789abcdef0123456789abcdef";
    std::error_code ec;
    CPPUNIT_ASSERT(std::filesystem::create_directories(deep, ec));

    const std::string root = deep.string();
    const std::string endpoint =
        dqvn::Platform::instance().control_channel_name(root);
    CPPUNIT_ASSERT(endpoint != root + "/control.sock");
    CPPUNIT_ASSERT(endpoint.size() <= path_max);

    // It is still a pure function of the root, which is what lets a client
    // that knows only the root find the node.
    CPPUNIT_ASSERT_EQUAL(endpoint,
                         dqvn::Platform::instance().control_channel_name(root));
    CPPUNIT_ASSERT_EQUAL(endpoint, dqvn::Platform::instance().control_channel_name(
                                       root + "/"));
    // Two roots do not share an endpoint.
    CPPUNIT_ASSERT(endpoint !=
                   dqvn::Platform::instance().control_channel_name(root + "x"));

    // The channel works at the derived name, with the same permission, and the
    // endpoint is removed with the handle exactly as the ordinary one is.
    {
        ChannelRunner runner(deep,
                             [](const std::string& in) { return "reply:" + in; });
        CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(endpoint));
        CPPUNIT_ASSERT_EQUAL(std::string("reply:hi"),
                             runner.platform().request_control(root, "hi"));
    }
    CPPUNIT_ASSERT(!std::filesystem::exists(endpoint));
#endif
}

void
PlatformControlSuite::testStaleSocketReplaced()
{
#if !defined(DQVN_TEST_HAS_UNIX_SOCKET)
    dqvn_test::skip("named pipes are removed by the kernel with the process");
    return;
#else
    dqvn_test::TempDir scratch("dqvn-control-");
    const std::string endpoint =
        dqvn::Platform::instance().control_channel_name(scratch.path().string());

    // A socket file left by a crashed node: install must remove and replace
    // it, not fail to bind.
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    CPPUNIT_ASSERT(fd >= 0);
    struct sockaddr_un address {};
#if defined(__APPLE__)
    // BSD's sockaddr_un carries its own length, and bind() checks it.
    address.sun_len = static_cast<unsigned char>(sizeof(address));
#endif
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, endpoint.c_str(), sizeof(address.sun_path) - 1);
    CPPUNIT_ASSERT(::bind(fd, reinterpret_cast<struct sockaddr*>(&address),
                          sizeof(address)) == 0);
    (void)::close(fd);

    ChannelRunner runner(scratch.path(),
                         [](const std::string&) { return std::string("ok"); });
    CPPUNIT_ASSERT_EQUAL(std::string("ok"),
                         runner.platform().request_control(scratch.path().string(),
                                                           "x"));
#endif
}

void
PlatformControlSuite::testNonSocketPathRefused()
{
#if !defined(DQVN_TEST_HAS_UNIX_SOCKET)
    dqvn_test::skip("the Windows endpoint is a named pipe, not a path");
    return;
#else
    dqvn_test::TempDir scratch("dqvn-control-");
    const std::string endpoint =
        dqvn::Platform::instance().control_channel_name(scratch.path().string());
    {
        std::ofstream out(endpoint, std::ios::binary | std::ios::trunc);
        out << "not a socket";
    }

    // Something that is not a socket at the endpoint is somebody's file; the
    // install refuses rather than deleting it.
    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().install_control_channel(
            dqvn_test::io_context_for_test(), scratch.path().string(),
            [](const std::string&) { return std::string("ok"); }),
        std::runtime_error);

    // Removing it is the test's job: when the root is deeper than a Unix
    // socket path allows, the endpoint is outside the scratch directory, so
    // nothing else would clean it up.
    std::filesystem::remove(endpoint);
#endif
}

void
PlatformControlSuite::testPipeAclOwnerOnly()
{
#if !defined(_WIN32)
    dqvn_test::skip("the POSIX endpoint's permissions are its file mode");
    return;
#else
    dqvn_test::TempDir scratch("dqvn-control-");
    ChannelRunner runner(scratch.path(),
                         [](const std::string&) { return std::string("ok"); });

    const std::string endpoint =
        runner.platform().control_channel_name(scratch.path().string());

    // Opening the pipe creates a client connection, which the server sees as
    // a request that ends without a line; it closes that and re-arms.
    // GENERIC_READ carries READ_CONTROL, which GetSecurityInfo needs.
    HANDLE pipe = ::CreateFileA(endpoint.c_str(), GENERIC_READ, 0, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    CPPUNIT_ASSERT(pipe != INVALID_HANDLE_VALUE);

    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PACL dacl = nullptr;
    const DWORD status =
        ::GetSecurityInfo(pipe, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                          nullptr, nullptr, &dacl, nullptr, &descriptor);
    CPPUNIT_ASSERT_EQUAL(static_cast<DWORD>(ERROR_SUCCESS), status);
    CPPUNIT_ASSERT(dacl != nullptr);

    // The current user's SID, to compare each access-allowed entry against.
    std::vector<BYTE> userSid;
    {
        HANDLE token = nullptr;
        CPPUNIT_ASSERT(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY,
                                          &token));
        DWORD size = 0;
        (void)::GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        std::vector<BYTE> info(size);
        CPPUNIT_ASSERT(::GetTokenInformation(token, TokenUser, info.data(), size,
                                             &size));
        (void)::CloseHandle(token);
        const TOKEN_USER* user = reinterpret_cast<const TOKEN_USER*>(info.data());
        const DWORD length = ::GetLengthSid(user->User.Sid);
        userSid.resize(length);
        CPPUNIT_ASSERT(::CopySid(length, userSid.data(), user->User.Sid));
    }

    ACL_SIZE_INFORMATION sizes {};
    CPPUNIT_ASSERT(::GetAclInformation(dacl, &sizes, sizeof(sizes),
                                       AclSizeInformation));
    CPPUNIT_ASSERT(sizes.AceCount >= 1);
    for (DWORD i = 0; i < sizes.AceCount; ++i) {
        LPVOID raw = nullptr;
        CPPUNIT_ASSERT(::GetAce(dacl, i, &raw));
        const ACE_HEADER* header = static_cast<const ACE_HEADER*>(raw);
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            const ACCESS_ALLOWED_ACE* ace =
                static_cast<const ACCESS_ALLOWED_ACE*>(raw);
            const PSID sid = reinterpret_cast<PSID>(
                const_cast<DWORD*>(&ace->SidStart));
            CPPUNIT_ASSERT(::EqualSid(sid, userSid.data()) != 0);
        }
    }

    (void)::CloseHandle(pipe);
    ::LocalFree(descriptor);
#endif
}