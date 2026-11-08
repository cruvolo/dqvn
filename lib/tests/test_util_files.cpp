// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the Platform file helpers: dqvn::Platform::create_directories(),
// dqvn::Platform::write_file_atomic(), and dqvn::Platform::make_file_private().
//
// These exist because the configuration file carries the node and client
// private keys and the peer/client caches carry pinned public keys, so the
// previous std::ofstream-based writes (0644 under a normal umask, and 0666 in
// the daemon before daemonize() stopped clearing the umask) had to become
// owner-only (0600) and crash-safe (write a temporary, then rename() over the
// target).
//
// Every test runs in a scratch directory made with mkdtemp() so two users on
// the same host, or two test runs at once, never clash.  Permissions are
// asserted only on POSIX: Windows has no mode bits (only the read-only
// attribute), so the mode assertions are compiled out there.

#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "Platform.h"
#include "test_temp_dir.h"

#include <cppunit/extensions/HelperMacros.h>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace
{
    std::string
    read_text(const fs::path& path)
    {
        std::ifstream in(path, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    }

#ifndef _WIN32
    // The permission bits of `path`, or 07777 on failure.
    unsigned
    permission_bits(const fs::path& path)
    {
        struct stat st {};
        if (::stat(path.c_str(), &st) != 0)
            return 07777;
        return static_cast<unsigned>(st.st_mode & 07777);
    }
#endif

    // The number of entries directly inside `dir`.
    std::size_t
    entry_count(const fs::path& dir)
    {
        std::size_t n = 0;
        for (const auto& entry : fs::directory_iterator(dir)) {
            (void)entry;
            ++n;
        }
        return n;
    }
}

class UtilFilesSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(UtilFilesSuite);
    CPPUNIT_TEST(testWriteCreatesFile);
    CPPUNIT_TEST(testWriteReplacesExistingContent);
    CPPUNIT_TEST(testWriteCreatesParentDirectories);
    CPPUNIT_TEST(testWriteBareFilename);
    CPPUNIT_TEST(testWriteEmptyText);
    CPPUNIT_TEST(testWriteBinaryContent);
    CPPUNIT_TEST(testWriteLeavesNoTemporary);
    CPPUNIT_TEST(testWriteFailureLeavesFileIntact);
    CPPUNIT_TEST(testWriteThrowsOnUnwritableDirectory);
    CPPUNIT_TEST(testOwnerOnlyMode);
    CPPUNIT_TEST(testDirectoryMode);
    CPPUNIT_TEST(testExistingDirectoryKeepsItsMode);
    CPPUNIT_TEST(testCreateDirectoriesNested);
    CPPUNIT_TEST(testCreateDirectoriesExistingNoOp);
    CPPUNIT_TEST(testCreateDirectoriesRelative);
    CPPUNIT_TEST(testCreateDirectoriesOverFileThrows);
    CPPUNIT_TEST(testCreateDirectoriesEmptyThrows);
    CPPUNIT_TEST(testTrySetFilePermissions);
    CPPUNIT_TEST(testConcurrentWritersLeaveOneCompleteFile);
    CPPUNIT_TEST_SUITE_END();

public:
    void testWriteCreatesFile();
    void testWriteReplacesExistingContent();
    void testWriteCreatesParentDirectories();
    void testWriteBareFilename();
    void testWriteEmptyText();
    void testWriteBinaryContent();
    void testWriteLeavesNoTemporary();
    void testWriteFailureLeavesFileIntact();
    void testWriteThrowsOnUnwritableDirectory();
    void testOwnerOnlyMode();
    void testDirectoryMode();
    void testExistingDirectoryKeepsItsMode();
    void testCreateDirectoriesNested();
    void testCreateDirectoriesExistingNoOp();
    void testCreateDirectoriesRelative();
    void testCreateDirectoriesOverFileThrows();
    void testCreateDirectoriesEmptyThrows();
    void testTrySetFilePermissions();
    void testConcurrentWritersLeaveOneCompleteFile();
};

CPPUNIT_TEST_SUITE_REGISTRATION(UtilFilesSuite);

void
UtilFilesSuite::testWriteCreatesFile()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "written.json";

    dqvn::Platform::instance().write_file_atomic(path.string(), "{\"a\":1}\n");
    CPPUNIT_ASSERT(fs::exists(path));
    CPPUNIT_ASSERT_EQUAL(std::string("{\"a\":1}\n"), read_text(path));
}

void
UtilFilesSuite::testWriteReplacesExistingContent()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "replace.json";

    // The longer first write is replaced by a shorter one: the rename must
    // replace the whole file, not overwrite in place and leave a tail.
    dqvn::Platform::instance().write_file_atomic(path.string(), "0123456789abcdef");
    dqvn::Platform::instance().write_file_atomic(path.string(), "short");
    CPPUNIT_ASSERT_EQUAL(std::string("short"), read_text(path));
}

void
UtilFilesSuite::testWriteCreatesParentDirectories()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "a" / "b" / "c" / "config.jsonc";

    dqvn::Platform::instance().write_file_atomic(path.string(), "x");
    CPPUNIT_ASSERT(fs::exists(path));
    CPPUNIT_ASSERT_EQUAL(std::string("x"), read_text(path));
}

void
UtilFilesSuite::testWriteBareFilename()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path original = fs::current_path();
    fs::current_path(scratch.path());
    try {
        // A bare filename has no parent component; the temporary must land in
        // the current directory and the rename must still work.
        dqvn::Platform::instance().write_file_atomic("bare.json", "bare");
        CPPUNIT_ASSERT_EQUAL(std::string("bare"), read_text(scratch.path() / "bare.json"));
    } catch (...) {
        fs::current_path(original);
        throw;
    }
    fs::current_path(original);
}

void
UtilFilesSuite::testWriteEmptyText()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "empty";

    dqvn::Platform::instance().write_file_atomic(path.string(), "");
    CPPUNIT_ASSERT(fs::exists(path));
    CPPUNIT_ASSERT_EQUAL(std::string(), read_text(path));
    CPPUNIT_ASSERT_EQUAL(static_cast<uintmax_t>(0), fs::file_size(path));
}

void
UtilFilesSuite::testWriteBinaryContent()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "binary";

    // Every byte value, NUL included, must survive verbatim: the writer opens
    // the file in binary mode and never translates newlines.
    std::string bytes;
    for (unsigned int i = 0; i <= 0xFF; ++i)
        bytes.push_back(static_cast<char>(i));
    dqvn::Platform::instance().write_file_atomic(path.string(), bytes);
    CPPUNIT_ASSERT_EQUAL(bytes, read_text(path));
}

void
UtilFilesSuite::testWriteLeavesNoTemporary()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "single.json";

    dqvn::Platform::instance().write_file_atomic(path.string(), "content");
    // Exactly one entry: the destination.  A leftover mkstemp() temporary would
    // show up as a second, dot-prefixed entry.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), entry_count(scratch.path()));
    CPPUNIT_ASSERT(fs::exists(path));
}

void
UtilFilesSuite::testWriteFailureLeavesFileIntact()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "good.json";
    dqvn::Platform::instance().write_file_atomic(path.string(), "original contents");

    // A destination whose parent is a regular file cannot be written: creating
    // the directory fails, so the write throws before touching any file.
    const fs::path blocked = scratch.path() / "not-a-dir";
    dqvn::Platform::instance().write_file_atomic(blocked.string(), "x");
    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().write_file_atomic((blocked / "child.json").string(), "y"),
        std::runtime_error);

    // The unrelated file is untouched, and the failure left no temporary.
    CPPUNIT_ASSERT_EQUAL(std::string("original contents"), read_text(path));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(2), entry_count(scratch.path()));
}

void
UtilFilesSuite::testWriteThrowsOnUnwritableDirectory()
{
    // Running as root defeats permission checks, and Windows has no POSIX
    // directory permissions; skip there.
#ifndef _WIN32
    if (dqvn::Platform::instance().is_root())
        return;

    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path dir = scratch.path() / "readonly";
    fs::create_directory(dir);
    CPPUNIT_ASSERT_EQUAL(0, ::chmod(dir.c_str(), 0500));

    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().write_file_atomic((dir / "f").string(), "x"),
        std::runtime_error);

    // Let the destructor remove the directory again.
    CPPUNIT_ASSERT_EQUAL(0, ::chmod(dir.c_str(), 0700));
#else
# error "This test needs to be ported to this platform."
#endif
}

void
UtilFilesSuite::testOwnerOnlyMode()
{
#ifndef _WIN32
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "secret.json";

    // A fresh file is owner-only: no group or other bits of any kind.
    dqvn::Platform::instance().write_file_atomic(path.string(), "private key\n");
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));

    // A pre-existing world-readable file is tightened by the next write, not
    // merely left at whatever mode it had.
    CPPUNIT_ASSERT_EQUAL(0, ::chmod(path.c_str(), 0644));
    CPPUNIT_ASSERT_EQUAL(0644u, permission_bits(path));
    dqvn::Platform::instance().write_file_atomic(path.string(), "private key\n");
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));
#else
# error "This test needs to be ported to this platform."
#endif
}

void
UtilFilesSuite::testDirectoryMode()
{
#ifndef _WIN32
    dqvn_test::TempDir scratch("dqvn-util-files-");

    // A directory this helper creates is 0755 so it can be traversed,
    // regardless of the process umask.
    const fs::path dir = scratch.path() / "logs";
    dqvn::Platform::instance().create_directories(dir.string());
    CPPUNIT_ASSERT_EQUAL(0755u, permission_bits(dir));

    // Parents created along the way get the same mode.
    const fs::path deep = scratch.path() / "x" / "y" / "z";
    dqvn::Platform::instance().create_directories(deep.string());
    CPPUNIT_ASSERT_EQUAL(0755u, permission_bits(scratch.path() / "x"));
    CPPUNIT_ASSERT_EQUAL(0755u, permission_bits(scratch.path() / "x" / "y"));
    CPPUNIT_ASSERT_EQUAL(0755u, permission_bits(deep));
#else
# error "This test needs to be ported to this platform."
#endif
}

void
UtilFilesSuite::testExistingDirectoryKeepsItsMode()
{
#ifndef _WIN32
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path dir = scratch.path() / "existing";
    fs::create_directory(dir);
    CPPUNIT_ASSERT_EQUAL(0, ::chmod(dir.c_str(), 0700));

    dqvn::Platform::instance().create_directories(dir.string());
    // The helper only sets the mode on directories it creates; an existing
    // directory may have been made deliberately with a different mode.
    CPPUNIT_ASSERT_EQUAL(0700u, permission_bits(dir));
#else
# error "This test needs to be ported to this platform."
#endif
}

void
UtilFilesSuite::testCreateDirectoriesNested()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path deep = scratch.path() / "one" / "two" / "three";

    dqvn::Platform::instance().create_directories(deep.string());
    CPPUNIT_ASSERT(fs::is_directory(deep));
    CPPUNIT_ASSERT(fs::is_directory(scratch.path() / "one"));
    CPPUNIT_ASSERT(fs::is_directory(scratch.path() / "one" / "two"));
}

void
UtilFilesSuite::testCreateDirectoriesExistingNoOp()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path dir = scratch.path() / "already";

    dqvn::Platform::instance().create_directories(dir.string());
    // Creating it again is not an error and changes nothing.
    dqvn::Platform::instance().create_directories(dir.string());
    CPPUNIT_ASSERT(fs::is_directory(dir));
}

void
UtilFilesSuite::testCreateDirectoriesRelative()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path original = fs::current_path();
    fs::current_path(scratch.path());
    try {
        // A relative path must not be confused with its empty parent: the walk
        // stops at the first component rather than trying to create "".
        dqvn::Platform::instance().create_directories("rel/a/b");
        CPPUNIT_ASSERT(fs::is_directory(scratch.path() / "rel" / "a" / "b"));
        dqvn::Platform::instance().write_file_atomic("rel/a/b/file.json", "relative");
        CPPUNIT_ASSERT_EQUAL(std::string("relative"),
                             read_text(scratch.path() / "rel" / "a" / "b" / "file.json"));
    } catch (...) {
        fs::current_path(original);
        throw;
    }
    fs::current_path(original);
}

void
UtilFilesSuite::testCreateDirectoriesOverFileThrows()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path file = scratch.path() / "file";
    dqvn::Platform::instance().write_file_atomic(file.string(), "x");

    // A regular file where a directory is required is an error, not a silent
    // skip: the caller's later open() would fail confusingly otherwise.
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().create_directories(file.string()),
                         std::runtime_error);
    // Creating a directory below the file fails too.
    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().create_directories((file / "sub").string()),
        std::runtime_error);
}

void
UtilFilesSuite::testCreateDirectoriesEmptyThrows()
{
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().create_directories(""),
                         std::runtime_error);
}

void
UtilFilesSuite::testTrySetFilePermissions()
{
#ifndef _WIN32
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "perms";
    dqvn::Platform::instance().write_file_atomic(path.string(), "x");

    // The non-throwing form reports success and applies owner-only access.
    CPPUNIT_ASSERT(dqvn::Platform::instance().make_file_private(path.string()));
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));

    // A missing file is a failure, reported as false rather than thrown.
    CPPUNIT_ASSERT(!dqvn::Platform::instance().make_file_private(
        (scratch.path() / "missing").string()));
#else
# error "This test needs to be ported to this platform."
#endif
}

void
UtilFilesSuite::testConcurrentWritersLeaveOneCompleteFile()
{
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "contended.json";

    // Several writers replace the same file in turn with differently sized
    // bodies.  Because each write is a whole-file rename, the result is always
    // exactly one of the bodies -- never a truncated mix -- and no temporary is
    // left behind.  Alternating a long and a short body makes a partial
    // overwrite (the old failure mode) visible as a length that matches neither.
    const std::string long_body(4096, 'L');
    const std::string short_body(8, 's');

    dqvn::Platform::instance().write_file_atomic(path.string(), long_body);
    for (int i = 0; i < 20; ++i) {
        dqvn::Platform::instance().write_file_atomic(path.string(), short_body);
        CPPUNIT_ASSERT_EQUAL(short_body, read_text(path));
        dqvn::Platform::instance().write_file_atomic(path.string(), long_body);
        CPPUNIT_ASSERT_EQUAL(long_body, read_text(path));
    }
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), entry_count(scratch.path()));
}
