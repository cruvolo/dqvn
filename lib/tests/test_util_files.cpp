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
// Every test runs in a scratch directory made with dqvn_test::TempDir so two
// users on the same host, or two test runs at once, never clash.  Privacy is
// asserted with Platform::file_is_private() on both platforms; directory-mode
// assertions are POSIX-only, because Windows directory ACLs are out of scope.
//
// A second suite covers dqvn_test::create_unique_file(), the support-layer
// unique-file helper (the portable mkstemps()) that the library tests use for
// their key and config files.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "Platform.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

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

    // The permission bits of `path`.  Compiles on every platform; the calls
    // are made only behind a has_posix_file_modes() check.
    unsigned
    permission_bits(const fs::path& path)
    {
        return static_cast<unsigned>(dqvn_test::file_mode_bits(path));
    }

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
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file mode bits on this platform");
        return;
    }
    if (dqvn::Platform::instance().is_root()) {
        dqvn_test::skip("running as root, so permission checks do not apply");
        return;
    }

    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path dir = scratch.path() / "readonly";
    fs::create_directory(dir);
    CPPUNIT_ASSERT(dqvn_test::set_file_mode(dir, 0500));

    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().write_file_atomic((dir / "f").string(), "x"),
        std::runtime_error);

    // Let the destructor remove the directory again.
    CPPUNIT_ASSERT(dqvn_test::set_file_mode(dir, 0700));
}

void
UtilFilesSuite::testOwnerOnlyMode()
{
    dqvn::Platform& platform = dqvn::Platform::instance();
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "secret.json";

    // A fresh file is owner-only: no group or other user may open it.  The
    // platform helper reports this from the mode bits on POSIX and from the
    // file's DACL on Windows.
    platform.write_file_atomic(path.string(), "private key\n");
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));

    // A pre-existing shared file is tightened by the next write, not merely
    // left at whatever access it had.
    CPPUNIT_ASSERT(dqvn_test::make_file_shared(path));
    CPPUNIT_ASSERT(!platform.file_is_private(path.string()));
    platform.write_file_atomic(path.string(), "private key\n");
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));
}

void
UtilFilesSuite::testDirectoryMode()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file mode bits on this platform");
        return;
    }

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
}

void
UtilFilesSuite::testExistingDirectoryKeepsItsMode()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file mode bits on this platform");
        return;
    }

    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path dir = scratch.path() / "existing";
    fs::create_directory(dir);
    CPPUNIT_ASSERT(dqvn_test::set_file_mode(dir, 0700));

    dqvn::Platform::instance().create_directories(dir.string());
    // The helper only sets the mode on directories it creates; an existing
    // directory may have been made deliberately with a different mode.
    CPPUNIT_ASSERT_EQUAL(0700u, permission_bits(dir));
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
    dqvn::Platform& platform = dqvn::Platform::instance();
    dqvn_test::TempDir scratch("dqvn-util-files-");
    const fs::path path = scratch.path() / "perms";
    platform.write_file_atomic(path.string(), "x");

    // The non-throwing form reports success and applies owner-only access.
    CPPUNIT_ASSERT(dqvn_test::make_file_shared(path));
    CPPUNIT_ASSERT(!platform.file_is_private(path.string()));
    CPPUNIT_ASSERT(platform.make_file_private(path.string()));
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));

    // A missing file is a failure, reported as false rather than thrown.
    CPPUNIT_ASSERT(!platform.make_file_private(
        (scratch.path() / "missing").string()));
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

// Tests for dqvn_test::create_unique_file(), the portable stand-in for
// mkstemps() that the library tests use for their key and config files: the
// name carries a requested prefix and suffix, the file is created empty and
// exclusively, and repeated calls never hand out the same name.  The helper is
// test support, so it is exercised here rather than as a product regression.
class UniqueFileSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(UniqueFileSuite);
    CPPUNIT_TEST(testCreatesEmptyFileWithPrefixAndSuffix);
    CPPUNIT_TEST(testNamesAreUnique);
    CPPUNIT_TEST(testExistingNameIsNeverReused);
    CPPUNIT_TEST(testMissingDirectoryFails);
    CPPUNIT_TEST(testFileIsOwnerOnly);
    CPPUNIT_TEST_SUITE_END();

public:
    void testCreatesEmptyFileWithPrefixAndSuffix();
    void testNamesAreUnique();
    void testExistingNameIsNeverReused();
    void testMissingDirectoryFails();
    void testFileIsOwnerOnly();
};

CPPUNIT_TEST_SUITE_REGISTRATION(UniqueFileSuite);

void
UniqueFileSuite::testCreatesEmptyFileWithPrefixAndSuffix()
{
    dqvn_test::TempDir scratch("dqvn-unique-file-");
    fs::path path;
    CPPUNIT_ASSERT(dqvn_test::create_unique_file(scratch.path(), "key-", ".pem", path));

    CPPUNIT_ASSERT(fs::is_regular_file(path));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::uintmax_t>(0), fs::file_size(path));
    CPPUNIT_ASSERT_EQUAL(scratch.path(), path.parent_path());
    const std::string name = path.filename().string();
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), name.rfind("key-", 0));
    CPPUNIT_ASSERT(name.size() > std::string("key-.pem").size());
    CPPUNIT_ASSERT_EQUAL(std::string(".pem"),
                         name.substr(name.size() - std::string(".pem").size()));
}

void
UniqueFileSuite::testNamesAreUnique()
{
    dqvn_test::TempDir scratch("dqvn-unique-file-");
    std::vector<fs::path> paths;
    for (int i = 0; i < 32; ++i) {
        fs::path path;
        CPPUNIT_ASSERT(dqvn_test::create_unique_file(scratch.path(), "item-", ".json", path));
        CPPUNIT_ASSERT(fs::is_regular_file(path));
        CPPUNIT_ASSERT(std::find(paths.begin(), paths.end(), path) == paths.end());
        paths.push_back(path);
    }
}

void
UniqueFileSuite::testExistingNameIsNeverReused()
{
    dqvn_test::TempDir scratch("dqvn-unique-file-");
    fs::path first;
    CPPUNIT_ASSERT(dqvn_test::create_unique_file(scratch.path(), "kept-", ".pem", first));
    {
        std::ofstream out(first, std::ios::binary | std::ios::trunc);
        out << "marker";
    }

    // Each later file is a different name, so the first file's content is not
    // touched by any of them.
    for (int i = 0; i < 16; ++i) {
        fs::path next;
        CPPUNIT_ASSERT(dqvn_test::create_unique_file(scratch.path(), "kept-", ".pem", next));
        CPPUNIT_ASSERT(next != first);
    }
    CPPUNIT_ASSERT_EQUAL(std::string("marker"), read_text(first));
}

void
UniqueFileSuite::testMissingDirectoryFails()
{
    dqvn_test::TempDir scratch("dqvn-unique-file-");
    fs::path path;
    CPPUNIT_ASSERT(!dqvn_test::create_unique_file(scratch.path() / "absent",
                                                  "item-", ".json", path));
}

void
UniqueFileSuite::testFileIsOwnerOnly()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file mode bits on this platform");
        return;
    }
    dqvn_test::TempDir scratch("dqvn-unique-file-");
    fs::path path;
    CPPUNIT_ASSERT(dqvn_test::create_unique_file(scratch.path(), "secret-", ".pem", path));
    CPPUNIT_ASSERT_EQUAL(0600u, permission_bits(path));
}
