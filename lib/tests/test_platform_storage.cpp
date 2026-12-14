// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Unit tests for the platform storage primitives the QSO store builds on:
// Platform::open_for_append() and the PlatformFile handle it returns (append,
// positional read, size, truncate, sync, advisory lock), plus
// Platform::rename_file() and Platform::sync_directory().
//
// These exist because the store's bucket and journal files need operations the
// standard library and Boost do not provide together on one handle: an append
// that a cooperating process serializes with an advisory lock, a flush to
// stable storage, and a truncation.  See Platform.h.
//
// Every test runs in a scratch directory made with dqvn_test::TempDir, so two
// users on the same host, or two test runs at once, never clash.  The mode
// tests assert POSIX permission bits and skip on Windows, where access is an
// ACL.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>

#include "Platform.h"
#include "test_support.h"

#include <cppunit/extensions/HelperMacros.h>

#ifndef _WIN32
#include <sys/stat.h>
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

    void
    write_text(const fs::path& path, const std::string& text)
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    }

    std::string
    read_all(dqvn::PlatformFile& file)
    {
        std::string result;
        char buffer[256];
        uint64_t offset = 0;
        for (;;) {
            const std::size_t n = file.read_at(offset, buffer, sizeof(buffer));
            if (n == 0)
                break;
            result.append(buffer, n);
            offset += n;
        }
        return result;
    }
}

class PlatformStorageSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(PlatformStorageSuite);
    CPPUNIT_TEST(testOpenCreatesFileAndParents);
    CPPUNIT_TEST(testOpenExistingAppends);
    CPPUNIT_TEST(testOpenCreates0644);
    CPPUNIT_TEST(testOpenKeepsExistingMode);
    CPPUNIT_TEST(testOpenDirectoryThrows);
    CPPUNIT_TEST(testAppendAtEnd);
    CPPUNIT_TEST(testSizeTracksAppends);
    CPPUNIT_TEST(testReadAtOffset);
    CPPUNIT_TEST(testReadPastEndReturnsZero);
    CPPUNIT_TEST(testReadDoesNotDisturbAppend);
    CPPUNIT_TEST(testTruncateShorter);
    CPPUNIT_TEST(testTruncateExtendsWithZeros);
    CPPUNIT_TEST(testSync);
    CPPUNIT_TEST(testTryLockWhenFree);
    CPPUNIT_TEST(testLockBlocksSecondHandle);
    CPPUNIT_TEST(testUnlockReleases);
    CPPUNIT_TEST(testCloseReleasesLock);
    CPPUNIT_TEST(testRenameReplacesDestination);
    CPPUNIT_TEST(testRenameRemovesSource);
    CPPUNIT_TEST(testRenameMissingThrows);
    CPPUNIT_TEST(testSyncDirectory);
    CPPUNIT_TEST(testSyncDirectoryMissingThrows);
    CPPUNIT_TEST(testFreeSpaceBytes);
    CPPUNIT_TEST(testFreeSpaceBytesMissingThrows);
    CPPUNIT_TEST(testFreeSpaceBytesOverride);
    CPPUNIT_TEST_SUITE_END();

public:
    void testOpenCreatesFileAndParents();
    void testOpenExistingAppends();
    void testOpenCreates0644();
    void testOpenKeepsExistingMode();
    void testOpenDirectoryThrows();
    void testAppendAtEnd();
    void testSizeTracksAppends();
    void testReadAtOffset();
    void testReadPastEndReturnsZero();
    void testReadDoesNotDisturbAppend();
    void testTruncateShorter();
    void testTruncateExtendsWithZeros();
    void testSync();
    void testTryLockWhenFree();
    void testLockBlocksSecondHandle();
    void testUnlockReleases();
    void testCloseReleasesLock();
    void testRenameReplacesDestination();
    void testRenameRemovesSource();
    void testRenameMissingThrows();
    void testSyncDirectory();
    void testSyncDirectoryMissingThrows();
    void testFreeSpaceBytes();
    void testFreeSpaceBytesMissingThrows();
    void testFreeSpaceBytesOverride();
};

CPPUNIT_TEST_SUITE_REGISTRATION(PlatformStorageSuite);

void
PlatformStorageSuite::testOpenCreatesFileAndParents()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "a" / "1" / "2" / "f.dqvn";

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    CPPUNIT_ASSERT(fs::exists(path));
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(0), file->size());
}

void
PlatformStorageSuite::testOpenExistingAppends()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "journal.dqvn";
    write_text(path, "first\n");

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(6), file->size());
    file->append("second\n");
    CPPUNIT_ASSERT_EQUAL(std::string("first\nsecond\n"), read_text(path));
}

void
PlatformStorageSuite::testOpenCreates0644()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file modes on this platform");
        return;
    }

    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "bucket.dqvn";

    // The daemon runs with umask 0077, which open() would apply to the 0644
    // argument; the platform must widen the created file back to 0644.
#ifndef _WIN32
    const mode_t previous = ::umask(0077);
#endif
    std::unique_ptr<dqvn::PlatformFile> file;
    try {
        file = dqvn::Platform::instance().open_for_append(path.string());
    } catch (...) {
#ifndef _WIN32
        ::umask(previous);
#endif
        throw;
    }
#ifndef _WIN32
    ::umask(previous);
#endif

    CPPUNIT_ASSERT_EQUAL(0644UL, dqvn_test::file_mode_bits(path));
}

void
PlatformStorageSuite::testOpenKeepsExistingMode()
{
    if (!dqvn_test::has_posix_file_modes()) {
        dqvn_test::skip("no POSIX file modes on this platform");
        return;
    }

    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "narrowed.dqvn";
    write_text(path, "x");
    CPPUNIT_ASSERT(dqvn_test::set_file_mode(path, 0600));

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    // An existing file keeps the mode it was given; opening for append is not
    // an occasion to widen an operator's deliberate narrowing.
    CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(path));
}

void
PlatformStorageSuite::testOpenDirectoryThrows()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "adir";
    CPPUNIT_ASSERT(fs::create_directory(path));

    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().open_for_append(path.string()),
                         std::runtime_error);
}

void
PlatformStorageSuite::testAppendAtEnd()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "bucket.dqvn";

    {
        const std::unique_ptr<dqvn::PlatformFile> file =
            dqvn::Platform::instance().open_for_append(path.string());
        file->append("one\n");
        file->append("two\n");
    }
    {
        // A second opening appends after what the first left behind rather
        // than overwriting it.
        const std::unique_ptr<dqvn::PlatformFile> file =
            dqvn::Platform::instance().open_for_append(path.string());
        file->append("three\n");
    }
    CPPUNIT_ASSERT_EQUAL(std::string("one\ntwo\nthree\n"), read_text(path));
}

void
PlatformStorageSuite::testSizeTracksAppends()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "journal.dqvn";

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(0), file->size());
    file->append("abc");
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(3), file->size());
    file->append("de");
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(5), file->size());
    // file_size() returns uintmax_t and size() returns uint64_t, which are
    // different types on some targets (macOS arm64), so the comparison is made
    // in one of them.
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(fs::file_size(path)), file->size());
}

void
PlatformStorageSuite::testReadAtOffset()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "read.dqvn";
    write_text(path, "0123456789");

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    char buffer[4] = {0};
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(4), file->read_at(3, buffer, 4));
    CPPUNIT_ASSERT_EQUAL(std::string("3456"), std::string(buffer, 4));
    CPPUNIT_ASSERT_EQUAL(std::string("0123456789"), read_all(*file));
}

void
PlatformStorageSuite::testReadPastEndReturnsZero()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "short.dqvn";
    write_text(path, "abc");

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    char buffer[8] = {0};
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), file->read_at(3, buffer, 8));
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(0), file->read_at(100, buffer, 8));
    // A read starting before the end and running past it returns the tail.
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(1), file->read_at(2, buffer, 8));
    CPPUNIT_ASSERT_EQUAL('c', buffer[0]);
}

void
PlatformStorageSuite::testReadDoesNotDisturbAppend()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "position.dqvn";
    write_text(path, "head\n");

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    char buffer[4] = {0};
    (void)file->read_at(0, buffer, 4);      // a positional read moves no offset
    file->append("tail\n");
    CPPUNIT_ASSERT_EQUAL(std::string("head\ntail\n"), read_text(path));
}

void
PlatformStorageSuite::testTruncateShorter()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "truncate.dqvn";
    write_text(path, "0123456789");

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    file->truncate(4);
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(4), file->size());
    CPPUNIT_ASSERT_EQUAL(std::string("0123"), read_text(path));
}

void
PlatformStorageSuite::testTruncateExtendsWithZeros()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "extend.dqvn";
    write_text(path, "ab");

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    file->truncate(5);
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(5), file->size());
    CPPUNIT_ASSERT_EQUAL(std::string(std::string("ab") + std::string(3, '\0')),
                         read_text(path));
    // The append position is the new end, not the old one.
    file->append("z");
    CPPUNIT_ASSERT_EQUAL(std::string(std::string("ab") + std::string(3, '\0') + "z"),
                         read_text(path));
}

void
PlatformStorageSuite::testSync()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "sync.dqvn";

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    file->append("durable\n");
    file->sync();
    // A separate reader sees the data the sync flushed.
    CPPUNIT_ASSERT_EQUAL(std::string("durable\n"), read_text(path));
}

void
PlatformStorageSuite::testTryLockWhenFree()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "writer.lock";

    const std::unique_ptr<dqvn::PlatformFile> file =
        dqvn::Platform::instance().open_for_append(path.string());
    CPPUNIT_ASSERT(file->try_lock());
    file->unlock();
}

void
PlatformStorageSuite::testLockBlocksSecondHandle()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "writer.lock";

    const std::unique_ptr<dqvn::PlatformFile> holder =
        dqvn::Platform::instance().open_for_append(path.string());
    const std::unique_ptr<dqvn::PlatformFile> contender =
        dqvn::Platform::instance().open_for_append(path.string());

    holder->lock();
    // flock() is per open file description and LockFileEx() conflicts with a
    // second handle in the same process, so the contender must be refused.
    CPPUNIT_ASSERT(!contender->try_lock());
    holder->unlock();
    CPPUNIT_ASSERT(contender->try_lock());
    contender->unlock();
}

void
PlatformStorageSuite::testUnlockReleases()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "unlock.lock";

    const std::unique_ptr<dqvn::PlatformFile> first =
        dqvn::Platform::instance().open_for_append(path.string());
    const std::unique_ptr<dqvn::PlatformFile> second =
        dqvn::Platform::instance().open_for_append(path.string());

    first->lock();
    first->unlock();
    CPPUNIT_ASSERT(second->try_lock());
    second->unlock();
}

void
PlatformStorageSuite::testCloseReleasesLock()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "close.lock";

    {
        const std::unique_ptr<dqvn::PlatformFile> holder =
            dqvn::Platform::instance().open_for_append(path.string());
        holder->lock();
    }
    // Destroying the handle closes the descriptor, which drops the lock.
    const std::unique_ptr<dqvn::PlatformFile> contender =
        dqvn::Platform::instance().open_for_append(path.string());
    CPPUNIT_ASSERT(contender->try_lock());
    contender->unlock();
}

void
PlatformStorageSuite::testRenameReplacesDestination()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path source = scratch.path() / "nodes.tmp";
    const fs::path destination = scratch.path() / "nodes.dqvn";
    write_text(source, "new table");
    write_text(destination, "old table with a longer tail");

    dqvn::Platform::instance().rename_file(source.string(), destination.string());
    CPPUNIT_ASSERT(!fs::exists(source));
    CPPUNIT_ASSERT_EQUAL(std::string("new table"), read_text(destination));
}

void
PlatformStorageSuite::testRenameRemovesSource()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path source = scratch.path() / "moving.dqvn";
    const fs::path destination = scratch.path() / "target.dqvn";
    write_text(source, "payload");

    dqvn::Platform::instance().rename_file(source.string(), destination.string());
    CPPUNIT_ASSERT(!fs::exists(source));
    CPPUNIT_ASSERT_EQUAL(std::string("payload"), read_text(destination));
}

void
PlatformStorageSuite::testRenameMissingThrows()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path source = scratch.path() / "absent.dqvn";
    const fs::path destination = scratch.path() / "target.dqvn";

    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().rename_file(source.string(), destination.string()),
        std::runtime_error);
}

void
PlatformStorageSuite::testSyncDirectory()
{
    dqvn_test::TempDir scratch("dqvn-storage-");

    // Windows has no directory flush and the method is a documented no-op
    // there, so this only asserts that it is callable and does not throw.
    dqvn::Platform::instance().sync_directory(scratch.path().string());
}

void
PlatformStorageSuite::testSyncDirectoryMissingThrows()
{
#ifdef _WIN32
    dqvn_test::skip("Windows has no directory flush; sync_directory is a no-op");
    return;
#else
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path missing = scratch.path() / "not-a-directory";

    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().sync_directory(missing.string()),
        std::runtime_error);
#endif
}

// The free space the store's guard reads (Platform.h): a real filesystem
// always has some, and a scratch directory it just created is on one.
void
PlatformStorageSuite::testFreeSpaceBytes()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path file = scratch.path() / "bucket.dqvn";
    write_text(file, "one line\n");

    const uint64_t by_directory =
        dqvn::Platform::instance().free_space_bytes(scratch.path().string());
    const uint64_t by_file = dqvn::Platform::instance().free_space_bytes(file.string());
    // Zero would mean the query failed silently, which is the failure mode that
    // matters: a store told it has no room would refuse every entry.
    CPPUNIT_ASSERT(by_directory > 0);
    CPPUNIT_ASSERT(by_file > 0);
    // A file names the volume its directory is on, so the two readings are the
    // same figure up to whatever the filesystem allocated in between.
    const uint64_t difference =
        by_directory > by_file ? by_directory - by_file : by_file - by_directory;
    CPPUNIT_ASSERT(difference < 1024 * 1024);
}

void
PlatformStorageSuite::testFreeSpaceBytesMissingThrows()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path missing = scratch.path() / "not-a-filesystem";
    CPPUNIT_ASSERT_THROW(
        dqvn::Platform::instance().free_space_bytes(missing.string()),
        std::runtime_error);
}

// The test seam of Platform.h: a store below its floor cannot be arranged in CI
// by filling a filesystem, so DQVN_TEST_FREE_SPACE_BYTES names the free space to
// report.  A value that is not a non-negative integer is ignored rather than
// becoming a store that cannot open.
void
PlatformStorageSuite::testFreeSpaceBytesOverride()
{
    const char* const name = "DQVN_TEST_FREE_SPACE_BYTES";
    const std::optional<std::string> saved = dqvn_test::env_get(name);
    dqvn_test::TempDir scratch("dqvn-storage-");
    const std::string path = scratch.path().string();

    const uint64_t real = dqvn::Platform::instance().free_space_bytes(path);
    CPPUNIT_ASSERT(real > 0);

    CPPUNIT_ASSERT(dqvn_test::env_set(name, "1048576"));
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(1048576),
                         dqvn::Platform::instance().free_space_bytes(path));

    // Zero is a legal override, and the one a test uses to make the floor bind.
    CPPUNIT_ASSERT(dqvn_test::env_set(name, "0"));
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(0),
                         dqvn::Platform::instance().free_space_bytes(path));

    // These are not numbers, so they must not be reported as one.
    for (const char* const text : {"", "-1", "1 MiB", "12abc", " 12"}) {
        CPPUNIT_ASSERT(dqvn_test::env_set(name, text));
        CPPUNIT_ASSERT_EQUAL_MESSAGE(std::string("override \"") + text + "\"",
                                     real, dqvn::Platform::instance().free_space_bytes(path));
    }

    CPPUNIT_ASSERT(dqvn_test::env_unset(name));
    CPPUNIT_ASSERT_EQUAL(real, dqvn::Platform::instance().free_space_bytes(path));

    // Restore the variable as the test found it before asserting, so a failure
    // here cannot leak the seam into the next case.
    if (saved)
        (void)dqvn_test::env_set(name, *saved);
}