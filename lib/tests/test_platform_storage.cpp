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

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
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

    // The refusal of a symbolic link, as the platform states it (7.3): the open
    // throws and the link is still a link afterward, so nothing was followed,
    // replaced, or written through.  The message is returned so a caller can
    // check the words it carries, which are the platform's own: POSIX reports
    // ELOOP, whose text ("too many levels of symbolic links") is replaced with
    // the store's sentence, and Windows reports the reparse point it refused.
    std::string
    assert_symlink_refused(const fs::path& path)
    {
        bool threw = false;
        std::string message;
        try {
            (void)dqvn::Platform::instance().open_for_append(path.string());
        } catch (const std::runtime_error& e) {
            threw = true;
            message = e.what();
        }
        CPPUNIT_ASSERT_MESSAGE("a symbolic link must be refused", threw);
        CPPUNIT_ASSERT_MESSAGE("the refusal must leave the link in place", fs::is_symlink(path));
        return message;
    }

    // Asserts that the free space `path` reports is the filesystem's own
    // figure, and not `override_text`, which is what `name` is set to for the
    // call under test; std::nullopt means the variable is left unset.
    //
    // The figure is compared against a reference read of the volume, and a
    // reference is only live while no override is in effect.  So the call under
    // test is bracketed: the variable is unset for a reading immediately before
    // it and immediately after it, and the value the call returned must lie
    // between the two, within a drift allowance.  Comparing against a single
    // reference taken earlier instead is a race, because the volume is shared
    // with everything else on the machine -- on macOS CI the figure had moved
    // 8 KiB (two blocks) by the time a later call was compared with it.  The
    // bracket alone is not enough there either: a concurrent write and release
    // inside the window can move the figure outside both reference reads, so
    // the allowance absorbs that without admitting the small values a
    // misparsed invalid override would report.
    //
    // Leaves the variable unset; the caller restores the environment.
    void
    assert_live_free_space_reported(const char* name,
                                    const std::string& path,
                                    const std::optional<std::string>& override_text)
    {
        CPPUNIT_ASSERT(dqvn_test::env_unset(name));
        const uint64_t before = dqvn::Platform::instance().free_space_bytes(path);

        if (override_text)
            CPPUNIT_ASSERT(dqvn_test::env_set(name, *override_text));
        const uint64_t reported = dqvn::Platform::instance().free_space_bytes(path);

        CPPUNIT_ASSERT(dqvn_test::env_unset(name));
        const uint64_t after = dqvn::Platform::instance().free_space_bytes(path);

        std::string context = "no override";
        if (override_text)
            context = "override \"" + *override_text + "\"";

        // Zero would satisfy the containment below vacuously, and a zero
        // reading is itself the failure that matters to the store: told it has
        // no room, it refuses every entry.
        CPPUNIT_ASSERT_MESSAGE(context + ": free space must be reported",
                               before > 0 && after > 0);

        const uint64_t low = std::min(before, after);
        const uint64_t high = std::max(before, after);
        const uint64_t drift = reported > high ? reported - high
                                : low > reported ? low - reported
                                                 : 0;
        // 64 MiB is far above the noise on a shared CI volume, and a CI volume
        // has far more than 64 MiB free, so a misparsed invalid override ("",
        // "-1", "1 MiB", "12abc", " 12"), which yields zero, a huge value, or a
        // small integer, is still caught.
        const uint64_t tolerance = 64ull * 1024 * 1024;
        CPPUNIT_ASSERT_MESSAGE(context + ": the filesystem's own figure must be reported",
                               drift <= tolerance);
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
    CPPUNIT_TEST(testCreatePrivateDirectory);
    CPPUNIT_TEST(testCreatePrivateDirectoryTightensExisting);
    CPPUNIT_TEST(testCreatePrivateDirectoryEmptyThrows);
    CPPUNIT_TEST(testMakeFilePrivateAndPublic);
    CPPUNIT_TEST(testOpenRefusesSymlinkToFile);
    CPPUNIT_TEST(testOpenRefusesDanglingSymlink);
    CPPUNIT_TEST(testOpenRefusesSymlinkToDirectory);
    CPPUNIT_TEST(testOpenFollowsSymlinkWhenAllowed);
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
    void testCreatePrivateDirectory();
    void testCreatePrivateDirectoryTightensExisting();
    void testCreatePrivateDirectoryEmptyThrows();
    void testMakeFilePrivateAndPublic();
    void testOpenRefusesSymlinkToFile();
    void testOpenRefusesDanglingSymlink();
    void testOpenRefusesSymlinkToDirectory();
    void testOpenFollowsSymlinkWhenAllowed();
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

// create_private_directory() is how the client's callsign key store keeps the
// directory that holds its private keys to itself: the files inside are
// written 0600 by write_file_atomic(), but only the directory decides who may
// list it and create entries in it.  The parents on the way to it are created
// the ordinary way, and the directory itself is 0700 once it exists.
void
PlatformStorageSuite::testCreatePrivateDirectory()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path dir = scratch.path() / "a" / "keys";

    dqvn::Platform::instance().create_private_directory(dir.string());
    CPPUNIT_ASSERT(fs::is_directory(dir));

    if (!dqvn_test::has_posix_file_modes()) {
        // Windows has no mode bits; the access control list is what the
        // implementation sets there, and this test has nothing to assert about
        // it beyond the directory existing.
        dqvn_test::skip("no POSIX file modes on this platform");
        return;
    }
    CPPUNIT_ASSERT_EQUAL(0700UL, dqvn_test::file_mode_bits(dir));
    // The parent was created by the same call and keeps the ordinary 0755.
    CPPUNIT_ASSERT_EQUAL(0755UL, dqvn_test::file_mode_bits(scratch.path() / "a"));
}

// A directory that already exists is brought to the private mode rather than
// assumed to have it: an earlier release, or the operator, may have left it
// open.
void
PlatformStorageSuite::testCreatePrivateDirectoryTightensExisting()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path dir = scratch.path() / "keys";
    CPPUNIT_ASSERT(fs::create_directory(dir));

    if (!dqvn_test::has_posix_file_modes()) {
        dqvn::Platform::instance().create_private_directory(dir.string());
        dqvn_test::skip("no POSIX file modes on this platform");
        return;
    }
    CPPUNIT_ASSERT(dqvn_test::set_file_mode(dir, 0777));
    dqvn::Platform::instance().create_private_directory(dir.string());
    CPPUNIT_ASSERT_EQUAL(0700UL, dqvn_test::file_mode_bits(dir));
}

void
PlatformStorageSuite::testCreatePrivateDirectoryEmptyThrows()
{
    CPPUNIT_ASSERT_THROW(dqvn::Platform::instance().create_private_directory(""),
                         std::runtime_error);
}

// The two permission policies a caller can put on a file it owns:
// make_file_private() (0600; a protected DACL naming the current user on
// Windows) and make_file_public() (0644; read for Everyone on Windows), which
// is the policy the callsign signing key store writes its public keys with.  The
// atomic write is the private one, so a caller that wants the shared policy asks
// for it explicitly.
void
PlatformStorageSuite::testMakeFilePrivateAndPublic()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path path = scratch.path() / "key.pem";
    const dqvn::Platform& platform = dqvn::Platform::instance();

    const std::string text = "-----BEGIN PUBLIC KEY-----\n";
    platform.write_file_atomic(path.string(), text);
    // What an atomic write produces is owner-only on both platforms.
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));
    if (dqvn_test::has_posix_file_modes())
        CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(path));

    // The public policy is its inverse: anyone may read the file, and it is no
    // longer reported as private.
    CPPUNIT_ASSERT(platform.make_file_public(path.string()));
    CPPUNIT_ASSERT(!platform.file_is_private(path.string()));
    if (dqvn_test::has_posix_file_modes())
        CPPUNIT_ASSERT_EQUAL(0644UL, dqvn_test::file_mode_bits(path));

    // And back again, so a caller can move a file between the two policies in
    // either direction.
    CPPUNIT_ASSERT(platform.make_file_private(path.string()));
    CPPUNIT_ASSERT(platform.file_is_private(path.string()));
    if (dqvn_test::has_posix_file_modes())
        CPPUNIT_ASSERT_EQUAL(0600UL, dqvn_test::file_mode_bits(path));

    // Neither policy touches the contents.
    CPPUNIT_ASSERT_EQUAL(text, read_text(path));
}

// 7.3 and P2 of 21.7: a path that is a symbolic link is refused, never followed,
// so the file it points at cannot be reached through the store's own opens.  A
// bucket path replaced by a link is how a local attacker would arrange for a
// write (or a read) to land on a file the operator did not choose.
void
PlatformStorageSuite::testOpenRefusesSymlinkToFile()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path target = scratch.path() / "outside.dqvn";
    const fs::path path = scratch.path() / "buckets" / "a" / "1" / "2" / "f.dqvn";
    write_text(target, "the file the link points at\n");
    CPPUNIT_ASSERT(fs::create_directories(path.parent_path()));
    if (!dqvn_test::create_symlink(target, path)) {
        dqvn_test::skip("this host does not permit creating symbolic links");
        return;
    }

    const std::string message = assert_symlink_refused(path);
    // The refusal says which rule it is rather than leaving the operator with
    // the platform's own wording for it.
    CPPUNIT_ASSERT(message.find("symbolic link") != std::string::npos);
    // The target is exactly as it was: not truncated, not extended, not
    // rewritten by a handle that went through the link.
    CPPUNIT_ASSERT_EQUAL(std::string("the file the link points at\n"), read_text(target));
}

// A link whose target does not exist is refused the same way, and it is the
// case the O_EXCL attempt is what exposes: the link itself exists, so the
// attempt to create the file fails with "it is already there", and the second
// attempt would follow the link and create the file it names if the open did
// not refuse it.
void
PlatformStorageSuite::testOpenRefusesDanglingSymlink()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path absent = scratch.path() / "never-created.dqvn";
    const fs::path path = scratch.path() / "bucket.dqvn";
    if (!dqvn_test::create_symlink(absent, path)) {
        dqvn_test::skip("this host does not permit creating symbolic links");
        return;
    }

    // The message is not pinned here: which sentence a link whose target is
    // absent draws is the platform's (POSIX refuses it as ELOOP, the same as a
    // link to a file), and the refusal is the part that matters.
    (void)assert_symlink_refused(path);
    // The file the link names was not created in its place.
    CPPUNIT_ASSERT(!fs::exists(absent));
}

// A link to a directory is refused too: on POSIX the open refuses a link of
// either kind, and on Windows a link to a directory is a junction, which is a
// reparse point and is refused for that reason.
void
PlatformStorageSuite::testOpenRefusesSymlinkToDirectory()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path target = scratch.path() / "elsewhere";
    const fs::path path = scratch.path() / "bucket.dqvn";
    CPPUNIT_ASSERT(fs::create_directory(target));
    if (!dqvn_test::create_symlink(target, path)) {
        dqvn_test::skip("this host does not permit creating symbolic links");
        return;
    }

    // The message is not pinned here either: on Windows a handle to a
    // directory is refused by the open in its own words before the store's
    // reparse rule is reached, which is a refusal all the same.
    (void)assert_symlink_refused(path);
    // Nothing was created inside the directory, and nothing was written to it.
    CPPUNIT_ASSERT(fs::is_directory(target));
    CPPUNIT_ASSERT(fs::is_empty(target));
}

// The other side of the flag: with symlinks allowed the open resolves the link
// and reads and writes the file it names, which is the ordinary filesystem
// behavior and what a caller that made the link itself asks for (7.3).  The
// case is here so that the refusals above are pinned as a decision the platform
// makes rather than as a way it cannot open files.
void
PlatformStorageSuite::testOpenFollowsSymlinkWhenAllowed()
{
    dqvn_test::TempDir scratch("dqvn-storage-");
    const fs::path target = scratch.path() / "outside.dqvn";
    write_text(target, "linked\n");
    const fs::path path = scratch.path() / "bucket.dqvn";
    if (!dqvn_test::create_symlink(target, path)) {
        dqvn_test::skip("this host does not permit creating symbolic links");
        return;
    }

    const bool allow_symlinks = true;
    {
        const std::unique_ptr<dqvn::PlatformFile> file =
            dqvn::Platform::instance().open_for_append(path.string(), allow_symlinks);
        // The handle is the file the link names, not the link: what the caller
        // reads and appends to through it is that file's bytes.
        CPPUNIT_ASSERT_EQUAL(std::string("linked\n"), read_all(*file));
        file->append("appended\n");
    }

    // The link is still a link, and the bytes landed in its target.
    CPPUNIT_ASSERT(fs::is_symlink(path));
    CPPUNIT_ASSERT_EQUAL(std::string("linked\nappended\n"), read_text(target));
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

    CPPUNIT_ASSERT(dqvn_test::env_set(name, "1048576"));
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(1048576),
                         dqvn::Platform::instance().free_space_bytes(path));

    // Zero is a legal override, and the one a test uses to make the floor bind.
    CPPUNIT_ASSERT(dqvn_test::env_set(name, "0"));
    CPPUNIT_ASSERT_EQUAL(static_cast<uint64_t>(0),
                         dqvn::Platform::instance().free_space_bytes(path));

    // These are not numbers, so they must not be reported as one: the override
    // is ignored and the filesystem's own figure comes back.
    for (const char* const text : {"", "-1", "1 MiB", "12abc", " 12"}) {
        assert_live_free_space_reported(name, path, std::string(text));
    }

    // Unsetting the variable reports the live figure as well.
    assert_live_free_space_reported(name, path, std::nullopt);

    // Restore the variable as the test found it before asserting, so a failure
    // here cannot leak the seam into the next case.
    if (saved)
        (void)dqvn_test::env_set(name, *saved);
}