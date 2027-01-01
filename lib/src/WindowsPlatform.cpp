// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// This implementation is compiled only by the Windows build (native MSYS2 or
// the mingw64 cross build); the Linux dev environment does not compile it.
// The Windows CI run exercises the library tests against it.

#include "WindowsPlatform.h"

#include "PublicIpAddress.h"
#include "WindowsNamedEvent.h"

#include "Log.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <functional>
#include <iomanip>
#include <limits>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>
#include <boost/asio/buffer.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/windows/overlapped_ptr.hpp>
#include <boost/asio/windows/stream_handle.hpp>
#include <boost/asio/write.hpp>
// winsock2.h must precede windows.h, which otherwise pulls in the older
// winsock.h and conflicts on the shared type names.
#include <winsock2.h>
#include <windows.h>
// ROOT certificate store enumeration (CertOpenStore,
// CertEnumCertificatesInStore, CertCloseStore).
#include <wincrypt.h>
// Access-control functions (GetNamedSecurityInfo, SetNamedSecurityInfo,
// SetEntriesInAcl) and the EXPLICIT_ACCESS structures.
#include <aclapi.h>
#include <accctrl.h>
#include <io.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>

namespace dqvn
{
    namespace
    {
        // The security identifier of the user this process is running as: the
        // token's TokenUser SID, copied out so it outlives the token handle.
        // Throws std::runtime_error if the token cannot be queried.
        std::vector<BYTE>
        current_user_sid()
        {
            HANDLE token = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
                throw std::runtime_error(
                    "WindowsPlatform: OpenProcessToken failed: error " +
                    std::to_string(static_cast<unsigned long>(::GetLastError())));
            }

            DWORD size = 0;
            (void)::GetTokenInformation(token, TokenUser, nullptr, 0, &size);
            std::vector<BYTE> info(size);
            if (!::GetTokenInformation(token, TokenUser, info.data(), size, &size)) {
                const DWORD error = ::GetLastError();
                ::CloseHandle(token);
                throw std::runtime_error("WindowsPlatform: GetTokenInformation(TokenUser) failed: error "
                                            + std::to_string(static_cast<unsigned long>(error)));
            }
            ::CloseHandle(token);

            const TOKEN_USER* user = reinterpret_cast<const TOKEN_USER*>(info.data());
            const DWORD sid_length = ::GetLengthSid(const_cast<PSID>(user->User.Sid));
            std::vector<BYTE> sid(sid_length);
            if (!::CopySid(sid_length, sid.data(), user->User.Sid)) {
                throw std::runtime_error("WindowsPlatform: CopySid failed: error "
                                            + std::to_string(static_cast<unsigned long>(::GetLastError())));
            }
            return sid;
        }

        // The security identifier of Everyone (the well-known "World" SID),
        // copied out so it outlives the buffer CreateWellKnownSid() fills.
        // Throws std::runtime_error if it cannot be built, as
        // current_user_sid() does.  Used by the shared-read policy: on POSIX
        // that policy is the file mode's "other" bits, and this is the Windows
        // trustee that stands for the same thing.
        std::vector<BYTE>
        world_sid()
        {
            std::vector<BYTE> sid(SECURITY_MAX_SID_SIZE);
            DWORD size = static_cast<DWORD>(sid.size());
            if (!::CreateWellKnownSid(WinWorldSid, nullptr, sid.data(), &size)) {
                throw std::runtime_error(
                    "WindowsPlatform: CreateWellKnownSid(WinWorldSid) failed: error "
                    + std::to_string(static_cast<unsigned long>(::GetLastError())));
            }
            sid.resize(size);
            return sid;
        }

        // Point one EXPLICIT_ACCESS at `sid` (used by both the owner-only and
        // the shared-file policies).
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

        // Replace the file's DACL with `entries`, and mark it protected so no
        // inherited entries from the directory are added back.  Returns true on
        // success.
        bool
        set_file_dacl(const std::string& path,
                      EXPLICIT_ACCESS_A* entries,
                      ULONG count)
        {
            PACL acl = nullptr;
            if (::SetEntriesInAclA(count, entries, nullptr, &acl) != ERROR_SUCCESS)
                return false;

            const bool ok = ::SetNamedSecurityInfoA(const_cast<LPSTR>(path.c_str()),
                                                    SE_FILE_OBJECT,
                                                    DACL_SECURITY_INFORMATION
                                                        | PROTECTED_DACL_SECURITY_INFORMATION,
                                                    nullptr,
                                                    nullptr,
                                                    acl,
                                                    nullptr) == ERROR_SUCCESS;
            ::LocalFree(acl);
            return ok;
        }

        // The SID inside an access-allowed ACE.  Plain ACEs store it at
        // SidStart; object ACEs store two optional GUIDs first, so the offset
        // depends on the flags.
        PSID
        allowed_ace_sid(const ACCESS_ALLOWED_ACE* ace)
        {
            if (ace->Header.AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
                ace->Header.AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE) {
                const ACCESS_ALLOWED_OBJECT_ACE* object =
                    reinterpret_cast<const ACCESS_ALLOWED_OBJECT_ACE*>(ace);
                std::size_t offset = sizeof(ACE_HEADER) + sizeof(DWORD) + sizeof(DWORD);
                if (object->Flags & ACE_OBJECT_TYPE_PRESENT)
                    offset += sizeof(GUID);
                if (object->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT)
                    offset += sizeof(GUID);
                return reinterpret_cast<PSID>(
                    reinterpret_cast<BYTE*>(const_cast<ACCESS_ALLOWED_OBJECT_ACE*>(object))
                    + offset);
            }
            return reinterpret_cast<PSID>(
                const_cast<DWORD*>(&ace->SidStart));
        }

        // A Win32 failure as an exception message: the call, the path, and
        // both the numeric code and its system text.
        std::runtime_error
        win32_error(const char* caller, const std::string& path, DWORD error)
        {
            return std::runtime_error(
                std::string(caller) + ": " + path + " failed: error "
                + std::to_string(static_cast<unsigned long>(error)) + ": "
                + std::system_category().message(static_cast<int>(error)));
        }

        // The Windows PlatformFile: one handle used for appends, positional
        // reads, truncation, syncing, and the advisory lock.  One handle is
        // what lets LockFileEx() protect the same file the store writes
        // through; a second handle would be denied I/O in the locked range.
        // Every read and write carries its own OVERLAPPED offset, so the
        // handle's file pointer is never used and concurrent appends that hold
        // the lock cannot disturb a read.
        class Win32File : public PlatformFile
        {
        public:
            Win32File(HANDLE handle, std::string path)
                : handle_(handle)
                , path_(std::move(path))
            {
            }

            ~Win32File() override
            {
                (void)::CloseHandle(handle_);
            }

            Win32File(const Win32File&) = delete;
            Win32File& operator=(const Win32File&) = delete;

            void append(const std::string& data) override
            {
                LARGE_INTEGER end {};
                if (!::GetFileSizeEx(handle_, &end)) {
                    throw win32_error("WindowsPlatform::append: GetFileSizeEx",
                                      path_, ::GetLastError());
                }

                const uint64_t start = static_cast<uint64_t>(end.QuadPart);
                std::size_t done = 0;
                while (done < data.size()) {
                    const std::size_t chunk =
                        std::min<std::size_t>(data.size() - done, 1u << 20);
                    const uint64_t at = start + done;

                    OVERLAPPED offset {};
                    offset.Offset = static_cast<DWORD>(at & 0xffffffffu);
                    offset.OffsetHigh = static_cast<DWORD>(at >> 32);

                    DWORD written = 0;
                    if (!::WriteFile(handle_, data.data() + done,
                                     static_cast<DWORD>(chunk), &written, &offset)) {
                        throw win32_error("WindowsPlatform::append: WriteFile",
                                          path_, ::GetLastError());
                    }
                    if (written == 0) {
                        throw std::runtime_error(
                            "WindowsPlatform::append: no progress writing " + path_);
                    }
                    done += written;
                }
            }

            size_t read_at(uint64_t offset, void* buffer, size_t length) override
            {
                auto* bytes = static_cast<unsigned char*>(buffer);
                std::size_t total = 0;
                while (total < length) {
                    const std::size_t chunk =
                        std::min<std::size_t>(length - total, 1u << 20);
                    const uint64_t at = offset + total;

                    OVERLAPPED position {};
                    position.Offset = static_cast<DWORD>(at & 0xffffffffu);
                    position.OffsetHigh = static_cast<DWORD>(at >> 32);

                    DWORD read = 0;
                    if (!::ReadFile(handle_, bytes + total,
                                    static_cast<DWORD>(chunk), &read, &position)) {
                        const DWORD error = ::GetLastError();
                        if (error == ERROR_HANDLE_EOF)
                            break;
                        throw win32_error("WindowsPlatform::read_at: ReadFile",
                                          path_, error);
                    }
                    if (read == 0)
                        break;
                    total += read;
                }
                return total;
            }

            uint64_t size() const override
            {
                LARGE_INTEGER length {};
                if (!::GetFileSizeEx(handle_, &length)) {
                    throw win32_error("WindowsPlatform::size: GetFileSizeEx",
                                      path_, ::GetLastError());
                }
                return static_cast<uint64_t>(length.QuadPart);
            }

            void truncate(uint64_t length) override
            {
                LARGE_INTEGER position {};
                position.QuadPart = static_cast<LONGLONG>(length);
                if (!::SetFilePointerEx(handle_, position, nullptr, FILE_BEGIN)) {
                    throw win32_error(
                        "WindowsPlatform::truncate: SetFilePointerEx",
                        path_, ::GetLastError());
                }
                if (!::SetEndOfFile(handle_)) {
                    throw win32_error("WindowsPlatform::truncate: SetEndOfFile",
                                      path_, ::GetLastError());
                }
            }

            void sync() override
            {
                if (Platform::sync_disabled_for_test())
                    return;
                if (!::FlushFileBuffers(handle_)) {
                    throw win32_error(
                        "WindowsPlatform::sync: FlushFileBuffers",
                        path_, ::GetLastError());
                }
            }

            void lock() override
            {
                OVERLAPPED overlapped {};
                if (!::LockFileEx(handle_, LOCKFILE_EXCLUSIVE_LOCK, 0,
                                  MAXDWORD, MAXDWORD, &overlapped)) {
                    throw win32_error("WindowsPlatform::lock: LockFileEx",
                                      path_, ::GetLastError());
                }
            }

            bool try_lock() override
            {
                OVERLAPPED overlapped {};
                if (::LockFileEx(handle_,
                                 LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                                 0, MAXDWORD, MAXDWORD, &overlapped)) {
                    return true;
                }
                const DWORD error = ::GetLastError();
                if (error == ERROR_LOCK_VIOLATION)
                    return false;
                throw win32_error("WindowsPlatform::try_lock: LockFileEx",
                                  path_, error);
            }

            void unlock() override
            {
                OVERLAPPED overlapped {};
                if (!::UnlockFileEx(handle_, 0, MAXDWORD, MAXDWORD, &overlapped)) {
                    throw win32_error("WindowsPlatform::unlock: UnlockFileEx",
                                      path_, ::GetLastError());
                }
            }

        private:
            HANDLE handle_;
            std::string path_;
        };
    } // namespace
} // namespace dqvn

namespace dqvn
{
    std::string
    WindowsPlatform::os_name() const
    {
        return "windows";
    }

    std::string
    WindowsPlatform::hostname() const
    {
        char buf[MAX_COMPUTERNAME_LENGTH + 1];
        DWORD size = static_cast<DWORD>(sizeof(buf));
        if (::GetComputerNameA(buf, &size) == 0) {
            throw std::runtime_error("WindowsPlatform::hostname: GetComputerNameA failed: error " +
                                     std::to_string(static_cast<unsigned long>(::GetLastError())));
        }
        // On success size is the name length in chars, excluding the NUL.
        return std::string(buf, size);
    }

    int64_t
    WindowsPlatform::pid() const
    {
        return static_cast<int64_t>(::GetCurrentProcessId());
    }

    std::string
    WindowsPlatform::config_directory() const
    {
        // The dqvn-specific override applies to every platform, so a caller
        // that sets it gets the same location on Windows as elsewhere.
        const std::string override_dir = config_directory_override();
        if (!override_dir.empty())
            return override_dir;
        // Local per-user application data.  %LOCALAPPDATA% is set by the shell
        // to C:\Users\<name>\AppData\Local: this machine's copy of the state,
        // which is what an installation-specific cache belongs in (Roaming
        // would copy it between machines on a domain).  (SHGetKnownFolderPath
        // with FOLDERID_LocalAppData is the API equivalent, but it needs the
        // Shell32 import; the env var is sufficient here.)
        const char* local_appdata = std::getenv("LOCALAPPDATA");
        if (local_appdata == nullptr) {
            throw std::runtime_error(
                "WindowsPlatform::config_directory: LOCALAPPDATA is not set");
        }
        return (std::filesystem::path(local_appdata) / "dqvn").string();
    }

    // Windows access is governed by the access control list a new directory
    // inherits from its parent, not by POSIX mode bits, so there is no 0755
    // equivalent to set.  std::filesystem::create_directories creates each
    // missing component and leaves existing ones (and their ACLs) alone.
    void
    WindowsPlatform::create_directories(const std::string& dir) const
    {
        if (dir.empty())
            throw std::runtime_error("WindowsPlatform::create_directories: empty path");

        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(dir), ec);
        if (ec) {
            throw std::runtime_error("WindowsPlatform::create_directories: cannot create "
                                     + dir + ": " + ec.message());
        }
    }

    // Create `dir` as create_directories() does, then replace its DACL with one
    // entry granting the current user full control, in the inheritable form so
    // entries created inside inherit the same owner-only access.  The DACL is
    // protected, so the entries the directory inherited from its parent (an
    // Everyone or Users entry, an Administrators entry) are not added back:
    // this is the Windows equivalent of POSIX 0700, and it is applied to an
    // existing directory as well as a new one.
    void
    WindowsPlatform::create_private_directory(const std::string& dir) const
    {
        if (dir.empty())
            throw std::runtime_error("WindowsPlatform::create_private_directory: empty path");

        create_directories(dir);

        std::vector<BYTE> sid;
        try {
            sid = current_user_sid();
        } catch (const std::runtime_error& e) {
            throw std::runtime_error("WindowsPlatform::create_private_directory: "
                                     + std::string(e.what()));
        }

        EXPLICIT_ACCESS_A access{};
        allow_sid(access, sid.data(), FILE_ALL_ACCESS);
        // Applied to a directory, the same grant has to be inheritable to reach
        // the files and subdirectories created inside it.
        access.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;

        if (!set_file_dacl(dir, &access, 1)) {
            throw std::runtime_error(
                "WindowsPlatform::create_private_directory: cannot restrict access to "
                + dir + ": error "
                + std::to_string(static_cast<unsigned long>(::GetLastError())));
        }
    }

    // OPEN_ALWAYS creates the file when it does not exist and opens it when it
    // does.  FILE_SHARE_READ and FILE_SHARE_WRITE let a reader open the file
    // while the store appends (the advisory lock is what serializes writers),
    // and FILE_SHARE_DELETE lets a compaction or checkpoint rename a file over
    // it while it is open.  The handle is synchronous (no FILE_FLAG_OVERLAPPED)
    // because Win32File issues every read and write with its own OVERLAPPED
    // offset and needs neither completion ports nor a file pointer; appends
    // are positioned explicitly at the current end under the caller's lock.
    //
    // FILE_FLAG_OPEN_REPARSE_POINT, passed unless the caller asked for symlinks
    // to be allowed, is Windows' answer to POSIX O_NOFOLLOW, which CreateFile
    // has no flag for: it opens the reparse point itself rather than the path it
    // names, so the handle below can be asked what the file it names actually
    // is.  GetFileInformationByHandle() then reports
    // FILE_ATTRIBUTE_REPARSE_POINT on such a handle for a symbolic link, a
    // directory junction, or any other redirected name, and that is the
    // refusal: a link where a store file belongs would let a local attacker
    // send a write (or a read) to a file the operator did not choose
    // (docs/hash-storage.md 7.3).  The question is put to the handle the store
    // would write through rather than to the name, so a rename cannot slip
    // between the check and the open.  Every reparse point is refused rather
    // than only a link, which is the conservative direction: the store creates
    // these files itself with attributes it chose, so a reparse point on one of
    // them is a statement the store did not make.  A file the store did not
    // write -- a deduplicated file, a Windows Overlay Filter compressed file, a
    // cloud placeholder -- is refused the same way.
    std::unique_ptr<PlatformFile>
    WindowsPlatform::open_for_append(const std::string& path, bool allow_symlinks) const
    {
        if (path.empty()) {
            throw std::runtime_error(
                "WindowsPlatform::open_for_append: empty path");
        }

        const std::filesystem::path target(path);
        const std::filesystem::path parent = target.parent_path();
        if (!parent.empty())
            create_directories(parent.string());

        const DWORD attributes = FILE_ATTRIBUTE_NORMAL |
            (allow_symlinks ? 0 : static_cast<DWORD>(FILE_FLAG_OPEN_REPARSE_POINT));
        const HANDLE handle =
            ::CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          nullptr, OPEN_ALWAYS, attributes, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            throw win32_error("WindowsPlatform::open_for_append: CreateFileA",
                              path, ::GetLastError());
        }

        if (!allow_symlinks) {
            BY_HANDLE_FILE_INFORMATION info {};
            if (::GetFileInformationByHandle(handle, &info) == 0) {
                const DWORD error = ::GetLastError();
                ::CloseHandle(handle);
                throw win32_error("WindowsPlatform::open_for_append: GetFileInformationByHandle",
                                  path, error);
            }
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                ::CloseHandle(handle);
                throw std::runtime_error(
                    "WindowsPlatform::open_for_append: " + path
                    + " is a reparse point (a symbolic link, a junction, or another redirected "
                      "name), and the store does not follow one (docs/hash-storage.md 7.3)");
            }
        }
        return std::unique_ptr<PlatformFile>(new Win32File(handle, path));
    }

    // MoveFileEx with REPLACE_EXISTING is the atomic replace on one volume;
    // WRITE_THROUGH makes the directory entry change durable before it
    // returns, which is what sync_directory() cannot provide on Windows.
    void
    WindowsPlatform::rename_file(const std::string& source,
                                 const std::string& destination) const
    {
        if (::MoveFileExA(source.c_str(), destination.c_str(),
                          MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
            const DWORD error = ::GetLastError();
            throw std::runtime_error(
                "WindowsPlatform::rename_file: MoveFileExA " + source + " to "
                + destination + " failed: error "
                + std::to_string(static_cast<unsigned long>(error)) + ": "
                + std::system_category().message(static_cast<int>(error)));
        }
    }

    bool
    WindowsPlatform::directory_rename_requires_closed_files() const
    {
        return true;
    }

    // Windows has no directory fsync.  The equivalent guarantee comes from
    // rename_file(), whose MOVEFILE_WRITE_THROUGH flushes the directory entry
    // change; a file creation without it is not made durable here, which the
    // store's checkpoint ordering accounts for.
    void
    WindowsPlatform::sync_directory(const std::string&) const
    {
    }

    // GetDiskFreeSpaceExA() is the Windows query for this.  The output the code
    // below reads is its first, the free bytes available to the calling user,
    // rather than the volume's total free space, so a per-user disk quota is
    // already accounted for and the figure is the one the store can write into.
    // The call takes a path to name a volume, so the file or directory named by
    // `path` selects one.
    uint64_t
    WindowsPlatform::free_space_bytes(const std::string& path) const
    {
        if (const std::optional<uint64_t> override_bytes = free_space_bytes_override();
            override_bytes) {
            return *override_bytes;
        }

        // GetDiskFreeSpaceExA() accepts only a directory, while statvfs() also
        // accepts a file.  A file path therefore names its containing
        // directory's volume; a path that does not exist is left as-is so the
        // call fails as it does on POSIX.  A bare file name without a parent
        // names the current directory.
        std::string query_path = path;
        std::error_code ec;
        if (std::filesystem::is_regular_file(path, ec) && !ec) {
            const std::string parent = std::filesystem::path(path).parent_path().string();
            query_path = parent.empty() ? std::string(".") : parent;
        }

        ULARGE_INTEGER available{};
        if (::GetDiskFreeSpaceExA(query_path.c_str(), &available, nullptr, nullptr) == 0) {
            const DWORD error = ::GetLastError();
            throw std::runtime_error(
                "WindowsPlatform::free_space_bytes: GetDiskFreeSpaceExA " + query_path
                + " failed: error " + std::to_string(static_cast<unsigned long>(error))
                + ": " + std::system_category().message(static_cast<int>(error)));
        }
        return static_cast<uint64_t>(available.QuadPart);
    }

    // Write to a temporary in the destination directory, flush it, and replace
    // the destination with MoveFileExA(MOVEFILE_REPLACE_EXISTING).  On NTFS that
    // replacement is atomic, so a reader sees the complete old file or the
    // complete new one and a failure before the replace leaves the old file
    // untouched.  The new file inherits the directory's ACL.
    void
    WindowsPlatform::write_file_atomic(const std::string& path,
                                       const std::string& text) const
    {
        const std::filesystem::path target(path);
        const std::filesystem::path parent = target.parent_path();
        if (!parent.empty())
            create_directories(parent.string());

        const std::string directory =
            parent.empty() ? std::string(".") : parent.string();

        // GetTempFileNameA creates a uniquely named zero-byte file in the
        // destination directory.  The name need not be secret; the destination
        // and its ACL are what matter.  A three-character prefix is used
        // because that is all the API documents.
        char temp_name[MAX_PATH + 1] = {0};
        if (::GetTempFileNameA(directory.c_str(), "dqv", 0, temp_name) == 0) {
            throw std::runtime_error(
                "WindowsPlatform::write_file_atomic: GetTempFileNameA failed in "
                + directory + ": error "
                + std::to_string(static_cast<unsigned long>(::GetLastError())));
        }

        const HANDLE handle = ::CreateFileA(temp_name, GENERIC_WRITE, 0, nullptr,
                                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                            nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const DWORD open_error = ::GetLastError();
            ::DeleteFileA(temp_name);
            throw std::runtime_error(
                "WindowsPlatform::write_file_atomic: cannot open temporary file in "
                + directory + ": error "
                + std::to_string(static_cast<unsigned long>(open_error)));
        }

        bool written = true;
        std::size_t offset = 0;
        while (written && offset < text.size()) {
            const DWORD chunk = static_cast<DWORD>(
                std::min<std::size_t>(text.size() - offset,
                                      static_cast<std::size_t>(1) << 30));
            DWORD count = 0;
            if (!::WriteFile(handle, text.data() + offset, chunk, &count, nullptr)
                || count == 0) {
                written = false;
            } else {
                offset += count;
            }
        }
        if (written && !::FlushFileBuffers(handle))
            written = false;
        const DWORD write_error = written ? 0 : ::GetLastError();
        ::CloseHandle(handle);
        if (!written) {
            ::DeleteFileA(temp_name);
            throw std::runtime_error(
                "WindowsPlatform::write_file_atomic: cannot write temporary file in "
                + directory + ": error "
                + std::to_string(static_cast<unsigned long>(write_error)));
        }

        // Tighten the temporary before it becomes visible under the final name,
        // so the destination is owner-only the moment it appears (the same order
        // the POSIX implementation uses with fchmod).  MoveFileEx replaces the
        // destination with this file object, so its explicit DACL carries over.
        if (!make_file_private(temp_name)) {
            const DWORD acl_error = ::GetLastError();
            ::DeleteFileA(temp_name);
            throw std::runtime_error(
                "WindowsPlatform::write_file_atomic: cannot restrict access to "
                + std::string(temp_name) + ": error "
                + std::to_string(static_cast<unsigned long>(acl_error)));
        }

        // A concurrent reader of the destination is the common transient
        // refusal: the record stores allow a reader to run while a writer
        // replaces the file, and another process (an indexer or a scanner) may
        // hold a handle briefly.  Retry such conflicts for a short window
        // before giving up; a failure that is not about sharing (a read-only
        // destination, for example) is reported at once.
        DWORD move_error = 0;
        const auto move_deadline = std::chrono::steady_clock::now()
            + std::chrono::milliseconds(2000);
        for (;;) {
            if (::MoveFileExA(temp_name, path.c_str(),
                              MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0) {
                move_error = 0;
                break;
            }
            move_error = ::GetLastError();
            const bool transient = move_error == ERROR_ACCESS_DENIED
                || move_error == ERROR_SHARING_VIOLATION
                || move_error == ERROR_LOCK_VIOLATION;
            if (!transient || std::chrono::steady_clock::now() >= move_deadline)
                break;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (move_error != 0) {
            ::DeleteFileA(temp_name);
            throw std::runtime_error(
                "WindowsPlatform::write_file_atomic: cannot replace " + path
                + ": error "
                + std::to_string(static_cast<unsigned long>(move_error)));
        }
    }

    // Read the whole file through a CreateFileA handle that allows delete
    // sharing, so a concurrent write_file_atomic() can rename a temporary over
    // it while the read is open (the default Platform implementation uses
    // std::ifstream, whose CRT sharing mode denies delete on Windows).  The
    // path is resolved through std::filesystem::status() first, so a link to a
    // regular file is read and anything else is refused with the same messages
    // as the default implementation.
    std::string
    WindowsPlatform::read_file_bounded(const std::string& path,
                                       std::size_t max_bytes,
                                       const char* caller) const
    {
        std::error_code ec;
        const std::filesystem::file_status status =
            std::filesystem::status(path, ec);
        if (status.type() == std::filesystem::file_type::not_found) {
            throw std::runtime_error(
                std::string(caller) + ": cannot open " + path + " for reading");
        }
        if (ec) {
            throw std::runtime_error(
                std::string(caller) + ": cannot stat " + path + ": " + ec.message());
        }
        if (!std::filesystem::is_regular_file(status)) {
            throw std::runtime_error(
                std::string(caller) + ": not a regular file: " + path);
        }

        const HANDLE handle = ::CreateFileA(
            path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const DWORD error = ::GetLastError();
            throw std::runtime_error(
                std::string(caller) + ": cannot open " + path
                + " for reading: error "
                + std::to_string(static_cast<unsigned long>(error)) + ": "
                + std::system_category().message(static_cast<int>(error)));
        }

        LARGE_INTEGER size {};
        if (!::GetFileSizeEx(handle, &size)) {
            const DWORD error = ::GetLastError();
            ::CloseHandle(handle);
            throw std::runtime_error(
                std::string(caller) + ": cannot stat " + path + ": error "
                + std::to_string(static_cast<unsigned long>(error)) + ": "
                + std::system_category().message(static_cast<int>(error)));
        }
        if (size.QuadPart < 0
            || static_cast<std::uint64_t>(size.QuadPart) > max_bytes) {
            ::CloseHandle(handle);
            throw std::runtime_error(
                std::string(caller) + ": " + path + " exceeds the "
                + std::to_string(max_bytes) + "-byte read limit");
        }

        std::string contents;
        char buffer[4096];
        for (;;) {
            DWORD got = 0;
            if (!::ReadFile(handle, buffer, sizeof(buffer), &got, nullptr)) {
                const DWORD error = ::GetLastError();
                ::CloseHandle(handle);
                throw std::runtime_error(
                    std::string(caller) + ": failed to read " + path + ": error "
                    + std::to_string(static_cast<unsigned long>(error)) + ": "
                    + std::system_category().message(static_cast<int>(error)));
            }
            if (got == 0)
                break;
            if (got > max_bytes - contents.size()) {
                ::CloseHandle(handle);
                throw std::runtime_error(
                    std::string(caller) + ": " + path + " exceeds the "
                    + std::to_string(max_bytes) + "-byte read limit");
            }
            contents.append(buffer, got);
        }
        ::CloseHandle(handle);
        return contents;
    }

    // Replace the file's DACL with one entry granting the current user full
    // control, and mark the DACL protected so inherited entries from the
    // directory (SYSTEM, Administrators, other users) are not added back.  This
    // matches the POSIX 0600 policy: only the owner can open the file.
    bool
    WindowsPlatform::make_file_private(const std::string& path) const
    {
        std::vector<BYTE> sid;
        try {
            sid = current_user_sid();
        } catch (const std::runtime_error&) {
            return false;
        }

        EXPLICIT_ACCESS_A access{};
        allow_sid(access, sid.data(), FILE_ALL_ACCESS);
        return set_file_dacl(path, &access, 1);
    }

    // The inverse of make_file_private(): two entries in a protected DACL, full
    // control for the current user and read access for Everyone.  This matches
    // the POSIX 0644 policy -- the owner may read and write the file, anyone
    // else may read it -- and the file is no longer owner-only, so
    // file_is_private() reports false, since an access-allowed entry names a SID
    // other than the current user's.  The read grant is the one a reader needs
    // to open, read and copy the file (FILE_GENERIC_READ is the standard read
    // mask), and nothing here grants another user write access.
    bool
    WindowsPlatform::make_file_public(const std::string& path) const
    {
        std::vector<BYTE> user;
        std::vector<BYTE> world;
        try {
            user = current_user_sid();
            world = world_sid();
        } catch (const std::runtime_error&) {
            return false;
        }

        EXPLICIT_ACCESS_A entries[2];
        allow_sid(entries[0], user.data(), FILE_ALL_ACCESS);
        allow_sid(entries[1], world.data(), FILE_GENERIC_READ);
        // allow_sid() names the trustee of a component's own key, which is a
        // user; Everyone is a well-known group.  SetEntriesInAclA() reads the
        // form and the name rather than the type, so this is for the ACL's own
        // description rather than for the check.
        entries[1].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        return set_file_dacl(path, entries, 2);
    }

    // True when every access-allowed entry in the file's DACL names the current
    // user.  A null DACL grants everyone, and an entry for anyone else (a user,
    // a group such as Everyone or Administrators, or SYSTEM) means the file is
    // not owner-only.  Deny entries and audit entries do not grant access, so
    // they do not count against privacy.  A file that cannot be examined is
    // reported as private, matching the POSIX contract.
    bool
    WindowsPlatform::file_is_private(const std::string& path) const
    {
        std::vector<BYTE> sid;
        try {
            sid = current_user_sid();
        } catch (const std::runtime_error&) {
            return true;
        }

        PSECURITY_DESCRIPTOR descriptor = nullptr;
        PACL dacl = nullptr;
        const DWORD status =
            ::GetNamedSecurityInfoA(path.c_str(), SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION, nullptr, nullptr,
                                    &dacl, nullptr, &descriptor);
        if (status != ERROR_SUCCESS)
            return true;        // cannot examine: report private, as POSIX does

        bool private_file = dacl != nullptr;
        if (private_file) {
            ACL_SIZE_INFORMATION sizes{};
            if (!::GetAclInformation(dacl, &sizes, sizeof(sizes),
                                     AclSizeInformation)) {
                ::LocalFree(descriptor);
                return false;
            }
            for (DWORD i = 0; private_file && i < sizes.AceCount; ++i) {
                LPVOID raw = nullptr;
                if (!::GetAce(dacl, i, &raw)) {
                    private_file = false;
                    break;
                }
                const ACE_HEADER* header = static_cast<const ACE_HEADER*>(raw);
                if (header->AceType == ACCESS_ALLOWED_ACE_TYPE ||
                    header->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
                    header->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE ||
                    header->AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE) {
                    const PSID ace_sid = allowed_ace_sid(
                        reinterpret_cast<const ACCESS_ALLOWED_ACE*>(raw));
                    if (!::EqualSid(ace_sid, sid.data()))
                        private_file = false;
                }
            }
        }
        ::LocalFree(descriptor);
        return private_file;
    }

    bool
    WindowsPlatform::is_root() const
    {
        // FIXME TODO
        // An administrator token does not bypass file permissions the way POSIX
        // root does, so there is no privileged-bypass case to report.
        return false;
    }

    bool
    WindowsPlatform::stdout_is_terminal() const
    {
        return ::_isatty(::_fileno(stdout)) != 0;
    }

    // Windows has no POSIX strptime, so this uses the standard-library
    // equivalent, std::get_time().  POSIX strptime behavior is the documented
    // contract; std::get_time is a close but not identical approximation (it
    // understands fewer of the %-conversions), so the numeric fields the format
    // names are range-checked below to match strptime's rejection of values
    // such as month 13.  The consumed count comes from tellg(), i.e. the get
    // position just past the parsed fields.
    size_t
    WindowsPlatform::strptime(const std::string& input,
                              const std::string& format,
                              struct tm& result) const
    {
        std::istringstream in(input);
        in >> std::get_time(&result, format.c_str());
        if (in.fail())
            return 0;

        // std::get_time parses numeric fields without range-checking them, so
        // "2026-13-40" would be accepted as month 13, day 40.  POSIX strptime
        // rejects an out-of-range field, so validate the fields the format
        // actually names (a field the format does not mention keeps the
        // caller's zero-initialized value and must not be checked).
        bool has_month = false;
        bool has_day = false;
        bool has_hour = false;
        bool has_minute = false;
        bool has_second = false;
        for (std::size_t i = 0; i < format.size(); ++i) {
            if (format[i] != '%')
                continue;
            std::size_t c = i + 1;
            // %E and %O are locale modifiers around the conversion character.
            if (c < format.size() && (format[c] == 'E' || format[c] == 'O'))
                ++c;
            if (c >= format.size())
                break;
            switch (format[c]) {
            case 'm': has_month = true; break;
            case 'd':
            case 'e': has_day = true; break;
            case 'H': has_hour = true; break;
            case 'M': has_minute = true; break;
            case 'S': has_second = true; break;
            default: break;
            }
            i = c;
        }
        // tm_mon is zero-based (0..11).  Seconds allow 60 for a leap second,
        // as POSIX strptime does.
        if ((has_month && (result.tm_mon < 0 || result.tm_mon > 11)) ||
            (has_day && (result.tm_mday < 1 || result.tm_mday > 31)) ||
            (has_hour && (result.tm_hour < 0 || result.tm_hour > 23)) ||
            (has_minute && (result.tm_min < 0 || result.tm_min > 59)) ||
            (has_second && (result.tm_sec < 0 || result.tm_sec > 60))) {
            return 0;
        }

        const std::streampos pos = in.tellg();
        if (pos == std::streampos(-1))
            return input.size();    // parse succeeded; assume the whole input was consumed
        return static_cast<size_t>(pos);
    }

    // The C runtime's _mkgmtime() and _gmtime64_s() only cover the range from
    // 1970-01-01 to 3000-12-31, so they reject QSO dates before the epoch
    // (which are valid signed timestamps in the library).  The conversions are
    // therefore done arithmetically on the proleptic Gregorian calendar, using
    // the days-from-civil / civil-from-days algorithms (Howard Hinnant, public
    // domain), which match timegm()/gmtime_r() over the whole 64-bit range.
    namespace
    {
        // Floor division for a positive divisor; C++ division truncates toward
        // zero, which would put pre-epoch instants in the wrong day or year.
        int64_t
        floor_div(int64_t value, int64_t divisor)
        {
            int64_t quotient = value / divisor;
            if (value % divisor != 0 && ((value < 0) != (divisor < 0)))
                --quotient;
            return quotient;
        }

        // Days since 1970-01-01 for a civil date (month 1..12, day 1..31).  The
        // year is unbounded within int64 so the caller can range-check it.
        int64_t
        days_from_civil(int64_t year, unsigned month, unsigned day)
        {
            year -= month <= 2 ? 1 : 0;
            const int64_t era = floor_div(year, 400);
            const unsigned year_of_era =
                static_cast<unsigned>(year - era * 400);            // [0, 399]
            // March is the first month of the algorithm's year, so January
            // and February belong to the previous cycle.
            const int month_index =
                static_cast<int>(month) + (month > 2 ? -3 : 9);     // [0, 11]
            const unsigned day_of_year =
                static_cast<unsigned>((153 * month_index + 2) / 5) + day - 1; // [0, 365]
            const unsigned day_of_era =
                year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
            return era * 146097 + static_cast<int64_t>(day_of_era) - 719468;
        }

        // The inverse of days_from_civil().
        void
        civil_from_days(int64_t days, int64_t& year, unsigned& month, unsigned& day)
        {
            days += 719468;
            const int64_t era = floor_div(days, 146097);
            const unsigned day_of_era =
                static_cast<unsigned>(days - era * 146097);         // [0, 146096]
            const unsigned year_of_era =
                (day_of_era - day_of_era / 1460 + day_of_era / 36524
                 - day_of_era / 146096) / 365;                       // [0, 399]
            year = static_cast<int64_t>(year_of_era) + era * 400;
            const unsigned day_of_year =
                day_of_era - (365 * year_of_era + year_of_era / 4
                              - year_of_era / 100);
            const unsigned month_index = (5 * day_of_year + 2) / 153; // [0, 11]
            day = day_of_year - (153 * month_index + 2) / 5 + 1;     // [1, 31]
            month = month_index + (month_index < 10 ? 3 : -9);       // [1, 12]
            year += month <= 2 ? 1 : 0;
        }
    } // namespace

    // Convert a broken-down UTC time to epoch seconds without consulting the
    // local timezone.  Out-of-range fields are normalized the way mktime() and
    // timegm() normalize them: a month outside 0..11 carries into the year,
    // and the hour/minute/second and day fields carry arithmetically.
    time_t
    WindowsPlatform::timegm(struct tm& tm) const
    {
        const int64_t total_months =
            (static_cast<int64_t>(tm.tm_year) + 1900) * 12 + tm.tm_mon;
        const int64_t year = floor_div(total_months, 12);
        const unsigned month =
            static_cast<unsigned>(total_months - year * 12) + 1;    // 1..12

        const int64_t days =
            days_from_civil(year, month, 1) + (static_cast<int64_t>(tm.tm_mday) - 1);
        const int64_t seconds =
            days * 86400
            + static_cast<int64_t>(tm.tm_hour) * 3600
            + static_cast<int64_t>(tm.tm_min) * 60
            + static_cast<int64_t>(tm.tm_sec);
        return static_cast<time_t>(seconds);
    }

    // Fill `result` with the broken-down UTC time for `timestamp`, including
    // tm_wday and tm_yday, as gmtime_r() does.  Returns false when the year
    // cannot be stored in the int tm_year field (the int64 extremes), leaving
    // `result` unspecified.
    bool
    WindowsPlatform::gmtime(int64_t timestamp, struct tm& result) const
    {
        const int64_t days = floor_div(timestamp, 86400);
        const int64_t seconds_of_day = timestamp - days * 86400;

        int64_t year = 0;
        unsigned month = 0;
        unsigned day = 0;
        civil_from_days(days, year, month, day);

        const int64_t year_of_1900 = year - 1900;
        if (year_of_1900 < std::numeric_limits<int>::min() ||
            year_of_1900 > std::numeric_limits<int>::max()) {
            return false;
        }

        result.tm_year = static_cast<int>(year_of_1900);
        result.tm_mon = static_cast<int>(month) - 1;
        result.tm_mday = static_cast<int>(day);
        result.tm_hour = static_cast<int>(seconds_of_day / 3600);
        result.tm_min = static_cast<int>((seconds_of_day % 3600) / 60);
        result.tm_sec = static_cast<int>(seconds_of_day % 60);
        // 1970-01-01 was a Thursday (day 4 of the week).
        result.tm_wday = static_cast<int>((days + 4) % 7);
        if (result.tm_wday < 0)
            result.tm_wday += 7;
        result.tm_yday =
            static_cast<int>(days - days_from_civil(year, 1, 1));
        result.tm_isdst = 0;
        return true;
    }

    namespace
    {
        // Owning pointer to the list getaddrinfo() allocated, released with
        // freeaddrinfo() when the guard goes out of scope.  The list has to be
        // freed on every path out of resolve_dns(), including one where its own
        // code throws (a std::bad_alloc from the push_back() that copies an
        // address out), so it is held by a guard rather than freed at the end
        // of the function, where a throw would skip it.  This is the same guard
        // the POSIX implementation uses.  The interface enumeration below needs
        // none: GetAdaptersAddresses() fills a buffer the caller owns, rather
        // than allocating a list for the caller to release.
        class ScopedAddrInfo
        {
        public:
            explicit ScopedAddrInfo(struct addrinfo* list) : list_(list) {}

            ~ScopedAddrInfo() { ::freeaddrinfo(list_); }

            ScopedAddrInfo(const ScopedAddrInfo&) = delete;
            ScopedAddrInfo& operator=(const ScopedAddrInfo&) = delete;

        private:
            struct addrinfo* list_;
        };

        // Every unicast IP address configured on the host's interfaces, as
        // text in the form accepted by boost::asio::ip::make_address.  Uses
        // GetAdaptersAddresses(), the Windows analog of getifaddrs().  Throws
        // std::runtime_error if the enumeration fails.
        std::vector<std::string>
        interface_addresses()
        {
            std::vector<std::string> addresses;

            const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                GAA_FLAG_SKIP_DNS_SERVER;
            ULONG size = 0;
            const ULONG needed =
                ::GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &size);
            if (needed == ERROR_NO_DATA)
                return addresses;           // no interfaces at all
            if (needed != ERROR_BUFFER_OVERFLOW) {
                throw std::runtime_error(
                    "WindowsPlatform::public_ip_addresses: GetAdaptersAddresses failed: error " +
                    std::to_string(static_cast<unsigned long>(needed)));
            }

            std::vector<unsigned char> buffer(size);
            const ULONG got = ::GetAdaptersAddresses(
                AF_UNSPEC, flags, nullptr,
                reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &size);
            if (got != ERROR_SUCCESS) {
                throw std::runtime_error(
                    "WindowsPlatform::public_ip_addresses: GetAdaptersAddresses failed: error " +
                    std::to_string(static_cast<unsigned long>(got)));
            }

            for (const IP_ADAPTER_ADDRESSES* adapter =
                     reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());
                 adapter != nullptr; adapter = adapter->Next) {
                for (const IP_ADAPTER_UNICAST_ADDRESS* unicast =
                         adapter->FirstUnicastAddress;
                     unicast != nullptr; unicast = unicast->Next) {
                    const SOCKADDR* sa = unicast->Address.lpSockaddr;
                    if (sa->sa_family == AF_INET) {
                        const auto* sin =
                            reinterpret_cast<const struct sockaddr_in*>(sa);
                        char buf[INET_ADDRSTRLEN];
                        if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr)
                            addresses.push_back(buf);
                    } else if (sa->sa_family == AF_INET6) {
                        const auto* sin6 =
                            reinterpret_cast<const struct sockaddr_in6*>(sa);
                        char buf[INET6_ADDRSTRLEN];
                        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr)
                            addresses.push_back(buf);
                    }
                }
            }
            return addresses;
        }
    }

    std::vector<std::string>
    WindowsPlatform::public_ip_addresses() const
    {
        return public_addresses_from(interface_addresses());
    }

    // The Winsock ::getaddrinfo(), unlike its POSIX twin, requires Winsock to
    // have been initialized first.  WSAStartup is reference-counted, so
    // calling it again is harmless; WSACleanup is deliberately never called
    // because the process may resolve again later and a cleanup concurrent
    // with another caller's socket use would be racy.  The rest mirrors the
    // POSIX implementation: AF_UNSPEC for both A and AAAA records, NULL
    // service so only the host is resolved, and SOCK_STREAM so the result is
    // one entry per address rather than one per (protocol, address) pair.
    std::vector<boost::asio::ip::address>
    WindowsPlatform::resolve_dns(const std::string& hostname) const
    {
        WSADATA data;
        const int startup = ::WSAStartup(MAKEWORD(2, 2), &data);
        if (startup != 0) {
            throw std::runtime_error(
                "WindowsPlatform::resolve_dns: WSAStartup failed: error " +
                std::to_string(static_cast<unsigned long>(startup)));
        }

        struct addrinfo hints;
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;        // A and AAAA records
        hints.ai_socktype = SOCK_STREAM;    // one entry per address

        struct addrinfo* list = nullptr;
        const int rc = ::getaddrinfo(hostname.c_str(), nullptr, &hints, &list);
        if (rc != 0) {
            throw std::runtime_error(
                "WindowsPlatform::resolve_dns: getaddrinfo(\"" + hostname +
                "\") failed: " + std::string(::gai_strerror(rc)));
        }
        const ScopedAddrInfo released(list);

        std::vector<boost::asio::ip::address> addresses;
        for (const struct addrinfo* ai = list; ai != nullptr; ai = ai->ai_next) {
            if (ai->ai_family == AF_INET) {
                const auto* sin =
                    reinterpret_cast<const struct sockaddr_in*>(ai->ai_addr);
                boost::asio::ip::address_v4::bytes_type bytes;
                std::memcpy(bytes.data(), &sin->sin_addr, bytes.size());
                addresses.push_back(boost::asio::ip::address_v4(bytes));
            } else if (ai->ai_family == AF_INET6) {
                const auto* sin6 =
                    reinterpret_cast<const struct sockaddr_in6*>(ai->ai_addr);
                boost::asio::ip::address_v6::bytes_type bytes;
                std::memcpy(bytes.data(), &sin6->sin6_addr, bytes.size());
                addresses.push_back(
                    boost::asio::ip::address_v6(bytes, sin6->sin6_scope_id));
            }
        }
        return addresses;
    }

    // Windows has no fork() or process-session concept, so a background
    // process is a fresh copy of the executable created with DETACHED_PROCESS
    // (no console, no inherited handles).  The DQVN_DAEMONIZED environment
    // variable distinguishes the detached child from the original process:
    // the parent sets it before spawning and the child inherits it, so on the
    // child's re-entry into the program this method is a no-op.  Otherwise the
    // current process spawns the detached child and then terminates itself,
    // because if it simply returned, both processes would run the daemon body.
    void
    WindowsPlatform::daemonize() const
    {
        // If the marker is "1", this process is the detached child the parent
        // spawned: continue as the daemon.
        char marker[16] = {0};
        const DWORD marker_len = ::GetEnvironmentVariableA(
            "DQVN_DAEMONIZED", marker, sizeof(marker));
        if (marker_len == 1 && std::string(marker) == "1")
            return;

        // Mark this environment so the detached child inherits the marker and
        // knows not to daemonize again.
        if (::SetEnvironmentVariableA("DQVN_DAEMONIZED", "1") == 0)
            throw std::runtime_error("WindowsPlatform::daemonize: SetEnvironmentVariableA failed: error " +
                                     std::to_string(static_cast<unsigned long>(::GetLastError())));

        // CreateProcess may write to the command line buffer it is given, so
        // the process's own command line must be copied before use.
        const std::string command_line(::GetCommandLineA());
        std::vector<char> mutable_command_line(command_line.begin(),
                                               command_line.end());
        mutable_command_line.push_back('\0');

        STARTUPINFOA si;
        ::ZeroMemory(&si, sizeof(si));
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi;
        ::ZeroMemory(&pi, sizeof(pi));
        const BOOL spawned = ::CreateProcessA(
            nullptr,                        // application name from the command line
            mutable_command_line.data(),
            nullptr,                        // default process security attributes
            nullptr,                        // default thread security attributes
            FALSE,                          // do not inherit handles
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            nullptr,                        // inherit this environment, incl. the marker
            nullptr,                        // inherit the current directory
            &si,
            &pi);
        if (!spawned) {
            const std::string err =
                std::to_string(static_cast<unsigned long>(::GetLastError()));
            // Undo the marker so a caller that retries starts from a clean
            // environment.
            (void)::SetEnvironmentVariableA("DQVN_DAEMONIZED", nullptr);
            throw std::runtime_error("WindowsPlatform::daemonize: CreateProcess failed: error " + err);
        }
        ::CloseHandle(pi.hThread);
        ::CloseHandle(pi.hProcess);

        // The original process has done its job: terminate it so only the
        // detached child keeps running.  This never returns.
        ::ExitProcess(0);
    }

    // Windows has no equivalent of SIGUSR1, and no cross-process SIGTERM,
    // SIGHUP, or SIGUSR2.  The C runtime's signal() supports only SIGINT,
    // SIGILL, SIGFPE, SIGSEGV, SIGTERM, and SIGABRT (plus the console-related
    // SIGBREAK), and none of those can be raised by another process as a
    // user-defined notification.  Boost.Asio's signal_set is built on that
    // same signal() on Windows, so it cannot watch them either.
    //
    // Each trigger is therefore a named kernel event (WindowsNamedEvent): an
    // auto-reset event named "Local\dqvn-node-<trigger>-<pid>", with a DACL
    // that admits only the current user.  The trigger identifier gives each
    // kind its own event object, so the diagnostic dump and future triggers
    // (clean shutdown, configuration reload, ...) can all be installed in one
    // process at the same time; the process id separates daemons, or a daemon
    // and a test run, on one host.  The Local\ namespace is per logon session,
    // which is where an interactive operator runs the node.  A caller raises
    // the event named by trigger_event_name(), the way `kill -USR1 <pid>` (or
    // SIGTERM, and so on) names the process and signal on POSIX.
    //
    // The event's waiter calls back on its own thread, so the trigger posts
    // the caller's handler to the io_context: the handler runs on an io
    // thread exactly as the POSIX implementation delivers it.  This works for
    // the daemonized node too: daemonize() relaunches the process with
    // DETACHED_PROCESS, which removes the console but leaves named kernel
    // objects unaffected.  Console control events are not an option for the
    // same reason: GenerateConsoleCtrlEvent() cannot reach a process with no
    // console.
    namespace
    {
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

        // Windows implementation of a named trigger: a named event watched by
        // WindowsNamedEvent, whose waiter thread posts the caller's handler to
        // the io_context.  The destructor deregisters the event, which stops
        // and joins the waiter thread before handler_ is destroyed, so no
        // callback can still be using it.  A handler already posted to the
        // io_context belongs to the caller and may run later, as on POSIX.
        //
        // One instance backs each installed trigger, and the caller supplies
        // the event name, so several triggers (diagnostic dump, clean
        // shutdown, and future ones) coexist in one process.
        class WindowsNamedTrigger : public TriggerHandle
        {
        public:
            WindowsNamedTrigger(boost::asio::io_context& io,
                                std::string event_name,
                                std::function<void()> handler)
                : events_(WindowsNamedEvent::Scope::Local)
                , event_name_(std::move(event_name))
                , io_(io)
                , handler_(std::move(handler))
            {
                try {
                    events_.register_event(
                        event_name_,
                        std::bind(&WindowsNamedTrigger::deliver, this));
                    // Diagnostic: the waiter thread was created at this point; a
                    // missing or late delivery can be timed from here.  Debug
                    // level, so a normal run stays quiet.
                    Log::debug() << "WindowsNamedTrigger installed t="
                                 << diag_ms() << "ms event=\"" << event_name_
                                 << "\" caller thread=" << std::this_thread::get_id();
                } catch (const std::exception& ex) {
                    throw std::runtime_error(
                        "WindowsPlatform::install_named_trigger: cannot register event \"" +
                        event_name_ + "\": " + ex.what());
                }
            }

            ~WindowsNamedTrigger() override
            {
                // Join the waiter thread now, before handler_ is destroyed.
                // The WindowsNamedEvent destructor would deregister too, but
                // only later in the destruction sequence.
                (void)events_.deregister_event(event_name_);
            }

        private:
            // Runs on the WindowsNamedEvent waiter thread; hands the work to
            // the io_context so the handler runs on an io thread.
            void deliver()
            {
                // Diagnostic: when the callback ran, on which thread, and
                // whether the io_context the handler is posted to is stopped.
                // Debug level, so a normal run stays quiet.
                Log::debug() << "WindowsNamedTrigger deliver t=" << diag_ms()
                             << "ms io.stopped=" << (io_.stopped() ? "true" : "false")
                             << " thread=" << std::this_thread::get_id();
                boost::asio::post(io_, handler_);
            }

            WindowsNamedEvent events_;
            std::string event_name_;
            boost::asio::io_context& io_;
            std::function<void()> handler_;
        };

        // The reason a Windows shutdown names to its handler.  Windows has no
        // signal to name, so the event is named instead; the string lands in
        // the caller's log line and in the reason it gives peers in its
        // goodbye, the places its POSIX counterpart puts "SIGTERM".
        constexpr const char* kCleanShutdownReason = "shutdown event";

        // Adapts a shutdown handler, which takes the reason the shutdown was
        // requested, to the no-argument callable a named trigger posts.  The
        // reason is a property of the trigger kind rather than of the delivery,
        // so it is fixed here.  The handler and the reason are held by value:
        // the callable is copied into the io_context when the event is raised,
        // and that copy may run after the trigger handle it came from is
        // destroyed, so it must not refer back to the trigger.
        class ReasonedHandler
        {
        public:
            ReasonedHandler(std::function<void(const std::string&)> handler,
                            std::string reason)
                : handler_(std::move(handler))
                , reason_(std::move(reason))
            {
            }

            void operator()() const { handler_(reason_); }

        private:
            std::function<void(const std::string&)> handler_;
            std::string reason_;
        };
        // The exit code force_terminate() passes to TerminateProcess.  Windows
        // records whatever code it is given, so the implementation chooses one;
        // 137 is the status a POSIX shell reports for a process killed by
        // SIGKILL (128 + 9), which makes a force-terminated daemon look the
        // same to a caller on either platform.  The support library passes the
        // same value for its own hard kill.
        constexpr UINT kForceTerminateExitCode = 137;

        // Reject a pid argument that cannot name the one process a caller
        // means, before it reaches a system call.  The upper bound is a DWORD
        // for the same reason the POSIX side uses pid_t: it is the range
        // OpenProcess() accepts, and a pid outside it cannot name a process.
        void
        check_pid_argument(int64_t target_pid, const char* caller)
        {
            if (target_pid <= 0 ||
                target_pid > static_cast<int64_t>(std::numeric_limits<DWORD>::max())) {
                throw std::invalid_argument(
                    std::string(caller) + ": " + std::to_string(target_pid) +
                    " is not a pid (it must be positive and fit a DWORD)");
            }
        }

        // Open `pid` with the access `desired_access` asks for, reporting the
        // two outcomes both process control methods document the same way: a
        // null handle when no process has that pid (OpenProcess reports that as
        // an invalid parameter, the Windows analog of ESRCH), and an exception
        // for anything else (a process belonging to another user, most often an
        // access denial).
        HANDLE
        open_process(int64_t target_pid, DWORD desired_access, const char* caller)
        {
            HANDLE process = ::OpenProcess(desired_access, FALSE,
                                           static_cast<DWORD>(target_pid));
            if (process != nullptr)
                return process;
            const DWORD error = ::GetLastError();
            if (error == ERROR_INVALID_PARAMETER)
                return nullptr;
            throw std::runtime_error(
                std::string(caller) + ": OpenProcess(" + std::to_string(target_pid) +
                ") failed: error " +
                std::to_string(static_cast<unsigned long>(error)));
        }
    } // namespace

    // The trigger identifier is part of the name, so two trigger kinds never
    // share an event object.  The pid keeps separate daemons (or a daemon and
    // a test run) on one host apart.  The name is derived from data the
    // raising side already has, so it can construct the name without talking
    // to the daemon first.
    std::string
    WindowsPlatform::trigger_event_name(const std::string& trigger,
                                        int64_t pid)
    {
        if (trigger.empty()) {
            throw std::invalid_argument(
                "WindowsPlatform::trigger_event_name: empty trigger name");
        }
        if (trigger.find('\\') != std::string::npos ||
            trigger.find('/') != std::string::npos) {
            throw std::invalid_argument(
                "WindowsPlatform::trigger_event_name: trigger \"" + trigger +
                "\" must not contain a path separator");
        }
        return "dqvn-node-" + trigger + "-" + std::to_string(pid);
    }

    std::unique_ptr<TriggerHandle>
    WindowsPlatform::install_named_trigger(const std::string& trigger,
                                           boost::asio::io_context& io,
                                           std::function<void()> handler) const
    {
        if (!handler) {
            throw std::invalid_argument(
                "WindowsPlatform::install_named_trigger: empty handler");
        }
        return std::unique_ptr<TriggerHandle>(
            new WindowsNamedTrigger(io, trigger_event_name(trigger, pid()),
                                    std::move(handler)));
    }

    std::unique_ptr<TriggerHandle>
    WindowsPlatform::install_diagnostic_trigger(boost::asio::io_context& io,
                                                std::function<void()> handler) const
    {
        return install_named_trigger(kTriggerDiagnosticDump, io, std::move(handler));
    }

    std::unique_ptr<TriggerHandle>
    WindowsPlatform::install_shutdown_trigger(
        boost::asio::io_context& io,
        std::function<void(const std::string& reason)> handler) const
    {
        // The emptiness check is repeated here because the adapter below always
        // yields a non-empty callable, which would hide an empty handler from
        // the check in install_named_trigger().
        if (!handler) {
            throw std::invalid_argument(
                "WindowsPlatform::install_shutdown_trigger: empty handler");
        }
        return install_named_trigger(
            kTriggerCleanShutdown, io,
            ReasonedHandler(std::move(handler), kCleanShutdownReason));
    }

    bool
    WindowsPlatform::request_diagnostic_dump(int64_t target_pid) const
    {
        // The dump is a named event on Windows, so the request is a raise of
        // the same event the target registered from
        // install_diagnostic_trigger().  Unlike SIGUSR1 on POSIX, a raise has no
        // default action: a target that never installed the trigger is
        // unaffected by the request, which reports false because nothing was
        // listening.
        return raise_named_trigger(kTriggerDiagnosticDump, target_pid,
                                   "WindowsPlatform::request_diagnostic_dump");
    }

    bool
    WindowsPlatform::request_shutdown(int64_t target_pid) const
    {
        return raise_named_trigger(kTriggerCleanShutdown, target_pid,
                                   "WindowsPlatform::request_shutdown");
    }

    bool
    WindowsPlatform::raise_named_trigger(const char* trigger, int64_t target_pid,
                                         const char* caller) const
    {
        check_pid_argument(target_pid, caller);
        // The target registered the event for its own pid, so the pid in the
        // name is what selects it; a pid that registered nothing reports false,
        // the same as a POSIX kill() that finds no process.  A failure to open
        // or signal an event that does exist (another user's daemon)
        // propagates from raise_event() as std::runtime_error.
        WindowsNamedEvent raiser(WindowsNamedEvent::Scope::Local);
        return raiser.raise_event(trigger_event_name(trigger, target_pid));
    }

    bool
    WindowsPlatform::force_terminate(int64_t target_pid) const
    {
        // TerminateProcess cannot be refused by the target, so a process that
        // has wedged its event loop -- or one that never installed a shutdown
        // trigger at all -- still goes away.  PROCESS_TERMINATE is the only
        // access needed: the interface reports delivery, not the target having
        // finished exiting, so nothing here waits on the process.
        const char* const caller = "WindowsPlatform::force_terminate";
        check_pid_argument(target_pid, caller);

        HANDLE process = open_process(target_pid, PROCESS_TERMINATE, caller);
        if (process == nullptr)
            return false;   // no process with that pid

        const BOOL terminated =
            ::TerminateProcess(process, kForceTerminateExitCode);
        const DWORD error = terminated ? 0 : ::GetLastError();
        ::CloseHandle(process);
        if (!terminated) {
            throw std::runtime_error(
                std::string(caller) + ": TerminateProcess(" +
                std::to_string(target_pid) + ") failed: error " +
                std::to_string(static_cast<unsigned long>(error)));
        }
        return true;
    }

    namespace
    {
        // The largest request line the control channel accepts.  The commands
        // and their arguments are far smaller; the bound exists so a peer that
        // never sends a newline cannot grow the server's buffer without limit.
        constexpr std::size_t kMaxControlRequest = 1024 * 1024;

        // The pipe instance's buffers.  A command and its reply are small.
        constexpr DWORD kControlPipeBufferBytes = 64 * 1024;

        using ControlStream = boost::asio::windows::stream_handle;

        void
        close_quietly(ControlStream& stream)
        {
            boost::system::error_code ignored;
            stream.close(ignored);
        }

        // The security descriptor for a control pipe: one access-allowed entry
        // for the current user, with the DACL marked protected so no inherited
        // entry widens it.  This is the Windows equivalent of a 0600 socket.
        class PipeSecurity
        {
        public:
            PipeSecurity()
                : sid_(current_user_sid())
            {
                EXPLICIT_ACCESS_A access {};
                allow_sid(access, sid_.data(), GENERIC_ALL);
                if (::SetEntriesInAclA(1, &access, nullptr, &acl_) != ERROR_SUCCESS) {
                    throw std::runtime_error(
                        "WindowsPlatform::install_control_channel: SetEntriesInAclA "
                        "failed: error "
                        + std::to_string(static_cast<unsigned long>(::GetLastError())));
                }
                if (!::InitializeSecurityDescriptor(
                        &descriptor_, SECURITY_DESCRIPTOR_REVISION)
                    || !::SetSecurityDescriptorDacl(&descriptor_, TRUE, acl_, FALSE)
                    || !::SetSecurityDescriptorControl(&descriptor_, SE_DACL_PROTECTED,
                                                       SE_DACL_PROTECTED)) {
                    const DWORD error = ::GetLastError();
                    ::LocalFree(acl_);
                    acl_ = nullptr;
                    throw std::runtime_error(
                        "WindowsPlatform::install_control_channel: cannot build a "
                        "security descriptor: error "
                        + std::to_string(static_cast<unsigned long>(error)));
                }

                attributes_.nLength = sizeof(attributes_);
                attributes_.lpSecurityDescriptor = &descriptor_;
                attributes_.bInheritHandle = FALSE;
            }

            ~PipeSecurity()
            {
                if (acl_ != nullptr)
                    ::LocalFree(acl_);
            }

            PipeSecurity(const PipeSecurity&) = delete;
            PipeSecurity& operator=(const PipeSecurity&) = delete;

            SECURITY_ATTRIBUTES* attributes()
            {
                return &attributes_;
            }

        private:
            std::vector<BYTE> sid_;
            PACL acl_ = nullptr;
            SECURITY_DESCRIPTOR descriptor_ {};
            SECURITY_ATTRIBUTES attributes_ {};
        };

        // One installed Windows control channel.  The platform handle and every
        // asynchronous completion hold a shared_ptr to it, so a completion that
        // arrives after the handle is destroyed finds a live object and sees
        // stopped().  The handler runs on a thread running the io_context,
        // which is why the pipe handle is assigned to an Asio stream_handle:
        // that registers it with the io_context's completion port, which
        // ConnectNamedPipe's overlapped completion needs.
        //
        // One pipe instance exists at a time.  A second client's CreateFile
        // waits in the OS for an instance, so control commands are queued
        // rather than served concurrently, and each connection is one request.
        class WindowsControlChannel
            : public std::enable_shared_from_this<WindowsControlChannel>
        {
        public:
            WindowsControlChannel(
                boost::asio::io_context& io,
                std::string name,
                std::function<std::string(const std::string& request)> handler)
                : io_(io)
                , name_(std::move(name))
                , handler_(std::move(handler))
            {
            }

            ~WindowsControlChannel()
            {
                stop();
            }

            WindowsControlChannel(const WindowsControlChannel&) = delete;
            WindowsControlChannel& operator=(const WindowsControlChannel&) = delete;

            void start()
            {
                create_pipe();
                accept();
                // The channel is ready here, and this is the one record of it:
                // every later pipe instance is a per-connection detail, which
                // create_pipe() reports as it makes it.
                Log::debug() << "control channel: accepting connections on " << name_;
            }

            // Close the waiting instance.  A connected pipe is owned by the
            // completion that is serving it and is closed when that completes;
            // a stopped channel makes every completion close its connection.
            void stop()
            {
                if (stopped_)
                    return;
                stopped_ = true;
                if (pending_) {
                    close_quietly(*pending_);
                    pending_.reset();
                }
                Log::debug() << "control channel: closed the named pipe " << name_;
            }

        private:
            // Create the pipe instance and register it with the io_context.
            // PIPE_TYPE_BYTE is the byte stream the line protocol needs;
            // PIPE_WAIT makes a second client wait for the instance rather
            // than fail.  FILE_FLAG_FIRST_PIPE_INSTANCE on the first creation
            // makes a name already owned by another process fail loudly
            // instead of being joined.
            //
            // The two records here are the debug half of installation, which is
            // the POSIX implementation's "binding" and "mode 0600" pair: the
            // pipe namespace is the kernel's, so there is nothing on disk for
            // the operator to be told about at info -- no stale endpoint
            // survives a crash, and the name is a hash of the store root rather
            // than a path that could be too deep for the platform.
            void create_pipe()
            {
                PipeSecurity security;

                DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
                if (first_instance_)
                    open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;

                Log::debug() << "control channel: creating the named pipe " << name_;
                const HANDLE pipe = ::CreateNamedPipeA(
                    name_.c_str(), open_mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT
                        | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    kControlPipeBufferBytes, kControlPipeBufferBytes, 0,
                    security.attributes());
                if (pipe == INVALID_HANDLE_VALUE) {
                    throw win32_error(
                        "WindowsPlatform::install_control_channel: CreateNamedPipeA",
                        name_, ::GetLastError());
                }

                boost::system::error_code ec;
                auto stream = std::make_shared<ControlStream>(io_);
                stream->assign(pipe, ec);
                if (ec) {
                    (void)::CloseHandle(pipe);
                    throw std::runtime_error(
                        "WindowsPlatform::install_control_channel: cannot assign "
                        + name_ + ": " + ec.message());
                }
                // The permission is stated once, for the channel, rather than
                // with each instance: every instance carries the same
                // descriptor for the current user alone, so repeating it per
                // connection would say nothing new.
                if (first_instance_) {
                    Log::debug() << "control channel: named pipe " << name_
                                 << " admits the current user only";
                }

                first_instance_ = false;
                pending_ = std::move(stream);
            }

            // Start waiting for a client.  ConnectNamedPipe reports a client
            // that connected between CreateNamedPipe and this call as
            // ERROR_PIPE_CONNECTED, and one that connected and left as
            // ERROR_NO_DATA; both mean "go ahead and read".  Any other
            // result is passed to on_connected as an error, and the channel
            // re-arms there.
            void accept()
            {
                if (stopped_)
                    return;

                auto self = shared_from_this();
                auto stream = pending_;
                if (!stream)
                    return;
                boost::asio::windows::overlapped_ptr overlapped(
                    io_, [self, stream](const boost::system::error_code& ec,
                                        std::size_t) {
                        self->on_connected(stream, ec);
                    });

                const BOOL connected =
                    ::ConnectNamedPipe(stream->native_handle(), overlapped.get());
                const DWORD error = connected ? ERROR_SUCCESS : ::GetLastError();
                if (!connected && error == ERROR_IO_PENDING) {
                    overlapped.release();   // the completion port delivers it
                    return;
                }
                if (!connected && error != ERROR_PIPE_CONNECTED
                    && error != ERROR_NO_DATA) {
                    overlapped.complete(
                        boost::system::error_code(
                            static_cast<int>(error),
                            boost::system::system_category()),
                        0);
                    return;
                }
                overlapped.complete(boost::system::error_code(), 0);
            }

            void on_connected(const std::shared_ptr<ControlStream>& stream,
                              const boost::system::error_code& ec)
            {
                if (pending_ == stream)
                    pending_.reset();
                if (stopped_) {
                    close_quietly(*stream);
                    restart();
                    return;
                }
                if (ec) {
                    // Like the POSIX accept failure: the channel re-arms, so a
                    // persistent error (a name another process owns, an
                    // unreachable resource) repeats the record until it clears
                    // rather than failing silently.
                    Log::warn() << "control channel: accept on " << name_
                                << " failed: " << ec.message();
                    close_quietly(*stream);
                    restart();
                    return;
                }
                Log::debug() << "control channel: accepted a connection on " << name_;
                serve(stream);
            }

            // Read one request line, run the handler, write the response, and
            // start waiting for the next client.
            void serve(const std::shared_ptr<ControlStream>& stream)
            {
                auto self = shared_from_this();
                auto request = std::make_shared<std::string>();
                boost::asio::async_read_until(
                    *stream,
                    boost::asio::dynamic_buffer(*request, kMaxControlRequest),
                    '\n',
                    [self, stream, request](const boost::system::error_code& ec,
                                            std::size_t) {
                        if (self->stopped_) {
                            self->finished(stream);
                            return;
                        }
                        if (ec) {
                            // A client that closes first is routine, a read
                            // error is not, and a request past the size bound
                            // is refused.  None of them gets a response.  The
                            // closed-pipe codes are the Windows spelling of the
                            // end of file the POSIX half sees: Asio maps
                            // ERROR_HANDLE_EOF to its portable eof, and the
                            // other two are recognised by value, as the client
                            // half below already does.
                            const bool peer_closed =
                                ec == boost::asio::error::eof
                                || (ec.category() == boost::system::system_category()
                                    && (ec.value() == static_cast<int>(ERROR_HANDLE_EOF)
                                        || ec.value() == static_cast<int>(ERROR_BROKEN_PIPE)
                                        || ec.value() == static_cast<int>(ERROR_PIPE_NOT_CONNECTED)));
                            if (ec == boost::asio::error::not_found) {
                                Log::warn() << "control channel: refused a request "
                                               "larger than "
                                            << kMaxControlRequest << " bytes";
                            } else if (peer_closed) {
                                Log::debug() << "control channel: client closed "
                                                "without completing a request";
                            } else {
                                Log::warn() << "control channel: reading a request "
                                               "failed: " << ec.message();
                            }
                            self->finished(stream);
                            return;
                        }

                        std::string line = *request;
                        const std::size_t newline = line.find('\n');
                        if (newline != std::string::npos)
                            line.erase(newline);

                        // Both halves of the exchange, in the order a reader
                        // follows them.  The line is the caller's own text on a
                        // pipe that admits the current user alone, and Log
                        // renders it as printable ASCII and bounds the record,
                        // so a malformed or oversized request cannot forge a
                        // log entry.
                        Log::debug() << "control channel: request: " << line;

                        // An exception escaping a completion handler would
                        // propagate out of io_context::run() and end the node;
                        // a failed command closes its connection instead.
                        std::string response;
                        try {
                            response = self->handler_(line);
                        } catch (const std::exception& e) {
                            Log::warn() << "control channel: the handler failed; "
                                           "closing without a response: "
                                        << e.what();
                            self->finished(stream);
                            return;
                        } catch (...) {
                            Log::warn() << "control channel: the handler failed "
                                           "(unknown exception type); closing "
                                           "without a response";
                            self->finished(stream);
                            return;
                        }

                        Log::debug() << "control channel: response: " << response;
                        response.push_back('\n');
                        auto out =
                            std::make_shared<std::string>(std::move(response));
                        boost::asio::async_write(
                            *stream, boost::asio::buffer(*out),
                            [self, stream, out](const boost::system::error_code& ec,
                                                std::size_t) {
                                if (ec) {
                                    // A client that gave up (its own deadline
                                    // closed the pipe) is the usual reason; the
                                    // reply simply had nowhere to go.
                                    Log::debug() << "control channel: writing a "
                                                    "response failed: "
                                                 << ec.message();
                                }
                                self->finished(stream);
                            });
                    });
            }

            // Start the next instance before closing this connection, so a
            // client waiting in WaitNamedPipe never sees the endpoint vanish
            // between two commands.
            void finished(const std::shared_ptr<ControlStream>& stream)
            {
                restart();
                close_quietly(*stream);
            }

            // A failure here leaves the channel unable to accept, and a
            // completion has no way to report it; the channel stops instead of
            // leaving a half-installed endpoint.  The operator sees the failure
            // as connection refused on the next request, and this record is
            // what says why.
            void restart()
            {
                if (stopped_)
                    return;
                try {
                    create_pipe();
                    accept();
                } catch (const std::exception& e) {
                    Log::warn() << "control channel: cannot re-create the named "
                                   "pipe " << name_ << "; the channel is "
                                   "stopping: " << e.what();
                    stop();
                }
            }

            boost::asio::io_context& io_;
            std::string name_;
            std::function<std::string(const std::string& request)> handler_;
            std::shared_ptr<ControlStream> pending_;
            bool first_instance_ = true;
            bool stopped_ = false;
        };

        class WindowsControlHandle : public ControlChannelHandle
        {
        public:
            explicit WindowsControlHandle(
                std::shared_ptr<WindowsControlChannel> channel)
                : channel_(std::move(channel))
            {
            }

            ~WindowsControlHandle() override
            {
                channel_->stop();
            }

            WindowsControlHandle(const WindowsControlHandle&) = delete;
            WindowsControlHandle& operator=(const WindowsControlHandle&) = delete;

        private:
            std::shared_ptr<WindowsControlChannel> channel_;
        };

        // Close a Win32 handle when it goes out of scope.  INVALID_HANDLE_VALUE
        // and NULL are both "not a handle".
        class ScopedHandle
        {
        public:
            explicit ScopedHandle(HANDLE handle) : handle_(handle) {}

            ~ScopedHandle()
            {
                if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE)
                    (void)::CloseHandle(handle_);
            }

            ScopedHandle(const ScopedHandle&) = delete;
            ScopedHandle& operator=(const ScopedHandle&) = delete;

            HANDLE get() const
            {
                return handle_;
            }

            HANDLE release()
            {
                const HANDLE handle = handle_;
                handle_ = nullptr;
                return handle;
            }

        private:
            HANDLE handle_;
        };

        // Milliseconds left until `deadline`, clamped to the DWORD a Win32
        // wait takes.  Zero means the deadline has passed.
        DWORD
        remaining_ms(std::chrono::steady_clock::time_point deadline)
        {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline)
                return 0;
            const auto remaining =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
            if (remaining.count() > std::numeric_limits<DWORD>::max())
                return std::numeric_limits<DWORD>::max();
            return static_cast<DWORD>(remaining.count());
        }

        // Issue one overlapped read or write on a control pipe and wait for it
        // until `deadline`.  Returns the transferred byte count, 0 at end of
        // file on a read, and throws std::runtime_error on a failure or a
        // timeout.  The pipe handle must have been opened FILE_FLAG_OVERLAPPED.
        DWORD
        pipe_io(HANDLE pipe, void* buffer, DWORD length, bool writing,
                HANDLE event,
                std::chrono::steady_clock::time_point deadline,
                const std::string& name)
        {
            OVERLAPPED overlapped {};
            overlapped.hEvent = event;

            DWORD transferred = 0;
            const BOOL started =
                writing ? ::WriteFile(pipe, buffer, length, &transferred, &overlapped)
                        : ::ReadFile(pipe, buffer, length, &transferred, &overlapped);
            if (started)
                return transferred;

            DWORD error = ::GetLastError();
            if (error != ERROR_IO_PENDING) {
                if (!writing
                    && (error == ERROR_HANDLE_EOF || error == ERROR_BROKEN_PIPE
                        || error == ERROR_PIPE_NOT_CONNECTED)) {
                    return 0;
                }
                throw win32_error(
                    writing ? "WindowsPlatform::request_control: WriteFile"
                            : "WindowsPlatform::request_control: ReadFile",
                    name, error);
            }

            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                ::CancelIoEx(pipe, &overlapped);
                (void)::GetOverlappedResult(pipe, &overlapped, &transferred, TRUE);
                Log::debug() << "control channel: no response from " << name
                             << " before the timeout";
                throw std::runtime_error(
                    "WindowsPlatform::request_control: no response from " + name
                    + " before the timeout");
            }
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - now);
            const DWORD wait = ::WaitForSingleObject(
                event, static_cast<DWORD>(remaining.count()));
            if (wait != WAIT_OBJECT_0) {
                ::CancelIoEx(pipe, &overlapped);
                (void)::GetOverlappedResult(pipe, &overlapped, &transferred, TRUE);
                if (wait == WAIT_TIMEOUT) {
                    Log::debug() << "control channel: no response from " << name
                                 << " before the timeout";
                    throw std::runtime_error(
                        "WindowsPlatform::request_control: no response from " + name
                        + " before the timeout");
                }
                throw win32_error(
                    "WindowsPlatform::request_control: WaitForSingleObject",
                    name, ::GetLastError());
            }

            if (!::GetOverlappedResult(pipe, &overlapped, &transferred, FALSE)) {
                error = ::GetLastError();
                if (!writing
                    && (error == ERROR_HANDLE_EOF || error == ERROR_BROKEN_PIPE
                        || error == ERROR_PIPE_NOT_CONNECTED)) {
                    return 0;
                }
                throw win32_error(
                    writing ? "WindowsPlatform::request_control: WriteFile"
                            : "WindowsPlatform::request_control: ReadFile",
                    name, error);
            }
            return transferred;
        }
    }

    std::string
    WindowsPlatform::control_channel_name(const std::string& root) const
    {
        // The endpoint is a named pipe, so unlike the POSIX socket file it is
        // not named by the root path.  Deriving the name from the canonical
        // root is what lets request_control(root, ...) find it: the node's pid
        // is not known to the client.  A relative root canonicalizes against
        // the current directory, which is why callers pass an absolute store
        // root.
        std::error_code ec;
        std::filesystem::path canonical =
            std::filesystem::weakly_canonical(root, ec);
        if (ec) {
            ec.clear();
            canonical = std::filesystem::absolute(root, ec);
        }
        const std::string key = ec ? root : canonical.string();

        // Windows path comparison is case-insensitive, so fold ASCII case
        // before hashing and the node and client agree whatever case either
        // was given.
        std::string folded(key);
        for (char& c : folded) {
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c - 'A' + 'a');
        }

        // Two FNV-1a 64-bit passes with different offset bases form a 128-bit
        // identifier.  This is a name only, not a security boundary: the
        // pipe's access control list is what limits access, and a collision
        // between two roots makes the second node fail to create its endpoint
        // rather than share one.
        uint64_t first = 0xcbf29ce484222325ULL;
        uint64_t second = 0x84222325cbf29ce4ULL ^ 0x9e3779b97f4a7c15ULL;
        for (const char c : folded) {
            const uint64_t byte = static_cast<unsigned char>(c);
            first = (first ^ byte) * 0x100000001b3ULL;
            second = (second ^ byte) * 0x100000001b3ULL;
        }

        char hex[33];
        std::snprintf(hex, sizeof(hex), "%016llx%016llx",
                      static_cast<unsigned long long>(first),
                      static_cast<unsigned long long>(second));
        return std::string("\\\\.\\pipe\\dqvn-node-") + hex;
    }

    std::unique_ptr<ControlChannelHandle>
    WindowsPlatform::install_control_channel(
        boost::asio::io_context& io,
        const std::string& root,
        std::function<std::string(const std::string& request)> handler) const
    {
        if (!handler) {
            throw std::invalid_argument(
                "WindowsPlatform::install_control_channel: empty handler");
        }
        if (root.empty()) {
            throw std::runtime_error(
                "WindowsPlatform::install_control_channel: empty root");
        }

        // The endpoint is a pipe, so nothing is stored in the root here, but
        // creating it first keeps the canonical path the name derives from
        // stable between the node and a later client.
        Log::debug() << "control channel: installing for store root " << root;
        create_directories(root);

        auto channel = std::make_shared<WindowsControlChannel>(
            io, control_channel_name(root), std::move(handler));
        channel->start();
        return std::unique_ptr<ControlChannelHandle>(
            new WindowsControlHandle(std::move(channel)));
    }

    std::string
    WindowsPlatform::request_control(const std::string& root,
                                     const std::string& request,
                                     int timeout_ms) const
    {
        if (timeout_ms <= 0) {
            throw std::invalid_argument(
                "WindowsPlatform::request_control: timeout must be positive");
        }

        const std::string name = control_channel_name(root);
        const auto deadline = std::chrono::steady_clock::now()
                              + std::chrono::milliseconds(timeout_ms);

        // The client half is logged at debug for the same reason the server
        // half is: the records are the transport detail of one command, and a
        // caller that fails reports the failure itself -- an exception, or its
        // own line on stderr -- so a second record at warn would say the same
        // thing twice.
        Log::debug() << "control channel: connecting to " << name
                     << " for store root " << root;

        // WaitNamedPipe waits while the node is serving an earlier command, and
        // CreateFile then takes the free instance.  A second client can win
        // the instance between the two calls, which reports ERROR_PIPE_BUSY;
        // the loop retries that until the deadline.  No instance at all means
        // no node is listening, which is reported like a connection refusal on
        // POSIX.
        HANDLE pipe = INVALID_HANDLE_VALUE;
        for (;;) {
            const DWORD wait_ms = remaining_ms(deadline);
            if (!::WaitNamedPipeA(name.c_str(), wait_ms)) {
                const DWORD error = ::GetLastError();
                if (error == ERROR_FILE_NOT_FOUND) {
                    throw std::runtime_error(
                        "WindowsPlatform::request_control: no control channel "
                        "for " + root + " (" + name + ")");
                }
                if (error == ERROR_SEM_TIMEOUT || error == ERROR_PIPE_BUSY) {
                    if (remaining_ms(deadline) == 0) {
                        throw std::runtime_error(
                            "WindowsPlatform::request_control: " + name
                            + " did not accept a request within "
                            + std::to_string(timeout_ms) + " ms");
                    }
                    continue;
                }
                throw win32_error(
                    "WindowsPlatform::request_control: WaitNamedPipeA",
                    name, error);
            }

            pipe = ::CreateFileA(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                                 nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED,
                                 nullptr);
            if (pipe != INVALID_HANDLE_VALUE)
                break;

            const DWORD error = ::GetLastError();
            if (error == ERROR_PIPE_BUSY) {
                if (remaining_ms(deadline) == 0) {
                    throw std::runtime_error(
                        "WindowsPlatform::request_control: " + name
                        + " did not accept a request within "
                        + std::to_string(timeout_ms) + " ms");
                }
                continue;
            }
            throw win32_error(
                "WindowsPlatform::request_control: CreateFileA", name, error);
        }
        const ScopedHandle pipe_guard(pipe);

        const ScopedHandle event(::CreateEventA(nullptr, FALSE, FALSE, nullptr));
        if (event.get() == nullptr) {
            throw win32_error(
                "WindowsPlatform::request_control: CreateEventA", name,
                ::GetLastError());
        }

        // Send the request line.
        const std::string line = request + "\n";
        Log::debug() << "control channel: sending: " << request;
        std::size_t sent = 0;
        while (sent < line.size()) {
            const std::size_t chunk =
                std::min<std::size_t>(line.size() - sent, 1u << 20);
            const DWORD written = pipe_io(pipe_guard.get(), const_cast<char*>(line.data() + sent),
                                          static_cast<DWORD>(chunk), true,
                                          event.get(), deadline, name);
            if (written == 0) {
                throw std::runtime_error(
                    "WindowsPlatform::request_control: " + name
                    + " stopped accepting the request");
            }
            sent += written;
        }

        // Read one response line, up to the same size bound the server uses.
        std::string response;
        char buffer[4096];
        for (;;) {
            const DWORD read = pipe_io(pipe_guard.get(), buffer,
                                       static_cast<DWORD>(sizeof(buffer)), false,
                                       event.get(), deadline, name);
            if (read == 0)
                break;
            response.append(buffer, read);
            if (response.find('\n') != std::string::npos)
                break;
            if (response.size() > kMaxControlRequest) {
                throw std::runtime_error(
                    "WindowsPlatform::request_control: response from " + name
                    + " exceeds the size limit");
            }
        }

        const std::size_t newline = response.find('\n');
        if (newline == std::string::npos) {
            throw std::runtime_error(
                "WindowsPlatform::request_control: " + name
                + " closed without a complete response");
        }
        const std::string reply = response.substr(0, newline);
        Log::debug() << "control channel: received: " << reply;
        return reply;
    }

    namespace
    {
        // Closes a certificate store on every path, including an exception
        // thrown while collecting the certificates.
        struct CertStoreGuard
        {
            HCERTSTORE store;
            DWORD location;

            CertStoreGuard(HCERTSTORE s, DWORD loc) : store(s), location(loc) {}
            ~CertStoreGuard() { close(); }
            void close()
            {
                if (store == nullptr)
                    return;
                HCERTSTORE closing = store;
                store = nullptr;
                if (CertCloseStore(closing, 0) == FALSE) {
                    const DWORD error = ::GetLastError();
                    Log::warn() << "platform: ROOT store at location " << location
                                << " could not be closed (" << error << ")";
                }
            }
            CertStoreGuard(const CertStoreGuard&) = delete;
            CertStoreGuard& operator=(const CertStoreGuard&) = delete;
        };

        // Frees an enumerated certificate context when the loop exits through
        // an exception instead of a normal CertEnumCertificatesInStore() call.
        struct CertContextGuard
        {
            PCCERT_CONTEXT context = nullptr;

            CertContextGuard() = default;
            ~CertContextGuard()
            {
                if (context == nullptr)
                    return;
                if (CertFreeCertificateContext(context) == FALSE) {
                    const DWORD error = ::GetLastError();
                    Log::warn() << "platform: certificate context could not be freed ("
                                << error << ")";
                }
            }
            CertContextGuard(const CertContextGuard&) = delete;
            CertContextGuard& operator=(const CertContextGuard&) = delete;
        };
    }

    std::vector<std::vector<uint8_t>>
    WindowsPlatform::system_ca_certificates() const
    {
        // Machine and current-user ROOT stores, in that order.  The machine
        // store is where Windows keeps the OS roots; the current-user store is
        // where an operator's own CA (a corporate TLS-inspection root, or a
        // private CA) is installed, and a browser would trust it too, so it is
        // included.
        const DWORD locations[] = { CERT_SYSTEM_STORE_LOCAL_MACHINE,
                                    CERT_SYSTEM_STORE_CURRENT_USER };
        std::vector<std::vector<uint8_t>> result;
        // A ROOT store that cannot be opened or enumerated is logged and
        // skipped so the other location is still tried; the first such failure
        // is remembered so an entirely unreadable trust store can be reported
        // to the caller (DQ2).  A store that is simply absent
        // (CRYPT_E_NOT_FOUND) is not an error: the result may be empty.
        DWORD first_error = ERROR_SUCCESS;
        bool read_any = false;
        // CRYPT_E_NOT_FOUND is an HRESULT (signed); compare it as a DWORD,
        // the type GetLastError() returns.
        const DWORD kNotFound = static_cast<DWORD>(CRYPT_E_NOT_FOUND);
        for (const DWORD location : locations) {
            HCERTSTORE raw_store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W,
                                                 0,
                                                 0,
                                                 location | CERT_STORE_READONLY_FLAG,
                                                 L"ROOT");
            if (raw_store == nullptr) {
                const DWORD open_error = ::GetLastError();
                Log::warn() << "platform: ROOT store at location " << location
                            << " could not be opened (" << open_error << ")";
                if (open_error != kNotFound && first_error == ERROR_SUCCESS)
                    first_error = open_error;
                continue;
            }
            CertStoreGuard store(raw_store, location);
            ::SetLastError(ERROR_SUCCESS);
            CertContextGuard current;
            for (;;) {
                // CertEnumCertificatesInStore() frees the context passed to
                // it, including on the call that returns NULL.
                PCCERT_CONTEXT next =
                    CertEnumCertificatesInStore(store.store, current.context);
                current.context = nullptr;
                if (next == nullptr)
                    break;
                current.context = next;
                // pbCertEncoded/pcbCertEncoded is the certificate's DER
                // encoding.
                if (current.context->pbCertEncoded != nullptr
                    && current.context->cbCertEncoded > 0) {
                    result.emplace_back(current.context->pbCertEncoded,
                                        current.context->pbCertEncoded
                                            + current.context->cbCertEncoded);
                }
            }
            // CertEnumCertificatesInStore() returning NULL means either "end
            // of store" or a real failure; GetLastError() distinguishes them.
            const DWORD enum_error = ::GetLastError();
            if (enum_error == kNotFound || enum_error == ERROR_SUCCESS) {
                read_any = true;
            } else {
                Log::warn() << "platform: ROOT store enumeration at location "
                            << location << " failed (" << enum_error << ")";
                if (first_error == ERROR_SUCCESS)
                    first_error = enum_error;
            }
            store.close();
        }
        if (!read_any && first_error != ERROR_SUCCESS) {
            throw std::runtime_error(
                "WindowsPlatform::system_ca_certificates: ROOT certificate "
                "store could not be read (error " + std::to_string(first_error) + ")");
        }
        return result;
    }
}
