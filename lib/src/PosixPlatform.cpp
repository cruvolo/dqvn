// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#include "PosixPlatform.h"

#include "PublicIpAddress.h"

#include <Bytes.h>
#include <Log.h>
#include <crypto/Sha256.h>

#include <boost/asio/signal_set.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/local/stream_protocol.hpp>
#include <boost/asio/read_until.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <unistd.h>

namespace dqvn
{
    std::string
    PosixPlatform::hostname() const
    {
        char buf[256];
        if (::gethostname(buf, sizeof(buf)) != 0) {
            throw std::runtime_error("PosixPlatform::hostname: gethostname failed: " +
                                     std::string(std::strerror(errno)));
        }
        buf[sizeof(buf) - 1] = '\0';        // gethostname may not NUL-terminate on truncation
        return std::string(buf);
    }

    int64_t
    PosixPlatform::pid() const
    {
        return static_cast<int64_t>(::getpid());
    }

    namespace
    {
        // A mkstemp(3) temporary in the destination directory, removed on
        // destruction unless commit() records that the caller renamed it into
        // place.  The atomic writer uses this so every failure path -- a failed
        // fchmod, write, fsync, close, or rename -- removes the temporary and
        // leaves the destination untouched.
        class ScopedTempFile
        {
        public:
            // Create a unique temporary in `directory` and return its path in
            // `name`.  mkstemp() creates the file 0600 regardless of the
            // process umask.  Throws std::runtime_error if it cannot.
            ScopedTempFile(const std::string& directory, std::string& name)
                : name_(directory + "/.dqvn-tmp-XXXXXX")
            {
                fd_ = ::mkstemp(&name_[0]);
                if (fd_ < 0) {
                    throw std::runtime_error(
                        "PosixPlatform::write_file_atomic: cannot create temporary file in "
                        + directory + ": " + std::strerror(errno));
                }
                name = name_;
            }

            ~ScopedTempFile()
            {
                if (fd_ >= 0)
                    ::close(fd_);
                if (!committed_)
                    ::unlink(name_.c_str());
            }

            ScopedTempFile(const ScopedTempFile&) = delete;
            ScopedTempFile& operator=(const ScopedTempFile&) = delete;

            int fd() const
            {
                return fd_;
            }

            // Close the file.  The descriptor is forgotten first so the
            // destructor cannot close it a second time if close() reports an
            // error; the temporary is still removed in that case.
            void close()
            {
                const int fd = fd_;
                fd_ = -1;
                if (::close(fd) != 0) {
                    throw std::runtime_error(
                        "PosixPlatform::write_file_atomic: close " + name_ + ": "
                        + std::strerror(errno));
                }
            }

            // Keep the file: the caller has renamed it over the destination.
            void commit()
            {
                committed_ = true;
            }

        private:
            std::string name_;
            int fd_ = -1;
            bool committed_ = false;
        };

        // Write all of `data` to `fd`, retrying when a signal interrupts the
        // call.  A write() of zero bytes with a nonzero count means the file
        // system made no progress and would loop forever, so it is an error.
        // `caller` and `path` name the operation for the error message.  Throws
        // std::runtime_error on failure.
        void
        write_all(int fd, const std::string& data, const std::string& path,
                  const char* caller)
        {
            std::size_t offset = 0;
            while (offset < data.size()) {
                const ssize_t n =
                    ::write(fd, data.data() + offset, data.size() - offset);
                if (n < 0) {
                    if (errno == EINTR)
                        continue;
                    throw std::runtime_error(
                        std::string(caller) + ": write " + path + ": "
                        + std::strerror(errno));
                }
                if (n == 0) {
                    throw std::runtime_error(
                        std::string(caller) + ": short write to " + path);
                }
                offset += static_cast<std::size_t>(n);
            }
        }
    }

    // Create `dir` one component at a time.  mkdir() applies the process umask,
    // and the daemon runs with a restrictive 0077, so each directory this call
    // creates is chmod()ed to 0755 explicitly: its owner may read, write, and
    // search it, and other users may read and search it (so it can be
    // traversed) but not modify it.  An existing directory is left as it is,
    // and a regular file where a directory is required is an error.
    void
    PosixPlatform::create_directories(const std::string& dir) const
    {
        if (dir.empty())
            throw std::runtime_error("PosixPlatform::create_directories: empty path");

        const std::filesystem::path path(dir);
        std::filesystem::path current;
        for (const std::filesystem::path& component : path) {
            current /= component;
            if (current == path.root_path())
                continue;               // "/" always exists

            if (::mkdir(current.c_str(), 0755) != 0) {
                if (errno != EEXIST) {
                    throw std::runtime_error(
                        "PosixPlatform::create_directories: mkdir " + current.string()
                        + ": " + std::strerror(errno));
                }
                struct stat st {};
                if (::stat(current.c_str(), &st) != 0) {
                    throw std::runtime_error(
                        "PosixPlatform::create_directories: stat " + current.string()
                        + ": " + std::strerror(errno));
                }
                if (!S_ISDIR(st.st_mode)) {
                    throw std::runtime_error(
                        "PosixPlatform::create_directories: " + current.string()
                        + " exists and is not a directory");
                }
                continue;               // existing directory: keep its mode
            }

            // Only a directory this call created is widened; an existing one
            // may have been given a deliberately narrower mode.
            if (::chmod(current.c_str(), 0755) != 0) {
                throw std::runtime_error(
                    "PosixPlatform::create_directories: chmod " + current.string()
                    + ": " + std::strerror(errno));
            }
        }
    }

    // Create `dir` as create_directories() does and then chmod() it to 0700, so
    // its owner alone may list it, create entries in it, and search it.  The
    // chmod is not conditional on the directory being new: a directory left
    // 0755 by an earlier run -- or by the operator -- is tightened here, which
    // is what makes the mode a property of the store rather than of whichever
    // code path created it first.  Parents are left at the 0755
    // create_directories() gives them: they are the shared config directory,
    // not this store's own.
    void
    PosixPlatform::create_private_directory(const std::string& dir) const
    {
        if (dir.empty())
            throw std::runtime_error("PosixPlatform::create_private_directory: empty path");

        create_directories(dir);

        if (::chmod(dir.c_str(), 0700) != 0) {
            throw std::runtime_error(
                "PosixPlatform::create_private_directory: chmod " + dir + ": "
                + std::strerror(errno));
        }
    }

    // Write `text` to a temporary file in the destination's directory, flush it
    // to disk, close it, and rename() it over `path`.  rename() within one file
    // system is atomic, so a reader sees either the complete old file or the
    // complete new one, and a crash before the rename leaves the old file
    // intact.  The temporary is created owner-only and stays that way, so the
    // destination ends up 0600 as well.
    void
    PosixPlatform::write_file_atomic(const std::string& path,
                                     const std::string& text) const
    {
        const std::filesystem::path target(path);
        const std::filesystem::path parent = target.parent_path();
        if (!parent.empty())
            create_directories(parent.string());

        const std::string directory =
            parent.empty() ? std::string(".") : parent.string();
        std::string temporary;
        ScopedTempFile temp(directory, temporary);

        if (::fchmod(temp.fd(), 0600) != 0) {
            throw std::runtime_error("PosixPlatform::write_file_atomic: fchmod "
                                     + temporary + ": " + std::strerror(errno));
        }
        write_all(temp.fd(), text, path, "PosixPlatform::write_file_atomic");
        if (::fsync(temp.fd()) != 0) {
            throw std::runtime_error("PosixPlatform::write_file_atomic: fsync "
                                     + temporary + ": " + std::strerror(errno));
        }
        temp.close();                   // on failure the temporary is removed

        if (::rename(temporary.c_str(), path.c_str()) != 0) {
            throw std::runtime_error("PosixPlatform::write_file_atomic: rename "
                                     + temporary + " to " + path + ": "
                                     + std::strerror(errno));
        }
        temp.commit();
    }

    namespace
    {
        // The POSIX PlatformFile: one descriptor used for appends, positional
        // reads, truncation, syncing, and the advisory lock.  Using one
        // descriptor for all of them is what lets the lock protect the same
        // open file description the store writes through, which flock() is
        // defined to associate the lock with.  The descriptor is closed when
        // the handle is destroyed, which releases any lock still held.
        class PosixFile : public PlatformFile
        {
        public:
            PosixFile(int fd, std::string path)
                : fd_(fd)
                , path_(std::move(path))
            {
            }

            ~PosixFile() override
            {
                (void)::close(fd_);
            }

            PosixFile(const PosixFile&) = delete;
            PosixFile& operator=(const PosixFile&) = delete;

            void append(const std::string& data) override
            {
                write_all(fd_, data, path_, "PosixPlatform::append");
            }

            // pread() reads at an explicit offset without moving the
            // descriptor's position, so it neither disturbs an append nor
            // depends on where the last append left the position.
            size_t read_at(uint64_t offset, void* buffer, size_t length) override
            {
                if (length == 0)
                    return 0;
                if (offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
                    throw std::runtime_error(
                        "PosixPlatform::read_at: offset " + std::to_string(offset)
                        + " is out of range");
                }
                for (;;) {
                    const ssize_t n = ::pread(fd_, buffer, length,
                                              static_cast<off_t>(offset));
                    if (n >= 0)
                        return static_cast<size_t>(n);
                    if (errno != EINTR) {
                        throw std::runtime_error("PosixPlatform::read_at: pread " + path_ + ": "
                                                 + std::string(std::strerror(errno)));
                    }
                }
            }

            uint64_t size() const override
            {
                struct stat st {};
                if (::fstat(fd_, &st) != 0) {
                    throw std::runtime_error(
                        "PosixPlatform::size: fstat " + path_ + ": "
                        + std::string(std::strerror(errno)));
                }
                return static_cast<uint64_t>(st.st_size);
            }

            void truncate(uint64_t length) override
            {
                if (length > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
                    throw std::runtime_error(
                        "PosixPlatform::truncate: length " + std::to_string(length)
                        + " is out of range");
                }
                if (::ftruncate(fd_, static_cast<off_t>(length)) != 0) {
                    throw std::runtime_error(
                        "PosixPlatform::truncate: ftruncate " + path_ + ": "
                        + std::string(std::strerror(errno)));
                }
            }

            // fsync() is the flush both Linux and macOS provide: fdatasync() is a
            // Linux extension that macOS lacks, and the difference (fsync also
            // writes the timestamps) is not worth a per-system split, since
            // this runs at a checkpoint and not on the append path.  EINTR is
            // retried: the caller cannot tell how much of the sync completed.
            void sync() override
            {
                if (Platform::sync_disabled_for_test())
                    return;
                for (;;) {
                    if (::fsync(fd_) == 0)
                        return;
                    if (errno != EINTR) {
                        throw std::runtime_error(
                            "PosixPlatform::sync: fsync " + path_ + ": "
                            + std::string(std::strerror(errno)));
                    }
                }
            }

            // flock() blocks without LOCK_NB until the lock is available.  The
            // lock belongs to the open file description, so this very
            // descriptor is the lock holder.
            void lock() override
            {
                for (;;) {
                    if (::flock(fd_, LOCK_EX) == 0)
                        return;
                    if (errno != EINTR) {
                        throw std::runtime_error(
                            "PosixPlatform::lock: flock " + path_ + ": "
                            + std::string(std::strerror(errno)));
                    }
                }
            }

            bool try_lock() override
            {
                for (;;) {
                    if (::flock(fd_, LOCK_EX | LOCK_NB) == 0)
                        return true;
                    if (errno == EWOULDBLOCK)
                        return false;
                    if (errno != EINTR) {
                        throw std::runtime_error(
                            "PosixPlatform::try_lock: flock " + path_ + ": "
                            + std::string(std::strerror(errno)));
                    }
                }
            }

            void unlock() override
            {
                if (::flock(fd_, LOCK_UN) != 0) {
                    throw std::runtime_error(
                        "PosixPlatform::unlock: flock " + path_ + ": "
                        + std::string(std::strerror(errno)));
                }
            }

        private:
            int fd_;
            std::string path_;
        };
    }

    // Open `path` for append and positional read.  The O_EXCL attempt detects
    // whether this call created the file, which is the only case in which the
    // mode is set explicitly: mkdir() for create_directories() and open() both
    // apply the process umask, and the daemon's is 0077, so a created file
    // would otherwise be 0600 instead of the store's 0644.  An existing file
    // keeps the mode it has, in case an operator narrowed it deliberately.
    //
    // O_NOFOLLOW is on both attempts, including the O_EXCL one, unless the
    // caller asked for symlinks to be allowed: a symbolic link where a store
    // file belongs is refused rather than followed, so it cannot redirect a
    // write (or a read) to a file the operator did not put there
    // (docs/hash-storage.md 7.3).  The link is refused by the kernel as part of
    // the open, so there is no window between a check and the open in which the
    // path could be swapped; open() reports it as ELOOP.  With O_EXCL the link
    // would otherwise be seen as EEXIST and the second attempt would follow it.
    // `allow_symlinks` drops the flag, which is the ordinary open() behavior.
    std::unique_ptr<PlatformFile>
    PosixPlatform::open_for_append(const std::string& path, bool allow_symlinks) const
    {
        if (path.empty()) {
            throw std::runtime_error(
                "PosixPlatform::open_for_append: empty path");
        }

        const std::filesystem::path target(path);
        const std::filesystem::path parent = target.parent_path();
        if (!parent.empty())
            create_directories(parent.string());

        const int no_follow = allow_symlinks ? 0 : O_NOFOLLOW;
        int fd = ::open(path.c_str(),
                        O_RDWR | O_APPEND | O_CREAT | O_EXCL | O_CLOEXEC | no_follow, 0644);
        const bool created = fd >= 0;
        if (fd < 0 && errno == EEXIST) {
            fd = ::open(path.c_str(), O_RDWR | O_APPEND | O_CLOEXEC | no_follow);
        }
        if (fd < 0) {
            const int error = errno;
            if (no_follow != 0 && error == ELOOP) {
                // The operator's own words for ELOOP are "too many levels of
                // symbolic links", which does not say what the store wanted.
                throw std::runtime_error(
                    "PosixPlatform::open_for_append: " + path
                    + " is a symbolic link, and the store does not follow one "
                      "(docs/hash-storage.md 7.3)");
            }
            throw std::runtime_error(
                "PosixPlatform::open_for_append: cannot open " + path + ": "
                + std::strerror(error));
        }

        if (created && ::fchmod(fd, 0644) != 0) {
            const int err = errno;
            (void)::close(fd);
            throw std::runtime_error(
                "PosixPlatform::open_for_append: fchmod " + path + ": "
                + std::strerror(err));
        }

        return std::unique_ptr<PlatformFile>(new PosixFile(fd, path));
    }

    // rename() within one filesystem is atomic: a reader sees either the
    // complete old destination or the complete new one.  The durability of the
    // directory entry change is a separate step, sync_directory().
    void
    PosixPlatform::rename_file(const std::string& source,
                               const std::string& destination) const
    {
        if (::rename(source.c_str(), destination.c_str()) != 0) {
            throw std::runtime_error(
                "PosixPlatform::rename_file: rename " + source + " to "
                + destination + ": " + std::strerror(errno));
        }
    }

    bool
    PosixPlatform::directory_rename_requires_closed_files() const
    {
        return false;
    }

    // A directory is an inode like any other, so fsync() on a descriptor
    // opened on it flushes the entries created, removed, or renamed in it.
    // O_DIRECTORY makes an open of a non-directory fail rather than sync an
    // unrelated file.
    void
    PosixPlatform::sync_directory(const std::string& path) const
    {
        const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) {
            throw std::runtime_error(
                "PosixPlatform::sync_directory: cannot open " + path + ": "
                + std::strerror(errno));
        }
        if (Platform::sync_disabled_for_test()) {
            (void)::close(fd);
            return;
        }

        int status = 0;
        do {
            status = ::fsync(fd);
        } while (status != 0 && errno == EINTR);
        const int err = status == 0 ? 0 : errno;
        (void)::close(fd);
        if (status != 0) {
            throw std::runtime_error(
                "PosixPlatform::sync_directory: fsync " + path + ": "
                + std::strerror(err));
        }
    }

    // statvfs() is the POSIX query for this, and it is the same call on Linux
    // and macOS.  f_bavail counts the blocks available to a process running as
    // this user -- a filesystem reserve is already excluded, which is what the
    // store can actually use -- and f_frsize is their size in bytes (f_bsize is
    // the optimal transfer size, which is not the allocation unit on every
    // filesystem).  A filesystem that reports 0 for f_frsize is the one case
    // where f_bsize is the only size on offer.
    uint64_t
    PosixPlatform::free_space_bytes(const std::string& path) const
    {
        if (const std::optional<uint64_t> override_bytes = free_space_bytes_override();
            override_bytes) {
            return *override_bytes;
        }

        struct statvfs info;
        if (::statvfs(path.c_str(), &info) != 0) {
            throw std::runtime_error("PosixPlatform::free_space_bytes: statvfs "
                                     + path + ": " + std::strerror(errno));
        }
        const uint64_t block = info.f_frsize != 0 ? static_cast<uint64_t>(info.f_frsize)
                                                  : static_cast<uint64_t>(info.f_bsize);
        return static_cast<uint64_t>(info.f_bavail) * block;
    }

    // The non-throwing form, for callers that cannot handle an exception (the
    // logging sink's file-open handler).  A failed chmod() leaves errno set for
    // the caller to report if it chooses.
    bool
    PosixPlatform::make_file_private(const std::string& path) const
    {
        return ::chmod(path.c_str(), 0600) == 0;
    }

    // The inverse: owner read/write and read for everyone else.  0644 is what a
    // file created under the usual umask gets, and it is what a caller that is
    // publishing a file everyone may read asks for.  As make_file_private() is
    // the owner-only policy in one place, this is the shared-read policy; a
    // caller that needs some other mode needs a policy of its own, not a mode
    // argument here.  A failure leaves errno set, as make_file_private() does.
    bool
    PosixPlatform::make_file_public(const std::string& path) const
    {
        return ::chmod(path.c_str(), 0644) == 0;
    }

    // A file is private when its mode grants nothing beyond owner read and
    // write, which is exactly what make_file_private() sets.  The check masks
    // the file-type bits first so S_IFREG and friends cannot make an otherwise
    // private file look shared.  A file that cannot be examined is reported as
    // private, so the caller does not attempt a chmod() that would fail for the
    // same reason.
    bool
    PosixPlatform::file_is_private(const std::string& path) const
    {
        struct stat st {};
        if (::stat(path.c_str(), &st) != 0)
            return true;
        const mode_t kOwnerOnly = S_IRUSR | S_IWUSR;
        return (st.st_mode & 07777 & ~kOwnerOnly) == 0;
    }

    bool
    PosixPlatform::is_root() const
    {
        return ::geteuid() == 0;
    }

    bool
    PosixPlatform::stdout_is_terminal() const
    {
        return ::isatty(STDOUT_FILENO) != 0;
    }

    // The BSD-origin timegm() extension is provided by both glibc and macOS
    // libc: like mktime() but computed in UTC, never consulting the local
    // timezone.  It normalizes out-of-range fields, fills in tm_wday/tm_yday,
    // and returns (time_t)-1 on overflow.
    time_t
    PosixPlatform::timegm(struct tm& tm) const
    {
        return ::timegm(&tm);
    }

    // ::gmtime_r fills in the struct tm in UTC, including tm_wday/tm_yday, and
    // returns NULL if the timestamp is outside the representable range.  It
    // keeps its result in the caller's buffer, so it is thread-safe.
    bool
    PosixPlatform::gmtime(int64_t timestamp, struct tm& result) const
    {
        // time_t is 64-bit (static_assert in Platform.h), so this cannot narrow.
        const time_t t = static_cast<time_t>(timestamp);
        return ::gmtime_r(&t, &result) != nullptr;
    }

    namespace
    {
        // Owning pointer to the list getifaddrs(3) allocated, released with
        // freeifaddrs() when the guard goes out of scope.  The list has to be
        // freed on every path out of the caller, including one where the
        // caller's own code throws (a std::bad_alloc from the push_back() that
        // copies an address out), so it is held by a guard rather than freed
        // at the end of the function, where a throw would skip it.
        class ScopedInterfaceList
        {
        public:
            explicit ScopedInterfaceList(struct ifaddrs* list) : list_(list) {}

            ~ScopedInterfaceList() { ::freeifaddrs(list_); }

            ScopedInterfaceList(const ScopedInterfaceList&) = delete;
            ScopedInterfaceList& operator=(const ScopedInterfaceList&) = delete;

        private:
            struct ifaddrs* list_;
        };

        // The same guard for the list getaddrinfo(3) allocated, released with
        // freeaddrinfo().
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

        // Every IP address configured on the host's interfaces, as text in
        // the form accepted by boost::asio::ip::make_address.  Uses
        // getifaddrs(3), the standard interface enumeration on Linux and
        // macOS.  Throws std::runtime_error if the enumeration fails.
        std::vector<std::string>
        interface_addresses()
        {
            struct ifaddrs* list = nullptr;
            if (::getifaddrs(&list) != 0) {
                throw std::runtime_error("PosixPlatform::public_ip_addresses: getifaddrs failed: " +
                                         std::string(std::strerror(errno)));
            }
            const ScopedInterfaceList released(list);

            std::vector<std::string> addresses;
            for (const struct ifaddrs* ifa = list; ifa != nullptr; ifa = ifa->ifa_next) {
                if (ifa->ifa_addr == nullptr)
                    continue;               // interface with no address (e.g. a down link)
                switch (ifa->ifa_addr->sa_family) {
                case AF_INET: {
                    const auto* sin =
                        reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_addr);
                    char buf[INET_ADDRSTRLEN];
                    if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr)
                        addresses.push_back(buf);
                    break;
                }
                case AF_INET6: {
                    const auto* sin6 =
                        reinterpret_cast<const struct sockaddr_in6*>(ifa->ifa_addr);
                    char buf[INET6_ADDRSTRLEN];
                    if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr)
                        addresses.push_back(buf);
                    break;
                }
                default:
                    break;                  // not an IP address (AF_PACKET, AF_BLUETOOTH, ...)
                }
            }
            return addresses;
        }
    }

    std::vector<std::string>
    PosixPlatform::public_ip_addresses() const
    {
        return public_addresses_from(interface_addresses());
    }

    // ::getaddrinfo with ai_family AF_UNSPEC returns both A and AAAA records
    // for the name, one entry per address.  The service name is NULL so only
    // the numeric host address is resolved, never a service name, and
    // ai_socktype SOCK_STREAM keeps the result to one entry per address rather
    // than one per (protocol, address) pair.  A lookup failure -- NXDOMAIN,
    // an unreachable resolver, or a name with no A or AAAA record -- returns a
    // nonzero rc; the EAI_* code is converted to text with ::gai_strerror.
    std::vector<boost::asio::ip::address>
    PosixPlatform::resolve_dns(const std::string& hostname) const
    {
        struct addrinfo hints;
        std::memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;        // A and AAAA records
        hints.ai_socktype = SOCK_STREAM;    // one entry per address

        struct addrinfo* list = nullptr;
        const int rc = ::getaddrinfo(hostname.c_str(), nullptr, &hints, &list);
        if (rc != 0) {
            throw std::runtime_error(
                "PosixPlatform::resolve_dns: getaddrinfo(\"" + hostname +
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

    // Classic double-fork daemonization: the first fork makes the invoking
    // process exit so the shell or launching program sees the command finish
    // immediately; setsid() puts the child in a new session with no controlling
    // terminal; and the second fork guarantees the daemon is not a session
    // leader, so it can never reacquire a controlling terminal by opening a
    // tty.  The daemon then runs from "/", replaces the inherited umask with a
    // restrictive one, and closes every inherited file descriptor.  The forked
    // parents use _exit() rather than exit() so they do not run atexit handlers
    // or flush stdio buffers that belong to the daemon's own process state.
    void
    PosixPlatform::daemonize() const
    {
        const pid_t pid = ::fork();
        if (pid < 0)
            throw std::runtime_error("PosixPlatform::daemonize: first fork failed: " +
                                     std::string(std::strerror(errno)));
        if (pid > 0)
            ::_exit(EXIT_SUCCESS);          // the invoking process is done

        if (::setsid() < 0)
            throw std::runtime_error("PosixPlatform::daemonize: setsid failed: " +
                                     std::string(std::strerror(errno)));

        const pid_t pid2 = ::fork();
        if (pid2 < 0)
            throw std::runtime_error("PosixPlatform::daemonize: second fork failed: " +
                                     std::string(std::strerror(errno)));
        if (pid2 > 0)
            ::_exit(EXIT_SUCCESS);          // the session leader is done

        if (::chdir("/") != 0)
            throw std::runtime_error("PosixPlatform::daemonize: chdir(/) failed: " +
                                     std::string(std::strerror(errno)));

        // Inheriting the caller's umask would give the daemon unpredictable
        // file modes, so replace it with a restrictive one: anything the daemon
        // creates without passing an explicit mode then defaults to owner-only.
        // Code that needs a wider mode passes it explicitly (and, where the
        // standard library applies the umask to a mode argument, sets it with
        // chmod afterwards; see Platform::create_directories() and
        // Platform::write_file_atomic()), so this floor does not mask those modes.
        ::umask(0077);

        // Reopen the standard streams on /dev/null.  This runs before anything
        // is closed, for two reasons: a failure to open /dev/null then still
        // reports to the inherited stderr, which the closing loop below would
        // otherwise have closed, and no descriptor is ever left between the
        // closing of fds 0, 1, and 2 and their replacement, so an open() later
        // in the daemon cannot land on a standard stream.
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull < 0) {
            throw std::runtime_error("PosixPlatform::daemonize: open(/dev/null) failed: " +
                                     std::string(std::strerror(errno)));
        }

        // dup2() closes the descriptor it replaces, so installing the three
        // streams also retires the inherited 0, 1, and 2.  A failure is fatal:
        // a daemon whose standard streams were not installed would report its
        // errors to a closed descriptor, or to whichever file the next open()
        // took the stream's number for.  dup2() leaves its target descriptor
        // unchanged when it fails, so the inherited stderr is still usable for
        // the diagnostic below.
        const int streams[] = {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO};
        for (int stream : streams) {
            if (::dup2(devnull, stream) < 0) {
                const int err = errno;
                throw std::runtime_error(
                    "PosixPlatform::daemonize: dup2(/dev/null, " +
                    std::to_string(stream) + ") failed: " + std::strerror(err));
            }
        }

        // The /dev/null descriptor itself has done its job now that the three
        // streams point at it.  A close() failure here is deliberately ignored
        // rather than thrown on: nothing about the daemon is broken by a
        // descriptor that stays open, and the report would have nowhere to go
        // now that stderr is /dev/null.  When the caller had already closed one
        // of the standard streams the descriptor landed on that stream's number
        // and is one of the streams, so it must stay open.
        if (devnull > STDERR_FILENO)
            (void)::close(devnull);

        // Close every remaining inherited descriptor.  sysconf(_SC_OPEN_MAX)
        // reports the current soft limit; cap the scan at a large-but-sane
        // bound because a platform can report a near-infinite limit (e.g.
        // under systemd).  The scan starts above the standard streams, which
        // dup2() has already replaced.  A close() failure is not checked: an
        // EBADF for a descriptor that was never open is the expected result for
        // almost every value in the range, and there is nothing the daemon
        // could do about a failure on one that was.
        long maxfd = ::sysconf(_SC_OPEN_MAX);
        if (maxfd < 0)
            maxfd = 1024;                   // sysconf failed; close a sane range
        if (maxfd > (1L << 20))
            maxfd = (1L << 20);
        for (long fd = STDERR_FILENO + 1; fd < maxfd; ++fd)
            ::close(static_cast<int>(fd));
    }

    namespace
    {
        // Shared POSIX implementation of the signal-backed triggers: a
        // Boost.Asio signal_set watching the signals the subclass names.
        // Boost.Asio installs its own signal handler and reports the signal
        // through the io_context, so the caller's handler runs on an io thread,
        // where logging and allocation are safe, instead of in signal context
        // where they would not be.
        //
        // The wait is re-armed after every delivery, so the trigger keeps
        // firing for as long as its handle is alive.  Destroying the handle
        // destroys the signal_set, which discards the pending wait.  Should
        // asio instead complete that wait late with an error, the error path
        // returns before it touches the handler or the destroyed object.
        //
        // A subclass supplies only what its signals mean: which signals to
        // watch, and what to do with one that arrives.  It must call arm()
        // once its own state is ready, at the end of its constructor: arming
        // from this constructor would let a signal that arrives before the
        // subclass is constructed reach deliver() on a partially built object.
        class SignalTrigger : public TriggerHandle
        {
        public:
            SignalTrigger(boost::asio::io_context& io,
                          std::initializer_list<int> signals)
                : signals_(io)
            {
                for (int signum : signals)
                    signals_.add(signum);
            }

            ~SignalTrigger() override = default;

        protected:
            // Handle a delivered signal.  Runs on an io thread.
            virtual void deliver(int signum) = 0;

            // Start watching, and keep watching: the wait is re-armed after
            // every delivery.
            void arm()
            {
                signals_.async_wait(
                    [this](const boost::system::error_code& ec, int signum) {
                        // A set error means the wait was cancelled: the trigger
                        // is being destroyed, or the io_context stopped.  Do
                        // not run the handler or re-arm.
                        if (ec)
                            return;
                        deliver(signum);
                        arm();
                    });
            }

        private:
            boost::asio::signal_set signals_;
        };

        // The diagnostic dump trigger: SIGUSR1, an operator's `kill -USR1
        // <pid>`.
        class Sigusr1DiagnosticTrigger : public SignalTrigger
        {
        public:
            Sigusr1DiagnosticTrigger(boost::asio::io_context& io,
                                     std::function<void()> handler)
                : SignalTrigger(io, {SIGUSR1})
                , handler_(std::move(handler))
            {
                arm();
            }

        protected:
            // SIGUSR1 carries no information beyond itself.
            void deliver(int) override { handler_(); }

        private:
            std::function<void()> handler_;
        };

        // The clean shutdown trigger: SIGINT (Ctrl-C from a terminal) and
        // SIGTERM (a supervisor or an init script).  Both are reported to the
        // caller by name, because the name is what its log line and its
        // goodbye to peers say asked for the shutdown.
        class SignalShutdownTrigger : public SignalTrigger
        {
        public:
            SignalShutdownTrigger(
                boost::asio::io_context& io,
                std::function<void(const std::string& reason)> handler)
                : SignalTrigger(io, {SIGINT, SIGTERM})
                , handler_(std::move(handler))
            {
                arm();
            }

        protected:
            void deliver(int signum) override { handler_(signal_name(signum)); }

        private:
            // The name of `signum`, which is always one of the two signals this
            // trigger watches.
            static const char* signal_name(int signum)
            {
                return signum == SIGINT ? "SIGINT" : "SIGTERM";
            }

            std::function<void(const std::string& reason)> handler_;
        };
    }

    std::unique_ptr<TriggerHandle>
    PosixPlatform::install_diagnostic_trigger(boost::asio::io_context& io,
                                              std::function<void()> handler) const
    {
        if (!handler) {
            throw std::invalid_argument(
                "PosixPlatform::install_diagnostic_trigger: empty handler");
        }
        return std::unique_ptr<TriggerHandle>(
            new Sigusr1DiagnosticTrigger(io, std::move(handler)));
    }

    std::unique_ptr<TriggerHandle>
    PosixPlatform::install_shutdown_trigger(
        boost::asio::io_context& io,
        std::function<void(const std::string& reason)> handler) const
    {
        if (!handler) {
            throw std::invalid_argument(
                "PosixPlatform::install_shutdown_trigger: empty handler");
        }
        return std::unique_ptr<TriggerHandle>(
            new SignalShutdownTrigger(io, std::move(handler)));
    }

    namespace
    {
        // Reject a pid argument that cannot name the one process a caller
        // means, before it reaches a system call.  The range check comes first
        // for a reason: a pid that does not fit a pid_t would be truncated by
        // kill() and land on an unrelated process, and a non-positive pid
        // addresses a process group, so a request with one would stop the
        // caller's own process group rather than the process it named.
        void
        check_pid_argument(int64_t target_pid, const char* caller)
        {
            if (target_pid <= 0 ||
                target_pid > static_cast<int64_t>(std::numeric_limits<pid_t>::max())) {
                throw std::invalid_argument(
                    std::string(caller) + ": " + std::to_string(target_pid) +
                    " is not a pid (it must be positive and fit a pid_t)");
            }
        }

        // Deliver `signum` to `target_pid`, reported the way both process
        // control methods document it: false when no process has that pid, so
        // there is nobody to ask and the target is already gone rather than the
        // request having failed; an exception for anything else (EPERM: a
        // process belonging to another user), which a caller cannot act on
        // without knowing why.  `signal_name` and `caller` are only for the
        // error message.
        bool
        send_to_process(int64_t target_pid, int signum, const char* signal_name,
                        const char* caller)
        {
            if (::kill(static_cast<pid_t>(target_pid), signum) == 0)
                return true;
            const int err = errno;
            if (err == ESRCH)
                return false;
            throw std::runtime_error(
                std::string(caller) + ": kill(" + std::to_string(target_pid) + ", " +
                signal_name + ") failed: " + std::strerror(err));
        }
    }

    bool
    PosixPlatform::request_diagnostic_dump(int64_t target_pid) const
    {
        // SIGUSR1 is the diagnostic trigger on POSIX.  Its default disposition
        // terminates the process, so a target that never installed the trigger
        // dies from this request rather than ignoring it; that is documented on
        // the interface, and it is why the caller is expected to know the
        // target installs one.
        const char* const caller = "PosixPlatform::request_diagnostic_dump";
        check_pid_argument(target_pid, caller);
        return send_to_process(target_pid, SIGUSR1, "SIGUSR1", caller);
    }

    bool
    PosixPlatform::request_shutdown(int64_t target_pid) const
    {
        const char* const caller = "PosixPlatform::request_shutdown";
        check_pid_argument(target_pid, caller);
        return send_to_process(target_pid, SIGTERM, "SIGTERM", caller);
    }

    bool
    PosixPlatform::force_terminate(int64_t target_pid) const
    {
        // SIGKILL cannot be caught, blocked, or ignored, so a process that has
        // wedged its event loop -- or one that never installed a shutdown
        // trigger at all -- still goes away.
        const char* const caller = "PosixPlatform::force_terminate";
        check_pid_argument(target_pid, caller);
        return send_to_process(target_pid, SIGKILL, "SIGKILL", caller);
    }

    namespace
    {
        // The largest request line the control channel accepts.  The commands
        // and their arguments are far smaller; the bound exists so a peer that
        // never sends a newline cannot grow the server's buffer without limit.
        constexpr std::size_t kMaxControlRequest = 1024 * 1024;

        using LocalSocket = boost::asio::local::stream_protocol::socket;
        using LocalAcceptor = boost::asio::local::stream_protocol::acceptor;

        void
        close_quietly(LocalSocket& socket)
        {
            boost::system::error_code ignored;
            socket.close(ignored);
        }

        // One installed POSIX control channel.  The platform handle holds a
        // shared_ptr to it and every asynchronous completion holds another, so
        // a completion that arrives after the handle is destroyed still finds
        // a live object and sees stopped().  Calls the handler on a thread
        // running the io_context.
        class PosixControlListener
            : public std::enable_shared_from_this<PosixControlListener>
        {
        public:
            PosixControlListener(
                boost::asio::io_context& io,
                std::string path,
                std::function<std::string(const std::string& request)> handler)
                : io_(io)
                , acceptor_(io)
                , path_(std::move(path))
                , handler_(std::move(handler))
            {
            }

            ~PosixControlListener()
            {
                stop();
            }

            PosixControlListener(const PosixControlListener&) = delete;
            PosixControlListener& operator=(const PosixControlListener&) = delete;

            // Bind, restrict, and listen, in that order: the endpoint exists
            // only between bind() and listen(), which is why the chmod() has
            // to fall in that window rather than after listen().  A failure
            // leaves bound() set only when the path exists, so the destructor
            // removes it.
            void start()
            {
                boost::system::error_code ec;

                acceptor_.open(boost::asio::local::stream_protocol(), ec);
                if (ec)
                    throw failure("open", ec);

                // The three steps below are logged at debug: they are the
                // transport half of the channel, and an operator following a
                // command through the log wants the request and the response
                // (serve()) rather than the bind.  A failure here is thrown and
                // reported by the caller, which is why none of them logs an
                // error of its own.
                Log::debug() << "control channel: binding " << path_;
                try {
                    acceptor_.bind(
                        boost::asio::local::stream_protocol::endpoint(path_), ec);
                } catch (const boost::system::system_error& e) {
                    throw std::runtime_error(
                        "PosixPlatform::install_control_channel: bind " + path_
                        + ": " + e.what());
                }
                if (ec)
                    throw failure("bind", ec);
                bound_ = true;

                if (::chmod(path_.c_str(), 0600) != 0) {
                    throw std::runtime_error(
                        "PosixPlatform::install_control_channel: chmod " + path_
                        + ": " + std::strerror(errno));
                }
                Log::debug() << "control channel: endpoint " << path_
                             << " is mode 0600 (owner only)";

                acceptor_.listen(boost::asio::socket_base::max_listen_connections, ec);
                if (ec)
                    throw failure("listen", ec);

                Log::debug() << "control channel: accepting connections on " << path_;
                accept();
            }

            // Stop accepting, close the endpoint, and remove its socket file.
            // Idempotent, and safe to call from the handle's destructor while
            // completions are still queued.
            void stop()
            {
                if (stopped_)
                    return;
                stopped_ = true;
                boost::system::error_code ignored;
                acceptor_.close(ignored);
                if (bound_) {
                    // Removing the socket file is what lets the next start bind
                    // this path again; leaving it behind is survivable (it is
                    // removed as stale) but worth a warning, since a failure
                    // here means the directory is not writable any more.
                    if (::unlink(path_.c_str()) != 0 && errno != ENOENT) {
                        Log::warn() << "control channel: cannot remove the "
                                       "endpoint " << path_ << ": "
                                    << std::strerror(errno);
                    } else {
                        Log::debug() << "control channel: closed the endpoint at "
                                     << path_;
                    }
                    bound_ = false;
                }
            }

        private:
            std::runtime_error failure(const char* what,
                                       const boost::system::error_code& ec) const
            {
                return std::runtime_error(
                    "PosixPlatform::install_control_channel: " + std::string(what)
                    + " " + path_ + ": " + ec.message());
            }

            void accept()
            {
                if (stopped_)
                    return;
                auto socket = std::make_shared<LocalSocket>(io_);
                auto self = shared_from_this();
                acceptor_.async_accept(*socket,
                                       [self, socket](const boost::system::error_code& ec) {
                    if (self->stopped_)
                        return;
                    if (!ec) {
                        Log::debug() << "control channel: accepted a connection on "
                                     << self->path_;
                        self->serve(socket);
                    } else {
                        // The endpoint stays open and the next accept can
                        // succeed, so the listener re-arms after reporting: a
                        // persistent failure (out of descriptors, say) repeats
                        // the record until it clears rather than failing
                        // silently.
                        Log::warn() << "control channel: accept on " << self->path_
                                    << " failed: " << ec.message();
                    }
                    self->accept();
                });
            }

            void serve(const std::shared_ptr<LocalSocket>& socket)
            {
                auto self = shared_from_this();
                auto request = std::make_shared<std::string>();
                boost::asio::async_read_until(
                    *socket, boost::asio::dynamic_buffer(*request, kMaxControlRequest),
                    '\n',
                    [self, socket, request](const boost::system::error_code& ec,
                                            std::size_t) {
                        if (ec) {
                            // The three cases are worth telling apart: a client
                            // that closes first is routine, a read error is
                            // not, and a request past the size bound is
                            // refused.  None of them gets a response.
                            if (ec == boost::asio::error::not_found) {
                                Log::warn() << "control channel: refused a request "
                                               "larger than "
                                            << kMaxControlRequest << " bytes";
                            } else if (ec == boost::asio::error::eof) {
                                Log::debug() << "control channel: client closed "
                                                "without completing a request";
                            } else {
                                Log::warn() << "control channel: reading a request "
                                               "failed: " << ec.message();
                            }
                            close_quietly(*socket);
                            return;
                        }

                        std::string line = *request;
                        const std::size_t newline = line.find('\n');
                        if (newline != std::string::npos)
                            line.erase(newline);

                        // Both halves of the exchange, in the order a reader
                        // follows them.  The line is the caller's own text on a
                        // socket that admits the current user alone, and Log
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
                            close_quietly(*socket);
                            return;
                        } catch (...) {
                            Log::warn() << "control channel: the handler failed "
                                           "(unknown exception type); closing "
                                           "without a response";
                            close_quietly(*socket);
                            return;
                        }

                        Log::debug() << "control channel: response: " << response;
                        response.push_back('\n');
                        auto out = std::make_shared<std::string>(std::move(response));
                        boost::asio::async_write(
                            *socket, boost::asio::buffer(*out),
                            [socket, out](const boost::system::error_code& ec,
                                          std::size_t) {
                                if (ec) {
                                    // A client that gave up (its own timeout
                                    // closed the connection) is the usual
                                    // reason; the reply simply had nowhere to
                                    // go.
                                    Log::debug() << "control channel: writing a "
                                                    "response failed: "
                                                 << ec.message();
                                }
                                close_quietly(*socket);
                            });
                    });
            }

            boost::asio::io_context& io_;
            LocalAcceptor acceptor_;
            std::string path_;
            std::function<std::string(const std::string& request)> handler_;
            bool bound_ = false;
            bool stopped_ = false;
        };

        // The public handle for an installed listener.  Destroying it stops
        // the listener and removes the socket file; queued completions keep
        // the listener object alive until they have run and seen stopped_.
        class PosixControlHandle : public ControlChannelHandle
        {
        public:
            explicit PosixControlHandle(
                std::shared_ptr<PosixControlListener> listener)
                : listener_(std::move(listener))
            {
            }

            ~PosixControlHandle() override
            {
                listener_->stop();
            }

            PosixControlHandle(const PosixControlHandle&) = delete;
            PosixControlHandle& operator=(const PosixControlHandle&) = delete;

        private:
            std::shared_ptr<PosixControlListener> listener_;
        };

        // The state of one client-side exchange.  The handlers below run on a
        // fresh io_context belonging to the call, so a local object would also
        // do; a shared_ptr keeps the buffer and the outcome together and lets
        // each completion outlive the others.
        struct ControlExchange
        {
            std::string request;
            std::string response;
            boost::system::error_code error;
            bool timed_out = false;
        };
    }

    namespace
    {
        // The largest path bind() accepts for an AF_UNIX socket, excluding the
        // terminating NUL: sun_path is 104 bytes on macOS and 108 on Linux, so
        // the usable lengths are 103 and 107.  A store root deeper than that
        // cannot hold the endpoint, which is what the fallback below is for.
        constexpr std::size_t kUnixSocketPathMax =
            sizeof(sockaddr_un::sun_path) - 1;

        // The canonical form of a store root, or the string as given when it
        // cannot be resolved.  The endpoint name is derived from this rather
        // than from the caller's spelling of the root, so a node and a client
        // that name the same directory differently -- a trailing separator, a
        // relative path, a symlink -- still agree on the endpoint.  A root that
        // cannot be canonicalized falls back to itself rather than failing:
        // the derivation is not allowed to be the thing that fails.
        std::string
        canonical_root(const std::string& root)
        {
            std::error_code ec;
            std::filesystem::path canonical =
                std::filesystem::weakly_canonical(root, ec);
            if (ec) {
                ec.clear();
                canonical = std::filesystem::absolute(root, ec);
            }
            return ec ? root : canonical.string();
        }

        // A short endpoint for a root too deep to hold one: a 128-bit hash of
        // the canonical root, the same kind of naming device the Windows pipe
        // name uses, in a directory that is always short.  It stays a pure
        // function of the root, because that is all a client knows.
        //
        // /tmp rather than the platform's temporary directory: TMPDIR is not
        // the same in a daemon's environment as in the operator's shell (a
        // launchd job and a terminal on macOS get different /var/folders
        // paths), and the two halves of the channel must derive one name.
        //
        // The name is a naming device, not a security boundary: the socket is
        // created 0600, so it admits the current user alone, and a collision
        // between two roots makes the second node fail to create its endpoint
        // loudly rather than share one.
        std::string
        short_control_endpoint(const std::string& root)
        {
            const std::string key = canonical_root(root);
            const std::vector<uint8_t> digest = crypto::Sha256::hash(
                std::vector<uint8_t>(key.begin(), key.end()));
            return "/tmp/dqvn-ctl-" + Bytes::to_hex(digest).substr(0, 32) + ".sock";
        }
    }

    std::string
    PosixPlatform::control_channel_name(const std::string& root) const
    {
        // The endpoint the store's own layout calls for: a socket file inside
        // the store root.
        const std::string preferred =
            (std::filesystem::path(root) / "control.sock").string();
        if (preferred.size() <= kUnixSocketPathMax)
            return preferred;

        // The root is too deep for the endpoint to sit inside it (103 bytes is
        // the limit on macOS, and a store root under a system temporary
        // directory can exceed it).  Derive a short one from the root instead,
        // so the node still starts and a client that knows only the root
        // finds it.
        return short_control_endpoint(root);
    }

    std::unique_ptr<ControlChannelHandle>
    PosixPlatform::install_control_channel(
        boost::asio::io_context& io,
        const std::string& root,
        std::function<std::string(const std::string& request)> handler) const
    {
        if (!handler) {
            throw std::invalid_argument(
                "PosixPlatform::install_control_channel: empty handler");
        }
        if (root.empty()) {
            throw std::runtime_error(
                "PosixPlatform::install_control_channel: empty root");
        }

        // The root is the caller's store directory, so it is created here
        // whether or not the endpoint ends up inside it: on POSIX the
        // endpoint is a socket file, but a root too deep for one gets a short
        // derived name elsewhere (see control_channel_name).
        Log::debug() << "control channel: installing for store root " << root;
        create_directories(root);
        const std::string path = control_channel_name(root);

        // A root too deep for the socket file is the one naming case an
        // operator needs to be told about: the endpoint is then somewhere they
        // would not think to look.  Everything else about the install is at
        // debug, because the caller (the node) reports its own endpoint at
        // info and a second record of the same fact would only be noise.
        if (path != (std::filesystem::path(root) / "control.sock").string()) {
            Log::info() << "control channel: " << root
                        << " is deeper than a Unix socket path allows ("
                        << kUnixSocketPathMax << " bytes); using " << path;
        }

        // A socket left behind by a crash is stale and is replaced.  Anything
        // else at the path is somebody's file and is never removed here.
        struct stat st {};
        if (::lstat(path.c_str(), &st) == 0) {
            if (!S_ISSOCK(st.st_mode)) {
                throw std::runtime_error(
                    "PosixPlatform::install_control_channel: " + path
                    + " exists and is not a socket");
            }
            if (::unlink(path.c_str()) != 0) {
                throw std::runtime_error(
                    "PosixPlatform::install_control_channel: cannot remove stale "
                    "socket " + path + ": " + std::strerror(errno));
            }
            Log::info() << "control channel: removed the stale socket at " << path;
        } else if (errno != ENOENT) {
            throw std::runtime_error(
                "PosixPlatform::install_control_channel: cannot examine " + path
                + ": " + std::strerror(errno));
        }

        auto listener =
            std::make_shared<PosixControlListener>(io, path, std::move(handler));
        listener->start();  // on failure its destructor removes the socket
        return std::unique_ptr<ControlChannelHandle>(
            new PosixControlHandle(std::move(listener)));
    }

    std::string
    PosixPlatform::request_control(const std::string& root,
                                   const std::string& request,
                                   int timeout_ms) const
    {
        if (timeout_ms <= 0) {
            throw std::invalid_argument(
                "PosixPlatform::request_control: timeout must be positive");
        }

        const std::string path = control_channel_name(root);
        boost::asio::io_context io;
        LocalSocket socket(io);

        // The client half is logged at debug for the same reason the server
        // half is: the records are the transport detail of one command, and a
        // caller that fails reports the failure itself -- an exception, or its
        // own line on stderr -- so a second record at warn would say the same
        // thing twice.
        Log::debug() << "control channel: connecting to " << path
                     << " for store root " << root;

        boost::system::error_code error;
        try {
            socket.connect(
                boost::asio::local::stream_protocol::endpoint(path), error);
        } catch (const boost::system::system_error& e) {
            error = e.code();
        }
        if (error) {
            throw std::runtime_error(
                "PosixPlatform::request_control: cannot connect to " + path
                + ": " + error.message());
        }

        // The exchange is asynchronous only so that a timer can bound it:
        // Asio's synchronous operations have no timeout.  The timer closes
        // the socket, which completes whichever read or write was pending.
        auto exchange = std::make_shared<ControlExchange>();
        exchange->request = request + "\n";
        Log::debug() << "control channel: sending: " << request;
        boost::asio::steady_timer deadline(io);
        deadline.expires_after(std::chrono::milliseconds(timeout_ms));
        deadline.async_wait([exchange, &socket, &path](const boost::system::error_code& ec) {
            if (!ec) {
                exchange->timed_out = true;
                Log::debug() << "control channel: no response from " << path
                             << " before the deadline";
                close_quietly(socket);
            }
        });

        boost::asio::async_write(
            socket, boost::asio::buffer(exchange->request),
            [exchange, &socket, &deadline](const boost::system::error_code& ec,
                                           std::size_t) {
                if (ec) {
                    exchange->error = ec;
                    deadline.cancel();
                    close_quietly(socket);
                    return;
                }
                boost::asio::async_read_until(
                    socket,
                    boost::asio::dynamic_buffer(exchange->response,
                                                kMaxControlRequest),
                    '\n',
                    [exchange, &socket, &deadline](const boost::system::error_code& ec,
                                                   std::size_t) {
                        if (ec)
                            exchange->error = ec;
                        deadline.cancel();
                        close_quietly(socket);
                    });
            });

        io.run();

        if (exchange->timed_out) {
            throw std::runtime_error(
                "PosixPlatform::request_control: no response from " + path
                + " within " + std::to_string(timeout_ms) + " ms");
        }
        if (exchange->error) {
            if (exchange->error == boost::asio::error::eof) {
                throw std::runtime_error(
                    "PosixPlatform::request_control: " + path
                    + " closed without a complete response");
            }
            if (exchange->error == boost::asio::error::not_found) {
                throw std::runtime_error(
                    "PosixPlatform::request_control: response from " + path
                    + " exceeds the size limit");
            }
            throw std::runtime_error(
                "PosixPlatform::request_control: request to " + path
                + " failed: " + exchange->error.message());
        }

        const std::size_t newline = exchange->response.find('\n');
        if (newline == std::string::npos) {
            throw std::runtime_error(
                "PosixPlatform::request_control: " + path
                + " closed without a complete response");
        }
        const std::string response = exchange->response.substr(0, newline);
        Log::debug() << "control channel: received: " << response;
        return response;
    }
}
