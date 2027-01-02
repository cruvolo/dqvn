// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DQVN_PLATFORM_H
#define DQVN_PLATFORM_H

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/address.hpp>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// The dqvn library stores timestamps as int64_t and converts them to time_t
// for the C library (gmtime_r, timegm, and friends).  A 32-bit time_t cannot
// hold the full int64_t range (dates before 1901 or after 2038 would silently
// truncate), so require a 64-bit time_t at compile time.  All supported
// targets qualify: 64-bit Linux, macOS, and Windows (whose time_t is 64-bit
// unless the deprecated _USE_32BIT_TIME_T is defined).
static_assert(sizeof(time_t) >= 8,
              "dqvn requires a 64-bit time_t: a 32-bit time_t would truncate timestamps");

namespace dqvn
{
    // A handle to an installed platform trigger, returned by
    // Platform::install_diagnostic_trigger() and
    // Platform::install_shutdown_trigger().  The trigger stays installed for as
    // long as the handle is alive, and is uninstalled when the handle is
    // destroyed.  The concrete type is an implementation detail of each
    // platform backend, so callers hold it through this interface.
    class TriggerHandle
    {
    public:
        virtual ~TriggerHandle() = default;
    };

    // An open file on the local filesystem: the handle the QSO store works
    // through.  A bucket file is opened for append, locked, appended to, and
    // read back for a lookup or a torn-tail check; the journal is opened the
    // same way, synced at a checkpoint, and truncated once the checkpoint is
    // committed; writer.lock is opened only to hold an advisory lock.
    //
    // This exists rather than std::fstream or a Boost.Iostreams device because
    // three of the operations have no standard or Boost equivalent: a flush to
    // stable storage, a truncation, and an advisory whole-file lock held on the
    // very handle the file is written through.  Boost.Interprocess's
    // file_lock() comes closest to the last one, but it opens a second handle
    // of its own; on Windows a byte-range lock is enforced against I/O through
    // a second handle, including one the store would write through, so it
    // cannot lock the file it is writing.  The read, size, and truncate
    // accessors are here for the same reason: the store inspects a bucket's
    // tail and repairs it while holding the append lock (docs/hash-storage.md
    // 9.4), and a second handle opened by std::ifstream or by
    // std::filesystem::file_size()/resize_file() would be denied access to the
    // locked range on Windows.
    //
    // A handle is created by Platform::open_for_append().  Its methods throw
    // std::runtime_error on failure.
    class PlatformFile
    {
    public:
        virtual ~PlatformFile() = default;

        // Append `data` at the end of the file as one logical write.  On
        // success every byte is stored.  On failure an exception is thrown,
        // and a partial line may remain in the file, which the store's
        // torn-tail repair removes at the next append.  A caller that is not
        // the only process appending to the file must lock() it first.
        virtual void append(const std::string& data) = 0;

        // Read up to `length` bytes starting at `offset` into `buffer`, and
        // return the number read.  A short read means end of file, so zero
        // means `offset` is at or past the end.  The read neither moves an
        // append's position nor affects a concurrent append.
        virtual size_t read_at(uint64_t offset, void* buffer, size_t length) = 0;

        // The file's current length in bytes.
        virtual uint64_t size() const = 0;

        // Set the file's length to `length` bytes: shrink it, discarding the
        // bytes past `length`, or extend it with zero bytes.
        virtual void truncate(uint64_t length) = 0;

        // Flush the file's data to stable storage, so it survives a power
        // loss.  POSIX uses fsync() (fdatasync() is a Linux extension macOS
        // lacks, and this runs at a checkpoint, not on the append path);
        // Windows uses FlushFileBuffers().  Callers sync at a checkpoint
        // rather than per append (DQ3).
        virtual void sync() = 0;

        // Take the advisory exclusive lock on the whole file, blocking until
        // it is available.  The lock is held on this handle, so another handle
        // for the same path -- in this process or another -- sees contention.
        // POSIX uses flock(LOCK_EX); Windows uses LockFileEx().  The lock is
        // released by unlock() or when the handle is closed.
        virtual void lock() = 0;

        // As lock(), but do not block: true when the lock was taken, false
        // when another holder has it.  A node claims writer.lock with this and
        // refuses to start when another node holds it.  Throws only for a
        // failure other than contention.
        virtual bool try_lock() = 0;

        // Release the exclusive lock this handle holds.
        virtual void unlock() = 0;
    };

    // A handle to an installed control channel, returned by
    // Platform::install_control_channel().  The channel stays installed for as
    // long as the handle is alive, and is closed and its endpoint removed when
    // the handle is destroyed.  Destroy it from a handler running on the
    // io_context, or after the context has stopped, so that no channel
    // completion is running concurrently with the destruction.
    class ControlChannelHandle
    {
    public:
        virtual ~ControlChannelHandle() = default;
    };

    // Abstract base for the OS-specific platform layer.  The dqvn library is
    // portable across Linux, macOS, and Windows; operations whose details
    // differ per OS (hostnames, process IDs, configuration directories, ...)
    // are declared here and implemented by the per-OS subclass that
    // Platform::instance() selects at compile time.
    //
    // Only the Linux implementation (LinuxPlatform.cpp) is exercised by CI and
    // the unit tests; the macOS and Windows implementations are untested.
    class Platform
    {
    public:
        virtual ~Platform() = default;

        // Name of the compile-time operating system: "linux", "macos", or
        // "windows".  Used in log lines and user-visible strings.
        virtual std::string os_name() const = 0;

        // Local hostname, used for node identity and logging.  Implemented
        // with ::gethostname() on POSIX and ::GetComputerNameA() on Windows.
        // Throws std::runtime_error if the hostname cannot be determined.
        virtual std::string hostname() const = 0;

        // Process ID of the calling process, used to disambiguate log and temp
        // file names.  Implemented with ::getpid() on POSIX and
        // ::GetCurrentProcessId() on Windows.
        virtual int64_t pid() const = 0;

        // Directory for dqvn's local configuration files: $HOME/.config/dqvn
        // on Linux (honoring $XDG_CONFIG_HOME per the XDG Base Directory
        // specification), %LOCALAPPDATA%\dqvn on Windows, and
        // $HOME/Library/Application Support/dqvn on macOS.  On every platform
        // the dqvn-specific override config_directory_override() takes
        // precedence when it is set.  The directory may not exist yet; callers
        // create it as needed.  Throws std::runtime_error if the governing
        // environment variable is not set.
        virtual std::string config_directory() const = 0;

        // The dqvn-specific configuration-directory override, shared by every
        // platform implementation: when $DQVN_CONFIG_HOME is set to a non-empty
        // value, that value is the configuration directory, ahead of the
        // platform's own convention (and ahead of $XDG_CONFIG_HOME, which only
        // the Linux implementation consults).  Returns "" when the variable is
        // unset or empty, so that an implementation falls back to its own
        // convention.
        //
        // This is how a caller relocates everything dqvn stores per user -- the
        // configuration file, the log directory, and the peer and client caches
        // -- on a platform whose convention is not the caller's.  The tests use
        // it to point a node or client at a scratch directory, so a test run
        // never reads or writes the operator's real configuration directory.
        static std::string config_directory_override();

        // Create `dir` and any missing parent directories.  Each directory this
        // call creates is given mode 0755 on POSIX: its owner may read, write,
        // and search it, and other users may read and search it, so it can be
        // traversed to reach the files inside but not modified.  A directory
        // that already exists is not an error and keeps the permissions it
        // has.  On Windows the directory inherits its access control list from
        // its parent.  Throws std::runtime_error if a directory cannot be
        // created or a path component exists as a non-directory.
        virtual void create_directories(const std::string& dir) const = 0;

        // Create `dir` and any missing parent directories as create_directories()
        // does, then restrict `dir` itself to its owner alone: mode 0700 on
        // POSIX (owner read, write, and search; nothing at all for group or
        // other), and on Windows a DACL naming the current user alone, marked
        // protected so no inherited entry is added back.  Parents are created
        // with the mode create_directories() gives them.  A directory that
        // already exists is restricted too, so a directory left at a wider mode
        // by an earlier release or by the operator is brought to the private
        // mode rather than trusted.  Throws std::runtime_error on failure.
        //
        // This is how a caller keeps a directory of private material private.
        // The files inside it are written 0600 by write_file_atomic(), which
        // protects their contents, but only the directory controls who may list
        // it and create entries in it: an open directory lets another user read
        // the names of the keys it holds, and -- worse -- replace a file in it
        // with one of their own.  The client's callsign key store is the caller
        // today.
        virtual void create_private_directory(const std::string& dir) const = 0;

        // Write `text` to `path` atomically and with owner-only access.  The
        // text goes to a temporary file in the destination's directory, which
        // is flushed to disk and then renamed over `path`, so a reader sees
        // either the complete old file or the complete new file and a crash
        // mid-write leaves the old file intact.  On POSIX the result has mode
        // 0600 (owner read/write only); on Windows it inherits its directory's
        // access control list.  The parent directory is created as needed.
        // Throws std::runtime_error on failure; on failure `path` is left
        // untouched and the temporary file is removed.
        virtual void write_file_atomic(const std::string& path,
                                       const std::string& text) const = 0;

        // Read the complete contents of the regular file at `path`, refusing
        // a file larger than `max_bytes`.  `caller` names the operation in the
        // error messages, which are "<caller>: cannot open <path> for reading",
        // "<caller>: cannot stat <path>: ...", "<caller>: not a regular file:
        // <path>", "<caller>: <path> exceeds the <n>-byte read limit", and
        // "<caller>: failed to read <path>".  Throws std::runtime_error on
        // failure.
        //
        // This exists rather than std::ifstream because on Windows a read
        // handle must allow delete sharing: write_file_atomic() replaces the
        // file by renaming a temporary over it, and MoveFileEx() refuses while
        // a reader holds the destination without FILE_SHARE_DELETE.  The
        // default implementation uses std::ifstream (correct on POSIX, where an
        // open file may be renamed over); WindowsPlatform overrides it with a
        // CreateFileA() handle carrying FILE_SHARE_DELETE.
        virtual std::string read_file_bounded(const std::string& path,
                                              std::size_t max_bytes,
                                              const char* caller) const;

        // The store's other filesystem operations are standard and are not
        // repeated here: removal is std::filesystem::remove(), and a directory
        // listing with each entry's type is a std::filesystem::directory_iterator
        // read through is_directory()/is_regular_file().  Only the operations
        // the standard library and Boost do not provide appear below.
        //
        // Open `path` for append and random read, creating it and any missing
        // parent directories as needed, and return the handle.  The file is
        // created with mode 0644 on POSIX, applied explicitly so the daemon's
        // restrictive umask does not narrow it; an existing file keeps its
        // mode, and an existing parent directory keeps its mode.  On Windows
        // the file inherits its directory's access control list.  The handle
        // is read/write, so it can be locked and read as well as appended to.
        // Throws std::runtime_error on failure.
        //
        // A path whose final component is a symbolic link is refused, never
        // followed, unless `allow_symlinks` says otherwise: every file this
        // opens is one the store created for itself, so a link at one of those
        // paths is either an operator's mistake or a redirect, and following it
        // would let a local attacker send a write (or a read) to a file the
        // operator did not choose (docs/hash-storage.md 7.3).  The refusal is
        // part of the open, not a check before it, so there is no window in
        // which the path could be swapped: POSIX passes O_NOFOLLOW, and Windows
        // -- whose CreateFile has no such flag -- opens the reparse point itself
        // (FILE_FLAG_OPEN_REPARSE_POINT) and refuses the handle it gets when the
        // file it names is one.  A refusal is a std::runtime_error naming the
        // path and the rule.  `allow_symlinks` set to true asks for the ordinary
        // filesystem behavior instead -- resolve the link and open the file it
        // names -- which no caller in the store asks for, because every store
        // file is one the store made itself.
        virtual std::unique_ptr<PlatformFile>
        open_for_append(const std::string& path,
                        bool allow_symlinks = false) const = 0;

        // Atomically replace `destination` with `source`, which must be on the
        // same filesystem.  A reader sees either the complete old destination
        // or the complete new one; a crash leaves one of the two.  POSIX uses
        // ::rename().  Windows uses MoveFileEx(MOVEFILE_REPLACE_EXISTING |
        // MOVEFILE_WRITE_THROUGH), the write-through flag making the directory
        // entry change durable before the call returns.  std::filesystem's
        // rename() is not used because it can offer neither the Windows
        // write-through nor the pairing with sync_directory() below.  Throws
        // std::runtime_error on failure, leaving both files as they were.
        virtual void rename_file(const std::string& source,
                                 const std::string& destination) const = 0;

        // Whether renaming a directory requires every file inside it to be
        // closed first.  POSIX ::rename() only changes the directory entry, so
        // open files inside it do not block the rename and this is false.
        // Windows MoveFileEx() on a directory fails with ERROR_ACCESS_DENIED
        // while a handle to a file inside it is open, so this is true there:
        // a caller that holds a handle inside a directory it is about to
        // rename (store restore holds writer.lock inside the root it swaps)
        // must release it around the rename.
        virtual bool directory_rename_requires_closed_files() const = 0;

        // Flush the directory `path`'s entries to stable storage, so that a
        // rename or a file creation in it survives a power loss.  This pairs
        // with rename_file(): the checkpoint renames nodes.tmp over
        // nodes.dqvn and then syncs the directory.  POSIX opens the directory
        // and fsync()s it.  Windows has no directory flush and returns
        // immediately, because rename_file() is already write-through there.
        // Throws std::runtime_error on failure.
        virtual void sync_directory(const std::string& path) const = 0;

        // The space this process may still write on the filesystem that holds
        // `path`, in bytes: the figure the store's free-space guard compares
        // against `node.storeMinFreeMiB` (docs/hash-storage.md 7.3, 16.6).  It
        // is the space available to an unprivileged process, not the space the
        // filesystem has in total, so a reserve an administrator keeps is
        // already excluded.  POSIX reads it with `::statvfs()`, Windows with
        // `::GetDiskFreeSpaceEx()`.  `path` may name a file or a directory, and
        // it must exist.  Throws std::runtime_error when the query fails, which
        // a missing path is.
        //
        // TEST SEAM: when the environment variable DQVN_TEST_FREE_SPACE_BYTES
        // holds a non-negative integer, that value is reported instead of the
        // filesystem's.  A store below its floor cannot be arranged in CI by
        // filling a filesystem, so the tests set the variable through
        // dqvn_test::env_set() (lib/tests/support) and put a store below the
        // floor with it; every implementation honors it through
        // free_space_bytes_override() below, so the seam has one definition.
        virtual uint64_t free_space_bytes(const std::string& path) const = 0;

        // The value of the DQVN_TEST_FREE_SPACE_BYTES override described above,
        // or std::nullopt when the variable is unset, empty, or not a
        // non-negative integer.  A value that does not parse is ignored rather
        // than fatal: this is a test seam, and a typo in it must not become a
        // store that cannot open.
        static std::optional<uint64_t> free_space_bytes_override();

        // TEST SEAM: when the environment variable DQVN_TEST_DISABLE_FSYNC is
        // set to a non-empty value other than "0", PlatformFile::sync() and
        // sync_directory() return without calling the OS flush.  The tests
        // create many short-lived stores and nodes, and the durability the
        // flush buys is against a power loss, which a test cannot stage; the
        // writes still reach the filesystem's page cache and every test reads
        // back exactly what it wrote.  Every implementation honors this same
        // predicate, so the seam has one definition.
        static bool sync_disabled_for_test();

        // Restrict `path` to owner read/write access (mode 0600 on POSIX).
        // Returns true on success and false on failure, leaving errno set on
        // POSIX; this form does not throw, so it is usable where an exception
        // is not allowed (the logging sink's file-open handler).  On Windows the
        // file's access control list is replaced with one entry for the current
        // user (a protected DACL, so no inherited entries are added back), which
        // is the equivalent of 0600.
        virtual bool make_file_private(const std::string& path) const = 0;

        // True when `path` is accessible to its owner alone: on POSIX, when its
        // permission bits grant nothing beyond owner read and write, so no
        // group or other user can read or modify it.  On Windows, when every
        // access-allowed entry in the file's DACL names the current user (a
        // null DACL grants everyone, so it is not private).  A file that cannot
        // be examined is reported as private, leaving a later open() to fail or
        // succeed on its own.
        virtual bool file_is_private(const std::string& path) const = 0;

        // The inverse of make_file_private(): give `path` the ordinary access a
        // file that holds no secret has, owner read/write and read for everyone
        // else (mode 0644 on POSIX, so file_is_private() is false afterwards).
        // On Windows the file's access control list is replaced with read access
        // for Everyone and full access for the current user (a protected DACL,
        // so no inherited entries are added back), which is the equivalent of
        // 0644 and likewise not private.
        //
        // Returns true on success and false on failure, leaving errno set on
        // POSIX, as make_file_private() does.  A caller uses this for a file
        // whose contents are public -- a callsign signing key's public key, which
        // travels in the clear on the network -- so that an operator, a backup
        // tool or another component running as a different user can read it.
        // It is not a way to publish a private key: nothing here decides that a
        // file may be shared, and a caller must have established it before
        // calling.
        virtual bool make_file_public(const std::string& path) const = 0;

        // True when the process runs with superuser privileges: on POSIX, when
        // its effective user ID is 0.  Windows returns false, since an
        // administrator token does not bypass file permissions the way root
        // does.  Tests use this to skip permission-denial cases root bypasses.
        virtual bool is_root() const = 0;

        // True when standard output is an interactive terminal: a person is
        // watching it, so a command may prefer its human-readable output to a
        // format meant for a program to parse.  False when standard output is
        // a regular file or a pipe -- redirection, a pipeline, or a capture by
        // a test or a supervisor -- and false when it cannot be examined.
        //
        // Implemented with ::isatty(STDOUT_FILENO) on POSIX and
        // ::_isatty(::_fileno(stdout)) on Windows.
        virtual bool stdout_is_terminal() const = 0;

        // Parse the leading portion of `input` as a timestamp described by
        // `format`, filling `result` with the broken-down time.  `format` uses
        // POSIX strptime(3) conversions (e.g. "%Y-%m-%d %H:%M:%S"); only the
        // fields named by `format` are set, so callers should zero-initialize
        // `result` first.  Returns the number of characters of `input`
        // consumed by the parse, or 0 if `input` does not match `format`.
        // As with POSIX strptime, the format need not consume the whole
        // string: trailing characters are simply not examined, and out-of-range
        // field values (e.g. month 13) cause the whole parse to fail.
        //
        // Implemented with ::strptime() on Linux and macOS, and with
        // std::get_time() on Windows.  Where the two differ, POSIX strptime
        // behavior is the contract; the Windows implementation is a best-effort
        // approximation of it.
        virtual size_t strptime(const std::string& input,
                                const std::string& format,
                                struct tm& result) const = 0;

        // Convert the broken-down UTC time in `tm` to seconds since the Unix
        // epoch (time_t).  Like mktime(), the fields are normalized into their
        // calendar range and tm_wday/tm_yday are filled in; but unlike
        // mktime() the conversion is done in UTC and the local timezone is
        // never consulted, so the result is independent of the process's TZ
        // setting.  Returns (time_t)-1 if the time cannot be represented.
        // `tm_isdst` is ignored.
        //
        // Implemented with the BSD-origin timegm() (available in glibc and
        // macOS libc) on Linux and macOS, and with an arithmetic proleptic
        // Gregorian conversion on Windows (whose CRT only covers 1970-3000, so
        // it cannot represent the pre-epoch dates the signed timestamps allow).
        virtual time_t timegm(struct tm& tm) const = 0;

        // Convert `timestamp` (seconds since the Unix epoch, signed so dates
        // before 1970 are negative) to the broken-down UTC time, filling
        // `result`.  This is the inverse of timegm(): the field layout matches
        // what timegm() accepts back, and tm_wday/tm_yday are filled in.
        // Returns true on success and false if `timestamp` cannot be
        // represented as a UTC calendar time (in which case `result` is left
        // unspecified).
        //
        // Implemented with ::gmtime_r() on Linux and macOS, and with an
        // arithmetic proleptic Gregorian conversion on Windows (whose CRT only
        // covers 1970-3000).
        virtual bool gmtime(int64_t timestamp, struct tm& result) const = 0;

        // All public (globally routable) IPv4 and IPv6 addresses configured on
        // the host's network interfaces, in the order the OS reports them,
        // deduplicated.  Private (RFC 1918 and carrier-grade NAT), link-local,
        // loopback, multicast, and other addresses that are by definition
        // non-routable are excluded; see PublicIpAddress.h for the exact
        // ranges.  If the host has no public IPv4 address on any interface,
        // the address reported by the external service https://api.ipify.org/
        // is appended, so on success the result always contains a public IPv4
        // address.
        //
        // Implemented with getifaddrs() on Linux and macOS, and with
        // GetAdaptersAddresses() on Windows.
        //
        // Throws std::runtime_error if the interface list cannot be
        // enumerated, or if the ipify fallback is needed and the lookup fails.
        virtual std::vector<std::string> public_ip_addresses() const = 0;

        // Resolve `hostname` to every IP address in its DNS A and AAAA
        // records, in the resolver's order, via getaddrinfo() with
        // ai_family AF_UNSPEC.  The addresses carry no port: callers pair them
        // with the destination port (e.g. a network's default node port)
        // separately, so the wrapper does not resolve a service name.  A
        // lookup failure -- the name does not exist, the resolver is
        // unreachable, or the name has no A or AAAA record -- throws
        // std::runtime_error; callers for which seeding is best-effort catch
        // it and warn.
        //
        // Implemented with ::getaddrinfo() on Linux and macOS (netdb.h), and
        // with the Winsock ::getaddrinfo() on Windows, which additionally
        // requires WSAStartup() to have initialized Winsock first.
        virtual std::vector<boost::asio::ip::address> resolve_dns(
            const std::string& hostname) const = 0;

        // Detach the process from the invoking terminal and run it as a
        // background daemon.  A daemon has no controlling terminal, runs from a
        // stable working directory, uses a restrictive umask rather than the
        // caller's, and holds no inherited file descriptors, so it survives the
        // shell session that launched it.
        //
        // Linux and macOS follow the classic POSIX recipe: fork and have the
        // parent exit, create a new session with setsid(), fork again so the
        // process is not a session leader (and so cannot reacquire a
        // controlling terminal), chdir to "/", set a restrictive umask, and
        // close every file descriptor, reopening stdin, stdout, and stderr on
        // /dev/null.  On return the caller runs in the daemonized process with
        // its streams pointing at /dev/null.
        //
        // Windows has no fork() or process-session concept.  A background
        // process is created by relaunching the current executable detached
        // (DETACHED_PROCESS) and letting the original process exit.  This
        // method checks the DQVN_DAEMONIZED environment variable: if set, the
        // process is the detached child and daemonize() returns immediately; if
        // unset, the method spawns the detached child (which inherits the
        // variable, set here) and never returns, because the calling process
        // terminates.  Callers treat daemonize() as "continue here as the
        // daemon, or this process has exited."
        //
        // The POSIX path forks, so call daemonize() early, before starting
        // threads: a fork in a multithreaded process leaves only the calling
        // thread running in the child.
        //
        // Throws std::runtime_error if the process cannot be detached (a failed
        // fork, setsid, or chdir on POSIX, or a failed spawn on Windows).
        virtual void daemonize() const = 0;

        // Install a trigger that runs `handler` when an operator asks the
        // running process to dump diagnostic information, and return a handle
        // that keeps the trigger installed.  The caller is a long-running
        // daemon with its own log; the point of the trigger is to let an
        // operator take a diagnostic snapshot on demand, without restarting
        // the process or turning up the log level in advance.
        //
        // Linux and macOS implement the trigger with SIGUSR1: an operator runs
        // `kill -USR1 <pid>` and `handler` runs.  SIGUSR1's default disposition
        // is to terminate the process, so installing the trigger replaces that
        // disposition; a process that has not installed one must not be sent
        // SIGUSR1.
        //
        // `handler` is dispatched on an `io` thread, not in signal context:
        // Boost.Asio installs the underlying signal handler and reports the
        // signal through the io_context, so `handler` may log, allocate, and
        // take locks.  It should still be brief, because it runs on the event
        // loop, which dispatches nothing else while it runs.  An exception that
        // escapes `handler` propagates out of io_context::run(); a caller that
        // must survive a failed dump catches it itself.
        //
        // Windows has no user-defined signal: SIGUSR1 does not exist there,
        // and Boost.Asio's signal_set (built on the C runtime's signal())
        // accepts only SIGINT, SIGTERM, and SIGBREAK.  The Windows
        // implementation therefore uses a named kernel event instead of a
        // signal: it registers the event for this process's pid, named by
        // WindowsPlatform::trigger_event_name(kTriggerDiagnosticDump, pid) --
        // "dqvn-node-dump-<pid>" in the Local\ namespace -- with an access
        // control list that admits the current user alone.  A caller asks for
        // the dump the way `kill -USR1 <pid>` does on POSIX: it constructs a
        // WindowsNamedEvent with Scope::Local and raises that name.  The
        // event is delivered on an io thread through io_context::post, so the
        // handler contract below is the same on both platforms.  Each trigger
        // kind has its own event name, so this trigger coexists with future
        // triggers (clean shutdown, configuration reload, ...) in one
        // process; installing the same kind twice fails until the first
        // handle is destroyed.
        //
        // `io` must outlive the returned handle.  The trigger stays installed
        // for as long as the handle is alive; destroying the handle uninstalls
        // it.  Throws std::invalid_argument if `handler` is empty, and
        // std::runtime_error if the trigger cannot be installed (the signal
        // cannot be registered, the event cannot be created, or the platform
        // has no implementation).
        virtual std::unique_ptr<TriggerHandle>
        install_diagnostic_trigger(boost::asio::io_context& io,
                                   std::function<void()> handler) const = 0;

        // Ask the process `target_pid`, this process by default, to write the
        // diagnostic snapshot its install_diagnostic_trigger() handler builds.
        // This is the sending half of that trigger, and what an operator's tool
        // calls instead of remembering that the request is SIGUSR1 on POSIX and
        // a named event on Windows: SIGUSR1 is sent on Linux and macOS, and the
        // named kernel event
        // WindowsPlatform::trigger_event_name(kTriggerDiagnosticDump, pid) --
        // "dqvn-node-dump-<pid>" in the Local\ namespace, which is what the
        // Windows implementation of the trigger registers -- is raised on
        // Windows.
        //
        // The request is asynchronous: the dump appears in the target's log a
        // moment after this returns true, once its event loop has run the
        // handler.  A target that has not installed the trigger answers exactly
        // like one that is not running at all, because nothing is listening:
        // the request returns false, and an operator sees no dump.  On POSIX
        // SIGUSR1's default disposition is to terminate the process, so a
        // process that never installed the trigger does not merely ignore this
        // request -- it dies from it, which is why only a process known to
        // install the trigger should be asked.
        //
        // Returns false when nothing is listening (no process with that pid, or
        // no installed trigger in it), the same as request_shutdown().  Throws
        // std::invalid_argument for a pid that cannot name one process, and
        // std::runtime_error when the target exists but refused the request
        // (SIGUSR1 to another user's process, or a Windows event that exists
        // but cannot be signalled).
        virtual bool request_diagnostic_dump(int64_t target_pid = self_pid()) const = 0;

        // Install a trigger that runs `handler` when another process asks this
        // one to shut down cleanly, and return a handle that keeps the trigger
        // installed.  The caller is a long-running daemon whose shutdown is
        // more than exiting: it has peers to say goodbye to and state to
        // persist, so the request has to arrive on the event loop, where that
        // work is safe to do, instead of taking the default action that ends
        // the process where it stands.
        //
        // `handler` receives a short description of what asked for the
        // shutdown, for the caller's log line and for the reason it gives
        // peers in its goodbye: "SIGINT" or "SIGTERM" on POSIX, and "shutdown
        // event" on Windows.  It is dispatched on an `io` thread, not in
        // signal context, and has the same contract as the diagnostic trigger's
        // handler (which see): keep it brief, and an exception that escapes it
        // propagates out of io_context::run().
        //
        // Linux and macOS implement this with a Boost.Asio signal_set watching
        // SIGINT and SIGTERM, the mechanism the daemon used directly before
        // this method existed: Ctrl-C from a terminal, and `kill <pid>` with
        // SIGTERM from a supervisor or an init script, both arrive here, and
        // installing the trigger replaces the default disposition (terminate)
        // of both.  The wait is re-armed after every delivery, so the trigger
        // stays live until its handle is destroyed.
        //
        // Windows has no cross-process SIGTERM -- the C runtime never
        // generates one, so Asio's signal_set can never see one -- so the
        // Windows implementation registers the named kernel event
        // WindowsPlatform::trigger_event_name(kTriggerCleanShutdown, pid) --
        // "dqvn-node-shutdown-<pid>" in the Local\ namespace, with an access
        // control list that admits the current user alone -- and delivers the
        // handler through io_context::post, so the handler contract is the
        // same as on POSIX.  A caller asks for the shutdown the way `kill
        // <pid>` does on POSIX: it constructs a WindowsNamedEvent with
        // Scope::Local and raises that name.  The event object exists only
        // while the returned handle is alive.
        //
        // The Windows trigger is a named event and nothing else: the console
        // control events (Ctrl-C, console close, logoff, system shutdown) are
        // not wired to it, so a foreground node on Windows is still stopped by
        // Ctrl-C without running this path.  That gap, and the ways to close
        // it, are covered in docs/windows-tests-porting.md.
        //
        // `io` must outlive the returned handle.  Throws std::invalid_argument
        // if `handler` is empty, and std::runtime_error if the trigger cannot
        // be installed (the signals cannot be registered, the event cannot be
        // created, or the platform has no implementation).
        virtual std::unique_ptr<TriggerHandle>
        install_shutdown_trigger(
            boost::asio::io_context& io,
            std::function<void(const std::string& reason)> handler) const = 0;

        // Ask the process `target_pid`, this process by default, to shut down
        // cleanly.  This is the sending half of install_shutdown_trigger(): it
        // sends SIGTERM on Linux and macOS and raises the clean-shutdown named
        // event on Windows, so whatever installed the trigger in the target
        // runs its shutdown handler.  A supervisor, a test harness, or an
        // operator's tool calls this to stop a running daemon, which may be any
        // process that installed the trigger and need not be one this process
        // started.
        //
        // The request is asynchronous: true means it was delivered, not that
        // the target has finished shutting down.  It returns false when nothing
        // is listening -- no process with that pid on POSIX, or no daemon with
        // that pid on Windows -- which is the normal outcome for a stop request
        // aimed at a process that has already exited, not an error.
        //
        // Throws std::invalid_argument when `target_pid` cannot name one
        // process this platform could signal: a zero or negative pid addresses
        // a process group on POSIX rather than a single process, and a value
        // above the platform's pid range would be truncated by the system call
        // and reach an unrelated process.  Throws std::runtime_error when the
        // target exists but refused the request (it belongs to another user),
        // so a caller can tell "nothing there" from "not allowed".
        //
        // Omitting the pid names this process, which is what a test or an
        // in-process caller wants; `self_pid()` is how the default reaches it.
        virtual bool request_shutdown(int64_t target_pid = self_pid()) const = 0;

        // Stop `target_pid`, this process by default, unconditionally: SIGKILL
        // on Linux and macOS, TerminateProcess on Windows.  This is the
        // escalation for a process that did not act on request_shutdown() (a
        // wedged or deaf daemon), and the tool-facing counterpart of it.  A
        // process stopped this way runs no cleanup: no handler, no goodbye to
        // peers, no flush of whatever state it held.
        //
        // The stop is asynchronous: true means it was delivered, not that the
        // target has finished exiting.  A process it stopped reports exit code
        // 137 -- the shell convention for a process killed by SIGKILL -- on
        // Windows too, where the code is one this implementation chooses
        // rather than one the kernel reports, so a caller's expectation does
        // not depend on the platform.
        //
        // Returns false when there is nothing to stop (no process with that
        // pid, or one that has already exited), the same as
        // request_shutdown().  Throws std::invalid_argument for a pid that
        // cannot name one process, and std::runtime_error when the target
        // exists but refused the stop (it belongs to another user, or -- on
        // Windows -- the process could not be opened or terminated).
        virtual bool force_terminate(int64_t target_pid = self_pid()) const = 0;

        // The endpoint name of the local control channel for the store root
        // `root`, which both install_control_channel() and request_control()
        // derive their endpoint from.  POSIX returns "<root>/control.sock", or
        // a short "/tmp/dqvn-ctl-<128-bit hash of the canonical root>.sock"
        // when that path exceeds the platform's AF_UNIX path limit (103 bytes
        // on macOS, 107 on Linux), which a deep store root can.  Windows
        // returns a named pipe "\\.\pipe\dqvn-node-<id>", where <id> is a
        // 128-bit hash of the canonical root path.
        //
        // The name must be derivable from `root` alone, because that is all a
        // client such as dqvn-node-remote knows: the node's pid is not part of
        // it.  The hash is only a naming device, not a security boundary --
        // the endpoint itself admits the current user alone -- and a collision
        // between two roots would make the second node fail to create its
        // endpoint loudly rather than share one.  A name that cannot be
        // resolved to a canonical path falls back to the root string as given,
        // so the derivation itself does not fail.
        virtual std::string control_channel_name(const std::string& root) const = 0;

        // Install the local control channel for the store root `root`, and
        // return a handle that keeps it installed.  This is the node's half of
        // the operator channel (DQ16, docs/hash-storage.md 22.1).
        //
        // POSIX binds an AF_UNIX stream socket at control_channel_name(root),
        // restricting it to mode 0600 between bind() and listen(), so there is
        // no window in which another user can connect.  A stale socket left by
        // a crash is removed first; a non-socket entry at the path is an
        // error, never removed.  The root directory is created, whether or not
        // the endpoint ends up inside it.  Windows creates a named pipe whose
        // access control list admits the current user alone.  Either way the
        // endpoint is the authentication: no message content is trusted
        // beyond what the permissions already allow.
        //
        // The wire is one request line in each direction, one request per
        // connection, and it is the caller's to parse (normally one JSON
        // object per line).  `handler` receives the request with its trailing
        // newline removed and returns the response line, which the platform
        // sends followed by one LF and then closes the connection.  The
        // connection stays open until the handler returns, so a response is a
        // completion rather than an enqueue.  The handler may block: on POSIX
        // it runs on a thread running `io`, and on Windows it also runs on a
        // thread running `io`, so it has the caller's usual access to whatever
        // that thread services.  An exception escaping it closes the
        // connection without a response.  A request line longer than 1 MiB
        // (the JSON commands are far smaller) is refused the same way.
        //
        // `io` must outlive the returned handle.  Throws std::invalid_argument
        // if `handler` is empty, and std::runtime_error if the endpoint cannot
        // be created (another process holds it, the root directory cannot be
        // made, ...).
        virtual std::unique_ptr<ControlChannelHandle>
        install_control_channel(
            boost::asio::io_context& io,
            const std::string& root,
            std::function<std::string(const std::string& request)> handler) const = 0;

        // Send `request`, one line without the LF, to the control channel of
        // the store root `root`, wait for its response, and return that
        // response line with the LF removed.  This is the client half of
        // install_control_channel(), so a tool such as dqvn-node-remote does
        // not encode the platform's endpoint.
        //
        // The whole exchange is given `timeout_ms`, including waiting for a
        // busy node to finish an earlier request; a timeout throws
        // std::runtime_error.  A request that cannot be delivered because no
        // node is listening also throws std::runtime_error, with the system
        // message and the endpoint in the text, so the operator sees "no node"
        // rather than a hang.
        virtual std::string request_control(const std::string& root,
                                            const std::string& request,
                                            int timeout_ms = 30000) const = 0;

        // The operating system's own trust anchors: the CA certificates the
        // operator's platform trusts and updates, as DER-encoded X.509 blobs, in
        // the OS's order.
        //
        // This exists so a TLS connection can be validated against the system
        // store -- not a CA bundle shipped with dqvn or installed beside OpenSSL.
        // On Linux that is the distribution's bundle (read through OpenSSL's own
        // default paths, so SSL_CERT_FILE and SSL_CERT_DIR still apply); on macOS
        // it is the Keychain's system anchors; on Windows it is the machine and
        // current-user ROOT certificate stores.
        //
        // Returns an empty vector when the platform has no readable store (an
        // empty trust store simply fails every verification).  Throws
        // std::runtime_error when the store exists but cannot be read at all: the
        // caller logs it at error level and fails the connection, which is the
        // only mode that uses this method (DQ2).
        virtual std::vector<std::vector<uint8_t>> system_ca_certificates() const = 0;

        // The platform's own pid, for use as a default argument: the context a
        // default argument is evaluated in has no object, so it cannot call the
        // `pid()` member directly.  Equivalent to instance().pid().
        static int64_t self_pid();

        // The platform for the compile-time operating system.  This is the
        // only place the platform #ifdefs live; see Platform.cpp.
        static Platform& instance();
    };
}

#endif
