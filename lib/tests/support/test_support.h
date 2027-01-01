// (c)2027 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// Portable helpers for the test suites.
//
// The library, node, and client test suites spawn child processes, open
// loopback TCP sockets, and create scratch directories.  The POSIX calls they
// used to make directly (fork, pipe, select, socket, mkdtemp, ...) have no
// equivalent under mingw-w64, so each helper here is implemented per operating
// system behind this one header.  The tests include this header and never a
// platform header.
//
// The archive is built from lib/tests/support; see docs/windows-tests-porting.md
// for the rationale.  The public surface is deliberately small and
// line-oriented (the node and the tests speak newline-delimited JSON), timeouts
// are in milliseconds, and a timeout or a closed peer is reported by a return
// value rather than an exception wherever the caller must poll for it.

#ifndef DQVN_TEST_SUPPORT_H
#define DQVN_TEST_SUPPORT_H

// The socket family constants (AF_INET, AF_INET6) are passed to the helpers
// below, so the tests need the OS header that defines them.  Pulling it in here
// is what keeps every test source free of a platform include; winsock2.h must
// precede windows.h, which boost/asio's Windows headers also respect.
#if defined(_WIN32)
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <boost/asio/io_context.hpp>

namespace dqvn_test
{
    // -----------------------------------------------------------------
    // Asio io_context lifetime
    // -----------------------------------------------------------------

    // An io_context for one test, deliberately never destroyed.
    //
    // On Windows, destroying an io_context that owns a timer can leave Asio's
    // internal IOCP timer thread running against the freed context; the fault
    // then lands in a later, unrelated test, so the reported failing test
    // moves between runs.  The cause, the evidence and a standalone reproducer
    // are in lib/tests/asio/timer-thread-teardown.md.  Tests therefore allocate
    // a context and leak it.  A fresh context per call keeps tests isolated,
    // and the test binary exits shortly after its suite finishes, so the leak
    // is bounded; production keeps its long-lived context alive in the same
    // way.
    //
    // Do not wrap this in a smart pointer, and do not delete the result.  The
    // sanitizer build (make BUILD=san) suppresses this allocation by name in
    // lib/tests/lsan.supp, so a run under LeakSanitizer reports everything else
    // and nothing from here.
    inline boost::asio::io_context&
    io_context_for_test()
    {
        // Allocated and intentionally never freed.  Each call returns a new
        // context so tests do not share queued handlers; the leak lasts until
        // the test binary exits.
        return *new boost::asio::io_context();
    }

    // -----------------------------------------------------------------
    // Process
    // -----------------------------------------------------------------

    // The result of a command that ran to completion.
    struct CommandResult
    {
        int exit_code = -1;
        std::string out;
        std::string err;
    };

    // Run argv[0] with arguments argv[1:] and capture its stdout, stderr, and
    // exit code, waiting up to timeout_ms for the child to exit.  The child
    // inherits the caller's environment with `env` overlaid (each entry
    // replaces or adds one variable in the child only; the parent's environment
    // is never modified).  A failed spawn throws std::runtime_error; so does a
    // child that outlives timeout_ms.
    CommandResult run_command(const std::vector<std::string>& argv,
                              int timeout_ms = 30000,
                              const std::map<std::string, std::string>& env = {});

    // A child process whose stdout and stderr are captured as it runs.  For
    // long-running processes (the node daemon) that have no natural exit: the
    // caller pumps the streams, waits for expected output, and then stops it.
    class ChildProcess
    {
    public:
        // Spawn argv[0] with arguments argv[1:] and `env` overlaid on the
        // caller's environment.  Throws std::runtime_error if the spawn fails.
        explicit ChildProcess(const std::vector<std::string>& argv,
                              const std::map<std::string, std::string>& env = {});
        ~ChildProcess();

        ChildProcess(const ChildProcess&) = delete;
        ChildProcess& operator=(const ChildProcess&) = delete;
        ChildProcess(ChildProcess&& other) noexcept;
        ChildProcess& operator=(ChildProcess&& other) noexcept;

        // Pump both capture streams for up to timeout_ms and return true once
        // the combined stdout+stderr text contains `needle`.
        bool wait_for_output(const std::string& needle, int timeout_ms);

        // Pump both capture streams and poll for exit until the child has
        // exited and both streams reached end-of-file, or timeout_ms elapses.
        // Returns the exit code, or -1 on timeout.  A process stopped by a
        // signal reports 128 + signal number on POSIX.
        int wait_exit(int timeout_ms);

        // Stop the process: ask the platform for a clean shutdown
        // (dqvn::Platform::request_shutdown(): SIGTERM on POSIX, the
        // clean-shutdown named event on Windows), escalating to
        // dqvn::Platform::force_terminate() if it lingers.  Returns the exit
        // code.  A process that took the graceful request reports the code it
        // chose (0 for a dqvn daemon); one that had to be killed reports 137,
        // the code force_terminate() gives a process it stopped, on either
        // platform.
        int terminate(int timeout_ms);

        // Pump the capture streams for up to timeout_ms (and check once for
        // exit), so out()/err() are current.  Useful before asserting that a
        // line did NOT appear (the wait is what the assertion costs).
        void pump(int timeout_ms);

        // Poll for exit once without blocking; records the exit code and
        // clears running() if the child has gone.
        void poll_exit();

        // Append whatever the child has written so far without waiting for
        // more, and check once for exit.  Cheap enough to call on every step of
        // a poll loop; this is what drain_active_child() calls for a spawn on
        // this thread.
        void drain();

        bool running() const;
        long pid() const;
        int exit_code() const;

        // The captured output so far, pumped first so it is current.
        const std::string& out();
        const std::string& err();

    private:
        class Impl;
        Impl* impl_;
    };

    // Drain the capture streams of every ChildProcess spawned on this thread,
    // without waiting: one non-blocking turn of each one's io_context.
    //
    // A child's stdout and stderr are captured through pipes, and a pipe holds
    // a bounded amount of data.  A child that logs synchronously -- the node
    // under --logstderr writes a line per connection and flushes it -- blocks
    // inside write() once the pipe is full, and then stops serving.  A test
    // that is waiting on a socket for that child's reply would wait until its
    // timeout and fail with an unrelated message.  Windows makes this easy to
    // hit: Boost.Asio creates the capture pipe 8 KiB, while a Linux pipe is
    // 64 KiB and grows.
    //
    // So a ChildProcess registers itself here when it is spawned, and the
    // blocking socket waits in this library call this function between polls.
    // A test therefore does not have to remember to pump: the drain happens
    // wherever the wait is.  Registration is per thread, because a child's
    // capture state must only be touched by the thread that spawned it; a
    // socket wait on another thread (a test's peer thread) then simply does
    // not drain, which is safe.
    void drain_active_child();

    // Sleep for `ms` milliseconds.  Portable replacement for usleep().
    void sleep_ms(int ms);

    // This process's id.
    long process_id();

    // Whether a process with `pid` can still run.  Works for a process this
    // test did not spawn (the daemonized node), which Boost.Process cannot wait
    // on.  On POSIX a zombie awaiting reaping counts as terminated.  On Windows
    // the answer is about the pid rather than the process: reaping releases the
    // pid and the system hands it to the next process it creates, so this can
    // report a child that has exited as still running.  A test that holds the
    // child should ask ChildProcess::running() instead, which is answered from
    // the handle it kept.
    bool process_exists(long pid);

    // Ask the process at `pid` to shut down gracefully and wait up to
    // timeout_ms for it to go away.  The request is the platform's own
    // (dqvn::Platform::request_shutdown(): SIGTERM on POSIX, the clean-shutdown
    // named event on Windows), and a process that does not act on it is killed.
    // Returns true once the process is gone.
    bool terminate_process(long pid, int timeout_ms);

    // Asking a process to do something -- shut down, write a diagnostic dump --
    // is not wrapped here: the calls are dqvn::Platform::request_shutdown(),
    // request_diagnostic_dump() and force_terminate(), which are one call each
    // and work the same way on every platform, so a test calls them directly.

    // -----------------------------------------------------------------
    // Sockets (TCP)
    // -----------------------------------------------------------------

    // A listening socket.  `family` is AF_INET or AF_INET6 (from the platform
    // header included above).
    class TcpListener
    {
    public:
        // Bind a listener on the loopback interface.  A port of 0 lets the
        // kernel pick one (read it back with port()).  Throws
        // std::runtime_error if the bind or listen fails.
        explicit TcpListener(int family, uint16_t port = 0, int backlog = 4);
        TcpListener(const TcpListener&) = delete;
        TcpListener& operator=(const TcpListener&) = delete;
        ~TcpListener();

        // The port the listener is bound to.
        uint16_t port() const;

        // Accept one connection, waiting up to timeout_ms.  Returns false on
        // timeout or error.
        bool accept_one(int timeout_ms);

        // Read one newline-terminated line from the accepted connection, with
        // the trailing newline (and a CR before it) removed.  Bytes beyond the
        // newline are kept for the next call.  Throws std::runtime_error on
        // timeout or if the peer closes first.
        std::string recv_line(int timeout_ms);

        // As recv_line(), but returns std::nullopt on timeout or close instead
        // of throwing, for callers polling for a line that may not arrive.
        std::optional<std::string> try_recv_line(int timeout_ms);

        // Write `data` verbatim, retrying partial writes.  Throws
        // std::runtime_error if the peer has closed.
        void send_all(const std::string& data);

        // Write `data` followed by '\n'.
        void send_line(const std::string& data);

        // Close the accepted connection, keeping the listener open.
        void close_connection();

        // Close the listener and any accepted connection.
        void close();

    private:
        class Impl;
        Impl* impl_;
    };

    // A blocking TCP client.  Both constructors connect synchronously and throw
    // std::runtime_error if no connection can be made.
    class TcpClient
    {
    public:
        // Connect to the given loopback family and port, retrying briefly on
        // connection-refused while a freshly spawned server brings its listener
        // up.
        TcpClient(int family, uint16_t port);

        // Resolve `host` (a name, IPv4 address, or IPv6 literal) and connect to
        // port, trying each resolved address in turn.
        TcpClient(const std::string& host, uint16_t port);

        TcpClient(const TcpClient&) = delete;
        TcpClient& operator=(const TcpClient&) = delete;
        ~TcpClient();

        // Write `data` verbatim, retrying partial writes.  Throws
        // std::runtime_error if the peer has closed.
        void send_all(const std::string& data);

        // Write `data` followed by '\n'.
        void send_line(const std::string& data);

        // As send_all(), but returns the number of bytes written and stops (no
        // throw) when the peer has closed.  For senders that treat a closed
        // peer as an expected outcome.
        std::size_t try_send_all(const std::string& data);

        // Read whatever arrives within timeout_ms into the returned string.
        // Returns an empty string on timeout or close.
        std::string read_some(int timeout_ms);

        // Read one line; the trailing newline is removed.  Throws on
        // timeout/close.
        std::string recv_line(int timeout_ms = 3000);

        // As recv_line(), returning nullopt on timeout/close.
        std::optional<std::string> try_recv_line(int timeout_ms);

        // Send a FIN in both directions without closing the handle.
        void shutdown();

        void close();

    private:
        class Impl;
        Impl* impl_ = nullptr;
    };

    // An ephemeral loopback port that nothing is listening on: bind port 0,
    // read the assignment back, and close.  The port is free only at the
    // moment it is returned, so use it immediately.
    uint16_t pick_free_port();

    // Whether the host has a usable IPv6 loopback (probed by connecting to ::1
    // on an unused port and accepting connection-refused or access-denied).
    bool ipv6_loopback_available();

    // -----------------------------------------------------------------
    // Temporary directories
    // -----------------------------------------------------------------

    // A unique scratch directory beneath the system temp directory, removed
    // when the object goes out of scope.  Creation is create-and-retry on a
    // random name, so two runs (or two users) on one host never collide.
    class TempDir
    {
    public:
        explicit TempDir(const std::string& prefix);
        ~TempDir();

        TempDir(const TempDir&) = delete;
        TempDir& operator=(const TempDir&) = delete;

        const std::filesystem::path& path() const;

    private:
        std::filesystem::path path_;
    };

    // -----------------------------------------------------------------
    // Temporary files
    // -----------------------------------------------------------------

    // Create a uniquely named empty file inside `directory` and return its
    // full path in `path`.  The name is `prefix` followed by a random token and
    // then `suffix`, so callers that need a particular extension (a ".pem" for
    // a key loader, a ".json" for a cache file) get one while the file itself
    // is unique.  Creation is exclusive: a name that already exists is retried
    // with a new token, so two tests, two runs, or two users can share one
    // directory without overwriting each other's files.
    //
    // This is the portable stand-in for mkstemps(), which is not available on
    // every supported platform.  The file is created owner-only (0600 on
    // POSIX; the default Windows ACL on that platform) and closed, ready for
    // the caller to write through its path.  Returns false when no unique name
    // could be created.  Throws nothing; a caller that cannot proceed reports
    // the false.
    bool create_unique_file(const std::filesystem::path& directory,
                            const std::string& prefix,
                            const std::string& suffix,
                            std::filesystem::path& path);

    // -----------------------------------------------------------------
    // Symbolic links
    // -----------------------------------------------------------------

    // Create a symbolic link at `link_path` whose stored target is `target`
    // (the target is not resolved first, so it need not exist).  Returns false
    // when the platform or environment refuses: creating a symbolic link on
    // Windows requires SeCreateSymbolicLinkPrivilege or Developer Mode, so the
    // symlink tests skip there rather than fail.  The directory form of the
    // link is used when `target` resolves to a directory, which Windows
    // requires and POSIX does not distinguish.
    bool create_symlink(const std::filesystem::path& target,
                        const std::filesystem::path& link_path);

    // -----------------------------------------------------------------
    // Environment
    // -----------------------------------------------------------------

    // The value of environment variable `name`, or nullopt when it is unset.
    // An empty value is reported as an empty (not absent) string.
    std::optional<std::string> env_get(const char* name);

    // Set a variable in the calling process's environment.  Returns false on
    // failure.
    bool env_set(const char* name, const std::string& value);

    // Remove a variable from the calling process's environment.  Returns false
    // on failure.
    bool env_unset(const char* name);

    // -----------------------------------------------------------------
    // Skipped tests
    // -----------------------------------------------------------------

    // Mark the test that is running as skipped, for `reason`, and return from
    // the test.  The runner prints SKIP instead of PASS and the run still
    // succeeds.  Use it where a capability check shows the test has nothing to
    // exercise on this host: no POSIX mode bits, no IPv6 loopback, symlinks
    // forbidden, and so on.  Return immediately after calling it; a test that
    // records a skip and then fails is still reported as a failure.
    void skip(const std::string& reason);

    // The runner's side of skip(): when the test that just ended called
    // skip(), returns true and sets `reason` to the text it gave.  Clears the
    // recorded state either way, so each test starts with no skip pending.
    bool take_skip_reason(std::string& reason);

    // -----------------------------------------------------------------
    // File mode policy
    // -----------------------------------------------------------------

    // Whether the platform has POSIX-style file mode bits that the permission
    // tests can assert on.  False on Windows, where access is governed by ACLs,
    // so those tests skip there.
    bool has_posix_file_modes();

    // The permission bits of `path` (mode & 07777), or 07777 when the file
    // cannot be inspected.  Only meaningful when has_posix_file_modes() is true.
    unsigned long file_mode_bits(const std::filesystem::path& path);

    // Change the mode bits of `path` to `mode` (must include the file type
    // bits' absence; 0644 and 0700 are the forms used).  Returns false on
    // failure.  Only meaningful when has_posix_file_modes() is true.
    bool set_file_mode(const std::filesystem::path& path, unsigned long mode);

    // Grant other users access to `path` (0644 on POSIX; a DACL entry for
    // Everyone on Windows).  The privacy tests use this to make a file
    // non-private, then confirm the next write through the platform helper
    // tightens it again.  Returns false on failure.
    bool make_file_shared(const std::filesystem::path& path);

    // -----------------------------------------------------------------
    // Test certificates
    // -----------------------------------------------------------------

    // A certificate and its private key, both PEM, plus the certificate's DER
    // encoding for test assertions that want to parse or compare bytes.
    struct TestCert
    {
        std::string cert_pem;
        std::string key_pem;
        std::vector<uint8_t> cert_der;
    };

    // A self-signed certificate for `common_name`, valid for `days`, with the
    // given DNS and IP subjectAltNames.  A negative `days` produces an
    // already-expired certificate.  Uses an EC P-256 key: key generation is
    // fast enough that every TLS test can make its own.  Throws
    // std::runtime_error if libcrypto fails.
    TestCert make_self_signed_cert(const std::string& common_name,
                                   const std::vector<std::string>& dns_sans,
                                   const std::vector<std::string>& ip_sans,
                                   int days = 3650);

    // An extension to add to a generated test certificate.  `oid` is a numeric
    // dotted OID, `value` is the raw extnValue OCTET STRING content (not
    // re-encoded), and `critical` sets the extension's critical flag.
    struct TestCertExtension
    {
        std::string oid;
        bool critical = false;
        std::string value;
    };

    // Signature digest for make_test_certificate().  SHA-256 is the normal
    // modern choice; SHA-1 and MD5 exist so chain-verifier tests can prove
    // that legacy certificate signatures are rejected.
    enum class TestCertDigest
    {
        sha256,
        sha1,
        md5,
    };

    // Options for make_test_certificate(): subject CN plus extra subject
    // attributes by numeric OID, raw extensions, an unsigned big-endian serial
    // magnitude (empty defaults to {1}), explicit UTC validity bounds, subject
    // key (RSA by key_bits, or an EC key on ec_curve when non-empty), and an
    // optional issuer certificate/key (empty means self-signed).
    struct TestCertOptions
    {
        std::string common_name;
        std::vector<std::pair<std::string, std::string>> subject_attributes;
        std::vector<TestCertExtension> extensions;
        std::vector<uint8_t> serial;
        int64_t not_before = 1767225600;    // 2026-01-01T00:00:00Z
        int64_t not_after = 1798761600;     // 2027-01-01T00:00:00Z
        int key_bits = 1024;
        // When non-empty, the subject key is an EC key on this named curve
        // (for example "secp384r1") instead of an RSA key of key_bits.
        std::string ec_curve;
        std::string issuer_cert_pem;
        std::string issuer_key_pem;
        TestCertDigest digest = TestCertDigest::sha256;

        // Standard X.509v3 extension configuration strings (OpenSSL
        // X509V3_EXT_conf_nid syntax).  Empty omits the extension.  For
        // example "critical,CA:TRUE" or "critical,CA:TRUE,pathlen:0" for
        // basic_constraints, and "critical,keyCertSign,cRLSign" for key_usage.
        std::string basic_constraints;
        std::string key_usage;

        // Generate a Subject Key Identifier extension (SHA-1 of the subject
        // public key bit string) and an Authority Key Identifier extension
        // (issuer SKI plus issuer serial).  When aki_keyid_override is
        // non-empty it is used as the AKI keyIdentifier instead, for
        // mismatch tests.
        bool add_ski = false;
        bool add_aki = false;
        std::vector<uint8_t> aki_keyid_override;
    };

    // Build a test certificate with an explicit RSA or EC subject key and sign
    // it with the selected digest: self-signed when issuer_cert_pem/
    // issuer_key_pem are empty, otherwise signed by that issuer.  Returns the
    // certificate in PEM and DER plus the subject (leaf) private key in PEM.
    // Throws std::runtime_error if libcrypto fails or the options are
    // malformed.
    TestCert make_test_certificate(const TestCertOptions& options);

} // namespace dqvn_test

#endif // DQVN_TEST_SUPPORT_H