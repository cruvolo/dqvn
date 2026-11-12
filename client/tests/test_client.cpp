// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: GPLv3 only
// SPDX-License-Identifier: GPL-3.0-only
//
// Black-box regression tests for the dqvn-client command-line program.
//
// Each test spawns the built client binary (DQVN_CLIENT_BIN) as a child
// process, captures its stdout, stderr, and exit code, and checks the result.
// The tests exercise the command-line surface (help, option validation, error
// paths), the configuration loading (--config selects an alternate file, and a
// bad file is rejected on stderr), and the JSON submission document
// (structure, determinism, and the two-sided hash collision the blind-matching
// protocol depends on).
//
// Signing keys are generated with the library (Ed25519KeyPair::generate) and
// written to throwaway files in the system temp directory, so a run needs no
// checked-in fixtures.  The child client is expected to find libdqvn.so through
// the LD_LIBRARY_PATH the build framework sets for the test process; the
// spawned child inherits it.

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <Base64.h>
#include <Identity.h>
#include <Message.h>
#include <Util.h>

#include <Bytes.h>
#include <crypto/Ed25519KeyPair.h>
#include <nlohmann/json.hpp>

#include <cppunit/CompilerOutputter.h>
#include <cppunit/Test.h>
#include <cppunit/TestFailure.h>
#include <cppunit/TestListener.h>
#include <cppunit/TestResult.h>
#include <cppunit/TestResultCollector.h>
#include <cppunit/extensions/HelperMacros.h>
#include <cppunit/extensions/TestFactoryRegistry.h>

namespace
{

// The result of running a command: its exit code plus captured stdout/stderr.
struct CommandResult
{
    int exit_code = -1;
    std::string out;
    std::string err;
};

// Run argv (argv[0] is the program path) and capture stdout, stderr, and the
// exit code.  The child's streams are piped and drained concurrently with
// select() so a chatty process cannot deadlock the parent.  A failed exec is
// surfaced as exit code 127 with the reason on stdout.  The optional `env`
// entries are set in the child before exec (they override any inherited value).
CommandResult
run_command(const std::vector<std::string>& argv,
            const std::map<std::string, std::string>& env = {})
{
    std::vector<char*> cargv;
    for (const std::string& arg : argv)
        cargv.push_back(const_cast<char*>(arg.c_str()));
    cargv.push_back(nullptr);

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0)
        throw std::runtime_error("run_command: pipe() failed");

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        throw std::runtime_error("run_command: fork() failed");
    }

    if (pid == 0) {
        // Child: wire stdout/stderr to the pipes, apply any env overrides, then
        // exec.  On failure report the reason and exit 127 (the convention for
        // "command not found").
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        for (const auto& kv : env) {
            if (::setenv(kv.first.c_str(), kv.second.c_str(), 1) != 0) {
                const std::string msg = "run_command: setenv(" + kv.first +
                                        ") failed: " + std::strerror(errno) + "\n";
                (void)!::write(STDOUT_FILENO, msg.data(), msg.size());
                ::_exit(127);
            }
        }
        ::execv(cargv[0], cargv.data());
        const std::string msg =
            "run_command: execv(" + argv[0] + ") failed: " +
            std::strerror(errno) + "\n";
        (void)!::write(STDOUT_FILENO, msg.data(), msg.size());
        ::_exit(127);
    }

    // Parent: close the write ends and drain both pipes nonblocking.
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    ::fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    ::fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);

    CommandResult result;
    bool out_open = true;
    bool err_open = true;
    while (out_open || err_open) {
        fd_set rfds;
        FD_ZERO(&rfds);
        int maxfd = -1;
        if (out_open) {
            FD_SET(out_pipe[0], &rfds);
            maxfd = out_pipe[0];
        }
        if (err_open) {
            FD_SET(err_pipe[0], &rfds);
            maxfd = std::max(maxfd, err_pipe[0]);
        }
        if (::select(maxfd + 1, &rfds, nullptr, nullptr, nullptr) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        char buf[4096];
        if (out_open && FD_ISSET(out_pipe[0], &rfds)) {
            const ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
            if (n > 0)
                result.out.append(buf, static_cast<size_t>(n));
            else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
                out_open = false;
        }
        if (err_open && FD_ISSET(err_pipe[0], &rfds)) {
            const ssize_t n = ::read(err_pipe[0], buf, sizeof(buf));
            if (n > 0)
                result.err.append(buf, static_cast<size_t>(n));
            else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
                err_open = false;
        }
    }
    ::close(out_pipe[0]);
    ::close(err_pipe[0]);

    int status = 0;
    ::waitpid(pid, &status, 0);
    if (WIFEXITED(status))
        result.exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status))
        result.exit_code = 128 + WTERMSIG(status);
    return result;
}

// Run the client binary with DQVN_CONFIG_HOME isolated to a throwaway
// directory, so a test can observe what the client writes (or does not write)
// to its config home without touching the real one.
CommandResult
run_client_in_config_home(const std::string& config_home,
                          const std::vector<std::string>& args)
{
    std::vector<std::string> argv;
    argv.push_back(DQVN_CLIENT_BIN);
    argv.insert(argv.end(), args.begin(), args.end());
    const std::map<std::string, std::string> env = {
        {"DQVN_CONFIG_HOME", config_home}};
    return run_command(argv, env);
}

bool
contains(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

// Read the whole of `path`, or "" if it does not exist.
std::string
read_file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return "";
    std::ostringstream contents;
    contents << in.rdbuf();
    return contents.str();
}

// A raw Ed25519 private key written to a throwaway temp file; the file is
// removed when the object goes out of scope.
class TempKeyFile
{
public:
    explicit TempKeyFile(const std::vector<uint8_t>& key_bytes)
    {
        static unsigned int counter = 0;
        path_ = std::filesystem::temp_directory_path() /
                ("dqvn-client-test-key-" + std::to_string(::getpid()) + "-" +
                 std::to_string(counter++) + ".bin");
        std::ofstream out(path_, std::ios::binary);
        if (!out)
            throw std::runtime_error("TempKeyFile: cannot open " + path_.string());
        out.write(reinterpret_cast<const char*>(key_bytes.data()),
                  static_cast<std::streamsize>(key_bytes.size()));
        out.close();
    }

    ~TempKeyFile()
    {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }

    TempKeyFile(const TempKeyFile&) = delete;
    TempKeyFile& operator=(const TempKeyFile&) = delete;

    std::string path() const { return path_.string(); }

private:
    std::filesystem::path path_;
};

// A throwaway configuration file with the given contents; removed on
// destruction.  The client tests run in the real config home, so an alternate
// --config file is needed to exercise the option without touching it.
class TempConfigFile
{
public:
    explicit TempConfigFile(const std::string& contents)
    {
        static unsigned int counter = 0;
        path_ = std::filesystem::temp_directory_path() /
                ("dqvn-client-test-config-" + std::to_string(::getpid()) + "-" +
                 std::to_string(counter++) + ".json");
        std::ofstream out(path_);
        if (!out)
            throw std::runtime_error("TempConfigFile: cannot open " + path_.string());
        out << contents;
        out.close();
    }

    ~TempConfigFile()
    {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }

    TempConfigFile(const TempConfigFile&) = delete;
    TempConfigFile& operator=(const TempConfigFile&) = delete;

    std::string path() const { return path_.string(); }

private:
    std::filesystem::path path_;
};

// A throwaway config home directory: the client under test resolves its
// config home here instead of the real one.  Removed on destruction.
class TempConfigHome
{
public:
    TempConfigHome()
    {
        static unsigned int counter = 0;
        path_ = std::filesystem::temp_directory_path() /
                ("dqvn-client-test-home-" + std::to_string(::getpid()) + "-" +
                 std::to_string(counter++));
        std::filesystem::create_directories(path_);
    }

    ~TempConfigHome()
    {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    TempConfigHome(const TempConfigHome&) = delete;
    TempConfigHome& operator=(const TempConfigHome&) = delete;

    std::string path() const { return path_.string(); }

private:
    std::filesystem::path path_;
};

// Run the client binary (DQVN_CLIENT_BIN) with the given arguments in a
// private config home, so a test never reads or writes the operator's real
// configuration directory.  A fresh home per call also lets two users run the
// suite on one host without stepping on each other.
CommandResult
run_client(const std::vector<std::string>& args)
{
    const TempConfigHome home;
    return run_client_in_config_home(home.path(), args);
}

// URL-safe base64 (no padding) uses only the standard alphabet plus '-' and
// '_'; the client never emits padding.
bool
is_base64url(const std::string& s)
{
    if (s.empty())
        return false;
    for (char c : s) {
        const bool alnum =
            (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9');
        if (!alnum && c != '-' && c != '_')
            return false;
    }
    return true;
}

// A valid submission document parsed from the client's stdout: a JSON array of
// three flat qso_v1 payloads (one per timestamp bucket), each with a URL-safe
// base64 matchHash, an AES payload of the form iv:ciphertext:tag, a keypart,
// and the Ed25519 signature and SPKI PEM public key.
void
check_submission_shape(const nlohmann::json& subs)
{
    CPPUNIT_ASSERT(subs.is_array());
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), subs.size());

    for (const auto& sub : subs) {
        CPPUNIT_ASSERT(sub.is_object());
        // The payload is flat: no nested variants array.
        CPPUNIT_ASSERT(!sub.contains("hashedQsoVariants"));
        CPPUNIT_ASSERT(sub.contains("matchHash"));
        CPPUNIT_ASSERT(is_base64url(sub["matchHash"].get<std::string>()));
        CPPUNIT_ASSERT(sub.contains("version"));
        CPPUNIT_ASSERT_EQUAL(0, sub["version"].get<int>());
        CPPUNIT_ASSERT(sub.contains("payload"));
        CPPUNIT_ASSERT(sub.contains("keypart"));
        CPPUNIT_ASSERT(is_base64url(sub["keypart"].get<std::string>()));

        // The payload is base64url iv:ciphertext:tag, three segments.
        const std::string payload = sub["payload"].get<std::string>();
        size_t sep_count = 0;
        for (char c : payload)
            sep_count += (c == ':');
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(2), sep_count);
        CPPUNIT_ASSERT(is_base64url(payload.substr(0, payload.find(':'))));
        CPPUNIT_ASSERT(is_base64url(payload.substr(payload.rfind(':') + 1)));

        CPPUNIT_ASSERT(sub.contains("signature"));
        // Ed25519 signatures are 64 bytes; unpadded URL-safe base64 is 86 chars.
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(86),
                             sub["signature"].get<std::string>().size());
        CPPUNIT_ASSERT(is_base64url(sub["signature"].get<std::string>()));

        CPPUNIT_ASSERT(sub.contains("publicKey"));
        CPPUNIT_ASSERT(contains(sub["publicKey"].get<std::string>(),
                                "-----BEGIN PUBLIC KEY-----"));
    }
}

// The canonical QSO used by the golden-values test: a fixed key, fixed
// callsigns, band, mode, time, and awards.  matchHash, keypart, signature, and
// publicKey are all deterministic for a given QSO and key, so the exact bytes
// can be checked against captured values.
void
run_canonical_submissions(const std::string& keyfile, CommandResult& result)
{
    result = run_client({
        "test-submission",
        "--no-discovery",
        "--quiet",
        "--mycall", "K1ABC",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
        "--awards", R"({"state":"CT"})",
        "--keyfile", keyfile,
    });
}

// The standard 2026 ratchet salt, the one the shipped default config's "test"
// network carries, so a config file using it and the real config home (where
// the runs without --config hash) produce the same hashes for the same bucket
// geometry.
const char* const kStandardSalt2026 = "SALT_LTE_2026_OsF28YVFuHHpraRI";

// A minimal configuration file whose "test" network entry has the given
// bucket geometry and 2026 profile salt.  The RFC 7396 merge in Config keeps
// every other default (logDir, IRC, client keys); only the "networks" array
// is replaced wholesale, so the entry must carry its own defaultNodePort.
std::string
network_config(int bucket_size_min, int num_buckets, const std::string& salt2026)
{
    std::string s;
    s += "{\n";
    s += "  \"network\": \"test\",\n";
    s += "  \"networks\": [\n";
    s += "    {\n";
    s += "      \"name\": \"test\",\n";
    s += "      \"defaultNodePort\": 16230,\n";
    s += "      \"bucketSize_min\": " + std::to_string(bucket_size_min) + ",\n";
    s += "      \"numBuckets\": " + std::to_string(num_buckets) + ",\n";
    s += "      \"hashProfiles\": [\n";
    s += "        { \"first_year\": 0, \"last_year\": 2026, \"algorithm\": \"argon2id\",\n";
    s += "          \"params\": { \"version\": \"1.3\", \"iterations\": 2, \"memory_mib\": 512,\n";
    s += "                       \"parallelism\": 4, \"salt\": \"" + salt2026 + "\" } }\n";
    s += "      ]\n";
    s += "    }\n";
    s += "  ]\n";
    s += "}\n";
    return s;
}

} // namespace

// Suite for the top-level command-line surface: usage text and option routing.
class UsageSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(UsageSuite);
    CPPUNIT_TEST(testGlobalHelpListsCommands);
    CPPUNIT_TEST(testSubcommandHelpListsOptions);
    CPPUNIT_TEST(testVersionCommand);
    CPPUNIT_TEST(testVersionOption);
    CPPUNIT_TEST(testVersionIgnoresConfiguration);
    CPPUNIT_TEST_SUITE_END();

public:
    void testGlobalHelpListsCommands()
    {
        const CommandResult r = run_client({"--help"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "Usage:"));
        CPPUNIT_ASSERT(contains(r.out, "version"));
        CPPUNIT_ASSERT(contains(r.out, "test-submission"));
        CPPUNIT_ASSERT(contains(r.out, "--no-discovery"));
        CPPUNIT_ASSERT(contains(r.out, "--config"));
        CPPUNIT_ASSERT(contains(r.out, "--version"));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testSubcommandHelpListsOptions()
    {
        const CommandResult r = run_client({"test-submission", "--help"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "Usage:"));
        CPPUNIT_ASSERT(contains(r.out, "test-submission"));
        for (const char* opt : {"--mycall", "--theircall", "--utctime",
                                "--mode", "--band", "--awards", "--keyfile"}) {
            CPPUNIT_ASSERT_MESSAGE(std::string("help omits ") + opt,
                                   contains(r.out, opt));
        }
        CPPUNIT_ASSERT(contains(r.out, "--help"));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testVersionCommand()
    {
        // The version command is network-free: it prints the version on stdout
        // and exits before the configuration is loaded (no pre-init diagnostics
        // on stderr) or peer discovery starts, so it needs no --no-discovery.
        const CommandResult r = run_client({"version"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "dqvn-client"));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testVersionOption()
    {
        // --version is the global alias for the "version" command: identical
        // output and exit, also network-free.
        const CommandResult r = run_client({"--version"});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "dqvn-client"));
        CPPUNIT_ASSERT(r.err.empty());
    }

    void testVersionIgnoresConfiguration()
    {
        // The version command exits before the configuration is loaded, so even
        // a --config path that would otherwise be a fatal error is ignored.
        const TempConfigFile cfg("{ \"network\": ");
        const CommandResult r = run_client({"version", "--config", cfg.path()});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "dqvn-client"));
        CPPUNIT_ASSERT(r.err.empty());
    }
};

// Suite for invalid input: bad commands, missing options, unknown options, and
// malformed values all exit nonzero with a message on stderr.
class ErrorSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ErrorSuite);
    CPPUNIT_TEST(testNoCommand);
    CPPUNIT_TEST(testUnknownCommand);
    CPPUNIT_TEST(testMissingRequiredOption);
    CPPUNIT_TEST(testWrongCommandOption);
    CPPUNIT_TEST(testUnknownOption);
    CPPUNIT_TEST(testBadAwardsJson);
    CPPUNIT_TEST(testMissingKeyFile);
    CPPUNIT_TEST(testWrongSizeKeyFile);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNoCommand()
    {
        const CommandResult r = run_client({});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "no command specified"));
    }

    void testUnknownCommand()
    {
        const CommandResult r = run_client({"frobnicate"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "unknown command"));
        CPPUNIT_ASSERT(contains(r.err, "frobnicate"));
    }

    void testMissingRequiredOption()
    {
        // Omit --theircall; every QSO field except --awards is required.
        const CommandResult r = run_client({
            "test-submission",
            "--no-discovery",
            "--mycall", "K1ABC",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
            "--keyfile", "/nonexistent",
        });
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
        CPPUNIT_ASSERT(contains(r.out, "missing required option --theircall"));
    }

    void testWrongCommandOption()
    {
        // version takes no options; a test-submission option is rejected.
        const CommandResult r = run_client({"version", "--mycall", "K1ABC"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "not valid for the"));
        CPPUNIT_ASSERT(contains(r.err, "--mycall"));
    }

    void testUnknownOption()
    {
        const CommandResult r = run_client({"test-submission", "--frobnicate", "x"});
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.err, "--frobnicate"));
    }

    void testBadAwardsJson()
    {
        const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
        const CommandResult r = run_client({
            "test-submission",
            "--no-discovery",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
            "--awards", "not json at all",
            "--keyfile", key.path(),
        });
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
        CPPUNIT_ASSERT(contains(r.out, "not valid JSON"));
    }

    void testMissingKeyFile()
    {
        const CommandResult r = run_client({
            "test-submission",
            "--no-discovery",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
            "--keyfile", "/nonexistent/key.bin",
        });
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
        CPPUNIT_ASSERT(contains(r.out, "cannot open key file"));
    }

    void testWrongSizeKeyFile()
    {
        // A 16-byte key is not a valid Ed25519 private key.
        const TempKeyFile key(std::vector<uint8_t>(16, 0x42));
        const CommandResult r = run_client({
            "test-submission",
            "--no-discovery",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
            "--keyfile", key.path(),
        });
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
        CPPUNIT_ASSERT(contains(r.out, "must be 32 bytes"));
    }
};

// Suite for the submission document the test-submission command produces.
class SubmissionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SubmissionSuite);
    CPPUNIT_TEST(testValidSubmissionShape);
    CPPUNIT_TEST(testDeterministicHashesRotatingPayload);
    CPPUNIT_TEST(testTwoSidedMatch);
    CPPUNIT_TEST(testGoldenValues);
    CPPUNIT_TEST_SUITE_END();

public:
    void testValidSubmissionShape()
    {
        const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
        const CommandResult r = run_client({
            "test-submission",
            "--no-discovery",
            "--quiet",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--mode", "SSB",
            "--band", "20m",
            "--awards", R"({"state":"CT"})",
            "--keyfile", key.path(),
        });
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT(r.err.empty());
        const nlohmann::json sub = nlohmann::json::parse(r.out);
        check_submission_shape(sub);
    }

    void testDeterministicHashesRotatingPayload()
    {
        const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
        CommandResult r1;
        CommandResult r2;
        run_canonical_submissions(key.path(), r1);
        run_canonical_submissions(key.path(), r2);
        CPPUNIT_ASSERT_EQUAL(0, r1.exit_code);
        CPPUNIT_ASSERT_EQUAL(0, r2.exit_code);

        const nlohmann::json a = nlohmann::json::parse(r1.out);
        const nlohmann::json b = nlohmann::json::parse(r2.out);
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), a.size());
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), b.size());

        // matchHash, keypart, signature, and publicKey are deterministic.
        for (size_t i = 0; i < 3; ++i) {
            CPPUNIT_ASSERT_EQUAL(a[i]["signature"], b[i]["signature"]);
            CPPUNIT_ASSERT_EQUAL(a[i]["publicKey"], b[i]["publicKey"]);
            CPPUNIT_ASSERT_EQUAL(a[i]["matchHash"], b[i]["matchHash"]);
            CPPUNIT_ASSERT_EQUAL(a[i]["keypart"], b[i]["keypart"]);
        }

        // The payload is AES-GCM with a fresh random IV each run, so it must
        // differ between runs for at least one submission.
        bool any_different = false;
        for (size_t i = 0; i < 3 && !any_different; ++i)
            any_different = a[i]["payload"] != b[i]["payload"];
        CPPUNIT_ASSERT(any_different);
    }

    void testTwoSidedMatch()
    {
        // Two stations report the same QSO from opposite sides, five minutes
        // apart (clock skew), with band/mode written differently and differing
        // awards.  After normalization and 5-minute bucketing, the two
        // submissions must share a matchHash: that collision is the match.
        const TempKeyFile key_a(dqvn::crypto::Ed25519KeyPair::generate().private_key());
        const TempKeyFile key_b(dqvn::crypto::Ed25519KeyPair::generate().private_key());

        const CommandResult side_a = run_client({
            "test-submission",
            "--no-discovery",
            "--quiet",
            "--mycall", "K1ABC",
            "--theircall", "W2DEF",
            "--utctime", "2026-04-10T12:01:00Z",
            "--band", "20M",
            "--mode", "SSB",
            "--awards", R"({"state":"CT"})",
            "--keyfile", key_a.path(),
        });
        const CommandResult side_b = run_client({
            "test-submission",
            "--no-discovery",
            "--quiet",
            "--mycall", "W2DEF",
            "--theircall", "K1ABC",
            "--utctime", "2026-04-10 12:06:00",
            "--band", "20m",
            "--mode", "usb",
            "--awards", R"({"state":"NY"})",
            "--keyfile", key_b.path(),
        });
        CPPUNIT_ASSERT_EQUAL(0, side_a.exit_code);
        CPPUNIT_ASSERT_EQUAL(0, side_b.exit_code);
        CPPUNIT_ASSERT_MESSAGE(side_a.err, side_a.err.empty());
        CPPUNIT_ASSERT_MESSAGE(side_b.err, side_b.err.empty());

        const nlohmann::json sub_a = nlohmann::json::parse(side_a.out);
        const nlohmann::json sub_b = nlohmann::json::parse(side_b.out);

        std::set<std::string> hashes_a;
        std::set<std::string> hashes_b;
        for (const auto& sub : sub_a)
            hashes_a.insert(sub["matchHash"].get<std::string>());
        for (const auto& sub : sub_b)
            hashes_b.insert(sub["matchHash"].get<std::string>());

        std::vector<std::string> common;
        for (const std::string& h : hashes_a)
            if (hashes_b.count(h))
                common.push_back(h);
        CPPUNIT_ASSERT_MESSAGE("no shared matchHash between the two sides",
                               !common.empty());

        // The keys are different, so each side's keypart/signature/publicKey
        // differ; only the hashes collide.
        CPPUNIT_ASSERT(sub_a[0]["signature"] != sub_b[0]["signature"]);
        CPPUNIT_ASSERT(sub_a[0]["publicKey"] != sub_b[0]["publicKey"]);
    }

    void testGoldenValues()
    {
        // A fixed key (bytes 0..31) makes the deterministic fields checkable
        // against captured values; change any of the inputs above and these
        // asserts fail, which is exactly what the golden test is for.
        const TempKeyFile key(dqvn::Bytes::from_hex(
            "000102030405060708090a0b0c0d0e0f"
            "101112131415161718191a1b1c1d1e1f"));
        CommandResult r;
        run_canonical_submissions(key.path(), r);
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
        CPPUNIT_ASSERT_MESSAGE(r.err, r.err.empty());
        const nlohmann::json subs = nlohmann::json::parse(r.out);
        CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(3), subs.size());
        const nlohmann::json& sub = subs[0];

        // Golden values captured from a clean build.  matchHash is the POC-
        // verified Argon2id of "k1abc|w2def|20m|ssb|<bucket>"; keypart and
        // signature derive from that and the fixed key.  Any change to
        // normalization, hashing, or signing flips these and fails the test.
        CPPUNIT_ASSERT_EQUAL(
            std::string("fN26a18upbvVSoplCo5WXywlbTeyNnOLkzhdI7bCcCU"),
            sub["matchHash"].get<std::string>());
        CPPUNIT_ASSERT_EQUAL(
            std::string("81OpdRxkLVYE3Le7MhrgclYghBCUmgkNi3wQoH4kuok"),
            sub["keypart"].get<std::string>());
        CPPUNIT_ASSERT_EQUAL(
            std::string("cvoBe06T36aGpl-kD0Rw4x_prawiML5eGJRV48gdVA8rzYOe8kgDVCG6jx0fGDbCB2lqc3WzarwJSJ8VttNjAA"),
            sub["signature"].get<std::string>());
    }
};

// Suite for the startup peer discovery.  The IRC discovery itself needs a live
// IRC server (the mock-server tests live in the library's test_irc_client.cpp,
// and the nick decoder is covered in the library's PublicIpAddressSuite), so
// here the tests cover the command-line surface around it: the --no-discovery
// switch and its presence in help, plus the startup DNS seeding (a numeric
// seed name resolves offline, deterministically exercising the seeding path).
class DiscoverySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(DiscoverySuite);
    CPPUNIT_TEST(testNoDiscoverySkipsIrc);
    CPPUNIT_TEST(testStartupDnsSeedsPeerCache);
    CPPUNIT_TEST(testStartupFallbackSeedsSeedPeerCache);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNoDiscoverySkipsIrc()
    {
        // With --no-discovery the client runs the command without starting any
        // IRC client: no "irc:" or "peer" lines appear on stdout.  The version
        // command never touches the network, so the suppression is exercised
        // through test-connection, which otherwise starts the startup IRC join
        // with a default peer cache.
        const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
        const TempConfigHome home;
        const CommandResult r = run_client_in_config_home(
            home.path(),
            {"test-connection", "--no-discovery"}
        );
        // unable to test connection without peer discovery, so fatal exit
        CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
        CPPUNIT_ASSERT(contains(r.out, "[fatal] error: no peers"));
        // no irc connection happened
        CPPUNIT_ASSERT(!contains(r.out, "irc:"));
        CPPUNIT_ASSERT(!r.err.empty());
    }

    void testStartupDnsSeedsPeerCache()
    {
        // A network whose peerDiscoveryDNS is a numeric literal resolves with no
        // network round trip, so this deterministically exercises the startup
        // DNS seeding offline: the client seeds its peer cache from the
        // configured seed name and runs the command.  The config's test network
        // has no IRC block, so only the DNS seeding runs (no discovery
        // timeout).  The seeding runs after Log::init, so its diagnostics go to
        // the normal console sink (stdout) like the IRC discovery logs.  The
        // defaultNodePort is set to a port a running node does not use, so when
        // the test-connection command tries the discovered peer it gets
        // connection refused rather than a live connection that would keep
        // io.run() from returning.
        const TempConfigFile cfg(
            "{\n"
            "  \"network\": \"test\",\n"
            "  \"networks\": [\n"
            "    { \"name\": \"test\", \"defaultNodePort\": 16231,\n"
            "      \"peerDiscoveryDNS\": \"127.0.0.1\"\n"
            "    }\n"
            "  ]\n"
            "}\n");
        const TempConfigHome home;
        const CommandResult r = run_client_in_config_home(
            home.path(),
            { "test-connection", "--config", cfg.path() });
        // The submission document and the seeding diagnostics are both printed
        // to stdout (the client's console sink after Log::init), so neither
        // appears on stderr.
        CPPUNIT_ASSERT(contains(r.out, "peer discovered: 127.0.0.1:16231 (dns 127.0.0.1)"));
        CPPUNIT_ASSERT(!contains(r.err, "peer discovered"));
        // The seeded peer is persisted to the isolated config-home peer cache.
        std::ifstream in(home.path() + "/dqvn/peer-cache.json");
        std::ostringstream contents;
        contents << in.rdbuf();
        const std::string cache = contents.str();
        CPPUNIT_ASSERT(contains(cache, "127.0.0.1"));
        CPPUNIT_ASSERT(contains(cache, "16231"));
    }

    void testStartupFallbackSeedsSeedPeerCache()
    {
        // A network whose fallbackSeeds entries are static "address:port"
        // pairs seeds the peer cache directly with no network round trip: each
        // entry keeps its own port, the peers are persisted to the isolated
        // config-home peer cache, and the command runs.  The config's test
        // network has no peerDiscoveryDNS and no IRC block, so only the
        // fallback seeding runs (no discovery timeout).
        const TempConfigFile cfg(
            "{\n"
            "  \"network\": \"test\",\n"
            "  \"networks\": [\n"
            "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
            "      \"fallbackSeeds\": [ \"127.0.0.1:16231\",\n"
            "                          \"[::1]:16241\" ]\n"
            "    }\n"
            "  ]\n"
            "}\n");
        const TempKeyFile key(
            dqvn::crypto::Ed25519KeyPair::generate().private_key());
        const TempConfigHome home;
        const CommandResult r = run_client_in_config_home(
            home.path(),
            {"test-connection", "--config", cfg.path() });
        CPPUNIT_ASSERT(r.exit_code != 0); // expected to fail when connections exhausted
        CPPUNIT_ASSERT(contains( r.out, "peer discovered: 127.0.0.1:16231 (fallback seed)"));
        CPPUNIT_ASSERT(contains( r.out, "peer discovered: [::1]:16241 (fallback seed)"));
        // The seeded peers are persisted to the isolated config-home peer
        // cache, each with its own port.
        std::ifstream in(home.path() + "/dqvn/peer-cache.json");
        std::ostringstream contents;
        contents << in.rdbuf();
        const std::string cache = contents.str();
        CPPUNIT_ASSERT(contains(cache, "127.0.0.1"));
        CPPUNIT_ASSERT(contains(cache, "16231"));
        CPPUNIT_ASSERT(contains(cache, "::1"));
        CPPUNIT_ASSERT(contains(cache, "16241"));
    }
};

// Suite for the client's configuration loading: --config selects an alternate
// configuration file (a valid one is accepted, a malformed one is rejected on
// stderr), and the default configuration is created on first run in the real
// config home (exercised implicitly by every run without --config).  The
// version command is network-free and ignores the configuration entirely, so
// these tests run through test-submission, which does load it.
class ConfigSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConfigSuite);
    CPPUNIT_TEST(testConfigOptionAccepted);
    CPPUNIT_TEST(testBadConfigRejected);
    CPPUNIT_TEST(testVersionDoesNotCreateConfig);
    CPPUNIT_TEST_SUITE_END();

public:
    void testConfigOptionAccepted();
    void testBadConfigRejected();
    void testVersionDoesNotCreateConfig();
};

void
ConfigSuite::testConfigOptionAccepted()
{
    // An empty object selects all defaults; the client accepts the file and
    // runs the command.  The configuration's pre-init diagnostics appear on
    // stderr.
    const TempConfigFile cfg("{}");
    const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
    const CommandResult r = run_client({
        "test-submission",
        "--config", cfg.path(),
        "--no-discovery",
        "--mycall", "K1ABC",
        "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z",
        "--band", "20M",
        "--mode", "SSB",
        "--keyfile", key.path(),
    });
    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    CPPUNIT_ASSERT(contains(r.out, "matchHash"));
    CPPUNIT_ASSERT(contains(r.err, "Loading configuration from"));
}

void
ConfigSuite::testBadConfigRejected()
{
    // A malformed configuration file is reported on stderr and the client
    // exits nonzero without running the command.  The failure happens in main()
    // while loading the configuration, before the command runs, so no QSO
    // fields are needed.
    const TempConfigFile cfg("{ \"network\": ");
    const CommandResult r = run_client({"test-submission", "--config", cfg.path()});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.err, "Config"));
    CPPUNIT_ASSERT(r.out.empty());
}

void
ConfigSuite::testVersionDoesNotCreateConfig()
{
    // The version command must not touch the configuration: in a fresh,
    // isolated config home, no config home directory or default config file
    // appears after it runs.
    TempConfigHome home;
    const CommandResult r = run_client_in_config_home(home.path(), {"version"});
    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    CPPUNIT_ASSERT(contains(r.out, "dqvn-client"));
    CPPUNIT_ASSERT(r.err.empty());
    CPPUNIT_ASSERT_MESSAGE(
        "version created a config home",
        !std::filesystem::exists(home.path() + "/dqvn"));
}

// Suite: the active network profile from the configuration drives the
// submission's hashing.  Each test runs test-submission with a --config file
// whose "test" network entry varies the bucket geometry or hash profiles, and
// compares the result against the default config's output (the real config
// home holds the shipped default: 5-minute, 3-bucket, standard salts).
class ConfigSubmissionSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(ConfigSubmissionSuite);
    CPPUNIT_TEST(testNumBucketsControlsVariants);
    CPPUNIT_TEST(testBucketSizeChangesHashes);
    CPPUNIT_TEST(testDifferentSaltChangesHashes);
    CPPUNIT_TEST(testEmptyHashProfilesFatal);
    CPPUNIT_TEST(testMissingNetworkProfileFatal);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNumBucketsControlsVariants();
    void testBucketSizeChangesHashes();
    void testDifferentSaltChangesHashes();
    void testEmptyHashProfilesFatal();
    void testMissingNetworkProfileFatal();
};

void
ConfigSubmissionSuite::testNumBucketsControlsVariants()
{
    // numBuckets in the active network drives the number of submissions: one
    // bucket (no clock-skew tolerance) yields exactly one submission.
    const TempConfigFile cfg(network_config(5, 1, kStandardSalt2026));
    const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
    const CommandResult r = run_client({
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
        "--keyfile", key.path(),
    });
    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    const nlohmann::json sub = nlohmann::json::parse(r.out);
    CPPUNIT_ASSERT_EQUAL(static_cast<size_t>(1), sub.size());
}

void
ConfigSubmissionSuite::testBucketSizeChangesHashes()
{
    // The active network's bucketSize_min changes the bucket timestamps, so
    // the same QSO hashes to different match hashes than the default 5-minute
    // run.
    const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
    CommandResult def;
    run_canonical_submissions(key.path(), def);
    CPPUNIT_ASSERT_EQUAL(0, def.exit_code);
    const nlohmann::json sub_default = nlohmann::json::parse(def.out);

    const TempConfigFile cfg(network_config(10, 3, kStandardSalt2026));
    const CommandResult r = run_client({
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
        "--keyfile", key.path(),
    });
    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    const nlohmann::json sub_10 = nlohmann::json::parse(r.out);

    CPPUNIT_ASSERT(sub_default[0]["matchHash"] != sub_10[0]["matchHash"]);
}

void
ConfigSubmissionSuite::testDifferentSaltChangesHashes()
{
    // The active network's hashProfiles ratchet is what actually hashes each
    // bucket: a different 2026 salt must produce a different match hash for
    // the same QSO.
    const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
    CommandResult def;
    run_canonical_submissions(key.path(), def);
    CPPUNIT_ASSERT_EQUAL(0, def.exit_code);
    const nlohmann::json sub_default = nlohmann::json::parse(def.out);

    const TempConfigFile cfg(network_config(5, 3, "SALT_LTE_2026_AAAAAAAAAAAAAAAAAA"));
    const CommandResult r = run_client({
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
        "--keyfile", key.path(),
    });
    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    const nlohmann::json sub_altered = nlohmann::json::parse(r.out);

    CPPUNIT_ASSERT(sub_default[0]["matchHash"] != sub_altered[0]["matchHash"]);
}

void
ConfigSubmissionSuite::testEmptyHashProfilesFatal()
{
    // A network entry with no hashProfiles is a configuration error, not a
    // signal to fall back to defaults: the submission is rejected on stderr.
    const TempConfigFile cfg(
        "{\n"
        "  \"network\": \"test\",\n"
        "  \"networks\": [\n"
        "    { \"name\": \"test\", \"defaultNodePort\": 16230,\n"
        "      \"bucketSize_min\": 5, \"numBuckets\": 3 }\n"
        "  ]\n"
        "}\n");
    const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
    const CommandResult r = run_client({
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
        "--keyfile", key.path(),
    });
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
    CPPUNIT_ASSERT(contains(r.out, "hash profile"));
    CPPUNIT_ASSERT(r.err.empty());
}

void
ConfigSubmissionSuite::testMissingNetworkProfileFatal()
{
    // A configured network name that matches no "networks" entry is a
    // configuration error: the submission command fails on stderr rather than
    // hashing with unspecified parameters.
    const TempConfigFile cfg("{\"network\":\"nosuch\",\"networks\":[]}");
    const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
    const CommandResult r = run_client({
        "test-submission", "--no-discovery", "--quiet",
        "--config", cfg.path(),
        "--mycall", "K1ABC", "--theircall", "W2DEF",
        "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
        "--keyfile", key.path(),
    });
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.out, "[fatal] error:"));
    CPPUNIT_ASSERT(contains(r.out, "network profile"));
    CPPUNIT_ASSERT(r.err.empty());
}

CPPUNIT_TEST_SUITE_REGISTRATION(UsageSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(ErrorSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(SubmissionSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(DiscoverySuite);
CPPUNIT_TEST_SUITE_REGISTRATION(ConfigSuite);
CPPUNIT_TEST_SUITE_REGISTRATION(ConfigSubmissionSuite);

// Suite for the client's automatic identity generation on first startup.
class IdentitySuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(IdentitySuite);
    CPPUNIT_TEST(testClientIdentityAutoGenerated);
    CPPUNIT_TEST(testClientIdentityPersistsAcrossRuns);
    CPPUNIT_TEST_SUITE_END();

public:
    void testClientIdentityAutoGenerated();
    void testClientIdentityPersistsAcrossRuns();
};

void
IdentitySuite::testClientIdentityAutoGenerated()
{
    // On first run with a fresh config home, the client must generate a
    // clientId and an Ed25519 keypair (clientKeyPair) and persist them to the
    // config file via save_identity().
    const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
    const TempConfigHome home;
    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-submission", "--no-discovery", "--quiet",
         "--mycall", "K1ABC", "--theircall", "W2DEF",
         "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
         "--keyfile", key.path()});
    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    // Read the config file from the isolated config home.
    const std::string config_path = home.path() + "/dqvn/config.jsonc";
    const std::string raw = read_file(config_path);
    const nlohmann::json cfg = nlohmann::json::parse(raw);
    CPPUNIT_ASSERT(cfg.contains("client"));
    const nlohmann::json& client = cfg["client"];
    CPPUNIT_ASSERT(client.contains("clientId"));
    CPPUNIT_ASSERT(!client["clientId"].is_null());
    const std::string client_id = client["clientId"].get<std::string>();
    CPPUNIT_ASSERT(!client_id.empty());
    // The generated id is namespaced as a client id, so a node can never claim
    // it (see Identity.h).
    CPPUNIT_ASSERT(dqvn::is_valid_client_id(client_id));
    CPPUNIT_ASSERT_EQUAL(std::string(dqvn::kClientIdPrefix),
                         client_id.substr(0, std::string(dqvn::kClientIdPrefix).size()));
    CPPUNIT_ASSERT(client.contains("clientKeyPair"));
    CPPUNIT_ASSERT(!client["clientKeyPair"].is_null());
    CPPUNIT_ASSERT(contains(client["clientKeyPair"].get<std::string>(),
                            "-----BEGIN PRIVATE KEY-----"));
}

void
IdentitySuite::testClientIdentityPersistsAcrossRuns()
{
    // After the first run generates and persists the identity, a second run
    // with the same config home must reuse it (no new identity generated).
    const TempKeyFile key(dqvn::crypto::Ed25519KeyPair::generate().private_key());
    const TempConfigHome home;
    const std::string config_path = home.path() + "/dqvn/config.jsonc";

    // First run: generates identity
    {
        const CommandResult r = run_client_in_config_home(
            home.path(),
            {"test-submission", "--no-discovery", "--quiet",
             "--mycall", "K1ABC", "--theircall", "W2DEF",
             "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
             "--keyfile", key.path()});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    }
    const std::string raw1 = read_file(config_path);
    const nlohmann::json cfg1 = nlohmann::json::parse(raw1);
    const std::string first_id = cfg1["client"]["clientId"].get<std::string>();
    const std::string first_key = cfg1["client"]["clientKeyPair"].get<std::string>();

    // Second run: identity already exists, no new identity generated
    {
        const CommandResult r = run_client_in_config_home(
            home.path(),
            {"test-submission", "--no-discovery", "--quiet",
             "--mycall", "K1ABC", "--theircall", "W2DEF",
             "--utctime", "2026-04-10T12:01:00Z", "--band", "20M", "--mode", "SSB",
             "--keyfile", key.path()});
        CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    }
    const std::string raw2 = read_file(config_path);
    const nlohmann::json cfg2 = nlohmann::json::parse(raw2);
    CPPUNIT_ASSERT_EQUAL(first_id, cfg2["client"]["clientId"].get<std::string>());
    CPPUNIT_ASSERT_EQUAL(first_key, cfg2["client"]["clientKeyPair"].get<std::string>());
}

namespace
{
    // Read one '\n'-terminated frame from `fd` into `line`, buffering any
    // excess in `buf`, waiting up to timeout_ms for data.  Returns false on
    // timeout, error, or close.
    bool
    read_frame_line(int fd, int timeout_ms, std::string& buf, std::string& line)
    {
        for (;;) {
            const std::string::size_type nl = buf.find('\n');
            if (nl != std::string::npos) {
                line = buf.substr(0, nl);
                buf.erase(0, nl + 1);
                return true;
            }
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            if (::poll(&pfd, 1, timeout_ms) <= 0)
                return false;
            char chunk[4096];
            const ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
            if (n <= 0)
                return false;
            buf.append(chunk, static_cast<std::size_t>(n));
        }
    }
}

// ---------------------------------------------------------------------------
// SubscribeSuite: the destination of the client's subscribeReq_v1
// ---------------------------------------------------------------------------
// subscribeReq_v1 is one-hop: the client addresses it to the node it is
// connected to, naming that node's id, and never to the broadcast wildcard
// "*".  This runs the real client binary against a fake node that completes
// the handshake and captures the request it receives.
class SubscribeSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(SubscribeSuite);
    CPPUNIT_TEST(testSubscribeReqAddressedToConnectedNode);
    CPPUNIT_TEST_SUITE_END();

public:
    void testSubscribeReqAddressedToConnectedNode();
};

CPPUNIT_TEST_SUITE_REGISTRATION(SubscribeSuite);

void
SubscribeSuite::testSubscribeReqAddressedToConnectedNode()
{
    using namespace dqvn;

    // --- Fake node: listen on a loopback port the kernel picks ---
    const int listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    CPPUNIT_ASSERT(listen_fd >= 0);
    const int one = 1;
    ::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(0);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CPPUNIT_ASSERT_EQUAL(0, ::bind(listen_fd,
                                   reinterpret_cast<const sockaddr*>(&sa),
                                   sizeof(sa)));
    CPPUNIT_ASSERT_EQUAL(0, ::listen(listen_fd, 1));
    socklen_t sa_len = sizeof(sa);
    CPPUNIT_ASSERT_EQUAL(0, ::getsockname(listen_fd,
                                          reinterpret_cast<sockaddr*>(&sa),
                                          &sa_len));
    const uint16_t fake_port = ntohs(sa.sin_port);

    const std::string fake_node_id = "N_fakenode";
    auto kp = dqvn::crypto::Ed25519KeyPair::generate();

    std::atomic<bool> subscribe_seen(false);
    std::string subscribe_dest;
    std::string subscribe_payload_json;

    std::thread server([&]() {
        struct pollfd pfd;
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, 10000) <= 0)
            return;
        const int fd = ::accept(listen_fd, nullptr, nullptr);
        if (fd < 0)
            return;

        // Greet the client with a nodeHello_v1 whose network parameters match
        // the ones the client's configuration advertises.
        {
            ComponentState server_state(fake_node_id);
            server_state.set_keypair(
                std::make_shared<crypto::Ed25519KeyPair>(kp));
            auto nh = std::make_unique<NodeHelloPayload>();
            nh->id = fake_node_id;
            nh->userAgent = "fake-node";
            nh->publicKey = kp.public_key_pem();
            nh->listeningOn.push_back("127.0.0.1:" +
                                      std::to_string(fake_port));
            nh->networkParams = nlohmann::json::object();
            nh->networkParams["name"] = "test";
            nh->networkParams["bucketSize_min"] = 5;
            nh->networkParams["numBuckets"] = 3;
            nh->networkParams["hashProfiles"] = nlohmann::json::array();

            Message msg(std::move(nh), server_state, "*", dqvn::now() + 30);
            const std::string wire = msg.serialize();
            ::send(fd, wire.data(), wire.size(), MSG_NOSIGNAL);
        }

        // Read frames until the subscribeReq_v1 arrives: the client sends its
        // clientHello and a discovery request first.
        std::string buf;
        std::string line;
        for (int i = 0; i < 8; ++i) {
            if (!read_frame_line(fd, 5000, buf, line))
                break;
            try {
                const Message m = Message::deserialize(line);
                if (m.header().msgType == "subscribeReq_v1") {
                    subscribe_dest = m.header().dest;
                    const std::vector<uint8_t> raw =
                        Base64::decode(m.header().payload);
                    subscribe_payload_json = Bytes::to_string(raw);
                    subscribe_seen.store(true);
                    break;
                }
            } catch (...) {
                // Ignore a frame that does not parse.
            }
        }
        ::close(fd);
    });

    // --- Point the client at the fake node and run it ---
    const TempConfigHome home;
    std::filesystem::create_directories(home.path() + "/dqvn");
    {
        std::ofstream cache(home.path() + "/dqvn/peer-cache.json");
        cache << "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": "
              << fake_port << " } ] }\n";
    }
    const TempConfigFile cfg(network_config(5, 3, kStandardSalt2026));

    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery",
         "--subscribe", "K2CR"});

    server.join();
    ::close(listen_fd);

    CPPUNIT_ASSERT_MESSAGE("the client did not connect and subscribe",
                           subscribe_seen.load());

    // One-hop: the destination is the connected node's id, not "*".
    CPPUNIT_ASSERT_EQUAL_MESSAGE(
        "subscribeReq_v1 was addressed to \"" + subscribe_dest + "\"",
        fake_node_id, subscribe_dest);
    CPPUNIT_ASSERT(subscribe_dest != "*");

    // The requested callsign and its three glob variants.
    const nlohmann::json payload =
        nlohmann::json::parse(subscribe_payload_json);
    CPPUNIT_ASSERT_EQUAL(static_cast<std::size_t>(4),
                         payload.at("callsigns").size());

    CPPUNIT_ASSERT_EQUAL(0, r.exit_code);
    CPPUNIT_ASSERT(contains(r.out,
                            "subscribeReq_v1 sent to " + fake_node_id));
}

// Suite for the client's required signing keypair.  Every DQVN client message
// is signed, and clientHello_v1 carries the public key, so test-connection
// must refuse a client with no usable keypair before opening a connection
// instead of warning and sending a hello the node rejects.  Each test seeds a
// peer in the cache (the command stops for a missing peer before it checks the
// keypair) and points it at loopback on a port nothing listens on, so a
// connection attempt would be visible in the output rather than reach a real
// node.
class TestConnectionKeypairSuite : public CppUnit::TestFixture
{
    CPPUNIT_TEST_SUITE(TestConnectionKeypairSuite);
    CPPUNIT_TEST(testNoKeypairFatal);
    CPPUNIT_TEST(testUnloadableKeypairFatal);
    CPPUNIT_TEST_SUITE_END();

public:
    void testNoKeypairFatal();
    void testUnloadableKeypairFatal();
};

CPPUNIT_TEST_SUITE_REGISTRATION(TestConnectionKeypairSuite);

namespace
{

// Seed one cached peer for network "test", so test-connection passes its
// peer check and reaches the keypair check.
void
seed_test_peer(const TempConfigHome& home)
{
    std::filesystem::create_directories(home.path() + "/dqvn");
    std::ofstream cache(home.path() + "/dqvn/peer-cache.json");
    cache << "{ \"test\": [ { \"address\": \"127.0.0.1\", \"port\": 16231 } ] }\n";
}

} // namespace

void
TestConnectionKeypairSuite::testNoKeypairFatal()
{
    // A client whose config names an id but carries no clientKeyPair has no
    // signing key (the client only generates an identity when the id is
    // absent), so the command fails with a fatal error before connecting.
    const TempConfigFile cfg(
        "{ \"client\": { \"clientId\": \"C_testclient1\" } }\n");
    const TempConfigHome home;
    seed_test_peer(home);
    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.out, "[fatal]"));
    CPPUNIT_ASSERT(contains(r.out, "no client keypair configured"));
    // No connection was attempted: the manager never started.
    CPPUNIT_ASSERT(!contains(r.out, "outbound connection manager: attempting"));
}

void
TestConnectionKeypairSuite::testUnloadableKeypairFatal()
{
    // A clientKeyPair that is present but cannot be loaded is a configuration
    // error, not a warning: there is no public key to put in the hello, so the
    // command fails with a fatal error before connecting.
    const TempConfigFile cfg(
        "{ \"client\": { \"clientId\": \"C_testclient1\",\n"
        "                \"clientKeyPair\": \"not a private key\" } }\n");
    const TempConfigHome home;
    seed_test_peer(home);
    const CommandResult r = run_client_in_config_home(
        home.path(),
        {"test-connection", "--config", cfg.path(), "--no-discovery"});
    CPPUNIT_ASSERT_EQUAL(1, r.exit_code);
    CPPUNIT_ASSERT(contains(r.out, "[fatal]"));
    CPPUNIT_ASSERT(contains(r.out, "failed to load client keypair"));
    CPPUNIT_ASSERT(!contains(r.out, "outbound connection manager: attempting"));
}

// Report each test's outcome on stdout as it runs: the test's duration in
// seconds (three decimals, right-aligned on the decimal point), its PASS/FAIL
// status, and the test name.  Detailed failure diagnostics are printed at the
// end by the CompilerOutputter.  Mirrors the library's test suite so the two
// share output conventions.
class VerboseProgressListener : public CppUnit::TestListener
{
public:
    VerboseProgressListener()
        : color_(::isatty(::fileno(stdout)) != 0)
    {
    }

    void startTest(CppUnit::Test*) override
    {
        failed_ = false;
        start_ = std::chrono::steady_clock::now();
    }

    void addFailure(const CppUnit::TestFailure&) override
    {
        failed_ = true;
    }

    void endTest(CppUnit::Test* test) override
    {
        const double seconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - start_).count();

        // Standard Linux ANSI escapes: 31 = red, 32 = green, 0 = reset.
        const char* status =
            failed_ ? "\033[31;1mFAIL\033[0m" : "\033[32;1mPASS\033[0m";
        if (!color_) {
            status = failed_ ? "FAIL" : "PASS";
        }

        // The duration column is 7 wide: three decimals plus three integer
        // digits ("999.999"), which is past any test's runtime, so every line's
        // decimal point lines up.  A local stream carries the fixed-point
        // formatting so it does not linger on std::cout for later output.
        std::ostringstream duration;
        duration << std::fixed << std::setprecision(3) << std::setw(7) << seconds;

        std::cout << '[' << status << "] " << duration.str() << 's'
                  << ' ' << test->getName() << std::endl;
    }

private:
    bool failed_ = false;
    bool color_ = false;
    std::chrono::steady_clock::time_point start_;
};

int
main()
{
    CppUnit::Test* suite =
        CppUnit::TestFactoryRegistry::getRegistry().makeTest();

    CppUnit::TestResult controller;
    CppUnit::TestResultCollector result;
    VerboseProgressListener listener;
    controller.addListener(&result);
    controller.addListener(&listener);
    suite->run(&controller);

    CppUnit::CompilerOutputter outputter(&result, std::cerr);
    outputter.write();

    // The registry hands back a freshly built composite suite that owns every
    // test suite, test caller, and fixture beneath it.  It must be destroyed
    // only after the outputter has read the results, which hold pointers into
    // those tests.  Leaking it leaks the whole tree.
    delete suite;

    return result.wasSuccessful() ? 0 : 1;
}
